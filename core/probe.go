package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
)

type probeSocketControl func(string, string, syscall.RawConn) error

const (
	workerLimit = 90
	hitLimit    = 5
	readTimeout = time.Second
	scanBudget  = 2350 * time.Millisecond
)

type hit struct {
	Address string  `json:"address"`
	RTT     float64 `json:"rttMS"`
	Variant string  `json:"variant,omitempty"`
}

func scan(parent context.Context, candidates []netip.AddrPort, private device.NoisePrivateKey, public device.NoisePublicKey, p profile, maxHits int, trace scanTrace, sockets probeSocketControl) []hit {
	ctx, cancel := context.WithTimeout(parent, scanBudget)
	defer cancel()

	jobs := make(chan netip.AddrPort, len(candidates))
	for _, addr := range candidates {
		jobs <- addr
	}
	close(jobs)
	results := make(chan hit, workerLimit)
	var workers sync.WaitGroup
	for range min(workerLimit, len(candidates)) {
		workers.Go(func() {
			engine, err := newHandshakeEngine(private, public)
			if err != nil {
				trace.log("Не удалось инициализировать проверку WireGuard")
				return
			}
			defer engine.dev.Close()
			for addr := range jobs {
				if ctx.Err() != nil {
					return
				}
				start := time.Now()
				if rtt, ok := engine.probe(ctx, addr, p, sockets); ok {
					trace.log("%s UDP: хендшейк подтверждён, RTT %.1f мс", addr, float64(rtt)/float64(time.Millisecond))
					select {
					case results <- hit{Address: addr.String(), RTT: float64(rtt) / float64(time.Millisecond)}:
					case <-ctx.Done():
						return
					}
				} else if ctx.Err() == nil {
					trace.log("%s UDP: валидного хендшейка нет за %d мс", addr, time.Since(start).Milliseconds())
				} else {
					trace.log("%s UDP: проверка отменена", addr)
				}
			}
		})
	}

	go func() {
		workers.Wait()
		close(results)
	}()
	var hits []hit
	seen := make(map[netip.Addr]int)
	for result := range results {
		if len(hits) >= maxHits {
			continue
		}
		addr := netip.MustParseAddrPort(result.Address).Addr()
		if index, duplicate := seen[addr]; duplicate {
			if result.RTT < hits[index].RTT {
				hits[index] = result
			}
			continue
		}
		seen[addr] = len(hits)
		hits = append(hits, result)
		if len(hits) == maxHits {
			cancel()
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].RTT < hits[j].RTT })
	switch {
	case len(hits) == maxHits:
		trace.log("Достигнут лимит %d адресов; оставшиеся проверки остановлены", maxHits)
	case ctx.Err() == context.DeadlineExceeded:
		trace.log("Достигнут общий тайм-аут %d мс", scanBudget.Milliseconds())
	}
	return hits
}

// This adapter only satisfies the upstream crypto engine's device constructor.
// The engine is never brought up. It has no OS interface, socket or IP stack.
type idleTUN struct {
	events chan tun.Event
	closed chan struct{}
}

func (t *idleTUN) File() *os.File           { return nil }
func (t *idleTUN) MTU() (int, error)        { return 1280, nil }
func (t *idleTUN) Name() (string, error)    { return "handshake-only", nil }
func (t *idleTUN) Events() <-chan tun.Event { return t.events }
func (t *idleTUN) BatchSize() int           { return 1 }
func (t *idleTUN) Close() error             { close(t.closed); close(t.events); return nil }
func (t *idleTUN) Read([][]byte, []int, int) (int, error) {
	<-t.closed
	return 0, io.EOF
}
func (t *idleTUN) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }

type handshakeEngine struct {
	dev    *device.Device
	peer   *device.Peer
	remote device.NoisePublicKey
	local  device.NoisePublicKey
}

func newHandshakeEngine(private device.NoisePrivateKey, remote device.NoisePublicKey) (*handshakeEngine, error) {
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return nil, err
	}
	t := &idleTUN{events: make(chan tun.Event), closed: make(chan struct{})}
	dev := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.SetPrivateKey(private); err != nil {
		dev.Close()
		return nil, err
	}
	peer, err := dev.NewPeer(remote)
	if err != nil {
		dev.Close()
		return nil, err
	}
	return &handshakeEngine{dev: dev, peer: peer, remote: remote, local: device.NoisePublicKey(key.PublicKey().Bytes())}, nil
}

func (e *handshakeEngine) probe(ctx context.Context, endpoint netip.AddrPort, p profile, sockets probeSocketControl) (time.Duration, bool) {
	deadline := time.Now().Add(readTimeout)
	if global, ok := ctx.Deadline(); ok && global.Before(deadline) {
		deadline = global
	}
	dialer := net.Dialer{Deadline: deadline, Control: sockets}
	socket, err := dialer.DialContext(ctx, "udp", endpoint.String())
	if err != nil {
		return 0, false
	}
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	if err := socket.SetDeadline(deadline); err != nil {
		return 0, false
	}

	initiation, err := e.dev.CreateMessageInitiation(e.peer)
	if err != nil {
		return 0, false
	}
	initiation.Type = p.h1
	wire, err := binary.Append(nil, binary.LittleEndian, initiation)
	if err != nil {
		return 0, false
	}
	var cookie device.CookieGenerator
	cookie.Init(e.remote)
	var checker device.CookieChecker
	checker.Init(e.local)

	if len(p.i1) != 0 {
		packet := make([]byte, 2+len(p.i1))
		rand.Read(packet[:2])
		copy(packet[2:], p.i1)
		if _, err := socket.Write(packet); err != nil {
			return 0, false
		}
	}
	for range p.jc {
		junk := make([]byte, p.jmin+mathrand.IntN(p.jmax-p.jmin+1))
		rand.Read(junk)
		if _, err := socket.Write(junk); err != nil {
			return 0, false
		}
	}

	send := func() error {
		cookie.AddMacs(wire)
		packet := wire
		if p.s1 > 0 {
			packet = make([]byte, p.s1+len(wire))
			rand.Read(packet[:p.s1])
			copy(packet[p.s1:], wire)
		}
		_, err := socket.Write(packet)
		return err
	}

	start := time.Now()
	if err := send(); err != nil {
		return 0, false
	}
	buf := make([]byte, max(p.s2+device.MessageResponseSize, device.MessageCookieReplySize)+1)
	cookieRetried := false
	for {
		n, err := socket.Read(buf)
		if err != nil {
			return 0, false
		}
		received := time.Since(start)
		if n == device.MessageCookieReplySize && !cookieRetried {
			var reply device.MessageCookieReply
			if binary.Read(bytes.NewReader(buf[:n]), binary.LittleEndian, &reply) == nil &&
				reply.Type == device.MessageCookieReplyType && reply.Receiver == initiation.Sender && cookie.ConsumeReply(&reply) {
				cookieRetried = true
				if err := send(); err != nil {
					return 0, false
				}
				continue
			}
		}
		if n != p.s2+device.MessageResponseSize {
			continue
		}
		response := buf[p.s2:n]
		if binary.LittleEndian.Uint32(response) != p.h2 ||
			binary.LittleEndian.Uint32(response[8:]) != initiation.Sender || !checker.CheckMAC1(response) {
			continue
		}
		var msg device.MessageResponse
		if _, err := binary.Decode(response, binary.LittleEndian, &msg); err != nil {
			continue
		}
		msg.Type = device.MessageResponseType
		if e.dev.ConsumeMessageResponse(&msg) == e.peer {
			return received, true
		}
	}
}

func defaultI1() []byte {
	packet, err := hex.DecodeString(i1Hex)
	if err != nil {
		panic(err)
	}
	return packet
}
