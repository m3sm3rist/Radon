package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/device"
)

func testKeys(t *testing.T) (device.NoisePrivateKey, device.NoisePublicKey) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return device.NoisePrivateKey(key.Bytes()), device.NoisePublicKey(key.PublicKey().Bytes())
}

func TestProbeAuthenticatesObfuscatedResponse(t *testing.T) {
	clientKey, clientPublic := testKeys(t)
	serverKey, serverPublic := testKeys(t)
	client, err := newHandshakeEngine(clientKey, serverPublic)
	if err != nil {
		t.Fatal(err)
	}
	defer client.dev.Close()
	server, err := newHandshakeEngine(serverKey, clientPublic)
	if err != nil {
		t.Fatal(err)
	}
	defer server.dev.Close()
	server.peer.Start()

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(2 * time.Second))
	p := profile{h1: 76543, h2: 10123, s1: 9, s2: 12, jc: 3, jmin: 12, jmax: 21, i1: defaultI1()}
	authenticated := make(chan struct{})
	go func() {
		defer close(authenticated)
		buf := make([]byte, 512)
		for {
			n, peer, err := socket.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Error(err)
				return
			}
			if n != p.s1+device.MessageInitiationSize {
				continue
			}
			packet := buf[p.s1:n]
			var checker device.CookieChecker
			checker.Init(serverPublic)
			if binary.LittleEndian.Uint32(packet) != p.h1 || !checker.CheckMAC1(packet) {
				t.Error("invalid initiation header or MAC")
				return
			}
			var initiation device.MessageInitiation
			binary.Decode(packet, binary.LittleEndian, &initiation)
			initiation.Type = device.MessageInitiationType
			if server.dev.ConsumeMessageInitiation(&initiation) != server.peer {
				t.Error("server could not authenticate initiation")
				return
			}
			response, err := server.dev.CreateMessageResponse(server.peer)
			if err != nil {
				t.Error(err)
				return
			}
			response.Type = p.h2
			wire, err := binary.Append(nil, binary.LittleEndian, response)
			if err != nil {
				t.Error(err)
				return
			}
			var cookie device.CookieGenerator
			cookie.Init(clientPublic)
			cookie.AddMacs(wire)
			valid := append(make([]byte, p.s2), wire...)
			forged := append([]byte(nil), valid...)
			forged[len(forged)-17] ^= 1
			socket.WriteToUDPAddrPort(forged, peer)
			// The forged packet has the right type and receiver but must be ignored.
			time.Sleep(60 * time.Millisecond)
			socket.WriteToUDPAddrPort(valid, peer)
			return
		}
	}()

	rtt, ok := client.probe(context.Background(), socket.LocalAddr().(*net.UDPAddr).AddrPort(), p, nil)
	<-authenticated
	if !ok || rtt < 60*time.Millisecond {
		t.Fatalf("expected authenticated response after the forged one, got %v, %v", ok, rtt)
	}
}

func TestProbeDeadlineAndCancellation(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	clientKey, _ := testKeys(t)
	_, serverPublic := testKeys(t)
	engine, err := newHandshakeEngine(clientKey, serverPublic)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.dev.Close()
	addr := socket.LocalAddr().(*net.UDPAddr).AddrPort()

	start := time.Now()
	if _, ok := engine.probe(context.Background(), addr, warpProfile("wg"), nil); ok {
		t.Fatal("silent peer was marked as working")
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 1200*time.Millisecond {
		t.Fatalf("expected a one-second read deadline, got %v", elapsed)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start = time.Now()
	engine.probe(ctx, addr, warpProfile("wg"), nil)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("cancellation did not release the socket: %v", elapsed)
	}
}

func TestCandidateBudget(t *testing.T) {
	candidates, err := buildCandidates("", false)
	if err != nil || len(candidates) != candidateLimit {
		t.Fatalf("got %d candidates: %v", len(candidates), err)
	}
	ports := make(map[uint16]bool)
	for _, candidate := range candidates {
		ports[candidate.Port()] = true
	}
	for _, port := range warpPorts {
		if !ports[port] {
			t.Errorf("port %d missing from candidate set", port)
		}
	}
	single, err := buildCandidates("162.159.192.1", false)
	if err != nil || len(single) != len(warpPorts) || single[0] != netip.MustParseAddrPort("162.159.192.1:2408") {
		t.Fatalf("unexpected fixed address coverage: %v, %v", single, err)
	}
}

func TestExpandedWarpScanCoversEverySubnet(t *testing.T) {
	ranges := candidateRanges("", false, true)
	candidates, err := buildCandidates(ranges, false)
	if err != nil || len(candidates) != candidateLimit {
		t.Fatalf("got %d expanded candidates: %v", len(candidates), err)
	}
	for _, raw := range strings.Split(ranges, ",") {
		subnet := netip.MustParsePrefix(raw)
		main, alternate := false, false
		for _, candidate := range candidates {
			if !subnet.Contains(candidate.Addr()) {
				continue
			}
			switch candidate.Port() {
			case 2408, 500, 1701, 4500:
				main = true
			default:
				alternate = true
			}
		}
		if !main || !alternate {
			t.Errorf("%s did not get probes on both port groups", subnet)
		}
	}
	expanded := candidateRanges("127.0.0.1", false, true)
	if expanded != "127.0.0.1" {
		t.Fatalf("explicit target was changed to %s", expanded)
	}
}

func TestTwoSilentWavesFinishWithinBudget(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	private, _ := testKeys(t)
	_, public := testKeys(t)
	candidates := make([]netip.AddrPort, candidateLimit)
	for i := range candidates {
		candidates[i] = socket.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	start := time.Now()
	hits := scan(context.Background(), candidates, private, public, warpProfile("wg"), hitLimit, nil, nil)
	elapsed := time.Since(start)
	if len(hits) != 0 || elapsed > 3*time.Second {
		t.Fatalf("silent scan returned %d hits in %v", len(hits), elapsed)
	}
	t.Logf("%d silent probes finished in %v", len(candidates), elapsed)
}
