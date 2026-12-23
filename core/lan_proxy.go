package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/netip"
	"radon/core/internal/netpolicy"
	"slices"
	"strings"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func serveLANProxy(ctx context.Context, listener net.Listener, subnet netip.Prefix, password string, dial toolsDial) {
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	if password == "" {
		return
	}
	clients := make(chan struct{}, 128)
	type quota struct {
		active, attempts int
		since            time.Time
	}
	var mu sync.Mutex
	peers := make(map[netip.Addr]*quota)

	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		peer, err := netip.ParseAddrPort(client.RemoteAddr().String())
		if err != nil || !subnet.Contains(peer.Addr().Unmap()) {
			client.Close()
			continue
		}
		key := peer.Addr().Unmap()
		mu.Lock()
		q := peers[key]
		now := time.Now()
		if q == nil && len(peers) >= 512 {
			for ip, v := range peers {
				if v.active == 0 && now.Sub(v.since) >= time.Minute {
					delete(peers, ip)
				}
			}
		}
		if q == nil && len(peers) < 512 {
			q = &quota{}
			peers[key] = q
		}
		if q == nil {
			mu.Unlock()
			client.Close()
			continue
		}
		if now.Sub(q.since) >= time.Minute {
			q.since = now
			q.attempts = 0
		}
		if q.active >= 48 || q.attempts >= 240 {
			mu.Unlock()
			client.Close()
			continue
		}
		q.attempts++
		select {
		case clients <- struct{}{}:
			q.active++
			mu.Unlock()
			go func() {
				defer func() { mu.Lock(); q.active--; mu.Unlock(); <-clients }()
				serveLANClient(ctx, client, password, dial)
			}()
		default:
			mu.Unlock()
			client.Close()
		}
	}
}

func serveLANClient(ctx context.Context, conn net.Conn, password string, dial toolsDial) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	reader := bufio.NewReader(conn)
	auth, err := socks5.ReadAuthRequest(reader)
	if err != nil {
		return
	}
	if password == "" {
		return
	}
	{
		if !slices.Contains(auth.Methods, socks5.AuthTypeUsernamePassword) {
			_ = socks5.WriteAuthResponse(conn, socks5.AuthResponse{Method: socks5.AuthTypeNoAcceptedMethods})
			return
		}
		if socks5.WriteAuthResponse(conn, socks5.AuthResponse{Method: socks5.AuthTypeUsernamePassword}) != nil {
			return
		}
		credentials, err := socks5.ReadUsernamePasswordAuthRequest(reader)
		if err != nil {
			return
		}
		if credentials.Username != "radon" || subtle.ConstantTimeCompare([]byte(credentials.Password), []byte(password)) != 1 {
			_ = socks5.WriteUsernamePasswordAuthResponse(conn, socks5.UsernamePasswordAuthResponse{Status: socks5.UsernamePasswordStatusFailure})
			return
		}
		if socks5.WriteUsernamePasswordAuthResponse(conn, socks5.UsernamePasswordAuthResponse{Status: socks5.UsernamePasswordStatusSuccess}) != nil {
			return
		}
	}
	req, err := socks5.ReadRequest(reader)
	if err != nil {
		return
	}
	if req.Command != socks5.CommandConnect {
		_ = socks5.WriteResponse(conn, socks5.Response{ReplyCode: socks5.ReplyCodeUnsupported})
		return
	}
	connect, cancel := context.WithTimeout(ctx, 7*time.Second)
	remote, err := dial(connect, "tcp", req.Destination)
	cancel()
	if err != nil {
		_ = socks5.WriteResponse(conn, socks5.Response{ReplyCode: socks5.ReplyCodeForError(err)})
		return
	}
	defer remote.Close()
	closeRemote := context.AfterFunc(ctx, func() { remote.Close() })
	defer closeRemote()
	if socks5.WriteResponse(conn, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess,
		Bind: M.SocksaddrFromNet(remote.LocalAddr())}) != nil {
		return
	}
	touch := func() { until := time.Now().Add(3 * time.Minute); conn.SetDeadline(until); remote.SetDeadline(until) }
	touch()
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(activityWriter{remote, touch}, reader)
		closeWrite(remote)
	}()
	io.Copy(activityWriter{conn, touch}, remote)
	closeWrite(conn)
	<-done
}

type activityWriter struct {
	w     io.Writer
	touch func()
}

func (a activityWriter) Write(b []byte) (int, error) { a.touch(); return a.w.Write(b) }
func closeWrite(conn net.Conn) {
	if writer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = writer.CloseWrite()
	} else {
		_ = conn.Close()
	}
}

func isPublicTarget(addr netip.Addr) bool { return netpolicy.Public(addr) }

// Resolve inside WARP, filter the answers, and forward the selected IP, not the
// original name. That prevents a second lookup by the remote proxy from changing
// the destination after validation (including public names with private answers).
func publicProxyDial(dial toolsDial, lookup func(context.Context, string) ([]netip.Addr, error)) toolsDial {
	return func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
		addresses := []netip.Addr{target.Addr}
		if target.IsFqdn() {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target.Fqdn), "."))
			if literal, err := netip.ParseAddr(host); err == nil {
				addresses = []netip.Addr{literal}
			} else {
				if !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") ||
					strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".home.arpa") {
					return nil, errors.New("destination is not a public internet host")
				}
				addresses, err = lookup(ctx, host)
				if err != nil {
					return nil, err
				}
			}
		}
		last := errors.New("destination has no public internet address")
		for _, addr := range addresses {
			addr = addr.Unmap()
			if !isPublicTarget(addr) {
				continue
			}
			conn, err := dial(ctx, network, M.Socksaddr{Addr: addr, Port: target.Port})
			if err == nil {
				return conn, nil
			}
			last = err
			if ctx.Err() != nil {
				break
			}
		}
		return nil, last
	}
}

func lanWarpDial(warp warpDialer) toolsDial { return publicProxyDial(warp.DialContext, warp.lookup) }
