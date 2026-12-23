//go:build darwin

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"

	"golang.org/x/net/proxy"
)

type testPackets struct {
	ctx context.Context
	in  <-chan []byte
	out chan<- []byte
}

func (p testPackets) ReadPacket(buffer []byte, _ bool) (int, error) {
	select {
	case data := <-p.in:
		return copy(buffer, data), nil
	case <-p.ctx.Done():
		return 0, p.ctx.Err()
	}
}

func (p testPackets) WritePacket(packet []byte) ([]byte, error) {
	select {
	case p.out <- append([]byte(nil), packet...):
		return nil, nil
	case <-p.ctx.Done():
		return nil, p.ctx.Err()
	}
}

func TestMacMasqueStackCarriesHTTPThroughSOCKS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	up, down := make(chan []byte, 128), make(chan []byte, 128)
	serverIP := netip.MustParseAddr("1.1.1.1")
	server, stack, err := netstack.CreateNetTUN([]netip.Addr{serverIP}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		packet := make([]byte, 65535)
		sizes := []int{0}
		link := testPackets{ctx: ctx, out: down}
		for {
			_, err := server.Read([][]byte{packet}, sizes, 0)
			if err != nil {
				return
			}
			if _, err := link.WritePacket(packet[:sizes[0]]); err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case packet := <-up:
				_, _ = server.Write([][]byte{packet}, 0)
			case <-ctx.Done():
				return
			}
		}
	}()
	address := netip.AddrPortFrom(serverIP, 8080)
	web, err := stack.ListenTCPAddrPort(address)
	if err != nil {
		t.Fatal(err)
	}
	content := strings.Repeat("WARP packet stack\n", 4096)
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, content)
	})}
	defer httpServer.Close()
	go func() { _ = httpServer.Serve(web) }()

	link := testPackets{ctx: ctx, in: down, out: up}
	var stats macTraffic
	warp, stop, err := macPacketStack(link, netip.MustParseAddr("172.16.0.2"), serverIP, &stats, cancel, cancel)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	const password = "test-password-for-mac-stack"
	go serveLANProxy(ctx, local, netip.MustParsePrefix("127.0.0.1/32"), password, lanWarpDial(warp))
	dialer, err := proxy.SOCKS5("tcp", local.Addr().String(), &proxy.Auth{User: "radon", Password: password}, nil)
	if err != nil {
		t.Fatal(err)
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		t.Fatal(errors.New("SOCKS5 dialer missing context support"))
	}
	transport := &http.Transport{DialContext: contextDialer.DialContext}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != content || stats.down.Load() < uint64(len(content)) || stats.up.Load() == 0 {
		t.Fatalf("SOCKS5 transfer: received %d bytes, error %v", len(body), err)
	}
}

func TestEmptyPasswordDisablesListener(t *testing.T) {
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveLANProxy(context.Background(), local, netip.MustParsePrefix("127.0.0.1/32"), "", nil)
	if _, err := local.Accept(); err == nil {
		t.Fatal("empty password accepted")
	}
}
