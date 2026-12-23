//go:build radon_route_test

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

func TestAppRoutesKeepProxyPacketsOutOfDirectWarp(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range pair {
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	vpn := os.NewFile(uintptr(pair[0]), "test-tun")
	defer vpn.Close()
	device := os.NewFile(uintptr(pair[1]), "test-app")
	defer device.Close()
	in, out := net.Pipe()
	defer in.Close()
	defer out.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	control := &controlChannel{Conn: in, replies: make(chan string, 8)}
	go control.read(cancel)
	go func() {
		s := bufio.NewScanner(out)
		decisions := map[string]string{"10001": "P", "10002": "X", "10003": "W"}
		for s.Scan() {
			fields := strings.Fields(s.Text())
			_, port, _ := net.SplitHostPort(fields[3])
			if _, err := io.WriteString(out, "ROUTE "+fields[1]+" "+decisions[port]+"\n"); err != nil {
				return
			}
		}
	}()
	router, err := newRouteDevice(ctx, vpn, control, routeConfig{WarpIP: "127.0.0.1", Proxy: "ss://aes-128-gcm:fixture@test.example:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer router.release()
	if err := router.activate(); err != nil {
		t.Fatal(err)
	}

	// All three packets enter one TUN. Only the packet explicitly assigned to
	// ordinary WARP is delivered to the WARP transport.
	for port := range uint16(3) {
		probe := testUDP(port + 10001)
		if _, err := device.Write(probe); err != nil {
			t.Fatal(err)
		}
	}
	packet := make([]byte, 1280)
	vpn.SetReadDeadline(time.Now().Add(time.Second))
	n, err := router.Read(packet)
	if err != nil {
		t.Fatal(err)
	}
	flow, ok := packetFlow(packet[:n])
	if !ok || flow.source.Port() != 10003 {
		t.Fatalf("unexpected packet delivered directly to WARP: %v", flow)
	}
}

func testUDP(port uint16) []byte {
	packet := make([]byte, 29)
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:20], []byte{172, 16, 0, 2, 192, 0, 2, 1})
	binary.BigEndian.PutUint16(packet[20:], port)
	binary.BigEndian.PutUint16(packet[22:], 443)
	binary.BigEndian.PutUint16(packet[24:], 9)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i:]))
	}
	binary.BigEndian.PutUint16(packet[10:], ^uint16(sum&0xffff+sum>>16))
	return packet
}

func TestRouteSetupFailureIsReportedAfterWarp(t *testing.T) {
	in, out := net.Pipe()
	defer in.Close()
	defer out.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &controlChannel{Conn: in}
	routes, err := newRouteDevice(ctx, nil, control, routeConfig{WarpIP: "172.16.0.2", Proxy: "invalid://example.com:443"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- routes.ready() }()
	out.SetReadDeadline(time.Now().Add(time.Second))
	reader := bufio.NewReader(out)
	for _, expected := range []string{"WARP\n", "ERROR ROUTING\n"} {
		line, err := reader.ReadString('\n')
		if err != nil || line != expected {
			t.Fatalf("got %q, want %q: %v", line, expected, err)
		}
	}
	if err := <-done; err == nil {
		t.Fatal("accepted an invalid proxy profile")
	}
}

func TestOuterSocketRegistersBeforeDial(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	router := &routeDevice{}
	source := netip.MustParseAddr("127.0.0.1")
	outer := warpDialer{ip: source, register: router.registerSocket}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	socket, err := outer.DialContext(ctx, "tcp", M.ParseSocksaddr(listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	local := socket.LocalAddr().(*net.TCPAddr).AddrPort()
	target := socket.RemoteAddr().(*net.TCPAddr).AddrPort()
	key := flowKey{protocol: 6, source: local, target: target}
	_, registered := router.socketRoutes.Load(key)
	socket.Close()
	if !registered {
		t.Fatal("missing WARP route for the proxy socket")
	}
	if _, leaked := router.socketRoutes.Load(key); leaked {
		t.Fatal("closed proxy socket retained its route")
	}
}

func TestAdaptiveCheckDoesNotConsumeRouteReplies(t *testing.T) {
	in, out := net.Pipe()
	defer in.Close()
	defer out.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	control := &controlChannel{Conn: in, check: make(chan struct{}, 1), replies: make(chan string, 1)}
	go control.read(cancel)
	if _, err := io.WriteString(out, "CHECK\nCHECK\nROUTE 1 P\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-control.check:
	case <-ctx.Done():
		t.Fatal("health check was lost in the route control channel")
	}
	select {
	case line := <-control.replies:
		if line != "ROUTE 1 P" {
			t.Fatalf("wrong route response: %q", line)
		}
	case <-ctx.Done():
		t.Fatal("health check blocked a route response")
	}
}

func TestTransportPolicy(t *testing.T) {
	// Validate standard, unfragmented UDP over IPv6 with hop-by-hop options.
	v6 := make([]byte, 56)
	v6[0] = 0x60
	v6[5] = 16
	v6[40] = 17
	v6[51] = 53
	v6[53] = 8
	key, ok := packetFlow(v6)
	if !ok || key.target.Port() != 53 {
		t.Fatal("UDP tuple lost")
	}
	for _, tc := range []struct {
		name string
		b    []byte
	}{{"short IPv6 option", v6[:41]}, {"truncated UDP", v6[:50]}} {
		if _, ok := packetFlow(tc.b); ok {
			t.Fatal(tc.name)
		}
	}
	v4 := testUDP(5001)
	v4[6] = 0x20
	if _, ok := packetFlow(v4); ok {
		t.Fatal("fragment classified as standalone UDP")
	}
}
func TestDNSRoutingSeparation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := newRouteDevice(ctx, nil, nil, routeConfig{WarpIP: "172.16.0.2", DNSIP: "9.9.9.9", DNSHost: "dns.quad9.net", Proxy: "ss://aes-128-gcm:fixture@proxy.example:443"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.release()
	if err = r.activate(); err != nil {
		t.Fatal(err)
	}
	if r.dns.warp.userspace == nil || r.bootstrap == nil || r.proxy.warp.selectedDNS != r.bootstrap || r.bootstrap.warp.userspace != nil || cap(r.udpSlots) != 128 {
		t.Fatal("incorrect bootstrap/second hop routing or UDP budget")
	}
}
