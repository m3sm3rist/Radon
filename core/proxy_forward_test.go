//go:build radon_route_test

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestBrowserTCPThroughMultiHop(t *testing.T) {
	for _, protocol := range []string{"ss-2022"} {
		t.Run(protocol, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			uri, serve := echoProxy(t, protocol, "1.1.1.1:443", ctx)
			accepted := make(chan error, 1)
			go func() {
				socket, err := listener.Accept()
				if err != nil {
					accepted <- err
					return
				}
				defer socket.Close()
				deadline, _ := ctx.Deadline()
				socket.SetDeadline(deadline)
				accepted <- serve(socket)
			}()

			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, fd := range pair {
				if err := unix.SetNonblock(fd, true); err != nil {
					t.Fatal(err)
				}
			}
			tun := os.NewFile(uintptr(pair[0]), "proxy-test-tun")
			defer tun.Close()
			app := os.NewFile(uintptr(pair[1]), "proxy-test-app")
			defer app.Close()
			in, out := net.Pipe()
			defer in.Close()
			defer out.Close()
			control := &controlChannel{Conn: in, replies: make(chan string, 8)}
			go control.read(cancel)
			go func() {
				scanner := bufio.NewScanner(out)
				for scanner.Scan() {
					fields := strings.Fields(scanner.Text())
					if fields[0] == "OWNER" {
						if _, err := io.WriteString(out, "ROUTE "+fields[1]+" P\n"); err != nil {
							return
						}
					}
				}
			}()
			router, err := newRouteDevice(ctx, tun, control, routeConfig{WarpIP: "127.0.0.1", Proxy: uri})
			if err != nil {
				t.Fatal(err)
			}
			defer router.release()
			if err := router.activate(); err != nil {
				t.Fatal(err)
			}
			// A test-only in-memory dial override keeps all requests on loopback.
			router.proxy.warp.userspace = func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
			}
			go func() { _, _ = router.Read(make([]byte, androidMTU)) }()

			client := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
			defer client.Close()
			link := channel.New(32, androidMTU, "")
			defer link.Close()
			if err := client.CreateNIC(1, link); err != nil {
				t.Fatal(err.String())
			}
			source := tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{172, 16, 0, 2}), PrefixLen: 32}
			if err := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: source}, stack.AddressProperties{}); err != nil {
				t.Fatal(err.String())
			}
			client.SetRouteTable([]tcpip.Route{{Destination: (tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}).Subnet(), NIC: 1}})
			go testLinkToFile(ctx, link, app)
			go testFileToLink(app, link)

			destination := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), Port: 443}
			socket, err := gonet.DialContextTCP(ctx, client, destination, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			deadline, _ := ctx.Deadline()
			socket.SetDeadline(deadline)
			want := []byte("browser over proxy")
			if _, err := socket.Write(want); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(socket, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("TCP reply %q: %v", got, err)
			}
			if err := <-accepted; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func testLinkToFile(ctx context.Context, link *channel.Endpoint, file *os.File) {
	for {
		packet := link.ReadContext(ctx)
		if packet == nil {
			return
		}
		view := packet.ToView()
		packet.DecRef()
		_, err := file.Write(view.AsSlice())
		view.Release()
		if err != nil {
			return
		}
	}
}

func testFileToLink(file *os.File, link *channel.Endpoint) {
	buf := make([]byte, androidMTU)
	for {
		n, err := file.Read(buf)
		if err != nil {
			return
		}
		packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(buf[:n]))})
		link.InjectInbound(ipv4.ProtocolNumber, packet)
		packet.DecRef()
	}
}

func echoProxy(t *testing.T, protocol, address string, ctx context.Context) (string, func(net.Conn) error) {
	t.Helper()
	if protocol == "socks5" {
		return "socks5://" + address, serveSOCKSEcho
	}
	const method = "2022-blake3-aes-128-gcm"
	serverKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x18}, 16))
	userKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 16))
	server, err := shadowaead_2022.NewMultiServiceWithPassword[int](method, serverKey, 5, proxyEcho{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.UpdateUsersWithPasswords([]int{5}, []string{userKey}); err != nil {
		t.Fatal(err)
	}
	uri := url.URL{Scheme: "ss", Host: address, User: url.UserPassword(method, serverKey+":"+userKey),
		RawQuery: "type=tcp", Fragment: "Shadowsocks-admin"}
	return uri.String(), func(conn net.Conn) error { return server.NewConnection(ctx, conn, M.Metadata{}) }
}

func serveSOCKSEcho(socket net.Conn) error {
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(socket, greeting); err != nil {
		return err
	}
	if _, err := socket.Write([]byte{5, 0}); err != nil {
		return err
	}
	request := make([]byte, 10)
	if _, err := io.ReadFull(socket, request); err != nil {
		return err
	}
	if _, err := socket.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return err
	}
	return echoBrowserTCP(socket)
}

type proxyEcho struct{}

func (proxyEcho) NewError(context.Context, error) {}
func (proxyEcho) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	return errors.New("unexpected UDP")
}
func (proxyEcho) NewConnection(_ context.Context, socket net.Conn, meta M.Metadata) error {
	if meta.Destination.String() != "192.0.2.1:443" {
		return errors.New("unexpected proxy destination")
	}
	return echoBrowserTCP(socket)
}

func echoBrowserTCP(socket net.Conn) error {
	body := make([]byte, len("browser over proxy"))
	if _, err := io.ReadFull(socket, body); err != nil {
		return err
	}
	_, err := socket.Write(body)
	return err
}
