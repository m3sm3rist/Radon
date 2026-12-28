package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"golang.org/x/sys/unix"
)

func runAndroidTunnel(controlPath, accountPath, endpoint, proto, routePath string) error {
	address, err := netip.ParseAddrPort(endpoint)
	if err != nil || !address.Addr().Is4() || !isPublicTarget(address.Addr()) || address.Port() == 0 || (proto != "wg" && proto != "awg" && proto != "masque" && proto != "masque-h2") {
		return errors.New("invalid Android VPN transport or endpoint")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: controlPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	control, err := listener.AcceptUnix()
	if err != nil {
		return err
	}
	defer control.Close()
	if err := verifyAndroidVPNPeer(control); err != nil {
		return err
	}
	listener.Close()
	control.SetReadDeadline(time.Now().Add(5 * time.Second))
	tunFD, outerFD, err := receiveVPNFiles(control)
	if err != nil {
		return err
	}
	defer tunFD.Close()
	defer outerFD.Close()
	control.SetReadDeadline(time.Time{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ipc := &controlChannel{Conn: control, replies: make(chan string, 8), check: make(chan struct{}, 1), tools: make(chan string, 8)}
	go ipc.read(cancel)
	settings, err := readRouteConfig(routePath)
	if err != nil {
		return tunnelFailure(ipc, "ROUTING", err)
	}
	accountData := []byte(settings.Account)
	settings.Account = nil
	if accountPath != "embedded" {
		accountData, err = readPrivateInput(accountPath, 64<<10)
	}
	if err != nil || len(accountData) == 0 || len(accountData) > 64<<10 {
		return tunnelFailure(ipc, "PROFILE", errors.New("invalid profile size"))
	}
	defer clear(accountData)
	// Both MASQUE transports currently receive an IPv4-only profile.
	// A ULA used by the Android builder to capture ::/0 is not a WARP IPv6 address.
	if proto == "masque" || proto == "masque-h2" {
		settings.WarpIPv6 = ""
	}
	routes, err := newRouteDevice(ctx, tunFD, ipc, settings)
	if err != nil {
		return err
	}
	defer routes.release()
	if proto == "masque-h2" {
		if err := connectProtectedTCP(ctx, int(outerFD.Fd()), address); err != nil {
			return tunnelFailure(ipc, "MASQUE_TCP", err)
		}
		tcp, err := net.FileConn(outerFD)
		if err != nil {
			return err
		}
		defer tcp.Close()
		return runMasqueTunnel(ctx, routes, accountData,
			func(ctx context.Context, profile *masqueCredentials) (*connectip.Conn, func(), error) {
				return dialMasqueH2(ctx, tcp, profile.tls)
			})
	}
	socket, err := net.FilePacketConn(outerFD)
	if err != nil {
		return err
	}
	defer socket.Close()
	udp, ok := socket.(*net.UDPConn)
	if !ok {
		return errors.New("expected UDP socket")
	}
	if proto == "masque" {
		return runMasqueTunnel(ctx, routes, accountData,
			func(ctx context.Context, profile *masqueCredentials) (*connectip.Conn, func(), error) {
				return dialMasque(ctx, udp, address, profile.tls)
			})
	}
	return runAWGTunnel(ctx, routes, udp, address, accountData, proto)
}

func verifyAndroidVPNPeer(control *net.UnixConn) error {
	raw, err := control.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		peer, socketErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if socketErr != nil || peer == nil || peer.Uid != uint32(os.Geteuid()) {
		return errors.New("unexpected Android VPN control peer")
	}
	return nil
}

func tunnelFailure(control *controlChannel, stage string, err error) error {
	_ = control.send("ERROR " + stage)
	return err
}

func connectProtectedTCP(ctx context.Context, fd int, endpoint netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	err := unix.Connect(fd, &unix.SockaddrInet4{Port: int(endpoint.Port()), Addr: endpoint.Addr().As4()})
	if err == nil {
		return nil
	}
	if err != unix.EINPROGRESS && err != unix.EINTR {
		return err
	}
	events := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for ctx.Err() == nil {
		n, err := unix.Poll(events, 100)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n != 0 {
			code, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
			if err != nil {
				return err
			}
			if code != 0 {
				return unix.Errno(code)
			}
			return nil
		}
	}
	return ctx.Err()
}

func receiveVPNFiles(control *net.UnixConn) (tunFD, outerFD *os.File, err error) {
	data, ancillary := make([]byte, 1), make([]byte, unix.CmsgSpace(8))
	n, oobn, flags, _, err := control.ReadMsgUnix(data, ancillary)
	if err != nil {
		return nil, nil, err
	}
	messages, err := unix.ParseSocketControlMessage(ancillary[:oobn])
	if err != nil {
		return nil, nil, err
	}
	var files []int
	for _, msg := range messages {
		if fds, err := unix.ParseUnixRights(&msg); err == nil {
			files = append(files, fds...)
		}
	}
	if n != 1 || data[0] != 1 || flags&unix.MSG_CTRUNC != 0 || len(files) != 2 {
		for _, fd := range files {
			unix.Close(fd)
		}
		return nil, nil, errors.New("VPN descriptors missing")
	}
	unix.CloseOnExec(files[0])
	unix.CloseOnExec(files[1])
	if err := unix.SetNonblock(files[0], true); err != nil {
		for _, fd := range files {
			unix.Close(fd)
		}
		return nil, nil, err
	}
	return os.NewFile(uintptr(files[0]), "radon-tun"), os.NewFile(uintptr(files[1]), "radon-outer"), nil
}

func runMasqueTunnel(ctx context.Context, iface *routeDevice, accountData []byte,
	dial func(context.Context, *masqueCredentials) (*connectip.Conn, func(), error),
) error {
	profile, err := parseMasqueCredentials(accountData)
	if err != nil {
		return tunnelFailure(iface.control, "PROFILE", err)
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	timeout := time.AfterFunc(6*time.Second, cancel)
	_ = iface.control.send("NOTE MASQUE_DIAL")
	tunnel, cleanup, err := dial(dialCtx, profile)
	if err != nil {
		timeout.Stop()
		return tunnelFailure(iface.control, "MASQUE_CONNECT", err)
	}
	defer cleanup()
	_ = iface.control.send("NOTE MASQUE_DATA")
	err = verifyMasqueData(dialCtx, tunnel, profile.ip)
	if !timeout.Stop() {
		return tunnelFailure(iface.control, "MASQUE_DATA", context.DeadlineExceeded)
	}
	if err != nil {
		return tunnelFailure(iface.control, "MASQUE_DATA", err)
	}
	done := make(chan error, 2)
	go func() {
		packet := make([]byte, 65535)
		for {
			n, err := iface.Read(packet)
			if err != nil {
				done <- err
				return
			}
			if n == 0 || packet[0]>>4 != 4 {
				continue
			}
			icmp, err := tunnel.WritePacket(packet[:n])
			if err != nil {
				done <- err
				return
			}
			if len(icmp) != 0 {
				if _, err := iface.Write(icmp); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	go func() {
		packet := make([]byte, 65535)
		for {
			n, err := tunnel.ReadPacket(packet, true)
			if err != nil {
				done <- err
				return
			}
			if n == 0 || packet[0]>>4 != 4 {
				continue
			}
			if _, err := iface.Write(packet[:n]); err != nil {
				done <- err
				return
			}
		}
	}()
	if err := iface.ready(); err != nil {
		return err
	}

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return nil
	}
}

func runAWGTunnel(ctx context.Context, iface *routeDevice, udp *net.UDPConn, endpoint netip.AddrPort, data []byte, proto string) error {
	var profile account
	if err := json.Unmarshal(data, &profile); err != nil {
		return tunnelFailure(iface.control, "PROFILE", err)
	}
	private, peer, err := profile.keys()
	if err != nil {
		return tunnelFailure(iface.control, "PROFILE", err)
	}
	tunDevice := &androidTUN{file: iface, events: make(chan tun.Event)}
	dev := device.NewDevice(tunDevice, &singleSocketBind{udp: udp, endpoint: &conn.StdNetEndpoint{AddrPort: endpoint}},
		device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	config := fmt.Sprintf("private_key=%x\n", private[:])
	if proto == "awg" {
		config += presetProfile(proto, iface.config.AWGPreset).obfuscationConfig()
	}
	keepalive := 25
	if iface.config.Adaptive && (iface.config.Keepalive == 15 || iface.config.Keepalive == 20) {
		keepalive = iface.config.Keepalive
	}
	config += fmt.Sprintf("public_key=%x\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=%d\n", peer[:], endpoint, keepalive)
	if profile.IPv6 != "" {
		config += "allowed_ip=::/0\n"
	}
	if err := dev.IpcSet(config); err != nil {
		return tunnelFailure(iface.control, "WG_SETUP", err)
	}
	if err := dev.Up(); err != nil {
		return tunnelFailure(iface.control, "WG_SETUP", err)
	}
	_ = iface.control.send("NOTE WG_HANDSHAKE")

	ticker := time.NewTicker(180 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(9 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timeout.C:
			return tunnelFailure(iface.control, "WG_HANDSHAKE", errors.New("WARP handshake timed out"))
		case <-ticker.C:
			status, err := dev.IpcGet()
			if err != nil {
				return err
			}
			for line := range strings.SplitSeq(status, "\n") {
				value, found := strings.CutPrefix(line, "last_handshake_time_sec=")
				if found && value != "0" {
					if err := iface.ready(); err != nil {
						return err
					}
					<-ctx.Done()
					return nil
				}
			}
		}
	}
}

type androidTUN struct {
	file   *routeDevice
	events chan tun.Event
}

func (t *androidTUN) File() *os.File           { return t.file.File }
func (t *androidTUN) MTU() (int, error)        { return t.file.config.mtu(), nil }
func (t *androidTUN) Name() (string, error)    { return "radon", nil }
func (t *androidTUN) Events() <-chan tun.Event { return t.events }
func (t *androidTUN) BatchSize() int           { return 1 }
func (t *androidTUN) Close() error {
	close(t.events)
	close(t.file.stopRead)
	return t.file.Close()
}
func (t *androidTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.file.Read(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}
func (t *androidTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, packet := range bufs {
		if _, err := t.file.Write(packet[offset:]); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

type singleSocketBind struct {
	udp      *net.UDPConn
	endpoint *conn.StdNetEndpoint
	opened   bool
}

func (b *singleSocketBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.opened {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.opened = true
	return []conn.ReceiveFunc{b.receive}, uint16(b.udp.LocalAddr().(*net.UDPAddr).Port), nil
}
func (b *singleSocketBind) Close() error {
	// The device calls Close before its first Open as part of BindUpdate.
	if !b.opened {
		return nil
	}
	return b.udp.Close()
}
func (*singleSocketBind) BatchSize() int       { return 1 }
func (*singleSocketBind) SetMark(uint32) error { return nil }
func (b *singleSocketBind) ParseEndpoint(value string) (conn.Endpoint, error) {
	if value != b.endpoint.DstToString() {
		return nil, conn.ErrWrongEndpointType
	}
	return &conn.StdNetEndpoint{AddrPort: b.endpoint.AddrPort}, nil
}
func (b *singleSocketBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	if endpoint.DstToString() != b.endpoint.DstToString() {
		return conn.ErrWrongEndpointType
	}
	for _, packet := range bufs {
		if _, err := b.udp.WriteToUDPAddrPort(packet, b.endpoint.AddrPort); err != nil {
			return err
		}
	}
	return nil
}
func (b *singleSocketBind) receive(bufs [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
	for {
		n, address, err := b.udp.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		if address == b.endpoint.AddrPort {
			sizes[0] = n
			endpoints[0] = &conn.StdNetEndpoint{AddrPort: address}
			return 1, nil
		}
	}
}
