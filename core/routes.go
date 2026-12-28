//go:build android || radon_route_test

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const androidMTU = 1280

type routeConfig struct {
	Account   json.RawMessage `json:"account"`
	WarpIP    string          `json:"warp_ip"`
	WarpIPv6  string          `json:"warp_ipv6"`
	DNSHost   string          `json:"dns_host"`
	DNSIP     string          `json:"dns_ip"`
	Proxy     string          `json:"proxy"`
	AWGPreset string          `json:"awg_preset"`
	MTU       int             `json:"mtu"`
	Keepalive int             `json:"keepalive"`
	MSSBudget int             `json:"mss_budget"`
	Adaptive  bool            `json:"adaptive_engine"`
}

func (c routeConfig) mtu() int {
	if c.MTU == 0 {
		return androidMTU
	}
	return c.MTU
}

type controlChannel struct {
	net.Conn
	mu      sync.Mutex
	replies chan string
	check   chan struct{}
	tools   chan string
	next    uint64
}

func (c *controlChannel) send(message string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err := io.WriteString(c.Conn, message+"\n")
	return err
}

func (c *controlChannel) read(cancel context.CancelFunc) {
	defer cancel()
	reader := bufio.NewScanner(c)
	for reader.Scan() {
		line := reader.Text()
		if line == "CHECK" {
			select {
			case c.check <- struct{}{}:
			default:
			}
			continue
		}
		if strings.HasPrefix(line, "EXIT ") || strings.HasPrefix(line, "LAN_") {
			select {
			case c.tools <- line:
			default:
			}
			continue
		}
		select {
		case c.replies <- line:
		default:
		}
	}
}

type flowKey struct {
	protocol       byte
	source, target netip.AddrPort
}

type flowRoute struct {
	decision byte
	expires  time.Time
}

type routeDevice struct {
	*os.File
	ctx              context.Context
	control          *controlChannel
	stack            *stack.Stack
	link             *channel.Endpoint
	config           routeConfig
	activated        chan struct{}
	stopRead         chan struct{}
	socketRoutes     sync.Map
	dns              *encryptedDNS
	bootstrap        *encryptedDNS
	udpSlots         chan struct{}
	proxy            *egress
	flows            map[flowKey]flowRoute
	upload, download atomic.Uint64
}

func newRouteDevice(ctx context.Context, file *os.File, control *controlChannel, config routeConfig) (*routeDevice, error) {
	r := &routeDevice{File: file, ctx: ctx, control: control, config: config, flows: make(map[flowKey]flowRoute),
		stopRead: make(chan struct{}), udpSlots: make(chan struct{}, 128)}
	if config.DNSHost != "" || config.Proxy != "" {
		r.activated = make(chan struct{})
	}
	return r, nil
}

func (r *routeDevice) activate() error {
	if r.activated == nil {
		return nil
	}
	config := r.config
	ip, err := netip.ParseAddr(config.WarpIP)
	if err != nil || !ip.Is4() {
		return errors.New("invalid IPv4 WARP address")
	}
	dnsIP, _ := netip.ParseAddr(config.DNSIP)
	localIPv6, _ := netip.ParseAddr(config.WarpIPv6)
	if config.DNSIP != "" && !isPublicTarget(dnsIP) {
		return errors.New("invalid DNS bootstrap address")
	}
	outer := warpDialer{ip: ip, ipv6: localIPv6, register: r.registerSocket, resolver: dnsIP}
	if config.DNSHost != "" {
		// Bootstrap never uses the second hop (which may itself require a DNS lookup).
		r.bootstrap = &encryptedDNS{host: config.DNSHost, ip: dnsIP, warp: outer}
		outer.selectedDNS = r.bootstrap
	}
	r.dns = &encryptedDNS{host: config.DNSHost, ip: dnsIP, warp: outer}
	if config.Proxy != "" {
		r.proxy, err = parseEgress(config.Proxy, outer)
		if err != nil {
			return err
		}
		// Android can coalesce lookups across UIDs. Route all captured DNS over the
		// second hop while Multi-Hop is enabled; never retry over a direct socket.
		r.dns.warp.userspace = r.proxy.dial
	}
	r.link = channel.New(256, uint32(config.mtu()), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	r.stack = s
	if err := s.CreateNIC(1, r.link); err != nil {
		return errors.New(err.String())
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		return errors.New(err.String())
	}
	if err := s.SetSpoofing(1, true); err != nil {
		return errors.New(err.String())
	}
	s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom16([16]byte{}), PrefixLen: 0}.Subnet(), NIC: 1}})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 256, r.forwardTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, r.forwardUDP).HandlePacket)
	go r.writePackets()
	close(r.activated)
	return nil
}

func (r *routeDevice) release() {
	for _, d := range []*encryptedDNS{r.dns, r.bootstrap} {
		if d != nil {
			if tr := d.transport.Load(); tr != nil {
				tr.CloseIdleConnections()
			}
		}
	}
	if r.stack != nil {
		r.stack.Close()
		r.link.Close()
	}
}

func (r *routeDevice) ready() error {
	if !r.config.Adaptive {
		if err := r.control.send("WARP"); err != nil {
			return err
		}
	}
	if err := r.activate(); err != nil {
		r.control.send("ERROR ROUTING")
		return err
	}
	if r.config.Adaptive {
		ip, _ := netip.ParseAddr(r.config.WarpIP)
		if !checkWarp(r.ctx, warpDialer{ip: ip, register: r.registerSocket}) {
			r.control.send("ERROR WARP_DATA")
			return errors.New("WARP data path unavailable")
		}
		if err := r.control.send("WARP"); err != nil {
			return err
		}
	}
	if r.proxy != nil {
		_ = r.control.send("NOTE PROXY_CHECK")
		ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
		err := r.proxy.verify(ctx)
		cancel()
		if err != nil {
			if !r.config.Adaptive {
				r.control.send("ERROR " + proxyFailureStage(err))
				return err
			}
			if err := r.control.send("HEALTH " + proxyFailureStage(err)); err != nil {
				return err
			}
		} else if err := r.control.send("PROXY"); err != nil {
			return err
		}
	}
	if err := r.control.send("READY"); err != nil {
		return err
	}
	if r.config.Adaptive {
		go r.monitorHealth()
	}
	ip, _ := netip.ParseAddr(r.config.WarpIP)
	ipv6, _ := netip.ParseAddr(r.config.WarpIPv6)
	resolver, _ := netip.ParseAddr(r.config.DNSIP)
	go r.serveTools(warpDialer{ip: ip, ipv6: ipv6, resolver: resolver, selectedDNS: r.bootstrap, register: r.registerSocket})
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				if r.control.send(fmt.Sprintf("STATS %d %d", r.download.Load(), r.upload.Load())) != nil {
					return
				}
			}
		}
	}()
	return nil
}

func (r *routeDevice) Read(packet []byte) (int, error) {
	if r.activated != nil {
		select {
		case <-r.activated:
		case <-r.ctx.Done():
			return 0, io.EOF
		case <-r.stopRead:
			return 0, io.EOF
		}
	}
	for {
		n, err := r.File.Read(packet)
		if err != nil {
			return 0, err
		}
		r.upload.Add(uint64(n))
		if n > 0 && packet[0]>>4 == 6 && r.config.WarpIPv6 == "" {
			// Drop IPv6 traffic on IPv4-only tunnels (e.g. MASQUE) instead of letting it leak.
			continue
		}
		if r.config.MSSBudget != 0 {
			clampTCPMSS(packet[:n], r.config.MSSBudget)
		}
		if r.stack == nil {
			return n, nil
		}
		key, ok := packetFlow(packet[:n])
		if !ok {
			// Only recognizable ICMP may pass without a transport tuple. Fragments,
			// malformed packets and unsupported extension chains are never sent direct.
			if r.proxy == nil && ((n >= 20 && packet[0]>>4 == 4 && packet[9] == 1 && binary.BigEndian.Uint16(packet[6:8])&0x3fff == 0) || (n >= 40 && packet[0]>>4 == 6 && packet[6] == 58)) {
				return n, nil
			}
			continue
		}
		if r.dns.host != "" && key.target.Addr().String() == encryptedDNSAddress && key.target.Port() == 53 {
			r.inject(packet[:n])
			continue
		}
		if r.proxy == nil {
			return n, nil
		}
		if _, own := r.socketRoutes.Load(key); own {
			return n, nil
		}
		switch r.classify(key) {
		case 'W':
			return n, nil
		case 'P':
			r.inject(packet[:n])
		}
	}
}

func (r *routeDevice) Write(packet []byte) (int, error) {
	if r.config.MSSBudget != 0 {
		clampTCPMSS(packet, r.config.MSSBudget)
	}
	n, err := r.File.Write(packet)
	r.download.Add(uint64(n))
	return n, err
}

func (r *routeDevice) inject(packet []byte) {
	protocol := ipv4.ProtocolNumber
	if packet[0]>>4 == 6 {
		protocol = ipv6.ProtocolNumber
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), packet...))})
	r.link.InjectInbound(protocol, p)
	p.DecRef()
}

func (r *routeDevice) writePackets() {
	for {
		packet := r.link.ReadContext(r.ctx)
		if packet == nil {
			return
		}
		view := packet.ToView()
		packet.DecRef()
		_, err := r.Write(view.AsSlice())
		view.Release()
		if err != nil {
			return
		}
	}
}

// Reserve a source port before the first packet, so Radon's own proxy and DNS
// sockets can always use the WARP hop even when Android has no UID for a SYN.
func (r *routeDevice) registerSocket(raw syscall.RawConn, network, address string, source netip.Addr) (func(), error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	protocol := byte(6)
	if strings.HasPrefix(network, "udp") {
		protocol = 17
	}
	var key flowKey
	var bindErr error
	if err := raw.Control(func(fd uintptr) {
		var local unix.Sockaddr
		if source.Is4() {
			local = &unix.SockaddrInet4{Addr: source.As4()}
		} else {
			local = &unix.SockaddrInet6{Addr: source.As16()}
		}
		bindErr = unix.Bind(int(fd), local)
		if bindErr != nil {
			return
		}
		bound, err := unix.Getsockname(int(fd))
		if err != nil {
			bindErr = err
			return
		}
		var port int
		switch socket := bound.(type) {
		case *unix.SockaddrInet4:
			port = socket.Port
		case *unix.SockaddrInet6:
			port = socket.Port
		default:
			bindErr = errors.New("invalid WARP socket family")
			return
		}
		key = flowKey{protocol, netip.AddrPortFrom(source, uint16(port)), target}
		r.socketRoutes.Store(key, struct{}{})
	}); err != nil {
		return nil, err
	}
	if bindErr != nil {
		return nil, bindErr
	}
	return func() { r.socketRoutes.Delete(key) }, nil
}

func (r *routeDevice) classify(key flowKey) byte {
	now := time.Now()
	if route, ok := r.flows[key]; ok && now.Before(route.expires) {
		return route.decision
	}
	if len(r.flows) >= 4096 {
		for k, v := range r.flows {
			if now.After(v.expires) {
				delete(r.flows, k)
			}
		}
		if len(r.flows) >= 4096 {
			clear(r.flows)
		}
	}
	c := r.control
	c.next++
	id := strconv.FormatUint(c.next, 10)
	if c.send(fmt.Sprintf("OWNER %s %d %s %s", id, key.protocol, key.source, key.target)) != nil {
		return 0
	}
	timer := time.NewTimer(120 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return 0
		case <-timer.C:
			return 0
		case reply := <-c.replies:
			prefix := "ROUTE " + id + " "
			if len(reply) != len(prefix)+1 || !strings.HasPrefix(reply, prefix) {
				continue
			}
			decision := reply[len(prefix)]
			if decision == 'P' || decision == 'W' {
				r.flows[key] = flowRoute{decision, now.Add(time.Minute)}
			}
			return decision
		}
	}
}

func packetFlow(packet []byte) (flowKey, bool) {
	var src, dst netip.Addr
	var protocol byte
	var offset int
	if len(packet) == 0 {
		return flowKey{}, false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return flowKey{}, false
		}
		src, dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		protocol, offset = packet[9], int(packet[0]&15)*4
		if offset < 20 {
			return flowKey{}, false
		}
	case 6:
		if len(packet) < 40 {
			return flowKey{}, false
		}
		src, dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		protocol, offset = packet[6], 40
		for depth := 0; protocol == 0 || protocol == 60 || protocol == 43 || protocol == 51; depth++ {
			if depth >= 8 || len(packet) < offset+2 {
				return flowKey{}, false
			}
			size := (int(packet[offset+1]) + 1) * 8
			if protocol == 51 {
				size = (int(packet[offset+1]) + 2) * 4
			}
			if offset+size > len(packet) {
				return flowKey{}, false
			}
			protocol, offset = packet[offset], offset+size
		}
	default:
		return flowKey{}, false
	}
	if (protocol != 6 && protocol != 17) || len(packet) < offset+4 {
		return flowKey{}, false
	}
	return flowKey{protocol, netip.AddrPortFrom(src, binary.BigEndian.Uint16(packet[offset:])),
		netip.AddrPortFrom(dst, binary.BigEndian.Uint16(packet[offset+2:]))}, true
}

func (r *routeDevice) forwardTCP(request *tcp.ForwarderRequest) {
	// Complete releases the SYN segment that stores the original destination.
	target := request.ID()
	var waiting waiter.Queue
	ep, err := request.CreateEndpoint(&waiting)
	request.Complete(err != nil)
	if err != nil {
		return
	}
	conn := gonet.NewTCPConn(&waiting, ep)
	go r.relay(conn, "tcp", target)
}

func (r *routeDevice) forwardUDP(request *udp.ForwarderRequest) bool {
	select {
	case r.udpSlots <- struct{}{}:
	default:
		return false
	}
	var waiting waiter.Queue
	ep, err := request.CreateEndpoint(&waiting)
	if err != nil {
		<-r.udpSlots
		return false
	}
	conn := gonet.NewUDPConn(&waiting, ep)
	id := request.ID()
	go func() { defer func() { <-r.udpSlots }(); r.relay(conn, "udp", id) }()
	return true
}

func (r *routeDevice) relay(local net.Conn, network string, target stack.TransportEndpointID) {
	defer local.Close()
	destination := M.ParseSocksaddr(net.JoinHostPort(target.LocalAddress.String(), strconv.Itoa(int(target.LocalPort))))
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if destination.Addr.String() == encryptedDNSAddress && destination.Port == 53 && r.dns.host != "" {
		r.serveDNS(local, network)
		return
	}
	if r.proxy == nil {
		return
	}
	remote, err := r.proxy.dial(ctx, network, destination)
	if err != nil {
		return
	}
	defer remote.Close()
	cancel()
	remote.SetDeadline(time.Time{})
	stop := context.AfterFunc(r.ctx, func() { local.Close(); remote.Close() })
	defer stop()
	if network == "udp" {
		done := make(chan struct{})
		go func() { defer close(done); relayDatagrams(local, remote) }()
		relayDatagrams(remote, local)
		local.Close()
		<-done
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(remote, local)
		if writer, ok := remote.(interface{ CloseWrite() error }); ok {
			writer.CloseWrite()
		} else {
			remote.Close()
		}
	}()
	io.Copy(local, remote)
	local.Close()
	<-done
}

var udpBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

func relayDatagrams(to, from net.Conn) {
	b := udpBuffers.Get().(*[65535]byte)
	defer udpBuffers.Put(b)
	data := b[:]
	for {
		from.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := from.Read(data)
		if err != nil {
			return
		}
		to.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := to.Write(data[:n]); err != nil {
			return
		}
	}
}

func (r *routeDevice) serveDNS(local net.Conn, network string) {
	response := make([]byte, 65535)
	for {
		local.SetReadDeadline(time.Now().Add(20 * time.Second))
		var query []byte
		var err error
		if network == "tcp" {
			query, err = readDNSFrame(local)
		} else {
			n, readErr := local.Read(response)
			query, err = response[:n], readErr
		}
		if err != nil || len(query) < 12 {
			return
		}
		ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
		reply, err := r.dns.resolve(ctx, query)
		if err == nil {
			if network == "tcp" {
				reply = append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)
			}
			deadline, _ := ctx.Deadline()
			local.SetWriteDeadline(deadline)
			_, err = local.Write(reply)
		}
		cancel()
		if err != nil {
			return
		}
	}
}

func readRouteConfig(path string) (routeConfig, error) {
	var settings routeConfig
	if path == "" {
		return settings, nil
	}
	data, err := readPrivateInput(path, 256<<10)
	if err != nil {
		return settings, err
	}
	err = json.Unmarshal(data, &settings)
	clear(data)
	return settings, err
}
