package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type egress struct {
	server M.Socksaddr
	ss     shadowsocks.Method
	vless  *vless.Client
	tls    *tls.Config
	xudp   bool
	warp   warpDialer
}

// Every outer socket uses the address assigned to Radon's VPN interface.
type warpDialer struct {
	userspace   toolsDial
	ip, ipv6    netip.Addr
	resolver    netip.Addr
	selectedDNS *encryptedDNS
	register    func(syscall.RawConn, string, string, netip.Addr) (func(), error)
}

func (w warpDialer) DialContext(ctx context.Context, network string, addr M.Socksaddr) (net.Conn, error) {
	if w.userspace != nil {
		return w.userspace(ctx, network, addr)
	}
	if addr.IsFqdn() {
		addresses, err := w.lookup(ctx, addr.Fqdn)
		if err != nil {
			return nil, err
		}
		for _, ip := range addresses {
			if !ip.Is4() && !w.ipv6.IsValid() {
				continue
			}
			conn, dialErr := w.DialContext(ctx, network, M.Socksaddr{Addr: ip, Port: addr.Port})
			if dialErr == nil {
				return conn, nil
			}
			err = dialErr
		}
		if err == nil {
			err = errors.New("proxy has no address usable by WARP")
		}
		return nil, err
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	dial := func(source netip.Addr, family string) (net.Conn, error) {
		if !source.IsValid() {
			return nil, errors.New("WARP has no address for this IP family")
		}
		if w.register != nil {
			var release func()
			dialer.ControlContext = func(_ context.Context, network, address string, raw syscall.RawConn) error {
				if release != nil {
					release()
				}
				var err error
				release, err = w.register(raw, network, address, source)
				return err
			}
			conn, err := dialer.DialContext(ctx, network+family, addr.String())
			if release == nil {
				return conn, err
			}
			if err != nil {
				release()
				return nil, err
			}
			return &registeredConn{Conn: conn, release: release}, nil
		}
		ip := net.IP(source.AsSlice())
		if network == "udp" {
			dialer.LocalAddr = &net.UDPAddr{IP: ip}
		} else {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
		return dialer.DialContext(ctx, network+family, addr.String())
	}
	var conn net.Conn
	var err error
	if addr.IsIPv6() {
		conn, err = dial(w.ipv6, "6")
	} else {
		conn, err = dial(w.ip, "4")

	}
	if err == nil && network != "udp" {
		if deadline, ok := ctx.Deadline(); ok {
			conn.SetDeadline(deadline)
		}
	}
	return conn, err
}

func (w warpDialer) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if w.selectedDNS != nil {
		return lookupDNSOverHTTPS(ctx, host, w.selectedDNS, w.ipv6.IsValid())
	}
	server := w.resolver
	if !server.IsValid() {
		server = netip.MustParseAddr("1.1.1.1")
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return w.DialContext(ctx, strings.TrimRight(network, "46"), M.Socksaddr{Addr: server, Port: 53})
	}}
	budget, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	family := "ip4"
	if w.ipv6.IsValid() {
		family = "ip"
	}
	addresses, err := resolver.LookupNetIP(budget, family, host)
	cancel()
	if len(addresses) > 0 {
		return addresses, nil
	}
	// Both the ordinary lookup and the HTTPS fallback are bound to WARP.
	addresses, fallbackErr := w.lookupHTTPS(ctx, host)
	if fallbackErr == nil && len(addresses) > 0 {
		return addresses, nil
	}
	if err == nil {
		err = fallbackErr
	}
	return nil, &proxyProbeError{stage: "PROXY_DNS", cause: err}
}

type registeredConn struct {
	net.Conn
	release func()
	closed  sync.Once
}

func (c *registeredConn) Close() error {
	err := c.Conn.Close()
	c.closed.Do(c.release)
	return err
}

func (c *registeredConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}

func (w warpDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("egress requires a destination")
}

func parseEgress(raw string, warp warpDialer) (*egress, error) {
	invalid := errors.New("Некорректная ссылка прокси")
	raw = strings.TrimSpace(raw)
	if full, ok := strings.CutPrefix(raw, "ss://"); ok {
		credentials, suffix, _ := strings.Cut(full, "#")
		if !strings.ContainsAny(credentials, "@?") {
			decoded, ok := decodeProxyBase64(credentials)
			if !ok {
				return nil, invalid
			}
			last := strings.LastIndexByte(decoded, '@')
			if last < 0 {
				return nil, invalid
			}
			method, password, found := strings.Cut(decoded[:last], ":")
			if !found {
				return nil, invalid
			}
			raw = (&url.URL{Scheme: "ss", Host: decoded[last+1:], User: url.UserPassword(method, password), Fragment: suffix}).String()
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return nil, invalid
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || u.Hostname() == "" {
		return nil, invalid
	}
	p := &egress{warp: warp, server: M.ParseSocksaddr(u.Host)}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, e := netip.ParseAddr(host); e == nil {
		if !isPublicTarget(ip) {
			return nil, invalid
		}
	} else if !validTelegramDomain(host) || strings.Trim(host, ".0123456789") == "" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".home.arpa") {
		return nil, invalid
	}
	q := u.Query()
	user, password := "", ""
	if u.User != nil {
		user = u.User.Username()
		password, _ = u.User.Password()
	}
	switch u.Scheme {
	case "socks", "socks5":
		return nil, errors.New("Незашифрованный SOCKS для второго узла запрещён. Выберите Shadowsocks или VLESS с TLS.")
	case "ss":
		if u.User == nil {
			return nil, invalid
		}
		if q.Get("plugin") != "" {
			return nil, errors.New("Shadowsocks с SIP003-плагином пока не поддерживается")
		}
		if _, hasPassword := u.User.Password(); !hasPassword {
			decoded, ok := decodeProxyBase64(user)
			if !ok {
				return nil, invalid
			}
			user, password, ok = strings.Cut(decoded, ":")
			if !ok {
				return nil, invalid
			}
		}
		if password == "" {
			return nil, invalid
		}
		if strings.HasPrefix(user, "2022-") {
			p.ss, err = shadowaead_2022.NewWithPassword(user, password, time.Now)
		} else {
			p.ss, err = shadowaead.New(user, nil, password)
		}
		if err != nil {
			return nil, errors.New("Неподдерживаемый шифр или ключ Shadowsocks")
		}
	case "vless":
		if _, err := uuid.FromString(user); err != nil {
			return nil, errors.New("Некорректный UUID VLESS")
		}
		if v := q.Get("type"); v != "" && v != "tcp" && v != "raw" {
			return nil, errors.New("VLESS поддерживает TCP/RAW")
		}
		if v := q.Get("encryption"); v != "" && v != "none" {
			return nil, errors.New("Расширение encryption для VLESS пока не поддерживается")
		}
		if v := q.Get("headerType"); v != "" && v != "none" {
			return nil, errors.New("Маскировка заголовка VLESS пока не поддерживается")
		}
		switch q.Get("security") {
		case "tls":
			sni := q.Get("sni")
			if sni == "" {
				sni = u.Hostname()
			}
			p.tls = &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12}
			if alpn := q.Get("alpn"); alpn != "" {
				p.tls.NextProtos = strings.Split(alpn, ",")
			}
		case "", "none":
			return nil, errors.New("Для VLESS требуется TLS")
		default:
			return nil, errors.New("VLESS поддерживает обычный TLS. REALITY пока не поддерживается")
		}
		encoding := q.Get("packetEncoding")
		if encoding != "" && encoding != "xudp" && encoding != "none" {
			return nil, errors.New("Для UDP в VLESS доступны обычные пакеты и XUDP")
		}
		p.xudp = encoding == "xudp" || q.Get("flow") != ""
		p.vless, err = vless.NewClient(user, q.Get("flow"), logger.NOP())
		if err != nil {
			return nil, errors.New("Неподдерживаемый flow VLESS")
		}
	default:
		return nil, errors.New("Доступные форматы: ss://, vless:// с TLS")
	}
	return p, nil
}

func decodeProxyBase64(input string) (string, bool) {
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		if data, err := encoding.DecodeString(strings.TrimRight(input, "=")); err == nil {
			return string(data), true
		}
	}
	return "", false
}

func (p *egress) dial(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	outer := "tcp"
	if network == "udp" && p.ss != nil {
		outer = "udp"
	}
	socket, err := lanWarpDial(p.warp)(ctx, outer, p.server)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	base := socket
	defer func() {
		if !stop() || err != nil {
			base.Close()
		}
	}()
	if p.tls != nil {
		secured := tls.Client(base, p.tls)
		if err = secured.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		base = secured
	}
	if p.ss != nil {
		if network == "udp" {
			return &packetEgress{PacketConn: p.ss.DialPacketConn(base), destination: dest.UDPAddr()}, nil
		}
		socket, err = p.ss.DialConn(base, dest)
	} else if network == "udp" {
		var packets net.PacketConn
		if p.xudp {
			packets, err = p.vless.DialXUDPPacketConn(base, dest)
		} else {
			packets, err = p.vless.DialPacketConn(base, dest)
		}
		if err == nil {
			socket = &packetEgress{PacketConn: packets, destination: dest.UDPAddr()}
		}
	} else {
		socket, err = p.vless.DialConn(base, dest)
	}
	return socket, err
}

type packetEgress struct {
	net.PacketConn
	destination net.Addr
}

func (p *packetEgress) Read(data []byte) (int, error)  { n, _, err := p.ReadFrom(data); return n, err }
func (p *packetEgress) Write(data []byte) (int, error) { return p.WriteTo(data, p.destination) }
func (p *packetEgress) RemoteAddr() net.Addr           { return p.destination }

type proxyProbeError struct {
	stage string
	cause error
}

func (e *proxyProbeError) Error() string { return e.stage }
func (e *proxyProbeError) Unwrap() error { return e.cause }

func proxyFailureStage(err error) string {
	var failure *proxyProbeError
	if errors.As(err, &failure) {
		return failure.stage
	}
	var address *net.DNSError
	if errors.As(err, &address) {
		return "PROXY_DNS"
	}
	var operation *net.OpError
	if errors.As(err, &operation) && operation.Op == "dial" {
		return "PROXY_TCP"
	}
	return "PROXY_PROTOCOL"
}

func (p *egress) verify(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	targets := []struct{ address, host string }{
		{"1.1.1.1:443", "cloudflare-dns.com"},
		{"www.google.com:443", "www.google.com"},
	}
	results := make(chan error, len(targets))
	for _, target := range targets {
		go func() { results <- p.verifyHTTPS(ctx, target.address, target.host) }()
	}
	var last error
	for range targets {
		err := <-results
		if err == nil {
			return nil
		}
		// A response-level failure demonstrates more than a dial failure.
		if last == nil || proxyFailureStage(err) == "PROXY_WEB" {
			last = err
		}
	}
	return last
}

func (p *egress) verifyHTTPS(ctx context.Context, address, host string) error {
	return probeHTTPS(ctx, p.dial, address, host)
}

func checkWarp(parent context.Context, warp warpDialer) bool {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	ok := make(chan bool, 2)
	go func() { ok <- probeHTTPS(ctx, warp.DialContext, "1.1.1.1:443", "cloudflare-dns.com") == nil }()
	go func() { ok <- probeHTTPS(ctx, warp.DialContext, "8.8.8.8:443", "dns.google") == nil }()
	for range 2 {
		if <-ok {
			return true
		}
	}
	return false
}

func probeHTTPS(ctx context.Context, dial func(context.Context, string, M.Socksaddr) (net.Conn, error), address, host string) error {
	conn, err := dial(ctx, "tcp", M.ParseSocksaddr(address))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	secured := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := secured.HandshakeContext(ctx); err != nil {
		return &proxyProbeError{stage: "PROXY_WEB", cause: err}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+host+"/", nil)
	if err != nil {
		return err
	}
	if err := request.Write(secured); err != nil {
		return &proxyProbeError{stage: "PROXY_WEB", cause: err}
	}
	response, err := http.ReadResponse(bufio.NewReaderSize(secured, 4096), request)
	if err != nil {
		return &proxyProbeError{stage: "PROXY_WEB", cause: err}
	}
	return response.Body.Close()
}
