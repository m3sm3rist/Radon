//go:build darwin

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

type macConfig struct {
	Protocol, Interface, Endpoint, Variant, Proxy, Password, DNS string
	SystemProxy                                                  bool
	AccountJSON                                                  []byte
}

type macTraffic struct{ down, up atomic.Uint64 }

func runMacSession(input io.Reader, output io.Writer) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var writeLock sync.Mutex
	send := func(kind string, values ...any) {
		writeLock.Lock()
		defer writeLock.Unlock()
		if len(values) == 0 {
			fmt.Fprintln(output, kind)
			return
		}
		data, err := json.Marshal(values[0])
		if err == nil {
			fmt.Fprintf(output, "%s %s\n", kind, data)
		}
	}
	reader := bufio.NewScanner(input)
	reader.Buffer(make([]byte, 4096), 128<<10)
	var config macConfig
	if !reader.Scan() || json.Unmarshal(reader.Bytes(), &config) != nil || len(config.Password) < 22 {
		return errors.New("некорректные настройки транспорта")
	}
	if config.DNS != "" {
		if ip, e := netip.ParseAddr(config.DNS); e != nil || !isPublicTarget(ip) {
			return errors.New("Некорректный DNS")
		}
	}
	commands := make(chan string, 8)
	go func() {
		defer cancel()
		for reader.Scan() {
			select {
			case commands <- reader.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	var warp warpDialer
	var err error
	var traffic macTraffic
	cleanup := func() {}
	if config.SystemProxy {
		return errors.New("Системный SOCKS недоступен: требуется авторизация")
	}
	if config.Protocol == "masque" {
		send("STAGE", "Подключаем MASQUE")
		warp, cleanup, err = macMasque(ctx, cancel, config, &traffic)
	} else {
		warp, err = macWarp(config.Interface)
	}
	if err != nil {
		return err
	}
	defer cleanup()
	if dns, err := netip.ParseAddr(config.DNS); err == nil && isPublicTarget(dns) {
		warp.resolver = dns
	}
	send("STAGE", "Проверяем HTTPS через WARP")
	if !checkWarp(ctx, warp) {
		return errors.New("HTTPS через WARP не подтвердился")
	}
	var proxy toolsDial
	if config.Proxy != "" {
		send("STAGE", "Подключаем прокси")
		chained, err := parseEgress(config.Proxy, warp)
		if err != nil {
			send("PROXY_ERROR", "Профиль Multi-Hop не удалось открыть")
		} else {
			checkCtx, end := context.WithTimeout(ctx, 10*time.Second)
			err = chained.verify(checkCtx)
			end()
			if err == nil {
				proxy = chained.dial
			} else {
				detail := "Multi-Hop: прокси отклонил соединение"
				switch proxyFailureStage(err) {
				case "PROXY_DNS":
					detail = "Multi-Hop: DNS не разрешил адрес прокси через WARP"
				case "PROXY_TCP":
					detail = "Multi-Hop: TCP до прокси через WARP недоступен"
				case "PROXY_WEB":
					detail = "Multi-Hop: HTTPS через прокси не подтвердился"
				}
				send("PROXY_ERROR", detail)
			}
		}
	}
	if config.Proxy != "" && proxy == nil {
		return errors.New("Multi-Hop недоступен: подключение остановлено")
	}
	localPort := func(listenCtx context.Context, password string, dial toolsDial) (int, func(), error) {
		mux, err := (&net.ListenConfig{}).Listen(listenCtx, "tcp4", "127.0.0.1:0")
		if err != nil {
			return 0, nil, err
		}
		go serveLANProxy(listenCtx, mux, netip.MustParsePrefix("127.0.0.1/32"), password, dial)
		return mux.Addr().(*net.TCPAddr).Port, func() { _ = mux.Close() }, nil
	}
	ready := map[string]int{}
	if config.Protocol == "masque" {
		port, _, err := localPort(ctx, config.Password, lanWarpDial(warp))
		if err != nil {
			return err
		}
		ready["warp"] = port
	}
	if proxy != nil {
		port, _, err := localPort(ctx, config.Password, publicProxyDial(proxy, warp.lookup))
		if err != nil {
			return err
		}
		ready["proxy"] = port

	}
	send("READY", ready)
	go func() {
		failures := 0
		for ctx.Err() == nil {
			quality := macTunnelQuality(ctx, warp)
			if ctx.Err() != nil {
				return
			}
			send("QUALITY", quality)
			if quality.Loss == 100 && !checkWarp(ctx, warp) {
				failures++
				if failures >= 3 {
					send("TUNNEL_LOST", "WARP не отвечает на повторные проверки")
					cancel()
					return
				}
			} else {
				failures = 0
			}
			next := time.NewTimer(20 * time.Second)
			select {
			case <-ctx.Done():
				next.Stop()
				return
			case <-next.C:
			}
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var stopSharing func()
	defer func() {
		if stopSharing != nil {
			stopSharing()
		}
	}()
	var exits atomic.Bool
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if config.Protocol == "masque" {
				send("STATS", []uint64{traffic.down.Load(), traffic.up.Load()})
			}
		case command := <-commands:
			switch {
			case command == "exit":
				if !exits.CompareAndSwap(false, true) {
					continue
				}
				go func() {
					defer exits.Store(false)
					probeCtx, done := context.WithTimeout(ctx, 9*time.Second)
					defer done()
					send("EXIT", collectExits(probeCtx, warp, proxy))
				}()
			case command == "system-proxy-on" || command == "system-proxy-off":
				send("SYSTEM_PROXY", 0)
			case command == "unshare":
				if stopSharing != nil {
					stopSharing()
					stopSharing = nil
				}
				send("UNSHARED")
			case strings.HasPrefix(command, "share "):
				if stopSharing != nil {
					continue
				}
				prefix, gateway, password, success := readMacShare(command)
				if !success {
					send("SHARE_ERROR", "Выберите локальный IPv4-адрес Wi-Fi")
					continue
				}
				ctx, cancelShare := context.WithCancel(ctx)
				control := macBindInterface(gateway.Index)
				mux, err := (&net.ListenConfig{Control: control}).Listen(ctx, "tcp4", netip.AddrPortFrom(prefix.Addr(), 0).String())
				if err != nil {
					cancelShare()
					send("SHARE_ERROR", "Не удалось открыть порт на Wi-Fi")
					continue
				}
				stopSharing = func() { cancelShare(); _ = mux.Close() }
				go serveLANProxy(ctx, mux, prefix.Masked(), password, lanWarpDial(warp))
				send("SHARED", mux.Addr().(*net.TCPAddr).Port)
			}
		}
	}
}

type tunnelQuality struct {
	Ping   *float64 `json:"ping"`
	Jitter *float64 `json:"jitter"`
	Loss   float64  `json:"loss"`
}

func macTunnelQuality(ctx context.Context, warp warpDialer) tunnelQuality {
	const samples = 8
	server := M.ParseSocksaddr("1.1.1.1:53")
	socket, err := warp.DialContext(ctx, "udp", server)
	if err != nil {
		return tunnelQuality{Loss: 100}
	}
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("one.one.one.one."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	var sum, jitter, previous float64
	var successes, variations int
	hasPrevious := false
	for range samples {
		if ctx.Err() != nil {
			break
		}
		var id [2]byte
		_, _ = rand.Read(id[:])
		query.ID = binary.BigEndian.Uint16(id[:])
		data, _ := query.Pack()
		start := time.Now()
		_ = socket.SetDeadline(start.Add(750 * time.Millisecond))
		if _, err := socket.Write(data); err != nil {
			hasPrevious = false
			continue
		}
		var buffer [512]byte
		var elapsed float64
		for {
			n, err := socket.Read(buffer[:])
			if err != nil {
				break
			}
			var reply dnsmessage.Message
			if reply.Unpack(buffer[:n]) == nil && reply.Response && reply.ID == query.ID &&
				len(reply.Questions) == 1 && reply.Questions[0] == question {
				elapsed = float64(time.Since(start)) / float64(time.Millisecond)
				break
			}
		}
		if elapsed == 0 {
			hasPrevious = false
			continue
		}
		sum += elapsed
		successes++
		if hasPrevious {
			jitter += max(elapsed-previous, previous-elapsed)
			variations++
		}
		previous, hasPrevious = elapsed, true
	}
	result := tunnelQuality{Loss: float64(samples-successes) * 100 / samples}
	if successes != 0 {
		average := sum / float64(successes)
		result.Ping = &average
	}
	if variations != 0 {
		average := jitter / float64(variations)
		result.Jitter = &average
	}
	return result
}

func readMacShare(command string) (prefix netip.Prefix, iface *net.Interface, password string, ok bool) {
	fields := strings.Fields(command)
	if len(fields) != 4 || len(fields[3]) < 22 {
		return
	}
	prefix, err := netip.ParsePrefix(fields[1])
	if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 8 {
		return
	}
	iface, err = net.InterfaceByName(fields[2])
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return
	}
	for _, addr := range addresses {
		if addr.String() == prefix.String() {
			return prefix, iface, fields[3], true
		}
	}
	return
}

func macBindInterface(index int) func(string, string, syscall.RawConn) error {
	return func(network, _ string, raw syscall.RawConn) error {
		var sockErr error
		err := raw.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
			} else {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
			}
		})
		return errors.Join(err, sockErr)
	}
}

func macWarp(name string) (warpDialer, error) {
	if !strings.HasPrefix(name, "utun") {
		return warpDialer{}, errors.New("интерфейс туннеля не готов")
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return warpDialer{}, err
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return warpDialer{}, err
	}
	var warp warpDialer
	for _, addr := range addresses {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || !prefix.Addr().IsGlobalUnicast() {
			continue
		}
		if prefix.Addr().Is4() {
			warp.ip = prefix.Addr()
		} else {
			warp.ipv6 = prefix.Addr()
		}
	}
	if !warp.ip.IsValid() {
		return warpDialer{}, errors.New("туннель не получил адрес IPv4")
	}
	warp.register = func(raw syscall.RawConn, family, dest string, source netip.Addr) (func(), error) {
		if err := macBindInterface(iface.Index)(family, dest, raw); err != nil {
			return nil, err
		}
		var bindErr error
		err := raw.Control(func(fd uintptr) {
			if source.Is6() {
				bindErr = unix.Bind(int(fd), &unix.SockaddrInet6{Addr: source.As16()})
			} else {
				bindErr = unix.Bind(int(fd), &unix.SockaddrInet4{Addr: source.As4()})
			}
		})
		return nil, errors.Join(err, bindErr)
	}
	return warp, nil
}

func macMasque(ctx context.Context, stopSession context.CancelFunc, config macConfig, stats *macTraffic) (warpDialer, func(), error) {
	profile, err := parseMasqueCredentials(config.AccountJSON)
	if err != nil {
		return warpDialer{}, nil, err
	}
	endpoint, err := netip.ParseAddrPort(config.Endpoint)
	if err != nil || !endpoint.Addr().Is4() || !isPublicTarget(endpoint.Addr()) || endpoint.Port() == 0 {
		return warpDialer{}, nil, errors.New("некорректный адрес MASQUE")
	}
	start, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(8*time.Second, cancel)
	defer timer.Stop()
	var tunnel *connectip.Conn
	var closeTransport func()
	var outer io.Closer
	if config.Variant == "h2" {
		tcp, dialErr := (&net.Dialer{}).DialContext(start, "tcp4", endpoint.String())
		if dialErr != nil {
			cancel()
			return warpDialer{}, nil, dialErr
		}
		outer = tcp
		tunnel, closeTransport, err = dialMasqueH2(start, tcp, profile.tls)
	} else {
		udp, listenErr := net.ListenUDP("udp4", nil)
		if listenErr != nil {
			cancel()
			return warpDialer{}, nil, listenErr
		}
		outer = udp
		tunnel, closeTransport, err = dialMasque(start, udp, endpoint, profile.tls)
	}
	if err != nil {
		cancel()
		_ = outer.Close()
		return warpDialer{}, nil, err
	}
	closeOuter := func() { cancel(); _ = tunnel.Close(); closeTransport(); _ = outer.Close() }
	if err := verifyMasqueData(start, tunnel, profile.ip); err != nil || !timer.Stop() {
		closeOuter()
		return warpDialer{}, nil, errors.New("MASQUE не подтвердил передачу данных")
	}
	dns := netip.MustParseAddr("1.1.1.1")
	if chosen, err := netip.ParseAddr(config.DNS); err == nil && chosen.Is4() && isPublicTarget(chosen) {
		dns = chosen
	}
	return macPacketStack(tunnel, profile.ip, dns, stats, closeOuter, stopSession)
}

type masquePackets interface {
	ReadPacket([]byte, bool) (int, error)
	WritePacket([]byte) ([]byte, error)
}

func macPacketStack(tunnel masquePackets, ip, dns netip.Addr, stats *macTraffic, closeTransport func(), stopSession func()) (warpDialer, func(), error) {
	device, stack, err := netstack.CreateNetTUN([]netip.Addr{ip}, []netip.Addr{dns}, 1280)
	if err != nil {
		closeTransport()
		return warpDialer{}, nil, err
	}
	var stop sync.Once
	cleanup := func() { stop.Do(func() { closeTransport(); _ = device.Close() }) }
	go func() {
		defer stopSession()
		packet := make([]byte, 65535)
		for {
			n, err := tunnel.ReadPacket(packet, true)
			if err != nil {
				break
			}
			stats.down.Add(uint64(n))
			if _, err := device.Write([][]byte{packet[:n]}, 0); err != nil {
				break
			}
		}
	}()
	go func() {
		defer stopSession()
		packet := make([]byte, 65535)
		sizes := make([]int, 1)
		for {
			_, err := device.Read([][]byte{packet}, sizes, 0)
			if err != nil {
				break
			}
			stats.up.Add(uint64(sizes[0]))
			reply, err := tunnel.WritePacket(packet[:sizes[0]])
			if err != nil {
				break
			}
			if len(reply) > 0 {
				_, _ = device.Write([][]byte{reply}, 0)
			}
		}
	}()
	return warpDialer{ip: ip, userspace: func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
		return stack.DialContext(ctx, network, address.String())
	}}, cleanup, nil
}
