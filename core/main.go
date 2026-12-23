package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/device"
)

type account struct {
	Private string   `json:"private_key"`
	Public  string   `json:"peer_public_key"`
	IPv4    string   `json:"ipv4"`
	IPv6    string   `json:"ipv6"`
	Outer   *account `json:"outer"`
}

func (a account) keys() (device.NoisePrivateKey, device.NoisePublicKey, error) {
	private, err1 := base64.StdEncoding.DecodeString(a.Private)
	public, err2 := base64.StdEncoding.DecodeString(a.Public)
	if err1 != nil || err2 != nil || len(private) != 32 || len(public) != 32 {
		return device.NoisePrivateKey{}, device.NoisePublicKey{}, errors.New("invalid WARP account keys")
	}
	return device.NoisePrivateKey(private), device.NoisePublicKey(public), nil
}

func (a account) address(ipv6 bool) (string, error) {
	if !ipv6 && a.IPv4 == "" {
		return "172.16.0.2/32", nil
	}
	raw, bits := a.IPv4, 32
	if ipv6 {
		raw, bits = a.IPv6, 128
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Is6() != ipv6 || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || (ip.Is4() && (ip.As4()[0] == 0 || ip.As4()[0] >= 224)) {
		return "", errors.New("WARP account has no address for this IP family")
	}
	return netip.PrefixFrom(ip, bits).String(), nil
}

type profile struct {
	jc, jmin, jmax int
	s1, s2         int
	h1, h2         uint32
	i1             []byte
}

var errNoHits = errors.New("ни один кандидат не подтвердил UDP-хендшейк")

const i1Hex = "858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737"

func warpProfile(proto string) profile {
	return presetProfile(proto, "classic")
}

func presetProfile(proto, preset string) profile {
	p := profile{h1: 1, h2: 2}
	if proto == "awg" {
		p.jc, p.jmin, p.jmax = 6, 10, 50
		p.i1 = defaultI1()
		switch preset {
		case "light":
			p.jc, p.jmin, p.jmax = 3, 10, 30
		case "random":
			p.i1 = nil
		}
	}
	return p
}

func (p profile) obfuscationConfig() string {
	config := fmt.Sprintf("jc=%d\njmin=%d\njmax=%d\n", p.jc, p.jmin, p.jmax)
	if len(p.i1) != 0 {
		config += fmt.Sprintf("i1=<r 2><b 0x%s>\n", i1Hex)
	}
	return config
}

func (a account) template(endpoint, address, proto, preset string) string {
	return a.wireGuardConfig(endpoint, []string{address}, proto, preset, 0, "")
}

func (a account) wireGuardConfig(endpoint string, addresses []string, proto, preset string, mtu int, dns string) string {
	private, public, err := a.keys()
	if err != nil {
		return ""
	}
	a.Private = base64.StdEncoding.EncodeToString(private[:])
	a.Public = base64.StdEncoding.EncodeToString(public[:])
	var config strings.Builder
	fmt.Fprintf(&config, "[Interface]\nAddress = %s\nPrivateKey = %s\n", strings.Join(addresses, ", "), a.Private)
	if mtu != 0 {
		fmt.Fprintf(&config, "MTU = %d\n", mtu)
	}
	if dns != "" {
		fmt.Fprintf(&config, "DNS = %s\n", dns)
	}
	if proto == "awg" {
		p := presetProfile(proto, preset)
		fmt.Fprintf(&config, "Jc = %d\nJmin = %d\nJmax = %d\n", p.jc, p.jmin, p.jmax)
		if len(p.i1) != 0 {
			fmt.Fprintf(&config, "I1 = <r 2><b 0x%s>\n", i1Hex)
		}
	}
	routes := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if strings.Contains(address, ":") {
			routes = append(routes, "::/0")
		} else {
			routes = append(routes, "0.0.0.0/0")
		}
	}
	fmt.Fprintf(&config, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		a.Public, endpoint, strings.Join(routes, ", "))
	return config.String()
}

type scanTrace func(string, ...any)

func (trace scanTrace) log(format string, args ...any) {
	if trace != nil {
		trace(format, args...)
	}
}

func run() error {
	accountPath := flag.String("account", "", "Warpscout account JSON, or - for stdin")
	outputPath := flag.String("output", "", "private JSON result path")
	dnsHost := flag.String("check-dns", "", "test DNS over TLS and HTTPS")
	dnsDomain := flag.String("compare-dns-domain", "", "compare A and AAAA with Cloudflare")
	dnsProvider := flag.String("dns-provider", "", "resolver hostname for the DNS comparison")
	dnsIP := flag.String("dns-ip", "", "optional comma-separated resolver IPs")
	proxyPath := flag.String("check-proxy", "", "validate a proxy URI from a private file or - for stdin")
	routePath := flag.String("routes", "", "Android session settings, or - for stdin (close after writing)")
	preset := flag.String("awg-preset", "classic", "classic, light or random")
	compare := flag.Bool("compare-awg", false, "compare AWG presets on a common endpoint sample")
	preferred := flag.String("sample-endpoints", "", "comma-separated priority IP:port candidates for AWG comparisons")
	tunnelSocket := flag.String("android-tunnel", "", "private control socket for Android VPN")
	telegramProxy := flag.Bool("telegram-proxy", false, "start the local Telegram proxy using settings from stdin")
	endpoint := flag.String("endpoint", "", "selected VPN endpoint")
	exportWG := flag.Bool("export-wireguard", false, "render the selected WireGuard or AmneziaWG config")
	exportMTU := flag.Int("export-mtu", 0, "interface MTU for a config export")
	exportDNS := flag.Bool("export-default-dns", false, "include the default WARP DNS resolvers in the config")
	expanded := flag.Bool("expanded", false, "sample additional ranges and return up to 20 confirmed endpoints")
	diagnostics := flag.Bool("diagnostics", false, "emit structured progress lines for endpoint scans")
	hitsOnly := flag.Bool("hits-only", false, "write endpoint results without private configuration")
	broker := flag.String("protect-sockets", "", "Android socket protection broker for VPN recovery")
	proto := flag.String("protocol", "awg", "wg, awg or masque")
	inner := flag.String("inner", "", "inner protocol for Multi-Hop")
	target := flag.String("target", "", "comma-separated IPs or CIDRs")
	ipv6 := flag.Bool("ipv6", false, "probe IPv6")
	macSession := flag.Bool("mac-session", false, "start the macOS transport and tools")
	register := flag.String("register-warp", "", "register a WARP profile for wg or masque")
	flag.Parse()
	if *register != "" {
		return registerWarp(*register, os.Stdout)
	}
	if *macSession {
		return runMacSession(os.Stdin, os.Stdout)
	}
	if *exportWG {
		config, err := exportWireGuard(*accountPath, *endpoint, *proto, *preset, *exportMTU, *exportDNS)
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(os.Stdout, config)
		return err
	}
	sockets := protectedProbeSockets(*broker)

	if *telegramProxy {
		return runTelegramProxy(os.Stdin, os.Stdout)
	}

	var trace scanTrace
	if *diagnostics {
		trace = func(format string, args ...any) { fmt.Printf("TRACE "+format+"\n", args...) }
	}
	if *dnsDomain != "" && *dnsProvider != "" {
		return compareDNSDomain(*dnsDomain, *dnsProvider, *dnsIP)
	}
	if *dnsHost != "" {
		return checkDNSHost(*dnsHost, *dnsIP)
	}
	if *proxyPath != "" {
		uri, err := readPrivateInput(*proxyPath, 8<<10)
		if err != nil {
			return err
		}
		profile, err := parseEgress(string(uri), warpDialer{})
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Host string `json:"host"`
			Port uint16 `json:"port"`
		}{profile.server.AddrString(), profile.server.Port})
	}
	if *tunnelSocket != "" {
		return runAndroidTunnel(*tunnelSocket, *accountPath, *endpoint, *proto, *routePath)
	}

	maxHits := hitLimit
	if *expanded {
		maxHits = 20
	}

	if *proto == "masque" && *hitsOnly && *inner == "" && !*ipv6 && *target == "" {
		cfg, err := loadMasqueCredentials(*accountPath)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		report := scanMasque(ctx, cfg, maxHits, *expanded, trace, sockets)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return writeReport(*outputPath, report)
	}

	if *proto != "wg" && *proto != "awg" || *inner != "" && *inner != "wg" && *inner != "awg" || *inner != "" && *ipv6 {
		return errors.New("unsupported protocol or IP family")
	}
	data, err := readPrivateInput(*accountPath, 64<<10)
	if err != nil {
		return err
	}
	var primary account
	if err := json.Unmarshal(data, &primary); err != nil {
		return err
	}
	carrier := primary
	if *inner != "" {
		if primary.Outer == nil || primary.Outer.Private == primary.Private {
			return errors.New("Multi-Hop requires a second WARP device")
		}
		carrier = *primary.Outer
	}
	private, public, err := carrier.keys()
	if err != nil {
		return err
	}
	address, err := carrier.address(*ipv6)
	if err != nil {
		return err
	}
	if *target != "" {
		return errors.New("Произвольные цели отключены; используйте штатные диапазоны WARP")
	}
	ranges := candidateRanges("", *ipv6, *expanded)
	candidates, err := buildCandidates(ranges, *ipv6)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *compare {
		sample := presetSample(*preferred, candidates, *ipv6)
		trace.log("Сравнение AWG: %d адресов, %d попытки на адрес для каждого пресета", len(sample), presetRepeats)
		return writeReport(*outputPath, comparePresets(ctx, sample, private, public, trace, sockets))
	}
	start := time.Now()
	trace.log("Пулы сканирования: %s", ranges)
	trace.log("Подготовлено %d кандидатов UDP, до %d одновременных проверок, цель %d адресов",
		len(candidates), workerLimit, maxHits)
	hits := scan(ctx, candidates, private, public, presetProfile(*proto, *preset), maxHits, trace, sockets)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(hits) == 0 {
		if *hitsOnly {
			return errNoHits
		}
		return fmt.Errorf("за %.2f с ни один из %d кандидатов не подтвердил UDP-хендшейк", time.Since(start).Seconds(), len(candidates))
	}
	result := struct {
		Hits          []hit  `json:"hits"`
		Template      string `json:"template,omitempty"`
		InnerTemplate string `json:"innerTemplate,omitempty"`
	}{Hits: hits}
	if !*hitsOnly {
		result.Template = carrier.template(hits[0].Address, address, *proto, *preset)
	}
	if *inner != "" && !*hitsOnly {
		if _, _, err := primary.keys(); err != nil {
			return err
		}
		innerAddress, err := primary.address(false)
		if err != nil {
			return err
		}
		if innerAddress == address {
			// WARP's IPv4 address can be moved locally to avoid two utun aliases
			// sharing the same address, as in Warpscout's WARP-in-WARP renderer.
			innerAddress = "172.16.0.3/32"
			if innerAddress == address {
				innerAddress = "172.16.0.2/32"
			}
		}
		result.InnerTemplate = primary.template("162.159.192.1:2408", innerAddress, *inner, "classic")
	}
	if err := writeReport(*outputPath, result); err != nil {
		return err
	}
	fmt.Printf("UDP: %d рабочих адресов из %d кандидатов за %.2f с\n", len(hits), len(candidates), time.Since(start).Seconds())
	return nil
}

func writeReport(path string, result any) error {
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.Write(encoded)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errNoHits) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
