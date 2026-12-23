package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"radon/core/internal/netpolicy"
	"strconv"
	"strings"
)

type tunnelConfig struct {
	PrivateKey          [32]byte
	PublicKey           [32]byte
	IPv4                netip.Addr
	IPv6                netip.Addr
	MTU                 int
	DNS                 []netip.Addr
	Endpoint            netip.AddrPort
	Keepalive           int
	AWGUAPI             []string
	HasIPv6AllowedRoute bool
}

func parseTunnelConfig(data string) (tunnelConfig, error) {
	if len(data) == 0 || len(data) > 16<<10 {
		return tunnelConfig{}, errors.New("Недопустимый размер конфигурации.")
	}
	cfg := tunnelConfig{MTU: 1280, Keepalive: 25}
	var hasPrivate, hasPublic bool
	section := ""
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if (section != "interface" && section != "peer") || seen[section] {
				return tunnelConfig{}, errors.New("Неожиданная секция конфигурации.")
			}
			seen[section] = true
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return tunnelConfig{}, errors.New("Некорректная строка конфигурации.")
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		field := section + "/" + key
		if seen[field] {
			return tunnelConfig{}, errors.New("Повтор поля конфигурации.")
		}
		seen[field] = true
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				raw, err := base64.StdEncoding.DecodeString(value)
				if err != nil || len(raw) != 32 {
					return tunnelConfig{}, errors.New("Некорректный PrivateKey.")
				}
				copy(cfg.PrivateKey[:], raw)
				hasPrivate = true
			case "address":
				for _, part := range strings.Split(value, ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					var addr netip.Addr
					if prefix, err := netip.ParsePrefix(part); err == nil {
						addr = prefix.Addr()
					} else if parsed, err := netip.ParseAddr(part); err == nil {
						addr = parsed
					} else {
						return tunnelConfig{}, errors.New("Некорректный Address в конфигурации.")
					}
					if addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() || (addr.Is4() && (cfg.IPv4.IsValid() || addr.As4()[0] == 0 || addr.As4()[0] >= 224)) || (addr.Is6() && cfg.IPv6.IsValid()) {
						return tunnelConfig{}, errors.New("Недопустимый или повторный адрес туннеля")
					}
					if addr.Is4() {
						cfg.IPv4 = addr
					} else if addr.Is6() {
						cfg.IPv6 = addr
					}
				}
			case "mtu":
				mtu, err := strconv.Atoi(value)
				if err != nil || mtu < 576 || mtu > 1500 {
					return tunnelConfig{}, errors.New("Некорректный MTU.")
				}
				cfg.MTU = mtu
			case "dns":
				for _, part := range strings.Split(value, ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					addr, err := netip.ParseAddr(part)
					if err != nil || addr.Zone() != "" || addr.Is4In6() || !netpolicy.Public(addr) {
						return tunnelConfig{}, errors.New("Некорректный DNS-адрес.")
					}
					for _, known := range cfg.DNS {
						if known == addr {
							return tunnelConfig{}, errors.New("Повторный DNS")
						}
					}
					cfg.DNS = append(cfg.DNS, addr)
				}
			case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4":
				num, err := strconv.ParseUint(value, 10, 32)
				if err != nil || (key == "jc" && num > 6) || ((key == "jmin" || key == "jmax") && num > 50) ||
					(strings.HasPrefix(key, "s") && num > 128) {
					return tunnelConfig{}, fmt.Errorf("Некорректный параметр %s.", key)
				}
				cfg.AWGUAPI = append(cfg.AWGUAPI, fmt.Sprintf("%s=%d", key, num))
			case "i1":
				// Accept only the small, built-in Radon preset, not arbitrary packet templates.
				if value != "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>" {
					return tunnelConfig{}, errors.New("Некорректный пресет I1.")
				}
				cfg.AWGUAPI = append(cfg.AWGUAPI, "i1="+value)
			default:
				return tunnelConfig{}, errors.New("Неподдерживаемая директива Interface.")
			}
		case "peer":
			switch key {
			case "publickey":
				raw, err := base64.StdEncoding.DecodeString(value)
				if err != nil || len(raw) != 32 {
					return tunnelConfig{}, errors.New("Некорректный PublicKey.")
				}
				copy(cfg.PublicKey[:], raw)
				hasPublic = true
			case "endpoint":
				ep, err := netip.ParseAddrPort(value)
				if err != nil || !ep.Addr().Is4() || !netpolicy.Public(ep.Addr()) || ep.Port() == 0 {
					return tunnelConfig{}, errors.New("Некорректный Endpoint.")
				}
				cfg.Endpoint = ep
			case "allowedips":
				switch strings.ReplaceAll(value, " ", "") {
				case "0.0.0.0/0":
				case "0.0.0.0/0,::/0":
					cfg.HasIPv6AllowedRoute = true
				default:
					return tunnelConfig{}, errors.New("Некорректные AllowedIPs.")
				}
			case "persistentkeepalive":
				ka, err := strconv.Atoi(value)
				if err != nil || ka < 0 || ka > 65535 {
					return tunnelConfig{}, errors.New("Некорректный PersistentKeepalive.")
				}
				cfg.Keepalive = ka
			default:
				return tunnelConfig{}, errors.New("Неподдерживаемая директива Peer.")
			}
		}
	}
	if scanner.Err() != nil || len(cfg.DNS) > 4 || cfg.IPv6.IsValid() != cfg.HasIPv6AllowedRoute || !hasPrivate || !hasPublic || !cfg.IPv4.IsValid() || !cfg.Endpoint.IsValid() {
		return tunnelConfig{}, errors.New("Неполная конфигурация туннеля.")
	}
	return cfg, nil
}

func (c tunnelConfig) uapi() string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(c.PrivateKey[:]))
	for _, line := range c.AWGUAPI {
		fmt.Fprintf(&b, "%s\n", line)
	}
	fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(c.PublicKey[:]))
	fmt.Fprintf(&b, "endpoint=%s\n", c.Endpoint.String())
	fmt.Fprintf(&b, "allowed_ip=0.0.0.0/0\n")
	if c.IPv6.IsValid() && c.HasIPv6AllowedRoute {
		fmt.Fprintf(&b, "allowed_ip=::/0\n")
	}
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", c.Keepalive)
	}
	return b.String()
}
