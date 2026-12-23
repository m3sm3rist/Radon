package main

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestTunnelConfigAcceptsRadonExportShape(t *testing.T) {
	key := testKey()
	cfg, err := parseTunnelConfig(fmt.Sprintf("[Interface]\nAddress = 172.16.0.2/32, fd00::2/128\nPrivateKey = %s\nMTU = 1280\nJc = 6\nJmin = 10\nJmax = 50\n[Peer]\nPublicKey = %s\nEndpoint = 162.159.192.1:2408\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n", key, key))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HasIPv6AllowedRoute || !strings.Contains(cfg.uapi(), "allowed_ip=::/0\n") {
		t.Fatal("IPv6 route not retained")
	}
}

func TestTunnelConfigRejectsUnsupportedInput(t *testing.T) {
	key := testKey()
	for _, tt := range []struct{ name, lines string }{
		{"unknown", "Unsupported = true\n"},
		{"duplicate", "MTU = 1280\nMTU = 1300\n"},
		{"oversize", "#" + strings.Repeat("a", 16<<10) + "\n"},
		{"bounds", "Jc = 7\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := fmt.Sprintf("[Interface]\nAddress = 172.16.0.2/32\nPrivateKey = %s\n%s[Peer]\nPublicKey = %s\nEndpoint = 162.159.192.1:2408\nAllowedIPs = 0.0.0.0/0\n", key, tt.lines, key)
			if _, err := parseTunnelConfig(cfg); err == nil {
				t.Fatal("expected bounded, allowlisted input")
			}
		})
	}
}

func testKey() string {
	key := make([]byte, 32)
	key[0] = 3
	return base64.StdEncoding.EncodeToString(key)
}
