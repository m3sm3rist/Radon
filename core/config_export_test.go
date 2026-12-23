package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportWireGuardConfigMatchesPreset(t *testing.T) {
	credentials := account{
		Private: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{22}, 32)),
		Public:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{57}, 32)),
		IPv4:    "172.16.0.2",
		IPv6:    "2001:db8::10",
	}
	data, err := json.Marshal(credentials)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "account.json")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	endpoint := "192.0.2.3:2408"
	for _, mode := range []struct {
		proto, preset string
		expected      string
		needsI1       bool
	}{
		{"awg", "classic", "Jc = 6\nJmin = 10\nJmax = 50\n", true},
		{"awg", "light", "Jc = 3\nJmin = 10\nJmax = 30\n", true},
		{"awg", "random", "Jc = 6\nJmin = 10\nJmax = 50\n", false},
		{"wg", "classic", "", false},
	} {
		t.Run(mode.proto+"/"+mode.preset, func(t *testing.T) {
			config, err := exportWireGuard(source, endpoint, mode.proto, mode.preset, 1440, mode.needsI1)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range []string{"Address = 172.16.0.2/32, 2001:db8::10/128\n",
				"Endpoint = " + endpoint + "\n", "MTU = 1440\n", "AllowedIPs = 0.0.0.0/0, ::/0\n",
				"PersistentKeepalive = 25\n", "PrivateKey = " + credentials.Private + "\n",
				mode.expected} {
				if !strings.Contains(config, line) {
					t.Errorf("missing config field %q", line)
				}
			}
			if strings.Contains(config, "I1 = <r 2><b 0x"+i1Hex+">") != mode.needsI1 ||
				strings.Contains(config, "DNS = 1.1.1.1, 1.0.0.1") != mode.needsI1 {
				t.Fatal("wrong optional config fields")
			}
			if mode.proto == "wg" && strings.Contains(config, "Jc = ") {
				t.Fatal("plain WireGuard config contains AWG noise settings")
			}
		})
	}
	if _, err := exportWireGuard(source, endpoint+"\nAddress = 1.1.1.1", "wg", "", 1280, false); err == nil {
		t.Fatal("export accepted an invalid endpoint")
	}
}
