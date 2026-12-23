//go:build darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSystemProxySnapshotAndRestore(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "system-proxy.json")
	systemProxyStateOverride = statePath
	defer func() { systemProxyStateOverride = "" }()

	originals := map[string]serviceProxy{
		"Wi-Fi":    {Enabled: true, Server: "127.0.0.1", Port: 12334},
		"Ethernet": {Enabled: false, Server: "", Port: 0},
	}
	var writes []string
	previous := networkSetup
	networkSetup = func(arguments ...string) (string, error) {
		switch arguments[0] {
		case "-listallnetworkservices":
			return "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nEthernet\n", nil
		case "-getsocksfirewallproxy":
			state, ok := originals[arguments[1]]
			if !ok {
				return "", errors.New("unknown service")
			}
			enabled := "No"
			if state.Enabled {
				enabled = "Yes"
			}
			return "Enabled: " + enabled + "\nServer: " + state.Server +
				"\nPort: " + strconv.Itoa(state.Port) + "\nAuthenticated Proxy Enabled: 0\n", nil
		case "-setsocksfirewallproxy", "-setsocksfirewallproxystate":
			writes = append(writes, strings.Join(arguments, " "))
			return "", nil
		default:
			return "", errors.New("unexpected command")
		}
	}
	defer func() { networkSetup = previous }()

	if setSystemProxy(23456).OK || len(writes) > 0 {
		t.Fatal("system proxy must be disabled")
	}
	if err := writeSystemProxyState(statePath, systemProxyState{Port: 23456, Services: originals}); err != nil {
		t.Fatal(err)
	}
	if cleared := clearSystemProxy(); !cleared.OK {
		t.Fatalf("clear system proxy: %s", cleared.Error)
	}
	restored := []string{
		"-setsocksfirewallproxy Ethernet  0",
		"-setsocksfirewallproxystate Ethernet off",
		"-setsocksfirewallproxy Wi-Fi 127.0.0.1 12334",
		"-setsocksfirewallproxystate Wi-Fi on",
	}
	if strings.Join(writes, "\n") != strings.Join(restored, "\n") {
		t.Fatalf("unexpected writes after clear:\n%s", strings.Join(writes, "\n"))
	}
	if _, err := readSystemProxyState(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state file was not removed")
	}
}
