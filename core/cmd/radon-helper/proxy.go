//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Restore legacy snapshots only. No anonymous system proxy in v6.
type serviceProxy struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Port    int    `json:"port"`
}

type systemProxyState struct {
	Port     int                     `json:"port"`
	Services map[string]serviceProxy `json:"services"`
}

var proxyLock sync.Mutex

var systemProxyStateOverride string

func systemProxyStatePath() string {
	if systemProxyStateOverride != "" {
		return systemProxyStateOverride
	}
	return fmt.Sprintf("/var/db/radon-system-proxy-%d.json", allowedUID)
}

var networkSetup = runNetworkSetup

func runNetworkSetup(arguments ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/sbin/networksetup", arguments...)
	command.Dir = "/"
	command.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/sbin:/usr/sbin:/bin:/usr/bin"}
	output, err := command.CombinedOutput()
	text := string(output)
	if err != nil {
		return text, fmt.Errorf("networksetup %s: %v: %s", strings.Join(arguments, " "), err, strings.TrimSpace(text))
	}
	return text, nil
}

func enabledServices() ([]string, error) {
	output, err := networkSetup("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var services []string
	for index, line := range strings.Split(output, "\n") {
		if index == 0 {
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	if len(services) == 0 {
		return nil, errors.New("macOS не вернула сетевые службы")
	}
	return services, nil
}

func readServiceProxy(service string) (serviceProxy, error) {
	output, err := networkSetup("-getsocksfirewallproxy", service)
	if err != nil {
		return serviceProxy{}, err
	}
	var state serviceProxy
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "Enabled":
			state.Enabled = strings.EqualFold(value, "Yes")
		case "Server":
			state.Server = value
		case "Port":
			state.Port, _ = strconv.Atoi(value)
		}
	}
	return state, nil
}

func writeSystemProxyState(path string, state systemProxyState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	temporary := path + ".new"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(temporary, 0o600); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return os.Rename(temporary, path)
}

func readSystemProxyState(path string) (systemProxyState, error) {
	var state systemProxyState
	data, err := os.ReadFile(path)
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, err
	}
	if state.Services == nil {
		return state, errors.New("пустое состояние системного прокси")
	}
	return state, nil
}

func setSystemProxy(port int) reply {
	return reply{Error: "Системный SOCKS без аутентификации отключён."}
}

func clearSystemProxy() reply {
	proxyLock.Lock()
	defer proxyLock.Unlock()
	return clearSystemProxyLocked()
}

func clearSystemProxyLocked() reply {

	path := systemProxyStatePath()
	state, err := readSystemProxyState(path)
	if errors.Is(err, os.ErrNotExist) {
		return reply{OK: true}
	}
	if err != nil {
		return reply{Error: "Сохранённые настройки системного прокси повреждены."}
	}

	var failures []string
	var names []string
	for service := range state.Services {
		names = append(names, service)
	}
	sort.Strings(names)
	for _, service := range names {
		original := state.Services[service]
		port := original.Port
		if port < 0 || port > 65535 {
			port = 0
		}
		if _, err := networkSetup("-setsocksfirewallproxy", service, original.Server, strconv.Itoa(port)); err != nil {
			if !missingService(err) {
				failures = append(failures, err.Error())
				continue
			}
		}
		value := "off"
		if original.Enabled {
			value = "on"
		}
		if _, err := networkSetup("-setsocksfirewallproxystate", service, value); err != nil && !missingService(err) {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		return reply{Error: "Не удалось восстановить системный прокси: " + strings.Join(failures, "; ") + "."}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return reply{Error: "Не удалось удалить состояние системного прокси."}
	}
	return reply{OK: true, Changed: true, Output: "Системный SOCKS выключен."}
}

func missingService(err error) bool {
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "unable to find") ||
		strings.Contains(text, "not a recognized") ||
		strings.Contains(text, "does not exist")
}
