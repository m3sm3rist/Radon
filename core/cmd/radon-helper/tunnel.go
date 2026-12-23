//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"radon/core/internal/netpolicy"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
)

type activeNativeTunnel struct {
	name     string
	iface    string
	endpoint netip.Addr
	dev      *device.Device
}

type savedDNSState struct {
	Services map[string]serviceDNS `json:"services"`
}

type serviceDNS struct {
	Servers []string `json:"servers"`
	Domains []string `json:"domains"`
}

var (
	tunnelLock   sync.Mutex
	activeTunnel *activeNativeTunnel
)

func dnsStatePath() string {
	return fmt.Sprintf("/var/db/radon-dns-%d.json", allowedUID)
}

func runSystemCommand(binary string, arguments ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, arguments...)
	command.Dir = "/"
	command.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/sbin:/usr/sbin:/bin:/usr/bin"}
	output, err := command.CombinedOutput()
	text := strings.TrimSpace(string(output))
	if err != nil {
		return text, fmt.Errorf("%s %s: %v: %s", filepath.Base(binary), strings.Join(arguments, " "), err, text)
	}
	return text, nil
}

func gateway(target string) string {
	out, err := runSystemCommand("/sbin/route", "-n", "get", "-inet", target)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			gw := strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
			if parsed, err := netip.ParseAddr(gw); err == nil && parsed.Is4() {
				return parsed.String()
			}
		}
	}
	return ""
}

func startTunnel(input request) reply {
	if !namePattern.MatchString(input.Name) {
		return reply{Error: "Некорректное имя туннеля."}
	}
	cfg, err := parseTunnelConfig(input.Config)
	if err != nil {
		return reply{Error: err.Error()}
	}

	tunnelLock.Lock()
	defer tunnelLock.Unlock()
	if activeTunnel != nil {
		return reply{Error: "Туннель Radon уже активен (" + activeTunnel.iface + ")."}
	}

	var logBuf strings.Builder

	tunDev, err := tun.CreateTUN("utun", cfg.MTU)
	if err != nil {
		return reply{Error: "Не удалось создать интерфейс utun: " + err.Error()}
	}
	ifaceName, err := tunDev.Name()
	if err != nil {
		_ = tunDev.Close()
		return reply{Error: "Не удалось получить имя интерфейса utun."}
	}
	fmt.Fprintf(&logBuf, "[+] Interface for %s is %s\n", input.Name, ifaceName)

	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	addedEndpoint := netip.Addr{}
	keep := false
	defer func() {
		if !keep {
			dev.Close()
			if addedEndpoint.IsValid() {
				removeEndpointRoute(addedEndpoint)
			}
		}
	}()

	if err := dev.IpcSet(cfg.uapi()); err != nil {
		return reply{Error: "Не удалось применить конфигурацию AmneziaWG."}
	}
	if err := dev.Up(); err != nil {
		return reply{Error: "Не удалось запустить устройство AmneziaWG: " + err.Error()}
	}

	if _, err := runSystemCommand("/sbin/ifconfig", ifaceName, "inet", cfg.IPv4.String()+"/32", cfg.IPv4.String(), "alias"); err != nil {
		return reply{Error: "Не удалось назначить IPv4: " + err.Error()}
	}
	// Capture both address families. With no IPv6 peer route, WG drops IPv6.
	if !cfg.IPv6.IsValid() {
		cfg.IPv6 = netip.MustParseAddr("fd4a:7261:646f:6e::1")
	}
	{
		if _, err := runSystemCommand("/sbin/ifconfig", ifaceName, "inet6", cfg.IPv6.String()+"/128", "alias"); err != nil {
			return reply{Error: "Не удалось назначить IPv6: " + err.Error()}
		}
	}
	if _, err := runSystemCommand("/sbin/ifconfig", ifaceName, "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		return reply{Error: "Не удалось поднять интерфейс: " + err.Error()}
	}

	recoverOwnedRoute()
	gw := gateway("default")
	if gw == "" {
		return reply{Error: "Не найден шлюз для IPv4-эндпоинта."}
	}
	if _, err := runSystemCommand("/sbin/route", "-q", "-n", "add", "-inet", "-host", cfg.Endpoint.Addr().String(), gw); err != nil {
		return reply{Error: "Не удалось добавить маршрут до эндпоинта: " + err.Error()}
	}
	addedEndpoint = cfg.Endpoint.Addr()
	if err := rememberRoute(addedEndpoint, gw); err != nil {
		return reply{Error: "Не удалось сохранить состояние маршрута"}
	}
	for _, args := range [][]string{
		{"-q", "-n", "add", "-inet", "0.0.0.0/1", "-interface", ifaceName},
		{"-q", "-n", "add", "-inet", "128.0.0.0/1", "-interface", ifaceName},
	} {
		if _, err := runSystemCommand("/sbin/route", args...); err != nil {
			return reply{Error: "Не удалось установить маршруты IPv4: " + err.Error()}
		}
	}
	{
		for _, args := range [][]string{
			{"-q", "-n", "add", "-inet6", "::/1", "-interface", ifaceName},
			{"-q", "-n", "add", "-inet6", "8000::/1", "-interface", ifaceName},
		} {
			if _, err := runSystemCommand("/sbin/route", args...); err != nil {
				return reply{Error: "Не удалось установить маршруты IPv6: " + err.Error()}
			}
		}
	}

	if err := os.WriteFile(markerPath(input.Name), []byte(ifaceName+"\n"), 0o644); err != nil {
		return reply{Error: "Не удалось записать состояние туннеля."}
	}
	if len(cfg.DNS) > 0 {
		if err := applySystemDNS(cfg.DNS); err != nil {
			restoreSystemDNS()
			_ = os.Remove(markerPath(input.Name))
			return reply{Error: "Не удалось применить DNS: " + err.Error()}
		}
	}

	activeTunnel = &activeNativeTunnel{
		name:     input.Name,
		iface:    ifaceName,
		endpoint: addedEndpoint,
		dev:      dev,
	}
	keep = true
	go monitorTunnel(activeTunnel, gw, cfg.DNS)
	status := 0
	return reply{
		OK:        true,
		Status:    &status,
		Output:    limit(logBuf.String()),
		Interface: ifaceName,
		Directory: runtimeDirectory,
	}
}

func stopTunnel(input request) reply {
	if !namePattern.MatchString(input.Name) || !linkPattern.MatchString(input.Interface) {
		return reply{Error: "Некорректный туннель."}
	}
	tunnelLock.Lock()
	defer tunnelLock.Unlock()

	if activeTunnel != nil && activeTunnel.name == input.Name && activeTunnel.iface == input.Interface {
		teardownActiveTunnelLocked()
		return reply{OK: true}
	}
	if _, err := net.InterfaceByName(input.Interface); err != nil {
		return reply{OK: true}
	}
	return reply{Error: "Интерфейс не принадлежит текущему помощнику. Остановите его вручную."}
}

func stopOrphans() reply {
	tunnelLock.Lock()
	defer tunnelLock.Unlock()
	teardownActiveTunnelLocked()
	return reply{OK: true}
}

func markerPath(name string) string {
	return filepath.Join(runtimeDirectory, fmt.Sprintf("%d-%s.name", allowedUID, name))
}

func removeEndpointRoute(ip netip.Addr) {
	if _, err := runSystemCommand("/sbin/route", "-q", "-n", "delete", "-inet", "-host", ip.String()); err == nil {
		_ = os.Remove(routeRecord())
	}
}

func teardownActiveTunnelLocked() {
	t := activeTunnel
	activeTunnel = nil
	if t == nil {
		return
	}
	t.dev.Close()
	if t.endpoint.IsValid() {
		removeEndpointRoute(t.endpoint)
	}
	restoreSystemDNS()
	_ = os.Remove(markerPath(t.name))
}

func routeRecord() string {
	return filepath.Join(runtimeDirectory, fmt.Sprintf("%d.endpoint", allowedUID))
}
func rememberRoute(ip netip.Addr, gw string) error {
	path := routeRecord()
	if err := os.WriteFile(path+".new", []byte(ip.String()+" "+gw), 0600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// Only a route recorded after a successful helper-owned addition is eligible for recovery.
func recoverOwnedRoute() {
	data, err := os.ReadFile(routeRecord())
	if err != nil {
		return
	}
	parts := strings.Fields(string(data))
	if len(parts) != 2 {
		return
	}
	ip, err := netip.ParseAddr(parts[0])
	if err != nil || !ip.Is4() || !netpolicy.Public(ip) {
		return
	}
	if gateway(ip.String()) == parts[1] {
		removeEndpointRoute(ip)
	}
}

// Reconcile after wake, gateway changes, lost host routes and service additions.
func monitorTunnel(t *activeNativeTunnel, gw string, dns []netip.Addr) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for range tick.C {
		tunnelLock.Lock()
		if activeTunnel != t {
			tunnelLock.Unlock()
			return
		}
		next := gateway("default")
		if next != "" && (next != gw || gateway(t.endpoint.String()) != next) {
			_, err := runSystemCommand("/sbin/route", "-q", "-n", "add", "-inet", "-host", t.endpoint.String(), next)
			if err != nil && gateway(t.endpoint.String()) == gw {
				_, err = runSystemCommand("/sbin/route", "-q", "-n", "change", "-inet", "-host", t.endpoint.String(), next)
			}
			if err == nil {
				gw = next
				err = rememberRoute(t.endpoint, next)
			}
			if err != nil {
				log.Print("route reconciliation: ", err)
			}
		}
		if len(dns) > 0 {
			if err := applySystemDNS(dns); err != nil {
				log.Print("DNS reconciliation: ", err)
			}
		}
		tunnelLock.Unlock()
	}
}
func applySystemDNS(servers []netip.Addr) error {
	services, err := enabledServices()
	if err != nil {
		return err
	}
	path := dnsStatePath()
	state := savedDNSState{Services: map[string]serviceDNS{}}
	if raw, e := os.ReadFile(path); e == nil {
		if json.Unmarshal(raw, &state) != nil || state.Services == nil {
			return errors.New("invalid DNS snapshot")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	var args []string
	for _, s := range servers {
		args = append(args, s.String())
	}
	for _, svc := range services {
		srvOut, e := networkSetup("-getdnsservers", svc)
		if e != nil {
			return e
		}
		domOut, e := networkSetup("-getsearchdomains", svc)
		if e != nil {
			return e
		}
		before := serviceDNS{Servers: parseNetworkSetupList(srvOut), Domains: parseNetworkSetupList(domOut)}
		if _, known := state.Services[svc]; !known {
			state.Services[svc] = before
			data, e := json.Marshal(state)
			if e != nil {
				return e
			}
			if e = os.WriteFile(path+".new", data, 0600); e != nil {
				return e
			}
			if e = os.Rename(path+".new", path); e != nil {
				return e
			}
		}
		if strings.Join(before.Servers, ",") != strings.Join(args, ",") {
			if _, e = networkSetup(append([]string{"-setdnsservers", svc}, args...)...); e != nil {
				return e
			}
		}
		if len(before.Domains) > 0 {
			if _, e = networkSetup("-setsearchdomains", svc, "Empty"); e != nil {
				return e
			}
		}
	}
	return nil
}
func restoreSystemDNS() {
	path := dnsStatePath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var state savedDNSState
	if json.Unmarshal(raw, &state) != nil || state.Services == nil {
		log.Print("cannot restore DNS snapshot")
		return
	}
	ok := true
	for svc, orig := range state.Services {
		for action, values := range map[string][]string{"-setdnsservers": orig.Servers, "-setsearchdomains": orig.Domains} {
			if len(values) == 0 {
				values = []string{"Empty"}
			}
			if _, err := networkSetup(append([]string{action, svc}, values...)...); err != nil && !missingService(err) {
				log.Print("DNS restore: ", err)
				ok = false
			}
		}
	}
	if ok {
		_ = os.Remove(path)
	}
}

func parseNetworkSetupList(output string) []string {
	var items []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "There aren't any") {
			continue
		}
		items = append(items, line)
	}
	return items
}
