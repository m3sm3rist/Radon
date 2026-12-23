//go:build darwin

// Command radon-helper is the privileged macOS helper installed once by the
// Radon app. It listens on a per-user Unix socket and performs only the
// WireGuard/AmneziaWG up/down operations that need root, so the app no longer
// asks for an administrator password on every toggle.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

const version = "6"
const runtimeDirectory = "/var/run/radon"

var (
	allowedUID  int
	clientHash  string
	namePattern = regexp.MustCompile(`^rn[a-f0-9]{10}$`)
	linkPattern = regexp.MustCompile(`^utun[0-9]+$`)
	hashPattern = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

type request struct {
	Action    string `json:"action"`
	Name      string `json:"name"`
	Config    string `json:"config"`
	Interface string `json:"interface"`
	Port      int    `json:"port"`
}

type reply struct {
	OK        bool   `json:"ok"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
	Status    *int   `json:"status,omitempty"`
	Output    string `json:"output,omitempty"`
	Interface string `json:"interface,omitempty"`
	Directory string `json:"directory,omitempty"`
	Changed   bool   `json:"changed,omitempty"`
}

func main() {
	flag.IntVar(&allowedUID, "uid", -1, "UID allowed to use the helper")
	flag.StringVar(&clientHash, "client-hash", "", "CDHash of the authorized Radon executable")
	flag.Parse()
	if os.Geteuid() != 0 || allowedUID <= 0 || !hashPattern.MatchString(clientHash) {
		log.Fatal("radon-helper: root, an unprivileged UID and a valid client CDHash are required")
	}
	syscall.Umask(0o022)
	if err := os.Mkdir(runtimeDirectory, 0o755); err != nil && !os.IsExist(err) {
		log.Fatal(err)
	}
	info, err := os.Lstat(runtimeDirectory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		log.Fatal("radon-helper: insecure runtime directory")
	}
	// Clear this user's stale marker only. The directory is shared by helpers.
	entries, err := filepath.Glob(filepath.Join(runtimeDirectory, fmt.Sprintf("%d-rn*.name", allowedUID)))
	if err != nil {
		log.Fatal(err)
	}
	for _, entry := range entries {
		_ = os.Remove(entry)
	}
	socketPath := fmt.Sprintf("/var/run/radon-helper-%d.sock", allowedUID)
	syscall.Umask(0o077)
	_ = os.Remove(socketPath)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatalf("radon-helper: listen: %v", err)
	}
	if err := os.Chown(socketPath, allowedUID, -1); err != nil {
		log.Fatalf("radon-helper: chown socket: %v", err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		log.Fatalf("radon-helper: chmod socket: %v", err)
	}
	syscall.Umask(0o022)
	log.Printf("radon-helper %s listening for uid %d", version, allowedUID)
	restoreSystemDNS()
	if restored := clearSystemProxy(); !restored.OK {
		log.Print(restored.Error)
	}
	recoverOwnedRoute()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-signals
		tunnelLock.Lock()
		teardownActiveTunnelLocked()
		tunnelLock.Unlock()
		_ = clearSystemProxy()
		_ = listener.Close()
		os.Exit(0)
	}()
	capacity := make(chan struct{}, 8)
	for {
		connection, err := listener.Accept()
		if err != nil {
			log.Printf("radon-helper: accept: %v", err)
			return
		}
		select {
		case capacity <- struct{}{}:
			go func() { defer func() { <-capacity }(); serve(connection) }()
		default:
			connection.Close()
		}
	}
}

func serve(connection net.Conn) {
	defer connection.Close()
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok || !allowedPeer(unixConnection) {
		return
	}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	decoder := json.NewDecoder(io.LimitReader(connection, 64<<10))
	var input request
	if err := decoder.Decode(&input); err != nil {
		write(connection, reply{Error: "Некорректный запрос."})
		return
	}
	_ = connection.SetWriteDeadline(time.Now().Add(3 * time.Minute))
	write(connection, handle(input))
}

func write(connection net.Conn, value reply) {
	_ = json.NewEncoder(connection).Encode(value)
}

func allowedPeer(connection *net.UnixConn) bool {
	raw, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	var authorized bool
	err = raw.Control(func(fd uintptr) {
		authorized = peerHasHash(int(fd), allowedUID, clientHash)
	})
	return err == nil && authorized
}

func handle(input request) reply {
	switch input.Action {
	case "ping":
		return reply{OK: true, Version: version}
	case "start":
		return startTunnel(input)
	case "stop":
		return stopTunnel(input)
	case "stop-orphans":
		return stopOrphans()
	case "system-proxy-set":
		return setSystemProxy(input.Port)
	case "system-proxy-clear":
		return clearSystemProxy()
	default:
		return reply{Error: "Неизвестная команда."}
	}
}

func limit(text string) string {
	const maximum = 512 << 10
	if len(text) <= maximum {
		return text
	}
	return text[:maximum] + "\n…"
}
