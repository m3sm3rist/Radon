package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

var telegramTestTCP = map[int]string{1: "149.154.175.10", 2: "149.154.167.40", 3: "149.154.175.117"}
var telegramWriteBuffers sync.Pool

type telegramDC struct {
	dc          int
	media, test bool
}

type telegramRouteKey struct {
	target telegramDC
	group  string
}

type telegramDNSResult struct {
	ip    netip.Addr
	until time.Time
}

type telegramRouter struct {
	targets       map[int]string
	config        telegramConfig
	mu            sync.Mutex
	pool          []string
	preferred     map[int]string
	turn          int
	blocked       map[telegramRouteKey]time.Time
	rateLimit     map[string]time.Time
	resolved      map[string]telegramDNSResult
	dialBudget    chan struct{}
	dialWebSocket func(context.Context, string, string, *tls.Config, []byte) (*telegramWebSocket, net.Conn, error)
}

func newTelegramRouter(targets map[int]string, config telegramConfig) *telegramRouter {
	config.CDNTLS = true
	pool := slices.Clone(telegramCDNDefaults)
	if config.CDNDomain != "" {
		pool = []string{config.CDNDomain}
	}
	return &telegramRouter{
		targets: targets, config: config, pool: pool, preferred: make(map[int]string),
		blocked: make(map[telegramRouteKey]time.Time), rateLimit: make(map[string]time.Time),
		resolved: make(map[string]telegramDNSResult), dialBudget: make(chan struct{}, 4),
		dialWebSocket: dialTelegramWebSocket,
	}
}

func telegramRouteGroup(mode string) string {
	if strings.HasPrefix(mode, "CDN_") {
		return "CDN"
	}
	return "WSS"
}

func (r *telegramRouter) pause(target telegramDC, group string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blocked[telegramRouteKey{target, group}] = time.Now().Add(20 * time.Second)
}

func (r *telegramRouter) available(target telegramDC, group string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Now().After(r.blocked[telegramRouteKey{target, group}])
}

func (r *telegramRouter) dial(ctx context.Context, target telegramDC, tcpIP string, init []byte) (io.ReadWriter, net.Conn, string, error) {
	groups := []string{"WSS", "CDN"}
	if r.config.CDNMediaFirst && target.media {
		groups[0], groups[1] = groups[1], groups[0]
	}
	for _, group := range groups {
		if !r.available(target, group) {
			continue
		}
		if group == "WSS" {
			ip := r.targets[target.dc]
			if ip == "" || target.test {
				continue
			}
			hosts := [2]string{fmt.Sprintf("kws%d.web.telegram.org", target.dc), fmt.Sprintf("kws%d-1.web.telegram.org", target.dc)}
			if target.media {
				hosts[0], hosts[1] = hosts[1], hosts[0]
			}
			for _, host := range hosts {
				ws, raw, err := r.dialWebSocket(ctx, net.JoinHostPort(ip, "443"), "wss://"+host+"/apiws", telegramTLS(host), init)
				if err == nil {
					return ws, raw, "WSS", nil
				}
				if errors.Is(err, context.DeadlineExceeded) {
					break // Changing the hostname cannot fix a timed-out address.
				}
			}
		} else {
			if !r.config.CDN || target.test {
				continue
			}
			if ws, socket := r.dialCDN(ctx, target.dc, init); socket != nil {
				return ws, socket, "CDN_WSS", nil
			}
		}
		if ctx.Err() == nil {
			r.pause(target, group)
		}
	}
	dialer := net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	socket, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(tcpIP, "443"))
	if err != nil {
		return nil, nil, "", err
	}
	_ = socket.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := socket.Write(init); err != nil {
		_ = socket.Close()
		return nil, nil, "", err
	}
	_ = socket.SetWriteDeadline(time.Time{})
	return socket, socket, "TCP", nil
}

func telegramTLS(host string) *tls.Config {
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
}

type telegramWebSocket struct {
	*websocket.Conn
	reader io.Reader
}

func (w *telegramWebSocket) Read(p []byte) (int, error) {
	for {
		if w.reader == nil {
			messageType, reader, err := w.NextReader()
			if err != nil {
				return 0, err
			}
			if messageType != websocket.BinaryMessage {
				continue
			}
			w.reader = reader
		}
		n, err := w.reader.Read(p)
		if err != io.EOF {
			return n, err
		}
		w.reader = nil
		if n != 0 {
			return n, nil
		}
	}
}

func (w *telegramWebSocket) Write(p []byte) (int, error) {
	if err := w.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

type telegramWebSocketStatus struct {
	code       int
	retryAfter time.Duration
}

func (e telegramWebSocketStatus) Error() string { return fmt.Sprintf("WebSocket HTTP %d", e.code) }

func dialTelegramWebSocket(ctx context.Context, address, location string, tlsConfig *tls.Config, init []byte) (*telegramWebSocket, net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	network := net.Dialer{KeepAlive: 30 * time.Second}
	dialer := websocket.Dialer{
		Subprotocols: []string{"binary"}, TLSClientConfig: tlsConfig,
		// Hold at most one complete MTProto packet so large media packets keep
		// a single WebSocket frame even when the library masks client writes.
		WriteBufferSize: telegramWSBufferLimit + 4, WriteBufferPool: &telegramWriteBuffers,
		NetDialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return network.DialContext(ctx, "tcp", address)
		},
	}
	conn, response, err := dialer.DialContext(ctx, location, nil)
	if err != nil {
		if response != nil {
			defer response.Body.Close()
			retry, _ := strconv.Atoi(response.Header.Get("Retry-After"))
			return nil, nil, telegramWebSocketStatus{code: response.StatusCode, retryAfter: time.Duration(retry) * time.Second}
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, nil, err
	}
	ws := &telegramWebSocket{Conn: conn}
	ws.SetReadLimit(16 * 1024 * 1024)
	if len(init) != 0 {
		if err := writeTelegramHeader(ctx, ws, init); err != nil {
			_ = conn.UnderlyingConn().Close()
			return nil, nil, err
		}
	}
	return ws, conn.UnderlyingConn(), nil
}

func writeTelegramHeader(ctx context.Context, ws *telegramWebSocket, init []byte) error {
	deadline := time.Now().Add(time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	_ = ws.SetWriteDeadline(deadline)
	_, err := ws.Write(init)
	_ = ws.SetWriteDeadline(time.Time{})
	return err
}

func (r *telegramRouter) cdnCandidates(dc int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var candidates []string
	now := time.Now()
	if preferred := r.preferred[dc]; preferred != "" && now.After(r.rateLimit[preferred]) {
		candidates = append(candidates, preferred)
	}
	for i := 0; i < len(r.pool) && len(candidates) < 4; i++ {
		base := r.pool[(r.turn+i)%len(r.pool)]
		if now.After(r.rateLimit[base]) && !slices.Contains(candidates, base) {
			candidates = append(candidates, base)
		}
	}
	if len(r.pool) > 0 {
		r.turn = (r.turn + 4) % len(r.pool)
	}
	return candidates
}

func (r *telegramRouter) dialCDN(ctx context.Context, dc int, init []byte) (*telegramWebSocket, net.Conn) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	type connected struct {
		ws     *telegramWebSocket
		socket net.Conn
		base   string
	}
	results := make(chan connected)
	candidates := r.cdnCandidates(dc)
	for _, base := range candidates {
		go func() {
			ws, socket := r.tryCDN(ctx, dc, base)
			select {
			case results <- connected{ws, socket, base}:
			case <-ctx.Done():
				if socket != nil {
					_ = socket.Close()
				}
			}
		}()
	}
	for range candidates {
		select {
		case result := <-results:
			if result.socket == nil {
				continue
			}
			if err := writeTelegramHeader(ctx, result.ws, init); err != nil {
				_ = result.socket.Close()
				continue
			}
			r.mu.Lock()
			r.preferred[dc] = result.base
			r.mu.Unlock()
			return result.ws, result.socket
		case <-ctx.Done():
			return nil, nil
		}
	}
	return nil, nil
}

func (r *telegramRouter) tryCDN(ctx context.Context, dc int, base string) (*telegramWebSocket, net.Conn) {
	select {
	case r.dialBudget <- struct{}{}:
		defer func() { <-r.dialBudget }()
	case <-ctx.Done():
		return nil, nil
	}
	host := fmt.Sprintf("kws%d.%s", dc, base)
	ip, err := r.resolveRelay(ctx, host)
	if err != nil {
		return nil, nil
	}
	scheme, port, tlsConfig := "wss", "443", telegramTLS(host)
	ws, socket, err := r.dialWebSocket(ctx, net.JoinHostPort(ip.String(), port), scheme+"://"+host+"/apiws", tlsConfig, nil)
	if err == nil {
		return ws, socket
	}
	var status telegramWebSocketStatus
	if errors.As(err, &status) && status.code == http.StatusTooManyRequests {
		r.mu.Lock()
		r.rateLimit[base] = time.Now().Add(min(max(status.retryAfter, 45*time.Second), 5*time.Minute))
		r.mu.Unlock()
	}
	return nil, nil
}
