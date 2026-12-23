package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

var telegramCDNDefaults []string // Only user-configured CDN domains.

func validTelegramDomain(domain string) bool {
	if len(domain) > 243 || !strings.Contains(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func parseTelegramCDNPool(input io.Reader) []string {
	var domains []string
	scan := bufio.NewScanner(io.LimitReader(input, 16*1024))
	for scan.Scan() && len(domains) < 48 {
		domain := strings.ToLower(strings.TrimSpace(scan.Text()))
		if prefix, encoded := strings.CutSuffix(domain, ".com"); encoded && !strings.Contains(prefix, ".") {
			var letters int
			for _, c := range prefix {
				if c >= 'a' && c <= 'z' {
					letters++
				}
			}
			decoded := []byte(prefix)
			for i, char := range decoded {
				if char >= 'a' && char <= 'z' {
					decoded[i] = 'a' + (char-'a'+26-byte(letters%26))%26
				}
			}
			domain = string(decoded) + ".co.uk"
		}
		if strings.HasSuffix(domain, ".co.uk") && validTelegramDomain(domain) && !slices.Contains(domains, domain) {
			domains = append(domains, domain)
		}
	}
	return domains
}

func (r *telegramRouter) resolveRelay(ctx context.Context, host string) (netip.Addr, error) {
	r.mu.Lock()
	cached := r.resolved[host]
	r.mu.Unlock()
	if time.Now().Before(cached.until) {
		return cached.ip, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2300*time.Millisecond)
	defer cancel()
	results := make(chan []netip.Addr, 2)
	for _, provider := range []struct{ host, ip string }{
		{"cloudflare-dns.com", "1.1.1.1"}, {"dns.google", "8.8.8.8"},
	} {
		go func() {
			resolver := &encryptedDNS{host: provider.host, ip: netip.MustParseAddr(provider.ip)}
			addrs, _ := lookupDNSOverHTTPS(ctx, host, resolver, false)
			results <- addrs
		}()
	}
	for range cap(results) {
		select {
		case addrs := <-results:
			for _, addr := range addrs {
				if addr.Is4() && isPublicTarget(addr) {
					r.mu.Lock()
					r.resolved[host] = telegramDNSResult{ip: addr, until: time.Now().Add(5 * time.Minute)}
					r.mu.Unlock()
					return addr, nil
				}
			}
		case <-ctx.Done():
			return netip.Addr{}, ctx.Err()
		}
	}
	return netip.Addr{}, errors.New("CDN hostname has no public IPv4 address")
}
