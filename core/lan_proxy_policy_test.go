package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestPublicProxyPinsFilteredAddress(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		answers []string
		want    string
	}{
		{"private-only", []string{"10.0.0.3", "::ffff:127.0.0.1", "100.64.0.1", "fd00::1"}, ""},
		{"public-mixed", []string{"192.168.1.7", "1.1.1.1"}, "1.1.1.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var forwarded string
			dial := publicProxyDial(func(_ context.Context, _ string, target M.Socksaddr) (net.Conn, error) {
				if target.Fqdn != "" || target.Port != 443 {
					t.Fatalf("not a pinned IP and the original port: %v", target)
				}
				forwarded = target.Addr.String()
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}, func(_ context.Context, host string) ([]netip.Addr, error) {
				if host != "example.com" {
					t.Fatalf("unexpected name %s", host)
				}
				var addrs []netip.Addr
				for _, answer := range tc.answers {
					addrs = append(addrs, netip.MustParseAddr(answer))
				}
				return addrs, nil
			})
			conn, err := dial(ctx, "tcp", M.Socksaddr{Fqdn: "Example.COM.", Port: 443})
			if conn != nil {
				conn.Close()
			}
			if forwarded != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("forwarded %q: %v", forwarded, err)
			}
		})
	}
}

func TestReadBoundedInputRejectsOverflow(t *testing.T) {
	if _, err := readBoundedInput(strings.NewReader("12345"), 4); err == nil {
		t.Fatal("overlong input accepted")
	}
	if data, err := readBoundedInput(strings.NewReader("1234"), 4); err != nil || string(data) != "1234" {
		t.Fatal("valid input rejected")
	}
}
