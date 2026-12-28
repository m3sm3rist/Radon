//go:build android || radon_route_test

package main

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestPathQueryPadding(t *testing.T) {
	for _, size := range []int{0, 1280, 1320, 1360, 1400, 1440} {
		packet := pathQuery(size, 1234)
		var m dnsmessage.Message
		if err := m.Unpack(packet); err != nil {
			t.Fatal(err)
		}
		if m.ID != 1234 || len(m.Questions) != 1 || m.Response {
			t.Fatalf("invalid query at %d", size)
		}
		if size == 0 {
			if len(m.Additionals) != 0 {
				t.Fatal("unexpected padding")
			}
			continue
		}
		if len(packet)+28 != size || len(m.Additionals) != 1 || m.Additionals[0].Header.Type != dnsmessage.TypeOPT {
			t.Fatalf("bad EDNS padding at %d", size)
		}
	}
}
