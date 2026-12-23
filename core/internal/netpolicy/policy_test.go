package netpolicy

import (
	"net/netip"
	"testing"
)

func TestAddressScope(t *testing.T) {
	for _, s := range []string{"::1", "::ffff:127.0.0.1", "100.64.0.1", "192.168.1.1", "0.1.2.3", "198.19.0.1", "fe80::1%en0", "192.0.2.1", "239.255.0.1", "fd00::1", "2001:db8::1"} {
		if Public(netip.MustParseAddr(s)) {
			t.Error(s)
		}
	}
	for _, s := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Error(s)
		}
	}
}
