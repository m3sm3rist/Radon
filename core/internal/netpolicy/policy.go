package netpolicy

import "net/netip"

var special = []netip.Prefix{netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2001:2::/48")}

func Public(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.Is6() && !netip.MustParsePrefix("2000::/3").Contains(addr) {
		return false
	}
	for _, block := range special {
		if block.Contains(addr) {
			return false
		}
	}
	return addr.Zone() == "" && !netip.MustParsePrefix("0.0.0.0/8").Contains(addr) &&
		!netip.MustParsePrefix("240.0.0.0/4").Contains(addr) &&
		!netip.MustParsePrefix("64:ff9b::/96").Contains(addr) &&
		!netip.MustParsePrefix("64:ff9b:1::/48").Contains(addr) &&
		!netip.MustParsePrefix("::/96").Contains(addr) &&
		!netip.MustParsePrefix("2002::/16").Contains(addr) &&
		!netip.MustParsePrefix("2001::/32").Contains(addr) && addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() &&
		!addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(addr) &&
		!netip.MustParsePrefix("198.18.0.0/15").Contains(addr)
}
