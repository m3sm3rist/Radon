package main

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
)

const candidateLimit = 180
const standardIPv4Ranges = "162.159.192.0/24,162.159.193.0/24,188.114.96.0/24,188.114.97.0/24,188.114.98.0/24,188.114.99.0/24"

func candidateRanges(target string, ipv6, expanded bool) string {
	if strings.TrimSpace(target) != "" {
		return target
	}
	if ipv6 {
		return "2606:4700:d0::/48,2606:4700:d1::/48,2606:4700:100::/48"
	}
	if !expanded {
		return standardIPv4Ranges
	}
	ranges := standardIPv4Ranges + ",162.159.195.0/24,162.159.204.0/24"
	// Split the rest of 188.114.96.0/20 to give each /24 a turn.
	for i := 100; i <= 111; i++ {
		ranges += fmt.Sprintf(",188.114.%d.0/24", i)
	}
	return ranges
}

var warpPorts = []uint16{
	2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 903, 908, 928, 942, 945,
	1002, 1070, 1387, 2371, 2506, 3138, 3581, 4177, 4198, 5279, 7152, 7559, 8319, 8742, 8854,
}

func buildCandidates(target string, ipv6 bool) ([]netip.AddrPort, error) {
	var pools []netip.Prefix
	for _, value := range strings.Split(candidateRanges(target, ipv6, false), ",") {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			ip, ipErr := netip.ParseAddr(value)
			if ipErr != nil || ip.Zone() != "" {
				return nil, fmt.Errorf("некорректный адрес или CIDR: %q", value)
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Addr().Is6() != ipv6 || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("семейство адреса %s не совпадает с настройками поиска", prefix)
		}
		pools = append(pools, prefix.Masked())
	}

	// Half of each wave uses the four primary ports. The other half covers
	// every alternate port, without serial retries for an individual address.
	var candidates []netip.AddrPort
	seen := make(map[netip.AddrPort]bool)
	mainPort, altPort := 0, 0
	for i := 0; i < candidateLimit*4 && len(candidates) < candidateLimit; i++ {
		round, poolIndex := i/len(pools), i%len(pools)
		pool := pools[poolIndex]
		var port uint16
		if (poolIndex+round)%2 == 0 {
			port = warpPorts[mainPort%4]
			mainPort++
		} else {
			port = warpPorts[4+altPort%(len(warpPorts)-4)]
			altPort++
		}
		addr := netip.AddrPortFrom(randomAddress(pool), port)
		if !seen[addr] {
			seen[addr] = true
			candidates = append(candidates, addr)
		}
	}
	return candidates, nil
}

func randomAddress(prefix netip.Prefix) netip.Addr {
	base := prefix.Addr()
	if base.Is4() {
		bytes := base.As4()
		if prefix.Bits() == 24 {
			bytes[3] = byte(1 + rand.IntN(254))
			return netip.AddrFrom4(bytes)
		}
		randomizeHost(bytes[:], prefix.Bits())
		return netip.AddrFrom4(bytes)
	}
	bytes := base.As16()
	randomizeHost(bytes[:], prefix.Bits())
	return netip.AddrFrom16(bytes)
}

func randomizeHost(bytes []byte, bits int) {
	for i := bits; i < len(bytes)*8; i++ {
		bytes[i/8] |= byte(rand.Uint32()&1) << (7 - i%8)
	}
}
