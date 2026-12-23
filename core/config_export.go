package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
)

func exportWireGuard(path, endpoint, proto, preset string, mtu int, defaultDNS bool) (string, error) {
	peer, err := netip.ParseAddrPort(endpoint)
	if err != nil || peer.Port() == 0 || peer.Addr().Zone() != "" ||
		(proto != "wg" && proto != "awg") || mtu < 576 || mtu > 1500 {
		return "", errors.New("invalid WireGuard export settings")
	}
	data, err := readPrivateInput(path, 64<<10)
	if err != nil {
		return "", err
	}
	var credentials account
	if err := json.Unmarshal(data, &credentials); err != nil {
		return "", err
	}
	private, public, err := credentials.keys()
	if err != nil {
		return "", err
	}
	credentials.Private = base64.StdEncoding.EncodeToString(private[:])
	credentials.Public = base64.StdEncoding.EncodeToString(public[:])
	v4, err := credentials.address(false)
	if err != nil {
		return "", err
	}
	addresses := []string{v4}
	if credentials.IPv6 != "" {
		v6, err := credentials.address(true)
		if err != nil {
			return "", err
		}
		addresses = append(addresses, v6)
	}
	dns := ""
	if defaultDNS {
		dns = "1.1.1.1, 1.0.0.1"
	}
	return credentials.wireGuardConfig(peer.String(), addresses, proto, preset, mtu, dns), nil
}
