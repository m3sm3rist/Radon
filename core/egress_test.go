package main

import (
	"encoding/base64"
	"testing"
)

func TestProxyURI(t *testing.T) {
	const uuid = "de305d54-75b4-431b-adb2-eb6b9e546014"
	userinfo := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:p@ss"))
	legacy := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:p@ss@proxy.example:8443"))
	for _, uri := range []string{
		"ss://" + userinfo + "@proxy.example:8443#SIP002",
		"ss://" + legacy + "#Legacy",
		"vless://" + uuid + "@proxy.example:443?type=tcp&security=tls&sni=proxy.example",
	} {
		proxy, err := parseEgress(uri, warpDialer{})
		if err != nil || proxy.server.Fqdn != "proxy.example" {
			t.Fatalf("parse proxy profile: %v", err)
		}
	}
	for _, uri := range []string{
		"vless://bad@example.com:443", "socks5://proxy.example:1080", "vless://" + uuid + "@proxy.example:443?security=none", "ss://" + userinfo + "@127.0.0.1:8080", "ss://" + userinfo + "@100.64.0.1:8080",
		"vless://" + uuid + "@proxy.example:443?type=grpc",
		"ss://bad@example.com:443",
	} {
		if _, err := parseEgress(uri, warpDialer{}); err == nil {
			t.Fatal("accepted an invalid or unsupported profile")
		}
	}
}
