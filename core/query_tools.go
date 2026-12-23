package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/dns/dnsmessage"
)

type toolsDial func(context.Context, string, M.Socksaddr) (net.Conn, error)

type exitProbe struct {
	IP      string `json:"ip,omitempty"`
	Country string `json:"country,omitempty"`
	Elapsed int64  `json:"ms"`
	Status  string `json:"status"`
}

func measureExit(ctx context.Context, dial toolsDial, address netip.Addr) exitProbe {
	const host = "cloudflare-dns.com"
	target := M.Socksaddr{Addr: address, Port: 443}
	start := time.Now()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, target)
		},
		TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/cdn-cgi/trace", nil)
	if err != nil {
		return exitProbe{Status: "failed"}
	}
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return exitProbe{Status: "timeout"}
		}
		return exitProbe{Status: "failed"}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return exitProbe{Status: "failed"}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil {
		return exitProbe{Status: "failed"}
	}
	ip, country := parseExit(body)
	if !ip.IsValid() || ip.Is4() != address.Is4() {
		return exitProbe{Status: "family"}
	}
	return exitProbe{IP: ip.String(), Country: country, Elapsed: time.Since(start).Milliseconds(), Status: "ok"}
}

func parseExit(body []byte) (netip.Addr, string) {
	var ip netip.Addr
	country := ""
	for _, line := range strings.Split(string(body), "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ip":
			ip, _ = netip.ParseAddr(value)
			ip = ip.Unmap()
		case "loc":
			if len(value) == 2 && value[0] >= 'A' && value[0] <= 'Z' && value[1] >= 'A' && value[1] <= 'Z' {
				country = value
			}
		}
	}
	return ip, country
}

type dnsToolAnswer struct {
	Status  string   `json:"status"`
	Records []string `json:"records,omitempty"`
	Elapsed int64    `json:"ms"`
}

type dnsToolResult struct {
	A    dnsToolAnswer `json:"A"`
	AAAA dnsToolAnswer `json:"AAAA"`
}

func compareDNSDomain(domain, host, ips string) error {
	name, err := dnsmessage.NewName(strings.TrimSuffix(domain, ".") + ".")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var addresses []netip.Addr
	for _, value := range strings.Split(ips, ",") {
		if ip, err := netip.ParseAddr(value); err == nil && isPublicTarget(ip) {
			addresses = append(addresses, ip)
		}
	}
	if len(addresses) == 0 {
		addresses, _ = (warpDialer{}).lookupHTTPS(ctx, host)
	}
	addresses = publicAnswers(addresses)
	output := make(chan dnsToolResult, 1)
	go func() { output <- queryDNSFamilies(ctx, name, host, addresses) }()
	reference := queryDNSFamilies(ctx, name, "cloudflare-dns.com", []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	return json.NewEncoder(os.Stdout).Encode(map[string]dnsToolResult{"selected": <-output, "reference": reference})
}

func queryDNSFamilies(ctx context.Context, name dnsmessage.Name, host string, addresses []netip.Addr) dnsToolResult {
	a := make(chan dnsToolAnswer, 1)
	go func() { a <- queryDNSRecords(ctx, name, dnsmessage.TypeA, host, addresses) }()
	aaaa := queryDNSRecords(ctx, name, dnsmessage.TypeAAAA, host, addresses)
	return dnsToolResult{A: <-a, AAAA: aaaa}
}

func queryDNSRecords(ctx context.Context, name dnsmessage.Name, family dnsmessage.Type, host string, addresses []netip.Addr) dnsToolAnswer {
	if len(addresses) == 0 {
		return dnsToolAnswer{Status: "resolver"}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if len(addresses) > 4 {
		addresses = addresses[:4]
	}
	result := make(chan dnsToolAnswer, len(addresses))
	question := dnsmessage.Question{Name: name, Type: family, Class: dnsmessage.ClassINET}
	for _, ip := range addresses {
		go func() {
			answer := dnsToolAnswer{Status: "error"}
			start := time.Now()
			wire, _ := (&dnsmessage.Message{
				Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{question},
			}).Pack()
			resolver := &encryptedDNS{host: host, ip: ip}
			reply, err := resolver.resolve(ctx, wire)
			if err == nil {
				answer, err = parseDNSRecords(question, reply)
			}
			if err != nil && ctx.Err() != nil {
				answer.Status = "timeout"
			}
			answer.Elapsed = time.Since(start).Milliseconds()
			result <- answer
		}()
	}
	answer := dnsToolAnswer{Status: "error"}
	for range addresses {
		current := <-result
		if current.Status != "error" && current.Status != "timeout" {
			return current
		}
		answer = current
	}
	return answer
}

func parseDNSRecords(question dnsmessage.Question, wire []byte) (dnsToolAnswer, error) {
	var response dnsmessage.Message
	if response.Unpack(wire) != nil || !response.Response || response.ID != 0 || response.Truncated ||
		len(response.Questions) != 1 || response.Questions[0].Type != question.Type || response.Questions[0].Class != question.Class ||
		!strings.EqualFold(response.Questions[0].Name.String(), question.Name.String()) {
		return dnsToolAnswer{Status: "error"}, errors.New("invalid DNS response")
	}
	answer := dnsToolAnswer{Status: response.RCode.String()}
	if response.RCode != dnsmessage.RCodeSuccess {
		return answer, nil
	}
	for _, record := range response.Answers {
		if len(answer.Records) == 20 {
			break
		}
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			if question.Type == dnsmessage.TypeA {
				answer.Records = append(answer.Records, netip.AddrFrom4(body.A).String())
			}
		case *dnsmessage.AAAAResource:
			if question.Type == dnsmessage.TypeAAAA {
				answer.Records = append(answer.Records, netip.AddrFrom16(body.AAAA).String())
			}
		}
	}
	return answer, nil
}

type exitRoute struct {
	Route string    `json:"route"`
	V4    exitProbe `json:"v4"`
	V6    exitProbe `json:"v6"`
}

func collectExits(ctx context.Context, warp warpDialer, proxy toolsDial) []exitRoute {
	v4, v6 := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")
	probe := func(route string, dial toolsDial, hasIPv6 bool) exitRoute {
		row := exitRoute{Route: route, V6: exitProbe{Status: "unavailable"}}
		if dial == nil {
			row.V4.Status = "disabled"
			row.V6.Status = "disabled"
			return row
		}
		first := make(chan exitProbe, 1)
		go func() { first <- measureExit(ctx, dial, v4) }()
		if hasIPv6 {
			row.V6 = measureExit(ctx, dial, v6)
		}
		row.V4 = <-first
		return row
	}
	w := make(chan exitRoute, 1)
	go func() { w <- probe("warp", warp.DialContext, warp.ipv6.IsValid()) }()
	p := probe("proxy", proxy, true)
	return []exitRoute{<-w, p}
}
