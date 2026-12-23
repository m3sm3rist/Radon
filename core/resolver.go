package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/dns/dnsmessage"
)

const encryptedDNSAddress = "198.18.0.53"

type encryptedDNS struct {
	host      string
	ip        netip.Addr
	warp      warpDialer
	https     atomic.Bool
	transport atomic.Pointer[http.Transport]
}

func (d *encryptedDNS) dial(ctx context.Context) (net.Conn, error) {
	config := &tls.Config{ServerName: d.host, MinVersion: tls.VersionTLS12}
	address := net.JoinHostPort(d.host, "853")
	if d.ip.IsValid() {
		address = net.JoinHostPort(d.ip.String(), "853")
	}
	if !d.warp.ip.IsValid() {
		return (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", address)
	}
	conn, err := d.warp.DialContext(ctx, "tcp", M.ParseSocksaddr(address))
	if err != nil {
		return nil, err
	}
	secured := tls.Client(conn, config)
	if err := secured.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return secured, nil
}

func dnsCheck(ctx context.Context, exchange func(context.Context, []byte) ([]byte, error)) error {
	var randID [2]byte
	if _, err := rand.Read(randID[:]); err != nil {
		return err
	}
	id := binary.BigEndian.Uint16(randID[:])
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	message := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{question}}
	query, err := message.Pack()
	if err != nil {
		return err
	}
	reply, err := exchange(ctx, query)
	if err != nil {
		return err
	}
	if message.Unpack(reply) != nil || !message.Response || message.ID != id || message.RCode != dnsmessage.RCodeSuccess ||
		len(message.Questions) != 1 || !strings.EqualFold(message.Questions[0].Name.String(), question.Name.String()) ||
		message.Questions[0].Type != question.Type || message.Questions[0].Class != question.Class {
		return errors.New("DNS did not return a valid response")
	}
	for _, answer := range message.Answers {
		if _, ok := answer.Body.(*dnsmessage.AResource); ok {
			return nil
		}
	}
	return errors.New("DNS response has no A record")
}

func (d *encryptedDNS) resolve(ctx context.Context, query []byte) ([]byte, error) {
	if !d.https.Load() {
		dotCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		reply, err := d.resolveTLS(dotCtx, query)
		cancel()
		if err == nil {
			return reply, nil
		}
	}
	reply, err := d.resolveHTTPS(ctx, query)
	d.https.Store(err == nil)
	return reply, err
}

func (d *encryptedDNS) resolveTLS(ctx context.Context, query []byte) ([]byte, error) {
	conn, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	return exchangeDNS(conn, query)
}

func (d *encryptedDNS) resolveHTTPS(ctx context.Context, query []byte) ([]byte, error) {
	address := net.JoinHostPort(d.host, "443")
	if d.ip.IsValid() {
		address = net.JoinHostPort(d.ip.String(), "443")
	}
	transport := d.transport.Load()
	if transport == nil {
		transport = &http.Transport{IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 12,
			TLSClientConfig:   &tls.Config{ServerName: d.host, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if d.warp.ip.IsValid() {
					conn, err := d.warp.DialContext(ctx, network, M.ParseSocksaddr(address))
					if err == nil {
						conn.SetDeadline(time.Time{})
					}
					return conn, err
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
		}
		if !d.transport.CompareAndSwap(nil, transport) {
			transport = d.transport.Load()
		}
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+d.host+"/dns-query", bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	reply, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		return nil, errors.New("DNS over HTTPS returned an error")
	}
	data, err := io.ReadAll(io.LimitReader(reply.Body, 65536))
	if len(data) < 12 || len(data) > 65535 {
		return nil, errors.New("invalid DNS response")
	}
	return data, err
}

func exchangeDNS(conn net.Conn, query []byte) ([]byte, error) {
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := conn.Write(append(frame, query...)); err != nil {
		return nil, err
	}
	return readDNSFrame(conn)
}

func readDNSFrame(reader io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(header[:]))
	if len(msg) < 12 {
		return nil, errors.New("invalid DNS message")
	}
	_, err := io.ReadFull(reader, msg)
	return msg, err
}

func (w warpDialer) lookupHTTPS(ctx context.Context, host string) ([]netip.Addr, error) {
	return lookupDNSOverHTTPS(ctx, host, &encryptedDNS{
		host: "cloudflare-dns.com", ip: netip.MustParseAddr("1.1.1.1"), warp: w,
	}, w.ipv6.IsValid())
}

func lookupDNSOverHTTPS(ctx context.Context, host string, resolver *encryptedDNS, ipv6 bool) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, err
	}
	types := []dnsmessage.Type{dnsmessage.TypeA}
	if ipv6 {
		types = append(types, dnsmessage.TypeAAAA)
	}
	var addresses []netip.Addr
	for _, family := range types {
		query := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: name, Type: family, Class: dnsmessage.ClassINET}}}
		wire, err := query.Pack()
		if err != nil {
			return nil, err
		}
		short, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
		reply, err := resolver.resolveHTTPS(short, wire)
		cancel()
		if err != nil {
			continue
		}
		var response dnsmessage.Message
		if response.Unpack(reply) != nil || !response.Response || response.ID != query.ID || response.RCode != dnsmessage.RCodeSuccess {
			continue
		}
		for _, answer := range response.Answers {
			switch record := answer.Body.(type) {
			case *dnsmessage.AResource:
				addresses = append(addresses, netip.AddrFrom4(record.A))
			case *dnsmessage.AAAAResource:
				addresses = append(addresses, netip.AddrFrom16(record.AAAA))
			}
		}
		if len(addresses) > 0 {
			return addresses, nil
		}
	}
	return nil, errors.New("no usable address in DNS response")
}

func publicAnswers(addrs []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		if isPublicTarget(a) {
			out = append(out, a)
		}
	}
	return out
}
func checkDNSHost(host, addressList string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	var addresses []netip.Addr
	for _, address := range strings.Split(addressList, ",") {
		if ip, err := netip.ParseAddr(address); err == nil && isPublicTarget(ip) {
			addresses = append(addresses, ip)
		}
	}
	if len(addresses) == 0 {
		// The static Android binary has no Android system resolver. If Android
		// supplied no addresses, query a pinned HTTPS bootstrap endpoint.
		var err error
		addresses, err = (warpDialer{}).lookupHTTPS(ctx, host)
		if err != nil {
			return fmt.Errorf("bootstrap: %w", err)
		}
	}
	addresses = publicAnswers(addresses)
	if len(addresses) == 0 {
		return errors.New("no public DNS address")
	}
	if len(addresses) > 4 {
		addresses = addresses[:4]
	}
	type result struct {
		protocol string
		elapsed  time.Duration
		err      error
	}
	results := make(chan result, len(addresses)*2)
	for _, address := range addresses {
		dns := &encryptedDNS{host: host, ip: address}
		for _, path := range []struct {
			name     string
			exchange func(context.Context, []byte) ([]byte, error)
		}{{"DoT", dns.resolveTLS}, {"DoH", dns.resolveHTTPS}} {
			go func() {
				start := time.Now()
				err := dnsCheck(ctx, path.exchange)
				results <- result{path.name, time.Since(start), err}
			}()
		}
	}
	var dotError, dohError error
	for range cap(results) {
		probe := <-results
		if probe.err == nil {
			_, err := fmt.Fprintf(os.Stdout, "%s %d\n", probe.protocol, probe.elapsed.Milliseconds())
			return err
		}
		if probe.protocol == "DoT" {
			dotError = probe.err
		} else {
			dohError = probe.err
		}
	}
	return fmt.Errorf("DoT: %v; DoH: %v", dotError, dohError)
}
