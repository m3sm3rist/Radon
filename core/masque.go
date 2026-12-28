package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

type masqueProfile struct {
	Private string `json:"private_key"`
	Peer    string `json:"peer_public_key"`
	IPv4    string `json:"ipv4"`
}

type masqueCredentials struct {
	tls *tls.Config
	ip  netip.Addr
}

func loadMasqueCredentials(path string) (*masqueCredentials, error) {
	data, err := readPrivateInput(path, 64<<10)
	if err != nil {
		return nil, err
	}
	return parseMasqueCredentials(data)
}

func parseMasqueCredentials(data []byte) (*masqueCredentials, error) {
	var profile masqueProfile
	if err := json.Unmarshal(data, &profile); err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(profile.IPv4)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 || ip.As4()[0] >= 224 {
		return nil, errors.New("MASQUE profile has no IPv4 address")
	}
	der, err := base64.StdEncoding.DecodeString(profile.Private)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		pkcs8, unpackErr := x509.ParsePKCS8PrivateKey(der)
		if unpackErr != nil {
			return nil, unpackErr
		}
		var ok bool
		key, ok = pkcs8.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("invalid MASQUE client key type")
		}
	}
	peer, _ := pem.Decode([]byte(profile.Peer))
	if peer == nil {
		return nil, errors.New("missing MASQUE peer key")
	}
	parsed, err := x509.ParsePKIXPublicKey(peer.Bytes)
	if err != nil {
		return nil, err
	}
	pinned, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pinned.Curve != elliptic.P256() || key.Curve != elliptic.P256() {
		return nil, errors.New("invalid MASQUE peer key type")
	}

	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	signed, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &masqueCredentials{ip: ip, tls: &tls.Config{
		ServerName:   "consumer-masque.cloudflareclient.com",
		NextProtos:   []string{http3.NextProtoH3},
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{signed}, PrivateKey: key}},
		// The Cloudflare enrollment key is the identity, independent of the SNI.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].RawSubjectPublicKeyInfo, peer.Bytes) {
				if len(state.PeerCertificates) > 0 && pinned.Equal(state.PeerCertificates[0].PublicKey) {
					return nil
				}
				return errors.New("MASQUE endpoint key does not match the enrolled pin")
			}
			return nil
		},
	}}, nil
}

var masqueURI = uritemplate.MustNew("https://cloudflareaccess.com")

// Cloudflare CONNECT-IP settings match the QUIC transport used by usque and Warpscout.
func dialMasque(ctx context.Context, socket *net.UDPConn, address netip.AddrPort, tlsConfig *tls.Config) (*connectip.Conn, func(), error) {
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: 20}
	connection, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(address), tlsConfig.Clone(), &quic.Config{
		EnableDatagrams: true, KeepAlivePeriod: 15 * time.Second,
		HandshakeIdleTimeout: 3 * time.Second, MaxIdleTimeout: 35 * time.Second,
	})
	if err != nil {
		transport.Close()
		return nil, nil, err
	}
	h3 := &http3.Transport{EnableDatagrams: true, DisableCompression: true, AdditionalSettings: map[uint64]uint64{0x276: 1}}
	cleanup := func() {
		connection.CloseWithError(0, "")
		h3.Close()
		transport.Close()
	}
	// Closing QUIC also interrupts the extended CONNECT response wait.
	stop := context.AfterFunc(ctx, func() { connection.CloseWithError(0, "") })
	tunnel, _, err := connectip.Dial(ctx, h3.NewClientConn(connection), masqueURI, "cf-connect-ip", http.Header{"User-Agent": {""}}, true)
	if !stop() || err != nil {
		cleanup()
		if err == nil {
			err = ctx.Err()
		}
		return nil, nil, masqueConnectError{err}
	}
	return tunnel, func() { tunnel.Close(); cleanup() }, nil
}

type masqueConnectError struct{ error }

func (e masqueConnectError) Unwrap() error { return e.error }

func dialMasqueH2(ctx context.Context, socket net.Conn, config *tls.Config) (*connectip.Conn, func(), error) {
	clientConfig := config.Clone()
	clientConfig.NextProtos = []string{"h2"}
	secured := tls.Client(socket, clientConfig)
	if err := secured.HandshakeContext(ctx); err != nil {
		return nil, nil, err
	}
	if secured.ConnectionState().NegotiatedProtocol != "h2" {
		return nil, nil, errors.New("MASQUE server did not negotiate HTTP/2")
	}
	transport, err := http2.ConfigureTransports(&http.Transport{})
	if err != nil {
		return nil, nil, masqueConnectError{err}
	}
	h2, err := transport.NewClientConn(secured)
	if err != nil {
		return nil, nil, masqueConnectError{err}
	}
	client := &http.Client{Transport: h2, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	headers := http.Header{"User-Agent": {""}, "Cf-Connect-Proto": {"cf-connect-ip"}, "Pq-Enabled": {"false"}}
	tunnel, _, err := connectip.DialH2(ctx, client, masqueURI, headers)
	if err != nil {
		h2.Close()
		return nil, nil, masqueConnectError{err}
	}
	return tunnel, func() { socket.Close(); tunnel.Close(); h2.Close() }, nil
}

type masqueStats struct {
	Attempts  int `json:"attempts"`
	Secured   int `json:"secured"`
	Connected int `json:"connected"`
}

type masqueReport struct {
	Hits []hit       `json:"hits"`
	QUIC masqueStats `json:"quic"`
	H2   masqueStats `json:"h2"`
}

type masqueCandidate struct {
	address netip.AddrPort
	h2      bool
}

func masqueCandidates(expanded, fallback, retryQUIC bool) []masqueCandidate {
	var candidates []masqueCandidate
	add := func(address netip.Addr, ports []uint16, h2 bool) {
		for _, port := range ports {
			candidates = append(candidates, masqueCandidate{netip.AddrPortFrom(address, port), h2})
		}
	}
	anchors := []string{"162.159.198.1", "162.159.198.2", "162.159.197.1", "162.159.197.2"}
	quicPorts := []uint16{443, 500, 1701, 4500, 4443, 8443, 8095}
	if !fallback || retryQUIC {
		for _, ip := range anchors {
			add(netip.MustParseAddr(ip), quicPorts, false)
		}
	}
	if fallback {
		for _, ip := range []string{"162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"} {
			add(netip.MustParseAddr(ip), []uint16{443, 8443, 4443, 4500}, true)
		}
		for _, ip := range anchors[2:] {
			add(netip.MustParseAddr(ip), []uint16{443}, true)
		}
	}
	if expanded {
		pool := netip.MustParsePrefix("162.159.197.0/24")
		seen := make(map[netip.Addr]bool)
		// .3 and .4 are the documented connectivity-check hosts.
		for _, ip := range []string{"162.159.197.1", "162.159.197.2", "162.159.197.3", "162.159.197.4"} {
			seen[netip.MustParseAddr(ip)] = true
		}
		for len(seen) < 10 {
			addr := randomAddress(pool)
			if seen[addr] {
				continue
			}
			seen[addr] = true
			if fallback {
				add(addr, []uint16{443}, true)
			} else {
				add(addr, quicPorts, false)
			}
		}
	}
	return candidates
}

type masqueAttempt struct {
	h2    bool
	stage int
	hit   hit
}

func (c masqueCandidate) probe(ctx context.Context, profile *masqueCredentials, sockets probeSocketControl) masqueAttempt {
	result := masqueAttempt{h2: c.h2}
	var tunnel *connectip.Conn
	var cleanup func()
	var err error
	start := time.Now()
	variant := "h3"
	if c.h2 {
		variant = "h2"
		socket, dialErr := (&net.Dialer{Control: sockets}).DialContext(ctx, "tcp4", c.address.String())
		if dialErr != nil {
			return result
		}
		defer socket.Close()
		tunnel, cleanup, err = dialMasqueH2(ctx, socket, profile.tls)
	} else {
		socket, listenErr := (&net.ListenConfig{Control: sockets}).ListenPacket(ctx, "udp4", "0.0.0.0:0")
		if listenErr != nil {
			return result
		}
		defer socket.Close()
		tunnel, cleanup, err = dialMasque(ctx, socket.(*net.UDPConn), c.address, profile.tls)
	}
	if err != nil {
		var connectErr masqueConnectError
		if errors.As(err, &connectErr) {
			result.stage = 1
		}
		return result
	}
	defer cleanup()
	result.stage = 2
	elapsed := time.Since(start)
	if verifyMasqueData(ctx, tunnel, profile.ip) == nil {
		result.hit = hit{Address: c.address.String(), RTT: float64(elapsed) / float64(time.Millisecond), Variant: variant}
	}
	return result
}

func scanMasque(parent context.Context, profile *masqueCredentials, maxHits int, expanded bool, trace scanTrace, sockets probeSocketControl) masqueReport {
	report := masqueReport{Hits: []hit{}}
	round := func(fallback bool, budget time.Duration) {
		ctx, cancel := context.WithTimeout(parent, budget)
		defer cancel()
		candidates := masqueCandidates(expanded, fallback, fallback && len(report.Hits) == 0)
		label := "QUIC"
		if fallback {
			label = "резерв HTTP/2"
		}
		trace.log("MASQUE %s: %d кандидатов, до %d мс", label, len(candidates), budget.Milliseconds())
		results := make(chan masqueAttempt, len(candidates))
		var workers sync.WaitGroup
		for _, candidate := range candidates {
			workers.Go(func() {
				start := time.Now()
				result := candidate.probe(ctx, profile, sockets)
				transport := "QUIC"
				if candidate.h2 {
					transport = "HTTP/2"
				}
				status := "защищённое соединение не подтверждено"
				switch {
				case result.hit.Address != "":
					status = "CONNECT-IP и DNS внутри туннеля подтверждены"
				case ctx.Err() == context.Canceled:
					status = "проверка отменена"
				case result.stage == 2:
					status = "CONNECT-IP открыт, DNS внутри туннеля без ответа"
				case result.stage == 1:
					status = "защищённое соединение открыто, CONNECT-IP не подтвердился"
				}
				trace.log("%s %s: %s · %d мс", candidate.address, transport, status, time.Since(start).Milliseconds())
				results <- result
			})
		}
		go func() { workers.Wait(); close(results) }()
		for result := range results {
			stats := &report.QUIC
			if result.h2 {
				stats = &report.H2
			}
			stats.Attempts++
			if result.stage >= 1 {
				stats.Secured++
			}
			if result.stage >= 2 {
				stats.Connected++
			}
			if result.hit.Address != "" && len(report.Hits) < maxHits {
				report.Hits = append(report.Hits, result.hit)
				if len(report.Hits) == maxHits {
					cancel()
				}
			}
		}
	}
	trace.log("Пулы MASQUE: 162.159.197.0/24, 162.159.198.0/24; резервные адреса 162.159.199.0/24")
	round(false, 3*time.Second)
	if (len(report.Hits) == 0 || expanded && len(report.Hits) < maxHits) && parent.Err() == nil {
		round(true, 4*time.Second)
	}
	sort.Slice(report.Hits, func(i, j int) bool { return report.Hits[i].RTT < report.Hits[j].RTT })
	return report
}

// A CONNECT response can succeed even on a network that drops the IP datagrams.
func verifyMasqueData(ctx context.Context, tunnel *connectip.Conn, local netip.Addr) error {
	stop := context.AfterFunc(ctx, func() { tunnel.Close() })
	defer stop()
	resolvers := [][4]byte{{1, 1, 1, 1}, {1, 0, 0, 1}}
	client := local.As4()
	var nonce [4]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	port := binary.BigEndian.Uint16(nonce[:2]) | 0xc000
	id := binary.BigEndian.Uint16(nonce[2:])
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("one.one.one.one."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	payload, err := query.Pack()
	if err != nil {
		return err
	}

	const ipSize, udpSize = 20, 8
	packet := make([]byte, ipSize+udpSize+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:16], client[:])
	binary.BigEndian.PutUint16(packet[20:], port)
	binary.BigEndian.PutUint16(packet[22:], 53)
	binary.BigEndian.PutUint16(packet[24:], uint16(udpSize+len(payload)))
	copy(packet[28:], payload)
	for _, resolver := range resolvers {
		copy(packet[16:20], resolver[:])
		packet[8] = 64
		binary.BigEndian.PutUint16(packet[26:], 0)
		binary.BigEndian.PutUint16(packet[26:], udpChecksumIPv4(client, resolver, packet[20:]))
		if _, err := tunnel.WritePacket(packet); err != nil {
			return fmt.Errorf("send MASQUE DNS probe: %w", err)
		}
	}
	buf := make([]byte, 1500)
	for {
		n, err := tunnel.ReadPacket(buf, true)
		if err != nil {
			return err
		}
		if n < 28 || buf[0]>>4 != 4 || buf[9] != 17 ||
			([4]byte(buf[12:16]) != resolvers[0] && [4]byte(buf[12:16]) != resolvers[1]) || !bytes.Equal(buf[16:20], client[:]) {
			continue
		}
		header := int(buf[0]&15) * 4
		if header < ipSize || n < header+udpSize {
			continue
		}
		udp := buf[header:n]
		length := int(binary.BigEndian.Uint16(udp[4:6]))
		if length < udpSize || length > len(udp) || binary.BigEndian.Uint16(udp[:2]) != 53 ||
			binary.BigEndian.Uint16(udp[2:4]) != port {
			continue
		}
		var reply dnsmessage.Message
		if reply.Unpack(udp[udpSize:length]) == nil && reply.ID == id && reply.Response &&
			len(reply.Questions) == 1 && reply.Questions[0] == question {
			return nil
		}
	}
}

func udpChecksumIPv4(source, destination [4]byte, data []byte) uint16 {
	sum := uint32(17 + len(data))
	for _, address := range [][4]byte{source, destination} {
		sum += uint32(binary.BigEndian.Uint16(address[:2])) + uint32(binary.BigEndian.Uint16(address[2:]))
	}
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	if checksum := ^uint16(sum); checksum != 0 {
		return checksum
	}
	return 0xffff
}
