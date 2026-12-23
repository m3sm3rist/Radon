package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const telegramHeaderSize = 64

const (
	telegramAbridged           = 0xefefefef
	telegramIntermediate       = 0xeeeeeeee
	telegramPaddedIntermediate = 0xdddddddd
	telegramWSBufferLimit      = 2 * 1024 * 1024
)

// Production DC addresses used by Flowseal/tg-ws-proxy for direct TCP.
var telegramTCP = map[int]string{
	1: "149.154.175.50", 2: "149.154.167.51", 3: "149.154.175.100",
	4: "149.154.167.91", 5: "149.154.171.5", 203: "91.105.192.100",
}

type telegramConfig struct {
	Port          int    `json:"port"`
	Secret        string `json:"secret"`
	DC2           string `json:"dc2"`
	DC4           string `json:"dc4"`
	CDN           bool   `json:"cdn"`
	CDNTLS        bool   `json:"cdn_tls"`
	CDNMediaFirst bool   `json:"cdn_media_first"`
	CDNDomain     string `json:"cdn_domain"`
}

func runTelegramProxy(input io.Reader, output io.Writer) error {
	var config telegramConfig
	reader := bufio.NewReaderSize(input, 2048)
	line, err := reader.ReadSlice('\n')
	if err != nil || json.Unmarshal(line, &config) != nil {
		fmt.Fprintln(output, "ERROR CONFIG")
		return errors.New("invalid Telegram proxy settings")
	}
	secret, err := hex.DecodeString(config.Secret)
	if err != nil || len(secret) != 16 || config.Port < 1024 || config.Port > 65535 {
		fmt.Fprintln(output, "ERROR CONFIG")
		return errors.New("invalid Telegram proxy port or secret")
	}
	targets := map[int]string{2: config.DC2, 4: config.DC4}
	for dc, ip := range targets {
		if ip == "" {
			delete(targets, dc)
			continue
		}
		address, err := netip.ParseAddr(ip)
		if err != nil || !address.Is4() || !isPublicTarget(address) {
			fmt.Fprintln(output, "ERROR CONFIG")
			return errors.New("invalid Telegram DC address")
		}
		targets[dc] = address.String()
	}

	router := newTelegramRouter(targets, config)
	config.CDNTLS = true
	if config.CDN && config.CDNDomain == "" {
		return errors.New("Для CDN требуется свой домен")
	}
	if config.CDNDomain != "" && !validTelegramDomain(config.CDNDomain) {
		fmt.Fprintln(output, "ERROR CONFIG")
		return errors.New("invalid Telegram CDN domain")
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Port)))
	if err != nil {
		fmt.Fprintln(output, "ERROR BIND")
		return err
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, reader)
		cancel()
		_ = listener.Close()
	}()
	fmt.Fprintln(output, "READY")

	var logMu sync.Mutex
	type routeEvent struct {
		mode string
		at   time.Time
	}
	lastRoute := make(map[int]routeEvent)
	report := func(dc int, mode string) {
		logMu.Lock()
		defer logMu.Unlock()
		last := lastRoute[dc]
		if last.mode == mode && time.Since(last.at) < 30*time.Second {
			return
		}
		lastRoute[dc] = routeEvent{mode, time.Now()}
		fmt.Fprintf(output, "ROUTE %d %s\n", dc, mode)
	}

	slots := make(chan struct{}, 64)
	var workers sync.WaitGroup
	for {
		client, err := listener.Accept()
		if err != nil {
			cancel()
			workers.Wait()
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				serveTelegramClient(ctx, client, secret, router, report)
			})
		default:
			_ = client.Close()
		}
	}
}

type telegramCipherPair struct {
	send, receive cipher.Stream
}

func telegramCiphers(header, secret []byte) telegramCipherPair {
	material := header[8:56]
	backwards := make([]byte, len(material))
	for i, value := range material {
		backwards[len(material)-1-i] = value
	}
	makeStream := func(keyAndIV []byte) cipher.Stream {
		key := keyAndIV[:32]
		if len(secret) > 0 {
			digester := sha256.New()
			digester.Write(key)
			digester.Write(secret)
			key = digester.Sum(nil)
		}
		block, _ := aes.NewCipher(key)
		return cipher.NewCTR(block, keyAndIV[32:])
	}
	return telegramCipherPair{send: makeStream(material), receive: makeStream(backwards)}
}

func telegramUpstreamHeader(tail []byte) ([]byte, telegramCipherPair) {
	header := make([]byte, telegramHeaderSize)
	for {
		rand.Read(header)
		prefix := binary.LittleEndian.Uint32(header[:4])
		if header[0] == 0xef || binary.LittleEndian.Uint32(header[4:8]) == 0 {
			continue
		}
		switch prefix {
		case telegramPaddedIntermediate, telegramIntermediate, 0x44414548, 0x54534f50, 0x20544547, 0x4954504f, 0x02010316:
			continue
		}
		break
	}
	copy(header[56:62], tail[:6]) // Protocol tag and signed data center.
	ciphers := telegramCiphers(header, nil)
	var encrypted [telegramHeaderSize]byte
	ciphers.send.XORKeyStream(encrypted[:], header)
	copy(header[56:], encrypted[56:])
	return header, ciphers
}

func serveTelegramClient(ctx context.Context, client net.Conn, secret []byte, router *telegramRouter, report func(int, string)) {
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	_ = client.SetReadDeadline(time.Now().Add(8 * time.Second))
	var header [telegramHeaderSize]byte
	if _, err := io.ReadFull(client, header[:]); err != nil {
		return
	}
	local := telegramCiphers(header[:], secret)
	local.send.XORKeyStream(header[:], header[:])
	transport := binary.LittleEndian.Uint32(header[56:60])
	switch transport {
	case telegramAbridged, telegramIntermediate, telegramPaddedIntermediate:
	default:
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	dc := int(int16(binary.LittleEndian.Uint16(header[60:62])))
	media := dc < 0
	if media {
		dc = -dc
	}
	test := dc >= 10000
	if test {
		dc -= 10000
	}
	address := telegramTCP[dc]
	if test {
		address = telegramTestTCP[dc]
		signed := dc
		if media {
			signed = -signed
		}
		binary.LittleEndian.PutUint16(header[60:62], uint16(int16(signed)))
	}
	if address == "" {
		return
	}
	upstreamHeader, remote := telegramUpstreamHeader(header[56:])
	route := telegramDC{dc: dc, media: media, test: test}
	upstream, socket, mode, err := router.dial(ctx, route, address, upstreamHeader)
	if err != nil {
		if ctx.Err() == nil {
			report(dc, "UNAVAILABLE")
		}
		return
	}
	defer socket.Close()
	closeRemote := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer closeRemote()
	report(dc, mode)
	_ = socket.SetReadDeadline(time.Now().Add(12 * time.Second))
	done := make(chan struct{})
	var sent atomic.Bool
	go func() {
		defer close(done)
		plaintext := &cipher.StreamReader{S: local.send, R: telegramTrafficReader{Reader: client, sent: &sent}}
		if mode != "TCP" {
			_ = relayTelegramWSFrames(upstream, plaintext, remote.send, transport)
		} else {
			_, _ = io.Copy(&cipher.StreamWriter{S: remote.send, W: upstream}, plaintext)
		}
		_ = socket.Close()
	}()
	reply := &telegramFirstReply{Reader: upstream, socket: socket}
	n, _ := io.Copy(&cipher.StreamWriter{S: local.receive, W: client}, &cipher.StreamReader{S: remote.receive, R: reply})
	if n == 0 && sent.Load() && ctx.Err() == nil && mode != "TCP" {
		router.pause(route, telegramRouteGroup(mode))
		report(dc, "RETRY")
	}
	_ = client.Close()
	<-done
}

type telegramFirstReply struct {
	io.Reader
	socket net.Conn
}

func (r *telegramFirstReply) Read(buffer []byte) (int, error) {
	n, err := r.Reader.Read(buffer)
	if n > 0 && r.socket != nil {
		_ = r.socket.SetReadDeadline(time.Time{})
		r.socket = nil
	}
	return n, err
}

// Use the decoded transport header to put a full MTProto packet in each
// WebSocket message, independently of how the client's TCP reads are split.
func relayTelegramWSFrames(upstream io.Writer, plaintext io.Reader, encrypt cipher.Stream, transport uint32) error {
	source := bufio.NewReaderSize(plaintext, 32*1024)
	var header [4]byte
	var packet []byte
	writeFrame := func(data []byte) error {
		encrypt.XORKeyStream(data, data)
		n, err := upstream.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		return err
	}
	for {
		headerSize, payloadSize, err := readTelegramPacketHeader(source, transport, &header)
		if err != nil {
			if headerSize > 0 && err == io.ErrUnexpectedEOF {
				return writeFrame(header[:headerSize])
			}
			if err == io.EOF {
				return nil
			}
			return err
		}
		if payloadSize == 0 || payloadSize > telegramWSBufferLimit {
			// Fall back to a byte stream for unexpected lengths, preserving
			// the header and keeping memory bounded per connection.
			if err := writeFrame(header[:headerSize]); err != nil {
				return err
			}
			_, err := io.Copy(&cipher.StreamWriter{S: encrypt, W: upstream}, source)
			return err
		}
		packet = slices.Grow(packet[:0], headerSize+payloadSize)[:headerSize+payloadSize]
		copy(packet, header[:headerSize])
		payloadRead, err := io.ReadFull(source, packet[headerSize:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if writeErr := writeFrame(packet[:headerSize+payloadRead]); writeErr != nil {
			return writeErr
		}
		if err != nil {
			return nil
		}
	}
}

func readTelegramPacketHeader(source io.Reader, transport uint32, header *[4]byte) (int, int, error) {
	if transport != telegramAbridged {
		n, err := io.ReadFull(source, header[:])
		return n, int(binary.LittleEndian.Uint32(header[:]) & 0x7fffffff), err
	}
	if n, err := io.ReadFull(source, header[:1]); err != nil {
		return n, 0, err
	}
	words := int(header[0] & 0x7f) // The high bit requests a quick ACK.
	if words != 0x7f {
		return 1, 4 * words, nil
	}
	n, err := io.ReadFull(source, header[1:])
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	words = int(header[1]) | int(header[2])<<8 | int(header[3])<<16
	return 1 + n, 4 * words, err
}

type telegramTrafficReader struct {
	io.Reader
	sent *atomic.Bool
}

func (r telegramTrafficReader) Read(buffer []byte) (int, error) {
	n, err := r.Reader.Read(buffer)
	if n > 0 {
		r.sent.Store(true)
	}
	return n, err
}
