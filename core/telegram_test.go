package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestTelegramWSSKeepsMTProtoBoundaries(t *testing.T) {
	medium := bytes.Repeat([]byte{0x84}, 508)
	for _, test := range []struct {
		name          string
		transport     uint32
		first, second []byte
	}{
		{"abridged with quick ACK", telegramAbridged,
			append([]byte{0xff, 127, 0, 0}, medium...), []byte{0x81, 1, 2, 3, 4}},
		{"intermediate", telegramIntermediate,
			[]byte{4, 0, 0, 0x80, 1, 2, 3, 4}, []byte{4, 0, 0, 0, 5, 6, 7, 8}},
		{"padded intermediate", telegramPaddedIntermediate,
			[]byte{5, 0, 0, 0x80, 1, 2, 3, 4, 99}, []byte{4, 0, 0, 0, 5, 6, 7, 8}},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The header arrives in pieces; the last read also contains a
			// second packet. Neither should determine WebSocket boundaries.
			last := append(bytes.Clone(test.first[5:]), test.second...)
			source := io.MultiReader(bytes.NewReader(test.first[:1]), bytes.NewReader(test.first[1:5]), bytes.NewReader(last))
			frames := collectTelegramFrames(t, source, test.transport)
			if len(frames) != 2 || !bytes.Equal(frames[0], test.first) || !bytes.Equal(frames[1], test.second) {
				t.Fatalf("unexpected WebSocket frames: %d for two MTProto packets", len(frames))
			}
		})
	}
}

func TestTelegramWSSPreservesPartialAndUnexpectedPackets(t *testing.T) {
	oversized := binary.LittleEndian.AppendUint32(nil, telegramWSBufferLimit+1)
	for _, test := range []struct {
		name      string
		transport uint32
		payload   []byte
	}{
		{"partial header", telegramIntermediate, []byte{4, 0}},
		{"partial long abridged header", telegramAbridged, []byte{0xff}},
		{"partial payload", telegramPaddedIntermediate, []byte{4, 0, 0, 0, 1, 2, 3}},
		{"zero length", telegramIntermediate, []byte{0, 0, 0, 0, 1, 2, 3}},
		{"oversized length", telegramIntermediate, append(oversized, 1, 2, 3)},
	} {
		t.Run(test.name, func(t *testing.T) {
			frames := collectTelegramFrames(t, bytes.NewReader(test.payload), test.transport)
			if !bytes.Equal(bytes.Join(frames, nil), test.payload) {
				t.Fatalf("stream changed across frames: %x", frames)
			}
		})
	}
}

type telegramTestFrames [][]byte

func (frames *telegramTestFrames) Write(data []byte) (int, error) {
	*frames = append(*frames, bytes.Clone(data))
	return len(data), nil
}

func collectTelegramFrames(t *testing.T, source io.Reader, transport uint32) telegramTestFrames {
	t.Helper()
	var frames telegramTestFrames
	cipherHeader := bytes.Repeat([]byte{75}, telegramHeaderSize)
	encrypt := telegramCiphers(cipherHeader, nil).send
	if err := relayTelegramWSFrames(&frames, source, encrypt, transport); err != nil {
		t.Fatal(err)
	}
	decrypt := telegramCiphers(cipherHeader, nil).send
	for _, frame := range frames {
		decrypt.XORKeyStream(frame, frame)
	}
	return frames
}

func TestTelegramTransportRekeysBothDirections(t *testing.T) {
	secret := bytes.Repeat([]byte{83}, 16)
	clientInit := make([]byte, 64)
	for i := range clientInit {
		clientInit[i] = byte(i)
	}
	// Padded intermediate, signed media DC -4.
	copy(clientInit[56:], []byte{0xdd, 0xdd, 0xdd, 0xdd, 0xfc, 0xff, 67, 42})
	cipherText := bytes.Clone(clientInit)
	key := sha256.Sum256(append(bytes.Clone(clientInit[8:40]), secret...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	clientSend := cipher.NewCTR(block, clientInit[40:56])
	clientSend.XORKeyStream(cipherText, cipherText)
	copy(cipherText[:56], clientInit[:56])

	local := telegramCiphers(cipherText, secret)
	local.send.XORKeyStream(cipherText, cipherText)
	if !bytes.Equal(cipherText[56:], clientInit[56:]) {
		t.Fatalf("incorrect MTProto tag or DC: %x", cipherText[56:])
	}
	upstreamInit, remote := telegramUpstreamHeader(cipherText[56:])
	server := telegramCiphers(upstreamInit, nil)
	server.send.XORKeyStream(upstreamInit, upstreamInit)
	if !bytes.Equal(upstreamInit[56:62], clientInit[56:62]) {
		t.Fatalf("incorrect upstream tag or DC: %x", upstreamInit[56:62])
	}

	message := []byte("Telegram transport payload")
	packet := bytes.Clone(message)
	clientSend.XORKeyStream(packet, packet)
	local.send.XORKeyStream(packet, packet)
	remote.send.XORKeyStream(packet, packet)
	server.send.XORKeyStream(packet, packet)
	if !bytes.Equal(packet, message) {
		t.Fatal("upstream stream lost alignment")
	}
	server.receive.XORKeyStream(packet, packet)
	remote.receive.XORKeyStream(packet, packet)
	local.receive.XORKeyStream(packet, packet)
	clientReceive := telegramCiphers(clientInit, secret).receive
	clientReceive.XORKeyStream(packet, packet)
	if !bytes.Equal(packet, message) {
		t.Fatal("downstream stream lost alignment")
	}
}

func TestDirectTelegramWebSocket(t *testing.T) {
	largePayload := bytes.Repeat([]byte{0x35}, 256*1024)
	large := append(binary.LittleEndian.AppendUint32(nil, uint32(len(largePayload))), largePayload...)
	small := []byte{4, 0, 0, 0, 1, 2, 3, 4}
	server := httptest.NewTLSServer(websocket.Server{
		Handshake: func(config *websocket.Config, request *http.Request) error {
			if request.URL.Path != "/apiws" || len(config.Protocol) != 1 || config.Protocol[0] != "binary" {
				t.Errorf("unexpected WebSocket request: %s, %v", request.URL.Path, config.Protocol)
			}
			return nil
		},
		Handler: func(ws *websocket.Conn) {
			_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
			var data []byte
			if err := websocket.Message.Receive(ws, &data); err != nil {
				t.Error(err)
				return
			}
			if len(data) != telegramHeaderSize {
				t.Errorf("received %d initialization bytes", len(data))
				return
			}
			stream := telegramCiphers(data, nil).send
			stream.XORKeyStream(data, data)
			for _, expected := range [][]byte{large, small} {
				if err := websocket.Message.Receive(ws, &data); err != nil {
					t.Error(err)
					return
				}
				stream.XORKeyStream(data, data)
				if !bytes.Equal(data, expected) {
					t.Errorf("want a single WebSocket message with %d MTProto bytes; got %d", len(expected), len(data))
					return
				}
			}
			_ = websocket.Message.Send(ws, []byte("reply"))
		},
	})
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	config := &tls.Config{ServerName: "example.com", RootCAs: roots, MinVersion: tls.VersionTLS12}
	header, streams := telegramUpstreamHeader([]byte{0xdd, 0xdd, 0xdd, 0xdd, 4, 0})
	ws, socket, err := dialTelegramWebSocket(ctx, server.Listener.Addr().String(),
		"wss://example.com/apiws", config, header)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	source := io.MultiReader(bytes.NewReader(large[:2]), bytes.NewReader(large[2:]), bytes.NewReader(small))
	if err := relayTelegramWSFrames(ws, source, streams.send, telegramPaddedIntermediate); err != nil {
		t.Fatal(err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(time.Second))
	reply := make([]byte, len("reply"))
	if _, err = io.ReadFull(ws, reply); err != nil || string(reply) != "reply" {
		t.Fatalf("WebSocket reply: %q, %v", reply, err)
	}
}

func TestLocalTelegramProxyLifecycle(t *testing.T) {
	address, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := address.Addr().(*net.TCPAddr).Port
	_ = address.Close()

	configIn, configOut := io.Pipe()
	statusIn, statusOut := io.Pipe()
	defer configOut.Close()
	defer statusIn.Close()
	stopped := make(chan error, 1)
	go func() {
		stopped <- runTelegramProxy(configIn, statusOut)
		_ = statusOut.Close()
	}()
	config := telegramConfig{Port: port, Secret: "01020304050607080910111213141516"}
	if err = json.NewEncoder(configOut).Encode(config); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(statusIn).ReadString('\n')
	if err != nil || line != "READY\n" {
		t.Fatalf("startup status %q, %v", line, err)
	}
	client, err := net.DialTimeout("tcp4", address.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = configOut.Close()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not stop when the parent pipe closed")
	}
}

func TestTelegramFallsBackToCDNAfterDirectRedirect(t *testing.T) {
	received := make(chan []byte, 1)
	server := httptest.NewServer(websocket.Server{
		Handshake: func(_ *websocket.Config, request *http.Request) error {
			if request.Host != "kws2.example.com" || request.URL.Path != "/apiws" || request.Header.Get("Origin") != "" {
				return fmt.Errorf("unexpected handshake: %v", request.URL)
			}
			return nil
		},
		Handler: func(ws *websocket.Conn) {
			var message []byte
			if websocket.Message.Receive(ws, &message) == nil {
				received <- message
				_ = websocket.Message.Send(ws, []byte("confirmation"))
			}
		},
	})
	defer server.Close()
	router := newTelegramRouter(map[int]string{2: "198.51.100.1"}, telegramConfig{CDN: true, CDNDomain: "example.com"})
	router.resolved["kws2.example.com"] = telegramDNSResult{ip: netip.MustParseAddr("198.51.100.2"), until: time.Now().Add(time.Minute)}
	var directAttempts int
	router.dialWebSocket = func(ctx context.Context, address, location string, tlsConfig *tls.Config, init []byte) (*telegramWebSocket, net.Conn, error) {
		if strings.Contains(location, ".web.telegram.org") {
			directAttempts++
			return nil, nil, telegramWebSocketStatus{code: http.StatusFound}
		}
		if tlsConfig == nil || !strings.HasPrefix(location, "wss://") {
			return nil, nil, fmt.Errorf("missing CDN TLS")
		}
		// Plain HTTP is limited to this in-process httptest fixture.
		return dialTelegramWebSocket(ctx, server.Listener.Addr().String(), strings.Replace(location, "wss://", "ws://", 1), nil, init)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	init := bytes.Repeat([]byte{27}, telegramHeaderSize)
	relay, raw, mode, err := router.dial(ctx, telegramDC{dc: 2}, "198.51.100.3", init)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if mode != "CDN_WSS" || directAttempts != 2 {
		t.Fatalf("got mode %q after %d direct attempts", mode, directAttempts)
	}
	raw.SetReadDeadline(time.Now().Add(time.Second))
	reply := make([]byte, len("confirmation"))
	if _, err := io.ReadFull(relay, reply); err != nil || string(reply) != "confirmation" {
		t.Fatalf("CDN reply %q, %v", reply, err)
	}
	if input := <-received; !bytes.Equal(input, init) {
		t.Fatalf("CDN received %d bytes, wanted %d", len(input), len(init))
	}
}
