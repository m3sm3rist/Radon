package main

import (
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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

func TestMasqueConnectIPCarriesData(t *testing.T) {
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	peerDER, err := x509.MarshalPKIXPublicKey(&serverKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "masque.json")
	profile := masqueProfile{
		Private: base64.StdEncoding.EncodeToString(clientDER),
		Peer:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: peerDER})),
		IPv4:    "172.16.0.2",
	}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	config, err := loadMasqueCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	serverDER, err := x509.CreateCertificate(rand.Reader, template, template, &serverKey.PublicKey, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	server := &http3.Server{
		EnableDatagrams: true,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}},
			ClientAuth:   tls.RequireAnyClientCert,
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.PeerCertificates) != 1 || !clientKey.PublicKey.Equal(r.TLS.PeerCertificates[0].PublicKey) {
				http.Error(w, "unexpected client key", http.StatusForbidden)
				return
			}
			request, err := connectip.ParseRequest(r, masqueURI, "cf-connect-ip")
			if err != nil {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			proxy := &connectip.Proxy{}
			tunnel, err := proxy.Proxy(w, request)
			if err != nil {
				t.Error(err)
				return
			}
			defer tunnel.Close()
			buf := make([]byte, 1500)
			n, err := tunnel.ReadPacket(buf, true)
			if err != nil || n < 40 {
				t.Errorf("read proxied DNS query: %d bytes, %v", n, err)
				return
			}
			answerMasqueDNS(buf[:n])
			if _, err := tunnel.WritePacket(buf[:n]); err != nil {
				t.Error(err)
			}
			// Keep the stream alive until the client receives the reply and closes it.
			tunnel.ReadPacket(buf, true)
		}),
	}
	go server.Serve(socket)
	defer server.Close()

	client, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	endpoint := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(socket.LocalAddr().(*net.UDPAddr).Port))
	tunnel, closeTunnel, err := dialMasque(ctx, client, endpoint, config.tls)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTunnel()
	if err := verifyMasqueData(ctx, tunnel, config.ip); err != nil {
		t.Fatal(err)
	}
}

func answerMasqueDNS(packet []byte) {
	source := [4]byte(packet[12:16])
	copy(packet[12:16], packet[16:20])
	copy(packet[16:20], source[:])
	sourcePort := binary.BigEndian.Uint16(packet[20:22])
	binary.BigEndian.PutUint16(packet[20:22], 53)
	binary.BigEndian.PutUint16(packet[22:24], sourcePort)
	packet[30] |= 0x80
}

func TestMasqueHTTP2CarriesData(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.ProtoMajor != 2 ||
			r.Header.Get("Cf-Connect-Proto") != "cf-connect-ip" || r.Header.Get("Pq-Enabled") != "false" {
			http.Error(w, "invalid CONNECT-IP request", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		input := quicvarint.NewReader(r.Body)
		kind, err := quicvarint.Read(input)
		if err != nil || kind != 0 {
			t.Errorf("invalid capsule type: %d, %v", kind, err)
			return
		}
		size, err := quicvarint.Read(input)
		if err != nil || size < 40 || size > 1500 {
			t.Errorf("invalid capsule size: %d, %v", size, err)
			return
		}
		packet := make([]byte, size)
		if _, err := io.ReadFull(input, packet); err != nil {
			t.Error(err)
			return
		}
		answerMasqueDNS(packet)
		reply := quicvarint.Append(nil, 0)
		reply = quicvarint.Append(reply, size)
		if _, err := w.Write(append(reply, packet...)); err != nil {
			t.Error(err)
		}
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	socket, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	config := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	config.ServerName = "127.0.0.1"
	tunnel, cleanup, err := dialMasqueH2(ctx, socket, config)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := verifyMasqueData(ctx, tunnel, netip.MustParseAddr("172.16.0.2")); err != nil {
		t.Fatal(err)
	}
}
