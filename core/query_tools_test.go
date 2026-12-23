package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"golang.org/x/net/dns/dnsmessage"
)

func TestLANProxyAuthenticationAndForwarding(t *testing.T) {
	const password = "test-password-not-used-at-runtime"
	for _, credentials := range []struct {
		password string
		method   byte
		wantAuth bool
		wantDial bool
	}{
		{method: socks5.AuthTypeNotRequired},
		{method: socks5.AuthTypeUsernamePassword, password: "wrong", wantAuth: true},
		{method: socks5.AuthTypeUsernamePassword, password: password, wantAuth: true, wantDial: true},
	} {
		upstream, origin := net.Pipe()
		client, server := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		dialed := make(chan string, 1)
		go serveLANClient(ctx, server, password, func(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			dialed <- network + " " + destination.String()
			return upstream, nil
		})
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		_ = origin.SetDeadline(time.Now().Add(2 * time.Second))
		reader := bufio.NewReader(client)
		if err := socks5.WriteAuthRequest(client, socks5.AuthRequest{Methods: []byte{credentials.method}}); err != nil {
			t.Fatal(err)
		}
		method, err := socks5.ReadAuthResponse(reader)
		if err != nil {
			t.Fatal(err)
		}
		if credentials.wantAuth {
			if method.Method != socks5.AuthTypeUsernamePassword {
				t.Fatalf("unexpected method %d", method.Method)
			}
			err := socks5.WriteUsernamePasswordAuthRequest(client, socks5.UsernamePasswordAuthRequest{
				Username: "radon", Password: credentials.password,
			})
			if err != nil {
				t.Fatal(err)
			}
			reply, err := socks5.ReadUsernamePasswordAuthResponse(reader)
			if err != nil || (reply.Status == socks5.UsernamePasswordStatusSuccess) != credentials.wantDial {
				t.Fatalf("unexpected authentication reply: %+v, %v", reply, err)
			}
		} else if method.Method != socks5.AuthTypeNoAcceptedMethods {
			t.Fatalf("unexpected unauthenticated method %d", method.Method)
		}
		if credentials.wantDial {
			err := socks5.WriteRequest(client, socks5.Request{
				Command: socks5.CommandConnect, Destination: M.ParseSocksaddr("example.com:443"),
			})
			if err != nil {
				t.Fatal(err)
			}
			reply, err := socks5.ReadResponse(reader)
			if err != nil || reply.ReplyCode != socks5.ReplyCodeSuccess {
				t.Fatalf("unexpected connection reply: %+v, %v", reply, err)
			}
			select {
			case destination := <-dialed:
				if destination != "tcp example.com:443" {
					t.Fatalf("unexpected destination %q", destination)
				}
			case <-time.After(time.Second):
				t.Fatal("proxy did not dial through the supplied WARP route")
			}
			go func() { _, _ = fmt.Fprint(client, "request") }()
			packet := make([]byte, len("request"))
			if _, err := io.ReadFull(origin, packet); err != nil || string(packet) != "request" {
				t.Fatalf("upstream received %q: %v", packet, err)
			}
			go func() { _, _ = fmt.Fprint(origin, "answer") }()
			packet = make([]byte, len("answer"))
			if _, err := io.ReadFull(reader, packet); err != nil || string(packet) != "answer" {
				t.Fatalf("client received %q: %v", packet, err)
			}
		}
		cancel()
		client.Close()
		upstream.Close()
		origin.Close()
	}
}

func TestDNSComparisonChecksRequestedFamilyAndQuestion(t *testing.T) {
	name := dnsmessage.MustNewName("example.com.")
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeSuccess},
		Questions: []dnsmessage.Question{question},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
		}},
	}
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	answer, err := parseDNSRecords(question, wire)
	if err != nil || len(answer.Records) != 1 || answer.Records[0] != "2001:db8::1" {
		t.Fatalf("unexpected DNS answer: %+v, %v", answer, err)
	}
	question.Type = dnsmessage.TypeA
	if _, err := parseDNSRecords(question, wire); err == nil {
		t.Fatal("accepted a response for the wrong record type")
	}
}
