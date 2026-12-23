package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func registerWarp(protocol string, output io.Writer) error {
	if protocol != "wg" && protocol != "masque" {
		return errors.New("unknown WARP profile type")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	curve, revision, version := ecdh.X25519(), "v0a4005", "a-6.15-4005"
	if protocol == "masque" {
		curve, revision, version = ecdh.P256(), "v0a4471", "a-6.35-4471"
	}
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	initialKey := key.PublicKey().Bytes()
	request := map[string]string{"key": base64.StdEncoding.EncodeToString(initialKey)}
	if protocol == "masque" {
		var placeholder [32]byte
		var serial [8]byte
		rand.Read(placeholder[:])
		rand.Read(serial[:])
		request = map[string]string{
			"key": base64.StdEncoding.EncodeToString(placeholder[:]), "install_id": "", "fcm_token": "",
			"tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "model": "PC",
			"serial_number": hex.EncodeToString(serial[:]), "os_version": "10",
			"key_type": "curve25519", "tunnel_type": "wireguard", "locale": "en_US",
		}
	}
	type registration struct {
		ID, Token string
		Config    struct {
			Interface struct {
				Addresses struct{ V4, V6 string }
			}
			Peers []struct {
				Public string `json:"public_key"`
			}
		}
	}
	endpoint := "https://api.devices.cloudflare.com/" + revision + "/reg"
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	call := func(method, name, token string, payload any) (registration, error) {
		var reply registration
		data, err := json.Marshal(payload)
		if err != nil {
			return reply, err
		}
		req, err := http.NewRequestWithContext(ctx, method, name, bytes.NewReader(data))
		if err != nil {
			return reply, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "WARP for Android")
		req.Header.Set("CF-Client-Version", version)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := client.Do(req)
		if err != nil {
			return reply, err
		}
		defer res.Body.Close()
		if res.StatusCode < 200 || res.StatusCode > 299 {
			return reply, fmt.Errorf("регистрация WARP: HTTP %d", res.StatusCode)
		}
		err = json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply)
		return reply, err
	}
	created, err := call(http.MethodPost, endpoint, "", request)
	if err != nil {
		return err
	}
	if created.ID == "" || created.Token == "" {
		return errors.New("WARP не вернул идентификатор устройства")
	}
	deviceURL := endpoint + "/" + url.PathEscape(created.ID)
	profile := created
	private := key.Bytes()
	if protocol == "masque" {
		public, err := x509.MarshalPKIXPublicKey(key.PublicKey())
		if err != nil {
			return err
		}
		private, err = x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		profile, err = call(http.MethodPatch, deviceURL, created.Token, map[string]string{
			"key": base64.StdEncoding.EncodeToString(public), "key_type": "secp256r1", "tunnel_type": "masque", "name": "Radon",
		})
		if err != nil {
			return err
		}
	} else if _, err := call(http.MethodPatch, deviceURL, created.Token, map[string]bool{"warp_enabled": true}); err != nil {
		return err
	}
	if len(profile.Config.Peers) == 0 || !strings.Contains(profile.Config.Interface.Addresses.V4, ".") {
		return errors.New("WARP вернул неполные настройки туннеля")
	}
	return json.NewEncoder(output).Encode(account{
		Private: base64.StdEncoding.EncodeToString(private), Public: profile.Config.Peers[0].Public,
		IPv4: profile.Config.Interface.Addresses.V4, IPv6: profile.Config.Interface.Addresses.V6,
	})
}
