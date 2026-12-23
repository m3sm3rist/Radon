//go:build !android

package main

import "errors"

func runAndroidTunnel(_, _, _, _, _ string) error {
	return errors.New("Android VPN requires the Android build")
}
