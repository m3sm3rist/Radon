//go:build !darwin

package main

import (
	"errors"
	"io"
)

func runMacSession(io.Reader, io.Writer) error {
	return errors.New("macOS transport requires a Darwin build")
}
