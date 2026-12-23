//go:build android

package main

import (
	"errors"
	"io"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func protectedProbeSockets(broker string) probeSocketControl {
	if broker == "" {
		return nil
	}
	return func(_, _ string, raw syscall.RawConn) error {
		dialer := net.Dialer{Timeout: 700 * time.Millisecond}
		conn, err := dialer.Dial("unix", "@"+broker)
		if err != nil {
			return err
		}
		unixConn := conn.(*net.UnixConn)
		defer unixConn.Close()
		_ = unixConn.SetDeadline(time.Now().Add(700 * time.Millisecond))
		var sendErr error
		if err := raw.Control(func(fd uintptr) {
			_, _, sendErr = unixConn.WriteMsgUnix([]byte{1}, unix.UnixRights(int(fd)), nil)
		}); err != nil {
			return err
		}
		if sendErr != nil {
			return sendErr
		}
		var status [1]byte
		if _, err := io.ReadFull(unixConn, status[:]); err != nil {
			return err
		}
		if status[0] != 1 {
			return errors.New("Android rejected scan socket protection")
		}
		return nil
	}
}
