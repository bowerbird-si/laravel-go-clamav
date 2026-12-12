//go:build unix

package clamav

import (
	"errors"
	"net"
	"syscall"
)

// tryReadNonBlocking probes conn without blocking to detect whether clamd has
// already sent bytes or closed the socket before the client finished streaming.
func tryReadNonBlocking(conn net.Conn, buf []byte) (int, bool, error) {
	if tr, ok := conn.(tryReader); ok {
		return tr.tryRead(buf)
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0, false, protocolError("connection does not support non-blocking premature-reply probing")
	}
	rawConn, err := sc.SyscallConn()
	if err != nil {
		return 0, false, err
	}

	var (
		n       int
		readErr error
	)
	ctrlErr := rawConn.Read(func(fd uintptr) bool {
		for {
			n, readErr = syscall.Read(int(fd), buf)
			if readErr == syscall.EINTR {
				continue
			}
			// Returning true exits RawRead immediately without parking in the netpoller.
			return true
		}
	})
	if ctrlErr != nil {
		return 0, false, ctrlErr
	}
	if errors.Is(readErr, syscall.EAGAIN) || errors.Is(readErr, syscall.EWOULDBLOCK) {
		return 0, true, nil
	}
	if readErr != nil {
		return 0, false, readErr
	}
	return n, false, nil
}
