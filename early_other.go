//go:build !unix

package clamav

import "net"

func tryReadNonBlocking(conn net.Conn, buf []byte) (int, bool, error) {
	if tr, ok := conn.(tryReader); ok {
		return tr.tryRead(buf)
	}
	return 0, false, protocolError("non-blocking premature-reply probing is not supported on this platform")
}
