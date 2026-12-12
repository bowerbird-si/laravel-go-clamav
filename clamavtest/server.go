package clamavtest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bowerbird-si/laravel-go-clamav"
)

// ServerMode configures how the in-process mock clamd [*Server] responds.
type ServerMode uint8

const (
	// ModeScan scans streamed payloads for the EICAR test string and enforces
	// StreamMaxLength, returning OK, Eicar-Signature FOUND, or size-limit ERROR.
	ModeScan ServerMode = iota
	// ModeError replies with a daemon ERROR record after reading the stream.
	ModeError
	// ModeDelay stalls without sending a reply until Delay elapses or the server closes.
	ModeDelay
	// ModeMalformed replies with an unrecognized malformed status record.
	ModeMalformed
	// ModePrematureOK replies with "stream: OK" immediately after receiving the
	// INSTREAM command header (before chunks or the zero-length terminator).
	ModePrematureOK
	// ModeEarlyFound replies with "stream: Eicar-Signature FOUND" and closes
	// after receiving the first chunk.
	ModeEarlyFound
	// ModeTrailingRecord appends a second framed record after "stream: OK".
	ModeTrailingRecord
	// ModeOversizedReply sends more than [clamav.MaxReplyBytes] bytes.
	ModeOversizedReply
	// ModeResetAfterOK sends "stream: OK" and resets the TCP connection (SO_LINGER=0).
	ModeResetAfterOK
	// ModeEOF closes the connection immediately without sending a reply.
	ModeEOF
)

// ServerOption configures a mock clamd [*Server].
type ServerOption func(*serverConfig)

type serverConfig struct {
	mode             ServerMode
	version          string
	errorMessage     string
	trailingRecord   string
	delay            time.Duration
	streamMaxLength  int64
	commandDisabled  bool
	customConnHandle func(net.Conn)
}

// WithMode sets the mock server's behavior mode.
func WithMode(mode ServerMode) ServerOption {
	return func(c *serverConfig) { c.mode = mode }
}

// WithVersion sets the banner returned by VERSION (default "ClamAV 1.4.0/27400/Mock").
func WithVersion(banner string) ServerOption {
	return func(c *serverConfig) { c.version = banner }
}

// WithErrorMessage sets the daemon error message returned by [ModeError].
func WithErrorMessage(msg string) ServerOption {
	return func(c *serverConfig) { c.errorMessage = msg }
}

// WithTrailingRecord sets the second record appended in [ModeTrailingRecord]
// (default "stream: OK").
func WithTrailingRecord(record string) ServerOption {
	return func(c *serverConfig) { c.trailingRecord = record }
}

// WithDelay sets how long [ModeDelay] stalls before closing (default 2s).
func WithDelay(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.delay = d }
}

// WithServerStreamMaxLength configures the daemon-side StreamMaxLength enforced
// in [ModeScan] (default [clamav.DefaultStreamMaxLength]).
func WithServerStreamMaxLength(limit int64) ServerOption {
	return func(c *serverConfig) { c.streamMaxLength = limit }
}

// WithVersionUnavailable makes VERSION reply "COMMAND UNAVAILABLE".
func WithVersionUnavailable() ServerOption {
	return func(c *serverConfig) { c.commandDisabled = true }
}

// WithConnHandler installs a custom connection handler for specialized protocol tests.
func WithConnHandler(fn func(net.Conn)) ServerOption {
	return func(c *serverConfig) { c.customConnHandle = fn }
}

// Server is an in-process mock ClamAV daemon supporting z- and n-framed
// INSTREAM, PING, and VERSION commands over TCP or Unix domain sockets.
type Server struct {
	cfg      serverConfig
	listener net.Listener
	addr     string
	unixPath string

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func defaultServerConfig(opts ...ServerOption) serverConfig {
	cfg := serverConfig{
		mode:            ModeScan,
		version:         "ClamAV 1.4.0/27400/Mock",
		errorMessage:    "INSTREAM size limit exceeded.",
		trailingRecord:  "stream: OK",
		delay:           2 * time.Second,
		streamMaxLength: clamav.DefaultStreamMaxLength,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// NewTCPServer starts a mock clamd listening on an ephemeral loopback TCP port.
func NewTCPServer(opts ...ServerOption) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:      defaultServerConfig(opts...),
		listener: ln,
		addr:     "tcp://" + ln.Addr().String(),
		stopCh:   make(chan struct{}),
	}
	s.start()
	return s, nil
}

// NewUnixServer starts a mock clamd listening on socketPath.
func NewUnixServer(socketPath string, opts ...ServerOption) (*Server, error) {
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:      defaultServerConfig(opts...),
		listener: ln,
		addr:     "unix://" + socketPath,
		unixPath: socketPath,
		stopCh:   make(chan struct{}),
	}
	s.start()
	return s, nil
}

// Addr returns the endpoint URI ("tcp://127.0.0.1:<port>" or "unix://<path>").
func (s *Server) Addr() string { return s.addr }

// HostPort returns the raw host:port address for TCP servers, or the path for Unix servers.
func (s *Server) HostPort() string { return s.listener.Addr().String() }

// Path returns the Unix socket path for Unix servers, or "" for TCP servers.
func (s *Server) Path() string { return s.unixPath }

// Close stops accepting connections, waits for active handlers to finish, and
// removes any Unix socket file it created.
func (s *Server) Close() error {
	var closeErr error
	s.stopOnce.Do(func() {
		close(s.stopCh)
		closeErr = s.listener.Close()
		s.wg.Wait()
		if s.unixPath != "" {
			_ = os.Remove(s.unixPath)
		}
	})
	return closeErr
}

func (s *Server) start() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := s.listener.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer c.Close()
				if s.cfg.customConnHandle != nil {
					s.cfg.customConnHandle(c)
					return
				}
				s.handleConn(c)
			}(conn)
		}
	}()
}

func (s *Server) handleConn(conn net.Conn) {
	if s.cfg.mode == ModeEOF {
		return
	}
	br := bufio.NewReader(conn)
	prefix, err := br.ReadByte()
	if err != nil {
		return
	}

	var term byte
	switch prefix {
	case 'z':
		term = 0
	case 'n':
		term = '\n'
	default:
		_, _ = conn.Write([]byte("UNKNOWN COMMAND\n"))
		return
	}

	rawCmd, err := br.ReadBytes(term)
	if err != nil {
		return
	}
	cmd := strings.TrimRight(string(rawCmd[:len(rawCmd)-1]), "\r")

	writeRecord := func(body string) {
		_, _ = conn.Write(append([]byte(body), term))
	}

	if s.cfg.mode == ModeDelay {
		select {
		case <-time.After(s.cfg.delay):
		case <-s.stopCh:
		}
		return
	}

	switch cmd {
	case "PING":
		switch s.cfg.mode {
		case ModeMalformed:
			writeRecord("NOT-PONG")
		case ModeOversizedReply:
			_, _ = conn.Write(bytes.Repeat([]byte("A"), clamav.MaxReplyBytes+64))
		case ModeTrailingRecord:
			writeRecord("PONG")
			writeRecord("PONG")
		default:
			writeRecord("PONG")
		}
	case "VERSION":
		switch {
		case s.cfg.commandDisabled:
			writeRecord("COMMAND UNAVAILABLE")
		case s.cfg.mode == ModeMalformed:
			writeRecord("UNKNOWN COMMAND")
		case s.cfg.mode == ModeOversizedReply:
			_, _ = conn.Write(bytes.Repeat([]byte("V"), clamav.MaxReplyBytes+64))
		default:
			writeRecord(s.cfg.version)
		}
	case "INSTREAM":
		s.handleInstream(conn, br, term, writeRecord)
	default:
		writeRecord("UNKNOWN COMMAND")
	}
}

func (s *Server) handleInstream(conn net.Conn, br *bufio.Reader, term byte, writeRecord func(string)) {
	if s.cfg.mode == ModePrematureOK {
		writeRecord("stream: OK")
		return
	}

	var (
		lenBuf      [4]byte
		total       int64
		matched     bool
		tail        []byte
		eicarBytes  = []byte(EICAR)
		discardBuf  = make([]byte, 32*1024)
		sawFirstChk bool
	)

	for {
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			return
		}
		chunkLen := binary.BigEndian.Uint32(lenBuf[:])
		if chunkLen == 0 {
			break
		}

		total += int64(chunkLen)
		if s.cfg.mode == ModeScan && total > s.cfg.streamMaxLength {
			writeRecord("INSTREAM size limit exceeded. ERROR")
			return
		}

		remaining := int64(chunkLen)
		for remaining > 0 {
			toRead := int64(len(discardBuf))
			if remaining < toRead {
				toRead = remaining
			}
			n, err := io.ReadFull(br, discardBuf[:toRead])
			if err != nil {
				return
			}
			remaining -= int64(n)

			if !matched {
				window := append(tail, discardBuf[:n]...)
				if bytes.Contains(window, eicarBytes) {
					matched = true
					tail = nil
				} else if len(window) >= len(eicarBytes)-1 {
					tail = append(tail[:0], window[len(window)-(len(eicarBytes)-1):]...)
				} else {
					tail = append(tail[:0], window...)
				}
			}
		}

		if !sawFirstChk {
			sawFirstChk = true
			if s.cfg.mode == ModeEarlyFound {
				writeRecord("stream: " + EICARSignature + " FOUND")
				return
			}
		}
	}

	switch s.cfg.mode {
	case ModeError:
		writeRecord("stream: " + s.cfg.errorMessage + " ERROR")
	case ModeMalformed:
		writeRecord("unexpected-clamd-status")
	case ModeTrailingRecord:
		writeRecord("stream: OK")
		writeRecord(s.cfg.trailingRecord)
	case ModeOversizedReply:
		_, _ = conn.Write(bytes.Repeat([]byte("X"), clamav.MaxReplyBytes+64))
		_, _ = conn.Write([]byte{term})
	case ModeResetAfterOK:
		writeRecord("stream: OK")
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
	case ModeScan:
		if matched {
			writeRecord("stream: " + EICARSignature + " FOUND")
		} else {
			writeRecord("stream: OK")
		}
	default:
		writeRecord(fmt.Sprintf("stream: unexpected mode %d ERROR", s.cfg.mode))
	}
}

// ClosedTCPAddr returns a loopback TCP URI whose port is guaranteed not to be
// listening (by binding and immediately closing an ephemeral listener).
func ClosedTCPAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := "tcp://" + ln.Addr().String()
	if err := ln.Close(); err != nil {
		return "", err
	}
	return addr, nil
}
