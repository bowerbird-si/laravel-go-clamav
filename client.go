package clamav

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"
)

// tryReader is an internal test hook allowing deterministic mock transports to
// report non-blocking early replies without requiring a real OS socket.
type tryReader interface {
	tryRead(buf []byte) (n int, wouldBlock bool, err error)
}

type readDeadlineSetter interface {
	SetReadDeadline(t time.Time) error
}

// Client talks directly to a ClamAV daemon (clamd) over Unix domain sockets or TCP.
//
// Each command (INSTREAM, PING, VERSION) opens a fresh socket connection bounded
// by a single overall deadline covering connect, source reads, command and chunk
// writes, and reading the complete reply through EOF. Client is safe for
// concurrent use by multiple goroutines.
type Client struct {
	cfg      Config
	dialFunc func(ctx context.Context, network, address string) (net.Conn, error)
}

// New creates a validated [*Client]. With no options, it uses [DefaultConfig].
func New(opts ...Option) (*Client, error) {
	cfg := DefaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Client{cfg: cfg}, nil
}

// Config returns a copy of the client's validated configuration.
func (c *Client) Config() Config {
	if c == nil {
		return Config{}
	}
	return c.cfg
}

// Ping sends PING to clamd and returns nil only if the daemon replies PONG.
func (c *Client) Ping(ctx context.Context) error {
	if c == nil {
		return invalidConfigError("clamav client is nil")
	}
	ctx = normalizeContext(ctx)
	if err := checkContext(ctx, "ping"); err != nil {
		return err
	}

	overall := c.overallDeadline(ctx)
	scanCtx, scanCancel := context.WithDeadline(ctx, overall)
	defer scanCancel()

	conn, err := c.connect(scanCtx, overall)
	if err != nil {
		return err
	}
	defer conn.Close()

	ioDeadline := c.ioDeadline(overall)
	ioCtx, ioCancel := context.WithDeadline(scanCtx, ioDeadline)
	defer ioCancel()

	if err := conn.SetDeadline(ioDeadline); err != nil {
		return c.classifyIOError(err, ioCtx, "write")
	}
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ioCtx, func() {
		defer close(cancelDone)
		_ = conn.SetDeadline(time.Unix(1, 0))
	})
	defer func() {
		if !stopCancel() {
			<-cancelDone
		}
	}()

	framing := c.cfg.Framing
	if err := writeAll(conn, framing.PingCommand()); err != nil {
		return c.classifyIOError(err, ioCtx, "write")
	}

	reply, peerReset, err := c.readReplyUntilEOF(conn, ioCtx)
	if err != nil {
		return err
	}
	if peerReset {
		return &Error{
			Kind:    ErrIO,
			Op:      "read",
			Message: "connection reset while reading PING reply",
			Err:     syscall.ECONNRESET,
		}
	}
	return ParsePingReply(reply, framing)
}

// Version queries clamd with VERSION and returns the daemon version banner.
func (c *Client) Version(ctx context.Context) (string, error) {
	if c == nil {
		return "", invalidConfigError("clamav client is nil")
	}
	ctx = normalizeContext(ctx)
	if err := checkContext(ctx, "version"); err != nil {
		return "", err
	}

	overall := c.overallDeadline(ctx)
	scanCtx, scanCancel := context.WithDeadline(ctx, overall)
	defer scanCancel()

	conn, err := c.connect(scanCtx, overall)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	ioDeadline := c.ioDeadline(overall)
	ioCtx, ioCancel := context.WithDeadline(scanCtx, ioDeadline)
	defer ioCancel()

	if err := conn.SetDeadline(ioDeadline); err != nil {
		return "", c.classifyIOError(err, ioCtx, "write")
	}
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ioCtx, func() {
		defer close(cancelDone)
		_ = conn.SetDeadline(time.Unix(1, 0))
	})
	defer func() {
		if !stopCancel() {
			<-cancelDone
		}
	}()

	framing := c.cfg.Framing
	if err := writeAll(conn, framing.VersionCommand()); err != nil {
		return "", c.classifyIOError(err, ioCtx, "write")
	}

	reply, peerReset, err := c.readReplyUntilEOF(conn, ioCtx)
	if err != nil {
		return "", err
	}
	if peerReset {
		return "", &Error{
			Kind:    ErrIO,
			Op:      "read",
			Message: "connection reset while reading VERSION reply",
			Err:     syscall.ECONNRESET,
		}
	}
	return ParseVersionReply(reply, framing)
}

// ScanBytes streams raw bytes from memory to clamd using INSTREAM.
//
// For files on disk, prefer [Client.ScanFile] or [Client.ScanReader] so large
// payloads are streamed in fixed chunks without buffering whole files in memory.
func (c *Client) ScanBytes(ctx context.Context, data []byte) (ScanResult, error) {
	if c == nil {
		return ScanResult{}, invalidConfigError("clamav client is nil")
	}
	ctx = normalizeContext(ctx)
	if err := checkContext(ctx, "scan"); err != nil {
		return ScanResult{}, err
	}
	if int64(len(data)) > c.cfg.StreamMaxLength {
		return ScanResult{}, &Error{
			Kind:    ErrStreamLimitExceeded,
			Op:      "scan",
			Limit:   c.cfg.StreamMaxLength,
			Message: fmt.Sprintf("upload exceeds ClamAV stream size limit of %d bytes", c.cfg.StreamMaxLength),
		}
	}
	return c.scanReader(ctx, bytes.NewReader(data), false)
}

// ScanFile streams a local regular file at path to clamd using INSTREAM without
// loading the whole file into memory.
//
// Follows symlinks to regular files. On Unix, opens with O_NONBLOCK and verifies
// fstat metadata before reading so FIFOs, directories, sockets, and device nodes
// fail closed with [ErrFileUnreadable] without blocking. File contents are never
// logged or included in errors.
func (c *Client) ScanFile(ctx context.Context, path string) (ScanResult, error) {
	return c.scanFileWithOptions(ctx, path, false)
}

// ScanFileNoFollow streams a local regular file at path to clamd while refusing
// to follow a symlink at the final path component (O_NOFOLLOW on Unix).
//
// Intended for framework-managed temporary upload files where symlinks are
// unexpected.
func (c *Client) ScanFileNoFollow(ctx context.Context, path string) (ScanResult, error) {
	return c.scanFileWithOptions(ctx, path, true)
}

func (c *Client) scanFileWithOptions(ctx context.Context, path string, noFollow bool) (ScanResult, error) {
	if c == nil {
		return ScanResult{}, invalidConfigError("clamav client is nil")
	}
	ctx = normalizeContext(ctx)
	if err := checkContext(ctx, "open"); err != nil {
		return ScanResult{}, err
	}
	file, err := openRegularFile(path, noFollow, c.cfg.StreamMaxLength)
	if err != nil {
		return ScanResult{}, err
	}
	defer file.Close()
	return c.scanReader(ctx, file, true)
}

// ScanReader streams bytes from r to clamd using INSTREAM with a single reusable
// buffer of [Config.ChunkSize] bytes, stopping immediately if the stream exceeds
// [Config.StreamMaxLength].
//
// One overall deadline covers connect, command and chunk writes, reading the
// complete reply through EOF, and source reads for readers that honour
// SetReadDeadline(time.Time) error (such as os.Pipe and net.Conn), which are
// also interrupted immediately when ctx is canceled. For arbitrary synchronous
// io.Reader implementations without deadline support, Go's io.Reader contract
// cannot unblock an in-progress Read; the deadline and cancellation are checked
// before and after each Read call. File contents are never logged.
func (c *Client) ScanReader(ctx context.Context, r io.Reader) (ScanResult, error) {
	if c == nil {
		return ScanResult{}, invalidConfigError("clamav client is nil")
	}
	if r == nil {
		return ScanResult{}, invalidConfigError("scan reader is nil")
	}
	return c.scanReader(ctx, r, false)
}

func (c *Client) scanReader(ctx context.Context, r io.Reader, sourceIsFile bool) (ScanResult, error) {
	ctx = normalizeContext(ctx)
	if err := checkContext(ctx, "scan"); err != nil {
		return ScanResult{}, err
	}

	overall := c.overallDeadline(ctx)
	scanCtx, scanCancel := context.WithDeadline(ctx, overall)
	defer scanCancel()

	conn, err := c.connect(scanCtx, overall)
	if err != nil {
		return ScanResult{}, err
	}
	defer conn.Close()

	ioDeadline := c.ioDeadline(overall)
	ioCtx, ioCancel := context.WithDeadline(scanCtx, ioDeadline)
	defer ioCancel()

	if err := conn.SetDeadline(ioDeadline); err != nil {
		return ScanResult{}, c.classifyIOError(err, ioCtx, "write")
	}
	setter, hasSourceDeadline := r.(readDeadlineSetter)
	if hasSourceDeadline {
		// Regular *os.File returns os.ErrNoDeadline; pipes and sockets honour the deadline.
		if err := setter.SetReadDeadline(ioDeadline); err != nil {
			hasSourceDeadline = false
		}
	}
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ioCtx, func() {
		defer close(cancelDone)
		_ = conn.SetDeadline(time.Unix(1, 0))
		if hasSourceDeadline {
			_ = setter.SetReadDeadline(time.Unix(1, 0))
		}
	})
	defer func() {
		if !stopCancel() {
			<-cancelDone
		}
	}()

	framing := c.cfg.Framing
	maxLen := c.cfg.StreamMaxLength

	if err := writeAll(conn, framing.InstreamCommand()); err != nil {
		writeErr := c.classifyIOError(err, ioCtx, "write")
		return c.handleEarlyWriteFailure(conn, ioCtx, writeErr, err)
	}

	buf := make([]byte, c.cfg.ChunkSize)
	var lenBuf [4]byte
	var totalSent int64

	for {
		if err := c.checkSourceDeadline(ioCtx, ioDeadline); err != nil {
			return ScanResult{}, err
		}

		n, readErr := r.Read(buf)
		if n > 0 {
			if err := c.checkSourceDeadline(ioCtx, ioDeadline); err != nil {
				return ScanResult{}, err
			}
			if int64(n) > maxLen-totalSent {
				return ScanResult{}, &Error{
					Kind:    ErrStreamLimitExceeded,
					Op:      "scan",
					Limit:   maxLen,
					Message: fmt.Sprintf("upload exceeds ClamAV stream size limit of %d bytes", maxLen),
				}
			}

			if res, earlyErr, hasEarly := c.checkEarlyDaemonReply(conn, ioCtx); hasEarly {
				return res, earlyErr
			}

			binary.BigEndian.PutUint32(lenBuf[:], uint32(n))
			if err := writeChunk(conn, lenBuf[:], buf[:n]); err != nil {
				writeErr := c.classifyIOError(err, ioCtx, "write")
				return c.handleEarlyWriteFailure(conn, ioCtx, writeErr, err)
			}
			totalSent += int64(n)
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			if errors.Is(ioCtx.Err(), context.Canceled) {
				return ScanResult{}, &Error{
					Kind:    ErrIO,
					Op:      "source_read",
					Message: "scan canceled while reading input",
					Err:     ioCtx.Err(),
				}
			}
			if errors.Is(ioCtx.Err(), context.DeadlineExceeded) || isNetTimeout(readErr) {
				return ScanResult{}, &Error{
					Kind:    ErrTimeout,
					Op:      "source_read",
					Timeout: c.cfg.ReadTimeout,
					Message: fmt.Sprintf("ClamAV operation timed out during source_read after %s", c.cfg.ReadTimeout),
					Err:     readErr,
				}
			}
			if errors.Is(readErr, ErrFileUnreadable) {
				return ScanResult{}, readErr
			}
			if sourceIsFile {
				return ScanResult{}, &Error{
					Kind:    ErrFileUnreadable,
					Op:      "source_read",
					Message: "file is not readable",
					Err:     readErr,
				}
			}
			return ScanResult{}, &Error{
				Kind:    ErrIO,
				Op:      "source_read",
				Message: "failed reading scan input",
				Err:     readErr,
			}
		}
	}

	// Before writing the zero-length chunk terminator, verify the daemon has not
	// already replied or closed prematurely; a compliant clamd never sends OK
	// before receiving the terminator.
	if res, earlyErr, hasEarly := c.checkEarlyDaemonReply(conn, ioCtx); hasEarly {
		return res, earlyErr
	}

	var zeroChunk [4]byte
	if err := writeAll(conn, zeroChunk[:]); err != nil {
		writeErr := c.classifyIOError(err, ioCtx, "write")
		return c.handleEarlyWriteFailure(conn, ioCtx, writeErr, err)
	}

	reply, peerReset, partial, err := c.readReplyUntilEOFWithPartial(conn, ioCtx)
	if err != nil {
		// If the daemon already delivered a complete FOUND record before timing
		// out or exceeding MaxReplyBytes, preserve that detection so fail-open
		// policies cannot turn an already-received virus detection into a pass.
		if len(partial) > 0 {
			if found, parseErr := ParseScanReplyStream(partial, framing); parseErr == nil && found.IsFound() {
				return found, nil
			}
		}
		return ScanResult{}, err
	}

	result, err := ParseScanReplyStream(reply, framing)
	if err != nil {
		return ScanResult{}, err
	}
	if peerReset && result.IsOK() {
		return ScanResult{}, protocolError("daemon reset connection after returning OK")
	}
	return result, nil
}

func (c *Client) checkEarlyDaemonReply(conn net.Conn, ioCtx context.Context) (ScanResult, error, bool) {
	var first [256]byte
	n, wouldBlock, err := tryReadNonBlocking(conn, first[:])
	if wouldBlock {
		return ScanResult{}, nil, false
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			return ScanResult{}, protocolError("daemon closed connection before stream completed"), true
		}
		return ScanResult{}, c.classifyIOError(err, ioCtx, "read"), true
	}
	if n == 0 {
		return ScanResult{}, protocolError("daemon closed connection before stream completed"), true
	}

	reply := append([]byte(nil), first[:n]...)
	rest, _, partial, readErr := c.readRestUntilEOFWithPartial(conn, ioCtx, len(reply))
	if readErr == nil {
		reply = append(reply, rest...)
	} else if len(partial) > 0 {
		reply = append(reply, partial...)
	}

	res, classErr := c.classifyEarlyReply(reply, nil)
	return res, classErr, true
}

func (c *Client) handleEarlyWriteFailure(conn net.Conn, ioCtx context.Context, writeErr error, rawErr error) (ScanResult, error) {
	if !isPeerClosed(rawErr) {
		return ScanResult{}, writeErr
	}
	reply, _, partial, readErr := c.readReplyUntilEOFWithPartial(conn, ioCtx)
	if readErr == nil {
		return c.classifyEarlyReply(reply, writeErr)
	}
	if len(partial) > 0 {
		return c.classifyEarlyReply(partial, writeErr)
	}
	return ScanResult{}, writeErr
}

// classifyEarlyReply interprets bytes received before the stream finished.
// Preserves early FOUND and daemon ERROR replies (such as INSTREAM size limit
// exceeded), and NEVER accepts StatusOK after an incomplete stream.
func (c *Client) classifyEarlyReply(reply []byte, fallbackErr error) (ScanResult, error) {
	parsed, err := ParseScanReplyStream(reply, c.cfg.Framing)
	if err != nil {
		if fallbackErr != nil {
			return ScanResult{}, fallbackErr
		}
		return ScanResult{}, err
	}
	if parsed.IsOK() {
		return ScanResult{}, protocolError("daemon returned OK before stream completed")
	}
	return parsed, nil
}

func (c *Client) overallDeadline(ctx context.Context) time.Time {
	overall := time.Now().Add(c.cfg.ConnectTimeout + c.cfg.ReadTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(overall) {
		return d
	}
	return overall
}

func (c *Client) ioDeadline(overall time.Time) time.Time {
	bound := time.Now().Add(c.cfg.ReadTimeout)
	if overall.Before(bound) {
		return overall
	}
	return bound
}

func (c *Client) connect(scanCtx context.Context, overall time.Time) (net.Conn, error) {
	endpoint, err := c.cfg.ResolveEndpoint()
	if err != nil {
		return nil, err
	}

	connectDeadline := time.Now().Add(c.cfg.ConnectTimeout)
	if overall.Before(connectDeadline) {
		connectDeadline = overall
	}
	connectCtx, cancel := context.WithDeadline(scanCtx, connectDeadline)
	defer cancel()

	network := "tcp"
	if endpoint.Kind == EndpointUnix {
		network = "unix"
	}

	dial := c.dialFunc
	if dial == nil {
		var dialer net.Dialer
		dial = dialer.DialContext
	}

	conn, err := dial(connectCtx, network, endpoint.Address())
	if err != nil {
		if errors.Is(connectCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || isNetTimeout(err) {
			return nil, &Error{
				Kind:    ErrTimeout,
				Op:      "connect",
				Timeout: c.cfg.ConnectTimeout,
				Message: fmt.Sprintf("ClamAV operation timed out during connect after %s", c.cfg.ConnectTimeout),
				Err:     err,
			}
		}
		return nil, &Error{
			Kind:    ErrConnect,
			Op:      "connect",
			Message: "failed to connect to ClamAV daemon",
			Err:     err,
		}
	}
	return conn, nil
}

func (c *Client) readReplyUntilEOF(conn net.Conn, ioCtx context.Context) ([]byte, bool, error) {
	reply, peerReset, _, err := c.readReplyUntilEOFWithPartial(conn, ioCtx)
	return reply, peerReset, err
}

func (c *Client) readReplyUntilEOFWithPartial(conn net.Conn, ioCtx context.Context) ([]byte, bool, []byte, error) {
	reply, peerReset, partial, err := c.readRestUntilEOFWithPartial(conn, ioCtx, 0)
	if err != nil {
		return nil, false, partial, err
	}
	if len(reply) == 0 {
		return nil, false, nil, protocolError("unexpected EOF before reply")
	}
	return reply, peerReset, nil, nil
}

func (c *Client) readRestUntilEOFWithPartial(conn net.Conn, ioCtx context.Context, alreadyRead int) ([]byte, bool, []byte, error) {
	reply := make([]byte, 0, 64)
	var chunk [256]byte
	peerReset := false

	for {
		n, err := conn.Read(chunk[:])
		if n > 0 {
			remaining := MaxReplyBytes - alreadyRead - len(reply)
			if n > remaining {
				if remaining > 0 {
					reply = append(reply, chunk[:remaining]...)
				}
				return nil, false, reply, protocolError(fmt.Sprintf("daemon reply exceeded %d bytes", MaxReplyBytes))
			}
			reply = append(reply, chunk[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if isConnectionReset(err) && alreadyRead+len(reply) > 0 {
				peerReset = true
				break
			}
			return nil, false, reply, c.classifyIOError(err, ioCtx, "read")
		}
	}

	return reply, peerReset, nil, nil
}

func (c *Client) checkSourceDeadline(ioCtx context.Context, ioDeadline time.Time) error {
	if err := ioCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return &Error{
				Kind:    ErrTimeout,
				Op:      "source_read",
				Timeout: c.cfg.ReadTimeout,
				Message: fmt.Sprintf("ClamAV operation timed out during source_read after %s", c.cfg.ReadTimeout),
				Err:     err,
			}
		}
		return &Error{
			Kind:    ErrIO,
			Op:      "source_read",
			Message: "scan canceled while reading input",
			Err:     err,
		}
	}
	if time.Now().After(ioDeadline) {
		return &Error{
			Kind:    ErrTimeout,
			Op:      "source_read",
			Timeout: c.cfg.ReadTimeout,
			Message: fmt.Sprintf("ClamAV operation timed out during source_read after %s", c.cfg.ReadTimeout),
			Err:     context.DeadlineExceeded,
		}
	}
	return nil
}

func (c *Client) classifyIOError(err error, ioCtx context.Context, op string) error {
	if errors.Is(ioCtx.Err(), context.DeadlineExceeded) || isNetTimeout(err) {
		return &Error{
			Kind:    ErrTimeout,
			Op:      op,
			Timeout: c.cfg.ReadTimeout,
			Message: fmt.Sprintf("ClamAV operation timed out during %s after %s", op, c.cfg.ReadTimeout),
			Err:     err,
		}
	}
	return &Error{
		Kind:    ErrIO,
		Op:      op,
		Message: fmt.Sprintf("ClamAV socket I/O failed during %s", op),
		Err:     err,
	}
}

func writeChunk(w io.Writer, lenBytes, payload []byte) error {
	if err := writeAll(w, lenBytes); err != nil {
		return err
	}
	return writeAll(w, payload)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func checkContext(ctx context.Context, op string) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{
			Kind:    ErrTimeout,
			Op:      op,
			Message: fmt.Sprintf("ClamAV operation timed out before %s", op),
			Err:     err,
		}
	}
	return &Error{
		Kind:    ErrIO,
		Op:      op,
		Message: fmt.Sprintf("ClamAV operation canceled before %s", op),
		Err:     err,
	}
}

func isNetTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isConnectionReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED)
}

func isPeerClosed(err error) bool {
	return errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed)
}
