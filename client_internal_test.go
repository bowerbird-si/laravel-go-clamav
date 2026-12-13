package clamav

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// mockConn deterministically exercises early-write-failure and premature-reply
// paths (including chunk writes and zero-length terminator writes) without
// relying on OS socket scheduling races.
type mockConn struct {
	failWriteAt int // 1-based write call index that fails with writeErr (0 = never)
	writeErr    error
	writeCount  int

	earlyReplyAt int // 1-based tryRead call index returning earlyBytes (0 = never)
	earlyBytes   []byte
	tryReadCount int

	readData []byte
	readPos  int
	readErr  error // returned after readData is drained (defaults to io.EOF)
	closed   bool
}

func (m *mockConn) Read(b []byte) (int, error) {
	if m.readPos < len(m.readData) {
		n := copy(b, m.readData[m.readPos:])
		m.readPos += n
		return n, nil
	}
	if m.readErr != nil {
		return 0, m.readErr
	}
	return 0, io.EOF
}

func (m *mockConn) tryRead(b []byte) (int, bool, error) {
	m.tryReadCount++
	if m.earlyReplyAt > 0 && m.tryReadCount == m.earlyReplyAt {
		if len(m.earlyBytes) == 0 {
			return 0, false, nil // premature EOF
		}
		n := copy(b, m.earlyBytes)
		return n, false, nil
	}
	return 0, true, nil
}

func (m *mockConn) Write(b []byte) (int, error) {
	m.writeCount++
	if m.failWriteAt > 0 && m.writeCount >= m.failWriteAt {
		return 0, m.writeErr
	}
	return len(b), nil
}

func (m *mockConn) Close() error                     { m.closed = true; return nil }
func (m *mockConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (m *mockConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (m *mockConn) SetDeadline(time.Time) error      { return nil }
func (m *mockConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (a dummyAddr) Network() string { return "tcp" }
func (a dummyAddr) String() string  { return string(a) }

func newMockClient(conn *mockConn) *Client {
	client, err := New(WithConfig(TCPConfig("tcp://127.0.0.1:3310")), WithChunkSize(1024))
	if err != nil {
		panic(err)
	}
	client.dialFunc = func(context.Context, string, string) (net.Conn, error) {
		return conn, nil
	}
	return client
}

func TestEarlyWriteFailureAndPrematureOKDeterministicPaths(t *testing.T) {
	t.Parallel()

	// Write call sequence for a single 5-byte payload:
	// 1: zINSTREAM\0
	// 2: chunk 4-byte length
	// 3: chunk payload
	// 4: 0x00000000 zero terminator
	//
	// tryRead sequence:
	// 1: before chunk write
	// 2: before zero terminator

	t.Run("chunk write failure with premature OK is rejected", func(t *testing.T) {
		t.Parallel()
		conn := &mockConn{
			failWriteAt: 3, // payload write fails with EPIPE
			writeErr:    syscall.EPIPE,
			readData:    []byte("stream: OK\x00"),
		}
		_, err := newMockClient(conn).ScanBytes(context.Background(), []byte("hello"))
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol, got %v", err)
		}
	})

	t.Run("zero terminator write failure with premature OK is rejected", func(t *testing.T) {
		t.Parallel()
		conn := &mockConn{
			failWriteAt: 4, // zero-terminator write fails with ECONNRESET
			writeErr:    syscall.ECONNRESET,
			readData:    []byte("stream: OK\x00"),
		}
		_, err := newMockClient(conn).ScanBytes(context.Background(), []byte("hello"))
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol, got %v", err)
		}
	})

	t.Run("chunk write failure preserves early FOUND", func(t *testing.T) {
		t.Parallel()
		conn := &mockConn{
			failWriteAt: 3,
			writeErr:    syscall.EPIPE,
			readData:    []byte("stream: Eicar-Signature FOUND\x00"),
		}
		res, err := newMockClient(conn).ScanBytes(context.Background(), []byte("hello"))
		if err != nil || !res.IsFound() || res.Signature() != "Eicar-Signature" {
			t.Fatalf("expected preserved FOUND, got res=%+v err=%v", res, err)
		}
	})

	t.Run("zero terminator write failure preserves early daemon ERROR", func(t *testing.T) {
		t.Parallel()
		conn := &mockConn{
			failWriteAt: 4,
			writeErr:    syscall.EPIPE,
			readData:    []byte("INSTREAM size limit exceeded. ERROR\x00"),
		}
		res, err := newMockClient(conn).ScanBytes(context.Background(), []byte("hello"))
		if err != nil || !res.IsError() || !res.IsSizeLimitExceeded() {
			t.Fatalf("expected preserved size-limit ERROR, got res=%+v err=%v", res, err)
		}
	})

	t.Run("pre-terminator non-blocking peek rejects premature OK", func(t *testing.T) {
		t.Parallel()
		conn := &mockConn{
			earlyReplyAt: 2, // right before zero terminator
			earlyBytes:   []byte("stream: OK\x00"),
		}
		_, err := newMockClient(conn).ScanBytes(context.Background(), []byte("hello"))
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol for pre-terminator OK, got %v", err)
		}
	})

	t.Run("pre-chunk non-blocking peek rejects premature EOF", func(t *testing.T) {
		t.Parallel()
		conn := &mockConn{
			earlyReplyAt: 1,
			earlyBytes:   nil, // EOF before stream finished
		}
		_, err := newMockClient(conn).ScanBytes(context.Background(), []byte("hello"))
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol for premature EOF, got %v", err)
		}
	})

	t.Run("TCP reset after OK is rejected while reset after FOUND is preserved", func(t *testing.T) {
		t.Parallel()
		okReset := &mockConn{
			readData: []byte("stream: OK\x00"),
			readErr:  syscall.ECONNRESET,
		}
		if _, err := newMockClient(okReset).ScanBytes(context.Background(), []byte("hello")); !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol for reset after OK, got %v", err)
		}

		foundReset := &mockConn{
			readData: []byte("stream: Eicar-Signature FOUND\x00"),
			readErr:  syscall.ECONNRESET,
		}
		res, err := newMockClient(foundReset).ScanBytes(context.Background(), []byte("hello"))
		if err != nil || !res.IsFound() {
			t.Fatalf("expected FOUND preserved across reset, got res=%+v err=%v", res, err)
		}
	})

	t.Run("unsupported transport without non-blocking probe fails closed", func(t *testing.T) {
		t.Parallel()
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			_, _ = io.Copy(io.Discard, c2)
		}()
		client, err := New(WithConfig(TCPConfig("tcp://127.0.0.1:3310")))
		if err != nil {
			t.Fatalf("new client: %v", err)
		}
		client.dialFunc = func(context.Context, string, string) (net.Conn, error) {
			return c1, nil
		}
		if _, err := client.ScanBytes(context.Background(), []byte("hello")); !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol for transport lacking non-blocking probe, got %v", err)
		}
	})

	t.Run("scripted read straddling MaxReplyBytes preserves FOUND inside cap", func(t *testing.T) {
		t.Parallel()
		foundRec := []byte("stream: Eicar-Signature FOUND\x00")
		// Build a first read of 4050 bytes (exact multiple of "stream: OK\x00" padded to 4050)
		// followed by a single 80-byte read whose first 30 bytes finish foundRec at byte 4080
		// while bytes 4081..4130 cross MaxReplyBytes (4096).
		prefixRec := []byte("stream: OK\x00")
		var firstRead []byte
		for len(firstRead)+len(prefixRec) <= 4050 {
			firstRead = append(firstRead, prefixRec...)
		}
		secondRead := append(append([]byte(nil), foundRec...), bytes.Repeat([]byte("X"), 64)...)
		if len(firstRead) >= MaxReplyBytes || len(firstRead)+len(foundRec) > MaxReplyBytes || len(firstRead)+len(secondRead) <= MaxReplyBytes {
			t.Fatalf("bad boundary geometry: first=%d found=%d second=%d", len(firstRead), len(foundRec), len(secondRead))
		}
		conn := &scriptedReadConn{reads: [][]byte{firstRead, secondRead}}
		client, err := New(WithConfig(TCPConfig("tcp://127.0.0.1:3310")))
		if err != nil {
			t.Fatalf("new client: %v", err)
		}
		client.dialFunc = func(context.Context, string, string) (net.Conn, error) {
			return conn, nil
		}
		res, err := client.ScanBytes(context.Background(), []byte("hello"))
		if err != nil || !res.IsFound() || res.Signature() != "Eicar-Signature" {
			t.Fatalf("expected FOUND preserved across straddling overflow read, got res=%+v err=%v", res, err)
		}
	})

	t.Run("canceled scan waits for AfterFunc callback before returning", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			conn := &mockConn{readData: []byte("stream: OK\x00")}
			client := newMockClient(conn)
			reader := &reuseTrackingReader{
				readStarted:     make(chan struct{}),
				releaseRead:     make(chan struct{}),
				callbackEntered: make(chan struct{}),
				releaseCallback: make(chan struct{}),
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			scanDone := make(chan struct{})
			go func() {
				_, _ = client.ScanReader(ctx, reader)
				close(scanDone)
			}()

			<-reader.readStarted
			cancel()
			<-reader.callbackEntered

			// Read is unblocked while the AfterFunc callback is still held open.
			// ScanReader must wait for the callback to finish before returning.
			synctest.Wait()
			select {
			case <-scanDone:
				close(reader.releaseCallback)
				t.Fatal("ScanReader returned while AfterFunc callback was still active")
			default:
			}

			close(reader.releaseCallback)
			<-scanDone

			// Mark reader as returned to caller and reset its deadline; any late
			// AfterFunc mutation would trip postReturnMutation.
			reader.returned.Store(true)
			_ = reader.SetReadDeadline(time.Time{})
			synctest.Wait()
			if reader.postReturnMutation.Load() {
				t.Fatal("AfterFunc callback mutated caller reader deadline after ScanReader returned")
			}
		})
	})
}

type scriptedReadConn struct {
	reads [][]byte
	idx   int
}

func (s *scriptedReadConn) Read(b []byte) (int, error) {
	if s.idx >= len(s.reads) {
		return 0, io.EOF
	}
	n := copy(b, s.reads[s.idx])
	s.reads[s.idx] = s.reads[s.idx][n:]
	if len(s.reads[s.idx]) == 0 {
		s.idx++
	}
	return n, nil
}
func (*scriptedReadConn) tryRead([]byte) (int, bool, error) { return 0, true, nil }
func (*scriptedReadConn) Write(b []byte) (int, error)       { return len(b), nil }
func (*scriptedReadConn) Close() error                      { return nil }
func (*scriptedReadConn) LocalAddr() net.Addr               { return dummyAddr("local") }
func (*scriptedReadConn) RemoteAddr() net.Addr              { return dummyAddr("remote") }
func (*scriptedReadConn) SetDeadline(time.Time) error       { return nil }
func (*scriptedReadConn) SetReadDeadline(time.Time) error   { return nil }
func (*scriptedReadConn) SetWriteDeadline(time.Time) error  { return nil }

type reuseTrackingReader struct {
	mu                 sync.Mutex
	readStarted        chan struct{}
	releaseRead        chan struct{}
	callbackEntered    chan struct{}
	releaseCallback    chan struct{}
	readSignaled       bool
	closed             bool
	returned           atomic.Bool
	postReturnMutation atomic.Bool
}

func (r *reuseTrackingReader) Read([]byte) (int, error) {
	r.mu.Lock()
	if !r.readSignaled {
		r.readSignaled = true
		close(r.readStarted)
	}
	r.mu.Unlock()
	<-r.releaseRead
	return 0, context.DeadlineExceeded
}

func (r *reuseTrackingReader) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && r.returned.Load() {
		r.postReturnMutation.Store(true)
	}
	if !t.IsZero() && !t.After(time.Now()) {
		r.mu.Lock()
		first := !r.closed
		if first {
			r.closed = true
			close(r.releaseRead)
			close(r.callbackEntered)
		}
		r.mu.Unlock()
		if first {
			<-r.releaseCallback
			if r.returned.Load() {
				r.postReturnMutation.Store(true)
			}
		}
	}
	return nil
}
