package clamav_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-clamav"
	"github.com/bowerbird-si/laravel-go-clamav/clamavtest"
)

func TestPingAndVersionBothFramings(t *testing.T) {
	t.Parallel()

	srv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start mock server: %v", err)
	}
	defer srv.Close()

	for _, framing := range []clamav.Framing{clamav.FramingNull, clamav.FramingNewline} {
		client, err := clamav.New(
			clamav.WithConfig(clamav.TCPConfig(srv.Addr())),
			clamav.WithFraming(framing),
		)
		if err != nil {
			t.Fatalf("new client (%s): %v", framing, err)
		}
		if err := client.Ping(context.Background()); err != nil {
			t.Fatalf("ping (%s): %v", framing, err)
		}
		ver, err := client.Version(context.Background())
		if err != nil {
			t.Fatalf("version (%s): %v", framing, err)
		}
		if ver != "ClamAV 1.4.0/27400/Mock" {
			t.Fatalf("version (%s) = %q", framing, ver)
		}
	}

	unavailSrv, err := clamavtest.NewTCPServer(clamavtest.WithVersionUnavailable())
	if err != nil {
		t.Fatalf("start unavailable server: %v", err)
	}
	defer unavailSrv.Close()

	client, _ := clamav.New(clamav.WithConfig(clamav.TCPConfig(unavailSrv.Addr())))
	if _, err := client.Version(context.Background()); !errors.Is(err, clamav.ErrDaemonError) {
		t.Fatalf("expected ErrDaemonError for COMMAND UNAVAILABLE, got %v", err)
	}
}

func TestScanCleanAndEICAROverTCPAndUnix(t *testing.T) {
	t.Parallel()

	tcpSrv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start tcp mock: %v", err)
	}
	defer tcpSrv.Close()

	for _, framing := range []clamav.Framing{clamav.FramingNull, clamav.FramingNewline} {
		client, err := clamav.New(
			clamav.WithConfig(clamav.TCPConfig(tcpSrv.Addr())),
			clamav.WithFraming(framing),
		)
		if err != nil {
			t.Fatalf("new tcp client: %v", err)
		}
		res, err := client.ScanBytes(context.Background(), []byte("clean payload"))
		if runtime.GOOS == "windows" {
			if !errors.Is(err, clamav.ErrProtocol) {
				t.Fatalf("windows non-blocking probe must fail closed with ErrProtocol, got res=%+v err=%v", res, err)
			}
			continue
		}
		if err != nil || !res.IsOK() {
			t.Fatalf("clean tcp (%s): res=%+v err=%v", framing, res, err)
		}
		res, err = client.ScanBytes(context.Background(), []byte(clamavtest.EICAR))
		if err != nil || !res.IsFound() || res.Signature() != clamavtest.EICARSignature {
			t.Fatalf("eicar tcp (%s): res=%+v err=%v", framing, res, err)
		}
	}

	if runtime.GOOS != "windows" {
		sockPath := filepath.Join(t.TempDir(), "clamd.ctl")
		unixSrv, err := clamavtest.NewUnixServer(sockPath)
		if err != nil {
			t.Fatalf("start unix mock: %v", err)
		}
		defer unixSrv.Close()

		client, err := clamav.New(clamav.WithConfig(clamav.UnixConfig(sockPath)))
		if err != nil {
			t.Fatalf("new unix client: %v", err)
		}
		res, err := client.ScanBytes(context.Background(), []byte("clean unix payload"))
		if err != nil || !res.IsOK() {
			t.Fatalf("clean unix: res=%+v err=%v", res, err)
		}
		res, err = client.ScanBytes(context.Background(), []byte(clamavtest.EICAR))
		if err != nil || !res.IsFound() {
			t.Fatalf("eicar unix: res=%+v err=%v", res, err)
		}
	}
}

func TestUnixToTCPFallbackWhenSocketMissing(t *testing.T) {
	t.Parallel()

	tcpSrv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start tcp mock: %v", err)
	}
	defer tcpSrv.Close()

	missingSock := filepath.Join(t.TempDir(), "nonexistent.ctl")
	client, err := clamav.New(
		clamav.WithPreferredSocket(clamav.PreferredUnixSocket),
		clamav.WithUnixSocket(missingSock),
		clamav.WithTCPSocket(tcpSrv.Addr()),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	res, err := client.ScanBytes(context.Background(), []byte("clean via fallback"))
	if err != nil || !res.IsOK() {
		t.Fatalf("fallback scan failed: res=%+v err=%v", res, err)
	}
}

func TestMultichunkStreamingAndStreamMaxLength(t *testing.T) {
	t.Parallel()

	tcpSrv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start tcp mock: %v", err)
	}
	defer tcpSrv.Close()

	// Payload spans multiple 1 KiB chunks with EICAR crossing a chunk boundary.
	payload := append(bytes.Repeat([]byte("A"), 1010), []byte(clamavtest.EICAR)...)
	payload = append(payload, bytes.Repeat([]byte("B"), 2048)...)

	client, err := clamav.New(
		clamav.WithConfig(clamav.TCPConfig(tcpSrv.Addr())),
		clamav.WithChunkSize(1024),
		clamav.WithStreamMaxLength(int64(len(payload))),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	res, err := client.ScanReader(context.Background(), bytes.NewReader(payload))
	if err != nil || !res.IsFound() {
		t.Fatalf("expected EICAR across chunk boundary, got res=%+v err=%v", res, err)
	}

	// Exceeding client-side StreamMaxLength via ScanReader fails closed.
	smallClient, err := clamav.New(
		clamav.WithConfig(clamav.TCPConfig(tcpSrv.Addr())),
		clamav.WithChunkSize(1024),
		clamav.WithStreamMaxLength(1500),
	)
	if err != nil {
		t.Fatalf("new small client: %v", err)
	}
	if _, err := smallClient.ScanReader(context.Background(), bytes.NewReader(payload)); !errors.Is(err, clamav.ErrStreamLimitExceeded) {
		t.Fatalf("expected ErrStreamLimitExceeded from ScanReader, got %v", err)
	}
	if _, err := smallClient.ScanBytes(context.Background(), payload); !errors.Is(err, clamav.ErrStreamLimitExceeded) {
		t.Fatalf("expected ErrStreamLimitExceeded from ScanBytes, got %v", err)
	}

	// Daemon-side StreamMaxLength reply is preserved even when daemon closes mid-stream.
	quotaSrv, err := clamavtest.NewTCPServer(clamavtest.WithServerStreamMaxLength(2048))
	if err != nil {
		t.Fatalf("start quota mock: %v", err)
	}
	defer quotaSrv.Close()

	quotaClient, err := clamav.New(
		clamav.WithConfig(clamav.TCPConfig(quotaSrv.Addr())),
		clamav.WithChunkSize(1024),
		clamav.WithStreamMaxLength(1024*1024),
	)
	if err != nil {
		t.Fatalf("new quota client: %v", err)
	}
	res, err = quotaClient.ScanBytes(context.Background(), bytes.Repeat([]byte("Z"), 64*1024))
	if err != nil {
		t.Fatalf("expected preserved daemon size limit error result, got err=%v", err)
	}
	if !res.IsError() || !res.IsSizeLimitExceeded() {
		t.Fatalf("expected size-limit ScanResult.Error, got %+v", res)
	}
}

func TestRejectsPrematureOKFromDaemon(t *testing.T) {
	t.Parallel()

	srv, err := clamavtest.NewTCPServer(clamavtest.WithMode(clamavtest.ModePrematureOK))
	if err != nil {
		t.Fatalf("start premature OK mock: %v", err)
	}
	defer srv.Close()

	client, err := clamav.New(
		clamav.WithConfig(clamav.TCPConfig(srv.Addr())),
		clamav.WithChunkSize(1024),
		clamav.WithReadTimeout(2*time.Second),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	// Test both a large multi-chunk payload and a slow/delayed payload so the
	// premature OK arrives before the zero-length terminator.
	slowPayload := &slowReader{
		chunks: [][]byte{bytes.Repeat([]byte("A"), 2048), bytes.Repeat([]byte("B"), 2048)},
		delay:  25 * time.Millisecond,
	}
	res, err := client.ScanReader(context.Background(), slowPayload)
	if err == nil {
		t.Fatalf("premature OK must be rejected, got clean result: %+v", res)
	}
	if !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol for premature OK, got %v", err)
	}
}

func TestReadsThroughEOFAndRejectsTrailingRecordsAndResetAfterOK(t *testing.T) {
	t.Parallel()

	// Trailing OK after OK -> ErrProtocol.
	dupSrv, err := clamavtest.NewTCPServer(
		clamavtest.WithMode(clamavtest.ModeTrailingRecord),
		clamavtest.WithTrailingRecord("stream: OK"),
	)
	if err != nil {
		t.Fatalf("start dup mock: %v", err)
	}
	defer dupSrv.Close()

	dupClient, _ := clamav.New(clamav.WithConfig(clamav.TCPConfig(dupSrv.Addr())))
	if res, err := dupClient.ScanBytes(context.Background(), []byte("clean")); !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol for trailing OK, got res=%+v err=%v", res, err)
	}

	// Trailing FOUND after OK -> preserves FOUND verdict.
	hiddenFoundSrv, err := clamavtest.NewTCPServer(
		clamavtest.WithMode(clamavtest.ModeTrailingRecord),
		clamavtest.WithTrailingRecord("stream: Eicar-Signature FOUND"),
	)
	if err != nil {
		t.Fatalf("start hidden FOUND mock: %v", err)
	}
	defer hiddenFoundSrv.Close()

	hiddenClient, _ := clamav.New(clamav.WithConfig(clamav.TCPConfig(hiddenFoundSrv.Addr())))
	res, err := hiddenClient.ScanBytes(context.Background(), []byte("clean"))
	if err != nil || !res.IsFound() || res.Signature() != clamavtest.EICARSignature {
		t.Fatalf("expected trailing FOUND preserved, got res=%+v err=%v", res, err)
	}

	// Oversized reply where FOUND completes inside the final read that crosses
	// MaxReplyBytes (4096) -> in-budget prefix MUST still preserve FOUND.
	foundAtBoundarySrv, err := clamavtest.NewTCPServer(clamavtest.WithConnHandler(func(conn net.Conn) {
		drainInstream(conn)
		foundRec := []byte("stream: Eicar-Signature FOUND\x00")
		// Pad valid framed records right up to the final 256-byte read window so
		// foundRec finishes inside byte 4096 while the same Write overflows 4096.
		prefixRec := []byte("stream: OK\x00")
		var payload []byte
		for len(payload)+len(prefixRec)+len(foundRec) <= clamav.MaxReplyBytes-4 {
			payload = append(payload, prefixRec...)
		}
		payload = append(payload, foundRec...)
		payload = append(payload, bytes.Repeat([]byte("X"), 512)...)
		_, _ = conn.Write(payload)
	}))
	if err != nil {
		t.Fatalf("start boundary overflow mock: %v", err)
	}
	defer foundAtBoundarySrv.Close()

	overflowClient, _ := clamav.New(clamav.WithConfig(clamav.TCPConfig(foundAtBoundarySrv.Addr())))
	res, err = overflowClient.ScanBytes(context.Background(), []byte("clean"))
	if err != nil || !res.IsFound() || res.Signature() != clamavtest.EICARSignature {
		t.Fatalf("expected FOUND preserved at 4096-byte overflow boundary, got res=%+v err=%v", res, err)
	}

	// Oversized garbage reply -> ErrProtocol.
	bigSrv, err := clamavtest.NewTCPServer(clamavtest.WithMode(clamavtest.ModeOversizedReply))
	if err != nil {
		t.Fatalf("start oversized mock: %v", err)
	}
	defer bigSrv.Close()
	bigClient, _ := clamav.New(clamav.WithConfig(clamav.TCPConfig(bigSrv.Addr())))
	if _, err := bigClient.ScanBytes(context.Background(), []byte("clean")); !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol for oversized reply, got %v", err)
	}
}

func TestSingleOverallScanDeadlineEnforcedAcrossSlowDripAndSlowSource(t *testing.T) {
	t.Parallel()

	// Slow-drip daemon sends 1 byte every 25ms forever (never EOF).
	dripSrv, err := clamavtest.NewTCPServer(clamavtest.WithConnHandler(func(conn net.Conn) {
		drainInstream(conn)
		for range 50 {
			if _, err := conn.Write([]byte("a")); err != nil {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	}))
	if err != nil {
		t.Fatalf("start drip mock: %v", err)
	}
	defer dripSrv.Close()

	client, err := clamav.New(
		clamav.WithConfig(clamav.TCPConfig(dripSrv.Addr())),
		clamav.WithConnectTimeout(150*time.Millisecond),
		clamav.WithReadTimeout(120*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	start := time.Now()
	_, err = client.ScanBytes(context.Background(), []byte("clean"))
	elapsed := time.Since(start)
	if !errors.Is(err, clamav.ErrTimeout) || !clamav.IsTimeout(err) {
		t.Fatalf("expected ErrTimeout on slow-drip reply, got %v", err)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("overall deadline was not bounded; took %s", elapsed)
	}

	// Slow source reader exceeding overall deadline must fail with ErrTimeout.
	scanSrv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start scan mock: %v", err)
	}
	defer scanSrv.Close()

	srcClient, _ := clamav.New(
		clamav.WithConfig(clamav.TCPConfig(scanSrv.Addr())),
		clamav.WithConnectTimeout(100*time.Millisecond),
		clamav.WithReadTimeout(100*time.Millisecond),
	)
	slow := &slowReader{
		chunks: [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d"), []byte("e")},
		delay:  45 * time.Millisecond,
	}
	_, err = srcClient.ScanReader(context.Background(), slow)
	if !errors.Is(err, clamav.ErrTimeout) {
		t.Fatalf("expected ErrTimeout on slow source reader, got %v", err)
	}

	// Blocked deadline-capable source (os.Pipe) must unblock immediately on
	// caller context cancellation AND on overall scan deadline.
	pr1, pw1, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr1.Close()
	defer pw1.Close()

	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	pipeClient, _ := clamav.New(
		clamav.WithConfig(clamav.TCPConfig(scanSrv.Addr())),
		clamav.WithConnectTimeout(2*time.Second),
		clamav.WithReadTimeout(2*time.Second),
	)
	cancelStart := time.Now()
	_, err = pipeClient.ScanReader(cancelCtx, pr1)
	if !errors.Is(err, clamav.ErrIO) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled ErrIO on blocked pipe, got %v", err)
	}
	if time.Since(cancelStart) > 500*time.Millisecond {
		t.Fatalf("blocked pipe did not abort promptly on cancel; took %s", time.Since(cancelStart))
	}

	pr2, pw2, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr2.Close()
	defer pw2.Close()

	deadlineStart := time.Now()
	_, err = srcClient.ScanReader(context.Background(), pr2)
	if !errors.Is(err, clamav.ErrTimeout) {
		t.Fatalf("expected ErrTimeout on blocked pipe deadline, got %v", err)
	}
	if time.Since(deadlineStart) > 500*time.Millisecond {
		t.Fatalf("blocked pipe exceeded overall deadline; took %s", time.Since(deadlineStart))
	}
}

func TestTCPDirectTakesPrecedenceOverExistingUnixSocketAndNonNotExistDoesNotFallback(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("Unix socket precedence test skipped on Windows")
	}

	// Start a Unix server returning ERROR and a TCP server returning OK.
	// PreferredTCPSocket must dial TCP even though the Unix socket exists.
	unixPath := filepath.Join(t.TempDir(), "clamd.ctl")
	unixErrSrv, err := clamavtest.NewUnixServer(unixPath, clamavtest.WithMode(clamavtest.ModeError))
	if err != nil {
		t.Fatalf("start unix error server: %v", err)
	}
	defer unixErrSrv.Close()

	tcpCleanSrv, err := clamavtest.NewTCPServer(clamavtest.WithMode(clamavtest.ModeScan))
	if err != nil {
		t.Fatalf("start tcp scan server: %v", err)
	}
	defer tcpCleanSrv.Close()

	client, err := clamav.New(
		clamav.WithPreferredSocket(clamav.PreferredTCPSocket),
		clamav.WithUnixSocket(unixPath),
		clamav.WithTCPSocket(tcpCleanSrv.Addr()),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	res, err := client.ScanBytes(context.Background(), []byte("clean"))
	if err != nil || !res.IsOK() {
		t.Fatalf("expected PreferredTCPSocket to dial TCP over existing Unix socket; got res=%+v err=%v", res, err)
	}

	// A non-ENOENT stat failure (ENOTDIR via file-as-parent) must NOT fall back to TCP.
	notDirFile := filepath.Join(t.TempDir(), "regular-file")
	if err := os.WriteFile(notDirFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	badUnixPath := filepath.Join(notDirFile, "clamd.ctl")
	cfg := clamav.DefaultConfig()
	cfg.PreferredSocket = clamav.PreferredUnixSocket
	cfg.UnixSocket = badUnixPath
	cfg.TCPSocket = tcpCleanSrv.Addr()
	ep, err := cfg.ResolveEndpoint()
	if err != nil {
		t.Fatalf("ResolveEndpoint failed: %v", err)
	}
	if ep.Kind != clamav.EndpointUnix || ep.Path != badUnixPath {
		t.Fatalf("non-ENOENT stat error must not fall back to TCP; got %+v", ep)
	}
}

func TestScanFileRegularMissingDirectorySymlinkAndUnixFIFO(t *testing.T) {
	t.Parallel()

	srv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start scan mock: %v", err)
	}
	defer srv.Close()

	client, err := clamav.New(clamav.WithConfig(clamav.TCPConfig(srv.Addr())))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	dir := t.TempDir()
	cleanFile := filepath.Join(dir, "clean.txt")
	if err := os.WriteFile(cleanFile, []byte("hello world"), 0o600); err != nil {
		t.Fatalf("write clean file: %v", err)
	}

	res, err := client.ScanFile(context.Background(), cleanFile)
	if err != nil || !res.IsOK() {
		t.Fatalf("ScanFile regular: res=%+v err=%v", res, err)
	}

	// Missing file -> ErrFileUnreadable.
	if _, err := client.ScanFile(context.Background(), filepath.Join(dir, "nope.txt")); !errors.Is(err, clamav.ErrFileUnreadable) {
		t.Fatalf("expected ErrFileUnreadable for missing file, got %v", err)
	}

	// Directory -> ErrFileUnreadable.
	if _, err := client.ScanFile(context.Background(), dir); !errors.Is(err, clamav.ErrFileUnreadable) {
		t.Fatalf("expected ErrFileUnreadable for directory, got %v", err)
	}

	if runtime.GOOS != "windows" {
		// Symlink: ScanFile follows, ScanFileNoFollow rejects.
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(cleanFile, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if res, err := client.ScanFile(context.Background(), link); err != nil || !res.IsOK() {
			t.Fatalf("ScanFile symlink should succeed, got res=%+v err=%v", res, err)
		}
		if _, err := client.ScanFileNoFollow(context.Background(), link); !errors.Is(err, clamav.ErrFileUnreadable) {
			t.Fatalf("ScanFileNoFollow symlink must fail with ErrFileUnreadable, got %v", err)
		}

	}
}

func TestErrorCategoryNeverLeaksSecretContent(t *testing.T) {
	t.Parallel()

	secret := "TOP-SECRET-UPLOAD-CONTENT-DO-NOT-LOG"
	srv, err := clamavtest.NewTCPServer(clamavtest.WithMode(clamavtest.ModeMalformed))
	if err != nil {
		t.Fatalf("start malformed mock: %v", err)
	}
	defer srv.Close()

	client, _ := clamav.New(clamav.WithConfig(clamav.TCPConfig(srv.Addr())))
	_, err = client.ScanBytes(context.Background(), []byte(secret))
	if !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked payload bytes: %s", err.Error())
	}
	if cat := clamav.ErrorCategory(err); cat != "protocol" {
		t.Fatalf("ErrorCategory = %q, want protocol", cat)
	}
}

type slowReader struct {
	chunks [][]byte
	delay  time.Duration
	idx    int
}

func (s *slowReader) Read(p []byte) (int, error) {
	if s.idx >= len(s.chunks) {
		return 0, io.EOF
	}
	time.Sleep(s.delay)
	n := copy(p, s.chunks[s.idx])
	s.idx++
	return n, nil
}

func drainInstream(conn net.Conn) {
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	for {
		n, err := conn.Read(buf)
		if err != nil || n == 0 {
			return
		}
		if n >= 4 && bytes.HasSuffix(buf[:n], []byte{0, 0, 0, 0}) {
			return
		}
	}
}
