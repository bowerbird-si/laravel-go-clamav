//go:build unix

package clamav_test

import (
	"context"
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-clamav"
	"github.com/bowerbird-si/laravel-go-clamav/clamavtest"
)

func TestScanFileRejectsUnixFIFOWithoutBlocking(t *testing.T) {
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

	fifoPath := filepath.Join(t.TempDir(), "hang.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	start := time.Now()
	_, err = client.ScanFile(context.Background(), fifoPath)
	if !errors.Is(err, clamav.ErrFileUnreadable) {
		t.Fatalf("FIFO must fail with ErrFileUnreadable, got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("FIFO open took too long (%s); expected non-blocking rejection", time.Since(start))
	}
}
