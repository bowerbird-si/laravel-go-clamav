package clamavtest_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/bowerbird-si/laravel-go-clamav"
	"github.com/bowerbird-si/laravel-go-clamav/clamavtest"
)

func TestFakeModesSequencesAndMetadata(t *testing.T) {
	t.Parallel()

	fake := clamavtest.New()
	if !fake.IsClamAVTestFake() {
		t.Fatal("expected IsClamAVTestFake() to be true")
	}

	res, err := fake.ScanBytes(context.Background(), []byte("hello"))
	if err != nil || !res.IsOK() {
		t.Fatalf("default clean failed: res=%+v err=%v", res, err)
	}

	fake.InfectedEICAR()
	res, err = fake.ScanFile(context.Background(), "/tmp/upload.pdf")
	if err != nil || !res.IsFound() || res.Signature() != clamavtest.EICARSignature {
		t.Fatalf("infected EICAR failed: res=%+v err=%v", res, err)
	}

	fake.DaemonError("INSTREAM size limit exceeded.")
	res, err = fake.ScanReader(context.Background(), bytes.NewReader([]byte("x")))
	if err != nil || !res.IsError() || !res.IsSizeLimitExceeded() {
		t.Fatalf("daemon error failed: res=%+v err=%v", res, err)
	}

	fake.Timeout()
	if _, err := fake.ScanBytes(context.Background(), nil); !errors.Is(err, clamav.ErrTimeout) {
		t.Fatalf("expected ErrTimeout, got %v", err)
	}
	if err := fake.Ping(context.Background()); !errors.Is(err, clamav.ErrTimeout) {
		t.Fatalf("expected Ping ErrTimeout, got %v", err)
	}

	fake.Unreachable()
	if _, err := fake.ScanBytes(context.Background(), nil); !errors.Is(err, clamav.ErrConnect) {
		t.Fatalf("expected ErrConnect, got %v", err)
	}

	fake.MalformedReply()
	if _, err := fake.ScanBytes(context.Background(), nil); !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol, got %v", err)
	}

	fake.FileUnreadable()
	if _, err := fake.ScanBytes(context.Background(), nil); !errors.Is(err, clamav.ErrFileUnreadable) {
		t.Fatalf("expected ErrFileUnreadable, got %v", err)
	}

	fake.Clean().Sequence(
		clamavtest.CleanOutcome(),
		clamavtest.InfectedOutcome("Test.Virus"),
		clamavtest.TimeoutOutcome(),
	)
	fake.Reset()

	r1, err := fake.ScanMetadata(context.Background(), "a.txt", 10, true)
	if err != nil || !r1.IsOK() {
		t.Fatalf("seq 1: res=%+v err=%v", r1, err)
	}
	r2, err := fake.ScanMetadata(context.Background(), "b.txt", 20, true)
	if err != nil || !r2.IsFound() || r2.Signature() != "Test.Virus" {
		t.Fatalf("seq 2: res=%+v err=%v", r2, err)
	}
	if _, err := fake.ScanMetadata(context.Background(), "c.txt", 30, true); !errors.Is(err, clamav.ErrTimeout) {
		t.Fatalf("seq 3: expected ErrTimeout, got %v", err)
	}
	// Falls back to default (Clean) after sequence exhausted.
	r4, err := fake.ScanMetadata(context.Background(), "d.txt", 40, true)
	if err != nil || !r4.IsOK() {
		t.Fatalf("seq fallback: res=%+v err=%v", r4, err)
	}

	scanned := fake.Scanned()
	if len(scanned) != 4 || scanned[0].Name != "a.txt" || scanned[0].Size != 10 || scanned[3].Name != "d.txt" {
		t.Fatalf("unexpected scanned records: %+v", scanned)
	}
}

func TestFakeConcurrentSafety(t *testing.T) {
	t.Parallel()

	fake := clamavtest.New()
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = fake.ScanBytes(context.Background(), []byte("data"))
				_ = fake.Scanned()
			}
		}()
	}
	wg.Wait()
	if got := len(fake.Scanned()); got != 320 {
		t.Fatalf("expected 320 recorded scans, got %d", got)
	}
}
