package clamav_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/bowerbird-si/laravel-go-clamav"
)

func TestParseScanReplyCleanFoundAndErrorBothFramings(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		framing clamav.Framing
		term    string
	}{
		{"null", clamav.FramingNull, "\x00"},
		{"newline", clamav.FramingNewline, "\n"},
		{"crlf", clamav.FramingNewline, "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			okRes, err := clamav.ParseScanReply([]byte("stream: OK"+tc.term), tc.framing)
			if err != nil {
				t.Fatalf("OK reply failed: %v", err)
			}
			if !okRes.IsOK() || okRes.IsFound() || okRes.IsError() || okRes.HasFailed() {
				t.Fatalf("unexpected OK status: %+v", okRes)
			}
			if okRes.Target() != "stream" || okRes.Signature() != "" || okRes.Reason() != "" {
				t.Fatalf("unexpected OK fields: target=%q sig=%q reason=%q", okRes.Target(), okRes.Signature(), okRes.Reason())
			}

			foundRes, err := clamav.ParseScanReply([]byte("stream: Eicar-Signature FOUND"+tc.term), tc.framing)
			if err != nil {
				t.Fatalf("FOUND reply failed: %v", err)
			}
			if !foundRes.IsFound() || foundRes.IsOK() || foundRes.IsError() || !foundRes.HasFailed() {
				t.Fatalf("unexpected FOUND status: %+v", foundRes)
			}
			if foundRes.Signature() != "Eicar-Signature" || foundRes.Reason() != "Eicar-Signature" {
				t.Fatalf("unexpected FOUND signature/reason: %q / %q", foundRes.Signature(), foundRes.Reason())
			}

			errRes, err := clamav.ParseScanReply([]byte("stream: INSTREAM size limit exceeded. ERROR"+tc.term), tc.framing)
			if err != nil {
				t.Fatalf("ERROR reply failed: %v", err)
			}
			if !errRes.IsError() || errRes.IsOK() || errRes.IsFound() || !errRes.HasFailed() {
				t.Fatalf("unexpected ERROR status: %+v", errRes)
			}
			if !errRes.IsSizeLimitExceeded() || errRes.Reason() != "INSTREAM size limit exceeded." {
				t.Fatalf("unexpected ERROR details: sizeLimit=%v reason=%q", errRes.IsSizeLimitExceeded(), errRes.Reason())
			}

			// Targetless quota error emitted by real clamd.
			quotaRes, err := clamav.ParseScanReply([]byte("INSTREAM size limit exceeded. ERROR"+tc.term), tc.framing)
			if err != nil {
				t.Fatalf("targetless quota ERROR failed: %v", err)
			}
			if !quotaRes.IsError() || !quotaRes.IsSizeLimitExceeded() || quotaRes.Target() != "stream" {
				t.Fatalf("unexpected targetless quota result: %+v", quotaRes)
			}
		})
	}
}

func TestParseScanReplyRejectsMalformed(t *testing.T) {
	t.Parallel()

	badNull := [][]byte{
		nil,
		{},
		[]byte("\x00"),
		[]byte("stream: OK"),           // missing terminator
		[]byte("stream: OK\n"),         // wrong terminator
		[]byte(": OK\x00"),             // empty target
		[]byte("stream: FOUND\x00"),    // empty signature
		[]byte("stream:  FOUND\x00"),   // whitespace-only signature
		[]byte("stream: ERROR\x00"),    // empty reason
		[]byte("stream:  ERROR\x00"),   // whitespace-only reason
		[]byte("stream: UNKNOWN\x00"),  // unrecognized status
		[]byte("no-separator\x00"),     // missing ": "
		[]byte("stream: OK\nmore\x00"), // embedded newline
		[]byte("stream: OK\rmore\x00"), // embedded CR
		{0xff, 0xfe, ':', ' ', 'O', 'K', 0x00},
		append(bytes.Repeat([]byte("a"), clamav.MaxReplyBytes+1), 0x00),
	}
	for i, raw := range badNull {
		if res, err := clamav.ParseScanReply(raw, clamav.FramingNull); err == nil {
			t.Errorf("case %d (%q): expected protocol error, got %+v", i, raw, res)
		} else if !errors.Is(err, clamav.ErrProtocol) {
			t.Errorf("case %d: expected ErrProtocol, got %v", i, err)
		}
	}
}

func TestParseScanReplyStreamTrailingRecordsAndFoundPreservation(t *testing.T) {
	t.Parallel()

	// Multiple OK records must fail closed as ErrProtocol.
	if _, err := clamav.ParseScanReplyStream([]byte("stream: OK\x00stream: OK\x00"), clamav.FramingNull); !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol for duplicate OK, got %v", err)
	}

	// Trailing unterminated bytes after OK must fail closed.
	if _, err := clamav.ParseScanReplyStream([]byte("stream: OK\x00trailing"), clamav.FramingNull); !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol for OK with trailing bytes, got %v", err)
	}

	// OK followed by FOUND must preserve FOUND so fail-open policies cannot pass it.
	res, err := clamav.ParseScanReplyStream([]byte("stream: OK\x00stream: Eicar-Signature FOUND\x00"), clamav.FramingNull)
	if err != nil {
		t.Fatalf("expected FOUND to be preserved, got error: %v", err)
	}
	if !res.IsFound() || res.Signature() != "Eicar-Signature" {
		t.Fatalf("expected Eicar-Signature FOUND, got %+v", res)
	}

	// FOUND followed by trailing unterminated garbage must still preserve FOUND.
	res, err = clamav.ParseScanReplyStream([]byte("stream: Eicar-Signature FOUND\ntrailing"), clamav.FramingNewline)
	if err != nil || !res.IsFound() {
		t.Fatalf("expected FOUND preserved with trailing bytes, got res=%+v err=%v", res, err)
	}
}

func TestParsePingAndVersionReplies(t *testing.T) {
	t.Parallel()

	if err := clamav.ParsePingReply([]byte("PONG\x00"), clamav.FramingNull); err != nil {
		t.Fatalf("expected valid null PONG: %v", err)
	}
	if err := clamav.ParsePingReply([]byte("PONG\n"), clamav.FramingNewline); err != nil {
		t.Fatalf("expected valid newline PONG: %v", err)
	}
	if err := clamav.ParsePingReply([]byte("PONG\x00PONG\x00"), clamav.FramingNull); !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol for trailing PONG, got %v", err)
	}
	if err := clamav.ParsePingReply([]byte("NOPE\x00"), clamav.FramingNull); !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol for NOPE, got %v", err)
	}

	ver, err := clamav.ParseVersionReply([]byte("ClamAV 1.4.0/27400/Mock\x00"), clamav.FramingNull)
	if err != nil || ver != "ClamAV 1.4.0/27400/Mock" {
		t.Fatalf("unexpected VERSION parse: ver=%q err=%v", ver, err)
	}
	if _, err := clamav.ParseVersionReply([]byte("COMMAND UNAVAILABLE\x00"), clamav.FramingNull); !errors.Is(err, clamav.ErrDaemonError) {
		t.Fatalf("expected ErrDaemonError for COMMAND UNAVAILABLE, got %v", err)
	}
	if _, err := clamav.ParseVersionReply([]byte("UNKNOWN COMMAND\x00"), clamav.FramingNull); !errors.Is(err, clamav.ErrProtocol) {
		t.Fatalf("expected ErrProtocol for UNKNOWN COMMAND, got %v", err)
	}
}

func TestZeroScanResultFailsClosed(t *testing.T) {
	t.Parallel()

	var zero clamav.ScanResult
	if zero.IsOK() || !zero.HasFailed() || zero.Status() != clamav.StatusUnknown {
		t.Fatalf("zero ScanResult must fail closed: %+v", zero)
	}
}
