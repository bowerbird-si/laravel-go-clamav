package clamav_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-clamav"
)

func FuzzParseScanReplyStream(f *testing.F) {
	seeds := [][]byte{
		[]byte("stream: OK\x00"),
		[]byte("stream: OK\n"),
		[]byte("stream: OK\r\n"),
		[]byte("stream: Eicar-Signature FOUND\x00"),
		[]byte("stream: Eicar-Signature FOUND\n"),
		[]byte("stream: INSTREAM size limit exceeded. ERROR\x00"),
		[]byte("INSTREAM size limit exceeded. ERROR\x00"),
		[]byte("FOUND-target: OK\x00"),
		[]byte("stream: OK\x00stream: OK\x00"),
		[]byte("stream: OK\x00stream: Eicar-Signature FOUND\x00"),
		[]byte("stream: OK\x00trailing"),
		[]byte("stream: OK"),
		[]byte(": OK\x00"),
		[]byte("stream: FOUND\x00"),
		[]byte("stream: ERROR\x00"),
		[]byte(""),
		{0xff, 0xfe, 0x00},
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, framing := range []clamav.Framing{clamav.FramingNull, clamav.FramingNewline} {
			res, err := clamav.ParseScanReplyStream(raw, framing)

			// Verify whether any complete framed record inside raw (within MaxReplyBytes)
			// parses as a valid FOUND verdict.
			term := framing.Terminator()
			hasCompleteFoundRecord := false
			if len(raw) > 0 && len(raw) <= clamav.MaxReplyBytes {
				start := 0
				for i, b := range raw {
					if b == term {
						if rec, recErr := clamav.ParseScanReply(raw[start:i+1], framing); recErr == nil && rec.IsFound() {
							hasCompleteFoundRecord = true
							break
						}
						start = i + 1
					}
				}
			}

			if hasCompleteFoundRecord {
				if err != nil || !res.IsFound() {
					t.Fatalf("lost valid FOUND record for framing=%s raw=%q: res=%+v err=%v", framing, raw, res, err)
				}
			}

			if err != nil {
				continue
			}

			// Safety invariants for every parsed verdict.
			if len(raw) == 0 || len(raw) > clamav.MaxReplyBytes {
				t.Fatalf("parsed out-of-bounds raw len=%d framing=%s: %+v", len(raw), framing, res)
			}
			switch res.Status() {
			case clamav.StatusOK:
				if !utf8.Valid(raw) {
					t.Fatalf("StatusOK on invalid UTF-8: %q", raw)
				}
				if raw[len(raw)-1] != term {
					t.Fatalf("StatusOK without expected terminator: %q", raw)
				}
				if bytes.Count(raw, []byte{term}) != 1 {
					t.Fatalf("StatusOK with multiple records: %q", raw)
				}
				if hasCompleteFoundRecord {
					t.Fatalf("StatusOK despite complete FOUND record: %q", raw)
				}
				if !res.IsOK() || res.HasFailed() || res.Target() == "" || res.Signature() != "" || res.Reason() != "" {
					t.Fatalf("inconsistent StatusOK fields: %+v", res)
				}
			case clamav.StatusFound:
				if !res.IsFound() || !res.HasFailed() || res.Target() == "" || res.Signature() == "" || res.Reason() != res.Signature() {
					t.Fatalf("inconsistent StatusFound fields: %+v", res)
				}
			case clamav.StatusError:
				if !res.IsError() || !res.HasFailed() || res.Target() == "" || res.Reason() == "" {
					t.Fatalf("inconsistent StatusError fields: %+v", res)
				}
			default:
				t.Fatalf("ParseScanReplyStream returned unknown status without error: %+v", res)
			}
		}
	})
}

func FuzzParsePingReply(f *testing.F) {
	seeds := [][]byte{
		[]byte("PONG\x00"),
		[]byte("PONG\n"),
		[]byte("PONG\r\n"),
		[]byte("PONG"),
		[]byte("PONG\x00PONG\x00"),
		[]byte("PONG\ntrailing"),
		[]byte("NOPE\x00"),
		[]byte(""),
		{0xff, 0x00},
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, framing := range []clamav.Framing{clamav.FramingNull, clamav.FramingNewline} {
			err := clamav.ParsePingReply(raw, framing)
			wantOK := (framing == clamav.FramingNull && string(raw) == "PONG\x00") ||
				(framing == clamav.FramingNewline && (string(raw) == "PONG\n" || string(raw) == "PONG\r\n"))
			if wantOK && err != nil {
				t.Fatalf("expected valid PONG (%s) for %q, got %v", framing, raw, err)
			}
			if !wantOK && err == nil {
				t.Fatalf("accepted invalid PING reply (%s): %q", framing, raw)
			}
			if err != nil && !errors.Is(err, clamav.ErrProtocol) {
				t.Fatalf("expected ErrProtocol for invalid PING reply (%s) %q, got %v", framing, raw, err)
			}
		}
	})
}

func FuzzParseVersionReply(f *testing.F) {
	seeds := [][]byte{
		[]byte("ClamAV 1.4.0/27400/Mock\x00"),
		[]byte("ClamAV 1.4.0/27400/Mock\n"),
		[]byte("ClamAV 1.4.0/27400/Mock\r\n"),
		[]byte("COMMAND UNAVAILABLE\x00"),
		[]byte("COMMAND UNAVAILABLE\n"),
		[]byte("UNKNOWN COMMAND\x00"),
		[]byte("UNKNOWN COMMAND\n"),
		[]byte("ClamAV 1.4.0\x00extra\x00"),
		[]byte("\x00"),
		[]byte(""),
		{0xff, 0xfe, 0x00},
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, framing := range []clamav.Framing{clamav.FramingNull, clamav.FramingNewline} {
			ver, err := clamav.ParseVersionReply(raw, framing)
			if err != nil {
				if !errors.Is(err, clamav.ErrProtocol) && !errors.Is(err, clamav.ErrDaemonError) {
					t.Fatalf("unexpected error kind for VERSION (%s) %q: %v", framing, raw, err)
				}
				continue
			}
			if len(raw) == 0 || len(raw) > clamav.MaxReplyBytes {
				t.Fatalf("accepted out-of-bounds VERSION len=%d", len(raw))
			}
			if ver == "" || ver == "COMMAND UNAVAILABLE" || ver == "UNKNOWN COMMAND" {
				t.Fatalf("accepted disallowed VERSION banner %q from %q", ver, raw)
			}
			if !utf8.ValidString(ver) || strings.ContainsAny(ver, "\x00\r\n") {
				t.Fatalf("unsafe VERSION banner %q", ver)
			}
		}
	})
}

func FuzzParseTCPEndpoint(f *testing.F) {
	seeds := []string{
		"tcp://127.0.0.1:3310",
		"127.0.0.1:3310",
		"tcp://[::1]:3310",
		"tcp://clamav.internal:3310",
		"http://127.0.0.1:3310",
		"tcp://127.0.0.1:0",
		"tcp://127.0.0.1:65536",
		"tcp://user@127.0.0.1:3310",
		"tcp://127.0.0.1:3310/path",
		"tcp://[fe80::1%eth0]:3310",
		"",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		ep, err := clamav.ParseTCPEndpoint(raw)
		if err != nil {
			return
		}
		if ep.Kind != clamav.EndpointTCP || ep.Host == "" || ep.Port == 0 {
			t.Fatalf("invalid parsed endpoint %+v from %q", ep, raw)
		}
		if strings.ContainsAny(ep.Host, " \t\r\n/?#@") {
			t.Fatalf("unsafe host %q parsed from %q", ep.Host, raw)
		}
		roundTrip, err := clamav.ParseTCPEndpoint(ep.String())
		if err != nil || roundTrip != ep {
			t.Fatalf("endpoint %+v failed round-trip via %q: got %+v err=%v", ep, ep.String(), roundTrip, err)
		}
	})
}
