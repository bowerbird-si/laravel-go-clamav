package clamav_test

import (
	"bytes"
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
			if err != nil {
				continue
			}

			// Safety invariants for every parsed verdict.
			if len(raw) == 0 || len(raw) > clamav.MaxReplyBytes {
				t.Fatalf("parsed out-of-bounds raw len=%d framing=%s: %+v", len(raw), framing, res)
			}
			switch res.Status() {
			case clamav.StatusOK:
				term := framing.Terminator()
				if !utf8.Valid(raw) {
					t.Fatalf("StatusOK on invalid UTF-8: %q", raw)
				}
				if raw[len(raw)-1] != term {
					t.Fatalf("StatusOK without expected terminator: %q", raw)
				}
				if bytes.Count(raw, []byte{term}) != 1 {
					t.Fatalf("StatusOK with multiple records: %q", raw)
				}
				if bytes.Contains(raw, []byte("FOUND")) {
					t.Fatalf("StatusOK on payload containing FOUND: %q", raw)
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
