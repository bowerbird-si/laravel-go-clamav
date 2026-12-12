package clamav_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-clamav"
)

func TestParseTCPEndpointValid(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw      string
		wantHost string
		wantPort uint16
		wantStr  string
	}{
		{"tcp://127.0.0.1:3310", "127.0.0.1", 3310, "tcp://127.0.0.1:3310"},
		{"127.0.0.1:3310", "127.0.0.1", 3310, "tcp://127.0.0.1:3310"},
		{"TCP://clamav.internal:3310", "clamav.internal", 3310, "tcp://clamav.internal:3310"},
		{"tcp://[::1]:3310", "::1", 3310, "tcp://[::1]:3310"},
		{"[::1]:3310", "::1", 3310, "tcp://[::1]:3310"},
		{" tcp://localhost:65535 ", "localhost", 65535, "tcp://localhost:65535"},
	}
	for _, tc := range cases {
		ep, err := clamav.ParseTCPEndpoint(tc.raw)
		if err != nil {
			t.Errorf("ParseTCPEndpoint(%q) failed: %v", tc.raw, err)
			continue
		}
		if ep.Kind != clamav.EndpointTCP || ep.Host != tc.wantHost || ep.Port != tc.wantPort || ep.String() != tc.wantStr {
			t.Errorf("ParseTCPEndpoint(%q) = %+v (str=%q), want host=%q port=%d str=%q",
				tc.raw, ep, ep.String(), tc.wantHost, tc.wantPort, tc.wantStr)
		}
	}
}

func TestParseTCPEndpointRejectsInvalid(t *testing.T) {
	t.Parallel()

	invalid := []string{
		"",
		"   ",
		"http://127.0.0.1:3310",
		"unix:///var/run/clamav/clamd.ctl",
		"tcp://127.0.0.1:0",
		"tcp://127.0.0.1:99999",
		"tcp://127.0.0.1:+3310",
		"tcp://127.0.0.1:-1",
		"tcp://127.0.0.1",
		"tcp://:3310",
		"tcp://127.0.0.1:3310/path",
		"tcp://127.0.0.1:3310?x=1",
		"tcp://127.0.0.1:3310#frag",
		"tcp://user@127.0.0.1:3310",
		"tcp://::1:3310",
		"tcp://[not-ipv6]:3310",
		"tcp://[fe80::1%eth0]:3310",
		"tcp://[127.0.0.1]:3310",
		"tcp://[::1]",
		"tcp://[::1",
		"tcp://bad host:3310",
		"tcp://-bad.host:3310",
		"tcp://bad-.host:3310",
		"tcp://127.0.0.1:3310\n",
		"tcp://127.0.0.1:3310\x00",
	}
	for _, raw := range invalid {
		if ep, err := clamav.ParseTCPEndpoint(raw); err == nil {
			t.Errorf("ParseTCPEndpoint(%q) unexpectedly succeeded: %+v", raw, ep)
		} else if !errors.Is(err, clamav.ErrInvalidConfig) {
			t.Errorf("ParseTCPEndpoint(%q): expected ErrInvalidConfig, got %v", raw, err)
		}
	}
}

func TestParseBoolFlag(t *testing.T) {
	t.Parallel()

	for _, s := range []string{"1", "true", "TRUE", "on", "yes", " 1 "} {
		got, ok := clamav.ParseBoolFlag(s)
		if !ok || !got {
			t.Errorf("ParseBoolFlag(%q) = (%v, %v), want (true, true)", s, got, ok)
		}
	}
	for _, s := range []string{"0", "false", "FALSE", "off", "no", ""} {
		got, ok := clamav.ParseBoolFlag(s)
		if !ok || got {
			t.Errorf("ParseBoolFlag(%q) = (%v, %v), want (false, true)", s, got, ok)
		}
	}
	for _, s := range []string{"maybe", "2", "yep"} {
		if _, ok := clamav.ParseBoolFlag(s); ok {
			t.Errorf("ParseBoolFlag(%q) unexpectedly succeeded", s)
		}
	}
}

func TestConfigResolveEndpointAndValidation(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "missing.ctl")
	cfg := clamav.DefaultConfig()
	cfg.UnixSocket = missing
	cfg.TCPSocket = "tcp://127.0.0.1:3310"
	ep, err := cfg.ResolveEndpoint()
	if err != nil {
		t.Fatalf("fallback resolve failed: %v", err)
	}
	if ep.Kind != clamav.EndpointTCP || ep.Port != 3310 {
		t.Fatalf("expected TCP fallback, got %+v", ep)
	}

	noFallback := clamav.UnixConfig(missing)
	ep, err = noFallback.ResolveEndpoint()
	if err != nil {
		t.Fatalf("no-fallback resolve failed: %v", err)
	}
	if ep.Kind != clamav.EndpointUnix || ep.Path != missing {
		t.Fatalf("expected Unix endpoint without fallback, got %+v", ep)
	}

	badConfigs := []clamav.Config{
		func() clamav.Config { c := clamav.DefaultConfig(); c.ConnectTimeout = 0; return c }(),
		func() clamav.Config { c := clamav.DefaultConfig(); c.ConnectTimeout = 2 * time.Hour; return c }(),
		func() clamav.Config { c := clamav.DefaultConfig(); c.ReadTimeout = 0; return c }(),
		func() clamav.Config { c := clamav.DefaultConfig(); c.ChunkSize = 512; return c }(),
		func() clamav.Config { c := clamav.DefaultConfig(); c.ChunkSize = 2 * 1024 * 1024; return c }(),
		func() clamav.Config { c := clamav.DefaultConfig(); c.StreamMaxLength = 0; return c }(),
		func() clamav.Config { c := clamav.DefaultConfig(); c.UnixSocket = ""; return c }(),
		func() clamav.Config { c := clamav.DefaultConfig(); c.UnixSocket = "bad\x00path"; return c }(),
		func() clamav.Config { c := clamav.TCPConfig(""); return c }(),
		func() clamav.Config { c := clamav.TCPConfig("http://127.0.0.1:3310"); return c }(),
	}
	for i, bad := range badConfigs {
		if err := bad.Validate(); !errors.Is(err, clamav.ErrInvalidConfig) {
			t.Errorf("bad config %d: expected ErrInvalidConfig, got %v", i, err)
		}
	}
}
