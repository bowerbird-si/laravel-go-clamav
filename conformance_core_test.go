package clamav_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-clamav"
	"github.com/bowerbird-si/laravel-go-clamav/clamavtest"
)

type configDefaultsFixture struct {
	Schema int                  `json:"schema"`
	Cases  []configDefaultEntry `json:"cases"`
}

type configDefaultEntry struct {
	ID      string   `json:"id"`
	Key     string   `json:"key"`
	Default any      `json:"default"`
	Locale  string   `json:"locale"`
	Rule    string   `json:"rule"`
	Message string   `json:"message"`
	Rules   []string `json:"rules"`
}

type validationRulesFixture struct {
	Schema int                   `json:"schema"`
	Cases  []validationRuleEntry `json:"cases"`
}

type validationRuleEntry struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Pong    bool   `json:"pong"`
	Version string `json:"version"`
}

func TestCoreConfigDefaultsMatchPHPFixtures(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("testdata", "conformance", "config-defaults.json"))
	if err != nil {
		t.Fatalf("read config-defaults fixture: %v", err)
	}
	var fixture configDefaultsFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("unmarshal config-defaults fixture: %v", err)
	}

	cfg := clamav.DefaultConfig()
	for _, tc := range fixture.Cases {
		switch tc.ID {
		case "config-default-preferred-socket":
			if got := cfg.PreferredSocket.String(); got != tc.Default {
				t.Errorf("%s: got %q, want %v", tc.ID, got, tc.Default)
			}
		case "config-default-unix-socket":
			if cfg.UnixSocket != tc.Default {
				t.Errorf("%s: got %q, want %v", tc.ID, cfg.UnixSocket, tc.Default)
			}
		case "config-default-tcp-socket":
			if cfg.TCPSocket != tc.Default {
				t.Errorf("%s: got %q, want %v", tc.ID, cfg.TCPSocket, tc.Default)
			}
		case "config-default-socket-connect-timeout":
			// Deliberate divergence from PHP null: finite 5s default.
			if tc.Default != nil {
				t.Errorf("%s: expected PHP default null, got %v", tc.ID, tc.Default)
			}
			if cfg.ConnectTimeout != 5*time.Second {
				t.Errorf("%s: Go default ConnectTimeout = %s, want 5s", tc.ID, cfg.ConnectTimeout)
			}
		case "config-default-socket-read-timeout":
			wantSecs, ok := tc.Default.(float64)
			if !ok || cfg.ReadTimeout != time.Duration(wantSecs)*time.Second {
				t.Errorf("%s: got %s, want %vs", tc.ID, cfg.ReadTimeout, tc.Default)
			}
		case "translation-default-en-message":
			if clamav.DefaultValidationMessage != tc.Message {
				t.Errorf("%s: got %q, want %q", tc.ID, clamav.DefaultValidationMessage, tc.Message)
			}
		}
	}
}

func TestCoreProtocolMatchesPHPFixtures(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("testdata", "conformance", "validation-rules.json"))
	if err != nil {
		t.Fatalf("read validation-rules fixture: %v", err)
	}
	var fixture validationRulesFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("unmarshal validation-rules fixture: %v", err)
	}

	srv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start mock server: %v", err)
	}
	defer srv.Close()

	client, err := clamav.New(clamav.WithConfig(clamav.TCPConfig(srv.Addr())))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	seen := 0
	for _, tc := range fixture.Cases {
		switch tc.Kind {
		case "ping":
			seen++
			err := client.Ping(context.Background())
			if (err == nil) != tc.Pong {
				t.Errorf("%s: ping ok=%v (err=%v), want %v", tc.ID, err == nil, err, tc.Pong)
			}
		case "version":
			seen++
			ver, err := client.Version(context.Background())
			if err != nil {
				t.Errorf("%s: version error: %v", tc.ID, err)
			} else if ver != tc.Version {
				t.Errorf("%s: version = %q, want %q", tc.ID, ver, tc.Version)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("expected 2 protocol cases (ping, version), checked %d", seen)
	}
}
