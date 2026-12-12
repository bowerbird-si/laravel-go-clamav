package laravelclamav_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-clamav"
	"github.com/bowerbird-si/laravel-go-clamav/clamavtest"
	"github.com/bowerbird-si/laravel-go-clamav/laravelclamav"
)

type fixtureConfigDefaults struct {
	Schema int `json:"schema"`
	Cases  []struct {
		ID      string   `json:"id"`
		Key     string   `json:"key"`
		Default any      `json:"default"`
		Locale  string   `json:"locale"`
		Rule    string   `json:"rule"`
		Message string   `json:"message"`
		Rules   []string `json:"rules"`
	} `json:"cases"`
}

type fixtureValidationRules struct {
	Schema int                     `json:"schema"`
	Cases  []fixtureValidationCase `json:"cases"`
}

type fixtureValidationCase struct {
	ID              string         `json:"id"`
	Kind            string         `json:"kind"`
	PreferredSocket string         `json:"preferred_socket"`
	UnixTarget      string         `json:"unix_target"`
	TCPTarget       string         `json:"tcp_target"`
	ClientExcs      bool           `json:"client_exceptions"`
	SkipValidation  any            `json:"skip_validation"`
	Input           map[string]any `json:"input"`
	Outcome         string         `json:"outcome"`
	Errors          []string       `json:"errors"`
	ExceptionPrefix string         `json:"exception_prefix"`
	Pong            bool           `json:"pong"`
	Version         string         `json:"version"`
}

// TestAdapterConfigDefaultsAndMessagesMatchPHPFixtures verifies every case in
// testdata/conformance/config-defaults.json against laravelclamav.DefaultConfig().
func TestAdapterConfigDefaultsAndMessagesMatchPHPFixtures(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "testdata", "conformance", "config-defaults.json"))
	if err != nil {
		t.Fatalf("read config-defaults fixture: %v", err)
	}
	var fixture fixtureConfigDefaults
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("unmarshal config-defaults fixture: %v", err)
	}

	cfg := laravelclamav.DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() failed: %v", err)
	}

	checked := 0
	for _, tc := range fixture.Cases {
		checked++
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
			// Deliberate divergence: finite 5s default instead of PHP null.
			if tc.Default != nil {
				t.Errorf("%s: expected PHP null, got %v", tc.ID, tc.Default)
			}
			if cfg.SocketConnectTimeout != 5*time.Second {
				t.Errorf("%s: got %s, want 5s", tc.ID, cfg.SocketConnectTimeout)
			}
		case "config-default-socket-read-timeout":
			wantSecs, ok := tc.Default.(float64)
			if !ok || cfg.SocketReadTimeout != time.Duration(wantSecs)*time.Second {
				t.Errorf("%s: got %s, want %vs", tc.ID, cfg.SocketReadTimeout, tc.Default)
			}
		case "config-default-client-exceptions":
			if cfg.ClientExceptions != tc.Default {
				t.Errorf("%s: got %v, want %v", tc.ID, cfg.ClientExceptions, tc.Default)
			}
		case "config-default-skip-validation":
			if cfg.SkipValidation != tc.Default {
				t.Errorf("%s: got %v, want %v", tc.ID, cfg.SkipValidation, tc.Default)
			}
		case "translation-default-en-message":
			if cfg.Message != tc.Message {
				t.Errorf("%s: got %q, want %q", tc.ID, cfg.Message, tc.Message)
			}
		case "provider-registered-rules":
			// Deliberate divergence: typed laravelclamav.Rule() replaces string rule 'clamav'.
			if len(tc.Rules) != 1 || tc.Rules[0] != "clamav" {
				t.Errorf("%s: unexpected PHP rules %v", tc.ID, tc.Rules)
			}
		default:
			t.Errorf("unhandled config fixture case %q", tc.ID)
		}
	}
	if checked != 9 {
		t.Fatalf("expected 9 config-defaults cases, checked %d", checked)
	}
}

// TestValidationRuleMatchesPHPFixtures replays all 30 cases in
// testdata/conformance/validation-rules.json against mock TCP and Unix clamd
// servers, checking validation outcomes, messages, HTTP statuses, and internal
// failure categories.
func TestValidationRuleMatchesPHPFixtures(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "testdata", "conformance", "validation-rules.json"))
	if err != nil {
		t.Fatalf("read validation-rules fixture: %v", err)
	}
	var fixture fixtureValidationRules
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("unmarshal validation-rules fixture: %v", err)
	}

	tmpDir := t.TempDir()
	tcpScan, err := clamavtest.NewTCPServer(clamavtest.WithMode(clamavtest.ModeScan))
	if err != nil {
		t.Fatalf("start tcp scan mock: %v", err)
	}
	defer tcpScan.Close()

	tcpError, err := clamavtest.NewTCPServer(
		clamavtest.WithMode(clamavtest.ModeError),
		clamavtest.WithErrorMessage("INSTREAM size limit exceeded."),
	)
	if err != nil {
		t.Fatalf("start tcp error mock: %v", err)
	}
	defer tcpError.Close()

	tcpDelay, err := clamavtest.NewTCPServer(
		clamavtest.WithMode(clamavtest.ModeDelay),
		clamavtest.WithDelay(2*time.Second),
	)
	if err != nil {
		t.Fatalf("start tcp delay mock: %v", err)
	}
	defer tcpDelay.Close()

	tcpMalformed, err := clamavtest.NewTCPServer(clamavtest.WithMode(clamavtest.ModeMalformed))
	if err != nil {
		t.Fatalf("start tcp malformed mock: %v", err)
	}
	defer tcpMalformed.Close()

	closedAddr, err := clamavtest.ClosedTCPAddr()
	if err != nil {
		t.Fatalf("closed tcp addr: %v", err)
	}

	unixSockPath := filepath.Join(tmpDir, "clamd.ctl")
	var unixScan *clamavtest.Server
	if runtime.GOOS != "windows" {
		unixScan, err = clamavtest.NewUnixServer(unixSockPath, clamavtest.WithMode(clamavtest.ModeScan))
		if err != nil {
			t.Fatalf("start unix scan mock: %v", err)
		}
		defer unixScan.Close()
	}

	sampleFiles := map[string]string{
		"clean":      filepath.Join(tmpDir, "clean.txt"),
		"empty":      filepath.Join(tmpDir, "empty.txt"),
		"multichunk": filepath.Join(tmpDir, "multichunk.bin"),
		"eicar":      filepath.Join(tmpDir, "eicar.txt"),
	}
	mustWriteFile(t, sampleFiles["clean"], []byte("Hello from ClamAV conformance test.\n"))
	mustWriteFile(t, sampleFiles["empty"], nil)
	mustWriteFile(t, sampleFiles["multichunk"], bytes.Repeat([]byte("ABCD1234"), 512))
	mustWriteFile(t, sampleFiles["eicar"], []byte(clamavtest.EICAR))
	missingFile := filepath.Join(tmpDir, "does-not-exist.txt")

	checked := 0
	for _, tc := range fixture.Cases {
		checked++
		t.Run(tc.ID, func(t *testing.T) {
			if tc.Kind == "ping" || tc.Kind == "version" {
				env := config.NewEnv(map[string]string{
					"APP_ENV":                 "testing",
					"CLAMAV_PREFERRED_SOCKET": "tcp_socket",
					"CLAMAV_TCP_SOCKET":       tcpScan.Addr(),
				})
				app := bootConformanceApp(t, env, nil)
				defer app.Close()
				ctx := app.Context(context.Background())

				if tc.Kind == "ping" {
					err := laravelclamav.Ping(ctx)
					if (err == nil) != tc.Pong {
						t.Fatalf("ping ok=%v (err=%v), want %v", err == nil, err, tc.Pong)
					}
				} else {
					ver, err := laravelclamav.Version(ctx)
					if err != nil || ver != tc.Version {
						t.Fatalf("version = (%q, %v), want %q", ver, err, tc.Version)
					}
				}
				return
			}

			if runtime.GOOS == "windows" && tc.UnixTarget != "missing" {
				t.Skip("Unix socket fixture skipped on Windows")
			}

			unixPath := filepath.Join(tmpDir, "nonexistent.ctl")
			switch tc.UnixTarget {
			case "scan":
				unixPath = unixSockPath
			case "dev_null":
				unixPath = "/dev/null"
			}

			tcpAddr := closedAddr
			switch tc.TCPTarget {
			case "scan":
				tcpAddr = tcpScan.Addr()
			case "error":
				tcpAddr = tcpError.Addr()
			case "delay":
				tcpAddr = tcpDelay.Addr()
			case "malformed":
				tcpAddr = tcpMalformed.Addr()
			}

			envVars := map[string]string{
				"APP_ENV":                  "testing",
				"CLAMAV_PREFERRED_SOCKET":  tc.PreferredSocket,
				"CLAMAV_UNIX_SOCKET":       unixPath,
				"CLAMAV_TCP_SOCKET":        tcpAddr,
				"CLAMAV_CLIENT_EXCEPTIONS": boolString(tc.ClientExcs),
				"CLAMAV_CHUNK_SIZE":        "1024",
			}
			switch v := tc.SkipValidation.(type) {
			case bool:
				envVars["CLAMAV_SKIP_VALIDATION"] = boolString(v)
			case string:
				envVars["CLAMAV_SKIP_VALIDATION"] = v
			}

			var cfgOverride func(*laravelclamav.Config)
			if tc.TCPTarget == "delay" {
				cfgOverride = func(c *laravelclamav.Config) {
					c.SocketConnectTimeout = 150 * time.Millisecond
					c.SocketReadTimeout = 150 * time.Millisecond
				}
			}

			app := bootConformanceApp(t, config.NewEnv(envVars), cfgOverride)
			defer app.Close()
			ctx := app.Context(context.Background())

			inputType, _ := tc.Input["type"].(string)

			// Deliberate divergence: rule.input_sources rejects PHP $_FILES arrays
			// in validation rather than reading a local tmp_name path from disk.
			if inputType == "php_files_array" {
				contentKey, _ := tc.Input["content"].(string)
				errs, err := validateFieldValue(ctx, map[string]any{"tmp_name": sampleFiles[contentKey]})
				if err != nil {
					t.Fatalf("unexpected fatal error for php_files_array: %v", err)
				}
				if got := errs.Messages("file"); len(got) != 1 || got[0] != "file contains virus." {
					t.Fatalf("expected php_files_array rejected in Go validation rule, got %v", got)
				}
				return
			}

			var fieldValue any
			switch inputType {
			case "file", "uploaded_file":
				contentKey, _ := tc.Input["content"].(string)
				fieldValue = diskValidationFile{path: sampleFiles[contentKey], name: contentKey + ".txt"}
			case "missing_path":
				fieldValue = diskValidationFile{path: missingFile, name: "missing.txt"}
			case "files":
				rawList, _ := tc.Input["contents"].([]any)
				list := make([]any, 0, len(rawList))
				for _, item := range rawList {
					key, _ := item.(string)
					if key == "missing" {
						list = append(list, diskValidationFile{path: missingFile, name: "missing.txt"})
					} else {
						list = append(list, diskValidationFile{path: sampleFiles[key], name: key + ".txt"})
					}
				}
				fieldValue = list
			default:
				t.Fatalf("unsupported fixture input type %q", inputType)
			}

			errs, err := validateFieldValue(ctx, fieldValue)
			switch tc.Outcome {
			case "pass":
				if err != nil || len(errs) != 0 {
					t.Fatalf("expected pass, got errs=%v err=%v", errs, err)
				}
			case "fail":
				if err != nil {
					t.Fatalf("expected validation failure (422), got fatal error: %v", err)
				}
				got := errs.Messages("file")
				if len(got) != len(tc.Errors) || (len(got) > 0 && got[0] != tc.Errors[0]) {
					t.Fatalf("errors = %v, want %v", got, tc.Errors)
				}
			case "exception":
				if err == nil {
					t.Fatalf("expected fatal error (%s), got pass/errs=%v", tc.ExceptionPrefix, errs)
				}
				var webErr *web.Error
				if !errors.As(err, &webErr) || webErr.Status != http.StatusInternalServerError {
					t.Fatalf("expected HTTP 500 *web.Error, got %T %v", err, err)
				}
				assertExpectedCategory(t, tc, err)
			default:
				t.Fatalf("unknown fixture outcome %q", tc.Outcome)
			}
		})
	}
	if checked != 30 {
		t.Fatalf("expected 30 validation-rules cases, checked %d", checked)
	}
}

func assertExpectedCategory(t *testing.T, tc fixtureValidationCase, err error) {
	t.Helper()
	switch tc.ExceptionPrefix {
	case "forNonReadableFile":
		if !errors.Is(err, clamav.ErrFileUnreadable) {
			t.Fatalf("%s: expected ErrFileUnreadable, got %v", tc.ID, err)
		}
	case "forScanResult":
		if !errors.Is(err, clamav.ErrDaemonError) {
			t.Fatalf("%s: expected ErrDaemonError, got %v", tc.ID, err)
		}
	case "forClientException":
		switch tc.TCPTarget {
		case "delay":
			if !errors.Is(err, clamav.ErrTimeout) {
				t.Fatalf("%s: expected ErrTimeout, got %v", tc.ID, err)
			}
		case "unreachable":
			if !errors.Is(err, clamav.ErrConnect) {
				t.Fatalf("%s: expected ErrConnect, got %v", tc.ID, err)
			}
		default:
			if clamav.ErrorCategory(err) == "unknown" {
				t.Fatalf("%s: expected known client error category, got %v", tc.ID, err)
			}
		}
	}
}

type conformanceForm struct {
	File any `json:"file"`
}

func (f *conformanceForm) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.File, laravelclamav.Rule()))
}

func validateFieldValue(ctx context.Context, value any) (validation.Errors, error) {
	form := conformanceForm{File: value}
	return (validation.Validator{}).Validate(ctx, validation.Input{
		Data:   map[string]any{"file": value},
		Target: &form,
	})
}

func bootConformanceApp(t *testing.T, env *config.Env, configure func(*laravelclamav.Config)) *laravel.App {
	t.Helper()
	base := config.NewEnv(map[string]string{
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":          "https://example.com",
		"SESSION_DRIVER":   "memory",
		"CACHE_STORE":      "memory",
		"QUEUE_CONNECTION": "sync",
	})
	if env != nil {
		base = env.With(map[string]string{
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://example.com",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
		})
	}
	var pkg *laravelclamav.Package
	if configure != nil {
		pkg = laravelclamav.New(configure)
	} else {
		pkg = laravelclamav.New()
	}
	app, err := laravel.New(laravel.Options{
		Env:      base,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("boot conformance app: %v", err)
	}
	return app
}

type diskValidationFile struct {
	path string
	name string
}

func (f diskValidationFile) Name() string        { return f.name }
func (f diskValidationFile) ContentType() string { return "application/octet-stream" }
func (f diskValidationFile) Extension() string   { return "txt" }
func (f diskValidationFile) Size() int64 {
	info, err := os.Stat(f.path)
	if err != nil {
		return 0
	}
	return info.Size()
}
func (f diskValidationFile) Open() (io.ReadCloser, error) {
	return os.Open(f.path)
}

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
