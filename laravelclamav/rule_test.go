package laravelclamav_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/bowerbird-si/laravel-go-clamav"
	"github.com/bowerbird-si/laravel-go-clamav/clamavtest"
	"github.com/bowerbird-si/laravel-go-clamav/laravelclamav"
)

type singleUploadForm struct {
	File *web.Upload `json:"file"`
}

func (f *singleUploadForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.File, rule.Required, laravelclamav.Rule()),
	)
}

type multiUploadForm struct {
	Files []*web.Upload `json:"files"`
}

func (f *multiUploadForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Files, rule.Required, laravelclamav.Rule()),
	)
}

type stringFieldForm struct {
	File string `json:"file"`
}

func (f *stringFieldForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.File, rule.Required, laravelclamav.Rule()),
	)
}

type anyFieldForm struct {
	File any `json:"file"`
}

func (f *anyFieldForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.File, laravelclamav.Rule()),
	)
}

func newUploadApp(t *testing.T, pkg *laravelclamav.Package, env map[string]string, customRule *laravelclamav.ValidationRule) *laraveltest.Client {
	t.Helper()
	opts := laravel.Options{
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Post("/single", func(r *web.Request) *web.Response {
					if customRule != nil {
						var form singleUploadForm
						if err := r.ValidateInto(&form, rule.Field(&form.File, rule.Required, *customRule)); err != nil {
							return web.Fail(err)
						}
						return web.Text("ok:" + form.File.Name)
					}
					form, err := r.Validate[singleUploadForm]()
					if err != nil {
						return web.Fail(err)
					}
					return web.Text("ok:" + form.File.Name)
				})
				route.Post("/multi", func(r *web.Request) *web.Response {
					form, err := r.Validate[multiUploadForm]()
					if err != nil {
						return web.Fail(err)
					}
					return web.JSON(map[string]int{"count": len(form.Files)})
				})
				route.Post("/string", func(r *web.Request) *web.Response {
					form, err := r.Validate[stringFieldForm]()
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(form.File)
				})
				route.Post("/any", func(r *web.Request) *web.Response {
					form, err := r.Validate[anyFieldForm]()
					if err != nil {
						return web.Fail(err)
					}
					return web.JSON(map[string]any{"ok": form.File != nil})
				})
				route.Get("/health", func(r *web.Request) *web.Response {
					if err := laravelclamav.Ping(r.Context()); err != nil {
						return web.Fail(err)
					}
					ver, err := laravelclamav.Version(r.Context())
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(ver)
				})
			},
		},
	}
	var testOpts []laraveltest.Option
	if len(env) > 0 {
		testOpts = append(testOpts, laraveltest.Env(env))
	}
	return laraveltest.New(t, opts, testOpts...)
}

func TestMultipartSingleAndMultiFileUploadsAgainstMockClamd(t *testing.T) {
	t.Parallel()

	srv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start mock server: %v", err)
	}
	defer srv.Close()

	app := newUploadApp(t, laravelclamav.New(), map[string]string{
		"CLAMAV_PREFERRED_SOCKET": "tcp_socket",
		"CLAMAV_TCP_SOCKET":       srv.Addr(),
	}, nil)

	// Health endpoint verifies Ping + Version helpers.
	app.Get("/api/health").AssertOK().AssertSee("ClamAV 1.4.0/27400/Mock")

	// Clean single upload passes.
	app.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "report.txt", Content: []byte("clean report")},
	).AssertOK().AssertSee("ok:report.txt")

	// Infected single upload fails with default message ":attribute contains virus.".
	res := app.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "eicar.txt", Content: []byte(clamavtest.EICAR)},
	)
	res.AssertStatus(http.StatusUnprocessableEntity)
	assertValidationError(t, res.Body, "file", "file contains virus.")

	// Multi-file upload all clean passes.
	app.WithHeader("Accept", "application/json").Upload("/api/multi", nil,
		webtest.File{Field: "files[0]", Name: "a.txt", Content: []byte("clean A")},
		webtest.File{Field: "files[1]", Name: "b.txt", Content: []byte("clean B")},
	).AssertOK().AssertJSONPath("count", float64(2))

	// Multi-file upload with one infected fails.
	multiRes := app.WithHeader("Accept", "application/json").Upload("/api/multi", nil,
		webtest.File{Field: "files[0]", Name: "a.txt", Content: []byte("clean A")},
		webtest.File{Field: "files[1]", Name: "bad.txt", Content: []byte(clamavtest.EICAR)},
		webtest.File{Field: "files[2]", Name: "c.txt", Content: []byte("clean C")},
	)
	multiRes.AssertStatus(http.StatusUnprocessableEntity)
	assertValidationError(t, multiRes.Body, "files", "files contains virus.")
}

func TestRejectsStringPathsAndMapsWithoutReadingDisk(t *testing.T) {
	t.Parallel()

	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret-host-file"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	fake := clamavtest.New().Clean()
	app := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.Scanner = fake
	}), nil, nil)

	// String path in form field must fail validation without calling scanner.
	app.WithHeader("Accept", "application/json").
		Post("/api/string", url.Values{"file": {secretFile}}).
		AssertStatus(http.StatusUnprocessableEntity)

	// PHP $_FILES-like map must fail validation without calling scanner.
	app.WithHeader("Accept", "application/json").
		PostJSON("/api/any", map[string]any{"file": map[string]any{"tmp_name": secretFile}}).
		AssertStatus(http.StatusUnprocessableEntity)

	if len(fake.Scanned()) != 0 {
		t.Fatalf("scanner must never be called for non-file inputs; got %d scans", len(fake.Scanned()))
	}
}

func TestErrorPoliciesFailClosedClientExceptionsPassOnErrorAndGeneric500(t *testing.T) {
	t.Parallel()

	errSrv, err := clamavtest.NewTCPServer(
		clamavtest.WithMode(clamavtest.ModeError),
		clamavtest.WithErrorMessage("SENSITIVE-INTERNAL-CLAMD-PATH-/var/lib/clamav"),
	)
	if err != nil {
		t.Fatalf("start error mock: %v", err)
	}
	defer errSrv.Close()

	// 1. Default fail-closed -> 422.
	failClosedApp := newUploadApp(t, laravelclamav.New(), map[string]string{
		"CLAMAV_PREFERRED_SOCKET": "tcp_socket",
		"CLAMAV_TCP_SOCKET":       errSrv.Addr(),
	}, nil)
	failClosedApp.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "doc.txt", Content: []byte("clean")},
	).AssertStatus(http.StatusUnprocessableEntity)

	// 2. ClientExceptions=true -> generic 500 even in debug mode, never leaking raw daemon error.
	excApp := newUploadApp(t, laravelclamav.New(), map[string]string{
		"APP_DEBUG":                "true",
		"CLAMAV_PREFERRED_SOCKET":  "tcp_socket",
		"CLAMAV_TCP_SOCKET":        errSrv.Addr(),
		"CLAMAV_CLIENT_EXCEPTIONS": "true",
	}, nil)
	res500 := excApp.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "doc.txt", Content: []byte("SECRET-UPLOAD-BYTES")},
	)
	res500.AssertStatus(http.StatusInternalServerError)
	if strings.Contains(res500.Body, "SENSITIVE-INTERNAL-CLAMD-PATH") || strings.Contains(res500.Body, "SECRET-UPLOAD-BYTES") {
		t.Fatalf("HTTP 500 leaked sensitive details: %s", res500.Body)
	}

	// 3. PassOnError=true passes daemon errors, timeouts, unreachable, and malformed replies...
	passApp := newUploadApp(t, laravelclamav.New(), map[string]string{
		"CLAMAV_PREFERRED_SOCKET": "tcp_socket",
		"CLAMAV_TCP_SOCKET":       errSrv.Addr(),
		"CLAMAV_PASS_ON_ERROR":    "true",
	}, nil)
	passApp.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "doc.txt", Content: []byte("clean")},
	).AssertOK()

	// ...but FOUND still fails validation even when PassOnError=true!
	fake := clamavtest.New().InfectedEICAR()
	passFoundApp := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.PassOnError = true
		cfg.Scanner = fake
	}), nil, nil)
	passFoundApp.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "eicar.txt", Content: []byte("payload")},
	).AssertStatus(http.StatusUnprocessableEntity)
}

func TestPassOnErrorAllowsOnlyKnownOperationalScannerErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"connect", clamav.ErrConnect, http.StatusOK},
		{"timeout", fmt.Errorf("scan: %w", clamav.ErrTimeout), http.StatusOK},
		{"io", clamav.ErrIO, http.StatusOK},
		{"protocol", clamav.ErrProtocol, http.StatusOK},
		{"daemon", clamav.ErrDaemonError, http.StatusOK},
		{"unclassified", errors.New("custom scanner error"), http.StatusUnprocessableEntity},
		{"raw deadline", context.DeadlineExceeded, http.StatusUnprocessableEntity},
		{"invalid config", clamav.ErrInvalidConfig, http.StatusUnprocessableEntity},
		{"joined invalid config", errors.Join(clamav.ErrIO, clamav.ErrInvalidConfig), http.StatusUnprocessableEntity},
		{"joined stream limit", errors.Join(clamav.ErrTimeout, clamav.ErrStreamLimitExceeded), http.StatusUnprocessableEntity},
		{"joined unreadable", errors.Join(clamav.ErrIO, clamav.ErrFileUnreadable), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
				cfg.PassOnError = true
				cfg.Scanner = &spyScanner{err: tc.err}
			}), nil, nil)
			app.WithHeader("Accept", "application/json").Upload("/api/single", nil,
				webtest.File{Field: "file", Name: "doc.txt", Content: []byte("clean")},
			).AssertStatus(tc.want)
		})
	}
}

func TestSkipValidationPassesWithoutConnecting(t *testing.T) {
	t.Parallel()

	closedAddr, err := clamavtest.ClosedTCPAddr()
	if err != nil {
		t.Fatalf("closed addr: %v", err)
	}

	app := newUploadApp(t, laravelclamav.New(), map[string]string{
		"CLAMAV_PREFERRED_SOCKET": "tcp_socket",
		"CLAMAV_TCP_SOCKET":       closedAddr,
		"CLAMAV_SKIP_VALIDATION":  "1",
	}, nil)
	app.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "eicar.txt", Content: []byte(clamavtest.EICAR)},
	).AssertOK()
}

func TestCustomMessageOverrideAndContradictoryRuleOptions(t *testing.T) {
	t.Parallel()

	fake := clamavtest.New().InfectedEICAR()
	custom := laravelclamav.Rule().Message("Upload :attribute failed antivirus screening.")
	app := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.Scanner = fake
	}), nil, &custom)

	res := app.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "bad.txt", Content: []byte("x")},
	)
	res.AssertStatus(http.StatusUnprocessableEntity)
	assertValidationError(t, res.Body, "file", "Upload file failed antivirus screening.")

	// Contradictory per-rule options return generic 500 without scanning.
	fake.Reset()
	badRule := laravelclamav.Rule().ClientExceptions(true).PassOnError(true)
	badApp := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.Scanner = fake
	}), nil, &badRule)
	badApp.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "a.txt", Content: []byte("x")},
	).AssertStatus(http.StatusInternalServerError)
	if len(fake.Scanned()) != 0 {
		t.Fatalf("expected 0 scans on contradictory rule options, got %d", len(fake.Scanned()))
	}
}

func TestProviderBootRejectsInvalidConfigAndFakeOutsideTesting(t *testing.T) {
	t.Parallel()

	badEnvs := []map[string]string{
		{"CLAMAV_PREFERRED_SOCKET": "udp_socket"},
		{"CLAMAV_FRAMING": "invalid"},
		{"CLAMAV_SKIP_VALIDATION": "maybe"},
		{"CLAMAV_CLIENT_EXCEPTIONS": "maybe"},
		{"CLAMAV_PASS_ON_ERROR": "maybe"},
		{"CLAMAV_SOCKET_CONNECT_TIMEOUT": "0"},
		{"CLAMAV_SOCKET_CONNECT_TIMEOUT": "9223372036854775807"},
		{"CLAMAV_SOCKET_READ_TIMEOUT": "notaduration"},
		{"CLAMAV_SOCKET_READ_TIMEOUT": "9223372036854775807"},
		{"CLAMAV_CHUNK_SIZE": "128"},
		{"CLAMAV_STREAM_MAX_LENGTH": "0"},
		{"CLAMAV_CLIENT_EXCEPTIONS": "true", "CLAMAV_PASS_ON_ERROR": "true"},
		{"CLAMAV_PREFERRED_SOCKET": "tcp_socket", "CLAMAV_TCP_SOCKET": "none"},
	}
	for i, envMap := range badEnvs {
		envMap["APP_ENV"] = "testing"
		_, err := buildTestApp(t, laravelclamav.New(), envMap)
		if err == nil {
			t.Errorf("case %d (%v): expected boot error, got nil", i, envMap)
		}
	}

	// Fake rejected outside APP_ENV=testing (production and local).
	for _, appEnv := range []string{"production", "local"} {
		_, err := buildTestApp(t, laravelclamav.New(func(c *laravelclamav.Config) {
			c.Scanner = clamavtest.New()
		}), map[string]string{"APP_ENV": appEnv})
		if err == nil {
			t.Errorf("APP_ENV=%s: expected boot to reject clamavtest.Fake", appEnv)
		}
	}

	// CLAMAV_TCP_SOCKET=none disables TCP fallback cleanly when preferred_socket is unix_socket.
	app, err := buildTestApp(t, laravelclamav.New(), map[string]string{
		"APP_ENV":                 "testing",
		"CLAMAV_PREFERRED_SOCKET": "unix_socket",
		"CLAMAV_UNIX_SOCKET":      "/nonexistent/clamd.ctl",
		"CLAMAV_TCP_SOCKET":       "none",
	})
	if err != nil {
		t.Fatalf("expected unix_socket with CLAMAV_TCP_SOCKET=none to boot: %v", err)
	}
	defer app.Close()
}

func TestBatchScanPreservesLaterFatalErrorAfterEarlierInfection(t *testing.T) {
	t.Parallel()

	fake := clamavtest.New().Sequence(
		clamavtest.InfectedEICAROutcome(),
		clamavtest.FileUnreadableOutcome(),
	)
	app := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.Scanner = fake
	}), nil, nil)

	app.WithHeader("Accept", "application/json").Upload("/api/multi", nil,
		webtest.File{Field: "files[0]", Name: "infected.txt", Content: []byte("bad")},
		webtest.File{Field: "files[1]", Name: "unreadable.txt", Content: []byte("unreadable")},
	).AssertStatus(http.StatusInternalServerError)

	if got := len(fake.Scanned()); got != 2 {
		t.Fatalf("expected both batch items scanned, got %d", got)
	}
}

func TestLogsContainOnlyStaticCategoriesNeverFileBytesOrSignatures(t *testing.T) {
	// Not parallel: temporarily swaps slog.Default to inspect emitted structured logs.
	rec := &logRecorder{}
	prev := slog.Default()
	slog.SetDefault(slog.New(rec))
	t.Cleanup(func() { slog.SetDefault(prev) })

	secretSignature := "SUPER-SECRET-DAEMON-SIGNATURE-XYZ"
	secretBody := "SUPER-SECRET-UPLOAD-CONTENT-987654"
	fake := clamavtest.New().Sequence(
		clamavtest.InfectedOutcome(secretSignature),
		clamavtest.DaemonErrorOutcome("INTERNAL-DAEMON-PATH-/srv/secret"),
	)
	app := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.Scanner = fake
	}), nil, nil)

	app.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "doc.txt", Content: []byte(secretBody)},
	).AssertStatus(http.StatusUnprocessableEntity)

	app.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "doc2.txt", Content: []byte(secretBody)},
	).AssertStatus(http.StatusUnprocessableEntity)

	dumped := rec.Dump()
	for _, forbidden := range []string{secretSignature, secretBody, "INTERNAL-DAEMON-PATH"} {
		if strings.Contains(dumped, forbidden) {
			t.Fatalf("logs leaked %q:\n%s", forbidden, dumped)
		}
	}
	if !strings.Contains(dumped, "verdict=found") || !strings.Contains(dumped, "category=daemon_error") {
		t.Fatalf("expected static verdict/category fields in logs:\n%s", dumped)
	}
}

func TestDirectFileUnreadableValidationReturnsGeneric500AndSentinel(t *testing.T) {
	t.Parallel()

	srv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start mock: %v", err)
	}
	defer srv.Close()

	app, err := buildTestApp(t, laravelclamav.New(func(c *laravelclamav.Config) {
		c.PreferredSocket = clamav.PreferredTCPSocket
		c.TCPSocket = srv.Addr()
	}), map[string]string{"APP_ENV": "testing"})
	if err != nil {
		t.Fatalf("boot app: %v", err)
	}
	defer app.Close()

	ctx := app.Context(context.Background())
	badFile := failingValidationFile{name: "missing.txt", openErr: os.ErrNotExist}
	field := validation.Field{Path: "file", Value: badFile, Present: true}
	err = laravelclamav.Rule().Validate(ctx, field)
	if err == nil {
		t.Fatal("expected error for unreadable file")
	}
	if !errors.Is(err, clamav.ErrFileUnreadable) {
		t.Fatalf("expected ErrFileUnreadable sentinel, got %v", err)
	}
	var webErr *web.Error
	if !errors.As(err, &webErr) || webErr.Status != http.StatusInternalServerError {
		t.Fatalf("expected 500 *web.Error, got %T %v", err, err)
	}
	if webErr.Message != "Uploaded file could not be read for virus scanning." {
		t.Fatalf("unexpected 500 message: %q", webErr.Message)
	}
}

func TestContextHelpersAndRuleEach(t *testing.T) {
	t.Parallel()

	srv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start mock: %v", err)
	}
	defer srv.Close()

	type eachUploadForm struct {
		Files []*web.Upload `json:"files"`
	}

	var scannedUploadOK bool
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelclamav.New()},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Post("/each", func(r *web.Request) *web.Response {
					var form eachUploadForm
					if err := r.ValidateInto(&form,
						rule.Field(&form.Files, rule.Required, rule.Each(laravelclamav.Rule())),
					); err != nil {
						return web.Fail(err)
					}
					res, err := laravelclamav.ScanUpload(r.Context(), form.Files[0])
					if err != nil {
						return web.Fail(err)
					}
					scannedUploadOK = res.IsOK()
					return web.Text("ok")
				})
			},
		},
	}, laraveltest.Env(map[string]string{
		"CLAMAV_PREFERRED_SOCKET": "tcp_socket",
		"CLAMAV_TCP_SOCKET":       srv.Addr(),
	}))

	app.WithHeader("Accept", "application/json").Upload("/api/each", nil,
		webtest.File{Field: "files[0]", Name: "a.txt", Content: []byte("clean")},
	).AssertOK()
	if !scannedUploadOK {
		t.Fatal("expected laravelclamav.ScanUpload to return OK")
	}

	app.WithHeader("Accept", "application/json").Upload("/api/each", nil,
		webtest.File{Field: "files[0]", Name: "bad.txt", Content: []byte(clamavtest.EICAR)},
	).AssertStatus(http.StatusUnprocessableEntity)

	// Direct ScanFile / ScanBytes / ScanReader / From helpers.
	rawApp, err := buildTestApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.PreferredSocket = clamav.PreferredTCPSocket
		cfg.TCPSocket = srv.Addr()
	}), map[string]string{"APP_ENV": "testing"})
	if err != nil {
		t.Fatalf("build app: %v", err)
	}
	defer rawApp.Close()

	ctx := rawApp.Context(context.Background())
	if laravelclamav.From(ctx) == nil {
		t.Fatal("From(ctx) returned nil")
	}
	if res, err := laravelclamav.ScanBytes(ctx, []byte("clean")); err != nil || !res.IsOK() {
		t.Fatalf("ScanBytes: res=%+v err=%v", res, err)
	}
	if res, err := laravelclamav.ScanReader(ctx, bytes.NewReader([]byte(clamavtest.EICAR))); err != nil || !res.IsFound() {
		t.Fatalf("ScanReader EICAR: res=%+v err=%v", res, err)
	}
	fPath := filepath.Join(t.TempDir(), "sample.txt")
	if err := os.WriteFile(fPath, []byte("clean file"), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	if res, err := laravelclamav.ScanFile(ctx, fPath); err != nil || !res.IsOK() {
		t.Fatalf("ScanFile: res=%+v err=%v", res, err)
	}
}

type spyScanner struct {
	mu           sync.Mutex
	noFollowCall int
	readerCall   int
	res          clamav.ScanResult
	err          error
}

func (s *spyScanner) Ping(context.Context) error              { return nil }
func (s *spyScanner) Version(context.Context) (string, error) { return "ClamAV/Spy", nil }
func (s *spyScanner) ScanBytes(context.Context, []byte) (clamav.ScanResult, error) {
	return s.res, s.err
}
func (s *spyScanner) ScanFile(context.Context, string) (clamav.ScanResult, error) {
	return s.res, s.err
}
func (s *spyScanner) ScanReader(context.Context, io.Reader) (clamav.ScanResult, error) {
	s.mu.Lock()
	s.readerCall++
	s.mu.Unlock()
	return s.res, s.err
}
func (s *spyScanner) ScanFileNoFollow(context.Context, string) (clamav.ScanResult, error) {
	s.mu.Lock()
	s.noFollowCall++
	s.mu.Unlock()
	return s.res, s.err
}

func TestMultipartUploadsUseScanFileNoFollowAndSecurityInvariants(t *testing.T) {
	t.Parallel()

	// 1. Ordinary HTTP multipart POST (single and multi-file) MUST invoke
	// ScanFileNoFollow, NOT ScanReader.
	spy := &spyScanner{res: clamav.OKResult("stream")}
	app := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.Scanner = spy
	}), nil, nil)

	app.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "doc.txt", Content: []byte("clean")},
	).AssertOK()

	app.WithHeader("Accept", "application/json").Upload("/api/multi", nil,
		webtest.File{Field: "files[0]", Name: "a.txt", Content: []byte("a")},
		webtest.File{Field: "files[1]", Name: "b.txt", Content: []byte("b")},
	).AssertOK()

	if spy.noFollowCall != 3 || spy.readerCall != 0 {
		t.Fatalf("multipart uploads must route through ScanFileNoFollow: noFollow=%d reader=%d", spy.noFollowCall, spy.readerCall)
	}

	// 2. Custom Scanner returning FOUND alongside an error must still reject
	// even when PassOnError=true.
	foundWithErrSpy := &spyScanner{
		res: clamav.FoundResult("stream", "Custom.Found.With.Err"),
		err: clamav.ErrTimeout,
	}
	foundErrApp := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.PassOnError = true
		cfg.Scanner = foundWithErrSpy
	}), nil, nil)
	foundErrApp.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "doc.txt", Content: []byte("payload")},
	).AssertStatus(http.StatusUnprocessableEntity)

	// 3. Client-side ErrStreamLimitExceeded must still fail validation even when PassOnError=true.
	limitSpy := &spyScanner{err: clamav.ErrStreamLimitExceeded}
	limitApp := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.PassOnError = true
		cfg.Scanner = limitSpy
	}), nil, nil)
	limitApp.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "big.bin", Content: []byte("oversized")},
	).AssertStatus(http.StatusUnprocessableEntity)

	// 4. Contradictory per-rule ClientExceptions+PassOnError must fail even when SkipValidation=true.
	conflictRule := laravelclamav.Rule().ClientExceptions(true).PassOnError(true).SkipValidation(true)
	conflictApp := newUploadApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.Scanner = clamavtest.New()
	}), nil, &conflictRule)
	conflictApp.WithHeader("Accept", "application/json").Upload("/api/single", nil,
		webtest.File{Field: "file", Name: "doc.txt", Content: []byte("x")},
	).AssertStatus(http.StatusInternalServerError)

	// 5. Mixed []any slice with a valid file + non-file must reject without scanning any file.
	rawSpy := &spyScanner{res: clamav.OKResult("stream")}
	rawApp, err := buildTestApp(t, laravelclamav.New(func(cfg *laravelclamav.Config) {
		cfg.Scanner = rawSpy
	}), map[string]string{"APP_ENV": "testing"})
	if err != nil {
		t.Fatalf("build app: %v", err)
	}
	defer rawApp.Close()

	mixedField := validation.Field{
		Path:    "files",
		Present: true,
		Value: []any{
			failingValidationFile{name: "first.txt", openErr: os.ErrNotExist},
			"/etc/passwd",
		},
	}
	err = laravelclamav.Rule().Validate(rawApp.Context(context.Background()), mixedField)
	var failure *validation.Failure
	if !errors.As(err, &failure) {
		t.Fatalf("expected validation.Failure for mixed slice, got %T %v", err, err)
	}
	if rawSpy.noFollowCall != 0 || rawSpy.readerCall != 0 {
		t.Fatalf("mixed invalid slice must not open or scan any file: noFollow=%d reader=%d", rawSpy.noFollowCall, rawSpy.readerCall)
	}

	// 6. Typed-nil pointer stored in validation.File interface inside a batch
	// must fail pre-validation without scanning earlier items or panicking.
	var nilPtrFile *failingValidationFile
	typedNilField := validation.Field{
		Path:    "files",
		Present: true,
		Value: []validation.File{
			failingValidationFile{name: "first.txt", openErr: os.ErrNotExist},
			nilPtrFile,
		},
	}
	err = laravelclamav.Rule().Validate(rawApp.Context(context.Background()), typedNilField)
	if !errors.As(err, &failure) {
		t.Fatalf("expected validation.Failure for typed-nil file slice, got %T %v", err, err)
	}
	if rawSpy.noFollowCall != 0 || rawSpy.readerCall != 0 {
		t.Fatalf("typed-nil batch must not scan any file: noFollow=%d reader=%d", rawSpy.noFollowCall, rawSpy.readerCall)
	}
}

func TestConfigTimeoutEnvParsingAcceptsSecondsAndDurations(t *testing.T) {
	t.Parallel()

	app, err := buildTestApp(t, laravelclamav.New(), map[string]string{
		"APP_ENV":                       "testing",
		"CLAMAV_SOCKET_CONNECT_TIMEOUT": "7",
		"CLAMAV_SOCKET_READ_TIMEOUT":    "45s",
	})
	if err != nil {
		t.Fatalf("boot app: %v", err)
	}
	defer app.Close()

	got := laravelclamav.ConfigFrom(app.Context(context.Background()))
	if got.SocketConnectTimeout != 7*time.Second || got.SocketReadTimeout != 45*time.Second {
		t.Fatalf("unexpected timeouts: connect=%s read=%s", got.SocketConnectTimeout, got.SocketReadTimeout)
	}
}

func buildTestApp(t *testing.T, pkg laravel.Package, env map[string]string) (*laravel.App, error) {
	t.Helper()
	vars := map[string]string{
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":          "https://example.com",
		"SESSION_DRIVER":   "memory",
		"CACHE_STORE":      "memory",
		"QUEUE_CONNECTION": "sync",
	}
	for k, v := range env {
		vars[k] = v
	}
	return laravel.New(laravel.Options{
		Env:      config.NewEnv(vars),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{pkg},
	})
}

type failingValidationFile struct {
	name    string
	openErr error
}

func (f failingValidationFile) Name() string                 { return f.name }
func (f failingValidationFile) Size() int64                  { return 0 }
func (f failingValidationFile) ContentType() string          { return "application/octet-stream" }
func (f failingValidationFile) Extension() string            { return "txt" }
func (f failingValidationFile) Open() (io.ReadCloser, error) { return nil, f.openErr }

type logRecorder struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *logRecorder) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *logRecorder) WithGroup(string) slog.Handler            { return r }
func (r *logRecorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf.WriteString(rec.Message)
	rec.Attrs(func(a slog.Attr) bool {
		r.buf.WriteByte(' ')
		r.buf.WriteString(a.Key)
		r.buf.WriteByte('=')
		r.buf.WriteString(a.Value.String())
		return true
	})
	r.buf.WriteByte('\n')
	return nil
}

func (r *logRecorder) Dump() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

func assertValidationError(t *testing.T, body, field, want string) {
	t.Helper()
	var payload struct {
		Errors map[string][]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("unmarshal validation response %q: %v", body, err)
	}
	msgs := payload.Errors[field]
	for _, msg := range msgs {
		if msg == want {
			return
		}
	}
	t.Fatalf("expected error %q for field %q, got %v (body=%s)", want, field, msgs, body)
}
