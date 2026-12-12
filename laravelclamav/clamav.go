package laravelclamav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-clamav"
)

// Scanner scans files and streams for ClamAV signatures. [*clamav.Client] and
// [*clamavtest.Fake] implement it.
type Scanner interface {
	Ping(ctx context.Context) error
	Version(ctx context.Context) (string, error)
	ScanBytes(ctx context.Context, data []byte) (clamav.ScanResult, error)
	ScanReader(ctx context.Context, r io.Reader) (clamav.ScanResult, error)
	ScanFile(ctx context.Context, path string) (clamav.ScanResult, error)
	ScanFileNoFollow(ctx context.Context, path string) (clamav.ScanResult, error)
}

// testFake marks a scanner that may only run in APP_ENV=testing.
type testFake interface {
	IsClamAVTestFake() bool
}

// metaScanner is implemented by [*clamavtest.Fake] so uploaded file metadata is
// recorded without reading uploaded bytes when faked.
type metaScanner interface {
	ScanMetadata(ctx context.Context, name string, size int64, hasSize bool) (clamav.ScanResult, error)
}

// Package installs ClamAV scanning into a Laravel for Go application. Its zero
// value installs the defaults. Register builds fresh immutable state per
// application, so one Package value can be shared across parallel tests.
//
// PHP equivalent: Sunspikes\ClamavValidator\ClamavValidatorServiceProvider.
type Package struct {
	configure []func(cfg *Config)
}

// New returns a [*Package]. Each configure callback runs after CLAMAV_*
// environment variables have been read:
//
//	laravel.Options{
//		Packages: []laravel.Package{
//			laravelclamav.New(func(cfg *laravelclamav.Config) {
//				cfg.SocketReadTimeout = 15 * time.Second
//			}),
//		},
//	}
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register installs the validated ClamAV service in app. Returns an error on
// invalid configuration or if a test fake is configured outside APP_ENV=testing,
// stopping the application from starting.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelclamav: package is nil; construct it with New")
	}

	cfg := DefaultConfig()
	cfg.readFrom(app.Env())
	if err := app.Env().Err(); err != nil {
		return fmt.Errorf("laravelclamav: %w", err)
	}
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	svc, err := newService(cfg, app.Config().App.Env)
	if err != nil {
		return fmt.Errorf("laravelclamav: %w", err)
	}

	app.Services(svc)
	return nil
}

// service holds immutable per-application ClamAV state.
type service struct {
	scanner          Scanner
	config           Config
	clientExceptions bool
	passOnError      bool
	skipValidation   bool
	message          string
	streamMaxLength  int64
}

func newService(cfg Config, env config.Environment) (*service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	if fake, ok := cfg.Scanner.(testFake); ok && fake.IsClamAVTestFake() && env != config.Testing {
		return nil, errors.New("a clamavtest.Fake can only be installed when APP_ENV=testing")
	}

	scanner := cfg.Scanner
	if scanner == nil {
		client, err := clamav.New(clamav.WithConfig(cfg.ToClientConfig()))
		if err != nil {
			return nil, err
		}
		scanner = client
	}

	return &service{
		scanner:          scanner,
		config:           cfg,
		clientExceptions: cfg.ClientExceptions,
		passOnError:      cfg.PassOnError,
		skipValidation:   cfg.SkipValidation,
		message:          cfg.Message,
		streamMaxLength:  cfg.StreamMaxLength,
	}, nil
}

func serviceFrom(ctx context.Context) *service {
	return laravel.ServicesOf[*service](ctx)
}

// From returns the application's registered [Scanner].
//
// Like [laravel.ServicesOf], From panics when ctx carries no application that
// registered [Package], because that is a setup mistake.
func From(ctx context.Context) Scanner {
	return serviceFrom(ctx).scanner
}

// ConfigFrom returns a copy of the application's validated [Config].
func ConfigFrom(ctx context.Context) Config {
	return serviceFrom(ctx).config
}

// Ping sends PING to the application's configured ClamAV scanner.
func Ping(ctx context.Context) error {
	return From(ctx).Ping(ctx)
}

// Version queries VERSION from the application's configured ClamAV scanner.
func Version(ctx context.Context) (string, error) {
	return From(ctx).Version(ctx)
}

// ScanUpload streams an uploaded [*web.Upload] to the application's scanner
// without following symlinks at the temporary file path.
func ScanUpload(ctx context.Context, upload *web.Upload) (clamav.ScanResult, error) {
	if upload == nil {
		return clamav.ScanResult{}, &clamav.Error{
			Kind:    clamav.ErrFileUnreadable,
			Op:      "open",
			Message: "uploaded file is nil",
		}
	}
	svc := serviceFrom(ctx)
	if ms, ok := svc.scanner.(metaScanner); ok {
		return ms.ScanMetadata(ctx, upload.Name, upload.Size, true)
	}
	return svc.scanner.ScanFileNoFollow(ctx, upload.Path())
}

// ScanFile streams a local regular file on disk to the application's scanner.
// Use this outside HTTP validation when scanning files already on disk.
func ScanFile(ctx context.Context, path string) (clamav.ScanResult, error) {
	return From(ctx).ScanFile(ctx, path)
}

// ScanBytes streams raw bytes to the application's scanner.
func ScanBytes(ctx context.Context, data []byte) (clamav.ScanResult, error) {
	return From(ctx).ScanBytes(ctx, data)
}

// ScanReader streams bytes from r to the application's scanner.
func ScanReader(ctx context.Context, r io.Reader) (clamav.ScanResult, error) {
	return From(ctx).ScanReader(ctx, r)
}
