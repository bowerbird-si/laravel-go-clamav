package laravelclamav

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-clamav"
)

// Config holds the Laravel for Go ClamAV settings. [New] reads them from the
// CLAMAV_* environment variables first, then runs each configure callback in
// order.
//
// Mirrors PHP's config/clamav.php (preferred_socket, unix_socket, tcp_socket,
// socket_connect_timeout, socket_read_timeout, client_exceptions,
// skip_validation) and adds explicit settings for PassOnError, Framing,
// ChunkSize, StreamMaxLength, Message, and a replaceable Scanner.
type Config struct {
	// PreferredSocket selects unix_socket (default) or tcp_socket
	// (CLAMAV_PREFERRED_SOCKET).
	// PHP equivalent: config('clamav.preferred_socket').
	PreferredSocket clamav.PreferredSocket

	// UnixSocket is the local clamd Unix domain socket path
	// (CLAMAV_UNIX_SOCKET, default "/var/run/clamav/clamd.ctl").
	// PHP equivalent: config('clamav.unix_socket').
	UnixSocket string

	// TCPSocket is the TCP socket URI (CLAMAV_TCP_SOCKET, default
	// "tcp://127.0.0.1:3310"). Used directly when PreferredSocket is
	// PreferredTCPSocket, or as fallback when PreferredSocket is
	// PreferredUnixSocket and UnixSocket does not exist on disk. Set to ""
	// (or CLAMAV_TCP_SOCKET=none) to disable TCP fallback.
	// PHP equivalent: config('clamav.tcp_socket').
	TCPSocket string

	// SocketConnectTimeout bounds connecting to clamd
	// (CLAMAV_SOCKET_CONNECT_TIMEOUT, seconds or Go duration, default 5s).
	// PHP equivalent: config('clamav.socket_connect_timeout').
	SocketConnectTimeout time.Duration

	// SocketReadTimeout bounds streaming and reading the complete reply
	// (CLAMAV_SOCKET_READ_TIMEOUT, seconds or Go duration, default 30s).
	// PHP equivalent: config('clamav.socket_read_timeout').
	SocketReadTimeout time.Duration

	// ClientExceptions returns a generic HTTP 500 error on scanner/client
	// failures instead of a 422 validation failure (CLAMAV_CLIENT_EXCEPTIONS,
	// default false). Cannot be combined with PassOnError.
	// PHP equivalent: config('clamav.client_exceptions').
	ClientExceptions bool

	// PassOnError explicitly allows uploads to pass validation when clamd is
	// unreachable, times out, returns ERROR, or sends a malformed reply
	// (CLAMAV_PASS_ON_ERROR, default false).
	//
	// Fail closed by default: leave false unless you intentionally trade virus
	// screening for availability during daemon outages. Detected viruses (FOUND),
	// client-side StreamMaxLength violations (ErrStreamLimitExceeded), and
	// unreadable files (ErrFileUnreadable) never pass under PassOnError. Cannot
	// be combined with ClientExceptions.
	PassOnError bool

	// SkipValidation bypasses ClamAV scanning and passes validation without
	// connecting to clamd (CLAMAV_SKIP_VALIDATION, default false).
	// PHP equivalent: config('clamav.skip_validation').
	SkipValidation bool

	// Framing selects z (NUL-terminated, default) or n (newline-terminated)
	// wire framing (CLAMAV_FRAMING).
	Framing clamav.Framing

	// ChunkSize is the INSTREAM chunk buffer size in bytes (CLAMAV_CHUNK_SIZE,
	// 1 KiB..=1 MiB, default 64 KiB).
	ChunkSize int

	// StreamMaxLength caps the bytes streamed per scan (CLAMAV_STREAM_MAX_LENGTH,
	// default 25 MiB).
	StreamMaxLength int64

	// Message is the validation error message template
	// (CLAMAV_VALIDATION_MESSAGE, default ":attribute contains virus.").
	// PHP equivalent: clamav-validator::validation.clamav.
	Message string

	// Scanner replaces the default [*clamav.Client] (for example with a
	// [*clamavtest.Fake] in APP_ENV=testing or a custom Scanner implementation).
	Scanner Scanner
}

// DefaultConfig returns a [Config] with defaults matching PHP's config/clamav.php
// except for a finite 5-second connect timeout.
func DefaultConfig() Config {
	core := clamav.DefaultConfig()
	return Config{
		PreferredSocket:      core.PreferredSocket,
		UnixSocket:           core.UnixSocket,
		TCPSocket:            core.TCPSocket,
		SocketConnectTimeout: core.ConnectTimeout,
		SocketReadTimeout:    core.ReadTimeout,
		ClientExceptions:     false,
		PassOnError:          false,
		SkipValidation:       false,
		Framing:              core.Framing,
		ChunkSize:            core.ChunkSize,
		StreamMaxLength:      core.StreamMaxLength,
		Message:              clamav.DefaultValidationMessage,
	}
}

// ToClientConfig builds the core [clamav.Config] corresponding to c.
func (c Config) ToClientConfig() clamav.Config {
	return clamav.Config{
		PreferredSocket: c.PreferredSocket,
		UnixSocket:      c.UnixSocket,
		TCPSocket:       strings.TrimSpace(c.TCPSocket),
		ConnectTimeout:  c.SocketConnectTimeout,
		ReadTimeout:     c.SocketReadTimeout,
		Framing:         c.Framing,
		ChunkSize:       c.ChunkSize,
		StreamMaxLength: c.StreamMaxLength,
	}
}

// Validate checks every setting in c and rejects contradictory or malformed
// configuration values.
func (c Config) Validate() error {
	if c.ClientExceptions && c.PassOnError {
		return &clamav.Error{
			Kind:    clamav.ErrInvalidConfig,
			Op:      "config",
			Message: "client_exceptions and pass_on_error cannot both be true",
		}
	}
	if strings.TrimSpace(c.Message) == "" {
		return &clamav.Error{
			Kind:    clamav.ErrInvalidConfig,
			Op:      "config",
			Message: "validation message must not be empty",
		}
	}
	return c.ToClientConfig().Validate()
}

// String formats non-sensitive configuration fields for diagnostics.
func (c Config) String() string {
	return fmt.Sprintf(
		"laravelclamav.Config{PreferredSocket:%s, ConnectTimeout:%s, ReadTimeout:%s, ClientExceptions:%t, PassOnError:%t, SkipValidation:%t, Framing:%s, ChunkSize:%d, StreamMaxLength:%d}",
		c.PreferredSocket, c.SocketConnectTimeout, c.SocketReadTimeout,
		c.ClientExceptions, c.PassOnError, c.SkipValidation,
		c.Framing, c.ChunkSize, c.StreamMaxLength,
	)
}

// GoString formats non-sensitive configuration fields.
func (c Config) GoString() string { return c.String() }

// LogValue formats non-sensitive configuration fields for log/slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// readFrom loads CLAMAV_* variables from env, recording parse errors on env so
// application startup fails closed on malformed environment values.
func (c *Config) readFrom(env *config.Env) {
	if env == nil {
		return
	}
	c.PreferredSocket = env.Value("CLAMAV_PREFERRED_SOCKET", c.PreferredSocket, func(raw string) (clamav.PreferredSocket, error) {
		p, err := clamav.ParsePreferredSocket(raw)
		if err != nil {
			return c.PreferredSocket, errors.New("isn't 'unix_socket' or 'tcp_socket'")
		}
		return p, nil
	})
	c.UnixSocket = env.String("CLAMAV_UNIX_SOCKET", c.UnixSocket)
	if rawTCP, ok := env.Lookup("CLAMAV_TCP_SOCKET"); ok {
		switch strings.ToLower(strings.TrimSpace(rawTCP)) {
		case "none", "off", "disabled":
			c.TCPSocket = ""
		default:
			c.TCPSocket = rawTCP
		}
	}
	c.SocketConnectTimeout = env.Value("CLAMAV_SOCKET_CONNECT_TIMEOUT", c.SocketConnectTimeout, parseEnvTimeout)
	c.SocketReadTimeout = env.Value("CLAMAV_SOCKET_READ_TIMEOUT", c.SocketReadTimeout, parseEnvTimeout)
	c.ClientExceptions = env.Value("CLAMAV_CLIENT_EXCEPTIONS", c.ClientExceptions, parseEnvBool)
	c.PassOnError = env.Value("CLAMAV_PASS_ON_ERROR", c.PassOnError, parseEnvBool)
	c.SkipValidation = env.Value("CLAMAV_SKIP_VALIDATION", c.SkipValidation, parseEnvBool)
	c.Framing = env.Value("CLAMAV_FRAMING", c.Framing, func(raw string) (clamav.Framing, error) {
		f, err := clamav.ParseFraming(raw)
		if err != nil {
			return c.Framing, errors.New("isn't 'z', 'null', 'n', or 'newline'")
		}
		return f, nil
	})
	c.ChunkSize = env.Int("CLAMAV_CHUNK_SIZE", c.ChunkSize)
	c.StreamMaxLength = env.Value("CLAMAV_STREAM_MAX_LENGTH", c.StreamMaxLength, parsePositiveInt64)
	if msg, ok := env.Lookup("CLAMAV_VALIDATION_MESSAGE"); ok {
		c.Message = msg
	}
}

func parseEnvBool(raw string) (bool, error) {
	v, ok := clamav.ParseBoolFlag(raw)
	if !ok {
		return false, errors.New("isn't a boolean ('true'/'false'/'1'/'0'/'on'/'off'/'yes'/'no')")
	}
	return v, nil
}

func parseEnvTimeout(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, errors.New("isn't a positive number of seconds or Go duration")
	}
	if isAllASCIIDigits(trimmed) {
		const maxSecs = int64(clamav.MaxTimeout / time.Second)
		secs, err := strconv.ParseInt(trimmed, 10, 64)
		if err != nil || secs <= 0 || secs > maxSecs {
			return 0, fmt.Errorf("isn't a positive timeout up to %s", clamav.MaxTimeout)
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d <= 0 || d > clamav.MaxTimeout {
		return 0, fmt.Errorf("isn't a positive timeout up to %s", clamav.MaxTimeout)
	}
	return d, nil
}

func parsePositiveInt64(raw string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0, errors.New("isn't a positive byte count")
	}
	return v, nil
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
