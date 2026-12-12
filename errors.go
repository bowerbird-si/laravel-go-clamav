package clamav

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Sentinel errors returned (directly or wrapped in [*Error]) by [*Client] and
// the protocol/config parsers. Match them with [errors.Is].
//
// Together they mirror the failure categories of PHP's
// Sunspikes\ClamavValidator\ClamavValidatorException (forNonReadableFile,
// forScanResult, forClientException).
var (
	// ErrInvalidConfig indicates invalid client settings or an invalid endpoint address.
	ErrInvalidConfig = errors.New("clamav: invalid configuration")

	// ErrConnect indicates connecting to the clamd socket failed.
	ErrConnect = errors.New("clamav: failed to connect to daemon")

	// ErrIO indicates a socket or source I/O failure after connecting.
	ErrIO = errors.New("clamav: socket or stream I/O failed")

	// ErrTimeout indicates a connect, source read, write, or reply read exceeded its deadline.
	ErrTimeout = errors.New("clamav: operation timed out")

	// ErrStreamLimitExceeded indicates the payload exceeded the configured StreamMaxLength.
	ErrStreamLimitExceeded = errors.New("clamav: stream size limit exceeded")

	// ErrProtocol indicates an empty, truncated, oversized, premature, non-UTF-8,
	// or otherwise malformed clamd reply.
	ErrProtocol = errors.New("clamav: malformed daemon reply")

	// ErrDaemonError indicates clamd returned an error status for a command
	// (for example COMMAND UNAVAILABLE on VERSION).
	ErrDaemonError = errors.New("clamav: daemon returned error")

	// ErrFileUnreadable indicates a local file does not exist, is not a regular
	// file, or could not be opened or read.
	// PHP equivalent: ClamavValidatorException::forNonReadableFile.
	ErrFileUnreadable = errors.New("clamav: file is not readable")
)

// Error describes a typed failure from [*Client] or the configuration and
// protocol parsers. Callers can inspect [Error.Kind] via [errors.Is] and unwrap
// the underlying OS or network cause when present.
type Error struct {
	// Kind is one of the package sentinel errors (such as [ErrTimeout] or
	// [ErrProtocol]).
	Kind error
	// Op names the phase that failed (such as "connect", "source_read",
	// "write", "read", or "open").
	Op string
	// Message carries a non-sensitive description of the failure. It never
	// contains uploaded file bytes.
	Message string
	// Timeout records the configured timeout when Kind is [ErrTimeout].
	Timeout time.Duration
	// Limit records the configured StreamMaxLength when Kind is
	// [ErrStreamLimitExceeded].
	Limit int64
	// Err is the underlying cause when available.
	Err error
}

// Error implements error.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		if e.Err != nil {
			return fmt.Sprintf("clamav: %s: %v", e.Message, e.Err)
		}
		return "clamav: " + e.Message
	}
	if e.Kind != nil {
		if e.Err != nil {
			return fmt.Sprintf("%v: %v", e.Kind, e.Err)
		}
		return e.Kind.Error()
	}
	if e.Err != nil {
		return "clamav: " + e.Err.Error()
	}
	return "clamav: unknown error"
}

// Unwrap returns both [Error.Kind] and [Error.Err] so [errors.Is] and
// [errors.As] match both the package sentinel and any underlying OS error.
func (e *Error) Unwrap() []error {
	if e == nil {
		return nil
	}
	switch {
	case e.Kind != nil && e.Err != nil:
		return []error{e.Kind, e.Err}
	case e.Kind != nil:
		return []error{e.Kind}
	case e.Err != nil:
		return []error{e.Err}
	default:
		return nil
	}
}

// Category returns a static, non-sensitive category identifier suitable for
// structured logging without exposing paths, OS errors, or daemon text.
func (e *Error) Category() string {
	if e == nil {
		return "unknown"
	}
	return ErrorCategory(e.Kind)
}

// ErrorCategory returns a static, non-sensitive category identifier for err
// suitable for structured logging.
func ErrorCategory(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrInvalidConfig):
		return "invalid_config"
	case errors.Is(err, ErrConnect):
		return "connect"
	case errors.Is(err, ErrTimeout) || errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrStreamLimitExceeded):
		return "stream_limit_exceeded"
	case errors.Is(err, ErrProtocol):
		return "protocol"
	case errors.Is(err, ErrDaemonError):
		return "daemon_error"
	case errors.Is(err, ErrFileUnreadable):
		return "file_unreadable"
	case errors.Is(err, ErrIO):
		return "io"
	default:
		return "unknown"
	}
}

// IsTimeout reports whether err represents a ClamAV or context deadline timeout.
func IsTimeout(err error) bool {
	return errors.Is(err, ErrTimeout) || errors.Is(err, context.DeadlineExceeded)
}

// IsFileUnreadable reports whether err indicates a local file could not be read.
func IsFileUnreadable(err error) bool {
	return errors.Is(err, ErrFileUnreadable)
}

func invalidConfigError(msg string) error {
	return &Error{Kind: ErrInvalidConfig, Op: "config", Message: msg}
}

func protocolError(msg string) error {
	return &Error{Kind: ErrProtocol, Op: "protocol", Message: msg}
}
