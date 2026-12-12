package clamav

import "time"

const (
	// Version is the version of this module.
	Version = "0.1.0"

	// DefaultUnixSocket is the default clamd Unix domain socket path.
	// PHP equivalent: config('clamav.unix_socket').
	DefaultUnixSocket = "/var/run/clamav/clamd.ctl"

	// DefaultTCPSocket is the default clamd TCP socket URI.
	// PHP equivalent: config('clamav.tcp_socket').
	DefaultTCPSocket = "tcp://127.0.0.1:3310"

	// DefaultConnectTimeout is the default maximum time spent establishing a
	// connection to clamd (5 seconds).
	DefaultConnectTimeout = 5 * time.Second

	// DefaultReadTimeout is the default maximum time spent streaming and reading
	// a reply from clamd (30 seconds).
	// PHP equivalent: config('clamav.socket_read_timeout').
	DefaultReadTimeout = 30 * time.Second

	// DefaultChunkSize is the default INSTREAM chunk buffer size (64 KiB).
	DefaultChunkSize = 64 * 1024

	// MinChunkSize is the minimum allowed INSTREAM chunk buffer size (1 KiB).
	MinChunkSize = 1024

	// MaxChunkSize is the maximum allowed INSTREAM chunk buffer size (1 MiB).
	MaxChunkSize = 1024 * 1024

	// DefaultStreamMaxLength is the default maximum number of bytes streamed in a
	// single INSTREAM scan (25 MiB), matching ClamAV's default StreamMaxLength.
	DefaultStreamMaxLength int64 = 25 * 1024 * 1024

	// MaxTimeout is the maximum permitted connect or read timeout (1 hour).
	MaxTimeout = time.Hour

	// MaxReplyBytes caps the total number of bytes read from clamd for a single
	// reply stream. Real INSTREAM, PING, and VERSION replies are short lines
	// (typically under 256 bytes); capping reads at 4 KiB prevents a misbehaving
	// peer from exhausting memory.
	MaxReplyBytes = 4096

	// DefaultValidationMessage is the default validation failure message template.
	// PHP equivalent: clamav-validator::validation.clamav.
	DefaultValidationMessage = ":attribute contains virus."
)
