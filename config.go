package clamav

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// PreferredSocket selects which socket transport to prefer when connecting to clamd.
//
// PHP equivalent: config('clamav.preferred_socket') ("unix_socket" or "tcp_socket").
type PreferredSocket uint8

const (
	// PreferredUnixSocket prefers UnixSocket and falls back to TCPSocket when
	// the Unix socket file does not exist and TCPSocket is configured.
	PreferredUnixSocket PreferredSocket = iota
	// PreferredTCPSocket connects directly to TCPSocket.
	PreferredTCPSocket
)

// String returns PHP's configuration string ("unix_socket" or "tcp_socket").
func (p PreferredSocket) String() string {
	switch p {
	case PreferredUnixSocket:
		return "unix_socket"
	case PreferredTCPSocket:
		return "tcp_socket"
	default:
		return fmt.Sprintf("PreferredSocket(%d)", uint8(p))
	}
}

// Valid reports whether p is a supported preferred socket mode.
func (p PreferredSocket) Valid() bool {
	return p == PreferredUnixSocket || p == PreferredTCPSocket
}

// ParsePreferredSocket parses "unix_socket"/"unix" or "tcp_socket"/"tcp"
// (ASCII case-insensitive).
func ParsePreferredSocket(raw string) (PreferredSocket, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "unix_socket", "unix":
		return PreferredUnixSocket, nil
	case "tcp_socket", "tcp":
		return PreferredTCPSocket, nil
	default:
		return PreferredUnixSocket, invalidConfigError(
			fmt.Sprintf("unsupported preferred_socket %q: expected 'unix_socket' or 'tcp_socket'", raw),
		)
	}
}

// EndpointKind distinguishes Unix domain socket and TCP clamd endpoints.
type EndpointKind uint8

const (
	// EndpointUnix identifies a local Unix domain socket path.
	EndpointUnix EndpointKind = iota
	// EndpointTCP identifies a TCP host and port.
	EndpointTCP
)

// Endpoint is a resolved clamd socket target.
type Endpoint struct {
	// Kind selects Unix or TCP transport.
	Kind EndpointKind
	// Path is the Unix domain socket filesystem path when Kind is [EndpointUnix].
	Path string
	// Host is the hostname or unbracketed IP address when Kind is [EndpointTCP].
	Host string
	// Port is the non-zero TCP port when Kind is [EndpointTCP].
	Port uint16
}

// String formats the endpoint as "unix://<path>", "tcp://<host>:<port>", or
// "tcp://[<ipv6>]:<port>".
func (e Endpoint) String() string {
	switch e.Kind {
	case EndpointUnix:
		return "unix://" + e.Path
	case EndpointTCP:
		if strings.Contains(e.Host, ":") {
			return fmt.Sprintf("tcp://[%s]:%d", e.Host, e.Port)
		}
		return fmt.Sprintf("tcp://%s:%d", e.Host, e.Port)
	default:
		return ""
	}
}

// Address returns the dial address suitable for net.Dialer: the Unix path or
// host:port (with IPv6 brackets when needed).
func (e Endpoint) Address() string {
	if e.Kind == EndpointUnix {
		return e.Path
	}
	return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

// ParseTCPEndpoint parses a clamd TCP endpoint such as "tcp://127.0.0.1:3310",
// "127.0.0.1:3310", or "tcp://[::1]:3310".
//
// Rejects unsupported schemes, userinfo, paths, queries, fragments, control
// characters, internal whitespace, IPv6 zones, empty hosts, and port 0.
func ParseTCPEndpoint(raw string) (Endpoint, error) {
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return Endpoint{}, invalidConfigError("tcp_socket must not contain control characters")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Endpoint{}, invalidConfigError("tcp_socket must not be empty")
	}
	for i := range len(trimmed) {
		switch trimmed[i] {
		case ' ', '\t', '\n', '\r', '\v', '\f':
			return Endpoint{}, invalidConfigError("tcp_socket must not contain whitespace")
		}
	}

	authority := trimmed
	if scheme, rest, ok := strings.Cut(trimmed, "://"); ok {
		if !strings.EqualFold(scheme, "tcp") {
			return Endpoint{}, invalidConfigError(
				fmt.Sprintf("unsupported tcp_socket scheme %q: expected 'tcp://'", scheme),
			)
		}
		authority = rest
	}

	if strings.ContainsAny(authority, "/?#@") {
		return Endpoint{}, invalidConfigError("tcp_socket must only specify host and port")
	}

	var host, portStr string
	if strings.HasPrefix(authority, "[") {
		ipv6, afterBracket, ok := strings.Cut(authority[1:], "]")
		if !ok {
			return Endpoint{}, invalidConfigError("unclosed '[' in IPv6 tcp_socket")
		}
		portStr, ok = strings.CutPrefix(afterBracket, ":")
		if !ok {
			return Endpoint{}, invalidConfigError("IPv6 tcp_socket must include ':port'")
		}
		addr, err := netip.ParseAddr(ipv6)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return Endpoint{}, invalidConfigError("invalid IPv6 literal in tcp_socket")
		}
		host = ipv6
	} else {
		colon := strings.LastIndexByte(authority, ':')
		if colon < 0 {
			return Endpoint{}, invalidConfigError("tcp_socket must include ':port'")
		}
		host = authority[:colon]
		portStr = authority[colon+1:]
		if strings.Contains(host, ":") {
			return Endpoint{}, invalidConfigError("IPv6 address in tcp_socket must be enclosed in '[' and ']'")
		}
	}

	if host == "" || len(host) > 253 {
		return Endpoint{}, invalidConfigError("tcp_socket host is empty or too long")
	}
	if addr, err := netip.ParseAddr(host); err != nil || addr.Zone() != "" {
		if !isValidHostname(host) {
			return Endpoint{}, invalidConfigError("tcp_socket host is not a valid hostname or IP address")
		}
	}

	if portStr == "" {
		return Endpoint{}, invalidConfigError("tcp_socket port must be a decimal integer")
	}
	for i := range len(portStr) {
		if portStr[i] < '0' || portStr[i] > '9' {
			return Endpoint{}, invalidConfigError("tcp_socket port must be a decimal integer")
		}
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return Endpoint{}, invalidConfigError("tcp_socket port is out of range (1..=65535)")
	}
	if portNum == 0 {
		return Endpoint{}, invalidConfigError("tcp_socket port must not be 0")
	}

	return Endpoint{
		Kind: EndpointTCP,
		Host: host,
		Port: uint16(portNum),
	}, nil
}

func isValidHostname(host string) bool {
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return false
	}
	for label := range strings.SplitSeq(trimmed, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			b := label[i]
			isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
			if !isAlphaNum && b != '-' {
				return false
			}
		}
	}
	return true
}

func validateUnixPath(path string) error {
	if path == "" {
		return invalidConfigError("unix_socket path must not be empty")
	}
	if strings.IndexByte(path, 0) >= 0 {
		return invalidConfigError("unix_socket path must not contain NUL bytes")
	}
	return nil
}

// ParseBoolFlag parses a boolean string using PHP's FILTER_VALIDATE_BOOLEAN rules.
//
// Accepts "1", "true", "on", "yes" (ASCII case-insensitive, trimmed) as (true, true)
// and "0", "false", "off", "no", "" as (false, true). Any other value returns (false, false).
func ParseBoolFlag(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes":
		return true, true
	case "0", "false", "off", "no", "":
		return false, true
	default:
		return false, false
	}
}

// Config holds the settings for a [*Client].
//
// Start from [DefaultConfig], [TCPConfig], or [UnixConfig] rather than a zero
// value so timeouts, chunk size, and StreamMaxLength start at safe defaults.
type Config struct {
	// PreferredSocket selects unix_socket (default) or tcp_socket.
	// PHP equivalent: config('clamav.preferred_socket').
	PreferredSocket PreferredSocket
	// UnixSocket is the local clamd Unix domain socket path.
	// PHP equivalent: config('clamav.unix_socket').
	UnixSocket string
	// TCPSocket is the optional TCP socket URI ("tcp://host:port" or "host:port").
	// Leave empty to disable TCP fallback when PreferredSocket is PreferredUnixSocket.
	// PHP equivalent: config('clamav.tcp_socket').
	TCPSocket string
	// ConnectTimeout bounds establishing a connection to clamd (default 5s).
	// PHP equivalent: config('clamav.socket_connect_timeout').
	ConnectTimeout time.Duration
	// ReadTimeout bounds streaming, flushing, and reading the complete reply
	// through EOF (default 30s). Together with ConnectTimeout it establishes one
	// overall scan deadline.
	// PHP equivalent: config('clamav.socket_read_timeout').
	ReadTimeout time.Duration
	// Framing selects z (NUL-terminated, default) or n (newline-terminated) framing.
	Framing Framing
	// ChunkSize is the INSTREAM chunk buffer size in bytes (1 KiB..=1 MiB, default 64 KiB).
	ChunkSize int
	// StreamMaxLength caps the bytes streamed in one INSTREAM call (default 25 MiB).
	StreamMaxLength int64
}

// DefaultConfig returns a [Config] with safe defaults matching PHP's config/clamav.php
// except for a finite 5-second connect timeout.
func DefaultConfig() Config {
	return Config{
		PreferredSocket: PreferredUnixSocket,
		UnixSocket:      DefaultUnixSocket,
		TCPSocket:       DefaultTCPSocket,
		ConnectTimeout:  DefaultConnectTimeout,
		ReadTimeout:     DefaultReadTimeout,
		Framing:         FramingNull,
		ChunkSize:       DefaultChunkSize,
		StreamMaxLength: DefaultStreamMaxLength,
	}
}

// TCPConfig returns a [Config] that connects directly to the given TCP endpoint.
func TCPConfig(address string) Config {
	cfg := DefaultConfig()
	cfg.PreferredSocket = PreferredTCPSocket
	cfg.TCPSocket = address
	return cfg
}

// UnixConfig returns a [Config] targeting a Unix domain socket with TCP fallback disabled.
func UnixConfig(path string) Config {
	cfg := DefaultConfig()
	cfg.PreferredSocket = PreferredUnixSocket
	cfg.UnixSocket = path
	cfg.TCPSocket = ""
	return cfg
}

// Validate checks every field of c and returns an [ErrInvalidConfig] error on
// the first invalid setting.
func (c Config) Validate() error {
	if !c.PreferredSocket.Valid() {
		return invalidConfigError("unsupported preferred_socket")
	}
	if !c.Framing.Valid() {
		return invalidConfigError("unsupported wire framing")
	}
	if c.ConnectTimeout <= 0 || c.ConnectTimeout > MaxTimeout {
		return invalidConfigError(fmt.Sprintf("connect_timeout must be between 1ns and %s", MaxTimeout))
	}
	if c.ReadTimeout <= 0 || c.ReadTimeout > MaxTimeout {
		return invalidConfigError(fmt.Sprintf("read_timeout must be between 1ns and %s", MaxTimeout))
	}
	if c.ChunkSize < MinChunkSize || c.ChunkSize > MaxChunkSize {
		return invalidConfigError(fmt.Sprintf("chunk_size must be between %d and %d bytes", MinChunkSize, MaxChunkSize))
	}
	if c.StreamMaxLength <= 0 {
		return invalidConfigError("stream_max_length must be greater than 0")
	}

	switch c.PreferredSocket {
	case PreferredUnixSocket:
		if err := validateUnixPath(c.UnixSocket); err != nil {
			return err
		}
		if strings.TrimSpace(c.TCPSocket) != "" {
			if _, err := ParseTCPEndpoint(c.TCPSocket); err != nil {
				return err
			}
		}
	case PreferredTCPSocket:
		if strings.TrimSpace(c.TCPSocket) == "" {
			return invalidConfigError("tcp_socket must be set when preferred_socket is 'tcp_socket'")
		}
		if _, err := ParseTCPEndpoint(c.TCPSocket); err != nil {
			return err
		}
	}

	return nil
}

// ResolveEndpoint selects the endpoint to dial right now, matching PHP's
// ClamAv::getClamavSocket().
//
// When PreferredSocket is [PreferredUnixSocket], selects UnixSocket if the path
// exists on disk; otherwise falls back to TCPSocket when configured. When
// TCPSocket is empty, returns the UnixSocket path so dialing fails closed.
func (c Config) ResolveEndpoint() (Endpoint, error) {
	switch c.PreferredSocket {
	case PreferredUnixSocket:
		if err := validateUnixPath(c.UnixSocket); err != nil {
			return Endpoint{}, err
		}
		_, err := os.Stat(c.UnixSocket)
		if err == nil {
			return Endpoint{Kind: EndpointUnix, Path: c.UnixSocket}, nil
		}
		if errors.Is(err, os.ErrNotExist) && strings.TrimSpace(c.TCPSocket) != "" {
			return ParseTCPEndpoint(c.TCPSocket)
		}
		return Endpoint{Kind: EndpointUnix, Path: c.UnixSocket}, nil
	case PreferredTCPSocket:
		if strings.TrimSpace(c.TCPSocket) == "" {
			return Endpoint{}, invalidConfigError("tcp_socket must be set when preferred_socket is 'tcp_socket'")
		}
		return ParseTCPEndpoint(c.TCPSocket)
	default:
		return Endpoint{}, invalidConfigError("unsupported preferred_socket")
	}
}

// Option configures a [*Client] passed to [New].
type Option func(*Config)

// WithConfig replaces all client settings with cfg.
func WithConfig(cfg Config) Option {
	return func(c *Config) {
		*c = cfg
	}
}

// WithPreferredSocket sets the preferred socket transport.
func WithPreferredSocket(preferred PreferredSocket) Option {
	return func(c *Config) {
		c.PreferredSocket = preferred
	}
}

// WithUnixSocket sets the local Unix domain socket path.
func WithUnixSocket(path string) Option {
	return func(c *Config) {
		c.UnixSocket = path
	}
}

// WithTCPSocket sets the TCP endpoint ("tcp://host:port" or "host:port").
// Passing "" disables TCP fallback.
func WithTCPSocket(address string) Option {
	return func(c *Config) {
		c.TCPSocket = address
	}
}

// WithoutTCPSocket disables TCP fallback when PreferredSocket is [PreferredUnixSocket].
func WithoutTCPSocket() Option {
	return func(c *Config) {
		c.TCPSocket = ""
	}
}

// WithConnectTimeout sets the maximum duration spent connecting to clamd.
func WithConnectTimeout(d time.Duration) Option {
	return func(c *Config) {
		c.ConnectTimeout = d
	}
}

// WithReadTimeout sets the maximum duration spent streaming and reading the reply.
func WithReadTimeout(d time.Duration) Option {
	return func(c *Config) {
		c.ReadTimeout = d
	}
}

// WithFraming sets the clamd command/reply framing ([FramingNull] or [FramingNewline]).
func WithFraming(framing Framing) Option {
	return func(c *Config) {
		c.Framing = framing
	}
}

// WithChunkSize sets the INSTREAM chunk buffer size in bytes (1 KiB..=1 MiB).
func WithChunkSize(bytes int) Option {
	return func(c *Config) {
		c.ChunkSize = bytes
	}
}

// WithStreamMaxLength sets the maximum bytes allowed in a single INSTREAM scan.
func WithStreamMaxLength(maxBytes int64) Option {
	return func(c *Config) {
		c.StreamMaxLength = maxBytes
	}
}
