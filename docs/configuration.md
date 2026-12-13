# Configuration

Configure `laravel-go-clamav` through `CLAMAV_*` environment variables or programmatically via `laravelclamav.New(...)` at application startup.

## Environment variables

| Variable | Config field | Default | Meaning |
| --- | --- | --- | --- |
| `CLAMAV_PREFERRED_SOCKET` | `PreferredSocket` | `unix_socket` | Preferred transport: `unix_socket` or `tcp_socket`. |
| `CLAMAV_UNIX_SOCKET` | `UnixSocket` | `/var/run/clamav/clamd.ctl` | Path to the local `clamd` Unix domain socket. |
| `CLAMAV_TCP_SOCKET` | `TCPSocket` | `tcp://127.0.0.1:3310` | TCP endpoint (`tcp://host:port`, `host:port`, or `tcp://[::1]:3310`). Set to `none` (or `""` in Go) to disable TCP fallback. |
| `CLAMAV_SOCKET_CONNECT_TIMEOUT` | `SocketConnectTimeout` | `5s` | Maximum time to establish a connection to `clamd` (seconds or Go duration, up to `1h`). |
| `CLAMAV_SOCKET_READ_TIMEOUT` | `SocketReadTimeout` | `30s` | Maximum time to stream and read the complete daemon reply (seconds or Go duration, up to `1h`). |
| `CLAMAV_CLIENT_EXCEPTIONS` | `ClientExceptions` | `false` | When `true`, connection, timeout, protocol, and daemon `ERROR` failures return a generic HTTP 500 error instead of a 422 validation failure. |
| `CLAMAV_PASS_ON_ERROR` | `PassOnError` | `false` | When `true`, the operational scanner errors listed below allow the upload to pass validation. |
| `CLAMAV_SKIP_VALIDATION` | `SkipValidation` | `false` | When truthy (`true`, `1`, `on`, `yes`), skips scanning and passes validation without connecting to `clamd`. |
| `CLAMAV_FRAMING` | `Framing` | `z` (`FramingNull`) | Command and reply framing: `z`/`null` (NUL-terminated, ClamAV default) or `n`/`newline` (newline-terminated). |
| `CLAMAV_CHUNK_SIZE` | `ChunkSize` | `65536` (64 KiB) | Streaming chunk buffer size in bytes (`1024` to `1048576`). |
| `CLAMAV_STREAM_MAX_LENGTH` | `StreamMaxLength` | `26214400` (25 MiB) | Maximum upload size in bytes streamed to `clamd`. Match your `clamd.conf` `StreamMaxLength`. |
| `CLAMAV_VALIDATION_MESSAGE` | `Message` | `:attribute contains virus.` | Default validation rejection message template. |

## Socket selection and Unix-to-TCP fallback

When `PreferredSocket` is `clamav.PreferredUnixSocket`:

1. If `UnixSocket` exists on disk (or `os.Stat` fails with a non-ENOENT error such as permission denied), the client attempts to connect to the Unix domain socket without falling back to TCP.
2. If `UnixSocket` does not exist (`os.ErrNotExist`) and `TCPSocket` is non-empty, the client falls back to `TCPSocket`.
3. If `UnixSocket` does not exist and `TCPSocket` is empty (`CLAMAV_TCP_SOCKET=none` or `cfg.TCPSocket = ""`), dialing fails closed with `clamav.ErrConnect`.

When `PreferredSocket` is `clamav.PreferredTCPSocket`, the client connects directly to `TCPSocket` without checking `UnixSocket`.

## Error handling policy

Three mutually exclusive modes control what happens when `clamd` cannot complete a scan (connection refused, timeout, malformed reply, or daemon `ERROR`):

1. **Fail closed (default):** `ClientExceptions = false`, `PassOnError = false`. The upload fails validation (HTTP 422) with the configured message.
2. **Raise application error:** `ClientExceptions = true`, `PassOnError = false`. The rule returns a generic HTTP 500 `*web.Error` (`"ClamAV virus scan failed."`) with a static sentinel cause, and logs only the field path and static error category.
3. **Explicit fail-open:** `ClientExceptions = false`, `PassOnError = true`. A daemon `ERROR` verdict or an error matching `clamav.ErrConnect`, `clamav.ErrTimeout`, `clamav.ErrIO`, `clamav.ErrProtocol`, or `clamav.ErrDaemonError` allows the upload to pass and logs a warning with the static category. Virus detections, client-side stream limit violations, unreadable files, invalid configuration, and unclassified custom scanner errors still reject the upload.

Enabling both `ClientExceptions` and `PassOnError` fails application startup with `clamav.ErrInvalidConfig`.

## Programmatic configuration

Pass configure callbacks to `laravelclamav.New(...)`. Callbacks run after `CLAMAV_*` environment variables are loaded:

```go
pkg := laravelclamav.New(func(cfg *laravelclamav.Config) {
	cfg.PreferredSocket = clamav.PreferredTCPSocket
	cfg.TCPSocket = "tcp://127.0.0.1:3310"
	cfg.SocketConnectTimeout = 3 * time.Second
	cfg.SocketReadTimeout = 20 * time.Second
	cfg.StreamMaxLength = 10 * 1024 * 1024
})
```
