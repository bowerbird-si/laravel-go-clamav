# Security

Understand what `laravel-go-clamav` guarantees, which trust boundaries it enforces, and what your application and `clamd` deployment must still protect.

## Trust boundaries

- **Untrusted:** uploaded file contents, file sizes, client filenames, HTTP request fields, and raw bytes received on the `clamd` socket.
- **Trusted:** `clamav.Config` and `laravelclamav.Config` values loaded from the server environment and a properly isolated `clamd` daemon.

See the full [threat model](../design/threat-model.md) for the threat table and mitigations.

## What this package enforces

- **Fail closed by default:** unreachable daemons, connect/write/read/source-read timeouts, daemon `ERROR` replies, observed premature `OK` replies (detected via Unix non-blocking pre-write probes or early peer-closed write failures), peer resets after `OK`, trailing records, and malformed replies reject the upload. Passing on operational daemon errors requires explicitly setting `PassOnError = true` (or `CLAMAV_PASS_ON_ERROR=true`). A `FOUND` result, client-side `StreamMaxLength` violation (`ErrStreamLimitExceeded`), or unreadable file (`ErrFileUnreadable`) never passes validation even when `PassOnError` is enabled.
- **Uploaded files only in HTTP validation:** the `laravelclamav.Rule()` rule accepts only uploaded file values (`validation.File` or `*web.Upload`, or a slice of them). Mixed batches reject all element types before opening any file or dialing `clamd`. String fields, maps, and other non-file values fail validation without opening any path on disk. To scan a file on disk, call `Client.ScanFile` or `laravelclamav.ScanFile`.
- **Non-blocking regular-file checks on Unix:** on Unix, `Client.ScanFile` opens paths with `O_NONBLOCK|O_CLOEXEC` and verifies `fstat` metadata (`Mode().IsRegular()`) before reading, rejecting FIFOs, directories, sockets, and device nodes without blocking. `Client.ScanFileNoFollow` additionally sets `O_NOFOLLOW` and is used automatically for bound `*web.Upload` and `[]*web.Upload` multipart fields; on non-Unix platforms lacking atomic `O_NONBLOCK|O_NOFOLLOW`, `ScanFileNoFollow` fails closed with `ErrFileUnreadable`. Custom `validation.File` values without a bound `*web.Upload` fall back to `file.Open()` followed by `fstat` regular-file verification when backed by an `*os.File`.
- **Bounded streaming and single overall deadline:** uploads stream in one reusable chunk buffer (`ChunkSize`, default 64 KiB, bounded `1 KiB..=1 MiB`) with `StreamMaxLength` (default 25 MiB) checked pre-dial and per chunk. One absolute overall deadline covers connect, daemon socket writes, reading the complete reply through EOF, and deadline-capable sources (such as `os.Pipe` and `net.Conn`, which are also interrupted on `context.Context` cancellation); for arbitrary synchronous `io.Reader` values without `SetReadDeadline`, Go cannot interrupt an in-progress `Read`, so the deadline is checked before and after each `Read`.
- **Strict reply parsing and fuzzing:** replies are read through EOF up to `MaxReplyBytes` (4096 bytes), preserving the full in-budget prefix on overflow so a received `FOUND` record is never lost, and fuzzed with native Go fuzz targets (`FuzzParseScanReplyStream`, `FuzzParsePingReply`, `FuzzParseVersionReply`, and `FuzzParseTCPEndpoint`) over committed corpora. Real streaming scans over either Unix sockets or TCP require Unix non-blocking premature-reply probing. On Windows and other non-Unix platforms, built-in transports fail with `ErrProtocol`, so validation rejects the upload under the default policy. Custom transports without probing fail the same way.
- **No file contents or daemon internals in logs or HTTP 500 responses:** file bytes are never logged or returned in errors. HTTP 500 responses use fixed generic messages (`"ClamAV virus scan failed."`, `"Uploaded file could not be read for virus scanning."`) with static sentinel causes, and structured logs record only field paths and static error or verdict categories.
- **Testing fake isolation:** `laravelclamav` refuses to boot a `*clamavtest.Fake` outside `APP_ENV=testing`.

## What your application must still do

- **Keep `clamd` off untrusted networks:** the `clamd` TCP protocol has no built-in TLS or authentication. Prefer a local Unix domain socket with restrictive filesystem permissions, or bind TCP strictly to loopback or a private network segment.
- **Disable TCP fallback if unused:** if you rely exclusively on a local Unix socket, set `CLAMAV_TCP_SOCKET=none` (or `cfg.TCPSocket = ""`) so a missing Unix socket fails closed instead of dialing `127.0.0.1:3310`.
- **Keep virus definitions current:** run `freshclam` regularly and monitor `clamd` health with `laravelclamav.Ping(ctx)` and `laravelclamav.Version(ctx)`.
- **Combine with standard upload controls:** enforce `rule.Max`, `rule.Mimes`, random storage names (`Upload.Store`), and non-executable storage disks alongside antivirus scanning.

## Reporting a vulnerability

Report security issues privately through GitHub's private vulnerability reporting as described in [SECURITY.md](../SECURITY.md).
