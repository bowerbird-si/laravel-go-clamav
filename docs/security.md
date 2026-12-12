# Security

Understand what `laravel-go-clamav` guarantees, which trust boundaries it enforces, and what your application and `clamd` deployment must still protect.

## Trust boundaries

- **Untrusted:** uploaded file contents, file sizes, client filenames, HTTP request fields, and raw bytes received on the `clamd` socket.
- **Trusted:** `clamav.Config` and `laravelclamav.Config` values loaded from the server environment and a properly isolated `clamd` daemon.

See the full [threat model](../design/threat-model.md) for the threat table and mitigations.

## What this package enforces

- **Fail closed by default:** unreachable daemons, connect/write/read/source-read timeouts, daemon `ERROR` replies, premature `OK` replies, peer resets after `OK`, trailing records, and malformed replies reject the upload. Passing on operational errors requires explicitly setting `PassOnError = true` (or `CLAMAV_PASS_ON_ERROR=true`), and a `FOUND` result always fails validation even when `PassOnError` is enabled.
- **Uploaded files only in HTTP validation:** the `laravelclamav.Rule()` rule accepts only uploaded file values (`validation.File` or `*web.Upload`, or a slice of them). String fields, maps, and other non-file values fail validation without opening any path on disk. To scan a file on disk, call `Client.ScanFile` or `laravelclamav.ScanFile`.
- **Non-blocking regular-file checks on Unix:** `Client.ScanFile` opens paths with `O_NONBLOCK|O_CLOEXEC` and verifies `fstat` metadata (`Mode().IsRegular()`) before reading, rejecting FIFOs, directories, sockets, and device nodes without blocking. `Client.ScanFileNoFollow` (used for framework-managed temporary upload paths) additionally sets `O_NOFOLLOW`.
- **Bounded streaming and single overall deadline:** uploads stream in one reusable chunk buffer (`ChunkSize`, default 64 KiB, bounded `1 KiB..=1 MiB`) with `StreamMaxLength` (default 25 MiB) checked pre-dial and per chunk, bounded by one absolute overall scan deadline covering connect, source reads, writes, and reading the complete reply through EOF.
- **Strict reply parsing and fuzzing:** replies are read through EOF up to `MaxReplyBytes` (4096 bytes), checked for valid UTF-8 and wire terminators, and fuzzed with native Go fuzz targets (`FuzzParseScanReplyStream` and `FuzzParseTCPEndpoint`) over committed corpora.
- **No file contents or daemon internals in logs or HTTP 500 responses:** file bytes are never logged or returned in errors. HTTP 500 responses use fixed generic messages (`"ClamAV virus scan failed."`, `"Uploaded file could not be read for virus scanning."`) with static sentinel causes, and structured logs record only field paths and static error or verdict categories.
- **Testing fake isolation:** `laravelclamav` refuses to boot a `*clamavtest.Fake` outside `APP_ENV=testing`.

## What your application must still do

- **Keep `clamd` off untrusted networks:** the `clamd` TCP protocol has no built-in TLS or authentication. Prefer a local Unix domain socket with restrictive filesystem permissions, or bind TCP strictly to loopback or a private network segment.
- **Disable TCP fallback if unused:** if you rely exclusively on a local Unix socket, set `CLAMAV_TCP_SOCKET=none` (or `cfg.TCPSocket = ""`) so a missing Unix socket fails closed instead of dialing `127.0.0.1:3310`.
- **Keep virus definitions current:** run `freshclam` regularly and monitor `clamd` health with `laravelclamav.Ping(ctx)` and `laravelclamav.Version(ctx)`.
- **Combine with standard upload controls:** enforce `rule.Max`, `rule.Mimes`, random storage names (`Upload.Store`), and non-executable storage disks alongside antivirus scanning.

## Reporting a vulnerability

Report security issues privately through GitHub's private vulnerability reporting as described in [SECURITY.md](../SECURITY.md).
