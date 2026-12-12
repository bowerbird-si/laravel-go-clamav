# Threat model

`laravel-go-clamav` validates untrusted user file uploads by streaming them to a ClamAV daemon (`clamd`) over a Unix domain socket or TCP socket and interpreting the daemon's reply.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`clamav.Config`, `laravelclamav.Config`, socket endpoints, timeouts, `StreamMaxLength`, `PassOnError`, `ClientExceptions`, `SkipValidation`) | Uploaded file bytes, file sizes, client filenames, and form fields submitted in HTTP requests |
| Local `clamd` process or daemon on an isolated private network | Bytes returned on the `clamd` socket (treated as untrusted protocol input by the parser so a misbehaving, truncated, or compromised peer cannot crash or exhaust memory) |

Adversaries:

- A remote uploader submitting malicious payloads (represented in tests only by the standard EICAR test string), oversized uploads, crafted filenames, or non-file form values in place of an uploaded file.
- A stalled, unreachable, or misbehaving `clamd` socket sending oversized, truncated, concatenated, non-UTF-8, or malformed replies, closing early with `OK`, resetting after `OK`, or never completing reads/writes.

## Assets

- Integrity of upload screening: an infected upload must never pass validation, an incomplete upload must never pass as clean, and a failed/timed-out/malformed scan must not silently pass unless the operator explicitly opted into `PassOnError`.
- Confidentiality of server files: HTTP validation accepts only uploaded file values (`validation.File` / `*web.Upload`) and slices of them; direct file scanning validates opened descriptors without blocking on FIFOs.
- Confidentiality of uploaded contents and daemon internals: file bytes, socket paths, OS errors, and raw daemon text must never be written to logs or HTTP error responses.
- Server memory and worker availability: scanning large uploads must stream in bounded chunks without buffering whole files, and every scan over regular files, byte slices, and deadline-capable sources must complete within a single overall deadline.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Fail-open bypass when `clamd` is unreachable, crashes, times out, closes early, resets after `OK`, or sends malformed/trailing records | Fail closed by default: connection failures, read/write/source-read timeouts, daemon `ERROR` replies, and malformed/truncated replies fail validation (or return a generic HTTP 500 when `ClientExceptions` is enabled). Unix non-blocking pre-write probes (failing closed on platforms or transports that lack them) and early-close write recovery preserve `FOUND` or `ERROR` replies while rejecting any observed premature `OK` as `ErrProtocol`. Reply reading continues through EOF under the deadline and 4096-byte cap, preserving the full in-budget prefix on overflow, requiring exactly one valid clean record for `OK`, rejecting `OK` on a reset connection, and giving `FOUND`, `ErrFileUnreadable`, and `ErrStreamLimitExceeded` precedence over `PassOnError`. | `protocol.go`, `client.go`, `early_unix.go`, `early_other.go`, `laravelclamav/rule.go` |
| Non-file form values in HTTP validation | `laravelclamav.Rule()` accepts only `validation.File` / `*web.Upload` values (or slices of them). Batch slices validate every element type before opening any file or calling the scanner. String paths, maps, and other non-file values fail validation without opening any path on disk. Direct path scanning is exposed separately via `Client.ScanFile` and `laravelclamav.ScanFile`. | `laravelclamav/rule.go` |
| Blocking worker goroutines on FIFOs or symlinks during file open | On Unix, `ScanFile` opens paths with `O_NONBLOCK|O_CLOEXEC` and validates the opened descriptor (`fstat`) with `info.Mode().IsRegular()` before reading, rejecting FIFOs, directories, sockets, and device nodes without blocking. `ScanFileNoFollow` additionally sets `O_NOFOLLOW` and is used automatically for bound `*web.Upload` / `[]*web.Upload` multipart fields (failing closed on non-Unix platforms lacking atomic `O_NONBLOCK|O_NOFOLLOW`). Custom `validation.File` values without a bound `*web.Upload` open via `file.Open()` and verify `fstat` regular-file status when backed by `*os.File`. | `file_unix.go`, `file_other.go`, `client.go`, `laravelclamav/rule.go` |
| Memory exhaustion from buffering large uploads | `Client.ScanReader` streams using a single reusable chunk buffer (`ChunkSize`, default 64 KiB, bounded to 1 KiB..=1 MiB) and enforces `StreamMaxLength` (default 25 MiB) both before dialing (for regular files and byte slices) and incrementally with overflow-safe checks while streaming. | `client.go`, `file_unix.go` |
| Memory exhaustion or parser crash from malformed daemon replies | Replies are read through EOF with a hard cap (`MaxReplyBytes = 4096`), validated for UTF-8 and expected terminator (`\x00` or `\n`), checked against embedded delimiters and trailing records, and parsed strictly. Native Go fuzz targets exercise `ParseScanReplyStream`, `ParsePingReply`, `ParseVersionReply`, and `ParseTCPEndpoint` with clean-verdict and detection-preservation invariants. | `protocol.go`, `config.go`, `fuzz_test.go` |
| Worker exhaustion from hung daemon connections or slow source reads | Finite defaults for `ConnectTimeout` (5 s) and `ReadTimeout` (30 s); one absolute overall scan deadline (clamped by `ctx.Deadline()`) covers connect, command/chunk/terminator writes, reading the complete reply through EOF, and deadline-capable sources (`os.Pipe`, `net.Conn`). `context.AfterFunc` aborts blocked daemon socket I/O and deadline-capable sources immediately on context cancellation. For arbitrary synchronous `io.Reader` values without `SetReadDeadline`, Go cannot unblock an in-progress `Read`; the deadline and cancellation are checked before and after each `Read` call. | `config.go`, `client.go` |
| Sensitive upload data or scanner internals leaking into logs or HTTP responses | File contents are never logged or included in errors. Validation rejection uses only the configured message template (`:attribute contains virus.` by default). `ClientExceptions` and `ErrFileUnreadable` return fixed public HTTP 500 messages (`"ClamAV virus scan failed."`, `"Uploaded file could not be read for virus scanning."`) with static sentinel causes only. Structured logs record only field names and static error/verdict categories, never raw peer text or filesystem/socket paths. | `errors.go`, `laravelclamav/rule.go` |
| Conflicting error policy or test fake in production | `laravelclamav` rejects invalid environment values and enabling both `ClientExceptions` and `PassOnError` at startup (and per-rule contradictions return a generic HTTP 500). `laravelclamav` refuses to register `clamavtest.Fake` outside `APP_ENV=testing`. | `laravelclamav/config.go`, `laravelclamav/clamav.go`, `clamavtest/fake.go` |
| Unencrypted/unauthenticated TCP `clamd` exposure | `clamd` TCP sockets have no built-in TLS or authentication. Documentation instructs operators to prefer a local Unix socket or restrict TCP to loopback/private networks. | `docs/security.md` |

## Assumptions

- `clamd` is kept up to date with current virus definitions (`freshclam`) and configured with `StreamMaxLength` at least as large as `CLAMAV_STREAM_MAX_LENGTH`.
- Laravel for Go's multipart body limits (`Limits.Uploads` and `Limits.Files`) bound incoming upload sizes before temporary files are written to disk.
- Unix-to-TCP fallback (`PreferredSocket = PreferredUnixSocket` falling back to `TCPSocket` only when `os.Stat` reports `os.ErrNotExist`) matches the upstream PHP package; operators who want to disable TCP fallback can set `CLAMAV_TCP_SOCKET=none` (or `cfg.TCPSocket = ""` / `WithoutTCPSocket()`).

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all conformance and security tests, and the Go fuzz targets over their seed corpora.
