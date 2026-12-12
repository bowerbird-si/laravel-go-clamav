# Troubleshooting

Diagnose and fix common failures when connecting `laravel-go-clamav` to `clamd`, validating uploads, or running tests.

## Uploads fail validation with `:attribute contains virus.` on clean files

- **Symptom:** Clean uploads return HTTP 422 with `<field> contains virus.`.
- **Cause:** `laravel-go-clamav` fails closed by default. If `clamd` is not running, the Unix socket permissions deny access, the upload exceeds `CLAMAV_STREAM_MAX_LENGTH`, or `clamd` returned an `ERROR`, validation rejects the upload.
- **Fix:** Inspect application logs for `clamav:` warnings (which log the `field` and static `category`), verify `clamd` responds to `laravelclamav.Ping(ctx)`, or temporarily enable `CLAMAV_CLIENT_EXCEPTIONS=true` in staging to inspect the sentinel error category.

## `clamav.ErrConnect` even though `clamd` is running

- **Symptom:** Connecting fails with `clamav.ErrConnect`.
- **Cause:** When `CLAMAV_PREFERRED_SOCKET=unix_socket` (default), if `/var/run/clamav/clamd.ctl` exists on disk, the client dials it directly and does not fall back to TCP on permission errors. If the socket file does not exist, it falls back to `CLAMAV_TCP_SOCKET` unless `CLAMAV_TCP_SOCKET=none`.
- **Fix:** Check Unix socket permissions (`LocalSocketGroup` and `LocalSocketMode` in `clamd.conf`), or set `CLAMAV_PREFERRED_SOCKET=tcp_socket` and `CLAMAV_TCP_SOCKET=tcp://<host>:3310`.

## `clamav.ErrStreamLimitExceeded` or `INSTREAM size limit exceeded.`

- **Symptom:** Large clean uploads fail with `clamav.ErrStreamLimitExceeded` or a daemon `ERROR` reply (`INSTREAM size limit exceeded.`).
- **Cause:** The upload exceeds `CLAMAV_STREAM_MAX_LENGTH` (default 25 MiB) or `StreamMaxLength` in `clamd.conf`.
- **Fix:** Raise both `StreamMaxLength` in `clamd.conf` and `CLAMAV_STREAM_MAX_LENGTH` to at least your form's `rule.Max` size limit, and place `rule.Max` ahead of `laravelclamav.Rule()`.

## `clamav.ErrTimeout`

- **Symptom:** Large or busy-period scans fail with `clamav.ErrTimeout`.
- **Cause:** The connect timeout (`CLAMAV_SOCKET_CONNECT_TIMEOUT`, default `5s`), read timeout (`CLAMAV_SOCKET_READ_TIMEOUT`, default `30s`), single overall scan deadline, or request `context.Context` deadline elapsed before `clamd` finished replying through EOF.
- **Fix:** Increase `CLAMAV_SOCKET_READ_TIMEOUT` for large files, check `clamd` worker capacity (`MaxThreads`, `MaxQueue`), and verify `clamd` is not stalled reloading signatures.

## `clamav.ErrProtocol`

- **Symptom:** Scans fail with `clamav.ErrProtocol`.
- **Cause:** The daemon closed early without sending a terminator, returned `OK` before the stream finished, sent trailing records after the reply, reset the connection after `OK`, exceeded `clamav.MaxReplyBytes` (4096 bytes), used a mismatched terminator (`\n` vs `\x00`), or another service is listening on the configured port.
- **Fix:** Confirm the endpoint is `clamd` and verify `CLAMAV_FRAMING` matches any proxy between the application and `clamd`.

## Application fails to start with `clamav.ErrInvalidConfig`

- **Symptom:** `laravel.New` returns an error mentioning `laravelclamav`.
- **Cause:** Both `CLAMAV_CLIENT_EXCEPTIONS=true` and `CLAMAV_PASS_ON_ERROR=true` were enabled together, a timeout was `0` or exceeded `1h`, `CLAMAV_PREFERRED_SOCKET` or `CLAMAV_FRAMING` held an unsupported value, or `CLAMAV_TCP_SOCKET` was malformed (such as `http://` or port `0`).
- **Fix:** Choose at most one of `ClientExceptions` or `PassOnError`, supply positive timeouts up to `1h`, and check the endpoint syntax (`tcp://host:port`).

## Application refuses `*clamavtest.Fake` at startup

- **Symptom:** Startup fails with `a clamavtest.Fake can only be installed when APP_ENV=testing`.
- **Cause:** `cfg.Scanner` was set to `*clamavtest.Fake` while `APP_ENV` is not `testing`.
- **Fix:** Wire `*clamavtest.Fake` only inside tests running under `APP_ENV=testing` (such as `laraveltest.New`).
