# Migrating from PHP

Map `sunspikes/clamav-validator` v4.0.0 configuration, validation rules, exceptions, and translations to `laravel-go-clamav`.

## Concept mapping

| PHP (`sunspikes/clamav-validator` v4.0.0) | Go (`laravel-go-clamav`) |
| --- | --- |
| `Sunspikes\ClamavValidator\ClamavValidatorServiceProvider` | `laravelclamav.New(...)` in `laravel.Options.Packages` |
| `'file' => 'clamav'` | `rule.Field(&f.File, laravelclamav.Rule())` on `*web.Upload` or `[]*web.Upload` |
| `config('clamav.preferred_socket')` / `CLAMAV_PREFERRED_SOCKET` | `Config.PreferredSocket` (`clamav.PreferredUnixSocket` / `clamav.PreferredTCPSocket`) |
| `config('clamav.unix_socket')` / `CLAMAV_UNIX_SOCKET` | `Config.UnixSocket` |
| `config('clamav.tcp_socket')` / `CLAMAV_TCP_SOCKET` | `Config.TCPSocket` (empty or `CLAMAV_TCP_SOCKET=none` disables fallback) |
| `config('clamav.socket_connect_timeout')` / `CLAMAV_SOCKET_CONNECT_TIMEOUT` | `Config.SocketConnectTimeout` (defaults to 5s; see below) |
| `config('clamav.socket_read_timeout')` / `CLAMAV_SOCKET_READ_TIMEOUT` | `Config.SocketReadTimeout` (defaults to 30s) |
| `config('clamav.client_exceptions')` / `CLAMAV_CLIENT_EXCEPTIONS` | `Config.ClientExceptions` |
| `config('clamav.skip_validation')` / `CLAMAV_SKIP_VALIDATION` | `Config.SkipValidation` (supports `"1"`, `"true"`, `"on"`, `"yes"`) |
| `clamav-validator::validation.clamav` (`:attribute contains virus.`) | `Config.Message` / `laravelclamav.Rule().Message(...)` |
| `ClamavValidatorException::forNonReadableFile` | `clamav.ErrFileUnreadable` (returns generic HTTP 500 in validation) |
| `ClamavValidatorException::forScanResult` | `clamav.StatusError` -> generic HTTP 500 (`clamav.ErrDaemonError`) when `ClientExceptions` is `true` |
| `ClamavValidatorException::forClientException` | `clamav.ErrConnect` / `ErrIO` / `ErrTimeout` / `ErrProtocol` / `ErrStreamLimitExceeded` -> generic HTTP 500 when `ClientExceptions` is `true` |
| `Xenolope\Quahog\Client` (`ping`, `version`, `scanResourceStream`) | `*clamav.Client` (`Ping`, `Version`, `ScanReader`, `ScanFile`, `ScanBytes`) |

## Before and after

PHP:

```php
$validated = $request->validate([
    'file' => ['required', 'file', 'clamav'],
]);
```

Go:

```go
type uploadForm struct {
	File *web.Upload `json:"file"`
}

func (f *uploadForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.File, rule.Required, rule.File, laravelclamav.Rule()),
	)
}

func store(r *web.Request) *web.Response {
	form, err := r.Validate[uploadForm]()
	if err != nil {
		return web.Fail(err)
	}
	return web.Text(form.File.Name)
}
```

## Deliberate differences from PHP

### 1. Connect timeout default (`config.socket_connect_timeout`)

Defaults to a 5-second connect timeout; configurable via `CLAMAV_SOCKET_CONNECT_TIMEOUT`. Increase `CLAMAV_SOCKET_CONNECT_TIMEOUT` (up to `1h`) if your daemon sits across a slower network link.

### 2. Uploaded files in validation (`rule.input_sources`)

The `laravelclamav.Rule()` rule accepts only uploaded file values (or a slice of them); to scan a file on disk, call `Client.ScanFile` or `laravelclamav.ScanFile`.

### 3. Configuration and rule registration (`provider.publish_assets`, `provider.string_rule_registration`)

Configuration and validation messages come from `CLAMAV_*` environment variables and `laravelclamav.Config` rather than published PHP config and language files. Attach `laravelclamav.Rule()` directly via `rule.Field(...)` or `rule.Each(...)` instead of registering a global string rule name.

## Migration traps

- **Wire framing default:** `laravel-go-clamav` defaults to ClamAV's recommended `z` (NUL-terminated) framing, which every modern `clamd` supports. If an older proxy or stub expects `n` (newline-terminated) framing, set `CLAMAV_FRAMING=n`.
- **StreamMaxLength:** `CLAMAV_STREAM_MAX_LENGTH` defaults to 25 MiB. If your application accepts larger uploads and you raised `StreamMaxLength` in `clamd.conf`, raise `CLAMAV_STREAM_MAX_LENGTH` to match.
- **Disabling TCP fallback via environment:** Laravel for Go treats blank environment values as unset, so use `CLAMAV_TCP_SOCKET=none` (or `cfg.TCPSocket = ""` in code) to disable Unix-to-TCP fallback.
