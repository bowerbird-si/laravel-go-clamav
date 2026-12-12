# Testing

Use `clamavtest.New()` to test upload validation and direct scans in `APP_ENV=testing` without running a ClamAV daemon.

## Installing the fake

Build a `*clamavtest.Fake` and assign it to `cfg.Scanner` when constructing your test application with `laraveltest.New`. A fresh fake answers every scan as clean (`stream: OK`) and records scan metadata (filename and byte size, never file bytes).

```go
fake := clamavtest.New()
app := laraveltest.New(t, laravel.Options{
	Packages: []laravel.Package{
		laravelclamav.New(func(cfg *laravelclamav.Config) {
			cfg.Scanner = fake
		}),
	},
	Routes: routes,
})

// Clean scan (default)
app.WithHeader("Accept", "application/json").Upload("/documents", nil,
	webtest.File{Field: "document", Name: "report.txt", Content: []byte("clean report")},
).AssertOK()

// Infected scan
fake.InfectedEICAR()
app.WithHeader("Accept", "application/json").Upload("/documents", nil,
	webtest.File{Field: "document", Name: "sample.txt", Content: []byte("payload")},
).AssertStatus(http.StatusUnprocessableEntity)
```

## Available fake modes

| Method | Simulated reply or error |
| --- | --- |
| `fake.Clean()` | `clamav.OKResult("stream")` |
| `fake.Infected("Win.Test.Sig")` | `clamav.FoundResult("stream", "Win.Test.Sig")` |
| `fake.InfectedEICAR()` | `clamav.FoundResult("stream", "Eicar-Signature")` |
| `fake.DaemonError("INSTREAM size limit exceeded.")` | `clamav.ErrorResult("stream", message)` |
| `fake.Timeout()` | `clamav.ErrTimeout` |
| `fake.Unreachable()` | `clamav.ErrConnect` |
| `fake.MalformedReply()` | `clamav.ErrProtocol` |
| `fake.FileUnreadable()` | `clamav.ErrFileUnreadable` |
| `fake.Sequence(clamavtest.CleanOutcome(), clamavtest.InfectedEICAROutcome())` | Returns queued outcomes in order, then falls back to the default mode |

## Inspecting recorded scans

- `fake.Scanned()` returns `[]clamavtest.ScannedFile` with each scanned file's name and byte size in call order.
- `fake.Reset()` clears recorded scans while keeping the configured outcome mode.
- `*clamavtest.Fake` is safe for concurrent use across goroutines and `t.Parallel()` tests.

## Testing environment guard

`laravelclamav` refuses to register `*clamavtest.Fake` unless `APP_ENV=testing`, failing application startup if a test fake is wired in production or local environments.

## Testing against the mock `clamd` server

To exercise real TCP or Unix domain sockets end to end, start an in-process mock daemon with `clamavtest.NewTCPServer` or `clamavtest.NewUnixServer`. The mock server detects only the standard EICAR test string (`clamavtest.EICAR`). Never store real malware in tests.
