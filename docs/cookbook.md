# Cookbook

Task-oriented recipes for common upload scanning patterns in Laravel for Go applications and standalone Go services.

## Recipe 1: Validate a single upload with a custom error message

**Goal:** Accept a single uploaded PDF up to 10 MiB, screen it with ClamAV, and return a domain-specific validation message when a signature matches or the scanner rejects it.

**Setup:** Register `laravelclamav.New()` on your application and set `CLAMAV_STREAM_MAX_LENGTH=10485760` (10 MiB) to match your validation size limit.

```go
type uploadInvoice struct {
	Invoice *web.Upload `json:"invoice"`
}

func (f *uploadInvoice) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Invoice,
			rule.Bail,
			rule.Required,
			rule.File,
			rule.Mimes("pdf"),
			rule.Max(10*1024),
			laravelclamav.Rule().Message("The :attribute file did not pass antivirus screening."),
		),
	)
}
```

**How it works and pitfalls:** Include `rule.Bail` and put `rule.Mimes("pdf")` and `rule.Max` ahead of `laravelclamav.Rule()` so non-PDF or oversized uploads fail immediately without dialing `clamd`. Keep `CLAMAV_STREAM_MAX_LENGTH` and `clamd.conf`'s `StreamMaxLength` at least as large as `rule.Max`.

## Recipe 2: Validate a batch of uploaded files

**Goal:** Screen a slice of uploaded attachments in one request so the request succeeds only if every file is clean.

**Setup:** Attach multiple files under `attachments[0]`, `attachments[1]`, and so on, and apply `laravelclamav.Rule()` directly to the slice field (or via `rule.Each(laravelclamav.Rule())`).

```go
type uploadAttachments struct {
	Attachments []*web.Upload `json:"attachments"`
}

func (f *uploadAttachments) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Attachments, rule.Required, laravelclamav.Rule()),
	)
}
```

**How it works and pitfalls:** Applying `laravelclamav.Rule()` to the slice scans every element sequentially so a fatal error on a later file is never masked by an earlier rejection. An empty slice passes `laravelclamav.Rule()` on its own, so combine it with `rule.Required` or `rule.Min(1)` when at least one file is mandatory.

## Recipe 3: Scan files on disk and check daemon health

**Goal:** Run a background scan on a trusted file path on disk or check `clamd` availability in a readiness probe using `laravelclamav` helpers or the stdlib-only `*clamav.Client`.

**Setup:** Call `laravelclamav.Ping`, `laravelclamav.Version`, and `laravelclamav.ScanFile` with the application context, or create a standalone `*clamav.Client` with `clamav.New`.

```go
func healthCheck(ctx context.Context, client *clamav.Client) (string, error) {
	if err := client.Ping(ctx); err != nil {
		return "", err
	}
	return client.Version(ctx)
}

func scanStagedExport(ctx context.Context, client *clamav.Client, path string) (bool, error) {
	res, err := client.ScanFile(ctx, path)
	if err != nil {
		return false, err
	}
	return res.IsOK(), nil
}
```

**How it works and pitfalls:** `Client.ScanFile` streams the file in fixed chunks without buffering it in memory. On Unix it opens with `O_NONBLOCK` and verifies `fstat` metadata, rejecting FIFOs, directories, sockets, and device nodes with `clamav.ErrFileUnreadable`. Never pass untrusted user-supplied paths to `ScanFile`.

## Recipe 4: Explicit fail-open policy for a non-critical upload

**Goal:** Allow one non-critical upload route to stay available if `clamd` is temporarily unreachable, while keeping every other upload route fail-closed and still rejecting confirmed detections (`FOUND`).

**Setup:** Leave `CLAMAV_PASS_ON_ERROR=false` globally, and opt in per rule with `.PassOnError(true)`.

```go
type uploadDebugLog struct {
	LogFile *web.Upload `json:"log_file"`
}

func (f *uploadDebugLog) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.LogFile, rule.Required, laravelclamav.Rule().PassOnError(true)),
	)
}
```

**How it works and pitfalls:** `PassOnError(true)` only permits connection failures, timeouts, malformed replies, and daemon `ERROR` replies to pass (logging a warning with the static category). A `FOUND` reply, a client-side `StreamMaxLength` violation (`ErrStreamLimitExceeded`), and an unreadable file (`ErrFileUnreadable`) never pass. If `CLAMAV_CLIENT_EXCEPTIONS=true` is enabled globally, pair `.ClientExceptions(false)` with `.PassOnError(true)` because combining both returns HTTP 500.
