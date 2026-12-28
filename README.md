# laravel-go-clamav

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-clamav/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-clamav/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-clamav) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-clamav/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%2039%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`sunspikes/clamav-validator`](https://github.com/sunspikes/clamav-validator): ClamAV virus scan validation for uploads.

It produces the same validation outcomes as the PHP package on Laravel for Go, tested against fixtures
that PHP itself generates.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-clamav
```

```go
package main

import (
	"fmt"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-clamav/laravelclamav"
)

type uploadDocument struct {
	Document *web.Upload `json:"document"`
}

func (f *uploadDocument) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Document, rule.Required, laravelclamav.Rule()),
	)
}

func appOptions() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{laravelclamav.New()},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/documents", func(r *web.Request) *web.Response {
					form, err := r.Validate[uploadDocument]()
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(fmt.Sprintf("Accepted clean upload: %s", form.Document.Name))
				})
			},
		},
	}
}
```

The same fragment is in [`laravelclamav/example_test.go`](laravelclamav/example_test.go) (CI compiles it; pass `laravel.Options` to `laravel.New` in `main` with a running `clamd` socket, and include a CSRF token for `Web` routes or mount under `API` routes). A standalone core client example that runs in CI is in [`example_test.go`](example_test.go).

## PHP parity

<!-- kit:parity -->
Follows [sunspikes/clamav-validator](https://github.com/sunspikes/clamav-validator) 4.0.0 (commit `e2efa0cb76b0`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 24 | 20 | 4 | 0 | 39 | 2026-12-12 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-clamav/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- **`config.socket_connect_timeout`:** Defaults to a 5-second connect timeout; configurable via `CLAMAV_SOCKET_CONNECT_TIMEOUT`.
- **`rule.input_sources`:** The `laravelclamav.Rule()` rule accepts only uploaded file values (or a slice of them); to scan a file on disk, call `Client.ScanFile` or `laravelclamav.ScanFile`.
- **`provider.publish_assets`:** Configuration and validation messages are configured via `CLAMAV_*` environment variables and `laravelclamav.Config` instead of `vendor:publish` PHP config and language files.
- **`provider.string_rule_registration`:** Attach the typed `laravelclamav.Rule()` via `rule.Field(...)` or `rule.Each(...)` rather than referencing a global `'clamav'` rule string.
- **Stream size cap and wire framing defaults:** The Go client enforces a client-side `CLAMAV_STREAM_MAX_LENGTH` cap (default 25 MiB; adjust to match your `clamd.conf` `StreamMaxLength`) and defaults to ClamAV's recommended `z` (NUL-terminated) framing (`CLAMAV_FRAMING=n` selects newline framing).

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-clamav/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-clamav` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
46 tests · 39 PHP fixtures · 4 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-clamav`](https://github.com/bowerbird-si/laravel-rust-clamav): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [sunspikes/clamav-validator](https://github.com/sunspikes/clamav-validator). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
