# Getting started

Install `laravel-go-clamav`, register `laravelclamav.New()`, and validate your first uploaded file against a running ClamAV daemon (`clamd`).

## Prerequisites

- Go 1.27 or newer
- A Unix platform for real upload scanning, including when `clamd` runs over TCP. On Windows and other non-Unix platforms, built-in streaming scans fail with `ErrProtocol` and `ScanFileNoFollow` fails with `ErrFileUnreadable`. See [Security](security.md).
- A Laravel for Go (`go.laravel.com` v0.3) application
- A reachable `clamd` daemon listening on a Unix domain socket (default `/var/run/clamav/clamd.ctl`) or TCP socket (default `tcp://127.0.0.1:3310`)

## Install

Add the module to your project:

```shellscript
go get github.com/bowerbird-si/laravel-go-clamav
```

The root package `github.com/bowerbird-si/laravel-go-clamav` imports only the Go standard library. Import `github.com/bowerbird-si/laravel-go-clamav/laravelclamav` for the Laravel for Go package and validation rule, and `github.com/bowerbird-si/laravel-go-clamav/clamavtest` in tests.

## Register the package and add the rule

Add `laravelclamav.New()` to `laravel.Options.Packages` and attach `laravelclamav.Rule()` to upload fields in your form's `Rules()` method:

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

When a client posts a multipart form with a `document` file (include a CSRF token on `Web` routes, or register the endpoint under `API` routes for stateless multipart APIs):

- `clamd` returns `stream: OK` -> validation passes and your handler runs.
- `clamd` returns `stream: <signature> FOUND` -> validation fails with HTTP 422 and `document contains virus.`.
- `clamd` is unreachable, times out, returns `ERROR`, or sends a malformed reply -> validation fails closed with HTTP 422 by default.

## Next steps

- Configure sockets, timeouts, and error policies in [Configuration](configuration.md).
- Write tests without running `clamd` in [Testing](testing.md).
- Follow multi-file upload and direct scanning recipes in the [Cookbook](cookbook.md).
