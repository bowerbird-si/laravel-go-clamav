# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-clamav v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-clamav@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-clamav v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-clamav v0.1.1
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-clamav@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-clamav v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.1] - 2026-12-13

### Fixed

- Enforce the documented operational-error scope of `PassOnError` for custom scanners. Only errors matching the ClamAV connection, timeout, I/O, protocol, or daemon error sentinels can pass.

### Documentation

- Clarify that real upload scanning requires Unix, including over TCP, and document the non-Unix errors.

## [0.1.0] - 2026-12-12

Requires `go.laravel.com` v0.3.0 (Go 1.27 or newer).

### Added

- Framework-free, stdlib-only `clamav` package implementing the `clamd` wire protocol (`INSTREAM`, `PING`, and `VERSION`) over Unix domain sockets and TCP sockets with `z` (NUL-terminated) and `n` (newline-terminated) framing, bounded chunked streaming, `StreamMaxLength` enforcement, a single overall deadline, Unix `O_NONBLOCK` / `O_NOFOLLOW` regular-file validation, observed premature-`OK` rejection, and strict read-through-EOF reply parsing.
- `laravelclamav` adapter package for Laravel for Go v0.3.0 with `Config` (`CLAMAV_*` environment configuration), `Package` (`laravelclamav.New`), the `laravelclamav.Rule()` validation rule for uploaded files and slices, fail-closed error handling with opt-in `ClientExceptions` and `PassOnError`, generic HTTP 500 error responses, category-only structured logging, and context helpers.
- `clamavtest` testing package with a thread-safe in-memory `Fake` (refused outside `APP_ENV=testing`) and an in-process mock `clamd` server (TCP and Unix) using only the standard EICAR test string.
- Full conformance verification against all 39 PHP fixtures synced from `bowerbird-si/laravel-rust-clamav@b93fed749c4e` (`full` parity: 20 covered, 4 diverged, 0 planned), threat model (`design/threat-model.md`), four Go fuzz targets with committed seed corpora, and user documentation in `docs/`.
