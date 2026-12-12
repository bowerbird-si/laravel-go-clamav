// Package clamav is a Go port of sunspikes/clamav-validator: ClamAV virus scan
// validation for uploads, backed by a framework-free clamd wire protocol client.
//
// The root package depends only on the Go standard library and implements the
// ClamAV daemon (clamd) INSTREAM, PING, and VERSION commands over Unix domain
// sockets and TCP with z (NUL-terminated, default) and n (newline-terminated)
// command framing.
//
// For Laravel for Go integration (package registration, CLAMAV_* environment
// configuration, and the clamav validation rule), import
// github.com/bowerbird-si/laravel-go-clamav/laravelclamav.
// For deterministic in-memory fakes and an in-process mock clamd server, import
// github.com/bowerbird-si/laravel-go-clamav/clamavtest.
//
// Community package, not affiliated with Laravel.
//
// Upstream: https://github.com/sunspikes/clamav-validator
package clamav
