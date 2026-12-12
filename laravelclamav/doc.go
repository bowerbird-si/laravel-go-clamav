// Package laravelclamav integrates ClamAV virus scan validation with Laravel
// for Go: environment-based CLAMAV_* configuration, package registration, the
// fail-closed clamav validation rule for uploaded files, and context helpers.
//
// Install it with laravel.Options.Packages. The framework-free clamd wire
// protocol client lives in the root package
// github.com/bowerbird-si/laravel-go-clamav, and the testing fake and mock
// server live in github.com/bowerbird-si/laravel-go-clamav/clamavtest.
//
// Community package, not affiliated with Laravel.
//
// PHP equivalent: Sunspikes\ClamavValidator\ClamavValidatorServiceProvider.
package laravelclamav
