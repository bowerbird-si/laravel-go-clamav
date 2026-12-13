package laravelclamav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"

	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-clamav"
)

const (
	// Fixed generic public HTTP 500 messages. Never leak socket paths, OS errors,
	// daemon banners, or uploaded file bytes.
	publicScanErrorMessage      = "ClamAV virus scan failed."
	publicUnreadableFileMessage = "Uploaded file could not be read for virus scanning."
	publicMisconfiguredMessage  = "ClamAV validation is misconfigured."
)

// ValidationRule validates uploaded files with ClamAV (clamd).
//
// PHP equivalent: Sunspikes\ClamavValidator\Rules\ClamAv.
//
// Accepts a single uploaded file ([validation.File] or [*web.Upload]) or a slice
// of uploaded files. Non-file inputs (such as raw string paths or maps) fail
// validation without opening any path on disk. To scan a file already on disk,
// call [clamav.Client.ScanFile] or [ScanFile].
//
// Attach it to upload fields in your form's Rules method:
//
//	type UploadDocument struct {
//		Document *web.Upload `json:"document"`
//	}
//
//	func (f *UploadDocument) Rules() validation.Rules {
//		return validation.For(f,
//			rule.Field(&f.Document, rule.Required, laravelclamav.Rule()),
//		)
//	}
type ValidationRule struct {
	message          string
	passOnError      *bool
	clientExceptions *bool
	skipValidation   *bool
}

// Rule returns a [ValidationRule] using the application's [Config].
//
// PHP equivalent: the 'clamav' rule (new Rules\ClamAv).
func Rule() ValidationRule {
	return ValidationRule{}
}

// Message overrides the validation failure message template for this field.
// Supports :attribute (for example ":attribute failed virus screening.").
func (r ValidationRule) Message(message string) ValidationRule {
	r.message = message
	return r
}

// PassOnError overrides [Config.PassOnError] for this field.
//
// When true, the rule allows the operational scanner errors listed in
// [Config.PassOnError]. All other scanner failures and detections still reject
// the upload.
func (r ValidationRule) PassOnError(pass bool) ValidationRule {
	r.passOnError = &pass
	return r
}

// ClientExceptions overrides [Config.ClientExceptions] for this field.
//
// When true, scanner/client errors return a generic HTTP 500 error instead of a
// validation failure.
func (r ValidationRule) ClientExceptions(enabled bool) ValidationRule {
	r.clientExceptions = &enabled
	return r
}

// SkipValidation overrides [Config.SkipValidation] for this field.
func (r ValidationRule) SkipValidation(skip bool) ValidationRule {
	r.skipValidation = &skip
	return r
}

// Validate scans the uploaded file(s) on field with the application's ClamAV scanner.
func (r ValidationRule) Validate(ctx context.Context, field validation.Field) error {
	svc := serviceFrom(ctx)

	clientExceptions := svc.clientExceptions
	if r.clientExceptions != nil {
		clientExceptions = *r.clientExceptions
	}
	passOnError := svc.passOnError
	if r.passOnError != nil {
		passOnError = *r.passOnError
	}
	if clientExceptions && passOnError {
		slog.ErrorContext(ctx, "clamav: contradictory client_exceptions and pass_on_error settings",
			"field", field.Path,
			"category", "invalid_config",
		)
		return &web.Error{
			Status:  http.StatusInternalServerError,
			Message: publicMisconfiguredMessage,
			Err:     clamav.ErrInvalidConfig,
		}
	}

	skipValidation := svc.skipValidation
	if r.skipValidation != nil {
		skipValidation = *r.skipValidation
	}
	if skipValidation {
		return nil
	}

	message := svc.message
	if strings.TrimSpace(r.message) != "" {
		message = r.message
	}

	if field.Value == nil {
		return nil
	}

	if file, ok := field.File(); ok {
		if isNilFile(file) {
			return field.Fail(message)
		}
		// On ordinary Laravel multipart forms bound to *web.Upload (including
		// rule.Each items), prefer the bound *web.Upload so ScanFileNoFollow
		// opens the temporary file with O_NONBLOCK|O_NOFOLLOW on Unix.
		if upload, ok := boundUpload(field); ok {
			return validateFileItem(ctx, svc, nil, upload, field, message, clientExceptions, passOnError)
		}
		return validateFileItem(ctx, svc, file, nil, field, message, clientExceptions, passOnError)
	}
	if upload, ok := field.Value.(*web.Upload); ok {
		if upload == nil {
			return nil
		}
		return validateFileItem(ctx, svc, nil, upload, field, message, clientExceptions, passOnError)
	}

	// Batch upload slices: first validate all element types without touching
	// disk or the daemon, then scan every valid file sequentially (matching
	// PHP's non-short-circuiting loop) so a later fatal error is never masked.
	switch items := field.Value.(type) {
	case []any:
		return validateAnySlice(ctx, svc, items, field, message, clientExceptions, passOnError)
	case []validation.File:
		return validateFileSlice(ctx, svc, items, field, message, clientExceptions, passOnError)
	case []*web.Upload:
		return validateUploadSlice(ctx, svc, items, field, message, clientExceptions, passOnError)
	default:
		// Reject strings, maps (such as PHP $_FILES arrays), numbers, and any
		// other non-file values without reading disk.
		return field.Fail(message)
	}
}

type uploadTarget struct {
	file   validation.File
	upload *web.Upload
}

func boundUpload(field validation.Field) (*web.Upload, bool) {
	bound, ok := field.Bound()
	if !ok {
		return nil, false
	}
	switch u := bound.(type) {
	case web.Upload:
		if u.Path() != "" {
			return &u, true
		}
	case *web.Upload:
		if u != nil && u.Path() != "" {
			return u, true
		}
	}
	return nil, false
}

func boundUploads(field validation.Field) ([]*web.Upload, bool) {
	bound, ok := field.Bound()
	if !ok {
		return nil, false
	}
	uploads, ok := bound.([]*web.Upload)
	if !ok || len(uploads) == 0 {
		return nil, false
	}
	for _, u := range uploads {
		if u == nil || u.Path() == "" {
			return nil, false
		}
	}
	return uploads, true
}

func isNilFile(f validation.File) bool {
	if f == nil {
		return true
	}
	rv := reflect.ValueOf(f)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

func validateAnySlice(
	ctx context.Context,
	svc *service,
	items []any,
	field validation.Field,
	message string,
	clientExceptions, passOnError bool,
) error {
	// Pass 1: validate every element type before opening any file or calling clamd.
	targets := make([]uploadTarget, 0, len(items))
	for _, item := range items {
		switch v := item.(type) {
		case validation.File:
			if isNilFile(v) {
				return field.Fail(message)
			}
			targets = append(targets, uploadTarget{file: v})
		case *web.Upload:
			if v == nil {
				return field.Fail(message)
			}
			targets = append(targets, uploadTarget{upload: v})
		default:
			return field.Fail(message)
		}
	}

	// When the slice is bound to []*web.Upload, route each element through
	// ScanFileNoFollow so Unix opens use O_NONBLOCK|O_NOFOLLOW.
	if uploads, ok := boundUploads(field); ok && len(uploads) == len(targets) {
		for i, u := range uploads {
			targets[i] = uploadTarget{upload: u}
		}
	}

	return scanTargets(ctx, svc, targets, field, message, clientExceptions, passOnError)
}

func validateFileSlice(
	ctx context.Context,
	svc *service,
	items []validation.File,
	field validation.Field,
	message string,
	clientExceptions, passOnError bool,
) error {
	targets := make([]uploadTarget, 0, len(items))
	for _, item := range items {
		if isNilFile(item) {
			return field.Fail(message)
		}
		targets = append(targets, uploadTarget{file: item})
	}
	if uploads, ok := boundUploads(field); ok && len(uploads) == len(targets) {
		for i, u := range uploads {
			targets[i] = uploadTarget{upload: u}
		}
	}
	return scanTargets(ctx, svc, targets, field, message, clientExceptions, passOnError)
}

func validateUploadSlice(
	ctx context.Context,
	svc *service,
	items []*web.Upload,
	field validation.Field,
	message string,
	clientExceptions, passOnError bool,
) error {
	targets := make([]uploadTarget, 0, len(items))
	for _, item := range items {
		if item == nil {
			return field.Fail(message)
		}
		targets = append(targets, uploadTarget{upload: item})
	}
	return scanTargets(ctx, svc, targets, field, message, clientExceptions, passOnError)
}

func scanTargets(
	ctx context.Context,
	svc *service,
	targets []uploadTarget,
	field validation.Field,
	message string,
	clientExceptions, passOnError bool,
) error {
	var rejection error
	for _, target := range targets {
		err := validateFileItem(ctx, svc, target.file, target.upload, field, message, clientExceptions, passOnError)
		if err != nil {
			var failure *validation.Failure
			if !errors.As(err, &failure) {
				return err
			}
			if rejection == nil {
				rejection = err
			}
		}
	}
	return rejection
}

func validateFileItem(
	ctx context.Context,
	svc *service,
	file validation.File,
	upload *web.Upload,
	field validation.Field,
	message string,
	clientExceptions, passOnError bool,
) error {
	res, err := scanUploaded(ctx, svc, file, upload)
	// Always honour a FOUND verdict before consulting err or PassOnError so a
	// custom Scanner returning both FOUND and an error can never fail open.
	if res.IsFound() {
		slog.WarnContext(ctx, "clamav: upload rejected because a signature matched",
			"field", field.Path,
			"verdict", "found",
		)
		return field.Fail(message)
	}
	if err != nil {
		if errors.Is(err, clamav.ErrFileUnreadable) {
			// PHP's ClamAv::validateFileWithClamAv always throws forNonReadableFile
			// even when client_exceptions is false.
			slog.ErrorContext(ctx, "clamav: uploaded file is not readable",
				"field", field.Path,
				"category", "file_unreadable",
			)
			return &web.Error{
				Status:  http.StatusInternalServerError,
				Message: publicUnreadableFileMessage,
				Err:     clamav.ErrFileUnreadable,
			}
		}

		category := clamav.ErrorCategory(err)
		if clientExceptions {
			slog.ErrorContext(ctx, "clamav: client error raised application error",
				"field", field.Path,
				"category", category,
			)
			return &web.Error{
				Status:  http.StatusInternalServerError,
				Message: publicScanErrorMessage,
				Err:     staticCategorySentinel(err),
			}
		}
		if passOnError && isOperationalScanError(err) {
			slog.WarnContext(ctx, "clamav: client error ignored because pass_on_error is enabled",
				"field", field.Path,
				"category", category,
			)
			return nil
		}
		slog.WarnContext(ctx, "clamav: upload rejected after client error",
			"field", field.Path,
			"category", category,
		)
		return field.Fail(message)
	}

	switch res.Status() {
	case clamav.StatusOK:
		return nil
	case clamav.StatusFound:
		// Log only field path and static verdict; never log signature text or file bytes.
		slog.WarnContext(ctx, "clamav: upload rejected because a signature matched",
			"field", field.Path,
			"verdict", "found",
		)
		return field.Fail(message)
	case clamav.StatusError:
		if clientExceptions {
			slog.ErrorContext(ctx, "clamav: daemon scan error raised application error",
				"field", field.Path,
				"category", "daemon_error",
			)
			return &web.Error{
				Status:  http.StatusInternalServerError,
				Message: publicScanErrorMessage,
				Err:     clamav.ErrDaemonError,
			}
		}
		if passOnError {
			slog.WarnContext(ctx, "clamav: daemon scan error ignored because pass_on_error is enabled",
				"field", field.Path,
				"category", "daemon_error",
			)
			return nil
		}
		slog.WarnContext(ctx, "clamav: upload rejected after daemon scan error",
			"field", field.Path,
			"category", "daemon_error",
		)
		return field.Fail(message)
	default:
		slog.WarnContext(ctx, "clamav: upload rejected after unrecognized scan result",
			"field", field.Path,
			"category", "unknown_result",
		)
		return field.Fail(message)
	}
}

func isOperationalScanError(err error) bool {
	// A joined error can include both an operational failure and a rejection.
	if errors.Is(err, clamav.ErrStreamLimitExceeded) || errors.Is(err, clamav.ErrInvalidConfig) {
		return false
	}
	return errors.Is(err, clamav.ErrConnect) ||
		errors.Is(err, clamav.ErrTimeout) ||
		errors.Is(err, clamav.ErrIO) ||
		errors.Is(err, clamav.ErrProtocol) ||
		errors.Is(err, clamav.ErrDaemonError)
}

func scanUploaded(ctx context.Context, svc *service, file validation.File, upload *web.Upload) (clamav.ScanResult, error) {
	if ms, ok := svc.scanner.(metaScanner); ok {
		if upload != nil {
			return ms.ScanMetadata(ctx, upload.Name, upload.Size, true)
		}
		if file != nil {
			size := file.Size()
			return ms.ScanMetadata(ctx, file.Name(), size, size >= 0)
		}
	}

	if upload != nil {
		return svc.scanner.ScanFileNoFollow(ctx, upload.Path())
	}

	rc, err := file.Open()
	if err != nil {
		return clamav.ScanResult{}, &clamav.Error{
			Kind:    clamav.ErrFileUnreadable,
			Op:      "open",
			Message: "uploaded file is not readable",
			Err:     err,
		}
	}
	defer rc.Close()

	if osFile, ok := rc.(*os.File); ok {
		info, statErr := osFile.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			return clamav.ScanResult{}, &clamav.Error{
				Kind:    clamav.ErrFileUnreadable,
				Op:      "open",
				Message: "uploaded file is not a regular file",
				Err:     statErr,
			}
		}
		if svc.streamMaxLength > 0 && info.Size() > svc.streamMaxLength {
			return clamav.ScanResult{}, &clamav.Error{
				Kind:    clamav.ErrStreamLimitExceeded,
				Op:      "open",
				Limit:   svc.streamMaxLength,
				Message: fmt.Sprintf("upload exceeds ClamAV stream size limit of %d bytes", svc.streamMaxLength),
			}
		}
	} else if svc.streamMaxLength > 0 && file.Size() > svc.streamMaxLength {
		return clamav.ScanResult{}, &clamav.Error{
			Kind:    clamav.ErrStreamLimitExceeded,
			Op:      "open",
			Limit:   svc.streamMaxLength,
			Message: fmt.Sprintf("upload exceeds ClamAV stream size limit of %d bytes", svc.streamMaxLength),
		}
	}

	return svc.scanner.ScanReader(ctx, &uploadReader{r: rc})
}

// uploadReader wraps a validation.File reader so read failures on the uploaded
// file are classified as clamav.ErrFileUnreadable rather than socket I/O errors.
type uploadReader struct {
	r io.Reader
}

func (u *uploadReader) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, &clamav.Error{
			Kind:    clamav.ErrFileUnreadable,
			Op:      "source_read",
			Message: "uploaded file is not readable",
			Err:     err,
		}
	}
	return n, err
}

func (u *uploadReader) SetReadDeadline(t time.Time) error {
	if setter, ok := u.r.(interface{ SetReadDeadline(time.Time) error }); ok {
		return setter.SetReadDeadline(t)
	}
	return os.ErrNoDeadline
}

// staticCategorySentinel maps any scanner error to a fixed package sentinel so
// HTTP 500 error causes never carry OS paths, daemon text, or file bytes.
func staticCategorySentinel(err error) error {
	switch {
	case errors.Is(err, clamav.ErrInvalidConfig):
		return clamav.ErrInvalidConfig
	case errors.Is(err, clamav.ErrConnect):
		return clamav.ErrConnect
	case errors.Is(err, clamav.ErrTimeout) || errors.Is(err, context.DeadlineExceeded):
		return clamav.ErrTimeout
	case errors.Is(err, clamav.ErrStreamLimitExceeded):
		return clamav.ErrStreamLimitExceeded
	case errors.Is(err, clamav.ErrProtocol):
		return clamav.ErrProtocol
	case errors.Is(err, clamav.ErrDaemonError):
		return clamav.ErrDaemonError
	case errors.Is(err, clamav.ErrFileUnreadable):
		return clamav.ErrFileUnreadable
	default:
		return clamav.ErrIO
	}
}
