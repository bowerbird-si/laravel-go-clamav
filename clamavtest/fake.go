package clamavtest

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/bowerbird-si/laravel-go-clamav"
)

// EICARSignature is the standard ClamAV signature name reported for the EICAR
// antivirus test string.
const EICARSignature = "Eicar-Signature"

// EICAR is the standard 68-byte EICAR antivirus test string (assembled from two
// parts so source scanners do not mistake test code for malware).
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

// OutcomeKind selects the simulated outcome returned by [*Fake].
type OutcomeKind uint8

const (
	// OutcomeClean returns a clean scan verdict ("stream: OK").
	OutcomeClean OutcomeKind = iota
	// OutcomeInfected returns a FOUND verdict with a signature name.
	OutcomeInfected
	// OutcomeDaemonError returns a daemon scan ERROR verdict.
	OutcomeDaemonError
	// OutcomeTimeout returns a [clamav.ErrTimeout] error.
	OutcomeTimeout
	// OutcomeUnreachable returns a [clamav.ErrConnect] error.
	OutcomeUnreachable
	// OutcomeMalformedReply returns a [clamav.ErrProtocol] error.
	OutcomeMalformedReply
	// OutcomeFileUnreadable returns a [clamav.ErrFileUnreadable] error.
	OutcomeFileUnreadable
)

// Outcome describes one scripted scan result for [*Fake.Sequence].
type Outcome struct {
	Kind    OutcomeKind
	Message string
}

// CleanOutcome returns a clean scan outcome ("stream: OK").
func CleanOutcome() Outcome { return Outcome{Kind: OutcomeClean} }

// InfectedOutcome returns an infected outcome reporting signature.
func InfectedOutcome(signature string) Outcome {
	if signature == "" {
		signature = EICARSignature
	}
	return Outcome{Kind: OutcomeInfected, Message: signature}
}

// InfectedEICAROutcome returns an infected outcome reporting [EICARSignature].
func InfectedEICAROutcome() Outcome { return InfectedOutcome(EICARSignature) }

// DaemonErrorOutcome returns a daemon scan error outcome reporting message.
func DaemonErrorOutcome(message string) Outcome {
	if message == "" {
		message = "INSTREAM size limit exceeded."
	}
	return Outcome{Kind: OutcomeDaemonError, Message: message}
}

// TimeoutOutcome returns a simulated timeout outcome.
func TimeoutOutcome() Outcome { return Outcome{Kind: OutcomeTimeout} }

// UnreachableOutcome returns a simulated connection-refused outcome.
func UnreachableOutcome() Outcome { return Outcome{Kind: OutcomeUnreachable} }

// MalformedReplyOutcome returns a simulated malformed daemon reply outcome.
func MalformedReplyOutcome() Outcome { return Outcome{Kind: OutcomeMalformedReply} }

// FileUnreadableOutcome returns a simulated unreadable-file outcome.
func FileUnreadableOutcome() Outcome { return Outcome{Kind: OutcomeFileUnreadable} }

func (o Outcome) toResult() (clamav.ScanResult, error) {
	switch o.Kind {
	case OutcomeClean:
		return clamav.OKResult("stream"), nil
	case OutcomeInfected:
		sig := o.Message
		if sig == "" {
			sig = EICARSignature
		}
		return clamav.FoundResult("stream", sig), nil
	case OutcomeDaemonError:
		msg := o.Message
		if msg == "" {
			msg = "INSTREAM size limit exceeded."
		}
		return clamav.ErrorResult("stream", msg), nil
	case OutcomeTimeout:
		return clamav.ScanResult{}, &clamav.Error{
			Kind:    clamav.ErrTimeout,
			Op:      "read",
			Timeout: clamav.DefaultReadTimeout,
			Message: "simulated ClamAV read timeout",
			Err:     context.DeadlineExceeded,
		}
	case OutcomeUnreachable:
		return clamav.ScanResult{}, &clamav.Error{
			Kind:    clamav.ErrConnect,
			Op:      "connect",
			Message: "simulated ClamAV connection failure",
			Err:     syscall.ECONNREFUSED,
		}
	case OutcomeMalformedReply:
		return clamav.ScanResult{}, &clamav.Error{
			Kind:    clamav.ErrProtocol,
			Op:      "protocol",
			Message: "unrecognized scan status in daemon reply",
		}
	case OutcomeFileUnreadable:
		return clamav.ScanResult{}, &clamav.Error{
			Kind:    clamav.ErrFileUnreadable,
			Op:      "open",
			Message: "file is not readable",
			Err:     errors.New("permission denied"),
		}
	default:
		return clamav.ScanResult{}, &clamav.Error{
			Kind:    clamav.ErrProtocol,
			Op:      "protocol",
			Message: "unknown fake outcome",
		}
	}
}

// ScannedFile records metadata about one scan handled by [*Fake].
// File bytes are never retained.
type ScannedFile struct {
	// Name is the basename or client-supplied filename when available.
	Name string
	// Size is the payload size in bytes when known.
	Size int64
	// HasSize reports whether Size was known for the scan.
	HasSize bool
}

// Fake is an in-memory ClamAV scanner safe for concurrent use across goroutines
// and t.Parallel() tests.
//
// Its zero value is ready to use and reports every scan as clean. It never
// retains uploaded file bytes. The Laravel for Go adapter refuses to boot a
// [*Fake] outside APP_ENV=testing.
type Fake struct {
	mu             sync.Mutex
	defaultOutcome Outcome
	sequence       []Outcome
	scanned        []ScannedFile
}

// New returns a [*Fake] configured to report every scan as clean.
func New() *Fake {
	return &Fake{defaultOutcome: CleanOutcome()}
}

// IsClamAVTestFake marks Fake as a test-only scanner so the Laravel adapter
// refuses to register it outside APP_ENV=testing.
func (*Fake) IsClamAVTestFake() bool {
	return true
}

// Clean configures f to report subsequent scans as clean ("stream: OK").
func (f *Fake) Clean() *Fake {
	return f.setDefault(CleanOutcome())
}

// Infected configures f to report subsequent scans as infected with signature.
func (f *Fake) Infected(signature string) *Fake {
	return f.setDefault(InfectedOutcome(signature))
}

// InfectedEICAR configures f to report subsequent scans with [EICARSignature].
func (f *Fake) InfectedEICAR() *Fake {
	return f.setDefault(InfectedEICAROutcome())
}

// DaemonError configures f to return a daemon ERROR verdict with message.
func (f *Fake) DaemonError(message string) *Fake {
	return f.setDefault(DaemonErrorOutcome(message))
}

// Timeout configures f to return [clamav.ErrTimeout].
func (f *Fake) Timeout() *Fake {
	return f.setDefault(TimeoutOutcome())
}

// Unreachable configures f to return [clamav.ErrConnect].
func (f *Fake) Unreachable() *Fake {
	return f.setDefault(UnreachableOutcome())
}

// MalformedReply configures f to return [clamav.ErrProtocol].
func (f *Fake) MalformedReply() *Fake {
	return f.setDefault(MalformedReplyOutcome())
}

// FileUnreadable configures f to return [clamav.ErrFileUnreadable].
func (f *Fake) FileUnreadable() *Fake {
	return f.setDefault(FileUnreadableOutcome())
}

// Sequence queues a sequence of per-scan outcomes; subsequent scans fall back
// to the default outcome.
func (f *Fake) Sequence(outcomes ...Outcome) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sequence = slices.Clone(outcomes)
	return f
}

func (f *Fake) setDefault(outcome Outcome) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.defaultOutcome = outcome
	f.sequence = nil
	return f
}

// Ping simulates a clamd PING command using f's current default outcome.
func (f *Fake) Ping(ctx context.Context) error {
	if f == nil {
		return &clamav.Error{Kind: clamav.ErrInvalidConfig, Op: "ping", Message: "fake is nil"}
	}
	if ctx != nil && ctx.Err() != nil {
		return contextError(ctx, "ping")
	}
	f.mu.Lock()
	outcome := f.defaultOutcome
	f.mu.Unlock()
	return pingErrorFor(outcome)
}

// Version simulates a clamd VERSION command using f's current default outcome.
func (f *Fake) Version(ctx context.Context) (string, error) {
	if err := f.Ping(ctx); err != nil {
		return "", err
	}
	return "ClamAV 1.4.0/27400/Fake", nil
}

// ScanBytes records the byte length (never the bytes) and returns the next scripted outcome.
func (f *Fake) ScanBytes(ctx context.Context, data []byte) (clamav.ScanResult, error) {
	return f.recordAndRespond(ctx, ScannedFile{Size: int64(len(data)), HasSize: true})
}

// ScanReader records a scan without retaining bytes and returns the next scripted outcome.
func (f *Fake) ScanReader(ctx context.Context, _ io.Reader) (clamav.ScanResult, error) {
	return f.recordAndRespond(ctx, ScannedFile{})
}

// ScanFile records the file basename and returns the next scripted outcome.
func (f *Fake) ScanFile(ctx context.Context, path string) (clamav.ScanResult, error) {
	return f.recordAndRespond(ctx, ScannedFile{Name: filepath.Base(path)})
}

// ScanFileNoFollow records the file basename and returns the next scripted outcome.
func (f *Fake) ScanFileNoFollow(ctx context.Context, path string) (clamav.ScanResult, error) {
	return f.ScanFile(ctx, path)
}

// ScanMetadata records the filename and size (without reading bytes) and returns
// the next scripted outcome. Used by the Laravel adapter so uploaded file
// metadata is visible in [Fake.Scanned] without touching file contents.
func (f *Fake) ScanMetadata(ctx context.Context, name string, size int64, hasSize bool) (clamav.ScanResult, error) {
	return f.recordAndRespond(ctx, ScannedFile{Name: name, Size: size, HasSize: hasSize})
}

func (f *Fake) recordAndRespond(ctx context.Context, meta ScannedFile) (clamav.ScanResult, error) {
	if f == nil {
		return clamav.ScanResult{}, &clamav.Error{Kind: clamav.ErrInvalidConfig, Op: "scan", Message: "fake is nil"}
	}
	if ctx != nil && ctx.Err() != nil {
		return clamav.ScanResult{}, contextError(ctx, "scan")
	}

	f.mu.Lock()
	f.scanned = append(f.scanned, meta)
	var outcome Outcome
	if len(f.sequence) > 0 {
		outcome = f.sequence[0]
		f.sequence = f.sequence[1:]
	} else {
		outcome = f.defaultOutcome
	}
	f.mu.Unlock()

	return outcome.toResult()
}

// Scanned returns a defensive copy of all recorded scan metadata in order.
func (f *Fake) Scanned() []ScannedFile {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.scanned)
}

// Reset clears recorded scans without changing the configured outcome.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scanned = nil
}

func pingErrorFor(outcome Outcome) error {
	switch outcome.Kind {
	case OutcomeTimeout:
		return &clamav.Error{
			Kind:    clamav.ErrTimeout,
			Op:      "read",
			Timeout: clamav.DefaultReadTimeout,
			Message: "simulated ClamAV read timeout",
			Err:     context.DeadlineExceeded,
		}
	case OutcomeUnreachable:
		return &clamav.Error{
			Kind:    clamav.ErrConnect,
			Op:      "connect",
			Message: "simulated ClamAV connection failure",
			Err:     syscall.ECONNREFUSED,
		}
	case OutcomeMalformedReply:
		return &clamav.Error{
			Kind:    clamav.ErrProtocol,
			Op:      "protocol",
			Message: "expected PONG reply from daemon",
		}
	default:
		return nil
	}
}

func contextError(ctx context.Context, op string) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &clamav.Error{
			Kind:    clamav.ErrTimeout,
			Op:      op,
			Timeout: time.Duration(0),
			Message: "context deadline exceeded",
			Err:     ctx.Err(),
		}
	}
	return &clamav.Error{
		Kind:    clamav.ErrIO,
		Op:      op,
		Message: "context canceled",
		Err:     ctx.Err(),
	}
}
