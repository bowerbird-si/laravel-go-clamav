package clamav

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Framing selects the wire framing mode for clamd commands and replies.
//
// ClamAV recommends z-prefixed NUL-terminated commands ([FramingNull]).
// n-prefixed newline-terminated commands ([FramingNewline]) are also supported.
type Framing uint8

const (
	// FramingNull sends zCOMMAND\0 and expects NUL-terminated replies
	// (ClamAV's recommended default).
	FramingNull Framing = iota
	// FramingNewline sends nCOMMAND\n and expects newline-terminated replies.
	FramingNewline
)

// String returns "z" for [FramingNull] and "n" for [FramingNewline].
func (f Framing) String() string {
	switch f {
	case FramingNull:
		return "z"
	case FramingNewline:
		return "n"
	default:
		return fmt.Sprintf("Framing(%d)", uint8(f))
	}
}

// Valid reports whether f is a supported framing mode.
func (f Framing) Valid() bool {
	return f == FramingNull || f == FramingNewline
}

// ParseFraming parses a wire framing selector ("z"/"null"/"nul" or
// "n"/"newline"/"lf", ASCII case-insensitive).
func ParseFraming(raw string) (Framing, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "z", "null", "nul":
		return FramingNull, nil
	case "n", "newline", "lf":
		return FramingNewline, nil
	default:
		return FramingNull, invalidConfigError(
			fmt.Sprintf("unsupported framing %q: expected 'z', 'null', 'n', or 'newline'", raw),
		)
	}
}

// Terminator returns the expected single-byte reply record terminator.
func (f Framing) Terminator() byte {
	if f == FramingNewline {
		return '\n'
	}
	return 0
}

// InstreamCommand returns the framed INSTREAM command header bytes.
func (f Framing) InstreamCommand() []byte {
	if f == FramingNewline {
		return []byte("nINSTREAM\n")
	}
	return []byte("zINSTREAM\x00")
}

// PingCommand returns the framed PING command bytes.
func (f Framing) PingCommand() []byte {
	if f == FramingNewline {
		return []byte("nPING\n")
	}
	return []byte("zPING\x00")
}

// VersionCommand returns the framed VERSION command bytes.
func (f Framing) VersionCommand() []byte {
	if f == FramingNewline {
		return []byte("nVERSION\n")
	}
	return []byte("zVERSION\x00")
}

// ScanStatus classifies a parsed clamd INSTREAM verdict.
type ScanStatus uint8

const (
	// StatusUnknown is the zero value for an uninitialized [ScanResult].
	StatusUnknown ScanStatus = iota
	// StatusOK indicates the daemon scanned the stream and found no malware.
	StatusOK
	// StatusFound indicates the daemon detected a matching signature.
	StatusFound
	// StatusError indicates the daemon reported a scan error.
	StatusError
)

// String returns a lowercase status label ("ok", "found", "error", or "unknown").
func (s ScanStatus) String() string {
	switch s {
	case StatusOK:
		return "ok"
	case StatusFound:
		return "found"
	case StatusError:
		return "error"
	default:
		return "unknown"
	}
}

// ScanResult is the outcome of a clamd INSTREAM scan.
//
// Mirrors PHP's Xenolope\Quahog\Result (isOk, isFound, isError, hasFailed,
// getFilename, getReason). Its zero value has [StatusUnknown] and fails closed
// ([ScanResult.IsOK] is false, [ScanResult.HasFailed] is true).
type ScanResult struct {
	status    ScanStatus
	target    string
	signature string
	message   string
}

// OKResult constructs a clean [ScanResult] for target (usually "stream").
func OKResult(target string) ScanResult {
	if target == "" {
		target = "stream"
	}
	return ScanResult{status: StatusOK, target: target}
}

// FoundResult constructs an infected [ScanResult] for target and signature.
func FoundResult(target, signature string) ScanResult {
	if target == "" {
		target = "stream"
	}
	return ScanResult{status: StatusFound, target: target, signature: signature}
}

// ErrorResult constructs a daemon scan-error [ScanResult] for target and message.
func ErrorResult(target, message string) ScanResult {
	if target == "" {
		target = "stream"
	}
	return ScanResult{status: StatusError, target: target, message: message}
}

// Status returns the verdict classification.
func (r ScanResult) Status() ScanStatus {
	return r.status
}

// IsOK reports whether the scan completed cleanly with no malware detected.
// PHP equivalent: Xenolope\Quahog\Result::isOk().
func (r ScanResult) IsOK() bool {
	return r.status == StatusOK
}

// IsFound reports whether clamd detected a virus or signature.
// PHP equivalent: Xenolope\Quahog\Result::isFound().
func (r ScanResult) IsFound() bool {
	return r.status == StatusFound
}

// IsError reports whether clamd returned a scan error reply.
// PHP equivalent: Xenolope\Quahog\Result::isError().
func (r ScanResult) IsError() bool {
	return r.status == StatusError
}

// HasFailed reports whether the scan did not succeed cleanly (Found, Error, or zero value).
// PHP equivalent: Xenolope\Quahog\Result::hasFailed().
func (r ScanResult) HasFailed() bool {
	return !r.IsOK()
}

// Target returns the target label reported by clamd (typically "stream").
// PHP equivalent: Xenolope\Quahog\Result::getFilename().
func (r ScanResult) Target() string {
	return r.target
}

// Signature returns the detected signature name when [ScanResult.IsFound] is true,
// or "" otherwise.
func (r ScanResult) Signature() string {
	if r.status != StatusFound {
		return ""
	}
	return r.signature
}

// Reason returns the signature name for Found replies, the error detail for Error
// replies, or "" for OK replies.
// PHP equivalent: Xenolope\Quahog\Result::getReason().
func (r ScanResult) Reason() string {
	switch r.status {
	case StatusFound:
		return r.signature
	case StatusError:
		return r.message
	default:
		return ""
	}
}

// IsSizeLimitExceeded reports whether clamd reported an INSTREAM size limit error.
func (r ScanResult) IsSizeLimitExceeded() bool {
	if r.status != StatusError {
		return false
	}
	return strings.Contains(strings.ToLower(r.message), "size limit exceeded")
}

// stripReplyFrame validates and strips the single expected wire terminator from raw.
func stripReplyFrame(raw []byte, framing Framing) (string, error) {
	if !framing.Valid() {
		return "", invalidConfigError("unsupported wire framing")
	}
	if len(raw) == 0 {
		return "", protocolError("empty reply from daemon")
	}
	if len(raw) > MaxReplyBytes {
		return "", protocolError(fmt.Sprintf("daemon reply exceeded %d bytes", MaxReplyBytes))
	}

	var payload []byte
	switch framing {
	case FramingNull:
		if raw[len(raw)-1] != 0 {
			return "", protocolError("reply missing NUL terminator")
		}
		payload = raw[:len(raw)-1]
	case FramingNewline:
		if raw[len(raw)-1] != '\n' {
			return "", protocolError("reply missing newline terminator")
		}
		payload = raw[:len(raw)-1]
		if len(payload) > 0 && payload[len(payload)-1] == '\r' {
			payload = payload[:len(payload)-1]
		}
	}

	if bytes.ContainsAny(payload, "\x00\n\r") {
		return "", protocolError("reply contains embedded record delimiter")
	}
	if !utf8.Valid(payload) {
		return "", protocolError("reply is not valid UTF-8")
	}
	if len(payload) == 0 {
		return "", protocolError("empty reply body from daemon")
	}

	return string(payload), nil
}

// ParseScanReply parses a single framed INSTREAM scan reply according to framing.
//
// Accepts:
//   - "<target>: OK"
//   - "<target>: <signature> FOUND"
//   - "<target>: <message> ERROR"
//   - "INSTREAM size limit exceeded. ERROR" (targetless quota error emitted by clamd)
//
// Any other format, missing terminator, embedded delimiter, oversized payload,
// or invalid UTF-8 returns an error matching [ErrProtocol].
func ParseScanReply(raw []byte, framing Framing) (ScanResult, error) {
	text, err := stripReplyFrame(raw, framing)
	if err != nil {
		return ScanResult{}, err
	}
	return parseScanRecordText(text)
}

func parseScanRecordText(text string) (ScanResult, error) {
	if target, statusBody, ok := strings.Cut(text, ": "); ok {
		if target == "" {
			return ScanResult{}, protocolError("scan reply has empty target")
		}
		if statusBody == "OK" {
			return OKResult(target), nil
		}
		if sig, ok := strings.CutSuffix(statusBody, " FOUND"); ok {
			sig = strings.TrimSpace(sig)
			if sig == "" {
				return ScanResult{}, protocolError("FOUND reply has empty signature")
			}
			return FoundResult(target, sig), nil
		}
		if errMsg, ok := strings.CutSuffix(statusBody, " ERROR"); ok {
			errMsg = strings.TrimSpace(errMsg)
			if errMsg == "" {
				return ScanResult{}, protocolError("ERROR reply has empty reason")
			}
			return ErrorResult(target, errMsg), nil
		}
		return ScanResult{}, protocolError("unrecognized scan status in daemon reply")
	}

	// Real clamd emits "INSTREAM size limit exceeded. ERROR" without a "stream: " prefix.
	if errMsg, ok := strings.CutSuffix(text, " ERROR"); ok {
		errMsg = strings.TrimSpace(errMsg)
		if strings.HasPrefix(strings.ToLower(errMsg), "instream size limit exceeded") {
			return ErrorResult("stream", errMsg), nil
		}
	}

	return ScanResult{}, protocolError("scan reply missing ': ' separator")
}

// ParseScanReplyStream parses the complete byte stream read through EOF for an
// INSTREAM command.
//
// Requires exactly one valid framed record for a clean verdict ([StatusOK]).
// If multiple records or trailing bytes arrive on the same connection:
//   - if any complete record parses as [StatusFound], returns that Found verdict
//     so fail-open policies cannot turn a hidden virus detection into a pass;
//   - otherwise returns an error matching [ErrProtocol] so trailing records or
//     unframed bytes never pass as clean.
func ParseScanReplyStream(raw []byte, framing Framing) (ScanResult, error) {
	if !framing.Valid() {
		return ScanResult{}, invalidConfigError("unsupported wire framing")
	}
	if len(raw) == 0 {
		return ScanResult{}, protocolError("empty reply from daemon")
	}
	if len(raw) > MaxReplyBytes {
		return ScanResult{}, protocolError(fmt.Sprintf("daemon reply exceeded %d bytes", MaxReplyBytes))
	}

	term := framing.Terminator()
	var records [][]byte
	start := 0
	for i, b := range raw {
		if b == term {
			records = append(records, raw[start:i+1])
			start = i + 1
		}
	}
	hasUnterminatedTail := start < len(raw)

	if len(records) == 1 && !hasUnterminatedTail {
		return ParseScanReply(records[0], framing)
	}

	// Multiple records or trailing bytes: preserve any FOUND verdict before
	// reporting a protocol error so fail-open policies cannot mask a virus.
	for _, rec := range records {
		if parsed, err := ParseScanReply(rec, framing); err == nil && parsed.IsFound() {
			return parsed, nil
		}
	}

	if hasUnterminatedTail {
		return ScanResult{}, protocolError("reply missing terminator or contains trailing unterminated bytes")
	}
	return ScanResult{}, protocolError("unexpected multiple reply records from daemon")
}

// ParsePingReply parses a raw PING reply read through EOF according to framing.
// Returns nil only when raw is exactly "PONG" with the expected single terminator.
func ParsePingReply(raw []byte, framing Framing) error {
	text, err := stripReplyFrame(raw, framing)
	if err != nil {
		return err
	}
	if text != "PONG" {
		return protocolError("expected PONG reply from daemon")
	}
	return nil
}

// ParseVersionReply parses a raw VERSION reply read through EOF according to framing.
// Returns [ErrDaemonError] when clamd reports "COMMAND UNAVAILABLE", and
// [ErrProtocol] for malformed replies or "UNKNOWN COMMAND".
func ParseVersionReply(raw []byte, framing Framing) (string, error) {
	text, err := stripReplyFrame(raw, framing)
	if err != nil {
		return "", err
	}
	if text == "COMMAND UNAVAILABLE" {
		return "", &Error{Kind: ErrDaemonError, Op: "version", Message: "daemon reported COMMAND UNAVAILABLE"}
	}
	if text == "UNKNOWN COMMAND" {
		return "", protocolError("daemon reported UNKNOWN COMMAND")
	}
	return text, nil
}
