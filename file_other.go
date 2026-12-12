//go:build !unix

package clamav

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

func openRegularFile(path string, noFollow bool, maxLen int64) (*os.File, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return nil, &Error{
			Kind:    ErrFileUnreadable,
			Op:      "open",
			Message: "file path is invalid",
		}
	}
	if noFollow {
		return nil, &Error{
			Kind:    ErrFileUnreadable,
			Op:      "open",
			Message: "non-blocking O_NOFOLLOW file open is not supported on this platform",
		}
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, &Error{
			Kind:    ErrFileUnreadable,
			Op:      "open",
			Message: "file is not readable",
			Err:     err,
		}
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, &Error{
			Kind:    ErrFileUnreadable,
			Op:      "open",
			Message: "file is not readable",
			Err:     err,
		}
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, &Error{
			Kind:    ErrFileUnreadable,
			Op:      "open",
			Message: "scan target is not a regular file",
			Err:     errors.New("not a regular file"),
		}
	}
	if info.Size() > maxLen {
		_ = file.Close()
		return nil, &Error{
			Kind:    ErrStreamLimitExceeded,
			Op:      "open",
			Limit:   maxLen,
			Message: fmt.Sprintf("upload exceeds ClamAV stream size limit of %d bytes", maxLen),
		}
	}

	return file, nil
}
