//go:build unix

package clamav

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// openRegularFile opens path without blocking on FIFOs/special files, checks
// fstat to ensure the opened descriptor is a regular file, enforces maxLen
// before dialing clamd, and restores blocking mode for subsequent reads.
func openRegularFile(path string, noFollow bool, maxLen int64) (*os.File, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return nil, &Error{
			Kind:    ErrFileUnreadable,
			Op:      "open",
			Message: "file path is invalid",
		}
	}

	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if noFollow {
		flags |= syscall.O_NOFOLLOW
	}

	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		return nil, &Error{
			Kind:    ErrFileUnreadable,
			Op:      "open",
			Message: "file is not readable",
			Err:     err,
		}
	}

	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, &Error{
			Kind:    ErrFileUnreadable,
			Op:      "open",
			Message: "file is not readable",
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

	// Best-effort clear O_NONBLOCK now that fstat proved the descriptor is a regular file.
	_ = syscall.SetNonblock(fd, false)
	return file, nil
}
