package receiver

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

const openNonblock = 0

var lockTimeout = 2 * time.Second

var errLockBusy = errors.New("somebody else holds the lock")

// lockFile locks one byte far behind the end: Windows would refuse others to read a locked part of the file.
func lockFile(ctx context.Context, f *os.File) error {
	deadline := time.Now().Add(lockTimeout)
	for {
		err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
			0, 1, 0, &windows.Overlapped{OffsetHigh: 1 << 30})
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return err
		}
		if time.Now().After(deadline) {
			return errLockBusy
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}
