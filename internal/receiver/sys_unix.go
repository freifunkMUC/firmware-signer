//go:build unix

package receiver

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

const openNonblock = syscall.O_NONBLOCK // a FIFO swapped in must not hang the open

var lockTimeout = 2 * time.Second

var errLockBusy = errors.New("somebody else holds the lock")

// lockFile takes an exclusive flock, which also works between processes.
func lockFile(ctx context.Context, f *os.File) error {
	deadline := time.Now().Add(lockTimeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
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
