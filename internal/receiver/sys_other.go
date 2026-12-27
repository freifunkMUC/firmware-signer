//go:build !unix && !windows

package receiver

import (
	"context"
	"errors"
	"os"
)

const openNonblock = 0

var errLockBusy = errors.New("somebody else holds the lock")

// Appending needs a lock between processes, which is not implemented here.
func lockFile(context.Context, *os.File) error {
	return errors.New("appending is not supported on this system")
}
