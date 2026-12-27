//go:build unix

package receiver

import (
	"errors"
	"os/signal"
	"syscall"
	"testing"
)

// failsWhenFull runs f with a file size limit, which makes the write fail like a full disk does.
func failsWhenFull(t *testing.T, f func() error) bool {
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	limit := uint64(len(text("stable")) + 50) // cuts the line in half
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
		t.Fatal(err)
	}
	return errors.Is(f(), syscall.EFBIG)
}

func makeFIFO(path string, mode uint32) error { return syscall.Mkfifo(path, mode) }
