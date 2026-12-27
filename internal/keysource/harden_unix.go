//go:build unix && !linux

package keysource

import (
	"fmt"
	"syscall"
)

// HardenProcess forbids core dumps.
func HardenProcess() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	return nil
}
