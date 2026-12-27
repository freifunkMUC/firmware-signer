package keysource

import (
	"fmt"
	"syscall"
)

const prSetDumpable = 4

// HardenProcess forbids core dumps and, on Linux, attaching a debugger or reading this
// process's memory as the same unprivileged user. It does not stop root or swapping.
func HardenProcess() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return fmt.Errorf("make process non-dumpable: %w", errno)
	}
	return nil
}
