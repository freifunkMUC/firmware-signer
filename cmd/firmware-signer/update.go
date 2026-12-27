package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/freifunkMUC/firmware-signer/internal/update"
)

func runUpdate(ctx context.Context, e env, args []string) (int, error) {
	fs := newFlagSet(e, "update")
	u := update.Updater{In: e.stdin, Out: e.stdout}
	file := fs.String("file", "", "program to replace instead of the running one, needed with run-verified.sh")
	fs.BoolVar(&u.CheckOnly, "check", false, "only say whether there is a newer release (exit 1 if so)")
	fs.BoolVar(&u.Cosign, "cosign", false, "check with cosign even if gh is installed")
	if err := parseFlags(fs, args); err != nil {
		return exitError, err
	}
	// A closed terminal must not leave the download behind.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGHUP)
	defer stop()
	target := *file
	if target == "" {
		var err error
		if target, err = os.Executable(); err != nil {
			return exitError, err
		}
		if temporary(target) {
			return exitError, fmt.Errorf("%s is in a temporary directory: name the program to replace with -file", target)
		}
	}
	switch err := e.update(u, ctx, target); {
	case errors.Is(err, update.ErrAvailable):
		return exitAvailable, nil
	case err != nil:
		return exitError, err
	}
	return exitOK, nil
}

// temporary recognises the copy that run-verified.sh starts and removes afterwards.
func temporary(file string) bool {
	if rel, err := filepath.Rel(os.TempDir(), file); err == nil && filepath.IsLocal(rel) {
		return true
	}
	if runtime.GOOS == "windows" {
		return false
	}
	// mktemp of macOS does not always use TMPDIR. The script makes the copy 0500 in a directory with 0700.
	st, err := os.Stat(file)
	dir, dirErr := os.Stat(filepath.Dir(file))
	return err == nil && dirErr == nil && st.Mode().Perm() == 0o500 && dir.Mode().Perm() == 0o700
}
