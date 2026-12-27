package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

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
	switch err := u.Run(ctx, target); {
	case errors.Is(err, update.ErrAvailable):
		return exitAvailable, nil
	case err != nil:
		return exitError, err
	}
	return exitOK, nil
}

// temporary recognises the copy that run-verified.sh starts and removes afterwards.
func temporary(file string) bool {
	rel, err := filepath.Rel(os.TempDir(), file)
	return err == nil && filepath.IsLocal(rel)
}
