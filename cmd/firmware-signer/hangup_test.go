//go:build unix

package main

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/update"
)

// A closed terminal ends the update through its context, so that the download is removed.
func TestUpdateEndsOnHangup(t *testing.T) {
	e, _, _ := testEnv(nil)
	e.update = func(_ update.Updater, ctx context.Context, _ string) error {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
			t.Error("SIGHUP did not end the context")
			return nil
		}
	}
	if code := run(context.Background(), e, []string{"update", "-file", "some/file"}); code != exitError {
		t.Error(code)
	}
}
