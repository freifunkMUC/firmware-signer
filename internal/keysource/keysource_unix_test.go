//go:build unix

package keysource

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFileRefusals(t *testing.T) {
	key := testKey(t)
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o660, 0o644} {
		refused(t, fileSource(t, writeKey(t, key, mode)), "chmod 600", key)
	}
	refused(t, fileSource(t, writeKey(t, key+key, 0o600)), "more than a key", key)
	refused(t, fileSource(t, writeKey(t, key+"x", 0o600)), "did not return a private key", key)
	refused(t, fileSource(t, writeKey(t, "", 0o600)), "did not return a private key", "")
	refused(t, fileSource(t, t.TempDir()), "not a regular file", "")
	refused(t, fileSource(t, filepath.Join(t.TempDir(), "none")), "no such file", "")

	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	refused(t, fileSource(t, fifo), "not a regular file", "")

	open := writeKey(t, key, 0o600)
	if err := os.Chmod(filepath.Dir(open), 0o777); err != nil {
		t.Fatal(err)
	}
	refused(t, fileSource(t, open), "writable by everyone", key)
}

func TestSymlinks(t *testing.T) {
	key := testKey(t)
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.Symlink(writeKey(t, key, 0o600), good); err != nil {
		t.Fatal(err)
	}
	if _, err := fileSource(t, good).Public(context.Background()); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(dir, "loose")
	if err := os.Symlink(writeKey(t, key, 0o644), loose); err != nil {
		t.Fatal(err)
	}
	refused(t, fileSource(t, loose), "chmod 600", key)

	target := writeKey(t, key, 0o600)
	if err := os.Chmod(filepath.Dir(target), 0o777); err != nil {
		t.Fatal(err)
	}
	exposed := filepath.Join(dir, "exposed")
	if err := os.Symlink(target, exposed); err != nil {
		t.Fatal(err)
	}
	refused(t, fileSource(t, exposed), "writable by everyone", key)

	if os.Geteuid() != 0 {
		foreign := filepath.Join(dir, "foreign")
		if err := os.Symlink("/etc/hostname", foreign); err != nil {
			t.Fatal(err)
		}
		refused(t, fileSource(t, foreign), "another user", "")
	}
}

func commandSource(t *testing.T, script string) *Source {
	t.Helper()
	s, err := New("", []string{"sh", "-c", script})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKeyCommand(t *testing.T) {
	key := testKey(t)
	path := writeKey(t, key+"\n", 0o600)
	if _, err := commandSource(t, "cat "+path).Sign(context.Background(), []byte("b")); err != nil {
		t.Fatal(err)
	}
	refused(t, commandSource(t, "cat "+path+"; cat "+path+" >&2; exit 3"), "key command failed", key)
	refused(t, commandSource(t, "cat "+path+" "+path), "more than a key", key)
	refused(t, commandSource(t, "yes"), "more than a key", "")
	s, _ := New("", []string{"/does/not/exist"})
	refused(t, s, "start key command", "")
}

func TestKeyCommandTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	// The background sleep keeps the pipe open after the shell is killed.
	_, err := commandSource(t, "sleep 20 & wait").Public(ctx)
	if err == nil || time.Since(start) > 10*time.Second {
		t.Fatal("command was not stopped", err)
	}
}

func TestKeyChangedSinceStart(t *testing.T) {
	path := writeKey(t, testKey(t), 0o600)
	s := fileSource(t, path)
	if _, err := s.Public(context.Background()); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("11", 31) + "01"
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	refused(t, s, "changed", other)
}

func TestHardenProcess(t *testing.T) {
	if err := HardenProcess(); err != nil {
		t.Fatal(err)
	}
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &limit); err != nil || limit.Cur != 0 || limit.Max != 0 {
		t.Fatal("core dumps still allowed", limit, err)
	}
}
