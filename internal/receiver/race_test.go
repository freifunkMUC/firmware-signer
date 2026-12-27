//go:build unix

package receiver

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func signatureLines(t *testing.T, root string) int {
	_, after, _ := strings.Cut(content(t, root, testPath), "---\n")
	return strings.Count(after, "\n")
}

func TestRaceGoroutines(t *testing.T) {
	s, root := fixture(t)
	other := newStore(t, root) // a second store shares nothing but the files
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := range 40 {
		req, store := request(t, byte(1+i%2)), []*Store{s, other}[i/2%2]
		wg.Go(func() {
			if _, err := store.Append(ctx, req); err != nil {
				t.Error(err)
			}
		})
	}
	read := make(chan struct{})
	go func() {
		defer close(read)
		for {
			data, err := s.Read(ctx, testPath)
			// A rename between stat and open is reported as a conflict, never as partial data.
			if err != nil && !errors.Is(err, ErrConflict) {
				t.Error(err)
				return
			}
			if err == nil && (!strings.HasPrefix(string(data), text("stable")) || !strings.HasSuffix(string(data), "\n")) {
				t.Errorf("partial read %q", data)
				return
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	wg.Wait()
	close(stop)
	<-read
	if n := signatureLines(t, root); n != 2 {
		t.Fatalf("%d signature lines", n)
	}
}

// TestHelperProcess is the second process of the tests below, not a test of its own.
func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("RECEIVER_HELPER")
	if mode == "" {
		t.Skip("helper")
	}
	s := newStore(t, os.Getenv("RECEIVER_ROOT"))
	switch mode {
	case "append":
		if _, err := s.Append(ctx, request(t, 2)); err != nil {
			t.Fatal(err)
		}
	case "crash":
		s.beforeWrite = func() { os.Exit(3) }
		s.Append(ctx, request(t, 1))
		t.Fatal("no crash")
	case "full":
		// A file size limit makes the write fail like a full disk does.
		signal.Ignore(syscall.SIGXFSZ)
		limit := uint64(len(text("stable")) + 50) // cuts the line in half
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
			t.Fatal(err)
		}
		_, err := s.Append(ctx, request(t, 1))
		signal.Reset(syscall.SIGXFSZ)
		if err == nil || !errors.Is(err, syscall.EFBIG) {
			os.Exit(4)
		}
		os.Exit(0)
	}
}

func helper(mode, root string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), "RECEIVER_HELPER="+mode, "RECEIVER_ROOT="+root)
	return cmd
}

func TestTwoProcesses(t *testing.T) {
	for range 10 {
		s, root := fixture(t)
		cmd := helper("append", root)
		done := make(chan error)
		// Hold the writer before its write, so the other process has to wait.
		s.beforeWrite = func() {
			go func() { done <- cmd.Run() }()
			select {
			case <-done:
				t.Error("the second process did not wait for the lock")
			case <-time.After(100 * time.Millisecond):
			}
		}
		if _, err := s.Append(ctx, request(t, 1)); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if n := signatureLines(t, root); n != 2 {
			t.Fatalf("%d signature lines", n)
		}
	}
}

func TestCrashBeforeWrite(t *testing.T) {
	s, root := fixture(t)
	before := snapshot(t, root)
	if err := helper("crash", root).Run(); err == nil {
		t.Fatal("helper did not crash")
	}
	if snapshot(t, root) != before {
		t.Fatal("something changed or was left behind")
	}
	if _, err := s.Append(ctx, request(t, 1)); err != nil {
		t.Fatal("lock survived the crash:", err)
	}
}

func TestDiskFull(t *testing.T) {
	_, root := fixture(t)
	before := snapshot(t, root)
	if out, err := helper("full", root).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if snapshot(t, root) != before {
		t.Fatal("something changed or was left behind")
	}
}

// The receiver must get along without any permission on the directory.
func TestOnlyManifestWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
	s, root := fixture(t)
	dir, file := filepath.Join(root, "v1.0.0/sysupgrade"), filepath.Join(root, testPath)
	os.Chmod(dir, 0o555)
	defer os.Chmod(dir, 0o755)
	before, _ := os.Stat(file)
	if _, err := s.Append(ctx, request(t, 1)); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(file); !os.SameFile(before, after) {
		t.Fatal("the file was replaced")
	}
	os.Chmod(file, 0o444)
	_, err := s.Append(ctx, request(t, 2))
	if code, text := classify(err); code != 500 || text != "internal error" {
		t.Fatal(err)
	}
	if content(t, root, testPath) != text("stable", sign(t, 1, "stable")) {
		t.Fatal("changed")
	}
}

func TestUploadDuringSigning(t *testing.T) {
	upload := text("stable", sign(t, 2, "stable"))
	for name, change := range map[string]func(root string){
		"in place": func(root string) { write(t, root, testPath, upload) },
		"by rename": func(root string) {
			write(t, root, "new", upload)
			if err := os.Rename(filepath.Join(root, "new"), filepath.Join(root, testPath)); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, root := fixture(t)
			s.beforeWrite = func() { change(root) }
			_, err := s.Append(ctx, request(t, 1))
			wantErr(t, err, ErrConflict)
			if content(t, root, testPath) != upload {
				t.Fatal("upload changed")
			}
		})
	}
}

// Every local user who can read a manifest can lock it. That must not stop signatures.
func TestForeignLock(t *testing.T) {
	defer func(d time.Duration) { lockTimeout = d }(lockTimeout)
	s, root := fixture(t)
	f, err := os.Open(filepath.Join(root, testPath))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := lockFile(ctx, f); err != nil {
		t.Fatal(err)
	}
	// A caller without a valid signature is refused without waiting for the lock.
	_, err = s.Append(ctx, request(t, 9))
	wantErr(t, err, ErrForbidden)
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err = s.Append(short, request(t, 1))
	wantErr(t, err, context.DeadlineExceeded)
	lockTimeout = 50 * time.Millisecond
	if _, err := s.Append(ctx, request(t, 1)); err != nil {
		t.Fatal(err)
	}
}
