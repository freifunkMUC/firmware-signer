//go:build unix

package keysource

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// readKeyFile accepts a symlink only if no other user could have created or redirected it:
// the link and its target belong to this user (or root for the link), and no directory on
// either path lets others replace entries.
func readKeyFile(path string, buf []byte) (int, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return 0, fmt.Errorf("key file: %w", err)
	}
	link, err := os.Lstat(abs)
	if err != nil {
		return 0, fmt.Errorf("key file: %w", err)
	}
	if uid := ownerOf(link); uid != os.Geteuid() && uid != 0 {
		return 0, fmt.Errorf("key file %s belongs to another user: use your own file", abs)
	}
	target, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return 0, fmt.Errorf("key file: %w", err)
	}
	for _, dir := range []string{filepath.Dir(abs), filepath.Dir(target)} {
		if err := checkDirs(dir); err != nil {
			return 0, err
		}
	}
	// NONBLOCK keeps a FIFO from hanging the open; NOFOLLOW rejects a link swapped in meanwhile.
	f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, fmt.Errorf("key file: %w", err)
	}
	defer f.Close()
	if err := checkFile(f, target); err != nil {
		return 0, err
	}
	n, err := readFull(f, buf)
	if err != nil {
		return 0, fmt.Errorf("read key file: %w", err)
	}
	return n, nil
}

func checkFile(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("key file: %w", err)
	}
	switch {
	case !info.Mode().IsRegular():
		return fmt.Errorf("key file %s is not a regular file", path)
	case ownerOf(info) != os.Geteuid():
		return fmt.Errorf("key file %s belongs to another user: fix with chown, then chmod 600", path)
	case info.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("key file %s is accessible to group or others (mode %04o): fix with chmod 600 %q",
			path, info.Mode().Perm(), path)
	}
	return nil
}

// checkDirs walks up to the root. The sticky bit is fine: others cannot replace our entries there.
func checkDirs(dir string) error {
	for {
		info, err := os.Stat(dir)
		if err != nil {
			return fmt.Errorf("key file directory: %w", err)
		}
		if uid := ownerOf(info); uid != os.Geteuid() && uid != 0 {
			return fmt.Errorf("directory %s above the key file belongs to another user: move the key", dir)
		}
		if info.Mode().Perm()&0o002 != 0 && info.Mode()&fs.ModeSticky == 0 {
			return fmt.Errorf("directory %s above the key file is writable by everyone: fix with chmod o-w %q", dir, dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

func ownerOf(info fs.FileInfo) int {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}
