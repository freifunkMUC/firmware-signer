package receiver

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	imageDir       = "sysupgrade"
	manifestSuffix = ".manifest"
	maxPathLen     = 512
	maxNameLen     = 128
	maxLinkHops    = 8
)

// validName accepts one visible path component from a conservative character set.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen || s[0] == '.' {
		return false
	}
	for _, c := range []byte(s) {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._+~-", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// validPath accepts <dir>[/<dir>]/sysupgrade/<branch>.manifest and nothing else.
func validPath(p string) bool {
	if len(p) > maxPathLen {
		return false
	}
	parts := strings.Split(p, "/")
	n := len(parts)
	if n < 3 || n > 4 || parts[n-2] != imageDir {
		return false
	}
	for _, c := range parts {
		if !validName(c) {
			return false
		}
	}
	return strings.HasSuffix(parts[n-1], manifestSuffix) && len(parts[n-1]) > len(manifestSuffix)
}

// resolveDir follows relative symlinks in dir by hand, so that the final location can be checked.
func resolveDir(root *os.Root, dir string) (string, fs.FileInfo, error) {
	todo := strings.Split(dir, "/")
	done, hops := ".", 0
	var info fs.FileInfo
	for len(todo) > 0 {
		next := path.Join(done, todo[0])
		todo = todo[1:]
		fi, err := root.Lstat(next)
		if err != nil {
			return "", nil, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			if !fi.IsDir() {
				return "", nil, fmt.Errorf("%w: not a directory", ErrNotFound)
			}
			done, info = next, fi
			continue
		}
		target, err := root.Readlink(next)
		target = filepath.ToSlash(target)
		if hops++; err != nil || hops > maxLinkHops || path.IsAbs(target) || filepath.VolumeName(target) != "" {
			return "", nil, fmt.Errorf("%w: unusable symlink", ErrInvalid)
		}
		joined := path.Join(done, target)
		if joined == ".." || strings.HasPrefix(joined, "../") {
			return "", nil, fmt.Errorf("%w: symlink leaves the root", ErrInvalid)
		}
		todo = append(strings.Split(joined, "/"), todo...)
		done = "."
	}
	return done, info, nil
}

// location is a manifest inside a directory that is held open.
type location struct {
	dir  *os.Root
	name string
}

// locate opens the directory of a manifest path; the caller closes loc.dir.
func (s *Store) locate(p string) (*location, error) {
	if !validPath(p) {
		return nil, fmt.Errorf("%w: path", ErrInvalid)
	}
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	defer root.Close()
	name := path.Base(p)
	dir, want, err := resolveDir(root, path.Dir(p))
	if err != nil {
		return nil, err
	}
	// An alias must not reach a hidden or otherwise unlisted place.
	if !validPath(dir + "/" + name) {
		return nil, fmt.Errorf("%w: symlink target", ErrInvalid)
	}
	sub, err := root.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open directory: %w", err)
	}
	if got, err := sub.Stat("."); err != nil || !os.SameFile(got, want) {
		sub.Close()
		return nil, fmt.Errorf("%w: directory changed", ErrConflict)
	}
	return &location{dir: sub, name: name}, nil
}
