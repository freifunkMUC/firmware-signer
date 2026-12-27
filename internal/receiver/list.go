package receiver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

type listLimits struct {
	entries, manifests int
	bytes              int64
	timeout, ttl       time.Duration
}

var defaultLimits = listLimits{entries: 500_000, manifests: 2000, bytes: 256 << 20, timeout: 10 * time.Second, ttl: 30 * time.Second}

var errTooLarge = errors.New("firmware tree exceeds the listing limits")

// imageDirs hold images only and are never read while looking for releases.
var imageDirs = []string{imageDir, "factory", "other", "packages", "debug"}

// listCache shares one walk between all callers, including its failure.
type listCache struct {
	limits  listLimits
	mu      sync.Mutex
	current *scan
	walks   int
}

type scan struct {
	done    chan struct{}
	items   []wire.Item
	err     error
	expires time.Time // zero while the walk runs
}

func (c *listCache) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current = nil
}

// List returns every manifest, at most a few seconds old. Symlinks are never followed, but linked manifests are named.
func (s *Store) List(ctx context.Context) ([]wire.Item, error) {
	c := &s.list
	c.mu.Lock()
	cur := c.current
	if cur == nil || !cur.expires.IsZero() && time.Now().After(cur.expires) {
		cur = &scan{done: make(chan struct{})}
		c.current = cur
		c.walks++
		go s.runScan(cur)
	}
	c.mu.Unlock()
	select {
	case <-cur.done:
		return slices.Clone(cur.items), cur.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// runScan has its own deadline, so that one impatient caller cannot spoil the cache.
func (s *Store) runScan(out *scan) {
	ctx, cancel := context.WithTimeout(context.Background(), s.list.limits.timeout)
	defer cancel()
	out.items, out.err = s.walk(ctx)
	s.list.mu.Lock()
	out.expires = time.Now().Add(s.list.limits.ttl)
	s.list.mu.Unlock()
	close(out.done)
}

type walker struct {
	ctx    context.Context
	root   *os.Root
	limits listLimits
	items  []wire.Item
}

func (s *Store) walk(ctx context.Context) ([]wire.Item, error) {
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	defer root.Close()
	w := &walker{ctx: ctx, root: root, limits: s.list.limits, items: []wire.Item{}}
	err = w.subdirs(".", func(first string) error {
		if err := w.release(first); err != nil {
			return err
		}
		return w.subdirs(first, func(second string) error {
			if slices.Contains(imageDirs, path.Base(second)) {
				return nil
			}
			return w.release(second)
		})
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(w.items, func(a, b wire.Item) int { return strings.Compare(a.Path, b.Path) })
	return w.items, nil
}

// each reads a directory in batches and charges every entry against the budget.
func (w *walker) each(dir string, fn func(fs.DirEntry) error) error {
	f, err := w.root.OpenFile(dir, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		if dir == "." {
			return fmt.Errorf("open root directory: %w", err)
		}
		return nil // unreadable or gone: nothing to offer from here
	}
	defer f.Close()
	for {
		if err := w.ctx.Err(); err != nil {
			return fmt.Errorf("list: %w", err)
		}
		entries, err := f.ReadDir(256)
		if w.limits.entries -= len(entries); w.limits.entries < 0 {
			return errTooLarge
		}
		for _, e := range entries {
			if err := fn(e); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read directory: %w", err)
		}
	}
}

// subdirs calls fn for each visible real directory in dir.
func (w *walker) subdirs(dir string, fn func(string) error) error {
	return w.each(dir, func(e fs.DirEntry) error {
		if !e.IsDir() || !validName(e.Name()) {
			return nil
		}
		return fn(path.Join(dir, e.Name()))
	})
}

// release collects the manifests of one release directory, if it is one.
func (w *walker) release(dir string) error {
	images := dir + "/" + imageDir
	if info, err := w.root.Lstat(images); err != nil || !info.IsDir() {
		return nil
	}
	sub, err := w.root.OpenRoot(images)
	if err != nil {
		return nil
	}
	defer sub.Close()
	return w.each(images, func(e fs.DirEntry) error {
		p := images + "/" + e.Name()
		if !validPath(p) {
			return nil
		}
		if e.Type()&fs.ModeSymlink != 0 {
			if len(w.items) >= w.limits.manifests {
				return errTooLarge
			}
			w.items = append(w.items, wire.Item{Path: p, Linked: true})
			return nil
		}
		if !e.Type().IsRegular() {
			return nil
		}
		return w.add(sub, p, e.Name())
	})
}

func (w *walker) add(dir *os.Root, p, name string) error {
	if err := w.ctx.Err(); err != nil {
		return fmt.Errorf("list: %w", err)
	}
	data, info, err := readRegular(dir, name)
	if err != nil {
		return nil // oversized, unreadable or just replaced
	}
	w.limits.bytes -= int64(len(data))
	if w.limits.bytes < 0 || len(w.items) >= w.limits.manifests {
		return errTooLarge
	}
	sum := sha256.Sum256(data)
	w.items = append(w.items, wire.Item{Path: p, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), Modified: info.ModTime().UTC()})
	return nil
}
