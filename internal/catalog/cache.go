package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"

	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

const maxCacheBytes = 64 << 20

// cache holds parsed manifests under the destination and the hash computed here. A claimed hash only hits if
// this very destination delivered these bytes before: what one has shown proves nothing about another.
type cache struct {
	mu      sync.Mutex
	entries map[string]*manifest.Manifest
	flights map[string]*flight
	size    int
}

// flight makes identical files be fetched once; a failed fetch is retried by the next caller.
type flight struct {
	sync.Mutex
	users int
}

var manifests = &cache{}

func (c *cache) join(key string) *flight {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.flights == nil {
		c.flights = map[string]*flight{}
	}
	f := c.flights[key]
	if f == nil {
		f = &flight{}
		c.flights[key] = f
	}
	f.users++
	return f
}

func (c *cache) leave(key string, f *flight) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f.users--; f.users == 0 {
		delete(c.flights, key)
	}
}

func (c *cache) lookup(key string) *manifest.Manifest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries[key]
}

func (c *cache) store(key string, m *manifest.Manifest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil || c.size+len(m.Raw) > maxCacheBytes {
		c.entries, c.size = map[string]*manifest.Manifest{}, 0
	}
	if c.entries[key] == nil {
		c.entries[key] = m
		c.size += len(m.Raw)
	}
}

func (c *cache) get(ctx context.Context, d dest.Destination, item wire.Item) document {
	key := func(sha string) string { return d.Name() + "\x00" + sha }
	f := c.join(key(item.SHA256))
	defer c.leave(key(item.SHA256), f)
	f.Lock()
	defer f.Unlock()
	if m := c.lookup(key(item.SHA256)); m != nil {
		return document{sha: item.SHA256, m: m}
	}
	raw, err := d.Fetch(ctx, item.Path)
	if err != nil {
		return document{err: err}
	}
	// The file may have changed since it was listed, so the fetched bytes decide.
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])
	m, err := manifest.Parse(raw)
	if err != nil {
		return document{err: parseError{dest.CleanText(err.Error())}}
	}
	c.store(key(sha), m)
	return document{sha: sha, m: m}
}

// parseError carries the filtered text of a parser complaint about foreign input.
type parseError struct{ text string }

func (e parseError) Error() string { return "invalid manifest: " + e.text }
