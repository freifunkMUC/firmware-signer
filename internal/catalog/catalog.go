// Package catalog combines the manifests of all destinations into an overview.
package catalog

import (
	"cmp"
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

// Reasons for a Copy.Err besides transport and parse errors.
var (
	ErrMissing     = errors.New("manifest is missing on this destination")
	ErrUnreachable = errors.New("destination could not be listed")
	ErrLinked      = errors.New("manifest is a symbolic link, which is neither read nor signed")
	ErrEmpty       = errors.New("no manifest found, expected <release>/sysupgrade/<branch>.manifest below the root")
	ErrNoPolicy    = errors.New("branch is not in site.conf")
)

// perDestination bounds parallel fetches; sshd drops too many new connections.
const perDestination = 4

// Copy is one destination's view of a release.
type Copy struct {
	Destination string
	SHA256      string    // of the whole file
	Body        string    // SHA-256 without the signatures
	Branch      string    // of this copy, the destinations may disagree
	Date        time.Time // of this copy
	Status      manifest.Status
	Err         error
}

// Release is one manifest path across all destinations.
type Release struct {
	Path, Version, Branch string   // Version joins all of Versions
	Versions              []string // the one with most models first
	Date                  time.Time
	Entries               int
	BodySHA256            string // empty if the bodies differ
	Copies                []Copy
	BodiesDiffer          bool
	Status                manifest.Status // signatures valid on EVERY destination
}

// DestinationError says why a destination could not be listed.
type DestinationError struct {
	Destination string
	Err         error
}

// Catalog is a snapshot of all destinations. Check Errors before calling anything complete.
type Catalog struct {
	Releases []Release
	Errors   []DestinationError
	Updated  time.Time
}

// listing is what one destination answered, and then what was fetched from it.
type listing struct {
	items map[string]wire.Item
	err   error
	docs  map[string]document
}

type document struct {
	sha string
	m   *manifest.Manifest
	err error
}

// Build lists and fetches from all destinations in parallel. A path matches an ignore
// pattern if the pattern matches it or one of its leading directories.
func Build(ctx context.Context, ds []dest.Destination, policies map[string]manifest.Policy, ignore []string) *Catalog {
	listings := make([]listing, len(ds))
	var wg sync.WaitGroup
	for i, d := range ds {
		wg.Go(func() { listings[i] = load(ctx, d, ignore) })
	}
	wg.Wait()

	c := &Catalog{Updated: time.Now()}
	paths := map[string]bool{}
	for i, l := range listings {
		if l.err != nil {
			c.Errors = append(c.Errors, DestinationError{ds[i].Name(), l.err})
		}
		// Without this, a wrong directory would look as if everything was signed.
		if l.err == nil && len(l.items) == 0 {
			c.Errors = append(c.Errors, DestinationError{ds[i].Name(), ErrEmpty})
		}
		for p := range l.items {
			paths[p] = true
		}
	}
	for p := range paths {
		c.Releases = append(c.Releases, release(p, ds, listings, policies))
	}
	slices.SortFunc(c.Releases, func(a, b Release) int {
		return cmp.Or(b.Date.Compare(a.Date), strings.Compare(b.Path, a.Path))
	})
	return c
}

// Ignored says whether a pattern matches a manifest path or one of the directories above it.
func Ignored(p string, patterns []string) bool {
	for _, pattern := range patterns {
		for prefix := p; prefix != "." && prefix != "/"; prefix = path.Dir(prefix) {
			if ok, _ := path.Match(pattern, prefix); ok {
				return true
			}
		}
	}
	return false
}

func load(ctx context.Context, d dest.Destination, ignore []string) listing {
	l := listing{items: map[string]wire.Item{}, docs: map[string]document{}}
	items, err := d.List(ctx)
	if err != nil {
		l.err = err
		return l
	}
	for _, item := range items {
		if !Ignored(item.Path, ignore) {
			l.items[item.Path] = item
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, perDestination)
	for p, item := range l.items {
		if item.Linked {
			mu.Lock()
			l.docs[p] = document{err: ErrLinked}
			mu.Unlock()
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			doc := manifests.get(ctx, d, item)
			mu.Lock()
			defer mu.Unlock()
			l.docs[p] = doc
		})
	}
	wg.Wait()
	return l
}

func release(p string, ds []dest.Destination, listings []listing, policies map[string]manifest.Policy) Release {
	r := Release{Path: p}
	var first *manifest.Manifest
	for i, d := range ds {
		copied := Copy{Destination: d.Name()}
		doc, ok := listings[i].docs[p]
		switch {
		case listings[i].err != nil:
			copied.Err = ErrUnreachable
		case !ok:
			copied.Err = ErrMissing
		case doc.err != nil:
			copied.Err = doc.err
		default:
			copied.SHA256, copied.Body, copied.Branch, copied.Date = doc.sha, doc.m.BodySHA256(), doc.m.Branch, doc.m.Date
			if first == nil {
				first = doc.m
				r.describe(first)
			} else if first.BodySHA256() != doc.m.BodySHA256() {
				r.BodiesDiffer = true
			}
			if policy, known := policies[doc.m.Branch]; known {
				copied.Status = manifest.Evaluate(doc.m, policy)
			} else {
				copied.Err = ErrNoPolicy
			}
		}
		r.Copies = append(r.Copies, copied)
	}
	if first != nil {
		if policy, known := policies[r.Branch]; known {
			r.Status = combine(policy, r.Copies, r.BodiesDiffer)
		}
	}
	if r.BodiesDiffer {
		r.BodySHA256 = ""
	}
	return r
}

func (r *Release) describe(m *manifest.Manifest) {
	r.Branch, r.Date, r.Entries, r.BodySHA256 = m.Branch, m.Date, len(m.Entries), m.BodySHA256()
	r.Versions = m.Versions()
	r.Version = strings.Join(r.Versions, " + ")
}

// combine counts a signature only if every copy carries it and all bodies agree.
func combine(policy manifest.Policy, copies []Copy, differ bool) manifest.Status {
	var s manifest.Status
	everywhere := !differ
	for _, c := range copies {
		everywhere = everywhere && c.Err == nil
		s.Unknown = max(s.Unknown, c.Status.Unknown)
		s.Duplicates = max(s.Duplicates, c.Status.Duplicates)
	}
	seen := map[gluonsig.PublicKey]bool{}
	for _, signer := range policy.Signers {
		if seen[signer.Key] {
			continue
		}
		seen[signer.Key] = true
		signed := everywhere
		for _, c := range copies {
			signed = signed && hasKey(c.Status.SignedBy, signer.Key)
		}
		if signed {
			s.SignedBy = append(s.SignedBy, signer)
		} else {
			s.Missing = append(s.Missing, signer)
		}
	}
	s.Needed = max(0, max(policy.Good, 1)-len(s.SignedBy))
	s.Complete = everywhere && s.Needed == 0
	return s
}

func hasKey(signers []manifest.Signer, key gluonsig.PublicKey) bool {
	return slices.ContainsFunc(signers, func(s manifest.Signer) bool { return s.Key == key })
}

func (c *Catalog) filter(keep func(Release) bool) []Release {
	var out []Release
	for _, r := range c.Releases {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

// MissingFor lists the releases still lacking this key's signature somewhere.
// Releases with differing bodies are never signable and only appear in Conflicting.
func (c *Catalog) MissingFor(key gluonsig.PublicKey) []Release {
	return c.filter(func(r Release) bool { return !r.BodiesDiffer && hasKey(r.Status.Missing, key) })
}

// Incomplete lists the releases without enough signatures on every destination.
func (c *Catalog) Incomplete() []Release {
	return c.filter(func(r Release) bool { return !r.Status.Complete })
}

// Conflicting lists the releases whose bodies differ between destinations.
func (c *Catalog) Conflicting() []Release {
	return c.filter(func(r Release) bool { return r.BodiesDiffer })
}
