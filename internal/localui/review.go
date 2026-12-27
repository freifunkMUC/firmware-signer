package localui

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

const (
	reviewLife = 10 * time.Minute
	maxReviews = 32
)

// review is what one confirmation page showed. All fields below data are guarded by revMu.
type review struct {
	data            webui.ReviewData // never changed after creation
	needUnreachable bool
	needOlder       bool
	before          predecessors

	expires   time.Time
	claimed   bool // a signature is being or has been made
	signature *gluonsig.Signature
	results   []webui.DestinationResult
}

type copyOf struct {
	name string
	m    *manifest.Manifest
	err  error
}

func fetchParsed(ctx context.Context, d dest.Destination, p string) (*manifest.Manifest, error) {
	raw, err := d.Fetch(ctx, p)
	if err != nil {
		return nil, err
	}
	// The destination may reuse its buffer, and these bytes may get signed.
	return manifest.Parse(bytes.Clone(raw))
}

func (s *Server) fetchAll(ctx context.Context, p string) []copyOf {
	copies := make([]copyOf, len(s.dests))
	var wg sync.WaitGroup
	for i, d := range s.dests {
		wg.Go(func() {
			m, err := fetchParsed(ctx, d, p)
			copies[i] = copyOf{d.Name(), m, err}
		})
	}
	wg.Wait()
	return copies
}

func (s *Server) review(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), fetchTimeout)
	defer cancel()
	c := s.catalogNow(ctx, true)
	i := slices.IndexFunc(c.Releases, func(rel catalog.Release) bool { return rel.Path == r.PostForm.Get("path") })
	if i < 0 {
		s.message(w, http.StatusNotFound, "danger", "No destination lists this manifest.")
		return
	}
	rev, flash, err := s.newReview(ctx, c, c.Releases[i].Path)
	if err != nil {
		s.message(w, http.StatusBadGateway, "danger", short(err))
		return
	}
	s.keep(rev)
	s.page(w, http.StatusOK, "review", "Review "+rev.data.Release.Path, rev.data, flash...)
}

// newReview fetches the manifest everywhere and decides whether it may be signed.
func (s *Server) newReview(ctx context.Context, c *catalog.Catalog, p string) (*review, []webui.Flash, error) {
	copies := s.fetchAll(ctx, p)
	// A destination whose list failed counts as unreadable, even if this one file came through.
	listErrors := map[string]error{}
	for _, e := range c.Errors {
		listErrors[e.Destination] = e.Err
	}
	var flash []webui.Flash
	warn := func(kind, text string) { flash = append(flash, webui.Flash{Kind: kind, Text: text}) }
	var m *manifest.Manifest
	rev := &review{before: predecessors{}, expires: s.now().Add(reviewLife)}
	differ := false
	for _, cp := range copies {
		switch {
		case cp.err != nil:
			continue
		case m == nil:
			m = cp.m
		case !bytes.Equal(m.Body, cp.m.Body):
			differ = true
		}
	}
	for _, cp := range copies {
		if err := cmp.Or(cp.err, listErrors[cp.name]); err != nil {
			rev.needUnreachable = true
			warn("warning", "Destination "+cp.name+" could not be read: "+short(err))
		}
	}
	if m == nil {
		return nil, nil, errors.New("no destination delivered a readable manifest")
	}
	policy, known := s.policies[m.Branch]
	rev.data = webui.ReviewData{Release: s.release(p, m, policy, copies, differ), Manifest: m, ReviewID: randomHex(16)}
	for i, cp := range rev.data.Release.Copies {
		rev.data.Release.Copies[i].Err = cmp.Or(cp.Err, listErrors[cp.Destination])
	}
	s.compare(ctx, c, rev)
	s.addSource(ctx, rev)
	if s.buildInfo().State == buildModified {
		warn("warning", "This program does not match its release. Do not sign unless you know why.")
	}
	if s.buildInfo().State == buildUnknown {
		warn("warning", "It is not known whether this program matches its release.")
	}
	if rev.needOlder {
		warn("danger", "Downgrade warning: this manifest is older than the newest complete one of branch "+m.Branch+".")
	}
	if base := path.Base(p); base != m.Branch+".manifest" {
		warn("warning", "The file is called "+base+" but the manifest is for branch "+m.Branch+".")
	}
	rev.data.WhyNot = s.whyNot(policy, known, copies, differ)
	rev.data.CanSign = rev.data.WhyNot == ""
	if differ {
		warn("danger", "The destinations have different contents under this name.")
	}
	return rev, flash, nil
}

func (s *Server) whyNot(p manifest.Policy, known bool, copies []copyOf, differ bool) string {
	switch {
	case differ:
		return "The destinations have different manifests. Fix that before anyone signs."
	case !known:
		return "The site configuration has no policy for this branch."
	case !slices.ContainsFunc(p.Signers, func(x manifest.Signer) bool { return x.Key == s.pub }):
		return "Your key is not a signing key of this branch."
	case !slices.ContainsFunc(copies, func(c copyOf) bool { return c.err == nil && !signedBy(c.m, s.pub) }):
		return "Your signature is already there."
	}
	return ""
}

func signedBy(m *manifest.Manifest, key gluonsig.PublicKey) bool {
	return slices.ContainsFunc(m.SignatureLines, func(line string) bool {
		sig, err := gluonsig.ParseSignature(line)
		return err == nil && gluonsig.Verify(key, m.Body, sig)
	})
}

// release describes what was just fetched; a signer counts only if every copy has its signature.
func (s *Server) release(p string, m *manifest.Manifest, policy manifest.Policy, copies []copyOf, differ bool) catalog.Release {
	rel := catalog.Release{
		Path: p, Branch: m.Branch, Date: m.Date, Entries: len(m.Entries),
		BodySHA256: m.BodySHA256(), BodiesDiffer: differ,
	}
	rel.Versions = m.Versions()
	rel.Version = strings.Join(rel.Versions, " + ")
	var readable []catalog.Copy
	for _, cp := range copies {
		c := catalog.Copy{Destination: cp.name, Err: cp.err}
		if cp.err == nil {
			c.SHA256 = cp.m.BodySHA256()
			c.Status = manifest.Evaluate(cp.m, policy)
			readable = append(readable, c)
		}
		rel.Copies = append(rel.Copies, c)
	}
	rel.Status = catalog.Combine(policy, readable, differ)
	return rel
}

// compare finds the newest complete manifest of the branch and lists what changes against it. Every copy
// counts for itself: one destination must not be able to hide what another one holds.
func (s *Server) compare(ctx context.Context, c *catalog.Catalog, rev *review) {
	m := rev.data.Manifest
	// By content, not by path: the destinations are not trusted. What they serve now must be what they listed, and
	// copies of one release under many names must not use up the limit.
	type candidate struct {
		body  string
		date  time.Time
		paths []string
	}
	var found []*candidate
	for _, r := range c.Releases {
		for _, x := range r.Copies {
			if !x.Status.Complete || x.Branch != m.Branch || x.Body == m.BodySHA256() {
				continue
			}
			i := slices.IndexFunc(found, func(f *candidate) bool { return f.body == x.Body })
			if i < 0 {
				i, found = len(found), append(found, &candidate{body: x.Body, date: x.Date})
			}
			if !slices.Contains(found[i].paths, r.Path) {
				found[i].paths = append(found[i].paths, r.Path)
			}
		}
	}
	if len(found) == 0 {
		return
	}
	own := func(f *candidate) bool {
		return slices.ContainsFunc(f.paths, func(p string) bool { return !s.otherLine(rev.data.Release.Path, p) })
	}
	slices.SortStableFunc(found, func(a, b *candidate) int {
		if own(a) != own(b) { // the own line first
			if own(a) {
				return -1
			}
			return 1
		}
		return b.date.Compare(a.date)
	})
	rev.needOlder = own(found[0]) && m.Date.Before(found[0].date)
	attempts := 0
	for i, f := range found {
		if i >= maxPredecessors || rev.before.covers(m) {
			break
		}
		var old *manifest.Manifest
		for _, p := range f.paths {
			if attempts++; attempts > maxAttempts {
				break
			}
			for _, cp := range s.fetchAll(ctx, p) {
				// Checked again here: only a verified manifest is shown as the predecessor.
				if cp.err == nil && cp.m.Branch == m.Branch && cp.m.BodySHA256() == f.body &&
					manifest.Evaluate(cp.m, s.policies[m.Branch]).Complete {
					old = cp.m
				}
			}
			if old != nil {
				break
			}
		}
		if old == nil {
			rev.data.TrustError = "an earlier complete release could not be read again"
			continue
		}
		rev.before.add(old)
		if rev.data.Previous == nil && own(f) {
			rev.data.Previous = old
			rev.data.Added, rev.data.Removed, rev.data.Changed = diff(old.Entries, m.Entries)
		}
	}
}

// otherLine says whether the configuration names both manifests, in different top directories: two lines of firmware may
// use the same branch names. Only the configuration decides, the destinations are not trusted.
func (s *Server) otherLine(a, b string) bool {
	top := func(p string) string { d, _, _ := strings.Cut(p, "/"); return d }
	return top(a) != top(b) && slices.Contains(s.named, a) && slices.Contains(s.named, b)
}

func diff(old, new []manifest.Entry) (added, removed, changed []manifest.Entry) {
	before := map[string]manifest.Entry{}
	for _, e := range old {
		before[e.Model] = e
	}
	seen := map[string]bool{}
	for _, e := range new {
		seen[e.Model] = true
		if was, ok := before[e.Model]; !ok {
			added = append(added, e)
		} else if was != e {
			changed = append(changed, e)
		}
	}
	for _, e := range old {
		if !seen[e.Model] {
			removed = append(removed, e)
		}
	}
	return added, removed, changed
}

// keep stores a review and drops expired ones, and the oldest if there are too many.
func (s *Server) keep(rev *review) {
	s.revMu.Lock()
	defer s.revMu.Unlock()
	oldest := ""
	for id, r := range s.reviews {
		if s.now().After(r.expires) {
			delete(s.reviews, id)
		} else if oldest == "" || r.expires.Before(s.reviews[oldest].expires) {
			oldest = id
		}
	}
	if len(s.reviews) >= maxReviews {
		delete(s.reviews, oldest)
	}
	s.reviews[rev.data.ReviewID] = rev
}

// find must be called with revMu held.
func (s *Server) find(id string) (*review, bool) {
	r, ok := s.reviews[id]
	if !ok || s.now().After(r.expires) {
		delete(s.reviews, id)
		return nil, false
	}
	return r, true
}
