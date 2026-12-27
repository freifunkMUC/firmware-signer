package localui

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

const (
	// One release line may lack the hardware of another, so the newest complete manifest is not enough.
	maxPredecessors = 6
	maxAttempts     = 30
	maxSteps        = 6 // GitHub allows 60 requests an hour without a login
)

// predecessors holds, per model, the entry in the newest complete manifest that has the model.
type predecessors map[string]manifest.Entry

func (p predecessors) add(m *manifest.Manifest) {
	for _, e := range m.Entries {
		if _, ok := p[e.Model]; !ok {
			p[e.Model] = e
		}
	}
}

func (p predecessors) covers(m *manifest.Manifest) bool {
	return !slices.ContainsFunc(m.Entries, func(e manifest.Entry) bool { _, ok := p[e.Model]; return !ok })
}

// steps groups the models by the version they come from and the one they get. Another image under the same version
// is a step of its own.
func (p predecessors) steps(m *manifest.Manifest) []webui.SourceChange {
	var out []webui.SourceChange
	seen := map[string]bool{}
	for _, e := range m.Entries {
		if seen[e.Model] {
			continue
		}
		seen[e.Model] = true
		before, known := p[e.Model]
		from, rebuilt := before.Version, known && before.Version == e.Version && before != e
		i := slices.IndexFunc(out, func(c webui.SourceChange) bool { return c.From == from && c.To == e.Version && c.Rebuilt == rebuilt })
		if i < 0 {
			i = len(out)
			out = append(out, webui.SourceChange{From: from, To: e.Version, Rebuilt: rebuilt})
		}
		out[i].Models++
	}
	slices.SortStableFunc(out, func(a, b webui.SourceChange) int { return cmp.Compare(b.Models, a.Models) })
	return out
}

// addSource adds what the source repository says. It never allows anything; changed signers or update servers
// need one more confirmation.
func (s *Server) addSource(ctx context.Context, rev *review) {
	d := &rev.data
	var trust trustList
	steps := rev.before.steps(d.Manifest)
	for _, c := range steps {
		if c.Rebuilt {
			trust.add(manifest.Change{Branch: d.Manifest.Branch, What: fmt.Sprintf("other images for %d models than in the last complete release, but the same version", c.Models)}, c.To)
		}
	}
	d.Trust = trust.lines()
	d.NeedTrust = len(d.Trust) > 0 || d.TrustError != ""
	if !s.source.Set() {
		return
	}
	d.Sources = steps
	if len(d.Sources) > maxSteps {
		d.TrustError = fmt.Sprintf("the manifest mixes %d version steps, more than %d", len(d.Sources), maxSteps)
		d.NeedTrust = true
		return
	}
	for i := range d.Sources {
		c := &d.Sources[i]
		s.commits(ctx, c)
		found, err := s.trustChanges(ctx, c, d.Manifest)
		for _, t := range found {
			trust.add(t, c.To)
		}
		if err != nil && d.TrustError == "" {
			d.TrustError = short(err)
		}
	}
	d.Trust = trust.lines()
	d.NeedTrust = len(d.Trust) > 0 || d.TrustError != ""
}

// trustList says each change once, with all branches and versions it is found in: a wall of text is not read.
type trustList []struct {
	what               string
	branches, versions []string
}

func (l *trustList) add(c manifest.Change, version string) {
	i := 0
	for i < len(*l) && (*l)[i].what != c.What {
		i++
	}
	if i == len(*l) {
		*l = append(*l, make(trustList, 1)...)
		(*l)[i].what = c.What
	}
	e := &(*l)[i]
	if !slices.Contains(e.branches, c.Branch) {
		e.branches = append(e.branches, c.Branch)
	}
	if !slices.Contains(e.versions, version) {
		e.versions = append(e.versions, version)
	}
}

func (l trustList) lines() []string {
	var out []string
	for _, e := range l {
		out = append(out, fmt.Sprintf("%s in %s: %s", strings.Join(e.branches, ", "), strings.Join(e.versions, ", "), e.what))
	}
	return out
}

func (s *Server) commits(ctx context.Context, c *webui.SourceChange) {
	if c.From == c.To {
		return
	}
	info, err := s.changes(ctx, s.source, c.From, c.To)
	if info.Repo != "" {
		c.Info = &info
	}
	if err != nil {
		c.Error = short(err)
	}
}

// trustChanges compares with what enough signers agreed to for the same models before. New models are
// compared with the configured rules.
func (s *Server) trustChanges(ctx context.Context, c *webui.SourceChange, m *manifest.Manifest) ([]manifest.Change, error) {
	old := s.policies
	if c.From != "" {
		var err error
		if old, err = s.policiesOf(ctx, c.From); err != nil {
			return nil, err
		}
		if p, ok := old[m.Branch]; ok {
			st := manifest.Evaluate(m, p)
			c.Routers = &st
			c.GluonFrom = p.Gluon
		}
	}
	if c.From == c.To && !c.Rebuilt {
		return nil, nil // the same images that were signed before
	}
	now, err := s.policiesOf(ctx, c.To)
	if err != nil {
		return nil, err
	}
	c.GluonTo = now[m.Branch].Gluon
	c.MakeChanged = old[m.Branch].Versioned && old[m.Branch].Build != now[m.Branch].Build
	out := manifest.TrustChanges(old, now)
	// The old version comes from the same repository. Your own configuration does not have to.
	for _, t := range manifest.TrustChanges(s.policies, now) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out, nil
}

func (s *Server) policiesOf(ctx context.Context, version string) (map[string]manifest.Policy, error) {
	s.revMu.Lock()
	p, ok := s.confs[version]
	s.revMu.Unlock()
	if ok {
		return p, nil
	}
	files, err := s.site(ctx, s.source, version)
	if err != nil {
		return nil, fmt.Errorf("site.conf of %q: %w", version, err)
	}
	if p, err = manifest.ParseSite(files); err != nil {
		return nil, fmt.Errorf("site.conf of %q: %w", version, err)
	}
	s.revMu.Lock()
	s.confs[version] = p
	s.revMu.Unlock()
	return p, nil
}
