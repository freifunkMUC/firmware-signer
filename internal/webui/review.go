package webui

import (
	"slices"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/manifest"
)

type change struct {
	Entry manifest.Entry
	Old   *manifest.Entry
}

type review struct {
	ReviewData
	Hash                         string
	Versions                     []string
	Models                       int
	Changes                      []change
	Older, Unreachable, Signable bool
	Warnings                     []string
}

func newReview(d ReviewData) review {
	r := review{ReviewData: d}
	m := d.Manifest
	if m == nil {
		return r
	}
	r.Hash = m.BodySHA256()
	r.Versions, r.Models = summarise(m.Entries)
	r.Changes = changedEntries(d.Changed, d.Previous)
	// The server enforces both; the page only has to ask for them.
	r.Older = d.Previous != nil && m.Date.Before(d.Previous.Date)
	for _, c := range d.Release.Copies {
		r.Unreachable = r.Unreachable || c.Err != nil
	}
	r.Signable = d.CanSign && !d.Release.BodiesDiffer && d.ReviewID != ""
	r.Warnings = warnings(r)
	return r
}

func summarise(entries []manifest.Entry) (versions []string, models int) {
	var names []string
	for _, e := range entries {
		versions = append(versions, e.Version)
		names = append(names, e.Model)
	}
	return unique(versions), len(unique(names))
}

func changedEntries(changed []manifest.Entry, previous *manifest.Manifest) []change {
	old := map[string]manifest.Entry{}
	if previous != nil {
		for _, e := range previous.Entries {
			old[e.Model] = e
		}
	}
	var out []change
	for _, e := range changed {
		c := change{Entry: e}
		if o, ok := old[e.Model]; ok {
			c.Old = &o
		}
		out = append(out, c)
	}
	return out
}

func warnings(r review) []string {
	var w []string
	add := func(cond bool, text string) {
		if cond {
			w = append(w, text)
		}
	}
	add(r.Manifest.Legacy > 0, plural(r.Manifest.Legacy, "line")+" in the old format without a size. Current routers ignore them, their models get no update.")
	m := r.Manifest
	add(r.Release.BodiesDiffer, "The destinations hold different manifests under this path. Signing is not possible until they agree.")
	add(r.Unreachable, "At least one destination cannot be reached. Its copy was not compared with what you see here.")
	add(r.Older, "This manifest is OLDER than the last complete release of this branch. It could be a downgrade or a replay.")
	add(r.Previous == nil, "There is no earlier complete release of this branch to compare with.")
	add(len(r.Removed) > 0, "Models of the previous release are missing here. Those devices will get no update.")
	add(len(r.Versions) > 1, "The images do not all have the same version.")
	add(len(r.Versions) == 1 && r.Release.Version != "" && r.Versions[0] != r.Release.Version,
		"The version of the images differs from the version of the release.")
	add(r.Release.Branch != m.Branch, "The branch in the manifest differs from the branch of the release.")
	add(len(m.Entries) == 0, "This manifest contains no images.")
	add(m.Date.After(now().Add(time.Hour)), "The manifest is dated in the future.")
	add(r.Release.Status.Unknown > 0, "There are signatures that belong to no configured key.")
	add(r.Release.Status.Duplicates > 0, "There are duplicate signatures; each key counts once.")
	return slices.Clip(w)
}
