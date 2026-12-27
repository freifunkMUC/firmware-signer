package webui

import (
	"net/url"
	"slices"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
)

type overview struct {
	Catalog                      *catalog.Catalog
	Mine, Incomplete, Rest       []catalog.Release
	Branch, Missing              string
	Branches, Signers            []string
	Filtered, Empty, Unavailable bool
	Links                        map[string]string // version to its release page
}

func newOverview(d OverviewData) overview {
	q, _ := url.ParseQuery(d.Filter) // a broken filter only filters less
	o := overview{Catalog: d.Catalog, Branch: q.Get("branch"), Missing: q.Get("missing")}
	o.Filtered = o.Branch != "" || o.Missing != ""
	all := slices.Concat(d.Mine, d.Others)
	if d.Catalog != nil {
		all = slices.Concat(all, d.Catalog.Releases)
		o.Unavailable = len(d.Catalog.Errors) > 0
	}
	o.Branches, o.Signers = filterChoices(all, o.Branch, o.Missing)
	o.Links = map[string]string{}
	for _, r := range all {
		for _, v := range r.Versions {
			if l, ok := d.Source.Links("", v); ok {
				o.Links[v] = l.ReleaseURL
			}
		}
	}
	o.Mine = o.filter(d.Mine)
	for _, r := range o.filter(d.Others) {
		if r.Status.Complete && !troubled(r) {
			o.Rest = append(o.Rest, r)
		} else {
			o.Incomplete = append(o.Incomplete, r)
		}
	}
	o.Empty = len(o.Mine)+len(o.Incomplete)+len(o.Rest) == 0
	return o
}

// troubled releases are never folded away.
func troubled(r catalog.Release) bool {
	return r.BodiesDiffer || slices.ContainsFunc(r.Copies, func(c catalog.Copy) bool { return c.Err != nil })
}

func (o overview) filter(in []catalog.Release) []catalog.Release {
	var out []catalog.Release
	for _, r := range in {
		if o.Branch != "" && r.Branch != o.Branch {
			continue
		}
		if o.Missing != "" && !missing(r, o.Missing) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func missing(r catalog.Release, name string) bool {
	for _, s := range r.Status.Missing {
		if s.Name == name {
			return true
		}
	}
	return false
}

// filterChoices lists what can be picked, including the current choice.
func filterChoices(rs []catalog.Release, branch, signer string) (branches, signers []string) {
	branches, signers = []string{branch}, []string{signer}
	for _, r := range rs {
		branches = append(branches, r.Branch)
		for _, s := range r.Status.Missing {
			signers = append(signers, s.Name)
		}
	}
	return unique(branches), unique(signers)
}

func unique(s []string) []string {
	slices.Sort(s)
	return slices.DeleteFunc(slices.Compact(s), func(v string) bool { return v == "" })
}

type versionLink struct{ Version, URL string }

type linkedRelease struct {
	Release catalog.Release
	Links   []versionLink
}

func linked(o overview, r catalog.Release) linkedRelease {
	out := linkedRelease{Release: r}
	for _, v := range r.Versions {
		if l := o.Links[v]; l != "" {
			out.Links = append(out.Links, versionLink{v, l})
		}
	}
	return out
}
