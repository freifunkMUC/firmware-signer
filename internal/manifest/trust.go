package manifest

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

var protocol = regexp.MustCompile(`https?://`)

// Change is one difference in who may sign or where updates come from.
type Change struct{ Branch, What string }

// TrustChanges lists in words what differs in who may sign and where updates come from. These are the
// settings somebody has to change to take over the routers of a network.
func TrustChanges(old, now map[string]Policy) []Change {
	var out []Change
	names := slices.Collect(maps.Keys(old))
	for n := range now {
		if _, ok := old[n]; !ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	hasDefault := false
	for _, p := range now {
		hasDefault = hasDefault || p.Default
	}
	for _, n := range names {
		add := func(format string, a ...any) { out = append(out, Change{n, fmt.Sprintf(format, a...)}) }
		a, before := old[n]
		b, after := now[n]
		if !after {
			add("branch removed")
			continue
		}
		if b.Default && !a.Default {
			add("now the branch that routers follow by default")
		}
		if a.Default && !b.Default && !hasDefault {
			add("no longer the default branch, and no other one is named")
		}
		if before && a.Versioned && a.Build != b.Build {
			add("Makefile or site.mk changed: they can set another default branch, or change anything in the build")
		}
		if !before {
			who := make([]string, len(b.Signers))
			for i, s := range b.Signers {
				who[i] = fmt.Sprintf("%.8s %s", s.Key, s.Name)
			}
			add("new branch, %d of %d signatures needed: %s; updates from %s", b.Good, len(who), strings.Join(who, ", "), strings.Join(b.Mirrors, ", "))
			continue
		}
		if a.Good != b.Good {
			add("%d instead of %d signatures needed", b.Good, a.Good)
		}
		for _, s := range missing(b.Signers, a.Signers) {
			add("new signer %s", describe(s))
		}
		for _, s := range missing(a.Signers, b.Signers) {
			add("signer removed: %s", describe(s))
		}
		for _, k := range b.Unusable {
			if !slices.Contains(a.Unusable, k) {
				add("new key %s, which is not a valid one", k)
			}
		}
		for _, m := range b.Mirrors {
			if !slices.ContainsFunc(a.Mirrors, sameServer(m)) {
				add("new update server %s", m)
			}
		}
		for _, m := range a.Mirrors {
			if !slices.ContainsFunc(b.Mirrors, sameServer(m)) {
				add("update server removed: %s", m)
			}
		}
	}
	return out
}

// sameServer ignores the protocol: Gluon releases want it written differently, and signatures protect the rest.
func sameServer(m string) func(string) bool {
	bare := protocol.ReplaceAllString(m, "//")
	return func(x string) bool { return protocol.ReplaceAllString(x, "//") == bare }
}

// missing compares keys only: names are comments.
func missing(from, in []Signer) []Signer {
	return slices.DeleteFunc(slices.Clone(from), func(s Signer) bool {
		return slices.ContainsFunc(in, func(x Signer) bool { return x.Key == s.Key })
	})
}

func describe(s Signer) string {
	if s.Name == "" {
		return s.Key.String()
	}
	return s.Key.String() + " (" + s.Name + ")"
}
