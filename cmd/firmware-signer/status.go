package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
)

type report struct {
	Notes    []string        `json:"notes,omitempty"`
	Updated  time.Time       `json:"updated"`
	Releases []releaseReport `json:"releases"` // incomplete ones only
	Signers  []signerReport  `json:"signers"`
	Errors   []string        `json:"errors"`
}

type releaseReport struct {
	Path     string   `json:"path"`
	Version  string   `json:"version"`
	Branch   string   `json:"branch"`
	SignedBy []string `json:"signed_by"`
	Missing  []string `json:"missing"`
	Needed   int      `json:"needed"`
}

type signerReport struct {
	Name    string   `json:"name"`
	Key     string   `json:"key"`
	Missing []string `json:"missing"` // manifest paths
}

func runStatus(ctx context.Context, e env, args []string) (int, error) {
	fs := newFlagSet(e, "status")
	flagPath := fs.String("config", "", "configuration file (env "+configEnv+")")
	asJSON := fs.Bool("json", false, "print JSON")
	timeout := fs.Duration("timeout", 2*time.Minute, "give up after this time")
	if err := parseFlags(fs, args); err != nil {
		return exitError, err
	}
	path, err := configPath(*flagPath, e.getenv)
	if err != nil {
		return exitError, err
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	c, err := loadClient(ctx, path)
	if err != nil {
		return exitError, err
	}
	cat := catalog.Build(ctx, c.destinations, c.policies, c.config.Ignore)
	r := buildReport(cat, c.policies)
	if ctx.Err() != nil {
		r.Errors = append(r.Errors, "incomplete overview: "+ctx.Err().Error())
	}
	if *asJSON {
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(r)
	} else {
		err = writeText(e.stdout, r)
	}
	if err != nil {
		return exitError, fmt.Errorf("write the overview: %w", err)
	}
	return r.exitCode(), nil
}

// exitCode ranks errors above missing signatures: with an error the overview may lack some.
func (r report) exitCode() int {
	switch {
	case len(r.Errors) > 0:
		return exitError
	case len(r.Releases) > 0:
		return exitMissing
	}
	return exitOK
}

func buildReport(cat *catalog.Catalog, policies map[string]manifest.Policy) report {
	r := report{Updated: cat.Updated, Releases: []releaseReport{}, Signers: []signerReport{}, Errors: []string{}}
	for _, e := range cat.Errors {
		r.Errors = append(r.Errors, fmt.Sprintf("%s: %v", e.Destination, e.Err))
	}
	for _, rel := range cat.Releases {
		r.Errors = append(r.Errors, releaseErrors(rel, policies)...)
	}
	for _, rel := range cat.Incomplete() {
		// Without signers nobody can sign it; it is listed as an error above.
		if _, ok := policies[rel.Branch]; !ok {
			continue
		}
		r.Releases = append(r.Releases, releaseReport{
			Path: rel.Path, Version: rel.Version, Branch: rel.Branch,
			SignedBy: signerNames(rel.Status.SignedBy), Missing: signerNames(rel.Status.Missing),
			Needed: rel.Status.Needed,
		})
	}
	for _, name := range slices.Sorted(maps.Keys(policies)) {
		if u := policies[name].Unusable; len(u) > 0 {
			r.Notes = append(r.Notes, fmt.Sprintf("site.conf names keys for %s that are not valid, routers skip them: %s", name, strings.Join(u, ", ")))
		}
	}
	for _, s := range allSigners(policies) {
		sr := signerReport{Name: s.Name, Key: s.Key.String(), Missing: []string{}}
		for _, rel := range cat.MissingFor(s.Key) {
			sr.Missing = append(sr.Missing, rel.Path)
		}
		r.Signers = append(r.Signers, sr)
	}
	return r
}

func releaseErrors(rel catalog.Release, policies map[string]manifest.Policy) []string {
	var out []string
	if _, ok := policies[rel.Branch]; !ok && rel.Branch != "" { // empty: no copy could be read
		out = append(out, fmt.Sprintf("%s: no signers for branch %q in site.conf", rel.Path, rel.Branch))
	}
	if rel.BodiesDiffer {
		out = append(out, rel.Path+": the destinations have different contents")
	}
	for _, c := range rel.Copies {
		if c.Err != nil && !errors.Is(c.Err, catalog.ErrNoPolicy) {
			out = append(out, fmt.Sprintf("%s on %s: %v", rel.Path, c.Destination, c.Err))
		}
	}
	return out
}

// allSigners returns every configured key once, ordered by name.
func allSigners(policies map[string]manifest.Policy) []manifest.Signer {
	var out []manifest.Signer
	for _, p := range policies {
		out = append(out, p.Signers...)
	}
	slices.SortFunc(out, func(a, b manifest.Signer) int {
		return cmp.Or(cmp.Compare(a.Key.String(), b.Key.String()), cmp.Compare(a.Name, b.Name))
	})
	out = slices.CompactFunc(out, func(a, b manifest.Signer) bool { return a.Key == b.Key })
	slices.SortStableFunc(out, func(a, b manifest.Signer) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func signerNames(signers []manifest.Signer) []string {
	out := []string{}
	for _, s := range signers {
		name := s.Name
		if name == "" {
			name = s.Key.String()
		}
		out = append(out, name)
	}
	return out
}

// clean keeps text from a destination from steering the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

func cleanList(s []string) string {
	if len(s) == 0 {
		return "nobody"
	}
	return clean(strings.Join(s, ", "))
}

func writeText(w io.Writer, r report) error {
	var b strings.Builder
	if len(r.Errors) > 0 {
		b.WriteString("Errors (a signature counts only if every destination has it, so the overview may be incomplete):\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "  %s\n", clean(e))
		}
		b.WriteString("\n")
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "Note: %s\n\n", clean(n))
	}
	switch {
	case len(r.Releases) == 0 && len(r.Errors) > 0:
		b.WriteString("Nothing to sign found, but see the errors above.\n")
	case len(r.Releases) == 0:
		b.WriteString("No release is missing signatures.\n")
	default:
		b.WriteString("Releases missing signatures:\n")
		for _, rel := range r.Releases {
			fmt.Fprintf(&b, "  %s (%s, %s): %d more needed\n    signed by: %s\n    missing:   %s\n",
				clean(rel.Path), clean(rel.Branch), clean(rel.Version), rel.Needed,
				cleanList(rel.SignedBy), cleanList(rel.Missing))
		}
	}
	b.WriteString("\nPer signer:\n")
	for _, s := range r.Signers {
		fmt.Fprintf(&b, "  %s (%.8s): %d not signed\n", clean(s.Name), s.Key, len(s.Missing))
		for _, p := range s.Missing {
			fmt.Fprintf(&b, "    %s\n", clean(p))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
