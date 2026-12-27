package manifest

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
)

const (
	maxSiteConf = 1 << 20
	maxName     = 64
)

var goodRE = regexp.MustCompile(`^[1-9][0-9]{0,3}$`)

type confParser struct {
	*lexer
	i        int
	policies map[string]Policy
	standard string // the branch routers follow unless told otherwise
	domain   bool   // a file from domains/: may only replace mirrors
}

// ParseSiteConf reads autoupdater.branches from a Gluon site.conf without running it.
// Only literal tables are understood; everything unclear is an error.
func ParseSiteConf(src []byte) (map[string]Policy, error) {
	if len(src) > maxSiteConf {
		return nil, fmt.Errorf("site.conf is larger than %d bytes", maxSiteConf)
	}
	l, err := tokenize(string(src))
	if err != nil {
		return nil, fmt.Errorf("site.conf: %w", err)
	}
	p := &confParser{lexer: l, policies: map[string]Policy{}}
	if err := p.parse(); err != nil {
		return nil, fmt.Errorf("site.conf line %d: %w", p.peek(0).line, err)
	}
	return p.policies, nil
}

// ParseSite reads site.conf and the domain files next to it. Gluon lets a domain replace the update servers of a
// branch, they are added to the branch with the name of the file.
func ParseSite(files map[string][]byte) (map[string]Policy, error) {
	policies, err := ParseSiteConf(files["site.conf"])
	if err != nil {
		return nil, err
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if name == "site.conf" || !strings.HasSuffix(name, ".conf") {
			continue
		}
		if len(files[name]) > maxSiteConf {
			return nil, fmt.Errorf("%q is larger than %d bytes", name, maxSiteConf)
		}
		l, err := tokenize(string(files[name]))
		if err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		p := &confParser{lexer: l, policies: map[string]Policy{}, domain: true}
		if err := p.parse(); err != nil {
			return nil, fmt.Errorf("%q line %d: %w", name, p.peek(0).line, err)
		}
		for branch, d := range p.policies {
			pol, ok := policies[branch]
			if !ok {
				return nil, fmt.Errorf("%q: branch %s is not in site.conf", name, branch)
			}
			for _, m := range d.Mirrors {
				pol.Mirrors = append(pol.Mirrors, name+": "+m)
			}
			policies[branch] = pol
		}
	}
	for name, pol := range policies {
		pol.Build, pol.Gluon, pol.Versioned = makeRules(files), gluonRef(files), true
		policies[name] = pol
	}
	return policies, nil
}

// MakeFiles may set GLUON_AUTOUPDATER_BRANCH, which Gluon prefers over the default branch in site.conf.
var MakeFiles = []string{"Makefile", "site.mk"}

// ordinary are lines that change with every release and can do nothing else: plain values, comments, empty lines.
var ordinary = regexp.MustCompile(`^\s*(#.*)?$|^(GLUON_GIT_REF|GLUON_RELEASE\w*|GLUON_PRIORITY)\s*[:?]?=\s*[\w.~:/+-]*\s*(#.*)?$`)

// makeRules returns the make files without ordinary lines. There are too many ways to set a variable to look for them.
func makeRules(files map[string][]byte) string {
	var out strings.Builder
	for _, name := range MakeFiles {
		joined := false
		for l := range strings.Lines(string(files[name])) {
			// A backslash or carriage return may join lines. Such a line is never ordinary, nor is the one after it:
			// an empty line there would cut off the rest.
			l = strings.TrimRight(l, "\n")
			special := strings.ContainsAny(l, "\\\r")
			if special || joined || !ordinary.MatchString(l) {
				out.WriteString(name + ":" + l + "\n")
			}
			joined = special
		}
	}
	return out.String()
}

var gluonLine = regexp.MustCompile(`(?m)^[^\S\n]*GLUON_GIT_REF[^\S\n]*[:?+]*=([^#\n]*)`)

// gluonRef returns the Gluon version as it is written. If it is set more than once, all of them.
func gluonRef(files map[string][]byte) string {
	var out []string
	for _, name := range MakeFiles {
		for _, m := range gluonLine.FindAllStringSubmatch(string(files[name]), -1) {
			if v := strings.TrimSpace(m[1]); v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return strings.Join(out, ", ")
}

func (p *confParser) peek(n int) token {
	return p.tokens[min(p.i+n, len(p.tokens)-1)]
}

func (p *confParser) take() token {
	t := p.peek(0)
	p.i = min(p.i+1, len(p.tokens)-1)
	return t
}

func isPunct(t token, s string) bool { return t.kind == tPunct && t.text == s }

func isSeparator(t token) bool { return isPunct(t, ",") || isPunct(t, ";") || isPunct(t, "}") }

func (p *confParser) parse() error {
	if t := p.peek(0); t.kind == tName && t.text == "return" {
		p.take()
	}
	err := p.table(func(key string) error {
		if key != "autoupdater" {
			return p.skip()
		}
		return p.autoupdater()
	})
	if err != nil {
		return err
	}
	if p.peek(0).kind != tEOF {
		return errors.New("unexpected content after the table")
	}
	if pol, ok := p.policies[p.standard]; ok {
		pol.Default = true
		p.policies[p.standard] = pol
	}
	if len(p.policies) == 0 && !p.domain {
		return errors.New("no autoupdater branches")
	}
	return nil
}

// table walks a table constructor. field gets the key ("" if positional) and consumes the value.
func (p *confParser) table(field func(key string) error) error {
	if !isPunct(p.take(), "{") {
		return errors.New("expected a literal table")
	}
	seen := map[string]bool{}
	for !isPunct(p.peek(0), "}") {
		key, err := p.key()
		if err != nil {
			return err
		}
		if key != "" {
			if seen[key] {
				return fmt.Errorf("duplicate key %q", key)
			}
			seen[key] = true
		}
		if err := field(key); err != nil {
			return err
		}
		t := p.peek(0)
		if !isSeparator(t) {
			return errors.New("expected a plain value followed by a separator")
		}
		if !isPunct(t, "}") {
			p.take()
		}
	}
	p.take()
	return nil
}

// key consumes `name =` or `[literal] =`. Computed keys could overwrite others unnoticed.
func (p *confParser) key() (string, error) {
	t := p.peek(0)
	switch {
	case t.kind == tName && isPunct(p.peek(1), "=") && !isPunct(p.peek(2), "="):
		p.i += 2
		return t.text, nil
	case isPunct(t, "["):
		k := p.peek(1)
		if (k.kind != tString && k.kind != tNumber) || k.text == "" || !isPunct(p.peek(2), "]") || !isPunct(p.peek(3), "=") {
			return "", errors.New("unsupported table key")
		}
		p.i += 4
		if k.kind == tNumber {
			return "[" + k.text + "]", nil
		}
		return k.text, nil
	}
	return "", nil
}

// skip consumes a value we do not care about, balancing brackets.
func (p *confParser) skip() error {
	var open []string
	closing := map[string]string{"{": "}", "(": ")", "[": "]"}
	for n := 0; ; n++ {
		t := p.peek(0)
		if len(open) == 0 && isSeparator(t) {
			if n == 0 {
				return errors.New("missing value")
			}
			return nil
		}
		switch {
		case t.kind == tEOF:
			return errors.New("unexpected end of file")
		case t.kind == tName && t.text == "function":
			return errors.New("functions are not supported")
		case t.kind != tPunct:
		case closing[t.text] != "":
			open = append(open, closing[t.text])
		case t.text == "}" || t.text == ")" || t.text == "]":
			if len(open) == 0 || open[len(open)-1] != t.text {
				return errors.New("unbalanced brackets")
			}
			open = open[:len(open)-1]
		}
		p.take()
	}
}

func (p *confParser) autoupdater() error {
	return p.table(func(key string) error {
		switch key {
		case "":
			return errors.New("unnamed value in autoupdater")
		case "branch":
			t := p.peek(0)
			if t.kind != tString || p.domain {
				return errors.New("branch must be a string and is only allowed in site.conf")
			}
			if !isSeparator(p.peek(1)) {
				return errors.New("branch must be a plain string")
			}
			p.standard = t.text
		case "branches":
			return p.table(p.branch)
		}
		return p.skip()
	})
}

func (p *confParser) branch(name string) error {
	if !branchRE.MatchString(name) {
		return fmt.Errorf("invalid branch key %q", name)
	}
	pol := Policy{Branch: name}
	var hasName bool
	err := p.table(func(key string) error {
		if p.domain && key != "mirrors" {
			return fmt.Errorf("%q is only allowed in site.conf", key)
		}
		switch key {
		case "":
			return errors.New("unnamed value in a branch")
		case "name":
			t := p.take()
			hasName = t.kind == tString && t.text != ""
			if !hasName {
				return errors.New("name must be a string")
			}
		case "good_signatures":
			t := p.take()
			if t.kind != tNumber || !goodRE.MatchString(t.text) {
				return errors.New("good_signatures must be a positive integer")
			}
			pol.Good, _ = strconv.Atoi(t.text)
		case "mirrors":
			return p.mirrors(&pol)
		case "pubkeys":
			return p.pubkeys(&pol)
		default:
			return p.skip()
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("branch %s: %w", name, err)
	}
	if !p.domain && (!hasName || pol.Good == 0 || pol.Good > len(pol.Signers)) {
		return fmt.Errorf("branch %s: needs name and good_signatures between 1 and the number of pubkeys (%d)", name, len(pol.Signers))
	}
	p.policies[name] = pol
	return nil
}

func (p *confParser) mirrors(pol *Policy) error {
	return p.table(func(key string) error {
		t := p.take()
		if key != "" || t.kind != tString {
			return errors.New("mirrors must be a list of strings")
		}
		pol.Mirrors = append(pol.Mirrors, t.text)
		return nil
	})
}

func (p *confParser) pubkeys(pol *Policy) error {
	seen := map[gluonsig.PublicKey]bool{}
	var lines []int
	err := p.table(func(key string) error {
		t := p.take()
		if key != "" || t.kind != tString {
			return errors.New("pubkeys must be a list of strings")
		}
		k, err := gluonsig.ParsePublicKey(t.text)
		if err != nil || len(t.text) != 64 || !k.Valid() {
			// Routers skip such a key with a warning. Skipped here as well, it can neither sign nor be missing.
			pol.Unusable = append(pol.Unusable, fmt.Sprintf("%.16q", t.text))
			return nil
		}
		if seen[k] {
			return errors.New("duplicate public key")
		}
		seen[k] = true
		pol.Signers = append(pol.Signers, Signer{Key: k})
		lines = append(lines, t.line)
		return nil
	})
	if err != nil {
		return err
	}
	p.nameSigners(pol, lines)
	return nil
}

// nameSigners takes the name from the comment behind a key. With several keys on a line it is unclear whose it is.
func (p *confParser) nameSigners(pol *Policy, lines []int) {
	count := map[int]int{}
	for _, l := range lines {
		count[l]++
	}
	names := map[int]string{}
	for _, c := range p.comments {
		names[c.line] = cleanName(c.text)
	}
	for i, l := range lines {
		if count[l] == 1 {
			pol.Signers[i].Name = names[l]
		}
	}
	// Comments are not protected by anything, so two keys must never look like one person.
	same := map[string]int{}
	for _, s := range pol.Signers {
		same[strings.ToLower(s.Name)]++
	}
	for i, s := range pol.Signers {
		if s.Name != "" && same[strings.ToLower(s.Name)] > 1 {
			pol.Signers[i].Name = s.Name + " " + s.Key.String()[:8]
		}
	}
}

// cleanName keeps the leading part that looks like a name: Latin letters, digits and a few signs. Remarks
// like "(revoked)" and letters of other scripts that imitate Latin ones end it.
func cleanName(s string) string {
	s = strings.TrimSpace(s)
	end := strings.IndexFunc(s, func(r rune) bool {
		return !unicode.Is(unicode.Latin, r) && !(r >= '0' && r <= '9') && !strings.ContainsRune(" ._@+-", r)
	})
	if end >= 0 {
		s = s[:end]
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:min(len(r), maxName)]))
}
