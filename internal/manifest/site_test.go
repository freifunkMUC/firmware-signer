package manifest

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestParseSite(t *testing.T) {
	parse := func(site, domain string) (map[string]Policy, error) {
		return ParseSite(map[string][]byte{"site.conf": []byte(site), "domains/a.conf": []byte(domain), "domains/README": []byte("no Lua")})
	}
	plain := "{ domain_names = { a = 'A' }, x = f(1) }"
	old, err := parse(conf(), plain)
	if err != nil {
		t.Fatal(err)
	}
	evil := "{ autoupdater = { branches = { stable = { mirrors = { 'http://evil.example/' } } } } }"
	now, err := parse(conf(), evil)
	if err != nil {
		t.Fatal(err)
	}
	if got := words(TrustChanges(old, now)); !slices.Equal(got, []string{"stable: new update server domains/a.conf: http://evil.example/"}) {
		t.Fatalf("%q", got)
	}
	for _, bad := range []string{
		"", "return evil()", "{ autoupdater = f() }", "{ autoupdater = { branch = 'stable' } }",
		"{ autoupdater = { branches = { stable = { good_signatures = 1 } } } }",
		"{ autoupdater = { branches = { other = { mirrors = {} } } } }",
		"{ x = 1, -- \r autoupdater = {}\n }",
	} {
		if _, err := parse(conf(), bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := ParseSite(nil); err == nil {
		t.Error("accepted a missing site.conf")
	}
}

func TestTrustDefaultAndProtocol(t *testing.T) {
	set := func(def string, mirror string) map[string]Policy {
		s := regexp.MustCompile(`branch = ['"]\w+['"]`).ReplaceAllString(conf(), "branch = '"+def+"'")
		p, err := ParseSiteConf([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		a := p["stable"]
		a.Mirrors = []string{mirror}
		p["stable"] = a
		return p
	}
	if got := TrustChanges(set("stable", "http://a.example/x"), set("stable", "//a.example/x")); got != nil {
		t.Errorf("%q", got)
	}
	got := words(TrustChanges(set("none", "//a.example/x"), set("stable", "//a.example/x")))
	if !slices.Equal(got, []string{"stable: now the branch that routers follow by default"}) {
		t.Errorf("%q", got)
	}
}

func words(changes []Change) []string {
	var out []string
	for _, c := range changes {
		out = append(out, c.Branch+": "+c.What)
	}
	return out
}

func TestDefaultBranchRules(t *testing.T) {
	with := func(site, mk string) map[string]Policy {
		p, err := ParseSite(map[string][]byte{"site.conf": []byte(site), "Makefile": []byte(mk)})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	mk := "GLUON_GIT_REF := v1.0 # pinned\nifneq (,$(TAG))\n\tGLUON_AUTOUPDATER_BRANCH := stable\nendif\n"
	old := with(conf(), mk)
	if c := TrustChanges(old, with(conf(), strings.Replace(mk, "v1.0", "v1.1", 1)+"\n# a comment\n")); c != nil {
		t.Errorf("%q", c)
	}
	for text, want := range map[string]string{mk: "v1.0", "": "", mk + "GLUON_GIT_REF ?= v1.0\nGLUON_GIT_REF=abc\n": "v1.0, abc", "X := ${GLUON_GIT_REF}\n": ""} {
		if got := with(conf(), text)["stable"].Gluon; got != want {
			t.Errorf("Gluon %q, want %q", got, want)
		}
	}
	for _, bad := range []string{"", strings.Replace(mk, "ifneq", "ifeq", 1), strings.Replace(mk, ":= stable", ":= testing", 1),
		mk + "P := GLUON_AUTO\noverride $(P)UPDATER_BRANCH := testing\n", mk + "P := GLUON_AUTO\n$(P)UPDATER_BRANCH := testing\n", mk + "include extra.mk\n",
		mk + "P := GLUON_AUTO\n%: $(P)UPDATER_BRANCH := testing\n", mk + "SHELL := ./sh\n", strings.Replace(mk, "v1.0", "$(shell ./x)", 1),
		mk + "# \\\n", strings.Replace(mk, "endif", "# tidy \\\r\nendif", 1)} {
		if c := TrustChanges(old, with(conf(), bad)); len(c) != len(old) {
			t.Errorf("%q", c)
		}
	}
	args := mk + "ARGS = A=1 \\\n  B=2 \\\n  C=3\n"
	for _, cut := range []string{"\n", "# tidy\n"} {
		if c := TrustChanges(with(conf(), args), with(conf(), strings.Replace(args, "  B=2", cut+"  B=2", 1))); len(c) != len(old) {
			t.Errorf("a cut line was not noticed: %q", c)
		}
	}
	// A site.conf of its own says nothing about make files.
	local, _ := ParseSiteConf([]byte(conf()))
	if c := TrustChanges(local, old); c != nil {
		t.Errorf("%q", c)
	}
	gone := regexp.MustCompile(`branch = ['"]\w+['"],?`).ReplaceAllString(conf(), "")
	if c := words(TrustChanges(old, with(gone, mk))); len(c) != 1 || !strings.Contains(c[0], "no longer the default") {
		t.Errorf("%q", c)
	}
	trick := regexp.MustCompile(`branch = (['"]\w+['"])`).ReplaceAllString(conf(), "branch = $1 and 'testing'")
	if _, err := ParseSiteConf([]byte(trick)); trick == conf() || err == nil {
		t.Error("accepted a computed default branch")
	}
}
