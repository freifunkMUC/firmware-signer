package manifest

import (
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
)

var (
	keyA = public("11")
	keyB = public("22")
	keyC = public("33")
)

func public(b string) string {
	k, err := gluonsig.ParsePrivateKey([]byte(strings.Repeat(b, 32)))
	if err != nil {
		panic(err)
	}
	return k.Public().String()
}

func conf() string {
	return `{
  site_name = 'Example', -- not { a table
  ssid = "a\"}b\195\188",
  n = -0.5 * (2 + 3), flag = true,
  autoupdater = {
    enabled = 1,
    branch = 'stable',
    branches = {
      stable = {
        name = 'stable',
        mirrors = { 'http://example.org/{', --[[ } ]] [==[x]]==] },
        -- good_signatures = 1,
        good_signatures = 2,
        pubkeys = {
          '` + keyA + `', -- alice
          -- '` + keyC + `', -- carol
          --[[
          '` + keyC + `',
          ]]
          "` + keyB + `" -- bob B.
        },
      },
      ["testing"] = { name = "testing"; good_signatures = 1; pubkeys = { '` + keyA + `', '` + keyB + `', -- two
      } },
    },
  },
}
`
}

func TestParseSiteConf(t *testing.T) {
	for _, src := range []string{conf(), "return " + conf(), "\ufeff" + strings.ReplaceAll(conf(), "\n", "\r\n")} {
		p, err := ParseSiteConf([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		s := p["stable"]
		if len(p) != 2 || s.Branch != "stable" || s.Good != 2 || len(s.Signers) != 2 {
			t.Fatalf("parsed %+v", p)
		}
		if s.Signers[0].Name != "alice" || s.Signers[1].Name != "bob B." || s.Signers[1].Key.String() != keyB {
			t.Fatalf("signers %+v", s.Signers)
		}
		if ts := p["testing"]; ts.Signers[0].Name != "" || ts.Signers[1].Name != "" {
			t.Fatalf("ambiguous comment used: %+v", ts.Signers)
		}
	}
}

func TestSignerNameIsCleaned(t *testing.T) {
	p, err := ParseSiteConf([]byte(strings.Replace(conf(), "-- alice", "-- alice"+strings.Repeat("x", 100)+"\u202e", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if n := p["stable"].Signers[0].Name; n != "alice"+strings.Repeat("x", maxName-5) {
		t.Fatalf("name %q", n)
	}
}

func TestParseSiteConfRefuses(t *testing.T) {
	r := func(old, new string) string { return strings.Replace(conf(), old, new, 1) }
	cases := map[string]string{
		"empty":                 "",
		"no autoupdater":        "{ a = 1 }",
		"no branches":           "{ autoupdater = { branches = {} } }",
		"good missing":          r("        good_signatures = 2,\n", ""),
		"good zero":             r("good_signatures = 2", "good_signatures = 0"),
		"good above keys":       r("good_signatures = 2", "good_signatures = 3"),
		"good expression":       r("good_signatures = 2", "good_signatures = 2 - 1"),
		"good string":           r("good_signatures = 2", "good_signatures = '2'"),
		"good twice":            r("good_signatures = 2,", "good_signatures = 2, good_signatures = 1,"),
		"good twice by bracket": r("good_signatures = 2,", "good_signatures = 2, ['good_signatures'] = 1,"),
		"escaped twice":         r("good_signatures = 2,", `good_signatures = 2, ["good\x5fsignatures"] = 1,`),
		"computed key":          r("enabled = 1,", "['bran' .. 'ches'] = {},"),
		"autoupdater twice":     r("flag = true,", "autoupdater = {},"),
		"branch twice":          r(`["testing"]`, "stable"),
		"duplicate pubkey":      r(keyB, keyA),
		"duplicate pubkey case": r(keyB, strings.ToUpper(keyA)),
		"no name":               r("name = 'stable',", ""),
		"pubkeys variable":      r(`"testing"; good_signatures = 1; pubkeys = {`, `"testing"; good_signatures = 1; pubkeys = keys or {`),
		"concatenated pubkey":   r("-- alice\n", "\n .. '', \n"),
		"table or":              r("enabled = 1,", "") + " or {}",
		"missing separator":     r(`', -- alice`, `' -- alice`),
		"bad branch key":        r(`["testing"]`, `["te st"]`),
		"function":              r("flag = true", "flag = function() end"),
		"unbalanced":            r("(2 + 3)", "(2 + 3}"),
		"unterminated string":   r("'Example'", "'Example"),
		"unterminated comment":  conf() + "--[[",
		"CR in comment":         r("-- alice", "-- alice\r good_signatures = 1,"),
		"unknown escape":        r(`a\"`, `a\u{41}`),
		"trailing content":      conf() + "x = 1",
		"truncated":             conf()[:len(conf())/2],
		"too large":             conf() + strings.Repeat(" ", maxSiteConf),
	}
	for name, src := range cases {
		if p, err := ParseSiteConf([]byte(src)); err == nil {
			t.Errorf("%s: accepted %d branches", name, len(p))
		}
	}
}

func FuzzParseSiteConf(f *testing.F) {
	f.Add([]byte(conf()))
	f.Add([]byte("{autoupdater={branches={a={name='a',good_signatures=1,pubkeys={'" + keyA + "'}}}}}"))
	f.Add([]byte("--[==[ [["))
	f.Fuzz(func(t *testing.T, src []byte) {
		p, err := ParseSiteConf(src)
		if err != nil {
			return
		}
		for name, pol := range p {
			if pol.Branch != name || pol.Good < 1 || pol.Good > len(pol.Signers) || len(uniqueSigners(pol.Signers)) != len(pol.Signers) {
				t.Fatalf("broken policy %+v", pol)
			}
		}
	})
}

func TestTrustChanges(t *testing.T) {
	parse := func(src string) map[string]Policy {
		p, err := ParseSiteConf([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := parse(conf())
	if len(old["stable"].Mirrors) != 2 || old["stable"].Mirrors[0] != "http://example.org/{" {
		t.Fatalf("mirrors %q", old["stable"].Mirrors)
	}
	// Another name for the same key, moved lines and other settings are no change.
	same := strings.Replace(strings.Replace(conf(), "-- alice", "-- al", 1), "'Example'", "'Other'", 1)
	if c := TrustChanges(old, parse(same)); len(c) != 0 {
		t.Fatal(c)
	}
	for want, src := range map[string]string{
		"stable: 1 instead of 2 signatures needed":            strings.Replace(conf(), "        good_signatures = 2", "        good_signatures = 1", 1),
		"stable: new update server http://evil.example/":      strings.Replace(conf(), "mirrors = {", "mirrors = { 'http://evil.example/',", 1),
		"stable: update server removed: http://example.org/{": strings.Replace(conf(), "'http://example.org/{',", "", 1),
		"stable: new signer " + keyC + " (mallory)":           strings.Replace(conf(), "pubkeys = {\n", "pubkeys = {\n'"+keyC+"', -- mallory\n", 1),
		"stable: signer removed: " + keyA + " (alice)":        strings.Replace(strings.Replace(conf(), "'"+keyA+"', -- alice", "", 1), "good_signatures = 2", "good_signatures = 1", 2),
		"testing: branch removed":                             conf()[:strings.Index(conf(), `["testing"]`)] + "} } }",
	} {
		c := words(TrustChanges(old, parse(src)))
		if !strings.Contains(strings.Join(c, "\n")+"\n", want+"\n") {
			t.Errorf("%q not in %q", want, c)
		}
	}
}

// One broken key must not lock out everybody else, but it is named and never counts.
func TestUnusableKey(t *testing.T) {
	for _, bad := range []string{keyB[2:], "zz" + keyB[2:], strings.Repeat("0", 64), ""} {
		src := strings.Replace(conf(), "pubkeys = {\n", "pubkeys = {\n'"+bad+"', -- broken\n", 1)
		p, err := ParseSiteConf([]byte(src))
		if err != nil {
			t.Fatalf("%q: %v", bad, err)
		}
		old, _ := ParseSiteConf([]byte(conf()))
		if len(p["stable"].Unusable) != 1 || len(p["stable"].Signers) != len(old["stable"].Signers) || p["stable"].Signers[0].Name != "alice" {
			t.Errorf("%+v", p["stable"])
		}
		if c := words(TrustChanges(old, p)); len(c) != 1 || !strings.Contains(c[0], "not a valid one") {
			t.Errorf("%q", c)
		}
	}
	// Too few usable keys left: no release could ever be complete.
	if _, err := ParseSiteConf([]byte(strings.Replace(conf(), keyB, "zz", 1))); err == nil {
		t.Error("accepted")
	}
}
