package manifest

import (
	"strings"
	"testing"
)

// Things the parser of the routers rejects or ignores must not look fine here.
func TestWhatRoutersReject(t *testing.T) {
	good := header + entry("a") + "---\n"
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"fraction of a second": strings.Replace(good, "03:04:05", "03:04:05.5", 1),
		"huge priority":        strings.Replace(good, "PRIORITY=7", "PRIORITY="+strings.Repeat("9", 50), 1),
		"priority over a year": strings.Replace(good, "PRIORITY=7", "PRIORITY=366", 1),
		"long priority":        strings.Replace(good, "PRIORITY=7", "PRIORITY=0."+strings.Repeat("1", 20), 1),
		"size for 64 bits":     header + "a v1 " + strings.Repeat("ab", 32) + " 2147483648 a.bin\n---\n",
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	m, err := Parse([]byte(header + "old v9 " + strings.Repeat("ab", 32) + " old.bin\n" + entry("a") + "---\n"))
	if err != nil || len(m.Entries) != 1 || m.Legacy != 1 || m.Entries[0].Model != "a" {
		t.Errorf("legacy lines: %+v %v", m, err)
	}
}

func TestNamesFromComments(t *testing.T) {
	for in, want := range map[string]string{
		" alice ": "alice", "bob (signed, revoked)": "bob", "J\u00fcrgen B.": "J\u00fcrgen B.",
		"\u0430lice": "", "al\u0456ce": "al", "x\u202egnp": "x", "": "",
	} {
		if got := cleanName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
