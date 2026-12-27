package manifest

import (
	"bytes"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
)

var sum = strings.Repeat("ab", 32)

const header = "BRANCH=stable\nDATE=2026-01-02 03:04:05+00:00\nPRIORITY=7\n\n"

func entry(model string) string { return model + " v1.0 " + sum + " 100 gluon-" + model + ".bin\n" }

func sample() string { return header + entry("tp-link-a") + entry("x86-64") + "---\n" }

func TestParse(t *testing.T) {
	legacy := "old v1.0 " + sum + " old.bin\nold v1.0 " + sum + sum + " old.bin\n"
	raw := header + "# comment\n" + entry("a") + entry("a") + legacy + "\n---\n" + strings.Repeat("0", 128) + "\n\ngarbage\n"
	m, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.Branch != "stable" || m.Priority != "7" || m.Date.Unix() != 1767323045 || len(m.Entries) != 2 || m.Legacy != 2 {
		t.Fatalf("parsed %+v", m)
	}
	if m.Entries[0].Size != 100 || len(m.SignatureLines) != 2 {
		t.Fatalf("parsed %+v", m)
	}
	body, _, _ := strings.Cut(raw, "---\n")
	if string(m.Body) != body || string(m.Raw) != raw || len(m.BodySHA256()) != 64 {
		t.Fatal("body is not everything above the separator")
	}
}

func TestParseCopies(t *testing.T) {
	raw := []byte(sample())
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = 'X'
	_ = append(m.Body, "xxxx"...)
	if string(m.Raw) != sample() {
		t.Fatal("Raw changed from outside")
	}
}

func TestParseRefuses(t *testing.T) {
	ok := sample()
	r := func(old, new string) string { return strings.Replace(ok, old, new, 1) }
	cases := map[string]string{
		"empty":                "",
		"no final newline":     strings.TrimSuffix(ok, "\n"),
		"no separator":         strings.TrimSuffix(ok, "---\n"),
		"two separators":       ok + "---\n",
		"separator with space": r("---", "--- "),
		"CR":                   r("\n", "\r\n"),
		"NUL":                  r("x86", "x\x0086"),
		"tab":                  r(" v1.0", "\tv1.0"),
		"escape":               ok + "\x1b[2J\n",
		"non ascii":            r("x86", "x\u202e86"),
		"too large":            ok + strings.Repeat("a\n", maxSize/2),
		"long line":            r("---\n", "#"+strings.Repeat("a", maxLine)+"\n---\n"),
		"too many signatures":  ok + strings.Repeat("a\n", maxSignatureLines+1),
		"no branch":            r("BRANCH=stable\n", ""),
		"no date":              r("DATE=2026-01-02 03:04:05+00:00\n", ""),
		"no priority":          r("PRIORITY=7\n", ""),
		"branch twice":         r("\n", "\nBRANCH=stable\n"),
		"late header":          r("---", "PRIORITY=0\n---"),
		"unknown header":       r("\n", "\nFOO=1\n"),
		"branch path":          r("=stable", "=../stable"),
		"branch empty":         r("=stable", "="),
		"bad date":             r("2026-01-02 ", "2026-01-02T"),
		"bad priority":         r("=7", "=nan"),
		"no empty line":        "BRANCH=stable\nDATE=2026-01-02 03:04:05+00:00\nPRIORITY=7\n---\n",
		"no entries":           header + "---\n",
		"three fields":         r("---", "a b c\n---"),
		"six fields":           r(".bin", ".bin x"),
		"short checksum":       r(sum, sum[2:]),
		"non hex checksum":     r(sum, "zz"+sum[2:]),
		"sha512 with size":     r(sum, sum+sum),
		"zero size":            r(" 100 ", " 0 "),
		"signed size":          r(" 100 ", " +100 "),
		"huge size":            r(" 100 ", " 99999999999999999999 "),
		"file with slash":      r("gluon-", "x/gluon-"),
		"file dot dot":         r("gluon-tp-link-a.bin", ".."),
		"file backslash":       r("gluon-", `x\gluon-`),
		"model markup":         r("x86-64 ", "<x> "),
		"conflicting model":    r("---", strings.Replace(entry("x86-64"), "100", "101", 1)+"---"),
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAppend(t *testing.T) {
	raw := []byte(sample())
	var s gluonsig.Signature
	s[0] = 0xab
	out, err := Append(raw, s)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != sample()+s.String()+"\n" || !bytes.Equal(raw, []byte(sample())) {
		t.Fatalf("got %q", out)
	}
	if _, err := Append([]byte("x"), s); err == nil {
		t.Error("appended to garbage")
	}
	full := sample() + strings.Repeat("a\n", maxSignatureLines)
	if _, err := Append([]byte(full), s); err == nil {
		t.Error("appended to a full manifest")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(sample()))
	f.Add([]byte(sample() + strings.Repeat("0", 128) + "\n"))
	f.Add([]byte("---\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := Parse(raw)
		if err != nil {
			return
		}
		if !bytes.Equal(m.Raw, raw) || !bytes.HasPrefix(m.Raw, m.Body) ||
			!bytes.HasPrefix(m.Raw[len(m.Body):], []byte("---\n")) || !bytes.HasSuffix(m.Body, []byte("\n")) {
			t.Fatal("Raw and Body disagree")
		}
		out, err := Append(raw, gluonsig.Signature{})
		if err != nil {
			return
		}
		n, err := Parse(out)
		if err != nil || !bytes.HasPrefix(out, raw) || len(n.SignatureLines) != len(m.SignatureLines)+1 || !bytes.Equal(n.Body, m.Body) {
			t.Fatal("append broke the manifest", err)
		}
	})
}
