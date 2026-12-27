package localui

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

func lineText(t *testing.T, date, version string, models []string, signers ...*gluonsig.PrivateKey) []byte {
	t.Helper()
	body := fmt.Sprintf("BRANCH=stable\nDATE=%s 12:00:00+01:00\nPRIORITY=7\n\n", date)
	for _, m := range models {
		body += fmt.Sprintf("%s %s %s 1000 %s-%s.bin\n", m, version, strings.Repeat("ab", 32), m, version)
	}
	text := body + "---\n"
	for _, k := range signers {
		sig, err := k.Sign([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		text += sig.String() + "\n"
	}
	return []byte(text)
}

// Two lines of firmware may use the same branch names. A release of one is neither older than nor a change of the other.
func TestLinesAreNotCompared(t *testing.T) {
	const own, other, before = "main/stable/sysupgrade/stable.manifest", "next/stable/sysupgrade/stable.manifest", "v1/stable/sysupgrade/stable.manifest"
	for _, c := range []struct {
		name     string
		named    []string
		before   bool
		older    bool
		previous string
	}{
		{"both named", []string{own, other}, false, false, ""},
		{"not named", nil, false, true, "v2-next"},
		{"one named", []string{own}, false, true, "v2-next"},
		{"the other named", []string{other}, false, true, "v2-next"},
		{"own line has a predecessor", []string{own, other}, true, false, "v1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			for _, d := range []*fakeDest{w.one, w.two} {
				d.files = map[string][]byte{
					own:   lineText(t, "2026-12-01", "v2", []string{"a", "b"}),
					other: lineText(t, "2026-12-06", "v2-next", []string{"a"}, w.alice, w.bob),
				}
				if c.before {
					d.files[before] = lineText(t, "2026-11-01", "v1", []string{"a", "b"}, w.alice, w.bob)
				}
			}
			a := w.start(func(o *Options) {
				o.Config.Destinations = []config.Destination{{Name: "one", Manifests: c.named}}
			})
			a.get("/")
			d := a.open(own)
			previous := ""
			if d.Previous != nil {
				previous = d.Previous.Versions()[0]
			}
			older := false
			for _, f := range a.lastPage().Flash {
				older = older || strings.Contains(f.Text, "Downgrade")
			}
			if previous != c.previous || older != c.older {
				t.Errorf("compared with %q, downgrade warning %v", previous, older)
			}
		})
	}
}

// Every run signs with another nonce: after a repaired delivery the copies hold different lines of one key.
func TestReviewCountsKeysNotLines(t *testing.T) {
	w := newWorld(t)
	w.one.files[newPath], w.two.files[newPath] = manifestText(t, "2026-02-01", "2.0", w.bob), manifestText(t, "2026-02-01", "2.0", w.bob)
	if string(w.one.files[newPath]) == string(w.two.files[newPath]) {
		t.Skip("signatures are deterministic here")
	}
	a := w.start()
	a.get("/")
	d := a.open(newPath)
	if n := len(d.Release.Status.SignedBy); n != 1 || d.Release.Status.Needed != 1 {
		t.Error("before:", n, d.Release.Status.Needed)
	}
	if r := a.confirm(d); r.status != http.StatusOK {
		t.Fatal(r.status)
	}
	a.get("/")
	if over := a.lastPage().Data.(webui.OverviewData); len(over.Mine) != 0 {
		t.Error("still to sign:", len(over.Mine))
	}
	if d = a.open(newPath); !d.Release.Status.Complete {
		t.Error("not complete although every copy has both keys")
	}
}
