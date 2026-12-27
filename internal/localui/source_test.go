package localui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/changes"
	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

// The source repository informs; whatever it answers, signing depends on the manifest alone.
func TestSourceNeverDecides(t *testing.T) {
	for name, fail := range map[string]error{"answers": nil, "fails": errors.New("no network")} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a := w.start(func(o *Options) {
				o.Config = &config.Config{KeyFile: w.keyPath, SourceRepo: "example/site"}
			})
			a.s.site = func(context.Context, changes.Source, string) (map[string][]byte, error) {
				return site(siteConf(w, 2)), nil
			}
			var from, to string
			a.s.changes = func(_ context.Context, src changes.Source, f, v string) (changes.Info, error) {
				from, to = f, v
				i, _ := src.Links(f, v)
				return i, fail
			}
			a.get(a.link[len(a.base):])
			d := a.open(newPath)
			if from != "1.0" || to != "2.0" {
				t.Errorf("asked for %q to %q", from, to)
			}
			if !d.CanSign || len(d.Sources) != 1 || d.Sources[0].Info == nil || (d.Sources[0].Error != "") != (fail != nil) {
				t.Errorf("%v %+v", d.CanSign, d.Sources)
			}
		})
	}
}

func TestNoSourceNoRequest(t *testing.T) {
	a := newWorld(t).start()
	a.s.changes = func(context.Context, changes.Source, string, string) (changes.Info, error) {
		t.Error("asked GitHub without being configured to")
		return changes.Info{}, nil
	}
	a.get(a.link[len(a.base):])
	if d := a.open(newPath); d.Sources != nil || d.NeedTrust {
		t.Error("shows a source")
	}
}

func siteConf(w *world, good int) string {
	return fmt.Sprintf("{ autoupdater = { branches = { stable = { name = 'stable', good_signatures = %d, pubkeys = {\n'%s',\n'%s',\n} } } } }",
		good, w.alice.Public(), w.bob.Public())
}

// Fewer signatures, other keys or other servers: the signer has to confirm that on its own.
func TestTrustChangeNeedsConfirmation(t *testing.T) {
	for name, answer := range map[string]func(w *world, version string) ([]byte, error){
		"changed": func(w *world, version string) ([]byte, error) {
			if version == "2.0" {
				return []byte(siteConf(w, 1)), nil
			}
			return []byte(siteConf(w, 2)), nil
		},
		// Whoever moves the old tag as well still has your configuration against them.
		"both changed": func(w *world, _ string) ([]byte, error) { return []byte(siteConf(w, 1)), nil },
		"unreadable":   func(*world, string) ([]byte, error) { return []byte("return evil()"), nil },
		"offline":      func(*world, string) ([]byte, error) { return nil, errors.New("no network") },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a := w.start(func(o *Options) {
				o.Config = &config.Config{KeyFile: w.keyPath, SourceRepo: "example/site"}
			})
			a.s.changes = func(_ context.Context, src changes.Source, f, v string) (changes.Info, error) {
				i, _ := src.Links(f, v)
				return i, nil
			}
			a.s.site = func(_ context.Context, _ changes.Source, version string) (map[string][]byte, error) {
				data, err := answer(w, version)
				return site(string(data)), err
			}
			r := a.post("/review", "path", newPath)
			if !strings.Contains(r.body, `name="allow_trust"`) {
				t.Fatal("no separate confirmation on the page")
			}
			d := a.lastPage().Data.(webui.ReviewData)
			if strings.Contains(name, "changed") && (len(d.Trust) != 1 || !strings.Contains(r.body, "1 instead of 2 signatures needed")) {
				t.Errorf("%q", d.Trust)
			}
			a.refused(a.confirm(d), http.StatusConflict, "update servers")
			if r := a.confirm(d, "allow_trust", "1"); r.status != http.StatusOK {
				t.Fatal(r.status)
			}
		})
	}
}

// Older hardware stays on an older release, and the newest complete release may lack it altogether.
func TestMixedVersions(t *testing.T) {
	entry := func(model, version string) manifest.Entry { return manifest.Entry{Model: model, Version: version} }
	newest := &manifest.Manifest{Entries: []manifest.Entry{entry("new", "v3-main")}}
	mixed := &manifest.Manifest{Entries: []manifest.Entry{entry("new", "v2"), entry("old", "v1"), entry("older", "v1")}}
	p := predecessors{}
	p.add(newest)
	now := &manifest.Manifest{Entries: []manifest.Entry{entry("new", "v4"), entry("old", "v1"), entry("older", "v1"), entry("fresh", "v4")}}
	if p.covers(now) {
		t.Fatal("covers models it does not know")
	}
	p.add(mixed)
	got := p.steps(now)
	want := []webui.SourceChange{{From: "v1", To: "v1", Models: 2}, {From: "v3-main", To: "v4", Models: 1}, {To: "v4", Models: 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	if v := now.Versions(); len(v) != 2 || v[0] != "v4" {
		t.Fatal(v)
	}
}

func site(conf string) map[string][]byte { return map[string][]byte{"site.conf": []byte(conf)} }

func TestTrustListSaysThingsOnce(t *testing.T) {
	var l trustList
	for _, v := range []string{"v1", "v2"} {
		for _, b := range []string{"stable", "testing"} {
			l.add(manifest.Change{Branch: b, What: "new signer x"}, v)
		}
	}
	l.add(manifest.Change{Branch: "stable", What: "branch removed"}, "v2")
	if got := l.lines(); !reflect.DeepEqual(got, []string{"stable, testing in v1, v2: new signer x", "stable in v2: branch removed"}) {
		t.Fatalf("%q", got)
	}
}

// The same version with another image is the oldest trick: it is a step of its own and needs a confirmation.
func TestRebuiltImages(t *testing.T) {
	old := manifest.Entry{Model: "a", Version: "v1", SHA256: "one"}
	p := predecessors{"a": old, "b": {Model: "b", Version: "v1"}}
	now := old
	now.SHA256 = "two"
	got := p.steps(&manifest.Manifest{Entries: []manifest.Entry{now, {Model: "b", Version: "v1"}}})
	if len(got) != 2 || !got[0].Rebuilt || got[1].Rebuilt {
		t.Fatalf("%+v", got)
	}
}

// A destination that lists many copies of a release and then fails must not hide what the others hold.
func TestHostileDestinationCannotHidePredecessor(t *testing.T) {
	for _, tc := range []struct {
		copies               int
		fails, found, warned bool
	}{{10, false, true, false}, {10, true, true, false}, {40, true, false, true}} {
		a := newWorld(t).start()
		a.one.set(func() {
			a.one.failCopies = tc.fails
			for i := range tc.copies {
				a.one.files[fmt.Sprintf("z%02d/sysupgrade/stable.manifest", i)] = a.one.files[oldPath]
			}
		})
		d := a.open(newPath)
		if (d.Previous != nil) != tc.found || d.NeedTrust != tc.warned || (d.TrustError != "") != tc.warned {
			t.Errorf("%+v: %v %v %q", tc, d.Previous != nil, d.NeedTrust, d.TrustError)
		}
	}
}

// A destination must not swap the newest release for an older one between the overview and the comparison.
func TestSwappedPredecessor(t *testing.T) {
	w := newWorld(t)
	a := w.start()
	older := manifestText(t, "2025-06-01", "0.5", w.alice, w.bob)
	a.one.set(func() {
		a.one.files["z01/sysupgrade/stable.manifest"] = a.one.files[oldPath]
		a.one.swap = older
	})
	d := a.open(newPath)
	if d.Previous == nil || d.Previous.Entries[0].Version != "1.0" {
		t.Fatalf("%+v %q", d.Previous, d.TrustError)
	}
}
