//go:build unix

package localui

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

func (a *app) body(d *fakeDest, path string) []byte {
	a.t.Helper()
	var raw []byte
	d.set(func() { raw = d.files[path] })
	m, err := manifest.Parse(raw)
	if err != nil {
		a.t.Fatal(err)
	}
	return m.Body
}

func (a *app) result() webui.ResultData { return a.lastPage().Data.(webui.ResultData) }

func TestSigningFlow(t *testing.T) {
	a := newWorld(t).start()
	if r := a.get("/"); r.status != http.StatusOK {
		t.Fatal(r.status)
	}
	page := a.lastPage()
	over := page.Data.(webui.OverviewData)
	if page.KeyName != "alice" || page.CSRF != a.csrf || len(over.Mine) != 1 || over.Mine[0].Path != newPath || len(over.Others) != 0 {
		t.Fatalf("overview: %+v %+v", page, over)
	}
	d := a.open(newPath)
	if !d.CanSign || d.Previous == nil || len(d.Changed) != 1 || len(d.Added)+len(d.Removed) != 0 || d.Release.BodiesDiffer {
		t.Fatalf("review: %+v", d)
	}
	if r := a.confirm(d); r.status != http.StatusOK {
		t.Fatal(r.status, r.body)
	}
	res := a.result()
	sig, err := gluonsig.ParseSignature(res.Signature)
	if err != nil || !res.AllGood || len(res.Destinations) != 2 || !res.Destinations[0].Verified {
		t.Fatalf("result: %+v %v", res, err)
	}
	for _, dst := range []*fakeDest{a.one, a.two} {
		if !gluonsig.Verify(a.alice.Public(), a.body(dst, newPath), sig) || dst.appended() != 1 {
			t.Fatal("not delivered to", dst.name)
		}
	}
	// Each review signs once.
	if r := a.confirm(d); r.status != http.StatusConflict || a.one.appended() != 1 {
		t.Fatal("replay accepted", r.status)
	}
	if d := a.open(newPath); d.CanSign || !strings.Contains(d.WhyNot, "already there") {
		t.Fatal("offers to sign again", d.WhyNot)
	}
}

func TestConcurrentConfirmations(t *testing.T) {
	a := newWorld(t).start()
	d := a.open(newPath)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { a.confirm(d) })
	}
	wg.Wait()
	if a.one.appended() != 1 || a.two.appended() != 1 {
		t.Fatal("signed more than once", a.one.appended())
	}
}

func TestConfirmationMustMatch(t *testing.T) {
	a := newWorld(t).start()
	d := a.open(newPath)
	a.refused(a.post("/sign", "review_id", d.ReviewID, "body_sha256", strings.Repeat("0", 64)), http.StatusConflict, "hash")
	a.refused(a.post("/sign", "review_id", d.ReviewID), http.StatusConflict, "hash")
	a.refused(a.post("/sign", "review_id", "unknown", "body_sha256", d.Release.BodySHA256), http.StatusConflict, "unknown or has expired")
	a.offset.Store(int64(reviewLife + time.Second))
	a.refused(a.confirm(d), http.StatusConflict, "expired")
}

func TestUnknownManifestPath(t *testing.T) {
	a := newWorld(t).start()
	a.refused(a.post("/review", "path", "../../etc/passwd"), http.StatusNotFound, "No destination lists")
	a.one.set(func() {
		for _, request := range a.one.requests {
			if strings.Contains(request, "passwd") {
				t.Fatal("asked a destination for an unlisted path")
			}
		}
	})
}

// What was shown is what gets signed, even if a destination changes its file afterwards.
func TestSignsTheReviewedBytes(t *testing.T) {
	a := newWorld(t).start()
	reviewed := a.body(a.one, newPath)
	d := a.open(newPath)
	for _, dst := range []*fakeDest{a.one, a.two} {
		dst.set(func() { dst.files[newPath] = manifestText(t, "2026-02-01", "6.6") })
	}
	a.confirm(d)
	res := a.result()
	sig, _ := gluonsig.ParseSignature(res.Signature)
	if !gluonsig.Verify(a.alice.Public(), reviewed, sig) || gluonsig.Verify(a.alice.Public(), a.body(a.one, newPath), sig) {
		t.Fatal("wrong bytes signed")
	}
	if res.AllGood || res.Destinations[0].Verified || !strings.Contains(res.Destinations[0].Error, "different one") {
		t.Fatalf("%+v", res.Destinations)
	}
}

func TestBodiesDiffer(t *testing.T) {
	w := newWorld(t)
	w.two.files[newPath] = manifestText(t, "2026-02-01", "6.6")
	a := w.start()
	d := a.open(newPath)
	if d.CanSign || !d.Release.BodiesDiffer {
		t.Fatalf("%+v", d)
	}
	a.refused(a.confirm(d, "allow_unreachable", "1", "allow_older", "1"), http.StatusConflict, "must not be signed")
}

func TestUnreadableDestination(t *testing.T) {
	for name, breakIt := range map[string]func(*fakeDest){
		"down":    func(d *fakeDest) { d.down = true },
		"missing": func(d *fakeDest) { delete(d.files, newPath) },
		"garbage": func(d *fakeDest) { d.files[newPath] = []byte("<html>") },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			breakIt(w.two)
			a := w.start()
			d := a.open(newPath)
			if !d.CanSign || d.Release.Copies[1].Err == nil {
				t.Fatalf("%+v", d)
			}
			a.refused(a.confirm(d), http.StatusConflict, "could not be read")
			a.refused(a.confirm(d, "allow_older", "1"), http.StatusConflict, "could not be read")
			a.confirm(d, "allow_unreachable", "1")
			if res := a.result(); res.AllGood || !res.Destinations[0].Verified || res.Destinations[1].Verified {
				t.Fatalf("%+v", res.Destinations)
			}
		})
	}
}

func TestNothingReadable(t *testing.T) {
	a := newWorld(t).start()
	a.one.set(func() { a.one.down = true })
	a.two.set(func() { a.two.down = true })
	a.refused(a.post("/review", "path", newPath), http.StatusNotFound, "No destination lists")
}

func TestDowngradeNeedsConfirmation(t *testing.T) {
	w := newWorld(t)
	for _, dst := range []*fakeDest{w.one, w.two} {
		dst.files[newPath] = manifestText(t, "2025-01-01", "0.9")
	}
	a := w.start()
	d := a.open(newPath)
	if !d.CanSign || d.Previous == nil || !d.Manifest.Date.Before(d.Previous.Date) {
		t.Fatalf("%+v", d)
	}
	if flash := a.lastPage().Flash; len(flash) == 0 || !strings.Contains(flash[0].Text, "Downgrade") {
		t.Fatal("no warning", flash)
	}
	a.refused(a.confirm(d), http.StatusConflict, "downgrade")
	a.refused(a.confirm(d, "allow_unreachable", "1"), http.StatusConflict, "downgrade")
	if r := a.confirm(d, "allow_older", "1"); r.status != http.StatusOK || !a.result().AllGood {
		t.Fatal(r.status)
	}
}

func TestPolicyRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*world)
		why    string
	}{
		"no policy": {func(w *world) { delete(w.policies, "stable") }, "no policy"},
		"not a signer": {func(w *world) {
			p := w.policies["stable"]
			p.Signers = p.Signers[1:]
			w.policies["stable"] = p
		}, "not a signing key"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			c.change(w)
			a := w.start()
			d := a.open(newPath)
			if d.CanSign || !strings.Contains(d.WhyNot, c.why) {
				t.Fatal(d.WhyNot)
			}
			a.refused(a.confirm(d), http.StatusConflict, "must not be signed")
		})
	}
}

func TestLyingDestinationAndRetry(t *testing.T) {
	a := newWorld(t).start()
	a.two.set(func() { a.two.deaf = true })
	d := a.open(newPath)
	retry := func(dst string) reply { return a.post("/retry", "review_id", d.ReviewID, "destination", dst) }
	a.refused(retry("two"), http.StatusConflict, "no signature")
	a.confirm(d)
	res := a.result()
	if res.AllGood || res.Destinations[1].Result != "appended" || res.Destinations[1].Verified {
		t.Fatalf("believed the destination: %+v", res.Destinations)
	}
	if r := retry("elsewhere"); r.status != http.StatusConflict {
		t.Fatal(r.status)
	}
	// A retry must not need the key.
	if err := os.Remove(a.keyPath); err != nil {
		t.Fatal(err)
	}
	a.two.set(func() { a.two.deaf = false })
	retry("two")
	again := a.result()
	if !again.AllGood || again.Signature != res.Signature || a.one.appended() != 1 || a.two.appended() != 2 {
		t.Fatalf("%+v", again)
	}
}

func TestFailedSigningKeepsTheReview(t *testing.T) {
	a := newWorld(t).start()
	d := a.open(newPath)
	if err := os.Chmod(a.keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	a.refused(a.confirm(d), http.StatusInternalServerError, "chmod 600")
	if err := os.Chmod(a.keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := a.confirm(d); r.status != http.StatusOK || !a.result().AllGood {
		t.Fatal(r.status, r.body)
	}
}

// Runs everything with a throwaway key and searches all that left the process.
func TestKeyNeverLeaves(t *testing.T) {
	for _, source := range []string{"file", "command"} {
		t.Run(source, func(t *testing.T) {
			w := newWorld(t)
			env := filepath.Join(t.TempDir(), "env")
			var options []func(*Options)
			if source == "command" {
				// Records what the child process was given, then prints the key.
				script := `env > "$1"; tr '\0' ' ' < /proc/$$/cmdline >> "$1"; cat "$2"`
				options = append(options, func(o *Options) {
					o.Config = &config.Config{KeyCommand: []string{"sh", "-c", script, "sh", env, w.keyPath}}
				})
			}
			a := w.start(options...)
			login, _ := http.NewRequest(http.MethodGet, a.link, nil)
			a.do(login)
			a.get("/")
			d := a.open(newPath)
			a.two.set(func() { a.two.noAdd = true })
			a.confirm(d)
			a.post("/retry", "review_id", d.ReviewID, "destination", "two")
			a.confirm(d)
			a.post("/refresh")
			// Errors on the way: a key source that now holds the key twice.
			if err := os.WriteFile(a.keyPath, []byte(a.secret+a.secret), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, dst := range []*fakeDest{a.one, a.two} {
				dst.set(func() { dst.files[newPath] = manifestText(t, "2026-02-02", "2.1") })
			}
			e := a.open(newPath)
			if r := a.confirm(e); r.status != http.StatusInternalServerError {
				t.Fatal("expected a signing error", r.status, r.body)
			}
			a.post("/quit")

			all := a.seen.String() + a.logs.String() + a.out.String()
			for _, dst := range []*fakeDest{a.one, a.two} {
				dst.set(func() { all += strings.Join(dst.requests, "\n") })
			}
			if source == "command" {
				dump, err := os.ReadFile(env)
				if err != nil || len(dump) == 0 {
					t.Fatal("no environment dump", err)
				}
				all += string(dump)
			}
			raw, err := hex.DecodeString(a.secret)
			if err != nil {
				t.Fatal(err)
			}
			forms := []string{a.secret, strings.ToUpper(a.secret), string(raw)}
			for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
				forms = append(forms, enc.EncodeToString(raw), enc.EncodeToString([]byte(a.secret)))
			}
			for i, form := range forms {
				if strings.Contains(all, form) {
					t.Fatal("the private key appears in the output, form", i)
				}
			}
			if !strings.Contains(all, "append ") || !strings.Contains(all, "msg=signed") {
				t.Fatal("the flow did not run")
			}
		})
	}
}

// A plain web server cannot store anything: the signature is shown, and "check again" finds it once somebody added it.
func TestReadOnlyDestination(t *testing.T) {
	a := newWorld(t).start()
	a.two.set(func() { a.two.readOnly = true })
	r := a.confirm(a.open(newPath))
	res := a.result()
	d := res.Destinations[1]
	if res.AllGood || d.Result != webui.ByHand || d.Verified || d.Error != "" || !strings.Contains(r.body, "add it by hand") || !strings.Contains(r.body, "Check again") {
		t.Fatalf("%+v", d)
	}
	sig, err := gluonsig.ParseSignature(res.Signature)
	if err != nil {
		t.Fatal(err)
	}
	a.two.set(func() { a.two.files[newPath], err = manifest.Append(a.two.files[newPath], sig) })
	if err != nil {
		t.Fatal(err)
	}
	if r = a.post("/retry", "review_id", res.ReviewID, "destination", "two"); !a.result().AllGood || strings.Contains(r.body, "add it by hand") {
		t.Fatalf("%+v", a.result())
	}
}
