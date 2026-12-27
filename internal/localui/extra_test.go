package localui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

func selfCheck(state string) func(*Options) {
	return func(o *Options) {
		o.SelfCheck = func(context.Context) webui.BuildInfo { return webui.BuildInfo{State: state} }
	}
}

func TestModifiedBuildNeedsConfirmation(t *testing.T) {
	a := newWorld(t).start(selfCheck(buildModified))
	d := a.open(newPath)
	a.refused(a.confirm(d), http.StatusConflict, "modified")
	a.refused(a.confirm(d, "allow_older", "1", "allow_unreachable", "1"), http.StatusConflict, "modified")
	// The check has certainly finished now, so the next page shows it.
	d = a.open(newPath)
	page := a.lastPage()
	if page.Build.State != buildModified || page.Build.Version != "v0.0.1" || len(page.Flash) == 0 {
		t.Fatalf("%+v %+v", page.Build, page.Flash)
	}
	if r := a.confirm(d, "allow_modified", "1"); r.status != http.StatusOK {
		t.Fatal(r.status, r.body)
	}
}

func TestSigningWaitsForTheSelfCheck(t *testing.T) {
	release := make(chan struct{})
	a := newWorld(t).start(func(o *Options) {
		o.SelfCheck = func(context.Context) webui.BuildInfo {
			<-release
			return webui.BuildInfo{State: buildModified}
		}
	})
	d := a.open(newPath)
	if state := a.lastPage().Build.State; state != buildChecking {
		t.Fatal(state)
	}
	time.AfterFunc(200*time.Millisecond, func() { close(release) })
	a.refused(a.confirm(d), http.StatusConflict, "modified")
}

func TestBuildStates(t *testing.T) {
	for given, want := range map[string]string{"": buildUnknown, "nonsense": buildUnknown, buildRelease: buildRelease} {
		a := newWorld(t).start(selfCheck(given))
		<-a.s.checked
		if got := a.s.buildInfo().State; got != want {
			t.Fatal(given, got)
		}
	}
	a := newWorld(t).start()
	a.get("/")
	if got := a.lastPage().Build; got.State != buildDevelopment || got.Version != "v0.0.1" {
		t.Fatalf("%+v", got)
	}
}

func TestListFailureNeedsConfirmation(t *testing.T) {
	w := newWorld(t)
	w.two.noList = true
	a := w.start()
	d := a.open(newPath)
	// The page shows its checkbox from the copy's error.
	if d.Release.Copies[1].Err == nil {
		t.Fatalf("%+v", d.Release.Copies)
	}
	a.refused(a.confirm(d), http.StatusConflict, "could not be read")
	if r := a.confirm(d, "allow_unreachable", "1"); r.status != http.StatusOK {
		t.Fatal(r.status, r.body)
	}
}

func TestFilters(t *testing.T) {
	a := newWorld(t).start()
	for query, c := range map[string]struct {
		filter string
		mine   int
	}{
		"":                               {"branch=&missing=", 1},
		"?branch=stable&missing=bob":     {"branch=stable&missing=bob", 1},
		"?missing=carol&branch=nothing":  {"branch=&missing=", 1},
		"?missing=%3Cscript%3E&x=leaked": {"branch=&missing=", 1},
	} {
		a.get("/" + query)
		over := a.lastPage().Data.(webui.OverviewData)
		if over.Filter != c.filter || len(over.Mine) != c.mine {
			t.Fatal(query, over.Filter, len(over.Mine))
		}
	}
}

// With enough signatures a release is complete, but it can still be filtered by who did not sign.
func TestFilterFindsCompleteReleases(t *testing.T) {
	w := newWorld(t)
	p := w.policies["stable"]
	p.Signers = append(p.Signers, manifest.Signer{Name: "carol", Key: private(t, newSecret(t, "23")).Public()})
	w.policies["stable"] = p
	for _, d := range []*fakeDest{w.one, w.two} {
		d.files[newPath] = manifestText(t, "2026-02-01", "2.0", w.alice, w.bob)
	}
	a := w.start()
	for query, want := range map[string]int{"": 2, "?missing=carol": 2, "?missing=bob": 0} {
		r := a.get("/" + query)
		if n := strings.Count(r.body, `name="path" value=`); n != want {
			t.Errorf("%q shows %d releases, want %d", query, n, want)
		}
	}
}

// Nothing typed or pasted into the interface may be taken as a key, kept or repeated.
func TestNoRouteAcceptsAKey(t *testing.T) {
	a := newWorld(t).start()
	// bob is a configured signer, so a key taken from a request would produce his signature.
	secret := a.bobSecret
	d := a.open(newPath)
	form := url.Values{}
	for _, field := range []string{"key", "secret", "private_key", "key_file", "key_command", "path", "review_id",
		"body_sha256", "destination", "token", "branch", "missing", "allow_older", "allow_modified"} {
		form.Set(field, secret)
	}
	form.Set("csrf", a.csrf)
	query := "?" + form.Encode()
	// quit comes last, it ends the program.
	for _, path := range []string{"/review", "/sign", "/retry", "/refresh", "/", "/static/x", "/quit"} {
		if path != "/quit" {
			a.get(path + query)
		}
		a.do(a.request(http.MethodPost, path+query, form))
		if path != "/quit" {
			upload := a.request(http.MethodPost, path, nil)
			upload.Header.Set("Content-Type", "multipart/form-data; boundary=b")
			upload.Header.Set("X-Key", secret)
			a.do(upload)
		}
	}
	all := a.seen.String() + a.logs.String() + a.out.String()
	for _, dst := range []*fakeDest{a.one, a.two} {
		dst.set(func() { all += strings.Join(dst.requests, "\n") })
	}
	if strings.Contains(strings.ToLower(all), secret) {
		t.Fatal("the posted key was echoed, logged or forwarded")
	}
	if a.one.appended() != 0 || d.ReviewID == "" {
		t.Fatal("something was signed")
	}
	for _, rev := range a.s.reviews {
		if rev.signature != nil && gluonsig.Verify(a.bob.Public(), rev.data.Manifest.Body, *rev.signature) {
			t.Fatal("the posted key was used")
		}
	}
}

func TestHints(t *testing.T) {
	a := newWorld(t).start(func(o *Options) {
		o.Hint = "other manifests"
		o.SelfCheck = func(context.Context) webui.BuildInfo { return webui.BuildInfo{State: buildRelease, Newest: "v9.9.9"} }
	})
	<-a.s.checked
	a.get("/")
	page := a.lastPage()
	if len(page.Flash) == 0 || page.Flash[0] != (webui.Flash{Kind: "info", Text: "other manifests"}) || page.Build.Newest != "v9.9.9" {
		t.Errorf("%+v %+v", page.Flash, page.Build)
	}
}
