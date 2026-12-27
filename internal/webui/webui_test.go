package webui

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/changes"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
)

var dump = flag.String("dump", "", "write the example pages into this directory")

func init() { now = func() time.Time { return time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC) } }

func signers(names ...string) []manifest.Signer {
	var s []manifest.Signer
	for _, n := range names {
		s = append(s, manifest.Signer{Name: n})
	}
	return s
}

// fixtures builds every page from a few strings, so that hostile ones reach every place.
func fixtures(version, branch, name, model string) map[string]Page {
	date := time.Date(2026, 6, 12, 9, 30, 0, 0, time.UTC)
	host := name + ".example.org"
	entry := manifest.Entry{Model: model, Version: version, SHA256: strings.Repeat("ab", 32), Size: 12 << 20, File: "gluon-" + model + ".bin"}
	added, removed := entry, entry
	added.Model, added.File = model+"-new", "gluon-new.bin"
	removed.Model, removed.File, removed.Version = model+"-old", "gluon-old.bin", "v2026.1.0"
	m := &manifest.Manifest{Body: []byte("body"), Branch: branch, Date: date, Priority: "7", Entries: []manifest.Entry{entry}}
	prev := &manifest.Manifest{Branch: branch, Date: date.Add(time.Hour), Entries: []manifest.Entry{
		{Model: model, Version: "v2026.1.0", SHA256: strings.Repeat("cd", 32)}}}
	open := manifest.Status{SignedBy: signers("bob"), Missing: signers(name, "carol"), Needed: 2}
	done := manifest.Status{SignedBy: signers("alice", "bob", "carol"), Complete: true}
	mine := catalog.Release{Path: version + "/sysupgrade/" + branch + ".manifest", Version: version, Versions: []string{version}, Branch: branch, Date: date,
		Entries: 120, Status: open, Copies: []catalog.Copy{
			{Destination: "firmware-1.example.org", Status: open},
			{Destination: host, Err: errors.New("dial: connection refused")}}}
	other := mine
	other.Version, other.BodiesDiffer = "v2026.2.1", true
	old := mine
	old.Version, old.Status, old.Copies = "v2025.4.0", done, []catalog.Copy{{Destination: "firmware-1.example.org", Status: done}}
	cat := &catalog.Catalog{Releases: []catalog.Release{mine, other, old}, Updated: now(),
		Errors: []catalog.DestinationError{{Destination: host, Err: errors.New("dial: connection refused")}}}
	p := func(title, active string, data any) Page {
		return Page{Build: BuildInfo{Version: "v1.2.3", SHA256: strings.Repeat("9a", 32), State: "release",
			ReleaseURL: repository + "releases/tag/v1.2.3"}, Title: title, Active: active, CSRF: "csrf-token", KeyName: name, KeyFingerprint: "1a2b3c4d…9f0e",
			Flash: []Flash{{Kind: "info", Text: model}}, Data: data}
	}
	quiet := func(title, active string, data any) Page {
		pg := p(title, active, data)
		pg.Flash, pg.KeyName = nil, "alice"
		return pg
	}
	return map[string]Page{
		"overview": quiet("Releases", "overview", OverviewData{Catalog: cat, Mine: cat.Releases[:1], Others: cat.Releases[1:], Source: changes.Source{Repo: "example/site"}}),
		"review": quiet("Review", "review", ReviewData{Release: mine, Manifest: m, Previous: prev, Added: []manifest.Entry{added},
			Removed: []manifest.Entry{removed}, Changed: []manifest.Entry{entry}, ReviewID: "review-1", CanSign: true, NeedTrust: true, Trust: []string{model}, TrustError: name,
			Sources: []SourceChange{{From: version, To: version, Models: 3, Routers: &open},
				{From: name, To: version, Models: 1, Error: model, GluonFrom: name, GluonTo: model, MakeChanged: true},
				{From: "v1", To: version, Models: 2, Info: &changes.Info{Repo: "example/site", From: version, To: version, Behind: 1, Total: 3, Files: 2,
					FilesCut: true, ReleaseURL: "https://github.com/example/site/releases/tag/" + version,
					CompareURL: "https://github.com/example/site/compare/v1..." + version,
					Commits: []changes.Commit{{SHA: version, Subject: name, URL: model}, {SHA: "0123456789", Subject: model,
						URL: "https://github.com/example/site/commit/0123456789"}}, Sensitive: []string{model}}}}}),
		"result": quiet("Signed", "result", ResultData{Release: mine, Signature: strings.Repeat("0f", 64), ReviewID: "review-1",
			Destinations: []DestinationResult{{Name: "firmware-1.example.org", Result: "appended", Verified: true},
				{Name: host, Error: "dial: connection refused"}}}),
		"message": p("Something went wrong", "", model),
	}
}

func render(t *testing.T, page string, p Page) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, page, p); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

var (
	tagRE  = regexp.MustCompile(`<[a-zA-Z/!][^>]*>`)
	valRE  = regexp.MustCompile(`="[^"]*"`)
	attrRE = regexp.MustCompile(`\s(href|src|action)="([^"]*)"`)
	// relative, because every address starts with a secret path
	localRE = regexp.MustCompile(`^(\./|[a-z]+|static/[a-z.]+)$`)
	badRE   = regexp.MustCompile(`(?i)^<(style|iframe|object|embed|base|img|svg)\b|\sstyle\s*=|\son[a-z]+\s*=`)
)

// checkSafe asserts what the CSP and the escaping promise. Escaped text holds no "<".
func checkSafe(t *testing.T, out string) {
	t.Helper()
	scripts := 0
	for _, tag := range tagRE.FindAllString(out, -1) {
		if badRE.MatchString(valRE.ReplaceAllString(tag, `=""`)) {
			t.Errorf("forbidden markup: %.200s", tag)
		}
		if strings.HasPrefix(strings.ToLower(tag), "<script") {
			scripts++
			if tag != `<script src="static/app.js" defer>` {
				t.Errorf("unexpected script: %.200s", tag)
			}
		}
		for _, a := range attrRE.FindAllStringSubmatch(tag, -1) {
			local := localRE.MatchString(a[2]) || releaseLink(a[2]) != "" || sourceLink(a[2]) != ""
			if !local && a[2] != "#main" {
				t.Errorf("URL not local: %s=%.100q", a[1], a[2])
			}
		}
	}
	if scripts != 1 {
		t.Errorf("%d script tags", scripts)
	}
	for _, r := range []string{"\u202e", "\u2066", "\u200b", "\x00", "ZgotmplZ"} {
		// hidden form values and query links keep the raw text, so only text nodes are checked
		for _, text := range tagRE.Split(out, -1) {
			if strings.Contains(text, r) {
				t.Errorf("%q in visible text", r)
				break
			}
		}
	}
}

func TestPages(t *testing.T) {
	for page, p := range fixtures("v2026.2.0", "stable", "alice", "example-router") {
		t.Run(page, func(t *testing.T) { checkSafe(t, render(t, page, p)) })
	}
}

func TestEmpty(t *testing.T) {
	empty := map[string][]any{
		"overview": {nil, OverviewData{}, OverviewData{Catalog: &catalog.Catalog{}}, (*OverviewData)(nil)},
		"review":   {nil, ReviewData{}, ReviewData{Manifest: &manifest.Manifest{}}},
		"result":   {nil, ResultData{}, ResultData{AllGood: true}},
		"message":  {nil, ""},
	}
	for page, datas := range empty {
		for _, d := range datas {
			out := render(t, page, Page{Data: d})
			checkSafe(t, out)
			if strings.Contains(out, `action="sign"`) || strings.Contains(out, "✓ Done") {
				t.Errorf("%s offers signing or success without data", page)
			}
		}
	}
}

func TestHostile(t *testing.T) {
	nasty := []string{
		`<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`, `javascript:alert(1)`,
		"v1\u202egnp.exe\u2066\u200b\x00\n", `' style='x`, `//evil.example.org/x`, strings.Repeat("A", 100000),
	}
	for _, s := range nasty {
		for page, p := range fixtures(s, s, s, s) {
			p.Title = s
			p.Build = BuildInfo{Version: s, SHA256: s, State: s, ReleaseURL: s, Detail: s, Newest: s}
			p.Flash = []Flash{{Kind: s, Text: s}}
			out := render(t, page, p)
			checkSafe(t, out)
			if strings.Contains(out, "<script>alert") || strings.Contains(out, "<img") {
				t.Errorf("%s: unescaped %.40q", page, s)
			}
			if strings.Contains(out, strings.Repeat("A", maxShown+1)+"<") {
				t.Errorf("%s: long text not cut", page)
			}
		}
	}
}

func TestSignForm(t *testing.T) {
	base := fixtures("v2026.2.0", "stable", "alice", "example-router")["review"]
	d := base.Data.(ReviewData)
	out := render(t, "review", base)
	for _, want := range []string{`action="sign"`, `name="csrf" value="csrf-token"`, `name="review_id" value="review-1"`,
		`name="body_sha256" value="` + d.Manifest.BodySHA256() + `"`, `name="confirm"`, `name="allow_older"`, `name="allow_unreachable"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	calm := d
	calm.Previous = &manifest.Manifest{Branch: "stable", Date: d.Manifest.Date.Add(-time.Hour)}
	calm.Release.Copies = d.Release.Copies[:1]
	base.Data = calm
	if out = render(t, "review", base); strings.Contains(out, "allow_older") || strings.Contains(out, "allow_unreachable") {
		t.Error("asks for overrides that are not needed")
	}
	for name, change := range map[string]func(*ReviewData){
		"refused":   func(d *ReviewData) { d.CanSign, d.WhyNot = false, "you have signed already" },
		"differing": func(d *ReviewData) { d.Release.BodiesDiffer = true },
		"no id":     func(d *ReviewData) { d.ReviewID = "" },
	} {
		c := d
		change(&c)
		base.Data = c
		if strings.Contains(render(t, "review", base), `action="sign"`) {
			t.Errorf("%s: sign form shown", name)
		}
	}
}

func TestSafetyNoticeOnEveryPage(t *testing.T) {
	pages := fixtures("v1", "stable", "alice", "m")
	blocked := pages["review"]
	blocked.Data = ReviewData{}
	for name, p := range map[string]struct {
		page string
		p    Page
	}{"overview": {"overview", pages["overview"]}, "review": {"review", pages["review"]}, "blocked": {"review", blocked},
		"result": {"result", pages["result"]}, "message": {"message", pages["message"]},
		"quit": {"message", Page{Active: "quit"}}} {
		out := render(t, p.page, p.p)
		if strings.Count(out, `id="safety"`) != 1 || !strings.Contains(out, "never asks for your private key") {
			t.Errorf("%s: safety notice missing or doubled", name)
		}
	}
	out := render(t, "review", pages["review"])
	if strings.Index(out, `id="safety"`) < strings.Index(out, `id="confirm"`) {
		t.Error("notice is not next to the sign button")
	}
}

func TestBuildStates(t *testing.T) {
	words := map[string]string{"release": "matches a published release", "modified": "does NOT match",
		"development": "development build", "checking": "still being checked", "unknown": "could not be checked",
		"": "could not be checked", "surprise": "could not be checked"}
	for state, want := range words {
		p := fixtures("v1", "stable", "alice", "m")["overview"]
		p.Build.State, p.Build.Detail = state, "some detail"
		out := render(t, "overview", p)
		checkSafe(t, out)
		for _, s := range []string{want, strings.Repeat("9a", 8) + "…", strings.Repeat("9a", 32), "some detail",
			"docs/verify.md#by-hand", "could fake"} {
			if !strings.Contains(out, s) {
				t.Errorf("%q: missing %q", state, s)
			}
		}
		if warned := strings.Contains(out, "Warning: this program does not match"); warned != (state == "modified") {
			t.Errorf("%q: warning=%v", state, warned)
		}
	}
}

func TestReleaseLink(t *testing.T) {
	for _, ok := range []string{repository + "releases/tag/v1.2.3", repository + "releases/"} {
		if releaseLink(ok) != ok {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{"", "javascript:alert(1)", "http://github.com/freifunkMUC/firmware-signer/x",
		"https://github.com.example.org/freifunkMUC/firmware-signer/x", "https://github.com/freifunkMUC/firmware-signer-evil/x",
		repository + "../../example/x", repository + "%2e%2e/%2E%2E/x", repository + `..\..\x`, repository + "%5c..%5cx",
		repository + ".\t./x", "//github.com/freifunkMUC/firmware-signer/x"} {
		if releaseLink(bad) != "" {
			t.Errorf("linked %q", bad)
		}
	}
}

func TestRetryOnlyForFailed(t *testing.T) {
	out := render(t, "result", fixtures("v1", "stable", "broken", "m")["result"])
	if n := strings.Count(out, `action="retry"`); n != 1 || !strings.Contains(out, `name="destination" value="broken.example.org"`) {
		t.Errorf("retry forms: %d", n)
	}
}

func TestFilter(t *testing.T) {
	p := fixtures("v2026.2.0", "stable", "alice", "m")["overview"]
	d := p.Data.(OverviewData)
	for filter, want := range map[string]bool{"": true, "branch=stable": true, "branch=beta": false,
		"missing=carol": true, "missing=dave": false, "%zz": true} {
		d.Filter = filter
		p.Data = d
		if got := strings.Contains(render(t, "overview", p), `name="path" value=`); got != want {
			t.Errorf("filter %q: releases shown %v", filter, got)
		}
	}
}

// Complete releases can lack a signer as well, and who signed everything is still listed.
func TestFilterBySigner(t *testing.T) {
	rel := func(path, branch string, signed, missing []manifest.Signer) catalog.Release {
		return catalog.Release{Path: path, Branch: branch, Version: path, Status: manifest.Status{SignedBy: signed, Missing: missing, Complete: true}}
	}
	all := []catalog.Release{
		rel("s", "stable", signers("alice", "bob"), signers("carol")),
		rel("t", "testing", signers("alice"), signers("bob", "carol"))}
	for filter, want := range map[string]struct {
		has   []string
		shown int
	}{
		"":                             {[]string{">alice (0)<", ">bob (1)<", ">carol (2)<"}, 2},
		"missing=carol":                {[]string{">carol (2)<", "card shadow-sm\" open>"}, 2},
		"missing=bob":                  {[]string{">bob (1)<"}, 1},
		"missing=alice":                {[]string{"<bdi>alice</bdi> has signed every release."}, 0},
		"missing=bob&branch=stable":    {[]string{">bob (0)<", "has signed every release of <bdi>stable</bdi>"}, 0},
		"missing=nobody":               {[]string{"No release matches this filter"}, 0},
		"missing=carol&branch=testing": {[]string{">carol (1)<", ">alice (0)<"}, 1},
	} {
		out := render(t, "overview", Page{Data: OverviewData{Catalog: &catalog.Catalog{Releases: all}, Others: all, Filter: filter}})
		for _, h := range want.has {
			if !strings.Contains(out, h) {
				t.Errorf("filter %q lacks %q", filter, h)
			}
		}
		if n := strings.Count(out, `name="path" value=`); n != want.shown {
			t.Errorf("filter %q shows %d releases, want %d", filter, n, want.shown)
		}
	}
	broken := &catalog.Catalog{Releases: all, Errors: []catalog.DestinationError{{Destination: "d"}}}
	if out := render(t, "overview", Page{Data: OverviewData{Catalog: broken, Others: all, Filter: "missing=alice"}}); strings.Contains(out, "has signed every release") {
		t.Error("claimed although a destination could not be read")
	}
}

func TestRenderErrorsWriteNothing(t *testing.T) {
	for _, tc := range []struct {
		page string
		data any
	}{{"nope", nil}, {"base", nil}, {"overview", ReviewData{}}, {"review", 1}, {"result", "x"}, {"message", 1}} {
		var b bytes.Buffer
		if err := Render(&b, tc.page, Page{Data: tc.data}); err == nil || b.Len() != 0 {
			t.Errorf("%s: err=%v, %d bytes", tc.page, err, b.Len())
		}
	}
	if err := Render(failing{}, "message", Page{}); err == nil {
		t.Error("write error lost")
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestStatic(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/static/app.css", 200}, {"GET", "/static/app.js", 200}, {"GET", "/static/bootstrap.min.css", 200},
		{"GET", "/static/favicon.ico", 200}, {"GET", "/static/", 404}, {"GET", "/static/../webui.go", 404},
		{"GET", "/static/nope", 404}, {"GET", "/app.css", 404}, {"POST", "/static/app.css", 405},
	} {
		w := httptest.NewRecorder()
		Static().ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code && !(tc.code == 404 && w.Code == http.StatusBadRequest) {
			t.Errorf("%s %s: %d", tc.method, tc.path, w.Code)
		}
	}
	css, err := files.ReadFile("static/app.css")
	if err != nil || bytes.Contains(css, []byte("url(")) || bytes.Contains(css, []byte("@import")) {
		t.Error("app.css loads something")
	}
}

// TestDump writes example pages for screenshots: go test ./internal/webui -run Dump -args -dump=DIR
func TestDump(t *testing.T) {
	if *dump == "" {
		t.Skip("no -dump directory")
	}
	for page, p := range fixtures("v2026.2.0", "stable", "alice", "example-router-v2") {
		if page == "message" {
			p.Flash = []Flash{{Kind: "danger", Text: "The destination answered with an error."}}
			p.Data = "Nothing was signed."
		}
		if page == "overview" {
			p.Build.State = "modified"
		}
		out := render(t, page, p)
		if err := os.WriteFile(filepath.Join(*dump, page+".html"), []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSourceChanges(t *testing.T) {
	pages := fixtures("v2026.2.0", "stable", "alice", "example-router")
	if out := render(t, "overview", pages["overview"]); !strings.Contains(out, `href="https://github.com/example/site/releases/tag/v2026.2.0"`) {
		t.Error("no link to the release notes")
	}
	p := pages["review"]
	d := p.Data.(ReviewData)
	out := render(t, "review", p)
	for _, want := range []string{"01234567</code>", "does not prove", "Look closely", "too many files", "1 commit of", "3 commits, 2 files", "<strong>changed</strong> from", "still counts", "3 models: stay at", "1 of 3 signatures"} {
		if !strings.Contains(out, want) {
			t.Errorf("review lacks %q", want)
		}
	}
	d.Sources = nil
	p.Data = d
	if strings.Contains(render(t, "review", p), "What changed in the source") {
		t.Error("section shown without a source repository")
	}
}

func TestSignatureCount(t *testing.T) {
	for want, st := range map[string]manifest.Status{
		"1 of 3 signatures, 2 more needed":                          {SignedBy: signers("bob"), Missing: signers("alice"), Needed: 2},
		"0 of 2 signatures, 2 more needed":                          {Missing: signers("alice"), Needed: 2},
		"3 valid signatures":                                        {SignedBy: signers("alice", "bob", "carol"), Complete: true},
		"2 valid signatures, but not every destination is complete": {SignedBy: signers("alice", "bob")},
		"no rule for this branch":                                   {},
	} {
		if got := signatures(st); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestNothingToSign(t *testing.T) {
	all := []catalog.Release{{Path: "p", Status: manifest.Status{SignedBy: signers("alice"), Complete: true}}}
	done := OverviewData{Catalog: &catalog.Catalog{Releases: all}, Others: all}
	if out := render(t, "overview", Page{Data: done}); !strings.Contains(out, "Nothing needs a signature") || !strings.Contains(out, "Everything else (1)") ||
		strings.Contains(out, "No manifests found") || strings.Contains(out, "Waiting for your signature") {
		t.Error(out)
	}
	// An unreadable destination may hide a release that needs one.
	done.Catalog = &catalog.Catalog{Releases: all, Errors: []catalog.DestinationError{{Destination: "d"}}}
	if out := render(t, "overview", Page{Data: done}); strings.Contains(out, "Nothing needs a signature") {
		t.Error(out)
	}
	if out := render(t, "overview", Page{Data: OverviewData{Catalog: &catalog.Catalog{}}}); !strings.Contains(out, "No manifests found") {
		t.Error(out)
	}
}
