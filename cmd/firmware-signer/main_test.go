package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/selfcheck"
	"github.com/freifunkMUC/firmware-signer/internal/update"
)

func testEnv(vars map[string]string) (env, *strings.Builder, *strings.Builder) {
	out, errOut := &strings.Builder{}, &strings.Builder{}
	check := func(context.Context, string) selfcheck.Result { return selfcheck.Result{State: selfcheck.Unknown} }
	return env{strings.NewReader(""), out, errOut, func(k string) string { return vars[k] }, check, func(string) (func(), error) { return func() {}, nil }, func() (*slog.Logger, error) { return slog.New(slog.DiscardHandler), nil }, update.Updater.Run}, out, errOut
}

func TestRunRefusals(t *testing.T) {
	for name, args := range map[string][]string{
		"no command":          nil,
		"unknown command":     {"sign"},
		"unknown flag":        {"status", "-key=x"},
		"open flag":           {"ui", "-open"},
		"positional argument": {"version", "extra"},
		"no configuration":    {"status", "-config", "/nonexistent/config.json"},
		"ui no configuration": {"ui", "-config", "/nonexistent/config.json"},
		"receive no root":     {"receive", "-site-conf", "site.conf"},
		"receive no siteconf": {"receive", "-root", "."},
		"receive remote conf": {"receive", "-root", ".", "-site-conf", "https://example.org/site.conf"},
		"receive all proxies": {"receive", "-root", ".", "-site-conf", "s", "-trusted-proxies", "0.0.0.0/0"},
		"receive bad proxy":   {"receive", "-root", ".", "-site-conf", "s", "-trusted-proxies", "example.org"},
		"stdio no root":       {"receive-stdio", "-site-conf", "site.conf"},
		"stdio listen flag":   {"receive-stdio", "-listen", ":1"},
	} {
		e, _, errOut := testEnv(nil)
		if code := run(context.Background(), e, args); code != exitError {
			t.Errorf("%s: exit %d, want %d (%s)", name, code, exitError, errOut)
		}
	}
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"ui", "-h"}, {"status", "-h"}, {"receive", "-h"}} {
		e, _, _ := testEnv(nil)
		if code := run(context.Background(), e, args); code != exitOK {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestReceiveSettings(t *testing.T) {
	e, _, _ := testEnv(map[string]string{
		rootEnv: "/srv/firmware", siteConfEnv: "/etc/site.conf", proxiesEnv: "127.0.0.1, ::1,192.0.2.7/24",
	})
	s, err := parseReceive(e, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.root != "/srv/firmware" || s.listen != defaultListen || len(s.proxies) != 3 || s.proxies[2].String() != "192.0.2.0/24" {
		t.Fatalf("from the environment: %+v", s)
	}
	s, err = parseReceive(e, []string{"-root", "/other", "-listen", "[::1]:9"})
	if err != nil || s.root != "/other" || s.listen != "[::1]:9" {
		t.Fatalf("flags win: %+v %v", s, err)
	}
}

func TestConfigPath(t *testing.T) {
	getenv := func(string) string { return "/from/env" }
	if p, _ := configPath("/from/flag", getenv); p != "/from/flag" {
		t.Error(p)
	}
	if p, _ := configPath("", getenv); p != "/from/env" {
		t.Error(p)
	}
}

func answer(text string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) })
}

func TestReloadKeepsOldHandlerOnError(t *testing.T) {
	next, fail := "one", false
	r, err := newReloadable(func() (http.Handler, error) {
		if fail {
			return nil, errors.New("does not parse")
		}
		return answer(next), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func() string {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", nil))
		return w.Body.String()
	}
	next, fail = "two", true
	if r.reload() == nil || get() != "one" {
		t.Fatalf("failed reload changed the handler: %q", get())
	}
	fail = false
	if err := r.reload(); err != nil || get() != "two" {
		t.Fatalf("reload: %v %q", err, get())
	}
}

func TestNewReloadableRefusesBrokenStart(t *testing.T) {
	if _, err := newReloadable(func() (http.Handler, error) { return nil, errors.New("broken") }); err == nil {
		t.Fatal("started without policies")
	}
}

func TestServeShutsDownAfterRunningRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "done")
	})
	srv := newHTTPServer(h, newLogger(io.Discard))
	if srv.ReadHeaderTimeout == 0 || srv.ReadTimeout == 0 || srv.WriteTimeout == 0 || srv.IdleTimeout == 0 {
		t.Fatal("a timeout is missing")
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, srv, ln) }()
	body := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String())
		if err != nil {
			body <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		body <- string(b)
	}()
	<-started
	cancel()
	time.Sleep(50 * time.Millisecond)
	close(release)
	if got := <-body; got != "done" {
		t.Errorf("body %q", got)
	}
	if err := <-served; err != nil {
		t.Error(err)
	}
}

var (
	alice = manifest.Signer{Name: "alice", Key: gluonsig.PublicKey{1}}
	bob   = manifest.Signer{Name: "bob", Key: gluonsig.PublicKey{2}}
	rules = map[string]manifest.Policy{
		"stable": {Branch: "stable", Good: 2, Signers: []manifest.Signer{bob, alice}},
		"beta":   {Branch: "beta", Good: 1, Signers: []manifest.Signer{alice}},
	}
)

func incomplete() catalog.Release {
	return catalog.Release{Path: "v1/stable.manifest", Version: "v1", Branch: "stable", Status: manifest.Status{
		SignedBy: []manifest.Signer{alice}, Missing: []manifest.Signer{bob}, Needed: 1,
	}}
}

func TestReportExitCodes(t *testing.T) {
	complete := catalog.Release{Path: "v0", Branch: "beta", Status: manifest.Status{Complete: true}}
	differ := complete
	differ.BodiesDiffer = true
	broken := complete
	broken.Copies = []catalog.Copy{{Destination: "one", Err: errors.New("unreadable")}}
	unknown := complete
	unknown.Branch = "nightly"
	for name, c := range map[string]struct {
		releases []catalog.Release
		want     int
	}{
		"complete":       {[]catalog.Release{complete}, exitOK},
		"missing":        {[]catalog.Release{complete, incomplete()}, exitMissing},
		"bodies differ":  {[]catalog.Release{differ, incomplete()}, exitError},
		"copy error":     {[]catalog.Release{broken}, exitError},
		"unknown branch": {[]catalog.Release{unknown}, exitError},
	} {
		got := buildReport(&catalog.Catalog{Releases: c.releases}, rules).exitCode()
		if got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

func TestReportText(t *testing.T) {
	rel := incomplete()
	rel.Version = "v1\x1b[2J\u202e\nforged"
	r := buildReport(&catalog.Catalog{Releases: []catalog.Release{rel}}, rules)
	if len(r.Signers) != 2 || r.Signers[0].Name != "alice" || len(r.Signers[0].Missing) != 0 || len(r.Signers[1].Missing) != 1 {
		t.Fatalf("signers: %+v", r.Signers)
	}
	var b strings.Builder
	if err := writeText(&b, r); err != nil {
		t.Fatal(err)
	}
	text := b.String()
	if strings.ContainsAny(text, "\x1b\u202e") || strings.Contains(text, "\nforged") {
		t.Errorf("control characters in the output: %q", text)
	}
	for _, want := range []string{"v1/stable.manifest", "1 more needed", "signed by: alice", "missing:   bob"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
}

func TestVersionString(t *testing.T) {
	got := versionString(&debug.BuildInfo{GoVersion: "go1.27.5", Main: debug.Module{Version: "v1.0.0"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.modified", Value: "true"}}})
	if !strings.HasPrefix(got, "firmware-signer v1.0.0 commit abc (modified) go1.27.5 ") {
		t.Error(got)
	}
}

func TestSelfCheckExitCodes(t *testing.T) {
	for state, want := range map[string]int{
		selfcheck.Release: exitOK, selfcheck.Modified: exitNotRelease,
		selfcheck.Development: exitNotRelease, selfcheck.Unknown: exitNotRelease,
	} {
		e, out, _ := testEnv(nil)
		e.selfCheck = func(context.Context, string) selfcheck.Result {
			return selfcheck.Result{State: state, Detail: "x\x1b[2J"}
		}
		if code := run(context.Background(), e, []string{"self-check"}); code != want {
			t.Errorf("%s: exit %d, want %d", state, code, want)
		}
		if strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), "run-verified.sh") {
			t.Errorf("%s: %q", state, out)
		}
	}
}

func TestInit(t *testing.T) {
	e, out, _ := testEnv(nil)
	if code := run(t.Context(), e, []string{"init"}); code != exitOK || !strings.Contains(out.String(), "ffmuc") {
		t.Fatal(code, out)
	}
	e, _, errOut := testEnv(nil)
	if code := run(t.Context(), e, []string{"init", "../x"}); code != exitError || !strings.Contains(errOut.String(), "unknown community") {
		t.Fatal(code, errOut)
	}
	// An existing file is never replaced, and nobody is asked before that is clear.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "site.conf"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, _, errOut = testEnv(nil)
	if code := run(t.Context(), e, []string{"init", "-config", filepath.Join(dir, "config.json"), "ffmuc"}); code != exitError || !strings.Contains(errOut.String(), "exists already") {
		t.Fatal(code, errOut)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatal(left)
	}
}

// A manifest that is gone fails its destination, "ignore" is the way out.
func TestIgnoredManifestIsNotAsked(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Query().Get("path"))
		io.WriteString(w, "BRANCH=stable\n")
	}))
	defer srv.Close()
	dir := t.TempDir()
	site := filepath.Join(dir, "site.conf")
	private, err := gluonsig.ParsePrivateKey([]byte(strings.Repeat("42", 32)))
	if err != nil {
		t.Fatal(err)
	}
	key := private.Public().String()
	if err := os.WriteFile(site, []byte("{autoupdater={branches={stable={name='stable',good_signatures=1,pubkeys={'"+key+"'}}}}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	const kept = "new/stable/sysupgrade/stable.manifest"
	for _, ignore := range [][]string{{"old"}, {"old", "new"}} {
		asked = nil
		data, err := json.Marshal(config.Config{SiteConf: site, KeyFile: filepath.Join(dir, "secret"), Ignore: ignore, Destinations: []config.Destination{
			{Name: "a", Type: config.TypeHTTP, URL: srv.URL, Manifests: []string{"old/stable/sysupgrade/stable.manifest", kept}}}})
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "config.json")
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := loadClient(t.Context(), file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.destinations[0].List(t.Context()); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(asked, "") {
			t.Error("asked for the whole list")
		}
		if len(ignore) == 1 && !slices.Equal(asked, []string{kept}) {
			t.Error("asked for", asked)
		}
		if len(c.config.Destinations[0].Manifests) != 2 {
			t.Error("the configuration itself was changed")
		}
	}
}
