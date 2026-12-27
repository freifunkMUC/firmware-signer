package localui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

const (
	newPath = "v2/sysupgrade/stable.manifest"
	oldPath = "v1/sysupgrade/stable.manifest"
)

// safeBuffer collects what the server writes from several goroutines.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fakeDest struct {
	name string

	mu         sync.Mutex
	files      map[string][]byte
	down       bool   // unreachable
	noList     bool   // only the listing fails
	deaf       bool   // says it appended but did not
	noAdd      bool   // refuses appends
	readOnly   bool   // a plain web server
	failCopies bool   // files in z.. are served once, for the overview
	swap       []byte // what files in z.. become after the overview
	served     []string
	requests   []string
	appends    []wire.AppendRequest
}

func (d *fakeDest) Name() string { return d.name }

func (d *fakeDest) List(context.Context) ([]wire.Item, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests = append(d.requests, "list")
	if d.down || d.noList {
		return nil, errors.New("connection refused")
	}
	var items []wire.Item
	for p := range d.files {
		items = append(items, wire.Item{Path: p})
	}
	return items, nil
}

func (d *fakeDest) Fetch(_ context.Context, p string) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests = append(d.requests, "fetch "+p)
	if (d.failCopies || d.swap != nil) && strings.HasPrefix(p, "z") {
		if slices.Contains(d.served, p) {
			if d.swap != nil {
				return bytes.Clone(d.swap), nil
			}
			return nil, errors.New("gone")
		}
		d.served = append(d.served, p)
	}
	if d.down || d.files[p] == nil {
		return nil, errors.New("connection refused")
	}
	return bytes.Clone(d.files[p]), nil
}

func (d *fakeDest) Append(_ context.Context, req wire.AppendRequest) (wire.AppendResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	line, _ := json.Marshal(req)
	d.requests = append(d.requests, "append "+string(line))
	d.appends = append(d.appends, req)
	if d.readOnly {
		return wire.AppendResponse{}, dest.ErrReadOnly
	}
	if d.down || d.noAdd {
		return wire.AppendResponse{}, errors.New("append refused")
	}
	m, err := manifest.Parse(d.files[req.Path])
	if err != nil || m.BodySHA256() != req.BodySHA256 {
		return wire.AppendResponse{}, errors.New("conflict")
	}
	sig, err := gluonsig.ParseSignature(req.Signature)
	if err != nil {
		return wire.AppendResponse{}, err
	}
	if !d.deaf {
		d.files[req.Path], err = manifest.Append(d.files[req.Path], sig)
	}
	return wire.AppendResponse{Result: wire.Appended}, err
}

func (d *fakeDest) set(f func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f()
}

func (d *fakeDest) appended() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.appends)
}

// newSecret returns a throwaway key in the format of an ecdsautils key file.
func newSecret(t *testing.T, fallback string) string {
	t.Helper()
	if out, err := exec.Command("ecdsakeygen", "-s").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	return strings.Repeat(fallback, 31) + "02"
}

func private(t *testing.T, secret string) *gluonsig.PrivateKey {
	t.Helper()
	k, err := gluonsig.ParsePrivateKey([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func manifestText(t *testing.T, date, version string, signers ...*gluonsig.PrivateKey) []byte {
	t.Helper()
	body := fmt.Sprintf("BRANCH=stable\nDATE=%s 12:00:00+01:00\nPRIORITY=7\n\nmodel-a %s %s 1000 a-%s.bin\n",
		date, version, strings.Repeat("ab", 32), version)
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

type world struct {
	t         *testing.T
	secret    string
	bobSecret string
	alice     *gluonsig.PrivateKey
	bob       *gluonsig.PrivateKey
	keyPath   string
	one, two  *fakeDest
	policies  map[string]manifest.Policy
	idle      time.Duration
	logs, out safeBuffer
	seen      safeBuffer // every response, headers and body
	offset    atomic.Int64

	mu    sync.Mutex
	pages []webui.Page
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, secret: newSecret(t, "42"), bobSecret: newSecret(t, "17")}
	w.alice, w.bob = private(t, w.secret), private(t, w.bobSecret)
	w.keyPath = filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(w.keyPath, []byte(w.secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := func() map[string][]byte {
		return map[string][]byte{
			oldPath: manifestText(t, "2026-01-01", "1.0", w.alice, w.bob),
			newPath: manifestText(t, "2026-02-01", "2.0"),
		}
	}
	w.one = &fakeDest{name: "one", files: files()}
	w.two = &fakeDest{name: "two", files: files()}
	w.policies = map[string]manifest.Policy{"stable": {Branch: "stable", Good: 2, Signers: []manifest.Signer{
		{Name: "alice", Key: w.alice.Public()}, {Name: "bob", Key: w.bob.Public()},
	}}}
	return w
}

type app struct {
	*world
	s      *Server
	client *http.Client
	base   string // http://host
	link   string
	origin string
	csrf   string
	cancel context.CancelFunc
	done   chan error
}

// start runs the server like the program does; nothing logs in yet.
func (w *world) start(options ...func(*Options)) *app {
	w.t.Helper()
	o := Options{Config: &config.Config{KeyFile: w.keyPath}, Policies: w.policies,
		Destinations: []dest.Destination{w.one, w.two}, Version: "v0.0.1",
		Logger: slog.New(slog.NewTextHandler(&w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	for _, change := range options {
		change(&o)
	}
	s, err := New(o)
	if err != nil {
		w.t.Fatal(err)
	}
	if w.idle != 0 {
		s.idle = w.idle
	}
	s.out = &w.out
	s.now = func() time.Time { return time.Now().Add(time.Duration(w.offset.Load())) }
	s.render = func(out io.Writer, name string, p webui.Page) error {
		w.mu.Lock()
		w.pages = append(w.pages, p)
		w.mu.Unlock()
		if err := webui.Render(out, name, p); err != nil {
			return err
		}
		// The data as well, so that a search of the responses covers what a template could show.
		return json.NewEncoder(out).Encode(p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &app{world: w, s: s, cancel: cancel, done: make(chan error, 1)}
	before := len(w.out.String())
	go func() { a.done <- s.Run(ctx) }()
	w.t.Cleanup(func() {
		cancel()
		select {
		case <-a.done:
		case <-time.After(10 * time.Second):
			w.t.Error("server did not stop")
		}
	})
	link := regexp.MustCompile(`http://(\S+)/\?token=\S+`)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if m := link.FindStringSubmatch(w.out.String()[before:]); m != nil {
			a.link, a.base = m[0], "http://"+m[1]
			a.origin, _, _ = strings.Cut(m[1], "/")
			a.origin = "http://" + a.origin
			break
		}
		if time.Now().After(deadline) {
			w.t.Fatal("no link printed")
		}
	}
	a.client = &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			return (&net.Dialer{}).DialContext(ctx, "tcp4", "127.0.0.1:"+port)
		}},
	}
	a.csrf = s.auth.csrf
	return a
}

type reply struct {
	status int
	header http.Header
	body   string
}

func (a *app) do(req *http.Request) reply {
	a.t.Helper()
	res, err := a.client.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		a.t.Fatal(err)
	}
	fmt.Fprintf(&a.seen, "%d %v\n%s\n", res.StatusCode, res.Header, body)
	return reply{res.StatusCode, res.Header, string(body)}
}

func (a *app) request(method, path string, form url.Values) *http.Request {
	a.t.Helper()
	req, err := http.NewRequest(method, a.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		a.t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", a.origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	req.AddCookie(&http.Cookie{Name: a.s.auth.cookie, Value: a.s.auth.session})
	return req
}

func (a *app) get(path string) reply { return a.do(a.request(http.MethodGet, path, nil)) }

func (a *app) post(path string, pairs ...string) reply {
	form := url.Values{"csrf": {a.csrf}}
	for i := 0; i < len(pairs); i += 2 {
		form.Set(pairs[i], pairs[i+1])
	}
	return a.do(a.request(http.MethodPost, path, form))
}

func (a *app) lastPage() webui.Page {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pages[len(a.pages)-1]
}

func (a *app) open(path string) webui.ReviewData {
	a.t.Helper()
	if r := a.post("/review", "path", path); r.status != http.StatusOK {
		a.t.Fatal("review:", r.status, r.body)
	}
	return a.lastPage().Data.(webui.ReviewData)
}

func (a *app) confirm(d webui.ReviewData, pairs ...string) reply {
	return a.post("/sign", append([]string{"confirm", "1", "review_id", d.ReviewID, "body_sha256", d.Release.BodySHA256}, pairs...)...)
}

func (a *app) refused(r reply, status int, why string) {
	a.t.Helper()
	if r.status != status || !strings.Contains(r.body, why) {
		a.t.Fatalf("got %d %q, want %d containing %q", r.status, r.body, status, why)
	}
	if a.one.appended()+a.two.appended() != 0 {
		a.t.Fatal("something was sent to a destination")
	}
}

// login enters a code on the page behind the one-time link.
func (a *app) login(code string) reply {
	req := a.request(http.MethodPost, "/login", url.Values{"token": {a.s.auth.token}, "code": {code}})
	req.Header.Del("Cookie")
	return a.do(req)
}

func readableByOthers(t *testing.T, path string, yes bool) {
	t.Helper()
	const everyone = "*S-1-1-0"
	cmd := exec.Command("chmod", "600", path)
	switch {
	case runtime.GOOS == "windows" && yes:
		cmd = exec.Command("icacls", path, "/grant", everyone+":R")
	case runtime.GOOS == "windows":
		cmd = exec.Command("icacls", path, "/remove", everyone)
	case yes:
		cmd = exec.Command("chmod", "644", path)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
