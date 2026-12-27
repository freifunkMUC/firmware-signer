package dest

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/receiver"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

var (
	hash     = strings.Repeat("ab", 32)
	request  = wire.AppendRequest{Path: "v1.0.0/sysupgrade/stable.manifest", BodySHA256: hash, Signature: hash + hash}
	goodItem = wire.Item{Path: request.Path, SHA256: hash, Size: 10}
	ctx      = context.Background()
)

func toJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func badLists() map[string]string {
	list := func(edit func(*wire.Item)) string {
		item := goodItem
		edit(&item)
		return toJSON(wire.List{Manifests: []wire.Item{item}})
	}
	return map[string]string{
		"not json":  "<html>",
		"unknown":   `{"manifests":[],"x":1}`,
		"trailing":  `{"manifests":[]}{}`,
		"traversal": list(func(i *wire.Item) { i.Path = "../a.manifest" }),
		"absolute":  list(func(i *wire.Item) { i.Path = "/a.manifest" }),
		"hidden":    list(func(i *wire.Item) { i.Path = "a/.b.manifest" }),
		"backslash": list(func(i *wire.Item) { i.Path = `a\b.manifest` }),
		"suffix":    list(func(i *wire.Item) { i.Path = "a.txt" }),
		"long":      list(func(i *wire.Item) { i.Path = strings.Repeat("a", 600) + ".manifest" }),
		"hash":      list(func(i *wire.Item) { i.SHA256 = strings.ToUpper(hash) }),
		"size":      list(func(i *wire.Item) { i.Size = maxManifestSize + 1 }),
		"negative":  list(func(i *wire.Item) { i.Size = -1 }),
		"twice":     toJSON(wire.List{Manifests: []wire.Item{goodItem, goodItem}}),
		"many":      toJSON(wire.List{Manifests: make([]wire.Item, maxItems+1)}),
		"huge":      strings.Repeat(" ", maxListSize+1),
	}
}

// server starts a TLS server and returns a destination that trusts it.
func server(t *testing.T, cfg config.Destination, h http.HandlerFunc) (Destination, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	cfg.Name, cfg.Type = "web", config.TypeHTTP
	if cfg.URL == "" {
		cfg.URL = srv.URL
	} else {
		cfg.Connect = srv.Listener.Addr().String()
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	d.(*checked).b.(*httpBackend).client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	return d, srv
}

func TestHTTP(t *testing.T) {
	var curve tls.CurveID
	d, _ := server(t, config.Destination{URL: "https://example.com/fw"}, func(w http.ResponseWriter, r *http.Request) {
		curve = r.TLS.CurveID
		switch r.URL.Path {
		case "/fw/v1/manifests":
			io.WriteString(w, toJSON(wire.List{Manifests: []wire.Item{goodItem}}))
		case "/fw/v1/manifest":
			io.WriteString(w, "content of "+r.URL.Query().Get("path"))
		case "/fw/v1/signatures":
			io.WriteString(w, toJSON(wire.AppendResponse{Result: wire.Appended, SHA256: hash}))
		}
	})
	items, err := d.List(ctx)
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	data, err := d.Fetch(ctx, request.Path)
	if err != nil || string(data) != "content of "+request.Path {
		t.Fatal(string(data), err)
	}
	resp, err := d.Append(ctx, request)
	if err != nil || resp.Result != wire.Appended {
		t.Fatal(resp, err)
	}
	if curve != tls.X25519MLKEM768 {
		t.Errorf("key exchange %v is not post-quantum hybrid", curve)
	}
}

func TestHTTPRefusals(t *testing.T) {
	for name, body := range badLists() {
		d, _ := server(t, config.Destination{}, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
		if _, err := d.List(ctx); err == nil {
			t.Errorf("list %s: accepted", name)
		}
	}
	for name, body := range map[string]string{"empty": "", "huge": strings.Repeat("x", maxManifestSize+1)} {
		d, _ := server(t, config.Destination{}, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
		if _, err := d.Fetch(ctx, request.Path); err == nil {
			t.Errorf("fetch %s: accepted", name)
		}
	}
	for name, body := range map[string]string{
		"result": toJSON(wire.AppendResponse{Result: "done", SHA256: hash}),
		"hash":   toJSON(wire.AppendResponse{Result: wire.Already, SHA256: "x"}),
		"huge":   strings.Repeat(" ", maxSmallAnswer+1),
	} {
		d, _ := server(t, config.Destination{}, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
		if _, err := d.Append(ctx, request); err == nil {
			t.Errorf("append %s: accepted", name)
		}
	}
}

func TestHTTPStatusAndRedirect(t *testing.T) {
	followed := false
	status := http.StatusFound
	d, _ := server(t, config.Destination{}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
		io.WriteString(w, toJSON(wire.Error{Error: "bad\x1b[31m\n\u202e" + strings.Repeat("y", 1000)}))
	})
	if _, err := d.Append(ctx, request); err == nil || followed {
		t.Fatal("redirect followed or accepted", err)
	}
	for code, kind := range map[int]error{
		404: receiver.ErrNotFound, 400: receiver.ErrInvalid, 409: receiver.ErrConflict, 403: receiver.ErrForbidden,
	} {
		status = code
		_, err := d.Append(ctx, request)
		if !errors.Is(err, kind) {
			t.Errorf("%d: %v", code, err)
		}
		if strings.ContainsAny(err.Error(), "\x1b\n\u202e") || len(err.Error()) > 300 {
			t.Errorf("unfiltered error %q", err)
		}
	}
}

func TestBadRequestsStayLocal(t *testing.T) {
	d, _ := server(t, config.Destination{}, func(http.ResponseWriter, *http.Request) { t.Error("request sent") })
	for _, path := range []string{"", "../x.manifest", "a//b.manifest", "-/..manifest/x", "a.manifest?x"} {
		if _, err := d.Fetch(ctx, path); !errors.Is(err, receiver.ErrInvalid) {
			t.Errorf("%q: %v", path, err)
		}
	}
	for _, r := range []wire.AppendRequest{
		{Path: "x", BodySHA256: hash, Signature: hash + hash},
		{Path: request.Path, BodySHA256: "x", Signature: hash + hash},
		{Path: request.Path, BodySHA256: hash, Signature: hash},
	} {
		if _, err := d.Append(ctx, r); !errors.Is(err, receiver.ErrInvalid) {
			t.Errorf("%+v: %v", r, err)
		}
	}
}

func TestTLSRefusals(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	srv.StartTLS()
	defer srv.Close()
	old, err := New(config.Destination{Name: "a", Type: "http", URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	old.(*checked).b.(*httpBackend).client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	if _, err := old.List(ctx); err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Error("TLS 1.1:", err)
	}
	untrusted, _ := New(config.Destination{Name: "a", Type: "http", URL: "https://example.com", Connect: srv.Listener.Addr().String()})
	if _, err := untrusted.List(ctx); err == nil {
		t.Error("untrusted server accepted")
	}
}

func TestConnectKeepsName(t *testing.T) {
	d, _ := server(t, config.Destination{URL: "https://wrong.example.org"}, func(http.ResponseWriter, *http.Request) {
		t.Error("reached with a certificate for another name")
	})
	if _, err := d.List(ctx); err == nil {
		t.Fatal("certificate name not checked")
	}
	for connect, want := range map[string]string{"192.0.2.1": "192.0.2.1:8443", "2001:db8::1": "[2001:db8::1]:8443", "h:1": "h:1"} {
		u := d.(*checked).b.(*httpBackend).base
		u.Host = net.JoinHostPort("example.org", "8443")
		if got := pinned(u, connect); got != want {
			t.Errorf("%s: %s", connect, got)
		}
	}
}

// fakeSSH replaces ssh with a script that records how it was called.
func fakeSSH(t *testing.T, script string) (Destination, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	dir := t.TempDir()
	program := filepath.Join(dir, "ssh")
	body := "#!/bin/sh\ncd '" + dir + "' || exit 9\nprintf '%s\\n' \"$@\" >args\nenv >env\ncat >stdin\n" + script + "\n"
	if err := os.WriteFile(program, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := New(config.Destination{Name: "box", Type: "ssh", Host: "alice@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	d.(*checked).b.(*sshBackend).program = program
	return d, dir
}

func reply(answer string) string {
	return "echo '" + base64.StdEncoding.EncodeToString([]byte(answer)) + "' | base64 -d"
}

func read(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSSH(t *testing.T) {
	t.Setenv("CANARY_VARIABLE", "x")
	d, dir := fakeSSH(t, reply(toJSON(stdioResponse{Manifests: []wire.Item{goodItem}})))
	if items, err := d.List(ctx); err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	args := read(t, filepath.Join(dir, "args"))
	if !strings.Contains(args, "BatchMode=yes\n") ||
		!strings.HasSuffix(args, "--\nalice@example.org\n"+config.DefaultCommand+"\n") {
		t.Errorf("arguments: %q", args)
	}
	if strings.Contains(read(t, filepath.Join(dir, "env")), "CANARY") {
		t.Error("environment passed on")
	}
	if got := read(t, filepath.Join(dir, "stdin")); got != `{"op":"list"}`+"\n" {
		t.Errorf("request %q", got)
	}

	d, _ = fakeSSH(t, reply(toJSON(stdioResponse{Content: []byte("data")})))
	if data, err := d.Fetch(ctx, request.Path); err != nil || string(data) != "data" {
		t.Fatal(string(data), err)
	}
	d, dir = fakeSSH(t, reply(toJSON(stdioResponse{Result: wire.Appended, SHA256: hash})))
	if resp, err := d.Append(ctx, request); err != nil || resp.Result != wire.Appended {
		t.Fatal(resp, err)
	}
	if got := read(t, filepath.Join(dir, "stdin")); !strings.Contains(got, `"signature"`) {
		t.Errorf("request %q", got)
	}
}

func TestSSHRefusals(t *testing.T) {
	cases := map[string]string{
		"error answer": reply(`{"error":"no\u001b[2J"}`) + "; exit 1",
		"exit status":  "echo 'denied\033[2J' >&2; exit 255",
		"ignored exit": reply(`{"manifests":[]}`) + "; exit 1",
		"garbage":      "echo welcome",
		"trailing":     reply(`{}{}`),
		"endless":      "exec cat /dev/zero",
		"bad item":     reply(`{"manifests":[{"path":"../x.manifest"}]}`),
	}
	for name, script := range cases {
		d, _ := fakeSSH(t, script)
		_, err := d.List(ctx)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "\x1b") || len(err.Error()) > 300 {
			t.Errorf("%s: unfiltered %q", name, err)
		}
	}
}

func TestSSHCancel(t *testing.T) {
	d, _ := fakeSSH(t, "sleep 30")
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := d.List(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("cancellation waited for the child")
	}
}

func TestDir(t *testing.T) {
	root := t.TempDir()
	content := []byte("BRANCH=stable\nDATE=2026-01-02 03:04:05+01:00\nPRIORITY=7\n\nmodel 1.0.0 " + hash + " 1 image.bin\n---\n")
	file := filepath.Join(root, request.Path)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, content, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Destination{Name: "local", Type: "dir", Dir: root}
	if _, err := New(cfg); err == nil {
		t.Fatal("dir without policies accepted")
	}
	policies := map[string]manifest.Policy{"stable": {Branch: "stable", Good: 1}}
	d, err := New(cfg, policies)
	if err != nil {
		t.Fatal(err)
	}
	items, err := d.List(ctx)
	sum := sha256.Sum256(content)
	if err != nil || len(items) != 1 || items[0].SHA256 != hex.EncodeToString(sum[:]) || d.Name() != "local" {
		t.Fatal(items, err)
	}
	if _, err := d.Fetch(ctx, "v9/sysupgrade/missing.manifest"); !errors.Is(err, receiver.ErrNotFound) {
		t.Error(err)
	}
	cfg.Dir = filepath.Join(root, "none")
	if _, err := New(cfg, policies); err == nil {
		t.Error("missing root accepted")
	}
}

func TestNewRefuses(t *testing.T) {
	for _, c := range []config.Destination{
		{Name: "a", Type: "ssh", Host: "-x"},
		{Name: "a", Type: "http", URL: "http://example.org"},
		{Name: "a", Type: "x"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

func TestWeb(t *testing.T) {
	const p, q = "v1/sysupgrade/stable.manifest", "v1/sysupgrade/beta.manifest"
	gone := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || gone || !strings.HasPrefix(r.URL.Path, "/fw/v1/sysupgrade/") {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("text of " + r.URL.Path))
	}))
	defer srv.Close()
	cfg := config.Destination{Name: "web", Type: config.TypeWeb, URL: srv.URL + "/fw", Manifests: []string{p, q, p}}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	d.(*checked).b.(*webBackend).client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	items, err := d.List(t.Context())
	if err != nil || len(items) != 2 || items[1].Path != p {
		t.Fatal(items, err)
	}
	if data, err := d.Fetch(t.Context(), p); err != nil || string(data) != "text of /fw/"+p {
		t.Fatalf("%q %v", data, err)
	}
	req := wire.AppendRequest{Path: p, BodySHA256: strings.Repeat("a", 64), Signature: strings.Repeat("b", 128)}
	if _, err := d.Append(t.Context(), req); !errors.Is(err, ErrReadOnly) {
		t.Fatal(err)
	}
	gone = true
	if _, err := d.List(t.Context()); err == nil {
		t.Fatal("a missing manifest went unnoticed")
	}
	for _, bad := range [][]string{nil, {""}, {"../secret"}, {"v1/image.bin"}, {"/" + p}, {"v1/x?y.manifest"}, make([]string, 51)} {
		cfg.Manifests = bad
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	cfg.Manifests, cfg.URL = []string{p}, "http://firmware.example.org"
	if _, err := New(cfg); err == nil {
		t.Error("accepted http")
	}
}
