// Package e2e runs the whole signing flow with the real parts: pages, catalog, HTTP receiver, files and signatures.
package e2e

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/localui"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/receiver"
)

const path = "v2026.2.0/sysupgrade/stable.manifest"

func key(t *testing.T, b byte) (string, *gluonsig.PrivateKey) {
	t.Helper()
	h := hex.EncodeToString(bytes.Repeat([]byte{b}, 31)) + "08"
	k, err := gluonsig.ParsePrivateKey([]byte(h + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return h, k
}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func body(version, date string) string {
	return "BRANCH=stable\nDATE=" + date + "\nPRIORITY=0\n\n" +
		"example-router " + version + " " + strings.Repeat("ab", 32) + " 1234 gluon-" + version + ".bin\n"
}

type browser struct {
	t    *testing.T
	c    *http.Client
	base string
	seen *bytes.Buffer
}

func (b *browser) do(req *http.Request) string {
	b.t.Helper()
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	fmt.Fprintln(b.seen, resp.Header)
	b.seen.Write(page)
	if resp.StatusCode != http.StatusOK {
		b.t.Fatalf("%s: %d %s", req.URL.Path, resp.StatusCode, page)
	}
	return string(page)
}

// submit sends every field of the form with the given action, checkboxes ticked, as a browser would.
func (b *browser) submit(page, action string, extra url.Values) string {
	b.t.Helper()
	m := regexp.MustCompile(`(?s)<form[^>]*action="` + action + `".*?</form>`).FindString(page)
	if m == "" {
		b.t.Fatalf("no form %s in %s", action, page)
	}
	v := url.Values{}
	for _, f := range regexp.MustCompile(`<input[^>]*name="([^"]*)" value="([^"]*)"`).FindAllStringSubmatch(m, -1) {
		v.Set(f[1], f[2])
	}
	for k := range extra {
		v.Set(k, extra.Get(k))
	}
	req, _ := http.NewRequest("POST", b.base+"/"+action, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://"+req.URL.Host)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return b.do(req)
}

func TestSignOnTwoServers(t *testing.T) {
	aliceHex, alice := key(t, 0x42)
	_, bob := key(t, 0x43)
	policies := map[string]manifest.Policy{"stable": {Branch: "stable", Good: 2, Signers: []manifest.Signer{
		{Name: "alice", Key: alice.Public()}, {Name: "bob", Key: bob.Public()}}}}
	text := body("v2026.2.0", "2026-06-12 09:30:00+00:00")
	sig, err := bob.Sign([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	var roots []string
	var ds []dest.Destination
	quiet := slog.New(slog.DiscardHandler)
	for i := range 2 {
		root := t.TempDir()
		write(t, root, path, text+"---\n"+sig.String()+"\n")
		st, err := receiver.NewStore(root, policies)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(receiver.Handler(st, receiver.Options{Logger: quiet}))
		t.Cleanup(srv.Close)
		d, err := dest.New(config.Destination{Name: fmt.Sprintf("server-%d", i+1), Type: "http", URL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		roots, ds = append(roots, root), append(ds, d)
	}
	keyFile := filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(keyFile, []byte(aliceHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	stdout := captureStdout(t)
	s, err := localui.New(localui.Options{Config: &config.Config{KeyFile: keyFile, Listen: "127.0.0.1:0"},
		Policies: policies, Destinations: ds, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	first, code := start(t, s, stdout)
	u, _ := url.Parse(first)
	jar, _ := cookiejar.New(nil)
	b := &browser{t: t, c: &http.Client{Jar: jar, Timeout: 20 * time.Second}, base: "http://" + u.Host + strings.TrimSuffix(u.Path, "/"), seen: &bytes.Buffer{}}
	b.c.Transport = &http.Transport{DialContext: loopback(u.Port())}
	req, _ := http.NewRequest("GET", first, nil)
	page := b.submit(b.do(req), "login", url.Values{"code": {code}})
	if !strings.Contains(page, "Waiting for your signature (1)") || !strings.Contains(page, "missing: ") {
		t.Fatalf("overview: %s", page)
	}
	page = b.submit(page, "review", url.Values{"path": {path}})
	page = b.submit(page, "sign", nil)
	if !strings.Contains(page, "server-1") || !strings.Contains(page, "server-2") {
		t.Fatalf("result: %s", page)
	}
	for _, root := range roots {
		raw, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if st := manifest.Evaluate(m, policies["stable"]); !st.Complete || len(m.SignatureLines) != 2 || string(m.Body) != text {
			t.Fatalf("%s: %+v", root, st)
		}
	}
	for _, leak := range []string{aliceHex, strings.ToUpper(aliceHex), aliceHex[:32]} {
		if strings.Contains(b.seen.String(), leak) || strings.Contains(logs.String(), leak) {
			t.Fatal("the private key showed up in a page or the log")
		}
	}
}

func captureStdout(t *testing.T) *os.File {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = old })
	return r
}

func start(t *testing.T, s *localui.Server, r *os.File) (link, code string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	buf := make([]byte, 4096)
	n, err := r.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)(http://\S+).*code there: (\d{8})\n`).FindStringSubmatch(string(buf[:n]))
	if m == nil {
		t.Fatalf("no address and code in %q", buf[:n])
	}
	return m[1], m[2]
}
