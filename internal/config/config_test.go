package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
)

const good = `{"site_conf":"https://example.org/site.conf",
"destinations":[{"name":"web1","type":"http","url":"https://firmware.example.org","connect":"192.0.2.1"},
{"name":"web2","type":"ssh","host":"alice@web2.example.org"},{"name":"local","type":"dir","dir":"/srv/firmware"}]}`

func write(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestLoad(t *testing.T) {
	c, err := Load(write(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:0" || len(c.Destinations) != 3 {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoadDefaultPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing file: %v", err)
	}
	file := filepath.Join(dir, "firmware-signer", "config.json")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(""); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRefusals(t *testing.T) {
	base := func(extra, destinations string) string {
		if destinations == "" {
			destinations = `[{"name":"a","type":"dir","dir":"/x"}]`
		}
		return `{"site_conf":"/x/site.conf",` + extra + `"destinations":` + destinations + `}`
	}
	one := func(d string) string { return base("", "["+d+"]") }
	cases := map[string]string{
		"not json":         "{",
		"unknown field":    base(`"key":"x",`, ""),
		"trailing data":    base("", "") + "{}",
		"both keys":        base(`"key_file":"/k","key_command":["cat"],`, ""),
		"empty program":    base(`"key_command":[""],`, ""),
		"no site_conf":     `{"destinations":[{"name":"a","type":"dir","dir":"/x"}]}`,
		"http site_conf":   `{"site_conf":"http://example.org/s","destinations":[{"name":"a","type":"dir","dir":"/x"}]}`,
		"public listen":    base(`"listen":"0.0.0.0:80",`, ""),
		"all interfaces":   base(`"listen":":80",`, ""),
		"named listen":     base(`"listen":"localhost:80",`, ""),
		"bad port":         base(`"listen":"127.0.0.1:x",`, ""),
		"bad ignore":       base(`"ignore":["["],`, ""),
		"no destinations":  base("", "[]"),
		"duplicate name":   base("", `[{"name":"a","type":"dir","dir":"/x"},{"name":"A","type":"dir","dir":"/y"}]`),
		"unsafe name":      one(`{"name":"<b>","type":"dir","dir":"/x"}`),
		"unknown type":     one(`{"name":"a","type":"ftp"}`),
		"empty dir":        one(`{"name":"a","type":"dir"}`),
		"foreign field":    one(`{"name":"a","type":"dir","dir":"/x","host":"h"}`),
		"plain http":       one(`{"name":"a","type":"http","url":"http://example.org"}`),
		"url user":         one(`{"name":"a","type":"http","url":"https://u:p@example.org"}`),
		"url query":        one(`{"name":"a","type":"http","url":"https://example.org/?x=1"}`),
		"no url":           one(`{"name":"a","type":"http"}`),
		"bad connect":      one(`{"name":"a","type":"http","url":"https://example.org","connect":"a b"}`),
		"bad connect port": one(`{"name":"a","type":"http","url":"https://example.org","connect":"h:0"}`),
		"connect on http":  one(`{"name":"a","type":"http","url":"http://127.0.0.1:1","connect":"h"}`),
		"option as host":   one(`{"name":"a","type":"ssh","host":"-oProxyCommand=x"}`),
		"option after at":  one(`{"name":"a","type":"ssh","host":"a@-x"}`),
		"space in host":    one(`{"name":"a","type":"ssh","host":"a b"}`),
		"ssh uri":          one(`{"name":"a","type":"ssh","host":"ssh://h"}`),
		"dash command":     one(`{"name":"a","type":"ssh","host":"h","command":"-x"}`),
		"newline command":  one(`{"name":"a","type":"ssh","host":"h","command":"a\nb"}`),
	}
	for name, content := range cases {
		if _, err := Load(write(t, content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Load(write(t, strings.Repeat(" ", maxConfigSize+1))); err == nil {
		t.Error("oversized file accepted")
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("directory accepted")
	}
}

var siteConf = "{ autoupdater = { branches = { stable = { name = 'stable', mirrors = {'http://example.org/'},\n" +
	"good_signatures = 1, pubkeys = {\n'" + testKey() + "', -- alice\n}, }, }, }, }\n"

func TestLoadPolicies(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(siteConf))
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte(siteConf))
		case "/moved":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/away":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/big":
			w.Write(make([]byte, maxSiteConfSize+1))
		case "/slow":
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	load := func(address string) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := loadPolicies(ctx, address, srv.Client().Transport)
		return err
	}
	for _, path := range []string{"/ok", "/moved"} {
		if err := load(srv.URL + path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{"/away", "/loop", "/big", "/slow", "/missing"} {
		if load(srv.URL+path) == nil {
			t.Errorf("%s: accepted", path)
		}
	}
	if load("http://example.org/site.conf") == nil || load("") == nil {
		t.Error("http or empty source accepted")
	}
	if _, err := LoadPolicies(context.Background(), srv.URL+"/ok"); err == nil {
		t.Error("untrusted certificate accepted")
	}
	if _, err := LoadPolicies(context.Background(), write(t, siteConf)); err != nil {
		t.Errorf("file: %v", err)
	}
	if _, err := LoadPolicies(context.Background(), write(t, "nonsense")); err == nil {
		t.Error("nonsense accepted")
	}
}

func testKey() string {
	k, err := gluonsig.ParsePrivateKey([]byte(strings.Repeat("42", 32)))
	if err != nil {
		panic(err)
	}
	return k.Public().String()
}
