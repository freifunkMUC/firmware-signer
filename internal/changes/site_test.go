package changes

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func archive(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	for _, h := range headers {
		h.Mode = 0o644
		if h.Typeflag == tar.TypeReg {
			h.Size = 2
		}
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			w.Write([]byte("{}"))
		}
	}
	w.Close()
	z.Close()
	return buf.Bytes()
}

func TestSite(t *testing.T) {
	file := func(name string) tar.Header { return tar.Header{Name: "site-1/" + name, Typeflag: tar.TypeReg} }
	link := func(name string) tar.Header {
		return tar.Header{Name: "site-1/" + name, Typeflag: tar.TypeSymlink, Linkname: "other"}
	}
	good := archive(t, file("site.conf"), file("patches/x"), tar.Header{Name: "site-1/domains/", Typeflag: tar.TypeDir}, file("domains/a.conf"))
	var answer []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/example/site/tar.gz/refs/tags/v1" {
			http.NotFound(w, r)
			return
		}
		w.Write(answer)
	}))
	defer srv.Close()
	c := Client{base: srv.URL}
	answer = good
	files, err := c.Site(context.Background(), Source{Repo: "example/site"}, "v1")
	if err != nil || len(files) != 2 || string(files["site.conf"]) != "{}" || files["domains/a.conf"] == nil {
		t.Fatal(files, err)
	}
	for name, a := range map[string][]byte{
		"empty": nil, "cut": good[:len(good)-15], "linked file": archive(t, link("site.conf")),
		"linked domain": archive(t, file("site.conf"), link("domains/a.conf")), "linked folder": archive(t, file("site.conf"), link("domains")),
		"twice": archive(t, file("site.conf"), file("site.conf")),
	} {
		answer = a
		if f, err := c.Site(context.Background(), Source{Repo: "example/site"}, "v1"); err == nil {
			t.Errorf("%s: %v", name, f)
		}
	}
	for _, v := range []string{"../v1", "v2", ""} {
		if _, err := c.Site(context.Background(), Source{Repo: "example/site"}, v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestUnpackDirectory(t *testing.T) {
	file := func(name string) tar.Header { return tar.Header{Name: "r/" + name, Typeflag: tar.TypeReg} }
	files, err := unpack(archive(t, file("site.conf"), file("sites/a/site.conf"), file("sites/a/domains/x.conf"), file("sites/ab/site.conf")), "sites/a")
	if err != nil || len(files) != 2 || files["domains/x.conf"] == nil {
		t.Fatal(files, err)
	}
	for _, name := range []string{"sites", "sites/a"} {
		if _, err := unpack(archive(t, tar.Header{Name: "r/" + name, Typeflag: tar.TypeSymlink, Linkname: "x"}), "sites/a"); err == nil {
			t.Errorf("%s: linked directory accepted", name)
		}
	}
}
