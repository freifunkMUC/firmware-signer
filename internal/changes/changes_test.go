package changes

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const sha = "0123456789012345678901234567890123456789"

func serve(t *testing.T, status int, body string) (Client, *string) {
	t.Helper()
	asked := new(string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked = r.URL.RequestURI()
		if status == http.StatusMovedPermanently {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return Client{base: srv.URL, http: srv.Client()}, asked
}

func TestCompare(t *testing.T) {
	c, asked := serve(t, 200, `{"behind_by":2,"total_commits":3,"commits":[
		{"sha":"`+sha+`","parents":[{}],"commit":{"message":"first\nbody"}},
		{"sha":"`+sha+`","parents":[{},{}],"commit":{"message":"Merge"}},
		{"sha":"../evil","parents":[{}],"commit":{"message":"bad"}},
		{"sha":"`+sha+`","parents":[{}],"commit":{"message":"second"}}],
		"files":[{"filename":"README.md"},{"filename":"site.conf"},{"filename":"x","previous_filename":"domains/a.conf"}]}`)
	i, err := c.Compare(t.Context(), Source{Repo: "example/site"}, "v1.0.0", "v1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if *asked != "/repos/example/site/compare/v1.0.0...v1.1.0?per_page=250" {
		t.Error(*asked)
	}
	if len(i.Commits) != 2 || i.Commits[0].Subject != "second" || i.Commits[1].Subject != "first" ||
		i.Commits[0].URL != "https://github.com/example/site/commit/"+sha {
		t.Errorf("%+v", i.Commits)
	}
	if i.Behind != 2 || i.Total != 3 || i.Files != 3 || strings.Join(i.Sensitive, " ") != "site.conf domains/ (1 file)" {
		t.Errorf("%+v", i)
	}
}

func TestRefusals(t *testing.T) {
	for _, bad := range []string{"", "../x", "a/b", "v1..v2", "v1.", "-x", "v1?x", "v 1", "v1#", strings.Repeat("a", 101)} {
		if _, ok := (Source{Repo: "example/site"}).Links("", bad); ok {
			t.Errorf("tag %q accepted", bad)
		}
		if i, ok := (Source{Repo: "example/site"}).Links(bad, "v2"); !ok || i.CompareURL != "" {
			t.Errorf("previous tag %q used", bad)
		}
	}
	for _, bad := range []string{"", "site", "https://github.com/a/b", "a/b/c", "a/..", "../a", "a/b?x"} {
		if (Source{Repo: bad, Tag: "v{version}"}).Check() == nil {
			t.Errorf("repository %q accepted", bad)
		}
	}
	for status, want := range map[int]string{301: "status 301", 404: "does not know", 403: "limit", 429: "limit", 500: "status 500"} {
		c, asked := serve(t, status, "{}")
		i, err := c.Compare(t.Context(), Source{Repo: "example/site"}, "v1", "v2")
		if err == nil || !strings.Contains(err.Error(), want) || i.CompareURL == "" || *asked == "/elsewhere" {
			t.Errorf("%d: %v %+v", status, err, i)
		}
	}
	for _, body := range []string{"", "[]", "{}", `{"behind_by":-1,"total_commits":1}`, strings.Repeat(" ", maxAnswer+1)} {
		c, _ := serve(t, 200, body)
		if _, err := c.Compare(t.Context(), Source{Repo: "example/site"}, "v1", "v2"); err == nil {
			t.Errorf("%.20q accepted", body)
		}
	}
}

func TestNoPredecessor(t *testing.T) {
	c, asked := serve(t, 500, "")
	i, err := c.Compare(t.Context(), Source{Repo: "example/site"}, "", "v2")
	if err != nil || *asked != "" || i.ReleaseURL != "https://github.com/example/site/releases/tag/v2" {
		t.Errorf("%+v %v %q", i, err, *asked)
	}
}
