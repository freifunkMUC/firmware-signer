package selfcheck

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.1.1", "v0.1.0", true}, {"v0.10.0", "v0.9.9", true}, {"v1.0.0", "v0.99.99", true},
		{"v0.2.0", "v0.2.0-rc1", true}, {"v0.1.0", "v0.1.0", false}, {"v0.1.0", "v0.1.1", false},
		{"v0.2.0-rc1", "v0.2.0", false}, {"v0.2.0-rc2", "v0.2.0-rc1", false},
		{"v0.2.0", "(devel)", false}, {"", "v0.1.0", false}, {"v0.2", "v0.1.0", false}, {"v9999999.0.0", "v0.1.0", false},
		{"v0.2.0", "v0.1.1-0.20261227120000-abcdefabcdef", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestLatest(t *testing.T) {
	for location, want := range map[string]string{
		releases + "/tag/v1.2.3":               "v1.2.3",
		releases + "/tag/v1.2.3-rc1":           "",
		releases + "/tag/../../evil":           "",
		"https://example.org/releases/v1.2.3":  "",
		"https://github.com/x/releases/v1.2.3": "",
		"":                                     "",
	} {
		rt := roundTrip(func(*http.Request) (*http.Response, error) { return reply(302, "", location), nil })
		if got, err := Latest(context.Background(), rt); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", location, got, err)
		}
	}
	rt := roundTrip(func(*http.Request) (*http.Response, error) { return reply(200, "", releases+"/tag/v1.2.3"), nil })
	if got, err := Latest(context.Background(), rt); err == nil {
		t.Error("accepted without a redirect:", got)
	}
}

func TestNewestIsOnlyAHint(t *testing.T) {
	line := sum(program) + "  firmware-signer_linux_amd64\n"
	for latest, want := range map[string]string{"v1.2.4": "v1.2.4", "v1.2.3": "", "v1.2.2": "", "nonsense": ""} {
		c := newChecker(t, func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/latest") {
				return reply(302, "", releases+"/tag/"+latest), nil
			}
			return reply(200, line, ""), nil
		})
		if got := c.check(context.Background(), "v1.2.3"); got.State != Release || got.Newest != want {
			t.Errorf("%s: %+v", latest, got)
		}
	}
}

func TestAhead(t *testing.T) {
	for body, want := range map[string]bool{
		`{"status":"ahead"}`: true, `{"status":"behind"}`: false, `{"status":"diverged"}`: false,
		`{"status":"identical"}`: false, `{}`: false, `<html>`: false, ``: false,
	} {
		rt := roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "api.github.com" || !strings.HasSuffix(r.URL.Path, "/compare/aaa...bbb") {
				t.Error(r.URL)
			}
			return reply(200, body, ""), nil
		})
		if err := Ahead(context.Background(), rt, "aaa", "bbb"); (err == nil) != want {
			t.Errorf("%s: %v", body, err)
		}
	}
	rt := roundTrip(func(*http.Request) (*http.Response, error) { return reply(403, `{"status":"ahead"}`, ""), nil })
	if Ahead(context.Background(), rt, "aaa", "bbb") == nil {
		t.Error("accepted an error")
	}
}

func TestNoTokenInErrors(t *testing.T) {
	rt := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "github.com" {
			return reply(302, "", "https://objects.githubusercontent.com/x?token=SECRET"), nil
		}
		return nil, errors.New("broken")
	})
	if _, err := Fetch(context.Background(), rt, "v1.2.3", "SHA256SUMS", 10); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Error(err)
	}
}

func TestNoNewestForModified(t *testing.T) {
	line := sum("something else") + "  firmware-signer_linux_amd64\n"
	c := newChecker(t, func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/latest") {
			return reply(302, "", releases+"/tag/v9.0.0"), nil
		}
		return reply(200, line, ""), nil
	})
	if got := c.check(context.Background(), "v1.2.3"); got.State != Modified || got.Newest != "" {
		t.Errorf("%+v", got)
	}
}

// a release file must not be loaded from a host GitHub does not use.
func TestFetchStaysWithGitHub(t *testing.T) {
	for _, to := range []string{"https://example.org/f", "http://github.com/f", "https://github.com.example.org/f"} {
		rt := roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "github.com" || r.URL.Scheme != "https" {
				t.Error("asked", r.URL)
				return reply(200, "evil", ""), nil
			}
			return reply(302, "", to), nil
		})
		if body, err := Fetch(context.Background(), rt, "v1.2.3", "SHA256SUMS", 100); err == nil {
			t.Errorf("%s: followed, got %q", to, body)
		}
	}
}

// the comparison is an answer of api.github.com itself, not of where it sends us.
func TestAheadFollowsNothing(t *testing.T) {
	rt := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" {
			return reply(200, `{"status":"ahead"}`, ""), nil
		}
		return reply(302, "", "https://example.org/compare"), nil
	})
	if Ahead(context.Background(), rt, "aaa", "bbb") == nil {
		t.Error("followed a redirect")
	}
}

// the limit holds.
func TestFetchLimit(t *testing.T) {
	rt := roundTrip(func(*http.Request) (*http.Response, error) { return reply(200, "12345", ""), nil })
	if _, err := Fetch(context.Background(), rt, "v1.2.3", "f", 4); err == nil {
		t.Error("more than the limit")
	}
	if body, err := Fetch(context.Background(), rt, "v1.2.3", "f", 5); err != nil || string(body) != "12345" {
		t.Error(string(body), err)
	}
}
