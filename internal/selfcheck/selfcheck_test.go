package selfcheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(status int, body, location string) *http.Response {
	h := http.Header{}
	if location != "" {
		h.Set("Location", location)
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

const program = "the program"

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func newChecker(t *testing.T, rt roundTrip) checker {
	t.Helper()
	path := filepath.Join(t.TempDir(), "exe")
	if err := os.WriteFile(path, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	return checker{transport: rt, executable: func() (string, error) { return path, nil }, goos: "linux", goarch: "amd64"}
}

func serving(body string) roundTrip {
	return func(*http.Request) (*http.Response, error) { return reply(200, body, ""), nil }
}

func TestStates(t *testing.T) {
	line := sum(program) + "  firmware-signer_linux_amd64\n"
	other := sum("x") + "  firmware-signer_linux_amd64\n"
	for name, c := range map[string]struct {
		rt   roundTrip
		want string
	}{
		"release":        {serving(line), Release},
		"modified":       {serving(other), Modified},
		"not listed":     {serving(sum(program) + "  firmware-signer_linux_arm64\n"), Unknown},
		"listed twice":   {serving(line + other), Unknown},
		"not a checksum": {serving("abc  firmware-signer_linux_amd64\n"), Unknown},
		"too large":      {serving(line + strings.Repeat("\n", maxSums)), Unknown},
		"not found":      {func(*http.Request) (*http.Response, error) { return reply(404, line, ""), nil }, Unknown},
		"offline":        {func(*http.Request) (*http.Response, error) { return nil, errors.New("no network") }, Unknown},
	} {
		if got := newChecker(t, c.rt).check(context.Background(), "v1.2.3"); got.State != c.want {
			t.Errorf("%s: %s (%s), want %s", name, got.State, got.Detail, c.want)
		}
	}
}

func TestRedirects(t *testing.T) {
	line := sum(program) + "  firmware-signer_linux_amd64\n"
	for target, want := range map[string]string{
		"https://release-assets.githubusercontent.com/f": Release,
		"https://objects.githubusercontent.com/f":        Release,
		"http://objects.githubusercontent.com/f":         Unknown,
		"https://example.org/f":                          Unknown,
		"https://objects.githubusercontent.com:8443/f":   Unknown,
		"https://github.com.example.org/f":               Unknown,
	} {
		c := newChecker(t, func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				return reply(302, "", target), nil
			}
			return reply(200, line, ""), nil
		})
		if got := c.check(context.Background(), "v1.2.3"); got.State != want {
			t.Errorf("%s: %s (%s), want %s", target, got.State, got.Detail, want)
		}
	}
	loop := newChecker(t, func(r *http.Request) (*http.Response, error) { return reply(302, "", r.URL.String()), nil })
	if got := loop.check(context.Background(), "v1.2.3"); got.State != Unknown {
		t.Errorf("loop: %+v", got)
	}
}

func TestDevelopmentNeedsNoNetwork(t *testing.T) {
	c := newChecker(t, func(r *http.Request) (*http.Response, error) {
		t.Errorf("request to %s", r.URL)
		return nil, errors.New("no")
	})
	for _, v := range []string{"", "(devel)", "v1.2.3+dirty", "v0.0.0-20261227101010-abcdefabcdef",
		"v1.2.4-0.20261227101010-abcdefabcdef", "v1.2.3/../../x"} {
		if got := c.check(context.Background(), v); got.State != Development || got.ReleaseURL != "" {
			t.Errorf("%q: %+v", v, got)
		}
	}
}

func TestUnreadableProgram(t *testing.T) {
	c := newChecker(t, serving(""))
	c.executable = func() (string, error) { return filepath.Join(t.TempDir(), "gone"), nil }
	if got := c.check(context.Background(), "v1.2.3"); got.State != Unknown {
		t.Errorf("%+v", got)
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := newChecker(t, func(r *http.Request) (*http.Response, error) { return nil, r.Context().Err() })
	if got := c.check(ctx, "v1.2.3"); got.State != Unknown {
		t.Errorf("%+v", got)
	}
}

func FuzzChecksum(f *testing.F) {
	f.Add([]byte(sum("a") + "  firmware-signer_linux_amd64\n"))
	f.Fuzz(func(t *testing.T, sums []byte) {
		got, err := Checksum(sums, "firmware-signer_linux_amd64")
		if err == nil && len(got) != 64 {
			t.Errorf("accepted %q", got)
		}
	})
}
