package localui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

var posts = []string{"/review", "/sign", "/retry", "/refresh", "/quit"}

func TestOneTimeLink(t *testing.T) {
	a := newWorld(t).start()
	bare := func(u string) *http.Request {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		return req
	}
	for _, path := range []string{"/", "/nothing", "/?token=", "/?token=" + strings.Repeat("0", 64)} {
		if r := a.do(bare(a.base + path)); r.status != http.StatusForbidden || len(r.header["Set-Cookie"]) != 0 {
			t.Fatal(path, r.status)
		}
	}
	page := a.do(bare(a.link))
	if page.status != http.StatusOK || len(page.header["Set-Cookie"]) != 0 || !strings.Contains(page.body, `name="code"`) {
		t.Fatal("the link alone must only ask for the code", page.status)
	}
	if strings.Contains(page.body, a.s.auth.code) || strings.Contains(page.body, a.csrf) || strings.Contains(page.body, a.s.auth.session) {
		t.Fatal("the code page gives something away")
	}
	first := a.login(a.s.auth.code)
	if first.status != http.StatusSeeOther || first.header.Get("Location") != a.s.base+"/" {
		t.Fatal(first.status, first.header)
	}
	cookie := first.header.Get("Set-Cookie")
	for _, want := range []string{cookiePrefix, "HttpOnly", "SameSite=Strict", "Path=" + a.s.base + "/;"} {
		if !strings.Contains(cookie, want) {
			t.Fatal("cookie lacks", want)
		}
	}
	if strings.Contains(cookie, "Domain=") {
		t.Fatal("cookie must stay on this host")
	}
	if r := a.do(bare(a.link)); r.status != http.StatusForbidden || len(r.header["Set-Cookie"]) != 0 {
		t.Fatal("link worked twice")
	}
	if r := a.login(a.s.auth.code); r.status != http.StatusForbidden || len(r.header["Set-Cookie"]) != 0 {
		t.Fatal("code worked twice")
	}
	if r := a.get(a.link[len(a.base):]); r.status != http.StatusSeeOther {
		t.Fatal("a reload in the browser that is logged in must lead back", r.status)
	}
	if !strings.Contains(a.logs.String(), "opened again") {
		t.Fatal("reuse not reported")
	}
}

func TestSessionRequired(t *testing.T) {
	a := newWorld(t).start()
	for _, value := range []string{"", "wrong"} {
		for _, path := range posts {
			req := a.request(http.MethodPost, path, url.Values{"csrf": {a.csrf}})
			req.Header.Set("Cookie", a.s.auth.cookie+"="+value)
			a.refused(a.do(req), http.StatusForbidden, "no session")
		}
	}
}

// DNS rebinding: a foreign name that resolves to loopback reaches us with its own Host.
func TestHostCheck(t *testing.T) {
	a := newWorld(t).start()
	_, port, _ := strings.Cut(a.s.host, ":")
	link, _ := url.Parse(a.link)
	for _, host := range []string{"attacker.example:" + port, "127.0.0.2:" + port, "localhost:" + port,
		"fw-0.localhost:" + port, a.s.host + ".", "x" + a.s.host, a.s.host[:len(a.s.host)-1]} {
		for _, c := range []struct{ method, path string }{
			{http.MethodGet, "/"}, {http.MethodPost, "/sign"}, {http.MethodGet, "/?" + link.RawQuery},
		} {
			req := a.request(c.method, c.path, url.Values{"csrf": {a.csrf}})
			req.Host = host
			a.refused(a.do(req), http.StatusForbidden, "unknown host")
		}
	}
}

func TestCrossSiteRequests(t *testing.T) {
	a := newWorld(t).start()
	other := newWorld(t).start()
	cases := []struct{ header, value, why string }{
		{"Sec-Fetch-Site", "", "same-origin"},
		{"Sec-Fetch-Site", "cross-site", "same-origin"},
		{"Sec-Fetch-Site", "same-site", "same-origin"},
		{"Sec-Fetch-Site", "none", "same-origin"},
		{"Origin", "", "origin"},
		{"Origin", "http://attacker.example", "origin"},
		{"Origin", other.origin, "origin"},
		{"Origin", strings.Replace(a.origin, "http:", "https:", 1), "origin"},
	}
	for _, path := range posts {
		for _, c := range cases {
			req := a.request(http.MethodPost, path, url.Values{"csrf": {a.csrf}})
			req.Header.Set(c.header, c.value)
			a.refused(a.do(req), http.StatusForbidden, c.why)
		}
		for _, csrf := range []string{"", "wrong", other.csrf} {
			a.refused(a.do(a.request(http.MethodPost, path, url.Values{"csrf": {csrf}})), http.StatusForbidden, "CSRF")
		}
		// The token in the query string does not count.
		a.refused(a.do(a.request(http.MethodPost, path+"?csrf="+a.csrf, url.Values{})), http.StatusForbidden, "CSRF")
	}
	for _, site := range []string{"cross-site", "same-site"} {
		req := a.request(http.MethodGet, "/", nil)
		req.Header.Set("Sec-Fetch-Site", site)
		a.refused(a.do(req), http.StatusForbidden, "another site")
	}
	// What a browser sends for our own forms under no-referrer.
	req := a.request(http.MethodPost, "/refresh", url.Values{"csrf": {a.csrf}})
	req.Header.Set("Origin", "null")
	if r := a.do(req); r.status != http.StatusSeeOther {
		t.Fatal(r.status, r.body)
	}
}

func TestLargeFormRefused(t *testing.T) {
	a := newWorld(t).start()
	a.refused(a.post("/sign", "review_id", strings.Repeat("x", maxForm)), http.StatusForbidden, "unreadable form")
}

func TestNoGetSideEffectsAndNoCORS(t *testing.T) {
	a := newWorld(t).start()
	for _, path := range posts {
		if r := a.get(path + "?csrf=" + a.csrf); r.status != http.StatusMethodNotAllowed && r.status != http.StatusNotFound {
			t.Fatal("GET", path, r.status)
		}
	}
	req := a.request(http.MethodOptions, "/sign", nil)
	req.Header.Set("Origin", "http://attacker.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	r := a.do(req)
	if r.status < 400 {
		t.Fatal("preflight accepted", r.status)
	}
	for name := range r.header {
		if strings.HasPrefix(name, "Access-Control-") {
			t.Fatal("CORS header", name)
		}
	}
	if a.one.appended() != 0 {
		t.Fatal("GET changed something")
	}
}

func TestSecurityHeaders(t *testing.T) {
	a := newWorld(t).start()
	bare, _ := http.NewRequest(http.MethodGet, a.base+"/", nil)
	for _, r := range []reply{a.get("/"), a.do(bare), a.get("/static/none"), a.post("/sign")} {
		for name, value := range securityHeaders {
			// The not-found answer of the static handler may set its own caching.
			if r.header.Get(name) != value && !(r.status == http.StatusNotFound && name == "Cache-Control") {
				t.Fatal(r.status, name, r.header.Get(name))
			}
		}
		csp := r.header.Get("Content-Security-Policy")
		for _, bad := range []string{"unsafe-", "http:", "https:", "*", "data:"} {
			if strings.Contains(csp, bad) {
				t.Fatal("CSP allows", bad)
			}
		}
		if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "default-src 'none'") {
			t.Fatal(csp)
		}
	}
}

func TestCodeGuessing(t *testing.T) {
	a := newWorld(t).start()
	if a.s.auth.code == "00000000" || len(a.s.auth.code) != 8 {
		t.Fatal(a.s.auth.code)
	}
	// Without the link's token nobody can use up the attempts.
	for range 2 * maxWrong {
		req := a.request(http.MethodPost, "/login", url.Values{"token": {"wrong"}, "code": {a.s.auth.code}})
		if r := a.do(req); r.status != http.StatusForbidden || len(r.header["Set-Cookie"]) != 0 {
			t.Fatal(r.status)
		}
	}
	cross := a.request(http.MethodPost, "/login", url.Values{"token": {a.s.auth.token}, "code": {a.s.auth.code}})
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	if r := a.do(cross); r.status != http.StatusForbidden || a.s.auth.used {
		t.Fatal("login from another site")
	}
	for i := range maxWrong {
		if r := a.login("00000000"); r.status != http.StatusForbidden || len(r.header["Set-Cookie"]) != 0 {
			t.Fatal(i, r.status)
		}
	}
	select {
	case err := <-a.done:
		a.done <- err
	case <-time.After(5 * time.Second):
		t.Fatal("still running after too many wrong codes")
	}
}

// On macOS the host is the same for every local web server, so only the path keeps the cookie away from them.
func TestSecretPath(t *testing.T) {
	a := newWorld(t).start()
	for _, base := range []string{"", "/" + strings.Repeat("0", 32), a.s.base + "0", "/." + a.s.base, "/%2e" + a.s.base} {
		for _, path := range []string{"/", "/static/app.css", "/?" + a.link[strings.Index(a.link, "token="):], "/sign"} {
			req := a.request(http.MethodGet, "/", nil)
			u, err := url.Parse(a.origin + base + path)
			if err != nil {
				t.Fatal(err)
			}
			req.URL = u
			r := a.do(req)
			a.refused(r, http.StatusForbidden, "unknown address")
			if strings.Contains(r.body, a.s.base[1:]) {
				t.Fatal("the answer names the secret path")
			}
		}
	}
	if a.s.base == newWorld(t).start().s.base || len(a.s.base) != 33 {
		t.Fatal("not random", a.s.base)
	}
	if hostName("darwin") != "127.0.0.1" || !strings.HasSuffix(hostName("linux"), ".localhost") {
		t.Fatal("wrong name")
	}
}
