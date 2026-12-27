package receiver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

func do(h http.Handler, method, target, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func asJSON(t *testing.T, v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestHandler(t *testing.T) {
	s, root := fixture(t)
	var logs bytes.Buffer
	h := Handler(s, Options{Logger: slog.New(slog.NewTextHandler(&logs, nil)), PerIPPost: Rate{1000, 1000}})
	good := asJSON(t, request(t, 1))
	with := func(f func(*wire.AppendRequest)) string {
		r := request(t, 1)
		f(&r)
		return asJSON(t, r)
	}
	const js = "application/json"
	cases := []struct {
		method, target, typ, body string
		code                      int
	}{
		{"GET", "/healthz", "", "", 200},
		{"GET", "/v1/manifests", "", "", 200},
		{"GET", "/v1/manifest?path=" + testPath, "", "", 200},
		{"GET", "/v1/manifest", "", "", 400},
		{"GET", "/v1/manifest?path=" + testPath + "&path=x", "", "", 400},
		{"GET", "/v1/manifest?path=" + testPath + "&x=1", "", "", 400},
		{"GET", "/v1/manifest?path=%zz", "", "", 400},
		{"GET", "/v1/manifest?path=..%2F..%2Fetc%2Fpasswd", "", "", 400},
		{"GET", "/v1/manifest?path=v9/sysupgrade/stable.manifest", "", "", 404},
		{"GET", "/", "", "", 404},
		{"GET", "/v1/manifests/", "", "", 404},
		{"POST", "/v1/manifests", js, "", 405},
		{"GET", "/v1/signatures", "", "", 405},
		{"OPTIONS", "/v1/signatures", "", "", 405},
		{"HEAD", "/v1/manifests", "", "", 405},
		{"POST", "/v1/signatures", "", good, 415},
		{"POST", "/v1/signatures", "text/plain", good, 415},
		{"POST", "/v1/signatures", js + "; charset=latin1", good, 415},
		{"POST", "/v1/signatures", js, "{", 400},
		{"POST", "/v1/signatures", js, `{"extra":1}`, 400},
		{"POST", "/v1/signatures", js, good + good, 400},
		{"POST", "/v1/signatures", js, strings.Repeat(" ", maxBody) + good, 413},
		{"POST", "/v1/signatures", js, with(func(r *wire.AppendRequest) { r.BodySHA256 = strings.Repeat("0", 64) }), 409},
		{"POST", "/v1/signatures", js, with(func(r *wire.AppendRequest) { r.Signature = sign(t, 9, "stable") }), 403},
		{"POST", "/v1/signatures", js, with(func(r *wire.AppendRequest) { r.Path = "evil\nforged" }), 400},
		{"POST", "/v1/signatures", js + "; charset=UTF-8", good, 200},
		{"POST", "/v1/signatures", js, good, 200},
	}
	for _, c := range cases {
		w := do(h, c.method, c.target, c.typ, c.body)
		if w.Code != c.code {
			t.Errorf("%s %s: %d %s, want %d", c.method, c.target, w.Code, w.Body, c.code)
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s %s: security headers missing", c.method, c.target)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Error("CORS header")
		}
		if strings.Contains(w.Body.String(), root) || w.Code >= 400 && strings.Contains(w.Body.String(), "sysupgrade") {
			t.Errorf("answer leaks: %s", w.Body)
		}
	}
	out := logs.String()
	for _, want := range []string{"path=" + testPath + " signer=alice result=appended client=192.0.2.1", "result=already", "result=forbidden", "path=invalid"} {
		if !strings.Contains(out, want) {
			t.Errorf("audit lacks %q in %s", want, out)
		}
	}
	if strings.Contains(out, request(t, 1).Signature) || strings.Contains(out, "forged") {
		t.Error("request content in the log")
	}
}

func TestInternalErrorsStayInside(t *testing.T) {
	s, root := fixture(t)
	s.root = root + "/gone"
	var logs bytes.Buffer
	h := Handler(s, Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	for _, target := range []string{"/v1/manifests", "/v1/manifest?path=" + testPath} {
		w := do(h, "GET", target, "", "")
		if w.Code != 500 || strings.Contains(w.Body.String(), "gone") {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	}
	if !strings.Contains(logs.String(), "gone") {
		t.Error("cause not logged")
	}
}

func TestRateLimits(t *testing.T) {
	s, _ := fixture(t)
	h := Handler(s, Options{PerIP: Rate{0.001, 3}, Global: Rate{0.001, 5}, PerIPPost: Rate{0.001, 1}})
	from := func(addr, method, target string) int {
		r := httptest.NewRequest(method, target, strings.NewReader("{}"))
		r.RemoteAddr = addr
		r.Header.Set("X-Forwarded-For", "203.0.113.9") // ignored without a trusted proxy
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	a, b, c := "192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1"
	if from(a, "POST", "/v1/signatures") != 415 || from(a, "POST", "/v1/signatures") != 429 {
		t.Error("post limit")
	}
	from(a, "GET", "/v1/manifests")
	for range 10 {
		if from(a, "GET", "/v1/manifests") != 429 {
			t.Fatal("per address limit")
		}
	}
	if from(b, "GET", "/v1/manifests") != 200 {
		t.Error("another address must not suffer from a limited one")
	}
	from(b, "GET", "/v1/manifests")
	if from(c, "GET", "/v1/manifests") != 429 {
		t.Error("global limit")
	}
	if from(c, "GET", "/healthz") != 200 {
		t.Error("health check limited")
	}
}

func TestLimiterBoundsMemory(t *testing.T) {
	l := newLimiter(Rate{0.001, 1}, Rate{})
	for i := range maxClients + 100 {
		l.allow(limitKey(netip.MustParseAddr("2001:db8:" + strconv.FormatInt(int64(i), 16) + "::1")))
	}
	if len(l.clients) > maxClients {
		t.Fatal(len(l.clients))
	}
	if limitKey(netip.MustParseAddr("2001:db8::1")) != limitKey(netip.MustParseAddr("2001:db8::ffff")) {
		t.Error("IPv6 not grouped")
	}
}

func TestClientAddr(t *testing.T) {
	a := &api{proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	for _, c := range []struct {
		remote, want string
		xff          []string
	}{
		{"192.0.2.1:1", "192.0.2.1", []string{"203.0.113.9"}},
		{"10.0.0.1:1", "203.0.113.9", []string{"198.51.100.1, 203.0.113.9"}},
		{"10.0.0.1:1", "203.0.113.9", []string{"198.51.100.1", "203.0.113.9, 10.0.0.2"}},
		{"10.0.0.1:1", "10.0.0.1", []string{"rubbish"}},
		{"10.0.0.1:1", "10.0.0.1", nil},
		{"[::ffff:10.0.0.1]:1", "203.0.113.9", []string{"203.0.113.9"}},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := a.clientAddr(r).String(); got != c.want {
			t.Errorf("%s %v: %s", c.remote, c.xff, got)
		}
	}
}

func TestServerTimeouts(t *testing.T) {
	s := NewServer("127.0.0.1:0", http.NotFoundHandler())
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 {
		t.Fatal("missing timeout")
	}
}

func TestSlots(t *testing.T) {
	s := &slots{busy: map[netip.Prefix]int{}}
	key := func(i int) netip.Prefix { return limitKey(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})) }
	for range maxPerClient {
		s.acquire(key(1))
	}
	if s.acquire(key(1)) || !s.acquire(key(2)) {
		t.Fatal("per client bound")
	}
	for i := 3; s.total < maxConcurrent; i++ {
		s.acquire(key(i))
	}
	if s.acquire(key(200)) {
		t.Fatal("total bound")
	}
	s.release(key(1))
	if !s.acquire(key(200)) {
		t.Fatal("slot not returned")
	}
}
