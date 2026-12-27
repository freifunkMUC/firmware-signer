package localui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

const (
	maxForm      = 64 << 10
	maxWrong     = 5
	cookiePrefix = "fwsign_"
)

// auth holds the one session of a run.
type auth struct {
	cookie  string
	token   string
	session string
	csrf    string
	code    string // shown in the terminal only, never part of a URL

	mu    sync.Mutex
	used  bool
	wrong int
}

// port is the listening port, which is part of the cookie name.
func (a *auth) port() int {
	n, _ := strconv.Atoi(strings.TrimPrefix(a.cookie, cookiePrefix))
	return n
}

func newAuth(port int) *auth {
	return &auth{
		cookie: cookiePrefix + strconv.Itoa(port),
		token:  randomHex(32), session: randomHex(32), csrf: randomHex(32),
		code: randomDigits(8),
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never fails since Go 1.24
	return hex.EncodeToString(b)
}

func randomDigits(n int) string {
	digits := make([]byte, n)
	for i := range digits {
		d, _ := rand.Int(rand.Reader, big.NewInt(10)) // cannot fail, like rand.Read
		digits[i] = '0' + byte(d.Int64())
	}
	return string(digits)
}

// same compares hashes so that neither content nor length shows in the timing.
func same(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

var securityHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
		"font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
	"Cache-Control":                "no-store",
	"Referrer-Policy":              "no-referrer",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Cross-Origin-Embedder-Policy": "require-corp",
	"Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), " +
		"clipboard-read=(), browsing-topics=()",
}

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.overview)
	mux.Handle("GET /static/", webui.Static())
	mux.HandleFunc("POST /review", s.review)
	mux.HandleFunc("POST /sign", s.sign)
	mux.HandleFunc("POST /retry", s.retry)
	mux.HandleFunc("POST /refresh", s.refresh)
	mux.HandleFunc("POST /quit", s.quit)
	return mux
}

// handler puts every check in front of the routes, so that a new route cannot forget one.
func (s *Server) handler(active func()) http.Handler {
	inner := http.StripPrefix(s.base, s.guarded(active))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name, value := range securityHeaders {
			w.Header().Set(name, value)
		}
		// Exact match only: this is what defeats DNS rebinding.
		if r.Host != s.host {
			forbid(w, "unknown host name")
			return
		}
		first, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if !same("/"+first, s.base) || r.URL.RawPath != "" {
			forbid(w, "unknown address: open the link printed by firmware-signer")
			return
		}
		inner.ServeHTTP(w, r)
	})
}

// guarded is behind the secret path, which is cut off here.
func (s *Server) guarded(active func()) http.Handler {
	mux := s.routes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.Query().Has("token") {
			s.askCode(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/login" {
			s.login(w, r)
			return
		}
		// The code page needs its style before there is a session; the files are public.
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/static/") {
			if reason := s.checkSite(r); reason != "" {
				forbid(w, reason)
				return
			}
			mux.ServeHTTP(w, r)
			return
		}
		c, err := r.Cookie(s.auth.cookie)
		if err != nil || !same(c.Value, s.auth.session) {
			forbid(w, "no session: open the link printed by firmware-signer")
			return
		}
		if reason := s.checkOrigin(w, r); reason != "" {
			// Nothing the request carries is logged: it could be anything, even a pasted secret.
			s.log.Warn("request refused", "reason", reason)
			forbid(w, reason)
			return
		}
		active()
		defer active()
		mux.ServeHTTP(w, r)
	})
}

// checkSite refuses reads another page made the browser send.
func (s *Server) checkSite(r *http.Request) string {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "none" && site != "same-origin" {
		return "request from another site"
	}
	return ""
}

// checkOrigin refuses requests another page made the browser send.
func (s *Server) checkOrigin(w http.ResponseWriter, r *http.Request) string {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return s.checkSite(r)
	}
	if reason := s.checkPost(w, r); reason != "" {
		return reason
	}
	if !same(r.PostForm.Get("csrf"), s.auth.csrf) {
		return "wrong CSRF token, reload the page"
	}
	return ""
}

func (s *Server) checkPost(w http.ResponseWriter, r *http.Request) string {
	if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		return "not a same-origin request"
	}
	// Under no-referrer browsers send "null" for form posts; Sec-Fetch-Site above decides then.
	if o := r.Header.Get("Origin"); o != "http://"+s.host && o != "null" {
		return "wrong origin"
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		return "unreadable form"
	}
	return ""
}

// askCode answers the link. The link alone opens nothing: a browser may be started with it on its
// command line, which other users of the machine can read.
func (s *Server) askCode(w http.ResponseWriter, r *http.Request) {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	if !same(r.URL.Query().Get("token"), s.auth.token) {
		forbid(w, "wrong token")
		return
	}
	if s.auth.used {
		if c, err := r.Cookie(s.auth.cookie); err == nil && same(c.Value, s.auth.session) {
			http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
			return
		}
		s.log.Warn("the one-time link was opened again; if that was not you, stop the program")
		forbid(w, "this link was already used; if that was not you, stop the program")
		return
	}
	s.codePage(w, http.StatusOK)
}

func (s *Server) codePage(w http.ResponseWriter, status int, flash ...webui.Flash) {
	s.page(w, status, "login", "Enter the code from your terminal", s.auth.token, flash...)
}

// login exchanges the link's token and the code for the session cookie, once.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if reason := s.checkPost(w, r); reason != "" {
		forbid(w, reason)
		return
	}
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	if s.auth.used || s.auth.wrong >= maxWrong || !same(r.PostForm.Get("token"), s.auth.token) {
		forbid(w, "wrong token or link already used")
		return
	}
	if !same(strings.Join(strings.Fields(r.PostForm.Get("code")), ""), s.auth.code) {
		s.auth.wrong++
		s.log.Warn("wrong code entered; if that was not you, somebody else has the link", "attempt", s.auth.wrong)
		if s.auth.wrong >= maxWrong {
			forbid(w, "too many wrong codes, the program has stopped")
			s.stop()
			return
		}
		s.codePage(w, http.StatusForbidden, webui.Flash{Kind: "danger", Text: "This is not the code from the terminal."})
		return
	}
	s.auth.used = true
	http.SetCookie(w, s.cookie(s.auth.session, 0))
	http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
}

func (s *Server) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: s.auth.cookie, Value: value, Path: s.base + "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func forbid(w http.ResponseWriter, reason string) {
	http.Error(w, "Forbidden: "+reason, http.StatusForbidden)
}
