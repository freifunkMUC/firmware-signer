package receiver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

const (
	maxBody        = 4 << 10
	requestTimeout = 20 * time.Second
	bodyTimeout    = 10 * time.Second
	maxConcurrent  = 32 // each request may hold a manifest in memory
	maxPerClient   = 8  // so that one slow caller cannot take every slot
)

// Options configure Handler; zero values mean safe defaults.
type Options struct {
	TrustedProxies []netip.Prefix // peers whose X-Forwarded-For is believed
	Logger         *slog.Logger
	PerIP, Global  Rate // reads
	PerIPPost      Rate // appends, in addition to the two above
}

// Rate is a token bucket: PerSecond tokens refill up to Burst.
type Rate struct {
	PerSecond float64
	Burst     int
}

func (r Rate) or(def Rate) Rate {
	if r.PerSecond <= 0 || r.Burst <= 0 {
		return def
	}
	return r
}

// NewServer wraps a handler in a server with timeouts against slow callers.
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

type api struct {
	store   *Store
	log     *slog.Logger
	proxies []netip.Prefix
	all     *limiter
	posts   *limiter
	slots   *slots
}

// Handler serves the HTTP API. It sends no CORS headers, so other web pages cannot use it.
func Handler(s *Store, o Options) http.Handler {
	a := &api{store: s, log: o.Logger, proxies: o.TrustedProxies, slots: &slots{busy: map[netip.Prefix]int{}}}
	if a.log == nil {
		a.log = slog.Default()
	}
	a.all = newLimiter(o.PerIP.or(Rate{20, 300}), o.Global.or(Rate{100, 1000}))
	a.posts = newLimiter(o.PerIPPost.or(Rate{2, 60}), Rate{})
	return a
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Cache-Control", "no-store")

	method, serve := a.route(r.URL.Path)
	switch {
	case serve == nil:
		fail(w, http.StatusNotFound, "not found")
		return
	case r.Method != method:
		h.Set("Allow", method)
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.URL.Path == "/healthz" {
		serve(w, r, "")
		return
	}
	client := a.clientAddr(r)
	key := limitKey(client)
	if !a.all.allow(key) || method == http.MethodPost && !a.posts.allow(key) {
		h.Set("Retry-After", "5")
		fail(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	// The body comes first: callers that send it slowly must not occupy the slots.
	if method == http.MethodPost && !a.readBody(w, r) {
		return
	}
	if !a.slots.acquire(key) {
		h.Set("Retry-After", "5")
		fail(w, http.StatusServiceUnavailable, "busy")
		return
	}
	defer a.slots.release(key)
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	serve(w, r.WithContext(ctx), client.String())
}

type serveFunc func(w http.ResponseWriter, r *http.Request, client string)

func (a *api) route(p string) (string, serveFunc) {
	switch p {
	case "/healthz":
		return http.MethodGet, func(w http.ResponseWriter, _ *http.Request, _ string) { io.WriteString(w, "ok\n") }
	case "/v1/manifests":
		return http.MethodGet, a.list
	case "/v1/manifest":
		return http.MethodGet, a.read
	case "/v1/signatures":
		return http.MethodPost, a.sign
	}
	return "", nil
}

func (a *api) list(w http.ResponseWriter, r *http.Request, _ string) {
	items, err := a.store.List(r.Context())
	if err != nil {
		a.failWith(w, err)
		return
	}
	reply(w, http.StatusOK, wire.List{Manifests: items})
}

func (a *api) read(w http.ResponseWriter, r *http.Request, _ string) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["path"]) != 1 {
		a.failWith(w, ErrInvalid)
		return
	}
	data, err := a.store.Read(r.Context(), q.Get("path"))
	if err != nil {
		a.failWith(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(data)
}

// decodeStrict reads exactly one JSON object without unknown fields.
func decodeStrict(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data", ErrInvalid)
	}
	return nil
}

func jsonContent(header string) bool {
	typ, params, err := mime.ParseMediaType(header)
	if err != nil || typ != "application/json" {
		return false
	}
	charset, ok := params["charset"]
	return len(params) == 0 || ok && len(params) == 1 && strings.EqualFold(charset, "utf-8")
}

// readBody replaces the body by its bytes in memory, or answers the request itself.
func (a *api) readBody(w http.ResponseWriter, r *http.Request) bool {
	if !jsonContent(r.Header.Get("Content-Type")) || r.Header.Get("Content-Encoding") != "" {
		fail(w, http.StatusUnsupportedMediaType, "unsupported media type")
		return false
	}
	// Not every ResponseWriter has deadlines; the server's ReadTimeout remains.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyTimeout))
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			fail(w, http.StatusRequestEntityTooLarge, "request too large")
			return false
		}
		a.failWith(w, ErrInvalid)
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return true
}

func (a *api) sign(w http.ResponseWriter, r *http.Request, client string) {
	var req wire.AppendRequest
	if err := decodeStrict(r.Body, &req); err != nil {
		a.failWith(w, err)
		return
	}
	resp, signer, err := a.store.append(r.Context(), req)
	audit(a.log, req.Path, signer, resp.Result, client, err)
	if err != nil {
		a.failWith(w, err)
		return
	}
	reply(w, http.StatusOK, resp)
}

// audit writes one line per append attempt; unchecked input never reaches it.
func audit(log *slog.Logger, p, signer, result, client string, err error) {
	if !validPath(p) {
		p = "invalid"
	}
	if err != nil {
		_, result = classify(err)
	}
	args := []any{"path", p, "signer", signer, "result", result, "client", client}
	if code, _ := classify(err); err != nil && code == http.StatusInternalServerError {
		log.Error("append", append(args, "error", err.Error())...)
		return
	}
	log.Info("append", args...)
}

// classify maps an error to the only texts a caller ever sees.
func classify(err error) (int, string) {
	for _, c := range []struct {
		is   error
		code int
	}{{ErrInvalid, http.StatusBadRequest}, {ErrNotFound, http.StatusNotFound}, {ErrConflict, http.StatusConflict}, {ErrForbidden, http.StatusForbidden}} {
		if errors.Is(err, c.is) {
			return c.code, c.is.Error()
		}
	}
	return http.StatusInternalServerError, "internal error"
}

func (a *api) failWith(w http.ResponseWriter, err error) {
	code, text := classify(err)
	if code == http.StatusInternalServerError {
		a.log.Error("request failed", "error", err.Error())
	}
	fail(w, code, text)
}

func fail(w http.ResponseWriter, code int, text string) {
	reply(w, code, wire.Error{Error: text})
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v) // the caller has gone away if this fails
}

// clientAddr walks X-Forwarded-For from the right, as long as the hop before is trusted.
func (a *api) clientAddr(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && a.trusted(addr); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = next.Unmap().WithZone("")
	}
	return addr
}

func (a *api) trusted(addr netip.Addr) bool {
	for _, p := range a.proxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
