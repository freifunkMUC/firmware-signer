package dest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/receiver"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

const (
	dialTimeout    = 10 * time.Second
	requestTimeout = 60 * time.Second
)

type httpBackend struct {
	base   *url.URL
	client *http.Client
	paths  []string // if set, only these are listed
}

func newHTTP(c config.Destination) (*httpBackend, error) {
	base, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	paths, err := namedPaths(c.Manifests)
	if err != nil {
		return nil, err
	}
	return &httpBackend{base: base, paths: paths, client: &http.Client{
		Transport: newTransport(base, c.Connect),
		Timeout:   requestTimeout,
		// A redirect is reported as its status; the signature goes to the configured server only.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// newTransport honours the environment's HTTPS proxy unless connect pins the address.
// CurvePreferences stays unset so Go's hybrid post-quantum key exchange remains on.
func newTransport(base *url.URL, connect string) *http.Transport {
	dialer := &net.Dialer{Timeout: dialTimeout}
	t := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    dialTimeout,
		ResponseHeaderTimeout:  requestTimeout,
		MaxResponseHeaderBytes: maxSmallAnswer,
		MaxConnsPerHost:        8,
		IdleConnTimeout:        30 * time.Second,
		DisableCompression:     true,
		ForceAttemptHTTP2:      true,
	}
	if base.Scheme == "http" {
		t.Proxy = nil
	}
	if connect != "" {
		target := pinned(base, connect)
		t.Proxy = nil
		t.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, target)
		}
	}
	return t
}

// pinned adds the URL's port to a connect value without one.
func pinned(base *url.URL, connect string) string {
	if _, _, err := net.SplitHostPort(connect); err == nil {
		return connect
	}
	port := base.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(connect, port)
}

func (h *httpBackend) List(ctx context.Context) ([]wire.Item, error) {
	if len(h.paths) > 0 {
		return listNamed(ctx, h.paths, h.Read)
	}
	data, err := h.do(ctx, http.MethodGet, h.base.JoinPath("v1", "manifests"), nil, maxListSize)
	if err != nil {
		return nil, err
	}
	var list wire.List
	if err := decode(data, &list); err != nil {
		return nil, err
	}
	return list.Manifests, nil
}

func (h *httpBackend) Read(ctx context.Context, path string) ([]byte, error) {
	u := h.base.JoinPath("v1", "manifest")
	u.RawQuery = url.Values{"path": {path}}.Encode()
	return h.do(ctx, http.MethodGet, u, nil, maxManifestSize)
}

func (h *httpBackend) Append(ctx context.Context, r wire.AppendRequest) (wire.AppendResponse, error) {
	var resp wire.AppendResponse
	body, err := json.Marshal(r)
	if err != nil {
		return resp, err
	}
	data, err := h.do(ctx, http.MethodPost, h.base.JoinPath("v1", "signatures"), body, maxSmallAnswer)
	if err != nil {
		return resp, err
	}
	err = decode(data, &resp)
	return resp, err
}

func (h *httpBackend) do(ctx context.Context, method string, u *url.URL, body []byte, limit int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("read answer: %w", err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("answer larger than %d bytes", limit)
	}
	return data, nil
}

func statusError(resp *http.Response) error {
	text := http.StatusText(resp.StatusCode)
	var e wire.Error
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSmallAnswer))
	if err == nil && decode(data, &e) == nil && e.Error != "" {
		text = CleanText(e.Error)
	}
	kinds := map[int]error{
		http.StatusNotFound:   receiver.ErrNotFound,
		http.StatusBadRequest: receiver.ErrInvalid,
		http.StatusConflict:   receiver.ErrConflict,
		http.StatusForbidden:  receiver.ErrForbidden,
	}
	if kind, ok := kinds[resp.StatusCode]; ok {
		return fmt.Errorf("status %d: %w: %s", resp.StatusCode, kind, text)
	}
	return fmt.Errorf("status %d: %s", resp.StatusCode, text)
}
