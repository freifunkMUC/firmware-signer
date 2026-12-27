package dest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/config"
)

// With manifests in the configuration a receiver is only asked for those, never for its whole list.
func TestHTTPNamedManifests(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path+" "+r.URL.Query().Get("path"))
		if strings.HasPrefix(r.URL.Query().Get("path"), "gone/") {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "BRANCH=stable\n")
	}))
	defer srv.Close()
	c := config.Destination{Name: "a", Type: config.TypeHTTP, URL: srv.URL,
		Manifests: []string{"line/testing/sysupgrade/testing.manifest", "line/stable/sysupgrade/stable.manifest"}}
	h, err := newHTTP(c)
	if err != nil {
		t.Fatal(err)
	}
	items, err := h.List(t.Context())
	if err != nil || len(items) != 2 || items[0].Path != c.Manifests[1] || items[0].Size != 14 || len(items[0].SHA256) != 64 {
		t.Fatal(items, err)
	}
	if want := []string{"/v1/manifest " + c.Manifests[1], "/v1/manifest " + c.Manifests[0]}; !slices.Equal(asked, want) {
		t.Error("asked for", asked)
	}
	c.Manifests = append(c.Manifests, "gone/sysupgrade/stable.manifest")
	if h, err = newHTTP(c); err != nil {
		t.Fatal(err)
	}
	if items, err := h.List(t.Context()); err == nil {
		t.Error("a missing manifest was left out:", items)
	}
	c.Manifests = []string{"../x.manifest"}
	if _, err := newHTTP(c); err == nil {
		t.Error("accepted a path outside")
	}
}

func TestConnectBypassesTheProxy(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "signer.example.org"}
	if newTransport(base, "").Proxy == nil || newTransport(base, "a.example.org").Proxy != nil {
		t.Error("only a pinned address may bypass the proxy")
	}
}
