package dest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

// ErrReadOnly means that somebody has to add the signature on the server.
var ErrReadOnly = errors.New("this destination is read only, add the signature by hand")

// webBackend reads known manifests from a plain web server.
type webBackend struct {
	*httpBackend
	paths []string
}

func newWeb(c config.Destination) (*webBackend, error) {
	h, err := newHTTP(c)
	if err != nil {
		return nil, err
	}
	for _, p := range c.Manifests {
		if !validPath(p) || !strings.HasSuffix(p, ".manifest") {
			return nil, fmt.Errorf("manifest %q: want a path below url that ends in .manifest", CleanText(p))
		}
	}
	return &webBackend{h, slices.Compact(slices.Sorted(slices.Values(c.Manifests)))}, nil
}

// List fails as a whole if one manifest is gone: a shorter list would look as if nothing was to be signed.
func (w *webBackend) List(ctx context.Context) ([]wire.Item, error) {
	var out []wire.Item
	for _, p := range w.paths {
		data, err := w.Read(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		sum := sha256.Sum256(data)
		out = append(out, wire.Item{Path: p, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))})
	}
	return out, nil
}

func (w *webBackend) Read(ctx context.Context, path string) ([]byte, error) {
	return w.do(ctx, http.MethodGet, w.base.JoinPath(path), nil, maxManifestSize)
}

func (w *webBackend) Append(context.Context, wire.AppendRequest) (wire.AppendResponse, error) {
	return wire.AppendResponse{}, ErrReadOnly
}
