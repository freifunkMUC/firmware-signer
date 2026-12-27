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
}

func newWeb(c config.Destination) (*webBackend, error) {
	h, err := newHTTP(c)
	if err != nil {
		return nil, err
	}
	return &webBackend{h}, nil
}

func (w *webBackend) List(ctx context.Context) ([]wire.Item, error) {
	return listNamed(ctx, w.paths, w.Read)
}

// namedPaths checks and sorts the manifests that a configuration names.
func namedPaths(manifests []string) ([]string, error) {
	for _, p := range manifests {
		if !validPath(p) || !strings.HasSuffix(p, ".manifest") {
			return nil, fmt.Errorf("manifest %q: want a path below url that ends in .manifest", CleanText(p))
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(manifests))), nil
}

// listNamed fails as a whole if one manifest is gone: a shorter list would look as if nothing was to be signed.
func listNamed(ctx context.Context, paths []string, read func(context.Context, string) ([]byte, error)) ([]wire.Item, error) {
	var out []wire.Item
	for _, p := range paths {
		data, err := read(ctx, p)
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
