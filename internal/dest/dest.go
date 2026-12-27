// Package dest talks to the places that hold manifests. Every answer is treated as hostile.
package dest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/receiver"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

// Destination holds manifests and accepts signatures.
type Destination interface {
	Name() string
	List(context.Context) ([]wire.Item, error)
	Fetch(ctx context.Context, path string) ([]byte, error)
	Append(context.Context, wire.AppendRequest) (wire.AppendResponse, error)
}

const (
	maxManifestSize = 4 << 20
	maxListSize     = 4 << 20
	maxItems        = 10000
	maxSmallAnswer  = 64 << 10
	maxPathLength   = 512
	maxTextRunes    = 200
)

// New builds the destination described by c. Type dir needs the policies for its local store.
func New(c config.Destination, policies ...map[string]manifest.Policy) (Destination, error) {
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("destination: %w", err)
	}
	var b backend
	var err error
	switch c.Type {
	case config.TypeHTTP:
		b, err = newHTTP(c)
	case config.TypeSSH:
		b = newSSH(c)
	case config.TypeWeb:
		b, err = newWeb(c)
	case config.TypeDir:
		if len(policies) != 1 {
			return nil, fmt.Errorf("destination %s: type dir needs the signing policies", c.Name)
		}
		b, err = receiver.NewStore(c.Dir, policies[0])
	}
	if err != nil {
		return nil, fail(c.Name, "open", err)
	}
	return &checked{name: c.Name, b: b}, nil
}

// backend is the transport; receiver.Store satisfies it as it is.
type backend interface {
	List(context.Context) ([]wire.Item, error)
	Read(ctx context.Context, path string) ([]byte, error)
	Append(context.Context, wire.AppendRequest) (wire.AppendResponse, error)
}

// checked validates what goes to and comes from a backend.
type checked struct {
	name string
	b    backend
}

func (c *checked) Name() string { return c.name }

func (c *checked) List(ctx context.Context) ([]wire.Item, error) {
	items, err := c.b.List(ctx)
	if err == nil {
		err = checkItems(items)
	}
	if err != nil {
		return nil, fail(c.name, "list", err)
	}
	return items, nil
}

func (c *checked) Fetch(ctx context.Context, path string) ([]byte, error) {
	if !validPath(path) {
		return nil, fail(c.name, "fetch", fmt.Errorf("%w: path", receiver.ErrInvalid))
	}
	data, err := c.b.Read(ctx, path)
	if err == nil && (len(data) == 0 || len(data) > maxManifestSize) {
		err = fmt.Errorf("manifest of %d bytes refused", len(data))
	}
	if err != nil {
		return nil, fail(c.name, "fetch", err)
	}
	return data, nil
}

func (c *checked) Append(ctx context.Context, r wire.AppendRequest) (wire.AppendResponse, error) {
	var none wire.AppendResponse
	if !validPath(r.Path) || !isHex(r.BodySHA256, 64) || !isHex(r.Signature, 128) {
		return none, fail(c.name, "append", fmt.Errorf("%w: request", receiver.ErrInvalid))
	}
	resp, err := c.b.Append(ctx, r)
	if err == nil && ((resp.Result != wire.Appended && resp.Result != wire.Already) || !isHex(resp.SHA256, 64)) {
		err = errors.New("invalid answer to append")
	}
	if err != nil {
		return none, fail(c.name, "append", err)
	}
	return resp, nil
}

func checkItems(items []wire.Item) error {
	if len(items) > maxItems {
		return fmt.Errorf("more than %d manifests", maxItems)
	}
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		switch {
		case !validPath(item.Path):
			return fmt.Errorf("invalid path %q", CleanText(item.Path))
		case seen[item.Path]:
			return fmt.Errorf("path %s listed twice", item.Path)
		case item.Linked:
		case !isHex(item.SHA256, 64):
			return fmt.Errorf("%s: invalid hash", item.Path)
		case item.Size <= 0 || item.Size > maxManifestSize:
			return fmt.Errorf("%s: invalid size %d", item.Path, item.Size)
		}
		seen[item.Path] = true
	}
	return nil
}

var segment = regexp.MustCompile(`^[A-Za-z0-9_+~-][A-Za-z0-9._+~-]*$`)

// validPath allows relative manifest paths without hidden or dot segments.
func validPath(p string) bool {
	if len(p) > maxPathLength || !strings.HasSuffix(p, ".manifest") {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if !segment.MatchString(s) {
			return false
		}
	}
	return true
}

func isHex(s string, length int) bool {
	if len(s) != length || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// CleanText makes foreign text safe to display: one line, no control or format characters, bounded.
func CleanText(s string) string {
	var out strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(s, "?") {
		if unicode.IsSpace(r) {
			r = ' '
		} else if !unicode.IsGraphic(r) {
			continue
		}
		if n == maxTextRunes {
			out.WriteString("...")
			break
		}
		out.WriteRune(r)
		n++
	}
	return out.String()
}

// cleanError keeps errors.Is working without exposing the unfiltered text.
type cleanError struct {
	text  string
	kinds []error
}

func (e *cleanError) Error() string   { return e.text }
func (e *cleanError) Unwrap() []error { return e.kinds }

func fail(name, op string, err error) error {
	e := &cleanError{text: name + ": " + op + ": " + CleanText(err.Error())}
	for _, kind := range []error{
		receiver.ErrNotFound, receiver.ErrInvalid, receiver.ErrConflict, receiver.ErrForbidden, ErrReadOnly,
		context.Canceled, context.DeadlineExceeded,
	} {
		if errors.Is(err, kind) {
			e.kinds = append(e.kinds, kind)
		}
	}
	return e
}

// decode accepts exactly one JSON value with known fields.
func decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid answer: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("invalid answer: data after the JSON value")
	}
	return nil
}
