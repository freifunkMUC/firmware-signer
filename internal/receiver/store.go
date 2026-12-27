// Package receiver appends signatures to Gluon manifests below a firmware directory.
// The signature is the authorisation, so every input is treated as hostile.
package receiver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

// Errors returned by Store; anything else is an internal failure.
var (
	ErrNotFound  = errors.New("not found")
	ErrInvalid   = errors.New("invalid request")
	ErrConflict  = errors.New("conflict")
	ErrForbidden = errors.New("forbidden")
)

const maxManifestSize = 4 << 20

// Store gives access to the manifests below one firmware root.
type Store struct {
	root     string
	policies map[string]manifest.Policy
	audit    *slog.Logger
	list     listCache
	writing  chan struct{} // one writer at a time in this process
	// beforeWrite lets tests act between the checks and the write.
	beforeWrite func()
}

// NewStore checks that root is a directory and copies the policies.
func NewStore(root string, policies map[string]manifest.Policy) (*Store, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("firmware root: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("firmware root is not a directory")
	}
	if len(policies) == 0 {
		return nil, errors.New("no signing policies")
	}
	own := maps.Clone(policies)
	for branch, p := range own {
		p.Signers = slices.Clone(p.Signers)
		own[branch] = p
	}
	return &Store{writing: make(chan struct{}, 1), root: root, policies: own, list: listCache{limits: defaultLimits}}, nil
}

// readRegular retries when a concurrent rename swaps the file between stat and open.
func readRegular(dir *os.Root, name string) (data []byte, info fs.FileInfo, err error) {
	for range 10 {
		if data, info, err = readOnce(dir, name); !errors.Is(err, ErrConflict) {
			break
		}
	}
	return data, info, err
}

// readOnce reads a regular file of bounded size, refusing symlinks and special files.
func readOnce(dir *os.Root, name string) ([]byte, fs.FileInfo, error) {
	before, err := dir.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return nil, nil, fmt.Errorf("stat manifest: %w", err)
	}
	if !before.Mode().IsRegular() || before.Size() > maxManifestSize {
		return nil, nil, fmt.Errorf("%w: not a manifest file", ErrInvalid)
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open manifest: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) {
		return nil, nil, fmt.Errorf("%w: file changed while opening", ErrConflict)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestSize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read manifest: %w", err)
	}
	if len(data) > maxManifestSize {
		return nil, nil, fmt.Errorf("%w: manifest too large", ErrInvalid)
	}
	return data, info, nil
}

// Read returns the content of one manifest.
func (s *Store) Read(ctx context.Context, p string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	loc, err := s.locate(p)
	if err != nil {
		return nil, err
	}
	defer loc.dir.Close()
	data, _, err := readRegular(loc.dir, loc.name)
	return data, err
}

// parsedRequest is an append request whose fields have the right shape.
type parsedRequest struct {
	wire.AppendRequest
	sig gluonsig.Signature
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func parseRequest(r wire.AppendRequest) (parsedRequest, error) {
	out := parsedRequest{AppendRequest: r}
	if !validPath(r.Path) || !isLowerHex(r.BodySHA256, 64) || !isLowerHex(r.Signature, 128) {
		return out, fmt.Errorf("%w: malformed field", ErrInvalid)
	}
	sig, err := gluonsig.ParseSignature(r.Signature)
	if err != nil {
		return out, fmt.Errorf("%w: signature: %w", ErrInvalid, err)
	}
	out.sig = sig
	return out, nil
}

// verdict is what the policy says about a request against one version of a file.
type verdict struct {
	manifest *manifest.Manifest
	signer   manifest.Signer
	already  bool
}

// judge checks a request against the file content; only an allowed signature passes.
func (s *Store) judge(data []byte, name string, req parsedRequest) (verdict, error) {
	var v verdict
	m, err := manifest.Parse(data)
	if err != nil {
		return v, fmt.Errorf("%w: parse manifest: %w", ErrInvalid, err)
	}
	if m.BodySHA256() != req.BodySHA256 {
		return v, fmt.Errorf("%w: manifest body differs", ErrConflict)
	}
	policy, ok := s.policies[m.Branch]
	if !ok || m.Branch+manifestSuffix != name {
		return v, fmt.Errorf("%w: no policy for this manifest", ErrForbidden)
	}
	i := slices.IndexFunc(policy.Signers, func(c manifest.Signer) bool {
		return gluonsig.Verify(c.Key, m.Body, req.sig)
	})
	if i < 0 {
		return v, fmt.Errorf("%w: signature matches no configured key", ErrForbidden)
	}
	v.manifest, v.signer = m, policy.Signers[i]
	v.already = signedBy(m, v.signer.Key)
	return v, nil
}

// signedBy reports whether any line is a valid signature of key.
func signedBy(m *manifest.Manifest, key gluonsig.PublicKey) bool {
	return slices.ContainsFunc(m.SignatureLines, func(line string) bool {
		sig, err := gluonsig.ParseSignature(line)
		return err == nil && gluonsig.Verify(key, m.Body, sig)
	})
}
