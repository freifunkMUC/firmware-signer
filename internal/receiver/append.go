package receiver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

// Append adds one signature of a configured key to a manifest, once per key.
func (s *Store) Append(ctx context.Context, r wire.AppendRequest) (wire.AppendResponse, error) {
	resp, _, err := s.append(ctx, r)
	return resp, err
}

// append also returns the signer's name for the audit log.
func (s *Store) append(ctx context.Context, r wire.AppendRequest) (wire.AppendResponse, string, error) {
	var none wire.AppendResponse
	req, err := parseRequest(r)
	if err != nil {
		return none, "", err
	}
	loc, err := s.locate(req.Path)
	if err != nil {
		return none, "", err
	}
	defer loc.dir.Close()
	// Judge without the lock first: callers without a valid signature never lock or write.
	data, _, err := readRegular(loc.dir, loc.name)
	if err != nil {
		return none, "", err
	}
	v, err := s.judge(data, loc.name, req)
	if err != nil {
		return none, "", err
	}
	if v.already {
		return response(wire.Already, data), v.signer.Name, nil
	}
	resp, err := s.appendLocked(ctx, loc, req)
	return resp, v.signer.Name, err
}

func response(result string, data []byte) wire.AppendResponse {
	sum := sha256.Sum256(data)
	return wire.AppendResponse{Result: result, SHA256: hex.EncodeToString(sum[:])}
}

// appendLocked repeats every check on the open file and then adds the line in place. Unlike publishing
// by rename this needs no permission on the directory, so a compromised receiver cannot replace images.
func (s *Store) appendLocked(ctx context.Context, loc *location, req parsedRequest) (wire.AppendResponse, error) {
	var none wire.AppendResponse
	select {
	case s.writing <- struct{}{}:
		defer func() { <-s.writing }()
	case <-ctx.Done():
		return none, ctx.Err()
	}
	f, err := openAppend(loc)
	if err != nil {
		return none, err
	}
	defer f.Close() // closing releases the lock, as does a crash
	// Any local reader can hold this lock, so it only orders our own processes and never blocks for long.
	// Without it the worst case is a second line of the same key, which routers count once.
	if err := lockFile(ctx, f); err != nil && !errors.Is(err, errLockBusy) {
		return none, fmt.Errorf("lock manifest: %w", err)
	}
	info, err := f.Stat() // before reading, or a change in between goes unnoticed
	if err != nil {
		return none, fmt.Errorf("stat manifest: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestSize+1))
	if err != nil {
		return none, fmt.Errorf("read manifest: %w", err)
	}
	v, err := s.judge(data, loc.name, req)
	if err != nil {
		return none, err
	}
	if v.already {
		return response(wire.Already, data), nil
	}
	out, err := extend(data, v.manifest, req)
	if err != nil {
		return none, err
	}
	if s.beforeWrite != nil {
		s.beforeWrite()
	}
	if err := unchanged(loc, f, info, int64(len(data))); err != nil {
		return none, err
	}
	if err := appendLine(f, int64(len(data)), out[len(data):]); err != nil {
		return none, err
	}
	s.list.invalidate()
	return s.confirm(loc, req)
}

func openAppend(loc *location) (*os.File, error) {
	info, err := loc.dir.Lstat(loc.name)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !info.Mode().IsRegular() {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("stat manifest: %w", err)
	}
	f, err := loc.dir.OpenFile(loc.name, os.O_RDWR|os.O_APPEND|openNonblock, 0)
	if err != nil {
		return nil, fmt.Errorf("open manifest for appending: %w", err)
	}
	if now, err := f.Stat(); err != nil || !os.SameFile(now, info) {
		f.Close()
		return nil, fmt.Errorf("%w: manifest was just replaced", ErrConflict)
	}
	return f, nil
}

// unchanged catches uploads, which do not take our lock, right before the write.
func unchanged(loc *location, f *os.File, was fs.FileInfo, size int64) error {
	open, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat manifest: %w", err)
	}
	named, err := loc.dir.Lstat(loc.name)
	if err != nil || !os.SameFile(named, open) || open.Size() != size || !open.ModTime().Equal(was.ModTime()) {
		return fmt.Errorf("%w: manifest changed while signing", ErrConflict)
	}
	return nil
}

// appendLine writes the line with one call. A full disk can cut it short; then the rest is taken back.
func appendLine(f *os.File, size int64, line []byte) error {
	n, err := f.Write(line)
	if err != nil {
		if info, statErr := f.Stat(); n > 0 && statErr == nil && info.Size() == size+int64(n) {
			err = errors.Join(err, f.Truncate(size))
		}
		return fmt.Errorf("write signature: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync manifest: %w", err)
	}
	return nil
}

// confirm looks at the file under its name again: an upload may have replaced it during the write.
func (s *Store) confirm(loc *location, req parsedRequest) (wire.AppendResponse, error) {
	data, _, err := readRegular(loc.dir, loc.name)
	if err != nil {
		return wire.AppendResponse{}, err
	}
	v, err := s.judge(data, loc.name, req)
	if err != nil {
		return wire.AppendResponse{}, err
	}
	if !v.already {
		return wire.AppendResponse{}, fmt.Errorf("%w: manifest was replaced while signing", ErrConflict)
	}
	return response(wire.Appended, data), nil
}

// extend appends the line and checks that nothing else changed and the result stays readable.
func extend(data []byte, old *manifest.Manifest, req parsedRequest) ([]byte, error) {
	out, err := manifest.Append(data, req.sig)
	if err != nil {
		return nil, fmt.Errorf("%w: append: %w", ErrInvalid, err)
	}
	m, err := manifest.Parse(out)
	if err != nil || len(out) > maxManifestSize || !bytes.HasPrefix(out, data) {
		return nil, fmt.Errorf("%w: result would not be a manifest", ErrInvalid)
	}
	if m.BodySHA256() != req.BodySHA256 || len(m.SignatureLines) != len(old.SignatureLines)+1 {
		return nil, errors.New("append changed more than one signature line")
	}
	return out, nil
}
