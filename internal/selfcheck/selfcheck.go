// Package selfcheck compares the running program with the checksums of its GitHub release.
//
// A manipulated program can report anything, so this finds accidents, local builds and damaged files,
// not attacks. packaging/run-verified.sh checks from outside.
package selfcheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"time"
)

// States of a Result.
const (
	Release     = "release"
	Modified    = "modified"
	Development = "development"
	Unknown     = "unknown"
)

// Result of a check. Newest is set only if there is a newer release.
type Result struct{ Version, SHA256, State, ReleaseURL, Detail, Newest string }

const (
	releases     = "https://github.com/freifunkMUC/firmware-signer/releases"
	timeout      = 10 * time.Second
	maxBinary    = 256 << 20
	maxRedirects = 5
	sumsFile     = "SHA256SUMS"
	maxSums      = 64 << 10
)

var (
	tagPattern    = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)
	pseudoPattern = regexp.MustCompile(`\d{14}-[0-9a-f]{12}$`)
)

type checker struct {
	transport    http.RoundTripper // nil: the default one
	executable   func() (string, error)
	goos, goarch string
}

// Check never fails: what could not be found out is in State and Detail.
func Check(ctx context.Context, version string) Result {
	c := checker{executable: executable, goos: runtime.GOOS, goarch: runtime.GOARCH}
	return c.check(ctx, version)
}

func executable() (string, error) {
	// Still the running file if the one on disk was replaced.
	if runtime.GOOS == "linux" {
		return "/proc/self/exe", nil
	}
	return os.Executable()
}

func (c checker) check(ctx context.Context, version string) Result {
	r := Result{Version: version, State: Unknown}
	var err error
	if r.SHA256, err = c.hash(); err != nil {
		r.Detail = "cannot read the running program: " + err.Error()
		return r
	}
	if !tagPattern.MatchString(version) || pseudoPattern.MatchString(version) {
		r.State, r.Detail = Development, "not built from a release tag"
		return r
	}
	r.ReleaseURL = releases + "/tag/" + version
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sums, err := Fetch(ctx, c.transport, version, sumsFile, maxSums)
	if err != nil {
		r.Detail = "cannot get the checksums of the release: " + err.Error()
		return r
	}
	name := AssetName(c.goos, c.goarch)
	want, err := Checksum(sums, name)
	switch {
	case err != nil:
		r.Detail = err.Error()
	case want != r.SHA256:
		r.State, r.Detail = Modified, "differs from "+name+" of the release: changed, or built elsewhere"
	default:
		r.State, r.Detail = Release, "same as "+name+" of the release"
		// Only a hint: without an answer there is none.
		if newest, err := Latest(ctx, c.transport); err == nil && Newer(newest, version) {
			r.Newest = newest
		}
	}
	return r
}

func (c checker) hash() (string, error) {
	path, err := c.executable()
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBinary+1))
	if err != nil {
		return "", err
	}
	if n > maxBinary {
		return "", errors.New("file too large")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
