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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

// States of a Result.
const (
	Release     = "release"
	Modified    = "modified"
	Development = "development"
	Unknown     = "unknown"
)

// Result of a check.
type Result struct{ Version, SHA256, State, ReleaseURL, Detail string }

const (
	releases     = "https://github.com/freifunkMUC/firmware-signer/releases"
	timeout      = 10 * time.Second
	maxSums      = 64 << 10
	maxBinary    = 256 << 20
	maxRedirects = 5
)

// GitHub serves release files from these hosts.
var hosts = []string{"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}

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
	sums, err := c.fetch(ctx, releases+"/download/"+version+"/SHA256SUMS")
	if err != nil {
		r.Detail = "cannot get the checksums of the release: " + err.Error()
		return r
	}
	name := c.assetName()
	want, err := checksum(sums, name)
	switch {
	case err != nil:
		r.Detail = err.Error()
	case want != r.SHA256:
		r.State, r.Detail = Modified, "differs from "+name+" of the release: changed, or built elsewhere"
	default:
		r.State, r.Detail = Release, "same as "+name+" of the release"
	}
	return r
}

func (c checker) assetName() string {
	name := "firmware-signer_" + c.goos + "_" + c.goarch
	if c.goos == "windows" {
		name += ".exe"
	}
	return name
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

func allowed(u *url.URL) error {
	if u.Scheme != "https" || !slices.Contains(hosts, u.Host) {
		return fmt.Errorf("refusing to follow to %s://%s", u.Scheme, u.Host)
	}
	return nil
}

func (c checker) fetch(ctx context.Context, address string) ([]byte, error) {
	client := &http.Client{
		Transport: c.transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			return allowed(req.URL)
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		// The full address may carry a temporary download token.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, urlErr.Err
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSums+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxSums {
		return nil, errors.New("checksum file too large")
	}
	return body, nil
}

// checksum returns the hash of name from the output format of sha256sum.
func checksum(sums []byte, name string) (string, error) {
	var found []string
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			found = append(found, strings.ToLower(fields[0]))
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("the release lists %s %d times", name, len(found))
	}
	if b, err := hex.DecodeString(found[0]); err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("the release has no valid checksum for %s", name)
	}
	return found[0], nil
}
