package selfcheck

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	compare    = "https://api.github.com/repos/freifunkMUC/firmware-signer/compare/"
	maxCompare = 8 << 20
)

// GitHub serves release files from these hosts.
var hosts = []string{"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}

var versionPattern = regexp.MustCompile(`^v(\d{1,6})\.(\d{1,6})\.(\d{1,6})(-[0-9A-Za-z.-]+)?$`)

// AssetName is the name of the program in a release.
func AssetName(goos, goarch string) string {
	name := "firmware-signer_" + goos + "_" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// IsRelease reports whether a build with this version comes from a release tag.
func IsRelease(version string) bool {
	return tagPattern.MatchString(version) && !pseudoPattern.MatchString(version)
}

// Newer reports whether a is a later version than b. It is false if one of them is not a release.
func Newer(a, b string) bool {
	x, y := versionPattern.FindStringSubmatch(a), versionPattern.FindStringSubmatch(b)
	if x == nil || y == nil || !IsRelease(a) || !IsRelease(b) {
		return false
	}
	for i := 1; i <= 3; i++ {
		m, _ := strconv.Atoi(x[i]) // at most six digits
		n, _ := strconv.Atoi(y[i])
		if c := cmp.Compare(m, n); c != 0 {
			return c > 0
		}
	}
	return x[4] == "" && y[4] != "" // the release after its candidates; candidates are not ordered
}

// Latest returns the tag GitHub calls the latest release, never a pre-release.
func Latest(ctx context.Context, transport http.RoundTripper) (string, error) {
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := get(ctx, client, releases+"/latest")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	tag, ok := strings.CutPrefix(resp.Header.Get("Location"), releases+"/tag/")
	if resp.StatusCode != http.StatusFound || !ok || !IsRelease(tag) || strings.Contains(tag, "-") {
		return "", errors.New("GitHub did not name the latest release")
	}
	return tag, nil
}

// Fetch returns a file of a release.
func Fetch(ctx context.Context, transport http.RoundTripper, tag, name string, limit int64) ([]byte, error) {
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			return allowed(req.URL)
		},
	}
	resp, err := get(ctx, client, releases+"/download/"+tag+"/"+name)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("file too large")
	}
	return body, nil
}

// Ahead returns nil if commit to has everything of commit from, and more.
func Ahead(ctx context.Context, transport http.RoundTripper, from, to string) error {
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// The files are on the first page only, and not needed.
	resp, err := get(ctx, client, compare+from+"..."+to+"?per_page=1&page=2")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusTooManyRequests:
		return errors.New("GitHub limits the requests from your address, try again in an hour")
	default:
		return fmt.Errorf("GitHub does not compare the two commits: status %d", resp.StatusCode)
	}
	var answer struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxCompare)).Decode(&answer); err != nil {
		return fmt.Errorf("read the comparison: %w", err)
	}
	if answer.Status != "ahead" {
		return fmt.Errorf("GitHub calls it %q instead of ahead", answer.Status)
	}
	return nil
}

func get(ctx context.Context, client *http.Client, address string) (*http.Response, error) {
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
	return resp, nil
}

func allowed(u *url.URL) error {
	if u.Scheme != "https" || !slices.Contains(hosts, u.Host) {
		return fmt.Errorf("refusing to follow to %s://%s", u.Scheme, u.Host)
	}
	return nil
}

// Checksum returns the hash of name from the output format of sha256sum.
func Checksum(sums []byte, name string) (string, error) {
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
