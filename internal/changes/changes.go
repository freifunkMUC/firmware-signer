// Package changes asks what happened in the firmware's source repository between two versions.
// The answer is a reading aid: nothing in it is covered by a signature and nothing in it decides what may be signed.
package changes

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/manifest"
)

const (
	api         = "https://api.github.com"
	web         = "https://github.com"
	archives    = "https://codeload.github.com"
	timeout     = 6 * time.Second
	maxAnswer   = 8 << 20
	maxCommits  = 100
	maxUnpacked = 64 << 20
	maxFiles    = 300 // GitHub lists no more in a comparison
)

var (
	repoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)
	// Versions come from a manifest, i.e. from outside: a plain tag name, no "..", no slash.
	tagPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+-]*(\.[A-Za-z0-9_+-]+)*$`)
	shaPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Commit is one change, its subject is free text of its author.
type Commit struct{ SHA, Subject, URL string }

// Info describes the way from one version to another.
type Info struct {
	Repo, From, To         string
	ReleaseURL, CompareURL string
	Commits                []Commit // newest first, merges left out, at most 100
	Total                  int      // commits including merges
	Behind                 int      // commits of From that are missing in To
	Files                  int
	FilesCut               bool     // GitHub did not list all files
	Sensitive              []string // changed files that decide who may sign and how routers update, domains/ as one line
}

// Client asks GitHub without a login. The zero value is ready to use.
type Client struct {
	base string // for tests, also for the archives
	http *http.Client
}

// Compare fills in the commits between two versions. The links are set even if GitHub does not answer.
func (c Client) Compare(ctx context.Context, src Source, from, to string) (Info, error) {
	info, ok := src.Links(from, to)
	if !ok {
		return info, errors.New("the version is not a tag name")
	}
	if info.From == "" {
		return info, nil
	}
	if src.Type != "" {
		return info, errors.New("commits are only listed for GitHub, use the full comparison")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var a struct {
		Behind  *int `json:"behind_by"`
		Total   *int `json:"total_commits"`
		Commits []struct {
			SHA     string            `json:"sha"`
			Parents []json.RawMessage `json:"parents"`
			Commit  struct {
				Message string `json:"message"`
			} `json:"commit"`
		} `json:"commits"`
		Files []struct {
			Name string `json:"filename"`
			Old  string `json:"previous_filename"`
		} `json:"files"`
	}
	path := "/repos/" + src.Repo + "/compare/" + url.PathEscape(info.From) + "..." + url.PathEscape(info.To) + "?per_page=250"
	if err := c.get(ctx, path, &a); err != nil {
		return info, err
	}
	if a.Behind == nil || a.Total == nil || *a.Behind < 0 || *a.Total < 0 {
		return info, errors.New("GitHub sent an incomplete answer")
	}
	info.Behind, info.Total = *a.Behind, *a.Total
	for _, x := range slices.Backward(a.Commits) {
		if len(x.Parents) > 1 || !shaPattern.MatchString(x.SHA) || len(info.Commits) == maxCommits {
			continue
		}
		subject, _, _ := strings.Cut(x.Commit.Message, "\n")
		info.Commits = append(info.Commits, Commit{x.SHA, subject, src.web() + "/commit/" + x.SHA})
	}
	info.Files, info.FilesCut = len(a.Files), len(a.Files) >= maxFiles
	domains := 0
	for _, f := range a.Files {
		if strings.HasPrefix(f.Name, "domains/") || strings.HasPrefix(f.Old, "domains/") {
			domains++
		}
		for _, n := range []string{f.Name, f.Old} {
			if sensitive(n) && !slices.Contains(info.Sensitive, n) {
				info.Sensitive = append(info.Sensitive, n)
			}
		}
	}
	switch {
	case domains == 1:
		info.Sensitive = append(info.Sensitive, "domains/ (1 file)")
	case domains > 1:
		info.Sensitive = append(info.Sensitive, fmt.Sprintf("domains/ (%d files)", domains))
	}
	return info, nil
}

// sensitive picks the files that hold signing keys, thresholds and update servers.
func sensitive(name string) bool {
	return name == "site.conf" || !strings.HasPrefix(name, "domains/") && strings.Contains(name, "autoupdater")
}

// Site returns site.conf and the files in domains/ of a version, by name. Domains can replace update servers.
func (c Client) Site(ctx context.Context, src Source, version string) (map[string][]byte, error) {
	info, ok := src.Links("", version)
	if !ok {
		return nil, errors.New("the version is not a tag name")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	host, file := src.archive(info.To)
	data, err := c.fetch(ctx, host, file, "application/gzip")
	if err != nil {
		return nil, err
	}
	files, err := unpack(data, src.Dir)
	if err != nil {
		return nil, fmt.Errorf("read the archive: %w", err)
	}
	return files, nil
}

// wanted are the files besides domains/ that decide who may sign and how routers update.
var wanted = append([]string{"site.conf"}, manifest.MakeFiles...)

// unpack ignores the first directory: every forge puts all files into one.
func unpack(data []byte, dir string) (map[string][]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	limited := &io.LimitedReader{R: z, N: maxUnpacked}
	out := map[string][]byte{}
	for t := tar.NewReader(limited); ; {
		h, err := t.Next()
		if limited.N <= 0 {
			return nil, errors.New("too large")
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		_, name, _ := strings.Cut(h.Name, "/")
		if dir != "" {
			var below bool
			if name, below = strings.CutPrefix(name, dir+"/"); !below {
				// A linked directory would hide everything in it.
				if h.Typeflag != tar.TypeDir && name != "" && (name == dir || strings.HasPrefix(dir, name+"/")) {
					return nil, fmt.Errorf("%q is not a directory", name)
				}
				continue
			}
		}
		if !slices.Contains(wanted, name) && name != "domains" && !strings.HasPrefix(name, "domains/") || h.Typeflag == tar.TypeDir {
			continue
		}
		// A link could lead to a file that is not looked at here.
		if _, twice := out[name]; twice || h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%q is not a plain file", name)
		}
		if out[name], err = io.ReadAll(t); err != nil {
			return nil, err
		}
	}
}

func (c Client) get(ctx context.Context, path string, into any) error {
	data, err := c.fetch(ctx, api, path, "application/vnd.github+json")
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("read the answer of the source repository: %w", err)
	}
	return nil
}

func (c Client) fetch(ctx context.Context, base, path, accept string) ([]byte, error) {
	client := c.http
	if c.base != "" {
		base = c.base
	}
	if client == nil {
		client = &http.Client{}
	}
	// A renamed repository answers with a redirect; following it would show the changes of something else.
	own := *client
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return nil, fmt.Errorf("ask the source repository: %w", err)
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "firmware-signer")
	resp, err := own.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask the source repository: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.New("the source repository does not know this version as a tag")
	case http.StatusForbidden, http.StatusTooManyRequests:
		return nil, errors.New("the source repository refuses, probably its limit for requests without login: try again later")
	default:
		return nil, fmt.Errorf("the source repository answered with status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("read the answer of the source repository: %w", err)
	}
	if len(data) > maxAnswer {
		return nil, errors.New("the answer of the source repository is too large")
	}
	return data, nil
}
