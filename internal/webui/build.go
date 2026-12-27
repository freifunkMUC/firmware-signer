package webui

import (
	"net/url"
	"path"
	"strings"
)

// BuildInfo is what the program found out about its own binary.
type BuildInfo struct {
	Version, SHA256, State, ReleaseURL, Detail string
	Newest                                     string // a later release, if there is one
}

// repository is the only place a release link may lead to.
const repository = "https://github.com/freifunkMUC/firmware-signer/"

type build struct {
	BuildInfo
	Short, Link, Words string
	Modified           bool
}

func newBuild(b BuildInfo) build {
	v := build{BuildInfo: b, Short: b.SHA256, Link: releaseLink(b.ReleaseURL), Modified: b.State == "modified"}
	if len(v.Short) > 16 {
		v.Short = v.Short[:16] + "…"
	}
	switch b.State {
	case "release":
		v.Words = "✓ reports that it matches a published release"
	case "modified":
		v.Words = "✕ does NOT match the published release"
	case "development":
		v.Words = "development build, not a release"
	case "checking":
		v.Words = "still being checked"
	default:
		v.Words = "could not be checked"
	}
	return v
}

// releaseLink returns raw if it stays inside the repository, also after a browser resolved it.
func releaseLink(raw string) string {
	if !strings.HasPrefix(raw, repository) || strings.Contains(raw, `\`) {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(u.Path, `\`) || path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") {
		return ""
	}
	return raw
}
