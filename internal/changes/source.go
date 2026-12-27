package changes

import (
	"errors"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Source says where the site configuration of a network is kept and what the tag of a version is called.
type Source struct {
	Repo string // owner/name on GitHub, or the https address of a repository elsewhere
	Type string // "" (GitHub), "gitlab" or "forgejo" (also Gitea)
	Tag  string // name of the tag with {version}, "" for the version itself
	Dir  string // directory of site.conf, "" for the top one
}

const placeholder = "{version}"

var (
	partPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)
	hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)
)

// Set reports whether a repository is configured.
func (s Source) Set() bool { return s.Repo != "" }

// Check explains what is wrong with a source.
func (s Source) Check() error {
	if !s.Set() {
		if s != (Source{}) {
			return errors.New("source_type, source_tag and source_dir need source_repo")
		}
		return nil
	}
	switch s.Type {
	case "":
		if !repoPattern.MatchString(s.Repo) {
			return errors.New("source_repo must be owner/name on GitHub, elsewhere set source_type as well")
		}
	case "gitlab", "forgejo":
		u, err := url.Parse(s.Repo)
		if err != nil || u.Scheme != "https" || !hostPattern.MatchString(u.Host) || s.Repo != "https://"+u.Host+u.Path {
			return errors.New("source_repo must be a plain https address of a repository")
		}
		parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
		if len(parts) < 2 || s.Type == "forgejo" && len(parts) != 2 {
			return errors.New("source_repo must name the owner and the repository")
		}
		for _, p := range parts {
			if !partPattern.MatchString(p) {
				return errors.New("source_repo must be a plain https address of a repository")
			}
		}
	default:
		return errors.New("source_type must be gitlab or forgejo, or left out for GitHub")
	}
	if s.Tag != "" && (strings.Count(s.Tag, placeholder) != 1 || !tagPattern.MatchString(strings.Replace(s.Tag, placeholder, "1", 1))) {
		return errors.New("source_tag must be a tag name that contains {version} once")
	}
	if s.Dir != "" {
		for _, p := range strings.Split(s.Dir, "/") {
			if !partPattern.MatchString(p) {
				return errors.New("source_dir must be a relative directory")
			}
		}
	}
	return nil
}

// tag returns the tag of a version, "" if there cannot be one. Versions come from outside.
func (s Source) tag(version string) string {
	if version == "" || len(version) > 100 {
		return ""
	}
	t := strings.ReplaceAll(version, "~", "-") // not possible in the name of a tag
	if s.Tag != "" {
		t = strings.Replace(s.Tag, placeholder, t, 1)
	}
	if !tagPattern.MatchString(t) {
		return ""
	}
	return t
}

func (s Source) web() string {
	if s.Type == "" {
		return web + "/" + s.Repo
	}
	return s.Repo
}

// Links returns what is known without asking anyone. ok is false if a version cannot be a tag.
func (s Source) Links(from, to string) (info Info, ok bool) {
	b := s.tag(to)
	if !s.Set() || s.Check() != nil || b == "" {
		return Info{}, false
	}
	base := s.web()
	if s.Type == "gitlab" {
		base += "/-"
	}
	info = Info{Repo: s.Repo, To: b, ReleaseURL: base + "/releases/tag/" + url.PathEscape(b)}
	if s.Type == "gitlab" {
		info.ReleaseURL = base + "/tags/" + url.PathEscape(b)
	}
	if a := s.tag(from); a != "" && a != b {
		info.From = a
		info.CompareURL = base + "/compare/" + url.PathEscape(a) + "..." + url.PathEscape(b)
	}
	return info, true
}

// archive returns host and path of the packed source of a version. On GitHub the full name of the tag is used, so that
// a branch of the same name cannot answer instead.
func (s Source) archive(tag string) (host, file string) {
	t := url.PathEscape(tag)
	if s.Type == "" {
		return archives, "/" + s.Repo + "/tar.gz/refs/tags/" + t
	}
	u, _ := url.Parse(s.Repo)
	if s.Type == "gitlab" {
		return "https://" + u.Host, u.Path + "/-/archive/" + t + "/" + path.Base(u.Path) + "-" + t + ".tar.gz"
	}
	return "https://" + u.Host, u.Path + "/archive/" + t + ".tar.gz"
}
