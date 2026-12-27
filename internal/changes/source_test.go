package changes

import (
	"strings"
	"testing"
)

func TestSourceCheck(t *testing.T) {
	for _, good := range []Source{
		{}, {Repo: "example/site"}, {Repo: "example/site", Tag: "v{version}", Dir: "sites/a"},
		{Repo: "https://codeberg.org/example/site", Type: "forgejo"},
		{Repo: "https://git.example.org:8443/group/sub/site", Type: "gitlab", Tag: "{version}"},
	} {
		if err := good.Check(); err != nil {
			t.Errorf("%+v: %v", good, err)
		}
	}
	for _, bad := range []Source{
		{Tag: "v{version}"}, {Type: "gitlab"}, {Repo: "https://codeberg.org/example/site"},
		{Repo: "example/site", Type: "gitlab"}, {Repo: "example/site", Type: "other"},
		{Repo: "http://codeberg.org/example/site", Type: "forgejo"}, {Repo: "https://me@codeberg.org/example/site", Type: "forgejo"},
		{Repo: "https://codeberg.org/example/site/", Type: "forgejo"}, {Repo: "https://codeberg.org/example/../site", Type: "gitlab"},
		{Repo: "https://codeberg.org/example/site?x", Type: "forgejo"}, {Repo: "https://codeberg.org/a/b/c", Type: "forgejo"},
		{Repo: "https://codeberg.org/site", Type: "gitlab"}, {Repo: "https:///example/site", Type: "forgejo"},
		{Repo: "example/site", Tag: "v1"}, {Repo: "example/site", Tag: "{version}{version}"}, {Repo: "example/site", Tag: "../{version}"},
		{Repo: "example/site", Dir: "../x"}, {Repo: "example/site", Dir: "/x"}, {Repo: "example/site", Dir: "x/"},
	} {
		if bad.Check() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestSourceNames(t *testing.T) {
	for _, tc := range []struct {
		src                       Source
		to, release, compare, get string
	}{
		{Source{Repo: "a/b", Tag: "v{version}"}, "1.6.0~rc1", "https://github.com/a/b/releases/tag/v1.6.0-rc1",
			"https://github.com/a/b/compare/v1...v1.6.0-rc1", "https://codeload.github.com/a/b/tar.gz/refs/tags/v1.6.0-rc1"},
		{Source{Repo: "https://codeberg.org/a/b", Type: "forgejo"}, "2", "https://codeberg.org/a/b/releases/tag/2",
			"https://codeberg.org/a/b/compare/1...2", "https://codeberg.org/a/b/archive/2.tar.gz"},
		{Source{Repo: "https://gitlab.com/g/s/b", Type: "gitlab"}, "2", "https://gitlab.com/g/s/b/-/tags/2",
			"https://gitlab.com/g/s/b/-/compare/1...2", "https://gitlab.com/g/s/b/-/archive/2/b-2.tar.gz"},
	} {
		i, ok := tc.src.Links("1", tc.to)
		host, file := tc.src.archive(i.To)
		if !ok || i.ReleaseURL != tc.release || i.CompareURL != tc.compare || host+file != tc.get {
			t.Errorf("%+v %s", i, host+file)
		}
	}
	for _, bad := range []string{"../1", "1/2", "1..2", strings.Repeat("1", 101)} {
		if _, ok := (Source{Repo: "a/b", Tag: "v{version}"}).Links("", bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}
