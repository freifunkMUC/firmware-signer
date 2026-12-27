package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/communities"
	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/update"
)

const goneManifest = "gone/sysupgrade/stable.manifest"

// webConfig lacks the first two manifests of a community without receivers and names one of its own. The list is split.
func webConfig(t *testing.T) (config.Config, []string) {
	t.Helper()
	data, err := os.ReadFile("testdata/web-community.json")
	if err != nil {
		t.Fatal(err)
	}
	known := communities.Community{ID: "web"}
	if err := json.Unmarshal(data, &known); err != nil {
		t.Fatal(err)
	}
	before := knownCommunities
	t.Cleanup(func() { knownCommunities = before })
	knownCommunities = func() ([]communities.Community, error) { return []communities.Community{known}, nil }
	c := known.Config
	names := c.Destinations[0].Manifests
	c.SiteConf, c.KeyFile, c.KeyCommand = "/etc/site.conf", "", []string{"sh", "-c", "pass k 2>/dev/null && true"}
	c.Destinations = []config.Destination{
		{Name: "other", Type: config.TypeWeb, URL: "https://example.org", Manifests: []string{"a.manifest"}},
		{Name: "one", Type: config.TypeWeb, URL: "HTTPS://Firmware.ffmuc.net:443/", Manifests: []string{goneManifest, names[2]}},
		{Name: "two", Type: config.TypeWeb, URL: "https://firmware.ffmuc.net", Manifests: slices.Clone(names[3:])},
	}
	return c, names
}

func runRefresh(t *testing.T, c config.Config, answers string) (config.Config, string, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "config.json")
	before, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, before, 0o640); err != nil {
		t.Fatal(err)
	}
	e, out, errOut := testEnv(map[string]string{configEnv: file})
	e.stdin = strings.NewReader(answers)
	if code := run(context.Background(), e, []string{"init", "-refresh"}); code != exitOK {
		t.Fatal(code, errOut)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(file); runtime.GOOS != "windows" && st.Mode().Perm() != 0o640 {
		t.Error("mode", st.Mode())
	}
	if entries, _ := os.ReadDir(filepath.Dir(file)); len(entries) != 1 {
		t.Error("left behind:", entries)
	}
	if slices.Equal(data, before) != strings.Contains(out.String(), "Nothing") {
		t.Error("changed and said otherwise:", out)
	}
	var after config.Config
	if err := json.Unmarshal(data, &after); err != nil {
		t.Fatal(err)
	}
	return after, out.String(), string(data)
}

func TestRefresh(t *testing.T) {
	for answers, want := range map[string]struct{ added, removed bool }{
		"":         {},
		"n\nn\n":   {},
		"y\nn\n":   {added: true},
		"n\nyes":   {removed: true},
		"y\nY\n":   {added: true, removed: true},
		"yy\nno\n": {},
	} {
		c, names := webConfig(t)
		after, out, text := runRefresh(t, c, answers)
		wanted, _ := webConfig(t)
		if want.removed {
			wanted.Destinations[1].Manifests = wanted.Destinations[1].Manifests[1:]
		}
		if want.added {
			wanted.Destinations[1].Manifests = append(wanted.Destinations[1].Manifests, names[:2]...)
		}
		a, _ := json.Marshal(after)
		b, _ := json.Marshal(wanted)
		if string(a) != string(b) {
			t.Errorf("%q:\n got %s\nwant %s", answers, a, b)
		}
		if !strings.Contains(out, "- "+goneManifest) || !strings.Contains(out, "+ "+names[0]) || strings.Contains(out, "+ "+names[2]) {
			t.Errorf("%q: %s", answers, out)
		}
		if want.added && !strings.Contains(text, "2>/dev/null && true") {
			t.Error("key_command is not readable any more:", text)
		}
	}
}

func TestRefreshHasNothingToDo(t *testing.T) {
	c, names := webConfig(t)
	c.Destinations[1].Manifests = slices.Clone(names[:3])
	if _, out, _ := runRefresh(t, c, "y\ny\n"); !strings.Contains(out, "Nothing to do") {
		t.Error(out)
	}
	c.Destinations = c.Destinations[:1]
	if _, out, _ := runRefresh(t, c, "y\ny\n"); !strings.Contains(out, "Nothing was compared") {
		t.Error(out)
	}
}

func TestManifestHint(t *testing.T) {
	c, names := webConfig(t)
	if hint := manifestHint(&c, "/a b/config.json"); !strings.Contains(hint, "2 more manifests") || !strings.Contains(hint, `-config "/a b/config.json"`) {
		t.Error(hint)
	}
	c.Ignore = names[:2]
	if hint := manifestHint(&c, "x"); hint != "" {
		t.Error("ignored manifests, or those of the signer, are nobody's business:", hint)
	}
}

func TestUpdateNeedsAFileInATemporaryDirectory(t *testing.T) {
	e, _, errOut := testEnv(nil) // the test program itself is in one
	if code := run(context.Background(), e, []string{"update"}); code != exitError || !strings.Contains(errOut.String(), "temporary") {
		t.Error(code, errOut)
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	t.Setenv("TMPDIR", "/nonexistent") // as with mktemp of macOS
	file := filepath.Join(dir, "firmware-signer")
	if err := os.WriteFile(file, nil, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !temporary(file) {
		t.Error("the copy of run-verified.sh is not recognised")
	}
	if err := os.Chmod(file, 0o700); err != nil || temporary(file) {
		t.Error("an ordinary program in a private directory is taken for one", err)
	}
}

// The overview hides a release if an ignore pattern matches a leading directory .
func TestHintHonoursIgnoredDirectories(t *testing.T) {
	c, names := webConfig(t)
	c.Ignore = []string{"gluon-v2025.1.x_v2023.1.x"} // the directory of the two missing manifests
	if !strings.HasPrefix(names[0], c.Ignore[0]+"/") || !strings.HasPrefix(names[1], c.Ignore[0]+"/") {
		t.Skip("the list of the community changed")
	}
	if hint := manifestHint(&c, "x"); hint != "" {
		t.Error("ignored by directory, as docs/configuration.md shows with v2021*, but still mentioned:", hint)
	}
}

func writeConfig(t *testing.T, c config.Config) (file string, before []byte) {
	t.Helper()
	file = filepath.Join(t.TempDir(), "config.json")
	before, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, before, 0o600); err != nil {
		t.Fatal(err)
	}
	return file, before
}

// a yes that would leave a destination without manifests must not write a file that does not load any more.
func TestRefreshWritesOnlyWhatLoads(t *testing.T) {
	c, _ := webConfig(t)
	c.Destinations[1].Manifests = []string{goneManifest} // "one" has nothing else
	file, before := writeConfig(t, c)
	e, _, errOut := testEnv(map[string]string{configEnv: file})
	e.stdin = strings.NewReader("n\ny\n")
	if code := run(context.Background(), e, []string{"init", "-refresh"}); code != exitError || !strings.Contains(errOut.String(), "nothing was changed") {
		t.Error(code, errOut)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Errorf("wrote %s", after)
	}
	if _, err := config.Load(file); err != nil {
		t.Error("the configuration does not load any more:", err)
	}
}

// a configuration that is a link (dotfiles) stays one.
func TestRefreshKeepsALink(t *testing.T) {
	c, _ := webConfig(t)
	file, before := writeConfig(t, c)
	link := filepath.Join(t.TempDir(), "config.json")
	if err := os.Symlink(file, link); err != nil {
		t.Skip(err)
	}
	e, _, errOut := testEnv(map[string]string{configEnv: link})
	e.stdin = strings.NewReader("y\nn\n")
	if code := run(context.Background(), e, []string{"init", "-refresh"}); code != exitOK {
		t.Fatal(code, errOut)
	}
	st, err := os.Lstat(link)
	if err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced by a file:", err)
	}
	if after, _ := os.ReadFile(file); string(after) == string(before) {
		t.Error("the file behind the link was not written")
	}
}

type cancelling struct {
	cancel context.CancelFunc
	text   string
}

func (c *cancelling) Read(p []byte) (int, error) {
	if c.text == "" { // Ctrl-C at the second question, after a yes to the first
		c.cancel()
		return 0, io.EOF
	}
	n := copy(p, c.text)
	c.text = c.text[n:]
	return n, nil
}

// after Ctrl-C nothing is written, even if a yes came before.
func TestRefreshWritesNothingAfterTheEnd(t *testing.T) {
	c, _ := webConfig(t)
	file, before := writeConfig(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	e, out, _ := testEnv(map[string]string{configEnv: file})
	e.stdin = &cancelling{cancel, "y\n"}
	if code := run(ctx, e, []string{"init", "-refresh"}); code != exitError || !strings.Contains(out.String(), "Nothing was changed") {
		t.Error(code, out)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Errorf("wrote %s", after)
	}
}

func TestUpdateExitCodes(t *testing.T) {
	for want, result := range map[int]error{exitAvailable: update.ErrAvailable, exitOK: nil, exitError: errors.New("offline")} {
		e, _, _ := testEnv(nil)
		var asked update.Updater
		e.update = func(u update.Updater, _ context.Context, file string) error {
			if asked = u; file != "some/file" {
				t.Error("-file is not what is updated:", file)
			}
			return result
		}
		if code := run(context.Background(), e, []string{"update", "-check", "-cosign", "-file", "some/file"}); code != want {
			t.Errorf("%v: exit %d, want %d", result, code, want)
		}
		if !asked.CheckOnly || !asked.Cosign {
			t.Error("-check or -cosign did not reach the updater")
		}
	}
}

// Several receivers may share an address, connect tells them apart.
func TestRefreshTellsReceiversApart(t *testing.T) {
	c, names := webConfig(t)
	receiver := func(connect string, manifests []string) config.Destination {
		return config.Destination{Name: connect, Type: config.TypeHTTP, URL: "https://signer.example.org", Connect: connect, Manifests: slices.Clone(manifests)}
	}
	known := communities.Community{ID: "two"}
	known.Config.Destinations = []config.Destination{receiver("a.example.org", names), receiver("b.example.org", names)}
	knownCommunities = func() ([]communities.Community, error) { return []communities.Community{known}, nil }
	c.Destinations = []config.Destination{receiver("a.example.org", names), receiver("B.example.org", names[1:])}
	got, _, _ := runRefresh(t, c, "y\n")
	if len(got.Destinations[0].Manifests) != len(names) || !slices.Contains(got.Destinations[1].Manifests, names[0]) {
		t.Error(got.Destinations)
	}
}

// A community may move from a web server to receivers. The old configuration keeps working and learns about it.
func TestMovedCommunity(t *testing.T) {
	c, names := webConfig(t)
	known := communities.Community{ID: "moved", Name: "Moved"}
	known.Config.Destinations = []config.Destination{{Name: "a", Type: config.TypeHTTP, URL: "https://signer.example.org", Manifests: names}}
	knownCommunities = func() ([]communities.Community, error) { return []communities.Community{known}, nil }
	if hint := manifestHint(&c, "config.json"); !strings.Contains(hint, "init moved") {
		t.Error("hint:", hint)
	}
	if _, out, _ := runRefresh(t, c, ""); !strings.Contains(out, "init moved") {
		t.Error("refresh:", out)
	}
	c.Destinations = c.Destinations[:1] // names nothing of theirs
	if hint := manifestHint(&c, "config.json"); hint != "" {
		t.Error("hint:", hint)
	}
}

// Without manifests an http destination would list everything it has.
func TestRefreshKeepsOneManifest(t *testing.T) {
	c, names := webConfig(t)
	known := communities.Community{ID: "one"}
	one := config.Destination{Name: "one", Type: config.TypeHTTP, URL: "https://signer.example.org", Manifests: names[:1]}
	known.Config.Destinations = []config.Destination{one}
	knownCommunities = func() ([]communities.Community, error) { return []communities.Community{known}, nil }
	one.Manifests = []string{goneManifest}
	c.Destinations = []config.Destination{one}
	file := filepath.Join(t.TempDir(), "config.json")
	before, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, before, 0o600); err != nil {
		t.Fatal(err)
	}
	e, _, errOut := testEnv(map[string]string{configEnv: file})
	e.stdin = strings.NewReader("n\ny\n")
	if code := run(context.Background(), e, []string{"init", "-refresh"}); code == exitOK || !strings.Contains(errOut.String(), "no manifest any more") {
		t.Error(code, errOut)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Error("the file was changed")
	}
}
