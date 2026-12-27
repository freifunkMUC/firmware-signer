package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/communities"
	"github.com/freifunkMUC/firmware-signer/internal/config"
)

const goneManifest = "gone/sysupgrade/stable.manifest"

// ffmucConfig lacks the first two manifests of the community and names one of its own. The list is split.
func ffmucConfig(t *testing.T) (config.Config, []string) {
	t.Helper()
	all, err := communities.All()
	if err != nil {
		t.Fatal(err)
	}
	c := all[slices.IndexFunc(all, func(c communities.Community) bool { return c.ID == "ffmuc" })].Config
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
		c, names := ffmucConfig(t)
		after, out, text := runRefresh(t, c, answers)
		wanted, _ := ffmucConfig(t)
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
	c, names := ffmucConfig(t)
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
	c, names := ffmucConfig(t)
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

// A failing update must not end with 0.
func TestUpdateExitCodeOnError(t *testing.T) {
	e, _, errOut := testEnv(nil)
	if code := run(context.Background(), e, []string{"update", "-file", "missing"}); code != exitError || errOut.Len() == 0 {
		t.Error(code, errOut)
	}
}

func TestRefreshKeepsLinkAndMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links and modes")
	}
	dir := t.TempDir()
	file, link := filepath.Join(dir, "real.json"), filepath.Join(dir, "config.json")
	e, _, errOut := testEnv(nil)
	if code := run(context.Background(), e, []string{"init", "-config", file, "ffmuc"}); code != exitOK {
		t.Fatal(errOut)
	}
	c, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	c.Destinations[0].Manifests = c.Destinations[0].Manifests[1:]
	data, _ := json.Marshal(c)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	e, _, errOut = testEnv(nil)
	e.stdin = strings.NewReader("y\n")
	if code := run(context.Background(), e, []string{"init", "-refresh", "-config", link}); code != exitOK {
		t.Fatal(errOut)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced", err)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Error(st.Mode(), err)
	}
}

func TestRefreshCancelled(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.json")
	e, _, errOut := testEnv(nil)
	if code := run(context.Background(), e, []string{"init", "-config", file, "ffmuc"}); code != exitOK {
		t.Fatal(errOut)
	}
	c, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	c.Destinations[0].Manifests = c.Destinations[0].Manifests[1:]
	before, _ := json.Marshal(c)
	if err := os.WriteFile(file, before, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e, _, _ = testEnv(nil)
	e.stdin = strings.NewReader("y\n")
	run(ctx, e, []string{"init", "-refresh", "-config", file})
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Error("changed although cancelled")
	}
}

// yesThenCancel says y to the first question and presses Ctrl-C at the second.
type yesThenCancel struct {
	cancel func()
	n      int
}

func (r *yesThenCancel) Read(p []byte) (int, error) {
	if r.n++; r.n == 1 {
		return copy(p, "y\n"), nil
	}
	r.cancel()
	return 0, io.EOF
}

func TestRefreshCancelAfterAYes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.json")
	e, _, errOut := testEnv(nil)
	if code := run(context.Background(), e, []string{"init", "-config", file, "ffmuc"}); code != exitOK {
		t.Fatal(errOut)
	}
	c, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	c.Destinations[0].Manifests = append(c.Destinations[0].Manifests[1:], "gone/sysupgrade/stable.manifest")
	before, _ := json.Marshal(c)
	if err := os.WriteFile(file, before, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e, _, _ = testEnv(nil)
	e.stdin = &yesThenCancel{cancel: cancel}
	run(ctx, e, []string{"init", "-refresh", "-config", file})
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Error("changed although cancelled")
	}
}
