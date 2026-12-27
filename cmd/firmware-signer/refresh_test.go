package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/communities"
	"github.com/freifunkMUC/firmware-signer/internal/config"
)

func TestRefresh(t *testing.T) {
	all, err := communities.All()
	if err != nil {
		t.Fatal(err)
	}
	known := all[slices.IndexFunc(all, func(c communities.Community) bool { return c.ID == "ffmuc" })].Config
	mine := known
	mine.SiteConf, mine.KeyFile, mine.Ignore = "/etc/site.conf", "~/secret", []string{"old/*"}
	mine.Destinations = []config.Destination{
		{Name: "other", Type: config.TypeWeb, URL: "https://example.org", Manifests: []string{"a.manifest"}},
		known.Destinations[0],
	}
	mine.Destinations[1].Name = "renamed"
	mine.Destinations[1].Manifests = append([]string{"gone/sysupgrade/stable.manifest"}, known.Destinations[0].Manifests[1:]...)
	before, err := json.Marshal(mine)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, before, 0o600); err != nil {
		t.Fatal(err)
	}
	if hint := manifestHint(&mine); !strings.Contains(hint, "1 are missing, 1 are extra") {
		t.Error(hint)
	}

	refreshWith := func(answer string) (string, string) {
		e, out, errOut := testEnv(map[string]string{configEnv: file})
		e.stdin = strings.NewReader(answer)
		if code := run(context.Background(), e, []string{"init", "-refresh"}); code != exitOK {
			t.Fatal(code, errOut)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data), out.String()
	}
	if got, out := refreshWith("\n"); got != string(before) || !strings.Contains(out, "- gone/sysupgrade/stable.manifest") {
		t.Error("changed without a yes, or not shown:", out)
	}
	got, _ := refreshWith("y\n")
	var after config.Config
	if err := json.Unmarshal([]byte(got), &after); err != nil {
		t.Fatal(err)
	}
	want := mine
	want.Destinations = slices.Clone(mine.Destinations)
	want.Destinations[1].Manifests = known.Destinations[0].Manifests
	a, _ := json.Marshal(after)
	b, _ := json.Marshal(want)
	if string(a) != string(b) {
		t.Errorf("got  %s\nwant %s", a, b)
	}
	if manifestHint(&after) != "" {
		t.Error("still a hint")
	}
	if _, out := refreshWith("y\n"); !strings.Contains(out, "Nothing to do") {
		t.Error(out)
	}
	if entries, _ := os.ReadDir(filepath.Dir(file)); len(entries) != 1 {
		t.Error("left behind:", entries)
	}
}

func TestUpdateNeedsAFileInATemporaryDirectory(t *testing.T) {
	e, _, errOut := testEnv(nil) // the test program itself is in one
	if code := run(context.Background(), e, []string{"update"}); code != exitError {
		t.Error(code, errOut)
	}
}
