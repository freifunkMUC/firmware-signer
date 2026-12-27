package receiver

import (
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzPath proves that no path reads anything but a manifest inside the root.
func FuzzPath(f *testing.F) {
	outside := f.TempDir()
	write(f, outside, "sysupgrade/secret.manifest", "OUTSIDE")
	_, root := fixture(f)
	write(f, root, ".staging/sysupgrade/secret.manifest", "OUTSIDE")
	rel, _ := filepath.Rel(root, outside)
	link(f, root, rel, "out")
	link(f, root, ".staging", "hid")
	s := newStore(f, root)
	for _, p := range []string{testPath, "out/sysupgrade/secret.manifest", "hid/sysupgrade/secret.manifest",
		"a/../out/sysupgrade/secret.manifest", ".staging/sysupgrade/secret.manifest", "/etc/sysupgrade/x.manifest", "//", "a\x00/sysupgrade/b.manifest"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if validPath(p) {
			if path.Clean(p) != p || path.IsAbs(p) || !filepath.IsLocal(p) || strings.Contains("/"+p, "/.") {
				t.Fatalf("accepted %q", p)
			}
		}
		if data, err := s.Read(ctx, p); err == nil && (string(data) != text("stable") || !validPath(p)) {
			t.Fatalf("%q read %q", p, data)
		}
	})
}
