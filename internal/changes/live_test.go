package changes

import (
	"os"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/manifest"
)

// go test -run TestLive with LIVE="repo type tag dir version;..." asks real servers.
func TestLive(t *testing.T) {
	if os.Getenv("LIVE") == "" {
		t.Skip("asks real servers")
	}
	for _, l := range strings.Split(os.Getenv("LIVE"), ";") {
		f := strings.Split(l, " ")
		if len(f) != 5 {
			continue
		}
		src := Source{Repo: f[0], Type: f[1], Tag: f[2], Dir: f[3]}
		if err := src.Check(); err != nil {
			t.Error(l, err)
			continue
		}
		files, err := Client{}.Site(t.Context(), src, f[4])
		if err != nil {
			t.Error(l, err)
			continue
		}
		p, err := manifest.ParseSite(files)
		t.Log(l, len(files), "files", len(p), "branches", err)
	}
}
