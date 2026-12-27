//go:build unix

package localui

import (
	"bytes"
	"net/http"
	"os"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

// One destination must not be able to hide the newest complete release from the downgrade check.
func TestFirstDestinationHidesNewerRelease(t *testing.T) {
	for name, forge := range map[string]func(w *world) []byte{
		"other branch": func(w *world) []byte {
			return bytes.Replace(w.one.files[oldPath], []byte("BRANCH=stable"), []byte("BRANCH=beta"), 1)
		},
		"old date": func(w *world) []byte { return manifestText(w.t, "2020-01-01", "1.0") },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			for _, dst := range []*fakeDest{w.one, w.two} {
				dst.files[newPath] = manifestText(t, "2025-01-01", "0.9") // older than the complete 2026-01-01
			}
			w.one.files[oldPath] = forge(w) // hostile first destination; "two" keeps the signed release
			a := w.start()
			d := a.open(newPath)
			if r := a.confirm(d); r.status == http.StatusOK {
				t.Fatalf("downgrade signed without allow_older (signatures appended on two: %d)", w.two.appended())
			}
		})
	}
}

// Two tabs with the same manifest: the key is used once.
func TestOneSignaturePerManifest(t *testing.T) {
	a := newWorld(t).start()
	first, second := a.open(newPath), a.open(newPath)
	if r := a.confirm(first); r.status != http.StatusOK {
		t.Fatal(r.status)
	}
	one := a.lastPage().Data.(webui.ResultData).Signature
	// The key is gone; the second tab must not need it.
	if err := os.Remove(a.keyPath); err != nil {
		t.Fatal(err)
	}
	if r := a.confirm(second); r.status != http.StatusOK || a.lastPage().Data.(webui.ResultData).Signature != one {
		t.Fatal("signed again", r.status)
	}
}
