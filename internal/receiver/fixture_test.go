package receiver

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

const testPath = "v1.0.0/sysupgrade/stable.manifest"

// testKey is an obvious constant; the zero top byte keeps it a valid scalar.
func testKey(t testing.TB, n byte) *gluonsig.PrivateKey {
	raw := make([]byte, 32)
	for i := range 31 {
		raw[i] = n
	}
	k, err := gluonsig.ParsePrivateKey([]byte(hex.EncodeToString(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func body(branch string) string {
	return "BRANCH=" + branch + "\nDATE=2026-01-01 00:00:00+01:00\nPRIORITY=7\n\n" +
		"example-model 1.0.0 " + strings.Repeat("ab", 32) + " 1234 image.bin\n"
}

func text(branch string, lines ...string) string {
	out := body(branch) + "---\n"
	for _, l := range lines {
		out += l + "\n"
	}
	return out
}

var signatures sync.Map

func sign(t testing.TB, n byte, branch string) string {
	// Signatures are randomised, the tests compare whole files: sign once per key and branch.
	sig, ok := signatures.Load(branch + string(rune(n)))
	if !ok {
		s, err := testKey(t, n).Sign([]byte(body(branch)))
		if err != nil {
			t.Fatal(err)
		}
		sig, _ = signatures.LoadOrStore(branch+string(rune(n)), s.String())
	}
	return sig.(string)
}

func policies(t testing.TB) map[string]manifest.Policy {
	signers := []manifest.Signer{{Name: "alice", Key: testKey(t, 1).Public()}, {Name: "bob", Key: testKey(t, 2).Public()}}
	return map[string]manifest.Policy{
		"stable": {Branch: "stable", Good: 2, Signers: signers},
		"beta":   {Branch: "beta", Good: 1, Signers: []manifest.Signer{{Name: "carol", Key: testKey(t, 3).Public()}}},
	}
}

func write(t testing.TB, root, p, content string) {
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t testing.TB, root, target, p string) {
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, full); err != nil {
		t.Fatal(err)
	}
}

func newStore(t testing.TB, root string) *Store {
	s, err := NewStore(root, policies(t))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fixture(t testing.TB) (*Store, string) {
	root := t.TempDir()
	write(t, root, testPath, text("stable"))
	return newStore(t, root), root
}

func request(t testing.TB, n byte) wire.AppendRequest {
	m, err := manifest.Parse([]byte(text("stable")))
	if err != nil {
		t.Fatal(err)
	}
	return wire.AppendRequest{Path: testPath, BodySHA256: m.BodySHA256(), Signature: sign(t, n, "stable")}
}

func content(t testing.TB, root, p string) string {
	data, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// snapshot records every file and link, to prove that a refusal changed nothing.
func snapshot(t testing.TB, root string) string {
	var out strings.Builder
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out.WriteString(p + " " + d.Type().String())
		if d.Type().IsRegular() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out.Write(data)
		}
		out.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func wantErr(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

var ctx = context.Background()

func parsedHash(t testing.TB, branch string) string {
	m, err := manifest.Parse([]byte(text(branch)))
	if err != nil {
		t.Fatal(err)
	}
	return m.BodySHA256()
}
