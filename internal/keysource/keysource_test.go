package keysource

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
)

func testKey(t *testing.T) string {
	t.Helper()
	if out, err := exec.Command("ecdsakeygen", "-s").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	return strings.Repeat("42", 31) + "02"
}

func writeKey(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func refused(t *testing.T, s *Source, want, secret string) {
	t.Helper()
	_, err := s.Sign(context.Background(), []byte("body"))
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want an error containing %q", err, want)
	}
	if secret != "" && strings.Contains(err.Error(), secret[:16]) {
		t.Fatal("error contains key material")
	}
}

func fileSource(t *testing.T, path string) *Source {
	t.Helper()
	s, err := New(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignFromFile(t *testing.T) {
	key := testKey(t)
	for _, content := range []string{key, key + "\n", key + "\r\n"} {
		s := fileSource(t, writeKey(t, content, 0o600))
		sig, err := s.Sign(context.Background(), []byte("body"))
		if err != nil {
			t.Fatal(err)
		}
		pub, err := s.Public(context.Background())
		if err != nil || !gluonsig.Verify(pub, []byte("body"), sig) {
			t.Fatal("signature does not verify", err)
		}
	}
}

func TestExactlyOneSource(t *testing.T) {
	if _, err := New("", nil); err == nil {
		t.Fatal("no source accepted")
	}
	if _, err := New("a", []string{"b"}); err == nil {
		t.Fatal("two sources accepted")
	}
}
