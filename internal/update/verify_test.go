package update

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test program stand in for gh and cosign.
func TestMain(m *testing.M) {
	switch os.Getenv("FAKE_VERIFIER") {
	case "fail":
		os.Stderr.WriteString("no attestation found")
		os.Exit(1)
	case "ok":
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// "for another system" in TestRefusals fails only because the fake release has no darwin file.
func TestInstalledFileOfAnotherSystem(t *testing.T) {
	w := newWorld(t)
	if err := os.WriteFile(w.file, []byte("firmware-signer v0.1.0 "+oldCommit+" darwin"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := w.Run(t.Context(), w.file)
	if err == nil || !strings.Contains(err.Error(), "update it there") || len(w.verified) > 0 {
		t.Error("a program for darwin was replaced by one for linux:", err)
	}
	if !strings.Contains(w.read(w.file), "darwin") {
		t.Error("replaced")
	}
}

// the verifier must get the choice of -cosign, the bundle, and the very file that is installed.
func TestVerifierSeesWhatIsInstalled(t *testing.T) {
	w := newWorld(t)
	w.tools, w.Cosign = []string{"gh", "cosign"}, true
	var seen [sha256.Size]byte
	w.verify = func(_ context.Context, cosign bool, file, bundle, _, _ string) error {
		if !cosign || filepath.Base(bundle) != bundleFile || file == bundle {
			t.Errorf("cosign=%v file=%s bundle=%s", cosign, file, bundle)
		}
		seen = sha256.Sum256([]byte(w.read(file)))
		return nil
	}
	if err := w.Run(t.Context(), w.file); err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256([]byte(w.read(w.file))) != seen {
		t.Error("installed another file than the one that was checked")
	}
}

// TestVerifierMatchesTheScript compares only the names of the flags, not what they are set to.
func TestVerifierArguments(t *testing.T) {
	gh := []string{"gh", "attestation", "verify", "FILE", "--repo", "freifunkMUC/firmware-signer",
		"--signer-workflow", "freifunkMUC/firmware-signer/.github/workflows/release.yml",
		"--source-ref", "refs/tags/v1.2.3", "--deny-self-hosted-runners", "--source-digest", newCommit}
	cosign := []string{"cosign", "verify-blob-attestation", "--bundle", "BUNDLE", "--new-bundle-format", "--type", "slsaprovenance1",
		"--certificate-identity", "https://github.com/freifunkMUC/firmware-signer/.github/workflows/release.yml@refs/tags/v1.2.3",
		"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
		"--certificate-github-workflow-sha", newCommit, "FILE"}
	if got := verifier(false, "FILE", "BUNDLE", "v1.2.3", newCommit); !slices.Equal(got, gh) {
		t.Errorf("gh: %q", got)
	}
	if got := verifier(true, "FILE", "BUNDLE", "v1.2.3", newCommit); !slices.Equal(got, cosign) {
		t.Errorf("cosign: %q", got)
	}
}

// the file that is removed is looked at again after the question.
func TestKeptVersionChangedDuringTheQuestion(t *testing.T) {
	w := newWorld(t)
	w.In = changing{func() {
		if err := os.WriteFile(w.file+".old", []byte("my notes"), 0o600); err != nil {
			t.Error(err)
		}
	}}
	if err := w.Run(t.Context(), w.file); err == nil || w.read(w.file+".old") != "my notes" || !strings.Contains(w.read(w.file), "v0.1.0") {
		t.Error("a file that is not ours was removed:", err)
	}
}

// TestReplaceByRenaming fails at the chmod of a missing file, the way back is never taken.
func TestReplaceGoesBack(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory that refuses a rename")
	}
	w := newWorld(t)
	w.goos = "windows" // the path with two renames
	locked := t.TempDir()
	fresh := filepath.Join(locked, "fresh")
	if err := os.WriteFile(fresh, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil { // the file cannot leave
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	if err := w.replace(w.file, w.file+".old", fresh); err == nil {
		t.Fatal("no error")
	}
	if got, err := os.ReadFile(w.file); err != nil || !strings.Contains(string(got), "v0.1.0") {
		t.Error("no program is left at its place:", err)
	}
}

// the download is private and never written into a file that is already there.
func TestWrite(t *testing.T) {
	name := filepath.Join(t.TempDir(), "f")
	if err := write(name, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(name); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Error(st.Mode(), err)
	}
	if err := write(name, []byte("b")); !errors.Is(err, os.ErrExist) {
		t.Error("wrote into an existing file:", err)
	}
}

// nothing runs the real runVerifier.
func TestRunVerifier(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	u := Updater{lookPath: func(string) (string, error) { return exe, nil }}
	t.Setenv("FAKE_VERIFIER", "fail")
	if err := u.runVerifier(t.Context(), false, "FILE", "", "v1.2.3", newCommit); err == nil || !strings.Contains(err.Error(), "no attestation found") {
		t.Error("a failing gh counts as proof:", err)
	}
	t.Setenv("FAKE_VERIFIER", "ok")
	if err := u.runVerifier(t.Context(), true, "FILE", "BUNDLE", "v1.2.3", newCommit); err != nil {
		t.Error(err)
	}
	u.lookPath = func(string) (string, error) { return "", os.ErrNotExist }
	if err := u.runVerifier(t.Context(), false, "FILE", "", "v1.2.3", newCommit); err == nil {
		t.Error("no gh counts as proof")
	}
}

// "wrong checksum" in TestRefusals adds an x to the commit, so the file is refused for its commit, not its checksum.
func TestChecksumIsCompared(t *testing.T) {
	w := newWorld(t)
	w.files["firmware-signer_linux_amd64"] += " x" // still a v0.2.0 with a commit
	err := w.Run(t.Context(), w.file)
	if err == nil || !strings.Contains(err.Error(), "checksum") || len(w.verified) > 0 {
		t.Error("a file that does not match SHA256SUMS got as far as the verifier:", err)
	}
	w.untouched()
}

// cancelOnAnswer delivers the answer and cancels at the same moment, as Ctrl-C followed by a typed answer does.
type cancelOnAnswer struct{ cancel func() }

func (c cancelOnAnswer) Read(p []byte) (int, error) {
	c.cancel()
	return copy(p, "v0.2.0\n"), io.EOF
}

func TestNoInstallAfterCancel(t *testing.T) {
	for range 50 {
		w := newWorld(t)
		ctx, cancel := context.WithCancel(t.Context())
		w.In = cancelOnAnswer{cancel}
		if err := w.Run(ctx, w.file); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		w.untouched()
	}
}

func TestOtherArchitecture(t *testing.T) {
	w := newWorld(t)
	inspect := w.inspect
	w.inspect = func(f string) (Program, error) {
		p, err := inspect(f)
		if p.Version == "v0.2.0" {
			p.GOARCH = "arm64"
		}
		return p, err
	}
	if err := w.Run(t.Context(), w.file); err == nil {
		t.Error("accepted")
	}
	w.untouched()
}

func TestPrivateDirectoryAndDeadline(t *testing.T) {
	w := newWorld(t)
	serve := w.transport
	w.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if _, ok := r.Context().Deadline(); !ok {
			t.Error("request without a deadline:", r.URL)
		}
		return serve.RoundTrip(r)
	})
	check := w.verify
	w.verify = func(ctx context.Context, cosign bool, file, bundle, tag, commit string) error {
		if st, err := os.Stat(filepath.Dir(file)); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
			t.Error("others can open the directory:", err)
		}
		return check(ctx, cosign, file, bundle, tag, commit)
	}
	if err := w.Run(t.Context(), w.file); err != nil {
		t.Error(err)
	}
}

func TestDescribe(t *testing.T) {
	info := &debug.BuildInfo{Path: module + "/cmd/firmware-signer", Main: debug.Module{Path: module, Version: "v1.2.3"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: newCommit}, {Key: "vcs.modified", Value: "true"},
			{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "arm64"}}}
	want := Program{Version: "v1.2.3", Commit: newCommit, Modified: true, GOOS: "linux", GOARCH: "arm64"}
	if p, err := describe("f", info); err != nil || p != want {
		t.Errorf("%+v %v", p, err)
	}
	info.Settings[1].Value = "false"
	if p, _ := describe("f", info); p.Modified {
		t.Error("an unchanged tree counts as changed")
	}
	info.Main.Path = "example.org/fork"
	if _, err := describe("f", info); err == nil {
		t.Error("another module passes as firmware-signer")
	}
}

func TestLeftoversAreRemoved(t *testing.T) {
	w := newWorld(t)
	old, young := filepath.Join(filepath.Dir(w.file), dirPrefix+"1"), filepath.Join(filepath.Dir(w.file), dirPrefix+"2")
	for _, d := range []string{old, young} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	long := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(old, long, long); err != nil {
		t.Fatal(err)
	}
	if err := w.Run(t.Context(), w.file); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Error("left behind:", err)
	}
	if _, err := os.Stat(young); err != nil {
		t.Error("removed under a running update:", err)
	}
}
