package update

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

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

// The real runVerifier, with a shell script as gh.
func TestRunVerifierExitStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	for status, ok := range map[string]bool{"0": true, "1": false} {
		dir := t.TempDir()
		gh, args := filepath.Join(dir, "gh"), filepath.Join(dir, "args")
		if err := os.WriteFile(gh, []byte("#!/bin/sh\necho \"$@\" >"+args+"\nexit "+status+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		u := Updater{lookPath: func(string) (string, error) { return gh, nil }}
		err := u.runVerifier(t.Context(), false, "FILE", "", "v1.2.3", newCommit)
		if (err == nil) != ok {
			t.Error(status, err)
		}
		if got, err := os.ReadFile(args); err != nil || !strings.Contains(string(got), "--source-digest "+newCommit) {
			t.Error("gh not asked:", string(got), err)
		}
	}
}

// Written out, so that dropping or changing one is noticed (the script test only checks flag names).
func TestVerifierArguments(t *testing.T) {
	wf := "freifunkMUC/firmware-signer/.github/workflows/release.yml"
	for cosign, want := range map[bool][]string{
		false: {"gh", "attestation", "verify", "F", "--repo", "freifunkMUC/firmware-signer", "--signer-workflow", wf,
			"--source-ref", "refs/tags/v1.2.3", "--deny-self-hosted-runners", "--source-digest", newCommit},
		true: {"cosign", "verify-blob-attestation", "--bundle", "B", "--new-bundle-format", "--type", "slsaprovenance1",
			"--certificate-identity", "https://github.com/" + wf + "@refs/tags/v1.2.3",
			"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
			"--certificate-github-workflow-sha", newCommit, "F"},
	} {
		if got := verifier(cosign, "F", "B", "v1.2.3", newCommit); !slices.Equal(got, want) {
			t.Error(got)
		}
	}
}

func TestCosignForced(t *testing.T) {
	w := newWorld(t)
	w.tools, w.Cosign = []string{"gh", "cosign"}, true
	used := false
	check := w.verify
	w.verify = func(ctx context.Context, cosign bool, file, bundle, tag, commit string) error {
		used = cosign
		return check(ctx, cosign, file, bundle, tag, commit)
	}
	if err := w.Run(t.Context(), w.file); err != nil || !used {
		t.Error(used, err)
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

func TestForeignTarget(t *testing.T) {
	w := newWorld(t)
	old := "firmware-signer v0.1.0 " + oldCommit + " darwin"
	if err := os.WriteFile(w.file, []byte(old), 0o755); err != nil {
		t.Fatal(err)
	}
	w.verify = func(context.Context, bool, string, string, string, string) error { return nil }
	if err := w.Run(t.Context(), w.file); err == nil || w.read(w.file) != old {
		t.Error("a program for another system was replaced:", err)
	}
}

func TestChecksumAlone(t *testing.T) {
	w := newWorld(t)
	w.files["firmware-signer_linux_amd64"] += " tampered" // still the same version, commit and system
	if err := w.Run(t.Context(), w.file); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Error(err)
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
