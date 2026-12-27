//go:build !windows

package packaging_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type sandbox struct {
	t                   *testing.T
	bin, binary, record string
	env                 []string
}

// newSandbox has a PATH with only what the script needs, so no real gh or cosign is found.
func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	dir := t.TempDir()
	s := &sandbox{t: t, bin: filepath.Join(dir, "bin"), binary: filepath.Join(dir, "download"), record: filepath.Join(dir, "record")}
	if err := os.Mkdir(s.bin, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"bash", "mktemp", "cp", "chmod", "rm"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skip(tool + " is missing")
		}
		if err := os.Symlink(path, filepath.Join(s.bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	s.script(s.binary, `echo "program ran: $*"; exit 7`)
	s.env = []string{"PATH=" + s.bin, "TMPDIR=" + t.TempDir(), "RECORD=" + s.record}
	return s
}

func (s *sandbox) script(path, body string) {
	s.t.Helper()
	if err := os.WriteFile(path, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o700); err != nil {
		s.t.Fatal(err)
	}
}

func (s *sandbox) verifier(name, then string) {
	s.script(filepath.Join(s.bin, name), `echo "$*" >>"$RECORD"; `+then)
}

func (s *sandbox) run(args ...string) (string, int) {
	s.t.Helper()
	script, err := filepath.Abs("run-verified.sh")
	if err != nil {
		s.t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(s.bin, "bash"), append([]string{script}, args...)...)
	cmd.Env = s.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		s.t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func (s *sandbox) refused(name string, args ...string) {
	s.t.Helper()
	out, code := s.run(args...)
	if code != 2 || strings.Contains(out, "program ran") {
		s.t.Errorf("%s: exit %d, %s", name, code, out)
	}
}

func TestRefusals(t *testing.T) {
	s := newSandbox(t)
	s.refused("no verifier", "v1.2.3", s.binary, "ui")
	s.verifier("gh", "exit 1")
	s.refused("gh says no", "v1.2.3", s.binary, "ui")
	s.verifier("gh", "exit 0")
	s.refused("no arguments")
	s.refused("branch instead of tag", "main", s.binary)
	s.refused("tag with a path", "v1.2.3/../main", s.binary)
	s.refused("no binary", "v1.2.3", s.binary+".gone")

	bundle := s.record + ".bundle"
	s.env = append(s.env, "FIRMWARE_SIGNER_BUNDLE="+bundle)
	s.refused("cosign missing, gh must not replace it", "v1.2.3", s.binary)
	s.verifier("cosign", "exit 0")
	s.refused("bundle missing", "v1.2.3", s.binary)
	if err := os.WriteFile(bundle, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.verifier("cosign", "exit 1")
	s.refused("cosign says no", "v1.2.3", s.binary)
}

func TestStartsWithGh(t *testing.T) {
	s := newSandbox(t)
	s.verifier("gh", "exit 0")
	out, code := s.run("v1.2.3", s.binary, "ui", "-config", "a b")
	if code != 7 || !strings.Contains(out, "program ran: ui -config a b") {
		t.Fatalf("exit %d: %s", code, out)
	}
	record, err := os.ReadFile(s.record)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"attestation verify ", "--repo freifunkMUC/firmware-signer ",
		"--signer-workflow freifunkMUC/firmware-signer/.github/workflows/release.yml ",
		"--source-ref refs/tags/v1.2.3 ",
	} {
		if !strings.Contains(string(record), want) {
			t.Errorf("gh was not asked with %q: %s", want, record)
		}
	}
	if strings.Contains(string(record), s.binary) {
		t.Errorf("verified the original, not a copy: %s", record)
	}
}

func TestStartsWithCosign(t *testing.T) {
	s := newSandbox(t)
	s.verifier("cosign", "exit 0")
	s.env = append(s.env, "FIRMWARE_SIGNER_BUNDLE="+s.binary)
	if out, code := s.run("v1.2.3", s.binary, "status"); code != 7 {
		t.Fatalf("exit %d: %s", code, out)
	}
	record, _ := os.ReadFile(s.record)
	want := "--certificate-identity https://github.com/freifunkMUC/firmware-signer/.github/workflows/release.yml@refs/tags/v1.2.3 "
	if !strings.Contains(string(record), want) {
		t.Errorf("cosign arguments: %s", record)
	}
}

func TestSwapDuringVerification(t *testing.T) {
	s := newSandbox(t)
	s.verifier("gh", `printf '#!/usr/bin/env bash\necho swapped\n' >"$ORIGINAL"; exit 0`)
	s.env = append(s.env, "ORIGINAL="+s.binary)
	out, _ := s.run("v1.2.3", s.binary)
	if strings.Contains(out, "swapped") || !strings.Contains(out, "program ran") {
		t.Errorf("ran the swapped file: %s", out)
	}
}
