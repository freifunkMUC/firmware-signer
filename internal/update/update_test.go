package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	oldCommit = "1111111111111111111111111111111111111111"
	newCommit = "2222222222222222222222222222222222222222"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// world is a fake GitHub with one release, and an installed program. Programs are "firmware-signer <version> <commit>".
type world struct {
	t        *testing.T
	file     string
	files    map[string]string // of the release
	latest   string
	verifier error
	verified []string
	status   string // of the new commit against the old one
	tools    []string
	out      strings.Builder
	Updater
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, latest: "v0.2.0", status: "ahead", tools: []string{"gh"}, file: filepath.Join(t.TempDir(), "firmware-signer")}
	if err := os.WriteFile(w.file, []byte("firmware-signer v0.1.0 "+oldCommit), 0o755); err != nil {
		t.Fatal(err)
	}
	w.files = map[string]string{bundleFile: "{}"}
	w.offer("firmware-signer v0.2.0 " + newCommit)
	w.Updater = Updater{
		In: strings.NewReader("y\n"), Out: &w.out, goos: "linux", goarch: "amd64",
		inspect: func(file string) (Program, error) {
			data, err := os.ReadFile(file)
			if err != nil {
				return Program{}, err
			}
			f := strings.Fields(string(data))
			if len(f) < 3 || f[0] != "firmware-signer" {
				return Program{}, errors.New("not a firmware-signer")
			}
			p := Program{Version: f[1], Commit: f[2], GOOS: "linux", GOARCH: "amd64", Modified: slices.Contains(f, "modified")}
			if slices.Contains(f, "darwin") {
				p.GOOS = "darwin"
			}
			return p, nil
		},
		verify: func(_ context.Context, cosign bool, file, bundle, tag, commit string) error {
			w.verified = append(w.verified, tag, commit)
			if cosign {
				if _, err := os.Stat(bundle); err != nil {
					t.Error("no bundle for cosign:", err)
				}
			}
			if w.read(w.file) != "firmware-signer v0.1.0 "+oldCommit {
				t.Error("replaced before the check")
			}
			return w.verifier
		},
		lookPath: func(name string) (string, error) {
			if slices.Contains(w.tools, name) {
				return name, nil
			}
			return "", exec.ErrNotFound
		},
	}
	w.transport = roundTrip(w.serve)
	return w
}

func (w *world) offer(program string) {
	h := sha256.Sum256([]byte(program))
	w.files["firmware-signer_linux_amd64"] = program
	w.files[sumsFile] = hex.EncodeToString(h[:]) + "  firmware-signer_linux_amd64\n"
}

func (w *world) serve(r *http.Request) (*http.Response, error) {
	resp := &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: http.NoBody}
	base := "https://" + module + "/releases/"
	if r.URL.String() == base+"latest" {
		resp.StatusCode = http.StatusFound
		resp.Header.Set("Location", base+"tag/"+w.latest)
	} else if r.URL.Host == "api.github.com" && strings.HasSuffix(r.URL.Path, "/compare/"+oldCommit+"..."+newCommit) {
		resp.StatusCode, resp.Body = http.StatusOK, io.NopCloser(strings.NewReader(`{"status":"`+w.status+`"}`))
	} else if name, ok := strings.CutPrefix(r.URL.String(), base+"download/"+w.latest+"/"); ok && w.files[name] != "" {
		resp.StatusCode, resp.Body = http.StatusOK, io.NopCloser(strings.NewReader(w.files[name]))
	}
	return resp, nil
}

func (w *world) read(file string) string {
	w.t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		w.t.Fatal(err)
	}
	return string(data)
}

// untouched fails if anything but the old program is there.
func (w *world) untouched() {
	w.t.Helper()
	if got := w.read(w.file); !strings.Contains(got, "v0.1.0") {
		w.t.Errorf("replaced by %q", got)
	}
	entries, err := os.ReadDir(filepath.Dir(w.file))
	if err != nil || len(entries) != 1 {
		w.t.Errorf("left behind: %v %v", entries, err)
	}
}

func TestUpdate(t *testing.T) {
	for _, tool := range []string{"gh", "cosign"} {
		w := newWorld(t)
		w.tools = []string{tool}
		if err := w.Run(t.Context(), w.file); err != nil {
			t.Fatal(tool, err)
		}
		if got := w.read(w.file); got != "firmware-signer v0.2.0 "+newCommit {
			t.Errorf("%s: installed %q", tool, got)
		}
		if got := w.read(w.file + ".old"); !strings.Contains(got, "v0.1.0") {
			t.Errorf("%s: kept %q", tool, got)
		}
		if !slices.Equal(w.verified, []string{"v0.2.0", newCommit}) {
			t.Errorf("%s: verified %v", tool, w.verified)
		}
		for _, want := range []string{"/compare/" + oldCommit + "..." + newCommit, "v0.2.0@" + newCommit} {
			if !strings.Contains(w.out.String(), want) {
				t.Errorf("%s: no %q in %s", tool, want, w.out.String())
			}
		}
		entries, _ := os.ReadDir(filepath.Dir(w.file))
		if st, err := os.Stat(w.file); err != nil || len(entries) != 2 || runtime.GOOS != "windows" && st.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v %v", tool, entries, st.Mode(), err)
		}
	}
}

func TestRefusals(t *testing.T) {
	for name, change := range map[string]func(*world){
		"origin not proven":  func(w *world) { w.verifier = errors.New("no attestation") },
		"no verifier":        func(w *world) { w.tools = nil },
		"cosign asked for":   func(w *world) { w.Cosign = true },
		"wrong checksum":     func(w *world) { w.files["firmware-signer_linux_amd64"] += "x" },
		"not in the release": func(w *world) { delete(w.files, "firmware-signer_linux_amd64") },
		"no checksums":       func(w *world) { delete(w.files, sumsFile) },
		"an older version":   func(w *world) { w.offer("firmware-signer v0.0.9 " + newCommit) },
		"another system":     func(w *world) { w.offer("firmware-signer v0.2.0 " + newCommit + " darwin") },
		"changed source":     func(w *world) { w.offer("firmware-signer v0.2.0 " + newCommit + " modified") },
		"no commit":          func(w *world) { w.offer("firmware-signer v0.2.0 none") },
		"another program":    func(w *world) { w.offer("other v0.2.0 " + newCommit) },
		"no latest release":  func(w *world) { w.latest = "../evil" },
		"older source":       func(w *world) { w.status = "behind" },
		"other source":       func(w *world) { w.status = "diverged" },
		"same source":        func(w *world) { w.status = "identical" },
		"no comparison":      func(w *world) { w.status = "" },
		"for another system": func(w *world) { w.goos = "darwin" },
		"offline": func(w *world) {
			w.transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			change(w)
			if err := w.Run(t.Context(), w.file); err == nil {
				t.Error("accepted")
			}
			w.untouched()
		})
	}
}

func TestOnlyWithAYes(t *testing.T) {
	for _, answer := range []string{"", "\n", "n\n", "yess\n", "v0.2.0\n"} {
		w := newWorld(t)
		w.In = strings.NewReader(answer)
		if err := w.Run(t.Context(), w.file); err != nil {
			t.Errorf("%q: %v", answer, err)
		}
		w.untouched()
	}
	w := newWorld(t)
	r, _ := io.Pipe() // nobody answers
	w.In = r
	ctx, cancel := context.WithCancel(t.Context())
	check := w.verify
	w.verify = func(ctx context.Context, cosign bool, file, bundle, tag, commit string) error {
		defer cancel()
		return check(ctx, cosign, file, bundle, tag, commit)
	}
	if err := w.Run(ctx, w.file); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	w.untouched()
}

type changing struct{ then func() }

func (c changing) Read(p []byte) (int, error) { c.then(); return copy(p, "y\n"), io.EOF }

func TestChangedDuringTheQuestion(t *testing.T) {
	w := newWorld(t)
	w.In = changing{func() {
		if err := os.WriteFile(w.file, []byte("firmware-signer v0.3.0 "+oldCommit), 0o755); err != nil {
			t.Error(err)
		}
	}}
	if err := w.Run(t.Context(), w.file); err == nil || !strings.Contains(w.read(w.file), "v0.3.0") {
		t.Error("a newer program was replaced:", err)
	}
}

func TestNothingNewer(t *testing.T) {
	for _, latest := range []string{"v0.1.0", "v0.0.9"} {
		w := newWorld(t)
		w.latest = latest
		if err := w.Run(t.Context(), w.file); err != nil || len(w.verified) > 0 {
			t.Error(latest, err, w.verified)
		}
		w.untouched()
	}
}

func TestCheckOnly(t *testing.T) {
	w := newWorld(t)
	w.CheckOnly = true
	if err := w.Run(t.Context(), w.file); !errors.Is(err, ErrAvailable) || len(w.verified) > 0 {
		t.Error(err, w.verified)
	}
	w.untouched()
}

func TestOwnBuildsStay(t *testing.T) {
	for _, program := range []string{"(devel) " + oldCommit, "v0.1.1-0.20261227120000-abcdefabcdef " + oldCommit, "v0.1.0 " + oldCommit + " modified", "v0.1.0 none"} {
		w := newWorld(t)
		if err := os.WriteFile(w.file, []byte("firmware-signer "+program), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := w.Run(t.Context(), w.file); err == nil || !strings.Contains(err.Error(), "not a file of a release") {
			t.Error(program, err)
		}
	}
}

func TestKeptVersion(t *testing.T) {
	w := newWorld(t)
	if err := os.WriteFile(w.file+".old", []byte("my notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Run(t.Context(), w.file); err == nil || len(w.verified) > 0 || w.read(w.file+".old") != "my notes" || !strings.Contains(w.read(w.file), "v0.1.0") {
		t.Error("a file that is not ours was replaced:", err)
	}
	w = newWorld(t)
	if err := os.WriteFile(w.file+".old", []byte("firmware-signer v0.0.1 "+oldCommit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := w.Run(t.Context(), w.file); err != nil || !strings.Contains(w.read(w.file+".old"), "v0.1.0") {
		t.Error("the version before last is still there:", err)
	}
}

func TestReplaceByRenaming(t *testing.T) { // as on Windows
	w := newWorld(t)
	fresh := filepath.Join(t.TempDir(), "fresh")
	if err := os.WriteFile(fresh, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.goos = "windows"
	kept := w.file + ".old"
	if err := w.replace(w.file, kept, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("no error")
	}
	w.untouched()
	if err := w.replace(w.file, kept, fresh); err != nil || w.read(w.file) != "new" || !strings.Contains(w.read(kept), "v0.1.0") {
		t.Error(kept, err)
	}
}

func TestSymlinkStays(t *testing.T) {
	w := newWorld(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(w.file, link); err != nil {
		t.Skip(err)
	}
	if err := w.Run(t.Context(), link); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 || !strings.Contains(w.read(w.file), "v0.2.0") {
		t.Error(st.Mode(), err)
	}
}

// The updater and run-verified.sh must ask the same.
func TestVerifierMatchesTheScript(t *testing.T) {
	script, err := os.ReadFile("../../packaging/run-verified.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, cosign := range []bool{false, true} {
		args := verifier(cosign, "FILE", "BUNDLE", "v1.2.3", newCommit)
		for _, a := range args {
			if strings.HasPrefix(a, "--") && !strings.Contains(string(script), a) {
				t.Errorf("%s is not in the script", a)
			}
		}
		if !slices.Contains(args, newCommit) || !slices.ContainsFunc(args, func(a string) bool { return strings.HasSuffix(a, "refs/tags/v1.2.3") }) {
			t.Error("tag or commit not checked:", args)
		}
	}
}

func TestInspect(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(exe); err == nil {
		t.Error("the test program passes as firmware-signer")
	}
	if _, err := Inspect("update_test.go"); err == nil {
		t.Error("a text file passes as firmware-signer")
	}
}
