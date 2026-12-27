// Package update replaces the program with a newer release.
//
// The running program checks from outside which source the new file was built from, and only a person decides. The new
// file is never started here. That the source is good is not something a program can check.
package update

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/ask"
	"github.com/freifunkMUC/firmware-signer/internal/selfcheck"
)

const (
	repository = "freifunkMUC/firmware-signer"
	module     = "github.com/" + repository
	workflow   = repository + "/.github/workflows/release.yml"

	sumsFile   = "SHA256SUMS"
	bundleFile = "firmware-signer.sigstore.json"

	maxSmall   = 1 << 20
	maxProgram = 256 << 20

	networkTimeout = 5 * time.Minute
)

// ErrAvailable is returned by Run if it was only asked to look, and there is a newer release.
var ErrAvailable = errors.New("a newer release is available")

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Program is what the build of a file says about itself.
type Program struct {
	Version, Commit, GOOS, GOARCH string
	Modified                      bool
}

// Inspect reads the build information of a firmware-signer without starting it.
func Inspect(file string) (Program, error) {
	info, err := buildinfo.ReadFile(file)
	if err != nil {
		return Program{}, err
	}
	return describe(file, info)
}

func describe(file string, info *buildinfo.BuildInfo) (Program, error) {
	if info.Main.Path != module || info.Path != module+"/cmd/firmware-signer" {
		return Program{}, fmt.Errorf("%s is not a firmware-signer", file)
	}
	p := Program{Version: info.Main.Version}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			p.Commit = s.Value
		case "vcs.modified":
			p.Modified = s.Value != "false"
		case "GOOS":
			p.GOOS = s.Value
		case "GOARCH":
			p.GOARCH = s.Value
		}
	}
	return p, nil
}

// Updater does one update.
type Updater struct {
	In        io.Reader
	Out       io.Writer
	Cosign    bool // use cosign even if there is a gh
	CheckOnly bool // look, but change nothing

	transport    http.RoundTripper // nil: the default one
	goos, goarch string
	inspect      func(file string) (Program, error)
	verify       func(ctx context.Context, cosign bool, file, bundle, tag, commit string) error
	lookPath     func(string) (string, error)
}

// Run updates file. It returns ErrAvailable only with CheckOnly.
func (u Updater) Run(ctx context.Context, file string) error {
	u.setDefaults()
	file, err := filepath.EvalSymlinks(file)
	if err != nil {
		return err
	}
	if file, err = filepath.Abs(file); err != nil {
		return err
	}
	old, err := u.inspect(file)
	if err != nil {
		return err
	}
	// Without a commit it comes from "go install", and nothing says what changed since.
	if !selfcheck.IsRelease(old.Version) || old.Modified || !commitPattern.MatchString(old.Commit) {
		return fmt.Errorf("%s is not a file of a release, install one by hand: https://%s/releases", file, module)
	}
	if old.GOOS != u.goos || old.GOARCH != u.goarch {
		return fmt.Errorf("%s is for %s/%s, update it there: this is %s/%s", file, old.GOOS, old.GOARCH, u.goos, u.goarch)
	}
	kept := file + ".old"
	if err := u.checkKept(kept); err != nil { // before the download and the question
		return err
	}
	network, cancel := context.WithTimeout(ctx, networkTimeout)
	defer cancel()
	tag, err := selfcheck.Latest(network, u.transport)
	if err != nil {
		return fmt.Errorf("look for a newer release: %w", err)
	}
	if !selfcheck.Newer(tag, old.Version) {
		fmt.Fprintf(u.Out, "%s is installed, the latest release is %s. Nothing to do.\n", old.Version, tag)
		return nil
	}
	if u.CheckOnly {
		fmt.Fprintf(u.Out, "%s is installed, %s is available: https://%s/releases/tag/%s\n", old.Version, tag, module, tag)
		return ErrAvailable
	}

	// Next to the program, so that the swap is a rename, and in a directory of its own that others cannot open.
	removeLeftovers(filepath.Dir(file))
	dir, err := os.MkdirTemp(filepath.Dir(file), dirPrefix)
	if err != nil {
		return fmt.Errorf("cannot write next to the program, install the release the way this one was installed: %w", err)
	}
	defer os.RemoveAll(dir)
	fresh, commit, err := u.download(network, dir, tag)
	if err != nil {
		return err
	}
	// The link shows only what the new commit adds. An older or another line of source would look like no change.
	if err := selfcheck.Ahead(network, u.transport, old.Commit, commit); err != nil {
		return fmt.Errorf("cannot tell that %s continues the source of %s, nothing was changed: %w", tag, old.Version, err)
	}
	if !u.confirm(ctx, file, tag, old, commit) {
		fmt.Fprintln(u.Out, "Nothing was changed.")
		return ctx.Err()
	}
	if now, err := u.inspect(file); err != nil || now != old {
		return fmt.Errorf("%s was changed in the meantime, run the update again", file)
	}
	if err := u.replace(file, kept, fresh); err != nil {
		return err
	}
	fmt.Fprintf(u.Out, "\nInstalled %s. The version before is kept as %s\n"+
		"An interface that is still running is the old one, quit and start it again.\n"+
		"If you start the program through run-verified.sh, name this release there from now on:\n  %s@%s\n"+
		"and write a starter in the menu again, see \"firmware-signer launcher -h\".\n",
		tag, kept, tag, commit)
	return nil
}

const dirPrefix = ".firmware-signer-update-"

// removeLeftovers removes the download of an update that was killed. A young one may belong to an update that still runs.
func removeLeftovers(dir string) {
	found, _ := filepath.Glob(filepath.Join(dir, dirPrefix+"*"))
	for _, d := range found {
		if st, err := os.Lstat(d); err == nil && st.IsDir() && time.Since(st.ModTime()) > 24*time.Hour {
			os.RemoveAll(d)
		}
	}
}

func (u *Updater) setDefaults() {
	if u.goos == "" {
		u.goos, u.goarch = runtime.GOOS, runtime.GOARCH
	}
	if u.inspect == nil {
		u.inspect = Inspect
	}
	if u.lookPath == nil {
		u.lookPath = exec.LookPath
	}
	if u.verify == nil {
		u.verify = u.runVerifier
	}
}

// download returns the checked file and the commit it was built from.
func (u Updater) download(ctx context.Context, dir, tag string) (file, commit string, err error) {
	cosign, err := u.useCosign() // before the download, it is of no use without
	if err != nil {
		return "", "", err
	}
	name := selfcheck.AssetName(u.goos, u.goarch)
	fmt.Fprintf(u.Out, "Loading %s of %s\n", name, tag)
	sums, err := selfcheck.Fetch(ctx, u.transport, tag, sumsFile, maxSmall)
	if err != nil {
		return "", "", fmt.Errorf("load the checksums: %w", err)
	}
	want, err := selfcheck.Checksum(sums, name)
	if err != nil {
		return "", "", err
	}
	data, err := selfcheck.Fetch(ctx, u.transport, tag, name, maxProgram)
	if err != nil {
		return "", "", fmt.Errorf("load %s: %w", name, err)
	}
	if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != want {
		return "", "", errors.New("the download does not match its checksum")
	}
	file = filepath.Join(dir, name)
	if err := write(file, data); err != nil {
		return "", "", err
	}
	var bundle string
	if cosign {
		data, err := selfcheck.Fetch(ctx, u.transport, tag, bundleFile, maxSmall)
		if err != nil {
			return "", "", fmt.Errorf("load the attestation: %w", err)
		}
		bundle = filepath.Join(dir, bundleFile)
		if err := write(bundle, data); err != nil {
			return "", "", err
		}
	}
	p, err := u.inspect(file)
	if err != nil {
		return "", "", err
	}
	if p.Version != tag || p.Modified || !commitPattern.MatchString(p.Commit) || p.GOOS != u.goos || p.GOARCH != u.goarch {
		return "", "", fmt.Errorf("the file in %s says it is something else: %s for %s/%s", tag, p.Version, p.GOOS, p.GOARCH)
	}
	// With the commit, so that the changes shown are those of the source that was built, wherever the tag points now.
	if err := u.verify(ctx, cosign, file, bundle, tag, p.Commit); err != nil {
		return "", "", fmt.Errorf("the origin of the download is not proven, nothing was changed: %w", err)
	}
	return file, p.Commit, nil
}

func (u Updater) useCosign() (bool, error) {
	if !u.Cosign {
		if _, err := u.lookPath("gh"); err == nil {
			return false, nil
		}
	}
	if _, err := u.lookPath("cosign"); err != nil {
		return false, errors.New("checking a release needs the GitHub CLI (gh) or cosign, see docs/verify.md")
	}
	return true, nil
}

func (u Updater) runVerifier(ctx context.Context, cosign bool, file, bundle, tag, commit string) error {
	args := verifier(cosign, file, bundle, tag, commit)
	path, err := u.lookPath(args[0])
	if err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, path, args[1:]...).CombinedOutput()
	if err != nil {
		text := strings.Join(strings.Fields(string(out[max(0, len(out)-1000):])), " ")
		if !cosign {
			text += " (is gh logged in? \"gh auth status\" shows it; with cosign no account is needed: update -cosign)"
		}
		return fmt.Errorf("%s: %w: %s", args[0], err, text)
	}
	return nil
}

// verifier is the check of packaging/run-verified.sh.
func verifier(cosign bool, file, bundle, tag, commit string) []string {
	if cosign {
		return []string{"cosign", "verify-blob-attestation",
			"--bundle", bundle, "--new-bundle-format", "--type", "slsaprovenance1",
			"--certificate-identity", "https://github.com/" + workflow + "@refs/tags/" + tag,
			"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
			"--certificate-github-workflow-sha", commit, file}
	}
	return []string{"gh", "attestation", "verify", file, "--repo", repository, "--signer-workflow", workflow,
		"--source-ref", "refs/tags/" + tag, "--deny-self-hosted-runners", "--source-digest", commit}
}

func (u Updater) confirm(ctx context.Context, file, tag string, old Program, commit string) bool {
	fmt.Fprintf(u.Out, "Checked: %s was built by the release workflow of %s from commit %s.\n\n"+
		"That does not show that the source is good, and the new program will read your key. Look at what changed:\n"+
		"  https://%s/compare/%s...%s\n\nTo replace %s %s, type the new version, %s: ",
		tag, repository, commit, module, old.Commit, commit, file, old.Version, tag)
	// Not y: that may still be in the input from before the question.
	if ask.New(u.In).Typed(ctx, tag) {
		return true
	}
	fmt.Fprintln(u.Out)
	return false
}

// checkKept refuses to replace a file that is not an older version of the program.
func (u Updater) checkKept(kept string) error {
	if _, err := os.Lstat(kept); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := u.inspect(kept); err != nil {
		return fmt.Errorf("the version before would be kept as %s, but that is something else. Move it away first: %w", kept, err)
	}
	return nil
}

// replace puts fresh in the place of file, which becomes kept.
func (u Updater) replace(file, kept, fresh string) error {
	st, err := os.Stat(file)
	if err != nil {
		return err
	}
	if err := os.Chmod(fresh, st.Mode().Perm()); err != nil {
		return err
	}
	if err := u.checkKept(kept); err != nil {
		return err
	}
	if err := os.Remove(kept); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the version before last (if it still runs, quit it first): %w", err)
	}
	// With a second name for the old file there is no moment without a program. Windows does not replace a running
	// program, but it lets it be renamed.
	if u.goos != "windows" && os.Link(file, kept) == nil {
		return os.Rename(fresh, file)
	}
	if err := os.Rename(file, kept); err != nil {
		return err
	}
	if err := os.Rename(fresh, file); err != nil {
		return errors.Join(err, os.Rename(kept, file))
	}
	return nil
}

func write(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}
