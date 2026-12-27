package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

type fake struct {
	name    string
	files   map[string]string
	listErr error
	readErr error
	mu      sync.Mutex
	fetched []string
}

func (f *fake) Name() string { return f.name }

func (f *fake) List(context.Context) ([]wire.Item, error) {
	var items []wire.Item
	for p, content := range f.files {
		sum := sha256.Sum256([]byte(content))
		items = append(items, wire.Item{Path: p, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content))})
	}
	return items, f.listErr
}

func (f *fake) Fetch(_ context.Context, p string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetched = append(f.fetched, p)
	return []byte(f.files[p]), f.readErr
}

func (f *fake) Append(context.Context, wire.AppendRequest) (wire.AppendResponse, error) {
	return wire.AppendResponse{}, errors.New("read only")
}

// Obvious constants, clamped like real keys.
func key(t *testing.T, fill string) *gluonsig.PrivateKey {
	t.Helper()
	k, err := gluonsig.ParsePrivateKey([]byte("40" + strings.Repeat("42", 30) + fill))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func body(branch, day, version string) string {
	return "BRANCH=" + branch + "\nDATE=2026-01-" + day + " 03:04:05+01:00\nPRIORITY=7\n\nexample-model " + version +
		" " + strings.Repeat("ab", 32) + " 100 image-" + version + ".bin\n"
}

func signed(t *testing.T, content string, keys ...*gluonsig.PrivateKey) string {
	t.Helper()
	out := content + "---\n"
	for _, k := range keys {
		sig, err := k.Sign([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		out += sig.String() + "\n"
	}
	return out
}

type setup struct {
	alice, bob *gluonsig.PrivateKey
	policies   map[string]manifest.Policy
}

func newSetup(t *testing.T) setup {
	t.Helper()
	manifests = &cache{}
	s := setup{alice: key(t, "43"), bob: key(t, "44")}
	s.policies = map[string]manifest.Policy{"stable": {Branch: "stable", Good: 2, Signers: []manifest.Signer{
		{Name: "alice", Key: s.alice.Public()}, {Name: "bob", Key: s.bob.Public()},
	}}}
	return s
}

func (s setup) build(ignore []string, fakes ...*fake) *Catalog {
	var ds []dest.Destination
	for _, f := range fakes {
		ds = append(ds, f)
	}
	return Build(context.Background(), ds, s.policies, ignore)
}

func paths(rs []Release) (out []string) {
	for _, r := range rs {
		out = append(out, r.Path)
	}
	return out
}

func TestSignatureCountsOnlyEverywhere(t *testing.T) {
	s := newSetup(t)
	content := body("stable", "02", "1.0.0")
	a := &fake{name: "a", files: map[string]string{"v1/stable.manifest": signed(t, content, s.alice, s.bob)}}
	b := &fake{name: "b", files: map[string]string{"v1/stable.manifest": signed(t, content, s.alice)}}
	c := s.build(nil, a, b)
	r := c.Releases[0]
	if r.Status.Complete || r.Status.Needed != 1 || len(r.Status.SignedBy) != 1 || r.Status.SignedBy[0].Name != "alice" {
		t.Fatalf("status %+v", r.Status)
	}
	if r.Branch != "stable" || r.Version != "1.0.0" || r.Entries != 1 || r.BodiesDiffer || r.BodySHA256 == "" {
		t.Fatalf("release %+v", r)
	}
	if len(c.MissingFor(s.alice.Public())) != 0 || len(c.MissingFor(s.bob.Public())) != 1 || len(c.Incomplete()) != 1 {
		t.Error("lists")
	}
	if len(c.MissingFor(key(t, "45").Public())) != 0 {
		t.Error("key outside the policy listed")
	}
}

func TestComplete(t *testing.T) {
	s := newSetup(t)
	files := map[string]string{"v1/stable.manifest": signed(t, body("stable", "02", "1.0.0"), s.alice, s.bob)}
	a, b := &fake{name: "a", files: files}, &fake{name: "b", files: files}
	c := s.build(nil, a, b)
	if !c.Releases[0].Status.Complete || len(c.Incomplete()) != 0 || c.Updated.IsZero() {
		t.Fatalf("%+v", c.Releases[0])
	}
	if n := len(a.fetched) + len(b.fetched); n != 2 {
		t.Errorf("each destination must show the file itself once, fetched %d times", n)
	}
	s.build(nil, a, b)
	if n := len(a.fetched) + len(b.fetched); n != 2 {
		t.Errorf("cache unused, %d fetches", n)
	}
}

func TestMissingAndUnreachable(t *testing.T) {
	s := newSetup(t)
	full := signed(t, body("stable", "02", "1.0.0"), s.alice, s.bob)
	a := &fake{name: "a", files: map[string]string{"v1/stable.manifest": full}}
	for name, tc := range map[string]struct {
		other *fake
		want  error
		errs  int
	}{
		"missing":     {&fake{name: "b", files: map[string]string{"v0/stable.manifest": full}}, ErrMissing, 0},
		"empty":       {&fake{name: "b"}, ErrMissing, 1},
		"unreachable": {&fake{name: "b", listErr: errors.New("down")}, ErrUnreachable, 1},
	} {
		c := s.build(nil, a, tc.other)
		if len(c.Releases) == 0 || len(c.Errors) != tc.errs {
			t.Fatal(name, c)
		}
		r := c.Releases[slices.IndexFunc(c.Releases, func(r Release) bool { return r.Path == "v1/stable.manifest" })]
		if r.Status.Complete || len(r.Status.SignedBy) != 0 || !errors.Is(r.Copies[1].Err, tc.want) || r.Copies[0].Err != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestLinkedManifest(t *testing.T) {
	s := newSetup(t)
	c := Build(context.Background(), []dest.Destination{linked{&fake{name: "a"}}}, s.policies, nil)
	if len(c.Errors) != 0 || len(c.Releases) != 1 || c.Releases[0].Status.Complete || !errors.Is(c.Releases[0].Copies[0].Err, ErrLinked) {
		t.Fatalf("%+v", c)
	}
}

type linked struct{ *fake }

func (linked) List(context.Context) ([]wire.Item, error) {
	return []wire.Item{{Path: "v1/sysupgrade/stable.manifest", Linked: true}}, nil
}

func TestBrokenCopies(t *testing.T) {
	s := newSetup(t)
	full := signed(t, body("stable", "02", "1.0.0"), s.alice, s.bob)
	a := &fake{name: "a", files: map[string]string{"v1/stable.manifest": full}}
	for name, b := range map[string]*fake{
		"garbage": {name: "b", files: map[string]string{"v1/stable.manifest": "garbage"}},
		"unread":  {name: "b", files: map[string]string{"v1/stable.manifest": full + "\n"}, readErr: errors.New("io")},
	} {
		r := s.build(nil, a, b).Releases[0]
		if r.Status.Complete || r.Copies[1].Err == nil || len(r.Status.SignedBy) != 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestBodiesDiffer(t *testing.T) {
	s := newSetup(t)
	a := &fake{name: "a", files: map[string]string{"v1/stable.manifest": signed(t, body("stable", "02", "1.0.0"), s.alice, s.bob)}}
	b := &fake{name: "b", files: map[string]string{"v1/stable.manifest": signed(t, body("stable", "02", "1.0.1"), s.alice, s.bob)}}
	c := s.build(nil, a, b)
	r := c.Releases[0]
	if !r.BodiesDiffer || r.BodySHA256 != "" || r.Status.Complete || len(r.Status.SignedBy) != 0 {
		t.Fatalf("%+v", r)
	}
	if len(c.MissingFor(s.alice.Public())) != 0 || len(c.Conflicting()) != 1 || len(c.Incomplete()) != 1 {
		t.Error("conflict listed as signable")
	}
}

func TestIgnoreSortAndUnknownBranch(t *testing.T) {
	s := newSetup(t)
	files := map[string]string{
		"v1/sysupgrade/stable.manifest":  signed(t, body("stable", "01", "1.0.0")),
		"v3/sysupgrade/stable.manifest":  signed(t, body("stable", "03", "3.0.0")),
		"v2/sysupgrade/stable.manifest":  signed(t, body("stable", "02", "2.0.0")),
		"old/sysupgrade/stable.manifest": signed(t, body("stable", "04", "0.1.0")),
		"v9/sysupgrade/nightly.manifest": signed(t, body("nightly", "01", "9.0.0")),
	}
	c := s.build([]string{"old", "v1/*/*"}, &fake{name: "a", files: files})
	want := []string{"v3/sysupgrade/stable.manifest", "v2/sysupgrade/stable.manifest", "v9/sysupgrade/nightly.manifest"}
	if got := paths(c.Releases); !slices.Equal(got, want) {
		t.Fatal(got)
	}
	nightly := c.Releases[2]
	if nightly.Status.Complete || !errors.Is(nightly.Copies[0].Err, ErrNoPolicy) {
		t.Errorf("%+v", nightly)
	}
}
