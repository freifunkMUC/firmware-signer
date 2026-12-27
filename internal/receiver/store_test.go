package receiver

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

func TestAppendAndAlready(t *testing.T) {
	s, root := fixture(t)
	if err := os.Chmod(filepath.Join(root, testPath), 0o640); err != nil {
		t.Fatal(err)
	}
	resp, err := s.Append(ctx, request(t, 1))
	if err != nil || resp.Result != wire.Appended {
		t.Fatalf("%+v %v", resp, err)
	}
	want := text("stable", sign(t, 1, "stable"))
	if got := content(t, root, testPath); got != want {
		t.Fatalf("content %q", got)
	}
	if resp.SHA256 != response("", []byte(want)).SHA256 {
		t.Fatal("wrong file hash")
	}
	info, _ := os.Stat(filepath.Join(root, testPath))
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", info.Mode())
	}
	before := info.ModTime()
	resp, err = s.Append(ctx, request(t, 1))
	if err != nil || resp.Result != wire.Already {
		t.Fatalf("%+v %v", resp, err)
	}
	info, _ = os.Stat(filepath.Join(root, testPath))
	if content(t, root, testPath) != want || !info.ModTime().Equal(before) {
		t.Fatal("already must not write")
	}
	if resp, err = s.Append(ctx, request(t, 2)); err != nil || resp.Result != wire.Appended {
		t.Fatalf("second key: %+v %v", resp, err)
	}
}

func TestRefusals(t *testing.T) {
	s, root := fixture(t)
	write(t, root, "v1.0.0/sysupgrade/nopolicy.manifest", text("nopolicy"))
	write(t, root, "v1.0.0/sysupgrade/beta.manifest", text("stable"))
	write(t, root, "v1.0.0/sysupgrade/broken.manifest", "rubbish")
	write(t, root, "v1.0.0/sysupgrade/big.manifest", text("big")+strings.Repeat("x", maxManifestSize))
	if err := makeFIFO(filepath.Join(root, "v1.0.0/sysupgrade/fifo.manifest"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "v1.0.0/sysupgrade/dir.manifest"), 0o755); err != nil {
		t.Fatal(err)
	}
	snap := func() string {
		return content(t, root, testPath) + content(t, root, "v1.0.0/sysupgrade/beta.manifest") + content(t, root, "v1.0.0/sysupgrade/nopolicy.manifest")
	}
	before := snap()
	good := request(t, 1)
	change := func(f func(*wire.AppendRequest)) wire.AppendRequest {
		r := good
		f(&r)
		return r
	}
	at := func(name string) wire.AppendRequest {
		return change(func(r *wire.AppendRequest) { r.Path = "v1.0.0/sysupgrade/" + name })
	}
	cases := map[string]struct {
		req  wire.AppendRequest
		want error
	}{
		"short signature":         {change(func(r *wire.AppendRequest) { r.Signature = "ab" }), ErrInvalid},
		"upper signature":         {change(func(r *wire.AppendRequest) { r.Signature = strings.ToUpper(r.Signature) }), ErrInvalid},
		"signature line":          {change(func(r *wire.AppendRequest) { r.Signature = r.Signature[:127] + "\n" }), ErrInvalid},
		"body hash form":          {change(func(r *wire.AppendRequest) { r.BodySHA256 = "zz" }), ErrInvalid},
		"other body":              {change(func(r *wire.AppendRequest) { r.BodySHA256 = strings.Repeat("0", 64) }), ErrConflict},
		"unknown key":             {change(func(r *wire.AppendRequest) { r.Signature = sign(t, 9, "stable") }), ErrForbidden},
		"other branch key":        {change(func(r *wire.AppendRequest) { r.Signature = sign(t, 3, "stable") }), ErrForbidden},
		"signature of other body": {change(func(r *wire.AppendRequest) { r.Signature = sign(t, 1, "beta") }), ErrForbidden},
		"branch not file name":    {at("beta.manifest"), ErrForbidden},
		"no policy": {change(func(r *wire.AppendRequest) {
			r.Path, r.BodySHA256 = "v1.0.0/sysupgrade/nopolicy.manifest", parsedHash(t, "nopolicy")
		}), ErrForbidden},
		"unparsable":  {at("broken.manifest"), ErrInvalid},
		"too large":   {at("big.manifest"), ErrInvalid},
		"fifo":        {at("fifo.manifest"), ErrInvalid},
		"directory":   {at("dir.manifest"), ErrInvalid},
		"missing":     {at("gone.manifest"), ErrNotFound},
		"missing dir": {change(func(r *wire.AppendRequest) { r.Path = "v9/sysupgrade/stable.manifest" }), ErrNotFound},
		"traversal":   {change(func(r *wire.AppendRequest) { r.Path = "../sysupgrade/stable.manifest" }), ErrInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := s.Append(ctx, c.req)
			wantErr(t, err, c.want)
		})
	}
	if snap() != before {
		t.Fatal("a refusal changed a file")
	}
}

func TestBadPaths(t *testing.T) {
	s, _ := fixture(t)
	for _, p := range []string{
		"", "/", "stable.manifest", "sysupgrade/stable.manifest", "a/b/c/sysupgrade/stable.manifest",
		"/v1.0.0/sysupgrade/stable.manifest", "v1.0.0//sysupgrade/stable.manifest", "v1.0.0/./sysupgrade/stable.manifest",
		"v1.0.0/../v1.0.0/sysupgrade/stable.manifest", ".hidden/sysupgrade/stable.manifest",
		"v1.0.0/sysupgrade/.stable.manifest", "v1.0.0/sysupgrade/.manifest", "v1.0.0/factory/stable.manifest",
		"v1.0.0/sysupgrade/stable.manifest/", "v1.0.0/sysupgrade/stable.txt", "v1.0.0\\x/sysupgrade/stable.manifest",
		"v1.0.0/sysupgrade/st able.manifest", "v1.0.0/sysupgrade/stable.manifest\x00", "v1.0.0/sysupgrade/stäble.manifest",
		strings.Repeat("a", 129) + "/sysupgrade/stable.manifest",
	} {
		_, err := s.Read(ctx, p)
		wantErr(t, err, ErrInvalid)
	}
}

func TestSymlinks(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "x/sysupgrade/stable.manifest", text("stable"))
	s, root := fixture(t)
	write(t, root, ".staging/sysupgrade/stable.manifest", text("stable"))
	write(t, root, "v1.0.0/factory/stable.manifest", text("stable"))
	link(t, root, "v1.0.0", "stable")
	link(t, root, "stable", "chain")
	link(t, root, "../v1.0.0", "site/latest")
	link(t, root, filepath.Join(outside, "x"), "abs")
	link(t, root, filepath.Join(root, "v1.0.0"), "absinside")
	rel, _ := filepath.Rel(root, filepath.Join(outside, "x"))
	link(t, root, rel, "rel")
	link(t, root, ".staging", "hidden")
	link(t, root, "loop", "loop")
	link(t, root, filepath.Join("..", "..", rel, "sysupgrade"), "v2/sysupgrade")
	link(t, root, "../v1.0.0/factory", "v3/sysupgrade")
	link(t, root, "stable.manifest", "v1.0.0/sysupgrade/beta.manifest")
	link(t, root, filepath.Join(outside, "x/sysupgrade/stable.manifest"), "v4/sysupgrade/stable.manifest")
	before := snapshot(t, root) + snapshot(t, outside)

	for _, ok := range []string{"stable", "chain", "site/latest"} {
		if _, err := s.Read(ctx, ok+"/sysupgrade/stable.manifest"); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for p, want := range map[string]error{
		"abs/sysupgrade/stable.manifest": ErrInvalid, "absinside/sysupgrade/stable.manifest": ErrInvalid,
		"rel/sysupgrade/stable.manifest": ErrInvalid, "hidden/sysupgrade/stable.manifest": ErrInvalid,
		"loop/sysupgrade/stable.manifest": ErrInvalid, "v2/sysupgrade/stable.manifest": ErrInvalid,
		"v3/sysupgrade/stable.manifest": ErrInvalid, "v1.0.0/sysupgrade/beta.manifest": ErrInvalid,
		"v4/sysupgrade/stable.manifest": ErrInvalid,
	} {
		_, err := s.Read(ctx, p)
		if !strings.Contains(p, "beta") {
			wantErr(t, err, want)
		}
		r := request(t, 1)
		r.Path = p
		_, err = s.Append(ctx, r)
		wantErr(t, err, want)
	}
	if snapshot(t, root)+snapshot(t, outside) != before {
		t.Fatal("a refusal changed something")
	}
	// Through an alias the real file is written and the alias stays a link.
	r := request(t, 1)
	r.Path = "stable/sysupgrade/stable.manifest"
	if _, err := s.Append(ctx, r); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Lstat(filepath.Join(root, "stable")); info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("alias replaced")
	}
	if !strings.Contains(content(t, root, testPath), r.Signature) {
		t.Fatal("real file not signed")
	}
}

func TestList(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "sysupgrade/stable.manifest", text("stable"))
	s, root := fixture(t)
	write(t, root, "site/v2/sysupgrade/beta.manifest", text("beta"))
	write(t, root, "a/b/c/sysupgrade/stable.manifest", text("stable"))
	write(t, root, ".staging/sysupgrade/stable.manifest", text("stable"))
	write(t, root, "v1.0.0/sysupgrade/image.bin", "x")
	write(t, root, "v1.0.0/sysupgrade/.stable.manifest.signing", "x")
	write(t, root, "site/factory/sysupgrade/stable.manifest", text("stable"))
	link(t, root, "v1.0.0", "stable")
	link(t, root, outside, "out")
	link(t, root, "stable.manifest", "v1.0.0/sysupgrade/beta.manifest")
	items, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, i := range items {
		if i.Linked != (i.Path == "v1.0.0/sysupgrade/beta.manifest") || i.Linked && i.SHA256 != "" {
			t.Fatalf("%+v", i)
		}
		if !i.Linked {
			paths = append(paths, i.Path)
		}
	}
	if got := strings.Join(paths, " "); got != "site/v2/sysupgrade/beta.manifest "+testPath {
		t.Fatalf("listed %q", got)
	}
	want := text("stable")
	if i := items[len(items)-1]; i.Size != int64(len(want)) || i.SHA256 != response("", []byte(want)).SHA256 || i.Modified.IsZero() {
		t.Fatalf("%+v", i)
	}
}

func TestListCacheAndInvalidation(t *testing.T) {
	s, root := fixture(t)
	done := make(chan error)
	for range 50 {
		go func() { _, err := s.List(ctx); done <- err }()
	}
	for range 50 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	write(t, root, "v2/sysupgrade/stable.manifest", text("stable"))
	items, _ := s.List(ctx)
	if len(items) != 1 || s.list.walks != 1 {
		t.Fatalf("%d items, %d walks", len(items), s.list.walks)
	}
	if _, err := s.Append(ctx, request(t, 1)); err != nil {
		t.Fatal(err)
	}
	if items, _ = s.List(ctx); len(items) != 2 || s.list.walks != 2 {
		t.Fatalf("after append: %d items, %d walks", len(items), s.list.walks)
	}
}

func TestListLimits(t *testing.T) {
	for name, limits := range map[string]listLimits{
		"entries":   {entries: 1, manifests: 9, bytes: 1 << 20, timeout: time.Second},
		"manifests": {entries: 99, manifests: 0, bytes: 1 << 20, timeout: time.Second},
		"bytes":     {entries: 99, manifests: 9, bytes: 1, timeout: time.Second},
		"time":      {entries: 99, manifests: 9, bytes: 1 << 20, timeout: -time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := fixture(t)
			limits.ttl = time.Hour
			s.list.limits = limits
			_, first := s.List(ctx)
			_, second := s.List(ctx)
			if first == nil || second == nil || s.list.walks != 1 {
				t.Fatalf("%v %v walks=%d", first, second, s.list.walks)
			}
		})
	}
}

func TestNewStore(t *testing.T) {
	_, root := fixture(t)
	for _, bad := range []string{filepath.Join(root, "nope"), filepath.Join(root, testPath)} {
		if _, err := NewStore(bad, policies(t)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := NewStore(root, nil); err == nil {
		t.Error("accepted no policies")
	}
}
