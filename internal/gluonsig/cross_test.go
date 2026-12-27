package gluonsig

import (
	"bytes"
	"crypto/rand"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func needTools(t testing.TB) {
	t.Helper()
	for _, tool := range []string{"ecdsakeygen", "ecdsasign", "ecdsaverify"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("ecdsautils not installed")
		}
	}
}

func run(t testing.TB, stdin, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(out)
}

func bodyFile(t testing.TB, body []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "body")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// cVerify returns the verdict of ecdsaverify and whether it refused the key itself.
func cVerify(t testing.TB, p PublicKey, path string, s Signature) (good, badKey bool) {
	t.Helper()
	var stderr bytes.Buffer
	cmd := exec.Command("ecdsaverify", "-s", s.String(), "-p", p.String(), path)
	cmd.Stderr = &stderr
	err := cmd.Run()
	if exit, ok := err.(*exec.ExitError); err != nil && (!ok || exit.ExitCode() != 1) {
		t.Fatalf("ecdsaverify: %v", err)
	}
	return err == nil, strings.Contains(stderr.String(), "Invalid pubkey")
}

func agree(t testing.TB, what string, p PublicKey, body []byte, path string, s Signature, want bool) {
	t.Helper()
	c, _ := cVerify(t, p, path, s)
	if got := Verify(p, body, s); got != c || got != want {
		t.Errorf("%s: go=%v c=%v want=%v (key %s sig %s body %x)", what, got, c, want, p, s, body)
	}
}

func TestCross(t *testing.T) {
	needTools(t)
	rounds := 300
	if testing.Short() {
		rounds = 20
	}
	for i := range rounds {
		// ecdsakeygen -s reads /dev/random; every second key is unclamped instead.
		secret := run(t, "", "ecdsakeygen", "-s")
		if i%2 == 1 {
			var raw PublicKey
			rand.Read(raw[:])
			secret = raw.String() + "\n"
		}
		k, err := ParsePrivateKey([]byte(secret))
		if err != nil {
			t.Fatal("parsing a generated key failed")
		}
		public := strings.TrimSpace(run(t, secret, "ecdsakeygen", "-p"))
		if k.Public().String() != public {
			t.Fatalf("round %d: public key differs", i)
		}
		body := make([]byte, mrand.IntN(2048))
		rand.Read(body)
		path := bodyFile(t, body)

		theirs, err := ParseSignature(strings.TrimSpace(run(t, secret, "ecdsasign", path)))
		if err != nil {
			t.Fatal(err)
		}
		ours, err := k.Sign(body)
		if err != nil {
			t.Fatal(err)
		}
		agree(t, "C signature", k.Public(), body, path, theirs, true)
		agree(t, "Go signature", k.Public(), body, path, ours, true)
		agree(t, "r+q", k.Public(), body, path, addOrder(ours, 0), true)
		agree(t, "s+q", k.Public(), body, path, addOrder(ours, 1), true)
		bad := ours
		bad[mrand.IntN(64)] ^= 1 << mrand.IntN(8)
		agree(t, "flipped bit", k.Public(), body, path, bad, false)
		if t.Failed() {
			return
		}
	}
}

func TestCrossBadKeys(t *testing.T) {
	needTools(t)
	path := bodyFile(t, []byte("x"))
	sig := Signature{1, 32: 1}
	for name, p := range badKeys(t) {
		if good, badKey := cVerify(t, p, path, sig); good || !badKey {
			t.Errorf("%s: ecdsaverify takes the key", name)
		}
	}
	// Random encodings plus all x values of the field size or more: the key check must agree.
	var keys []PublicKey
	for range 200 {
		var p PublicKey
		rand.Read(p[:])
		keys = append(keys, p)
	}
	for low := 0xed; low <= 0xff; low++ {
		p := PublicKey(bytes.Repeat([]byte{0xff}, 32))
		p[0], p[31] = byte(low), 0x7f
		keys = append(keys, p)
		p[31] = 0xff
		keys = append(keys, p)
	}
	for _, p := range keys {
		_, err := loadPublic(p)
		if _, badKey := cVerify(t, p, path, sig); badKey != (err != nil) {
			t.Errorf("%s: go err %v, C invalid %v", p, err, badKey)
		}
	}
}

func FuzzAgainstECDSAVerify(f *testing.F) {
	needTools(f)
	k := testKey(f, strings.Repeat("42", 32))
	sig, err := k.Sign([]byte("seed"))
	if err != nil {
		f.Fatal(err)
	}
	pub := k.Public()
	for _, s := range []Signature{sig, addOrder(sig, 0), addOrder(sig, 1), {}, {1, 32: 1}} {
		f.Add(pub[:], []byte("seed"), s[:])
	}
	f.Add(make([]byte, 32), []byte("seed"), sig[:])
	f.Fuzz(func(t *testing.T, key, body, raw []byte) {
		if len(key) != 32 || len(raw) != 64 {
			t.Skip()
		}
		p, s := PublicKey(key), Signature(raw)
		good, _ := cVerify(t, p, bodyFile(t, body), s)
		if got := Verify(p, body, s); got != good {
			t.Fatalf("go=%v c=%v key %s sig %s body %x", got, good, p, s, body)
		}
	})
}
