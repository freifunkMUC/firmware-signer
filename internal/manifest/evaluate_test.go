package manifest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
)

func testKey(t *testing.T, b byte) *gluonsig.PrivateKey {
	t.Helper()
	k, err := gluonsig.ParsePrivateKey([]byte(strings.Repeat(string("0123456789abcdef"[b]), 2) + strings.Repeat("42", 30) + "07\n"))
	if err != nil {
		t.Skip("no usable test key:", err)
	}
	return k
}

func sign(t *testing.T, k *gluonsig.PrivateKey, raw []byte, body []byte) []byte {
	t.Helper()
	s, err := k.Sign(body)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Append(raw, s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEvaluate(t *testing.T) {
	alice, bob, carol := testKey(t, 1), testKey(t, 2), testKey(t, 3)
	pol := Policy{Branch: "stable", Good: 2, Signers: []Signer{
		{"alice", alice.Public()}, {"bob", bob.Public()}, {"alice again", alice.Public()},
	}}
	raw := []byte(sample())
	body := bytes.TrimSuffix(raw, []byte("---\n"))
	eval := func(raw []byte, p Policy) Status {
		m, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return Evaluate(m, p)
	}

	if st := eval(raw, pol); st.Complete || st.Needed != 2 || len(st.Missing) != 2 {
		t.Fatalf("unsigned: %+v", st)
	}
	raw = sign(t, alice, raw, body)
	raw = sign(t, alice, raw, body)
	raw = sign(t, carol, raw, body)
	raw = append(raw, "not a signature\n"...)
	st := eval(raw, pol)
	if st.Complete || st.Needed != 1 || len(st.SignedBy) != 1 || st.SignedBy[0].Name != "alice" || st.Duplicates != 1 || st.Unknown != 2 {
		t.Fatalf("one of two: %+v", st)
	}
	// The mistake routers refused: signing the whole file instead of the body.
	wrong := sign(t, bob, raw, raw)
	if st := eval(wrong, pol); st.Complete || st.Unknown != 3 {
		t.Fatalf("whole file signature counted: %+v", st)
	}
	raw = sign(t, bob, raw, body)
	if st := eval(raw, pol); !st.Complete || st.Needed != 0 || len(st.Missing) != 0 {
		t.Fatalf("complete: %+v", st)
	}
	other := pol
	other.Branch = "testing"
	if st := eval(raw, other); st.Complete || len(st.SignedBy) != 0 || st.Needed != 2 {
		t.Fatalf("other branch counted: %+v", st)
	}
	zero := Policy{Branch: "stable"}
	if st := eval(raw, zero); st.Complete {
		t.Fatalf("policy without requirement: %+v", st)
	}
}

// TestBodyMatchesCTools signs the way Gluon's contrib/sign.sh does and checks that our Body is what it signs.
func TestBodyMatchesCTools(t *testing.T) {
	for _, tool := range []string{"ecdsakeygen", "ecdsasign", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool, "not installed")
		}
	}
	run := func(stdin []byte, name string, args ...string) []byte {
		c := exec.Command(name, args...)
		c.Stdin = bytes.NewReader(stdin)
		out, err := c.Output()
		if err != nil {
			t.Fatal(name, err)
		}
		return out
	}
	secret := run(nil, "ecdsakeygen", "-s")
	pub, err := gluonsig.ParsePublicKey(strings.TrimSpace(string(run(secret, "ecdsakeygen", "-p"))))
	if err != nil {
		t.Fatal(err)
	}
	upper := run([]byte(sample()), "awk", "/^---$/{exit} {print}")
	file := filepath.Join(t.TempDir(), "upper")
	if err := os.WriteFile(file, upper, 0o600); err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(sample()), run(secret, "ecdsasign", file)...)
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.Body, upper) {
		t.Fatal("Body differs from what sign.sh signs")
	}
	sig, err := gluonsig.ParseSignature(m.SignatureLines[0])
	if err != nil {
		t.Fatal(err)
	}
	if !gluonsig.Verify(pub, m.Body, sig) || gluonsig.Verify(pub, m.Raw, sig) || gluonsig.Verify(pub, m.Body[:len(m.Body)-1], sig) {
		t.Fatal("the signature must cover exactly Body")
	}
}
