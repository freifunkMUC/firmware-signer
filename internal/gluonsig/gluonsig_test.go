package gluonsig

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

type vector struct{ Secret, Public, Body, Signature string }

func vectors(t testing.TB) []vector {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []vector
	if err := json.Unmarshal(data, &v); err != nil || len(v) == 0 {
		t.Fatal("bad vectors", err)
	}
	return v
}

func testKey(t testing.TB, secretHex string) *PrivateKey {
	t.Helper()
	k, err := ParsePrivateKey([]byte(secretHex + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var order = [32]byte{
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	31: 0x10,
}

// addOrder returns the signature with q added to r (half 0) or s (half 1).
func addOrder(s Signature, half int) Signature {
	carry := 0
	for i := range 32 {
		v := int(s[32*half+i]) + int(order[i]) + carry
		s[32*half+i], carry = byte(v), v>>8
	}
	return s
}

func TestConstants(t *testing.T) {
	c2 := new(field.Element).Square(legacyToEd25519)
	want := new(field.Element).Negate(new(field.Element).Mult32(new(field.Element).One(), 486664))
	if c2.Equal(want) != 1 {
		t.Error("c^2 != -486664")
	}
	if new(field.Element).Multiply(legacyToEd25519, ed25519ToLegacy).Equal(new(field.Element).One()) != 1 {
		t.Error("constants are not inverse")
	}
}

func TestVectors(t *testing.T) {
	for i, v := range vectors(t) {
		k := testKey(t, v.Secret)
		pub, err := ParsePublicKey(v.Public)
		if err != nil || k.Public() != pub {
			t.Fatalf("%d: public key %s, want %s (%v)", i, k.Public(), v.Public, err)
		}
		sig, err := ParseSignature(v.Signature)
		if err != nil || sig.String() != v.Signature {
			t.Fatalf("%d: signature parsing: %v", i, err)
		}
		if !Verify(pub, []byte(v.Body), sig) {
			t.Errorf("%d: C signature refused", i)
		}
		own, err := k.Sign([]byte(v.Body))
		if err != nil || !Verify(pub, []byte(v.Body), own) {
			t.Errorf("%d: own signature: %v", i, err)
		}
	}
}

func TestVerifyRefuses(t *testing.T) {
	v := vectors(t)
	pub, _ := ParsePublicKey(v[1].Public)
	sig, _ := ParseSignature(v[1].Signature)
	body := []byte(v[1].Body)
	for i := range 64 {
		bad := sig
		bad[i] ^= 1
		if Verify(pub, body, bad) {
			t.Errorf("flipped signature byte %d accepted", i)
		}
	}
	for i := range 32 {
		bad := pub
		bad[i] ^= 1
		if Verify(bad, body, sig) {
			t.Errorf("flipped key byte %d accepted", i)
		}
	}
	other, _ := ParsePublicKey(v[len(v)-1].Public)
	if Verify(other, body, sig) || Verify(pub, append(body, 'x'), sig) || Verify(PublicKey{}, body, sig) {
		t.Error("wrong key, body or zero key accepted")
	}
	var zeroR, zeroS, qR, qS Signature
	copy(zeroR[32:], sig[32:])
	copy(zeroS[:32], sig[:32])
	qR, qS = zeroR, zeroS
	copy(qR[:32], order[:])
	copy(qS[32:], order[:])
	for name, bad := range map[string]Signature{"all zero": {}, "r=0": zeroR, "s=0": zeroS, "r=q": qR, "s=q": qS} {
		if Verify(pub, body, bad) {
			t.Errorf("%s accepted", name)
		}
	}
}

// ecdsaverify reduces r and s modulo q; see the cross test for the same against the C tool.
func TestUnreducedScalarsAccepted(t *testing.T) {
	v := vectors(t)[1]
	pub, _ := ParsePublicKey(v.Public)
	sig, _ := ParseSignature(v.Signature)
	for _, s := range []Signature{addOrder(sig, 0), addOrder(sig, 1), addOrder(addOrder(sig, 0), 1)} {
		if !Verify(pub, []byte(v.Body), s) {
			t.Error("refused", s)
		}
	}
}

// badKeys returns encodings which are no point, small order or outside the prime order group.
func badKeys(t testing.TB) map[string]PublicKey {
	t.Helper()
	keys := map[string]PublicKey{"identity": {31: 0x80}, "order two": {}}
	valid := testKey(t, strings.Repeat("42", 32)).Public()
	base, err := decompress(valid)
	if err != nil {
		t.Fatal(err)
	}
	minusOne := new(edwards25519.Scalar).Negate(scalarFrom([]byte{1}))
	for i := byte(2); len(keys) < 12; i++ {
		p, err := new(edwards25519.Point).SetBytes(append([]byte{i}, make([]byte, 31)...))
		if err != nil {
			continue
		}
		torsion := new(edwards25519.Point).ScalarMult(minusOne, p)
		torsion.Add(torsion, p)
		if torsion.Equal(edwards25519.NewIdentityPoint()) == 1 {
			continue
		}
		keys["torsion "+pack(torsion).String()] = pack(torsion)
		mixed := new(edwards25519.Point).Add(base, torsion)
		keys["mixed "+pack(mixed).String()] = pack(mixed)
	}
	for i := byte(2); ; i++ {
		k := PublicKey{i}
		if _, err := decompress(k); err != nil {
			keys["not on the curve"] = k
			return keys
		}
	}
}

func TestBadPublicKeys(t *testing.T) {
	for name, k := range badKeys(t) {
		if _, err := loadPublic(k); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A signature satisfying the equation for a mixed order key must still be refused.
func TestSubgroupCheckMatters(t *testing.T) {
	k := testKey(t, strings.Repeat("42", 32))
	base, _ := decompress(k.Public())
	orderTwo, _ := decompress(PublicKey{})
	mixedPoint := new(edwards25519.Point).Add(base, orderTwo)
	mixed := pack(mixedPoint)
	for i := range 200 {
		body := []byte{byte(i)}
		sig, err := k.Sign(body)
		if err != nil {
			t.Fatal(err)
		}
		u2 := new(edwards25519.Scalar).Multiply(scalarFrom(sig[:32]), new(edwards25519.Scalar).Invert(scalarFrom(sig[32:])))
		if u2.Bytes()[0]&1 != 0 {
			continue
		}
		if new(edwards25519.Point).ScalarMult(u2, orderTwo).Equal(edwards25519.NewIdentityPoint()) != 1 {
			t.Fatal("torsion part did not cancel")
		}
		if Verify(mixed, body, sig) {
			t.Fatal("mixed order key accepted")
		}
		return
	}
	t.Fatal("no suitable signature found")
}

func TestParseRefuses(t *testing.T) {
	good := strings.Repeat("42", 32)
	for _, in := range []string{
		"", "\n", good[:63], good + "4", good + "42", good + "\n\n", good + "\r\n", good + " ", " " + good,
		good[:63] + "g", good[:62] + "0x", good[:63] + "\x00", "-" + good[1:], strings.Repeat("0", 64),
		// q itself is zero modulo q.
		"edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
	} {
		if k, err := ParsePrivateKey([]byte(in)); err == nil || k != nil {
			t.Errorf("private key %q accepted", in)
		} else if len(in) > 8 && strings.Contains(err.Error(), in[:8]) {
			t.Errorf("error repeats the input: %v", err)
		}
	}
	for _, in := range []string{"", good[:63], good + "00", good[:63] + "g", good + "\n"} {
		if _, err := ParsePublicKey(in); err == nil {
			t.Errorf("public key %q accepted", in)
		}
	}
	for _, in := range []string{"", good, good + good[:63], good + good + "0", good + good[:63] + "z"} {
		if _, err := ParseSignature(in); err == nil {
			t.Errorf("signature %q accepted", in)
		}
	}
}

func TestPrivateKeyForms(t *testing.T) {
	mixed := "0123456789abcdefABCDEF" + strings.Repeat("9a", 21)
	a, b := testKey(t, mixed), testKey(t, strings.ToLower(mixed))
	if a.state().raw != b.state().raw || a.state().raw[0] != 0x01 || a.state().raw[7] != 0xef {
		t.Error("hex decoding differs")
	}
	if _, err := ParsePrivateKey([]byte(mixed)); err != nil {
		t.Error("without newline:", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

type constantReader byte

func (c constantReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(c)
	}
	return len(p), nil
}

func TestNonceWithBadRandomness(t *testing.T) {
	k := testKey(t, strings.Repeat("42", 32))
	other := testKey(t, strings.Repeat("01", 32))
	stuck := constantReader(0)
	sign := func(k *PrivateKey, body string) Signature {
		s, err := k.sign([]byte(body), stuck)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b, c := sign(k, "a"), sign(k, "b"), sign(other, "a")
	if a != sign(k, "a") {
		t.Error("same input, same randomness: signature differs")
	}
	// Equal r means a reused nonce.
	if bytes.Equal(a[:32], b[:32]) || bytes.Equal(a[:32], c[:32]) {
		t.Error("nonce reused across messages or keys")
	}
	fresh1, _ := k.Sign([]byte("a"))
	fresh2, _ := k.Sign([]byte("a"))
	if fresh1 == fresh2 {
		t.Error("fresh randomness does not change the signature")
	}
	if s, err := k.sign([]byte("a"), failingReader{}); err == nil || s != (Signature{}) {
		t.Error("signed although reading randomness failed")
	}
}

func TestSignFaultAndWipe(t *testing.T) {
	k := testKey(t, strings.Repeat("42", 32))
	public := k.Public()
	k.state().scalar.Set(scalarFrom([]byte{7}))
	if s, err := k.Sign([]byte("a")); err == nil || s != (Signature{}) {
		t.Error("faulty signature returned")
	}
	k = testKey(t, strings.Repeat("42", 32))
	k.Wipe()
	k.Wipe()
	if k.state().raw != [32]byte{} || !isZero(&k.state().scalar) || k.Public() != public {
		t.Error("not wiped, or public key lost")
	}
	if _, err := k.Sign([]byte("a")); err == nil {
		t.Error("signed with a wiped key")
	}
	for _, empty := range []*PrivateKey{nil, {}} {
		empty.Wipe()
		if _, err := empty.Sign(nil); err == nil || empty.Public() != (PublicKey{}) {
			t.Error("empty key usable")
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(strings.Repeat("42", 32) + "\n")
	f.Add(strings.Repeat("aF", 64))
	f.Fuzz(func(t *testing.T, s string) {
		if k, err := ParsePrivateKey([]byte(s)); err == nil {
			// Compare the constant time decoder with the standard one.
			want, err := ParsePublicKey(strings.TrimSuffix(s, "\n"))
			if err != nil || k.state().raw != [32]byte(want) {
				t.Fatal("decoders disagree")
			}
		}
		if p, err := ParsePublicKey(s); err == nil {
			if !strings.EqualFold(p.String(), s) {
				t.Fatal("public key round trip")
			}
			Verify(p, nil, Signature{1, 32: 1})
		}
		if sig, err := ParseSignature(s); err == nil && !strings.EqualFold(sig.String(), s) {
			t.Fatal("signature round trip")
		}
	})
}
