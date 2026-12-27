package gluonsig

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"

	"filippo.io/edwards25519"
)

const redacted = "[redacted]"

// PrivateKey is a signing key. Every formatting or marshalling yields "[redacted]".
type PrivateKey struct {
	// A func, because fmt follows even nested struct pointers for a mismatched verb such as %s.
	// Reflective printing (%p, unexported fields) of a func shows only an address.
	state func() *keyState
}

type keyState struct {
	mu     sync.Mutex
	raw    [32]byte
	scalar edwards25519.Scalar
	public PublicKey
	wiped  bool
}

var errKeyFile = errors.New("private key: expected 64 hex digits and an optional newline")

// ParsePrivateKey reads an ecdsautils key file.
//
// Like ecdsasign and "ecdsakeygen -p" it does not clamp: the value is used modulo q.
func ParsePrivateKey(content []byte) (*PrivateKey, error) {
	if len(content) == 65 && content[64] == '\n' {
		content = content[:64]
	}
	if len(content) != 64 {
		return nil, errKeyFile
	}
	st := &keyState{}
	if !decodeSecretHex(&st.raw, content) {
		clear(st.raw[:])
		return nil, errKeyFile
	}
	st.scalar.Set(scalarFrom(st.raw[:]))
	if isZero(&st.scalar) {
		clear(st.raw[:])
		return nil, errors.New("private key: is zero modulo the group order")
	}
	st.public = pack(new(edwards25519.Point).ScalarBaseMult(&st.scalar))
	return &PrivateKey{state: func() *keyState { return st }}, nil
}

// decodeSecretHex decodes without table lookups or branches that depend on the digits.
func decodeSecretHex(dst *[32]byte, src []byte) bool {
	// inRange is -1 if 0 <= v < n and 0 otherwise.
	inRange := func(v, n int32) int32 { return ^((v | (n - 1 - v)) >> 31) }
	ok := int32(-1)
	for i, c := range src[:64] {
		d := int32(c) - '0'
		l := int32(c|0x20) - 'a'
		isDigit, isLetter := inRange(d, 10), inRange(l, 6)
		ok &= isDigit | isLetter
		v := byte((d & isDigit) | ((l + 10) & isLetter))
		dst[i/2] |= v << (4 * uint(1-i%2))
	}
	return ok == -1
}

// Public returns the public key.
func (k *PrivateKey) Public() PublicKey {
	if k == nil || k.state == nil {
		return PublicKey{}
	}
	return k.state().public
}

// Wipe clears the secret bytes. Copies the Go runtime made on the way are out of reach.
func (k *PrivateKey) Wipe() {
	if k == nil || k.state == nil {
		return
	}
	st := k.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	clear(st.raw[:])
	st.scalar.Set(edwards25519.NewScalar())
	st.wiped = true
}

// Sign signs SHA-256(body) and verifies the result before returning it.
func (k *PrivateKey) Sign(body []byte) (Signature, error) {
	return k.sign(body, rand.Reader)
}

func (k *PrivateKey) sign(body []byte, random io.Reader) (Signature, error) {
	if k == nil || k.state == nil {
		return Signature{}, errors.New("sign: no private key")
	}
	st := k.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.wiped {
		return Signature{}, errors.New("sign: private key was wiped")
	}
	sig, err := st.sign(body, random)
	if err != nil {
		return Signature{}, fmt.Errorf("sign: %w", err)
	}
	if !Verify(st.public, body, sig) {
		return Signature{}, errors.New("sign: the new signature does not verify, discarded")
	}
	return sig, nil
}

// Format covers every fmt verb that consults methods.
func (PrivateKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// String implements fmt.Stringer.
func (PrivateKey) String() string { return redacted }

// GoString implements fmt.GoStringer.
func (PrivateKey) GoString() string { return redacted }

// MarshalJSON implements json.Marshaler.
func (PrivateKey) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText implements encoding.TextMarshaler.
func (PrivateKey) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalBinary implements encoding.BinaryMarshaler.
func (PrivateKey) MarshalBinary() ([]byte, error) { return []byte(redacted), nil }

// GobEncode implements gob.GobEncoder.
func (PrivateKey) GobEncode() ([]byte, error) { return []byte(redacted), nil }

// LogValue implements slog.LogValuer.
func (PrivateKey) LogValue() slog.Value { return slog.StringValue(redacted) }
