package gluonsig

import (
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"

	"filippo.io/edwards25519"
)

const nonceDomain = "firmware-signer/gluonsig-nonce2"

// sign must be called with the lock held.
func (st *keyState) sign(body []byte, random io.Reader) (Signature, error) {
	digest := sha256.Sum256(body)
	z := scalarFrom(digest[:])
	// A retry has a probability of about 2^-252, the bound only guards against a broken build.
	for attempt := range byte(8) {
		k, err := st.nonce(digest, attempt, random)
		if err != nil {
			return Signature{}, err
		}
		if isZero(k) {
			continue
		}
		x, _ := legacyCoordinates(new(edwards25519.Point).ScalarBaseMult(k))
		r := scalarFrom(x)
		inverse := new(edwards25519.Scalar).Invert(k)
		s := new(edwards25519.Scalar).MultiplyAdd(r, &st.scalar, z)
		s.Multiply(s, inverse)
		k.Set(edwards25519.NewScalar())
		inverse.Set(edwards25519.NewScalar())
		if isZero(r) || isZero(s) {
			continue
		}
		var sig Signature
		copy(sig[:32], r.Bytes())
		copy(sig[32:], s.Bytes())
		return sig, nil
	}
	return Signature{}, errors.New("no usable nonce")
}

// nonce is hedged like the one of Ed25519: it stays secret and message bound even if random is broken.
//
// The input fills exactly one block of SHA-512. The hash then works on it in place, no copy of the key
// stays behind in its buffer, as it would with HMAC.
func (st *keyState) nonce(digest [32]byte, attempt byte, random io.Reader) (*edwards25519.Scalar, error) {
	block := make([]byte, 0, sha512.BlockSize)
	defer clear(block[:cap(block)])
	block = append(block, nonceDomain...)
	block = append(block, attempt)
	block = append(block, st.raw[:]...)
	block = append(block, digest[:]...)
	fresh := block[len(block) : len(block)+32]
	if _, err := io.ReadFull(random, fresh); err != nil {
		return nil, fmt.Errorf("reading randomness: %w", err)
	}
	block = block[:len(block)+32]
	h := sha512.New()
	h.Write(block)
	wide := h.Sum(make([]byte, 0, sha512.Size))
	h.Reset() // its state would give the nonce away, and with a signature the key
	defer clear(wide)
	return new(edwards25519.Scalar).SetUniformBytes(wide)
}

// Fails to compile unless the parts fill one block.
var _ = [1]struct{}{}[sha512.BlockSize-len(nonceDomain)-1-3*32]
