// Package gluonsig is compatible with ecdsautils: ECDSA over the Ed25519 group as in libuecc v7,
// with keys and x coordinates on libuecc's "legacy" curve form and little endian scalars.
package gluonsig

import (
	"encoding/hex"
	"errors"
	"fmt"
)

// PublicKey is a packed legacy point: x in the low 255 bits, the parity of y in the top bit.
type PublicKey [32]byte

// Signature is r followed by s, both 32 bytes little endian.
type Signature [64]byte

var errHex = errors.New("not the expected number of hex digits")

// ParsePublicKey reads 64 hex digits. Whether the point is usable is checked by Verify.
func ParsePublicKey(s string) (PublicKey, error) {
	var p PublicKey
	if err := parseHex(p[:], s); err != nil {
		return PublicKey{}, fmt.Errorf("public key: %w", err)
	}
	return p, nil
}

// ParseSignature reads 128 hex digits.
func ParseSignature(s string) (Signature, error) {
	var sig Signature
	if err := parseHex(sig[:], s); err != nil {
		return Signature{}, fmt.Errorf("signature: %w", err)
	}
	return sig, nil
}

// String returns the key as lower case hex.
func (p PublicKey) String() string { return hex.EncodeToString(p[:]) }

// String returns the signature as lower case hex.
func (s Signature) String() string { return hex.EncodeToString(s[:]) }

func parseHex(dst []byte, s string) error {
	if len(s) != 2*len(dst) {
		return errHex
	}
	if _, err := hex.Decode(dst, []byte(s)); err != nil {
		return errHex
	}
	return nil
}
