package gluonsig

import (
	"crypto/sha256"

	"filippo.io/edwards25519"
)

// Verify reports whether s is a signature of body by p, accepting exactly what ecdsaverify accepts.
//
// As there, r and s count modulo q, so r+q or s+q are accepted too.
func Verify(p PublicKey, body []byte, s Signature) bool {
	point, err := loadPublic(p)
	if err != nil {
		return false
	}
	r, sv := scalarFrom(s[:32]), scalarFrom(s[32:])
	if isZero(r) || isZero(sv) {
		return false
	}
	digest := sha256.Sum256(body)
	w := new(edwards25519.Scalar).Invert(sv)
	u1 := new(edwards25519.Scalar).Multiply(scalarFrom(digest[:]), w)
	u2 := new(edwards25519.Scalar).Multiply(r, w)
	sum := new(edwards25519.Point).VarTimeDoubleScalarBaseMult(u2, point, u1)
	x, _ := legacyCoordinates(sum)
	return scalarFrom(x).Equal(r) == 1
}
