package gluonsig

import (
	"errors"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

// Constants of libuecc v7 (ec25519.c): x_ed25519 = c * x_legacy, with c*c = -486664.
var (
	legacyToEd25519 = mustElement([]byte{
		0xe7, 0x81, 0xba, 0x00, 0x55, 0xfb, 0x91, 0x33, 0x7d, 0xe5, 0x82, 0xb4, 0x2e, 0x2c, 0x5e, 0x3a,
		0x81, 0xb0, 0x03, 0xfc, 0x23, 0xf7, 0x84, 0x2d, 0x44, 0xf9, 0x5f, 0x9f, 0x0b, 0x12, 0xd9, 0x70,
	})
	ed25519ToLegacy = mustElement([]byte{
		0xe9, 0x68, 0x42, 0xdb, 0xaf, 0x04, 0xb4, 0x40, 0xa1, 0xd5, 0x43, 0xf2, 0xf9, 0x38, 0x31, 0x28,
		0x01, 0x17, 0x05, 0x67, 0x9b, 0x81, 0x61, 0xf8, 0xa9, 0x5b, 0x3e, 0x6a, 0x20, 0x67, 0x4b, 0x24,
	})
)

var errPublicKey = errors.New("not a point of the prime order group")

func mustElement(b []byte) *field.Element {
	e, err := new(field.Element).SetBytes(b)
	if err != nil {
		panic(err)
	}
	return e
}

// legacyCoordinates returns the fully reduced affine coordinates on the legacy curve.
func legacyCoordinates(p *edwards25519.Point) (x, y []byte) {
	X, Y, Z, _ := p.ExtendedCoordinates()
	zInv := new(field.Element).Invert(Z)
	ex := new(field.Element).Multiply(X, zInv)
	ex.Multiply(ex, ed25519ToLegacy)
	ey := new(field.Element).Multiply(Y, zInv)
	return ex.Bytes(), ey.Bytes()
}

func pack(p *edwards25519.Point) PublicKey {
	x, y := legacyCoordinates(p)
	var k PublicKey
	copy(k[:], x)
	k[31] |= y[0] << 7
	return k
}

// decompress mirrors ecc_25519_load_packed_legacy, including x values of p or more.
func decompress(k PublicKey) (*edwards25519.Point, error) {
	// SetBytes ignores the top bit and reduces, as libuecc does.
	x, err := new(field.Element).SetBytes(k[:])
	if err != nil {
		return nil, errPublicKey
	}
	x2 := new(field.Element).Square(x)
	one := new(field.Element).One()
	num := new(field.Element).Subtract(one, new(field.Element).Mult32(x2, 486664))
	den := new(field.Element).Subtract(one, new(field.Element).Mult32(x2, 486660))
	// SqrtRatio returns the even root, the top bit selects the parity.
	y, square := new(field.Element).SqrtRatio(num, den)
	if square != 1 {
		return nil, errPublicKey
	}
	y.Select(new(field.Element).Negate(y), y, int(k[31]>>7))

	enc := y.Bytes()
	enc[31] |= byte(new(field.Element).Multiply(x, legacyToEd25519).IsNegative()) << 7
	p, err := new(edwards25519.Point).SetBytes(enc)
	if err != nil {
		return nil, errPublicKey
	}
	return p, nil
}

// loadPublic applies ecdsa_is_valid_pubkey: not the identity and of order q.
func loadPublic(k PublicKey) (*edwards25519.Point, error) {
	p, err := decompress(k)
	if err != nil {
		return nil, err
	}
	identity := edwards25519.NewIdentityPoint()
	if p.Equal(identity) == 1 {
		return nil, errPublicKey
	}
	// q is not representable as a scalar, so compute [q-1]P + P.
	minusOne := new(edwards25519.Scalar).Negate(scalarFrom([]byte{1}))
	qp := new(edwards25519.Point).ScalarMult(minusOne, p)
	if qp.Add(qp, p).Equal(identity) != 1 {
		return nil, errPublicKey
	}
	return p, nil
}

// scalarFrom reduces a little endian integer of up to 64 bytes modulo q.
func scalarFrom(b []byte) *edwards25519.Scalar {
	var wide [64]byte
	defer clear(wide[:])
	copy(wide[:], b)
	s, err := new(edwards25519.Scalar).SetUniformBytes(wide[:])
	if err != nil {
		panic(err) // only for a wrong length, which is fixed here
	}
	return s
}

func isZero(s *edwards25519.Scalar) bool { return s.Equal(edwards25519.NewScalar()) == 1 }

// Valid reports whether routers accept signatures of this key at all.
func (p PublicKey) Valid() bool {
	_, err := loadPublic(p)
	return err == nil
}
