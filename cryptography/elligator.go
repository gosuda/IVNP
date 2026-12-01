package cryptography

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
)

var ErrElligator = errors.New("cryptx: invalid Elligator2 point")

// EncodeElligator2 maps an eligible 32-byte X25519 public key to a uniform 32-byte
// I2P Elligator2 representative. Roughly 50% of X25519 keys are ineligible; callers
// must generate a new ephemeral key if encoding fails (ok=false).
func EncodeElligator2(dst, public []byte, random io.Reader) (bool, error) {
	if len(dst) < 32 || len(public) != 32 {
		return false, ErrElligator
	}

	x := fieldLoad(public)
	canonical := fieldRawLessMask(x, fieldP)
	valid := canonical &^ x.zeroMask() &^ x.equalMask(fieldNegA)
	if valid != ^uint64(0) {
		return false, ErrElligator
	}

	// Both representatives share s = sqrt(1 / (2*x*(-x - A))):
	// r0 = x*s satisfies r0^2 = x / (2*(-x - A)), and r1 = (-x - A)*s = 1 / (2*r0).
	// Check eligibility first to avoid consuming random bytes when ineligible.
	xA := x.add(fieldA).neg()
	s, square := fieldInvSqrt(x.mul(xA.add(xA)))
	if square != ^uint64(0) {
		return false, nil
	}

	entropy, err := readRandomByte(random)
	if err != nil {
		return false, err
	}

	r := fieldSelect(xA, x, 0-uint64(entropy&1)).mul(s)
	r = fieldSelect(r.neg(), r, ^r.lessOrEqualMask(fieldHalf))

	var encoded [32]byte
	r.store(encoded[:])
	// The two unused high bits add entropy without altering the decoded curve point.
	encoded[31] |= entropy & 0xc0
	copy(dst[:32], encoded[:])
	return true, nil
}

// DecodeElligator2 decodes an Elligator2 representative back to an X25519 public key.
func DecodeElligator2(dst, encoded []byte) error {
	if len(dst) < 32 || len(encoded) != 32 {
		return ErrElligator
	}

	var representative [32]byte
	copy(representative[:], encoded)
	representative[31] &= 0x3f
	r := fieldLoad(representative[:])
	valid := r.lessOrEqualMask(fieldHalf)

	// With d = 1 + 2*r^2 and v = -A/d, the curve test value is t = N/d^3 where
	// N = A*(A^2*2*r^2 - d^2). Letting g = N*d and w = g*d^2 = N*d^3 lets a single
	// pow22523 produce X = g^((p-1)/2) * d^(p-2) = chi(t) * d^(-1):
	//   d*X ==  1  => t is a square     => x = v = -A*X
	//   d*X == -1  => t is a non-square => x = -v - A = -A*X - A
	r2 := r.square()
	twoR2 := r2.add(r2)
	d := fieldOne.add(twoR2)
	d2 := d.square()
	n := fieldA.mul(fieldA2.mul(twoR2).sub(d2))
	nd2 := n.mul(d2)
	w := nd2.mul(d)
	y4 := w.pow22523().squareN(2)
	xInv := y4.mul(nd2).mul(w)
	isSquare := d.mul(xInv).equalMask(fieldOne)
	u := fieldNegA.mul(xInv)
	x := fieldSelect(u, u.sub(fieldA), isSquare)

	if valid != ^uint64(0) {
		return ErrElligator
	}
	var canonical [32]byte
	x.store(canonical[:])
	copy(dst[:32], canonical[:])
	return nil
}

// GenerateElligator2X25519Raw generates an ephemeral X25519 keypair whose public key
// can be encoded with Elligator2, keeping all intermediates on the stack and wiping
// failed candidate scalars immediately.
func GenerateElligator2X25519Raw(random io.Reader) (priv, pub, rep [32]byte, err error) {
	for range 128 {
		if err = readRandom32(random, &priv); err != nil {
			clear(priv[:])
			clear(pub[:])
			clear(rep[:])
			return [32]byte{}, [32]byte{}, [32]byte{}, err
		}
		x25519ScalarBaseMult(&pub, &priv)
		ok, encodeErr := EncodeElligator2(rep[:], pub[:], random)
		if encodeErr != nil {
			clear(priv[:])
			clear(pub[:])
			clear(rep[:])
			return [32]byte{}, [32]byte{}, [32]byte{}, encodeErr
		}
		if ok {
			return priv, pub, rep, nil
		}
		clear(priv[:])
	}
	clear(priv[:])
	clear(pub[:])
	clear(rep[:])
	return [32]byte{}, [32]byte{}, [32]byte{}, ErrElligator
}

// GenerateElligator2X25519 generates an ephemeral X25519 key whose public key can be
// encoded with Elligator2, retrying until an eligible key is found (up to 128 attempts).
func GenerateElligator2X25519(random io.Reader) (*ecdh.PrivateKey, [32]byte, error) {
	priv, _, rep, err := GenerateElligator2X25519Raw(random)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer clear(priv[:])
	private, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return nil, [32]byte{}, err
	}
	return private, rep, nil
}

func readRandomByte(random io.Reader) (byte, error) {
	if random == nil || random == rand.Reader {
		var buffer [1]byte
		if _, err := rand.Read(buffer[:]); err != nil {
			return 0, err
		}
		return buffer[0], nil
	}
	if reader, ok := random.(interface{ ReadByte() (byte, error) }); ok {
		return reader.ReadByte()
	}
	var buffer [1]byte
	if _, err := io.ReadFull(random, buffer[:]); err != nil {
		return 0, err
	}
	return buffer[0], nil
}

func readRandom32(random io.Reader, dst *[32]byte) error {
	if random == nil || random == rand.Reader {
		_, err := rand.Read(dst[:])
		return err
	}
	var tmp [32]byte
	if _, err := io.ReadFull(random, tmp[:]); err != nil {
		clear(tmp[:])
		return err
	}
	*dst = tmp
	clear(tmp[:])
	return nil
}
