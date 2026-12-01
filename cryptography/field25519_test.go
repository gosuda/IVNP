package cryptography

import (
	"math/big"
	"testing"
)

func TestField25519ArithmeticAgainstOracle(t *testing.T) {
	modulus := new(big.Int).Lsh(big.NewInt(1), 255)
	modulus.Sub(modulus, big.NewInt(19))
	values := []field25519{
		{}, fieldOne, fieldTwo, fieldA, fieldHalf, fieldHalf.add(fieldOne).canonical(),
		fieldP.sub(fieldOne).canonical(), fieldP.sub(fieldTwo).canonical(),
		fieldSqrtM1, fieldNegA,
	}
	state := uint64(0x6a09e667f3bcc909)
	nextLimb := func() uint64 {
		state ^= state << 7
		state ^= state >> 9
		state ^= state << 8
		return state & fieldMask51
	}
	for range 64 {
		value := field25519{
			l0: nextLimb(),
			l1: nextLimb(),
			l2: nextLimb(),
			l3: nextLimb(),
			l4: nextLimb(),
		}
		values = append(values, value.canonical())
	}

	a24 := big.NewInt(121665)
	for _, x := range values {
		for _, y := range values {
			assertFieldOracle(t, x.add(y), new(big.Int).Add(fieldBig(x), fieldBig(y)), modulus)
			assertFieldOracle(t, x.sub(y), new(big.Int).Sub(fieldBig(x), fieldBig(y)), modulus)
			assertFieldOracle(t, x.mul(y), new(big.Int).Mul(fieldBig(x), fieldBig(y)), modulus)

			// Exercise unsaturated add/sub outputs directly into mul/square/mulA24.
			sum := x.add(y)
			diff := x.sub(y)
			wantSum := new(big.Int).Add(fieldBig(x), fieldBig(y))
			wantDiff := new(big.Int).Sub(fieldBig(x), fieldBig(y))
			assertFieldOracle(t, sum.mul(diff), new(big.Int).Mul(wantSum, wantDiff), modulus)
			assertFieldOracle(t, diff.square(), new(big.Int).Mul(wantDiff, wantDiff), modulus)
			assertFieldOracle(t, diff.mulA24(), new(big.Int).Mul(wantDiff, a24), modulus)
		}
		assertFieldOracle(t, x.square(), new(big.Int).Mul(fieldBig(x), fieldBig(x)), modulus)
		assertFieldOracle(t, x.neg(), new(big.Int).Neg(fieldBig(x)), modulus)
		assertFieldOracle(t, x.mulA24(), new(big.Int).Mul(fieldBig(x), a24), modulus)
		if x.zeroMask() == 0 {
			inverse := new(big.Int).ModInverse(fieldBig(x), modulus)
			assertFieldOracle(t, x.invert(), inverse, modulus)
			if x.mul(x.invert()).equalMask(fieldOne) != ^uint64(0) {
				t.Fatalf("inverse product for %x is not one", fieldBytes(x))
			}
		}
	}
}

func TestField25519SerializationAndMasks(t *testing.T) {
	for _, value := range []field25519{fieldOne, fieldHalf, fieldP.sub(fieldOne).canonical()} {
		encoded := fieldBytes(value)
		if got := fieldLoad(encoded); got != value {
			t.Fatalf("fieldLoad(fieldStore(%x)) = %#v, want %#v", encoded, got, value)
		}
		if fieldRawLessMask(value, fieldP) != ^uint64(0) || value.equalMask(value) != ^uint64(0) {
			t.Fatalf("canonical masks failed for %#v", value)
		}
	}
	if fieldRawLessMask(fieldP, fieldP) != 0 || fieldP.lessMask(fieldP) != 0 || fieldP.sub(fieldOne).lessMask(fieldP.sub(fieldOne)) != 0 {
		t.Fatal("comparison equality mask is not zero")
	}
	// Non-canonical inputs >= p (including bit 255 set) must fail raw < p check.
	for _, raw := range [][32]byte{
		{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		{0: 0, 31: 0x80},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	} {
		if fieldRawLessMask(fieldLoad(raw[:]), fieldP) != 0 {
			t.Fatalf("non-canonical %x passed raw < p check", raw)
		}
	}
	// Verify fieldSqrtM1^2 == -1 mod p.
	if fieldSqrtM1.square().equalMask(fieldNegOne) != ^uint64(0) {
		t.Fatal("fieldSqrtM1^2 != -1")
	}
}

func assertFieldOracle(t *testing.T, got field25519, want, modulus *big.Int) {
	t.Helper()
	want = new(big.Int).Mod(want, modulus)
	if want.Sign() < 0 {
		want.Add(want, modulus)
	}
	if gotBig := fieldBig(got); gotBig.Cmp(want) != 0 {
		t.Fatalf("field result = %x, want %064x", fieldBytes(got), want)
	}
	if fieldRawLessMask(got.canonical(), fieldP) != ^uint64(0) {
		t.Fatalf("canonical field result is out of range: %x", fieldBytes(got))
	}
}

func fieldBig(value field25519) *big.Int {
	var encoded [32]byte
	value.store(encoded[:])
	for left, right := 0, len(encoded)-1; left < right; left, right = left+1, right-1 {
		encoded[left], encoded[right] = encoded[right], encoded[left]
	}
	return new(big.Int).SetBytes(encoded[:])
}
