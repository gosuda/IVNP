package cryptography

import (
	"encoding/binary"
	"math/bits"
)

// field25519 represents an element in GF(2^255-19) in unsaturated radix-2^51
// little-endian limbs.
type field25519 struct {
	l0, l1, l2, l3, l4 uint64
}

const (
	fieldMask51 uint64 = (1 << 51) - 1
	fieldTwoP0  uint64 = 2 * ((1 << 51) - 19)
	fieldTwoP   uint64 = 2 * fieldMask51
)

var (
	fieldP      = field25519{0x7ffffffffffed, 0x7ffffffffffff, 0x7ffffffffffff, 0x7ffffffffffff, 0x7ffffffffffff}
	fieldA      = field25519{l0: 486662}
	fieldA2     = field25519{l0: 486662 * 486662}
	fieldNegA   = field25519{0x7fffffff892e7, 0x7ffffffffffff, 0x7ffffffffffff, 0x7ffffffffffff, 0x7ffffffffffff}
	fieldHalf   = field25519{0x7fffffffffff6, 0x7ffffffffffff, 0x7ffffffffffff, 0x7ffffffffffff, 0x3ffffffffffff}
	fieldOne    = field25519{l0: 1}
	fieldNegOne = field25519{0x7ffffffffffec, 0x7ffffffffffff, 0x7ffffffffffff, 0x7ffffffffffff, 0x7ffffffffffff}
	fieldTwo    = field25519{l0: 2}
	fieldSqrtM1 = field25519{0x61b274a0ea0b0, 0xd5a5fc8f189d, 0x7ef5e9cbd0c60, 0x78595a6804c9e, 0x2b8324804fc1d}
)

// fieldLoad unpacks 32 little-endian bytes into radix-2^51 limbs without
// masking bit 255, so callers can check canonical encoding (< p) via
// fieldRawLessMask before reducing.
func fieldLoad(in []byte) field25519 {
	_ = in[31] // One length check eliminates bounds checks for every load below.
	w0 := binary.LittleEndian.Uint64(in[0:8])
	w1 := binary.LittleEndian.Uint64(in[8:16])
	w2 := binary.LittleEndian.Uint64(in[16:24])
	w3 := binary.LittleEndian.Uint64(in[24:32])
	return field25519{
		l0: w0 & fieldMask51,
		l1: ((w0 >> 51) | (w1 << 13)) & fieldMask51,
		l2: ((w1 >> 38) | (w2 << 26)) & fieldMask51,
		l3: ((w2 >> 25) | (w3 << 39)) & fieldMask51,
		l4: w3 >> 12,
	}
}

func (z field25519) store(out []byte) {
	_ = out[31] // One length check eliminates bounds checks for every store below.
	z = z.canonical()
	w0 := z.l0 | (z.l1 << 51)
	w1 := (z.l1 >> 13) | (z.l2 << 38)
	w2 := (z.l2 >> 26) | (z.l3 << 25)
	w3 := (z.l3 >> 39) | (z.l4 << 12)
	binary.LittleEndian.PutUint64(out[0:8], w0)
	binary.LittleEndian.PutUint64(out[8:16], w1)
	binary.LittleEndian.PutUint64(out[16:24], w2)
	binary.LittleEndian.PutUint64(out[24:32], w3)
}

func fieldNonzeroMask(x uint64) uint64 { return 0 - ((x | (0 - x)) >> 63) }
func fieldZeroMask(x uint64) uint64    { return ^fieldNonzeroMask(x) }

func fieldRawEqualMask(z, x field25519) uint64 {
	return fieldZeroMask((z.l0 ^ x.l0) | (z.l1 ^ x.l1) | (z.l2 ^ x.l2) | (z.l3 ^ x.l3) | (z.l4 ^ x.l4))
}

// fieldRawLessMask compares two non-negative positional radix-2^51 integers
// without modular reduction. Callers must ensure l0..l3 < 2^51 and l4 < 2^52.
func fieldRawLessMask(z, x field25519) uint64 {
	d := z.l0 - x.l0
	borrow := d >> 63
	d = z.l1 - x.l1 - borrow
	borrow = d >> 63
	d = z.l2 - x.l2 - borrow
	borrow = d >> 63
	d = z.l3 - x.l3 - borrow
	borrow = d >> 63
	d = z.l4 - x.l4 - borrow
	borrow = d >> 63
	return 0 - borrow
}

func (z field25519) equalMask(x field25519) uint64 {
	return fieldRawEqualMask(z.canonical(), x.canonical())
}

func (z field25519) zeroMask() uint64 {
	zc := z.canonical()
	return fieldZeroMask(zc.l0 | zc.l1 | zc.l2 | zc.l3 | zc.l4)
}

func (z field25519) lessMask(x field25519) uint64 {
	return fieldRawLessMask(z.canonical(), x.canonical())
}

func (z field25519) lessOrEqualMask(x field25519) uint64 {
	zc := z.canonical()
	xc := x.canonical()
	return fieldRawLessMask(zc, xc) | fieldRawEqualMask(zc, xc)
}

func fieldSelect(a, b field25519, mask uint64) field25519 {
	return field25519{
		l0: (a.l0 & mask) | (b.l0 &^ mask),
		l1: (a.l1 & mask) | (b.l1 &^ mask),
		l2: (a.l2 & mask) | (b.l2 &^ mask),
		l3: (a.l3 & mask) | (b.l3 &^ mask),
		l4: (a.l4 & mask) | (b.l4 &^ mask),
	}
}

func mul19(v uint64) uint64 {
	return v + (v+v<<3)<<1
}

func (z field25519) carryPropagate() field25519 {
	c0 := z.l0 >> 51
	c1 := z.l1 >> 51
	c2 := z.l2 >> 51
	c3 := z.l3 >> 51
	c4 := z.l4 >> 51
	return field25519{
		l0: (z.l0 & fieldMask51) + mul19(c4),
		l1: (z.l1 & fieldMask51) + c0,
		l2: (z.l2 & fieldMask51) + c1,
		l3: (z.l3 & fieldMask51) + c2,
		l4: (z.l4 & fieldMask51) + c3,
	}
}

// canonical reduces any unsaturated field25519 into [0, p-1] in constant time.
func (z field25519) canonical() field25519 {
	// Two parallel carry passes guarantee l0 <= 2^51+18, l1..l4 <= 2^51, hence V < 2p.
	z = z.carryPropagate().carryPropagate()

	// q = floor((V + 19) / 2^255) is 1 iff p <= V < 2p, else 0.
	q := (z.l0 + 19) >> 51
	q = (z.l1 + q) >> 51
	q = (z.l2 + q) >> 51
	q = (z.l3 + q) >> 51
	q = (z.l4 + q) >> 51

	z.l0 += 19 * q
	z.l1 += z.l0 >> 51
	z.l0 &= fieldMask51
	z.l2 += z.l1 >> 51
	z.l1 &= fieldMask51
	z.l3 += z.l2 >> 51
	z.l2 &= fieldMask51
	z.l4 += z.l3 >> 51
	z.l3 &= fieldMask51
	z.l4 &= fieldMask51
	return z
}

func (z field25519) add(x field25519) field25519 {
	return field25519{
		l0: z.l0 + x.l0,
		l1: z.l1 + x.l1,
		l2: z.l2 + x.l2,
		l3: z.l3 + x.l3,
		l4: z.l4 + x.l4,
	}
}

// sub computes z - x (mod p) without carry propagation by biasing with 2*p.
// Callers must ensure x's limbs are below 2*p_i (satisfied by any reduced value).
func (z field25519) sub(x field25519) field25519 {
	return field25519{
		l0: (z.l0 + fieldTwoP0) - x.l0,
		l1: (z.l1 + fieldTwoP) - x.l1,
		l2: (z.l2 + fieldTwoP) - x.l2,
		l3: (z.l3 + fieldTwoP) - x.l3,
		l4: (z.l4 + fieldTwoP) - x.l4,
	}
}

func (z field25519) neg() field25519 {
	z = z.carryPropagate()
	return field25519{
		l0: fieldTwoP0 - z.l0,
		l1: fieldTwoP - z.l1,
		l2: fieldTwoP - z.l2,
		l3: fieldTwoP - z.l3,
		l4: fieldTwoP - z.l4,
	}
}

// feMul multiplies two 5x51-bit elements via scalar register arguments/returns
// so Go's SSA compiler never creates a stack-allocated 5-field struct frame.
func feMul(z0, z1, z2, z3, z4, x0, x1, x2, x3, x4 uint64) (r0, r1, r2, r3, r4 uint64) {
	x1_19 := mul19(x1)
	x2_19 := mul19(x2)
	x3_19 := mul19(x3)
	x4_19 := mul19(x4)

	h0, l0 := bits.Mul64(z0, x0)
	mh, ml := bits.Mul64(z1, x4_19)
	l0, c := bits.Add64(l0, ml, 0)
	h0, _ = bits.Add64(h0, mh, c)
	mh, ml = bits.Mul64(z2, x3_19)
	l0, c = bits.Add64(l0, ml, 0)
	h0, _ = bits.Add64(h0, mh, c)
	mh, ml = bits.Mul64(z3, x2_19)
	l0, c = bits.Add64(l0, ml, 0)
	h0, _ = bits.Add64(h0, mh, c)
	mh, ml = bits.Mul64(z4, x1_19)
	l0, c = bits.Add64(l0, ml, 0)
	h0, _ = bits.Add64(h0, mh, c)

	h1, l1 := bits.Mul64(z0, x1)
	mh, ml = bits.Mul64(z1, x0)
	l1, c = bits.Add64(l1, ml, 0)
	h1, _ = bits.Add64(h1, mh, c)
	mh, ml = bits.Mul64(z2, x4_19)
	l1, c = bits.Add64(l1, ml, 0)
	h1, _ = bits.Add64(h1, mh, c)
	mh, ml = bits.Mul64(z3, x3_19)
	l1, c = bits.Add64(l1, ml, 0)
	h1, _ = bits.Add64(h1, mh, c)
	mh, ml = bits.Mul64(z4, x2_19)
	l1, c = bits.Add64(l1, ml, 0)
	h1, _ = bits.Add64(h1, mh, c)

	h2, l2 := bits.Mul64(z0, x2)
	mh, ml = bits.Mul64(z1, x1)
	l2, c = bits.Add64(l2, ml, 0)
	h2, _ = bits.Add64(h2, mh, c)
	mh, ml = bits.Mul64(z2, x0)
	l2, c = bits.Add64(l2, ml, 0)
	h2, _ = bits.Add64(h2, mh, c)
	mh, ml = bits.Mul64(z3, x4_19)
	l2, c = bits.Add64(l2, ml, 0)
	h2, _ = bits.Add64(h2, mh, c)
	mh, ml = bits.Mul64(z4, x3_19)
	l2, c = bits.Add64(l2, ml, 0)
	h2, _ = bits.Add64(h2, mh, c)

	h3, l3 := bits.Mul64(z0, x3)
	mh, ml = bits.Mul64(z1, x2)
	l3, c = bits.Add64(l3, ml, 0)
	h3, _ = bits.Add64(h3, mh, c)
	mh, ml = bits.Mul64(z2, x1)
	l3, c = bits.Add64(l3, ml, 0)
	h3, _ = bits.Add64(h3, mh, c)
	mh, ml = bits.Mul64(z3, x0)
	l3, c = bits.Add64(l3, ml, 0)
	h3, _ = bits.Add64(h3, mh, c)
	mh, ml = bits.Mul64(z4, x4_19)
	l3, c = bits.Add64(l3, ml, 0)
	h3, _ = bits.Add64(h3, mh, c)

	h4, l4 := bits.Mul64(z0, x4)
	mh, ml = bits.Mul64(z1, x3)
	l4, c = bits.Add64(l4, ml, 0)
	h4, _ = bits.Add64(h4, mh, c)
	mh, ml = bits.Mul64(z2, x2)
	l4, c = bits.Add64(l4, ml, 0)
	h4, _ = bits.Add64(h4, mh, c)
	mh, ml = bits.Mul64(z3, x1)
	l4, c = bits.Add64(l4, ml, 0)
	h4, _ = bits.Add64(h4, mh, c)
	mh, ml = bits.Mul64(z4, x0)
	l4, c = bits.Add64(l4, ml, 0)
	h4, _ = bits.Add64(h4, mh, c)

	c0 := (h0 << 13) | (l0 >> 51)
	c1 := (h1 << 13) | (l1 >> 51)
	c2 := (h2 << 13) | (l2 >> 51)
	c3 := (h3 << 13) | (l3 >> 51)
	c4 := (h4 << 13) | (l4 >> 51)

	rr0 := (l0 & fieldMask51) + mul19(c4)
	rr1 := (l1 & fieldMask51) + c0
	rr2 := (l2 & fieldMask51) + c1
	rr3 := (l3 & fieldMask51) + c2
	rr4 := (l4 & fieldMask51) + c3

	r0 = (rr0 & fieldMask51) + mul19(rr4>>51)
	r1 = (rr1 & fieldMask51) + (rr0 >> 51)
	r2 = (rr2 & fieldMask51) + (rr1 >> 51)
	r3 = (rr3 & fieldMask51) + (rr2 >> 51)
	r4 = (rr4 & fieldMask51) + (rr3 >> 51)
	return r0, r1, r2, r3, r4
}

func feSquare(z0, z1, z2, z3, z4 uint64) (r0, r1, r2, r3, r4 uint64) {
	z0_2 := z0 * 2
	z1_2 := z1 * 2
	z1_38 := mul19(z1_2)
	z2_38 := mul19(z2 * 2)
	z3_19 := mul19(z3)
	z3_38 := z3_19 * 2
	z4_19 := mul19(z4)

	h0, l0 := bits.Mul64(z0, z0)
	mh, ml := bits.Mul64(z1_38, z4)
	l0, c := bits.Add64(l0, ml, 0)
	h0, _ = bits.Add64(h0, mh, c)
	mh, ml = bits.Mul64(z2_38, z3)
	l0, c = bits.Add64(l0, ml, 0)
	h0, _ = bits.Add64(h0, mh, c)

	h1, l1 := bits.Mul64(z0_2, z1)
	mh, ml = bits.Mul64(z3_19, z3)
	l1, c = bits.Add64(l1, ml, 0)
	h1, _ = bits.Add64(h1, mh, c)
	mh, ml = bits.Mul64(z2_38, z4)
	l1, c = bits.Add64(l1, ml, 0)
	h1, _ = bits.Add64(h1, mh, c)

	h2, l2 := bits.Mul64(z0_2, z2)
	mh, ml = bits.Mul64(z1, z1)
	l2, c = bits.Add64(l2, ml, 0)
	h2, _ = bits.Add64(h2, mh, c)
	mh, ml = bits.Mul64(z3_38, z4)
	l2, c = bits.Add64(l2, ml, 0)
	h2, _ = bits.Add64(h2, mh, c)

	h3, l3 := bits.Mul64(z0_2, z3)
	mh, ml = bits.Mul64(z1_2, z2)
	l3, c = bits.Add64(l3, ml, 0)
	h3, _ = bits.Add64(h3, mh, c)
	mh, ml = bits.Mul64(z4_19, z4)
	l3, c = bits.Add64(l3, ml, 0)
	h3, _ = bits.Add64(h3, mh, c)

	h4, l4 := bits.Mul64(z0_2, z4)
	mh, ml = bits.Mul64(z1_2, z3)
	l4, c = bits.Add64(l4, ml, 0)
	h4, _ = bits.Add64(h4, mh, c)
	mh, ml = bits.Mul64(z2, z2)
	l4, c = bits.Add64(l4, ml, 0)
	h4, _ = bits.Add64(h4, mh, c)

	c0 := (h0 << 13) | (l0 >> 51)
	c1 := (h1 << 13) | (l1 >> 51)
	c2 := (h2 << 13) | (l2 >> 51)
	c3 := (h3 << 13) | (l3 >> 51)
	c4 := (h4 << 13) | (l4 >> 51)

	rr0 := (l0 & fieldMask51) + mul19(c4)
	rr1 := (l1 & fieldMask51) + c0
	rr2 := (l2 & fieldMask51) + c1
	rr3 := (l3 & fieldMask51) + c2
	rr4 := (l4 & fieldMask51) + c3

	r0 = (rr0 & fieldMask51) + mul19(rr4>>51)
	r1 = (rr1 & fieldMask51) + (rr0 >> 51)
	r2 = (rr2 & fieldMask51) + (rr1 >> 51)
	r3 = (rr3 & fieldMask51) + (rr2 >> 51)
	r4 = (rr4 & fieldMask51) + (rr3 >> 51)
	return r0, r1, r2, r3, r4
}

func feSquareN(z0, z1, z2, z3, z4 uint64, n int) (uint64, uint64, uint64, uint64, uint64) {
	for range n {
		z0_2 := z0 * 2
		z1_2 := z1 * 2
		z1_38 := mul19(z1_2)
		z2_38 := mul19(z2 * 2)
		z3_19 := mul19(z3)
		z3_38 := z3_19 * 2
		z4_19 := mul19(z4)

		h0, l0 := bits.Mul64(z0, z0)
		mh, ml := bits.Mul64(z1_38, z4)
		l0, c := bits.Add64(l0, ml, 0)
		h0, _ = bits.Add64(h0, mh, c)
		mh, ml = bits.Mul64(z2_38, z3)
		l0, c = bits.Add64(l0, ml, 0)
		h0, _ = bits.Add64(h0, mh, c)

		h1, l1 := bits.Mul64(z0_2, z1)
		mh, ml = bits.Mul64(z3_19, z3)
		l1, c = bits.Add64(l1, ml, 0)
		h1, _ = bits.Add64(h1, mh, c)
		mh, ml = bits.Mul64(z2_38, z4)
		l1, c = bits.Add64(l1, ml, 0)
		h1, _ = bits.Add64(h1, mh, c)

		h2, l2 := bits.Mul64(z0_2, z2)
		mh, ml = bits.Mul64(z1, z1)
		l2, c = bits.Add64(l2, ml, 0)
		h2, _ = bits.Add64(h2, mh, c)
		mh, ml = bits.Mul64(z3_38, z4)
		l2, c = bits.Add64(l2, ml, 0)
		h2, _ = bits.Add64(h2, mh, c)

		h3, l3 := bits.Mul64(z0_2, z3)
		mh, ml = bits.Mul64(z1_2, z2)
		l3, c = bits.Add64(l3, ml, 0)
		h3, _ = bits.Add64(h3, mh, c)
		mh, ml = bits.Mul64(z4_19, z4)
		l3, c = bits.Add64(l3, ml, 0)
		h3, _ = bits.Add64(h3, mh, c)

		h4, l4 := bits.Mul64(z0_2, z4)
		mh, ml = bits.Mul64(z1_2, z3)
		l4, c = bits.Add64(l4, ml, 0)
		h4, _ = bits.Add64(h4, mh, c)
		mh, ml = bits.Mul64(z2, z2)
		l4, c = bits.Add64(l4, ml, 0)
		h4, _ = bits.Add64(h4, mh, c)

		c0 := (h0 << 13) | (l0 >> 51)
		c1 := (h1 << 13) | (l1 >> 51)
		c2 := (h2 << 13) | (l2 >> 51)
		c3 := (h3 << 13) | (l3 >> 51)
		c4 := (h4 << 13) | (l4 >> 51)

		rr0 := (l0 & fieldMask51) + mul19(c4)
		rr1 := (l1 & fieldMask51) + c0
		rr2 := (l2 & fieldMask51) + c1
		rr3 := (l3 & fieldMask51) + c2
		rr4 := (l4 & fieldMask51) + c3

		z0 = (rr0 & fieldMask51) + mul19(rr4>>51)
		z1 = (rr1 & fieldMask51) + (rr0 >> 51)
		z2 = (rr2 & fieldMask51) + (rr1 >> 51)
		z3 = (rr3 & fieldMask51) + (rr2 >> 51)
		z4 = (rr4 & fieldMask51) + (rr3 >> 51)
	}
	return z0, z1, z2, z3, z4
}

func feMulA24(z0, z1, z2, z3, z4 uint64) (r0, r1, r2, r3, r4 uint64) {
	const a24 = 121665
	h0, l0 := bits.Mul64(z0, a24)
	h1, l1 := bits.Mul64(z1, a24)
	h2, l2 := bits.Mul64(z2, a24)
	h3, l3 := bits.Mul64(z3, a24)
	h4, l4 := bits.Mul64(z4, a24)

	c0 := (h0 << 13) | (l0 >> 51)
	c1 := (h1 << 13) | (l1 >> 51)
	c2 := (h2 << 13) | (l2 >> 51)
	c3 := (h3 << 13) | (l3 >> 51)
	c4 := (h4 << 13) | (l4 >> 51)

	r0 = (l0 & fieldMask51) + mul19(c4)
	r1 = (l1 & fieldMask51) + c0
	r2 = (l2 & fieldMask51) + c1
	r3 = (l3 & fieldMask51) + c2
	r4 = (l4 & fieldMask51) + c3

	r1 += r0 >> 51
	r0 &= fieldMask51
	return r0, r1, r2, r3, r4
}

func (z field25519) mul(x field25519) field25519 {
	r0, r1, r2, r3, r4 := feMul(z.l0, z.l1, z.l2, z.l3, z.l4, x.l0, x.l1, x.l2, x.l3, x.l4)
	return field25519{l0: r0, l1: r1, l2: r2, l3: r3, l4: r4}
}

func (z field25519) square() field25519 {
	r0, r1, r2, r3, r4 := feSquare(z.l0, z.l1, z.l2, z.l3, z.l4)
	return field25519{l0: r0, l1: r1, l2: r2, l3: r3, l4: r4}
}

func (z field25519) squareN(n int) field25519 {
	r0, r1, r2, r3, r4 := feSquareN(z.l0, z.l1, z.l2, z.l3, z.l4, n)
	return field25519{l0: r0, l1: r1, l2: r2, l3: r3, l4: r4}
}

func (z field25519) mulA24() field25519 {
	r0, r1, r2, r3, r4 := feMulA24(z.l0, z.l1, z.l2, z.l3, z.l4)
	return field25519{l0: r0, l1: r1, l2: r2, l3: r3, l4: r4}
}

var fieldBasepoint = [32]byte{9}

func (z field25519) pow250(z11 *field25519) field25519 {
	z2 := z.square()
	z9 := z2.squareN(2).mul(z)
	*z11 = z9.mul(z2)
	z2_5_0 := z11.square().mul(z9)
	z2_10_0 := z2_5_0.squareN(5).mul(z2_5_0)
	z2_20_0 := z2_10_0.squareN(10).mul(z2_10_0)
	z2_40_0 := z2_20_0.squareN(20).mul(z2_20_0)
	z2_50_0 := z2_40_0.squareN(10).mul(z2_10_0)
	z2_100_0 := z2_50_0.squareN(50).mul(z2_50_0)
	z2_200_0 := z2_100_0.squareN(100).mul(z2_100_0)
	return z2_200_0.squareN(50).mul(z2_50_0)
}

func (z field25519) invert() field25519 {
	var z11 field25519
	return z.pow250(&z11).squareN(5).mul(z11)
}

func (z field25519) pow22523() field25519 {
	var z11 field25519
	return z.pow250(&z11).squareN(2).mul(z)
}

func x25519ScalarMult(dst, scalar, point *[32]byte) {
	var e, uBytes [32]byte
	copy(e[:], scalar[:])
	e[0] &= 248
	e[31] &= 127
	e[31] |= 64
	copy(uBytes[:], point[:])
	uBytes[31] &= 0x7f

	x1 := fieldLoad(uBytes[:])
	x1_0, x1_1, x1_2, x1_3, x1_4 := x1.l0, x1.l1, x1.l2, x1.l3, x1.l4
	x2_0, x2_1, x2_2, x2_3, x2_4 := uint64(1), uint64(0), uint64(0), uint64(0), uint64(0)
	z2_0, z2_1, z2_2, z2_3, z2_4 := uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)
	x3_0, x3_1, x3_2, x3_3, x3_4 := x1_0, x1_1, x1_2, x1_3, x1_4
	z3_0, z3_1, z3_2, z3_3, z3_4 := uint64(1), uint64(0), uint64(0), uint64(0), uint64(0)
	var swap uint64

	for t := 254; t >= 0; t-- {
		kt := uint64((e[t>>3] >> uint(t&7)) & 1)
		swap ^= kt
		mask := 0 - swap
		swap = kt

		sw := mask & (x2_0 ^ x3_0)
		x2_0 ^= sw
		x3_0 ^= sw
		sw = mask & (x2_1 ^ x3_1)
		x2_1 ^= sw
		x3_1 ^= sw
		sw = mask & (x2_2 ^ x3_2)
		x2_2 ^= sw
		x3_2 ^= sw
		sw = mask & (x2_3 ^ x3_3)
		x2_3 ^= sw
		x3_3 ^= sw
		sw = mask & (x2_4 ^ x3_4)
		x2_4 ^= sw
		x3_4 ^= sw

		sw = mask & (z2_0 ^ z3_0)
		z2_0 ^= sw
		z3_0 ^= sw
		sw = mask & (z2_1 ^ z3_1)
		z2_1 ^= sw
		z3_1 ^= sw
		sw = mask & (z2_2 ^ z3_2)
		z2_2 ^= sw
		z3_2 ^= sw
		sw = mask & (z2_3 ^ z3_3)
		z2_3 ^= sw
		z3_3 ^= sw
		sw = mask & (z2_4 ^ z3_4)
		z2_4 ^= sw
		z3_4 ^= sw

		a0, a1, a2, a3, a4 := x2_0+z2_0, x2_1+z2_1, x2_2+z2_2, x2_3+z2_3, x2_4+z2_4
		aa0, aa1, aa2, aa3, aa4 := feSquare(a0, a1, a2, a3, a4)
		b0, b1, b2, b3, b4 := (x2_0+fieldTwoP0)-z2_0, (x2_1+fieldTwoP)-z2_1, (x2_2+fieldTwoP)-z2_2, (x2_3+fieldTwoP)-z2_3, (x2_4+fieldTwoP)-z2_4
		bb0, bb1, bb2, bb3, bb4 := feSquare(b0, b1, b2, b3, b4)
		e0, e1, e2, e3, e4 := (aa0+fieldTwoP0)-bb0, (aa1+fieldTwoP)-bb1, (aa2+fieldTwoP)-bb2, (aa3+fieldTwoP)-bb3, (aa4+fieldTwoP)-bb4
		c0, c1, c2, c3, c4 := x3_0+z3_0, x3_1+z3_1, x3_2+z3_2, x3_3+z3_3, x3_4+z3_4
		d0, d1, d2, d3, d4 := (x3_0+fieldTwoP0)-z3_0, (x3_1+fieldTwoP)-z3_1, (x3_2+fieldTwoP)-z3_2, (x3_3+fieldTwoP)-z3_3, (x3_4+fieldTwoP)-z3_4
		da0, da1, da2, da3, da4 := feMul(d0, d1, d2, d3, d4, a0, a1, a2, a3, a4)
		cb0, cb1, cb2, cb3, cb4 := feMul(c0, c1, c2, c3, c4, b0, b1, b2, b3, b4)

		x3_0, x3_1, x3_2, x3_3, x3_4 = feSquare(da0+cb0, da1+cb1, da2+cb2, da3+cb3, da4+cb4)
		s0, s1, s2, s3, s4 := feSquare((da0+fieldTwoP0)-cb0, (da1+fieldTwoP)-cb1, (da2+fieldTwoP)-cb2, (da3+fieldTwoP)-cb3, (da4+fieldTwoP)-cb4)
		z3_0, z3_1, z3_2, z3_3, z3_4 = feMul(x1_0, x1_1, x1_2, x1_3, x1_4, s0, s1, s2, s3, s4)

		x2_0, x2_1, x2_2, x2_3, x2_4 = feMul(aa0, aa1, aa2, aa3, aa4, bb0, bb1, bb2, bb3, bb4)
		ea0, ea1, ea2, ea3, ea4 := feMulA24(e0, e1, e2, e3, e4)
		z2_0, z2_1, z2_2, z2_3, z2_4 = feMul(e0, e1, e2, e3, e4, aa0+ea0, aa1+ea1, aa2+ea2, aa3+ea3, aa4+ea4)
	}
	mask := 0 - swap
	x2 := fieldSelect(field25519{x3_0, x3_1, x3_2, x3_3, x3_4}, field25519{x2_0, x2_1, x2_2, x2_3, x2_4}, mask)
	z2 := fieldSelect(field25519{z3_0, z3_1, z3_2, z3_3, z3_4}, field25519{z2_0, z2_1, z2_2, z2_3, z2_4}, mask)
	x2.mul(z2.invert()).store(dst[:])
	clear(e[:])
}

// x25519ScalarBaseMult computes scalar * 9 on Curve25519, avoiding a full
// 5x5 multiplication by the public basepoint u-coordinate 9 on every ladder step.
func x25519ScalarBaseMult(dst, scalar *[32]byte) {
	var e [32]byte
	copy(e[:], scalar[:])
	e[0] &= 248
	e[31] &= 127
	e[31] |= 64

	x2_0, x2_1, x2_2, x2_3, x2_4 := uint64(1), uint64(0), uint64(0), uint64(0), uint64(0)
	z2_0, z2_1, z2_2, z2_3, z2_4 := uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)
	x3_0, x3_1, x3_2, x3_3, x3_4 := uint64(9), uint64(0), uint64(0), uint64(0), uint64(0)
	z3_0, z3_1, z3_2, z3_3, z3_4 := uint64(1), uint64(0), uint64(0), uint64(0), uint64(0)
	var swap uint64

	for t := 254; t >= 0; t-- {
		kt := uint64((e[t>>3] >> uint(t&7)) & 1)
		swap ^= kt
		mask := 0 - swap
		swap = kt

		sw := mask & (x2_0 ^ x3_0)
		x2_0 ^= sw
		x3_0 ^= sw
		sw = mask & (x2_1 ^ x3_1)
		x2_1 ^= sw
		x3_1 ^= sw
		sw = mask & (x2_2 ^ x3_2)
		x2_2 ^= sw
		x3_2 ^= sw
		sw = mask & (x2_3 ^ x3_3)
		x2_3 ^= sw
		x3_3 ^= sw
		sw = mask & (x2_4 ^ x3_4)
		x2_4 ^= sw
		x3_4 ^= sw

		sw = mask & (z2_0 ^ z3_0)
		z2_0 ^= sw
		z3_0 ^= sw
		sw = mask & (z2_1 ^ z3_1)
		z2_1 ^= sw
		z3_1 ^= sw
		sw = mask & (z2_2 ^ z3_2)
		z2_2 ^= sw
		z3_2 ^= sw
		sw = mask & (z2_3 ^ z3_3)
		z2_3 ^= sw
		z3_3 ^= sw
		sw = mask & (z2_4 ^ z3_4)
		z2_4 ^= sw
		z3_4 ^= sw

		a0, a1, a2, a3, a4 := x2_0+z2_0, x2_1+z2_1, x2_2+z2_2, x2_3+z2_3, x2_4+z2_4
		aa0, aa1, aa2, aa3, aa4 := feSquare(a0, a1, a2, a3, a4)
		b0, b1, b2, b3, b4 := (x2_0+fieldTwoP0)-z2_0, (x2_1+fieldTwoP)-z2_1, (x2_2+fieldTwoP)-z2_2, (x2_3+fieldTwoP)-z2_3, (x2_4+fieldTwoP)-z2_4
		bb0, bb1, bb2, bb3, bb4 := feSquare(b0, b1, b2, b3, b4)
		e0, e1, e2, e3, e4 := (aa0+fieldTwoP0)-bb0, (aa1+fieldTwoP)-bb1, (aa2+fieldTwoP)-bb2, (aa3+fieldTwoP)-bb3, (aa4+fieldTwoP)-bb4
		c0, c1, c2, c3, c4 := x3_0+z3_0, x3_1+z3_1, x3_2+z3_2, x3_3+z3_3, x3_4+z3_4
		d0, d1, d2, d3, d4 := (x3_0+fieldTwoP0)-z3_0, (x3_1+fieldTwoP)-z3_1, (x3_2+fieldTwoP)-z3_2, (x3_3+fieldTwoP)-z3_3, (x3_4+fieldTwoP)-z3_4
		da0, da1, da2, da3, da4 := feMul(d0, d1, d2, d3, d4, a0, a1, a2, a3, a4)
		cb0, cb1, cb2, cb3, cb4 := feMul(c0, c1, c2, c3, c4, b0, b1, b2, b3, b4)

		x3_0, x3_1, x3_2, x3_3, x3_4 = feSquare(da0+cb0, da1+cb1, da2+cb2, da3+cb3, da4+cb4)
		s0, s1, s2, s3, s4 := feSquare((da0+fieldTwoP0)-cb0, (da1+fieldTwoP)-cb1, (da2+fieldTwoP)-cb2, (da3+fieldTwoP)-cb3, (da4+fieldTwoP)-cb4)
		// Multiply by basepoint 9 without 128-bit muls: 9*(2^51 + 2^15) < 2^55.
		m0 := s0 + (s0 << 3)
		m1 := s1 + (s1 << 3)
		m2 := s2 + (s2 << 3)
		m3 := s3 + (s3 << 3)
		m4 := s4 + (s4 << 3)
		z3_0 = (m0 & fieldMask51) + mul19(m4>>51)
		z3_1 = (m1 & fieldMask51) + (m0 >> 51)
		z3_2 = (m2 & fieldMask51) + (m1 >> 51)
		z3_3 = (m3 & fieldMask51) + (m2 >> 51)
		z3_4 = (m4 & fieldMask51) + (m3 >> 51)

		x2_0, x2_1, x2_2, x2_3, x2_4 = feMul(aa0, aa1, aa2, aa3, aa4, bb0, bb1, bb2, bb3, bb4)
		ea0, ea1, ea2, ea3, ea4 := feMulA24(e0, e1, e2, e3, e4)
		z2_0, z2_1, z2_2, z2_3, z2_4 = feMul(e0, e1, e2, e3, e4, aa0+ea0, aa1+ea1, aa2+ea2, aa3+ea3, aa4+ea4)
	}
	mask := 0 - swap
	x2 := fieldSelect(field25519{x3_0, x3_1, x3_2, x3_3, x3_4}, field25519{x2_0, x2_1, x2_2, x2_3, x2_4}, mask)
	z2 := fieldSelect(field25519{z3_0, z3_1, z3_2, z3_3, z3_4}, field25519{z2_0, z2_1, z2_2, z2_3, z2_4}, mask)
	x2.mul(z2.invert()).store(dst[:])
	clear(e[:])
}

// fieldInvSqrt computes sqrt(1/m) for nonzero m and returns an all-ones mask if
// 1/m is a quadratic residue.
func fieldInvSqrt(m field25519) (field25519, uint64) {
	m2 := m.square()
	m3 := m2.mul(m)
	m4 := m2.square()
	m7 := m3.mul(m4)
	s := m3.mul(m7.pow22523())
	check := m.mul(s.square()).canonical()
	isOne := fieldRawEqualMask(check, fieldOne)
	isNegOne := fieldRawEqualMask(check, fieldNegOne)
	s = fieldSelect(s.mul(fieldSqrtM1), s, isNegOne)
	return s, isOne | isNegOne
}
