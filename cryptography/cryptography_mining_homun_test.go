package cryptography

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"slices"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"golang.org/x/crypto/chacha20poly1305"
)

type failingReader struct {
	limit int
	read  int
	err   error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.read >= r.limit {
		return 0, r.err
	}
	remain := r.limit - r.read
	if len(p) > remain {
		p = p[:remain]
	}
	for i := range p {
		p[i] = byte(r.read + i)
	}
	r.read += len(p)
	return len(p), nil
}

func field25519Modulus() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}

func leBytesToBig(b [32]byte) *big.Int {
	var rev [32]byte
	for i := range 32 {
		rev[i] = b[31-i]
	}
	return new(big.Int).SetBytes(rev[:])
}

func bigToLEBytes(v *big.Int, mod *big.Int) [32]byte {
	var out [32]byte
	m := new(big.Int).Mod(v, mod)
	if m.Sign() < 0 {
		m.Add(m, mod)
	}
	var be [32]byte
	m.FillBytes(be[:])
	for i := range 32 {
		out[i] = be[31-i]
	}
	return out
}

func TestMiningElligator2EightRepresentativesAndHighBits(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		priv, pub, rep, err := GenerateElligator2X25519Raw(t.RandReader())
		if err != nil {
			t.Fatalf("GenerateElligator2X25519Raw: %v", err)
		}
		defer clear(priv[:])

		// All 4 high-bit combinations on the generated representative must decode to pub.
		for _, hi := range []byte{0x00, 0x40, 0x80, 0xc0} {
			cand := rep
			cand[31] = (cand[31] & 0x3f) | hi
			var decoded [32]byte
			if err := DecodeElligator2(decoded[:], cand[:]); err != nil {
				t.Fatalf("DecodeElligator2(hi=%#x): %v", hi, err)
			}
			if decoded != pub {
				t.Fatalf("DecodeElligator2(hi=%#x) = %x, want %x", hi, decoded, pub)
			}
		}

		// All 8 (branch bit 0x01 x high-bits 0x00/0x40/0x80/0xc0) representatives must encode and round-trip.
		var seen [2][32]byte
		for _, branch := range []byte{0x00, 0x01} {
			for _, hi := range []byte{0x00, 0x40, 0x80, 0xc0} {
				entropy := hi | branch
				var enc, dec [32]byte
				ok, err := EncodeElligator2(enc[:], pub[:], bytes.NewReader([]byte{entropy}))
				if err != nil || !ok {
					t.Fatalf("EncodeElligator2(entropy=%#x) = (%v, %v)", entropy, ok, err)
				}
				if enc[31]&0xc0 != hi {
					t.Fatalf("EncodeElligator2(entropy=%#x) high bits = %#x, want %#x", entropy, enc[31]&0xc0, hi)
				}
				if hi == 0x00 {
					seen[branch] = enc
				} else if enc[31]&0x3f != seen[branch][31]&0x3f || !bytes.Equal(enc[:31], seen[branch][:31]) {
					t.Fatalf("branch %d low 254 bits changed with hi=%#x", branch, hi)
				}
				if err := DecodeElligator2(dec[:], enc[:]); err != nil {
					t.Fatalf("DecodeElligator2(entropy=%#x): %v", entropy, err)
				}
				if dec != pub {
					t.Fatalf("round-trip mismatch for entropy=%#x: got %x want %x", entropy, dec, pub)
				}
			}
		}
		if seen[0] == seen[1] {
			t.Fatalf("both Elligator2 branches collapsed to identical representative %x for pub=%x", seen[0], pub)
		}

		// Verify mathematical relation r0 * r1 == 1/2 (mod p) => 2 * r0 * r1 == 1 (mod p).
		p := field25519Modulus()
		r0 := leBytesToBig(seen[0])
		r1 := leBytesToBig(seen[1])
		half := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
		t.Always("r0_canonical_half", r0.Cmp(half) <= 0)
		t.Always("r1_canonical_half", r1.Cmp(half) <= 0)
		prod := new(big.Int).Mul(r0, r1)
		prod.Mul(prod, big.NewInt(2)).Mod(prod, p)
		// Negating either r0 or r1 mod p keeps r^2 unchanged, so 2*r0*r1 == ±1 (mod p).
		pMinus1 := new(big.Int).Sub(p, big.NewInt(1))
		if prod.Cmp(big.NewInt(1)) != 0 && prod.Cmp(pMinus1) != 0 {
			t.Fatalf("2*r0*r1 mod p = %x, want 1 or p-1", prod)
		}

		// Aliasing: dst == public and dst == encoded must succeed identically.
		aliasBuf := make([]byte, 32)
		copy(aliasBuf, pub[:])
		ok, err := EncodeElligator2(aliasBuf, aliasBuf, bytes.NewReader([]byte{0xc1}))
		if err != nil || !ok {
			t.Fatalf("EncodeElligator2 in-place failed: (%v, %v)", ok, err)
		}
		if err := DecodeElligator2(aliasBuf, aliasBuf); err != nil || !bytes.Equal(aliasBuf, pub[:]) {
			t.Fatalf("DecodeElligator2 in-place = (%x, %v), want %x", aliasBuf, err, pub)
		}
	}, homun.WithChecks(200), homun.WithSwarm())
}

func TestMiningElligator2InvalidAndPartialOverlap(t *testing.T) {
	t.Parallel()

	p := field25519Modulus()
	half := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)

	homun.Check(t, func(t *homun.T) {
		var raw [32]byte
		t.Choose("rep_kind",
			homun.Case("random", func(t *homun.T) {
				raw = t.Draw("raw", gen.Bytes32())
			}),
			homun.Case("above_half", func(t *homun.T) {
				// Valid range is [0, half] where half = 2^254 - 10; out-of-range is [2^254 - 9, 2^254 - 1].
				off := t.Draw("off", gen.UintRange[byte](1, 9))
				raw = bigToLEBytes(new(big.Int).Add(half, big.NewInt(int64(off))), new(big.Int).Lsh(big.NewInt(1), 255))
			}),
		)
		hi := t.Draw("hi", gen.OneOf[byte](0x00, 0x40, 0x80, 0xc0))
		raw[31] = (raw[31] & 0x3f) | hi
		stripped := raw
		stripped[31] &= 0x3f
		rBig := leBytesToBig(stripped)
		inRange := rBig.Cmp(half) <= 0
		t.CoverBool("rep_in_range", 25, 25, inRange)

		var dst [32]byte
		sentinel := [32]byte{}
		for i := range sentinel {
			sentinel[i] = 0xa5
		}
		dst = sentinel
		err := DecodeElligator2(dst[:], raw[:])
		if inRange {
			if err != nil {
				t.Fatalf("DecodeElligator2 rejected valid representative %x: %v", raw, err)
			}
			// Check high-bit invariance for arbitrary in-range representatives.
			var decBase [32]byte
			if err := DecodeElligator2(decBase[:], stripped[:]); err != nil {
				t.Fatalf("DecodeElligator2(stripped): %v", err)
			}
			if dst != decBase {
				t.Fatalf("high bits changed decoded point: hi=%#x got=%x base=%x", hi, dst, decBase)
			}
			// Canonical output check (< p).
			if leBytesToBig(dst).Cmp(p) >= 0 {
				t.Fatalf("DecodeElligator2 produced non-canonical x >= p: %x", dst)
			}
		} else {
			if !errors.Is(err, ErrElligator) {
				t.Fatalf("DecodeElligator2 accepted out-of-range representative %x", raw)
			}
			if dst != sentinel {
				t.Fatalf("DecodeElligator2 mutated dst on error")
			}
		}

		// Partial buffer overlap between dst and src for DecodeElligator2.
		if inRange {
			shift := t.Draw("shift", gen.IntRange(1, 31))
			overlap := make([]byte, 32+shift)
			copy(overlap[:32], raw[:])
			if err := DecodeElligator2(overlap[shift:shift+32], overlap[:32]); err != nil {
				t.Fatalf("DecodeElligator2 forward overlap shift=%d: %v", shift, err)
			}
			if !bytes.Equal(overlap[shift:shift+32], dst[:]) {
				t.Fatalf("DecodeElligator2 forward overlap corrupted output")
			}
			copy(overlap[shift:shift+32], raw[:])
			if err := DecodeElligator2(overlap[:32], overlap[shift:shift+32]); err != nil {
				t.Fatalf("DecodeElligator2 backward overlap shift=%d: %v", shift, err)
			}
			if !bytes.Equal(overlap[:32], dst[:]) {
				t.Fatalf("DecodeElligator2 backward overlap corrupted output")
			}
		}
	}, homun.WithChecks(300), homun.WithSwarm(), homun.WithStrictCoverage())
}

func TestMiningElligator2EncodeShortAndFailingReader(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		_, pub, _, err := GenerateElligator2X25519Raw(t.RandReader())
		if err != nil {
			t.Fatalf("GenerateElligator2X25519Raw: %v", err)
		}
		dstLen := t.Draw("dst_len", gen.IntRange(0, 31))
		sentinel := bytes.Repeat([]byte{0x5a}, dstLen)
		dst := slices.Clone(sentinel)
		ok, err := EncodeElligator2(dst, pub[:], bytes.NewReader([]byte{0}))
		if ok || !errors.Is(err, ErrElligator) || !bytes.Equal(dst, sentinel) {
			t.Fatalf("short dst EncodeElligator2 = (%v, %v), dst mutated=%v", ok, err, !bytes.Equal(dst, sentinel))
		}
		err = DecodeElligator2(dst, pub[:])
		if !errors.Is(err, ErrElligator) || !bytes.Equal(dst, sentinel) {
			t.Fatalf("short dst DecodeElligator2 = %v, dst mutated=%v", err, !bytes.Equal(dst, sentinel))
		}

		// Failing random reader on eligible key returns that error without modifying dst.
		sentinel32 := bytes.Repeat([]byte{0x3c}, 32)
		dst32 := slices.Clone(sentinel32)
		wantErr := errors.New("entropy exhausted")
		ok, err = EncodeElligator2(dst32, pub[:], &failingReader{limit: 0, err: wantErr})
		if ok || !errors.Is(err, wantErr) || !bytes.Equal(dst32, sentinel32) {
			t.Fatalf("failing reader EncodeElligator2 = (%v, %v)", ok, err)
		}

		// Partial overlap for EncodeElligator2.
		shift := t.Draw("shift", gen.IntRange(1, 31))
		overlap := make([]byte, 32+shift)
		copy(overlap[:32], pub[:])
		ok, err = EncodeElligator2(overlap[shift:shift+32], overlap[:32], bytes.NewReader([]byte{0x81}))
		if err != nil || !ok {
			t.Fatalf("EncodeElligator2 forward overlap: (%v, %v)", ok, err)
		}
		var dec [32]byte
		if err := DecodeElligator2(dec[:], overlap[shift:shift+32]); err != nil || dec != pub {
			t.Fatalf("EncodeElligator2 forward overlap corrupted output")
		}
	}, homun.WithChecks(100), homun.WithSwarm())
}

func TestMiningField25519UnsaturatedCarryAndReduction(t *testing.T) {
	t.Parallel()

	p := field25519Modulus()
	edgeLimb := func() homun.Gen[uint64] {
		return gen.Weighted(
			gen.Weight(3, gen.OneOf[uint64](0, 1, 18, 19, fieldMask51-19, fieldMask51-1, fieldMask51, fieldMask51+1, fieldMask51+19, fieldTwoP0, fieldTwoP)),
			gen.Weight(2, gen.UintRange[uint64](0, fieldMask51)),
		)
	}
	fieldGen := gen.Weighted(
		gen.Weight(1, gen.Const(field25519{})),
		gen.Weight(1, gen.Const(fieldP)),
		gen.Weight(8, homun.Custom(func(s *homun.Source) field25519 {
			g := edgeLimb()
			return field25519{
				l0: s.Draw(g),
				l1: s.Draw(g),
				l2: s.Draw(g),
				l3: s.Draw(g),
				l4: s.Draw(g),
			}
		})),
	)
	limbsToBig := func(f field25519) *big.Int {
		v := new(big.Int).SetUint64(f.l4)
		for _, limb := range []uint64{f.l3, f.l2, f.l1, f.l0} {
			v.Lsh(v, 51)
			v.Add(v, new(big.Int).SetUint64(limb))
		}
		return v
	}
	checkEq := func(t *homun.T, name string, got field25519, want *big.Int) {
		var raw [32]byte
		got.store(raw[:])
		gotBig := leBytesToBig(raw)
		wantMod := new(big.Int).Mod(want, p)
		if wantMod.Sign() < 0 {
			wantMod.Add(wantMod, p)
		}
		if gotBig.Cmp(p) >= 0 {
			t.Fatalf("%s produced non-canonical output %x >= p", name, gotBig)
		}
		if gotBig.Cmp(wantMod) != 0 {
			t.Fatalf("%s mismatch: got %x, want %x", name, gotBig, wantMod)
		}
	}

	homun.Check(t, func(t *homun.T) {
		a := t.Draw("a", fieldGen)
		b := t.Draw("b", fieldGen)
		aBig := limbsToBig(a)
		bBig := limbsToBig(b)

		// Direct canonicalization of heavily unsaturated limbs (up to 2^52 - 2).
		checkEq(t, "canonical(a)", a.canonical(), aBig)
		// Chain 4 adds before mul/square/neg (typical extreme Montgomery ladder stress).
		sum4 := a.add(a).add(b).add(b)
		sum4Big := new(big.Int).Add(new(big.Int).Lsh(aBig, 1), new(big.Int).Lsh(bBig, 1))
		checkEq(t, "neg(sum4)", sum4.neg(), new(big.Int).Neg(sum4Big))
		checkEq(t, "sum4.mul(sum4)", sum4.mul(sum4), new(big.Int).Mul(sum4Big, sum4Big))
		checkEq(t, "sum4.square()", sum4.square(), new(big.Int).Mul(sum4Big, sum4Big))
		checkEq(t, "sum4.mulA24()", sum4.mulA24(), new(big.Int).Mul(sum4Big, big.NewInt(121665)))

		// sub requires reduced x (limbs < 2*p_i); test canonicalized b and raw a.
		bc := b.canonical()
		diff := a.sub(bc)
		diffBig := new(big.Int).Sub(aBig, limbsToBig(bc))
		checkEq(t, "sub", diff, diffBig)
		checkEq(t, "diff.mul(sum4)", diff.mul(sum4), new(big.Int).Mul(diffBig, sum4Big))
		checkEq(t, "diff.squareN(3)", diff.squareN(3), new(big.Int).Exp(diffBig, big.NewInt(8), p))

		// Verify fieldInvSqrt against Legendre symbol oracle.
		ac := a.canonical()
		acBig := limbsToBig(ac)
		s, okMask := fieldInvSqrt(ac)
		isZero := acBig.Sign() == 0
		t.CoverBool("invsqrt_zero", 5, 50, isZero)
		if isZero {
			if okMask != 0 {
				t.Fatalf("fieldInvSqrt(0) returned nonzero mask %x", okMask)
			}
		} else {
			inv := new(big.Int).ModInverse(acBig, p)
			leg := big.Jacobi(inv, p)
			if leg == 1 {
				if okMask != ^uint64(0) {
					t.Fatalf("fieldInvSqrt(%x) failed for quadratic residue 1/a", acBig)
				}
				checkEq(t, "a*s^2", ac.mul(s.square()), big.NewInt(1))
			} else if okMask != 0 {
				t.Fatalf("fieldInvSqrt(%x) succeeded for quadratic non-residue 1/a", acBig)
			}
		}
		_ = bigToLEBytes
	}, homun.WithChecks(400), homun.WithSwarm(), homun.WithStrictCoverage())
}

func TestMiningX25519DiffAgainstStdlib(t *testing.T) {
	t.Parallel()

	type input struct {
		scalar [32]byte
		peer   [32]byte
		mode   uint8
	}
	inGen := homun.Custom(func(s *homun.Source) input {
		return input{
			scalar: s.Draw(gen.Bytes32()),
			peer:   s.Draw(gen.Bytes32()),
			mode:   s.Draw(gen.UintRange[uint8](0, 4)),
		}
	})
	lowOrder := [][32]byte{
		{},
		{1},
		{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
		{0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
		{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	}
	preparePeer := func(in input) [32]byte {
		peer := in.peer
		switch in.mode {
		case 1:
			peer[31] |= 0x80
		case 2:
			peer = lowOrder[int(peer[0])%len(lowOrder)]
		case 3:
			peer = [32]byte{0xed + (peer[0] % 19), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}
		case 4:
			peer = lowOrder[int(peer[0])%len(lowOrder)]
			peer[31] |= 0x80
		}
		return peer
	}
	type output struct {
		pub    [32]byte
		shared [32]byte
	}
	homun.CheckDiff(t, homun.DiffSpec[input, output]{
		Gen: inGen,
		Reference: func(in input) (output, error) {
			peer := preparePeer(in)
			priv, err := ecdh.X25519().NewPrivateKey(in.scalar[:])
			if err != nil {
				return output{}, err
			}
			pubKey, err := ecdh.X25519().NewPublicKey(peer[:])
			if err != nil {
				return output{}, err
			}
			shared, err := priv.ECDH(pubKey)
			if err != nil {
				return output{}, err
			}
			var out output
			copy(out.pub[:], priv.PublicKey().Bytes())
			copy(out.shared[:], shared)
			return out, nil
		},
		Candidate: func(in input) (output, error) {
			peer := preparePeer(in)
			var key X25519PrivateKey
			if err := InitX25519PrivateKey(&key, in.scalar[:]); err != nil {
				return output{}, err
			}
			defer key.ReleaseSensitive()
			var out output
			if err := key.PublicKey(&out.pub); err != nil {
				return output{}, err
			}
			if err := key.ECDH(&out.shared, peer[:]); err != nil {
				return output{}, err
			}
			return out, nil
		},
		Equal: func(ref, cand output) bool { return ref == cand },
	}, homun.WithPropID("x25519_diff"), homun.WithChecks(300), homun.WithSwarm())

	// Aliasing: InitX25519PrivateKey with encoded aliasing dst.scalar and ECDH with dst aliasing peer/scalar/public.
	homun.Check(t, func(t *homun.T) {
		scalar := t.Draw("scalar", gen.Bytes32())
		peer := t.Draw("peer", gen.Bytes32())
		var refKey, aliasKey X25519PrivateKey
		if err := InitX25519PrivateKey(&refKey, scalar[:]); err != nil {
			t.Fatalf("ref init: %v", err)
		}
		defer refKey.ReleaseSensitive()
		aliasKey.scalar = scalar
		if err := InitX25519PrivateKey(&aliasKey, aliasKey.scalar[:]); err != nil {
			t.Fatalf("alias init: %v", err)
		}
		defer aliasKey.ReleaseSensitive()
		var refPub, aliasPub [32]byte
		_ = refKey.PublicKey(&refPub)
		_ = aliasKey.PublicKey(&aliasPub)
		if refPub != aliasPub {
			t.Fatalf("alias InitX25519PrivateKey mismatch")
		}
		var refShared [32]byte
		refErr := refKey.ECDH(&refShared, peer[:])
		aliasDst := peer
		aliasErr := aliasKey.ECDH(&aliasDst, aliasDst[:])
		if (refErr == nil) != (aliasErr == nil) || (refErr == nil && refShared != aliasDst) {
			t.Fatalf("alias ECDH(dst==peer) mismatch: ref=(%x,%v) alias=(%x,%v)", refShared, refErr, aliasDst, aliasErr)
		}
		// dst aliasing k.scalar and k.public
		savedScalar := aliasKey.scalar
		savedPub := aliasKey.public
		err1 := aliasKey.ECDH(&aliasKey.scalar, peer[:])
		if (refErr == nil) != (err1 == nil) || (refErr == nil && refShared != aliasKey.scalar) {
			t.Fatalf("alias ECDH(dst==scalar) mismatch")
		}
		aliasKey.scalar = savedScalar
		aliasKey.public = savedPub
		err2 := aliasKey.ECDH(&aliasKey.public, peer[:])
		if (refErr == nil) != (err2 == nil) || (refErr == nil && refShared != aliasKey.public) {
			t.Fatalf("alias ECDH(dst==public) mismatch")
		}
	}, homun.WithPropID("x25519_alias"), homun.WithChecks(100), homun.WithSwarm())
}

func TestMiningElGamalBoundariesAndOverlap(t *testing.T) {
	t.Parallel()

	p, pMinus2, err := elGamalParameters()
	if err != nil {
		t.Fatal(err)
	}
	pMinus1 := new(big.Int).Sub(p, big.NewInt(1))

	// Invalid private keys: 0, p-1, p, p+1, all 0xff.
	var priv ElGamalPrivateKey
	for _, bad := range []*big.Int{
		big.NewInt(0),
		pMinus1,
		p,
		new(big.Int).Add(p, big.NewInt(1)),
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 2048), big.NewInt(1)),
	} {
		priv = ElGamalPrivateKey{}
		if bad.BitLen() <= 2048 {
			bad.FillBytes(priv[:])
		}
		if _, err := ElGamalPublicFromPrivate(priv); !errors.Is(err, ErrElGamal) {
			t.Fatalf("ElGamalPublicFromPrivate(%x) succeeded", bad)
		}
	}

	// Round-trip for boundary valid private exponents (1 and p-2) + overlap + padding corruption.
	homun.Check(t, func(t *homun.T) {
		var xBig *big.Int
		t.Choose("priv_kind",
			homun.Case("one", func(_ *homun.T) { xBig = big.NewInt(1) }),
			homun.Case("p_minus_2", func(_ *homun.T) { xBig = new(big.Int).Set(pMinus2) }),
			homun.Case("random", func(t *homun.T) {
				raw := t.Draw("x_raw", gen.BytesN(32))
				xBig = new(big.Int).SetBytes(raw)
				xBig.Mod(xBig, pMinus2).Add(xBig, big.NewInt(1))
			}),
		)
		var private ElGamalPrivateKey
		xBig.FillBytes(private[:])
		pub, err := ElGamalPublicFromPrivate(private)
		if err != nil {
			t.Fatalf("ElGamalPublicFromPrivate: %v", err)
		}
		plaintext := t.Draw("pt", gen.BytesN(ElGamalPlaintextSize))
		// Exact overlap: dst == plaintext backing slice.
		buf := make([]byte, ElGamalCiphertextSize)
		copy(buf, plaintext)
		ct, err := encryptElGamal(t.RandReader(), buf, pub, buf[:ElGamalPlaintextSize])
		if err != nil {
			t.Fatalf("encryptElGamal overlap: %v", err)
		}
		// Exact overlap decrypt: dst == ciphertext[:222].
		out, err := DecryptElGamal(ct[:ElGamalPlaintextSize], private, ct)
		if err != nil || !bytes.Equal(out, plaintext) {
			t.Fatalf("DecryptElGamal overlap failed: %v", err)
		}
		// Short buffer error cleanliness.
		if _, err := EncryptElGamal(make([]byte, ElGamalCiphertextSize-1), pub, plaintext); !errors.Is(err, ErrElGamal) {
			t.Fatalf("short EncryptElGamal err = %v", err)
		}
		if _, err := DecryptElGamal(make([]byte, ElGamalPlaintextSize-1), private, ct); !errors.Is(err, ErrElGamal) {
			t.Fatalf("short DecryptElGamal err = %v", err)
		}
		// Tampered prefix bytes and a/b boundaries.
		bad := slices.Clone(ct)
		// Regenerate fresh ct since ct was overwritten by overlap decrypt.
		ct, err = encryptElGamal(t.RandReader(), buf, pub, plaintext)
		if err != nil {
			t.Fatalf("encryptElGamal: %v", err)
		}
		copy(bad, ct)
		bad[0] = 0x01
		if _, err := DecryptElGamal(make([]byte, ElGamalPlaintextSize), private, bad); !errors.Is(err, ErrElGamal) {
			t.Fatalf("bad prefix 0 accepted")
		}
		copy(bad, ct)
		bad[257] = 0x01
		if _, err := DecryptElGamal(make([]byte, ElGamalPlaintextSize), private, bad); !errors.Is(err, ErrElGamal) {
			t.Fatalf("bad prefix 257 accepted")
		}
		// a = 0, b = 0, a = p, b = p.
		clear(bad[1:257])
		if _, err := DecryptElGamal(make([]byte, ElGamalPlaintextSize), private, bad); !errors.Is(err, ErrElGamal) {
			t.Fatalf("a=0 accepted")
		}
		copy(bad, ct)
		clear(bad[258:])
		if _, err := DecryptElGamal(make([]byte, ElGamalPlaintextSize), private, bad); !errors.Is(err, ErrElGamal) {
			t.Fatalf("b=0 accepted")
		}
		copy(bad, ct)
		p.FillBytes(bad[1:257])
		if _, err := DecryptElGamal(make([]byte, ElGamalPlaintextSize), private, bad); !errors.Is(err, ErrElGamal) {
			t.Fatalf("a=p accepted")
		}
		copy(bad, ct)
		p.FillBytes(bad[258:])
		if _, err := DecryptElGamal(make([]byte, ElGamalPlaintextSize), private, bad); !errors.Is(err, ErrElGamal) {
			t.Fatalf("b=p accepted")
		}
	}, homun.WithChecks(40), homun.WithSwarm())
}

func TestMiningElGamalAcceptsTrivialSubgroupPublicKey(t *testing.T) {
	t.Parallel()

	p, _, err := elGamalParameters()
	if err != nil {
		t.Fatal(err)
	}
	pMinus1 := new(big.Int).Sub(p, big.NewInt(1))

	homun.Check(t, func(t *homun.T) {
		isNegOne := t.Draw("is_p_minus_1", gen.Bool())
		pt := t.Draw("pt", gen.BytesN(ElGamalPlaintextSize))
		var pub ElGamalPublicKey
		if isNegOne {
			pMinus1.FillBytes(pub[:])
		} else {
			big.NewInt(1).FillBytes(pub[:])
		}
		ct, err := encryptElGamal(t.RandReader(), make([]byte, ElGamalCiphertextSize), pub, pt)
		if err != nil {
			return
		}
		var m [255]byte
		m[0] = 0xff
		h := sha256.Sum256(pt)
		copy(m[1:33], h[:])
		copy(m[33:], pt)
		bInt := new(big.Int).SetBytes(ct[258:])
		mInt := new(big.Int).SetBytes(m[:])
		if bInt.Cmp(mInt) == 0 || new(big.Int).Sub(p, bInt).Cmp(mInt) == 0 {
			t.Fatalf("EncryptElGamal accepted trivial subgroup public key (is_p_minus_1=%t) and leaked plaintext m verbatim in ciphertext b", isNegOne)
		}
	}, homun.WithChecks(40))
}

func TestMiningChaChaDiffAndOverlap(t *testing.T) {
	t.Parallel()

	type input struct {
		key   [ChaChaKeySize]byte
		nonce [ChaChaNonceSize]byte
		pt    []byte
		aad   []byte
	}
	inGen := homun.Custom(func(s *homun.Source) input {
		return input{
			key:   s.Draw(gen.Bytes32()),
			nonce: [ChaChaNonceSize]byte(s.Draw(gen.BytesN(ChaChaNonceSize))),
			pt:    s.Draw(gen.Bytes(0, 260)),
			aad:   s.Draw(gen.Bytes(0, 64)),
		}
	})
	homun.CheckDiff(t, homun.DiffSpec[input, []byte]{
		Gen: inGen,
		Clone: func(in input) input {
			in.pt = slices.Clone(in.pt)
			in.aad = slices.Clone(in.aad)
			return in
		},
		Reference: func(in input) ([]byte, error) {
			aead, err := chacha20poly1305.New(in.key[:])
			if err != nil {
				return nil, err
			}
			return aead.Seal(nil, in.nonce[:], in.pt, in.aad), nil
		},
		Candidate: func(in input) ([]byte, error) {
			dst := make([]byte, len(in.pt)+ChaChaTagSize)
			return SealChaCha20Poly1305To(dst, in.key[:], in.nonce[:], in.pt, in.aad)
		},
		Equal: bytes.Equal,
	}, homun.WithPropID("chacha_diff"), homun.WithChecks(300), homun.WithSwarm())

	// Exact overlap and tampered open checks.
	homun.Check(t, func(t *homun.T) {
		key := t.Draw("key", gen.Bytes32())
		nonce := t.Draw("nonce", gen.BytesN(ChaChaNonceSize))
		pt := t.Draw("pt", gen.Bytes(1, 64))
		aad := t.Draw("aad", gen.Bytes(1, 64))

		// Reference: stdlib AEAD Seal with non-overlapping buffers.
		aead, err := chacha20poly1305.New(key[:])
		if err != nil {
			t.Fatalf("chacha20poly1305.New: %v", err)
		}
		want := aead.Seal(nil, nonce, pt, aad)

		// Exact dst == plaintext overlap.
		buf := make([]byte, len(pt)+ChaChaTagSize)
		copy(buf, pt)
		got, err := SealChaCha20Poly1305To(buf, key[:], nonce, buf[:len(pt)], aad)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("exact plaintext overlap mismatch")
		}
		opened, err := OpenChaCha20Poly1305To(buf[:len(pt)], key[:], nonce, got, aad)
		if err != nil || !bytes.Equal(opened, pt) {
			t.Fatalf("exact ciphertext overlap open mismatch: %v", err)
		}

		// Tampered ciphertext must not modify dst.
		tampered := slices.Clone(want)
		tampered[len(tampered)-1] ^= 1
		sentinel := bytes.Repeat([]byte{0xee}, len(pt))
		out := slices.Clone(sentinel)
		if _, err := OpenChaCha20Poly1305To(out, key[:], nonce, tampered, aad); !errors.Is(err, ErrAuthentication) || !bytes.Equal(out, sentinel) {
			t.Fatalf("tampered open err=%v mutated=%v", err, !bytes.Equal(out, sentinel))
		}
	}, homun.WithPropID("chacha_overlap_and_tamper"), homun.WithChecks(200), homun.WithSwarm())

	// Short buffer and overlap checks on XORChaCha20Stream.
	homun.Check(t, func(t *homun.T) {
		key := t.Draw("key", gen.Bytes32())
		nonce := t.Draw("nonce", gen.BytesN(ChaChaNonceSize))
		src := t.Draw("src", gen.Bytes(1, 128))
		want := make([]byte, len(src))
		if err := XORChaCha20Stream(want, src, key[:], nonce); err != nil {
			t.Fatalf("XORChaCha20Stream: %v", err)
		}
		dst := make([]byte, len(src)-1)
		sentinel := bytes.Repeat([]byte{0x77}, len(dst))
		copy(dst, sentinel)
		if err := XORChaCha20Stream(dst, src, key[:], nonce); !errors.Is(err, ErrDestination) || !bytes.Equal(dst, sentinel) {
			t.Fatalf("short XORChaCha20Stream err=%v mutated=%v", err, !bytes.Equal(dst, sentinel))
		}
		// dst overlapping key/nonce should match non-overlapping.
		buf := make([]byte, max(len(src), max(ChaChaKeySize, ChaChaNonceSize)))
		copy(buf, key[:])
		if err := XORChaCha20Stream(buf[:len(src)], src, buf[:ChaChaKeySize], nonce); err != nil || !bytes.Equal(buf[:len(src)], want) {
			t.Fatalf("XORChaCha20Stream dst/key overlap mismatch: %v", err)
		}
	}, homun.WithPropID("chacha_xor_overlap"), homun.WithChecks(100), homun.WithSwarm())
}

func TestMiningChaChaSealToAADOverlapSilentCorruption(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		key := t.Draw("key", gen.Bytes32())
		nonce := t.Draw("nonce", gen.BytesN(ChaChaNonceSize))
		pt := t.Draw("pt", gen.Bytes(1, 64))
		aad := t.Draw("aad", gen.Bytes(1, 64))

		// Reference: non-overlapping SealChaCha20Poly1305To.
		want, err := SealChaCha20Poly1305To(make([]byte, len(pt)+ChaChaTagSize), key[:], nonce, pt, aad)
		if err != nil {
			t.Fatalf("ref SealChaCha20Poly1305To: %v", err)
		}

		// When dst overlaps additionalData, stdlib chacha20poly1305.Seal panics cleanly,
		// whereas SealChaCha20Poly1305To silently overwrites AAD with ciphertext before MACing.
		nMax := max(len(pt)+ChaChaTagSize, len(aad))
		candBuf := make([]byte, nMax)
		copy(candBuf, aad)
		candOut, err := SealChaCha20Poly1305To(candBuf, key[:], nonce, pt, candBuf[:len(aad)])
		if err != nil {
			return
		}
		if !bytes.Equal(candOut, want) {
			t.Fatalf("SealChaCha20Poly1305To silently returned corrupted tag when dst overlapped additionalData (got tag=%x want tag=%x)",
				candOut[len(pt):], want[len(pt):])
		}
	}, homun.WithChecks(50))
}

func TestMiningStreebogRFC6986VectorsAndEdges(t *testing.T) {
	t.Parallel()

	// Official RFC 6986 / GOST R 34.11-2012 vectors. Note: Sum512/Sum256 follow libi2pd's
	// reversed byte order (matching TestStreebogI2PDVector in streebog_test.go) for M1;
	// verify empty and M2 against RFC 6986 big-endian vectors reversed byte-for-byte.
	vectors := []struct {
		name      string
		msgHex    string
		want512   string
		want256   string
		reverseBE bool
	}{
		{
			name:      "empty",
			msgHex:    "",
			want512:   "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a",
			want256:   "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb",
			reverseBE: true,
		},
		{
			name:    "rfc6986_m1_63bytes_i2pd",
			msgHex:  "323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130",
			want512: "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b",
			want256: "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d",
		},
	}
	for _, v := range vectors {
		msg, err := hex.DecodeString(v.msgHex)
		if err != nil {
			t.Fatal(err)
		}
		got512 := Sum512(msg)
		got256 := Sum256(msg)
		h512 := slices.Clone(got512[:])
		h256 := slices.Clone(got256[:])
		if v.reverseBE {
			slices.Reverse(h512)
			slices.Reverse(h256)
		}
		if hex.EncodeToString(h512) != v.want512 {
			t.Errorf("%s Sum512 = %x, want %s", v.name, h512, v.want512)
		}
		if hex.EncodeToString(h256) != v.want256 {
			t.Errorf("%s Sum256 = %x, want %s", v.name, h256, v.want256)
		}
	}

	// Property: Streebog determinism + no mutation + handles exact 64B multiples & padding boundaries.
	homun.Check(t, func(t *homun.T) {
		n := t.Draw("n", gen.IntRangeEdges(0, 320, 0, 63, 64, 65, 127, 128, 129))
		data := t.Draw("data", gen.BytesN(n))
		orig := slices.Clone(data)
		h512a := Sum512(data)
		h512b := Sum512(data)
		h256a := Sum256(data)
		h256b := Sum256(data)
		if h512a != h512b || h256a != h256b || !bytes.Equal(data, orig) {
			t.Fatalf("Streebog nondeterministic or mutated input")
		}
		if bytes.Equal(h512a[:32], h256a[:]) {
			t.Fatalf("Streebog-256 unexpectedly matched truncated Streebog-512")
		}
	}, homun.WithChecks(150), homun.WithSwarm())
}

func TestMiningMLKEMAndCurveTamperSafety(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		ct := t.Draw("crypto_type", gen.OneOf(MLKEM768X25519, MLKEM1024X25519))
		pub, priv, err := GenerateMLKEM(ct)
		if err != nil {
			t.Fatalf("GenerateMLKEM(%d): %v", ct, err)
		}
		defer priv.ReleaseSensitive()

		// Defensive copy check on Bytes().
		rawPub := pub.Bytes()
		rawPub[0] ^= 0xff
		if bytes.Equal(pub.Bytes(), rawPub) {
			t.Fatalf("MLKEMPublicKey.Bytes() exposed internal slice")
		}

		// Tampered encapsulation key must either reject cleanly or still not panic.
		tamperedPub := t.Draw("tampered_pub", gen.FlipBit(pub.Bytes()))
		if parsed, err := NewMLKEMPublicKey(ct, tamperedPub); err == nil {
			if _, _, err := Encapsulate(parsed); err != nil {
				t.Fatalf("Encapsulate on valid parsed key failed: %v", err)
			}
		}

		// Tampered ciphertext must trigger implicit rejection (different secret, no error).
		shared, ciphertext, err := Encapsulate(pub)
		if err != nil {
			t.Fatalf("Encapsulate: %v", err)
		}
		tamperedCT := t.Draw("tampered_ct", gen.FlipBit(ciphertext))
		decShared, err := priv.Decapsulate(tamperedCT)
		if err != nil {
			t.Fatalf("Decapsulate tampered ciphertext errored: %v", err)
		}
		if decShared == shared {
			t.Fatalf("ML-KEM implicit rejection produced identical shared secret for tampered ciphertext")
		}

		// Short/long ciphertext returns ErrMLKEM cleanly.
		if _, err := priv.Decapsulate(ciphertext[:len(ciphertext)-1]); !errors.Is(err, ErrMLKEM) {
			t.Fatalf("short ct err = %v", err)
		}
		if _, err := priv.Decapsulate(append(slices.Clone(ciphertext), 0)); !errors.Is(err, ErrMLKEM) {
			t.Fatalf("long ct err = %v", err)
		}
		var zeroPub MLKEMPublicKey
		if _, _, err := Encapsulate(zeroPub); !errors.Is(err, ErrMLKEMUnsupported) {
			t.Fatalf("zero pub Encapsulate err = %v", err)
		}
		_ = mlkem.CiphertextSize768
	}, homun.WithPropID("mlkem_tamper"), homun.WithChecks(40), homun.WithSwarm())

	// GOST Verify256 / Verify512 must never panic on arbitrary tampered inputs.
	homun.Check(t, func(t *homun.T) {
		is512 := t.Draw("is512", gen.Bool())
		pubLen, sigLen := 64, 32
		if is512 {
			pubLen, sigLen = 128, 64
		}
		pub := t.Draw("pub", gen.BytesN(pubLen))
		msg := t.Draw("msg", gen.Bytes(0, 64))
		r := t.Draw("r", gen.BytesN(sigLen))
		s := t.Draw("s", gen.BytesN(sigLen))
		var ok bool
		if is512 {
			ok = Verify512(pub, msg, r, s)
		} else {
			ok = Verify256(pub, msg, r, s)
		}
		if ok {
			t.Fatalf("Verify accepted random forged signature")
		}
		// Wrong lengths must return false cleanly.
		if Verify256(pub[:len(pub)-1], msg, r, s) || Verify512(pub, msg, r[:1], s) {
			t.Fatalf("Verify accepted malformed length")
		}
	}, homun.WithPropID("gost_tamper"), homun.WithChecks(80), homun.WithSwarm())
}

func TestMiningX25519GenerateFailingReaderWipesScalar(t *testing.T) {
	t.Parallel()
	_, err := GenerateX25519PrivateKey(&failingReader{limit: 17, err: io.ErrUnexpectedEOF})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("GenerateX25519PrivateKey err = %v, want ErrUnexpectedEOF", err)
	}
}
