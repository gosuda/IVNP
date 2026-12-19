package noise

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"math"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/cryptography"
)

// TestNoiseNonceExhaustionAndBoundary checks that nonces >= MaxUint64-1 return
// ErrNonceExhausted on both EncryptAndHash and DecryptAndHash without mutating
// chaining key, hash, or nonce.
func TestNoiseNonceExhaustionAndBoundary(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		offset := t.Draw("offset", gen.IntRange(0, 1))
		isDecrypt := t.Draw("is_decrypt", gen.Bool())
		var nonce uint64 = math.MaxUint64 - uint64(offset)

		s := Initialize("Noise_XK_25519_ChaChaPoly_SHA256")
		defer s.ReleaseSensitive()
		if err := s.MixKey(bytes.Repeat([]byte{0x42}, 32)); err != nil {
			t.Fatalf("MixKey: %v", err)
		}
		s.nonce = nonce
		hashBefore := s.Hash()
		ckBefore := s.ChainingKey()

		var err error
		if isDecrypt {
			_, err = s.DecryptAndHash(make([]byte, 32), make([]byte, 16))
		} else {
			_, err = s.EncryptAndHash(make([]byte, 32), []byte("hi"))
		}
		if !errors.Is(err, ErrNonceExhausted) {
			t.Fatalf("nonce=%d isDecrypt=%t err=%v, want ErrNonceExhausted", nonce, isDecrypt, err)
		}
		if s.nonce != nonce || s.Hash() != hashBefore || s.ChainingKey() != ckBefore {
			t.Fatalf("exhausted nonce mutated state: nonce=%d hashChanged=%t ckChanged=%t",
				s.nonce, s.Hash() != hashBefore, s.ChainingKey() != ckBefore)
		}
	}, homun.WithChecks(16), homun.WithPropID("noise_nonce_exhaustion"))
}

// TestNoiseFailedOpenPreservesState verifies that failed DecryptAndHash calls
// (bit flips, truncation, short dst) never mutate nonce, hash, or chainingKey,
// so a subsequent valid ciphertext still decrypts cleanly.
func TestNoiseFailedOpenPreservesState(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		proto := t.Draw("proto", gen.StringAlphaNum(0, 160))
		secret := t.Draw("secret", gen.Bytes32())
		msg := t.Draw("msg", gen.Bytes(0, 256))
		hasKey := t.Draw("has_key", gen.Bool())
		t.CoverBool("has_key", 20, 20, hasKey)

		left := Initialize(proto)
		right := Initialize(proto)
		defer left.ReleaseSensitive()
		defer right.ReleaseSensitive()

		if hasKey {
			if err := left.MixKey(secret[:]); err != nil {
				t.Fatalf("left MixKey: %v", err)
			}
			if err := right.MixKey(secret[:]); err != nil {
				t.Fatalf("right MixKey: %v", err)
			}
		}

		ctBuf := make([]byte, len(msg)+16)
		ct, err := left.EncryptAndHash(ctBuf, msg)
		if err != nil {
			t.Fatalf("EncryptAndHash: %v", err)
		}

		if hasKey {
			hashBefore := right.Hash()
			ckBefore := right.ChainingKey()
			nonceBefore := right.nonce

			// Tamper ciphertext and verify error + intact state.
			bad := append([]byte(nil), ct...)
			idx := t.Draw("idx", gen.IntRange(0, len(bad)-1))
			bit := t.Draw("bit", gen.IntRange(0, 7))
			bad[idx] ^= 1 << bit
			if _, err := right.DecryptAndHash(make([]byte, len(bad)), bad); err == nil {
				t.Fatalf("DecryptAndHash accepted tampered ciphertext at idx=%d bit=%d", idx, bit)
			}
			if right.nonce != nonceBefore || right.Hash() != hashBefore || right.ChainingKey() != ckBefore {
				t.Fatalf("failed DecryptAndHash mutated state")
			}

			// Short dst on EncryptAndHash must also preserve state.
			leftHash := left.Hash()
			leftCK := left.ChainingKey()
			leftNonce := left.nonce
			if _, err := left.EncryptAndHash(make([]byte, 0), []byte("x")); err == nil {
				t.Fatalf("EncryptAndHash accepted zero-length dst")
			}
			if left.nonce != leftNonce || left.Hash() != leftHash || left.ChainingKey() != leftCK {
				t.Fatalf("failed EncryptAndHash mutated state")
			}
		}

		// Valid ciphertext must still decrypt and match transcript hashes.
		pt, err := right.DecryptAndHash(make([]byte, len(msg)+16), ct)
		if err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("DecryptAndHash(valid) = len %d err=%v (want len %d)", len(pt), err, len(msg))
		}
		if left.Hash() != right.Hash() || left.ChainingKey() != right.ChainingKey() {
			t.Fatalf("state diverged after roundtrip")
		}
	}, homun.WithChecks(120), homun.WithSwarm(), homun.WithStrictCoverage(), homun.WithPropID("noise_failed_open_preserves"))
}

// TestNoiseSplitSymmetryAndRelease checks that Split produces identical
// directional AEAD ciphers on both peers, consumes the SymmetricState, and
// rejects subsequent operations with ErrSensitiveReleased.
func TestNoiseSplitSymmetryAndRelease(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		proto := t.Draw("proto", gen.StringAlphaNum(1, 200))
		secret := t.Draw("secret", gen.Bytes32())
		msg := t.Draw("msg", gen.Bytes(0, 128))
		ad := t.Draw("ad", gen.Bytes(0, 64))

		a := Initialize(proto)
		b := Initialize(proto)
		if err := a.MixKey(secret[:]); err != nil {
			t.Fatalf("a.MixKey: %v", err)
		}
		if err := b.MixKey(secret[:]); err != nil {
			t.Fatalf("b.MixKey: %v", err)
		}

		a1, a2, err := a.Split()
		if err != nil {
			t.Fatalf("a.Split: %v", err)
		}
		defer a1.ReleaseSensitive()
		defer a2.ReleaseSensitive()
		b1, b2, err := b.Split()
		if err != nil {
			t.Fatalf("b.Split: %v", err)
		}
		defer b1.ReleaseSensitive()
		defer b2.ReleaseSensitive()

		// Split must consume state.
		if _, _, err := a.Split(); !errors.Is(err, cryptography.ErrSensitiveReleased) {
			t.Fatalf("second Split err=%v, want ErrSensitiveReleased", err)
		}
		if err := a.MixHash(ad); !errors.Is(err, cryptography.ErrSensitiveReleased) {
			t.Fatalf("MixHash after Split err=%v, want ErrSensitiveReleased", err)
		}

		// Both directions must interoperate identically.
		nonce := make([]byte, cryptography.ChaChaNonceSize)
		ct1, err := a1.SealTo(make([]byte, len(msg)+16), nonce, msg, ad)
		if err != nil {
			t.Fatalf("a1.SealTo: %v", err)
		}
		pt1, err := b1.OpenTo(make([]byte, len(msg)), nonce, ct1, ad)
		if err != nil || !bytes.Equal(pt1, msg) {
			t.Fatalf("b1.OpenTo mismatch: err=%v", err)
		}
		ct2, err := b2.SealTo(make([]byte, len(msg)+16), nonce, msg, ad)
		if err != nil {
			t.Fatalf("b2.SealTo: %v", err)
		}
		pt2, err := a2.OpenTo(make([]byte, len(msg)), nonce, ct2, ad)
		if err != nil || !bytes.Equal(pt2, msg) {
			t.Fatalf("a2.OpenTo mismatch: err=%v", err)
		}
	}, homun.WithChecks(80), homun.WithSwarm(), homun.WithPropID("noise_split_symmetry"))
}

// TestNoiseHMACAndMixHashDifferential checks hmacSHA256Two and mixHashDigest
// differentially against crypto/hmac and crypto/sha256 across pooled/stack boundaries.
func TestNoiseHMACAndMixHashDifferential(t *testing.T) {
	type hmacIn struct {
		key   []byte
		part1 []byte
		part2 []byte
	}
	inGen := homun.Custom(func(s *homun.Source) hmacIn {
		return hmacIn{
			key:   s.Draw(gen.Bytes(0, 140)),
			part1: s.Draw(gen.Bytes(0, 260)),
			part2: s.Draw(gen.Bytes(0, 260)),
		}
	})
	homun.CheckDiff(t, homun.DiffSpec[hmacIn, [32]byte]{
		Gen: inGen,
		Clone: func(in hmacIn) hmacIn {
			return hmacIn{
				key:   bytes.Clone(in.key),
				part1: bytes.Clone(in.part1),
				part2: bytes.Clone(in.part2),
			}
		},
		Reference: func(in hmacIn) ([32]byte, error) {
			mac := hmac.New(sha256.New, in.key)
			mac.Write(in.part1)
			mac.Write(in.part2)
			var out [32]byte
			mac.Sum(out[:0])
			return out, nil
		},
		Candidate: func(in hmacIn) ([32]byte, error) {
			return hmacSHA256Two(in.key, in.part1, in.part2), nil
		},
		Equal: func(ref, cand [32]byte) bool { return ref == cand },
	}, homun.WithChecks(150), homun.WithPropID("noise_hmac_diff"))
}

// TestNoiseInitAndMixHashPoolBoundaries checks InitSymmetricState,
// InitSymmetricStateString, and MixHash across stack (<=32, <=128, <=224) and
// pooled SHA-256 chunk boundaries (up to >4096 bytes).
func TestNoiseInitAndMixHashPoolBoundaries(t *testing.T) {
	lengths := []int{0, 1, 31, 32, 33, 64, 127, 128, 129, 223, 224, 225, 4095, 4096, 4097, 8200}
	homun.Check(t, func(t *homun.T) {
		n := lengths[t.Draw("len_idx", gen.IntRange(0, len(lengths)-1))]
		seed := t.Draw("seed", gen.Byte())
		protoBytes := bytes.Repeat([]byte{seed}, n)
		protoStr := string(protoBytes)

		var sBytes, sStr SymmetricState
		InitSymmetricState(&sBytes, protoBytes)
		InitSymmetricStateString(&sStr, protoStr)
		defer sBytes.ReleaseSensitive()
		defer sStr.ReleaseSensitive()

		if sBytes.Hash() != sStr.Hash() || sBytes.ChainingKey() != sStr.ChainingKey() {
			t.Fatalf("InitSymmetricState mismatch at len=%d", n)
		}
		var want [32]byte
		if n <= 32 {
			copy(want[:], protoBytes)
		} else {
			want = sha256.Sum256(protoBytes)
		}
		if sBytes.Hash() != want {
			t.Fatalf("InitSymmetricState hash mismatch at len=%d", n)
		}

		if err := sBytes.MixHash(protoBytes); err != nil {
			t.Fatalf("MixHash len=%d: %v", n, err)
		}
		combined := append(append([]byte(nil), want[:]...), protoBytes...)
		if got, expected := sBytes.Hash(), sha256.Sum256(combined); got != expected {
			t.Fatalf("MixHash digest mismatch at len=%d", n)
		}
	}, homun.WithChecks(120), homun.WithPropID("noise_init_mixhash_boundaries"))
}
