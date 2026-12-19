package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha512"
	"errors"
	"slices"
	"testing"
	"time"

	"filippo.io/edwards25519"
	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestBlindEncryptedLeaseSetPrivateMatchesPublic(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		isEd25519 := t.Draw("is_ed25519", gen.Bool())
		seed := t.Draw("seed", gen.Bytes32())
		defer clear(seed[:])
		dayOffset := t.Draw("day_offset", gen.IntRange(0, 3650))
		secret := t.Draw("secret", gen.Bytes(0, 48))
		defer clear(secret)

		t.CoverBool("ed25519_blinding", 35, 35, isEd25519)

		date := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, dayOffset)

		var (
			signingType SigningKeyType
			priv        []byte
			pub         []byte
		)
		if isEd25519 {
			signingType = SigningEdDSASHA512Ed25519
			key := ed25519.NewKeyFromSeed(seed[:])
			priv = key
			pub = append([]byte(nil), key[ed25519.SeedSize:]...)
		} else {
			signingType = SigningRedDSASHA512Ed25519
			digest := sha512.Sum512(seed[:])
			defer clear(digest[:])
			sc, err := new(edwards25519.Scalar).SetUniformBytes(digest[:])
			if err != nil {
				t.Fatalf("SetUniformBytes: %v", err)
			}
			priv = sc.Bytes()
			pub = new(edwards25519.Point).ScalarBaseMult(sc).Bytes()
		}
		defer clear(priv)

		blindedPriv, err := BlindEncryptedLeaseSetPrivate(signingType, priv, pub, date, secret)
		if err != nil {
			t.Fatalf("BlindEncryptedLeaseSetPrivate(%v): %v", signingType, err)
		}
		defer clear(blindedPriv[:])
		blindedPub, err := BlindEncryptedLeaseSetPublic(signingType, pub, date, secret)
		if err != nil {
			t.Fatalf("BlindEncryptedLeaseSetPublic(%v): %v", signingType, err)
		}
		sc, err := new(edwards25519.Scalar).SetCanonicalBytes(blindedPriv[:])
		if err != nil {
			t.Fatalf("blinded private scalar invalid: %v", err)
		}
		gotPub := new(edwards25519.Point).ScalarBaseMult(sc).Bytes()
		if !bytes.Equal(gotPub, blindedPub[:]) {
			t.Fatalf("blinded public mismatch for %v: got %x, want %x", signingType, gotPub, blindedPub[:])
		}
	}, homun.WithChecks(120), homun.WithSwarm(), homun.WithStrictCoverage())
}

func TestOfflineDestinationRejectsEncryptedLeaseSetBlinding(t *testing.T) {
	t.Parallel()

	expires := uint32(time.Now().Add(time.Hour).Unix())
	state, offline, transientPrivate, longTerm := offlineTestState(t, expires)
	defer longTerm.ReleaseSensitive()
	defer clear(transientPrivate)
	defer clear(state)

	offlineDest, err := ImportLocalDestinationOffline(state, offline, transientPrivate)
	if err != nil {
		t.Fatalf("ImportLocalDestinationOffline: %v", err)
	}
	defer offlineDest.ReleaseSensitive()

	homun.Check(t, func(t *homun.T) {
		dayOffset := t.Draw("day_offset", gen.IntRange(0, 3650))
		secret := t.Draw("secret", gen.Bytes(0, 32))
		defer clear(secret)
		date := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, dayOffset)

		_, _, blindErr := offlineDest.EncryptedLeaseSetBlinding(date, secret)
		if !errors.Is(blindErr, ErrEncryptedSigningKey) {
			t.Fatalf("offline EncryptedLeaseSetBlinding err = %v, want ErrEncryptedSigningKey", blindErr)
		}
	}, homun.WithChecks(40), homun.WithSwarm())
}

func TestImportLocalDestinationRejectsCorruptedEd25519Seed(t *testing.T) {
	t.Parallel()

	baseDest, err := GenerateLocalDestination()
	if err != nil {
		t.Fatalf("GenerateLocalDestination: %v", err)
	}
	defer baseDest.ReleaseSensitive()

	raw := make([]byte, baseDest.PrivateEncodedLen())
	defer clear(raw)
	n, err := baseDest.MarshalPrivateTo(raw)
	if err != nil {
		t.Fatalf("MarshalPrivateTo: %v", err)
	}
	raw = raw[:n]
	destLen := int(raw[0])<<8 | int(raw[1])
	seedStart := 2 + destLen

	homun.Check(t, func(t *homun.T) {
		tamperedSeed := t.Draw("tampered_seed", gen.FlipBit(raw[seedStart:seedStart+ed25519.SeedSize]))
		defer clear(tamperedSeed)
		msg := t.Draw("msg", gen.Bytes(1, 64))

		mutated := append([]byte(nil), raw...)
		defer clear(mutated)
		copy(mutated[seedStart:], tamperedSeed)

		imported, importErr := ImportLocalDestination(mutated)
		if importErr != nil {
			return
		}
		defer imported.ReleaseSensitive()

		sig, signErr := imported.Sign(msg)
		if signErr != nil {
			t.Fatalf("imported destination failed to sign: %v", signErr)
		}
		id, idErr := imported.Identity()
		if idErr != nil {
			t.Fatalf("imported Identity: %v", idErr)
		}
		valid, verifyErr := id.Verify(msg, sig)
		if verifyErr != nil || !valid {
			t.Fatalf("ImportLocalDestination accepted corrupted Ed25519 seed whose signature failed verification (valid=%t err=%v)",
				valid, verifyErr)
		}
	}, homun.WithChecks(100), homun.WithSwarm())
}

func TestVerifySignatureSplitKeyPartsNoPanic(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		kind := t.Draw("kind", gen.OneOf(
			SigningEdDSASHA512Ed25519,
			SigningEdDSASHA512Ed25519ph,
			SigningRedDSASHA512Ed25519,
		))
		seed := t.Draw("seed", gen.Bytes32())
		defer clear(seed[:])
		splitAt := t.Draw("split_at", gen.IntRangeEdges(0, ed25519.PublicKeySize, 0, ed25519.PublicKeySize))
		msg := t.Draw("msg", gen.Bytes(0, 64))
		t.CoverOneOf("kind", 20, kind, SigningEdDSASHA512Ed25519, SigningEdDSASHA512Ed25519ph, SigningRedDSASHA512Ed25519)
		t.CoverBool("non_empty_rest", 50, 5, splitAt < ed25519.PublicKeySize)

		key := ed25519.NewKeyFromSeed(seed[:])
		defer clear(key)
		pub := append([]byte(nil), key[ed25519.SeedSize:]...)
		first := pub[:splitAt]
		rest := pub[splitAt:]

		var sig []byte
		if kind == SigningEdDSASHA512Ed25519ph {
			digest := sha512.Sum512(msg)
			var err error
			sig, err = key.Sign(nil, digest[:], &ed25519.Options{Hash: crypto.SHA512})
			if err != nil {
				t.Fatalf("Sign ph: %v", err)
			}
		} else {
			sig = ed25519.Sign(key, msg)
		}

		valid, err := VerifySignature(kind, first, rest, msg, sig)
		if err != nil || !valid {
			t.Fatalf("VerifySignature(%v, split=%d) = (%t, %v), want (true, nil)", kind, splitAt, valid, err)
		}
	}, homun.WithChecks(150), homun.WithSwarm(), homun.WithStrictCoverage())
}

func TestMappingMarshalCanonicalRoundTrip(t *testing.T) {
	t.Parallel()

	entryGen := homun.Custom(func(s *homun.Source) MappingEntry {
		var key []byte
		if s.Draw(gen.Bool()) {
			key = s.Draw(gen.Bytes(0, 8))
		}
		return MappingEntry{
			Key:   key,
			Value: s.Draw(gen.Bytes(0, 8)),
		}
	})

	homun.Check(t, func(t *homun.T) {
		entries := t.Draw("entries", gen.UniqueSliceBy(entryGen, 0, 6, func(e MappingEntry) string { return string(e.Key) }))
		slices.SortFunc(entries, func(a, b MappingEntry) int {
			return bytes.Compare(a.Key, b.Key)
		})
		encodedLen, err := MappingEncodedLen(entries)
		t.Assume(err == nil)
		t.Cover("has_nil_key", 15, len(entries) >= 2 && entries[0].Key == nil)
		buf := make([]byte, encodedLen)
		n, err := MarshalMappingTo(buf, entries)
		if err != nil {
			t.Fatalf("MarshalMappingTo failed after MappingEncodedLen=%d: %v", encodedLen, err)
		}
		parsed, _, err := ParseCanonicalMapping(buf[:n])
		if err != nil {
			t.Fatalf("ParseCanonicalMapping rejected output of MarshalMappingTo for entries=%v: %v", entries, err)
		}
		it := parsed.Iterator()
		for i, want := range entries {
			k, v, ok, iterErr := it.Next()
			if iterErr != nil || !ok {
				t.Fatalf("entry %d missing (ok=%t err=%v)", i, ok, iterErr)
			}
			if !bytes.Equal(k, want.Key) || !bytes.Equal(v, want.Value) {
				t.Fatalf("entry %d = (%x, %x), want (%x, %x)", i, k, v, want.Key, want.Value)
			}
		}
	}, homun.WithChecks(300), homun.WithSwarm(), homun.WithStrictCoverage())
}
