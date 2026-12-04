package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"gosuda.org/ivnp/cryptography"
)

func TestLocalDestinationUsesX25519AndClearsPrivateState(t *testing.T) {
	destination, err := GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	if identity.CryptoKeyType() != CryptoX25519 || identity.SigningKeyType() != SigningEdDSASHA512Ed25519 {
		t.Fatalf("identity types = %d/%d", identity.CryptoKeyType(), identity.SigningKeyType())
	}
	private := make([]byte, 32)
	if err := destination.CopyX25519Private(private); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(private, make([]byte, len(private))) || destination.Hash() != identity.Hash() {
		t.Fatal("missing local ECIES material")
	}
	clone, err := destination.Clone()
	if err != nil {
		t.Fatal(err)
	}
	destination.ReleaseSensitive()
	if _, err := destination.Sign([]byte("closed")); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("Sign after release = %v", err)
	}
	if err := destination.CopyX25519Private(private); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("CopyX25519Private after release = %v", err)
	}
	if _, err := clone.Sign([]byte("still live")); err != nil {
		t.Fatal(err)
	}
	clone.ReleaseSensitive()
}

func TestLocalDestinationPrivateStateRoundTrip(t *testing.T) {
	destination, err := GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	encoded := make([]byte, destination.PrivateEncodedLen())
	if _, err := destination.MarshalPrivateTo(encoded); err != nil {
		t.Fatal(err)
	}
	imported, err := ImportLocalDestination(encoded)
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	defer imported.ReleaseSensitive()
	if imported.Hash() != destination.Hash() || !bytes.Equal(imported.Destination(), destination.Destination()) {
		t.Fatal("private state changed public destination")
	}
	if imported.CryptoTypes() != [3]CryptoKeyType{CryptoMLKEM1024X25519, CryptoMLKEM768X25519, CryptoX25519} {
		t.Fatalf("persisted crypto types = %v", imported.CryptoTypes())
	}
	for _, cryptoType := range imported.CryptoTypes() {
		public, publicErr := imported.CryptoPublic(cryptoType)
		if publicErr != nil || public != imported.X25519Public() {
			t.Fatalf("crypto type %d public binding = %x, %v", cryptoType, public, publicErr)
		}
		private := make([]byte, 32)
		if privateErr := imported.CopyCryptoPrivate(cryptoType, private); privateErr != nil {
			t.Fatalf("crypto type %d private binding = %v", cryptoType, privateErr)
		}
		clear(private)
	}
	if legacy, legacyErr := ImportLocalDestination(encoded[:len(encoded)-1]); legacyErr != nil {
		t.Fatalf("legacy private encoding migration = %v", legacyErr)
	} else {
		legacy.ReleaseSensitive()
	}
	encoded[len(encoded)-1] ^= 1
	if _, err := ImportLocalDestination(encoded); err == nil {
		t.Fatal("accepted invalid crypto capability policy")
	}
}

func TestLegacyLocalDestinationPrivateStateRoundTrip(t *testing.T) {
	destination, err := GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	identity, err := destination.Identity()
	if err != nil || identity.CryptoKeyType() != CryptoElGamal {
		t.Fatalf("legacy identity = %#v, %v", identity, err)
	}
	encoded := make([]byte, destination.PrivateEncodedLen())
	if _, err = destination.MarshalPrivateTo(encoded); err != nil {
		t.Fatal(err)
	}
	imported, err := ImportLocalDestination(encoded)
	if err != nil {
		t.Fatal(err)
	}
	defer imported.ReleaseSensitive()
	if imported.Hash() != destination.Hash() || !bytes.Equal(imported.Destination(), destination.Destination()) {
		t.Fatal("legacy private state changed public destination")
	}
	originalElGamal := make([]byte, cryptography.ElGamalPrivateKeySize)
	importedElGamal := make([]byte, cryptography.ElGamalPrivateKeySize)
	if err = destination.CopyElGamalPrivate(originalElGamal); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(originalElGamal, make([]byte, cryptography.ElGamalPrivateKeySize)) {
		t.Fatal("Proposal 144 destination generated non-zero legacy ElGamal private key")
	}
	if err = imported.CopyElGamalPrivate(importedElGamal); err != nil || !bytes.Equal(importedElGamal, originalElGamal) {
		t.Fatalf("ElGamal private round trip mismatch: %v", err)
	}
	if imported.X25519Public() != destination.X25519Public() {
		t.Fatal("LS2 X25519 key changed across private-state import")
	}
}

func TestP384LocalDestinationGenerateSignRoundTripAndOffline(t *testing.T) {
	destination, err := GenerateP384LocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()

	identity, err := destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	if identity.EncodedLen() != IdentityBaseLength+CertificateHeader+4 {
		t.Fatalf("P-384 identity len = %d, want %d (0-byte KeyCert overflow)", identity.EncodedLen(), IdentityBaseLength+CertificateHeader+4)
	}
	if identity.SigningKeyType() != SigningECDSASHA384P384 || identity.CryptoKeyType() != CryptoElGamal {
		t.Fatalf("P-384 identity types = %d/%d, want %d/%d", identity.SigningKeyType(), identity.CryptoKeyType(), SigningECDSASHA384P384, CryptoElGamal)
	}
	if got := destination.SigningPublic(); got != nil {
		t.Fatalf("P-384 SigningPublic() = %x, want nil", got)
	}
	pubAny, err := destination.SigningPublicKey()
	if err != nil {
		t.Fatalf("SigningPublicKey: %v", err)
	}
	pubECDSA, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || pubECDSA.Curve != elliptic.P384() {
		t.Fatalf("SigningPublicKey = %T, want *ecdsa.PublicKey(P-384)", pubAny)
	}
	parsedAny, err := ParseSigningPublicKey(identity)
	if err != nil {
		t.Fatalf("ParseSigningPublicKey: %v", err)
	}
	parsedECDSA, ok := parsedAny.(*ecdsa.PublicKey)
	if !ok || !pubECDSA.Equal(parsedECDSA) {
		t.Fatalf("ParseSigningPublicKey mismatch: got %T, want equal P-384 public key", parsedAny)
	}

	msg := []byte("ivnp-p384-signature-roundtrip")
	sig, err := destination.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) != ecdsaP384SignatureSize {
		t.Fatalf("signature len = %d, want %d", len(sig), ecdsaP384SignatureSize)
	}
	if valid, verifyErr := identity.Verify(msg, sig); verifyErr != nil || !valid {
		t.Fatalf("identity.Verify = %t, %v", valid, verifyErr)
	}
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xff
	if valid, _ := identity.Verify(msg, badSig); valid {
		t.Fatal("identity.Verify accepted corrupted P-384 signature")
	}

	if _, _, blindErr := destination.EncryptedLeaseSetBlinding(time.Unix(1_750_000_000, 0), nil); !errors.Is(blindErr, ErrEncryptedSigningKey) {
		t.Fatalf("EncryptedLeaseSetBlinding on P-384 = %v, want ErrEncryptedSigningKey", blindErr)
	}

	encoded := make([]byte, destination.PrivateEncodedLen())
	defer clear(encoded)
	if _, err := destination.MarshalPrivateTo(encoded); err != nil {
		t.Fatalf("MarshalPrivateTo: %v", err)
	}
	imported, err := ImportLocalDestination(encoded)
	if err != nil {
		t.Fatalf("ImportLocalDestination(P-384): %v", err)
	}
	defer imported.ReleaseSensitive()
	if imported.Hash() != destination.Hash() || !bytes.Equal(imported.Destination(), destination.Destination()) {
		t.Fatal("P-384 private round-trip altered public destination")
	}
	importedSig, err := imported.Sign(msg)
	if err != nil {
		t.Fatalf("imported.Sign: %v", err)
	}
	if valid, verifyErr := identity.Verify(msg, importedSig); verifyErr != nil || !valid {
		t.Fatalf("imported signature verify = %t, %v", valid, verifyErr)
	}

	// Reject corrupted private scalar (zero or mismatched scalar).
	destLen := int(binary.BigEndian.Uint16(encoded[:2]))
	zeroed := append([]byte(nil), encoded...)
	clear(zeroed[2+destLen : 2+destLen+ecdsaP384PrivateKeySize])
	if _, err := ImportLocalDestination(zeroed); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("ImportLocalDestination(zero scalar) = %v, want ErrInvalidIdentity", err)
	}
	mismatched := append([]byte(nil), encoded...)
	mismatched[2+destLen+ecdsaP384PrivateKeySize-1] ^= 1
	if _, err := ImportLocalDestination(mismatched); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("ImportLocalDestination(mismatched scalar) = %v, want ErrInvalidIdentity", err)
	}

	// Verify P-384 long-term destination can authorize an offline Ed25519 transient key.
	tPub, tPriv, err := ed25519.GenerateKey(randomSource)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(tPriv)
	offline := OfflineSignature{
		Expires:   uint32(time.Now().Add(time.Hour).Unix()),
		Type:      SigningEdDSASHA512Ed25519,
		PublicKey: tPub,
	}
	content := make([]byte, offline.SignedContentLen())
	if _, err := offline.MarshalSignedContentTo(content); err != nil {
		t.Fatal(err)
	}
	offline.Signature, err = destination.Sign(content)
	if err != nil {
		t.Fatal(err)
	}
	offlineDest, err := ImportLocalDestinationOffline(zeroed, offline, tPriv.Seed())
	if err != nil {
		t.Fatalf("ImportLocalDestinationOffline(P-384): %v", err)
	}
	defer offlineDest.ReleaseSensitive()
	tSig, err := offlineDest.Sign(msg)
	if err != nil || len(tSig) != ed25519.SignatureSize || !ed25519.Verify(tPub, msg, tSig) {
		t.Fatalf("offline transient sign failed: len=%d err=%v", len(tSig), err)
	}

	clone, err := destination.Clone()
	if err != nil {
		t.Fatal(err)
	}
	defer clone.ReleaseSensitive()
	destination.ReleaseSensitive()
	if _, err := destination.Sign(msg); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("Sign after ReleaseSensitive = %v, want ErrSensitiveReleased", err)
	}
	if _, err := clone.Sign(msg); err != nil {
		t.Fatalf("clone.Sign after original release = %v", err)
	}
}

func TestParseSigningPublicKeyValidation(t *testing.T) {
	buildKeyCertIdentity := func(t *testing.T, sigType SigningKeyType, pub []byte) Identity {
		t.Helper()
		excess := max(len(pub)-128, 0)
		inline := min(len(pub), 128)
		raw := make([]byte, IdentityBaseLength+CertificateHeader+4+excess)
		copy(raw[IdentityBaseLength-inline:IdentityBaseLength], pub[:inline])
		raw[IdentityBaseLength] = byte(CertificateKey)
		binary.BigEndian.PutUint16(raw[IdentityBaseLength+1:IdentityBaseLength+3], uint16(4+excess))
		binary.BigEndian.PutUint16(raw[IdentityBaseLength+3:IdentityBaseLength+5], uint16(sigType))
		binary.BigEndian.PutUint16(raw[IdentityBaseLength+5:IdentityBaseLength+7], uint16(CryptoElGamal))
		copy(raw[IdentityBaseLength+7:], pub[inline:])
		id, n, err := ParseIdentity(raw)
		if err != nil || n != len(raw) {
			t.Fatalf("ParseIdentity(sigType=%d): n=%d err=%v", sigType, n, err)
		}
		return id
	}

	// Valid ECDSA P-256 and P-521 (with 4-byte KeyCert overflow across first + rest).
	for _, tc := range []struct {
		name      string
		sigType   SigningKeyType
		curve     elliptic.Curve
		ecdhCurve ecdh.Curve
	}{
		{"p256", SigningECDSASHA256P256, elliptic.P256(), ecdh.P256()},
		{"p521", SigningECDSASHA512P521, elliptic.P521(), ecdh.P521()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := tc.ecdhCurve.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			uncompressed := priv.PublicKey().Bytes()
			id := buildKeyCertIdentity(t, tc.sigType, uncompressed[1:])
			got, err := ParseSigningPublicKey(id)
			if err != nil {
				t.Fatalf("ParseSigningPublicKey(%s): %v", tc.name, err)
			}
			pub, ok := got.(*ecdsa.PublicKey)
			if !ok || pub.Curve != tc.curve {
				t.Fatalf("ParseSigningPublicKey(%s) = %T, want *ecdsa.PublicKey", tc.name, got)
			}
		})
	}

	// Reject all-zero and non-zero off-curve P-384 points.
	zeroP384 := buildKeyCertIdentity(t, SigningECDSASHA384P384, make([]byte, ecdsaP384PublicKeySize))
	if _, err := ParseSigningPublicKey(zeroP384); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("ParseSigningPublicKey(zero P-384) = %v, want ErrInvalidIdentity", err)
	}
	offCurve := make([]byte, ecdsaP384PublicKeySize)
	offCurve[47] = 1
	offCurve[95] = 2
	if _, err := ParseSigningPublicKey(buildKeyCertIdentity(t, SigningECDSASHA384P384, offCurve)); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("ParseSigningPublicKey(off-curve P-384) = %v, want ErrInvalidIdentity", err)
	}

	// Reject non-canonical (y = 2^255 - 1 >= p) and off-curve Edwards25519 encodings.
	badEd := bytes.Repeat([]byte{0xff}, ed25519.PublicKeySize)
	if _, err := ParseSigningPublicKey(buildKeyCertIdentity(t, SigningEdDSASHA512Ed25519, badEd)); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("ParseSigningPublicKey(non-canonical Ed25519) = %v, want ErrInvalidIdentity", err)
	}
	offCurveEd := make([]byte, ed25519.PublicKeySize)
	offCurveEd[0] = 2
	if _, err := ParseSigningPublicKey(buildKeyCertIdentity(t, SigningEdDSASHA512Ed25519, offCurveEd)); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("ParseSigningPublicKey(off-curve Ed25519) = %v, want ErrInvalidIdentity", err)
	}

	// Reject unsupported signing key types cleanly.
	dsaID := buildKeyCertIdentity(t, SigningDSASHA1, make([]byte, 128))
	if _, err := ParseSigningPublicKey(dsaID); !errors.Is(err, ErrUnsupportedSignature) {
		t.Fatalf("ParseSigningPublicKey(DSA-SHA1) = %v, want ErrUnsupportedSignature", err)
	}
}
