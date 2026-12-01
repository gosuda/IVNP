package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"gosuda.org/ivnp/cryptography"
)

func TestGenerateAddress(t *testing.T) {
	encoded, wantHash, public, private, err := GenerateAddress()
	if err != nil {
		t.Fatal(err)
	}
	if len(public) != ed25519.PublicKeySize || len(private) != ed25519.PrivateKeySize {
		t.Fatalf("key lengths = %d, %d", len(public), len(private))
	}
	if !bytes.Equal(private.Public().(ed25519.PublicKey), public) {
		t.Fatal("private key does not match returned public key")
	}

	encoding := base64.NewEncoding(i2pBase64Alphabet)
	raw := make([]byte, encoding.DecodedLen(len(encoded)))
	n, err := encoding.Decode(raw, encoded)
	if err != nil {
		t.Fatalf("decode destination: %v", err)
	}
	raw = raw[:n]
	if got := encoding.EncodeToString(raw); got != string(encoded) {
		t.Fatalf("base64 round trip = %q, want %q", got, encoded)
	}

	identity, consumed, err := ParseIdentity(raw)
	if err != nil {
		t.Fatalf("parse generated Destination: %v", err)
	}
	if consumed != len(raw) {
		t.Fatalf("parsed length = %d, want %d", consumed, len(raw))
	}
	if certificate := identity.Certificate(); certificate.Type != CertificateKey || !bytes.Equal(certificate.Payload, []byte{0, byte(SigningEdDSASHA512Ed25519), 0, byte(CryptoElGamal)}) {
		t.Fatalf("certificate = type %d payload %x", certificate.Type, certificate.Payload)
	}
	if identity.SigningKeyType() != SigningEdDSASHA512Ed25519 || identity.CryptoKeyType() != CryptoElGamal {
		t.Fatalf("key types = signing %d crypto %d", identity.SigningKeyType(), identity.CryptoKeyType())
	}
	first, rest := identity.SigningKeyParts()
	if len(rest) != 0 || !bytes.Equal(first, public) || !bytes.Equal(raw[352:384], public) {
		t.Fatal("Ed25519 public key is not in the legacy signing-key field")
	}
	if got := identity.Hash(); got != wantHash {
		t.Fatalf("hash = %x, want %x", got, wantHash)
	}
}

func TestLocalAddressB32AndDestinationParser(t *testing.T) {
	address, err := GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := ParseDestination(address.Destination)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Hash() != address.Hash {
		t.Fatalf("parsed hash = %x, want %x", identity.Hash(), address.Hash)
	}
	if got, want := address.B32(), B32(address.Hash); got != want {
		t.Fatalf("B32() = %q, want %q", got, want)
	}
}

func TestI2PBase64RoundTripsPaddedAndUnpaddedValues(t *testing.T) {
	raw := []byte{0xff, 0xee, 0xdd, 0xcc, 0xbb}
	encoded := EncodeI2PBase64(raw)
	for _, value := range []string{encoded, strings.TrimRight(encoded, "=")} {
		decoded, err := DecodeI2PBase64([]byte(value))
		if err != nil || !bytes.Equal(decoded, raw) {
			t.Fatalf("DecodeI2PBase64(%q) = %x, %v", value, decoded, err)
		}
		var dst [16]byte
		decodedTo, err := DecodeI2PBase64To(dst[:], []byte(value))
		if err != nil || !bytes.Equal(decodedTo, raw) {
			t.Fatalf("DecodeI2PBase64To(%q) = %x, %v", value, decodedTo, err)
		}
	}
	if got, err := DecodeI2PBase64To(make([]byte, 4), nil); err != nil || len(got) != 0 {
		t.Fatalf("DecodeI2PBase64To(nil) = %x, %v", got, err)
	}
	if _, err := DecodeI2PBase64To(make([]byte, 2), []byte(encoded)); !errors.Is(err, ErrDestinationSmall) {
		t.Fatalf("DecodeI2PBase64To(small) = %v, want ErrDestinationSmall", err)
	}
	if _, err := DecodeI2PBase64([]byte("!!!=")); err == nil {
		t.Fatal("DecodeI2PBase64 accepted corrupt padded input")
	}
	if _, err := DecodeI2PBase64([]byte("!!!")); err == nil {
		t.Fatal("DecodeI2PBase64 accepted corrupt unpadded input")
	}
}

func TestDecodedI2PBase64LenAndOverlappingDecodeTo(t *testing.T) {
	lenCases := []struct {
		encodedLen int
		want       int
	}{
		{-1, 0},
		{0, 0},
		{1, 0},
		{2, 1},
		{3, 2},
		{4, 3},
		{6, 4},
		{7, 5},
		{8, 6},
		{1367, 1025},
	}
	for _, tc := range lenCases {
		if got := DecodedI2PBase64Len(tc.encodedLen); got != tc.want {
			t.Fatalf("DecodedI2PBase64Len(%d) = %d, want %d", tc.encodedLen, got, tc.want)
		}
	}

	raw := make([]byte, 96)
	for i := range raw {
		raw[i] = byte(i*13 + 7)
	}
	encoded := []byte(EncodeI2PBase64(raw))
	decodedMax := DecodedI2PBase64Len(len(encoded))

	// Test every overlapping alignment: dst before encoded, exact start, and dst starting at positive offsets inside encoded.
	for _, dstOffset := range []int{0, 1, 2, 3, 4, 8, 16} {
		const srcOffset = 4
		buf := make([]byte, srcOffset+len(encoded)+dstOffset+decodedMax)
		copy(buf[srcOffset:], encoded)
		encSlice := buf[srcOffset : srcOffset+len(encoded)]
		dstSlice := buf[dstOffset : dstOffset+decodedMax]
		got, err := DecodeI2PBase64To(dstSlice, encSlice)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("overlap dstOffset=%d: DecodeI2PBase64To() len=%d err=%v, want %d matching bytes", dstOffset, len(got), err, len(raw))
		}
	}

	// Test in-place decode when primary encoding fails and secondary fallback succeeds (padded input with trailing newline).
	fallbackRaw := []byte{0x01, 0x02, 0x03, 0x04}
	fallbackEnc := []byte(EncodeI2PBase64(fallbackRaw) + "\n")
	inPlaceFallback := append([]byte(nil), fallbackEnc...)
	gotFallback, err := DecodeI2PBase64To(inPlaceFallback[:DecodedI2PBase64Len(len(inPlaceFallback))], inPlaceFallback)
	if err != nil || !bytes.Equal(gotFallback, fallbackRaw) {
		t.Fatalf("in-place fallback DecodeI2PBase64To() = %x, %v; want %x, nil", gotFallback, err, fallbackRaw)
	}

	// Test large overlapping input exceeding the 1024-byte stack scratch buffer.
	largeRaw := make([]byte, 900)
	for i := range largeRaw {
		largeRaw[i] = byte(i * 31)
	}
	largeEnc := []byte(EncodeI2PBase64(largeRaw))
	largeBuf := make([]byte, len(largeEnc)+DecodedI2PBase64Len(len(largeEnc)))
	copy(largeBuf, largeEnc)
	gotLarge, err := DecodeI2PBase64To(largeBuf[2:2+DecodedI2PBase64Len(len(largeEnc))], largeBuf[:len(largeEnc)])
	if err != nil || !bytes.Equal(gotLarge, largeRaw) {
		t.Fatalf("large overlap DecodeI2PBase64To() len=%d err=%v, want %d matching bytes", len(gotLarge), err, len(largeRaw))
	}

	// Verify zero heap allocations for both disjoint and stack-sized overlapping decode.
	disjointDst := make([]byte, decodedMax)
	if allocs := testing.AllocsPerRun(50, func() {
		if _, decErr := DecodeI2PBase64To(disjointDst, encoded); decErr != nil {
			t.Fatal(decErr)
		}
	}); allocs != 0 {
		t.Fatalf("disjoint DecodeI2PBase64To allocs = %v, want 0", allocs)
	}
	overlapBuf := make([]byte, len(encoded)+decodedMax)
	if allocs := testing.AllocsPerRun(50, func() {
		copy(overlapBuf, encoded)
		if _, decErr := DecodeI2PBase64To(overlapBuf[2:2+decodedMax], overlapBuf[:len(encoded)]); decErr != nil {
			t.Fatal(decErr)
		}
	}); allocs != 0 {
		t.Fatalf("small overlap DecodeI2PBase64To allocs = %v, want 0", allocs)
	}
}

func TestB32MatchesStdBase32Lower(t *testing.T) {
	var h Hash
	for i := range h {
		h[i] = byte(i * 7)
	}
	want := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:])) + ".b32.i2p"
	if got := B32(h); got != want {
		t.Fatalf("B32() = %q, want %q", got, want)
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = B32(h) }); allocs > 1 {
		t.Fatalf("B32 allocs = %v, want <= 1", allocs)
	}
}

func TestGenerateLocalAddressIncludesElGamalPublicKey(t *testing.T) {
	address, err := GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.NewEncoding(i2pBase64Alphabet)
	raw := make([]byte, encoding.DecodedLen(len(address.Destination)))
	n, err := encoding.Decode(raw, address.Destination)
	if err != nil {
		t.Fatal(err)
	}
	identity, consumed, err := ParseIdentity(raw[:n])
	if err != nil || consumed != n {
		t.Fatalf("parse generated local Destination: %v, %d", err, consumed)
	}
	encryptionPublic, rest := identity.CryptoKeyParts()
	if len(rest) != 0 || !bytes.Equal(encryptionPublic, address.EncryptionPublic[:]) {
		t.Fatal("legacy encryption field does not contain returned ElGamal public key")
	}
	var plain [222]byte
	plain[0] = 1
	ciphertext, err := cryptography.EncryptElGamal(make([]byte, cryptography.ElGamalCiphertextSize), address.EncryptionPublic, plain[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cryptography.DecryptElGamal(make([]byte, len(plain)), address.EncryptionPrivate, ciphertext); err != nil {
		t.Fatalf("returned ElGamal private key does not decrypt: %v", err)
	}
}

func TestGenerateAddressProducesDistinctHashes(t *testing.T) {
	_, first, _, _, err := GenerateAddress()
	if err != nil {
		t.Fatal(err)
	}
	_, second, _, _, err := GenerateAddress()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("generated Destinations have the same hash")
	}
}

func TestGenerateLocalRouterAddressCreatesCanonicalX25519Identity(t *testing.T) {
	address, err := GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := address.Identity()
	if err != nil {
		t.Fatal(err)
	}
	if identity.Hash() != address.Hash || address.IdentityHash() != address.Hash {
		t.Fatalf("identity hash = %x, owner hash = %x", identity.Hash(), address.Hash)
	}
	if identity.SigningKeyType() != SigningEdDSASHA512Ed25519 || identity.CryptoKeyType() != CryptoX25519 {
		t.Fatalf("key types = %d/%d", identity.SigningKeyType(), identity.CryptoKeyType())
	}
	if certificate := identity.Certificate(); certificate.Type != CertificateKey ||
		!bytes.Equal(certificate.Payload, []byte{0, byte(SigningEdDSASHA512Ed25519), 0, byte(CryptoX25519)}) {
		t.Fatalf("certificate = type %d payload %x", certificate.Type, certificate.Payload)
	}
	crypto, cryptoRest := identity.CryptoKeyParts()
	if len(cryptoRest) != 0 || !bytes.Equal(crypto, address.X25519Public[:]) {
		t.Fatal("RouterIdentity crypto key does not contain the X25519 public key")
	}
	derived, err := ecdh.X25519().NewPrivateKey(address.X25519Private[:])
	if err != nil || !bytes.Equal(derived.PublicKey().Bytes(), address.X25519Public[:]) {
		t.Fatal("X25519 private key does not match RouterIdentity public key")
	}
	signing, signingRest := identity.SigningKeyParts()
	if len(signingRest) != 0 || !bytes.Equal(signing, address.SigningPublic) {
		t.Fatal("RouterIdentity signing key does not contain the Ed25519 public key")
	}
	message := []byte("router identity signature")
	if !ed25519.Verify(address.SigningPublic, message, ed25519.Sign(address.SigningPrivate, message)) {
		t.Fatal("RouterIdentity signing private key does not match its public key")
	}
	encoded := address.Base64()
	parsed, err := ParseDestination([]byte(encoded))
	if err != nil || !bytes.Equal(parsed.Bytes(), address.RouterIdentity) {
		t.Fatalf("canonical RouterIdentity base64 parse = %v", err)
	}
}
