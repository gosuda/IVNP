package identity

import (
	"bytes"
	"errors"
	"testing"
)

func TestParseIdentityEd25519X25519(t *testing.T) {
	wire := make([]byte, IdentityBaseLength+7)
	for i := range wire[:32] {
		wire[i] = byte(i + 1)
	}
	for i := range wire[352:384] {
		wire[i] = byte(i)
	}
	wire[384] = byte(CertificateKey)
	wire[385], wire[386] = 0, 4
	wire[387], wire[388] = 0, byte(SigningEdDSASHA512Ed25519)
	wire[389], wire[390] = 0, byte(CryptoX25519)

	identity, n, err := ParseIdentity(wire)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(wire) || identity.EncodedLen() != len(wire) {
		t.Fatalf("parsed length = %d/%d, want %d", n, identity.EncodedLen(), len(wire))
	}
	if identity.SigningKeyType() != SigningEdDSASHA512Ed25519 || identity.CryptoKeyType() != CryptoX25519 {
		t.Fatalf("key types = %d/%d", identity.SigningKeyType(), identity.CryptoKeyType())
	}
	crypto, cryptoExtra := identity.CryptoKeyParts()
	if len(crypto) != 32 || len(cryptoExtra) != 0 || !bytes.Equal(crypto, wire[:32]) {
		t.Fatalf("crypto key parts = %x / %x", crypto, cryptoExtra)
	}
	signing, signingExtra := identity.SigningKeyParts()
	if len(signing) != 32 || len(signingExtra) != 0 || !bytes.Equal(signing, wire[352:384]) {
		t.Fatalf("signing key parts = %x / %x", signing, signingExtra)
	}
	if got, want := identity.Hash(), Sum(wire); got != want {
		t.Fatalf("identity hash = %x, want %x", got, want)
	}
}

func TestParseIdentityP521ReadsCertificateOverflow(t *testing.T) {
	wire := make([]byte, IdentityBaseLength+11)
	for i := range wire[256:384] {
		wire[i] = byte(i)
	}
	wire[384] = byte(CertificateKey)
	wire[385], wire[386] = 0, 8
	wire[387], wire[388] = 0, byte(SigningECDSASHA512P521)
	wire[389], wire[390] = 0, byte(CryptoElGamal)
	copy(wire[391:], []byte{0xaa, 0xbb, 0xcc, 0xdd})

	identity, _, err := ParseIdentity(wire)
	if err != nil {
		t.Fatal(err)
	}
	first, rest := identity.SigningKeyParts()
	if !bytes.Equal(first, wire[256:384]) || !bytes.Equal(rest, wire[391:]) {
		t.Fatalf("P521 key parts do not preserve key order")
	}
}

func TestParseIdentityRejectsBadKeyCertificateLength(t *testing.T) {
	wire := make([]byte, IdentityBaseLength+7)
	wire[384] = byte(CertificateKey)
	wire[385], wire[386] = 0, 4
	wire[387], wire[388] = 0, byte(SigningECDSASHA512P521)
	wire[389], wire[390] = 0, byte(CryptoElGamal)
	if _, _, err := ParseIdentity(wire); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("ParseIdentity() error = %v, want ErrInvalidIdentity", err)
	}
}

func TestParseIdentityRejectsRemovedCryptoType5(t *testing.T) {
	for _, kt := range []CryptoKeyType{CryptoMLKEM512X25519, CryptoMLKEM768X25519, CryptoMLKEM1024X25519} {
		if _, ok := kt.PublicKeyLen(); ok {
			t.Fatalf("ML-KEM crypto type %d has a KeysAndCert public-key length", kt)
		}
		if n, ok := kt.LeaseSetPublicKeyLen(); !ok || n != 32 {
			t.Fatalf("LeaseSetPublicKeyLen(%d) = (%d, %t), want (32, true)", kt, n, ok)
		}
		wire := make([]byte, IdentityBaseLength+7)
		wire[384] = byte(CertificateKey)
		wire[385], wire[386] = 0, 4
		wire[387], wire[388] = 0, byte(SigningEdDSASHA512Ed25519)
		wire[389], wire[390] = 0, byte(kt)
		if _, _, err := ParseIdentity(wire); !errors.Is(err, ErrUnknownKeyType) {
			t.Fatalf("ParseIdentity(type %d) error = %v, want ErrUnknownKeyType", kt, err)
		}
	}
}

func TestMappingRoundTripAndCanonicalValidation(t *testing.T) {
	entries := []MappingEntry{
		{Key: []byte("caps"), Value: []byte("f")},
		{Key: []byte("netId"), Value: []byte("2")},
	}
	n, err := MappingEncodedLen(entries)
	if err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, n)
	if got, err := MarshalMappingTo(wire, entries); err != nil || got != n {
		t.Fatalf("MarshalMappingTo() = %d, %v; want %d, nil", got, err, n)
	}
	mapping, consumed, err := ParseMapping(wire)
	if err != nil || consumed != n {
		t.Fatalf("ParseMapping() = %d, %v", consumed, err)
	}
	if err := mapping.ValidateCanonical(); err != nil {
		t.Fatal(err)
	}
	it := mapping.Iterator()
	key, value, ok, err := it.Next()
	if err != nil || !ok || string(key) != "caps" || string(value) != "f" {
		t.Fatalf("first mapping entry = %q=%q, %t, %v", key, value, ok, err)
	}
	canonical, consumed, err := ParseCanonicalMapping(wire)
	if err != nil || consumed != n {
		t.Fatalf("ParseCanonicalMapping() = %d, %v", consumed, err)
	}
	if got, found, err := canonical.LookupCanonical([]byte("caps")); err != nil || !found || string(got) != "f" {
		t.Fatalf("LookupCanonical(caps) = %q, %t, %v", got, found, err)
	}
	if got, found, err := canonical.LookupCanonical([]byte("netId")); err != nil || !found || string(got) != "2" {
		t.Fatalf("LookupCanonical(netId) = %q, %t, %v", got, found, err)
	}
	for _, missing := range []string{"aaa", "host", "zzz"} {
		if got, found, err := canonical.LookupCanonical([]byte(missing)); err != nil || found || got != nil {
			t.Fatalf("LookupCanonical(%q) = %q, %t, %v", missing, got, found, err)
		}
	}
	unsorted := []byte{0, 12, 1, 'z', '=', 1, '1', ';', 1, 'a', '=', 1, '2', ';'}
	if _, _, err := ParseCanonicalMapping(unsorted); !errors.Is(err, ErrUnsortedMapping) {
		t.Fatalf("ParseCanonicalMapping(unsorted) = %v, want ErrUnsortedMapping", err)
	}
	duplicate := []byte{0, 12, 1, 'a', '=', 1, '1', ';', 1, 'a', '=', 1, '2', ';'}
	if _, _, err := ParseCanonicalMapping(duplicate); !errors.Is(err, ErrUnsortedMapping) {
		t.Fatalf("ParseCanonicalMapping(duplicate) = %v, want ErrUnsortedMapping", err)
	}
}

func TestMappingRejectsNonCanonicalEntries(t *testing.T) {
	entries := []MappingEntry{
		{Key: []byte("z"), Value: []byte("1")},
		{Key: []byte("a"), Value: []byte("2")},
	}
	if _, err := MappingEncodedLen(entries); !errors.Is(err, ErrUnsortedMapping) {
		t.Fatalf("MappingEncodedLen() error = %v, want ErrUnsortedMapping", err)
	}
	if _, _, err := ParseMapping([]byte{0, 3, 1, 'a', '='}); !errors.Is(err, ErrInvalidMapping) {
		t.Fatalf("ParseMapping(truncated) error = %v, want ErrInvalidMapping", err)
	}
}

func TestLookupCanonicalFallsBackToLinearScanOnNonCanonicalMapping(t *testing.T) {
	unsorted := []byte{
		0, 18,
		1, 'z', '=', 1, '1', ';',
		1, 'a', '=', 1, '2', ';',
		1, 'm', '=', 1, '3', ';',
	}
	parsed, consumed, err := ParseMapping(unsorted)
	if err != nil || consumed != len(unsorted) {
		t.Fatalf("ParseMapping(unsorted) = %d, %v", consumed, err)
	}
	if parsed.canonical {
		t.Fatal("ParseMapping marked unsorted mapping as canonical")
	}
	sliced, consumed, err := SliceMapping(unsorted)
	if err != nil || consumed != len(unsorted) {
		t.Fatalf("SliceMapping(unsorted) = %d, %v", consumed, err)
	}
	if sliced.canonical {
		t.Fatal("SliceMapping marked mapping as canonical")
	}
	for name, m := range map[string]Mapping{"parsed": parsed, "sliced": sliced} {
		for key, want := range map[string]string{"a": "2", "m": "3", "z": "1"} {
			got, found, lookupErr := m.LookupCanonical([]byte(key))
			if lookupErr != nil || !found || string(got) != want {
				t.Fatalf("%s.LookupCanonical(%q) = %q, %t, %v; want %q, true, nil", name, key, got, found, lookupErr, want)
			}
		}
		for _, missing := range []string{"0", "b", "zz"} {
			got, found, lookupErr := m.LookupCanonical([]byte(missing))
			if lookupErr != nil || found || got != nil {
				t.Fatalf("%s.LookupCanonical(%q) = %q, %t, %v; want nil, false, nil", name, missing, got, found, lookupErr)
			}
		}
	}

	sorted := []byte{
		0, 12,
		1, 'a', '=', 1, '2', ';',
		1, 'z', '=', 1, '1', ';',
	}
	canonical, _, err := ParseCanonicalMapping(sorted)
	if err != nil {
		t.Fatal(err)
	}
	if !canonical.canonical {
		t.Fatal("ParseCanonicalMapping did not mark mapping as canonical")
	}
}

func TestEncodersRejectUnsignedLengthOverflow(t *testing.T) {
	certificate := Certificate{Type: CertificateHashCash, Payload: make([]byte, 1<<16)}
	if _, err := certificate.MarshalTo(make([]byte, certificate.EncodedLen())); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("certificate length overflow error = %v, want ErrInvalidCertificate", err)
	}

	entries := make([]MappingEntry, 128)
	for i := range entries {
		key := make([]byte, 255)
		key[len(key)-1] = byte(i)
		entries[i] = MappingEntry{Key: key, Value: make([]byte, 255)}
	}
	if _, err := MappingEncodedLen(entries); !errors.Is(err, ErrInvalidMapping) {
		t.Fatalf("mapping size overflow error = %v, want ErrInvalidMapping", err)
	}
}

func BenchmarkParseIdentityEd25519X25519(b *testing.B) {
	wire := make([]byte, IdentityBaseLength+7)
	wire[384] = byte(CertificateKey)
	wire[385], wire[386] = 0, 4
	wire[387], wire[388] = 0, byte(SigningEdDSASHA512Ed25519)
	wire[389], wire[390] = 0, byte(CryptoX25519)
	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = ParseIdentity(wire)
	}
}
