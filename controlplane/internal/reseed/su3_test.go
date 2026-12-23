package reseed

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

func TestVerifySU3JavaNONEwithRSAPKCS1v15(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	version, signerID, content := bytes.Repeat([]byte{'1'}, su3MinimumVersion), []byte("test-signer"), []byte("zip payload")
	header := make([]byte, su3HeaderLen)
	copy(header[:7], []byte{'I', '2', 'P', 's', 'u', '3', 0})
	binary.BigEndian.PutUint16(header[8:10], uint16(foundation.SigningRSASHA512_4096))
	binary.BigEndian.PutUint16(header[10:12], su3RSASignatureLen)
	header[13], header[15] = byte(len(version)), byte(len(signerID))
	binary.BigEndian.PutUint64(header[16:24], uint64(len(content)))
	header[25], header[27] = su3FileTypeZIP, su3ContentTypeReseed
	signed := append(append(append([]byte{}, header...), version...), signerID...)
	signed = append(signed, content...)
	digest := sha512.Sum512(signed)
	signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.Hash(0), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	container := append(append([]byte(nil), signed...), signature...)
	signers := map[string]SU3Signer{"test-signer": {SigningType: foundation.SigningRSASHA512_4096, PublicKey: private.N.FillBytes(make([]byte, su3RSASignatureLen))}}
	verified, err := VerifySU3(container, signers, int64(len(content)))
	if err != nil || !bytes.Equal(verified, content) {
		t.Fatalf("VerifySU3() = %q, %v", verified, err)
	}

	rawSign := func(encoded []byte) []byte {
		t.Helper()
		return new(big.Int).Exp(new(big.Int).SetBytes(encoded), private.D, private.N).FillBytes(make([]byte, su3RSASignatureLen))
	}
	validEncoded := make([]byte, su3RSASignatureLen)
	validEncoded[1] = 1
	separator := len(validEncoded) - len(digest) - 1
	for index := 2; index < separator; index++ {
		validEncoded[index] = 0xff
	}
	copy(validEncoded[separator+1:], digest[:])

	allZeroPrefix := make([]byte, su3RSASignatureLen)
	copy(allZeroPrefix[len(allZeroPrefix)-len(digest):], digest[:])
	asn1Signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA512, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	brokenPadding := append([]byte(nil), validEncoded...)
	brokenPadding[20] = 0
	shortPadding := make([]byte, su3RSASignatureLen)
	shortPadding[1] = 1
	for index := 2; index < 9; index++ {
		shortPadding[index] = 0xff
	}
	copy(shortPadding[10:], digest[:])
	tamperedDigest := append([]byte(nil), validEncoded...)
	tamperedDigest[len(tamperedDigest)-1] ^= 1

	for name, invalidSignature := range map[string][]byte{
		"all-zero prefix":  rawSign(allZeroPrefix),
		"ASN.1 DigestInfo": asn1Signature,
		"non-FF padding":   rawSign(brokenPadding),
		"fewer than 8 FF":  rawSign(shortPadding),
		"digest tamper":    rawSign(tamperedDigest),
	} {
		t.Run(name, func(t *testing.T) {
			tampered := append(append([]byte(nil), signed...), invalidSignature...)
			if _, err := VerifySU3(tampered, signers, int64(len(content))); !errors.Is(err, ErrSU3Signature) {
				t.Fatalf("VerifySU3() error = %v, want ErrSU3Signature", err)
			}
		})
	}

	tamperedContent := append([]byte(nil), container...)
	tamperedContent[len(signed)-1] ^= 1
	if _, err := VerifySU3(tamperedContent, signers, int64(len(content))); !errors.Is(err, ErrSU3Signature) {
		t.Fatalf("content digest tamper error = %v, want ErrSU3Signature", err)
	}
}

func TestDefaultSU3SignersLoadExactCertificateNames(t *testing.T) {
	// Pinned inside every embedded certificate's validity window so the count
	// does not change as certificates expire.
	signers, err := DefaultSU3SignersAt(time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) != 19 {
		t.Fatalf("default signer count = %d, want 19", len(signers))
	}
	for _, signerID := range []string{
		"admin@likogan.dev",
		"reseedserver@mail.i2p",
		"reseed@diva.exchange",
		"less@gosuda.org",
		"reseed-net105@ivnp.invalid",
	} {
		signer, found := signers[signerID]
		if !found || signer.SigningType != foundation.SigningRSASHA512_4096 || len(signer.PublicKey) != su3RSASignatureLen {
			t.Fatalf("default signer %q = %#v, found=%t", signerID, signer, found)
		}
	}
}

func TestDefaultSU3SignersRejectCertificatesOutsideInjectedTime(t *testing.T) {
	if _, err := DefaultSU3SignersAt(time.Unix(0, 0)); !errors.Is(err, ErrDefaultSigners) {
		t.Fatalf("DefaultSU3SignersAt() error = %v, want ErrDefaultSigners", err)
	}
}

// The embedded set must survive the expiry of any single certificate: the
// expired signer is dropped and every other valid signer is still returned.
func TestDefaultSU3SignersSkipExpiredEmbeddedCertificate(t *testing.T) {
	entries, err := fs.ReadDir(certificates, "certs")
	if err != nil {
		t.Fatal(err)
	}
	parsed := make([]*x509.Certificate, 0, len(entries))
	for _, entry := range entries {
		contents, err := fs.ReadFile(certificates, "certs/"+entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(contents)
		if block == nil {
			t.Fatalf("%s: no PEM block", entry.Name())
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("%s: %v", entry.Name(), err)
		}
		parsed = append(parsed, certificate)
	}
	earliest := parsed[0]
	for _, certificate := range parsed[1:] {
		if certificate.NotAfter.Before(earliest.NotAfter) {
			earliest = certificate
		}
	}
	at := earliest.NotAfter.Add(time.Second)
	want := 0
	for _, certificate := range parsed {
		if !at.Before(certificate.NotBefore) && !at.After(certificate.NotAfter) {
			want++
		}
	}
	if want == 0 || want == len(parsed) {
		t.Fatalf("fixture: %d of %d embedded certificates valid at %s", want, len(parsed), at)
	}

	signers, err := DefaultSU3SignersAt(at)
	if err != nil {
		t.Fatalf("DefaultSU3SignersAt(%s) error = %v, want remaining signers", at, err)
	}
	if len(signers) != want {
		t.Fatalf("DefaultSU3SignersAt(%s) returned %d signers, want %d", at, len(signers), want)
	}
	if _, found := signers[earliest.Subject.CommonName]; found {
		t.Fatalf("expired signer %q still trusted at %s", earliest.Subject.CommonName, at)
	}
}

func TestMergeSU3SignersAdmitsCustomPEMCertificate(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "custom-reseed@internal.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	merged, err := MergeSU3Signers(nil, [][]byte{pemBytes}, now)
	if err != nil {
		t.Fatalf("MergeSU3Signers() error = %v", err)
	}
	signer, ok := merged["custom-reseed@internal.example"]
	if !ok || signer.SigningType != foundation.SigningRSASHA512_4096 || len(signer.PublicKey) != su3RSASignatureLen {
		t.Fatalf("merged signer = %#v, ok=%t", signer, ok)
	}
	if _, err := MergeSU3Signers(nil, [][]byte{[]byte("invalid-pem")}, now); !errors.Is(err, ErrSignerCertificate) {
		t.Fatalf("invalid PEM error = %v, want ErrSignerCertificate", err)
	}
}
