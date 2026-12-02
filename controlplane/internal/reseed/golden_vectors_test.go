package reseed

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

type su3GoldenFile struct {
	Spec               string `json:"spec"`
	SignerID           string `json:"signer_id"`
	Version            string `json:"version"`
	ValidAtUnix        int64  `json:"valid_at_unix"`
	NotBeforeUnix      int64  `json:"not_before_unix"`
	NotAfterUnix       int64  `json:"not_after_unix"`
	RSAModulusHex      string `json:"rsa_4096_modulus"`
	CertificatePEM     string `json:"certificate_pem"`
	ExpectedRouterFile string `json:"expected_router_file"`
	ExpectedRouterHash string `json:"expected_router_hash"`
	ZipPayloadHex      string `json:"zip_payload"`
	SU3ContainerHex    string `json:"su3_container"`
	ASN1WrongSignature string `json:"asn1_digestinfo_wrong_signature"`
}

func decodeSU3Hex(t testing.TB, field, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex %s: %v", field, err)
	}
	return raw
}

func TestReseedSU3GoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "su3_vectors.json"))
	if err != nil {
		t.Fatalf("read SU3 golden vectors: %v", err)
	}
	var golden su3GoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal SU3 golden vectors: %v", err)
	}

	container := decodeSU3Hex(t, "su3_container", golden.SU3ContainerHex)
	wantZip := decodeSU3Hex(t, "zip_payload", golden.ZipPayloadHex)
	modulus := decodeSU3Hex(t, "rsa_4096_modulus", golden.RSAModulusHex)
	validAt := time.Unix(golden.ValidAtUnix, 0).UTC()

	t.Run("HeaderAndSignatureVerification", func(t *testing.T) {
		if len(container) < su3HeaderLen+su3RSASignatureLen {
			t.Fatalf("SU3 container too short: %d", len(container))
		}
		if !bytes.Equal(container[:6], []byte("I2Psu3")) {
			t.Fatalf("SU3 magic = %q, want I2Psu3", container[:6])
		}
		if gotType := foundation.SigningKeyType(binary.BigEndian.Uint16(container[8:10])); gotType != foundation.SigningRSASHA512_4096 {
			t.Fatalf("SU3 signing type = %d, want %d", gotType, foundation.SigningRSASHA512_4096)
		}
		if container[25] != su3FileTypeZIP || container[27] != su3ContentTypeReseed {
			t.Fatalf("SU3 file/content type = (%d, %d), want (%d, %d)", container[25], container[27], su3FileTypeZIP, su3ContentTypeReseed)
		}

		payload, signerID, signed, sig, sigType, err := ExtractSU3Payload(container, int64(len(wantZip)))
		if err != nil {
			t.Fatalf("ExtractSU3Payload: %v", err)
		}
		if signerID != golden.SignerID || sigType != foundation.SigningRSASHA512_4096 || len(sig) != su3RSASignatureLen {
			t.Fatalf("ExtractSU3Payload metadata = signer:%q type:%d sigLen:%d", signerID, sigType, len(sig))
		}
		if !bytes.Equal(payload, wantZip) {
			t.Fatal("extracted ZIP payload does not match golden fixture")
		}
		if len(signed)+len(sig) != len(container) {
			t.Fatalf("signed(%d) + sig(%d) != container(%d)", len(signed), len(sig), len(container))
		}

		signers, err := MergeSU3Signers(nil, [][]byte{[]byte(golden.CertificatePEM)}, validAt)
		if err != nil {
			t.Fatalf("MergeSU3Signers: %v", err)
		}
		signer, ok := signers[golden.SignerID]
		if !ok || !bytes.Equal(signer.PublicKey, modulus) {
			t.Fatalf("merged signer mismatch: found=%t", ok)
		}

		verified, err := VerifySU3At(container, signers, int64(len(wantZip)), validAt)
		if err != nil {
			t.Fatalf("VerifySU3At: %v", err)
		}
		if !bytes.Equal(verified, wantZip) {
			t.Fatal("verified ZIP bytes do not match golden fixture")
		}
	})

	t.Run("ZipRouterInfoExtraction", func(t *testing.T) {
		signers, err := MergeSU3Signers(nil, [][]byte{[]byte(golden.CertificatePEM)}, validAt)
		if err != nil {
			t.Fatalf("MergeSU3Signers: %v", err)
		}
		verified, err := VerifySU3At(container, signers, int64(len(wantZip)), validAt)
		if err != nil {
			t.Fatalf("VerifySU3At: %v", err)
		}
		reader, err := zip.NewReader(bytes.NewReader(verified), int64(len(verified)))
		if err != nil {
			t.Fatalf("zip.NewReader: %v", err)
		}
		if len(reader.File) != 1 || reader.File[0].Name != golden.ExpectedRouterFile {
			t.Fatalf("zip entries = %d, first=%q, want %q", len(reader.File), reader.File[0].Name, golden.ExpectedRouterFile)
		}
		riBytes, lease, err := readRouterInfo(reader.File[0])
		if err != nil {
			t.Fatalf("readRouterInfo: %v", err)
		}
		if lease != nil {
			t.Cleanup(lease.Release)
		}
		info, err := foundation.NetworkDatabaseParseRouterInfo(riBytes)
		if err != nil {
			t.Fatalf("ParseRouterInfo: %v", err)
		}
		if ok, err := info.Verify(); err != nil || !ok {
			t.Fatalf("extracted RouterInfo.Verify() = %t, %v", ok, err)
		}
		riHash := info.Hash()
		if got := hex.EncodeToString(riHash[:]); got != golden.ExpectedRouterHash {
			t.Fatalf("extracted RouterInfo hash = %s, want %s", got, golden.ExpectedRouterHash)
		}
		wantFile := "routerInfo-" + foundation.EncodeI2PBase64(riHash[:]) + ".dat"
		if reader.File[0].Name != wantFile {
			t.Fatalf("zip entry filename = %q, want %q", reader.File[0].Name, wantFile)
		}
	})

	t.Run("TamperAndTrustRejection", func(t *testing.T) {
		signers, err := MergeSU3Signers(nil, [][]byte{[]byte(golden.CertificatePEM)}, validAt)
		if err != nil {
			t.Fatalf("MergeSU3Signers: %v", err)
		}

		// 1-bit flip in SU3 magic bytes -> ErrSU3Malformed.
		badMagic := bytes.Clone(container)
		badMagic[0] ^= 0x01
		if _, err := VerifySU3At(badMagic, signers, int64(len(wantZip)), validAt); !errors.Is(err, ErrSU3Malformed) {
			t.Fatalf("VerifySU3At(bad magic) = %v, want ErrSU3Malformed", err)
		}

		// 1-bit flip in reserved zero header byte -> ErrSU3Malformed.
		badReserved := bytes.Clone(container)
		badReserved[30] ^= 0x01
		if _, err := VerifySU3At(badReserved, signers, int64(len(wantZip)), validAt); !errors.Is(err, ErrSU3Malformed) {
			t.Fatalf("VerifySU3At(bad reserved byte) = %v, want ErrSU3Malformed", err)
		}

		// 1-bit flip in ZIP content -> ErrSU3Signature.
		badContent := bytes.Clone(container)
		badContent[len(container)-su3RSASignatureLen-1] ^= 0x01
		if _, err := VerifySU3At(badContent, signers, int64(len(wantZip)), validAt); !errors.Is(err, ErrSU3Signature) {
			t.Fatalf("VerifySU3At(tampered content) = %v, want ErrSU3Signature", err)
		}

		// 1-bit flip in RSA-4096 signature -> ErrSU3Signature.
		badSig := bytes.Clone(container)
		badSig[len(badSig)-1] ^= 0x01
		if _, err := VerifySU3At(badSig, signers, int64(len(wantZip)), validAt); !errors.Is(err, ErrSU3Signature) {
			t.Fatalf("VerifySU3At(tampered signature) = %v, want ErrSU3Signature", err)
		}

		// ASN.1 DigestInfo SHA-512 RSA signature (non-NONEwithRSA) -> ErrSU3Signature.
		asn1Sig := decodeSU3Hex(t, "asn1_digestinfo_wrong_signature", golden.ASN1WrongSignature)
		badASN1 := bytes.Clone(container)
		copy(badASN1[len(badASN1)-su3RSASignatureLen:], asn1Sig)
		if _, err := VerifySU3At(badASN1, signers, int64(len(wantZip)), validAt); !errors.Is(err, ErrSU3Signature) {
			t.Fatalf("VerifySU3At(ASN.1 DigestInfo sig) = %v, want ErrSU3Signature", err)
		}

		// Expired certificate window -> ErrSU3Signer.
		afterExpiry := time.Unix(golden.NotAfterUnix+1, 0).UTC()
		if _, err := VerifySU3At(container, signers, int64(len(wantZip)), afterExpiry); !errors.Is(err, ErrSU3Signer) {
			t.Fatalf("VerifySU3At(expired signer) = %v, want ErrSU3Signer", err)
		}

		// Empty trusted signers map -> ErrSU3Signer.
		if _, err := VerifySU3At(container, map[string]SU3Signer{}, int64(len(wantZip)), validAt); !errors.Is(err, ErrSU3Signer) {
			t.Fatalf("VerifySU3At(untrusted signer) = %v, want ErrSU3Signer", err)
		}
	})
}
