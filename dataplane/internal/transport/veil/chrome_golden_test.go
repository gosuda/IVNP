package veil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"
)

const (
	// Exact FoxIO JA4 fingerprints captured from Google Chrome 158.0.8127.91 on macOS.
	goldenChrome158TCPJA4  = "t13d1517h2_8daaf6152771_cb7bf5808d99"
	goldenChrome158QUICJA4 = "q13d0312h3_55b375c5d22e_178839b6cec1"
)

func TestGoldenChrome158TCPClientHelloJA4AndWireShape(t *testing.T) {
	var randomBytes, x25519Pub, legacySID [32]byte
	for i := range 32 {
		randomBytes[i] = byte(0x10 + i)
		x25519Pub[i] = byte(0x40 + i)
		legacySID[i] = byte(0x80 + i)
	}

	detCH, err := BuildClientHello(ClientHelloParams{
		SNI:             "fonts.gstatic.com",
		ALPN:            []string{"h2", "http/1.1"},
		Random:          randomBytes,
		LegacySessionID: legacySID[:],
		KeyShareX25519:  x25519Pub,
		GREASE:          0x2a2a,
	})
	if err != nil {
		t.Fatalf("BuildClientHello deterministic TCP: %v", err)
	}
	ja4, _, err := ComputeJA4('t', detCH)
	if err != nil {
		t.Fatalf("ComputeJA4 TCP: %v", err)
	}
	if ja4 != goldenChrome158TCPJA4 {
		t.Fatalf("Chrome 158 TCP JA4 = %q, want %q", ja4, goldenChrome158TCPJA4)
	}
	assertChromeTCPWireDetails(t, detCH, x25519Pub)

	// Verify randomized/permuted ClientHellos preserve exact Chrome 158 JA4
	// while permuting extension order across connections.
	var firstOrder []uint16
	sawDifferentOrder := false
	for i := range 32 {
		var r, k, sid [32]byte
		_, _ = rand.Read(r[:])
		_, _ = rand.Read(k[:])
		_, _ = rand.Read(sid[:])
		ch, buildErr := BuildClientHello(ClientHelloParams{
			SNI:             "cdn.jsdelivr.net",
			ALPN:            []string{"h2", "http/1.1"},
			Random:          r,
			LegacySessionID: sid[:],
			KeyShareX25519:  k,
		})
		if buildErr != nil {
			t.Fatalf("BuildClientHello[%d]: %v", i, buildErr)
		}
		gotJA4, _, ja4Err := ComputeJA4('t', ch)
		if ja4Err != nil {
			t.Fatalf("ComputeJA4[%d]: %v", i, ja4Err)
		}
		if gotJA4 != goldenChrome158TCPJA4 {
			t.Fatalf("randomized TCP[%d] JA4 = %q, want %q", i, gotJA4, goldenChrome158TCPJA4)
		}
		assertChromeTCPWireDetails(t, ch, k)
		order := extractClientHelloExtTypes(t, ch)
		if i == 0 {
			firstOrder = order
		} else if !sameUint16Slice(firstOrder, order) {
			sawDifferentOrder = true
		}
	}
	if !sawDifferentOrder {
		t.Fatal("randomized Chrome 158 TCP ClientHellos did not permute extension order")
	}
}

func TestGoldenChrome158QUICClientHelloJA4AndWireShape(t *testing.T) {
	var randomBytes, x25519Pub [32]byte
	for i := range 32 {
		randomBytes[i] = byte(0x20 + i)
		x25519Pub[i] = byte(0x60 + i)
	}
	dummyTP := []byte{0x01, 0x02, 0x75, 0x30}

	detCH, err := BuildClientHello(ClientHelloParams{
		SNI:                 "fonts.gstatic.com",
		ALPN:                []string{"h3"},
		Random:              randomBytes,
		LegacySessionID:     nil,
		KeyShareX25519:      x25519Pub,
		QUICTransportParams: dummyTP,
		GREASE:              0x2a2a,
	})
	if err != nil {
		t.Fatalf("BuildClientHello deterministic QUIC: %v", err)
	}
	ja4, _, err := ComputeJA4('q', detCH)
	if err != nil {
		t.Fatalf("ComputeJA4 QUIC: %v", err)
	}
	if ja4 != goldenChrome158QUICJA4 {
		t.Fatalf("Chrome 158 QUIC JA4 = %q, want %q", ja4, goldenChrome158QUICJA4)
	}
	assertChromeQUICWireDetails(t, detCH, x25519Pub)

	var firstOrder []uint16
	sawDifferentOrder := false
	for i := range 32 {
		var r, k [32]byte
		_, _ = rand.Read(r[:])
		_, _ = rand.Read(k[:])
		ch, buildErr := BuildClientHello(ClientHelloParams{
			SNI:                 "fonts.gstatic.com",
			ALPN:                []string{"h3"},
			Random:              r,
			LegacySessionID:     nil,
			KeyShareX25519:      k,
			QUICTransportParams: dummyTP,
		})
		if buildErr != nil {
			t.Fatalf("BuildClientHello QUIC[%d]: %v", i, buildErr)
		}
		gotJA4, _, ja4Err := ComputeJA4('q', ch)
		if ja4Err != nil {
			t.Fatalf("ComputeJA4 QUIC[%d]: %v", i, ja4Err)
		}
		if gotJA4 != goldenChrome158QUICJA4 {
			t.Fatalf("randomized QUIC[%d] JA4 = %q, want %q", i, gotJA4, goldenChrome158QUICJA4)
		}
		assertChromeQUICWireDetails(t, ch, k)
		order := extractClientHelloExtTypes(t, ch)
		if i == 0 {
			firstOrder = order
		} else if !sameUint16Slice(firstOrder, order) {
			sawDifferentOrder = true
		}
	}
	if !sawDifferentOrder {
		t.Fatal("randomized Chrome 158 QUIC ClientHellos did not permute extension order")
	}
}

func TestGoldenChrome158ECDSABoundCertAndLegacyEd25519Compat(t *testing.T) {
	var authKey, transcriptHash [32]byte
	_, _ = rand.Read(authKey[:])
	_, _ = rand.Read(transcriptHash[:])
	now := time.Unix(1_760_000_000, 0).UTC()

	// 1. Chrome 158 default: ECDSA P-256 bound cert + ecdsa_secp256r1_sha256 (0x0403).
	ecdsaPriv, err := GenerateECDSAP256Key()
	if err != nil {
		t.Fatal(err)
	}
	ecdsaCertMsg, err := BuildBoundECDSACertificate("fonts.gstatic.com", authKey, ecdsaPriv, 1024, now)
	if err != nil {
		t.Fatalf("BuildBoundECDSACertificate: %v", err)
	}
	pubAny, err := VerifyBoundCertificateAny(ecdsaCertMsg, authKey)
	if err != nil {
		t.Fatalf("VerifyBoundCertificateAny ECDSA: %v", err)
	}
	if _, ok := pubAny.(*ecdsa.PublicKey); !ok {
		t.Fatalf("bound cert key type = %T, want *ecdsa.PublicKey", pubAny)
	}
	ecdsaCV, err := BuildECDSACertificateVerify(ecdsaPriv, transcriptHash)
	if err != nil {
		t.Fatalf("BuildECDSACertificateVerify: %v", err)
	}
	if scheme := binary.BigEndian.Uint16(ecdsaCV[4:6]); scheme != SigSchemeECDSAP256SHA256 {
		t.Fatalf("ECDSA CertificateVerify scheme = %#04x, want %#04x", scheme, SigSchemeECDSAP256SHA256)
	}
	if err := VerifyCertificateVerifyAny(ecdsaCV, pubAny, transcriptHash); err != nil {
		t.Fatalf("VerifyCertificateVerifyAny ECDSA: %v", err)
	}
	badKey := authKey
	badKey[0] ^= 0x01
	if _, err := VerifyBoundCertificateAny(ecdsaCertMsg, badKey); err == nil {
		t.Fatal("VerifyBoundCertificateAny accepted wrong authKey")
	}

	// 2. Legacy v0.10.5 compatibility: Ed25519 bound cert + ed25519 (0x0807).
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edCertMsg, err := BuildBoundCertificate("fonts.gstatic.com", authKey, edPub, edPriv, 650, now)
	if err != nil {
		t.Fatalf("BuildBoundCertificate Ed25519: %v", err)
	}
	edPubAny, err := VerifyBoundCertificateAny(edCertMsg, authKey)
	if err != nil {
		t.Fatalf("VerifyBoundCertificateAny Ed25519: %v", err)
	}
	if _, ok := edPubAny.(ed25519.PublicKey); !ok {
		t.Fatalf("legacy bound cert key type = %T, want ed25519.PublicKey", edPubAny)
	}
	edCV := BuildCertificateVerify(edPriv, transcriptHash)
	if err := VerifyCertificateVerifyAny(edCV, edPubAny, transcriptHash); err != nil {
		t.Fatalf("VerifyCertificateVerifyAny Ed25519: %v", err)
	}
}

func assertChromeTCPWireDetails(t *testing.T, ch []byte, wantX25519 [32]byte) {
	t.Helper()
	parsed, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello TCP: %v", err)
	}
	if len(parsed.LegacySessionID) != 32 || !parsed.SupportsTLS13 || !parsed.HasKeyShareX25519 || parsed.KeyShareX25519 != wantX25519 {
		t.Fatalf("unexpected TCP parsed fields: sidLen=%d tls13=%t ks=%t", len(parsed.LegacySessionID), parsed.SupportsTLS13, parsed.HasKeyShareX25519)
	}
	if parsed.OffersEd25519 {
		t.Fatal("Chrome 158 TCP ClientHello must not advertise Ed25519 (0x0807)")
	}
	ciphers, exts := parseRawClientHelloParts(t, ch)
	if len(ciphers) != 16 || !isValidGREASE(ciphers[0]) {
		t.Fatalf("TCP cipher count=%d first=%#04x, want 16 with leading GREASE", len(ciphers), ciphers[0])
	}
	if len(exts) != 19 || !isValidGREASE(exts[0].extType) || len(exts[0].payload) != 0 || !isValidGREASE(exts[len(exts)-1].extType) || !bytes.Equal(exts[len(exts)-1].payload, []byte{0x00}) {
		t.Fatalf("TCP extensions count=%d first=(%#04x,%dB) last=(%#04x,%x), want 19 wrapped in Chrome GREASE",
			len(exts), exts[0].extType, len(exts[0].payload), exts[len(exts)-1].extType, exts[len(exts)-1].payload)
	}
	assertChromeSharedExtensions(t, exts, wantX25519, "h2", true)
}

func assertChromeQUICWireDetails(t *testing.T, ch []byte, wantX25519 [32]byte) {
	t.Helper()
	parsed, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello QUIC: %v", err)
	}
	if len(parsed.LegacySessionID) != 0 || !parsed.SupportsTLS13 || !parsed.HasKeyShareX25519 || parsed.KeyShareX25519 != wantX25519 {
		t.Fatalf("unexpected QUIC parsed fields: sidLen=%d tls13=%t ks=%t", len(parsed.LegacySessionID), parsed.SupportsTLS13, parsed.HasKeyShareX25519)
	}
	if parsed.OffersEd25519 {
		t.Fatal("Chrome 158 QUIC ClientHello must not advertise Ed25519 (0x0807)")
	}
	ciphers, exts := parseRawClientHelloParts(t, ch)
	wantCiphers := []uint16{CipherSuiteAES128GCM, CipherSuiteAES256GCM, CipherSuiteChaCha20Poly1305}
	if !sameUint16Slice(ciphers, wantCiphers) {
		t.Fatalf("QUIC ciphers = %#x, want %#x (no TLS GREASE)", ciphers, wantCiphers)
	}
	if len(exts) != 12 {
		t.Fatalf("QUIC extensions count = %d, want 12 (no TLS GREASE)", len(exts))
	}
	for _, ext := range exts {
		if isValidGREASE(ext.extType) {
			t.Fatalf("QUIC ClientHello unexpectedly emitted TLS GREASE extension %#04x", ext.extType)
		}
	}
	assertChromeSharedExtensions(t, exts, wantX25519, "h3", false)
}

func assertChromeSharedExtensions(t *testing.T, exts []rawTLSExtension, wantX25519 [32]byte, wantALPS string, expectGREASEKS bool) {
	t.Helper()
	extMap := make(map[uint16][]byte, len(exts))
	for _, e := range exts {
		extMap[e.extType] = e.payload
	}
	// Trust Anchors (0xca34): exact 186-byte Chrome 158 payload.
	if got := extMap[ExtTrustAnchors]; !bytes.Equal(got, chromeTrustAnchorsPayload) {
		t.Fatalf("ext 0xca34 len=%d, want exact %dB Chrome 158 trust_anchors", len(got), len(chromeTrustAnchorsPayload))
	}
	// ALPS new codepoint (0x44cd).
	if got := extMap[ExtApplicationSettings]; !bytes.Equal(got, encodeALPNExtension([]string{wantALPS})) {
		t.Fatalf("ext 0x44cd = %x, want ALPS(%q)", got, wantALPS)
	}
	// ECH GREASE (0xfe0d): outer=0x00, kdf=0x0001, aead=0x0001, encLen=32, payloadLen in {144,176,208}.
	ech := extMap[ExtEncryptedClientHello]
	if len(ech) != 186 && len(ech) != 218 && len(ech) != 250 {
		t.Fatalf("ext 0xfe0d len = %d, want 186/218/250", len(ech))
	}
	if ech[0] != 0x00 || binary.BigEndian.Uint16(ech[1:3]) != 0x0001 || binary.BigEndian.Uint16(ech[3:5]) != 0x0001 || binary.BigEndian.Uint16(ech[6:8]) != 32 {
		t.Fatalf("ext 0xfe0d header malformed: %x", ech[:10])
	}
	// Key share (0x0033): valid FIPS 203 ML-KEM-768 encapsulation key + X25519 public key.
	ks := extMap[ExtKeyShare]
	if len(ks) < 2 {
		t.Fatal("missing key_share extension")
	}
	off := 2
	var foundMLKEM, foundX25519, foundGREASE bool
	for off+4 <= len(ks) {
		group := binary.BigEndian.Uint16(ks[off : off+2])
		kl := int(binary.BigEndian.Uint16(ks[off+2 : off+4]))
		val := ks[off+4 : off+4+kl]
		off += 4 + kl
		switch {
		case isValidGREASE(group):
			foundGREASE = true
		case group == GroupX25519MLKEM768:
			if kl != mlkem.EncapsulationKeySize768+32 {
				t.Fatalf("X25519MLKEM768 key_share len = %d, want %d", kl, mlkem.EncapsulationKeySize768+32)
			}
			if _, err := mlkem.NewEncapsulationKey768(val[:mlkem.EncapsulationKeySize768]); err != nil {
				t.Fatalf("X25519MLKEM768 encapsulation key invalid FIPS 203: %v", err)
			}
			if !bytes.Equal(val[mlkem.EncapsulationKeySize768:], wantX25519[:]) {
				t.Fatal("X25519MLKEM768 trailing 32 bytes do not match X25519 key share")
			}
			foundMLKEM = true
		case group == GroupX25519:
			if !bytes.Equal(val, wantX25519[:]) {
				t.Fatal("X25519 key_share mismatch")
			}
			foundX25519 = true
		}
	}
	if !foundMLKEM || !foundX25519 || foundGREASE != expectGREASEKS {
		t.Fatalf("key_share flags mlkem=%t x25519=%t grease=%t (want grease=%t)", foundMLKEM, foundX25519, foundGREASE, expectGREASEKS)
	}
}

func parseRawClientHelloParts(t *testing.T, ch []byte) (ciphers []uint16, exts []rawTLSExtension) {
	t.Helper()
	off := 4 + 2 + 32
	sidLen := int(ch[off])
	off += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(ch[off : off+2]))
	off += 2
	for i := 0; i < csLen; i += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(ch[off+i:off+i+2]))
	}
	off += csLen
	compLen := int(ch[off])
	off += 1 + compLen
	extTotal := int(binary.BigEndian.Uint16(ch[off : off+2]))
	off += 2
	end := off + extTotal
	for off+4 <= end {
		et := binary.BigEndian.Uint16(ch[off : off+2])
		el := int(binary.BigEndian.Uint16(ch[off+2 : off+4]))
		off += 4
		exts = append(exts, rawTLSExtension{extType: et, payload: ch[off : off+el]})
		off += el
	}
	return ciphers, exts
}

func extractClientHelloExtTypes(t *testing.T, ch []byte) []uint16 {
	t.Helper()
	_, exts := parseRawClientHelloParts(t, ch)
	out := make([]uint16, len(exts))
	for i, e := range exts {
		out[i] = e.extType
	}
	return out
}

func sameUint16Slice(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
