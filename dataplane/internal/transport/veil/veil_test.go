package veil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestDefaultSNIDatabaseInvariants(t *testing.T) {
	db := DefaultSNIDatabase()
	if len(db) < 15 {
		t.Fatalf("DefaultSNIDatabase len = %d, want rich curated database", len(db))
	}
	seen := make(map[string]bool, len(db))
	var hasAppleMusic, hasAppleUpdate, hasGooglePlay, hasWebFonts, hasQUIC bool
	for _, profile := range db {
		if profile.Host == "" || profile.FallbackAddr == "" || len(profile.ALPN) == 0 || profile.Weight <= 0 {
			t.Fatalf("incomplete SNI profile: %+v", profile)
		}
		if seen[profile.Host] {
			t.Fatalf("duplicate SNI host %q", profile.Host)
		}
		seen[profile.Host] = true
		switch profile.Category {
		case CategoryAppleMedia:
			hasAppleMusic = true
		case CategoryAppleUpdate:
			hasAppleUpdate = true
		case CategoryGooglePlay:
			hasGooglePlay = true
		case CategoryWebAssets:
			if profile.Host == "fonts.gstatic.com" {
				hasWebFonts = true
			}
		}
		if profile.SupportsQUIC {
			hasQUIC = true
		}
	}
	if !hasAppleMusic || !hasAppleUpdate || !hasGooglePlay || !hasWebFonts || !hasQUIC {
		t.Fatalf("missing expected categories: appleMusic=%t appleUpdate=%t googlePlay=%t webFonts=%t quic=%t",
			hasAppleMusic, hasAppleUpdate, hasGooglePlay, hasWebFonts, hasQUIC)
	}
}

func TestSNIPickerSessionAffinityCooldownAndDiurnalTiming(t *testing.T) {
	picker := NewSNIPicker(SNIPickerConfig{
		LocalSeed:  [32]byte{1, 2, 3, 4},
		MaxEntries: 4,
	})
	peer := [32]byte{9, 8, 7}
	now := time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)

	first, ok := picker.Pick(SNIPickRequest{Peer: peer, Transport: TransportVTLS, Now: now})
	if !ok {
		t.Fatal("Pick(VTLS) returned false")
	}
	// Within affinity TTL, repeated dials to the same peer stick to the same SNI.
	second, ok := picker.Pick(SNIPickRequest{Peer: peer, Transport: TransportVTLS, Now: now.Add(5 * time.Minute)})
	if !ok || second.Host != first.Host {
		t.Fatalf("session affinity broken: first=%q second=%q", first.Host, second.Host)
	}

	// Failure places the SNI on cooldown and forces rotation to a different host.
	picker.ReportFailure(peer, TransportVTLS, first.Host, now.Add(6*time.Minute))
	rotated, ok := picker.Pick(SNIPickRequest{Peer: peer, Transport: TransportVTLS, Now: now.Add(6*time.Minute + time.Second)})
	if !ok || rotated.Host == first.Host {
		t.Fatalf("ReportFailure did not rotate away from %q: got %q", first.Host, rotated.Host)
	}

	// VQUIC picks strictly QUIC-capable profiles.
	for i := range byte(32) {
		var p [32]byte
		p[0] = i
		profile, picked := picker.Pick(SNIPickRequest{Peer: p, Transport: TransportVQUIC, Now: now})
		if !picked || !profile.SupportsQUIC {
			t.Fatalf("VQUIC peer %d picked non-QUIC profile: %+v", i, profile)
		}
	}

	// Peer-advertised SNI allowlist (including custom operator domains) is respected.
	custom, ok := picker.Pick(SNIPickRequest{
		Peer:        peer,
		Transport:   TransportVQUIC,
		AllowedSNIs: []string{"status.example.internal"},
		Now:         now,
	})
	if !ok || custom.Host != "status.example.internal" || !custom.SupportsQUIC {
		t.Fatalf("custom AllowedSNIs pick = %+v, ok=%t", custom, ok)
	}

	// ExcludeGoogle omits Google-hosted domains when no explicit allowlist overrides.
	noGoogle := NewSNIPicker(SNIPickerConfig{LocalSeed: [32]byte{5}, ExcludeGoogle: true})
	for i := range byte(32) {
		var p [32]byte
		p[0] = i
		profile, picked := noGoogle.Pick(SNIPickRequest{Peer: p, Transport: TransportVQUIC, Now: now})
		if !picked || profile.GoogleHosted {
			t.Fatalf("ExcludeGoogle picked Google host %q", profile.Host)
		}
	}

	// Diurnal timing: evening peak window increases Apple Music frequency vs 03:00 off-peak.
	countAppleMusic := func(hour int) int {
		at := time.Date(2026, 11, 29, hour, 0, 0, 0, time.UTC)
		hits := 0
		for i := range 200 {
			var p [32]byte
			binary.BigEndian.PutUint32(p[:4], uint32(i+1))
			profile, ok := PickSNI(SNIPickRequest{Peer: p, Transport: TransportVTLS, Now: at}, [32]byte{7}, false)
			if ok && profile.Category == CategoryAppleMedia {
				hits++
			}
		}
		return hits
	}
	peakHits := countAppleMusic(19)
	offPeakHits := countAppleMusic(3)
	if peakHits <= offPeakHits {
		t.Fatalf("diurnal peak weighting ineffective: peak(19:00)=%d offPeak(03:00)=%d", peakHits, offPeakHits)
	}
}

func TestAuthTokenSealOpenValidationAndReplayRing(t *testing.T) {
	serverPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := ParseShortID("0a1b2c3d4e5f")
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatShortID(shortID); got != "0a1b2c3d4e5f" {
		t.Fatalf("FormatShortID = %q, want 0a1b2c3d4e5f", got)
	}

	now := time.Unix(1_750_000_000, 0).UTC()
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	aad := append(append([]byte(nil), salt...), []byte("fonts.gstatic.com")...)
	claims := AuthClaims{
		Version:   ProtocolVersion,
		Flags:     AuthFlagFastPath,
		NetworkID: 77,
		Mode:      1,
		Timestamp: uint32(now.Unix()),
		ShortID:   shortID,
	}

	token, clientAuthKey, err := SealAuthToken(clientPriv, serverPriv.PublicKey(), salt, aad, LabelVQUICAuth, claims)
	if err != nil {
		t.Fatal(err)
	}
	opened, serverAuthKey, err := OpenAuthToken(serverPriv, clientPriv.PublicKey().Bytes(), salt, aad, LabelVQUICAuth, token)
	if err != nil {
		t.Fatal(err)
	}
	if opened != claims || clientAuthKey != serverAuthKey {
		t.Fatalf("opened=%+v want=%+v authKeyMatch=%t", opened, claims, clientAuthKey == serverAuthKey)
	}
	if err := ValidateAuthClaims(opened, 77, shortID, now.Add(30*time.Second)); err != nil {
		t.Fatalf("ValidateAuthClaims valid skew: %v", err)
	}
	if err := ValidateAuthClaims(opened, 77, shortID, now.Add(MaxClockSkew+time.Second)); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("ValidateAuthClaims expired skew = %v, want ErrClockSkew", err)
	}
	if err := ValidateAuthClaims(opened, 2, shortID, now); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("ValidateAuthClaims wrong netId = %v, want ErrAuthFailed", err)
	}

	// Tampering with salt (DCID) must reject authentication.
	tamperedSalt := append([]byte(nil), salt...)
	tamperedSalt[0] ^= 0xff
	if _, _, err := OpenAuthToken(serverPriv, clientPriv.PublicKey().Bytes(), tamperedSalt, aad, LabelVQUICAuth, token); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tampered salt err = %v, want ErrAuthFailed", err)
	}

	// Replay ring rejects duplicate within TTL and admits again after expiry.
	ring := NewReplayRing()
	digest := ReplayDigest(clientPriv.PublicKey().Bytes(), token)
	if !ring.CheckAndRecord(digest, now) {
		t.Fatal("first digest rejected")
	}
	if ring.CheckAndRecord(digest, now.Add(10*time.Second)) {
		t.Fatal("duplicate digest accepted within TTL")
	}
	if !ring.CheckAndRecord(digest, now.Add(ReplayWindowTTL+time.Second)) {
		t.Fatal("expired digest rejected after TTL")
	}
}

func TestTLS13ClientHelloServerHelloCertAndKeySchedule(t *testing.T) {
	clientPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	var sessID [32]byte
	_, _ = rand.Read(random[:])
	_, _ = rand.Read(sessID[:])
	var clientKey [32]byte
	copy(clientKey[:], clientPriv.PublicKey().Bytes())

	// 1. VTLS ClientHello (32B legacy_session_id, no QUIC transport params).
	chVTLS, err := BuildClientHello(ClientHelloParams{
		SNI:             "swcdn.apple.com",
		ALPN:            []string{"http/1.1"},
		Random:          random,
		LegacySessionID: sessID[:],
		KeyShareX25519:  clientKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedVTLS, err := ParseClientHello(chVTLS)
	if err != nil {
		t.Fatal(err)
	}
	if parsedVTLS.SNI != "swcdn.apple.com" || !parsedVTLS.SupportsTLS13 || !parsedVTLS.HasKeyShareX25519 ||
		parsedVTLS.KeyShareX25519 != clientKey || !bytes.Equal(parsedVTLS.LegacySessionID, sessID[:]) {
		t.Fatalf("parsed VTLS ClientHello = %+v", parsedVTLS)
	}

	// 2. VQUIC ClientHello (0B legacy_session_id per RFC 9001 Section 8.4 + QUIC params).
	quicParams := []byte{0x01, 0x02, 0x40, 0x64}
	chVQUIC, err := BuildClientHello(ClientHelloParams{
		SNI:                 "fonts.gstatic.com",
		ALPN:                []string{"h3"},
		Random:              random,
		LegacySessionID:     nil,
		KeyShareX25519:      clientKey,
		QUICTransportParams: quicParams,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedVQUIC, err := ParseClientHello(chVQUIC)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsedVQUIC.LegacySessionID) != 0 || !bytes.Equal(parsedVQUIC.QUICTransportParams, quicParams) || parsedVQUIC.Random != random {
		t.Fatalf("parsed VQUIC ClientHello violates RFC 9001 layout: %+v", parsedVQUIC)
	}

	// 3. ServerHello + Key Schedule + Bound Certificate + CertificateVerify + Finished.
	var serverKey [32]byte
	copy(serverKey[:], serverPriv.PublicKey().Bytes())
	sh := BuildServerHello(random, sessID[:], CipherSuiteChaCha20Poly1305, serverKey)
	parsedSH, err := ParseServerHello(sh)
	if err != nil || !parsedSH.SelectedTLS13 || !parsedSH.HasKeyShare || parsedSH.KeyShareX25519 != serverKey {
		t.Fatalf("ParseServerHello = %+v err=%v", parsedSH, err)
	}

	shared, err := clientPriv.ECDH(serverPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	tr := sha256.New()
	_, _ = tr.Write(chVTLS)
	_, _ = tr.Write(sh)
	var helloHash [32]byte
	copy(helloHash[:], tr.Sum(nil))
	hsSecret, cHS, sHS, err := DeriveHandshakeSecrets(shared, helloHash)
	if err != nil {
		t.Fatal(err)
	}
	if cHS == sHS {
		t.Fatal("client and server handshake secrets must differ")
	}

	certPub, certPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authKey := sha256.Sum256([]byte("bound-auth-key"))
	certMsg, err := BuildBoundCertificate("swcdn.apple.com", authKey, certPub, certPriv, 2400, time.Unix(1_750_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	verifiedPub, err := VerifyBoundCertificate(certMsg, authKey)
	if err != nil || !bytes.Equal(verifiedPub, certPub) {
		t.Fatalf("VerifyBoundCertificate err=%v match=%t", err, bytes.Equal(verifiedPub, certPub))
	}
	wrongKey := sha256.Sum256([]byte("wrong-auth-key"))
	if _, err := VerifyBoundCertificate(certMsg, wrongKey); !errors.Is(err, ErrServerBind) {
		t.Fatalf("VerifyBoundCertificate wrong key = %v, want ErrServerBind", err)
	}

	ee := BuildEncryptedExtensions("h2", nil)
	_, _ = tr.Write(ee)
	_, _ = tr.Write(certMsg)
	var cvHash [32]byte
	copy(cvHash[:], tr.Sum(nil))
	cv := BuildCertificateVerify(certPriv, cvHash)
	if err := VerifyCertificateVerify(cv, verifiedPub, cvHash); err != nil {
		t.Fatalf("VerifyCertificateVerify failed: %v", err)
	}
	_, _ = tr.Write(cv)
	var finHash [32]byte
	copy(finHash[:], tr.Sum(nil))
	finData, err := ComputeFinished(sHS, finHash)
	if err != nil {
		t.Fatal(err)
	}
	finMsg := BuildFinished(finData)
	parsedFin, err := ParseFinished(finMsg)
	if err != nil || parsedFin != finData {
		t.Fatalf("ParseFinished err=%v", err)
	}
	_, _ = tr.Write(finMsg)
	var appHash [32]byte
	copy(appHash[:], tr.Sum(nil))
	cApp, sApp, err := DeriveAppSecrets(hsSecret, appHash)
	if err != nil {
		t.Fatal(err)
	}
	cAppNext, err := UpdateTrafficSecret(cApp)
	if err != nil || cAppNext == cApp || cApp == sApp {
		t.Fatalf("UpdateTrafficSecret failed: err=%v", err)
	}
}
