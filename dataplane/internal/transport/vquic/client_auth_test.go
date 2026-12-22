package vquic

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

func testVQUICClientAuthPair(t *testing.T) (serverHash [32]byte, sign veil.ClientAuthSigner, verify veil.ClientAuthVerifier) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverHash = sha256.Sum256([]byte("test-vquic-server-hash"))
	sign = func(preimage []byte) ([]byte, error) {
		return ed25519.Sign(priv, preimage), nil
	}
	verify = func(_, preimage, sig []byte) error {
		if !ed25519.Verify(pub, preimage, sig) {
			return veil.ErrClientAuth
		}
		return nil
	}
	return serverHash, sign, verify
}

func TestVQUICClientAuthPoPAttacksAndErrorBoundaries(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("cafe0102")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_750_000_000, 0).UTC()
	clock := func() time.Time { return now }
	clientRI := bytes.Repeat([]byte("C"), 256)
	serverRI := bytes.Repeat([]byte("S"), 256)
	serverHash, validSign, validVerify := testVQUICClientAuthPair(t)

	setupFlight := func(t *testing.T, cliSign veil.ClientAuthSigner, cliSrvHash [32]byte) (*ServerHandshakeState, []byte, *PacketCipher, *PacketCipher, [ConnIDLen]byte) {
		t.Helper()
		cliHS, initPkts, err := BuildClientInitial(ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   cliSrvHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    clientRI,
			SignClientAuth:     cliSign,
			Clock:              clock,
		})
		if err != nil {
			t.Fatalf("BuildClientInitial: %v", err)
		}
		defer cliHS.Wipe()
		srvHS, srvFlight, _, err := AcceptClientInitialPackets(initPkts, ServerConfig{
			StaticPrivate:   serverStatic.Bytes(),
			NetworkID:       77,
			ShortID:         shortID,
			AllowedSNIs:     []string{"fonts.gstatic.com"},
			LocalRouterInfo: serverRI,
			LocalRouterHash: serverHash,
			Replay:          veil.NewReplayRing(),
			Clock:           clock,
		})
		if err != nil {
			t.Fatalf("AcceptClientInitialPackets: %v", err)
		}
		t.Cleanup(func() {
			srvHS.Wipe()
			srvHS.Client1RTT.Wipe()
			srvHS.Server1RTT.Wipe()
		})
		cliFin, c1, s1, peerDCID := feedVQUICServerFlight(t, cliHS, srvFlight)
		t.Cleanup(func() {
			c1.Wipe()
			s1.Wipe()
		})
		return srvHS, cliFin, c1, s1, peerDCID
	}

	// 1. Impersonator signs with wrong Ed25519 key -> veil.ErrClientAuth.
	t.Run("wrong_signing_key_rejected", func(t *testing.T) {
		_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		srvHS, cliFin, _, _, _ := setupFlight(t, func(preimage []byte) ([]byte, error) {
			return ed25519.Sign(wrongPriv, preimage), nil
		}, serverHash)
		if _, _, err := srvHS.ProcessClientFinished(cliFin, validVerify); !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("ProcessClientFinished(wrong key) err = %v, want veil.ErrClientAuth", err)
		}
		if srvHS.exporterMaster != ([32]byte{}) {
			t.Fatal("exporterMaster not wiped after ErrClientAuth")
		}
	})

	// 2. Cross-server relay: client signs for Server B hash -> veil.ErrClientAuth.
	t.Run("cross_server_hash_mismatch_rejected", func(t *testing.T) {
		otherHash := sha256.Sum256([]byte("other-vquic-server"))
		srvHS, cliFin, _, _, _ := setupFlight(t, validSign, otherHash)
		if _, _, err := srvHS.ProcessClientFinished(cliFin, validVerify); !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("ProcessClientFinished(cross-server) err = %v, want veil.ErrClientAuth", err)
		}
	})

	// 3. Off-path corrupt Handshake packet returns ErrHandshake (NOT ErrClientAuth),
	//    leaving srvHS intact so the genuine clientFin can still succeed afterward.
	t.Run("off_path_corrupt_handshake_preserves_state", func(t *testing.T) {
		srvHS, cliFin, _, _, _ := setupFlight(t, validSign, serverHash)
		corrupt := append([]byte(nil), cliFin...)
		corrupt[20] ^= 0xff
		if _, _, err := srvHS.ProcessClientFinished(corrupt, validVerify); !errors.Is(err, ErrHandshake) || errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("ProcessClientFinished(off-path corrupt) err = %v, want ErrHandshake only", err)
		}
		// Genuine clientFin still completes!
		if _, gotRI, err := srvHS.ProcessClientFinished(cliFin, validVerify); err != nil || !bytes.Equal(gotRI, clientRI) {
			t.Fatalf("ProcessClientFinished(genuine after off-path spoof) err=%v riMatch=%t", err, bytes.Equal(gotRI, clientRI))
		}
	})

	// Helper: split valid cliFin into [valid Handshake(Finished)] + replace 1-RTT packet.
	extractValidFinPkt := func(t *testing.T, srvHS *ServerHandshakeState, cliFin []byte) []byte {
		t.Helper()
		_, _, _, _, _, consumed, err := OpenLongHeaderPacket(cliFin, srvHS.ClientHS)
		if err != nil {
			t.Fatalf("OpenLongHeaderPacket: %v", err)
		}
		return append([]byte(nil), cliFin[:consumed]...)
	}

	// 4. Valid ClientFinished + missing 1-RTT packet -> veil.ErrClientAuth (destroys pending).
	mustNotVerify := func(_, _, _ []byte) error {
		t.Fatal("verifyClientAuth must not be called for pre-PoP failure")
		return nil
	}
	t.Run("missing_1rtt_after_ClientFinished_returns_ErrClientAuth", func(t *testing.T) {
		srvHS, cliFin, _, _, _ := setupFlight(t, validSign, serverHash)
		finOnly := extractValidFinPkt(t, srvHS, cliFin)
		if _, _, err := srvHS.ProcessClientFinished(finOnly, mustNotVerify); !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("missing 1-RTT err = %v, want veil.ErrClientAuth", err)
		}
	})

	// 5. Valid ClientFinished + 1-RTT missing FrameClientAuth -> veil.ErrClientAuth.
	t.Run("missing_FrameClientAuth_returns_ErrClientAuth", func(t *testing.T) {
		srvHS, cliFin, c1, _, peerDCID := setupFlight(t, validSign, serverHash)
		finOnly := extractValidFinPkt(t, srvHS, cliFin)
		riOnlyPkt, err := BuildShortHeaderPacket(peerDCID, 0, false, AppendRouterInfoFrame(nil, clientRI), c1)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := srvHS.ProcessClientFinished(append(finOnly, riOnlyPkt...), mustNotVerify); !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("missing FrameClientAuth err = %v, want veil.ErrClientAuth", err)
		}
	})

	// 6. Valid ClientFinished + 1-RTT with duplicate FrameClientAuth -> veil.ErrClientAuth.
	t.Run("duplicate_FrameClientAuth_returns_ErrClientAuth", func(t *testing.T) {
		srvHS, cliFin, c1, _, peerDCID := setupFlight(t, validSign, serverHash)
		finOnly := extractValidFinPkt(t, srvHS, cliFin)
		sig := bytes.Repeat([]byte{0x42}, 64)
		payload := AppendRouterInfoFrame(nil, clientRI)
		payload = AppendClientAuthFrame(payload, sig)
		payload = AppendClientAuthFrame(payload, sig)
		badPkt, err := BuildShortHeaderPacket(peerDCID, 0, false, payload, c1)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := srvHS.ProcessClientFinished(append(finOnly, badPkt...), mustNotVerify); !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("duplicate FrameClientAuth err = %v, want veil.ErrClientAuth", err)
		}
	})

	// 7. Valid ClientFinished + 1-RTT with unexpected piggybacked I2NP frame -> veil.ErrClientAuth.
	t.Run("unexpected_I2NP_frame_in_handshake_returns_ErrClientAuth", func(t *testing.T) {
		srvHS, cliFin, c1, _, peerDCID := setupFlight(t, validSign, serverHash)
		finOnly := extractValidFinPkt(t, srvHS, cliFin)
		sig := bytes.Repeat([]byte{0x42}, 64)
		payload := AppendRouterInfoFrame(nil, clientRI)
		payload = AppendClientAuthFrame(payload, sig)
		payload = AppendI2NPSingleFrame(payload, []byte("unauthenticated-i2np"))
		badPkt, err := BuildShortHeaderPacket(peerDCID, 0, false, payload, c1)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := srvHS.ProcessClientFinished(append(finOnly, badPkt...), mustNotVerify); !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("unexpected I2NP frame err = %v, want veil.ErrClientAuth", err)
		}
	})

	// 8. Valid ClientFinished + 1-RTT with pn != 0 -> veil.ErrClientAuth.
	t.Run("nonzero_pn_in_handshake_1rtt_returns_ErrClientAuth", func(t *testing.T) {
		srvHS, cliFin, c1, _, peerDCID := setupFlight(t, validSign, serverHash)
		finOnly := extractValidFinPkt(t, srvHS, cliFin)
		sig := bytes.Repeat([]byte{0x42}, 64)
		payload := AppendRouterInfoFrame(nil, clientRI)
		payload = AppendClientAuthFrame(payload, sig)
		badPkt, err := BuildShortHeaderPacket(peerDCID, 1, false, payload, c1)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := srvHS.ProcessClientFinished(append(finOnly, badPkt...), mustNotVerify); !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("pn=1 handshake 1-RTT err = %v, want veil.ErrClientAuth", err)
		}
	})

	// 9. Legacy v=1 AuthClaims must fail authentication and return ErrFallbackProbe.
	t.Run("legacy_v1_claims_returns_ErrFallbackProbe", func(t *testing.T) {
		clientEph, _ := veil.GenerateX25519Key()
		var dcid, pub [32]byte
		_, _ = rand.Read(dcid[:ConnIDLen])
		copy(pub[:], clientEph.PublicKey().Bytes())
		sni := "fonts.gstatic.com"
		aad := append(append([]byte(nil), dcid[:ConnIDLen]...), sni...)
		v1Claims := veil.AuthClaims{
			Version:   1,
			Flags:     veil.AuthFlagFastPath,
			NetworkID: 77,
			Mode:      2,
			Timestamp: uint32(now.Unix()),
			ShortID:   shortID,
		}
		token, _, err := veil.SealAuthToken(clientEph, serverStatic.PublicKey(), dcid[:ConnIDLen], aad, veil.LabelVQUICAuth, v1Claims)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := veil.BuildClientHello(veil.ClientHelloParams{
			SNI:                 sni,
			ALPN:                []string{"h3"},
			Random:              token,
			KeyShareX25519:      pub,
			QUICTransportParams: chromeQUICTransportParams(nil, true),
		})
		if err != nil {
			t.Fatal(err)
		}
		cInit, _, err := DeriveInitialCiphers(dcid[:ConnIDLen])
		if err != nil {
			t.Fatal(err)
		}
		defer cInit.Wipe()
		pkt, err := BuildLongHeaderPacket(PacketTypeInitial, dcid[:ConnIDLen], nil, nil, 0, AppendCryptoFrame(nil, 0, ch), cInit, MinInitialBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, _, gotSNI, acceptErr := AcceptClientInitial(pkt, ServerConfig{
			StaticPrivate:   serverStatic.Bytes(),
			NetworkID:       77,
			ShortID:         shortID,
			AllowedSNIs:     []string{sni},
			LocalRouterInfo: serverRI,
			LocalRouterHash: serverHash,
			Replay:          veil.NewReplayRing(),
			Clock:           clock,
		})
		if !errors.Is(acceptErr, ErrFallbackProbe) || gotSNI != sni {
			t.Fatalf("v1 AcceptClientInitial = (sni=%q, err=%v), want (%q, ErrFallbackProbe)", gotSNI, acceptErr, sni)
		}
	})

	// 10. AppendClientAuthFrame bounds & ParseFramesInto round-trip.
	t.Run("AppendClientAuthFrame_bounds_and_parse", func(t *testing.T) {
		if got := AppendClientAuthFrame(nil, nil); len(got) != 0 {
			t.Fatalf("empty sig encoded %d bytes, want 0", len(got))
		}
		if got := AppendClientAuthFrame(nil, make([]byte, veil.ClientAuthMaxSignatureBytes+1)); len(got) != 0 {
			t.Fatalf("oversized sig encoded %d bytes, want 0", len(got))
		}
		sig := bytes.Repeat([]byte{0xab}, 64)
		wire := AppendClientAuthFrame(nil, sig)
		var parsed ParsedFrames
		if err := ParseFramesInto(wire, &parsed, false); err != nil {
			t.Fatalf("ParseFramesInto: %v", err)
		}
		if !bytes.Equal(parsed.ClientAuthSig, sig) {
			t.Fatal("ClientAuthSig mismatch")
		}
		parsed.Reset()
		if parsed.ClientAuthSig != nil {
			t.Fatal("Reset did not clear ClientAuthSig")
		}
	})

	// 11. Oversized LocalRouterInfo (> 3700B) fails closed up front; exact 3700B RI + 256B sig + 8B SCID fits <= 4096B.
	t.Run("LocalRouterInfo_3700B_budget_boundary", func(t *testing.T) {
		oversized := bytes.Repeat([]byte{0x42}, maxHandshakeRouterInfoBytes+1)
		if _, _, err := BuildClientInitial(ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    oversized,
			SignClientAuth:     validSign,
			Clock:              clock,
		}); !errors.Is(err, ErrHandshake) {
			t.Fatalf("BuildClientInitial(oversized RI) err = %v, want ErrHandshake", err)
		}
		if _, _, _, err := AcceptClientInitial(nil, ServerConfig{
			StaticPrivate:   serverStatic.Bytes(),
			NetworkID:       77,
			ShortID:         shortID,
			AllowedSNIs:     []string{"fonts.gstatic.com"},
			LocalRouterInfo: oversized,
			LocalRouterHash: serverHash,
			Replay:          veil.NewReplayRing(),
			Clock:           clock,
		}); !errors.Is(err, ErrHandshake) {
			t.Fatalf("AcceptClientInitial(oversized RI) err = %v, want ErrHandshake", err)
		}

		maxRI := bytes.Repeat([]byte{0x43}, maxHandshakeRouterInfoBytes)
		maxSig := bytes.Repeat([]byte{0x99}, veil.ClientAuthMaxSignatureBytes)
		cliHS, initDGs, err := BuildClientInitial(ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    maxRI,
			UseNonZeroSCID:     true,
			SignClientAuth: func([]byte) ([]byte, error) {
				return append([]byte(nil), maxSig...), nil
			},
			Clock: clock,
		})
		if err != nil {
			t.Fatalf("BuildClientInitial(3700B RI): %v", err)
		}
		defer cliHS.Wipe()
		srvHS, srvFlight, _, err := AcceptClientInitialPackets(initDGs, ServerConfig{
			StaticPrivate:   serverStatic.Bytes(),
			NetworkID:       77,
			ShortID:         shortID,
			AllowedSNIs:     []string{"fonts.gstatic.com"},
			LocalRouterInfo: maxRI,
			LocalRouterHash: serverHash,
			Replay:          veil.NewReplayRing(),
			Clock:           clock,
		})
		if err != nil {
			t.Fatalf("AcceptClientInitialPackets(3700B RI): %v", err)
		}
		defer srvHS.Wipe()
		var cliFin []byte
		for _, dg := range srvFlight {
			done, fin, c1, s1, _, cErr := cliHS.ConsumeServerFlightDatagram(dg)
			if cErr != nil {
				t.Fatalf("ConsumeServerFlightDatagram(3700B RI): %v", cErr)
			}
			if done {
				cliFin = fin
				c1.Wipe()
				s1.Wipe()
			}
		}
		if len(cliFin) == 0 || len(cliFin) > maxClientFinishedDatagramBytes {
			t.Fatalf("3700B+256B cliFin len = %d, want 1..%d", len(cliFin), maxClientFinishedDatagramBytes)
		}
		replyPkt, gotRI, err := srvHS.ProcessClientFinished(cliFin, func(ri, _, sig []byte) error {
			if !bytes.Equal(ri, maxRI) || !bytes.Equal(sig, maxSig) {
				return veil.ErrClientAuth
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ProcessClientFinished(3700B RI): %v", err)
		}
		if len(replyPkt) > maxClientFinishedDatagramBytes || !bytes.Equal(gotRI, maxRI) {
			t.Fatalf("3700B replyPkt len = %d (max %d), ri match = %v", len(replyPkt), maxClientFinishedDatagramBytes, bytes.Equal(gotRI, maxRI))
		}
	})

	// 12. Initial 1-RTT packet with keyPhase=true on pn=0 must fail inside OpenShortHeaderPacket before verifyClientAuth.
	t.Run("keyPhase_true_on_pn0_returns_ErrClientAuth", func(t *testing.T) {
		srvHS, cliFin, c1, _, peerDCID := setupFlight(t, validSign, serverHash)
		finOnly := extractValidFinPkt(t, srvHS, cliFin)

		kpTrue := *c1
		kpTrue.keyPhase = true
		var payload []byte
		payload = AppendRouterInfoFrame(payload, clientRI)
		payload = AppendClientAuthFrame(payload, bytes.Repeat([]byte{0x55}, 64))
		badPkt, err := BuildShortHeaderPacket(peerDCID, 0, false, payload, &kpTrue)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := srvHS.ProcessClientFinished(append(finOnly, badPkt...), mustNotVerify); !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("keyPhase=true handshake 1-RTT err = %v, want veil.ErrClientAuth", err)
		}
	})
}
