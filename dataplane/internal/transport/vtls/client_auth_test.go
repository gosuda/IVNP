package vtls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

func testVTLSClientAuthPair(t *testing.T) (serverHash [32]byte, sign veil.ClientAuthSigner, verify veil.ClientAuthVerifier) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverHash = sha256.Sum256([]byte("test-vtls-server-hash"))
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

func TestVTLSClientAuthPoPAttacksAndPreAuthDoS(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("deadbeef0102")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_750_000_000, 0).UTC()
	clock := func() time.Time { return now }
	clientRI := bytes.Repeat([]byte("C"), 256)
	serverRI := bytes.Repeat([]byte("S"), 256)
	serverHash, validSign, validVerify := testVTLSClientAuthPair(t)

	// 1. Impersonator signs with wrong Ed25519 key -> server rejects with ErrClientAuth.
	t.Run("wrong_signing_key_rejected", func(t *testing.T) {
		_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			sess, _, hsErr := ServerHandshake(t.Context(), s, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"fonts.gstatic.com"},
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: validVerify,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
			})
			if sess != nil {
				_ = sess.Close()
			}
			_ = s.Close()
			srvErrCh <- hsErr
		}()

		cliSess, _, cliErr := ClientHandshake(t.Context(), c, ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    clientRI,
			SignClientAuth: func(preimage []byte) ([]byte, error) {
				return ed25519.Sign(wrongPriv, preimage), nil
			},
			Clock: clock,
		})
		if cliSess != nil {
			_ = cliSess.Close()
		}
		if cliErr == nil {
			t.Fatal("ClientHandshake succeeded despite wrong signing key")
		}
		if srvErr := <-srvErrCh; !errors.Is(srvErr, veil.ErrClientAuth) {
			t.Fatalf("ServerHandshake err = %v, want veil.ErrClientAuth", srvErr)
		}
	})

	// 2. Cross-server relay: client signs for Server B hash, presented to Server A -> ErrClientAuth.
	t.Run("cross_server_hash_mismatch_rejected", func(t *testing.T) {
		otherServerHash := sha256.Sum256([]byte("other-server-B"))
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			sess, _, hsErr := ServerHandshake(t.Context(), s, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"fonts.gstatic.com"},
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: validVerify,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
			})
			if sess != nil {
				_ = sess.Close()
			}
			_ = s.Close()
			srvErrCh <- hsErr
		}()

		cliSess, _, cliErr := ClientHandshake(t.Context(), c, ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   otherServerHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    clientRI,
			SignClientAuth:     validSign,
			Clock:              clock,
		})
		if cliSess != nil {
			_ = cliSess.Close()
		}
		if cliErr == nil {
			t.Fatal("ClientHandshake succeeded despite mismatched ServerRouterHash")
		}
		if srvErr := <-srvErrCh; !errors.Is(srvErr, veil.ErrClientAuth) {
			t.Fatalf("ServerHandshake err = %v, want veil.ErrClientAuth", srvErr)
		}
	})

	// 3. Raw handshake helper for malformed post-Finished client attacks:
	//    (a) missing FrameClientAuth (EOF after FrameRouterInfo)
	//    (b) pre-auth FrameKeepalive before FrameRouterInfo
	//    (c) pre-auth KeyUpdate TLS handshake record before FrameRouterInfo
	//    (d) tampered RouterInfo bytes after signing
	runRawClientAttack := func(t *testing.T, sendPostFinished func(conn net.Conn, cliApp *TrafficCipher, exporterMaster [32]byte)) error {
		t.Helper()
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			sess, _, hsErr := ServerHandshake(t.Context(), s, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"fonts.gstatic.com"},
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: validVerify,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
			})
			if sess != nil {
				_ = sess.Close()
			}
			_ = s.Close()
			srvErrCh <- hsErr
		}()

		clientEph, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		var clientRandom, clientPub [32]byte
		_, _ = rand.Read(clientRandom[:])
		copy(clientPub[:], clientEph.PublicKey().Bytes())
		claims := veil.AuthClaims{
			Version:   veil.ProtocolVersion,
			Flags:     veil.AuthFlagFastPath,
			NetworkID: 77,
			Mode:      1,
			Timestamp: uint32(now.Unix()),
			ShortID:   shortID,
		}
		token, authKey, err := veil.SealAuthToken(clientEph, serverStatic.PublicKey(), clientRandom[:], []byte("fonts.gstatic.com"), veil.LabelVTLSAuth, claims)
		if err != nil {
			t.Fatal(err)
		}
		chMsg, err := veil.BuildClientHello(veil.ClientHelloParams{
			SNI:             "fonts.gstatic.com",
			ALPN:            []string{"h2"},
			Random:          clientRandom,
			LegacySessionID: token[:],
			KeyShareX25519:  clientPub,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := writePlainRecord(c, veil.TLSRecordHandshake, veil.TLSVersion10, chMsg); err != nil {
			t.Fatal(err)
		}
		transcript := sha256.New()
		_, _ = transcript.Write(chMsg)
		shMsg, err := readServerHelloRecord(c)
		if err != nil {
			t.Fatal(err)
		}
		parsedSH, err := veil.ParseServerHello(shMsg)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = transcript.Write(shMsg)
		srvEphPub, err := ecdh.X25519().NewPublicKey(parsedSH.KeyShareX25519[:])
		if err != nil {
			t.Fatal(err)
		}
		tlsShared, err := clientEph.ECDH(srvEphPub)
		if err != nil {
			t.Fatal(err)
		}
		var helloHash [32]byte
		copy(helloHash[:], transcript.Sum(nil))
		hsSecret, clientHS, serverHS, err := veil.DeriveHandshakeSecrets(tlsShared, helloHash)
		if err != nil {
			t.Fatal(err)
		}
		srvHSCipher, err := newTrafficCipher(parsedSH.CipherSuite, serverHS)
		if err != nil {
			t.Fatal(err)
		}
		defer srvHSCipher.Wipe()
		cliHSCipher, err := newTrafficCipher(parsedSH.CipherSuite, clientHS)
		if err != nil {
			t.Fatal(err)
		}
		defer cliHSCipher.Wipe()
		if err := verifyServerEncryptedFlight(c, srvHSCipher, serverHS, authKey, transcript); err != nil {
			t.Fatal(err)
		}
		var serverFinHash [32]byte
		copy(serverFinHash[:], transcript.Sum(nil))
		clientApp, _, exporterMaster, err := veil.DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
		if err != nil {
			t.Fatal(err)
		}
		cliAppCipher, err := newTrafficCipher(parsedSH.CipherSuite, clientApp)
		if err != nil {
			t.Fatal(err)
		}
		defer cliAppCipher.Wipe()

		cliVerify, err := veil.ComputeFinished(clientHS, serverFinHash)
		if err != nil {
			t.Fatal(err)
		}
		sealedFin, err := cliHSCipher.SealRecord(nil, veil.TLSRecordHandshake, veil.BuildFinished(cliVerify), 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAll(c, sealedFin); err != nil {
			t.Fatal(err)
		}

		sendPostFinished(c, cliAppCipher, exporterMaster)
		_ = c.Close()
		return <-srvErrCh
	}

	t.Run("missing_FrameClientAuth_rejected", func(t *testing.T) {
		err := runRawClientAttack(t, func(conn net.Conn, cliApp *TrafficCipher, _ [32]byte) {
			riPlain := appendFramedPayload(nil, FrameRouterInfo, clientRI)
			rec, sealErr := cliApp.SealRecord(nil, veil.TLSRecordApplicationData, riPlain, 0)
			if sealErr != nil {
				t.Errorf("SealRecord: %v", sealErr)
				return
			}
			if wErr := writeAll(conn, rec); wErr != nil {
				t.Errorf("writeAll: %v", wErr)
			}
		})
		if !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("missing FrameClientAuth err = %v, want veil.ErrClientAuth", err)
		}
	})

	t.Run("pre_auth_FrameKeepalive_rejected", func(t *testing.T) {
		err := runRawClientAttack(t, func(conn net.Conn, cliApp *TrafficCipher, _ [32]byte) {
			kaPlain := appendFramedPayload(nil, FrameKeepalive, nil)
			rec, sealErr := cliApp.SealRecord(nil, veil.TLSRecordApplicationData, kaPlain, 0)
			if sealErr != nil {
				t.Errorf("SealRecord: %v", sealErr)
				return
			}
			if wErr := writeAll(conn, rec); wErr != nil {
				t.Errorf("writeAll: %v", wErr)
			}
		})
		if !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("pre-auth FrameKeepalive err = %v, want veil.ErrClientAuth", err)
		}
	})

	t.Run("pre_auth_KeyUpdate_rejected", func(t *testing.T) {
		err := runRawClientAttack(t, func(conn net.Conn, cliApp *TrafficCipher, _ [32]byte) {
			// RFC 8446 KeyUpdate handshake message (msg_type=24, len=1, update_not_requested=0).
			kuMsg := []byte{24, 0, 0, 1, 0}
			rec, sealErr := cliApp.SealRecord(nil, veil.TLSRecordHandshake, kuMsg, 0)
			if sealErr != nil {
				t.Errorf("SealRecord: %v", sealErr)
				return
			}
			if wErr := writeAll(conn, rec); wErr != nil {
				t.Errorf("writeAll: %v", wErr)
			}
		})
		if !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("pre-auth KeyUpdate err = %v, want veil.ErrClientAuth", err)
		}
	})

	t.Run("post_ClientFinished_corrupt_record_returns_ErrClientAuth", func(t *testing.T) {
		err := runRawClientAttack(t, func(conn net.Conn, cliApp *TrafficCipher, _ [32]byte) {
			var appPlain []byte
			appPlain = appendFramedPayload(appPlain, FrameRouterInfo, clientRI)
			rec, sealErr := cliApp.SealRecord(nil, veil.TLSRecordApplicationData, appPlain, 0)
			if sealErr != nil {
				t.Errorf("SealRecord: %v", sealErr)
				return
			}
			rec[len(rec)-1] ^= 0xff // corrupt AEAD tag
			if wErr := writeAll(conn, rec); wErr != nil {
				t.Errorf("writeAll: %v", wErr)
			}
		})
		if !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("corrupt post-ClientFinished record err = %v, want veil.ErrClientAuth", err)
		}
	})

	t.Run("empty_AppData_record_rejected_on_server_and_client", func(t *testing.T) {
		// Server rejects empty ApplicationData record from client.
		err := runRawClientAttack(t, func(conn net.Conn, cliApp *TrafficCipher, _ [32]byte) {
			rec, sealErr := cliApp.SealRecord(nil, veil.TLSRecordApplicationData, nil, 0)
			if sealErr != nil {
				t.Errorf("SealRecord: %v", sealErr)
				return
			}
			if wErr := writeAll(conn, rec); wErr != nil {
				t.Errorf("writeAll: %v", wErr)
			}
		})
		if !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("empty AppData record from client err = %v, want veil.ErrClientAuth", err)
		}

		// Client rejects empty ApplicationData record from server (prevents CPU spin DoS).
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		secret := [32]byte{0x11, 0x22, 0x33}
		sendCipher, err := newTrafficCipher(veil.CipherSuiteAES128GCM, secret)
		if err != nil {
			t.Fatal(err)
		}
		defer sendCipher.Wipe()
		recvCipher, err := newTrafficCipher(veil.CipherSuiteAES128GCM, secret)
		if err != nil {
			t.Fatal(err)
		}
		defer recvCipher.Wipe()
		go func() {
			rec, sErr := sendCipher.SealRecord(nil, veil.TLSRecordApplicationData, nil, 0)
			if sErr == nil {
				_ = writeAll(c1, rec)
			}
		}()
		if _, _, rErr := readServerHandshakeRouterInfo(c2, recvCipher); !errors.Is(rErr, ErrHandshake) {
			t.Fatalf("readServerHandshakeRouterInfo(empty record) err = %v, want ErrHandshake", rErr)
		}

		// Client rejects > maxHandshakeAppRecords (4) fragmented ApplicationData records.
		c3, c4 := net.Pipe()
		defer c3.Close()
		defer c4.Close()
		sendCipher2, err := newTrafficCipher(veil.CipherSuiteAES128GCM, secret)
		if err != nil {
			t.Fatal(err)
		}
		defer sendCipher2.Wipe()
		recvCipher2, err := newTrafficCipher(veil.CipherSuiteAES128GCM, secret)
		if err != nil {
			t.Fatal(err)
		}
		defer recvCipher2.Wipe()
		full := appendFramedPayload(nil, FrameRouterInfo, bytes.Repeat([]byte{0x44}, 32))
		// Split across 5 tiny records (exceeding maxHandshakeAppRecords = 4).
		chunks := [][]byte{full[0:3], full[3:8], full[8:14], full[14:20], full[20:]}
		var fiveRecs [][]byte
		for _, ch := range chunks {
			rec, sErr := sendCipher2.SealRecord(nil, veil.TLSRecordApplicationData, ch, 0)
			if sErr != nil {
				t.Fatal(sErr)
			}
			fiveRecs = append(fiveRecs, rec)
		}
		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			for _, rec := range fiveRecs {
				if writeAll(c3, rec) != nil {
					return
				}
			}
		}()
		if _, _, rErr := readServerHandshakeRouterInfo(c4, recvCipher2); !errors.Is(rErr, ErrHandshake) {
			t.Fatalf("readServerHandshakeRouterInfo(5 records) err = %v, want ErrHandshake", rErr)
		}
		_ = c4.Close()
		<-writerDone
	})

	t.Run("tampered_RouterInfo_after_signing_rejected", func(t *testing.T) {
		err := runRawClientAttack(t, func(conn net.Conn, cliApp *TrafficCipher, exporterMaster [32]byte) {
			var srvStaticPub [32]byte
			copy(srvStaticPub[:], serverStatic.PublicKey().Bytes())
			params := veil.ClientAuthParams{
				ExporterMaster:         exporterMaster,
				ServerStaticPublic:     srvStaticPub,
				ServerRouterHash:       serverHash,
				ClientRouterInfoSHA256: sha256.Sum256(clientRI),
				Transport:              veil.TransportVTLS,
				NetworkID:              77,
			}
			preimage, pErr := veil.BuildClientAuthPreimageFromParams(&params)
			if pErr != nil {
				t.Errorf("BuildClientAuthPreimageFromParams: %v", pErr)
				return
			}
			sig, sErr := validSign(preimage[:])
			if sErr != nil {
				t.Errorf("validSign: %v", sErr)
				return
			}
			tamperedRI := append([]byte(nil), clientRI...)
			tamperedRI[0] ^= 0xff
			var appPlain []byte
			appPlain = appendFramedPayload(appPlain, FrameRouterInfo, tamperedRI)
			appPlain = appendFramedPayload(appPlain, FrameClientAuth, sig)
			rec, sealErr := cliApp.SealRecord(nil, veil.TLSRecordApplicationData, appPlain, 0)
			if sealErr != nil {
				t.Errorf("SealRecord: %v", sealErr)
				return
			}
			if wErr := writeAll(conn, rec); wErr != nil {
				t.Errorf("writeAll: %v", wErr)
			}
		})
		if !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("tampered RouterInfo err = %v, want veil.ErrClientAuth", err)
		}
	})

	// 4. Legacy v=1 AuthClaims must fail authentication and splice cleanly to fallback.
	t.Run("legacy_v1_claims_splices_to_fallback", func(t *testing.T) {
		fbLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer fbLn.Close()
		go func() {
			conn, aErr := fbLn.Accept()
			if aErr != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte("FALLBACK-V1-SPLICE"))
		}()

		clientEph, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		var rnd, pub [32]byte
		_, _ = rand.Read(rnd[:])
		copy(pub[:], clientEph.PublicKey().Bytes())
		v1Claims := veil.AuthClaims{
			Version:   1,
			Flags:     veil.AuthFlagFastPath,
			NetworkID: 77,
			Mode:      1,
			Timestamp: uint32(now.Unix()),
			ShortID:   shortID,
		}
		v1Token, _, err := veil.SealAuthToken(clientEph, serverStatic.PublicKey(), rnd[:], []byte("fonts.gstatic.com"), veil.LabelVTLSAuth, v1Claims)
		if err != nil {
			t.Fatal(err)
		}
		v1CH, err := veil.BuildClientHello(veil.ClientHelloParams{
			SNI:             "fonts.gstatic.com",
			Random:          rnd,
			LegacySessionID: v1Token[:],
			KeyShareX25519:  pub,
		})
		if err != nil {
			t.Fatal(err)
		}

		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		srvErrCh := make(chan error, 1)
		go func() {
			_, _, hsErr := ServerHandshake(t.Context(), s, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"fonts.gstatic.com"},
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: validVerify,
				FallbackAddr:     fbLn.Addr().String(),
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
			})
			srvErrCh <- hsErr
		}()
		var rec bytes.Buffer
		if err := writePlainRecord(&rec, veil.TLSRecordHandshake, veil.TLSVersion10, v1CH); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(rec.Bytes()); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "FALLBACK-V1-SPLICE" {
			t.Fatalf("v1 fallback reply = %q, want FALLBACK-V1-SPLICE", string(got))
		}
		if srvErr := <-srvErrCh; !errors.Is(srvErr, ErrFallbackSplice) {
			t.Fatalf("v1 ServerHandshake err = %v, want ErrFallbackSplice", srvErr)
		}
	})

	// 5. Oversized FrameRouterInfo length header (>4096B) rejected before buffering full payload.
	t.Run("oversized_FrameRouterInfo_rejected_early", func(t *testing.T) {
		err := runRawClientAttack(t, func(conn net.Conn, cliApp *TrafficCipher, _ [32]byte) {
			var hdr [frameHeaderLen]byte
			hdr[0] = FrameRouterInfo
			binary.BigEndian.PutUint16(hdr[1:3], 5000)
			rec, sealErr := cliApp.SealRecord(nil, veil.TLSRecordApplicationData, hdr[:], 0)
			if sealErr != nil {
				t.Errorf("SealRecord: %v", sealErr)
				return
			}
			if wErr := writeAll(conn, rec); wErr != nil {
				t.Errorf("writeAll: %v", wErr)
			}
		})
		if !errors.Is(err, veil.ErrClientAuth) {
			t.Fatalf("oversized FrameRouterInfo err = %v, want veil.ErrClientAuth", err)
		}
	})
}
