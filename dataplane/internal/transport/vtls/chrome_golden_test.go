package vtls

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const goldenChrome158TCPJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"

type wireCaptureConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *wireCaptureConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *wireCaptureConn) snapshotWrites() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.writes))
	copy(out, c.writes)
	return out
}

func TestGoldenChrome158VTLSWireHandshakeAndRecordShape(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("a1b2c3d4e5f60708")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	clientRI := bytes.Repeat([]byte("C"), 400)
	serverRI := bytes.Repeat([]byte("S"), 400)

	rawClient, rawServer := net.Pipe()
	clientTap := &wireCaptureConn{Conn: rawClient}
	serverTap := &wireCaptureConn{Conn: rawServer}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	type serverRes struct {
		sess *Session
		ri   []byte
		err  error
	}
	serverHash, signAuth, verifyAuth := testVTLSClientAuthPair(t)
	srvCh := make(chan serverRes, 1)
	go func() {
		s, ri, srvErr := ServerHandshake(ctx, serverTap, ServerConfig{
			StaticPrivate:    serverStatic.Bytes(),
			NetworkID:        105,
			ShortID:          shortID,
			AllowedSNIs:      []string{"fonts.gstatic.com"},
			LocalRouterInfo:  serverRI,
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
			Replay:           veil.NewReplayRing(),
			Clock:            clock,
		})
		srvCh <- serverRes{sess: s, ri: ri, err: srvErr}
	}()

	cliSess, gotServerRI, cliErr := ClientHandshake(ctx, clientTap, ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          105,
		ShortID:            shortID,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    clientRI,
		SignClientAuth:     signAuth,
		Clock:              clock,
	})
	if cliErr != nil {
		t.Fatalf("ClientHandshake: %v", cliErr)
	}
	defer cliSess.Close()

	srv := <-srvCh
	if srv.err != nil {
		t.Fatalf("ServerHandshake: %v", srv.err)
	}
	defer srv.sess.Close()

	if !bytes.Equal(gotServerRI, serverRI) || !bytes.Equal(srv.ri, clientRI) {
		t.Fatal("RouterInfo exchange mismatch")
	}

	// 1. Inspect captured Client -> Server wire flight 1 (single-write ClientHello TLS record).
	cliWrites := clientTap.snapshotWrites()
	if len(cliWrites) < 2 {
		t.Fatalf("client writes = %d, want >= 2 (ClientHello + Finished flight)", len(cliWrites))
	}
	chRecord := cliWrites[0]
	if len(chRecord) < 5 || chRecord[0] != veil.TLSRecordHandshake || chRecord[1] != 0x03 || chRecord[2] != 0x01 {
		t.Fatalf("ClientHello record header = %x, want 16 03 01", chRecord[:min(5, len(chRecord))])
	}
	chLen := int(binary.BigEndian.Uint16(chRecord[3:5]))
	if len(chRecord) != 5+chLen {
		t.Fatalf("ClientHello record len=%d, header says %d", len(chRecord)-5, chLen)
	}
	ja4, _, err := veil.ComputeJA4('t', chRecord[5:])
	if err != nil {
		t.Fatalf("ComputeJA4 on wire ClientHello: %v", err)
	}
	if ja4 != goldenChrome158TCPJA4 {
		t.Fatalf("wire VTLS ClientHello JA4 = %q, want %q (Chrome 158)", ja4, goldenChrome158TCPJA4)
	}

	// 2. Server flight must be coalesced into a single TCP write (ServerHello + CCS + EncryptedHandshake).
	srvWrites := serverTap.snapshotWrites()
	if len(srvWrites) == 0 {
		t.Fatal("captured zero server writes")
	}
	srvFlight := srvWrites[0]
	if len(srvFlight) < 5 || srvFlight[0] != veil.TLSRecordHandshake {
		t.Fatalf("server flight leading byte = %#x, want TLS Handshake (0x16)", srvFlight[0])
	}
	shRecLen := int(binary.BigEndian.Uint16(srvFlight[3:5]))
	ccsOff := 5 + shRecLen
	if len(srvFlight) <= ccsOff+6 || srvFlight[ccsOff] != veil.TLSRecordChangeCipherSpec || srvFlight[ccsOff+6] != veil.TLSRecordApplicationData {
		t.Fatalf("server flight not coalesced as ServerHello + CCS + AppData (len=%d ccsOff=%d)", len(srvFlight), ccsOff)
	}
	parsedSH, err := veil.ParseServerHello(srvFlight[5:ccsOff])
	if err != nil {
		t.Fatalf("ParseServerHello on wire server flight: %v", err)
	}
	if parsedSH.KeyShareGroup != veil.GroupX25519MLKEM768 || len(parsedSH.KeyShareMLKEM768CT) != mlkem.CiphertextSize768 {
		t.Fatalf("wire ServerHello key_share = (group=0x%04x ctLen=%d), want X25519MLKEM768 (%dB)",
			parsedSH.KeyShareGroup, len(parsedSH.KeyShareMLKEM768CT), mlkem.CiphertextSize768)
	}

	// 3. Post-handshake TLS 1.3 ApplicationData records stay aligned to 16,383B inner payload chunks.
	bigPayload := bytes.Repeat([]byte{0x5a}, 40_000)
	writeCountBefore := len(clientTap.snapshotWrites())
	doneRead := make(chan error, 1)
	go func() {
		fType, got, rErr := srv.sess.ReadFrame()
		if rErr == nil && (fType != FrameI2NP || !bytes.Equal(got, bigPayload)) {
			rErr = io.ErrUnexpectedEOF
		}
		doneRead <- rErr
	}()
	if err := cliSess.WriteFrame(FrameI2NP, bigPayload); err != nil {
		t.Fatalf("cliSess.WriteFrame(40KB): %v", err)
	}
	if err := <-doneRead; err != nil {
		t.Fatalf("srv.sess.ReadFrame: %v", err)
	}
	appWrites := clientTap.snapshotWrites()[writeCountBefore:]
	var wireStream []byte
	for _, w := range appWrites {
		wireStream = append(wireStream, w...)
	}
	recCount := 0
	for len(wireStream) >= 5 {
		if wireStream[0] != veil.TLSRecordApplicationData || wireStream[1] != 0x03 || wireStream[2] != 0x03 {
			t.Fatalf("app record header = %x, want 17 03 03", wireStream[:5])
		}
		rLen := int(binary.BigEndian.Uint16(wireStream[3:5]))
		if rLen > maxRecordPlaintext+aeadTagLen {
			t.Fatalf("TLS 1.3 app record ciphertext len = %d, exceeds max %d", rLen, maxRecordPlaintext+aeadTagLen)
		}
		wireStream = wireStream[5+rLen:]
		recCount++
	}
	if recCount < 3 {
		t.Fatalf("40KB write produced %d TLS records, want >= 3 (16,383B max plaintext per record)", recCount)
	}
}

func TestGoldenVTLSLegacyV0105Ed25519ClientCompat(t *testing.T) {
	// Synthesize a legacy v0.10.5 client that advertises Ed25519 (0x0807) without
	// X25519MLKEM768 and verifies only Ed25519 bound certificates.
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	clientEph, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("deadbeef01020304")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	var clientRandom [32]byte
	_, _ = rand.Read(clientRandom[:])
	sni := "fonts.gstatic.com"
	claims := veil.AuthClaims{
		Version:   veil.ProtocolVersion,
		Flags:     veil.AuthFlagFastPath,
		NetworkID: 105,
		Mode:      1,
		Timestamp: uint32(now.Unix()),
		ShortID:   shortID,
	}
	authToken, authKey, err := veil.SealAuthToken(clientEph, serverStatic.PublicKey(), clientRandom[:], []byte(sni), veil.LabelVTLSAuth, claims)
	if err != nil {
		t.Fatal(err)
	}
	var clientPub [32]byte
	copy(clientPub[:], clientEph.PublicKey().Bytes())
	legacyCH := buildLegacyV0105ClientHello(sni, clientRandom, authToken[:], clientPub)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	serverHash, signAuth, verifyAuth := testVTLSClientAuthPair(t)
	srvErrCh := make(chan error, 1)
	go func() {
		s, _, sErr := ServerHandshake(t.Context(), serverConn, ServerConfig{
			StaticPrivate:    serverStatic.Bytes(),
			NetworkID:        105,
			ShortID:          shortID,
			AllowedSNIs:      []string{sni},
			LocalRouterInfo:  bytes.Repeat([]byte("S"), 256),
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
			Replay:           veil.NewReplayRing(),
			Clock:            func() time.Time { return now },
		})
		if s != nil {
			_ = s.Close()
		}
		srvErrCh <- sErr
	}()

	// Send legacy ClientHello record.
	if err := writePlainRecord(clientConn, veil.TLSRecordHandshake, veil.TLSVersion10, legacyCH); err != nil {
		t.Fatal(err)
	}
	hdr, shMsg, err := readTLSRecord(clientConn, nil)
	if err != nil || hdr[0] != veil.TLSRecordHandshake {
		t.Fatalf("read ServerHello: type=%d err=%v", hdr[0], err)
	}
	parsedSH, err := veil.ParseServerHello(shMsg)
	if err != nil || !parsedSH.SelectedTLS13 || !parsedSH.HasKeyShare {
		t.Fatalf("ParseServerHello: %+v err=%v", parsedSH, err)
	}
	serverEphPub, err := ecdh.X25519().NewPublicKey(parsedSH.KeyShareX25519[:])
	if err != nil {
		t.Fatal(err)
	}
	tlsShared, err := clientEph.ECDH(serverEphPub)
	if err != nil {
		t.Fatal(err)
	}
	transcript := sha256.New()
	_, _ = transcript.Write(legacyCH)
	_, _ = transcript.Write(shMsg)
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

	// Read encrypted server flight and verify the server picked legacy Ed25519!
	var gotFin bool
	var certPub ed25519.PublicKey
	var hsBuf []byte
	for !gotFin {
		recHdr, rec, rErr := readTLSRecord(clientConn, nil)
		if rErr != nil {
			t.Fatalf("read server flight: %v", rErr)
		}
		if recHdr[0] == veil.TLSRecordChangeCipherSpec {
			continue
		}
		innerType, plain, openErr := srvHSCipher.OpenRecord(recHdr, rec)
		if openErr != nil || innerType != veil.TLSRecordHandshake {
			t.Fatalf("open server hs record: type=%d err=%v", innerType, openErr)
		}
		hsBuf = append(hsBuf, plain...)
		for len(hsBuf) > 0 {
			mType, raw, rest, ok, nextErr := veil.NextHandshakeMessage(hsBuf)
			if nextErr != nil {
				t.Fatalf("NextHandshakeMessage: %v", nextErr)
			}
			if !ok {
				break
			}
			hsBuf = rest
			switch mType {
			case veil.TLSHandshakeEncryptedExtensions:
				_, _ = transcript.Write(raw)
			case veil.TLSHandshakeCertificate:
				pub, vErr := veil.VerifyBoundCertificate(raw, authKey) // strictly Ed25519!
				if vErr != nil {
					t.Fatalf("legacy Ed25519 VerifyBoundCertificate failed: %v", vErr)
				}
				certPub = pub
				_, _ = transcript.Write(raw)
			case veil.TLSHandshakeCertificateVerify:
				var cvHash [32]byte
				copy(cvHash[:], transcript.Sum(nil))
				if vErr := veil.VerifyCertificateVerify(raw, certPub, cvHash); vErr != nil {
					t.Fatalf("legacy Ed25519 VerifyCertificateVerify failed: %v", vErr)
				}
				_, _ = transcript.Write(raw)
			case veil.TLSHandshakeFinished:
				var finHash [32]byte
				copy(finHash[:], transcript.Sum(nil))
				wantFin, _ := veil.ComputeFinished(serverHS, finHash)
				gotVerify, _ := veil.ParseFinished(raw)
				if subtle.ConstantTimeCompare(gotVerify[:], wantFin[:]) != 1 {
					t.Fatal("server Finished mismatch")
				}
				_, _ = transcript.Write(raw)
				gotFin = true
			}
		}
	}

	// Send Client Finished + AppData RouterInfo + ClientAuth frames to complete v2 Ed25519-cert handshake cleanly.
	var serverFinHash [32]byte
	copy(serverFinHash[:], transcript.Sum(nil))
	clientApp, serverApp, exporterMaster, err := veil.DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		t.Fatal(err)
	}
	cliAppCipher, err := newTrafficCipher(parsedSH.CipherSuite, clientApp)
	if err != nil {
		t.Fatal(err)
	}
	defer cliAppCipher.Wipe()
	srvAppCipher, err := newTrafficCipher(parsedSH.CipherSuite, serverApp)
	if err != nil {
		t.Fatal(err)
	}
	defer srvAppCipher.Wipe()

	cliVerify, _ := veil.ComputeFinished(clientHS, serverFinHash)
	finRec, err := cliHSCipher.SealRecord(nil, veil.TLSRecordHandshake, veil.BuildFinished(cliVerify), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAll(clientConn, finRec); err != nil {
		t.Fatal(err)
	}

	clientRI := bytes.Repeat([]byte("C"), 256)
	var srvStaticPub [32]byte
	copy(srvStaticPub[:], serverStatic.PublicKey().Bytes())
	authParams := veil.ClientAuthParams{
		ExporterMaster:         exporterMaster,
		ServerStaticPublic:     srvStaticPub,
		ServerRouterHash:       serverHash,
		ClientRouterInfoSHA256: sha256.Sum256(clientRI),
		Transport:              veil.TransportVTLS,
		NetworkID:              105,
	}
	preimage, err := veil.BuildClientAuthPreimageFromParams(&authParams)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signAuth(preimage[:])
	if err != nil {
		t.Fatal(err)
	}
	appPlain := appendFramedPayload(nil, FrameRouterInfo, clientRI)
	appPlain = appendFramedPayload(appPlain, FrameClientAuth, sig)
	riRec, err := cliAppCipher.SealRecord(nil, veil.TLSRecordApplicationData, appPlain, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAll(clientConn, riRec); err != nil {
		t.Fatal(err)
	}
	// Drain server RouterInfo AppData record so ServerHandshake's write completes on net.Pipe.
	srvRIHdr, srvRIRec, err := readTLSRecord(clientConn, nil)
	if err != nil {
		t.Fatalf("read server RouterInfo: %v", err)
	}
	if _, _, err := srvAppCipher.OpenRecord(srvRIHdr, srvRIRec); err != nil {
		t.Fatalf("open server RouterInfo: %v", err)
	}

	if err := <-srvErrCh; err != nil {
		t.Fatalf("ServerHandshake rejected legacy v0.10.5 Ed25519 client: %v", err)
	}
}

func buildLegacyV0105ClientHello(sni string, random [32]byte, sid []byte, x25519Pub [32]byte) []byte {
	var exts []byte
	appendExt := func(extType uint16, payload []byte) {
		exts = binary.BigEndian.AppendUint16(exts, extType)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(payload)))
		exts = append(exts, payload...)
	}
	sniPayload := make([]byte, 2+1+2+len(sni))
	binary.BigEndian.PutUint16(sniPayload[0:2], uint16(1+2+len(sni)))
	sniPayload[2] = 0
	binary.BigEndian.PutUint16(sniPayload[3:5], uint16(len(sni)))
	copy(sniPayload[5:], sni)
	appendExt(veil.ExtServerName, sniPayload)
	appendExt(veil.ExtSupportedVersions, []byte{0x02, 0x03, 0x04})
	appendExt(veil.ExtSignatureAlgorithms, []byte{0x00, 0x04, 0x08, 0x07, 0x04, 0x03})
	ks := make([]byte, 2+4+32)
	binary.BigEndian.PutUint16(ks[0:2], 36)
	binary.BigEndian.PutUint16(ks[2:4], veil.GroupX25519)
	binary.BigEndian.PutUint16(ks[4:6], 32)
	copy(ks[6:], x25519Pub[:])
	appendExt(veil.ExtKeyShare, ks)

	var body []byte
	body = binary.BigEndian.AppendUint16(body, veil.TLSVersion12)
	body = append(body, random[:]...)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, veil.CipherSuiteAES128GCM)
	body = binary.BigEndian.AppendUint16(body, veil.CipherSuiteChaCha20Poly1305)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = veil.TLSHandshakeClientHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

func TestVTLSServerHandshakeHonorsCalibratedOriginProfile(t *testing.T) {
	cases := []struct {
		name            string
		profile         veil.OriginServerProfile
		disableHybridPQ bool
		wantCCS         bool
		wantEncRecs     int
	}{
		{
			name:        "PQ_Coalesced_WithCCS_KeyShareFirst",
			profile:     veil.OriginServerProfile{KeyShareFirst: true, OmitCCS: false, RecordSplit: veil.ServerRecordCoalesced, CertChainBytes: 3400},
			wantCCS:     true,
			wantEncRecs: 1,
		},
		{
			name:        "PQ_Split2_OmitCCS_KeyShareFirst",
			profile:     veil.OriginServerProfile{KeyShareFirst: true, OmitCCS: true, RecordSplit: veil.ServerRecordSplit2, CertChainBytes: 4200},
			wantCCS:     false,
			wantEncRecs: 2,
		},
		{
			name:            "X25519_Split4_OmitCCS_KeyShareFirst",
			profile:         veil.OriginServerProfile{KeyShareFirst: true, OmitCCS: true, RecordSplit: veil.ServerRecordPerMessage, CertChainBytes: 3000},
			disableHybridPQ: true,
			wantCCS:         false,
			wantEncRecs:     4,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverStatic, err := veil.GenerateX25519Key()
			if err != nil {
				t.Fatal(err)
			}
			shortID, err := veil.ParseShortID("a1b2c3d4e5f60708")
			if err != nil {
				t.Fatal(err)
			}
			var originCache veil.OriginProfileCache
			originCache.Store(tc.profile)

			now := time.Unix(1_760_000_000, 0).UTC()
			clock := func() time.Time { return now }
			clientRI := bytes.Repeat([]byte("C"), 300)
			serverRI := bytes.Repeat([]byte("S"), 300)

			rawClient, rawServer := net.Pipe()
			serverTap := &wireCaptureConn{Conn: rawServer}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			serverHash, signAuth, verifyAuth := testVTLSClientAuthPair(t)
			type srvRes struct {
				sess *Session
				err  error
			}
			srvCh := make(chan srvRes, 1)
			go func() {
				s, _, sErr := ServerHandshake(ctx, serverTap, ServerConfig{
					StaticPrivate:    serverStatic.Bytes(),
					NetworkID:        105,
					ShortID:          shortID,
					AllowedSNIs:      []string{"fonts.gstatic.com"},
					LocalRouterInfo:  serverRI,
					LocalRouterHash:  serverHash,
					VerifyClientAuth: verifyAuth,
					Replay:           veil.NewReplayRing(),
					OriginProfile:    &originCache,
					Clock:            clock,
				})
				srvCh <- srvRes{sess: s, err: sErr}
			}()

			cliSess, gotRI, err := ClientHandshake(ctx, rawClient, ClientConfig{
				ServerStaticPublic: serverStatic.PublicKey().Bytes(),
				ServerRouterHash:   serverHash,
				NetworkID:          105,
				ShortID:            shortID,
				SNI:                "fonts.gstatic.com",
				LocalRouterInfo:    clientRI,
				SignClientAuth:     signAuth,
				Clock:              clock,
				DisableHybridPQ:    tc.disableHybridPQ,
			})
			if err != nil {
				t.Fatalf("ClientHandshake: %v", err)
			}
			defer cliSess.Close()
			srv := <-srvCh
			if srv.err != nil {
				t.Fatalf("ServerHandshake: %v", srv.err)
			}
			defer srv.sess.Close()
			if !bytes.Equal(gotRI, serverRI) {
				t.Fatal("server RouterInfo mismatch")
			}

			writes := serverTap.snapshotWrites()
			if len(writes) == 0 {
				t.Fatal("no server writes captured")
			}
			flight := writes[0]
			pos := 0
			sawSH := false
			sawCCS := false
			encRecs := 0
			encTotalBytes := 0
			for pos+5 <= len(flight) {
				recType := flight[pos]
				recLen := int(binary.BigEndian.Uint16(flight[pos+3 : pos+5]))
				if pos+5+recLen > len(flight) {
					t.Fatalf("truncated record in first server write at pos=%d", pos)
				}
				payload := flight[pos+5 : pos+5+recLen]
				pos += 5 + recLen
				switch recType {
				case veil.TLSRecordHandshake:
					parsedSH, parseErr := veil.ParseServerHello(payload)
					if parseErr != nil {
						t.Fatalf("ParseServerHello: %v", parseErr)
					}
					if parsedSH.KeyShareFirst != tc.profile.KeyShareFirst {
						t.Fatalf("wire KeyShareFirst = %t, want %t", parsedSH.KeyShareFirst, tc.profile.KeyShareFirst)
					}
					sawSH = true
				case veil.TLSRecordChangeCipherSpec:
					sawCCS = true
				case veil.TLSRecordApplicationData:
					encRecs++
					encTotalBytes += recLen
				}
			}
			if pos != len(flight) {
				t.Fatalf("trailing %d bytes in server flight write", len(flight)-pos)
			}
			if !sawSH {
				t.Fatal("missing ServerHello record in first server write")
			}
			if sawCCS != tc.wantCCS {
				t.Fatalf("sawCCS = %t, want %t", sawCCS, tc.wantCCS)
			}
			if encRecs != tc.wantEncRecs {
				t.Fatalf("encrypted handshake records = %d, want %d", encRecs, tc.wantEncRecs)
			}
			if tc.profile.CertChainBytes >= 4000 && encTotalBytes < 4000 {
				t.Fatalf("calibrated CertChainBytes=%d produced only %d encrypted bytes, want >= 4000", tc.profile.CertChainBytes, encTotalBytes)
			}
		})
	}
}
