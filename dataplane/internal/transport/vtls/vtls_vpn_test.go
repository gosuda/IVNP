package vtls

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

func extractNonGREASECipherSuites(chWire []byte) []uint16 {
	// ClientHello: 4B hs hdr + 2B legacy_version + 32B random + 1B sidLen + sid + 2B csLen + cs
	if len(chWire) < 4+2+32+1 {
		return nil
	}
	pos := 4 + 2 + 32
	sidLen := int(chWire[pos])
	pos += 1 + sidLen
	if pos+2 > len(chWire) {
		return nil
	}
	csLen := int(binary.BigEndian.Uint16(chWire[pos : pos+2]))
	pos += 2
	if pos+csLen > len(chWire) || csLen%2 != 0 {
		return nil
	}
	var suites []uint16
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(chWire[pos+i : pos+i+2])
		if cs&0x0f0f == 0x0a0a && cs>>8 == cs&0xff {
			continue // skip GREASE
		}
		suites = append(suites, cs)
	}
	return suites
}

func testVPNVTLSAuthPair(t *testing.T) ([32]byte, veil.ClientAuthSigner, veil.ClientAuthVerifier) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var serverHash [32]byte
	_, _ = rand.Read(serverHash[:])
	sign := func(preimage []byte) ([]byte, error) {
		return ed25519.Sign(priv, preimage), nil
	}
	verify := func(_, preimage, sig []byte) error {
		if !ed25519.Verify(pub, preimage, sig) {
			return veil.ErrClientAuth
		}
		return nil
	}
	return serverHash, sign, verify
}

func TestVTLSChaCha20NegotiationFourQuadrantsAndJA4Invariance(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("0102030405060708")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	clientRI := bytes.Repeat([]byte("C"), 256)
	serverRI := bytes.Repeat([]byte("S"), 256)
	serverHash, signAuth, verifyAuth := testVPNVTLSAuthPair(t)

	// Verify wire ClientHello cipher suites are identical regardless of PreferChaCha20.
	captureCipherSuites := func(prefer bool) []uint16 {
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()
		recCh := make(chan []byte, 1)
		go func() {
			hdr := make([]byte, 5)
			if _, readErr := io.ReadFull(sConn, hdr); readErr != nil {
				recCh <- nil
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[3:5]))
			body := make([]byte, n)
			if _, readErr := io.ReadFull(sConn, body); readErr != nil {
				recCh <- nil
				return
			}
			recCh <- body
			_ = sConn.Close()
		}()
		_, _, _ = ClientHandshake(t.Context(), cConn, ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "swcdn.apple.com",
			LocalRouterInfo:    clientRI,
			SignClientAuth:     signAuth,
			Clock:              clock,
			PreferChaCha20:     prefer,
		})
		body := <-recCh
		if len(body) < 4 {
			t.Fatalf("captured ClientHello too short: %d", len(body))
		}
		if _, parseErr := veil.ParseClientHello(body); parseErr != nil {
			t.Fatalf("ParseClientHello: %v", parseErr)
		}
		return extractNonGREASECipherSuites(body)
	}

	csDefault := captureCipherSuites(false)
	csPrefer := captureCipherSuites(true)
	if !slices.Equal(csDefault, csPrefer) {
		t.Fatalf("ClientHello CipherSuites changed with PreferChaCha20: default=%x prefer=%x", csDefault, csPrefer)
	}

	hwAES := veil.HasHardwareAES()
	for _, clientPrefer := range []bool{false, true} {
		for _, serverPrefer := range []bool{false, true} {
			wantSuite := veil.CipherSuiteAES128GCM
			if !hwAES || clientPrefer || serverPrefer {
				wantSuite = veil.CipherSuiteChaCha20Poly1305
			}
			cliSess, srvSess, _, _ := runVTLSHandshakePair(t, ClientConfig{
				ServerStaticPublic: serverStatic.PublicKey().Bytes(),
				ServerRouterHash:   serverHash,
				NetworkID:          77,
				ShortID:            shortID,
				SNI:                "swcdn.apple.com",
				LocalRouterInfo:    clientRI,
				SignClientAuth:     signAuth,
				Clock:              clock,
				PreferChaCha20:     clientPrefer,
			}, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"swcdn.apple.com"},
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: verifyAuth,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
				PreferChaCha20:   serverPrefer,
			})
			if cliSess.NegotiatedCipherSuite() != wantSuite {
				t.Fatalf("client(%t)/server(%t) client suite = %#04x, want %#04x", clientPrefer, serverPrefer, cliSess.NegotiatedCipherSuite(), wantSuite)
			}
			if srvSess.NegotiatedCipherSuite() != wantSuite {
				t.Fatalf("client(%t)/server(%t) server suite = %#04x, want %#04x", clientPrefer, serverPrefer, srvSess.NegotiatedCipherSuite(), wantSuite)
			}
		}
	}
}

type recordSizeSpyConn struct {
	net.Conn
	onWrite func(n int)
}

func (c *recordSizeSpyConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite(len(p))
	}
	return c.Conn.Write(p)
}

func TestVTLSSmallRecordPaddingInteropWithLegacyReceiver(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("aabbccddeeff0011")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	serverHash, signAuth, verifyAuth := testVPNVTLSAuthPair(t)

	// Padded client talking to unpadded (legacy) server: verify RFC 8446
	// trailing zero padding is transparently stripped and wire records vary.
	var wireSizes []int
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()
	var spyMu sync.Mutex
	tracking := false
	cSpy := &recordSizeSpyConn{
		Conn: cRaw,
		onWrite: func(n int) {
			spyMu.Lock()
			if tracking {
				wireSizes = append(wireSizes, n)
			}
			spyMu.Unlock()
		},
	}

	type srvRes struct {
		sess *Session
		err  error
	}
	srvDone := make(chan srvRes, 1)
	go func() {
		s, _, hsErr := ServerHandshake(t.Context(), sRaw, ServerConfig{
			StaticPrivate:    serverStatic.Bytes(),
			NetworkID:        77,
			ShortID:          shortID,
			AllowedSNIs:      []string{"swcdn.apple.com"},
			LocalRouterInfo:  bytes.Repeat([]byte("S"), 256),
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
			Replay:           veil.NewReplayRing(),
			Clock:            clock,
			PadSmallRecords:  false, // legacy unpadded peer
		})
		srvDone <- srvRes{sess: s, err: hsErr}
	}()

	cliSess, _, err := ClientHandshake(t.Context(), cSpy, ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          77,
		ShortID:            shortID,
		SNI:                "swcdn.apple.com",
		LocalRouterInfo:    bytes.Repeat([]byte("C"), 256),
		SignClientAuth:     signAuth,
		Clock:              clock,
		PadSmallRecords:    true,
	})
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	defer cliSess.Close()
	srv := <-srvDone
	if srv.err != nil {
		t.Fatalf("ServerHandshake: %v", srv.err)
	}
	defer srv.sess.Close()

	spyMu.Lock()
	tracking = true
	spyMu.Unlock()
	payload := []byte("small-vpn-keepalive")
	unpaddedWireLen := 5 + 3 + len(payload) + 1 + 16
	for range 32 {
		errCh := make(chan error, 1)
		go func() { errCh <- cliSess.WriteFrameSync(t.Context(), FrameI2NP, payload) }()
		ft, got, readErr := srv.sess.ReadFrame()
		if readErr != nil || ft != FrameI2NP || !bytes.Equal(got, payload) {
			t.Fatalf("ReadFrame = (ft=%d, payload=%q, err=%v)", ft, string(got), readErr)
		}
		if writeErr := <-errCh; writeErr != nil {
			t.Fatalf("WriteFrameSync: %v", writeErr)
		}
	}
	paddedSeen := false
	spyMu.Lock()
	sizesSnapshot := append([]int(nil), wireSizes...)
	spyMu.Unlock()
	for _, n := range sizesSnapshot {
		if n > unpaddedWireLen {
			paddedSeen = true
			break
		}
	}
	if !paddedSeen {
		t.Fatalf("expected at least one padded small VTLS record (> %d bytes), got sizes %v", unpaddedWireLen, sizesSnapshot)
	}
}

func TestVTLSPartitionAuthDomainIsolation(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyA := [32]byte{1, 2, 3, 4}
	keyB := [32]byte{5, 6, 7, 8}
	domainA, sidA := veil.DerivePartitionCredentials(77, keyA)
	domainB, _ := veil.DerivePartitionCredentials(77, keyB)
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	serverHash, signAuth, verifyAuth := testVPNVTLSAuthPair(t)

	// Matching AuthDomain succeeds.
	runVTLSHandshakePair(t, ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          77,
		ShortID:            sidA,
		AuthDomain:         domainA,
		HasAuthDomain:      true,
		SNI:                "swcdn.apple.com",
		LocalRouterInfo:    bytes.Repeat([]byte("C"), 256),
		SignClientAuth:     signAuth,
		Clock:              clock,
	}, ServerConfig{
		StaticPrivate:    serverStatic.Bytes(),
		NetworkID:        77,
		ShortID:          sidA,
		AuthDomain:       domainA,
		HasAuthDomain:    true,
		AllowedSNIs:      []string{"swcdn.apple.com"},
		LocalRouterInfo:  bytes.Repeat([]byte("S"), 256),
		LocalRouterHash:  serverHash,
		VerifyClientAuth: verifyAuth,
		Replay:           veil.NewReplayRing(),
		Clock:            clock,
	})

	// Mismatched AuthDomain (even with identical ShortID) triggers fallback splice.
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()
	fbAccepted := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := fbLn.Accept()
		if acceptErr != nil {
			return
		}
		fbAccepted <- struct{}{}
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		_ = conn.Close()
	}()
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()
	srvErrCh := make(chan error, 1)
	go func() {
		_, _, srvErr := ServerHandshake(t.Context(), sConn, ServerConfig{
			StaticPrivate:    serverStatic.Bytes(),
			NetworkID:        77,
			ShortID:          sidA,
			AuthDomain:       domainA,
			HasAuthDomain:    true,
			AllowedSNIs:      []string{"swcdn.apple.com"},
			FallbackAddr:     fbLn.Addr().String(),
			LocalRouterInfo:  bytes.Repeat([]byte("S"), 256),
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
			Replay:           veil.NewReplayRing(),
			Clock:            clock,
		})
		srvErrCh <- srvErr
	}()

	_, _, cliErr := ClientHandshake(t.Context(), cConn, ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          77,
		ShortID:            sidA,
		AuthDomain:         domainB,
		HasAuthDomain:      true,
		SNI:                "swcdn.apple.com",
		LocalRouterInfo:    bytes.Repeat([]byte("C"), 256),
		SignClientAuth:     signAuth,
		Clock:              clock,
	})
	if cliErr == nil {
		t.Fatal("expected ClientHandshake failure with mismatched AuthDomain")
	}
	_ = cConn.Close()
	srvErr := <-srvErrCh
	if !errors.Is(srvErr, ErrFallbackSplice) {
		t.Fatalf("ServerHandshake mismatched AuthDomain err = %v, want ErrFallbackSplice", srvErr)
	}
	select {
	case <-fbAccepted:
	case <-time.After(2 * time.Second):
		t.Fatal("expected fallback origin to accept spliced mismatched-partition connection")
	}
}

func TestVTLSHandshakeAndSessionTrafficShaping(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("1122334455667788")
	if err != nil {
		t.Fatal(err)
	}
	serverHash, signAuth, verifyAuth := testVPNVTLSAuthPair(t)
	clientRI := bytes.Repeat([]byte("C"), 300)
	serverRI := bytes.Repeat([]byte("S"), 300)

	// 1. Handshake AppData padding: padded client + padded server add [32, 320]B
	// padding to handshake ApplicationData records and interoperate with legacy unpadded peers.
	captureHandshakeAppRecord := func(padClient, padServer bool) (clientAppWireLen, serverAppWireLen int) {
		now := time.Unix(1_760_000_000, 0).UTC()
		clock := func() time.Time { return now }
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		var cMu, sMu sync.Mutex
		var cWrites, sWrites [][]byte
		cSpy := &recordSizeSpyConn{
			Conn: cRaw,
			onWrite: func(n int) {
				cMu.Lock()
				cWrites = append(cWrites, make([]byte, n))
				cMu.Unlock()
			},
		}
		sSpy := &recordSizeSpyConn{
			Conn: sRaw,
			onWrite: func(n int) {
				sMu.Lock()
				sWrites = append(sWrites, make([]byte, n))
				sMu.Unlock()
			},
		}
		type srvRes struct {
			sess *Session
			err  error
		}
		srvDone := make(chan srvRes, 1)
		go func() {
			s, _, hsErr := ServerHandshake(t.Context(), sSpy, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"swcdn.apple.com"},
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: verifyAuth,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
				PadSmallRecords:  padServer,
			})
			srvDone <- srvRes{sess: s, err: hsErr}
		}()
		cliSess, _, cliErr := ClientHandshake(t.Context(), cSpy, ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "swcdn.apple.com",
			LocalRouterInfo:    clientRI,
			SignClientAuth:     signAuth,
			Clock:              clock,
			PadSmallRecords:    padClient,
		})
		if cliErr != nil {
			t.Fatalf("ClientHandshake(padC=%t, padS=%t): %v", padClient, padServer, cliErr)
		}
		defer cliSess.Close()
		srv := <-srvDone
		if srv.err != nil {
			t.Fatalf("ServerHandshake(padC=%t, padS=%t): %v", padClient, padServer, srv.err)
		}
		defer srv.sess.Close()

		cMu.Lock()
		clientAppWireLen = len(cWrites[len(cWrites)-1])
		cMu.Unlock()
		sMu.Lock()
		serverAppWireLen = len(sWrites[len(sWrites)-1])
		sMu.Unlock()
		return clientAppWireLen, serverAppWireLen
	}

	baseC, baseS := captureHandshakeAppRecord(false, false)
	padC, padS := captureHandshakeAppRecord(true, true)
	if deltaC := padC - baseC; deltaC < 32 || deltaC > 320 {
		t.Fatalf("client handshake AppData pad = %d, want in [32, 320]", deltaC)
	}
	if deltaS := padS - baseS; deltaS < 32 || deltaS > 320 {
		t.Fatalf("server handshake AppData pad = %d, want in [32, 320]", deltaS)
	}
	// Legacy unpadded client <-> padded server interop.
	_, _ = captureHandshakeAppRecord(false, true)

	// 2. Post-handshake shaping with injectable fake clock.
	var clockMu sync.Mutex
	fakeNow := time.Unix(1_760_000_000, 0).UTC()
	fakeClock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		fakeNow = fakeNow.Add(d)
		clockMu.Unlock()
	}

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()
	var spyMu sync.Mutex
	var cliSizes, srvSizes []int
	var onCliWriteEnter func()
	cSpy := &recordSizeSpyConn{
		Conn: cRaw,
		onWrite: func(n int) {
			spyMu.Lock()
			cliSizes = append(cliSizes, n)
			enter := onCliWriteEnter
			spyMu.Unlock()
			if enter != nil {
				enter()
			}
		},
	}
	sSpy := &recordSizeSpyConn{
		Conn: sRaw,
		onWrite: func(n int) {
			spyMu.Lock()
			srvSizes = append(srvSizes, n)
			spyMu.Unlock()
		},
	}

	var sendSecret, recvSecret [32]byte
	sendSecret[0] = 0x11
	recvSecret[0] = 0x22
	cliSendC, err := newTrafficCipher(veil.CipherSuiteAES128GCM, sendSecret)
	if err != nil {
		t.Fatal(err)
	}
	cliRecvC, err := newTrafficCipher(veil.CipherSuiteAES128GCM, recvSecret)
	if err != nil {
		t.Fatal(err)
	}
	srvSendC, err := newTrafficCipher(veil.CipherSuiteAES128GCM, recvSecret)
	if err != nil {
		t.Fatal(err)
	}
	srvRecvC, err := newTrafficCipher(veil.CipherSuiteAES128GCM, sendSecret)
	if err != nil {
		t.Fatal(err)
	}

	cliSess := newSessionWithCiphers(cSpy, veil.GroupX25519, cliSendC, cliRecvC, nil, vtlsSessionOptions{
		clock:           fakeClock,
		padSmallRecords: true,
		isServer:        false,
	})
	defer cliSess.Close()
	srvSess := newSessionWithCiphers(sSpy, veil.GroupX25519, srvSendC, srvRecvC, nil, vtlsSessionOptions{
		clock:           fakeClock,
		padSmallRecords: true,
		isServer:        true,
	})
	defer srvSess.Close()

	sendAndRead := func(sender, receiver *Session, frameType uint8, payload []byte, sizes *[]int) []int {
		spyMu.Lock()
		before := len(*sizes)
		spyMu.Unlock()
		errCh := make(chan error, 1)
		go func() { errCh <- sender.WriteFrameSync(t.Context(), frameType, payload) }()
		ft, got, readErr := receiver.ReadFrame()
		if readErr != nil || ft != frameType || !bytes.Equal(got, payload) {
			t.Fatalf("ReadFrame = (ft=%d, len=%d, err=%v)", ft, len(got), readErr)
		}
		if writeErr := <-errCh; writeErr != nil {
			t.Fatalf("WriteFrameSync: %v", writeErr)
		}
		spyMu.Lock()
		out := append([]int(nil), (*sizes)[before:]...)
		spyMu.Unlock()
		return out
	}

	// 2a. 1040B TunnelData-sized frames (1037B payload + 3B header = 1040B plaintext)
	// receive variable padding (> 1062B unpadded wire length).
	tunnelPayload := bytes.Repeat([]byte{0x42}, 1037)
	unpaddedTunnelWire := tlsRecordHeaderLen + 1040 + 1 + aeadTagLen
	var tunnelPadded int
	for range 24 {
		advanceClock(5 * time.Millisecond)
		recs := sendAndRead(cliSess, srvSess, FrameI2NP, tunnelPayload, &cliSizes)
		if len(recs) != 1 {
			t.Fatalf("1040B TunnelData emitted %d records, want 1", len(recs))
		}
		if recs[0] > unpaddedTunnelWire {
			tunnelPadded++
		}
	}
	if tunnelPadded == 0 {
		t.Fatalf("expected 1040B TunnelData records to receive shaping padding (> %d B)", unpaddedTunnelWire)
	}

	// 2b. Full 16383B bulk records (16380B payload + 3B header) emit exact 16405B
	// (0B padding) and invoke RecordTX so sustained bulk transfers across >3.5s do
	// not falsely re-arm idle boost (100ms spacing keeps >=5 records per 500ms
	// window above the <4 sparse-trickle threshold).
	fullPayload := bytes.Repeat([]byte{0x55}, maxAppRecordPayload-frameHeaderLen)
	for range 40 {
		advanceClock(100 * time.Millisecond)
		bulkRecs := sendAndRead(cliSess, srvSess, FrameI2NP, fullPayload, &cliSizes)
		if len(bulkRecs) != 1 || bulkRecs[0] != maxTLSRecordWire {
			t.Fatalf("16383B bulk record wire sizes = %v, want [%d]", bulkRecs, maxTLSRecordWire)
		}
	}
	// Follow-up small record right after sustained bulk must NOT exceed steadyMaxPad (144B).
	smallCheckPayload := bytes.Repeat([]byte{0x66}, 32)
	unpaddedSmallCheckWire := tlsRecordHeaderLen + frameHeaderLen + len(smallCheckPayload) + 1 + aeadTagLen
	for range 8 {
		advanceClock(5 * time.Millisecond)
		recs := sendAndRead(cliSess, srvSess, FrameI2NP, smallCheckPayload, &cliSizes)
		if len(recs) == 1 && recs[0]-unpaddedSmallCheckWire > vtlsSteadyMaxPad {
			t.Fatalf("sustained 16KiB bulk traffic falsely re-armed idle boost: pad=%d > %d", recs[0]-unpaddedSmallCheckWire, vtlsSteadyMaxPad)
		}
	}

	// 2c. Keepalive-only record receives 0B extra shaper padding and does NOT suppress
	// post-idle boost re-arming. Because ReadFrame transparently consumes FrameKeepalive,
	// pair each keepalive write with the follow-up FrameI2NP write on a concurrent reader.
	kaPayload := bytes.Repeat([]byte{0x00}, 20)
	unpaddedKAWire := tlsRecordHeaderLen + frameHeaderLen + len(kaPayload) + 1 + aeadTagLen
	smallPayload := bytes.Repeat([]byte{0x77}, 32)
	unpaddedSmallWire := tlsRecordHeaderLen + frameHeaderLen + len(smallPayload) + 1 + aeadTagLen

	sendKeepaliveThenI2NP := func() (kaWire int, firstI2NPWire int) {
		spyMu.Lock()
		before := len(cliSizes)
		spyMu.Unlock()
		errCh := make(chan error, 1)
		go func() {
			if err := cliSess.WriteFrameSync(t.Context(), FrameKeepalive, kaPayload); err != nil {
				errCh <- err
				return
			}
			advanceClock(10 * time.Millisecond)
			errCh <- cliSess.WriteFrameSync(t.Context(), FrameI2NP, smallPayload)
		}()
		ft, got, readErr := srvSess.ReadFrame()
		if readErr != nil || ft != FrameI2NP || !bytes.Equal(got, smallPayload) {
			t.Fatalf("ReadFrame after keepalive = (ft=%d, len=%d, err=%v)", ft, len(got), readErr)
		}
		if writeErr := <-errCh; writeErr != nil {
			t.Fatalf("WriteFrameSync keepalive+I2NP: %v", writeErr)
		}
		spyMu.Lock()
		out := append([]int(nil), cliSizes[before:]...)
		spyMu.Unlock()
		if len(out) != 2 {
			t.Fatalf("keepalive + follow-up I2NP emitted %d records (%v), want 2", len(out), out)
		}
		return out[0], out[1]
	}

	var sawBoostAfterKA bool
	for attempt := range 6 {
		advanceClock(5 * time.Second)
		kaWire, firstI2NP := sendKeepaliveThenI2NP()
		if kaWire != unpaddedKAWire {
			t.Fatalf("attempt %d keepalive-only wire = %d, want exact %d (0B shaper pad)", attempt, kaWire, unpaddedKAWire)
		}
		if firstI2NP-unpaddedSmallWire > vtlsSteadyMaxPad {
			sawBoostAfterKA = true
		}
		for range 11 {
			advanceClock(5 * time.Millisecond)
			recs := sendAndRead(cliSess, srvSess, FrameI2NP, smallPayload, &cliSizes)
			if len(recs) == 1 && recs[0]-unpaddedSmallWire > vtlsSteadyMaxPad {
				sawBoostAfterKA = true
			}
		}
		if sawBoostAfterKA {
			break
		}
	}
	if !sawBoostAfterKA {
		t.Fatal("keepalive suppressed post-idle burst re-arming (never exceeded steadyMaxPad=144)")
	}

	// 2d. Coalesced FrameKeepalive + FrameI2NP in one TLS record (queued via async WriteFrame
	// while writeLoop is blocked writing a barrier record on synchronous net.Pipe) keeps
	// hasNonKeepalive=true and receives shaping padding.
	var coalescedPadded bool
	unpaddedCoalescedWire := tlsRecordHeaderLen + (frameHeaderLen + len(kaPayload)) + (frameHeaderLen + len(smallPayload)) + 1 + aeadTagLen
	for range 12 {
		advanceClock(5 * time.Millisecond)
		spyMu.Lock()
		before := len(cliSizes)
		spyMu.Unlock()
		// Block writeLoop on the barrier write on synchronous net.Pipe so both
		// async WriteFrame calls queue together and coalesce into a single record.
		writeEntered := make(chan struct{}, 2)
		spyMu.Lock()
		onCliWriteEnter = func() {
			select {
			case writeEntered <- struct{}{}:
			default:
			}
		}
		spyMu.Unlock()
		barrierDone := make(chan error, 1)
		go func() { barrierDone <- cliSess.WriteFrameSync(t.Context(), FrameI2NP, []byte("barrier")) }()
		<-writeEntered
		spyMu.Lock()
		onCliWriteEnter = nil
		spyMu.Unlock()
		if err := cliSess.WriteFrame(FrameKeepalive, kaPayload); err != nil {
			t.Fatalf("async WriteFrame(keepalive): %v", err)
		}
		if err := cliSess.WriteFrame(FrameI2NP, smallPayload); err != nil {
			t.Fatalf("async WriteFrame(I2NP): %v", err)
		}
		// Now drain barrier + coalesced (keepalive consumed internally + smallPayload).
		if ft, got, rErr := srvSess.ReadFrame(); rErr != nil || ft != FrameI2NP || string(got) != "barrier" {
			t.Fatalf("ReadFrame(barrier) = (%d, %q, %v)", ft, string(got), rErr)
		}
		if err := <-barrierDone; err != nil {
			t.Fatalf("barrier WriteFrameSync: %v", err)
		}
		if ft, got, rErr := srvSess.ReadFrame(); rErr != nil || ft != FrameI2NP || !bytes.Equal(got, smallPayload) {
			t.Fatalf("ReadFrame(coalesced) = (%d, %dB, %v)", ft, len(got), rErr)
		}
		spyMu.Lock()
		recs := append([]int(nil), cliSizes[before:]...)
		spyMu.Unlock()
		if len(recs) == 2 && recs[1] > unpaddedCoalescedWire {
			coalescedPadded = true
			break
		}
	}
	if !coalescedPadded {
		t.Fatal("coalesced Keepalive+FrameI2NP record did not receive shaping padding")
	}

	// 2e. Multi-record FrameI2NP whose continuation tail starts with 0x03 (FrameKeepalive)
	// must NOT be misclassified as keepalive-only.
	multiPayload := bytes.Repeat([]byte{FrameKeepalive}, maxAppRecordPayload+128)
	tailPlainLen := frameHeaderLen + len(multiPayload) - maxAppRecordPayload
	unpaddedTailWire := tlsRecordHeaderLen + tailPlainLen + 1 + aeadTagLen
	var tailPadded bool
	for range 12 {
		advanceClock(5 * time.Millisecond)
		recs := sendAndRead(cliSess, srvSess, FrameI2NP, multiPayload, &cliSizes)
		if len(recs) != 2 {
			t.Fatalf("multi-record FrameI2NP emitted %d records, want 2", len(recs))
		}
		if recs[0] != maxTLSRecordWire {
			t.Fatalf("first record of multi-record FrameI2NP = %d, want %d", recs[0], maxTLSRecordWire)
		}
		if recs[1] > unpaddedTailWire {
			tailPadded = true
			break
		}
	}
	if !tailPadded {
		t.Fatal("multi-record FrameI2NP continuation starting with 0x03 was misclassified as keepalive-only")
	}

	// 2f. Server boostCeiling (4096) allows >144B padding on 1500B burst records,
	// whereas client boostCeiling (1400) falls through to steadyMaxPad (<= 144B).
	midPayload := bytes.Repeat([]byte{0x88}, 1500-frameHeaderLen)
	unpaddedMidWire := tlsRecordHeaderLen + 1500 + 1 + aeadTagLen
	var srvMidBoost bool
	for range 3 {
		advanceClock(5 * time.Second)
		for range 12 {
			advanceClock(5 * time.Millisecond)
			recs := sendAndRead(srvSess, cliSess, FrameI2NP, midPayload, &srvSizes)
			if len(recs) == 1 && recs[0]-unpaddedMidWire > vtlsSteadyMaxPad {
				srvMidBoost = true
			}
		}
		if srvMidBoost {
			break
		}
	}
	if !srvMidBoost {
		t.Fatal("expected server 1500B burst records to exceed steadyMaxPad=144 under 4096B server boostCeiling")
	}
	advanceClock(5 * time.Second)
	for range 12 {
		advanceClock(5 * time.Millisecond)
		recs := sendAndRead(cliSess, srvSess, FrameI2NP, midPayload, &cliSizes)
		if len(recs) == 1 && recs[0]-unpaddedMidWire > vtlsSteadyMaxPad {
			t.Fatalf("client 1500B record pad = %d exceeded steadyMaxPad %d", recs[0]-unpaddedMidWire, vtlsSteadyMaxPad)
		}
	}
}

func BenchmarkVTLSSealRecordInPlaceWithPadding(b *testing.B) {
	var secret [32]byte
	secret[0] = 0x42
	c, err := newTrafficCipher(veil.CipherSuiteAES128GCM, secret)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Wipe()
	buf := make([]byte, maxTLSRecordWire)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.SealRecordInPlaceWithPadding(buf, 1040, 48, veil.TLSRecordApplicationData); err != nil {
			b.Fatal(err)
		}
	}
}
