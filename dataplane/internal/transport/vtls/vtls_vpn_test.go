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
