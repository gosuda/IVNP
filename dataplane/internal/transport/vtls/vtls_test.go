package vtls

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	"gosuda.org/ivnp/internal/pool"
)

func TestVTLSHandshakeChunkedFramesAndKeyUpdate(t *testing.T) {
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

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	clientRI := bytes.Repeat([]byte("A"), 512)
	serverRI := bytes.Repeat([]byte("B"), 512)
	serverHash, signAuth, verifyAuth := testVTLSClientAuthPair(t)

	type hsRes struct {
		sess *Session
		ri   []byte
		err  error
	}
	serverDone := make(chan hsRes, 1)
	go func() {
		s, ri, hsErr := ServerHandshake(t.Context(), serverConn, ServerConfig{
			StaticPrivate:    serverStatic.Bytes(),
			NetworkID:        77,
			ShortID:          shortID,
			AllowedSNIs:      []string{"swcdn.apple.com", "fonts.gstatic.com"},
			LocalRouterInfo:  serverRI,
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
			Replay:           veil.NewReplayRing(),
			Clock:            clock,
		})
		serverDone <- hsRes{sess: s, ri: ri, err: hsErr}
	}()

	clientSess, gotServerRI, err := ClientHandshake(t.Context(), clientConn, ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          77,
		ShortID:            shortID,
		SNI:                "swcdn.apple.com",
		ALPN:               []string{"http/1.1"},
		LocalRouterInfo:    clientRI,
		SignClientAuth:     signAuth,
		Clock:              clock,
	})
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	defer clientSess.Close()

	srv := <-serverDone
	if srv.err != nil {
		t.Fatalf("ServerHandshake: %v", srv.err)
	}
	defer srv.sess.Close()

	if !bytes.Equal(gotServerRI, serverRI) || !bytes.Equal(srv.ri, clientRI) {
		t.Fatal("mutual RouterInfo exchange mismatch")
	}

	// Send keepalive + large chunked I2NP frame (48 KiB) + reciprocal KeyUpdate.
	large := make([]byte, 48*1024)
	_, _ = rand.Read(large)
	errCh := make(chan error, 1)
	go func() {
		if err := clientSess.WriteKeepalive(); err != nil {
			errCh <- err
			return
		}
		if err := clientSess.WriteFrame(FrameI2NP, large); err != nil {
			errCh <- err
			return
		}
		if err := clientSess.RotateSendKey(true); err != nil {
			errCh <- err
			return
		}
		errCh <- clientSess.WriteFrame(FrameI2NP, []byte("after-key-update"))
	}()

	ft, gotLarge, err := srv.sess.ReadFrame()
	if err != nil || ft != FrameI2NP || !bytes.Equal(gotLarge, large) {
		t.Fatalf("large ReadFrame: ft=%d len=%d err=%v", ft, len(gotLarge), err)
	}
	ft, gotAfter, err := srv.sess.ReadFrame()
	if err != nil || ft != FrameI2NP || string(gotAfter) != "after-key-update" {
		t.Fatalf("post-KeyUpdate ReadFrame: ft=%d data=%q err=%v", ft, string(gotAfter), err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client write error: %v", err)
	}

	// Server replies under its newly rotated send key (triggered by requestPeerUpdate=true).
	replyDone := make(chan error, 1)
	go func() {
		replyDone <- srv.sess.WriteFrame(FrameI2NP, []byte("server-post-update"))
	}()
	ft, gotReply, err := clientSess.ReadFrame()
	if err != nil || ft != FrameI2NP || string(gotReply) != "server-post-update" {
		t.Fatalf("client post-KeyUpdate ReadFrame: ft=%d data=%q err=%v", ft, string(gotReply), err)
	}
	if err := <-replyDone; err != nil {
		t.Fatalf("server write error: %v", err)
	}

	cSend, cRecv := clientSess.KeyRotationCounts()
	sSend, sRecv := srv.sess.KeyRotationCounts()
	if cSend != 1 || cRecv != 1 || sSend != 1 || sRecv != 1 {
		t.Fatalf("KeyRotationCounts = client(%d,%d) server(%d,%d), want (1,1) (1,1)", cSend, cRecv, sSend, sRecv)
	}
}

func TestVTLSActiveProbeReplayAndWrongCredentialsSpliceToFallback(t *testing.T) {
	// Mock genuine HTTPS fallback target returning a recognizable marker.
	fallbackLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fallbackLn.Close()
	const fallbackReply = "HTTP/1.1 404 Not Found\r\nServer: genuine-cdn\r\n\r\n"
	go func() {
		for {
			c, acceptErr := fallbackLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte(fallbackReply))
			}(c)
		}
	}()

	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("aabbccdd")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_750_000_000, 0).UTC()
	replay := veil.NewReplayRing()

	serverHash, _, verifyAuth := testVTLSClientAuthPair(t)
	runProbe := func(t *testing.T, probeRecord []byte) {
		t.Helper()
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		done := make(chan error, 1)
		go func() {
			_, _, hsErr := ServerHandshake(t.Context(), serverConn, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"swcdn.apple.com"},
				LocalRouterInfo:  []byte("server-ri"),
				LocalRouterHash:  serverHash,
				VerifyClientAuth: verifyAuth,
				FallbackAddr:     fallbackLn.Addr().String(),
				Replay:           replay,
				Clock:            func() time.Time { return now },
			})
			done <- hsErr
		}()

		if _, writeErr := clientConn.Write(probeRecord); writeErr != nil {
			t.Fatalf("write probe: %v", writeErr)
		}
		reply, readErr := io.ReadAll(clientConn)
		if readErr != nil {
			t.Fatalf("read fallback reply: %v", readErr)
		}
		if string(reply) != fallbackReply {
			t.Fatalf("fallback reply = %q, want %q", string(reply), fallbackReply)
		}
		if hsErr := <-done; !errors.Is(hsErr, ErrFallbackSplice) {
			t.Fatalf("ServerHandshake err = %v, want ErrFallbackSplice", hsErr)
		}
	}

	// Build an unauthenticated TLS 1.3 ClientHello (random legacy_session_id, like a real prober).
	var randBytes, randSess, fakeKey [32]byte
	_, _ = rand.Read(randBytes[:])
	_, _ = rand.Read(randSess[:])
	_, _ = rand.Read(fakeKey[:])
	unauthCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:             "swcdn.apple.com",
		Random:          randBytes,
		LegacySessionID: randSess[:],
		KeyShareX25519:  fakeKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	var unauthRec bytes.Buffer
	_ = writePlainRecord(&unauthRec, veil.TLSRecordHandshake, veil.TLSVersion10, unauthCH)

	t.Run("unauthenticated ClientHello splices to fallback", func(t *testing.T) {
		runProbe(t, unauthRec.Bytes())
	})

	// Build a valid ClientHello, pre-seed replay ring with its digest, and prove replay falls back.
	eph, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	claims := veil.AuthClaims{
		Version:   veil.ProtocolVersion,
		NetworkID: 77,
		Timestamp: uint32(now.Unix()),
		ShortID:   shortID,
	}
	token, _, err := veil.SealAuthToken(eph, serverStatic.PublicKey(), randBytes[:], []byte("swcdn.apple.com"), veil.LabelVTLSAuth, claims)
	if err != nil {
		t.Fatal(err)
	}
	replay.CheckAndRecord(veil.ReplayDigest(eph.PublicKey().Bytes(), token), now)
	var ephPub [32]byte
	copy(ephPub[:], eph.PublicKey().Bytes())
	replayedCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:             "swcdn.apple.com",
		Random:          randBytes,
		LegacySessionID: token[:],
		KeyShareX25519:  ephPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	var replayRec bytes.Buffer
	_ = writePlainRecord(&replayRec, veil.TLSRecordHandshake, veil.TLSVersion10, replayedCH)

	t.Run("replayed ClientHello splices to fallback", func(t *testing.T) {
		runProbe(t, replayRec.Bytes())
	})

	// Expired timestamp must also splice cleanly to fallback.
	expiredClaims := claims
	expiredClaims.Timestamp = uint32(now.Add(-2 * veil.MaxClockSkew).Unix())
	expToken, _, err := veil.SealAuthToken(eph, serverStatic.PublicKey(), randBytes[:], []byte("swcdn.apple.com"), veil.LabelVTLSAuth, expiredClaims)
	if err != nil {
		t.Fatal(err)
	}
	expCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:             "swcdn.apple.com",
		Random:          randBytes,
		LegacySessionID: expToken[:],
		KeyShareX25519:  ephPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	var expRec bytes.Buffer
	_ = writePlainRecord(&expRec, veil.TLSRecordHandshake, veil.TLSVersion10, expCH)

	t.Run("expired timestamp ClientHello splices to fallback", func(t *testing.T) {
		runProbe(t, expRec.Bytes())
	})
}

func TestVTLSTwoGearFallbackHardCapAndStrictTargetPinning(t *testing.T) {
	// Mock upstream blasts 256 KiB; two-gear limiter must cap total bytes cleanly.
	floodLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer floodLn.Close()
	go func() {
		for {
			c, acceptErr := floodLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				_, _ = conn.Write(bytes.Repeat([]byte("X"), 256<<10))
			}(c)
		}
	}()

	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	var randBytes, randSess, fakeKey [32]byte
	_, _ = rand.Read(randBytes[:])
	_, _ = rand.Read(randSess[:])
	_, _ = rand.Read(fakeKey[:])

	// Probe with an unapproved arbitrary SNI to verify strict fallback pinning (no SSRF).
	evilCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:             "evil-attacker-ssrf.example",
		Random:          randBytes,
		LegacySessionID: randSess[:],
		KeyShareX25519:  fakeKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	var evilRec bytes.Buffer
	_ = writePlainRecord(&evilRec, veil.TLSRecordHandshake, veil.TLSVersion10, evilCH)

	// 1. Pinned FallbackAddr: dials ONLY the pinned target and enforces HardMaxBytes.
	limiter := veil.NewFallbackLimiter(veil.FallbackPolicy{
		BurstBytes:             1024,
		SlowRateBytesPerSec:    64 << 10,
		HardMaxBytes:           4096,
		MaxDuration:            5 * time.Second,
		GlobalRateBytesPerSec:  256 << 10,
		MaxConcurrentPerSubnet: 2,
		MaxGlobalConcurrent:    8,
	}, nil)
	var dialedTarget atomic.Value
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	serverHash, _, verifyAuth := testVTLSClientAuthPair(t)
	done := make(chan error, 1)
	go func() {
		_, _, hsErr := ServerHandshake(t.Context(), serverConn, ServerConfig{
			StaticPrivate: serverStatic.Bytes(),
			NetworkID:     105,
			SNIPolicy: veil.SNIServerPolicy{
				DBVersion:    veil.SNIDBVersion,
				Classes:      veil.ClassUpdateApple,
				FallbackAddr: floodLn.Addr().String(),
			},
			FallbackLimiter: limiter,
			FallbackDial: func(ctx context.Context, addr string) (net.Conn, error) {
				dialedTarget.Store(addr)
				return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			},
			LocalRouterInfo:  []byte("server-ri"),
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
		})
		_ = serverConn.Close()
		done <- hsErr
	}()

	if _, writeErr := clientConn.Write(evilRec.Bytes()); writeErr != nil {
		t.Fatal(writeErr)
	}
	received, _ := io.ReadAll(clientConn)
	if hsErr := <-done; !errors.Is(hsErr, ErrFallbackSplice) {
		t.Fatalf("ServerHandshake err = %v, want ErrFallbackSplice", hsErr)
	}
	if got, _ := dialedTarget.Load().(string); got != floodLn.Addr().String() {
		t.Fatalf("fallback dialed %q, want strictly pinned %q", got, floodLn.Addr().String())
	}
	if len(received) == 0 || int64(len(received)) > 4096 {
		t.Fatalf("fallback transferred %d bytes, want 1..4096 (hard cap enforced)", len(received))
	}

	// 2. Empty FallbackAddr with unapproved SNI: must NEVER dial upstream (zero SSRF).
	var dialedUnapproved atomic.Bool
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	done2 := make(chan error, 1)
	go func() {
		_, _, hsErr := ServerHandshake(t.Context(), s2, ServerConfig{
			StaticPrivate: serverStatic.Bytes(),
			NetworkID:     105,
			SNIPolicy: veil.SNIServerPolicy{
				DBVersion: veil.SNIDBVersion,
				Classes:   veil.ClassUpdateApple,
			},
			FallbackDial: func(ctx context.Context, addr string) (net.Conn, error) {
				dialedUnapproved.Store(true)
				return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			},
			LocalRouterInfo:  []byte("server-ri"),
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
		})
		_ = s2.Close()
		done2 <- hsErr
	}()
	if _, writeErr := c2.Write(evilRec.Bytes()); writeErr != nil {
		t.Fatal(writeErr)
	}
	_, _ = io.ReadAll(c2)
	if hsErr := <-done2; !errors.Is(hsErr, ErrFallbackSplice) {
		t.Fatalf("unapproved SNI ServerHandshake err = %v, want ErrFallbackSplice", hsErr)
	}
	if dialedUnapproved.Load() {
		t.Fatal("fallback dialed upstream for unapproved SNI without pinned FallbackAddr")
	}
}

func BenchmarkVTLSSealRecord(b *testing.B) {
	for _, tc := range []struct {
		name  string
		suite uint16
	}{
		{name: "AES128GCM", suite: veil.CipherSuiteAES128GCM},
		{name: "ChaCha20Poly1305", suite: veil.CipherSuiteChaCha20Poly1305},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var secret [32]byte
			_, _ = rand.Read(secret[:])
			c, err := newTrafficCipher(tc.suite, secret)
			if err != nil {
				b.Fatal(err)
			}
			payload := make([]byte, 1400)
			dst := make([]byte, 0, 2048)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				var sealErr error
				dst, sealErr = c.SealRecord(dst[:0], veil.TLSRecordApplicationData, payload, 0)
				if sealErr != nil {
					b.Fatal(sealErr)
				}
			}
		})
	}
}

func TestVTLSContinuousStreamPackingAndSplitHeaders(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_750_000_000, 0).UTC()
	clock := func() time.Time { return now }

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverHash, signAuth, verifyAuth := testVTLSClientAuthPair(t)
	srvDone := make(chan *Session, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			srvDone <- nil
			return
		}
		s, _, hsErr := ServerHandshake(t.Context(), conn, ServerConfig{
			StaticPrivate:    serverStatic.Bytes(),
			NetworkID:        105,
			AllowedSNIs:      []string{"swcdn.apple.com"},
			LocalRouterInfo:  []byte("srv-ri"),
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
			Clock:            clock,
		})
		if hsErr != nil {
			_ = conn.Close()
			srvDone <- nil
			return
		}
		srvDone <- s
	}()

	cliConn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cliSess, _, err := ClientHandshake(t.Context(), cliConn, ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          105,
		SNI:                "swcdn.apple.com",
		LocalRouterInfo:    []byte("cli-ri"),
		SignClientAuth:     signAuth,
		Clock:              clock,
	})
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	defer cliSess.Close()
	srvSess := <-srvDone
	if srvSess == nil {
		t.Fatal("ServerHandshake failed")
	}
	defer srvSess.Close()

	// Blast 64 varied frames (spanning 16 KiB TLS record boundaries including
	// 3-byte frame headers split across consecutive records).
	const count = 64
	sent := make([][]byte, count)
	for i := range count {
		size := 1024 + (i*317)%2048
		if i == 17 {
			size = 16382 // forces next 3-byte header right across 16383B record boundary
		}
		buf := make([]byte, size)
		_, _ = rand.Read(buf)
		sent[i] = buf
	}
	errCh := make(chan error, 1)
	go func() {
		for _, msg := range sent {
			if err := cliSess.WriteFrame(FrameI2NP, msg); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()
	for i := range count {
		ft, got, readErr := srvSess.ReadFrame()
		if readErr != nil || ft != FrameI2NP || !bytes.Equal(got, sent[i]) {
			t.Fatalf("frame %d mismatch: ft=%d len=%d want=%d err=%v", i, ft, len(got), len(sent[i]), readErr)
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write error: %v", err)
	}
}

func TestVTLSCloseInsideReadFramesHandlerDoesNotDeadlock(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	var secretA, secretB [32]byte
	_, _ = rand.Read(secretA[:])
	_, _ = rand.Read(secretB[:])

	cli, err := newSession(cConn, veil.CipherSuiteChaCha20Poly1305, veil.GroupX25519, secretA, secretB)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := newSession(sConn, veil.CipherSuiteChaCha20Poly1305, veil.GroupX25519, secretB, secretA)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Enqueue two frames so both can arrive in one TLS record.
	writeErrCh := make(chan error, 1)
	go func() {
		if err := cli.WriteFrame(FrameI2NP, []byte("first")); err != nil {
			writeErrCh <- err
			return
		}
		writeErrCh <- cli.WriteFrame(FrameI2NP, []byte("second"))
	}()

	var seen int
	readDone := make(chan error, 1)
	go func() {
		readDone <- srv.ReadFrames(func(ft uint8, payload []byte) error {
			seen++
			if seen == 1 {
				_ = srv.Close()
			}
			return nil
		})
	}()

	select {
	case readErr := <-readDone:
		if !errors.Is(readErr, ErrClosed) {
			t.Fatalf("ReadFrames err = %v, want ErrClosed", readErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReadFrames deadlocked when handler called Close()")
	}
	if seen != 1 {
		t.Fatalf("handler invocations = %d, want 1", seen)
	}
	_ = <-writeErrCh
}

type blockingFailConn struct {
	net.Conn
	started chan struct{}
	release chan struct{}
	once    sync.Once
	failErr error
}

func (c *blockingFailConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	<-c.release
	return 0, c.failErr
}

func (c *blockingFailConn) Close() error {
	select {
	case <-c.release:
	default:
		close(c.release)
	}
	return c.Conn.Close()
}

func TestVTLSWriteShutdownVsFailLoopAndClose(t *testing.T) {
	p1, p2 := net.Pipe()
	defer p2.Close()
	conn := &blockingFailConn{
		Conn:    p1,
		started: make(chan struct{}),
		release: make(chan struct{}),
		failErr: errors.New("synthetic write failure"),
	}

	var secretA, secretB [32]byte
	_, _ = rand.Read(secretA[:])
	_, _ = rand.Read(secretB[:])
	sess, err := newSession(conn, veil.CipherSuiteChaCha20Poly1305, veil.GroupX25519, secretA, secretB)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	// Trigger writeLoop into Write() where it blocks on conn.release.
	if err := sess.WriteFrame(FrameI2NP, []byte("trigger")); err != nil {
		t.Fatalf("initial WriteFrame: %v", err)
	}
	<-conn.started

	// Saturate writeQueue and spawn concurrent blocked writers (both async and sync).
	var wg sync.WaitGroup
	const writers = 16
	payload := bytes.Repeat([]byte("P"), 64)
	for i := range writers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := range 64 {
				if (idx+j)%4 == 0 {
					_ = sess.WriteFrameSync(t.Context(), FrameI2NP, payload)
				} else {
					_ = sess.WriteFrame(FrameI2NP, payload)
				}
			}
		}(i)
	}

	// Unblock conn.Write so failLoop runs concurrently with writers, then Close().
	close(conn.release)
	wg.Wait()
	_ = sess.Close()

	if queued := sess.writeQueueLen(); queued != 0 {
		t.Fatalf("writeQueue has %d undrained items after shutdown", queued)
	}
}

func TestVTLSTrafficCipherWipeRotateSeqLimitAndValidation(t *testing.T) {
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	c, err := newTrafficCipher(veil.CipherSuiteAES128GCM, secret)
	if err != nil {
		t.Fatal(err)
	}

	// Exhausted sequence number must reject sealing and opening without wrapping.
	c.seq = math.MaxUint64
	if _, err := c.SealRecord(nil, veil.TLSRecordApplicationData, []byte("x"), 0); !errors.Is(err, ErrRecord) {
		t.Fatalf("SealRecord at MaxUint64 = %v, want ErrRecord", err)
	}
	buf := make([]byte, tlsRecordHeaderLen+1+aeadTagLen+16)
	if _, err := c.SealRecordInPlace(buf, 1, veil.TLSRecordApplicationData); !errors.Is(err, ErrRecord) {
		t.Fatalf("SealRecordInPlace at MaxUint64 = %v, want ErrRecord", err)
	}
	hdr := [tlsRecordHeaderLen]byte{veil.TLSRecordApplicationData, 0x03, 0x03, 0, aeadTagLen + 1}
	if _, _, err := c.OpenRecord(hdr, make([]byte, aeadTagLen+1)); !errors.Is(err, ErrRecord) {
		t.Fatalf("OpenRecord at MaxUint64 = %v, want ErrRecord", err)
	}
	if c.seq != math.MaxUint64 {
		t.Fatalf("seq wrapped to %d", c.seq)
	}

	// Wipe must nil AEAD and reject Rotate / Seal / Open cleanly.
	c.Wipe()
	if c.aead != nil {
		t.Fatal("Wipe left non-nil aead")
	}
	if err := c.Rotate(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Rotate after Wipe = %v, want ErrClosed", err)
	}
	if _, err := c.SealRecord(nil, veil.TLSRecordApplicationData, []byte("x"), 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("SealRecord after Wipe = %v, want ErrClosed", err)
	}

	// Validate inbound KeyUpdate trailing bytes and invalid request_update byte.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	sess, err := newSession(p1, veil.CipherSuiteAES128GCM, veil.GroupX25519, secret, secret)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	sess.readMu.Lock()
	trailing := append(veil.BuildKeyUpdate(false), 0x00)
	if err := sess.handleInboundHandshakeLocked(trailing); !errors.Is(err, ErrRecord) {
		t.Fatalf("KeyUpdate with trailing byte = %v, want ErrRecord", err)
	}
	badReq := veil.BuildKeyUpdate(false)
	badReq[4] = 2
	if err := sess.handleInboundHandshakeLocked(badReq); !errors.Is(err, ErrRecord) {
		t.Fatalf("KeyUpdate with update_requested=2 = %v, want ErrRecord", err)
	}
	sess.readMu.Unlock()

	// processReq with an already-released lease must signal req.done with ErrFrame instead of hanging.
	lease, ok := pool.AcquireLease(16)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	lease.Release()
	done := make(chan error, 1)
	w := vtlsWriterState{s: sess, wireBuf: make([]byte, maxTLSRecordWire)}
	if err := w.processReq(vtlsWriteReq{lease: lease, n: 16, flushSync: true, done: done}); err != nil {
		t.Fatalf("processReq released lease returned err = %v", err)
	}
	select {
	case doneErr := <-done:
		if !errors.Is(doneErr, ErrFrame) {
			t.Fatalf("req.done = %v, want ErrFrame", doneErr)
		}
	default:
		t.Fatal("processReq failed to signal req.done on invalid lease")
	}
}

func TestVTLSDuplicateChangeCipherSpecRejected(t *testing.T) {
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	c, err := newTrafficCipher(veil.CipherSuiteAES128GCM, secret)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Wipe()

	var twoCCS bytes.Buffer
	_ = writePlainRecord(&twoCCS, veil.TLSRecordChangeCipherSpec, veil.TLSVersion12, changeCipherSpecPayload)
	_ = writePlainRecord(&twoCCS, veil.TLSRecordChangeCipherSpec, veil.TLSVersion12, changeCipherSpecPayload)

	t.Run("verifyClientFinished", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() { _, _ = c1.Write(twoCCS.Bytes()) }()
		if err := verifyClientFinished(c2, c, secret, secret); !errors.Is(err, ErrHandshake) {
			t.Fatalf("verifyClientFinished(2x CCS) = %v, want ErrHandshake", err)
		}
	})

	t.Run("verifyServerEncryptedFlight", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() { _, _ = c1.Write(twoCCS.Bytes()) }()
		tr := &bytes.Buffer{}
		if err := verifyServerEncryptedFlight(c2, c, secret, secret, hashBuffer{tr}); !errors.Is(err, ErrHandshake) {
			t.Fatalf("verifyServerEncryptedFlight(2x CCS) = %v, want ErrHandshake", err)
		}
	})
}

type hashBuffer struct{ *bytes.Buffer }

func (h hashBuffer) Sum(b []byte) []byte { return b }

func TestVTLSSpliceFallbackUnblocksOnContextCancel(t *testing.T) {
	clientPeer, clientSide := net.Pipe()
	defer clientPeer.Close()
	defer clientSide.Close()

	upstreamServer, upstreamClient := net.Pipe()
	defer upstreamServer.Close()
	defer upstreamClient.Close()

	peeked := []byte("peeked-client-hello")
	peekedRead := make(chan struct{})
	go func() {
		buf := make([]byte, len(peeked))
		if _, err := io.ReadFull(upstreamServer, buf); err == nil {
			close(peekedRead)
		}
		// Hold upstream open without writing to simulate a stalled fallback origin.
		_, _ = io.Copy(io.Discard, upstreamServer)
	}()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- spliceFallback(ctx, clientSide, peeked, "fallback.invalid:443", func(context.Context, string) (net.Conn, error) {
			return upstreamClient, nil
		}, nil)
	}()

	<-peekedRead
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("spliceFallback did not unblock promptly after context cancellation")
	}
}

func TestVTLSGrowableWriteQueueBackpressureCancelKeepsSessionAlive(t *testing.T) {
	p1, p2 := net.Pipe()
	defer p2.Close()
	conn := &blockingFailConn{
		Conn:    p1,
		started: make(chan struct{}),
		release: make(chan struct{}),
		failErr: nil,
	}

	var secretA, secretB [32]byte
	_, _ = rand.Read(secretA[:])
	_, _ = rand.Read(secretB[:])
	cli, err := newSession(conn, veil.CipherSuiteAES128GCM, veil.GroupX25519, secretA, secretB)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := newSession(p2, veil.CipherSuiteAES128GCM, veil.GroupX25519, secretB, secretA)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Trigger writeLoop into blocked conn.Write.
	if err := cli.WriteFrame(FrameI2NP, []byte("first")); err != nil {
		t.Fatalf("first WriteFrame: %v", err)
	}
	<-conn.started

	// Fill growable ring all the way from 16 up to writeQueueCapacity (512).
	for i := range writeQueueCapacity {
		payload := []byte{byte(i), byte(i >> 8)}
		if err := cli.WriteFrame(FrameI2NP, payload); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	if got := cli.writeQueueLen(); got != writeQueueCapacity {
		t.Fatalf("writeQueueLen = %d, want %d", got, writeQueueCapacity)
	}

	// One more frame with a canceled context must fail cleanly without closing the session.
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := cli.WriteFrameContext(cancelCtx, FrameI2NP, []byte("overflow")); !errors.Is(err, context.Canceled) {
		t.Fatalf("overflow WriteFrameContext = %v, want context.Canceled", err)
	}
	if cli.closed.Load() {
		t.Fatal("backpressure cancellation closed healthy VTLS session")
	}
}

func TestVTLSReadFramesConcurrentReadFrameAndCloseWipesRawBuf(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	var secretA, secretB [32]byte
	_, _ = rand.Read(secretA[:])
	_, _ = rand.Read(secretB[:])

	cli, err := newSession(cConn, veil.CipherSuiteChaCha20Poly1305, veil.GroupX25519, secretA, secretB)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := newSession(sConn, veil.CipherSuiteChaCha20Poly1305, veil.GroupX25519, secretB, secretA)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	firstPayload := bytes.Repeat([]byte{0xA5}, 1024)
	secondPayload := bytes.Repeat([]byte{0x5A}, 4096)

	writeErrCh := make(chan error, 1)
	go func() {
		if err := cli.WriteFrameSync(t.Context(), FrameI2NP, firstPayload); err != nil {
			writeErrCh <- err
			return
		}
		writeErrCh <- cli.WriteFrameSync(t.Context(), FrameI2NP, secondPayload)
	}()

	entered := make(chan struct{})
	proceed := make(chan struct{})
	stopErr := ErrClosed
	readFramesDone := make(chan error, 1)
	go func() {
		readFramesDone <- srv.ReadFrames(func(ft uint8, payload []byte) error {
			if ft != FrameI2NP || !bytes.Equal(payload, firstPayload) {
				t.Errorf("initial frame payload mismatch: ft=%d len=%d", ft, len(payload))
				return ErrFrame
			}
			close(entered)
			<-proceed
			// Payload must remain intact even after concurrent ReadFrame and Close().
			if !bytes.Equal(payload, firstPayload) {
				t.Errorf("frame payload corrupted while callback was active")
				return ErrFrame
			}
			return stopErr
		})
	}()

	<-entered
	// Concurrent ReadFrame and ReadFrames must be rejected without touching
	// rawBuf while a ReadFrames callback borrows its slice.
	if _, _, err := srv.ReadFrame(); !errors.Is(err, ErrFrame) {
		t.Fatalf("concurrent ReadFrame err = %v, want ErrFrame", err)
	}
	if err := srv.ReadFrames(func(uint8, []byte) error { return nil }); !errors.Is(err, ErrFrame) {
		t.Fatalf("concurrent ReadFrames err = %v, want ErrFrame", err)
	}

	// Close defers wiping srv.rawBuf via wipePending while the callback is active.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	close(proceed)
	if err := <-readFramesDone; !errors.Is(err, stopErr) {
		t.Fatalf("ReadFrames err = %v, want %v", err, stopErr)
	}
	_ = <-writeErrCh

	srv.readMu.Lock()
	for i, b := range srv.rawBuf {
		if b != 0 {
			srv.readMu.Unlock()
			t.Fatalf("srv.rawBuf[%d] = 0x%02x after Close, want 0", i, b)
		}
	}
	srv.readMu.Unlock()
}

func TestVTLSWriteQueueByteCap(t *testing.T) {
	p1, p2 := net.Pipe()
	defer p2.Close()
	conn := &blockingFailConn{
		Conn:    p1,
		started: make(chan struct{}),
		release: make(chan struct{}),
		failErr: errors.New("synthetic fail"),
	}

	var secretA, secretB [32]byte
	_, _ = rand.Read(secretA[:])
	_, _ = rand.Read(secretB[:])
	cli, err := newSession(conn, veil.CipherSuiteAES128GCM, veil.GroupX25519, secretA, secretB)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if err := cli.WriteFrame(FrameI2NP, []byte("trigger")); err != nil {
		t.Fatalf("trigger WriteFrame: %v", err)
	}
	<-conn.started

	// Each frame wireLen is 3 + 65533 = 65536 bytes; 64 frames hit exact 4 MiB byte cap
	// while remaining well below the 512-frame count cap.
	const chunkPayloadLen = (64 << 10) - frameHeaderLen
	const framesToCap = writeQueueMaxBytes / (chunkPayloadLen + frameHeaderLen)
	chunk := bytes.Repeat([]byte{0x42}, chunkPayloadLen)
	for i := range framesToCap {
		if err := cli.WriteFrame(FrameI2NP, chunk); err != nil {
			t.Fatalf("enqueue frame %d/%d: %v", i+1, framesToCap, err)
		}
	}
	if gotLen := cli.writeQueueLen(); gotLen != framesToCap {
		t.Fatalf("writeQueueLen = %d, want %d", gotLen, framesToCap)
	}
	if gotBytes := cli.writeQueueBytes(); gotBytes != writeQueueMaxBytes {
		t.Fatalf("writeQueueBytes = %d, want %d", gotBytes, writeQueueMaxBytes)
	}

	// Next write must block on byte cap and fail when ctx cancels, without closing session.
	ctx, cancel := context.WithCancel(t.Context())
	blockedDone := make(chan error, 1)
	go func() {
		blockedDone <- cli.WriteFrameContext(ctx, FrameI2NP, []byte("over-cap"))
	}()
	for {
		cli.writeQueue.mu.Lock()
		waiting := cli.writeQueue.notFull != nil
		cli.writeQueue.mu.Unlock()
		if waiting {
			break
		}
		runtime.Gosched()
	}
	cancel()
	if err := <-blockedDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("over-cap WriteFrameContext = %v, want context.Canceled", err)
	}
	if cli.closed.Load() {
		t.Fatal("byte-cap backpressure cancellation closed healthy VTLS session")
	}

	if err := cli.Close(); err != nil {
		t.Fatalf("cli.Close: %v", err)
	}
	if gotBytes := cli.writeQueueBytes(); gotBytes != 0 {
		t.Fatalf("writeQueueBytes after Close = %d, want 0", gotBytes)
	}
}

type discardVTLSConn struct{}

func (discardVTLSConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardVTLSConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardVTLSConn) Close() error                     { return nil }
func (discardVTLSConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (discardVTLSConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (discardVTLSConn) SetDeadline(time.Time) error      { return nil }
func (discardVTLSConn) SetReadDeadline(time.Time) error  { return nil }
func (discardVTLSConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkVTLSWriteFramePartsContext(b *testing.B) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	sess, err := newSession(discardVTLSConn{}, veil.CipherSuiteAES128GCM, veil.GroupX25519, secret, secret)
	if err != nil {
		b.Fatal(err)
	}
	defer sess.Close()
	hdr := make([]byte, 9)
	payload := make([]byte, 1024)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := sess.WriteFramePartsContext(ctx, FrameI2NP, hdr, payload); err != nil {
			b.Fatal(err)
		}
	}
}

func runVTLSHandshakePair(t *testing.T, clientCfg ClientConfig, serverCfg ServerConfig) (*Session, *Session, uint16, uint16) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	type srvResult struct {
		sess *Session
		ri   []byte
		err  error
	}
	srvDone := make(chan srvResult, 1)
	go func() {
		s, ri, err := ServerHandshake(t.Context(), serverConn, serverCfg)
		srvDone <- srvResult{sess: s, ri: ri, err: err}
	}()

	cliSess, gotSrvRI, cliErr := ClientHandshake(t.Context(), clientConn, clientCfg)
	if cliErr != nil {
		t.Fatalf("ClientHandshake: %v", cliErr)
	}
	t.Cleanup(func() { _ = cliSess.Close() })

	srv := <-srvDone
	if srv.err != nil {
		t.Fatalf("ServerHandshake: %v", srv.err)
	}
	t.Cleanup(func() { _ = srv.sess.Close() })

	if !bytes.Equal(gotSrvRI, serverCfg.LocalRouterInfo) || !bytes.Equal(srv.ri, clientCfg.LocalRouterInfo) {
		t.Fatal("mutual RouterInfo mismatch")
	}
	// Verify post-handshake encrypted application data round-trip.
	msg := []byte("vtls-pq-roundtrip-check")
	errCh := make(chan error, 1)
	go func() { errCh <- cliSess.WriteFrameSync(t.Context(), FrameI2NP, msg) }()
	ft, got, err := srv.sess.ReadFrame()
	if err != nil || ft != FrameI2NP || !bytes.Equal(got, msg) {
		t.Fatalf("post-handshake ReadFrame = (ft=%d, len=%d, err=%v)", ft, len(got), err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("post-handshake WriteFrameSync: %v", err)
	}
	return cliSess, srv.sess, cliSess.NegotiatedGroup(), srv.sess.NegotiatedGroup()
}

func TestVTLSX25519MLKEM768CompatMatrixAndCustomSNIPolicy(t *testing.T) {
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
	serverHash, signAuth, verifyAuth := testVTLSClientAuthPair(t)

	cases := []struct {
		name          string
		sni           string
		allowedSNIs   []string
		fallbackAddr  string
		forceServerPQ bool
		disableCliPQ  bool
		wantGroup     uint16
	}{
		{
			name:        "NewC_to_NewS_PQ_SNI",
			sni:         "fonts.gstatic.com",
			allowedSNIs: []string{"fonts.gstatic.com"},
			wantGroup:   veil.GroupX25519MLKEM768,
		},
		{
			name:        "NewC_to_NewS_nonPQ_SNI_quad9",
			sni:         "dns.quad9.net",
			allowedSNIs: []string{"dns.quad9.net"},
			wantGroup:   veil.GroupX25519,
		},
		{
			name:         "LegacyC_to_NewS_PQ_SNI",
			sni:          "fonts.gstatic.com",
			allowedSNIs:  []string{"fonts.gstatic.com"},
			disableCliPQ: true,
			wantGroup:    veil.GroupX25519,
		},
		{
			name:         "CustomSNI_external_fallback_defaults_X25519",
			sni:          "custom-origin.example",
			allowedSNIs:  []string{"custom-origin.example"},
			fallbackAddr: "203.0.113.10:443",
			wantGroup:    veil.GroupX25519,
		},
		{
			name:         "CustomSNI_loopback_fallback_uses_PQ",
			sni:          "custom-origin.example",
			allowedSNIs:  []string{"custom-origin.example"},
			fallbackAddr: "127.0.0.1:443",
			wantGroup:    veil.GroupX25519MLKEM768,
		},
		{
			name:          "CustomSNI_external_ForceServerPQ_uses_PQ",
			sni:           "custom-origin.example",
			allowedSNIs:   []string{"custom-origin.example"},
			fallbackAddr:  "203.0.113.10:443",
			forceServerPQ: true,
			wantGroup:     veil.GroupX25519MLKEM768,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cliCfg := ClientConfig{
				ServerStaticPublic: serverStatic.PublicKey().Bytes(),
				ServerRouterHash:   serverHash,
				NetworkID:          77,
				ShortID:            shortID,
				SNI:                tc.sni,
				LocalRouterInfo:    clientRI,
				SignClientAuth:     signAuth,
				DisableHybridPQ:    tc.disableCliPQ,
				Clock:              clock,
			}
			srvCfg := ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      tc.allowedSNIs,
				FallbackAddr:     tc.fallbackAddr,
				ForceServerPQ:    tc.forceServerPQ,
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: verifyAuth,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
			}
			_, _, cliGroup, srvGroup := runVTLSHandshakePair(t, cliCfg, srvCfg)
			if cliGroup != tc.wantGroup || srvGroup != tc.wantGroup {
				t.Fatalf("negotiated groups = (cli=0x%04x, srv=0x%04x), want 0x%04x", cliGroup, srvGroup, tc.wantGroup)
			}
		})
	}

	// 4th matrix quadrant: X25519-only v2 server (ignores AuthFlagHybridMLKEM768 and replies with X25519).
	t.Run("NewC_to_X25519OnlyV2S", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			srvErrCh <- runLegacyX25519VTLSServer(t.Context(), serverConn, serverStatic, serverHash, 77, shortID, serverRI, verifyAuth, now)
		}()
		cliSess, gotSrvRI, err := ClientHandshake(t.Context(), clientConn, ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    clientRI,
			SignClientAuth:     signAuth,
			Clock:              clock,
		})
		if err != nil {
			t.Fatalf("ClientHandshake against legacy X25519 server: %v", err)
		}
		defer cliSess.Close()
		if err := <-srvErrCh; err != nil {
			t.Fatalf("legacy X25519 server: %v", err)
		}
		if cliSess.NegotiatedGroup() != veil.GroupX25519 {
			t.Fatalf("NegotiatedGroup = 0x%04x, want GroupX25519", cliSess.NegotiatedGroup())
		}
		if !bytes.Equal(gotSrvRI, serverRI) {
			t.Fatal("legacy server RouterInfo mismatch")
		}
	})
}

func runLegacyX25519VTLSServer(ctx context.Context, conn net.Conn, serverStatic *ecdh.PrivateKey, serverHash [32]byte, netID uint8, shortID [veil.ShortIDSize]byte, localRI []byte, verifyAuth veil.ClientAuthVerifier, now time.Time) error {
	header, payload, err := readTLSRecord(conn, nil)
	if err != nil || header[0] != veil.TLSRecordHandshake {
		return ErrHandshake
	}
	parsedCH, err := veil.ParseClientHello(payload)
	if err != nil || !parsedCH.HasKeyShareX25519 || len(parsedCH.LegacySessionID) != veil.AuthTokenSize {
		return ErrHandshake
	}
	var token [veil.AuthTokenSize]byte
	copy(token[:], parsedCH.LegacySessionID)
	claims, authKey, err := veil.OpenAuthToken(serverStatic, parsedCH.KeyShareX25519[:], parsedCH.Random[:], []byte(parsedCH.SNI), veil.LabelVTLSAuth, token)
	if err != nil {
		return err
	}
	defer clear(authKey[:])
	if err := veil.ValidateAuthClaims(claims, netID, shortID, now); err != nil {
		return err
	}
	cipherSuite := selectCipherSuite(parsedCH, !veil.HasHardwareAES())
	serverEph, err := veil.GenerateX25519Key()
	if err != nil {
		return err
	}
	clientEphPub, err := ecdh.X25519().NewPublicKey(parsedCH.KeyShareX25519[:])
	if err != nil {
		return err
	}
	tlsShared, err := serverEph.ECDH(clientEphPub)
	if err != nil {
		return err
	}
	defer clear(tlsShared)

	var serverRandom, serverEphBytes [32]byte
	_, _ = rand.Read(serverRandom[:])
	copy(serverEphBytes[:], serverEph.PublicKey().Bytes())
	// Legacy server ignores AuthFlagHybridMLKEM768 and replies with X25519.
	shMsg := veil.BuildServerHello(serverRandom, parsedCH.LegacySessionID, cipherSuite, serverEphBytes)

	transcript := sha256.New()
	_, _ = transcript.Write(payload)
	_, _ = transcript.Write(shMsg)
	var helloHash [32]byte
	copy(helloHash[:], transcript.Sum(nil))
	hsSecret, clientHS, serverHS, err := veil.DeriveHandshakeSecrets(tlsShared, helloHash)
	if err != nil {
		return err
	}
	serverHSCipher, err := newTrafficCipher(cipherSuite, serverHS)
	if err != nil {
		return err
	}
	defer serverHSCipher.Wipe()
	clientHSCipher, err := newTrafficCipher(cipherSuite, clientHS)
	if err != nil {
		return err
	}
	defer clientHSCipher.Wipe()
	if err := sendServerFlight(conn, shMsg, parsedCH, authKey, serverHSCipher, serverHS, transcript, now, veil.OriginServerProfile{}); err != nil {
		return err
	}
	var serverFinHash [32]byte
	copy(serverFinHash[:], transcript.Sum(nil))
	clientApp, serverApp, exporterMaster, err := veil.DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		return err
	}
	if err := verifyClientFinished(conn, clientHSCipher, clientHS, serverFinHash); err != nil {
		return err
	}
	sess, err := newSession(conn, cipherSuite, veil.GroupX25519, serverApp, clientApp)
	if err != nil {
		return err
	}
	defer sess.Close()
	ft, peerInfo, err := sess.ReadFrame()
	if err != nil || ft != FrameRouterInfo || len(peerInfo) == 0 {
		return ErrHandshake
	}
	ftAuth, sig, err := sess.ReadFrame()
	if err != nil || ftAuth != FrameClientAuth || len(sig) == 0 {
		return veil.ErrClientAuth
	}
	var srvStaticPub [32]byte
	copy(srvStaticPub[:], serverStatic.PublicKey().Bytes())
	params := veil.ClientAuthParams{
		ExporterMaster:         exporterMaster,
		ServerStaticPublic:     srvStaticPub,
		ServerRouterHash:       serverHash,
		ClientRouterInfoSHA256: sha256.Sum256(peerInfo),
		Transport:              veil.TransportVTLS,
		NetworkID:              netID,
	}
	preimage, err := veil.BuildClientAuthPreimageFromParams(&params)
	if err != nil {
		return err
	}
	if err := verifyAuth(peerInfo, preimage[:], sig); err != nil {
		return err
	}
	return sess.WriteFrameSync(ctx, FrameRouterInfo, localRI)
}

func buildCustomVTLSClientHello(sni string, random [32]byte, authToken []byte, keyShareEntries ...[]byte) []byte {
	var exts []byte
	appendExt := func(extType uint16, payload []byte) {
		exts = binary.BigEndian.AppendUint16(exts, extType)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(payload)))
		exts = append(exts, payload...)
	}
	// SNI extension.
	sniPayload := make([]byte, 2+1+2+len(sni))
	binary.BigEndian.PutUint16(sniPayload[0:2], uint16(1+2+len(sni)))
	sniPayload[2] = 0
	binary.BigEndian.PutUint16(sniPayload[3:5], uint16(len(sni)))
	copy(sniPayload[5:], sni)
	appendExt(veil.ExtServerName, sniPayload)
	appendExt(veil.ExtSupportedVersions, []byte{0x02, 0x03, 0x04})

	totalKS := 0
	for _, e := range keyShareEntries {
		totalKS += len(e)
	}
	ksPayload := make([]byte, 2+totalKS)
	binary.BigEndian.PutUint16(ksPayload[0:2], uint16(totalKS))
	off := 2
	for _, e := range keyShareEntries {
		off += copy(ksPayload[off:], e)
	}
	appendExt(veil.ExtKeyShare, ksPayload)

	var body []byte
	body = binary.BigEndian.AppendUint16(body, veil.TLSVersion12)
	body = append(body, random[:]...)
	body = append(body, byte(len(authToken)))
	body = append(body, authToken...)
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, veil.CipherSuiteAES128GCM)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	out := make([]byte, 4+len(body))
	out[0] = veil.TLSHandshakeClientHello
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func makeVTLSKeyShareEntry(group uint16, key []byte) []byte {
	out := make([]byte, 4+len(key))
	binary.BigEndian.PutUint16(out[0:2], group)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(key)))
	copy(out[4:], key)
	return out
}

var errUnexpectedFallbackDial = errors.New("vtls test: fallback must not be called")

func TestVTLSX25519MLKEM768SecurityNegatives(t *testing.T) {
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
	serverRI := bytes.Repeat([]byte("S"), 256)
	serverHash, signAuth, verifyAuth := testVTLSClientAuthPair(t)

	sealPQClientHello := func(t *testing.T, sni string, entriesFn func(clientPub [32]byte) [][]byte) []byte {
		t.Helper()
		clientEph, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		var clientRandom, clientPub [32]byte
		_, _ = rand.Read(clientRandom[:])
		copy(clientPub[:], clientEph.PublicKey().Bytes())
		claims := veil.AuthClaims{
			Version:   veil.ProtocolVersion,
			Flags:     veil.AuthFlagFastPath | veil.AuthFlagHybridMLKEM768,
			NetworkID: 77,
			Mode:      1,
			Timestamp: uint32(now.Unix()),
			ShortID:   shortID,
		}
		authToken, _, err := veil.SealAuthToken(clientEph, serverStatic.PublicKey(), clientRandom[:], []byte(sni), veil.LabelVTLSAuth, claims)
		if err != nil {
			t.Fatal(err)
		}
		return buildCustomVTLSClientHello(sni, clientRandom, authToken[:], entriesFn(clientPub)...)
	}

	// 1 & 2: Authenticated PQ client missing 0x11ec OR sending invalid FIPS 203 ML-KEM EK
	// must be rejected with ErrHandshake (NO X25519 downgrade, NO fallback splice leak).
	for _, tc := range []struct {
		name      string
		entriesFn func(clientPub [32]byte) [][]byte
	}{
		{
			name: "authenticated_PQ_client_missing_0x11ec",
			entriesFn: func(clientPub [32]byte) [][]byte {
				return [][]byte{makeVTLSKeyShareEntry(veil.GroupX25519, clientPub[:])}
			},
		},
		{
			name: "authenticated_PQ_client_invalid_mlkem_ek",
			entriesFn: func(clientPub [32]byte) [][]byte {
				// All 0xff violates FIPS 203 ML-KEM-768 modulus q=3329 validation.
				badEK := bytes.Repeat([]byte{0xff}, mlkem.EncapsulationKeySize768)
				hybrid := append(badEK, clientPub[:]...)
				return [][]byte{
					makeVTLSKeyShareEntry(veil.GroupX25519MLKEM768, hybrid),
					makeVTLSKeyShareEntry(veil.GroupX25519, clientPub[:]),
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := sealPQClientHello(t, "fonts.gstatic.com", tc.entriesFn)
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			var fallbackCalled atomic.Int32
			srvErrCh := make(chan error, 1)
			go func() {
				_, _, hsErr := ServerHandshake(t.Context(), c2, ServerConfig{
					StaticPrivate:    serverStatic.Bytes(),
					NetworkID:        77,
					ShortID:          shortID,
					AllowedSNIs:      []string{"fonts.gstatic.com"},
					FallbackAddr:     "127.0.0.1:443",
					LocalRouterInfo:  serverRI,
					LocalRouterHash:  serverHash,
					VerifyClientAuth: verifyAuth,
					Replay:           veil.NewReplayRing(),
					Clock:            clock,
					FallbackDial: func(context.Context, string) (net.Conn, error) {
						fallbackCalled.Add(1)
						return nil, errUnexpectedFallbackDial
					},
				})
				srvErrCh <- hsErr
			}()
			if err := writePlainRecord(c1, veil.TLSRecordHandshake, veil.TLSVersion10, ch); err != nil {
				t.Fatal(err)
			}
			_ = c1.Close()
			err := <-srvErrCh
			if !errors.Is(err, ErrHandshake) {
				t.Fatalf("ServerHandshake(%s) err = %v, want ErrHandshake", tc.name, err)
			}
			if fallbackCalled.Load() != 0 {
				t.Fatalf("ServerHandshake(%s) leaked authenticated PQ client to fallback (%d calls)", tc.name, fallbackCalled.Load())
			}
		})
	}

	// 3: DisableHybridPQ client must reject a forged X25519MLKEM768 ServerHello.
	t.Run("DisableHybridPQ_client_rejects_0x11ec_ServerHello", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		go func() {
			defer c2.Close()
			_, payload, err := readTLSRecord(c2, nil)
			if err != nil {
				return
			}
			parsedCH, err := veil.ParseClientHello(payload)
			if err != nil {
				return
			}
			var srvRand [32]byte
			_, _ = rand.Read(srvRand[:])
			forgedShare := make([]byte, mlkem.CiphertextSize768+32)
			_, _ = rand.Read(forgedShare)
			sh := veil.BuildServerHelloWithKeyShare(srvRand, parsedCH.LegacySessionID, veil.CipherSuiteAES128GCM, veil.GroupX25519MLKEM768, forgedShare)
			_ = writePlainRecord(c2, veil.TLSRecordHandshake, veil.TLSVersion12, sh)
		}()

		_, _, err := ClientHandshake(t.Context(), c1, ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    bytes.Repeat([]byte("C"), 128),
			SignClientAuth:     signAuth,
			DisableHybridPQ:    true,
			Clock:              clock,
		})
		if !errors.Is(err, ErrHandshake) {
			t.Fatalf("ClientHandshake(DisableHybridPQ vs 0x11ec SH) err = %v, want ErrHandshake", err)
		}
	})

	// 4: Tampering 1 bit inside ServerHello's 1088B ML-KEM ciphertext (while keeping
	// the X25519 key share untouched) must break key derivation and fail ClientHandshake,
	// proving mlkemSS genuinely enters the TLS 1.3 handshake key schedule.
	t.Run("MLKEM_ciphertext_1bit_flip_breaks_handshake", func(t *testing.T) {
		cliToMitm, mitmFromCli := net.Pipe()
		mitmToSrv, srvFromMitm := net.Pipe()
		defer cliToMitm.Close()
		defer mitmFromCli.Close()
		defer mitmToSrv.Close()
		defer srvFromMitm.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			s, _, hsErr := ServerHandshake(t.Context(), srvFromMitm, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"fonts.gstatic.com"},
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: verifyAuth,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
			})
			if s != nil {
				_ = s.Close()
			}
			srvErrCh <- hsErr
		}()

		go func() {
			// Forward ClientHello verbatim to server.
			hdr, chPayload, err := readTLSRecord(mitmFromCli, nil)
			if err != nil {
				_ = mitmToSrv.Close()
				return
			}
			if err := writePlainRecord(mitmToSrv, hdr[0], binary.BigEndian.Uint16(hdr[1:3]), chPayload); err != nil {
				_ = mitmToSrv.Close()
				return
			}
			// Intercept ServerHello record and flip 1 bit inside the 1088B ML-KEM ciphertext.
			shHdr, shPayload, err := readTLSRecord(mitmToSrv, nil)
			if err != nil {
				_ = mitmFromCli.Close()
				return
			}
			parsedSH, parseErr := veil.ParseServerHello(shPayload)
			if parseErr != nil || parsedSH.KeyShareGroup != veil.GroupX25519MLKEM768 {
				_ = mitmFromCli.Close()
				return
			}
			ctIdx := bytes.Index(shPayload, parsedSH.KeyShareMLKEM768CT[:32])
			if ctIdx < 0 {
				_ = mitmFromCli.Close()
				return
			}
			shPayload[ctIdx] ^= 0x01
			_ = writePlainRecord(mitmFromCli, shHdr[0], binary.BigEndian.Uint16(shHdr[1:3]), shPayload)
			_, _ = io.Copy(mitmFromCli, mitmToSrv)
		}()

		_, _, cliErr := ClientHandshake(t.Context(), cliToMitm, ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    bytes.Repeat([]byte("C"), 128),
			SignClientAuth:     signAuth,
			Clock:              clock,
		})
		_ = cliToMitm.Close()
		_ = mitmToSrv.Close()
		if cliErr == nil {
			t.Fatal("ClientHandshake succeeded despite 1-bit flip in ML-KEM ciphertext")
		}
		<-srvErrCh
	})

	// 5: Authenticated client offering no supported TLS 1.3 cipher suite (cipherSuite == 0)
	// must fail with ErrHandshake and never leak to fallback.
	t.Run("authenticated_client_unsupported_cipher_suite_no_fallback", func(t *testing.T) {
		ch := sealPQClientHello(t, "fonts.gstatic.com", func(clientPub [32]byte) [][]byte {
			return [][]byte{makeVTLSKeyShareEntry(veil.GroupX25519, clientPub[:])}
		})
		// Replace the single cipher suite (0x1301) with TLS 1.2 0x002f.
		suiteIdx := bytes.Index(ch, []byte{0x00, 0x02, 0x13, 0x01})
		if suiteIdx < 0 {
			t.Fatal("failed to locate cipher suite in custom ClientHello")
		}
		ch[suiteIdx+2] = 0x00
		ch[suiteIdx+3] = 0x2f

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		var fallbackCalled atomic.Int32
		srvErrCh := make(chan error, 1)
		go func() {
			_, _, hsErr := ServerHandshake(t.Context(), c2, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{"fonts.gstatic.com"},
				FallbackAddr:     "127.0.0.1:443",
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: verifyAuth,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
				FallbackDial: func(context.Context, string) (net.Conn, error) {
					fallbackCalled.Add(1)
					return nil, errUnexpectedFallbackDial
				},
			})
			srvErrCh <- hsErr
		}()
		if err := writePlainRecord(c1, veil.TLSRecordHandshake, veil.TLSVersion10, ch); err != nil {
			t.Fatal(err)
		}
		_ = c1.Close()
		if err := <-srvErrCh; !errors.Is(err, ErrHandshake) {
			t.Fatalf("ServerHandshake(unsupported suite) err = %v, want ErrHandshake", err)
		}
		if fallbackCalled.Load() != 0 {
			t.Fatalf("unsupported cipher suite leaked authenticated client to fallback (%d calls)", fallbackCalled.Load())
		}
	})

	// 6: Unauthenticated active probe with distinct X25519 shares in 0x11ec vs 0x001d
	// (Firefox/OpenSSL behavior) and ExtKeyShare preceding ExtServerName must still
	// extract SNI and splice cleanly to SNI-resolved fallback when FallbackAddr == "".
	t.Run("active_probe_distinct_x25519_shares_splices_by_SNI", func(t *testing.T) {
		var rnd, fakeTok, pubA, pubB [32]byte
		_, _ = rand.Read(rnd[:])
		_, _ = rand.Read(fakeTok[:])
		_, _ = rand.Read(pubA[:])
		pubB = pubA
		pubB[0] ^= 0xff
		_, ek, err := veil.GenerateMLKEM768Key(false)
		if err != nil {
			t.Fatal(err)
		}
		hybrid := append(append([]byte(nil), ek...), pubB[:]...)

		// Build ClientHello with ExtKeyShare BEFORE ExtServerName.
		var exts []byte
		appendExt := func(extType uint16, payload []byte) {
			exts = binary.BigEndian.AppendUint16(exts, extType)
			exts = binary.BigEndian.AppendUint16(exts, uint16(len(payload)))
			exts = append(exts, payload...)
		}
		ks1 := makeVTLSKeyShareEntry(veil.GroupX25519MLKEM768, hybrid)
		ks2 := makeVTLSKeyShareEntry(veil.GroupX25519, pubA[:])
		ks := make([]byte, 2+len(ks1)+len(ks2))
		binary.BigEndian.PutUint16(ks[:2], uint16(len(ks1)+len(ks2)))
		copy(ks[2:], ks1)
		copy(ks[2+len(ks1):], ks2)
		appendExt(veil.ExtKeyShare, ks)
		const probeSNI = "fonts.gstatic.com"
		sniExt := make([]byte, 2+1+2+len(probeSNI))
		binary.BigEndian.PutUint16(sniExt[:2], uint16(1+2+len(probeSNI)))
		binary.BigEndian.PutUint16(sniExt[3:5], uint16(len(probeSNI)))
		copy(sniExt[5:], probeSNI)
		appendExt(veil.ExtServerName, sniExt)
		appendExt(veil.ExtSupportedVersions, []byte{0x02, 0x03, 0x04})

		var body []byte
		body = binary.BigEndian.AppendUint16(body, veil.TLSVersion12)
		body = append(body, rnd[:]...)
		body = append(body, byte(len(fakeTok)))
		body = append(body, fakeTok[:]...)
		body = binary.BigEndian.AppendUint16(body, 2)
		body = binary.BigEndian.AppendUint16(body, veil.CipherSuiteAES128GCM)
		body = append(body, 0x01, 0x00)
		body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
		body = append(body, exts...)
		probeCH := make([]byte, 4+len(body))
		probeCH[0] = veil.TLSHandshakeClientHello
		probeCH[1] = byte(len(body) >> 16)
		probeCH[2] = byte(len(body) >> 8)
		probeCH[3] = byte(len(body))
		copy(probeCH[4:], body)

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		fbClient, fbServer := net.Pipe()
		defer fbClient.Close()
		defer fbServer.Close()

		var dialedAddr string
		var dialedMu sync.Mutex
		go func() {
			buf := make([]byte, 4096)
			_, _ = fbServer.Read(buf)
			_, _ = fbServer.Write([]byte("ORIGIN-OK"))
			_ = fbServer.Close()
		}()

		srvErrCh := make(chan error, 1)
		go func() {
			_, _, hsErr := ServerHandshake(t.Context(), c2, ServerConfig{
				StaticPrivate:    serverStatic.Bytes(),
				NetworkID:        77,
				ShortID:          shortID,
				AllowedSNIs:      []string{probeSNI},
				LocalRouterInfo:  serverRI,
				LocalRouterHash:  serverHash,
				VerifyClientAuth: verifyAuth,
				Replay:           veil.NewReplayRing(),
				Clock:            clock,
				FallbackDial: func(_ context.Context, addr string) (net.Conn, error) {
					dialedMu.Lock()
					dialedAddr = addr
					dialedMu.Unlock()
					return fbClient, nil
				},
			})
			srvErrCh <- hsErr
		}()
		if err := writePlainRecord(c1, veil.TLSRecordHandshake, veil.TLSVersion10, probeCH); err != nil {
			t.Fatal(err)
		}
		resp, err := io.ReadAll(c1)
		if err != nil {
			t.Fatal(err)
		}
		if string(resp) != "ORIGIN-OK" {
			t.Fatalf("fallback response = %q, want ORIGIN-OK", string(resp))
		}
		if err := <-srvErrCh; !errors.Is(err, ErrFallbackSplice) {
			t.Fatalf("ServerHandshake err = %v, want ErrFallbackSplice", err)
		}
		dialedMu.Lock()
		gotDial := dialedAddr
		dialedMu.Unlock()
		if gotDial != "fonts.gstatic.com:443" {
			t.Fatalf("FallbackDial target = %q, want fonts.gstatic.com:443", gotDial)
		}
	})
}

type gatedPassConn struct {
	net.Conn
	started     chan struct{}
	release     chan struct{}
	once        sync.Once
	releaseOnce sync.Once
}

func (c *gatedPassConn) unblock() {
	c.releaseOnce.Do(func() { close(c.release) })
}

func (c *gatedPassConn) Write(p []byte) (int, error) {
	c.once.Do(func() {
		close(c.started)
		<-c.release
	})
	return c.Conn.Write(p)
}

func (c *gatedPassConn) Close() error {
	c.unblock()
	return c.Conn.Close()
}

// Property under attack: CloseWrites at full 64/64 writeQueueCapacity must never
// overflow q.ring or drop/leak queued leases, must deliver all 64 queued frames
// in strict FIFO order followed by FrameClose, must unblock waiting writers with
// ErrClosed, and must keep the read half open after writeLoop exits.
func TestVTLSCloseWritesFullQueueOrderAndHalfOpenRead(t *testing.T) {
	p1, p2 := net.Pipe()
	gated := &gatedPassConn{
		Conn:    p1,
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	var secretA, secretB [32]byte
	if _, err := rand.Read(secretA[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(secretB[:]); err != nil {
		t.Fatal(err)
	}
	cli, err := newSession(gated, veil.CipherSuiteAES128GCM, veil.GroupX25519, secretA, secretB)
	if err != nil {
		_ = p1.Close()
		_ = p2.Close()
		t.Fatal(err)
	}
	srv, err := newSession(p2, veil.CipherSuiteAES128GCM, veil.GroupX25519, secretB, secretA)
	if err != nil {
		_ = cli.Close()
		_ = p2.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
	})

	if err := cli.WriteFrame(FrameI2NP, []byte("trigger")); err != nil {
		t.Fatalf("trigger WriteFrame: %v", err)
	}
	<-gated.started

	for i := range writeQueueCapacity {
		payload := []byte{byte(i), byte(i ^ 0x5a), 0xaa, 0xbb}
		if err := cli.WriteFrame(FrameI2NP, payload); err != nil {
			t.Fatalf("queued WriteFrame(%d): %v", i, err)
		}
	}
	if got := cli.writeQueueLen(); got != writeQueueCapacity {
		t.Fatalf("writeQueueLen = %d, want %d", got, writeQueueCapacity)
	}

	blockedErr := make(chan error, 1)
	go func() {
		blockedErr <- cli.WriteFrameContext(t.Context(), FrameI2NP, []byte("over-capacity"))
	}()
	for {
		cli.writeQueue.mu.Lock()
		waiting := cli.writeQueue.notFull != nil
		cli.writeQueue.mu.Unlock()
		if waiting {
			break
		}
		runtime.Gosched()
	}

	if err := cli.CloseWrites(FrameClose); err != nil {
		t.Fatalf("CloseWrites at full queue: %v", err)
	}
	if err := <-blockedErr; !errors.Is(err, ErrClosed) {
		t.Fatalf("blocked writer after CloseWrites = %v, want ErrClosed", err)
	}
	if !cli.WriteClosed() {
		t.Fatal("WriteClosed() = false after CloseWrites")
	}
	if cli.closed.Load() {
		t.Fatal("CloseWrites prematurely set closed=true")
	}
	if err := cli.WriteFrame(FrameI2NP, []byte("after-close")); !errors.Is(err, ErrClosed) {
		t.Fatalf("WriteFrame after CloseWrites = %v, want ErrClosed", err)
	}
	if err := cli.CloseWrites(FrameClose); !errors.Is(err, ErrClosed) {
		t.Fatalf("duplicate CloseWrites = %v, want ErrClosed", err)
	}

	type receivedFrame struct {
		ft      uint8
		payload []byte
	}
	var gotFrames []receivedFrame
	stopRead := errors.New("saw-close")
	readErrCh := make(chan error, 1)
	go func() {
		readErrCh <- srv.ReadFrames(func(ft uint8, payload []byte) error {
			gotFrames = append(gotFrames, receivedFrame{ft: ft, payload: bytes.Clone(payload)})
			if ft == FrameClose {
				return stopRead
			}
			return nil
		})
	}()

	gated.unblock()
	if err := <-readErrCh; !errors.Is(err, stopRead) {
		t.Fatalf("srv.ReadFrames = %v, want stopRead", err)
	}
	<-cli.writeDone

	wantTotal := 1 + writeQueueCapacity + 1
	if len(gotFrames) != wantTotal {
		t.Fatalf("received %d frames, want %d", len(gotFrames), wantTotal)
	}
	if gotFrames[0].ft != FrameI2NP || !bytes.Equal(gotFrames[0].payload, []byte("trigger")) {
		t.Fatalf("frame[0] = (%d, %q), want trigger", gotFrames[0].ft, gotFrames[0].payload)
	}
	for i := range writeQueueCapacity {
		want := []byte{byte(i), byte(i ^ 0x5a), 0xaa, 0xbb}
		got := gotFrames[i+1]
		if got.ft != FrameI2NP || !bytes.Equal(got.payload, want) {
			t.Fatalf("frame[%d] = (%d, %x), want (%d, %x)", i+1, got.ft, got.payload, FrameI2NP, want)
		}
	}
	last := gotFrames[len(gotFrames)-1]
	if last.ft != FrameClose || len(last.payload) != 0 {
		t.Fatalf("final frame = (%d, len=%d), want FrameClose empty", last.ft, len(last.payload))
	}

	// Verify cli's read half remains open after CloseWrites flushed and writeLoop exited.
	for i := range 3 {
		msg := []byte{0x90, byte(i), 0x11, 0x22}
		writeErrCh := make(chan error, 1)
		go func() {
			writeErrCh <- srv.WriteFrameSync(t.Context(), FrameI2NP, msg)
		}()
		ft, got, err := cli.ReadFrame()
		if err != nil || ft != FrameI2NP || !bytes.Equal(got, msg) {
			t.Fatalf("half-open ReadFrame(%d) = (%d, %x, %v), want (%d, %x, nil)", i, ft, got, err, FrameI2NP, msg)
		}
		if err := <-writeErrCh; err != nil {
			t.Fatalf("srv.WriteFrameSync(%d): %v", i, err)
		}
	}
}
