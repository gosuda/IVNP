//go:build leakcheck

package vtls

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	"gosuda.org/ivnp/internal/pool"
)

func assertVTLSZeroLeaseDelta(t *testing.T, before int64, label string) {
	t.Helper()
	if after := pool.ActiveLeases(); after != before {
		t.Fatalf("%s: leaked %d slab leases (before=%d after=%d)", label, after-before, before, after)
	}
}

func TestLeakCheckWriteFrameReadFrameAndReadFrames(t *testing.T) {
	before := pool.ActiveLeases()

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
	type hsRes struct {
		sess *Session
		err  error
	}
	serverHash, signAuth, verifyAuth := testVTLSClientAuthPair(t)
	serverDone := make(chan hsRes, 1)
	go func() {
		s, _, hsErr := ServerHandshake(t.Context(), serverConn, ServerConfig{
			StaticPrivate:    serverStatic.Bytes(),
			NetworkID:        77,
			ShortID:          shortID,
			AllowedSNIs:      []string{"swcdn.apple.com"},
			LocalRouterInfo:  bytes.Repeat([]byte("S"), 256),
			LocalRouterHash:  serverHash,
			VerifyClientAuth: verifyAuth,
			Replay:           veil.NewReplayRing(),
			Clock:            clock,
		})
		serverDone <- hsRes{sess: s, err: hsErr}
	}()

	cli, _, err := ClientHandshake(t.Context(), clientConn, ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          77,
		ShortID:            shortID,
		SNI:                "swcdn.apple.com",
		ALPN:               []string{"http/1.1"},
		LocalRouterInfo:    bytes.Repeat([]byte("C"), 256),
		SignClientAuth:     signAuth,
		Clock:              clock,
	})
	if err != nil {
		_ = clientConn.Close()
		_ = serverConn.Close()
		t.Fatalf("ClientHandshake: %v", err)
	}
	srvRes := <-serverDone
	if srvRes.err != nil {
		_ = cli.Close()
		_ = serverConn.Close()
		t.Fatalf("ServerHandshake: %v", srvRes.err)
	}
	srv := srvRes.sess

	small := []byte("small-vtls-frame")
	large := make([]byte, 48*1024)
	if _, err := rand.Read(large); err != nil {
		t.Fatal(err)
	}
	partHdr := []byte("hdr-9byte")
	partBody := bytes.Repeat([]byte("part-body-"), 200)
	wantPart := append(append([]byte(nil), partHdr...), partBody...)

	writeDone := make(chan error, 1)
	go func() {
		if err := cli.WriteKeepalive(); err != nil {
			writeDone <- err
			return
		}
		if err := cli.WriteFrame(FrameI2NP, small); err != nil {
			writeDone <- err
			return
		}
		if err := cli.WriteFrameSync(t.Context(), FrameI2NP, large); err != nil {
			writeDone <- err
			return
		}
		writeDone <- cli.WriteFramePartsContext(t.Context(), FrameI2NP, partHdr, partBody)
	}()

	// Exercise ReadFrame on both single-record and multi-record chunked frames.
	ft, gotSmall, err := srv.ReadFrame()
	if err != nil || ft != FrameI2NP || !bytes.Equal(gotSmall, small) {
		t.Fatalf("ReadFrame(small) = (%d, len=%d, %v)", ft, len(gotSmall), err)
	}
	ft, gotLarge, err := srv.ReadFrame()
	if err != nil || ft != FrameI2NP || !bytes.Equal(gotLarge, large) {
		t.Fatalf("ReadFrame(large) = (%d, len=%d, %v)", ft, len(gotLarge), err)
	}

	// Exercise ReadFrames (detached pooled slab lease per callback) and stop via sentinel error.
	stopErr := errors.New("stop-readframes")
	var gotParts []byte
	err = srv.ReadFrames(func(frameType uint8, payload []byte) error {
		if frameType != FrameI2NP {
			return ErrFrame
		}
		gotParts = append([]byte(nil), payload...)
		return stopErr
	})
	if !errors.Is(err, stopErr) {
		t.Fatalf("ReadFrames err = %v, want %v", err, stopErr)
	}
	if !bytes.Equal(gotParts, wantPart) {
		t.Fatal("ReadFrames payload mismatch")
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("client write error: %v", err)
	}

	if err := cli.Close(); err != nil {
		t.Fatalf("cli.Close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	_ = clientConn.Close()
	_ = serverConn.Close()

	assertVTLSZeroLeaseDelta(t, before, "VTLS WriteFrame/ReadFrame/ReadFrames/Close")
}

func TestLeakCheckSessionCloseWhileFramesQueued(t *testing.T) {
	before := pool.ActiveLeases()

	p1, p2 := net.Pipe()
	conn := &blockingFailConn{
		Conn:    p1,
		started: make(chan struct{}),
		release: make(chan struct{}),
		failErr: errors.New("synthetic-close"),
	}
	var secretA, secretB [32]byte
	if _, err := rand.Read(secretA[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(secretB[:]); err != nil {
		t.Fatal(err)
	}

	cli, err := newSession(conn, veil.CipherSuiteAES128GCM, veil.GroupX25519, secretA, secretB)
	if err != nil {
		_ = p1.Close()
		_ = p2.Close()
		t.Fatal(err)
	}

	// Trigger writeLoop into blocked conn.Write so subsequent frames accumulate in writeQueue.
	if err := cli.WriteFrame(FrameI2NP, bytes.Repeat([]byte("in-flight-"), 64)); err != nil {
		_ = cli.Close()
		_ = p2.Close()
		t.Fatalf("initial WriteFrame: %v", err)
	}
	<-conn.started

	for i := range 32 {
		size := 128 + i*1024
		if err := cli.WriteFrame(FrameI2NP, bytes.Repeat([]byte{byte(i)}, size)); err != nil {
			_ = cli.Close()
			_ = p2.Close()
			t.Fatalf("queued WriteFrame(%d): %v", i, err)
		}
	}
	if pool.ActiveLeases() <= before {
		_ = cli.Close()
		_ = p2.Close()
		t.Fatalf("expected active leases while frames are queued, delta=%d", pool.ActiveLeases()-before)
	}

	// Also exercise a pre-canceled WriteFrameContext (must release lease before returning).
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_ = cli.WriteFrameContext(canceledCtx, FrameI2NP, bytes.Repeat([]byte{0xEE}, 512))

	// Close while frames are still queued and one write is blocked in conn.Write.
	_ = cli.Close()
	_ = p2.Close()

	assertVTLSZeroLeaseDelta(t, before, "VTLS Session.Close with queued frames")
}

func TestLeakCheckCloseWritesFullQueueAndAbort(t *testing.T) {
	t.Run("full_queue_flush_zero_leaks", func(t *testing.T) {
		before := pool.ActiveLeases()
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

		if err := cli.WriteFrame(FrameI2NP, bytes.Repeat([]byte{0x11}, 128)); err != nil {
			t.Fatal(err)
		}
		<-gated.started
		for i := range writeQueueCapacity {
			if err := cli.WriteFrame(FrameI2NP, bytes.Repeat([]byte{byte(i)}, 64)); err != nil {
				t.Fatalf("queued WriteFrame(%d): %v", i, err)
			}
		}
		if err := cli.CloseWrites(FrameClose); err != nil {
			t.Fatalf("CloseWrites: %v", err)
		}
		stopRead := errors.New("done")
		readDone := make(chan error, 1)
		go func() {
			readDone <- srv.ReadFrames(func(ft uint8, _ []byte) error {
				if ft == FrameClose {
					return stopRead
				}
				return nil
			})
		}()
		gated.unblock()
		if err := <-readDone; !errors.Is(err, stopRead) {
			t.Fatalf("srv.ReadFrames: %v", err)
		}
		<-cli.writeDone
		_ = cli.Close()
		_ = srv.Close()
		assertVTLSZeroLeaseDelta(t, before, "VTLS CloseWrites full queue flush")
	})

	t.Run("full_queue_aborted_by_close_zero_leaks", func(t *testing.T) {
		before := pool.ActiveLeases()
		p1, p2 := net.Pipe()
		conn := &blockingFailConn{
			Conn:    p1,
			started: make(chan struct{}),
			release: make(chan struct{}),
			failErr: errors.New("synthetic-abort"),
		}
		var secretA, secretB [32]byte
		if _, err := rand.Read(secretA[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(secretB[:]); err != nil {
			t.Fatal(err)
		}
		cli, err := newSession(conn, veil.CipherSuiteAES128GCM, veil.GroupX25519, secretA, secretB)
		if err != nil {
			_ = p1.Close()
			_ = p2.Close()
			t.Fatal(err)
		}
		if err := cli.WriteFrame(FrameI2NP, bytes.Repeat([]byte{0x22}, 128)); err != nil {
			t.Fatal(err)
		}
		<-conn.started
		for i := range writeQueueCapacity {
			if err := cli.WriteFrame(FrameI2NP, bytes.Repeat([]byte{byte(i)}, 64)); err != nil {
				t.Fatalf("queued WriteFrame(%d): %v", i, err)
			}
		}
		if err := cli.CloseWrites(FrameClose); err != nil {
			t.Fatalf("CloseWrites: %v", err)
		}
		_ = cli.Close()
		_ = p2.Close()
		assertVTLSZeroLeaseDelta(t, before, "VTLS CloseWrites full queue aborted by Close")
	})
}
