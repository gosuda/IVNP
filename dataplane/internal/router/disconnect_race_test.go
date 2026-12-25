package router

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevtls "gosuda.org/ivnp/dataplane/internal/transport/vtls"
	"gosuda.org/ivnp/foundation"
)

func newDisconnectRaceVTLSSession(t *testing.T) *dataplanevtls.Session {
	t.Helper()
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [veil.ShortIDSize]byte
	shortID[0] = 0x51
	const sni = "www.example.com"
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	srvHash := [32]byte{0x51}
	testSig := make([]byte, 64)
	testSign := func([]byte) ([]byte, error) { return append([]byte(nil), testSig...), nil }
	testVerify := func(_, _, _ []byte) error { return nil }
	srvCh := make(chan *dataplanevtls.Session, 1)
	srvErr := make(chan error, 1)
	go func() {
		sess, _, sErr := dataplanevtls.ServerHandshake(context.Background(), serverConn, dataplanevtls.ServerConfig{
			StaticPrivate:    serverPriv.Bytes(),
			ShortID:          shortID,
			AllowedSNIs:      []string{sni},
			LocalRouterInfo:  []byte("server-ri"),
			LocalRouterHash:  srvHash,
			VerifyClientAuth: testVerify,
		})
		srvErr <- sErr
		srvCh <- sess
	}()
	clientSess, _, err := dataplanevtls.ClientHandshake(context.Background(), clientConn, dataplanevtls.ClientConfig{
		ServerStaticPublic: serverPriv.PublicKey().Bytes(),
		ServerRouterHash:   srvHash,
		ShortID:            shortID,
		SNI:                sni,
		LocalRouterInfo:    []byte("client-ri"),
		SignClientAuth:     testSign,
	})
	if err != nil {
		t.Fatalf("VTLS ClientHandshake: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("VTLS ServerHandshake: %v", err)
	}
	serverSess := <-srvCh
	t.Cleanup(func() {
		_ = clientSess.Close()
		_ = serverSess.Close()
	})
	return clientSess
}

func TestNTCP2DisconnectPeerDropsDialWinningCancellationRace(t *testing.T) {
	manager := newConfiguredNTCP2Manager(t, nil)
	peer := foundation.Hash{0x71}
	conn := newControlWriteConn(true)
	session := controlTestSession(t, conn)
	dialCtx, cancelDial := context.WithCancelCause(context.Background())
	defer cancelDial(context.Canceled)

	manager.mu.Lock()
	manager.started = true
	manager.ctx = context.Background()
	admissionGen := manager.admissionGen.Load()
	raceInstalled := false
	dialDone := make(chan struct{})
	manager.dialing[peer] = &ntcp2DialAttempt{
		done: dialDone,
		cancel: func(err error) {
			raceInstalled = manager.installContext(context.Background(), peer, session, false, admissionGen)
			cancelDial(err)
			close(dialDone)
		},
	}
	manager.mu.Unlock()

	dropped := manager.DisconnectPeer(peer)
	if !raceInstalled {
		t.Fatal("test interleaving did not install the winning dial")
	}
	if manager.HasSession(peer) {
		t.Fatalf("DisconnectPeer = (dropped=%d, hasSession=%t), want hasSession=false", dropped, manager.HasSession(peer))
	}
	if dialCtx.Err() == nil {
		t.Fatal("pending dial context was not canceled")
	}
}

func TestVTLSDisconnectPeerDropsDialWinningCancellationRace(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewVTLSManager(VTLSManagerConfig{NetworkID: 105, StaticPrivate: serverPriv.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{0x72}
	session := newDisconnectRaceVTLSSession(t)
	dialCtx, cancelDial := context.WithCancelCause(context.Background())
	defer cancelDial(context.Canceled)

	manager.mu.Lock()
	manager.started = true
	manager.ctx = context.Background()
	admissionGen := manager.admissionGen.Load()
	raceInstalled := false
	dialDone := make(chan struct{})
	manager.dialing[peer] = &vtlsDialAttempt{
		done: dialDone,
		cancel: func(err error) {
			raceInstalled, _ = manager.installContext(context.Background(), peer, session, false, admissionGen, manager.resetGen.Load(), nil)
			cancelDial(err)
			close(dialDone)
		},
	}
	manager.mu.Unlock()

	dropped := manager.DisconnectPeer(peer)
	if !raceInstalled {
		t.Fatal("test interleaving did not install the winning dial")
	}
	if manager.HasSession(peer) {
		t.Fatalf("DisconnectPeer = (dropped=%d, hasSession=%t), want hasSession=false", dropped, manager.HasSession(peer))
	}
	if dialCtx.Err() == nil {
		t.Fatal("pending dial context was not canceled")
	}
}

func TestSSU2DisconnectPeerDropsSessionAndPendingOutbound(t *testing.T) {
	staticPrivate := make([]byte, 32)
	staticPrivate[0] = 1
	introKey := make([]byte, 32)
	introKey[0] = 2
	manager, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:     2,
		StaticPrivate: staticPrivate,
		IntroKey:      introKey,
		IdleTimeout:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{0x73}
	session := &ssu2TransportSession{peer: peer, receiveID: 73}

	manager.mu.Lock()
	manager.started = true
	manager.ctx = context.Background()
	session.touch(manager.nowLocked())
	if _, ok := manager.installSessionLocked(session); !ok {
		manager.mu.Unlock()
		t.Fatal("initial SSU2 session did not install")
	}
	manager.outbound[peer] = &ssu2OutboundPending{ready: make(chan struct{}), peer: peer}
	manager.mu.Unlock()

	dropped := manager.DisconnectPeer(peer)
	manager.mu.RLock()
	outboundRemaining := len(manager.outbound)
	manager.mu.RUnlock()
	if dropped < 1 || manager.HasSession(peer) || outboundRemaining != 0 {
		t.Fatalf("DisconnectPeer = (dropped=%d, hasSession=%t, outbound=%d), want (>=1, false, 0)", dropped, manager.HasSession(peer), outboundRemaining)
	}
}

func TestVQUICDisconnectPeerDropsDialWinningCancellationRace(t *testing.T) {
	staticKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewVQUICManager(VQUICManagerConfig{NetworkID: 77, StaticPrivate: staticKey.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{0x74}
	session := &vquicSession{peer: peer}
	dialCtx, cancelDial := context.WithCancelCause(context.Background())
	defer cancelDial(context.Canceled)

	manager.mu.Lock()
	manager.started = true
	manager.ctx = context.Background()
	raceInstalled := false
	dialDone := make(chan struct{})
	manager.dialing[peer] = &vquicDialAttempt{
		done: dialDone,
		cancel: func(err error) {
			raceInstalled = manager.installSession(context.Background(), session)
			cancelDial(err)
			close(dialDone)
		},
	}
	manager.mu.Unlock()

	dropped := manager.DisconnectPeer(peer)
	if !raceInstalled {
		t.Fatal("test interleaving did not install the winning dial")
	}
	if manager.HasSession(peer) {
		t.Fatalf("DisconnectPeer = (dropped=%d, hasSession=%t), want hasSession=false", dropped, manager.HasSession(peer))
	}
	if dialCtx.Err() == nil {
		t.Fatal("pending dial context was not canceled")
	}
}
