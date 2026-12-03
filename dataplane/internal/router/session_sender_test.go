package router

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dataplanentcp2 "gosuda.org/ivnp/dataplane/internal/transport/ntcp2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

type blockedTransportPeers struct {
	delegate *transportTestPeers
	blocked  foundation.Hash
	calls    atomic.Int32
	entered  chan struct{}
	release  chan struct{}
	once     sync.Once
}

func (p *blockedTransportPeers) RouterInfo(peer foundation.Hash) (foundation.NetworkDatabaseRouterInfo, bool) {
	if p.delegate != nil && peer != p.blocked {
		return p.delegate.RouterInfo(peer)
	}
	p.calls.Add(1)
	if p.entered != nil {
		p.once.Do(func() { close(p.entered) })
		<-p.release
	}
	return foundation.NetworkDatabaseRouterInfo{}, false
}

func (p *blockedTransportPeers) DialRouterInfo(peer foundation.Hash, now uint64) (foundation.NetworkDatabaseRouterInfo, error) {
	if p.delegate != nil && peer != p.blocked {
		return p.delegate.DialRouterInfo(peer, now)
	}
	info, ok := p.RouterInfo(peer)
	if !ok {
		return foundation.NetworkDatabaseRouterInfo{}, ErrSessionUnavailable
	}
	return info, nil
}

func (p *blockedTransportPeers) AdmitRouterInfo(info foundation.NetworkDatabaseRouterInfo, now uint64) error {
	if p.delegate != nil {
		return p.delegate.AdmitRouterInfo(info, now)
	}
	return nil
}

func (p *blockedTransportPeers) PeerAtEndpoint(endpoint netip.AddrPort) (foundation.Hash, bool) {
	if p.delegate != nil {
		return p.delegate.PeerAtEndpoint(endpoint)
	}
	return foundation.Hash{}, false
}

func TestNativeSendRejectsMissingSessionWithoutSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		conn := newSSU2SimConn(t, net_, "alice")
		local, static, intro := newSSU2TestLocal(t, conn.LocalAddr().String())
		peers := new(blockedTransportPeers)
		ntcp := newConfiguredNTCP2Manager(t, peers)
		ntcp.mu.Lock()
		ntcp.started = true
		ntcp.ctx = t.Context()
		ntcp.bindings = TransportBindings{Clock: WallClock{}}
		ntcp.mu.Unlock()

		ssu, err := NewSSU2Manager(SSU2ManagerConfig{
			NetworkID:     2,
			Peers:         peers,
			StaticPrivate: static,
			IntroKey:      intro,
		})
		if err != nil {
			t.Fatal(err)
		}
		startSSU2SimManager(t, t.Context(), ssu, conn, local, nil)
		t.Cleanup(func() {
			closeSSU2LiveManager(t, ssu)
		})

		for name, sender := range map[string]interface {
			Send(context.Context, foundation.Hash, foundation.I2NPMessage) error
		}{"NTCP2": ntcp, "SSU2": ssu, "directory": NewEstablishedSender(ntcp, ssu)} {
			if err := sender.Send(t.Context(), foundation.Hash{9}, foundation.I2NPMessage{}); !errors.Is(err, ErrSessionUnavailable) {
				t.Fatalf("%s missing session send = %v, want %v", name, err, ErrSessionUnavailable)
			}
		}
		if calls := peers.calls.Load(); calls != 0 {
			t.Fatalf("established-only sends initiated %d peer resolutions", calls)
		}
	})
}

func TestSSU2EstablishedSendContinuesWhilePeerSetupBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		blockedPeer := foundation.Hash{2}
		peers := &blockedTransportPeers{
			delegate: aliceDB,
			blocked:  blockedPeer,
			entered:  make(chan struct{}),
			release:  make(chan struct{}),
		}
		aliceManager, err := NewSSU2Manager(SSU2ManagerConfig{
			NetworkID:        2,
			Peers:            peers,
			StaticPrivate:    aliceStatic,
			IntroKey:         aliceIntro,
			HandshakeTimeout: time.Second,
			IdleTimeout:      time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, time.Minute)
		received := make(chan foundation.I2NPMessage, 1)
		startSSU2SimManager(t, t.Context(), aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, t.Context(), bobManager, bobConn, bob, func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			received <- msg
			return nil
		})
		t.Cleanup(func() {
			select {
			case <-peers.release:
			default:
				close(peers.release)
			}
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		if err := aliceManager.EnsureSession(t.Context(), bob.Hash()); err != nil {
			t.Fatal(err)
		}
		sender, err := aliceManager.PreparedSession(bob.Hash())
		if err != nil {
			t.Fatal(err)
		}

		setupDone := make(chan error, 1)
		go func() {
			setupDone <- aliceManager.EnsureSession(t.Context(), blockedPeer)
		}()
		<-peers.entered

		if err := sender.Send(t.Context(), managerHotPathMessage()); err != nil {
			t.Fatalf("established delivery during blocked peer setup: %v", err)
		}
		if got := <-received; got.Header.ID != managerHotPathMessage().Header.ID {
			t.Fatalf("delivered message ID = %d, want %d", got.Header.ID, managerHotPathMessage().Header.ID)
		}

		close(peers.release)
		if err := <-setupDone; !errors.Is(err, ErrSSU2Peer) {
			t.Fatalf("unavailable setup result = %v, want %v", err, ErrSSU2Peer)
		}
	})
}

func TestPreparedSSU2SenderCannotUseRetiredSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, time.Minute, time.Minute)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, time.Minute)
		startSSU2SimManager(t, t.Context(), aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, t.Context(), bobManager, bobConn, bob, nil)
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		if err := aliceManager.EnsureSession(t.Context(), bob.Hash()); err != nil {
			t.Fatal(err)
		}
		sender, err := aliceManager.PreparedSession(bob.Hash())
		if err != nil {
			t.Fatal(err)
		}
		if !aliceManager.DropSession(bob.Hash()) {
			t.Fatal("DropSession returned false for active session")
		}
		if err = sender.Send(t.Context(), managerHotPathMessage()); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("retired handle send = %v, want %v", err, ErrSessionUnavailable)
		}
		if _, err = aliceManager.PreparedSession(bob.Hash()); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("retired session reacquired: %v", err)
		}
	})
}

type failWriteNTCP2Conn struct {
	net.Conn
	writeErr error
	closed   chan struct{}
	once     sync.Once
}

func (c *failWriteNTCP2Conn) Write([]byte) (int, error) {
	return 0, c.writeErr
}

func (c *failWriteNTCP2Conn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *failWriteNTCP2Conn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestNTCP2SendRetiresBrokenSessionOnWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var key [32]byte
		var sipIV [8]byte
		sendDir, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		recvDir, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		writeErr := errors.New("connection reset by peer")
		fakeConn := &failWriteNTCP2Conn{writeErr: writeErr, closed: make(chan struct{})}
		session := dataplanentcp2.NewSession(fakeConn, sendDir, recvDir)
		t.Cleanup(func() { _ = session.Close() })

		metrics := observability.NewRegistry()
		ntcp := newConfiguredNTCP2Manager(t, new(blockedTransportPeers))
		peer := foundation.Hash{0x42}
		ntcp.mu.Lock()
		ntcp.started = true
		ntcp.ctx = t.Context()
		ntcp.metrics = metrics
		ntcp.sessions[peer] = session
		ntcp.activeSessions.Store(1)
		ntcp.mu.Unlock()

		sender, err := ntcp.PreparedSession(peer)
		if err != nil {
			t.Fatalf("PreparedSession: %v", err)
		}

		// Pre-write context cancellation must leave the healthy session installed.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := sender.Send(canceledCtx, managerHotPathMessage()); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled send = %v, want context.Canceled", err)
		}
		if _, err := ntcp.PreparedSession(peer); err != nil {
			t.Fatalf("session evicted on pre-write cancel: %v", err)
		}

		// Pre-write I2NP validation error (oversized payload) must also preserve the healthy session.
		oversized := managerHotPathMessage()
		oversized.Payload = make([]byte, foundation.I2NPI2PDMaxPayload+1)
		if err := sender.Send(t.Context(), oversized); !errors.Is(err, foundation.I2NPErrPayloadTooLarge) {
			t.Fatalf("oversized send = %v, want foundation.I2NPErrPayloadTooLarge", err)
		}
		if _, err := ntcp.PreparedSession(peer); err != nil {
			t.Fatalf("session evicted on pre-write oversized payload: %v", err)
		}

		// Real transport write error must retire and close the session immediately.
		if err := sender.Send(t.Context(), managerHotPathMessage()); !errors.Is(err, writeErr) {
			t.Fatalf("broken write send = %v, want %v", err, writeErr)
		}
		if _, err := ntcp.PreparedSession(peer); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("PreparedSession after write failure = %v, want ErrSessionUnavailable", err)
		}
		select {
		case <-fakeConn.closed:
		default:
			t.Fatal("underlying NTCP2 conn was not closed after write failure")
		}
		if got := metrics.Snapshot().Transport.Disconnections; got != 1 {
			t.Fatalf("transport disconnections = %d, want 1", got)
		}
		// Calling retireSession again (as readSession's defer does) must not double-count.
		ntcp.retireSession(peer, session, net.ErrClosed)
		if got := metrics.Snapshot().Transport.Disconnections; got != 1 {
			t.Fatalf("transport disconnections after duplicate retire = %d, want 1", got)
		}

		// In-flight write cancellation closes the NTCP2 session to protect nonce sync
		// and must immediately evict it from NTCP2Manager.sessions.
		sendDir2, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		recvDir2, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		writeEntered := make(chan struct{})
		blockingConn := &blockingWriteNTCP2Conn{
			entered: writeEntered,
			closed:  make(chan struct{}),
		}
		session2 := dataplanentcp2.NewSession(blockingConn, sendDir2, recvDir2)
		t.Cleanup(func() { _ = session2.Close() })
		peer2 := foundation.Hash{0x43}
		ntcp.mu.Lock()
		ntcp.sessions[peer2] = session2
		ntcp.activeSessions.Store(1)
		ntcp.mu.Unlock()

		sender2, err := ntcp.PreparedSession(peer2)
		if err != nil {
			t.Fatalf("PreparedSession(peer2): %v", err)
		}
		inFlightCtx, cancelInFlight := context.WithCancel(t.Context())
		sendDone := make(chan error, 1)
		go func() {
			sendDone <- sender2.Send(inFlightCtx, managerHotPathMessage())
		}()
		<-writeEntered
		cancelInFlight()
		if err := <-sendDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("in-flight cancel send = %v, want context.Canceled", err)
		}
		if !session2.Closed() {
			t.Fatal("session2 not marked closed after in-flight cancel")
		}
		if _, err := ntcp.PreparedSession(peer2); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("PreparedSession(peer2) after in-flight cancel = %v, want ErrSessionUnavailable", err)
		}
	})
}

type blockingWriteNTCP2Conn struct {
	net.Conn
	entered   chan struct{}
	enterOnce sync.Once
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *blockingWriteNTCP2Conn) Write([]byte) (int, error) {
	c.enterOnce.Do(func() { close(c.entered) })
	<-c.closed
	return 0, net.ErrClosed
}

func (c *blockingWriteNTCP2Conn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *blockingWriteNTCP2Conn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
