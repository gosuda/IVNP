package router

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dataplanentcp2 "gosuda.org/ivnp/dataplane/internal/transport/ntcp2"
	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevtls "gosuda.org/ivnp/dataplane/internal/transport/vtls"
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
		ntcp.publishSessionsLocked()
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

		// Real transport write error closes fakeConn asynchronously inside writeLoop
		// failLoop; subsequent Send observes writeErr and retires the session immediately.
		if err := sender.Send(t.Context(), managerHotPathMessage()); err != nil && !errors.Is(err, writeErr) {
			t.Fatalf("initial broken write enqueue = %v, want nil or %v", err, writeErr)
		}
		synctest.Wait()
		select {
		case <-fakeConn.closed:
		default:
			t.Fatal("underlying NTCP2 conn was not closed after write failure")
		}
		if err := sender.Send(t.Context(), managerHotPathMessage()); !errors.Is(err, writeErr) {
			t.Fatalf("broken write send = %v, want %v", err, writeErr)
		}
		if _, err := ntcp.PreparedSession(peer); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("PreparedSession after write failure = %v, want ErrSessionUnavailable", err)
		}
		if got := metrics.Snapshot().Transport.Disconnections; got != 1 {
			t.Fatalf("transport disconnections = %d, want 1", got)
		}
		// Calling retireSession again (as readSession's defer does) must not double-count.
		ntcp.retireSession(peer, session, net.ErrClosed)
		if got := metrics.Snapshot().Transport.Disconnections; got != 1 {
			t.Fatalf("transport disconnections after duplicate retire = %d, want 1", got)
		}

		// Synchronous in-flight WriteInPlaceContext cancellation closes the NTCP2 session
		// to protect nonce sync, and subsequent sender.Send observes net.ErrClosed and evicts it.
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
		ntcp.publishSessionsLocked()
		ntcp.activeSessions.Store(1)
		ntcp.mu.Unlock()

		sender2, err := ntcp.PreparedSession(peer2)
		if err != nil {
			t.Fatalf("PreparedSession(peer2): %v", err)
		}
		inFlightCtx, cancelInFlight := context.WithCancel(t.Context())
		sendDone := make(chan error, 1)
		var syncFrame [dataplanentcp2.FrameLengthLen + 16 + dataplanentcp2.FrameTagLen]byte
		go func() {
			sendDone <- session2.WriteInPlaceContext(inFlightCtx, syncFrame[:], 16)
		}()
		<-writeEntered
		cancelInFlight()
		if err := <-sendDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("in-flight cancel WriteInPlaceContext = %v, want context.Canceled", err)
		}
		if !session2.Closed() {
			t.Fatal("session2 not marked closed after in-flight cancel")
		}
		if err := sender2.Send(t.Context(), managerHotPathMessage()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("post-cancel sender2.Send = %v, want net.ErrClosed", err)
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

type displacingViableRegistry struct {
	mu          sync.Mutex
	peer        foundation.Hash
	hasSession  bool
	viable      bool
	sender      SessionSender
	replacement SessionSender
	repViable   bool
	sendCalls   int
}

func (r *displacingViableRegistry) HasAnySession() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hasSession
}

func (r *displacingViableRegistry) HasSession(peer foundation.Hash) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hasSession && peer == r.peer
}

func (r *displacingViableRegistry) Send(ctx context.Context, peer foundation.Hash, msg foundation.I2NPMessage) error {
	sender, exists, _ := r.PreparedViableSession(peer)
	if !exists {
		return ErrSessionUnavailable
	}
	return sender.Send(ctx, msg)
}

func (r *displacingViableRegistry) PreparedViableSession(peer foundation.Hash) (SessionSender, bool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasSession || peer != r.peer || r.sender == nil {
		return nil, false, false
	}
	return r.sender, true, r.viable
}

type funcSessionSender func(context.Context, foundation.I2NPMessage) error

func (f funcSessionSender) Send(ctx context.Context, msg foundation.I2NPMessage) error {
	return f(ctx, msg)
}

// Property under attack: when a borrowed SessionSender is displaced before delivery
// (ErrSessionUnavailable) on registry idx while a winning replacement session is
// installed on the same registry, EstablishedSender.Send must re-borrow the
// replacement on idx (viable or degraded) without falling through to lower-priority
// registries or surfacing ErrSessionUnavailable, and must never retry post-write errors.
func TestEstablishedSenderReborrowsReplacementSessionOnPreDeliveryDisplacement(t *testing.T) {
	peer := foundation.Hash{0x77}
	msg := managerHotPathMessage()

	t.Run("viable_displaced_migrates_on_same_registry_without_fallthrough", func(t *testing.T) {
		var displacedCalls, replacementCalls, fallbackCalls int
		primary := &displacingViableRegistry{peer: peer, hasSession: true, viable: true}
		// Non-comparable func-typed SessionSender ensures re-borrow logic never panics on !=.
		replacement := funcSessionSender(func(context.Context, foundation.I2NPMessage) error {
			replacementCalls++
			return nil
		})
		primary.sender = funcSessionSender(func(context.Context, foundation.I2NPMessage) error {
			displacedCalls++
			primary.mu.Lock()
			primary.sender = replacement
			primary.viable = true
			primary.mu.Unlock()
			return ErrSessionUnavailable
		})
		fallback := &displacingViableRegistry{
			peer: peer, hasSession: true, viable: true,
			sender: funcSessionSender(func(context.Context, foundation.I2NPMessage) error {
				fallbackCalls++
				return nil
			}),
		}

		es := NewEstablishedSender(primary, fallback)
		if err := es.Send(t.Context(), peer, msg); err != nil {
			t.Fatalf("Send after same-registry displacement = %v, want nil", err)
		}
		if displacedCalls != 1 || replacementCalls != 1 || fallbackCalls != 0 {
			t.Fatalf("calls = (displaced=%d, replacement=%d, fallback=%d), want (1, 1, 0)", displacedCalls, replacementCalls, fallbackCalls)
		}
		// Subsequent send must hit the cached winning replacement directly.
		if err := es.Send(t.Context(), peer, msg); err != nil {
			t.Fatalf("cached replacement Send = %v, want nil", err)
		}
		if replacementCalls != 2 || fallbackCalls != 0 {
			t.Fatalf("post-cache calls = (replacement=%d, fallback=%d), want (2, 0)", replacementCalls, fallbackCalls)
		}
	})

	t.Run("degraded_displaced_migrates_on_same_registry", func(t *testing.T) {
		var displacedCalls, replacementCalls int
		primary := &displacingViableRegistry{peer: peer, hasSession: true, viable: false}
		replacement := funcSessionSender(func(context.Context, foundation.I2NPMessage) error {
			replacementCalls++
			return nil
		})
		primary.sender = funcSessionSender(func(context.Context, foundation.I2NPMessage) error {
			displacedCalls++
			primary.mu.Lock()
			primary.sender = replacement
			primary.viable = true
			primary.mu.Unlock()
			return ErrSessionUnavailable
		})

		es := NewEstablishedSender(primary)
		if err := es.Send(t.Context(), peer, msg); err != nil {
			t.Fatalf("degraded Send after displacement = %v, want nil", err)
		}
		if displacedCalls != 1 || replacementCalls != 1 {
			t.Fatalf("calls = (displaced=%d, replacement=%d), want (1, 1)", displacedCalls, replacementCalls)
		}
	})

	t.Run("dropped_without_replacement_surfaces_error", func(t *testing.T) {
		var calls int
		primary := &displacingViableRegistry{peer: peer, hasSession: true, viable: true}
		primary.sender = funcSessionSender(func(context.Context, foundation.I2NPMessage) error {
			calls++
			primary.mu.Lock()
			primary.hasSession = false
			primary.sender = nil
			primary.mu.Unlock()
			return ErrSessionUnavailable
		})
		es := NewEstablishedSender(primary)
		if err := es.Send(t.Context(), peer, msg); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("Send after drop = %v, want ErrSessionUnavailable", err)
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1", calls)
		}
	})

	t.Run("post_write_error_never_retries", func(t *testing.T) {
		writeErr := errors.New("partial write reset")
		var calls int
		primary := &displacingViableRegistry{peer: peer, hasSession: true, viable: true}
		primary.sender = funcSessionSender(func(context.Context, foundation.I2NPMessage) error {
			calls++
			return writeErr
		})
		es := NewEstablishedSender(primary)
		if err := es.Send(t.Context(), peer, msg); !errors.Is(err, writeErr) {
			t.Fatalf("post-write Send = %v, want %v", err, writeErr)
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1", calls)
		}
	})

	t.Run("same_borrowed_session_suppresses_duplicate_retry", func(t *testing.T) {
		same := &countingSessionSender{err: ErrSessionUnavailable}
		primary := &displacingViableRegistry{peer: peer, hasSession: true, viable: true, sender: same}
		es := NewEstablishedSender(primary)
		if err := es.Send(t.Context(), peer, msg); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("same-sender Send = %v, want ErrSessionUnavailable", err)
		}
		if same.calls != 1 {
			t.Fatalf("same-sender calls = %d, want 1 (must not retry unchanged session)", same.calls)
		}

		// Verify concrete built-in type equality and panic-free incomparable func comparison.
		s1, s2 := &vquicSession{}, &vquicSession{}
		if !sameBorrowedSession(vquicSessionSender{session: s1}, vquicSessionSender{session: s1}) {
			t.Fatal("sameBorrowedSession(same vquicSession) = false, want true")
		}
		if sameBorrowedSession(vquicSessionSender{session: s1}, vquicSessionSender{session: s2}) {
			t.Fatal("sameBorrowedSession(distinct vquicSession) = true, want false")
		}
		fn := funcSessionSender(func(context.Context, foundation.I2NPMessage) error { return nil })
		if sameBorrowedSession(fn, fn) {
			t.Fatal("sameBorrowedSession(incomparable func) = true, want false")
		}
		// Struct holding an interface field reports reflect.Type.Comparable() == true,
		// yet panics on == when the dynamic value is incomparable. Must stay panic-free.
		wrapped := ifaceFieldSessionSender{inner: fn}
		if sameBorrowedSession(wrapped, wrapped) {
			t.Fatal("sameBorrowedSession(struct with incomparable interface field) = true, want false")
		}
	})
}

type ifaceFieldSessionSender struct {
	inner SessionSender
}

func (w ifaceFieldSessionSender) Send(ctx context.Context, msg foundation.I2NPMessage) error {
	return w.inner.Send(ctx, msg)
}

type countingSessionSender struct {
	calls int
	err   error
}

func (c *countingSessionSender) Send(context.Context, foundation.I2NPMessage) error {
	c.calls++
	return c.err
}

func TestVTLSSessionSenderCloseWritesAndErrorTranslation(t *testing.T) {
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
	trackedClientConn := &ntcp2IdleConn{Conn: clientConn, epoch: time.Now(), timeout: time.Minute}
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
	clientSess, _, err := dataplanevtls.ClientHandshake(context.Background(), trackedClientConn, dataplanevtls.ClientConfig{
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
	readDone := make(chan struct{})
	sawClose := make(chan struct{})
	var closeOnce sync.Once
	go func() {
		defer close(readDone)
		_ = serverSess.ReadFrames(func(ft uint8, _ []byte) error {
			if ft == dataplanevtls.FrameClose {
				closeOnce.Do(func() { close(sawClose) })
			}
			return nil
		})
	}()
	t.Cleanup(func() {
		_ = clientSess.Close()
		_ = serverSess.Close()
		<-readDone
	})

	mgr, err := NewVTLSManager(VTLSManagerConfig{
		NetworkID:     105,
		StaticPrivate: serverPriv.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	peer := foundation.Hash{0x22}
	mgr.mu.Lock()
	mgr.ctx = ctx
	mgr.sessions[peer] = clientSess
	mgr.publishSessionsLocked()
	mgr.mu.Unlock()

	sender := vtlsSessionSender{manager: mgr, peer: peer, session: clientSess}
	// CloseWrites seals subsequent writes while leaving reads open and sending FrameClose.
	if err := clientSess.CloseWrites(dataplanevtls.FrameClose); err != nil {
		t.Fatalf("CloseWrites: %v", err)
	}
	if !clientSess.WriteClosed() {
		t.Fatal("WriteClosed() = false after CloseWrites")
	}
	select {
	case <-sawClose:
	case <-time.After(2 * time.Second):
		t.Fatal("serverSess never received FrameClose from CloseWrites")
	}

	// Verify read half stays open after CloseWrites flushes FrameClose.
	drainPayload := []byte("vtls-half-open-drain")
	srvWriteDone := make(chan error, 1)
	go func() {
		srvWriteDone <- serverSess.WriteFrameSync(ctx, dataplanevtls.FrameI2NP, drainPayload)
	}()
	ft, gotDrain, err := clientSess.ReadFrame()
	if err != nil || ft != dataplanevtls.FrameI2NP || !bytes.Equal(gotDrain, drainPayload) {
		t.Fatalf("half-open clientSess.ReadFrame = (%d, %q, %v), want (%d, %q, nil)", ft, gotDrain, err, dataplanevtls.FrameI2NP, drainPayload)
	}
	if err := <-srvWriteDone; err != nil {
		t.Fatalf("serverSess.WriteFrameSync after client CloseWrites: %v", err)
	}

	// Non-displaced session (still installed in m.sessions[peer]) must preserve ErrClosed.
	if err := sender.Send(ctx, managerHotPathMessage()); !errors.Is(err, dataplanevtls.ErrClosed) {
		t.Fatalf("non-displaced write-closed VTLS Send = %v, want dataplanevtls.ErrClosed", err)
	}
	// Oversized payload must return foundation.I2NPErrPayloadTooLarge even after displacement.
	mgr.mu.Lock()
	mgr.sessions[peer] = serverSess // distinct pointer simulating winner
	mgr.publishSessionsLocked()
	mgr.mu.Unlock()
	oversized := managerHotPathMessage()
	oversized.Payload = make([]byte, foundation.I2NPI2PDMaxPayload+1)
	if err := sender.Send(ctx, oversized); !errors.Is(err, foundation.I2NPErrPayloadTooLarge) {
		t.Fatalf("displaced oversized VTLS Send = %v, want foundation.I2NPErrPayloadTooLarge", err)
	}
	// Once displaced in m.sessions[peer], pre-enqueue write-closed translates to ErrSessionUnavailable.
	if err := sender.Send(ctx, managerHotPathMessage()); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("displaced write-closed VTLS Send = %v, want ErrSessionUnavailable", err)
	}

	// Racing VTLS keepalive on a CloseWrites-sealed draining session must NOT call Close()
	// on either the outer sendKeepalives skip path or the inner post-WriteFrame race path.
	mgr.keepalive = time.Second
	trackedClientConn.nextKeepaliveNano.Store(1)
	mgr.sendKeepalives(ctx, time.Now().Add(time.Minute), []*dataplanevtls.Session{clientSess})
	mgr.wg.Wait()
	mgr.writeKeepaliveFrame(ctx, clientSess)
	// Confirm read half is STILL open after both sendKeepalives and direct writeKeepaliveFrame ran.
	drainPayload2 := []byte("vtls-half-open-after-keepalive")
	srvWriteDone2 := make(chan error, 1)
	go func() {
		srvWriteDone2 <- serverSess.WriteFrameSync(ctx, dataplanevtls.FrameI2NP, drainPayload2)
	}()
	ft2, gotDrain2, err := clientSess.ReadFrame()
	if err != nil || ft2 != dataplanevtls.FrameI2NP || !bytes.Equal(gotDrain2, drainPayload2) {
		t.Fatalf("clientSess.ReadFrame after sendKeepalives = (%d, %q, %v), want (%d, %q, nil)", ft2, gotDrain2, err, dataplanevtls.FrameI2NP, drainPayload2)
	}
	if err := <-srvWriteDone2; err != nil {
		t.Fatalf("serverSess.WriteFrameSync #2: %v", err)
	}

	// Directly exercise the post-check pre-enqueue displacement race in vtlsSessionSender.Send
	// deterministically inside synctest: block sender2.Send inside enqueueWrite on a full
	// 64-frame queue while clientSess2 is still installed in mgr.sessions[peer2], then
	// install a winner and call CloseWrites.
	t.Run("post_check_pre_enqueue_displacement_race", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c2Raw, s2Raw := net.Pipe()
			t.Cleanup(func() {
				_ = c2Raw.Close()
				_ = s2Raw.Close()
			})
			srv2Ch := make(chan *dataplanevtls.Session, 1)
			srv2Err := make(chan error, 1)
			go func() {
				sess, _, sErr := dataplanevtls.ServerHandshake(t.Context(), s2Raw, dataplanevtls.ServerConfig{
					StaticPrivate:    serverPriv.Bytes(),
					ShortID:          shortID,
					AllowedSNIs:      []string{sni},
					LocalRouterInfo:  []byte("server-ri-2"),
					LocalRouterHash:  srvHash,
					VerifyClientAuth: testVerify,
				})
				srv2Err <- sErr
				srv2Ch <- sess
			}()
			clientSess2, _, err := dataplanevtls.ClientHandshake(t.Context(), c2Raw, dataplanevtls.ClientConfig{
				ServerStaticPublic: serverPriv.PublicKey().Bytes(),
				ServerRouterHash:   srvHash,
				ShortID:            shortID,
				SNI:                sni,
				LocalRouterInfo:    []byte("client-ri-2"),
				SignClientAuth:     testSign,
			})
			if err != nil {
				t.Fatalf("VTLS ClientHandshake #2: %v", err)
			}
			if err := <-srv2Err; err != nil {
				t.Fatalf("VTLS ServerHandshake #2: %v", err)
			}
			serverSess2 := <-srv2Ch
			t.Cleanup(func() {
				_ = clientSess2.Close()
				_ = serverSess2.Close()
			})

			mgr2, err := NewVTLSManager(VTLSManagerConfig{
				NetworkID:     105,
				StaticPrivate: serverPriv.Bytes(),
			})
			if err != nil {
				t.Fatal(err)
			}
			peer2 := foundation.Hash{0x23}
			mgr2.mu.Lock()
			mgr2.ctx = t.Context()
			mgr2.sessions[peer2] = clientSess2
			mgr2.publishSessionsLocked()
			mgr2.mu.Unlock()
			sender2 := vtlsSessionSender{manager: mgr2, peer: peer2, session: clientSess2}

			msg := managerHotPathMessage()
			// First send a 16 KiB frame so writeLoop seals a full TLS record and blocks
			// immediately inside net.Pipe().Write instead of coalescing follow-up frames.
			trigger := msg
			trigger.Payload = bytes.Repeat([]byte{0x41}, 16<<10)
			if err := sender2.Send(t.Context(), trigger); err != nil {
				t.Fatalf("trigger send: %v", err)
			}
			synctest.Wait()
			// Saturate all 64 writeQueueCapacity slots while writeLoop stays blocked.
			for i := range 64 {
				if err := sender2.Send(t.Context(), msg); err != nil {
					t.Fatalf("fill send %d: %v", i, err)
				}
			}
			// 65th Send passes mgr2.session(peer2) == clientSess2 and parks inside enqueueWrite.
			racedErr := make(chan error, 1)
			go func() {
				racedErr <- sender2.Send(t.Context(), msg)
			}()
			synctest.Wait()

			mgr2.mu.Lock()
			mgr2.sessions[peer2] = serverSess2
			mgr2.publishSessionsLocked()
			mgr2.mu.Unlock()
			if err := clientSess2.CloseWrites(dataplanevtls.FrameClose); err != nil {
				t.Fatalf("clientSess2.CloseWrites: %v", err)
			}
			if err := <-racedErr; !errors.Is(err, ErrSessionUnavailable) {
				t.Fatalf("pre-enqueue displaced VTLS Send = %v, want ErrSessionUnavailable", err)
			}
		})
	})
}

func TestNTCP2SessionSenderCloseWritesAndErrorTranslation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var key [32]byte
		var sipIV [8]byte
		for i := range key {
			key[i] = byte(i + 3)
		}
		cliSend, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		cliRecv, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		srvSend, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		srvRecv, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		left, right := net.Pipe()
		clientSess := dataplanentcp2.NewSession(left, cliSend, cliRecv)
		serverSess := dataplanentcp2.NewSession(right, srvSend, srvRecv)
		t.Cleanup(func() {
			_ = clientSess.Close()
			_ = serverSess.Close()
		})

		ntcp := newConfiguredNTCP2Manager(t, new(blockedTransportPeers))
		peer := foundation.Hash{0x44}
		ntcp.mu.Lock()
		ntcp.started = true
		ntcp.ctx = t.Context()
		ntcp.sessions[peer] = clientSess
		ntcp.publishSessionsLocked()
		ntcp.activeSessions.Store(1)
		ntcp.mu.Unlock()

		sender := ntcp2SessionSender{manager: ntcp, peer: peer, session: clientSess}
		term := [dataplanentcp2.BlockHeaderLen + 9]byte{dataplanentcp2.BlockTermination, 0, 9}
		closeDone := make(chan error, 1)
		go func() {
			closeDone <- clientSess.CloseWrites(term[:])
		}()
		gotTerm, err := serverSess.Read(make([]byte, 64))
		if err != nil || !bytes.Equal(gotTerm, term[:]) {
			t.Fatalf("serverSess.Read(term) = (%x, %v), want (%x, nil)", gotTerm, err, term[:])
		}
		if err := <-closeDone; err != nil {
			t.Fatalf("clientSess.CloseWrites: %v", err)
		}

		// Read half must remain open after CloseWrites.
		drain := []byte("ntcp2-half-open")
		srvWriteDone := make(chan error, 1)
		go func() { srvWriteDone <- serverSess.Write(drain) }()
		gotDrain, err := clientSess.Read(make([]byte, 64))
		if err != nil || !bytes.Equal(gotDrain, drain) {
			t.Fatalf("clientSess.Read = (%q, %v), want (%q, nil)", gotDrain, err, drain)
		}
		if err := <-srvWriteDone; err != nil {
			t.Fatalf("serverSess.Write: %v", err)
		}

		// Non-displaced session (still installed in ntcp.sessions[peer]) preserves ErrWriteClosed
		// and does not retire/close the draining session; racing keepalive must also preserve it.
		if err := sender.Send(t.Context(), managerHotPathMessage()); !errors.Is(err, dataplanentcp2.ErrWriteClosed) {
			t.Fatalf("non-displaced write-closed NTCP2 Send = %v, want ErrWriteClosed", err)
		}
		ntcp.writeKeepaliveFrame(t.Context(), clientSess)
		if clientSess.Closed() {
			t.Fatal("non-displaced ErrWriteClosed or racing keepalive unexpectedly closed draining session")
		}

		// Displaced session translates ErrWriteClosed to ErrSessionUnavailable.
		ntcp.mu.Lock()
		ntcp.sessions[peer] = serverSess
		ntcp.publishSessionsLocked()
		ntcp.mu.Unlock()
		if err := sender.Send(t.Context(), managerHotPathMessage()); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("displaced write-closed NTCP2 Send = %v, want ErrSessionUnavailable", err)
		}

		// Directly exercise the post-check ErrWriteClosed race in ntcp2SessionSender.Send:
		// 1. firstWriteDone holds clientSess2.writeSem blocked on net.Pipe().
		// 2. close2Done (CloseWrites) parks FIRST on writeSem (writeClosedFlag still false).
		// 3. racedSendDone (sender2.Send) passes the pre-write session check
		//    (ntcp.sessions[peer2] == clientSess2) and pre-writeSem writeClosedFlag check,
		//    then parks SECOND on writeSem.
		// 4. Replace ntcp.sessions[peer2] = serverSess2 and drain serverSess2.
		// Strict FIFO channel wakeup guarantees CloseWrites runs ahead of racedSendDone,
		// triggering post-check ErrWriteClosed -> ErrSessionUnavailable translation.
		cliSend2, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		cliRecv2, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		srvSend2, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		srvRecv2, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		left2, right2 := net.Pipe()
		clientSess2 := dataplanentcp2.NewSession(left2, cliSend2, cliRecv2)
		serverSess2 := dataplanentcp2.NewSession(right2, srvSend2, srvRecv2)
		t.Cleanup(func() {
			_ = clientSess2.Close()
			_ = serverSess2.Close()
		})
		peer2 := foundation.Hash{0x45}
		ntcp.mu.Lock()
		ntcp.sessions[peer2] = clientSess2
		ntcp.publishSessionsLocked()
		ntcp.mu.Unlock()
		sender2 := ntcp2SessionSender{manager: ntcp, peer: peer2, session: clientSess2}

		firstWriteDone := make(chan error, 1)
		go func() {
			firstWriteDone <- clientSess2.Write([]byte("hold-writeloop"))
		}()
		synctest.Wait()

		// Fill the async writeQueue so racedSendDone passes sender2's pre-check
		// while clientSess2 is still installed and parks on notFull until CloseWrites
		// seals writes and displaces peer2.
		for range 32 {
			if err := sender2.Send(t.Context(), managerHotPathMessage()); err != nil {
				t.Fatalf("fill writeQueue: %v", err)
			}
		}

		racedSendDone := make(chan error, 1)
		go func() {
			racedSendDone <- sender2.Send(t.Context(), managerHotPathMessage())
		}()
		synctest.Wait()

		ntcp.mu.Lock()
		ntcp.sessions[peer2] = serverSess2
		ntcp.publishSessionsLocked()
		ntcp.mu.Unlock()

		close2Done := make(chan error, 1)
		go func() {
			close2Done <- clientSess2.CloseWrites(term[:])
		}()
		synctest.Wait()

		read2Done := make(chan struct{})
		go func() {
			defer close(read2Done)
			buf := make([]byte, 4096)
			for {
				got, rErr := serverSess2.Read(buf)
				if rErr != nil {
					return
				}
				if bytes.Equal(got, term[:]) {
					return
				}
			}
		}()
		if err := <-firstWriteDone; err != nil {
			t.Fatalf("firstWrite: %v", err)
		}
		if err := <-close2Done; err != nil {
			t.Fatalf("clientSess2.CloseWrites: %v", err)
		}
		<-read2Done
		if racedErr := <-racedSendDone; !errors.Is(racedErr, ErrSessionUnavailable) {
			t.Fatalf("post-check displaced NTCP2 Send = %v, want ErrSessionUnavailable", racedErr)
		}
		if clientSess2.Closed() {
			t.Fatal("post-check displaced NTCP2 Send closed draining session")
		}

		// Verify NTCP2 3-second crossed-dial grace window: an aged (>= 3s) preferred
		// session is superseded directly by an opposite-direction reconnect instead of
		// rejecting the reconnect.
		peer3 := foundation.Hash{0x46}
		agedSend, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		agedRecv, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		newSend, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		newRecv, err := dataplanentcp2.NewDirection(key[:], key[:16], sipIV[:])
		if err != nil {
			t.Fatal(err)
		}
		agedLeft, agedRight := net.Pipe()
		newLeft, newRight := net.Pipe()
		t.Cleanup(func() {
			_ = agedRight.Close()
			_ = newRight.Close()
		})
		agedSess := dataplanentcp2.NewSession(agedLeft, agedSend, agedRecv)
		newSess := dataplanentcp2.NewSession(newLeft, newSend, newRecv)
		t.Cleanup(func() {
			_ = agedSess.Close()
			_ = newSess.Close()
		})
		ntcp.mu.Lock()
		preferIn := preferInboundSession(ntcp.bindings.LocalInfo, peer3)
		ntcp.sessions[peer3] = agedSess
		ntcp.sessionsInbound[peer3] = preferIn
		ntcp.sessionsCreated[peer3] = ntcp.clockNowLocked().Add(-10 * time.Second)
		ntcp.publishSessionsLocked()
		ntcp.mu.Unlock()
		if !ntcp.installContext(t.Context(), peer3, newSess, !preferIn, ntcp.admissionGen.Load()) {
			t.Fatal("aged preferred NTCP2 session rejected opposite-direction reconnect")
		}
		if got := ntcp.session(peer3); got != newSess {
			t.Fatalf("NTCP2 canonical session after stale reconnect = %p, want %p", got, newSess)
		}
		if !agedSess.Closed() {
			t.Fatal("aged non-glare displaced NTCP2 session was not closed directly")
		}
		_ = newRight.Close()
		ntcp.wg.Wait()
	})
}

func TestSSU2SessionSenderDisplacementErrorTranslation(t *testing.T) {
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
		aliceManager.mu.RLock()
		orig := aliceManager.sessionsByPeer[bob.Hash()]
		aliceManager.mu.RUnlock()
		if orig == nil {
			t.Fatal("missing initial SSU2 session")
		}
		t.Cleanup(orig.ReleaseSensitive)

		// Case 1: first-fragment ErrSSU2Session while a distinct live replacement is
		// installed translates to ErrSessionUnavailable.
		replacement := &ssu2TransportSession{
			peer:      bob.Hash(),
			receiveID: orig.receiveID + 1,
			sendID:    orig.sendID + 1,
			remote:    orig.remoteAddr(),
			fragments: make(map[uint32]*ssu2FragmentAssembly),
		}
		replacement.touch(aliceManager.now())

		// Make orig pass sessionForSend/sessionLive initially, then block inside
		// sendSessionDataContext on sendWindowRemaining=0 until we close orig and
		// install replacement!
		orig.sendMu.Lock()
		savedWin := orig.sendWindowRemaining
		orig.sendWindowRemaining = 0
		orig.sendMu.Unlock()

		displacedErrCh := make(chan error, 1)
		go func() {
			displacedErrCh <- (ssu2SessionSender{manager: aliceManager, session: orig}).send(t.Context(), managerHotPathMessage(), true)
		}()
		synctest.Wait()

		aliceManager.mu.Lock()
		aliceManager.sessionsByPeer[bob.Hash()] = replacement
		aliceManager.sessionsByID[replacement.receiveID] = replacement
		delete(aliceManager.sessionsByID, orig.receiveID)
		aliceManager.publishSessionMapsLocked()
		aliceManager.mu.Unlock()
		orig.sendMu.Lock()
		orig.closing = true
		if orig.sendCapacityAvailable != nil {
			close(orig.sendCapacityAvailable)
			orig.sendCapacityAvailable = nil
		}
		orig.sendMu.Unlock()

		if err := <-displacedErrCh; !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("first-fragment SSU2 displacement err = %v, want ErrSessionUnavailable", err)
		}

		// Restore orig for Case 2: multi-fragment message where fragment 0 succeeds
		// and session closes before fragment 1 must preserve ErrSSU2Session (no retry).
		orig.sendMu.Lock()
		orig.closing = false
		orig.sendWindowRemaining = savedWin
		orig.sendMu.Unlock()
		aliceManager.mu.Lock()
		aliceManager.sessionsByPeer[bob.Hash()] = orig
		aliceManager.sessionsByID[orig.receiveID] = orig
		delete(aliceManager.sessionsByID, replacement.receiveID)
		aliceManager.publishSessionMapsLocked()
		aliceManager.mu.Unlock()

		// Reserve enough sendWindowRemaining for fragment 0 only, so fragment 1
		// waits for capacity while we displace orig onto replacement.
		packetSize := ssu2SessionPacketSize(orig)
		orig.sendMu.Lock()
		orig.sendWindowRemaining = packetSize + dataplanessu2.ShortHeaderLen + dataplanessu2.PacketTagLen + 64
		orig.sendMu.Unlock()

		bigMsg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 777, Expiration: now + 60_000},
			Payload: bytes.Repeat([]byte{0x5a}, packetSize+256),
		}
		partialErrCh := make(chan error, 1)
		go func() {
			partialErrCh <- (ssu2SessionSender{manager: aliceManager, session: orig}).send(t.Context(), bigMsg, true)
		}()
		synctest.Wait()

		aliceManager.mu.Lock()
		aliceManager.sessionsByPeer[bob.Hash()] = replacement
		aliceManager.sessionsByID[replacement.receiveID] = replacement
		delete(aliceManager.sessionsByID, orig.receiveID)
		aliceManager.publishSessionMapsLocked()
		aliceManager.mu.Unlock()
		orig.sendMu.Lock()
		orig.closing = true
		if orig.sendCapacityAvailable != nil {
			close(orig.sendCapacityAvailable)
			orig.sendCapacityAvailable = nil
		}
		orig.sendMu.Unlock()

		if err := <-partialErrCh; !errors.Is(err, ErrSSU2Session) {
			t.Fatalf("second-fragment SSU2 displacement err = %v, want ErrSSU2Session (must not translate post-write partial delivery)", err)
		}
	})
}

func TestSSU2NonCanonicalDrainTTLKeepaliveAndDropSession(t *testing.T) {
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
		aliceManager, err := NewSSU2Manager(SSU2ManagerConfig{
			NetworkID:        2,
			Peers:            aliceDB,
			StaticPrivate:    aliceStatic,
			IntroKey:         aliceIntro,
			HandshakeTimeout: time.Second,
			IdleTimeout:      time.Minute,
			Keepalive:        200 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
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
		synctest.Wait()
		aliceManager.mu.Lock()
		canonical := aliceManager.sessionsByPeer[bob.Hash()]
		if canonical == nil {
			aliceManager.mu.Unlock()
			t.Fatal("missing initial canonical SSU2 session")
		}
		// Install a fresh opposite-direction session so one becomes non-canonical
		// with a bounded 3s drainUntilNano deadline and keepalive suppression.
		opposite := &ssu2TransportSession{
			peer:      bob.Hash(),
			receiveID: canonical.receiveID + 77,
			sendID:    canonical.sendID + 77,
			remote:    canonical.remoteAddr(),
			inbound:   !canonical.inbound,
			fragments: make(map[uint32]*ssu2FragmentAssembly),
		}
		opposite.touch(aliceManager.nowLocked())
		displaced, ok := aliceManager.installSessionLocked(opposite)
		if !ok {
			aliceManager.mu.Unlock()
			t.Fatal("installSessionLocked(opposite) returned ok=false")
		}
		canonicalNow := aliceManager.sessionsByPeer[bob.Hash()]
		var nonCanonical *ssu2TransportSession
		if canonicalNow == canonical {
			nonCanonical = opposite
		} else {
			nonCanonical = canonical
		}
		drainDeadline := nonCanonical.drainUntilNano.Load()
		aliceManager.mu.Unlock()
		if displaced != nil {
			displaced.ReleaseSensitive()
		}
		if drainDeadline == 0 {
			t.Fatal("non-canonical SSU2 drain session missing drainUntilNano deadline")
		}

		// Advance past ssu2CrossedDrainTTL (3s) while keepalive is active (200ms);
		// keepalive must NOT extend nonCanonical past drainUntilNano.
		<-time.After(ssu2CrossedDrainTTL + 500*time.Millisecond)
		synctest.Wait()

		aliceManager.mu.RLock()
		_, stillInByID := aliceManager.sessionsByID[nonCanonical.receiveID]
		_, canonicalAlive := aliceManager.sessionsByID[canonicalNow.receiveID]
		aliceManager.mu.RUnlock()
		if stillInByID {
			t.Fatal("non-canonical SSU2 drain session survived past ssu2CrossedDrainTTL")
		}
		if !canonicalAlive {
			t.Fatal("canonical SSU2 session was unexpectedly evicted during drain expiry")
		}

		// Install another non-canonical drain session and verify DropSession sweeps both.
		aliceManager.mu.Lock()
		extra := &ssu2TransportSession{
			peer:      bob.Hash(),
			receiveID: canonicalNow.receiveID + 99,
			sendID:    canonicalNow.sendID + 99,
			remote:    canonicalNow.remoteAddr(),
			inbound:   !canonicalNow.inbound,
			fragments: make(map[uint32]*ssu2FragmentAssembly),
		}
		extra.touch(aliceManager.nowLocked())
		aliceManager.sessionsByID[extra.receiveID] = extra
		aliceManager.publishSessionMapsLocked()
		aliceManager.mu.Unlock()

		if !aliceManager.DropSession(bob.Hash()) {
			t.Fatal("DropSession returned false")
		}
		aliceManager.mu.RLock()
		remainingForPeer := 0
		for _, sess := range aliceManager.sessionsByID {
			if sess.peer == bob.Hash() {
				remainingForPeer++
			}
		}
		aliceManager.mu.RUnlock()
		if remainingForPeer != 0 {
			t.Fatalf("DropSession left %d non-canonical sessions in sessionsByID", remainingForPeer)
		}

		// Verify stale (>= 3s) or NAT-rebound (new remote port) opposite-direction SSU2
		// reconnect supersedes even a preferred-direction existing session instead of
		// being relegated to the 3s non-canonical drain slot.
		peer2 := foundation.Hash{0xbb}
		origAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41001}
		reboundAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41002}

		aliceManager.mu.Lock()
		preferIn := preferInboundSession(aliceManager.bindings.LocalInfo, peer2)
		nowT := aliceManager.nowLocked()
		preferred := &ssu2TransportSession{
			peer:          peer2,
			receiveID:     5001,
			sendID:        5002,
			remote:        origAddr,
			inbound:       preferIn,
			createdAtNano: ssu2MonoNano(nowT.Add(-10 * time.Second)), // stale (>= 3s)
			fragments:     make(map[uint32]*ssu2FragmentAssembly),
		}
		preferred.touch(nowT)
		if _, ok := aliceManager.installSessionLocked(preferred); !ok {
			aliceManager.mu.Unlock()
			t.Fatal("install preferred failed")
		}
		reconnect := &ssu2TransportSession{
			peer:      peer2,
			receiveID: 5003,
			sendID:    5004,
			remote:    origAddr,
			inbound:   !preferIn,
			fragments: make(map[uint32]*ssu2FragmentAssembly),
		}
		reconnect.touch(nowT)
		displacedStale, ok := aliceManager.installSessionLocked(reconnect)
		gotCanonical := aliceManager.sessionsByPeer[peer2]
		aliceManager.mu.Unlock()
		if !ok || displacedStale != preferred || gotCanonical != reconnect || reconnect.drainUntilNano.Load() != 0 {
			t.Fatalf("stale reconnect: ok=%v displaced=%v canonical=%v drain=%d", ok, displacedStale == preferred, gotCanonical == reconnect, reconnect.drainUntilNano.Load())
		}
		displacedStale.ReleaseSensitive()

		// Fresh (< 3s) preferred session replaced by opposite-direction NAT WAN rebind (new port).
		aliceManager.mu.Lock()
		nowT = aliceManager.nowLocked()
		freshPreferred := &ssu2TransportSession{
			peer:      peer2,
			receiveID: 5005,
			sendID:    5006,
			remote:    origAddr,
			inbound:   preferIn,
			fragments: make(map[uint32]*ssu2FragmentAssembly),
		}
		freshPreferred.touch(nowT)
		// Replace reconnect (fresh opposite) so freshPreferred becomes canonical.
		d1, _ := aliceManager.installSessionLocked(freshPreferred)
		rebound := &ssu2TransportSession{
			peer:      peer2,
			receiveID: 5007,
			sendID:    5008,
			remote:    reboundAddr,
			inbound:   !preferIn,
			fragments: make(map[uint32]*ssu2FragmentAssembly),
		}
		rebound.touch(nowT)
		d2, ok := aliceManager.installSessionLocked(rebound)
		gotCanonicalAfterRebind := aliceManager.sessionsByPeer[peer2]
		aliceManager.mu.Unlock()
		if d1 != nil {
			d1.ReleaseSensitive()
		}
		if d2 != nil {
			d2.ReleaseSensitive()
		}
		if !ok || gotCanonicalAfterRebind != rebound || rebound.drainUntilNano.Load() != 0 {
			t.Fatalf("NAT rebind takeover: ok=%v canonical=%v drain=%d", ok, gotCanonicalAfterRebind == rebound, rebound.drainUntilNano.Load())
		}
	})
}
