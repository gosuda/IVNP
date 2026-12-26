package router

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

type muxIPv4Listener struct{}

func (muxIPv4Listener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (muxIPv4Listener) Close() error              { return nil }
func (muxIPv4Listener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

type muxTestTransport struct {
	mu sync.Mutex

	// +checklocks:mu
	startErr error
	// +checklocks:mu
	closeErr error
	// +checklocks:mu
	waitErr error
	sendErr error
	// +checklocks:mu
	status dataplane.RouterTransportStatus

	// +checklocks:mu
	starts int
	// +checklocks:mu
	closes int
	// +checklocks:mu
	waits int
	// +checklocks:mu
	sends int
	// +checklocks:mu
	authenticated bool
}

func (m *muxTestTransport) Start(context.Context, dataplane.RouterTransportBindings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.starts++
	return m.startErr
}

func (m *muxTestTransport) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closes++
	m.authenticated = false
	return m.closeErr
}

func (m *muxTestTransport) Wait() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.waits++
	return m.waitErr
}

func (m *muxTestTransport) Send(context.Context, foundation.Hash, foundation.I2NPMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sends++
	return m.sendErr
}

func (m *muxTestTransport) Status() dataplane.RouterTransportStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *muxTestTransport) counts() (starts, closes, waits, sends int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.starts, m.closes, m.waits, m.sends
}

type muxMessageSender func(context.Context, foundation.I2NPMessage) error

func (s muxMessageSender) Send(ctx context.Context, message foundation.I2NPMessage) error {
	return s(ctx, message)
}

func (m *muxTestTransport) EnsureSession(context.Context, foundation.Hash) error {
	m.mu.Lock()
	m.authenticated = true
	m.mu.Unlock()
	return nil
}

func (m *muxTestTransport) PreparedSession(peer foundation.Hash) (dataplane.RouterSessionSender, error) {
	m.mu.Lock()
	authenticated := m.authenticated
	m.mu.Unlock()
	if !authenticated {
		return nil, dataplane.RouterErrSessionUnavailable
	}
	return muxMessageSender(func(ctx context.Context, message foundation.I2NPMessage) error {
		return m.Send(ctx, peer, message)
	}), nil
}

type muxSessionTransport struct {
	*muxTestTransport
	ensureStarted chan struct{}
	ensureRelease chan error
	session       bool
	drops         int
	ensures       int
}

func newMuxSessionTransport() *muxSessionTransport {
	return &muxSessionTransport{
		muxTestTransport: new(muxTestTransport),
		ensureStarted:    make(chan struct{}, 1),
		ensureRelease:    make(chan error, 1),
	}
}

func (m *muxSessionTransport) EnsureSession(ctx context.Context, _ foundation.Hash) error {
	m.mu.Lock()
	m.ensures++
	m.mu.Unlock()
	m.ensureStarted <- struct{}{}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-m.ensureRelease:
		if err == nil {
			m.mu.Lock()
			m.session = true
			m.mu.Unlock()
		}
		return err
	}
}

func (m *muxSessionTransport) HasSession(foundation.Hash) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

func (m *muxSessionTransport) PreparedSession(peer foundation.Hash) (dataplane.RouterSessionSender, error) {
	if !m.HasSession(peer) {
		return nil, dataplane.RouterErrSessionUnavailable
	}
	return muxMessageSender(func(ctx context.Context, message foundation.I2NPMessage) error {
		if !m.HasSession(peer) {
			return dataplane.RouterErrSessionUnavailable
		}
		return m.Send(ctx, peer, message)
	}), nil
}

func (m *muxSessionTransport) DropSession(foundation.Hash) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.session {
		return false
	}
	m.session = false
	m.drops++
	return true
}

type muxCountedSessionTransport struct {
	*muxSessionTransport
	count int
}

func (m *muxCountedSessionTransport) ActiveSessionCount() int { return m.count }

type muxViableCountedTransport struct {
	*muxCountedSessionTransport
	viable bool
}

func (m *muxViableCountedTransport) SessionViable(peer foundation.Hash) bool {
	return m.viable && m.muxCountedSessionTransport.HasSession(peer)
}

func TestTransportMuxDialsAlternateWhenSSU2SessionDegraded(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ntcp2 := newMuxSessionTransport()
	ssu2 := &muxViableCountedTransport{muxCountedSessionTransport: &muxCountedSessionTransport{muxSessionTransport: newMuxSessionTransport()}}
	ssu2.session = true
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	mux.random = bytes.NewReader([]byte{1}).Read
	done := make(chan error, 1)
	go func() { done <- mux.EnsureSession(context.Background(), peer) }()
	select {
	case <-ssu2.ensureStarted:
		t.Fatal("degraded SSU2 session triggered an SSU2 re-dial")
	case <-ntcp2.ensureStarted:
	}
	ntcp2.ensureRelease <- nil
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !mux.SessionViable(peer) {
		t.Fatal("mux reported no viable session after the NTCP2 dial")
	}
}

func TestTransportMuxSessionViableSkipsDegradedSession(t *testing.T) {
	ntcp2 := newMuxSessionTransport()
	ssu2 := &muxViableCountedTransport{muxCountedSessionTransport: &muxCountedSessionTransport{muxSessionTransport: newMuxSessionTransport()}}
	mux, err := NewTransportMux(TransportMuxConfig{
		Database: controlplanenetdb.NewDatabase(foundation.Hash{}, 8),
		NTCP2:    ntcp2, SSU2: ssu2,
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{1}
	ssu2.session = true
	if mux.SessionViable(peer) {
		t.Fatal("degraded SSU2 session counted as a viable connection")
	}
	ssu2.viable = true
	if !mux.SessionViable(peer) {
		t.Fatal("viable SSU2 session was not reported")
	}
}

func TestTransportMuxSelectsPreferredSSU2BidBelowMinimum(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ntcp2 := newMuxSessionTransport()
	ssu2 := &muxCountedSessionTransport{muxSessionTransport: newMuxSessionTransport()}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	mux.random = bytes.NewReader([]byte{1}).Read
	done := make(chan error, 1)
	go func() { done <- mux.EnsureSession(context.Background(), peer) }()
	<-ssu2.ensureStarted
	select {
	case <-ntcp2.ensureStarted:
		t.Fatal("lower SSU2 bid started an NTCP2 handshake")
	default:
	}
	ssu2.ensureRelease <- nil
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTransportMuxUsesRandomMinimumPeerPreference(t *testing.T) {
	ssu2 := &muxCountedSessionTransport{muxSessionTransport: newMuxSessionTransport()}
	mux := &TransportMux{random: bytes.NewReader([]byte{1, 0, 1}).Read}
	ipv4 := transportCapabilities{ssu2: ssu2, directSSU2: true}
	if !mux.preferSSU2(ipv4) {
		t.Fatal("nonzero random choice did not prefer SSU2 below the IPv4 minimum")
	}
	if mux.preferSSU2(ipv4) {
		t.Fatal("zero random choice did not give NTCP2 its Java-compatible chance")
	}
	ssu2.count = minimumSSU2IPv4Peers
	if mux.preferSSU2(ipv4) {
		t.Fatal("SSU2 remained preferred at the IPv4 minimum")
	}
	ipv6 := ipv4
	ipv6.ssu2IPv6 = true
	if !mux.preferSSU2(ipv6) {
		t.Fatal("SSU2 was not preferred below the IPv6 minimum")
	}
	ssu2.count = minimumSSU2IPv6Peers
	if mux.preferSSU2(ipv6) {
		t.Fatal("SSU2 remained preferred at the IPv6 minimum")
	}
}

func TestTransportMuxStartsOnlyWinningNTCP2Bid(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	mux.random = bytes.NewReader([]byte{0}).Read
	done := make(chan error, 1)
	go func() { done <- mux.EnsureSession(context.Background(), peer) }()
	<-ntcp2.ensureStarted
	select {
	case <-ssu2.ensureStarted:
		t.Fatal("lower NTCP2 bid started an SSU2 handshake")
	default:
	}
	ntcp2.ensureRelease <- nil
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTransportMuxReusesExistingAuthenticatedSession(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
	ntcp2.session = true
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	if err = mux.EnsureSession(context.Background(), peer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ssu2.ensureStarted:
		t.Fatal("existing NTCP2 session triggered an SSU2 dial")
	default:
	}
}

func TestTransportMuxReusesSessionWithoutRouterInfoLookup(t *testing.T) {
	peer := foundation.Hash{1}
	ntcp2 := newMuxSessionTransport()
	ntcp2.session = true
	mux, err := NewTransportMux(TransportMuxConfig{
		Database: controlplanenetdb.NewDatabase(foundation.Hash{}, 8),
		NTCP2:    ntcp2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = mux.EnsureSession(context.Background(), peer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ntcp2.ensureStarted:
		t.Fatal("existing session triggered RouterInfo-dependent dial")
	default:
	}
}

func TestTransportMuxChoosesEstablishedNTCP2BidWithoutDroppingSSU2(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
	ntcp2.session, ssu2.session = true, true
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	if err = mux.EnsureSession(context.Background(), peer); err != nil {
		t.Fatal(err)
	}
	if !ntcp2.HasSession(peer) || !ssu2.HasSession(peer) || ntcp2.drops != 0 {
		t.Fatalf("existing sessions = NTCP2 %t SSU2 %t drops %d", ntcp2.HasSession(peer), ssu2.HasSession(peer), ntcp2.drops)
	}
}

func TestTransportMuxFallsBackBeforeDelivery(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ssu2 := &muxCountedSessionTransport{muxSessionTransport: newMuxSessionTransport()}
	ssu2.ensureRelease <- dataplane.RouterErrSSU2Session
	ntcp2 := &muxTestTransport{}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	mux.random = bytes.NewReader([]byte{1}).Read
	if err = mux.Send(t.Context(), peer, foundation.I2NPMessage{Payload: []byte("borrowed")}); err != nil {
		t.Fatalf("Send fallback error = %v", err)
	}
	_, _, _, ssuSends := ssu2.counts()
	_, _, _, ntcpSends := ntcp2.counts()
	if ssuSends != 0 || ntcpSends != 1 {
		t.Fatalf("delivery calls = SSU2 %d, NTCP2 %d; want 0, 1", ssuSends, ntcpSends)
	}
}

func TestTransportMuxFallsBackAfterAttemptDeadline(t *testing.T) {
	for _, test := range []struct {
		name     string
		deadline time.Duration
	}{
		{name: "short caller deadline", deadline: 8 * time.Second},
		{name: "long caller deadline", deadline: time.Minute},
		{name: "no caller deadline"},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				database, peer := muxTestPeer(t, true, true)
				ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
				ssu2.ensureRelease <- nil
				mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
				if err != nil {
					t.Fatal(err)
				}
				ctx := t.Context()
				if test.deadline != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, test.deadline)
					defer cancel()
				}
				started := time.Now()
				if err := mux.Send(ctx, peer, foundation.I2NPMessage{Payload: []byte("once")}); err != nil {
					t.Fatalf("Send after primary timeout = %v", err)
				}
				if err := ctx.Err(); err != nil {
					t.Fatalf("fallback exhausted caller deadline: %v", err)
				}
				if elapsed := time.Since(started); elapsed > transportSessionAttemptTimeout {
					t.Fatalf("primary stalled for %v, limit %v", elapsed, transportSessionAttemptTimeout)
				}
				_, _, _, primaryWrites := ntcp2.counts()
				_, _, _, alternateWrites := ssu2.counts()
				if primaryWrites != 0 || alternateWrites != 1 {
					t.Fatalf("message writes = primary %d, alternate %d; want 0, 1", primaryWrites, alternateWrites)
				}
			})
		})
	}
}

func TestTransportMuxCancellationStopsSetupWithoutFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- mux.Send(ctx, peer, foundation.I2NPMessage{}) }()
		<-ntcp2.ensureStarted
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Send after cancellation = %v, want context.Canceled", err)
		}
		select {
		case <-ssu2.ensureStarted:
			t.Fatal("caller cancellation started alternate setup")
		default:
		}
		_, _, _, primaryWrites := ntcp2.counts()
		_, _, _, alternateWrites := ssu2.counts()
		if primaryWrites != 0 || alternateWrites != 0 {
			t.Fatalf("canceled setup wrote messages: primary %d, alternate %d", primaryWrites, alternateWrites)
		}
	})
}

func TestTransportMuxDoesNotFallbackOnPermanentSetupFailure(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
	want := errors.New("invalid local credentials")
	ntcp2.ensureRelease <- want
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.EnsureSession(t.Context(), peer); !errors.Is(err, want) {
		t.Fatalf("EnsureSession = %v, want %v", err, want)
	}
	select {
	case <-ssu2.ensureStarted:
		t.Fatal("permanent setup failure started alternate setup")
	default:
	}
}

func TestTransportMuxBoundsAlternateSetupWithoutCallerDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		ntcp2.ensureRelease <- dataplane.RouterErrNTCP2Session
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		err = mux.EnsureSession(t.Context(), peer)
		if !errors.Is(err, dataplane.RouterErrNTCP2Session) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("EnsureSession = %v, want primary failure and alternate deadline", err)
		}
		if elapsed := time.Since(started); elapsed > transportSessionAttemptTimeout {
			t.Fatalf("alternate stalled for %v, limit %v", elapsed, transportSessionAttemptTimeout)
		}
	})
}

func TestTransportMuxDoesNotRetryEstablishedWrite(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
	ntcp2.session, ssu2.session = true, true
	ntcp2.sendErr = dataplane.RouterErrNTCP2Session
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	if err = mux.Send(t.Context(), peer, foundation.I2NPMessage{}); !errors.Is(err, dataplane.RouterErrNTCP2Session) {
		t.Fatalf("write error = %v, want %v", err, dataplane.RouterErrNTCP2Session)
	}
	if _, _, _, sends := ssu2.counts(); sends != 0 {
		t.Fatalf("alternate delivered %d messages after write attempt", sends)
	}
}

func TestTransportMuxRoutesFirewalledSSU2PeerThroughManager(t *testing.T) {
	database, peer := muxTestFirewalledSSU2Peer(t)
	ref, ok := database.Routers().Get(peer)
	if !ok {
		t.Fatal("firewalled peer was not admitted")
	}
	if dataplane.RouterInspectSSU2Peer(ref.Info, uint64(time.Now().Unix())).Direct {
		t.Fatal("firewalled SSU2 RouterInfo unexpectedly has a direct endpoint")
	}
	if !dataplane.RouterSSU2PeerCapable(ref.Info, uint64(time.Now().Unix())) {
		t.Fatal("firewalled SSU2 RouterInfo with an introducer is not capable")
	}

	ssu2 := &muxTestTransport{}
	ntcp2 := &muxTestTransport{}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	if !mux.CanSend(peer) {
		t.Fatal("introduced SSU2 peer was unavailable for ordinary delivery")
	}
	if mux.CanBuildTunnel(peer) {
		t.Fatal("introduced-only SSU2 peer was eligible for tunnel construction")
	}
	if err = mux.Send(context.Background(), peer, foundation.I2NPMessage{Payload: []byte("introduced")}); err != nil {
		t.Fatalf("Send to firewalled SSU2 peer: %v", err)
	}
	_, _, _, ssuSends := ssu2.counts()
	_, _, _, ntcpSends := ntcp2.counts()
	if ssuSends != 1 || ntcpSends != 0 {
		t.Fatalf("send calls = SSU2 %d, NTCP2 %d; want 1, 0", ssuSends, ntcpSends)
	}
}

func TestTransportMuxTunnelEligibilityAcceptsDirectPeer(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: newMuxSessionTransport(), SSU2: newMuxSessionTransport()})
	if err != nil {
		t.Fatal(err)
	}
	if !mux.CanBuildTunnel(peer) {
		t.Fatal("direct NTCP2 and SSU2 peer was ineligible for tunnel construction")
	}
}

func TestTransportMuxTunnelEligibilityUsesSSU2OnlyWithoutNTCP2(t *testing.T) {
	database, peer := muxTestPeer(t, false, true)
	ssuOnly, err := NewTransportMux(TransportMuxConfig{Database: database, SSU2: newMuxSessionTransport()})
	if err != nil {
		t.Fatal(err)
	}
	if !ssuOnly.CanBuildTunnel(peer) {
		t.Fatal("direct SSU2 peer was ineligible on an SSU2-only node")
	}
	withNTCP2, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: newMuxSessionTransport(), SSU2: newMuxSessionTransport()})
	if err != nil {
		t.Fatal(err)
	}
	if !withNTCP2.CanBuildTunnel(peer) {
		t.Fatal("direct SSU2 peer was ineligible while NTCP2 was also configured")
	}
}

func TestTransportMuxTunnelEligibilityMatchesIPv4Binding(t *testing.T) {
	database, peer := muxTestPeerAtHost(t, true, false, "2001:db8::1")
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2, Local: local})
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.ReplaceAddresses([]PublishedAddress{{Transport: "NTCP2", Options: []MappingOption{
		{Key: "host", Value: "127.0.0.1"}, {Key: "port", Value: "1"},
		{Key: "s", Value: foundation.EncodeI2PBase64(key.PublicKey().Bytes())},
		{Key: "i", Value: foundation.EncodeI2PBase64(make([]byte, 16))}, {Key: "v", Value: "2"},
	}}}); err != nil {
		t.Fatal(err)
	}
	if err = owner.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	manager, err := dataplane.RouterNewNTCP2Manager(dataplane.RouterNTCP2ManagerConfig{NetworkID: 2, Peers: NewTransportPeerSource(database), StaticPrivate: key.Bytes(), StaticIV: make([]byte, 16)})
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Start(t.Context(), dataplane.RouterTransportBindings{NTCP2: muxIPv4Listener{}, LocalInfo: owner, Clock: dataplane.RouterWallClock{}, HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = manager.Close()
		if err := manager.Wait(); err != nil {
			t.Error(err)
		}
	})
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: manager})
	if err != nil {
		t.Fatal(err)
	}
	if mux.CanSend(peer) {
		t.Fatal("IPv6-only peer was reported sendable by an IPv4-bound NTCP2 manager")
	}
	if mux.CanBuildTunnel(peer) {
		t.Fatal("IPv6-only peer was eligible for an IPv4-bound tunnel builder")
	}
}

func TestTransportMuxTunnelEligibilityRejectsUnavailableIPv6SSU2(t *testing.T) {
	database, peer := muxTestPeerAtHost(t, false, true, "2001:db8::1")
	manager := new(dataplane.RouterSSU2Manager)
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, SSU2: manager})
	if err != nil {
		t.Fatal(err)
	}
	if mux.CanBuildTunnel(peer) {
		t.Fatal("IPv6-only SSU2 peer was eligible without a global IPv6 interface")
	}
}

func TestTransportMuxRequiresAdmittedPeerAndWorksWithOneManager(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	database := controlplanenetdb.NewDatabase(local.Hash, 8)
	ntcp2 := &muxTestTransport{}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2})
	if err != nil {
		t.Fatal(err)
	}

	peerDatabase, peer := muxTestPeer(t, true, false)
	ref, ok := peerDatabase.Routers().Get(peer)
	if !ok {
		t.Fatal("test peer was not admitted")
	}
	if err = mux.Send(context.Background(), peer, foundation.I2NPMessage{}); !errors.Is(err, ErrTransportUnavailable) {
		t.Fatalf("Send with unadmitted peer error = %v, want ErrTransportUnavailable", err)
	}
	if _, _, _, sends := ntcp2.counts(); sends != 0 {
		t.Fatalf("unadmitted peer sent %d messages", sends)
	}
	if err = database.AdmitRouterInfo(ref.Info, false, ref.Info.Published); err != nil {
		t.Fatal(err)
	}

	if err = mux.Start(context.Background(), dataplane.RouterTransportBindings{}); err != nil {
		t.Fatal(err)
	}
	if err = mux.Send(context.Background(), peer, foundation.I2NPMessage{}); err != nil {
		t.Fatal(err)
	}
	if err = mux.Close(); err != nil {
		t.Fatal(err)
	}
	if err = mux.Wait(); err != nil {
		t.Fatal(err)
	}
	starts, closes, waits, sends := ntcp2.counts()
	if starts != 1 || closes != 1 || waits != 1 || sends != 1 {
		t.Fatalf("single manager calls = start %d close %d wait %d send %d; want 1 each", starts, closes, waits, sends)
	}
}

func TestTransportMuxCoalescesLifecycleErrors(t *testing.T) {
	database, _ := muxTestPeer(t, true, true)
	ssuClose := errors.New("ssu close")
	ntcpClose := errors.New("ntcp close")
	ssuWait := errors.New("ssu wait")
	ntcpWait := errors.New("ntcp wait")
	ssuStatus := errors.New("ssu status")
	ntcpStatus := errors.New("ntcp status")
	ssu2 := &muxTestTransport{closeErr: ssuClose, waitErr: ssuWait, status: dataplane.RouterTransportStatus{Running: true, Error: ssuStatus}}
	ntcp2 := &muxTestTransport{closeErr: ntcpClose, waitErr: ntcpWait, status: dataplane.RouterTransportStatus{Running: true, Error: ntcpStatus}}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}
	if err = mux.Start(context.Background(), dataplane.RouterTransportBindings{}); err != nil {
		t.Fatal(err)
	}
	if err = mux.Close(); !errors.Is(err, ssuClose) || !errors.Is(err, ntcpClose) {
		t.Fatalf("Close error = %v, want both close errors", err)
	}
	if err = mux.Wait(); !errors.Is(err, ssuClose) || !errors.Is(err, ntcpClose) || !errors.Is(err, ssuWait) || !errors.Is(err, ntcpWait) {
		t.Fatalf("Wait error = %v, want close and wait errors", err)
	}
	status := mux.Status()
	if status.Running {
		t.Fatal("closed mux reported running")
	}
	if !errors.Is(status.Error, ssuClose) || !errors.Is(status.Error, ntcpClose) || !errors.Is(status.Error, ssuStatus) || !errors.Is(status.Error, ntcpStatus) {
		t.Fatalf("Status error = %v, want close and status errors", status.Error)
	}
	ssuStarts, ssuCloses, ssuWaits, _ := ssu2.counts()
	ntcpStarts, ntcpCloses, ntcpWaits, _ := ntcp2.counts()
	transportMuxCoalescesLifecycleErrorsRejected := ssuStarts != 1 || ssuCloses != 1 || ssuWaits != 1 || ntcpStarts != 1 || ntcpCloses != 1
	if !transportMuxCoalescesLifecycleErrorsRejected {
		transportMuxCoalescesLifecycleErrorsRejected = ntcpWaits != 1
	}
	if transportMuxCoalescesLifecycleErrorsRejected {
		t.Fatalf("lifecycle calls = SSU2 (%d, %d, %d), NTCP2 (%d, %d, %d); want one each", ssuStarts, ssuCloses, ssuWaits, ntcpStarts, ntcpCloses, ntcpWaits)
	}
}

func TestTransportMuxClosesStartedManagerWhenLaterStartFails(t *testing.T) {
	database, _ := muxTestPeer(t, true, true)
	startErr := errors.New("ntcp start")
	closeErr := errors.New("ssu close")
	ssu2 := &muxTestTransport{closeErr: closeErr}
	ntcp2 := &muxTestTransport{startErr: startErr}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
	if err != nil {
		t.Fatal(err)
	}

	if err = mux.Start(context.Background(), dataplane.RouterTransportBindings{}); !errors.Is(err, startErr) || !errors.Is(err, closeErr) {
		t.Fatalf("Start error = %v, want start and cleanup errors", err)
	}
	if err = mux.Close(); !errors.Is(err, closeErr) {
		t.Fatalf("second Close error = %v, want original close error", err)
	}
	_, ssuCloses, _, _ := ssu2.counts()
	_, ntcpCloses, _, _ := ntcp2.counts()
	if ssuCloses != 1 || ntcpCloses != 0 {
		t.Fatalf("cleanup closes = SSU2 %d, NTCP2 %d; want 1, 0", ssuCloses, ntcpCloses)
	}
}

func TestTransportMuxUsableCountRejectsExpiredAddress(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := controlplanenetdb.NewLocalRouterInfo(controlplanenetdb.LocalRouterInfoConfig{
		Local: local,
		Contacts: controlplanenetdb.RouterInfoContacts{Addresses: []controlplanenetdb.LocalRouterAddress{{
			Expiration:     now - 1,
			TransportStyle: []byte("NTCP2"),
			Options: []foundation.MappingEntry{
				{Key: []byte("host"), Value: []byte("127.0.0.1")},
				{Key: []byte("i"), Value: []byte(foundation.EncodeI2PBase64(make([]byte, 16)))},
				{Key: []byte("port"), Value: []byte("12345")},
				{Key: []byte("s"), Value: []byte(foundation.EncodeI2PBase64(make([]byte, 32)))},
				{Key: []byte("v"), Value: []byte("2")},
			},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := owner.Publish(now)
	if err != nil {
		t.Fatal(err)
	}
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 8)
	if err = database.AdmitRouterInfo(info, false, now); err != nil {
		t.Fatal(err)
	}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: &muxTestTransport{}})
	if err != nil {
		t.Fatal(err)
	}
	if got := mux.UsableRemoteRouterInfos(time.UnixMilli(int64(now))); got != 0 {
		t.Fatalf("usable peers with expired address = %d, want 0", got)
	}
}

func muxTestPeer(t *testing.T, ntcp2, ssu2 bool) (*controlplanenetdb.Database, foundation.Hash) {
	return muxTestPeerAtHost(t, ntcp2, ssu2, "127.0.0.1")
}

func muxTestPeerAtHost(t *testing.T, ntcp2, ssu2 bool, host string) (*controlplanenetdb.Database, foundation.Hash) {
	t.Helper()
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2, Local: local, RouterVersion: "mux-test"})
	if err != nil {
		t.Fatal(err)
	}
	addresses := make([]PublishedAddress, 0, 2)
	if ntcp2 {
		addresses = append(addresses, PublishedAddress{Transport: "NTCP2", Options: []MappingOption{
			{Key: "host", Value: host},
			{Key: "i", Value: foundation.EncodeI2PBase64(make([]byte, 16))},
			{Key: "port", Value: "12345"},
			{Key: "s", Value: foundation.EncodeI2PBase64(make([]byte, 32))},
			{Key: "v", Value: "2"},
		}})
	}
	if ssu2 {
		addresses = append(addresses, PublishedAddress{Transport: "SSU", Options: []MappingOption{
			{Key: "host", Value: host},
			{Key: "i", Value: foundation.EncodeI2PBase64(make([]byte, 32))},
			{Key: "port", Value: "12346"},
			{Key: "s", Value: foundation.EncodeI2PBase64(make([]byte, 32))},
			{Key: "v", Value: "2"},
		}})
	}
	if err = owner.ReplaceAddresses(addresses); err != nil {
		t.Fatal(err)
	}
	owner.SetReachability(ReachabilityReachable)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 8)
	info := owner.Snapshot()
	if err = database.AdmitRouterInfo(info, false, info.Published); err != nil {
		t.Fatal(err)
	}
	return database, owner.Hash()
}

func muxTestFirewalledSSU2Peer(t *testing.T) (*controlplanenetdb.Database, foundation.Hash) {
	t.Helper()
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	introducer, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2, Local: local, RouterVersion: "mux-test"})
	if err != nil {
		t.Fatal(err)
	}
	introducerHash := introducer.Hash
	if err = owner.ReplaceAddresses([]PublishedAddress{{
		Transport: "SSU",
		Cost:      3,
		Options: []MappingOption{
			{Key: "i", Value: foundation.EncodeI2PBase64(make([]byte, 32))},
			{Key: "ih0", Value: foundation.EncodeI2PBase64(introducerHash[:])},
			{Key: "itag0", Value: "1"},
			{Key: "s", Value: foundation.EncodeI2PBase64(make([]byte, 32))},
			{Key: "v", Value: "2"},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	owner.SetReachability(ReachabilityFirewalled)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 8)
	info := owner.Snapshot()
	if err = database.AdmitRouterInfo(info, false, info.Published); err != nil {
		t.Fatal(err)
	}
	return database, owner.Hash()
}

func TestMissingSessionIsRecoverableWithoutRetryingUnknownWrites(t *testing.T) {
	if !IsRetryableTransportError(dataplane.RouterErrSessionUnavailable) {
		t.Fatal("missing established session was treated as a terminal control failure")
	}
	if IsRetryableTransportError(errors.New("write failed after partial delivery")) {
		t.Fatal("unknown write failure was treated as safe to retry")
	}
}

type muxInspectableNTCP2Transport struct {
	*muxSessionTransport
	reachable bool
}

var _ dataplane.RouterNTCP2PeerInspector = (*muxInspectableNTCP2Transport)(nil)

func (m *muxInspectableNTCP2Transport) PeerReachable(foundation.NetworkDatabaseRouterInfo) bool {
	return m.reachable
}

type muxInspectableSSU2Transport struct {
	*muxViableCountedTransport
	capabilities       dataplane.RouterSSU2PeerCapabilities
	introducerRequired bool
	introducerCount    int
	lastInspectNow     uint64
}

var (
	_ dataplane.RouterSSU2PeerInspector       = (*muxInspectableSSU2Transport)(nil)
	_ dataplane.RouterSessionLivenessRegistry = (*muxInspectableSSU2Transport)(nil)
)

func (m *muxInspectableSSU2Transport) InspectPeer(_ foundation.NetworkDatabaseRouterInfo, now uint64) dataplane.RouterSSU2PeerCapabilities {
	m.lastInspectNow = now
	return m.capabilities
}

func (m *muxInspectableSSU2Transport) IntroducerStatus(bool) (bool, int) {
	return m.introducerRequired, m.introducerCount
}

func TestTransportMuxClockAndPolymorphicPeerInspectors(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	ref, ok := database.Routers().Get(peer)
	if !ok {
		t.Fatal("test peer was not admitted")
	}
	current := time.UnixMilli(int64(ref.Info.Published))
	ntcp2 := &muxInspectableNTCP2Transport{muxSessionTransport: newMuxSessionTransport()}
	ssu2 := &muxInspectableSSU2Transport{
		muxViableCountedTransport: &muxViableCountedTransport{
			muxCountedSessionTransport: &muxCountedSessionTransport{
				muxSessionTransport: newMuxSessionTransport(),
				count:               minimumSSU2IPv4Peers,
			},
		},
	}
	mux, err := NewTransportMux(TransportMuxConfig{
		Database: database,
		NTCP2:    ntcp2,
		SSU2:     ssu2,
		Clock:    func() time.Time { return current },
	})
	if err != nil {
		t.Fatal(err)
	}

	if mux.CanBuildTunnel(peer) {
		t.Fatal("peer was eligible for tunnel build while both inspectors reported unreachable/indirect")
	}
	if want := uint64(current.Unix()); ssu2.lastInspectNow != want {
		t.Fatalf("SSU2 inspector timestamp = %d, want injected clock %d", ssu2.lastInspectNow, want)
	}
	ntcp2.reachable = true
	if !mux.CanBuildTunnel(peer) {
		t.Fatal("NTCP2 inspector reachable peer was rejected for tunnel build")
	}
	ntcp2.reachable = false
	ssu2.capabilities = dataplane.RouterSSU2PeerCapabilities{Direct: true, Introducer: true}
	if !mux.CanBuildTunnel(peer) {
		t.Fatal("SSU2 inspector direct peer was rejected for tunnel build")
	}

	ssu2.introducerRequired = true
	ssu2.introducerCount = minimumIntroducers - 1
	mux.random = bytes.NewReader([]byte{1}).Read
	ssu2.ensureRelease <- nil
	if err := mux.EnsureSession(t.Context(), peer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ssu2.ensureStarted:
	default:
		t.Fatal("SSU2 introducer deficit did not prefer SSU2 session setup")
	}
	if !mux.HasSession(peer) || mux.SessionViable(peer) {
		t.Fatal("unviable SSU2 session did not distinguish existence from liveness")
	}
	ssu2.viable = true
	if !mux.SessionViable(peer) {
		t.Fatal("viable SSU2 session was not reported")
	}
	if !ssu2.DropSession(peer) || mux.HasSession(peer) {
		t.Fatal("DropSession did not clear SSU2 session")
	}

	current = current.Add(time.Duration(controlplanenetdb.ReseedRouterInfoMaxAgeMillis+1) * time.Millisecond)
	if mux.CanSend(peer) {
		t.Fatal("peer remained send-capable after injected clock passed RouterInfo freshness window")
	}
	if err := mux.EnsureSession(t.Context(), peer); !errors.Is(err, ErrTransportUnavailable) {
		t.Fatalf("EnsureSession with stale RouterInfo = %v, want ErrTransportUnavailable", err)
	}
}

func TestTransportMuxStaggeredFallbackRacesAlternateAfterStagger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}

		done := make(chan error, 1)
		started := time.Now()
		go func() {
			done <- mux.Send(t.Context(), peer, foundation.I2NPMessage{Payload: []byte("staggered")})
		}()

		<-ntcp2.ensureStarted
		<-time.After(transportLocalFallbackStagger - time.Millisecond)
		synctest.Wait()
		select {
		case <-ssu2.ensureStarted:
			t.Fatal("alternate transport started before stagger elapsed")
		default:
		}

		<-time.After(time.Millisecond)
		<-ssu2.ensureStarted
		ssu2.ensureRelease <- nil
		if err := <-done; err != nil {
			t.Fatalf("Send via staggered alternate = %v", err)
		}
		if elapsed := time.Since(started); elapsed != transportLocalFallbackStagger {
			t.Fatalf("staggered fallback elapsed = %v, want %v", elapsed, transportLocalFallbackStagger)
		}
		_, _, _, primaryWrites := ntcp2.counts()
		_, _, _, alternateWrites := ssu2.counts()
		if primaryWrites != 0 || alternateWrites != 1 {
			t.Fatalf("writes = primary %d, alternate %d; want 0, 1", primaryWrites, alternateWrites)
		}
	})
}

func TestTransportMuxStaggeredFallbackPrimaryWinsAfterStagger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}

		done := make(chan error, 1)
		go func() {
			done <- mux.Send(t.Context(), peer, foundation.I2NPMessage{Payload: []byte("primary-late-win")})
		}()

		<-ntcp2.ensureStarted
		<-time.After(transportLocalFallbackStagger)
		<-ssu2.ensureStarted
		ntcp2.ensureRelease <- nil
		if err := <-done; err != nil {
			t.Fatalf("Send via late primary = %v", err)
		}
		_, _, _, primaryWrites := ntcp2.counts()
		_, _, _, alternateWrites := ssu2.counts()
		if primaryWrites != 1 || alternateWrites != 0 {
			t.Fatalf("writes = primary %d, alternate %d; want 1, 0", primaryWrites, alternateWrites)
		}
	})
}

func TestTransportMuxLocalityAwareFallbackStagger(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.5", true},
		{"192.168.1.10", true},
		{"192.0.2.10", true},
		{"198.51.100.1", true},
		{"203.0.113.5", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"2001:4860:4860::8888", false},
	}
	for _, tc := range cases {
		if got := isLocalOrTestAddr(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Fatalf("isLocalOrTestAddr(%s) = %t, want %t", tc.addr, got, tc.want)
		}
	}
}

func TestTransportMuxShortDeadlineCapsStaggerToHalfRemaining(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}

		// Use a 100ms deadline (< 250ms local stagger) so stagger must cap to 50ms.
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		started := time.Now()
		go func() {
			done <- mux.Send(ctx, peer, foundation.I2NPMessage{Payload: []byte("short-deadline")})
		}()

		<-ntcp2.ensureStarted
		<-time.After(49 * time.Millisecond)
		synctest.Wait()
		select {
		case <-ssu2.ensureStarted:
			t.Fatal("alternate transport started before half-deadline stagger")
		default:
		}
		<-time.After(time.Millisecond)
		<-ssu2.ensureStarted
		ssu2.ensureRelease <- nil
		if err := <-done; err != nil {
			t.Fatalf("Send with short deadline = %v", err)
		}
		if elapsed := time.Since(started); elapsed != 50*time.Millisecond {
			t.Fatalf("short-deadline stagger elapsed = %v, want 50ms", elapsed)
		}
	})
}

func TestTransportMuxMixedPublicAndPrivateHostsUsePublicStagger(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := controlplanenetdb.NewLocalRouterInfo(controlplanenetdb.LocalRouterInfoConfig{
		Local: local,
		Contacts: controlplanenetdb.RouterInfoContacts{Addresses: []controlplanenetdb.LocalRouterAddress{
			{
				TransportStyle: []byte("NTCP2"),
				Options: []foundation.MappingEntry{
					{Key: []byte("host"), Value: []byte("8.8.8.8")},
					{Key: []byte("i"), Value: []byte(foundation.EncodeI2PBase64(make([]byte, 16)))},
					{Key: []byte("port"), Value: []byte("12345")},
					{Key: []byte("s"), Value: []byte(foundation.EncodeI2PBase64(make([]byte, 32)))},
					{Key: []byte("v"), Value: []byte("2")},
				},
			},
			{
				TransportStyle: []byte("SSU2"),
				Options: []foundation.MappingEntry{
					{Key: []byte("host"), Value: []byte("192.168.1.5")},
					{Key: []byte("i"), Value: []byte(foundation.EncodeI2PBase64(make([]byte, 32)))},
					{Key: []byte("port"), Value: []byte("12346")},
					{Key: []byte("s"), Value: []byte(foundation.EncodeI2PBase64(make([]byte, 32)))},
					{Key: []byte("v"), Value: []byte("2")},
				},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := owner.Publish(now)
	if err != nil {
		t.Fatal(err)
	}
	database := controlplanenetdb.NewDatabase(foundation.Hash{1}, controlplanenetdb.DefaultBucketCapacity)
	if err := database.AdmitRouterInfo(info, false, now); err != nil {
		t.Fatal(err)
	}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: newMuxSessionTransport(), SSU2: newMuxSessionTransport()})
	if err != nil {
		t.Fatal(err)
	}
	if got := mux.fallbackStagger(info.Hash()); got != transportPublicFallbackStagger {
		t.Fatalf("fallbackStagger(mixed public+private) = %v, want %v", got, transportPublicFallbackStagger)
	}
}

type muxLateSuccessTransport struct {
	*muxSessionTransport
}

func (m *muxLateSuccessTransport) EnsureSession(ctx context.Context, _ foundation.Hash) error {
	m.ensureStarted <- struct{}{}
	<-ctx.Done()
	// Simulate a handshake completing and installing its session at the same
	// instant the losing transport context is canceled.
	m.mu.Lock()
	m.session = true
	m.mu.Unlock()
	return nil
}

func TestTransportMuxDropsDuplicateSessionWhenLoserSucceedsAtCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2 := &muxLateSuccessTransport{muxSessionTransport: newMuxSessionTransport()}
		ssu2 := newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}

		done := make(chan error, 1)
		go func() {
			done <- mux.Send(t.Context(), peer, foundation.I2NPMessage{Payload: []byte("both-succeeded")})
		}()

		<-ntcp2.ensureStarted
		<-time.After(transportLocalFallbackStagger)
		<-ssu2.ensureStarted
		// Alternate wins first; primary finishes installing its session right as
		// primaryCancel fires. TransportMux must prefer primary and drop alternate
		// rather than masking primary's nil return with context.Canceled.
		ssu2.ensureRelease <- nil
		if err := <-done; err != nil {
			t.Fatalf("Send when both transports succeed concurrently = %v", err)
		}
		if !ntcp2.HasSession(peer) {
			t.Fatal("primary session was not retained")
		}
		if ssu2.HasSession(peer) {
			t.Fatal("redundant alternate session remained open")
		}
		ssu2.mu.Lock()
		drops := ssu2.drops
		ssu2.mu.Unlock()
		if drops != 1 {
			t.Fatalf("alternate DropSession calls = %d, want 1", drops)
		}
	})
}

func TestTransportMuxCoalescesConcurrentPrepareSessionForSamePeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}

		err1 := make(chan error, 1)
		err2 := make(chan error, 1)
		go func() { err1 <- mux.EnsureSession(t.Context(), peer) }()
		<-ntcp2.ensureStarted
		go func() { err2 <- mux.EnsureSession(t.Context(), peer) }()
		synctest.Wait()

		ntcp2.ensureRelease <- nil
		if err := <-err1; err != nil {
			t.Fatalf("caller 1 EnsureSession = %v", err)
		}
		if err := <-err2; err != nil {
			t.Fatalf("caller 2 EnsureSession = %v", err)
		}

		ntcp2.mu.Lock()
		ntcp2Ensures := ntcp2.ensures
		ntcp2.mu.Unlock()
		ssu2.mu.Lock()
		ssu2Ensures := ssu2.ensures
		ssu2.mu.Unlock()
		if ntcp2Ensures != 1 || ssu2Ensures != 0 {
			t.Fatalf("concurrent PrepareSession issued duplicate bids: ntcp2=%d ssu2=%d, want (1, 0)", ntcp2Ensures, ssu2Ensures)
		}
	})
}

func TestTransportMuxCloseCancelsInFlightCoalescedSetupWithoutSpinning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() { errCh <- mux.EnsureSession(t.Context(), peer) }()
		<-ntcp2.ensureStarted

		if err := mux.Close(); err != nil {
			t.Fatalf("Close = %v", err)
		}
		if err := <-errCh; err == nil {
			t.Fatal("EnsureSession succeeded after mux.Close")
		}
		if err := mux.Wait(); err != nil {
			t.Fatalf("Wait = %v", err)
		}
		if err := mux.EnsureSession(t.Context(), peer); !errors.Is(err, ErrTransportUnavailable) {
			t.Fatalf("EnsureSession after Close = %v, want ErrTransportUnavailable", err)
		}
	})
}

func TestTransportMuxCloseWaitNoRaceWithConcurrentPrepareSession(t *testing.T) {
	database, peer := muxTestPeer(t, true, true)
	for range 32 {
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}
		if err := mux.Start(t.Context(), dataplane.RouterTransportBindings{}); err != nil {
			t.Fatal(err)
		}

		var workers sync.WaitGroup
		start := make(chan struct{})
		for range 4 {
			workers.Add(1)
			go func() {
				defer workers.Done()
				<-start
				_, _ = mux.PrepareSession(t.Context(), peer)
			}()
		}

		waitDone := make(chan error, 1)
		go func() {
			<-start
			waitDone <- mux.Wait()
		}()

		close(start)
		_ = mux.Close()
		_ = <-waitDone
		workers.Wait()
	}
}

func TestTransportMuxSetupTimeoutIsTerminalWithoutSpinning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2, ssu2 := newMuxSessionTransport(), newMuxSessionTransport()
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}

		// Caller has a 60s budget, well beyond transportPeerSetupTimeout (14s).
		// When the shared setup times out on a dead peer, PrepareSession must
		// return the timeout error immediately instead of spinning until 60s.
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		start := time.Now()
		err = mux.EnsureSession(ctx, peer)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("EnsureSession succeeded against hanging transports, want timeout error")
		}
		if elapsed >= 20*time.Second {
			t.Fatalf("EnsureSession spun for %v on shared setup timeout, want <= %v", elapsed, transportPeerSetupTimeout+2*time.Second)
		}
		ntcp2.mu.Lock()
		ntcp2Ensures := ntcp2.ensures
		ntcp2.mu.Unlock()
		if ntcp2Ensures != 1 {
			t.Fatalf("NTCP2 EnsureSession attempts = %d, want 1 (no retry spin after shared timeout)", ntcp2Ensures)
		}
	})
}

func TestIsRetryableTransportErrorIncludesWriteRefusedAndReset(t *testing.T) {
	for _, errno := range []syscall.Errno{
		syscall.ECONNREFUSED,
		syscall.ECONNRESET,
		syscall.EPIPE,
		syscall.EHOSTUNREACH,
		syscall.ENETUNREACH,
	} {
		err := &net.OpError{Op: "write", Net: "udp", Err: errno}
		if !IsRetryableTransportError(err) {
			t.Fatalf("IsRetryableTransportError(write %v) = false, want true", errno)
		}
	}
}

type notifySendTransport struct {
	*muxTestTransport
	sent chan struct{}
}

func (n *notifySendTransport) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	err := n.muxTestTransport.Send(ctx, peer, message)
	select {
	case n.sent <- struct{}{}:
	default:
	}
	return err
}

func (n *notifySendTransport) PreparedSession(peer foundation.Hash) (dataplane.RouterSessionSender, error) {
	n.mu.Lock()
	authenticated := n.authenticated
	n.mu.Unlock()
	if !authenticated {
		return nil, dataplane.RouterErrSessionUnavailable
	}
	return muxMessageSender(func(ctx context.Context, message foundation.I2NPMessage) error {
		return n.Send(ctx, peer, message)
	}), nil
}

func TestTransitSessionConnectorDialsKnownPeerAndDelivers(t *testing.T) {
	database, peer := muxTestPeer(t, true, false)
	ntcp2 := &notifySendTransport{muxTestTransport: new(muxTestTransport), sent: make(chan struct{}, 1)}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2})
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.Start(t.Context(), dataplane.RouterTransportBindings{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	connector := NewTransitSessionConnector(mux, func() uint64 { return 1_000 }, nil, nil)
	t.Cleanup(func() { _ = connector.Close() })

	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: 7, Expiration: 60_000},
		Payload: []byte("transit payload"),
	}
	// Non-RouterErrSessionUnavailable errors must not be enqueued.
	if connector.Enqueue(peer, msg, errors.New("other error")) {
		t.Fatal("Enqueue accepted non-SessionUnavailable error")
	}
	// Known NetDB peer enqueues, dials asynchronously, and flushes queued message.
	if !connector.Enqueue(peer, msg, dataplane.RouterErrSessionUnavailable) {
		t.Fatal("Enqueue rejected valid participating transit delivery")
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-ntcp2.sent:
	case <-timer.C:
		_, _, _, sends := ntcp2.counts()
		t.Fatalf("TransitSessionConnector did not dial and flush queued frame (sends=%d)", sends)
	}
	if _, _, _, sends := ntcp2.counts(); sends != 1 {
		t.Fatalf("TransitSessionConnector sends = %d, want 1", sends)
	}
}

type displacingMuxTransport struct {
	*muxTestTransport
	mu              sync.Mutex
	hasSession      bool
	failPrepareOnce bool
	failSendOnce    bool
	prepareCalls    int
	sendAttempts    int
	ensureCalls     int
	deliveredCh     chan struct{}
}

func (m *displacingMuxTransport) HasSession(foundation.Hash) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hasSession
}

func (m *displacingMuxTransport) EnsureSession(context.Context, foundation.Hash) error {
	m.mu.Lock()
	m.ensureCalls++
	m.hasSession = true
	m.mu.Unlock()
	return nil
}

func (m *displacingMuxTransport) PreparedSession(peer foundation.Hash) (dataplane.RouterSessionSender, error) {
	m.mu.Lock()
	m.prepareCalls++
	if m.failPrepareOnce {
		m.failPrepareOnce = false
		m.mu.Unlock()
		return nil, dataplane.RouterErrSessionUnavailable
	}
	has := m.hasSession
	failSend := m.failSendOnce
	if failSend {
		m.failSendOnce = false
	}
	m.mu.Unlock()
	if !has {
		return nil, dataplane.RouterErrSessionUnavailable
	}
	return muxMessageSender(func(ctx context.Context, message foundation.I2NPMessage) error {
		m.mu.Lock()
		m.sendAttempts++
		m.mu.Unlock()
		if failSend {
			return dataplane.RouterErrSessionUnavailable
		}
		err := m.Send(ctx, peer, message)
		if err == nil && m.deliveredCh != nil {
			select {
			case m.deliveredCh <- struct{}{}:
			default:
			}
		}
		return err
	}), nil
}

func (m *displacingMuxTransport) DropSession(foundation.Hash) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasSession {
		return false
	}
	m.hasSession = false
	return true
}

// Property under attack: pre-delivery RouterErrSessionUnavailable caused by
// crossed-dial session displacement between PrepareSession and sender.Send, or
// between session lookup/establishment and prepareTransportSession, must recover
// onto the surviving session instead of surfacing ErrSessionUnavailable.
func TestTransportMuxRecoversFromPreDeliverySessionDisplacement(t *testing.T) {
	t.Run("send_reborrows_on_displaced_sender", func(t *testing.T) {
		database, peer := muxTestPeer(t, true, false)
		ntcp2 := &displacingMuxTransport{
			muxTestTransport: new(muxTestTransport),
			hasSession:       true,
			failSendOnce:     true,
		}
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2})
		if err != nil {
			t.Fatal(err)
		}
		if err := mux.Send(t.Context(), peer, foundation.I2NPMessage{}); err != nil {
			t.Fatalf("mux.Send after pre-delivery displacement = %v, want nil", err)
		}
		_, _, _, sends := ntcp2.counts()
		ntcp2.mu.Lock()
		attempts := ntcp2.sendAttempts
		prepares := ntcp2.prepareCalls
		ntcp2.mu.Unlock()
		if sends != 1 || attempts != 2 || prepares != 2 {
			t.Fatalf("counts = (delivered=%d, attempts=%d, prepares=%d), want (1, 2, 2)", sends, attempts, prepares)
		}
	})

	t.Run("prepare_session_retries_existing_session_displacement", func(t *testing.T) {
		database, peer := muxTestPeer(t, true, false)
		ntcp2 := &displacingMuxTransport{
			muxTestTransport: new(muxTestTransport),
			hasSession:       true,
			failPrepareOnce:  true,
		}
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2})
		if err != nil {
			t.Fatal(err)
		}
		sender, err := mux.PrepareSession(t.Context(), peer)
		if err != nil {
			t.Fatalf("PrepareSession(existing displaced) = %v, want nil", err)
		}
		if err := sender.Send(t.Context(), foundation.I2NPMessage{}); err != nil {
			t.Fatalf("sender.Send = %v, want nil", err)
		}
	})

	t.Run("prepare_session_retries_single_transport_post_dial_displacement", func(t *testing.T) {
		database, peer := muxTestPeer(t, true, false)
		ntcp2 := &displacingMuxTransport{
			muxTestTransport: new(muxTestTransport),
			hasSession:       false,
			failPrepareOnce:  true,
		}
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2})
		if err != nil {
			t.Fatal(err)
		}
		sender, err := mux.PrepareSession(t.Context(), peer)
		if err != nil {
			t.Fatalf("PrepareSession(single-transport displaced) = %v, want nil", err)
		}
		if err := sender.Send(t.Context(), foundation.I2NPMessage{}); err != nil {
			t.Fatalf("sender.Send = %v, want nil", err)
		}
	})

	t.Run("prepare_session_retries_coalesced_setup_post_dial_displacement", func(t *testing.T) {
		database, peer := muxTestPeer(t, true, true)
		ntcp2 := &displacingMuxTransport{
			muxTestTransport: new(muxTestTransport),
			hasSession:       false,
			failPrepareOnce:  true,
		}
		ssu2 := &displacingMuxTransport{
			muxTestTransport: new(muxTestTransport),
			hasSession:       false,
			failPrepareOnce:  true,
		}
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2, SSU2: ssu2})
		if err != nil {
			t.Fatal(err)
		}
		mux.random = bytes.NewReader([]byte{0}).Read
		sender, err := mux.PrepareSession(t.Context(), peer)
		if err != nil {
			t.Fatalf("PrepareSession(coalesced displaced) = %v, want nil", err)
		}
		if err := sender.Send(t.Context(), foundation.I2NPMessage{}); err != nil {
			t.Fatalf("sender.Send = %v, want nil", err)
		}
	})

	t.Run("prepare_session_bounds_persistent_unavailable_without_spinning", func(t *testing.T) {
		database, peer := muxTestPeer(t, true, false)
		ntcp2 := &alwaysUnavailableMuxTransport{muxTestTransport: new(muxTestTransport)}
		mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mux.PrepareSession(t.Context(), peer); !errors.Is(err, dataplane.RouterErrSessionUnavailable) {
			t.Fatalf("PrepareSession(persistent unavailable) = %v, want RouterErrSessionUnavailable", err)
		}
		if got := ntcp2.prepareCalls.Load(); got > 2 {
			t.Fatalf("PrepareSession spun %d times on persistent ErrSessionUnavailable, want <= 2", got)
		}
	})
}

type alwaysUnavailableMuxTransport struct {
	*muxTestTransport
	prepareCalls atomic.Int32
}

func (m *alwaysUnavailableMuxTransport) HasSession(foundation.Hash) bool { return true }

func (m *alwaysUnavailableMuxTransport) PreparedSession(foundation.Hash) (dataplane.RouterSessionSender, error) {
	m.prepareCalls.Add(1)
	return nil, dataplane.RouterErrSessionUnavailable
}

func (m *alwaysUnavailableMuxTransport) DropSession(foundation.Hash) bool { return false }

// Property under attack: when TransitSessionConnector flushes a queued batch
// and its borrowed session is displaced before delivery (RouterErrSessionUnavailable),
// it must re-borrow the winning replacement session and deliver the batch instead
// of dropping queued transit frames.
func TestTransitSessionConnectorRecoversFromPreDeliverySessionDisplacement(t *testing.T) {
	database, peer := muxTestPeer(t, true, false)
	deliveredCh := make(chan struct{}, 1)
	ntcp2 := &displacingMuxTransport{
		muxTestTransport: new(muxTestTransport),
		hasSession:       false,
		failSendOnce:     true,
		deliveredCh:      deliveredCh,
	}
	mux, err := NewTransportMux(TransportMuxConfig{Database: database, NTCP2: ntcp2})
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.Start(t.Context(), dataplane.RouterTransportBindings{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	connector := NewTransitSessionConnector(mux, func() uint64 { return 1_000 }, nil, nil)
	t.Cleanup(func() { _ = connector.Close() })

	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: 9, Expiration: 60_000},
		Payload: []byte("transit-displaced"),
	}
	if !connector.Enqueue(peer, msg, dataplane.RouterErrSessionUnavailable) {
		t.Fatal("Enqueue rejected valid transit delivery")
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-deliveredCh:
	case <-timer.C:
		t.Fatal("timed out waiting for transit flush after session displacement")
	}
	_, _, _, sends := ntcp2.counts()
	ntcp2.mu.Lock()
	attempts := ntcp2.sendAttempts
	ntcp2.mu.Unlock()
	if sends != 1 || attempts != 2 {
		t.Fatalf("transit flush after displacement = (delivered=%d, attempts=%d), want (1, 2)", sends, attempts)
	}

	// Non-glare dead peer during flush: when no replacement session exists,
	// sendTransitMessage must abort the entire coalesced batch immediately and
	// enter cooldown without launching a second outbound dial cascade.
	deadPeerDB, deadPeer := muxTestPeer(t, true, false)
	firstDialStarted := make(chan struct{}, 1)
	releaseFirstDial := make(chan struct{})
	firstSendDone := make(chan struct{}, 1)
	deadTransport := &deadAfterFirstSessionTransport{
		muxTestTransport: new(muxTestTransport),
		firstDialStarted: firstDialStarted,
		releaseFirstDial: releaseFirstDial,
		firstSendDone:    firstSendDone,
	}
	deadMux, err := NewTransportMux(TransportMuxConfig{Database: deadPeerDB, NTCP2: deadTransport})
	if err != nil {
		t.Fatal(err)
	}
	if err := deadMux.Start(t.Context(), dataplane.RouterTransportBindings{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = deadMux.Close() })
	deadConn := NewTransitSessionConnector(deadMux, func() uint64 { return 2_000 }, nil, nil)
	t.Cleanup(func() { _ = deadConn.Close() })

	// Enqueue first message and wait until worker pauses inside EnsureSession #1,
	// then enqueue messages 1..3 so all 4 deterministically coalesce into one batch.
	firstDeadMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: 100, Expiration: 60_000},
		Payload: []byte("drop-on-dead-peer"),
	}
	if !deadConn.Enqueue(deadPeer, firstDeadMsg, dataplane.RouterErrSessionUnavailable) {
		t.Fatal("Enqueue(0) rejected valid transit message")
	}
	deadTimer := time.NewTimer(3 * time.Second)
	defer deadTimer.Stop()
	select {
	case <-firstDialStarted:
	case <-deadTimer.C:
		t.Fatal("timed out waiting for initial transit EnsureSession")
	}
	for idx := 1; idx < 4; idx++ {
		deadMsg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: uint32(100 + idx), Expiration: 60_000},
			Payload: []byte("drop-on-dead-peer"),
		}
		if !deadConn.Enqueue(deadPeer, deadMsg, dataplane.RouterErrSessionUnavailable) {
			t.Fatalf("Enqueue(%d) rejected valid transit message while dial paused", idx)
		}
	}
	close(releaseFirstDial)
	select {
	case <-firstSendDone:
	case <-deadTimer.C:
		t.Fatal("timed out waiting for displaced transit send")
	}
	// Close waits for connectAndFlush to finish aborting batch[1:] and recording cooldown.
	if err := deadConn.Close(); err != nil {
		t.Fatalf("deadConn.Close: %v", err)
	}
	if got := deadTransport.ensureCalls.Load(); got != 1 {
		t.Fatalf("dead peer ensureCalls = %d, want 1 (borrowReplacementSession must not launch a second dial)", got)
	}
	if got := deadTransport.sendAttempts.Load(); got != 1 {
		t.Fatalf("dead peer sendAttempts = %d, want 1 (aborted remaining 3 batch messages immediately)", got)
	}
}

type deadAfterFirstSessionTransport struct {
	*muxTestTransport
	ensureCalls      atomic.Int32
	sendAttempts     atomic.Int32
	firstDialStarted chan struct{}
	releaseFirstDial chan struct{}
	firstSendDone    chan struct{}
}

func (m *deadAfterFirstSessionTransport) HasSession(foundation.Hash) bool {
	return m.ensureCalls.Load() == 1 && m.sendAttempts.Load() == 0
}

var errTestPeerUnreachable = errors.New("peer unreachable")

func (m *deadAfterFirstSessionTransport) EnsureSession(context.Context, foundation.Hash) error {
	if m.ensureCalls.Add(1) == 1 {
		select {
		case m.firstDialStarted <- struct{}{}:
		default:
		}
		<-m.releaseFirstDial
		return nil
	}
	return errTestPeerUnreachable
}

func (m *deadAfterFirstSessionTransport) PreparedSession(foundation.Hash) (dataplane.RouterSessionSender, error) {
	if !m.HasSession(foundation.Hash{}) {
		return nil, dataplane.RouterErrSessionUnavailable
	}
	return muxMessageSender(func(context.Context, foundation.I2NPMessage) error {
		m.sendAttempts.Add(1)
		select {
		case m.firstSendDone <- struct{}{}:
		default:
		}
		return dataplane.RouterErrSessionUnavailable
	}), nil
}

func (m *deadAfterFirstSessionTransport) DropSession(foundation.Hash) bool { return false }

func TestTransportMuxFallbackStaggerForPair(t *testing.T) {
	vquic := new(muxTestTransport)
	vtls := new(muxTestTransport)
	ntcp2 := new(muxTestTransport)
	ssu2 := new(muxTestTransport)
	mux, err := NewTransportMux(TransportMuxConfig{
		Database: controlplanenetdb.NewDatabase(foundation.Hash{}, 8),
		VQUIC:    vquic,
		VTLS:     vtls,
		NTCP2:    ntcp2,
		SSU2:     ssu2,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Unknown peer falls back to public WAN stagger (2s), except public
	// (VQUIC, VTLS) which uses randomized 1.0s-1.4s jitter.
	peer := foundation.Hash{9}
	mux.random = bytes.NewReader([]byte{0x00, 0x00, 0x01, 0x90}).Read // 0 and 400
	if got := mux.fallbackStaggerForPair(peer, vquic, vtls); got != time.Second {
		t.Fatalf("public (VQUIC, VTLS) min stagger = %v, want %v", got, time.Second)
	}
	if got := mux.fallbackStaggerForPair(peer, vquic, vtls); got != 1400*time.Millisecond {
		t.Fatalf("public (VQUIC, VTLS) max stagger = %v, want %v", got, 1400*time.Millisecond)
	}
	// When random fails, fallback is 1.2s midpoint.
	if got := mux.fallbackStaggerForPair(peer, vquic, vtls); got != 1200*time.Millisecond {
		t.Fatalf("public (VQUIC, VTLS) fallback stagger = %v, want %v", got, 1200*time.Millisecond)
	}
	// Non-Veil public pairs remain strictly at 2s.
	if got := mux.fallbackStaggerForPair(peer, ssu2, ntcp2); got != transportPublicFallbackStagger {
		t.Fatalf("public (SSU2, NTCP2) stagger = %v, want %v", got, transportPublicFallbackStagger)
	}
	if got := mux.fallbackStaggerForPair(peer, ntcp2, ssu2); got != transportPublicFallbackStagger {
		t.Fatalf("public (NTCP2, SSU2) stagger = %v, want %v", got, transportPublicFallbackStagger)
	}
	if got := mux.fallbackStaggerForPair(peer, vtls, vquic); got != transportPublicFallbackStagger {
		t.Fatalf("public (VTLS, VQUIC) stagger = %v, want %v", got, transportPublicFallbackStagger)
	}
}

type muxInspectRoamingTransport struct {
	muxTestTransport
	snaps          map[foundation.Hash]dataplane.RouterPeerSessionSnapshot
	resetCalls     int
	roamResetCalls int
}

func (m *muxInspectRoamingTransport) InspectPeerSession(peer foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool) {
	s, ok := m.snaps[peer]
	return s, ok
}

func (m *muxInspectRoamingTransport) ResetSessions() int {
	m.resetCalls++
	return 1
}

func (m *muxInspectRoamingTransport) ResetSessionsForNetworkChange() int {
	m.roamResetCalls++
	return 2
}

type muxInspectResetOnlyTransport struct {
	muxTestTransport
	snaps      map[foundation.Hash]dataplane.RouterPeerSessionSnapshot
	resetCalls int
}

func (m *muxInspectResetOnlyTransport) InspectPeerSession(peer foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool) {
	s, ok := m.snaps[peer]
	return s, ok
}

func (m *muxInspectResetOnlyTransport) ResetSessions() int {
	m.resetCalls++
	return 1
}

func TestTransportMuxInspectPeerSessionAndRoamingReset(t *testing.T) {
	peerA := foundation.Hash{1}
	peerB := foundation.Hash{2}
	vquic := &muxInspectRoamingTransport{
		snaps: map[foundation.Hash]dataplane.RouterPeerSessionSnapshot{
			peerA: {Transport: dataplane.RouterTransportVQUIC, DatagramCapable: true, PadSmallPackets: true},
		},
	}
	vtls := &muxInspectRoamingTransport{
		snaps: map[foundation.Hash]dataplane.RouterPeerSessionSnapshot{
			peerA: {Transport: dataplane.RouterTransportVTLS},
			peerB: {Transport: dataplane.RouterTransportVTLS},
		},
	}
	ntcp2 := &muxInspectResetOnlyTransport{
		snaps: map[foundation.Hash]dataplane.RouterPeerSessionSnapshot{
			peerB: {Transport: dataplane.RouterTransportNTCP2},
		},
	}
	mux, err := NewTransportMux(TransportMuxConfig{
		Database: controlplanenetdb.NewDatabase(foundation.Hash{}, 8),
		VQUIC:    vquic,
		VTLS:     vtls,
		NTCP2:    ntcp2,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Priority order: VQUIC wins over VTLS for peerA; VTLS wins over NTCP2 for peerB.
	snapA, ok := mux.InspectPeerSession(peerA)
	if !ok || snapA.Transport != dataplane.RouterTransportVQUIC || !snapA.DatagramCapable {
		t.Fatalf("InspectPeerSession(peerA) = (%+v, %t), want VQUIC datagramCapable", snapA, ok)
	}
	snapB, ok := mux.InspectPeerSession(peerB)
	if !ok || snapB.Transport != dataplane.RouterTransportVTLS {
		t.Fatalf("InspectPeerSession(peerB) = (%+v, %t), want VTLS", snapB, ok)
	}
	if _, ok := mux.InspectPeerSession(foundation.Hash{99}); ok {
		t.Fatal("InspectPeerSession(unknown) = true, want false")
	}

	// ResetSessionsForNetworkChange uses roaming reset on VQUIC/VTLS and falls back to ResetSessions on NTCP2.
	if got := mux.ResetSessionsForNetworkChange(); got != 5 {
		t.Fatalf("ResetSessionsForNetworkChange() = %d, want 5", got)
	}
	if vquic.roamResetCalls != 1 || vquic.resetCalls != 0 || vtls.roamResetCalls != 1 || vtls.resetCalls != 0 || ntcp2.resetCalls != 1 {
		t.Fatalf("roaming reset counts mismatch: vquic=(%d,%d) vtls=(%d,%d) ntcp2=%d",
			vquic.roamResetCalls, vquic.resetCalls, vtls.roamResetCalls, vtls.resetCalls, ntcp2.resetCalls)
	}
	// Full ResetSessions invokes ResetSessions across all managers.
	if got := mux.ResetSessions(); got != 3 {
		t.Fatalf("ResetSessions() = %d, want 3", got)
	}
	if vquic.resetCalls != 1 || vtls.resetCalls != 1 || ntcp2.resetCalls != 2 {
		t.Fatalf("full reset counts mismatch: vquic=%d vtls=%d ntcp2=%d",
			vquic.resetCalls, vtls.resetCalls, ntcp2.resetCalls)
	}
}
