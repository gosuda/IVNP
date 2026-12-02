package router

import (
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

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	controlplanereseed "gosuda.org/ivnp/controlplane/internal/reseed"
	controlplanetunnel "gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/stream"
)

var _ stream.StreamNetwork = (*Router)(nil)

var errUnexpectedSocketDial = errors.New("unexpected dial")
var errPriorityUnavailable = errors.New("priority server unavailable")

type eventLog struct {
	mu sync.Mutex
	// +checklocks:mu
	events []string
}

func (l *eventLog) add(event string) {
	l.mu.Lock()
	l.events = append(l.events, event)
	l.mu.Unlock()
}

func (l *eventLog) index(event string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, current := range l.events {
		if current == event {
			return i
		}
	}
	return -1
}

type fakeListener struct {
	log    *eventLog
	closed atomic.Bool
}

func (l *fakeListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *fakeListener) Close() error {
	l.closed.Store(true)
	if l.log != nil {
		l.log.add("listener-close")
	}
	return nil
}
func (l *fakeListener) Addr() net.Addr { return fakeAddr("ntcp2") }

type fakePacketConn struct {
	log    *eventLog
	closed atomic.Bool
}

var _ dataplane.RouterUDPSocket = (*fakePacketConn)(nil)

func (p *fakePacketConn) ReadFrom([]byte) (int, net.Addr, error)    { return 0, nil, net.ErrClosed }
func (p *fakePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (p *fakePacketConn) ReadFromUDP([]byte) (int, *net.UDPAddr, error) {
	return 0, nil, net.ErrClosed
}
func (p *fakePacketConn) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	return len(b), nil
}
func (p *fakePacketConn) ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, net.ErrClosed
}
func (p *fakePacketConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	return len(b), nil
}
func (p *fakePacketConn) ReadMsgUDPAddrPort(_, _ []byte) (int, int, int, netip.AddrPort, error) {
	return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
}
func (p *fakePacketConn) Close() error {
	p.closed.Store(true)
	if p.log != nil {
		p.log.add("packet-close")
	}
	return nil
}
func (p *fakePacketConn) LocalAddr() net.Addr              { return fakeAddr("ssu2") }
func (p *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (p *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (p *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

type fakeAddr string

func (a fakeAddr) Network() string { return string(a) }
func (a fakeAddr) String() string  { return string(a) }

type fakeSockets struct {
	log       *eventLog
	packetErr error
}

func (s *fakeSockets) ListenStream(context.Context, dataplane.RouterEndpoint) (net.Listener, error) {
	s.log.add("listen-stream")
	return &fakeListener{log: s.log}, nil
}
func (s *fakeSockets) DialStream(context.Context, dataplane.RouterEndpoint) (net.Conn, error) {
	return nil, errUnexpectedSocketDial
}
func (s *fakeSockets) ListenUDP(context.Context, dataplane.RouterEndpoint) (dataplane.RouterUDPSocket, error) {
	s.log.add("listen-packet")
	if s.packetErr != nil {
		return nil, s.packetErr
	}
	return &fakePacketConn{log: s.log}, nil
}

type fakeLocalInfo struct{ log *eventLog }

func (l *fakeLocalInfo) Hash() foundation.Hash { return foundation.Hash{} }
func (l *fakeLocalInfo) Snapshot() foundation.NetworkDatabaseRouterInfo {
	return foundation.NetworkDatabaseRouterInfo{}
}
func (l *fakeLocalInfo) ReplaceAddresses([]PublishedAddress) error {
	l.log.add("replace-addresses")
	return nil
}
func (l *fakeLocalInfo) SetReachability(Reachability)  {}
func (l *fakeLocalInfo) Publish(context.Context) error { l.log.add("publish"); return nil }

type fakeAddresses struct{ log *eventLog }

func (a *fakeAddresses) Addresses(context.Context) ([]PublishedAddress, error) {
	a.log.add("addresses")
	return []PublishedAddress{{Transport: "NTCP2"}}, nil
}

type fakeTransport struct {
	log         *eventLog
	wait        chan struct{}
	waitRelease <-chan struct{}
	onClose     func()
	closeOnce   sync.Once
	waitErr     error
	startErr    error
	bindings    dataplane.RouterTransportBindings
}

func newFakeTransport(log *eventLog) *fakeTransport {
	return &fakeTransport{log: log, wait: make(chan struct{})}
}

func (t *fakeTransport) Start(_ context.Context, bindings dataplane.RouterTransportBindings) error {
	t.bindings = bindings
	t.log.add("transport-start")
	return t.startErr
}
func (t *fakeTransport) Close() error {
	t.log.add("transport-close")
	if t.onClose != nil {
		t.onClose()
	}
	t.closeOnce.Do(func() { close(t.wait) })
	return nil
}
func (t *fakeTransport) complete(err error) {
	t.waitErr = err
	t.closeOnce.Do(func() { close(t.wait) })
}
func (t *fakeTransport) Wait() error {
	<-t.wait
	if t.waitRelease != nil {
		<-t.waitRelease
	}
	t.log.add("transport-wait")
	return t.waitErr
}
func (t *fakeTransport) Send(context.Context, foundation.Hash, foundation.I2NPMessage) error {
	return nil
}
func (t *fakeTransport) Status() dataplane.RouterTransportStatus {
	return dataplane.RouterTransportStatus{}
}

type fakeStreamBackend struct {
	dialContext   context.Context
	dialAddress   string
	listenContext context.Context
	listenAddress string
	conn          net.Conn
	listener      net.Listener
}

func (b *fakeStreamBackend) DialI2P(ctx context.Context, address string) (net.Conn, error) {
	b.dialContext = ctx
	b.dialAddress = address
	return b.conn, nil
}

func (b *fakeStreamBackend) ListenI2P(ctx context.Context, address string) (net.Listener, error) {
	b.listenContext = ctx
	b.listenAddress = address
	return b.listener, nil
}

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

type fakeReseed struct {
	log       *eventLog
	called    chan struct{}
	release   <-chan struct{}
	completed chan struct{}
	err       error
	fn        func(context.Context, []string, *controlplanenetdb.Database, uint64) (controlplanereseed.ReseedResult, error)

	mu sync.Mutex
	// +checklocks:mu
	context context.Context
	// +checklocks:mu
	endpoints []string
	// +checklocks:mu
	database *controlplanenetdb.Database
	// +checklocks:mu
	seenAt uint64
	// +checklocks:mu
	calls int
}

func (r *fakeReseed) FetchAny(ctx context.Context, endpoints []string, database *controlplanenetdb.Database, seenAt uint64) (controlplanereseed.ReseedResult, error) {
	if r.completed != nil {
		defer close(r.completed)
	}
	r.mu.Lock()
	r.context = ctx
	r.endpoints = endpoints
	r.database = database
	r.seenAt = seenAt
	r.calls++
	r.mu.Unlock()
	if r.log != nil {
		r.log.add("reseed")
	}
	if r.called != nil {
		r.called <- struct{}{}
	}
	if r.fn != nil {
		return r.fn(ctx, endpoints, database, seenAt)
	}
	if r.release != nil {
		select {
		case <-r.release:
		case <-ctx.Done():
			return controlplanereseed.ReseedResult{}, ctx.Err()
		}
	}
	return controlplanereseed.ReseedResult{}, r.err
}

func (r *fakeReseed) call() (context.Context, []string, *controlplanenetdb.Database, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.context, r.endpoints, r.database, r.seenAt
}

func (r *fakeReseed) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func newRuntimeForTest(t *testing.T, sockets dataplane.RouterSocketRuntime, transport dataplane.RouterTransportManager, log *eventLog) *Router {
	t.Helper()
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 1)
	router, err := New(Config{
		NTCP2: dataplane.RouterEndpoint{Network: "tcp", Address: "127.0.0.1:0"},
		SSU2:  dataplane.RouterEndpoint{Network: "udp", Address: "127.0.0.1:0"},
	}, Dependencies{
		Database: database, LocalInfo: &fakeLocalInfo{log: log}, Transport: transport,
		Sockets: sockets, Addresses: &fakeAddresses{log: log}, Clock: dataplane.RouterWallClock{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return router
}

func newRuntimeWithStreamBackendForTest(t *testing.T, backend StreamBackend) *Router {
	t.Helper()
	log := new(eventLog)
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 1)
	router, err := New(Config{}, Dependencies{
		Database: database, LocalInfo: &fakeLocalInfo{log: log}, Transport: newFakeTransport(log),
		Sockets: &fakeSockets{log: log}, Addresses: &fakeAddresses{log: log}, Clock: dataplane.RouterWallClock{},
		StreamBackend: backend,
	})
	if err != nil {
		t.Fatal(err)
	}
	return router
}

func newReseedRuntimeForTest(t *testing.T, cfg Config, log *eventLog, reseed ReseedRunner, clock dataplane.RouterClock) (*Router, *controlplanenetdb.Database, *fakeTransport) {
	t.Helper()
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 1)
	transport := newFakeTransport(log)
	router, err := New(cfg, Dependencies{
		Database: database, LocalInfo: &fakeLocalInfo{log: log}, Transport: transport,
		Sockets: &fakeSockets{log: log}, Addresses: &fakeAddresses{log: log},
		Reseed: reseed, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return router, database, transport
}

func TestRouterStreamForwardingLifecycle(t *testing.T) {
	if _, err := newRuntimeWithStreamBackendForTest(t, nil).DialI2P(context.Background(), "destination.i2p"); !errors.Is(err, ErrStreamUnavailable) {
		t.Fatalf("DialI2P() without backend error = %v, want ErrStreamUnavailable", err)
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	log := new(eventLog)
	listener := &fakeListener{log: log}
	backend := &fakeStreamBackend{conn: client, listener: listener}
	router := newRuntimeWithStreamBackendForTest(t, backend)

	if _, err := router.ListenI2P(context.Background(), "service.i2p"); !errors.Is(err, ErrStreamUnavailable) {
		t.Fatalf("ListenI2P() before Start error = %v, want ErrStreamUnavailable", err)
	}
	if err := router.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), "test", "value")
	if conn, err := router.DialI2P(ctx, "destination.i2p"); err != nil || conn != client {
		t.Fatalf("DialI2P() = (%v, %v), want (%v, nil)", conn, err, client)
	}
	if backend.dialContext != ctx || backend.dialAddress != "destination.i2p" {
		t.Fatalf("DialI2P() delegated (%v, %q), want (%v, %q)", backend.dialContext, backend.dialAddress, ctx, "destination.i2p")
	}
	if got, err := router.ListenI2P(ctx, "service.i2p"); err != nil || got != listener {
		t.Fatalf("ListenI2P() = (%v, %v), want (%v, nil)", got, err, listener)
	}
	if backend.listenContext != ctx || backend.listenAddress != "service.i2p" {
		t.Fatalf("ListenI2P() delegated (%v, %q), want (%v, %q)", backend.listenContext, backend.listenAddress, ctx, "service.i2p")
	}
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := router.DialI2P(context.Background(), "destination.i2p"); !errors.Is(err, ErrStreamUnavailable) {
		t.Fatalf("DialI2P() after Close error = %v, want ErrStreamUnavailable", err)
	}
	if _, err := router.ListenI2P(context.Background(), "service.i2p"); !errors.Is(err, ErrStreamUnavailable) {
		t.Fatalf("ListenI2P() after Close error = %v, want ErrStreamUnavailable", err)
	}
}

func TestRouterClosesSocketsBeforeTransportAndWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := new(eventLog)
		transportClosed := make(chan bool, 1)
		releaseWait := make(chan struct{})
		transport := newFakeTransport(log)
		transport.waitRelease = releaseWait
		transport.onClose = func() {
			listener, _ := transport.bindings.NTCP2.(*fakeListener)
			transportClosed <- listener != nil && listener.closed.Load()
		}
		router := newRuntimeForTest(t, &fakeSockets{log: log}, transport, log)
		if err := router.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !router.Running() || transport.bindings.NTCP2 == nil || transport.bindings.SSU2 == nil {
			t.Fatal("router did not publish running transport bindings")
		}

		closeDone := make(chan error, 1)
		go func() { closeDone <- router.Close() }()
		synctest.Wait()

		select {
		case listenerClosedFirst := <-transportClosed:
			if !listenerClosedFirst {
				t.Fatal("transport closed before bound listener socket was closed")
			}
		default:
			t.Fatal("Close did not close transport")
		}
		select {
		case err := <-closeDone:
			t.Fatalf("Close returned %v before Transport.Wait completed", err)
		default:
		}

		close(releaseWait)
		if err := <-closeDone; err != nil {
			t.Fatal(err)
		}
		if state := router.Status().State; state != StateStopped {
			t.Fatalf("state after Close = %v", state)
		}
		if err := router.Close(); err != nil {
			t.Fatalf("second Close = %v", err)
		}
	})
}

func TestRouterRollsBackSocketOnStartupFailure(t *testing.T) {
	log := new(eventLog)
	want := errors.New("packet bind failed")
	router := newRuntimeForTest(t, &fakeSockets{log: log, packetErr: want}, newFakeTransport(log), log)
	if err := router.Start(context.Background()); !errors.Is(err, want) {
		t.Fatalf("Start = %v", err)
	}
	if err := router.Wait(); !errors.Is(err, want) {
		t.Fatalf("Wait = %v", err)
	}
	if log.index("listener-close") < 0 {
		t.Fatalf("listener was not rolled back: %#v", log.events)
	}
	if state := router.Status().State; state != StateStopped {
		t.Fatalf("state after rollback = %v", state)
	}
	if err := router.Start(context.Background()); !errors.Is(err, dataplane.RouterErrStarted) {
		t.Fatalf("second Start = %v", err)
	}
}

func TestRouterDoesNotCloseUnstartedTransport(t *testing.T) {
	log := new(eventLog)
	want := errors.New("transport start failed")
	transport := newFakeTransport(log)
	transport.startErr = want
	router := newRuntimeForTest(t, &fakeSockets{log: log}, transport, log)
	if err := router.Start(context.Background()); !errors.Is(err, want) {
		t.Fatalf("Start = %v, want %v", err, want)
	}
	if err := router.Wait(); !errors.Is(err, want) {
		t.Fatalf("Wait = %v, want %v", err, want)
	}
	if log.index("transport-close") >= 0 {
		t.Fatalf("unstarted transport was closed: %#v", log.events)
	}
}

func TestRouterParentCancellationClosesResources(t *testing.T) {
	log := new(eventLog)
	transport := newFakeTransport(log)
	router := newRuntimeForTest(t, &fakeSockets{log: log}, transport, log)
	ctx, cancel := context.WithCancel(context.Background())
	if err := router.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := router.Wait(); err != nil {
		t.Fatalf("Wait after parent cancellation = %v", err)
	}
	if state := router.Status().State; state != StateStopped {
		t.Fatalf("state after parent cancellation = %v", state)
	}
	if log.index("listener-close") < 0 || log.index("transport-close") < 0 {
		t.Fatalf("cancellation did not close runtime resources: %#v", log.events)
	}
}

func TestRouterMarksUnexpectedTransportExitFailed(t *testing.T) {
	log := new(eventLog)
	transport := newFakeTransport(log)
	router := newRuntimeForTest(t, &fakeSockets{log: log}, transport, log)
	if err := router.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	transport.complete(errors.New("transport failed"))
	if err := router.Wait(); !errors.Is(err, transport.waitErr) {
		t.Fatalf("Wait = %v", err)
	}
	if state := router.Status().State; state != StateFailed {
		t.Fatalf("state after transport failure = %v", state)
	}
	if log.index("listener-close") < 0 {
		t.Fatalf("fatal shutdown did not close sockets: %#v", log.events)
	}
}

func TestRouterOptionalReseedDoesNotBlockStartup(t *testing.T) {
	log := new(eventLog)
	release := make(chan struct{})
	reseedErr := errors.New("reseed unavailable")
	reseed := &fakeReseed{
		log: log, called: make(chan struct{}, 1), release: release,
		completed: make(chan struct{}), err: reseedErr,
	}
	router, _, _ := newReseedRuntimeForTest(t, Config{
		ReseedEndpoints: []string{"https://reseed.example/i2p"},
	}, log, reseed, fixedClock{now: time.Unix(1, 0)})
	outcomes := make(chan error, 1)
	router.deps.ReseedOutcome = func(err error) { outcomes <- err }
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan error, 1)
	go func() { started <- router.Start(parent) }()
	select {
	case <-reseed.called:
	case <-time.After(time.Second):
		t.Fatal("optional reseed was not invoked")
	}
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("Start = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Start blocked on optional reseed")
	}
	if log.index("transport-start") < 0 || log.index("transport-start") > log.index("reseed") {
		t.Fatalf("reseed started before transport: %#v", log.events)
	}

	close(release)
	select {
	case <-reseed.completed:
	case <-time.After(time.Second):
		t.Fatal("optional reseed did not complete")
	}
	select {
	case err := <-outcomes:
		if !errors.Is(err, reseedErr) {
			t.Fatalf("reseed outcome = %v, want %v", err, reseedErr)
		}
	case <-time.After(time.Second):
		t.Fatal("optional reseed outcome was not reported")
	}
	if err := router.Status().Error; err != nil {
		t.Fatalf("Status().Error = %v, want nil", err)
	}
	if !router.Running() {
		t.Fatal("optional reseed failure stopped the router")
	}
	cancel()
	if err := router.Wait(); err != nil {
		t.Fatalf("Wait after cancellation = %v, want nil", err)
	}
	if err := router.Close(); err != nil {
		t.Fatalf("Close after cancellation = %v, want nil", err)
	}
}

func TestRouterMaintenanceReseedCoalescesAndBacksOff(t *testing.T) {
	log := new(eventLog)
	release := make(chan struct{})
	reseed := &fakeReseed{
		log: log, called: make(chan struct{}, 1), release: release,
		completed: make(chan struct{}), err: errors.New("reseed unavailable"),
	}
	router, _, _ := newReseedRuntimeForTest(t, Config{
		ReseedEndpoints: []string{"https://reseed.example/i2p"},
	}, log, reseed, fixedClock{now: time.Unix(1, 0)})
	if err := router.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reseed.called:
	case <-time.After(time.Second):
		t.Fatal("startup reseed was not invoked")
	}
	router.MaintainReseed(router.Context())
	if calls := reseed.callCount(); calls != 1 {
		t.Fatalf("concurrent maintenance reseed calls = %d, want 1", calls)
	}
	close(release)
	select {
	case <-reseed.completed:
	case <-time.After(time.Second):
		t.Fatal("startup reseed did not complete")
	}
	router.MaintainReseed(router.Context())
	if calls := reseed.callCount(); calls != 1 {
		t.Fatalf("backed-off maintenance reseed calls = %d, want 1", calls)
	}
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestRouterReseedsWithFiftyTransportStaleRetainedPeers(t *testing.T) {
	now := time.UnixMilli(1_700_000_000_000)
	log := new(eventLog)
	reseed := &fakeReseed{log: log, called: make(chan struct{}, 1), completed: make(chan struct{})}
	runtime, _, _ := newReseedRuntimeForTest(t, Config{
		ReseedEndpoints: []string{"https://reseed.example/i2p"},
	}, log, reseed, fixedClock{now: now})
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 64)
	runtime.deps.Database = database

	published := uint64(now.UnixMilli()) - controlplanenetdb.RouterInfoMaxAgeMillis - 1
	for range reseedBootstrapMinimum {
		local, err := foundation.GenerateLocalRouterAddress()
		if err != nil {
			t.Fatal(err)
		}
		identity, _, err := foundation.ParseIdentity(local.RouterIdentity)
		if err != nil {
			t.Fatal(err)
		}
		database.Routers().StoreVerified(foundation.NetworkDatabaseRouterInfo{Identity: identity, Published: published}, false, uint64(now.UnixMilli()))
	}
	if got := database.Routers().Len(); got != reseedBootstrapMinimum {
		t.Fatalf("retained peers = %d, want %d", got, reseedBootstrapMinimum)
	}

	done := runtime.startReseed(context.Background())
	if done == nil {
		t.Fatal("transport-stale retained peers suppressed reseed")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reseed did not complete")
	}
	if calls := reseed.callCount(); calls != 1 {
		t.Fatalf("reseed calls = %d, want 1", calls)
	}
}

func TestRouterRequiredReseedFailureRollsBackStartup(t *testing.T) {
	log := new(eventLog)
	reseedErr := errors.New("required reseed failed")
	reseed := &fakeReseed{
		log: log, called: make(chan struct{}, 1), completed: make(chan struct{}), err: reseedErr,
	}
	router, _, _ := newReseedRuntimeForTest(t, Config{
		ReseedEndpoints: []string{"https://reseed.example/i2p"},
		RequireReseed:   true,
	}, log, reseed, fixedClock{now: time.Unix(1, 0)})
	outcomes := make(chan error, 1)
	router.deps.ReseedOutcome = func(err error) { outcomes <- err }

	if err := router.Start(context.Background()); !errors.Is(err, reseedErr) {
		t.Fatalf("Start = %v, want %v", err, reseedErr)
	}
	select {
	case err := <-outcomes:
		if !errors.Is(err, reseedErr) {
			t.Fatalf("reseed outcome = %v, want %v", err, reseedErr)
		}
	case <-time.After(time.Second):
		t.Fatal("required reseed outcome was not reported")
	}
	if err := router.Wait(); !errors.Is(err, reseedErr) {
		t.Fatalf("Wait = %v, want %v", err, reseedErr)
	}
	if router.Running() || router.Status().State != StateStopped {
		t.Fatalf("state after required reseed failure = %v", router.Status().State)
	}
	if log.index("transport-start") < 0 || log.index("transport-start") > log.index("reseed") || log.index("transport-close") < 0 {
		t.Fatalf("required reseed failure did not roll back transport: %#v", log.events)
	}
}

func TestRouterReseedPropagatesRuntimeDependencies(t *testing.T) {
	log := new(eventLog)
	now := time.Unix(1_700_000_000, 987_000_000).UTC()
	endpoints := []string{"https://one.example/i2p", "https://two.example/i2p"}
	reseed := &fakeReseed{log: log, called: make(chan struct{}, 1), completed: make(chan struct{})}
	router, database, _ := newReseedRuntimeForTest(t, Config{
		ReseedEndpoints: endpoints,
		RequireReseed:   true,
	}, log, reseed, fixedClock{now: now})

	outcomes := make(chan error, 1)
	router.deps.ReseedOutcome = func(err error) { outcomes <- err }
	if err := router.Start(context.WithValue(context.Background(), "key", "value")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-outcomes:
		if err != nil {
			t.Fatalf("reseed outcome = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("successful reseed outcome was not reported")
	}
	ctx, gotEndpoints, gotDatabase, seenAt := reseed.call()
	if ctx != router.Context() {
		t.Fatal("reseed did not receive the router context")
	}
	if len(gotEndpoints) != len(endpoints) {
		t.Fatalf("reseed endpoints = %q, want %q", gotEndpoints, endpoints)
	}
	for i := range endpoints {
		if gotEndpoints[i] != endpoints[i] {
			t.Fatalf("reseed endpoint %d = %q, want %q", i, gotEndpoints[i], endpoints[i])
		}
	}
	if &gotEndpoints[0] != &endpoints[0] {
		t.Fatal("reseed endpoints were copied")
	}
	if gotDatabase != database {
		t.Fatalf("reseed database = %p, want %p", gotDatabase, database)
	}
	if want := uint64(now.UnixMilli()); seenAt != want {
		t.Fatalf("reseed timestamp = %d, want %d", seenAt, want)
	}
	if log.index("transport-start") < 0 || log.index("transport-start") > log.index("reseed") {
		t.Fatalf("reseed started before transport: %#v", log.events)
	}
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRouterPriorityReseedSuccessSkipsSubsequentReseeds(t *testing.T) {
	log := new(eventLog)
	priorityURLs := []string{"https://hotseed.gosuda.org/i2pseeds.su3?netid=2"}
	fallbackURLs := []string{"https://fallback.example/i2pseeds.su3?netid=2"}

	var calls [][]string
	var mu sync.Mutex
	reseed := &fakeReseed{
		log: log,
		fn: func(ctx context.Context, endpoints []string, db *controlplanenetdb.Database, seenAt uint64) (controlplanereseed.ReseedResult, error) {
			mu.Lock()
			calls = append(calls, append([]string(nil), endpoints...))
			mu.Unlock()
			return controlplanereseed.ReseedResult{Admitted: 10}, nil
		},
	}
	router, _, _ := newReseedRuntimeForTest(t, Config{
		PriorityReseedEndpoints: priorityURLs,
		ReseedEndpoints:         fallbackURLs,
		RequireReseed:           true,
	}, log, reseed, fixedClock{now: time.Unix(1, 0)})

	outcomes := make(chan error, 1)
	router.deps.ReseedOutcome = func(err error) { outcomes <- err }
	if err := router.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer router.Close()

	select {
	case err := <-outcomes:
		if err != nil {
			t.Fatalf("reseed outcome = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("successful priority reseed outcome was not reported")
	}

	mu.Lock()
	gotCalls := calls
	mu.Unlock()

	if len(gotCalls) != 1 {
		t.Fatalf("expected 1 reseed call, got %d: %#v", len(gotCalls), gotCalls)
	}
	if len(gotCalls[0]) != 1 || gotCalls[0][0] != priorityURLs[0] {
		t.Fatalf("first reseed call = %v, want %v", gotCalls[0], priorityURLs)
	}
}

func TestRouterPriorityReseedFailureFallsBackToSubsequentEndpoints(t *testing.T) {
	log := new(eventLog)
	priorityURLs := []string{"https://hotseed.gosuda.org/i2pseeds.su3?netid=2"}
	fallbackURLs := []string{"https://fallback.example/i2pseeds.su3?netid=2"}

	var calls [][]string
	var mu sync.Mutex
	reseed := &fakeReseed{
		log: log,
		fn: func(ctx context.Context, endpoints []string, db *controlplanenetdb.Database, seenAt uint64) (controlplanereseed.ReseedResult, error) {
			mu.Lock()
			calls = append(calls, append([]string(nil), endpoints...))
			mu.Unlock()
			if endpoints[0] == priorityURLs[0] {
				return controlplanereseed.ReseedResult{}, errPriorityUnavailable
			}
			return controlplanereseed.ReseedResult{Admitted: 25}, nil
		},
	}
	router, _, _ := newReseedRuntimeForTest(t, Config{
		PriorityReseedEndpoints: priorityURLs,
		PriorityReseedTimeout:   50 * time.Millisecond,
		ReseedEndpoints:         fallbackURLs,
		RequireReseed:           true,
	}, log, reseed, fixedClock{now: time.Unix(1, 0)})

	outcomes := make(chan error, 1)
	router.deps.ReseedOutcome = func(err error) { outcomes <- err }
	if err := router.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer router.Close()

	select {
	case err := <-outcomes:
		if err != nil {
			t.Fatalf("reseed outcome = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("successful fallback reseed outcome was not reported")
	}

	mu.Lock()
	gotCalls := calls
	mu.Unlock()

	if len(gotCalls) != 2 {
		t.Fatalf("expected 2 reseed calls, got %d: %#v", len(gotCalls), gotCalls)
	}
	if gotCalls[0][0] != priorityURLs[0] {
		t.Fatalf("first call = %v, want %v", gotCalls[0], priorityURLs)
	}
	if gotCalls[1][0] != fallbackURLs[0] {
		t.Fatalf("second call = %v, want %v", gotCalls[1], fallbackURLs)
	}
}

func TestRouterControlWorkDoesNotBlockTransportDataAndJoinsOnClose(t *testing.T) {
	log := new(eventLog)
	transport := newFakeTransport(log)
	started := make(chan dataplane.RouterI2NPSource, 1)
	stopped := make(chan struct{})
	delivered := make(chan uint32, 1)
	service := dataplane.RouterNewService(dataplane.RouterSinks{TunnelData: func(message foundation.I2NPMessage) error {
		delivered <- message.Header.ID
		return nil
	}})
	router, err := New(Config{}, Dependencies{
		Database: controlplanenetdb.NewDatabase(foundation.Hash{}, 1), Service: service,
		LocalInfo: &fakeLocalInfo{log: log}, Transport: transport,
		Sockets: &fakeSockets{log: log}, Addresses: &fakeAddresses{log: log}, Clock: dataplane.RouterWallClock{},
		ControlSinks: ControlSinks{TunnelBuild: func(ctx context.Context, source dataplane.RouterI2NPSource, _ foundation.I2NPBuildRecords, _ foundation.I2NPMessage) error {
			started <- source
			<-ctx.Done()
			close(stopped)
			return ctx.Err()
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := router.Close(); err != nil {
			t.Error(err)
		}
	})
	if err = router.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{7}
	build := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: 1, Expiration: 1_000},
		Payload: append([]byte{1}, make([]byte, foundation.I2NPShortBuildRecordLen)...),
	}
	if err = transport.bindings.HandleI2NPContext(t.Context(), peer, build, 1_000, false); err != nil {
		t.Fatal(err)
	}
	select {
	case source := <-started:
		if source != (dataplane.RouterI2NPSource{Peer: peer, Direct: true}) {
			t.Fatalf("control source = %#v", source)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("control handler did not start")
	}
	payload := make([]byte, foundation.I2NPTunnelDataMessageLen)
	payload[3] = 1
	data := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 2, Expiration: 1_000}, Payload: payload}
	if err = transport.bindings.HandleI2NPContext(t.Context(), peer, data, 1_000, false); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-delivered:
		if id != 2 {
			t.Fatalf("delivered data ID = %d", id)
		}
	default:
		t.Fatal("data delivery waited for blocked control handler")
	}
	if err = router.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("router shutdown returned before control handler exited")
	}
	if err = router.Wait(); err != nil {
		t.Fatal(err)
	}
}

type closingRequestHandler struct {
	started chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (h *closingRequestHandler) HandleDatabaseSearchReply(context.Context, foundation.I2NPDatabaseSearchReplyMessage) {
	close(h.started)
	<-h.closed
}

func (*closingRequestHandler) ExpectsDatabaseStore(foundation.I2NPDatabaseStoreMessage) bool {
	return false
}
func (*closingRequestHandler) HandleDatabaseStore(context.Context, foundation.I2NPDatabaseStoreMessage) {
}
func (h *closingRequestHandler) Close() error {
	h.once.Do(func() { close(h.closed) })
	return nil
}

func TestRouterCancelsRequestOwnerBeforeJoiningControlIngress(t *testing.T) {
	log := new(eventLog)
	transport := newFakeTransport(log)
	requests := &closingRequestHandler{started: make(chan struct{}), closed: make(chan struct{})}
	router, err := New(Config{}, Dependencies{
		Database: controlplanenetdb.NewDatabase(foundation.Hash{}, 1), LocalInfo: &fakeLocalInfo{log: log},
		Transport: transport, Sockets: &fakeSockets{log: log}, Addresses: &fakeAddresses{log: log},
		Clock: dataplane.RouterWallClock{}, RequestHandler: requests,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := requests.Close(); err != nil {
			t.Error(err)
		}
		if err := router.Close(); err != nil {
			t.Error(err)
		}
	})
	if err = router.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 1, Expiration: 1_000}, Payload: make([]byte, 65)}
	if err = transport.bindings.HandleI2NP(message, 1_000, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-requests.started:
	case <-time.After(5 * time.Second):
		t.Fatal("request continuation did not start")
	}
	closed := make(chan error, 1)
	go func() { closed <- router.Close() }()
	select {
	case err = <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("control join waited for an uncanceled request owner")
	}
}

func TestRouterPreservesEstablishedTunnelSender(t *testing.T) {
	const now = uint64(1_000)
	unavailable := errors.New("established tunnel transport unavailable")
	wire := &controlPlaneTunnelSender{handle: func(context.Context, foundation.I2NPMessage) error { return unavailable }}
	tunnels := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: wire, Now: func() uint64 { return now }})
	token, err := tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, FirstHop: foundation.Hash{7}, NextTunnelID: 2, ExpiresAt: now + 1_000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnels.RemoveCircuit(token) })
	log := new(eventLog)
	router, err := New(Config{}, Dependencies{
		Database: controlplanenetdb.NewDatabase(foundation.Hash{}, 1), LocalInfo: &fakeLocalInfo{log: log},
		Transport: newFakeTransport(log), Sockets: &fakeSockets{log: log}, Addresses: &fakeAddresses{log: log},
		Clock: dataplane.RouterWallClock{}, Tunnels: tunnels,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := router.Close(); err != nil {
			t.Error(err)
		}
	})
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 3, Expiration: now}, Payload: make([]byte, 12)}
	if err = tunnels.HandleGateway(1, message); !errors.Is(err, unavailable) {
		t.Fatalf("configured established sender was replaced: %v", err)
	}
}

type stepClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestRouterMaintenanceReseedBacksOffOnLowPeerSuccessAndDesynchronizes(t *testing.T) {
	clock := &stepClock{now: time.Unix(1_700_000_000, 0)}
	log := new(eventLog)
	reseed := &fakeReseed{
		log: log,
		fn: func(_ context.Context, _ []string, _ *controlplanenetdb.Database, _ uint64) (controlplanereseed.ReseedResult, error) {
			return controlplanereseed.ReseedResult{Admitted: 1}, nil
		},
	}
	rt, _, _ := newReseedRuntimeForTest(t, Config{
		PriorityReseedEndpoints: []string{"https://hotseed.gosuda.org/i2pseeds.su3?netid=105"},
		ReseedEndpoints:         []string{"https://reseed.example/i2p"},
	}, log, reseed, clock)
	rt.deps.Database = controlplanenetdb.NewDatabase(foundation.Hash{1, 2, 3, 4}, 64)

	// Initial startup reseed runs immediately.
	done := rt.MaintainReseed(context.Background())
	if done == nil {
		t.Fatal("initial reseed did not start")
	}
	<-done
	if calls := reseed.callCount(); calls != 1 {
		t.Fatalf("initial reseed calls = %d, want 1", calls)
	}

	// Immediate follow-up maintenance ticks (simulating 1s ticker on small netId=105)
	// must NOT re-trigger reseed while inside the prime cooldown window.
	for range 10 {
		clock.Advance(time.Second)
		if d := rt.MaintainReseed(context.Background()); d != nil {
			t.Fatal("maintenance reseed fired during low-peer prime cooldown")
		}
	}
	if calls := reseed.callCount(); calls != 1 {
		t.Fatalf("cooldown reseed calls = %d, want 1", calls)
	}

	// Stepping past each cooldown walks the escalating prime ladder up to the ~30m cap.
	var prevDelay time.Duration
	for step := range len(reseedLowPeerCooldowns) {
		rt.reseedMu.Lock()
		nextAt := rt.reseedNext
		delay := rt.reseedBackoff
		rt.reseedMu.Unlock()
		if delay < reseedLowPeerCooldowns[step] {
			t.Fatalf("step %d delay = %v, want >= %v", step, delay, reseedLowPeerCooldowns[step])
		}
		if step > 0 && delay <= prevDelay {
			t.Fatalf("step %d delay %v did not escalate above %v", step, delay, prevDelay)
		}
		prevDelay = delay
		clock.Advance(nextAt.Sub(clock.Now()) + time.Second)
		d := rt.MaintainReseed(context.Background())
		if d == nil {
			t.Fatalf("step %d reseed did not run after cooldown elapsed", step)
		}
		<-d
	}

	// Distinct router hashes produce distinct deterministic phase offsets.
	rtA := &Router{deps: Dependencies{Database: controlplanenetdb.NewDatabase(foundation.Hash{0x11, 0x22}, 8)}}
	rtB := &Router{deps: Dependencies{Database: controlplanenetdb.NewDatabase(foundation.Hash{0xaa, 0xbb}, 8)}}
	jitterA := rtA.reseedPhaseJitter(reseedLowPeerCooldowns[len(reseedLowPeerCooldowns)-1], 1)
	jitterB := rtB.reseedPhaseJitter(reseedLowPeerCooldowns[len(reseedLowPeerCooldowns)-1], 1)
	if jitterA == jitterB {
		t.Fatalf("distinct router hashes produced identical phase jitter %v", jitterA)
	}
	if jitterA < 0 || jitterA >= reseedMaxJitterPrime || jitterB < 0 || jitterB >= reseedMaxJitterPrime {
		t.Fatalf("jitter out of bounds: A=%v B=%v max=%v", jitterA, jitterB, reseedMaxJitterPrime)
	}
}

func TestRouterCloseBeforeStartRejectsSubsequentStart(t *testing.T) {
	log := new(eventLog)
	rt := newRuntimeForTest(t, &fakeSockets{log: log}, newFakeTransport(log), log)
	if err := rt.Close(); err != nil {
		t.Fatalf("Close() before Start() = %v", err)
	}
	if err := rt.Start(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start() after Close() = %v, want net.ErrClosed", err)
	}
}

type blockingAddresses struct {
	entered chan struct{}
	once    sync.Once
}

func (a *blockingAddresses) Addresses(ctx context.Context) ([]PublishedAddress, error) {
	a.once.Do(func() { close(a.entered) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRouterCloseInterruptsBlockedStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := new(eventLog)
		addrs := &blockingAddresses{entered: make(chan struct{})}
		rt, err := New(Config{
			NTCP2: dataplane.RouterEndpoint{Network: "tcp", Address: "127.0.0.1:0"},
			SSU2:  dataplane.RouterEndpoint{Network: "udp", Address: "127.0.0.1:0"},
		}, Dependencies{
			Database:  controlplanenetdb.NewDatabase(foundation.Hash{}, 1),
			LocalInfo: &fakeLocalInfo{log: log},
			Transport: newFakeTransport(log),
			Sockets:   &fakeSockets{log: log},
			Addresses: addrs,
			Clock:     dataplane.RouterWallClock{},
		})
		if err != nil {
			t.Fatal(err)
		}

		startErr := make(chan error, 1)
		go func() { startErr <- rt.Start(t.Context()) }()
		<-addrs.entered

		if err := rt.Close(); err != nil {
			t.Fatalf("Close() during blocked Start() = %v", err)
		}
		if err := <-startErr; !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked Start() error = %v, want context.Canceled or net.ErrClosed", err)
		}
	})
}

type blockingTransitSender struct {
	entered chan foundation.Hash
	exited  chan struct{}
	once    sync.Once
}

func (s *blockingTransitSender) Send(ctx context.Context, peer foundation.Hash, _ foundation.I2NPMessage) error {
	s.once.Do(func() { s.entered <- peer })
	<-ctx.Done()
	close(s.exited)
	return ctx.Err()
}

type captureTransitSender struct {
	sent chan foundation.I2NPMessage
}

func (s *captureTransitSender) Send(_ context.Context, _ foundation.Hash, msg foundation.I2NPMessage) error {
	copyMsg := msg
	copyMsg.Payload = append([]byte(nil), msg.Payload...)
	s.sent <- copyMsg
	return nil
}

func TestRouterOffloadsTransitBuildsWithoutBlockingControlQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const now = uint64(1_700_000_000_000)
		localHash := foundation.Hash{1}
		deadNext := foundation.Hash{2}
		sourcePeer := foundation.Hash{3}
		staticKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var staticPub [32]byte
		copy(staticPub[:], staticKey.PublicKey().Bytes())

		// Build one valid 2-hop ShortTunnelBuild where hop 0 is localHash and hop 1 is deadNext.
		creatorCapture := &captureTransitSender{sent: make(chan foundation.I2NPMessage, 1)}
		creatorRuntime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Now: func() uint64 { return now }})
		creatorManager, err := controlplanetunnel.NewBuildManager(controlplanetunnel.BuildManagerConfig{
			Runtime: creatorRuntime, Sender: creatorCapture,
			ReplyKeys:   dataplane.GarlicNewReplyKeyRegistry(8),
			LocalRouter: sourcePeer, Now: func() uint64 { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(creatorManager.ReleaseSensitive)
		nextKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var nextPub [32]byte
		copy(nextPub[:], nextKey.PublicKey().Bytes())
		if _, err = creatorManager.StartOutbound(t.Context(), controlplanetunnel.OutboundBuild{
			CircuitID: 100,
			Hops: []controlplanetunnel.ShortBuildHop{
				{Router: localHash, StaticKey: staticPub, ReceiveTunnelID: 201},
				{Router: deadNext, StaticKey: nextPub, ReceiveTunnelID: 202},
			},
			ReplyRouter: sourcePeer, ReplyTunnelID: 301, ExpiresAt: now + 600_000,
		}); err != nil {
			t.Fatal(err)
		}
		transitMsg := <-creatorCapture.sent

		// Wire Router with a transit BuildManager whose next-hop sender blocks until canceled.
		blockingSender := &blockingTransitSender{
			entered: make(chan foundation.Hash, 1),
			exited:  make(chan struct{}),
		}
		transitRuntime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Now: func() uint64 { return now }})
		transitManager, err := controlplanetunnel.NewBuildManager(controlplanetunnel.BuildManagerConfig{
			Runtime: transitRuntime, Sender: blockingSender,
			ReplyKeys:     dataplane.GarlicNewReplyKeyRegistry(8),
			LocalRouter:   localHash,
			StaticPrivate: staticKey.Bytes(),
			Now:           func() uint64 { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(transitManager.ReleaseSensitive)

		log := new(eventLog)
		transport := newFakeTransport(log)
		statusReceived := make(chan uint32, 1)
		rt, err := New(Config{}, Dependencies{
			Database:     controlplanenetdb.NewDatabase(localHash, 4),
			LocalInfo:    &fakeLocalInfo{log: log},
			Transport:    transport,
			Sockets:      &fakeSockets{log: log},
			Addresses:    &fakeAddresses{log: log},
			Clock:        dataplane.RouterWallClock{},
			BuildManager: transitManager,
			ControlSinks: ControlSinks{
				DeliveryStatus: func(status foundation.I2NPDeliveryStatusMessage) error {
					statusReceived <- status.MessageID
					return nil
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = rt.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := rt.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}()

		// Deliver transit build targeting deadNext; worker blocks in blockingSender.Send.
		if err = transport.bindings.HandleI2NPContext(t.Context(), sourcePeer, transitMsg, now, false); err != nil {
			t.Fatal(err)
		}
		if gotPeer := <-blockingSender.entered; gotPeer != deadNext {
			t.Fatalf("transit forward target = %x, want %x", gotPeer, deadNext)
		}

		// Subsequent control messages MUST still be processed immediately while transit send is blocked.
		statusPayload := make([]byte, 12)
		statusPayload[3] = 42
		statusMsg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 77, Expiration: now + 60_000},
			Payload: statusPayload,
		}
		if err = transport.bindings.HandleI2NP(statusMsg, now, false); err != nil {
			t.Fatal(err)
		}
		if gotID := <-statusReceived; gotID != 42 {
			t.Fatalf("DeliveryStatus ID = %d, want 42", gotID)
		}
		if err = rt.WaitControl(t.Context()); err != nil {
			t.Fatalf("WaitControl blocked on transit build worker: %v", err)
		}

		// Closing Router cancels and joins the blocked transit build worker cleanly.
		if err = rt.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-blockingSender.exited:
		default:
			t.Fatal("Router.Close returned before blocked transit build worker exited")
		}
	})
}
