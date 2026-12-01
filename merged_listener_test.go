package ivnp

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/node"
)

// mockNetListener returns connections from a channel and errors on demand.
var (
	errMockListenerFailed = errors.New("listener failed")
	errMockConnClosed     = errors.New("closed")
	errMockSubClose       = errors.New("sub-listener close failed")
)

type mockNetListener struct {
	conns    chan net.Conn
	fail     chan struct{}
	once     sync.Once
	onClose  func()
	closeErr error
	addr     net.Addr
}

func (m *mockNetListener) Accept() (net.Conn, error) {
	select {
	case conn := <-m.conns:
		return conn, nil
	case <-m.fail:
		return nil, errMockListenerFailed
	}
}

func (m *mockNetListener) Close() error {
	m.once.Do(func() {
		close(m.fail)
		if m.onClose != nil {
			m.onClose()
		}
	})
	return m.closeErr
}

func (m *mockNetListener) Addr() net.Addr {
	if m.addr != nil {
		return m.addr
	}
	return mockAddr{}
}

type mockAddr struct{}

func (mockAddr) Network() string { return "ivnp" }
func (mockAddr) String() string  { return "test:0" }

// TestMergedListenerSurvivesSubListenerFailure verifies that one failed
// sub-listener does not terminate the merged listener while healthy
// sub-listeners still serve, and that the terminal error surfaces only after
// the last sub-listener retires.
func TestMergedListenerSurvivesSubListenerFailure(t *testing.T) {
	failListener := &mockNetListener{conns: make(chan net.Conn), fail: make(chan struct{})}
	healthyListener := &mockNetListener{conns: make(chan net.Conn), fail: make(chan struct{})}

	owner := &Destination{}
	subs := []*streamListener{
		{Listener: failListener, owner: owner, addr: Addr{}},
		{Listener: healthyListener, owner: owner, addr: Addr{}},
	}
	merged := newMergedListener(owner, subs)
	defer merged.Close()

	// Fail the first sub-listener; the healthy one must keep the merged
	// listener serving.
	failListener.Close()

	// The merged listener must NOT surface the failed sub's error while a
	// healthy sub is still active: Accept blocks instead of failing.
	select {
	case r, ok := <-merged.ch:
		if ok && r.err != nil {
			t.Fatalf("merged Accept returned error %v while healthy sub remains", r.err)
		}
		if ok && r.conn != nil {
			t.Fatalf("unexpected connection: %v", r.conn)
		}
	case <-time.After(50 * time.Millisecond):
		// Good: still blocked waiting for the healthy sub.
	}

	// Now retire the healthy sub too; the terminal error must surface.
	healthyListener.Close()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case r, ok := <-merged.ch:
			if !ok {
				t.Fatal("channel closed without terminal error")
			}
			if r.err == nil {
				continue
			}
			return
		case <-deadline:
			t.Fatal("terminal error never surfaced after all subs retired")
		}
	}
}

// TestMergedListenerCloseDrainsBufferedConnections verifies Close does not
// leak accepted connections that were buffered in the channel.
func TestMergedListenerCloseDrainsBufferedConnections(t *testing.T) {
	fail := make(chan struct{})
	l := &mockNetListener{conns: make(chan net.Conn, 1), fail: fail}
	// Leave the listener open so its feed stays active.
	owner := &Destination{}
	sub := &streamListener{Listener: l, owner: owner, addr: Addr{}}
	merged := newMergedListener(owner, []*streamListener{sub})

	// Simulate one accepted connection sitting in the channel when Close runs.
	conn := &mockNetConn{closed: make(chan struct{})}
	l.conns <- conn
	// Wait until feed forwards the connection into merged.ch before closing.
	for len(merged.ch) == 0 {
		runtime.Gosched()
	}

	if err := merged.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-conn.closed:
		// Good: the buffered connection was closed.
	case <-time.After(time.Second):
		t.Fatal("Close did not drain the buffered accepted connection")
	}

	// Idempotent: a second Close returns nil.
	if err := merged.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// mockNetConn is a minimal net.Conn whose Close is observable.
type mockNetConn struct {
	closed     chan struct{}
	once       sync.Once
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (m *mockNetConn) Read(b []byte) (int, error)  { return 0, errMockConnClosed }
func (m *mockNetConn) Write(b []byte) (int, error) { return 0, errMockConnClosed }
func (m *mockNetConn) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}
func (m *mockNetConn) LocalAddr() net.Addr {
	if m.localAddr != nil {
		return m.localAddr
	}
	return mockAddr{}
}
func (m *mockNetConn) RemoteAddr() net.Addr {
	if m.remoteAddr != nil {
		return m.remoteAddr
	}
	return mockAddr{}
}
func (m *mockNetConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockNetConn) SetWriteDeadline(t time.Time) error { return nil }

// TestMergedListenerCloseUnblocksFeedOnFullChannel verifies Close does not
// deadlock when feed is blocked sending onto a full channel (taking case <-l.done)
// and that repeated Close calls return the cached close error.
func TestMergedListenerCloseUnblocksFeedOnFullChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var localHash, remoteHash Hash
		localHash[0] = 0x11
		remoteHash[0] = 0x22

		blockedConn := &mockNetConn{
			closed:     make(chan struct{}),
			localAddr:  Addr{Hash: localHash, Port: 1000},
			remoteAddr: Addr{Hash: remoteHash, Port: 2999},
		}
		l := &mockNetListener{
			conns:    make(chan net.Conn, 32),
			fail:     make(chan struct{}),
			closeErr: errMockSubClose,
			// Waiting on blockedConn.closed while l.ch is still full forces feed to
			// exit via case <-l.done (before Close drains l.ch).
			onClose: func() { <-blockedConn.closed },
		}
		owner := &Destination{
			ctx:       context.Background(),
			resources: make(map[io.Closer]struct{}),
		}
		sub := &streamListener{Listener: l, owner: owner, addr: Addr{Hash: localHash, Port: 1000}}
		merged := newMergedListener(owner, []*streamListener{sub})

		bufferedCount := cap(merged.ch)
		buffered := make([]*mockNetConn, bufferedCount)
		for i := range bufferedCount {
			c := &mockNetConn{
				closed:     make(chan struct{}),
				localAddr:  Addr{Hash: localHash, Port: 1000},
				remoteAddr: Addr{Hash: remoteHash, Port: uint16(2000 + i)},
			}
			buffered[i] = c
			l.conns <- c
		}
		l.conns <- blockedConn
		// Wait until feed has filled merged.ch and is durably blocked in select
		// waiting to send blockedConn.
		synctest.Wait()

		firstErr := merged.Close()
		if !errors.Is(firstErr, errMockSubClose) {
			t.Fatalf("first Close() err = %v, want %v", firstErr, errMockSubClose)
		}
		secondErr := merged.Close()
		if !errors.Is(secondErr, errMockSubClose) {
			t.Fatalf("second Close() err = %v, want cached %v", secondErr, errMockSubClose)
		}
		for i, c := range buffered {
			select {
			case <-c.closed:
			default:
				t.Fatalf("buffered conn[%d] was not closed", i)
			}
		}
		select {
		case <-blockedConn.closed:
		default:
			t.Fatal("blocked-in-feed conn was not closed")
		}
	})
}

type stubStreamEndpoint struct {
	destination.DestinationEndpoint
	listenFn func(ctx context.Context, addr string) (net.Listener, error)
	dialFn   func(ctx context.Context, addr string, localPort uint16) (net.Conn, error)
}

func (s *stubStreamEndpoint) ListenStream(ctx context.Context, addr string) (net.Listener, error) {
	return s.listenFn(ctx, addr)
}

func (s *stubStreamEndpoint) DialStream(ctx context.Context, addr string, localPort uint16) (net.Conn, error) {
	return s.dialFn(ctx, addr, localPort)
}

func (s *stubStreamEndpoint) Close() error { return nil }

func TestListenEphemeralPortSharedAcrossSubListeners(t *testing.T) {
	var localHash Hash
	localHash[0] = 0x42
	var receivedAddrs []string
	makeEndpoint := func(ephemeralPort uint16) *stubStreamEndpoint {
		return &stubStreamEndpoint{
			listenFn: func(_ context.Context, addr string) (net.Listener, error) {
				receivedAddrs = append(receivedAddrs, addr)
				parsed, err := ParseAddr(addr)
				if err != nil {
					return nil, err
				}
				if parsed.Port == 0 {
					parsed.Port = ephemeralPort
				}
				return &mockNetListener{
					conns: make(chan net.Conn),
					fail:  make(chan struct{}),
					addr:  parsed,
				}, nil
			},
		}
	}
	epA := makeEndpoint(41234)
	epB := makeEndpoint(55555)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &Destination{
		endpoints: map[string]destination.DestinationEndpoint{"netA": epA, "netB": epB},
		nets:      []string{"netA", "netB"},
		hash:      localHash,
		ctx:       ctx,
		cancel:    cancel,
		resources: make(map[io.Closer]struct{}),
	}

	ln, err := d.ListenContext(t.Context(), "", ":0")
	if err != nil {
		t.Fatalf("ListenContext(:0): %v", err)
	}
	defer func() { _ = ln.Close() }()

	if len(receivedAddrs) != 2 {
		t.Fatalf("sub-listener count = %d, want 2", len(receivedAddrs))
	}
	wantSecond := Addr{Hash: localHash, Port: 41234}.String()
	if receivedAddrs[1] != wantSecond {
		t.Fatalf("second sub-listener bind addr = %q, want %q", receivedAddrs[1], wantSecond)
	}
	if got := ln.Addr().String(); got != wantSecond {
		t.Fatalf("merged listener Addr() = %q, want %q", got, wantSecond)
	}
}

func TestDestinationBuildDialTasksSequentialOrder(t *testing.T) {
	dom := &node.DomainEndpoint{}
	epA := &stubStreamEndpoint{}
	epB := &stubStreamEndpoint{}
	epC := &stubStreamEndpoint{}
	d := &Destination{
		endpoints: map[string]destination.DestinationEndpoint{"netA": epA, "netB": epB, "netC": epC},
		nets:      []string{"netA", "netC", "netB"},
		netDomain: map[string]*node.DomainEndpoint{"netA": dom, "netB": dom},
	}

	tasks, err := d.buildDialTasks(DialPolicy{Strategy: DialSequential})
	if err != nil {
		t.Fatalf("buildDialTasks(non-adjacent sequential): %v", err)
	}
	if len(tasks) != 3 || tasks[0].name != "netA" || tasks[1].name != "netC" || tasks[2].name != "netB" {
		t.Fatalf("non-adjacent sequential tasks = %+v, want [netA netC netB]", tasks)
	}

	adjTasks, err := d.buildDialTasks(DialPolicy{Strategy: DialSequential, Networks: []string{"netA", "netB", "netC"}})
	if err != nil {
		t.Fatalf("buildDialTasks(adjacent sequential): %v", err)
	}
	if len(adjTasks) != 2 || len(adjTasks[0].legs) != 2 || adjTasks[1].name != "netC" {
		t.Fatalf("adjacent sequential tasks = %+v, want [domain(netA,netB) netC]", adjTasks)
	}
}

func TestDialScheduledTasksTracksDrainInOwnerOperations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var localHash, remoteHash Hash
		localHash[0] = 1
		remoteHash[0] = 2

		releaseLoser := make(chan struct{})
		loserClosed := make(chan struct{})
		var closeReturned atomic.Bool

		epFast := &stubStreamEndpoint{
			dialFn: func(context.Context, string, uint16) (net.Conn, error) {
				return &mockNetConn{
					closed:     make(chan struct{}),
					localAddr:  Addr{Hash: localHash, Port: 1000},
					remoteAddr: Addr{Hash: remoteHash, Port: 80},
				}, nil
			},
		}
		epSlow := &stubStreamEndpoint{
			dialFn: func(ctx context.Context, _ string, _ uint16) (net.Conn, error) {
				<-ctx.Done()
				<-releaseLoser
				return &mockNetConn{
					closed:     loserClosed,
					localAddr:  Addr{Hash: localHash, Port: 1001},
					remoteAddr: Addr{Hash: remoteHash, Port: 80},
				}, nil
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		owner := &Router{children: make(map[*Destination]struct{})}
		d := &Destination{
			endpoints: map[string]destination.DestinationEndpoint{"fast": epFast, "slow": epSlow},
			nets:      []string{"fast", "slow"},
			owner:     owner,
			ctx:       ctx,
			cancel:    cancel,
			hash:      localHash,
			dialPolicy: DialPolicy{
				Strategy: DialParallel,
			},
			resources: make(map[io.Closer]struct{}),
		}

		conn, err := d.DialStream(context.Background(), Addr{Hash: remoteHash, Port: 80}.String())
		if err != nil {
			t.Fatalf("DialStream: %v", err)
		}
		_ = conn.Close()

		doneClose := make(chan error, 1)
		go func() {
			doneClose <- d.Close()
			closeReturned.Store(true)
		}()
		synctest.Wait()
		if closeReturned.Load() {
			t.Fatal("Destination.Close returned before drainDialResults finished")
		}

		close(releaseLoser)
		synctest.Wait()
		if err := <-doneClose; err != nil {
			t.Fatalf("Destination.Close: %v", err)
		}
		select {
		case <-loserClosed:
		default:
			t.Fatal("losing dial connection was not closed by drainDialResults")
		}
	})
}
