//go:build dst || synctest

package ivnp

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/simnet"
)

// Deterministic router-mesh harness. Every router binds simnet sockets instead
// of kernel UDP/TCP, so the whole fleet (NTCP2 streams, SSU2 datagrams, tunnel
// builds, and NetDB traffic) runs on the ambient clock. Inside a testing/synctest
// bubble that clock is virtual: tests advance through latency, jitter, and
// maintenance timers without wall-clock sleeps.
//
// Create the simNet and every router inside the synctest test function; the
// scheduler goroutine and all channels are then bubble-local.

const (
	simNTCP2Port = 40001
	simSSU2Port  = 40002
)

// Simulation recovery profile: low-latency links make the production health
// knobs (60s probe timeout, 2 consecutive failures) the dominant convergence
// delay, so sim nodes detect a dead circuit on a single 12s probe miss. The
// maintenance interval feeds the RouterInfo refresh cadence; the periodic
// maintenance tick itself is capped at 1s regardless.
const (
	simMaintenanceInterval         = 5 * time.Second
	simHealthProbeTimeout          = 12 * time.Second
	simHealthProbeFailureThreshold = 1
)

// dstLogSink captures DST_LOG output in memory. Writing to stderr from
// inside the synctest bubble is a real syscall: syscall completion timing
// perturbs same-instant goroutine wakeup order, injecting nondeterminism no
// seed can pin. The buffer is flushed to stderr at cleanup, outside the
// simulation timeline.
type dstLogSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *dstLogSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *dstLogSink) flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buf.Len() > 0 {
		_, _ = s.buf.WriteTo(os.Stderr)
	}
}

// simNet hosts a fleet of embedded routers over one simnet.Network.
type simNet struct {
	net   *simnet.Network
	nodes []*simNode
	log   *dstLogSink // non-nil only when DST_LOG is set
}

// simNode couples one sim host to one running embedded router.
type simNode struct {
	name   string
	host   *simnet.Host
	router *Router
}

// Hash returns the router identity hash.
func (n *simNode) Hash() Hash { return n.router.Hash() }

// Addr returns the host's simulated address.
func (n *simNode) Addr() netip.Addr { return n.host.Addr() }

// simNodeConfig selects a node's role in the simulated network.
type simNodeConfig struct {
	Name string
	// Profile selects a network topology preset (empty uses public defaults).
	Profile NetworkProfile
	// NetworkID overrides the simulated network ID (zero selects NetworkIDPublicI2P).
	NetworkID uint32
	// Participation defaults to ParticipationWarm (transit, no floodfill).
	Participation Participation
	// Hops sets exploratory tunnel length; zero selects 1 (or the profile default).
	Hops int
	// TunnelCount sets exploratory tunnels per direction; zero selects 1 (or the profile default).
	TunnelCount int
	// DisableNTCP2 forces all sessions onto SSU2/UDP so UDP-scoped fault
	// models provably engage instead of passing over TCP.
	DisableNTCP2 bool
}

// newSimNet creates an empty simulation. The seed feeds every link's loss,
// jitter, and duplication sampler; equal seeds reproduce equal link behavior.
// If DST_SEED or IVNP_DST_SEED is present in the environment, it overrides seed.
func newSimNet(tb testing.TB, seed uint64) *simNet {
	tb.Helper()
	resolved, err := simnet.SessionEntropySeed(seed)
	if err != nil {
		tb.Fatal(err)
	}
	seed = resolved
	tb.Logf("simulation seed %d (reproduce: DST_SEED=%d)", seed, seed)
	var identitySeed [32]byte
	binary.LittleEndian.PutUint64(identitySeed[:8], seed)
	foundation.SetDeterministicRandomSource(rand.NewChaCha8(identitySeed))
	// Session-level handshake entropy and internal FIPS DRBG calls (including
	// crypto/mlkem encapsulation) otherwise read OS entropy whose outputs and
	// completion timing diverge across replays. Pin both to the simulation seed.
	restoreEntropy := simnet.PinSessionEntropyTest(tb, seed)
	tunnelSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "tunnel"...)))
	explorerSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "explorer"...)))
	muxSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "mux"...)))
	buildSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "build"...)))
	streamSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "stream"...)))
	controlplane.SetDeterministicSeeds(&tunnelSeed, &explorerSeed, &muxSeed, &buildSeed)
	dataplane.SetDeterministicSeeds(&streamSeed)
	n := simnet.NewNetwork(simnet.Config{Seed: seed})
	n.SetHook(func(event simnet.Event) {
		if event.Kind == simnet.EventQueueDrop {
			tb.Logf("simnet queue drop: %s -> %s (%d bytes)", event.From, event.To, event.Bytes)
		}
	})
	s := &simNet{net: n}
	if os.Getenv("DST_LOG") != "" {
		s.log = &dstLogSink{}
	}
	tb.Cleanup(func() {
		for _, node := range s.nodes {
			_ = node.router.Close()
		}
		if err := n.Close(); err != nil {
			tb.Errorf("simnet close: %v", err)
		}
		if s.log != nil {
			s.log.flush()
		}
		foundation.SetDeterministicRandomSource(nil)
		controlplane.SetDeterministicSeeds(nil, nil, nil, nil)
		dataplane.SetDeterministicSeeds(nil)
		restoreEntropy()
	})
	return s
}

// AddRouter constructs and starts one embedded router bound to a new host.
// Construction happens inside the caller's clock domain, so call it inside the
// synctest test function.
func (s *simNet) AddRouter(tb testing.TB, cfg simNodeConfig) *simNode {
	tb.Helper()
	host := s.net.Host(cfg.Name)
	if host == nil {
		tb.Fatal("simnet prefix exhausted")
	}
	hops := cmp.Or(cfg.Hops, 1)
	count := cmp.Or(cfg.TunnelCount, 1)
	pool := TunnelPoolConfig{
		Inbound:     TunnelDirectionConfig{Hops: hops, Count: count},
		Outbound:    TunnelDirectionConfig{Hops: hops, Count: count},
		RenewBefore: 10 * time.Second,
	}
	ntcp2 := netip.AddrPortFrom(host.Addr(), simNTCP2Port)
	ssu2 := netip.AddrPortFrom(host.Addr(), simSSU2Port)
	transport := func(bind netip.AddrPort) TransportConfig {
		return TransportConfig{Enabled: true, Bind: bind, Advertised: bind, MaxSessions: 64, IdleTimeout: 10 * time.Minute}
	}
	var opts []NetworkOption
	if cfg.Profile != "" {
		opts = append(opts, WithNetworkProfile(cfg.Profile))
		if cfg.Participation != 0 {
			opts = append(opts, WithParticipation(cfg.Participation))
		}
		if cfg.Hops != 0 || cfg.TunnelCount != 0 {
			opts = append(opts, WithExploratoryPool(pool))
		}
	} else {
		opts = append(opts,
			WithParticipation(cfg.Participation),
			WithExploratoryPool(pool),
		)
	}
	opts = append(opts, WithTransportSSU2(transport(ssu2)))
	if !cfg.DisableNTCP2 {
		opts = append(opts, WithTransportNTCP2(transport(ntcp2)))
	}
	netID := cmp.Or(cfg.NetworkID, NetworkIDPublicI2P)
	routerCfg := NewRouterConfig(NewNetwork(networkNativeName, netID, opts...))
	routerCfg.Logger = slog.New(slog.DiscardHandler)
	if s.log != nil {
		routerCfg.Logger = slog.New(slog.NewTextHandler(s.log, &slog.HandlerOptions{Level: slog.LevelDebug})).With("node", cfg.Name)
	}
	specs, def, err := networkSpecs(routerCfg)
	if err != nil {
		tb.Fatal(err)
	}
	runtime := &simSocketRuntime{host: host}
	for i := range specs {
		specs[i].Options.SocketRuntime = runtime
		specs[i].Operating.Tunnel.MaintenanceInterval = simMaintenanceInterval
		specs[i].Operating.Tunnel.ProbeTimeout = simHealthProbeTimeout
		specs[i].Operating.Tunnel.ProbeFailureThreshold = simHealthProbeFailureThreshold
	}
	router, err := newRouter(tb.Context(), routerCfg, specs, def)
	if err != nil {
		tb.Fatal(err)
	}
	node := &simNode{name: cfg.Name, host: host, router: router}
	s.nodes = append(s.nodes, node)
	return node
}

// ExchangeRouterInfos installs every node's signed RouterInfo into every other
// node's NetDB, modeling static-membership bootstrap of a dedicated network.
func (s *simNet) ExchangeRouterInfos(tb testing.TB) {
	tb.Helper()
	ctx := tb.Context()
	for _, from := range s.nodes {
		wire, err := from.router.ExportLocalRouterInfo("")
		if err != nil {
			tb.Fatalf("export RouterInfo from %q: %v", from.name, err)
		}
		if len(wire) == 0 {
			tb.Fatalf("empty RouterInfo from %q", from.name)
		}
		for _, to := range s.nodes {
			if to == from {
				continue
			}
			if _, err := to.router.ImportRouterInfo(ctx, "", wire); err != nil {
				tb.Fatalf("import %q RouterInfo into %q: %v", from.name, to.name, err)
			}
		}
	}
}

// Link configures both directions between two nodes.
func (s *simNet) Link(a, b *simNode, cfg simnet.LinkConfig) {
	s.net.SetBidirectional(a.Addr(), b.Addr(), cfg)
}

// Mesh links every node pair with the same bidirectional profile.
func (s *simNet) Mesh(cfg simnet.LinkConfig) {
	for i, a := range s.nodes {
		for _, b := range s.nodes[i+1:] {
			s.Link(a, b, cfg)
		}
	}
}

// WaitReady blocks until every node reports ready or the timeout elapses on
// the ambient clock; inside a bubble the wait advances fake time.
func (s *simNet) WaitReady(tb testing.TB, timeout time.Duration) {
	tb.Helper()
	ctx, cancel := context.WithTimeout(tb.Context(), timeout)
	defer cancel()
	if err := s.waitReady(ctx); err != nil {
		tb.Fatal(err)
	}
}

func (s *simNet) waitReady(ctx context.Context) error {
	for _, node := range s.nodes {
		if err := node.router.WaitReady(ctx); err != nil {
			return fmt.Errorf("%s WaitReady: %w", node.name, err)
		}
	}
	return nil
}

// CrashNode simulates an abrupt, unannounced process termination (e.g. SIGKILL,
// power loss): all links to and from the node are immediately severed without
// sending TCP FIN/RST or SSU2 teardown packets. Surviving peers observe silent
// unresponsiveness until their retransmission or probe deadlines expire.
func (s *simNet) CrashNode(tb testing.TB, node *simNode) {
	tb.Helper()
	for _, other := range s.nodes {
		if other != node {
			s.net.Blackhole(node.Addr(), other.Addr())
			s.net.Blackhole(other.Addr(), node.Addr())
		}
	}
	_ = node.router.Close()
}

// Stats returns network-level counters.
func (s *simNet) Stats() simnet.Stats { return s.net.Stats() }

// simSocketRuntime adapts one sim host to the dataplane socket contract, so
// real NTCP2 and SSU2 managers run over virtual sockets.
type simSocketRuntime struct {
	host *simnet.Host
}

var _ dataplane.RouterSocketRuntime = (*simSocketRuntime)(nil)
var _ dataplane.RouterOutboundUDPSocketRuntime = (*simSocketRuntime)(nil)
var _ dataplane.RouterUDPSocket = (*simnet.UDPConn)(nil)
var _ net.Listener = (*simnet.TCPListener)(nil)
var _ net.Conn = (*simnet.TCPConn)(nil)

func (s *simSocketRuntime) ListenStream(_ context.Context, endpoint dataplane.RouterEndpoint) (net.Listener, error) {
	addr, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return nil, err
	}
	return s.host.ListenTCP(addr)
}

func (s *simSocketRuntime) DialStream(ctx context.Context, endpoint dataplane.RouterEndpoint) (net.Conn, error) {
	addr, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return nil, err
	}
	return s.host.DialTCP(ctx, addr)
}

func (s *simSocketRuntime) ListenUDP(_ context.Context, endpoint dataplane.RouterEndpoint) (dataplane.RouterUDPSocket, error) {
	addr, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return nil, err
	}
	return s.host.ListenUDP(addr)
}

func (s *simSocketRuntime) OpenOutboundUDP(_ context.Context, _ dataplane.RouterConnectedUDPSocketConfig) (dataplane.RouterUDPSocket, error) {
	return newSimOutboundUDPSocket(s.host), nil
}

type simOutboundDatagram struct {
	from netip.AddrPort
	data []byte
}

// simOutboundUDPSocket models ConnectedUDPSocket over simnet: each remote peer
// gets its own ephemeral simnet.UDPConn (so EIM NAT observes distinct ports per
// peer), unsolicited third-party packets are filtered, LocalAddr reports port 0
// (matching ConnectedUDPSocket so Router.ListenAddrs excludes it), and
// DropAllPeers tears down all per-peer sockets on ResetSessions.
type simOutboundUDPSocket struct {
	host   *simnet.Host
	rx     chan simOutboundDatagram
	closed chan struct{}
	wg     sync.WaitGroup

	mu sync.Mutex
	// +checklocks:mu
	deadline chan struct{}
	// +checklocks:mu
	peers map[netip.AddrPort]*simnet.UDPConn
	// +checklocks:mu
	readDeadline time.Time
	// +checklocks:mu
	isClosed bool
}

var _ dataplane.RouterUDPSocket = (*simOutboundUDPSocket)(nil)

func newSimOutboundUDPSocket(host *simnet.Host) *simOutboundUDPSocket {
	return &simOutboundUDPSocket{
		host:     host,
		rx:       make(chan simOutboundDatagram, 256),
		closed:   make(chan struct{}),
		deadline: make(chan struct{}),
		peers:    make(map[netip.AddrPort]*simnet.UDPConn),
	}
}

func (s *simOutboundUDPSocket) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
}

func (s *simOutboundUDPSocket) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	close(s.deadline)
	s.deadline = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *simOutboundUDPSocket) SetWriteDeadline(time.Time) error { return nil }

func (s *simOutboundUDPSocket) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

func (s *simOutboundUDPSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	return s.ReadFromUDP(b)
}

func (s *simOutboundUDPSocket) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, ap, err := s.ReadFromUDPAddrPort(b)
	if err != nil {
		return n, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (s *simOutboundUDPSocket) ReadMsgUDPAddrPort(b, _ []byte) (int, int, int, netip.AddrPort, error) {
	n, ap, err := s.ReadFromUDPAddrPort(b)
	return n, 0, 0, ap, err
}

func (s *simOutboundUDPSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return 0, simnet.ErrNoRoute
	}
	return s.WriteToUDPAddrPort(b, udpAddr.AddrPort())
}

func (s *simOutboundUDPSocket) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if addr == nil {
		return 0, simnet.ErrNoRoute
	}
	return s.WriteToUDPAddrPort(b, addr.AddrPort())
}

func (s *simOutboundUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if !addr.IsValid() {
		return 0, simnet.ErrNoRoute
	}
	norm := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	s.mu.Lock()
	if s.isClosed {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	conn := s.peers[norm]
	if conn == nil {
		var err error
		conn, err = s.host.ListenUDP(netip.AddrPortFrom(s.host.Addr(), 0))
		if err != nil {
			s.mu.Unlock()
			return 0, err
		}
		s.peers[norm] = conn
		s.wg.Add(1)
		go s.readPeerLoop(conn, norm)
	}
	s.mu.Unlock()
	return conn.WriteToUDPAddrPort(b, norm)
}

func (s *simOutboundUDPSocket) readPeerLoop(conn *simnet.UDPConn, expected netip.AddrPort) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != expected {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case s.rx <- simOutboundDatagram{from: expected, data: pkt}:
		case <-s.closed:
			return
		default:
		}
	}
}

func (s *simOutboundUDPSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		select {
		case pkt := <-s.rx:
			return copy(b, pkt.data), pkt.from, nil
		default:
		}
		s.mu.Lock()
		closed := s.isClosed
		dl := s.readDeadline
		wake := s.deadline
		s.mu.Unlock()
		if closed {
			return 0, netip.AddrPort{}, net.ErrClosed
		}
		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}
		select {
		case pkt := <-s.rx:
			if timer != nil {
				timer.Stop()
			}
			return copy(b, pkt.data), pkt.from, nil
		case <-s.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		}
	}
}

func (s *simOutboundUDPSocket) DropAllPeers() {
	s.mu.Lock()
	conns := make([]*simnet.UDPConn, 0, len(s.peers))
	for k, c := range s.peers {
		conns = append(conns, c)
		delete(s.peers, k)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *simOutboundUDPSocket) Close() error {
	s.mu.Lock()
	if s.isClosed {
		s.mu.Unlock()
		return nil
	}
	s.isClosed = true
	conns := make([]*simnet.UDPConn, 0, len(s.peers))
	for k, c := range s.peers {
		conns = append(conns, c)
		delete(s.peers, k)
	}
	close(s.closed)
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	return nil
}
