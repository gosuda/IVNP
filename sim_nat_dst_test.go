//go:build dst || synctest

package ivnp

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/simnet"
	"gosuda.org/ivnp/observability"
)

type natArchetype uint8

const (
	natArchPublicStatic natArchetype = iota
	natArchPortForwardedStatic
	natArchFullCone
	natArchAddrRestrictedCone
	natArchPortRestrictedCone
	natArchDoubleNATEIMCGNAT
	natArchSymmetricEDM
	natArchMultiWAN
	natArchOutboundOnlyVQUIC
	natArchUDPBlocked
	natArchCount
)

func (a natArchetype) String() string {
	switch a {
	case natArchPublicStatic:
		return "PublicStatic"
	case natArchPortForwardedStatic:
		return "PortForwardedStatic"
	case natArchFullCone:
		return "FullCone"
	case natArchAddrRestrictedCone:
		return "AddrRestrictedCone"
	case natArchPortRestrictedCone:
		return "PortRestrictedCone"
	case natArchDoubleNATEIMCGNAT:
		return "DoubleNAT_EIM_CGNAT"
	case natArchSymmetricEDM:
		return "SymmetricEDM"
	case natArchMultiWAN:
		return "MultiWAN"
	case natArchOutboundOnlyVQUIC:
		return "OutboundOnlyVQUIC"
	case natArchUDPBlocked:
		return "UDPBlocked"
	default:
		return "Unknown"
	}
}

func (a natArchetype) expectedNATKind() dataplane.RouterVQUICNATMappingKind {
	switch a {
	case natArchPublicStatic, natArchPortForwardedStatic, natArchFullCone, natArchAddrRestrictedCone, natArchPortRestrictedCone, natArchDoubleNATEIMCGNAT:
		return dataplane.RouterVQUICNATMappingEIM
	case natArchSymmetricEDM, natArchMultiWAN:
		return dataplane.RouterVQUICNATMappingIncompatible
	default:
		return dataplane.RouterVQUICNATMappingUnknown
	}
}

func (a natArchetype) isPublicReachable() bool {
	return a == natArchPublicStatic || a == natArchPortForwardedStatic
}

func (a natArchetype) isEIMPunchable() bool {
	return a == natArchFullCone || a == natArchAddrRestrictedCone || a == natArchPortRestrictedCone || a == natArchDoubleNATEIMCGNAT
}

// expectedPairDirect reports whether (dialer, listener) must converge to a
// direct 0-hop path in Phase 1 (either VQUIC direct/punch or VTLS/VQUIC
// reverse-connect when one side is PublicStatic/PortForwardedStatic).
func expectedPairDirect(dialer, listener natArchetype) bool {
	if dialer.isPublicReachable() || listener.isPublicReachable() {
		return true
	}
	return dialer.isEIMPunchable() && listener.isEIMPunchable()
}

type acceptedTokenConn struct {
	token uint64
	conn  net.Conn
}

type simNATNode struct {
	name      string
	arch      natArchetype
	host      *simnet.Host
	gw        *simnet.NATGateway
	outerGW   *simnet.NATGateway
	wanAddrs  []netip.Addr
	pubPort   uint16 // non-zero for PublicStatic and PortForwardedStatic
	router    *Router
	dest      *Destination
	listener  net.Listener
	acceptCh  chan acceptedTokenConn
	stopAccep chan struct{}
	acceptWG  sync.WaitGroup
}

func (n *simNATNode) ownsWAN(ip netip.Addr) bool {
	return slices.Contains(n.wanAddrs, ip.Unmap())
}

func (n *simNATNode) ownsHost(ip netip.Addr) bool {
	return n.host != nil && ip.Unmap() == n.host.Addr().Unmap()
}

func (n *simNATNode) metrics(tb testing.TB) observability.Snapshot {
	tb.Helper()
	snap, err := n.router.core.MetricsSnapshot(NetworkNameIVNP)
	if err != nil {
		tb.Fatalf("%s metrics: %v", n.name, err)
	}
	return snap
}

type simNATEventRecorder struct {
	mu     sync.Mutex
	events []simnet.Event
}

func (r *simNATEventRecorder) record(ev simnet.Event) {
	if ev.Kind != simnet.EventSent && ev.Kind != simnet.EventDeliver && ev.Kind != simnet.EventNATMap && ev.Kind != simnet.EventNATDrop {
		return
	}
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *simNATEventRecorder) snapshotLen() int {
	r.mu.Lock()
	n := len(r.events)
	r.mu.Unlock()
	return n
}

func (r *simNATEventRecorder) sliceSince(offset int) []simnet.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	if offset >= len(r.events) {
		return nil
	}
	out := make([]simnet.Event, len(r.events)-offset)
	copy(out, r.events[offset:])
	return out
}

type simNATLab struct {
	tb       testing.TB
	net      *simnet.Network
	recorder *simNATEventRecorder
	log      *dstLogSink
	floods   []*simNATNode
	nodes    []*simNATNode
	seed     uint64
}

func newSimNATLab(tb testing.TB, seed uint64, defaultLink simnet.LinkConfig) *simNATLab {
	tb.Helper()
	resolved, err := simnet.SessionEntropySeed(seed)
	if err != nil {
		tb.Fatal(err)
	}
	seed = resolved
	var identitySeed [32]byte
	binary.LittleEndian.PutUint64(identitySeed[:8], seed)
	foundation.SetDeterministicRandomSource(rand.NewChaCha8(identitySeed))
	restoreEntropy := simnet.PinSessionEntropyTest(tb, seed)
	tunnelSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "nat-tunnel"...)))
	explorerSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "nat-explorer"...)))
	muxSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "nat-mux"...)))
	buildSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "nat-build"...)))
	streamSeed := foundation.Hash(sha256.Sum256(append(identitySeed[:], "nat-stream"...)))
	controlplane.SetDeterministicSeeds(&tunnelSeed, &explorerSeed, &muxSeed, &buildSeed)
	dataplane.SetDeterministicSeeds(&streamSeed)

	n := simnet.NewNetwork(simnet.Config{Seed: seed, DefaultLink: defaultLink})
	rec := &simNATEventRecorder{}
	n.SetHook(rec.record)

	lab := &simNATLab{tb: tb, net: n, recorder: rec, seed: seed}
	if os.Getenv("DST_LOG") != "" {
		lab.log = &dstLogSink{}
	}
	tb.Cleanup(func() {
		for _, node := range lab.nodes {
			if node.stopAccep != nil {
				close(node.stopAccep)
			}
			if node.listener != nil {
				_ = node.listener.Close()
			}
			if node.dest != nil {
				_ = node.dest.Close()
			}
			node.acceptWG.Wait()
			if node.router != nil {
				_ = node.router.Close()
			}
		}
		if err := n.Close(); err != nil {
			tb.Errorf("simnet close: %v", err)
		}
		if lab.log != nil {
			lab.log.flush()
		}
		foundation.SetDeterministicRandomSource(nil)
		controlplane.SetDeterministicSeeds(nil, nil, nil, nil)
		dataplane.SetDeterministicSeeds(nil)
		restoreEntropy()
	})
	return lab
}

func (l *simNATLab) addFloodfill(name, wanIP string) *simNATNode {
	return l.addFloodfillWithOptions(name, wanIP, false)
}

func (l *simNATLab) addFloodfillWithOptions(name, wanIP string, disablePeerTestHelper bool) *simNATNode {
	l.tb.Helper()
	ip := netip.MustParseAddr(wanIP)
	host := l.net.HostAt(name, ip)
	if host == nil {
		l.tb.Fatalf("HostAt(%s, %s) failed", name, wanIP)
	}
	ep := netip.AddrPortFrom(ip, 443)
	r := l.startIVNPRouterWithOptions(name, host, ep, ep, ParticipationContributor, false, disablePeerTestHelper)
	node := &simNATNode{
		name:     name,
		arch:     natArchPublicStatic,
		host:     host,
		wanAddrs: []netip.Addr{ip},
		pubPort:  443,
		router:   r,
	}
	l.floods = append(l.floods, node)
	l.nodes = append(l.nodes, node)
	return node
}

func (l *simNATLab) addArchetypeNode(name string, arch natArchetype, site uint8) *simNATNode {
	l.tb.Helper()
	wan1 := netip.AddrFrom4([4]byte{11, site, 0, 1})
	wan2 := netip.AddrFrom4([4]byte{11, site + 100, 0, 1})
	lanPrefix := netip.MustParsePrefix(fmt.Sprintf("192.168.%d.0/24", site))
	const lanPort = uint16(40002)

	var (
		host       *simnet.Host
		gw         *simnet.NATGateway
		outerGW    *simnet.NATGateway
		wanAddrs   []netip.Addr
		bind       netip.AddrPort
		advertised netip.AddrPort
		pubPort    uint16
		outbound   bool
	)

	switch arch {
	case natArchPublicStatic:
		host = l.net.HostAt(name, wan1)
		wanAddrs = []netip.Addr{wan1}
		bind = netip.AddrPortFrom(wan1, 443)
		advertised = bind
		pubPort = 443
	case natArchPortForwardedStatic:
		lanIP := netip.AddrFrom4([4]byte{192, 168, site, 2})
		lanEP := netip.AddrPortFrom(lanIP, lanPort)
		cfg := simnet.NATConfig{
			WANAddr:           wan1,
			LANPrefix:         lanPrefix,
			Mapping:           simnet.NATMappingEIMRandom,
			Filtering:         simnet.NATFilterAddressAndPortDependent,
			MappingTTL:        30 * time.Second,
			Refresh:           simnet.NATRefreshOutboundOnly,
			ConntrackLimit:    64,
			StaticUDPForwards: map[uint16]netip.AddrPort{443: lanEP},
			StaticTCPForwards: map[uint16]netip.AddrPort{443: lanEP},
			Seed:              l.seed ^ uint64(site)*0x9e37,
		}
		gw = l.net.AddNAT(cfg)
		outerGW = gw
		host = gw.HostAt(name, lanIP)
		wanAddrs = []netip.Addr{wan1}
		bind = lanEP
		advertised = netip.AddrPortFrom(wan1, 443)
		pubPort = 443
	case natArchFullCone:
		cfg := simnet.FullConeNATConfig(wan1, lanPrefix)
		cfg.ConntrackLimit = 64
		gw = l.net.AddNAT(cfg)
		outerGW = gw
		host = gw.Host(name)
		wanAddrs = []netip.Addr{wan1}
		bind = netip.AddrPortFrom(host.Addr(), lanPort)
	case natArchAddrRestrictedCone:
		cfg := simnet.AddressRestrictedNATConfig(wan1, lanPrefix, l.seed^uint64(site)*0x517c)
		cfg.ConntrackLimit = 64
		gw = l.net.AddNAT(cfg)
		outerGW = gw
		host = gw.Host(name)
		wanAddrs = []netip.Addr{wan1}
		bind = netip.AddrPortFrom(host.Addr(), lanPort)
	case natArchPortRestrictedCone:
		cfg := simnet.PortRestrictedNATConfig(wan1, lanPrefix)
		cfg.ConntrackLimit = 64
		gw = l.net.AddNAT(cfg)
		outerGW = gw
		host = gw.Host(name)
		wanAddrs = []netip.Addr{wan1}
		bind = netip.AddrPortFrom(host.Addr(), lanPort)
	case natArchDoubleNATEIMCGNAT:
		cgnatPrefix := netip.MustParsePrefix(fmt.Sprintf("100.64.%d.0/24", site))
		cgnatCfg := simnet.NATConfig{
			WANAddr:        wan1,
			LANPrefix:      cgnatPrefix,
			Mapping:        simnet.NATMappingEIMRandom,
			Filtering:      simnet.NATFilterAddressAndPortDependent,
			MappingTTL:     30 * time.Second,
			Refresh:        simnet.NATRefreshOutboundOnly,
			ConntrackLimit: 64,
			Seed:           l.seed ^ uint64(site)*0x3141,
		}
		outerGW = l.net.AddNAT(cgnatCfg)
		homeCfg := simnet.PortRestrictedNATConfig(netip.Addr{}, lanPrefix)
		homeCfg.Parent = outerGW
		homeCfg.ConntrackLimit = 64
		gw = l.net.AddNAT(homeCfg)
		host = gw.Host(name)
		wanAddrs = []netip.Addr{wan1}
		bind = netip.AddrPortFrom(host.Addr(), lanPort)
	case natArchSymmetricEDM:
		cfg := simnet.SymmetricNATConfig(wan1, lanPrefix, l.seed^uint64(site)*0x2718)
		cfg.ConntrackLimit = 64
		gw = l.net.AddNAT(cfg)
		outerGW = gw
		host = gw.Host(name)
		wanAddrs = []netip.Addr{wan1}
		bind = netip.AddrPortFrom(host.Addr(), lanPort)
	case natArchMultiWAN:
		cfg := simnet.MultiWANNATConfig(wan1, wan2, lanPrefix, l.seed^uint64(site)*0x1618)
		cfg.ConntrackLimit = 64
		gw = l.net.AddNAT(cfg)
		outerGW = gw
		host = gw.Host(name)
		wanAddrs = []netip.Addr{wan1, wan2}
		bind = netip.AddrPortFrom(host.Addr(), lanPort)
	case natArchOutboundOnlyVQUIC:
		cfg := simnet.PortRestrictedNATConfig(wan1, lanPrefix)
		cfg.ConntrackLimit = 64
		gw = l.net.AddNAT(cfg)
		outerGW = gw
		host = gw.Host(name)
		wanAddrs = []netip.Addr{wan1}
		bind = netip.AddrPortFrom(host.Addr(), lanPort)
		outbound = true
	case natArchUDPBlocked:
		cfg := simnet.UDPBlockedNATConfig(wan1, lanPrefix)
		cfg.ConntrackLimit = 64
		gw = l.net.AddNAT(cfg)
		outerGW = gw
		host = gw.Host(name)
		wanAddrs = []netip.Addr{wan1}
		bind = netip.AddrPortFrom(host.Addr(), lanPort)
	default:
		l.tb.Fatalf("unknown nat archetype %v", arch)
	}
	if host == nil {
		l.tb.Fatalf("allocate host for %s (%s)", name, arch)
	}
	r := l.startIVNPRouter(name, host, bind, advertised, ParticipationOnDemand, outbound)
	node := &simNATNode{
		name:     name,
		arch:     arch,
		host:     host,
		gw:       gw,
		outerGW:  outerGW,
		wanAddrs: wanAddrs,
		pubPort:  pubPort,
		router:   r,
	}
	l.nodes = append(l.nodes, node)
	return node
}

func (l *simNATLab) startIVNPRouter(name string, host *simnet.Host, bind, advertised netip.AddrPort, part Participation, vquicOutboundOnly bool) *Router {
	return l.startIVNPRouterWithOptions(name, host, bind, advertised, part, vquicOutboundOnly, false)
}

func (l *simNATLab) startIVNPRouterWithOptions(name string, host *simnet.Host, bind, advertised netip.AddrPort, part Participation, vquicOutboundOnly, disablePeerTestHelper bool) *Router {
	l.tb.Helper()
	tr := TransportConfig{
		Enabled:     true,
		Bind:        bind,
		Advertised:  advertised,
		MaxSessions: 64,
		IdleTimeout: 10 * time.Minute,
	}
	vquicTr := tr
	if vquicOutboundOnly {
		vquicTr.OutboundOnly = true
		vquicTr.Bind = netip.AddrPort{}
		vquicTr.Advertised = netip.AddrPort{}
	}
	pool := TunnelPoolConfig{
		Inbound:     TunnelDirectionConfig{Hops: 1, Count: 1},
		Outbound:    TunnelDirectionConfig{Hops: 1, Count: 1},
		RenewBefore: 15 * time.Second,
	}
	// Real IVNPNetwork() with default PeerAddressPolicyPublicOnly enforced!
	netCfg := IVNPNetwork(
		WithParticipation(part),
		WithDisableReseed(),
		WithExploratoryPool(pool),
		WithVTLS(VeilTransportConfig{TransportConfig: tr}),
		WithVQUIC(VeilTransportConfig{TransportConfig: vquicTr}),
		WithTransportSSU2(tr),
		WithTransportNTCP2(tr),
	)
	routerCfg := NewRouterConfig(netCfg)
	routerCfg.Logger = slog.New(slog.DiscardHandler)
	if l.log != nil {
		routerCfg.Logger = slog.New(slog.NewTextHandler(l.log, &slog.HandlerOptions{Level: slog.LevelDebug})).With("node", name)
	}
	specs, def, err := networkSpecs(routerCfg)
	if err != nil {
		l.tb.Fatalf("%s networkSpecs: %v", name, err)
	}
	rt := &simSocketRuntime{host: host}
	for i := range specs {
		specs[i].Options.SocketRuntime = rt
		specs[i].Options.DisableVQUICPeerTestHelper = disablePeerTestHelper
		specs[i].Operating.Tunnel.MaintenanceInterval = simMaintenanceInterval
		specs[i].Operating.Tunnel.ProbeTimeout = simHealthProbeTimeout
		specs[i].Operating.Tunnel.ProbeFailureThreshold = simHealthProbeFailureThreshold
		// Only floodfills publish RouterInfo to peers; clients rely on floodfills.
		specs[i].Operating.NetDB.RouterInfoFloodfillK = 3
		specs[i].Operating.NetDB.LeaseSetFloodfillK = 3
	}
	r, err := newRouter(l.tb.Context(), routerCfg, specs, def)
	if err != nil {
		l.tb.Fatalf("%s newRouter: %v", name, err)
	}
	return r
}

func (l *simNATLab) bootstrapFromFloodfills() {
	l.tb.Helper()
	ctx := l.tb.Context()
	// Export all floodfill RouterInfos and import them into every node (including
	// cross-importing among floodfills). Peer RouterInfos are NOT pre-imported
	// into other peers, exercising real NetDB LS2 resolution + in-band RI delivery.
	ffWires := make([][]byte, len(l.floods))
	for i, ff := range l.floods {
		wire, err := ff.router.ExportLocalRouterInfo(NetworkNameIVNP)
		if err != nil {
			l.tb.Fatalf("export floodfill %s RI: %v", ff.name, err)
		}
		ffWires[i] = wire
	}
	for _, node := range l.nodes {
		for i, ff := range l.floods {
			if node == ff {
				continue
			}
			if _, err := node.router.ImportRouterInfo(ctx, NetworkNameIVNP, ffWires[i]); err != nil {
				l.tb.Fatalf("import %s into %s: %v", ff.name, node.name, err)
			}
		}
	}
	waitCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	for _, node := range l.nodes {
		if err := node.router.WaitReady(waitCtx); err != nil {
			l.tb.Fatalf("%s WaitReady: %v", node.name, err)
		}
	}
}

func (l *simNATLab) attachDirectFirstDestination(node *simNATNode, listen bool) {
	l.tb.Helper()
	destCfg := DedicatedDestinationConfig(WithDirectFirst(250 * time.Millisecond))
	destCfg.Tunnels.Inbound = TunnelDirectionConfig{Hops: 1, Count: 1}
	destCfg.Tunnels.Outbound = TunnelDirectionConfig{Hops: 1, Count: 1}
	destCfg.Tunnels.RenewBefore = 15 * time.Second
	destCtx, cancel := context.WithTimeout(l.tb.Context(), 60*time.Second)
	defer cancel()
	dest, err := node.router.NewDestination(destCtx, destCfg)
	if err != nil {
		l.tb.Fatalf("%s NewDestination: %v", node.name, err)
	}
	node.dest = dest
	if !listen {
		return
	}
	ln, err := dest.Listen(NetworkNameIVNP, ":8080")
	if err != nil {
		l.tb.Fatalf("%s Listen: %v", node.name, err)
	}
	node.listener = ln
	node.acceptCh = make(chan acceptedTokenConn, 32)
	node.stopAccep = make(chan struct{})
	node.acceptWG.Add(1)
	go func() {
		defer node.acceptWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			node.acceptWG.Add(1)
			go func(conn net.Conn) {
				defer node.acceptWG.Done()
				var tokBuf [8]byte
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, readErr := io.ReadFull(conn, tokBuf[:]); readErr != nil {
					_ = conn.Close()
					return
				}
				_ = conn.SetReadDeadline(time.Time{})
				tok := binary.LittleEndian.Uint64(tokBuf[:])
				select {
				case node.acceptCh <- acceptedTokenConn{token: tok, conn: conn}:
				case <-node.stopAccep:
					_ = conn.Close()
				}
			}(c)
		}
	}()
}

// warmNATClassification ensures node has established VQUIC sessions with all 3
// floodfills so vquicNATObserver observes >= 3 distinct /16 prefixes.
func (l *simNATLab) warmNATClassification(nodes []*simNATNode) {
	l.tb.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		allReady := true
		for _, n := range nodes {
			want := n.arch.expectedNATKind()
			got := dataplane.RouterVQUICNATMappingKind(n.metrics(l.tb).Transport.VQUICNATMappingKind)
			if got != want {
				allReady = false
				break
			}
		}
		if allReady {
			return
		}
		if time.Now().After(deadline) {
			for _, n := range nodes {
				snap := n.metrics(l.tb).Transport
				got := dataplane.RouterVQUICNATMappingKind(snap.VQUICNATMappingKind)
				if got != n.arch.expectedNATKind() {
					l.tb.Errorf("%s (%s): NATSnapshot kind = %v (observed=%d), want %v", n.name, n.arch, got, snap.VQUICObservedAddrRecorded, n.arch.expectedNATKind())
				}
			}
			l.tb.FailNow()
		}
		time.Sleep(500 * time.Millisecond)
	}
}

var simNATDialToken atomic.Uint64

func dialAndAcceptPair(ctx context.Context, dialer, listener *simNATNode) (net.Conn, net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	token := simNATDialToken.Add(1)
	localPort := uint16(10000 + (token % 50000))
	d := Dialer{Destination: dialer.dest, LocalPort: localPort}
	outConn, err := d.DialContext(dialCtx, NetworkNameIVNP, net.JoinHostPort(listener.dest.B32(), "8080"))
	if err != nil {
		return nil, nil, fmt.Errorf("dial %s -> %s: %w", dialer.name, listener.name, err)
	}
	var tokBuf [8]byte
	binary.LittleEndian.PutUint64(tokBuf[:], token)
	_ = outConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := outConn.Write(tokBuf[:]); err != nil {
		_ = outConn.Close()
		return nil, nil, fmt.Errorf("write token %s -> %s: %w", dialer.name, listener.name, err)
	}
	_ = outConn.SetWriteDeadline(time.Time{})

	acceptTimer := time.NewTimer(15 * time.Second)
	defer acceptTimer.Stop()
	for {
		select {
		case got := <-listener.acceptCh:
			if got.token == token {
				return outConn, got.conn, nil
			}
			_ = got.conn.Close()
		case <-acceptTimer.C:
			_ = outConn.Close()
			return nil, nil, fmt.Errorf("accept timeout %s -> %s", dialer.name, listener.name)
		case <-ctx.Done():
			_ = outConn.Close()
			return nil, nil, ctx.Err()
		}
	}
}

// streamBidirectionalSHA256 transmits totalBytes in chunkSize chunks in both
// directions concurrently (pacing chunks slightly when pace > 0 so streaming
// continues across mid-stream route upgrades) and asserts exact SHA-256 match.
func streamBidirectionalSHA256(a, b net.Conn, totalBytes, chunkSize int, seed uint64, pace time.Duration) error {
	makePayload := func(s uint64) []byte {
		rng := rand.New(rand.NewPCG(s, s^0xdeadbeef))
		buf := make([]byte, totalBytes)
		for i := 0; i < len(buf); i += 8 {
			var tmp [8]byte
			binary.LittleEndian.PutUint64(tmp[:], rng.Uint64())
			copy(buf[i:], tmp[:])
		}
		return buf
	}
	payloadAB := makePayload(seed)
	payloadBA := makePayload(seed ^ 0xcafebabe)
	wantAB := sha256.Sum256(payloadAB)
	wantBA := sha256.Sum256(payloadBA)

	errCh := make(chan error, 4)
	writeAll := func(c net.Conn, data []byte) {
		for off := 0; off < len(data); off += chunkSize {
			end := min(off+chunkSize, len(data))
			_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := c.Write(data[off:end]); err != nil {
				errCh <- err
				return
			}
			if pace > 0 && end < len(data) {
				time.Sleep(pace)
			}
		}
		errCh <- nil
	}
	readVerify := func(c net.Conn, want [32]byte) {
		h := sha256.New()
		buf := make([]byte, chunkSize)
		rem := totalBytes
		for rem > 0 {
			_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, err := c.Read(buf[:min(len(buf), rem)])
			if n > 0 {
				_, _ = h.Write(buf[:n])
				rem -= n
			}
			if err != nil {
				errCh <- err
				return
			}
		}
		var got [32]byte
		h.Sum(got[:0])
		if got != want {
			errCh <- fmt.Errorf("sha256 mismatch: got %x want %x", got, want)
			return
		}
		errCh <- nil
	}

	go writeAll(a, payloadAB)
	go writeAll(b, payloadBA)
	go readVerify(b, wantAB)
	go readVerify(a, wantBA)

	for range 4 {
		if err := <-errCh; err != nil {
			return err
		}
	}
	return nil
}

func waitForConnectionPath(c net.Conn, want ConnectionPath, timeout time.Duration) (ConnectionPath, bool) {
	deadline := time.Now().Add(timeout)
	for {
		info, ok := ConnInfo(c)
		if ok && info.Path == want {
			return info.Path, true
		}
		if time.Now().After(deadline) {
			return info.Path, false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestDSTNATPairwiseMatrix10x10 executes the full 10x10 directed pairwise
// virtual NAT matrix (100 ordered (Dialer, Listener) pairs across all 10 NAT
// archetypes) under real IVNPNetwork() PeerAddressPolicyPublicOnly and asserts
// all 7 universal oracle invariants in deterministic synctest virtual time.
func TestDSTNATPairwiseMatrix10x10(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newSimNATLab(t, 1051, simnet.LinkConfig{Latency: 4 * time.Millisecond, Jitter: time.Millisecond})

		lab.addFloodfill("ff1", "11.1.0.1")
		lab.addFloodfill("ff2", "11.2.0.1")
		lab.addFloodfill("ff3", "11.3.0.1")

		var dialers [natArchCount]*simNATNode
		var listeners [natArchCount]*simNATNode
		for a := range natArchCount {
			dialers[a] = lab.addArchetypeNode(fmt.Sprintf("d-%s", a), a, uint8(10+a))
			listeners[a] = lab.addArchetypeNode(fmt.Sprintf("l-%s", a), a, uint8(20+a))
		}

		lab.bootstrapFromFloodfills()

		allPeers := make([]*simNATNode, 0, 2*natArchCount)
		for a := range natArchCount {
			lab.attachDirectFirstDestination(dialers[a], false)
			lab.attachDirectFirstDestination(listeners[a], true)
			allPeers = append(allPeers, dialers[a], listeners[a])
		}

		// Invariant 1: NAT Classification Accuracy across all 20 peers.
		lab.warmNATClassification(allPeers)

		type retainedDirectConn struct {
			label    string
			dialer   *simNATNode
			listener *simNATNode
			outConn  net.Conn
			inConn   net.Conn
		}
		var retainedMu sync.Mutex
		var retained []retainedDirectConn
		defer func() {
			for _, rc := range retained {
				_ = rc.outConn.Close()
				_ = rc.inConn.Close()
			}
		}()

		// Execute all 100 ordered cells in 10 disjoint Latin-square rounds:
		// in round r, dialer[i] pairs exclusively with listener[(i+r)%10].
		for round := range int(natArchCount) {
			evStart := lab.recorder.snapshotLen()
			var wg sync.WaitGroup
			errCh := make(chan string, natArchCount)

			for i := range int(natArchCount) {
				j := (i + round) % int(natArchCount)
				dNode := dialers[i]
				lNode := listeners[j]
				wantDirect := expectedPairDirect(dNode.arch, lNode.arch)
				cellLabel := fmt.Sprintf("%s->%s", dNode.arch, lNode.arch)

				wg.Add(1)
				go func() {
					defer wg.Done()
					outConn, inConn, err := dialAndAcceptPair(t.Context(), dNode, lNode)
					if err != nil {
						errCh <- fmt.Sprintf("[%s] %v", cellLabel, err)
						return
					}

					// Invariant 3: Continuous 64 KiB bidirectional SHA-256 stream
					// running BEFORE, DURING, and AFTER mid-stream migration.
					if err := streamBidirectionalSHA256(outConn, inConn, 64<<10, 4<<10, uint64(round*100+i*10+j+1), 25*time.Millisecond); err != nil {
						_ = outConn.Close()
						_ = inConn.Close()
						errCh <- fmt.Sprintf("[%s] 64KiB stream: %v", cellLabel, err)
						return
					}

					// Invariant 2: Exact Final Path verification on both sides.
					if wantDirect {
						if gotD, ok := waitForConnectionPath(outConn, ConnectionPathDirect, 6*time.Second); !ok {
							dm := dNode.metrics(t).Transport
							lm := lNode.metrics(t).Transport
							_ = outConn.Close()
							_ = inConn.Close()
							errCh <- fmt.Sprintf("[%s] dialer path = %v, want direct (d: att=%d ok=%d fail=%d vquic=%d vtls=%d | l: att=%d ok=%d fail=%d vquic=%d vtls=%d)",
								cellLabel, gotD,
								dm.VQUICDirectPunchAttempts, dm.VQUICDirectPunchSuccess, dm.VQUICDirectPunchFailures, dm.VQUICSessions, dm.VTLSSessions,
								lm.VQUICDirectPunchAttempts, lm.VQUICDirectPunchSuccess, lm.VQUICDirectPunchFailures, lm.VQUICSessions, lm.VTLSSessions)
							return
						}
						if gotL, ok := waitForConnectionPath(inConn, ConnectionPathDirect, 6*time.Second); !ok {
							_ = outConn.Close()
							_ = inConn.Close()
							errCh <- fmt.Sprintf("[%s] listener path = %v, want direct", cellLabel, gotL)
							return
						}
					} else {
						// Wait past the 2.5s punch offer timeout so cooldown activates.
						time.Sleep(3 * time.Second)
						if info, _ := ConnInfo(outConn); info.Path != ConnectionPathRelayed {
							_ = outConn.Close()
							_ = inConn.Close()
							errCh <- fmt.Sprintf("[%s] dialer path = %v, want relayed", cellLabel, info.Path)
							return
						}
						if info, _ := ConnInfo(inConn); info.Path != ConnectionPathRelayed {
							_ = outConn.Close()
							_ = inConn.Close()
							errCh <- fmt.Sprintf("[%s] listener path = %v, want relayed", cellLabel, info.Path)
							return
						}
					}

					// Invariant 6: Second-stream confirmed route reuse & cooldown enforcement.
					attemptsBeforeD := dNode.metrics(t).Transport.VQUICDirectPunchAttempts
					attemptsBeforeL := lNode.metrics(t).Transport.VQUICDirectPunchAttempts
					out2, in2, err := dialAndAcceptPair(t.Context(), dNode, lNode)
					if err != nil {
						_ = outConn.Close()
						_ = inConn.Close()
						errCh <- fmt.Sprintf("[%s] 2nd stream dial: %v", cellLabel, err)
						return
					}
					if err := streamBidirectionalSHA256(out2, in2, 4<<10, 4<<10, uint64(round*1000+i*10+j+7), 0); err != nil {
						_ = out2.Close()
						_ = in2.Close()
						_ = outConn.Close()
						_ = inConn.Close()
						errCh <- fmt.Sprintf("[%s] 2nd stream io: %v", cellLabel, err)
						return
					}
					info2, _ := ConnInfo(out2)
					wantPath := ConnectionPathRelayed
					if wantDirect {
						wantPath = ConnectionPathDirect
					}
					if info2.Path != wantPath {
						_ = out2.Close()
						_ = in2.Close()
						_ = outConn.Close()
						_ = inConn.Close()
						errCh <- fmt.Sprintf("[%s] 2nd stream path = %v, want %v", cellLabel, info2.Path, wantPath)
						return
					}
					_ = out2.Close()
					_ = in2.Close()

					// No extra punch attempts on confirmed route reuse OR during 2m cooldown.
					if gotD := dNode.metrics(t).Transport.VQUICDirectPunchAttempts; gotD != attemptsBeforeD {
						_ = outConn.Close()
						_ = inConn.Close()
						errCh <- fmt.Sprintf("[%s] dialer extra punch attempts on 2nd stream: %d -> %d", cellLabel, attemptsBeforeD, gotD)
						return
					}
					if gotL := lNode.metrics(t).Transport.VQUICDirectPunchAttempts; gotL != attemptsBeforeL {
						_ = outConn.Close()
						_ = inConn.Close()
						errCh <- fmt.Sprintf("[%s] listener extra punch attempts on 2nd stream: %d -> %d", cellLabel, attemptsBeforeL, gotL)
						return
					}

					// Retain one representative direct conn per cell for Invariant 4 (75s idle survival).
					if wantDirect {
						retainedMu.Lock()
						retained = append(retained, retainedDirectConn{
							label:    cellLabel,
							dialer:   dNode,
							listener: lNode,
							outConn:  outConn,
							inConn:   inConn,
						})
						retainedMu.Unlock()
					} else {
						_ = outConn.Close()
						_ = inConn.Close()
					}
				}()
			}
			wg.Wait()
			close(errCh)
			for msg := range errCh {
				t.Error(msg)
			}
			if t.Failed() {
				t.FailNow()
			}

			// Invariants 2 (Wire Proof) & 5 (Packet & Conntrack Budget Audit)
			// over all simnet events observed during this disjoint round.
			roundEvents := lab.recorder.sliceSince(evStart)
			for i := range int(natArchCount) {
				j := (i + round) % int(natArchCount)
				dNode := dialers[i]
				lNode := listeners[j]
				wantDirect := expectedPairDirect(dNode.arch, lNode.arch)
				cellLabel := fmt.Sprintf("%s->%s", dNode.arch, lNode.arch)

				directPkts := 0
				directUDPPkts := 0
				directTCPPkts := 0
				directPubPortHits := 0
				pinholesFromD := 0
				pinholesFromL := 0
				sawHandshake := false
				for _, ev := range roundEvents {
					if ev.Kind != simnet.EventSent {
						continue
					}
					fromD := dNode.ownsHost(ev.From.Addr()) || dNode.ownsWAN(ev.From.Addr())
					fromL := lNode.ownsHost(ev.From.Addr()) || lNode.ownsWAN(ev.From.Addr())
					toD := dNode.ownsWAN(ev.To.Addr())
					toL := lNode.ownsWAN(ev.To.Addr())
					if (fromD && toL) || (fromL && toD) {
						directPkts++
						if ev.Proto == simnet.ProtoUDP {
							directUDPPkts++
							if ev.Bytes >= 1200 {
								sawHandshake = true
							}
						} else if ev.Proto == simnet.ProtoTCP {
							directTCPPkts++
						}
						if dNode.pubPort != 0 && toD && ev.To.Port() == dNode.pubPort {
							directPubPortHits++
						}
						if lNode.pubPort != 0 && toL && ev.To.Port() == lNode.pubPort {
							directPubPortHits++
						}
						// Pre-handshake pinhole packets are small UDP datagrams
						// (43..148B) emitted before any >=1200B VQUIC Initial.
						if ev.Proto == simnet.ProtoUDP && !sawHandshake && ev.Bytes >= 43 && ev.Bytes <= 148 {
							if fromD && toL {
								pinholesFromD++
							}
							if fromL && toD {
								pinholesFromL++
							}
						}
					}
				}
				usesVTLS := dNode.arch == natArchUDPBlocked || lNode.arch == natArchUDPBlocked
				if wantDirect && directPkts == 0 {
					t.Errorf("[%s] expected direct WAN-to-WAN packets between %v and %v, observed 0", cellLabel, dNode.wanAddrs, lNode.wanAddrs)
				}
				if wantDirect && !usesVTLS && directUDPPkts == 0 {
					t.Errorf("[%s] expected direct VQUIC UDP traffic (not TCP VTLS fallback), observed 0 UDP packets", cellLabel)
				}
				if wantDirect && usesVTLS && directTCPPkts == 0 {
					t.Errorf("[%s] expected direct VTLS TCP traffic for UDPBlocked peer, observed 0 TCP packets", cellLabel)
				}
				if wantDirect && (dNode.arch == natArchPortForwardedStatic || lNode.arch == natArchPortForwardedStatic) && directPubPortHits == 0 {
					t.Errorf("[%s] expected direct packets targeting PortForwardedStatic :443, observed 0", cellLabel)
				}
				if pinholesFromD > 2 || pinholesFromL > 2 {
					t.Errorf("[%s] pinhole budget exceeded: fromD=%d fromL=%d (max 2 each)", cellLabel, pinholesFromD, pinholesFromL)
				}
				if !wantDirect && directPkts > 0 {
					// On EIM -> Incompatible/OutboundOnly/UDPBlocked, the EIM
					// side never sends a pinhole unless it receives an Offer,
					// and Incompatible/OutboundOnly/UDPBlocked send 0 Offers/Pinholes.
					t.Errorf("[%s] unpunchable pair emitted %d unexpected direct WAN packets", cellLabel, directPkts)
				}
				if dNode.arch.expectedNATKind() != dataplane.RouterVQUICNATMappingEIM && !dNode.arch.isPublicReachable() && !wantDirect && pinholesFromD > 0 {
					t.Errorf("[%s] non-EIM dialer emitted %d pinhole-sized packets", cellLabel, pinholesFromD)
				}
				if lNode.arch.expectedNATKind() != dataplane.RouterVQUICNATMappingEIM && !lNode.arch.isPublicReachable() && !wantDirect && pinholesFromL > 0 {
					t.Errorf("[%s] non-EIM listener emitted %d pinhole-sized packets", cellLabel, pinholesFromL)
				}
			}
		}

		// Verify conntrack peak occupancy stays bounded below ConntrackLimit (64).
		for _, n := range allPeers {
			if n.gw != nil {
				if st := n.gw.Stats(); st.PeakMappings >= 64 {
					t.Errorf("%s (%s): peak conntrack mappings = %d, want < 64", n.name, n.arch, st.PeakMappings)
				}
			}
			if n.outerGW != nil && n.outerGW != n.gw {
				if st := n.outerGW.Stats(); st.PeakMappings >= 64 {
					t.Errorf("%s (%s outer): peak conntrack mappings = %d, want < 64", n.name, n.arch, st.PeakMappings)
				}
			}
		}

		// Invariant 4: Idle NAT Keepalive Survival across ALL Direct cells.
		// Advance virtual time 75s (> 2.5x the 30s NAT MappingTTL) with zero
		// application traffic, then verify a 16 KiB follow-up exchange succeeds
		// immediately over ConnectionPathDirect with direct WAN traffic.
		time.Sleep(75 * time.Second)
		postIdleStart := lab.recorder.snapshotLen()
		var idleWG sync.WaitGroup
		idleErrs := make(chan string, len(retained))
		for idx, rc := range retained {
			idleWG.Add(1)
			go func(idx int, rc retainedDirectConn) {
				defer idleWG.Done()
				if err := streamBidirectionalSHA256(rc.outConn, rc.inConn, 16<<10, 4<<10, uint64(90000+idx), 0); err != nil {
					idleErrs <- fmt.Sprintf("[%s] post-75s-idle 16KiB: %v", rc.label, err)
					return
				}
				if info, _ := ConnInfo(rc.outConn); info.Path != ConnectionPathDirect {
					idleErrs <- fmt.Sprintf("[%s] post-75s-idle dialer path = %v, want direct", rc.label, info.Path)
					return
				}
				if info, _ := ConnInfo(rc.inConn); info.Path != ConnectionPathDirect {
					idleErrs <- fmt.Sprintf("[%s] post-75s-idle listener path = %v, want direct", rc.label, info.Path)
					return
				}
			}(idx, rc)
		}
		idleWG.Wait()
		close(idleErrs)
		for msg := range idleErrs {
			t.Error(msg)
		}
		postIdleEvents := lab.recorder.sliceSince(postIdleStart)
		for _, rc := range retained {
			sawDirect := false
			for _, ev := range postIdleEvents {
				if ev.Kind != simnet.EventSent {
					continue
				}
				fromD := rc.dialer.ownsHost(ev.From.Addr()) || rc.dialer.ownsWAN(ev.From.Addr())
				fromL := rc.listener.ownsHost(ev.From.Addr()) || rc.listener.ownsWAN(ev.From.Addr())
				if (fromD && rc.listener.ownsWAN(ev.To.Addr())) ||
					(fromL && rc.dialer.ownsWAN(ev.To.Addr())) {
					sawDirect = true
					break
				}
			}
			if !sawDirect {
				t.Errorf("[%s] post-75s-idle exchange saw 0 direct WAN packets", rc.label)
			}
		}
		t.Logf("10x10 NAT matrix passed: 100 ordered pairs verified, %d direct cells survived 75s idle keepalive", len(retained))
	})
}

// TestDSTNATImpairedWANPunch verifies backup Pinhole #2 (+550ms) and 3-flight
// PQ ClientInitial convergence over a lossy, high-jitter WAN link.
func TestDSTNATImpairedWANPunch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newSimNATLab(t, 2051, simnet.LinkConfig{Latency: 8 * time.Millisecond, Jitter: 2 * time.Millisecond})
		lab.addFloodfill("ff1", "11.1.0.1")
		lab.addFloodfill("ff2", "11.2.0.1")
		lab.addFloodfill("ff3", "11.3.0.1")
		alice := lab.addArchetypeNode("alice", natArchPortRestrictedCone, 10)
		bob := lab.addArchetypeNode("bob", natArchPortRestrictedCone, 20)

		lab.bootstrapFromFloodfills()
		lab.attachDirectFirstDestination(alice, false)
		lab.attachDirectFirstDestination(bob, true)
		lab.warmNATClassification([]*simNATNode{alice, bob})

		// Inject severe impairment strictly on the direct Alice <-> Bob WAN path:
		// 33% periodic packet loss + 120ms latency + 40ms jitter.
		lab.net.SetBidirectional(alice.wanAddrs[0], bob.wanAddrs[0], simnet.LinkConfig{
			Latency:   120 * time.Millisecond,
			Jitter:    40 * time.Millisecond,
			DropEvery: 3,
		})

		outConn, inConn, err := dialAndAcceptPair(t.Context(), alice, bob)
		if err != nil {
			t.Fatal(err)
		}
		defer outConn.Close()
		defer inConn.Close()

		if err := streamBidirectionalSHA256(outConn, inConn, 64<<10, 4<<10, 2051, 30*time.Millisecond); err != nil {
			t.Fatalf("impaired 64KiB stream: %v", err)
		}
		if got, ok := waitForConnectionPath(outConn, ConnectionPathDirect, 8*time.Second); !ok {
			am := alice.metrics(t).Transport
			bm := bob.metrics(t).Transport
			t.Fatalf("impaired WAN dialer path = %v, want direct (alice: att=%d ok=%d fail=%d | bob: att=%d ok=%d fail=%d)",
				got, am.VQUICDirectPunchAttempts, am.VQUICDirectPunchSuccess, am.VQUICDirectPunchFailures,
				bm.VQUICDirectPunchAttempts, bm.VQUICDirectPunchSuccess, bm.VQUICDirectPunchFailures)
		}
		if got, ok := waitForConnectionPath(inConn, ConnectionPathDirect, 8*time.Second); !ok {
			t.Fatalf("impaired WAN listener path = %v, want direct", got)
		}
	})
}

// TestDSTNATSynchronizedGlare verifies deterministic glare resolution when both
// peers initiate simultaneously (both PortRestrictedCone, and PublicStatic vs
// PortRestrictedCone regardless of router hash order).
func TestDSTNATSynchronizedGlare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newSimNATLab(t, 3051, simnet.LinkConfig{Latency: 15 * time.Millisecond, Jitter: 2 * time.Millisecond})
		lab.addFloodfill("ff1", "11.1.0.1")
		lab.addFloodfill("ff2", "11.2.0.1")
		lab.addFloodfill("ff3", "11.3.0.1")
		coneA := lab.addArchetypeNode("coneA", natArchPortRestrictedCone, 10)
		coneB := lab.addArchetypeNode("coneB", natArchPortRestrictedCone, 20)
		pub := lab.addArchetypeNode("pub", natArchPublicStatic, 30)
		coneC := lab.addArchetypeNode("coneC", natArchPortRestrictedCone, 40)

		lab.bootstrapFromFloodfills()
		for _, n := range []*simNATNode{coneA, coneB, pub, coneC} {
			lab.attachDirectFirstDestination(n, true)
		}
		lab.warmNATClassification([]*simNATNode{coneA, coneB, pub, coneC})

		runGlare := func(name string, a, b *simNATNode) {
			t.Helper()
			type res struct {
				out, in net.Conn
				err     error
			}
			chA := make(chan res, 1)
			chB := make(chan res, 1)
			// Both dial each other at the exact same virtual timestamp.
			go func() {
				o, i, e := dialAndAcceptPair(t.Context(), a, b)
				chA <- res{o, i, e}
			}()
			go func() {
				o, i, e := dialAndAcceptPair(t.Context(), b, a)
				chB <- res{o, i, e}
			}()
			rA := <-chA
			rB := <-chB
			if rA.err != nil {
				t.Fatalf("%s A->B: %v", name, rA.err)
			}
			defer rA.out.Close()
			defer rA.in.Close()
			if rB.err != nil {
				t.Fatalf("%s B->A: %v", name, rB.err)
			}
			defer rB.out.Close()
			defer rB.in.Close()

			if got, ok := waitForConnectionPath(rA.out, ConnectionPathDirect, 8*time.Second); !ok {
				t.Fatalf("%s A->B path = %v, want direct", name, got)
			}
			if got, ok := waitForConnectionPath(rB.out, ConnectionPathDirect, 8*time.Second); !ok {
				t.Fatalf("%s B->A path = %v, want direct", name, got)
			}
			if err := streamBidirectionalSHA256(rA.out, rA.in, 16<<10, 4<<10, 3051, 0); err != nil {
				t.Fatalf("%s A->B io: %v", name, err)
			}
			if err := streamBidirectionalSHA256(rB.out, rB.in, 16<<10, 4<<10, 3052, 0); err != nil {
				t.Fatalf("%s B->A io: %v", name, err)
			}
		}

		runGlare("cone-glare", coneA, coneB)
		runGlare("public-vs-cone-glare", pub, coneC)
	})
}

// TestDSTNATForceRebindAndWANHandover verifies recovery after silent NAT
// ForceRebind + ChangeWANIP + NotifyNetworkChange: vquicNATObserver resets,
// re-classifies EIM on the new WAN IP, clears cooldowns, and re-punches directly.
func TestDSTNATForceRebindAndWANHandover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newSimNATLab(t, 4051, simnet.LinkConfig{Latency: 5 * time.Millisecond})
		lab.addFloodfill("ff1", "11.1.0.1")
		lab.addFloodfill("ff2", "11.2.0.1")
		lab.addFloodfill("ff3", "11.3.0.1")
		alice := lab.addArchetypeNode("alice", natArchPortRestrictedCone, 10)
		bob := lab.addArchetypeNode("bob", natArchPortRestrictedCone, 20)

		lab.bootstrapFromFloodfills()
		lab.attachDirectFirstDestination(alice, false)
		lab.attachDirectFirstDestination(bob, true)
		lab.warmNATClassification([]*simNATNode{alice, bob})

		out1, in1, err := dialAndAcceptPair(t.Context(), alice, bob)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := waitForConnectionPath(out1, ConnectionPathDirect, 6*time.Second); !ok {
			t.Fatalf("initial punch path = %v, want direct", got)
		}
		_ = out1.Close()
		_ = in1.Close()

		// Capture pre-handover relayed client inbound tunnel IDs so we can
		// wait for NotifyNetworkChange's ForceReplaceRelayed to actually
		// install a fresh inbound tunnel reachable on newWAN before dialing.
		preClientInbound := make(map[uint32]struct{})
		for _, snap := range alice.router.core.Context(NetworkNameIVNP).TunnelEntriesSnapshot() {
			if snap.DestinationName != "" && snap.Entry.Direction == controlplane.TunnelInbound && snap.Entry.HopCount > 0 {
				preClientInbound[snap.Entry.ID] = struct{}{}
			}
		}

		// Simulate PPPoE/LTE WAN handover on Alice's NAT gateway.
		newWAN := netip.MustParseAddr("11.99.0.1")
		alice.gw.ForceRebind()
		alice.gw.ChangeWANIP(newWAN)
		alice.wanAddrs = []netip.Addr{newWAN}
		if err := alice.router.NotifyNetworkChange(t.Context(), NetworkChangeEvent{Kind: NetworkChangeTopology, ResetConnections: true}); err != nil {
			t.Fatalf("NotifyNetworkChange: %v", err)
		}

		// Wait for Alice's router to replace her pre-handover relayed client
		// inbound tunnel and re-classify EIM on newWAN.
		waitCtx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		if err := alice.router.WaitReady(waitCtx); err != nil {
			t.Fatalf("alice WaitReady after handover: %v", err)
		}
		rebuildDeadline := time.Now().Add(30 * time.Second)
		for {
			replaced := false
			for _, snap := range alice.router.core.Context(NetworkNameIVNP).TunnelEntriesSnapshot() {
				if snap.DestinationName != "" && snap.Entry.Direction == controlplane.TunnelInbound && snap.Entry.HopCount > 0 {
					if _, old := preClientInbound[snap.Entry.ID]; !old {
						replaced = true
						break
					}
				}
			}
			if replaced {
				break
			}
			if time.Now().After(rebuildDeadline) {
				t.Fatal("alice did not replace relayed client inbound tunnel after handover")
			}
			time.Sleep(50 * time.Millisecond)
		}
		lab.warmNATClassification([]*simNATNode{alice, bob})

		evStart := lab.recorder.snapshotLen()
		out2, in2, err := dialAndAcceptPair(t.Context(), alice, bob)
		if err != nil {
			t.Fatalf("post-handover dial: %v", err)
		}
		defer out2.Close()
		defer in2.Close()

		if got, ok := waitForConnectionPath(out2, ConnectionPathDirect, 8*time.Second); !ok {
			t.Fatalf("post-handover path = %v, want direct", got)
		}
		if err := streamBidirectionalSHA256(out2, in2, 32<<10, 4<<10, 4051, 0); err != nil {
			t.Fatalf("post-handover stream: %v", err)
		}

		sawNewWAN := false
		for _, ev := range lab.recorder.sliceSince(evStart) {
			if ev.Proto != simnet.ProtoUDP {
				continue
			}
			if ev.Kind == simnet.EventDeliver && ev.From.Addr() == newWAN && bob.ownsHost(ev.To.Addr()) {
				sawNewWAN = true
				break
			}
			if ev.Kind == simnet.EventSent && bob.ownsHost(ev.From.Addr()) && ev.To.Addr() == newWAN {
				sawNewWAN = true
				break
			}
		}
		if !sawNewWAN {
			t.Fatalf("post-handover direct traffic did not traverse new WAN IP %s", newWAN)
		}
	})
}

// TestDSTNATDisabledHairpinning verifies that two PortRestrictedCone peers
// behind the same NAT gateway with Hairpinning=false time out cleanly at 2.5s,
// preserve the active 64 KiB relayed stream with zero drops, and enter cooldown.
func TestDSTNATDisabledHairpinning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newSimNATLab(t, 5051, simnet.LinkConfig{Latency: 5 * time.Millisecond})
		lab.addFloodfill("ff1", "11.1.0.1")
		lab.addFloodfill("ff2", "11.2.0.1")
		lab.addFloodfill("ff3", "11.3.0.1")

		sharedWAN := netip.MustParseAddr("11.50.0.1")
		sharedCFG := simnet.PortRestrictedNATConfig(sharedWAN, netip.MustParsePrefix("192.168.50.0/24"))
		sharedCFG.Hairpinning = false
		sharedCFG.ConntrackLimit = 64
		sharedGW := lab.net.AddNAT(sharedCFG)

		hostA := sharedGW.Host("hairpinA")
		hostB := sharedGW.Host("hairpinB")
		rA := lab.startIVNPRouter("hairpinA", hostA, netip.AddrPortFrom(hostA.Addr(), 40002), netip.AddrPort{}, ParticipationOnDemand, false)
		rB := lab.startIVNPRouter("hairpinB", hostB, netip.AddrPortFrom(hostB.Addr(), 40002), netip.AddrPort{}, ParticipationOnDemand, false)
		nodeA := &simNATNode{name: "hairpinA", arch: natArchPortRestrictedCone, host: hostA, gw: sharedGW, outerGW: sharedGW, wanAddrs: []netip.Addr{sharedWAN}, router: rA}
		nodeB := &simNATNode{name: "hairpinB", arch: natArchPortRestrictedCone, host: hostB, gw: sharedGW, outerGW: sharedGW, wanAddrs: []netip.Addr{sharedWAN}, router: rB}
		lab.nodes = append(lab.nodes, nodeA, nodeB)

		lab.bootstrapFromFloodfills()
		lab.attachDirectFirstDestination(nodeA, false)
		lab.attachDirectFirstDestination(nodeB, true)
		lab.warmNATClassification([]*simNATNode{nodeA, nodeB})

		outConn, inConn, err := dialAndAcceptPair(t.Context(), nodeA, nodeB)
		if err != nil {
			t.Fatal(err)
		}
		defer outConn.Close()
		defer inConn.Close()

		// Keep streaming across the 2.5s failed hairpin punch window.
		if err := streamBidirectionalSHA256(outConn, inConn, 64<<10, 4<<10, 5051, 200*time.Millisecond); err != nil {
			t.Fatalf("disabled-hairpinning stream broke during punch failure: %v", err)
		}
		if info, _ := ConnInfo(outConn); info.Path != ConnectionPathRelayed {
			t.Fatalf("disabled-hairpinning path = %v, want relayed", info.Path)
		}
		if fails := nodeA.metrics(t).Transport.VQUICDirectPunchFailures + nodeB.metrics(t).Transport.VQUICDirectPunchFailures; fails == 0 {
			t.Fatal("expected at least one recorded punch failure when hairpinning is disabled")
		}
		// Cooldown must suppress additional punch attempts on BOTH peers on a 2nd stream.
		attemptsBeforeA := nodeA.metrics(t).Transport.VQUICDirectPunchAttempts
		attemptsBeforeB := nodeB.metrics(t).Transport.VQUICDirectPunchAttempts
		out2, in2, err := dialAndAcceptPair(t.Context(), nodeA, nodeB)
		if err != nil {
			t.Fatalf("2nd stream: %v", err)
		}
		_ = out2.Close()
		_ = in2.Close()
		if got := nodeA.metrics(t).Transport.VQUICDirectPunchAttempts; got != attemptsBeforeA {
			t.Fatalf("nodeA cooldown failed: punch attempts grew %d -> %d", attemptsBeforeA, got)
		}
		if got := nodeB.metrics(t).Transport.VQUICDirectPunchAttempts; got != attemptsBeforeB {
			t.Fatalf("nodeB cooldown failed: punch attempts grew %d -> %d", attemptsBeforeB, got)
		}
	})
}

// TestDSTNATPathPrivacyIsolation verifies that PathRelayed and
// PathDirectOutbound destinations behind EIM NAT never subscribe to protocol
// 240, emit zero pinholes, and never leak their local IP when communicating
// with a PathDirectFirst peer.
func TestDSTNATPathPrivacyIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newSimNATLab(t, 6051, simnet.LinkConfig{Latency: 5 * time.Millisecond})
		lab.addFloodfill("ff1", "11.1.0.1")
		lab.addFloodfill("ff2", "11.2.0.1")
		lab.addFloodfill("ff3", "11.3.0.1")
		directNode := lab.addArchetypeNode("direct", natArchPortRestrictedCone, 10)
		relayedNode := lab.addArchetypeNode("relayed", natArchPortRestrictedCone, 20)
		outboundNode := lab.addArchetypeNode("directOut", natArchPortRestrictedCone, 30)

		lab.bootstrapFromFloodfills()
		lab.attachDirectFirstDestination(directNode, true)
		lab.warmNATClassification([]*simNATNode{directNode, relayedNode, outboundNode})

		attachMode := func(node *simNATNode, mode PathMode) {
			t.Helper()
			destCfg := DedicatedDestinationConfig(WithPathPolicy(PathPolicy{Mode: mode}))
			destCfg.Tunnels.Inbound = TunnelDirectionConfig{Hops: 1, Count: 1}
			destCfg.Tunnels.Outbound = TunnelDirectionConfig{Hops: 1, Count: 1}
			destCfg.Tunnels.RenewBefore = 15 * time.Second
			dest, err := node.router.NewDestination(t.Context(), destCfg)
			if err != nil {
				t.Fatalf("%s NewDestination(%v): %v", node.name, mode, err)
			}
			node.dest = dest
		}
		attachMode(relayedNode, PathRelayed)
		attachMode(outboundNode, PathDirectOutbound)

		for _, peer := range []*simNATNode{relayedNode, outboundNode} {
			evStart := lab.recorder.snapshotLen()
			outConn, inConn, err := dialAndAcceptPair(t.Context(), peer, directNode)
			if err != nil {
				t.Fatalf("%s -> direct: %v", peer.name, err)
			}
			if err := streamBidirectionalSHA256(outConn, inConn, 16<<10, 4<<10, 6051, 50*time.Millisecond); err != nil {
				t.Fatalf("%s io: %v", peer.name, err)
			}
			time.Sleep(3 * time.Second)
			if info, _ := ConnInfo(outConn); info.Path != ConnectionPathRelayed {
				t.Fatalf("%s path = %v, want relayed", peer.name, info.Path)
			}
			_ = outConn.Close()
			_ = inConn.Close()

			if got := peer.metrics(t).Transport.VQUICDirectPunchAttempts; got != 0 {
				t.Fatalf("%s emitted %d punch attempts, want 0", peer.name, got)
			}
			for _, ev := range lab.recorder.sliceSince(evStart) {
				if ev.Kind == simnet.EventSent && (peer.ownsHost(ev.From.Addr()) || peer.ownsWAN(ev.From.Addr())) && directNode.ownsWAN(ev.To.Addr()) {
					t.Fatalf("%s emitted direct WAN packet to %s, leaking IP despite non-PathDirectFirst mode", peer.name, ev.To)
				}
			}
		}
	})
}

func waitDSTVQUICPeerTestMetric(t *testing.T, node *simNATNode, wantOK bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		snap := node.metrics(t).Transport
		if wantOK && snap.VQUICPeerTestOK > 0 {
			return
		}
		if !wantOK && snap.VQUICPeerTestFirewalled > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s PeerTest timeout (wantOK=%t): ok=%d firewalled=%d rejected=%d",
				node.name, wantOK, snap.VQUICPeerTestOK, snap.VQUICPeerTestFirewalled, snap.VQUICPeerTestRejected)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func routerInfoCaps(t *testing.T, r *Router) (string, bool) {
	t.Helper()
	wire, err := r.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo: %v", err)
	}
	info, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		t.Fatalf("ParseRouterInfo: %v", err)
	}
	caps, _, _ := info.Options.LookupCanonical([]byte("caps"))
	return string(caps), foundation.NetworkDatabaseIsFloodfill(info)
}

// TestDSTNATVQUICPeerTestMatrix verifies authenticated 3-party VQUIC Peer Test
// end-to-end across PublicStatic, PortForwardedStatic, FullCone,
// AddrRestrictedCone, PortRestrictedCone, and Double-NAT CGNAT archetypes over
// distinct /16 WAN prefixes with real PeerAddressPolicyPublicOnly enforced.
// A 4th non-floodfill transit helper (helper4) is connected only to the
// floodfills and NOT pre-imported into peer NetDBs, exercising Bob's in-band
// Charlie RouterInfo delivery and uncontacted-IP Address-Restricted Cone testing.
func TestDSTNATVQUICPeerTestMatrix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newSimNATLab(t, 7051, simnet.LinkConfig{Latency: 8 * time.Millisecond})
		lab.addFloodfill("ff1", "11.1.0.1")
		lab.addFloodfill("ff2", "11.2.0.1")
		lab.addFloodfill("ff3", "11.3.0.1")

		// Non-floodfill published transit helper (distinct /16) connected to all floodfills.
		helperIP := netip.MustParseAddr("11.4.0.1")
		helperHost := lab.net.HostAt("helper4", helperIP)
		helperEP := netip.AddrPortFrom(helperIP, 443)
		helperRouter := lab.startIVNPRouter("helper4", helperHost, helperEP, helperEP, ParticipationWarm, false)
		helperNode := &simNATNode{
			name:     "helper4",
			arch:     natArchPublicStatic,
			host:     helperHost,
			wanAddrs: []netip.Addr{helperIP},
			pubPort:  443,
			router:   helperRouter,
		}
		lab.nodes = append(lab.nodes, helperNode)

		pub := lab.addArchetypeNode("pub", natArchPublicStatic, 10)
		fwd := lab.addArchetypeNode("fwd", natArchPortForwardedStatic, 20)
		full := lab.addArchetypeNode("full", natArchFullCone, 30)
		addrCone := lab.addArchetypeNode("addrCone", natArchAddrRestrictedCone, 35)
		cone := lab.addArchetypeNode("cone", natArchPortRestrictedCone, 40)
		cgnat := lab.addArchetypeNode("cgnat", natArchDoubleNATEIMCGNAT, 50)

		lab.bootstrapFromFloodfills()
		lab.warmNATClassification([]*simNATNode{helperNode, pub, fwd, full, addrCone, cone, cgnat})

		// Reachable archetypes (PublicStatic, PortForwardedStatic with random outbound
		// ephemeral port, and FullCone) must pass authenticated 3-party Peer Test.
		for _, node := range []*simNATNode{pub, fwd, full} {
			if !node.router.core.Default().TriggerVQUICPeerTest() {
				t.Fatalf("%s TriggerVQUICPeerTest returned false", node.name)
			}
			waitDSTVQUICPeerTestMetric(t, node, true, 12*time.Second)
			if got := node.metrics(t).Transport.VQUICPeerTestFirewalled; got != 0 {
				t.Fatalf("%s unexpected VQUICPeerTestFirewalled = %d", node.name, got)
			}
		}

		// Firewalled archetypes (AddrRestrictedCone, PortRestrictedCone, and
		// Double-NAT CGNAT) must reach the 2-Bob distinct-/16 quorum ->
		// PeerTestFirewalled and publish 'U'.
		for _, node := range []*simNATNode{addrCone, cone, cgnat} {
			if !node.router.core.Default().TriggerVQUICPeerTest() {
				t.Fatalf("%s TriggerVQUICPeerTest returned false", node.name)
			}
			waitDSTVQUICPeerTestMetric(t, node, false, 20*time.Second)
			if got := node.metrics(t).Transport.VQUICPeerTestOK; got != 0 {
				t.Fatalf("%s unexpected VQUICPeerTestOK = %d", node.name, got)
			}
			caps, isFF := routerInfoCaps(t, node.router)
			if isFF || !slices.Contains([]byte(caps), 'U') {
				t.Fatalf("%s RouterInfo after PeerTestFirewalled: caps=%q isFloodfill=%t, want 'U' and non-floodfill", node.name, caps, isFF)
			}
		}
	})
}

// TestDSTNATVQUICPeerTestMixedRolloutFallback verifies that an unpublished
// v0.13 router (zero published VQUIC addresses) connected only to legacy v0.12
// helpers does NOT falsely promote to Reachable floodfill ('fR') when the 30s
// rollout fallback fires, nor emit false PeerTestFirewalled verdicts.
func TestDSTNATVQUICPeerTestMixedRolloutFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newSimNATLab(t, 7052, simnet.LinkConfig{Latency: 5 * time.Millisecond})
		lab.addFloodfillWithOptions("legacy-ff1", "11.1.0.1", true)
		lab.addFloodfillWithOptions("legacy-ff2", "11.2.0.1", true)

		wan := netip.MustParseAddr("11.60.0.1")
		host := lab.net.HostAt("v013-unpub", wan)
		// Omit Advertised so no VQUIC host:port is published in RouterInfo.
		r := lab.startIVNPRouter("v013-unpub", host, netip.AddrPortFrom(wan, 443), netip.AddrPort{}, ParticipationContributor, false)
		node := &simNATNode{
			name:     "v013-unpub",
			arch:     natArchPublicStatic,
			host:     host,
			wanAddrs: []netip.Addr{wan},
			router:   r,
		}
		lab.nodes = append(lab.nodes, node)

		lab.bootstrapFromFloodfills()
		lab.warmNATClassification([]*simNATNode{node})

		capsBefore, ffBefore := routerInfoCaps(t, node.router)
		if ffBefore || slices.Contains([]byte(capsBefore), 'R') || slices.Contains([]byte(capsBefore), 'U') {
			t.Fatalf("initial caps = %q (ff=%t), want Unknown", capsBefore, ffBefore)
		}
		if !node.router.core.Default().TriggerVQUICPeerTest() {
			t.Fatal("TriggerVQUICPeerTest returned false")
		}

		// After 32s on legacy mesh, unpublished router must NOT promote to 'fR' or 'U'.
		time.Sleep(32 * time.Second)
		capsAfter, ffAfter := routerInfoCaps(t, node.router)
		if ffAfter || slices.Contains([]byte(capsAfter), 'R') || slices.Contains([]byte(capsAfter), 'U') {
			t.Fatalf("unpublished router after 32s legacy rollout: caps=%q ff=%t, want Unknown (no dialable VQUIC address)", capsAfter, ffAfter)
		}
		snap := node.metrics(t).Transport
		if snap.VQUICPeerTestFirewalled != 0 || snap.VQUICPeerTestOK != 0 {
			t.Fatalf("unexpected PeerTest verdicts on legacy mesh: ok=%d firewalled=%d", snap.VQUICPeerTestOK, snap.VQUICPeerTestFirewalled)
		}
	})
}
