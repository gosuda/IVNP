package ivnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

func TestDestinationOptionsAndPathPolicyValidation(t *testing.T) {
	// 1. DefaultIVNPNetwork uses official hotseed reseed URL; WithDisableReseed and WithReseedURLs(nil) clear both.
	ivnpNet := DefaultIVNPNetwork()
	if len(ivnpNet.Bootstrap.PriorityReseedURLs) != 1 || ivnpNet.Bootstrap.PriorityReseedURLs[0] != OfficialIVNPReseedURL {
		t.Fatalf("DefaultIVNPNetwork PriorityReseedURLs = %v, want [%s]", ivnpNet.Bootstrap.PriorityReseedURLs, OfficialIVNPReseedURL)
	}
	if len(ivnpNet.Bootstrap.ReseedURLs) != 1 || ivnpNet.Bootstrap.ReseedURLs[0] != OfficialIVNPReseedURL {
		t.Fatalf("DefaultIVNPNetwork ReseedURLs = %v, want [%s]", ivnpNet.Bootstrap.ReseedURLs, OfficialIVNPReseedURL)
	}
	disabled := DefaultIVNPNetwork(WithDisableReseed())
	if len(disabled.Bootstrap.PriorityReseedURLs) != 0 || len(disabled.Bootstrap.ReseedURLs) != 0 {
		t.Fatalf("WithDisableReseed left reseed URLs populated: %+v", disabled.Bootstrap)
	}
	cleared := DefaultIVNPNetwork(WithReseedURLs(nil))
	if len(cleared.Bootstrap.PriorityReseedURLs) != 0 || len(cleared.Bootstrap.ReseedURLs) != 0 {
		t.Fatalf("WithReseedURLs(nil) left reseed URLs populated: %+v", cleared.Bootstrap)
	}

	// 2. DestinationOption ergonomics, With() immutability, and commutativity.
	base := DedicatedDestinationConfig()
	if base.Tunnels.Inbound.Hops != 1 || base.Tunnels.Outbound.Hops != 1 || base.Tunnels.Path.Mode != PathRelayed {
		t.Fatalf("DedicatedDestinationConfig default changed: %+v", base.Tunnels)
	}
	asym := DedicatedDestinationConfig(WithHops(1, 0), WithDirectFirst(200*time.Millisecond))
	if asym.Tunnels.Inbound.Hops != 1 || asym.Tunnels.Inbound.ZeroHop || !asym.Tunnels.Outbound.ZeroHop || asym.Tunnels.Outbound.Hops != 0 {
		t.Fatalf("WithHops(1, 0) tunnels = %+v", asym.Tunnels)
	}
	if asym.Tunnels.Inbound.Count != 2 || asym.Tunnels.Outbound.Count != 2 || asym.Tunnels.RenewBefore != 180*time.Second {
		t.Fatalf("WithHops(1, 0) clobbered counts/renew: %+v", asym.Tunnels)
	}
	if asym.Tunnels.Path.Mode != PathDirectFirst || asym.Tunnels.Path.FallbackDelay != 200*time.Millisecond {
		t.Fatalf("WithDirectFirst(200ms) path = %+v", asym.Tunnels.Path)
	}

	// Order independence on IVNPDestinationConfig (zero Tunnels + NetworkTunnels partial merge).
	dualA := IVNPDestinationConfig(
		WithNetworkHops(NetworkNameIVNP, 1, 0),
		WithDirectFirstOn(NetworkNameIVNP, 200*time.Millisecond),
	)
	dualB := IVNPDestinationConfig(
		WithDirectFirstOn(NetworkNameIVNP, 200*time.Millisecond),
		WithNetworkHops(NetworkNameIVNP, 1, 0),
	)
	if dualA.NetworkTunnels[NetworkNameIVNP] != dualB.NetworkTunnels[NetworkNameIVNP] {
		t.Fatalf("option order changed NetworkTunnels: A=%+v B=%+v", dualA.NetworkTunnels[NetworkNameIVNP], dualB.NetworkTunnels[NetworkNameIVNP])
	}
	cloned := dualA.With(WithDirectOutboundOn(NetworkNameIVNP))
	if dualA.NetworkTunnels[NetworkNameIVNP].Path.Mode != PathDirectFirst || cloned.NetworkTunnels[NetworkNameIVNP].Path.Mode != PathDirectOutbound {
		t.Fatalf("With() mutated original NetworkTunnels: orig=%+v cloned=%+v", dualA.NetworkTunnels, cloned.NetworkTunnels)
	}

	// 3. PathPolicy validation invariants (direct unit tests via destinationSpec).
	invalidConfigs := []struct {
		name string
		cfg  DestinationConfig
	}{
		{"DirectFirstOnZeroHopInbound", DirectDestinationConfig(WithDirectFirst())},
		{"DirectOutboundOnZeroHopInbound", DirectDestinationConfig(WithDirectOutbound())},
		{"UnknownPathMode", DedicatedDestinationConfig(WithPathPolicy(PathPolicy{Mode: PathMode(99)}))},
		{"NegativeFallbackDelay", DedicatedDestinationConfig(WithDirectFirst(-time.Millisecond))},
		{"ExcessiveFallbackDelay", DedicatedDestinationConfig(WithDirectFirst(31 * time.Second))},
		{"NegativeFailureTTL", DedicatedDestinationConfig(WithPathPolicy(PathPolicy{Mode: PathDirectFirst, FailureTTL: -time.Second}))},
		{"ExcessiveFailureTTL", DedicatedDestinationConfig(WithPathPolicy(PathPolicy{Mode: PathDirectFirst, FailureTTL: 2 * time.Hour}))},
		{"RelayedWithFallbackDelay", DedicatedDestinationConfig(WithPathPolicy(PathPolicy{Mode: PathRelayed, FallbackDelay: 100 * time.Millisecond}))},
		{"RelayedWithFailureTTL", DedicatedDestinationConfig(WithPathPolicy(PathPolicy{Mode: PathRelayed, FailureTTL: time.Minute}))},
		{"NegativeInboundHops", DedicatedDestinationConfig(WithHops(-1, 0))},
		{"ExcessiveOutboundHops", DedicatedDestinationConfig(WithHops(1, 8))},
	}
	for _, tc := range invalidConfigs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := destinationSpec(tc.cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("destinationSpec(%s) err = %v, want ErrInvalidConfig", tc.name, err)
			}
		})
	}

	// Exploratory pools must reject non-zero PathPolicy.
	badExp := DefaultIVNPNetwork(WithDisableReseed())
	badExp.Exploratory.Path = PathPolicy{Mode: PathDirectFirst}
	if _, _, err := networkSpecs(NewRouterConfig(badExp)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Exploratory.Path err = %v, want ErrInvalidConfig", err)
	}

	// 4. Neutral public-network zero-hop enforcement (no AllowOnPublic special-casing).
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	zero := netip.MustParseAddrPort("127.0.0.1:0")
	pubOffline := DefaultI2PNetwork()
	pubOffline.Bootstrap = BootstrapConfig{}
	pubOffline.NTCP2.Bind = zero
	pubOffline.SSU2 = TransportConfig{}
	dedNet := NewDedicatedNetwork(NetworkNameIVNP, NetworkIDIVNP,
		WithListenAddress(zero, zero),
		WithAdvertisedAddress(zero, zero),
		WithDisableSSU2(),
		WithDisableReseed(),
	)
	routerCfg := NewRouterConfig(dedNet, pubOffline)
	routerCfg.DefaultNetwork = NetworkNameIVNP
	routerCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := NewRouter(ctx, routerCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Unscoped WithDirectFirst() on dual-homed [ivnp_net, i2p] MUST be rejected because i2p forbids 0-hop.
	if badDest, err := r.NewDestination(ctx, IVNPDestinationConfig(WithDirectFirst())); !errors.Is(err, ErrInvalidConfig) {
		if badDest != nil {
			_ = badDest.Close()
		}
		t.Fatalf("unscoped WithDirectFirst on [ivnp_net, i2p] err = %v, want ErrInvalidConfig", err)
	}

	// Scoped WithDirectFirstOn(NetworkNameIVNP) + ReadyAsync MUST succeed because i2p stays 3-hop PathRelayed.
	scopedCfg := IVNPDestinationConfig(
		WithNetworkHops(NetworkNameIVNP, 1, 0),
		WithDirectFirstOn(NetworkNameIVNP, 200*time.Millisecond),
	)
	scopedCfg.ReadyMode = ReadyAsync
	scopedDest, err := r.NewDestination(ctx, scopedCfg)
	if err != nil {
		t.Fatalf("scoped WithDirectFirstOn(ivnp_net) failed: %v", err)
	}
	_ = scopedDest.Close()
}

func TestPathPolicyDirectFirstAndHappyEyeballsFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	zero := netip.MustParseAddrPort("127.0.0.1:0")

	newNode := func(opts ...NetworkOption) *Router {
		t.Helper()
		baseOpts := []NetworkOption{
			WithListenAddress(zero, zero),
			WithAdvertisedAddress(zero, zero),
			WithDisableSSU2(),
			WithBucketSubnetQuota(0),
			WithIPRestriction(0),
			WithTunnelTiming(500*time.Millisecond, 5*time.Second, 3),
			WithDisableReseed(),
		}
		baseOpts = append(baseOpts, opts...)
		netCfg := NewDedicatedNetwork("mesh", 107, baseOpts...)
		netCfg.NetDB.MinRouters = 1
		cfg := NewRouterConfig(netCfg)
		cfg.Logger = logger
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}

	relay := newNode()
	alice := newNode()
	bob := newNode()
	// Charlie rejects direct transport sessions from Alice (simulating a NAT
	// or firewall that drops direct Alice->Charlie traffic while allowing Relay).
	charlie := newNode(WithPeerAdmission(RejectPeers(alice.Hash())))
	dave := newNode()

	exportRI := func(r *Router) []byte {
		t.Helper()
		raw, err := r.ExportLocalRouterInfo("mesh")
		if err != nil {
			t.Fatalf("ExportLocalRouterInfo: %v", err)
		}
		return raw
	}
	importRI := func(dst *Router, raw []byte) {
		t.Helper()
		if _, err := dst.ImportRouterInfo(ctx, "mesh", raw); err != nil {
			t.Fatalf("ImportRouterInfo: %v", err)
		}
	}

	riRelay := exportRI(relay)
	riAlice := exportRI(alice)
	riBob := exportRI(bob)
	riCharlie := exportRI(charlie)
	riDave := exportRI(dave)

	// Full mesh peer visibility so LeaseSet2 gateways are resolvable; Charlie's
	// AdmitPeer enforces the Alice->Charlie direct block.
	for _, dst := range []*Router{relay, alice, bob, charlie, dave} {
		for _, peer := range []struct {
			r  *Router
			ri []byte
		}{
			{relay, riRelay}, {alice, riAlice}, {bob, riBob}, {charlie, riCharlie}, {dave, riDave},
		} {
			if dst == peer.r || (dst == charlie && peer.r == alice) {
				continue
			}
			importRI(dst, peer.ri)
		}
	}

	// Start Bob with In:1 / Out:0 + WithDirectFirst.
	bobDest, err := bob.NewDestination(ctx, DedicatedDestinationConfig(
		WithHops(1, 0),
		WithDirectFirst(150*time.Millisecond),
	))
	if err != nil {
		t.Fatalf("bob NewDestination: %v", err)
	}
	defer bobDest.Close()

	// Verify Bob's LeaseSet2 has Lease[0] = Bob (0-hop) and Lease[1..] = relayed backup.
	bobLS2, ok := bob.Node().Default().StoredLeaseSet2(bobDest.Hash())
	if !ok {
		t.Fatal("bob local LeaseSet2 not stored")
	}
	bobLeases := collectTestLease2Gateways(t, bobLS2)
	if len(bobLeases) < 2 {
		t.Fatalf("bob LeaseSet2 lease count = %d, want >= 2 (direct + relayed backup)", len(bobLeases))
	}
	if bobLeases[0] != bob.Hash() {
		t.Fatalf("bob Lease[0] gateway = %x, want bob router hash %x", bobLeases[0], bob.Hash())
	}
	hasRelayedBackup := false
	for _, gw := range bobLeases[1:] {
		if gw != bob.Hash() {
			hasRelayedBackup = true
			break
		}
	}
	if !hasRelayedBackup {
		t.Fatalf("bob LeaseSet2 missing relayed backup lease: %v", bobLeases)
	}

	bobLn, err := bobDest.ListenContext(ctx, "stream", ":7001")
	if err != nil {
		t.Fatal(err)
	}
	defer bobLn.Close()
	bobAcceptedPath := make(chan ConnectionPath, 4)
	go serveEcho(bobLn, bobAcceptedPath)

	// Case 1: Alice (In:1/Out:0 + WithDirectFirst) dials Bob -> 0-hop direct wins!
	aliceDest, err := alice.NewDestination(ctx, DedicatedDestinationConfig(
		WithHops(1, 0),
		WithDirectFirst(150*time.Millisecond),
	))
	if err != nil {
		t.Fatalf("alice NewDestination: %v", err)
	}
	defer aliceDest.Close()

	directConn, err := aliceDest.DialStream(ctx, net.JoinHostPort(bobDest.B32(), "7001"))
	if err != nil {
		t.Fatalf("alice->bob direct-first dial: %v", err)
	}
	verifyEcho(t, directConn, []byte("direct-wins"))
	if got := ConnectionPathOf(directConn); got != ConnectionPathDirect {
		t.Fatalf("alice->bob ConnectionPath = %s, want direct", got)
	}
	_ = directConn.Close()
	select {
	case srvPath := <-bobAcceptedPath:
		if srvPath != ConnectionPathDirect {
			t.Fatalf("bob accepted ConnectionPath = %s, want direct", srvPath)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for bob accepted path")
	}

	// Case 2: Charlie (In:1/Out:0 + WithDirectFirst, blocking direct Alice->Charlie) -> Happy Eyeballs falls back to Relay!
	charlieDest, err := charlie.NewDestination(ctx, DedicatedDestinationConfig(
		WithHops(1, 0),
		WithDirectFirst(150*time.Millisecond),
	))
	if err != nil {
		t.Fatalf("charlie NewDestination: %v", err)
	}
	defer charlieDest.Close()

	charlieLn, err := charlieDest.ListenContext(ctx, "stream", ":7002")
	if err != nil {
		t.Fatal(err)
	}
	defer charlieLn.Close()
	charlieAcceptedPath := make(chan ConnectionPath, 4)
	go serveEcho(charlieLn, charlieAcceptedPath)

	fallbackConn, err := aliceDest.DialStream(ctx, net.JoinHostPort(charlieDest.B32(), "7002"))
	if err != nil {
		t.Fatalf("alice->charlie fallback dial: %v", err)
	}
	verifyEcho(t, fallbackConn, []byte("happy-eyeballs-relay"))
	if got := ConnectionPathOf(fallbackConn); got != ConnectionPathRelayed {
		t.Fatalf("alice->charlie ConnectionPath = %s, want relayed", got)
	}
	_ = fallbackConn.Close()

	// Subsequent dial within FailureTTL immediately reuses relayed path without stalling on direct.
	cachedFallbackConn, err := aliceDest.DialStream(ctx, net.JoinHostPort(charlieDest.B32(), "7002"))
	if err != nil {
		t.Fatalf("alice->charlie cached fallback dial: %v", err)
	}
	verifyEcho(t, cachedFallbackConn, []byte("cached-relay"))
	if got := ConnectionPathOf(cachedFallbackConn); got != ConnectionPathRelayed {
		t.Fatalf("alice->charlie cached ConnectionPath = %s, want relayed", got)
	}
	_ = cachedFallbackConn.Close()

	// Case 3: Dave (In:1/Out:0 + WithDirectOutbound) publishes ONLY relayed leases (zero IP exposure)
	// while still dialing Bob 0-hop direct!
	daveDest, err := dave.NewDestination(ctx, DedicatedDestinationConfig(
		WithHops(1, 0),
		WithDirectOutbound(150*time.Millisecond),
	))
	if err != nil {
		t.Fatalf("dave NewDestination: %v", err)
	}
	defer daveDest.Close()

	daveLS2, ok := dave.Node().Default().StoredLeaseSet2(daveDest.Hash())
	if !ok {
		t.Fatal("dave local LeaseSet2 not stored")
	}
	for _, gw := range collectTestLease2Gateways(t, daveLS2) {
		if gw == dave.Hash() {
			t.Fatalf("PathDirectOutbound leaked local router hash %x into LeaseSet2", dave.Hash())
		}
	}

	daveConn, err := daveDest.DialStream(ctx, net.JoinHostPort(bobDest.B32(), "7001"))
	if err != nil {
		t.Fatalf("dave->bob direct-outbound dial: %v", err)
	}
	verifyEcho(t, daveConn, []byte("direct-outbound-to-server"))
	if got := ConnectionPathOf(daveConn); got != ConnectionPathDirect {
		t.Fatalf("dave->bob ConnectionPath = %s, want direct", got)
	}
	_ = daveConn.Close()
}

func collectTestLease2Gateways(t *testing.T, set foundation.NetworkDatabaseLeaseSet2) []foundation.Hash {
	t.Helper()
	var gateways []foundation.Hash
	iter := set.Leases()
	for {
		lease, ok, err := iter.Next()
		if err != nil {
			t.Fatalf("iterate LeaseSet2 leases: %v", err)
		}
		if !ok {
			break
		}
		gateways = append(gateways, lease.Gateway)
	}
	return gateways
}

func serveEcho(ln net.Listener, paths chan<- ConnectionPath) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case paths <- ConnectionPathOf(conn):
		default:
		}
		go func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, 256)
			n, readErr := c.Read(buf)
			if readErr == nil && n > 0 {
				_, _ = c.Write(buf[:n])
			}
		}(conn)
	}
}

func verifyEcho(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write echo payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q want %q", got, payload)
	}
}
