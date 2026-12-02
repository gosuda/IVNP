package ivnp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

var (
	errTestLANUnreachable  = errors.New("lan unreachable")
	errTestIVNPUnreachable = errors.New("ivnp unreachable")
	errTestPayloadCorrupt  = errors.New("payload corrupted across migration")
)

func waitCondition(timeout, interval time.Duration, cond func() bool) bool {
	if cond() {
		return true
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-deadline.C:
			return cond()
		case <-ticker.C:
			if cond() {
				return true
			}
		}
	}
}

func loopbackDirectNet(name string, netID uint32, opts ...NetworkOption) NetworkConfig {
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	base := []NetworkOption{
		WithListenTCP(loopback),
		WithAdvertiseTCP(loopback),
		WithDisableSSU2(),
	}
	base = append(base, opts...)
	return NewDirectNetwork(name, netID, base...)
}

type fakeDialEndpoint struct {
	destination.DestinationEndpoint
	dialFn func(ctx context.Context, addr string, localPort uint16) (net.Conn, error)
}

func (f fakeDialEndpoint) DialStream(ctx context.Context, addr string, localPort uint16) (net.Conn, error) {
	return f.dialFn(ctx, addr, localPort)
}

func (f fakeDialEndpoint) ListenStream(context.Context, string) (net.Listener, error) {
	return nil, errors.ErrUnsupported
}

func TestV010DialScheduleValidationAndFastFail(t *testing.T) {
	bound := map[string]struct{}{"lan": {}, "ivnp_net": {}, "i2p": {}}

	validCases := []DialPolicy{
		{},
		{Strategy: DialHappyEyeballs, FallbackDelay: 100 * time.Millisecond},
		{Strategy: DialParallel},
		{Strategy: DialSequential, Networks: []string{"lan", "i2p"}},
		{Legs: []DialLeg{{Network: "lan", After: 0}, {Network: "ivnp_net", After: 0}, {Network: "i2p", After: 100 * time.Millisecond}}, Advance: DialAdvanceFastFail},
		{Legs: []DialLeg{{Network: "lan", After: 50 * time.Millisecond}}, Advance: DialAdvanceTimer},
	}
	for i, p := range validCases {
		if err := validateDialPolicy("DialPolicy", p, bound); err != nil {
			t.Fatalf("valid case %d (%+v) rejected: %v", i, p, err)
		}
	}

	invalidCases := []struct {
		name string
		p    DialPolicy
	}{
		{"InvalidStrategy", DialPolicy{Strategy: DialStrategy(99)}},
		{"NegativeFallbackDelay", DialPolicy{FallbackDelay: -time.Millisecond}},
		{"InvalidAdvance", DialPolicy{Advance: DialAdvanceMode(9)}},
		{"FastFailWithoutLegs", DialPolicy{Advance: DialAdvanceFastFail}},
		{"LegsWithParallel", DialPolicy{Strategy: DialParallel, Legs: []DialLeg{{Network: "lan"}}}},
		{"LegsWithSequential", DialPolicy{Strategy: DialSequential, Legs: []DialLeg{{Network: "lan"}}}},
		{"LegsWithFallbackDelay", DialPolicy{FallbackDelay: 10 * time.Millisecond, Legs: []DialLeg{{Network: "lan"}}}},
		{"LegsWithNetworks", DialPolicy{Networks: []string{"lan"}, Legs: []DialLeg{{Network: "lan"}}}},
		{"EmptyLegNetwork", DialPolicy{Legs: []DialLeg{{Network: ""}}}},
		{"DuplicateLegNetwork", DialPolicy{Legs: []DialLeg{{Network: "lan"}, {Network: "lan", After: time.Millisecond}}}},
		{"UnboundLegNetwork", DialPolicy{Legs: []DialLeg{{Network: "missing"}}}},
		{"NegativeAfter", DialPolicy{Legs: []DialLeg{{Network: "lan", After: -time.Millisecond}}}},
		{"ExcessiveAfter", DialPolicy{Legs: []DialLeg{{Network: "lan", After: 5*time.Minute + time.Second}}}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			var cfgErr *ConfigError
			if err := validateDialPolicy("DialPolicy", tc.p, bound); !errors.As(err, &cfgErr) {
				t.Fatalf("validateDialPolicy(%s) = %v, want *ConfigError", tc.name, err)
			}
		})
	}

	// Verify WithDialSchedule clears Strategy, FallbackDelay, and Networks from DefaultDestinationConfig.
	cfg := DefaultDestinationConfig(WithDialSchedule(DialAdvanceFastFail,
		DialLeg{Network: "lan", After: 0},
		DialLeg{Network: "ivnp_net", After: 0},
		DialLeg{Network: "i2p", After: 100 * time.Millisecond},
	))
	if err := validateDialPolicy("DialPolicy", cfg.DialPolicy, bound); err != nil {
		t.Fatalf("WithDialSchedule over DefaultDestinationConfig failed validation: %v", err)
	}
	if cfg.DialPolicy.FallbackDelay != 0 || cfg.DialPolicy.Strategy != DialHappyEyeballs || len(cfg.DialPolicy.Networks) != 0 {
		t.Fatalf("WithDialSchedule did not clear legacy DialPolicy fields: %+v", cfg.DialPolicy)
	}

	// 1-leg schedule with After > 0 must honor its delay deterministically under virtual time.
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var dialedAt time.Time
		eps1 := []namedEndpoint{{
			name: "lan",
			ep: fakeDialEndpoint{dialFn: func(context.Context, string, uint16) (net.Conn, error) {
				dialedAt = time.Now()
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			}},
		}}
		conn, winNet, err := dialEndpoints(t.Context(), eps1, DialPolicy{
			Legs: []DialLeg{{Network: "lan", After: 40 * time.Millisecond}},
		}, "dummy", 0)
		if err != nil {
			t.Fatalf("1-leg delayed dial failed: %v", err)
		}
		_ = conn.Close()
		if winNet != "lan" {
			t.Fatalf("1-leg winNet = %q, want lan", winNet)
		}
		if elapsed := dialedAt.Sub(start); elapsed != 40*time.Millisecond {
			t.Fatalf("1-leg After delay not honored: elapsed=%v, want 40ms", elapsed)
		}
	})

	// FastFailAdvance wakes next group immediately when all earlier legs fail.
	synctest.Test(t, func(t *testing.T) {
		var i2pStarted time.Time
		epsFast := []namedEndpoint{
			{
				name: "lan",
				ep: fakeDialEndpoint{dialFn: func(context.Context, string, uint16) (net.Conn, error) {
					return nil, errTestLANUnreachable
				}},
			},
			{
				name: "ivnp_net",
				ep: fakeDialEndpoint{dialFn: func(context.Context, string, uint16) (net.Conn, error) {
					return nil, errTestIVNPUnreachable
				}},
			},
			{
				name: "i2p",
				ep: fakeDialEndpoint{dialFn: func(context.Context, string, uint16) (net.Conn, error) {
					i2pStarted = time.Now()
					c1, c2 := net.Pipe()
					_ = c2.Close()
					return c1, nil
				}},
			},
		}
		t0 := time.Now()
		conn, winNet, err := dialEndpoints(t.Context(), epsFast, DialPolicy{
			Advance: DialAdvanceFastFail,
			Legs: []DialLeg{
				{Network: "lan", After: 0},
				{Network: "ivnp_net", After: 0},
				{Network: "i2p", After: 3 * time.Second},
			},
		}, "dummy", 0)
		if err != nil {
			t.Fatalf("FastFailAdvance dial failed: %v", err)
		}
		_ = conn.Close()
		if winNet != "i2p" {
			t.Fatalf("FastFailAdvance winNet = %q, want i2p", winNet)
		}
		if elapsed := i2pStarted.Sub(t0); elapsed != 0 {
			t.Fatalf("FastFailAdvance did not advance immediately: elapsed=%v, want 0", elapsed)
		}
	})
}

func TestV010PortGroupListenAddrsAndComposableTunnels(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// Invalid PortGroup and WithSharedPorts + WithPortGroup conflict fail closed.
	for _, bad := range []string{"   ", "bad:group", "bad|group", "bad\ngroup"} {
		cfg := NewRouterConfig(loopbackDirectNet("lan", 91, WithPortGroup(bad)))
		if _, err := NewRouter(ctx, cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("PortGroup(%q) err = %v, want ErrInvalidConfig", bad, err)
		}
	}
	conflictCfg := NewRouterConfig(
		loopbackDirectNet("lan", 91, WithPortGroup("g1")),
		loopbackDirectNet("ov", 92, WithPortGroup("g1")),
	).With(WithSharedPorts())
	if _, err := NewRouter(ctx, conflictCfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("WithSharedPorts + WithPortGroup err = %v, want ErrInvalidConfig", err)
	}

	// Option B layout: "lan" uses WithSharedPort(), while "ov1" + "ov2" share
	// one ephemeral TCP+UDP port via WithPortGroup("overlay"), and "mob" is OutboundOnly.
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	cfg := NewRouterConfig(
		NewDirectNetwork("lan", 91, WithListen(loopback), WithAdvertise(loopback), WithSharedPort()),
		NewDedicatedNetwork("ov1", 92, WithListen(loopback), WithAdvertise(loopback), WithDisableReseed(), WithPortGroup("overlay")),
		NewDedicatedNetwork("ov2", 93, WithListen(loopback), WithAdvertise(loopback), WithDisableReseed(), WithPortGroup("overlay")),
		NewClientNetwork("mob", 94, WithDisableReseed()),
	)
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := NewRouter(ctx, cfg)
	if err != nil {
		t.Fatalf("NewRouter(Option B): %v", err)
	}
	defer r.Close()

	lanAddrs, err := r.ListenAddrs("lan")
	if err != nil {
		t.Fatalf("ListenAddrs(lan): %v", err)
	}
	ov1Addrs, err := r.ListenAddrs("ov1")
	if err != nil {
		t.Fatalf("ListenAddrs(ov1): %v", err)
	}
	ov2Addrs, err := r.ListenAddrs("ov2")
	if err != nil {
		t.Fatalf("ListenAddrs(ov2): %v", err)
	}
	mobAddrs, err := r.ListenAddrs("mob")
	if err != nil {
		t.Fatalf("ListenAddrs(mob): %v", err)
	}
	if len(mobAddrs) != 0 {
		t.Fatalf("OutboundOnly mob ListenAddrs = %v, want empty", mobAddrs)
	}
	if _, err := r.ListenAddrs("nonexistent"); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("ListenAddrs(nonexistent) = %v, want ErrUnsupportedNetwork", err)
	}

	portOf := func(addrs []TransportAddr, kind TransportKind) uint16 {
		for _, a := range addrs {
			if a.Transport == kind {
				return a.Addr.Port()
			}
		}
		return 0
	}
	lanTCP, lanUDP := portOf(lanAddrs, TransportNTCP2), portOf(lanAddrs, TransportSSU2)
	ov1TCP, ov1UDP := portOf(ov1Addrs, TransportNTCP2), portOf(ov1Addrs, TransportSSU2)
	ov2TCP, ov2UDP := portOf(ov2Addrs, TransportNTCP2), portOf(ov2Addrs, TransportSSU2)
	if lanTCP == 0 || lanUDP == 0 || ov1TCP == 0 || ov1UDP == 0 {
		t.Fatalf("ephemeral ports not resolved: lan=(%d,%d) ov1=(%d,%d)", lanTCP, lanUDP, ov1TCP, ov1UDP)
	}
	if ov1TCP != ov2TCP || ov1UDP != ov2UDP {
		t.Fatalf("PortGroup(overlay) did not share ports: ov1=(%d,%d) ov2=(%d,%d)", ov1TCP, ov1UDP, ov2TCP, ov2UDP)
	}
	if lanTCP == ov1TCP || lanUDP == ov1UDP {
		t.Fatalf("lan collided with PortGroup(overlay): lan=(%d,%d) ov=(%d,%d)", lanTCP, lanUDP, ov1TCP, ov1UDP)
	}

	// Verify composable WithTunnelsOn + WithHopsOn + WithDirectFirstOn in any order.
	poolCustom := TunnelPoolConfig{
		Inbound:  TunnelDirectionConfig{Count: 2, Backup: 2},
		Outbound: TunnelDirectionConfig{Count: 1, Backup: 2},
	}
	c1 := DefaultDestinationConfig(
		WithHopsOn("ov1", 1, 0),
		WithDirectFirstOn("ov1", 200*time.Millisecond),
		WithTunnelsOn("ov1", poolCustom),
	)
	c2 := DefaultDestinationConfig(
		WithTunnelsOn("ov1", poolCustom),
		WithDirectFirstOn("ov1", 200*time.Millisecond),
		WithHopsOn("ov1", 1, 0),
	)
	if c1.NetworkTunnels["ov1"] != c2.NetworkTunnels["ov1"] {
		t.Fatalf("WithTunnelsOn composition not order-independent: c1=%+v c2=%+v", c1.NetworkTunnels["ov1"], c2.NetworkTunnels["ov1"])
	}
	resolved := resolveTunnelPool(defaultDestinationTunnelsForProfile(NetworkProfileDedicated), c1.NetworkTunnels["ov1"], true)
	inboundOK := resolved.Inbound.Hops == 1 && resolved.Inbound.Count == 2 && resolved.Inbound.Backup == 2
	outboundOK := resolved.Outbound.ZeroHop && resolved.Outbound.Count == 1 && resolved.Outbound.Backup == 2
	if !inboundOK || !outboundOK || resolved.Path.Mode != PathDirectFirst || resolved.RenewBefore == 0 {
		t.Fatalf("merged pool lost fields: %+v", resolved)
	}
}

func TestV010FailClosedMigrationDomainAndPolicyPresets(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// Policy preset validation and behavior checks.
	badBalanced := []BalancedRoutePolicyConfig{
		{Hysteresis: -time.Millisecond, MinImproveRatio: 0.25, MaxLossRate: 0.05, FailoverLossRate: 0.10},
		{Hysteresis: 0, MinImproveRatio: math.NaN(), MaxLossRate: 0.05, FailoverLossRate: 0.10},
		{Hysteresis: 0, MinImproveRatio: 1.0, MaxLossRate: 0.05, FailoverLossRate: 0.10},
		{Hysteresis: 0, MinImproveRatio: 0.25, MaxLossRate: -0.01, FailoverLossRate: 0.10},
		{Hysteresis: 0, MinImproveRatio: 0.25, MaxLossRate: 0.20, FailoverLossRate: 0.10},
		{Hysteresis: 0, MinImproveRatio: 0.25, MaxLossRate: 0.05, FailoverLossRate: math.Inf(1)},
	}
	for i, cfg := range badBalanced {
		if err := validateRoutePolicy("Policy", BalancedRoutePolicy(cfg)); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("badBalanced[%d] accepted: %+v", i, cfg)
		}
	}
	if err := validateRoutePolicy("Policy", LowestLatencyRoutePolicy(-time.Millisecond)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative LowestLatencyRoutePolicy accepted")
	}
	if err := validateRoutePolicy("Policy", PreferNetworkOrderRoutePolicy(-time.Millisecond)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative PreferNetworkOrderRoutePolicy accepted")
	}
	if (RouteDecision{}).ShouldMigrate() {
		t.Fatal("zero RouteDecision must mean KeepCurrentRoute")
	}
	if idx, ok := MigrateTo(-1).TargetIndex(); ok || idx != -1 {
		t.Fatalf("MigrateTo(-1) = (%d, %v), want (-1, false)", idx, ok)
	}

	// Verify preset decisions.
	cands := []PathCandidateSnapshot{
		{Network: "lan", PreferenceIdx: 0, Ready: true, Healthy: true, EWMARTT: 10 * time.Millisecond, Samples: 5, LossRate: 0.0},
		{Network: "ivnp_net", PreferenceIdx: 1, Current: true, Ready: true, Healthy: true, EWMARTT: 80 * time.Millisecond, Samples: 5, LossRate: 0.0},
	}
	if dec := BalancedRoutePolicy(DefaultBalancedRoutePolicyConfig()).SelectRoute(cands[1], cands); !dec.ShouldMigrate() {
		t.Fatal("BalancedRoutePolicy should upgrade 80ms -> 10ms")
	}
	if dec := FailoverOnlyRoutePolicy().SelectRoute(cands[1], cands); dec.ShouldMigrate() {
		t.Fatal("FailoverOnlyRoutePolicy must not proactively upgrade healthy route")
	}
	unhealthy := cands[1]
	unhealthy.Healthy = false
	if dec := FailoverOnlyRoutePolicy().SelectRoute(unhealthy, cands); !dec.ShouldMigrate() {
		t.Fatal("FailoverOnlyRoutePolicy must fail over unhealthy route")
	}
	if dec := PreferNetworkOrderRoutePolicy(25*time.Millisecond).SelectRoute(cands[1], cands); !dec.ShouldMigrate() {
		t.Fatal("PreferNetworkOrderRoutePolicy should prefer index 0 over index 1")
	}

	// Router-level Fail-Closed MigrationDomain validation.
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	cfg := NewRouterConfig(
		loopbackDirectNet("lan", 91),
		NewDedicatedNetwork("ov1", 92, WithListenTCP(loopback), WithAdvertiseTCP(loopback), WithDisableSSU2(), WithDisableReseed(), WithIPRestriction(2)),
		NewDedicatedNetwork("ov2", 93, WithListenTCP(loopback), WithAdvertiseTCP(loopback), WithDisableSSU2(), WithDisableReseed(), WithIPRestriction(2)),
		NewDedicatedNetwork("ov_noip", 94, WithListenTCP(loopback), WithAdvertiseTCP(loopback), WithDisableSSU2(), WithDisableReseed(), WithIPRestriction(0)),
	)
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := NewRouter(ctx, cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()

	badDomains := []struct {
		name string
		opts []DestinationOption
	}{
		{"EmptyName", []DestinationOption{WithMigrationDomain(MigrationDomain{Name: "", Networks: []string{"lan", "ov1"}})}},
		{"TooFewNetworks", []DestinationOption{WithMigrationDomain(MigrationDomain{Name: "d", Networks: []string{"lan"}})}},
		{"DuplicateDomainName", []DestinationOption{
			WithMigrationDomain(MigrationDomain{Name: "dup", Networks: []string{"lan", "ov1"}}),
			WithMigrationDomain(MigrationDomain{Name: "dup", Networks: []string{"ov2", "ov_noip"}}),
		}},
		{"OverlappingNetworks", []DestinationOption{
			WithMigrationDomain(MigrationDomain{Name: "d1", Networks: []string{"lan", "ov1"}}),
			WithMigrationDomain(MigrationDomain{Name: "d2", Networks: []string{"ov1", "ov2"}}),
		}},
		{"RequireRelayedRejectsDirectProfile", []DestinationOption{
			WithMigrationDomain(MigrationDomain{Name: "anon", Networks: []string{"lan", "ov1"}, RequireRelayed: true}),
		}},
		{"RequireRelayedRejectsDisableIPRestriction", []DestinationOption{
			WithMigrationDomain(MigrationDomain{Name: "anon", Networks: []string{"ov1", "ov_noip"}, RequireRelayed: true}),
		}},
		{"RequireRelayedRejectsDirectFirst", []DestinationOption{
			WithDirectFirstOn("ov1"),
			WithMigrationDomain(MigrationDomain{Name: "anon", Networks: []string{"ov1", "ov2"}, RequireRelayed: true}),
		}},
		{"MinHopsRejectsDirectFirst", []DestinationOption{
			WithDirectFirstOn("ov1"),
			WithMigrationDomain(MigrationDomain{Name: "anon", Networks: []string{"ov1", "ov2"}, MinInboundHops: 1, MinOutboundHops: 1}),
		}},
		{"MinHopsExceedsConfiguredHops", []DestinationOption{
			WithHopsOn("ov1", 1, 1),
			WithHopsOn("ov2", 3, 3),
			WithMigrationDomain(MigrationDomain{Name: "anon", Networks: []string{"ov1", "ov2"}, MinInboundHops: 3, MinOutboundHops: 3}),
		}},
		{"InvalidPresetConfig", []DestinationOption{
			WithMigrationDomain(MigrationDomain{Name: "d", Networks: []string{"lan", "ov1"}, Policy: LowestLatencyRoutePolicy(-time.Second)}),
		}},
	}
	for _, tc := range badDomains {
		t.Run(tc.name, func(t *testing.T) {
			opts := append([]DestinationOption{WithReadyMode(ReadyAsync)}, tc.opts...)
			d, err := r.NewDestination(ctx, DefaultDestinationConfig(opts...))
			if d != nil {
				_ = d.Close()
			}
			var cfgErr *ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("NewDestination(%s) err = %v, want *ConfigError", tc.name, err)
			}
		})
	}

	// ListenNetwork / ListenContext targeting a single member of a MigrationDomain must fail closed.
	dest, err := r.NewDestination(ctx, DefaultDestinationConfig(
		WithReadyMode(ReadyAsync),
		WithNetworks("lan", "ov1", "ov2"),
		WithMigrationDomain(MigrationDomain{Name: "mesh", Networks: []string{"lan", "ov1"}}),
	))
	if err != nil {
		t.Fatalf("NewDestination(valid domain): %v", err)
	}
	defer dest.Close()
	if ln, err := dest.ListenNetwork(ctx, "lan", ":4243"); err == nil {
		_ = ln.Close()
		t.Fatal("ListenNetwork on domain member must fail closed")
	} else {
		var cfgErr *ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("ListenNetwork on domain member err = %v, want *ConfigError", err)
		}
	}
	if ln, err := dest.ListenContext(ctx, "ov1-stream", ":4243"); err == nil {
		_ = ln.Close()
		t.Fatal("ListenContext on domain member-stream must fail closed")
	}
	// Standalone network ListenNetwork still works.
	ln, err := dest.ListenNetwork(ctx, "ov2", ":4243")
	if err != nil {
		t.Fatalf("ListenNetwork on standalone ov2 failed: %v", err)
	}
	_ = ln.Close()
}

func TestV010StreamResetAndZeroResourceLeak(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	newRouter := func() *Router {
		cfg := NewRouterConfig(loopbackDirectNet("lan", 95))
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}
	rA := newRouter()
	rB := newRouter()
	riA, err := rA.ExportLocalRouterInfo("lan")
	if err != nil {
		t.Fatal(err)
	}
	riB, err := rB.ExportLocalRouterInfo("lan")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rA.ImportRouterInfo(ctx, "lan", riB); err != nil {
		t.Fatal(err)
	}
	if _, err := rB.ImportRouterInfo(ctx, "lan", riA); err != nil {
		t.Fatal(err)
	}
	if err := rA.WaitReadyNetwork(ctx, "lan"); err != nil {
		t.Fatal(err)
	}
	if err := rB.WaitReadyNetwork(ctx, "lan"); err != nil {
		t.Fatal(err)
	}

	srv, err := rA.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, err := rB.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ln, err := srv.ListenStream(ctx, ":5001")
	if err != nil {
		t.Fatal(err)
	}

	acceptedCh := make(chan net.Conn, 1)
	acceptErrCh := make(chan error, 1)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		c, aErr := ln.Accept()
		if aErr != nil {
			acceptErrCh <- aErr
			return
		}
		acceptedCh <- c
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
	})

	clientConn, err := cli.DialStream(ctx, srv.B32()+":5001")
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}
	var serverConn net.Conn
	select {
	case serverConn = <-acceptedCh:
	case aErr := <-acceptErrCh:
		t.Fatalf("Accept: %v", aErr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for server Accept")
	}
	defer serverConn.Close()

	// Call Reset() WITHOUT calling Close() and verify peer observes ErrStreamReset and zero resource leak.
	resetter, ok := clientConn.(interface{ Reset() error })
	if !ok {
		t.Fatal("streamConn does not expose Reset() error")
	}
	if err := resetter.Reset(); err != nil {
		t.Fatalf("Reset(): %v", err)
	}
	cli.mu.Lock()
	leaked := len(cli.resources)
	cli.mu.Unlock()
	if leaked != 0 {
		t.Fatalf("Destination.resources leaked %d entries after Reset()", leaked)
	}
	// Subsequent Close() after Reset() must be a safe no-op.
	if err := clientConn.Close(); err != nil {
		t.Fatalf("Close() after Reset(): %v", err)
	}

	_ = serverConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 32)
	if _, err := serverConn.Read(buf); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("peer Read after Reset() err = %v, want ErrStreamReset", err)
	}
}

func TestV010SocketControlHooksAndValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	noopA := func(string, string, syscall.RawConn) error { return nil }
	noopB := func(string, string, syscall.RawConn) error { return nil }

	// Conflicting WithSocketControl on shared port group fails closed.
	conflictShared := NewRouterConfig(
		NewDirectNetwork("a", 91, WithListen(loopback), WithAdvertise(loopback), WithSocketControl(noopA)),
		NewDirectNetwork("b", 92, WithListen(loopback), WithAdvertise(loopback), WithSocketControl(noopB)),
	).With(WithSharedPorts())
	if _, err := NewRouter(ctx, conflictShared); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("conflicting SocketControl with SharedPorts err = %v, want ErrInvalidConfig", err)
	}

	// Conflicting WithSocketControl on explicit non-zero Bind collision fails closed.
	fixed := reserveLoopbackTCPPort(t)
	conflictBind := NewRouterConfig(
		NewDirectNetwork("a", 91, WithListenTCP(fixed), WithAdvertiseTCP(fixed), WithDisableSSU2(), WithSocketControl(noopA)),
		NewDirectNetwork("b", 92, WithListenTCP(fixed), WithAdvertiseTCP(fixed), WithDisableSSU2()),
	)
	if _, err := NewRouter(ctx, conflictBind); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("conflicting SocketControl on explicit Bind err = %v, want ErrInvalidConfig", err)
	}

	// WithAllNetworks(WithSocketControl(fn)) + WithSharedPorts() shares ONE runtime and invokes fn on TCP+UDP listen & dials.
	var listenCalls, tcpDialCalls, udpDialCalls atomic.Int32
	sharedCtrl := func(network, address string, _ syscall.RawConn) error {
		switch network {
		case "tcp", "tcp4", "tcp6":
			if address == "" || address == "127.0.0.1:0" {
				listenCalls.Add(1)
			} else {
				tcpDialCalls.Add(1)
			}
		case "udp", "udp4", "udp6":
			if address == "" || address == "127.0.0.1:0" {
				listenCalls.Add(1)
			} else {
				udpDialCalls.Add(1)
			}
		}
		return nil
	}

	r1Cfg := NewRouterConfig(
		NewDirectNetwork("lan1", 91, WithListen(loopback), WithAdvertise(loopback)),
		NewDirectNetwork("lan2", 92, WithListen(loopback), WithAdvertise(loopback)),
	).With(WithSharedPorts(), WithAllNetworks(WithSocketControl(sharedCtrl)))
	r1Cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	r1, err := NewRouter(ctx, r1Cfg)
	if err != nil {
		t.Fatalf("NewRouter with shared SocketControl: %v", err)
	}
	defer r1.Close()

	if listenCalls.Load() < 2 {
		t.Fatalf("expected TCP and UDP listen SocketControl calls >= 2, got %d", listenCalls.Load())
	}

	// OutboundOnly connected UDP + reseed HTTP dial invoke SocketControl.
	var outboundControlCalls atomic.Int32
	reseedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer reseedSrv.Close()

	outboundCtrl := func(network, address string, _ syscall.RawConn) error {
		outboundControlCalls.Add(1)
		return nil
	}
	// Create client router using OutboundOnly UDP + SocketControl (1-hop inbound via r1, 0-hop outbound)
	// and connect to r1 after setupCtx is canceled to verify ConnectedUDPSocket uses its own lifecycle ctx.
	clientCfg := NewRouterConfig(
		NewClientNetwork("lan1", 91,
			WithDisableNTCP2(),
			WithDisableReseed(),
			WithIPRestriction(0),
			WithBucketSubnetQuota(0),
			WithNetDBConfig(NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
			WithSocketControl(outboundCtrl),
		),
	)
	clientCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	setupCtx, setupCancel := context.WithTimeout(ctx, 10*time.Second)
	rClient, err := NewRouter(setupCtx, clientCfg)
	setupCancel() // cancel setup ctx immediately to verify ConnectedUDPSocket does NOT capture setup ctx
	if err != nil {
		t.Fatalf("NewRouter(OutboundOnly + SocketControl): %v", err)
	}
	defer rClient.Close()

	r2Cfg := NewRouterConfig(
		NewDirectNetwork("lan1", 91, WithListen(loopback), WithAdvertise(loopback)),
	)
	r2Cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	r2, err := NewRouter(ctx, r2Cfg)
	if err != nil {
		t.Fatalf("NewRouter r2: %v", err)
	}
	defer r2.Close()

	ri1, err := r1.ExportLocalRouterInfo("lan1")
	if err != nil {
		t.Fatal(err)
	}
	ri2, err := r2.ExportLocalRouterInfo("lan1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r1.ImportRouterInfo(ctx, "lan1", ri2); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.ImportRouterInfo(ctx, "lan1", ri1); err != nil {
		t.Fatal(err)
	}
	if _, err := rClient.ImportRouterInfo(ctx, "lan1", ri1); err != nil {
		t.Fatal(err)
	}
	if _, err := rClient.ImportRouterInfo(ctx, "lan1", ri2); err != nil {
		t.Fatal(err)
	}
	dst1, err := r1.NewDestination(ctx, DestinationConfig{Networks: []string{"lan1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer dst1.Close()
	dstC, err := rClient.NewDestination(ctx, DestinationConfig{Networks: []string{"lan1"}, DialOnly: true, ReadyMode: ReadyAsync})
	if err != nil {
		t.Fatal(err)
	}
	defer dstC.Close()
	ln1, err := dst1.ListenStream(ctx, ":5002")
	if err != nil {
		t.Fatal(err)
	}
	ln1Done := make(chan struct{})
	go func() {
		defer close(ln1Done)
		if c, aErr := ln1.Accept(); aErr == nil {
			_ = c.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln1.Close()
		<-ln1Done
	})
	c, err := dstC.DialStream(ctx, dst1.B32()+":5002")
	if err != nil {
		t.Fatalf("OutboundOnly UDP DialStream after setupCtx canceled: %v", err)
	}
	_ = c.Close()
	if outboundControlCalls.Load() == 0 {
		t.Fatal("OutboundOnly connected UDP dial did not invoke SocketControlFunc")
	}

	// Verify reseed HTTP client uses SocketControlFunc when HTTPClient is nil.
	reseedCtrlCalled := make(chan struct{}, 1)
	reseedCfg := NewRouterConfig(
		NewDedicatedNetwork("rs", 96,
			WithOutboundOnly(),
			WithReseedURLs(reseedSrv.URL+"/i2pseeds.su3?netid=96"),
			WithSocketControl(func(network, address string, _ syscall.RawConn) error {
				select {
				case reseedCtrlCalled <- struct{}{}:
				default:
				}
				return nil
			}),
		),
	)
	reseedCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	rReseed, err := NewRouter(ctx, reseedCfg)
	if err != nil {
		t.Fatalf("NewRouter(reseed SocketControl): %v", err)
	}
	defer rReseed.Close()
	select {
	case <-reseedCtrlCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("reseed HTTP client did not invoke SocketControlFunc")
	}
}

func TestV010UpdateAdvertisedAddrs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	cfg := NewRouterConfig(
		NewDirectNetwork("lan", 91, WithListen(loopback), WithAdvertise(loopback)),
		NewDedicatedNetwork("pub", 92, WithListenTCP(netip.MustParseAddrPort("0.0.0.0:0")), WithDisableSSU2(), WithDisableReseed(), WithPeerAddressPolicy(PeerAddressPolicyPublicOnly)),
		NewClientNetwork("mob", 93, WithDisableReseed()),
	)
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := NewRouter(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	lanBound, err := r.ListenAddrs("lan")
	if err != nil || len(lanBound) < 2 {
		t.Fatalf("ListenAddrs(lan) = %v, %v", lanBound, err)
	}
	var boundTCPPort, boundUDPPort uint16
	for _, a := range lanBound {
		if a.Transport == TransportNTCP2 {
			boundTCPPort = a.Addr.Port()
		}
		if a.Transport == TransportSSU2 {
			boundUDPPort = a.Addr.Port()
		}
	}

	// Concurrent ExportLocalRouterInfo readers must never see an empty snapshot during updates.
	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup
	var emptySnapshots atomic.Int32
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		for {
			select {
			case <-stopReaders:
				return
			default:
				raw, expErr := r.ExportLocalRouterInfo("lan")
				if expErr != nil || len(raw) == 0 {
					emptySnapshots.Add(1)
				}
			}
		}
	}()

	// Update with Port == 0 -> resolves from bound TCP & UDP listeners.
	newIP := netip.MustParseAddr("192.168.55.10")
	if err := r.UpdateAdvertisedAddrs(ctx, "lan", []TransportAddr{
		{Transport: TransportNTCP2, Addr: netip.AddrPortFrom(newIP, 0)},
		{Transport: TransportSSU2, Addr: netip.AddrPortFrom(newIP, 0)},
	}); err != nil {
		t.Fatalf("UpdateAdvertisedAddrs(lan): %v", err)
	}
	close(stopReaders)
	readerWG.Wait()
	if emptySnapshots.Load() != 0 {
		t.Fatalf("concurrent readers observed %d empty snapshots", emptySnapshots.Load())
	}

	raw, err := r.ExportLocalRouterInfo("lan")
	if err != nil {
		t.Fatal(err)
	}
	ri, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		t.Fatalf("NetworkDatabaseParseRouterInfo: %v", err)
	}
	foundNTCP2, foundSSU2 := false, false
	addrs := ri.Addresses()
	for {
		addr, ok, iterErr := addrs.Next()
		if iterErr != nil {
			t.Fatal(iterErr)
		}
		if !ok {
			break
		}
		opts := make(map[string]string)
		it := addr.Options.Iterator()
		for {
			k, v, hasMore, mErr := it.Next()
			if mErr != nil {
				t.Fatal(mErr)
			}
			if !hasMore {
				break
			}
			opts[string(k)] = string(v)
		}
		style := string(addr.TransportStyle)
		host := opts["host"]
		port := opts["port"]
		caps := opts["caps"]
		if bytes.ContainsAny([]byte(caps), "46") {
			t.Fatalf("transport %s retained family caps %q after UpdateAdvertisedAddrs", style, caps)
		}
		if style == "NTCP2" && host == "192.168.55.10" && port == itoaPort(boundTCPPort) {
			foundNTCP2 = true
		}
		isSSU := style == "SSU2" || style == "SSU"
		if isSSU && host == "192.168.55.10" && port == itoaPort(boundUDPPort) {
			foundSSU2 = true
		}
	}
	if !foundNTCP2 || !foundSSU2 {
		t.Fatalf("updated addresses missing in RouterInfo: ntcp2=%v ssu2=%v", foundNTCP2, foundSSU2)
	}

	// Atomic rejection cases.
	badUpdates := []struct {
		name  string
		net   string
		addrs []TransportAddr
		want  error
	}{
		{"EmptySlice", "lan", nil, ErrInvalidConfig},
		{"InvalidTransport", "lan", []TransportAddr{{Transport: "bogus", Addr: netip.MustParseAddrPort("192.168.1.1:1234")}}, ErrInvalidConfig},
		{"DuplicateTransport", "lan", []TransportAddr{
			{Transport: TransportNTCP2, Addr: netip.MustParseAddrPort("192.168.1.1:1234")},
			{Transport: TransportNTCP2, Addr: netip.MustParseAddrPort("192.168.1.2:1234")},
		}, ErrInvalidConfig},
		{"WrongFamilyIPv6OnIPv4", "lan", []TransportAddr{{Transport: TransportNTCP2, Addr: netip.MustParseAddrPort("[2001:db8::1]:1234")}}, ErrInvalidConfig},
		{"UnspecifiedIP", "lan", []TransportAddr{{Transport: TransportNTCP2, Addr: netip.MustParseAddrPort("0.0.0.0:1234")}}, ErrInvalidConfig},
		{"LinkLocalIP", "lan", []TransportAddr{{Transport: TransportNTCP2, Addr: netip.MustParseAddrPort("169.254.1.1:1234")}}, ErrInvalidConfig},
		{"DisabledTransport", "lan", []TransportAddr{{Transport: TransportVTLS, Addr: netip.MustParseAddrPort("192.168.1.1:1234")}}, ErrInvalidConfig},
		{"OutboundOnlyNetwork", "mob", []TransportAddr{{Transport: TransportNTCP2, Addr: netip.MustParseAddrPort("192.168.1.1:1234")}}, ErrInvalidConfig},
		{"PrivateIPOnPublicOnly", "pub", []TransportAddr{{Transport: TransportNTCP2, Addr: netip.MustParseAddrPort("192.168.1.1:0")}}, ErrInvalidConfig},
		{"UnknownNetwork", "unknown", []TransportAddr{{Transport: TransportNTCP2, Addr: netip.MustParseAddrPort("192.168.1.1:0")}}, ErrUnsupportedNetwork},
	}
	for _, tc := range badUpdates {
		t.Run(tc.name, func(t *testing.T) {
			if err := r.UpdateAdvertisedAddrs(ctx, tc.net, tc.addrs); !errors.Is(err, tc.want) {
				t.Fatalf("UpdateAdvertisedAddrs(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func itoaPort(port uint16) string {
	return net.JoinHostPort("", "")[1:] + func() string {
		if port == 0 {
			return "0"
		}
		var b [5]byte
		i := len(b)
		for port > 0 {
			i--
			b[i] = byte('0' + port%10)
			port /= 10
		}
		return string(b[i:])
	}()
}

func TestV010CrossNetworkRoamingLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	// Two routers, each with 3 independent direct loopback networks:
	// "netA" and "netB" inside MigrationDomain "device-mesh", plus isolated "netC".
	newMeshRouter := func() *Router {
		cfg := NewRouterConfig(
			loopbackDirectNet("netA", 101),
			loopbackDirectNet("netB", 102),
			loopbackDirectNet("netC", 103),
		)
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}

	routerAlice := newMeshRouter()
	routerBob := newMeshRouter()

	for _, netName := range []string{"netA", "netB", "netC"} {
		riA, err := routerAlice.ExportLocalRouterInfo(netName)
		if err != nil {
			t.Fatalf("export alice %s: %v", netName, err)
		}
		riB, err := routerBob.ExportLocalRouterInfo(netName)
		if err != nil {
			t.Fatalf("export bob %s: %v", netName, err)
		}
		if _, err := routerAlice.ImportRouterInfo(ctx, netName, riB); err != nil {
			t.Fatalf("import bob->alice %s: %v", netName, err)
		}
		if _, err := routerBob.ImportRouterInfo(ctx, netName, riA); err != nil {
			t.Fatalf("import alice->bob %s: %v", netName, err)
		}
		if err := routerAlice.WaitReadyNetwork(ctx, netName); err != nil {
			t.Fatalf("alice %s ready: %v", netName, err)
		}
		if err := routerBob.WaitReadyNetwork(ctx, netName); err != nil {
			t.Fatalf("bob %s ready: %v", netName, err)
		}
	}

	// Use PreferNetworkOrderRoutePolicy so NetworkChangeDown("netA") fails over to netB,
	// and NetworkChangeUp("netA") proactively upgrades back to netA!
	destCfg := DefaultDestinationConfig(
		WithReadyMode(ReadyBlocking),
		WithNetworks("netA", "netB", "netC"),
		WithDialSchedule(DialAdvanceFastFail,
			DialLeg{Network: "netA", After: 0},
			DialLeg{Network: "netB", After: 0},
		),
		WithMigrationDomain(MigrationDomain{
			Name:     "device-mesh",
			Networks: []string{"netA", "netB"},
			Policy:   PreferNetworkOrderRoutePolicy(10 * time.Millisecond),
		}),
	)

	bob, err := routerBob.NewDestination(ctx, destCfg)
	if err != nil {
		t.Fatalf("bob NewDestination: %v", err)
	}
	defer bob.Close()
	alice, err := routerAlice.NewDestination(ctx, destCfg)
	if err != nil {
		t.Fatalf("alice NewDestination: %v", err)
	}
	defer alice.Close()

	ln, err := bob.ListenStream(ctx, ":6100")
	if err != nil {
		t.Fatalf("bob ListenStream: %v", err)
	}

	// (a) Simultaneous netA@0ms + netB@0ms single-tunnelConn dial produces EXACTLY ONE Accept() on Bob.
	var acceptCount atomic.Int32
	acceptCh := make(chan net.Conn, 4)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			acceptCount.Add(1)
			acceptCh <- c
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
	})

	// First dial using explicit netA@0ms + netB@0ms racing!
	aConn, err := alice.DialStream(ctx, bob.B32()+":6100")
	if err != nil {
		t.Fatalf("alice DialStream: %v", err)
	}
	defer aConn.Close()

	var bConn net.Conn
	select {
	case bConn = <-acceptCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Bob Accept")
	}
	defer bConn.Close()

	// Exchange initial ping to verify bidirectional flow & give duplicate SYN time to arrive (must be deduped).
	_ = aConn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = bConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := aConn.Write([]byte("hello-initial")); err != nil {
		t.Fatalf("initial write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := bConn.Read(buf)
	if err != nil || string(buf[:n]) != "hello-initial" {
		t.Fatalf("initial read = (%q, %v)", string(buf[:n]), err)
	}
	if _, err := bConn.Write([]byte("ack-initial")); err != nil {
		t.Fatalf("initial reply: %v", err)
	}
	n, err = aConn.Read(buf)
	if err != nil || string(buf[:n]) != "ack-initial" {
		t.Fatalf("initial reply read = (%q, %v)", string(buf[:n]), err)
	}
	_ = aConn.SetDeadline(time.Time{})
	_ = bConn.SetDeadline(time.Time{})
	// Bounded negative probe: no duplicate Accept may arrive from the losing race leg.
	select {
	case dup := <-acceptCh:
		_ = dup.Close()
		t.Fatalf("simultaneous multi-leg dial produced unexpected duplicate Accept()")
	case <-time.After(150 * time.Millisecond):
	}
	if got := acceptCount.Load(); got != 1 {
		t.Fatalf("simultaneous multi-leg dial produced %d Accept() calls, want 1", got)
	}

	initInfo, ok := ConnInfo(aConn)
	if !ok {
		t.Fatal("ConnInfo returned false")
	}
	downNet := initInfo.Network
	otherNet := "netB"
	if downNet == "netB" {
		otherNet = "netA"
	}

	// (b) Trigger zero-RTO failover via NotifyNetworkChange(NetworkChangeDown, [downNet], ResetConnections: true).
	// Wait for the standby sibling network session to be established on both ends before dropping downNet.
	if !waitCondition(5*time.Second, 15*time.Millisecond, func() bool {
		mA, errA := routerAlice.Metrics(otherNet)
		mB, errB := routerBob.Metrics(otherNet)
		return errA == nil && errB == nil && mA.Transport.NTCP2Sessions > 0 && mB.Transport.NTCP2Sessions > 0
	}) {
		t.Fatalf("standby network %s did not establish transport sessions before failover", otherNet)
	}
	if err := routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{
		Kind:             NetworkChangeDown,
		Networks:         []string{downNet},
		ResetConnections: true,
	}); err != nil {
		t.Fatalf("NotifyNetworkChange(Down): %v", err)
	}
	// Concurrent burst NotifyNetworkChange calls must coalesce without deadlock.
	var burstWG sync.WaitGroup
	for range 8 {
		burstWG.Add(1)
		go func() {
			defer burstWG.Done()
			_ = routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{
				Kind:     NetworkChangeTopology,
				Networks: []string{otherNet},
			})
		}()
	}
	burstWG.Wait()

	// Wait for Alice's ConnInfo to reflect migration onto otherNet.
	migrated := waitCondition(5*time.Second, 25*time.Millisecond, func() bool {
		info, _ := ConnInfo(aConn)
		return info.Network == otherNet && info.Migrations >= 1
	})
	if !migrated {
		info, _ := ConnInfo(aConn)
		t.Fatalf("stream did not fail over to %s: ConnInfo=%+v", otherNet, info)
	}

	// Verify zero-loss bidirectional transfer after migration (also exercises responder return-path switching on Bob!).
	payload := make([]byte, 32*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	_ = aConn.SetDeadline(time.Now().Add(10 * time.Second))
	_ = bConn.SetDeadline(time.Now().Add(10 * time.Second))
	echoErrCh := make(chan error, 1)
	go func() {
		recv := make([]byte, len(payload))
		if _, rErr := io.ReadFull(bConn, recv); rErr != nil {
			echoErrCh <- rErr
			return
		}
		if !bytes.Equal(recv, payload) {
			echoErrCh <- errTestPayloadCorrupt
			return
		}
		_, wErr := bConn.Write(recv)
		echoErrCh <- wErr
	}()
	if _, err := aConn.Write(payload); err != nil {
		t.Fatalf("post-migration write: %v", err)
	}
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(aConn, echoed); err != nil {
		t.Fatalf("post-migration read: %v", err)
	}
	if err := <-echoErrCh; err != nil {
		t.Fatalf("bob echo across migration: %v", err)
	}
	_ = aConn.SetDeadline(time.Time{})
	_ = bConn.SetDeadline(time.Time{})
	if !bytes.Equal(echoed, payload) {
		t.Fatal("echoed bytes differed after migration")
	}

	// Verify target network registry recorded failover migration (single-owner accounting).
	targetMetrics, err := routerAlice.Metrics(otherNet)
	if err != nil {
		t.Fatal(err)
	}
	if targetMetrics.Route.Failovers == 0 || targetMetrics.Route.Migrations == 0 {
		t.Fatalf("expected target %s Route.Failovers > 0, got %+v", otherNet, targetMetrics.Route)
	}

	// (c) Verify NetworkChangeUp recovers netA and PreferNetworkOrderRoutePolicy upgrades back to netA!
	if downNet == "netA" {
		if err := routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{
			Kind:     NetworkChangeUp,
			Networks: []string{"netA"},
		}); err != nil {
			t.Fatalf("NotifyNetworkChange(Up): %v", err)
		}
		// Drain Bob continuously while Alice sends keepalive bytes so no tight read deadline
		// can stall or drop bytes under CI CPU jitter during the 2s upgrade cooldown.
		drainDone := make(chan struct{})
		go func() {
			defer close(drainDone)
			var scratch [64]byte
			for {
				if _, rErr := bConn.Read(scratch[:]); rErr != nil {
					return
				}
			}
		}()
		upgraded := waitCondition(10*time.Second, 50*time.Millisecond, func() bool {
			_ = aConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = aConn.Write([]byte("u"))
			info, _ := ConnInfo(aConn)
			return info.Network == "netA" && info.Migrations >= 2
		})
		_ = aConn.SetWriteDeadline(time.Time{})
		_ = bConn.SetReadDeadline(time.Now())
		<-drainDone
		_ = bConn.SetReadDeadline(time.Time{})
		if !upgraded {
			info, _ := ConnInfo(aConn)
			t.Fatalf("stream did not upgrade back to netA after NetworkChangeUp: ConnInfo=%+v", info)
		}
		netAMetrics, err := routerAlice.Metrics("netA")
		if err != nil {
			t.Fatal(err)
		}
		if netAMetrics.Route.Upgrades == 0 {
			t.Fatalf("expected netA Route.Upgrades > 0, got %+v", netAMetrics.Route)
		}
	}

	// (d) Unidirectional upload + graceful Close() after killing active network (tail-of-upload / FlagClose return-path switch).
	// Ensure both netA and netB are up first.
	_ = routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{Kind: NetworkChangeUp, Networks: []string{"netA", "netB"}})
	uConn, err := alice.DialStream(ctx, bob.B32()+":6100")
	if err != nil {
		t.Fatalf("unidirectional dial: %v", err)
	}
	var bUConn net.Conn
	select {
	case bUConn = <-acceptCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for unidirectional Accept")
	}
	defer bUConn.Close()
	uInfo, _ := ConnInfo(uConn)
	uDown := uInfo.Network
	// Start upload, drop active network mid-upload, finish upload and Close() cleanly.
	chunk := bytes.Repeat([]byte("Z"), 8192)
	if _, err := uConn.Write(chunk); err != nil {
		t.Fatalf("upload chunk 1: %v", err)
	}
	if err := routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{
		Kind:             NetworkChangeDown,
		Networks:         []string{uDown},
		ResetConnections: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := uConn.Write(chunk); err != nil {
		t.Fatalf("upload chunk 2 after failover: %v", err)
	}
	if err := uConn.Close(); err != nil {
		t.Fatalf("unidirectional Close after failover: %v", err)
	}
	_ = bUConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	received, err := io.ReadAll(bUConn)
	if err != nil {
		t.Fatalf("bob ReadAll on unidirectional upload: %v", err)
	}
	if len(received) != 2*len(chunk) {
		t.Fatalf("bob received %d bytes, want %d", len(received), 2*len(chunk))
	}

	// (e) Pinned DialNetwork("netB") must NEVER migrate onto netA even when netB goes down.
	_ = routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{Kind: NetworkChangeUp, Networks: []string{"netA", "netB"}})
	pinnedConn, err := alice.DialNetwork(ctx, "netB", bob.B32()+":6100")
	if err != nil {
		t.Fatalf("DialNetwork(netB): %v", err)
	}
	defer pinnedConn.Close()
	select {
	case c := <-acceptCh:
		defer c.Close()
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for pinned Accept")
	}
	if err := routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{
		Kind:     NetworkChangeDown,
		Networks: []string{"netB"},
	}); err != nil {
		t.Fatal(err)
	}
	// Bounded negative probe: pinned connection must stay on netB after netB down notification.
	<-time.After(250 * time.Millisecond)
	pInfo, _ := ConnInfo(pinnedConn)
	if pInfo.Network != "netB" || pInfo.Migrations != 0 {
		t.Fatalf("pinned DialNetwork connection migrated unexpectedly: %+v", pInfo)
	}

	// (f) Cross-domain isolation: standalone netC traffic must stay on netC and never enter device-mesh.
	netCConn, err := alice.DialNetwork(ctx, "netC", bob.B32()+":6100")
	if err != nil {
		t.Fatalf("DialNetwork(netC): %v", err)
	}
	defer netCConn.Close()
	select {
	case c := <-acceptCh:
		defer c.Close()
		bInfo, _ := ConnInfo(c)
		if bInfo.Network != "netC" {
			t.Fatalf("isolated netC accepted as %q, want netC", bInfo.Network)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for netC Accept")
	}

	// Validate NotifyNetworkChange error cases.
	if err := routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{Kind: NetworkChangeDown}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NetworkChangeDown with empty Networks = %v, want ErrInvalidConfig", err)
	}
	if err := routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{Kind: NetworkChangeTopology, Networks: []string{"missing"}}); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("NotifyNetworkChange unknown network = %v, want ErrUnsupportedNetwork", err)
	}
	if err := routerAlice.NotifyNetworkChange(ctx, NetworkChangeEvent{Kind: NetworkChangeKind(99)}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NotifyNetworkChange invalid kind = %v, want ErrInvalidConfig", err)
	}
}
