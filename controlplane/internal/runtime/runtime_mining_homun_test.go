package noderuntime

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sched"
	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/simnet"
	"gosuda.org/ivnp/state"
)

// TestClientDestinationRejectsUnencryptedWithAccessControls reproduces a
// fail-open privacy/policy bug in createClientDestination: when
// spec.Policy.Encrypted is false, non-empty Secret, DHClients, or PSKClients
// are silently discarded and a public LeaseSet2 is created instead of
// returning ErrDestinationPolicy (unlike DestinationPolicy.Validate()).
func miningDaemonTestConfig(t *homun.T) state.ConfigurationOperating {
	t.Helper()
	base := t.TempDir()
	return state.ConfigurationOperating{
		StatePath: filepath.Join(base, "router.state"),
		KeyPath:   filepath.Join(base, "router.keys"),
		Network:   state.ConfigurationNetwork{ID: 2, IPv4: true},
		Router:    state.ConfigurationRouter{Transit: true, Version: "0.9.70"},
		State:     state.ConfigurationState{MaxBytes: 1 << 20, MaxDestinations: 16, MaxNameBytes: 64},
		NetDB:     state.ConfigurationNetDB{BucketCapacity: 4, LookupCapacity: 8},
		Tunnel: state.ConfigurationTunnel{
			Hops: 1, ExploratoryInboundTarget: 1, ExploratoryOutboundTarget: 1, ExploratoryPoolCapacity: 4,
			ClientInboundTarget: 1, ClientOutboundTarget: 1, ClientPoolCapacity: 4, BuildPendingCapacity: 4,
			Lifetime: 10 * time.Minute, RenewBefore: 10 * time.Second, MaintenanceInterval: time.Minute,
			BandwidthRateBytesPerSecond: 64 * 1024,
		},
		NTCP2: state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 12345}, MaxSessions: 4},
	}
}

func TestClientDestinationRejectsUnencryptedWithAccessControls(t *testing.T) {
	outerT := t
	homun.Check(t, func(t *homun.T) {
		field := t.Draw("field", gen.IntRange(0, 2))
		t.CoverOneOf("field", 15, field, 0, 1, 2)

		now := uint64(time.Now().UnixMilli())
		flood := daemonProductionFloodfill(outerT, now)
		network := newDaemonMemoryNetwork(flood, func() uint64 { return uint64(time.Now().UnixMilli()) })
		cfg := miningDaemonTestConfig(t)
		cfg.StateDir = filepath.Dir(cfg.StatePath)
		cfg.Tunnel.Enabled = true
		cfg.NTCP2.Enabled = false
		cfg.Tunnel.MaintenanceInterval = time.Hour
		d, err := NewController(cfg, ControllerOptions{Transport: network.transport()})
		t.Always("controller_created", err == nil, "NewController err=%v", err)
		if err != nil {
			return
		}
		defer func() { _ = d.Close() }()

		var policy destination.LeaseSetPolicy
		switch field {
		case 0:
			policy.Secret = []byte("secret-not-applied")
		case 1:
			policy.DHClients = [][32]byte{{0x11, 0x22}}
		case 2:
			policy.PSKClients = [][32]byte{{0x33, 0x44}}
		}

		ep, cErr := d.DestinationController().CreateDestination(context.Background(), destination.DestinationSpec{
			Policy: policy,
		})
		if ep != nil {
			_ = ep.Close()
		}
		t.Always("unencrypted_with_access_control_rejected", errors.Is(cErr, ErrDestinationPolicy),
			"field=%d with Encrypted=false returned err=%v, want ErrDestinationPolicy (silently created public LeaseSet2)", field, cErr)
	}, homun.WithWorkers(1), homun.WithChecks(6), homun.WithStrictCoverage())
}

// TestUpdateAdvertisedAddrsFailureDoesNotLatchExplicitEndpoint reproduces an
// asymmetry bug in Controller.UpdateAdvertisedAddrs: when natPublisher == nil,
// d.explicitEndpoint.Store(true) is executed unconditionally BEFORE
// localInfo.UpdateTransportEndpointsAndPublish(ctx, updates), so a failed
// update permanently suppresses dynamic VQUIC Peer Test verdicts.
func TestUpdateAdvertisedAddrsFailureDoesNotLatchExplicitEndpoint(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		cfg := miningDaemonTestConfig(t)
		cfg.DataDir, cfg.StateDir, cfg.StatePath, cfg.KeyPath = "", "", "", ""
		cfg.Network.ID = 105
		cfg.Network.Profile = state.ConfigurationNetworkProfileDedicated
		cfg.Reseed.Enabled = false
		cfg.Tunnel.Enabled = false
		cfg.NTCP2.Enabled = true
		cfg.NTCP2.OutboundOnly = false
		cfg.NTCP2.Bind = state.ConfigurationEndpoint{Host: "0.0.0.0", Port: 0}
		cfg.NTCP2.Advertised = state.ConfigurationEndpoint{}
		cfg.SSU2.Enabled = false

		netw := simnet.NewNetwork(simnet.Config{})
		defer func() { _ = netw.Close() }()
		host := netw.Host("adv")
		d, err := NewController(cfg, ControllerOptions{
			Embedded:      true,
			AutoNAT:       false,
			SocketRuntime: &miningSimSockets{host: host},
		})
		t.Always("controller_created", err == nil, "NewController err=%v", err)
		if err != nil {
			return
		}
		defer func() { _ = d.Close() }()
		t.Always("controller_started", d.Start(context.Background()) == nil, "Start failed")
		t.Always("no_nat_publisher", d.natPublisher == nil, "expected nil natPublisher in embedded mode")
		t.Always("explicit_initially_false", !d.explicitEndpoint.Load(), "expected explicitEndpoint=false initially")

		// Remove NTCP2 from localInfo so UpdateTransportEndpointsAndPublish fails
		// with ErrLocalRouterInfoOptions after UpdateAdvertisedAddrs passes its
		// listener validation check.
		_ = d.localInfo.ReplaceAddresses(nil)

		updErr := d.UpdateAdvertisedAddrs(context.Background(), []dataplane.RouterTransportAddr{
			{Transport: dataplane.RouterTransportNTCP2, Addr: netip.MustParseAddrPort("203.0.113.10:4444")},
		})
		t.Always("update_failed", updErr != nil, "expected UpdateAdvertisedAddrs to fail")
		t.Always("explicit_not_latched_on_error", !d.explicitEndpoint.Load(),
			"UpdateAdvertisedAddrs failed (%v) yet permanently latched explicitEndpoint=true", updErr)
	})
}

// TestDirectCircuitPairDoesNotReturnEvictedCircuitOnRenewalFailure reproduces
// a stale-circuit bug in directCircuitPair.{OutboundEntry,InboundLease}: when
// the existing circuit has been evicted from TunnelRuntime (needsRenewal == true)
// and replacement registration fails while entry.Expires > now, both methods
// return (evictedEntry, true) instead of (zero, false).
func TestDirectCircuitPairDoesNotReturnEvictedCircuitOnRenewalFailure(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		dir := t.Draw("direction", gen.OneOf("outbound", "inbound"))
		t.CoverOneOf("direction", 20, dir, "outbound", "inbound")

		var clockNow atomic.Uint64
		clockNow.Store(1_000)
		rt := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{
			Local: foundation.Hash{9},
			Now:   clockNow.Load,
		})
		owner := foundation.Hash{1}
		localRouter := foundation.Hash{2}
		pair := newDirectCircuitPair(
			destination.PathDirectFirst,
			owner,
			localRouter,
			rt,
			func(foundation.I2NPMessage) error { return nil },
			60_000,
			5_000,
		)
		defer pair.Close()

		t.Always("ensure_initial_ok", pair.Ensure(1_000) == nil, "initial Ensure failed")
		// Evict both circuits from TunnelRuntime (simulating runtime eviction/owner teardown).
		rt.RemoveOwner(owner)
		// Advance TunnelRuntime's clock past caller's stale now + lifetime so
		// renewal fails with ErrCircuitExpired while entry.Expires > staleNow.
		clockNow.Store(100_000)

		if dir == "outbound" {
			_, ok := pair.OutboundEntry(1_000)
			t.Always("evicted_outbound_not_returned", !ok,
				"OutboundEntry returned ok=true for an evicted circuit after renewal failure")
			return
		}
		_, ok := pair.InboundLease(1_000)
		t.Always("evicted_inbound_not_returned", !ok,
			"InboundLease returned ok=true for an evicted circuit after renewal failure")
	}, homun.WithStrictCoverage())
}

// TestAdaptiveRenewDelayRFC6886Hardening checks adaptiveRenewDelay over the
// full RFC 6886 NAT-PMP / UPnP lease range (1s .. math.MaxUint32 seconds).
func TestAdaptiveRenewDelayRFC6886Hardening(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		secs := t.Draw("secs", gen.WithEdges(
			gen.UintRange[uint32](1, math.MaxUint32),
			1, 2, 120, 3600, math.MaxUint32/2, math.MaxUint32,
		))
		granted := time.Duration(secs) * time.Second
		got := adaptiveRenewDelay(granted)
		t.Always("delay_positive_and_bounded", got > 0 && got < granted,
			"adaptiveRenewDelay(%v) = %v, want in (0, %v)", granted, got, granted)
	}, homun.WithChecks(300))
}

func TestDestinationPolicyAndCryptoTypesPQFailClosedHardening(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		allSuites := []foundation.CryptoKeyType{
			foundation.CryptoX25519,
			foundation.CryptoMLKEM768X25519,
			foundation.CryptoMLKEM1024X25519,
		}
		subset := t.Draw("suites", gen.Subsequence(allSuites, 0, 3))
		perm := t.Draw("perm", gen.Permutation(subset))
		t.CoverBool("pq_only", 15, 15, len(perm) > 0 && !slices.Contains(perm, foundation.CryptoX25519))

		out := deriveOutboundCryptoTypes(perm)
		if len(perm) == 0 {
			t.Always("empty_stays_nil", out == nil, "got %v", out)
			return
		}
		if !slices.Contains(perm, foundation.CryptoX25519) {
			t.Always("pq_only_exact_order_and_no_x25519",
				slices.Equal(out, perm) && !slices.Contains(out, foundation.CryptoX25519),
				"PQ-only configured=%v derived=%v", perm, out)
		} else {
			t.Always("mixed_contains_x25519_and_pq_first",
				len(out) == 3 && out[2] == foundation.CryptoX25519 && out[0] != foundation.CryptoX25519,
				"mixed configured=%v derived=%v", perm, out)
		}

		// Ensure DestinationPolicy.Validate and validateRouterLeaseSetEncTypes agree.
		raw := make([]uint16, len(perm))
		for i, ct := range perm {
			raw[i] = uint16(ct)
		}
		pErr := (DestinationPolicy{Kind: DestinationPublicLS2, CryptoTypes: perm}).Validate()
		rErr := validateRouterLeaseSetEncTypes(raw)
		t.Always("policy_and_router_agree_valid", pErr == nil && rErr == nil,
			"perm=%v pErr=%v rErr=%v", perm, pErr, rErr)
	}, homun.WithChecks(300), homun.WithStrictCoverage())
}

func TestAdvertisedAddrAndPublicIPv4PolicyHardening(t *testing.T) {
	candidates := []string{
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "100.127.255.254",
		"127.0.0.1", "169.254.1.1", "172.16.0.1", "192.168.1.1",
		"224.0.0.1", "1.1.1.1", "8.8.8.8", "::", "::1", "fe80::1",
		"fc00::1", "::ffff:1.1.1.1", "::ffff:127.0.0.1", "2001:4860:4860::8888",
	}

	homun.Check(t, func(t *homun.T) {
		raw := t.Draw("ip", gen.OneOf(candidates...))
		ip := netip.MustParseAddr(raw)
		t.CoverBool("public", 10, 30, isPublicAdvertisedAddr(ip))

		if ip.Is4() && isPublicAdvertisedAddr(ip) {
			t.Always("ipv4_public_matches_nat_policy", validPublicIPv4(ip),
				"disagreement on %s: isPublicAdvertisedAddr=true validPublicIPv4=false", ip)
		}
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.Is4In6() {
			t.Always("non_advertisable_rejected", !isAdvertisableHostIP(ip),
				"isAdvertisableHostIP(%s)=true", ip)
			t.Always("non_public_rejected", !isPublicAdvertisedAddr(ip) || ip.Is4In6(),
				"isPublicAdvertisedAddr(%s)=true", ip)
		}
	}, homun.WithChecks(200), homun.WithStrictCoverage())
}

func TestDirectCircuitPairConcurrencySched(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		mode := t.Draw("mode", gen.OneOf(destination.PathRelayed, destination.PathDirectFirst, destination.PathDirectOutbound))
		t.CoverOneOf("mode", 15, mode, destination.PathRelayed, destination.PathDirectFirst, destination.PathDirectOutbound)

		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(_ context.Context) {
			rt := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{
				Local: foundation.Hash{9},
				Now:   func() uint64 { return 1_000 },
			})
			pair := newDirectCircuitPair(
				mode,
				foundation.Hash{1},
				foundation.Hash{2},
				rt,
				func(foundation.I2NPMessage) error { return nil },
				60_000,
				5_000,
			)
			var wg sched.WaitGroup
			wg.Add(4)
			sched.Go(func() {
				defer wg.Done()
				_ = pair.Ensure(1_000)
			})
			sched.Go(func() {
				defer wg.Done()
				_, _ = pair.OutboundEntry(1_000)
			})
			sched.Go(func() {
				defer wg.Done()
				_, _ = pair.InboundLease(1_000)
			})
			sched.Go(func() {
				defer wg.Done()
				pair.Close()
			})
			wg.Wait()
			pair.Close()
		})
	}, homun.WithWorkers(1), homun.WithChecks(45), homun.WithStrictCoverage())
}

func TestReplyRouterInfoSeedsConcurrencySched(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(_ context.Context) {
			info := seedTestRouterInfo(t.TB(), 1_000)
			db := netdb.NewDatabase(foundation.Hash{99}, 16)
			_ = db.AdmitRouterInfo(info, false, 1_000)
			sess := &seedTestSession{}
			sender := &seedTestTransport{session: sess}
			seeds := &replyRouterInfoSeeds{}
			now := func() uint64 { return 1_000 }
			endpoint := foundation.Hash{7}
			replyHash := info.Hash()

			var wg sched.WaitGroup
			wg.Add(4)
			sched.Go(func() {
				defer wg.Done()
				_ = seeds.seed(context.Background(), db, sender, now, endpoint, replyHash)
			})
			sched.Go(func() {
				defer wg.Done()
				_ = seeds.seed(context.Background(), db, sender, now, endpoint, replyHash)
			})
			sched.Go(func() {
				defer wg.Done()
				_, _, _ = seeds.payload(info)
			})
			sched.Go(func() {
				defer wg.Done()
				seeds.close()
			})
			wg.Wait()
			seeds.close()
		})
	}, homun.WithWorkers(1), homun.WithChecks(40))
}

func TestNATMappingPublisherOverridesRollbackAndPeerTestGuards(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		hasActiveVQUIC := t.Draw("active_vquic", gen.Bool())
		setOverride := t.Draw("set_override", gen.Bool())
		t.CoverBool("active_vquic", 20, 20, hasActiveVQUIC)
		t.CoverBool("set_override", 20, 20, setOverride)

		localRouter, err := foundation.GenerateLocalRouterAddress()
		t.Always("local_router_ok", err == nil, "err=%v", err)
		if err != nil {
			return
		}
		clk := &v010FixedClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
		db := netdb.NewDatabase(localRouter.Hash, 16)
		localInfo, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{
			Local: localRouter, Database: db, Clock: clk, NetworkID: 105,
			Reachability: router.ReachabilityUnknown,
		})
		t.Always("local_info_ok", err == nil, "err=%v", err)
		if err != nil {
			return
		}
		defer localInfo.ReleaseSensitive()

		base := staticAddressPublisher{
			{Transport: "VQUIC", Cost: 3, Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "pk", Value: "static"}}},
		}
		_ = localInfo.ReplaceAddresses(base)
		_ = localInfo.Publish(context.Background())

		pub := newNATMappingPublisherAll(
			base,
			configTransports{vquic: autoTransportConfig{enabled: true, automatic: true}},
			netip.AddrPort{}, "", localInfo, slog.New(slog.NewTextHandler(io.Discard, nil)),
		).(*natMappingPublisher)

		if hasActiveVQUIC {
			pub.mu.Lock()
			pub.setActiveSlotLocked(0, &activeNATMapping{
				spec:         natMappingSpec{addressIndex: 0, transport: "VQUIC"},
				public:       netip.MustParseAddr("198.51.100.1"),
				externalPort: 443,
			})
			pub.mu.Unlock()
		}

		// Failed override (unknown transport style) must roll back cleanly.
		_, badErr := pub.SetEndpointOverrides(context.Background(), map[string]netip.AddrPort{
			"UNKNOWN": netip.MustParseAddrPort("198.51.100.2:443"),
		})
		t.Always("bad_override_rejected", badErr != nil, "expected error")
		t.Always("bad_override_rolled_back", !pub.HasExplicitEndpoint(),
			"HasExplicitEndpoint=true after failed SetEndpointOverrides")

		if setOverride {
			_, oErr := pub.SetEndpointOverrides(context.Background(), map[string]netip.AddrPort{
				"VQUIC": netip.MustParseAddrPort("198.51.100.2:443"),
			})
			t.Always("valid_override_ok", oErr == nil, "err=%v", oErr)
			t.Always("valid_override_sets_explicit", pub.HasExplicitEndpoint(), "expected explicit=true")
		}

		// PeerTest OK must not promote reachability when explicit or no active VQUIC mapping.
		before := localInfo.Reachability()
		_ = pub.PublishVQUICPeerTestResult(context.Background(), dataplane.RouterPeerTestResult{
			Outcome: dataplane.RouterPeerTestOK,
		})
		after := localInfo.Reachability()
		if setOverride || !hasActiveVQUIC {
			t.Always("peertest_ok_suppressed", after == before,
				"override=%v active=%v reachability changed %v -> %v", setOverride, hasActiveVQUIC, before, after)
		}
	}, homun.WithChecks(20), homun.WithStrictCoverage())
}

func TestDestinationPublisherMaintainCloseConcurrencySched(t *testing.T) {
	outerT := t
	homun.Check(t, func(t *homun.T) {
		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(_ context.Context) {
			now := uint64(time.Now().UnixMilli())
			flood := daemonProductionFloodfill(outerT, now)
			network := newDaemonMemoryNetwork(flood, func() uint64 { return now })
			cfg := miningDaemonTestConfig(t)
			cfg.StateDir = filepath.Dir(cfg.StatePath)
			cfg.Tunnel.Enabled = true
			cfg.NTCP2.Enabled = false
			cfg.Tunnel.MaintenanceInterval = time.Hour
			d, err := NewController(cfg, ControllerOptions{Transport: network.transport()})
			t.Always("controller_ok", err == nil, "NewController err=%v", err)
			if err != nil {
				return
			}
			defer func() { _ = d.Close() }()

			ep, err := d.DestinationController().CreateDestination(context.Background(), destination.DestinationSpec{
				Policy: destination.LeaseSetPolicy{DialOnly: true},
			})
			t.Always("dest_ok", err == nil, "CreateDestination err=%v", err)
			if err != nil {
				return
			}
			defer func() { _ = ep.Close() }()

			runtimes := d.clientRuntimeSnapshot()
			dp := runtimes[len(runtimes)-1].publisher
			var wg sched.WaitGroup
			wg.Add(2)
			sched.Go(func() {
				defer wg.Done()
				_, _ = dp.Maintain(context.Background())
			})
			sched.Go(func() {
				defer wg.Done()
				dp.Close()
			})
			wg.Wait()
			count, mErr := dp.Maintain(context.Background())
			t.Always("post_close_maintain_noop", count == 0 && mErr == nil, "got count=%d err=%v", count, mErr)
		})
	}, homun.WithWorkers(1), homun.WithChecks(15))
}

func TestControllerDrainAndCloseConcurrencySyncTest(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		closers := t.Draw("closers", gen.IntRange(2, 4))
		homun.SyncTest(t, func(t *homun.T) {
			cfg := miningDaemonTestConfig(t)
			cfg.DataDir, cfg.StateDir, cfg.StatePath, cfg.KeyPath = "", "", "", ""
			cfg.Network.ID = 105
			cfg.Network.Profile = state.ConfigurationNetworkProfileDedicated
			cfg.Reseed.Enabled = false
			cfg.Tunnel.Enabled = false
			cfg.NTCP2.Enabled = true
			cfg.NTCP2.OutboundOnly = false
			cfg.NTCP2.Bind = state.ConfigurationEndpoint{Host: "0.0.0.0", Port: 0}
			cfg.SSU2.Enabled = false

			netw := simnet.NewNetwork(simnet.Config{})
			defer func() { _ = netw.Close() }()
			host := netw.Host("drain")
			d, err := NewController(cfg, ControllerOptions{
				Embedded:      true,
				AutoNAT:       false,
				SocketRuntime: &miningSimSockets{host: host},
			})
			t.Always("new_ok", err == nil, "err=%v", err)
			if err != nil {
				return
			}
			t.Always("start_ok", d.Start(t.Context()) == nil, "Start failed")

			var wg sync.WaitGroup
			wg.Go(func() {
				d.BeginDrain()
				d.BeginDrain()
				_ = d.Drain(context.Background())
			})
			errs := make([]error, closers)
			for i := range closers {
				wg.Go(func() {
					errs[i] = d.Close()
				})
			}
			wg.Go(func() {
				_ = d.Wait()
			})
			homun.Settle()
			wg.Wait()

			t.Always("draining_true", d.Draining(), "expected Draining()=true")
			for i, cerr := range errs {
				t.Always("close_nil", cerr == nil, "Close[%d]=%v", i, cerr)
			}
			t.Always("wait_nil", d.Wait() == nil, "Wait after Close returned non-nil")
		})
	}, homun.WithChecks(15))
}

type miningSimSockets struct {
	host *simnet.Host
}

func (s *miningSimSockets) ListenStream(_ context.Context, endpoint dataplane.RouterEndpoint) (net.Listener, error) {
	ap, err := netip.ParseAddrPort(endpoint.Address)
	port := uint16(0)
	if err == nil {
		port = ap.Port()
	}
	return s.host.ListenTCP(netip.AddrPortFrom(s.host.Addr(), port))
}

func (s *miningSimSockets) DialStream(ctx context.Context, endpoint dataplane.RouterEndpoint) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return nil, err
	}
	return s.host.DialTCP(ctx, ap)
}

func (s *miningSimSockets) ListenUDP(_ context.Context, endpoint dataplane.RouterEndpoint) (dataplane.RouterUDPSocket, error) {
	ap, err := netip.ParseAddrPort(endpoint.Address)
	port := uint16(0)
	if err == nil {
		port = ap.Port()
	}
	return s.host.ListenUDP(netip.AddrPortFrom(s.host.Addr(), port))
}

func TestSSU2PeerTestRespectsExplicitEndpoint(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	info, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{NetworkID: 2, Local: local})
	if err != nil {
		t.Fatal(err)
	}
	info.SetReachability(router.ReachabilityReachable)
	var explicit atomic.Bool
	explicit.Store(true)
	var mu sync.Mutex
	publishSSU2PeerTestResult(context.Background(), nil, &explicit, &mu, info, dataplane.RouterPeerTestResult{
		Outcome: dataplane.RouterPeerTestFirewalled,
	}, slog.Default())
	if info.Reachability() != router.ReachabilityReachable {
		t.Fatalf("SSU2 PeerTest downgraded explicit endpoint: reachability=%v", info.Reachability())
	}
	pub := &natMappingPublisher{
		localInfo: info,
		overrides: map[string]netip.AddrPort{"NTCP2": netip.MustParseAddrPort("203.0.113.10:4444")},
	}
	publishSSU2PeerTestResult(context.Background(), pub, nil, nil, info, dataplane.RouterPeerTestResult{
		Outcome: dataplane.RouterPeerTestFirewalled,
	}, slog.Default())
	if info.Reachability() != router.ReachabilityReachable {
		t.Fatalf("SSU2 PeerTest via natMappingPublisher downgraded explicit endpoint: reachability=%v", info.Reachability())
	}
	info.SetReachability(router.ReachabilityFirewalled)
	pubNoSSU2 := &natMappingPublisher{localInfo: info}
	publishSSU2PeerTestResult(context.Background(), pubNoSSU2, nil, nil, info, dataplane.RouterPeerTestResult{
		Outcome: dataplane.RouterPeerTestOK,
	}, slog.Default())
	if info.Reachability() != router.ReachabilityFirewalled {
		t.Fatalf("SSU2 PeerTestOK without active SSU2 mapping promoted reachability=%v", info.Reachability())
	}
}
