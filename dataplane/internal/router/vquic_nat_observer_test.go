package router

import (
	"context"
	"net/netip"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/simnet"
	"gosuda.org/ivnp/observability"
)

func TestVQUICNATObserverConsensusSybilDualStackAndTTL(t *testing.T) {
	var obs vquicNATObserver
	base := time.Unix(1_760_000_000, 0)
	nowNano := int64(1_000_000_000)

	r1 := netip.MustParseAddrPort("198.51.100.1:443")
	r2 := netip.MustParseAddrPort("203.0.113.1:443")
	r3 := netip.MustParseAddrPort("192.0.2.1:443")
	r4 := netip.MustParseAddrPort("11.18.1.1:443")
	r1Same16 := netip.MustParseAddrPort("198.51.200.99:443")
	ext1 := netip.MustParseAddrPort("11.19.11.5:51820")
	ext2 := netip.MustParseAddrPort("11.19.11.5:51821")
	extRogue := netip.MustParseAddrPort("11.19.99.9:9999")

	// 1 prefix is insufficient -> Unknown.
	obs.record(r1, ext1, true, nowNano, base)
	obs.record(r1Same16, ext1, true, nowNano, base) // same /16 must not increase prefix count
	if snap := obs.snapshot(false, nowNano); snap.Kind != VQUICNATMappingUnknown || snap.PrefixCount != 1 {
		t.Fatalf("1-prefix snapshot = %+v, want Unknown(1)", snap)
	}

	// 2 distinct /16 prefixes agreeing -> EIM.
	obs.record(r2, ext1, true, nowNano, base)
	if snap := obs.snapshot(false, nowNano); snap.Kind != VQUICNATMappingEIM || snap.External != ext1 || snap.PrefixCount != 2 {
		t.Fatalf("2-prefix EIM snapshot = %+v, want EIM(%s, 2)", snap, ext1)
	}

	// 1 rogue Sybil relay reporting bogus IP/port while 2 honest relays agree -> strict majority (2/3) stays EIM!
	obs.record(r3, extRogue, true, nowNano, base)
	if snap := obs.snapshot(false, nowNano); snap.Kind != VQUICNATMappingEIM || snap.External != ext1 {
		t.Fatalf("1-of-3 Sybil poisoned EIM: %+v", snap)
	}

	// IPv6 observations are isolated from IPv4 table.
	v6r1 := netip.MustParseAddrPort("[2001:db8::1]:443")
	v6r2 := netip.MustParseAddrPort("[2001:db9::1]:443")
	v6Ext := netip.MustParseAddrPort("[2001:dba::5]:51820")
	obs.record(v6r1, v6Ext, true, nowNano, base)
	obs.record(v6r2, v6Ext, true, nowNano, base)
	if snap6 := obs.snapshot(true, nowNano); snap6.Kind != VQUICNATMappingEIM || snap6.External != v6Ext {
		t.Fatalf("IPv6 snapshot = %+v, want EIM(%s)", snap6, v6Ext)
	}
	if snap4 := obs.snapshot(false, nowNano); snap4.Kind != VQUICNATMappingEIM || snap4.External != ext1 {
		t.Fatalf("IPv4 snapshot corrupted by IPv6: %+v", snap4)
	}

	// Cross-family spoofing (IPv6 reporter claiming IPv4 external or vice versa) must be rejected.
	if _, _, _, ok := obs.record(v6r1, extRogue, true, nowNano, base); ok {
		t.Fatal("IPv6 reporter unexpectedly recorded IPv4 observation")
	}
	if _, _, _, ok := obs.record(r1, v6Ext, true, nowNano, base); ok {
		t.Fatal("IPv4 reporter unexpectedly recorded IPv6 observation")
	}

	// Genuine EDM (no strict majority) -> Incompatible.
	obs.reset()
	obs.record(r1, ext1, true, nowNano, base)
	obs.record(r2, ext2, true, nowNano, base)
	obs.record(r4, netip.MustParseAddrPort("203.0.113.5:51822"), true, nowNano, base)
	if snap := obs.snapshot(false, nowNano); snap.Kind != VQUICNATMappingIncompatible || snap.PrefixCount != 3 {
		t.Fatalf("EDM snapshot = %+v, want Incompatible(3)", snap)
	}

	// TTL expiry (> 90s) clears stale samples back to Unknown.
	expiredNano := nowNano + int64(vquicNATSampleTTL+time.Second)
	if snap := obs.snapshot(false, expiredNano); snap.Kind != VQUICNATMappingUnknown || snap.PrefixCount != 0 {
		t.Fatalf("expired snapshot = %+v, want Unknown(0)", snap)
	}
}

func TestSafeVQUICExternalAddrSSRFAndCGNATPolicy(t *testing.T) {
	publicLocal := netip.MustParseAddr("11.18.1.1")
	loopbackLocal := netip.MustParseAddr("127.0.0.1")

	alwaysBlocked := []string{
		"0.0.0.0",
		"0.1.2.3",
		"169.254.169.254",
		"224.0.0.1",
		"255.255.255.255",
		"::",
		"fe80::1",
		"ff02::1",
	}
	for _, raw := range alwaysBlocked {
		ip := netip.MustParseAddr(raw)
		if safeVQUICExternalAddr(ip, publicLocal) || safeVQUICExternalAddr(ip, loopbackLocal) {
			t.Fatalf("safeVQUICExternalAddr unexpectedly allowed %s", raw)
		}
	}

	// Loopback allowed ONLY when local socket is itself loopback.
	if safeVQUICExternalAddr(netip.MustParseAddr("127.0.0.1"), publicLocal) {
		t.Fatal("loopback allowed on public local socket")
	}
	if !safeVQUICExternalAddr(netip.MustParseAddr("127.0.0.1"), loopbackLocal) {
		t.Fatal("loopback rejected on loopback local socket")
	}

	// Public dialAddressPolicy must block RFC 6598 CGNAT (100.64.0.0/10) and RFC 1918.
	pubPolicy := dialAddressPolicyFor(true)
	for _, raw := range []string{"100.64.1.1", "100.127.255.254", "192.168.0.1", "10.0.0.1", "172.16.0.1"} {
		if pubPolicy.allows(netip.MustParseAddr(raw)) {
			t.Fatalf("public policy unexpectedly allowed %s", raw)
		}
	}
	if pubPolicy.allows(netip.MustParseAddr("198.18.11.1")) {
		t.Fatal("public policy unexpectedly allowed RFC 2544 benchmarking IP 198.18.11.1")
	}
	if !pubPolicy.allows(netip.MustParseAddr("11.18.11.1")) {
		t.Fatal("public policy rejected simulated WAN IP 11.18.11.1")
	}
}

func TestVQUICManagerPassiveNATClassificationOverSimnet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netw := simnet.NewNetwork(simnet.Config{
			Seed:   123,
			Prefix: netip.MustParsePrefix("11.18.0.0/16"),
		})
		defer netw.Close()

		ctx := context.Background()
		clock := WallClock{}
		peers := newTransportTestPeers()

		startRelay := func(name, wanIP string, port uint16) (*VQUICManager, foundation.Hash) {
			t.Helper()
			host := netw.HostAt(name, netip.MustParseAddr(wanIP))
			sock, err := host.ListenUDP(netip.AddrPortFrom(host.Addr(), port))
			if err != nil {
				t.Fatal(err)
			}
			priv, err := veil.GenerateX25519Key()
			if err != nil {
				t.Fatal(err)
			}
			local := newVeilTestLocal(t, 105, []transportTestAddress{{
				Transport: "VQUIC",
				Cost:      3,
				Options: []transportTestOption{
					{Key: "host", Value: wanIP},
					{Key: "pk", Value: foundation.EncodeI2PBase64(priv.PublicKey().Bytes())},
					{Key: "port", Value: strconv.Itoa(int(port))},
					{Key: "sni", Value: "fonts.gstatic.com"},
					{Key: "v", Value: "2"},
				},
			}}, clock.Now())
			mgr, err := NewVQUICManager(VQUICManagerConfig{
				Peers:                      peers,
				StaticPrivate:              priv.Bytes(),
				NetworkID:                  105,
				AllowedSNIs:                []string{"fonts.gstatic.com"},
				RequirePublicPeerAddresses: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := mgr.Start(ctx, TransportBindings{
				VQUIC:      sock,
				LocalInfo:  local,
				HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
				Clock:      clock,
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = mgr.Close()
				_ = mgr.Wait()
			})
			if err := peers.AdmitRouterInfo(local.Snapshot(), uint64(clock.Now().UnixMilli())); err != nil {
				t.Fatal(err)
			}
			return mgr, local.Hash()
		}

		_, relay1Hash := startRelay("relay1", "198.51.100.1", 443)
		_, relay2Hash := startRelay("relay2", "203.0.113.1", 443)

		runClient := func(name string, gw *simnet.NATGateway, localPort uint16, outboundOnly bool) (VQUICNATSnapshot, uint64) {
			t.Helper()
			host := gw.Host(name)
			sock, err := host.ListenUDP(netip.AddrPortFrom(host.Addr(), localPort))
			if err != nil {
				t.Fatal(err)
			}
			priv, err := veil.GenerateX25519Key()
			if err != nil {
				t.Fatal(err)
			}
			local := newVeilTestLocal(t, 105, []transportTestAddress{{
				Transport: "VQUIC",
				Cost:      3,
				Options: []transportTestOption{
					{Key: "caps", Value: "4"},
					{Key: "pk", Value: foundation.EncodeI2PBase64(priv.PublicKey().Bytes())},
					{Key: "sni", Value: "fonts.gstatic.com"},
					{Key: "v", Value: "2"},
				},
			}}, clock.Now())
			reg := observability.NewRegistry()
			mgr, err := NewVQUICManager(VQUICManagerConfig{
				Peers:                      peers,
				StaticPrivate:              priv.Bytes(),
				NetworkID:                  105,
				AllowedSNIs:                []string{"fonts.gstatic.com"},
				OutboundOnly:               outboundOnly,
				DisablePeerTestHelper:      true,
				RequirePublicPeerAddresses: true,
				Metrics:                    reg,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := mgr.Start(ctx, TransportBindings{
				VQUIC:      sock,
				LocalInfo:  local,
				HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
				Clock:      clock,
			}); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = mgr.Close()
				_ = mgr.Wait()
			}()
			if err := mgr.EnsureSession(ctx, relay1Hash); err != nil {
				t.Fatalf("%s dial relay1: %v", name, err)
			}
			if err := mgr.EnsureSession(ctx, relay2Hash); err != nil {
				t.Fatalf("%s dial relay2: %v", name, err)
			}
			snap := mgr.NATSnapshot()
			recorded := reg.Snapshot().Transport.VQUICObservedAddrRecorded
			mgr.ResetNATState()
			if after := mgr.NATSnapshot(); after.Kind != VQUICNATMappingUnknown {
				t.Fatalf("%s ResetNATState left kind = %v", name, after.Kind)
			}
			return snap, recorded
		}

		// 1. Port-Restricted Cone NAT -> EIM with exact preserved WAN IP:Port.
		eimGW := netw.AddNAT(simnet.PortRestrictedNATConfig(
			netip.MustParseAddr("11.18.11.1"),
			netip.MustParsePrefix("192.168.11.0/24"),
		))
		eimSnap, eimCount := runClient("eim-client", eimGW, 45678, false)
		wantExt := netip.MustParseAddrPort("11.18.11.1:45678")
		if eimSnap.Kind != VQUICNATMappingEIM || eimSnap.External != wantExt || eimSnap.PrefixCount != 2 {
			t.Fatalf("EIM client snapshot = %+v, want EIM(%s, 2)", eimSnap, wantExt)
		}
		if eimCount != 2 {
			t.Fatalf("EIM recorded count = %d, want 2", eimCount)
		}

		// 2. Symmetric EDM NAT -> Incompatible.
		edmGW := netw.AddNAT(simnet.SymmetricNATConfig(
			netip.MustParseAddr("11.18.12.1"),
			netip.MustParsePrefix("192.168.12.0/24"),
			77,
		))
		edmSnap, edmCount := runClient("edm-client", edmGW, 45679, false)
		if edmSnap.Kind != VQUICNATMappingIncompatible || edmSnap.PrefixCount != 2 {
			t.Fatalf("EDM client snapshot = %+v, want Incompatible(2)", edmSnap)
		}
		if edmCount != 2 {
			t.Fatalf("EDM recorded count = %d, want 2", edmCount)
		}

		// 3. OutboundOnly behind EIM NAT -> Unknown (0 observations recorded).
		outSnap, outCount := runClient("outbound-only-client", eimGW, 45680, true)
		if outSnap.Kind != VQUICNATMappingUnknown || outCount != 0 {
			t.Fatalf("OutboundOnly client = (%+v, recorded=%d), want (Unknown, 0)", outSnap, outCount)
		}
	})
}
