package noderuntime

import (
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

type v010FixedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *v010FixedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func TestV010NATPublisherOverridesSurviveRefreshAndPreserveIntroducers(t *testing.T) {
	ctx := t.Context()
	localRouter, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}

	clk := &v010FixedClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	db := netdb.NewDatabase(localRouter.Hash, 16)
	localInfo, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{
		Local: localRouter, Database: db, Clock: clk, NetworkID: 105,
		Reachability: router.ReachabilityFirewalled,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer localInfo.ReleaseSensitive()

	base := staticAddressPublisher{
		{Transport: "NTCP2", Cost: 3, Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "s", Value: "static-ntcp2"}}},
		{Transport: "SSU2", Cost: 6, Options: []router.MappingOption{{Key: "caps", Value: "4C"}, {Key: "s", Value: "static-ssu2"}}},
	}
	if err := localInfo.ReplaceAddresses(base); err != nil {
		t.Fatal(err)
	}
	if err := localInfo.Publish(ctx); err != nil {
		t.Fatal(err)
	}

	// Install one SSU2 introducer option on localInfo.
	introPeer := foundation.Hash{1, 2, 3, 4}
	if err := localInfo.UpdateSSU2Introducers(ctx, []dataplane.RouterSSU2Introducer{
		{Peer: introPeer, RelayTag: 4242, Expiration: clk.Now().Add(time.Hour)},
	}); err != nil {
		t.Fatalf("UpdateSSU2Introducers: %v", err)
	}

	pubIface := newNATMappingPublisherAll(
		base,
		configTransports{
			ntcp2: autoTransportConfig{enabled: true, automatic: true},
			ssu2:  autoTransportConfig{enabled: true, automatic: true},
		},
		netip.AddrPort{}, "", localInfo, slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	natPub, ok := pubIface.(*natMappingPublisher)
	if !ok {
		t.Fatal("expected *natMappingPublisher")
	}

	// Pin operator override on NTCP2.
	overrideEP := netip.MustParseAddrPort("192.168.88.20:7777")
	changed, err := natPub.SetEndpointOverrides(ctx, map[string]netip.AddrPort{"NTCP2": overrideEP})
	if err != nil || !changed {
		t.Fatalf("SetEndpointOverrides = (%v, %v)", changed, err)
	}

	// Trigger a background NAT publish (with zero active UPnP/NAT-PMP mappings).
	// Operator override MUST survive, reachability MUST stay Reachable, and SSU2 introducer MUST remain!
	natPub.publish(ctx)

	if got := localInfo.Reachability(); got != router.ReachabilityReachable {
		t.Fatalf("Reachability after NAT publish = %v, want Reachable", got)
	}
	ri := localInfo.Snapshot()
	if len(ri.Bytes()) == 0 {
		t.Fatal("RouterInfo snapshot unexpectedly empty")
	}
	foundOverride := false
	foundIntroducer := false
	iter := ri.Addresses()
	for {
		addr, ok, iterErr := iter.Next()
		if iterErr != nil {
			t.Fatal(iterErr)
		}
		if !ok {
			break
		}
		opts := make(map[string]string)
		mIter := addr.Options.Iterator()
		for {
			k, v, more, mErr := mIter.Next()
			if mErr != nil {
				t.Fatal(mErr)
			}
			if !more {
				break
			}
			opts[string(k)] = string(v)
		}
		style := string(addr.TransportStyle)
		if style == "NTCP2" {
			if opts["host"] == "192.168.88.20" && opts["port"] == "7777" && opts["s"] == "static-ntcp2" {
				foundOverride = true
			}
		}
		if style == "SSU2" || style == "SSU" {
			if opts["itag0"] == "4242" {
				foundIntroducer = true
			}
		}
	}
	if !foundOverride {
		t.Fatal("operator NTCP2 override lost after natMappingPublisher.publish")
	}
	if !foundIntroducer {
		t.Fatal("SSU2 introducer lost after natMappingPublisher.publish")
	}
}

func TestV010TunnelPoolBackupPromotionCooldownAndObservability(t *testing.T) {
	now := uint64(100_000)
	pool := tunnel.NewPool(16)
	active := tunnel.Entry{
		ID: 1, Direction: tunnel.Inbound, HopCount: 1,
		Gateway: foundation.Hash{1}, GatewayTunnelID: 101,
		Expires: now + 600_000, LatencyMicros: 120_000, // 120ms
	}
	backupFast := tunnel.Entry{
		ID: 2, Direction: tunnel.Inbound, HopCount: 1,
		Gateway: foundation.Hash{2}, GatewayTunnelID: 102,
		Expires: now + 600_000, LatencyMicros: 20_000, // 20ms
	}
	if err := pool.Add(active, now); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(backupFast, now); err != nil {
		t.Fatal(err)
	}

	// First promotion succeeds because 20ms beats 120ms beyond hysteresis.
	if promotedIn, _ := pool.PromoteFasterBackup(now, 25_000, 0.25, 0.05, 60_000); !promotedIn {
		t.Fatal("expected faster backup to promote")
	}
	inReady, _ := pool.ReadyCounts(now)
	if inReady != 2 {
		t.Fatalf("ReadyCounts inbound = %d, want 2", inReady)
	}

	// Add another even faster backup immediately: inbound 60s cooldown must prevent churn!
	backupUltra := tunnel.Entry{
		ID: 3, Direction: tunnel.Inbound, HopCount: 1,
		Gateway: foundation.Hash{3}, GatewayTunnelID: 103,
		Expires: now + 600_000, LatencyMicros: 1_000, // 1ms
	}
	if err := pool.Add(backupUltra, now); err != nil {
		t.Fatal(err)
	}
	if promotedIn, _ := pool.PromoteFasterBackup(now+10_000, 5_000, 0.25, 0.05, 60_000); promotedIn {
		t.Fatal("inbound backup promotion bypassed 60s cooldown")
	}
	// After 61s cooldown, promotion succeeds.
	if promotedIn, _ := pool.PromoteFasterBackup(now+61_000, 5_000, 0.25, 0.05, 60_000); !promotedIn {
		t.Fatal("expected inbound backup promotion after 60s cooldown")
	}

	// Verify L2 observability probe, streaming, and route migration metrics.
	reg := observability.NewRegistry()
	reg.IncTunnelProbeSent()
	reg.IncTunnelProbeSuccess(15_000)
	reg.IncTunnelProbeTimeout()
	reg.AddStreamingPacketsSent(10)
	reg.AddStreamingPacketsRetransmitted(2)
	reg.RecordStreamingRTTMicros(25_000)
	reg.IncRouteMigrationFailover()
	reg.IncRouteMigrationUpgrade()
	snap := reg.Snapshot()
	if snap.Tunnel.ProbeSent != 1 || snap.Tunnel.ProbeSuccess != 1 || snap.Tunnel.ProbeTimeout != 1 || snap.Tunnel.ProbeRTTMicrosEWMA != 15_000 {
		t.Fatalf("unexpected tunnel probe snapshot: %+v", snap.Tunnel)
	}
	if snap.Streaming.PacketsSent != 10 || snap.Streaming.PacketsRetransmitted != 2 || snap.Streaming.RTTMicrosEWMA != 25_000 {
		t.Fatalf("unexpected streaming snapshot: %+v", snap.Streaming)
	}
	if snap.Route.Migrations != 2 || snap.Route.Failovers != 1 || snap.Route.Upgrades != 1 {
		t.Fatalf("unexpected route migration snapshot: %+v", snap.Route)
	}
}

func TestV010RatchetNewSessionPrefixAndConcurrentLS2Refresh(t *testing.T) {
	alice, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer alice.ReleaseSensitive()
	bob, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.ReleaseSensitive()

	aliceRatchet, err := dataplane.GarlicNewRatchetManager(alice, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer aliceRatchet.ReleaseSensitive()
	bobRatchet, err := dataplane.GarlicNewRatchetManager(bob, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer bobRatchet.ReleaseSensitive()

	bobPub := bob.X25519Public()

	// EncryptWithNewSessionPrefix must atomically prepend the prefix on the NewSession transition.
	lsPrefix := []byte("LS2-CLOVE-PREFIX-BYTES")
	body := []byte("PAYLOAD-CLOVE-BYTES")
	dst := make([]byte, 2048)
	plainScratch := make([]byte, 512)
	const now = uint64(10_000)
	packet, usedNS, err := aliceRatchet.EncryptWithNewSessionPrefix(dst, plainScratch, bob.Hash(), bobPub[:], uint16(foundation.CryptoX25519), lsPrefix, body, now)
	if err != nil || !usedNS {
		t.Fatalf("EncryptWithNewSessionPrefix = (len=%d, usedNS=%v, err=%v)", len(packet), usedNS, err)
	}
	res, err := bobRatchet.Receive(make([]byte, 2048), make([]byte, 2048), packet, now)
	if err != nil {
		t.Fatalf("bob Receive NS: %v", err)
	}
	wantCombined := append(append([]byte(nil), lsPrefix...), body...)
	if string(res.Payload) != string(wantCombined) {
		t.Fatalf("NS payload = %q, want %q", string(res.Payload), string(wantCombined))
	}
	if res.Candidate != nil {
		_, _ = bobRatchet.CommitNew(res.Candidate, alice.Hash(), now)
	}

	// Verify PreparedRouteSender.UpdateLocalLeaseSet is safe under concurrent reads/updates with -race.
	var clk atomic.Uint64
	clk.Store(10_000)
	tunnels := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{
		Local: alice.Hash(),
		Now:   func() uint64 { return clk.Load() },
	})
	sender, err := dataplane.RouterNewPreparedRouteSender(dataplane.RouterPreparedRouteSenderConfig{
		Owner:   alice.Hash(),
		Ratchet: aliceRatchet,
		Tunnels: tunnels,
		Now:     func() uint64 { return clk.Load() },
		NextID:  func() (uint32, error) { return 1, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.ReleaseSensitive()

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 200 {
				gen := uint64(id*1000 + i + 1)
				sender.UpdateLocalLeaseSet(gen, []byte("ls2-snapshot"), true, 100_000+gen)
			}
		}(g)
	}
	wg.Wait()
}
