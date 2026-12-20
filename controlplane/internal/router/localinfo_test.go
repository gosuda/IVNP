package router

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

func TestLocalRouterInfoPreservesSelectedNetwork(t *testing.T) {
	for _, network := range []struct {
		id   uint32
		text string
	}{{0, "0"}, {3, "3"}, {255, "255"}} {
		t.Run(network.text, func(t *testing.T) {
			local, err := foundation.GenerateLocalAddress()
			if err != nil {
				t.Fatal(err)
			}
			owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: local, NetworkID: network.id})
			if err != nil {
				t.Fatal(err)
			}
			if err := owner.Publish(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := mappingValue(t, owner.Snapshot().Options, "netId"); got != network.text {
				t.Fatalf("netId = %q, want %q", got, network.text)
			}
		})
	}
}

func TestLocalRouterInfoPublishesRouterLifecycleState(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 4)
	clock := fixedClock{now: time.UnixMilli(123456789)}
	metrics := observability.NewRegistry()
	database.SetMetrics(metrics)
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2,
		Local:         local,
		Database:      database,
		Clock:         clock,
		RouterVersion: "0.1.0",
		Metrics:       metrics,
		Options: []MappingOption{
			{Key: "z", Value: "last"},
			{Key: "a", Value: "first"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if owner.Hash() != local.Hash || owner.Snapshot().Bytes() != nil {
		t.Fatal("new local RouterInfo has incorrect initial state")
	}
	if err = owner.ReplaceAddresses([]PublishedAddress{{
		Transport: "NTCP2",
		Cost:      3,
		Options: []MappingOption{
			{Key: "s", Value: "static"},
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: "12345"},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	owner.SetReachability(ReachabilityReachable)
	if metrics.Snapshot().Bootstrap.RouterReachable != 1 {
		t.Fatal("reachable transition was not published")
	}
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	info := owner.Snapshot()
	if info.Hash() != local.Hash || info.Published != uint64(clock.now.UnixMilli()) {
		t.Fatalf("snapshot identity/timestamp = %x / %d", info.Hash(), info.Published)
	}
	if valid, err := info.Verify(); err != nil || !valid {
		t.Fatalf("snapshot signature = %t, %v", valid, err)
	}
	if got := mappingValue(t, info.Options, "caps"); got != "KR" {
		t.Fatalf("reachable caps = %q, want KR", got)
	}
	if got := mappingValue(t, info.Options, "netId"); got != "2" {
		t.Fatalf("netId = %q, want 2", got)
	}
	if got := mappingValue(t, info.Options, "router.version"); got != "0.1.0" {
		t.Fatalf("router.version = %q", got)
	}
	if database.Routers().Len() != 1 {
		t.Fatalf("published RouterInfo was not admitted to netdb: len = %d", database.Routers().Len())
	}
	if metrics.Snapshot().NetDB.Routers != 1 {
		t.Fatalf("verified remote router gauge = %d", metrics.Snapshot().NetDB.Routers)
	}

	owner.SetReachability(ReachabilityFirewalled)
	if metrics.Snapshot().Bootstrap.RouterReachable != 0 {
		t.Fatal("firewalled transition was not published")
	}
	if owner.Snapshot().Bytes() != nil {
		t.Fatal("reachability change retained stale advertisement")
	}
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mappingValue(t, owner.Snapshot().Options, "caps"); got != "KU" {
		t.Fatalf("firewalled caps = %q, want KU", got)
	}
}

func TestLocalRouterInfoAdvertisesConfiguredFloodfillWithReachabilityState(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2, Local: local, Floodfill: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if foundation.NetworkDatabaseIsFloodfill(owner.Snapshot()) {
		t.Fatal("unknown-reachability router advertised floodfill capability")
	}
	owner.SetReachability(ReachabilityFirewalled)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if info := owner.Snapshot(); foundation.NetworkDatabaseIsFloodfill(info) || mappingValue(t, info.Options, "caps") != "KU" {
		t.Fatalf("firewalled floodfill caps = %q (isFloodfill=%t), want KU (false)", mappingValue(t, info.Options, "caps"), foundation.NetworkDatabaseIsFloodfill(info))
	}
	owner.SetReachability(ReachabilityReachable)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	info := owner.Snapshot()
	if !foundation.NetworkDatabaseIsFloodfill(info) {
		t.Fatal("reachable configured router omitted floodfill capability")
	}
	if got := mappingValue(t, info.Options, "caps"); got != "KfR" {
		t.Fatalf("floodfill caps = %q, want KfR", got)
	}
}

func TestLocalRouterInfoAdvertisesHiddenCapabilityWithoutTransit(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{
		NetworkID: 2, Local: local, NoTransit: true,
		BandwidthRateBytesPerSecond: 8 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mappingValue(t, owner.Snapshot().Options, "caps"); got != "KHU" {
		t.Fatalf("unknown-reachability non-transit caps = %q, want KHU", got)
	}
	owner.SetReachability(ReachabilityReachable)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mappingValue(t, owner.Snapshot().Options, "caps"); got != "KHR" {
		t.Fatalf("non-transit caps = %q, want KHR", got)
	}
	owner.SetReachability(ReachabilityFirewalled)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mappingValue(t, owner.Snapshot().Options, "caps"); got != "KHU" {
		t.Fatalf("firewalled non-transit caps = %q, want KHU", got)
	}
	if !owner.SetNoTransit(false) {
		t.Fatal("SetNoTransit(false) = false, want true")
	}
	if owner.SetNoTransit(false) {
		t.Fatal("idempotent SetNoTransit(false) = true, want false")
	}
	if !owner.SetNoTransit(true) {
		t.Fatal("SetNoTransit(true) = false, want true")
	}
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mappingValue(t, owner.Snapshot().Options, "caps"); got != "KHU" {
		t.Fatalf("caps after SetNoTransit(true) = %q, want KHU", got)
	}
}

func TestLocalRouterBandwidthCapabilityMatchesJavaThresholds(t *testing.T) {
	for _, test := range []struct {
		bytesPerSecond int
		want           byte
	}{
		{0, 'K'},
		{12 * 1024, 'L'},
		{48 * 1024, 'L'},
		{49 * 1024, 'M'},
		{65 * 1024, 'N'},
		{129 * 1024, 'O'},
		{257 * 1024, 'P'},
		{2001 * 1024, 'X'},
	} {
		if got := localRouterBandwidthCapability(test.bytesPerSecond); got != test.want {
			t.Fatalf("localRouterBandwidthCapability(%d) = %q, want %q", test.bytesPerSecond, got, test.want)
		}
	}
}

func TestLocalRouterInfoRejectsMalformedOptionsAndCanceledPublication(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2,
		Local:   local,
		Options: []MappingOption{{Key: "caps", Value: "R"}},
	}); !errors.Is(err, ErrLocalRouterInfoOptions) {
		t.Fatalf("caller caps option error = %v, want ErrLocalRouterInfoOptions", err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2, Local: local})
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.ReplaceAddresses([]PublishedAddress{{Transport: ""}}); !errors.Is(err, ErrLocalRouterInfoOptions) {
		t.Fatalf("empty transport error = %v, want ErrLocalRouterInfoOptions", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err = owner.Publish(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled publication error = %v, want context.Canceled", err)
	}
	if owner.Snapshot().Bytes() != nil {
		t.Fatal("canceled publication created a snapshot")
	}
}

type testLocalInfoClock func() time.Time

func (c testLocalInfoClock) Now() time.Time { return c() }

func TestLocalRouterInfoFailedAdmitLeavesSnapshotAndReachabilityUnchanged(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	var nowMs int64 = 5000
	clock := testLocalInfoClock(func() time.Time { return time.UnixMilli(nowMs) })

	// Unpublished LocalRouterInfo must stay unpublished when AdmitRouterInfo fails.
	dbMismatch := netdb.NewDatabaseForNetwork(foundation.Hash{}, netdb.DefaultBucketCapacity, 99)
	unpub, err := NewLocalRouterInfo(LocalRouterInfoConfig{
		NetworkID: 2,
		Local:     local,
		Database:  dbMismatch,
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = unpub.SetReachabilityAndPublish(context.Background(), ReachabilityReachable); err == nil {
		t.Fatal("expected AdmitRouterInfo rejection on network ID mismatch")
	}
	if unpub.Snapshot().Bytes() != nil {
		t.Fatal("failed admission fabricated a non-empty snapshot on unpublished LocalRouterInfo")
	}
	if unpub.Reachability() != ReachabilityUnknown {
		t.Fatalf("reachability changed on failed admission: got %v", unpub.Reachability())
	}

	// Previously published LocalRouterInfo must preserve exact prior timestamp and bytes.
	db := netdb.NewDatabaseForNetwork(foundation.Hash{}, netdb.DefaultBucketCapacity, 2)
	pub, err := NewLocalRouterInfo(LocalRouterInfoConfig{
		NetworkID: 2,
		Local:     local,
		Database:  db,
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = pub.ReplaceAddresses([]PublishedAddress{{
		Transport: "NTCP2",
		Options:   []MappingOption{{Key: "host", Value: "198.51.100.1"}, {Key: "port", Value: "12345"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err = pub.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := pub.Snapshot()
	// Swap in mismatched network database so AdmitRouterInfo deterministically fails.
	pub.mu.Lock()
	pub.database = dbMismatch
	pub.mu.Unlock()
	if _, err = pub.UpdateTransportEndpointsAndPublish(context.Background(), map[string]netip.AddrPort{
		"NTCP2": netip.MustParseAddrPort("198.51.100.2:23456"),
	}); err == nil {
		t.Fatal("expected AdmitRouterInfo rejection on network ID mismatch")
	}
	after := pub.Snapshot()
	if after.Published != before.Published || string(after.Bytes()) != string(before.Bytes()) {
		t.Fatalf("failed UpdateTransportEndpointsAndPublish altered snapshot: before.Published=%d after.Published=%d", before.Published, after.Published)
	}
	if pub.Reachability() != ReachabilityUnknown {
		t.Fatalf("reachability changed on failed update: got %v", pub.Reachability())
	}
}

func mappingValue(t *testing.T, mapping foundation.Mapping, key string) string {
	t.Helper()
	iterator := mapping.Iterator()
	for {
		currentKey, value, ok, err := iterator.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Fatalf("mapping does not contain %q", key)
		}
		if string(currentKey) == key {
			return string(value)
		}
	}
}
