package noderuntime

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/observability"
)

var errTestPrepareHold = errors.New("test: hold prepare completion")

type stubAttachedMember struct {
	controlplane.AttachedDestination
	prepareHandshakeFn func(ctx context.Context, target foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error)
	prepareDestFn      func(ctx context.Context, target foundation.Hash) error
	exec               *dataplane.RouterPreparedRouteSender
	inReady            int
	outReady           int
	policy             destination.TunnelPoolConfig
	poolReadyCalls     atomic.Int64
	tunnelPolicyCalls  atomic.Int64
}

func (m *stubAttachedMember) PrepareHandshake(ctx context.Context, target foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error) {
	if m.prepareHandshakeFn != nil {
		return m.prepareHandshakeFn(ctx, target)
	}
	return &stubHandshakeFeedback{}, nil
}

func (m *stubAttachedMember) Execution() *dataplane.RouterPreparedRouteSender { return m.exec }
func (m *stubAttachedMember) PoolReadyCounts() (int, int) {
	m.poolReadyCalls.Add(1)
	return m.inReady, m.outReady
}
func (m *stubAttachedMember) TunnelPolicy() destination.TunnelPoolConfig {
	m.tunnelPolicyCalls.Add(1)
	return m.policy
}
func (m *stubAttachedMember) PrepareDestination(ctx context.Context, target foundation.Hash) error {
	if m.prepareDestFn != nil {
		return m.prepareDestFn(ctx, target)
	}
	return nil
}
func (m *stubAttachedMember) RetireFailedRemote(foundation.Hash, error)      {}
func (m *stubAttachedMember) ObserveRouteRTT(foundation.Hash, time.Duration) {}
func (m *stubAttachedMember) ObserveRoutePacketOutcome(foundation.Hash, uint64, uint64) {
}

type stubHandshakeFeedback struct {
	canceled atomic.Int32
	sent     atomic.Int32
}

func (f *stubHandshakeFeedback) SendTunnel(context.Context, dataplane.StreamingTunnelDelivery) error {
	f.sent.Add(1)
	return nil
}
func (f *stubHandshakeFeedback) Established() {}
func (f *stubHandshakeFeedback) NoResponse()  {}
func (f *stubHandshakeFeedback) Cancel()      { f.canceled.Add(1) }

type alwaysMigrateToBPolicy struct{}

func (alwaysMigrateToBPolicy) SelectRoute(current destination.PathCandidateSnapshot, candidates []destination.PathCandidateSnapshot) destination.RouteDecision {
	for i, c := range candidates {
		if c.Network == "netB" && !c.Current && c.Healthy {
			return destination.MigrateTo(i)
		}
	}
	return destination.KeepCurrentRoute()
}

func TestMigrationCoordinatorStartStopConcurrent(t *testing.T) {
	for range 16 {
		coord := newMigrationCoordinator(
			"test",
			[]string{"netA", "netB"},
			map[string]*observability.Registry{"netA": observability.NewRegistry(), "netB": observability.NewRegistry()},
			defaultBalancedRoutePolicy{},
			16,
		)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			coord.Start()
		})
		wg.Go(func() {
			<-start
			coord.Stop()
		})
		close(start)
		wg.Wait()
		coord.Stop()
	}

	// Stop before Start must prevent Start from launching after Stop.
	coord := newMigrationCoordinator("stopped-first", []string{"netA", "netB"}, nil, defaultBalancedRoutePolicy{}, 8)
	coord.Stop()
	coord.Start()
	coord.Stop()
}

func TestMigrationCoordinatorDownUntilIgnoresPreparedEstablishedAndStaleInbound(t *testing.T) {
	var remote foundation.Hash
	remote[0] = 0xAB

	execA := &dataplane.RouterPreparedRouteSender{}
	execB := &dataplane.RouterPreparedRouteSender{}
	routeTable := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{MaxRemotes: 16})
	routeTable.InstallSlot(remote, "netA", execA, false)
	routeTable.InstallSlot(remote, "netB", execB, false)

	coord := newMigrationCoordinator(
		"mesh",
		[]string{"netA", "netB"},
		map[string]*observability.Registry{"netA": observability.NewRegistry(), "netB": observability.NewRegistry()},
		alwaysMigrateToBPolicy{},
		16,
	)
	coord.routeTable = routeTable
	members := map[string]controlplane.AttachedDestination{
		"netA": &stubAttachedMember{exec: execA, inReady: 1, outReady: 1},
		"netB": &stubAttachedMember{exec: execB, inReady: 1, outReady: 1},
	}
	coord.setMembers(members)
	// Verify removeMember does not mutate caller's map.
	coord.removeMember("netB")
	if _, ok := members["netB"]; !ok {
		t.Fatal("removeMember mutated caller's members map")
	}
	coord.setMembers(members)

	t0 := time.Unix(1000, 0)
	netAIdx := coord.netIndex["netA"]
	netBIdx := coord.netIndex["netB"]
	coord.handleEstablished(coordEstablishedEvent{remote: remote, netIdx: netAIdx}, t0)
	slot, ok := coord.remoteIdx[remote]
	if !ok || coord.remotes[slot].activeNet != netAIdx {
		t.Fatalf("initial activeNet = %+v, want netA", coord.remotes)
	}

	// Mark pending targets on netB, then drop netB: pending fields must clear.
	rt := &coord.remotes[slot]
	rt.pendingTargetNet = netBIdx
	rt.pendingIsFailover = true
	rt.pendingReturnNet = netBIdx
	coord.handleNetworkChange(NetworkChangeSignal{Kind: NetworkChangeDown, Networks: []string{"netB"}}, t0.Add(time.Second))
	if rt.pendingTargetNet != noNet || rt.pendingIsFailover || rt.pendingReturnNet != noNet {
		t.Fatalf("NetworkChangeDown did not clear pending netB state: %+v", rt)
	}
	if !coord.netTrackAt(slot, netBIdx).unhealthy {
		t.Fatal("NetworkChangeDown did not mark netB unhealthy")
	}

	// handlePrepared for downed netB must not clear unhealthy or migrate.
	coord.handlePrepared(coordPreparedEvent{remote: remote, netIdx: netBIdx}, t0.Add(2*time.Second))
	if !coord.netTrackAt(slot, netBIdx).unhealthy || rt.activeNet != netAIdx {
		t.Fatalf("handlePrepared revived downed netB: activeNet=%d unhealthy=%v", rt.activeNet, coord.netTrackAt(slot, netBIdx).unhealthy)
	}

	// Non-current stale inbound packets on downed netB must not switch activeNet.
	coord.handleInbound(remote, netBIdx, false, t0.Add(3*time.Second))
	coord.handleInbound(remote, netBIdx, false, t0.Add(4*time.Second))
	if rt.activeNet != netAIdx || rt.pendingReturnNet != noNet {
		t.Fatalf("stale inbound on downed netB switched route: activeNet=%d pendingReturn=%d", rt.activeNet, rt.pendingReturnNet)
	}

	// handleEstablished for downed netB must not clear downUntil or hijack activeNet.
	coord.handleEstablished(coordEstablishedEvent{remote: remote, netIdx: netBIdx}, t0.Add(5*time.Second))
	if rt.activeNet != netAIdx || !coord.isDown(netBIdx, coord.monoNano(t0.Add(5*time.Second))) {
		t.Fatalf("handleEstablished cleared downed netB: activeNet=%d downUntilNano=%d", rt.activeNet, coord.downUntilAt(netBIdx))
	}

	// Even when netB is healthy (up), handleEstablished must not silently hijack activeNet.
	coord.setDownUntil(netBIdx, 0)
	coord.handleEstablished(coordEstablishedEvent{remote: remote, netIdx: netBIdx}, t0.Add(6*time.Second))
	if rt.activeNet != netAIdx {
		t.Fatalf("handleEstablished hijacked activeNet to %d, want %d", rt.activeNet, netAIdx)
	}
	if active, ok := routeTable.ActiveNetwork(remote); !ok || active != "netA" {
		t.Fatalf("routeTable activeNetwork = %q (ok=%v), want netA", active, ok)
	}
}

func TestDomainLegFeedbackCancelsDuplicatePreparation(t *testing.T) {
	var remote foundation.Hash
	remote[0] = 0xCD

	bothEntered := make(chan struct{})
	release := make(chan struct{})
	var entered atomic.Int32

	fb1 := &stubHandshakeFeedback{}
	fb2 := &stubHandshakeFeedback{}
	fbs := []*stubHandshakeFeedback{fb1, fb2}

	member := &stubAttachedMember{
		exec: &dataplane.RouterPreparedRouteSender{},
		prepareHandshakeFn: func(context.Context, foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error) {
			idx := entered.Add(1) - 1
			if idx == 1 {
				close(bothEntered)
			}
			<-release
			return fbs[idx], nil
		},
	}

	coord := newMigrationCoordinator("mesh", []string{"netA", "netB"}, nil, defaultBalancedRoutePolicy{}, 8)
	coord.routeTable = dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{MaxRemotes: 8})
	coord.setMembers(map[string]controlplane.AttachedDestination{"netA": member})

	leg := newDomainLegFeedback(coord, remote, "netA", false)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range 2 {
		wg.Go(func() {
			errs[i] = leg.SendTunnel(t.Context(), dataplane.StreamingTunnelDelivery{})
		})
	}
	<-bothEntered
	close(release)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("SendTunnel[%d] = %v, want nil", i, err)
		}
	}
	if totalCanceled := fb1.canceled.Load() + fb2.canceled.Load(); totalCanceled != 1 {
		t.Fatalf("duplicate Cancel count = %d, want 1", totalCanceled)
	}

	// Cancel must cancel the retained feedback and reject subsequent SendTunnel calls.
	leg.Cancel()
	if totalCanceled := fb1.canceled.Load() + fb2.canceled.Load(); totalCanceled != 2 {
		t.Fatalf("post-Cancel total Cancel count = %d, want 2", totalCanceled)
	}
	if err := leg.SendTunnel(t.Context(), dataplane.StreamingTunnelDelivery{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SendTunnel after Cancel = %v, want context.Canceled", err)
	}
}

func hasGCPointers(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.String, reflect.Slice, reflect.Map, reflect.Interface, reflect.Func, reflect.Chan:
		return true
	case reflect.Array:
		return hasGCPointers(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			if hasGCPointers(t.Field(i).Type) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func TestMigrationCoordinatorStructLayoutsAndNoScan(t *testing.T) {
	if got := reflect.TypeFor[netTrack]().Size(); got != 64 {
		t.Fatalf("sizeof(netTrack) = %d, want 64", got)
	}
	if got := reflect.TypeFor[coordTelemetryEvent]().Size(); got != 64 {
		t.Fatalf("sizeof(coordTelemetryEvent) = %d, want 64", got)
	}
	if got := reflect.TypeFor[remoteTrack]().Size(); got != 576 {
		t.Fatalf("sizeof(remoteTrack) = %d, want 576", got)
	}

	noScanTypes := []reflect.Type{
		reflect.TypeFor[netTrack](),
		reflect.TypeFor[remoteTrack](),
		reflect.TypeFor[coordTelemetryEvent](),
		reflect.TypeFor[coordPreparedEvent](),
		reflect.TypeFor[coordEstablishedEvent](),
		reflect.TypeFor[prepareKey](),
		reflect.TypeFor[netMemberSnapshot](),
	}
	for _, typ := range noScanTypes {
		if hasGCPointers(typ) {
			t.Fatalf("type %s contains GC pointers; expected noscan", typ.Name())
		}
	}
}

func TestMigrationCoordinatorLRUSwapRemoveEviction(t *testing.T) {
	for _, numNets := range []int{3, 10} {
		t.Run(fmt.Sprintf("nets_%d", numNets), func(t *testing.T) {
			networks := make([]string, numNets)
			for i := range numNets {
				networks[i] = fmt.Sprintf("net%d", i)
			}
			coord := newMigrationCoordinator("evict", networks, nil, defaultBalancedRoutePolicy{}, 4)
			t0 := time.Unix(2000, 0)

			hashes := make([]foundation.Hash, 6)
			for i := range hashes {
				hashes[i][0] = byte(i + 1)
			}

			// Insert 4 remotes with distinct timestamps; hashes[1] will be made newest
			// and hashes[0] kept oldest, then hashes[2] will be middle victim.
			for i := range 4 {
				ts := t0.Add(time.Duration(i) * time.Second)
				coord.handleEstablished(coordEstablishedEvent{remote: hashes[i], netIdx: uint8(i % numNets)}, ts)
				coord.netTrackAt(coord.remoteIdx[hashes[i]], uint8(numNets-1)).samples = uint64(i + 100)
			}
			// Touch hashes[0] so hashes[1] (at slot 1, not last) is LRU victim.
			coord.handleEstablished(coordEstablishedEvent{remote: hashes[0], netIdx: 0}, t0.Add(10*time.Second))

			// Insert hashes[4]: must evict hashes[1] (middle slot) via swap-remove.
			coord.handleEstablished(coordEstablishedEvent{remote: hashes[4], netIdx: 0}, t0.Add(11*time.Second))
			if _, ok := coord.remoteIdx[hashes[1]]; ok {
				t.Fatal("expected hashes[1] to be evicted")
			}
			if len(coord.remotes) != 4 || len(coord.remoteIdx) != 4 {
				t.Fatalf("lengths remotes=%d remoteIdx=%d, want 4", len(coord.remotes), len(coord.remoteIdx))
			}

			// Verify moved remote (hashes[3]) retained its per-net track data at its new slot.
			slot3, ok := coord.remoteIdx[hashes[3]]
			if !ok {
				t.Fatal("hashes[3] missing from remoteIdx after swap-remove")
			}
			if coord.remotes[slot3].hash != hashes[3] {
				t.Fatalf("remotes[%d].hash mismatch after swap-remove", slot3)
			}
			if got := coord.netTrackAt(slot3, uint8(numNets-1)).samples; got != 103 {
				t.Fatalf("moved remote samples = %d, want 103", got)
			}

			// Verify every remoteIdx entry matches remotes[slot].hash.
			for h, s := range coord.remoteIdx {
				if coord.remotes[s].hash != h {
					t.Fatalf("remoteIdx mismatch at slot %d", s)
				}
			}

			// Touch all except hashes[4] (at last slot) to exercise evicting slot == last.
			coord.handleEstablished(coordEstablishedEvent{remote: hashes[2], netIdx: 0}, t0.Add(20*time.Second))
			coord.handleEstablished(coordEstablishedEvent{remote: hashes[3], netIdx: 0}, t0.Add(21*time.Second))
			coord.handleEstablished(coordEstablishedEvent{remote: hashes[0], netIdx: 0}, t0.Add(22*time.Second))
			// hashes[4] is at lastUsed t0+11s (oldest) and at slot 3 (last).
			coord.handleEstablished(coordEstablishedEvent{remote: hashes[5], netIdx: 0}, t0.Add(23*time.Second))
			if _, ok := coord.remoteIdx[hashes[4]]; ok {
				t.Fatal("expected hashes[4] (last slot) to be evicted")
			}
			if len(coord.remotes) != 4 || len(coord.remoteIdx) != 4 {
				t.Fatalf("post-last-evict lengths remotes=%d remoteIdx=%d, want 4", len(coord.remotes), len(coord.remoteIdx))
			}
			for h, s := range coord.remoteIdx {
				if coord.remotes[s].hash != h {
					t.Fatalf("post-last-evict remoteIdx mismatch at slot %d", s)
				}
			}
		})
	}
}

func TestMigrationCoordinatorHandleTickSamplesMembersOnceAndTracksSlots(t *testing.T) {
	networks := []string{"netA", "netB", "netC"}
	routeTable := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{MaxRemotes: 64})
	coord := newMigrationCoordinator("tick-snap", networks, nil, defaultBalancedRoutePolicy{}, 64)
	coord.routeTable = routeTable

	execA := &dataplane.RouterPreparedRouteSender{}
	execB := &dataplane.RouterPreparedRouteSender{}
	execC := &dataplane.RouterPreparedRouteSender{}
	mA := &stubAttachedMember{exec: execA, inReady: 2, outReady: 2}
	mB := &stubAttachedMember{exec: execB, inReady: 2, outReady: 2}
	mC := &stubAttachedMember{exec: execC, inReady: 2, outReady: 2}
	coord.setMembers(map[string]controlplane.AttachedDestination{
		"netA": mA,
		"netB": mB,
		"netC": mC,
	})

	t0 := time.Unix(3000, 0)
	for i := range 64 {
		var remote foundation.Hash
		remote[0] = byte(i + 1)
		routeTable.InstallSlot(remote, "netA", execA, true)
		routeTable.InstallSlot(remote, "netB", execB, false)
		routeTable.InstallSlot(remote, "netC", execC, false)
		coord.handleEstablished(coordEstablishedEvent{remote: remote, netIdx: 0}, t0)
	}

	mA.poolReadyCalls.Store(0)
	mB.poolReadyCalls.Store(0)
	mC.poolReadyCalls.Store(0)
	mA.tunnelPolicyCalls.Store(0)
	mB.tunnelPolicyCalls.Store(0)
	mC.tunnelPolicyCalls.Store(0)

	coord.handleTick(t0.Add(time.Second))

	for name, m := range map[string]*stubAttachedMember{"netA": mA, "netB": mB, "netC": mC} {
		if got := m.poolReadyCalls.Load(); got != 1 {
			t.Fatalf("%s PoolReadyCounts calls = %d, want 1", name, got)
		}
		if got := m.tunnelPolicyCalls.Load(); got != 1 {
			t.Fatalf("%s TunnelPolicy calls = %d, want 1", name, got)
		}
	}

	// Retiring a slot clears the corresponding slotMask bit on subsequent ticks.
	coord.removeMember("netB")
	routeTable.RetireSlot("netB")
	coord.onSlotRetired("netB")
	coord.handleTick(t0.Add(2 * time.Second))
	for i := range coord.remotes {
		if coord.remotes[i].slotMask&(uint64(1)<<1) != 0 {
			t.Fatalf("remote[%d] retained retired netB bit in slotMask", i)
		}
	}
}

func TestMigrationCoordinatorEpochHandlesEqualEpochTimestamp(t *testing.T) {
	coord := newMigrationCoordinator("epoch", []string{"netA", "netB"}, nil, defaultBalancedRoutePolicy{}, 8)
	t0 := time.Unix(5000, 0)
	coord.nowFn = func() time.Time { return t0 }

	if got := coord.monoNano(t0); got != 1 {
		t.Fatalf("monoNano(t0) = %d, want 1", got)
	}
	if got := coord.monoNano(time.Time{}); got != 0 {
		t.Fatalf("monoNano(zero) = %d, want 0", got)
	}
	if got := coord.monoNano(t0.Add(defaultDownHoldoff)); got != int64(defaultDownHoldoff)+1 {
		t.Fatalf("monoNano(t0+holdoff) = %d, want %d", got, int64(defaultDownHoldoff)+1)
	}

	// Marking netB down at t0 and ticking at t0+defaultDownHoldoff must expire holdoff.
	var remote foundation.Hash
	remote[0] = 0x42
	coord.handleEstablished(coordEstablishedEvent{remote: remote, netIdx: 0}, t0)
	coord.handleNetworkChange(NetworkChangeSignal{Kind: NetworkChangeDown, Networks: []string{"netB"}}, t0)
	if !coord.isDown(1, coord.monoNano(t0)) {
		t.Fatal("netB should be down at t0")
	}
	coord.handleTick(t0.Add(defaultDownHoldoff))
	if coord.isDown(1, coord.monoNano(t0.Add(defaultDownHoldoff))) {
		t.Fatal("netB down holdoff did not expire on tick")
	}
}

func TestMigrationCoordinatorDetectsRetireRemoteSlotAndLRUEviction(t *testing.T) {
	t.Run("retire_remote_slot", func(t *testing.T) {
		var remote foundation.Hash
		remote[0] = 0x51

		execA := &dataplane.RouterPreparedRouteSender{}
		execB := &dataplane.RouterPreparedRouteSender{}
		routeTable := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{MaxRemotes: 8})
		routeTable.InstallSlot(remote, "netA", execA, true)
		routeTable.InstallSlot(remote, "netB", execB, false)

		rewarmed := make(chan foundation.Hash, 4)
		mA := &stubAttachedMember{exec: execA, inReady: 1, outReady: 1}
		mB := &stubAttachedMember{
			exec:     execB,
			inReady:  0,
			outReady: 0,
			prepareDestFn: func(_ context.Context, target foundation.Hash) error {
				rewarmed <- target
				return nil
			},
		}

		coord := newMigrationCoordinator("retire-slot", []string{"netA", "netB"}, nil, defaultBalancedRoutePolicy{}, 8)
		coord.routeTable = routeTable
		coord.setMembers(map[string]controlplane.AttachedDestination{"netA": mA, "netB": mB})
		t.Cleanup(func() {
			coord.cancel()
			coord.wg.Wait()
		})

		t0 := time.Unix(6000, 0)
		coord.handleEstablished(coordEstablishedEvent{remote: remote, netIdx: 0}, t0)
		slot := coord.remoteIdx[remote]
		var snapBuf [maxInlineDomainNets]netMemberSnapshot
		snaps := coord.snapshotMembers(snapBuf[:], coord.monoNano(t0))
		cands := coord.buildCandidatesWithSnapshots(slot, false, snaps, 0)
		if !cands[1].Ready {
			t.Fatal("expected netB candidate Ready=true while slot is installed")
		}

		// Retire only netB for remote; candidate evaluation must immediately stop
		// reporting Ready=true and handleTick must re-warm the evicted standby slot.
		routeTable.RetireRemoteSlot(remote, "netB")
		cands = coord.buildCandidatesWithSnapshots(slot, false, snaps, 0)
		if cands[1].Ready {
			t.Fatal("netB candidate still reported Ready=true after RetireRemoteSlot")
		}
		if coord.remotes[slot].slotMask&(uint64(1)<<1) != 0 {
			t.Fatal("slotMask retained evicted netB bit after RetireRemoteSlot")
		}

		coord.handleTick(t0.Add(time.Second))
		select {
		case got := <-rewarmed:
			if got != remote {
				t.Fatalf("re-warmed remote = %x, want %x", got, remote)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for MigrationCoordinator to re-warm retired standby slot")
		}
	})

	t.Run("lru_eviction", func(t *testing.T) {
		var r1, r2, r3 foundation.Hash
		r1[0], r2[0], r3[0] = 0x61, 0x62, 0x63

		execA := &dataplane.RouterPreparedRouteSender{}
		execB := &dataplane.RouterPreparedRouteSender{}
		routeTable := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{MaxRemotes: 2})
		routeTable.InstallSlot(r1, "netA", execA, true)
		routeTable.InstallSlot(r1, "netB", execB, false)
		routeTable.InstallSlot(r2, "netA", execA, true)
		routeTable.InstallSlot(r2, "netB", execB, false)

		rewarmed := make(chan foundation.Hash, 4)
		mA := &stubAttachedMember{exec: execA, inReady: 1, outReady: 1}
		mB := &stubAttachedMember{
			exec:     execB,
			inReady:  0,
			outReady: 0,
			prepareDestFn: func(_ context.Context, target foundation.Hash) error {
				rewarmed <- target
				return errTestPrepareHold
			},
		}

		coord := newMigrationCoordinator("lru-evict", []string{"netA", "netB"}, nil, defaultBalancedRoutePolicy{}, 8)
		coord.routeTable = routeTable
		coord.setMembers(map[string]controlplane.AttachedDestination{"netA": mA, "netB": mB})
		t.Cleanup(func() {
			coord.cancel()
			coord.wg.Wait()
		})

		t0 := time.Unix(7000, 0)
		coord.handleEstablished(coordEstablishedEvent{remote: r1, netIdx: 0}, t0)
		coord.handleEstablished(coordEstablishedEvent{remote: r2, netIdx: 0}, t0.Add(time.Millisecond))

		// Installing r3 into the 2-slot DomainRouteTable evicts LRU remote r1.
		routeTable.InstallSlot(r3, "netA", execA, true)
		if routeTable.HasSlot(r1, "netB") {
			t.Fatal("expected DomainRouteTable LRU eviction to remove r1")
		}

		// handleTick must detect the eviction via EvictionGen, clear r1's stale
		// slotMask, report Ready=false, and schedule a standby re-warm for r1.
		coord.handleTick(t0.Add(time.Second))
		slot1 := coord.remoteIdx[r1]
		if coord.remotes[slot1].slotMask&(uint64(1)<<1) != 0 {
			t.Fatal("r1 retained stale netB slotMask bit after DomainRouteTable LRU eviction")
		}
		var snapBuf [maxInlineDomainNets]netMemberSnapshot
		snaps := coord.snapshotMembers(snapBuf[:], coord.monoNano(t0.Add(time.Second)))
		cands := coord.buildCandidatesWithSnapshots(slot1, false, snaps, 0)
		if cands[1].Ready {
			t.Fatal("r1 netB candidate still reported Ready=true after DomainRouteTable LRU eviction")
		}
		select {
		case got := <-rewarmed:
			if got != r1 {
				t.Fatalf("re-warmed remote = %x, want r1 (%x)", got, r1)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for MigrationCoordinator to re-warm LRU-evicted remote")
		}
	})
}

func BenchmarkMigrationCoordinatorTick256Remotes(b *testing.B) {
	networks := []string{"netA", "netB", "netC"}
	routeTable := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{MaxRemotes: 256})
	regs := map[string]*observability.Registry{
		"netA": observability.NewRegistry(),
		"netB": observability.NewRegistry(),
		"netC": observability.NewRegistry(),
	}
	coord := newMigrationCoordinator("bench", networks, regs, defaultBalancedRoutePolicy{}, 256)
	coord.routeTable = routeTable

	execA := &dataplane.RouterPreparedRouteSender{}
	execB := &dataplane.RouterPreparedRouteSender{}
	execC := &dataplane.RouterPreparedRouteSender{}
	execs := map[string]*dataplane.RouterPreparedRouteSender{
		"netA": execA,
		"netB": execB,
		"netC": execC,
	}
	coord.setMembers(map[string]controlplane.AttachedDestination{
		"netA": &stubAttachedMember{exec: execA, inReady: 2, outReady: 2},
		"netB": &stubAttachedMember{exec: execB, inReady: 2, outReady: 2},
		"netC": &stubAttachedMember{exec: execC, inReady: 2, outReady: 2},
	})

	t0 := time.Unix(1000, 0)
	for i := range 256 {
		var remote foundation.Hash
		remote[0] = byte(i)
		remote[1] = byte(i >> 8)
		remote[31] = 1
		for _, netName := range networks {
			routeTable.InstallSlot(remote, netName, execs[netName], netName == "netA")
		}
		coord.handleEstablished(coordEstablishedEvent{remote: remote, netIdx: 0}, t0)
		coord.handleTelemetry(coordTelemetryEvent{kind: telemetryRTT, remote: remote, netIdx: 0, rtt: 40 * time.Millisecond}, t0)
		coord.handleTelemetry(coordTelemetryEvent{kind: telemetryRTT, remote: remote, netIdx: 1, rtt: 45 * time.Millisecond}, t0)
		coord.handleTelemetry(coordTelemetryEvent{kind: telemetryRTT, remote: remote, netIdx: 2, rtt: 50 * time.Millisecond}, t0)
	}

	tick := t0
	b.ReportAllocs()
	for b.Loop() {
		tick = tick.Add(time.Second)
		coord.handleTick(tick)
	}
}
