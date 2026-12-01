package noderuntime

import (
	"context"
	"errors"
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

type stubAttachedMember struct {
	controlplane.AttachedDestination
	prepareHandshakeFn func(ctx context.Context, target foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error)
	exec               *dataplane.RouterPreparedRouteSender
	inReady            int
	outReady           int
	policy             destination.TunnelPoolConfig
}

func (m *stubAttachedMember) PrepareHandshake(ctx context.Context, target foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error) {
	if m.prepareHandshakeFn != nil {
		return m.prepareHandshakeFn(ctx, target)
	}
	return &stubHandshakeFeedback{}, nil
}

func (m *stubAttachedMember) Execution() *dataplane.RouterPreparedRouteSender { return m.exec }
func (m *stubAttachedMember) PoolReadyCounts() (int, int)                     { return m.inReady, m.outReady }
func (m *stubAttachedMember) TunnelPolicy() destination.TunnelPoolConfig      { return m.policy }
func (m *stubAttachedMember) PrepareDestination(context.Context, foundation.Hash) error {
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
	coord.handleEstablished(coordEstablishedEvent{remote: remote, network: "netA"}, t0)
	rt := coord.remotes[remote]
	if rt == nil || rt.activeNet != "netA" {
		t.Fatalf("initial activeNet = %+v, want netA", rt)
	}

	// Mark pending targets on netB, then drop netB: pending fields must clear.
	rt.pendingTargetNet = "netB"
	rt.pendingIsFailover = true
	rt.pendingReturnNet = "netB"
	coord.handleNetworkChange(NetworkChangeSignal{Kind: NetworkChangeDown, Networks: []string{"netB"}}, t0.Add(time.Second))
	if rt.pendingTargetNet != "" || rt.pendingIsFailover || rt.pendingReturnNet != "" {
		t.Fatalf("NetworkChangeDown did not clear pending netB state: %+v", rt)
	}
	if !rt.perNet["netB"].unhealthy {
		t.Fatal("NetworkChangeDown did not mark netB unhealthy")
	}

	// handlePrepared for downed netB must not clear unhealthy or migrate.
	coord.handlePrepared(coordPreparedEvent{remote: remote, network: "netB"}, t0.Add(2*time.Second))
	if !rt.perNet["netB"].unhealthy || rt.activeNet != "netA" {
		t.Fatalf("handlePrepared revived downed netB: activeNet=%q unhealthy=%v", rt.activeNet, rt.perNet["netB"].unhealthy)
	}

	// Non-current stale inbound packets on downed netB must not switch activeNet.
	coord.handleInbound(remote, "netB", false, t0.Add(3*time.Second))
	coord.handleInbound(remote, "netB", false, t0.Add(4*time.Second))
	if rt.activeNet != "netA" || rt.pendingReturnNet != "" {
		t.Fatalf("stale inbound on downed netB switched route: activeNet=%q pendingReturn=%q", rt.activeNet, rt.pendingReturnNet)
	}

	// handleEstablished for downed netB must not clear downUntil or hijack activeNet.
	coord.handleEstablished(coordEstablishedEvent{remote: remote, network: "netB"}, t0.Add(5*time.Second))
	if rt.activeNet != "netA" || !t0.Add(5*time.Second).Before(coord.downUntil["netB"]) {
		t.Fatalf("handleEstablished cleared downed netB: activeNet=%q downUntil=%v", rt.activeNet, coord.downUntil["netB"])
	}

	// Even when netB is healthy (up), handleEstablished must not silently hijack activeNet.
	delete(coord.downUntil, "netB")
	coord.handleEstablished(coordEstablishedEvent{remote: remote, network: "netB"}, t0.Add(6*time.Second))
	if rt.activeNet != "netA" {
		t.Fatalf("handleEstablished hijacked activeNet to %q, want netA", rt.activeNet)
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
