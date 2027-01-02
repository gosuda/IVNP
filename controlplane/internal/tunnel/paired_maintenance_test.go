package tunnel

import (
	"context"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

type pairedInboundSource struct {
	builds   []InboundBuild
	carriers []uint32
}

func (s *pairedInboundSource) NextInbound(ctx context.Context, _ uint64, carrier uint32) (InboundBuild, error) {
	if err := ctx.Err(); err != nil {
		return InboundBuild{}, err
	}
	if len(s.builds) == 0 {
		return InboundBuild{}, errRotationSource
	}
	build := s.builds[0]
	s.builds = s.builds[1:]
	build.OutboundTunnelID = carrier
	s.carriers = append(s.carriers, carrier)
	return build, nil
}

type pairedOutboundSource struct {
	builds []OutboundBuild
	routes []ReplyRoute
}

func (s *pairedOutboundSource) NextOutboundForReply(ctx context.Context, _ uint64, route ReplyRoute) (OutboundBuild, error) {
	if err := ctx.Err(); err != nil {
		return OutboundBuild{}, err
	}
	if len(s.builds) == 0 {
		return OutboundBuild{}, errRotationSource
	}
	build := s.builds[0]
	s.builds = s.builds[1:]
	build.ReplyRouter = route.Gateway
	build.ReplyTunnelID = route.TunnelID
	s.routes = append(s.routes, route)
	return build, nil
}

type cancelingPairedInboundSource struct {
	entered chan struct{}
}

func (s *cancelingPairedInboundSource) NextInbound(ctx context.Context, _ uint64, _ uint32) (InboundBuild, error) {
	close(s.entered)
	<-ctx.Done()
	return InboundBuild{}, ctx.Err()
}

func pairedInboundBuild(t *testing.T, id uint32, expires uint64) InboundBuild {
	t.Helper()
	hop := rotationBuild(t, id, expires).Hops[0]
	return InboundBuild{CircuitID: id, Hops: []ShortBuildHop{hop}, ExpiresAt: expires}
}

func discardPairedPending(manager *BuildManager) {
	manager.mu.Lock()
	inbound := make([]uint32, 0, len(manager.pendingInbound))
	for id := range manager.pendingInbound {
		inbound = append(inbound, id)
	}
	outbound := make([]uint32, 0, len(manager.pending))
	for id := range manager.pending {
		outbound = append(outbound, id)
	}
	manager.mu.Unlock()
	for _, id := range inbound {
		manager.removeInboundPending(id)
	}
	for _, id := range outbound {
		manager.removePending(id)
	}
}

func newPairedMaintainer(t *testing.T, now uint64, target int, renewBefore uint64, inbound *pairedInboundSource, outbound *pairedOutboundSource) (*PairedPoolMaintainer, *Pool, *dataplane.TunnelRuntime, *BuildManager, *buildCaptureSender) {
	t.Helper()
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(8)
	manager, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(),
		LocalRouter: foundation.Hash{1}, LocalDelivery: func(foundation.I2NPMessage) error { return nil },
		Now: func() uint64 { return now }, Random: new(buildCounterReader),
	})
	if err != nil {
		t.Fatal(err)
	}
	maintainer, err := NewPairedPoolMaintainer(PairedPoolMaintainerConfig{
		Pool: pool, Runtime: runtime, Builder: manager, InboundSource: inbound, OutboundSource: outbound,
		Now: func() uint64 { return now }, InboundTarget: target, OutboundTarget: target, RenewBefore: renewBefore,
	})
	if err != nil {
		t.Fatal(err)
	}
	return maintainer, pool, runtime, manager, sender
}

func TestPairedMaintainerBootstrapsOnceThenUsesEstablishedCarrier(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	inboundSource := &pairedInboundSource{builds: []InboundBuild{
		pairedInboundBuild(t, 101, now+10_000),
		pairedInboundBuild(t, 102, now+10_000),
	}}
	outboundSource := &pairedOutboundSource{builds: []OutboundBuild{rotationBuild(t, 201, now+10_000), rotationBuild(t, 202, now+10_000)}}
	maintainer, pool, runtime, manager, sender := newPairedMaintainer(t, now, 2, 0, inboundSource, outboundSource)
	bootstrapHop := inboundSource.builds[0].Hops[0].Router

	if started, err := maintainer.Maintain(context.Background()); err != nil || started != 1 {
		t.Fatalf("bootstrap started=%d err=%v", started, err)
	}
	if got := inboundSource.carriers; len(got) != 1 || got[0] != 0 {
		t.Fatalf("bootstrap carriers=%v, want [0]", got)
	}
	bootstrapMessages := sender.take()
	if len(bootstrapMessages) != 1 || bootstrapMessages[0].peer != bootstrapHop || bootstrapMessages[0].message.Header.Type != foundation.I2NPShortTunnelBuild {
		t.Fatalf("bootstrap direct send=%#v", bootstrapMessages)
	}
	if started, err := maintainer.Maintain(context.Background()); err != nil || started != 0 || len(inboundSource.carriers) != 1 {
		t.Fatalf("pending suppression started=%d err=%v carriers=%v", started, err, inboundSource.carriers)
	}
	discardPairedPending(manager)

	gateway := foundation.Hash{9}
	if err := pool.Add(Entry{ID: 101, Direction: Inbound, Expires: now + 10_000, Gateway: gateway, GatewayTunnelID: 701}, now); err != nil {
		t.Fatal(err)
	}
	if started, err := maintainer.Maintain(context.Background()); err != nil || started != 1 {
		t.Fatalf("outbound transition started=%d err=%v", started, err)
	}
	if len(inboundSource.carriers) != 1 || len(outboundSource.routes) != 1 || outboundSource.routes[0] != (ReplyRoute{Gateway: gateway, TunnelID: 701}) {
		t.Fatalf("transition inbound=%v outbound=%v", inboundSource.carriers, outboundSource.routes)
	}
	discardPairedPending(manager)
	sender.take()

	carrierHop := foundation.Hash{2}
	if err := pool.Add(Entry{ID: 201, Direction: Outbound, Expires: now + 10_000, HopCount: 1, Hops: [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{carrierHop}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 201, FirstHop: carrierHop, NextTunnelID: 202, ExpiresAt: now + 10_000}); err != nil {
		t.Fatal(err)
	}
	if started, err := maintainer.Maintain(context.Background()); err != nil || started != 2 {
		t.Fatalf("established parallel transitions started=%d err=%v", started, err)
	}
	if got := inboundSource.carriers; len(got) != 2 || got[1] != 201 {
		t.Fatalf("established carriers=%v, want [0 201]", got)
	}
	carrierMessages := sender.take()
	haveCarrier := false
	for _, message := range carrierMessages {
		if message.peer == carrierHop && message.message.Header.Type == foundation.I2NPTunnelData {
			haveCarrier = true
		}
	}
	if len(carrierMessages) != 2 || !haveCarrier {
		t.Fatalf("parallel carrier sends=%#v", carrierMessages)
	}
	pair, ok := maintainer.Pair(now)
	pairMismatch := !ok
	if !pairMismatch {
		pairMismatch = pair.OutboundID != 201 ||
			pair.OutboundEndpoint != carrierHop ||
			pair.InboundID != 701 ||
			pair.ReplyRouter != gateway ||
			pair.PeerCount != 1 ||
			pair.Peers[0] != carrierHop
	}
	if pairMismatch {
		t.Fatalf("pair=%#v %t", pair, ok)
	}
	if err := maintainer.Close(); err != nil {
		t.Fatal(err)
	}
	if started, err := maintainer.Maintain(context.Background()); started != 0 || err != ErrPairedMaintenanceClosed {
		t.Fatalf("Maintain after Close = %d, %v", started, err)
	}
	if pair, ok := maintainer.Pair(now); ok || pair != (CircuitPair{}) {
		t.Fatalf("Pair after Close = %#v, %t", pair, ok)
	}
}

func TestPairedMaintainerRenewsDirectionsWithOverlap(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	inboundSource := &pairedInboundSource{builds: []InboundBuild{pairedInboundBuild(t, 101, now+10_000)}}
	outboundSource := &pairedOutboundSource{builds: []OutboundBuild{rotationBuild(t, 201, now+10_000)}}
	maintainer, pool, runtime, manager, _ := newPairedMaintainer(t, now, 1, 100, inboundSource, outboundSource)
	gateway := foundation.Hash{3}
	oldInbound := Entry{ID: 100, Direction: Inbound, Expires: now + 50, Gateway: gateway, GatewayTunnelID: 700}
	oldOutbound := Entry{ID: 200, Direction: Outbound, Expires: now + 50, HopCount: 1, Hops: [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{{4}}}
	if err := pool.Add(oldInbound, now); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: oldOutbound.ID, FirstHop: foundation.Hash{4}, NextTunnelID: 201, ExpiresAt: oldOutbound.Expires}); err != nil {
		t.Fatal(err)
	}
	oldOutbound.Circuit = buildCircuitToken(t, runtime, oldOutbound.ID)
	if err := pool.Add(oldOutbound, now); err != nil {
		t.Fatal(err)
	}

	if started, err := maintainer.Maintain(context.Background()); err != nil || started != 2 {
		t.Fatalf("parallel renewals started=%d err=%v", started, err)
	}
	var inboundPending *pendingInboundBuild
	for _, pending := range manager.pendingInbound { // +checklocksignore
		inboundPending = pending
	}
	if inboundPending == nil || inboundPending.build.retireID != oldInbound.ID {
		t.Fatalf("inbound renewal=%#v", inboundPending)
	}
	var outboundPending *pendingOutboundBuild
	for _, pending := range manager.pending { // +checklocksignore
		outboundPending = pending
	}
	if outboundPending == nil || outboundPending.build.retireID != oldOutbound.ID {
		t.Fatalf("outbound renewal=%#v", outboundPending)
	}
	if _, ok := pool.Get(oldInbound.ID, now); !ok {
		t.Fatal("old inbound removed before replacement completed")
	}
	if _, ok := pool.Get(oldOutbound.ID, now); !ok {
		t.Fatal("old outbound removed before replacement completed")
	}
}

func TestPairedMaintainerBuildsReservesAfterActiveTargetsAreSatisfied(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	inbound := &pairedInboundSource{builds: []InboundBuild{pairedInboundBuild(t, 101, now+10_000)}}
	outbound := &pairedOutboundSource{builds: []OutboundBuild{rotationBuild(t, 201, now+10_000)}}
	initial, pool, runtime, manager, _ := newPairedMaintainer(t, now, 1, 100, inbound, outbound)
	defer manager.ReleaseSensitive()
	if err := initial.Close(); err != nil {
		t.Fatal(err)
	}
	maintainer, err := NewPairedPoolMaintainer(PairedPoolMaintainerConfig{
		Pool: pool, Runtime: runtime, Builder: manager, InboundSource: inbound, OutboundSource: outbound,
		Now: func() uint64 { return now }, InboundTarget: 1, OutboundTarget: 1,
		InboundBackup: 1, OutboundBackup: 1, RenewBefore: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer maintainer.Close()
	if err := pool.Add(Entry{ID: 100, Direction: Inbound, Expires: now + 10_000, Gateway: foundation.Hash{3}, GatewayTunnelID: 700}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 200, FirstHop: foundation.Hash{4}, NextTunnelID: 201, ExpiresAt: now + 10_000}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{ID: 200, Circuit: buildCircuitToken(t, runtime, 200), Direction: Outbound, Expires: now + 10_000, HopCount: 1, Hops: [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{{4}}}, now); err != nil {
		t.Fatal(err)
	}
	if started, err := maintainer.Maintain(context.Background()); err != nil || started != 2 {
		t.Fatalf("reserve builds started=%d err=%v, want two", started, err)
	}
	if started, err := maintainer.Maintain(context.Background()); err != nil || started != 0 {
		t.Fatalf("pending reserve demand duplicated: started=%d err=%v", started, err)
	}
}
func TestPairedMaintainerCloseCancelsAndJoinsActiveTransition(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(4)
	manager, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(),
		LocalRouter: foundation.Hash{1}, LocalDelivery: func(foundation.I2NPMessage) error { return nil },
		Now: func() uint64 { return now }, Random: new(buildCounterReader),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.ReleaseSensitive()
	source := &cancelingPairedInboundSource{entered: make(chan struct{})}
	maintainer, err := NewPairedPoolMaintainer(PairedPoolMaintainerConfig{
		Pool: pool, Runtime: runtime, Builder: manager, InboundSource: source, OutboundSource: new(pairedOutboundSource),
		Now: func() uint64 { return now }, InboundTarget: 1, OutboundTarget: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	maintained := make(chan error, 1)
	go func() {
		_, maintainErr := maintainer.Maintain(context.Background())
		maintained <- maintainErr
	}()
	select {
	case <-source.entered:
	case <-time.After(time.Second):
		t.Fatal("maintenance source did not enter")
	}
	if err = maintainer.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-maintained:
		if err != context.Canceled {
			t.Fatalf("active maintenance result = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not join active maintenance")
	}
}

func TestPairedMaintainerRejectsBuilderWiringMismatch(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	inbound := new(pairedInboundSource)
	outbound := new(pairedOutboundSource)
	maintainer, pool, runtime, manager, _ := newPairedMaintainer(t, now, 1, 0, inbound, outbound)
	if maintainer == nil {
		t.Fatal("matching builder wiring rejected")
	}
	otherPool := NewPool(8)
	otherRuntime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Now: func() uint64 { return now }})
	for _, config := range []PairedPoolMaintainerConfig{
		{Pool: otherPool, Runtime: runtime, Builder: manager, InboundSource: inbound, OutboundSource: outbound, Now: func() uint64 { return now }, InboundTarget: 1, OutboundTarget: 1},
		{Pool: pool, Runtime: otherRuntime, Builder: manager, InboundSource: inbound, OutboundSource: outbound, Now: func() uint64 { return now }, InboundTarget: 1, OutboundTarget: 1},
	} {
		if got, err := NewPairedPoolMaintainer(config); got != nil || err != ErrPairedMaintenanceConfig {
			t.Fatalf("mismatched wiring manager=%#v err=%v", got, err)
		}
	}
}

func TestPairedMaintainerBootstrapParallelLimit(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	inboundSource := &pairedInboundSource{builds: []InboundBuild{
		pairedInboundBuild(t, 101, now+10_000),
		pairedInboundBuild(t, 102, now+10_000),
		pairedInboundBuild(t, 103, now+10_000),
	}}
	outboundSource := &pairedOutboundSource{builds: []OutboundBuild{
		rotationBuild(t, 201, now+10_000),
		rotationBuild(t, 202, now+10_000),
	}}
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(8)
	manager, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(),
		LocalRouter: foundation.Hash{1}, LocalDelivery: func(foundation.I2NPMessage) error { return nil },
		Now: func() uint64 { return now }, Random: new(buildCounterReader),
	})
	if err != nil {
		t.Fatal(err)
	}
	maintainer, err := NewPairedPoolMaintainer(PairedPoolMaintainerConfig{
		Pool: pool, Runtime: runtime, Builder: manager, InboundSource: inboundSource, OutboundSource: outboundSource,
		Now: func() uint64 { return now }, InboundTarget: 3, OutboundTarget: 3,
		BootstrapParallelLimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Bootstrap should attempt min(inboundTarget, BootstrapParallelLimit) = min(3, 2) = 2
	started, err := maintainer.Maintain(context.Background())
	if err != nil || started != 2 {
		t.Fatalf("bootstrap parallel limit started=%d err=%v, want 2", started, err)
	}
	if got := inboundSource.carriers; len(got) != 2 || got[0] != 0 || got[1] != 0 {
		t.Fatalf("bootstrap parallel carriers=%v, want [0 0]", got)
	}
}

type sessionGateSender struct {
	buildCaptureSender
	blocked foundation.Hash
	entered chan struct{}
	exited  chan struct{}
}

func (s *sessionGateSender) HasSession(peer foundation.Hash) bool { return peer != s.blocked }

func (s *sessionGateSender) EnsureSession(ctx context.Context, peer foundation.Hash) error {
	if peer != s.blocked {
		return nil
	}
	close(s.entered)
	<-ctx.Done()
	close(s.exited)
	return ctx.Err()
}

func TestPairedMaintainerDoesNotWaitForNewTransportSession(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	inboundSource := &pairedInboundSource{builds: []InboundBuild{
		pairedInboundBuild(t, 101, now+10_000),
		pairedInboundBuild(t, 102, now+10_000),
	}}
	sender := &sessionGateSender{blocked: foundation.Hash{101, 1}, entered: make(chan struct{}), exited: make(chan struct{})}
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(8)
	manager, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(),
		LocalRouter: foundation.Hash{1}, LocalDelivery: func(foundation.I2NPMessage) error { return nil },
		Now: func() uint64 { return now }, Random: new(buildCounterReader),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.ReleaseSensitive)
	maintainer, err := NewPairedPoolMaintainer(PairedPoolMaintainerConfig{
		Pool: pool, Runtime: runtime, Builder: manager, InboundSource: inboundSource, OutboundSource: new(pairedOutboundSource),
		Now: func() uint64 { return now }, InboundTarget: 2, OutboundTarget: 1, BootstrapParallelLimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = maintainer.Close() })
	type maintainResult struct {
		started int
		err     error
	}
	maintained := make(chan maintainResult, 1)
	go func() {
		started, maintainErr := maintainer.Maintain(context.Background())
		maintained <- maintainResult{started: started, err: maintainErr}
	}()
	awaitScheduling(t, sender.entered)
	select {
	case result := <-maintained:
		if result.err != nil || result.started != 2 {
			t.Fatalf("maintenance started=%d err=%v, want 2 nil", result.started, result.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("maintenance waited for a new transport session")
	}
	if messages := sender.take(); len(messages) != 1 || messages[0].peer != (foundation.Hash{102, 1}) {
		t.Fatalf("sent builds = %+v, want one build to the connected first hop", messages)
	}
	select {
	case <-sender.exited:
		t.Fatal("session setup was canceled when the pass returned")
	default:
	}
	if err = maintainer.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sender.exited:
	default:
		t.Fatal("Close did not join the session setup attempt")
	}
}

func TestPairedMaintainerBootstrapSpeculativeOverProvisioningWithStats(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	inboundSource := &pairedInboundSource{builds: []InboundBuild{
		pairedInboundBuild(t, 101, now+10_000),
		pairedInboundBuild(t, 102, now+10_000),
		pairedInboundBuild(t, 103, now+10_000),
		pairedInboundBuild(t, 104, now+10_000),
		pairedInboundBuild(t, 105, now+10_000),
	}}
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(8)
	stats := NewBuildStatistics()
	manager, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(),
		LocalRouter: foundation.Hash{1}, LocalDelivery: func(foundation.I2NPMessage) error { return nil },
		Now:   func() uint64 { return now },
		Stats: stats,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.ReleaseSensitive)
	maintainer, err := NewPairedPoolMaintainer(PairedPoolMaintainerConfig{
		Pool: pool, Runtime: runtime, Builder: manager, InboundSource: inboundSource, OutboundSource: new(pairedOutboundSource),
		Now: func() uint64 { return now }, InboundTarget: 2, OutboundTarget: 2,
		BootstrapParallelLimit: manager.ParallelLimit(Inbound, 1), // 4 at 30% cold-start prior
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = maintainer.Close() })

	started, err := maintainer.Maintain(context.Background())
	if err != nil || started != 4 {
		t.Fatalf("speculative bootstrap started=%d err=%v, want 4 nil", started, err)
	}
}

func TestPairedMaintainerRotatesOutboundReplyRoutes(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(8)
	for index, gw := range []struct {
		id     uint32
		router foundation.Hash
		tid    uint32
	}{
		{id: 11, router: foundation.Hash{11}, tid: 101},
		{id: 12, router: foundation.Hash{12}, tid: 202},
	} {
		token, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
			ID: gw.id, Endpoint: dataplane.TunnelNewEndpoint(1, 1), ExpiresAt: now + 600_000 - uint64(index)*1_000,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = pool.Add(Entry{
			Circuit: token, ID: gw.id, Direction: Inbound, Expires: now + 600_000 - uint64(index)*1_000,
			Gateway: gw.router, GatewayTunnelID: gw.tid, HopCount: 1,
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	outboundSource := &pairedOutboundSource{builds: []OutboundBuild{
		rotationBuild(t, 201, now+600_000),
		rotationBuild(t, 202, now+600_000),
	}}
	manager, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(),
		LocalRouter: foundation.Hash{1}, LocalDelivery: func(foundation.I2NPMessage) error { return nil },
		Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.ReleaseSensitive)

	maintainer, err := NewPairedPoolMaintainer(PairedPoolMaintainerConfig{
		Pool: pool, Runtime: runtime, Builder: manager,
		InboundSource: new(pairedInboundSource), OutboundSource: outboundSource,
		Now: func() uint64 { return now }, InboundTarget: 2, OutboundTarget: 2,
		BootstrapParallelLimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = maintainer.Close() })

	started, err := maintainer.Maintain(t.Context())
	if err != nil || started != 2 {
		t.Fatalf("Maintain() = (%d, %v), want (2, nil)", started, err)
	}
	seen := make(map[uint32]bool, len(outboundSource.routes))
	for _, route := range outboundSource.routes {
		seen[route.TunnelID] = true
	}
	if !seen[101] || !seen[202] {
		t.Fatalf("outbound reply routes = %+v, want both 101 and 202", outboundSource.routes)
	}
}

func TestReplaceCreatorIgnoresProbeTelemetryMutationAndForceRenew(t *testing.T) {
	pool := NewPool(2)
	const now = uint64(100_000)
	const cutoff = uint64(280_000)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: new(buildCaptureSender), Now: func() uint64 { return now }})
	regToken := func(id uint32, expires uint64) dataplane.TunnelCircuitToken {
		t.Helper()
		tok, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
			ID: id, Endpoint: dataplane.TunnelNewEndpoint(1, 1), ExpiresAt: expires,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	retiring := Entry{
		Circuit:         regToken(11, 200_000),
		ID:              11,
		Direction:       Inbound,
		Expires:         200_000, // <= cutoff, needs renewal
		Gateway:         foundation.Hash{1},
		GatewayTunnelID: 1011,
		HopCount:        1,
		LatencyMicros:   170_000,
		ProbeSuccesses:  3,
	}
	other := Entry{
		Circuit:   regToken(12, 600_000),
		ID:        12,
		Direction: Outbound,
		Expires:   600_000,
		HopCount:  1,
	}
	if err := pool.Add(retiring, now); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(other, now); err != nil {
		t.Fatal(err)
	}

	// Mutate retiring tunnel's probe telemetry in place while a renewal claim
	// retains the pre-probe snapshot (reproduces the 171ms build-storm bug).
	pool.UpdateProbeOutcome(retiring.ID, true, 172_000)

	replacement := Entry{
		Circuit:         regToken(21, 700_000),
		ID:              21,
		Direction:       Inbound,
		Expires:         700_000,
		Gateway:         foundation.Hash{2},
		GatewayTunnelID: 2021,
		HopCount:        1,
	}
	retired, replaced, err := pool.replaceCreator(replacement, retiring, 1, cutoff, now)
	if err != nil {
		t.Fatalf("replaceCreator after UpdateProbeOutcome = %v, want nil", err)
	}
	if !replaced || retired.ID != retiring.ID || retired.ProbeSuccesses != 4 {
		t.Fatalf("replaceCreator retired = (%+v, replaced=%t), want ID=%d ProbeSuccesses=4", retired, replaced, retiring.ID)
	}

	// Remove must match installation identity after telemetry updates, while
	// still rejecting a different circuit token for the same numeric tunnel ID.
	pool.UpdateProbeOutcome(replacement.ID, true, 150_000)
	wrongToken := replacement
	wrongToken.Circuit = regToken(99, 700_000)
	if pool.Remove(wrongToken) {
		t.Fatal("Remove(wrongCircuitToken) = true, want false")
	}
	if !pool.Remove(replacement) {
		t.Fatal("Remove(staleSnapshot) = false after UpdateProbeOutcome, want true")
	}

	// MarkRelayedForReplacement sets forceRenew=true; replaceCreator must match
	// Pool.Count and exclude forceRenew tunnels from usable count.
	forcePool := NewPool(4)
	relayed := Entry{
		Circuit:         regToken(31, 600_000),
		ID:              31,
		Direction:       Inbound,
		Expires:         600_000, // > cutoff
		Gateway:         foundation.Hash{3},
		GatewayTunnelID: 3031,
		HopCount:        1,
	}
	if err := forcePool.Add(relayed, now); err != nil {
		t.Fatal(err)
	}
	if marked := forcePool.MarkRelayedForReplacement(now); marked != 1 {
		t.Fatalf("MarkRelayedForReplacement = %d, want 1", marked)
	}
	if got := forcePool.Count(Inbound, cutoff); got != 0 {
		t.Fatalf("Count(Inbound, cutoff) = %d, want 0 after MarkRelayedForReplacement", got)
	}
	fresh := Entry{
		Circuit:         regToken(32, 700_000),
		ID:              32,
		Direction:       Inbound,
		Expires:         700_000,
		Gateway:         foundation.Hash{4},
		GatewayTunnelID: 3032,
		HopCount:        1,
	}
	if _, _, err := forcePool.replaceCreator(fresh, relayed, 1, cutoff, now); err != nil {
		t.Fatalf("replaceCreator with forceRenew tunnel = %v, want nil", err)
	}
	if got := forcePool.Count(Inbound, cutoff); got != 1 {
		t.Fatalf("Count(Inbound, cutoff) after replacement = %d, want 1", got)
	}

	// MarkRelayedForReplacementByDirection separates inbound vs outbound relayed
	// tunnels and ignores 0-hop tunnels.
	dirPool := NewPool(4)
	for _, entry := range []Entry{
		{Circuit: regToken(41, 600_000), ID: 41, Direction: Inbound, Expires: 600_000, Gateway: foundation.Hash{3}, GatewayTunnelID: 3041, HopCount: 1},
		{Circuit: regToken(42, 600_000), ID: 42, Direction: Outbound, Expires: 600_000, Gateway: foundation.Hash{5}, GatewayTunnelID: 3042, HopCount: 1},
		{Circuit: regToken(43, 600_000), ID: 43, Direction: Inbound, Expires: 600_000, Gateway: foundation.Hash{6}, GatewayTunnelID: 3043, HopCount: 0},
	} {
		if err := dirPool.Add(entry, now); err != nil {
			t.Fatal(err)
		}
	}
	if inMarked, outMarked := dirPool.MarkRelayedForReplacementByDirection(now); inMarked != 1 || outMarked != 1 {
		t.Fatalf("MarkRelayedForReplacementByDirection = (%d, %d), want (1, 1)", inMarked, outMarked)
	}
	if got := dirPool.Count(Inbound, cutoff); got != 1 {
		t.Fatalf("Count(Inbound, cutoff) = %d, want 1 (0-hop inbound still usable)", got)
	}
}

func TestPairedMaintainerPairCoversAllCombinationsInSquarePool(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	maintainer, pool, runtime, manager, _ := newPairedMaintainer(t, now, 2, 0, &pairedInboundSource{}, &pairedOutboundSource{})
	defer manager.ReleaseSensitive()
	defer maintainer.Close()

	for _, id := range []uint32{101, 102} {
		if err := pool.Add(Entry{
			ID: id, Direction: Inbound, Expires: now + 60_000,
			Gateway: foundation.Hash{byte(id)}, GatewayTunnelID: id + 1000,
		}, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []uint32{201, 202} {
		if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{
			ID: id, FirstHop: foundation.Hash{byte(id)}, NextTunnelID: id + 2000, ExpiresAt: now + 60_000,
		}); err != nil {
			t.Fatal(err)
		}
		if err := pool.Add(Entry{
			Circuit: buildCircuitToken(t, runtime, id), ID: id, Direction: Outbound, Expires: now + 60_000,
			HopCount: 1, Hops: [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{{byte(id)}},
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	type pairKey struct {
		out uint32
		in  uint32
	}
	seen := make(map[pairKey]int)
	for range 4 {
		pair, ok := maintainer.Pair(now)
		if !ok {
			t.Fatal("Pair() returned false on populated 2x2 pool")
		}
		seen[pairKey{out: pair.OutboundID, in: pair.InboundLocalID}]++
	}
	if len(seen) != 4 {
		t.Fatalf("4 consecutive Pair() calls covered %d distinct (out,in) pairs (%v), want all 4", len(seen), seen)
	}

	// Nil receiver guards must fail closed without panic.
	var nilMaintainer *PairedPoolMaintainer
	if _, ok := nilMaintainer.Pair(now); ok {
		t.Fatal("nil Pair() returned true")
	}
	if _, ok := nilMaintainer.PeekPair(now); ok {
		t.Fatal("nil PeekPair() returned true")
	}
	if _, ok := nilMaintainer.ReplyPair(now); ok {
		t.Fatal("nil ReplyPair() returned true")
	}

	// Back-to-back PeekPair calls are idempotent and match the exact next Pair.
	peek1, ok := maintainer.PeekPair(now)
	if !ok {
		t.Fatal("PeekPair() #1 returned false")
	}
	peek2, ok := maintainer.PeekPair(now)
	if !ok || peek1 != peek2 {
		t.Fatalf("PeekPair() not idempotent: %+v vs %+v", peek1, peek2)
	}
	nextPair, ok := maintainer.Pair(now)
	if !ok || nextPair != peek1 {
		t.Fatalf("Pair() = %+v, want exact PeekPair() %+v", nextPair, peek1)
	}

	// Lockstep ReplyPair + Pair across 4 consecutive lookups on a 2x2 pool
	// (with interleaved PeekPair checks) must cover all 4 (out, in) pairs
	// instead of locking onto the diagonal.
	lockstepSeen := make(map[pairKey]int)
	for range 4 {
		if _, ok := maintainer.PeekPair(now); !ok {
			t.Fatal("PeekPair() returned false on populated pool")
		}
		replyPair, ok := maintainer.ReplyPair(now)
		if !ok {
			t.Fatal("ReplyPair() returned false on populated pool")
		}
		sendPair, ok := maintainer.Pair(now)
		if !ok {
			t.Fatal("Pair() returned false after ReplyPair")
		}
		lockstepSeen[pairKey{out: sendPair.OutboundID, in: replyPair.InboundLocalID}]++
	}
	if len(lockstepSeen) != 4 {
		t.Fatalf("4 lockstep ReplyPair+Pair calls covered %d distinct (out,in) pairs (%v), want all 4", len(lockstepSeen), lockstepSeen)
	}

	// ReplyPairMatching / PeekPairMatching must skip the exact entry currently
	// indexed by pairIndex.Load() rather than pinning on it.
	pinned, ok := maintainer.PeekPair(now)
	if !ok {
		t.Fatal("PeekPair() returned false before stale-skip check")
	}
	wantAltOut := uint32(202)
	if pinned.OutboundID == 202 {
		wantAltOut = 201
	}
	wantAltIn := uint32(102)
	if pinned.InboundLocalID == 102 {
		wantAltIn = 101
	}
	skipPinned := func(e Entry) bool { return e.ID != pinned.OutboundID && e.ID != pinned.InboundLocalID }
	for range 3 {
		rp, ok := maintainer.ReplyPairMatching(now, skipPinned)
		if !ok || rp.OutboundID != wantAltOut || rp.InboundLocalID != wantAltIn {
			t.Fatalf("ReplyPairMatching(skip pinned %d/%d) = (%+v, %t), want (%d, %d)", pinned.OutboundID, pinned.InboundLocalID, rp, ok, wantAltOut, wantAltIn)
		}
		pp, ok := maintainer.PeekPairMatching(now, skipPinned)
		if !ok || pp.OutboundID != wantAltOut || pp.InboundLocalID != wantAltIn {
			t.Fatalf("PeekPairMatching(skip pinned %d/%d) = (%+v, %t), want (%d, %d)", pinned.OutboundID, pinned.InboundLocalID, pp, ok, wantAltOut, wantAltIn)
		}
	}

	// Non-square pools (1x2 and 2x3) must cover every (out, in) pair without
	// starving any inbound tunnel.
	for _, tc := range []struct {
		name  string
		outs  int
		ins   int
		total int
	}{
		{name: "1x2", outs: 1, ins: 2, total: 2},
		{name: "2x3", outs: 2, ins: 3, total: 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, p, rt, mgr, _ := newPairedMaintainer(t, now, max(tc.outs, tc.ins), 0, &pairedInboundSource{}, &pairedOutboundSource{})
			defer mgr.ReleaseSensitive()
			defer m.Close()
			for i := range tc.ins {
				id := uint32(301 + i)
				if err := p.Add(Entry{
					ID: id, Direction: Inbound, Expires: now + 60_000,
					Gateway: foundation.Hash{byte(id)}, GatewayTunnelID: id + 1000,
				}, now); err != nil {
					t.Fatal(err)
				}
			}
			for i := range tc.outs {
				id := uint32(401 + i)
				if _, err := rt.RegisterOutbound(dataplane.TunnelOutboundCircuit{
					ID: id, FirstHop: foundation.Hash{byte(id)}, NextTunnelID: id + 2000, ExpiresAt: now + 60_000,
				}); err != nil {
					t.Fatal(err)
				}
				if err := p.Add(Entry{
					Circuit: buildCircuitToken(t, rt, id), ID: id, Direction: Outbound, Expires: now + 60_000,
					HopCount: 1, Hops: [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{{byte(id)}},
				}, now); err != nil {
					t.Fatal(err)
				}
			}
			covered := make(map[pairKey]int)
			for range tc.total {
				pair, ok := m.Pair(now)
				if !ok {
					t.Fatalf("%s Pair() returned false", tc.name)
				}
				covered[pairKey{out: pair.OutboundID, in: pair.InboundLocalID}]++
			}
			if len(covered) != tc.total {
				t.Fatalf("%s covered %d/%d pairs (%v)", tc.name, len(covered), tc.total, covered)
			}
		})
	}
}
