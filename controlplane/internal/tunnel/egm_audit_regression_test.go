package tunnel

import (
	"context"
	"testing"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

func TestEGMPoolForceRenewPromotesFreshStandby(t *testing.T) {
	t.Parallel()
	pool := NewPool(8)
	pool.configureOutboundPromotion(1, 60_000)

	now := uint64(1_000_000)
	oldEntry := Entry{
		ID:        10,
		Direction: Outbound,
		Expires:   now + 600_000, // well outside renewBefore
		HopCount:  1,
	}
	if err := pool.Add(oldEntry, now); err != nil {
		t.Fatal(err)
	}
	selected := pool.SelectableOutbound(now)
	if len(selected) != 1 || selected[0].ID != oldEntry.ID {
		t.Fatalf("initial active outbound = %+v, want ID 10", selected)
	}

	if marked := pool.MarkRelayedForReplacement(now); marked != 1 {
		t.Fatalf("MarkRelayedForReplacement = %d, want 1", marked)
	}

	// Add a fresh standby replacement (even with shorter remaining lifetime).
	freshEntry := Entry{
		ID:        20,
		Direction: Outbound,
		Expires:   now + 300_000,
		HopCount:  1,
	}
	if err := pool.Add(freshEntry, now); err != nil {
		t.Fatal(err)
	}

	selected = pool.SelectableOutbound(now)
	if len(selected) != 1 || selected[0].ID != freshEntry.ID {
		t.Fatalf("after fresh standby added, SelectableOutbound = %+v, want ID 20", selected)
	}
	best, ok := pool.Select(Outbound, now)
	if !ok || best.ID != freshEntry.ID {
		t.Fatalf("Select(Outbound) = (%+v, %v), want ID 20", best, ok)
	}
}

func TestEGMHealthFailExplicitDoesNotPenalizeZeroIncrementInbound(t *testing.T) {
	t.Parallel()
	now := uint64(10_000)
	sender := new(buildCaptureSender)
	rt := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{
		Sender: sender,
		Now:    func() uint64 { return now },
	})
	pool := NewPool(8)
	if _, err := rt.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 1, FirstHop: foundation.Hash{5}, NextTunnelID: 11, ExpiresAt: now + 600_000,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(dataplane.TunnelInboundCircuit{
		ID: 2, Endpoint: dataplane.TunnelNewEndpoint(8, 4096), ExpiresAt: now + 600_000,
	}); err != nil {
		t.Fatal(err)
	}
	outTok := buildCircuitToken(t, rt, 1)
	inTok := buildCircuitToken(t, rt, 2)
	if err := pool.Add(Entry{Circuit: outTok, ID: 1, Direction: Outbound, Expires: now + 600_000}, now); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: inTok, ID: 2, Direction: Inbound, Expires: now + 600_000}, now); err != nil {
		t.Fatal(err)
	}
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	h := &Health{
		runtime:          rt,
		pool:             pool,
		maintainer:       &stubHealthMaintainer{},
		profiles:         profiles,
		now:              func() uint64 { return now },
		timeout:          1000,
		max:              8,
		failureThreshold: 2,
		pending:          make(map[uint32]pendingProbe),
		failures:         make(map[dataplane.TunnelCircuitToken]uint8),
		lastProbe:        make(map[dataplane.TunnelCircuitToken]uint64),
	}
	h.ctx, h.cancel = context.WithCancel(t.Context())
	defer h.Close()

	var peers [16]foundation.Hash
	peers[0] = foundation.Hash{3}
	probe := pendingProbe{
		outboundID:     1,
		circuit:        outTok,
		inboundLocalID: 2,
		inboundCircuit: inTok,
		peerCount:      1,
		peers:          peers,
	}
	if err := h.failExplicit(context.Background(), probe, 1, 0); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	_, inTracked := h.failures[inTok]
	outCount := h.failures[outTok]
	h.mu.Unlock()
	if inTracked {
		t.Fatal("failExplicit with inIncrement=0 unexpectedly recorded failure on inbound circuit")
	}
	if outCount != 1 {
		t.Fatalf("outbound failure count = %d, want 1", outCount)
	}
	if inEntry, ok := pool.Get(2, now); !ok || inEntry.ProbeFailures != 0 {
		t.Fatalf("inbound entry ProbeFailures = %d (ok=%v), want 0", inEntry.ProbeFailures, ok)
	}
}
