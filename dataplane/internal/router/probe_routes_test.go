package router

import (
	"context"
	"testing"

	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
)

func TestPreparedRouteSenderProbeLifecycle(t *testing.T) {
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()

	ratchet, err := dataplanegarlic.NewRatchetManager(local, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ratchet.ReleaseSensitive()

	var now uint64 = 1_000_000
	sender, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
		Owner:   local.Hash(),
		Ratchet: ratchet,
		Tunnels: nopPreparedTunnelWriter{},
		Now:     func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.ReleaseSensitive()

	remote := foundation.Hash{1, 2, 3}
	keyData := make([]byte, 32)
	keyData[0] = 7

	rt := dataplanetunnel.NewRuntime(dataplanetunnel.RuntimeConfig{})
	tok1, err := rt.RegisterOutbound(dataplanetunnel.OutboundCircuit{ID: 1, NextTunnelID: 2})
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := rt.RegisterOutbound(dataplanetunnel.OutboundCircuit{ID: 2, NextTunnelID: 3})
	if err != nil {
		t.Fatal(err)
	}

	directRoute := PreparedRoute{
		Owner:      local.Hash(),
		Remote:     remote,
		Generation: 1,
		KeyType:    foundation.CryptoX25519,
		KeyData:    keyData,
		Gateway:    foundation.Hash{10},
		TunnelID:   100,
		Circuit:    tok1,
		Expires:    now + 60_000,
		Direct:     true,
	}
	relayedRoute := PreparedRoute{
		Owner:      local.Hash(),
		Remote:     remote,
		Generation: 1,
		KeyType:    foundation.CryptoX25519,
		KeyData:    keyData,
		Gateway:    foundation.Hash{20},
		TunnelID:   200,
		Circuit:    tok2,
		Expires:    now + 60_000,
		Direct:     false,
	}

	probeA, err := sender.InstallProbeRoute(directRoute)
	if err != nil || !probeA.IsProbe() || !probeA.Direct {
		t.Fatalf("InstallProbeRoute(direct) = %+v, err=%v", probeA, err)
	}
	probeB, err := sender.InstallProbeRoute(relayedRoute)
	if err != nil || !probeB.IsProbe() || probeB.Direct {
		t.Fatalf("InstallProbeRoute(relayed) = %+v, err=%v", probeB, err)
	}
	// Neither probe pollutes active routes until promoted.
	if _, ok := sender.RouteReceipt(remote); ok {
		t.Fatal("unpromoted probes unexpectedly populated active route table")
	}

	// Promote probeA; retire probeB cleanly.
	promoted, ok := sender.PromoteProbeRoute(probeA)
	if !ok || promoted.IsProbe() || !promoted.Direct || !promoted.Confirmed() {
		t.Fatalf("PromoteProbeRoute(probeA) = %+v, ok=%t", promoted, ok)
	}
	if !sender.RetireProbeRoute(probeB) {
		t.Fatal("RetireProbeRoute(probeB) returned false")
	}
	if sender.RetireProbeRoute(probeB) {
		t.Fatal("second RetireProbeRoute(probeB) unexpectedly returned true")
	}
	active, ok := sender.RouteReceipt(remote)
	if !ok || !active.Direct || active.Gateway != directRoute.Gateway {
		t.Fatalf("active route after promotion = %+v, ok=%t", active, ok)
	}

	// InvalidateRoutes detaches and retires both active and unpromoted probe routes.
	probeC, err := sender.InstallProbeRoute(relayedRoute)
	if err != nil {
		t.Fatal(err)
	}
	sender.InvalidateRoutes(2)
	if sender.RetireProbeRoute(probeC) {
		t.Fatal("probeC should already have been detached by InvalidateRoutes")
	}
	if _, ok := sender.RouteReceipt(remote); ok {
		t.Fatal("active route should have been cleared by InvalidateRoutes")
	}
}

type nopPreparedTunnelWriter struct{}

func (nopPreparedTunnelWriter) SendBlockPrepared(context.Context, dataplanetunnel.CircuitToken, dataplanetunnel.Block) error {
	return nil
}
