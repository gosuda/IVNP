package router

import (
	"context"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"

	dataplanedatagram "gosuda.org/ivnp/dataplane/internal/datagram"
	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
)

type domainRoutePropertyHarness struct {
	rng      *rand.Rand
	table    *DomainRouteTable
	remotes  []foundation.Hash
	networks []string
	senders  map[string]*PreparedRouteSender
	retired  map[string]bool
	lastGen  uint64
	failures atomic.Uint64
	writes   atomic.Uint64
}

func newDomainRoutePropertyHarness(t testing.TB) *domainRoutePropertyHarness {
	t.Helper()
	h := &domainRoutePropertyHarness{
		rng:      rand.New(rand.NewPCG(0x4007e01, 0x7ab1e02)),
		networks: []string{"net0", "net1", "net2", "net3"},
		senders:  make(map[string]*PreparedRouteSender, 4),
		retired:  make(map[string]bool, 4),
	}
	h.table = NewDomainRouteTable(DomainRouteTableConfig{
		MaxRemotes: 6,
		OnSendFailure: func(DomainRouteFailure) {
			h.failures.Add(1)
		},
	})
	h.remotes = make([]foundation.Hash, 12)
	for i := range h.remotes {
		h.remotes[i][0] = byte(i + 1)
		h.remotes[i][31] = byte(0xa0 + i)
	}

	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.ReleaseSensitive)
	ratchet, err := dataplanegarlic.NewRatchetManager(local, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ratchet.ReleaseSensitive)

	rt := dataplanetunnel.NewRuntime(dataplanetunnel.RuntimeConfig{Now: func() uint64 { return 1000 }})
	token, err := rt.RegisterOutbound(dataplanetunnel.OutboundCircuit{ID: 1, NextTunnelID: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rt.RemoveCircuit(token) })

	for netIdx, netName := range h.networks {
		sender, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
			Owner:         local.Hash(),
			RouteCapacity: 16,
			Ratchet:       ratchet,
			Tunnels: preparedTestWriter(func(context.Context, dataplanetunnel.CircuitToken, dataplanetunnel.Block) error {
				h.writes.Add(1)
				return nil
			}),
			Now:    func() uint64 { return 1000 },
			NextID: func() (uint32, error) { return 1, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sender.ReleaseSensitive)
		// Install routes for odd/even subsets of remotes so SendTunnel exercises both
		// successful sends and ErrPreparedRouteMissing standby failover.
		for remIdx, remote := range h.remotes {
			if (remIdx+netIdx)%3 == 0 {
				continue
			}
			if err := sender.InstallRoute(PreparedRoute{
				Owner:      local.Hash(),
				Remote:     remote,
				Generation: 1,
				KeyType:    foundation.CryptoX25519,
				KeyData:    append([]byte{byte(remIdx + 1)}, make([]byte, 31)...),
				Circuit:    token,
				Gateway:    foundation.Hash{9},
				TunnelID:   uint32(10 + netIdx),
				Expires:    5000,
			}); err != nil {
				t.Fatal(err)
			}
		}
		h.senders[netName] = sender
	}
	return h
}

func (h *domainRoutePropertyHarness) assertGenMonotonic(t testing.TB, step int) {
	t.Helper()
	gen := h.table.EvictionGen()
	if gen < h.lastGen {
		t.Fatalf("step %d: EvictionGen decreased from %d to %d", step, h.lastGen, gen)
	}
	h.lastGen = gen
}

func (h *domainRoutePropertyHarness) runStep(t testing.TB, step int) {
	t.Helper()
	remote := h.remotes[h.rng.IntN(len(h.remotes))]
	netName := h.networks[h.rng.IntN(len(h.networks))]
	op := h.rng.IntN(100)
	switch {
	case op < 35:
		ok := h.table.InstallSlot(remote, netName, h.senders[netName], h.rng.IntN(2) == 0)
		if h.retired[netName] && ok {
			t.Fatalf("step %d: InstallSlot succeeded for retired network %s", step, netName)
		}
		if !h.retired[netName] && !ok {
			t.Fatalf("step %d: InstallSlot failed for active network %s", step, netName)
		}
	case op < 50:
		had := h.table.HasSlot(remote, netName)
		ok := h.table.SetActiveNetwork(remote, netName)
		if ok != had {
			t.Fatalf("step %d: SetActiveNetwork=%t, HasSlot=%t", step, ok, had)
		}
	case op < 75:
		pinned := ""
		if h.rng.IntN(3) == 0 {
			pinned = netName
		}
		_ = h.table.SendTunnel(context.Background(), dataplanestreamingtunnel.Delivery{
			To:            remote,
			Protocol:      dataplanedatagram.ProtocolRaw,
			PinnedNetwork: pinned,
			Payload:       []byte("probe"),
		})
	case op < 92:
		had := h.table.HasSlot(remote, netName)
		before := h.table.EvictionGen()
		h.table.RetireRemoteSlot(remote, netName)
		if h.table.HasSlot(remote, netName) {
			t.Fatalf("step %d: slot remained present after RetireRemoteSlot", step)
		}
		if had && h.table.EvictionGen() <= before {
			t.Fatalf("step %d: RetireRemoteSlot did not advance EvictionGen (%d -> %d)", step, before, h.table.EvictionGen())
		}
	case op < 97:
		// Keep at least two networks unretired until the end so traffic continues.
		if len(h.retired) < 2 && !h.retired[netName] {
			h.retired[netName] = true
			h.table.RetireSlot(netName)
			if h.table.HasSlot(remote, netName) {
				t.Fatalf("step %d: slot remained present after RetireSlot(%s)", step, netName)
			}
		}
	default:
		if active, ok := h.table.ActiveNetwork(remote); ok && !h.table.HasSlot(remote, active) {
			t.Fatalf("step %d: ActiveNetwork=%s not reported by HasSlot", step, active)
		}
	}
	h.assertGenMonotonic(t, step)
}

func TestDomainRouteTableStatefulProperty(t *testing.T) {
	t.Parallel()

	h := newDomainRoutePropertyHarness(t)
	for step := range 1_200 {
		h.runStep(t, step)
	}

	// Concurrent send / install / retire stress to verify zero deadlocks and
	// strict EvictionGen monotonicity under contention.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for worker := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			wrng := rand.New(rand.NewPCG(uint64(id+1), 0xc0ac01))
			for {
				select {
				case <-stop:
					return
				default:
				}
				remote := h.remotes[wrng.IntN(len(h.remotes))]
				_ = h.table.SendTunnel(context.Background(), dataplanestreamingtunnel.Delivery{
					To:       remote,
					Protocol: dataplanedatagram.ProtocolRaw,
					Payload:  []byte("concurrent"),
				})
			}
		}(worker)
	}

	for step := range 200 {
		h.runStep(t, 1_200+step)
	}
	close(stop)
	wg.Wait()

	// Final RetireAll drains everything and closes table to further installs/sends.
	beforeClose := h.table.EvictionGen()
	h.table.RetireAll()
	if h.table.EvictionGen() < beforeClose {
		t.Fatalf("RetireAll decreased EvictionGen: %d -> %d", beforeClose, h.table.EvictionGen())
	}
	for _, remote := range h.remotes {
		for _, netName := range h.networks {
			if h.table.HasSlot(remote, netName) {
				t.Fatalf("slot (%x, %s) remained after RetireAll", remote[:4], netName)
			}
			if h.table.InstallSlot(remote, netName, h.senders[netName], true) {
				t.Fatalf("InstallSlot succeeded after RetireAll")
			}
		}
	}
}
