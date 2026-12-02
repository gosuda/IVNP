package noderuntime

import (
	"context"
	"math/rand/v2"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

func advanceCoordVirtualClock(d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	<-timer.C
	synctest.Wait()
}

type migrationPropertyHarness struct {
	rng        *rand.Rand
	coord      *MigrationCoordinator
	routeTable *dataplane.RouterDomainRouteTable
	networks   []string
	remotes    []foundation.Hash
	execs      map[string]*dataplane.RouterPreparedRouteSender
	retiredNet bool
}

func newMigrationPropertyHarness() *migrationPropertyHarness {
	networks := []string{"netA", "netB", "netC"}
	regs := map[string]*observability.Registry{
		"netA": observability.NewRegistry(),
		"netB": observability.NewRegistry(),
		"netC": observability.NewRegistry(),
	}
	coord := newMigrationCoordinator("prop", networks, regs, defaultBalancedRoutePolicy{}, 8)
	routeTable := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{
		MaxRemotes:    6,
		OnSendFailure: coord.onSendFailure,
	})
	coord.routeTable = routeTable

	execs := make(map[string]*dataplane.RouterPreparedRouteSender, len(networks))
	members := make(map[string]controlplane.AttachedDestination, len(networks))
	for _, netName := range networks {
		exec := &dataplane.RouterPreparedRouteSender{}
		execs[netName] = exec
		name := netName
		members[netName] = &stubAttachedMember{
			exec:     exec,
			inReady:  2,
			outReady: 2,
			prepareDestFn: func(_ context.Context, target foundation.Hash) error {
				coord.onPreparedRoute(name, target, exec)
				return nil
			},
		}
	}
	coord.setMembers(members)

	remotes := make([]foundation.Hash, 10)
	for i := range remotes {
		remotes[i][0] = byte(i + 1)
		remotes[i][31] = byte(0xc0 + i)
	}

	return &migrationPropertyHarness{
		rng:        rand.New(rand.NewPCG(0x419a7e1, 0xc009d02)),
		coord:      coord,
		routeTable: routeTable,
		networks:   networks,
		remotes:    remotes,
		execs:      execs,
	}
}

func (h *migrationPropertyHarness) runStep(step int) {
	remote := h.remotes[h.rng.IntN(len(h.remotes))]
	netName := h.networks[h.rng.IntN(len(h.networks))]
	op := h.rng.IntN(100)
	switch {
	case op < 20:
		rtt := time.Duration(5+h.rng.IntN(250)) * time.Millisecond
		h.coord.ObserveRouteRTT(remote, netName, rtt)
	case op < 38:
		sent := uint64(1 + h.rng.IntN(20))
		retrans := uint64(h.rng.IntN(5))
		h.coord.ObserveRoutePacketOutcome(remote, netName, sent, retrans)
	case op < 54:
		h.coord.ObserveInboundNetwork(remote, netName, h.rng.IntN(3) != 0)
	case op < 68:
		kind := NetworkChangeKind(h.rng.IntN(3))
		var nets []string
		if kind != NetworkChangeTopology {
			nets = []string{netName}
		}
		h.coord.NotifyNetworkChange(NetworkChangeSignal{Kind: kind, Networks: nets})
	case op < 78:
		h.coord.onPreparedRoute(netName, remote, h.execs[netName])
		if h.rng.IntN(2) == 0 {
			h.coord.notifyEstablished(remote, netName)
		}
	case op < 86:
		h.routeTable.RetireRemoteSlot(remote, netName)
	case op < 92:
		h.coord.ReportRouteSilent(remote)
	case op < 95 && !h.retiredNet && step > 150:
		h.retiredNet = true
		h.coord.removeMember("netC")
		h.routeTable.RetireSlot("netC")
		h.coord.onSlotRetired("netC")
	default:
		advanceCoordVirtualClock(250 * time.Millisecond)
	}
}

func TestMigrationCoordinatorStatefulProperty(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		h := newMigrationPropertyHarness()
		h.coord.Start()

		// Seed initial slots across remotes so ticks evaluate populated state.
		for i := range 6 {
			r := h.remotes[i]
			h.routeTable.InstallSlot(r, "netA", h.execs["netA"], true)
			h.routeTable.InstallSlot(r, "netB", h.execs["netB"], false)
			h.coord.notifyEstablished(r, "netA")
		}

		for step := range 350 {
			h.runStep(step)
		}

		// Trigger at least one full coordinator tick before shutdown.
		advanceCoordVirtualClock(defaultCoordinatorTick + 50*time.Millisecond)

		h.coord.Stop()
		h.coord.Stop() // idempotent
		h.routeTable.RetireAll()

		// Post-stop signals must never panic or block.
		h.coord.ObserveRouteRTT(h.remotes[0], "netA", 10*time.Millisecond)
		h.coord.ObserveRoutePacketOutcome(h.remotes[0], "netA", 1, 0)
		h.coord.ObserveInboundNetwork(h.remotes[0], "netA", true)
		h.coord.NotifyNetworkChange(NetworkChangeSignal{Kind: NetworkChangeTopology})
	})
}
