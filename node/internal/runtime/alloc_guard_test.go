//go:build !race

package noderuntime

import (
	"testing"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

func TestMigrationCoordinatorZeroAllocGuard(t *testing.T) {
	networks := []string{"netA", "netB", "netC"}
	routeTable := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{MaxRemotes: 64})
	regs := map[string]*observability.Registry{
		"netA": observability.NewRegistry(),
		"netB": observability.NewRegistry(),
		"netC": observability.NewRegistry(),
	}
	coord := newMigrationCoordinator("zero-alloc", networks, regs, defaultBalancedRoutePolicy{}, 64)
	coord.routeTable = routeTable

	execs := map[string]*dataplane.RouterPreparedRouteSender{
		"netA": {},
		"netB": {},
		"netC": {},
	}
	coord.setMembers(map[string]controlplane.AttachedDestination{
		"netA": &stubAttachedMember{exec: execs["netA"], inReady: 2, outReady: 2},
		"netB": &stubAttachedMember{exec: execs["netB"], inReady: 2, outReady: 2},
		"netC": &stubAttachedMember{exec: execs["netC"], inReady: 2, outReady: 2},
	})

	t0 := time.Unix(1000, 0)
	for i := range 64 {
		var remote foundation.Hash
		remote[0] = byte(i + 1)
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
	coord.handleTick(tick.Add(time.Second))
	tick = tick.Add(time.Second)

	allocs := testing.AllocsPerRun(100, func() {
		tick = tick.Add(time.Second)
		coord.handleTick(tick)
	})
	if allocs != 0 {
		t.Fatalf("MigrationCoordinator.handleTick allocs/run = %.2f, want 0", allocs)
	}
}
