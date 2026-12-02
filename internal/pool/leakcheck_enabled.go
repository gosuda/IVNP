//go:build leakcheck

package pool

import (
	"sync/atomic"
)

// LeakCheckEnabled reports whether slab lease tracking is compiled in.
const LeakCheckEnabled = true

var activeLeases atomic.Int64

func recordLeaseAcquire() {
	activeLeases.Add(1)
}

func recordLeaseRelease() {
	activeLeases.Add(-1)
}

// ActiveLeases returns the count of acquired slab leases that have not been released.
func ActiveLeases() int64 {
	return activeLeases.Load()
}
