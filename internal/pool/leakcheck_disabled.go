//go:build !leakcheck

package pool

// LeakCheckEnabled reports whether slab lease tracking is compiled in.
const LeakCheckEnabled = false

func recordLeaseAcquire() {}

func recordLeaseRelease() {}

// ActiveLeases returns the count of acquired slab leases that have not been released.
// Without the leakcheck build tag, it always returns 0.
func ActiveLeases() int64 { return 0 }
