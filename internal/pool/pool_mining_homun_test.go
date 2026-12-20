package pool

import (
	"context"
	"math"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sched"
)

func TestMiningPoolConcurrentAcquireReleaseSched(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		workers := t.Draw("workers", gen.IntRange(2, 6))
		opsPerWorker := t.Draw("ops", gen.IntRange(2, 6))
		sizes := make([][]int, workers)
		for w := range workers {
			sizes[w] = make([]int, opsPerWorker)
			for i := range opsPerWorker {
				sizes[w][i] = t.Draw("size", gen.OneOf(0, 1, 256, 257, 1088, 1089, 4224, 65536, 65537))
			}
		}

		// Local per-run ownership check: no two concurrent live pooled leases may alias the same *Lease or backing slice.
		var mu sched.Mutex
		active := make(map[*Lease]int)
		var overlapErr bool

		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(ctx context.Context) {
			var wg sched.WaitGroup
			for w := range workers {
				wg.Go(func() {
					for i, n := range sizes[w] {
						if !exerciseLeaseSlot(w, i, n, &mu, active) {
							mu.Lock()
							overlapErr = true
							mu.Unlock()
							return
						}
					}
				})
			}
			wg.Wait()
		})
		if overlapErr {
			t.Fatalf("concurrent slab lease aliasing or data corruption detected")
		}
		if len(active) != 0 {
			t.Fatalf("leaked active leases: %d", len(active))
		}
	}, homun.WithWorkers(1), homun.WithChecks(60), homun.WithSwarm())
}

func exerciseLeaseSlot(w, i, n int, mu *sched.Mutex, active map[*Lease]int) bool {
	lease, ok := AcquireLease(n)
	if !ok || lease == nil {
		return false
	}
	buf, ok := lease.Bytes(n)
	if !ok || len(buf) != n {
		lease.Release()
		return false
	}
	if n > 0 {
		tag := byte(w*17 + i + 1)
		buf[0] = tag
		if n > 1 {
			buf[n-1] = ^tag
		}
		mu.Lock()
		_, dup := active[lease]
		active[lease] = w
		mu.Unlock()
		if dup {
			lease.Release()
			return false
		}
		sched.Yield()
		intact := buf[0] == tag && (n == 1 || buf[n-1] == ^tag)
		mu.Lock()
		delete(active, lease)
		mu.Unlock()
		if !intact {
			lease.Release()
			return false
		}
	}
	if (w+i)%2 == 0 {
		lease.ReleaseSensitive()
	} else {
		lease.Release()
	}
	return true
}

func TestMiningPoolLeaseBoundsAndEdgeSizes(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		n := t.Draw("n", gen.OneOf(math.MinInt, -1, 0, 1, 255, 256, 257, 512, 513, 1088, 1089, 1536, 1537, 2048, 2049, 4224, 4225, 8192, 8193, 16384, 16385, 32768, 32769, 65536, 65537, 70000))
		lease, ok := AcquireLease(n)
		if n < 0 {
			if ok || lease != nil {
				t.Fatalf("AcquireLease(%d) = (%v, %t), want (nil, false)", n, lease, ok)
			}
			return
		}
		if !ok || lease == nil {
			t.Fatalf("AcquireLease(%d) failed", n)
		}
		buf, ok := lease.Bytes(n)
		if !ok || len(buf) != n {
			t.Fatalf("Bytes(%d) = (len=%d, %t)", n, len(buf), ok)
		}
		if _, ok := lease.Bytes(-1); ok {
			t.Fatalf("Bytes(-1) succeeded")
		}
		if n > 0 {
			if _, ok := lease.Bytes(cap(buf) + 1); ok {
				t.Fatalf("Bytes(cap+1) succeeded")
			}
			for i := range buf {
				buf[i] = 0xa5
			}
			full, ok := lease.Bytes(cap(buf))
			if !ok {
				t.Fatalf("Bytes(cap) failed")
			}
			lease.ReleaseSensitive()
			if lease.class != 0 {
				// Observe before reuse: single-threaded check.
				for i, v := range full {
					if v != 0 {
						t.Fatalf("pooled backing[%d] = %#x after ReleaseSensitive", i, v)
					}
				}
			}
		} else {
			lease.ReleaseSensitive()
		}
		// Double-release on zero/unpooled must be safe; on pooled it's forbidden by contract, so only test double release on empty/unpooled.
		if n == 0 || n > maxPooled {
			lease.Release()
			lease.ReleaseSensitive()
		}
	}, homun.WithChecks(100), homun.WithSwarm())
}
