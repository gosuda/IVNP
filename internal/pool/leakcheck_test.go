package pool

import (
	"runtime/debug"
	"testing"
)

func raceDetectorEnabled() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range info.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}

func TestActiveLeasesTracksPooledAndUnpooled(t *testing.T) {
	before := ActiveLeases()

	// Nil, zero-value, negative, and empty sentinel leases must never affect active count.
	var nilLease *Lease
	nilLease.Release()
	nilLease.ReleaseSensitive()

	var zeroLease Lease
	zeroLease.Release()
	zeroLease.ReleaseSensitive()

	if l, ok := AcquireLease(-1); ok || l != nil {
		t.Fatalf("AcquireLease(-1) = (%v, %t), want (nil, false)", l, ok)
	}
	empty, ok := AcquireLease(0)
	if !ok {
		t.Fatal("AcquireLease(0) failed")
	}
	empty.Release()
	empty.ReleaseSensitive()

	if got := ActiveLeases() - before; got != 0 {
		t.Fatalf("delta after sentinel/noop operations = %d, want 0", got)
	}

	sizes := []int{1, 256, 1088, 4224, maxPooled, maxPooled + 1, maxPooled + 4096}
	held := make([]*Lease, 0, len(sizes))
	for i, size := range sizes {
		l, acquired := AcquireLease(size)
		if !acquired {
			t.Fatalf("AcquireLease(%d) failed", size)
		}
		held = append(held, l)
		wantDelta := int64(0)
		if LeakCheckEnabled {
			wantDelta = int64(i + 1)
		}
		if got := ActiveLeases() - before; got != wantDelta {
			t.Fatalf("after AcquireLease(%d): delta = %d, want %d", size, got, wantDelta)
		}
	}

	// Release alternating leases with Release and ReleaseSensitive; neither may double-decrement.
	for i, l := range held {
		if i%2 == 0 {
			l.Release()
		} else {
			l.ReleaseSensitive()
		}
		wantDelta := int64(0)
		if LeakCheckEnabled {
			wantDelta = int64(len(held) - i - 1)
		}
		if got := ActiveLeases() - before; got != wantDelta {
			t.Fatalf("after releasing held[%d] (size=%d): delta = %d, want %d", i, sizes[i], got, wantDelta)
		}
	}

	// Releasing an already-released unpooled lease a second time must not double-decrement.
	unpooled := held[len(held)-1]
	unpooled.Release()
	unpooled.ReleaseSensitive()

	if got := ActiveLeases(); got != before {
		t.Fatalf("final ActiveLeases() = %d, want %d (delta=%d)", got, before, got-before)
	}
	if !LeakCheckEnabled && before != 0 {
		t.Fatalf("ActiveLeases() without leakcheck tag = %d, want 0", before)
	}
}

func TestAcquireLeaseReleaseZeroAllocs(t *testing.T) {
	if raceDetectorEnabled() {
		t.Skip("sync.Pool randomly drops entries under -race")
	}
	// Warm the 1088-byte slab class before measuring steady-state allocations.
	warm, ok := AcquireLease(1024)
	if !ok {
		t.Fatal("warm AcquireLease(1024) failed")
	}
	warm.Release()

	allocs := testing.AllocsPerRun(100, func() {
		l, ok := AcquireLease(1024)
		if !ok {
			t.Fatal("AcquireLease(1024) failed")
		}
		if _, ok := l.Bytes(1024); !ok {
			t.Fatal("Bytes(1024) failed")
		}
		l.Release()
	})
	if allocs != 0 {
		t.Fatalf("AcquireLease+Release allocs/run = %.1f, want 0", allocs)
	}

	sensitiveAllocs := testing.AllocsPerRun(100, func() {
		l, ok := AcquireLease(1024)
		if !ok {
			t.Fatal("AcquireLease(1024) failed")
		}
		l.ReleaseSensitive()
	})
	if sensitiveAllocs != 0 {
		t.Fatalf("AcquireLease+ReleaseSensitive allocs/run = %.1f, want 0", sensitiveAllocs)
	}
}
