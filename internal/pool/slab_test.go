package pool

import (
	"reflect"
	"sync"
	"testing"
)

func TestAcquireLeaseClassSizing(t *testing.T) {
	cases := []struct {
		req     int
		wantCap int
	}{
		{req: 0, wantCap: 0},
		{req: 1, wantCap: 256},
		{req: 256, wantCap: 256},
		{req: 257, wantCap: 512},
		{req: 512, wantCap: 512},
		{req: 513, wantCap: 1088},
		{req: 1024, wantCap: 1088},
		{req: 1028, wantCap: 1088},
		{req: 1088, wantCap: 1088},
		{req: 1089, wantCap: 1536},
		{req: 1472, wantCap: 1536},
		{req: 1536, wantCap: 1536},
		{req: 1537, wantCap: 2048},
		{req: 2048, wantCap: 2048},
		{req: 2049, wantCap: 4224},
		{req: 4097, wantCap: 4224},
		{req: 4224, wantCap: 4224},
		{req: 4225, wantCap: 8192},
		{req: 8192, wantCap: 8192},
		{req: 8193, wantCap: 16384},
		{req: 16384, wantCap: 16384},
		{req: 16385, wantCap: 32768},
		{req: 32768, wantCap: 32768},
		{req: 32769, wantCap: 65536},
		{req: 65536, wantCap: 65536},
		{req: 65537, wantCap: 65537},
	}

	for _, tc := range cases {
		lease, ok := AcquireLease(tc.req)
		if !ok {
			t.Fatalf("AcquireLease(%d) failed", tc.req)
		}
		buf, ok := lease.Bytes(tc.req)
		if !ok {
			t.Fatalf("AcquireLease(%d).Bytes(%d) failed", tc.req, tc.req)
		}
		if len(buf) != tc.req {
			t.Fatalf("AcquireLease(%d) len = %d, want %d", tc.req, len(buf), tc.req)
		}
		if cap(buf) != tc.wantCap {
			t.Fatalf("AcquireLease(%d) cap = %d, want %d", tc.req, cap(buf), tc.wantCap)
		}
		if tc.req > maxPooled && lease.class != 0 {
			t.Fatalf("AcquireLease(%d) class = %d, want 0 (unpooled)", tc.req, lease.class)
		}
		if tc.req > 0 && tc.req <= maxPooled && lease.class == 0 {
			t.Fatalf("AcquireLease(%d) class = 0, want pooled class", tc.req)
		}
		lease.Release()
	}
}

func TestAcquireLeaseZeroSentinelIsConcurrentAndZeroAlloc(t *testing.T) {
	lease, ok := AcquireLease(0)
	if !ok || lease != &emptyLease {
		t.Fatalf("AcquireLease(0) = %p, %t; want &emptyLease, true", lease, ok)
	}
	if _, ok := lease.Bytes(1); ok {
		t.Fatal("emptyLease.Bytes(1) unexpectedly succeeded")
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 256 {
				l, ok := AcquireLease(0)
				if !ok {
					t.Errorf("AcquireLease(0) failed")
					return
				}
				b, ok := l.Bytes(0)
				if !ok || len(b) != 0 {
					t.Errorf("emptyLease.Bytes(0) = %d, %t", len(b), ok)
					return
				}
				l.Release()
				l.ReleaseSensitive()
			}
		})
	}
	wg.Wait()

	allocs := testing.AllocsPerRun(100, func() {
		l, _ := AcquireLease(0)
		_, _ = l.Bytes(0)
		l.Release()
		l.ReleaseSensitive()
	})
	if allocs != 0 {
		t.Fatalf("AcquireLease(0) allocs/op = %.1f, want 0", allocs)
	}
}

func TestSlabColocatedSingleAllocation(t *testing.T) {
	if got := reflect.TypeFor[Lease]().Size(); got > 32 {
		t.Fatalf("sizeof(Lease) = %d, want <= 32", got)
	}
	for class := range leaseSlabs {
		allocs := testing.AllocsPerRun(10, func() {
			_ = leaseSlabs[class].New()
		})
		if allocs != 1 {
			t.Fatalf("leaseSlabs[%d].New() allocs = %.1f, want 1", class, allocs)
		}
	}
}

func BenchmarkAcquireLeaseRelease(b *testing.B) {
	lease, ok := AcquireLease(1024)
	if !ok {
		b.Fatal("AcquireLease failed")
	}
	lease.Release()
	b.ReportAllocs()
	for b.Loop() {
		lease, ok = AcquireLease(1024)
		if !ok {
			b.Fatal("AcquireLease failed")
		}
		lease.Release()
	}
}

func BenchmarkAcquireLeaseZero(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		lease, ok := AcquireLease(0)
		if !ok {
			b.Fatal("AcquireLease(0) failed")
		}
		lease.Release()
	}
}

func TestAcquireRejectsNegativeSize(t *testing.T) {
	if lease, ok := AcquireLease(-1); ok || lease != nil {
		t.Fatalf("AcquireLease(-1) = %v, %t", lease, ok)
	}
}

func TestLeaseReleaseRejectsUseAfterRelease(t *testing.T) {
	var zero Lease
	zero.Release()
	zero.ReleaseSensitive()

	lease, ok := AcquireLease(1)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	if _, ok := lease.Bytes(1); !ok {
		t.Fatal("leased bytes unavailable")
	}
	lease.Release()
	if bytes, ok := lease.Bytes(1); ok || bytes != nil {
		t.Fatalf("released lease bytes = %v, %t", bytes, ok)
	}
}

func TestUnpooledLeaseReleaseClearsBackingReference(t *testing.T) {
	const unpooledSize = maxPooled + 1

	lease, ok := AcquireLease(unpooledSize)
	if !ok {
		t.Fatal("AcquireLease(unpooled) failed")
	}
	if lease.class != 0 || lease.buf == nil {
		t.Fatalf("unpooled lease = class %d buf=%v, want class 0 non-nil buf", lease.class, lease.buf != nil)
	}
	lease.Release()
	if lease.buf != nil || !lease.released {
		t.Fatalf("after Release: buf=%v released=%t, want nil, true", lease.buf != nil, lease.released)
	}
	if b, ok := lease.Bytes(1); ok || b != nil {
		t.Fatalf("Bytes after unpooled Release = %v, %t", b, ok)
	}

	sensitive, ok := AcquireLease(unpooledSize)
	if !ok {
		t.Fatal("AcquireLease(unpooled sensitive) failed")
	}
	backing, ok := sensitive.Bytes(cap(sensitive.buf))
	if !ok {
		t.Fatal("unpooled sensitive backing unavailable")
	}
	for i := range backing {
		backing[i] = 0xa5
	}
	sensitive.ReleaseSensitive()
	if sensitive.buf != nil || !sensitive.released {
		t.Fatalf("after ReleaseSensitive: buf=%v released=%t, want nil, true", sensitive.buf != nil, sensitive.released)
	}
	for i, v := range backing {
		if v != 0 {
			t.Fatalf("unpooled backing[%d] = %#x after ReleaseSensitive, want 0", i, v)
		}
	}
	if b, ok := sensitive.Bytes(1); ok || b != nil {
		t.Fatalf("Bytes after unpooled ReleaseSensitive = %v, %t", b, ok)
	}
}

func TestLeaseReleaseSensitiveWipesEntireBackingStorage(t *testing.T) {
	for _, size := range []int{257, 1028, 65537} {
		lease, ok := AcquireLease(size)
		if !ok {
			t.Fatalf("AcquireLease(%d) failed", size)
		}
		backing, ok := lease.Bytes(cap(lease.buf))
		if !ok {
			t.Fatalf("AcquireLease(%d) slab capacity unavailable", size)
		}
		for index := range backing {
			backing[index] = 0xff
		}
		lease.ReleaseSensitive()

		// Observe the released storage before any acquisition can reuse it.
		for index, value := range backing {
			if value != 0 {
				t.Fatalf("size %d backing byte %d = %#x after sensitive lease release", size, index, value)
			}
		}
	}
}
