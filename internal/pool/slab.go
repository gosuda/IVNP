// Package pool provides size-classed reusable byte slabs for high-throughput networking paths.
package pool

import (
	"sync"
)

const (
	numClasses = 10
	maxPooled  = 65536
)

type (
	slab256 struct {
		lease Lease
		data  [256]byte
	}
	slab512 struct {
		lease Lease
		data  [512]byte
	}
	slab1088 struct {
		lease Lease
		data  [1088]byte
	}
	slab1536 struct {
		lease Lease
		data  [1536]byte
	}
	slab2048 struct {
		lease Lease
		data  [2048]byte
	}
	slab4224 struct {
		lease Lease
		data  [4224]byte
	}
	slab8192 struct {
		lease Lease
		data  [8192]byte
	}
	slab16384 struct {
		lease Lease
		data  [16384]byte
	}
	slab32768 struct {
		lease Lease
		data  [32768]byte
	}
	slab65536 struct {
		lease Lease
		data  [65536]byte
	}
)

var (
	emptyLease = Lease{empty: true}
	leaseSlabs = [numClasses]sync.Pool{
		{New: func() any { s := new(slab256); s.lease.buf = s.data[:]; s.lease.class = 1; return &s.lease }},
		{New: func() any { s := new(slab512); s.lease.buf = s.data[:]; s.lease.class = 2; return &s.lease }},
		{New: func() any { s := new(slab1088); s.lease.buf = s.data[:]; s.lease.class = 3; return &s.lease }},
		{New: func() any { s := new(slab1536); s.lease.buf = s.data[:]; s.lease.class = 4; return &s.lease }},
		{New: func() any { s := new(slab2048); s.lease.buf = s.data[:]; s.lease.class = 5; return &s.lease }},
		{New: func() any { s := new(slab4224); s.lease.buf = s.data[:]; s.lease.class = 6; return &s.lease }},
		{New: func() any { s := new(slab8192); s.lease.buf = s.data[:]; s.lease.class = 7; return &s.lease }},
		{New: func() any { s := new(slab16384); s.lease.buf = s.data[:]; s.lease.class = 8; return &s.lease }},
		{New: func() any { s := new(slab32768); s.lease.buf = s.data[:]; s.lease.class = 9; return &s.lease }},
		{New: func() any { s := new(slab65536); s.lease.buf = s.data[:]; s.lease.class = 10; return &s.lease }},
	}
)

// Lease holds a pooled slab without slice header boxing overhead on release.
// Bytes returns a slice into the lease and becomes invalid once the lease is released.
type Lease struct {
	buf      []byte
	class    uint8 // 0 means unpooled; 1..numClasses map to leaseSlabs[class-1].
	released bool
	empty    bool
}

// AcquireLease returns a pooled slab lease with at least n bytes of capacity.
func AcquireLease(n int) (*Lease, bool) {
	if n < 0 {
		return nil, false
	}
	if n == 0 {
		return &emptyLease, true
	}
	class := classFor(n)
	if class < 0 {
		lease := &Lease{buf: make([]byte, n)}
		recordLeaseAcquire()
		return lease, true
	}
	lease := leaseSlabs[class].Get().(*Lease)
	lease.released = false
	recordLeaseAcquire()
	return lease, true
}

// Bytes returns a slice of n bytes from the leased slab.
func (l *Lease) Bytes(n int) ([]byte, bool) {
	if l == nil || l.released || n < 0 || n > cap(l.buf) {
		return nil, false
	}
	return l.buf[:n], true
}

// Release returns the lease to its slab pool, or drops the backing slice for an
// unpooled lease so it becomes immediately GC-eligible.
// Each acquired lease has single-release ownership: callers must release a
// pooled lease at most once, because the *Lease may be recycled to another
// goroutine immediately after Release returns.
func (l *Lease) Release() {
	if l == nil || l.empty || l.released {
		return
	}
	l.released = true
	if l.buf == nil {
		return
	}
	recordLeaseRelease()
	idx := l.class - 1
	if idx >= numClasses {
		l.buf = nil
		return
	}
	leaseSlabs[idx].Put(l)
}

// ReleaseSensitive zeroes the backing memory before releasing the lease.
// It follows the same single-release ownership contract as Release.
func (l *Lease) ReleaseSensitive() {
	if l == nil || l.empty || l.released || l.buf == nil {
		return
	}
	clear(l.buf[:cap(l.buf)])
	l.Release()
}

// ReleaseSensitiveBytes zeroes the first used bytes of the backing memory
// before releasing the lease, clamping out-of-range values to cap(l.buf).
// Callers must only use ReleaseSensitiveBytes when the exact dirty high-water
// bound is statically proven; otherwise call ReleaseSensitive.
func (l *Lease) ReleaseSensitiveBytes(used int) {
	if l == nil || l.empty || l.released || l.buf == nil {
		return
	}
	if used < 0 || used > cap(l.buf) {
		used = cap(l.buf)
	}
	clear(l.buf[:used])
	l.Release()
}

func classFor(n int) int {
	if n <= 0 || n > maxPooled {
		return -1
	}
	if n <= 2048 {
		if n <= 512 {
			if n <= 256 {
				return 0
			}
			return 1
		}
		if n <= 1088 {
			return 2
		}
		if n <= 1536 {
			return 3
		}
		return 4
	}
	if n <= 8192 {
		if n <= 4224 {
			return 5
		}
		return 6
	}
	if n <= 16384 {
		return 7
	}
	if n <= 32768 {
		return 8
	}
	return 9
}
