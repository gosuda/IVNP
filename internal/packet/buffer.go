// Package packet provides packet buffer primitives for zero-allocation I2NP packet encoding and parsing.
package packet

import (
	"math"
	"sync"

	"gosuda.org/ivnp/internal/pool"
)

// Buffer is a single-owner packet buffer that supports prepending headers and appending payloads.
// It is not safe for concurrent use. Slices returned by its methods borrow the underlying memory.
type Buffer struct {
	lease    *pool.Lease
	data     []byte
	reserved int32
	start    int32
	end      int32
	limit    int32
	released bool
}

// Acquire gets a Buffer with headroom for reserved header bytes and payloadCapacity payload bytes.
func Acquire(reserved, payloadCapacity int) (*Buffer, bool) {
	if reserved < 0 || payloadCapacity < 0 || reserved > math.MaxInt32-payloadCapacity {
		return nil, false
	}

	b := bufferPool.Get().(*Buffer)
	limit := reserved + payloadCapacity
	lease, ok := pool.AcquireLease(limit)
	if !ok {
		bufferPool.Put(b)
		return nil, false
	}
	bytes, ok := lease.Bytes(limit)
	if !ok {
		lease.Release()
		bufferPool.Put(b)
		return nil, false
	}
	*b = Buffer{
		lease:    lease,
		data:     bytes,
		reserved: int32(reserved),
		start:    int32(reserved),
		end:      int32(reserved),
		limit:    int32(limit),
	}
	return b, true
}

// Release returns the buffer and its underlying slab back to their pools.
func (b *Buffer) Release() {
	if b == nil || b.released {
		return
	}
	lease := b.lease
	*b = Buffer{released: true}
	lease.Release()
	bufferPool.Put(b)
}

// ReleaseSensitive zeroes the backing slab before returning the buffer to the pool.
func (b *Buffer) ReleaseSensitive() {
	if b == nil || b.released {
		return
	}
	lease := b.lease
	*b = Buffer{released: true}
	lease.ReleaseSensitive()
	bufferPool.Put(b)
}

// Push reserves n bytes in the header headroom and returns the writable slice.
func (b *Buffer) Push(n int) ([]byte, bool) {
	if !b.live() || n < 0 || n > b.availableHeader() {
		return nil, false
	}
	end := b.start
	b.start -= int32(n)
	return b.data[b.start:end], true
}

// Append reserves n bytes at the end of the payload and returns the writable slice.
func (b *Buffer) Append(n int) ([]byte, bool) {
	if !b.live() || n < 0 || n > int(b.limit-b.end) {
		return nil, false
	}
	start := b.end
	b.end += int32(n)
	return b.data[start:b.end], true
}

// RollbackAppend rewinds the payload end cursor by n bytes and zeroes the rolled-back tail.
func (b *Buffer) RollbackAppend(n int) bool {
	if !b.live() || n < 0 || int32(n) > b.end-max(b.start, b.reserved) {
		return false
	}
	clear(b.data[b.end-int32(n) : b.end])
	b.end -= int32(n)
	return true
}

// Consume advances the read cursor by n bytes and returns the consumed slice.
func (b *Buffer) Consume(n int) ([]byte, bool) {
	if !b.live() || n < 0 || n > int(b.end-b.start) {
		return nil, false
	}
	start := b.start
	b.start += int32(n)
	return b.data[start:b.start], true
}

// Header returns the active header bytes.
func (b *Buffer) Header() ([]byte, bool) {
	if !b.live() {
		return nil, false
	}
	if b.start >= b.reserved {
		return b.data[b.reserved:b.reserved], true
	}
	return b.data[b.start:b.reserved], true
}

// Payload returns the active payload bytes.
func (b *Buffer) Payload() ([]byte, bool) {
	if !b.live() {
		return nil, false
	}
	start := max(b.start, b.reserved)
	return b.data[start:b.end], true
}

// Bytes returns all active bytes (headers + payload).
func (b *Buffer) Bytes() ([]byte, bool) {
	if !b.live() {
		return nil, false
	}
	return b.data[b.start:b.end], true
}

// AvailableHeader returns remaining header headroom.
func (b *Buffer) AvailableHeader() (int, bool) {
	if !b.live() {
		return 0, false
	}
	return b.availableHeader(), true
}

// AvailablePayload returns remaining payload capacity.
func (b *Buffer) AvailablePayload() (int, bool) {
	if !b.live() {
		return 0, false
	}
	return int(b.limit - b.end), true
}

func (b *Buffer) availableHeader() int {
	if b.start > b.reserved {
		return 0
	}
	return int(b.start)
}

func (b *Buffer) live() bool {
	return b != nil && !b.released
}

var bufferPool = sync.Pool{
	New: func() any {
		return new(Buffer)
	},
}
