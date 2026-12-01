// Package tunnel reassembles bounded I2NP tunnel fragments.
package tunnel

import (
	"bytes"
	"errors"
	"math/bits"
	"sync"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

const (
	defaultReassemblerEntries = 128
	defaultReassemblerMaxSize = 62_690
	maxFragmentDataLen        = 1<<16 - 1
)

var (
	ErrFragment = errors.New("tunnel: invalid fragment")
	ErrTooLarge = errors.New("tunnel: reassembled message exceeds limit")
)

type Fragment struct {
	MessageID uint32
	Number    uint8
	Last      bool
	Data      []byte
}

type deliveryMeta struct {
	gateway   foundation.Hash
	tunnelID  uint32
	messageID uint32
	delivery  DeliveryType
}

type partial struct {
	leases   [64]*pool.Lease
	lens     [64]uint16
	meta     deliveryMeta
	seen     uint64
	terminal uint64
	created  uint64
	size     int
	last     uint8
	hasLast  bool
	hasMeta  bool
}

// Reassembler bounds retained incomplete data by entry count and message size.
type Reassembler struct {
	mu sync.Mutex
	// +checklocks:mu
	maxEntries int
	// +checklocks:mu
	maxMessage int
	// +checklocks:mu
	entries map[uint32]*partial
	// +checklocks:mu
	partialPool sync.Pool
}

func NewReassembler(maxEntries, maxMessage int) *Reassembler {
	if maxEntries <= 0 {
		maxEntries = defaultReassemblerEntries
	}
	if maxMessage <= 0 {
		maxMessage = defaultReassemblerMaxSize
	}
	reassembler := &Reassembler{maxEntries: maxEntries, maxMessage: maxMessage, entries: make(map[uint32]*partial)}
	reassembler.partialPool.New = func() any { return new(partial) }
	return reassembler
}

// Add copies one fragment and returns a complete caller-owned message only
// after every fragment from zero through the final number is present.
func (r *Reassembler) Add(fragment Fragment, nowMillis uint64) ([]byte, bool, error) {
	if len(fragment.Data) == 0 || len(fragment.Data) > maxFragmentDataLen || fragment.Number > 63 {
		return nil, false, ErrFragment
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, done, err := r.addEntryLocked(fragment, nil, nowMillis)
	if err != nil || !done {
		return nil, false, err
	}
	message := make([]byte, entry.size)
	assembleEntry(message, entry)
	r.remove(fragment.MessageID)
	return message, true, nil
}

// AddLeased copies one fragment and, once all fragments are present, returns
// the assembled message backed by a pooled lease. Callers must call
// ReleaseSensitive on the returned lease once the message slice is no longer referenced.
func (r *Reassembler) AddLeased(fragment Fragment, nowMillis uint64) ([]byte, *pool.Lease, bool, error) {
	if len(fragment.Data) == 0 || len(fragment.Data) > maxFragmentDataLen || fragment.Number > 63 {
		return nil, nil, false, ErrFragment
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, done, err := r.addEntryLocked(fragment, nil, nowMillis)
	if err != nil || !done {
		return nil, nil, false, err
	}
	lease, ok := pool.AcquireLease(entry.size)
	if !ok {
		r.remove(fragment.MessageID)
		return nil, nil, false, ErrTooLarge
	}
	message, ok := lease.Bytes(entry.size)
	if !ok {
		lease.ReleaseSensitive()
		r.remove(fragment.MessageID)
		return nil, nil, false, ErrTooLarge
	}
	assembleEntry(message, entry)
	r.remove(fragment.MessageID)
	return message, lease, true, nil
}

// +checklocks:r.mu
func (r *Reassembler) addBlockLocked(fragment Fragment, meta *deliveryMeta, requireMeta, leased bool, nowMillis uint64) ([]byte, *pool.Lease, deliveryMeta, bool, error) {
	if len(fragment.Data) == 0 || len(fragment.Data) > maxFragmentDataLen || fragment.Number > 63 {
		r.remove(fragment.MessageID)
		return nil, nil, deliveryMeta{}, false, ErrFragment
	}
	entry, done, err := r.addEntryLocked(fragment, meta, nowMillis)
	if err != nil || !done {
		return nil, nil, deliveryMeta{}, false, err
	}
	if requireMeta && !entry.hasMeta {
		r.remove(fragment.MessageID)
		return nil, nil, deliveryMeta{}, false, ErrFragment
	}
	outMeta := entry.meta
	if leased {
		lease, ok := pool.AcquireLease(entry.size)
		if !ok {
			r.remove(fragment.MessageID)
			return nil, nil, deliveryMeta{}, false, ErrTooLarge
		}
		message, ok := lease.Bytes(entry.size)
		if !ok {
			lease.ReleaseSensitive()
			r.remove(fragment.MessageID)
			return nil, nil, deliveryMeta{}, false, ErrTooLarge
		}
		assembleEntry(message, entry)
		r.remove(fragment.MessageID)
		return message, lease, outMeta, true, nil
	}
	message := make([]byte, entry.size)
	assembleEntry(message, entry)
	r.remove(fragment.MessageID)
	return message, nil, outMeta, true, nil
}

// +checklocks:r.mu
func (r *Reassembler) addEntryLocked(fragment Fragment, meta *deliveryMeta, nowMillis uint64) (*partial, bool, error) {
	entry := r.entries[fragment.MessageID]
	if entry == nil {
		for len(r.entries) >= r.maxEntries {
			if !r.evictOldest() {
				break
			}
		}
		entry = r.partialPool.Get().(*partial)
		r.entries[fragment.MessageID] = entry
		entry.created = nowMillis
	}
	if meta != nil {
		if entry.hasMeta {
			if entry.meta.delivery != meta.delivery || entry.meta.gateway != meta.gateway || entry.meta.tunnelID != meta.tunnelID {
				r.remove(fragment.MessageID)
				return nil, false, ErrFragment
			}
		} else {
			entry.meta = *meta
			entry.hasMeta = true
		}
	}
	if entry.hasLast && fragment.Number > entry.last {
		r.remove(fragment.MessageID)
		return nil, false, ErrFragment
	}
	bit := uint64(1) << fragment.Number
	if entry.seen&bit != 0 {
		existing, _ := entry.leases[fragment.Number].Bytes(int(entry.lens[fragment.Number]))
		if (entry.terminal&bit != 0) != fragment.Last || !bytes.Equal(existing, fragment.Data) {
			r.remove(fragment.MessageID)
			return nil, false, ErrFragment
		}
		return nil, false, nil
	}
	if entry.size > r.maxMessage-len(fragment.Data) {
		r.remove(fragment.MessageID)
		return nil, false, ErrTooLarge
	}
	lease, ok := pool.AcquireLease(len(fragment.Data))
	if !ok {
		r.remove(fragment.MessageID)
		return nil, false, ErrTooLarge
	}
	part, ok := lease.Bytes(len(fragment.Data))
	if !ok {
		lease.ReleaseSensitive()
		r.remove(fragment.MessageID)
		return nil, false, ErrTooLarge
	}
	copy(part, fragment.Data)
	entry.leases[fragment.Number] = lease
	entry.lens[fragment.Number] = uint16(len(fragment.Data))
	entry.seen |= bit
	if fragment.Last {
		entry.terminal |= bit
	}
	entry.size += len(fragment.Data)
	if fragment.Last {
		if entry.hasLast && entry.last != fragment.Number {
			r.remove(fragment.MessageID)
			return nil, false, ErrFragment
		}
		if entry.seen>>(fragment.Number+1) != 0 {
			r.remove(fragment.MessageID)
			return nil, false, ErrFragment
		}
		entry.last, entry.hasLast = fragment.Number, true
	}
	if !entry.hasLast {
		return nil, false, nil
	}
	requiredMask := (^uint64(0)) >> (63 - entry.last)
	if entry.seen&requiredMask != requiredMask {
		return nil, false, nil
	}
	return entry, true, nil
}

func assembleEntry(dst []byte, entry *partial) {
	off := 0
	for i := uint8(0); i <= entry.last; i++ {
		part, _ := entry.leases[i].Bytes(int(entry.lens[i]))
		off += copy(dst[off:], part)
	}
}

// Expire removes incomplete assemblies created at or before cutoff.
func (r *Reassembler) Expire(cutoff uint64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	removed := 0
	for id, entry := range r.entries {
		if entry.created <= cutoff {
			r.remove(id)
			removed++
		}
	}
	return removed
}

// +checklocks:r.mu
func (r *Reassembler) evictOldest() bool {
	var oldestID uint32
	var oldest uint64
	found := false
	for id, entry := range r.entries {
		if !found || entry.created < oldest {
			oldestID, oldest, found = id, entry.created, true
		}
	}
	if !found {
		return false
	}
	r.remove(oldestID)
	return true
}

// +checklocks:r.mu
func (r *Reassembler) remove(messageID uint32) {
	entry := r.entries[messageID]
	if entry == nil {
		return
	}
	delete(r.entries, messageID)
	for mask := entry.seen; mask != 0; mask &= mask - 1 {
		i := bits.TrailingZeros64(mask)
		if lease := entry.leases[i]; lease != nil {
			lease.ReleaseSensitive()
			entry.leases[i] = nil
		}
		entry.lens[i] = 0
	}
	entry.meta = deliveryMeta{}
	entry.seen = 0
	entry.terminal = 0
	entry.created = 0
	entry.size = 0
	entry.last = 0
	entry.hasLast = false
	entry.hasMeta = false
	r.partialPool.Put(entry)
}
