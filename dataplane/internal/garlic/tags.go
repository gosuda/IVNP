package garlic

import (
	"crypto/subtle"
	"sync"

	"gosuda.org/ivnp/internal/parallelism"
)

const (
	tagShardCount = 16
	noTagSlot     = ^uint32(0)
)

type tagSlot struct {
	tag     [32]byte
	key     [32]byte
	expires uint64
	prev    uint32
	next    uint32
}

type tagShard struct {
	mu sync.Mutex
	// +checklocks:mu
	max int
	// +checklocks:mu
	index map[[32]byte]uint32
	// +checklocks:mu
	slots []tagSlot
	// +checklocks:mu
	head uint32
	// +checklocks:mu
	tail uint32
	// +checklocks:mu
	freeHead uint32
	// +checklocks:mu
	lastExpires uint64
	// +checklocks:mu
	nonMonotonic bool
	_            parallelism.CacheLinePad
}

// TagStore keeps one-use inbound session tags under a fixed cardinality cap.
type TagStore struct {
	shards [tagShardCount]tagShard
	mask   uint8
}

func NewTagStore(max int) *TagStore {
	if max <= 0 {
		max = 4096
	}
	store := &TagStore{}
	if max < tagShardCount {
		store.shards[0] = tagShard{
			max:      max,
			head:     noTagSlot,
			tail:     noTagSlot,
			freeHead: noTagSlot,
		}
		return store
	}
	store.mask = tagShardCount - 1
	base := max / tagShardCount
	rem := max % tagShardCount
	for i := range store.shards {
		capI := base
		if i < rem {
			capI++
		}
		store.shards[i] = tagShard{
			max:      capI,
			head:     noTagSlot,
			tail:     noTagSlot,
			freeHead: noTagSlot,
		}
	}
	return store
}

// +checklocks:s.mu
func (s *tagShard) ensureInitLocked() {
	if s.index == nil {
		s.index = make(map[[32]byte]uint32)
		s.head = noTagSlot
		s.tail = noTagSlot
		s.freeHead = noTagSlot
		s.lastExpires = 0
		s.nonMonotonic = false
	}
}

// +checklocks:s.mu
func (s *tagShard) unlinkLocked(idx uint32) {
	slot := &s.slots[idx]
	if slot.prev != noTagSlot {
		s.slots[slot.prev].next = slot.next
	} else {
		s.head = slot.next
	}
	if slot.next != noTagSlot {
		s.slots[slot.next].prev = slot.prev
	} else {
		s.tail = slot.prev
	}
	slot.prev = noTagSlot
	slot.next = noTagSlot
}

// +checklocks:s.mu
func (s *tagShard) pushTailLocked(idx uint32) {
	slot := &s.slots[idx]
	slot.prev = s.tail
	slot.next = noTagSlot
	if s.tail != noTagSlot {
		s.slots[s.tail].next = idx
	} else {
		s.head = idx
	}
	s.tail = idx
}

// +checklocks:s.mu
func (s *tagShard) releaseSlotLocked(idx uint32) {
	slot := &s.slots[idx]
	clear(slot.key[:])
	slot.tag = [32]byte{}
	slot.expires = 0
	slot.prev = noTagSlot
	slot.next = s.freeHead
	s.freeHead = idx
}

func (s *TagStore) Put(tag, key []byte, expires uint64) bool {
	if s == nil || len(tag) != 32 || len(key) != 32 {
		return false
	}
	var id, sessionKey [32]byte
	defer clear(sessionKey[:])
	copy(id[:], tag)
	copy(sessionKey[:], key)

	shard := &s.shards[id[0]&s.mask]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	shard.ensureInitLocked()
	if idx, exists := shard.index[id]; exists {
		slot := &shard.slots[idx]
		slot.key = sessionKey
		slot.expires = expires
		shard.unlinkLocked(idx)
		shard.pushTailLocked(idx)
		if len(shard.index) == 1 {
			shard.lastExpires = expires
			shard.nonMonotonic = false
		} else if expires < shard.lastExpires {
			shard.nonMonotonic = true
		} else {
			shard.lastExpires = expires
		}
		return true
	}
	for len(shard.index) >= shard.max && shard.head != noTagSlot {
		victim := shard.head
		shard.unlinkLocked(victim)
		delete(shard.index, shard.slots[victim].tag)
		shard.releaseSlotLocked(victim)
	}
	if shard.max <= 0 {
		return true
	}
	var idx uint32
	if shard.freeHead != noTagSlot {
		idx = shard.freeHead
		shard.freeHead = shard.slots[idx].next
	} else {
		idx = uint32(len(shard.slots))
		shard.slots = append(shard.slots, tagSlot{})
	}
	shard.slots[idx] = tagSlot{
		tag:     id,
		key:     sessionKey,
		expires: expires,
		prev:    noTagSlot,
		next:    noTagSlot,
	}
	shard.pushTailLocked(idx)
	shard.index[id] = idx
	if len(shard.index) == 1 {
		shard.lastExpires = expires
		shard.nonMonotonic = false
	} else if expires < shard.lastExpires {
		shard.nonMonotonic = true
	} else {
		shard.lastExpires = expires
	}
	return true
}

// Take returns and removes a matching unexpired tag in constant time for the
// key comparison. A tag is consumed whether decryption later succeeds.
func (s *TagStore) Take(tag []byte, now uint64) ([32]byte, bool) {
	var zero, id [32]byte
	if s == nil || len(tag) != 32 {
		return zero, false
	}
	copy(id[:], tag)
	shard := &s.shards[id[0]&s.mask]
	shard.mu.Lock()
	idx, ok := shard.index[id]
	var key [32]byte
	var expires uint64
	if ok {
		slot := &shard.slots[idx]
		key = slot.key
		expires = slot.expires
		delete(shard.index, id)
		shard.unlinkLocked(idx)
		shard.releaseSlotLocked(idx)
	}
	shard.mu.Unlock()
	if !ok || expires < now || subtle.ConstantTimeCompare(id[:], tag) != 1 {
		clear(key[:])
		return zero, false
	}
	return key, true
}

func (s *TagStore) Expire(now uint64) int {
	if s == nil {
		return 0
	}
	removed := 0
	limit := int(s.mask) + 1
	for i := range limit {
		shard := &s.shards[i]
		shard.mu.Lock()
		removed += shard.expireLocked(now)
		shard.mu.Unlock()
	}
	return removed
}

// +checklocks:s.mu
func (s *tagShard) expireLocked(now uint64) int {
	if s.index == nil || s.head == noTagSlot {
		return 0
	}
	if !s.nonMonotonic {
		return s.expireMonotonicLocked(now)
	}
	return s.expireNonMonotonicLocked(now)
}

// +checklocks:s.mu
func (s *tagShard) expireMonotonicLocked(now uint64) int {
	removed := 0
	for s.head != noTagSlot && s.slots[s.head].expires < now {
		idx := s.head
		s.unlinkLocked(idx)
		delete(s.index, s.slots[idx].tag)
		s.releaseSlotLocked(idx)
		removed++
	}
	if s.head == noTagSlot {
		s.lastExpires = 0
	}
	return removed
}

// +checklocks:s.mu
func (s *tagShard) expireNonMonotonicLocked(now uint64) int {
	removed := 0
	var prevExp uint64
	havePrev := false
	stillNonMonotonic := false
	for idx := s.head; idx != noTagSlot; {
		next := s.slots[idx].next
		exp := s.slots[idx].expires
		if exp < now {
			s.unlinkLocked(idx)
			delete(s.index, s.slots[idx].tag)
			s.releaseSlotLocked(idx)
			removed++
			idx = next
			continue
		}
		if havePrev && exp < prevExp {
			stillNonMonotonic = true
		}
		prevExp = exp
		havePrev = true
		idx = next
	}
	s.nonMonotonic = stillNonMonotonic
	if havePrev {
		s.lastExpires = prevExp
	} else {
		s.lastExpires = 0
	}
	return removed
}

// Clear removes every tag, overwrites retained session keys, and releases the
// backing storage. A later Put allocates fresh shard storage.
func (s *TagStore) Clear() {
	if s == nil {
		return
	}
	limit := int(s.mask) + 1
	for i := range limit {
		shard := &s.shards[i]
		shard.mu.Lock()
		clear(shard.slots)
		shard.slots = nil
		shard.index = nil
		shard.head = noTagSlot
		shard.tail = noTagSlot
		shard.freeHead = noTagSlot
		shard.lastExpires = 0
		shard.nonMonotonic = false
		shard.mu.Unlock()
	}
}
