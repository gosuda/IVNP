package garlic

import (
	"errors"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/foundation"
)

var (
	ErrReplyKeyRegistryFull      = errors.New("garlic: reply-key registry full")
	ErrReplyKeyRegistryDuplicate = errors.New("garlic: duplicate reply-key tag")
)

// ReplyKeyRegistry stores one-time reply keys for encrypted lookups and tunnel build replies.
type ReplyKeyRegistry struct {
	count atomic.Int32
	mu    sync.Mutex
	// +checklocks:mu
	max int
	// +checklocks:mu
	lookupMax int
	// +checklocks:mu
	lookupPerOwnerMax int
	// +checklocks:mu
	buildCount int
	// +checklocks:mu
	lookupCount int
	// +checklocks:mu
	lookupOwnerCounts map[foundation.Hash]int
	// +checklocks:mu
	entries map[[8]byte]GarlicReplyKey
}

// ReplyKeyConsumer consumes single-use reply keys by their 8-byte tag.
type ReplyKeyConsumer interface {
	ConsumeGarlicReplyKey([8]byte, uint64) (GarlicReplyKey, bool)
}

// NewReplyKeyRegistry creates a bounded ReplyKeyRegistry with a shared entry limit.
func NewReplyKeyRegistry(max int) *ReplyKeyRegistry {
	if max <= 0 {
		max = 64
	}
	return &ReplyKeyRegistry{max: max, entries: make(map[[8]byte]GarlicReplyKey)}
}

// NewReplyKeyRegistryWithQuotas creates a bounded ReplyKeyRegistry that isolates
// tunnel-build reply keys (buildMax) from encrypted NetDB lookup reply keys
// (lookupMax global, lookupPerOwnerMax per destination/owner), ensuring lookup
// churn can never starve tunnel builds or co-located destinations.
func NewReplyKeyRegistryWithQuotas(buildMax, lookupMax, lookupPerOwnerMax int) *ReplyKeyRegistry {
	if buildMax <= 0 {
		buildMax = 64
	}
	if lookupMax <= 0 {
		lookupMax = 64
	}
	if lookupPerOwnerMax <= 0 {
		lookupPerOwnerMax = lookupMax
	}
	return &ReplyKeyRegistry{
		max:               buildMax,
		lookupMax:         lookupMax,
		lookupPerOwnerMax: lookupPerOwnerMax,
		lookupOwnerCounts: make(map[foundation.Hash]int),
		entries:           make(map[[8]byte]GarlicReplyKey),
	}
}

func isLookupReplyKeyKind(kind ReplyKeyKind) bool {
	return kind == ReplyKeyLeaseSetLookup || kind == ReplyKeyRouterInfoLookup
}

// RegisterGarlicReplyKey stores a reply key until it is consumed or expired.
func (r *ReplyKeyRegistry) RegisterGarlicReplyKey(key GarlicReplyKey) error {
	return r.RegisterGarlicReplyKeyAt(key, 0)
}

// RegisterGarlicReplyKeyAt stores a reply key, opportunistically sweeping
// expired entries at nowMillis (when non-zero) if the applicable quota is full.
func (r *ReplyKeyRegistry) RegisterGarlicReplyKeyAt(key GarlicReplyKey, nowMillis uint64) error {
	if r == nil || key.ExpiresAt == 0 {
		return ErrReplyKeyRegistryFull
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[key.Tag]; exists {
		return ErrReplyKeyRegistryDuplicate
	}
	if r.quotaFullLocked(key) {
		if nowMillis != 0 {
			r.expireLocked(nowMillis)
		}
		if r.quotaFullLocked(key) {
			return ErrReplyKeyRegistryFull
		}
	}
	r.entries[key.Tag] = key
	if isLookupReplyKeyKind(key.Kind) {
		r.lookupCount++
		if r.lookupOwnerCounts != nil {
			r.lookupOwnerCounts[key.Owner]++
		}
	} else {
		r.buildCount++
	}
	r.count.Store(int32(len(r.entries)))
	return nil
}

// +checklocks:r.mu
func (r *ReplyKeyRegistry) quotaFullLocked(key GarlicReplyKey) bool {
	if r.lookupMax == 0 {
		return len(r.entries) >= r.max
	}
	if isLookupReplyKeyKind(key.Kind) {
		if r.lookupCount >= r.lookupMax {
			return true
		}
		return r.lookupPerOwnerMax > 0 && r.lookupOwnerCounts[key.Owner] >= r.lookupPerOwnerMax
	}
	return r.buildCount >= r.max
}

// +checklocks:r.mu
func (r *ReplyKeyRegistry) deleteLocked(tag [8]byte, key GarlicReplyKey) {
	r.entries[tag] = GarlicReplyKey{}
	delete(r.entries, tag)
	if isLookupReplyKeyKind(key.Kind) {
		if r.lookupCount > 0 {
			r.lookupCount--
		}
		if r.lookupOwnerCounts != nil {
			if next := r.lookupOwnerCounts[key.Owner] - 1; next > 0 {
				r.lookupOwnerCounts[key.Owner] = next
			} else {
				delete(r.lookupOwnerCounts, key.Owner)
			}
		}
	} else if r.buildCount > 0 {
		r.buildCount--
	}
}

// +checklocks:r.mu
func (r *ReplyKeyRegistry) expireLocked(nowMillis uint64) int {
	removed := 0
	for tag, key := range r.entries {
		if key.ExpiresAt <= nowMillis {
			r.deleteLocked(tag, key)
			clear(key.Key[:])
			removed++
		}
	}
	if removed > 0 {
		r.count.Store(int32(len(r.entries)))
	}
	return removed
}

// ConsumeGarlicReplyKey looks up, removes, and returns a single-use reply key by tag.
func (r *ReplyKeyRegistry) ConsumeGarlicReplyKey(tag [8]byte, nowMillis uint64) (GarlicReplyKey, bool) {
	return r.ConsumeGarlicReplyKeyMatching(tag, nowMillis, nil)
}

// ConsumeGarlicReplyKeyMatching atomically checks expiration and an optional
// provenance predicate under r.mu before consuming the tag. When match returns
// false for an unexpired key, the tag is left intact so wrong-source probes
// cannot burn another domain's reply key as a timing or stall oracle.
func (r *ReplyKeyRegistry) ConsumeGarlicReplyKeyMatching(tag [8]byte, nowMillis uint64, match func(GarlicReplyKey) bool) (GarlicReplyKey, bool) {
	var zero GarlicReplyKey
	if r == nil || r.count.Load() == 0 {
		return zero, false
	}
	r.mu.Lock()
	key, ok := r.entries[tag]
	if !ok {
		r.mu.Unlock()
		return zero, false
	}
	if key.ExpiresAt <= nowMillis {
		r.deleteLocked(tag, key)
		r.count.Store(int32(len(r.entries)))
		r.mu.Unlock()
		clear(key.Key[:])
		return zero, false
	}
	if match != nil && !match(key) {
		r.mu.Unlock()
		clear(key.Key[:])
		return zero, false
	}
	r.deleteLocked(tag, key)
	r.count.Store(int32(len(r.entries)))
	r.mu.Unlock()
	return key, true
}

// RemoveGarlicReplyKey drops a key when sending or building fails.
func (r *ReplyKeyRegistry) RemoveGarlicReplyKey(tag [8]byte) {
	if r == nil || r.count.Load() == 0 {
		return
	}
	r.mu.Lock()
	key, ok := r.entries[tag]
	if ok {
		r.deleteLocked(tag, key)
		r.count.Store(int32(len(r.entries)))
	}
	r.mu.Unlock()
	if ok {
		clear(key.Key[:])
	}
}

// Expire removes reply keys no longer valid at nowMillis.
func (r *ReplyKeyRegistry) Expire(nowMillis uint64) int {
	if r == nil || r.count.Load() == 0 {
		return 0
	}
	r.mu.Lock()
	removed := r.expireLocked(nowMillis)
	r.mu.Unlock()
	return removed
}

// RemoveOwner drops and zeroes all reply keys owned by owner (ignoring the
// zero hash so router-level keys are not disturbed).
func (r *ReplyKeyRegistry) RemoveOwner(owner foundation.Hash) int {
	if r == nil || owner == (foundation.Hash{}) || r.count.Load() == 0 {
		return 0
	}
	r.mu.Lock()
	removed := 0
	for tag, key := range r.entries {
		if key.Owner == owner {
			r.deleteLocked(tag, key)
			clear(key.Key[:])
			removed++
		}
	}
	if removed > 0 {
		r.count.Store(int32(len(r.entries)))
	}
	r.mu.Unlock()
	return removed
}

// ReleaseSensitive zeroes and deletes every retained reply key.
func (r *ReplyKeyRegistry) ReleaseSensitive() {
	if r == nil {
		return
	}
	r.mu.Lock()
	for tag, key := range r.entries {
		r.deleteLocked(tag, key)
		clear(key.Key[:])
	}
	r.buildCount = 0
	r.lookupCount = 0
	clear(r.lookupOwnerCounts)
	r.count.Store(0)
	r.mu.Unlock()
}

// Len returns the retained reply-key count for lifecycle checks.
func (r *ReplyKeyRegistry) Len() int {
	if r == nil {
		return 0
	}
	return int(r.count.Load())
}
