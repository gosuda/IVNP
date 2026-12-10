package garlicecies

// The ring covers both sides of the highest authenticated index. The extra
// position is the consumed high-water tag, which separates history and lookahead.
type receiveTag struct {
	tag     [ratchetTagLen]byte
	index   uint32
	present bool
}

// +checklocks:m.mu
func (m *RatchetManager) acquireReceiveTagsLocked(minSize int) []receiveTag {
	maxSize := 2*m.config.TagLookahead + 1
	target := 2*m.config.InitialTagWindow + 1
	for target < minSize && target < maxSize {
		target *= 2
	}
	target = min(max(target, minSize), maxSize)
	bestIdx := -1
	bestCap := 0
	for i, buf := range m.freeReceiveTags {
		c := cap(buf)
		if c >= target && (bestIdx < 0 || c < bestCap) {
			bestIdx = i
			bestCap = c
		}
	}
	if bestIdx >= 0 {
		buf := m.freeReceiveTags[bestIdx]
		last := len(m.freeReceiveTags) - 1
		m.freeReceiveTags[bestIdx] = m.freeReceiveTags[last]
		m.freeReceiveTags[last] = nil
		m.freeReceiveTags = m.freeReceiveTags[:last]
		return buf[:target]
	}
	return make([]receiveTag, target)
}

// +checklocks:m.mu
func (m *RatchetManager) recycleReceiveTagsLocked(tags []receiveTag) {
	if cap(tags) == 0 {
		return
	}
	full := tags[:cap(tags)]
	clear(full)
	if m.closed {
		return
	}
	if len(m.freeReceiveTags) < maxReceiveTagPool {
		m.freeReceiveTags = append(m.freeReceiveTags, full[:0])
		return
	}
	// Replace the smallest pooled slice when recycling a larger one so
	// intermediate ramp-up buffers cannot wedge steady-state full-window reuse.
	smallestIdx := 0
	smallestCap := cap(m.freeReceiveTags[0])
	for i := 1; i < len(m.freeReceiveTags); i++ {
		if c := cap(m.freeReceiveTags[i]); c < smallestCap {
			smallestIdx = i
			smallestCap = c
		}
	}
	if cap(full) > smallestCap {
		m.freeReceiveTags[smallestIdx] = full[:0]
	}
}

// The ring grows geometrically with the window and recycles slices across DH
// rotations so steady-state traffic avoids per-packet reallocations.
//
// +checklocks:m.mu
func (m *RatchetManager) recordInboundLocked(s *tagSet, tag [ratchetTagLen]byte, index uint16) {
	if size := 2*int(s.window) + 1; len(s.receiveTags) < size {
		old := s.receiveTags
		grown := m.acquireReceiveTagsLocked(size)
		for _, slot := range old {
			if slot.present {
				grown[slot.index%uint32(len(grown))] = slot
			}
		}
		s.receiveTags = grown
		m.recycleReceiveTagsLocked(old)
	}
	s.receiveTags[uint32(index)%uint32(len(s.receiveTags))] = receiveTag{tag: tag, index: uint32(index), present: true}
}

func (s *tagSet) forgetInbound(tag [ratchetTagLen]byte, index uint16) {
	if s == nil || len(s.receiveTags) == 0 {
		return
	}
	slot := &s.receiveTags[uint32(index)%uint32(len(s.receiveTags))]
	if slot.present && slot.index == uint32(index) && slot.tag == tag {
		*slot = receiveTag{}
	}
}

func (s *tagSet) inboundAt(index uint32) (receiveTag, bool) {
	if len(s.receiveTags) == 0 {
		return receiveTag{}, false
	}
	slot := s.receiveTags[index%uint32(len(s.receiveTags))]
	return slot, slot.present && slot.index == index
}

// +checklocks:m.mu
func (m *RatchetManager) pruneInboundBeforeLocked(set *tagSet, floor uint32) {
	for set.receiveFloor < floor {
		if slot, present := set.inboundAt(set.receiveFloor); present {
			m.removeInboundTagLocked(slot.tag)
		}
		set.receiveFloor++
	}
}

// +checklocks:m.mu
func (m *RatchetManager) removeTagSetTagsLocked(set *tagSet) {
	for index := range set.receiveTags {
		if slot := set.receiveTags[index]; slot.present {
			m.removeInboundTagLocked(slot.tag)
		}
	}
}

// Calculate eviction without changing either tag index. Under a tight budget,
// skipped historical packets lose priority to the future receive window.
//
// +checklocks:m.mu
func (m *RatchetManager) inboundPruneFloorLocked(set *tagSet, highWater, window uint32, needed int) (uint32, error) {
	floor := set.receiveFloor
	minimum := uint32(0)
	if highWater > window+1 {
		minimum = highWater - window - 1
	}
	available := m.config.MaxInboundTags - m.inbound.len()
	for floor < minimum {
		if _, present := set.inboundAt(floor); present {
			available++
		}
		floor++
	}
	for available < needed && floor < highWater {
		if _, present := set.inboundAt(floor); present {
			available++
		}
		floor++
	}
	if available < needed {
		return 0, ErrRatchetTagExhausted
	}
	return floor, nil
}

// +checklocks:m.mu
func (m *RatchetManager) advanceInboundWindowLocked(set *tagSet, received uint32) error {
	highWater := max(set.receivedHighWater, received+1)
	// Dying glare-drain tagsets pre-derive InitialTagWindow tags on adoption
	// and never derive speculative lookahead tags, so out-of-order delayed
	// packets are never pruned and authenticated deliveries never fail on
	// tag-budget exhaustion.
	if set.glareDrain {
		set.receivedHighWater = highWater
		return nil
	}
	plan := func(window uint32) (uint32, int, uint32, error) {
		target := min(uint32(65536), highWater+window)
		needed := 0
		if target > set.next {
			needed = int(target - set.next)
		}
		floor, err := m.inboundPruneFloorLocked(set, highWater, window, needed)
		return target, needed, floor, err
	}
	// The window grows to the indices the peer has used, up to TagLookahead.
	// Growth only takes free budget; the current window can always slide
	// because the received and skipped tags are released first.
	window := min(uint32(m.config.TagLookahead), max(set.window, highWater))
	target, needed, floor, err := plan(window)
	if err != nil && set.owner != nil && set == set.owner.inbound {
		for err != nil && m.reclaimOldestPreviousTagSetLocked(set.owner) {
			target, needed, floor, err = plan(window)
		}
	}
	if err != nil && window > set.window {
		window = set.window
		target, needed, floor, err = plan(window)
	}
	if err != nil {
		return err
	}
	if needed == 0 {
		m.pruneInboundBeforeLocked(set, floor)
		set.receivedHighWater, set.window = highWater, window
		return nil
	}
	// Fast path for steady-state in-order packets (1 tag derived, no self-collision possible).
	if needed == 1 {
		preview := *set
		preview.receiveTags = nil
		preview.previous = nil
		entry, deriveErr := preview.deriveEntry()
		if deriveErr != nil {
			releaseTagSet(&preview)
			return deriveErr
		}
		tagU64 := tagToUint64(entry.tag)
		_, pendingCollision := m.pending[entry.tag]
		if m.inbound.contains(tagU64) || pendingCollision {
			clear(entry.key[:])
			releaseTagSet(&preview)
			return ErrRatchet
		}
		m.pruneInboundBeforeLocked(set, floor)
		set.tagChain, set.keyChain, set.next = preview.tagChain, preview.keyChain, preview.next
		releaseTagSet(&preview)
		set.receivedHighWater, set.window = highWater, window
		m.addInboundTagLocked(set, entry)
		clear(entry.key[:])
		return nil
	}
	entries, err := m.scratchEntriesLocked(needed)
	if err != nil {
		return err
	}
	if m.windowTags == nil {
		m.windowTags = make(map[[ratchetTagLen]byte]struct{}, needed)
	}
	preview := *set
	preview.receiveTags = nil
	preview.previous = nil
	defer releaseTagSet(&preview)
	defer func() {
		for index := range entries {
			delete(m.windowTags, entries[index].tag)
		}
		clear(entries)
	}()
	for preview.next < target {
		entry, deriveErr := preview.deriveEntry()
		if deriveErr != nil {
			return deriveErr
		}
		inboundCollision := m.inbound.contains(tagToUint64(entry.tag))
		_, pendingCollision := m.pending[entry.tag]
		_, stagedCollision := m.windowTags[entry.tag]
		if inboundCollision || pendingCollision || stagedCollision {
			clear(entry.key[:])
			return ErrRatchet
		}
		m.windowTags[entry.tag] = struct{}{}
		entries = append(entries, entry)
	}
	m.pruneInboundBeforeLocked(set, floor)
	set.tagChain, set.keyChain, set.next = preview.tagChain, preview.keyChain, preview.next
	set.receivedHighWater, set.window = highWater, window
	m.inbound.ensureAdditional(len(entries))
	for _, entry := range entries {
		m.addInboundTagLocked(set, entry)
	}
	return nil
}
