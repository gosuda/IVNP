package addressbook

import (
	"bytes"
	"hash/maphash"
	"math/bits"
	"strings"
)

const (
	// maxArenaBytes keeps arena offsets under 2 GiB so bit 31 of snapshotSlot.destOff
	// remains free for snapshotDestLocalFlag.
	maxArenaBytes = 1<<31 - 1

	snapshotDestLocalFlag uint32 = 1 << 31

	minDestChunkBytes = 4096
	maxDestChunkBytes = 256 << 10
)

type destSpan struct {
	off uint32
	len uint32
}

// destStore packs unique canonical destination strings into a single immutable
// string slab indexed by uint32 ID so the GC scans only two pointer fields.
type destStore struct {
	arena string
	spans []destSpan
}

func (d destStore) len() int {
	return len(d.spans)
}

func (d destStore) get(id uint32) string {
	sp := d.spans[id]
	return d.arena[sp.off : sp.off+sp.len]
}

func (d destStore) span(id uint32) destSpan {
	return d.spans[id]
}

type destChunkSpan struct {
	chunkIdx uint32
	chunkOff uint32
	off      uint32
	len      uint32
}

// destArenaBuilder deduplicates destination byte slices across fixed-cap chunks
// so large streaming parses avoid repeated multi-megabyte slice reallocations.
type destArenaBuilder struct {
	seed       maphash.Seed
	chunks     [][]byte
	spans      []destChunkSpan
	buckets    []uint32 // 0 = empty, destID+1 = occupied
	totalBytes int
	nextChunk  int
}

func newDestArenaBuilder(estDests, estBytes int) destArenaBuilder {
	b := destArenaBuilder{
		seed:      maphash.MakeSeed(),
		nextChunk: minDestChunkBytes,
	}
	if estBytes > 0 {
		firstCap := min(max(estBytes, minDestChunkBytes), maxDestChunkBytes)
		b.chunks = append(b.chunks, make([]byte, 0, firstCap))
		b.nextChunk = min(firstCap*2, maxDestChunkBytes)
	}
	if estDests > 0 {
		b.spans = make([]destChunkSpan, 0, estDests)
		b.buckets = make([]uint32, nextPow2(estDests+estDests/2+1))
	}
	return b
}

func (b *destArenaBuilder) bytesAt(sp destChunkSpan) []byte {
	chunk := b.chunks[sp.chunkIdx]
	return chunk[sp.chunkOff : sp.chunkOff+sp.len]
}

func (b *destArenaBuilder) appendChunkBytes(key []byte) (chunkIdx, chunkOff uint32) {
	if len(b.chunks) > 0 {
		last := len(b.chunks) - 1
		if cap(b.chunks[last])-len(b.chunks[last]) >= len(key) {
			off := uint32(len(b.chunks[last]))
			b.chunks[last] = append(b.chunks[last], key...)
			return uint32(last), off
		}
	}
	chunkCap := max(b.nextChunk, len(key))
	if b.nextChunk < maxDestChunkBytes {
		b.nextChunk = min(b.nextChunk*2, maxDestChunkBytes)
	}
	chunk := make([]byte, 0, chunkCap)
	chunk = append(chunk, key...)
	b.chunks = append(b.chunks, chunk)
	return uint32(len(b.chunks) - 1), 0
}

func (b *destArenaBuilder) appendChunkString(key string) (chunkIdx, chunkOff uint32) {
	if len(b.chunks) > 0 {
		last := len(b.chunks) - 1
		if cap(b.chunks[last])-len(b.chunks[last]) >= len(key) {
			off := uint32(len(b.chunks[last]))
			b.chunks[last] = append(b.chunks[last], key...)
			return uint32(last), off
		}
	}
	chunkCap := max(b.nextChunk, len(key))
	if b.nextChunk < maxDestChunkBytes {
		b.nextChunk = min(b.nextChunk*2, maxDestChunkBytes)
	}
	chunk := make([]byte, 0, chunkCap)
	chunk = append(chunk, key...)
	b.chunks = append(b.chunks, chunk)
	return uint32(len(b.chunks) - 1), 0
}

func (b *destArenaBuilder) grow() {
	newCap := nextPow2(max(16, len(b.buckets)*2))
	buckets := make([]uint32, newCap)
	mask := uint64(newCap - 1)
	for id, sp := range b.spans {
		h := maphash.Bytes(b.seed, b.bytesAt(sp))
		idx := h & mask
		for buckets[idx] != 0 {
			idx = (idx + 1) & mask
		}
		buckets[idx] = uint32(id + 1)
	}
	b.buckets = buckets
}

func (b *destArenaBuilder) internBytes(key []byte) (uint32, bool) {
	if len(b.buckets) == 0 || (len(b.spans)+1)*3 >= len(b.buckets)*2 {
		b.grow()
	}
	h := maphash.Bytes(b.seed, key)
	mask := uint64(len(b.buckets) - 1)
	idx := h & mask
	for {
		slot := b.buckets[idx]
		if slot == 0 {
			if b.totalBytes+len(key) > maxArenaBytes {
				return 0, false
			}
			id := uint32(len(b.spans))
			off := uint32(b.totalBytes)
			cIdx, cOff := b.appendChunkBytes(key)
			b.totalBytes += len(key)
			b.spans = append(b.spans, destChunkSpan{
				chunkIdx: cIdx,
				chunkOff: cOff,
				off:      off,
				len:      uint32(len(key)),
			})
			b.buckets[idx] = id + 1
			return id, true
		}
		id := slot - 1
		sp := b.spans[id]
		if int(sp.len) == len(key) && bytes.Equal(b.bytesAt(sp), key) {
			return id, true
		}
		idx = (idx + 1) & mask
	}
}

func (b *destArenaBuilder) internString(key string) (uint32, bool) {
	if len(b.buckets) == 0 || (len(b.spans)+1)*3 >= len(b.buckets)*2 {
		b.grow()
	}
	h := maphash.String(b.seed, key)
	mask := uint64(len(b.buckets) - 1)
	idx := h & mask
	for {
		slot := b.buckets[idx]
		if slot == 0 {
			if b.totalBytes+len(key) > maxArenaBytes {
				return 0, false
			}
			id := uint32(len(b.spans))
			off := uint32(b.totalBytes)
			cIdx, cOff := b.appendChunkString(key)
			b.totalBytes += len(key)
			b.spans = append(b.spans, destChunkSpan{
				chunkIdx: cIdx,
				chunkOff: cOff,
				off:      off,
				len:      uint32(len(key)),
			})
			b.buckets[idx] = id + 1
			return id, true
		}
		id := slot - 1
		sp := b.spans[id]
		if int(sp.len) == len(key) && string(b.bytesAt(sp)) == key {
			return id, true
		}
		idx = (idx + 1) & mask
	}
}

func (b *destArenaBuilder) finish() destStore {
	if len(b.spans) == 0 {
		return destStore{}
	}
	var sb strings.Builder
	sb.Grow(b.totalBytes)
	for _, chunk := range b.chunks {
		sb.Write(chunk)
	}
	spans := make([]destSpan, len(b.spans))
	for i, sp := range b.spans {
		spans[i] = destSpan{off: sp.off, len: sp.len}
	}
	return destStore{arena: sb.String(), spans: spans}
}

// snapshotSlot is a pointer-free open-addressed hash table slot.
// nameLen == 0 marks an empty slot (all valid .i2p names have length >= 5).
// Bit 31 of destOff selects snapshot.localDestArena when set, else remoteDestArena.
type snapshotSlot struct {
	hash    uint64
	nameOff uint32
	nameLen uint32
	destOff uint32
	destLen uint32
}

// snapshot is an immutable lookup table whose backing storage is entirely noscan.
type snapshot struct {
	seed            maphash.Seed
	mask            uint64
	count           int
	nameArena       string
	remoteDestArena string
	localDestArena  string
	slots           []snapshotSlot
}

func (s *snapshot) lookup(name string) (string, bool) {
	if len(s.slots) == 0 {
		return "", false
	}
	h := maphash.String(s.seed, name)
	mask := s.mask
	idx := h & mask
	for {
		slot := s.slots[idx]
		if slot.nameLen == 0 {
			return "", false
		}
		if slot.hash == h && int(slot.nameLen) == len(name) && s.nameArena[slot.nameOff:slot.nameOff+slot.nameLen] == name {
			if slot.destOff&snapshotDestLocalFlag != 0 {
				off := slot.destOff &^ snapshotDestLocalFlag
				return s.localDestArena[off : off+slot.destLen], true
			}
			return s.remoteDestArena[slot.destOff : slot.destOff+slot.destLen], true
		}
		idx = (idx + 1) & mask
	}
}

func (s *snapshot) lookupBytes(name []byte) (string, bool) {
	if len(s.slots) == 0 {
		return "", false
	}
	h := maphash.Bytes(s.seed, name)
	mask := s.mask
	idx := h & mask
	for {
		slot := s.slots[idx]
		if slot.nameLen == 0 {
			return "", false
		}
		if slot.hash == h && int(slot.nameLen) == len(name) && s.nameArena[slot.nameOff:slot.nameOff+slot.nameLen] == string(name) {
			if slot.destOff&snapshotDestLocalFlag != 0 {
				off := slot.destOff &^ snapshotDestLocalFlag
				return s.localDestArena[off : off+slot.destLen], true
			}
			return s.remoteDestArena[slot.destOff : slot.destOff+slot.destLen], true
		}
		idx = (idx + 1) & mask
	}
}

func (s *snapshot) has(name string) bool {
	if s == nil || len(s.slots) == 0 {
		return false
	}
	h := maphash.String(s.seed, name)
	mask := s.mask
	idx := h & mask
	for {
		slot := s.slots[idx]
		if slot.nameLen == 0 {
			return false
		}
		if slot.hash == h && int(slot.nameLen) == len(name) && s.nameArena[slot.nameOff:slot.nameOff+slot.nameLen] == name {
			return true
		}
		idx = (idx + 1) & mask
	}
}

type sourceEntry struct {
	nameOff uint32
	nameLen uint32
	destID  uint32
}

// parsedHosts holds the transient streaming parse output of one hosts file or
// subscription feed without concatenating destinations into a duplicate slab.
type parsedHosts struct {
	destChunks     [][]byte
	destSpans      []destChunkSpan
	totalDestBytes int
	nameArena      string
	entries        []sourceEntry
}

func (p *parsedHosts) len() int {
	if p == nil {
		return 0
	}
	return len(p.entries)
}

func (p *parsedHosts) name(i int) string {
	e := p.entries[i]
	return p.nameArena[e.nameOff : e.nameOff+e.nameLen]
}

func (p *parsedHosts) destBytes(destID uint32) []byte {
	sp := p.destSpans[destID]
	chunk := p.destChunks[sp.chunkIdx]
	return chunk[sp.chunkOff : sp.chunkOff+sp.len]
}

type sourceSnapshot struct {
	present   bool
	nameArena string
	entries   []sourceEntry
}

func (s *sourceSnapshot) name(i int) string {
	e := s.entries[i]
	return s.nameArena[e.nameOff : e.nameOff+e.nameLen]
}

type remoteEntry struct {
	nameOff  uint32
	nameLen  uint32
	destID   uint32
	ownerIdx uint8
}

// remoteState is an immutable deduplicated snapshot of merged remote bindings,
// per-subscription source snapshots, and conditional HTTP caching validators.
type remoteState struct {
	dests     destStore
	nameArena string
	entries   []remoteEntry
	sources   []sourceSnapshot
	etag      []string
	modified  []string
}

func newEmptyRemoteState(subCount int) *remoteState {
	return &remoteState{
		sources:  make([]sourceSnapshot, subCount),
		etag:     make([]string, subCount),
		modified: make([]string, subCount),
	}
}

func (r *remoteState) name(i int) string {
	e := r.entries[i]
	return r.nameArena[e.nameOff : e.nameOff+e.nameLen]
}

func (r *remoteState) dest(i int) string {
	return r.dests.get(r.entries[i].destID)
}

func (r *remoteState) presentSourceCount() int {
	if r == nil {
		return 0
	}
	count := 0
	for i := range r.sources {
		if r.sources[i].present {
			count++
		}
	}
	return count
}

type localSnapshotBuilder struct {
	seed    maphash.Seed
	nameBuf []byte
	dests   destArenaBuilder
	entries []sourceEntry
	buckets []uint32 // 0 = empty, entryIdx+1 = occupied
}

func newLocalSnapshotBuilder() localSnapshotBuilder {
	return localSnapshotBuilder{
		seed:  maphash.MakeSeed(),
		dests: newDestArenaBuilder(16, 4096),
	}
}

func (b *localSnapshotBuilder) grow() {
	newCap := nextPow2(max(16, len(b.buckets)*2))
	buckets := make([]uint32, newCap)
	mask := uint64(newCap - 1)
	for i, e := range b.entries {
		h := maphash.Bytes(b.seed, b.nameBuf[e.nameOff:e.nameOff+e.nameLen])
		idx := h & mask
		for buckets[idx] != 0 {
			idx = (idx + 1) & mask
		}
		buckets[idx] = uint32(i + 1)
	}
	b.buckets = buckets
}

func (b *localSnapshotBuilder) addIfAbsent(name, dest string) bool {
	if len(b.buckets) == 0 || (len(b.entries)+1)*3 >= len(b.buckets)*2 {
		b.grow()
	}
	h := maphash.String(b.seed, name)
	mask := uint64(len(b.buckets) - 1)
	idx := h & mask
	for {
		slot := b.buckets[idx]
		if slot == 0 {
			if len(b.nameBuf)+len(name) > maxArenaBytes {
				return false
			}
			destID, ok := b.dests.internString(dest)
			if !ok {
				return false
			}
			off := uint32(len(b.nameBuf))
			b.nameBuf = append(b.nameBuf, name...)
			b.entries = append(b.entries, sourceEntry{nameOff: off, nameLen: uint32(len(name)), destID: destID})
			b.buckets[idx] = uint32(len(b.entries))
			return true
		}
		e := b.entries[slot-1]
		if int(e.nameLen) == len(name) && string(b.nameBuf[e.nameOff:e.nameOff+e.nameLen]) == name {
			return false
		}
		idx = (idx + 1) & mask
	}
}

func (b *localSnapshotBuilder) addIfAbsentBytes(name string, dest []byte) bool {
	if len(b.buckets) == 0 || (len(b.entries)+1)*3 >= len(b.buckets)*2 {
		b.grow()
	}
	h := maphash.String(b.seed, name)
	mask := uint64(len(b.buckets) - 1)
	idx := h & mask
	for {
		slot := b.buckets[idx]
		if slot == 0 {
			if len(b.nameBuf)+len(name) > maxArenaBytes {
				return false
			}
			destID, ok := b.dests.internBytes(dest)
			if !ok {
				return false
			}
			off := uint32(len(b.nameBuf))
			b.nameBuf = append(b.nameBuf, name...)
			b.entries = append(b.entries, sourceEntry{nameOff: off, nameLen: uint32(len(name)), destID: destID})
			b.buckets[idx] = uint32(len(b.entries))
			return true
		}
		e := b.entries[slot-1]
		if int(e.nameLen) == len(name) && string(b.nameBuf[e.nameOff:e.nameOff+e.nameLen]) == name {
			return false
		}
		idx = (idx + 1) & mask
	}
}

func (b *localSnapshotBuilder) finish() *snapshot {
	if len(b.entries) == 0 {
		return &snapshot{}
	}
	dests := b.dests.finish()
	nameArena := string(b.nameBuf)
	tableCap := nextPow2(len(b.entries) + len(b.entries)/2 + 1)
	slots := make([]snapshotSlot, tableCap)
	mask := uint64(tableCap - 1)
	seed := maphash.MakeSeed()
	for _, e := range b.entries {
		name := nameArena[e.nameOff : e.nameOff+e.nameLen]
		sp := dests.span(e.destID)
		h := maphash.String(seed, name)
		idx := h & mask
		for slots[idx].nameLen != 0 {
			idx = (idx + 1) & mask
		}
		slots[idx] = snapshotSlot{
			hash:    h,
			nameOff: e.nameOff,
			nameLen: e.nameLen,
			destOff: sp.off | snapshotDestLocalFlag,
			destLen: sp.len,
		}
	}
	return &snapshot{
		seed:           seed,
		mask:           mask,
		count:          len(b.entries),
		nameArena:      nameArena,
		localDestArena: dests.arena,
		slots:          slots,
	}
}

type remoteMapBuilder struct {
	seed    maphash.Seed
	nameBuf []byte
	entries []remoteEntry
	buckets []uint32 // 0 = empty, entryIdx+1 = occupied
}

func newRemoteMapBuilder(estEntries, estNameBytes int) remoteMapBuilder {
	b := remoteMapBuilder{seed: maphash.MakeSeed()}
	if estNameBytes > 0 {
		b.nameBuf = make([]byte, 0, estNameBytes)
	}
	if estEntries > 0 {
		b.entries = make([]remoteEntry, 0, estEntries)
		b.buckets = make([]uint32, nextPow2(estEntries+estEntries/2+1))
	}
	return b
}

func (b *remoteMapBuilder) grow() {
	newCap := nextPow2(max(16, len(b.buckets)*2))
	buckets := make([]uint32, newCap)
	mask := uint64(newCap - 1)
	for i, e := range b.entries {
		h := maphash.Bytes(b.seed, b.nameBuf[e.nameOff:e.nameOff+e.nameLen])
		idx := h & mask
		for buckets[idx] != 0 {
			idx = (idx + 1) & mask
		}
		buckets[idx] = uint32(i + 1)
	}
	b.buckets = buckets
}

// lookupOrInsert checks whether name is already bound. If absent and within
// maxEntries, it binds (name -> destID, ownerIdx) and returns (destID, false, true).
// If already present, it returns (existingDestID, true, true).
// If absent and len(entries) >= maxEntries or arena overflows, it returns (0, false, false).
func (b *remoteMapBuilder) lookupOrInsert(name string, destID uint32, ownerIdx uint8, maxEntries int) (existingDest uint32, exists bool, ok bool) {
	if len(b.buckets) == 0 || (len(b.entries)+1)*3 >= len(b.buckets)*2 {
		b.grow()
	}
	h := maphash.String(b.seed, name)
	mask := uint64(len(b.buckets) - 1)
	idx := h & mask
	for {
		slot := b.buckets[idx]
		if slot == 0 {
			if len(b.entries) >= maxEntries || len(b.nameBuf)+len(name) > maxArenaBytes {
				return 0, false, false
			}
			off := uint32(len(b.nameBuf))
			b.nameBuf = append(b.nameBuf, name...)
			b.entries = append(b.entries, remoteEntry{
				nameOff:  off,
				nameLen:  uint32(len(name)),
				destID:   destID,
				ownerIdx: ownerIdx,
			})
			b.buckets[idx] = uint32(len(b.entries))
			return destID, false, true
		}
		e := b.entries[slot-1]
		if int(e.nameLen) == len(name) && string(b.nameBuf[e.nameOff:e.nameOff+e.nameLen]) == name {
			return e.destID, true, true
		}
		idx = (idx + 1) & mask
	}
}

func (b *remoteMapBuilder) finish() (string, []remoteEntry) {
	if len(b.entries) == 0 {
		return "", nil
	}
	arena := string(b.nameBuf)
	entries := b.entries
	if cap(entries) > len(entries) {
		trimmed := make([]remoteEntry, len(entries))
		copy(trimmed, entries)
		entries = trimmed
	}
	return arena, entries
}

func buildSnapshot(local *snapshot, remote *remoteState) *snapshot {
	if remote == nil || len(remote.entries) == 0 {
		if local == nil {
			return &snapshot{}
		}
		return local
	}
	localCount := 0
	var localNameArena, localDestArena string
	if local != nil {
		localCount = local.count
		localNameArena = local.nameArena
		localDestArena = local.localDestArena
	}
	total := localCount + len(remote.entries)
	tableCap := nextPow2(total + total/2 + 1)
	slots := make([]snapshotSlot, tableCap)
	mask := uint64(tableCap - 1)
	seed := maphash.MakeSeed()

	var nb strings.Builder
	nb.Grow(len(localNameArena) + len(remote.nameArena))
	nb.WriteString(localNameArena)
	nb.WriteString(remote.nameArena)
	nameArena := nb.String()

	inserted := 0
	if local != nil {
		for _, ls := range local.slots {
			if ls.nameLen == 0 {
				continue
			}
			name := nameArena[ls.nameOff : ls.nameOff+ls.nameLen]
			h := maphash.String(seed, name)
			idx := h & mask
			for slots[idx].nameLen != 0 {
				idx = (idx + 1) & mask
			}
			slots[idx] = snapshotSlot{
				hash:    h,
				nameOff: ls.nameOff,
				nameLen: ls.nameLen,
				destOff: ls.destOff,
				destLen: ls.destLen,
			}
			inserted++
		}
	}

	remoteNameBase := uint32(len(localNameArena))
	for _, re := range remote.entries {
		nameOff := remoteNameBase + re.nameOff
		name := nameArena[nameOff : nameOff+re.nameLen]
		h := maphash.String(seed, name)
		idx := h & mask
		duplicate := false
		for slots[idx].nameLen != 0 {
			existing := slots[idx]
			if existing.hash == h && existing.nameLen == re.nameLen && nameArena[existing.nameOff:existing.nameOff+existing.nameLen] == name {
				duplicate = true
				break
			}
			idx = (idx + 1) & mask
		}
		if duplicate {
			continue
		}
		sp := remote.dests.span(re.destID)
		slots[idx] = snapshotSlot{
			hash:    h,
			nameOff: nameOff,
			nameLen: re.nameLen,
			destOff: sp.off,
			destLen: sp.len,
		}
		inserted++
	}

	return &snapshot{
		seed:            seed,
		mask:            mask,
		count:           inserted,
		nameArena:       nameArena,
		remoteDestArena: remote.dests.arena,
		localDestArena:  localDestArena,
		slots:           slots,
	}
}

func nextPow2(n int) int {
	if n <= 8 {
		return 8
	}
	return 1 << bits.Len(uint(n-1))
}
