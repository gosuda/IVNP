package garlicecies

import (
	"encoding/binary"
	"math/bits"
)

const (
	minInboundTableCap = 64

	tagMetaNMask    = 0xffff
	tagMetaSetShift = 16
	tagMetaSetMask  = 0xffffff
	tagMetaGenShift = 40
	tagMetaGenMask  = 0xffffff
)

func packTagMeta(setID, gen uint32, n uint16) uint64 {
	return uint64(n) | (uint64(setID&tagMetaSetMask) << tagMetaSetShift) | (uint64(gen&tagMetaGenMask) << tagMetaGenShift)
}

func unpackTagMeta(meta uint64) (setID, gen uint32, n uint16) {
	n = uint16(meta & tagMetaNMask)
	setID = uint32((meta >> tagMetaSetShift) & tagMetaSetMask)
	gen = uint32((meta >> tagMetaGenShift) & tagMetaGenMask)
	return setID, gen, n
}

func tagToUint64(tag [ratchetTagLen]byte) uint64 {
	return binary.LittleEndian.Uint64(tag[:])
}

func uint64ToTag(v uint64) [ratchetTagLen]byte {
	var tag [ratchetTagLen]byte
	binary.LittleEndian.PutUint64(tag[:], v)
	return tag
}

func hashTagU64(tag uint64) uint64 {
	h := tag ^ (tag >> 33)
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return h
}

// inboundTagTable is a power-of-2 open-addressed SoA hash table storing live
// one-time inbound ECIES session tags. Every backing slice is pointer-free
// (noscan), keeping inbound tag storage off the GC mark graph. Removals use
// backward-shift deletion to avoid tombstones and wipe key material in place.
type inboundTagTable struct {
	tags   []uint64
	keys   [][32]byte
	meta   []uint64
	occ    []uint64
	mask   uint64
	count  int
	growAt int
}

func (t *inboundTagTable) len() int {
	return t.count
}

func (t *inboundTagTable) isOccupied(idx uint64) bool {
	return (t.occ[idx>>6] & (uint64(1) << (idx & 63))) != 0
}

func (t *inboundTagTable) setOccupied(idx uint64) {
	t.occ[idx>>6] |= uint64(1) << (idx & 63)
}

func (t *inboundTagTable) clearOccupied(idx uint64) {
	t.occ[idx>>6] &^= uint64(1) << (idx & 63)
}

func (t *inboundTagTable) init(capacity int) {
	t.tags = make([]uint64, capacity)
	t.keys = make([][32]byte, capacity)
	t.meta = make([]uint64, capacity)
	t.occ = make([]uint64, capacity>>6)
	t.mask = uint64(capacity - 1)
	t.count = 0
	t.growAt = (capacity * 7) / 10
}

func (t *inboundTagTable) ensureAdditional(extra int) {
	if extra <= 0 {
		return
	}
	need := t.count + extra
	if len(t.tags) > 0 && need <= t.growAt {
		return
	}
	targetCap := len(t.tags)
	if targetCap < minInboundTableCap {
		targetCap = minInboundTableCap
	}
	for (targetCap*7)/10 < need {
		targetCap <<= 1
	}
	if len(t.tags) == 0 {
		t.init(targetCap)
		return
	}
	t.grow(targetCap)
}

func (t *inboundTagTable) grow(newCap int) {
	oldTags := t.tags
	oldKeys := t.keys
	oldMeta := t.meta
	oldOcc := t.occ

	t.init(newCap)
	mask := t.mask
	for wordIdx, word := range oldOcc {
		base := uint64(wordIdx) << 6
		for word != 0 {
			bit := uint64(bits.TrailingZeros64(word))
			oldIdx := base + bit
			word &= word - 1

			tag := oldTags[oldIdx]
			idx := hashTagU64(tag) & mask
			for t.isOccupied(idx) {
				idx = (idx + 1) & mask
			}
			t.setOccupied(idx)
			t.tags[idx] = tag
			t.keys[idx] = oldKeys[oldIdx]
			t.meta[idx] = oldMeta[oldIdx]
			t.count++
		}
	}
	clear(oldKeys)
	clear(oldTags)
	clear(oldMeta)
	clear(oldOcc)
}

func (t *inboundTagTable) find(tag uint64) (uint64, bool) {
	if t.count == 0 {
		return 0, false
	}
	mask := t.mask
	idx := hashTagU64(tag) & mask
	for t.isOccupied(idx) {
		if t.tags[idx] == tag {
			return idx, true
		}
		idx = (idx + 1) & mask
	}
	return 0, false
}

func (t *inboundTagTable) contains(tag uint64) bool {
	_, ok := t.find(tag)
	return ok
}

func (t *inboundTagTable) put(tag uint64, key [32]byte, meta uint64) {
	if len(t.tags) == 0 {
		t.init(minInboundTableCap)
	} else if t.count >= t.growAt {
		t.grow(len(t.tags) * 2)
	}
	mask := t.mask
	idx := hashTagU64(tag) & mask
	for t.isOccupied(idx) {
		if t.tags[idx] == tag {
			t.keys[idx] = key
			t.meta[idx] = meta
			return
		}
		idx = (idx + 1) & mask
	}
	t.setOccupied(idx)
	t.tags[idx] = tag
	t.keys[idx] = key
	t.meta[idx] = meta
	t.count++
}

func (t *inboundTagTable) delete(tag uint64) (uint64, bool) {
	idx, found := t.find(tag)
	if !found {
		return 0, false
	}
	meta := t.meta[idx]
	t.deleteAt(idx)
	return meta, true
}

func (t *inboundTagTable) deleteAt(hole uint64) {
	mask := t.mask
	curr := (hole + 1) & mask
	for t.isOccupied(curr) {
		home := hashTagU64(t.tags[curr]) & mask
		if ((curr - home) & mask) >= ((curr - hole) & mask) {
			t.tags[hole] = t.tags[curr]
			t.keys[hole] = t.keys[curr]
			t.meta[hole] = t.meta[curr]
			hole = curr
		}
		curr = (curr + 1) & mask
	}
	t.clearOccupied(hole)
	t.tags[hole] = 0
	clear(t.keys[hole][:])
	t.meta[hole] = 0
	t.count--
}

func (t *inboundTagTable) releaseSensitive() {
	clear(t.keys)
	clear(t.tags)
	clear(t.meta)
	clear(t.occ)
	*t = inboundTagTable{}
}
