package netdb

import (
	"encoding/binary"
	"math/bits"

	"gosuda.org/ivnp/foundation"
)

// Java I2P's router NetDB uses K=24 and B=4. B divides every XOR-distance
// bit range into eight subranges, yielding 2,048 possible terminal ranges.
const (
	KademliaB             = 4
	kademliaBFactor       = 1 << (KademliaB - 1)
	kademliaRangeCount    = foundation.HashLength * 8 * kademliaBFactor
	DefaultBucketCapacity = 24
	kBucketInlineCap      = DefaultBucketCapacity + 1
)

type kBucketEntry struct {
	slot   uint32
	kRange uint16
	_      uint16
}

type kBucket struct {
	begin       uint16
	end         uint16
	count       uint16
	_           uint16
	lastChanged uint64
	inline      [kBucketInlineCap]kBucketEntry
	overflow    []kBucketEntry
}

func (b *kBucket) len() int {
	return int(b.count) + len(b.overflow)
}

func (b *kBucket) containsSlot(slot uint32) bool {
	for i := range b.count {
		if b.inline[i].slot == slot {
			return true
		}
	}
	for i := range b.overflow {
		if b.overflow[i].slot == slot {
			return true
		}
	}
	return false
}

func (b *kBucket) appendEntry(entry kBucketEntry) {
	if int(b.count) < kBucketInlineCap {
		b.inline[b.count] = entry
		b.count++
		return
	}
	b.overflow = append(b.overflow, entry)
}

func (b *kBucket) removeSlot(slot uint32) bool {
	for i := range b.count {
		if b.inline[i].slot != slot {
			continue
		}
		if len(b.overflow) == 0 {
			copy(b.inline[i:b.count-1], b.inline[i+1:b.count])
			b.count--
			b.inline[b.count] = kBucketEntry{}
		} else {
			copy(b.inline[i:b.count-1], b.inline[i+1:b.count])
			b.inline[b.count-1] = b.overflow[0]
			copy(b.overflow, b.overflow[1:])
			b.overflow = b.overflow[:len(b.overflow)-1]
		}
		return true
	}
	for i := range b.overflow {
		if b.overflow[i].slot != slot {
			continue
		}
		copy(b.overflow[i:], b.overflow[i+1:])
		b.overflow = b.overflow[:len(b.overflow)-1]
		return true
	}
	return false
}

type kBucketSet struct {
	capacity int
	buckets  []kBucket // closest to local first
}

func newKBucketSet(capacity int) kBucketSet {
	if capacity <= 4 {
		capacity = DefaultBucketCapacity
	}
	buckets := make([]kBucket, 1, 8)
	buckets[0] = kBucket{end: kademliaRangeCount - 1}
	return kBucketSet{capacity: capacity, buckets: buckets}
}

// kademliaRange is a direct translation of Java I2P KBucketSet.Range.getRange.
// It returns -1 for the local hash and otherwise 0..2047 for B=4.
func kademliaRange(local, peer foundation.Hash) int {
	leading := 0
	for off := 0; off < foundation.HashLength; off += 8 {
		delta := binary.BigEndian.Uint64(local[off:off+8]) ^ binary.BigEndian.Uint64(peer[off:off+8])
		if delta == 0 {
			leading += 64
			continue
		}
		leading += bits.LeadingZeros64(delta)
		break
	}
	if leading == foundation.HashLength*8 {
		return -1
	}
	highBit := foundation.HashLength*8 - 1 - leading
	rangeNumber := highBit << (KademliaB - 1)
	if highBit+1 < KademliaB {
		return rangeNumber
	}
	for offset := 1; offset < KademliaB; offset++ {
		bitFromMSB := leading + offset
		value := (local[bitFromMSB/8] ^ peer[bitFromMSB/8]) >> (7 - bitFromMSB%8) & 1
		rangeNumber |= int(value) << (KademliaB - 1 - offset)
	}
	return rangeNumber
}

func (s *kBucketSet) add(slot uint32, rangeNumber int, now uint64) bool {
	added, _ := s.addCollectingDrops(slot, rangeNumber, now, nil)
	return added
}

func (s *kBucketSet) addCollectingDrops(slot uint32, rangeNumber int, now uint64, dropped []uint32) (bool, []uint32) {
	if rangeNumber < 0 {
		return false, dropped
	}
	index := s.bucketIndex(rangeNumber)
	bucket := &s.buckets[index]
	if bucket.containsSlot(slot) {
		bucket.lastChanged = now
		return false, dropped
	}
	if bucket.begin == bucket.end && bucket.len() >= s.capacity {
		return false, dropped // Java router uses RejectTrimmer for flood resistance.
	}
	bucket.appendEntry(kBucketEntry{slot: slot, kRange: uint16(rangeNumber)})
	bucket.lastChanged = now
	if bucket.begin != bucket.end && bucket.len() > s.capacity {
		dropped = s.split(index, dropped)
	}
	return true, dropped
}

func (s *kBucketSet) contains(slot uint32, rangeNumber int) bool {
	if rangeNumber < 0 {
		return false
	}
	bucket := &s.buckets[s.bucketIndex(rangeNumber)]
	return bucket.containsSlot(slot)
}

// split is a direct translation of KBucketSet.locked_split(). It repeatedly
// splits the bucket containing the original range start only. An overfull
// second bucket is intentionally left for a later add, matching Java I2P.
func (s *kBucketSet) split(index int, dropped []uint32) []uint32 {
	for {
		original := s.buckets[index]
		if original.begin == original.end || original.len() <= s.capacity {
			return dropped
		}
		start, end := int(original.begin), int(original.end)
		secondStart := 0
		splitSelected := KademliaB == 1
		if !splitSelected {
			splitSelected = (start&(kademliaBFactor-1) == 0 && (end+1)&(kademliaBFactor-1) == 0 && end > start+kademliaBFactor)
		}
		if splitSelected {
			secondStart = end + 1 - kademliaBFactor
		} else {
			secondStart = start + (1+end-start)/2
		}
		first := kBucket{begin: uint16(start), end: uint16(secondStart - 1), lastChanged: original.lastChanged}
		second := kBucket{begin: uint16(secondStart), end: uint16(end), lastChanged: original.lastChanged}
		for i := range original.count {
			entry := original.inline[i]
			if int(entry.kRange) < secondStart {
				dropped = s.redistribute(&first, entry, dropped)
			} else {
				dropped = s.redistribute(&second, entry, dropped)
			}
		}
		for _, entry := range original.overflow {
			if int(entry.kRange) < secondStart {
				dropped = s.redistribute(&first, entry, dropped)
			} else {
				dropped = s.redistribute(&second, entry, dropped)
			}
		}
		s.buckets = append(s.buckets, kBucket{})
		copy(s.buckets[index+2:], s.buckets[index+1:])
		s.buckets[index], s.buckets[index+1] = first, second
		// Java deliberately continues only through the first bucket, which
		// contains the original range start.
	}
}

// redistribute matches KBucketImpl.add() during Java's split: nonterminal
// buckets may temporarily exceed K, while a full terminal bucket invokes the
// RejectTrimmer and drops the excess slot.
func (s *kBucketSet) redistribute(bucket *kBucket, entry kBucketEntry, dropped []uint32) []uint32 {
	if bucket.begin == bucket.end && bucket.len() >= s.capacity {
		return append(dropped, entry.slot)
	}
	bucket.appendEntry(entry)
	return dropped
}

func (s *kBucketSet) bucketIndex(rangeNumber int) int {
	low, high := 0, len(s.buckets)
	for low < high {
		middle := low + (high-low)/2
		bucket := &s.buckets[middle]
		if rangeNumber < int(bucket.begin) {
			high = middle
		} else if rangeNumber > int(bucket.end) {
			low = middle + 1
		} else {
			return middle
		}
	}
	panic("netdb: Kademlia range is outside all buckets")
}

func (s *kBucketSet) remove(slot uint32, rangeNumber int) bool {
	if rangeNumber < 0 {
		return false
	}
	bucket := &s.buckets[s.bucketIndex(rangeNumber)]
	return bucket.removeSlot(slot)
}

// xorHighBit returns the highest differing bit index in [0, 255] between a and
// b (255 = MSB, 0 = LSB), or -1 when a == b.
func xorHighBit(a, b foundation.Hash) int {
	for off := 0; off < foundation.HashLength; off += 8 {
		if d := binary.BigEndian.Uint64(a[off:off+8]) ^ binary.BigEndian.Uint64(b[off:off+8]); d != 0 {
			return 255 - (off*8 + bits.LeadingZeros64(d))
		}
	}
	return -1
}

// xorUpperGreater reports whether (local^target) masked strictly above bit k
// exceeds (target^worst) masked strictly above bit k.
func xorUpperGreater(local, target, worst foundation.Hash, k int) bool {
	leadingBits := 255 - k
	for off := 0; off < foundation.HashLength && leadingBits > 0; off += 8 {
		tWord := binary.BigEndian.Uint64(local[off:off+8]) ^ binary.BigEndian.Uint64(target[off:off+8])
		wWord := binary.BigEndian.Uint64(target[off:off+8]) ^ binary.BigEndian.Uint64(worst[off:off+8])
		if leadingBits < 64 {
			shift := uint(64 - leadingBits)
			return (tWord >> shift) > (wWord >> shift)
		}
		if tWord != wWord {
			return tWord > wWord
		}
		leadingBits -= 64
	}
	return false
}

// canSkipSameBitBucket reports whether a bucket lying entirely inside target's
// leading bit tBit (tBit >= 3) is guaranteed to have XOR distance strictly
// greater than a current worst candidate at distance bit wBit.
func canSkipSameBitBucket(targetRange, wBit int, b *kBucket) bool {
	tBit := targetRange >> 3
	tSub := targetRange & 7
	lo := int(b.begin) & 7
	hi := int(b.end) & 7
	if tSub >= lo && tSub <= hi {
		return false
	}
	minXor := 7
	for sub := lo; sub <= hi; sub++ {
		if d := tSub ^ sub; d < minXor {
			minXor = d
		}
	}
	minSetBit := tBit - 3 + (bits.Len(uint(minXor)) - 1)
	return wBit < minSetBit
}
