package router

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
)

type ssu2PNTableEntry struct {
	pn        uint32
	slotPlus1 uint16
}

func randomSSU2HashSalt() (uint32, error) {
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(raw[:]), nil
}

func ssu2PNHash(pn, salt uint32) uint32 {
	x := pn ^ salt
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return x
}

type ssu2TransportSession struct {
	// +checklocks:remoteMu
	remote net.Addr
	// +checklocks:sendMu
	send *dataplanessu2.DataCipher
	// +checklocks:receiveMu
	receive *dataplanessu2.DataCipher
	// +checklocks:sendMu
	sentSlots []ssu2SentSlot
	// +checklocks:sendMu
	sentChunks [][]byte
	// +checklocks:sendMu
	pnTable []ssu2PNTableEntry
	// +checklocks:sendMu
	sendCapacityAvailable chan struct{}
	// +checklocks:fragmentMu
	fragments map[uint32]*ssu2FragmentAssembly
	// fragmentPool is the manager-wide reassembly budget; nil disables it.
	fragmentPool *atomic.Int64
	// retransmitPool is the manager-wide dynamic retransmit chunk budget; nil disables it.
	retransmitPool *atomic.Int64
	// +checklocks:pathMu
	candidate *ssu2PathCandidate
	packetMu  ssu2SendMutex

	sendID    uint64
	receiveID uint64
	// +checklocks:sendMu
	inUseMask [ssu2InUseMaskWords]uint64
	// +checklocks:sendMu
	nextSentGen uint64
	// +checklocks:sendMu
	rto time.Duration
	// +checklocks:sendMu
	rtt time.Duration
	// +checklocks:sendMu
	rttDeviation time.Duration
	// +checklocks:sendMu
	lastCongestionNano int64
	// +checklocks:sendMu
	degradedUntilNano int64
	// +checklocks:sendMu
	nextRTONano int64
	// +checklocks:sendMu
	earliestDueNano int64
	// +checklocks:sendMu
	ackEpoch           uint64
	packetsTransmitted atomic.Uint64
	// +checklocks:sendMu
	packetsRetransmitted uint64
	lastActivityNano     atomic.Int64
	nextKeepaliveNano    atomic.Int64
	drainUntilNano       atomic.Int64
	createdAtNano        int64
	keepaliveJitter      keepaliveJitterState
	// +checklocks:sendMu
	sentIdleTicks int
	// +checklocks:sendMu
	retransmitAllocatedBytes int
	// +checklocks:sendMu
	pnTableCount int
	// +checklocks:sendMu
	sendWindowBytes int
	// +checklocks:sendMu
	sendWindowRemaining int
	// +checklocks:sendMu
	slowStartThreshold int
	// +checklocks:sendMu
	cwndIncreaseAccum int
	largeMTU          int
	// +checklocks:fragmentMu
	fragmentBytes int
	remoteMu      sync.RWMutex
	lifetimeMu    sync.RWMutex
	sendMu        sync.Mutex
	receiveMu     sync.Mutex
	fragmentMu    sync.Mutex
	pathMu        sync.Mutex
	ackMu         ssu2TryMutex
	releaseOnce   sync.Once
	// +checklocks:sendMu
	nextPacket uint32
	// +checklocks:sendMu
	pnHashSalt uint32
	// +checklocks:sendMu
	minInFlightPN uint32
	// +checklocks:sendMu
	maxInFlightPN   uint32
	mtu             atomic.Int32
	unackedACKCount atomic.Int32
	ackQueued       atomic.Bool
	ackNeeded       atomic.Bool
	inbound         bool
	dedicatedFast   bool
	// +checklocks:sendMu
	closing bool
	// consecutiveRTOs counts consecutive RTO timeouts with no intervening ACK
	// (reset on any newly acknowledged packet; drives public persistent-congestion collapse).
	//
	// +checklocks:sendMu
	consecutiveRTOs uint8
	// +checklocks:receiveMu
	received dataplanessu2.ACKTracker
	peer     foundation.Hash
	// +checklocks:sendMu
	sendPacket [dataplanessu2.MaxIPv4PacketLen]byte
	ackPayload [3 + 5 + 2*dataplanessu2.MaxACKRanges]byte
}

func (s *ssu2TransportSession) maxSendWindow() int {
	if s.dedicatedFast {
		return ssu2DedicatedMaximumSendWindow
	}
	return ssu2MaximumSendWindow
}

func (s *ssu2TransportSession) maxTrackedPackets() int {
	if s.dedicatedFast {
		return ssu2DedicatedMaxTrackedPackets
	}
	return ssu2MaxTrackedPackets
}

type ssu2PathCandidate struct {
	remote      *net.UDPAddr
	expiresNano int64
	challenge   [8]byte
}

func (s *ssu2TransportSession) ReleaseSensitive() {
	if s == nil {
		return
	}
	s.releaseOnce.Do(func() {
		// Publish terminal state and wake capacity waiters before taking the
		// lifetime writer lock. Authenticated handlers hold a lifetime read
		// lock while reliable control sends may wait for retained slots.
		s.sendMu.Lock()
		s.closing = true
		s.signalSendCapacityLocked()
		s.sendMu.Unlock()
		// The lifetime barrier prevents authenticated receive processing from
		// repopulating fragments/path state after terminal cleanup. Cipher
		// users additionally serialize on their directional locks.
		s.lifetimeMu.Lock()
		defer s.lifetimeMu.Unlock()
		// Terminal release follows the nested user order:
		// receive, packet serialization, then send state.
		s.receiveMu.Lock()
		s.packetMu.Lock()
		s.sendMu.Lock()
		if s.send != nil {
			s.send.ReleaseSensitive()
			s.send = nil
		}
		if s.receive != nil {
			s.receive.ReleaseSensitive()
			s.receive = nil
		}
		clear(s.sendPacket[:])
		clear(s.sentSlots)
		for _, chunk := range s.sentChunks {
			clear(chunk)
		}
		clear(s.pnTable)
		clear(s.inUseMask[:])
		s.sentSlots = nil
		s.sentChunks = nil
		s.pnTable = nil
		s.pnTableCount = 0
		s.pnHashSalt = 0
		s.minInFlightPN = 0
		s.maxInFlightPN = 0
		s.nextRTONano = 0
		s.earliestDueNano = 0
		s.releaseRetransmitBytesLocked(s.retransmitAllocatedBytes)
		s.sendMu.Unlock()
		s.packetMu.Unlock()
		s.receiveMu.Unlock()
		s.ackMu.Lock()
		clear(s.ackPayload[:])
		s.ackMu.Unlock()
		s.fragmentMu.Lock()
		for _, fragment := range s.fragments {
			clear(fragment.first)
			for _, data := range fragment.following {
				clear(data)
			}
			clear(fragment.following)
		}
		clear(s.fragments)
		s.releaseFragmentBytesLocked(s.fragmentBytes)
		s.fragmentMu.Unlock()
		s.pathMu.Lock()
		if s.candidate != nil {
			clear(s.candidate.challenge[:])
			s.candidate.remote = nil
			s.candidate = nil
		}
		s.pathMu.Unlock()
		s.remoteMu.Lock()
		s.remote = nil
		s.remoteMu.Unlock()
	})
}

// +checklocksexclude:s.remoteMu
func (s *ssu2TransportSession) remoteAddr() net.Addr {
	s.remoteMu.RLock()
	remote := s.remote
	s.remoteMu.RUnlock()
	return remote
}

// +checklocksexclude:s.remoteMu
func (s *ssu2TransportSession) setRemote(remote net.Addr) {
	s.remoteMu.Lock()
	s.remote = remote
	s.remoteMu.Unlock()
}

const (
	ssu2SentFlagFast                uint8 = 1 << 0
	ssu2SentFlagRequestImmediateACK uint8 = 1 << 1
)

// ssu2SentSlot is a 64-byte pointer-free (noscan) retransmission descriptor.
// Payload bytes live in ssu2TransportSession.sentChunks indexed by slot index.
type ssu2SentSlot struct {
	sentAtNano      int64
	firstSentAtNano int64
	gen             uint64
	packetNumbers   [6]uint32
	_               uint32
	payloadLen      uint16
	windowBytes     uint16
	packetSize      uint16
	attempts        uint8
	nacks           uint8
	flags           uint8
	pnCount         uint8
	// rtoMillis snapshots the session RTO active when this slot was last sent
	// or retransmitted (ms, up to 65535ms >= ssu2MaximumRTO), fitting into the
	// 2-byte trailing padding so ssu2SentSlot stays exactly 64 bytes (1 cache line).
	rtoMillis uint16
}

func encodeSlotRTOMillis(rto time.Duration) uint16 {
	if rto <= 0 {
		return 0
	}
	ms := (rto + time.Millisecond - 1) / time.Millisecond
	if ms <= 0 {
		return 1
	}
	if ms > time.Duration(^uint16(0)) {
		return ^uint16(0)
	}
	return uint16(ms)
}

func slotRTO(slot *ssu2SentSlot, fallback time.Duration) time.Duration {
	if slot.rtoMillis != 0 {
		return time.Duration(slot.rtoMillis) * time.Millisecond
	}
	return fallback
}

func (slot *ssu2SentSlot) latestPacket() uint32 {
	if slot.pnCount == 0 {
		return 0
	}
	return slot.packetNumbers[slot.pnCount-1]
}

func ssu2SentSlotChunkPos(slotIdx int) (chunkIdx, off int) {
	if slotIdx < ssu2InitialTrackedPackets {
		return 0, slotIdx
	}
	bit := bits.Len(uint(slotIdx)) - 1
	return bit - 3, slotIdx - (1 << bit)
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) sentSlotStorageLocked(slotIdx int) []byte {
	chunkIdx, off := ssu2SentSlotChunkPos(slotIdx)
	start := off * dataplanessu2.MaxIPv4PacketLen
	return s.sentChunks[chunkIdx][start : start+dataplanessu2.MaxIPv4PacketLen : start+dataplanessu2.MaxIPv4PacketLen]
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) sentSlotPayloadLocked(slotIdx int) []byte {
	return s.sentSlotStorageLocked(slotIdx)[:s.sentSlots[slotIdx].payloadLen]
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) hasSentInUseLocked() bool {
	for _, w := range s.inUseMask {
		if w != 0 {
			return true
		}
	}
	return false
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) sentCountLocked() int {
	total := 0
	for _, w := range s.inUseMask {
		total += bits.OnesCount64(w)
	}
	return total
}

// +checklocksexclude:s.sendMu
func (s *ssu2TransportSession) sentCount() int {
	s.sendMu.Lock()
	count := s.sentCountLocked()
	s.sendMu.Unlock()
	return count
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) isSentSlotInUseLocked(slotIdx int) bool {
	if slotIdx < 0 || slotIdx >= len(s.sentSlots) {
		return false
	}
	return s.inUseMask[slotIdx>>6]&(uint64(1)<<(slotIdx&63)) != 0
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) reserveRetransmitBytesLocked(n int) bool {
	if n <= 0 || s.retransmitPool == nil {
		return true
	}
	for {
		current := s.retransmitPool.Load()
		next := current + int64(n)
		if next > ssu2MaxGlobalRetransmitBytes {
			return false
		}
		if s.retransmitPool.CompareAndSwap(current, next) {
			s.retransmitAllocatedBytes += n
			return true
		}
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) releaseRetransmitBytesLocked(n int) {
	if n <= 0 || s.retransmitPool == nil {
		return
	}
	if n > s.retransmitAllocatedBytes {
		n = s.retransmitAllocatedBytes
	}
	if n <= 0 {
		return
	}
	s.retransmitAllocatedBytes -= n
	s.retransmitPool.Add(-int64(n))
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) pnTableGrowLocked(newCap int) {
	table := make([]ssu2PNTableEntry, newCap)
	mask := newCap - 1
	for _, entry := range s.pnTable {
		if entry.slotPlus1 == 0 {
			continue
		}
		idx := int(ssu2PNHash(entry.pn, s.pnHashSalt)) & mask
		for table[idx].slotPlus1 != 0 {
			idx = (idx + 1) & mask
		}
		table[idx] = entry
	}
	clear(s.pnTable)
	s.pnTable = table
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) pnTableInsertLocked(pn uint32, slotIdx int) {
	if len(s.pnTable) == 0 {
		s.pnTable = make([]ssu2PNTableEntry, ssu2InitialPNTableCap)
	} else if (s.pnTableCount+1)*2 > len(s.pnTable) {
		s.pnTableGrowLocked(len(s.pnTable) * 2)
	}
	mask := len(s.pnTable) - 1
	idx := int(ssu2PNHash(pn, s.pnHashSalt)) & mask
	for {
		entry := &s.pnTable[idx]
		if entry.slotPlus1 == 0 {
			entry.pn = pn
			entry.slotPlus1 = uint16(slotIdx + 1)
			s.pnTableCount++
			return
		}
		if entry.pn == pn {
			entry.slotPlus1 = uint16(slotIdx + 1)
			return
		}
		idx = (idx + 1) & mask
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) pnTableLookupLocked(pn uint32) (int, bool) {
	if s.pnTableCount == 0 || len(s.pnTable) == 0 {
		return -1, false
	}
	mask := len(s.pnTable) - 1
	idx := int(ssu2PNHash(pn, s.pnHashSalt)) & mask
	for {
		entry := s.pnTable[idx]
		if entry.slotPlus1 == 0 {
			return -1, false
		}
		if entry.pn == pn {
			return int(entry.slotPlus1) - 1, true
		}
		idx = (idx + 1) & mask
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) pnTableDeleteLocked(pn uint32, slotIdx int) {
	if s.pnTableCount == 0 || len(s.pnTable) == 0 {
		return
	}
	mask := len(s.pnTable) - 1
	idx := int(ssu2PNHash(pn, s.pnHashSalt)) & mask
	for {
		entry := s.pnTable[idx]
		if entry.slotPlus1 == 0 {
			return
		}
		if entry.pn == pn && int(entry.slotPlus1)-1 == slotIdx {
			break
		}
		idx = (idx + 1) & mask
	}
	s.pnTableCount--
	hole := idx
	next := (hole + 1) & mask
	for {
		entry := s.pnTable[next]
		if entry.slotPlus1 == 0 {
			s.pnTable[hole] = ssu2PNTableEntry{}
			return
		}
		home := int(ssu2PNHash(entry.pn, s.pnHashSalt)) & mask
		if ((hole - home) & mask) < ((next - home) & mask) {
			s.pnTable[hole] = entry
			hole = next
		}
		next = (next + 1) & mask
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) hasSentPacketLocked(pn uint32) bool {
	idx, ok := s.pnTableLookupLocked(pn)
	if !ok || !s.isSentSlotInUseLocked(idx) {
		return false
	}
	slot := &s.sentSlots[idx]
	for i := range int(slot.pnCount) {
		if slot.packetNumbers[i] == pn {
			return true
		}
	}
	return false
}

// +checklocksexclude:s.sendMu
func (s *ssu2TransportSession) hasSentPacket(pn uint32) bool {
	s.sendMu.Lock()
	found := s.hasSentPacketLocked(pn)
	s.sendMu.Unlock()
	return found
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) recordSentPacketNumberLocked(slotIdx int, pn uint32) {
	slot := &s.sentSlots[slotIdx]
	if int(slot.pnCount) < len(slot.packetNumbers) {
		slot.packetNumbers[slot.pnCount] = pn
		slot.pnCount++
	} else {
		evicted := slot.packetNumbers[len(slot.packetNumbers)-1]
		s.pnTableDeleteLocked(evicted, slotIdx)
		slot.packetNumbers[len(slot.packetNumbers)-1] = pn
	}
	wasEmpty := s.pnTableCount == 0
	s.pnTableInsertLocked(pn, slotIdx)
	if wasEmpty {
		s.minInFlightPN = pn
		s.maxInFlightPN = pn
		return
	}
	if pn < s.minInFlightPN {
		s.minInFlightPN = pn
	}
	if pn > s.maxInFlightPN {
		s.maxInFlightPN = pn
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) releaseSentSlotLocked(slotIdx int) {
	slot := &s.sentSlots[slotIdx]
	for i := range int(slot.pnCount) {
		s.pnTableDeleteLocked(slot.packetNumbers[i], slotIdx)
	}
	if slot.payloadLen > 0 {
		clear(s.sentSlotStorageLocked(slotIdx)[:slot.payloadLen])
	}
	*slot = ssu2SentSlot{}
	s.inUseMask[slotIdx>>6] &^= uint64(1) << (slotIdx & 63)
	if s.pnTableCount == 0 {
		s.minInFlightPN = 0
		s.maxInFlightPN = 0
		s.earliestDueNano = 0
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) firstFreeSentSlotLocked() int {
	limit := len(s.sentSlots)
	for w := range s.inUseMask {
		base := w * 64
		if base >= limit {
			return -1
		}
		inv := ^s.inUseMask[w]
		if inv == 0 {
			continue
		}
		idx := base + bits.TrailingZeros64(inv)
		if idx < limit {
			return idx
		}
		return -1
	}
	return -1
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) anySentSlotInUseRangeLocked(start, end int) bool {
	for idx := start; idx < end; {
		w := idx >> 6
		bit := idx & 63
		wordEnd := min(end, (w+1)*64)
		width := wordEnd - idx
		var rangeMask uint64
		if width == 64 {
			rangeMask = ^uint64(0)
		} else {
			rangeMask = ((uint64(1) << width) - 1) << bit
		}
		if s.inUseMask[w]&rangeMask != 0 {
			return true
		}
		idx = wordEnd
	}
	return false
}

// +checklocksexclude:s.sendMu
func (s *ssu2TransportSession) initReliability(largeMTU int) {
	s.initReliabilityProfile(largeMTU, false)
}

// +checklocksexclude:s.sendMu
func (s *ssu2TransportSession) initReliabilityProfile(largeMTU int, dedicatedFast bool) {
	largeMTU = min(max(largeMTU, ssu2MinimumNetworkMTU), ssu2MaximumNetworkMTU)
	s.largeMTU = largeMTU
	s.dedicatedFast = dedicatedFast
	s.mtu.Store(ssu2MinimumNetworkMTU)
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if dedicatedFast {
		s.sendWindowBytes = 16 * ssu2MinimumNetworkMTU
		s.rto = 400 * time.Millisecond
	} else {
		s.sendWindowBytes = 3 * ssu2MinimumNetworkMTU
		s.rto = ssu2RetransmitInterval
	}
	s.sendWindowRemaining = s.sendWindowBytes
	s.slowStartThreshold = s.maxSendWindow() / 2
	s.consecutiveRTOs = 0
	s.nextRTONano = 0
	s.earliestDueNano = 0
	clear(s.inUseMask[:])
	// Retransmission tracking starts small (the initial congestion window is
	// a handful of packets) and grows on demand in retainPayload, up to the
	// session's maxTrackedPackets() ceiling. See growSentSlotsLocked.
	_ = s.growSentSlotsLocked(ssu2InitialTrackedPackets)
}

// growSentSlotsLocked appends fresh, never-in-use slots in doubling steps
// (16 -> 32 -> 64 -> ...) until sentSlots holds at least to (capped at
// s.maxTrackedPackets()). Doubling steps keep ssu2SentSlotChunkPos O(1).
// Returns false if a dynamic growth chunk exceeds the manager-wide budget.
// Callers hold sendMu.
//
// +checklocks:s.sendMu
func (s *ssu2TransportSession) growSentSlotsLocked(to int) bool {
	maxTracked := s.maxTrackedPackets()
	to = min(to, maxTracked)
	beforeLen := len(s.sentSlots)
	for len(s.sentSlots) < to {
		var nextLen int
		if len(s.sentSlots) == 0 {
			nextLen = ssu2InitialTrackedPackets
		} else {
			nextLen = min(len(s.sentSlots)*2, maxTracked)
		}
		add := nextLen - len(s.sentSlots)
		if add <= 0 {
			return len(s.sentSlots) > beforeLen || len(s.sentSlots) >= to
		}
		chunkBytes := add * dataplanessu2.MaxIPv4PacketLen
		// Initial 16-slot chunk 0 is always allowed and excluded from the
		// global dynamic retransmit budget so idle sessions never contend.
		if len(s.sentChunks) > 0 && !s.reserveRetransmitBytesLocked(chunkBytes) {
			return len(s.sentSlots) > beforeLen
		}
		chunk := make([]byte, chunkBytes)
		s.sentChunks = append(s.sentChunks, chunk)
		if cap(s.sentSlots) < nextLen {
			grown := make([]ssu2SentSlot, len(s.sentSlots), nextLen)
			copy(grown, s.sentSlots)
			s.sentSlots = grown
		}
		s.sentSlots = s.sentSlots[:nextLen]
	}
	return true
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) retainPayload(payload []byte, now time.Time) int {
	if len(payload) > dataplanessu2.MaxIPv4PacketLen {
		return -1
	}
	nowNano := ssu2MonoNano(now)
	maxTracked := s.maxTrackedPackets()
	for {
		if idx := s.firstFreeSentSlotLocked(); idx >= 0 {
			storage := s.sentSlotStorageLocked(idx)
			n := copy(storage, payload)
			s.nextSentGen++
			s.sentSlots[idx] = ssu2SentSlot{
				sentAtNano:      nowNano,
				firstSentAtNano: nowNano,
				gen:             s.nextSentGen,
				payloadLen:      uint16(n),
			}
			s.inUseMask[idx>>6] |= uint64(1) << (idx & 63)
			return idx
		}
		if len(s.sentSlots) >= maxTracked {
			return -1
		}
		if !s.growSentSlotsLocked(max(ssu2InitialTrackedPackets, len(s.sentSlots)*2)) {
			return -1
		}
	}
}

// maintainSentCapacity is retransmitLoop's per-tick hook for releasing
// retransmission capacity a session grew into but no longer needs.
//
// +checklocksexclude:s.sendMu
func (s *ssu2TransportSession) maintainSentCapacity() {
	s.sendMu.Lock()
	s.shrinkSentSlotsLocked()
	s.sendMu.Unlock()
}

// shrinkSentSlotsLocked releases the most recently grown chunk once
// utilization has stayed under half of capacity for
// ssu2SentSlotIdleShrinkTicks consecutive ticks, mirroring growSentSlotsLocked's
// doubling by undoing exactly one doubling step at a time. It never shrinks
// below ssu2InitialTrackedPackets, and only removes a chunk once every slot
// in it is free; a still-tracked packet in that chunk defers the shrink to
// a later tick rather than blocking or relocating it. Once completely idle at
// initial capacity it also reclaims oversized sentSlots/pnTable backing arrays.
// Callers hold sendMu.
//
// +checklocks:s.sendMu
func (s *ssu2TransportSession) shrinkSentSlotsLocked() {
	sentCount := s.sentCountLocked()
	canShrinkChunk := len(s.sentSlots) > ssu2InitialTrackedPackets && len(s.sentChunks) > 1
	canShrinkBacking := sentCount == 0 && (cap(s.sentSlots) > ssu2InitialTrackedPackets || len(s.pnTable) > ssu2InitialPNTableCap)
	if !canShrinkChunk && !canShrinkBacking {
		s.sentIdleTicks = 0
		return
	}
	if sentCount*2 >= len(s.sentSlots) && canShrinkChunk {
		s.sentIdleTicks = 0
		return
	}
	s.sentIdleTicks++
	if s.sentIdleTicks < ssu2SentSlotIdleShrinkTicks {
		return
	}
	s.sentIdleTicks = 0
	if canShrinkChunk {
		lastChunk := s.sentChunks[len(s.sentChunks)-1]
		lastChunkSlots := len(lastChunk) / dataplanessu2.MaxIPv4PacketLen
		tailStart := len(s.sentSlots) - lastChunkSlots
		if s.anySentSlotInUseRangeLocked(tailStart, len(s.sentSlots)) {
			return
		}
		clear(lastChunk)
		s.releaseRetransmitBytesLocked(len(lastChunk))
		clear(s.sentSlots[tailStart:])
		s.sentChunks[len(s.sentChunks)-1] = nil
		s.sentChunks = s.sentChunks[:len(s.sentChunks)-1]
		s.sentSlots = s.sentSlots[:tailStart]
	}
	if s.sentCountLocked() == 0 && len(s.sentSlots) <= ssu2InitialTrackedPackets {
		if cap(s.sentSlots) > ssu2InitialTrackedPackets {
			clear(s.sentSlots)
			s.sentSlots = make([]ssu2SentSlot, len(s.sentSlots), ssu2InitialTrackedPackets)
		}
		if s.pnTableCount == 0 && len(s.pnTable) > ssu2InitialPNTableCap {
			clear(s.pnTable)
			s.pnTable = nil
		}
	}
}

type ssu2FragmentAssembly struct {
	first       []byte
	following   map[uint8][]byte
	header      foundation.I2NPTransportHeader
	size        int
	createdNano int64
	last        uint8
}

func (m *SSU2Manager) retransmitLoop() {
	defer m.wg.Done()
	tickInterval := ssu2RetransmitInterval
	if m.keepalive > 0 && m.keepalive/2 < tickInterval {
		tickInterval = max(m.keepalive/2, 10*time.Millisecond)
	}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	dueTimer := time.NewTimer(time.Hour)
	if !dueTimer.Stop() {
		select {
		case <-dueTimer.C:
		default:
		}
	}
	defer dueTimer.Stop()
	var dueC <-chan time.Time
	var nextTick time.Time
	var sessions []*ssu2TransportSession
	armDueTimer := func(now, nextDue time.Time) {
		if dueC != nil {
			if !dueTimer.Stop() {
				select {
				case <-dueTimer.C:
				default:
				}
			}
			dueC = nil
		}
		if nextDue.IsZero() || (!nextTick.IsZero() && !nextDue.Before(nextTick)) {
			return
		}
		dueTimer.Reset(max(time.Nanosecond, nextDue.Sub(now)))
		dueC = dueTimer.C
	}
	runRetransmitPass := func() {
		m.mu.RLock()
		sessions = sessions[:0]
		for _, session := range m.sessionsByID {
			sessions = append(sessions, session)
		}
		m.mu.RUnlock()
		var nextDue time.Time
		anyMoreFast := false
		for _, session := range sessions {
			now := m.now()
			expired, sessionDue, moreFast := m.retransmitSession(session, now)
			if expired {
				m.removeSession(session)
				continue
			}
			if moreFast {
				anyMoreFast = true
			}
			if !sessionDue.IsZero() && (nextDue.IsZero() || sessionDue.Before(nextDue)) {
				nextDue = sessionDue
			}
		}
		clear(sessions)
		armDueTimer(m.now(), nextDue)
		if anyMoreFast {
			m.wakeRetransmit()
		}
	}
	for {
		select {
		case <-m.contextDone():
			return
		case <-ticker.C:
			now := m.now()
			nextTick = now.Add(tickInterval)
			m.mu.RLock()
			sessions = sessions[:0]
			for _, session := range m.sessionsByID {
				sessions = append(sessions, session)
			}
			m.mu.RUnlock()
			var nextDue time.Time
			anyMoreFast := false
			for _, session := range sessions {
				now = m.now()
				drainUntil := session.drainUntilNano.Load()
				if session.idle(now, m.idleTimeout) || (drainUntil != 0 && ssu2MonoNano(now) >= drainUntil) {
					m.removeSession(session)
					continue
				}
				expired, sessionDue, moreFast := m.retransmitSession(session, now)
				if expired {
					m.removeSession(session)
					continue
				}
				if moreFast {
					anyMoreFast = true
				}
				if m.keepalive > 0 && drainUntil == 0 {
					m.maybeSendKeepalive(session, now)
				}
				if !sessionDue.IsZero() && (nextDue.IsZero() || sessionDue.Before(nextDue)) {
					nextDue = sessionDue
				}
				session.expireFragments(now)
				session.expirePath(now)
				session.maintainSentCapacity()
			}
			clear(sessions)
			m.expireIntroductions(now)
			m.expireExtensions(now)
			armDueTimer(m.now(), nextDue)
			if anyMoreFast {
				m.wakeRetransmit()
			}
		case <-dueC:
			dueC = nil
			runRetransmitPass()
		case <-m.retransmitWake:
			runRetransmitPass()
		}
	}
}

func (m *SSU2Manager) wakeRetransmit() {
	if m == nil || m.retransmitWake == nil {
		return
	}
	select {
	case m.retransmitWake <- struct{}{}:
	default:
	}
}

func (m *SSU2Manager) retransmitOne(session *ssu2TransportSession, now time.Time) bool {
	expired, _, _ := m.retransmitSession(session, now)
	return expired
}

func (m *SSU2Manager) retransmitAndNextDue(session *ssu2TransportSession, now time.Time) (bool, time.Time) {
	expired, nextDue, _ := m.retransmitSession(session, now)
	return expired, nextDue
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) stampRTOGateLocked(nowNano int64, rtoSent int, startAckEpoch uint64) {
	if rtoSent == 0 || s.ackEpoch != startAckEpoch {
		return
	}
	if gate := nowNano + int64(s.rto); gate > s.nextRTONano {
		s.nextRTONano = gate
	}
}

type ssu2RetransmitPick struct {
	targetIdx   int
	nextDueNano int64
	isFast      bool
	expired     bool
	hasMoreFast bool
}

func betterRTOCandidate(slot *ssu2SentSlot, rtoIdx int, bestAttempts uint8, bestSentAt int64) bool {
	if rtoIdx < 0 {
		return true
	}
	if slot.attempts != bestAttempts {
		return slot.attempts > bestAttempts
	}
	return slot.sentAtNano < bestSentAt
}

type ssu2RetransmitScanState struct {
	fastIdx         int
	rtoIdx          int
	bestRTOAttempts uint8
	bestRTOSentAt   int64
	nextDueNano     int64
	hasMoreFast     bool
}

func (st *ssu2RetransmitScanState) recordDue(dueNano int64) {
	if st.nextDueNano == 0 || dueNano < st.nextDueNano {
		st.nextDueNano = dueNano
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) considerRetransmitSlotLocked(idx int, nowNano int64, fastSent int, rtoGateNano int64, canSendRTO bool, st *ssu2RetransmitScanState) bool {
	slot := &s.sentSlots[idx]
	if slot.pnCount == 0 {
		return false
	}
	if slot.flags&ssu2SentFlagFast != 0 {
		if slot.attempts >= ssu2MaxRetransmits {
			return true
		}
		if fastSent >= ssu2MaxFastRetransmitsPerPass {
			st.hasMoreFast = true
			return false
		}
		if st.fastIdx < 0 {
			st.fastIdx = idx
		}
		return false
	}
	rto := slotRTO(slot, s.rto)
	if slot.sentAtNano != 0 && time.Duration(nowNano-slot.sentAtNano) < rto {
		st.recordDue(max(slot.sentAtNano+int64(rto), rtoGateNano))
		return false
	}
	if slot.attempts >= ssu2MaxRetransmits {
		return true
	}
	if !canSendRTO {
		st.recordDue(max(nowNano, rtoGateNano))
		return false
	}
	if betterRTOCandidate(slot, st.rtoIdx, st.bestRTOAttempts, st.bestRTOSentAt) {
		st.rtoIdx = idx
		st.bestRTOAttempts = slot.attempts
		st.bestRTOSentAt = slot.sentAtNano
	}
	return false
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) selectNextRetransmitLocked(nowNano int64, fastSent, rtoSent int) ssu2RetransmitPick {
	rtoGateNano := s.nextRTONano
	if rtoSent >= ssu2MaxRTORetransmitsPerPass {
		rtoGateNano = max(rtoGateNano, nowNano+int64(s.rto))
	}
	canSendRTO := rtoSent < ssu2MaxRTORetransmitsPerPass && (rtoGateNano == 0 || nowNano >= rtoGateNano)

	st := ssu2RetransmitScanState{fastIdx: -1, rtoIdx: -1}
	for w := range s.inUseMask {
		mask := s.inUseMask[w]
		base := w * 64
		for mask != 0 {
			bit := bits.TrailingZeros64(mask)
			mask &= mask - 1
			if s.considerRetransmitSlotLocked(base+bit, nowNano, fastSent, rtoGateNano, canSendRTO, &st) {
				return ssu2RetransmitPick{targetIdx: -1, expired: true}
			}
		}
	}
	pick := ssu2RetransmitPick{
		targetIdx:   -1,
		nextDueNano: st.nextDueNano,
		hasMoreFast: st.hasMoreFast,
	}
	if st.fastIdx >= 0 {
		pick.targetIdx = st.fastIdx
		pick.isFast = true
	} else if st.rtoIdx >= 0 {
		pick.targetIdx = st.rtoIdx
	}
	return pick
}

type ssu2RetransmitRollback struct {
	gen        uint64
	sentAtNano int64
	rtoMillis  uint16
	attempts   uint8
	nacks      uint8
	flags      uint8
	pnCount    uint8
	lastPN     uint32
	packetNum  uint32
	targetIdx  int
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) rollbackRetransmitLocked(rb ssu2RetransmitRollback) {
	if !s.isSentSlotInUseLocked(rb.targetIdx) || s.sentSlots[rb.targetIdx].gen != rb.gen {
		return
	}
	liveTarget := &s.sentSlots[rb.targetIdx]
	s.pnTableDeleteLocked(rb.packetNum, rb.targetIdx)
	if int(rb.pnCount) < len(liveTarget.packetNumbers) {
		liveTarget.pnCount = rb.pnCount
		liveTarget.packetNumbers[rb.pnCount] = 0
	} else {
		liveTarget.packetNumbers[len(liveTarget.packetNumbers)-1] = rb.lastPN
		s.pnTableInsertLocked(rb.lastPN, rb.targetIdx)
	}
	liveTarget.sentAtNano = rb.sentAtNano
	liveTarget.rtoMillis = rb.rtoMillis
	liveTarget.attempts = rb.attempts
	liveTarget.nacks = rb.nacks
	liveTarget.flags = rb.flags
}

// +checklocksexclude:session.packetMu
// +checklocksexclude:session.sendMu
// +checklocksexclude:session.remoteMu
func (m *SSU2Manager) retransmitSession(session *ssu2TransportSession, now time.Time) (bool, time.Time, bool) {
	nowNano := ssu2MonoNano(now)
	fastSent := 0
	rtoSent := 0
	var rtoStartAckEpoch uint64
	hasMoreFast := false
	for {
		if !session.packetMu.TryLock() {
			if rtoSent > 0 {
				session.sendMu.Lock()
				session.stampRTOGateLocked(nowNano, rtoSent, rtoStartAckEpoch)
				session.sendMu.Unlock()
			}
			return false, now.Add(5 * time.Millisecond), hasMoreFast
		}
		session.sendMu.Lock()
		if session.closing || session.send == nil {
			session.sendMu.Unlock()
			session.packetMu.Unlock()
			return false, time.Time{}, false
		}
		pick := session.selectNextRetransmitLocked(nowNano, fastSent, rtoSent)
		if pick.hasMoreFast {
			hasMoreFast = true
		}
		if pick.expired {
			session.sendMu.Unlock()
			session.packetMu.Unlock()
			return true, time.Time{}, false
		}
		if pick.targetIdx < 0 {
			nextDueNano := pick.nextDueNano
			if rtoSent > 0 {
				session.stampRTOGateLocked(nowNano, rtoSent, rtoStartAckEpoch)
				if nextDueNano != 0 && session.nextRTONano > nextDueNano {
					nextDueNano = session.nextRTONano
				}
			}
			session.earliestDueNano = nextDueNano
			session.sendMu.Unlock()
			session.packetMu.Unlock()
			if nextDueNano == 0 {
				return false, time.Time{}, hasMoreFast
			}
			return false, now.Add(max(time.Nanosecond, time.Duration(nextDueNano-nowNano))), hasMoreFast
		}

		target := &session.sentSlots[pick.targetIdx]
		packetNumber := session.nextPacket
		if packetNumber == 0 {
			session.sendMu.Unlock()
			session.packetMu.Unlock()
			return true, time.Time{}, false
		}
		rb := ssu2RetransmitRollback{
			gen:        target.gen,
			sentAtNano: target.sentAtNano,
			rtoMillis:  target.rtoMillis,
			attempts:   target.attempts,
			nacks:      target.nacks,
			flags:      target.flags,
			pnCount:    target.pnCount,
			lastPN:     target.packetNumbers[len(target.packetNumbers)-1],
			packetNum:  packetNumber,
			targetIdx:  pick.targetIdx,
		}
		immediateACK := target.flags&ssu2SentFlagRequestImmediateACK != 0 || session.shouldRequestImmediateACKLocked()
		payload := session.sentSlotPayloadLocked(pick.targetIdx)
		packet, err := session.send.SealDataToUnlocked(session.sendPacket[:], ssu2DataHeader(session.sendID, packetNumber, immediateACK), payload)
		if err != nil {
			session.stampRTOGateLocked(nowNano, rtoSent, rtoStartAckEpoch)
			session.sendMu.Unlock()
			session.packetMu.Unlock()
			return false, time.Time{}, hasMoreFast
		}
		session.nextPacket++
		// Record packetNumber in pnTable before submitEgress so an instant
		// loopback ACK can never miss a packet already on the wire.
		target.sentAtNano = nowNano
		target.rtoMillis = encodeSlotRTOMillis(session.rto)
		target.attempts++
		target.nacks = 0
		target.flags &^= ssu2SentFlagFast
		session.recordSentPacketNumberLocked(pick.targetIdx, packetNumber)
		remote := session.remoteAddr()
		session.sendMu.Unlock()

		_, _, submitErr := m.submitEgress(context.Background(), packet, remote, ssu2EgressOptions{nonBlocking: true})
		session.packetMu.Unlock()
		if submitErr != nil {
			session.sendMu.Lock()
			session.rollbackRetransmitLocked(rb)
			session.stampRTOGateLocked(nowNano, rtoSent, rtoStartAckEpoch)
			session.sendMu.Unlock()
			if errors.Is(submitErr, ErrSSU2Session) {
				return false, time.Time{}, false
			}
			return false, now.Add(5 * time.Millisecond), hasMoreFast
		}

		session.sendMu.Lock()
		if session.isSentSlotInUseLocked(pick.targetIdx) && session.sentSlots[pick.targetIdx].gen == rb.gen {
			liveTarget := &session.sentSlots[pick.targetIdx]
			session.noteCongestionWithFastLocked(now, liveTarget, pick.isFast)
			liveTarget.rtoMillis = encodeSlotRTOMillis(session.rto)
			if pick.isFast {
				fastSent++
			} else {
				rtoStartAckEpoch = session.ackEpoch
				rtoSent++
				if rtoSent >= ssu2MaxRTORetransmitsPerPass {
					session.stampRTOGateLocked(nowNano, rtoSent, rtoStartAckEpoch)
				}
			}
		}
		session.sendMu.Unlock()
	}
}

// +checklocksexclude:m.mu
func (m *SSU2Manager) removeSession(session *ssu2TransportSession) {
	remote, hasRemote := addrPortKey(session.remoteAddr())
	m.mu.Lock()
	m.removeSessionLocked(session)
	m.mu.Unlock()
	if m.logger != nil {
		m.logger.Debug("ssu2 session removed", "peer", routerHashDiagnostic(session.peer), "receive_id", session.receiveID)
	}
	session.ReleaseSensitive()
	if hasRemote {
		m.dropPeerSocketIfUnused(remote)
	}
}

type connectedUDPPeerDropper interface {
	DropPeer(netip.AddrPort)
}

// +checklocksexclude:m.mu
func (m *SSU2Manager) dropPeerSocketIfUnused(remote netip.AddrPort) {
	if !remote.IsValid() {
		return
	}
	canonical := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	m.mu.RLock()
	conn := m.conn
	inUse := m.outboundAddr[canonical] != nil
	if !inUse {
		for _, active := range m.sessionsByID {
			if addr, ok := addrPortKey(active.remoteAddr()); ok && addr == canonical {
				inUse = true
				break
			}
		}
	}
	m.mu.RUnlock()
	if inUse {
		return
	}
	if dropper, ok := conn.(connectedUDPPeerDropper); ok {
		dropper.DropPeer(canonical)
	}
}

// maybeSendKeepalive emits an ACK-eliciting BlockPadding packet once a session
// has remained idle past its jittered keepalive interval and has no in-flight
// reliable packets already probing liveness.
func (m *SSU2Manager) maybeSendKeepalive(session *ssu2TransportSession, now time.Time) {
	lastNano := session.lastActivityNano.Load()
	if lastNano == 0 {
		return
	}
	nowNano := ssu2MonoNano(now)
	nextNano := session.nextKeepaliveNano.Load()
	if nextNano == 0 {
		session.nextKeepaliveNano.Store(lastNano + int64(session.keepaliveJitter.Next(m.keepalive)))
		return
	}
	if nowNano < nextNano {
		return
	}
	if time.Duration(nowNano-lastNano) < keepaliveMinIdle(m.keepalive) {
		session.nextKeepaliveNano.Store(lastNano + int64(session.keepaliveJitter.Next(m.keepalive)))
		return
	}
	session.sendMu.Lock()
	inFlight := session.hasSentInUseLocked() || session.closing || session.send == nil
	session.sendMu.Unlock()
	if inFlight {
		session.nextKeepaliveNano.Store(nowNano + int64(session.keepaliveJitter.Next(m.keepalive)))
		return
	}
	session.nextKeepaliveNano.Store(nowNano + int64(session.keepaliveJitter.Next(m.keepalive)))
	padLen := keepalivePaddingLen(ssu2KeepalivePadMean, ssu2KeepalivePadStd, ssu2KeepaliveMinPad, ssu2KeepaliveMaxPad)
	var keepalivePayload [3 + ssu2KeepaliveMaxPad]byte
	keepalivePayload[0] = dataplanessu2.BlockPadding
	keepalivePayload[1] = byte(padLen >> 8)
	keepalivePayload[2] = byte(padLen)
	_ = m.sendSessionDataContext(m.currentContext(), session, keepalivePayload[:3+padLen], ssu2SessionDataOptions{
		reliable:            true,
		requestImmediateACK: true,
		nonBlocking:         true,
	})
}

// +checklocks:m.mu
func (m *SSU2Manager) removeSessionLocked(session *ssu2TransportSession) {
	changed := false
	removed := false
	if m.sessionsByID[session.receiveID] == session {
		delete(m.sessionsByID, session.receiveID)
		changed = true
	}
	if m.sessionsByPeer[session.peer] == session {
		delete(m.sessionsByPeer, session.peer)
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
		changed = true
		removed = true
	}
	if changed {
		m.publishSessionMapsLocked()
	}
	if removed {
		m.clearPeerRelayStateLocked(session.peer)
		if m.metrics != nil {
			m.metrics.IncTransportDisconnections()
			m.metrics.SetTransportSSU2Sessions(uint64(len(m.sessionsByPeer)))
		}
	}
}

func (s *ssu2TransportSession) touch(now time.Time) {
	s.lastActivityNano.Store(ssu2MonoNano(now))
}

func (s *ssu2TransportSession) idle(now time.Time, timeout time.Duration) bool {
	last := s.lastActivityNano.Load()
	return last == 0 || time.Duration(ssu2MonoNano(now)-last) >= timeout
}

// +checklocksexclude:s.pathMu
func (s *ssu2TransportSession) expirePath(now time.Time) {
	nowNano := ssu2MonoNano(now)
	s.pathMu.Lock()
	if s.candidate != nil && s.candidate.expiresNano <= nowNano {
		clear(s.candidate.challenge[:])
		s.candidate.remote = nil
		s.candidate = nil
	}
	s.pathMu.Unlock()
}

// +checklocksread:m.mu
func (m *SSU2Manager) sessionActiveLocked(session *ssu2TransportSession) bool {
	return m.runningLocked() && m.sessionsByID[session.receiveID] == session && m.sessionsByPeer[session.peer] == session
}

// +checklocksexclude:m.mu
func (m *SSU2Manager) sessionActive(session *ssu2TransportSession) bool {
	m.mu.RLock()
	active := m.sessionActiveLocked(session)
	m.mu.RUnlock()
	return active
}

// sessionLive reports whether the session is still installed for inbound
// traffic. Unlike sessionActive it does not require canonical sessionsByPeer
// ownership: a superseded session must keep sending ACKs and data so the
// peer's congestion window drains while the newer session takes over.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) sessionLive(session *ssu2TransportSession) bool {
	if rt := m.runtime.Load(); rt != nil {
		if !m.runtimeRunning(rt) {
			return false
		}
		if snap := m.sessionMaps.Load(); snap != nil {
			return snap.byID[session.receiveID] == session
		}
	}
	m.mu.RLock()
	live := m.runningLocked() && m.sessionsByID[session.receiveID] == session
	m.mu.RUnlock()
	return live
}

type ssu2AckSummary struct {
	largestPN       uint32
	firstPN         uint32
	latestPN        uint32
	firstSentAtNano int64
	sentAtNano      int64
	topPNs          [3]uint32
	topCount        uint8
	attempts        uint8
	hasAcked        bool
}

func insertTopAckedPN(top *[3]uint32, count *uint8, pn uint32) {
	n := int(*count)
	for i := range n {
		if top[i] == pn {
			return
		}
		if pn > top[i] {
			if n < len(top) {
				n++
			}
			for j := n - 1; j > i; j-- {
				top[j] = top[j-1]
			}
			top[i] = pn
			*count = uint8(n)
			return
		}
	}
	if n < len(top) {
		top[n] = pn
		*count = uint8(n + 1)
	}
}

func recordAckSummary(summary *ssu2AckSummary, slot *ssu2SentSlot, ackedPN uint32) {
	insertTopAckedPN(&summary.topPNs, &summary.topCount, ackedPN)
	if summary.hasAcked && ackedPN <= summary.largestPN {
		return
	}
	summary.largestPN = ackedPN
	summary.firstPN = slot.packetNumbers[0]
	summary.latestPN = slot.latestPacket()
	summary.firstSentAtNano = slot.firstSentAtNano
	summary.sentAtNano = slot.sentAtNano
	summary.attempts = slot.attempts
	summary.hasAcked = true
}

func slotHighestAckedPN(slot *ssu2SentSlot, ranges []dataplanessu2.ACKRange) (uint32, bool) {
	for i := int(slot.pnCount) - 1; i >= 0; i-- {
		pn := slot.packetNumbers[i]
		if acknowledgedBy(ranges, pn) {
			return pn, true
		}
	}
	return 0, false
}

// +checklocksexclude:s.sendMu
func (s *ssu2TransportSession) acknowledge(ranges []dataplanessu2.ACKRange, now time.Time) bool {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.pnTableCount == 0 {
		return false
	}
	const maxHashSpan = 4096
	var totalSpan uint64
	for _, acked := range ranges {
		if acked.Start > acked.End || acked.End < s.minInFlightPN || acked.Start > s.maxInFlightPN {
			continue
		}
		lo := max(acked.Start, s.minInFlightPN)
		hi := min(acked.End, s.maxInFlightPN)
		span := uint64(hi) - uint64(lo) + 1
		if totalSpan <= maxHashSpan {
			totalSpan += span
		}
	}
	if totalSpan == 0 {
		return false
	}
	var (
		sendCapacityChanged bool
		fastRetransmit      bool
		summary             ssu2AckSummary
	)
	sentCount := s.sentCountLocked()
	useHash := totalSpan <= uint64(sentCount)*2 && totalSpan <= maxHashSpan
	if useHash {
		sendCapacityChanged, fastRetransmit = s.acknowledgeByHashLocked(ranges, &summary)
	} else {
		sendCapacityChanged, fastRetransmit = s.acknowledgeByScanLocked(ranges, &summary)
	}
	wakeOnRTOClear := false
	if summary.hasAcked {
		s.ackEpoch++
		s.consecutiveRTOs = 0
		hadRTOGate := s.nextRTONano != 0
		s.nextRTONano = 0
		if s.pnTableCount == 0 {
			s.earliestDueNano = 0
		} else if hadRTOGate {
			wakeOnRTOClear = true
		}
		s.updateRTOFromAckSummaryLocked(summary, now)
	}
	if sendCapacityChanged {
		s.signalSendCapacityLocked()
	}
	return fastRetransmit || wakeOnRTOClear
}

func slotHasPN(slot *ssu2SentSlot, pn uint32) bool {
	for i := range int(slot.pnCount) {
		if slot.packetNumbers[i] == pn {
			return true
		}
	}
	return false
}

func updateSlotBounds(slot *ssu2SentSlot, exactMin, exactMax *uint32, havePN *bool) {
	for i := range int(slot.pnCount) {
		pn := slot.packetNumbers[i]
		if !*havePN {
			*exactMin = pn
			*exactMax = pn
			*havePN = true
		} else {
			*exactMin = min(*exactMin, pn)
			*exactMax = max(*exactMax, pn)
		}
	}
}

func recordSlotNACK(slot *ssu2SentSlot, summary *ssu2AckSummary) bool {
	if slot.flags&ssu2SentFlagFast != 0 || summary.topCount == 0 {
		return false
	}
	latest := slot.packetNumbers[slot.pnCount-1]
	var delta uint8
	for i := range int(summary.topCount) {
		if summary.topPNs[i] > latest {
			delta++
		} else {
			break
		}
	}
	if delta == 0 {
		return false
	}
	if slot.nacks+delta >= 3 {
		slot.nacks = 3
		slot.flags |= ssu2SentFlagFast
		return true
	}
	slot.nacks += delta
	return false
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) acknowledgeHashRangeLocked(r dataplanessu2.ACKRange, ranges []dataplanessu2.ACKRange, summary *ssu2AckSummary) bool {
	if r.Start > r.End || r.End < s.minInFlightPN || r.Start > s.maxInFlightPN {
		return false
	}
	lo := max(r.Start, s.minInFlightPN)
	hi := min(r.End, s.maxInFlightPN)
	changed := false
	for pn := lo; ; pn++ {
		if idx, ok := s.pnTableLookupLocked(pn); ok && s.isSentSlotInUseLocked(idx) {
			slot := &s.sentSlots[idx]
			if slotHasPN(slot, pn) {
				ackedPN := pn
				if bestPN, ok := slotHighestAckedPN(slot, ranges); ok {
					ackedPN = bestPN
				}
				recordAckSummary(summary, slot, ackedPN)
				if slot.windowBytes != 0 {
					s.creditAckedWindowLocked(slot)
				}
				s.releaseSentSlotLocked(idx)
				changed = true
			}
		}
		if pn == hi {
			break
		}
	}
	return changed
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) advanceMinInFlightPNLocked(ranges []dataplanessu2.ACKRange) {
	if s.pnTableCount == 0 {
		return
	}
	apply := func(r dataplanessu2.ACKRange) bool {
		if r.Start > s.minInFlightPN || r.End < s.minInFlightPN {
			return false
		}
		if r.End >= s.maxInFlightPN {
			s.minInFlightPN = s.maxInFlightPN
			return true
		}
		s.minInFlightPN = r.End + 1
		return false
	}
	if len(ranges) <= 1 || ranges[0].Start >= ranges[len(ranges)-1].Start {
		for i := len(ranges) - 1; i >= 0; i-- {
			if apply(ranges[i]) {
				return
			}
		}
		return
	}
	for _, r := range ranges {
		if apply(r) {
			return
		}
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) acknowledgeByHashLocked(ranges []dataplanessu2.ACKRange, summary *ssu2AckSummary) (bool, bool) {
	sendCapacityChanged := false
	for _, r := range ranges {
		if s.acknowledgeHashRangeLocked(r, ranges, summary) {
			sendCapacityChanged = true
		}
	}
	if !summary.hasAcked {
		return false, false
	}
	s.advanceMinInFlightPNLocked(ranges)
	fastRetransmit := false
	if s.pnTableCount > 0 && s.minInFlightPN < summary.largestPN {
		fastRetransmit = s.recomputeBoundsAndNACKLocked(summary)
	}
	return sendCapacityChanged, fastRetransmit
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) recomputeBoundsAndNACKLocked(summary *ssu2AckSummary) bool {
	var exactMin, exactMax uint32
	havePN := false
	fastRetransmit := false
	for w := range s.inUseMask {
		mask := s.inUseMask[w]
		base := w * 64
		for mask != 0 {
			bit := bits.TrailingZeros64(mask)
			mask &= mask - 1
			slot := &s.sentSlots[base+bit]
			if slot.pnCount == 0 {
				continue
			}
			updateSlotBounds(slot, &exactMin, &exactMax, &havePN)
			if recordSlotNACK(slot, summary) {
				fastRetransmit = true
			}
		}
	}
	if havePN {
		s.minInFlightPN = exactMin
		s.maxInFlightPN = exactMax
	}
	return fastRetransmit
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) acknowledgeByScanLocked(ranges []dataplanessu2.ACKRange, summary *ssu2AckSummary) (bool, bool) {
	var exactMin, exactMax uint32
	havePN := false
	sendCapacityChanged := false
	for w := range s.inUseMask {
		mask := s.inUseMask[w]
		base := w * 64
		for mask != 0 {
			bit := bits.TrailingZeros64(mask)
			mask &= mask - 1
			idx := base + bit
			slot := &s.sentSlots[idx]
			if slot.pnCount == 0 {
				continue
			}
			if ackedPN, ok := slotHighestAckedPN(slot, ranges); ok {
				recordAckSummary(summary, slot, ackedPN)
				if slot.windowBytes != 0 {
					s.creditAckedWindowLocked(slot)
				}
				s.releaseSentSlotLocked(idx)
				sendCapacityChanged = true
				continue
			}
			updateSlotBounds(slot, &exactMin, &exactMax, &havePN)
		}
	}
	if havePN {
		s.minInFlightPN = exactMin
		s.maxInFlightPN = exactMax
	}
	fastRetransmit := false
	if summary.hasAcked && havePN && exactMin < summary.largestPN {
		fastRetransmit = s.applySlotNACKsLocked(summary)
	}
	return sendCapacityChanged, fastRetransmit
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) applySlotNACKsLocked(summary *ssu2AckSummary) bool {
	fastRetransmit := false
	for w := range s.inUseMask {
		mask := s.inUseMask[w]
		base := w * 64
		for mask != 0 {
			bit := bits.TrailingZeros64(mask)
			mask &= mask - 1
			slot := &s.sentSlots[base+bit]
			if slot.pnCount == 0 {
				continue
			}
			if recordSlotNACK(slot, summary) {
				fastRetransmit = true
			}
		}
	}
	return fastRetransmit
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) shouldRequestImmediateACKLocked() bool {
	return s.sendWindowRemaining < s.sendWindowBytes/3 || s.sentCountLocked() >= s.maxTrackedPackets()/2
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) signalSendCapacityLocked() {
	if s.sendCapacityAvailable == nil {
		return
	}
	close(s.sendCapacityAvailable)
	s.sendCapacityAvailable = nil
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) releaseSendReservationLocked(slotIdx int, gen uint64, windowBytes int) {
	if slotIdx >= 0 {
		if slotIdx >= len(s.sentSlots) || !s.isSentSlotInUseLocked(slotIdx) || s.sentSlots[slotIdx].gen != gen {
			return
		}
		s.releaseSentSlotLocked(slotIdx)
	}
	if windowBytes != 0 {
		s.sendWindowRemaining = min(s.sendWindowBytes, s.sendWindowRemaining+windowBytes)
	}
	s.signalSendCapacityLocked()
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) baselineRTOLocked() time.Duration {
	if s.rtt <= 0 {
		if s.dedicatedFast {
			return 400 * time.Millisecond
		}
		return ssu2RetransmitInterval
	}
	if s.dedicatedFast {
		margin := max(4*s.rttDeviation, max(s.rtt/2, 25*time.Millisecond))
		return min(ssu2MaximumRTO, max(ssu2DedicatedMinRTO, s.rtt+margin))
	}
	return min(ssu2MaximumRTO, max(ssu2RetransmitInterval, s.rtt+4*s.rttDeviation))
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) updateRTOFromAckSummaryLocked(summary ssu2AckSummary, now time.Time) {
	if !summary.hasAcked {
		return
	}
	nowNano := ssu2MonoNano(now)
	if summary.attempts == 0 {
		if lifetime := time.Duration(nowNano - summary.firstSentAtNano); lifetime > 0 {
			s.recalculateRTOLocked(lifetime)
		} else if baseline := s.baselineRTOLocked(); s.rto > baseline {
			s.rto = baseline
		}
		return
	}
	// RFC 9002 sections 5.1 and 6.2.1: sample RTT at most once per ACK block,
	// strictly from the largest newly acknowledged packet number. Because SSU2
	// assigns a distinct packet number to each retransmission, matching either
	// the latest or initial packet number gives an unambiguous causal sample
	// without lost-ACK piggyback poisoning.
	if summary.largestPN == summary.latestPN && summary.sentAtNano > 0 {
		if sample := time.Duration(nowNano - summary.sentAtNano); sample > 0 {
			s.recalculateRTOLocked(sample)
		} else {
			s.rto = s.baselineRTOLocked()
		}
		return
	}
	if summary.largestPN == summary.firstPN && summary.firstSentAtNano > 0 {
		if sample := time.Duration(nowNano - summary.firstSentAtNano); sample > 0 {
			s.recalculateRTOLocked(sample)
		} else {
			s.rto = s.baselineRTOLocked()
		}
		return
	}
	if baseline := s.baselineRTOLocked(); s.rto > baseline {
		s.rto = baseline
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) creditAckedWindowLocked(sent *ssu2SentSlot) {
	bytesACKed := int(sent.windowBytes)
	if sent.attempts == 0 {
		// RFC 9002 section 7.3.2: packets sent before the latest congestion
		// event belong to the pre-loss flight and must not grow cwnd during
		// recovery; they still free their in-flight bytes below.
		if s.lastCongestionNano == 0 || sent.firstSentAtNano > s.lastCongestionNano {
			grow := s.sendWindowBytes < s.slowStartThreshold
			if !grow {
				s.cwndIncreaseAccum += bytesACKed
				if threshold := s.sendWindowBytes; threshold > 0 && s.cwndIncreaseAccum >= threshold {
					s.cwndIncreaseAccum -= threshold
					grow = true
				}
			}
			if grow {
				prevWindow := s.sendWindowBytes
				s.sendWindowBytes = min(s.maxSendWindow(), s.sendWindowBytes+bytesACKed)
				s.sendWindowRemaining += s.sendWindowBytes - prevWindow
			}
		}
		s.adjustMTULocked(int(sent.packetSize), true)
	}
	s.sendWindowRemaining = min(s.sendWindowBytes, s.sendWindowRemaining+bytesACKed)
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) recalculateRTOLocked(sample time.Duration) {
	if s.rtt <= 0 {
		s.rtt = sample
		s.rttDeviation = sample / 2
	} else {
		deviation := sample - s.rtt
		if deviation < 0 {
			deviation = -deviation
		}
		s.rttDeviation = (3*s.rttDeviation + deviation) / 4
		s.rtt = (7*s.rtt + sample) / 8
	}
	s.rto = s.baselineRTOLocked()
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) noteCongestionLocked(now time.Time, sent *ssu2SentSlot) {
	s.noteCongestionWithFastLocked(now, sent, sent.flags&ssu2SentFlagFast != 0)
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) noteCongestionWithFastLocked(now time.Time, sent *ssu2SentSlot, fast bool) {
	s.adjustMTULocked(int(sent.packetSize), false)
	mtu := max(int(s.mtu.Load()), ssu2MinimumNetworkMTU)
	s.packetsRetransmitted++
	s.cwndIncreaseAccum = 0
	prevWindow := s.sendWindowBytes
	remaining := s.sendWindowRemaining
	inFlight := max(prevWindow-remaining, 0)
	nowNano := ssu2MonoNano(now)
	if fast {
		cooldown := max(s.rtt, 25*time.Millisecond)
		if !s.dedicatedFast {
			cooldown = max(s.rtt, ssu2RetransmitInterval/4)
		}
		if s.lastCongestionNano == 0 || time.Duration(nowNano-s.lastCongestionNano) >= cooldown {
			s.lastCongestionNano = nowNano
			if s.dedicatedFast {
				s.slowStartThreshold = max((s.sendWindowBytes*7)/10, 8*mtu)
				s.sendWindowBytes = min(prevWindow, min(s.maxSendWindow(), s.slowStartThreshold))
			} else {
				s.slowStartThreshold = max(s.sendWindowBytes/2, 3*mtu)
				s.sendWindowBytes = min(prevWindow, min(s.maxSendWindow(), s.slowStartThreshold))
			}
			s.sendWindowRemaining = s.sendWindowBytes - inFlight
		}
	} else if s.lastCongestionNano == 0 || time.Duration(nowNano-s.lastCongestionNano) >= s.rto {
		s.lastCongestionNano = nowNano
		if s.consecutiveRTOs < 255 {
			s.consecutiveRTOs++
		}
		if s.dedicatedFast {
			s.slowStartThreshold = max((s.sendWindowBytes*7)/10, 8*mtu)
			s.sendWindowBytes = min(prevWindow, min(s.maxSendWindow(), max(s.sendWindowBytes/2, 8*mtu)))
			s.sendWindowRemaining = s.sendWindowBytes - inFlight
			s.rto = min(ssu2MaximumRTO, max(ssu2DedicatedMinRTO, 2*s.rto))
		} else {
			// RFC 9002 sections 7.2, 7.3.2, and 7.6.2: keep ssthresh and
			// single-loss cwnd >= 3*MTU so a 3-cell TunnelData Garlic burst
			// fits without stalling past the 500ms participating transit send
			// timeout, and only collapse cwnd to the 2*MTU minimum window once
			// consecutive RTOs expire with zero intervening ACKs (persistent
			// congestion). Leaving ssthresh >= 3*MTU lets slow start recover
			// from 2*MTU back to 3 cells on the first clean ACK.
			s.slowStartThreshold = max(s.sendWindowBytes/2, 3*mtu)
			if s.consecutiveRTOs <= 1 {
				s.sendWindowBytes = min(prevWindow, min(s.maxSendWindow(), s.slowStartThreshold))
			} else {
				s.sendWindowBytes = min(prevWindow, 2*mtu)
			}
			s.sendWindowRemaining = s.sendWindowBytes - inFlight
			s.rto = min(ssu2MaximumRTO, max(ssu2RetransmitInterval, 2*s.rto))
		}
	}
}

// +checklocks:s.sendMu
func (s *ssu2TransportSession) adjustMTULocked(packetSize int, success bool) {
	mtu := int(s.mtu.Load())
	if success {
		transmitted := s.packetsTransmitted.Load()
		wantLarge := transmitted != 0 && s.packetsRetransmitted*10 < transmitted
		if wantLarge && mtu < s.largeMTU && packetSize > mtu-2*ssu2MTUStep {
			s.mtu.Store(int32(min(mtu+ssu2MTUStep, s.largeMTU)))
		}
		return
	}
	if mtu > ssu2MinimumNetworkMTU && packetSize > mtu-4*ssu2MTUStep {
		s.mtu.Store(int32(max(mtu-ssu2MTUStep, ssu2MinimumNetworkMTU)))
	}
}

func acknowledgedBy(ranges []dataplanessu2.ACKRange, packet uint32) bool {
	for _, interval := range ranges {
		if packet >= interval.Start && packet <= interval.End {
			return true
		}
	}
	return false
}

func (m *SSU2Manager) expireExtensions(now time.Time) {
	type renewal struct {
		peer    foundation.Hash
		session *ssu2TransportSession
	}
	var renew []renewal
	var expiredTests []struct {
		nonce uint32
		state *ssu2PeerTestState
	}
	publishChanged := false
	nowNano := ssu2TimeNano(now)
	renewPendingUntilNano := ssu2TimeNano(now.Add(m.timeout))
	m.mu.Lock()
	for peer, lease := range m.relayGrants {
		if lease.expiresNano > nowNano {
			continue
		}
		if m.introducers[lease.tag] == peer {
			delete(m.introducers, lease.tag)
		}
		delete(m.relayGrants, peer)
	}
	for peer, lease := range m.advertisedRelays {
		if m.disableIntroducers || lease.expiresNano <= nowNano {
			delete(m.advertisedRelays, peer)
			delete(m.relayTagPending, peer)
			publishChanged = true
			continue
		}
		if !m.disableIntroducers && !lease.renewing && time.Duration(lease.expiresNano-nowNano) <= m.tokenLifetime/3 {
			if session := m.sessionsByPeer[peer]; session != nil {
				lease.renewing = true
				m.advertisedRelays[peer] = lease
				m.relayTagPending[peer] = renewPendingUntilNano
				renew = append(renew, renewal{peer: peer, session: session})
			}
		}
	}
	if publishChanged {
		m.relayRevision++
	}
	for key, lease := range m.newTokens {
		if lease.expiresNano <= nowNano {
			delete(m.newTokens, key)
		}
	}
	for nonce, state := range m.peerTests {
		if state.expiresNano <= nowNano {
			expiredTests = append(expiredTests, struct {
				nonce uint32
				state *ssu2PeerTestState
			}{nonce: nonce, state: state})
		}
	}
	m.mu.Unlock()
	if publishChanged {
		m.syncRelayTagPublication()
	}
	for _, item := range renew {
		if err := m.requestRelayTagNonBlockingOnSession(item.session); err != nil {
			m.mu.Lock()
			delete(m.relayTagPending, item.peer)
			if lease, ok := m.advertisedRelays[item.peer]; ok {
				lease.renewing = false
				m.advertisedRelays[item.peer] = lease
			}
			m.mu.Unlock()
		}
	}
	m.maintainIntroducers()
	for _, expired := range expiredTests {
		m.expirePeerTest(expired.nonce, expired.state)
	}
}

// forEachSSU2I2NPFragment frames one payload at a time into caller-owned
// storage. send must consume the view synchronously before returning. The last
// marker lets the transport request one ACK per I2NP burst, matching Java's
// sparse immediate-ACK policy without applying it to reliable control blocks.
func forEachSSU2I2NPFragment(scratch []byte, message foundation.I2NPMessage, maxPacket int, send func([]byte, bool) error) error {
	const minFragmentPacket = dataplanessu2.ShortHeaderLen + dataplanessu2.PacketTagLen + 3 + foundation.I2NPTransportHeaderLen + 1
	if maxPacket > dataplanessu2.MaxIPv4PacketLen || maxPacket < minFragmentPacket || len(scratch) < maxPacket {
		return ErrSSU2Session
	}
	maxFirst := maxPacket - dataplanessu2.ShortHeaderLen - dataplanessu2.PacketTagLen - 3 - foundation.I2NPTransportHeaderLen
	maxNext := maxPacket - dataplanessu2.ShortHeaderLen - dataplanessu2.PacketTagLen - 3 - 5
	if len(message.Payload) <= maxFirst {
		payload, err := marshalSSU2I2NPTo(scratch, message)
		if err != nil {
			return err
		}
		return send(payload, true)
	}
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	expiration, ok := foundation.I2NPEncodeTransportExpiration(message.Header.Expiration)
	if !ok {
		return foundation.I2NPErrPayloadTooLarge
	}
	firstDataLen := foundation.I2NPTransportHeaderLen + maxFirst
	first := scratch[:3+firstDataLen]
	first[0] = dataplanessu2.BlockFirstFragment
	binary.BigEndian.PutUint16(first[1:3], uint16(firstDataLen))
	first[3] = byte(message.Header.Type)
	binary.BigEndian.PutUint32(first[4:8], message.Header.ID)
	binary.BigEndian.PutUint32(first[8:12], expiration)
	copy(first[3+foundation.I2NPTransportHeaderLen:], message.Payload[:maxFirst])
	if err := send(first, false); err != nil {
		return err
	}
	for offset, number := maxFirst, uint8(1); offset < len(message.Payload); number++ {
		if number > 127 {
			return foundation.I2NPErrPayloadTooLarge
		}
		end := min(offset+maxNext, len(message.Payload))
		dataLen := 5 + end - offset
		follow := scratch[:3+dataLen]
		follow[0] = dataplanessu2.BlockFollowOnFragment
		binary.BigEndian.PutUint16(follow[1:3], uint16(dataLen))
		follow[3] = number << 1
		if end == len(message.Payload) {
			follow[3] |= 1
		}
		binary.BigEndian.PutUint32(follow[4:8], message.Header.ID)
		copy(follow[8:], message.Payload[offset:end])
		if err := send(follow, end == len(message.Payload)); err != nil {
			return err
		}
		offset = end
	}
	return nil
}

func marshalSSU2I2NPTo(dst []byte, message foundation.I2NPMessage) ([]byte, error) {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	expiration, ok := foundation.I2NPEncodeTransportExpiration(message.Header.Expiration)
	if !ok {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	dataLen := foundation.I2NPTransportHeaderLen + len(message.Payload)
	frameLen := 3 + dataLen
	if len(dst) < frameLen {
		return nil, io.ErrShortBuffer
	}
	payload := dst[:frameLen]
	payload[0] = dataplanessu2.BlockI2NP
	binary.BigEndian.PutUint16(payload[1:3], uint16(dataLen))
	payload[3] = byte(message.Header.Type)
	binary.BigEndian.PutUint32(payload[4:8], message.Header.ID)
	binary.BigEndian.PutUint32(payload[8:12], expiration)
	copy(payload[3+foundation.I2NPTransportHeaderLen:], message.Payload)
	return payload, nil
}

func decodeSSU2I2NP(data []byte) (foundation.I2NPMessage, error) {
	header, err := foundation.I2NPParseTransportHeader(data)
	if err != nil {
		return foundation.I2NPMessage{}, err
	}
	// data aliases the authenticated receive batch. Dispatch completes before
	// that batch is returned to the socket, so this is a synchronous borrowed
	// payload view, not an ownership transfer.
	return foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: header.Type, ID: header.ID, Expiration: header.Expiration},
		Payload: data[foundation.I2NPTransportHeaderLen:],
	}, nil
}

// +checklocksread:s.lifetimeMu
// +checklocksexclude:s.fragmentMu
func (s *ssu2TransportSession) addFragment(kind uint8, data []byte, now time.Time) (foundation.I2NPMessage, bool, error) {
	s.fragmentMu.Lock()
	defer s.fragmentMu.Unlock()

	var id uint32
	var assembly *ssu2FragmentAssembly
	switch kind {
	case dataplanessu2.BlockFirstFragment:
		header, err := foundation.I2NPParseTransportHeader(data)
		if err != nil || len(data) == foundation.I2NPTransportHeaderLen {
			return foundation.I2NPMessage{}, false, ErrSSU2Peer
		}
		id = header.ID
		assembly = s.fragments[id]
		if assembly == nil {
			if len(s.fragments) >= ssu2MaxFragmentedMessages {
				return foundation.I2NPMessage{}, false, ErrSSU2Session
			}
			assembly = &ssu2FragmentAssembly{header: header, following: make(map[uint8][]byte), createdNano: ssu2MonoNano(now)}
			s.fragments[id] = assembly
		} else if assembly.first != nil && (assembly.header != header || !bytes.Equal(assembly.first, data[foundation.I2NPTransportHeaderLen:])) {
			s.dropFragmentLocked(id, assembly)
			return foundation.I2NPMessage{}, false, ErrSSU2Peer
		}
		if assembly.first == nil {
			if err = s.chargeFragmentLocked(id, assembly, len(data)-foundation.I2NPTransportHeaderLen); err != nil {
				return foundation.I2NPMessage{}, false, err
			}
			assembly.first = append([]byte(nil), data[foundation.I2NPTransportHeaderLen:]...)
			assembly.header = header
		}
	case dataplanessu2.BlockFollowOnFragment:
		if len(data) <= 5 {
			return foundation.I2NPMessage{}, false, ErrSSU2Peer
		}
		number := data[0] >> 1
		if number == 0 {
			return foundation.I2NPMessage{}, false, ErrSSU2Peer
		}
		id = binary.BigEndian.Uint32(data[1:5])
		assembly = s.fragments[id]
		if assembly == nil {
			if len(s.fragments) >= ssu2MaxFragmentedMessages {
				return foundation.I2NPMessage{}, false, ErrSSU2Session
			}
			assembly = &ssu2FragmentAssembly{following: make(map[uint8][]byte), createdNano: ssu2MonoNano(now)}
			s.fragments[id] = assembly
		}
		if existing := assembly.following[number]; existing != nil {
			if !bytes.Equal(existing, data[5:]) {
				s.dropFragmentLocked(id, assembly)
				return foundation.I2NPMessage{}, false, ErrSSU2Peer
			}
		} else {
			if err := s.chargeFragmentLocked(id, assembly, len(data)-5); err != nil {
				return foundation.I2NPMessage{}, false, err
			}
			assembly.following[number] = append([]byte(nil), data[5:]...)
		}
		if data[0]&1 != 0 {
			if assembly.last != 0 && assembly.last != number {
				s.dropFragmentLocked(id, assembly)
				return foundation.I2NPMessage{}, false, ErrSSU2Peer
			}
			assembly.last = number
		}
	default:
		return foundation.I2NPMessage{}, false, ErrSSU2Peer
	}
	if assembly.first == nil || assembly.last == 0 || len(assembly.following) < int(assembly.last) {
		return foundation.I2NPMessage{}, false, nil
	}
	totalLen := len(assembly.first)
	for number := uint8(1); number <= assembly.last; number++ {
		part := assembly.following[number]
		if part == nil {
			return foundation.I2NPMessage{}, false, nil
		}
		totalLen += len(part)
	}
	if totalLen != assembly.size {
		s.dropFragmentLocked(id, assembly)
		return foundation.I2NPMessage{}, false, ErrSSU2Peer
	}
	payload := make([]byte, 0, totalLen)
	payload = append(payload, assembly.first...)
	for number := uint8(1); number <= assembly.last; number++ {
		payload = append(payload, assembly.following[number]...)
	}
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: assembly.header.Type, ID: assembly.header.ID, Expiration: assembly.header.Expiration},
		Payload: payload,
	}
	s.dropFragmentLocked(id, assembly)
	return message, true, nil
}

// chargeFragmentLocked accounts n more bytes to assembly. A message larger
// than the I2NP maximum is a peer error; exceeding the session or global
// reassembly budget refuses the message. Either way the assembly is dropped,
// because a message missing a fragment can never complete.
//
// +checklocks:s.fragmentMu
func (s *ssu2TransportSession) chargeFragmentLocked(id uint32, assembly *ssu2FragmentAssembly, n int) error {
	if assembly.size+n > foundation.I2NPI2PDMaxPayload {
		s.dropFragmentLocked(id, assembly)
		return ErrSSU2Peer
	}
	if s.fragmentBytes+n > ssu2MaxFragmentBytesPerSession {
		s.dropFragmentLocked(id, assembly)
		return ErrSSU2Session
	}
	if s.fragmentPool != nil && s.fragmentPool.Add(int64(n)) > ssu2MaxFragmentBytes {
		s.fragmentPool.Add(-int64(n))
		s.dropFragmentLocked(id, assembly)
		return ErrSSU2Session
	}
	s.fragmentBytes += n
	assembly.size += n
	return nil
}

// +checklocks:s.fragmentMu
func (s *ssu2TransportSession) dropFragmentLocked(id uint32, assembly *ssu2FragmentAssembly) {
	if s.fragments[id] == assembly {
		delete(s.fragments, id)
	}
	clear(assembly.first)
	assembly.first = nil
	for _, data := range assembly.following {
		clear(data)
	}
	clear(assembly.following)
	s.releaseFragmentBytesLocked(assembly.size)
	assembly.size = 0
}

// +checklocks:s.fragmentMu
func (s *ssu2TransportSession) releaseFragmentBytesLocked(n int) {
	s.fragmentBytes -= n
	if s.fragmentPool != nil {
		s.fragmentPool.Add(-int64(n))
	}
}

// expireFragments drops messages first seen ssu2FragmentLifetime ago. The
// lifetime is not extended by later fragments, so a peer cannot pin an
// incomplete message by resending pieces of it.
func (s *ssu2TransportSession) expireFragments(now time.Time) {
	nowNano := ssu2MonoNano(now)
	s.fragmentMu.Lock()
	defer s.fragmentMu.Unlock()
	for id, assembly := range s.fragments {
		if time.Duration(nowNano-assembly.createdNano) >= ssu2FragmentLifetime {
			s.dropFragmentLocked(id, assembly)
		}
	}
}
