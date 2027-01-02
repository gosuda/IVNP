package router

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

type vquicTrackMode uint8

var (
	_ PeerAdmissionUpdater = (*VQUICManager)(nil)
	_ PeerDisconnector     = (*VQUICManager)(nil)
)

const (
	vquicTrackNone vquicTrackMode = iota
	vquicTrackReliable
	vquicTrackReliableProbe
	vquicTrackUnreliable
)

// vquicInFlightEntry is a 40-byte value-stored entry (ptrSpan = 8B) held in
// vquicSession's sorted circular inFlight deque. RTO is derived on demand from
// nextSendNano - sentAtNano.
type vquicInFlightEntry struct {
	payloadLease *pool.Lease
	pn           uint64
	sentAtNano   int64
	nextSendNano int64
	payloadLen   uint16
	wireLen      uint16
	retransmits  uint8
	acked        bool
	unreliable   bool
}

func (e *vquicInFlightEntry) release() {
	if e != nil && e.payloadLease != nil {
		e.payloadLease.ReleaseSensitive()
		e.payloadLease = nil
	}
}

type vquicPendingFrame struct {
	lease     *pool.Lease
	n         int
	singleton bool
}

func (f *vquicPendingFrame) release() {
	if f.lease != nil {
		f.lease.ReleaseSensitive()
		f.lease = nil
	}
}

type vquicChunkRange struct {
	start int
	end   int
}

type vquicReassemblyEntry struct {
	lease         *pool.Lease
	buf           []byte
	ranges        []vquicChunkRange
	rangesBuf     [4]vquicChunkRange
	createdAtNano int64
	totalLen      int
	received      int
}

func (e *vquicReassemblyEntry) release() {
	if e == nil {
		return
	}
	if e.lease != nil {
		e.lease.ReleaseSensitive()
		e.lease = nil
	}
	e.buf = nil
}

type vquicSession struct {
	// +checklocks:mu
	sendCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	recvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	prevRecvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	nextRecvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	ackRanges []dataplanevquic.ACKRange
	// Value-stored sorted circular deque (power-of-two capacity) ordered strictly by pn.
	// +checklocks:mu
	inFlight []vquicInFlightEntry
	// Multi-frame coalescing send queues (priority control/probe ahead of bulk,
	// with best-effort unreliable datagrams strictly separated into own packets).
	// +checklocks:mu
	priorityFrames []vquicPendingFrame
	// +checklocks:mu
	pendingFrames []vquicPendingFrame
	// +checklocks:mu
	unreliableFrames []vquicPendingFrame
	// +checklocks:mu
	earlyInbound [][]byte
	// +checklocks:mu
	spaceWait chan struct{}
	// +checklocks:mu
	reassembly map[uint32]*vquicReassemblyEntry
	// +checklocks:mu
	freeReassembly []*vquicReassemblyEntry
	// +checklocks:mu
	remote netip.AddrPort
	// +checklocks:mu
	candidateRemote netip.AddrPort
	zeroCIDRemote   netip.AddrPort // immutable remote key when zeroLocalCID is true
	socketRemote    netip.AddrPort // immutable normalized remote when socketGen != 0
	// +checklocks:mu
	candidateToken [8]byte
	// +checklocks:mu
	candidateExpiresNano int64
	// +checklocks:mu
	candidateNextChallengeNano int64
	// +checklocks:mu
	candidateRecvBytes uint64
	// +checklocks:mu
	candidateSentBytes uint64
	// +checklocks:mu
	candidateRetries uint8

	// nextWorkNano is a lock-free lower bound on the next maintenance timestamp
	// (min of delayed ACK, earliest PTO, reassembly expiry, keepalive, idle).
	nextWorkNano atomic.Int64

	// +checklocks:mu
	largestRecvAtNano int64
	// +checklocks:mu
	lastRxNano int64
	// +checklocks:mu
	ackPendingSinceNano int64
	// +checklocks:mu
	lastActivityNano int64
	// +checklocks:mu
	lastAppActivityNano int64
	createdAtNano       int64
	thresholds          veilRotationThresholds
	// +checklocks:mu
	nextRotateRetryNano int64
	// +checklocks:mu
	totalBytes uint64
	// +checklocks:mu
	draining bool
	// +checklocks:mu
	minDrainNano int64
	// +checklocks:mu
	drainDeadlineNano int64
	// +checklocks:mu
	nextKeepaliveNano int64
	// +checklocks:mu
	natKeepalive    time.Duration
	keepaliveJitter keepaliveJitterState
	// +checklocks:mu
	lastLossReductionNano int64
	// +checklocks:mu
	earliestPTONano int64
	// +checklocks:mu
	nextPaceNano int64

	// +checklocks:mu
	nextSendPN uint64
	// +checklocks:mu
	sendBytesPhase uint64
	// +checklocks:mu
	keyPhaseFirstPN uint64
	// +checklocks:mu
	replayFloorPN uint64
	// +checklocks:mu
	keyPhaseTarget uint64
	// +checklocks:mu
	largestRecvPN uint64
	// +checklocks:mu
	largestAckedPN uint64
	// +checklocks:mu
	srtt time.Duration
	// +checklocks:mu
	rttvar time.Duration
	// +checklocks:mu
	minRTT time.Duration
	// +checklocks:mu
	inFlightHead int
	// +checklocks:mu
	inFlightLen int
	// +checklocks:mu
	inFlightActive int
	// +checklocks:mu
	unackedRecvWireBytes uint64
	// +checklocks:mu
	unackedRecvCount int
	// Congestion control & loss recovery.
	// +checklocks:mu
	cwnd int
	// +checklocks:mu
	ssthresh int
	// +checklocks:mu
	bytesInFlight int
	// +checklocks:mu
	cubic vquicCubicState
	// +checklocks:mu
	priorityHead int
	// +checklocks:mu
	priorityBytes int
	// +checklocks:mu
	pendingHead int
	// +checklocks:mu
	pendingBytes int
	// +checklocks:mu
	unreliableHead int
	// +checklocks:mu
	unreliableBytes int
	// +checklocks:mu
	unreliableUnackedPTOs uint8
	// +checklocks:mu
	livenessProbeActive bool
	// +checklocks:mu
	shaper veil.TrafficShaper
	// +checklocks:mu
	reassemblyBytes int
	mu              sync.Mutex
	// +checklocks:mu
	nextMsgID                  uint32
	peer                       foundation.Hash
	localCID                   [dataplanevquic.ConnIDLen]byte
	peerCID                    [dataplanevquic.ConnIDLen]byte
	socketGen                  uint64 // immutable connected-UDP socket epoch (0 for listening sockets)
	admitGen                   uint64
	resetGen                   uint64
	sentClientRISHA256         [32]byte
	sentClientRIIdentityDigest [32]byte
	sentClientRIPublishedUnix  int64
	serverStaticPub            [32]byte
	negotiatedGroup            uint16
	inbound                    bool
	zeroLocalCID               bool
	zeroPeerCID                bool
	peerSupportsNATControl     bool
	peerSupportsPeerTestHelper bool
	datagramCapable            bool
	padSmallPackets            bool
	maxUnreliableBytesVal      int
	maxUnreliableFramesVal     int
	maxCWNDVal                 int
	maxInFlightVal             int
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	hasRecvPN bool
	// +checklocks:mu
	ackPending bool
	// +checklocks:mu
	hasAckedPN      bool
	hasEarlyInbound atomic.Bool
	paceWakeNow     atomic.Bool
	// +checklocks:mu
	hasRTT bool
	// +checklocks:mu
	txQueued bool
	// +checklocks:mu
	txPlainBuf [vquicMaxUnreliableDatagram + 64]byte
}

func (s *vquicSession) zeroCIDKey() vquicZeroCIDKey {
	return vquicZeroCIDKey{remote: s.zeroCIDRemote, socketGen: s.socketGen}
}

func (s *vquicSession) localCIDLen() int {
	if s.zeroLocalCID {
		return 0
	}
	return dataplanevquic.ConnIDLen
}

func (s *vquicSession) peerCIDSlice() []byte {
	if s.zeroPeerCID {
		return nil
	}
	return s.peerCID[:]
}

func (s *vquicSession) maxUnreliableBytes() int {
	if s.maxUnreliableBytesVal > 0 {
		return s.maxUnreliableBytesVal
	}
	return vquicMaxUnreliableBytes
}

func (s *vquicSession) maxUnreliableFrames() int {
	if s.maxUnreliableFramesVal > 0 {
		return s.maxUnreliableFramesVal
	}
	return vquicMaxUnreliableFrames
}

func (s *vquicSession) maxCWNDLimit() int {
	if s.maxCWNDVal > 0 {
		return s.maxCWNDVal
	}
	return vquicMaxCWND
}

func (s *vquicSession) maxInFlightCap() int {
	if s.maxInFlightVal > 0 {
		return s.maxInFlightVal
	}
	return vquicInFlightMaxCap
}

func (s *vquicSession) wanPacingMinRTT() time.Duration {
	if s.padSmallPackets {
		return vquicShapedPacingMinRTT
	}
	return vquicUnshapedPacingMinRTT
}

func (s *vquicSession) effectiveWireMSS() int {
	if s.padSmallPackets {
		return vquicShapedBulkWireTarget
	}
	return vquicTargetPayload + 1 + len(s.peerCIDSlice()) + 2 + dataplanevquic.AEADTagLen
}

// +checklocks:s.mu
func (s *vquicSession) isWANPacingActiveLocked() bool {
	return s.hasRTT && s.srtt >= s.wanPacingMinRTT() && s.cwnd > 0
}

// +checklocks:s.mu
func (s *vquicSession) wanPaceDeltaNanoLocked(wireLen int) int64 {
	// RFC 9002 §7.7 pacing gain: 2x in slow start, 1.25x in congestion avoidance.
	effectiveCWND := max(s.cwnd, vquicMinCWND)
	if s.cwnd < s.ssthresh {
		effectiveCWND *= 2
	} else {
		effectiveCWND = (effectiveCWND * 5) / 4
	}
	paceDelta := (int64(wireLen) * int64(s.srtt)) / int64(max(effectiveCWND, 1))
	return max(paceDelta, 1)
}

// +checklocks:s.mu
func (s *vquicSession) wanBurstAllowanceNanoLocked() int64 {
	mtuPaceDelta := s.wanPaceDeltaNanoLocked(s.effectiveWireMSS())
	return min(max(vquicShapedMaxBurstPackets*mtuPaceDelta, int64(vquicPacingMinBurstAllowance)), int64(vquicPacingMaxBurstAllowance))
}

// +checklocks:s.mu
func (s *vquicSession) isWANPacingStalledLocked(nowNano int64) (bool, int64) {
	if !s.isWANPacingActiveLocked() {
		return false, 0
	}
	burst := s.wanBurstAllowanceNanoLocked()
	if burst > 0 && s.nextPaceNano >= nowNano+burst {
		return true, burst
	}
	return false, burst
}

func nextVQUICKeyPhaseTarget() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	span := uint64(vquicKeyPhaseMaxBytes - vquicKeyPhaseMinBytes)
	return vquicKeyPhaseMinBytes + (binary.LittleEndian.Uint64(b[:]) % span)
}

// +checklocks:s.mu
func (s *vquicSession) notifySpaceLocked() {
	if s.spaceWait != nil {
		close(s.spaceWait)
		s.spaceWait = nil
	}
}

// +checklocks:s.mu
func (s *vquicSession) spaceWaitChLocked() <-chan struct{} {
	if s.spaceWait == nil {
		s.spaceWait = make(chan struct{})
	}
	return s.spaceWait
}

// +checklocks:s.mu
func (s *vquicSession) oldestUnackedPNLocked() uint64 {
	if s.inFlightLen == 0 {
		return s.nextSendPN
	}
	return s.inFlight[s.inFlightHead].pn
}

// +checklocks:s.mu
func (s *vquicSession) advanceInFlightHeadLocked() {
	if s.inFlightLen == 0 {
		return
	}
	mask := len(s.inFlight) - 1
	for s.inFlightLen > 0 {
		e := &s.inFlight[s.inFlightHead]
		if !e.acked {
			return
		}
		if e.payloadLease != nil {
			e.payloadLease.ReleaseSensitive()
		}
		*e = vquicInFlightEntry{}
		s.inFlightHead = (s.inFlightHead + 1) & mask
		s.inFlightLen--
	}
	s.inFlightHead = 0
}

// +checklocks:s.mu
func (s *vquicSession) compactInFlightLocked() {
	if s.inFlightLen == 0 || s.inFlightActive == s.inFlightLen {
		return
	}
	mask := len(s.inFlight) - 1
	writeIdx := s.inFlightHead
	for k := range s.inFlightLen {
		r := (s.inFlightHead + k) & mask
		e := &s.inFlight[r]
		if !e.acked {
			if writeIdx != r {
				s.inFlight[writeIdx] = *e
				*e = vquicInFlightEntry{}
			}
			writeIdx = (writeIdx + 1) & mask
		} else {
			if e.payloadLease != nil {
				e.payloadLease.ReleaseSensitive()
			}
			*e = vquicInFlightEntry{}
		}
	}
	s.inFlightLen = s.inFlightActive
	if s.inFlightLen == 0 {
		s.inFlightHead = 0
	}
}

// +checklocks:s.mu
func (s *vquicSession) pushInFlightLocked(entry vquicInFlightEntry) bool {
	s.advanceInFlightHeadLocked()
	if len(s.inFlight) == 0 {
		s.inFlight = make([]vquicInFlightEntry, vquicInFlightInitialCap)
		s.inFlightHead = 0
		s.inFlightLen = 0
		s.inFlightActive = 0
	}
	if s.inFlightLen == len(s.inFlight) {
		if s.inFlightActive < s.inFlightLen {
			s.compactInFlightLocked()
		}
		if s.inFlightLen == len(s.inFlight) {
			maxCap := s.maxInFlightCap()
			if len(s.inFlight) >= maxCap {
				return false
			}
			newCap := min(len(s.inFlight)*2, maxCap)
			next := make([]vquicInFlightEntry, newCap)
			mask := len(s.inFlight) - 1
			w := 0
			for k := range s.inFlightLen {
				e := s.inFlight[(s.inFlightHead+k)&mask]
				if !e.acked {
					next[w] = e
					w++
				}
			}
			clear(s.inFlight)
			s.inFlight = next
			s.inFlightHead = 0
			s.inFlightLen = w
			s.inFlightActive = w
		}
	}
	mask := len(s.inFlight) - 1
	tail := (s.inFlightHead + s.inFlightLen) & mask
	s.inFlight[tail] = entry
	s.inFlightLen++
	s.inFlightActive++
	if s.earliestPTONano == 0 || entry.nextSendNano < s.earliestPTONano {
		s.earliestPTONano = entry.nextSendNano
	}
	return true
}

// +checklocks:s.mu
func (s *vquicSession) inFlightLowerBoundLocked(targetPN uint64) int {
	if s.inFlightLen == 0 || targetPN <= s.inFlight[s.inFlightHead].pn {
		return 0
	}
	lo, hi := 0, s.inFlightLen
	mask := len(s.inFlight) - 1
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if s.inFlight[(s.inFlightHead+mid)&mask].pn < targetPN {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// +checklocks:s.mu
func (s *vquicSession) hasPendingTXLocked() bool {
	return s.priorityHead < len(s.priorityFrames) ||
		s.pendingHead < len(s.pendingFrames) ||
		s.unreliableHead < len(s.unreliableFrames)
}

// +checklocks:s.mu
func (s *vquicSession) clearACKPendingLocked() {
	s.ackPending = false
	s.unackedRecvCount = 0
	s.unackedRecvWireBytes = 0
}

// +checklocks:s.mu
func (s *vquicSession) canFlushTXNowLocked(nowNano int64) bool {
	if s.closed || s.sendCipher == nil || !s.hasPendingTXLocked() {
		return false
	}
	if s.inFlightActive >= s.maxInFlightCap() {
		return false
	}
	if s.bytesInFlight >= s.cwnd && s.bytesInFlight > 0 {
		return false
	}
	if s.priorityHead < len(s.priorityFrames) {
		return true
	}
	if stalled, _ := s.isWANPacingStalledLocked(nowNano); stalled {
		return false
	}
	return true
}

// +checklocks:s.mu
func (s *vquicSession) popSingleFrameForDirectSealLocked(isPriority, allowBulk bool, targetPayload int) (*pool.Lease, int, bool) {
	canCoalesce := func(first, next *vquicPendingFrame) bool {
		return !(first.singleton && next.singleton) && first.n+next.n <= targetPayload
	}
	if isPriority {
		f := &s.priorityFrames[s.priorityHead]
		if f.lease == nil || f.n <= 0 {
			return nil, 0, false
		}
		if s.priorityHead+1 < len(s.priorityFrames) {
			if canCoalesce(f, &s.priorityFrames[s.priorityHead+1]) {
				return nil, 0, false
			}
		} else if allowBulk && s.pendingHead < len(s.pendingFrames) {
			if canCoalesce(f, &s.pendingFrames[s.pendingHead]) {
				return nil, 0, false
			}
		}
		lease, n := f.lease, f.n
		s.priorityBytes -= n
		s.priorityFrames[s.priorityHead] = vquicPendingFrame{}
		s.priorityHead++
		return lease, n, true
	}
	f := &s.pendingFrames[s.pendingHead]
	if f.lease == nil || f.n <= 0 {
		return nil, 0, false
	}
	if s.pendingHead+1 < len(s.pendingFrames) {
		if canCoalesce(f, &s.pendingFrames[s.pendingHead+1]) {
			return nil, 0, false
		}
	}
	lease, n := f.lease, f.n
	s.pendingBytes -= n
	s.pendingFrames[s.pendingHead] = vquicPendingFrame{}
	s.pendingHead++
	return lease, n, true
}

// +checklocks:s.mu
func (s *vquicSession) popSingleUnreliableForDirectSealLocked(targetPayload int) (*pool.Lease, int, bool) {
	if s.unreliableHead >= len(s.unreliableFrames) {
		return nil, 0, false
	}
	f := &s.unreliableFrames[s.unreliableHead]
	if f.lease == nil || f.n <= 0 {
		return nil, 0, false
	}
	if s.unreliableHead+1 < len(s.unreliableFrames) {
		if f.n+s.unreliableFrames[s.unreliableHead+1].n <= targetPayload {
			return nil, 0, false
		}
	}
	lease, n := f.lease, f.n
	s.unreliableBytes -= n
	s.unreliableFrames[s.unreliableHead] = vquicPendingFrame{}
	s.unreliableHead++
	return lease, n, true
}

// +checklocks:s.mu
func (s *vquicSession) nextPendingFrameLenLocked(isPriority, isUnreliable bool) int {
	if isPriority {
		return s.priorityFrames[s.priorityHead].n
	}
	if isUnreliable {
		return s.unreliableFrames[s.unreliableHead].n
	}
	return s.pendingFrames[s.pendingHead].n
}

// +checklocks:s.mu
func (s *vquicSession) bulkQueueLimitsLocked() (maxBytes, maxFrames int) {
	maxBytes = min(max(s.cwnd*2, 128<<10), 2<<20)
	maxBytes = min(maxBytes, vquicMaxPendingBytes)
	maxFrames = min(max(maxBytes/vquicTargetPayload, 64), 512)
	maxFrames = min(maxFrames, vquicMaxPendingFrames)
	return maxBytes, maxFrames
}

// +checklocks:s.mu
func (s *vquicSession) effectiveKeepaliveLocked(defaultKeepalive time.Duration) time.Duration {
	if s.natKeepalive > 0 && (defaultKeepalive == 0 || s.natKeepalive < defaultKeepalive) {
		return s.natKeepalive
	}
	return defaultKeepalive
}

// +checklocks:s.mu
func (s *vquicSession) recomputeNextWorkNanoLocked(idleTimeout, keepalive time.Duration) {
	if s.closed {
		s.nextWorkNano.Store(math.MaxInt64)
		return
	}
	next := int64(math.MaxInt64)
	if s.ackPending && len(s.ackRanges) > 0 {
		due := s.ackPendingSinceNano + int64(vquicDelayedACKTimeout)
		next = min(next, due)
	}
	if s.inFlightActive > 0 && s.earliestPTONano > 0 {
		next = min(next, s.earliestPTONano)
	}
	cwndOpen := s.bytesInFlight < s.cwnd || s.bytesInFlight == 0
	maxInFlight := s.maxInFlightCap()
	if !s.txQueued {
		hasBulkOrUnreliable := s.pendingHead < len(s.pendingFrames) || s.unreliableHead < len(s.unreliableFrames)
		if s.priorityHead < len(s.priorityFrames) && s.inFlightActive < maxInFlight && cwndOpen {
			next = 0
		} else if hasBulkOrUnreliable && s.inFlightActive < maxInFlight && cwndOpen {
			if s.nextPaceNano > 0 {
				next = min(next, s.nextPaceNano)
			} else {
				next = 0
			}
		}
	}
	if len(s.earlyInbound) > 0 {
		next = 0
	}
	if len(s.reassembly) > 0 {
		for _, entry := range s.reassembly {
			due := entry.createdAtNano + int64(vquicReassemblyTTL)
			next = min(next, due)
		}
	}
	if keepalive > 0 && s.nextKeepaliveNano > 0 {
		next = min(next, s.nextKeepaliveNano)
	}
	if s.candidateRemote.IsValid() {
		if s.candidateNextChallengeNano > 0 {
			next = min(next, s.candidateNextChallengeNano)
		} else if s.candidateExpiresNano > 0 {
			next = min(next, s.candidateExpiresNano)
		}
	}
	next = min(next, s.nextRotationOrDrainWorkNanoLocked())
	if idleTimeout > 0 && s.lastActivityNano > 0 {
		due := s.lastActivityNano + int64(idleTimeout)
		next = min(next, due)
	}
	s.nextWorkNano.Store(next)
}

// +checklocks:s.mu
func (s *vquicSession) nextRotationOrDrainWorkNanoLocked() int64 {
	next := int64(math.MaxInt64)
	if s.draining {
		if s.drainDeadlineNano > 0 {
			next = min(next, s.drainDeadlineNano)
		}
		if s.inFlightActive == 0 && !s.hasPendingTXLocked() && len(s.reassembly) == 0 && s.minDrainNano > 0 {
			quietDue := max(s.minDrainNano, s.lastRxNano+int64(vquicDrainRxQuietWindow))
			next = min(next, quietDue)
		}
		return next
	}
	if s.thresholds.idleRotateAfter > 0 && s.lastAppActivityNano > 0 {
		idleDue := max(
			s.lastAppActivityNano+int64(s.thresholds.idleRotateAfter),
			s.createdAtNano+int64(s.thresholds.minIdleAge),
		)
		next = min(next, idleDue)
	}
	hasActiveThreshold := s.thresholds.activeMaxAge > 0 || s.thresholds.activeMaxBytes > 0
	if s.inbound || s.socketGen == 0 || !hasActiveThreshold {
		return next
	}
	if s.thresholds.activeMaxBytes > 0 && s.totalBytes >= s.thresholds.activeMaxBytes {
		if s.nextRotateRetryNano > 0 {
			return min(next, s.nextRotateRetryNano)
		}
		return 0
	}
	if s.thresholds.activeMaxAge > 0 {
		ageDue := max(s.createdAtNano+int64(s.thresholds.activeMaxAge), s.nextRotateRetryNano)
		next = min(next, ageDue)
	}
	return next
}

// +checklocks:s.mu
func (s *vquicSession) currentPTOLocked() time.Duration {
	if !s.hasRTT {
		return vquicDataInitialRTO
	}
	pto := s.srtt + max(4*s.rttvar, vquicMaintenanceTick) + vquicMaxAckDelay
	return min(max(pto, vquicDataMinPTO), vquicDataMaxRTO)
}

// +checklocks:s.mu
func (s *vquicSession) updateRTTLocked(sample time.Duration, ackDelay time.Duration) {
	if sample <= 0 {
		sample = time.Millisecond
	}
	if ackDelay < 0 {
		ackDelay = 0
	} else if ackDelay > vquicMaxAckDelay {
		ackDelay = vquicMaxAckDelay
	}
	if !s.hasRTT {
		s.minRTT = sample
		s.srtt = sample
		s.rttvar = sample / 2
		s.hasRTT = true
		return
	}
	if sample < s.minRTT {
		s.minRTT = sample
	}
	adjusted := sample
	if sample > s.minRTT && sample-s.minRTT > ackDelay {
		adjusted = sample - ackDelay
	}
	diff := s.srtt - adjusted
	if diff < 0 {
		diff = -diff
	}
	s.rttvar = (3*s.rttvar + diff) / 4
	s.srtt = (7*s.srtt + adjusted) / 8
}

// +checklocks:s.mu
func (s *vquicSession) recordRecvPNLocked(pn uint64, nowNano int64) (duplicate bool, isNewLargest bool, outOfOrder bool) {
	if !s.hasRecvPN {
		s.hasRecvPN = true
		s.largestRecvPN = pn
		s.largestRecvAtNano = nowNano
		s.ackRanges = append(s.ackRanges[:0], dataplanevquic.ACKRange{Start: pn, End: pn})
		return false, true, false
	}
	if pn < s.replayFloorPN {
		return true, false, false
	}

	// Insert pn into descending, non-overlapping, non-adjacent ackRanges.
	ranges := s.ackRanges
	pos := 0
	for pos < len(ranges) && pn+1 < ranges[pos].Start {
		pos++
	}
	if pos < len(ranges) && pn >= ranges[pos].Start && pn <= ranges[pos].End {
		// Duplicate PN already recorded.
		return true, false, false
	}
	if pos < len(ranges) && pn == ranges[pos].End+1 {
		ranges[pos].End = pn
		if pos > 0 && ranges[pos-1].Start == ranges[pos].End+1 {
			ranges[pos-1].Start = ranges[pos].Start
			ranges = slices.Delete(ranges, pos, pos+1)
		}
	} else if pos < len(ranges) && pn+1 == ranges[pos].Start {
		ranges[pos].Start = pn
		if pos+1 < len(ranges) && ranges[pos].Start == ranges[pos+1].End+1 {
			ranges[pos].Start = ranges[pos+1].Start
			ranges = slices.Delete(ranges, pos+1, pos+2)
		}
	} else {
		if pos >= vquicMaxACKRanges {
			return true, false, false
		}
		ranges = slices.Insert(ranges, pos, dataplanevquic.ACKRange{Start: pn, End: pn})
	}
	if len(ranges) > vquicMaxACKRanges {
		evicted := ranges[vquicMaxACKRanges]
		if evicted.End < ^uint64(0) && evicted.End+1 > s.replayFloorPN {
			s.replayFloorPN = evicted.End + 1
		}
		ranges = ranges[:vquicMaxACKRanges]
	}
	s.ackRanges = ranges

	if pn > s.largestRecvPN {
		isNewLargest = true
		if pn > s.largestRecvPN+1 {
			outOfOrder = true
		}
		s.largestRecvPN = pn
		s.largestRecvAtNano = nowNano
	} else if pn < s.largestRecvPN {
		outOfOrder = true
	}
	return false, isNewLargest, outOfOrder
}

// +checklocksexclude:s.mu
func (s *vquicSession) close() {
	s.mu.Lock()
	s.closeLocked()
	s.mu.Unlock()
}

// +checklocks:s.mu
func (s *vquicSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.nextWorkNano.Store(math.MaxInt64)
	if s.sendCipher != nil {
		s.sendCipher.Wipe()
		s.sendCipher = nil
	}
	if s.recvCipher != nil {
		s.recvCipher.Wipe()
		s.recvCipher = nil
	}
	if s.prevRecvCipher != nil {
		s.prevRecvCipher.Wipe()
		s.prevRecvCipher = nil
	}
	if s.nextRecvCipher != nil {
		s.nextRecvCipher.Wipe()
		s.nextRecvCipher = nil
	}
	if s.inFlightLen > 0 {
		mask := len(s.inFlight) - 1
		for k := range s.inFlightLen {
			e := &s.inFlight[(s.inFlightHead+k)&mask]
			e.release()
			*e = vquicInFlightEntry{}
		}
	}
	s.inFlight = nil
	s.inFlightHead = 0
	s.inFlightLen = 0
	s.inFlightActive = 0
	s.earliestPTONano = 0
	s.bytesInFlight = 0
	for i := s.priorityHead; i < len(s.priorityFrames); i++ {
		s.priorityFrames[i].release()
	}
	s.priorityFrames = nil
	s.priorityHead = 0
	s.priorityBytes = 0
	for i := s.pendingHead; i < len(s.pendingFrames); i++ {
		s.pendingFrames[i].release()
	}
	s.pendingFrames = nil
	s.pendingHead = 0
	s.pendingBytes = 0
	for i := s.unreliableHead; i < len(s.unreliableFrames); i++ {
		s.unreliableFrames[i].release()
	}
	s.unreliableFrames = nil
	s.unreliableHead = 0
	s.unreliableBytes = 0
	for _, entry := range s.reassembly {
		entry.release()
	}
	clear(s.reassembly)
	s.freeReassembly = nil
	s.reassemblyBytes = 0
	for i := range s.earlyInbound {
		clear(s.earlyInbound[i])
	}
	s.earlyInbound = nil
	s.hasEarlyInbound.Store(false)
	clear(s.txPlainBuf[:])
	s.notifySpaceLocked()
}

// +checklocks:s.mu
func (s *vquicSession) advanceWANPacingLocked(wireLen int) {
	s.nextPaceNano += s.wanPaceDeltaNanoLocked(wireLen)
}

// +checklocks:sess.mu
func ackVQUICInFlightRangesLocked(sess *vquicSession, ranges []dataplanevquic.ACKRange) (ackedBytes int, largestPN uint64, largestSentAtNano int64, hasNewlyAcked bool) {
	if sess.inFlightLen == 0 {
		return 0, 0, 0, false
	}
	mask := len(sess.inFlight) - 1
	for _, r := range ranges {
		if sess.inFlightLen == 0 {
			break
		}
		for k := sess.inFlightLowerBoundLocked(r.Start); k < sess.inFlightLen; k++ {
			e := &sess.inFlight[(sess.inFlightHead+k)&mask]
			if e.pn > r.End {
				break
			}
			if e.acked {
				continue
			}
			wireBytes := int(e.wireLen)
			ackedBytes += wireBytes
			sess.bytesInFlight = max(sess.bytesInFlight-wireBytes, 0)
			if !hasNewlyAcked || e.pn > largestPN {
				hasNewlyAcked = true
				largestPN = e.pn
				largestSentAtNano = e.sentAtNano
			}
			e.release()
			e.acked = true
			sess.inFlightActive--
		}
		sess.advanceInFlightHeadLocked()
	}
	if sess.inFlightActive == 0 {
		sess.earliestPTONano = 0
	}
	return ackedBytes, largestPN, largestSentAtNano, hasNewlyAcked
}

// +checklocks:sess.mu
func (m *VQUICManager) fastRetransmitLostLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if !sess.hasAckedPN || sess.largestAckedPN < vquicFastRetransmitGap || sess.inFlightLen == 0 {
		return toSend
	}
	lossThreshold := sess.largestAckedPN - vquicFastRetransmitGap
	minReorderAge := int64(0)
	if sess.hasRTT && sess.srtt >= 8*time.Millisecond {
		minReorderAge = int64(min(sess.srtt/4, 15*time.Millisecond))
	}
	var lostBuf [8]vquicInFlightEntry
	lost := lostBuf[:0]
	unreliableLost := false
	mask := len(sess.inFlight) - 1
	for k := range sess.inFlightLen {
		e := &sess.inFlight[(sess.inFlightHead+k)&mask]
		if e.pn > lossThreshold {
			break
		}
		if e.acked || (!e.unreliable && e.retransmits >= vquicDataMaxRetries) {
			continue
		}
		if minReorderAge > 0 && nowNano-e.sentAtNano < minReorderAge {
			continue
		}
		if e.unreliable {
			e.acked = true
			sess.inFlightActive--
			sess.bytesInFlight = max(sess.bytesInFlight-int(e.wireLen), 0)
			unreliableLost = true
			continue
		}
		lost = append(lost, *e)
		e.payloadLease = nil
		e.acked = true
		sess.inFlightActive--
		sess.bytesInFlight = max(sess.bytesInFlight-int(e.wireLen), 0)
		if len(lost) == cap(lostBuf) {
			break
		}
	}
	if len(lost) == 0 && !unreliableLost {
		return toSend
	}
	sess.advanceInFlightHeadLocked()
	if sess.inFlightActive == 0 {
		sess.earliestPTONano = 0
	}
	minInterval := max(sess.srtt, 10*time.Millisecond)
	if sess.lastLossReductionNano == 0 || nowNano-sess.lastLossReductionNano >= int64(minInterval) {
		sess.cwnd, sess.ssthresh = sess.cubic.onLoss(sess.cwnd, vquicMinCWND, sess.effectiveWireMSS(), nowNano)
		sess.lastLossReductionNano = nowNano
	}
	if unreliableLost {
		sess.notifySpaceLocked()
	}
	for i := range lost {
		entry := &lost[i]
		payload, ok := entry.payloadLease.Bytes(int(entry.payloadLen))
		if !ok {
			entry.release()
			continue
		}
		padLen := m.nextTXPadLenLocked(sess, len(payload), nowNano)
		rebuilt, err := m.sealShortHeaderPaddedLocked(sess, payload, padLen, false, nowNano)
		if err != nil {
			entry.release()
			continue
		}
		pto := sess.currentPTOLocked()
		entry.pn = sess.nextSendPN - 1
		entry.wireLen = uint16(rebuilt.n)
		entry.sentAtNano = nowNano
		entry.nextSendNano = nowNano + int64(pto)
		entry.retransmits++
		entry.acked = false
		if sess.pushInFlightLocked(*entry) {
			sess.bytesInFlight += rebuilt.n
		} else {
			entry.release()
		}
		toSend = append(toSend, rebuilt)
	}
	return toSend
}

// +checklocks:sess.mu
func (m *VQUICManager) processACKLocked(sess *vquicSession, parsed *dataplanevquic.ParsedFrames, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if !sess.hasAckedPN || parsed.ACKLargest > sess.largestAckedPN {
		sess.largestAckedPN = parsed.ACKLargest
		sess.hasAckedPN = true
	}

	ackedBytes, largestNewlyAckedPN, largestNewlyAckedSentAtNano, hasNewlyAcked := ackVQUICInFlightRangesLocked(sess, parsed.ACKRanges)
	if hasNewlyAcked && largestNewlyAckedPN == parsed.ACKLargest {
		sample := time.Duration(nowNano - largestNewlyAckedSentAtNano)
		maxDelayMicros := uint64(vquicMaxAckDelay / time.Microsecond)
		ackDelay := time.Duration(min(parsed.ACKDelayMicros, maxDelayMicros)) * time.Microsecond
		sess.updateRTTLocked(sample, ackDelay)
	}
	if ackedBytes > 0 {
		sess.cwnd = sess.cubic.onACK(
			sess.cwnd,
			sess.ssthresh,
			vquicMinCWND,
			sess.maxCWNDLimit(),
			ackedBytes,
			sess.bytesInFlight,
			sess.effectiveWireMSS(),
			sess.srtt,
			nowNano,
		)
		sess.notifySpaceLocked()
	}

	// RFC 9002 3-Packet Threshold Fast Retransmit.
	return m.fastRetransmitLostLocked(sess, nowNano, toSend)
}

const vquicMaxFreeReassemblyEntries = 64

// +checklocks:sess.mu
func recycleReassemblyEntryLocked(sess *vquicSession, entry *vquicReassemblyEntry) {
	if entry == nil {
		return
	}
	entry.release()
	*entry = vquicReassemblyEntry{}
	if len(sess.freeReassembly) < vquicMaxFreeReassemblyEntries {
		sess.freeReassembly = append(sess.freeReassembly, entry)
	}
}

// +checklocks:sess.mu
func acquireReassemblyEntryLocked(sess *vquicSession) *vquicReassemblyEntry {
	if n := len(sess.freeReassembly); n > 0 {
		entry := sess.freeReassembly[n-1]
		sess.freeReassembly[n-1] = nil
		sess.freeReassembly = sess.freeReassembly[:n-1]
		return entry
	}
	return &vquicReassemblyEntry{}
}

// +checklocks:sess.mu
func reassembleVQUICChunkLocked(sess *vquicSession, chunk dataplanevquic.I2NPChunk, nowNano int64) (*pool.Lease, int) {
	total := int(chunk.TotalLen)
	offset := int(chunk.Offset)
	chunkLen := len(chunk.Data)
	invalidTotal := total == 0 || total > foundation.I2NPTransportHeaderLen+foundation.I2NPI2PDMaxPayload
	invalidRange := chunkLen == 0 || offset < 0 || chunkLen > total || offset > total-chunkLen
	if invalidTotal || invalidRange {
		return nil, 0
	}
	if offset == 0 && chunkLen == total {
		lease, ok := pool.AcquireLease(total)
		if !ok {
			return nil, 0
		}
		dst, ok := lease.Bytes(total)
		if !ok {
			lease.Release()
			return nil, 0
		}
		copy(dst, chunk.Data)
		return lease, total
	}
	entry := sess.reassembly[chunk.MsgID]
	if entry == nil {
		for len(sess.reassembly) > 0 && (len(sess.reassembly) >= vquicMaxReassemblyMessages || sess.reassemblyBytes+total > vquicMaxReassemblyBytes) {
			var oldestID uint32
			var oldestAt int64
			hasOldest := false
			for id, candidate := range sess.reassembly {
				if !hasOldest || candidate.createdAtNano < oldestAt {
					oldestID, oldestAt, hasOldest = id, candidate.createdAtNano, true
				}
			}
			if !hasOldest {
				break
			}
			evicted := sess.reassembly[oldestID]
			sess.reassemblyBytes -= evicted.totalLen
			delete(sess.reassembly, oldestID)
			recycleReassemblyEntryLocked(sess, evicted)
		}
		if len(sess.reassembly) >= vquicMaxReassemblyMessages || sess.reassemblyBytes+total > vquicMaxReassemblyBytes {
			return nil, 0
		}
		lease, ok := pool.AcquireLease(total)
		if !ok {
			return nil, 0
		}
		buf, ok := lease.Bytes(total)
		if !ok {
			lease.Release()
			return nil, 0
		}
		entry = acquireReassemblyEntryLocked(sess)
		entry.lease = lease
		entry.buf = buf
		entry.ranges = entry.rangesBuf[:0]
		entry.totalLen = total
		entry.received = 0
		entry.createdAtNano = nowNano
		sess.reassembly[chunk.MsgID] = entry
		sess.reassemblyBytes += total
	}
	if entry.totalLen != total {
		return nil, 0
	}
	end := offset + chunkLen
	pos, _ := slices.BinarySearchFunc(entry.ranges, offset, func(r vquicChunkRange, target int) int {
		return cmp.Compare(r.start, target)
	})
	if pos > 0 && entry.ranges[pos-1].end > offset {
		return nil, 0
	}
	if pos < len(entry.ranges) && end > entry.ranges[pos].start {
		return nil, 0
	}
	copy(entry.buf[offset:], chunk.Data)
	entry.received += chunkLen
	mergePrev := pos > 0 && entry.ranges[pos-1].end == offset
	mergeNext := pos < len(entry.ranges) && end == entry.ranges[pos].start
	switch {
	case mergePrev && mergeNext:
		entry.ranges[pos-1].end = entry.ranges[pos].end
		entry.ranges = slices.Delete(entry.ranges, pos, pos+1)
	case mergePrev:
		entry.ranges[pos-1].end = end
	case mergeNext:
		entry.ranges[pos].start = offset
	default:
		entry.ranges = slices.Insert(entry.ranges, pos, vquicChunkRange{start: offset, end: end})
	}
	if entry.received < entry.totalLen {
		return nil, 0
	}
	delete(sess.reassembly, chunk.MsgID)
	sess.reassemblyBytes -= entry.totalLen
	lease := entry.lease
	completedLen := entry.totalLen
	entry.lease = nil
	entry.buf = nil
	recycleReassemblyEntryLocked(sess, entry)
	return lease, completedLen
}

func (m *VQUICManager) maintenanceLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(vquicMaintenanceTick)
	defer ticker.Stop()
	tickCount := 0
	var sessions []*vquicSession
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCount++
			sessions = m.tickMaintenance(tickCount%vquicHeavySweepInterval == 0, sessions)
		}
	}
}

func (m *VQUICManager) tickMaintenance(heavySweep bool, sessions []*vquicSession) []*vquicSession {
	nowNano := m.nowNano()
	if heavySweep {
		m.sweepExpiredInbound(nowNano)
	}
	if next := m.nextProbeWorkNano.Load(); next != 0 && nowNano >= next {
		m.processPendingProbeWork(nowNano)
	}
	if m.activeSessions.Load() == 0 && m.drainingCount.Load() == 0 {
		return sessions[:0]
	}
	sessions = sessions[:0]
	m.mu.RLock()
	for _, sess := range m.sessionsByPeer {
		sessions = append(sessions, sess)
	}
	if len(m.drainingByPeer) > 0 {
		for _, sess := range m.drainingByPeer {
			sessions = append(sessions, sess)
		}
	}
	m.mu.RUnlock()

	for _, sess := range sessions {
		if nowNano < sess.nextWorkNano.Load() {
			continue
		}
		m.maintainSession(sess, nowNano)
	}
	clear(sessions)
	return sessions[:0]
}

// +checklocks:sess.mu
func sweepSessionReassemblyLocked(sess *vquicSession, nowNano int64) {
	for msgID, entry := range sess.reassembly {
		if nowNano-entry.createdAtNano >= int64(vquicReassemblyTTL) {
			sess.reassemblyBytes -= entry.totalLen
			delete(sess.reassembly, msgID)
			recycleReassemblyEntryLocked(sess, entry)
		}
	}
}

// +checklocks:sess.mu
func (m *VQUICManager) processPTORetransmitsLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) ([]vquicEgressPacket, bool) {
	if sess.inFlightLen == 0 || sess.inFlightActive == 0 {
		sess.earliestPTONano = 0
		return toSend, false
	}
	if sess.earliestPTONano > 0 && nowNano < sess.earliestPTONano {
		return toSend, false
	}
	var retxBuf [16]vquicInFlightEntry
	retx := retxBuf[:0]
	unreliableLostCount := 0
	mask := len(sess.inFlight) - 1
	earliestRemaining := int64(0)
	for k := range sess.inFlightLen {
		e := &sess.inFlight[(sess.inFlightHead+k)&mask]
		if e.acked {
			continue
		}
		if nowNano < e.nextSendNano {
			if earliestRemaining == 0 || e.nextSendNano < earliestRemaining {
				earliestRemaining = e.nextSendNano
			}
			continue
		}
		if e.unreliable {
			e.acked = true
			sess.inFlightActive--
			sess.bytesInFlight = max(sess.bytesInFlight-int(e.wireLen), 0)
			unreliableLostCount++
			continue
		}
		if len(retx) >= cap(retxBuf) {
			if earliestRemaining == 0 || e.nextSendNano < earliestRemaining {
				earliestRemaining = e.nextSendNano
			}
			continue
		}
		if e.retransmits >= vquicDataMaxRetries {
			for i := range retx {
				retx[i].release()
			}
			return toSend, true
		}
		retx = append(retx, *e)
		e.payloadLease = nil
		e.acked = true
		sess.inFlightActive--
		sess.bytesInFlight = max(sess.bytesInFlight-int(e.wireLen), 0)
	}
	sess.earliestPTONano = earliestRemaining
	if len(retx) == 0 && unreliableLostCount == 0 {
		return toSend, false
	}
	sess.advanceInFlightHeadLocked()
	// RFC 9002 §6.2.4: a single tail-loss PTO probes without collapsing CWND;
	// only apply congestion reduction on repeated/multi-packet loss, bounded by
	// at least one RTT (or initial RTO before RTT is known).
	persistentLoss := len(retx)+unreliableLostCount >= 4
	if !persistentLoss {
		for i := range retx {
			if retx[i].retransmits >= 1 {
				persistentLoss = true
				break
			}
		}
	}
	if persistentLoss {
		minInterval := max(sess.srtt, vquicDataInitialRTO)
		if sess.hasRTT {
			minInterval = max(sess.srtt, 10*time.Millisecond)
		}
		if sess.lastLossReductionNano == 0 || nowNano-sess.lastLossReductionNano >= int64(minInterval) {
			sess.cwnd, sess.ssthresh = sess.cubic.onLoss(sess.cwnd, vquicMinCWND, sess.effectiveWireMSS(), nowNano)
			sess.lastLossReductionNano = nowNano
		}
	}
	if unreliableLostCount > 0 {
		sess.notifySpaceLocked()
		if len(retx) == 0 {
			toSend = m.maybeEmitUnreliableLivenessProbeLocked(sess, nowNano, toSend)
		}
	}
	for i := range retx {
		entry := &retx[i]
		payload, ok := entry.payloadLease.Bytes(int(entry.payloadLen))
		if !ok {
			entry.release()
			continue
		}
		padLen := m.nextTXPadLenLocked(sess, len(payload), nowNano)
		rebuilt, err := m.sealShortHeaderPaddedLocked(sess, payload, padLen, false, nowNano)
		if err != nil {
			for j := i; j < len(retx); j++ {
				retx[j].release()
			}
			return toSend, true
		}
		prevRTO := time.Duration(entry.nextSendNano - entry.sentAtNano)
		nextRTO := min(max(prevRTO*2, vquicDataMinPTO), vquicDataMaxRTO)
		entry.pn = sess.nextSendPN - 1
		entry.wireLen = uint16(rebuilt.n)
		entry.sentAtNano = nowNano
		entry.nextSendNano = nowNano + int64(nextRTO)
		entry.retransmits++
		entry.acked = false
		if sess.pushInFlightLocked(*entry) {
			sess.bytesInFlight += rebuilt.n
		} else {
			entry.release()
		}
		toSend = append(toSend, rebuilt)
	}
	return toSend, false
}

// +checklocks:sess.mu
func (m *VQUICManager) maybeEmitUnreliableLivenessProbeLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if sess.livenessProbeActive {
		return toSend
	}
	sess.unreliableUnackedPTOs++
	if sess.unreliableUnackedPTOs < 2 {
		return toSend
	}
	sess.unreliableUnackedPTOs = 0
	pingLease, ok := pool.AcquireLease(1)
	if !ok {
		return toSend
	}
	dst, ok := pingLease.Bytes(1)
	if !ok {
		pingLease.Release()
		return toSend
	}
	dst[0] = dataplanevquic.FramePing
	pkt, err := m.sealShortHeaderWithModeToLocked(sess, dst, pingLease, vquicTrackReliableProbe, sess.remote, nowNano)
	if err != nil {
		return toSend
	}
	sess.livenessProbeActive = true
	return append(toSend, pkt)
}

func (m *VQUICManager) maintainSession(sess *vquicSession, nowNano int64) {
	var egressScratch [vquicBatchSize]vquicEgressPacket
	toSend := egressScratch[:0]

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if sess.draining {
		localDrained := sess.inFlightActive == 0 && !sess.hasPendingTXLocked() && len(sess.reassembly) == 0
		rxQuiet := sess.minDrainNano > 0 && nowNano >= sess.minDrainNano && nowNano-sess.lastRxNano >= int64(vquicDrainRxQuietWindow)
		drainDone := (sess.drainDeadlineNano > 0 && nowNano >= sess.drainDeadlineNano) || (localDrained && rxQuiet)
		if drainDone {
			sess.mu.Unlock()
			m.sendCloseFrame(sess)
			m.removeSession(sess)
			return
		}
	} else {
		if m.idleTimeout > 0 && sess.lastActivityNano > 0 && nowNano-sess.lastActivityNano >= int64(m.idleTimeout) {
			sess.mu.Unlock()
			m.removeSession(sess)
			return
		}
		if sess.thresholds.idleRotateAfter > 0 &&
			nowNano-sess.createdAtNano >= int64(sess.thresholds.minIdleAge) &&
			nowNano-sess.lastAppActivityNano >= int64(sess.thresholds.idleRotateAfter) {
			peer := sess.peer
			sess.mu.Unlock()
			m.sendCloseFrame(sess)
			m.removeSession(sess)
			if m.sniPicker != nil {
				m.sniPicker.ExpireAffinity(peer, veil.TransportVQUIC)
			}
			return
		}
	}
	startRotate := false
	hasActiveThreshold := sess.thresholds.activeMaxAge > 0 || sess.thresholds.activeMaxBytes > 0
	if !sess.draining && !sess.inbound && sess.socketGen != 0 && hasActiveThreshold && nowNano >= sess.nextRotateRetryNano {
		ageExceeded := sess.thresholds.activeMaxAge > 0 && nowNano-sess.createdAtNano >= int64(sess.thresholds.activeMaxAge)
		bytesExceeded := sess.thresholds.activeMaxBytes > 0 && sess.totalBytes >= sess.thresholds.activeMaxBytes
		if ageExceeded || bytesExceeded {
			startRotate = true
			sess.nextRotateRetryNano = nowNano + int64(m.timeout)
		}
	}
	if len(sess.reassembly) > 0 {
		sweepSessionReassemblyLocked(sess, nowNano)
	}
	if sess.ackPending && len(sess.ackRanges) > 0 && nowNano-sess.ackPendingSinceNano >= int64(vquicDelayedACKTimeout) {
		ackDelayUs := uint64(max((nowNano-sess.largestRecvAtNano)/1000, 0))
		ackPayload := dataplanevquic.AppendACKRanges(sess.txPlainBuf[:0], ackDelayUs, sess.ackRanges)
		if len(ackPayload) > 0 {
			if ackPkt, err := m.sealStandaloneACKLocked(sess, ackPayload, nowNano); err == nil {
				toSend = append(toSend, ackPkt)
			}
		}
	}
	toSend, expired := m.processPTORetransmitsLocked(sess, nowNano, toSend)
	if !expired {
		toSend = m.maintainCandidatePathLocked(sess, nowNano, toSend)
	}
	scheduleTX := false
	if !expired && !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	}
	effKeepalive := sess.effectiveKeepaliveLocked(m.keepalive)
	if !expired && !sess.draining && effKeepalive > 0 && sess.nextKeepaliveNano > 0 && nowNano >= sess.nextKeepaliveNano {
		minIdle := int64(keepaliveMinIdle(effKeepalive))
		if sess.lastActivityNano > 0 && nowNano-sess.lastActivityNano < minIdle {
			sess.nextKeepaliveNano = sess.lastActivityNano + int64(sess.keepaliveJitter.Next(effKeepalive))
		} else {
			sess.nextKeepaliveNano = nowNano + int64(sess.keepaliveJitter.Next(effKeepalive))
			padLen := keepalivePaddingLen(vquicKeepalivePadMean, vquicKeepalivePadStd, 0, vquicKeepaliveMaxPad)
			pingBuf := sess.txPlainBuf[:1+padLen]
			clear(pingBuf)
			pingBuf[0] = dataplanevquic.FramePing
			if pingPkt, err := m.sealShortHeaderLocked(sess, pingBuf, false, nowNano); err == nil {
				toSend = append(toSend, pingPkt)
			}
		}
	}
	if !expired {
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, effKeepalive)
	}
	var earlyWakeRemote netip.AddrPort
	if !expired && sess.hasEarlyInbound.Load() {
		earlyWakeRemote = sess.remote
	}
	sess.mu.Unlock()

	if expired {
		releaseVQUICEgressPackets(toSend)
		m.removeSession(sess)
		return
	}
	m.enqueueEgressBatch(sess, toSend)
	if scheduleTX {
		m.scheduleSessionTX(sess)
	}
	if earlyWakeRemote.IsValid() {
		m.enqueueEarlyInboundWake(sess, earlyWakeRemote)
	}
	if startRotate {
		m.startRotationDial(sess.peer, sess)
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) removeSession(sess *vquicSession) {
	removed := false
	retireGen := false
	m.mu.Lock()
	if m.sessionsByPeer[sess.peer] == sess {
		delete(m.sessionsByPeer, sess.peer)
		if sess.zeroLocalCID {
			if m.sessionsByRemote[sess.zeroCIDKey()] == sess {
				delete(m.sessionsByRemote, sess.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[sess.localCID] == sess {
				delete(m.sessionsByCID, sess.localCID)
			}
		}
		m.publishSessionMapsLocked()
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
		if m.metrics != nil {
			m.metrics.SetTransportVQUICSessions(uint64(len(m.sessionsByPeer)))
			m.metrics.IncTransportDisconnections()
		}
		removed = true
		retireGen = m.prepareRetireSessionGenLocked(sess)
	} else if m.drainingByPeer[sess.peer] == sess {
		delete(m.drainingByPeer, sess.peer)
		if sess.zeroLocalCID {
			if m.sessionsByRemote[sess.zeroCIDKey()] == sess {
				delete(m.sessionsByRemote, sess.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[sess.localCID] == sess {
				delete(m.sessionsByCID, sess.localCID)
			}
		}
		m.publishSessionMapsLocked()
		m.drainingCount.Store(int32(len(m.drainingByPeer)))
		removed = true
		retireGen = m.prepareRetireSessionGenLocked(sess)
	}
	m.mu.Unlock()
	sess.close()
	if removed {
		m.releaseSessionRoute(sess, retireGen)
	}
}

// +checklocks:sess.mu
func clearCandidatePathLocked(sess *vquicSession) {
	sess.candidateRemote = netip.AddrPort{}
	clear(sess.candidateToken[:])
	sess.candidateExpiresNano = 0
	sess.candidateNextChallengeNano = 0
	sess.candidateRecvBytes = 0
	sess.candidateSentBytes = 0
	sess.candidateRetries = 0
}

// +checklocks:sess.mu
func (m *VQUICManager) maintainCandidatePathLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if !sess.candidateRemote.IsValid() {
		return toSend
	}
	if nowNano >= sess.candidateExpiresNano {
		clearCandidatePathLocked(sess)
		return toSend
	}
	if sess.candidateRetries >= vquicPathChallengeMaxRetries {
		sess.candidateNextChallengeNano = 0
		return toSend
	}
	if sess.candidateNextChallengeNano == 0 || nowNano < sess.candidateNextChallengeNano {
		return toSend
	}
	if sess.candidateSentBytes+vquicPathChallengeWireOverhead > 3*sess.candidateRecvBytes {
		sess.candidateNextChallengeNano = 0
		return toSend
	}
	chPayload := dataplanevquic.AppendPathChallengeFrame(sess.txPlainBuf[:0], sess.candidateToken)
	if chPkt, chErr := m.sealShortHeaderWithRetxToLocked(sess, chPayload, nil, sess.candidateRemote, nowNano); chErr == nil {
		sess.candidateSentBytes += uint64(chPkt.n)
		sess.candidateRetries++
		if sess.candidateRetries < vquicPathChallengeMaxRetries {
			pto := max(sess.currentPTOLocked(), vquicPathChallengePace)
			sess.candidateNextChallengeNano = nowNano + int64(pto)
		} else {
			sess.candidateNextChallengeNano = 0
		}
		toSend = append(toSend, chPkt)
	}
	return toSend
}

// +checklocks:sess.mu
func (m *VQUICManager) handlePathMigrationLocked(
	sess *vquicSession,
	normRemote netip.AddrPort,
	remoteAllowed bool,
	isNewLargest bool,
	wireLen int,
	parsed *dataplanevquic.ParsedFrames,
	nowNano int64,
	toSend []vquicEgressPacket,
) []vquicEgressPacket {
	if parsed.HasClose || !normRemote.IsValid() || normRemote.Port() == 0 {
		return toSend
	}
	if normRemote == sess.remote {
		if parsed.HasPathChallenge {
			respPayload := dataplanevquic.AppendPathResponseFrame(sess.txPlainBuf[:0], parsed.PathChallenge)
			if respPkt, respErr := m.sealShortHeaderWithRetxToLocked(sess, respPayload, nil, normRemote, nowNano); respErr == nil {
				toSend = append(toSend, respPkt)
			}
		}
		return toSend
	}
	if sess.zeroLocalCID || !remoteAllowed {
		return toSend
	}
	if parsed.HasPathResponse &&
		normRemote == sess.candidateRemote &&
		nowNano < sess.candidateExpiresNano &&
		subtle.ConstantTimeCompare(parsed.PathResponse[:], sess.candidateToken[:]) == 1 {
		sess.remote = normRemote
		clearCandidatePathLocked(sess)
		if parsed.HasPathChallenge {
			respPayload := dataplanevquic.AppendPathResponseFrame(sess.txPlainBuf[:0], parsed.PathChallenge)
			if respPkt, respErr := m.sealShortHeaderWithRetxToLocked(sess, respPayload, nil, normRemote, nowNano); respErr == nil {
				toSend = append(toSend, respPkt)
			}
		}
		return toSend
	}
	if sess.candidateRemote != normRemote || nowNano >= sess.candidateExpiresNano {
		if !isNewLargest && !parsed.HasPathChallenge {
			return toSend
		}
		sess.candidateRemote = normRemote
		_, _ = rand.Read(sess.candidateToken[:])
		sess.candidateExpiresNano = nowNano + int64(vquicPathValidationTTL)
		sess.candidateNextChallengeNano = 0
		sess.candidateRecvBytes = 0
		sess.candidateSentBytes = 0
		sess.candidateRetries = 0
	}
	sess.candidateRecvBytes += uint64(wireLen)
	if parsed.HasPathChallenge && sess.candidateSentBytes+vquicPathChallengeWireOverhead <= 3*sess.candidateRecvBytes {
		respPayload := dataplanevquic.AppendPathResponseFrame(sess.txPlainBuf[:0], parsed.PathChallenge)
		if respPkt, respErr := m.sealShortHeaderWithRetxToLocked(sess, respPayload, nil, normRemote, nowNano); respErr == nil {
			sess.candidateSentBytes += uint64(respPkt.n)
			toSend = append(toSend, respPkt)
		}
	}
	if !isNewLargest {
		return toSend
	}
	if sess.candidateRetries >= vquicPathChallengeMaxRetries {
		return toSend
	}
	if sess.candidateNextChallengeNano > 0 && nowNano < sess.candidateNextChallengeNano {
		return toSend
	}
	if sess.candidateSentBytes+vquicPathChallengeWireOverhead > 3*sess.candidateRecvBytes {
		return toSend
	}
	chPayload := dataplanevquic.AppendPathChallengeFrame(sess.txPlainBuf[:0], sess.candidateToken)
	if chPkt, chErr := m.sealShortHeaderWithRetxToLocked(sess, chPayload, nil, normRemote, nowNano); chErr == nil {
		sess.candidateSentBytes += uint64(chPkt.n)
		if sess.candidateNextChallengeNano > 0 {
			sess.candidateRetries++
		}
		if sess.candidateRetries < vquicPathChallengeMaxRetries {
			pto := max(sess.currentPTOLocked(), vquicPathChallengePace)
			sess.candidateNextChallengeNano = nowNano + int64(pto)
		} else {
			sess.candidateNextChallengeNano = 0
		}
		toSend = append(toSend, chPkt)
	}
	return toSend
}
