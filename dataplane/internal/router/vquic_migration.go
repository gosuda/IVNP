package router

import (
	"encoding/binary"
	"net/netip"
	"slices"

	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

const (
	vquicMaxMigratedFrames          = 64
	vquicMaxMigratedBytes           = 64 * 1024
	vquicMaxMigrationScanCandidates = 2 * vquicMaxMigratedFrames
	vquicMaxEarlyServerPackets      = 16
)

type vquicMigSource uint8

const (
	vquicMigInFlight vquicMigSource = iota
	vquicMigPriority
	vquicMigPending
)

type vquicMigCandidate struct {
	raw      []byte // for inFlight single: I2NP payload; for inFlight frag: chunk data; for queued: full frame
	frameIdx int
	msgID    uint32
	totalLen uint16
	offset   uint16
	chunkLen uint16
	src      vquicMigSource
	isFrag   bool
	priority bool
}

// +checklocks:displaced.mu
func appendVQUICInFlightCandidatesLocked(dst []vquicMigCandidate, displaced *vquicSession) []vquicMigCandidate {
	if displaced.inFlightLen == 0 || len(dst) >= vquicMaxMigrationScanCandidates {
		return dst
	}
	var parsed dataplanevquic.ParsedFrames
	mask := len(displaced.inFlight) - 1
	for k := range displaced.inFlightLen {
		if len(dst) >= vquicMaxMigrationScanCandidates {
			return dst
		}
		e := &displaced.inFlight[(displaced.inFlightHead+k)&mask]
		if e.acked || e.unreliable || e.payloadLease == nil {
			continue
		}
		payload, ok := e.payloadLease.Bytes(int(e.payloadLen))
		if !ok || dataplanevquic.ParseFramesInto(payload, &parsed, false) != nil {
			continue
		}
		dst = appendVQUICParsedCandidates(dst, &parsed)
	}
	return dst
}

func appendVQUICParsedCandidates(dst []vquicMigCandidate, parsed *dataplanevquic.ParsedFrames) []vquicMigCandidate {
	for _, ref := range parsed.I2NPOrder {
		if len(dst) >= vquicMaxMigrationScanCandidates {
			return dst
		}
		if !ref.Chunk {
			single := parsed.I2NPSingles[ref.Index]
			if len(single) < foundation.I2NPTransportHeaderLen {
				continue
			}
			dst = append(dst, vquicMigCandidate{
				src:      vquicMigInFlight,
				raw:      single,
				priority: isVQUICPriorityType(foundation.I2NPMessageType(single[0])),
			})
			continue
		}
		ch := parsed.I2NPChunks[ref.Index]
		if ch.TotalLen == 0 || len(ch.Data) == 0 || uint32(ch.Offset)+uint32(len(ch.Data)) > uint32(ch.TotalLen) {
			continue
		}
		dst = append(dst, vquicMigCandidate{
			src:      vquicMigInFlight,
			raw:      ch.Data,
			msgID:    ch.MsgID,
			totalLen: ch.TotalLen,
			offset:   ch.Offset,
			chunkLen: uint16(len(ch.Data)),
			isFrag:   true,
		})
	}
	return dst
}

func appendVQUICQueuedCandidates(dst []vquicMigCandidate, frames []vquicPendingFrame, head int, src vquicMigSource, prioQueue bool) []vquicMigCandidate {
	for i := head; i < len(frames); i++ {
		if len(dst) >= vquicMaxMigrationScanCandidates {
			return dst
		}
		f := &frames[i]
		if f.lease == nil || f.n <= 0 {
			continue
		}
		buf, ok := f.lease.Bytes(f.n)
		if !ok || len(buf) == 0 {
			continue
		}
		switch buf[0] {
		case dataplanevquic.FrameI2NPSingle:
			dst = append(dst, vquicMigCandidate{
				src:      src,
				frameIdx: i,
				raw:      buf,
				priority: prioQueue,
			})
		case dataplanevquic.FrameI2NPFrag:
			if len(buf) < 11 {
				continue
			}
			msgID := binary.BigEndian.Uint32(buf[1:5])
			totalLen := binary.BigEndian.Uint16(buf[5:7])
			offset := binary.BigEndian.Uint16(buf[7:9])
			chunkLen := binary.BigEndian.Uint16(buf[9:11])
			validChunk := totalLen > 0 && chunkLen > 0 && int(chunkLen) == len(buf)-11 && uint32(offset)+uint32(chunkLen) <= uint32(totalLen)
			if !validChunk {
				continue
			}
			dst = append(dst, vquicMigCandidate{
				src:      src,
				frameIdx: i,
				raw:      buf,
				msgID:    msgID,
				totalLen: totalLen,
				offset:   offset,
				chunkLen: chunkLen,
				isFrag:   true,
			})
		}
	}
	return dst
}

// +checklocks:displaced.mu
func moveVQUICQueuedFrameLocked(displaced *vquicSession, src vquicMigSource, idx int) vquicPendingFrame {
	if src == vquicMigPriority {
		f := displaced.priorityFrames[idx]
		displaced.priorityFrames[idx] = vquicPendingFrame{}
		displaced.priorityBytes = max(displaced.priorityBytes-f.n, 0)
		return f
	}
	f := displaced.pendingFrames[idx]
	displaced.pendingFrames[idx] = vquicPendingFrame{}
	displaced.pendingBytes = max(displaced.pendingBytes-f.n, 0)
	return f
}

func cloneVQUICSingleInFlightFrame(raw []byte, frameLen int) (vquicPendingFrame, bool) {
	lease, ok := pool.AcquireLease(frameLen)
	if !ok {
		return vquicPendingFrame{}, false
	}
	buf, ok := lease.Bytes(frameLen)
	if !ok {
		lease.Release()
		return vquicPendingFrame{}, false
	}
	dst := buf[:0]
	dst = append(dst, dataplanevquic.FrameI2NPSingle)
	dst = dataplanevquic.AppendVarInt(dst, uint64(len(raw)))
	dst = append(dst, raw...)
	return vquicPendingFrame{lease: lease, n: len(dst)}, true
}

func collectOrderedVQUICFragChunks(candidates []vquicMigCandidate, start int, orderedDst []int) ([]int, int, bool, bool) {
	head := &candidates[start]
	ordered := orderedDst[:0]
	covered := uint32(0)
	targetLen := uint32(head.totalLen)
	msgBytes := 0
	msgPrio := false
	for covered < targetLen {
		foundIdx := findVQUICFragChunk(candidates, start, head.msgID, targetLen, covered)
		if foundIdx < 0 {
			return ordered[:0], 0, false, false
		}
		cj := &candidates[foundIdx]
		if covered == 0 {
			msgPrio = vquicFragChunkIsPriority(cj)
		}
		ordered = append(ordered, foundIdx)
		covered += uint32(cj.chunkLen)
		msgBytes += 1 + 10 + int(cj.chunkLen)
	}
	return ordered, msgBytes, msgPrio, len(ordered) > 0
}

func findVQUICFragChunk(candidates []vquicMigCandidate, start int, msgID, targetLen, offset uint32) int {
	for j := start; j < len(candidates); j++ {
		cj := &candidates[j]
		if cj.isFrag && cj.msgID == msgID && uint32(cj.totalLen) == targetLen && uint32(cj.offset) == offset {
			return j
		}
	}
	return -1
}

func vquicFragChunkIsPriority(c *vquicMigCandidate) bool {
	firstByte := c.raw[0]
	if c.src != vquicMigInFlight {
		firstByte = c.raw[11]
	}
	return isVQUICPriorityType(foundation.I2NPMessageType(firstByte))
}

func stageVQUICFragInFlightFrames(candidates []vquicMigCandidate, orderedIdxs []int, stagedDst []vquicPendingFrame) ([]vquicPendingFrame, bool) {
	staged := stagedDst[:0]
	for _, idx := range orderedIdxs {
		cj := &candidates[idx]
		if cj.src != vquicMigInFlight {
			staged = append(staged, vquicPendingFrame{})
			continue
		}
		frameLen := 1 + 10 + int(cj.chunkLen)
		lease, ok := pool.AcquireLease(frameLen)
		if !ok {
			releaseStagedVQUICFrames(staged)
			return staged[:0], false
		}
		buf, ok := lease.Bytes(frameLen)
		if !ok {
			lease.Release()
			releaseStagedVQUICFrames(staged)
			return staged[:0], false
		}
		buf[0] = dataplanevquic.FrameI2NPFrag
		binary.BigEndian.PutUint32(buf[1:5], cj.msgID)
		binary.BigEndian.PutUint16(buf[5:7], cj.totalLen)
		binary.BigEndian.PutUint16(buf[7:9], cj.offset)
		binary.BigEndian.PutUint16(buf[9:11], cj.chunkLen)
		copy(buf[11:], cj.raw)
		staged = append(staged, vquicPendingFrame{lease: lease, n: frameLen})
	}
	return staged, true
}

func releaseStagedVQUICFrames(staged []vquicPendingFrame) {
	for k := range staged {
		staged[k].release()
	}
}

// extractCrossedDialI2NPFramesLocked extracts complete un-ACKed in-flight and
// queued I2NP frames from a freshly created displaced crossed-dial session in
// strict per-lane FIFO order. Work is strictly bounded to O(1) candidates under
// VQUICManager.mu, and once a lane hits its frame/byte cap or fails slab
// allocation no trailing frames in that lane are migrated ahead of the dropped
// predecessor. Frames moved out of displaced.priorityFrames/pendingFrames
// transfer lease ownership immediately; un-ACKed inFlight frames are copied
// into fresh leases.
//
// +checklocks:displaced.mu
func extractCrossedDialI2NPFramesLocked(displaced *vquicSession, prioDst, bulkDst []vquicPendingFrame) ([]vquicPendingFrame, []vquicPendingFrame, uint32) {
	prio, bulk := prioDst[:0], bulkDst[:0]
	hasQueued := displaced.priorityHead < len(displaced.priorityFrames) || displaced.pendingHead < len(displaced.pendingFrames)
	if displaced.inFlightActive == 0 && !hasQueued {
		return prio, bulk, 0
	}
	// Never scan huge congestion windows or SACK tombstone runs under the global manager write lock.
	if displaced.inFlightActive > vquicMaxMigrationScanCandidates || displaced.inFlightLen > vquicMaxMigrationScanCandidates {
		return nil, nil, 0
	}

	var candScratch [16]vquicMigCandidate
	candidates := appendVQUICInFlightCandidatesLocked(candScratch[:0], displaced)
	candidates = appendVQUICQueuedCandidates(candidates, displaced.priorityFrames, displaced.priorityHead, vquicMigPriority, true)
	candidates = appendVQUICQueuedCandidates(candidates, displaced.pendingFrames, displaced.pendingHead, vquicMigPending, false)
	if len(candidates) == 0 {
		return nil, nil, 0
	}

	var handledScratch [8]uint32
	handledFragMsgIDs := handledScratch[:0]
	totalFrames := 0
	totalBytes := 0
	migratedFrag := false
	prioFull := false
	bulkFull := false
	var orderedScratch [16]int
	orderedIdxs := orderedScratch[:0]
	var stagedScratch [16]vquicPendingFrame
	staged := stagedScratch[:0]

	laneFull := func(isPrio bool) bool {
		if isPrio {
			return prioFull
		}
		return bulkFull
	}
	markLaneFull := func(isPrio bool) {
		if isPrio {
			prioFull = true
			return
		}
		bulkFull = true
	}

	for i := range candidates {
		if prioFull && bulkFull {
			break
		}
		c := &candidates[i]
		if !c.isFrag {
			if laneFull(c.priority) {
				continue
			}
			frameLen := len(c.raw)
			if c.src == vquicMigInFlight {
				frameLen = 1 + dataplanevquic.VarIntLen(uint64(len(c.raw))) + len(c.raw)
			}
			if totalFrames+1 > vquicMaxMigratedFrames || totalBytes+frameLen > vquicMaxMigratedBytes {
				markLaneFull(c.priority)
				continue
			}
			frame, ok := migrateSingleVQUICCandidateLocked(displaced, c, frameLen)
			if !ok {
				markLaneFull(c.priority)
				continue
			}
			totalFrames++
			totalBytes += frame.n
			prio, bulk = appendMigratedVQUICFrame(prio, bulk, frame, c.priority)
			continue
		}
		if slices.Contains(handledFragMsgIDs, c.msgID) {
			continue
		}
		handledFragMsgIDs = append(handledFragMsgIDs, c.msgID)

		var msgBytes int
		var msgPrio, complete bool
		orderedIdxs, msgBytes, msgPrio, complete = collectOrderedVQUICFragChunks(candidates, i, orderedIdxs)
		if !complete {
			continue
		}
		if laneFull(msgPrio) {
			continue
		}
		if totalFrames+len(orderedIdxs) > vquicMaxMigratedFrames || totalBytes+msgBytes > vquicMaxMigratedBytes {
			markLaneFull(msgPrio)
			continue
		}
		var allocOK bool
		staged, allocOK = stageVQUICFragInFlightFrames(candidates, orderedIdxs, staged)
		if !allocOK {
			markLaneFull(msgPrio)
			continue
		}
		for pos, idx := range orderedIdxs {
			cj := &candidates[idx]
			frame := staged[pos]
			if cj.src != vquicMigInFlight {
				frame = moveVQUICQueuedFrameLocked(displaced, cj.src, cj.frameIdx)
			}
			totalFrames++
			totalBytes += frame.n
			migratedFrag = true
			prio, bulk = appendMigratedVQUICFrame(prio, bulk, frame, msgPrio)
		}
	}

	if !migratedFrag {
		return prio, bulk, 0
	}
	return prio, bulk, displaced.nextMsgID
}

// +checklocks:displaced.mu
func migrateSingleVQUICCandidateLocked(displaced *vquicSession, c *vquicMigCandidate, frameLen int) (vquicPendingFrame, bool) {
	if c.src == vquicMigInFlight {
		return cloneVQUICSingleInFlightFrame(c.raw, frameLen)
	}
	return moveVQUICQueuedFrameLocked(displaced, c.src, c.frameIdx), true
}

func appendMigratedVQUICFrame(prio, bulk []vquicPendingFrame, frame vquicPendingFrame, isPrio bool) ([]vquicPendingFrame, []vquicPendingFrame) {
	if isPrio {
		return append(prio, frame), bulk
	}
	return prio, append(bulk, frame)
}

// +checklocks:sess.mu
func (m *VQUICManager) installMigratedFramesLocked(
	sess *vquicSession,
	prio, bulk []vquicPendingFrame,
	migratedNextMsgID uint32,
	nowNano int64,
) bool {
	if migratedNextMsgID > sess.nextMsgID {
		sess.nextMsgID = migratedNextMsgID
	}
	for _, f := range prio {
		sess.priorityFrames = append(sess.priorityFrames, f)
		sess.priorityBytes += f.n
	}
	for _, f := range bulk {
		sess.pendingFrames = append(sess.pendingFrames, f)
		sess.pendingBytes += f.n
	}
	scheduleTX := false
	hasMigrated := len(prio) > 0 || len(bulk) > 0
	if hasMigrated && !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	return scheduleTX
}

// enqueueEarlyInboundWake schedules the endpoint's authLoop worker to drain
// sess.earlyInbound even if no subsequent live 1-RTT packet arrives.
func (m *VQUICManager) enqueueEarlyInboundWake(sess *vquicSession, remote netip.AddrPort) {
	rt := m.runtimeState.Load()
	if rt == nil || m.closing.Load() || len(rt.authQueues) == 0 {
		return
	}
	workerIdx := vquicRemoteWorkerIdx(remote, len(rt.authQueues))
	q := rt.authQueues[workerIdx]
	select {
	case q <- vquicInboundJob{earlySess: sess, remote: remote}:
		if m.closing.Load() {
			drainVQUICAuthQueue(q)
		}
	default:
	}
}

// detachOutboundTracker detaches an unsuccessful outbound handshake tracker and
// wipes any buffered early packets so handleShortHeader never pushes into an
// orphaned replyCh.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) detachOutboundTracker(
	tracker *vquicOutboundHandshake,
	zeroSCID bool,
	localSCID [dataplanevquic.ConnIDLen]byte,
	remoteAddr netip.AddrPort,
) {
	if tracker == nil {
		return
	}
	m.mu.Lock()
	if zeroSCID {
		key := vquicZeroCIDKey{remote: remoteAddr, socketGen: tracker.socketGen}
		if m.outboundByRemote[key] == tracker {
			delete(m.outboundByRemote, key)
		}
	} else {
		delete(m.outboundBySCID, localSCID)
	}
	m.syncOutboundPendingCountLocked()
	m.mu.Unlock()
	tracker.mu.Lock()
	tracker.detached = true
drain:
	for {
		select {
		case pkt := <-tracker.replyCh:
			clear(pkt)
		default:
			break drain
		}
	}
	tracker.mu.Unlock()
}

// detachAndDrainOutboundTrackerLocked atomically removes tracker from outbound
// lookup maps (after sess has already been registered under m.mu), marks it
// detached under tracker.mu, and moves any already-buffered replyCh packets
// into sess.earlyInbound so they execute strictly ahead of live 1-RTT traffic.
//
// +checklocks:m.mu
func (m *VQUICManager) detachAndDrainOutboundTrackerLocked(
	sess *vquicSession,
	tracker *vquicOutboundHandshake,
	zeroSCID bool,
	localSCID [dataplanevquic.ConnIDLen]byte,
	remoteAddr netip.AddrPort,
) {
	if tracker == nil {
		return
	}
	if zeroSCID {
		key := vquicZeroCIDKey{remote: remoteAddr, socketGen: tracker.socketGen}
		if m.outboundByRemote[key] == tracker {
			delete(m.outboundByRemote, key)
		}
	} else {
		delete(m.outboundBySCID, localSCID)
	}
	m.syncOutboundPendingCountLocked()
	tracker.mu.Lock()
	tracker.detached = true
	var drained [vquicMaxEarlyServerPackets][]byte
	n := 0
drain:
	for n < len(drained) {
		select {
		case pkt := <-tracker.replyCh:
			drained[n] = pkt
			n++
		default:
			break drain
		}
	}
	tracker.mu.Unlock()
	if n == 0 {
		return
	}
	sess.mu.Lock()
	if !sess.closed {
		sess.earlyInbound = append(sess.earlyInbound, drained[:n]...)
		sess.hasEarlyInbound.Store(true)
		sess.nextWorkNano.Store(0)
	} else {
		for i := range n {
			clear(drained[i])
		}
	}
	sess.mu.Unlock()
}
