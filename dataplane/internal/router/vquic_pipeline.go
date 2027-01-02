package router

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
)

type vquicInboundJob struct {
	lease     *pool.Lease
	earlySess *vquicSession
	remote    netip.AddrPort
	socketGen uint64
	n         int
}

type vquicDispatchItem struct {
	lease *pool.Lease
	n     int
	peer  foundation.Hash
}

type vquicEgressPacket struct {
	lease     *pool.Lease
	remote    netip.AddrPort
	socketGen uint64
	n         int
}

type vquicEgressRing struct {
	mu sync.Mutex
	// +checklocks:mu
	buf []vquicEgressPacket
	// +checklocks:mu
	head int
	// +checklocks:mu
	count int
	// +checklocks:mu
	txBuf []*vquicSession
	// +checklocks:mu
	txHead int
	// +checklocks:mu
	txCount int
	// +checklocks:mu
	closed bool
	notify chan struct{}
}

func newVQUICEgressRing(pktCap, txCap int) *vquicEgressRing {
	return &vquicEgressRing{
		buf:    make([]vquicEgressPacket, nextPowerOfTwo(max(pktCap, 1))),
		txBuf:  make([]*vquicSession, nextPowerOfTwo(max(txCap, 1))),
		notify: make(chan struct{}, 1),
	}
}

func (r *vquicEgressRing) pushBatch(pkts []vquicEgressPacket, overflow []vquicEgressPacket) ([]vquicEgressPacket, bool) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return overflow, true
	}
	wasIdle := r.count == 0 && r.txCount == 0
	mask := len(r.buf) - 1
	for _, pkt := range pkts {
		if pkt.lease == nil {
			continue
		}
		if r.count == len(r.buf) {
			overflow = append(overflow, pkt)
			continue
		}
		tail := (r.head + r.count) & mask
		r.buf[tail] = pkt
		r.count++
	}
	shouldNotify := wasIdle && r.count > 0
	r.mu.Unlock()
	if shouldNotify {
		select {
		case r.notify <- struct{}{}:
		default:
		}
	}
	return overflow, false
}

func (r *vquicEgressRing) pushTXSession(sess *vquicSession) (queued, closed bool) {
	if sess == nil {
		return false, false
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false, true
	}
	if r.txCount == len(r.txBuf) {
		r.mu.Unlock()
		return false, false
	}
	wasIdle := r.count == 0 && r.txCount == 0
	mask := len(r.txBuf) - 1
	tail := (r.txHead + r.txCount) & mask
	r.txBuf[tail] = sess
	r.txCount++
	r.mu.Unlock()
	if wasIdle {
		select {
		case r.notify <- struct{}{}:
		default:
		}
	}
	return true, false
}

func (r *vquicEgressRing) requeueTXSessions(sessions []*vquicSession, overflow []*vquicSession) ([]*vquicSession, bool) {
	if len(sessions) == 0 {
		return overflow, false
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return overflow, true
	}
	mask := len(r.txBuf) - 1
	for _, sess := range sessions {
		if sess == nil {
			continue
		}
		if r.txCount == len(r.txBuf) {
			overflow = append(overflow, sess)
			continue
		}
		tail := (r.txHead + r.txCount) & mask
		r.txBuf[tail] = sess
		r.txCount++
	}
	r.mu.Unlock()
	return overflow, false
}

func (r *vquicEgressRing) popBatch(dst []vquicEgressPacket) int {
	n, _ := r.popWork(dst, nil)
	return n
}

func (r *vquicEgressRing) popWork(pktDst []vquicEgressPacket, txDst []*vquicSession) (nPkts, nTX int) {
	r.mu.Lock()
	nPkts = min(len(pktDst), r.count)
	if nPkts > 0 {
		mask := len(r.buf) - 1
		for i := range nPkts {
			idx := (r.head + i) & mask
			pktDst[i] = r.buf[idx]
			r.buf[idx] = vquicEgressPacket{}
		}
		r.head = (r.head + nPkts) & mask
		r.count -= nPkts
	}
	// Skip popping dirty sessions when pre-sealed packets already fill the batch
	// so queued sessions do not churn unnecessarily through requeueTXSessions.
	if len(pktDst) == 0 || nPkts < len(pktDst) {
		nTX = min(len(txDst), r.txCount)
		if nTX > 0 {
			mask := len(r.txBuf) - 1
			for i := range nTX {
				idx := (r.txHead + i) & mask
				txDst[i] = r.txBuf[idx]
				r.txBuf[idx] = nil
			}
			r.txHead = (r.txHead + nTX) & mask
			r.txCount -= nTX
		}
	}
	r.mu.Unlock()
	return nPkts, nTX
}

func (r *vquicEgressRing) closeAndDrain() {
	r.mu.Lock()
	r.closed = true
	mask := len(r.buf) - 1
	for i := range r.count {
		idx := (r.head + i) & mask
		if r.buf[idx].lease != nil {
			r.buf[idx].lease.Release()
		}
		r.buf[idx] = vquicEgressPacket{}
	}
	r.head = 0
	r.count = 0
	txMask := len(r.txBuf) - 1
	for i := range r.txCount {
		idx := (r.txHead + i) & txMask
		r.txBuf[idx] = nil
	}
	r.txHead = 0
	r.txCount = 0
	r.mu.Unlock()
}

func vquicEgressWorkerCount() int {
	if parallelism.Deterministic() {
		return 1
	}
	return min(4, max(1, parallelism.CPUs()/2))
}

type vquicSessionSender struct {
	manager *VQUICManager
	peer    foundation.Hash
	session *vquicSession
}

func (m *VQUICManager) PreparedSession(peer foundation.Hash) (SessionSender, error) {
	sess := m.session(peer)
	if sess == nil || m.contextErr() != nil {
		return nil, ErrSessionUnavailable
	}
	return vquicSessionSender{manager: m, peer: peer, session: sess}, nil
}

func (s vquicSessionSender) Send(ctx context.Context, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.manager.contextErr() != nil || s.manager.session(s.peer) != s.session {
		return ErrSessionUnavailable
	}
	return s.manager.sendI2NP(ctx, s.session, message)
}

func (s vquicSessionSender) SendUnreliable(ctx context.Context, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.manager.contextErr() != nil || s.manager.session(s.peer) != s.session {
		return ErrSessionUnavailable
	}
	return s.manager.sendI2NPUnreliable(ctx, s.session, message)
}

func (m *VQUICManager) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return sendPreparedSession(ctx, m, peer, message)
}

// SendUnreliable sends message using RFC 9221 FrameDatagram (0x31) when the
// established VQUIC session negotiated datagram support and the encoded message
// fits in a single datagram; otherwise it falls back to reliable Send.
func (m *VQUICManager) SendUnreliable(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sess := m.session(peer)
	if sess == nil || m.contextErr() != nil {
		return ErrSessionUnavailable
	}
	return m.sendI2NPUnreliable(ctx, sess, message)
}

func (m *VQUICManager) sendI2NPUnreliable(ctx context.Context, sess *vquicSession, message foundation.I2NPMessage) error {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	totalLen := foundation.I2NPTransportHeaderLen + len(message.Payload)
	if !sess.datagramCapable || totalLen > vquicMaxUnreliableDatagram {
		return m.sendI2NP(ctx, sess, message)
	}
	frameLen := 1 + dataplanevquic.VarIntLen(uint64(totalLen)) + totalLen
	nowNano := m.nowNano()

	sess.mu.Lock()
	if sess.closed || sess.draining || sess.sendCipher == nil {
		sess.mu.Unlock()
		return ErrSessionUnavailable
	}
	queuedCount := len(sess.unreliableFrames) - sess.unreliableHead
	effBytes := min(sess.maxUnreliableBytes(), max(vquicMaxUnreliableBytes, sess.cwnd/4))
	effFrames := min(sess.maxUnreliableFrames(), max(vquicMaxUnreliableFrames, effBytes/vquicShapedTargetPayload))
	if sess.unreliableBytes+frameLen > effBytes || queuedCount >= effFrames {
		sess.mu.Unlock()
		if m.metrics != nil {
			m.metrics.IncTransportVQUICUnreliableDrops()
		}
		return nil
	}
	lease, ok := pool.AcquireLease(frameLen)
	if !ok {
		sess.mu.Unlock()
		if m.metrics != nil {
			m.metrics.IncTransportVQUICUnreliableDrops()
		}
		return nil
	}
	buf, ok := lease.Bytes(frameLen)
	if !ok {
		lease.Release()
		sess.mu.Unlock()
		if m.metrics != nil {
			m.metrics.IncTransportVQUICUnreliableDrops()
		}
		return nil
	}
	var i2npHdr [foundation.I2NPTransportHeaderLen]byte
	i2npHdr[0] = uint8(message.Header.Type)
	binary.BigEndian.PutUint32(i2npHdr[1:5], message.Header.ID)
	binary.BigEndian.PutUint32(i2npHdr[5:9], uint32(message.Header.Expiration/1000))
	dst := buf[:0]
	dst = append(dst, dataplanevquic.FrameDatagramLen)
	dst = dataplanevquic.AppendVarInt(dst, uint64(totalLen))
	dst = append(dst, i2npHdr[:]...)
	dst = append(dst, message.Payload...)
	sess.unreliableFrames = append(sess.unreliableFrames, vquicPendingFrame{lease: lease, n: len(dst)})
	sess.unreliableBytes += len(dst)

	sess.lastAppActivityNano = nowNano
	scheduleTX := false
	if !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()

	if scheduleTX {
		m.scheduleSessionTX(sess)
	}
	if m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(totalLen))
	}
	return nil
}

func isVQUICPriorityType(msgType foundation.I2NPMessageType) bool {
	switch msgType {
	case foundation.I2NPTunnelData, foundation.I2NPGarlic, foundation.I2NPTunnelGateway:
		// Route all TunnelGateway payloads through the FIFO bulk queue regardless
		// of size so small ExistingSession replies cannot overtake a preceding
		// multi-fragment NewSessionReply on the same tunnel.
		return false
	default:
		return true
	}
}

func isVQUICPriorityMessage(message foundation.I2NPMessage) bool {
	return isVQUICPriorityType(message.Header.Type)
}

func (m *VQUICManager) targetPayload() int {
	if m.padSmallPackets {
		return vquicShapedTargetPayload
	}
	return vquicTargetPayload
}

func (m *VQUICManager) targetPayloadForSession(sess *vquicSession) int {
	if !m.padSmallPackets {
		return vquicTargetPayload
	}
	if sess != nil && sess.zeroPeerCID {
		return vquicShapedZeroPeerTargetPayload
	}
	return vquicShapedTargetPayload
}

func (m *VQUICManager) maxFragPayload() int {
	if m.padSmallPackets {
		return vquicShapedMaxFragPayload
	}
	return vquicMaxFragPayload
}

func (m *VQUICManager) sendI2NP(ctx context.Context, sess *vquicSession, message foundation.I2NPMessage) error {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	totalLen := foundation.I2NPTransportHeaderLen + len(message.Payload)
	if totalLen > 0xffff {
		return foundation.I2NPErrPayloadTooLarge
	}

	var i2npHdr [foundation.I2NPTransportHeaderLen]byte
	i2npHdr[0] = uint8(message.Header.Type)
	binary.BigEndian.PutUint32(i2npHdr[1:5], message.Header.ID)
	binary.BigEndian.PutUint32(i2npHdr[5:9], uint32(message.Header.Expiration/1000))
	priority := isVQUICPriorityMessage(message)

	// Wait for BDP-bounded queue budget honoring ctx.Done() so standing queue
	// delay stays bounded instead of inflating Streaming/probe RTTs.
	var nowNano int64
	for {
		nowNano = m.nowNano()
		sess.mu.Lock()
		if sess.closed || sess.draining || sess.sendCipher == nil {
			sess.mu.Unlock()
			return ErrSessionUnavailable
		}
		if priority {
			queuedCount := len(sess.priorityFrames) - sess.priorityHead
			if sess.priorityBytes+totalLen <= vquicMaxPriorityBytes && queuedCount < vquicMaxPriorityFrames {
				break
			}
		} else {
			maxBytes, maxFrames := sess.bulkQueueLimitsLocked()
			queuedCount := len(sess.pendingFrames) - sess.pendingHead
			queueEmpty := sess.pendingBytes == 0 && queuedCount == 0
			withinBudget := sess.pendingBytes+totalLen <= maxBytes && queuedCount < maxFrames
			if queueEmpty || withinBudget {
				break
			}
		}
		waitCh := sess.spaceWaitChLocked()
		sess.mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// Encode compact FrameI2NPSingle (2-3B overhead) if it fits in one MTU,
	// otherwise slice into FrameI2NPFrag chunks directly inside pooled slabs.
	maxSingle := m.targetPayload() - 32 // leave headroom for piggybacked ACK
	maxFrag := m.maxFragPayload()
	appendFrame := func(frame vquicPendingFrame) {
		if priority {
			sess.priorityFrames = append(sess.priorityFrames, frame)
			sess.priorityBytes += frame.n
			return
		}
		sess.pendingFrames = append(sess.pendingFrames, frame)
		sess.pendingBytes += frame.n
	}
	if totalLen <= maxSingle {
		frameLen := 1 + dataplanevquic.VarIntLen(uint64(totalLen)) + totalLen
		lease, ok := pool.AcquireLease(frameLen)
		if !ok {
			sess.mu.Unlock()
			return ErrVQUICSession
		}
		buf, ok := lease.Bytes(frameLen)
		if !ok {
			lease.Release()
			sess.mu.Unlock()
			return ErrVQUICSession
		}
		dst := buf[:0]
		dst = append(dst, dataplanevquic.FrameI2NPSingle)
		dst = dataplanevquic.AppendVarInt(dst, uint64(totalLen))
		dst = append(dst, i2npHdr[:]...)
		dst = append(dst, message.Payload...)
		appendFrame(vquicPendingFrame{lease: lease, n: len(dst)})
	} else {
		sess.nextMsgID++
		msgID := sess.nextMsgID
		for offset := 0; offset < totalLen; offset += maxFrag {
			chunkLen := min(maxFrag, totalLen-offset)
			frameLen := 1 + 10 + chunkLen
			lease, ok := pool.AcquireLease(frameLen)
			if !ok {
				sess.mu.Unlock()
				return ErrVQUICSession
			}
			buf, ok := lease.Bytes(frameLen)
			if !ok {
				lease.Release()
				sess.mu.Unlock()
				return ErrVQUICSession
			}
			buf[0] = dataplanevquic.FrameI2NPFrag
			binary.BigEndian.PutUint32(buf[1:5], msgID)
			binary.BigEndian.PutUint16(buf[5:7], uint16(totalLen))
			binary.BigEndian.PutUint16(buf[7:9], uint16(offset))
			binary.BigEndian.PutUint16(buf[9:11], uint16(chunkLen))
			writeVQUICSlice(buf[11:11+chunkLen], i2npHdr[:], message.Payload, offset)
			appendFrame(vquicPendingFrame{lease: lease, n: frameLen})
		}
	}

	sess.lastAppActivityNano = nowNano
	scheduleTX := false
	wakePaced := false
	if !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	} else if priority && sess.txQueued {
		sess.paceWakeNow.Store(true)
		wakePaced = true
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()

	if scheduleTX {
		m.scheduleSessionTX(sess)
	} else if wakePaced {
		m.wakeEgressRing(sess)
	}
	if m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(totalLen))
	}
	return nil
}

func writeVQUICSlice(dst, hdr, body []byte, offset int) {
	if offset < len(hdr) {
		n := copy(dst, hdr[offset:])
		copy(dst[n:], body)
		return
	}
	copy(dst, body[offset-len(hdr):])
}

// +checklocks:sess.mu
func (m *VQUICManager) sealStandaloneACKLocked(sess *vquicSession, ackPayload []byte, nowNano int64) (vquicEgressPacket, error) {
	defer func() {
		clear(ackPayload)
	}()
	origLen := len(ackPayload)
	padLen := 0
	if m.padSmallPackets {
		pnLen := dataplanevquic.ChoosePNLen(sess.nextSendPN, sess.oldestUnackedPNLocked())
		minPlain := max(4-pnLen+dataplanevquic.HeaderSampleBytes-dataplanevquic.AEADTagLen, 1)
		hdrOverhead := 1 + len(sess.peerCIDSlice()) + pnLen + dataplanevquic.AEADTagLen
		ackWireLen := hdrOverhead + max(origLen, minPlain)
		maxAmpWire := min(uint64(vquicPadWireCeiling), sess.unackedRecvWireBytes*2)
		if maxAmpWire > uint64(ackWireLen) {
			maxPad := min(int(maxAmpWire-uint64(ackWireLen)), vquicPadPlainCeiling-origLen)
			if maxPad > 0 {
				padLen = sess.shaper.NextACKPadLen(maxPad)
			}
		}
	}
	ackPkt, ackErr := m.sealShortHeaderWithModePaddedToLocked(sess, ackPayload, padLen, nil, vquicTrackNone, sess.remote, nowNano)
	if ackErr != nil {
		return vquicEgressPacket{}, ackErr
	}
	sess.clearACKPendingLocked()
	return ackPkt, nil
}

// +checklocks:sess.mu
func (m *VQUICManager) prepareTXACKLocked(
	sess *vquicSession,
	plainBuf []byte,
	firstFrameLen int,
	maxTargetPlain int,
	nowNano int64,
	dst []vquicEgressPacket,
	maxPlain *int,
) (plain []byte, nextDst []vquicEgressPacket, piggybacked bool, stop bool) {
	plain = plainBuf[:0]
	if !sess.ackPending || len(sess.ackRanges) == 0 {
		return plain, dst, false, false
	}
	ackDelayUs := uint64(max((nowNano-sess.largestRecvAtNano)/1000, 0))
	plain = dataplanevquic.AppendACKRanges(plain, ackDelayUs, sess.ackRanges)
	if len(plain) == 0 {
		return plain, dst, false, false
	}
	if len(plain)+firstFrameLen <= maxTargetPlain {
		return plain, dst, true, false
	}
	ackPkt, ackErr := m.sealStandaloneACKLocked(sess, plain, nowNano)
	*maxPlain = max(*maxPlain, min(len(plain), len(plainBuf)))
	if ackErr != nil {
		return plainBuf[:0], dst, false, true
	}
	dst = append(dst, ackPkt)
	return plainBuf[:0], dst, false, len(dst) >= vquicBatchSize
}

func packVQUICFrameQueue(plain []byte, frames []vquicPendingFrame, head *int, totalBytes *int, packed *int, hasSingleton *bool, targetPayload int) []byte {
	for *head < len(frames) {
		f := &frames[*head]
		if f.singleton && *hasSingleton {
			break
		}
		if *packed > 0 && len(plain)+f.n > targetPayload {
			break
		}
		if data, ok := f.lease.Bytes(f.n); ok {
			plain = append(plain, data...)
			*packed++
			if f.singleton {
				*hasSingleton = true
			}
		}
		*totalBytes -= f.n
		f.release()
		frames[*head] = vquicPendingFrame{}
		*head++
	}
	return plain
}

// +checklocks:sess.mu
func (m *VQUICManager) nextTXPadLenLocked(sess *vquicSession, plainLen int, nowNano int64) int {
	if !m.padSmallPackets {
		return 0
	}
	if plainLen < vquicPadPlainCeiling {
		return sess.shaper.NextPadLen(nowNano, plainLen, vquicPadPlainCeiling-plainLen, vquicPadPlainCeiling, vquicPadSteadyMax, vquicPadPlainCeiling)
	}
	sess.shaper.RecordTX(nowNano)
	pnLen := dataplanevquic.ChoosePNLen(sess.nextSendPN, sess.oldestUnackedPNLocked())
	hdrOverhead := 1 + len(sess.peerCIDSlice()) + pnLen + dataplanevquic.AEADTagLen
	unpaddedWire := hdrOverhead + plainLen
	if unpaddedWire < vquicShapedBulkWireTarget {
		return vquicShapedBulkWireTarget - unpaddedWire
	}
	return 0
}

// +checklocks:sess.mu
func (m *VQUICManager) flushUnreliablePacketLocked(
	sess *vquicSession,
	plain, plainBuf []byte,
	targetPayload int,
	hasPiggybackedACK, wanPacing bool,
	nowNano int64,
	maxPlain *int,
	dst []vquicEgressPacket,
) ([]vquicEgressPacket, bool) {
	if !hasPiggybackedACK {
		if lease, frameLen, direct := sess.popSingleUnreliableForDirectSealLocked(targetPayload); direct {
			payload, bytesOK := lease.Bytes(frameLen)
			if !bytesOK {
				lease.ReleaseSensitive()
				return dst, true
			}
			padLen := m.nextTXPadLenLocked(sess, frameLen, nowNano)
			pkt, err := m.sealShortHeaderWithModePaddedToLocked(sess, payload, padLen, nil, vquicTrackUnreliable, sess.remote, nowNano)
			lease.ReleaseSensitive()
			if err != nil {
				return dst, false
			}
			dst = append(dst, pkt)
			if wanPacing {
				sess.advanceWANPacingLocked(pkt.n)
			}
			return dst, true
		}
	}
	packed := 0
	hasSingleton := false
	plain = packVQUICFrameQueue(plain, sess.unreliableFrames, &sess.unreliableHead, &sess.unreliableBytes, &packed, &hasSingleton, targetPayload)
	if packed == 0 {
		*maxPlain = max(*maxPlain, min(len(plain), len(plainBuf)))
		if cap(plain) > len(plainBuf) {
			clear(plain)
		}
		return dst, true
	}
	padLen := m.nextTXPadLenLocked(sess, len(plain), nowNano)
	*maxPlain = max(*maxPlain, min(len(plain), len(plainBuf)))
	pkt, err := m.sealShortHeaderWithModePaddedToLocked(sess, plain, padLen, nil, vquicTrackUnreliable, sess.remote, nowNano)
	if cap(plain) > len(plainBuf) {
		clear(plain)
	}
	if err != nil {
		return dst, false
	}
	if hasPiggybackedACK {
		sess.clearACKPendingLocked()
	}
	dst = append(dst, pkt)
	if wanPacing {
		sess.advanceWANPacingLocked(pkt.n)
	}
	return dst, true
}

// +checklocks:sess.mu
func (m *VQUICManager) flushSessionTXLocked(sess *vquicSession, nowNano int64, dst []vquicEgressPacket) []vquicEgressPacket {
	if sess.closed || sess.sendCipher == nil {
		return dst
	}
	plainBuf := sess.txPlainBuf[:]
	maxPlain := 0
	startLen := len(dst)
	sameRemoteTail := 0
	if m.padSmallPackets {
		for i := len(dst) - 1; i >= 0; i-- {
			if dst[i].remote != sess.remote || dst[i].socketGen != sess.socketGen {
				break
			}
			sameRemoteTail++
		}
	}
	wanPacing := sess.isWANPacingActiveLocked()
	burstAllowanceNano := int64(0)
	if wanPacing {
		burstAllowanceNano = sess.wanBurstAllowanceNanoLocked()
		if sess.nextPaceNano < nowNano {
			sess.nextPaceNano = nowNano
		}
	}
	maxInFlight := sess.maxInFlightCap()
	targetPayload := m.targetPayloadForSession(sess)
	for sess.hasPendingTXLocked() && len(dst) < vquicBatchSize {
		if m.padSmallPackets && sameRemoteTail+(len(dst)-startLen) >= vquicShapedMaxBurstPackets {
			break
		}
		if sess.inFlightActive >= maxInFlight {
			break
		}
		if sess.bytesInFlight >= sess.cwnd && sess.bytesInFlight > 0 {
			break
		}
		isPriority := sess.priorityHead < len(sess.priorityFrames)
		hasReliableBulk := sess.pendingHead < len(sess.pendingFrames)
		isUnreliable := !isPriority && !hasReliableBulk && sess.unreliableHead < len(sess.unreliableFrames)
		if !isPriority && wanPacing && burstAllowanceNano > 0 && sess.nextPaceNano >= nowNano+burstAllowanceNano {
			break
		}
		firstFrameLen := sess.nextPendingFrameLenLocked(isPriority, isUnreliable)
		var plain []byte
		var hasPiggybackedACK, stop bool
		plain, dst, hasPiggybackedACK, stop = m.prepareTXACKLocked(sess, plainBuf, firstFrameLen, targetPayload, nowNano, dst, &maxPlain)
		if stop || (m.padSmallPackets && sameRemoteTail+(len(dst)-startLen) >= vquicShapedMaxBurstPackets) {
			break
		}
		allowBulk := !wanPacing || burstAllowanceNano <= 0 || sess.nextPaceNano < nowNano+burstAllowanceNano
		var pkt vquicEgressPacket
		var err error
		if isUnreliable {
			var ok bool
			dst, ok = m.flushUnreliablePacketLocked(sess, plain, plainBuf, targetPayload, hasPiggybackedACK, wanPacing, nowNano, &maxPlain, dst)
			if !ok {
				break
			}
			continue
		}
		if !hasPiggybackedACK {
			if lease, frameLen, direct := sess.popSingleFrameForDirectSealLocked(isPriority, allowBulk, targetPayload); direct {
				payload, bytesOK := lease.Bytes(frameLen)
				if !bytesOK {
					lease.ReleaseSensitive()
					continue
				}
				padLen := m.nextTXPadLenLocked(sess, frameLen, nowNano)
				pkt, err = m.sealShortHeaderWithModePaddedToLocked(sess, payload, padLen, lease, vquicTrackReliable, sess.remote, nowNano)
				if err != nil {
					break
				}
				dst = append(dst, pkt)
				if wanPacing && !isPriority {
					sess.advanceWANPacingLocked(pkt.n)
				}
				continue
			}
		}
		packed := 0
		hasSingleton := false
		plain = packVQUICFrameQueue(plain, sess.priorityFrames, &sess.priorityHead, &sess.priorityBytes, &packed, &hasSingleton, targetPayload)
		if allowBulk {
			plain = packVQUICFrameQueue(plain, sess.pendingFrames, &sess.pendingHead, &sess.pendingBytes, &packed, &hasSingleton, targetPayload)
		}
		if packed == 0 {
			maxPlain = max(maxPlain, min(len(plain), len(plainBuf)))
			if cap(plain) > len(plainBuf) {
				clear(plain)
			}
			continue
		}
		padLen := m.nextTXPadLenLocked(sess, len(plain), nowNano)
		maxPlain = max(maxPlain, min(len(plain), len(plainBuf)))
		pkt, err = m.sealShortHeaderPaddedLocked(sess, plain, padLen, true, nowNano)
		if cap(plain) > len(plainBuf) {
			clear(plain)
		}
		if err != nil {
			break
		}
		if hasPiggybackedACK {
			sess.clearACKPendingLocked()
		}
		dst = append(dst, pkt)
		if wanPacing && !isPriority {
			sess.advanceWANPacingLocked(pkt.n)
		}
	}
	if maxPlain > 0 {
		clear(plainBuf[:min(maxPlain, len(plainBuf))])
	}
	if sess.priorityHead > 0 && (sess.priorityHead == len(sess.priorityFrames) || sess.priorityHead >= 64) {
		remaining := copy(sess.priorityFrames, sess.priorityFrames[sess.priorityHead:])
		clear(sess.priorityFrames[remaining:])
		sess.priorityFrames = sess.priorityFrames[:remaining]
		sess.priorityHead = 0
	}
	if sess.pendingHead > 0 && (sess.pendingHead == len(sess.pendingFrames) || sess.pendingHead >= 128) {
		remaining := copy(sess.pendingFrames, sess.pendingFrames[sess.pendingHead:])
		clear(sess.pendingFrames[remaining:])
		sess.pendingFrames = sess.pendingFrames[:remaining]
		sess.pendingHead = 0
	}
	if sess.unreliableHead > 0 && (sess.unreliableHead == len(sess.unreliableFrames) || sess.unreliableHead >= 128) {
		remaining := copy(sess.unreliableFrames, sess.unreliableFrames[sess.unreliableHead:])
		clear(sess.unreliableFrames[remaining:])
		sess.unreliableFrames = sess.unreliableFrames[:remaining]
		sess.unreliableHead = 0
	}
	maxBulkBytes, maxBulkFrames := sess.bulkQueueLimitsLocked()
	bulkSpace := sess.pendingBytes < maxBulkBytes && (len(sess.pendingFrames)-sess.pendingHead) < maxBulkFrames
	prioSpace := sess.priorityBytes < vquicMaxPriorityBytes && (len(sess.priorityFrames)-sess.priorityHead) < vquicMaxPriorityFrames
	if bulkSpace || prioSpace {
		sess.notifySpaceLocked()
	}
	return dst
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderLocked(sess *vquicSession, payload []byte, trackReliable bool, nowNano int64) (vquicEgressPacket, error) {
	return m.sealShortHeaderPaddedLocked(sess, payload, 0, trackReliable, nowNano)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderPaddedLocked(sess *vquicSession, payload []byte, padLen int, trackReliable bool, nowNano int64) (vquicEgressPacket, error) {
	if sess.closed || sess.sendCipher == nil {
		return vquicEgressPacket{}, ErrSessionUnavailable
	}
	if !trackReliable {
		return m.sealShortHeaderWithModePaddedToLocked(sess, payload, padLen, nil, vquicTrackNone, sess.remote, nowNano)
	}
	if sess.inFlightActive >= sess.maxInFlightCap() {
		return vquicEgressPacket{}, ErrVQUICSession
	}
	retxLease, ok := pool.AcquireLease(len(payload))
	if !ok {
		return vquicEgressPacket{}, ErrVQUICSession
	}
	retxBuf, ok := retxLease.Bytes(len(payload))
	if !ok {
		retxLease.Release()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	copy(retxBuf, payload)
	return m.sealShortHeaderWithModePaddedToLocked(sess, retxBuf, padLen, retxLease, vquicTrackReliable, sess.remote, nowNano)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderWithRetxToLocked(sess *vquicSession, payload []byte, retxLease *pool.Lease, dstRemote netip.AddrPort, nowNano int64) (vquicEgressPacket, error) {
	mode := vquicTrackNone
	if retxLease != nil {
		mode = vquicTrackReliable
	}
	return m.sealShortHeaderWithModePaddedToLocked(sess, payload, 0, retxLease, mode, dstRemote, nowNano)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderWithModeToLocked(sess *vquicSession, payload []byte, retxLease *pool.Lease, mode vquicTrackMode, dstRemote netip.AddrPort, nowNano int64) (vquicEgressPacket, error) {
	return m.sealShortHeaderWithModePaddedToLocked(sess, payload, 0, retxLease, mode, dstRemote, nowNano)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderWithModePaddedToLocked(sess *vquicSession, payload []byte, padLen int, retxLease *pool.Lease, mode vquicTrackMode, dstRemote netip.AddrPort, nowNano int64) (vquicEgressPacket, error) {
	releaseRetx := func() {
		if retxLease != nil {
			retxLease.ReleaseSensitive()
		}
	}
	if sess.closed || sess.sendCipher == nil {
		releaseRetx()
		return vquicEgressPacket{}, ErrSessionUnavailable
	}
	if padLen < 0 {
		padLen = 0
	}
	if len(payload) > math.MaxUint16 || padLen > math.MaxUint16-len(payload) {
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	peerCID := sess.peerCIDSlice()
	pnLen := dataplanevquic.ChoosePNLen(sess.nextSendPN, sess.oldestUnackedPNLocked())
	hdrOverhead := 1 + len(peerCID) + pnLen + dataplanevquic.AEADTagLen
	paddedPlain := len(payload) + padLen
	wireCap := hdrOverhead + max(paddedPlain, 16)
	if wireCap > math.MaxUint16 {
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	if mode != vquicTrackNone && sess.inFlightActive >= sess.maxInFlightCap() {
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	if sess.sendBytesPhase >= sess.keyPhaseTarget {
		next, err := sess.sendCipher.NextKeyPhase()
		if err != nil {
			releaseRetx()
			return vquicEgressPacket{}, err
		}
		sess.sendCipher.Wipe()
		sess.sendCipher = next
		sess.sendBytesPhase = 0
		sess.keyPhaseTarget = nextVQUICKeyPhaseTarget()
	}
	pn := sess.nextSendPN
	sess.nextSendPN++

	wireLease, ok := pool.AcquireLease(wireCap)
	if !ok {
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	wireBuf, ok := wireLease.Bytes(wireCap)
	if !ok {
		wireLease.Release()
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	wire, err := dataplanevquic.BuildShortHeaderPacketSlicePaddedTo(wireBuf[:0], peerCID, pn, pnLen, sess.sendCipher.KeyPhase(), payload, padLen, sess.sendCipher)
	if err != nil {
		wireLease.Release()
		releaseRetx()
		return vquicEgressPacket{}, err
	}
	if len(wire) > hdrOverhead {
		sess.sendBytesPhase += uint64(len(wire) - hdrOverhead)
	}
	sess.totalBytes += uint64(len(wire))
	if mode != vquicTrackNone {
		if mode == vquicTrackReliable {
			sess.lastActivityNano = nowNano
		}
		pto := sess.currentPTOLocked()
		entry := vquicInFlightEntry{
			payloadLease: retxLease,
			pn:           pn,
			sentAtNano:   nowNano,
			nextSendNano: nowNano + int64(pto),
			payloadLen:   uint16(len(payload)),
			wireLen:      uint16(len(wire)),
			unreliable:   mode == vquicTrackUnreliable,
		}
		if !sess.pushInFlightLocked(entry) {
			releaseRetx()
			wireLease.Release()
			return vquicEgressPacket{}, ErrVQUICSession
		}
		sess.bytesInFlight += len(wire)
	}
	return vquicEgressPacket{lease: wireLease, n: len(wire), remote: dstRemote, socketGen: sess.socketGen}, nil
}

func (m *VQUICManager) wakeEgressRing(sess *vquicSession) {
	if m.closing.Load() {
		return
	}
	rt := m.runtimeState.Load()
	ring := m.egressRingForSession(rt, sess)
	if ring == nil {
		return
	}
	select {
	case ring.notify <- struct{}{}:
	default:
	}
}

func (m *VQUICManager) scheduleSessionTX(sess *vquicSession) {
	rt := m.runtimeState.Load()
	if m.closing.Load() {
		return
	}
	ring := m.egressRingForSession(rt, sess)
	if ring == nil {
		sess.mu.Lock()
		sess.txQueued = false
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
		sess.mu.Unlock()
		return
	}
	queued, closed := ring.pushTXSession(sess)
	if closed || m.closing.Load() {
		if m.closing.Load() {
			ring.closeAndDrain()
		}
		return
	}
	if queued {
		return
	}
	// Never seal pending TX frames inline outside egressLoop: concurrent sealing
	// across goroutines can emit higher packet numbers onto the wire ahead of
	// earlier sealed packets still waiting to be enqueued. Clear txQueued so
	// maintenanceLoop re-schedules the session onto egressLoop once ring space
	// frees up.
	sess.mu.Lock()
	sess.txQueued = false
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
}

func releaseVQUICEgressPackets(pkts []vquicEgressPacket) {
	for _, pkt := range pkts {
		if pkt.lease != nil {
			pkt.lease.Release()
		}
	}
}

func (m *VQUICManager) enqueueEgressBatch(sess *vquicSession, pkts []vquicEgressPacket) {
	if len(pkts) == 0 {
		return
	}
	rt := m.runtimeState.Load()
	ring := m.egressRingForSession(rt, sess)
	if m.closing.Load() || ring == nil {
		releaseVQUICEgressPackets(pkts)
		return
	}
	var overflowScratch [vquicBatchSize]vquicEgressPacket
	overflow, closed := ring.pushBatch(pkts, overflowScratch[:0])
	if closed {
		releaseVQUICEgressPackets(pkts)
		return
	}
	if m.closing.Load() {
		releaseVQUICEgressPackets(overflow)
		ring.closeAndDrain()
		return
	}
	// Fallback to direct write if egress ring momentarily saturated so
	// control/retransmit packets are never silently dropped.
	for _, pkt := range overflow {
		if data, ok := pkt.lease.Bytes(pkt.n); ok {
			_ = m.writeUDPGen(pkt.remote, pkt.socketGen, data)
		}
		pkt.lease.Release()
	}
}

func (m *VQUICManager) sendCloseFrame(sess *vquicSession) {
	nowNano := m.nowNano()
	var buf [2]byte
	payload := dataplanevquic.AppendCloseFrame(buf[:0])
	sess.mu.Lock()
	pkt, err := m.sealShortHeaderLocked(sess, payload, false, nowNano)
	sess.mu.Unlock()
	if err == nil && pkt.lease != nil {
		if data, ok := pkt.lease.Bytes(pkt.n); ok {
			_ = m.writeUDPGen(pkt.remote, pkt.socketGen, data)
		}
		pkt.lease.Release()
	}
}

func (m *VQUICManager) enqueuePriorityFrame(sess *vquicSession, frame []byte) {
	if sess == nil || len(frame) == 0 {
		return
	}
	lease, ok := pool.AcquireLease(len(frame))
	if !ok {
		return
	}
	dst, ok := lease.Bytes(len(frame))
	if !ok {
		lease.Release()
		return
	}
	copy(dst, frame)
	nowNano := m.nowNano()
	scheduleTX := false
	wakePaced := false
	sess.mu.Lock()
	if sess.closed || sess.sendCipher == nil {
		sess.mu.Unlock()
		lease.ReleaseSensitive()
		return
	}
	sess.priorityFrames = append(sess.priorityFrames, vquicPendingFrame{lease: lease, n: len(frame)})
	sess.priorityBytes += len(frame)
	if !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	} else if sess.txQueued {
		sess.paceWakeNow.Store(true)
		wakePaced = true
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
	if scheduleTX {
		m.scheduleSessionTX(sess)
	} else if wakePaced {
		m.wakeEgressRing(sess)
	}
}

func vquicRemoteWorkerIdx(remote netip.AddrPort, workers int) int {
	if workers <= 1 || !remote.IsValid() {
		return 0
	}
	h := uint32(remote.Port()) * 0x9e3779b1
	if addr := remote.Addr().Unmap(); addr.Is4() {
		a4 := addr.As4()
		h ^= binary.LittleEndian.Uint32(a4[:])
	} else if addr.Is6() {
		a16 := addr.As16()
		h ^= binary.LittleEndian.Uint32(a16[12:16]) ^ binary.LittleEndian.Uint32(a16[8:12])
	}
	h ^= h >> 16
	return int(h % uint32(workers))
}

func (m *VQUICManager) enqueueInboundLease(lease *pool.Lease, n int, remote netip.AddrPort) {
	m.enqueueInboundLeaseGen(lease, n, remote, 0)
}

func (m *VQUICManager) enqueueInboundLeaseGen(lease *pool.Lease, n int, remote netip.AddrPort, socketGen uint64) {
	if lease == nil {
		return
	}
	rt := m.runtimeState.Load()
	if rt == nil || n < 16 || m.closing.Load() || len(rt.authQueues) == 0 {
		lease.Release()
		return
	}
	data, ok := lease.Bytes(n)
	if !ok {
		lease.Release()
		return
	}
	// Shard Short Header packets deterministically by remote endpoint so both
	// 8-byte DCID and Chrome-aligned 0-byte DCID sessions stay strictly ordered
	// on one auth worker with zero lock contention. Long Headers stay on worker 0
	// so multi-packet Chrome Initial fragments arrive sequentially.
	workerIdx := 0
	if data[0]&0x80 == 0 {
		workerIdx = vquicRemoteWorkerIdx(remote, len(rt.authQueues))
	}
	q := rt.authQueues[workerIdx]
	select {
	case q <- vquicInboundJob{lease: lease, n: n, remote: remote, socketGen: socketGen}:
		if m.closing.Load() {
			drainVQUICAuthQueue(q)
		}
	default:
		lease.Release()
	}
}

func (m *VQUICManager) readLoop(batchConn ssu2BatchCapabilities) {
	defer m.wg.Done()
	batch, err := dataplanessu2.NewBatch(vquicBatchSize, vquicMaxWireDatagram)
	if err != nil {
		m.recordError(err)
		_ = m.Close()
		return
	}
	pkts := batch.Packets()
	genSock, hasGen := batchConn.(connectedUDPGenSocket)
	var gens [vquicBatchSize]uint64
	for {
		var n int
		var readErr error
		if hasGen {
			n, readErr = genSock.ReadBatchGen(batch, gens[:])
		} else {
			n, readErr = batchConn.ReadBatch(batch)
		}
		for i := range n {
			p := &pkts[i]
			if p.Len < 16 {
				continue
			}
			lease, ok := pool.AcquireLease(p.Len)
			if !ok {
				continue
			}
			dst, ok := lease.Bytes(p.Len)
			if !ok {
				lease.Release()
				continue
			}
			copy(dst, p.Data[:p.Len])
			var gen uint64
			if hasGen {
				gen = gens[i]
			}
			m.enqueueInboundLeaseGen(lease, p.Len, p.Addr, gen)
		}
		if readErr != nil && !errors.Is(readErr, dataplanessu2.ErrDatagramTruncated) {
			if m.contextErr() == nil && !errors.Is(readErr, net.ErrClosed) {
				m.recordError(readErr)
				_ = m.Close()
			}
			return
		}
	}
}

func (m *VQUICManager) authLoop(ctx context.Context, in <-chan vquicInboundJob, dispatch chan<- vquicDispatchItem) {
	defer m.wg.Done()
	var parsed dataplanevquic.ParsedFrames
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-in:
			if job.earlySess != nil {
				m.drainEarlyInboundRecovered(job.earlySess, job.remote, &parsed, dispatch)
				continue
			}
			data, ok := job.lease.Bytes(job.n)
			if ok {
				m.handleDatagramGen(data, job.remote, job.socketGen, &parsed, dispatch)
			}
			job.lease.ReleaseSensitive()
		}
	}
}

func (m *VQUICManager) dispatchLoop(ctx context.Context, in <-chan vquicDispatchItem) {
	defer m.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-in:
			if data, ok := item.lease.Bytes(item.n); ok {
				m.handleVQUICI2NP(item.peer, data)
			}
			item.lease.ReleaseSensitive()
		}
	}
}

// +checklocks:sess.mu
func (m *VQUICManager) appendStandaloneACKLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if sess.closed || !sess.ackPending || len(sess.ackRanges) == 0 {
		return toSend
	}
	ackDelayUs := uint64(max((nowNano-sess.largestRecvAtNano)/1000, 0))
	ackPayload := dataplanevquic.AppendACKRanges(sess.txPlainBuf[:0], ackDelayUs, sess.ackRanges)
	if len(ackPayload) == 0 {
		return toSend
	}
	ackPkt, ackErr := m.sealStandaloneACKLocked(sess, ackPayload, nowNano)
	if ackErr != nil {
		return toSend
	}
	return append(toSend, ackPkt)
}

type vquicPacedEntry struct {
	sess    *vquicSession
	dueNano int64
}

// +checklocks:s.mu
func (s *vquicSession) canParkForPacingLocked() bool {
	if s.closed || s.sendCipher == nil || !s.hasPendingTXLocked() {
		return false
	}
	if s.priorityHead != len(s.priorityFrames) || s.inFlightActive >= s.maxInFlightCap() {
		return false
	}
	return s.bytesInFlight < s.cwnd || s.bytesInFlight == 0
}

func (m *VQUICManager) flushDirtySessionForEgress(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket, allowPacePark bool) ([]vquicEgressPacket, bool, int64) {
	before := len(toSend)
	sess.mu.Lock()
	sess.txQueued = false
	sess.paceWakeNow.Store(false)
	toSend = m.flushSessionTXLocked(sess, nowNano, toSend)
	// If CWND, in-flight cap, or pacing kept flushSessionTXLocked from emitting,
	// emit any threshold-due ACK that deferred piggybacking to egressLoop.
	if len(toSend) == before && len(toSend) < vquicBatchSize && sess.unackedRecvCount >= vquicDelayedACKThreshold {
		sameRemoteTail := 0
		if m.padSmallPackets {
			for i := len(toSend) - 1; i >= 0; i-- {
				if toSend[i].remote != sess.remote || toSend[i].socketGen != sess.socketGen {
					break
				}
				sameRemoteTail++
			}
		}
		if !m.padSmallPackets || sameRemoteTail < vquicShapedMaxBurstPackets {
			toSend = m.appendStandaloneACKLocked(sess, nowNano, toSend)
		}
	}
	needsRequeue := sess.canFlushTXNowLocked(nowNano)
	paceWakeNano := int64(0)
	if needsRequeue {
		sess.txQueued = true
	} else if allowPacePark && sess.canParkForPacingLocked() {
		if stalled, burst := sess.isWANPacingStalledLocked(nowNano); stalled {
			due := sess.nextPaceNano - burst/2
			if due <= nowNano {
				due = nowNano + int64(vquicMinPaceTimerWait)
			}
			if due-nowNano < int64(vquicMaintenanceTick) {
				sess.txQueued = true
				paceWakeNano = due
			}
		}
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
	return toSend, needsRequeue, paceWakeNano
}

func (m *VQUICManager) clearOverflowedTXSessions(overflow []*vquicSession) {
	for _, sess := range overflow {
		sess.mu.Lock()
		sess.txQueued = false
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
		sess.mu.Unlock()
	}
}

func drainDuePacedSessions(paced []vquicPacedEntry, nowNano int64, dst []*vquicSession) ([]vquicPacedEntry, int) {
	nDue := 0
	keep := 0
	for i := range paced {
		entry := paced[i]
		if nDue < len(dst) && (entry.dueNano <= nowNano || entry.sess.paceWakeNow.Swap(false)) {
			dst[nDue] = entry.sess
			nDue++
			continue
		}
		paced[keep] = entry
		keep++
	}
	clear(paced[keep:])
	return paced[:keep], nDue
}

func earliestPacedDueNano(paced []vquicPacedEntry) int64 {
	earliest := paced[0].dueNano
	for i := 1; i < len(paced); i++ {
		if paced[i].dueNano < earliest {
			earliest = paced[i].dueNano
		}
	}
	return earliest
}

func resetPaceTimer(timer **time.Timer, wait time.Duration) {
	if *timer == nil {
		*timer = time.NewTimer(wait)
		return
	}
	if !(*timer).Stop() {
		select {
		case <-(*timer).C:
		default:
		}
	}
	(*timer).Reset(wait)
}

func (m *VQUICManager) resolveEgressNowNano(cached int64) int64 {
	if cached != 0 {
		return cached
	}
	return m.nowNano()
}

func (m *VQUICManager) waitEgressWork(ctx context.Context, ring *vquicEgressRing, pacedSessions []vquicPacedEntry, loopNowNano int64, paceTimer **time.Timer) bool {
	if len(pacedSessions) == 0 {
		select {
		case <-ctx.Done():
			return false
		case <-ring.notify:
			return true
		}
	}
	nowNano := m.resolveEgressNowNano(loopNowNano)
	waitNano := max(earliestPacedDueNano(pacedSessions)-nowNano, int64(vquicMinPaceTimerWait))
	resetPaceTimer(paceTimer, time.Duration(waitNano))
	select {
	case <-ctx.Done():
		return false
	case <-ring.notify:
		return true
	case <-(*paceTimer).C:
		return true
	}
}

func (m *VQUICManager) flushEgressDirtySessions(
	nowNano int64,
	dirtySess []*vquicSession,
	toSend []vquicEgressPacket,
	requeue []*vquicSession,
	pacedSessions []vquicPacedEntry,
) ([]vquicEgressPacket, []*vquicSession, []vquicPacedEntry) {
	for i := range dirtySess {
		sess := dirtySess[i]
		dirtySess[i] = nil
		if sess == nil {
			continue
		}
		if len(toSend) >= vquicBatchSize {
			requeue = append(requeue, sess)
			continue
		}
		allowPark := len(pacedSessions) < vquicMaxParkedPacedSessions
		var needsRequeue bool
		var paceWakeNano int64
		toSend, needsRequeue, paceWakeNano = m.flushDirtySessionForEgress(sess, nowNano, toSend, allowPark)
		if needsRequeue {
			requeue = append(requeue, sess)
		} else if paceWakeNano > 0 {
			pacedSessions = append(pacedSessions, vquicPacedEntry{sess: sess, dueNano: paceWakeNano})
		}
	}
	return toSend, requeue, pacedSessions
}

func (m *VQUICManager) egressLoop(ctx context.Context, batchConn ssu2BatchCapabilities, ring *vquicEgressRing) {
	defer m.wg.Done()
	batch, err := dataplanessu2.NewBatch(vquicBatchSize, 1)
	if err != nil {
		return
	}
	pkts := batch.Packets()
	var popped [vquicBatchSize]vquicEgressPacket
	var dirtySess [8]*vquicSession
	var requeueScratch [8]*vquicSession
	var overflowScratch [8]*vquicSession
	var leases [vquicBatchSize]*pool.Lease
	var gens [vquicBatchSize]uint64
	pacedSessions := make([]vquicPacedEntry, 0, vquicMaxParkedPacedSessions)
	var paceTimer *time.Timer
	defer func() {
		if paceTimer != nil {
			paceTimer.Stop()
		}
		clear(pacedSessions)
	}()
	genSock, hasGen := batchConn.(connectedUDPGenSocket)
	for {
		nPaced := 0
		var loopNowNano int64
		if len(pacedSessions) > 0 {
			loopNowNano = m.nowNano()
			pacedSessions, nPaced = drainDuePacedSessions(pacedSessions, loopNowNano, dirtySess[:])
		}
		nPkts, nRingTX := ring.popWork(popped[:], dirtySess[nPaced:])
		nTX := nPaced + nRingTX
		if nPkts == 0 && nTX == 0 {
			if !m.waitEgressWork(ctx, ring, pacedSessions, loopNowNano, &paceTimer) {
				return
			}
			continue
		}
		toSend := popped[:nPkts]
		requeue := requeueScratch[:0]
		if nTX > 0 {
			nowNano := m.resolveEgressNowNano(loopNowNano)
			toSend, requeue, pacedSessions = m.flushEgressDirtySessions(nowNano, dirtySess[:nTX], toSend, requeue, pacedSessions)
		}
		count := 0
		for i := range toSend {
			pkt := toSend[i]
			popped[i] = vquicEgressPacket{}
			if pkt.lease == nil {
				continue
			}
			data, ok := pkt.lease.Bytes(pkt.n)
			if !ok || len(data) > vquicMaxWireDatagram {
				pkt.lease.Release()
				continue
			}
			pkts[count] = dataplanessu2.Datagram{
				Data: data,
				Len:  len(data),
				Addr: pkt.remote,
			}
			gens[count] = pkt.socketGen
			leases[count] = pkt.lease
			count++
		}
		if count > 0 {
			var written int
			var writeErr error
			if hasGen {
				written, writeErr = genSock.WriteBatchPrefixGen(batch, gens[:count], count)
			} else {
				written, writeErr = batchConn.WriteBatchPrefix(batch, count)
			}
			if writeErr != nil && !errors.Is(writeErr, net.ErrClosed) && m.logger != nil {
				m.logger.Debug("vquic egress batch write error", "written", written, "count", count, "error", writeErr)
			}
			for i := range count {
				pkts[i].Data = nil
				gens[i] = 0
				leases[i].Release()
				leases[i] = nil
			}
		}
		if len(requeue) > 0 {
			overflow, closed := ring.requeueTXSessions(requeue, overflowScratch[:0])
			if !closed && len(overflow) > 0 {
				m.clearOverflowedTXSessions(overflow)
			}
			clear(overflow)
			clear(requeue)
		}
	}
}

func (m *VQUICManager) handleDatagram(pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	m.handleDatagramGen(pkt, remote, 0, parsed, dispatch)
}

func (m *VQUICManager) handleDatagramGen(pkt []byte, remote netip.AddrPort, socketGen uint64, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryVQUICPacket, net.UDPAddrFromAddrPort(remote))
		}
	}()
	if pkt[0]&0x80 != 0 {
		// Copy Long Header handshake/fallback packets since callers may retain them asynchronously.
		owned := append([]byte(nil), pkt...)
		m.handleLongHeaderGen(owned, remote, socketGen)
		return
	}
	m.handleShortHeaderGen(pkt, remote, socketGen, parsed, dispatch)
}

func (m *VQUICManager) handleLongHeader(pkt []byte, remote netip.AddrPort) {
	m.handleLongHeaderGen(pkt, remote, 0)
}

func (m *VQUICManager) handleLongHeaderGen(pkt []byte, remote netip.AddrPort, socketGen uint64) {
	pktType, version, dcid, _, ok := dataplanevquic.PeekLongHeader(pkt)
	if !ok || version != dataplanevquic.QUICVersion1 {
		if !m.outboundOnly {
			m.forwardFallback(remote, "", pkt)
		}
		return
	}
	var dcidArr [dataplanevquic.ConnIDLen]byte
	hasDCID := len(dcid) == dataplanevquic.ConnIDLen
	if hasDCID {
		copy(dcidArr[:], dcid)
	}
	switch pktType {
	case dataplanevquic.PacketTypeInitial:
		if outbound := m.lookupOutboundHandshake(hasDCID, dcidArr, len(dcid), remote, socketGen); outbound != nil {
			select {
			case outbound.serverFlightCh <- pkt:
			default:
			}
			return
		}
		if !m.outboundOnly {
			m.handleInboundInitial(pkt, remote)
		}
	case dataplanevquic.PacketTypeHandshake:
		if outbound := m.lookupOutboundHandshake(hasDCID, dcidArr, len(dcid), remote, socketGen); outbound != nil {
			select {
			case outbound.serverFlightCh <- pkt:
			default:
			}
			return
		}
		if !m.outboundOnly {
			if hasDCID && m.handleInboundFinished(dcidArr, pkt, remote) {
				return
			}
			m.forwardExistingFallback(remote, pkt)
		}
	default:
		if !m.outboundOnly {
			m.forwardExistingFallback(remote, pkt)
		}
	}
}

func normalizeVQUICRemote(remote netip.AddrPort) netip.AddrPort {
	if !remote.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
}

func (m *VQUICManager) handleShortHeader(pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	m.handleShortHeaderGen(pkt, remote, 0, parsed, dispatch)
}

func (m *VQUICManager) handleShortHeaderGen(pkt []byte, remote netip.AddrPort, socketGen uint64, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	if len(pkt) < 1+4+dataplanevquic.HeaderSampleBytes {
		if !m.outboundOnly {
			m.forwardExistingFallback(remote, pkt)
		}
		return
	}
	var sess *vquicSession
	var outbound *vquicOutboundHandshake
	var pendingProbe *vquicPendingProbe

	// Linearized lock-free fast path: load pending counts BEFORE sessionMaps
	// snapshot (matching writer's publishSessionMapsLocked-before-decrement).
	noPending := m.outboundPendingCount.Load() == 0 && m.pendingProbeCount.Load() == 0
	snap := m.sessionMaps.Load()
	if snap != nil {
		if len(pkt) >= 1+dataplanevquic.ConnIDLen+4+dataplanevquic.HeaderSampleBytes {
			var dcid [dataplanevquic.ConnIDLen]byte
			copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
			sess = snap.byCID[dcid]
		}
		if sess == nil && noPending && remote.IsValid() {
			normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			sess = snap.byRemote[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]
		}
	}
	if sess == nil && (!noPending || snap == nil) {
		m.mu.RLock()
		if len(pkt) >= 1+dataplanevquic.ConnIDLen+4+dataplanevquic.HeaderSampleBytes {
			var dcid [dataplanevquic.ConnIDLen]byte
			copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
			sess = m.sessionsByCID[dcid]
			if sess == nil {
				outbound = m.outboundBySCID[dcid]
			}
			if sess == nil && outbound == nil {
				pendingProbe = m.peerTest.pendingProbes[dcid]
			}
		}
		if sess == nil && outbound == nil && pendingProbe == nil && remote.IsValid() {
			normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			key := vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}
			sess = m.sessionsByRemote[key]
			if sess == nil {
				outbound = m.outboundByRemote[key]
			}
		}
		m.mu.RUnlock()
	}

	if pendingProbe != nil {
		m.handleInboundPeerTestProbe(pendingProbe, pkt, remote)
		return
	}

	if sess == nil {
		if outbound != nil {
			outbound.mu.Lock()
			if !outbound.detached {
				owned := append([]byte(nil), pkt...)
				select {
				case outbound.replyCh <- owned:
				default:
				}
				outbound.mu.Unlock()
				return
			}
			outbound.mu.Unlock()
			// Tracker was detached atomically as the outbound session installed;
			// re-resolve the newly installed session so this packet is never dropped.
			sess = m.lookupShortHeaderSessionGen(pkt, remote, socketGen)
			if sess == nil {
				return
			}
		} else {
			if !m.outboundOnly {
				m.forwardExistingFallback(remote, pkt)
			}
			return
		}
	}
	m.processShortHeaderForSession(sess, pkt, remote, parsed, dispatch)
}

func (m *VQUICManager) lookupShortHeaderSession(pkt []byte, remote netip.AddrPort) *vquicSession {
	return m.lookupShortHeaderSessionGen(pkt, remote, 0)
}

func (m *VQUICManager) lookupShortHeaderSessionGen(pkt []byte, remote netip.AddrPort, socketGen uint64) *vquicSession {
	if snap := m.sessionMaps.Load(); snap != nil {
		if len(pkt) >= 1+dataplanevquic.ConnIDLen+4+dataplanevquic.HeaderSampleBytes {
			var dcid [dataplanevquic.ConnIDLen]byte
			copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
			if sess := snap.byCID[dcid]; sess != nil {
				return sess
			}
		}
		if remote.IsValid() {
			normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			return snap.byRemote[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]
		}
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(pkt) >= 1+dataplanevquic.ConnIDLen+4+dataplanevquic.HeaderSampleBytes {
		var dcid [dataplanevquic.ConnIDLen]byte
		copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
		if sess := m.sessionsByCID[dcid]; sess != nil {
			return sess
		}
	}
	if remote.IsValid() {
		normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		return m.sessionsByRemote[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]
	}
	return nil
}

func (m *VQUICManager) drainEarlyInboundRecovered(sess *vquicSession, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryVQUICPacket, net.UDPAddrFromAddrPort(remote))
		}
	}()
	m.drainEarlyInboundForSession(sess, remote, parsed, dispatch)
}

func (m *VQUICManager) drainEarlyInboundForSession(sess *vquicSession, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	sess.mu.Lock()
	if sess.closed || len(sess.earlyInbound) == 0 {
		sess.hasEarlyInbound.Store(false)
		sess.mu.Unlock()
		return
	}
	early := sess.earlyInbound
	sess.earlyInbound = nil
	sess.hasEarlyInbound.Store(false)
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
	defer func() {
		for _, ep := range early {
			clear(ep)
		}
	}()
	for _, ep := range early {
		m.processShortHeaderPacketForSession(sess, ep, remote, parsed, dispatch)
	}
}

func (m *VQUICManager) processShortHeaderForSession(sess *vquicSession, pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	if sess.hasEarlyInbound.Load() {
		m.drainEarlyInboundForSession(sess, remote, parsed, dispatch)
	}
	m.processShortHeaderPacketForSession(sess, pkt, remote, parsed, dispatch)
}

func (m *VQUICManager) processShortHeaderPacketForSession(sess *vquicSession, pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	nowNano := m.nowNano()
	var egressScratch [vquicBatchSize]vquicEgressPacket
	toSend := egressScratch[:0]
	var dispatchScratch [8]vquicDispatchItem
	toDispatch := dispatchScratch[:0]
	var riScratch [2][]byte
	toRI := riScratch[:0]

	normRemote := normalizeVQUICRemote(remote)
	sess.mu.Lock()
	if sess.closed || sess.recvCipher == nil {
		sess.mu.Unlock()
		return
	}
	remoteAllowed := normRemote == sess.remote
	if !remoteAllowed && normRemote.IsValid() && normRemote.Port() != 0 && !sess.zeroLocalCID {
		sess.mu.Unlock()
		remoteAllowed = m.AllowsPeerAddrPort(normRemote)
		sess.mu.Lock()
		if sess.closed || sess.recvCipher == nil {
			sess.mu.Unlock()
			return
		}
		if normRemote == sess.remote {
			remoteAllowed = true
		}
	}
	largestPN := sess.largestRecvPN
	curRecv := sess.recvCipher
	prevRecv := sess.prevRecvCipher
	nextRecv := sess.nextRecvCipher
	keyPhaseFirstPN := sess.keyPhaseFirstPN
	createdNext := false
	usedNext := false
	selectCipher := func(pn uint64, kp bool) *dataplanevquic.PacketCipher {
		if kp == curRecv.KeyPhase() {
			return curRecv
		}
		if prevRecv != nil && kp == prevRecv.KeyPhase() && pn < keyPhaseFirstPN {
			return prevRecv
		}
		if nextRecv == nil {
			if next, nextErr := curRecv.NextKeyPhase(); nextErr == nil {
				nextRecv = next
				createdNext = true
			}
		}
		usedNext = nextRecv != nil
		return nextRecv
	}
	wireLen := len(pkt)
	pn, kp, plain, err := dataplanevquic.OpenShortHeaderPacketInPlaceWithDCIDLenForPN(pkt, sess.localCIDLen(), curRecv, selectCipher, largestPN)
	if err != nil {
		if createdNext && nextRecv != nil {
			nextRecv.Wipe()
		}
		sess.mu.Unlock()
		return
	}
	hasRecvBefore := sess.hasRecvPN
	duplicate, isNewLargest, outOfOrder := sess.recordRecvPNLocked(pn, nowNano)
	if duplicate {
		if createdNext && nextRecv != nil {
			nextRecv.Wipe()
		}
		sess.mu.Unlock()
		return
	}
	if createdNext {
		sess.nextRecvCipher = nextRecv
	}
	if usedNext && sess.nextRecvCipher != nil && kp == sess.nextRecvCipher.KeyPhase() {
		if sess.prevRecvCipher != nil {
			sess.prevRecvCipher.Wipe()
		}
		sess.prevRecvCipher = sess.recvCipher
		sess.recvCipher = sess.nextRecvCipher
		sess.nextRecvCipher = nil
		sess.keyPhaseFirstPN = pn
	} else if !hasRecvBefore || (kp == sess.recvCipher.KeyPhase() && pn < sess.keyPhaseFirstPN) {
		sess.keyPhaseFirstPN = pn
	}
	sess.lastActivityNano = nowNano
	sess.lastRxNano = nowNano
	sess.totalBytes += uint64(wireLen)
	sess.unreliableUnackedPTOs = 0
	sess.livenessProbeActive = false

	parseErr := dataplanevquic.ParseFramesInto(plain, parsed, false)
	disallowedHSFrame := len(parsed.ClientAuthSig) > 0 || parsed.HasRouterInfoTicket || parsed.HasRouterInfoAck
	badTicketFrame := parsed.HasNewRICacheTicket && (sess.inbound || len(parsed.NewRICacheTicket) != veil.RICacheTicketSize)
	if parseErr != nil || disallowedHSFrame || badTicketFrame {
		clear(plain)
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
		sess.mu.Unlock()
		return
	}
	plainLen := len(plain)
	hasAppData := len(parsed.I2NPOrder) > 0 || (sess.datagramCapable && len(parsed.Datagrams) > 0)
	if hasAppData {
		sess.lastAppActivityNano = nowNano
	}
	var receivedTicket []byte
	hasNewTicket := false
	if parsed.HasNewRICacheTicket && !sess.inbound && len(parsed.NewRICacheTicket) == veil.RICacheTicketSize {
		receivedTicket = bytes.Clone(parsed.NewRICacheTicket)
		hasNewTicket = true
	}

	// RFC 9000 Section 8.2 / 9.3 path validation before updating sess.remote.
	toSend = m.handlePathMigrationLocked(sess, normRemote, remoteAllowed, isNewLargest, wireLen, parsed, nowNano, toSend)

	// 1. Process RFC 9000 Range ACK: update RTT, CWND, and trigger 3-packet-gap Fast Retransmit.
	if parsed.HasACK {
		toSend = m.processACKLocked(sess, parsed, nowNano, toSend)
	}

	// 2. Dispatch single-frame and reassembled I2NP messages in wire order so
	// coalesced trailing frames never overtake a completing fragment.
	for _, ref := range parsed.I2NPOrder {
		if ref.Chunk {
			if lease, n := reassembleVQUICChunkLocked(sess, parsed.I2NPChunks[ref.Index], nowNano); lease != nil {
				toDispatch = append(toDispatch, vquicDispatchItem{peer: sess.peer, lease: lease, n: n})
			}
			continue
		}
		single := parsed.I2NPSingles[ref.Index]
		if lease, ok := pool.AcquireLease(len(single)); ok {
			if dst, ok := lease.Bytes(len(single)); ok {
				copy(dst, single)
				toDispatch = append(toDispatch, vquicDispatchItem{peer: sess.peer, lease: lease, n: len(single)})
			} else {
				lease.Release()
			}
		}
	}
	if sess.datagramCapable {
		for _, dgram := range parsed.Datagrams {
			if lease, ok := pool.AcquireLease(len(dgram)); ok {
				if dst, ok := lease.Bytes(len(dgram)); ok {
					copy(dst, dgram)
					toDispatch = append(toDispatch, vquicDispatchItem{peer: sess.peer, lease: lease, n: len(dgram)})
				} else {
					lease.Release()
				}
			}
		}
	}
	for _, ri := range parsed.RouterInfos {
		toRI = append(toRI, append([]byte(nil), ri...))
	}
	// Accept FramePeerTest only from the return-routability-validated peer path.
	hasPeerTest := parsed.HasPeerTest && normRemote == sess.remote
	var ptSubType uint8
	var ptBody []byte
	var ptRemote netip.AddrPort
	if hasPeerTest {
		ptSubType = parsed.PeerTestSubType
		ptBody = slices.Clone(parsed.PeerTestBody)
		ptRemote = sess.remote
		clear(plain)
	}

	// 3. Delayed & piggybacked ACK logic (no 1:1 synchronous ACK storm!).
	ackEliciting := parsed.HasPing || parsed.HasObservedAddr || hasPeerTest || hasNewTicket || len(parsed.I2NPOrder) > 0 || (sess.datagramCapable && len(parsed.Datagrams) > 0) || len(parsed.RouterInfos) > 0
	if ackEliciting && !parsed.HasClose {
		if !sess.ackPending {
			sess.ackPending = true
			sess.ackPendingSinceNano = nowNano
		}
		sess.unackedRecvCount++
		if normRemote == sess.remote {
			sess.unackedRecvWireBytes = min(sess.unackedRecvWireBytes+uint64(wireLen), uint64(vquicPadWireCeiling))
		}
	}

	// 4. Schedule pending outbound TX frames on egressLoop (offloading AES-GCM sealing
	// from the RX auth worker). Piggyback ACK onto TX only when egressLoop can flush now.
	canFlushTX := !parsed.HasClose && sess.canFlushTXNowLocked(nowNano)
	scheduleTX := false
	if canFlushTX && !sess.txQueued {
		sess.txQueued = true
		scheduleTX = true
	}

	// 5. Emit standalone ACK immediately on threshold, OOO/gap, Ping, RouterInfo, NewRICacheTicket, or PeerTest
	// whenever no immediate TX flush is ready to piggyback it.
	immediateACK := sess.ackPending && !parsed.HasClose && !canFlushTX && (sess.unackedRecvCount >= vquicDelayedACKThreshold || outOfOrder || parsed.HasPing || hasPeerTest || hasNewTicket || len(parsed.RouterInfos) > 0)
	if immediateACK && len(sess.ackRanges) > 0 {
		ackDelayUs := uint64(max((nowNano-sess.largestRecvAtNano)/1000, 0))
		ackPayload := dataplanevquic.AppendACKRanges(sess.txPlainBuf[:0], ackDelayUs, sess.ackRanges)
		if len(ackPayload) > 0 {
			if ackPkt, ackErr := m.sealStandaloneACKLocked(sess, ackPayload, nowNano); ackErr == nil {
				toSend = append(toSend, ackPkt)
			}
		}
	}

	closedByPeer := parsed.HasClose
	peer := sess.peer
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()

	m.enqueueEgressBatch(sess, toSend)
	if scheduleTX {
		m.scheduleSessionTX(sess)
	}
	if m.metrics != nil {
		m.metrics.AddTransportReceivedBytes(uint64(plainLen))
	}
	if hasNewTicket {
		m.storeReceivedRICacheTicket(sess, receivedTicket)
	}
	for _, item := range toDispatch {
		select {
		case dispatch <- item:
		default:
			// Never invoke handleVQUICI2NP inline on the auth worker: downstream
			// transit forwarding can wait on a session TX queue whose ACK
			// processing is owned by this same auth worker, deadlocking both.
			item.lease.ReleaseSensitive()
		}
	}
	if hasPeerTest {
		m.handlePeerTestFrame(peer, ptRemote, ptSubType, ptBody, toRI)
	}
	for _, rawRI := range toRI {
		m.handleVQUICRouterInfo(peer, rawRI)
	}
	if closedByPeer {
		m.removeSession(sess)
	}
}

func (m *VQUICManager) handleVQUICI2NP(peer foundation.Hash, data []byte) {
	rt := m.runtimeState.Load()
	var bindings TransportBindings
	var ctx context.Context
	if rt != nil {
		bindings = rt.bindings
		ctx = rt.ctx
	} else {
		bindings = m.currentBindings()
	}
	if bindings.Clock == nil {
		return
	}
	nowMillis := uint64(bindings.Clock.Now().UnixMilli())
	switch {
	case bindings.HandleI2NPFrom != nil:
		message, err := decodeNTCP2I2NPView(data)
		if err != nil {
			return
		}
		_ = bindings.HandleI2NPFrom(peer, message, nowMillis, false)
	case bindings.HandleI2NP == nil && bindings.HandleI2NPContext != nil:
		message, err := decodeNTCP2I2NPView(data)
		if err != nil {
			return
		}
		_ = bindings.HandleI2NPContext(ctx, peer, message, nowMillis, false)
	case bindings.HandleI2NP != nil:
		message, err := decodeNTCP2I2NP(data)
		if err != nil {
			return
		}
		_ = bindings.HandleI2NP(message, nowMillis, false)
	}
}

func (m *VQUICManager) handleVQUICRouterInfo(peer foundation.Hash, data []byte) {
	info, err := foundation.NetworkDatabaseParseRouterInfo(data)
	if err != nil || !routerInfoMatchesNetwork(info, m.networkID) {
		return
	}
	infoHash := info.Hash()
	isSelf := infoHash == peer
	isExpectedCharlie := !isSelf && m.isExpectedPeerTestCharlie(peer, infoHash)
	if !isSelf && !isExpectedCharlie {
		return
	}
	valid, err := info.Verify()
	if err != nil || !valid || m.peers == nil {
		return
	}
	_ = m.peers.AdmitRouterInfo(info, uint64(m.now().UnixMilli()))
	if isExpectedCharlie {
		m.retryDeferredPeerTestProbeForCharlie(peer, infoHash)
	}
}
