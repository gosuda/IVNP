package router

import (
	"bytes"
	"math/bits"
	"math/rand/v2"
	"sort"
	"testing"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
)

type oracleVQUICEntry struct {
	pn           uint64
	sentAtNano   int64
	nextSendNano int64
	wireLen      uint16
}

type vquicDequeOracle struct {
	rng     *rand.Rand
	sess    *vquicSession
	oracle  map[uint64]oracleVQUICEntry
	nowNano int64
}

func newVQUICDequeOracle() *vquicDequeOracle {
	return &vquicDequeOracle{
		rng: rand.New(rand.NewPCG(0x7001c01, 0xdec0e02)),
		sess: &vquicSession{
			nextSendPN: 1,
			cwnd:       vquicInitialCWND,
			ssthresh:   vquicMaxCWND,
			reassembly: make(map[uint32]*vquicReassemblyEntry),
		},
		oracle:  make(map[uint64]oracleVQUICEntry),
		nowNano: 1_000_000_000,
	}
}

func (o *vquicDequeOracle) sortedOraclePNs() []uint64 {
	pns := make([]uint64, 0, len(o.oracle))
	for pn := range o.oracle {
		pns = append(pns, pn)
	}
	sort.Slice(pns, func(i, j int) bool { return pns[i] < pns[j] })
	return pns
}

func (o *vquicDequeOracle) stepPush(t testing.TB, step int) {
	t.Helper()
	o.nowNano += int64(1+o.rng.IntN(4)) * int64(time.Millisecond)
	wireLen := uint16(100 + o.rng.IntN(1100))

	o.sess.mu.Lock()
	pn := o.sess.nextSendPN
	entry := vquicInFlightEntry{
		pn:           pn,
		sentAtNano:   o.nowNano,
		nextSendNano: o.nowNano + int64(vquicDataInitialRTO),
		payloadLen:   wireLen - 48,
		wireLen:      wireLen,
	}
	ok := o.sess.pushInFlightLocked(entry)
	if ok {
		o.sess.nextSendPN++
		o.sess.bytesInFlight += int(wireLen)
	}
	o.sess.mu.Unlock()

	wantOK := len(o.oracle) < vquicInFlightMaxCap
	if ok != wantOK {
		t.Fatalf("step %d: pushInFlightLocked ok=%t, want %t (active=%d)", step, ok, wantOK, len(o.oracle))
	}
	if ok {
		o.oracle[pn] = oracleVQUICEntry{
			pn:           pn,
			sentAtNano:   entry.sentAtNano,
			nextSendNano: entry.nextSendNano,
			wireLen:      wireLen,
		}
	}
}

func (o *vquicDequeOracle) buildRandomACKRanges() []dataplanevquic.ACKRange {
	pns := o.sortedOraclePNs()
	if len(pns) == 0 {
		return nil
	}
	count := 1 + o.rng.IntN(3)
	ranges := make([]dataplanevquic.ACKRange, 0, count)
	for range count {
		i := o.rng.IntN(len(pns))
		j := min(len(pns)-1, i+o.rng.IntN(6))
		start := pns[i]
		end := pns[j]
		if o.rng.IntN(4) == 0 && start > 0 {
			start--
		}
		if o.rng.IntN(4) == 0 {
			end += 2
		}
		ranges = append(ranges, dataplanevquic.ACKRange{Start: start, End: end})
	}
	return ranges
}

func (o *vquicDequeOracle) stepAck(t testing.TB, step int) {
	t.Helper()
	ranges := o.buildRandomACKRanges()
	if len(ranges) == 0 {
		return
	}

	o.sess.mu.Lock()
	gotBytes, gotLargest, gotSentNano, gotHasNew := ackVQUICInFlightRangesLocked(o.sess, ranges)
	o.sess.mu.Unlock()

	var wantBytes int
	var wantLargest uint64
	var wantSentNano int64
	wantHasNew := false
	for _, r := range ranges {
		for pn, entry := range o.oracle {
			if pn < r.Start || pn > r.End {
				continue
			}
			wantBytes += int(entry.wireLen)
			if !wantHasNew || pn > wantLargest {
				wantHasNew = true
				wantLargest = pn
				wantSentNano = entry.sentAtNano
			}
			delete(o.oracle, pn)
		}
	}

	if gotBytes != wantBytes || gotHasNew != wantHasNew {
		t.Fatalf("step %d: ack got (bytes=%d hasNew=%t), want (%d, %t)", step, gotBytes, gotHasNew, wantBytes, wantHasNew)
	}
	if wantHasNew && (gotLargest != wantLargest || gotSentNano != wantSentNano) {
		t.Fatalf("step %d: ack largest got (pn=%d sent=%d), want (%d, %d)", step, gotLargest, gotSentNano, wantLargest, wantSentNano)
	}
}

func (o *vquicDequeOracle) verify(t testing.TB, step int) {
	t.Helper()
	o.sess.mu.Lock()
	defer o.sess.mu.Unlock()

	if o.sess.inFlightActive != len(o.oracle) {
		t.Fatalf("step %d: inFlightActive=%d, oracle=%d", step, o.sess.inFlightActive, len(o.oracle))
	}
	wantBytes := 0
	var wantMin uint64
	first := true
	for pn, entry := range o.oracle {
		wantBytes += int(entry.wireLen)
		if first || pn < wantMin {
			wantMin = pn
			first = false
		}
	}
	if o.sess.bytesInFlight != wantBytes {
		t.Fatalf("step %d: bytesInFlight=%d, want %d", step, o.sess.bytesInFlight, wantBytes)
	}
	wantOldest := o.sess.nextSendPN
	if len(o.oracle) > 0 {
		wantOldest = wantMin
	}
	if got := o.sess.oldestUnackedPNLocked(); got != wantOldest {
		t.Fatalf("step %d: oldestUnackedPN=%d, want %d", step, got, wantOldest)
	}
	if o.sess.inFlightLen < o.sess.inFlightActive || o.sess.inFlightLen > len(o.sess.inFlight) {
		t.Fatalf("step %d: invalid inFlightLen=%d (active=%d cap=%d)", step, o.sess.inFlightLen, o.sess.inFlightActive, len(o.sess.inFlight))
	}
	if o.sess.inFlightLen == 0 {
		return
	}
	o.verifyDequeOrderLocked(t, step)
}

// +checklocks:o.sess.mu
func (o *vquicDequeOracle) verifyDequeOrderLocked(t testing.TB, step int) {
	t.Helper()
	mask := len(o.sess.inFlight) - 1
	var prevPN uint64
	activeSeen := 0
	for k := range o.sess.inFlightLen {
		e := &o.sess.inFlight[(o.sess.inFlightHead+k)&mask]
		if k > 0 && e.pn <= prevPN {
			t.Fatalf("step %d: deque not strictly sorted at offset %d (%d <= %d)", step, k, e.pn, prevPN)
		}
		prevPN = e.pn
		if e.acked {
			if _, ok := o.oracle[e.pn]; ok {
				t.Fatalf("step %d: acked entry pn=%d still in oracle", step, e.pn)
			}
			continue
		}
		activeSeen++
		want, ok := o.oracle[e.pn]
		if !ok || e.wireLen != want.wireLen || e.sentAtNano != want.sentAtNano {
			t.Fatalf("step %d: live entry pn=%d mismatch", step, e.pn)
		}
	}
	if activeSeen != len(o.oracle) {
		t.Fatalf("step %d: deque activeSeen=%d, oracle=%d", step, activeSeen, len(o.oracle))
	}
}

func (o *vquicDequeOracle) runStep(t testing.TB, step int) {
	t.Helper()
	op := o.rng.IntN(100)
	switch {
	case op < 55:
		o.stepPush(t, step)
	case op < 88:
		o.stepAck(t, step)
	case op < 94:
		o.sess.mu.Lock()
		o.sess.compactInFlightLocked()
		o.sess.mu.Unlock()
	default:
		o.sess.mu.Lock()
		o.sess.advanceInFlightHeadLocked()
		o.sess.mu.Unlock()
	}
	if step%25 == 0 {
		o.verify(t, step)
	}
}

func TestVQUICInFlightDequeDifferentialOracle(t *testing.T) {
	t.Parallel()

	o := newVQUICDequeOracle()
	const totalSteps = 10_000
	for step := range totalSteps {
		o.runStep(t, step)
	}
	o.verify(t, totalSteps)

	// Explicitly exercise the vquicInFlightMaxCap boundary, compaction under full
	// deque with middle ACK holes, and rejection when truly saturated.
	sat := newVQUICDequeOracle()
	for step := range vquicInFlightMaxCap {
		sat.stepPush(t, step)
	}
	sat.stepPush(t, vquicInFlightMaxCap) // must fail at max cap
	sat.verify(t, vquicInFlightMaxCap)

	// ACK interior range [100, 200] leaving head unacked; next push must compact and succeed.
	sat.sess.mu.Lock()
	ackVQUICInFlightRangesLocked(sat.sess, []dataplanevquic.ACKRange{{Start: 100, End: 200}})
	sat.sess.mu.Unlock()
	for pn := uint64(100); pn <= 200; pn++ {
		delete(sat.oracle, pn)
	}
	sat.stepPush(t, vquicInFlightMaxCap+1)
	sat.verify(t, vquicInFlightMaxCap+1)
}

type oracleSSU2Slot struct {
	gen         uint64
	payload     []byte
	pns         []uint32
	nacks       uint8
	windowBytes uint16
	fastFlag    bool
}

func (s *oracleSSU2Slot) recordPN(pn uint32) {
	if len(s.pns) < 6 {
		s.pns = append(s.pns, pn)
		return
	}
	s.pns[len(s.pns)-1] = pn
}

func (s *oracleSSU2Slot) latestPN() uint32 {
	if len(s.pns) == 0 {
		return 0
	}
	return s.pns[len(s.pns)-1]
}

type ssu2SentSlotOracle struct {
	rng    *rand.Rand
	sess   *ssu2TransportSession
	oracle map[int]*oracleSSU2Slot
	nextPN uint32
	now    time.Time
}

func newSSU2SentSlotOracle() *ssu2SentSlotOracle {
	sess := &ssu2TransportSession{}
	sess.initReliability(ssu2MaximumNetworkMTU)
	return &ssu2SentSlotOracle{
		rng:    rand.New(rand.NewPCG(0x550201, 0x510702)),
		sess:   sess,
		oracle: make(map[int]*oracleSSU2Slot),
		nextPN: 1,
		now:    time.Unix(1_700_000_000, 0),
	}
}

func (o *ssu2SentSlotOracle) pickLiveSlot() (int, bool) {
	if len(o.oracle) == 0 {
		return -1, false
	}
	target := o.rng.IntN(len(o.oracle))
	for idx := range o.oracle {
		if target == 0 {
			return idx, true
		}
		target--
	}
	return -1, false
}

func (o *ssu2SentSlotOracle) stepSend(t testing.TB, step int) {
	t.Helper()
	o.now = o.now.Add(time.Millisecond)
	payLen := 8 + o.rng.IntN(64)
	payload := make([]byte, payLen)
	for i := range payload {
		payload[i] = byte(o.rng.Uint32())
	}
	pn := o.nextPN
	o.nextPN++

	o.sess.sendMu.Lock()
	idx := o.sess.retainPayload(payload, o.now)
	var gen uint64
	if idx >= 0 {
		o.sess.sentSlots[idx].windowBytes = uint16(payLen)
		o.sess.recordSentPacketNumberLocked(idx, pn)
		gen = o.sess.sentSlots[idx].gen
	}
	o.sess.sendMu.Unlock()

	wantFull := len(o.oracle) >= ssu2MaxTrackedPackets
	if wantFull && idx >= 0 {
		t.Fatalf("step %d: retainPayload succeeded when full (%d)", step, len(o.oracle))
	}
	if !wantFull && idx < 0 {
		t.Fatalf("step %d: retainPayload failed with only %d slots used", step, len(o.oracle))
	}
	if idx < 0 {
		return
	}
	o.oracle[idx] = &oracleSSU2Slot{
		gen:         gen,
		payload:     payload,
		pns:         []uint32{pn},
		windowBytes: uint16(payLen),
	}
}

func (o *ssu2SentSlotOracle) stepRetransmit() {
	idx, ok := o.pickLiveSlot()
	if !ok {
		return
	}
	pn := o.nextPN
	o.nextPN++
	o.sess.sendMu.Lock()
	o.sess.recordSentPacketNumberLocked(idx, pn)
	o.sess.sentSlots[idx].attempts++
	o.sess.sendMu.Unlock()
	o.oracle[idx].recordPN(pn)
}

func (o *ssu2SentSlotOracle) stepAck(t testing.TB, step int) {
	t.Helper()
	if len(o.oracle) == 0 {
		return
	}
	o.now = o.now.Add(2 * time.Millisecond)

	// Build 1-3 ACK ranges spanning existing PNs and slightly beyond.
	allPNs := make([]uint32, 0, len(o.oracle))
	for _, s := range o.oracle {
		allPNs = append(allPNs, s.latestPN())
	}
	sort.Slice(allPNs, func(i, j int) bool { return allPNs[i] < allPNs[j] })
	numRanges := 1 + o.rng.IntN(3)
	ranges := make([]dataplanessu2.ACKRange, 0, numRanges)
	for range numRanges {
		i := o.rng.IntN(len(allPNs))
		j := min(len(allPNs)-1, i+o.rng.IntN(4))
		r := dataplanessu2.ACKRange{Start: allPNs[i], End: allPNs[j]}
		ranges = append(ranges, r)
	}

	gotFast := o.sess.acknowledge(ranges, o.now)
	wantFast := o.applyOracleAck(ranges)
	if gotFast != wantFast {
		t.Fatalf("step %d: acknowledge fastRetransmit=%t, want %t", step, gotFast, wantFast)
	}
}

func (o *ssu2SentSlotOracle) applyOracleAck(ranges []dataplanessu2.ACKRange) bool {
	var topPNs [3]uint32
	var topCount uint8
	for idx, slot := range o.oracle {
		matched := false
		var ackedPN uint32
		for i := len(slot.pns) - 1; i >= 0; i-- {
			if acknowledgedBy(ranges, slot.pns[i]) {
				matched = true
				ackedPN = slot.pns[i]
				break
			}
		}
		if matched {
			insertTopAckedPN(&topPNs, &topCount, ackedPN)
			delete(o.oracle, idx)
		}
	}
	if topCount == 0 {
		return false
	}
	wantFast := false
	for _, slot := range o.oracle {
		if slot.fastFlag {
			continue
		}
		latest := slot.latestPN()
		var delta uint8
		for i := range int(topCount) {
			if topPNs[i] > latest {
				delta++
			} else {
				break
			}
		}
		if delta == 0 {
			continue
		}
		if slot.nacks+delta >= 3 {
			slot.nacks = 3
			slot.fastFlag = true
			wantFast = true
		} else {
			slot.nacks += delta
		}
	}
	return wantFast
}

func (o *ssu2SentSlotOracle) stepReleaseReservation() {
	idx, ok := o.pickLiveSlot()
	if !ok {
		return
	}
	slot := o.oracle[idx]
	stale := o.rng.IntN(3) == 0
	gen := slot.gen
	if stale {
		gen ^= 1
	}
	o.sess.sendMu.Lock()
	o.sess.releaseSendReservationLocked(idx, gen, int(slot.windowBytes))
	o.sess.sendMu.Unlock()
	if !stale {
		delete(o.oracle, idx)
	}
}

func (o *ssu2SentSlotOracle) stepShrink() {
	o.sess.maintainSentCapacity()
}

func (o *ssu2SentSlotOracle) verify(t testing.TB, step int) {
	t.Helper()
	o.sess.sendMu.Lock()
	defer o.sess.sendMu.Unlock()

	gotCount := o.sess.sentCountLocked()
	if gotCount != len(o.oracle) {
		t.Fatalf("step %d: sentCount=%d, oracle=%d", step, gotCount, len(o.oracle))
	}
	if o.sess.hasSentInUseLocked() != (len(o.oracle) > 0) {
		t.Fatalf("step %d: hasSentInUse mismatch", step)
	}
	// Verify bitmask has no stray bits beyond len(sentSlots).
	limit := len(o.sess.sentSlots)
	for w := range o.sess.inUseMask {
		mask := o.sess.inUseMask[w]
		base := w * 64
		for mask != 0 {
			bit := bits.TrailingZeros64(mask)
			mask &= mask - 1
			idx := base + bit
			if idx >= limit {
				t.Fatalf("step %d: set bit %d >= len(sentSlots)=%d", step, idx, limit)
			}
			if _, ok := o.oracle[idx]; !ok {
				t.Fatalf("step %d: inUseMask bit %d set but absent in oracle", step, idx)
			}
		}
	}
	for idx, want := range o.oracle {
		o.verifySlotLocked(t, step, idx, want)
	}
}

// +checklocks:o.sess.sendMu
func (o *ssu2SentSlotOracle) verifySlotLocked(t testing.TB, step, idx int, want *oracleSSU2Slot) {
	t.Helper()
	if !o.sess.isSentSlotInUseLocked(idx) {
		t.Fatalf("step %d: oracle slot %d not marked in use", step, idx)
	}
	got := &o.sess.sentSlots[idx]
	if got.gen != want.gen || int(got.pnCount) != len(want.pns) {
		t.Fatalf("step %d: slot %d meta mismatch gen=(%d,%d) pnCount=(%d,%d)", step, idx, got.gen, want.gen, got.pnCount, len(want.pns))
	}
	if got.nacks != want.nacks {
		t.Fatalf("step %d: slot %d nack mismatch got=%d want=%d", step, idx, got.nacks, want.nacks)
	}
	if (got.flags&ssu2SentFlagFast != 0) != want.fastFlag {
		t.Fatalf("step %d: slot %d fastFlag mismatch", step, idx)
	}
	if !bytes.Equal(o.sess.sentSlotPayloadLocked(idx), want.payload) {
		t.Fatalf("step %d: slot %d payload corrupted", step, idx)
	}
	for i, pn := range want.pns {
		if got.packetNumbers[i] != pn || !o.sess.hasSentPacketLocked(pn) {
			t.Fatalf("step %d: slot %d pn[%d]=%d mismatch", step, idx, i, pn)
		}
	}
}

func (o *ssu2SentSlotOracle) runStep(t testing.TB, step int) {
	t.Helper()
	op := o.rng.IntN(100)
	switch {
	case op < 45:
		o.stepSend(t, step)
	case op < 58:
		o.stepRetransmit()
	case op < 84:
		o.stepAck(t, step)
	case op < 92:
		o.stepReleaseReservation()
	default:
		o.stepShrink()
	}
	if step%25 == 0 {
		o.verify(t, step)
	}
}

func TestSSU2SentSlotDifferentialOracle(t *testing.T) {
	t.Parallel()

	o := newSSU2SentSlotOracle()
	const totalSteps = 10_000
	for step := range totalSteps {
		o.runStep(t, step)
	}
	o.verify(t, totalSteps)

	// Explicitly exercise full 256-slot capacity, rejection on 257th retain, and
	// shrink back down to ssu2InitialTrackedPackets after draining.
	sat := newSSU2SentSlotOracle()
	for step := range ssu2MaxTrackedPackets + 2 {
		sat.stepSend(t, step)
	}
	sat.verify(t, ssu2MaxTrackedPackets+2)

	sat.sess.acknowledge([]dataplanessu2.ACKRange{{Start: 1, End: sat.nextPN}}, sat.now.Add(time.Second))
	clear(sat.oracle)
	for range ssu2SentSlotIdleShrinkTicks * 6 {
		sat.stepShrink()
	}
	sat.verify(t, ssu2MaxTrackedPackets+3)
	sat.sess.sendMu.Lock()
	finalLen := len(sat.sess.sentSlots)
	sat.sess.sendMu.Unlock()
	if finalLen != ssu2InitialTrackedPackets {
		t.Fatalf("post-drain shrunk sentSlots len=%d, want %d", finalLen, ssu2InitialTrackedPackets)
	}
}
