package streamingtunnel

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

type oraclePendingEntry struct {
	payload       [2]byte
	sentNano      int64
	lease         *wireLease
	nacks         uint8
	retries       uint8
	retransmitted bool
}

type pendingRingOracle struct {
	rng     *rand.Rand
	network *TunnelNetwork
	conn    *tunnelConn
	oracle  map[uint32]*oraclePendingEntry
	baseSeq uint32
	nextSeq uint32
	nowNano int64
}

func newPendingRingOracle(seed1, seed2 uint64, startSeq uint32) *pendingRingOracle {
	net := &TunnelNetwork{retransmit: time.Second, maxRetries: 4, readCapacity: 16}
	conn := net.newConn(1, 2, foundation.Hash{1}, foundation.Identity{}, 10, 20, true)
	return &pendingRingOracle{
		rng:     rand.New(rand.NewPCG(seed1, seed2)),
		network: net,
		conn:    conn,
		oracle:  make(map[uint32]*oraclePendingEntry),
		baseSeq: startSeq,
		nextSeq: startSeq,
		nowNano: net.now(),
	}
}

func (o *pendingRingOracle) close() {
	o.conn.abort(false)
}

func (o *pendingRingOracle) pickExistingSeq() (uint32, bool) {
	if len(o.oracle) == 0 {
		return 0, false
	}
	target := o.rng.IntN(len(o.oracle))
	for seq := range o.oracle {
		if target == 0 {
			return seq, true
		}
		target--
	}
	return 0, false
}

func (o *pendingRingOracle) stepInsert(t testing.TB, step int) {
	t.Helper()
	// Keep window span bounded so ring stays well within reasonable size.
	if len(o.oracle) >= 96 {
		o.stepAck(t, step)
		return
	}
	var seq uint32
	retrans := false
	if len(o.oracle) > 0 && o.rng.IntN(5) == 0 {
		// Overwrite or retransmit an existing sequence inside the live window.
		seq = o.nextSeq - uint32(1+o.rng.IntN(min(12, len(o.oracle))))
		retrans = true
	} else {
		seq = o.nextSeq
		o.nextSeq++
	}
	o.nowNano += int64(1+o.rng.IntN(5)) * int64(time.Millisecond)
	sentNano := o.nowNano
	if o.rng.IntN(10) == 0 {
		// Inject occasional non-monotonic timestamp.
		sentNano -= int64(3 * time.Millisecond)
	}
	payload := [2]byte{byte(seq), byte(step)}
	wire, lease := leaseWire(payload[:])

	var prevLease *wireLease
	if prev, ok := o.oracle[seq]; ok {
		prevLease = prev.lease
	}

	o.conn.mu.Lock()
	o.conn.putPendingLocked(seq, uint16(len(wire)), lease, sentNano, retrans)
	o.conn.mu.Unlock()

	if prevLease != nil && prevLease.slab != nil {
		t.Fatalf("step %d: overwritten lease for seq %#x was not released", step, seq)
	}
	o.oracle[seq] = &oraclePendingEntry{
		payload:       payload,
		sentNano:      sentNano,
		lease:         lease,
		retransmitted: retrans,
	}
}

func (o *pendingRingOracle) stepAck(t testing.TB, step int) {
	t.Helper()
	if len(o.oracle) == 0 {
		return
	}
	o.nowNano += int64(5 * time.Millisecond)

	// Pick an ACK-through sequence in or past the live span.
	var minSeq, maxSeq uint32
	first := true
	for seq := range o.oracle {
		if first {
			minSeq, maxSeq = seq, seq
			first = false
			continue
		}
		if sequenceAfter(minSeq, seq) {
			minSeq = seq
		}
		if sequenceAfter(seq, maxSeq) {
			maxSeq = seq
		}
	}
	span := int(maxSeq-minSeq) + 1
	through := minSeq + uint32(o.rng.IntN(span+2))

	// Select up to 4 NACKs inside [minSeq, through].
	nackSet := make(map[uint32]struct{})
	var nackBuf [16]byte
	nackLen := 0
	for seq := range o.oracle {
		if nackLen == len(nackBuf) {
			break
		}
		if sequenceBeforeOrEqual(seq, through) && o.rng.IntN(3) == 0 {
			nackSet[seq] = struct{}{}
			binary.BigEndian.PutUint32(nackBuf[nackLen:nackLen+4], seq)
			nackLen += 4
		}
	}

	o.conn.mu.Lock()
	resends := o.conn.acknowledgeLocked(through, nackBuf[:nackLen], o.nowNano)
	o.conn.mu.Unlock()

	// Apply identical ACK/NACK semantics to the reference oracle.
	wantResends := make(map[[2]byte]int)
	for seq, entry := range o.oracle {
		if !sequenceBeforeOrEqual(seq, through) {
			continue
		}
		if _, nacked := nackSet[seq]; !nacked {
			if entry.lease.slab != nil {
				t.Fatalf("step %d: ACKed seq %#x did not release wire lease", step, seq)
			}
			delete(o.oracle, seq)
			continue
		}
		if entry.nacks >= 3 || entry.sentNano == 0 {
			continue
		}
		entry.nacks++
		if entry.nacks == 3 && int(entry.retries) < o.network.maxRetries {
			entry.retries++
			entry.retransmitted = true
			entry.sentNano = o.nowNano
			wantResends[entry.payload]++
		}
	}

	gotResends := make(map[[2]byte]int)
	for _, r := range resends {
		if len(r.wire) != 2 {
			t.Fatalf("step %d: resend wire len=%d, want 2", step, len(r.wire))
		}
		gotResends[[2]byte{r.wire[0], r.wire[1]}]++
		r.lease.release()
	}
	if len(gotResends) != len(wantResends) {
		t.Fatalf("step %d: resend set size=%d, want %d", step, len(gotResends), len(wantResends))
	}
	for k, wantCount := range wantResends {
		if gotResends[k] != wantCount {
			t.Fatalf("step %d: resend payload %x count=%d, want %d", step, k, gotResends[k], wantCount)
		}
	}
}

func (o *pendingRingOracle) stepDelete(t testing.TB, step int) {
	t.Helper()
	seq, ok := o.pickExistingSeq()
	if !ok {
		o.conn.mu.Lock()
		o.conn.deletePendingLocked(o.nextSeq + 7)
		o.conn.mu.Unlock()
		return
	}
	entry := o.oracle[seq]
	o.conn.mu.Lock()
	o.conn.deletePendingLocked(seq)
	o.conn.mu.Unlock()
	if entry.lease.slab != nil {
		t.Fatalf("step %d: deleted seq %#x did not release wire lease", step, seq)
	}
	delete(o.oracle, seq)
}

func (o *pendingRingOracle) stepClear(t testing.TB, step int) {
	t.Helper()
	prev := make([]*wireLease, 0, len(o.oracle))
	for _, entry := range o.oracle {
		prev = append(prev, entry.lease)
	}
	o.conn.mu.Lock()
	o.conn.clearPendingLocked()
	o.conn.mu.Unlock()
	for i, l := range prev {
		if l.slab != nil {
			t.Fatalf("step %d: clearPendingLocked left lease %d unreleased", step, i)
		}
	}
	clear(o.oracle)
	o.nextSeq = o.baseSeq
}

func (o *pendingRingOracle) oracleBounds() (wantBase, wantMax uint32) {
	first := true
	for seq := range o.oracle {
		if first {
			wantBase, wantMax = seq, seq
			first = false
			continue
		}
		if sequenceAfter(wantBase, seq) {
			wantBase = seq
		}
		if sequenceAfter(seq, wantMax) {
			wantMax = seq
		}
	}
	return wantBase, wantMax
}

func (o *pendingRingOracle) oracleOldest() int64 {
	var wantOldest int64
	for _, entry := range o.oracle {
		if entry.sentNano != 0 && (wantOldest == 0 || entry.sentNano < wantOldest) {
			wantOldest = entry.sentNano
		}
	}
	return wantOldest
}

func (o *pendingRingOracle) verify(t testing.TB, step int) {
	t.Helper()
	o.conn.mu.Lock()
	defer o.conn.mu.Unlock()

	if int(o.conn.pendingCount) != len(o.oracle) {
		t.Fatalf("step %d: pendingCount=%d, oracle=%d", step, o.conn.pendingCount, len(o.oracle))
	}
	if len(o.oracle) == 0 {
		if o.conn.oldestSentNano != 0 || o.conn.pendingBase != 0 || o.conn.pendingEnd != 0 {
			t.Fatalf("step %d: empty pending ring metadata not reset: base=%#x end=%#x oldest=%d",
				step, o.conn.pendingBase, o.conn.pendingEnd, o.conn.oldestSentNano)
		}
		return
	}
	for seq := range o.oracle {
		if !o.conn.hasPendingLocked(seq) {
			t.Fatalf("step %d: missing seq %#x in pending ring", step, seq)
		}
	}
	wantBase, wantMax := o.oracleBounds()
	wantOldest := o.oracleOldest()
	if o.conn.pendingBase != wantBase || o.conn.pendingEnd != wantMax+1 {
		t.Fatalf("step %d: bounds=[%#x,%#x), want [%#x,%#x)",
			step, o.conn.pendingBase, o.conn.pendingEnd, wantBase, wantMax+1)
	}
	if o.conn.oldestSentNano != wantOldest {
		t.Fatalf("step %d: oldestSentNano=%d, want %d", step, o.conn.oldestSentNano, wantOldest)
	}
	mask := uint32(len(o.conn.pendingMeta) - 1)
	for i := range o.conn.pendingMeta {
		if o.conn.pendingMeta[i].flags&pendingFlagPresent == 0 && o.conn.pendingLease[i] != nil {
			t.Fatalf("step %d: vacant pending slot %d retained non-nil lease", step, i)
		}
	}
	for seq := o.conn.pendingBase; seq != o.conn.pendingEnd; seq++ {
		_, inOracle := o.oracle[seq]
		present := o.conn.pendingMeta[seq&mask].flags&pendingFlagPresent != 0
		if present != inOracle {
			t.Fatalf("step %d: seq %#x present=%t, oracle=%t", step, seq, present, inOracle)
		}
	}
}

func (o *pendingRingOracle) runStep(t testing.TB, step int) {
	t.Helper()
	op := o.rng.IntN(100)
	switch {
	case op < 55:
		o.stepInsert(t, step)
	case op < 85:
		o.stepAck(t, step)
	case op < 97:
		o.stepDelete(t, step)
	default:
		o.stepClear(t, step)
	}
	o.verify(t, step)
}

type oracleReorderedEntry struct {
	payload [4]byte
}

type reorderedRingOracle struct {
	rng       *rand.Rand
	network   *TunnelNetwork
	conn      *tunnelConn
	oracle    map[uint32]oracleReorderedEntry
	expect    uint32
	delivered []byte
	readOut   []byte
	maxWin    uint32
}

func newReorderedRingOracle(seed1, seed2 uint64, startSeq uint32) *reorderedRingOracle {
	net := &TunnelNetwork{
		retransmit:   time.Second,
		maxRetries:   4,
		readCapacity: 64,
		maxWindow:    32,
	}
	conn := net.newConn(3, 4, foundation.Hash{2}, foundation.Identity{}, 11, 21, true)
	conn.mu.Lock()
	conn.expect = startSeq
	conn.mu.Unlock()
	return &reorderedRingOracle{
		rng:     rand.New(rand.NewPCG(seed1, seed2)),
		network: net,
		conn:    conn,
		oracle:  make(map[uint32]oracleReorderedEntry),
		expect:  startSeq,
		maxWin:  32,
	}
}

func (r *reorderedRingOracle) close() {
	r.conn.abort(false)
}

func (r *reorderedRingOracle) drainReads(t testing.TB, step int) {
	t.Helper()
	var buf [64]byte
	for {
		r.conn.mu.Lock()
		hasData := r.conn.readLen > 0
		r.conn.mu.Unlock()
		if !hasData {
			return
		}
		n, err := r.conn.Read(buf[:])
		if err != nil && err != io.EOF {
			t.Fatalf("step %d: Read failed: %v", step, err)
		}
		r.readOut = append(r.readOut, buf[:n]...)
	}
}

func (r *reorderedRingOracle) oracleAcknowledgments() (uint32, []uint32) {
	through := r.expect - 1
	if len(r.oracle) == 0 {
		return through, nil
	}
	maxCap := uint32(nextPow2(int(r.maxWin) + 2))
	maxNACKs := r.network.effectiveMaxNACKs()
	var pendingNACKs []uint32
	var committedNACKs []uint32
	remaining := len(r.oracle)
	for d := uint32(0); d < maxCap && remaining > 0; d++ {
		seq := r.expect + d
		if _, ok := r.oracle[seq]; ok {
			through = seq
			committedNACKs = append(committedNACKs[:0], pendingNACKs...)
			remaining--
			continue
		}
		if len(pendingNACKs) == maxNACKs {
			break
		}
		pendingNACKs = append(pendingNACKs, seq)
	}
	return through, committedNACKs
}

func (r *reorderedRingOracle) stepDeliver(t testing.TB, step int) {
	t.Helper()
	// Drain readRing before feeding more data so we do not trigger hard reset
	// from readQueueLimit exhaustion during normal fuzz steps.
	r.drainReads(t, step)

	var seq uint32
	switch r.rng.IntN(10) {
	case 0, 1, 2:
		// In-order head arrival.
		seq = r.expect
	case 3:
		// Duplicate below expect.
		seq = r.expect - uint32(1+r.rng.IntN(8))
	case 4:
		// Out-of-window beyond maxCap.
		seq = r.expect + uint32(nextPow2(int(r.maxWin)+2)) + uint32(r.rng.IntN(16))
	default:
		// Out-of-order within [expect+1, expect+maxWin].
		seq = r.expect + uint32(1+r.rng.IntN(int(r.maxWin)))
	}

	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], seq)

	r.conn.mu.Lock()
	_, sendReset, _, _ := r.conn.handleSequenceLocked(Packet{Sequence: seq, Payload: payload[:]})
	r.conn.mu.Unlock()
	if sendReset {
		t.Fatalf("step %d: unexpected sendReset on seq %#x (expect=%#x reordered=%d)", step, seq, r.expect, len(r.oracle))
	}

	// Update oracle.
	maxCap := uint32(nextPow2(int(r.maxWin) + 2))
	if seq == r.expect {
		r.delivered = append(r.delivered, payload[:]...)
		r.expect++
		for {
			entry, ok := r.oracle[r.expect]
			if !ok {
				break
			}
			r.delivered = append(r.delivered, entry.payload[:]...)
			delete(r.oracle, r.expect)
			r.expect++
		}
	} else if sequenceAfter(seq, r.expect) && seq-r.expect < maxCap {
		if _, dup := r.oracle[seq]; !dup && uint32(len(r.oracle)) < r.maxWin {
			r.oracle[seq] = oracleReorderedEntry{payload: payload}
		}
	}

	r.drainReads(t, step)
	r.verify(t, step)
}

func (r *reorderedRingOracle) verify(t testing.TB, step int) {
	t.Helper()
	r.conn.mu.Lock()
	defer r.conn.mu.Unlock()

	if r.conn.expect != r.expect {
		t.Fatalf("step %d: expect=%#x, oracle=%#x", step, r.conn.expect, r.expect)
	}
	if int(r.conn.reorderedCount) != len(r.oracle) {
		t.Fatalf("step %d: reorderedCount=%d, oracle=%d", step, r.conn.reorderedCount, len(r.oracle))
	}
	for seq := range r.oracle {
		if !r.conn.hasReorderedLocked(seq) {
			t.Fatalf("step %d: missing reordered seq %#x", step, seq)
		}
	}
	for i := range r.conn.reordered {
		if r.conn.reordered[i].flags&reorderedFlagPresent == 0 && r.conn.reordered[i].lease != nil {
			t.Fatalf("step %d: vacant reordered slot %d retained non-nil lease", step, i)
		}
	}

	var nackBuf [255 * 4]byte
	gotThrough, gotNACKBytes := r.conn.acknowledgmentsLocked(nackBuf[:])
	wantThrough, wantNACKs := r.oracleAcknowledgments()
	if gotThrough != wantThrough {
		t.Fatalf("step %d: AckThrough=%#x, want %#x", step, gotThrough, wantThrough)
	}
	if len(gotNACKBytes) != 4*len(wantNACKs) {
		t.Fatalf("step %d: NACK count=%d, want %d", step, len(gotNACKBytes)/4, len(wantNACKs))
	}
	for i, wantSeq := range wantNACKs {
		gotSeq := binary.BigEndian.Uint32(gotNACKBytes[4*i : 4*i+4])
		if gotSeq != wantSeq {
			t.Fatalf("step %d: NACK[%d]=%#x, want %#x", step, i, gotSeq, wantSeq)
		}
	}
	if !bytes.Equal(r.readOut, r.delivered) {
		t.Fatalf("step %d: delivered byte stream mismatch (got %dB, want %dB)", step, len(r.readOut), len(r.delivered))
	}
}

func TestStreamingRingsDifferentialOracle(t *testing.T) {
	pending := newPendingRingOracle(0x57ea101, 0x91a902, 1)
	defer pending.close()
	for step := range 5_000 {
		pending.runStep(t, step)
	}

	reordered := newReorderedRingOracle(0x57ea201, 0x91a903, 1)
	defer reordered.close()
	for step := range 5_000 {
		reordered.stepDeliver(t, step)
	}
}

func TestStreamingRingsUint32WraparoundOracle(t *testing.T) {
	// Sweep repeatedly across 0xFFFFFFF0 -> 0x00000010 on both pending and reordered rings.
	pendingStarts := []uint32{0xFFFFFFF0, 0xFFFFFFFC, 0xFFFFFFFF, 0xFFFFFFE0}
	for i, start := range pendingStarts {
		pending := newPendingRingOracle(0x777a01+uint64(i), 0xbeef01+uint64(i), start)
		for step := range 1_250 {
			pending.runStep(t, step)
		}
		pending.close()
	}

	reorderedStarts := []uint32{0xFFFFFFF0, 0xFFFFFFFD, 0xFFFFFFFF, 0xFFFFFFE4}
	for i, start := range reorderedStarts {
		reordered := newReorderedRingOracle(0x777a02+uint64(i), 0xbeef02+uint64(i), start)
		for step := range 1_250 {
			reordered.stepDeliver(t, step)
		}
		// Explicitly flush remaining gaps across wraparound and confirm clean lease release.
		reordered.conn.mu.Lock()
		reordered.conn.clearReorderedLocked()
		remaining := reordered.conn.reorderedCount
		reordered.conn.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("start %#x: clearReorderedLocked left count=%d", start, remaining)
		}
		reordered.close()
	}
}
