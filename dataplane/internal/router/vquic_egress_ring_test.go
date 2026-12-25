package router

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"

	"gosuda.org/ivnp/internal/pool"
)

func makeTestEgressPacket(t *testing.T, seq uint32) vquicEgressPacket {
	t.Helper()
	lease, ok := pool.AcquireLease(16)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	buf, ok := lease.Bytes(16)
	if !ok {
		lease.Release()
		t.Fatal("lease.Bytes failed")
	}
	binary.BigEndian.PutUint32(buf[:4], seq)
	return vquicEgressPacket{
		lease:  lease,
		n:      16,
		remote: netip.MustParseAddrPort("127.0.0.1:9000"),
	}
}

func TestVQUICEgressRingWrapOverflowAndDrain(t *testing.T) {
	baseLeases := pool.ActiveLeases()
	ring := newVQUICEgressRing(8, 8)

	// Push 6, pop 4, push 8 -> exercises head/tail wrap-around and 2 overflow packets.
	batch1 := make([]vquicEgressPacket, 6)
	for i := range batch1 {
		batch1[i] = makeTestEgressPacket(t, uint32(i))
	}
	overflow, closed := ring.pushBatch(batch1, nil)
	if closed || len(overflow) != 0 {
		t.Fatalf("batch1 pushBatch = (overflow=%d, closed=%v), want (0, false)", len(overflow), closed)
	}

	var popped [4]vquicEgressPacket
	if n := ring.popBatch(popped[:]); n != 4 {
		t.Fatalf("popBatch = %d, want 4", n)
	}
	for i := range 4 {
		data, ok := popped[i].lease.Bytes(popped[i].n)
		if !ok || binary.BigEndian.Uint32(data[:4]) != uint32(i) {
			t.Fatalf("popped[%d] seq mismatch", i)
		}
		popped[i].lease.Release()
	}

	batch2 := make([]vquicEgressPacket, 8)
	for i := range batch2 {
		batch2[i] = makeTestEgressPacket(t, uint32(6+i))
	}
	overflow, closed = ring.pushBatch(batch2, nil)
	if closed || len(overflow) != 2 {
		t.Fatalf("batch2 pushBatch = (overflow=%d, closed=%v), want (2, false)", len(overflow), closed)
	}
	for i, pkt := range overflow {
		data, ok := pkt.lease.Bytes(pkt.n)
		if !ok || binary.BigEndian.Uint32(data[:4]) != uint32(12+i) {
			t.Fatalf("overflow[%d] seq mismatch", i)
		}
		pkt.lease.Release()
	}

	// Pop 3 more and verify FIFO order across wrap boundary (seqs 4, 5, 6).
	var popped2 [3]vquicEgressPacket
	if n := ring.popBatch(popped2[:]); n != 3 {
		t.Fatalf("popBatch2 = %d, want 3", n)
	}
	for i := range 3 {
		data, ok := popped2[i].lease.Bytes(popped2[i].n)
		if !ok || binary.BigEndian.Uint32(data[:4]) != uint32(4+i) {
			t.Fatalf("popped2[%d] seq = %d, want %d", i, binary.BigEndian.Uint32(data[:4]), 4+i)
		}
		popped2[i].lease.Release()
	}

	// Close and drain remaining 5 packets (seqs 7..11); verify zero lease leak.
	ring.closeAndDrain()

	afterClose := []vquicEgressPacket{makeTestEgressPacket(t, 99)}
	overflow, closed = ring.pushBatch(afterClose, nil)
	if !closed || len(overflow) != 0 {
		t.Fatalf("pushBatch after close = (overflow=%d, closed=%v), want (0, true)", len(overflow), closed)
	}
	releaseVQUICEgressPackets(afterClose)

	if got := pool.ActiveLeases(); got != baseLeases {
		t.Fatalf("pool.ActiveLeases() = %d, want %d (leaked %d)", got, baseLeases, got-baseLeases)
	}
}

func TestVQUICEgressRingTXSessionSchedulingAndDrain(t *testing.T) {
	ring := newVQUICEgressRing(4, 4)
	s1, s2, s3, s4, s5 := &vquicSession{}, &vquicSession{}, &vquicSession{}, &vquicSession{}, &vquicSession{}

	for i, s := range []*vquicSession{s1, s2, s3, s4} {
		queued, closed := ring.pushTXSession(s)
		if !queued || closed {
			t.Fatalf("pushTXSession[%d] = (%v, %v), want (true, false)", i, queued, closed)
		}
	}
	// Ring is full (cap 4): 5th session must report queued=false, closed=false.
	if queued, closed := ring.pushTXSession(s5); queued || closed {
		t.Fatalf("full pushTXSession = (%v, %v), want (false, false)", queued, closed)
	}

	var pktDst [4]vquicEgressPacket
	var txDst [2]*vquicSession
	nPkts, nTX := ring.popWork(pktDst[:], txDst[:])
	if nPkts != 0 || nTX != 2 || txDst[0] != s1 || txDst[1] != s2 {
		t.Fatalf("popWork = (%d, %d, %p, %p), want (0, 2, s1, s2)", nPkts, nTX, txDst[0], txDst[1])
	}

	// Requeue s1 and s2 across wrap-around boundary, plus verify overflow on saturation.
	overflow, closed := ring.requeueTXSessions([]*vquicSession{s1, s2, s5}, nil)
	if closed || len(overflow) != 1 || overflow[0] != s5 {
		t.Fatalf("requeueTXSessions = (overflow=%v, closed=%v), want ([s5], false)", overflow, closed)
	}
	var txDst4 [4]*vquicSession
	_, nTX = ring.popWork(pktDst[:], txDst4[:])
	if nTX != 4 || txDst4[0] != s3 || txDst4[1] != s4 || txDst4[2] != s1 || txDst4[3] != s2 {
		t.Fatalf("wrapped popWork = %d sessions, want [s3 s4 s1 s2]", nTX)
	}

	// Full pre-sealed packet batch must skip popping txDst to avoid needless requeue churn.
	baseLeases := pool.ActiveLeases()
	pkts := []vquicEgressPacket{
		makeTestEgressPacket(t, 1),
		makeTestEgressPacket(t, 2),
		makeTestEgressPacket(t, 3),
		makeTestEgressPacket(t, 4),
	}
	if ov, cl := ring.pushBatch(pkts, nil); cl || len(ov) != 0 {
		t.Fatalf("pushBatch = (overflow=%d, closed=%v)", len(ov), cl)
	}
	if q, cl := ring.pushTXSession(s1); !q || cl {
		t.Fatalf("pushTXSession(s1) = (%v, %v)", q, cl)
	}
	nPkts, nTX = ring.popWork(pktDst[:], txDst[:])
	if nPkts != 4 || nTX != 0 {
		t.Fatalf("full pkt popWork = (%d, %d), want (4, 0)", nPkts, nTX)
	}
	releaseVQUICEgressPackets(pktDst[:nPkts])
	nPkts, nTX = ring.popWork(pktDst[:], txDst[:])
	if nPkts != 0 || nTX != 1 || txDst[0] != s1 {
		t.Fatalf("follow-up popWork = (%d, %d, %p), want (0, 1, s1)", nPkts, nTX, txDst[0])
	}

	ring.closeAndDrain()
	if queued, closed := ring.pushTXSession(s1); queued || !closed {
		t.Fatalf("pushTXSession after close = (%v, %v), want (false, true)", queued, closed)
	}
	if _, closed := ring.requeueTXSessions([]*vquicSession{s1}, nil); !closed {
		t.Fatal("requeueTXSessions after close = false, want true")
	}
	if got := pool.ActiveLeases(); got != baseLeases {
		t.Fatalf("pool.ActiveLeases() = %d, want %d (leaked %d)", got, baseLeases, got-baseLeases)
	}
}

func TestVQUICDirectSealLeaseHandoffAndCoalescing(t *testing.T) {
	baseLeases := pool.ActiveLeases()
	makeFrame := func(n int, singleton bool) vquicPendingFrame {
		lease, ok := pool.AcquireLease(n)
		if !ok {
			t.Fatal("AcquireLease failed")
		}
		buf, ok := lease.Bytes(n)
		if !ok {
			lease.Release()
			t.Fatal("lease.Bytes failed")
		}
		for i := range buf {
			buf[i] = byte(i)
		}
		return vquicPendingFrame{lease: lease, n: n, singleton: singleton}
	}

	sess := &vquicSession{}

	// 1. Two full 1291B bulk fragments cannot coalesce (1291+1291 > 1320): direct handoff succeeds.
	f1 := makeFrame(1291, false)
	f2 := makeFrame(1291, false)
	sess.mu.Lock()
	sess.pendingFrames = []vquicPendingFrame{f1, f2}
	sess.pendingBytes = f1.n + f2.n
	lease1, n1, direct1 := sess.popSingleFrameForDirectSealLocked(false, true, vquicTargetPayload)
	sess.mu.Unlock()
	if !direct1 || lease1 != f1.lease || n1 != 1291 {
		t.Fatalf("direct bulk handoff = (%p, %d, %v), want (%p, 1291, true)", lease1, n1, direct1, f1.lease)
	}
	lease1.ReleaseSensitive()
	sess.mu.Lock()
	lease2, n2, direct2 := sess.popSingleFrameForDirectSealLocked(false, true, vquicTargetPayload)
	sess.mu.Unlock()
	if !direct2 || lease2 != f2.lease || n2 != 1291 {
		t.Fatalf("second direct bulk handoff = (%p, %d, %v), want (%p, 1291, true)", lease2, n2, direct2, f2.lease)
	}
	lease2.ReleaseSensitive()

	// 2. Priority singleton + non-singleton RouterInfo that fit together MUST NOT skip coalescing.
	p1 := makeFrame(120, true)
	p2 := makeFrame(400, false)
	sess.mu.Lock()
	sess.priorityFrames = []vquicPendingFrame{p1, p2}
	sess.priorityBytes = p1.n + p2.n
	_, _, directCoalesce := sess.popSingleFrameForDirectSealLocked(true, true, vquicTargetPayload)
	sess.mu.Unlock()
	if directCoalesce {
		t.Fatal("singleton + fitting non-singleton frame skipped coalescing")
	}

	// 3. Two priority singletons cannot coalesce even when small: direct handoff applies.
	p3 := makeFrame(120, true)
	p4 := makeFrame(120, true)
	sess.mu.Lock()
	for i := range sess.priorityFrames {
		sess.priorityFrames[i].release()
	}
	sess.priorityFrames = []vquicPendingFrame{p3, p4}
	sess.priorityHead = 0
	sess.priorityBytes = p3.n + p4.n
	lease3, n3, directSingleton := sess.popSingleFrameForDirectSealLocked(true, true, vquicTargetPayload)
	sess.mu.Unlock()
	if !directSingleton || lease3 != p3.lease || n3 != 120 {
		t.Fatalf("back-to-back singleton handoff = (%p, %d, %v), want (%p, 120, true)", lease3, n3, directSingleton, p3.lease)
	}
	lease3.ReleaseSensitive()
	sess.close()

	if got := pool.ActiveLeases(); got != baseLeases {
		t.Fatalf("pool.ActiveLeases() = %d, want %d (leaked %d)", got, baseLeases, got-baseLeases)
	}
}

func TestVQUICEgressRingConcurrentWakeupAndZeroLeak(t *testing.T) {
	baseLeases := pool.ActiveLeases()
	ring := newVQUICEgressRing(64, 16)

	const producers = 4
	const batchesPerProducer = 64
	const pktsPerBatch = 5
	const totalExpected = producers * batchesPerProducer * pktsPerBatch

	done := make(chan struct{})
	var received int
	var overflowTotal int
	var overflowMu sync.Mutex

	totalDone := func() bool {
		overflowMu.Lock()
		defer overflowMu.Unlock()
		return received+overflowTotal == totalExpected
	}

	go func() {
		defer close(done)
		var dst [16]vquicEgressPacket
		for {
			n := ring.popBatch(dst[:])
			if n == 0 {
				if totalDone() {
					return
				}
				_, ok := <-ring.notify
				if !ok {
					return
				}
				continue
			}
			for i := range n {
				dst[i].lease.Release()
				dst[i] = vquicEgressPacket{}
				received++
			}
			if totalDone() {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for p := range producers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var pkts [pktsPerBatch]vquicEgressPacket
			var overflowScratch [pktsPerBatch]vquicEgressPacket
			for b := range batchesPerProducer {
				for i := range pktsPerBatch {
					pkts[i] = makeTestEgressPacket(t, uint32(id*10000+b*pktsPerBatch+i))
				}
				overflow, closed := ring.pushBatch(pkts[:], overflowScratch[:0])
				if closed {
					releaseVQUICEgressPackets(pkts[:])
					return
				}
				if len(overflow) > 0 {
					releaseVQUICEgressPackets(overflow)
					overflowMu.Lock()
					overflowTotal += len(overflow)
					overflowMu.Unlock()
					select {
					case ring.notify <- struct{}{}:
					default:
					}
				}
			}
		}(p)
	}
	wg.Wait()
	<-done
	ring.closeAndDrain()

	if received+overflowTotal != totalExpected {
		t.Fatalf("received(%d) + overflow(%d) = %d, want %d", received, overflowTotal, received+overflowTotal, totalExpected)
	}
	if got := pool.ActiveLeases(); got != baseLeases {
		t.Fatalf("pool.ActiveLeases() = %d, want %d (leaked %d)", got, baseLeases, got-baseLeases)
	}
}
