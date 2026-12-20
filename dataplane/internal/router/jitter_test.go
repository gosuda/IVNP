package router

import (
	"bytes"
	"math"
	"net/netip"
	"testing"
	"time"

	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

func TestKeepaliveJitterBoundsCenteringAndNoBoundarySpikes(t *testing.T) {
	const (
		base        = 20 * time.Second
		minWant     = 10 * time.Second // 0.50 * 20s
		maxWant     = 24 * time.Second // 1.20 * 20s (< 25s freshness & < 30s NAT TTL)
		numSessions = 200
		perSession  = 100
		total       = numSessions * perSession
	)
	var (
		sumAll       float64
		inCentral    int
		lowEdge      int
		highEdge     int
		sessionMeans = make([]float64, numSessions)
	)
	const (
		centralLo = 13.9 // ~17.0 - 3.1
		centralHi = 20.1 // ~17.0 + 3.1
		edgeSpan  = 0.28 // 2% of 14s range
	)
	for s := range numSessions {
		var st keepaliveJitterState
		var sessSum float64
		for range perSession {
			d := st.Next(base)
			if d < minWant || d > maxWant {
				t.Fatalf("keepaliveJitter.Next(%v) = %v, outside [%v, %v]", base, d, minWant, maxWant)
			}
			sec := d.Seconds()
			sumAll += sec
			sessSum += sec
			if sec >= centralLo && sec <= centralHi {
				inCentral++
			}
			if sec < minWant.Seconds()+edgeSpan {
				lowEdge++
			}
			if sec > maxWant.Seconds()-edgeSpan {
				highEdge++
			}
		}
		sessionMeans[s] = sessSum / float64(perSession)
	}
	mean := sumAll / float64(total)
	if mean < 16.2 || mean > 17.8 {
		t.Fatalf("mean keepalive = %.3fs, want centered near 17.0s [16.2, 17.8]", mean)
	}
	// Uniform over [10, 24] would put ~44.3% in [13.9, 20.1]; bell-shaped Normal puts ~65-72%.
	centralFrac := float64(inCentral) / float64(total)
	if centralFrac < 0.58 {
		t.Fatalf("central 1-sigma fraction = %.3f, want bell-shaped >= 0.58", centralFrac)
	}
	// Boundary 2% edge bins must not show clamp pile-up.
	if lowFrac := float64(lowEdge) / float64(total); lowFrac > 0.025 {
		t.Fatalf("low-boundary edge fraction = %.4f, want <= 0.025 (clamp pile-up)", lowFrac)
	}
	if highFrac := float64(highEdge) / float64(total); highFrac > 0.025 {
		t.Fatalf("high-boundary edge fraction = %.4f, want <= 0.025 (clamp pile-up)", highFrac)
	}

	// Verify 1,000-step OU drift stays strictly within [keepaliveCenterMin, keepaliveCenterMax]
	// and mean-reverts around keepaliveCenterMean.
	var drift keepaliveJitterState
	var centerSum float64
	const steps = 1000
	for range steps {
		_ = drift.Next(base)
		c := math.Float64frombits(drift.centerRatioBits.Load())
		if c < keepaliveCenterMin || c > keepaliveCenterMax {
			t.Fatalf("OU center ratio = %.5f, outside [%.2f, %.2f]", c, keepaliveCenterMin, keepaliveCenterMax)
		}
		centerSum += c
	}
	if avgC := centerSum / steps; avgC < 0.78 || avgC > 0.92 {
		t.Fatalf("1000-step OU mean center = %.4f, want near 0.85 [0.78, 0.92]", avgC)
	}

	// Verify distinct sessions start with diverse centers (2nd-order hierarchy).
	var sessMeanSum, sessVarSum float64
	for _, m := range sessionMeans {
		sessMeanSum += m
	}
	avgSessMean := sessMeanSum / float64(len(sessionMeans))
	for _, m := range sessionMeans {
		diff := m - avgSessMean
		sessVarSum += diff * diff
	}
	sessStd := math.Sqrt(sessVarSum / float64(len(sessionMeans)))
	if sessStd < 0.35 {
		t.Fatalf("between-session mean std = %.3fs, want >= 0.35s", sessStd)
	}
}

func TestJitteredNormalDurationAndPaddingBounds(t *testing.T) {
	const base = 550 * time.Millisecond
	minWant := time.Duration(float64(base) * retryJitterMinFrac)
	maxWant := time.Duration(float64(base) * retryJitterMaxFrac)
	var sum time.Duration
	const n = 4000
	for range n {
		d := jitteredNormalDuration(base)
		if d < minWant || d > maxWant {
			t.Fatalf("jitteredNormalDuration(%v) = %v, outside [%v, %v]", base, d, minWant, maxWant)
		}
		sum += d
	}
	mean := sum / n
	if mean < base-25*time.Millisecond || mean > base+25*time.Millisecond {
		t.Fatalf("jitteredNormalDuration mean = %v, want near %v", mean, base)
	}

	seenSizes := make(map[int]bool)
	for range 1000 {
		p := keepalivePaddingLen(vquicKeepalivePadMean, vquicKeepalivePadStd, 0, vquicKeepaliveMaxPad)
		if p < 0 || p > vquicKeepaliveMaxPad {
			t.Fatalf("keepalivePaddingLen = %d, outside [0, %d]", p, vquicKeepaliveMaxPad)
		}
		seenSizes[p] = true
	}
	if len(seenSizes) < 30 {
		t.Fatalf("keepalivePaddingLen produced only %d distinct sizes, want broad spread", len(seenSizes))
	}

	// Extreme base durations must saturate cleanly without int64 wraparound.
	var st keepaliveJitterState
	if got := st.Next(math.MaxInt64); got < math.MaxInt64/2 {
		t.Fatalf("keepaliveJitter.Next(MaxInt64) wrapped to %v", got)
	}
	if got := jitteredNormalDuration(math.MaxInt64); got < math.MaxInt64/2 {
		t.Fatalf("jitteredNormalDuration(MaxInt64) wrapped to %v", got)
	}
}

func TestJitterZeroAllocs(t *testing.T) {
	var st keepaliveJitterState
	_ = st.Next(20 * time.Second)
	if allocs := testing.AllocsPerRun(500, func() {
		_ = st.Next(20 * time.Second)
		_ = jitteredNormalDuration(550 * time.Millisecond)
		_ = keepalivePaddingLen(vquicKeepalivePadMean, vquicKeepalivePadStd, 0, vquicKeepaliveMaxPad)
	}); allocs != 0 {
		t.Fatalf("jitter helpers allocated %.1f allocs/run, want 0", allocs)
	}
}

func BenchmarkKeepaliveJitter2ndOrder(b *testing.B) {
	var st keepaliveJitterState
	b.ReportAllocs()
	for b.Loop() {
		_ = st.Next(20 * time.Second)
	}
}

func TestVQUICReassemblyZeroCopyLeaseLifecycleAndEviction(t *testing.T) {
	beforeLeases := pool.ActiveLeases()
	sess := &vquicSession{
		reassembly: make(map[uint32]*vquicReassemblyEntry),
	}
	nowNano := int64(100 * time.Second)
	payload := bytes.Repeat([]byte("VQUIC-ZEROCOPY-"), 1024) // 15,360 bytes
	const chunkSize = 1280
	func() {
		sess.mu.Lock()
		defer sess.mu.Unlock()

		// 1. Complete a 12-chunk reassembly and verify exact bytes + entry recycling.
		for off := 0; off < len(payload); off += chunkSize {
			end := min(off+chunkSize, len(payload))
			lease, n := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
				MsgID:    42,
				Offset:   uint16(off),
				TotalLen: uint16(len(payload)),
				Data:     payload[off:end],
			}, nowNano)
			if end < len(payload) {
				if lease != nil || n != 0 {
					if lease != nil {
						lease.ReleaseSensitive()
					}
					t.Fatalf("premature completion at off=%d", off)
				}
				continue
			}
			if lease == nil || n != len(payload) {
				t.Fatalf("final chunk returned (%v, %d), want non-nil lease of len %d", lease, n, len(payload))
			}
			got, ok := lease.Bytes(n)
			if !ok || !bytes.Equal(got, payload) {
				lease.ReleaseSensitive()
				t.Fatal("reassembled payload mismatch")
			}
			lease.ReleaseSensitive()
		}
		if len(sess.reassembly) != 0 || sess.reassemblyBytes != 0 {
			t.Fatalf("after completion: len=%d bytes=%d, want 0/0", len(sess.reassembly), sess.reassemblyBytes)
		}
		if len(sess.freeReassembly) != 1 {
			t.Fatalf("freeReassembly = %d, want 1 recycled entry", len(sess.freeReassembly))
		}
		if got := pool.ActiveLeases(); got != beforeLeases {
			t.Fatalf("ActiveLeases after completion = %d, want %d", got, beforeLeases)
		}

		// 2. Partial message expired by sweepSessionReassemblyLocked releases its lease cleanly.
		if lease, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
			MsgID: 99, Offset: 0, TotalLen: 4096, Data: payload[:chunkSize],
		}, nowNano); lease != nil {
			lease.ReleaseSensitive()
			t.Fatal("unexpected completion on single partial chunk")
		}
		sweepSessionReassemblyLocked(sess, nowNano+int64(vquicReassemblyTTL))
		if len(sess.reassembly) != 0 || sess.reassemblyBytes != 0 {
			t.Fatalf("after TTL sweep: len=%d bytes=%d, want 0/0", len(sess.reassembly), sess.reassemblyBytes)
		}
		if got := pool.ActiveLeases(); got != beforeLeases {
			t.Fatalf("ActiveLeases after TTL sweep = %d, want %d", got, beforeLeases)
		}

		// 3. Out-of-order >4 disjoint gaps spill ranges beyond inline rangesBuf[4],
		// complete cleanly, and recycle back to 0-alloc inline storage on next reuse.
		const gapChunk = 64
		const gapMsgLen = gapChunk * 12 // 6 even chunks -> 6 disjoint ranges (> cap 4)
		gapPayload := payload[:gapMsgLen]
		for idx := 0; idx < 12; idx += 2 {
			off := idx * gapChunk
			if lease, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
				MsgID: 150, Offset: uint16(off), TotalLen: gapMsgLen, Data: gapPayload[off : off+gapChunk],
			}, nowNano); lease != nil {
				lease.ReleaseSensitive()
				t.Fatalf("premature completion at even gap chunk %d", idx)
			}
		}
		if gotRanges := len(sess.reassembly[150].ranges); gotRanges != 6 {
			t.Fatalf("disjoint ranges len = %d, want 6 (> inline cap 4)", gotRanges)
		}
		for idx := 1; idx < 12; idx += 2 {
			off := idx * gapChunk
			lease, n := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
				MsgID: 150, Offset: uint16(off), TotalLen: gapMsgLen, Data: gapPayload[off : off+gapChunk],
			}, nowNano)
			if idx < 11 {
				if lease != nil {
					lease.ReleaseSensitive()
					t.Fatalf("premature completion at odd fill chunk %d", idx)
				}
				continue
			}
			if lease == nil || n != gapMsgLen {
				t.Fatalf("final odd fill chunk = (%v, %d), want len %d", lease, n, gapMsgLen)
			}
			got, ok := lease.Bytes(n)
			if !ok || !bytes.Equal(got, gapPayload) {
				lease.ReleaseSensitive()
				t.Fatal("gap-spilled reassembled bytes mismatch")
			}
			lease.ReleaseSensitive()
		}
		if got := pool.ActiveLeases(); got != beforeLeases {
			t.Fatalf("ActiveLeases after >4-gap completion = %d, want %d", got, beforeLeases)
		}
	}()

	// 4. Steady-state 12-chunk reassembly performs zero heap allocations (even after >4-gap spill).
	msgID := uint32(200)
	allocs := testing.AllocsPerRun(50, func() {
		msgID++
		sess.mu.Lock()
		for off := 0; off < len(payload); off += chunkSize {
			end := min(off+chunkSize, len(payload))
			lease, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
				MsgID:    msgID,
				Offset:   uint16(off),
				TotalLen: uint16(len(payload)),
				Data:     payload[off:end],
			}, nowNano)
			if lease != nil {
				lease.ReleaseSensitive()
			}
		}
		sess.mu.Unlock()
	})
	if allocs != 0 {
		t.Fatalf("steady-state 12-chunk VQUIC reassembly allocs/run = %.1f, want 0", allocs)
	}

	// 5. LRU eviction under vquicMaxReassemblyBytes releases evicted leases cleanly,
	// and sess.close() releases all remaining active partial reassembly leases.
	func() {
		sess.mu.Lock()
		defer sess.mu.Unlock()
		const partialTotal = 32768
		evictCount := vquicMaxReassemblyBytes/partialTotal + 4
		for i := range evictCount {
			if lease, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
				MsgID:    uint32(1000 + i),
				Offset:   0,
				TotalLen: partialTotal,
				Data:     payload[:chunkSize],
			}, nowNano+int64(i)); lease != nil {
				lease.ReleaseSensitive()
				t.Fatal("unexpected completion during LRU eviction setup")
			}
		}
		if sess.reassemblyBytes > vquicMaxReassemblyBytes {
			t.Fatalf("reassemblyBytes = %d > max %d", sess.reassemblyBytes, vquicMaxReassemblyBytes)
		}
		if len(sess.reassembly) == 0 {
			t.Fatal("expected active partial entries prior to sess.close()")
		}
	}()

	sess.close()
	if got := pool.ActiveLeases(); got != beforeLeases {
		t.Fatalf("ActiveLeases after LRU eviction + sess.close() = %d, want %d (slab leak)", got, beforeLeases)
	}
}

func TestVQUICKeepaliveIdleSuppressionAndVariablePadding(t *testing.T) {
	var cipherKey [32]byte
	for i := range cipherKey {
		cipherKey[i] = 0x42
	}
	sendCipher, err := dataplanevquic.NewPacketCipher(0x1303, cipherKey, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sendCipher.Wipe()

	egress := newVQUICEgressRing(64, 16)
	mgr := &VQUICManager{
		keepalive:   20 * time.Second,
		idleTimeout: 10 * time.Minute,
	}
	mgr.runtimeState.Store(&vquicRuntimeState{egressRings: []*vquicEgressRing{egress}})

	sess := &vquicSession{
		peer:              foundation.Hash{1},
		sendCipher:        sendCipher,
		remote:            netip.MustParseAddrPort("127.0.0.1:4433"),
		reassembly:        make(map[uint32]*vquicReassemblyEntry),
		lastActivityNano:  int64(100 * time.Second),
		nextKeepaliveNano: int64(105 * time.Second),
	}

	// 1. Active session (idle = 5s < minIdle = 10s): must defer without sending FramePing.
	mgr.maintainSession(sess, int64(105*time.Second))
	var popped [4]vquicEgressPacket
	if got := egress.popBatch(popped[:]); got != 0 {
		t.Fatalf("active session emitted %d keepalive packets, want 0", got)
	}
	sess.mu.Lock()
	deferredNext := sess.nextKeepaliveNano
	sess.mu.Unlock()
	minDeferred := int64(100*time.Second) + int64(10*time.Second)
	maxDeferred := int64(100*time.Second) + int64(24*time.Second)
	if deferredNext < minDeferred || deferredNext > maxDeferred {
		t.Fatalf("deferred nextKeepaliveNano = %v, want in [%v, %v]", time.Duration(deferredNext), time.Duration(minDeferred), time.Duration(maxDeferred))
	}

	// 2. Idle session emits variable-length padded FramePing packets across cycles.
	wireLens := make(map[int]bool)
	nowNano := int64(200 * time.Second)
	for range 32 {
		sess.mu.Lock()
		sess.lastActivityNano = nowNano - int64(15*time.Second)
		sess.nextKeepaliveNano = nowNano
		sess.mu.Unlock()
		mgr.maintainSession(sess, nowNano)
		if got := egress.popBatch(popped[:1]); got != 1 {
			t.Fatal("idle session did not emit keepalive packet")
		}
		wireLens[popped[0].n] = true
		popped[0].lease.Release()
		popped[0] = vquicEgressPacket{}
		nowNano += int64(20 * time.Second)
	}
	if len(wireLens) < 8 {
		t.Fatalf("idle VQUIC keepalive produced only %d distinct wire lengths, want variable padding", len(wireLens))
	}
}
