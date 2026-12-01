package router

import (
	"net/netip"
	"testing"
	"time"

	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

func TestVQUICInFlightRingSortedACKCompactionGrowthAndPTO(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	nowNano := vquicTimeNano(now)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
		Keepalive:     10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	sess := &vquicSession{
		peer:             foundation.Hash{1},
		nextSendPN:       1,
		cwnd:             vquicInitialCWND,
		ssthresh:         vquicMaxCWND,
		lastActivityNano: nowNano,
		inFlight:         make([]vquicInFlightEntry, vquicInFlightInitialCap),
		reassembly:       make(map[uint32]*vquicReassemblyEntry),
	}

	// Push 100 packets to exercise power-of-two ring growth (64 -> 128).
	sess.mu.Lock()
	for i := uint64(1); i <= 100; i++ {
		lease, ok := pool.AcquireLease(16)
		if !ok {
			sess.mu.Unlock()
			t.Fatal("AcquireLease failed")
		}
		entry := vquicInFlightEntry{
			payloadLease: lease,
			pn:           i,
			sentAtNano:   nowNano + int64(i)*int64(time.Millisecond),
			nextSendNano: nowNano + int64(i)*int64(time.Millisecond) + int64(vquicDataInitialRTO),
			payloadLen:   16,
			wireLen:      48,
		}
		if !sess.pushInFlightLocked(entry) {
			lease.Release()
			sess.mu.Unlock()
			t.Fatalf("pushInFlightLocked(%d) failed", i)
		}
		sess.bytesInFlight += 48
	}
	sess.nextSendPN = 101
	if len(sess.inFlight) != 128 {
		sess.mu.Unlock()
		t.Fatalf("inFlight capacity = %d, want 128", len(sess.inFlight))
	}
	if got := sess.oldestUnackedPNLocked(); got != 1 {
		sess.mu.Unlock()
		t.Fatalf("oldestUnackedPNLocked() = %d, want 1", got)
	}

	// ACK interior range [2..90] leaving PN 1 unacked (creates interior holes).
	parsed := &dataplanevquic.ParsedFrames{
		HasACK:     true,
		ACKLargest: 90,
		ACKRanges:  []dataplanevquic.ACKRange{{Start: 2, End: 90}},
	}
	_ = mgr.processACKLocked(sess, parsed, nowNano+int64(100*time.Millisecond), nil)
	if sess.inFlightActive != 10 { // PN 91..100 remain (PN 1 had no sendCipher so fast-retransmit detached it)
		sess.mu.Unlock()
		t.Fatalf("inFlightActive = %d, want 10", sess.inFlightActive)
	}
	if got := sess.oldestUnackedPNLocked(); got != 91 {
		sess.mu.Unlock()
		t.Fatalf("oldestUnackedPNLocked() after ACK + fast-retx detach = %d, want 91", got)
	}

	// Create an interior hole at 95 and compact in-place.
	idx95 := (sess.inFlightHead + sess.inFlightLowerBoundLocked(95)) & (len(sess.inFlight) - 1)
	if sess.inFlight[idx95].pn != 95 {
		sess.mu.Unlock()
		t.Fatalf("lowerBound(95) landed on pn=%d", sess.inFlight[idx95].pn)
	}
	sess.inFlight[idx95].release()
	sess.inFlight[idx95].acked = true
	sess.inFlightActive--
	sess.compactInFlightLocked()
	if sess.inFlightLen != 9 || sess.inFlightActive != 9 {
		sess.mu.Unlock()
		t.Fatalf("after compaction len=%d active=%d, want 9/9", sess.inFlightLen, sess.inFlightActive)
	}
	// Verify strict monotonic ordering after compaction.
	mask := len(sess.inFlight) - 1
	var prev uint64
	for k := range sess.inFlightLen {
		e := sess.inFlight[(sess.inFlightHead+k)&mask]
		if e.acked || e.pn <= prev || e.pn == 95 {
			sess.mu.Unlock()
			t.Fatalf("compacted entry %d invalid: %+v (prev=%d)", k, e, prev)
		}
		prev = e.pn
	}
	sess.mu.Unlock()

	// Closing session must release all remaining leases cleanly.
	sess.close()
	sess.mu.Lock()
	if sess.inFlightLen != 0 || sess.inFlightActive != 0 || sess.bytesInFlight != 0 {
		sess.mu.Unlock()
		t.Fatalf("close left non-zero inFlight state: len=%d active=%d bytes=%d", sess.inFlightLen, sess.inFlightActive, sess.bytesInFlight)
	}
	sess.mu.Unlock()
}

func TestVQUICMaintenanceZeroAllocIdleSkip(t *testing.T) {
	clock := transportTestClock{now: time.Unix(1_700_000_000, 0)}
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
		Keepalive:     10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.runtimeState.Store(&vquicRuntimeState{
		bindings: TransportBindings{Clock: clock},
	})
	peer := foundation.Hash{7}
	sess := mgr.newSession(peer, false, [8]byte{1}, [8]byte{2}, netip.MustParseAddrPort("127.0.0.1:4433"), nil, nil, 1, 0, clock.now)
	mgr.mu.Lock()
	mgr.sessionsByPeer[peer] = sess
	mgr.sessionsByCID[sess.localCID] = sess
	mgr.activeSessions.Store(1)
	mgr.mu.Unlock()
	t.Cleanup(sess.close)

	if next := sess.nextWorkNano.Load(); next <= vquicTimeNano(clock.now) {
		t.Fatalf("idle session nextWorkNano = %d, want > %d", next, vquicTimeNano(clock.now))
	}

	// Hold sess.mu across tickMaintenance: if tickMaintenance tried to lock the
	// idle session, this test would deadlock immediately!
	var scratch []*vquicSession
	sess.mu.Lock()
	scratch = mgr.tickMaintenance(false, scratch)
	scratch = mgr.tickMaintenance(true, scratch)
	sess.mu.Unlock()

	// Verify 0 allocs per tick once scratch slice is warmed.
	allocs := testing.AllocsPerRun(100, func() {
		scratch = mgr.tickMaintenance(false, scratch)
	})
	if allocs != 0 {
		t.Fatalf("idle tickMaintenance allocs/run = %.2f, want 0", allocs)
	}
}

func BenchmarkVQUICMaintenanceIdleTick(b *testing.B) {
	clock := transportTestClock{now: time.Unix(1_700_000_000, 0)}
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
		Keepalive:     10 * time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	mgr.runtimeState.Store(&vquicRuntimeState{
		bindings: TransportBindings{Clock: clock},
	})
	mgr.mu.Lock()
	for i := range 32 {
		var peer foundation.Hash
		peer[0] = byte(i + 1)
		cid := [8]byte{byte(i + 1)}
		sess := mgr.newSession(peer, false, cid, cid, netip.MustParseAddrPort("127.0.0.1:4433"), nil, nil, 1, 0, clock.now)
		mgr.sessionsByPeer[peer] = sess
		mgr.sessionsByCID[cid] = sess
		b.Cleanup(sess.close)
	}
	mgr.mu.Unlock()
	mgr.activeSessions.Store(32)
	scratch := make([]*vquicSession, 0, 32)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		scratch = mgr.tickMaintenance(false, scratch)
	}
}

func BenchmarkVQUICInFlightPushAndACK(b *testing.B) {
	nowNano := vquicTimeNano(time.Unix(1_700_000_000, 0))
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
	})
	if err != nil {
		b.Fatal(err)
	}
	sess := &vquicSession{
		nextSendPN: 1,
		cwnd:       vquicInitialCWND,
		ssthresh:   vquicMaxCWND,
		inFlight:   make([]vquicInFlightEntry, vquicInFlightInitialCap),
		reassembly: make(map[uint32]*vquicReassemblyEntry),
	}
	parsed := &dataplanevquic.ParsedFrames{
		HasACK:    true,
		ACKRanges: make([]dataplanevquic.ACKRange, 1),
	}
	b.ReportAllocs()
	b.ResetTimer()
	sess.mu.Lock()
	for b.Loop() {
		pn := sess.nextSendPN
		sess.nextSendPN++
		sess.pushInFlightLocked(vquicInFlightEntry{
			pn:           pn,
			sentAtNano:   nowNano,
			nextSendNano: nowNano + int64(vquicDataInitialRTO),
			payloadLen:   1200,
			wireLen:      1248,
		})
		sess.bytesInFlight += 1248
		parsed.ACKLargest = pn
		parsed.ACKRanges[0] = dataplanevquic.ACKRange{Start: pn, End: pn}
		_ = mgr.processACKLocked(sess, parsed, nowNano+int64(time.Millisecond), nil)
	}
	sess.mu.Unlock()
}
