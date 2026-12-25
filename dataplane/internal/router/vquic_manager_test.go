package router

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

func TestVQUICInFlightRingSortedACKCompactionGrowthAndPTO(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
		Keepalive:     10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	nowNano := mgr.monoNano(now)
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
	mgr.publishSessionMapsLocked()
	mgr.activeSessions.Store(1)
	mgr.mu.Unlock()
	t.Cleanup(sess.close)

	if next := sess.nextWorkNano.Load(); next <= mgr.monoNano(clock.now) {
		t.Fatalf("idle session nextWorkNano = %d, want > %d", next, mgr.monoNano(clock.now))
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
	mgr.publishSessionMapsLocked()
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
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
	})
	if err != nil {
		b.Fatal(err)
	}
	nowNano := mgr.monoNano(time.Unix(1_700_000_000, 0))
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

func TestVQUICInFlightMaxCapGatesFlushAndNextWork(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
		Keepalive:     10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	nowNano := mgr.monoNano(now)
	var secret [32]byte
	secret[0] = 0x55
	sendCipher, err := dataplanevquic.NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	sess := mgr.newSession(foundation.Hash{2}, false, [8]byte{1}, [8]byte{2}, netip.MustParseAddrPort("127.0.0.1:4433"), sendCipher, nil, 1, 0, now)
	t.Cleanup(sess.close)

	sess.mu.Lock()
	sess.cwnd = vquicMaxCWND
	for i := uint64(1); i <= vquicInFlightMaxCap; i++ {
		lease, ok := pool.AcquireLease(16)
		if !ok {
			sess.mu.Unlock()
			t.Fatal("AcquireLease failed")
		}
		entry := vquicInFlightEntry{
			payloadLease: lease,
			pn:           i,
			sentAtNano:   nowNano,
			nextSendNano: nowNano + int64(time.Second),
			payloadLen:   16,
			wireLen:      48,
		}
		if !sess.pushInFlightLocked(entry) {
			lease.ReleaseSensitive()
			sess.mu.Unlock()
			t.Fatalf("pushInFlightLocked(%d) failed before max cap", i)
		}
		sess.bytesInFlight += 48
	}
	sess.nextSendPN = vquicInFlightMaxCap + 1

	pendingLease, ok := pool.AcquireLease(24)
	if !ok {
		sess.mu.Unlock()
		t.Fatal("AcquireLease for pending frame failed")
	}
	pendingBuf, ok := pendingLease.Bytes(24)
	if !ok {
		pendingLease.Release()
		sess.mu.Unlock()
		t.Fatal("pendingLease.Bytes failed")
	}
	pendingBuf[0] = dataplanevquic.FramePing
	sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: pendingLease, n: 24})
	sess.pendingBytes = 24

	// At vquicInFlightMaxCap, recomputeNextWorkNanoLocked must not schedule
	// immediate flush (0), and flushSessionTXLocked must emit zero packets.
	sess.recomputeNextWorkNanoLocked(mgr.idleTimeout, mgr.keepalive)
	if next := sess.nextWorkNano.Load(); next == 0 {
		sess.mu.Unlock()
		t.Fatal("nextWorkNano = 0 at vquicInFlightMaxCap, want deferred PTO timestamp")
	}
	emitted := mgr.flushSessionTXLocked(sess, nowNano, nil)
	if len(emitted) != 0 {
		for _, pkt := range emitted {
			pkt.lease.Release()
		}
		sess.mu.Unlock()
		t.Fatalf("flushSessionTXLocked emitted %d untracked packets at vquicInFlightMaxCap", len(emitted))
	}
	if remaining := len(sess.pendingFrames) - sess.pendingHead; remaining != 1 {
		sess.mu.Unlock()
		t.Fatalf("pending frames remaining = %d, want 1", remaining)
	}

	// ACKing one packet opens a slot: nextWorkNano becomes 0 and flush sends tracked.
	ackParsed := &dataplanevquic.ParsedFrames{
		HasACK:     true,
		ACKLargest: 1,
		ACKRanges:  []dataplanevquic.ACKRange{{Start: 1, End: 1}},
	}
	_ = mgr.processACKLocked(sess, ackParsed, nowNano+int64(time.Millisecond), nil)
	if got := sess.inFlightActive; got != vquicInFlightMaxCap-1 {
		sess.mu.Unlock()
		t.Fatalf("inFlightActive after ACK = %d, want %d", got, vquicInFlightMaxCap-1)
	}
	sess.recomputeNextWorkNanoLocked(mgr.idleTimeout, mgr.keepalive)
	if next := sess.nextWorkNano.Load(); next != 0 {
		sess.mu.Unlock()
		t.Fatalf("nextWorkNano after slot opened = %d, want 0", next)
	}
	emitted = mgr.flushSessionTXLocked(sess, nowNano+int64(time.Millisecond), nil)
	inFlightAfter := sess.inFlightActive
	pendingAfter := len(sess.pendingFrames) - sess.pendingHead
	sess.mu.Unlock()
	for _, pkt := range emitted {
		pkt.lease.Release()
	}
	if len(emitted) != 1 || inFlightAfter != vquicInFlightMaxCap || pendingAfter != 0 {
		t.Fatalf("after slot opened: emitted=%d inFlightActive=%d pending=%d, want 1/%d/0", len(emitted), inFlightAfter, pendingAfter, vquicInFlightMaxCap)
	}
}

func TestVQUICManagerUnregistersCIDOnSessionClose(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	binding := &sharedUDPBinding{epoch: now}
	for i := range binding.vquicShards {
		binding.vquicShards[i].entries = make(map[[dataplanevquic.ConnIDLen]byte]*vquicCIDEntry)
	}
	sock := &sharedUDPSocket{
		protocol: UDPProtocolVQUIC,
		binding:  binding,
		rx:       make(chan sharedUDPPacket, 4),
		closeCh:  make(chan struct{}),
	}
	mgr.runtimeState.Store(&vquicRuntimeState{
		bindings: TransportBindings{Clock: transportTestClock{now: now}},
		conn:     sock,
	})

	cid1 := [dataplanevquic.ConnIDLen]byte{0x11, 1, 2, 3, 4, 5, 6, 7}
	peer1 := foundation.Hash{1}
	sess1 := mgr.newSession(peer1, false, cid1, [8]byte{9}, netip.MustParseAddrPort("127.0.0.1:4433"), nil, nil, 1, 0, now)
	binding.registerVQUICCID(cid1, sock)
	mgr.mu.Lock()
	mgr.sessionsByPeer[peer1] = sess1
	mgr.sessionsByCID[cid1] = sess1
	mgr.publishSessionMapsLocked()
	mgr.activeSessions.Store(1)
	mgr.mu.Unlock()

	if binding.lookupVQUICCID(cid1) != sock {
		t.Fatal("cid1 not registered on sharedUDPBinding")
	}
	if !mgr.DropSession(peer1) {
		t.Fatal("DropSession(peer1) = false, want true")
	}
	if binding.lookupVQUICCID(cid1) != nil {
		t.Fatal("DropSession did not unregister cid1 from sharedUDPBinding")
	}

	// Also verify removeSession and ResetSessions unregister CIDs.
	cid2 := [dataplanevquic.ConnIDLen]byte{0x22, 1, 2, 3, 4, 5, 6, 7}
	peer2 := foundation.Hash{2}
	sess2 := mgr.newSession(peer2, true, cid2, [8]byte{8}, netip.MustParseAddrPort("127.0.0.1:4434"), nil, nil, 1, 0, now)
	binding.registerVQUICCID(cid2, sock)
	mgr.mu.Lock()
	mgr.sessionsByPeer[peer2] = sess2
	mgr.sessionsByCID[cid2] = sess2
	mgr.publishSessionMapsLocked()
	mgr.activeSessions.Store(1)
	mgr.mu.Unlock()
	mgr.removeSession(sess2)
	if binding.lookupVQUICCID(cid2) != nil {
		t.Fatal("removeSession did not unregister cid2 from sharedUDPBinding")
	}

	cid3 := [dataplanevquic.ConnIDLen]byte{0x33, 1, 2, 3, 4, 5, 6, 7}
	peer3 := foundation.Hash{3}
	sess3 := mgr.newSession(peer3, false, cid3, [8]byte{7}, netip.MustParseAddrPort("127.0.0.1:4435"), nil, nil, 1, 0, now)
	binding.registerVQUICCID(cid3, sock)
	mgr.mu.Lock()
	mgr.sessionsByPeer[peer3] = sess3
	mgr.sessionsByCID[cid3] = sess3
	mgr.publishSessionMapsLocked()
	mgr.activeSessions.Store(1)
	mgr.mu.Unlock()
	if dropped := mgr.ResetSessions(); dropped != 1 {
		t.Fatalf("ResetSessions() = %d, want 1", dropped)
	}
	if binding.lookupVQUICCID(cid3) != nil {
		t.Fatal("ResetSessions did not unregister cid3 from sharedUDPBinding")
	}
}

func TestVQUICHandshakeRTTSeedingPTOAndPriorityQueue(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	mgr := &VQUICManager{
		bindings: TransportBindings{Clock: transportTestClock{now: now}},
	}
	sess := mgr.newSession(foundation.Hash{7}, false, [8]byte{1}, [8]byte{2}, netip.MustParseAddrPort("127.0.0.1:4433"), nil, nil, 1, 0, now)

	// Unseeded PTO must use RFC 9002 initial RTT (333ms), not 60ms.
	sess.mu.Lock()
	unseededPTO := sess.currentPTOLocked()
	sess.mu.Unlock()
	if unseededPTO != vquicDataInitialRTO {
		t.Fatalf("unseeded PTO = %v, want %v", unseededPTO, vquicDataInitialRTO)
	}

	// Seeding a 180ms handshake RTT prevents premature WAN PTO collapse.
	sess.seedHandshakeRTT(180 * time.Millisecond)
	sess.mu.Lock()
	seededPTO := sess.currentPTOLocked()
	sess.mu.Unlock()
	if seededPTO <= 200*time.Millisecond {
		t.Fatalf("180ms-seeded PTO = %v, want > 200ms", seededPTO)
	}

	// Control/probe I2NP messages must bypass bulk TunnelData/Garlic classification.
	if !isVQUICPriorityMessage(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus}}) {
		t.Fatal("DeliveryStatus must be classified as VQUIC priority traffic")
	}
	if isVQUICPriorityMessage(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}}) {
		t.Fatal("TunnelData must be classified as bulk VQUIC traffic")
	}
	if isVQUICPriorityMessage(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway}, Payload: make([]byte, 512)}) {
		t.Fatal("small TunnelGateway must be classified as bulk FIFO VQUIC traffic")
	}
	if isVQUICPriorityMessage(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway}, Payload: make([]byte, 2048)}) {
		t.Fatal("bulk TunnelGateway must be classified as bulk FIFO VQUIC traffic")
	}
}

func makeVQUICTestSessionWithCiphers(t testing.TB, now time.Time) (*VQUICManager, *vquicSession, *dataplanevquic.PacketCipher) {
	t.Helper()
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
		Keepalive:     10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	secret[0] = 0x7a
	sendCipher, err := dataplanevquic.NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	peerRecvCipher, err := dataplanevquic.NewAESPacketCipher(secret, false)
	if err != nil {
		sendCipher.Wipe()
		t.Fatal(err)
	}
	t.Cleanup(peerRecvCipher.Wipe)
	sess := mgr.newSession(
		foundation.Hash{9},
		false,
		[dataplanevquic.ConnIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8},
		[dataplanevquic.ConnIDLen]byte{9, 8, 7, 6, 5, 4, 3, 2},
		netip.MustParseAddrPort("127.0.0.1:4433"),
		sendCipher,
		nil,
		1,
		0,
		now,
	)
	t.Cleanup(sess.close)
	return mgr, sess, peerRecvCipher
}

func buildVQUICTestMaxFragFrame(t *testing.T) (*pool.Lease, int, []byte) {
	t.Helper()
	frameLen := 1 + 10 + vquicMaxFragPayload // 1291 bytes
	lease, ok := pool.AcquireLease(frameLen)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	buf, ok := lease.Bytes(frameLen)
	if !ok {
		lease.Release()
		t.Fatal("lease.Bytes failed")
	}
	buf[0] = dataplanevquic.FrameI2NPFrag
	binary.BigEndian.PutUint32(buf[1:5], 42)
	binary.BigEndian.PutUint16(buf[5:7], uint16(vquicMaxFragPayload+100))
	binary.BigEndian.PutUint16(buf[7:9], 0)
	binary.BigEndian.PutUint16(buf[9:11], uint16(vquicMaxFragPayload))
	for i := 11; i < frameLen; i++ {
		buf[i] = byte(i)
	}
	return lease, frameLen, append([]byte(nil), buf[11:frameLen]...)
}

func buildLargeVQUICACKRanges(base, step uint64) []dataplanevquic.ACKRange {
	ranges := make([]dataplanevquic.ACKRange, vquicMaxACKRanges)
	for i := range vquicMaxACKRanges {
		pn := base - uint64(i)*step
		ranges[i] = dataplanevquic.ACKRange{Start: pn, End: pn}
	}
	return ranges
}

func TestVQUICFlushSplitsLargeACKBeforeMaxFrame(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	cases := []struct {
		name string
		base uint64
		step uint64
	}{
		// ~110B ACK + 1291B frame = ~1401B (> 1384B plainBuf, reproducing issue #99).
		{name: "medium_reordering_ack", base: 1_000_000, step: 200},
		// Near-worst-case 8-byte VarInt ACK (~500B <= MaxACKFrameLen) + 1291B frame.
		{name: "max_varint_ack", base: (1 << 50), step: (1 << 32) + 7},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, sess, peerRecv := makeVQUICTestSessionWithCiphers(t, now)
			nowNano := mgr.monoNano(now)
			wantRanges := buildLargeVQUICACKRanges(tc.base, tc.step)
			ackBytes := dataplanevquic.AppendACKRanges(nil, 250, wantRanges)
			if len(ackBytes) < 94 || len(ackBytes) > dataplanevquic.MaxACKFrameLen {
				t.Fatalf("encoded ACK length = %d, want in [94, %d]", len(ackBytes), dataplanevquic.MaxACKFrameLen)
			}

			lease, frameLen, wantChunk := buildVQUICTestMaxFragFrame(t)
			sess.mu.Lock()
			sess.ackPending = true
			sess.unackedRecvCount = 12
			sess.largestRecvAtNano = nowNano - int64(250*time.Microsecond)
			sess.ackRanges = wantRanges
			sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: lease, n: frameLen})
			sess.pendingBytes = frameLen
			emitted := mgr.flushSessionTXLocked(sess, nowNano, nil)
			ackPendingAfter := sess.ackPending
			unackedAfter := sess.unackedRecvCount
			inFlightAfter := sess.inFlightActive
			pendingAfter := len(sess.pendingFrames) - sess.pendingHead
			sess.mu.Unlock()
			defer func() {
				for _, pkt := range emitted {
					if pkt.lease != nil {
						pkt.lease.Release()
					}
				}
			}()

			if len(emitted) != 2 {
				t.Fatalf("emitted %d packets, want 2 (standalone ACK + reliable data)", len(emitted))
			}
			if ackPendingAfter || unackedAfter != 0 || inFlightAfter != 1 || pendingAfter != 0 {
				t.Fatalf("post-flush state: ackPending=%v unacked=%d inFlight=%d pending=%d, want false/0/1/0",
					ackPendingAfter, unackedAfter, inFlightAfter, pendingAfter)
			}

			var largestPN uint64
			selectCipher := func(bool) *dataplanevquic.PacketCipher { return peerRecv }
			for i, pkt := range emitted {
				wire, ok := pkt.lease.Bytes(pkt.n)
				if !ok {
					t.Fatalf("packet %d lease.Bytes(%d) failed", i, pkt.n)
				}
				if len(wire) > vquicMaxWireDatagram {
					t.Fatalf("packet %d wire len = %d > %d", i, len(wire), vquicMaxWireDatagram)
				}
				_, pn, _, plain, openErr := dataplanevquic.OpenShortHeaderPacket(wire, peerRecv, selectCipher, largestPN)
				if openErr != nil {
					t.Fatalf("packet %d OpenShortHeaderPacket: %v", i, openErr)
				}
				largestPN = pn
				if len(plain) > vquicTargetPayload {
					t.Fatalf("packet %d plaintext len = %d > vquicTargetPayload (%d)", i, len(plain), vquicTargetPayload)
				}
				frames, parseErr := dataplanevquic.ParseFrames(plain)
				if parseErr != nil {
					t.Fatalf("packet %d ParseFrames: %v", i, parseErr)
				}
				if i == 0 {
					if !frames.HasACK || len(frames.I2NPChunks) != 0 || len(frames.I2NPSingles) != 0 {
						t.Fatalf("packet 0 = %+v, want standalone ACK only", frames)
					}
					if !slices.Equal(frames.ACKRanges, wantRanges) {
						t.Fatalf("packet 0 ACK ranges count=%d, want exact %d ranges", len(frames.ACKRanges), len(wantRanges))
					}
				} else {
					if frames.HasACK || len(frames.I2NPChunks) != 1 || !bytes.Equal(frames.I2NPChunks[0].Data, wantChunk) {
						t.Fatalf("packet 1 = hasACK=%v chunks=%d, want data chunk only", frames.HasACK, len(frames.I2NPChunks))
					}
				}
			}
		})
	}
}

func TestVQUICFlushPiggybacksSmallACKWithinBudget(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	mgr, sess, peerRecv := makeVQUICTestSessionWithCiphers(t, now)
	nowNano := mgr.monoNano(now)

	lease, frameLen, wantChunk := buildVQUICTestMaxFragFrame(t)
	sess.mu.Lock()
	sess.ackPending = true
	sess.unackedRecvCount = 3
	sess.largestRecvAtNano = nowNano
	sess.ackRanges = []dataplanevquic.ACKRange{{Start: 10, End: 12}}
	sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: lease, n: frameLen})
	sess.pendingBytes = frameLen
	emitted := mgr.flushSessionTXLocked(sess, nowNano, nil)
	ackPendingAfter := sess.ackPending
	inFlightAfter := sess.inFlightActive
	sess.mu.Unlock()
	defer func() {
		for _, pkt := range emitted {
			if pkt.lease != nil {
				pkt.lease.Release()
			}
		}
	}()

	if len(emitted) != 1 || ackPendingAfter || inFlightAfter != 1 {
		t.Fatalf("emitted=%d ackPending=%v inFlight=%d, want 1/false/1", len(emitted), ackPendingAfter, inFlightAfter)
	}
	wire, ok := emitted[0].lease.Bytes(emitted[0].n)
	if !ok {
		t.Fatal("lease.Bytes failed")
	}
	_, _, _, plain, err := dataplanevquic.OpenShortHeaderPacket(wire, peerRecv, func(bool) *dataplanevquic.PacketCipher { return peerRecv }, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) > vquicTargetPayload {
		t.Fatalf("piggybacked plaintext len = %d > %d", len(plain), vquicTargetPayload)
	}
	frames, err := dataplanevquic.ParseFrames(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !frames.HasACK || len(frames.I2NPChunks) != 1 || !bytes.Equal(frames.I2NPChunks[0].Data, wantChunk) {
		t.Fatalf("combined packet frames = hasACK=%v chunks=%d", frames.HasACK, len(frames.I2NPChunks))
	}
}

func TestVQUICFlushStandaloneACKRespectsBatchSizeAndHeapSpillNoPanic(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	mgr, sess, _ := makeVQUICTestSessionWithCiphers(t, now)
	nowNano := mgr.monoNano(now)

	// Case 1: dst has room for only 1 more packet (vquicBatchSize-1).
	// Splitting a large ACK must stop at vquicBatchSize without dropping the frame.
	lease, frameLen, _ := buildVQUICTestMaxFragFrame(t)
	preFilled := make([]vquicEgressPacket, vquicBatchSize-1)
	sess.mu.Lock()
	sess.ackPending = true
	sess.ackRanges = buildLargeVQUICACKRanges(500_000, 200)
	sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: lease, n: frameLen})
	sess.pendingBytes = frameLen
	out := mgr.flushSessionTXLocked(sess, nowNano, preFilled)
	ackPendingAfter := sess.ackPending
	pendingRemaining := len(sess.pendingFrames) - sess.pendingHead
	sess.mu.Unlock()
	if len(out) != vquicBatchSize {
		t.Fatalf("len(out) = %d, want %d", len(out), vquicBatchSize)
	}
	if out[vquicBatchSize-1].lease != nil {
		out[vquicBatchSize-1].lease.Release()
	}
	if ackPendingAfter || pendingRemaining != 1 {
		t.Fatalf("after batch-limited ACK split: ackPending=%v pendingRemaining=%d, want false/1", ackPendingAfter, pendingRemaining)
	}

	// Case 2: synthetic oversized frame (> len(plainBuf) = 1384) must spill and
	// clear cleanly without panicking in deferred clear(plainBuf[:...]).
	bigLen := vquicTargetPayload + 180 // 1500 > 1384
	bigLease, ok := pool.AcquireLease(bigLen)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	bigBuf, ok := bigLease.Bytes(bigLen)
	if !ok {
		bigLease.Release()
		t.Fatal("bigLease.Bytes failed")
	}
	bigBuf[0] = dataplanevquic.FramePing
	sess.mu.Lock()
	sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: bigLease, n: bigLen})
	sess.pendingBytes += bigLen
	emitted := mgr.flushSessionTXLocked(sess, nowNano, nil)
	sess.mu.Unlock()
	for _, pkt := range emitted {
		if pkt.lease != nil {
			pkt.lease.Release()
		}
	}
	if len(emitted) != 2 {
		t.Fatalf("emitted %d packets, want 2", len(emitted))
	}
}

func TestNewVQUICAndVTLSManagerRejectNegativeConfig(t *testing.T) {
	priv := make([]byte, 32)
	priv[0] = 1
	if _, err := NewVQUICManager(VQUICManagerConfig{NetworkID: 105, StaticPrivate: priv, MaxPending: -1}); !errors.Is(err, ErrVQUICManagerConfig) {
		t.Fatalf("NewVQUICManager(MaxPending=-1) = %v, want ErrVQUICManagerConfig", err)
	}
	if _, err := NewVQUICManager(VQUICManagerConfig{NetworkID: 105, StaticPrivate: priv, MaxSessions: -1}); !errors.Is(err, ErrVQUICManagerConfig) {
		t.Fatalf("NewVQUICManager(MaxSessions=-1) = %v, want ErrVQUICManagerConfig", err)
	}
	if _, err := NewVTLSManager(VTLSManagerConfig{NetworkID: 105, StaticPrivate: priv, MaxPending: -1}); !errors.Is(err, ErrVTLSManagerConfig) {
		t.Fatalf("NewVTLSManager(MaxPending=-1) = %v, want ErrVTLSManagerConfig", err)
	}
	if _, err := NewVTLSManager(VTLSManagerConfig{NetworkID: 105, StaticPrivate: priv, MaxSessions: -1}); !errors.Is(err, ErrVTLSManagerConfig) {
		t.Fatalf("NewVTLSManager(MaxSessions=-1) = %v, want ErrVTLSManagerConfig", err)
	}
}

func TestVQUICCoalescedFragmentAndSingleDispatchInWireOrder(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	mgr, sess, peerSendCipher := makeVQUICTestSessionWithCiphers(t, now)

	var recvSecret [32]byte
	recvSecret[0] = 0x7a
	recvCipher, err := dataplanevquic.NewAESPacketCipher(recvSecret, false)
	if err != nil {
		t.Fatal(err)
	}
	sess.mu.Lock()
	sess.recvCipher = recvCipher
	localCID := sess.localCID
	remote := sess.remote
	sess.mu.Unlock()

	fullFragMsg := bytes.Repeat([]byte{0x41}, 1600)
	fullFragMsg[0] = byte(foundation.I2NPTunnelGateway)
	singleMsg := bytes.Repeat([]byte{0x42}, 113)
	singleMsg[0] = byte(foundation.I2NPTunnelGateway)

	// Packet 1 carries the first fragment of the multi-fragment message.
	pkt1Plain := dataplanevquic.AppendI2NPFragFrame(nil, dataplanevquic.I2NPChunk{
		MsgID:    77,
		TotalLen: uint16(len(fullFragMsg)),
		Offset:   0,
		Data:     fullFragMsg[:1280],
	})
	pkt1, err := dataplanevquic.BuildShortHeaderPacket(localCID, 1, false, pkt1Plain, peerSendCipher)
	if err != nil {
		t.Fatal(err)
	}

	// Packet 2 coalesces the completing fragment BEFORE a trailing single frame.
	pkt2Plain := dataplanevquic.AppendI2NPFragFrame(nil, dataplanevquic.I2NPChunk{
		MsgID:    77,
		TotalLen: uint16(len(fullFragMsg)),
		Offset:   1280,
		Data:     fullFragMsg[1280:],
	})
	pkt2Plain = dataplanevquic.AppendI2NPSingleFrame(pkt2Plain, singleMsg)
	pkt2, err := dataplanevquic.BuildShortHeaderPacket(localCID, 2, false, pkt2Plain, peerSendCipher)
	if err != nil {
		t.Fatal(err)
	}

	dispatch := make(chan vquicDispatchItem, 4)
	t.Cleanup(func() {
		for {
			select {
			case item := <-dispatch:
				if item.lease != nil {
					item.lease.ReleaseSensitive()
				}
			default:
				return
			}
		}
	})
	var parsed dataplanevquic.ParsedFrames
	mgr.processShortHeaderForSession(sess, pkt1, remote, &parsed, dispatch)
	if got := len(dispatch); got != 0 {
		t.Fatalf("dispatch len after first fragment = %d, want 0", got)
	}
	sess.mu.Lock()
	ackAfterPkt1 := sess.ackPending
	sess.ackPending = false
	sess.unackedRecvCount = 0
	sess.mu.Unlock()
	if !ackAfterPkt1 {
		t.Fatal("packet 1 carrying FrameI2NPFrag did not mark ackPending")
	}
	mgr.processShortHeaderForSession(sess, pkt2, remote, &parsed, dispatch)
	if got := len(dispatch); got != 2 {
		t.Fatalf("dispatch len after coalesced packet = %d, want 2", got)
	}
	sess.mu.Lock()
	ackAfterPkt2 := sess.ackPending
	sess.mu.Unlock()
	if !ackAfterPkt2 {
		t.Fatal("packet 2 carrying coalesced I2NP frames did not mark ackPending")
	}

	first := <-dispatch
	defer first.lease.ReleaseSensitive()
	second := <-dispatch
	defer second.lease.ReleaseSensitive()

	firstBytes, ok := first.lease.Bytes(first.n)
	if !ok {
		t.Fatal("first lease.Bytes failed")
	}
	secondBytes, ok := second.lease.Bytes(second.n)
	if !ok {
		t.Fatal("second lease.Bytes failed")
	}
	if !bytes.Equal(firstBytes, fullFragMsg) {
		t.Fatalf("first dispatched len = %d, want completing fragmented message (%d)", len(firstBytes), len(fullFragMsg))
	}
	if !bytes.Equal(secondBytes, singleMsg) {
		t.Fatalf("second dispatched len = %d, want trailing single message (%d)", len(secondBytes), len(singleMsg))
	}
}

type staticLocalInfo struct {
	hash foundation.Hash
}

func (s staticLocalInfo) Hash() foundation.Hash { return s.hash }
func (s staticLocalInfo) Snapshot() foundation.NetworkDatabaseRouterInfo {
	return foundation.NetworkDatabaseRouterInfo{}
}

func TestVQUICMaintainSessionDelegatesTXFlushToEgressLoop(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	mgr, sess, _ := makeVQUICTestSessionWithCiphers(t, now)
	ring := newVQUICEgressRing(16, 2)
	mgr.runtimeState.Store(&vquicRuntimeState{egressRings: []*vquicEgressRing{ring}})
	t.Cleanup(func() {
		ring.closeAndDrain()
	})

	lease, ok := pool.AcquireLease(16)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	buf, ok := lease.Bytes(16)
	if !ok {
		lease.Release()
		t.Fatal("lease.Bytes failed")
	}
	buf[0] = dataplanevquic.FramePing
	sess.mu.Lock()
	sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: lease, n: 16})
	sess.pendingBytes += 16
	sess.mu.Unlock()

	// maintainSession must schedule sess on egressRing.txBuf instead of sealing
	// pendingFrames inline into egressRing.buf (which can race with egressLoop
	// and emit higher packet numbers ahead of earlier ones).
	nowNano := mgr.monoNano(now)
	mgr.maintainSession(sess, nowNano)

	var popped [4]vquicEgressPacket
	var dirty [4]*vquicSession
	nPkts, nTX := ring.popWork(popped[:], dirty[:])
	for i := range nPkts {
		if popped[i].lease != nil {
			popped[i].lease.Release()
		}
	}
	if nPkts != 0 {
		t.Fatalf("maintainSession sealed %d packets inline, want 0", nPkts)
	}
	if nTX != 1 || dirty[0] != sess {
		t.Fatalf("maintainSession scheduled %d dirty sessions (%v), want 1 (%p)", nTX, dirty[:nTX], sess)
	}

	// Verify saturated txBuf retry clears txQueued and arms nextWorkNano instead
	// of falling back to inline sealing outside egressLoop.
	fill1 := &vquicSession{peer: foundation.Hash{2}}
	fill2 := &vquicSession{peer: foundation.Hash{3}}
	if q, _ := ring.pushTXSession(fill1); !q {
		t.Fatal("expected room for fill1")
	}
	if q, _ := ring.pushTXSession(fill2); !q {
		t.Fatal("expected room for fill2")
	}
	sess.mu.Lock()
	sess.txQueued = true
	sess.mu.Unlock()
	mgr.scheduleSessionTX(sess)

	sess.mu.Lock()
	txQueued := sess.txQueued
	pendingCount := len(sess.pendingFrames) - sess.pendingHead
	nextWork := sess.nextWorkNano.Load()
	sess.mu.Unlock()
	if txQueued {
		t.Fatal("txQueued remained true after saturated pushTXSession")
	}
	if pendingCount != 1 {
		t.Fatalf("pendingFrames count = %d, want 1 (must not flush inline)", pendingCount)
	}
	if nextWork != 0 {
		t.Fatalf("nextWorkNano = %d, want 0 so maintenanceLoop reschedules promptly", nextWork)
	}
	nPkts, _ = ring.popWork(popped[:], dirty[:])
	if nPkts != 0 {
		t.Fatalf("saturated scheduleSessionTX sealed %d packets inline, want 0", nPkts)
	}
}

func TestVQUICInstallPreferredInboundCancelsPendingOutboundDial(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
		Keepalive:     10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	localHash := foundation.Hash{0x80}
	mgr.mu.Lock()
	mgr.ctx = ctx
	mgr.bindings = TransportBindings{LocalInfo: staticLocalInfo{hash: localHash}, Clock: transportTestClock{now: now}}
	mgr.mu.Unlock()

	// Case 1: local > peer => preferInboundSession == true. Installing the
	// canonical inbound session must cancel the losing outbound dial attempt.
	preferredPeer := foundation.Hash{0x10}
	dialCtx1, dialCancel1 := context.WithCancelCause(ctx)
	defer dialCancel1(nil)
	mgr.mu.Lock()
	mgr.dialing[preferredPeer] = &vquicDialAttempt{done: make(chan struct{}), cancel: dialCancel1}
	mgr.mu.Unlock()
	sess1 := mgr.newSession(preferredPeer, true, [dataplanevquic.ConnIDLen]byte{1}, [dataplanevquic.ConnIDLen]byte{2}, netip.MustParseAddrPort("127.0.0.1:4431"), nil, nil, 1, 0, now)
	defer sess1.close()
	if !mgr.installSession(ctx, sess1) {
		t.Fatal("installSession(preferred inbound) = false, want true")
	}
	if !errors.Is(context.Cause(dialCtx1), context.Canceled) {
		t.Fatalf("losing outbound dial cause = %v, want context.Canceled", context.Cause(dialCtx1))
	}
	mgr.mu.RLock()
	remaining1 := mgr.dialing[preferredPeer]
	mgr.mu.RUnlock()
	if remaining1 != nil {
		t.Fatalf("m.dialing[preferredPeer] = %v, want nil after cancellation", remaining1)
	}

	// Case 1b: displaced != nil branch (replacing an existing non-preferred
	// outbound session with a preferred inbound session) must also delete and
	// cancel m.dialing[peer] atomically.
	replacedPeer := foundation.Hash{0x20}
	priorOut := mgr.newSession(replacedPeer, false, [dataplanevquic.ConnIDLen]byte{5}, [dataplanevquic.ConnIDLen]byte{6}, netip.MustParseAddrPort("127.0.0.1:4433"), nil, nil, 1, 0, now)
	defer priorOut.close()
	if !mgr.installSession(ctx, priorOut) {
		t.Fatal("installSession(prior outbound) = false, want true")
	}
	dialCtx1b, dialCancel1b := context.WithCancelCause(ctx)
	defer dialCancel1b(nil)
	mgr.mu.Lock()
	mgr.dialing[replacedPeer] = &vquicDialAttempt{done: make(chan struct{}), cancel: dialCancel1b}
	mgr.mu.Unlock()
	sess1b := mgr.newSession(replacedPeer, true, [dataplanevquic.ConnIDLen]byte{7}, [dataplanevquic.ConnIDLen]byte{8}, netip.MustParseAddrPort("127.0.0.1:4433"), nil, nil, 1, 0, now)
	defer sess1b.close()
	if !mgr.installSession(ctx, sess1b) {
		t.Fatal("installSession(preferred inbound replacing outbound) = false, want true")
	}
	if !errors.Is(context.Cause(dialCtx1b), context.Canceled) {
		t.Fatalf("displaced-branch losing dial cause = %v, want context.Canceled", context.Cause(dialCtx1b))
	}
	mgr.mu.RLock()
	remaining1b := mgr.dialing[replacedPeer]
	mgr.mu.RUnlock()
	if remaining1b != nil {
		t.Fatalf("m.dialing[replacedPeer] = %v, want nil after displaced cancellation", remaining1b)
	}

	// Case 2: local < peer => preferInboundSession == false. Installing a
	// non-preferred inbound session must leave the preferred outbound dial live.
	nonPreferredPeer := foundation.Hash{0xf0}
	dialCtx2, dialCancel2 := context.WithCancelCause(ctx)
	defer dialCancel2(nil)
	mgr.mu.Lock()
	mgr.dialing[nonPreferredPeer] = &vquicDialAttempt{done: make(chan struct{}), cancel: dialCancel2}
	mgr.mu.Unlock()
	sess2 := mgr.newSession(nonPreferredPeer, true, [dataplanevquic.ConnIDLen]byte{3}, [dataplanevquic.ConnIDLen]byte{4}, netip.MustParseAddrPort("127.0.0.1:4432"), nil, nil, 1, 0, now)
	defer sess2.close()
	if !mgr.installSession(ctx, sess2) {
		t.Fatal("installSession(non-preferred inbound) = false, want true")
	}
	if dialCtx2.Err() != nil {
		t.Fatalf("preferred outbound dial unexpectedly canceled: %v", dialCtx2.Err())
	}
	mgr.mu.RLock()
	remaining2 := mgr.dialing[nonPreferredPeer]
	mgr.mu.RUnlock()
	if remaining2 == nil {
		t.Fatal("m.dialing[nonPreferredPeer] unexpectedly deleted")
	}
}

// Property under attack: when installSession replaces a live non-preferred
// crossed-dial VQUIC session with the canonical winning session, complete
// un-ACKed in-flight and queued I2NP frames (both FrameI2NPSingle and multi-
// chunk FrameI2NPFrag) must migrate onto the winning session in FIFO order with
// non-colliding msgID, while control/ACK frames and partially-ACKed orphan
// fragments must not migrate.
func TestVQUICInstallSessionMigratesCrossedDialI2NPFrames(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
		Keepalive:     10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	localHash := foundation.Hash{0x80}
	peer := foundation.Hash{0x10} // local > peer => preferInboundSession == true
	remote := netip.MustParseAddrPort("127.0.0.1:4441")

	ring := newVQUICEgressRing(16, 4)
	mgr.mu.Lock()
	mgr.ctx = ctx
	mgr.bindings = TransportBindings{LocalInfo: staticLocalInfo{hash: localHash}, Clock: transportTestClock{now: now}}
	mgr.mu.Unlock()
	mgr.runtimeState.Store(&vquicRuntimeState{egressRings: []*vquicEgressRing{ring}})

	// Install non-preferred outbound session first.
	displaced := mgr.newSession(peer, false, [dataplanevquic.ConnIDLen]byte{1}, [dataplanevquic.ConnIDLen]byte{2}, remote, nil, nil, 1, 0, now)
	defer displaced.close()
	if !mgr.installSession(ctx, displaced) {
		t.Fatal("installSession(non-preferred outbound) = false, want true")
	}

	makeSingleFrame := func(i2npType foundation.I2NPMessageType, body []byte) []byte {
		var hdr [foundation.I2NPTransportHeaderLen]byte
		hdr[0] = uint8(i2npType)
		total := len(hdr) + len(body)
		out := make([]byte, 0, 1+dataplanevquic.VarIntLen(uint64(total))+total)
		out = append(out, dataplanevquic.FrameI2NPSingle)
		out = dataplanevquic.AppendVarInt(out, uint64(total))
		out = append(out, hdr[:]...)
		out = append(out, body...)
		return out
	}
	makeFragFrame := func(msgID uint32, totalLen, offset uint16, chunk []byte) []byte {
		out := make([]byte, 1+10+len(chunk))
		out[0] = dataplanevquic.FrameI2NPFrag
		binary.BigEndian.PutUint32(out[1:5], msgID)
		binary.BigEndian.PutUint16(out[5:7], totalLen)
		binary.BigEndian.PutUint16(out[7:9], offset)
		binary.BigEndian.PutUint16(out[9:11], uint16(len(chunk)))
		copy(out[11:], chunk)
		return out
	}
	acquireCopy := func(b []byte) *pool.Lease {
		lease, ok := pool.AcquireLease(len(b))
		if !ok {
			t.Fatal("AcquireLease failed")
		}
		dst, ok := lease.Bytes(len(b))
		if !ok {
			lease.Release()
			t.Fatal("lease.Bytes failed")
		}
		copy(dst, b)
		return lease
	}

	// Build:
	// 1. Un-ACKed inFlight packet containing FrameACK (must NOT migrate) + priority FrameI2NPSingle (DatabaseLookup)
	// 2. Un-ACKed inFlight packet containing chunk 0 of complete 2-chunk fragmented TunnelGateway (SYN), while chunk 1 is still in pendingFrames
	// 3. Un-ACKed inFlight packet containing orphaned chunk 1 of msgID 99 (chunk 0 already ACKed -> must NOT migrate)
	// 4. Queued priorityFrames: FrameI2NPSingle (DatabaseStore) + singleton FrameRouterInfo (must NOT migrate)
	// 5. Queued pendingFrames: chunk 1 of msgID 7 + trailing bulk FrameI2NPSingle (Garlic)
	lookupFrame := makeSingleFrame(foundation.I2NPDatabaseLookup, []byte("lookup-1"))
	var ackPlusLookup []byte
	ackPlusLookup = dataplanevquic.AppendACKRanges(ackPlusLookup, 0, []dataplanevquic.ACKRange{{Start: 0, End: 0}})
	ackPlusLookup = append(ackPlusLookup, lookupFrame...)

	var synHdr [foundation.I2NPTransportHeaderLen]byte
	synHdr[0] = uint8(foundation.I2NPTunnelGateway)
	synFull := append(synHdr[:], bytes.Repeat([]byte("S"), 40)...)
	synChunk0 := makeFragFrame(7, uint16(len(synFull)), 0, synFull[:25])
	synChunk1 := makeFragFrame(7, uint16(len(synFull)), 25, synFull[25:])
	orphanChunk1 := makeFragFrame(99, 60, 30, bytes.Repeat([]byte("O"), 30))

	storeFrame := makeSingleFrame(foundation.I2NPDatabaseStore, []byte("store-2"))
	riFrame := []byte{dataplanevquic.FrameRouterInfo, 0, 2, 0xaa, 0xbb}
	garlicFrame := makeSingleFrame(foundation.I2NPGarlic, []byte("garlic-3"))

	nowNano := mgr.monoNano(now)
	displaced.mu.Lock()
	displaced.nextMsgID = 99
	displaced.lastActivityNano = nowNano
	pushInFlight := func(pn uint64, raw []byte) {
		lease := acquireCopy(raw)
		if !displaced.pushInFlightLocked(vquicInFlightEntry{
			payloadLease: lease,
			pn:           pn,
			sentAtNano:   nowNano,
			nextSendNano: nowNano + int64(vquicDataInitialRTO),
			payloadLen:   uint16(len(raw)),
			wireLen:      uint16(len(raw) + 32),
		}) {
			lease.Release()
			t.Fatal("pushInFlightLocked failed")
		}
		displaced.bytesInFlight += len(raw) + 32
	}
	pushInFlight(1, ackPlusLookup)
	pushInFlight(2, synChunk0)
	pushInFlight(3, orphanChunk1)

	displaced.priorityFrames = append(displaced.priorityFrames,
		vquicPendingFrame{lease: acquireCopy(storeFrame), n: len(storeFrame)},
		vquicPendingFrame{lease: acquireCopy(riFrame), n: len(riFrame), singleton: true},
	)
	displaced.priorityBytes = len(storeFrame) + len(riFrame)

	displaced.pendingFrames = append(displaced.pendingFrames,
		vquicPendingFrame{lease: acquireCopy(synChunk1), n: len(synChunk1)},
		vquicPendingFrame{lease: acquireCopy(garlicFrame), n: len(garlicFrame)},
	)
	displaced.pendingBytes = len(synChunk1) + len(garlicFrame)
	displaced.mu.Unlock()

	// Replace with canonical preferred inbound session.
	winner := mgr.newSession(peer, true, [dataplanevquic.ConnIDLen]byte{3}, [dataplanevquic.ConnIDLen]byte{4}, remote, nil, nil, 1, 0, now)
	defer winner.close()
	if !mgr.installSession(ctx, winner) {
		t.Fatal("installSession(preferred inbound winner) = false, want true")
	}

	winner.mu.Lock()
	gotNextMsgID := winner.nextMsgID
	var prioRaw, bulkRaw [][]byte
	for i := winner.priorityHead; i < len(winner.priorityFrames); i++ {
		f := winner.priorityFrames[i]
		b, ok := f.lease.Bytes(f.n)
		if !ok {
			winner.mu.Unlock()
			t.Fatal("priority migrated lease invalid")
		}
		prioRaw = append(prioRaw, slices.Clone(b))
	}
	for i := winner.pendingHead; i < len(winner.pendingFrames); i++ {
		f := winner.pendingFrames[i]
		b, ok := f.lease.Bytes(f.n)
		if !ok {
			winner.mu.Unlock()
			t.Fatal("bulk migrated lease invalid")
		}
		bulkRaw = append(bulkRaw, slices.Clone(b))
	}
	winner.mu.Unlock()

	if gotNextMsgID < 99 {
		t.Fatalf("winner.nextMsgID = %d, want >= 99 to prevent msgID collision", gotNextMsgID)
	}
	if len(prioRaw) != 2 {
		t.Fatalf("migrated priority frames = %d, want 2 (lookup from inFlight + store from priorityFrames; no ACK/RouterInfo)", len(prioRaw))
	}
	if !bytes.Equal(prioRaw[0], lookupFrame) || !bytes.Equal(prioRaw[1], storeFrame) {
		t.Fatalf("priority migrated payloads mismatch:\n got[0]=%x want=%x\n got[1]=%x want=%x", prioRaw[0], lookupFrame, prioRaw[1], storeFrame)
	}
	if len(bulkRaw) != 3 {
		t.Fatalf("migrated bulk frames = %d, want 3 (synChunk0 + synChunk1 + garlicFrame; no orphanChunk1)", len(bulkRaw))
	}
	if !bytes.Equal(bulkRaw[0], synChunk0) || !bytes.Equal(bulkRaw[1], synChunk1) || !bytes.Equal(bulkRaw[2], garlicFrame) {
		t.Fatalf("bulk migrated payloads mismatch:\n got[0]=%x want=%x\n got[1]=%x want=%x\n got[2]=%x want=%x",
			bulkRaw[0], synChunk0, bulkRaw[1], synChunk1, bulkRaw[2], garlicFrame)
	}

	// Same-direction replacement (peer restart) must NOT migrate stale frames.
	restart := mgr.newSession(peer, true, [dataplanevquic.ConnIDLen]byte{5}, [dataplanevquic.ConnIDLen]byte{6}, remote, nil, nil, 1, 0, now)
	defer restart.close()
	if !mgr.installSession(ctx, restart) {
		t.Fatal("installSession(same-direction restart) = false, want true")
	}
	restart.mu.Lock()
	restartPrio := len(restart.priorityFrames) - restart.priorityHead
	restartBulk := len(restart.pendingFrames) - restart.pendingHead
	restart.mu.Unlock()
	if restartPrio != 0 || restartBulk != 0 {
		t.Fatalf("same-direction replacement unexpectedly migrated frames: prio=%d bulk=%d", restartPrio, restartBulk)
	}

	// Long-lived active opposite-direction session (createdAtNano older than 3s
	// grace even though lastActivityNano is fresh) must NOT migrate stale frames.
	oldOutbound := mgr.newSession(peer, false, [dataplanevquic.ConnIDLen]byte{7}, [dataplanevquic.ConnIDLen]byte{8}, remote, nil, nil, 1, 0, now.Add(-10*time.Second))
	defer oldOutbound.close()
	oldOutbound.mu.Lock()
	oldOutbound.lastActivityNano = nowNano
	oldOutbound.pendingFrames = append(oldOutbound.pendingFrames, vquicPendingFrame{lease: acquireCopy(garlicFrame), n: len(garlicFrame)})
	oldOutbound.pendingBytes = len(garlicFrame)
	oldOutbound.mu.Unlock()
	mgr.mu.Lock()
	mgr.sessionsByPeer[peer] = oldOutbound
	mgr.publishSessionMapsLocked()
	mgr.mu.Unlock()
	freshInbound := mgr.newSession(peer, true, [dataplanevquic.ConnIDLen]byte{9}, [dataplanevquic.ConnIDLen]byte{10}, remote, nil, nil, 1, 0, now)
	defer freshInbound.close()
	if !mgr.installSession(ctx, freshInbound) {
		t.Fatal("installSession(freshInbound over oldOutbound) = false, want true")
	}
	freshInbound.mu.Lock()
	oldMigBulk := len(freshInbound.pendingFrames) - freshInbound.pendingHead
	freshInbound.mu.Unlock()
	if oldMigBulk != 0 {
		t.Fatalf("long-lived active session migrated %d stale frames, want 0", oldMigBulk)
	}
	oldOutbound.mu.Lock()
	oldClosed := oldOutbound.closed
	oldOutbound.mu.Unlock()
	if !oldClosed {
		t.Fatal("replaced session was not closed atomically during installSessionDeferredTX")
	}

	// Bulk FIFO stop-on-overflow + live-cipher scheduleTX verification:
	// fill 63 KiB of bulk frames, then a 2 KiB fragmented bulk message (exceeds
	// 64 KiB cap), followed by a small 32B trailing bulk frame. The trailing
	// bulk frame must NOT overtake the skipped 2 KiB predecessor.
	var liveSecret [32]byte
	for i := range liveSecret {
		liveSecret[i] = 0x42
	}
	liveSendCipher, err := dataplanevquic.NewAESPacketCipher(liveSecret, false)
	if err != nil {
		t.Fatal(err)
	}
	overflowSrc := mgr.newSession(peer, false, [dataplanevquic.ConnIDLen]byte{11}, [dataplanevquic.ConnIDLen]byte{12}, remote, nil, nil, 1, 0, now)
	defer overflowSrc.close()
	bigSingle := makeSingleFrame(foundation.I2NPTunnelGateway, bytes.Repeat([]byte("B"), 1260))
	overflowSrc.mu.Lock()
	// 50 * ~1273 B = ~63,650 B (leaves < 2 KiB headroom in 64 KiB cap).
	for range 50 {
		overflowSrc.pendingFrames = append(overflowSrc.pendingFrames, vquicPendingFrame{lease: acquireCopy(bigSingle), n: len(bigSingle)})
		overflowSrc.pendingBytes += len(bigSingle)
	}
	var skippedHdr [foundation.I2NPTransportHeaderLen]byte
	skippedHdr[0] = uint8(foundation.I2NPTunnelGateway)
	skippedFull := append(skippedHdr[:], bytes.Repeat([]byte("K"), 2200)...)
	skippedC0 := makeFragFrame(77, uint16(len(skippedFull)), 0, skippedFull[:1100])
	skippedC1 := makeFragFrame(77, uint16(len(skippedFull)), 1100, skippedFull[1100:])
	trailingSmall := makeSingleFrame(foundation.I2NPTunnelGateway, []byte("tail-must-not-overtake"))
	overflowSrc.pendingFrames = append(overflowSrc.pendingFrames,
		vquicPendingFrame{lease: acquireCopy(skippedC0), n: len(skippedC0)},
		vquicPendingFrame{lease: acquireCopy(skippedC1), n: len(skippedC1)},
		vquicPendingFrame{lease: acquireCopy(trailingSmall), n: len(trailingSmall)},
	)
	overflowSrc.pendingBytes += len(skippedC0) + len(skippedC1) + len(trailingSmall)
	overflowSrc.mu.Unlock()
	mgr.mu.Lock()
	mgr.sessionsByPeer[peer] = overflowSrc
	mgr.publishSessionMapsLocked()
	mgr.mu.Unlock()

	liveWinner := mgr.newSession(peer, true, [dataplanevquic.ConnIDLen]byte{13}, [dataplanevquic.ConnIDLen]byte{14}, remote, liveSendCipher, nil, 1, 0, now)
	defer liveWinner.close()
	installed, scheduleTX, _ := mgr.installSessionDeferredTX(ctx, liveWinner, mgr.admissionGen.Load(), mgr.resetGen.Load())
	if !installed || !scheduleTX {
		t.Fatalf("installSessionDeferredTX(liveWinner) = (installed=%v, scheduleTX=%v), want (true, true)", installed, scheduleTX)
	}
	liveWinner.mu.Lock()
	migratedBulkCount := len(liveWinner.pendingFrames) - liveWinner.pendingHead
	liveWinner.mu.Unlock()
	if migratedBulkCount != 50 {
		t.Fatalf("overflow migrated bulk frames = %d, want exactly 50 (trailing small frame must not overtake skipped 2 KiB predecessor)", migratedBulkCount)
	}
}

func TestVQUICAwaitServerReplyBuffersEarlyReorderedDataPacket(t *testing.T) {
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	for i := range secret {
		secret[i] = 0x33
	}
	serverSend, err := dataplanevquic.NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSend.Wipe()
	clientRecv, err := dataplanevquic.NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	defer clientRecv.Wipe()

	dcid := [dataplanevquic.ConnIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8}
	// Packet 1 (PN=1): migrated I2NP frame arriving ahead of ServerRouterInfo.
	var earlyPlain []byte
	earlyPlain = append(earlyPlain, dataplanevquic.FrameI2NPSingle)
	earlyPlain = dataplanevquic.AppendVarInt(earlyPlain, 12)
	earlyPlain = append(earlyPlain, bytes.Repeat([]byte{0xab}, 12)...)
	earlyWire, err := dataplanevquic.BuildShortHeaderPacket(dcid, 1, false, earlyPlain, serverSend)
	if err != nil {
		t.Fatal(err)
	}
	// Packet 0 (PN=0): ServerRouterInfo reply.
	riBytes := []byte("router-info-payload")
	var riPlain []byte
	riPlain = append(riPlain, dataplanevquic.FrameRouterInfo, 0, byte(len(riBytes)))
	riPlain = append(riPlain, riBytes...)
	riWire, err := dataplanevquic.BuildShortHeaderPacket(dcid, 0, false, riPlain, serverSend)
	if err != nil {
		t.Fatal(err)
	}

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	mgr.mu.Lock()
	mgr.conn = udpConn
	mgr.mu.Unlock()

	// Unbuffered channel has cap == 0 so awaitServerReply's initial drain is a
	// no-op and our goroutine deterministically feeds earlyWire then riWire
	// right after writeUDP(clientFin).
	replyCh := make(chan []byte)
	go func() {
		replyCh <- slices.Clone(earlyWire)
		replyCh <- slices.Clone(riWire)
	}()
	remote := udpConn.LocalAddr().(*net.UDPAddr).AddrPort()
	reply, err := mgr.awaitServerReply(t.Context(), remote, []byte("fin"), replyCh, dataplanevquic.ConnIDLen, clientRecv)
	if err != nil {
		t.Fatalf("awaitServerReply = %v", err)
	}
	if !bytes.Equal(reply.routerInfo, riBytes) {
		t.Fatalf("routerInfo = %q, want %q", reply.routerInfo, riBytes)
	}
	if len(reply.earlyPackets) != 1 || !bytes.Equal(reply.earlyPackets[0], earlyWire) {
		t.Fatalf("earlyPackets = %d (first match=%v), want 1 exact raw ciphertext packet", len(reply.earlyPackets), len(reply.earlyPackets) == 1 && bytes.Equal(reply.earlyPackets[0], earlyWire))
	}

	// Verify installOutboundSession atomically detaches tracker, drains replyCh
	// into sess.earlyInbound, and processShortHeaderForSession delivers early
	// packets [PN=1, PN=2] strictly ahead of live PN=3.
	makeI2NPWire := func(pn uint64, id uint32) []byte {
		var hdr [foundation.I2NPTransportHeaderLen]byte
		hdr[0] = uint8(foundation.I2NPDatabaseLookup)
		binary.BigEndian.PutUint32(hdr[1:5], id)
		var p []byte
		p = append(p, dataplanevquic.FrameI2NPSingle)
		p = dataplanevquic.AppendVarInt(p, uint64(len(hdr)))
		p = append(p, hdr[:]...)
		w, wErr := dataplanevquic.BuildShortHeaderPacket(dcid, pn, false, p, serverSend)
		if wErr != nil {
			t.Fatal(wErr)
		}
		return w
	}
	pkt1 := makeI2NPWire(1, 101)
	pkt2 := makeI2NPWire(2, 102)
	pkt3 := makeI2NPWire(3, 103)

	recvCipher2, err := dataplanevquic.NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	now := time.Unix(1_750_000_000, 0)
	mgr.mu.Lock()
	mgr.ctx = ctx
	mgr.bindings = TransportBindings{Clock: transportTestClock{now: now}}
	tracker := &vquicOutboundHandshake{
		serverFlightCh: make(chan []byte, 4),
		replyCh:        make(chan []byte, 4),
		remote:         remote,
		scid:           dcid,
	}
	tracker.replyCh <- slices.Clone(pkt2)
	mgr.outboundBySCID[dcid] = tracker
	mgr.syncOutboundPendingCountLocked()
	mgr.mu.Unlock()

	sess := mgr.newSession(foundation.Hash{0x44}, false, dcid, dcid, remote, nil, recvCipher2, 1, 0, now)
	defer sess.close()
	if installed, _ := mgr.installOutboundSession(ctx, sess, tracker, false, dcid, remote, [][]byte{slices.Clone(pkt1)}, mgr.admissionGen.Load(), mgr.resetGen.Load()); !installed {
		t.Fatal("installOutboundSession = false, want true")
	}
	tracker.mu.Lock()
	detached := tracker.detached
	tracker.mu.Unlock()
	if !detached {
		t.Fatal("tracker.detached = false after installOutboundSession")
	}
	if gotNext := sess.nextWorkNano.Load(); gotNext != 0 {
		t.Fatalf("sess.nextWorkNano after installOutboundSession with earlyInbound = %d, want 0", gotNext)
	}

	// Verify tickMaintenance runs maintainSession immediately (since nextWorkNano == 0)
	// and re-enqueues an early-inbound wake onto authQueues when the initial wake dropped.
	authQ := make(chan vquicInboundJob, 2)
	mgr.runtimeState.Store(&vquicRuntimeState{
		bindings:   TransportBindings{Clock: transportTestClock{now: now}},
		authQueues: []chan vquicInboundJob{authQ},
	})
	mgr.tickMaintenance(false, nil)
	select {
	case wake := <-authQ:
		if wake.earlySess != sess {
			t.Fatalf("maintenance earlySess = %p, want %p", wake.earlySess, sess)
		}
	default:
		t.Fatal("tickMaintenance did not re-enqueue early-inbound wake despite pending earlyInbound")
	}

	dispatchCh := make(chan vquicDispatchItem, 8)
	var parsed dataplanevquic.ParsedFrames
	// Deliver live pkt3 first: processShortHeaderForSession must drain pkt1 and pkt2 ahead of pkt3.
	mgr.processShortHeaderForSession(sess, slices.Clone(pkt3), remote, &parsed, dispatchCh)
	var gotIDs []uint32
	for len(dispatchCh) > 0 {
		item := <-dispatchCh
		if data, ok := item.lease.Bytes(item.n); ok && len(data) >= foundation.I2NPTransportHeaderLen {
			gotIDs = append(gotIDs, binary.BigEndian.Uint32(data[1:5]))
		}
		item.lease.Release()
	}
	if !slices.Equal(gotIDs, []uint32{101, 102, 103}) {
		t.Fatalf("early+live dispatch order = %v, want [101 102 103]", gotIDs)
	}

	// Verify drainEarlyInboundForSession restores nextWorkNano even when all drained
	// early packets fail AEAD and exit before normal packet processing updates nextWorkNano.
	sess.mu.Lock()
	sess.earlyInbound = [][]byte{[]byte("invalid-short-header")}
	sess.hasEarlyInbound.Store(true)
	sess.recomputeNextWorkNanoLocked(mgr.idleTimeout, sess.effectiveKeepaliveLocked(mgr.keepalive))
	armed := sess.nextWorkNano.Load()
	sess.mu.Unlock()
	if armed != 0 {
		t.Fatalf("recomputeNextWorkNanoLocked with earlyInbound = %d, want 0", armed)
	}
	mgr.drainEarlyInboundForSession(sess, remote, &parsed, dispatchCh)
	if restored := sess.nextWorkNano.Load(); restored == 0 {
		t.Fatal("drainEarlyInboundForSession left nextWorkNano = 0 after clearing earlyInbound")
	}
}
