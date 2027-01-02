package router

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
)

func newSSU2TestCipherPair(t *testing.T) (*dataplanessu2.DataCipher, *dataplanessu2.DataCipher) {
	t.Helper()
	var keyA, keyB, keyC [32]byte
	for i := range 32 {
		keyA[i] = byte(0x11 + i)
		keyB[i] = byte(0x41 + i)
		keyC[i] = byte(0x81 + i)
	}
	sender, err := dataplanessu2.NewDataCipher(keyA[:], keyB[:], keyC[:])
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := dataplanessu2.NewDataCipher(keyA[:], keyB[:], keyC[:])
	if err != nil {
		t.Fatal(err)
	}
	return sender, receiver
}

type ssu2CountingUDPSocket struct {
	sent atomic.Int64
}

func (s *ssu2CountingUDPSocket) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, net.ErrClosed
}

func (s *ssu2CountingUDPSocket) WriteTo(b []byte, _ net.Addr) (int, error) {
	s.sent.Add(1)
	return len(b), nil
}

func (s *ssu2CountingUDPSocket) ReadFromUDP([]byte) (int, *net.UDPAddr, error) {
	return 0, nil, net.ErrClosed
}

func (s *ssu2CountingUDPSocket) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	s.sent.Add(1)
	return len(b), nil
}

func (s *ssu2CountingUDPSocket) ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, net.ErrClosed
}

func (s *ssu2CountingUDPSocket) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	s.sent.Add(1)
	return len(b), nil
}

func (s *ssu2CountingUDPSocket) ReadMsgUDPAddrPort(_, _ []byte) (int, int, int, netip.AddrPort, error) {
	return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
}

func (s *ssu2CountingUDPSocket) Close() error { return nil }
func (s *ssu2CountingUDPSocket) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (s *ssu2CountingUDPSocket) SetDeadline(time.Time) error {
	return nil
}
func (s *ssu2CountingUDPSocket) SetReadDeadline(time.Time) error {
	return nil
}
func (s *ssu2CountingUDPSocket) SetWriteDeadline(time.Time) error {
	return nil
}

func TestSSU2CoalescedAndOutOfOrderACKFastRetransmit(t *testing.T) {
	t.Run("coalesced_single_ack_range", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		now := time.Unix(100, 0)

		session.sendMu.Lock()
		for pn := uint32(1); pn <= 6; pn++ {
			idx := session.retainPayload([]byte("coalesced-payload"), now)
			session.recordSentPacketNumberLocked(idx, pn)
		}
		session.sendMu.Unlock()

		// A single coalesced ACK acknowledging 2..5 skips PN 1 by 4 packets (>= 3).
		if !session.acknowledge([]dataplanessu2.ACKRange{{Start: 2, End: 5}}, now.Add(time.Millisecond)) {
			t.Fatal("coalesced ACK {2..5} failed to trigger fast retransmit on PN 1")
		}
		session.sendMu.Lock()
		idx1, ok1 := session.pnTableLookupLocked(1)
		nacks1 := uint8(0)
		fast1 := false
		if ok1 {
			nacks1 = session.sentSlots[idx1].nacks
			fast1 = session.sentSlots[idx1].flags&ssu2SentFlagFast != 0
		}
		session.sendMu.Unlock()
		if !ok1 || nacks1 != 3 || !fast1 {
			t.Fatalf("PN 1 state after coalesced ACK = (ok=%t, nacks=%d, fast=%t), want (true, 3, true)", ok1, nacks1, fast1)
		}
		// Further higher ACK must not re-trigger while fast flag is already set.
		if session.acknowledge([]dataplanessu2.ACKRange{{Start: 6, End: 6}}, now.Add(2*time.Millisecond)) {
			t.Fatal("subsequent ACK re-triggered already-armed fast retransmit")
		}
	})

	t.Run("out_of_order_and_duplicate_forged_acks", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		now := time.Unix(200, 0)

		session.sendMu.Lock()
		for pn := uint32(1); pn <= 5; pn++ {
			idx := session.retainPayload([]byte("ooo-payload"), now)
			session.recordSentPacketNumberLocked(idx, pn)
		}
		session.sendMu.Unlock()

		// Out-of-order ACK for PN 4 first.
		if session.acknowledge([]dataplanessu2.ACKRange{{Start: 4, End: 4}}, now.Add(time.Millisecond)) {
			t.Fatal("single ACK {4} unexpectedly triggered fast retransmit")
		}
		// Duplicate ACK for PN 4 and forged ACK for unknown PNs must not advance nacks.
		if session.acknowledge([]dataplanessu2.ACKRange{{Start: 4, End: 4}}, now.Add(2*time.Millisecond)) {
			t.Fatal("duplicate ACK {4} triggered fast retransmit")
		}
		if session.acknowledge([]dataplanessu2.ACKRange{{Start: 900, End: 910}}, now.Add(3*time.Millisecond)) {
			t.Fatal("forged ACK {900..910} triggered fast retransmit")
		}
		// Lower-than-previous-highest ACK {2} must still count as 2nd higher newly-acked packet.
		if session.acknowledge([]dataplanessu2.ACKRange{{Start: 2, End: 2}}, now.Add(4*time.Millisecond)) {
			t.Fatal("second higher ACK {2} prematurely triggered fast retransmit")
		}
		// Third higher newly-acked packet {3} triggers fast retransmit on PN 1.
		if !session.acknowledge([]dataplanessu2.ACKRange{{Start: 3, End: 3}}, now.Add(5*time.Millisecond)) {
			t.Fatal("third higher out-of-order ACK {3} failed to trigger fast retransmit")
		}
	})
}

func TestSSU2PacedRetransmitBoundingAndBlackholeEviction(t *testing.T) {
	t.Run("512_slot_blackhole_evicts_on_5_rto_schedule_without_storm", func(t *testing.T) {
		sender, receiver := newSSU2TestCipherPair(t)
		defer receiver.ReleaseSensitive()
		sock := &ssu2CountingUDPSocket{}
		mgr := &SSU2Manager{
			conn:        sock,
			started:     true,
			ctx:         t.Context(),
			idleTimeout: 5 * time.Minute,
		}
		session := &ssu2TransportSession{
			sendID:     0x1001,
			receiveID:  0x2002,
			send:       sender,
			nextPacket: 600,
		}
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		session.setRemote(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40001})

		t0 := time.Now()
		session.touch(t0)
		initialActivity := session.lastActivityNano.Load()

		session.sendMu.Lock()
		for i := range ssu2MaxTrackedPackets {
			idx := session.retainPayload([]byte("blackhole-pkt"), t0)
			if idx < 0 {
				session.sendMu.Unlock()
				t.Fatalf("retainPayload failed at %d", i)
			}
			session.sentSlots[idx].sentAtNano = ssu2MonoNano(t0)
			session.sentSlots[idx].firstSentAtNano = ssu2MonoNano(t0)
			session.sentSlots[idx].rtoMillis = encodeSlotRTOMillis(ssu2RetransmitInterval)
			session.recordSentPacketNumberLocked(idx, uint32(i+1))
		}
		session.sendMu.Unlock()

		// Advance along the exact 5-RTO backoff schedule: 1s, 3s, 7s, 15s, 31s, 63s.
		offsets := []time.Duration{
			1 * time.Second,
			3 * time.Second,
			7 * time.Second,
			15 * time.Second,
			31 * time.Second,
			63 * time.Second,
		}
		var expired bool
		var nextDue time.Time
		for i, off := range offsets {
			now := t0.Add(off)
			beforeSent := sock.sent.Load()
			expired, nextDue, _ = mgr.retransmitSession(session, now)
			sentThisPass := sock.sent.Load() - beforeSent
			if i < len(offsets)-1 {
				if expired {
					t.Fatalf("step %d (t+%v): session expired prematurely", i, off)
				}
				if sentThisPass != ssu2MaxRTORetransmitsPerPass {
					t.Fatalf("step %d (t+%v): sent %d probes, want %d", i, off, sentThisPass, ssu2MaxRTORetransmitsPerPass)
				}
				if nextDue.IsZero() || nextDue.Sub(now) < time.Second {
					t.Fatalf("step %d (t+%v): nextDue=%v does not pace next RTO window", i, off, nextDue.Sub(now))
				}
				// Re-invoking 10ms later must be gated by nextRTONano (zero spin storm).
				beforeMid := sock.sent.Load()
				midExpired, _, _ := mgr.retransmitSession(session, now.Add(10*time.Millisecond))
				if midExpired || sock.sent.Load() != beforeMid {
					t.Fatalf("step %d mid-window call sent %d extra packets (expired=%t)", i, sock.sent.Load()-beforeMid, midExpired)
				}
			} else if !expired {
				t.Fatalf("step %d (t+%v): session did not expire after 5 RTO attempts", i, off)
			}
		}
		if got := sock.sent.Load(); got != 5*ssu2MaxRTORetransmitsPerPass {
			t.Fatalf("total blackhole probes sent = %d, want %d", got, 5*ssu2MaxRTORetransmitsPerPass)
		}
		if session.lastActivityNano.Load() != initialActivity {
			t.Fatal("blind retransmit refreshed lastActivityNano")
		}
	})

	t.Run("fast_retransmit_cap_and_rto_gate_clear_on_ack", func(t *testing.T) {
		sender, receiver := newSSU2TestCipherPair(t)
		defer receiver.ReleaseSensitive()
		sock := &ssu2CountingUDPSocket{}
		mgr := &SSU2Manager{
			conn:    sock,
			started: true,
			ctx:     t.Context(),
		}
		session := &ssu2TransportSession{
			sendID:     0x1002,
			receiveID:  0x2003,
			send:       sender,
			nextPacket: 100,
		}
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		session.setRemote(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40002})

		now := time.Now()
		session.sendMu.Lock()
		for i := range 12 {
			idx := session.retainPayload([]byte("fast-pkt"), now)
			session.sentSlots[idx].sentAtNano = ssu2MonoNano(now)
			session.sentSlots[idx].rtoMillis = encodeSlotRTOMillis(ssu2RetransmitInterval)
			session.sentSlots[idx].flags |= ssu2SentFlagFast
			session.recordSentPacketNumberLocked(idx, uint32(i+1))
		}
		session.sendMu.Unlock()

		expired, _, moreFast := mgr.retransmitSession(session, now)
		if expired || !moreFast {
			t.Fatalf("pass 1: expired=%t moreFast=%t, want false true", expired, moreFast)
		}
		if got := sock.sent.Load(); got != ssu2MaxFastRetransmitsPerPass {
			t.Fatalf("pass 1 sent %d fast packets, want %d", got, ssu2MaxFastRetransmitsPerPass)
		}
		expired, _, moreFast = mgr.retransmitSession(session, now)
		if expired || moreFast {
			t.Fatalf("pass 2: expired=%t moreFast=%t, want false false", expired, moreFast)
		}
		if got := sock.sent.Load(); got != 12 {
			t.Fatalf("pass 2 total sent %d, want 12", got)
		}

		// Simulate an active RTO gate and verify a probe ACK clears it and returns true.
		session.sendMu.Lock()
		session.nextRTONano = ssu2MonoNano(now.Add(10 * time.Second))
		session.sendMu.Unlock()
		if !session.acknowledge([]dataplanessu2.ACKRange{{Start: 1, End: 1}}, now.Add(5*time.Millisecond)) {
			t.Fatal("acknowledge did not wake retransmitLoop when clearing active nextRTONano gate")
		}
		session.sendMu.Lock()
		gate := session.nextRTONano
		session.sendMu.Unlock()
		if gate != 0 {
			t.Fatalf("nextRTONano = %d after probe ACK, want 0", gate)
		}
	})
}

func TestSSU2DedicatedFastEarliestDueWake(t *testing.T) {
	sender, receiver := newSSU2TestCipherPair(t)
	defer receiver.ReleaseSensitive()
	sock := &ssu2CountingUDPSocket{}
	now := time.Now()
	mgr := &SSU2Manager{
		conn:           sock,
		started:        true,
		ctx:            t.Context(),
		bindings:       TransportBindings{Clock: transportTestClock{now: now}},
		sessionsByID:   make(map[uint64]*ssu2TransportSession),
		sessionsByPeer: make(map[foundation.Hash]*ssu2TransportSession),
		retransmitWake: make(chan struct{}, 1),
	}
	session := &ssu2TransportSession{
		peer:       foundation.Hash{0x44},
		sendID:     0x3001,
		receiveID:  0x4001,
		send:       sender,
		nextPacket: 2,
	}
	session.initReliabilityProfile(ssu2MaximumNetworkMTU, true)
	defer session.ReleaseSensitive()
	session.setRemote(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40003})
	mgr.mu.Lock()
	mgr.sessionsByID[session.receiveID] = session
	mgr.sessionsByPeer[session.peer] = session
	mgr.mu.Unlock()

	// Seed an existing in-flight packet with a far-future earliestDueNano (e.g. 500ms).
	session.sendMu.Lock()
	idx := session.retainPayload([]byte("older-slot"), now)
	session.sentSlots[idx].sentAtNano = ssu2MonoNano(now)
	session.sentSlots[idx].rtoMillis = encodeSlotRTOMillis(500 * time.Millisecond)
	session.recordSentPacketNumberLocked(idx, 1)
	session.earliestDueNano = ssu2MonoNano(now.Add(500 * time.Millisecond))
	session.rto = 100 * time.Millisecond
	session.sendMu.Unlock()

	// Sending a second packet with a shorter 100ms RTO must wake retransmitLoop even though sentCount > 1.
	if err := mgr.sendSessionDataContext(t.Context(), session, []byte("newer-shorter-rto"), ssu2SessionDataOptions{reliable: true}); err != nil {
		t.Fatalf("sendSessionDataContext: %v", err)
	}
	select {
	case <-mgr.retransmitWake:
	default:
		t.Fatal("dedicatedFast send with earlier due time failed to wake retransmitLoop")
	}
}

func TestSSU2MonotonicCwndUnderSingleLoss(t *testing.T) {
	session := new(ssu2TransportSession)
	session.initReliability(ssu2MaximumNetworkMTU)
	defer session.ReleaseSensitive()
	now := time.Unix(500, 0)

	session.sendMu.Lock()
	// Simulate post-persistent-congestion state where cwnd == 2*minMTU (< 3*mtu).
	session.sendWindowBytes = 2 * ssu2MinimumNetworkMTU
	session.sendWindowRemaining = 0
	session.consecutiveRTOs = 0
	slot := &ssu2SentSlot{
		packetSize: ssu2MinimumNetworkMTU,
		flags:      ssu2SentFlagFast,
	}
	session.noteCongestionLocked(now, slot)
	gotFastWindow := session.sendWindowBytes
	// Also test single non-fast RTO when prevWindow == 2*minMTU.
	session.lastCongestionNano = 0
	session.consecutiveRTOs = 0
	slot.flags = 0
	session.noteCongestionLocked(now.Add(2*time.Second), slot)
	gotRTOWindow := session.sendWindowBytes
	session.sendMu.Unlock()

	if gotFastWindow > 2*ssu2MinimumNetworkMTU {
		t.Fatalf("fast retransmit inflated cwnd from %d to %d", 2*ssu2MinimumNetworkMTU, gotFastWindow)
	}
	if gotRTOWindow > 2*ssu2MinimumNetworkMTU {
		t.Fatalf("single RTO inflated cwnd from %d to %d", 2*ssu2MinimumNetworkMTU, gotRTOWindow)
	}
}

func TestSSU2PeerTestHelperExpirationAndWinnerGuard(t *testing.T) {
	now := time.Now()
	var published, handled atomic.Int32
	local, static, intro := newSSU2TestLocal(t, "192.0.2.10:23456")
	mgr, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:        2,
		StaticPrivate:    static,
		IntroKey:         intro,
		HandshakeTimeout: time.Second,
		PublishPeerTestResult: func(context.Context, PeerTestResult) {
			published.Add(1)
		},
		OnPeerTestResult: func(PeerTestResult) {
			handled.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.started = true
	mgr.ctx = t.Context()
	mgr.bindings = TransportBindings{LocalInfo: local, Clock: transportTestClock{now: now}}
	helperState := &ssu2PeerTestState{
		nonce:       77,
		alice:       foundation.Hash{0xaa}, // remote Alice, local is Bob/Charlie helper
		bob:         local.Hash(),
		expiresNano: ssu2TimeNano(now.Add(time.Second)),
	}
	mgr.peerTests[helperState.nonce] = helperState
	mgr.mu.Unlock()

	mgr.expirePeerTest(helperState.nonce, helperState)
	if published.Load() != 0 || handled.Load() != 0 {
		t.Fatalf("helper expiration invoked local PeerTest callbacks: published=%d handled=%d", published.Load(), handled.Load())
	}
	mgr.mu.RLock()
	_, stillPresent := mgr.peerTests[helperState.nonce]
	mgr.mu.RUnlock()
	if stillPresent {
		t.Fatal("expired helper state was not removed from peerTests")
	}

	// Alice-side completePeerTest must fire at most once even if called twice.
	aliceState := &ssu2PeerTestState{
		nonce:       88,
		alice:       local.Hash(),
		bob:         foundation.Hash{0xbb},
		expiresNano: ssu2TimeNano(now.Add(time.Second)),
	}
	mgr.mu.Lock()
	mgr.peerTests[aliceState.nonce] = aliceState
	mgr.mu.Unlock()
	res := PeerTestResult{Nonce: aliceState.nonce, Outcome: PeerTestOK}
	mgr.completePeerTest(aliceState, res)
	mgr.completePeerTest(aliceState, res)
	if published.Load() != 1 || handled.Load() != 1 {
		t.Fatalf("completePeerTest fired callbacks multiple times: published=%d handled=%d", published.Load(), handled.Load())
	}
}

type partialFailBatchConn struct {
	mu      sync.Mutex
	badPort uint16
	sent    []uint16
}

func (c *partialFailBatchConn) ReadBatch(*dataplanessu2.Batch) (int, error) {
	return 0, net.ErrClosed
}

func (c *partialFailBatchConn) WriteBatchPrefix(batch *dataplanessu2.Batch, count int) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pkts := batch.Packets()[:count]
	for i, pkt := range pkts {
		if pkt.Addr.Port() == c.badPort {
			return i, syscall.EHOSTUNREACH
		}
		c.sent = append(c.sent, pkt.Addr.Port())
	}
	return count, nil
}

func (c *partialFailBatchConn) KernelDrops() uint64 { return 0 }
func (c *partialFailBatchConn) Close() error        { return nil }

func TestSSU2EgressLoopPartialBatchFailureIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	batchConn := &partialFailBatchConn{badPort: 20002}
	mgr := &SSU2Manager{
		started:     true,
		ctx:         ctx,
		cancel:      cancel,
		batchConn:   batchConn,
		egressFree:  make(chan *ssu2EgressSlot, 8),
		egressQueue: make(chan *ssu2EgressSlot, 8),
	}
	for range 8 {
		mgr.egressFree <- &ssu2EgressSlot{done: make(chan error, 1)}
	}
	// Pre-enqueue 4 slots so egressLoop collects all 4 in a single batch.
	ports := []uint16{20001, 20002, 20003, 20004}
	slots := make([]*ssu2EgressSlot, len(ports))
	for i, port := range ports {
		slot := <-mgr.egressFree
		slot.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
		slot.length = 8
		slot.wait = true
		slots[i] = slot
		mgr.egressQueue <- slot
	}

	mgr.wg.Add(1)
	go mgr.egressLoop()

	for i, slot := range slots {
		err := <-slot.done
		mgr.recycleEgressSlot(slot)
		if ports[i] == batchConn.badPort {
			if !errors.Is(err, syscall.EHOSTUNREACH) {
				t.Fatalf("bad peer slot err = %v, want EHOSTUNREACH", err)
			}
		} else if err != nil {
			t.Fatalf("healthy peer slot %d (port %d) failed due to sibling error: %v", i, ports[i], err)
		}
	}
	cancel()
	mgr.wg.Wait()

	batchConn.mu.Lock()
	sentPorts := append([]uint16(nil), batchConn.sent...)
	batchConn.mu.Unlock()
	wantPorts := []uint16{20001, 20003, 20004}
	if len(sentPorts) != len(wantPorts) {
		t.Fatalf("sent ports = %v, want %v", sentPorts, wantPorts)
	}
	for i := range wantPorts {
		if sentPorts[i] != wantPorts[i] {
			t.Fatalf("sent ports = %v, want %v", sentPorts, wantPorts)
		}
	}
}

func TestSSU2HandleSessionRequestRetransmitsSessionCreated(t *testing.T) {
	now := time.Now()
	responderMgr, _ := newSSU2ConfiguredManager(t, nil)
	sock := &ssu2CountingUDPSocket{}
	responderMgr.mu.Lock()
	responderMgr.started = true
	responderMgr.ctx = t.Context()
	responderMgr.conn = sock
	responderMgr.bindings = TransportBindings{Clock: transportTestClock{now: now}}
	responderMgr.mu.Unlock()

	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41001}
	destID := uint64(0x1122334455667788)
	srcID := uint64(0x8877665544332211)
	responderMgr.mu.Lock()
	token, err := responderMgr.newTokenLocked(remote, destID, srcID)
	responderMgr.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	responderKey, err := ecdh.X25519().NewPrivateKey(responderMgr.staticPrivate)
	if err != nil {
		t.Fatal(err)
	}
	initiator, err := dataplanessu2.NewInitiator(responderKey.PublicKey().Bytes(), responderMgr.introKey, destID, srcID, responderMgr.networkID)
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.ReleaseSensitive()
	payload, err := ssu2DateTimePayload(now)
	if err != nil {
		t.Fatal(err)
	}
	reqPacket, err := initiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), payload, 1, token)
	if err != nil {
		t.Fatal(err)
	}
	header, err := dataplanessu2.PeekSessionRequest(reqPacket, responderMgr.introKey, responderMgr.networkID)
	if err != nil {
		t.Fatal(err)
	}

	// First request + 4 identical retransmits: 1 initial + 3 retransmits = 4 total SessionCreated packets.
	for range 5 {
		responderMgr.handleSessionRequest(bytes.Clone(reqPacket), remote, header)
	}
	if got := sock.sent.Load(); got != 4 {
		t.Fatalf("SessionCreated transmissions = %d, want 4 (1 initial + 3 retransmits)", got)
	}
	responderMgr.mu.Lock()
	if pending := responderMgr.inbound[destID]; pending != nil {
		if pending.timer != nil {
			pending.timer.Stop()
		}
		delete(responderMgr.inbound, destID)
		responderMgr.mu.Unlock()
		pending.releaseSensitive()
	} else {
		responderMgr.mu.Unlock()
	}
}

func TestSSU2RemoveSessionCleansIntroducersAndResetsStuckRenewal(t *testing.T) {
	now := time.Now()
	mgr, _ := newSSU2ConfiguredManager(t, nil)
	peer := foundation.Hash{0x55}
	session := &ssu2TransportSession{peer: peer, receiveID: 1234}

	mgr.mu.Lock()
	mgr.started = true
	mgr.ctx = t.Context()
	mgr.bindings = TransportBindings{Clock: transportTestClock{now: now}}
	mgr.relayPublish = make(chan struct{}, 1)
	mgr.sessionsByID[session.receiveID] = session
	mgr.sessionsByPeer[peer] = session
	mgr.advertisedRelays[peer] = ssu2RelayTagLease{peer: peer, tag: 42, expiresNano: ssu2TimeNano(now.Add(time.Minute))}
	mgr.relayGrants[peer] = ssu2RelayTagLease{peer: peer, tag: 99, expiresNano: ssu2TimeNano(now.Add(time.Minute))}
	mgr.introducers[99] = peer
	mgr.relayTagPending[peer] = ssu2TimeNano(now.Add(time.Minute))
	revBefore := mgr.relayRevision
	mgr.mu.Unlock()

	mgr.removeSession(session)

	mgr.mu.RLock()
	_, advExists := mgr.advertisedRelays[peer]
	_, grantExists := mgr.relayGrants[peer]
	_, introExists := mgr.introducers[99]
	_, pendingExists := mgr.relayTagPending[peer]
	revAfter := mgr.relayRevision
	mgr.mu.RUnlock()
	if advExists || grantExists || introExists || pendingExists || revAfter != revBefore+1 {
		t.Fatalf("removeSession leaked relay state: adv=%t grant=%t intro=%t pending=%t rev=%d->%d",
			advExists, grantExists, introExists, pendingExists, revBefore, revAfter)
	}

	// Verify maintainIntroducers resets stuck lease.renewing when relayTagPending expires.
	peer2 := foundation.Hash{0x66}
	mgr.mu.Lock()
	mgr.advertisedRelays[peer2] = ssu2RelayTagLease{
		peer:        peer2,
		tag:         77,
		expiresNano: ssu2TimeNano(now.Add(time.Minute)),
		renewing:    true,
	}
	mgr.relayTagPending[peer2] = ssu2TimeNano(now.Add(-time.Second))
	mgr.mu.Unlock()

	mgr.maintainIntroducers()

	mgr.mu.RLock()
	lease := mgr.advertisedRelays[peer2]
	_, pending2 := mgr.relayTagPending[peer2]
	mgr.mu.RUnlock()
	if pending2 || lease.renewing {
		t.Fatalf("maintainIntroducers left stuck renewal state: pending=%t renewing=%t", pending2, lease.renewing)
	}
}

func TestSSU2CandidatePathPolicyAndMigrationCleanups(t *testing.T) {
	now := time.Now()
	_, static, intro := newSSU2TestLocal(t, "198.51.100.1:23456")
	mgr, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:                  2,
		StaticPrivate:              static,
		IntroKey:                   intro,
		RequirePublicPeerAddresses: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.bindings = TransportBindings{Clock: transportTestClock{now: now}}
	mgr.mu.Unlock()

	session := &ssu2TransportSession{peer: foundation.Hash{0x77}, receiveID: 7}
	oldAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 30001}
	session.setRemote(oldAddr)
	session.touch(now.Add(-time.Minute))

	// Private/loopback candidate must be rejected by addressPolicy.
	privateCandidate := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 30002}
	session.lifetimeMu.RLock()
	rejected := mgr.handleCandidatePathLocked(session, nil, privateCandidate)
	session.lifetimeMu.RUnlock()
	if rejected.candidateRemote != nil {
		t.Fatal("handleCandidatePathLocked accepted private candidate under RequirePublicPeerAddresses")
	}

	// Public candidate receives a challenge, and valid PathResponse completes migration cleanly.
	publicCandidate := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 3), Port: 30003}
	session.lifetimeMu.RLock()
	probe := mgr.handleCandidatePathLocked(session, nil, publicCandidate)
	session.lifetimeMu.RUnlock()
	if probe.candidateRemote == nil || !probe.candidateSendProbe {
		t.Fatal("handleCandidatePathLocked did not emit PathChallenge for public candidate")
	}

	respPayload, err := dataplanessu2.MarshalPathResponseBlock(nil, dataplanessu2.PathResponse{Data: probe.candidateProbe})
	if err != nil {
		t.Fatal(err)
	}
	session.lifetimeMu.RLock()
	migrated := mgr.handleCandidatePathLocked(session, respPayload, publicCandidate)
	session.lifetimeMu.RUnlock()
	if !migrated.migrated || migrated.candidateSendProbe {
		t.Fatalf("post-migration outcome = (migrated=%t, sendProbe=%t), want (true, false)", migrated.migrated, migrated.candidateSendProbe)
	}
	wantOld := netip.MustParseAddrPort("198.51.100.2:30001")
	if migrated.migratedOldRemote != wantOld {
		t.Fatalf("migratedOldRemote = %v, want %v", migrated.migratedOldRemote, wantOld)
	}
	if session.lastActivityNano.Load() != ssu2MonoNano(now) {
		t.Fatal("successful path migration did not refresh lastActivityNano")
	}
}

func TestSSU2InstallSessionEvictsOtherPeerDrainingNonCanonical(t *testing.T) {
	mgr := &SSU2Manager{
		started:        true,
		ctx:            t.Context(),
		maxSessions:    2,
		sessionsByID:   make(map[uint64]*ssu2TransportSession),
		sessionsByPeer: make(map[foundation.Hash]*ssu2TransportSession),
	}
	peerA := foundation.Hash{0x01}
	peerB := foundation.Hash{0x02}
	canonicalA := &ssu2TransportSession{peer: peerA, receiveID: 1, inbound: false}
	drainingA := &ssu2TransportSession{peer: peerA, receiveID: 2, inbound: true}
	canonicalB := &ssu2TransportSession{peer: peerB, receiveID: 3, inbound: false}

	mgr.mu.Lock()
	if _, ok := mgr.installSessionLocked(canonicalA); !ok {
		mgr.mu.Unlock()
		t.Fatal("failed to install canonicalA")
	}
	if _, ok := mgr.installSessionLocked(drainingA); !ok {
		mgr.mu.Unlock()
		t.Fatal("failed to install drainingA")
	}
	evicted, ok := mgr.installSessionLocked(canonicalB)
	mgr.mu.Unlock()
	if !ok || evicted != drainingA {
		t.Fatalf("install canonicalB at maxSessions = (evicted=%p, ok=%t), want (%p, true)", evicted, ok, drainingA)
	}
}

func TestSSU2ReceiveDataFramePreservesWakeRetransmitOnTrailingError(t *testing.T) {
	sender, receiver := newSSU2TestCipherPair(t)
	now := time.Now()
	mgr, _ := newSSU2ConfiguredManager(t, nil)
	mgr.mu.Lock()
	mgr.bindings = TransportBindings{Clock: transportTestClock{now: now}}
	mgr.mu.Unlock()

	session := &ssu2TransportSession{
		peer:      foundation.Hash{0x88},
		sendID:    0xaaaa,
		receiveID: 0xbbbb,
		receive:   receiver,
	}
	session.initReliability(ssu2MaximumNetworkMTU)
	defer session.ReleaseSensitive()
	remote := netip.MustParseAddrPort("127.0.0.1:42001")
	session.setRemote(net.UDPAddrFromAddrPort(remote))

	session.sendMu.Lock()
	for pn := uint32(1); pn <= 5; pn++ {
		idx := session.retainPayload([]byte("pkt"), now)
		session.recordSentPacketNumberLocked(idx, pn)
	}
	session.sendMu.Unlock()

	// Build a valid BlockACK {2..5} (triggers fast retransmit on PN 1) followed by a truncated I2NP block.
	ackBody, err := dataplanessu2.MarshalACKRanges(nil, []dataplanessu2.ACKRange{{Start: 2, End: 5}})
	if err != nil {
		t.Fatal(err)
	}
	var payload []byte
	payload = append(payload, dataplanessu2.BlockACK, byte(len(ackBody)>>8), byte(len(ackBody)))
	payload = append(payload, ackBody...)
	// Truncated BlockI2NP (header claims 50 bytes, only 2 present).
	payload = append(payload, dataplanessu2.BlockI2NP, 0, 50, 1, 2)

	var wire [dataplanessu2.MaxIPv4PacketLen]byte
	packet, err := sender.SealDataToUnlocked(wire[:], ssu2DataHeader(session.receiveID, 1, false), payload)
	sender.ReleaseSensitive()
	if err != nil {
		t.Fatal(err)
	}

	outcome, opened := mgr.receiveDataFrame(session, session.receiveID, packet, remote, nil)
	if !opened || !outcome.wakeRetransmit {
		t.Fatalf("receiveDataFrame = (opened=%t, wakeRetransmit=%t), want (true, true)", opened, outcome.wakeRetransmit)
	}
}

func TestSSU2RetryTokenAndSessionCreatedUnmapIPv4MappedIPv6(t *testing.T) {
	now := time.Now()
	mgr, _ := newSSU2ConfiguredManager(t, nil)
	v4 := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:43001"))
	v4Mapped := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[::ffff:127.0.0.1]:43001"))

	tok4, err := mgr.retryToken(v4, 10, 20, 30)
	if err != nil {
		t.Fatal(err)
	}
	tokMapped, err := mgr.retryToken(v4Mapped, 10, 20, 30)
	if err != nil {
		t.Fatal(err)
	}
	if tok4 != tokMapped {
		t.Fatalf("retryToken mismatch for IPv4 vs IPv4-mapped IPv6: %x != %x", tok4, tokMapped)
	}

	p4, err := ssu2SessionCreatedPayload(v4, now)
	if err != nil {
		t.Fatal(err)
	}
	pMapped, err := ssu2SessionCreatedPayload(v4Mapped, now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p4, pMapped) {
		t.Fatalf("ssu2SessionCreatedPayload mismatch for IPv4 vs IPv4-mapped IPv6: %x != %x", p4, pMapped)
	}
	// Verify the encoded Address block is 6 bytes (2-byte port + 4-byte IPv4), not 18 bytes.
	if len(pMapped) < 9 || pMapped[len(pMapped)-9] != dataplanessu2.BlockAddress || binary.BigEndian.Uint16(pMapped[len(pMapped)-8:len(pMapped)-6]) != 6 {
		t.Fatalf("IPv4-mapped IPv6 was not encoded as 6-byte IPv4 BlockAddress: %x", pMapped)
	}
}

func TestSSU2PeerTestRoleGuardsBlockHelperToAliceSpoofingAndReflection(t *testing.T) {
	now := time.Now()
	var results atomic.Int32
	charlieLocal, charlieStatic, charlieIntro := newSSU2TestLocal(t, "198.51.100.20:23456")
	bobLocal, _, _ := newSSU2TestLocal(t, "198.51.100.21:23457")
	peers := newTransportTestPeers()
	if err := peers.AdmitRouterInfo(bobLocal.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if err := peers.AdmitRouterInfo(charlieLocal.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:        2,
		Peers:            peers,
		StaticPrivate:    charlieStatic,
		IntroKey:         charlieIntro,
		HandshakeTimeout: time.Second,
		OnPeerTestResult: func(PeerTestResult) {
			results.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.started = true
	mgr.ctx = t.Context()
	mgr.bindings = TransportBindings{LocalInfo: charlieLocal, Clock: transportTestClock{now: now}}
	// Install a Charlie-role helper entry for remote Alice A via Bob B.
	aliceHash := foundation.Hash{0xaa}
	helperState := &ssu2PeerTestState{
		nonce:       9001,
		role:        ssu2PeerTestRoleCharlie,
		bob:         bobLocal.Hash(),
		alice:       aliceHash,
		charlie:     charlieLocal.Hash(),
		expiresNano: ssu2TimeNano(now.Add(time.Minute)),
	}
	mgr.peerTests[helperState.nonce] = helperState
	mgr.mu.Unlock()

	bobHash := bobLocal.Hash()
	charlieHash := charlieLocal.Hash()
	bobSession := &ssu2TransportSession{peer: bobHash}
	// Attack 1: Malicious Bob sends signed Message 4 (Code 64) on Charlie's helper entry.
	forged4 := dataplanessu2.PeerTestBlock{
		Message:   4,
		Code:      64,
		Nonce:     helperState.nonce,
		Timestamp: uint32(now.Unix()),
		Address:   netip.MustParseAddrPort("198.51.100.20:23456"),
		HasHash:   true,
		Hash:      bobHash,
	}
	input, err := dataplanessu2.PeerTestSignatureInput(nil, bobHash[:], aliceHash[:], forged4)
	if err != nil {
		t.Fatal(err)
	}
	forged4.Signature = bobLocal.Sign(input)
	mgr.handlePeerTestFour(bobSession, forged4)
	if results.Load() != 0 {
		t.Fatal("malicious Bob forged PeerTestFirewalled on Charlie helper state")
	}

	// Attack 2: Malicious Bob reflects Charlie's own Message 1 as Message 2 (Hash == localHash).
	reflected2 := dataplanessu2.PeerTestBlock{
		Message:   2,
		Nonce:     9002,
		Timestamp: uint32(now.Unix()),
		Address:   netip.MustParseAddrPort("198.51.100.20:23456"),
		HasHash:   true,
		Hash:      charlieHash,
	}
	input2, err := dataplanessu2.PeerTestSignatureInput(nil, bobHash[:], nil, reflected2)
	if err != nil {
		t.Fatal(err)
	}
	reflected2.Signature = charlieLocal.Sign(input2)
	mgr.handlePeerTestTwo(bobSession, reflected2)
	mgr.mu.RLock()
	_, reflectedInstalled := mgr.peerTests[9002]
	mgr.mu.RUnlock()
	if reflectedInstalled {
		t.Fatal("handlePeerTestTwo accepted self-reflected Message 2")
	}

	// Attack 3: On a real Alice state, Bob claims to be Charlie (Hash == bob.peer, Code == 0).
	aliceState := &ssu2PeerTestState{
		nonce:       9003,
		role:        ssu2PeerTestRoleAlice,
		bob:         bobHash,
		alice:       charlieHash,
		expiresNano: ssu2TimeNano(now.Add(time.Minute)),
	}
	mgr.mu.Lock()
	mgr.peerTests[9003] = aliceState
	mgr.mu.Unlock()
	selfCharlie4 := dataplanessu2.PeerTestBlock{
		Message:   4,
		Code:      0,
		Nonce:     9003,
		Timestamp: uint32(now.Unix()),
		Address:   netip.MustParseAddrPort("198.51.100.20:23456"),
		HasHash:   true,
		Hash:      bobHash,
	}
	input3, err := dataplanessu2.PeerTestSignatureInput(nil, bobHash[:], charlieHash[:], selfCharlie4)
	if err != nil {
		t.Fatal(err)
	}
	selfCharlie4.Signature = bobLocal.Sign(input3)
	mgr.handlePeerTestFour(bobSession, selfCharlie4)
	mgr.mu.RLock()
	msg4 := aliceState.message4
	mgr.mu.RUnlock()
	if msg4 != nil {
		t.Fatal("handlePeerTestFour accepted Bob claiming to be Charlie")
	}

	// Attack 4: Bob sends Code=1 (< 64) with non-zero Hash=bobHash trying to spoof a rejection using Bob's own hash.
	forgedBobCode := dataplanessu2.PeerTestBlock{
		Message:   4,
		Code:      1,
		Nonce:     9003,
		Timestamp: uint32(now.Unix()),
		Address:   netip.MustParseAddrPort("198.51.100.20:23456"),
		HasHash:   true,
		Hash:      bobHash,
	}
	input4, err := dataplanessu2.PeerTestSignatureInput(nil, bobHash[:], charlieHash[:], forgedBobCode)
	if err != nil {
		t.Fatal(err)
	}
	forgedBobCode.Signature = bobLocal.Sign(input4)
	mgr.handlePeerTestFour(bobSession, forgedBobCode)
	if results.Load() != 0 {
		t.Fatal("handlePeerTestFour allowed Bob Code<64 with non-zero Hash to complete PeerTest")
	}
}

type hookUDPSocket struct {
	ssu2CountingUDPSocket
	onWrite func() error
}

func (s *hookUDPSocket) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if s.onWrite != nil {
		if err := s.onWrite(); err != nil {
			return 0, err
		}
	}
	return s.ssu2CountingUDPSocket.WriteToUDP(b, addr)
}

func TestSSU2RetransmitSessionRecordsPNBeforeEgressAndStampsRTOGateOnEarlyExit(t *testing.T) {
	sender, receiver := newSSU2TestCipherPair(t)
	defer receiver.ReleaseSensitive()
	session := &ssu2TransportSession{
		sendID:     0x5001,
		receiveID:  0x6001,
		send:       sender,
		nextPacket: 10,
	}
	session.initReliability(ssu2MaximumNetworkMTU)
	defer session.ReleaseSensitive()
	session.setRemote(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 45001})

	var calls int
	var pnRecordedBeforeWrite bool
	sock := &hookUDPSocket{
		onWrite: func() error {
			calls++
			if calls == 1 {
				pnRecordedBeforeWrite = session.hasSentPacket(10)
				return nil
			}
			// Fail 2nd probe in the same pass to test rollback + early-exit RTO gate stamp.
			return syscall.ENOBUFS
		},
	}
	mgr := &SSU2Manager{
		conn:    sock,
		started: true,
		ctx:     t.Context(),
	}
	t0 := time.Now()
	session.sendMu.Lock()
	for i := range 2 {
		idx := session.retainPayload([]byte("retx-order"), t0)
		session.sentSlots[idx].sentAtNano = ssu2MonoNano(t0)
		session.sentSlots[idx].rtoMillis = encodeSlotRTOMillis(ssu2RetransmitInterval)
		session.recordSentPacketNumberLocked(idx, uint32(i+1))
	}
	session.sendMu.Unlock()

	expired, _, _ := mgr.retransmitSession(session, t0.Add(time.Second))
	if expired {
		t.Fatal("unexpected session expiry on transient write error")
	}
	if !pnRecordedBeforeWrite {
		t.Fatal("packetNumber 10 was not recorded in pnTable before submitEgress")
	}
	if session.hasSentPacket(11) {
		t.Fatal("rolled-back failed retransmit packetNumber 11 remained in pnTable")
	}
	session.sendMu.Lock()
	gate := session.nextRTONano
	session.sendMu.Unlock()
	if gate == 0 {
		t.Fatal("early exit after 1 RTO probe failed to stamp nextRTONano pacing gate")
	}
}
