package router

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

func TestDestinationSubscriptionTryReceiveClosePriority(t *testing.T) {
	t.Parallel()

	sub := &destinationSubscription{
		messages: make(chan *destination.ReceivedMessage, 4),
		done:     make(chan struct{}),
	}
	// Empty open returns (nil, false, nil).
	if msg, ok, err := sub.TryReceive(); msg != nil || ok || err != nil {
		t.Fatalf("empty open TryReceive = (%v, %t, %v), want (nil, false, nil)", msg, ok, err)
	}

	// Enqueue one message and read it via TryReceive.
	sub.messages <- destination.NewReceivedMessage(destination.Delivery{Payload: []byte("ok")}, nil)
	msg, ok, err := sub.TryReceive()
	if err != nil || !ok || msg == nil || string(msg.Delivery.Payload) != "ok" {
		t.Fatalf("TryReceive = (%v, %t, %v)", msg, ok, err)
	}
	msg.Release()

	// Close with a buffered message still present: TryReceive must prioritize net.ErrClosed.
	sub.messages <- destination.NewReceivedMessage(destination.Delivery{Payload: []byte("stale")}, nil)
	close(sub.done)
	if msg, ok, err := sub.TryReceive(); !errors.Is(err, net.ErrClosed) || ok || msg != nil {
		t.Fatalf("closed TryReceive = (%v, %t, %v), want (nil, false, net.ErrClosed)", msg, ok, err)
	}
}

func TestVQUICHighThroughputPresetAndUnreliableDrops(t *testing.T) {
	t.Parallel()

	reg := observability.NewRegistry()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	priv := bytes.Repeat([]byte{0x31}, 32)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		StaticPrivate:   priv,
		NetworkID:       107,
		PadSmallPackets: true,
		HighThroughput:  true,
		Metrics:         reg,
	})
	if err != nil {
		t.Fatalf("NewVQUICManager: %v", err)
	}
	var secret [32]byte
	secret[0] = 0x44
	sendCipher, err := dataplanevquic.NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	sess := mgr.newSession(foundation.Hash{9}, false, [8]byte{1}, [8]byte{2}, netip.MustParseAddrPort("127.0.0.1:4433"), sendCipher, nil, 1, 0, now)
	defer sess.close()

	sess.mu.Lock()
	gotSSThresh := sess.ssthresh
	sess.mu.Unlock()
	if sess.maxUnreliableBytes() != vquicHighThroughputMaxUnreliableBytes ||
		sess.maxUnreliableFrames() != vquicHighThroughputMaxUnreliableFrames ||
		sess.maxCWNDLimit() != vquicHighThroughputMaxCWND ||
		sess.maxInFlightCap() != vquicHighThroughputInFlightCap ||
		gotSSThresh != vquicHighThroughputMaxCWND {
		t.Fatalf("unexpected HighThroughput preset limits: unrelBytes=%d unrelFrames=%d maxCWND=%d maxInFlight=%d ssthresh=%d",
			sess.maxUnreliableBytes(), sess.maxUnreliableFrames(), sess.maxCWNDLimit(), sess.maxInFlightCap(), gotSSThresh)
	}

	// Raise CWND so dynamic unreliable queue opens to 512 KiB / 1024 frames, then overflow and check drop metric.
	sess.datagramCapable = true
	sess.mu.Lock()
	sess.cwnd = 4 << 20
	sess.mu.Unlock()
	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 1, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0xab}, 1000),
	}
	for range 700 {
		if err := mgr.sendI2NPUnreliable(context.Background(), sess, msg); err != nil {
			t.Fatalf("sendI2NPUnreliable: %v", err)
		}
	}
	if drops := reg.Snapshot().Transport.VQUICUnreliableDrops; drops == 0 {
		t.Fatalf("expected non-zero VQUICUnreliableDrops metric after queue overflow")
	}
}

func TestVQUICShapedUniformBulk1250BAndPNTransition(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	priv := bytes.Repeat([]byte{0x41}, 32)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		StaticPrivate:   priv,
		NetworkID:       107,
		PadSmallPackets: true,
		HighThroughput:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	nowNano := mgr.monoNano(now)

	for _, zeroPeerCID := range []bool{false, true} {
		for _, largeSpan := range []bool{false, true} {
			var secret [32]byte
			secret[0] = 0x77
			cipher, err := dataplanevquic.NewAESPacketCipher(secret, false)
			if err != nil {
				t.Fatal(err)
			}
			sess := mgr.newSession(foundation.Hash{5}, zeroPeerCID, [8]byte{1}, [8]byte{2}, netip.MustParseAddrPort("127.0.0.1:4433"), cipher, nil, 1, 0, now)
			sess.zeroPeerCID = zeroPeerCID
			sess.mu.Lock()
			if largeSpan {
				// Force unacked span >= 16,384 so ChoosePNLen switches 2 B -> 4 B.
				sess.pushInFlightLocked(vquicInFlightEntry{pn: 1, sentAtNano: nowNano, nextSendNano: nowNano + int64(time.Second), wireLen: 1250})
				sess.nextSendPN = 20000
			} else {
				sess.nextSendPN = 10
			}
			// Typical Shaped L3 bulk frame: 1208 B plaintext (>= vquicPadPlainCeiling=1200).
			plain := bytes.Repeat([]byte{0x55}, 1208)
			padLen := mgr.nextTXPadLenLocked(sess, len(plain), nowNano)
			pkt, err := mgr.sealShortHeaderPaddedLocked(sess, plain, padLen, false, nowNano)
			sess.mu.Unlock()
			if err != nil {
				sess.close()
				t.Fatalf("zeroPeerCID=%t largeSpan=%t seal err: %v", zeroPeerCID, largeSpan, err)
			}
			wireN := pkt.n
			pkt.lease.Release()
			sess.close()
			if wireN != vquicShapedBulkWireTarget {
				t.Fatalf("zeroPeerCID=%t largeSpan=%t bulk wire len = %d, want exact %d", zeroPeerCID, largeSpan, wireN, vquicShapedBulkWireTarget)
			}
		}
	}
}

func TestVQUICShapedBurstCapIncludesSameRemoteTail(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	priv := bytes.Repeat([]byte{0x51}, 32)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		StaticPrivate:   priv,
		NetworkID:       107,
		PadSmallPackets: true,
		HighThroughput:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	nowNano := mgr.monoNano(now)
	var secret [32]byte
	secret[0] = 0x88
	cipher, err := dataplanevquic.NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	remote := netip.MustParseAddrPort("127.0.0.1:4433")
	sess := mgr.newSession(foundation.Hash{6}, false, [8]byte{1}, [8]byte{2}, remote, cipher, nil, 1, 0, now)
	defer sess.close()

	sess.mu.Lock()
	sess.cwnd = 4 << 20
	for range 24 {
		lease, ok := pool.AcquireLease(1208)
		if !ok {
			sess.mu.Unlock()
			t.Fatal("AcquireLease failed")
		}
		buf, _ := lease.Bytes(1208)
		buf[0] = dataplanevquic.FrameDatagramLen
		sess.unreliableFrames = append(sess.unreliableFrames, vquicPendingFrame{lease: lease, n: 1208})
		sess.unreliableBytes += 1208
	}
	// Pre-populate dst with 3 trailing packets for the same remote (e.g., fast-retransmit)
	// and trigger a delayed standalone ACK to verify ACK+data never emits a 17th same-remote packet.
	sess.unackedRecvCount = vquicDelayedACKThreshold
	sess.ackPending = true
	sess.largestRecvPN = 10
	sess.hasRecvPN = true
	dst := make([]vquicEgressPacket, 3, vquicBatchSize)
	for i := range 3 {
		dst[i] = vquicEgressPacket{remote: remote, socketGen: sess.socketGen, n: 1250}
	}
	out := mgr.flushSessionTXLocked(sess, nowNano, dst)
	sess.mu.Unlock()

	for i := 3; i < len(out); i++ {
		if out[i].lease != nil {
			out[i].lease.Release()
		}
	}
	if len(out) > vquicShapedMaxBurstPackets {
		t.Fatalf("total same-remote segments = %d (3 tail + %d new), want <= %d", len(out), len(out)-3, vquicShapedMaxBurstPackets)
	}
	if len(out) != vquicShapedMaxBurstPackets {
		t.Fatalf("total same-remote segments = %d (3 tail + %d new), want exact %d", len(out), len(out)-3, vquicShapedMaxBurstPackets)
	}
}

func TestVQUICCubicRecovery50msWAN(t *testing.T) {
	t.Parallel()

	var cubic vquicCubicState
	const (
		mss     = 1250
		minCWND = vquicMinCWND
		maxCWND = vquicHighThroughputMaxCWND
		rtt     = 50 * time.Millisecond
	)
	now := int64(time.Second)

	// RFC 9002 §7.8 / RFC 9438 §5.8: app-limited trickle ACKs must NOT grow CWND
	// in slow start (ssthresh > cwnd).
	trickleCWND := vquicInitialCWND
	for range 64 {
		now += int64(rtt)
		trickleCWND = cubic.onACK(trickleCWND, maxCWND, minCWND, maxCWND, mss, 0, mss, rtt, now)
	}
	if trickleCWND != vquicInitialCWND {
		t.Fatalf("app-limited slow-start trickle inflated CWND from %d to %d", vquicInitialCWND, trickleCWND)
	}

	cwnd := 16 << 20
	cwnd, ssthresh := cubic.onLoss(cwnd, minCWND, mss, now)
	if cwnd < 10<<20 || cwnd > 12<<20 || ssthresh != cwnd {
		t.Fatalf("after 0.7 loss reduction: cwnd=%d ssthresh=%d", cwnd, ssthresh)
	}
	// For W_max = 16 MiB (13,421 segments of 1250 B), RFC 9438 K = cbrt(W_max*(1-beta)/C) ~= 21.6s.
	// Over 450 RTTs (22.5s) on a 50ms WAN, CUBIC must recover past 15 MiB (whereas Reno +1 MSS/RTT recovers < 1 MiB).
	for range 450 {
		now += int64(rtt)
		acked := cwnd
		cwnd = cubic.onACK(cwnd, ssthresh, minCWND, maxCWND, acked, cwnd, mss, rtt, now)
	}
	if cwnd < 15<<20 {
		t.Fatalf("CUBIC failed to recover over 22.5s on 50ms WAN: cwnd=%d MiB", cwnd>>20)
	}
	// Verify RFC 9438 §5.8 app-limited ACKs after a 10s idle pause do not grow CWND.
	cwndBeforeIdle := cwnd
	now += int64(10 * time.Second)
	cwndAfterIdle := cubic.onACK(cwndBeforeIdle, ssthresh, minCWND, maxCWND, mss, 0, mss, rtt, now)
	if cwndAfterIdle != cwndBeforeIdle {
		t.Fatalf("CUBIC app-limited idle shift altered CWND: before=%d after=%d", cwndBeforeIdle, cwndAfterIdle)
	}
}

type recordingBatchConn struct {
	mu      sync.Mutex
	counts  map[netip.AddrPort]int
	notify  chan struct{}
	written atomic.Int64
}

func (c *recordingBatchConn) ReadBatch(*dataplanessu2.Batch) (int, error) { return 0, net.ErrClosed }
func (c *recordingBatchConn) WriteBatchPrefix(b *dataplanessu2.Batch, count int) (int, error) {
	pkts := b.Packets()[:count]
	c.mu.Lock()
	if c.counts == nil {
		c.counts = make(map[netip.AddrPort]int)
	}
	for i := range pkts {
		c.counts[pkts[i].Addr]++
	}
	c.mu.Unlock()
	c.written.Add(int64(count))
	if c.notify != nil {
		select {
		case c.notify <- struct{}{}:
		default:
		}
	}
	return count, nil
}
func (c *recordingBatchConn) KernelDrops() uint64        { return 0 }
func (c *recordingBatchConn) Close() error               { return nil }
func (c *recordingBatchConn) VectorIOEnabled() bool      { return false }
func (c *recordingBatchConn) KernelDropAccounting() bool { return false }
func (c *recordingBatchConn) countFor(addr netip.AddrPort) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.counts[addr]
}

func (c *recordingBatchConn) waitUntil(timeout time.Duration, pred func() bool) bool {
	if pred() {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-c.notify:
			if pred() {
				return true
			}
		case <-timer.C:
			return pred()
		}
	}
}

func TestVQUICEgressLoopPacingWakeupAndPriorityPreempt(t *testing.T) {
	t.Parallel()

	now := time.Now()
	priv := bytes.Repeat([]byte{0x61}, 32)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		StaticPrivate:   priv,
		NetworkID:       107,
		PadSmallPackets: true,
		HighThroughput:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ring := newVQUICEgressRing(64, 64)
	mgr.runtimeState.Store(&vquicRuntimeState{egressRings: []*vquicEgressRing{ring}})
	bc := &recordingBatchConn{notify: make(chan struct{}, 64)}
	ctx, cancel := context.WithCancel(context.Background())
	mgr.wg.Add(1)
	go mgr.egressLoop(ctx, bc, ring)
	defer func() {
		cancel()
		ring.closeAndDrain()
		mgr.wg.Wait()
	}()

	makeSess := func(peerByte byte, port uint16) (*vquicSession, netip.AddrPort) {
		var secret [32]byte
		secret[0] = peerByte
		ciph, cerr := dataplanevquic.NewAESPacketCipher(secret, false)
		if cerr != nil {
			t.Fatal(cerr)
		}
		remote := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
		s := mgr.newSession(foundation.Hash{peerByte}, false, [8]byte{peerByte}, [8]byte{peerByte + 1}, remote, ciph, nil, 1, 0, now)
		return s, remote
	}

	// Session A has WAN RTT=50ms, hasRTT=true, and moderate CWND so WAN pacing
	// genuinely activates and parks sessA into pacedSessions after its initial burst.
	sessA, remoteA := makeSess(0x11, 4441)
	defer sessA.close()
	sessB, remoteB := makeSess(0x22, 4442)
	defer sessB.close()

	enqueueUnreliable := func(s *vquicSession, count int) {
		for range count {
			lease, ok := pool.AcquireLease(1208)
			if !ok {
				t.Fatal("AcquireLease failed")
			}
			buf, _ := lease.Bytes(1208)
			buf[0] = dataplanevquic.FrameDatagramLen
			s.unreliableFrames = append(s.unreliableFrames, vquicPendingFrame{lease: lease, n: 1208})
			s.unreliableBytes += 1208
		}
	}

	sessA.mu.Lock()
	sessA.hasRTT = true
	sessA.srtt = 50 * time.Millisecond
	sessA.cwnd = 128 << 10
	sessA.ssthresh = 128 << 10
	if !sessA.isWANPacingActiveLocked() {
		sessA.mu.Unlock()
		t.Fatal("expected WAN pacing to be active on sessA")
	}
	enqueueUnreliable(sessA, 24)
	sessA.mu.Unlock()
	mgr.scheduleSessionTX(sessA)

	// While Session A is parked in pacedSessions, Session B must flush immediately
	// without waiting for Session A's pacing timer, and Session A must still finish
	// draining via paced-session wakeups without starving.
	sessB.mu.Lock()
	sessB.cwnd = 4 << 20
	enqueueUnreliable(sessB, 6)
	sessB.mu.Unlock()
	mgr.scheduleSessionTX(sessB)

	if !bc.waitUntil(2*time.Second, func() bool {
		return bc.countFor(remoteA) >= 24 && bc.countFor(remoteB) >= 6
	}) {
		t.Fatalf("paced session starved or failed to drain: A=%d (want >=24) B=%d (want >=6)",
			bc.countFor(remoteA), bc.countFor(remoteB))
	}
	sessA.mu.Lock()
	paceAdvanced := sessA.nextPaceNano > 0
	sessA.mu.Unlock()
	if !paceAdvanced {
		t.Fatal("WAN pacing did not advance nextPaceNano on sessA")
	}

	// Phase 2: force sessA to park in pacedSessions (due ~= now + 7ms < 10ms
	// maintenance tick), verify sibling sessB flushes immediately while sessA
	// stays parked, then verify priority frame preempts via paceWakeNow.
	beforeA := bc.countFor(remoteA)
	beforeB := bc.countFor(remoteB)
	sessA.mu.Lock()
	sessA.srtt = 50 * time.Millisecond
	sessA.cwnd = 128 << 10
	sessA.ssthresh = 128 << 10
	burst := sessA.wanBurstAllowanceNanoLocked()
	// Set nextPaceNano so stalled=true and due=nextPaceNano-burst/2 is ~7ms ahead (<10ms).
	sessA.nextPaceNano = mgr.nowNano() + burst + int64(5*time.Millisecond)
	enqueueUnreliable(sessA, 1)
	sessA.mu.Unlock()
	mgr.scheduleSessionTX(sessA)

	// Flush sessB through egressLoop so we know egressLoop processed sessA (parking it)
	// and served sessB without blocking on sessA's pacing interval.
	sessB.mu.Lock()
	enqueueUnreliable(sessB, 2)
	sessB.mu.Unlock()
	mgr.scheduleSessionTX(sessB)
	if !bc.waitUntil(time.Second, func() bool { return bc.countFor(remoteB) >= beforeB+2 }) {
		t.Fatalf("sibling sessB did not flush while sessA was parked")
	}

	// Enqueue a priority frame on parked sessA: paceWakeNow must preempt pacing promptly.
	mgr.enqueuePriorityFrame(sessA, []byte{dataplanevquic.FramePing})
	if !bc.waitUntil(time.Second, func() bool { return bc.countFor(remoteA) > beforeA }) {
		t.Fatalf("priority frame did not preempt parked paced session A (before=%d after=%d)", beforeA, bc.countFor(remoteA))
	}
}
