package router

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/simnet"
)

type recoverableEgressBatchConn struct {
	writes atomic.Uint32
	err    error
}

func (c *recoverableEgressBatchConn) ReadBatch(*dataplanessu2.Batch) (int, error) {
	return 0, net.ErrClosed
}

func (c *recoverableEgressBatchConn) WriteBatchPrefix(_ *dataplanessu2.Batch, count int) (int, error) {
	if c.writes.Add(1) == 1 {
		return 0, c.err
	}
	return count, nil
}

func (c *recoverableEgressBatchConn) KernelDrops() uint64 { return 0 }
func (c *recoverableEgressBatchConn) Close() error        { return nil }

func TestSSU2ManagerUnstartedCloseWaitClearsKeys(t *testing.T) {
	staticPrivate := bytes.Repeat([]byte{1}, 32)
	introKey := bytes.Repeat([]byte{2}, 32)
	manager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2,
		StaticPrivate: staticPrivate,
		IntroKey:      introKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	ownedStatic, ownedIntro := manager.staticPrivate, manager.introKey
	ownedToken := manager.tokenSecret[:]
	if err := manager.Close(); err != nil {
		t.Errorf("close unstarted manager: %v", err)
	}
	if err := manager.Wait(); err != nil {
		t.Errorf("wait for unstarted manager: %v", err)
	}
	for name, secret := range map[string][]byte{
		"static private key": ownedStatic,
		"introduction key":   ownedIntro,
		"token secret":       ownedToken,
	} {
		if !bytes.Equal(secret, make([]byte, len(secret))) {
			t.Errorf("unstarted manager retained %s", name)
		}
	}
	if !bytes.Equal(staticPrivate, bytes.Repeat([]byte{1}, 32)) ||
		!bytes.Equal(introKey, bytes.Repeat([]byte{2}, 32)) {
		t.Error("manager cleanup overwrote caller-owned keys")
	}
}

func TestSSU2I2NPFragmentsStartAtJavaMinimumMTU(t *testing.T) {
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 1, Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
		Payload: make([]byte, 2_000),
	}
	var frame [dataplanessu2.MaxIPv4PacketLen]byte
	fragments, finalFragments := 0, 0
	err := forEachSSU2I2NPFragment(frame[:], message, ssu2MinimumIPv4PacketSize, func(fragment []byte, last bool) error {
		fragments++
		if last {
			finalFragments++
		}
		packetSize := dataplanessu2.ShortHeaderLen + len(fragment) + dataplanessu2.PacketTagLen
		if packetSize > ssu2MinimumIPv4PacketSize {
			t.Fatalf("fragment packet size = %d, max %d", packetSize, ssu2MinimumIPv4PacketSize)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if fragments < 2 {
		t.Fatalf("fragment count = %d, want at least 2", fragments)
	}
	if finalFragments != 1 {
		t.Fatalf("final fragment markers = %d, want 1", finalFragments)
	}
	ipv6 := &ssu2TransportSession{remote: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::1]:1234"))}
	if size := ssu2SessionPacketSize(ipv6); size != ssu2MinimumIPv6PacketSize {
		t.Fatalf("IPv6 packet size = %d, want %d", size, ssu2MinimumIPv6PacketSize)
	}
}
func TestSSU2ImmediateACKPolicyUsesRemainingWindow(t *testing.T) {
	session := &ssu2TransportSession{sendWindowBytes: 3 * ssu2MinimumNetworkMTU}
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
	session.sendWindowRemaining = session.sendWindowBytes / 3
	if session.shouldRequestImmediateACKLocked() {
		t.Fatal("window boundary requested an immediate ACK")
	}
	session.sendWindowRemaining--
	if !session.shouldRequestImmediateACKLocked() {
		t.Fatal("congested window did not request an immediate ACK")
	}
}

func TestSSU2AcknowledgementGrowsWindowAndProbesMTU(t *testing.T) {
	session := new(ssu2TransportSession)
	session.initReliability(ssu2MaximumNetworkMTU)
	sentAt := time.Unix(1, 0)
	session.sendMu.Lock()
	slotIdx := session.retainPayload([]byte("tracked packet"), sentAt)
	session.sentSlots[slotIdx].windowBytes = ssu2MinimumNetworkMTU
	session.sentSlots[slotIdx].packetSize = ssu2MinimumNetworkMTU
	session.recordSentPacketNumberLocked(slotIdx, 1)
	session.sendWindowRemaining -= int(session.sentSlots[slotIdx].windowBytes)
	session.packetsTransmitted.Store(1)
	session.sendMu.Unlock()

	session.acknowledge([]dataplanessu2.ACKRange{{Start: 1, End: 1}}, sentAt.Add(100*time.Millisecond))
	session.sendMu.Lock()
	windowBytes, windowRemaining, rto, sentLen := session.sendWindowBytes, session.sendWindowRemaining, session.rto, session.sentCountLocked()
	session.sendMu.Unlock()
	if windowBytes != 4*ssu2MinimumNetworkMTU || windowRemaining != windowBytes {
		t.Fatalf("ACK window = %d/%d", windowRemaining, windowBytes)
	}
	if mtu := session.mtu.Load(); mtu != ssu2MinimumNetworkMTU+ssu2MTUStep {
		t.Fatalf("ACK MTU = %d, want %d", mtu, ssu2MinimumNetworkMTU+ssu2MTUStep)
	}
	if rto != ssu2RetransmitInterval {
		t.Fatalf("ACK RTO = %s, want %s", rto, ssu2RetransmitInterval)
	}
	if sentLen != 0 {
		t.Fatalf("ACK retained %d packets", sentLen)
	}
}

func TestSSU2AcknowledgementAccountsRetransmissionAliasesOnce(t *testing.T) {
	session := new(ssu2TransportSession)
	session.initReliability(ssu2MaximumNetworkMTU)
	session.sendMu.Lock()
	slotIdx := session.retainPayload([]byte("retransmitted packet"), time.Unix(1, 0))
	session.sentSlots[slotIdx].windowBytes = ssu2MinimumNetworkMTU
	session.sentSlots[slotIdx].packetSize = ssu2MinimumNetworkMTU
	session.sentSlots[slotIdx].attempts = 1
	session.recordSentPacketNumberLocked(slotIdx, 1)
	session.recordSentPacketNumberLocked(slotIdx, 2)
	session.sendWindowRemaining = 0
	session.sendMu.Unlock()

	session.acknowledge([]dataplanessu2.ACKRange{{Start: 1, End: 2}}, time.Unix(2, 0))
	session.sendMu.Lock()
	windowRemaining, sentLen, inUse := session.sendWindowRemaining, session.sentCountLocked(), session.isSentSlotInUseLocked(slotIdx)
	session.sendMu.Unlock()
	if windowRemaining != ssu2MinimumNetworkMTU {
		t.Fatalf("aliased ACK restored %d bytes, want %d", windowRemaining, ssu2MinimumNetworkMTU)
	}
	if sentLen != 0 || inUse {
		t.Fatalf("aliased ACK retained count=%d inUse=%t", sentLen, inUse)
	}
}

func TestSSU2RetransmissionContractsWindowAndMTU(t *testing.T) {
	t.Run("first_timeout_halves_and_conserves_inflight", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		initialMTU := ssu2MinimumNetworkMTU + ssu2MTUStep
		session.mtu.Store(int32(initialMTU))
		sent := &ssu2SentSlot{packetSize: uint16(initialMTU)}

		// 8*minMTU window with 5*minMTU in flight (remaining = 3*minMTU).
		// First RTO halves cwnd to 4*minMTU and preserves exact signed
		// remaining = cwnd - inFlight = -1*minMTU (no over-admission).
		session.sendMu.Lock()
		session.sendWindowBytes = 8 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = 3 * ssu2MinimumNetworkMTU
		session.packetsTransmitted.Store(10)
		t1 := time.Unix(1, 0)
		session.noteCongestionLocked(t1, sent)
		windowBytes, windowRemaining, ssthresh, rto, consec := session.sendWindowBytes, session.sendWindowRemaining, session.slowStartThreshold, session.rto, session.consecutiveRTOs
		session.sendMu.Unlock()
		if windowBytes != 4*ssu2MinimumNetworkMTU || ssthresh != 4*ssu2MinimumNetworkMTU || windowRemaining != -ssu2MinimumNetworkMTU {
			t.Fatalf("first timeout window = %d/%d ssthresh=%d, want %d/%d", windowRemaining, windowBytes, ssthresh, -ssu2MinimumNetworkMTU, 4*ssu2MinimumNetworkMTU)
		}
		if rto != 2*ssu2RetransmitInterval || consec != 1 {
			t.Fatalf("first timeout rto=%s consec=%d, want %s/1", rto, consec, 2*ssu2RetransmitInterval)
		}
		if mtu := session.mtu.Load(); mtu != ssu2MinimumNetworkMTU {
			t.Fatalf("congested MTU = %d, want %d", mtu, ssu2MinimumNetworkMTU)
		}

		// While remaining < 0 (inFlight > cwnd), no new congestion-controlled
		// packet may be admitted.
		manager, liveSession := newSSU2SendTestHarness(t)
		liveSession.sendMu.Lock()
		liveSession.sendWindowBytes = 8 * ssu2MinimumNetworkMTU
		liveSession.sendWindowRemaining = 3 * ssu2MinimumNetworkMTU // 5*minMTU in flight
		liveSession.noteCongestionLocked(t1, sent)
		liveSession.sendMu.Unlock()
		if err := manager.sendSessionDataContext(t.Context(), liveSession, bytes.Repeat([]byte{'x'}, 100), ssu2SessionDataOptions{
			reliable:             true,
			congestionControlled: true,
			nonBlocking:          true,
		}); !errors.Is(err, ErrSSU2SendStalled) {
			t.Fatalf("send while over cwnd after RTO = %v, want %v", err, ErrSSU2SendStalled)
		}

		// Cooldown suppression: another RTO before s.rto elapses must not
		// contract cwnd, double rto, or advance consecutiveRTOs again.
		session.sendMu.Lock()
		session.noteCongestionLocked(t1.Add(time.Second), sent)
		coolWin, coolRTO, coolConsec := session.sendWindowBytes, session.rto, session.consecutiveRTOs
		session.sendMu.Unlock()
		if coolWin != 4*ssu2MinimumNetworkMTU || coolRTO != 2*ssu2RetransmitInterval || coolConsec != 1 {
			t.Fatalf("cooldown did not suppress RTO: win=%d rto=%s consec=%d", coolWin, coolRTO, coolConsec)
		}

		// Persistent congestion: a second consecutive RTO with zero intervening
		// ACKs collapses cwnd to 2*MTU even when ssthresh (4*minMTU) is strictly higher.
		session.sendMu.Lock()
		session.sendWindowBytes = 8 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = 5 * ssu2MinimumNetworkMTU // 3*minMTU in flight
		session.noteCongestionLocked(t1.Add(rto), sent)
		pWin, pRem, pSS, pRTO, pConsec := session.sendWindowBytes, session.sendWindowRemaining, session.slowStartThreshold, session.rto, session.consecutiveRTOs
		session.sendMu.Unlock()
		if pSS != 4*ssu2MinimumNetworkMTU {
			t.Fatalf("persistent ssthresh = %d, want %d", pSS, 4*ssu2MinimumNetworkMTU)
		}
		if pWin != 2*ssu2MinimumNetworkMTU || pRem != -ssu2MinimumNetworkMTU {
			t.Fatalf("persistent window = %d/%d, want %d/%d", pRem, pWin, -ssu2MinimumNetworkMTU, 2*ssu2MinimumNetworkMTU)
		}
		if pRTO != 4*ssu2RetransmitInterval || pConsec != 2 {
			t.Fatalf("persistent rto=%s consec=%d, want %s/2", pRTO, pConsec, 4*ssu2RetransmitInterval)
		}
	})

	t.Run("single_timeout_floors_at_three_mtu_using_post_contraction_mtu", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		initialMTU := ssu2MinimumNetworkMTU + ssu2MTUStep
		session.mtu.Store(int32(initialMTU))
		sent := &ssu2SentSlot{packetSize: uint16(initialMTU)}

		// Starting at 4*minMTU (5120) with mtu=1344, adjustMTULocked must drop
		// mtu to 1280 BEFORE computing the 3*mtu floor (3840, not 3*1344=4032).
		session.sendMu.Lock()
		session.sendWindowBytes = 4 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = session.sendWindowBytes - 1100
		session.noteCongestionLocked(time.Unix(1, 0), sent)
		win, rem, ssthresh := session.sendWindowBytes, session.sendWindowRemaining, session.slowStartThreshold
		session.sendMu.Unlock()
		if win != 3*ssu2MinimumNetworkMTU || ssthresh != 3*ssu2MinimumNetworkMTU || rem != 3*ssu2MinimumNetworkMTU-1100 {
			t.Fatalf("single-timeout floor = %d/%d ssthresh=%d, want %d/%d",
				rem, win, ssthresh, 3*ssu2MinimumNetworkMTU-1100, 3*ssu2MinimumNetworkMTU)
		}
		if mtu := session.mtu.Load(); mtu != ssu2MinimumNetworkMTU {
			t.Fatalf("MTU after contraction = %d, want %d", mtu, ssu2MinimumNetworkMTU)
		}

		// Monotonic non-increasing cwnd: when cwnd is already at 2*minMTU
		// after persistent congestion and mtu probes up without stepping back
		// down on a small packet, congestion must never expand cwnd above prevWindow.
		session.mtu.Store(int32(initialMTU))
		session.sendMu.Lock()
		session.sendWindowBytes = 2 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = session.sendWindowBytes - 1100
		session.lastCongestionNano = 0
		session.consecutiveRTOs = 1
		session.noteCongestionLocked(time.Unix(5, 0), &ssu2SentSlot{packetSize: 200})
		monoWin, monoRem := session.sendWindowBytes, session.sendWindowRemaining
		session.sendMu.Unlock()
		if monoWin != 2*ssu2MinimumNetworkMTU || monoRem != 2*ssu2MinimumNetworkMTU-1100 {
			t.Fatalf("monotonic cwnd violated: %d/%d, want %d/%d",
				monoRem, monoWin, 2*ssu2MinimumNetworkMTU-1100, 2*ssu2MinimumNetworkMTU)
		}
	})

	t.Run("fast_retransmit_halves_without_inflation_and_does_not_count_as_rto", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		t1 := time.Unix(10, 0)

		// Fast retransmit halves cwnd cleanly without +3*MTU permanent inflation
		// and leaves consecutiveRTOs == 0.
		session.sendMu.Lock()
		session.sendWindowBytes = 8 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = 6 * ssu2MinimumNetworkMTU // 2*minMTU in flight
		session.noteCongestionLocked(t1, &ssu2SentSlot{packetSize: ssu2MinimumNetworkMTU, flags: ssu2SentFlagFast})
		fastWin, fastRem, fastSS, fastConsec := session.sendWindowBytes, session.sendWindowRemaining, session.slowStartThreshold, session.consecutiveRTOs
		session.sendMu.Unlock()
		if fastWin != 4*ssu2MinimumNetworkMTU || fastSS != 4*ssu2MinimumNetworkMTU || fastRem != 2*ssu2MinimumNetworkMTU || fastConsec != 0 {
			t.Fatalf("fast retransmit = %d/%d ssthresh=%d consec=%d, want %d/%d consec=0",
				fastRem, fastWin, fastSS, fastConsec, 2*ssu2MinimumNetworkMTU, 4*ssu2MinimumNetworkMTU)
		}

		// A later first RTO on that fast-retransmitted slot (attempts == 1) must
		// halve cwnd rather than falsely triggering persistent congestion.
		session.sendMu.Lock()
		session.sendWindowBytes = 8 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = 6 * ssu2MinimumNetworkMTU
		session.noteCongestionLocked(t1.Add(2*time.Second), &ssu2SentSlot{packetSize: ssu2MinimumNetworkMTU, attempts: 1})
		rtoWin, rtoConsec := session.sendWindowBytes, session.consecutiveRTOs
		session.sendMu.Unlock()
		if rtoWin != 4*ssu2MinimumNetworkMTU || rtoConsec != 1 {
			t.Fatalf("first RTO after fast retransmit = win=%d consec=%d, want %d/1", rtoWin, rtoConsec, 4*ssu2MinimumNetworkMTU)
		}
	})

	t.Run("dedicated_fast_aligns_8mtu_floor_and_is_monotonic_across_fast_to_rto", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliabilityProfile(ssu2MaximumNetworkMTU, true)
		defer session.ReleaseSensitive()
		t1 := time.Unix(15, 0)

		// Fast retransmit on dedicatedFast applies 0.7 backoff floored at 8*MTU
		// and conserves exact signed in-flight bytes.
		session.sendMu.Lock()
		session.sendWindowBytes = 10 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = 0 // 10*minMTU in flight
		session.noteCongestionLocked(t1, &ssu2SentSlot{packetSize: ssu2MinimumNetworkMTU, flags: ssu2SentFlagFast})
		fastWin, fastRem, fastSS := session.sendWindowBytes, session.sendWindowRemaining, session.slowStartThreshold
		session.sendMu.Unlock()
		if fastWin != 8*ssu2MinimumNetworkMTU || fastSS != 8*ssu2MinimumNetworkMTU || fastRem != -2*ssu2MinimumNetworkMTU {
			t.Fatalf("dedicatedFast fast-retx = %d/%d ssthresh=%d, want %d/%d",
				fastRem, fastWin, fastSS, -2*ssu2MinimumNetworkMTU, 8*ssu2MinimumNetworkMTU)
		}

		// Subsequent RTO must not expand cwnd or inject credit above 8*MTU.
		session.sendMu.Lock()
		session.noteCongestionLocked(t1.Add(time.Second), &ssu2SentSlot{packetSize: ssu2MinimumNetworkMTU})
		rtoWin, rtoRem, rtoVal := session.sendWindowBytes, session.sendWindowRemaining, session.rto
		session.sendMu.Unlock()
		if rtoWin != 8*ssu2MinimumNetworkMTU || rtoRem != -2*ssu2MinimumNetworkMTU {
			t.Fatalf("dedicatedFast RTO after fast-retx = %d/%d, want %d/%d",
				rtoRem, rtoWin, -2*ssu2MinimumNetworkMTU, 8*ssu2MinimumNetworkMTU)
		}
		if rtoVal != 800*time.Millisecond {
			t.Fatalf("dedicatedFast RTO = %s, want 800ms", rtoVal)
		}
	})

	t.Run("ack_resets_consecutive_rtos_gates_recovery_growth_and_caps_max_window_delta", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		t0 := time.Unix(20, 0)
		tLoss := t0.Add(time.Second)

		// Pre-loss packet (firstSentAtNano <= lastCongestionNano) must drain
		// in-flight bytes and reset consecutiveRTOs without growing cwnd, even
		// when cwnd < ssthresh (e.g., after persistent collapse to 2*MTU).
		session.sendMu.Lock()
		session.sendWindowBytes = 2 * ssu2MinimumNetworkMTU
		session.slowStartThreshold = 3 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = -ssu2MinimumNetworkMTU // 3*minMTU in flight
		session.lastCongestionNano = ssu2MonoNano(tLoss)
		session.consecutiveRTOs = 2
		preIdx := session.retainPayload([]byte("pre-loss-packet"), t0)
		session.sentSlots[preIdx].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[preIdx].packetSize = ssu2MinimumNetworkMTU
		session.recordSentPacketNumberLocked(preIdx, 1)
		postIdx := session.retainPayload([]byte("post-loss-packet"), tLoss.Add(10*time.Millisecond))
		session.sentSlots[postIdx].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[postIdx].packetSize = ssu2MinimumNetworkMTU
		session.recordSentPacketNumberLocked(postIdx, 2)
		session.sendMu.Unlock()

		session.acknowledge([]dataplanessu2.ACKRange{{Start: 1, End: 1}}, tLoss.Add(20*time.Millisecond))
		session.sendMu.Lock()
		preConsec, preWin, preRem := session.consecutiveRTOs, session.sendWindowBytes, session.sendWindowRemaining
		session.sendMu.Unlock()
		if preConsec != 0 {
			t.Fatalf("consecutiveRTOs after pre-loss ACK = %d, want 0", preConsec)
		}
		if preWin != 2*ssu2MinimumNetworkMTU || preRem != 0 {
			t.Fatalf("pre-loss ACK grew cwnd during recovery: %d/%d, want 0/%d", preRem, preWin, 2*ssu2MinimumNetworkMTU)
		}

		// Post-recovery clean ACK (firstSentAtNano > lastCongestionNano) with
		// cwnd (2*MTU) < ssthresh (3*MTU) takes one slow-start step back to 3*MTU.
		session.acknowledge([]dataplanessu2.ACKRange{{Start: 2, End: 2}}, tLoss.Add(30*time.Millisecond))
		session.sendMu.Lock()
		postWin, postRem := session.sendWindowBytes, session.sendWindowRemaining
		session.sendMu.Unlock()
		if postWin != 3*ssu2MinimumNetworkMTU || postRem != 2*ssu2MinimumNetworkMTU {
			t.Fatalf("post-recovery slow start = %d/%d, want %d/%d", postRem, postWin, 2*ssu2MinimumNetworkMTU, 3*ssu2MinimumNetworkMTU)
		}

		// At cwnd == ssthresh, RFC 9002 section 7.3.3 requires congestion
		// avoidance (not slow start).
		session.sendMu.Lock()
		session.creditAckedWindowLocked(&ssu2SentSlot{
			windowBytes:     ssu2MinimumNetworkMTU,
			packetSize:      ssu2MinimumNetworkMTU,
			firstSentAtNano: ssu2MonoNano(tLoss.Add(40 * time.Millisecond)),
		})
		caWin := session.sendWindowBytes
		session.sendMu.Unlock()
		if caWin != 3*ssu2MinimumNetworkMTU {
			t.Fatalf("cwnd at cwnd==ssthresh grew in slow start: got %d, want %d", caWin, 3*ssu2MinimumNetworkMTU)
		}

		// Capping at maxSendWindow() must credit only the actual window delta,
		// not phantom bytes beyond maxSendWindow().
		session.sendMu.Lock()
		maxWin := session.maxSendWindow()
		session.sendWindowBytes = maxWin - 400
		session.slowStartThreshold = maxWin
		session.sendWindowRemaining = session.sendWindowBytes - 2000
		session.creditAckedWindowLocked(&ssu2SentSlot{
			windowBytes:     1000,
			packetSize:      1000,
			firstSentAtNano: ssu2MonoNano(tLoss.Add(50 * time.Millisecond)),
		})
		gotCapWin, gotCapRem := session.sendWindowBytes, session.sendWindowRemaining
		session.sendMu.Unlock()
		wantRem := maxWin - 1000
		if gotCapWin != maxWin || gotCapRem != wantRem {
			t.Fatalf("max-window cap = %d/%d, want %d/%d", gotCapRem, gotCapWin, wantRem, maxWin)
		}
	})
}

func TestSSU2SessionConfirmedFragmentsUseJavaAdvertisedMTU(t *testing.T) {
	routerInfo := bytes.Repeat([]byte{0x5a}, 1_400)
	routerInfo[0], routerInfo[1] = 0, 1
	payload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockRouterInfo, routerInfo)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		remote     *net.UDPAddr
		networkMTU int
		maxPacket  int
	}{
		{name: "IPv4 default", remote: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1234")), maxPacket: ssu2MaximumNetworkMTU - 20 - 8},
		{name: "IPv6 default", remote: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::1]:1234")), maxPacket: ssu2MaximumNetworkMTU - 40 - 8},
		{name: "IPv4 advertised", remote: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1234")), networkMTU: 1360, maxPacket: 1360 - 20 - 8},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			initiator, staticPrivate := newSSU2ConfirmedInitiator(t)
			pending := &ssu2OutboundPending{
				initiator: initiator,
				remote:    test.remote,
				address:   ssu2PeerAddress{mtu: test.networkMTU},
			}
			pending.parseMu.Lock()
			packets, buildErr := buildSSU2SessionConfirmedFragments(pending, staticPrivate, payload)
			pending.parseMu.Unlock()
			if buildErr != nil {
				t.Fatal(buildErr)
			}
			if len(packets) < 2 {
				t.Fatalf("fragment count = %d, want at least 2", len(packets))
			}
			for index, packet := range packets {
				if len(packet) > test.maxPacket {
					t.Fatalf("fragment %d size = %d, max %d", index, len(packet), test.maxPacket)
				}
			}
		})
	}
}

func newSSU2ConfirmedInitiator(t *testing.T) (*dataplanessu2.Initiator, []byte) {
	t.Helper()
	curve := ecdh.X25519()
	remoteStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	localStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intro := bytes.Repeat([]byte{0x33}, 32)
	initiator, err := dataplanessu2.NewInitiator(remoteStatic.PublicKey().Bytes(), intro, 11, 12, 2)
	if err != nil {
		t.Fatal(err)
	}
	requestPayload, err := ssu2DateTimePayload(time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	request, err := initiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), requestPayload, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	responder, _, _, err := dataplanessu2.ParseSessionRequest(append([]byte(nil), request...), remoteStatic.Bytes(), intro, 2)
	if err != nil {
		t.Fatal(err)
	}
	createdPayload, err := ssu2DateTimePayload(time.Unix(2, 0))
	if err != nil {
		t.Fatal(err)
	}
	created, err := responder.BuildSessionCreated(make([]byte, dataplanessu2.MaxIPv4PacketLen), createdPayload, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = initiator.ParseSessionCreated(append([]byte(nil), created...)); err != nil {
		t.Fatal(err)
	}
	return initiator, localStatic.Bytes()
}

func TestSSU2RouterInfoStorePreservesSignedWireBytes(t *testing.T) {
	local, _, _ := newSSU2TestLocal(t, "127.0.0.1:23456")
	now := time.UnixMilli(int64(local.Snapshot().Published))
	first, err := ssu2RouterInfoStore(local.Snapshot(), now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ssu2RouterInfoStore(local.Snapshot(), now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Payload, second.Payload) {
		t.Fatal("RouterInfo gzip payload is not deterministic")
	}
	store, err := foundation.I2NPParseDatabaseStore(first.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(store.Data) < 2 || store.Data[0] != 0x1f || store.Data[1] != 0x8b {
		t.Fatalf("RouterInfo store is not gzip: %x", store.Data[:min(2, len(store.Data))])
	}
	raw, err := inflateSSU2RouterInfo(store.Data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, local.Snapshot().Bytes()) {
		t.Fatal("RouterInfo store changed the signed advertisement")
	}
}

// +checklocksignore
func TestSSU2RelayRouterInfoStoreCacheReusesAndRefreshesLocalSnapshot(t *testing.T) {
	local, static, intro := newSSU2TestLocal(t, "127.0.0.1:23456")
	now := time.UnixMilli(1_700_000_000_000)
	manager, _ := newSSU2ConfiguredManager(t, nil)

	info := local.Snapshot()
	if _, err := manager.cachedSSU2RouterInfoStore(info, now); err != nil {
		t.Fatalf("prepare initial RouterInfo store: %v", err)
	}
	sentinel := []byte{0xde, 0xad, 0xbe, 0xef}
	manager.routerInfoStores[local.Hash()] = ssu2RouterInfoStoreSnapshot{
		raw:        append([]byte(nil), info.Bytes()...),
		compressed: sentinel,
		hash:       local.Hash(),
	}
	reused, err := manager.cachedSSU2RouterInfoStore(info, now)
	if err != nil {
		t.Fatalf("reuse prepared RouterInfo store: %v", err)
	}
	reusedStore, err := foundation.I2NPParseDatabaseStore(reused.Payload)
	if err != nil || !bytes.Equal(reusedStore.Data, sentinel) {
		t.Fatalf("relay store recompressed cached RouterInfo: %x, %v", reusedStore.Data, err)
	}

	private, err := ecdh.X25519().NewPrivateKey(static)
	if err != nil {
		t.Fatal(err)
	}
	if err = local.ReplaceAddresses([]transportTestAddress{{
		Transport: "SSU",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: foundation.EncodeI2PBase64(intro)},
			{Key: "port", Value: "23457"},
			{Key: "s", Value: foundation.EncodeI2PBase64(private.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}); err != nil {
		t.Fatalf("replace local RouterInfo: %v", err)
	}
	if err = local.Publish(context.Background()); err != nil {
		t.Fatalf("publish changed local RouterInfo: %v", err)
	}
	refreshed, err := manager.cachedSSU2RouterInfoStore(local.Snapshot(), now)
	if err != nil {
		t.Fatalf("refresh RouterInfo store: %v", err)
	}
	refreshedStore, err := foundation.I2NPParseDatabaseStore(refreshed.Payload)
	if err != nil || len(refreshedStore.Data) < 2 || refreshedStore.Data[0] != 0x1f || refreshedStore.Data[1] != 0x8b {
		t.Fatalf("refreshed RouterInfo store = %x, %v", refreshedStore.Data, err)
	}
	if bytes.Equal(manager.routerInfoStores[local.Hash()].raw, info.Bytes()) {
		t.Fatal("RouterInfo cache was not refreshed after local publication")
	}
}

// +checklocksignore
func TestSSU2RelayRouterInfoStoreCacheIsBounded(t *testing.T) {
	local, _, _ := newSSU2TestLocal(t, "127.0.0.1:23456")
	now := time.UnixMilli(1_700_000_000_000)
	manager, _ := newSSU2ConfiguredManager(t, nil)
	limit := manager.maxSessions
	if limit <= 0 {
		t.Fatalf("maxSessions = %d", limit)
	}
	for index := range limit {
		var hash foundation.Hash
		binary.BigEndian.PutUint32(hash[:4], uint32(index)+1)
		manager.routerInfoStores[hash] = ssu2RouterInfoStoreSnapshot{
			raw:        []byte{1},
			compressed: []byte{1},
			hash:       hash,
		}
	}
	if _, err := manager.cachedSSU2RouterInfoStore(local.Snapshot(), now); err != nil {
		t.Fatalf("prepare RouterInfo store: %v", err)
	}
	if got := len(manager.routerInfoStores); got > limit {
		t.Fatalf("RouterInfo store cache holds %d entries, limit %d", got, limit)
	}
	if _, ok := manager.routerInfoStores[local.Hash()]; !ok {
		t.Fatal("RouterInfo store cache dropped the entry it just prepared")
	}
	if _, err := manager.cachedSSU2RouterInfoStore(local.Snapshot(), now.Add(time.Second)); err != nil {
		t.Fatalf("reuse RouterInfo store: %v", err)
	}
	if got := len(manager.routerInfoStores); got > limit {
		t.Fatalf("RouterInfo store cache holds %d entries after reuse, limit %d", got, limit)
	}
}

func TestSSU2DispatchI2NPUsesClockAndRejectsExpired(t *testing.T) {
	now := time.UnixMilli(1_700_000_000_000)
	var deliveredAt uint64
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.mu.Lock()
	manager.ctx = context.Background()
	manager.bindings = TransportBindings{
		Clock: transportTestClock{now: now},
		HandleI2NPContext: func(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage, nowMillis uint64, _ bool) error {
			deliveredAt = nowMillis
			return nil
		},
	}
	manager.mu.Unlock()
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 1, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: make([]byte, 12),
	}
	if err := manager.dispatchI2NP(foundation.Hash{1}, message); err != nil {
		t.Fatalf("dispatch current I2NP: %v", err)
	}
	if deliveredAt != uint64(now.UnixMilli()) {
		t.Fatalf("dispatch now = %d, want %d", deliveredAt, now.UnixMilli())
	}

	service := NewService(Sinks{})
	manager, _ = newSSU2ConfiguredManager(t, nil)
	manager.mu.Lock()
	manager.ctx = context.Background()
	manager.bindings = TransportBindings{
		Clock: transportTestClock{now: now},
		HandleI2NPContext: func(_ context.Context, _ foundation.Hash, message foundation.I2NPMessage, nowMillis uint64, floodfill bool) error {
			return service.HandleI2NP(message, nowMillis, floodfill)
		},
	}
	manager.mu.Unlock()
	message.Header.ID++
	message.Header.Expiration = uint64(now.Add(-time.Duration(i2npMessageClockSkewMillis+1) * time.Millisecond).UnixMilli())
	if err := manager.dispatchI2NP(foundation.Hash{1}, message); err != ErrExpired {
		t.Fatalf("expired SSU2 I2NP error = %v, want %v", err, ErrExpired)
	}
}

type dropOnceSSU2Conn struct {
	*simnet.UDPConn
	drop atomic.Int32
}

func (c *dropOnceSSU2Conn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if c.drop.Load() > 0 && c.drop.Add(-1) >= 0 {
		return len(b), nil
	}
	return c.UDPConn.WriteToUDPAddrPort(b, addr)
}

func TestSSU2ManagerAuthenticatesAndRoutesI2NP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceRawConn := newSSU2SimConn(t, net_, "alice")
		aliceConn := &dropOnceSSU2Conn{UDPConn: aliceRawConn}
		bobConn := newSSU2SimConn(t, net_, "bob")
		ctx := t.Context()

		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
			t.Fatalf("admit Bob RouterInfo: %v", err)
		}

		aliceManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: aliceDB, StaticPrivate: aliceStatic, IntroKey: aliceIntro})
		if err != nil {
			t.Fatal(err)
		}
		bobManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: bobDB, StaticPrivate: bobStatic, IntroKey: bobIntro})
		if err != nil {
			t.Fatal(err)
		}
		received := make(chan foundation.I2NPMessage, 4)
		var deliveredAt atomic.Uint64
		if err = bobManager.Start(ctx, TransportBindings{
			SSU2:      bobConn,
			LocalInfo: bob,
			Clock:     WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, message foundation.I2NPMessage, nowMillis uint64, _ bool) error {
				deliveredAt.Store(nowMillis)
				received <- foundation.I2NPMessage{
					Header:  message.Header,
					Payload: append([]byte(nil), message.Payload...),
				}
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err = aliceManager.Start(ctx, TransportBindings{
			SSU2:      aliceConn,
			LocalInfo: alice,
			Clock:     WallClock{},
			HandleI2NPContext: func(context.Context, foundation.Hash, foundation.I2NPMessage, uint64, bool) error {
				return nil
			},
		}); err != nil {
			_ = bobManager.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		expires := uint64(time.Now().Add(time.Minute).UnixMilli())
		message := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 9, Expiration: expires},
			Payload: make([]byte, 12),
		}
		if err = aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatalf("authenticate SSU2 session: %v", err)
		}
		if err = aliceManager.Send(ctx, bob.Hash(), message); err != nil {
			t.Fatalf("Send over native SSU2: %v", err)
		}
		got := <-received
		expiration, ok := foundation.I2NPEncodeTransportExpiration(message.Header.Expiration)
		if !ok {
			t.Fatal("test expiration is not encodable")
		}
		if got.Header.Type != message.Header.Type || got.Header.ID != message.Header.ID || got.Header.Expiration != foundation.I2NPDecodeTransportExpiration(expiration) {
			t.Fatalf("received I2NP header = %#v, want %#v", got.Header, message.Header)
		}
		if deliveredAt.Load() == 0 {
			t.Fatal("SSU2 delivery used a zero current time")
		}
		if _, ok := bobDB.RouterInfo(alice.Hash()); !ok {
			t.Fatal("authenticated Alice RouterInfo was not admitted")
		}
		net_.Advance(50 * time.Millisecond)

		largePayload := make([]byte, 4096)
		for index := range largePayload {
			largePayload[index] = byte(index)
		}
		large := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 10, Expiration: expires},
			Payload: largePayload,
		}
		if err = aliceManager.Send(ctx, bob.Hash(), large); err != nil {
			t.Fatalf("Send fragmented native SSU2 message: %v", err)
		}
		got = <-received
		if got.Header.Type != large.Header.Type || got.Header.ID != large.Header.ID || !bytes.Equal(got.Payload, large.Payload) {
			t.Fatalf("received fragmented I2NP = %#v, payload length %d", got.Header, len(got.Payload))
		}
		net_.Advance(50 * time.Millisecond)

		retransmitted := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 11, Expiration: expires},
			Payload: []byte("reliable SSU2 retransmission"),
		}
		aliceConn.drop.Store(1)
		if err = aliceManager.Send(ctx, bob.Hash(), retransmitted); err != nil {
			t.Fatalf("Send retransmitted native SSU2 message: %v", err)
		}
		net_.Advance(ssu2RetransmitInterval + 100*time.Millisecond)
		got = <-received
		if got.Header.ID != retransmitted.Header.ID || !bytes.Equal(got.Payload, retransmitted.Payload) {
			t.Fatalf("received retransmitted I2NP = %#v, %x", got.Header, got.Payload)
		}
		net_.Advance(50 * time.Millisecond)
		if !aliceManager.Status().Running || !bobManager.Status().Running {
			t.Fatal("native SSU2 managers stopped during a live session")
		}
	})
}

func TestSSU2ManagerStagesEarlyPacketsBeforeSessionConfirmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		ctx := t.Context()

		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		bobDB := newTransportTestPeers()
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
			t.Fatalf("admit Alice RouterInfo: %v", err)
		}

		bobManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: bobDB, StaticPrivate: bobStatic, IntroKey: bobIntro})
		if err != nil {
			t.Fatal(err)
		}
		received := make(chan foundation.I2NPMessage, 1)
		if err = bobManager.Start(ctx, TransportBindings{
			SSU2:      bobConn,
			LocalInfo: bob,
			Clock:     WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, message foundation.I2NPMessage, _ uint64, _ bool) error {
				received <- foundation.I2NPMessage{
					Header:  message.Header,
					Payload: append([]byte(nil), message.Payload...),
				}
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			closeSSU2LiveManager(t, bobManager)
		})

		bobPriv, err := ecdh.X25519().NewPrivateKey(bobStatic)
		if err != nil {
			t.Fatal(err)
		}
		bobPub := bobPriv.PublicKey().Bytes()

		initiator, err := dataplanessu2.NewInitiator(bobPub, bobIntro, 100, 200, 2)
		if err != nil {
			t.Fatal(err)
		}
		var dateTime [4]byte
		binary.BigEndian.PutUint32(dateTime[:], uint32(time.Now().Unix()))
		requestPayload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockDateTime, dateTime[:])
		if err != nil {
			t.Fatal(err)
		}
		requestPayload, err = dataplanessu2.MarshalBlock(requestPayload, dataplanessu2.BlockPadding, nil)
		if err != nil {
			t.Fatal(err)
		}
		bobManager.mu.Lock()
		token, err := bobManager.newTokenLocked(aliceConn.LocalAddr(), 100, 200)
		bobManager.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		requestPacket, err := initiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), requestPayload, 1, token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = aliceConn.WriteTo(requestPacket, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		createdBuf := make([]byte, dataplanessu2.MaxIPv4PacketLen)
		n, _, err := aliceConn.ReadFrom(createdBuf)
		if err != nil {
			t.Fatalf("read SessionCreated: %v", err)
		}
		if _, _, err = initiator.ParseSessionCreated(createdBuf[:n]); err != nil {
			t.Fatalf("parse SessionCreated: %v", err)
		}

		aliceRouterInfoBytes := alice.Snapshot().Bytes()
		confirmedPayload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockRouterInfo, append([]byte{0, 1}, aliceRouterInfoBytes...))
		if err != nil {
			t.Fatal(err)
		}
		confirmedPacket, err := initiator.BuildSessionConfirmed(make([]byte, dataplanessu2.MaxIPv4PacketLen), aliceStatic[:32], confirmedPayload)
		if err != nil {
			t.Fatal(err)
		}

		aliceSend, _, err := initiator.DataCiphers(aliceIntro)
		if err != nil {
			t.Fatal(err)
		}

		i2npPayload := []byte("early 0.5-RTT data payload")
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 42, Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
			Payload: i2npPayload,
		}
		var rawMsg [1024]byte
		dataPayload, err := marshalSSU2I2NPTo(rawMsg[:], msg)
		if err != nil {
			t.Fatalf("marshal I2NP: %v", err)
		}
		dataPacket, err := aliceSend.SealDataTo(make([]byte, dataplanessu2.MaxIPv4PacketLen), dataplanessu2.ShortHeader{
			DestinationID: 100,
			PacketNumber:  1,
			Type:          dataplanessu2.Data,
		}, dataPayload)
		if err != nil {
			t.Fatal(err)
		}

		if _, err = aliceConn.WriteTo(dataPacket, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		net_.Advance(20 * time.Millisecond)
		select {
		case unexpected := <-received:
			t.Fatalf("early data packet dispatched before SessionConfirmed: %#v", unexpected)
		default:
		}

		if _, err = aliceConn.WriteTo(confirmedPacket, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		got := <-received
		if got.Header.ID != 42 || !bytes.Equal(got.Payload, i2npPayload) {
			t.Fatalf("received I2NP = %#v, %q; want ID 42 and %q", got.Header, got.Payload, i2npPayload)
		}
	})
}

func TestSSU2ManagerCapsStagedEarlyPacketsAtEight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		ctx := t.Context()

		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		bobDB := newTransportTestPeers()
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
			t.Fatalf("admit Alice RouterInfo: %v", err)
		}

		bobManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: bobDB, StaticPrivate: bobStatic, IntroKey: bobIntro})
		if err != nil {
			t.Fatal(err)
		}
		var receivedMu sync.Mutex
		received := make(map[uint32]int)
		if err = bobManager.Start(ctx, TransportBindings{
			SSU2:      bobConn,
			LocalInfo: bob,
			Clock:     WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, message foundation.I2NPMessage, _ uint64, _ bool) error {
				receivedMu.Lock()
				received[message.Header.ID]++
				receivedMu.Unlock()
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			closeSSU2LiveManager(t, bobManager)
		})

		bobPriv, err := ecdh.X25519().NewPrivateKey(bobStatic)
		if err != nil {
			t.Fatal(err)
		}
		bobPub := bobPriv.PublicKey().Bytes()

		initiator, err := dataplanessu2.NewInitiator(bobPub, bobIntro, 101, 201, 2)
		if err != nil {
			t.Fatal(err)
		}
		var dateTime [4]byte
		binary.BigEndian.PutUint32(dateTime[:], uint32(time.Now().Unix()))
		requestPayload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockDateTime, dateTime[:])
		if err != nil {
			t.Fatal(err)
		}
		requestPayload, err = dataplanessu2.MarshalBlock(requestPayload, dataplanessu2.BlockPadding, nil)
		if err != nil {
			t.Fatal(err)
		}
		bobManager.mu.Lock()
		token, err := bobManager.newTokenLocked(aliceConn.LocalAddr(), 101, 201)
		bobManager.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		requestPacket, err := initiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), requestPayload, 1, token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = aliceConn.WriteTo(requestPacket, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		createdBuf := make([]byte, dataplanessu2.MaxIPv4PacketLen)
		n, _, err := aliceConn.ReadFrom(createdBuf)
		if err != nil {
			t.Fatalf("read SessionCreated: %v", err)
		}
		if _, _, err = initiator.ParseSessionCreated(createdBuf[:n]); err != nil {
			t.Fatalf("parse SessionCreated: %v", err)
		}

		confirmedPayload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockRouterInfo, append([]byte{0, 1}, alice.Snapshot().Bytes()...))
		if err != nil {
			t.Fatal(err)
		}
		confirmedPacket, err := initiator.BuildSessionConfirmed(make([]byte, dataplanessu2.MaxIPv4PacketLen), aliceStatic[:32], confirmedPayload)
		if err != nil {
			t.Fatal(err)
		}

		aliceSend, _, err := initiator.DataCiphers(aliceIntro)
		if err != nil {
			t.Fatal(err)
		}

		for i := 1; i <= 10; i++ {
			msg := foundation.I2NPMessage{
				Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: uint32(i), Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
				Payload: []byte{byte(i)},
			}
			var rawMsg [256]byte
			dataPayload, err := marshalSSU2I2NPTo(rawMsg[:], msg)
			if err != nil {
				t.Fatal(err)
			}
			dataPacket, err := aliceSend.SealDataTo(make([]byte, dataplanessu2.MaxIPv4PacketLen), dataplanessu2.ShortHeader{
				DestinationID: 101,
				PacketNumber:  uint32(i),
				Type:          dataplanessu2.Data,
			}, dataPayload)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = aliceConn.WriteTo(dataPacket, bobConn.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}

		net_.Advance(20 * time.Millisecond)

		if _, err = aliceConn.WriteTo(confirmedPacket, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		net_.Advance(50 * time.Millisecond)

		receivedMu.Lock()
		defer receivedMu.Unlock()
		if len(received) != ssu2MaxStagedEarlyPackets {
			t.Fatalf("received %d distinct staged early packets, want %d", len(received), ssu2MaxStagedEarlyPackets)
		}
		for id, count := range received {
			if id < 1 || id > 10 {
				t.Fatalf("delivered message ID %d is outside the sent IDs 1-10", id)
			}
			if count != 1 {
				t.Fatalf("message ID %d was delivered %d times", id, count)
			}
		}
	})
}

func TestSSU2ManagerRelaysIntroductionAndHolePunch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		charlieConn := newSSU2SimConn(t, net_, "charlie")
		ctx := t.Context()
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		charlie, charlieStatic, charlieIntro := newSSU2TestLocal(t, charlieConn.LocalAddr().String())
		charlieEndpoint, err := netip.ParseAddrPort(charlieConn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		aliceEndpoint, err := netip.ParseAddrPort(aliceConn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		charlieDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		for _, admission := range []struct {
			database *transportTestPeers
			info     foundation.NetworkDatabaseRouterInfo
		}{
			{aliceDB, bob.Snapshot()},
			{aliceDB, charlie.Snapshot()},
			{bobDB, alice.Snapshot()},
			{bobDB, charlie.Snapshot()},
			{charlieDB, bob.Snapshot()},
		} {
			if err = admission.database.AdmitRouterInfo(admission.info, now); err != nil {
				t.Fatalf("admit relay RouterInfo: %v", err)
			}
		}
		received := make(chan foundation.I2NPMessage, 4)
		aliceManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: aliceDB, StaticPrivate: aliceStatic,
			IntroKey: aliceIntro,
			SignControl: func(message []byte) ([]byte, error) {
				return alice.Sign(message), nil
			},
			IntroductionEndpoint: func() (netip.AddrPort, error) {
				return aliceEndpoint, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		bobManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: bobDB, StaticPrivate: bobStatic, IntroKey: bobIntro})
		if err != nil {
			t.Fatal(err)
		}
		charlieManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: charlieDB, StaticPrivate: charlieStatic,
			IntroKey: charlieIntro,
			SignControl: func(message []byte) ([]byte, error) {
				return charlie.Sign(message), nil
			},
			IntroductionEndpoint: func() (netip.AddrPort, error) {
				return charlieEndpoint, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		for _, start := range []struct {
			manager *SSU2Manager
			conn    *simnet.UDPConn
			local   *transportTestLocal
			handler func(foundation.I2NPMessage, uint64, bool) error
		}{
			{aliceManager, aliceConn, alice, func(foundation.I2NPMessage, uint64, bool) error { return nil }},
			{bobManager, bobConn, bob, func(foundation.I2NPMessage, uint64, bool) error { return nil }},
			{charlieManager, charlieConn, charlie, func(message foundation.I2NPMessage, nowMillis uint64, _ bool) error {
				if message.Header.Type == foundation.I2NPData {
					received <- foundation.I2NPMessage{
						Header:  message.Header,
						Payload: append([]byte(nil), message.Payload...),
					}
					return nil
				}
				if message.Header.Type == foundation.I2NPDatabaseStore {
					return charlieDB.Store(message, nowMillis)
				}
				return nil
			}},
		} {
			startSSU2SimManager(t, ctx, start.manager, start.conn, start.local, start.handler)
		}
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
			closeSSU2LiveManager(t, charlieManager)
		})

		if err = bobManager.EnsureSession(ctx, charlie.Hash()); err != nil {
			t.Fatalf("authenticate Bob-Charlie session: %v", err)
		}
		if err = bobManager.Send(ctx, charlie.Hash(), foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 70, Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
			Payload: make([]byte, 12),
		}); err != nil {
			t.Fatalf("establish Bob-Charlie session: %v", err)
		}
		// Charlie only accepts RelayIntro from an introducer whose relay tag
		// it requested, so take the tag through the RelayTagRequest exchange.
		if err = charlieManager.RequestRelayTag(ctx, bob.Hash()); err != nil {
			t.Fatalf("request Charlie relay tag from Bob: %v", err)
		}
		net_.Advance(20 * time.Millisecond)
		charlieManager.mu.RLock()
		relayLease, granted := charlieManager.advertisedRelays[bob.Hash()]
		charlieManager.mu.RUnlock()
		if !granted {
			t.Fatal("Bob did not grant Charlie a relay tag")
		}
		bobHash := bob.Hash()
		net_.Advance(20 * time.Millisecond)
		if err = alice.ReplaceAddresses([]transportTestAddress{{
			Transport: "SSU",
			Cost:      3,
			Options: []transportTestOption{
				{Key: "i", Value: foundation.EncodeI2PBase64(aliceIntro)},
				{Key: "s", Value: foundation.EncodeI2PBase64(testECDHPublic(t, aliceStatic))},
				{Key: "v", Value: "2"},
			},
		}}); err != nil {
			t.Fatalf("publish firewalled Alice address: %v", err)
		}
		alice.SetReachability(transportTestFirewalled)
		if err = alice.Publish(ctx); err != nil {
			t.Fatalf("publish firewalled Alice RouterInfo: %v", err)
		}
		if _, err = selectSSU2Address(alice.Snapshot()); err == nil {
			t.Fatal("firewalled Alice RouterInfo retained a direct endpoint")
		}
		net_.Advance(20 * time.Millisecond)
		if err = charlie.ReplaceAddresses([]transportTestAddress{{
			Transport: "SSU",
			Cost:      3,
			Options: []transportTestOption{
				{Key: "i", Value: foundation.EncodeI2PBase64(charlieIntro)},
				{Key: "ih0", Value: foundation.EncodeI2PBase64(bobHash[:])},
				{Key: "itag0", Value: strconv.FormatUint(uint64(relayLease.tag), 10)},
				{Key: "s", Value: foundation.EncodeI2PBase64(testECDHPublic(t, charlieStatic))},
				{Key: "v", Value: "2"},
			},
		}}); err != nil {
			t.Fatalf("publish firewalled Charlie address: %v", err)
		}
		charlie.SetReachability(transportTestFirewalled)
		if err = charlie.Publish(ctx); err != nil {
			t.Fatalf("publish firewalled Charlie RouterInfo: %v", err)
		}
		if err = aliceDB.AdmitRouterInfo(charlie.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
			t.Fatalf("admit firewalled Charlie RouterInfo: %v", err)
		}
		if ref, found := aliceDB.Get(charlie.Hash()); !found {
			t.Fatal("firewalled Charlie RouterInfo was not admitted")
		} else if _, err = selectSSU2Address(ref.Info); err == nil {
			t.Fatal("firewalled Charlie RouterInfo retained a direct endpoint")
		}
		message := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 71, Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
			Payload: []byte("introduced SSU2 session"),
		}
		if err = aliceManager.EnsureSession(ctx, charlie.Hash()); err != nil {
			net_.Advance(50 * time.Millisecond)
			err = aliceManager.EnsureSession(ctx, charlie.Hash())
		}
		if err != nil {
			_, aliceAtCharlie := charlieDB.Get(alice.Hash())
			t.Fatalf("establish introduced SSU2 session: %v (alice->bob=%v bob->alice=%v bob->charlie=%v aliceAtCharlie=%v)",
				err,
				aliceManager.HasSession(bob.Hash()),
				bobManager.HasSession(alice.Hash()),
				bobManager.HasSession(charlie.Hash()),
				aliceAtCharlie,
			)
		}
		if err = aliceManager.Send(ctx, charlie.Hash(), message); err != nil {
			t.Fatalf("send through automatic native SSU2 introduction: %v", err)
		}
		net_.Advance(50 * time.Millisecond)
		if _, found := charlieDB.Get(alice.Hash()); !found {
			t.Fatal("relay DatabaseStore did not admit Alice RouterInfo at Charlie")
		}
		got := <-received
		if got.Header.ID != message.Header.ID || !bytes.Equal(got.Payload, message.Payload) {
			t.Fatalf("introduced native SSU2 session delivered (%d, %q), want (%d, %q)", got.Header.ID, got.Payload, message.Header.ID, message.Payload)
		}
	})
}

func TestSSU2SessionEvictionRemovesBothIndexes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, time.Minute, 2*time.Second)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, 2*time.Second)
		ctx := t.Context()
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, ctx, bobManager, bobConn, bob, nil)
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatal(err)
		}
		net_.Advance(20 * time.Millisecond)
		if !aliceManager.HasSession(bob.Hash()) || !bobManager.HasSession(alice.Hash()) {
			t.Fatal("established SSU2 session was not indexed")
		}
		net_.Advance(3 * time.Second)
		if aliceManager.HasSession(bob.Hash()) || bobManager.HasSession(alice.Hash()) {
			t.Fatal("idle-expired SSU2 session remained indexed")
		}

		// Re-establish and verify retransmission exhaustion evicts the session.
		if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatal(err)
		}
		net_.Advance(20 * time.Millisecond)
		aliceAddr := aliceConn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		bobAddr := bobConn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		net_.Blackhole(aliceAddr, bobAddr)
		if err := aliceManager.Send(ctx, bob.Hash(), ssu2LiveMessage(1)); err != nil {
			t.Fatal(err)
		}
		for range 35 {
			net_.Advance(time.Second)
			if !aliceManager.HasSession(bob.Hash()) {
				break
			}
		}
		if aliceManager.HasSession(bob.Hash()) {
			t.Fatal("retransmission exhaustion did not evict SSU2 session")
		}
	})
}

func TestSSU2SessionReleaseSynchronizesWithReceive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, time.Minute, time.Minute)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, time.Minute)
		ctx := t.Context()
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, ctx, bobManager, bobConn, bob, nil)
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatal(err)
		}
		net_.Advance(20 * time.Millisecond)
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			for i := range 8 {
				_ = aliceManager.Send(ctx, bob.Hash(), ssu2LiveMessage(uint32(100+i)))
			}
		}()
		go func() {
			defer wg.Done()
			for i := range 8 {
				_ = bobManager.Send(ctx, alice.Hash(), ssu2LiveMessage(uint32(200+i)))
			}
		}()
		go func() {
			defer wg.Done()
			bobManager.DropSession(alice.Hash())
		}()
		wg.Wait()
		net_.Advance(20 * time.Millisecond)
		if bobManager.HasSession(alice.Hash()) {
			t.Fatal("dropped SSU2 session remained active after concurrent receive/send")
		}
	})
}

func TestSSU2SessionViableTracksCongestionDegradation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, time.Minute, 5*time.Minute)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, 5*time.Minute)
		ctx := t.Context()
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, ctx, bobManager, bobConn, bob, nil)
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatal(err)
		}
		net_.Advance(20 * time.Millisecond)
		if !aliceManager.SessionViable(bob.Hash()) {
			t.Fatal("fresh SSU2 session was not viable")
		}

		aliceAddr := aliceConn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		bobAddr := bobConn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		// Blackhole Bob -> Alice so ACKs do not return, exhausting Alice's send window.
		net_.SetLink(bobAddr, aliceAddr, simnet.LinkConfig{DropRate: 1.0})
		chunk := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 1, Expiration: uint64(time.Now().Add(5 * time.Minute).UnixMilli())},
			Payload: bytes.Repeat([]byte{'x'}, 1100),
		}
		var stallErr error
		for i := range 6 {
			chunk.Header.ID = uint32(i + 1)
			if err := aliceManager.Send(ctx, bob.Hash(), chunk); err != nil {
				stallErr = err
				break
			}
		}
		if !errors.Is(stallErr, ErrSSU2SendStalled) {
			t.Fatalf("window-exhausted send error = %v, want %v", stallErr, ErrSSU2SendStalled)
		}
		if aliceManager.SessionViable(bob.Hash()) {
			t.Fatal("congestion-stalled SSU2 session remained viable")
		}
		if !aliceManager.HasSession(bob.Hash()) {
			t.Fatal("degraded SSU2 session lost its existence for retransmission bookkeeping")
		}

		// Heal the return path and advance past the degradation cooldown.
		net_.SetLink(bobAddr, aliceAddr, simnet.LinkConfig{Latency: time.Millisecond})
		net_.Advance(ssu2SessionDegradedCooldown + time.Second)
		if !aliceManager.SessionViable(bob.Hash()) {
			t.Fatal("SSU2 session did not recover viability after degradation cooldown")
		}

		aliceManager.DropSession(bob.Hash())
		if aliceManager.SessionViable(bob.Hash()) || aliceManager.HasSession(bob.Hash()) {
			t.Fatal("dropped SSU2 session remained viable or present")
		}
	})
}

func TestSSU2ReplayDropsACKAndPathChallengeBlocks(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	header1 := bytes.Repeat([]byte{2}, 32)
	header2 := bytes.Repeat([]byte{3}, 32)
	sealer, err := dataplanessu2.NewDataCipher(key, header1, header2)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := dataplanessu2.NewDataCipher(key, header1, header2)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := dataplanessu2.MarshalACKRanges(nil, []dataplanessu2.ACKRange{{Start: 7, End: 7}})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockACK, ack)
	if err != nil {
		t.Fatal(err)
	}
	payload, err = dataplanessu2.MarshalPathChallengeBlock(payload, dataplanessu2.PathChallenge{Data: [8]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := sealer.SealDataTo(make([]byte, dataplanessu2.MaxIPv4PacketLen), dataplanessu2.ShortHeader{
		DestinationID: 17, PacketNumber: 1, Type: dataplanessu2.Data,
	}, payload)
	if err != nil {
		t.Fatal(err)
	}
	expected := netip.MustParseAddrPort("127.0.0.1:12345")
	session := &ssu2TransportSession{
		receiveID: 17,
		receive:   receiver,
		remote:    net.UDPAddrFromAddrPort(expected),
		fragments: make(map[uint32]*ssu2FragmentAssembly),
	}
	session.initReliability(ssu2MaximumNetworkMTU)
	session.sendMu.Lock()
	slotIdx := session.retainPayload([]byte("tracked"), time.Now())
	session.recordSentPacketNumberLocked(slotIdx, 7)
	session.sendMu.Unlock()
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.mu.Lock()
	manager.bindings = TransportBindings{Clock: WallClock{}}
	manager.mu.Unlock()
	manager.handleDataFrom(session, append([]byte(nil), packet...), expected)
	if sentLen := session.sentCount(); sentLen != 0 {
		t.Fatal("new packet did not apply its ACK block")
	}

	session.sendMu.Lock()
	slotIdx = session.retainPayload([]byte("tracked"), time.Now())
	session.recordSentPacketNumberLocked(slotIdx, 7)
	session.sendMu.Unlock()
	replaySource := netip.MustParseAddrPort("127.0.0.1:12346")
	manager.handleDataFrom(session, append([]byte(nil), packet...), replaySource)
	if sentLen := session.sentCount(); sentLen != 1 {
		t.Fatal("replayed ACK block changed send state")
	}
	session.pathMu.Lock()
	candidate := session.candidate
	session.pathMu.Unlock()
	if candidate != nil {
		t.Fatal("replayed PathChallenge created a migration candidate")
	}
}

func TestSSU2SessionReleaseWaitsForAuthenticatedDispatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, time.Minute, time.Minute)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, time.Minute)
		ctx := t.Context()
		entered := make(chan struct{})
		resume := make(chan struct{})
		var once sync.Once
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		if err := bobManager.Start(ctx, TransportBindings{
			SSU2: bobConn, LocalInfo: bob, Clock: WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage, _ uint64, _ bool) error {
				once.Do(func() { close(entered) })
				<-resume
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			select {
			case <-resume:
			default:
				close(resume)
			}
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatal(err)
		}
		if err := aliceManager.Send(ctx, bob.Hash(), ssu2LiveMessage(1)); err != nil {
			t.Fatal(err)
		}
		<-entered

		waitDone := make(chan error, 1)
		go func() {
			_ = bobManager.Close()
			waitDone <- bobManager.Wait()
		}()
		synctest.Wait()
		select {
		case err := <-waitDone:
			t.Fatalf("manager Wait completed while authenticated dispatch was still in flight: %v", err)
		default:
		}

		close(resume)
		if err := <-waitDone; err != nil {
			t.Fatalf("manager Wait after dispatch completion: %v", err)
		}
		if bobManager.HasSession(alice.Hash()) {
			t.Fatal("closed SSU2 manager retained session after Wait")
		}
	})
}

func TestSSU2EstablishReleasesEvictedIdleSession(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	send, err := dataplanessu2.NewDataCipher(key, key, key)
	if err != nil {
		t.Fatal(err)
	}
	receive, err := dataplanessu2.NewDataCipher(key, key, key)
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{3}
	stale := &ssu2TransportSession{
		peer: peer, sendID: 1, receiveID: 2, send: send, receive: receive,
		fragments: make(map[uint32]*ssu2FragmentAssembly),
	}
	stale.touch(time.Now().Add(-time.Hour))
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.idleTimeout = time.Second
	manager.mu.Lock()
	manager.started = true
	manager.ctx = context.Background()
	manager.bindings = TransportBindings{Clock: WallClock{}}
	manager.sessionsByPeer[peer] = stale
	manager.sessionsByID[stale.receiveID] = stale
	manager.publishSessionMapsLocked()
	manager.mu.Unlock()
	if _, err = manager.establish(context.Background(), peer); !errors.Is(err, ErrSSU2Session) {
		t.Fatalf("establish without database = %v, want ErrSSU2Session", err)
	}
	stale.sendMu.Lock()
	sendNil := stale.send == nil
	stale.sendMu.Unlock()
	stale.receiveMu.Lock()
	recvNil := stale.receive == nil
	stale.receiveMu.Unlock()
	if !sendNil || !recvNil {
		t.Fatal("idle session eviction retained transport ciphers")
	}
}

func TestSSU2OutboundInitiatorCannotBeSupersededOrReleasedDuringParse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, time.Minute, time.Minute)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, time.Minute)
		ctx := t.Context()
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, ctx, bobManager, bobConn, bob, nil)
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		// Delay Bob -> Alice Retry/SessionCreated slightly so multiple concurrent EnsureSession
		// callers share and exercise the pending outbound handshake state and retry path.
		net_.SetLink(net_.Host("bob").Addr(), net_.Host("alice").Addr(), simnet.LinkConfig{Latency: 10 * time.Millisecond})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
					t.Errorf("concurrent EnsureSession: %v", err)
				}
			}()
		}
		wg.Wait()
		if !aliceManager.HasSession(bob.Hash()) {
			t.Fatal("concurrent outbound handshake did not establish session")
		}
	})
}

func TestSSU2SessionRequestKeepsStaleSessionUntilSessionConfirmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		ctx := t.Context()

		alice, _, _ := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		bobDB := newTransportTestPeers()
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
			t.Fatalf("admit Alice RouterInfo: %v", err)
		}
		bobManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: bobDB, StaticPrivate: bobStatic, IntroKey: bobIntro})
		if err != nil {
			t.Fatal(err)
		}
		if err = bobManager.Start(ctx, TransportBindings{
			SSU2:      bobConn,
			LocalInfo: bob,
			Clock:     WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage, _ uint64, _ bool) error {
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			closeSSU2LiveManager(t, bobManager)
		})

		bobPriv, err := ecdh.X25519().NewPrivateKey(bobStatic)
		if err != nil {
			t.Fatal(err)
		}
		bobPub := bobPriv.PublicKey().Bytes()

		// A superseded session still occupies its connection-ID slot while it
		// drains; a cached NewToken lets a new initiator reuse that destination.
		// SessionRequest is unauthenticated, so the occupant must survive it;
		// only an authenticated SessionConfirmed from the same peer reclaims
		// the slot (TestSSU2SessionConfirmedFromSamePeerSupersedesConnectionID).
		stale := &ssu2TransportSession{
			peer: alice.Hash(), sendID: 200, receiveID: 100,
			remote:    aliceConn.LocalAddr(),
			fragments: make(map[uint32]*ssu2FragmentAssembly),
		}
		stale.touch(time.Now())
		bobManager.mu.Lock()
		bobManager.sessionsByID[stale.receiveID] = stale
		bobManager.sessionsByPeer[alice.Hash()] = stale
		bobManager.publishSessionMapsLocked()
		bobManager.mu.Unlock()

		initiator, err := dataplanessu2.NewInitiator(bobPub, bobIntro, 100, 300, 2)
		if err != nil {
			t.Fatal(err)
		}
		var dateTime [4]byte
		binary.BigEndian.PutUint32(dateTime[:], uint32(time.Now().Unix()))
		requestPayload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockDateTime, dateTime[:])
		if err != nil {
			t.Fatal(err)
		}
		requestPayload, err = dataplanessu2.MarshalBlock(requestPayload, dataplanessu2.BlockPadding, nil)
		if err != nil {
			t.Fatal(err)
		}
		bobManager.mu.Lock()
		token, err := bobManager.newTokenLocked(aliceConn.LocalAddr(), 100, 300)
		bobManager.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		requestPacket, err := initiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), requestPayload, 1, token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = aliceConn.WriteTo(requestPacket, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		createdBuf := make([]byte, dataplanessu2.MaxIPv4PacketLen)
		n, _, err := aliceConn.ReadFrom(createdBuf)
		if err != nil {
			t.Fatalf("read SessionCreated: %v", err)
		}
		if _, _, err = initiator.ParseSessionCreated(createdBuf[:n]); err != nil {
			t.Fatalf("parse SessionCreated: %v", err)
		}

		bobManager.mu.RLock()
		byPeer, byID := bobManager.sessionsByPeer[alice.Hash()], bobManager.sessionsByID[stale.receiveID]
		bobManager.mu.RUnlock()
		if byPeer != stale || byID != stale {
			t.Fatal("SessionRequest evicted the established session before SessionConfirmed")
		}
	})
}

func TestSSU2SessionRequestSupersedesInboundWhenCapacityFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		ctx := t.Context()

		alice, _, _ := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		bobDB := newTransportTestPeers()
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
			t.Fatalf("admit Alice RouterInfo: %v", err)
		}
		bobManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: bobDB, StaticPrivate: bobStatic, IntroKey: bobIntro, MaxPending: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err = bobManager.Start(ctx, TransportBindings{
			SSU2:      bobConn,
			LocalInfo: bob,
			Clock:     WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage, _ uint64, _ bool) error {
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			closeSSU2LiveManager(t, bobManager)
		})

		bobPriv, err := ecdh.X25519().NewPrivateKey(bobStatic)
		if err != nil {
			t.Fatal(err)
		}
		bobPub := bobPriv.PublicKey().Bytes()

		firstInitiator, err := dataplanessu2.NewInitiator(bobPub, bobIntro, 100, 200, 2)
		if err != nil {
			t.Fatal(err)
		}
		var dateTime [4]byte
		binary.BigEndian.PutUint32(dateTime[:], uint32(time.Now().Unix()))
		requestPayload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockDateTime, dateTime[:])
		if err != nil {
			t.Fatal(err)
		}
		requestPayload, err = dataplanessu2.MarshalBlock(requestPayload, dataplanessu2.BlockPadding, nil)
		if err != nil {
			t.Fatal(err)
		}
		bobManager.mu.Lock()
		firstToken, err := bobManager.newTokenLocked(aliceConn.LocalAddr(), 100, 200)
		bobManager.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		firstRequest, err := firstInitiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), requestPayload, 1, firstToken)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = aliceConn.WriteTo(firstRequest, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		createdBuf := make([]byte, dataplanessu2.MaxIPv4PacketLen)
		if _, _, err = aliceConn.ReadFrom(createdBuf); err != nil {
			t.Fatalf("read first SessionCreated: %v", err)
		}

		// Now MaxPending (1) is full with destinationID=100, sendID=200.
		// A new SessionRequest from the same endpoint on destinationID=100 with sendID=300 must supersede it.
		initiator, err := dataplanessu2.NewInitiator(bobPub, bobIntro, 100, 300, 2)
		if err != nil {
			t.Fatal(err)
		}
		bobManager.mu.Lock()
		token, err := bobManager.newTokenLocked(aliceConn.LocalAddr(), 100, 300)
		bobManager.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		requestPacket, err := initiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), requestPayload, 1, token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = aliceConn.WriteTo(requestPacket, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		n, _, err := aliceConn.ReadFrom(createdBuf)
		if err != nil {
			t.Fatalf("read superseding SessionCreated: %v", err)
		}
		if _, _, err = initiator.ParseSessionCreated(createdBuf[:n]); err != nil {
			t.Fatalf("parse superseding SessionCreated: %v", err)
		}
	})
}

func TestSSU2RetryTokensAreStatelessAndEndpointBound(t *testing.T) {
	static, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intro := make([]byte, 32)
	if _, err = rand.Read(intro); err != nil {
		t.Fatal(err)
	}
	lifetime := 7 * time.Minute
	manager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, StaticPrivate: static.Bytes(), IntroKey: intro, TokenLifetime: lifetime})
	if err != nil {
		t.Fatal(err)
	}
	if manager.tokenLifetime != lifetime {
		t.Fatalf("token lifetime = %v, want %v", manager.tokenLifetime, lifetime)
	}
	manager.mu.Lock()
	manager.bindings.Clock = WallClock{}
	remote := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1234}
	token, err := manager.newTokenLocked(remote, 1, 2)
	if err != nil || token == 0 {
		manager.mu.Unlock()
		t.Fatalf("new retry token = %d, %v", token, err)
	}
	if !manager.consumeTokenLocked(token, remote, 1, 2) {
		manager.mu.Unlock()
		t.Fatal("fresh retry token was rejected")
	}
	if manager.consumeTokenLocked(token, &net.UDPAddr{IP: remote.IP, Port: 1235}, 1, 2) {
		manager.mu.Unlock()
		t.Fatal("retry token was accepted from another endpoint")
	}
	if manager.consumeTokenLocked(token, remote, 2, 1) {
		manager.mu.Unlock()
		t.Fatal("retry token was accepted for other connection IDs")
	}
	manager.mu.Unlock()
}
func TestValidateSSU2ConfirmedPayloadInflatesGzipRouterInfo(t *testing.T) {
	owner, static, intro := newSSU2TestLocal(t, "127.0.0.1:1")
	compressed := gzipSSU2TestBytes(t, owner.Snapshot().Bytes())
	data := append([]byte{2, 1}, compressed...)
	payload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockRouterInfo, data)
	if err != nil {
		t.Fatal(err)
	}
	info, gotIntro, err := validateSSU2ConfirmedPayload(payload, testECDHPublic(t, static))
	if err != nil || info.Hash() != owner.Hash() || !bytes.Equal(gotIntro, intro) {

		t.Fatalf("gzip RouterInfo = %s, %x, %v", info.Hash(), gotIntro, err)
	}

	oversized := append([]byte{2, 1}, gzipSSU2TestBytes(t, make([]byte, foundation.NetworkDatabaseMaxRouterInfoBytes+1))...)
	payload, err = dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockRouterInfo, oversized)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = validateSSU2ConfirmedPayload(payload, testECDHPublic(t, static)); err == nil {
		t.Fatal("oversized gzip RouterInfo was accepted")
	}
}

func TestLocalConfirmedPayloadCompressesFragmentedRouterInfo(t *testing.T) {
	options := make([]transportTestOption, 12)
	for index := range options {
		options[index] = transportTestOption{
			Key:   string([]byte{'a', byte('a' + index)}),
			Value: string(bytes.Repeat([]byte{'z'}, 80)),
		}
	}
	owner, static, intro := newSSU2TestLocal(t, "127.0.0.1:1", options...)
	manager, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:     2,
		StaticPrivate: static,
		IntroKey:      intro,
	})
	if err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	manager.bindings = TransportBindings{LocalInfo: owner}
	manager.mu.Unlock()
	payload, err := manager.localConfirmedPayload(dataplanessu2.MinPacketLen)
	if err != nil {
		t.Fatal(err)
	}
	iterator := dataplanessu2.NewBlockIterator(payload)
	block, ok, err := iterator.Next()
	if err != nil || !ok || block.Type != dataplanessu2.BlockRouterInfo {
		t.Fatalf("confirmed RouterInfo block = %d, %t, %v", block.Type, ok, err)
	}
	if len(block.Data) < 3 || block.Data[0]&2 == 0 {
		t.Fatal("fragmented SessionConfirmed RouterInfo was not gzip-compressed")
	}
	raw, err := inflateSSU2RouterInfo(block.Data[2:])
	if err != nil || !bytes.Equal(raw, owner.Snapshot().Bytes()) {
		t.Fatalf("compressed RouterInfo round trip = %d bytes, %v", len(raw), err)
	}
}

type blockingWriteSSU2Conn struct {
	*simnet.UDPConn
	block   atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *blockingWriteSSU2Conn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if c.block.Load() {
		c.once.Do(func() { close(c.entered) })
		<-c.release
	}
	return c.UDPConn.WriteToUDPAddrPort(b, addr)
}

func TestSSU2EgressBackpressuresWhenSlotsAreBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		rawConn := newSSU2SimConn(t, net_, "alice")
		receiver := newSSU2SimConn(t, net_, "bob")
		conn := &blockingWriteSSU2Conn{
			UDPConn: rawConn,
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		conn.block.Store(true)
		local, static, intro := newSSU2TestLocal(t, conn.LocalAddr().String())
		manager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, StaticPrivate: static, IntroKey: intro})
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		startSSU2SimManager(t, ctx, manager, conn, local, nil)
		t.Cleanup(func() {
			conn.block.Store(false)
			select {
			case <-conn.release:
			default:
				close(conn.release)
			}
			closeSSU2LiveManager(t, manager)
		})

		remote := receiver.LocalAddr()
		results := make([]chan error, ssu2EgressSlots)
		for i := range results {
			results[i] = make(chan error, 1)
			payload := []byte{byte(i + 1)}
			go func(ch chan error) {
				ch <- manager.writeTo(payload, remote)
			}(results[i])
		}
		<-conn.entered
		synctest.Wait()

		extraResult := make(chan error, 1)
		go func() {
			extraResult <- manager.writeTo([]byte{99}, remote)
		}()
		synctest.Wait()
		select {
		case err := <-extraResult:
			t.Fatalf("extra write returned instead of applying backpressure: %v", err)
		default:
		}
		if dropped := manager.IOStats().Dropped; dropped != 0 {
			t.Fatalf("backpressured writes counted as dropped while blocked: %d", dropped)
		}

		conn.block.Store(false)
		close(conn.release)
		for i, ch := range results {
			if err := <-ch; err != nil {
				t.Fatalf("write %d: %v", i, err)
			}
		}
		if err := <-extraResult; err != nil {
			t.Fatalf("extra write: %v", err)
		}
		if dropped := manager.IOStats().Dropped; dropped != 0 {
			t.Fatalf("backpressured writes counted as dropped: %d", dropped)
		}
	})
}

func TestSSU2EgressContinuesAfterDestinationWriteError(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	free := make(chan *ssu2EgressSlot, 2)
	for range 2 {
		free <- &ssu2EgressSlot{done: make(chan error, 1)}
	}
	writeErr := errors.New("destination unavailable")
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.mu.Lock()
	manager.started = true
	manager.ctx = ctx
	manager.batchConn = &recoverableEgressBatchConn{err: writeErr}
	manager.mu.Unlock()
	manager.egressFree = free
	manager.egressQueue = make(chan *ssu2EgressSlot, 2)
	manager.wg.Add(1)
	go manager.egressLoop()
	remote := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:1234"))
	if err := manager.writeTo([]byte{1}, remote); !errors.Is(err, writeErr) {
		t.Fatalf("first write = %v, want %v", err, writeErr)
	}
	if err := manager.writeTo([]byte{2}, remote); err != nil {
		t.Fatalf("write after destination error = %v", err)
	}
	cancel()
	manager.wg.Wait()
}

func TestSSU2CanceledEgressConsumesSealedPacketNumber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		send, err := dataplanessu2.NewDataCipher(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32))
		if err != nil {
			t.Fatal(err)
		}
		peer := foundation.Hash{1}
		session := &ssu2TransportSession{
			peer:       peer,
			sendID:     9,
			receiveID:  10,
			remote:     net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:1234")),
			send:       send,
			nextPacket: 1,
		}
		session.touch(time.Now())
		session.initReliability(ssu2MaximumNetworkMTU)
		managerCtx, stopManager := context.WithCancel(t.Context())
		defer stopManager()
		manager, _ := newSSU2ConfiguredManager(t, nil)
		manager.idleTimeout = time.Hour
		manager.mu.Lock()
		manager.started = true
		manager.ctx = managerCtx
		manager.sessionsByPeer[peer] = session
		manager.sessionsByID[session.receiveID] = session
		manager.publishSessionMapsLocked()
		manager.bindings = TransportBindings{Clock: WallClock{}}
		manager.mu.Unlock()
		manager.egressFree = make(chan *ssu2EgressSlot)
		manager.egressQueue = make(chan *ssu2EgressSlot, 1)
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() {
			result <- manager.Send(ctx, peer, managerHotPathMessage())
		}()
		synctest.Wait()

		cancel()
		synctest.Wait()
		if err = <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled send = %v, want %v", err, context.Canceled)
		}
		session.sendMu.Lock()
		nextPacket, packetsTransmitted, windowRemaining, windowBytes, sentLen := session.nextPacket, session.packetsTransmitted.Load(), session.sendWindowRemaining, session.sendWindowBytes, session.sentCountLocked()
		session.sendMu.Unlock()
		if nextPacket != 2 {
			t.Fatalf("canceled sealed packet left next packet at %d, want 2", nextPacket)
		}
		if packetsTransmitted != 0 {
			t.Fatalf("canceled egress counted %d transmitted packets", packetsTransmitted)
		}
		if windowRemaining != windowBytes || sentLen != 0 {
			t.Fatalf("canceled egress retained window %d/%d or %d packets", windowRemaining, windowBytes, sentLen)
		}
		if queued := len(manager.egressQueue); queued != 0 {
			t.Fatalf("canceled send queued %d datagrams", queued)
		}
	})
}

func TestSSU2SendWaitsForWindowAndResumesAfterACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		sentAt := time.Unix(1, 0)
		session.sendMu.Lock()
		slotIdx := session.retainPayload([]byte("previous packet"), sentAt)
		session.sentSlots[slotIdx].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[slotIdx].packetSize = ssu2MinimumNetworkMTU
		session.recordSentPacketNumberLocked(slotIdx, 1)
		session.sendWindowRemaining = 0
		session.nextPacket = 2
		session.sendMu.Unlock()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			result <- manager.sendSessionDataContext(ctx, session, bytes.Repeat([]byte{1}, 8), ssu2SessionDataOptions{
				reliable:             true,
				congestionControlled: true,
				waitEgress:           true,
			})
		}()
		synctest.Wait()
		if queued := len(manager.egressQueue); queued != 0 {
			t.Fatalf("window-exhausted send queued %d datagrams", queued)
		}
		if !session.sendMu.TryLock() {
			t.Fatal("window-exhausted send retained sendMu")
		}
		session.sendMu.Unlock() // +checklocksignore

		session.acknowledge([]dataplanessu2.ACKRange{{Start: 1, End: 1}}, sentAt.Add(time.Millisecond))
		synctest.Wait()
		slot := <-manager.egressQueue
		slot.done <- nil
		synctest.Wait()
		if err := <-result; err != nil {
			t.Fatalf("ACK-resumed send = %v", err)
		}
	})
}

func TestSSU2SessionReleaseWakesWindowBlockedSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		session.sendMu.Lock()
		session.sendWindowRemaining = 0
		session.sendMu.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			result <- manager.Send(ctx, session.peer, managerHotPathMessage())
		}()
		synctest.Wait()

		removed := make(chan struct{})
		go func() {
			manager.removeSession(session)
			close(removed)
		}()
		synctest.Wait()
		select {
		case <-removed:
		default:
			cancel()
			synctest.Wait()
			t.Fatal("session release remained blocked behind a window waiter")
		}
		if err := <-result; !errors.Is(err, ErrSSU2Session) {
			t.Fatalf("released session send = %v, want %v", err, ErrSSU2Session)
		}
	})
}

func TestSSU2ReleaseWakesSaturatedReliableControlHoldingLifetimeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		session.sendMu.Lock()
		for range ssu2MaxTrackedPackets {
			if retainedIdx := session.retainPayload([]byte("saturated"), time.Unix(1, 0)); retainedIdx < 0 {
				session.sendMu.Unlock()
				t.Fatal("failed to saturate retained payload slots")
			}
		}
		session.sendMu.Unlock()

		result := make(chan error, 1)
		go func() {
			session.lifetimeMu.RLock()
			err := manager.sendSessionData(session, bytes.Repeat([]byte{4}, 8), true)
			session.lifetimeMu.RUnlock()
			result <- err
		}()
		synctest.Wait()

		released := make(chan struct{})
		go func() {
			session.ReleaseSensitive()
			close(released)
		}()
		synctest.Wait()
		select {
		case <-released:
		default:
			t.Fatal("release remained blocked behind a lifetime-held retained-slot waiter")
		}
		if err := <-result; !errors.Is(err, ErrSSU2Session) {
			t.Fatalf("released reliable control send = %v, want %v", err, ErrSSU2Session)
		}
	})
}

func TestSSU2ACKProceedsWhileEgressCompletionIsPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			result <- manager.sendSessionDataContext(ctx, session, bytes.Repeat([]byte{2}, 8), ssu2SessionDataOptions{
				reliable:             true,
				congestionControlled: true,
				waitEgress:           true,
			})
		}()
		synctest.Wait()
		slot := <-manager.egressQueue
		if !session.sendMu.TryLock() {
			t.Fatal("egress completion wait retained sendMu")
		}
		session.sendMu.Unlock() // +checklocksignore

		session.acknowledge([]dataplanessu2.ACKRange{{Start: 1, End: 1}}, time.Now())
		if sentLen := session.sentCount(); sentLen != 0 {
			t.Fatalf("ACK during egress retained %d packets", sentLen)
		}
		slot.done <- nil
		synctest.Wait()
		if err := <-result; err != nil {
			t.Fatalf("egress-completed send = %v", err)
		}
	})
}

func TestSSU2EarlyPacketMuReleaseAllowsConcurrentEgressBatching(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		// Ensure 2 egress slots are available so two concurrent senders can both
		// enqueue before egressLoop signals done.
		manager.egressFree = make(chan *ssu2EgressSlot, 2)
		manager.egressFree <- &ssu2EgressSlot{done: make(chan error, 1)}
		manager.egressFree <- &ssu2EgressSlot{done: make(chan error, 1)}
		manager.egressQueue = make(chan *ssu2EgressSlot, 2)
		manager.mu.Lock()
		manager.publishRuntimeLocked()
		manager.mu.Unlock()

		ctx := t.Context()
		res1 := make(chan error, 1)
		res2 := make(chan error, 1)
		syncOpts := ssu2SessionDataOptions{
			reliable:             true,
			congestionControlled: true,
			waitEgress:           true,
		}
		go func() { res1 <- manager.sendSessionDataContext(ctx, session, bytes.Repeat([]byte{1}, 16), syncOpts) }()
		synctest.Wait()
		// Sender 1 is now parked waiting on <-slot1.done, and must have already
		// released session.packetMu so sender 2 can enqueue into egressQueue too!
		go func() { res2 <- manager.sendSessionDataContext(ctx, session, bytes.Repeat([]byte{2}, 16), syncOpts) }()
		synctest.Wait()

		if queued := len(manager.egressQueue); queued != 2 {
			t.Fatalf("egressQueue depth with two concurrent senders = %d, want 2 (batched)", queued)
		}
		slot1 := <-manager.egressQueue
		slot2 := <-manager.egressQueue
		slot1.done <- nil
		slot2.done <- nil
		synctest.Wait()
		if err := <-res1; err != nil {
			t.Fatalf("sender 1 err = %v", err)
		}
		if err := <-res2; err != nil {
			t.Fatalf("sender 2 err = %v", err)
		}
		if got := session.packetsTransmitted.Load(); got != 2 {
			t.Fatalf("packetsTransmitted = %d, want 2", got)
		}
	})
}

func TestSSU2PacketNumberAliasesDoNotExhaustRetainedPayloadSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		session.sendMu.Lock()
		slotIdx := session.retainPayload([]byte("aliased packet"), time.Unix(1, 0))
		for packetNumber := uint32(1); packetNumber <= uint32(ssu2MaxRetransmits+1); packetNumber++ {
			session.recordSentPacketNumberLocked(slotIdx, packetNumber)
		}
		session.nextPacket = uint32(ssu2MaxRetransmits + 2)
		session.sendMu.Unlock()

		result := make(chan error, 1)
		go func() {
			result <- manager.sendSessionDataContext(t.Context(), session, bytes.Repeat([]byte{3}, 8), ssu2SessionDataOptions{
				reliable:   true,
				waitEgress: true,
			})
		}()
		synctest.Wait()
		slot := <-manager.egressQueue
		slot.done <- nil
		synctest.Wait()
		if err := <-result; err != nil {
			t.Fatalf("send with packet aliases = %v", err)
		}
		if inUse := session.sentCount(); inUse != 2 {
			t.Fatalf("retained payload slots = %d, want 2", inUse)
		}
	})
}

func TestSSU2SentSlotsStartSmallAndGrowLazily(t *testing.T) {
	_, session := newSSU2SendTestHarness(t)
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
	if got := len(session.sentSlots); got != ssu2InitialTrackedPackets {
		t.Fatalf("initial sentSlots = %d, want %d", got, ssu2InitialTrackedPackets)
	}
	if got := len(session.sentChunks); got != 1 {
		t.Fatalf("initial sentChunks = %d, want 1", got)
	}

	held := make([]int, 0, ssu2InitialTrackedPackets)
	for index := range ssu2InitialTrackedPackets {
		payload := bytes.Repeat([]byte{byte(index)}, 4)
		slotIdx := session.retainPayload(payload, time.Unix(1, 0))
		if slotIdx < 0 {
			t.Fatalf("retainPayload %d = -1 before exhausting initial slots", index)
		}
		held = append(held, slotIdx)
	}
	if got := len(session.sentSlots); got != ssu2InitialTrackedPackets {
		t.Fatalf("sentSlots after filling initial capacity = %d, want %d (should not grow early)", got, ssu2InitialTrackedPackets)
	}

	// The initial capacity is now fully in-use; the next retain must grow.
	overflowIdx := session.retainPayload([]byte("grown"), time.Unix(2, 0))
	if overflowIdx < 0 {
		t.Fatal("retainPayload returned -1 instead of growing sentSlots")
	}
	if got, want := len(session.sentSlots), 2*ssu2InitialTrackedPackets; got != want {
		t.Fatalf("sentSlots after growth = %d, want %d (doubling)", got, want)
	}
	if got := len(session.sentChunks); got != 2 {
		t.Fatalf("sentChunks after growth = %d, want 2", got)
	}

	for index, slotIdx := range held {
		want := byte(index)
		payload := session.sentSlotPayloadLocked(slotIdx)
		if len(payload) != 4 || payload[0] != want {
			t.Fatalf("slot %d payload = %v, want first byte %d", index, payload, want)
		}
	}
	if got := string(session.sentSlotPayloadLocked(overflowIdx)); got != "grown" {
		t.Fatalf("grown slot payload = %q, want %q", got, "grown")
	}
}

// TestSSU2SentSlotsShrinkAfterSustainedIdleAndFloorAtInitial checks that
// shrinkSentSlotsLocked releases a grown chunk once utilization has stayed
// low for ssu2SentSlotIdleShrinkTicks consecutive ticks, but never below
// ssu2InitialTrackedPackets, and that a still-in-use slot in the tail chunk
// defers the shrink instead of relocating or dropping it.
func TestSSU2SentSlotsShrinkAfterSustainedIdleAndFloorAtInitial(t *testing.T) {
	_, session := newSSU2SendTestHarness(t)
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
	session.growSentSlotsLocked(2 * ssu2InitialTrackedPackets)
	if got, want := len(session.sentSlots), 2*ssu2InitialTrackedPackets; got != want {
		t.Fatalf("sentSlots after manual growth = %d, want %d", got, want)
	}

	// A packet still tracked in the grown tail chunk must block the shrink.
	// retainPayload always fills the lowest-index free slot, so mark the
	// tail slot in-use directly rather than relying on scan order.
	tailIdx := len(session.sentSlots) - 1
	session.inUseMask[tailIdx>>6] |= uint64(1) << (tailIdx & 63)
	for i := 0; i < ssu2SentSlotIdleShrinkTicks+5; i++ {
		session.shrinkSentSlotsLocked()
	}
	if got, want := len(session.sentSlots), 2*ssu2InitialTrackedPackets; got != want {
		t.Fatalf("sentSlots shrank to %d despite an in-use slot, want unchanged %d", got, want)
	}
	session.inUseMask[tailIdx>>6] &^= uint64(1) << (tailIdx & 63)
	// The loop above left sentIdleTicks at some partial count depending on
	// how the blocked attempts landed relative to the threshold; pin it back
	// to zero so the boundary check below is exact rather than incidental.
	session.sentIdleTicks = 0

	for i := 0; i < ssu2SentSlotIdleShrinkTicks-1; i++ {
		session.shrinkSentSlotsLocked()
	}
	if got, want := len(session.sentSlots), 2*ssu2InitialTrackedPackets; got != want {
		t.Fatalf("sentSlots shrank before ssu2SentSlotIdleShrinkTicks elapsed: %d, want unchanged %d", got, want)
	}
	session.shrinkSentSlotsLocked()
	if got, want := len(session.sentSlots), ssu2InitialTrackedPackets; got != want {
		t.Fatalf("sentSlots after idle shrink = %d, want %d", got, want)
	}
	if got := len(session.sentChunks); got != 1 {
		t.Fatalf("sentChunks after idle shrink = %d, want 1", got)
	}

	// Floor: shrinking further must never drop below the initial chunk.
	for i := 0; i < 4*ssu2SentSlotIdleShrinkTicks; i++ {
		session.shrinkSentSlotsLocked()
	}
	if got, want := len(session.sentSlots), ssu2InitialTrackedPackets; got != want {
		t.Fatalf("sentSlots below floor = %d, want %d", got, want)
	}
}

func TestSSU2IdleShrinkReclaimsPayloadStorage(t *testing.T) {
	session := new(ssu2TransportSession)
	session.initReliability(ssu2MinimumNetworkMTU)
	t.Cleanup(session.ReleaseSensitive)
	session.sendMu.Lock()
	for range ssu2MaxTrackedPackets {
		if session.retainPayload([]byte("retained payload"), time.Unix(1, 0)) < 0 {
			session.sendMu.Unlock()
			t.Fatal("failed to fill retained payload capacity")
		}
	}
	var chunks []weak.Pointer[byte]
	for _, chunk := range session.sentChunks[1:] {
		chunks = append(chunks, weak.Make(&chunk[0]))
	}
	for idx := 1; idx < len(session.sentSlots); idx++ {
		session.releaseSentSlotLocked(idx)
	}
	session.sendMu.Unlock()
	for range len(chunks) * ssu2SentSlotIdleShrinkTicks {
		session.maintainSentCapacity()
	}
	runtime.GC()
	runtime.GC()
	for index, chunk := range chunks {
		if chunk.Value() != nil {
			t.Errorf("idle shrink retained payload chunk %d after GC", index+1)
		}
	}
	session.sendMu.Lock()
	got := string(session.sentSlotPayloadLocked(0))
	session.sendMu.Unlock()
	if got != "retained payload" {
		t.Errorf("idle shrink changed the active payload to %q", got)
	}
	runtime.KeepAlive(session)
}

func TestSSU2EgressCollectsOnlyReadyDatagrams(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.mu.Lock()
	manager.started = true
	manager.ctx = ctx
	manager.mu.Unlock()
	manager.egressQueue = make(chan *ssu2EgressSlot, ssu2EgressSlots)
	for index := range 3 {
		manager.egressQueue <- &ssu2EgressSlot{length: index + 1}
	}
	var slots [ssu2EgressBatchSize]*ssu2EgressSlot
	count, ok := manager.collectEgressBatch(&slots)
	if !ok || count != 3 {
		t.Fatalf("collected batch = (%d, %t), want (3, true)", count, ok)
	}
}

func TestSSU2QueuedWriteReturnsBeforeSocketCompletion(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	free := make(chan *ssu2EgressSlot, 1)
	free <- &ssu2EgressSlot{done: make(chan error, 1)}
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.mu.Lock()
	manager.started = true
	manager.ctx = ctx
	manager.mu.Unlock()
	manager.egressFree = free
	manager.egressQueue = make(chan *ssu2EgressSlot, 1)
	remote := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:1234"))
	if err := manager.writeToQueued([]byte{1}, remote); err != nil {
		t.Fatalf("queue write: %v", err)
	}
	slot := <-manager.egressQueue
	if slot.wait {
		t.Fatal("queued write requested synchronous completion")
	}
	slots := []*ssu2EgressSlot{slot}
	manager.completeEgressSlots(slots, 1, nil)
	if available := len(manager.egressFree); available != 1 {
		t.Fatalf("recycled egress slots = %d, want 1", available)
	}
}

func TestSSU2QueuesOnePendingACKPerSession(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.mu.Lock()
	manager.started = true
	manager.ctx = ctx
	manager.mu.Unlock()
	manager.ackQueue = make(chan *ssu2TransportSession, 4)
	session := new(ssu2TransportSession)
	for range 3 {
		manager.queueACK(session)
	}
	if queued := len(manager.ackQueue); queued != 1 {
		t.Fatalf("queued ACK sessions = %d, want 1", queued)
	}
	if got := <-manager.ackQueue; got != session {
		t.Fatal("ACK queue returned another session")
	}
}

func newSSU2SendTestHarness(t *testing.T) (*SSU2Manager, *ssu2TransportSession) {
	t.Helper()
	send, err := dataplanessu2.NewDataCipher(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{1}
	session := &ssu2TransportSession{
		peer:       peer,
		sendID:     9,
		receiveID:  10,
		remote:     net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:1234")),
		send:       send,
		nextPacket: 1,
	}
	session.touch(time.Now())
	session.initReliability(ssu2MaximumNetworkMTU)
	managerCtx, cancel := context.WithCancel(t.Context())
	free := make(chan *ssu2EgressSlot, 1)
	free <- &ssu2EgressSlot{done: make(chan error, 1)}
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.idleTimeout = time.Hour
	manager.mu.Lock()
	manager.started = true
	manager.ctx = managerCtx
	manager.sessionsByPeer[peer] = session
	manager.sessionsByID[session.receiveID] = session
	manager.publishSessionMapsLocked()
	manager.bindings = TransportBindings{Clock: WallClock{}}
	manager.mu.Unlock()
	manager.egressFree = free
	manager.egressQueue = make(chan *ssu2EgressSlot, 1)
	t.Cleanup(session.ReleaseSensitive)
	t.Cleanup(cancel)
	return manager, session
}

func gzipSSU2TestBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func newSSU2TestLocal(t *testing.T, endpoint string, options ...transportTestOption) (*transportTestLocal, []byte, []byte) {
	t.Helper()
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	static, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intro := make([]byte, 32)
	if _, err = rand.Read(intro); err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := newTransportTestLocal(transportTestLocalConfig{Local: local, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.ReplaceAddresses([]transportTestAddress{{
		Transport: "SSU",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: host},
			{Key: "i", Value: foundation.EncodeI2PBase64(intro)},
			{Key: "port", Value: port},
			{Key: "s", Value: foundation.EncodeI2PBase64(static.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	owner.SetReachability(transportTestReachable)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	return owner, static.Bytes(), intro
}

func TestSSU2SendDoesNotHoldPacketMuDuringCapacityWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		session.sendMu.Lock()
		session.sendWindowRemaining = 0
		session.sendMu.Unlock()
		sender := ssu2SessionSender{manager: manager, session: session}
		done := make(chan error, 1)
		go func() {
			done <- sender.Send(t.Context(), managerHotPathMessage())
		}()
		synctest.Wait()
		if !session.packetMu.TryLock() {
			session.ReleaseSensitive()
			<-done
			t.Fatal("send held packetMu while waiting for send capacity")
		}
		session.packetMu.Unlock() // +checklocksignore
		session.ReleaseSensitive()
		if err := <-done; !errors.Is(err, ErrSSU2Session) && !errors.Is(err, ErrSSU2SendStalled) {
			t.Fatalf("blocked send error = %v, want session teardown error", err)
		}
	})
}

func TestSSU2TerminationStillDrainsI2NPDispatchBatch(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	header1 := bytes.Repeat([]byte{8}, 32)
	header2 := bytes.Repeat([]byte{9}, 32)
	sealer, err := dataplanessu2.NewDataCipher(key, header1, header2)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := dataplanessu2.NewDataCipher(key, header1, header2)
	if err != nil {
		t.Fatal(err)
	}
	message := managerHotPathMessage()
	var frame [dataplanessu2.MaxIPv4PacketLen]byte
	payload, err := marshalSSU2I2NPTo(frame[:], message)
	if err != nil {
		t.Fatal(err)
	}
	if payload, err = dataplanessu2.MarshalBlock(payload, dataplanessu2.BlockTermination, make([]byte, 9)); err != nil {
		t.Fatal(err)
	}
	packet, err := sealer.SealDataTo(make([]byte, dataplanessu2.MaxIPv4PacketLen), dataplanessu2.ShortHeader{
		DestinationID: 17, PacketNumber: 1, Type: dataplanessu2.Data,
	}, payload)
	if err != nil {
		t.Fatal(err)
	}
	var delivered atomic.Int32
	manager, _ := newSSU2ConfiguredManager(t, nil)
	manager.dispatchFree = make(chan *ssu2DispatchBatch, ssu2DispatchQueueSize)
	manager.dispatchFreeBudget.Store(ssu2DispatchQueueSize)
	peer := foundation.Hash{9}
	session := &ssu2TransportSession{
		peer: peer, receiveID: 17, receive: receiver,
		fragments: make(map[uint32]*ssu2FragmentAssembly),
	}
	manager.mu.Lock()
	manager.started = true
	manager.ctx = context.Background()
	manager.bindings = TransportBindings{
		Clock: WallClock{},
		HandleI2NPContext: func(context.Context, foundation.Hash, foundation.I2NPMessage, uint64, bool) error {
			delivered.Add(1)
			return nil
		},
	}
	manager.sessionsByPeer[peer] = session
	manager.sessionsByID[session.receiveID] = session
	manager.publishSessionMapsLocked()
	manager.mu.Unlock()
	manager.handleDataFrom(session, packet, netip.AddrPort{})
	if got := delivered.Load(); got != 1 {
		t.Fatalf("I2NP delivered %d times alongside termination, want 1", got)
	}
	released := <-manager.dispatchFree
	select {
	case again := <-manager.dispatchFree:
		t.Fatalf("dispatch batch released twice: first=%p again=%p", released, again)
	default:
	}
}

func TestSSU2RetransmitLoopSubSecondDeadlineAvoidsTickQuantization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		ctx, cancel := context.WithCancel(t.Context())
		manager.retransmitWake = make(chan struct{}, 1)
		manager.mu.Lock()
		manager.ctx = ctx
		manager.relayTagPending = map[foundation.Hash]int64{session.peer: ssu2TimeNano(time.Now().Add(time.Hour))}
		manager.mu.Unlock()
		t.Cleanup(func() {
			cancel()
			manager.wg.Wait()
		})
		manager.wg.Add(1)
		go func() {
			defer manager.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case slot := <-manager.egressQueue:
					if slot.wait {
						slot.done <- nil
					} else {
						manager.recycleEgressSlot(slot)
					}
				}
			}
		}()
		manager.wg.Add(1)
		go manager.retransmitLoop()
		synctest.Wait()

		<-time.After(250 * time.Millisecond)
		payload := []byte{dataplanessu2.BlockPadding, 0, 5, 0, 0, 0, 0, 0}
		session.sendMu.Lock()
		slotIdx := session.retainPayload(payload, time.Now())
		session.recordSentPacketNumberLocked(slotIdx, 1)
		session.nextPacket = 2
		session.sendMu.Unlock()

		<-time.After(750 * time.Millisecond)
		synctest.Wait()
		session.sendMu.Lock()
		attemptsAtTick := session.sentSlots[slotIdx].attempts
		session.sendMu.Unlock()
		if attemptsAtTick != 0 {
			t.Fatalf("packet retransmitted before RTO at 1s tick: attempts=%d", attemptsAtTick)
		}

		<-time.After(250 * time.Millisecond)
		synctest.Wait()
		session.sendMu.Lock()
		attemptsAtDue := session.sentSlots[slotIdx].attempts
		latestAtDue := session.sentSlots[slotIdx].latestPacket()
		session.sendMu.Unlock()
		if attemptsAtDue != 1 || latestAtDue != 2 {
			t.Fatalf("sub-second RTO deadline did not retransmit at t=1.25s: attempts=%d latest=%d", attemptsAtDue, latestAtDue)
		}
	})
}

func TestSSU2FastRetransmitWakesLoopImmediately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		ctx, cancel := context.WithCancel(t.Context())
		manager.retransmitWake = make(chan struct{}, 1)
		manager.mu.Lock()
		manager.ctx = ctx
		manager.relayTagPending = map[foundation.Hash]int64{session.peer: ssu2TimeNano(time.Now().Add(time.Hour))}
		manager.mu.Unlock()
		t.Cleanup(func() {
			cancel()
			manager.wg.Wait()
		})
		manager.wg.Add(1)
		go func() {
			defer manager.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case slot := <-manager.egressQueue:
					if slot.wait {
						slot.done <- nil
					} else {
						manager.recycleEgressSlot(slot)
					}
				}
			}
		}()
		manager.wg.Add(1)
		go manager.retransmitLoop()
		synctest.Wait()

		now := time.Now()
		payload := []byte{dataplanessu2.BlockPadding, 0, 5, 0, 0, 0, 0, 0}
		session.sendMu.Lock()
		slot1 := session.retainPayload(payload, now)
		session.recordSentPacketNumberLocked(slot1, 1)
		for pkt := uint32(2); pkt <= 4; pkt++ {
			other := session.retainPayload(payload, now)
			session.recordSentPacketNumberLocked(other, pkt)
		}
		session.nextPacket = 5
		session.sendMu.Unlock()

		// Three advancing ACKs for packets 2, 3, and 4 leave packet 1 with 3 NACKs.
		if session.acknowledge([]dataplanessu2.ACKRange{{Start: 2, End: 2}}, now.Add(2*time.Millisecond)) {
			t.Fatal("acknowledge(2) triggered fast retransmit prematurely")
		}
		if session.acknowledge([]dataplanessu2.ACKRange{{Start: 3, End: 3}}, now.Add(4*time.Millisecond)) {
			t.Fatal("acknowledge(3) triggered fast retransmit prematurely")
		}
		if fastRetransmit := session.acknowledge([]dataplanessu2.ACKRange{{Start: 4, End: 4}}, now.Add(6*time.Millisecond)); !fastRetransmit {
			t.Fatal("acknowledge(4) fastRetransmit = false, want true on 3 NACKs")
		}
		manager.wakeRetransmit()
		synctest.Wait()

		// Without advancing the 1s RTO timer, fast retransmit must fire immediately.
		session.sendMu.Lock()
		attempts := session.sentSlots[slot1].attempts
		latest := session.sentSlots[slot1].latestPacket()
		session.sendMu.Unlock()
		if attempts != 1 || latest != 5 {
			t.Fatalf("fast retransmit did not wake immediately: attempts=%d latest=%d", attempts, latest)
		}
	})
}

func TestSSU2OutboundWaiterCancelCleansUpPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, _, _ := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, 30*time.Second, time.Minute)
		ctx := t.Context()
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		t.Cleanup(func() { closeSSU2LiveManager(t, aliceManager) })

		// Bob never reads packets; Alice's waiter cancels after 50ms.
		dialCtx, cancelDial := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancelDial()
		if err := aliceManager.EnsureSession(dialCtx, bob.Hash()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("EnsureSession() error = %v, want context.DeadlineExceeded", err)
		}
		aliceManager.mu.RLock()
		pendingCount := len(aliceManager.outbound)
		addrCount := len(aliceManager.outboundAddr)
		aliceManager.mu.RUnlock()
		if pendingCount != 0 || addrCount != 0 {
			t.Fatalf("canceled outbound handshake leaked pending state: outbound=%d outboundAddr=%d", pendingCount, addrCount)
		}
	})
}

func TestSSU2OutboundHandshakeSucceedsOnHighLatencyLinkOver500msRTT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, 15*time.Second, time.Minute)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, 15*time.Second, time.Minute)
		ctx := t.Context()
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, ctx, bobManager, bobConn, bob, nil)
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		// 650ms RTT exceeds the 500ms outbound TokenRequest retransmit timer,
		// so Bob emits a duplicate Retry while Alice is awaiting SessionCreated.
		net_.SetLink(net_.Host("alice").Addr(), net_.Host("bob").Addr(), simnet.LinkConfig{Latency: 325 * time.Millisecond})
		net_.SetLink(net_.Host("bob").Addr(), net_.Host("alice").Addr(), simnet.LinkConfig{Latency: 325 * time.Millisecond})

		if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatalf("high-latency (>500ms RTT) SSU2 handshake failed: %v", err)
		}
		if !aliceManager.HasSession(bob.Hash()) {
			t.Fatal("high-latency SSU2 session not established")
		}
	})
}

func TestSSU2WipesDispatchBatchAndDroppedFragments(t *testing.T) {
	manager := &SSU2Manager{
		dispatchFree:   make(chan *ssu2DispatchBatch, 2),
		dispatchQueues: []chan *ssu2DispatchBatch{make(chan *ssu2DispatchBatch, 2)},
	}

	batch := &ssu2DispatchBatch{done: make(chan error, 1)}
	copy(batch.arena[:], []byte("sensitive-arena-plaintext"))
	batch.arenaUsed = uint16(len("sensitive-arena-plaintext"))
	owned := []byte("sensitive-owned-fragment-payload")
	batch.owned = append(batch.owned, owned)
	batch.count = 1
	batch.peer = foundation.Hash{7}

	manager.releaseDispatchBatch(batch)
	for i, b := range batch.arena[:len("sensitive-arena-plaintext")] {
		if b != 0 {
			t.Fatalf("releaseDispatchBatch left non-zero arena byte at %d: %x", i, b)
		}
	}
	for i, b := range owned {
		if b != 0 {
			t.Fatalf("releaseDispatchBatch left non-zero owned payload byte at %d: %x", i, b)
		}
	}

	// Verify clearIOBuffers drains and wipes queued dispatch batches too.
	queued := &ssu2DispatchBatch{done: make(chan error, 1)}
	copy(queued.arena[:], []byte("queued-secret-plaintext"))
	queued.arenaUsed = uint16(len("queued-secret-plaintext"))
	queuedOwned := []byte("queued-owned-secret")
	queued.owned = append(queued.owned, queuedOwned)
	queued.count = 1
	manager.dispatchQueues[0] <- queued

	manager.clearIOBuffers()
	if len(manager.dispatchFree) != 0 || len(manager.dispatchQueues[0]) != 0 {
		t.Fatalf("clearIOBuffers left undrained dispatch batches: free=%d queued=%d", len(manager.dispatchFree), len(manager.dispatchQueues[0]))
	}
	for i, b := range queued.arena[:len("queued-secret-plaintext")] {
		if b != 0 {
			t.Fatalf("clearIOBuffers left non-zero queued arena byte at %d: %x", i, b)
		}
	}
	for i, b := range queuedOwned {
		if b != 0 {
			t.Fatalf("clearIOBuffers left non-zero queued owned byte at %d: %x", i, b)
		}
	}

	// Verify dropFragmentLocked clears first and following fragment slices.
	first := []byte("secret-first-fragment")
	follow := []byte("secret-follow-fragment")
	sess := &ssu2TransportSession{
		fragments: map[uint32]*ssu2FragmentAssembly{
			42: {
				first:     first,
				following: map[uint8][]byte{1: follow},
				size:      len(first) + len(follow),
			},
		},
		fragmentBytes: len(first) + len(follow),
	}
	sess.fragmentMu.Lock()
	sess.dropFragmentLocked(42, sess.fragments[42])
	sess.fragmentMu.Unlock()
	for i, b := range first {
		if b != 0 {
			t.Fatalf("dropFragmentLocked left non-zero first fragment byte at %d: %x", i, b)
		}
	}
	for i, b := range follow {
		if b != 0 {
			t.Fatalf("dropFragmentLocked left non-zero follow fragment byte at %d: %x", i, b)
		}
	}
}

func TestSSU2AsyncSendDataAndBulkEgressPermitReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session := newSSU2SendTestHarness(t)
		manager.egressFree = make(chan *ssu2EgressSlot, 4)
		for range 4 {
			manager.egressFree <- &ssu2EgressSlot{done: make(chan error, 1)}
		}
		manager.egressQueue = make(chan *ssu2EgressSlot, 4)
		manager.bulkEgressPermits = make(chan struct{}, 2)
		manager.mu.Lock()
		manager.publishRuntimeLocked()
		manager.mu.Unlock()

		// Two async bulk sends succeed without waiting for egress completion.
		for i := range 2 {
			if err := manager.sendDataContext(t.Context(), session, bytes.Repeat([]byte{byte(i + 1)}, 16)); err != nil {
				t.Fatalf("async bulk send %d = %v", i, err)
			}
		}
		if got := len(manager.egressQueue); got != 2 {
			t.Fatalf("egressQueue = %d, want 2", got)
		}
		if got := len(manager.bulkEgressPermits); got != 2 {
			t.Fatalf("bulkEgressPermits = %d, want 2", got)
		}

		// Third bulk send blocks on bulkEgressPermits even though 2 egress slots remain free.
		thirdErr := make(chan error, 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			thirdErr <- manager.sendDataContext(ctx, session, bytes.Repeat([]byte{3}, 16))
		}()
		synctest.Wait()
		select {
		case err := <-thirdErr:
			t.Fatalf("third bulk send returned early: %v", err)
		default:
		}

		// Meanwhile an ACK (non-bulk) still immediately acquires one of the reserved slots.
		if err := manager.sendSessionDataQueued(session, bytes.Repeat([]byte{9}, 16), false); err != nil {
			t.Fatalf("reserved control send failed under bulk saturation: %v", err)
		}
		if got := len(manager.egressQueue); got != 3 {
			t.Fatalf("egressQueue after control send = %d, want 3", got)
		}

		// Completing one bulk slot recycles the slot AND releases its bulk permit,
		// unblocking the third bulk send.
		slot0 := <-manager.egressQueue
		manager.completeEgressSlots([]*ssu2EgressSlot{slot0}, 1, nil)
		synctest.Wait()
		if err := <-thirdErr; err != nil {
			t.Fatalf("unblocked third bulk send = %v", err)
		}
		// Drain remaining queued slots cleanly.
		for len(manager.egressQueue) > 0 {
			s := <-manager.egressQueue
			manager.completeEgressSlots([]*ssu2EgressSlot{s}, 1, nil)
		}
		if got := len(manager.bulkEgressPermits); got != 0 {
			t.Fatalf("bulkEgressPermits after full drain = %d, want 0", got)
		}
	})
}

func TestSSU2ShuffleRelaySlotsAcrossInterleavedBulk(t *testing.T) {
	bulk1 := &ssu2EgressSlot{relay: false, flow: 0, length: 101}
	bulk2 := &ssu2EgressSlot{relay: false, flow: 0, length: 102}
	flowA1 := &ssu2EgressSlot{relay: true, flow: 11, length: 1}
	flowA2 := &ssu2EgressSlot{relay: true, flow: 11, length: 2}
	flowB1 := &ssu2EgressSlot{relay: true, flow: 22, length: 3}
	flowB2 := &ssu2EgressSlot{relay: true, flow: 22, length: 4}

	sawReordered := false
	for range 64 {
		slots := []*ssu2EgressSlot{flowA1, bulk1, flowB1, flowA2, bulk2, flowB2}
		shuffleRelaySlots(slots)
		if slots[1] != bulk1 || slots[4] != bulk2 {
			t.Fatalf("shuffleRelaySlots moved non-relay bulk slots: [1]=%v [4]=%v", slots[1], slots[4])
		}
		// Per-flow relative order must be preserved across relay indices [0, 2, 3, 5].
		relays := []*ssu2EgressSlot{slots[0], slots[2], slots[3], slots[5]}
		idxA1, idxA2, idxB1, idxB2 := -1, -1, -1, -1
		for i, s := range relays {
			switch s {
			case flowA1:
				idxA1 = i
			case flowA2:
				idxA2 = i
			case flowB1:
				idxB1 = i
			case flowB2:
				idxB2 = i
			}
		}
		if idxA1 < 0 || idxA2 < 0 || idxB1 < 0 || idxB2 < 0 {
			t.Fatalf("missing relay slot: A=(%d,%d) B=(%d,%d)", idxA1, idxA2, idxB1, idxB2)
		}
		if idxA1 >= idxA2 || idxB1 >= idxB2 {
			t.Fatalf("per-flow order violated: A=(%d,%d) B=(%d,%d)", idxA1, idxA2, idxB1, idxB2)
		}
		if relays[0].flow == 22 {
			sawReordered = true
		}
	}
	if !sawReordered {
		t.Fatal("shuffleRelaySlots never reordered relay flows separated by non-relay bulk slots")
	}
}

func TestSSU2DedicatedWindowAndGlobalRetransmitPoolCap(t *testing.T) {
	var pool atomic.Int64
	fast := &ssu2TransportSession{retransmitPool: &pool}
	fast.initReliabilityProfile(ssu2MaximumNetworkMTU, true)
	defer fast.ReleaseSensitive()
	if got := fast.maxSendWindow(); got != ssu2DedicatedMaximumSendWindow {
		t.Fatalf("dedicatedFast maxSendWindow = %d, want %d", got, ssu2DedicatedMaximumSendWindow)
	}
	if got := fast.maxTrackedPackets(); got != ssu2DedicatedMaxTrackedPackets {
		t.Fatalf("dedicatedFast maxTrackedPackets = %d, want %d", got, ssu2DedicatedMaxTrackedPackets)
	}
	if got := pool.Load(); got != 0 {
		t.Fatalf("initial chunk 0 charged global pool %d, want 0", got)
	}

	std := &ssu2TransportSession{retransmitPool: &pool}
	std.initReliabilityProfile(ssu2MaximumNetworkMTU, false)
	defer std.ReleaseSensitive()
	if got := std.maxSendWindow(); got != ssu2MaximumSendWindow {
		t.Fatalf("standard maxSendWindow = %d, want %d", got, ssu2MaximumSendWindow)
	}
	if got := std.maxTrackedPackets(); got != ssu2MaxTrackedPackets {
		t.Fatalf("standard maxTrackedPackets = %d, want %d", got, ssu2MaxTrackedPackets)
	}

	// Fill 1024 slots on dedicatedFast (> 512 standard cap) and confirm pool accounting.
	fast.sendMu.Lock()
	for i := range 1024 {
		idx := fast.retainPayload([]byte("fast-payload"), time.Unix(1, 0))
		if idx < 0 {
			fast.sendMu.Unlock()
			t.Fatalf("dedicatedFast retainPayload failed at %d", i)
		}
		fast.recordSentPacketNumberLocked(idx, uint32(i+1))
	}
	charged := pool.Load()
	fast.sendMu.Unlock()
	if charged <= 0 {
		t.Fatalf("global retransmit pool not charged after growth: %d", charged)
	}

	// Saturate remaining pool budget and confirm further growth fails cleanly without spinning.
	pool.Store(ssu2MaxGlobalRetransmitBytes)
	fast.sendMu.Lock()
	if idx := fast.retainPayload([]byte("over-budget"), time.Unix(2, 0)); idx != -1 {
		fast.sendMu.Unlock()
		t.Fatalf("retainPayload succeeded despite exhausted global retransmit pool: idx=%d", idx)
	}
	fast.sendMu.Unlock()
	pool.Store(charged)

	// Releasing session refunds all dynamic retransmit bytes to zero.
	fast.ReleaseSensitive()
	if got := pool.Load(); got != 0 {
		t.Fatalf("global retransmit pool after ReleaseSensitive = %d, want 0", got)
	}
}

func TestSSU2AcknowledgePNTableReverseAdvanceAndWrapSafety(t *testing.T) {
	session := &ssu2TransportSession{pnHashSalt: 0xdeadbeef}
	session.initReliability(ssu2MaximumNetworkMTU)
	defer session.ReleaseSensitive()
	now := time.Unix(1_700_000_000, 0)

	// Test synthetic PN 0, high PN math.MaxUint32, and descending ranges.
	session.sendMu.Lock()
	idx0 := session.retainPayload([]byte("pn-zero"), now)
	session.recordSentPacketNumberLocked(idx0, 0)
	idxMax := session.retainPayload([]byte("pn-max"), now)
	session.recordSentPacketNumberLocked(idxMax, ^uint32(0))
	if !session.hasSentPacketLocked(0) || !session.hasSentPacketLocked(^uint32(0)) {
		session.sendMu.Unlock()
		t.Fatal("pnTable failed to index PN 0 or MaxUint32")
	}
	session.sendMu.Unlock()

	// Descending Spec 159 ranges acknowledging MaxUint32 and 0 simultaneously.
	session.acknowledge([]dataplanessu2.ACKRange{
		{Start: ^uint32(0), End: ^uint32(0)},
		{Start: 0, End: 0},
	}, now.Add(time.Millisecond))
	if got := session.sentCount(); got != 0 {
		t.Fatalf("sentCount after acking 0 and MaxUint32 = %d, want 0", got)
	}

	// Test descending multi-range advance + gap 3-dup-ACK fast retransmit.
	session.sendMu.Lock()
	for pn := uint32(10); pn <= 20; pn++ {
		idx := session.retainPayload([]byte("seq"), now)
		session.recordSentPacketNumberLocked(idx, pn)
	}
	session.sendMu.Unlock()

	// Ack 10..12 and 14..15 (leaving 13 as a gap), in descending Spec 159 order.
	fast := session.acknowledge([]dataplanessu2.ACKRange{
		{Start: 14, End: 15},
		{Start: 10, End: 12},
	}, now.Add(2*time.Millisecond))
	if fast {
		t.Fatal("fast retransmit triggered on first gap ACK")
	}
	session.sendMu.Lock()
	if session.minInFlightPN != 13 || session.maxInFlightPN != 20 {
		minPN, maxPN := session.minInFlightPN, session.maxInFlightPN
		session.sendMu.Unlock()
		t.Fatalf("in-flight bounds = [%d,%d], want [13,20]", minPN, maxPN)
	}
	session.sendMu.Unlock()

	// A third higher newly-acked packet (PN 16, after 14 and 15) triggers
	// 3-packet fast retransmit on gap PN 13; a subsequent ACK (PN 17) does not
	// re-trigger while the fast flag is already armed.
	fast = session.acknowledge([]dataplanessu2.ACKRange{{Start: 16, End: 16}}, now.Add(3*time.Millisecond))
	if !fast {
		t.Fatal("3 higher newly-acked packets failed to trigger fast retransmit on gap PN 13")
	}
	if session.acknowledge([]dataplanessu2.ACKRange{{Start: 17, End: 17}}, now.Add(4*time.Millisecond)) {
		t.Fatal("fast retransmit re-triggered while already armed on gap PN 13")
	}
}

func TestSSU2RetransmitACKRecoversBackedOffRTO(t *testing.T) {
	t.Run("latest_retransmit_acked", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		t0 := time.Unix(10, 0)
		tRetx := t0.Add(8 * time.Second)

		session.sendMu.Lock()
		session.rto = 8 * time.Second
		session.sendWindowBytes = 2 * ssu2MinimumNetworkMTU
		session.sendWindowRemaining = 0
		idx := session.retainPayload([]byte("retransmitted-latest"), t0)
		session.sentSlots[idx].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[idx].packetSize = ssu2MinimumNetworkMTU
		session.sentSlots[idx].attempts = 1
		session.sentSlots[idx].sentAtNano = ssu2MonoNano(tRetx)
		session.recordSentPacketNumberLocked(idx, 10)
		session.recordSentPacketNumberLocked(idx, 11)
		session.sendMu.Unlock()

		session.acknowledge([]dataplanessu2.ACKRange{{Start: 11, End: 11}}, tRetx.Add(20*time.Millisecond))
		session.sendMu.Lock()
		rto, rtt, win := session.rto, session.rtt, session.sendWindowBytes
		session.sendMu.Unlock()
		if rto != ssu2RetransmitInterval {
			t.Fatalf("RTO after latest retransmit ACK = %s, want %s", rto, ssu2RetransmitInterval)
		}
		if rtt != 20*time.Millisecond {
			t.Fatalf("RTT after latest retransmit ACK = %s, want 20ms", rtt)
		}
		if win != 2*ssu2MinimumNetworkMTU {
			t.Fatalf("window grew on retransmitted ACK: %d, want %d", win, 2*ssu2MinimumNetworkMTU)
		}
	})

	t.Run("spurious_retransmit_original_acked", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		t0 := time.Unix(20, 0)
		tRetx := t0.Add(time.Second)

		session.sendMu.Lock()
		session.rtt = 20 * time.Millisecond
		session.rttDeviation = 10 * time.Millisecond
		session.rto = 2 * time.Second
		idx := session.retainPayload([]byte("spurious-retransmit"), t0)
		session.sentSlots[idx].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[idx].packetSize = ssu2MinimumNetworkMTU
		session.sentSlots[idx].attempts = 1
		session.sentSlots[idx].sentAtNano = ssu2MonoNano(tRetx)
		session.recordSentPacketNumberLocked(idx, 20)
		session.recordSentPacketNumberLocked(idx, 21)
		session.sendMu.Unlock()

		// Original PN 20 arrives after a genuine 3s RTT jump; PN 21 is not ACKed.
		session.acknowledge([]dataplanessu2.ACKRange{{Start: 20, End: 20}}, t0.Add(3*time.Second))
		session.sendMu.Lock()
		rto, rtt := session.rto, session.rtt
		session.sendMu.Unlock()
		if rto <= ssu2RetransmitInterval {
			t.Fatalf("RTO after spurious retransmit with 3s RTT = %s, want > %s", rto, ssu2RetransmitInterval)
		}
		if rtt <= 20*time.Millisecond {
			t.Fatalf("RTT did not adapt upward on spurious retransmit ACK: %s", rtt)
		}
	})

	t.Run("middle_retransmit_acked_resets_backoff_without_mutating_rtt", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		t0 := time.Unix(30, 0)

		session.sendMu.Lock()
		session.rtt = 20 * time.Millisecond
		session.rttDeviation = 10 * time.Millisecond
		session.rto = 8 * time.Second
		idx := session.retainPayload([]byte("middle-retransmit"), t0)
		session.sentSlots[idx].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[idx].packetSize = ssu2MinimumNetworkMTU
		session.sentSlots[idx].attempts = 2
		session.sentSlots[idx].sentAtNano = ssu2MonoNano(t0.Add(5 * time.Second))
		session.recordSentPacketNumberLocked(idx, 30)
		session.recordSentPacketNumberLocked(idx, 31)
		session.recordSentPacketNumberLocked(idx, 32)
		session.sendMu.Unlock()

		session.acknowledge([]dataplanessu2.ACKRange{{Start: 31, End: 31}}, t0.Add(6*time.Second))
		session.sendMu.Lock()
		rto, rtt := session.rto, session.rtt
		session.sendMu.Unlock()
		if rto != ssu2RetransmitInterval {
			t.Fatalf("RTO after middle retransmit ACK = %s, want %s", rto, ssu2RetransmitInterval)
		}
		if rtt != 20*time.Millisecond {
			t.Fatalf("RTT mutated on middle retransmit ACK: %s, want 20ms", rtt)
		}
	})

	t.Run("forged_future_pn_does_not_trigger_fast_retransmit", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		t0 := time.Unix(40, 0)

		session.sendMu.Lock()
		idx := session.retainPayload([]byte("inflight"), t0)
		session.sentSlots[idx].windowBytes = ssu2MinimumNetworkMTU
		session.recordSentPacketNumberLocked(idx, 10)
		session.sendMu.Unlock()

		// Malicious peer ACKs unsent future PNs 100, 101, 102 without ACKing any live slot.
		for _, forged := range []uint32{100, 101, 102} {
			if fast := session.acknowledge([]dataplanessu2.ACKRange{{Start: forged, End: forged}}, t0.Add(time.Millisecond)); fast {
				t.Fatalf("forged future PN %d triggered fast retransmit", forged)
			}
		}
		session.sendMu.Lock()
		nacks := session.sentSlots[idx].nacks
		flags := session.sentSlots[idx].flags
		session.sendMu.Unlock()
		if nacks != 0 || flags&ssu2SentFlagFast != 0 {
			t.Fatalf("forged future PNs mutated live slot: nacks=%d flags=%d", nacks, flags)
		}
	})

	t.Run("keepalive_zero_window_recovers_rto", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		t0 := time.Unix(50, 0)
		tRetx := t0.Add(4 * time.Second)

		session.sendMu.Lock()
		session.rto = 8 * time.Second
		idx := session.retainPayload([]byte("keepalive"), t0)
		session.sentSlots[idx].windowBytes = 0 // non-congestion-controlled reliable packet
		session.sentSlots[idx].attempts = 1
		session.sentSlots[idx].sentAtNano = ssu2MonoNano(tRetx)
		session.recordSentPacketNumberLocked(idx, 50)
		session.recordSentPacketNumberLocked(idx, 51)
		session.sendMu.Unlock()

		session.acknowledge([]dataplanessu2.ACKRange{{Start: 51, End: 51}}, tRetx.Add(15*time.Millisecond))
		session.sendMu.Lock()
		rto, rtt := session.rto, session.rtt
		session.sendMu.Unlock()
		if rto != ssu2RetransmitInterval {
			t.Fatalf("keepalive retransmit ACK RTO = %s, want %s", rto, ssu2RetransmitInterval)
		}
		if rtt != 15*time.Millisecond {
			t.Fatalf("keepalive retransmit ACK RTT = %s, want 15ms", rtt)
		}
	})

	t.Run("per_slot_rto_prevents_sibling_storm", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliabilityProfile(ssu2MaximumNetworkMTU, true)
		defer session.ReleaseSensitive()
		t0 := time.Unix(60, 0)

		session.sendMu.Lock()
		session.rto = 2 * time.Second
		idxA := session.retainPayload([]byte("sibling-a"), t0)
		session.sentSlots[idxA].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[idxA].attempts = 1
		session.sentSlots[idxA].sentAtNano = ssu2MonoNano(t0)
		session.sentSlots[idxA].rtoMillis = encodeSlotRTOMillis(2 * time.Second)
		session.recordSentPacketNumberLocked(idxA, 60)
		session.recordSentPacketNumberLocked(idxA, 61)

		idxB := session.retainPayload([]byte("sibling-b"), t0)
		session.sentSlots[idxB].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[idxB].attempts = 1
		session.sentSlots[idxB].sentAtNano = ssu2MonoNano(t0)
		session.sentSlots[idxB].rtoMillis = encodeSlotRTOMillis(2 * time.Second)
		session.recordSentPacketNumberLocked(idxB, 62)
		session.recordSentPacketNumberLocked(idxB, 63)
		session.sendMu.Unlock()

		// ACKing sibling A at +100ms drops session.rto back to ~50ms, while
		// sibling B must keep its 2s snapshot deadline instead of expiring early.
		session.acknowledge([]dataplanessu2.ACKRange{{Start: 61, End: 61}}, t0.Add(100*time.Millisecond))
		session.sendMu.Lock()
		gotRTO := session.rto
		siblingDue := slotRTO(&session.sentSlots[idxB], session.rto)
		session.sendMu.Unlock()
		if gotRTO >= 500*time.Millisecond {
			t.Fatalf("dedicatedFast RTO did not recover: %s", gotRTO)
		}
		if siblingDue != 2*time.Second {
			t.Fatalf("sibling slot RTO = %s, want preserved 2s snapshot", siblingDue)
		}
	})

	t.Run("lost_ack_cumulative_samples_largest_pn_only", func(t *testing.T) {
		session := new(ssu2TransportSession)
		session.initReliability(ssu2MaximumNetworkMTU)
		defer session.ReleaseSensitive()
		t0 := time.Unix(70, 0)

		session.sendMu.Lock()
		// Old slot PN 70 whose ACK was lost 5s ago, retransmitted as PN 71.
		idxOld := session.retainPayload([]byte("old-lost-ack"), t0)
		session.sentSlots[idxOld].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[idxOld].attempts = 1
		session.sentSlots[idxOld].sentAtNano = ssu2MonoNano(t0.Add(2 * time.Second))
		session.recordSentPacketNumberLocked(idxOld, 70)
		session.recordSentPacketNumberLocked(idxOld, 71)
		// Fresh slot PN 72 sent at t0+5s.
		idxNew := session.retainPayload([]byte("fresh-packet"), t0.Add(5*time.Second))
		session.sentSlots[idxNew].windowBytes = ssu2MinimumNetworkMTU
		session.sentSlots[idxNew].attempts = 0
		session.sentSlots[idxNew].sentAtNano = ssu2MonoNano(t0.Add(5 * time.Second))
		session.recordSentPacketNumberLocked(idxNew, 72)
		session.sendMu.Unlock()

		// Cumulative ACK arrives at t0+5.020s covering {70} and {72}: must sample
		// ONLY largest newly acked PN 72 (20ms), NOT stale lost-ACK PN 70 (5.02s).
		session.acknowledge([]dataplanessu2.ACKRange{
			{Start: 72, End: 72},
			{Start: 70, End: 70},
		}, t0.Add(5*time.Second+20*time.Millisecond))
		session.sendMu.Lock()
		rtt, rto := session.rtt, session.rto
		session.sendMu.Unlock()
		if rtt != 20*time.Millisecond {
			t.Fatalf("cumulative ACK RTT = %s, want 20ms (largest newly acked PN only)", rtt)
		}
		if rto != ssu2RetransmitInterval {
			t.Fatalf("cumulative ACK RTO = %s, want %s", rto, ssu2RetransmitInterval)
		}
	})
}

func TestSSU2LossyLinkSustainsTrafficWithoutRTOStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, time.Minute, 5*time.Minute)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, 5*time.Minute)
		received := make(chan uint32, 64)
		ctx := t.Context()
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, ctx, bobManager, bobConn, bob, func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			received <- msg.Header.ID
			return nil
		})
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatal(err)
		}
		net_.Advance(20 * time.Millisecond)

		aliceAddr := aliceConn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		bobAddr := bobConn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		// Deterministic loss coprime with 3-dup-ACK fast retransmit (20% forward
		// data loss, ~14% reverse ACK loss) guarantees repeated RTO backoff
		// without phase-locking fast retransmissions onto DropEvery: 3 or random
		// 6-in-a-row drops exceeding ssu2MaxRetransmits.
		net_.SetLink(aliceAddr, bobAddr, simnet.LinkConfig{
			Latency:   2 * time.Millisecond,
			Jitter:    time.Millisecond,
			DropEvery: 5,
			DropProto: simnet.ProtoUDP,
		})
		net_.SetLink(bobAddr, aliceAddr, simnet.LinkConfig{
			Latency:   2 * time.Millisecond,
			Jitter:    time.Millisecond,
			DropEvery: 7,
			DropProto: simnet.ProtoUDP,
		})

		const total = 30
		body := bytes.Repeat([]byte{'m'}, 1100)
		for i := range total {
			msg := foundation.I2NPMessage{
				Header: foundation.I2NPHeader{
					Type:       foundation.I2NPData,
					ID:         uint32(1000 + i),
					Expiration: uint64(time.Now().Add(5 * time.Minute).UnixMilli()),
				},
				Payload: body,
			}
			var sendErr error
			for attempt := range 6 {
				sendCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				sendErr = aliceManager.Send(sendCtx, bob.Hash(), msg)
				cancel()
				if sendErr == nil {
					break
				}
				if !errors.Is(sendErr, ErrSSU2SendStalled) {
					t.Fatalf("lossy SSU2 send %d attempt %d unexpected error: %v", i, attempt, sendErr)
				}
				net_.Advance(200 * time.Millisecond)
			}
			if sendErr != nil {
				t.Fatalf("lossy SSU2 send %d stalled permanently: %v", i, sendErr)
			}
		}

		seen := make(map[uint32]struct{}, total)
		deadline := time.NewTimer(30 * time.Second)
		defer deadline.Stop()
		for len(seen) < total {
			select {
			case id := <-received:
				seen[id] = struct{}{}
			case <-deadline.C:
				t.Fatalf("received %d/%d messages over lossy SSU2 link", len(seen), total)
			}
		}
		// Drain trailing ACKs until Alice has zero unacknowledged packets in flight,
		// then confirm RTO recovered back to baseline rather than staying spiraled.
		aliceManager.mu.RLock()
		session := aliceManager.sessionsByPeer[bob.Hash()]
		aliceManager.mu.RUnlock()
		if session == nil {
			t.Fatal("alice SSU2 session vanished under loss")
		}
		for range 100 {
			if session.sentCount() == 0 {
				break
			}
			net_.Advance(200 * time.Millisecond)
		}
		if remaining := session.sentCount(); remaining != 0 {
			t.Fatalf("alice still had %d unacked packets after draining trailing ACKs", remaining)
		}
		session.sendMu.Lock()
		finalRTO, finalRTT, finalDev, finalClosing := session.rto, session.rtt, session.rttDeviation, session.closing
		session.sendMu.Unlock()
		if finalClosing || finalRTO != ssu2RetransmitInterval {
			t.Fatalf("final SSU2 RTO after lossy burst = %s (rtt=%s dev=%s closing=%t), want recovered %s", finalRTO, finalRTT, finalDev, finalClosing, ssu2RetransmitInterval)
		}
	})
}

// TestSSU2LossyMultiFragmentBurstsAvoidOneMTUCollapse exercises 3-cell
// TunnelData bursts under a 500ms transit-like send timeout over a lossy UDP
// link (20% forward / ~14% reverse deterministic loss, coprime with 3-dup-ACK
// fast retransmit so RTO timeouts fire deterministically without random
// 6-in-a-row evictions). Verifies that cwnd contracts on loss, never collapses
// below 2*ssu2MinimumNetworkMTU, conserves exact in-flight bytes against
// sendWindowBytes, and keeps delivering multi-fragment bursts.
func TestSSU2LossyMultiFragmentBurstsAvoidOneMTUCollapse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceConn := newSSU2SimConn(t, net_, "alice")
		bobConn := newSSU2SimConn(t, net_, "bob")
		aliceAddr := aliceConn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		bobAddr := bobConn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceConn.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		aliceManager := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, time.Minute, 5*time.Minute)
		bobManager := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, time.Minute, 5*time.Minute)
		var (
			deliveredMu  sync.Mutex
			deliveredIDs = make(map[uint32]struct{}, 64)
		)
		ctx := t.Context()
		startSSU2SimManager(t, ctx, aliceManager, aliceConn, alice, nil)
		startSSU2SimManager(t, ctx, bobManager, bobConn, bob, func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			deliveredMu.Lock()
			deliveredIDs[msg.Header.ID] = struct{}{}
			deliveredMu.Unlock()
			return nil
		})
		t.Cleanup(func() {
			closeSSU2LiveManager(t, aliceManager)
			closeSSU2LiveManager(t, bobManager)
		})

		if err := aliceManager.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatal(err)
		}
		net_.Advance(20 * time.Millisecond)

		aliceManager.mu.RLock()
		session := aliceManager.sessionsByPeer[bob.Hash()]
		aliceManager.mu.RUnlock()
		if session == nil {
			t.Fatal("alice SSU2 session missing")
		}

		// Deterministic coprime UDP loss (20% forward, ~14% reverse) ensures
		// repeated RTOs without scheduling-sensitive random 6-in-a-row drops.
		net_.SetLink(aliceAddr, bobAddr, simnet.LinkConfig{
			Latency:   2 * time.Millisecond,
			Jitter:    time.Millisecond,
			DropEvery: 5,
			DropProto: simnet.ProtoUDP,
		})
		net_.SetLink(bobAddr, aliceAddr, simnet.LinkConfig{
			Latency:   2 * time.Millisecond,
			Jitter:    time.Millisecond,
			DropEvery: 7,
			DropProto: simnet.ProtoUDP,
		})

		const (
			spacedBursts  = 8
			pacedBursts   = 6
			fragsPerBurst = 3
			transitBudget = 500 * time.Millisecond
		)
		body := bytes.Repeat([]byte{'t'}, foundation.I2NPTunnelDataMessageLen)
		completedBursts := 0
		sentCells := 0
		minObservedWindow := ssu2MaximumSendWindow
		maxObservedWindow := 0
		sawContraction := false
		prevSampledWindow := 0
		nextID := uint32(5000)

		sampleAndCheckWindow := func() {
			session.sendMu.Lock()
			defer session.sendMu.Unlock()
			win := session.sendWindowBytes
			rem := session.sendWindowRemaining
			trackedBytes := 0
			for w := range session.inUseMask {
				mask := session.inUseMask[w]
				base := w * 64
				for mask != 0 {
					bit := bits.TrailingZeros64(mask)
					mask &= mask - 1
					trackedBytes += int(session.sentSlots[base+bit].windowBytes)
				}
			}
			if win-rem != trackedBytes {
				t.Fatalf("window accounting drift: win(%d) - rem(%d) = %d != trackedBytes(%d)", win, rem, win-rem, trackedBytes)
			}
			if rem > win {
				t.Fatalf("sendWindowRemaining(%d) exceeded sendWindowBytes(%d)", rem, win)
			}
			if win < minObservedWindow {
				minObservedWindow = win
			}
			if win > maxObservedWindow {
				maxObservedWindow = win
			}
			if prevSampledWindow > 0 && win < prevSampledWindow {
				sawContraction = true
			}
			prevSampledWindow = win
		}

		runBurst := func(pause time.Duration) {
			burstOK := true
			for range fragsPerBurst {
				msg := foundation.I2NPMessage{
					Header: foundation.I2NPHeader{
						Type:       foundation.I2NPTunnelData,
						ID:         nextID,
						Expiration: uint64(time.Now().Add(5 * time.Minute).UnixMilli()),
					},
					Payload: body,
				}
				nextID++
				sendCtx, cancel := context.WithTimeout(ctx, transitBudget)
				sendErr := aliceManager.Send(sendCtx, bob.Hash(), msg)
				cancel()
				if sendErr != nil {
					if !errors.Is(sendErr, context.DeadlineExceeded) && !errors.Is(sendErr, ErrSSU2SendStalled) {
						t.Fatalf("unexpected lossy burst send error: %v", sendErr)
					}
					sampleAndCheckWindow()
					burstOK = false
					break
				}
				sentCells++
				sampleAndCheckWindow()
			}
			if burstOK {
				completedBursts++
			}
			net_.Advance(pause)
			sampleAndCheckWindow()
		}

		// Phase 1: Spaced bursts (2s apart) force RTO timeouts between bursts.
		for range spacedBursts {
			runBurst(2 * time.Second)
		}
		// Phase 2: Tightly paced bursts (10ms apart) overlap in-flight cells
		// across loss/contraction boundaries to verify in-flight conservation.
		for range pacedBursts {
			runBurst(10 * time.Millisecond)
		}

		for range 100 {
			if session.sentCount() == 0 {
				break
			}
			net_.Advance(200 * time.Millisecond)
		}
		if remaining := session.sentCount(); remaining != 0 {
			t.Fatalf("alice still had %d unacked cells after draining trailing ACKs", remaining)
		}
		sampleAndCheckWindow()

		if !aliceManager.HasSession(bob.Hash()) {
			t.Fatal("alice SSU2 session vanished during lossy bursts")
		}
		if minObservedWindow < 2*ssu2MinimumNetworkMTU {
			t.Fatalf("minimum observed SSU2 send window = %d, want >= %d (2*minMTU)", minObservedWindow, 2*ssu2MinimumNetworkMTU)
		}
		if !sawContraction {
			t.Fatalf("expected congestion contraction under loss (min=%d max=%d)", minObservedWindow, maxObservedWindow)
		}
		const totalBursts = spacedBursts + pacedBursts
		if completedBursts < totalBursts/2 {
			t.Fatalf("only %d/%d 3-fragment TunnelData bursts completed within %s under loss (minWindow=%d)", completedBursts, totalBursts, transitBudget, minObservedWindow)
		}
		session.sendMu.Lock()
		retransmitted := session.packetsRetransmitted
		finalWin, finalRem := session.sendWindowBytes, session.sendWindowRemaining
		session.sendMu.Unlock()
		if retransmitted == 0 {
			t.Fatal("loss model did not trigger any SSU2 retransmissions")
		}
		if finalRem != finalWin {
			t.Fatalf("post-drain idle window mismatch: rem=%d win=%d", finalRem, finalWin)
		}
		deliveredMu.Lock()
		uniqueDelivered := len(deliveredIDs)
		deliveredMu.Unlock()
		if uniqueDelivered != sentCells {
			t.Fatalf("receiver delivered %d/%d distinct admitted TunnelData cells", uniqueDelivered, sentCells)
		}
		t.Logf("lossy 3-cell bursts: completed=%d/%d sent=%d uniqueDelivered=%d minWindow=%d maxWindow=%d retransmitted=%d",
			completedBursts, totalBursts, sentCells, uniqueDelivered, minObservedWindow, maxObservedWindow, retransmitted)
	})
}
