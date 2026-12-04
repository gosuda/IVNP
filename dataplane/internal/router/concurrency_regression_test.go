package router

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/pool"
)

func TestDomainRouteTableRetiresDrainingSlotsAndRejectsRetiredNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := NewDomainRouteTable(DomainRouteTableConfig{MaxRemotes: 2})
		remote := foundation.Hash{1}
		exec1 := &PreparedRouteSender{}
		exec2 := &PreparedRouteSender{}

		table.InstallSlot(remote, "netA", exec1, true)
		// Simulate an in-flight SendTunnel holding active.Add(1) on slot1.
		table.mu.Lock()
		slot1, _ := table.remotes[remote].findSlot("netA")
		slot1.active.Add(1)
		table.mu.Unlock()

		// Replacing slot1 detaches it into table.retiring and blocks on slot1.drain().
		replaceDone := make(chan struct{})
		go func() {
			table.InstallSlot(remote, "netA", exec2, true)
			close(replaceDone)
		}()
		synctest.Wait()

		// RetireSlot("netA") must also wait for the already-detached slot1 in
		// table.retiring before returning, and mark "netA" permanently retired.
		retireDone := make(chan struct{})
		go func() {
			table.RetireSlot("netA")
			close(retireDone)
		}()
		synctest.Wait()

		select {
		case <-retireDone:
			t.Fatal("RetireSlot returned before detached retiring slot drained")
		default:
		}

		slot1.active.Done()
		<-replaceDone
		<-retireDone

		// Late asyncPrepare must not reinstall a retired network.
		table.InstallSlot(remote, "netA", exec2, true)
		table.mu.RLock()
		_, exists := table.remotes[remote]
		table.mu.RUnlock()
		if exists {
			t.Fatal("InstallSlot reinstalled a network previously retired by RetireSlot")
		}
	})
}

func TestDestinationSessionSubscribeBoundedReturnsErrClosedAfterShutdown(t *testing.T) {
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewDestinationManager()
	sess, err := mgr.Create(DestinationSessionConfig{
		Streaming: dataplanestreamingtunnel.TunnelNetworkConfig{
			Destination: local,
			Sender:      &destinationFabric{targets: make(map[foundation.Hash]*DestinationManager)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = sess.SubscribeBounded(destination.DestinationRoute{Protocol: 17}, 4, 1024, nil)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SubscribeBounded after Close error = %v, want %v", err, net.ErrClosed)
	}
}

func TestPreparedRouteSenderWakesLimiterAndScratchOnRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := uint64(1_000)
		limiter, err := NewDestinationBandwidthLimiter(DestinationBandwidthConfig{
			RateBytesPerSecond: 10,
			BurstBytes:         10,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Exhaust burst so the next waitWithCancel blocks on token refill.
		if err := limiter.Wait(context.Background(), 10); err != nil {
			t.Fatal(err)
		}
		closedCh := make(chan struct{})
		limiterErr := make(chan error, 1)
		go func() {
			limiterErr <- limiter.waitWithCancel(context.Background(), closedCh, 10)
		}()
		synctest.Wait()
		select {
		case err := <-limiterErr:
			t.Fatalf("waitWithCancel returned early: %v", err)
		default:
		}
		close(closedCh)
		if err := <-limiterErr; !errors.Is(err, ErrDataPlaneConfig) {
			t.Fatalf("waitWithCancel after close = %v, want %v", err, ErrDataPlaneConfig)
		}

		// Also verify acquireSendPermit wakes immediately when closedCh closes.
		gate := make(chan struct{}, 1)
		gate <- struct{}{} // full -> blocks acquireSendPermit
		s := &PreparedRouteSender{
			now:      func() uint64 { return now },
			closedCh: make(chan struct{}),
			sendGate: gate,
		}
		permitErr := make(chan error, 1)
		go func() {
			s.lifecycleMu.RLock()
			_, err := s.acquireSendPermit(context.Background())
			s.lifecycleMu.RUnlock()
			permitErr <- err
		}()
		synctest.Wait()
		select {
		case err := <-permitErr:
			t.Fatalf("acquireSendPermit returned early: %v", err)
		default:
		}
		close(s.closedCh)
		if err := <-permitErr; !errors.Is(err, ErrDataPlaneConfig) {
			t.Fatalf("acquireSendPermit after close = %v, want %v", err, ErrDataPlaneConfig)
		}
	})
}

func TestVQUICReassemblyRejectsOverlappingChunks(t *testing.T) {
	sess := &vquicSession{
		reassembly: make(map[uint32]*vquicReassemblyEntry),
	}
	nowNano := monoTimeNano(time.Unix(100, 0), time.Time{})
	sess.mu.Lock()
	defer sess.mu.Unlock()

	if out, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
		MsgID: 1, Offset: 0, TotalLen: 12, Data: []byte("AAAA"),
	}, nowNano); out != nil {
		out.ReleaseSensitive()
		t.Fatal("premature reassembly after first chunk")
	}
	// Overlapping chunk [2, 6) must be ignored without corrupting [0, 4) or
	// inflating entry.received.
	if out, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
		MsgID: 1, Offset: 2, TotalLen: 12, Data: []byte("XXXX"),
	}, nowNano); out != nil {
		out.ReleaseSensitive()
		t.Fatal("overlapping chunk completed reassembly")
	}
	// Duplicate chunk [0, 4) and empty chunk must also be ignored.
	if out, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
		MsgID: 1, Offset: 0, TotalLen: 12, Data: []byte("YYYY"),
	}, nowNano); out != nil {
		out.ReleaseSensitive()
		t.Fatal("duplicate chunk completed reassembly")
	}
	if out, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
		MsgID: 1, Offset: 4, TotalLen: 12, Data: nil,
	}, nowNano); out != nil {
		out.ReleaseSensitive()
		t.Fatal("empty chunk completed reassembly")
	}
	// Supply remaining disjoint chunks out of order: [8, 12) then [4, 8).
	if out, _ := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
		MsgID: 1, Offset: 8, TotalLen: 12, Data: []byte("CCCC"),
	}, nowNano); out != nil {
		out.ReleaseSensitive()
		t.Fatal("premature reassembly before middle chunk")
	}
	lease, gotLen := reassembleVQUICChunkLocked(sess, dataplanevquic.I2NPChunk{
		MsgID: 1, Offset: 4, TotalLen: 12, Data: []byte("BBBB"),
	}, nowNano)
	if lease == nil {
		t.Fatal("expected completed reassembly lease")
	}
	defer lease.ReleaseSensitive()
	got, ok := lease.Bytes(gotLen)
	if !ok || !bytes.Equal(got, []byte("AAAABBBBCCCC")) {
		t.Fatalf("reassembled payload = %q (ok=%t), want %q", got, ok, "AAAABBBBCCCC")
	}
}

func TestSSU2ReleaseSendReservationRejectsStaleGeneration(t *testing.T) {
	session := new(ssu2TransportSession)
	session.initReliability(ssu2MaximumNetworkMTU)
	defer session.ReleaseSensitive()

	now := time.Unix(10, 0)
	session.sendMu.Lock()
	firstIdx := session.retainPayload([]byte("packet-1"), now)
	firstGen := session.sentSlots[firstIdx].gen
	session.sentSlots[firstIdx].windowBytes = 100
	session.recordSentPacketNumberLocked(firstIdx, 1)
	session.sendWindowRemaining -= 100
	session.sendMu.Unlock()

	// Packet 1 is ACKed, releasing the slot and crediting windowBytes.
	session.acknowledge([]dataplanessu2.ACKRange{{Start: 1, End: 1}}, now.Add(time.Millisecond))

	// A second packet immediately reuses the exact same ssu2SentSlot index.
	session.sendMu.Lock()
	secondIdx := session.retainPayload([]byte("packet-2"), now.Add(2*time.Millisecond))
	if secondIdx != firstIdx {
		session.sendMu.Unlock()
		t.Fatal("expected slot reuse for ABA regression test")
	}
	if session.sentSlots[secondIdx].gen == firstGen {
		session.sendMu.Unlock()
		t.Fatal("reused slot kept stale generation")
	}
	session.sentSlots[secondIdx].windowBytes = 200
	session.recordSentPacketNumberLocked(secondIdx, 2)
	session.sendWindowRemaining -= 200
	windowBeforeStaleRollback := session.sendWindowRemaining

	// Stale rollback from packet 1 must not release packet 2 or double-credit window.
	session.releaseSendReservationLocked(firstIdx, firstGen, 100)
	if !session.isSentSlotInUseLocked(secondIdx) || !session.hasSentPacketLocked(2) {
		session.sendMu.Unlock()
		t.Fatal("stale releaseSendReservationLocked corrupted reused slot")
	}
	if session.sendWindowRemaining != windowBeforeStaleRollback {
		got := session.sendWindowRemaining
		session.sendMu.Unlock()
		t.Fatalf("stale releaseSendReservationLocked double-credited window: got %d, want %d", got, windowBeforeStaleRollback)
	}
	session.sendMu.Unlock()
}

func TestSharedPortMuxCloseDrainsAndRejectsClosedCID(t *testing.T) {
	// 1. sharedStreamListener Close + concurrent enqueue closes every conn.
	ln := &sharedStreamListener{
		acceptCh: make(chan net.Conn, 8),
		closeCh:  make(chan struct{}),
	}
	var peers []net.Conn
	var wg sync.WaitGroup
	for range 8 {
		c1, c2 := net.Pipe()
		peers = append(peers, c2)
		wg.Add(1)
		go func(conn net.Conn) {
			defer wg.Done()
			ln.enqueue(conn)
		}(c1)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	for i, peer := range peers {
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if _, err := peer.Read(b[:]); err == nil {
			t.Fatalf("peer %d remained open after listener Close", i)
		}
		_ = peer.Close()
	}

	// 2. sharedUDPSocket Close + concurrent enqueue releases every slab lease,
	//    and registerVQUICCID rejects a closed route under shard.mu.
	binding := &sharedUDPBinding{}
	for i := range binding.vquicShards {
		binding.vquicShards[i].entries = make(map[[dataplanevquic.ConnIDLen]byte]*vquicCIDEntry)
	}
	sock := &sharedUDPSocket{
		protocol: UDPProtocolVQUIC,
		rx:       make(chan sharedUDPPacket, 4),
		closeCh:  make(chan struct{}),
	}
	var udpWG sync.WaitGroup
	for range 4 {
		lease, ok := pool.AcquireLease(64)
		if !ok {
			t.Fatal("AcquireLease failed")
		}
		udpWG.Add(1)
		go func(l *pool.Lease) {
			defer udpWG.Done()
			sock.enqueue(sharedUDPPacket{lease: l, n: 64, remote: netip.MustParseAddrPort("127.0.0.1:9999")})
		}(lease)
	}
	if err := sock.Close(); err != nil {
		t.Fatal(err)
	}
	udpWG.Wait()

	var cid [dataplanevquic.ConnIDLen]byte
	cid[0] = 0x5a
	binding.registerVQUICCID(cid, sock)
	if got := binding.lookupVQUICCID(cid); got != nil {
		t.Fatal("registerVQUICCID installed entry for closed route")
	}
}
