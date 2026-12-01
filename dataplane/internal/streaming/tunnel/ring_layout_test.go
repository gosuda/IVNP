package streamingtunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	"gosuda.org/ivnp/foundation"
)

func structPtrSpan(t reflect.Type) uintptr {
	var maxEnd uintptr
	var walk func(typ reflect.Type, base uintptr)
	walk = func(typ reflect.Type, base uintptr) {
		switch typ.Kind() {
		case reflect.Pointer, reflect.Chan, reflect.Map, reflect.Func, reflect.UnsafePointer:
			if end := base + typ.Size(); end > maxEnd {
				maxEnd = end
			}
		case reflect.String:
			// string header: {data *byte, len int}; pointer at base+0..base+ptrSize
			if end := base + reflect.TypeFor[*byte]().Size(); end > maxEnd {
				maxEnd = end
			}
		case reflect.Slice:
			// slice header: {data *T, len int, cap int}; pointer at base+0..base+ptrSize
			if end := base + reflect.TypeFor[*byte]().Size(); end > maxEnd {
				maxEnd = end
			}
		case reflect.Interface:
			if end := base + typ.Size(); end > maxEnd {
				maxEnd = end
			}
		case reflect.Array:
			if typ.Len() == 0 {
				return
			}
			elem := typ.Elem()
			elemSpan := structPtrSpan(elem)
			if elemSpan == 0 {
				return
			}
			lastElemBase := base + uintptr(typ.Len()-1)*elem.Size()
			if end := lastElemBase + elemSpan; end > maxEnd {
				maxEnd = end
			}
		case reflect.Struct:
			for i := range typ.NumField() {
				f := typ.Field(i)
				walk(f.Type, base+f.Offset)
			}
		}
	}
	walk(t, 0)
	return maxEnd
}

func TestStructLayoutsAndGCScanSpan(t *testing.T) {
	if reflect.TypeFor[*byte]().Size() != 8 {
		t.Skip("layout assertions assume 64-bit pointer size")
	}

	pendingMetaType := reflect.TypeFor[pendingMeta]()
	if got := pendingMetaType.Size(); got != 16 {
		t.Fatalf("pendingMeta size = %d, want 16", got)
	}
	if got := structPtrSpan(pendingMetaType); got != 0 {
		t.Fatalf("pendingMeta ptrSpan = %d, want 0 (noscan)", got)
	}

	reorderedSlotType := reflect.TypeFor[reorderedSlot]()
	if got := reorderedSlotType.Size(); got != 16 {
		t.Fatalf("reorderedSlot size = %d, want 16", got)
	}
	if got := structPtrSpan(reorderedSlotType); got != 8 {
		t.Fatalf("reorderedSlot ptrSpan = %d, want 8", got)
	}

	readChunkType := reflect.TypeFor[readChunk]()
	if got := readChunkType.Size(); got != 16 {
		t.Fatalf("readChunk size = %d, want 16", got)
	}
	if got := structPtrSpan(readChunkType); got != 8 {
		t.Fatalf("readChunk ptrSpan = %d, want 8", got)
	}

	profileType := reflect.TypeFor[StreamingProfile]()
	if got := profileType.Size(); got != 56 {
		t.Fatalf("StreamingProfile size = %d, want 56", got)
	}
	if got := structPtrSpan(profileType); got != 0 {
		t.Fatalf("StreamingProfile ptrSpan = %d, want 0", got)
	}

	connType := reflect.TypeFor[tunnelConn]()
	connSize := connType.Size()
	connPtrSpan := structPtrSpan(connType)
	var connPad uintptr
	var prevEnd uintptr
	for i := range connType.NumField() {
		f := connType.Field(i)
		if f.Offset > prevEnd {
			connPad += f.Offset - prevEnd
			t.Logf("tunnelConn pad before %s: %dB (off=%d size=%d)", f.Name, f.Offset-prevEnd, f.Offset, f.Type.Size())
		}
		prevEnd = f.Offset + f.Type.Size()
	}
	t.Logf("tunnelConn: size=%dB ptrSpan=%dB interiorPad=%dB tailPad=%dB", connSize, connPtrSpan, connPad, connSize-prevEnd)
	if connSize > 408 {
		t.Fatalf("hot tunnelConn size = %dB, want <= 408B", connSize)
	}
	if connPtrSpan > 184 {
		t.Fatalf("hot tunnelConn ptrSpan = %dB, want <= 184B", connPtrSpan)
	}
	if connPad != 0 {
		t.Fatalf("hot tunnelConn interiorPad = %dB, want 0", connPad)
	}

	netType := reflect.TypeFor[TunnelNetwork]()
	netSize := netType.Size()
	netPtrSpan := structPtrSpan(netType)
	var netPad uintptr
	prevEnd = 0
	for i := range netType.NumField() {
		f := netType.Field(i)
		if f.Offset > prevEnd {
			netPad += f.Offset - prevEnd
		}
		prevEnd = f.Offset + f.Type.Size()
	}
	t.Logf("TunnelNetwork: size=%dB ptrSpan=%dB interiorPad=%dB tailPad=%dB (noscan tail=%dB)", netSize, netPtrSpan, netPad, netSize-prevEnd, netSize-netPtrSpan)
	if netPad != 0 {
		t.Fatalf("TunnelNetwork interiorPad = %dB, want 0", netPad)
	}
	if netSize-netPtrSpan < 200 {
		t.Fatalf("TunnelNetwork noscan tail = %dB, want >= 200B", netSize-netPtrSpan)
	}

	schedRetryType := reflect.TypeFor[scheduledRetry]()
	if got := schedRetryType.Size(); got != 16 {
		t.Fatalf("scheduledRetry size = %d, want 16", got)
	}
	if got := structPtrSpan(schedRetryType); got != 8 {
		t.Fatalf("scheduledRetry ptrSpan = %d, want 8", got)
	}
}

// +checklocksignore
func TestPendingRingWraparoundGrowthAndOldestTracking(t *testing.T) {
	network := &TunnelNetwork{retransmit: time.Second, maxRetries: 4, readCapacity: 8}
	conn := network.newConn(1, 2, foundation.Hash{1}, foundation.Identity{}, 10, 20, true)
	defer conn.abort(false)

	baseSeq := uint32(0xFFFFFFF0)
	baseNano := network.now()
	leases := make([]*wireLease, 40)
	for i := range leases {
		seq := baseSeq + uint32(i)
		wire, lease := leaseWire([]byte{byte(i), byte(seq)})
		leases[i] = lease
		conn.putPendingLocked(seq, uint16(len(wire)), lease, baseNano+int64(i)*int64(time.Millisecond), false)
	}
	if int(conn.pendingCount) != len(leases) {
		t.Fatalf("pendingCount = %d, want %d", conn.pendingCount, len(leases))
	}
	if len(conn.pendingMeta) != 64 {
		t.Fatalf("pendingMeta cap = %d, want 64", len(conn.pendingMeta))
	}
	if conn.oldestSentNano != baseNano {
		t.Fatalf("oldestSentNano = %d, want %d", conn.oldestSentNano, baseNano)
	}
	if got, want := conn.retryDueLocked(), baseNano+int64(time.Second); got != want {
		t.Fatalf("retryDueLocked = %d, want %d", got, want)
	}

	// Selectively ACK through baseSeq+19 while NACKing baseSeq+0 and baseSeq+5.
	var nackBuf [8]byte
	binary.BigEndian.PutUint32(nackBuf[0:4], baseSeq)
	binary.BigEndian.PutUint32(nackBuf[4:8], baseSeq+5)
	conn.acknowledgeLocked(baseSeq+19, nackBuf[:], baseNano+int64(50*time.Millisecond))
	if conn.pendingBase != baseSeq {
		t.Fatalf("pendingBase = %#x, want %#x", conn.pendingBase, baseSeq)
	}
	if !conn.hasPendingLocked(baseSeq) || !conn.hasPendingLocked(baseSeq+5) {
		t.Fatal("NACKed packets missing from pending ring")
	}
	if conn.hasPendingLocked(baseSeq+1) || conn.hasPendingLocked(baseSeq+19) {
		t.Fatal("ACKed packets still present in pending ring")
	}
	if leases[1].slab != nil || leases[19].slab != nil {
		t.Fatal("ACKed packet wire leases were not released")
	}
	// Oldest is still baseSeq (sent at baseNano).
	if conn.oldestSentNano != baseNano {
		t.Fatalf("oldestSentNano after partial ACK = %d, want %d", conn.oldestSentNano, baseNano)
	}

	// Trigger fast retransmit on baseSeq and baseSeq+5 on the 3rd NACK.
	conn.acknowledgeLocked(baseSeq+19, nackBuf[:], baseNano+int64(60*time.Millisecond))
	retransmitTime := baseNano + int64(70*time.Millisecond)
	resends := conn.acknowledgeLocked(baseSeq+19, nackBuf[:], retransmitTime)
	if len(resends) != 2 {
		t.Fatalf("fast retransmit count = %d, want 2", len(resends))
	}
	if resends[0].wire[0] != 0 || resends[1].wire[0] != 5 {
		t.Fatalf("fast retransmit payloads = %x, %x; want 0, 5", resends[0].wire, resends[1].wire)
	}
	for _, r := range resends {
		r.lease.release()
	}
	// After baseSeq and baseSeq+5 moved their sentNano to baseNano+70ms, the
	// oldest unacked packet is baseSeq+20 (sent at baseNano+20ms).
	wantOldest := baseNano + int64(20*time.Millisecond)
	if conn.oldestSentNano != wantOldest {
		t.Fatalf("oldestSentNano after head retransmit = %d, want %d", conn.oldestSentNano, wantOldest)
	}

	// ACK through the wraparound boundary (baseSeq+25 = 0x00000009).
	conn.acknowledgeLocked(baseSeq+25, nil, baseNano+int64(80*time.Millisecond))
	if conn.pendingBase != baseSeq+26 {
		t.Fatalf("pendingBase after wraparound ACK = %#x, want %#x", conn.pendingBase, baseSeq+26)
	}
	wantOldest = baseNano + int64(26*time.Millisecond)
	if conn.oldestSentNano != wantOldest {
		t.Fatalf("oldestSentNano after wraparound ACK = %d, want %d", conn.oldestSentNano, wantOldest)
	}

	// Delete the oldest and highest remaining packets explicitly.
	conn.deletePendingLocked(baseSeq + 26)
	conn.deletePendingLocked(baseSeq + 39)
	if conn.pendingBase != baseSeq+27 || conn.pendingEnd != baseSeq+39 {
		t.Fatalf("bounds after delete = [%#x, %#x), want [%#x, %#x)", conn.pendingBase, conn.pendingEnd, baseSeq+27, baseSeq+39)
	}
	if conn.oldestSentNano != baseNano+int64(27*time.Millisecond) {
		t.Fatalf("oldestSentNano after deleting head = %d, want %d", conn.oldestSentNano, baseNano+int64(27*time.Millisecond))
	}

	// Abort releases every remaining wire lease.
	conn.abort(false)
	for i, l := range leases {
		if l.slab != nil {
			t.Fatalf("lease %d still retained after abort", i)
		}
	}
}

// +checklocksignore
func TestReorderedRingWraparoundZeroCopyDrainAndAbortCleanup(t *testing.T) {
	network := &TunnelNetwork{retransmit: time.Second, maxRetries: 4, readCapacity: 16}
	conn := network.newConn(1, 2, foundation.Hash{2}, foundation.Identity{}, 10, 20, true)
	defer conn.abort(false)

	// Position expect near uint32 wraparound.
	conn.expect = 0xFFFFFFFD
	// Arrive out of order: 0xFFFFFFFF, 0x00000000, 0x00000001 (with CLOSE), 0xFFFFFFFE.
	for _, pkt := range []Packet{
		{Sequence: 0xFFFFFFFF, Payload: []byte("cc")},
		{Sequence: 0x00000000, Payload: []byte("dd")},
		{Sequence: 0x00000001, Payload: []byte("ee"), Flags: FlagClose},
		{Sequence: 0xFFFFFFFE, Payload: []byte("bb")},
	} {
		needACK, sendReset, immediateACK, _ := conn.handleSequenceLocked(pkt)
		if !needACK || sendReset || !immediateACK {
			t.Fatalf("handleSequenceLocked(%#x) = (%t,%t,%t), want (true,false,true)", pkt.Sequence, needACK, sendReset, immediateACK)
		}
	}
	var nackBuf [255 * 4]byte
	through, nacks := conn.acknowledgmentsLocked(nackBuf[:])
	if through != 0x00000001 {
		t.Fatalf("AckThrough across wraparound = %#x, want 0x1", through)
	}
	if len(nacks) != 4 || binary.BigEndian.Uint32(nacks) != 0xFFFFFFFD {
		t.Fatalf("NACKs across wraparound = %x, want [0xfffffffd]", nacks)
	}

	// Capture lease pointers in reordered before draining to prove zero-copy transfer.
	mask := uint32(len(conn.reordered) - 1)
	leaseB := conn.reordered[0xFFFFFFFE&mask].lease
	leaseC := conn.reordered[0xFFFFFFFF&mask].lease
	if leaseB == nil || leaseC == nil {
		t.Fatal("reordered slots missing leases")
	}

	// Fill the missing head packet 0xFFFFFFFD -> drains all 5 packets into readRing.
	needACK, sendReset, _, _ := conn.handleSequenceLocked(Packet{Sequence: 0xFFFFFFFD, Payload: []byte("aa")})
	if !needACK || sendReset {
		t.Fatalf("head fill handleSequenceLocked = (%t,%t), want (true,false)", needACK, sendReset)
	}
	if conn.expect != 0x00000002 || conn.reorderedCount != 0 {
		t.Fatalf("after drain: expect=%#x reorderedCount=%d, want 0x2 and 0", conn.expect, conn.reorderedCount)
	}
	// Verify leaseB and leaseC moved directly into readRing without reallocation.
	if conn.readLen != 5 {
		t.Fatalf("readLen = %d, want 5", conn.readLen)
	}
	ringMask := len(conn.readRing) - 1
	if conn.readRing[(int(conn.readHead)+1)&ringMask].lease != leaseB {
		t.Fatal("reordered lease for 0xFFFFFFFE was copied instead of transferred")
	}
	if conn.readRing[(int(conn.readHead)+2)&ringMask].lease != leaseC {
		t.Fatal("reordered lease for 0xFFFFFFFF was copied instead of transferred")
	}

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "aabbccddee" {
		t.Fatalf("reassembled stream = %q, want %q", got, "aabbccddee")
	}

	// Verify abort releases buffered reordered leases.
	conn2 := network.newConn(3, 4, foundation.Hash{3}, foundation.Identity{}, 11, 21, true)
	conn2.expect = 1
	conn2.putReorderedLocked(3, []byte("orphan"), false)
	orphanLease := conn2.reordered[3&uint32(len(conn2.reordered)-1)].lease
	conn2.abort(false)
	if _, ok := orphanLease.Bytes(1); ok {
		t.Fatal("reordered lease was not released on abort")
	}
}

func TestReadRingGrowthWraparoundBackpressureAndSynctestWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Non-power-of-two readQueueLimit=10 exercises growth 8 -> 16 with exact limit=10.
		network := &TunnelNetwork{retransmit: time.Second, maxRetries: 4, readCapacity: 10}
		conn := network.newConn(1, 2, foundation.Hash{4}, foundation.Identity{}, 10, 20, true)
		defer conn.abort(false)

		conn.mu.Lock()
		if conn.readRing != nil {
			conn.mu.Unlock()
			t.Fatal("idle conn eagerly allocated readRing")
		}
		// Push 6, pop 4 (advancing readHead=4), then push 8 more (forces wraparound + grow to 16, hitting cap=10).
		for i := range 6 {
			if !conn.enqueuePayloadLocked([]byte{byte('a' + i)}) {
				conn.mu.Unlock()
				t.Fatalf("enqueue %d failed", i)
			}
		}
		if ringCap := len(conn.readRing); ringCap != readRingInitialCap {
			conn.mu.Unlock()
			t.Fatalf("initial readRing cap = %d, want %d", ringCap, readRingInitialCap)
		}
		conn.mu.Unlock()

		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("ReadFull prefix: %v", err)
		}
		if string(buf) != "abcd" {
			t.Fatalf("prefix = %q, want abcd", buf)
		}

		conn.mu.Lock()
		// Popped slots 0..3 must be zeroed.
		for i := range 4 {
			if conn.readRing[i].lease != nil {
				conn.mu.Unlock()
				t.Fatalf("popped readRing slot %d retained lease", i)
			}
		}
		for i := 6; i < 14; i++ {
			if !conn.enqueuePayloadLocked([]byte{byte('a' + i)}) {
				conn.mu.Unlock()
				t.Fatalf("enqueue %d failed", i)
			}
		}
		// Queue now has 10 items (e..n); 11th must hit exact readQueueLimit=10 backpressure.
		if conn.enqueuePayloadLocked([]byte{'z'}) {
			conn.mu.Unlock()
			t.Fatal("enqueue past readQueueLimit=10 succeeded")
		}
		conn.mu.Unlock()

		rest := make([]byte, 10)
		if _, err := io.ReadFull(conn, rest); err != nil {
			t.Fatalf("ReadFull rest: %v", err)
		}
		if string(rest) != "efghijklmn" {
			t.Fatalf("rest = %q, want efghijklmn", rest)
		}

		// Durable blocking + wakeup via readNotify in synctest.
		readDone := make(chan string, 1)
		readErr := make(chan error, 1)
		go func() {
			p := make([]byte, 5)
			n, err := conn.Read(p)
			readDone <- string(p[:n])
			readErr <- err
		}()
		synctest.Wait()

		conn.mu.Lock()
		ok := conn.enqueuePayloadLocked([]byte("hello"))
		conn.mu.Unlock()
		if !ok {
			t.Fatal("enqueue while reader parked failed")
		}
		if err := <-readErr; err != nil {
			t.Fatalf("woken Read err = %v", err)
		}
		if got := <-readDone; got != "hello" {
			t.Fatalf("woken Read = %q, want hello", got)
		}

		// Read deadline fires durably in synctest.
		if err := conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read deadline err = %v, want %v", err, os.ErrDeadlineExceeded)
		}
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}

		// Buffered data is drained before EOF on peerClosed.
		conn.mu.Lock()
		conn.enqueuePayloadLocked([]byte("tail"))
		conn.peerClosedOK = true
		conn.signalPeerClosedLocked()
		conn.mu.Unlock()

		tail, err := io.ReadAll(conn)
		if err != nil || string(tail) != "tail" {
			t.Fatalf("ReadAll before EOF = %q, %v; want tail, nil", tail, err)
		}
		if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("Read after EOF = %d, %v; want 0, EOF", n, err)
		}

		// Close on an active blocked Read wakes with net.ErrClosed.
		conn2 := network.newConn(2, 3, foundation.Hash{5}, foundation.Identity{}, 11, 21, true)
		defer conn2.abort(false)
		closeReadErr := make(chan error, 1)
		go func() {
			_, err := conn2.Read(make([]byte, 1))
			closeReadErr <- err
		}()
		synctest.Wait()
		conn2.abort(false)
		if err := <-closeReadErr; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read after abort = %v, want %v", err, net.ErrClosed)
		}
	})
}

func TestIntrusiveRetryScheduleHeapInvariants(t *testing.T) {
	network := &TunnelNetwork{retransmit: time.Second, maxRetries: 4, readCapacity: 4}
	conns := make([]*tunnelConn, 16)
	for i := range conns {
		conns[i] = network.newConn(uint32(i+1), uint32(i+100), foundation.Hash{byte(i)}, foundation.Identity{}, 10, 20, true)
		defer conns[i].abort(false)
		if conns[i].retryHeapIdx != -1 {
			t.Fatalf("conn %d initial retryHeapIdx = %d, want -1", i, conns[i].retryHeapIdx)
		}
	}

	var retries retrySchedule
	var requests sendSchedule
	verifyHeap := func() {
		t.Helper()
		for i, item := range retries.items {
			if item.connection.retryHeapIdx != i {
				t.Fatalf("heap[%d].connection.retryHeapIdx = %d, want %d", i, item.connection.retryHeapIdx, i)
			}
			if left := 2*i + 1; left < len(retries.items) && retries.items[left].due < item.due {
				t.Fatalf("heap violation at %d -> left %d", i, left)
			}
			if right := 2*i + 2; right < len(retries.items) && retries.items[right].due < item.due {
				t.Fatalf("heap violation at %d -> right %d", i, right)
			}
		}
	}

	for i, c := range conns {
		retries.upsert(c, int64(1000-i*10))
		verifyHeap()
	}
	// Update several deadlines both up and down, and delete via due=0.
	retries.upsert(conns[0], 50)
	verifyHeap()
	retries.upsert(conns[15], 5000)
	verifyHeap()
	retries.upsert(conns[7], 0)
	if conns[7].retryHeapIdx != -1 {
		t.Fatalf("removed conn retryHeapIdx = %d, want -1", conns[7].retryHeapIdx)
	}
	verifyHeap()

	// Abort half the connections and verify cleanupSchedules removes them and fixes indices.
	for i := 0; i < len(conns); i += 2 {
		conns[i].abort(false)
	}
	cleanupSchedules(&requests, &retries)
	verifyHeap()
	for i, c := range conns {
		if i%2 == 0 || i == 7 {
			if c.retryHeapIdx != -1 {
				t.Fatalf("cleaned conn %d retryHeapIdx = %d, want -1", i, c.retryHeapIdx)
			}
		} else if c.retryHeapIdx < 0 {
			t.Fatalf("live conn %d missing from retrySchedule", i)
		}
	}

	// Pop remaining entries in strictly non-decreasing due order.
	var prev int64
	for len(retries.items) > 0 {
		item := retries.pop()
		if item.connection.retryHeapIdx != -1 {
			t.Fatalf("popped conn retryHeapIdx = %d, want -1", item.connection.retryHeapIdx)
		}
		if item.due < prev {
			t.Fatalf("popped due %d < prev %d", item.due, prev)
		}
		prev = item.due
		verifyHeap()
	}
}

type ackCapturingSender struct {
	ch chan Packet
}

func (s *ackCapturingSender) SendTunnel(_ context.Context, delivery Delivery) error {
	pkt, err := dataplanestreaming.Parse(delivery.Payload)
	if err != nil {
		return err
	}
	select {
	case s.ch <- pkt:
	default:
	}
	return nil
}

// BenchmarkOutOfOrderReassemblyAndNACK exercises out-of-order arrival into the
// lease-backed reordered ring, zero-alloc stack NACK encoding in
// acknowledgmentsLocked + sendACKWithDelay, zero-copy lease transfer in
// drainReorderedLocked, and Read() draining across the growable readRing.
func BenchmarkOutOfOrderReassemblyAndNACK(b *testing.B) {
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(local.ReleaseSensitive)

	sender := &ackCapturingSender{ch: make(chan Packet, 4)}
	network, err := NewTunnelNetwork(TunnelNetworkConfig{
		Destination: local,
		Sender:      sender,
		Profile:     DedicatedStreamingProfile(),
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = network.Close() })

	const remoteStreamID uint32 = 2
	conn := network.newConn(1, remoteStreamID, foundation.Hash{9}, foundation.Identity{}, 100, 200, false)
	if err := network.register(conn); err != nil {
		b.Fatal(err)
	}

	payload := bytes.Repeat([]byte{0x5A}, 1024)
	var wireBufs [4][HeaderLen + 1024]byte
	readBuf := make([]byte, 1024)

	buildDelivery := func(slot int, seq uint32) Delivery {
		pkt := Packet{
			SendStreamID:    conn.localID,
			ReceiveStreamID: remoteStreamID,
			Sequence:        seq,
			AckThrough:      0,
			Flags:           FlagNoACK,
			Payload:         payload,
		}
		n, mErr := pkt.MarshalTo(wireBufs[slot][:])
		if mErr != nil {
			b.Fatal(mErr)
		}
		return Delivery{
			From:     conn.peer,
			To:       network.localHash,
			FromPort: conn.remotePort,
			ToPort:   conn.localPort,
			Protocol: ProtocolStreaming,
			Payload:  wireBufs[slot][:n],
		}
	}

	runCycle := func(base uint32) {
		// Deliver seq+1, seq+2, seq+3 out of order (triggers NACK encoding for gap at base).
		for offset := uint32(1); offset <= 3; offset++ {
			if err := network.HandleDelivery(context.Background(), buildDelivery(int(offset), base+offset)); err != nil {
				b.Fatal(err)
			}
			<-sender.ch
		}
		// Deliver missing head packet at base -> zero-copy drains all 4 into readRing.
		if err := network.HandleDelivery(context.Background(), buildDelivery(0, base)); err != nil {
			b.Fatal(err)
		}
		<-sender.ch
		// Drain all 4 chunks through Read.
		for range 4 {
			if _, err := io.ReadFull(conn, readBuf); err != nil {
				b.Fatal(err)
			}
		}
	}

	// Warm rings and slab pools.
	seq := uint32(1)
	for range 8 {
		runCycle(seq)
		seq += 4
	}

	b.ReportAllocs()
	for b.Loop() {
		runCycle(seq)
		seq += 4
	}
}

// BenchmarkReorderedRingAndNACKDirect isolates out-of-order buffering,
// single-pass zero-alloc NACK encoding, zero-copy lease transfer, and Read
// without async delivery worker synchronization.
//
// +checklocksignore
func BenchmarkReorderedRingAndNACKDirect(b *testing.B) {
	network := &TunnelNetwork{retransmit: time.Second, maxRetries: 4, readCapacity: 64}
	conn := network.newConn(1, 2, foundation.Hash{9}, foundation.Identity{}, 100, 200, false)
	defer conn.abort(false)

	payload := bytes.Repeat([]byte{0x5A}, 1024)
	readBuf := make([]byte, 1024)
	var nackBuf [255 * 4]byte

	runCycle := func(base uint32) {
		conn.mu.Lock()
		for offset := uint32(1); offset <= 3; offset++ {
			conn.handleSequenceLocked(Packet{Sequence: base + offset, Payload: payload})
			through, nacks := conn.acknowledgmentsLocked(nackBuf[:])
			if through != base+offset || len(nacks) != 4 {
				conn.mu.Unlock()
				b.Fatalf("unexpected ack=%d nacks=%d", through, len(nacks))
			}
		}
		conn.handleSequenceLocked(Packet{Sequence: base, Payload: payload})
		conn.mu.Unlock()
		for range 4 {
			if _, err := io.ReadFull(conn, readBuf); err != nil {
				b.Fatal(err)
			}
		}
	}

	seq := uint32(1)
	for range 8 {
		runCycle(seq)
		seq += 4
	}

	b.ReportAllocs()
	for b.Loop() {
		runCycle(seq)
		seq += 4
	}
}
