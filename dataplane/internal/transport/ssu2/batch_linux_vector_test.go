//go:build linux && (amd64 || arm64)

package ssu2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func TestIsUnsupportedVectorErrno(t *testing.T) {
	for _, err := range []error{syscall.ENOSYS, syscall.EOPNOTSUPP, syscall.EINVAL} {
		if !isUnsupportedVectorErrno(err) {
			t.Errorf("isUnsupportedVectorErrno(%v) = false, want true", err)
		}
	}
	for _, err := range []error{nil, syscall.EAGAIN, syscall.EBADF, syscall.ECONNREFUSED} {
		if isUnsupportedVectorErrno(err) {
			t.Errorf("isUnsupportedVectorErrno(%v) = true, want false", err)
		}
	}
}

func TestIsGSOFallbackErrno(t *testing.T) {
	for _, err := range []error{syscall.EIO, syscall.EINVAL, syscall.ENOPROTOOPT, syscall.EOPNOTSUPP, syscall.ENOSYS} {
		if !isGSOPermanentDisableErrno(err) || !isGSOFallbackErrno(err) {
			t.Errorf("err %v: permanent=%v fallback=%v, want both true", err, isGSOPermanentDisableErrno(err), isGSOFallbackErrno(err))
		}
	}
	if isGSOPermanentDisableErrno(syscall.EMSGSIZE) || !isGSOFallbackErrno(syscall.EMSGSIZE) {
		t.Fatalf("EMSGSIZE: permanent=%v fallback=%v, want (false, true)", isGSOPermanentDisableErrno(syscall.EMSGSIZE), isGSOFallbackErrno(syscall.EMSGSIZE))
	}
	for _, err := range []error{nil, syscall.EAGAIN, syscall.EPERM, syscall.ECONNREFUSED} {
		if isGSOFallbackErrno(err) {
			t.Errorf("isGSOFallbackErrno(%v) = true, want false", err)
		}
	}
}

func TestPlanGSORun(t *testing.T) {
	peerA := netip.MustParseAddrPort("127.0.0.1:4001")
	peerB := netip.MustParseAddrPort("127.0.0.1:4002")
	peerV6 := netip.MustParseAddrPort("[fe80::1]:4003")

	mk := func(addr netip.AddrPort, zone uint32, n int) Datagram {
		return Datagram{Addr: addr, Zone: zone, Len: n}
	}

	t.Run("uniform train plus shorter tail", func(t *testing.T) {
		pkts := []Datagram{
			mk(peerA, 0, 1316),
			mk(peerA, 0, 1316),
			mk(peerA, 0, 1316),
			mk(peerA, 0, 420),
		}
		if run, seg := planGSORun(pkts, 0); run != 4 || seg != 1316 {
			t.Fatalf("planGSORun = (%d, %d), want (4, 1316)", run, seg)
		}
	})

	t.Run("piggybacked larger leader preserves following uniform train", func(t *testing.T) {
		pkts := []Datagram{
			mk(peerA, 0, 1326),
			mk(peerA, 0, 1316),
			mk(peerA, 0, 1316),
			mk(peerA, 0, 420),
		}
		if run, seg := planGSORun(pkts, 0); run != 1 || seg != 1326 {
			t.Fatalf("leader planGSORun = (%d, %d), want (1, 1326)", run, seg)
		}
		if run, seg := planGSORun(pkts, 1); run != 3 || seg != 1316 {
			t.Fatalf("train planGSORun = (%d, %d), want (3, 1316)", run, seg)
		}
	})

	t.Run("two packet message coalesces", func(t *testing.T) {
		pkts := []Datagram{mk(peerA, 0, 1316), mk(peerA, 0, 420)}
		if run, seg := planGSORun(pkts, 0); run != 2 || seg != 1316 {
			t.Fatalf("planGSORun = (%d, %d), want (2, 1316)", run, seg)
		}
	})

	t.Run("stops after shorter tail before next full packet", func(t *testing.T) {
		pkts := []Datagram{
			mk(peerA, 0, 1316),
			mk(peerA, 0, 1316),
			mk(peerA, 0, 420),
			mk(peerA, 0, 1316),
		}
		if run, seg := planGSORun(pkts, 0); run != 3 || seg != 1316 {
			t.Fatalf("planGSORun = (%d, %d), want (3, 1316)", run, seg)
		}
	})

	t.Run("splits on peer, zone, zero length, and oversized datagram", func(t *testing.T) {
		pkts := []Datagram{
			mk(peerA, 0, 1200),
			mk(peerB, 0, 1200),
		}
		if run, _ := planGSORun(pkts, 0); run != 1 {
			t.Fatalf("different peers coalesced: run=%d", run)
		}

		zonePkts := []Datagram{
			mk(peerV6, 1, 1200),
			mk(peerV6, 2, 1200),
		}
		if run, _ := planGSORun(zonePkts, 0); run != 1 {
			t.Fatalf("different IPv6 zones coalesced: run=%d", run)
		}

		zeroPkts := []Datagram{
			mk(peerA, 0, 1200),
			mk(peerA, 0, 0),
		}
		if run, _ := planGSORun(zeroPkts, 0); run != 1 {
			t.Fatalf("zero-len datagram coalesced: run=%d", run)
		}

		jumboPkts := []Datagram{
			mk(peerA, 0, maxGSOSegmentSize+1),
			mk(peerA, 0, maxGSOSegmentSize+1),
		}
		if run, _ := planGSORun(jumboPkts, 0); run != 1 {
			t.Fatalf("oversized datagram coalesced: run=%d", run)
		}
	})

	t.Run("respects maxGSOPayload cap", func(t *testing.T) {
		pkts := make([]Datagram, 64)
		for i := range pkts {
			pkts[i] = mk(peerA, 0, 1316)
		}
		run, seg := planGSORun(pkts, 0)
		if seg != 1316 || run*seg > maxGSOPayload || (run+1)*seg <= maxGSOPayload {
			t.Fatalf("payload cap run=%d seg=%d total=%d max=%d", run, seg, run*seg, maxGSOPayload)
		}
	})
}

func TestEncodeGSOCmsgLayout(t *testing.T) {
	var ctrl [128]byte
	for i := range ctrl {
		ctrl[i] = 0xAA
	}
	space := encodeGSOCmsg(&ctrl, 1316)
	if space != uint64(syscall.CmsgSpace(2)) {
		t.Fatalf("space = %d, want %d", space, syscall.CmsgSpace(2))
	}
	gotLen := binary.LittleEndian.Uint64(ctrl[0:8])
	gotLevel := int32(binary.LittleEndian.Uint32(ctrl[8:12]))
	gotType := int32(binary.LittleEndian.Uint32(ctrl[12:16]))
	if gotLevel != syscall.IPPROTO_UDP || gotType != udpSegment || gotLen != uint64(syscall.CmsgLen(2)) {
		t.Fatalf("header = (len=%d level=%d type=%d), want (len=%d level=%d type=%d)",
			gotLen, gotLevel, gotType, syscall.CmsgLen(2), syscall.IPPROTO_UDP, udpSegment)
	}
	offset := syscall.CmsgLen(0)
	if got := binary.LittleEndian.Uint16(ctrl[offset : offset+2]); got != 1316 {
		t.Fatalf("segment size = %d, want 1316", got)
	}
	for i := offset + 2; i < int(space); i++ {
		if ctrl[i] != 0 {
			t.Fatalf("padding byte %d = 0x%02x, want 0", i, ctrl[i])
		}
	}
}

func TestLinuxUDPGSOFlushRoundTrip(t *testing.T) {
	senderConn := listenUDP(t)
	defer senderConn.Close()
	recvAConn := listenUDP(t)
	defer recvAConn.Close()
	recvBConn := listenUDP(t)
	defer recvBConn.Close()

	sender, err := NewUDPBatchConn(senderConn)
	if err != nil {
		t.Fatal(err)
	}
	recvA, err := NewUDPBatchConn(recvAConn)
	if err != nil {
		t.Fatal(err)
	}
	recvB, err := NewUDPBatchConn(recvBConn)
	if err != nil {
		t.Fatal(err)
	}

	addrA := addrPort(t, recvAConn.LocalAddr())
	addrB := addrPort(t, recvBConn.LocalAddr())

	// 16-packet mixed batch:
	// [0]: 1326 B (piggybacked ACK leader to A)
	// [1..12]: 12 x 1316 B (uniform GSO train to A)
	// [13]: 420 B (shorter GSO tail to A)
	// [14..15]: 2 x 64 B (second GSO train to B)
	const totalPkts = 16
	out, err := NewBatch(totalPkts, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wantA := make([][]byte, 0, 14)
	wantB := make([][]byte, 0, 2)
	for i := range totalPkts {
		pkt := &out.Packets()[i]
		var n int
		var dst netip.AddrPort
		switch {
		case i == 0:
			n, dst = 1326, addrA
		case i <= 12:
			n, dst = 1316, addrA
		case i == 13:
			n, dst = 420, addrA
		default:
			n, dst = 64, addrB
		}
		for b := range n {
			pkt.Data[b] = byte((i*37 + b*13) & 0xFF)
		}
		pkt.Len = n
		pkt.Addr = dst
		expected := append([]byte(nil), pkt.Data[:n]...)
		if dst == addrA {
			wantA = append(wantA, expected)
		} else {
			wantB = append(wantB, expected)
		}
	}

	n, err := sender.WriteBatchPrefix(out, totalPkts)
	if err != nil || n != totalPkts {
		t.Fatalf("WriteBatchPrefix = (%d, %v), want (%d, nil)", n, err, totalPkts)
	}

	gotA := readFullBatch(t, recvA, len(wantA), 2048)
	for i, want := range wantA {
		pkt := gotA.Packets()[i]
		if !bytes.Equal(pkt.Data[:pkt.Len], want) {
			t.Fatalf("recvA packet %d len=%d wantLen=%d mismatch", i, pkt.Len, len(want))
		}
	}
	gotB := readFullBatch(t, recvB, len(wantB), 2048)
	for i, want := range wantB {
		pkt := gotB.Packets()[i]
		if !bytes.Equal(pkt.Data[:pkt.Len], want) {
			t.Fatalf("recvB packet %d len=%d wantLen=%d mismatch", i, pkt.Len, len(want))
		}
	}
}

type gsoFailOnceRawConn struct {
	inner     syscall.RawConn
	state     *linuxBatchState
	injectErr error
	injected  bool
}

func (r *gsoFailOnceRawConn) Control(f func(fd uintptr)) error { return r.inner.Control(f) }
func (r *gsoFailOnceRawConn) Read(f func(fd uintptr) bool) error {
	return r.inner.Read(f)
}
func (r *gsoFailOnceRawConn) Write(f func(fd uintptr) bool) error {
	// If the current sendmmsg starts on a GSO mmsghdr, fail it with injectErr once.
	if !r.injected && r.state.msgIsGSO[r.state.writeOffset] && r.state.msgs[r.state.writeOffset].hdr.Controllen != 0 {
		r.injected = true
		return r.injectErr
	}
	// If msg[0] is plain and msg[1] is GSO, send only msg[0] on the first call to
	// simulate sendmmsg stopping right before a failing GSO message at index > 0.
	if !r.injected && r.state.writeOffset == 0 && r.state.writeN > 1 && !r.state.msgIsGSO[0] && r.state.msgIsGSO[1] {
		origN := r.state.writeN
		r.state.writeN = 1
		err := r.inner.Write(f)
		if err != nil {
			r.state.writeN = origN
			return err
		}
		return nil
	}
	return r.inner.Write(f)
}

func TestLinuxUDPGSORuntimeFallbackOnError(t *testing.T) {
	for _, tc := range []struct {
		name           string
		injectErr      error
		wantDisabled   bool
		withPlainFirst bool
	}{
		{name: "EIO_first_msg_disables_GSO", injectErr: syscall.EIO, wantDisabled: true, withPlainFirst: false},
		{name: "EIO_after_plain_leader_disables_GSO", injectErr: syscall.EIO, wantDisabled: true, withPlainFirst: true},
		{name: "EMSGSIZE_retries_without_disabling_GSO", injectErr: syscall.EMSGSIZE, wantDisabled: false, withPlainFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			senderConn := listenUDP(t)
			defer senderConn.Close()
			recvConn := listenUDP(t)
			defer recvConn.Close()

			sender, err := NewUDPBatchConn(senderConn)
			if err != nil {
				t.Fatal(err)
			}
			recv, err := NewUDPBatchConn(recvConn)
			if err != nil {
				t.Fatal(err)
			}
			// Force GSO path active for this fault-injection test even on kernels without UDP_SEGMENT.
			sender.gsoDisabled.Store(false)

			batch, err := NewBatch(4, 2048)
			if err != nil {
				t.Fatal(err)
			}
			state := batch.state.(*linuxBatchState)
			injector := &gsoFailOnceRawConn{
				inner:     sender.raw,
				state:     state,
				injectErr: tc.injectErr,
			}
			sender.raw = injector

			dst := addrPort(t, recvConn.LocalAddr())
			lens := []int{1200, 1200, 1200, 300}
			if tc.withPlainFirst {
				lens = []int{1220, 1200, 1200, 300}
			}
			want := make([][]byte, len(lens))
			for i, l := range lens {
				pkt := &batch.Packets()[i]
				for b := range l {
					pkt.Data[b] = byte((i*17 + b) & 0xFF)
				}
				pkt.Len = l
				pkt.Addr = dst
				want[i] = append([]byte(nil), pkt.Data[:l]...)
			}

			n, err := sender.WriteBatchPrefix(batch, len(lens))
			if err != nil || n != len(lens) {
				t.Fatalf("WriteBatchPrefix = (%d, %v), want (%d, nil)", n, err, len(lens))
			}
			if !injector.injected {
				t.Fatal("fault injector did not trigger on GSO message")
			}
			if got := sender.gsoDisabled.Load(); got != tc.wantDisabled {
				t.Fatalf("gsoDisabled = %v, want %v", got, tc.wantDisabled)
			}

			got := readFullBatch(t, recv, len(want), 2048)
			for i, w := range want {
				pkt := got.Packets()[i]
				if !bytes.Equal(pkt.Data[:pkt.Len], w) {
					t.Fatalf("packet %d mismatch (got len %d, want %d)", i, pkt.Len, len(w))
				}
			}
		})
	}
}

func TestParseRecvCmsgsChainedRXQAndUDPGRO(t *testing.T) {
	var ctrl [128]byte
	// First cmsg: SOL_SOCKET / SO_RXQ_OVFL (uint32 = 17)
	off := 0
	binary.LittleEndian.PutUint64(ctrl[off:off+8], uint64(syscall.CmsgLen(4)))
	binary.LittleEndian.PutUint32(ctrl[off+8:off+12], uint32(syscall.SOL_SOCKET))
	binary.LittleEndian.PutUint32(ctrl[off+12:off+16], uint32(soRXQOverflow))
	binary.LittleEndian.PutUint32(ctrl[off+syscall.CmsgLen(0):off+syscall.CmsgLen(0)+4], 17)
	off += syscall.CmsgSpace(4)

	// Second cmsg: IPPROTO_UDP / UDP_GRO (primary Linux ABI: CmsgLen(4) int32 = 1280)
	binary.LittleEndian.PutUint64(ctrl[off:off+8], uint64(syscall.CmsgLen(4)))
	binary.LittleEndian.PutUint32(ctrl[off+8:off+12], uint32(syscall.IPPROTO_UDP))
	binary.LittleEndian.PutUint32(ctrl[off+12:off+16], uint32(udpGRO))
	binary.LittleEndian.PutUint32(ctrl[off+syscall.CmsgLen(0):off+syscall.CmsgLen(0)+4], 1280)
	off += syscall.CmsgSpace(4)

	drops, hasDrops, gsoSize, hasGSO, malformed := parseRecvCmsgs(ctrl[:], off)
	if !hasDrops || drops != 17 || !hasGSO || gsoSize != 1280 || malformed {
		t.Fatalf("parseRecvCmsgs = (drops=%d,%v gso=%d,%v malformed=%v)", drops, hasDrops, gsoSize, hasGSO, malformed)
	}

	// Malformed negative int32 GRO value must set malformedGRO=true.
	binary.LittleEndian.PutUint32(ctrl[syscall.CmsgSpace(4)+syscall.CmsgLen(0):syscall.CmsgSpace(4)+syscall.CmsgLen(0)+4], ^uint32(0))
	_, _, _, _, malformed = parseRecvCmsgs(ctrl[:], off)
	if !malformed {
		t.Fatal("negative int32 UDP_GRO value did not flag malformedGRO")
	}

	// Defensive 2-byte uint16 GRO fallback.
	clear(ctrl[:])
	binary.LittleEndian.PutUint64(ctrl[0:8], uint64(syscall.CmsgLen(2)))
	binary.LittleEndian.PutUint32(ctrl[8:12], uint32(syscall.IPPROTO_UDP))
	binary.LittleEndian.PutUint32(ctrl[12:16], uint32(udpGRO))
	binary.LittleEndian.PutUint16(ctrl[syscall.CmsgLen(0):syscall.CmsgLen(0)+2], 1200)
	_, _, gsoSize, hasGSO, malformed = parseRecvCmsgs(ctrl[:], syscall.CmsgSpace(2))
	if !hasGSO || gsoSize != 1200 || malformed {
		t.Fatalf("2-byte GRO fallback = (gso=%d,%v malformed=%v)", gsoSize, hasGSO, malformed)
	}
}

func TestDrainGROPendingSplitsWipesAndClampsTruncation(t *testing.T) {
	g := newUDPGROState()
	addr := netip.MustParseAddrPort("127.0.0.1:4444")
	// Slot 0: 2500 bytes split by gsoSize=1000 -> [1000, 1000, 500].
	for i := range 2500 {
		g.bufs[0][i] = byte((i % 251) + 1)
	}
	g.pending[0] = groPendingBuf{slot: 0, msgLen: 2500, gsoSize: 1000, addr: addr, hasGSO: true}
	// Slot 1: 0-byte non-GSO datagram.
	g.pending[1] = groPendingBuf{slot: 1, msgLen: 0, addr: addr, hasGSO: false}
	g.count = 2

	// Batch with 2 slots of 800 bytes forces truncation clamping AND partial drain.
	b, err := NewBatch(2, 800)
	if err != nil {
		t.Fatal(err)
	}
	out, trunc := drainGROPending(g, b)
	if out != 2 || !trunc {
		t.Fatalf("first drain = (%d, %v), want (2, true)", out, trunc)
	}
	if b.Packets()[0].Len != 800 || b.Packets()[1].Len != 800 {
		t.Fatalf("clamped lens = (%d, %d), want (800, 800)", b.Packets()[0].Len, b.Packets()[1].Len)
	}

	// Second drain emits the 500-byte tail (wiping slot 0) plus the 0-byte packet.
	out, trunc = drainGROPending(g, b)
	if out != 2 || trunc {
		t.Fatalf("second drain = (%d, %v), want (2, false)", out, trunc)
	}
	if b.Packets()[0].Len != 500 || b.Packets()[1].Len != 0 {
		t.Fatalf("tail lens = (%d, %d), want (500, 0)", b.Packets()[0].Len, b.Packets()[1].Len)
	}
	if g.count != 0 {
		t.Fatalf("remaining pending = %d, want 0", g.count)
	}
	for i := range 2500 {
		if g.bufs[0][i] != 0 {
			t.Fatalf("slot 0 byte %d not wiped: %x", i, g.bufs[0][i])
		}
	}
}

type sendVectorENOSYSRawConn struct {
	inner syscall.RawConn
}

func (r *sendVectorENOSYSRawConn) Control(f func(fd uintptr)) error   { return r.inner.Control(f) }
func (r *sendVectorENOSYSRawConn) Read(f func(fd uintptr) bool) error { return r.inner.Read(f) }
func (r *sendVectorENOSYSRawConn) Write(func(fd uintptr) bool) error  { return syscall.ENOSYS }

func TestLinuxUDPGROSurvivesSendVectorFallback(t *testing.T) {
	connA := listenUDP(t)
	defer connA.Close()
	connB := listenUDP(t)
	defer connB.Close()

	bcA, err := NewUDPBatchConnWithOptions(connA, BatchOptions{EnableGRO: true})
	if err != nil {
		t.Fatal(err)
	}
	// Ensure GRO state is present even on restricted kernels that refuse UDP_GRO setsockopt.
	if bcA.gro == nil {
		bcA.gro = newUDPGROState()
	}
	bcA.raw = &sendVectorENOSYSRawConn{inner: bcA.raw}

	bcB, err := NewUDPBatchConn(connB)
	if err != nil {
		t.Fatal(err)
	}

	// Stage one coalesced pending GRO buffer before triggering sendmmsg ENOSYS.
	peerAddr := addrPort(t, connB.LocalAddr())
	copy(bcA.gro.bufs[0][:10], []byte("gro-seg-01"))
	copy(bcA.gro.bufs[0][10:20], []byte("gro-seg-02"))
	bcA.gro.pending[0] = groPendingBuf{
		slot:    0,
		msgLen:  20,
		gsoSize: 10,
		addr:    peerAddr,
		hasGSO:  true,
	}
	bcA.gro.count = 1

	// Trigger sendmmsg fallback via ENOSYS on WriteBatchPrefix.
	out, err := NewBatch(1, 32)
	if err != nil {
		t.Fatal(err)
	}
	out.Packets()[0].Len = copy(out.Packets()[0].Data, "send-fb")
	out.Packets()[0].Addr = peerAddr
	if n, err := bcA.WriteBatchPrefix(out, 1); err != nil || n != 1 {
		t.Fatalf("WriteBatchPrefix fallback = (%d, %v), want (1, nil)", n, err)
	}
	if !bcA.writeVectorDisabled.Load() {
		t.Fatal("writeVectorDisabled = false after sendmmsg ENOSYS")
	}
	if bcA.readVectorDisabled.Load() {
		t.Fatal("readVectorDisabled = true after sendmmsg ENOSYS")
	}
	if bcA.GSOEnabled() {
		t.Fatal("GSOEnabled() = true after writeVectorDisabled")
	}
	if !bcA.GROEnabled() {
		t.Fatal("GROEnabled() = false after sendmmsg fallback")
	}

	// Verify peer B received the fallback-written datagram.
	inB := readFullBatch(t, bcB, 1, 32)
	if got := string(inB.Packets()[0].Data[:inB.Packets()[0].Len]); got != "send-fb" {
		t.Fatalf("peer B received %q, want %q", got, "send-fb")
	}

	// Verify bcA still drains pending GRO segments rather than bypassing readBatchGRO.
	inA, err := NewBatch(2, 32)
	if err != nil {
		t.Fatal(err)
	}
	n, err := bcA.ReadBatch(inA)
	if err != nil || n != 2 {
		t.Fatalf("ReadBatch pending GRO after send fallback = (%d, %v), want (2, nil)", n, err)
	}
	if got0, got1 := string(inA.Packets()[0].Data[:inA.Packets()[0].Len]), string(inA.Packets()[1].Data[:inA.Packets()[1].Len]); got0 != "gro-seg-01" || got1 != "gro-seg-02" {
		t.Fatalf("GRO drained segments = (%q, %q), want (gro-seg-01, gro-seg-02)", got0, got1)
	}

	// Verify subsequent live reads still work through readBatchGRO.
	replyOut, err := NewBatch(1, 32)
	if err != nil {
		t.Fatal(err)
	}
	replyOut.Packets()[0].Len = copy(replyOut.Packets()[0].Data, "live-gro")
	replyOut.Packets()[0].Addr = addrPort(t, connA.LocalAddr())
	if wn, err := bcB.WriteBatchPrefix(replyOut, 1); err != nil || wn != 1 {
		t.Fatalf("peer B reply write = (%d, %v), want (1, nil)", wn, err)
	}
	live := readFullBatch(t, bcA, 1, 32)
	if got := string(live.Packets()[0].Data[:live.Packets()[0].Len]); got != "live-gro" {
		t.Fatalf("live GRO read = %q, want %q", got, "live-gro")
	}
}

type readVectorENOSYSRawConn struct {
	inner  syscall.RawConn
	writes int
}

func (r *readVectorENOSYSRawConn) Control(f func(fd uintptr)) error { return r.inner.Control(f) }
func (r *readVectorENOSYSRawConn) Read(func(fd uintptr) bool) error { return syscall.ENOSYS }
func (r *readVectorENOSYSRawConn) Write(f func(fd uintptr) bool) error {
	r.writes++
	return r.inner.Write(f)
}

func TestLinuxUDPGRODisablesGROOnReadVectorFallback(t *testing.T) {
	connA := listenUDP(t)
	defer connA.Close()
	connB := listenUDP(t)
	defer connB.Close()

	bcA, err := NewUDPBatchConnWithOptions(connA, BatchOptions{EnableGRO: true})
	if err != nil {
		t.Fatal(err)
	}
	if bcA.gro == nil {
		bcA.gro = newUDPGROState()
	}
	readInjector := &readVectorENOSYSRawConn{inner: bcA.raw}
	bcA.raw = readInjector

	bcB, err := NewUDPBatchConn(connB)
	if err != nil {
		t.Fatal(err)
	}
	out, err := NewBatch(1, 32)
	if err != nil {
		t.Fatal(err)
	}
	out.Packets()[0].Len = copy(out.Packets()[0].Data, "read-fb")
	out.Packets()[0].Addr = addrPort(t, connA.LocalAddr())
	if wn, err := bcB.WriteBatchPrefix(out, 1); err != nil || wn != 1 {
		t.Fatalf("WriteBatchPrefix = (%d, %v), want (1, nil)", wn, err)
	}

	got := readFullBatch(t, bcA, 1, 32)
	if s := string(got.Packets()[0].Data[:got.Packets()[0].Len]); s != "read-fb" {
		t.Fatalf("portable fallback read = %q, want %q", s, "read-fb")
	}
	if !bcA.readVectorDisabled.Load() {
		t.Fatal("readVectorDisabled = false after recvmmsg ENOSYS")
	}
	if bcA.writeVectorDisabled.Load() {
		t.Fatal("writeVectorDisabled = true after recvmmsg ENOSYS")
	}
	if bcA.GROEnabled() || bcA.VectorIOEnabled() {
		t.Fatal("GROEnabled/VectorIOEnabled remained true after recvmmsg ENOSYS")
	}
	// Verify write vector path stays functional after read-side fallback.
	reply, err := NewBatch(1, 32)
	if err != nil {
		t.Fatal(err)
	}
	reply.Packets()[0].Len = copy(reply.Packets()[0].Data, "write-ok")
	reply.Packets()[0].Addr = addrPort(t, connB.LocalAddr())
	if wn, err := bcA.WriteBatchPrefix(reply, 1); err != nil || wn != 1 {
		t.Fatalf("post-read-fallback WriteBatchPrefix = (%d, %v), want (1, nil)", wn, err)
	}
	if bcA.writeVectorDisabled.Load() || readInjector.writes == 0 {
		t.Fatalf("post-read-fallback write did not stay on vector path: disabled=%v writes=%d", bcA.writeVectorDisabled.Load(), readInjector.writes)
	}
	gotB := readFullBatch(t, bcB, 1, 32)
	if s := string(gotB.Packets()[0].Data[:gotB.Packets()[0].Len]); s != "write-ok" {
		t.Fatalf("peer B received %q, want %q", s, "write-ok")
	}
}

type sendVectorEINVALRawConn struct {
	inner syscall.RawConn
}

func (r *sendVectorEINVALRawConn) Control(f func(fd uintptr)) error   { return r.inner.Control(f) }
func (r *sendVectorEINVALRawConn) Read(f func(fd uintptr) bool) error { return r.inner.Read(f) }
func (r *sendVectorEINVALRawConn) Write(func(fd uintptr) bool) error  { return syscall.EINVAL }

func TestLinuxSendmmsgEINVALBadAddrDoesNotDisableVector(t *testing.T) {
	t.Run("bad_port_zero_EINVAL_preserves_vector_and_GSO", func(t *testing.T) {
		connA := listenUDP(t)
		defer connA.Close()
		connB := listenUDP(t)
		defer connB.Close()

		bcA, err := NewUDPBatchConn(connA)
		if err != nil {
			t.Fatal(err)
		}
		bcB, err := NewUDPBatchConn(connB)
		if err != nil {
			t.Fatal(err)
		}
		bcA.gsoDisabled.Store(false)

		// Port 0 on IPv4 triggers -EINVAL in Linux udp_sendmsg on both sendmmsg and WriteToUDPAddrPort.
		badBatch, err := NewBatch(2, 64)
		if err != nil {
			t.Fatal(err)
		}
		badAddr := netip.MustParseAddrPort("127.0.0.1:0")
		for i := range 2 {
			badBatch.Packets()[i].Len = copy(badBatch.Packets()[i].Data, "bad-port-zero")
			badBatch.Packets()[i].Addr = badAddr
		}
		n, err := bcA.WriteBatchPrefix(badBatch, 2)
		if n != 0 || !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("WriteBatchPrefix(port 0) = (%d, %v), want (0, EINVAL)", n, err)
		}
		if bcA.writeVectorDisabled.Load() {
			t.Fatal("writeVectorDisabled = true after bad-destination EINVAL")
		}
		if bcA.gsoDisabled.Load() {
			t.Fatal("gsoDisabled = true after bad-destination EINVAL")
		}
		if !bcA.VectorIOEnabled() {
			t.Fatal("VectorIOEnabled() = false after bad-destination EINVAL")
		}

		// Subsequent valid write to connB must still succeed over the vector path.
		goodBatch, err := NewBatch(1, 64)
		if err != nil {
			t.Fatal(err)
		}
		goodBatch.Packets()[0].Len = copy(goodBatch.Packets()[0].Data, "after-einval")
		goodBatch.Packets()[0].Addr = addrPort(t, connB.LocalAddr())
		if wn, err := bcA.WriteBatchPrefix(goodBatch, 1); err != nil || wn != 1 {
			t.Fatalf("subsequent valid WriteBatchPrefix = (%d, %v), want (1, nil)", wn, err)
		}
		if bcA.writeVectorDisabled.Load() || !bcA.VectorIOEnabled() {
			t.Fatal("vector write disabled during valid follow-up WriteBatchPrefix")
		}
		got := readFullBatch(t, bcB, 1, 64)
		if s := string(got.Packets()[0].Data[:got.Packets()[0].Len]); s != "after-einval" {
			t.Fatalf("received %q, want %q", s, "after-einval")
		}
	})

	t.Run("sendmmsg_EINVAL_latches_when_portable_succeeds", func(t *testing.T) {
		connA := listenUDP(t)
		defer connA.Close()
		connB := listenUDP(t)
		defer connB.Close()

		bcA, err := NewUDPBatchConn(connA)
		if err != nil {
			t.Fatal(err)
		}
		bcB, err := NewUDPBatchConn(connB)
		if err != nil {
			t.Fatal(err)
		}
		bcA.raw = &sendVectorEINVALRawConn{inner: bcA.raw}

		out, err := NewBatch(1, 64)
		if err != nil {
			t.Fatal(err)
		}
		out.Packets()[0].Len = copy(out.Packets()[0].Data, "latch-einval")
		out.Packets()[0].Addr = addrPort(t, connB.LocalAddr())
		if wn, err := bcA.WriteBatchPrefix(out, 1); err != nil || wn != 1 {
			t.Fatalf("WriteBatchPrefix EINVAL fallback = (%d, %v), want (1, nil)", wn, err)
		}
		if !bcA.writeVectorDisabled.Load() {
			t.Fatal("writeVectorDisabled = false after sendmmsg EINVAL with successful portable fallback")
		}
		got := readFullBatch(t, bcB, 1, 64)
		if s := string(got.Packets()[0].Data[:got.Packets()[0].Len]); s != "latch-einval" {
			t.Fatalf("received %q, want %q", s, "latch-einval")
		}
	})

	t.Run("connected_sendmmsg_EINVAL_latches_when_portable_succeeds", func(t *testing.T) {
		connB := listenUDP(t)
		defer connB.Close()
		bcB, err := NewUDPBatchConn(connB)
		if err != nil {
			t.Fatal(err)
		}
		dstUDP, ok := connB.LocalAddr().(*net.UDPAddr)
		if !ok {
			t.Fatalf("unexpected addr type %T", connB.LocalAddr())
		}
		dialed, err := net.DialUDP("udp4", nil, dstUDP)
		if err != nil {
			t.Fatal(err)
		}
		defer dialed.Close()

		writer := NewConnectedBatchWriter(dialed)
		writer.raw = &sendVectorEINVALRawConn{inner: writer.raw}
		out, err := NewBatch(1, 64)
		if err != nil {
			t.Fatal(err)
		}
		out.Packets()[0].Len = copy(out.Packets()[0].Data, "conn-einval")
		if wn, err := writer.WriteBatchRange(out, 0, 1); err != nil || wn != 1 {
			t.Fatalf("WriteBatchRange EINVAL fallback = (%d, %v), want (1, nil)", wn, err)
		}
		if !writer.vectorDisabled.Load() {
			t.Fatal("ConnectedBatchWriter.vectorDisabled = false after EINVAL with successful portable fallback")
		}
		got := readFullBatch(t, bcB, 1, 64)
		if s := string(got.Packets()[0].Data[:got.Packets()[0].Len]); s != "conn-einval" {
			t.Fatalf("received %q, want %q", s, "conn-einval")
		}
	})
}
