package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dataplanedatagram "gosuda.org/ivnp/dataplane/internal/datagram"
	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	dataplanevtls "gosuda.org/ivnp/dataplane/internal/transport/vtls"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
)

type atomicTestClock struct {
	unixNano atomic.Int64
}

func newAtomicTestClock(t time.Time) *atomicTestClock {
	c := &atomicTestClock{}
	c.unixNano.Store(t.UnixNano())
	return c
}

func (c *atomicTestClock) Now() time.Time {
	return time.Unix(0, c.unixNano.Load()).UTC()
}

func (c *atomicTestClock) Advance(d time.Duration) {
	c.unixNano.Add(int64(d))
}

type mutableVeilLocal struct {
	mu       sync.RWMutex
	base     *veilTestLocal
	addrs    []transportTestAddress
	snapshot foundation.NetworkDatabaseRouterInfo
}

func newMutableVeilLocal(t *testing.T, netID uint8, addrs []transportTestAddress, now time.Time) *mutableVeilLocal {
	t.Helper()
	base := newVeilTestLocal(t, netID, addrs, now)
	return &mutableVeilLocal{
		base:     base,
		addrs:    addrs,
		snapshot: base.snapshot,
	}
}

func (l *mutableVeilLocal) Hash() foundation.Hash { return l.base.Hash() }
func (l *mutableVeilLocal) Sign(msg []byte) []byte {
	return l.base.Sign(msg)
}
func (l *mutableVeilLocal) Snapshot() foundation.NetworkDatabaseRouterInfo {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.snapshot
}

func (l *mutableVeilLocal) republishTimestamp(t *testing.T, now time.Time) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	raw := append([]byte(nil), l.base.identity...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(now.UnixMilli()))
	raw = append(raw, byte(len(l.addrs)))
	for _, address := range l.addrs {
		raw = append(raw, address.Cost)
		raw = binary.BigEndian.AppendUint64(raw, 0)
		raw = append(raw, byte(len(address.Transport)))
		raw = append(raw, address.Transport...)
		var err error
		raw, err = appendTransportTestMapping(raw, address.Options)
		if err != nil {
			t.Fatal(err)
		}
	}
	raw = append(raw, 0)
	options := []transportTestOption{
		{Key: "caps", Value: "LR"},
		{Key: "netId", Value: strconv.Itoa(int(l.base.netID))},
		{Key: "router.version", Value: "0.9.67"},
	}
	var err error
	raw, err = appendTransportTestMapping(raw, options)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, ed25519.Sign(l.base.private, raw)...)
	info, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.snapshot = info
	l.mu.Unlock()
	return info
}

func waitUntilCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if cond() {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", desc)
		case <-ticker.C:
		}
	}
}

func TestVQUICShaped1250BCeilingAllSites(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	mgr, sess, peerRecv := makeVQUICTestSessionWithCiphers(t, now)
	mgr.padSmallPackets = true
	sess.mu.Lock()
	sess.datagramCapable = true
	sess.mu.Unlock()

	// 1. 1084 B inner IP -> 1215 B Protocol 241 I2NP -> 1218 B FrameDatagramLen.
	// Even with ackPending set, ACK must flush standalone rather than piggybacking > 1221 B.
	msg1084 := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 1, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0x45}, 1215-foundation.I2NPTransportHeaderLen),
	}
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, msg1084); err != nil {
		t.Fatalf("sendI2NPUnreliable(1215B): %v", err)
	}
	sess.mu.Lock()
	sess.ackPending = true
	sess.ackRanges = []dataplanevquic.ACKRange{{Start: 0, End: 5}}
	pkts := mgr.flushSessionTXLocked(sess, now.UnixNano(), nil)
	sess.mu.Unlock()
	if len(pkts) != 2 {
		t.Fatalf("expected 2 packets (standalone ACK + 1247B datagram), got %d", len(pkts))
	}
	for i, pkt := range pkts {
		if pkt.n > 1250 {
			t.Fatalf("packet %d UDP wire len = %d, exceeds 1250 B Chrome-QUICHE ceiling", i, pkt.n)
		}
		pkt.lease.ReleaseSensitive()
	}

	// 2. Two medium 650 B datagrams must NOT coalesce past 1221 B plaintext.
	medMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 2, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0x77}, 650-foundation.I2NPTransportHeaderLen),
	}
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, medMsg); err != nil {
		t.Fatal(err)
	}
	medMsg.Header.ID = 3
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, medMsg); err != nil {
		t.Fatal(err)
	}
	sess.mu.Lock()
	medPkts := mgr.flushSessionTXLocked(sess, now.UnixNano()+int64(time.Millisecond), nil)
	sess.mu.Unlock()
	if len(medPkts) != 2 {
		t.Fatalf("two 650B datagrams coalesced into %d packets, want 2 (<= 1250 B each)", len(medPkts))
	}
	for i, pkt := range medPkts {
		if pkt.n > 1250 {
			t.Fatalf("medium packet %d len = %d > 1250 B", i, pkt.n)
		}
		pkt.lease.ReleaseSensitive()
	}

	// 3. Reliable 1350 B message (e.g. 30s LeaseSet2 refresh) fragments with
	// maxFrag = 1190 B so every 1-RTT packet stays <= 1250 B wire.
	ls2Msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 4, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0x99}, 1350-foundation.I2NPTransportHeaderLen),
	}
	if err := mgr.sendI2NP(t.Context(), sess, ls2Msg); err != nil {
		t.Fatalf("sendI2NP(1350B): %v", err)
	}
	sess.mu.Lock()
	fragPkts := mgr.flushSessionTXLocked(sess, now.UnixNano()+2*int64(time.Millisecond), nil)
	sess.mu.Unlock()
	if len(fragPkts) < 2 {
		t.Fatalf("1350B reliable message produced %d packets, want >= 2 shaped fragments", len(fragPkts))
	}
	for i, pkt := range fragPkts {
		if pkt.n > 1250 {
			t.Fatalf("fragment packet %d len = %d > 1250 B", i, pkt.n)
		}
		pkt.lease.ReleaseSensitive()
	}

	// 4. 1280 B inner UDP escape hatch (1411 B I2NP) still fits uncoalesced <= 1452 B.
	escMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 5, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0x60}, 1411-foundation.I2NPTransportHeaderLen),
	}
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, escMsg); err != nil {
		t.Fatal(err)
	}
	sess.mu.Lock()
	escPkts := mgr.flushSessionTXLocked(sess, now.UnixNano()+3*int64(time.Millisecond), nil)
	sess.mu.Unlock()
	if len(escPkts) != 1 || escPkts[0].n > 1452 {
		t.Fatalf("escape hatch packets = %d (len=%d), want 1 packet <= 1452 B", len(escPkts), func() int {
			if len(escPkts) > 0 {
				return escPkts[0].n
			}
			return 0
		}())
	}
	wireBytes, _ := escPkts[0].lease.Bytes(escPkts[0].n)
	wireCopy := append([]byte(nil), wireBytes...)
	escPkts[0].lease.ReleaseSensitive()
	if _, _, _, _, err := dataplanevquic.OpenShortHeaderPacket(wireCopy, peerRecv, func(bool) *dataplanevquic.PacketCipher { return peerRecv }, 0); err != nil {
		t.Fatalf("escape hatch OpenShortHeaderPacket: %v", err)
	}
}

func TestConnectedUDPSocketEpochsAndRotationBudget(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr).AddrPort()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rErr := echoConn.ReadFromUDPAddrPort(buf)
			if rErr != nil {
				return
			}
			_, _ = echoConn.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	sock, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{MaxPeers: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()

	gen1, err := sock.AcquirePeerGen(echoAddr)
	if err != nil || gen1 == 0 {
		t.Fatalf("AcquirePeerGen = (%d, %v), want (>=1, nil)", gen1, err)
	}
	gen2, err := sock.OpenRotationPeer(echoAddr)
	if err != nil || gen2 == 0 || gen2 == gen1 {
		t.Fatalf("OpenRotationPeer = (%d, %v), want distinct >=1", gen2, err)
	}
	// Per-remote 2-slot cap rejects a 3rd simultaneous slot.
	if _, err := sock.OpenRotationPeer(echoAddr); !errors.Is(err, ErrConnectedUDPPeerLimit) {
		t.Fatalf("3rd slot for same remote err = %v, want ErrConnectedUDPPeerLimit", err)
	}

	// WriteBatchPrefixGen isolates gen1 and gen2 across separate sockets, and
	// ReadBatchGen reports each packet's originating generation accurately.
	wBatch, err := dataplanessu2.NewBatch(2, 64)
	if err != nil {
		t.Fatal(err)
	}
	wPkts := wBatch.Packets()
	copy(wPkts[0].Data, []byte("epoch-one"))
	wPkts[0].Len = len("epoch-one")
	wPkts[0].Addr = echoAddr
	copy(wPkts[1].Data, []byte("epoch-two"))
	wPkts[1].Len = len("epoch-two")
	wPkts[1].Addr = echoAddr
	if written, wErr := sock.WriteBatchPrefixGen(wBatch, []uint64{gen1, gen2}, 2); wErr != nil || written != 2 {
		t.Fatalf("WriteBatchPrefixGen = (%d, %v), want (2, nil)", written, wErr)
	}

	rBatch, err := dataplanessu2.NewBatch(4, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var gotGens [4]uint64
	seen := make(map[uint64]string)
	_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(seen) < 2 {
		n, rErr := sock.ReadBatchGen(rBatch, gotGens[:])
		if rErr != nil {
			t.Fatalf("ReadBatchGen: %v", rErr)
		}
		rp := rBatch.Packets()
		for i := range n {
			seen[gotGens[i]] = string(rp[i].Data[:rp[i].Len])
		}
	}
	if seen[gen1] != "epoch-one" || seen[gen2] != "epoch-two" {
		t.Fatalf("epoch isolation mismatch: got %v", seen)
	}

	// RetirePeerGen(gen1) promotes gen2 to active and fails closed on gen1 writes.
	sock.RetirePeerGen(echoAddr, gen1)
	if _, wErr := sock.WriteToUDPAddrPortGen([]byte("stale"), echoAddr, gen1); !errors.Is(wErr, errConnectedUDPPeerClosed) {
		t.Fatalf("WriteToUDPAddrPortGen(retired gen1) = %v, want errConnectedUDPPeerClosed", wErr)
	}
	if _, wErr := sock.WriteToUDPAddrPortGen([]byte("alive"), echoAddr, gen2); wErr != nil {
		t.Fatalf("WriteToUDPAddrPortGen(promoted gen2) = %v, want nil", wErr)
	}

	// Global rotation cap of maxConnectedUDPRotationPeers (4).
	extraAddrs := make([]netip.AddrPort, 5)
	for i := range extraAddrs {
		ln, lErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if lErr != nil {
			t.Fatal(lErr)
		}
		defer ln.Close()
		extraAddrs[i] = ln.LocalAddr().(*net.UDPAddr).AddrPort()
		if _, aErr := sock.AcquirePeerGen(extraAddrs[i]); aErr != nil {
			t.Fatal(aErr)
		}
	}
	for i := range maxConnectedUDPRotationPeers {
		if _, rErr := sock.OpenRotationPeer(extraAddrs[i]); rErr != nil {
			t.Fatalf("OpenRotationPeer #%d: %v", i, rErr)
		}
	}
	if _, rErr := sock.OpenRotationPeer(extraAddrs[maxConnectedUDPRotationPeers]); !errors.Is(rErr, ErrConnectedUDPPeerLimit) {
		t.Fatalf("5th global rotation err = %v, want ErrConnectedUDPPeerLimit", rErr)
	}
}

func TestVTLSRICacheTicketAndLifecycleRotation(t *testing.T) {
	const netID = 105
	clock := newAtomicTestClock(time.Now().UTC())
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()
	bTCP := lnB.Addr().(*net.TCPAddr)
	shortID, _ := veil.ParseShortID("0102030405060708")

	addrsA := []transportTestAddress{{
		Cost:      5,
		Transport: "VTLS",
		Options: []transportTestOption{
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}
	addrsB := []transportTestAddress{{
		Cost:      5,
		Transport: "VTLS",
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "port", Value: strconv.Itoa(bTCP.Port)},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}

	localA := newMutableVeilLocal(t, netID, addrsA, clock.Now())
	localB := newMutableVeilLocal(t, netID, addrsB, clock.Now())
	peersA := newTransportTestPeers()
	peersB := newTransportTestPeers()
	_ = peersA.AdmitRouterInfo(localB.Snapshot(), uint64(clock.Now().UnixMilli()))
	_ = peersB.AdmitRouterInfo(localA.Snapshot(), uint64(clock.Now().UnixMilli()))

	var establishedA, establishedB atomic.Int32
	gotAtB := make(chan uint32, 64)
	mgrA, err := NewVTLSManager(VTLSManagerConfig{
		Peers:                peersA,
		StaticPrivate:        keyA.Bytes(),
		ShortID:              shortID,
		NetworkID:            netID,
		AllowedSNIs:          []string{"fonts.gstatic.com"},
		MaxSessions:          1,
		PadSmallRecords:      true,
		OnSessionEstablished: func(foundation.Hash, bool) { establishedA.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVTLSManager(VTLSManagerConfig{
		Peers:                peersB,
		StaticPrivate:        keyB.Bytes(),
		ShortID:              shortID,
		NetworkID:            netID,
		AllowedSNIs:          []string{"fonts.gstatic.com"},
		PadSmallRecords:      true,
		OnSessionEstablished: func(foundation.Hash, bool) { establishedB.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := mgrA.Start(ctx, TransportBindings{
		LocalInfo:  localA,
		Clock:      clock,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()
	if err := mgrB.Start(ctx, TransportBindings{
		VTLS:       lnB,
		LocalInfo:  localB,
		Clock:      clock,
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error { gotAtB <- msg.Header.ID; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	// Connection #1: full RI -> receives post-install FrameNewRICacheTicket.
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("conn #1 EnsureSession: %v", err)
	}
	var srvStatic [32]byte
	copy(srvStatic[:], keyB.PublicKey().Bytes())
	waitUntilCondition(t, 3*time.Second, "VTLS client ticket cache populated", func() bool {
		_, ok := mgrA.clientTicketCache.Get(localB.Hash(), srvStatic, localRIIdentityDigest(localA.Snapshot()), clock.Now())
		return ok
	})

	// Connection #2: routine 30m timestamp-only RI refresh on BOTH client and server.
	// Client keeps ticket (matching identityDigest); server hits 2-slot prevRIHash!
	clock.Advance(30 * time.Minute)
	newA := localA.republishTimestamp(t, clock.Now())
	_ = newA
	_ = localB.republishTimestamp(t, clock.Now())
	// Note: peersA still has the older localB snapshot (prevRIHash), simulating
	// NetDB propagation lag across a 30m republish!
	mgrA.DropSession(localB.Hash())
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("conn #2 (ticket across 30m timestamp refresh) EnsureSession: %v", err)
	}
	exp := uint64(clock.Now().Add(time.Minute).UnixMilli())
	if err := mgrA.Send(ctx, localB.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 7001, Expiration: exp},
		Payload: []byte("ticket-ok"),
	}); err != nil {
		t.Fatalf("conn #2 Send: %v", err)
	}
	select {
	case id := <-gotAtB:
		if id != 7001 {
			t.Fatalf("got ID %d, want 7001", id)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for conn #2 message")
	}

	// Connection #3: server restart (wipe RAM ticket keys) -> clean 1-retry full-RI
	// fallback without calling sniPicker.ReportFailure.
	mgrB.ticketIssuer.Wipe()
	mgrA.DropSession(localB.Hash())
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("conn #3 (server restart 1-retry fallback) EnsureSession: %#v", err)
	}
	waitUntilCondition(t, 3*time.Second, "fresh ticket re-issued after server restart", func() bool {
		_, ok := mgrA.clientTicketCache.Get(localB.Hash(), srvStatic, localRIIdentityDigest(localA.Snapshot()), clock.Now())
		return ok
	})

	// Active make-before-break rotation on MaxSessions=1:
	// OnSessionEstablished must NOT fire again on replacement, and zero frames drop.
	sessBefore := mgrA.session(localB.Hash())
	estBeforeA := establishedA.Load()
	estBeforeB := establishedB.Load()
	mgrA.startRotationDial(localB.Hash(), sessBefore)
	waitUntilCondition(t, 3*time.Second, "VTLS active rotation session swap", func() bool {
		cur := mgrA.session(localB.Hash())
		return cur != nil && cur != sessBefore
	})
	if establishedA.Load() != estBeforeA || establishedB.Load() != estBeforeB {
		t.Fatalf("OnSessionEstablished fired on replacement: A %d->%d, B %d->%d",
			estBeforeA, establishedA.Load(), estBeforeB, establishedB.Load())
	}
	// Verify displaced session moved into drainingByPeer and completes after overlap window.
	mgrA.mu.RLock()
	hasDrain := mgrA.drainingByPeer[localB.Hash()] != nil
	mgrA.mu.RUnlock()
	if !hasDrain {
		t.Fatal("expected displaced VTLS session to enter drainingByPeer")
	}
	for i := range 16 {
		if err := mgrA.Send(ctx, localB.Hash(), foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: uint32(8000 + i), Expiration: exp},
			Payload: []byte("post-rotate"),
		}); err != nil {
			t.Fatalf("post-rotate Send %d: %v", i, err)
		}
	}
	for range 16 {
		select {
		case <-gotAtB:
		case <-ctx.Done():
			t.Fatal("timed out waiting for post-rotate VTLS messages")
		}
	}

	// SetPeerAdmission bumps admissionGen (revoking old tickets) AND dynamic
	// PeerAdmission(RemoteAddr) denial rejects a valid-admissionGen ticket
	// before FrameRouterInfoAck is sent.
	var denyInbound atomic.Bool
	mgrB.SetPeerAdmission(func(context.Context, PeerAdmission) error {
		if denyInbound.Load() {
			return ErrPeerDenied
		}
		return nil
	})
	// Reconnect once under the new admissionGen so client holds a fresh ticket
	// with matching admissionGen, then flip denyInbound=true to test live ticket denial.
	mgrA.DropSession(localB.Hash())
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("expected reconnect after admissionGen bump via 1-retry fallback: %v", err)
	}
	waitUntilCondition(t, 3*time.Second, "fresh ticket under updated admissionGen", func() bool {
		_, ok := mgrA.clientTicketCache.Get(localB.Hash(), srvStatic, localRIIdentityDigest(localA.Snapshot()), clock.Now())
		return ok
	})
	denyInbound.Store(true)
	mgrA.DropSession(localB.Hash())
	_ = mgrA.EnsureSession(ctx, localB.Hash())
	if mgrB.HasSession(localA.Hash()) {
		t.Fatal("server unexpectedly installed session for PeerAdmission-denied client")
	}
	waitUntilCondition(t, 3*time.Second, "denied client session closed", func() bool {
		return !mgrA.HasSession(localB.Hash())
	})
	denyInbound.Store(false)
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("expected re-admitted peer to succeed: %v", err)
	}

	// Idle rotation: keepalive must NOT refresh LastAppActivityTime; advancing
	// clock past idleRotateAfter retires session and expires SNI affinity.
	activeSess := mgrA.session(localB.Hash())
	lastAppBefore := activeSess.LastAppActivityTime()
	if err := activeSess.WriteKeepalive(); err != nil {
		t.Fatalf("WriteKeepalive: %v", err)
	}
	if !activeSess.LastAppActivityTime().Equal(lastAppBefore) {
		t.Fatal("FrameKeepalive unexpectedly refreshed LastAppActivityTime")
	}
	clock.Advance(12 * time.Minute)
	_ = mgrA.tickMaintenance(ctx, nil)
	if mgrA.HasSession(localB.Hash()) {
		t.Fatal("expected VTLS idle rotation to retire inactive session")
	}
}

func TestVQUICRICacheTicketAndSymmetricZeroLossRotation(t *testing.T) {
	const netID = 105
	clock := newAtomicTestClock(time.Now().UTC())
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	udpB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpB.Close()
	bUDP := udpB.LocalAddr().(*net.UDPAddr)
	connA, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{MaxPeers: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	shortID, _ := veil.ParseShortID("1122334455667788")

	addrsA := []transportTestAddress{{
		Cost:      5,
		Transport: "VQUIC",
		Options: []transportTestOption{
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}
	addrsB := []transportTestAddress{{
		Cost:      5,
		Transport: "VQUIC",
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "port", Value: strconv.Itoa(bUDP.Port)},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}

	localA := newMutableVeilLocal(t, netID, addrsA, clock.Now())
	localB := newMutableVeilLocal(t, netID, addrsB, clock.Now())
	peersA := newTransportTestPeers()
	peersB := newTransportTestPeers()
	_ = peersA.AdmitRouterInfo(localB.Snapshot(), uint64(clock.Now().UnixMilli()))
	_ = peersB.AdmitRouterInfo(localA.Snapshot(), uint64(clock.Now().UnixMilli()))

	var establishedA, establishedB atomic.Int32
	gotAtB := make(chan uint32, 512)
	mgrA, err := NewVQUICManager(VQUICManagerConfig{
		Peers:                peersA,
		StaticPrivate:        keyA.Bytes(),
		ShortID:              shortID,
		NetworkID:            netID,
		AllowedSNIs:          []string{"fonts.gstatic.com"},
		OutboundOnly:         true,
		MaxSessions:          1,
		PadSmallPackets:      true,
		OnSessionEstablished: func(foundation.Hash, bool) { establishedA.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVQUICManager(VQUICManagerConfig{
		Peers:                peersB,
		StaticPrivate:        keyB.Bytes(),
		ShortID:              shortID,
		NetworkID:            netID,
		AllowedSNIs:          []string{"fonts.gstatic.com"},
		PadSmallPackets:      true,
		OnSessionEstablished: func(foundation.Hash, bool) { establishedB.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := mgrA.Start(ctx, TransportBindings{
		VQUIC:      connA,
		LocalInfo:  localA,
		Clock:      clock,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()
	if err := mgrB.Start(ctx, TransportBindings{
		VQUIC:      udpB,
		LocalInfo:  localB,
		Clock:      clock,
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error { gotAtB <- msg.Header.ID; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	// Connection #1: full RI -> receives post-install FrameNewRICacheTicket + datagramCapable.
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VQUIC conn #1 EnsureSession: %v", err)
	}
	var srvStatic [32]byte
	copy(srvStatic[:], keyB.PublicKey().Bytes())
	waitUntilCondition(t, 3*time.Second, "VQUIC client ticket cache populated", func() bool {
		_, ok := mgrA.clientTicketCache.Get(localB.Hash(), srvStatic, localRIIdentityDigest(localA.Snapshot()), clock.Now())
		return ok
	})

	// Connection #2: ticket handshake -> FrameRouterInfoAck preserves FrameObservedAddr (datagramCapable=true).
	mgrA.DropSession(localB.Hash())
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VQUIC conn #2 (ticket) EnsureSession: %v", err)
	}
	sess2 := mgrA.session(localB.Hash())
	if sess2 == nil || !sess2.datagramCapable || sess2.socketGen == 0 {
		t.Fatalf("conn #2 session invalid: sess=%v datagramCapable=%v socketGen=%d", sess2 != nil, sess2 != nil && sess2.datagramCapable, func() uint64 {
			if sess2 != nil {
				return sess2.socketGen
			}
			return 0
		}())
	}

	// Server restart (wiped ticket keys) -> 0x1c 0x00 close + clean 1-retry full-RI fallback.
	mgrB.ticketIssuer.Wipe()
	mgrA.DropSession(localB.Hash())
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VQUIC conn #3 (server restart 1-retry) EnsureSession: %v", err)
	}
	waitUntilCondition(t, 3*time.Second, "VQUIC fresh ticket after restart", func() bool {
		_, ok := mgrA.clientTicketCache.Get(localB.Hash(), srvStatic, localRIIdentityDigest(localA.Snapshot()), clock.Now())
		return ok
	})

	// Symmetric client + server zero-loss make-before-break rotation under active
	// load (> 256 messages, MaxSessions = 1).
	oldSessA := mgrA.session(localB.Hash())
	oldGen := oldSessA.socketGen
	estBeforeA := establishedA.Load()
	estBeforeB := establishedB.Load()
	exp := uint64(clock.Now().Add(time.Minute).UnixMilli())

	const totalMsgs = 300
	sendErrCh := make(chan error, 1)
	go func() {
		for i := range totalMsgs {
			if i == 80 {
				mgrA.startRotationDial(localB.Hash(), oldSessA)
			}
			if sErr := mgrA.Send(ctx, localB.Hash(), foundation.I2NPMessage{
				Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: uint32(10_000 + i), Expiration: exp},
				Payload: bytes.Repeat([]byte{byte(i)}, 200),
			}); sErr != nil {
				sendErrCh <- sErr
				return
			}
		}
		sendErrCh <- nil
	}()
	if sErr := <-sendErrCh; sErr != nil {
		t.Fatalf("Send during VQUIC rotation failed: %v", sErr)
	}
	seenIDs := make(map[uint32]bool, totalMsgs)
	for len(seenIDs) < totalMsgs {
		select {
		case id := <-gotAtB:
			seenIDs[id] = true
		case <-ctx.Done():
			t.Fatalf("received %d/%d messages across VQUIC rotation before timeout", len(seenIDs), totalMsgs)
		}
	}
	waitUntilCondition(t, 3*time.Second, "VQUIC active rotation completed", func() bool {
		cur := mgrA.session(localB.Hash())
		return cur != nil && cur != oldSessA && cur.socketGen != oldGen
	})
	if establishedA.Load() != estBeforeA || establishedB.Load() != estBeforeB {
		t.Fatalf("OnSessionEstablished fired on VQUIC rotation: A %d->%d, B %d->%d",
			estBeforeA, establishedA.Load(), estBeforeB, establishedB.Load())
	}

	// Advance clock past max drain deadline (3s) so both draining sessions close and retire oldGen.
	clock.Advance(4 * time.Second)
	mgrA.tickMaintenance(false, nil)
	mgrB.tickMaintenance(false, nil)
	waitUntilCondition(t, 3*time.Second, "drainingByPeer cleared on both client and server", func() bool {
		return mgrA.drainingCount.Load() == 0 && mgrB.drainingCount.Load() == 0
	})

	// Idle rotation on VQUIC: advancing clock past idleRotateAfter retires session.
	clock.Advance(12 * time.Minute)
	mgrA.tickMaintenance(false, nil)
	if mgrA.HasSession(localB.Hash()) {
		t.Fatal("expected VQUIC idle rotation to retire inactive session")
	}
}

func TestVTLSAndVQUICLegacyClientGateAndPostHandshakeRejection(t *testing.T) {
	const netID = 105
	now := time.Now().UTC()
	keyA, _ := veil.GenerateX25519Key()
	keyB, _ := veil.GenerateX25519Key()
	shortID, _ := veil.ParseShortID("aabbccddeeff0011")

	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()
	bTCP := lnB.Addr().(*net.TCPAddr)

	addrsA := []transportTestAddress{{
		Cost:      5,
		Transport: "VTLS",
		Options: []transportTestOption{
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}
	addrsB := []transportTestAddress{{
		Cost:      5,
		Transport: "VTLS",
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "port", Value: strconv.Itoa(bTCP.Port)},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}
	localA := newVeilTestLocal(t, netID, addrsA, now)
	localB := newVeilTestLocal(t, netID, addrsB, now)
	peersB := newTransportTestPeers()
	_ = peersB.AdmitRouterInfo(localA.Snapshot(), uint64(now.UnixMilli()))

	mgrB, err := NewVTLSManager(VTLSManagerConfig{
		Peers:         peersB,
		StaticPrivate: keyB.Bytes(),
		ShortID:       shortID,
		NetworkID:     netID,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := mgrB.Start(ctx, TransportBindings{
		VTLS:       lnB,
		LocalInfo:  localB,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	// Legacy v=2 VTLS client (SupportRICache: false) must receive ZERO FrameNewRICacheTicket
	// frames, and sending post-handshake FrameRouterInfoAck must close the session.
	rawConn, err := net.Dial("tcp", lnB.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	cliSess, _, err := dataplanevtls.ClientHandshake(ctx, rawConn, dataplanevtls.ClientConfig{
		ServerStaticPublic: keyB.PublicKey().Bytes(),
		ServerRouterHash:   localB.Hash(),
		NetworkID:          netID,
		ShortID:            shortID,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    localA.Snapshot().Bytes(),
		SignClientAuth:     func(p []byte) ([]byte, error) { return localA.Sign(p), nil },
		SupportRICache:     false,
	})
	if err != nil {
		t.Fatalf("legacy VTLS ClientHandshake: %v", err)
	}
	defer cliSess.Close()

	// Send an I2NP ping from server to client; first frame received by legacy client
	// must be FrameI2NP, never FrameNewRICacheTicket!
	waitUntilCondition(t, 3*time.Second, "server installed legacy session", func() bool {
		return mgrB.HasSession(localA.Hash())
	})
	if err := mgrB.Send(ctx, localA.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 9001, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: []byte("legacy-ok"),
	}); err != nil {
		t.Fatalf("server Send to legacy client: %v", err)
	}
	ft, _, err := cliSess.ReadFrame()
	if err != nil {
		t.Fatalf("legacy client ReadFrame: %v", err)
	}
	if ft == dataplanevtls.FrameNewRICacheTicket {
		t.Fatal("server sent FrameNewRICacheTicket to legacy v=2 client with SupportRICache=false")
	}
	if ft != dataplanevtls.FrameI2NP {
		t.Fatalf("legacy client got frame type %#x, want FrameI2NP", ft)
	}

	// Post-handshake FrameRouterInfoAck from client must be rejected by server.
	if err := cliSess.WriteFrameSync(ctx, dataplanevtls.FrameRouterInfoAck, nil); err != nil {
		t.Fatalf("WriteFrameSync(FrameRouterInfoAck): %v", err)
	}
	waitUntilCondition(t, 3*time.Second, "server rejected post-handshake FrameRouterInfoAck", func() bool {
		return !mgrB.HasSession(localA.Hash())
	})

	// Verify VQUIC legacy client gate: SupportRICache=false -> ServerHandshakeState.ClientSupportsRICache==false.
	vquicCli, initials, err := dataplanevquic.BuildClientInitial(dataplanevquic.ClientConfig{
		ServerStaticPublic: keyB.PublicKey().Bytes(),
		ServerRouterHash:   localB.Hash(),
		NetworkID:          netID,
		ShortID:            shortID,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    localA.Snapshot().Bytes(),
		SignClientAuth:     func(p []byte) ([]byte, error) { return localA.Sign(p), nil },
		SupportRICache:     false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vquicCli.Wipe()
	srvHS, _, _, err := dataplanevquic.AcceptClientInitialPackets(initials, dataplanevquic.ServerConfig{
		StaticPrivate:   keyB.Bytes(),
		NetworkID:       netID,
		ShortID:         shortID,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		LocalRouterInfo: localB.Snapshot().Bytes(),
		LocalRouterHash: localB.Hash(),
		Replay:          veil.NewReplayRing(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvHS.Wipe()
	defer srvHS.Client1RTT.Wipe()
	defer srvHS.Server1RTT.Wipe()
	if srvHS.ClientSupportsRICache {
		t.Fatal("expected ClientSupportsRICache=false for legacy VQUIC client")
	}
	_ = sha256.Sum256(localA.Snapshot().Bytes())
}

func TestVQUICFrameRouterInfoZeroLenAndDrainingQuietWindow(t *testing.T) {
	// Zero-length FrameRouterInfo must be rejected by ParseFramesInto.
	var frames dataplanevquic.ParsedFrames
	if err := dataplanevquic.ParseFramesInto([]byte{dataplanevquic.FrameRouterInfo, 0, 0}, &frames, false); err == nil {
		t.Fatal("expected ParseFramesInto to reject zero-length FrameRouterInfo")
	}

	// Draining session must stay open past minDrainNano while peer RX is still active,
	// then close once RX goes quiet for vquicDrainRxQuietWindow.
	clock := newAtomicTestClock(time.Unix(1_760_000_000, 0).UTC())
	keyA, _ := veil.GenerateX25519Key()
	shortID, _ := veil.ParseShortID("1122334455667788")
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         newTransportTestPeers(),
		StaticPrivate: keyA.Bytes(),
		ShortID:       shortID,
		NetworkID:     105,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{0xaa}
	remote := netip.MustParseAddrPort("127.0.0.1:4433")
	sess := mgr.newSession(peer, true, [dataplanevquic.ConnIDLen]byte{1}, [dataplanevquic.ConnIDLen]byte{2}, remote, nil, nil, 1, 0, clock.Now())
	nowNano := mgr.monoNano(clock.Now())
	sess.mu.Lock()
	sess.draining = true
	sess.minDrainNano = nowNano + int64(time.Second)
	sess.drainDeadlineNano = nowNano + int64(2500*time.Millisecond)
	sess.lastRxNano = nowNano + int64(900*time.Millisecond)
	sess.recomputeNextWorkNanoLocked(0, 0)
	sess.mu.Unlock()
	mgr.mu.Lock()
	mgr.drainingByPeer[peer] = sess
	mgr.sessionsByCID[sess.localCID] = sess
	mgr.publishSessionMapsLocked()
	mgr.mu.Unlock()

	// At +1100ms: past minDrainNano (1000ms), but only 200ms since lastRxNano -> must stay open!
	mgr.maintainSession(sess, nowNano+int64(1100*time.Millisecond))
	sess.mu.Lock()
	closedEarly := sess.closed
	sess.mu.Unlock()
	if closedEarly {
		t.Fatal("draining VQUIC session closed early while peer RX was still active (< 500ms quiet)")
	}

	// At +1450ms: 550ms since lastRxNano (>= 500ms quiet) and past minDrainNano -> closes cleanly!
	mgr.maintainSession(sess, nowNano+int64(1450*time.Millisecond))
	sess.mu.Lock()
	closedAfterQuiet := sess.closed
	sess.mu.Unlock()
	if !closedAfterQuiet {
		t.Fatal("expected draining VQUIC session to close once peer RX went quiet for >= 500ms")
	}
}

func TestPreparedRouteSenderBulkDatagramRatchetSyncDecoupling(t *testing.T) {
	nowMs := uint64(1_760_000_000_000)
	nowFn := func() uint64 { return nowMs }

	senderDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer senderDest.ReleaseSensitive()
	recvDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer recvDest.ReleaseSensitive()
	senderRatchet, err := dataplanegarlic.NewRatchetManager(senderDest, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer senderRatchet.ReleaseSensitive()
	recvRatchet, err := dataplanegarlic.NewRatchetManager(recvDest, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer recvRatchet.ReleaseSensitive()

	var blocksMu sync.Mutex
	var unreliableCalls, reliableCalls atomic.Int32
	rt := dataplanetunnel.NewRuntime(dataplanetunnel.RuntimeConfig{Now: nowFn})
	token, err := rt.RegisterOutbound(dataplanetunnel.OutboundCircuit{ID: 10, NextTunnelID: 20})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.RemoveCircuit(token)

	// Capture reliable vs unreliable tunnel blocks to verify NextKey decoupling
	// and the 100ms reliable DH sync throttle.
	const garlicOffset = foundation.I2NPStandardHeaderLen + 4
	var reliablePkts, unreliablePkts [][]byte
	tunnelWriter := preparedTestWriter(func(_ context.Context, _ dataplanetunnel.CircuitToken, block dataplanetunnel.Block) error {
		pkt := bytes.Clone(block.Data[garlicOffset:])
		blocksMu.Lock()
		if block.Unreliable {
			unreliableCalls.Add(1)
			unreliablePkts = append(unreliablePkts, pkt)
		} else {
			reliableCalls.Add(1)
			reliablePkts = append(reliablePkts, pkt)
		}
		blocksMu.Unlock()
		return nil
	})

	sender, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
		Owner:   senderDest.Hash(),
		Garlic:  dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{}),
		Ratchet: senderRatchet,
		Tunnels: tunnelWriter,
		Now:     nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.ReleaseSensitive()

	remote := recvDest.Hash()
	recvPub := recvDest.X25519Public()
	if err := sender.InstallRoute(PreparedRoute{
		Owner:      senderDest.Hash(),
		Remote:     remote,
		Generation: 1,
		KeyType:    foundation.CryptoX25519,
		KeyData:    recvPub[:],
		Circuit:    token,
		Gateway:    foundation.Hash{3},
		TunnelID:   4,
		Expires:    nowMs + 600_000,
	}); err != nil {
		t.Fatal(err)
	}

	// Bootstrap NS -> NSR so sender enters ExistingSession mode.
	bootstrapDelivery := dataplanestreamingtunnel.Delivery{
		From:     senderDest.Hash(),
		To:       remote,
		Protocol: dataplanedatagram.ProtocolSessionDatagram,
		Payload:  []byte("bootstrap"),
	}
	if err := sender.SendTunnel(t.Context(), bootstrapDelivery); err != nil {
		t.Fatalf("bootstrap SendTunnel: %v", err)
	}
	blocksMu.Lock()
	if len(reliablePkts) == 0 {
		blocksMu.Unlock()
		t.Fatal("expected initial NewSession on reliable path")
	}
	nsPkt := reliablePkts[0]
	blocksMu.Unlock()
	rxBuf := make([]byte, 4096)
	replyBuf := make([]byte, 4096)
	nsRes, err := recvRatchet.Receive(rxBuf, replyBuf, nsPkt, nowMs)
	if err != nil {
		t.Fatalf("recv Receive(NS): %v", err)
	}
	if nsRes.Candidate != nil {
		if _, err := recvRatchet.CommitNew(nsRes.Candidate, nsRes.Peer, nowMs); err != nil {
			t.Fatalf("recv CommitNew: %v", err)
		}
	}
	if len(nsRes.Reply) == 0 {
		t.Fatal("expected NSR reply from receiver")
	}
	if _, err := senderRatchet.Receive(rxBuf, replyBuf, nsRes.Reply, nowMs); err != nil {
		t.Fatalf("sender Receive(NSR): %v", err)
	}
	// Reset counters after handshake bootstrap.
	reliableCalls.Store(0)
	unreliableCalls.Store(0)
	blocksMu.Lock()
	reliablePkts = nil
	unreliablePkts = nil
	blocksMu.Unlock()

	// Drive bulk >900B SessionDatagram packets across the jittered DH ratchet boundary
	// ([3072, 5120]) without advancing nowMs, verifying:
	// 1. Every bulk packet stays constant-size (no +38B/+76B inline NextKey spike),
	// 2. Reliable DH sync fires once and is throttled by the 100ms same-gen CAS gate,
	// 3. Advancing nowMs by 100ms allows a subsequent reliable DH sync if still pending.
	bulkPayload := make([]byte, 1084)
	for i := range bulkPayload {
		bulkPayload[i] = byte(i)
	}
	var firstLen int
	triggeredAt := -1
	for i := range 5200 {
		if err := sender.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
			From:     senderDest.Hash(),
			To:       remote,
			Protocol: dataplanedatagram.ProtocolSessionDatagram,
			Payload:  bulkPayload,
		}); err != nil {
			t.Fatalf("bulk SendTunnel %d: %v", i, err)
		}
		blocksMu.Lock()
		pkt := unreliablePkts[len(unreliablePkts)-1]
		blocksMu.Unlock()
		if firstLen == 0 {
			firstLen = len(pkt)
		} else if len(pkt) != firstLen {
			t.Fatalf("bulk datagram %d len = %d, want constant %d (NextKey leaked into bulk datagram)", i, len(pkt), firstLen)
		}
		if _, err := recvRatchet.Receive(rxBuf, replyBuf, pkt, nowMs); err != nil {
			t.Fatalf("recv Receive(bulk %d): %v", i, err)
		}
		if triggeredAt < 0 && reliableCalls.Load() > 0 {
			triggeredAt = i
		}
		if triggeredAt >= 0 && i-triggeredAt >= 24 {
			break
		}
	}
	if triggeredAt < 0 {
		t.Fatal("reliable DH sync never triggered within 5200 bulk packets")
	}
	if gotRel := reliableCalls.Load(); gotRel != 1 {
		t.Fatalf("reliable DH sync count within 0ms = %d, want 1 (100ms CAS throttle)", gotRel)
	}
	// Advance clock by 100ms and send one more bulk packet -> triggers a second throttled sync
	// while NextKey is still unacknowledged; decrypting the sync on receiver delivers NextKey!
	nowMs += 100
	if err := sender.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
		From:     senderDest.Hash(),
		To:       remote,
		Protocol: dataplanedatagram.ProtocolSessionDatagram,
		Payload:  bulkPayload,
	}); err != nil {
		t.Fatalf("bulk SendTunnel after 100ms: %v", err)
	}
	if gotRel := reliableCalls.Load(); gotRel != 2 {
		t.Fatalf("reliable DH sync count after +100ms = %d, want 2", gotRel)
	}
	blocksMu.Lock()
	syncPkt := reliablePkts[0]
	blocksMu.Unlock()
	if _, err := recvRatchet.Receive(rxBuf, replyBuf, syncPkt, nowMs); err != nil {
		t.Fatalf("recv Receive(reliable DH sync): %v", err)
	}
}

func TestVQUICPaddedDirectSealAndZeroPeerCIDACKPiggybacking(t *testing.T) {
	// 1. Verify ParseFramesInto handles long contiguous FramePadding zero runs
	// before and after real frames without losing subsequent frames.
	var paddedPayload []byte
	paddedPayload = append(paddedPayload, make([]byte, 37)...)
	paddedPayload = append(paddedPayload, dataplanevquic.FramePing)
	paddedPayload = append(paddedPayload, make([]byte, 145)...)
	var parsed dataplanevquic.ParsedFrames
	if err := dataplanevquic.ParseFramesInto(paddedPayload, &parsed, false); err != nil {
		t.Fatalf("ParseFramesInto with zero-run padding: %v", err)
	}
	if !parsed.HasPing {
		t.Fatal("expected ParseFramesInto to decode FramePing after 37 leading zero bytes")
	}

	// 2. Verify a 1040 B TunnelData cell stays on direct-seal with unpadded
	// retxLease (payloadLen == 1040) while emitting padded wire packets <= 1250 B,
	// AND a zeroPeerCID (S->C) 1084 B VPN FrameDatagramLen (1218 B) piggybacks
	// a pending ACK in a single <= 1250 B packet rather than forcing a standalone ACK.
	clock := newAtomicTestClock(time.Unix(1_760_000_000, 0).UTC())
	keyA, _ := veil.GenerateX25519Key()
	shortID, _ := veil.ParseShortID("1122334455667788")
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:           newTransportTestPeers(),
		StaticPrivate:   keyA.Bytes(),
		ShortID:         shortID,
		NetworkID:       105,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		PadSmallPackets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	sendCipher, err := dataplanevquic.NewPacketCipher(veil.CipherSuiteAES128GCM, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sendCipher.Wipe()
	recvCipher, err := dataplanevquic.NewPacketCipher(veil.CipherSuiteAES128GCM, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	defer recvCipher.Wipe()

	remote := netip.MustParseAddrPort("127.0.0.1:4433")
	sess := mgr.newSession(foundation.Hash{0x55}, true, [dataplanevquic.ConnIDLen]byte{1}, [dataplanevquic.ConnIDLen]byte{}, remote, sendCipher, recvCipher, 1, 0, clock.Now())
	t.Cleanup(sess.close)
	sess.configureZeroCID(false, true, remote)
	sess.datagramCapable = true

	// Enqueue one 1037 B I2NP TunnelData message -> 1040 B FrameI2NPSingle.
	cellMsg := foundation.I2NPMessage{
		Header: foundation.I2NPHeader{
			Type:       foundation.I2NPTunnelData,
			ID:         77,
			Expiration: uint64(clock.Now().Add(time.Minute).UnixMilli()),
		},
		Payload: make([]byte, foundation.I2NPTunnelDataMessageLen),
	}
	if err := mgr.sendI2NP(t.Context(), sess, cellMsg); err != nil {
		t.Fatalf("sendI2NP(1024B cell): %v", err)
	}
	nowNano := mgr.monoNano(clock.Now())
	sess.mu.Lock()
	pkts := mgr.flushSessionTXLocked(sess, nowNano, nil)
	if len(pkts) != 1 {
		sess.mu.Unlock()
		t.Fatalf("1040B cell produced %d packets, want 1", len(pkts))
	}
	entry := sess.inFlight[sess.inFlightHead]
	sess.mu.Unlock()
	if entry.payloadLen != 1040 {
		t.Fatalf("1040B cell retx payloadLen = %d, want unpadded 1040", entry.payloadLen)
	}
	if pkts[0].n > 1250 {
		t.Fatalf("1040B padded wire len = %d, want <= 1250", pkts[0].n)
	}
	releaseVQUICEgressPackets(pkts)

	// Verify PTO retransmissions of the unpadded retxLease re-apply PadSmallPackets
	// padding on the wire (keeping wire len <= 1250 B and adding padding across retries).
	unpaddedWireLen := 1 + 0 + 2 + 1040 + dataplanevquic.AEADTagLen
	sawPaddedRetx := false
	retxTime := nowNano
	for range 4 {
		retxTime += int64(2 * time.Second)
		sess.mu.Lock()
		retxPkts, expired := mgr.processPTORetransmitsLocked(sess, retxTime, nil)
		sess.mu.Unlock()
		if expired || len(retxPkts) != 1 {
			releaseVQUICEgressPackets(retxPkts)
			t.Fatalf("PTO retx produced (%d, expired=%t), want (1, false)", len(retxPkts), expired)
		}
		if retxPkts[0].n > 1250 {
			n := retxPkts[0].n
			releaseVQUICEgressPackets(retxPkts)
			t.Fatalf("PTO retx wire len = %d, want <= 1250", n)
		}
		if retxPkts[0].n > unpaddedWireLen {
			sawPaddedRetx = true
		}
		releaseVQUICEgressPackets(retxPkts)
	}
	if !sawPaddedRetx {
		t.Fatalf("expected PTO retransmissions of 1040B cell under PadSmallPackets to be padded (> %d B)", unpaddedWireLen)
	}

	// Enqueue one 1215 B unreliable VPN datagram (1218 B FrameDatagramLen) with
	// an ACK pending on a zeroPeerCID (S->C) session -> must piggyback into 1 packet <= 1250 B!
	vpnMsg := foundation.I2NPMessage{
		Header: foundation.I2NPHeader{
			Type:       foundation.I2NPGarlic,
			ID:         78,
			Expiration: uint64(clock.Now().Add(time.Minute).UnixMilli()),
		},
		Payload: make([]byte, 1206), // 9 B I2NP transport header + 1206 B = 1215 B -> 1218 B FrameDatagramLen
	}
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, vpnMsg); err != nil {
		t.Fatalf("sendI2NPUnreliable(1218B): %v", err)
	}
	sess.mu.Lock()
	sess.ackPending = true
	sess.ackPendingSinceNano = nowNano
	sess.ackRanges = []dataplanevquic.ACKRange{{Start: 1, End: 10}}
	pkts2 := mgr.flushSessionTXLocked(sess, nowNano, nil)
	ackStillPending := sess.ackPending
	sess.mu.Unlock()
	if len(pkts2) != 1 {
		releaseVQUICEgressPackets(pkts2)
		t.Fatalf("S->C zeroPeerCID 1218B datagram + pending ACK produced %d packets, want 1 piggybacked packet", len(pkts2))
	}
	if ackStillPending {
		releaseVQUICEgressPackets(pkts2)
		t.Fatal("expected pending ACK to be piggybacked onto S->C 1218B datagram")
	}
	if pkts2[0].n > 1250 {
		wireLen := pkts2[0].n
		releaseVQUICEgressPackets(pkts2)
		t.Fatalf("S->C piggybacked wire len = %d, want <= 1250", wireLen)
	}
	releaseVQUICEgressPackets(pkts2)

	// Verify fastRetransmitLostLocked also re-applies PadSmallPackets padding
	// on lost 1040 B cells and stays <= 1250 B wire length.
	if err := mgr.sendI2NP(t.Context(), sess, cellMsg); err != nil {
		t.Fatalf("sendI2NP(fastRetx cell): %v", err)
	}
	sess.mu.Lock()
	pkts3 := mgr.flushSessionTXLocked(sess, nowNano, nil)
	if len(pkts3) != 1 {
		sess.mu.Unlock()
		releaseVQUICEgressPackets(pkts3)
		t.Fatalf("fastRetx initial flush produced %d packets, want 1", len(pkts3))
	}
	releaseVQUICEgressPackets(pkts3)
	lostPN := sess.inFlight[(sess.inFlightHead+sess.inFlightLen-1)&(len(sess.inFlight)-1)].pn
	// Trigger fast-retransmit by advancing largestAckedPN beyond fast-retransmit gap.
	sess.hasAckedPN = true
	sess.largestAckedPN = lostPN + vquicFastRetransmitGap + 1
	fastPkts := mgr.fastRetransmitLostLocked(sess, nowNano+int64(time.Second), nil)
	sess.mu.Unlock()
	if len(fastPkts) == 0 {
		t.Fatal("expected fastRetransmitLostLocked to emit at least one packet")
	}
	sawPaddedFast := false
	for i, pkt := range fastPkts {
		if pkt.n > 1250 {
			releaseVQUICEgressPackets(fastPkts)
			t.Fatalf("fastRetx pkt[%d] wire len = %d, want <= 1250", i, pkt.n)
		}
		if pkt.n > unpaddedWireLen {
			sawPaddedFast = true
		}
	}
	releaseVQUICEgressPackets(fastPkts)
	if !sawPaddedFast {
		t.Fatalf("expected fastRetransmitLostLocked of 1040B cell under PadSmallPackets to be padded (> %d B)", unpaddedWireLen)
	}
}

func TestVQUICShapedUnreliableDatagramRecommendedAndEscapeHatch(t *testing.T) {
	clock := newAtomicTestClock(time.Unix(1_760_000_000, 0).UTC())
	key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, _ := veil.ParseShortID("1122334455667788")
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:           newTransportTestPeers(),
		StaticPrivate:   key.Bytes(),
		ShortID:         shortID,
		NetworkID:       105,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		PadSmallPackets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 7)
	}
	sendCipher, err := dataplanevquic.NewPacketCipher(veil.CipherSuiteAES128GCM, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sendCipher.Wipe)
	recvCipher, err := dataplanevquic.NewPacketCipher(veil.CipherSuiteAES128GCM, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(recvCipher.Wipe)
	remote := netip.MustParseAddrPort("127.0.0.1:4433")
	sess := mgr.newSession(foundation.Hash{0x66}, false, [dataplanevquic.ConnIDLen]byte{1}, [dataplanevquic.ConnIDLen]byte{2}, remote, sendCipher, recvCipher, 1, 0, clock.Now())
	t.Cleanup(sess.close)
	sess.datagramCapable = true

	nowNano := mgr.monoNano(clock.Now())
	exp := uint64(clock.Now().Add(time.Minute).UnixMilli())

	// 1. Recommended 1074 B ProtocolSessionDatagram -> 1205 B I2NP -> 1208 B FrameDatagramLen:
	//    fits in 1 shaped packet <= 1250 B WITH piggybacked ACK on C->S (8 B DCID).
	fitMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: 101, Expiration: exp},
		Payload: bytes.Repeat([]byte{0x31}, 1205-foundation.I2NPTransportHeaderLen),
	}
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, fitMsg); err != nil {
		t.Fatalf("shaped sendI2NPUnreliable(1205B): %v", err)
	}
	sess.mu.Lock()
	unrelQueued := len(sess.unreliableFrames) - sess.unreliableHead
	sess.ackPending = true
	sess.ackPendingSinceNano = nowNano
	sess.ackRanges = []dataplanevquic.ACKRange{{Start: 1, End: 5}}
	fitPkts := mgr.flushSessionTXLocked(sess, nowNano, nil)
	ackStillPending := sess.ackPending
	sess.mu.Unlock()
	if unrelQueued != 1 {
		releaseVQUICEgressPackets(fitPkts)
		t.Fatalf("shaped 1205B I2NP queued %d unreliable frames, want 1", unrelQueued)
	}
	if len(fitPkts) != 1 || ackStillPending || fitPkts[0].n > 1250 {
		n := 0
		if len(fitPkts) > 0 {
			n = fitPkts[0].n
		}
		releaseVQUICEgressPackets(fitPkts)
		t.Fatalf("shaped 1205B + ACK produced (pkts=%d, ackPending=%t, wireLen=%d), want (1, false, <=1250)", len(fitPkts), ackStillPending, n)
	}
	releaseVQUICEgressPackets(fitPkts)

	// 2. 1280 B IPv6 VPN escape hatch (1411 B I2NP <= vquicMaxUnreliableDatagram):
	//    remains a single unreliable FrameDatagramLen <= 1452 B UDP without reliable fragmentation.
	ipv6Msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: 102, Expiration: exp},
		Payload: bytes.Repeat([]byte{0x60}, 1411-foundation.I2NPTransportHeaderLen),
	}
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, ipv6Msg); err != nil {
		t.Fatalf("shaped sendI2NPUnreliable(1411B): %v", err)
	}
	sess.mu.Lock()
	ipv6Queued := len(sess.unreliableFrames) - sess.unreliableHead
	ipv6Pkts := mgr.flushSessionTXLocked(sess, nowNano+int64(time.Millisecond), nil)
	sess.mu.Unlock()
	if ipv6Queued != 1 || len(ipv6Pkts) != 1 || ipv6Pkts[0].n > 1452 {
		n := 0
		if len(ipv6Pkts) > 0 {
			n = ipv6Pkts[0].n
		}
		releaseVQUICEgressPackets(ipv6Pkts)
		t.Fatalf("1411B IPv6 escape hatch produced (queued=%d, pkts=%d, wireLen=%d), want (1, 1, <=1452)", ipv6Queued, len(ipv6Pkts), n)
	}
	releaseVQUICEgressPackets(ipv6Pkts)

	// 3. Oversized (> vquicMaxUnreliableDatagram) falls back to shaped reliable fragments <= 1250 B each.
	oversizedMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: 103, Expiration: exp},
		Payload: bytes.Repeat([]byte{0x77}, vquicMaxUnreliableDatagram+100),
	}
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, oversizedMsg); err != nil {
		t.Fatalf("shaped sendI2NPUnreliable(oversized): %v", err)
	}
	sess.mu.Lock()
	unrelOversized := len(sess.unreliableFrames) - sess.unreliableHead
	fragPkts := mgr.flushSessionTXLocked(sess, nowNano+2*int64(time.Millisecond), nil)
	sess.mu.Unlock()
	if unrelOversized != 0 || len(fragPkts) < 2 {
		releaseVQUICEgressPackets(fragPkts)
		t.Fatalf("oversized fallback produced (unrel=%d, pkts=%d), want (0, >=2)", unrelOversized, len(fragPkts))
	}
	for i, pkt := range fragPkts {
		if pkt.n > 1250 {
			releaseVQUICEgressPackets(fragPkts)
			t.Fatalf("oversized shaped fragment[%d] wire len = %d, want <= 1250", i, pkt.n)
		}
	}
	releaseVQUICEgressPackets(fragPkts)
}

func TestVeilResetSessionsForNetworkChangePreservesClientTicketsAndInspect(t *testing.T) {
	clock := newAtomicTestClock(time.Unix(1_760_000_000, 0).UTC())
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, _ := veil.ParseShortID("1122334455667788")
	var srvStatic [32]byte
	copy(srvStatic[:], keyB.PublicKey().Bytes())
	peerB := foundation.Hash{0xaa, 0xbb}
	idDigest := [32]byte{0x11, 0x22, 0x33}
	changedDigest := [32]byte{0x99, 0x88, 0x77}
	now := clock.Now()
	ticketEntry := veil.ClientRICacheEntry{
		Ticket:                 [veil.RICacheTicketSize]byte{1, 2, 3, 4},
		ServerStaticPublic:     srvStatic,
		ClientRIIdentityDigest: idDigest,
		ClientRIPublishedUnix:  now.Unix(),
		StoredAtUnixNano:       now.UnixNano(),
	}

	// Verify VQUICManager roaming reset vs full reset vs DisconnectPeer + InspectPeerSession.
	vquicMgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:           newTransportTestPeers(),
		StaticPrivate:   keyA.Bytes(),
		ShortID:         shortID,
		NetworkID:       105,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		PadSmallPackets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	vquicMgr.clientTicketCache.Put(peerB, ticketEntry, now)
	vquicMgr.serverRICache.Put(peerB, [32]byte{1}, []byte("cached-ri"), now.Unix(), now)

	vquicMgr.ResetSessionsForNetworkChange()
	if _, _, ok := vquicMgr.serverRICache.Get(peerB, [32]byte{1}, now); ok {
		t.Fatal("VQUIC ResetSessionsForNetworkChange must clear serverRICache")
	}
	if _, ok := vquicMgr.clientTicketCache.Get(peerB, srvStatic, idDigest, now); !ok {
		t.Fatal("VQUIC ResetSessionsForNetworkChange must preserve clientTicketCache for unchanged identity digest")
	}
	// Changed local RouterInfo identity digest must still invalidate & evict the ticket.
	if _, ok := vquicMgr.clientTicketCache.Get(peerB, srvStatic, changedDigest, now); ok {
		t.Fatal("VQUIC clientTicketCache must invalidate ticket on changed identity digest")
	}
	// Re-seed and confirm full ResetSessions clears clientTicketCache.
	vquicMgr.clientTicketCache.Put(peerB, ticketEntry, now)
	vquicMgr.ResetSessions()
	if _, ok := vquicMgr.clientTicketCache.Get(peerB, srvStatic, idDigest, now); ok {
		t.Fatal("VQUIC ResetSessions must clear clientTicketCache")
	}
	// Re-seed and confirm DisconnectPeer immediately deletes clientTicketCache.
	vquicMgr.clientTicketCache.Put(peerB, ticketEntry, now)
	vquicMgr.DisconnectPeer(peerB)
	if _, ok := vquicMgr.clientTicketCache.Get(peerB, srvStatic, idDigest, now); ok {
		t.Fatal("VQUIC DisconnectPeer must delete clientTicketCache for revoked peer")
	}

	// Verify VTLSManager roaming reset vs full reset vs DisconnectPeer.
	vtlsMgr, err := NewVTLSManager(VTLSManagerConfig{
		Peers:           newTransportTestPeers(),
		StaticPrivate:   keyA.Bytes(),
		ShortID:         shortID,
		NetworkID:       105,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		PadSmallRecords: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	vtlsMgr.clientTicketCache.Put(peerB, ticketEntry, now)
	vtlsMgr.serverRICache.Put(peerB, [32]byte{2}, []byte("cached-ri"), now.Unix(), now)

	vtlsMgr.ResetSessionsForNetworkChange()
	if _, _, ok := vtlsMgr.serverRICache.Get(peerB, [32]byte{2}, now); ok {
		t.Fatal("VTLS ResetSessionsForNetworkChange must clear serverRICache")
	}
	if _, ok := vtlsMgr.clientTicketCache.Get(peerB, srvStatic, idDigest, now); !ok {
		t.Fatal("VTLS ResetSessionsForNetworkChange must preserve clientTicketCache for unchanged identity digest")
	}
	vtlsMgr.ResetSessions()
	if _, ok := vtlsMgr.clientTicketCache.Get(peerB, srvStatic, idDigest, now); ok {
		t.Fatal("VTLS ResetSessions must clear clientTicketCache")
	}
	vtlsMgr.clientTicketCache.Put(peerB, ticketEntry, now)
	vtlsMgr.DisconnectPeer(peerB)
	if _, ok := vtlsMgr.clientTicketCache.Get(peerB, srvStatic, idDigest, now); ok {
		t.Fatal("VTLS DisconnectPeer must delete clientTicketCache for revoked peer")
	}
	// SetPeerAdmission must clear both clientTicketCache and serverRICache.
	vquicMgr.clientTicketCache.Put(peerB, ticketEntry, now)
	vquicMgr.serverRICache.Put(peerB, [32]byte{3}, []byte("cached-ri"), now.Unix(), now)
	vquicMgr.SetPeerAdmission(nil)
	if _, ok := vquicMgr.clientTicketCache.Get(peerB, srvStatic, idDigest, now); ok {
		t.Fatal("VQUIC SetPeerAdmission must clear clientTicketCache")
	}
	if _, _, ok := vquicMgr.serverRICache.Get(peerB, [32]byte{3}, now); ok {
		t.Fatal("VQUIC SetPeerAdmission must clear serverRICache")
	}

	// On public anonymity network (networkID=2), ResetSessionsForNetworkChange
	// MUST clear clientTicketCache to prevent cross-network roaming linkability.
	pubVQUIC, err := NewVQUICManager(VQUICManagerConfig{
		Peers:              newTransportTestPeers(),
		StaticPrivate:      keyA.Bytes(),
		ShortID:            shortID,
		NetworkID:          vquicPublicNetworkID,
		AllowPublicNetwork: true,
		AllowedSNIs:        []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pubVQUIC.clientTicketCache.Put(peerB, ticketEntry, now)
	pubVQUIC.ResetSessionsForNetworkChange()
	if _, ok := pubVQUIC.clientTicketCache.Get(peerB, srvStatic, idDigest, now); ok {
		t.Fatal("public VQUIC ResetSessionsForNetworkChange must clear clientTicketCache")
	}

	pubVTLS, err := NewVTLSManager(VTLSManagerConfig{
		Peers:              newTransportTestPeers(),
		StaticPrivate:      keyA.Bytes(),
		ShortID:            shortID,
		NetworkID:          vtlsPublicNetworkID,
		AllowPublicNetwork: true,
		AllowedSNIs:        []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pubVTLS.clientTicketCache.Put(peerB, ticketEntry, now)
	pubVTLS.ResetSessionsForNetworkChange()
	if _, ok := pubVTLS.clientTicketCache.Get(peerB, srvStatic, idDigest, now); ok {
		t.Fatal("public VTLS ResetSessionsForNetworkChange must clear clientTicketCache")
	}

	// Verify VQUICManager.InspectPeerSession covers active, unreliable app activity,
	// SRTT, PadSmallPackets, and draining/closed exclusion.
	vquicMgr.mu.Lock()
	vquicMgr.ctx = t.Context()
	vquicMgr.bindings.Clock = clock
	vquicMgr.mu.Unlock()
	var secret [32]byte
	secret[0] = 9
	sendC, err := dataplanevquic.NewPacketCipher(veil.CipherSuiteAES128GCM, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sendC.Wipe)
	recvC, err := dataplanevquic.NewPacketCipher(veil.CipherSuiteAES128GCM, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(recvC.Wipe)
	remoteAddr := netip.MustParseAddrPort("127.0.0.1:4444")
	sess := vquicMgr.newSession(peerB, false, [dataplanevquic.ConnIDLen]byte{3}, [dataplanevquic.ConnIDLen]byte{4}, remoteAddr, sendC, recvC, 1, 0, now)
	t.Cleanup(sess.close)
	sess.datagramCapable = true
	sess.mu.Lock()
	sess.hasRTT = true
	sess.srtt = 18 * time.Millisecond
	clock.Advance(5 * time.Second)
	sess.lastAppActivityNano = vquicMgr.monoNano(clock.Now())
	sess.mu.Unlock()
	vquicMgr.mu.Lock()
	vquicMgr.sessionsByPeer[peerB] = sess
	vquicMgr.publishSessionMapsLocked()
	vquicMgr.mu.Unlock()

	snap, ok := vquicMgr.InspectPeerSession(peerB)
	if !ok {
		t.Fatal("VQUIC InspectPeerSession(peerB) = false, want true")
	}
	if snap.Transport != TransportVQUIC || !snap.DatagramCapable || !snap.PadSmallPackets || snap.SRTT != 18*time.Millisecond {
		t.Fatalf("VQUIC InspectPeerSession = %+v", snap)
	}
	if !snap.LastActivity.Equal(clock.Now()) {
		t.Fatalf("VQUIC LastActivity = %v, want %v (must reflect lastAppActivityNano)", snap.LastActivity, clock.Now())
	}
	sess.mu.Lock()
	sess.draining = true
	sess.mu.Unlock()
	if _, ok := vquicMgr.InspectPeerSession(peerB); ok {
		t.Fatal("VQUIC InspectPeerSession(draining) = true, want false")
	}
}
