//go:build leakcheck

package router

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/internal/simnet"
)

func assertRouterZeroLeaseDelta(t *testing.T, before int64, label string) {
	t.Helper()
	if after := pool.ActiveLeases(); after != before {
		t.Fatalf("%s: leaked %d slab leases (before=%d after=%d)", label, after-before, before, after)
	}
}

type simnetLeakSocketRuntime struct {
	host *simnet.Host
}

func (r *simnetLeakSocketRuntime) ListenStream(_ context.Context, endpoint Endpoint) (net.Listener, error) {
	ap, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		ap = netip.AddrPort{}
	}
	return r.host.ListenTCP(ap)
}

func (r *simnetLeakSocketRuntime) DialStream(ctx context.Context, endpoint Endpoint) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return nil, err
	}
	return r.host.DialTCP(ctx, ap)
}

func (r *simnetLeakSocketRuntime) ListenUDP(_ context.Context, endpoint Endpoint) (UDPSocket, error) {
	ap, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		ap = netip.AddrPort{}
	}
	return r.host.ListenUDP(ap)
}

func TestLeakCheckSharedPortMuxDirectDeliverAndFallback(t *testing.T) {
	before := pool.ActiveLeases()

	// 1. Unit-level sharedUDPSocket: buffered rx drain into directDeliver, direct delivery, and Close with buffered packets.
	remote := netip.MustParseAddrPort("127.0.0.1:5000")
	directSock := &sharedUDPSocket{
		protocol:     UDPProtocolSSU2,
		rx:           make(chan sharedUDPPacket, 16),
		closeCh:      make(chan struct{}),
		deadlineWake: make(chan struct{}, 1),
	}
	for i := range 4 {
		lease, ok := pool.AcquireLease(64)
		if !ok {
			t.Fatal("AcquireLease failed")
		}
		buf, _ := lease.Bytes(64)
		buf[0] = byte(i + 1)
		directSock.deliverLease(lease, 64, remote)
	}
	var directCount atomic.Int32
	directSock.setDirectDeliver(func(lease *pool.Lease, _ int, _ netip.AddrPort) {
		defer lease.Release()
		directCount.Add(1)
	})
	lease, ok := pool.AcquireLease(64)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	directSock.deliverLease(lease, 64, remote)
	if directCount.Load() != 5 {
		t.Fatalf("direct deliveries = %d, want 5", directCount.Load())
	}
	_ = directSock.Close()

	// Unread buffered packets in rx must be released on Close.
	bufferedSock := &sharedUDPSocket{
		protocol:     UDPProtocolVQUIC,
		rx:           make(chan sharedUDPPacket, 8),
		closeCh:      make(chan struct{}),
		deadlineWake: make(chan struct{}, 1),
	}
	for range 4 {
		l, acquired := pool.AcquireLease(96)
		if !acquired {
			t.Fatal("AcquireLease failed")
		}
		bufferedSock.deliverLease(l, 96, remote)
	}
	if pool.ActiveLeases() <= before {
		t.Fatalf("expected active leases buffered in rx, delta=%d", pool.ActiveLeases()-before)
	}
	_ = bufferedSock.Close()
	assertRouterZeroLeaseDelta(t, before, "sharedUDPSocket directDeliver and Close drain")

	// 2. SharedPortMux end-to-end inside synctest: direct-deliver SSU2 + multi-route VQUIC Initial workers + unmatched fallback packets.
	before = pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		serverHost := net_.Host("server")
		srvMux := NewSharedPortMux(&simnetLeakSocketRuntime{host: serverHost})
		clientConn := newSSU2SimConn(t, net_, "client")
		probeConn := newSSU2SimConn(t, net_, "probe")

		ctx := t.Context()
		now := time.Now().UTC()
		ep := Endpoint{Network: "udp4", Address: serverHost.Addr().String() + ":0"}

		ssuKey, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		var ssuIntro [32]byte
		if _, err := rand.Read(ssuIntro[:]); err != nil {
			t.Fatal(err)
		}
		srvSSU2DB := newTransportTestPeers()
		srvSSU2Mgr, err := NewSSU2Manager(SSU2ManagerConfig{
			NetworkID:             2,
			Peers:                 srvSSU2DB,
			StaticPrivate:         ssuKey.Bytes(),
			IntroKey:              ssuIntro[:],
			HandshakeTimeout:      15 * time.Second,
			IdleTimeout:           time.Minute,
			DisableIntroducers:    true,
			DisableRelayGrants:    true,
			DisablePeerTestHelper: true,
		})
		if err != nil {
			t.Fatal(err)
		}

		sockSSU2, err := srvMux.ListenUDPRoute(ctx, UDPPortRoute{
			Endpoint:    ep,
			ShareGroup:  "leak-shared-udp",
			Protocol:    UDPProtocolSSU2,
			NetworkID:   2,
			MatchPacket: srvSSU2Mgr.MatchInboundPacket,
		})
		if err != nil {
			t.Fatal(err)
		}
		sharedAddr := sockSSU2.LocalAddr().(*net.UDPAddr)

		// Attach 2 VQUIC routes to the same port to activate multi-route vquicInitWorkers and fallback routing.
		vKey1, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		vKey2, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		sid1, _ := veil.ParseShortID("1122334455667788")
		sid2, _ := veil.ParseShortID("8877665544332211")
		sockV1, err := srvMux.ListenUDPRoute(ctx, UDPPortRoute{
			Endpoint:      ep,
			ShareGroup:    "leak-shared-udp",
			Protocol:      UDPProtocolVQUIC,
			NetworkID:     105,
			StaticPrivate: vKey1.Bytes(),
			ShortID:       sid1,
			Fallback:      true,
		})
		if err != nil {
			t.Fatal(err)
		}
		sockV2, err := srvMux.ListenUDPRoute(ctx, UDPPortRoute{
			Endpoint:      ep,
			ShareGroup:    "leak-shared-udp",
			Protocol:      UDPProtocolVQUIC,
			NetworkID:     106,
			StaticPrivate: vKey2.Bytes(),
			ShortID:       sid2,
		})
		if err != nil {
			t.Fatal(err)
		}

		srvLocal := newVeilTestLocal(t, 2, []transportTestAddress{{
			Transport: "SSU2",
			Cost:      5,
			Options: []transportTestOption{
				{Key: "host", Value: sharedAddr.IP.String()},
				{Key: "i", Value: foundation.EncodeI2PBase64(ssuIntro[:])},
				{Key: "port", Value: strconv.Itoa(sharedAddr.Port)},
				{Key: "s", Value: foundation.EncodeI2PBase64(ssuKey.PublicKey().Bytes())},
				{Key: "v", Value: "2"},
			},
		}}, now)

		delivered := make(chan foundation.I2NPMessage, 2)
		if err := srvSSU2Mgr.Start(ctx, TransportBindings{
			SSU2:      sockSSU2,
			LocalInfo: srvLocal,
			Clock:     WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, msg foundation.I2NPMessage, _ uint64, _ bool) error {
				delivered <- foundation.I2NPMessage{Header: msg.Header, Payload: append([]byte(nil), msg.Payload...)}
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}

		clientLocal, clientStatic, clientIntro := newSSU2TestLocal(t, clientConn.LocalAddr().String())
		clientDB := newTransportTestPeers()
		if err := clientDB.AdmitRouterInfo(srvLocal.Snapshot(), uint64(now.UnixMilli())); err != nil {
			t.Fatal(err)
		}
		clientMgr := newSSU2LiveManager(t, clientDB, clientStatic, clientIntro, 15*time.Second, time.Minute)
		startSSU2SimManager(t, ctx, clientMgr, clientConn, clientLocal, nil)

		if err := clientMgr.EnsureSession(ctx, srvLocal.Hash()); err != nil {
			t.Fatalf("client EnsureSession through SharedPortMux: %v", err)
		}
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 901, Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
			Payload: []byte("shared-port-mux-direct-deliver"),
		}
		if err := clientMgr.Send(ctx, srvLocal.Hash(), msg); err != nil {
			t.Fatalf("client Send: %v", err)
		}
		got := <-delivered
		if got.Header.ID != 901 || !bytes.Equal(got.Payload, msg.Payload) {
			t.Fatalf("delivered = (%d, %q), want (901, %q)", got.Header.ID, got.Payload, msg.Payload)
		}

		// Send unauthenticated QUIC Initial packets (routed via async vquicInitWorker -> fallback VQUIC route)
		// plus random UDP junk (unmatched drop path) without reading from sockV1/sockV2 so fallback rx buffers fill.
		fakeInitial := make([]byte, dataplanevquic.MinInitialBytes)
		fakeInitial[0] = 0xc0
		fakeInitial[4] = 0x01 // QUIC v1
		fakeInitial[5] = dataplanevquic.ConnIDLen
		for range 4 {
			if _, err := probeConn.WriteTo(fakeInitial, sharedAddr); err != nil {
				t.Fatal(err)
			}
			if _, err := probeConn.WriteTo(bytes.Repeat([]byte{0x41}, 64), sharedAddr); err != nil {
				t.Fatal(err)
			}
		}
		net_.Advance(20 * time.Millisecond)

		closeSSU2LiveManager(t, clientMgr)
		closeSSU2LiveManager(t, srvSSU2Mgr)
		_ = sockV1.Close()
		_ = sockV2.Close()
	})
	assertRouterZeroLeaseDelta(t, before, "SharedPortMux direct-deliver + multi-route fallback teardown")
}

func TestLeakCheckVQUICManagerSessionLifecycle(t *testing.T) {
	before := pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		rawA := newSSU2SimConn(t, net_, "alice")
		sockB := newSSU2SimConn(t, net_, "bob")
		lossyA := &dropOnceShortHeaderUDPSocket{UDPSocket: rawA}

		const netID uint8 = 77
		now := time.Now().UTC()
		shortID, err := veil.ParseShortID("aabbccddeeff0011")
		if err != nil {
			t.Fatal(err)
		}
		keyA, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		keyB, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}

		addrA := rawA.LocalAddr().(*net.UDPAddr)
		addrB := sockB.LocalAddr().(*net.UDPAddr)
		localA := newVeilTestLocal(t, netID, []transportTestAddress{{
			Transport: "VQUIC",
			Cost:      3,
			Options: []transportTestOption{
				{Key: "host", Value: addrA.IP.String()},
				{Key: "port", Value: strconv.Itoa(addrA.Port)},
				{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
				{Key: "sid", Value: veil.FormatShortID(shortID)},
				{Key: "sni", Value: "fonts.gstatic.com"},
				{Key: "v", Value: "1"},
			},
		}}, now)
		localB := newVeilTestLocal(t, netID, []transportTestAddress{{
			Transport: "VQUIC",
			Cost:      3,
			Options: []transportTestOption{
				{Key: "host", Value: addrB.IP.String()},
				{Key: "port", Value: strconv.Itoa(addrB.Port)},
				{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
				{Key: "sid", Value: veil.FormatShortID(shortID)},
				{Key: "sni", Value: "fonts.gstatic.com"},
				{Key: "v", Value: "1"},
			},
		}}, now)

		peersA := newTransportTestPeers()
		peersB := newTransportTestPeers()
		if err := peersA.AdmitRouterInfo(localB.Snapshot(), uint64(now.UnixMilli())); err != nil {
			t.Fatal(err)
		}
		if err := peersB.AdmitRouterInfo(localA.Snapshot(), uint64(now.UnixMilli())); err != nil {
			t.Fatal(err)
		}

		mgrA, err := NewVQUICManager(VQUICManagerConfig{
			Peers:         peersA,
			StaticPrivate: keyA.Bytes(),
			ShortID:       shortID,
			NetworkID:     netID,
			AllowedSNIs:   []string{"fonts.gstatic.com"},
		})
		if err != nil {
			t.Fatal(err)
		}
		mgrB, err := NewVQUICManager(VQUICManagerConfig{
			Peers:         peersB,
			StaticPrivate: keyB.Bytes(),
			ShortID:       shortID,
			NetworkID:     netID,
			AllowedSNIs:   []string{"fonts.gstatic.com"},
		})
		if err != nil {
			t.Fatal(err)
		}

		gotAtA := make(chan foundation.I2NPMessage, 4)
		gotAtB := make(chan foundation.I2NPMessage, 4)
		ctx := t.Context()
		if err := mgrA.Start(ctx, TransportBindings{
			VQUIC:     lossyA,
			LocalInfo: localA,
			Clock:     WallClock{},
			HandleI2NP: func(m foundation.I2NPMessage, _ uint64, _ bool) error {
				gotAtA <- foundation.I2NPMessage{Header: m.Header, Payload: append([]byte(nil), m.Payload...)}
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := mgrB.Start(ctx, TransportBindings{
			VQUIC:     sockB,
			LocalInfo: localB,
			Clock:     WallClock{},
			HandleI2NP: func(m foundation.I2NPMessage, _ uint64, _ bool) error {
				gotAtB <- foundation.I2NPMessage{Header: m.Header, Payload: append([]byte(nil), m.Payload...)}
				return nil
			},
		}); err != nil {
			_ = mgrA.Close()
			_ = mgrA.Wait()
			t.Fatal(err)
		}

		if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
			t.Fatalf("VQUIC EnsureSession: %v", err)
		}
		bigPayload := bytes.Repeat([]byte("vquic-leakcheck-chunk-"), 500)
		exp := uint64(time.Now().Add(time.Minute).UnixMilli())
		if err := mgrA.Send(ctx, localB.Hash(), foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 701, Expiration: exp},
			Payload: bigPayload,
		}); err != nil {
			t.Fatalf("VQUIC Send A->B: %v", err)
		}
		got := <-gotAtB
		if got.Header.ID != 701 || !bytes.Equal(got.Payload, bigPayload) {
			t.Fatalf("VQUIC B received id=%d len=%d, want 701/%d", got.Header.ID, len(got.Payload), len(bigPayload))
		}
		if !lossyA.dropped.Load() {
			t.Fatal("expected lossy wrapper to drop one 1-RTT packet")
		}

		reply := []byte("vquic-leakcheck-reply")
		if err := mgrB.Send(ctx, localA.Hash(), foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 702, Expiration: exp},
			Payload: reply,
		}); err != nil {
			t.Fatalf("VQUIC Send B->A: %v", err)
		}
		got = <-gotAtA
		if got.Header.ID != 702 || !bytes.Equal(got.Payload, reply) {
			t.Fatalf("VQUIC A received id=%d payload=%q", got.Header.ID, got.Payload)
		}

		// Blackhole A->B and send another large message so inFlight/pending leases remain active during teardown.
		net_.Blackhole(net_.Host("alice").Addr(), net_.Host("bob").Addr())
		_ = mgrA.Send(ctx, localB.Hash(), foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 703, Expiration: exp},
			Payload: bytes.Repeat([]byte("unacked-on-close-"), 200),
		})
		net_.Advance(20 * time.Millisecond)

		_ = mgrA.Close()
		_ = mgrA.Wait()
		_ = mgrB.Close()
		_ = mgrB.Wait()
	})
	assertRouterZeroLeaseDelta(t, before, "VQUICManager session lifecycle and unacked teardown")
}

func TestLeakCheckSSU2ManagerSessionLifecycle(t *testing.T) {
	before := pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		aliceRaw := newSSU2SimConn(t, net_, "alice")
		aliceConn := &dropOnceSSU2Conn{UDPConn: aliceRaw}
		bobConn := newSSU2SimConn(t, net_, "bob")
		earlyConn := newSSU2SimConn(t, net_, "early")
		ctx := t.Context()

		alice, aliceStatic, aliceIntro := newSSU2TestLocal(t, aliceRaw.LocalAddr().String())
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		earlyPeer, earlyStatic, earlyIntro := newSSU2TestLocal(t, earlyConn.LocalAddr().String())

		aliceDB := newTransportTestPeers()
		bobDB := newTransportTestPeers()
		now := uint64(time.Now().UnixMilli())
		if err := aliceDB.AdmitRouterInfo(bob.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(alice.Snapshot(), now); err != nil {
			t.Fatal(err)
		}
		if err := bobDB.AdmitRouterInfo(earlyPeer.Snapshot(), now); err != nil {
			t.Fatal(err)
		}

		aliceMgr := newSSU2LiveManager(t, aliceDB, aliceStatic, aliceIntro, 15*time.Second, time.Minute)
		bobMgr := newSSU2LiveManager(t, bobDB, bobStatic, bobIntro, 15*time.Second, time.Minute)

		received := make(chan foundation.I2NPMessage, 8)
		startSSU2SimManager(t, ctx, aliceMgr, aliceConn, alice, nil)
		startSSU2SimManager(t, ctx, bobMgr, bobConn, bob, func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			received <- foundation.I2NPMessage{Header: msg.Header, Payload: append([]byte(nil), msg.Payload...)}
			return nil
		})

		// 1. Authenticated session + fragmented I2NP + dropped retransmit.
		if err := aliceMgr.EnsureSession(ctx, bob.Hash()); err != nil {
			t.Fatalf("SSU2 EnsureSession: %v", err)
		}
		exp := uint64(time.Now().Add(time.Minute).UnixMilli())
		frag := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 801, Expiration: exp},
			Payload: bytes.Repeat([]byte("ssu2-frag-"), 400),
		}
		if err := aliceMgr.Send(ctx, bob.Hash(), frag); err != nil {
			t.Fatalf("SSU2 Send fragmented: %v", err)
		}
		got := <-received
		if got.Header.ID != 801 || !bytes.Equal(got.Payload, frag.Payload) {
			t.Fatalf("SSU2 fragmented delivery mismatch: id=%d len=%d", got.Header.ID, len(got.Payload))
		}

		aliceConn.drop.Store(1)
		retx := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 802, Expiration: exp},
			Payload: []byte("ssu2-retransmit"),
		}
		if err := aliceMgr.Send(ctx, bob.Hash(), retx); err != nil {
			t.Fatalf("SSU2 Send retransmit: %v", err)
		}
		net_.Advance(ssu2RetransmitInterval + 100*time.Millisecond)
		got = <-received
		if got.Header.ID != 802 || !bytes.Equal(got.Payload, retx.Payload) {
			t.Fatalf("SSU2 retransmit mismatch: id=%d payload=%q", got.Header.ID, got.Payload)
		}

		// 2. Stage early 0.5-RTT data packets (backed by pool.Lease) on an unconfirmed inbound handshake
		// and tear down Bob without ever sending SessionConfirmed.
		bobPriv, err := ecdh.X25519().NewPrivateKey(bobStatic)
		if err != nil {
			t.Fatal(err)
		}
		initiator, err := dataplanessu2.NewInitiator(bobPriv.PublicKey().Bytes(), bobIntro, 505, 606, 2)
		if err != nil {
			t.Fatal(err)
		}
		var dateTime [4]byte
		binary.BigEndian.PutUint32(dateTime[:], uint32(time.Now().Unix()))
		reqPayload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockDateTime, dateTime[:])
		if err != nil {
			t.Fatal(err)
		}
		reqPayload, err = dataplanessu2.MarshalBlock(reqPayload, dataplanessu2.BlockPadding, nil)
		if err != nil {
			t.Fatal(err)
		}
		bobMgr.mu.Lock()
		token, err := bobMgr.newTokenLocked(earlyConn.LocalAddr(), 505, 606)
		bobMgr.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		reqPkt, err := initiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), reqPayload, 1, token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := earlyConn.WriteTo(reqPkt, bobConn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		createdBuf := make([]byte, dataplanessu2.MaxIPv4PacketLen)
		n, _, err := earlyConn.ReadFrom(createdBuf)
		if err != nil {
			t.Fatalf("read SessionCreated: %v", err)
		}
		if _, _, err := initiator.ParseSessionCreated(createdBuf[:n]); err != nil {
			t.Fatalf("parse SessionCreated: %v", err)
		}
		confirmedPayload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockRouterInfo, append([]byte{0, 1}, earlyPeer.Snapshot().Bytes()...))
		if err != nil {
			t.Fatal(err)
		}
		// Derive data ciphers locally without transmitting SessionConfirmed so Bob stages early packets.
		if _, err := initiator.BuildSessionConfirmed(make([]byte, dataplanessu2.MaxIPv4PacketLen), earlyStatic[:32], confirmedPayload); err != nil {
			t.Fatal(err)
		}
		earlySend, _, err := initiator.DataCiphers(earlyIntro)
		if err != nil {
			t.Fatal(err)
		}
		beforeStaged := pool.ActiveLeases()
		for pktNum := uint32(1); pktNum <= 3; pktNum++ {
			var rawMsg [256]byte
			dataPayload, err := marshalSSU2I2NPTo(rawMsg[:], foundation.I2NPMessage{
				Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 900 + pktNum, Expiration: exp},
				Payload: []byte("unconfirmed-early-data"),
			})
			if err != nil {
				t.Fatal(err)
			}
			dataPkt, err := earlySend.SealDataTo(make([]byte, dataplanessu2.MaxIPv4PacketLen), dataplanessu2.ShortHeader{
				DestinationID: 505,
				PacketNumber:  pktNum,
				Type:          dataplanessu2.Data,
			}, dataPayload)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := earlyConn.WriteTo(dataPkt, bobConn.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		net_.Advance(20 * time.Millisecond)
		if pool.ActiveLeases() <= beforeStaged {
			t.Fatalf("expected active leases for staged early packets on Bob, delta=%d", pool.ActiveLeases()-beforeStaged)
		}

		closeSSU2LiveManager(t, aliceMgr)
		closeSSU2LiveManager(t, bobMgr)
	})
	assertRouterZeroLeaseDelta(t, before, "SSU2Manager session lifecycle and staged early packet teardown")
}

func TestLeakCheckVQUICCrossedDialMigrationZeroLeaks(t *testing.T) {
	before := pool.ActiveLeases()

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
	peer := foundation.Hash{0x10}
	remote := netip.MustParseAddrPort("127.0.0.1:4455")
	ring := newVQUICEgressRing(16, 4)
	mgr.mu.Lock()
	mgr.ctx = ctx
	mgr.bindings = TransportBindings{LocalInfo: staticLocalInfo{hash: localHash}, Clock: transportTestClock{now: now}}
	mgr.mu.Unlock()
	mgr.runtimeState.Store(&vquicRuntimeState{egressRings: []*vquicEgressRing{ring}})

	displaced := mgr.newSession(peer, false, [dataplanevquic.ConnIDLen]byte{11}, [dataplanevquic.ConnIDLen]byte{12}, remote, nil, nil, 1, 0, now)
	if !mgr.installSession(ctx, displaced) {
		t.Fatal("installSession(displaced) = false")
	}
	acquire := func(b []byte) *pool.Lease {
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

	var singleHdr [foundation.I2NPTransportHeaderLen]byte
	singleHdr[0] = uint8(foundation.I2NPDatabaseLookup)
	singleBody := append(singleHdr[:], []byte("leak-check")...)
	singleFrame := make([]byte, 0, 1+dataplanevquic.VarIntLen(uint64(len(singleBody)))+len(singleBody))
	singleFrame = append(singleFrame, dataplanevquic.FrameI2NPSingle)
	singleFrame = dataplanevquic.AppendVarInt(singleFrame, uint64(len(singleBody)))
	singleFrame = append(singleFrame, singleBody...)

	var fragHdr [foundation.I2NPTransportHeaderLen]byte
	fragHdr[0] = uint8(foundation.I2NPTunnelGateway)
	fragFull := append(fragHdr[:], bytes.Repeat([]byte("X"), 32)...)
	makeFrag := func(msgID uint32, totalLen, offset uint16, chunk []byte) []byte {
		out := make([]byte, 1+10+len(chunk))
		out[0] = dataplanevquic.FrameI2NPFrag
		binary.BigEndian.PutUint32(out[1:5], msgID)
		binary.BigEndian.PutUint16(out[5:7], totalLen)
		binary.BigEndian.PutUint16(out[7:9], offset)
		binary.BigEndian.PutUint16(out[9:11], uint16(len(chunk)))
		copy(out[11:], chunk)
		return out
	}
	chunk0 := makeFrag(5, uint16(len(fragFull)), 0, fragFull[:20])
	chunk1 := makeFrag(5, uint16(len(fragFull)), 20, fragFull[20:])
	orphan := makeFrag(6, 40, 20, bytes.Repeat([]byte("Y"), 20))
	ri := []byte{dataplanevquic.FrameRouterInfo, 0, 2, 1, 2}

	nowNano := mgr.monoNano(now)
	displaced.mu.Lock()
	displaced.nextMsgID = 6
	displaced.lastActivityNano = nowNano
	for idx, raw := range [][]byte{singleFrame, chunk0, orphan} {
		lease := acquire(raw)
		if !displaced.pushInFlightLocked(vquicInFlightEntry{
			payloadLease: lease,
			pn:           uint64(idx + 1),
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
	displaced.priorityFrames = append(displaced.priorityFrames,
		vquicPendingFrame{lease: acquire(singleFrame), n: len(singleFrame)},
		vquicPendingFrame{lease: acquire(ri), n: len(ri), singleton: true},
	)
	displaced.priorityBytes = len(singleFrame) + len(ri)
	displaced.pendingFrames = append(displaced.pendingFrames,
		vquicPendingFrame{lease: acquire(chunk1), n: len(chunk1)},
	)
	displaced.pendingBytes = len(chunk1)
	displaced.mu.Unlock()

	winner := mgr.newSession(peer, true, [dataplanevquic.ConnIDLen]byte{13}, [dataplanevquic.ConnIDLen]byte{14}, remote, nil, nil, 1, 0, now)
	if !mgr.installSession(ctx, winner) {
		t.Fatal("installSession(winner) = false")
	}
	winner.mu.Lock()
	migratedPrio := len(winner.priorityFrames) - winner.priorityHead
	migratedBulk := len(winner.pendingFrames) - winner.pendingHead
	winner.mu.Unlock()
	if migratedPrio != 2 || migratedBulk != 2 {
		winner.close()
		ring.closeAndDrain()
		t.Fatalf("migrated frames = (prio=%d, bulk=%d), want (2, 2)", migratedPrio, migratedBulk)
	}
	ring.closeAndDrain()
	winner.close()
	assertRouterZeroLeaseDelta(t, before, "VQUIC crossed-dial frame migration and teardown")
}
