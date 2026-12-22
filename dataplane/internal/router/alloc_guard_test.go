//go:build !race

package router

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	dataplanentcp2 "gosuda.org/ivnp/dataplane/internal/transport/ntcp2"
	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	dataplanevtls "gosuda.org/ivnp/dataplane/internal/transport/vtls"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

func TestRouterHotPathZeroAllocGuard(t *testing.T) {
	t.Run("PreparedRouteSenderBoundEstablished", func(t *testing.T) {
		local, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(local.ReleaseSensitive)
		remote, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(remote.ReleaseSensitive)
		receiver, err := dataplanegarlic.NewRatchetManager(remote, dataplanegarlic.RatchetConfig{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(receiver.ReleaseSensitive)
		ratchet, err := dataplanegarlic.NewRatchetManager(local, dataplanegarlic.RatchetConfig{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ratchet.ReleaseSensitive)

		key := remote.X25519Public()
		nsPkt, err := ratchet.Encrypt(make([]byte, 2048), foundation.Hash{2}, key[:], uint16(foundation.CryptoX25519), nil, 1000)
		if err != nil {
			t.Fatal(err)
		}
		res, err := receiver.Receive(make([]byte, 2048), make([]byte, 2048), nsPkt, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if res.Candidate != nil {
			if _, err := receiver.CommitNew(res.Candidate, local.Hash(), 1000); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ratchet.Receive(make([]byte, 2048), nil, res.Reply, 1000); err != nil {
			t.Fatal(err)
		}

		sender, route := preparedTestSenderWithConfig(t, PreparedRouteSenderConfig{
			Ratchet: ratchet,
			NextID:  func() (uint32, error) { return 1, nil },
		}, func(context.Context, dataplanetunnel.CircuitToken, dataplanetunnel.Block) error {
			return nil
		})
		route.KeyData = key[:]
		route.LocalLeaseSet = nil
		if err := sender.InstallRoute(route); err != nil {
			t.Fatal(err)
		}

		payload := make([]byte, 256)
		payload[0] = 1
		delivery := dataplanestreamingtunnel.Delivery{
			From:     route.Owner,
			To:       route.Remote,
			Protocol: dataplanestreamingtunnel.ProtocolStreaming,
			Payload:  payload,
		}
		ctx := context.Background()
		for range 8 {
			if err := sender.SendTunnel(ctx, delivery); err != nil {
				t.Fatal(err)
			}
		}
		allocs := testing.AllocsPerRun(100, func() {
			if err := sender.SendTunnel(ctx, delivery); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("PreparedRouteSender.SendTunnel allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("SSU2FramingAndHeaderProtection", func(t *testing.T) {
		message := managerHotPathMessage()
		var payloadStorage [dataplanessu2.MaxIPv4PacketLen]byte
		payload, err := marshalSSU2I2NPTo(payloadStorage[:], message)
		if err != nil {
			t.Fatal(err)
		}
		var key [32]byte
		key[0] = 1
		send, err := dataplanessu2.NewDataCipher(key[:], key[:], key[:])
		if err != nil {
			t.Fatal(err)
		}
		receive, err := dataplanessu2.NewDataCipher(key[:], key[:], key[:])
		if err != nil {
			t.Fatal(err)
		}
		manager := &SSU2Manager{
			networkID: 2,
			introKey:  key[:],
			started:   true,
			ctx:       context.Background(),
			bindings: TransportBindings{
				Clock: transportTestClock{now: time.Unix(1, 0)},
				HandleI2NPContext: func(context.Context, foundation.Hash, foundation.I2NPMessage, uint64, bool) error {
					return nil
				},
			},
		}
		manager.mu.Lock()
		manager.publishRuntimeLocked()
		manager.mu.Unlock()
		session := &ssu2TransportSession{receiveID: 7, receive: receive}
		packetBuf := make([]byte, dataplanessu2.MaxIPv4PacketLen)
		plainBuf := make([]byte, dataplanessu2.MaxIPv4PacketLen)

		var pn uint32 = 1
		allocs := testing.AllocsPerRun(100, func() {
			pn++
			packet, sealErr := send.SealDataTo(packetBuf, dataplanessu2.ShortHeader{
				DestinationID: 7,
				PacketNumber:  pn,
				Type:          dataplanessu2.Data,
			}, payload)
			if sealErr != nil {
				t.Fatal(sealErr)
			}
			destID, peekErr := dataplanessu2.PeekDestinationID(packet, manager.introKey)
			if peekErr != nil {
				t.Fatal(peekErr)
			}
			if !manager.handleDataFromFast(session, destID, packet, netip.AddrPort{}, plainBuf) {
				t.Fatal("handleDataFromFast failed")
			}
		})
		if allocs != 0 {
			t.Fatalf("SSU2 SealDataTo+Peek+handleDataFromFast allocs/run = %.2f, want 0", allocs)
		}

		// Fragment framing hot path.
		bigMsg := managerHotPathMessage()
		bigMsg.Payload = make([]byte, dataplanessu2.MaxIPv4PacketLen-dataplanessu2.ShortHeaderLen-dataplanessu2.PacketTagLen-3-foundation.I2NPTransportHeaderLen+1)
		var fragFrame [dataplanessu2.MaxIPv4PacketLen]byte
		fragAllocs := testing.AllocsPerRun(100, func() {
			if err := forEachSSU2I2NPFragment(fragFrame[:], bigMsg, dataplanessu2.MaxIPv4PacketLen, func([]byte, bool) error {
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
		if fragAllocs != 0 {
			t.Fatalf("forEachSSU2I2NPFragment allocs/run = %.2f, want 0", fragAllocs)
		}
	})

	t.Run("NTCP2FramingAndWrite", func(t *testing.T) {
		message := managerHotPathMessage()
		message.Payload = make([]byte, 1024)
		direction, err := dataplanentcp2.NewDirection(make([]byte, 32), make([]byte, 16), make([]byte, 8))
		if err != nil {
			t.Fatal(err)
		}
		session := dataplanentcp2.NewSession(&managerHotPathStreamConn{}, direction, nil)
		t.Cleanup(func() { _ = session.Close() })

		// Deterministically prime slab1088 (>= writeQueueCap) and slab32768
		// (2 leases for writeLoop's 32 KiB burst buffer) before AllocsPerRun
		// forces GOMAXPROCS(1), then flush with a synchronous WriteInPlace.
		const wireLen = dataplanentcp2.FrameLengthLen + dataplanentcp2.BlockHeaderLen + foundation.I2NPTransportHeaderLen + 1024 + dataplanentcp2.FrameTagLen
		primedSmall := make([]*pool.Lease, 64)
		for i := range primedSmall {
			l, ok := pool.AcquireLease(wireLen)
			if !ok {
				t.Fatal("failed to prime slab1088")
			}
			primedSmall[i] = l
		}
		for _, l := range primedSmall {
			l.Release()
		}
		primedBatch := make([]*pool.Lease, 2)
		for i := range primedBatch {
			l, ok := pool.AcquireLease(32 << 10)
			if !ok {
				t.Fatal("failed to prime slab32768")
			}
			primedBatch[i] = l
		}
		for _, l := range primedBatch {
			l.Release()
		}
		for range 64 {
			if err := writeNTCP2I2NP(session, message); err != nil {
				t.Fatal(err)
			}
		}
		var flushBuf [dataplanentcp2.FrameLengthLen + 3 + dataplanentcp2.FrameTagLen]byte
		flushBuf[dataplanentcp2.FrameLengthLen] = dataplanentcp2.BlockPadding
		if err := session.WriteInPlace(flushBuf[:], 3); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if err := writeNTCP2I2NP(session, message); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("writeNTCP2I2NP allocs/run = %.2f, want 0", allocs)
		}

		var ring ntcp2ReplayRing
		var eph [32]byte
		var seq uint32
		replayAllocs := testing.AllocsPerRun(100, func() {
			seq++
			eph[0] = byte(seq)
			eph[1] = byte(seq >> 8)
			_ = ring.seenOrInsert(eph)
		})
		if replayAllocs != 0 {
			t.Fatalf("ntcp2ReplayRing.seenOrInsert allocs/run = %.2f, want 0", replayAllocs)
		}
	})

	t.Run("VQUICFramingHeaderProtectionAndInFlight", func(t *testing.T) {
		var secret [32]byte
		secret[0] = 0x55
		aesSend, err := dataplanevquic.NewAESPacketCipher(secret, false)
		if err != nil {
			t.Fatal(err)
		}
		aesRecv, err := dataplanevquic.NewAESPacketCipher(secret, false)
		if err != nil {
			t.Fatal(err)
		}
		chachaSend, err := dataplanevquic.NewChaChaPacketCipher(secret, false)
		if err != nil {
			t.Fatal(err)
		}
		chachaRecv, err := dataplanevquic.NewChaChaPacketCipher(secret, false)
		if err != nil {
			t.Fatal(err)
		}

		dcid := [dataplanevquic.ConnIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8}
		rawI2NP := make([]byte, 256)
		frameBuf := make([]byte, 0, 512)
		pktBuf := make([]byte, 1024)
		var parsed dataplanevquic.ParsedFrames
		selectAES := func(bool) *dataplanevquic.PacketCipher { return aesRecv }
		selectChaCha := func(bool) *dataplanevquic.PacketCipher { return chachaRecv }

		var pn uint64 = 1
		aesAllocs := testing.AllocsPerRun(100, func() {
			pn++
			frame := dataplanevquic.AppendI2NPSingleFrame(frameBuf[:0], rawI2NP)
			pkt, sealErr := dataplanevquic.BuildShortHeaderPacketTo(pktBuf, dcid, pn, 2, false, frame, aesSend)
			if sealErr != nil {
				t.Fatal(sealErr)
			}
			_, _, _, plain, openErr := dataplanevquic.OpenShortHeaderPacketInPlace(pkt, aesRecv, selectAES, pn-1)
			if openErr != nil {
				t.Fatal(openErr)
			}
			if parseErr := dataplanevquic.ParseFramesInto(plain, &parsed, false); parseErr != nil {
				t.Fatal(parseErr)
			}
		})
		if aesAllocs != 0 {
			t.Fatalf("VQUIC AES short-header seal/open/parse allocs/run = %.2f, want 0", aesAllocs)
		}

		var cpn uint64 = 1
		chachaAllocs := testing.AllocsPerRun(100, func() {
			cpn++
			frame := dataplanevquic.AppendI2NPSingleFrame(frameBuf[:0], rawI2NP)
			pkt, sealErr := dataplanevquic.BuildShortHeaderPacketTo(pktBuf, dcid, cpn, 2, false, frame, chachaSend)
			if sealErr != nil {
				t.Fatal(sealErr)
			}
			_, _, _, plain, openErr := dataplanevquic.OpenShortHeaderPacketInPlace(pkt, chachaRecv, selectChaCha, cpn-1)
			if openErr != nil {
				t.Fatal(openErr)
			}
			if parseErr := dataplanevquic.ParseFramesInto(plain, &parsed, false); parseErr != nil {
				t.Fatal(parseErr)
			}
		})
		if chachaAllocs != 0 {
			t.Fatalf("VQUIC ChaCha20 short-header seal/open/parse allocs/run = %.2f, want 0", chachaAllocs)
		}

		mgr, err := NewVQUICManager(VQUICManagerConfig{
			NetworkID:     105,
			StaticPrivate: make([]byte, 32),
		})
		if err != nil {
			t.Fatal(err)
		}
		nowNano := mgr.monoNano(time.Unix(1_700_000_000, 0))
		sess := &vquicSession{
			nextSendPN: 1,
			cwnd:       vquicInitialCWND,
			ssthresh:   vquicMaxCWND,
			inFlight:   make([]vquicInFlightEntry, vquicInFlightInitialCap),
			reassembly: make(map[uint32]*vquicReassemblyEntry),
		}
		ackParsed := &dataplanevquic.ParsedFrames{
			HasACK:    true,
			ACKRanges: make([]dataplanevquic.ACKRange, 1),
		}
		dequeAllocs := testing.AllocsPerRun(100, func() {
			sess.mu.Lock()
			nextPN := sess.nextSendPN
			sess.nextSendPN++
			sess.pushInFlightLocked(vquicInFlightEntry{
				pn:           nextPN,
				sentAtNano:   nowNano,
				nextSendNano: nowNano + int64(vquicDataInitialRTO),
				payloadLen:   1200,
				wireLen:      1248,
			})
			sess.bytesInFlight += 1248
			ackParsed.ACKLargest = nextPN
			ackParsed.ACKRanges[0] = dataplanevquic.ACKRange{Start: nextPN, End: nextPN}
			_ = mgr.processACKLocked(sess, ackParsed, nowNano+int64(time.Millisecond), nil)
			sess.mu.Unlock()
		})
		if dequeAllocs != 0 {
			t.Fatalf("VQUIC pushInFlight+processACK allocs/run = %.2f, want 0", dequeAllocs)
		}
	})

	t.Run("VTLSFramingAndWrite", func(t *testing.T) {
		serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var shortID [veil.ShortIDSize]byte
		shortID[0] = 0x42
		const sni = "www.example.com"
		clientConn, serverConn := net.Pipe()
		t.Cleanup(func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
		})

		srvHash := [32]byte{0x42}
		testSig := make([]byte, 64)
		testSign := func([]byte) ([]byte, error) { return append([]byte(nil), testSig...), nil }
		testVerify := func(_, _, _ []byte) error { return nil }
		srvCh := make(chan *dataplanevtls.Session, 1)
		srvErr := make(chan error, 1)
		go func() {
			sess, _, sErr := dataplanevtls.ServerHandshake(context.Background(), serverConn, dataplanevtls.ServerConfig{
				StaticPrivate:    serverPriv.Bytes(),
				ShortID:          shortID,
				AllowedSNIs:      []string{sni},
				LocalRouterInfo:  []byte("server-ri"),
				LocalRouterHash:  srvHash,
				VerifyClientAuth: testVerify,
			})
			srvErr <- sErr
			srvCh <- sess
		}()
		clientSess, _, err := dataplanevtls.ClientHandshake(context.Background(), clientConn, dataplanevtls.ClientConfig{
			ServerStaticPublic: serverPriv.PublicKey().Bytes(),
			ServerRouterHash:   srvHash,
			ShortID:            shortID,
			SNI:                sni,
			LocalRouterInfo:    []byte("client-ri"),
			SignClientAuth:     testSign,
		})
		if err != nil {
			t.Fatalf("VTLS ClientHandshake: %v", err)
		}
		if err := <-srvErr; err != nil {
			t.Fatalf("VTLS ServerHandshake: %v", err)
		}
		serverSess := <-srvCh
		t.Cleanup(func() {
			_ = clientSess.Close()
			_ = serverSess.Close()
		})

		// Drain server reads concurrently so client writes never stall on net.Pipe.
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			_ = serverSess.ReadFrames(func(uint8, []byte) error { return nil })
		}()
		t.Cleanup(func() {
			_ = clientSess.Close()
			_ = serverSess.Close()
			<-readDone
		})

		mgr := &VTLSManager{}
		msg := managerHotPathMessage()
		msg.Payload = make([]byte, 1024)
		ctx := context.Background()
		// Prime both vtlsWriteQueue capacity and slab pool depth for a 100-write burst
		// executed under GOMAXPROCS(1) inside testing.AllocsPerRun.
		for range 256 {
			if err := mgr.writeI2NP(ctx, clientSess, msg); err != nil {
				t.Fatalf("VTLS warmup writeI2NP: %v", err)
			}
		}
		if err := clientSess.WriteFrameSync(ctx, dataplanevtls.FrameKeepalive, nil); err != nil {
			t.Fatalf("VTLS warmup flush: %v", err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if err := mgr.writeI2NP(ctx, clientSess, msg); err != nil {
				t.Fatalf("VTLS writeI2NP: %v", err)
			}
		})
		if allocs != 0 {
			t.Fatalf("VTLS writeI2NP allocs/run = %.2f, want 0", allocs)
		}
	})
}
