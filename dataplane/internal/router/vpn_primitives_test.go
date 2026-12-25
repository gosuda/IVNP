package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	dataplanedatagram "gosuda.org/ivnp/dataplane/internal/datagram"
	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
)

func TestVQUICUnreliableDatagramSinglePacketLossPTOAndFallback(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	mgr, sess, peerRecv := makeVQUICTestSessionWithCiphers(t, now)
	mgr.padSmallPackets = true

	// 1. 1411-byte I2NP message (1280B IPv6 VPN payload + 131B zero-hop Protocol 241)
	// fits in one VQUIC 1-RTT FrameDatagramLen packet <= 1452B UDP payload.
	msg1411 := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 42, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0x60}, 1411-foundation.I2NPTransportHeaderLen),
	}
	sess.mu.Lock()
	sess.datagramCapable = true
	sess.mu.Unlock()
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, msg1411); err != nil {
		t.Fatalf("sendI2NPUnreliable(1411B): %v", err)
	}
	sess.mu.Lock()
	pkts := mgr.flushSessionTXLocked(sess, now.UnixNano(), nil)
	inFlightAfterSend := sess.inFlightActive
	bytesInFlightAfterSend := sess.bytesInFlight
	sess.mu.Unlock()
	if len(pkts) != 1 {
		t.Fatalf("1411B unreliable flushed %d packets, want 1", len(pkts))
	}
	if pkts[0].n > 1452 {
		t.Fatalf("1411B unreliable UDP payload = %d bytes, exceeds 1452B IPv6 UDP MTU", pkts[0].n)
	}
	if inFlightAfterSend != 1 || bytesInFlightAfterSend <= 0 {
		t.Fatalf("in-flight tracking = (%d, %d), want (1, >0)", inFlightAfterSend, bytesInFlightAfterSend)
	}
	wireBytes, _ := pkts[0].lease.Bytes(pkts[0].n)
	wireCopy := append([]byte(nil), wireBytes...)
	pkts[0].lease.ReleaseSensitive()
	_, _, _, plain, err := dataplanevquic.OpenShortHeaderPacket(wireCopy, peerRecv, func(bool) *dataplanevquic.PacketCipher { return peerRecv }, 0)
	if err != nil {
		t.Fatalf("OpenShortHeaderPacket: %v", err)
	}
	var parsed dataplanevquic.ParsedFrames
	if err := dataplanevquic.ParseFramesInto(plain, &parsed, false); err != nil {
		t.Fatalf("ParseFramesInto: %v", err)
	}
	if len(parsed.Datagrams) != 1 || len(parsed.I2NPSingles) != 0 || len(parsed.I2NPChunks) != 0 {
		t.Fatalf("parsed frames = (dg=%d, single=%d, frag=%d), want (1, 0, 0)", len(parsed.Datagrams), len(parsed.I2NPSingles), len(parsed.I2NPChunks))
	}
	if len(parsed.Datagrams[0]) != 1411 {
		t.Fatalf("datagram I2NP len = %d, want 1411", len(parsed.Datagrams[0]))
	}

	// 2. Simulate PTO expiry on the lost unreliable packet: must NOT panic,
	// must NOT retransmit, must NOT expire session, and must drain inFlightActive/bytesInFlight.
	futureNano := now.Add(5 * time.Second).UnixNano()
	sess.mu.Lock()
	retxPkts, expired := mgr.processPTORetransmitsLocked(sess, futureNano, nil)
	activeAfterPTO := sess.inFlightActive
	bytesAfterPTO := sess.bytesInFlight
	sess.mu.Unlock()
	if expired || len(retxPkts) != 0 {
		t.Fatalf("unreliable PTO = (retx=%d, expired=%t), want (0, false)", len(retxPkts), expired)
	}
	if activeAfterPTO != 0 || bytesAfterPTO != 0 {
		t.Fatalf("after unreliable PTO in-flight = (%d, %d), want (0, 0)", activeAfterPTO, bytesAfterPTO)
	}

	// Verify VQUIC sessions seed shaper independently per session (never leaving
	// the zero-value fallback seed).
	_, sess2, _ := makeVQUICTestSessionWithCiphers(t, now)
	var seq1, seq2 [16]int
	sess.mu.Lock()
	for i := range seq1 {
		seq1[i] = sess.shaper.NextPadLen(now.UnixNano()+int64(i)*int64(time.Millisecond), 100, 500, vquicPadPlainCeiling, vquicPadSteadyMax, vquicPadPlainCeiling)
	}
	sess.mu.Unlock()
	sess2.mu.Lock()
	for i := range seq2 {
		seq2[i] = sess2.shaper.NextPadLen(now.UnixNano()+int64(i)*int64(time.Millisecond), 100, 500, vquicPadPlainCeiling, vquicPadSteadyMax, vquicPadPlainCeiling)
	}
	sess2.mu.Unlock()
	if !parallelism.Deterministic() && seq1 == seq2 {
		t.Fatalf("expected distinct per-session shaper sequences, both produced %v", seq1)
	}

	// 3. Small unreliable datagram (<200B) with PadSmallPackets=true gets padded
	// and parses cleanly at receiver.
	smallMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 43, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: []byte("tiny-vpn-keepalive"),
	}
	unpaddedPlainLen := 1 + 1 + foundation.I2NPTransportHeaderLen + len(smallMsg.Payload)
	paddedObserved := false
	for i := range 24 {
		smallMsg.Header.ID = uint32(100 + i)
		if err := mgr.sendI2NPUnreliable(t.Context(), sess, smallMsg); err != nil {
			t.Fatalf("sendI2NPUnreliable(small): %v", err)
		}
		sess.mu.Lock()
		sp := mgr.flushSessionTXLocked(sess, futureNano+int64(i)*int64(time.Millisecond), nil)
		sess.mu.Unlock()
		if len(sp) != 1 {
			t.Fatalf("small unreliable flushed %d packets, want 1", len(sp))
		}
		sb, _ := sp[0].lease.Bytes(sp[0].n)
		raw := append([]byte(nil), sb...)
		sp[0].lease.ReleaseSensitive()
		_, _, _, pl, openErr := dataplanevquic.OpenShortHeaderPacket(raw, peerRecv, func(bool) *dataplanevquic.PacketCipher { return peerRecv }, 0)
		if openErr != nil {
			t.Fatalf("OpenShortHeaderPacket(small): %v", openErr)
		}
		if len(pl) > unpaddedPlainLen {
			paddedObserved = true
		}
		if parseErr := dataplanevquic.ParseFramesInto(pl, &parsed, false); parseErr != nil {
			t.Fatalf("ParseFramesInto(small): %v", parseErr)
		}
		if len(parsed.Datagrams) != 1 || len(parsed.Datagrams[0]) != foundation.I2NPTransportHeaderLen+len(smallMsg.Payload) {
			t.Fatalf("small datagram decode mismatch: count=%d", len(parsed.Datagrams))
		}
	}
	if !paddedObserved {
		t.Fatal("expected at least one small unreliable VQUIC packet to include FramePadding")
	}

	// Drain in-flight unreliable entries before fallback checks.
	sess.mu.Lock()
	_, _ = mgr.processPTORetransmitsLocked(sess, futureNano+int64(10*time.Second), nil)
	// 4. Legacy peer (datagramCapable=false) falls back cleanly to reliable FrameI2NPSingle.
	sess.datagramCapable = false
	sess.mu.Unlock()
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, smallMsg); err != nil {
		t.Fatalf("sendI2NPUnreliable(legacy fallback): %v", err)
	}
	sess.mu.Lock()
	fallbackPkts := mgr.flushSessionTXLocked(sess, futureNano+int64(11*time.Second), nil)
	sess.mu.Unlock()
	if len(fallbackPkts) != 1 {
		t.Fatalf("legacy fallback flushed %d packets, want 1", len(fallbackPkts))
	}
	fbb, _ := fallbackPkts[0].lease.Bytes(fallbackPkts[0].n)
	fbRaw := append([]byte(nil), fbb...)
	fallbackPkts[0].lease.ReleaseSensitive()
	_, _, _, fbPlain, err := dataplanevquic.OpenShortHeaderPacket(fbRaw, peerRecv, func(bool) *dataplanevquic.PacketCipher { return peerRecv }, 0)
	if err != nil {
		t.Fatalf("OpenShortHeaderPacket(fallback): %v", err)
	}
	if err := dataplanevquic.ParseFramesInto(fbPlain, &parsed, false); err != nil {
		t.Fatalf("ParseFramesInto(fallback): %v", err)
	}
	if len(parsed.I2NPSingles) != 1 || len(parsed.Datagrams) != 0 {
		t.Fatalf("legacy fallback frames = (i2np=%d, dg=%d), want (1, 0)", len(parsed.I2NPSingles), len(parsed.Datagrams))
	}

	// 5. Oversized payload (> vquicMaxUnreliableDatagram) falls back to reliable FrameI2NPFrag.
	sess.mu.Lock()
	sess.datagramCapable = true
	sess.mu.Unlock()
	bigMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 500, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0x44}, vquicMaxUnreliableDatagram+200),
	}
	if err := mgr.sendI2NPUnreliable(t.Context(), sess, bigMsg); err != nil {
		t.Fatalf("sendI2NPUnreliable(oversized fallback): %v", err)
	}
	sess.mu.Lock()
	bigPkts := mgr.flushSessionTXLocked(sess, futureNano+int64(12*time.Second), nil)
	sess.mu.Unlock()
	if len(bigPkts) < 2 {
		t.Fatalf("oversized fallback flushed %d packets, want >=2 fragments", len(bigPkts))
	}
	for i := range bigPkts {
		bigPkts[i].lease.ReleaseSensitive()
	}
}

func TestProtocol241FailClosedAndUnreliableSelection(t *testing.T) {
	// 1. HandleDestinationData must reject ProtocolSessionDatagram when from is zero.
	destMgr := NewDestinationManager()
	defer destMgr.Close()
	svc := NewService(Sinks{})
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service:   svc,
		ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(1),
		Now:       func() uint64 { return 10_000 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.ReleaseSensitive()

	dataPayload, err := marshalDestinationDataTo(make([]byte, foundation.I2NPI2PDMaxPayload), dataplanestreamingtunnel.Delivery{
		Protocol: dataplanedatagram.ProtocolSessionDatagram,
		FromPort: 9000,
		ToPort:   9001,
		Payload:  bytes.Repeat([]byte("Z"), 16),
	})
	if err != nil {
		t.Fatal(err)
	}
	dataMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData},
		Payload: dataPayload,
	}
	if err := receiver.HandleDestinationData(foundation.Hash{}, foundation.Hash{2}, dataMsg, destMgr); !errors.Is(err, ErrGarlicDestination) {
		t.Fatalf("HandleDestinationData(zero from, proto 241) err = %v, want ErrGarlicDestination", err)
	}

	// 2. PreparedRouteSender must reject ProtocolSessionDatagram on Legacy ElGamal routes,
	// and mark first send (NewSession) reliable while subsequent ExistingSession sends are unreliable.
	now := uint64(10_000)
	var recorded []dataplanetunnel.Block
	writer := preparedTestWriter(func(_ context.Context, _ dataplanetunnel.CircuitToken, block dataplanetunnel.Block) error {
		recorded = append(recorded, block)
		return nil
	})
	sender, route := preparedTestSender(t, func() uint64 { return now }, 8, writer)
	localDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer localDest.ReleaseSensitive()
	ratchet, err := dataplanegarlic.NewRatchetManager(localDest, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ratchet.ReleaseSensitive()
	senderWithRatchet, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
		Owner:   route.Owner,
		Garlic:  dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{}),
		Ratchet: ratchet,
		Tunnels: writer,
		Now:     func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer senderWithRatchet.ReleaseSensitive()
	_ = sender

	// Install a legacy ElGamal route and verify fail-closed rejection.
	legacyRoute := route
	legacyRoute.Remote = foundation.Hash{9}
	legacyRoute.Expires = now + 60_000
	legacyRoute.Legacy = true
	legacyRoute.KeyType = 0
	legacyRoute.KeyData = nil
	legacyRoute.LegacyKey[0] = 7
	if err := senderWithRatchet.InstallRoute(legacyRoute); err != nil {
		t.Fatal(err)
	}
	err = senderWithRatchet.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
		From: route.Owner, To: legacyRoute.Remote, Protocol: dataplanedatagram.ProtocolSessionDatagram, Payload: []byte("vpn"),
	})
	if !errors.Is(err, ErrUnsupportedEncryption) {
		t.Fatalf("SendTunnel(legacy, proto 241) err = %v, want ErrUnsupportedEncryption", err)
	}

	// Install an ECIES X25519 route and verify NewSession=reliable, ExistingSession=unreliable.
	eciesRoute := route
	eciesRoute.Expires = now + 60_000
	eciesRoute.LocalLeaseSet = nil
	if err := senderWithRatchet.InstallRoute(eciesRoute); err != nil {
		t.Fatal(err)
	}
	// First send establishes ECIES NewSession -> must be reliable (Unreliable == false).
	if err := senderWithRatchet.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
		From: route.Owner, To: eciesRoute.Remote, Protocol: dataplanedatagram.ProtocolSessionDatagram, Payload: []byte("pkt-1"),
	}); err != nil {
		t.Fatalf("SendTunnel(NewSession, proto 241): %v", err)
	}
	if len(recorded) != 1 || recorded[0].Unreliable {
		t.Fatalf("NewSession send Unreliable = %t (len=%d), want false", len(recorded) > 0 && recorded[0].Unreliable, len(recorded))
	}

	// Simulate an ExistingSession state by installing an outbound ratchet peer via the
	// responder/initiator path: send a second message after ratchet confirms? Note that
	// without peer NewSessionReply, RatchetManager keeps sending NewSession (so Unreliable
	// MUST remain false until ExistingSession is actually established!).
	if err := senderWithRatchet.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
		From: route.Owner, To: eciesRoute.Remote, Protocol: dataplanedatagram.ProtocolSessionDatagram, Payload: []byte("pkt-2-still-ns"),
	}); err != nil {
		t.Fatalf("SendTunnel(unconfirmed NewSession): %v", err)
	}
	if len(recorded) != 2 || recorded[1].Unreliable {
		t.Fatalf("unconfirmed NewSession send Unreliable = %t, want false", recorded[1].Unreliable)
	}

	// Verify EvictGateway removes routes matching the revoked gateway.
	senderWithRatchet.EvictGateway(eciesRoute.Gateway)
	if senderWithRatchet.HasRoute(eciesRoute.Remote, eciesRoute.Generation) {
		t.Fatal("expected EvictGateway to retire routes using revoked gateway")
	}
}

func TestVQUICDynamicAdmissionTOCTOUAndDisconnectPeer(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	mgr, sess, _ := makeVQUICTestSessionWithCiphers(t, now)
	peer := foundation.Hash{7, 7, 7}
	sess.peer = peer

	// Capture admissionGen before SetPeerAdmission, then bump admissionGen via SetPeerAdmission.
	staleGen := mgr.admissionGen.Load()
	mgr.SetPeerAdmission(func(context.Context, PeerAdmission) error {
		return ErrPeerDenied
	})
	if mgr.admissionGen.Load() == staleGen {
		t.Fatal("expected SetPeerAdmission to advance admissionGen")
	}
	// Attempting to install a session with staleGen must be rejected (TOCTOU closed).
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	mgr.mu.Lock()
	mgr.started = true
	mgr.ctx = ctx
	mgr.mu.Unlock()
	if installed, _, _ := mgr.installSessionDeferredTX(ctx, sess, staleGen, mgr.resetGen.Load()); installed {
		t.Fatal("expected installSessionDeferredTX to reject stale admissionGen")
	}

	// Installing with current generation succeeds, and DisconnectPeer removes it immediately.
	freshMgr, freshSess, _ := makeVQUICTestSessionWithCiphers(t, now)
	freshSess.peer = peer
	freshMgr.mu.Lock()
	freshMgr.started = true
	freshMgr.ctx = ctx
	freshMgr.pendingPinholes[netip.MustParseAddrPort("198.51.100.2:4433")] = &vquicPendingPinhole{
		peer: peer,
		pkt:  []byte{1, 2, 3},
	}
	freshMgr.mu.Unlock()
	curGen := freshMgr.admissionGen.Load()
	if installed, _, _ := freshMgr.installSessionDeferredTX(ctx, freshSess, curGen, freshMgr.resetGen.Load()); !installed {
		t.Fatal("expected installSessionDeferredTX with current admissionGen to succeed")
	}
	if !freshMgr.HasSession(peer) {
		t.Fatal("expected HasSession(peer) == true after install")
	}
	dropped := freshMgr.DisconnectPeer(peer)
	if dropped < 1 || freshMgr.HasSession(peer) {
		t.Fatalf("DisconnectPeer = (dropped=%d, hasSession=%t), want (>=1, false)", dropped, freshMgr.HasSession(peer))
	}
	freshMgr.mu.RLock()
	remainingPinholes := len(freshMgr.pendingPinholes)
	freshMgr.mu.RUnlock()
	if remainingPinholes != 0 {
		t.Fatalf("expected DisconnectPeer to evict pendingPinholes for peer, remaining=%d", remainingPinholes)
	}
}

func TestVQUICUnreliableACKSplitStaysWithin1452BMTU(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	mgr, sess, _ := makeVQUICTestSessionWithCiphers(t, now)
	sess.mu.Lock()
	sess.datagramCapable = true
	sess.mu.Unlock()

	for _, i2npTotal := range []int{1411, vquicMaxUnreliableDatagram} {
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: uint32(i2npTotal), Expiration: uint64(now.Add(time.Minute).UnixMilli())},
			Payload: bytes.Repeat([]byte{0x60}, i2npTotal-foundation.I2NPTransportHeaderLen),
		}
		if err := mgr.sendI2NPUnreliable(t.Context(), sess, msg); err != nil {
			t.Fatalf("sendI2NPUnreliable(%d): %v", i2npTotal, err)
		}
		// Seed multi-range pending ACKs to force worst-case ACK overhead (~40B).
		sess.mu.Lock()
		sess.ackPending = true
		sess.largestRecvAtNano = now.UnixNano()
		sess.ackRanges = buildLargeVQUICACKRanges(100, 3)[:8]
		pkts := mgr.flushSessionTXLocked(sess, now.UnixNano(), nil)
		sess.mu.Unlock()
		if len(pkts) != 2 {
			for i := range pkts {
				pkts[i].lease.ReleaseSensitive()
			}
			t.Fatalf("i2npTotal=%d with pending ACK flushed %d packets, want 2 (standalone ACK + jumbo datagram)", i2npTotal, len(pkts))
		}
		for i, pkt := range pkts {
			if pkt.n > 1452 {
				t.Errorf("i2npTotal=%d pkt[%d].n = %d exceeds 1452B IPv6 UDP MTU", i2npTotal, i, pkt.n)
			}
			pkt.lease.ReleaseSensitive()
		}
		// Drain in-flight so next iteration starts cleanly.
		sess.mu.Lock()
		_, _ = mgr.processPTORetransmitsLocked(sess, now.Add(5*time.Second).UnixNano(), nil)
		sess.mu.Unlock()
	}
}

func TestVQUICUnreliableOnlyDeadPeerExpiresAndDoesNotRefreshActivity(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	mgr, sess, _ := makeVQUICTestSessionWithCiphers(t, now)
	sess.mu.Lock()
	sess.datagramCapable = true
	initialActivity := sess.lastActivityNano
	sess.mu.Unlock()

	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 1, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0x55}, 64),
	}

	// Send 2 unreliable datagrams across 2 PTO cycles with no peer ACKs:
	// 1. lastActivityNano must NOT be refreshed by unreliable TX.
	// 2. Second unacked unreliable PTO must emit a tracked reliable FramePing probe.
	var probeCount int
	curTime := now.Add(time.Second)
	for i := range 2 {
		msg.Header.ID = uint32(i + 1)
		if err := mgr.sendI2NPUnreliable(t.Context(), sess, msg); err != nil {
			t.Fatalf("sendI2NPUnreliable[%d]: %v", i, err)
		}
		sess.mu.Lock()
		pkts := mgr.flushSessionTXLocked(sess, curTime.UnixNano(), nil)
		if sess.lastActivityNano != initialActivity {
			sess.mu.Unlock()
			t.Fatal("unreliable TX must not refresh lastActivityNano")
		}
		for j := range pkts {
			pkts[j].lease.ReleaseSensitive()
		}
		curTime = curTime.Add(2 * time.Second)
		retx, expired := mgr.processPTORetransmitsLocked(sess, curTime.UnixNano(), nil)
		activityAfterProbe := sess.lastActivityNano
		sess.mu.Unlock()
		if activityAfterProbe != initialActivity {
			t.Fatal("liveness probe emission must not refresh lastActivityNano on a dead session")
		}
		if expired {
			t.Fatalf("unexpected early expiry at cycle %d", i)
		}
		if len(retx) > 0 {
			probeCount += len(retx)
			for j := range retx {
				retx[j].lease.ReleaseSensitive()
			}
		}
	}
	if probeCount != 1 {
		t.Fatalf("probeCount = %d, want 1 after 2 consecutive unacked unreliable PTOs", probeCount)
	}

	// Additional unreliable PTOs while the first tracked PING is still in-flight
	// must NOT spawn redundant tracked PINGs or refresh lastActivityNano.
	for i := range 4 {
		msg.Header.ID = uint32(100 + i)
		if err := mgr.sendI2NPUnreliable(t.Context(), sess, msg); err != nil {
			t.Fatalf("sendI2NPUnreliable(extra %d): %v", i, err)
		}
		sess.mu.Lock()
		pkts := mgr.flushSessionTXLocked(sess, curTime.UnixNano()+int64(time.Millisecond), nil)
		for j := range pkts {
			pkts[j].lease.ReleaseSensitive()
		}
		// Advance past unreliable PTO (333ms) while keeping below tracked PING's next backoff.
		curTime = curTime.Add(350 * time.Millisecond)
		retx, expired := mgr.processPTORetransmitsLocked(sess, curTime.UnixNano(), nil)
		activeNow := sess.inFlightActive
		activityNow := sess.lastActivityNano
		sess.mu.Unlock()
		for j := range retx {
			retx[j].lease.ReleaseSensitive()
		}
		if expired {
			t.Fatalf("unexpected early expiry during extra cycle %d", i)
		}
		if activeNow > 1 {
			t.Fatalf("inFlightActive = %d, want <= 1 (must not spawn redundant liveness probes)", activeNow)
		}
		if activityNow != initialActivity {
			t.Fatal("redundant unreliable PTO cycle refreshed lastActivityNano")
		}
	}

	// Verify an authenticated RX packet resets unreliableUnackedPTOs and
	// livenessProbeActive so a live unidirectional flow does not probe spuriously.
	_, liveSess, _ := makeVQUICTestSessionWithCiphers(t, now)
	var rxSecret [32]byte
	rxSecret[0] = 0x55
	rxCipher, err := dataplanevquic.NewAESPacketCipher(rxSecret, false)
	if err != nil {
		t.Fatal(err)
	}
	peerSendCipher, err := dataplanevquic.NewAESPacketCipher(rxSecret, false)
	if err != nil {
		rxCipher.Wipe()
		t.Fatal(err)
	}
	t.Cleanup(peerSendCipher.Wipe)
	liveSess.mu.Lock()
	liveSess.recvCipher = rxCipher
	liveSess.datagramCapable = true
	liveSess.unreliableUnackedPTOs = 1
	liveSess.livenessProbeActive = true
	liveRemote := liveSess.remote
	pingWire, err := dataplanevquic.BuildShortHeaderPacket(liveSess.localCID, 1, false, []byte{dataplanevquic.FramePing}, peerSendCipher)
	liveSess.mu.Unlock()
	if err != nil {
		t.Fatalf("BuildShortHeaderPacket(RX ping): %v", err)
	}
	var parsed dataplanevquic.ParsedFrames
	mgr.processShortHeaderPacketForSession(liveSess, pingWire, liveRemote, &parsed, nil)
	liveSess.mu.Lock()
	unackedAfterRX := liveSess.unreliableUnackedPTOs
	probeActiveAfterRX := liveSess.livenessProbeActive
	liveSess.mu.Unlock()
	if unackedAfterRX != 0 || probeActiveAfterRX {
		t.Fatalf("after authenticated RX: unacked=%d probeActive=%t, want (0, false)", unackedAfterRX, probeActiveAfterRX)
	}

	// Continue advancing PTOs with no peer ACKs until the tracked PING expires the session.
	expired := false
	for range vquicDataMaxRetries + 2 {
		curTime = curTime.Add(60 * time.Second)
		sess.mu.Lock()
		retx, exp := mgr.processPTORetransmitsLocked(sess, curTime.UnixNano(), nil)
		sess.mu.Unlock()
		for j := range retx {
			retx[j].lease.ReleaseSensitive()
		}
		if exp {
			expired = true
			break
		}
	}
	if !expired {
		t.Fatal("expected dead unreliable-only VQUIC session to expire after liveness probe retries")
	}
}

func TestVQUICUnreliableFastRetransmitMigrationAndQueueCap(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	mgr, sess, _ := makeVQUICTestSessionWithCiphers(t, now)
	sess.mu.Lock()
	sess.datagramCapable = true
	sess.mu.Unlock()

	// 1. Send 5 unreliable datagrams (PN 1..5), then ACK only PN 5 so PN 1..2
	// cross the 3-packet-gap fast-retransmit threshold: must drop without panic/retx.
	for i := range 5 {
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: uint32(10 + i), Expiration: uint64(now.Add(time.Minute).UnixMilli())},
			Payload: bytes.Repeat([]byte{byte(i)}, 40),
		}
		if err := mgr.sendI2NPUnreliable(t.Context(), sess, msg); err != nil {
			t.Fatal(err)
		}
	}
	sess.mu.Lock()
	pkts := mgr.flushSessionTXLocked(sess, now.UnixNano(), nil)
	for i := range pkts {
		pkts[i].lease.ReleaseSensitive()
	}
	// Verify crossed-dial migration cleanly skips unreliable in-flight entries without panicking.
	migratedPrio, migratedBulk, _ := extractCrossedDialI2NPFramesLocked(sess, nil, nil)
	if len(migratedPrio) != 0 || len(migratedBulk) != 0 {
		sess.mu.Unlock()
		t.Fatalf("expected 0 migrated reliable frames for unreliable-only session, got prio=%d bulk=%d", len(migratedPrio), len(migratedBulk))
	}
	parsedACK := &dataplanevquic.ParsedFrames{
		HasACK:     true,
		ACKLargest: 5,
		ACKRanges:  []dataplanevquic.ACKRange{{Start: 5, End: 5}},
	}
	retx := mgr.processACKLocked(sess, parsedACK, now.Add(100*time.Millisecond).UnixNano(), nil)
	activeLeft := sess.inFlightActive
	sess.mu.Unlock()
	if len(retx) != 0 {
		t.Fatalf("expected 0 fast retransmits for unreliable datagrams, got %d", len(retx))
	}
	if activeLeft >= 5 {
		t.Fatalf("expected ACK + fast-loss to reduce inFlightActive below 5, got %d", activeLeft)
	}

	// 2. Verify tail-drop when unreliable queue reaches vquicMaxUnreliableFrames returns nil.
	for i := range vquicMaxUnreliableFrames + 10 {
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: uint32(1000 + i), Expiration: uint64(now.Add(time.Minute).UnixMilli())},
			Payload: []byte("cap-test"),
		}
		if err := mgr.sendI2NPUnreliable(t.Context(), sess, msg); err != nil {
			t.Fatalf("sendI2NPUnreliable tail-drop[%d] returned error %v, want nil", i, err)
		}
	}
	sess.mu.Lock()
	queued := len(sess.unreliableFrames) - sess.unreliableHead
	sess.mu.Unlock()
	if queued > vquicMaxUnreliableFrames {
		t.Fatalf("queued unreliable frames = %d, exceeds cap %d", queued, vquicMaxUnreliableFrames)
	}
}

func TestProtocol241ExistingSessionUnreliableAndLS2RefreshReliable(t *testing.T) {
	now := uint64(10_000)
	var recorded []dataplanetunnel.Block
	writer := preparedTestWriter(func(_ context.Context, _ dataplanetunnel.CircuitToken, block dataplanetunnel.Block) error {
		recorded = append(recorded, block)
		return nil
	})
	aliceDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer aliceDest.ReleaseSensitive()
	bobDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer bobDest.ReleaseSensitive()

	aliceRatchet, err := dataplanegarlic.NewRatchetManager(aliceDest, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer aliceRatchet.ReleaseSensitive()
	bobRatchet, err := dataplanegarlic.NewRatchetManager(bobDest, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer bobRatchet.ReleaseSensitive()

	runtime := dataplanetunnel.NewRuntime(dataplanetunnel.RuntimeConfig{Now: func() uint64 { return now }})
	token, err := runtime.RegisterOutbound(dataplanetunnel.OutboundCircuit{ID: 1, NextTunnelID: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.RemoveCircuit(token)

	sender, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
		Owner:   aliceDest.Hash(),
		Garlic:  dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{}),
		Ratchet: aliceRatchet,
		Tunnels: writer,
		Now:     func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.ReleaseSensitive()

	bobPub := bobDest.X25519Public()
	route := PreparedRoute{
		Owner:      aliceDest.Hash(),
		Remote:     bobDest.Hash(),
		Generation: 1,
		KeyType:    foundation.CryptoX25519,
		KeyData:    append([]byte(nil), bobPub[:]...),
		Circuit:    token,
		Gateway:    foundation.Hash{3},
		TunnelID:   4,
		Expires:    now + 120_000,
	}
	if err := sender.InstallRoute(route); err != nil {
		t.Fatal(err)
	}

	// 1. First send (NewSession) must be reliable (Unreliable == false).
	if err := sender.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
		From: aliceDest.Hash(), To: bobDest.Hash(), Protocol: dataplanedatagram.ProtocolSessionDatagram, Payload: []byte("pkt-ns"),
	}); err != nil {
		t.Fatalf("NewSession SendTunnel: %v", err)
	}
	if len(recorded) != 1 || recorded[0].Unreliable {
		t.Fatalf("NewSession Unreliable = %t, want false", len(recorded) > 0 && recorded[0].Unreliable)
	}

	// 2. Parse the I2NP Garlic message from recorded[0].Data, decrypt Alice's
	// NewSession on Bob to obtain Bob's NewSessionReply, and feed Bob's NSR
	// back to Alice so Alice transitions to ExistingSession.
	i2npMsg, _, err := foundation.I2NPParse(recorded[0].Data)
	if err != nil {
		t.Fatalf("I2NPParseMessage: %v", err)
	}
	if len(i2npMsg.Payload) < 4 {
		t.Fatalf("garlic message too short: %d", len(i2npMsg.Payload))
	}
	nsPayload := i2npMsg.Payload[4:]
	res, err := bobRatchet.Receive(make([]byte, 4096), make([]byte, 4096), nsPayload, now)
	if err != nil {
		t.Fatalf("bob Receive(NS): %v", err)
	}
	if res.Peer == (foundation.Hash{}) || len(res.Reply) == 0 {
		t.Fatalf("bob Receive = (peer=%x, replyLen=%d), want bound peer + non-empty NSR", res.Peer, len(res.Reply))
	}
	if _, err := aliceRatchet.Receive(make([]byte, 4096), make([]byte, 4096), res.Reply, now); err != nil {
		t.Fatalf("alice Receive(NSR): %v", err)
	}

	// 3. Steady-state ExistingSession send without LS2 refresh must be unreliable (Unreliable == true).
	if err := sender.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
		From: aliceDest.Hash(), To: bobDest.Hash(), Protocol: dataplanedatagram.ProtocolSessionDatagram, Payload: []byte("pkt-es"),
	}); err != nil {
		t.Fatalf("ExistingSession SendTunnel: %v", err)
	}
	if len(recorded) != 2 || !recorded[1].Unreliable {
		t.Fatalf("ExistingSession Unreliable = %t, want true", recorded[1].Unreliable)
	}

	// 4. Triggering a local LeaseSet2 refresh must force Unreliable == false.
	sender.UpdateLocalLeaseSet(1, []byte("mock-ls2-store"), true, now+120_000)
	if err := sender.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
		From: aliceDest.Hash(), To: bobDest.Hash(), Protocol: dataplanedatagram.ProtocolSessionDatagram, Payload: []byte("pkt-ls-refresh"),
	}); err != nil {
		t.Fatalf("LS2 refresh SendTunnel: %v", err)
	}
	if len(recorded) != 3 || recorded[2].Unreliable {
		t.Fatalf("LS2 refresh send Unreliable = %t, want false", recorded[2].Unreliable)
	}

	// 5. Next ExistingSession send after LS2 refresh returns to Unreliable == true.
	if err := sender.SendTunnel(t.Context(), dataplanestreamingtunnel.Delivery{
		From: aliceDest.Hash(), To: bobDest.Hash(), Protocol: dataplanedatagram.ProtocolSessionDatagram, Payload: []byte("pkt-es-2"),
	}); err != nil {
		t.Fatalf("post-refresh ExistingSession SendTunnel: %v", err)
	}
	if len(recorded) != 4 || !recorded[3].Unreliable {
		t.Fatalf("post-refresh ExistingSession Unreliable = %t, want true", recorded[3].Unreliable)
	}
}

func TestAllTransportManagersWaitBeforeStartAndSetPeerAdmission(t *testing.T) {
	priv := make([]byte, 32)
	priv[0] = 7
	iv := make([]byte, 16)
	intro := make([]byte, 32)
	intro[0] = 9

	vtlsMgr, err := NewVTLSManager(VTLSManagerConfig{NetworkID: 77, StaticPrivate: priv})
	if err != nil {
		t.Fatal(err)
	}
	vtlsGen := vtlsMgr.admissionGen.Load()
	vtlsMgr.SetPeerAdmission(func(context.Context, PeerAdmission) error { return ErrPeerDenied })
	if vtlsMgr.admissionGen.Load() == vtlsGen {
		t.Fatal("VTLSManager.SetPeerAdmission did not advance admissionGen")
	}
	if err := vtlsMgr.Wait(); err != nil {
		t.Fatalf("VTLSManager.Wait before Start: %v", err)
	}
	if err := vtlsMgr.Wait(); err != nil {
		t.Fatalf("second VTLSManager.Wait: %v", err)
	}

	ntcpMgr, err := NewNTCP2Manager(NTCP2ManagerConfig{NetworkID: 77, StaticPrivate: priv, StaticIV: iv})
	if err != nil {
		t.Fatal(err)
	}
	ntcpGen := ntcpMgr.admissionGen.Load()
	ntcpMgr.SetPeerAdmission(func(context.Context, PeerAdmission) error { return ErrPeerDenied })
	if ntcpMgr.admissionGen.Load() == ntcpGen {
		t.Fatal("NTCP2Manager.SetPeerAdmission did not advance admissionGen")
	}
	if err := ntcpMgr.Wait(); err != nil {
		t.Fatalf("NTCP2Manager.Wait before Start: %v", err)
	}
	if err := ntcpMgr.Wait(); err != nil {
		t.Fatalf("second NTCP2Manager.Wait: %v", err)
	}

	ssuMgr, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 77, StaticPrivate: priv, IntroKey: intro})
	if err != nil {
		t.Fatal(err)
	}
	ssuGen := ssuMgr.admissionGen.Load()
	ssuMgr.SetPeerAdmission(func(context.Context, PeerAdmission) error { return ErrPeerDenied })
	if ssuMgr.admissionGen.Load() == ssuGen {
		t.Fatal("SSU2Manager.SetPeerAdmission did not advance admissionGen")
	}
	if err := ssuMgr.Wait(); err != nil {
		t.Fatalf("SSU2Manager.Wait before Start: %v", err)
	}
	if err := ssuMgr.Wait(); err != nil {
		t.Fatalf("second SSU2Manager.Wait: %v", err)
	}

	vquicMgr, err := NewVQUICManager(VQUICManagerConfig{NetworkID: 77, StaticPrivate: priv})
	if err != nil {
		t.Fatal(err)
	}
	if err := vquicMgr.Wait(); err != nil {
		t.Fatalf("VQUICManager.Wait before Start: %v", err)
	}
	if err := vquicMgr.Wait(); err != nil {
		t.Fatalf("second VQUICManager.Wait: %v", err)
	}

	// Verify concurrent Start() racing Wait()-before-Start() has no data race on
	// static key material across all 4 transport managers. Provide real bindings
	// with a valid signed LocalInfo (no matching transport address) so Start()
	// genuinely passes pre-lock checks, acquires m.mu.RLock() to read static
	// keys concurrently with Wait()'s releaseSensitive(), and exits cleanly on
	// post-lock address validation.
	local := newVeilTestLocal(t, 77, nil, time.Now().UTC())
	signControl := func(msg []byte) ([]byte, error) {
		return ed25519.Sign(local.private, msg), nil
	}
	noopHandle := func(foundation.I2NPMessage, uint64, bool) error { return nil }
	noopHandleCtx := func(context.Context, foundation.Hash, foundation.I2NPMessage, uint64, bool) error { return nil }
	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	for range 8 {
		runAllTransportStartWaitRaces(t, priv, iv, intro, local, signControl, udpSock, tcpLn, noopHandle, noopHandleCtx)
	}
}

func runAllTransportStartWaitRaces(
	t *testing.T,
	priv, iv, intro []byte,
	local TransportLocalInfo,
	signControl func([]byte) ([]byte, error),
	udpSock UDPSocket,
	tcpLn net.Listener,
	noopHandle func(foundation.I2NPMessage, uint64, bool) error,
	noopHandleCtx func(context.Context, foundation.Hash, foundation.I2NPMessage, uint64, bool) error,
) {
	t.Helper()
	vquicRace, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     77,
		StaticPrivate: priv,
		SignControl:   signControl,
	})
	if err != nil {
		t.Fatal(err)
	}
	raceTransportStartWait(t, vquicRace, TransportBindings{
		VQUIC:      udpSock,
		LocalInfo:  local,
		HandleI2NP: noopHandle,
		Clock:      WallClock{},
	})

	vtlsRace, err := NewVTLSManager(VTLSManagerConfig{
		NetworkID:     77,
		StaticPrivate: priv,
		SignControl:   signControl,
	})
	if err != nil {
		t.Fatal(err)
	}
	raceTransportStartWait(t, vtlsRace, TransportBindings{
		VTLS:       tcpLn,
		LocalInfo:  local,
		HandleI2NP: noopHandle,
		Clock:      WallClock{},
	})

	ntcpRace, err := NewNTCP2Manager(NTCP2ManagerConfig{
		NetworkID:     77,
		StaticPrivate: priv,
		StaticIV:      iv,
	})
	if err != nil {
		t.Fatal(err)
	}
	raceTransportStartWait(t, ntcpRace, TransportBindings{
		NTCP2:      tcpLn,
		LocalInfo:  local,
		HandleI2NP: noopHandle,
		Clock:      WallClock{},
	})

	ssuRace, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:     77,
		StaticPrivate: priv,
		IntroKey:      intro,
	})
	if err != nil {
		t.Fatal(err)
	}
	raceTransportStartWait(t, ssuRace, TransportBindings{
		SSU2:              udpSock,
		LocalInfo:         local,
		HandleI2NPContext: noopHandleCtx,
		Clock:             WallClock{},
	})
}

func raceTransportStartWait(t *testing.T, mgr TransportManager, bindings TransportBindings) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = mgr.Wait() }()
	go func() {
		defer wg.Done()
		if err := mgr.Start(t.Context(), bindings); err == nil {
			_ = mgr.Close()
		}
	}()
	wg.Wait()
}

func TestVQUICAllLaneTrafficShapingAndAntiAmplification(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	mgr, sess, peerRecv := makeVQUICTestSessionWithCiphers(t, now)
	mgr.padSmallPackets = true

	// Install matching RX cipher so we can drive processShortHeaderPacketForSession.
	var rxSecret [32]byte
	rxSecret[0] = 0x77
	rxCipher, err := dataplanevquic.NewAESPacketCipher(rxSecret, false)
	if err != nil {
		t.Fatal(err)
	}
	peerSendCipher, err := dataplanevquic.NewAESPacketCipher(rxSecret, false)
	if err != nil {
		rxCipher.Wipe()
		t.Fatal(err)
	}
	t.Cleanup(peerSendCipher.Wipe)

	sess.mu.Lock()
	sess.recvCipher = rxCipher
	sess.datagramCapable = true
	localCID := sess.localCID
	validRemote := sess.remote
	sess.mu.Unlock()

	// 1. Reliable 1040B TunnelData-sized FrameI2NPSingle receives continuous
	// padding (<= 1229B wire) and decodes cleanly.
	tunnelMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 1, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: bytes.Repeat([]byte{0xaa}, 1028),
	}
	unpaddedReliablePlain := 3 + foundation.I2NPTransportHeaderLen + len(tunnelMsg.Payload) // 1040 B
	var reliablePadded int
	tNano := now.UnixNano()
	for i := range 24 {
		tunnelMsg.Header.ID = uint32(10 + i)
		if err := mgr.sendI2NP(t.Context(), sess, tunnelMsg); err != nil {
			t.Fatalf("sendI2NP(TunnelData): %v", err)
		}
		tNano += int64(time.Millisecond)
		sess.mu.Lock()
		pkts := mgr.flushSessionTXLocked(sess, tNano, nil)
		sess.mu.Unlock()
		if len(pkts) != 1 {
			t.Fatalf("1040B reliable flushed %d packets, want 1", len(pkts))
		}
		if pkts[0].n > vquicPadWireCeiling {
			t.Fatalf("padded reliable 1040B wire len = %d > %d", pkts[0].n, vquicPadWireCeiling)
		}
		wb, _ := pkts[0].lease.Bytes(pkts[0].n)
		raw := append([]byte(nil), wb...)
		pkts[0].lease.ReleaseSensitive()
		_, _, _, plain, openErr := dataplanevquic.OpenShortHeaderPacket(raw, peerRecv, func(bool) *dataplanevquic.PacketCipher { return peerRecv }, 0)
		if openErr != nil {
			t.Fatalf("OpenShortHeaderPacket(reliable 1040B): %v", openErr)
		}
		if len(plain) > unpaddedReliablePlain {
			reliablePadded++
		}
		var parsed dataplanevquic.ParsedFrames
		if parseErr := dataplanevquic.ParseFramesInto(plain, &parsed, false); parseErr != nil {
			t.Fatalf("ParseFramesInto(reliable 1040B): %v", parseErr)
		}
		if len(parsed.I2NPSingles) != 1 || len(parsed.I2NPSingles[0]) != foundation.I2NPTransportHeaderLen+len(tunnelMsg.Payload) {
			t.Fatalf("reliable 1040B decode mismatch: singles=%d", len(parsed.I2NPSingles))
		}
		// ACK to keep CWND/in-flight clean.
		sess.mu.Lock()
		_ = mgr.processACKLocked(sess, &dataplanevquic.ParsedFrames{
			HasACK:     true,
			ACKLargest: sess.nextSendPN - 1,
			ACKRanges:  []dataplanevquic.ACKRange{{Start: 0, End: sess.nextSendPN - 1}},
		}, tNano, nil)
		sess.mu.Unlock()
	}
	if reliablePadded == 0 {
		t.Fatal("expected reliable 1040B TunnelData packets to receive continuous padding")
	}

	// Attach a live egress ring so enqueueEgressBatch captures emitted packets
	// from processShortHeaderPacketForSession, maintainSession, and handleShortHeader.
	egressRing := newVQUICEgressRing(64, 64)
	t.Cleanup(egressRing.closeAndDrain)
	mgr.runtimeState.Store(&vquicRuntimeState{
		ctx:         t.Context(),
		egressRings: []*vquicEgressRing{egressRing},
	})
	popAllEgress := func() []int {
		var scratch [64]vquicEgressPacket
		n := egressRing.popBatch(scratch[:])
		sizes := make([]int, n)
		for i := range n {
			sizes[i] = scratch[i].n
			if scratch[i].lease != nil {
				scratch[i].lease.ReleaseSensitive()
			}
		}
		return sizes
	}

	// 2. Unreliable Protocol 241 packets in [250, 600]B receive padding (<= 1229B wire),
	// while >=1200B full 1280B IPv6 VPN datagrams and >=1200B reliable frames take
	// direct-seal with 0B padding (<= 1452B) and call RecordTX so sustained bulk traffic
	// across >3.5s does not falsely re-arm idle boost.
	var unreliMidPadded int
	for i := range 16 {
		midMsg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: uint32(100 + i), Expiration: uint64(now.Add(time.Minute).UnixMilli())},
			Payload: bytes.Repeat([]byte{0xbb}, 250),
		}
		if err := mgr.sendI2NPUnreliable(t.Context(), sess, midMsg); err != nil {
			t.Fatal(err)
		}
		tNano += int64(time.Millisecond)
		sess.mu.Lock()
		pkts := mgr.flushSessionTXLocked(sess, tNano, nil)
		sess.mu.Unlock()
		if len(pkts) != 1 {
			t.Fatalf("mid unreliable flushed %d packets, want 1", len(pkts))
		}
		if pkts[0].n > vquicPadWireCeiling {
			t.Fatalf("padded mid unreliable wire = %d > %d", pkts[0].n, vquicPadWireCeiling)
		}
		wb, _ := pkts[0].lease.Bytes(pkts[0].n)
		raw := append([]byte(nil), wb...)
		pkts[0].lease.ReleaseSensitive()
		_, _, _, plain, openErr := dataplanevquic.OpenShortHeaderPacket(raw, peerRecv, func(bool) *dataplanevquic.PacketCipher { return peerRecv }, 0)
		if openErr != nil {
			t.Fatal(openErr)
		}
		if len(plain) > 3+foundation.I2NPTransportHeaderLen+250 {
			unreliMidPadded++
		}
	}
	if unreliMidPadded == 0 {
		t.Fatal("expected 250B unreliable Protocol 241 packets to receive padding")
	}
	// Drain unreliable in-flight and verify >=1200B direct-seal RecordTX keeps InBurst == false across >3.5s.
	tNano += int64(5 * time.Second)
	sess.mu.Lock()
	_, _ = mgr.processPTORetransmitsLocked(sess, tNano, nil)
	sess.mu.Unlock()
	// Exhaust burst first, then sustain >=1200B direct-seal unreliable (1411B) and
	// reliable (1240B) writes every 100ms across 4.2s (>3.5s max idleThresholdNano;
	// 100ms spacing keeps >=5 packets per 500ms window above the <4 sparse-trickle threshold).
	for i := range 42 {
		tNano += int64(100 * time.Millisecond)
		if i%2 == 0 {
			jumboMsg := foundation.I2NPMessage{
				Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: uint32(200 + i), Expiration: uint64(now.Add(time.Minute).UnixMilli())},
				Payload: bytes.Repeat([]byte{0x60}, 1411-foundation.I2NPTransportHeaderLen),
			}
			if err := mgr.sendI2NPUnreliable(t.Context(), sess, jumboMsg); err != nil {
				t.Fatal(err)
			}
		} else {
			relBig := foundation.I2NPMessage{
				Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: uint32(200 + i), Expiration: uint64(now.Add(time.Minute).UnixMilli())},
				Payload: bytes.Repeat([]byte{0x70}, 1240-foundation.I2NPTransportHeaderLen),
			}
			if err := mgr.sendI2NP(t.Context(), sess, relBig); err != nil {
				t.Fatal(err)
			}
		}
		sess.mu.Lock()
		pkts := mgr.flushSessionTXLocked(sess, tNano, nil)
		for j := range pkts {
			if pkts[j].n > 1452 {
				sess.mu.Unlock()
				t.Fatalf("direct-seal >=1200B wire=%d exceeds 1452B", pkts[j].n)
			}
			pkts[j].lease.ReleaseSensitive()
		}
		_ = mgr.processACKLocked(sess, &dataplanevquic.ParsedFrames{
			HasACK:     true,
			ACKLargest: sess.nextSendPN - 1,
			ACKRanges:  []dataplanevquic.ACKRange{{Start: 0, End: sess.nextSendPN - 1}},
		}, tNano, nil)
		sess.mu.Unlock()
	}
	sess.mu.Lock()
	inBurstAfterBulk := sess.shaper.InBurst()
	sess.mu.Unlock()
	if inBurstAfterBulk {
		t.Fatal("sustained >=1200B direct-seal bulk writes left shaper.InBurst() == true")
	}

	// 3. All 4 standalone ACK paths obey <= 2.0x anti-amplification and emit
	// padded ACKs when credit allows.
	var sawACKPad bool
	for _, credit := range []uint64{40, 120, 600, 1200} {
		iters := 12
		if credit == 1200 {
			iters = 40
		}
		for range iters {
			sess.mu.Lock()
			sess.ackPending = true
			sess.ackPendingSinceNano = tNano - int64(2*time.Millisecond)
			sess.largestRecvAtNano = tNano
			sess.ackRanges = []dataplanevquic.ACKRange{{Start: 1, End: 5}}
			sess.unackedRecvCount = vquicDelayedACKThreshold
			sess.unackedRecvWireBytes = credit
			pkts := mgr.appendStandaloneACKLocked(sess, tNano, nil)
			remCredit := sess.unackedRecvWireBytes
			sess.mu.Unlock()
			if len(pkts) != 1 {
				t.Fatalf("appendStandaloneACKLocked(credit=%d) flushed %d", credit, len(pkts))
			}
			wireN := pkts[0].n
			pkts[0].lease.ReleaseSensitive()
			if remCredit != 0 {
				t.Fatalf("expected unackedRecvWireBytes reset to 0 after ACK, got %d", remCredit)
			}
			if credit >= 40 && uint64(wireN) > min(uint64(vquicPadWireCeiling), credit*2) {
				t.Fatalf("standalone ACK wire=%d exceeded 2.0x of credit=%d", wireN, credit)
			}
			if credit == 1200 && wireN > 50 {
				sawACKPad = true
			}
		}
	}
	if !sawACKPad {
		t.Fatal("expected standalone ACK to include padding when credit=1200")
	}

	// Verify prepareTXACKLocked standalone ACK obeys <= 2.0x and resets credit.
	sess.mu.Lock()
	sess.ackPending = true
	sess.ackPendingSinceNano = tNano - int64(5*time.Millisecond)
	sess.largestRecvAtNano = tNano
	sess.ackRanges = []dataplanevquic.ACKRange{{Start: 1, End: 2}}
	sess.unackedRecvWireBytes = 40
	var maxP int
	_, prepDst, piggy, _ := mgr.prepareTXACKLocked(sess, sess.txPlainBuf[:], vquicTargetPayload, vquicTargetPayload, tNano, nil, &maxP)
	prepCreditAfter := sess.unackedRecvWireBytes
	sess.mu.Unlock()
	if piggy || len(prepDst) != 1 {
		t.Fatalf("prepareTXACKLocked = (piggy=%t, len=%d), want (false, 1)", piggy, len(prepDst))
	}
	if prepDst[0].n > 80 {
		t.Fatalf("prepareTXACKLocked wire=%d exceeded 2.0x of credit=40", prepDst[0].n)
	}
	prepDst[0].lease.ReleaseSensitive()
	if prepCreditAfter != 0 {
		t.Fatalf("prepareTXACKLocked left unackedRecvWireBytes=%d, want 0", prepCreditAfter)
	}

	// Verify maintainSession delayed ACK emitter obeys <= 2.0x and resets credit.
	_ = popAllEgress()
	sess.mu.Lock()
	sess.lastActivityNano = tNano
	sess.ackPending = true
	sess.ackPendingSinceNano = tNano - int64(5*time.Millisecond)
	sess.largestRecvAtNano = tNano
	sess.ackRanges = []dataplanevquic.ACKRange{{Start: 1, End: 2}}
	sess.unackedRecvWireBytes = 40
	sess.mu.Unlock()
	mgr.maintainSession(sess, tNano)
	maintSizes := popAllEgress()
	sess.mu.Lock()
	maintCreditAfter := sess.unackedRecvWireBytes
	sess.mu.Unlock()
	if len(maintSizes) != 1 {
		t.Fatalf("maintainSession delayed ACK emitted %d packets, want 1", len(maintSizes))
	}
	if maintSizes[0] > 80 {
		t.Fatalf("maintainSession delayed ACK wire=%d exceeded 2.0x of credit=40", maintSizes[0])
	}
	if maintCreditAfter != 0 {
		t.Fatalf("maintainSession delayed ACK left unackedRecvWireBytes=%d, want 0", maintCreditAfter)
	}

	// 4. Piggybacked ACK credit reset regression + packed == 0 guard on reliable & unreliable queues.
	sess.mu.Lock()
	sess.ackPending = true
	sess.largestRecvAtNano = tNano
	sess.ackRanges = []dataplanevquic.ACKRange{{Start: 1, End: 3}}
	sess.unackedRecvWireBytes = 1200
	// Queue a nil-lease reliable frame so packed == 0 triggers: must NOT emit an
	// ACK-only packet or clear ackPending/unackedRecvWireBytes.
	sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: nil, n: 64})
	sess.pendingBytes += 64
	zeroRelPkts := mgr.flushSessionTXLocked(sess, tNano, nil)
	relAckStillPending := sess.ackPending
	relCreditUnchanged := sess.unackedRecvWireBytes
	// Same packed == 0 guard on unreliable queue.
	sess.unreliableFrames = append(sess.unreliableFrames, vquicPendingFrame{lease: nil, n: 64})
	sess.unreliableBytes += 64
	zeroUnrelPkts := mgr.flushSessionTXLocked(sess, tNano, nil)
	unrelAckStillPending := sess.ackPending
	unrelCreditUnchanged := sess.unackedRecvWireBytes
	sess.mu.Unlock()
	if len(zeroRelPkts) != 0 || !relAckStillPending || relCreditUnchanged != 1200 {
		t.Fatalf("reliable packed==0 guard failed: pkts=%d ackPending=%t credit=%d", len(zeroRelPkts), relAckStillPending, relCreditUnchanged)
	}
	if len(zeroUnrelPkts) != 0 || !unrelAckStillPending || unrelCreditUnchanged != 1200 {
		t.Fatalf("unreliable packed==0 guard failed: pkts=%d ackPending=%t credit=%d", len(zeroUnrelPkts), unrelAckStillPending, unrelCreditUnchanged)
	}

	if err := mgr.sendI2NP(t.Context(), sess, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 555, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: []byte("piggyback-carrier"),
	}); err != nil {
		t.Fatal(err)
	}
	tNano += int64(time.Millisecond)
	sess.mu.Lock()
	piggyPkts := mgr.flushSessionTXLocked(sess, tNano, nil)
	creditAfterPiggy := sess.unackedRecvWireBytes
	sess.mu.Unlock()
	for i := range piggyPkts {
		piggyPkts[i].lease.ReleaseSensitive()
	}
	if creditAfterPiggy != 0 {
		t.Fatalf("piggybacked ACK failed to clear unackedRecvWireBytes: got %d", creditAfterPiggy)
	}

	// Now send a tiny authenticated FramePing from validRemote and verify the
	// actual emitted immediate standalone ACK wire length obeys <= 2.0x of len(pingWire).
	_ = popAllEgress()
	pingWire, err := dataplanevquic.BuildShortHeaderPacket(localCID, 10, false, []byte{dataplanevquic.FramePing}, peerSendCipher)
	if err != nil {
		t.Fatal(err)
	}
	var parsed dataplanevquic.ParsedFrames
	sess.mu.Lock()
	sess.ackPending = false
	sess.unackedRecvWireBytes = 0
	sess.mu.Unlock()
	mgr.processShortHeaderPacketForSession(sess, pingWire, validRemote, &parsed, nil)
	immSizes := popAllEgress()
	sess.mu.Lock()
	immCredit := sess.unackedRecvWireBytes
	sess.mu.Unlock()
	if immCredit != 0 {
		t.Fatalf("immediate ACK did not clear unackedRecvWireBytes: %d", immCredit)
	}
	if len(immSizes) != 1 {
		t.Fatalf("immediate ACK emitted %d packets, want 1", len(immSizes))
	}
	if immSizes[0] > 2*len(pingWire) {
		t.Fatalf("immediate ACK wire=%d exceeded 2.0x of pingWire=%d", immSizes[0], len(pingWire))
	}

	// 5. Unvalidated candidate-path exclusion regression: send a 1000B I2NP packet
	// at sequential PN 11 (outOfOrder == false, so immediateACK does NOT fire) from
	// candidateRemote != sess.remote and assert BOTH ackPending == true AND
	// unackedRecvWireBytes == 0 (proving the normRemote == sess.remote guard held).
	_ = popAllEgress()
	candidateRemote := netip.MustParseAddrPort("198.51.100.99:55555")
	i2npSingle := dataplanevquic.AppendI2NPSingleFrame(nil, bytes.Repeat([]byte{0x33}, 1000))
	candI2NPWire, err := dataplanevquic.BuildShortHeaderPacket(localCID, 11, false, i2npSingle, peerSendCipher)
	if err != nil {
		t.Fatal(err)
	}
	mgr.processShortHeaderPacketForSession(sess, candI2NPWire, candidateRemote, &parsed, nil)
	_ = popAllEgress()
	sess.mu.Lock()
	candAckPending := sess.ackPending
	candCredit := sess.unackedRecvWireBytes
	candRecv := sess.candidateRecvBytes
	candSent := sess.candidateSentBytes
	sess.mu.Unlock()
	if !candAckPending {
		t.Fatal("expected ackPending == true after sequential candidate-path I2NP packet (test must not trigger immediate ACK)")
	}
	if candCredit != 0 {
		t.Fatalf("unvalidated candidate path credited unackedRecvWireBytes = %d, want 0", candCredit)
	}
	if candSent > 3*candRecv {
		t.Fatalf("candidate path reflection exceeded 3.0x: sent=%d recv=%d", candSent, candRecv)
	}

	// 6. Unauthenticated 64B spoofed short-header packet produces 0B reflection (0 queued packets).
	_ = popAllEgress()
	spoofed := make([]byte, 64)
	spoofed[0] = 0x40
	spoofRemote := netip.MustParseAddrPort("198.51.100.200:12345")
	mgr.handleShortHeader(spoofed, spoofRemote, &parsed, nil)
	if spoofSizes := popAllEgress(); len(spoofSizes) != 0 {
		t.Fatalf("unauthenticated 64B short-header reflected %d packets (%v), want 0", len(spoofSizes), spoofSizes)
	}
}

func BenchmarkVQUICSealShortHeaderShaped(b *testing.B) {
	now := time.Unix(1_760_000_000, 0).UTC()
	mgr, sess, _ := makeVQUICTestSessionWithCiphers(b, now)
	mgr.padSmallPackets = true
	payload := make([]byte, 1200)
	tNano := now.UnixNano()
	b.ReportAllocs()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for b.Loop() {
		tNano += int64(time.Millisecond)
		pad := sess.shaper.NextPadLen(tNano, 1040, 160, vquicPadPlainCeiling, vquicPadSteadyMax, vquicPadPlainCeiling)
		pkt, err := mgr.sealShortHeaderLocked(sess, payload[:1040+pad], false, tNano)
		if err != nil {
			b.Fatal(err)
		}
		pkt.lease.Release()
	}
}
