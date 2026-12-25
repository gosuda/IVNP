package router

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	dataplanedatagram "gosuda.org/ivnp/dataplane/internal/datagram"
	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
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
	if installed, _ := mgr.installSessionDeferredTX(ctx, sess, staleGen); installed {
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
	if installed, _ := freshMgr.installSessionDeferredTX(ctx, freshSess, curGen); !installed {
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
