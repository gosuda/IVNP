package router

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/ntcp2"
	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	dataplanevtls "gosuda.org/ivnp/dataplane/internal/transport/vtls"
	"gosuda.org/ivnp/foundation"
)

func TestEGMSSU2PeerTestMessage5PreservesAndVerifiesSignature(t *testing.T) {
	t.Parallel()
	now := time.Now()
	charlie, _, _ := newSSU2TestLocal(t, "127.0.0.1:31201")
	peers := newTransportTestPeers()
	if err := peers.AdmitRouterInfo(charlie.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	manager, local := newSSU2ConfiguredManager(t, peers)
	localHash := local.Hash()
	bobHash := foundation.Hash{9}
	endpoint := netip.MustParseAddrPort("198.51.100.7:42000")

	manager.mu.Lock()
	manager.bindings = TransportBindings{LocalInfo: local, Clock: transportTestClock{now: now}}
	state := &ssu2PeerTestState{
		nonce:       101,
		alice:       localHash,
		bob:         bobHash,
		charlie:     charlie.Hash(),
		expiresNano: ssu2TimeNano(now.Add(time.Minute)),
		message4:    &dataplanessu2.PeerTestBlock{Message: 4, Nonce: 101, Address: endpoint},
		message7:    &dataplanessu2.PeerTestBlock{Message: 7, Nonce: 101, Address: endpoint},
	}
	manager.peerTests[101] = state
	manager.mu.Unlock()

	msg5 := dataplanessu2.PeerTestBlock{
		Message:   5,
		Nonce:     101,
		Timestamp: uint32(now.Unix()),
		Address:   endpoint,
	}
	phase3 := msg5
	phase3.Message = 3
	input, err := dataplanessu2.PeerTestSignatureInput(nil, bobHash[:], localHash[:], phase3)
	if err != nil {
		t.Fatal(err)
	}
	msg5.Signature = charlie.Sign(input)

	charlieAddr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:31201"))
	if !manager.handleOutOfSessionPeerTest(msg5, charlieAddr) {
		t.Fatal("valid signed message 5 was rejected")
	}
	manager.mu.Lock()
	preserved := state.message5 != nil && len(state.message5.Signature) > 0
	manager.mu.Unlock()
	if !preserved {
		t.Fatal("handleOutOfSessionPeerTest cleared message 5 signature")
	}

	// Forged signature must be dropped BEFORE modifying state.message5 so it cannot
	// poison the slot or prematurely terminate the test as PeerTestFirewalled.
	manager.mu.Lock()
	forgedState := &ssu2PeerTestState{
		nonce:       102,
		alice:       localHash,
		bob:         bobHash,
		charlie:     charlie.Hash(),
		expiresNano: ssu2TimeNano(now.Add(time.Minute)),
		message4:    &dataplanessu2.PeerTestBlock{Message: 4, Nonce: 102, Address: endpoint},
		message7:    &dataplanessu2.PeerTestBlock{Message: 7, Nonce: 102, Address: endpoint},
	}
	manager.peerTests[102] = forgedState
	manager.mu.Unlock()

	forged := msg5
	forged.Nonce = 102
	forged.Signature = bytes.Repeat([]byte{0xAA}, len(msg5.Signature))
	if manager.handleOutOfSessionPeerTest(forged, charlieAddr) {
		t.Fatal("forged message 5 was accepted instead of discarded")
	}
	manager.mu.Lock()
	poisoned := forgedState.message5 != nil
	stillOpen := manager.peerTests[102] == forgedState
	manager.mu.Unlock()
	if poisoned || !stillOpen {
		t.Fatalf("forged message 5 poisoned or terminated test: poisoned=%v stillOpen=%v", poisoned, stillOpen)
	}
	// A genuine signed Message 5 arriving afterwards must still succeed.
	valid102 := msg5
	valid102.Nonce = 102
	validPhase3 := valid102
	validPhase3.Message = 3
	in102, err := dataplanessu2.PeerTestSignatureInput(nil, bobHash[:], localHash[:], validPhase3)
	if err != nil {
		t.Fatal(err)
	}
	valid102.Signature = charlie.Sign(in102)
	if !manager.handleOutOfSessionPeerTest(valid102, charlieAddr) {
		t.Fatal("genuine signed message 5 rejected after prior forged attempt")
	}
}

func TestEGMSSU2PeerTestBobRejectAndSymmetricNATMessage6(t *testing.T) {
	t.Parallel()
	now := time.Now()
	bob, _, _ := newSSU2TestLocal(t, "127.0.0.1:31202")
	alice, _, _ := newSSU2TestLocal(t, "127.0.0.1:31203")
	charlie, _, _ := newSSU2TestLocal(t, "127.0.0.1:31204")

	// 1. Bob rejection (Code < 64, zero Hash) must verify against Bob and yield PeerTestUnknown.
	alicePeers := newTransportTestPeers()
	if err := alicePeers.AdmitRouterInfo(bob.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	aliceMgr, _ := newSSU2ConfiguredManager(t, alicePeers)
	var gotResult atomic.Pointer[PeerTestResult]
	aliceMgr.onPeerTestResult = func(r PeerTestResult) {
		cp := r
		gotResult.Store(&cp)
	}
	aliceHash := alice.Hash()
	bobHash := bob.Hash()
	aliceMgr.mu.Lock()
	aliceMgr.bindings = TransportBindings{LocalInfo: alice, Clock: transportTestClock{now: now}}
	aliceMgr.peerTests[201] = &ssu2PeerTestState{
		nonce: 201, alice: aliceHash, bob: bobHash, expiresNano: ssu2TimeNano(now.Add(time.Minute)),
	}
	aliceMgr.mu.Unlock()

	rejectBlock := dataplanessu2.PeerTestBlock{
		Message:   4,
		Code:      2,
		Nonce:     201,
		Timestamp: uint32(now.Unix()),
		Address:   netip.MustParseAddrPort("127.0.0.1:31203"),
		HasHash:   true,
	}
	sigIn, err := dataplanessu2.PeerTestSignatureInput(nil, bobHash[:], aliceHash[:], rejectBlock)
	if err != nil {
		t.Fatal(err)
	}
	rejectBlock.Signature = bob.Sign(sigIn)
	aliceMgr.handlePeerTestFour(&ssu2TransportSession{peer: bobHash}, rejectBlock)
	if res := gotResult.Load(); res == nil || res.Outcome != PeerTestUnknown {
		t.Fatalf("Bob rejection result = %+v, want PeerTestUnknown", res)
	}

	// 2. Charlie receiving Message 6 from Alice behind Symmetric NAT (same IP, different port)
	// must accept it while rejecting arbitrary different IPs.
	charliePeers := newTransportTestPeers()
	if err := charliePeers.AdmitRouterInfo(alice.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	charlieMgr, _ := newSSU2ConfiguredManager(t, charliePeers)
	charlieState := &ssu2PeerTestState{
		nonce:       202,
		alice:       aliceHash,
		bob:         bobHash,
		charlie:     charlie.Hash(),
		endpoint:    netip.MustParseAddrPort("198.51.100.10:40000"),
		expiresNano: ssu2TimeNano(now.Add(time.Minute)),
	}
	charlieMgr.mu.Lock()
	charlieMgr.bindings = TransportBindings{LocalInfo: charlie, Clock: transportTestClock{now: now}}
	charlieMgr.peerTests[202] = charlieState
	charlieMgr.mu.Unlock()

	msg6 := dataplanessu2.PeerTestBlock{Message: 6, Nonce: 202, Timestamp: uint32(now.Unix())}
	if charlieMgr.handleOutOfSessionPeerTest(msg6, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.99:51234"))) {
		t.Fatal("Charlie accepted Message 6 from a different IP")
	}
	if !charlieMgr.handleOutOfSessionPeerTest(msg6, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.10:51234"))) {
		t.Fatal("Charlie rejected Symmetric NAT Message 6 from Alice's observed IP on a new port")
	}
}

func TestEGMSSU2ForgedHolePunchDoesNotAbortRelayRequest(t *testing.T) {
	t.Parallel()
	now := time.Now()
	manager, local := newSSU2ConfiguredManager(t, newTransportTestPeers())
	manager.mu.Lock()
	manager.bindings = TransportBindings{LocalInfo: local, Clock: transportTestClock{now: now}}
	relay := &ssu2RelayRequest{
		introducer: foundation.Hash{1},
		target:     foundation.Hash{2},
		ready:      make(chan struct{}),
	}
	manager.relayRequests[777] = relay
	manager.mu.Unlock()

	resp := dataplanessu2.RelayResponse{
		Nonce:     777,
		Code:      64,
		Timestamp: uint32(now.Unix()),
		Endpoint:  netip.MustParseAddrPort("198.51.100.20:9000"),
	}
	manager.acceptRelayResponse(resp, relay, false)

	manager.mu.RLock()
	stillPresent := manager.relayRequests[777] == relay && !relay.completed
	manager.mu.RUnlock()
	if !stillPresent {
		t.Fatal("unauthenticated forged HolePunch aborted Alice's in-flight relay request")
	}
}

func TestEGMInboundPendingTrackerPerHostAndLoopbackExemption(t *testing.T) {
	t.Parallel()
	tracker := newInboundPendingTracker(8, defaultMaxInboundPendingPerHost)

	attacker := &net.TCPAddr{IP: net.ParseIP("198.51.100.5"), Port: 40000}
	var releases []func()
	for i := range defaultMaxInboundPendingPerHost {
		rel, ok := tracker.acquire(attacker)
		if !ok {
			t.Fatalf("acquire #%d for attacker failed unexpectedly", i)
		}
		releases = append(releases, rel)
	}
	if _, ok := tracker.acquire(attacker); ok {
		t.Fatal("per-host cap allowed more than defaultMaxInboundPendingPerHost concurrent slots")
	}

	// A distinct remote host must still be admitted into remaining global capacity.
	honest := &net.TCPAddr{IP: net.ParseIP("203.0.113.8"), Port: 40001}
	relHonest, ok := tracker.acquire(honest)
	if !ok {
		t.Fatal("distinct honest host blocked by single-attacker per-host cap")
	}
	relHonest()
	for _, rel := range releases {
		rel()
	}

	// Loopback must be exempt from per-host cap up to global maxAll.
	loopback := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40002}
	var loopReleases []func()
	for i := range 8 {
		rel, ok := tracker.acquire(loopback)
		if !ok {
			t.Fatalf("loopback acquire #%d rejected before maxAll", i)
		}
		loopReleases = append(loopReleases, rel)
	}
	for _, rel := range loopReleases {
		rel()
	}
}

func TestEGMVQUICPathValidationAndPeerTestReflectionBlock(t *testing.T) {
	t.Parallel()
	initialRemote := netip.MustParseAddrPort("198.51.100.10:4433")
	spoofedRemote := netip.MustParseAddrPort("203.0.113.99:9999")
	h := newVQUICRXHarness(initialRemote)
	defer h.close()

	// Build a 1-RTT packet carrying FramePeerTest from an unvalidated remote IP.
	// Also register Alice's session on h.mgr so handlePeerTestRequest would have
	// produced a PeerTestMsgAck if unvalidated FramePeerTest were not suppressed.
	h.mgr.mu.Lock()
	h.mgr.sessionsByPeer[h.sess.peer] = h.sess
	h.mgr.mu.Unlock()
	pn := h.nextPN
	h.nextPN++
	var ptBody [vquicPeerTestRequestLen]byte
	ptBody[0] = 0x42 // non-zero probeCID
	payload := dataplanevquic.AppendPeerTestFrame(nil, dataplanevquic.PeerTestMsgRequest, ptBody[:])
	wire, err := dataplanevquic.BuildShortHeaderPacketTo(nil, h.localCID, pn, 2, h.peerSend.KeyPhase(), payload, h.peerSend)
	if err != nil {
		t.Fatal(err)
	}

	h.mgr.processShortHeaderPacketForSession(h.sess, append([]byte(nil), wire...), spoofedRemote, &h.parsed, h.dispatch)
	chRemote, chToken, hasChallenge := h.drainEgress()

	h.sess.mu.Lock()
	curRemote := h.sess.remote
	prioFrames := len(h.sess.priorityFrames) - h.sess.priorityHead
	h.sess.mu.Unlock()
	if curRemote != initialRemote {
		t.Fatalf("unvalidated 1-RTT packet migrated sess.remote to %v, want %v", curRemote, initialRemote)
	}
	if !hasChallenge || chRemote != spoofedRemote {
		t.Fatalf("expected PATH_CHALLENGE to %v, got hasChallenge=%v remote=%v", spoofedRemote, hasChallenge, chRemote)
	}
	if prioFrames != 0 {
		t.Fatalf("unvalidated FramePeerTest enqueued %d priority frames (expected 0)", prioFrames)
	}

	// Second immediate packet from spoofedRemote must NOT emit an unpaced duplicate PATH_CHALLENGE.
	pkt2 := h.buildPacket(spoofedRemote)
	h.mgr.processShortHeaderPacketForSession(h.sess, append([]byte(nil), pkt2.wire...), spoofedRemote, &h.parsed, h.dispatch)
	if _, _, dupChallenge := h.drainEgress(); dupChallenge {
		t.Fatal("duplicate unpaced PATH_CHALLENGE emitted within pacing window")
	}

	// Simulate reaching the final PATH_CHALLENGE retry: candidate token must stay valid
	// across subsequent maintenance ticks before candidateExpiresNano so a PATH_RESPONSE
	// for the 3rd retry is still accepted, and no 4th retry may be emitted on RX.
	h.sess.mu.Lock()
	h.sess.candidateRecvBytes += 2048 // ensure amplification budget covers retries
	for i := range vquicPathChallengeMaxRetries {
		due := h.sess.candidateNextChallengeNano
		if due == 0 {
			t.Fatalf("retry %d had zero candidateNextChallengeNano", i+1)
		}
		pkts := h.mgr.maintainCandidatePathLocked(h.sess, due, nil)
		for _, p := range pkts {
			if p.lease != nil {
				p.lease.Release()
			}
		}
		if len(pkts) != 1 {
			t.Fatalf("retry %d emitted %d packets, want 1", i+1, len(pkts))
		}
	}
	if h.sess.candidateRetries != vquicPathChallengeMaxRetries || h.sess.candidateNextChallengeNano != 0 {
		t.Fatalf("post-final-retry state: retries=%d next=%d", h.sess.candidateRetries, h.sess.candidateNextChallengeNano)
	}
	// Maintenance tick 1ms later (well before candidateExpiresNano) must NOT clear candidateRemote or send a 4th challenge.
	earlyTick := h.sess.candidateExpiresNano - int64(time.Second)
	extraPkts := h.mgr.maintainCandidatePathLocked(h.sess, earlyTick, nil)
	for _, p := range extraPkts {
		if p.lease != nil {
			p.lease.Release()
		}
	}
	stillCandidate := h.sess.candidateRemote
	h.sess.mu.Unlock()
	if len(extraPkts) != 0 {
		t.Fatalf("post-cap maintenance tick emitted %d extra challenges, want 0", len(extraPkts))
	}
	if stillCandidate != spoofedRemote {
		t.Fatalf("candidateRemote cleared prematurely after final retry: got %v, want %v", stillCandidate, spoofedRemote)
	}
	// An incoming packet after the retry cap must also NOT emit a 4th challenge.
	pkt3 := h.buildPacket(spoofedRemote)
	h.mgr.processShortHeaderPacketForSession(h.sess, append([]byte(nil), pkt3.wire...), spoofedRemote, &h.parsed, h.dispatch)
	if _, _, extraChallenge := h.drainEgress(); extraChallenge {
		t.Fatal("RX packet emitted PATH_CHALLENGE beyond vquicPathChallengeMaxRetries")
	}

	// Wrong PATH_RESPONSE token must NOT complete migration.
	badToken := chToken
	badToken[0] ^= 0xff
	badResp := h.buildPathResponsePacket(spoofedRemote, badToken)
	h.mgr.processShortHeaderPacketForSession(h.sess, append([]byte(nil), badResp.wire...), spoofedRemote, &h.parsed, h.dispatch)
	h.drainEgress()
	h.sess.mu.Lock()
	curRemote = h.sess.remote
	h.sess.mu.Unlock()
	if curRemote != initialRemote {
		t.Fatalf("wrong PATH_RESPONSE migrated sess.remote to %v", curRemote)
	}

	// Valid PATH_RESPONSE token from spoofedRemote completes RFC 9000 path migration.
	goodResp := h.buildPathResponsePacket(spoofedRemote, chToken)
	h.mgr.processShortHeaderPacketForSession(h.sess, append([]byte(nil), goodResp.wire...), spoofedRemote, &h.parsed, h.dispatch)
	h.drainEgress()
	h.sess.mu.Lock()
	curRemote = h.sess.remote
	h.sess.mu.Unlock()
	if curRemote != spoofedRemote {
		t.Fatalf("valid PATH_RESPONSE did not migrate sess.remote: got %v, want %v", curRemote, spoofedRemote)
	}
}

func TestEGMVQUICZeroCIDReservationNoTOCTOU(t *testing.T) {
	t.Parallel()
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	remote := netip.MustParseAddrPort("198.51.100.42:443")

	const goroutines = 16
	var won atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if mgr.reserveZeroCIDRemote(remote) {
				won.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := won.Load(); got != 1 {
		t.Fatalf("concurrent reserveZeroCIDRemote winners = %d, want 1", got)
	}
	mgr.releaseZeroCIDReservation(remote)
	if !mgr.reserveZeroCIDRemote(remote) {
		t.Fatal("reserveZeroCIDRemote failed after release")
	}
	mgr.releaseZeroCIDReservation(remote)
}

func TestEGMVQUICPeerTestSupportsP384SignatureLen(t *testing.T) {
	t.Parallel()
	now := time.Now()
	charlieLocal, err := foundation.GenerateP384LocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer charlieLocal.ReleaseSensitive()
	id, err := charlieLocal.Identity()
	if err != nil {
		t.Fatal(err)
	}
	rawRI := append([]byte(nil), id.Bytes()...)
	rawRI = binary.BigEndian.AppendUint64(rawRI, uint64(now.UnixMilli()))
	rawRI = append(rawRI, 0) // addresses count
	rawRI = append(rawRI, 0) // peer size
	rawRI, err = appendTransportTestMapping(rawRI, []transportTestOption{
		{Key: "netId", Value: "105"},
		{Key: "router.version", Value: "0.9.67"},
	})
	if err != nil {
		t.Fatal(err)
	}
	riSig, err := charlieLocal.Sign(rawRI)
	if err != nil {
		t.Fatal(err)
	}
	rawRI = append(rawRI, riSig...)
	charlieInfo, err := foundation.NetworkDatabaseParseRouterInfo(rawRI)
	if err != nil {
		t.Fatalf("parse P-384 RouterInfo: %v", err)
	}
	peers := newTransportTestPeers()
	if err := peers.AdmitRouterInfo(charlieInfo, uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}

	var gotResult atomic.Pointer[PeerTestResult]
	aliceLocal, _, _ := newSSU2TestLocal(t, "127.0.0.1:41001")
	aliceMgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		Peers:         peers,
		OnPeerTestResult: func(r PeerTestResult) {
			cp := r
			gotResult.Store(&cp)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceMgr.mu.Lock()
	aliceMgr.ctx = context.Background()
	aliceMgr.bindings = TransportBindings{LocalInfo: aliceLocal, Clock: transportTestClock{now: now}}
	aliceMgr.mu.Unlock()

	probeCID := [dataplanevquic.ConnIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8}
	var probeKey [32]byte
	probeKey[0] = 0x77
	bobPeer := foundation.Hash{0xbb}
	target := netip.MustParseAddrPort("198.51.100.50:443")
	charlieRemote := netip.MustParseAddrPort("203.0.113.50:443")

	cipher, err := derivePeerTestProbeCipher(probeKey, probeCID)
	if err != nil {
		t.Fatal(err)
	}
	bobPrefix, _ := vquicNATReporterKey(netip.MustParseAddrPort("192.0.2.1:443"), false)
	probe := &vquicPendingProbe{
		probeCID:       probeCID,
		bobPeer:        bobPeer,
		bobPrefix:      bobPrefix,
		expectedTarget: target,
		expiresAtNano:  aliceMgr.nowNano() + int64(vquicPeerTestProbeTTL),
		cipher:         cipher,
		hasAck:         true,
		accepted:       true,
		charlieHash:    charlieInfo.Hash(),
	}
	aliceMgr.mu.Lock()
	aliceMgr.peerTest.pendingProbes[probeCID] = probe
	aliceMgr.mu.Unlock()

	var transcriptBuf [128]byte
	transcript, ok := buildPeerTestTranscript(transcriptBuf[:0], 105, probeCID, bobPeer, charlieInfo.Hash(), target)
	if !ok {
		t.Fatal("buildPeerTestTranscript failed")
	}
	sig96, err := charlieLocal.Sign(transcript)
	if err != nil || len(sig96) != 96 {
		t.Fatalf("P-384 sign len = %d, err = %v", len(sig96), err)
	}
	var plainBuf [max(vquicPeerTestPlainMinLen+vquicPeerTestPlainSpan, 4+dataplanevquic.PeerTestMaxBodyLen)]byte
	plain := dataplanevquic.AppendPeerTestFrame(plainBuf[:0], dataplanevquic.PeerTestMsgProbe, sig96)
	pktCipher, err := derivePeerTestProbeCipher(probeKey, probeCID)
	if err != nil {
		t.Fatal(err)
	}
	defer pktCipher.Wipe()
	wire, err := dataplanevquic.BuildShortHeaderPacketTo(nil, probeCID, 0, 2, false, plain, pktCipher)
	if err != nil {
		t.Fatal(err)
	}

	aliceMgr.handleInboundPeerTestProbe(probe, wire, charlieRemote)
	res := gotResult.Load()
	if res == nil || res.Outcome != PeerTestOK {
		t.Fatalf("P-384 VQUIC PeerTest result = %+v, want PeerTestOK", res)
	}
}

func TestEGMVQUICCompletedReplyDoesNotStarveInboundPending(t *testing.T) {
	t.Parallel()
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		MaxPending:    4,
	})
	if err != nil {
		t.Fatal(err)
	}
	attacker := netip.MustParseAddrPort("198.51.100.77:50000")
	honest := netip.MustParseAddrPort("203.0.113.88:50001")
	mgr.mu.Lock()
	// Fill completedReply cache to MaxPending (4) from one attacker IP.
	for i := range 4 {
		var scid [dataplanevquic.ConnIDLen]byte
		scid[0] = byte(i + 1)
		mgr.inboundBySCID[scid] = &vquicInboundPending{
			state:          &dataplanevquic.ServerHandshakeState{},
			remote:         attacker,
			completedReply: []byte{0x40},
		}
	}
	activeTotal, completedTotal, hostActive := mgr.inboundPendingCountsLocked(honest.Addr())
	mgr.mu.Unlock()
	if activeTotal != 0 || completedTotal != 4 || hostActive != 0 {
		t.Fatalf("counts = (active=%d, completed=%d, hostActive=%d), want (0, 4, 0)", activeTotal, completedTotal, hostActive)
	}
}

func TestEGMSharedPortMuxSplit0x16HeaderPreservesBytes(t *testing.T) {
	t.Parallel()
	mux := NewSharedPortMux(nil)
	vtlsKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	ep := Endpoint{Network: "tcp", Address: "127.0.0.1:0"}
	vtlsLn, err := mux.ListenStreamRoute(t.Context(), StreamPortRoute{
		Endpoint:      ep,
		ShareGroup:    "split-0x16",
		Protocol:      StreamProtocolVTLS,
		NetworkID:     105,
		StaticPrivate: vtlsKey.Bytes(),
		Fallback:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vtlsLn.Close()

	// Send an SSLv3 record header starting with 0x16 split across two TCP writes
	// (2 bytes first, then remaining 10 bytes) so dispatchTLSOrFallback consumes
	// bytes 2..4 and returns handled=false; classifyAndDispatch must preserve all 12 bytes.
	probe := []byte{0x16, 0x03, 0x00, 0x00, 0x07, 'S', 'S', 'L', 'V', '3', 'O', 'K'}
	go func() {
		c, dialErr := net.Dial("tcp", vtlsLn.Addr().String())
		if dialErr != nil {
			return
		}
		_, _ = c.Write(probe[:2])
		<-time.After(15 * time.Millisecond)
		_, _ = c.Write(probe[2:])
		_ = c.Close()
	}()
	accepted, err := vtlsLn.Accept()
	if err != nil {
		t.Fatalf("fallback did not receive split 0x16 probe: %v", err)
	}
	defer accepted.Close()
	got, err := io.ReadAll(accepted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, probe) {
		t.Fatalf("split 0x16 fallback bytes = %x, want %x", got, probe)
	}
}

func TestEGMVTLSNonTLSProbeSplicesFallbackAndReleasesPending(t *testing.T) {
	t.Parallel()
	staticKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	var onFallbackCalled atomic.Bool
	fallbackReceived := make(chan []byte, 1)
	fallbackDial := func(_ context.Context, _ string) (net.Conn, error) {
		if !onFallbackCalled.Load() {
			t.Error("OnFallback was not invoked before fallback upstream dial")
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 64)
			n, _ := b.Read(buf)
			fallbackReceived <- append([]byte(nil), buf[:n]...)
			_, _ = b.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		}()
		return a, nil
	}

	probe := []byte("GET / HTTP/1.1\r\n\r\n")
	errCh := make(chan error, 1)
	go func() {
		_, _, hsErr := dataplanevtls.ServerHandshake(t.Context(), serverConn, dataplanevtls.ServerConfig{
			StaticPrivate:    staticKey.Bytes(),
			NetworkID:        105,
			LocalRouterInfo:  []byte("test-ri"),
			LocalRouterHash:  foundation.Hash{1},
			FallbackAddr:     "127.0.0.1:80",
			FallbackDial:     fallbackDial,
			OnFallback:       func() { onFallbackCalled.Store(true) },
			VerifyClientAuth: func(_, _, _ []byte) error { return nil },
		})
		errCh <- hsErr
	}()

	if _, err := clientConn.Write(probe); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 64)
	n, err := clientConn.Read(resp)
	if err != nil {
		t.Fatalf("client read fallback response: %v", err)
	}
	if !bytes.HasPrefix(resp[:n], []byte("HTTP/1.1 400")) {
		t.Fatalf("fallback response = %q, want HTTP/1.1 400", string(resp[:n]))
	}
	_ = clientConn.Close()

	gotProbe := <-fallbackReceived
	if !bytes.Equal(gotProbe, probe) {
		t.Fatalf("fallback received %q, want %q", string(gotProbe), string(probe))
	}
	if hsErr := <-errCh; !errors.Is(hsErr, dataplanevtls.ErrFallbackSplice) {
		t.Fatalf("ServerHandshake err = %v, want ErrFallbackSplice", hsErr)
	}
}

func TestEGMSharedPortMuxActiveProbeFallbacks(t *testing.T) {
	t.Parallel()
	// 1. TCP short plain HTTP probe on shared VTLS+NTCP2 port must reach VTLS fallback.
	mux := NewSharedPortMux(nil)
	vtlsKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	ntcpKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	ep := Endpoint{Network: "tcp", Address: "127.0.0.1:0"}
	vtlsLn, err := mux.ListenStreamRoute(t.Context(), StreamPortRoute{
		Endpoint:      ep,
		ShareGroup:    "shared-tcp",
		Protocol:      StreamProtocolVTLS,
		NetworkID:     105,
		StaticPrivate: vtlsKey.Bytes(),
		Fallback:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vtlsLn.Close()
	ntcpLn, err := mux.ListenStreamRoute(t.Context(), StreamPortRoute{
		Endpoint:      ep,
		ShareGroup:    "shared-tcp",
		Protocol:      StreamProtocolNTCP2,
		NetworkID:     2,
		StaticPrivate: ntcpKey.Bytes(),
		RouterHash:    make([]byte, 32),
		StaticIV:      make([]byte, 16),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ntcpLn.Close()

	probe := []byte("GET / HTTP/1.0\r\n")
	if len(probe) >= ntcp2.SessionRequestCiphertextLen {
		t.Fatalf("probe len %d must be shorter than NTCP2 header", len(probe))
	}
	go func() {
		c, dialErr := net.Dial("tcp", vtlsLn.Addr().String())
		if dialErr != nil {
			return
		}
		_, _ = c.Write(probe)
		_ = c.Close()
	}()
	accepted, err := vtlsLn.Accept()
	if err != nil {
		t.Fatalf("VTLS fallback did not receive short plain HTTP probe: %v", err)
	}
	defer accepted.Close()
	got, err := io.ReadAll(accepted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, probe) {
		t.Fatalf("VTLS fallback read %q, want %q", string(got), string(probe))
	}

	// 2. UDP non-v1 QUIC Long Header (RFC 9369 QUIC v2) on shared VQUIC+SSU2 port
	// must route to VQUIC fallback for RFC 9000 Version Negotiation.
	udpEP := Endpoint{Network: "udp", Address: "127.0.0.1:0"}
	vquicSock, err := mux.ListenUDPRoute(t.Context(), UDPPortRoute{
		Endpoint:      udpEP,
		ShareGroup:    "shared-udp",
		Protocol:      UDPProtocolVQUIC,
		NetworkID:     105,
		StaticPrivate: vtlsKey.Bytes(),
		Fallback:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vquicSock.Close()
	ssu2Sock, err := mux.ListenUDPRoute(t.Context(), UDPPortRoute{
		Endpoint:   udpEP,
		ShareGroup: "shared-udp",
		Protocol:   UDPProtocolSSU2,
		NetworkID:  2,
		MatchPacket: func([]byte, netip.AddrPort) bool {
			return false
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ssu2Sock.Close()

	// Build a minimal 28-byte QUIC v2 (0x6b3343cf) Long Header Initial packet.
	v2Pkt := make([]byte, 28)
	v2Pkt[0] = 0xc0
	binary.BigEndian.PutUint32(v2Pkt[1:5], 0x6b3343cf)
	v2Pkt[5] = 8
	v2Pkt[14] = 0
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err := sender.WriteTo(v2Pkt, vquicSock.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = vquicSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _, err := vquicSock.ReadFrom(buf)
	if err != nil {
		t.Fatalf("VQUIC fallback route did not receive QUIC v2 Long Header: %v", err)
	}
	if !bytes.Equal(buf[:n], v2Pkt) {
		t.Fatalf("received QUIC v2 packet mismatch")
	}
}
