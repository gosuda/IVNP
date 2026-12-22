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

	// Forged signature must fail verification rather than silently yielding PeerTestOK.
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
	if !manager.handleOutOfSessionPeerTest(forged, charlieAddr) {
		t.Fatal("forged message 5 did not reach peerTestResultLocked")
	}
	manager.mu.Lock()
	res, done := manager.peerTestResultLocked(forgedState, false)
	manager.mu.Unlock()
	if !done || res.Outcome != PeerTestFirewalled || res.Diagnostic != "invalid message 5 signature" {
		t.Fatalf("forged message 5 result = (%+v, done=%v), want FIREWALLED/invalid signature", res, done)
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
	pn := h.nextPN
	h.nextPN++
	var ptBody [vquicPeerTestRequestLen]byte
	payload := dataplanevquic.AppendPeerTestFrame(nil, dataplanevquic.PeerTestMsgRequest, ptBody[:])
	wire, err := dataplanevquic.BuildShortHeaderPacketTo(nil, h.localCID, pn, 2, h.peerSend.KeyPhase(), payload, h.peerSend)
	if err != nil {
		t.Fatal(err)
	}

	h.mgr.processShortHeaderPacketForSession(h.sess, append([]byte(nil), wire...), spoofedRemote, &h.parsed, h.dispatch)
	chRemote, chToken, hasChallenge := h.drainEgress()

	h.sess.mu.Lock()
	curRemote := h.sess.remote
	h.sess.mu.Unlock()
	if curRemote != initialRemote {
		t.Fatalf("unvalidated 1-RTT packet migrated sess.remote to %v, want %v", curRemote, initialRemote)
	}
	if !hasChallenge || chRemote != spoofedRemote {
		t.Fatalf("expected PATH_CHALLENGE to %v, got hasChallenge=%v remote=%v", spoofedRemote, hasChallenge, chRemote)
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
	sig96 := bytes.Repeat([]byte{0x5A}, 96)
	frame := dataplanevquic.AppendPeerTestFrame(nil, dataplanevquic.PeerTestMsgProbe, sig96)
	var parsed dataplanevquic.ParsedFrames
	if err := dataplanevquic.ParseFramesInto(frame, &parsed, true); err != nil {
		t.Fatalf("ParseFramesInto(96B P-384 PeerTest probe): %v", err)
	}
	if !parsed.HasPeerTest || parsed.PeerTestSubType != dataplanevquic.PeerTestMsgProbe || !bytes.Equal(parsed.PeerTestBody, sig96) {
		t.Fatalf("parsed PeerTest body len = %d, want 96", len(parsed.PeerTestBody))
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
