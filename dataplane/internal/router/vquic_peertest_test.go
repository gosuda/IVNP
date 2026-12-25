package router

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/internal/simnet"
	"gosuda.org/ivnp/observability"
)

type vquicPeerTestNode struct {
	name    string
	host    *simnet.Host
	local   *veilTestLocal
	mgr     *VQUICManager
	metrics *observability.Registry
	results chan PeerTestResult
	unavail atomic.Int32
}

func startVQUICPeerTestNode(
	t *testing.T,
	host *simnet.Host,
	port uint16,
	advertisedIP string,
	advertisedPort uint16,
	peers *transportTestPeers,
	clock Clock,
	disableHelper bool,
	enableStartup bool,
	admitInPeers bool,
) *vquicPeerTestNode {
	t.Helper()
	sock, err := host.ListenUDP(netip.AddrPortFrom(host.Addr(), port))
	if err != nil {
		t.Fatalf("ListenUDP(%s:%d): %v", host.Addr(), port, err)
	}
	priv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	opts := []transportTestOption{
		{Key: "pk", Value: foundation.EncodeI2PBase64(priv.PublicKey().Bytes())},
		{Key: "sni", Value: "fonts.gstatic.com"},
		{Key: "v", Value: "2"},
	}
	if advertisedIP != "" && advertisedPort != 0 {
		opts = append(opts,
			transportTestOption{Key: "host", Value: advertisedIP},
			transportTestOption{Key: "port", Value: strconv.Itoa(int(advertisedPort))},
		)
	} else {
		opts = append(opts, transportTestOption{Key: "caps", Value: "4"})
	}
	local := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options:   opts,
	}}, clock.Now())
	reg := observability.NewRegistry()
	resCh := make(chan PeerTestResult, 8)
	node := &vquicPeerTestNode{
		name:    host.Addr().String(),
		host:    host,
		local:   local,
		metrics: reg,
		results: resCh,
	}
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:                      peers,
		StaticPrivate:              priv.Bytes(),
		NetworkID:                  105,
		AllowedSNIs:                []string{"fonts.gstatic.com"},
		DisablePeerTestHelper:      disableHelper,
		EnableStartupPeerTest:      enableStartup,
		RequirePublicPeerAddresses: true,
		Metrics:                    reg,
		SignControl: func(msg []byte) ([]byte, error) {
			return ed25519.Sign(local.private, msg), nil
		},
		OnPeerTestResult: func(res PeerTestResult) {
			select {
			case resCh <- res:
			default:
			}
		},
		OnPeerTestUnavailable: func(context.Context) {
			node.unavail.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Start(context.Background(), TransportBindings{
		VQUIC:      sock,
		LocalInfo:  local,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		Clock:      clock,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = mgr.Close()
		_ = mgr.Wait()
	})
	node.mgr = mgr
	if admitInPeers {
		if err := peers.AdmitRouterInfo(local.Snapshot(), uint64(clock.Now().UnixMilli())); err != nil {
			t.Fatal(err)
		}
	}
	return node
}

func TestVQUICPeerTestHappyPathPortForwardAndDeferredAckRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netw := simnet.NewNetwork(simnet.Config{
			Seed:   301,
			Prefix: netip.MustParsePrefix("11.18.0.0/16"),
		})
		defer netw.Close()

		ctx := context.Background()
		clock := WallClock{}
		peers := newTransportTestPeers()

		bob := startVQUICPeerTestNode(t, netw.HostAt("bob", netip.MustParseAddr("198.51.100.1")), 443, "198.51.100.1", 443, peers, clock, false, false, true)
		charlie := startVQUICPeerTestNode(t, netw.HostAt("charlie", netip.MustParseAddr("203.0.113.1")), 443, "203.0.113.1", 443, peers, clock, false, false, true)

		// Bob and Charlie must have an authenticated VQUIC helper session.
		if err := bob.mgr.EnsureSession(ctx, charlie.local.Hash()); err != nil {
			t.Fatalf("bob->charlie EnsureSession: %v", err)
		}

		// 1. Alice behind PortForwardedStatic NAT (wan:443 -> lan:40002; outbound uses ephemeral port).
		fwdCfg := simnet.PortRestrictedNATConfig(
			netip.MustParseAddr("11.18.10.1"),
			netip.MustParsePrefix("192.168.10.0/24"),
		)
		fwdCfg.Mapping = simnet.NATMappingEIMRandom
		fwdCfg.StaticUDPForwards = map[uint16]netip.AddrPort{
			443: netip.MustParseAddrPort("192.168.10.2:40002"),
		}
		fwdGW := netw.AddNAT(fwdCfg)
		aliceFwd := startVQUICPeerTestNode(t, fwdGW.Host("alice-fwd"), 40002, "11.18.10.1", 443, peers, clock, true, true, false)

		if err := aliceFwd.mgr.EnsureSession(ctx, bob.local.Hash()); err != nil {
			t.Fatalf("aliceFwd->bob EnsureSession: %v", err)
		}
		select {
		case res := <-aliceFwd.results:
			if res.Outcome != PeerTestOK {
				t.Fatalf("aliceFwd PeerTest outcome = %v, want PeerTestOK", res.Outcome)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("aliceFwd timed out waiting for startup PeerTestOK")
		}
		if got := aliceFwd.metrics.Snapshot().Transport.VQUICPeerTestOK; got != 1 {
			t.Fatalf("aliceFwd VQUICPeerTestOK = %d, want 1", got)
		}
		aliceFwd.mgr.mu.RLock()
		remProbes := len(aliceFwd.mgr.peerTest.pendingProbes)
		aliceFwd.mgr.mu.RUnlock()
		if remProbes != 0 {
			t.Fatalf("aliceFwd leaked %d pendingProbes after PeerTestOK", remProbes)
		}

		// 2. Direct deferred Charlie-before-Ack ordering test: deliver Charlie's
		// authenticated UDP probe BEFORE Bob's 1-RTT Ack arrives.
		var probeCID [dataplanevquic.ConnIDLen]byte
		_, _ = rand.Read(probeCID[:])
		var probeKey [32]byte
		_, _ = rand.Read(probeKey[:])
		aliceCipher, err := derivePeerTestProbeCipher(probeKey, probeCID)
		if err != nil {
			t.Fatal(err)
		}
		charlieCipher, err := derivePeerTestProbeCipher(probeKey, probeCID)
		if err != nil {
			t.Fatal(err)
		}
		defer charlieCipher.Wipe()

		bobRemote := netip.MustParseAddrPort("198.51.100.1:443")
		bobPrefix, _ := vquicNATReporterKey(bobRemote, true)
		target := netip.MustParseAddrPort("11.18.10.1:443")
		nowNano := aliceFwd.mgr.nowNano()
		probe := &vquicPendingProbe{
			probeCID:       probeCID,
			bobPeer:        bob.local.Hash(),
			bobRemote:      bobRemote,
			bobPrefix:      bobPrefix,
			expectedTarget: target,
			createdAtNano:  nowNano,
			expiresAtNano:  nowNano + int64(vquicPeerTestProbeTTL),
			cipher:         aliceCipher,
		}
		aliceFwd.mgr.mu.Lock()
		aliceFwd.mgr.peerTest.pendingProbes[probeCID] = probe
		aliceFwd.mgr.syncPendingProbeCountLocked()
		aliceFwd.mgr.mu.Unlock()

		transcript, ok := buildPeerTestTranscript(nil, 105, probeCID, bob.local.Hash(), charlie.local.Hash(), target)
		if !ok {
			t.Fatal("buildPeerTestTranscript failed")
		}
		sig := ed25519.Sign(charlie.local.private, transcript)
		plain := dataplanevquic.AppendPeerTestFrame(nil, dataplanevquic.PeerTestMsgProbe, sig)
		plain = append(plain, make([]byte, 24)...)
		probePkt, err := dataplanevquic.BuildShortHeaderPacketTo(nil, probeCID, 0, 2, true, plain, charlieCipher)
		if err != nil {
			t.Fatal(err)
		}

		// Step A: Charlie's direct UDP probe arrives first.
		aliceFwd.mgr.handleInboundPeerTestProbe(probe, probePkt, netip.MustParseAddrPort("203.0.113.1:443"))
		select {
		case res := <-aliceFwd.results:
			t.Fatalf("unexpected premature result before Bob Ack: %+v", res)
		default:
		}

		// Step B: Bob's 1-RTT Ack arrives afterwards -> verifies deferred signature -> PeerTestOK!
		var ack [vquicPeerTestAckAcceptLen]byte
		copy(ack[0:8], probeCID[:])
		ack[8] = 1
		chHash := charlie.local.Hash()
		copy(ack[9:41], chHash[:])
		aliceFwd.mgr.handlePeerTestAck(bob.local.Hash(), ack[:], nil)

		select {
		case res := <-aliceFwd.results:
			if res.Outcome != PeerTestOK {
				t.Fatalf("deferred Ack outcome = %v, want PeerTestOK", res.Outcome)
			}
		default:
			t.Fatal("expected immediate PeerTestOK when Ack completed deferred Charlie probe")
		}

		// 3. In-band Charlie RouterInfo delivery ([P1-3]): a fresh Alice whose NetDB
		// does NOT contain Charlie's RouterInfo still completes PeerTestOK because
		// Bob delivers Charlie's signed RouterInfo alongside Ack.
		alicePeers := newTransportTestPeers()
		if err := alicePeers.AdmitRouterInfo(bob.local.Snapshot(), uint64(clock.Now().UnixMilli())); err != nil {
			t.Fatal(err)
		}
		aliceSparse := startVQUICPeerTestNode(t, netw.HostAt("alice-sparse", netip.MustParseAddr("11.18.11.1")), 443, "11.18.11.1", 443, alicePeers, clock, true, true, false)
		if err := aliceSparse.mgr.EnsureSession(ctx, bob.local.Hash()); err != nil {
			t.Fatalf("aliceSparse->bob EnsureSession: %v", err)
		}
		select {
		case res := <-aliceSparse.results:
			if res.Outcome != PeerTestOK {
				t.Fatalf("aliceSparse PeerTest outcome = %v, want PeerTestOK", res.Outcome)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("aliceSparse timed out waiting for PeerTestOK with Bob-delivered Charlie RI")
		}
		if _, found := alicePeers.RouterInfo(charlie.local.Hash()); !found {
			t.Fatal("Bob did not deliver Charlie's RouterInfo into Alice's NetDB")
		}
	})
}

func TestVQUICPeerTestTwoBobQuorumAndHostileSilentBob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netw := simnet.NewNetwork(simnet.Config{
			Seed:   302,
			Prefix: netip.MustParsePrefix("11.18.0.0/16"),
		})
		defer netw.Close()

		ctx := context.Background()
		clock := WallClock{}
		peers := newTransportTestPeers()

		bob1 := startVQUICPeerTestNode(t, netw.HostAt("bob1", netip.MustParseAddr("198.51.100.1")), 443, "198.51.100.1", 443, peers, clock, false, false, true)
		bob2 := startVQUICPeerTestNode(t, netw.HostAt("bob2", netip.MustParseAddr("203.0.113.1")), 443, "203.0.113.1", 443, peers, clock, false, false, true)
		charlie := startVQUICPeerTestNode(t, netw.HostAt("charlie", netip.MustParseAddr("11.19.50.1")), 443, "11.19.50.1", 443, peers, clock, false, false, true)

		if err := bob1.mgr.EnsureSession(ctx, charlie.local.Hash()); err != nil {
			t.Fatal(err)
		}
		if err := bob2.mgr.EnsureSession(ctx, charlie.local.Hash()); err != nil {
			t.Fatal(err)
		}

		// Alice behind Port-Restricted Cone NAT (unsolicited Charlie probes dropped).
		coneGW := netw.AddNAT(simnet.PortRestrictedNATConfig(
			netip.MustParseAddr("11.18.20.1"),
			netip.MustParsePrefix("192.168.20.0/24"),
		))
		alice := startVQUICPeerTestNode(t, coneGW.Host("alice-cone"), 40002, "", 0, peers, clock, true, false, false)

		// Connect ONLY to Bob1 first. A single failing Bob must NOT declare Firewalled.
		if err := alice.mgr.EnsureSession(ctx, bob1.local.Hash()); err != nil {
			t.Fatal(err)
		}
		if !alice.mgr.TriggerPeerTest() {
			t.Fatal("TriggerPeerTest returned false")
		}
		<-time.After(6 * time.Second)
		select {
		case res := <-alice.results:
			t.Fatalf("single failing Bob prematurely produced verdict: %+v", res)
		default:
		}
		if got := alice.metrics.Snapshot().Transport.VQUICPeerTestFirewalled; got != 0 {
			t.Fatalf("VQUICPeerTestFirewalled after 1 Bob = %d, want 0", got)
		}

		// Connecting Bob2 (distinct /16) completes the 2-Bob quorum after 5s timeout -> PeerTestFirewalled.
		if err := alice.mgr.EnsureSession(ctx, bob2.local.Hash()); err != nil {
			t.Fatal(err)
		}
		select {
		case res := <-alice.results:
			if res.Outcome != PeerTestFirewalled {
				t.Fatalf("2-Bob quorum outcome = %v, want PeerTestFirewalled", res.Outcome)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("timed out waiting for 2-Bob PeerTestFirewalled verdict")
		}
		if got := alice.metrics.Snapshot().Transport.VQUICPeerTestFirewalled; got != 1 {
			t.Fatalf("VQUICPeerTestFirewalled = %d, want 1", got)
		}
	})
}

func TestVQUICPeerTestSecurityAntiSpoofingConcurrencyAndRateLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netw := simnet.NewNetwork(simnet.Config{
			Seed:   303,
			Prefix: netip.MustParsePrefix("11.18.0.0/16"),
		})
		defer netw.Close()

		clock := WallClock{}
		peers := newTransportTestPeers()

		alice := startVQUICPeerTestNode(t, netw.HostAt("alice", netip.MustParseAddr("11.18.30.1")), 443, "11.18.30.1", 443, peers, clock, true, false, true)
		bob := startVQUICPeerTestNode(t, netw.HostAt("bob", netip.MustParseAddr("198.51.100.1")), 443, "198.51.100.1", 443, peers, clock, false, false, true)
		charlie := startVQUICPeerTestNode(t, netw.HostAt("charlie", netip.MustParseAddr("203.0.113.1")), 443, "203.0.113.1", 443, peers, clock, false, false, true)

		// Helper to register one pending probe with Ack already recorded.
		installProbe := func(cid [8]byte, key [32]byte, charlieHash foundation.Hash) (*vquicPendingProbe, *dataplanevquic.PacketCipher) {
			t.Helper()
			cAlice, err := derivePeerTestProbeCipher(key, cid)
			if err != nil {
				t.Fatal(err)
			}
			cSender, err := derivePeerTestProbeCipher(key, cid)
			if err != nil {
				t.Fatal(err)
			}
			bobRemote := netip.MustParseAddrPort("198.51.100.1:443")
			bobPrefix, _ := vquicNATReporterKey(bobRemote, true)
			nowNano := alice.mgr.nowNano()
			p := &vquicPendingProbe{
				probeCID:       cid,
				bobPeer:        bob.local.Hash(),
				bobRemote:      bobRemote,
				bobPrefix:      bobPrefix,
				expectedTarget: netip.MustParseAddrPort("11.18.30.1:443"),
				createdAtNano:  nowNano,
				expiresAtNano:  nowNano + int64(vquicPeerTestProbeTTL),
				cipher:         cAlice,
				charlieHash:    charlieHash,
				hasAck:         true,
				accepted:       true,
			}
			alice.mgr.mu.Lock()
			alice.mgr.peerTest.pendingProbes[cid] = p
			alice.mgr.syncPendingProbeCountLocked()
			alice.mgr.mu.Unlock()
			return p, cSender
		}

		// 1. Forged signature (signed by Bob instead of Charlie) must be rejected.
		var cid1 [8]byte
		var key1 [32]byte
		_, _ = rand.Read(cid1[:])
		_, _ = rand.Read(key1[:])
		p1, c1 := installProbe(cid1, key1, charlie.local.Hash())
		defer c1.Wipe()
		tr1, _ := buildPeerTestTranscript(nil, 105, cid1, bob.local.Hash(), charlie.local.Hash(), p1.expectedTarget)
		forgedSig := ed25519.Sign(bob.local.private, tr1)
		plain1 := append(dataplanevquic.AppendPeerTestFrame(nil, dataplanevquic.PeerTestMsgProbe, forgedSig), make([]byte, 24)...)
		pkt1, err := dataplanevquic.BuildShortHeaderPacketTo(nil, cid1, 0, 2, false, plain1, c1)
		if err != nil {
			t.Fatal(err)
		}
		alice.mgr.handleInboundPeerTestProbe(p1, pkt1, netip.MustParseAddrPort("203.0.113.1:443"))
		if got := alice.metrics.Snapshot().Transport.VQUICPeerTestRejected; got == 0 {
			t.Fatal("forged Charlie signature was not rejected")
		}
		select {
		case res := <-alice.results:
			t.Fatalf("forged signature produced result: %+v", res)
		default:
		}

		// 2. Same-/16 Charlie as Bob (198.51.200.9 shares 198.51.0.0/16 with Bob 198.51.100.1) must be rejected.
		validSig1 := ed25519.Sign(charlie.local.private, tr1)
		plainSame16 := append(dataplanevquic.AppendPeerTestFrame(nil, dataplanevquic.PeerTestMsgProbe, validSig1), make([]byte, 24)...)
		pktSame16, err := dataplanevquic.BuildShortHeaderPacketTo(nil, cid1, 0, 2, true, plainSame16, c1)
		if err != nil {
			t.Fatal(err)
		}
		rejBefore := alice.metrics.Snapshot().Transport.VQUICPeerTestRejected
		alice.mgr.handleInboundPeerTestProbe(p1, pktSame16, netip.MustParseAddrPort("198.51.200.9:443"))
		if alice.metrics.Snapshot().Transport.VQUICPeerTestRejected <= rejBefore {
			t.Fatal("same-/16 Charlie source IP was not rejected")
		}

		// 2b. Probe arriving from the exact (IP, port) of an already-open VQUIC session
		// to Charlie must be rejected (Port-Restricted Cone NAT already permits that tuple).
		if err := alice.mgr.EnsureSession(context.Background(), charlie.local.Hash()); err != nil {
			t.Fatalf("alice->charlie EnsureSession: %v", err)
		}
		p1.hasDistinctPublishedPort = true
		pktSameSess, err := dataplanevquic.BuildShortHeaderPacketTo(nil, cid1, 0, 2, false, plainSame16, c1)
		if err != nil {
			t.Fatal(err)
		}
		rejBeforeSess := alice.metrics.Snapshot().Transport.VQUICPeerTestRejected
		alice.mgr.handleInboundPeerTestProbe(p1, pktSameSess, netip.MustParseAddrPort("203.0.113.1:443"))
		if alice.metrics.Snapshot().Transport.VQUICPeerTestRejected <= rejBeforeSess {
			t.Fatal("probe matching active Charlie session (IP, port) was not rejected")
		}

		// 3. Concurrent multi-worker attack + valid probe delivery from a distinct
		// ephemeral source port on Charlie's IP (-race).
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				bogus := make([]byte, 120)
				bogus[0] = 0x41
				copy(bogus[1:9], cid1[:])
				bogus[20] = byte(idx + 1)
				alice.mgr.handleInboundPeerTestProbe(p1, bogus, netip.MustParseAddrPort("203.0.113.99:12345"))
			}(i)
		}
		pktGood, err := dataplanevquic.BuildShortHeaderPacketTo(nil, cid1, 0, 2, false, plainSame16, c1)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			alice.mgr.handleInboundPeerTestProbe(p1, pktGood, netip.MustParseAddrPort("203.0.113.1:54321"))
		}()
		wg.Wait()

		select {
		case res := <-alice.results:
			if res.Outcome != PeerTestOK {
				t.Fatalf("concurrent valid probe outcome = %v, want PeerTestOK", res.Outcome)
			}
		default:
			t.Fatal("valid probe did not complete under concurrent invalid traffic")
		}
		if alice.mgr.HasActiveFallbackFlow(netip.MustParseAddrPort("203.0.113.99:12345")) {
			t.Fatal("pending probe traffic leaked into fallback proxy")
		}

		// 4. Rate limit windows, narrowest-before-broadest non-mutation, and dedup ring invariants.
		var dedup vquicPeerTestDedupRing
		now := int64(time.Second)
		kA := vquicPeerTestDedupKey{peer: bob.local.Hash(), probeCID: cid1}
		if dedup.seenOrRecord(kA, now) {
			t.Fatal("first dedup lookup unexpectedly reported duplicate")
		}
		if !dedup.seenOrRecord(kA, now+int64(5*time.Second)) {
			t.Fatal("PTO retransmit within 15s was not deduplicated")
		}
		if dedup.seenOrRecord(kA, now+int64(16*time.Second)) {
			t.Fatal("expired dedup entry was not evicted after 15s")
		}

		perAlice := make(map[foundation.Hash]*vquicPeerTestRateWindow)
		global := newVQUICPeerTestRateWindow(vquicPeerTestBobGlobalLimit)
		for range vquicPeerTestBobPerAliceLimit {
			if !canAllowKeyedRate(perAlice, alice.local.Hash(), now) || !global.canAllow(now) {
				t.Fatal("rate limit rejected request below per-Alice cap")
			}
			recordKeyedRate(perAlice, alice.local.Hash(), vquicPeerTestBobPerAliceLimit, now)
			global.record(now)
		}
		// Flood from same Alice must be rejected by perAlice WITHOUT consuming global quota.
		for range vquicPeerTestBobGlobalLimit {
			if canAllowKeyedRate(perAlice, alice.local.Hash(), now+int64(time.Second)) {
				t.Fatal("rate limit allowed request exceeding per-Alice cap")
			}
		}
		if !global.canAllow(now + int64(time.Second)) {
			t.Fatal("single-peer flood exhausted global rate window")
		}
		if !canAllowKeyedRate(perAlice, alice.local.Hash(), now+int64(61*time.Second)) {
			t.Fatal("rate limit did not replenish after 60s window")
		}

		// 4b. Singleton FramePeerTest packing ([P1-1]): two queued FramePeerTest frames
		// on the same session must never coalesce into a single 1-RTT packet.
		sess := alice.mgr.session(charlie.local.Hash())
		if sess == nil {
			t.Fatal("expected active alice->charlie session")
		}
		var bodyA [vquicPeerTestAckRejectLen]byte
		var bodyB [vquicPeerTestAckRejectLen]byte
		bodyA[0], bodyB[0] = 0xaa, 0xbb
		frameA := dataplanevquic.AppendPeerTestFrame(nil, dataplanevquic.PeerTestMsgAck, bodyA[:])
		frameB := dataplanevquic.AppendPeerTestFrame(nil, dataplanevquic.PeerTestMsgAck, bodyB[:])
		leaseA, _ := pool.AcquireLease(len(frameA))
		bufA, _ := leaseA.Bytes(len(frameA))
		copy(bufA, frameA)
		leaseB, _ := pool.AcquireLease(len(frameB))
		bufB, _ := leaseB.Bytes(len(frameB))
		copy(bufB, frameB)
		frames := []vquicPendingFrame{
			{lease: leaseA, n: len(frameA), singleton: true},
			{lease: leaseB, n: len(frameB), singleton: true},
		}
		head, total, packed, hasSingleton := 0, len(frameA)+len(frameB), 0, false
		pkt1Plain := packVQUICFrameQueue(nil, frames, &head, &total, &packed, &hasSingleton, vquicTargetPayload)
		if packed != 1 || head != 1 {
			t.Fatalf("first singleton pack packed=%d head=%d, want (1, 1)", packed, head)
		}
		var pf dataplanevquic.ParsedFrames
		if err := dataplanevquic.ParseFramesInto(pkt1Plain, &pf, false); err != nil {
			t.Fatalf("ParseFramesInto first singleton packet: %v", err)
		}
		packed, hasSingleton = 0, false
		pkt2Plain := packVQUICFrameQueue(nil, frames, &head, &total, &packed, &hasSingleton, vquicTargetPayload)
		if packed != 1 || head != 2 {
			t.Fatalf("second singleton pack packed=%d head=%d, want (1, 2)", packed, head)
		}
		if err := dataplanevquic.ParseFramesInto(pkt2Plain, &pf, false); err != nil {
			t.Fatalf("ParseFramesInto second singleton packet: %v", err)
		}

		// 5. Close() with an active pending probe wipes its cipher and clears pendingProbes.
		var cidClose [8]byte
		var keyClose [32]byte
		_, _ = rand.Read(cidClose[:])
		_, _ = rand.Read(keyClose[:])
		pClose, cCloseSender := installProbe(cidClose, keyClose, charlie.local.Hash())
		defer cCloseSender.Wipe()
		_ = alice.mgr.Close()
		_ = alice.mgr.Wait()
		pClose.mu.Lock()
		wiped := pClose.consumed && pClose.cipher == nil
		pClose.mu.Unlock()
		if !wiped {
			t.Fatal("Close() did not consume and wipe pending probe cipher")
		}
	})
}

func TestVQUICPeerTestMixedRolloutFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netw := simnet.NewNetwork(simnet.Config{
			Seed:   304,
			Prefix: netip.MustParsePrefix("11.18.0.0/16"),
		})
		defer netw.Close()

		ctx := context.Background()
		clock := WallClock{}
		peers := newTransportTestPeers()

		// Two legacy v0.12 relays with DisablePeerTestHelper=true.
		legacy1 := startVQUICPeerTestNode(t, netw.HostAt("legacy1", netip.MustParseAddr("198.51.100.1")), 443, "198.51.100.1", 443, peers, clock, true, false, true)
		legacy2 := startVQUICPeerTestNode(t, netw.HostAt("legacy2", netip.MustParseAddr("203.0.113.1")), 443, "203.0.113.1", 443, peers, clock, true, false, true)

		// v0.13 Alice with EnableStartupPeerTest=true and a published VQUIC address.
		alice := startVQUICPeerTestNode(t, netw.HostAt("alice", netip.MustParseAddr("11.18.40.1")), 443, "11.18.40.1", 443, peers, clock, true, true, false)

		if err := alice.mgr.EnsureSession(ctx, legacy1.local.Hash()); err != nil {
			t.Fatal(err)
		}
		if err := alice.mgr.EnsureSession(ctx, legacy2.local.Hash()); err != nil {
			t.Fatal(err)
		}

		// Must NOT fire before 30s.
		<-time.After(25 * time.Second)
		if got := alice.unavail.Load(); got != 0 {
			t.Fatalf("OnPeerTestUnavailable fired early at 25s: %d", got)
		}

		// Must fire once after 30s elapsed.
		<-time.After(6 * time.Second)
		if got := alice.unavail.Load(); got != 1 {
			t.Fatalf("OnPeerTestUnavailable count at 31s = %d, want 1", got)
		}

		// Early v0.13 rollout ([P1-2]): 1 lone v0.13 helper (with no distinct-/16
		// Charlie, so it replies accepted=0) + 1 legacy v0.12 relay must ALSO fire
		// OnPeerTestUnavailable at 30s instead of stalling permanently at Unknown.
		loneHelper := startVQUICPeerTestNode(t, netw.HostAt("lone-v013", netip.MustParseAddr("11.19.60.1")), 443, "11.19.60.1", 443, peers, clock, false, false, true)
		aliceEarly := startVQUICPeerTestNode(t, netw.HostAt("alice-early", netip.MustParseAddr("11.18.41.1")), 443, "11.18.41.1", 443, peers, clock, true, true, false)
		if err := aliceEarly.mgr.EnsureSession(ctx, loneHelper.local.Hash()); err != nil {
			t.Fatal(err)
		}
		if err := aliceEarly.mgr.EnsureSession(ctx, legacy1.local.Hash()); err != nil {
			t.Fatal(err)
		}
		<-time.After(32 * time.Second)
		if got := aliceEarly.unavail.Load(); got != 1 {
			t.Fatalf("early v0.13 rollout OnPeerTestUnavailable = %d, want 1", got)
		}
		if next := aliceEarly.mgr.nextProbeWorkNano.Load(); next != 0 {
			t.Fatalf("nextProbeWorkNano still armed after rollout fallback: %d", next)
		}
	})
}
