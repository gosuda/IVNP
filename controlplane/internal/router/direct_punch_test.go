package router

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	controlplanetunnel "gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/simnet"
)

func TestDirectPunchWireMarshalParse(t *testing.T) {
	t.Parallel()

	sampleRI := bytes.Repeat([]byte{0x42}, 512)
	cases := []struct {
		name string
		msg  directPunchWireMessage
	}{
		{
			name: "ipv4_offer_no_ri",
			msg: directPunchWireMessage{
				msgType: directPunchMsgOffer,
				flags:   0,
				extAddr: netip.MustParseAddrPort("198.51.100.7:51820"),
			},
		},
		{
			name: "ipv4_offer_reachable_with_ri",
			msg: directPunchWireMessage{
				msgType:    directPunchMsgOffer,
				flags:      directPunchFlagSenderReachable,
				extAddr:    netip.MustParseAddrPort("203.0.113.10:443"),
				routerInfo: sampleRI,
			},
		},
		{
			name: "ipv6_accept_with_ri",
			msg: directPunchWireMessage{
				msgType:    directPunchMsgAccept,
				flags:      0,
				extAddr:    netip.MustParseAddrPort("[2001:db8:1::1]:443"),
				routerInfo: sampleRI,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wire, ok := marshalDirectPunchMessage(tc.msg)
			if !ok {
				t.Fatalf("marshalDirectPunchMessage(%+v) failed", tc.msg)
			}
			got, ok := parseDirectPunchMessage(wire)
			if !ok {
				t.Fatalf("parseDirectPunchMessage(%x) failed", wire)
			}
			if got.msgType != tc.msg.msgType || got.flags != tc.msg.flags || got.extAddr != tc.msg.extAddr {
				t.Fatalf("parsed header mismatch: got %+v, want %+v", got, tc.msg)
			}
			if !bytes.Equal(got.routerInfo, tc.msg.routerInfo) {
				t.Fatalf("routerInfo mismatch: len=%d, want %d", len(got.routerInfo), len(tc.msg.routerInfo))
			}

			// Trailing garbage byte must be rejected.
			if _, ok := parseDirectPunchMessage(append(wire, 0x00)); ok {
				t.Fatal("accepted message with trailing garbage byte")
			}
		})
	}

	base, ok := marshalDirectPunchMessage(directPunchWireMessage{
		msgType: directPunchMsgOffer,
		extAddr: netip.MustParseAddrPort("198.51.100.7:51820"),
	})
	if !ok {
		t.Fatal("base marshal failed")
	}

	bad := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"short", base[:len(base)-1]},
		{"bad_version", append([]byte{2}, base[1:]...)},
		{"bad_type", func() []byte { b := bytes.Clone(base); b[1] = 3; return b }()},
		{"bad_family", func() []byte { b := bytes.Clone(base); b[3] = 5; return b }()},
		{"zero_port", func() []byte { b := bytes.Clone(base); b[8] = 0; b[9] = 0; return b }()},
		{"oversized_ri", func() []byte {
			b := make([]byte, 12+directPunchMaxRouterInfoLen+1)
			copy(b[:10], base[:10])
			b[10] = byte((directPunchMaxRouterInfoLen + 1) >> 8)
			b[11] = byte((directPunchMaxRouterInfoLen + 1) & 0xff)
			return b
		}()},
		{"ipv4_mapped_ipv6", func() []byte {
			b := make([]byte, 4+16+4)
			b[0] = directPunchWireVersion
			b[1] = directPunchMsgOffer
			b[3] = 6
			copy(b[4+10:4+16], []byte{0xff, 0xff, 198, 51, 100, 7})
			b[20], b[21] = 0x01, 0xbb
			return b
		}()},
	}
	for _, tc := range bad {
		if _, ok := parseDirectPunchMessage(tc.raw); ok {
			t.Errorf("parseDirectPunchMessage(%s) succeeded, want reject", tc.name)
		}
	}
}

func encodeI2CPStoredGzipData(protocol uint8, payload []byte) []byte {
	// Stored-block I2CP gzip framing: 10B header + 5B stored deflate + payload + 8B crc/size.
	gzipBuf := make([]byte, 10+5+len(payload)+8)
	gzipBuf[0] = 0x1f
	gzipBuf[1] = 0x8b
	gzipBuf[2] = 8
	gzipBuf[9] = protocol
	gzipBuf[10] = 0x01
	binary.LittleEndian.PutUint16(gzipBuf[11:13], uint16(len(payload)))
	binary.LittleEndian.PutUint16(gzipBuf[13:15], ^uint16(len(payload)))
	copy(gzipBuf[15:15+len(payload)], payload)
	binary.LittleEndian.PutUint32(gzipBuf[15+len(payload):19+len(payload)], crc32.ChecksumIEEE(payload))
	binary.LittleEndian.PutUint32(gzipBuf[19+len(payload):23+len(payload)], uint32(len(payload)))

	i2npData := make([]byte, 4+len(gzipBuf))
	binary.BigEndian.PutUint32(i2npData[:4], uint32(len(gzipBuf)))
	copy(i2npData[4:], gzipBuf)
	return i2npData
}

func TestDirectPunchProtocol240IsolationAndUnboundReject(t *testing.T) {
	t.Parallel()

	localDest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer localDest.ReleaseSensitive()

	destMgr := dataplane.RouterNewDestinationManager()
	defer destMgr.Close()

	session, err := destMgr.Create(dataplane.RouterDestinationSessionConfig{
		Streaming: dataplane.StreamingTunnelTunnelNetworkConfig{
			Destination: localDest,
			Sender:      noopTunnelSender{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// External / SAM callers must be blocked from subscribing to or sending protocol 240.
	if _, err := session.SubscribeBounded(destination.DestinationRoute{
		Protocol: dataplane.StreamingTunnelProtocolDirectControl,
	}, 8, 0, nil); !errors.Is(err, dataplane.RouterErrDestinationRoute) {
		t.Fatalf("SubscribeBounded(240) err = %v, want RouterErrDestinationRoute", err)
	}
	if err := session.SendMessage(t.Context(), dataplane.StreamingTunnelDelivery{
		From:     localDest.Hash(),
		To:       foundation.Hash{9},
		Protocol: dataplane.StreamingTunnelProtocolDirectControl,
		Payload:  []byte("forged"),
	}); !errors.Is(err, dataplane.RouterErrDestinationRoute) {
		t.Fatalf("SendMessage(240) err = %v, want RouterErrDestinationRoute", err)
	}

	// Internal control-plane seam succeeds for PathDirectFirst registration.
	sub, err := session.SubscribeDirectControl(8)
	if err != nil {
		t.Fatalf("SubscribeDirectControl(8) err = %v", err)
	}
	defer sub.Close()

	// Unbound / ElGamal deliveries with from == Hash{} must be rejected at
	// GarlicReceiver.HandleDestinationData before entering any subscription.
	service := dataplane.RouterNewService(dataplane.RouterSinks{})
	ratchet, err := dataplane.GarlicNewRatchetManager(localDest, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ratchet.ReleaseSensitive()
	receiver, err := dataplane.RouterNewGarlicReceiver(dataplane.RouterGarlicReceiverConfig{
		Service:   service,
		ReplyKeys: dataplane.GarlicNewReplyKeyRegistry(16),
		Destinations: map[foundation.Hash]dataplane.RouterGarlicDestination{
			localDest.Hash(): {Ratchet: ratchet},
		},
		Now: func() uint64 { return 1_000_000 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.ReleaseSensitive()

	wire, ok := marshalDirectPunchMessage(directPunchWireMessage{
		msgType: directPunchMsgOffer,
		extAddr: netip.MustParseAddrPort("198.51.100.1:443"),
	})
	if !ok {
		t.Fatal("marshal failed")
	}
	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 1, Expiration: 2_000_000},
		Payload: encodeI2CPStoredGzipData(dataplane.StreamingTunnelProtocolDirectControl, wire),
	}
	err = receiver.HandleDestinationData(foundation.Hash{}, localDest.Hash(), msg, destMgr)
	if !errors.Is(err, dataplane.RouterErrGarlicDestination) {
		t.Fatalf("HandleDestinationData(from=0, proto=240) err = %v, want RouterErrGarlicDestination", err)
	}
}

type noopTunnelSender struct{}

func (noopTunnelSender) SendTunnel(context.Context, dataplane.StreamingTunnelDelivery) error {
	return nil
}

func makeSignedVeilRouterInfo(t *testing.T, networkID uint8, vquicHost string, vquicPort uint16) (*LocalRouterInfo, foundation.NetworkDatabaseRouterInfo, []byte) {
	t.Helper()
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}

	vquicPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	opts := []MappingOption{
		{Key: "pk", Value: foundation.EncodeI2PBase64(vquicPriv.PublicKey().Bytes())},
		{Key: "pq", Value: "1"},
		{Key: "v", Value: "2"},
	}
	if vquicHost != "" && vquicPort != 0 {
		opts = append(opts,
			MappingOption{Key: "host", Value: vquicHost},
			MappingOption{Key: "port", Value: strconv.Itoa(int(vquicPort))},
		)
	} else {
		opts = append(opts, MappingOption{Key: "caps", Value: "4"})
	}
	localInfo, err := NewLocalRouterInfo(LocalRouterInfoConfig{
		Local:     local,
		NetworkID: uint32(networkID),
		Clock:     dataplane.RouterWallClock{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(localInfo.ReleaseSensitive)
	if vquicHost != "" && vquicPort != 0 {
		localInfo.SetReachability(ReachabilityReachable)
	} else {
		localInfo.SetReachability(ReachabilityFirewalled)
	}
	if err := localInfo.ReplaceAddresses([]PublishedAddress{{Transport: "VQUIC", Cost: 5, Options: opts}}); err != nil {
		t.Fatal(err)
	}
	if err := localInfo.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	return localInfo, localInfo.Snapshot(), vquicPriv.Bytes()
}

func TestDirectPunchSSRFFloorAndForgedRouterInfoRejected(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		netSim := simnet.NewNetwork(simnet.Config{Seed: 42})
		defer netSim.Close()
		host := netSim.HostAt("node", netip.MustParseAddr("11.1.0.1"))

		localInfo, _, vquicPriv := makeSignedVeilRouterInfo(t, 105, "", 0)
		_, otherRI, _ := makeSignedVeilRouterInfo(t, 105, "11.2.0.1", 443)
		_, wrongNetRI, _ := makeSignedVeilRouterInfo(t, 2, "11.3.0.1", 443)

		for _, requirePublic := range []bool{true, false} {
			vquicMgr, err := dataplane.RouterNewVQUICManager(dataplane.RouterVQUICManagerConfig{
				StaticPrivate:              vquicPriv,
				NetworkID:                  105,
				AllowPublicNetwork:         true,
				RequirePublicPeerAddresses: requirePublic,
			})
			if err != nil {
				t.Fatal(err)
			}
			sock, sockErr := host.ListenUDP(netip.MustParseAddrPort("11.1.0.1:0"))
			if sockErr != nil {
				t.Fatal(sockErr)
			}
			if err := vquicMgr.Start(t.Context(), dataplane.RouterTransportBindings{
				VQUIC:      sock,
				LocalInfo:  localInfo,
				HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
				Clock:      dataplane.RouterWallClock{},
			}); err != nil {
				t.Fatal(err)
			}

			// Unconditional SSRF floor must block metadata/loopback/unspecified/multicast/link-local
			// regardless of RequirePublicPeerAddresses.
			unconditionalBlocked := []string{
				"169.254.169.254:443",
				"127.0.0.1:443",
				"0.0.0.0:443",
				"224.0.0.1:443",
				"[fe80::1]:443",
				"255.255.255.255:443",
			}
			for _, target := range unconditionalBlocked {
				ap := netip.MustParseAddrPort(target)
				if err := vquicMgr.SendPinhole(ap); !errors.Is(err, dataplane.RouterErrVQUICPeer) {
					t.Errorf("requirePublic=%v SendPinhole(%s) = %v, want RouterErrVQUICPeer", requirePublic, target, err)
				}
			}
			if requirePublic {
				for _, target := range []string{"100.64.1.1:443", "192.168.1.2:443", "10.0.0.1:443"} {
					ap := netip.MustParseAddrPort(target)
					if err := vquicMgr.SendPinhole(ap); !errors.Is(err, dataplane.RouterErrVQUICPeer) {
						t.Errorf("requirePublic=true SendPinhole(%s) = %v, want RouterErrVQUICPeer", target, err)
					}
				}
			}

			coord := NewDirectPunchCoordinator(DirectPunchCoordinatorConfig{
				LocalRouter: localInfo.Hash(),
				NetworkID:   105,
				LocalInfo:   localInfo,
				VQUIC:       vquicMgr,
			})
			// Forged RouterInfo hash mismatch and wrong netId must be rejected.
			expectedGateway := foundation.Hash{9, 9, 9}
			if _, ok := coord.verifyPeerRouterInfo(otherRI.Bytes(), expectedGateway); ok {
				t.Fatal("accepted RouterInfo with mismatched gateway hash")
			}
			if _, ok := coord.verifyPeerRouterInfo(wrongNetRI.Bytes(), wrongNetRI.Hash()); ok {
				t.Fatal("accepted RouterInfo with mismatched netId")
			}
			if _, ok := coord.verifyPeerRouterInfo(otherRI.Bytes(), otherRI.Hash()); !ok {
				t.Fatal("rejected valid matching RouterInfo")
			}

			// Verify published VQUIC address parsing enforces Veil v2 and a 32-byte pk.
			firstAddr := func(ri foundation.NetworkDatabaseRouterInfo) foundation.Mapping {
				it := ri.Addresses()
				addr, ok, err := it.Next()
				if err != nil || !ok {
					t.Fatalf("missing address in RouterInfo: ok=%v err=%v", ok, err)
				}
				return addr.Options
			}
			if gotAP, ok := parsePublishedVQUICAddrPort(firstAddr(otherRI)); !ok || gotAP != netip.MustParseAddrPort("11.2.0.1:443") {
				t.Fatalf("parsePublishedVQUICAddrPort(v=2) = (%v, %v), want (11.2.0.1:443, true)", gotAP, ok)
			}
			legacyLocal, err := foundation.GenerateLocalAddress()
			if err != nil {
				t.Fatal(err)
			}
			legacyInfo, err := NewLocalRouterInfo(LocalRouterInfoConfig{
				Local:     legacyLocal,
				NetworkID: 105,
				Clock:     dataplane.RouterWallClock{},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(legacyInfo.ReleaseSensitive)
			legacyInfo.SetReachability(ReachabilityReachable)
			if err := legacyInfo.ReplaceAddresses([]PublishedAddress{{
				Transport: "VQUIC",
				Cost:      5,
				Options: []MappingOption{
					{Key: "host", Value: "11.2.0.2"},
					{Key: "port", Value: "443"},
					{Key: "pk", Value: foundation.EncodeI2PBase64(make([]byte, 32))},
					{Key: "v", Value: "1"},
				},
			}}); err != nil {
				t.Fatal(err)
			}
			if err := legacyInfo.Publish(t.Context()); err != nil {
				t.Fatal(err)
			}
			if ap, ok := parsePublishedVQUICAddrPort(firstAddr(legacyInfo.Snapshot())); ok {
				t.Fatalf("parsePublishedVQUICAddrPort accepted legacy v=1 address: %v", ap)
			}
			if err := legacyInfo.ReplaceAddresses([]PublishedAddress{{
				Transport: "VQUIC",
				Cost:      5,
				Options: []MappingOption{
					{Key: "host", Value: "11.2.0.2"},
					{Key: "port", Value: "443"},
					{Key: "v", Value: "2"},
				},
			}}); err != nil {
				t.Fatal(err)
			}
			if err := legacyInfo.Publish(t.Context()); err != nil {
				t.Fatal(err)
			}
			if ap, ok := parsePublishedVQUICAddrPort(firstAddr(legacyInfo.Snapshot())); ok {
				t.Fatalf("parsePublishedVQUICAddrPort accepted v=2 address missing pk: %v", ap)
			}

			coord.Close()
			coord.Wait()
			_ = vquicMgr.Close()
			_ = vquicMgr.Wait()
		}
	})
}

func TestDirectPunchPreparedRouteConfirmedAndPromoteAndResolve(t *testing.T) {
	t.Parallel()

	sender, _, _ := routeControlFixture(t, nil)
	remote, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()

	directGateway := foundation.Hash{31}
	relayedGateway := foundation.Hash{32}
	ls2, err := controlplanenetdb.NewLocalLeaseSet2(remote)
	if err != nil {
		t.Fatal(err)
	}
	if err := ls2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: directGateway, TunnelID: 77, EndDate: 100_000},
		{Gateway: relayedGateway, TunnelID: 88, EndDate: 100_000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := ls2.MarshalTo(raw, 1_000, remote.Sign)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate async ControlQueue delivering bundled LS2 during awaitControl.
	sender.awaitControl = func(context.Context) error {
		return sender.database.AdmitPrivateLeaseSet(sender.owner, foundation.I2NPDatabaseStoreMessage{
			Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n],
		}, 1_000)
	}

	gw, err := sender.ResolveLease0Gateway(t.Context(), remote.Hash())
	if err != nil {
		t.Fatalf("ResolveLease0Gateway() err = %v", err)
	}
	if gw != directGateway {
		t.Fatalf("ResolveLease0Gateway() = %x, want %x", gw, directGateway)
	}

	directToken, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 99, Owner: sender.owner, ZeroHop: true, ExpiresAt: 100_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(directToken) })

	sender.pathPolicy.Mode = destination.PathDirectFirst
	sender.directOutbound = func(uint64) (controlplanetunnel.Entry, bool) {
		return controlplanetunnel.Entry{
			ID: 99, Owner: sender.owner, Circuit: directToken,
			Direction: controlplanetunnel.Outbound, Expires: 100_000,
		}, true
	}
	sender.hasSession = func(peer foundation.Hash) bool {
		return peer == directGateway || peer == foundation.Hash{99}
	}
	sender.inspectPeerSession = func(peer foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool) {
		if peer == directGateway {
			return dataplane.RouterPeerSessionSnapshot{
				Transport:       dataplane.RouterTransportVQUIC,
				DatagramCapable: true,
				PadSmallPackets: true,
				SRTT:            12 * time.Millisecond,
				LastActivity:    time.UnixMilli(1_000),
			}, true
		}
		return dataplane.RouterPeerSessionSnapshot{}, false
	}
	sender.recordDirectFailure(remote.Hash())

	var migratedMu sync.Mutex
	var migratedRemote foundation.Hash
	var migratedPath destination.ConnectionPath
	sender.SetOnPathMigrated(func(r foundation.Hash, p destination.ConnectionPath) {
		migratedMu.Lock()
		migratedRemote = r
		migratedPath = p
		migratedMu.Unlock()
	})
	var routeEvents []destination.PeerRouteSnapshot
	sender.SetOnPeerRouteChanged(func(snap destination.PeerRouteSnapshot) {
		migratedMu.Lock()
		routeEvents = append(routeEvents, snap)
		migratedMu.Unlock()
	})

	// Mismatched peerRouter not present in LS2 must be rejected.
	if err := sender.PromoteDirectRoute(t.Context(), remote.Hash(), foundation.Hash{99}); !errors.Is(err, dataplane.RouterErrLeaseSetUnavailable) {
		t.Fatalf("PromoteDirectRoute(mismatched peer) = %v, want RouterErrLeaseSetUnavailable", err)
	}

	// Valid peerRouter matching Lease[0].Gateway installs a confirmed route,
	// clears directFailed, and invokes OnPathMigrated(ConnectionPathDirect)
	// and OnPeerRouteChanged.
	if err := sender.PromoteDirectRoute(t.Context(), remote.Hash(), directGateway); err != nil {
		t.Fatalf("PromoteDirectRoute() err = %v", err)
	}
	receipt, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok || !receipt.Confirmed() || !receipt.Direct || receipt.Gateway != directGateway || receipt.TunnelID != 77 {
		t.Fatalf("promoted receipt = (%+v, ok=%v), want confirmed direct gw=%x tid=77", receipt, ok, directGateway)
	}
	if sender.isDirectFailed(remote.Hash(), 1_000) {
		t.Fatal("directFailed cooldown was not cleared by PromoteDirectRoute")
	}
	migratedMu.Lock()
	gotRemote, gotPath := migratedRemote, migratedPath
	eventsCopy := append([]destination.PeerRouteSnapshot(nil), routeEvents...)
	migratedMu.Unlock()
	if gotRemote != remote.Hash() || gotPath != destination.ConnectionPathDirect {
		t.Fatalf("OnPathMigrated = (%x, %v), want (%x, direct)", gotRemote, gotPath, remote.Hash())
	}
	if len(eventsCopy) != 1 {
		t.Fatalf("OnPeerRouteChanged count = %d, want 1", len(eventsCopy))
	}
	ev := eventsCopy[0]
	routeMatch := ev.Remote == remote.Hash() && ev.Path == destination.ConnectionPathDirect && ev.OutboundHops == 0
	transportMatch := ev.Transport == string(dataplane.RouterTransportVQUIC) && ev.UnreliableDatagrams
	telemetryMatch := ev.RecommendedPayload == 1074 && ev.SRTT == 12*time.Millisecond
	if !routeMatch || !transportMatch || !telemetryMatch {
		t.Fatalf("OnPeerRouteChanged snapshot = %+v", ev)
	}
	// Re-promoting identical path must not emit a duplicate notification.
	if err := sender.PromoteDirectRoute(t.Context(), remote.Hash(), directGateway); err != nil {
		t.Fatalf("second PromoteDirectRoute() err = %v", err)
	}
	migratedMu.Lock()
	afterDup := len(routeEvents)
	migratedMu.Unlock()
	if afterDup != 1 {
		t.Fatalf("duplicate PromoteDirectRoute emitted extra event: count = %d, want 1", afterDup)
	}
	snap, found := sender.PeerRouteSnapshot(remote.Hash())
	if !found {
		t.Fatal("PeerRouteSnapshot(remote) = false, want true")
	}
	evNoSeq := ev
	evNoSeq.Sequence = 0
	if ev.Sequence == 0 || snap != evNoSeq {
		t.Fatalf("PeerRouteSnapshot = %+v, OnPeerRouteChanged = %+v (seq=%d)", snap, ev, ev.Sequence)
	}
	all := sender.PeerRouteSnapshots()
	if len(all) != 1 || all[0] != snap {
		t.Fatalf("PeerRouteSnapshots = %+v, want [%+v]", all, snap)
	}
	// EvictGateway clears route and deduplication state cleanly.
	sender.EvictGateway(directGateway)
	if _, found := sender.PeerRouteSnapshot(remote.Hash()); found {
		t.Fatal("PeerRouteSnapshot still found after EvictGateway")
	}

	// Verify NotifyNextHopTransportChanged fires OnPeerRouteChanged when the
	// underlying transport flips (e.g. VTLS -> VQUIC) without reinstalling the route.
	currentTransport := dataplane.RouterTransportVTLS
	currentDatagram := false
	sender.inspectPeerSession = func(peer foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool) {
		if peer == directGateway {
			return dataplane.RouterPeerSessionSnapshot{
				Transport:       currentTransport,
				DatagramCapable: currentDatagram,
				PadSmallPackets: true,
			}, true
		}
		return dataplane.RouterPeerSessionSnapshot{}, false
	}
	if err := sender.PromoteDirectRoute(t.Context(), remote.Hash(), directGateway); err != nil {
		t.Fatalf("PromoteDirectRoute(VTLS) err = %v", err)
	}
	currentTransport = dataplane.RouterTransportVQUIC
	currentDatagram = true
	sender.NotifyNextHopTransportChanged(directGateway)
	migratedMu.Lock()
	lastEv := routeEvents[len(routeEvents)-1]
	migratedMu.Unlock()
	if lastEv.Transport != string(dataplane.RouterTransportVQUIC) || !lastEv.UnreliableDatagrams || lastEv.RecommendedPayload != dataplane.RouterShapedVQUICRecommendedPayload {
		t.Fatalf("NotifyNextHopTransportChanged event = %+v, want VQUIC/unreliable/1074", lastEv)
	}
}

func TestPeerRouteSnapshotRelayedIsolationAndCooldown(t *testing.T) {
	t.Parallel()

	sender, _, _ := routeControlFixture(t, nil)
	remote, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()

	firstHop := foundation.Hash{41}
	relayedGateway := foundation.Hash{42}
	outToken, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID:           155,
		Owner:        sender.owner,
		FirstHop:     firstHop,
		NextTunnelID: 156,
		ExpiresAt:    100_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(outToken) })
	sender.pool = controlplanetunnel.NewOwnedPool(sender.owner, 2)
	if err := sender.pool.Add(controlplanetunnel.Entry{
		ID:        155,
		Owner:     sender.owner,
		Circuit:   outToken,
		Direction: controlplanetunnel.Outbound,
		HopCount:  1,
		Hops:      [8]foundation.Hash{firstHop},
		Expires:   100_000,
	}, 1_000); err != nil {
		t.Fatal(err)
	}

	relayLastActivity := time.UnixMilli(9_999)
	sender.inspectPeerSession = func(peer foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool) {
		if peer == firstHop {
			return dataplane.RouterPeerSessionSnapshot{
				Transport:       dataplane.RouterTransportVQUIC,
				DatagramCapable: true,
				PadSmallPackets: true,
				SRTT:            3 * time.Millisecond, // shared first-hop relay RTT; must NOT leak!
				LastActivity:    relayLastActivity,    // shared relay activity; must NOT leak!
			}, true
		}
		return dataplane.RouterPeerSessionSnapshot{}, false
	}

	var keyData [32]byte
	keyData[0] = 7
	if err := sender.execution.InstallRoute(dataplane.RouterPreparedRoute{
		Owner:      sender.owner,
		Remote:     remote.Hash(),
		Gateway:    relayedGateway,
		TunnelID:   88,
		Circuit:    outToken,
		Generation: 1,
		Expires:    100_000,
		KeyType:    foundation.CryptoX25519,
		KeyData:    keyData[:],
		Direct:     false,
	}); err != nil {
		t.Fatal(err)
	}
	sender.pathPolicy.Mode = destination.PathDirectFirst
	sender.recordDirectFailure(remote.Hash())

	snap, ok := sender.PeerRouteSnapshot(remote.Hash())
	if !ok {
		t.Fatal("PeerRouteSnapshot(relayed) = false, want true")
	}
	if snap.Path != destination.ConnectionPathRelayed || snap.OutboundHops != 1 ||
		snap.Transport != string(dataplane.RouterTransportVQUIC) || snap.UnreliableDatagrams ||
		snap.RecommendedPayload != 1280 {
		t.Fatalf("relayed PeerRouteSnapshot = %+v", snap)
	}
	if snap.SRTT != 0 || !snap.LastActivity.IsZero() {
		t.Fatalf("relayed PeerRouteSnapshot leaked shared first-hop timing: SRTT=%v LastActivity=%v", snap.SRTT, snap.LastActivity)
	}
	if snap.DirectCooldownUntil.IsZero() {
		t.Fatal("expected DirectCooldownUntil to be populated while direct failure cooldown is active")
	}

	// Recording end-to-end streaming RTT populates SRTT and LastActivity on the relayed route.
	sender.ObserveRouteRTT(remote.Hash(), "", 85*time.Millisecond)
	snap2, ok := sender.PeerRouteSnapshot(remote.Hash())
	if !ok || snap2.SRTT != 85*time.Millisecond || snap2.LastActivity.IsZero() {
		t.Fatalf("relayed PeerRouteSnapshot after ObserveRouteRTT = (%+v, %t), want SRTT=85ms and non-zero LastActivity", snap2, ok)
	}

	// Draining outbound tunnel (removed from active selectable set via MarkRelayedForReplacement
	// or still unexpired in pool) must still resolve OutboundHops=1 and firstHop (not receipt.Gateway).
	sender.pool.MarkRelayedForReplacement(1_000)
	snapDraining, ok := sender.PeerRouteSnapshot(remote.Hash())
	if !ok || snapDraining.OutboundHops != 1 || snapDraining.Transport != string(dataplane.RouterTransportVQUIC) {
		t.Fatalf("draining outbound PeerRouteSnapshot = (%+v, %t), want hops=1 transport=vquic", snapDraining, ok)
	}

	// If outbound tunnel is completely absent from pool, nextHop must be cleared
	// so inspectPeerSession NEVER probes an unrelated session to receipt.Gateway!
	probedGateway := false
	sender.inspectPeerSession = func(peer foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool) {
		if peer == relayedGateway {
			probedGateway = true
			return dataplane.RouterPeerSessionSnapshot{Transport: dataplane.RouterTransportVTLS}, true
		}
		return dataplane.RouterPeerSessionSnapshot{}, false
	}
	sender.pool = controlplanetunnel.NewOwnedPool(sender.owner, 2)
	snapMissing, ok := sender.PeerRouteSnapshot(remote.Hash())
	if !ok || probedGateway || snapMissing.Transport != "" || snapMissing.OutboundHops != 1 {
		t.Fatalf("missing outbound PeerRouteSnapshot = (%+v, %t, probedGateway=%t), want empty transport and no IBGW probe", snapMissing, ok, probedGateway)
	}

	// Legacy route over 0-hop VQUIC must report UnreliableDatagrams=false and RecommendedPayload=1280.
	legacyRemote := foundation.Hash{99, 88}
	zeroToken, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 199, Owner: sender.owner, ZeroHop: true, ExpiresAt: 100_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(zeroToken) })
	sender.inspectPeerSession = func(peer foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool) {
		return dataplane.RouterPeerSessionSnapshot{
			Transport:       dataplane.RouterTransportVQUIC,
			DatagramCapable: true,
			PadSmallPackets: true,
		}, true
	}
	if err := sender.execution.InstallRoute(dataplane.RouterPreparedRoute{
		Owner:      sender.owner,
		Remote:     legacyRemote,
		Gateway:    relayedGateway,
		TunnelID:   89,
		Circuit:    zeroToken,
		Generation: 1,
		Expires:    100_000,
		Legacy:     true,
		Direct:     true,
	}); err != nil {
		t.Fatal(err)
	}
	snapLegacy, ok := sender.PeerRouteSnapshot(legacyRemote)
	if !ok || snapLegacy.UnreliableDatagrams || snapLegacy.RecommendedPayload != dataplane.RouterStandardVPNRecommendedPayload {
		t.Fatalf("legacy PeerRouteSnapshot = (%+v, %t), want UnreliableDatagrams=false payload=1280", snapLegacy, ok)
	}
}

func TestStartPreparationReleaseSensitiveNoDeadlock(t *testing.T) {
	t.Parallel()

	sender, _, _ := routeControlFixture(t, nil)
	remote, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()

	ls2, err := controlplanenetdb.NewLocalLeaseSet2(remote)
	if err != nil {
		t.Fatal(err)
	}
	if err := ls2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{55}, TunnelID: 91, EndDate: 100_000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := ls2.MarshalTo(raw, 1_000, remote.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.database.AdmitPrivateLeaseSet(sender.owner, foundation.I2NPDatabaseStoreMessage{
		Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n],
	}, 1_000); err != nil {
		t.Fatal(err)
	}

	callbackStarted := make(chan struct{})
	releaseCallback := make(chan struct{})
	sender.SetOnPeerRouteChanged(func(destination.PeerRouteSnapshot) {
		close(callbackStarted)
		<-releaseCallback
	})

	// Start route preparation while racing ReleaseSensitive(): even if
	// ReleaseSensitive() calls lifecycleMu.Lock() while the callback is still
	// running, pending.done is already closed so PrepareDestination releases
	// lifecycleMu.RLock() and ReleaseSensitive() does not deadlock.
	prepDone := make(chan error, 1)
	go func() {
		prepDone <- sender.PrepareDestination(t.Context(), remote.Hash())
	}()
	select {
	case <-callbackStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for OnPeerRouteChanged from startPreparation")
	}
	relDone := make(chan struct{})
	go func() {
		sender.ReleaseSensitive()
		close(relDone)
	}()
	// PrepareDestination must return immediately while callback is still paused!
	select {
	case err := <-prepDone:
		if err != nil {
			t.Fatalf("PrepareDestination err = %v", err)
		}
	case <-time.After(3 * time.Second):
		close(releaseCallback)
		t.Fatal("PrepareDestination blocked behind OnPeerRouteChanged callback (P0 teardown deadlock hazard)")
	}
	close(releaseCallback)
	select {
	case <-relDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ReleaseSensitive deadlocked")
	}
}
