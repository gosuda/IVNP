package router

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

func veilPolicyOptions(host string, port int, pubKey []byte, sid [veil.ShortIDSize]byte, policy veil.SNIServerPolicy) []transportTestOption {
	opts := []transportTestOption{
		{Key: "host", Value: host},
		{Key: "port", Value: strconv.Itoa(port)},
		{Key: "pk", Value: foundation.EncodeI2PBase64(pubKey)},
		{Key: "v", Value: "2"},
	}
	if sid != ([veil.ShortIDSize]byte{}) {
		opts = append(opts, transportTestOption{Key: "sid", Value: veil.FormatShortID(sid)})
	}
	if policy.DBVersion != 0 {
		opts = append(opts, transportTestOption{Key: "dv", Value: strconv.Itoa(int(policy.DBVersion))})
	}
	if policy.Classes != 0 {
		opts = append(opts, transportTestOption{Key: "sc", Value: policy.Classes.FormatHex()})
	}
	if !policy.Slots.IsZero() {
		opts = append(opts, transportTestOption{Key: "sb", Value: policy.Slots.FormatHex()})
	}
	return opts
}

func TestSharedPortMuxTCPMultiNetIDVTLSNTCP2AndFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	now := time.Now().UTC()

	// Mock fallback origin for unauthenticated HTTPS probes on the shared TCP port.
	fallbackLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fallbackLn.Close()
	const mockBanner = "HTTP/1.1 200 OK\r\nServer: shared-port-fallback\r\n\r\n"
	go func() {
		conn, acceptErr := fallbackLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 2048)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte(mockBanner))
	}()

	serverMux := NewSharedPortMux(nil)
	clientMux := NewSharedPortMux(nil)
	ep := Endpoint{Network: "tcp4", Address: "127.0.0.1:0"}

	// Server keys for 4 contexts sharing ONE OS TCP port.
	vtls105Key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	vtls106Key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	ntcp2Key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	ntcp105Key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	var ntcp2IV, ntcp105IV [16]byte
	_, _ = rand.Read(ntcp2IV[:])
	_, _ = rand.Read(ntcp105IV[:])
	sid105, _ := veil.ParseShortID("1050105010501050")
	sid106, _ := veil.ParseShortID("1060106010601060")

	srvPeers105V := newTransportTestPeers()
	srvPeers106V := newTransportTestPeers()
	srvPeers2N := newTransportTestPeers()
	srvPeers105N := newTransportTestPeers()

	srvVTLS105, err := NewVTLSManager(VTLSManagerConfig{
		Peers:         srvPeers105V,
		StaticPrivate: vtls105Key.Bytes(),
		ShortID:       sid105,
		NetworkID:     105,
		FallbackAddr:  fallbackLn.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srvVTLS106, err := NewVTLSManager(VTLSManagerConfig{
		Peers:         srvPeers106V,
		StaticPrivate: vtls106Key.Bytes(),
		ShortID:       sid106,
		NetworkID:     106,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvNTCP2, err := NewNTCP2Manager(NTCP2ManagerConfig{
		Peers:         srvPeers2N,
		StaticPrivate: ntcp2Key.Bytes(),
		StaticIV:      ntcp2IV[:],
		NetworkID:     2,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvNTCP105, err := NewNTCP2Manager(NTCP2ManagerConfig{
		Peers:         srvPeers105N,
		StaticPrivate: ntcp105Key.Bytes(),
		StaticIV:      ntcp105IV[:],
		NetworkID:     105,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Bind VTLS 105 first (allocates ephemeral OS port), then attach VTLS 106, NTCP2 2, NTCP2 105 to the same port!
	lnVTLS105, err := serverMux.ListenStreamRoute(ctx, StreamPortRoute{
		Endpoint:      ep,
		ShareGroup:    "tcp-shared",
		Protocol:      StreamProtocolVTLS,
		NetworkID:     105,
		StaticPrivate: vtls105Key.Bytes(),
		ShortID:       sid105,
		Fallback:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sharedPort := lnVTLS105.Addr().(*net.TCPAddr).Port

	lnVTLS106, err := serverMux.ListenStreamRoute(ctx, StreamPortRoute{
		Endpoint:      ep,
		ShareGroup:    "tcp-shared",
		Protocol:      StreamProtocolVTLS,
		NetworkID:     106,
		StaticPrivate: vtls106Key.Bytes(),
		ShortID:       sid106,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvLocal2N := newVeilTestLocal(t, 2, []transportTestAddress{{
		Transport: "NTCP2",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: foundation.EncodeI2PBase64(ntcp2IV[:])},
			{Key: "port", Value: strconv.Itoa(sharedPort)},
			{Key: "s", Value: foundation.EncodeI2PBase64(ntcp2Key.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}, now)
	srvLocal105N := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "NTCP2",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: foundation.EncodeI2PBase64(ntcp105IV[:])},
			{Key: "port", Value: strconv.Itoa(sharedPort)},
			{Key: "s", Value: foundation.EncodeI2PBase64(ntcp105Key.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}, now)
	srvHash2N := srvLocal2N.Hash()
	srvHash105N := srvLocal105N.Hash()

	lnNTCP2, err := serverMux.ListenStreamRoute(ctx, StreamPortRoute{
		Endpoint:      ep,
		ShareGroup:    "tcp-shared",
		Protocol:      StreamProtocolNTCP2,
		NetworkID:     2,
		StaticPrivate: ntcp2Key.Bytes(),
		RouterHash:    srvHash2N[:],
		StaticIV:      ntcp2IV[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	lnNTCP105, err := serverMux.ListenStreamRoute(ctx, StreamPortRoute{
		Endpoint:      ep,
		ShareGroup:    "tcp-shared",
		Protocol:      StreamProtocolNTCP2,
		NetworkID:     105,
		StaticPrivate: ntcp105Key.Bytes(),
		RouterHash:    srvHash105N[:],
		StaticIV:      ntcp105IV[:],
	})
	if err != nil {
		t.Fatal(err)
	}

	// Assert ALL FOUR virtual listeners share the exact same single OS TCP port!
	for name, ln := range map[string]net.Listener{
		"VTLS-106":  lnVTLS106,
		"NTCP2-2":   lnNTCP2,
		"NTCP2-105": lnNTCP105,
	} {
		if got := ln.Addr().(*net.TCPAddr).Port; got != sharedPort {
			t.Fatalf("%s bound port %d, want shared port %d", name, got, sharedPort)
		}
	}

	// Verify auto-pinning produced coherent non-empty class+slot bitsets for both VTLS managers.
	pol105 := srvVTLS105.EffectiveSNIPolicy()
	pol106 := srvVTLS106.EffectiveSNIPolicy()
	if pol105.Classes == 0 || pol105.Slots.IsZero() || pol106.Classes == 0 || pol106.Slots.IsZero() {
		t.Fatalf("expected auto-pinned SNI policies, got pol105=%+v pol106=%+v", pol105, pol106)
	}

	srvLocal105V := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options:   veilPolicyOptions("127.0.0.1", sharedPort, vtls105Key.PublicKey().Bytes(), sid105, pol105),
	}}, now)
	srvLocal106V := newVeilTestLocal(t, 106, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options:   veilPolicyOptions("127.0.0.1", sharedPort, vtls106Key.PublicKey().Bytes(), sid106, pol106),
	}}, now)

	gotV105 := make(chan foundation.I2NPMessage, 2)
	gotV106 := make(chan foundation.I2NPMessage, 2)
	gotN2 := make(chan foundation.I2NPMessage, 2)
	gotN105 := make(chan foundation.I2NPMessage, 2)

	if err := srvVTLS105.Start(ctx, TransportBindings{VTLS: lnVTLS105, LocalInfo: srvLocal105V, Clock: WallClock{}, HandleI2NP: func(m foundation.I2NPMessage, _ uint64, _ bool) error { gotV105 <- m; return nil }}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvVTLS105.Close(); _ = srvVTLS105.Wait() }()
	if err := srvVTLS106.Start(ctx, TransportBindings{VTLS: lnVTLS106, LocalInfo: srvLocal106V, Clock: WallClock{}, HandleI2NP: func(m foundation.I2NPMessage, _ uint64, _ bool) error { gotV106 <- m; return nil }}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvVTLS106.Close(); _ = srvVTLS106.Wait() }()
	if err := srvNTCP2.Start(ctx, TransportBindings{NTCP2: lnNTCP2, LocalInfo: srvLocal2N, Clock: WallClock{}, HandleI2NP: func(m foundation.I2NPMessage, _ uint64, _ bool) error { gotN2 <- m; return nil }}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvNTCP2.Close(); _ = srvNTCP2.Wait() }()
	if err := srvNTCP105.Start(ctx, TransportBindings{NTCP2: lnNTCP105, LocalInfo: srvLocal105N, Clock: WallClock{}, HandleI2NP: func(m foundation.I2NPMessage, _ uint64, _ bool) error { gotN105 <- m; return nil }}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvNTCP105.Close(); _ = srvNTCP105.Wait() }()

	// Helper to run an outbound client against the shared TCP port and assert delivery.
	sendVTLS := func(netID uint8, sid [veil.ShortIDSize]byte, srvLocal *veilTestLocal, ch <-chan foundation.I2NPMessage, msgID uint32, text string) {
		t.Helper()
		cKey, _ := veil.GenerateX25519Key()
		cPeers := newTransportTestPeers()
		_ = cPeers.AdmitRouterInfo(srvLocal.Snapshot(), uint64(now.UnixMilli()))
		cLocal := newVeilTestLocal(t, netID, nil, now)
		cMgr, mgrErr := NewVTLSManager(VTLSManagerConfig{
			Peers:         cPeers,
			StaticPrivate: cKey.Bytes(),
			ShortID:       sid,
			NetworkID:     netID,
		})
		if mgrErr != nil {
			t.Fatal(mgrErr)
		}
		if startErr := cMgr.Start(ctx, TransportBindings{
			DialStream: clientMux.DialStream,
			LocalInfo:  cLocal,
			Clock:      WallClock{},
			HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		}); startErr != nil {
			t.Fatal(startErr)
		}
		defer func() { _ = cMgr.Close(); _ = cMgr.Wait() }()
		if err := cMgr.EnsureSession(ctx, srvLocal.Hash()); err != nil {
			t.Fatalf("VTLS netId=%d EnsureSession: %v", netID, err)
		}
		exp := uint64(time.Now().Add(time.Minute).UnixMilli())
		if err := cMgr.Send(ctx, srvLocal.Hash(), foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: msgID, Expiration: exp},
			Payload: []byte(text),
		}); err != nil {
			t.Fatalf("VTLS netId=%d Send: %v", netID, err)
		}
		select {
		case got := <-ch:
			if got.Header.ID != msgID || string(got.Payload) != text {
				t.Fatalf("VTLS netId=%d mismatch: id=%d payload=%q", netID, got.Header.ID, string(got.Payload))
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for VTLS netId=%d message", netID)
		}
	}

	sendNTCP2 := func(netID uint8, srvLocal *veilTestLocal, ch <-chan foundation.I2NPMessage, msgID uint32, text string) {
		t.Helper()
		cKey, _ := veil.GenerateX25519Key()
		var cIV [16]byte
		_, _ = rand.Read(cIV[:])
		cPeers := newTransportTestPeers()
		_ = cPeers.AdmitRouterInfo(srvLocal.Snapshot(), uint64(now.UnixMilli()))
		cLocal := newVeilTestLocal(t, netID, []transportTestAddress{{
			Transport: "NTCP2",
			Cost:      3,
			Options: []transportTestOption{
				{Key: "caps", Value: "4"},
				{Key: "i", Value: foundation.EncodeI2PBase64(cIV[:])},
				{Key: "s", Value: foundation.EncodeI2PBase64(cKey.PublicKey().Bytes())},
				{Key: "v", Value: "2"},
			},
		}}, now)
		cMgr, mgrErr := NewNTCP2Manager(NTCP2ManagerConfig{
			Peers:         cPeers,
			StaticPrivate: cKey.Bytes(),
			StaticIV:      cIV[:],
			NetworkID:     netID,
		})
		if mgrErr != nil {
			t.Fatal(mgrErr)
		}
		if startErr := cMgr.Start(ctx, TransportBindings{
			DialStream: clientMux.DialStream,
			LocalInfo:  cLocal,
			Clock:      WallClock{},
			HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		}); startErr != nil {
			t.Fatal(startErr)
		}
		defer func() { _ = cMgr.Close(); _ = cMgr.Wait() }()
		if err := cMgr.EnsureSession(ctx, srvLocal.Hash()); err != nil {
			t.Fatalf("NTCP2 netId=%d EnsureSession: %v", netID, err)
		}
		exp := uint64(time.Now().Add(time.Minute).UnixMilli())
		if err := cMgr.Send(ctx, srvLocal.Hash(), foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: msgID, Expiration: exp},
			Payload: []byte(text),
		}); err != nil {
			t.Fatalf("NTCP2 netId=%d Send: %v", netID, err)
		}
		select {
		case got := <-ch:
			if got.Header.ID != msgID || string(got.Payload) != text {
				t.Fatalf("NTCP2 netId=%d mismatch: id=%d payload=%q", netID, got.Header.ID, string(got.Payload))
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for NTCP2 netId=%d message", netID)
		}
	}

	// All 4 contexts demultiplex on the single TCP port!
	sendVTLS(105, sid105, srvLocal105V, gotV105, 1051, "vtls-net-105")
	sendVTLS(106, sid106, srvLocal106V, gotV106, 1061, "vtls-net-106")
	sendNTCP2(2, srvLocal2N, gotN2, 2001, "ntcp2-net-2")
	sendNTCP2(105, srvLocal105N, gotN105, 1052, "ntcp2-net-105")

	// Unauthenticated TLS probe on the exact same TCP port hits VTLS fallback cleanly!
	probeConn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(sharedPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer probeConn.Close()
	_ = probeConn.SetDeadline(time.Now().Add(3 * time.Second))
	var fakeRand, fakeKey [32]byte
	_, _ = rand.Read(fakeRand[:])
	_, _ = rand.Read(fakeKey[:])
	probeCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:             "swcdn.apple.com",
		ALPN:            []string{"h2"},
		Random:          fakeRand,
		LegacySessionID: fakeRand[:],
		KeyShareX25519:  fakeKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := append([]byte{veil.TLSRecordHandshake, 0x03, 0x01, byte(len(probeCH) >> 8), byte(len(probeCH))}, probeCH...)
	if _, err := probeConn.Write(rec); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(probeConn)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp) != mockBanner {
		t.Fatalf("shared-port TCP probe got %q, want %q", string(resp), mockBanner)
	}
}

func TestSharedPortMuxUDPMultiNetIDVQUICSSU2AndFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	now := time.Now().UTC()

	// Mock HTTP/3 fallback server for unauthenticated QUIC probes on B's shared UDP port.
	fallbackUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer fallbackUDP.Close()
	const mockH3Resp = "shared-udp-http3-fallback"
	go func() {
		buf := make([]byte, 2048)
		n, remote, readErr := fallbackUDP.ReadFromUDP(buf)
		if readErr == nil && n >= dataplanevquic.MinInitialBytes {
			_, _ = fallbackUDP.WriteToUDP([]byte(mockH3Resp), remote)
		}
	}()

	// BOTH side A and side B share ONE single UDP port across all 4 (protocol, netId) pairs,
	// exercising exact-same-4-tuple demultiplexing!
	muxA := NewSharedPortMux(nil)
	muxB := NewSharedPortMux(nil)
	ep := Endpoint{Network: "udp4", Address: "127.0.0.1:0"}

	type udpNodeSet struct {
		vquic105  *VQUICManager
		vquic106  *VQUICManager
		ssu2      *SSU2Manager
		ssu105    *SSU2Manager
		locV105   *veilTestLocal
		locV106   *veilTestLocal
		locS2     *veilTestLocal
		locS105   *veilTestLocal
		peersV105 *transportTestPeers
		peersV106 *transportTestPeers
		peersS2   *transportTestPeers
		peersS105 *transportTestPeers
		gotV105   chan foundation.I2NPMessage
		gotV106   chan foundation.I2NPMessage
		gotS2     chan foundation.I2NPMessage
		gotS105   chan foundation.I2NPMessage
		port      int
		closeAll  func()
	}

	sid105, _ := veil.ParseShortID("a5a5a5a5a5a5a5a5")
	sid106, _ := veil.ParseShortID("b6b6b6b6b6b6b6b6")

	buildSide := func(mux *SharedPortMux, fallbackAddr string) *udpNodeSet {
		v105Key, _ := veil.GenerateX25519Key()
		v106Key, _ := veil.GenerateX25519Key()
		s2Key, _ := veil.GenerateX25519Key()
		s105Key, _ := veil.GenerateX25519Key()
		var s2Intro, s105Intro [32]byte
		_, _ = rand.Read(s2Intro[:])
		_, _ = rand.Read(s105Intro[:])

		pV105 := newTransportTestPeers()
		pV106 := newTransportTestPeers()
		pS2 := newTransportTestPeers()
		pS105 := newTransportTestPeers()

		mgrV105, err := NewVQUICManager(VQUICManagerConfig{
			Peers:         pV105,
			StaticPrivate: v105Key.Bytes(),
			ShortID:       sid105,
			NetworkID:     105,
			FallbackAddr:  fallbackAddr,
		})
		if err != nil {
			t.Fatal(err)
		}
		mgrV106, err := NewVQUICManager(VQUICManagerConfig{
			Peers:         pV106,
			StaticPrivate: v106Key.Bytes(),
			ShortID:       sid106,
			NetworkID:     106,
		})
		if err != nil {
			t.Fatal(err)
		}
		mgrS2, err := NewSSU2Manager(SSU2ManagerConfig{
			Peers:                 pS2,
			StaticPrivate:         s2Key.Bytes(),
			IntroKey:              s2Intro[:],
			NetworkID:             2,
			DisableIntroducers:    true,
			DisableRelayGrants:    true,
			DisablePeerTestHelper: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		mgrS105, err := NewSSU2Manager(SSU2ManagerConfig{
			Peers:                 pS105,
			StaticPrivate:         s105Key.Bytes(),
			IntroKey:              s105Intro[:],
			NetworkID:             105,
			DisableIntroducers:    true,
			DisableRelayGrants:    true,
			DisablePeerTestHelper: true,
		})
		if err != nil {
			t.Fatal(err)
		}

		sockV105, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
			Endpoint:      ep,
			ShareGroup:    "udp-shared",
			Protocol:      UDPProtocolVQUIC,
			NetworkID:     105,
			StaticPrivate: v105Key.Bytes(),
			ShortID:       sid105,
			Fallback:      true,
		})
		if err != nil {
			t.Fatal(err)
		}
		port := sockV105.LocalAddr().(*net.UDPAddr).Port

		sockV106, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
			Endpoint:      ep,
			ShareGroup:    "udp-shared",
			Protocol:      UDPProtocolVQUIC,
			NetworkID:     106,
			StaticPrivate: v106Key.Bytes(),
			ShortID:       sid106,
		})
		if err != nil {
			t.Fatal(err)
		}
		sockS2, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
			Endpoint:    ep,
			ShareGroup:  "udp-shared",
			Protocol:    UDPProtocolSSU2,
			NetworkID:   2,
			MatchPacket: mgrS2.MatchInboundPacket,
		})
		if err != nil {
			t.Fatal(err)
		}
		sockS105, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
			Endpoint:    ep,
			ShareGroup:  "udp-shared",
			Protocol:    UDPProtocolSSU2,
			NetworkID:   105,
			MatchPacket: mgrS105.MatchInboundPacket,
		})
		if err != nil {
			t.Fatal(err)
		}

		for name, sock := range map[string]UDPSocket{"VQUIC-106": sockV106, "SSU2-2": sockS2, "SSU2-105": sockS105} {
			if got := sock.LocalAddr().(*net.UDPAddr).Port; got != port {
				t.Fatalf("%s bound UDP port %d, want shared port %d", name, got, port)
			}
		}

		locV105 := newVeilTestLocal(t, 105, []transportTestAddress{{
			Transport: "VQUIC",
			Cost:      3,
			Options:   veilPolicyOptions("127.0.0.1", port, v105Key.PublicKey().Bytes(), sid105, mgrV105.EffectiveSNIPolicy()),
		}}, now)
		locV106 := newVeilTestLocal(t, 106, []transportTestAddress{{
			Transport: "VQUIC",
			Cost:      3,
			Options:   veilPolicyOptions("127.0.0.1", port, v106Key.PublicKey().Bytes(), sid106, mgrV106.EffectiveSNIPolicy()),
		}}, now)
		locS2 := newVeilTestLocal(t, 2, []transportTestAddress{{
			Transport: "SSU2",
			Cost:      5,
			Options: []transportTestOption{
				{Key: "host", Value: "127.0.0.1"},
				{Key: "i", Value: foundation.EncodeI2PBase64(s2Intro[:])},
				{Key: "port", Value: strconv.Itoa(port)},
				{Key: "s", Value: foundation.EncodeI2PBase64(s2Key.PublicKey().Bytes())},
				{Key: "v", Value: "2"},
			},
		}}, now)
		locS105 := newVeilTestLocal(t, 105, []transportTestAddress{{
			Transport: "SSU2",
			Cost:      5,
			Options: []transportTestOption{
				{Key: "host", Value: "127.0.0.1"},
				{Key: "i", Value: foundation.EncodeI2PBase64(s105Intro[:])},
				{Key: "port", Value: strconv.Itoa(port)},
				{Key: "s", Value: foundation.EncodeI2PBase64(s105Key.PublicKey().Bytes())},
				{Key: "v", Value: "2"},
			},
		}}, now)

		gotV105 := make(chan foundation.I2NPMessage, 4)
		gotV106 := make(chan foundation.I2NPMessage, 4)
		gotS2 := make(chan foundation.I2NPMessage, 4)
		gotS105 := make(chan foundation.I2NPMessage, 4)

		if err := mgrV105.Start(ctx, TransportBindings{VQUIC: sockV105, LocalInfo: locV105, Clock: WallClock{}, HandleI2NP: func(m foundation.I2NPMessage, _ uint64, _ bool) error { gotV105 <- m; return nil }}); err != nil {
			t.Fatal(err)
		}
		if err := mgrV106.Start(ctx, TransportBindings{VQUIC: sockV106, LocalInfo: locV106, Clock: WallClock{}, HandleI2NP: func(m foundation.I2NPMessage, _ uint64, _ bool) error { gotV106 <- m; return nil }}); err != nil {
			t.Fatal(err)
		}
		if err := mgrS2.Start(ctx, TransportBindings{
			SSU2:      sockS2,
			LocalInfo: locS2,
			Clock:     WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, m foundation.I2NPMessage, _ uint64, _ bool) error {
				m.Payload = append([]byte(nil), m.Payload...)
				gotS2 <- m
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := mgrS105.Start(ctx, TransportBindings{
			SSU2:      sockS105,
			LocalInfo: locS105,
			Clock:     WallClock{},
			HandleI2NPContext: func(_ context.Context, _ foundation.Hash, m foundation.I2NPMessage, _ uint64, _ bool) error {
				m.Payload = append([]byte(nil), m.Payload...)
				gotS105 <- m
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}

		return &udpNodeSet{
			vquic105:  mgrV105,
			vquic106:  mgrV106,
			ssu2:      mgrS2,
			ssu105:    mgrS105,
			locV105:   locV105,
			locV106:   locV106,
			locS2:     locS2,
			locS105:   locS105,
			peersV105: pV105,
			peersV106: pV106,
			peersS2:   pS2,
			peersS105: pS105,
			gotV105:   gotV105,
			gotV106:   gotV106,
			gotS2:     gotS2,
			gotS105:   gotS105,
			port:      port,
			closeAll: func() {
				_ = mgrV105.Close()
				_ = mgrV106.Close()
				_ = mgrS2.Close()
				_ = mgrS105.Close()
				_ = mgrV105.Wait()
				_ = mgrV106.Wait()
				_ = mgrS2.Wait()
				_ = mgrS105.Wait()
			},
		}
	}

	sideA := buildSide(muxA, "")
	defer sideA.closeAll()
	sideB := buildSide(muxB, fallbackUDP.LocalAddr().String())
	defer sideB.closeAll()

	// Cross-seed matching peer RouterInfos for all 4 isolated contexts.
	nowMs := uint64(now.UnixMilli())
	_ = sideA.peersV105.AdmitRouterInfo(sideB.locV105.Snapshot(), nowMs)
	_ = sideB.peersV105.AdmitRouterInfo(sideA.locV105.Snapshot(), nowMs)
	_ = sideA.peersV106.AdmitRouterInfo(sideB.locV106.Snapshot(), nowMs)
	_ = sideB.peersV106.AdmitRouterInfo(sideA.locV106.Snapshot(), nowMs)
	_ = sideA.peersS2.AdmitRouterInfo(sideB.locS2.Snapshot(), nowMs)
	_ = sideB.peersS2.AdmitRouterInfo(sideA.locS2.Snapshot(), nowMs)
	_ = sideA.peersS105.AdmitRouterInfo(sideB.locS105.Snapshot(), nowMs)
	_ = sideB.peersS105.AdmitRouterInfo(sideA.locS105.Snapshot(), nowMs)

	exchange := func(label string, mgrA, mgrB SessionProvider, hashA, hashB foundation.Hash, chA, chB <-chan foundation.I2NPMessage, id uint32) {
		t.Helper()
		type ensurer interface {
			EnsureSession(context.Context, foundation.Hash) error
			Send(context.Context, foundation.Hash, foundation.I2NPMessage) error
		}
		a := mgrA.(ensurer)
		b := mgrB.(ensurer)
		if err := a.EnsureSession(ctx, hashB); err != nil {
			t.Fatalf("%s EnsureSession A->B: %v", label, err)
		}
		exp := uint64(time.Now().Add(time.Minute).UnixMilli())
		reqBody := []byte(label + "-req")
		if err := a.Send(ctx, hashB, foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: id, Expiration: exp},
			Payload: reqBody,
		}); err != nil {
			t.Fatalf("%s Send A->B: %v", label, err)
		}
		select {
		case got := <-chB:
			if got.Header.ID != id || !bytes.Equal(got.Payload, reqBody) {
				t.Fatalf("%s B got wrong msg: id=%d body=%q", label, got.Header.ID, string(got.Payload))
			}
		case <-ctx.Done():
			t.Fatalf("%s timed out waiting at B", label)
		}
		repBody := []byte(label + "-rep")
		if err := b.Send(ctx, hashA, foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: id + 1, Expiration: exp},
			Payload: repBody,
		}); err != nil {
			t.Fatalf("%s Send B->A: %v", label, err)
		}
		select {
		case got := <-chA:
			if got.Header.ID != id+1 || !bytes.Equal(got.Payload, repBody) {
				t.Fatalf("%s A got wrong reply: id=%d body=%q", label, got.Header.ID, string(got.Payload))
			}
		case <-ctx.Done():
			t.Fatalf("%s timed out waiting at A", label)
		}
	}

	// All 4 contexts exchange bidirectional I2NP messages over ONE single 4-tuple (A:portA <-> B:portB)!
	exchange("VQUIC-105", sideA.vquic105, sideB.vquic105, sideA.locV105.Hash(), sideB.locV105.Hash(), sideA.gotV105, sideB.gotV105, 5105)
	exchange("VQUIC-106", sideA.vquic106, sideB.vquic106, sideA.locV106.Hash(), sideB.locV106.Hash(), sideA.gotV106, sideB.gotV106, 5106)
	exchange("SSU2-2", sideA.ssu2, sideB.ssu2, sideA.locS2.Hash(), sideB.locS2.Hash(), sideA.gotS2, sideB.gotS2, 5002)
	exchange("SSU2-105", sideA.ssu105, sideB.ssu105, sideA.locS105.Hash(), sideB.locS105.Hash(), sideA.gotS105, sideB.gotS105, 5205)

	// Unauthenticated QUIC Initial probe sent to B's exact same shared UDP port hits fallback!
	probeSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer probeSock.Close()
	_ = probeSock.SetDeadline(time.Now().Add(3 * time.Second))
	var probeDCID, probeSCID [dataplanevquic.ConnIDLen]byte
	var probeRand, probeKey [32]byte
	_, _ = rand.Read(probeDCID[:])
	_, _ = rand.Read(probeSCID[:])
	_, _ = rand.Read(probeRand[:])
	_, _ = rand.Read(probeKey[:])
	probeCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:            "cdn.kernel.org",
		ALPN:           []string{"h3"},
		Random:         probeRand,
		KeyShareX25519: probeKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	cInit, _, err := dataplanevquic.DeriveInitialCiphers(probeDCID[:])
	if err != nil {
		t.Fatal(err)
	}
	defer cInit.Wipe()
	probeInitial, err := dataplanevquic.BuildLongHeaderPacket(
		dataplanevquic.PacketTypeInitial,
		probeDCID[:],
		probeSCID[:],
		nil,
		0,
		dataplanevquic.AppendCryptoFrame(nil, 0, probeCH),
		cInit,
		dataplanevquic.MinInitialBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probeSock.WriteToUDP(probeInitial, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sideB.port}); err != nil {
		t.Fatal(err)
	}
	respBuf := make([]byte, 512)
	n, _, err := probeSock.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("shared-port UDP fallback read: %v", err)
	}
	if string(respBuf[:n]) != mockH3Resp {
		t.Fatalf("shared-port UDP fallback got %q, want %q", string(respBuf[:n]), mockH3Resp)
	}
}

func TestSharedPortMuxSingleVQUICAndSSU2DirectDeliver(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	now := time.Now().UTC()

	mux := NewSharedPortMux(nil)
	ep := Endpoint{Network: "udp4", Address: "127.0.0.1:0"}

	// Single SSU2 route on a shared port must wire directDeliver and skip receiveFree batches.
	sKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	var sIntro [32]byte
	_, _ = rand.Read(sIntro[:])
	mgrSSU2, err := NewSSU2Manager(SSU2ManagerConfig{
		Peers:                 newTransportTestPeers(),
		StaticPrivate:         sKey.Bytes(),
		IntroKey:              sIntro[:],
		NetworkID:             2,
		DisableIntroducers:    true,
		DisableRelayGrants:    true,
		DisablePeerTestHelper: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sockSSU2, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
		Endpoint:    ep,
		ShareGroup:  "direct-ssu2-test",
		Protocol:    UDPProtocolSSU2,
		NetworkID:   2,
		MatchPacket: mgrSSU2.MatchInboundPacket,
	})
	if err != nil {
		t.Fatal(err)
	}
	port := sockSSU2.LocalAddr().(*net.UDPAddr).Port
	locSSU2 := newVeilTestLocal(t, 2, []transportTestAddress{{
		Transport: "SSU2",
		Cost:      5,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: foundation.EncodeI2PBase64(sIntro[:])},
			{Key: "port", Value: strconv.Itoa(port)},
			{Key: "s", Value: foundation.EncodeI2PBase64(sKey.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}, now)
	if err := mgrSSU2.Start(ctx, TransportBindings{
		SSU2:      sockSSU2,
		LocalInfo: locSSU2,
		Clock:     WallClock{},
		HandleI2NPContext: func(context.Context, foundation.Hash, foundation.I2NPMessage, uint64, bool) error {
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrSSU2.Close(); _ = mgrSSU2.Wait() }()

	mgrSSU2.mu.RLock()
	hasDirect := mgrSSU2.directSocket != nil
	hasReceiveFree := mgrSSU2.receiveFree != nil
	mgrSSU2.mu.RUnlock()
	if !hasDirect {
		t.Fatal("SSU2Manager did not wire directDeliverUDPSocket on SharedPortMux")
	}
	if hasReceiveFree {
		t.Fatal("SSU2Manager allocated receiveFree batches despite directDeliverUDPSocket")
	}

	// Single VQUIC route added to the same port must NOT spin up async Initial workers
	// and must route Initial packets directly to snap.vquic[0].
	vKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	sockVQUIC, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
		Endpoint:      ep,
		ShareGroup:    "direct-ssu2-test",
		Protocol:      UDPProtocolVQUIC,
		NetworkID:     105,
		StaticPrivate: vKey.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sockVQUIC.Close()

	sharedSock := sockVQUIC.(*sharedUDPSocket)
	binding := sharedSock.binding
	binding.vquicInitMu.RLock()
	hasWorkers := binding.vquicInitCh != nil
	binding.vquicInitMu.RUnlock()
	if hasWorkers {
		t.Fatal("single VQUIC route unexpectedly started multi-route Initial worker pool")
	}
	fakeInitial := make([]byte, dataplanevquic.MinInitialBytes)
	fakeInitial[0] = 0xc0
	fakeInitial[4] = 0x01 // QUIC v1
	fakeInitial[5] = dataplanevquic.ConnIDLen
	target, asyncInit := binding.dispatchDatagram(fakeInitial, netip.MustParseAddrPort("127.0.0.1:12345"))
	if asyncInit || target != sharedSock {
		t.Fatalf("single-VQUIC Initial dispatch = (target=%v, async=%t), want (single route, false)", target, asyncInit)
	}
}

func TestSharedPortMuxRegisterVQUICCIDCollisionAndDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	mux := NewSharedPortMux(nil)
	ep := Endpoint{Network: "udp4", Address: "127.0.0.1:0"}

	sKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	vKeyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	vKeyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}

	sockSSU2, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
		Endpoint:    ep,
		ShareGroup:  "peertest-cid-mux",
		Protocol:    UDPProtocolSSU2,
		NetworkID:   2,
		MatchPacket: func([]byte, netip.AddrPort) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sockSSU2.Close()

	sockA, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
		Endpoint:      ep,
		ShareGroup:    "peertest-cid-mux",
		Protocol:      UDPProtocolVQUIC,
		NetworkID:     105,
		StaticPrivate: vKeyA.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()

	sockB, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
		Endpoint:      ep,
		ShareGroup:    "peertest-cid-mux",
		Protocol:      UDPProtocolVQUIC,
		NetworkID:     106,
		StaticPrivate: vKeyB.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()
	_ = sKey

	regA := sockA.(vquicCIDRegistrar)
	regB := sockB.(vquicCIDRegistrar)
	unregA := sockA.(*sharedUDPSocket)
	unregB := sockB.(*sharedUDPSocket)

	var cid [dataplanevquic.ConnIDLen]byte
	cid = [8]byte{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44}

	if !regA.RegisterVQUICCID(cid) {
		t.Fatal("route A failed initial RegisterVQUICCID")
	}
	// Duplicate claim by either Route A or Route B must be rejected without overwriting.
	if regA.RegisterVQUICCID(cid) {
		t.Fatal("route A unexpectedly re-claimed already-registered CID")
	}
	if regB.RegisterVQUICCID(cid) {
		t.Fatal("route B unexpectedly overwrote Route A CID registration")
	}
	// Route B cannot unregister Route A's CID.
	unregB.UnregisterVQUICCID(cid)

	binding := sockA.(*sharedUDPSocket).binding
	shortPkt := make([]byte, 120)
	shortPkt[0] = 0x41 // Short Header (Fixed Bit = 1)
	copy(shortPkt[1:1+dataplanevquic.ConnIDLen], cid[:])
	remote := netip.MustParseAddrPort("198.51.100.9:443")
	target, asyncInit := binding.dispatchDatagram(shortPkt, remote)
	if asyncInit || target != sockA.(*sharedUDPSocket) {
		t.Fatalf("Short Header dispatch for Route A CID = (target=%v, async=%t), want (sockA, false)", target, asyncInit)
	}

	// Unregister from Route A releases the CID so Route B can claim it.
	unregA.UnregisterVQUICCID(cid)
	if !regB.RegisterVQUICCID(cid) {
		t.Fatal("route B failed to register CID after Route A unregistered")
	}
	target, asyncInit = binding.dispatchDatagram(shortPkt, remote)
	if asyncInit || target != sockB.(*sharedUDPSocket) {
		t.Fatalf("Short Header dispatch for Route B CID = (target=%v, async=%t), want (sockB, false)", target, asyncInit)
	}
	unregB.UnregisterVQUICCID(cid)
}

func BenchmarkSharedPortMuxSSU2OnlyDispatch(b *testing.B) {
	route := &sharedUDPSocket{protocol: UDPProtocolSSU2}
	binding := &sharedUDPBinding{}
	binding.routesSnap.Store(&sharedUDPRouteSnapshot{
		ssu2: []*sharedUDPSocket{route},
	})
	// Leading byte 0x40 mimics a QUIC Short Header to verify VQUIC path is skipped when len(snap.vquic)==0.
	pkt := make([]byte, 1280)
	pkt[0] = 0x40
	remote := netip.MustParseAddrPort("198.51.100.1:12345")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		target, asyncInit := binding.dispatchDatagram(pkt, remote)
		if asyncInit || target != route {
			b.Fatalf("unexpected dispatch: %v %t", target, asyncInit)
		}
	}
}

func TestSharedUDPSocketSetDirectDeliverDrainsBufferedPackets(t *testing.T) {
	sock := &sharedUDPSocket{
		protocol:     UDPProtocolVQUIC,
		rx:           make(chan sharedUDPPacket, 16),
		closeCh:      make(chan struct{}),
		deadlineWake: make(chan struct{}, 1),
	}
	t.Cleanup(func() { _ = sock.Close() })

	const preBuffered = 6
	remote := netip.MustParseAddrPort("127.0.0.1:5000")
	for i := range preBuffered {
		lease, ok := pool.AcquireLease(32)
		if !ok {
			t.Fatal("AcquireLease failed")
		}
		buf, ok := lease.Bytes(32)
		if !ok {
			lease.Release()
			t.Fatal("lease.Bytes failed")
		}
		buf[0] = byte(i + 1)
		sock.deliverLease(lease, 32, remote)
	}
	if got := len(sock.rx); got != preBuffered {
		t.Fatalf("buffered rx len before setDirectDeliver = %d, want %d", got, preBuffered)
	}

	var delivered []byte
	sock.setDirectDeliver(func(lease *pool.Lease, n int, gotRemote netip.AddrPort) {
		defer lease.Release()
		if gotRemote != remote {
			t.Errorf("remote = %v, want %v", gotRemote, remote)
		}
		data, ok := lease.Bytes(n)
		if !ok {
			t.Error("lease.Bytes failed")
			return
		}
		delivered = append(delivered, data[0])
	})

	if got := len(sock.rx); got != 0 {
		t.Fatalf("buffered rx len after setDirectDeliver = %d, want 0", got)
	}
	if len(delivered) != preBuffered {
		t.Fatalf("drained packet count = %d, want %d", len(delivered), preBuffered)
	}
	for i := range preBuffered {
		if delivered[i] != byte(i+1) {
			t.Fatalf("drained packet[%d] = %d, want %d", i, delivered[i], i+1)
		}
	}

	// Subsequent deliveries must bypass s.rx and reach fn directly.
	lease, ok := pool.AcquireLease(32)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	buf, _ := lease.Bytes(32)
	buf[0] = 0x99
	sock.deliverLease(lease, 32, remote)
	if len(sock.rx) != 0 || len(delivered) != preBuffered+1 || delivered[preBuffered] != 0x99 {
		t.Fatalf("post-directDeliver delivery = (rx=%d, len=%d), want (0, %d)", len(sock.rx), len(delivered), preBuffered+1)
	}
}

func TestSharedPortMuxVQUICCIDRefreshAndUnregister(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	cur := base
	binding := &sharedUDPBinding{
		epoch: base,
		now:   func() time.Time { return cur },
	}
	for i := range binding.vquicShards {
		binding.vquicShards[i].entries = make(map[[dataplanevquic.ConnIDLen]byte]*vquicCIDEntry)
	}
	sock := &sharedUDPSocket{
		protocol: UDPProtocolVQUIC,
		binding:  binding,
		rx:       make(chan sharedUDPPacket, 4),
		closeCh:  make(chan struct{}),
	}
	binding.routesSnap.Store(&sharedUDPRouteSnapshot{
		vquic: []*sharedUDPSocket{sock},
	})

	activeCID := [dataplanevquic.ConnIDLen]byte{0x03, 1, 2, 3, 4, 5, 6, 7}
	binding.registerVQUICCID(activeCID, sock)
	shard := &binding.vquicShards[activeCID[0]&(sharedUDPCIDShards-1)]

	shortPkt := make([]byte, 1+dataplanevquic.ConnIDLen+1+16)
	shortPkt[0] = 0x40
	copy(shortPkt[1:1+dataplanevquic.ConnIDLen], activeCID[:])

	shard.mu.RLock()
	initialUsed := shard.entries[activeCID].lastUsed.Load()
	shard.mu.RUnlock()

	// Within the 30s refresh throttle interval, 1-RTT traffic must not rewrite lastUsed.
	cur = base.Add(10 * time.Second)
	if target, async := binding.dispatchDatagram(shortPkt, netip.MustParseAddrPort("127.0.0.1:4433")); async || target != sock {
		t.Fatalf("1-RTT dispatch at +10s = (%v, %t), want (sock, false)", target, async)
	}
	shard.mu.RLock()
	after10s := shard.entries[activeCID].lastUsed.Load()
	shard.mu.RUnlock()
	if after10s != initialUsed {
		t.Fatalf("lastUsed refreshed too early at +10s: got %d, want %d", after10s, initialUsed)
	}

	// Past 15m TTL with periodic 1-RTT activity, lastUsed refreshes and the CID
	// survives shard-full TTL eviction.
	cur = base.Add(16 * time.Minute)
	if target, async := binding.dispatchDatagram(shortPkt, netip.MustParseAddrPort("127.0.0.1:4433")); async || target != sock {
		t.Fatalf("1-RTT dispatch at +16m = (%v, %t), want (sock, false)", target, async)
	}
	shard.mu.RLock()
	refreshed := shard.entries[activeCID].lastUsed.Load()
	shard.mu.RUnlock()
	if refreshed != monoTimeNano(cur, base) {
		t.Fatalf("lastUsed at +16m = %d, want %d", refreshed, monoTimeNano(cur, base))
	}

	// Fill the rest of the same shard with stale entries from base (age 16m > 15m TTL),
	// then insert one more entry at cur: stale entries must be evicted while activeCID stays.
	cur = base
	for i := 1; i < sharedUDPMaxCIDPerShard; i++ {
		var staleCID [dataplanevquic.ConnIDLen]byte
		staleCID[0] = activeCID[0] // same shard
		staleCID[1] = byte(i >> 8)
		staleCID[2] = byte(i)
		binding.registerVQUICCID(staleCID, sock)
	}
	cur = base.Add(16 * time.Minute)
	var triggerCID [dataplanevquic.ConnIDLen]byte
	triggerCID[0] = activeCID[0]
	triggerCID[7] = 0xff
	binding.registerVQUICCID(triggerCID, sock)

	if got := binding.lookupVQUICCID(activeCID); got != sock {
		t.Fatal("refreshed active VQUIC CID was evicted during shard TTL cleanup")
	}

	// Unregistering removes the CID promptly.
	sock.UnregisterVQUICCID(activeCID)
	if got := binding.lookupVQUICCID(activeCID); got != nil {
		t.Fatal("UnregisterVQUICCID did not remove activeCID")
	}
}

func TestSharedPortMuxSameNetIDDifferentAuthDomainTCPAndUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	now := time.Now().UTC()
	const sharedNetID uint8 = 93
	keyA := [32]byte{0x11, 0x22, 0x33}
	keyB := [32]byte{0x44, 0x55, 0x66}
	keyC := [32]byte{0x77, 0x88, 0x99}
	domA, sidA := veil.DerivePartitionCredentials(sharedNetID, keyA)
	domB, sidB := veil.DerivePartitionCredentials(sharedNetID, keyB)
	domC, _ := veil.DerivePartitionCredentials(sharedNetID, keyC)

	// --- TCP (VTLS) dual-partition AuthDomain demux on identical netId + OS port ---
	srvKeyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	srvKeyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	mux := NewSharedPortMux(nil)
	tcpEp := Endpoint{Network: "tcp4", Address: "127.0.0.1:0"}
	lnA, err := mux.ListenStreamRoute(ctx, StreamPortRoute{
		Endpoint:      tcpEp,
		ShareGroup:    "vtls-partition-same-netid",
		Protocol:      StreamProtocolVTLS,
		NetworkID:     sharedNetID,
		StaticPrivate: srvKeyA.Bytes(),
		ShortID:       sidA,
		AuthDomain:    domA,
		HasAuthDomain: true,
		Fallback:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := mux.ListenStreamRoute(ctx, StreamPortRoute{
		Endpoint:      tcpEp,
		ShareGroup:    "vtls-partition-same-netid",
		Protocol:      StreamProtocolVTLS,
		NetworkID:     sharedNetID,
		StaticPrivate: srvKeyB.Bytes(),
		ShortID:       sidB,
		AuthDomain:    domB,
		HasAuthDomain: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()

	sendVTLSClientHello := func(serverPub *ecdh.PublicKey, sid [veil.ShortIDSize]byte, dom [32]byte) net.Conn {
		t.Helper()
		ephem, genErr := veil.GenerateX25519Key()
		if genErr != nil {
			t.Fatal(genErr)
		}
		var random [32]byte
		if _, rErr := rand.Read(random[:]); rErr != nil {
			t.Fatal(rErr)
		}
		const sni = "swcdn.apple.com"
		var mixedSalt [32]byte
		veil.MixPartitionSalt(&mixedSalt, random[:], dom)
		claims := veil.AuthClaims{
			Version:   veil.ProtocolVersion,
			ShortID:   sid,
			NetworkID: sharedNetID,
			Timestamp: uint32(now.Unix()),
		}
		token, _, sealErr := veil.SealAuthToken(ephem, serverPub, mixedSalt[:], []byte(sni), veil.LabelVTLSAuth, claims)
		if sealErr != nil {
			t.Fatal(sealErr)
		}
		var ephPub [32]byte
		copy(ephPub[:], ephem.PublicKey().Bytes())
		ch, buildErr := veil.BuildClientHello(veil.ClientHelloParams{
			SNI:             sni,
			Random:          random,
			LegacySessionID: token[:],
			KeyShareX25519:  ephPub,
		})
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		conn, dialErr := net.DialTimeout("tcp4", lnA.Addr().String(), 3*time.Second)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		rec := make([]byte, 5+len(ch))
		rec[0] = 0x16
		rec[1] = 0x03
		rec[2] = 0x01
		rec[3] = byte(len(ch) >> 8)
		rec[4] = byte(len(ch))
		copy(rec[5:], ch)
		if _, wErr := conn.Write(rec); wErr != nil {
			_ = conn.Close()
			t.Fatal(wErr)
		}
		return conn
	}

	acceptOne := func(ln net.Listener, label string) {
		t.Helper()
		ch := make(chan net.Conn, 1)
		go func() {
			c, aErr := ln.Accept()
			if aErr == nil {
				ch <- c
			}
		}()
		select {
		case c := <-ch:
			_ = c.Close()
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s to accept matching AuthDomain connection", label)
		}
	}

	cA := sendVTLSClientHello(srvKeyA.PublicKey(), sidA, domA)
	defer cA.Close()
	acceptOne(lnA, "VTLS partition A")

	cB := sendVTLSClientHello(srvKeyB.PublicKey(), sidB, domB)
	defer cB.Close()
	acceptOne(lnB, "VTLS partition B")

	// Mismatched AuthDomain (domC) with matching StaticKey, NetworkID, and
	// ShortID (sidB) must NOT route to lnB; it falls through to fallback (lnA).
	bAccepted := make(chan struct{}, 1)
	go func() {
		if c, aErr := lnB.Accept(); aErr == nil {
			_ = c.Close()
			bAccepted <- struct{}{}
		}
	}()
	cWrong := sendVTLSClientHello(srvKeyB.PublicKey(), sidB, domC)
	defer cWrong.Close()
	acceptOne(lnA, "VTLS fallback route for mismatched AuthDomain")
	select {
	case <-bAccepted:
		t.Fatal("VTLS partition B accepted connection with mismatched AuthDomain")
	default:
	}

	// --- UDP (VQUIC) dual-partition AuthDomain demux on identical netId + OS port ---
	udpEp := Endpoint{Network: "udp4", Address: "127.0.0.1:0"}
	sockA, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
		Endpoint:      udpEp,
		ShareGroup:    "vquic-partition-same-netid",
		Protocol:      UDPProtocolVQUIC,
		NetworkID:     sharedNetID,
		StaticPrivate: srvKeyA.Bytes(),
		ShortID:       sidA,
		AuthDomain:    domA,
		HasAuthDomain: true,
		Fallback:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()
	sockB, err := mux.ListenUDPRoute(ctx, UDPPortRoute{
		Endpoint:      udpEp,
		ShareGroup:    "vquic-partition-same-netid",
		Protocol:      UDPProtocolVQUIC,
		NetworkID:     sharedNetID,
		StaticPrivate: srvKeyB.Bytes(),
		ShortID:       sidB,
		AuthDomain:    domB,
		HasAuthDomain: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()

	// Send real VQUIC Initial flights over loopback UDP so the full
	// SharedPortMux async Initial reassembly + AuthDomain matching + fallback
	// dispatch pipeline is exercised end-to-end on the same netId and OS port.
	udpTarget := sockA.LocalAddr().(*net.UDPAddr)
	sendInitialFlight := func(serverPub []byte, sid [veil.ShortIDSize]byte, dom [32]byte) {
		t.Helper()
		_, flight, initErr := dataplanevquic.BuildClientInitial(dataplanevquic.ClientConfig{
			ServerStaticPublic: serverPub,
			ServerRouterHash:   foundation.Hash{1},
			NetworkID:          sharedNetID,
			ShortID:            sid,
			AuthDomain:         dom,
			HasAuthDomain:      true,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    bytes.Repeat([]byte("C"), 128),
			SignClientAuth:     func([]byte) ([]byte, error) { return make([]byte, 64), nil },
			Clock:              func() time.Time { return now },
		})
		if initErr != nil {
			t.Fatal(initErr)
		}
		cli, dialErr := net.DialUDP("udp4", nil, udpTarget)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer cli.Close()
		for _, pkt := range flight {
			if _, wErr := cli.Write(pkt); wErr != nil {
				t.Fatal(wErr)
			}
		}
	}
	readOneUDP := func(sock net.PacketConn, label string) {
		t.Helper()
		buf := make([]byte, 2048)
		_ = sock.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, _, rErr := sock.ReadFrom(buf); rErr != nil {
			t.Fatalf("expected %s to receive matching VQUIC Initial flight: %v", label, rErr)
		}
		// Drain remaining packet(s) from the 2-packet PQ Initial flight.
		_ = sock.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _, _ = sock.ReadFrom(buf)
	}

	sendInitialFlight(srvKeyA.PublicKey().Bytes(), sidA, domA)
	readOneUDP(sockA, "VQUIC partition A")

	sendInitialFlight(srvKeyB.PublicKey().Bytes(), sidB, domB)
	readOneUDP(sockB, "VQUIC partition B")

	// Mismatched AuthDomain (domC) with matching StaticKey, NetworkID, and
	// ShortID (sidB) must NOT route to sockB; it routes to fallback (sockA).
	sendInitialFlight(srvKeyB.PublicKey().Bytes(), sidB, domC)
	readOneUDP(sockA, "VQUIC fallback route for mismatched AuthDomain")
	bBuf := make([]byte, 2048)
	_ = sockB.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, rErr := sockB.ReadFrom(bBuf); rErr == nil {
		t.Fatalf("VQUIC partition B unexpectedly received %d bytes for mismatched AuthDomain", n)
	}
}
