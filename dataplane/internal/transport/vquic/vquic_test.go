package vquic

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

func TestVQUICInitialRFC9001ComplianceAndFullHandshakeWithKeyPhase(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("cafe0102")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_750_000_000, 0).UTC()
	clock := func() time.Time { return now }
	clientRI := bytes.Repeat([]byte("C"), 400)
	serverRI := bytes.Repeat([]byte("S"), 400)

	clientHS, clientInitials, err := BuildClientInitial(ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		NetworkID:          77,
		ShortID:            shortID,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    clientRI,
		Clock:              clock,
	})
	if err != nil {
		t.Fatalf("BuildClientInitial: %v", err)
	}
	defer clientHS.Wipe()

	// Verify strict Chrome 158 + RFC 9000 / RFC 9001 wire compliance on the Initial flight.
	if len(clientInitials) != 2 {
		t.Fatalf("client Initial packet count = %d, want 2 (Chrome 158 2x 1250B flight)", len(clientInitials))
	}
	for i, pkt := range clientInitials {
		if len(pkt) != ChromeInitialBytes {
			t.Fatalf("client Initial[%d] length = %d, want %d", i, len(pkt), ChromeInitialBytes)
		}
		pktType, version, dcid, scid, ok := PeekLongHeader(pkt)
		if !ok || pktType != PacketTypeInitial || version != QUICVersion1 || len(dcid) != ConnIDLen || len(scid) != 0 {
			t.Fatalf("LongHeader[%d] = ok:%t type:%d ver:%#x dcid:%d scid:%d", i, ok, pktType, version, len(dcid), len(scid))
		}
	}
	// Public RFC 9001 Initial keys must reassemble ClientHello and show empty legacy_session_id (Section 8.4).
	asm := NewInitialAssembler()
	if res := asm.Push(clientInitials[0], now); res.Status != InitialAssemblyPending {
		t.Fatalf("InitialAssembler packet[0] status = %v, want Pending", res.Status)
	}
	res := asm.Push(clientInitials[1], now)
	if res.Status != InitialAssemblyComplete {
		t.Fatalf("InitialAssembler packet[1] status = %v, want Complete", res.Status)
	}
	parsedCH := res.Parsed
	if len(parsedCH.LegacySessionID) != 0 {
		t.Fatalf("QUIC ClientHello legacy_session_id len = %d, want 0 (RFC 9001 Section 8.4)", len(parsedCH.LegacySessionID))
	}
	if parsedCH.SNI != "fonts.gstatic.com" || len(parsedCH.QUICTransportParams) == 0 {
		t.Fatalf("QUIC ClientHello SNI=%q transportParams=%d", parsedCH.SNI, len(parsedCH.QUICTransportParams))
	}

	// Server accepts Client Initial flight and sends coalesced Initial + Handshake.
	replay := veil.NewReplayRing()
	serverCfg := ServerConfig{
		StaticPrivate:   serverStatic.Bytes(),
		NetworkID:       77,
		ShortID:         shortID,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		LocalRouterInfo: serverRI,
		Replay:          replay,
		Clock:           clock,
	}
	serverHS, serverFlight, sni, err := AcceptClientInitialPackets(clientInitials, serverCfg)
	if err != nil {
		t.Fatalf("AcceptClientInitialPackets: %v", err)
	}
	defer serverHS.Wipe()
	defer serverHS.Client1RTT.Wipe()
	defer serverHS.Server1RTT.Wipe()
	if sni != "fonts.gstatic.com" {
		t.Fatalf("parsed SNI = %q, want fonts.gstatic.com", sni)
	}

	// Replaying the exact same Initial must trigger ErrFallbackProbe.
	if _, _, _, replayErr := AcceptClientInitialPackets(clientInitials, serverCfg); !errors.Is(replayErr, ErrFallbackProbe) {
		t.Fatalf("replayed Initial err = %v, want ErrFallbackProbe", replayErr)
	}

	// Client validates coalesced server flight and produces Handshake(Finished) + 1-RTT(RouterInfo).
	clientFin, clientSend1RTT, clientRecv1RTT, peerDCID, err := clientHS.ProcessServerFlight(serverFlight)
	if err != nil {
		t.Fatalf("ProcessServerFlight: %v", err)
	}
	defer clientSend1RTT.Wipe()
	defer clientRecv1RTT.Wipe()

	serverReply, gotClientRI, err := serverHS.ProcessClientFinished(clientFin)
	if err != nil {
		t.Fatalf("ProcessClientFinished: %v", err)
	}
	if !bytes.Equal(gotClientRI, clientRI) {
		t.Fatal("server received mismatched client RouterInfo")
	}

	// Client opens server's 1-RTT reply (0-byte DCID matching Chrome SCID=0) containing RouterInfo + ACK.
	_, _, replyPlain, err := OpenShortHeaderPacketWithDCIDLen(serverReply, clientHS.LocalSCIDLen(), clientRecv1RTT, func(bool) *PacketCipher { return clientRecv1RTT }, 0)
	if err != nil {
		t.Fatalf("client open server 1-RTT reply: %v", err)
	}
	replyFrames, err := ParseFrames(replyPlain)
	if err != nil || !replyFrames.HasACK || len(replyFrames.RouterInfos) != 1 || !bytes.Equal(replyFrames.RouterInfos[0], serverRI) {
		t.Fatalf("server 1-RTT reply frames = %+v err=%v", replyFrames, err)
	}

	// Test 1-RTT I2NP delivery + RFC 9001 Key Phase update (0 -> 1) mid-session!
	nextClientSend, err := clientSend1RTT.NextKeyPhase()
	if err != nil {
		t.Fatal(err)
	}
	defer nextClientSend.Wipe()
	nextServerRecv, err := serverHS.Client1RTT.NextKeyPhase()
	if err != nil {
		t.Fatal(err)
	}
	defer nextServerRecv.Wipe()

	payload := AppendI2NPSingleFrame(nil, []byte("vquic-key-phase"))
	pkt1, err := BuildShortHeaderPacket(peerDCID, 1, true, payload, nextClientSend)
	if err != nil {
		t.Fatal(err)
	}
	gotDCID, gotPN, gotKP, gotPlain, err := OpenShortHeaderPacket(pkt1, serverHS.Client1RTT, func(kp bool) *PacketCipher {
		if kp == nextServerRecv.KeyPhase() {
			return nextServerRecv
		}
		return serverHS.Client1RTT
	}, 0)
	if err != nil || gotDCID != peerDCID || gotPN != 1 || !gotKP {
		t.Fatalf("KeyPhase 1-RTT open: dcidMatch=%t pn=%d kp=%t err=%v", gotDCID == peerDCID, gotPN, gotKP, err)
	}
	frames, err := ParseFrames(gotPlain)
	if err != nil || len(frames.I2NPSingles) != 1 || string(frames.I2NPSingles[0]) != "vquic-key-phase" {
		t.Fatalf("KeyPhase I2NP frames = %+v err=%v", frames, err)
	}
}

func TestVQUICRejectsTamperedDCIDNonEmptySessionIDAndForwardsFallbackProbe(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("11223344")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_750_000_000, 0).UTC()
	serverCfg := ServerConfig{
		StaticPrivate:   serverStatic.Bytes(),
		NetworkID:       77,
		ShortID:         shortID,
		LocalRouterInfo: []byte("server-ri"),
		Replay:          veil.NewReplayRing(),
		Clock:           func() time.Time { return now },
	}

	// 1. Forge an Initial with a non-empty legacy_session_id (violates RFC 9001 Section 8.4).
	var fakeDCID [ConnIDLen]byte
	var fakeRand, fakeKey, fakeSess [32]byte
	_, _ = rand.Read(fakeDCID[:])
	_, _ = rand.Read(fakeRand[:])
	_, _ = rand.Read(fakeKey[:])
	_, _ = rand.Read(fakeSess[:])
	badCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:             "fonts.gstatic.com",
		ALPN:            []string{"h3"},
		Random:          fakeRand,
		LegacySessionID: fakeSess[:],
		KeyShareX25519:  fakeKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	cInit, _, err := DeriveInitialCiphers(fakeDCID[:])
	if err != nil {
		t.Fatal(err)
	}
	defer cInit.Wipe()
	probeDatagram, err := BuildLongHeaderPacket(PacketTypeInitial, fakeDCID[:], nil, nil, 0, AppendCryptoFrame(nil, 0, badCH), cInit, MinInitialBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, acceptErr := AcceptClientInitial(probeDatagram, serverCfg); !errors.Is(acceptErr, ErrFallbackProbe) {
		t.Fatalf("non-empty legacy_session_id err = %v, want ErrFallbackProbe", acceptErr)
	}

	// 1b. Re-encrypting a valid ClientHello under a tampered DCID must also fail auth binding.
	validHS, validInitials, err := BuildClientInitial(ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		NetworkID:          77,
		ShortID:            shortID,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    []byte("client-ri"),
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer validHS.Wipe()
	_, _, origDCID, origSCID, ok := PeekLongHeader(validInitials[0])
	if !ok {
		t.Fatal("PeekLongHeader failed on valid Initial")
	}
	origInitCipher, _, err := DeriveInitialCiphers(origDCID)
	if err != nil {
		t.Fatal(err)
	}
	defer origInitCipher.Wipe()
	tamperedDCID := append([]byte(nil), origDCID...)
	tamperedDCID[0] ^= 0xff
	tamperedCipher, _, err := DeriveInitialCiphers(tamperedDCID)
	if err != nil {
		t.Fatal(err)
	}
	defer tamperedCipher.Wipe()
	tamperedInitials := make([][]byte, 0, len(validInitials))
	for i, pkt := range validInitials {
		_, _, _, pn, origPlain, _, openErr := OpenLongHeaderPacket(pkt, origInitCipher)
		if openErr != nil {
			t.Fatalf("OpenLongHeaderPacket[%d]: %v", i, openErr)
		}
		reenc, buildErr := BuildLongHeaderPacket(PacketTypeInitial, tamperedDCID, origSCID, nil, pn, origPlain, tamperedCipher, ChromeInitialBytes)
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		tamperedInitials = append(tamperedInitials, reenc)
	}
	if _, _, _, tamperErr := AcceptClientInitialPackets(tamperedInitials, serverCfg); !errors.Is(tamperErr, ErrFallbackProbe) {
		t.Fatalf("DCID-tampered Initial err = %v, want ErrFallbackProbe", tamperErr)
	}

	// 2. UDP fallback proxy relays unauthenticated probe datagram verbatim to mock HTTP/3 target.
	mockTarget, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer mockTarget.Close()
	const mockReply = "mock-http3-initial-response"
	go func() {
		buf := make([]byte, 2048)
		n, remote, readErr := mockTarget.ReadFromUDP(buf)
		if readErr == nil && bytes.Equal(buf[:n], probeDatagram) {
			_, _ = mockTarget.WriteToUDP([]byte(mockReply), remote)
		}
	}()

	proxy := NewUDPFallbackProxy(8, 2*time.Second, nil)
	defer proxy.Close()
	gotReply := make(chan []byte, 1)
	src := netip.MustParseAddrPort("198.51.100.5:41234")
	if err := proxy.Forward(t.Context(), src, mockTarget.LocalAddr().String(), probeDatagram, func(to netip.AddrPort, resp []byte) {
		if to == src {
			gotReply <- resp
		}
	}); err != nil {
		t.Fatalf("UDPFallbackProxy.Forward: %v", err)
	}
	select {
	case resp := <-gotReply:
		if string(resp) != mockReply {
			t.Fatalf("UDP fallback reply = %q, want %q", string(resp), mockReply)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UDP fallback reply")
	}
}

func TestVQUICProbeClientInitialAndFallbackAntiAmplification(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("0102030405060708")
	if err != nil {
		t.Fatal(err)
	}
	clientHS, initPkts, err := BuildClientInitial(ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		NetworkID:          105,
		ShortID:            shortID,
		SNI:                "cdn.kernel.org",
		LocalRouterInfo:    []byte("client-ri"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clientHS.Wipe()

	asm := NewInitialAssembler()
	var res InitialAssemblyResult
	for _, p := range initPkts {
		res = asm.Push(p, time.Now())
	}
	if res.Status != InitialAssemblyComplete {
		t.Fatalf("InitialAssembler status = %v, want Complete", res.Status)
	}
	if res.SCIDLen != 0 || res.Parsed.SNI != "cdn.kernel.org" || res.DCID == ([ConnIDLen]byte{}) {
		t.Fatalf("InitialAssembler mismatch: scidLen=%d sni=%q dcid=%x", res.SCIDLen, res.Parsed.SNI, res.DCID)
	}

	// Verify 3x anti-amplification: 200B inbound permits <= 600B outbound even if upstream blasts 6x500B.
	mockTarget, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer mockTarget.Close()
	go func() {
		buf := make([]byte, 2048)
		_, remote, readErr := mockTarget.ReadFromUDP(buf)
		if readErr != nil {
			return
		}
		chunk := bytes.Repeat([]byte("A"), 500)
		for range 6 {
			_, _ = mockTarget.WriteToUDP(chunk, remote)
		}
	}()

	limiter := veil.NewFallbackLimiter(veil.FallbackPolicy{
		BurstBytes:             4096,
		SlowRateBytesPerSec:    64 << 10,
		HardMaxBytes:           8192,
		MaxDuration:            5 * time.Second,
		GlobalRateBytesPerSec:  128 << 10,
		MaxConcurrentPerSubnet: 2,
		MaxGlobalConcurrent:    8,
		UDPMaxPackets:          10,
		UDPMaxAmplification:    3,
	}, nil)
	proxy := NewUDPFallbackProxyWithLimiter(8, 2*time.Second, nil, limiter)
	defer proxy.Close()

	replies := make(chan int, 8)
	src := netip.MustParseAddrPort("198.51.100.9:51234")
	if err := proxy.Forward(t.Context(), src, mockTarget.LocalAddr().String(), make([]byte, 200), func(_ netip.AddrPort, resp []byte) {
		replies <- len(resp)
	}); err != nil {
		t.Fatalf("UDPFallbackProxy.Forward: %v", err)
	}
	totalOut := 0
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case n := <-replies:
			totalOut += n
		case <-timer.C:
			if totalOut == 0 || totalOut > 600 {
				t.Fatalf("UDP fallback emitted %d bytes for 200B inbound, want 1..600 (3x anti-amplification)", totalOut)
			}
			return
		}
	}
}

func TestVQUICRangeACKAdaptivePNAndMultiFramePacking(t *testing.T) {
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	cSend, err := NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cSend.Wipe()
	cRecv, err := NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cRecv.Wipe()

	var dcid [ConnIDLen]byte
	_, _ = rand.Read(dcid[:])

	ranges := []ACKRange{
		{Start: 500, End: 540},
		{Start: 420, End: 498},
		{Start: 100, End: 100},
	}
	var payload []byte
	payload = AppendACKRanges(payload, 1200, ranges)
	payload = AppendI2NPSingleFrame(payload, []byte("single-a"))
	payload = AppendI2NPSingleFrame(payload, []byte("single-b"))
	payload = AppendI2NPFragFrame(payload, I2NPChunk{
		MsgID:    99,
		TotalLen: 2000,
		Offset:   0,
		Data:     bytes.Repeat([]byte("F"), 64),
	})

	// Test 4-byte PN encoding for large PN windows.
	pn := uint64(0x00123456)
	if pnLen := ChoosePNLen(pn, 0); pnLen != 4 {
		t.Fatalf("ChoosePNLen = %d, want 4", pnLen)
	}
	wire := make([]byte, 0, 1500)
	wire, err = BuildShortHeaderPacketTo(wire, dcid, pn, 4, true, payload, cSend)
	if err != nil {
		t.Fatal(err)
	}
	gotDCID, gotPN, _, opened, err := OpenShortHeaderPacketInPlace(wire, cRecv, func(bool) *PacketCipher { return cRecv }, pn-20_000)
	if err != nil || gotDCID != dcid || gotPN != pn {
		t.Fatalf("OpenShortHeaderPacketInPlace: dcidMatch=%t pn=%#x want=%#x err=%v", gotDCID == dcid, gotPN, pn, err)
	}
	var parsed ParsedFrames
	if err := ParseFramesInto(opened, &parsed, false); err != nil {
		t.Fatal(err)
	}
	if !parsed.HasACK || parsed.ACKLargest != 540 || parsed.ACKDelayMicros != 1200 || len(parsed.ACKRanges) != 3 {
		t.Fatalf("ACK parsed = %+v", parsed)
	}
	for i, want := range ranges {
		if parsed.ACKRanges[i] != want {
			t.Fatalf("ACKRange[%d] = %+v, want %+v", i, parsed.ACKRanges[i], want)
		}
	}
	if len(parsed.I2NPSingles) != 2 || string(parsed.I2NPSingles[0]) != "single-a" || string(parsed.I2NPSingles[1]) != "single-b" {
		t.Fatalf("I2NPSingles = %q", parsed.I2NPSingles)
	}
	if len(parsed.I2NPChunks) != 1 || parsed.I2NPChunks[0].MsgID != 99 || len(parsed.I2NPChunks[0].Data) != 64 {
		t.Fatalf("I2NPChunks = %+v", parsed.I2NPChunks)
	}
}

func BenchmarkVQUICShortHeaderSeal(b *testing.B) {
	for _, tc := range []struct {
		name  string
		suite uint16
	}{
		{name: "AES128GCM", suite: veil.CipherSuiteAES128GCM},
		{name: "ChaCha20Poly1305", suite: veil.CipherSuiteChaCha20Poly1305},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var secret [32]byte
			for i := range secret {
				secret[i] = byte(i + 1)
			}
			cipher, err := NewPacketCipher(tc.suite, secret, false)
			if err != nil {
				b.Fatal(err)
			}
			defer cipher.Wipe()
			var dcid [ConnIDLen]byte
			payload := AppendI2NPSingleFrame(nil, make([]byte, 1024))
			dst := make([]byte, 0, 1500)
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				var sealErr error
				dst, sealErr = BuildShortHeaderPacketTo(dst[:0], dcid, uint64(i), 2, false, payload, cipher)
				if sealErr != nil {
					b.Fatal(sealErr)
				}
			}
		})
	}
}

func TestVQUICAppendACKRangesPrecomputesUsableCount(t *testing.T) {
	// Second range overlaps/is adjacent to first (prevSmallest=50 < 49+2), so only 1 range is usable.
	ranges := []ACKRange{
		{Start: 50, End: 60},
		{Start: 40, End: 49},
		{Start: 10, End: 20},
	}
	encoded := AppendACKRanges(nil, 800, ranges)
	parsed, err := ParseFrames(encoded)
	if err != nil {
		t.Fatalf("ParseFrames failed on truncated ACK range sequence: %v", err)
	}
	if !parsed.HasACK || len(parsed.ACKRanges) != 1 || parsed.ACKRanges[0] != ranges[0] {
		t.Fatalf("parsed ACKRanges = %+v, want [%+v]", parsed.ACKRanges, ranges[0])
	}
}

func TestVQUICPacketBoundsCryptoOffsetAndWipeSafety(t *testing.T) {
	// ExtractCryptoData rejects non-zero / non-contiguous CRYPTO offsets.
	badOffset := AppendCryptoFrame(nil, 4, []byte("hello"))
	if _, err := ExtractCryptoData(badOffset); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("ExtractCryptoData(offset=4) = %v, want ErrMalformedPacket", err)
	}
	gapCrypto := AppendCryptoFrame(nil, 0, []byte("ab"))
	gapCrypto = AppendCryptoFrame(gapCrypto, 5, []byte("cd"))
	if _, err := ExtractCryptoData(gapCrypto); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("ExtractCryptoData(gap) = %v, want ErrMalformedPacket", err)
	}

	// OpenLongHeaderPacket rejects huge 62-bit varint pktLen without integer overflow or panic.
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	aesCipher, err := NewAESPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	chachaCipher, err := NewChaChaPacketCipher(secret, false)
	if err != nil {
		t.Fatal(err)
	}

	var hugePkt []byte
	hugePkt = append(hugePkt, 0xc1) // Initial, 2-byte PN
	hugePkt = binary.BigEndian.AppendUint32(hugePkt, QUICVersion1)
	hugePkt = append(hugePkt, 8)
	hugePkt = append(hugePkt, make([]byte, 8)...)
	hugePkt = append(hugePkt, 8)
	hugePkt = append(hugePkt, make([]byte, 8)...)
	hugePkt = append(hugePkt, 0)                   // tokenLen=0
	hugePkt = AppendVarInt(hugePkt, (1<<62)-1)     // huge pktLen
	hugePkt = append(hugePkt, make([]byte, 32)...) // trailing bytes
	if _, _, _, _, _, _, err := OpenLongHeaderPacket(hugePkt, aesCipher); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("OpenLongHeaderPacket(huge pktLen) = %v, want ErrMalformedPacket", err)
	}

	// Wiped AES and ChaCha PacketCiphers must cleanly reject all operations without panicking.
	var dcid [ConnIDLen]byte
	for _, tc := range []struct {
		name   string
		cipher *PacketCipher
	}{
		{name: "AES", cipher: aesCipher},
		{name: "ChaCha", cipher: chachaCipher},
	} {
		tc.cipher.Wipe()
		if tc.cipher.aead != nil || tc.cipher.hpBlock != nil {
			t.Fatalf("%s Wipe left non-nil cipher state", tc.name)
		}
		if _, err := tc.cipher.NextKeyPhase(); !errors.Is(err, ErrDecryptFailed) {
			t.Fatalf("%s NextKeyPhase after Wipe = %v, want ErrDecryptFailed", tc.name, err)
		}
		if _, err := tc.cipher.HeaderMask([HeaderSampleBytes]byte{}); !errors.Is(err, ErrClosed) {
			t.Fatalf("%s HeaderMask after Wipe = %v, want ErrClosed", tc.name, err)
		}
		if _, err := BuildLongHeaderPacket(PacketTypeInitial, dcid[:], dcid[:], nil, 0, []byte("x"), tc.cipher, 0); !errors.Is(err, ErrClosed) {
			t.Fatalf("%s BuildLongHeaderPacket after Wipe = %v, want ErrClosed", tc.name, err)
		}
		if _, err := BuildShortHeaderPacketTo(nil, dcid, 0, 2, false, []byte("x"), tc.cipher); !errors.Is(err, ErrClosed) {
			t.Fatalf("%s BuildShortHeaderPacketTo after Wipe = %v, want ErrClosed", tc.name, err)
		}
	}

	// Handshake state Wipe must nil sensitive pointers and clear hashes.
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	clientHS, clientInits, err := BuildClientInitial(ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		NetworkID:          77,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    []byte("cli-ri"),
	})
	if err != nil {
		t.Fatal(err)
	}
	serverHS, _, _, err := AcceptClientInitialPackets(clientInits, ServerConfig{
		StaticPrivate:   serverStatic.Bytes(),
		NetworkID:       77,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		LocalRouterInfo: []byte("srv-ri"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer serverHS.Client1RTT.Wipe()
	defer serverHS.Server1RTT.Wipe()

	clientHS.Wipe()
	if clientHS.serverInit != nil || clientHS.eph != nil || clientHS.transcript != nil {
		t.Fatal("ClientHandshakeState.Wipe retained references")
	}
	if _, _, _, _, err := clientHS.ProcessServerFlight(clientInits[0]); !errors.Is(err, ErrHandshake) {
		t.Fatalf("ProcessServerFlight after Wipe = %v, want ErrHandshake", err)
	}

	serverHS.Wipe()
	if serverHS.ClientHS != nil || serverHS.serverFinHash != ([32]byte{}) {
		t.Fatal("ServerHandshakeState.Wipe retained references or serverFinHash")
	}
	if _, _, err := serverHS.ProcessClientFinished(clientInits[0]); !errors.Is(err, ErrHandshake) {
		t.Fatalf("ProcessClientFinished after Wipe = %v, want ErrHandshake", err)
	}
}

func TestVQUICUDPFallbackProxyEvictionWakesPacedReadLoop(t *testing.T) {
	// Use in-memory net.Pipe upstream connections and a slow Gear-2 pacing rate
	// so slot 1 blocks in readLoop's pacing timer, then evict slot 1 by forwarding
	// from a second source with maxProxies=1.
	limiter := veil.NewFallbackLimiter(veil.FallbackPolicy{
		BurstBytes:             10,
		SlowRateBytesPerSec:    1, // 1 B/s -> 50B reply forces multi-second pacing timer
		HardMaxBytes:           4096,
		MaxDuration:            30 * time.Second,
		GlobalRateBytesPerSec:  64 << 10,
		MaxConcurrentPerSubnet: 4,
		MaxGlobalConcurrent:    4,
		UDPMaxPackets:          10,
		UDPMaxAmplification:    3,
	}, nil)

	evictedReadDone := make(chan struct{})
	dialCount := 0
	var peerConns []net.Conn
	proxy := NewUDPFallbackProxyWithLimiter(1, 30*time.Second, func(context.Context, string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		dialCount++
		peerConns = append(peerConns, c2)
		if dialCount == 1 {
			go func() {
				defer close(evictedReadDone)
				buf := make([]byte, 256)
				if _, err := c2.Read(buf); err == nil {
					// Send a reply that exceeds BurstBytes (10B) to enter Gear-2 pacing timer.
					_, _ = c2.Write(bytes.Repeat([]byte("R"), 50))
				}
				// Wait until eviction closes c1.
				_, _ = c2.Read(buf)
			}()
		} else {
			go func() {
				buf := make([]byte, 256)
				for {
					if _, err := c2.Read(buf); err != nil {
						return
					}
				}
			}()
		}
		return c1, nil
	}, limiter)
	defer func() {
		_ = proxy.Close()
		for _, c := range peerConns {
			_ = c.Close()
		}
	}()

	src1 := netip.MustParseAddrPort("198.51.100.1:40001")
	src2 := netip.MustParseAddrPort("198.51.100.2:40002")
	if err := proxy.Forward(t.Context(), src1, "fallback.invalid:443", make([]byte, 100), nil); err != nil {
		t.Fatalf("Forward(src1): %v", err)
	}
	if err := proxy.Forward(t.Context(), src2, "fallback.invalid:443", make([]byte, 100), nil); err != nil {
		t.Fatalf("Forward(src2): %v", err)
	}

	select {
	case <-evictedReadDone:
	case <-time.After(3 * time.Second):
		t.Fatal("evicted slot connection was not closed promptly")
	}

	closed := make(chan struct{})
	go func() {
		_ = proxy.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("UDPFallbackProxy.Close hung waiting for evicted slot's paced readLoop")
	}
}

func TestUDPFallbackProxyEmptyTargetReusesExistingSlotOnly(t *testing.T) {
	var dials int
	var peerConns []net.Conn
	received := make(chan string, 4)
	proxy := NewUDPFallbackProxy(4, 5*time.Second, func(context.Context, string) (net.Conn, error) {
		dials++
		c1, c2 := net.Pipe()
		peerConns = append(peerConns, c2)
		go func() {
			buf := make([]byte, 256)
			for {
				n, err := c2.Read(buf)
				if err != nil {
					return
				}
				received <- string(buf[:n])
			}
		}()
		return c1, nil
	})
	defer func() {
		_ = proxy.Close()
		for _, c := range peerConns {
			_ = c.Close()
		}
	}()

	src := netip.MustParseAddrPort("198.51.100.9:51234")
	// Empty target with no active slot must never dial a new upstream socket.
	if err := proxy.Forward(t.Context(), src, "", []byte("unsolicited-short-hdr"), nil); err != nil {
		t.Fatalf("Forward(empty target, no slot) err = %v", err)
	}
	if dials != 0 || proxy.HasFlow(src) {
		t.Fatalf("empty target opened slot: dials=%d hasFlow=%t", dials, proxy.HasFlow(src))
	}

	// Open slot via non-empty target, then verify empty target reuses it.
	if err := proxy.Forward(t.Context(), src, "fallback.invalid:443", []byte("initial"), nil); err != nil {
		t.Fatalf("Forward(initial) err = %v", err)
	}
	if dials != 1 || !proxy.HasFlow(src) {
		t.Fatalf("expected active slot after initial: dials=%d hasFlow=%t", dials, proxy.HasFlow(src))
	}
	if err := proxy.Forward(t.Context(), src, "", []byte("followup-handshake"), nil); err != nil {
		t.Fatalf("Forward(followup) err = %v", err)
	}
	if dials != 1 {
		t.Fatalf("empty target opened extra dial: dials=%d, want 1", dials)
	}
	for _, want := range []string{"initial", "followup-handshake"} {
		select {
		case got := <-received:
			if got != want {
				t.Fatalf("upstream received %q, want %q", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %q", want)
		}
	}

	// Once upstream closes and slot is removed, empty target must never re-open.
	_ = peerConns[0].Close()
	deadline := time.Now().Add(2 * time.Second)
	for proxy.HasFlow(src) && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if proxy.HasFlow(src) {
		t.Fatal("slot did not close after upstream peer close")
	}
	if err := proxy.Forward(t.Context(), src, "", []byte("late-followup"), nil); err != nil {
		t.Fatalf("Forward(late followup) err = %v", err)
	}
	if dials != 1 {
		t.Fatalf("empty target reopened closed slot: dials=%d, want 1", dials)
	}
}

func TestVQUICRejectsUnexpectedMLKEMServerHello(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_750_000_000, 0).UTC()
	cliState, _, err := BuildClientInitial(ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		NetworkID:          77,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    bytes.Repeat([]byte("C"), 128),
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("BuildClientInitial: %v", err)
	}
	defer cliState.Wipe()

	serverEph, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	var srvRand [32]byte
	_, _ = rand.Read(srvRand[:])
	forgedShare := make([]byte, mlkem.CiphertextSize768+32)
	_, _ = rand.Read(forgedShare[:mlkem.CiphertextSize768])
	copy(forgedShare[mlkem.CiphertextSize768:], serverEph.PublicKey().Bytes())
	shMsg := veil.BuildServerHelloWithKeyShare(srvRand, nil, veil.CipherSuiteAES128GCM, veil.GroupX25519MLKEM768, forgedShare)

	var srvSCID [ConnIDLen]byte
	_, _ = rand.Read(srvSCID[:])
	forgedInit, err := BuildLongHeaderPacket(PacketTypeInitial, cliState.scid[:cliState.scidLen], srvSCID[:], nil, 1, AppendCryptoFrame(nil, 0, shMsg), cliState.serverInit, 0)
	if err != nil {
		t.Fatalf("BuildLongHeaderPacket: %v", err)
	}
	if _, _, _, _, err := cliState.ProcessServerFlight(forgedInit); !errors.Is(err, ErrHandshake) {
		t.Fatalf("ProcessServerFlight(unexpected 0x11ec) err = %v, want ErrHandshake", err)
	}
}
