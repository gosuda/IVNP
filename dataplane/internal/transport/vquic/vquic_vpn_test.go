package vquic

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

func extractNonGREASECipherSuites(chWire []byte) []uint16 {
	if len(chWire) < 4+2+32+1 {
		return nil
	}
	pos := 4 + 2 + 32
	sidLen := int(chWire[pos])
	pos += 1 + sidLen
	if pos+2 > len(chWire) {
		return nil
	}
	csLen := int(binary.BigEndian.Uint16(chWire[pos : pos+2]))
	pos += 2
	if pos+csLen > len(chWire) || csLen%2 != 0 {
		return nil
	}
	var suites []uint16
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(chWire[pos+i : pos+i+2])
		if cs&0x0f0f == 0x0a0a && cs>>8 == cs&0xff {
			continue
		}
		suites = append(suites, cs)
	}
	return suites
}

func testVPNVQUICAuthPair(t *testing.T) ([32]byte, veil.ClientAuthSigner, veil.ClientAuthVerifier) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var serverHash [32]byte
	_, _ = rand.Read(serverHash[:])
	sign := func(preimage []byte) ([]byte, error) {
		return ed25519.Sign(priv, preimage), nil
	}
	verify := func(_, preimage, sig []byte) error {
		if !ed25519.Verify(pub, preimage, sig) {
			return veil.ErrClientAuth
		}
		return nil
	}
	return serverHash, sign, verify
}

func TestVQUICChaCha20FourQuadrantsAndJA4Invariance(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("cafe0102")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	clientRI := bytes.Repeat([]byte("C"), 400)
	serverRI := bytes.Repeat([]byte("S"), 400)
	serverHash, signAuth, verifyAuth := testVPNVQUICAuthPair(t)

	extractCipherSuites := func(prefer bool) []uint16 {
		hs, initials, buildErr := BuildClientInitial(ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    clientRI,
			SignClientAuth:     signAuth,
			Clock:              clock,
			PreferChaCha20:     prefer,
		})
		if buildErr != nil {
			t.Fatalf("BuildClientInitial: %v", buildErr)
		}
		defer hs.Wipe()
		asm := NewInitialAssembler()
		var res InitialAssemblyResult
		for _, pkt := range initials {
			res = asm.Push(netip.AddrPort{}, pkt, now)
		}
		if res.Status != InitialAssemblyComplete {
			t.Fatalf("InitialAssembler status = %v, want Complete", res.Status)
		}
		return extractNonGREASECipherSuites(res.ClientHello)
	}
	if !slices.Equal(extractCipherSuites(false), extractCipherSuites(true)) {
		t.Fatal("VQUIC ClientHello cipher suites changed when PreferChaCha20 toggled")
	}

	hwAES := veil.HasHardwareAES()
	for _, clientPrefer := range []bool{false, true} {
		for _, serverPrefer := range []bool{false, true} {
			wantSuite := veil.CipherSuiteAES128GCM
			if !hwAES || clientPrefer || serverPrefer {
				wantSuite = veil.CipherSuiteChaCha20Poly1305
			}
			cliHS, initials, buildErr := BuildClientInitial(ClientConfig{
				ServerStaticPublic: serverStatic.PublicKey().Bytes(),
				ServerRouterHash:   serverHash,
				NetworkID:          77,
				ShortID:            shortID,
				SNI:                "fonts.gstatic.com",
				LocalRouterInfo:    clientRI,
				SignClientAuth:     signAuth,
				Clock:              clock,
				PreferChaCha20:     clientPrefer,
				RequestDatagram:    true,
			})
			if buildErr != nil {
				t.Fatalf("BuildClientInitial: %v", buildErr)
			}
			defer cliHS.Wipe()
			srvHS, srvFlight, _, acceptErr := AcceptClientInitialPackets(initials, ServerConfig{
				StaticPrivate:   serverStatic.Bytes(),
				NetworkID:       77,
				ShortID:         shortID,
				AllowedSNIs:     []string{"fonts.gstatic.com"},
				LocalRouterInfo: serverRI,
				LocalRouterHash: serverHash,
				Replay:          veil.NewReplayRing(),
				Clock:           clock,
				PreferChaCha20:  serverPrefer,
			})
			if acceptErr != nil {
				t.Fatalf("AcceptClientInitialPackets: %v", acceptErr)
			}
			defer srvHS.Wipe()
			defer srvHS.Client1RTT.Wipe()
			defer srvHS.Server1RTT.Wipe()
			fin, cSend, cRecv, _ := feedVQUICServerFlight(t, cliHS, srvFlight)
			defer cSend.Wipe()
			defer cRecv.Wipe()
			if cliHS.NegotiatedCipherSuite() != wantSuite || srvHS.NegotiatedCipherSuite != wantSuite {
				t.Fatalf("c(%t)/s(%t): cli=%#04x srv=%#04x want=%#04x",
					clientPrefer, serverPrefer, cliHS.NegotiatedCipherSuite(), srvHS.NegotiatedCipherSuite, wantSuite)
			}
			if ackPkt, _, finErr := srvHS.ProcessClientFinishedWithRemote(fin, netip.MustParseAddrPort("198.51.100.10:44321"), true, verifyAuth, nil); finErr != nil {
				t.Fatalf("ProcessClientFinishedWithRemote: %v", finErr)
			} else if len(ackPkt) == 0 {
				t.Fatal("expected non-empty post-PoP 1-RTT packet with FrameObservedAddr")
			}
		}
	}
}

func TestVQUICFrameDatagramParsingBoundsAndNegotiation(t *testing.T) {
	// 1. AppendDatagramFrame + trailing FramePadding round-trip.
	msgA := bytes.Repeat([]byte("A"), 24)
	msgB := bytes.Repeat([]byte("B"), 1411) // 1280B IPv6 + 131B zero-hop Protocol 241 I2NP
	var body []byte
	body = AppendDatagramFrame(body, msgA)
	body = AppendDatagramFrame(body, msgB)
	body = append(body, make([]byte, 32)...) // trailing FramePadding (0x00)
	var parsed ParsedFrames
	if err := ParseFramesInto(body, &parsed, false); err != nil {
		t.Fatalf("ParseFramesInto(0x31 + padding): %v", err)
	}
	if len(parsed.Datagrams) != 2 || !bytes.Equal(parsed.Datagrams[0], msgA) || !bytes.Equal(parsed.Datagrams[1], msgB) {
		t.Fatalf("parsed datagrams mismatch: count=%d", len(parsed.Datagrams))
	}

	// 2. FrameDatagramNoLen (0x30) consumes remainder of packet.
	rawNoLen := append([]byte{FrameDatagramNoLen}, msgA...)
	if err := ParseFramesInto(rawNoLen, &parsed, false); err != nil {
		t.Fatalf("ParseFramesInto(0x30): %v", err)
	}
	if len(parsed.Datagrams) != 1 || !bytes.Equal(parsed.Datagrams[0], msgA) {
		t.Fatalf("0x30 parsed datagrams = %d", len(parsed.Datagrams))
	}

	// 3. Reject datagram shorter than 9B I2NP header.
	shortFrame := AppendDatagramFrame(nil, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err := ParseFramesInto(shortFrame, &parsed, false); err == nil {
		t.Fatal("expected error for <9B datagram payload")
	}

	// 4. Reject >32 datagrams in a single packet.
	var tooMany []byte
	validItem := bytes.Repeat([]byte("X"), 9)
	for range 33 {
		tooMany = AppendDatagramFrame(tooMany, validItem)
	}
	if err := ParseFramesInto(tooMany, &parsed, false); err == nil {
		t.Fatal("expected error for >32 datagrams per packet")
	}

	// 5. In-band capability negotiation: RequestDatagram=true sets
	// ClientSupportsDatagram on server and ObservedAddrFlagDatagram in server's
	// post-PoP 1-RTT FrameObservedAddr; RequestDatagram=false omits it.
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("deadbeef")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	serverHash, signAuth, verifyAuth := testVPNVQUICAuthPair(t)
	obsRemote := netip.MustParseAddrPort("203.0.113.5:51820")

	for _, requestDG := range []bool{false, true} {
		cliHS, initials, err := BuildClientInitial(ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    bytes.Repeat([]byte("C"), 400),
			SignClientAuth:     signAuth,
			Clock:              clock,
			RequestDatagram:    requestDG,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer cliHS.Wipe()
		srvHS, srvFlight, _, err := AcceptClientInitialPackets(initials, ServerConfig{
			StaticPrivate:   serverStatic.Bytes(),
			NetworkID:       77,
			ShortID:         shortID,
			AllowedSNIs:     []string{"fonts.gstatic.com"},
			LocalRouterInfo: bytes.Repeat([]byte("S"), 400),
			LocalRouterHash: serverHash,
			Replay:          veil.NewReplayRing(),
			Clock:           clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer srvHS.Wipe()
		defer srvHS.Client1RTT.Wipe()
		defer srvHS.Server1RTT.Wipe()
		if srvHS.ClientSupportsDatagram != requestDG {
			t.Fatalf("requestDG=%t: server ClientSupportsDatagram = %t", requestDG, srvHS.ClientSupportsDatagram)
		}
		fin, cSend, cRecv, _ := feedVQUICServerFlight(t, cliHS, srvFlight)
		defer cSend.Wipe()
		defer cRecv.Wipe()
		ackPkt, _, err := srvHS.ProcessClientFinishedWithRemote(fin, obsRemote, true, verifyAuth, nil)
		if err != nil {
			t.Fatal(err)
		}
		if requestDG {
			// Decrypt server's post-PoP 1-RTT packet and verify ObservedAddrFlagDatagram.
			_, _, plain, openErr := OpenShortHeaderPacketWithDCIDLen(ackPkt, cliHS.LocalSCIDLen(), cRecv, func(bool) *PacketCipher { return cRecv }, 0)
			if openErr != nil {
				t.Fatalf("OpenShortHeaderPacketWithDCIDLen: %v", openErr)
			}
			var pf ParsedFrames
			if parseErr := ParseFramesInto(plain, &pf, false); parseErr != nil {
				t.Fatalf("ParseFramesInto: %v", parseErr)
			}
			if !pf.HasObservedAddr || pf.ObservedAddrFlags&ObservedAddrFlagDatagram == 0 {
				t.Fatalf("expected ObservedAddrFlagDatagram in server 1-RTT, got has=%t flags=%#x", pf.HasObservedAddr, pf.ObservedAddrFlags)
			}
		}
	}

	// 6. Pre-PoP datagram smuggling in Client Finished 1-RTT packet is rejected.
	cliHS, initials, err := BuildClientInitial(ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          77,
		ShortID:            shortID,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    bytes.Repeat([]byte("C"), 400),
		SignClientAuth:     signAuth,
		Clock:              clock,
		RequestDatagram:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliHS.Wipe()
	srvHS, srvFlight, _, err := AcceptClientInitialPackets(initials, ServerConfig{
		StaticPrivate:   serverStatic.Bytes(),
		NetworkID:       77,
		ShortID:         shortID,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		LocalRouterInfo: bytes.Repeat([]byte("S"), 400),
		LocalRouterHash: serverHash,
		Replay:          veil.NewReplayRing(),
		Clock:           clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvHS.Wipe()
	defer srvHS.Client1RTT.Wipe()
	defer srvHS.Server1RTT.Wipe()
	fin, cSend, cRecv, peerDCID := feedVQUICServerFlight(t, cliHS, srvFlight)
	defer cSend.Wipe()
	defer cRecv.Wipe()
	// Replace the coalesced 1-RTT packet with one carrying a smuggled FrameDatagram.
	hsLen := len(fin)
	for off := 0; off < len(fin); {
		if fin[off]&0x80 == 0 {
			hsLen = off
			break
		}
		_, _, _, _, nextOff, ok := peekLongHeaderOffset(fin, off)
		if !ok {
			break
		}
		off = nextOff
	}
	// Preserve the valid FrameRouterInfo + FrameClientAuth plaintext from the
	// coalesced 1-RTT packet and append a smuggled FrameDatagram so this test
	// specifically proves unexpectedFrames rejects FrameDatagram pre-PoP.
	_, _, _, origPlain, openErr := OpenShortHeaderPacket(fin[hsLen:], srvHS.Client1RTT, func(bool) *PacketCipher { return srvHS.Client1RTT }, 0)
	if openErr != nil {
		t.Fatalf("OpenShortHeaderPacket(original 1-RTT): %v", openErr)
	}
	smuggledPlain := AppendDatagramFrame(append([]byte(nil), origPlain...), bytes.Repeat([]byte("S"), 20))
	smuggled1RTT, err := BuildShortHeaderPacket(peerDCID, 0, false, smuggledPlain, cSend)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append(append([]byte(nil), fin[:hsLen]...), smuggled1RTT...)
	if _, _, err := srvHS.ProcessClientFinishedWithRemote(tampered, obsRemote, true, verifyAuth, nil); !errors.Is(err, veil.ErrClientAuth) {
		t.Fatalf("ProcessClientFinishedWithRemote(smuggled FrameDatagram) err = %v, want veil.ErrClientAuth", err)
	}
}

func peekLongHeaderOffset(pkt []byte, off int) (uint8, uint32, []byte, []byte, int, bool) {
	pType, ver, dcid, scid, ok := PeekLongHeader(pkt[off:])
	if !ok {
		return 0, 0, nil, nil, 0, false
	}
	pos := off + 5
	if pos >= len(pkt) {
		return 0, 0, nil, nil, 0, false
	}
	dLen := int(pkt[pos])
	pos += 1 + dLen
	if pos >= len(pkt) {
		return 0, 0, nil, nil, 0, false
	}
	sLen := int(pkt[pos])
	pos += 1 + sLen
	if pType == PacketTypeInitial {
		tokLen, n, err := ReadVarInt(pkt[pos:])
		if err != nil {
			return 0, 0, nil, nil, 0, false
		}
		pos += n + int(tokLen)
	}
	payloadLen, n, err := ReadVarInt(pkt[pos:])
	if err != nil {
		return 0, 0, nil, nil, 0, false
	}
	pos += n + int(payloadLen)
	if pos > len(pkt) {
		return 0, 0, nil, nil, 0, false
	}
	return pType, ver, dcid, scid, pos, true
}

func TestVQUICPartitionAuthDomainIsolation(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	domainA, sidA := veil.DerivePartitionCredentials(77, [32]byte{1, 2, 3})
	domainB, _ := veil.DerivePartitionCredentials(77, [32]byte{4, 5, 6})
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	serverHash, signAuth, _ := testVPNVQUICAuthPair(t)

	// Matching AuthDomain succeeds.
	cliOK, initialsOK, err := BuildClientInitial(ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          77,
		ShortID:            sidA,
		AuthDomain:         domainA,
		HasAuthDomain:      true,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    bytes.Repeat([]byte("C"), 400),
		SignClientAuth:     signAuth,
		Clock:              clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliOK.Wipe()
	srvOK, _, _, err := AcceptClientInitialPackets(initialsOK, ServerConfig{
		StaticPrivate:   serverStatic.Bytes(),
		NetworkID:       77,
		ShortID:         sidA,
		AuthDomain:      domainA,
		HasAuthDomain:   true,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		LocalRouterInfo: bytes.Repeat([]byte("S"), 400),
		LocalRouterHash: serverHash,
		Replay:          veil.NewReplayRing(),
		Clock:           clock,
	})
	if err != nil {
		t.Fatalf("matching AuthDomain rejected: %v", err)
	}
	defer srvOK.Wipe()
	defer srvOK.Client1RTT.Wipe()
	defer srvOK.Server1RTT.Wipe()

	// Mismatched AuthDomain (even with same ShortID) fails authentication.
	cliBad, initialsBad, err := BuildClientInitial(ClientConfig{
		ServerStaticPublic: serverStatic.PublicKey().Bytes(),
		ServerRouterHash:   serverHash,
		NetworkID:          77,
		ShortID:            sidA,
		AuthDomain:         domainB,
		HasAuthDomain:      true,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    bytes.Repeat([]byte("C"), 400),
		SignClientAuth:     signAuth,
		Clock:              clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliBad.Wipe()
	if _, _, _, err := AcceptClientInitialPackets(initialsBad, ServerConfig{
		StaticPrivate:   serverStatic.Bytes(),
		NetworkID:       77,
		ShortID:         sidA,
		AuthDomain:      domainA,
		HasAuthDomain:   true,
		AllowedSNIs:     []string{"fonts.gstatic.com"},
		LocalRouterInfo: bytes.Repeat([]byte("S"), 400),
		LocalRouterHash: serverHash,
		Replay:          veil.NewReplayRing(),
		Clock:           clock,
	}); err == nil {
		t.Fatal("expected AcceptClientInitialPackets to reject mismatched AuthDomain")
	}
}

func TestVQUICHandshake1RTTPaddingAndAntiAmplification(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("0102030405060708")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	serverHash, signAuth, verifyAuth := testVPNVQUICAuthPair(t)
	obsRemote := netip.MustParseAddrPort("203.0.113.9:4433")

	runPair := func(padC, padS bool, clientRI, serverRI []byte) (finLen, replyLen int) {
		cliHS, initials, buildErr := BuildClientInitial(ClientConfig{
			ServerStaticPublic: serverStatic.PublicKey().Bytes(),
			ServerRouterHash:   serverHash,
			NetworkID:          77,
			ShortID:            shortID,
			SNI:                "fonts.gstatic.com",
			LocalRouterInfo:    clientRI,
			SignClientAuth:     signAuth,
			Clock:              clock,
			RequestDatagram:    true,
			PadSmallPackets:    padC,
		})
		if buildErr != nil {
			t.Fatalf("BuildClientInitial: %v", buildErr)
		}
		defer cliHS.Wipe()
		srvHS, srvFlight, _, acceptErr := AcceptClientInitialPackets(initials, ServerConfig{
			StaticPrivate:   serverStatic.Bytes(),
			NetworkID:       77,
			ShortID:         shortID,
			AllowedSNIs:     []string{"fonts.gstatic.com"},
			LocalRouterInfo: serverRI,
			LocalRouterHash: serverHash,
			Replay:          veil.NewReplayRing(),
			Clock:           clock,
			PadSmallPackets: padS,
		})
		if acceptErr != nil {
			t.Fatalf("AcceptClientInitialPackets: %v", acceptErr)
		}
		defer srvHS.Wipe()
		defer srvHS.Client1RTT.Wipe()
		defer srvHS.Server1RTT.Wipe()
		fin, cSend, cRecv, _ := feedVQUICServerFlight(t, cliHS, srvFlight)
		defer cSend.Wipe()
		defer cRecv.Wipe()
		replyPkt, gotClientRI, finErr := srvHS.ProcessClientFinishedWithRemote(fin, obsRemote, true, verifyAuth, nil)
		if finErr != nil {
			t.Fatalf("ProcessClientFinishedWithRemote(padC=%t, padS=%t): %v", padC, padS, finErr)
		}
		if !bytes.Equal(gotClientRI, clientRI) {
			t.Fatal("client RouterInfo mismatch after handshake padding")
		}
		_, _, plain, openErr := OpenShortHeaderPacketWithDCIDLen(replyPkt, cliHS.LocalSCIDLen(), cRecv, func(bool) *PacketCipher { return cRecv }, 0)
		if openErr != nil {
			t.Fatalf("OpenShortHeaderPacketWithDCIDLen(reply): %v", openErr)
		}
		var pf ParsedFrames
		if parseErr := ParseFramesInto(plain, &pf, false); parseErr != nil {
			t.Fatalf("ParseFramesInto(reply): %v", parseErr)
		}
		if len(pf.RouterInfos) != 1 || !bytes.Equal(pf.RouterInfos[0], serverRI) {
			t.Fatal("server RouterInfo mismatch after handshake padding")
		}
		return len(fin), len(replyPkt)
	}

	clientRI := bytes.Repeat([]byte("C"), 400)
	serverRI := bytes.Repeat([]byte("S"), 400)
	baseFin, baseReply := runPair(false, false, clientRI, serverRI)

	var sawClientPad, sawServerPad bool
	for range 20 {
		finLen, replyLen := runPair(true, true, clientRI, serverRI)
		if finLen > vquicHandshakePadWireCeiling {
			t.Fatalf("padded clientFinished datagram = %d > %d", finLen, vquicHandshakePadWireCeiling)
		}
		if replyLen > vquicHandshakePadWireCeiling {
			t.Fatalf("padded server 1-RTT reply = %d > %d", replyLen, vquicHandshakePadWireCeiling)
		}
		if replyLen > finLen*2 {
			t.Fatalf("server 1-RTT reply (%d) exceeded 2.0x of ClientFinished datagram (%d)", replyLen, finLen)
		}
		if finLen > baseFin {
			sawClientPad = true
		}
		if replyLen > baseReply {
			sawServerPad = true
		}
	}
	if !sawClientPad || !sawServerPad {
		t.Fatalf("expected handshake 1-RTT padding (client=%t, server=%t)", sawClientPad, sawServerPad)
	}

	// Legacy interop both directions: padded client -> unpadded server, unpadded client -> padded server.
	_, _ = runPair(true, false, clientRI, serverRI)
	_, _ = runPair(false, true, clientRI, serverRI)

	// Tight anti-amplification bound: tiny client RI + larger server RI ensures
	// server 1-RTT reply never exceeds 2.0x of ClientFinished datagram.
	smallClientRI := bytes.Repeat([]byte("c"), 100)
	largeServerRI := bytes.Repeat([]byte("s"), 420)
	for range 12 {
		finLen, replyLen := runPair(false, true, smallClientRI, largeServerRI)
		if replyLen > min(vquicHandshakePadWireCeiling, finLen*2) {
			t.Fatalf("tight amp check: replyLen=%d exceeds min(%d, 2*%d)", replyLen, vquicHandshakePadWireCeiling, finLen)
		}
	}
}
