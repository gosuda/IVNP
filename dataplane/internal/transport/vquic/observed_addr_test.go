package vquic

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

func TestFrameObservedAddrRoundTripZeroAllocAndValidation(t *testing.T) {
	v4 := netip.MustParseAddrPort("198.51.100.42:51820")
	v6 := netip.MustParseAddrPort("[2001:db8:1::9]:443")

	for _, tc := range []struct {
		name  string
		addr  netip.AddrPort
		flags uint8
		wantN int
	}{
		{"IPv4", v4, ObservedAddrFlagPeerTestHelper, 9},
		{"IPv6", v6, 0, 21},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ObservedAddrFrameLen(tc.addr); got != tc.wantN {
				t.Fatalf("ObservedAddrFrameLen = %d, want %d", got, tc.wantN)
			}
			wire := AppendObservedAddrFrame(nil, tc.addr, tc.flags)
			if len(wire) != tc.wantN {
				t.Fatalf("encoded len = %d, want %d", len(wire), tc.wantN)
			}
			var parsed ParsedFrames
			if err := ParseFramesInto(wire, &parsed, false); err != nil {
				t.Fatalf("ParseFramesInto: %v", err)
			}
			if !parsed.HasObservedAddr || parsed.ObservedAddr != tc.addr || parsed.ObservedAddrFlags != tc.flags {
				t.Fatalf("decoded = (%t, %s, %d), want (true, %s, %d)", parsed.HasObservedAddr, parsed.ObservedAddr, parsed.ObservedAddrFlags, tc.addr, tc.flags)
			}
			allocs := testing.AllocsPerRun(200, func() {
				if err := ParseFramesInto(wire, &parsed, false); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("ParseFramesInto allocs = %v, want 0", allocs)
			}
		})
	}

	// Negative cases: duplicate frame, bad family, port 0, 4-in-6, unspecified, multicast, truncated.
	validV4 := AppendObservedAddrFrame(nil, v4, 0)
	dup := append(append([]byte(nil), validV4...), validV4...)
	zeroPort := append([]byte(nil), validV4...)
	zeroPort[6], zeroPort[7] = 0, 0
	unspec := []byte{FrameObservedAddr, 4, 0, 0, 0, 0, 0x01, 0xbb, 0}
	mcast := []byte{FrameObservedAddr, 4, 224, 0, 0, 1, 0x01, 0xbb, 0}
	fourInSix := []byte{FrameObservedAddr, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 1, 0x01, 0xbb, 0}
	badFam := []byte{FrameObservedAddr, 5, 1, 2, 3, 4, 0x01, 0xbb, 0}
	trunc := validV4[:len(validV4)-1]

	for _, bad := range [][]byte{dup, zeroPort, unspec, mcast, fourInSix, badFam, trunc} {
		var p ParsedFrames
		if err := ParseFramesInto(bad, &p, false); err == nil {
			t.Fatalf("expected ErrMalformedPacket for %x", bad)
		}
	}
}

func TestVQUICObservedAddrHandshakeNegotiationAndCompat(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0)
	clock := func() time.Time { return now }
	clientRI := []byte("client-router-info-fixture")
	serverRI := []byte("server-router-info-fixture")
	clientRemote := netip.MustParseAddrPort("198.51.100.77:54321")

	serverHash, signAuth, verifyAuth := testVQUICClientAuthPair(t)

	runHandshake := func(reqObs, offerHelper, serverEmitsHelper bool, passRemote netip.AddrPort) (gotObs bool, obsAddr netip.AddrPort, obsFlags uint8, srvSawNAT, srvSawHelper bool) {
		t.Helper()
		clientHS, initDatagrams, err := BuildClientInitial(ClientConfig{
			ServerStaticPublic:  serverPriv.PublicKey().Bytes(),
			ServerRouterHash:    serverHash,
			NetworkID:           105,
			SNI:                 "fonts.gstatic.com",
			LocalRouterInfo:     clientRI,
			SignClientAuth:      signAuth,
			Clock:               clock,
			RequestObservedAddr: reqObs,
			OfferPeerTestHelper: offerHelper,
		})
		if err != nil {
			t.Fatalf("BuildClientInitial: %v", err)
		}
		defer clientHS.Wipe()

		serverHS, serverFlight, _, err := AcceptClientInitialPackets(initDatagrams, ServerConfig{
			StaticPrivate:   serverPriv.Bytes(),
			NetworkID:       105,
			LocalRouterInfo: serverRI,
			LocalRouterHash: serverHash,
			Clock:           clock,
			Replay:          veil.NewReplayRing(),
		})
		if err != nil {
			t.Fatalf("AcceptClientInitialPackets: %v", err)
		}
		defer serverHS.Wipe()
		srvSawNAT = serverHS.ClientSupportsNATControl
		srvSawHelper = serverHS.ClientSupportsPeerTestHelper

		var clientFin []byte
		var client1RTT, server1RTT *PacketCipher
		for _, dg := range serverFlight {
			done, fin, c1, s1, _, cErr := clientHS.ConsumeServerFlightDatagram(dg)
			if cErr != nil {
				t.Fatalf("ConsumeServerFlightDatagram: %v", cErr)
			}
			if done {
				clientFin, client1RTT, server1RTT = fin, c1, s1
			}
		}
		if len(clientFin) == 0 {
			t.Fatal("handshake did not complete")
		}
		defer client1RTT.Wipe()
		defer server1RTT.Wipe()
		defer serverHS.Client1RTT.Wipe()
		defer serverHS.Server1RTT.Wipe()

		replyPkt, _, err := serverHS.ProcessClientFinishedWithRemote(clientFin, passRemote, serverEmitsHelper, verifyAuth, nil)
		if err != nil {
			t.Fatalf("ProcessClientFinishedWithRemote: %v", err)
		}
		_, _, plain, err := OpenShortHeaderPacketInPlaceWithDCIDLen(replyPkt, clientHS.LocalSCIDLen(), server1RTT, func(bool) *PacketCipher { return server1RTT }, 0)
		if err != nil {
			t.Fatalf("OpenShortHeaderPacket: %v", err)
		}
		frames, err := ParseFrames(plain)
		if err != nil {
			t.Fatalf("ParseFrames: %v", err)
		}
		return frames.HasObservedAddr, frames.ObservedAddr, frames.ObservedAddrFlags, srvSawNAT, srvSawHelper
	}

	// v0.13+ client <-> v0.13+ transit server.
	gotObs, obsAddr, obsFlags, srvNAT, srvHelper := runHandshake(true, true, true, clientRemote)
	if !gotObs || obsAddr != clientRemote || obsFlags != ObservedAddrFlagPeerTestHelper || !srvNAT || !srvHelper {
		t.Fatalf("v0.13<->v0.13 mismatch: gotObs=%t addr=%s flags=%d srvNAT=%t srvHelper=%t", gotObs, obsAddr, obsFlags, srvNAT, srvHelper)
	}

	// Legacy v0.12 client (RequestObservedAddr=false) <-> v0.13+ server: server MUST omit FrameObservedAddr.
	gotObs, _, _, srvNAT, srvHelper = runHandshake(false, false, true, clientRemote)
	if gotObs || srvNAT || srvHelper {
		t.Fatalf("legacy client received unexpected FrameObservedAddr: gotObs=%t srvNAT=%t srvHelper=%t", gotObs, srvNAT, srvHelper)
	}

	// v0.13+ client <-> legacy v0.12 server (ProcessClientFinished passes invalid remote): client succeeds without FrameObservedAddr.
	gotObs, _, _, srvNAT, _ = runHandshake(true, false, false, netip.AddrPort{})
	if gotObs || !srvNAT {
		t.Fatalf("v0.13->legacy compat mismatch: gotObs=%t srvNAT=%t", gotObs, srvNAT)
	}
}

func TestFramePeerTestRoundTripZeroAllocAndValidation(t *testing.T) {
	cases := []struct {
		name    string
		subType uint8
		bodyLen int
	}{
		{"Request", PeerTestMsgRequest, 42},
		{"RelayV4", PeerTestMsgRelay, 47},
		{"RelayV6", PeerTestMsgRelay, 59},
		{"AckReject", PeerTestMsgAck, 9},
		{"AckAccept", PeerTestMsgAck, 41},
		{"Probe", PeerTestMsgProbe, 64},
		{"MaxBody", PeerTestMsgProbe, PeerTestMaxBodyLen},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := make([]byte, tc.bodyLen)
			for i := range body {
				body[i] = byte(i*17 + int(tc.subType))
			}
			wantLen := 4 + tc.bodyLen
			if got := PeerTestFrameLen(tc.bodyLen); got != wantLen {
				t.Fatalf("PeerTestFrameLen(%d) = %d, want %d", tc.bodyLen, got, wantLen)
			}
			wire := AppendPeerTestFrame(nil, tc.subType, body)
			if len(wire) != wantLen {
				t.Fatalf("encoded len = %d, want %d", len(wire), wantLen)
			}

			var parsed ParsedFrames
			if err := ParseFramesInto(wire, &parsed, false); err != nil {
				t.Fatalf("ParseFramesInto: %v", err)
			}
			if !parsed.HasPeerTest || parsed.PeerTestSubType != tc.subType || !bytes.Equal(parsed.PeerTestBody, body) {
				t.Fatalf("decoded = (%t, %d, %x), want (true, %d, %x)", parsed.HasPeerTest, parsed.PeerTestSubType, parsed.PeerTestBody, tc.subType, body)
			}
			// Zero-copy aliasing check when copyData == false.
			if len(body) > 0 && &parsed.PeerTestBody[0] != &wire[4] {
				t.Fatal("ParseFramesInto(..., false) did not alias input slice")
			}
			allocs := testing.AllocsPerRun(200, func() {
				if err := ParseFramesInto(wire, &parsed, false); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("ParseFramesInto allocs = %v, want 0", allocs)
			}

			// Copy mode returns independent slice.
			copied, err := ParseFrames(wire)
			if err != nil {
				t.Fatalf("ParseFrames: %v", err)
			}
			if !copied.HasPeerTest || !bytes.Equal(copied.PeerTestBody, body) {
				t.Fatalf("copied decode mismatch")
			}
			if len(body) > 0 && &copied.PeerTestBody[0] == &wire[4] {
				t.Fatal("ParseFrames (copyData=true) aliased input slice")
			}
		})
	}

	if got := PeerTestFrameLen(PeerTestMaxBodyLen + 1); got != 0 {
		t.Fatalf("PeerTestFrameLen(>max) = %d, want 0", got)
	}
	if got := PeerTestFrameLen(-1); got != 0 {
		t.Fatalf("PeerTestFrameLen(-1) = %d, want 0", got)
	}

	valid := AppendPeerTestFrame(nil, PeerTestMsgAck, make([]byte, 9))
	dup := append(append([]byte(nil), valid...), valid...)
	badSub0 := []byte{FramePeerTest, 0, 0, 1, 0xff}
	badSub5 := []byte{FramePeerTest, 5, 0, 1, 0xff}
	tooLong := append([]byte{FramePeerTest, PeerTestMsgProbe, 0, PeerTestMaxBodyLen + 1}, make([]byte, PeerTestMaxBodyLen+1)...)
	truncHdr := []byte{FramePeerTest, PeerTestMsgAck, 0}
	truncBody := valid[:len(valid)-1]

	for _, bad := range [][]byte{dup, badSub0, badSub5, tooLong, truncHdr, truncBody} {
		var p ParsedFrames
		if err := ParseFramesInto(bad, &p, false); err == nil {
			t.Fatalf("expected ErrMalformedPacket for %x", bad)
		}
	}
}
