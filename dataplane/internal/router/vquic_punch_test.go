package router

import (
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/simnet"
)

func newUnpublishedVQUICTestLocal(t *testing.T, pub []byte, now time.Time) *veilTestLocal {
	t.Helper()
	return newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      5,
		Options: []transportTestOption{
			{Key: "caps", Value: "4"},
			{Key: "pk", Value: foundation.EncodeI2PBase64(pub)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "1"},
		},
	}}, now)
}

func TestVQUICSendPinholeFormatBackupAndCancel(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		netSim := simnet.NewNetwork(simnet.Config{Seed: 91})
		defer netSim.Close()

		hostA := netSim.HostAt("a", netip.MustParseAddr("11.1.0.1"))
		hostB := netSim.HostAt("b", netip.MustParseAddr("11.2.0.1"))

		sockA, err := hostA.ListenUDP(netip.MustParseAddrPort("11.1.0.1:40002"))
		if err != nil {
			t.Fatal(err)
		}
		sockB, err := hostB.ListenUDP(netip.MustParseAddrPort("11.2.0.1:40002"))
		if err != nil {
			t.Fatal(err)
		}
		defer sockB.Close()

		privA, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		localA := newUnpublishedVQUICTestLocal(t, privA.PublicKey().Bytes(), time.Now())
		mgrA, err := NewVQUICManager(VQUICManagerConfig{
			StaticPrivate:              privA.Bytes(),
			NetworkID:                  105,
			AllowedSNIs:                []string{"fonts.gstatic.com"},
			AllowPublicNetwork:         true,
			RequirePublicPeerAddresses: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := mgrA.Start(t.Context(), TransportBindings{
			VQUIC:      sockA,
			LocalInfo:  localA,
			HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
			Clock:      WallClock{},
		}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = mgrA.Close()
			_ = mgrA.Wait()
		}()

		remoteB := netip.MustParseAddrPort("11.2.0.1:40002")
		if err := mgrA.SendPinhole(remoteB); err != nil {
			t.Fatalf("SendPinhole() err = %v", err)
		}

		buf := make([]byte, 512)
		// Pinhole #1 arrives immediately.
		_ = sockB.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n1, _, err := sockB.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("read pinhole #1: %v", err)
		}
		if n1 < vquicPinholeMinLen || n1 > vquicPinholeMinLen+vquicPinholeLenSpan-1 {
			t.Fatalf("pinhole #1 len = %d, want [%d, %d]", n1, vquicPinholeMinLen, vquicPinholeMinLen+vquicPinholeLenSpan-1)
		}
		if buf[0]&0xc0 != 0x40 {
			t.Fatalf("pinhole #1 first byte = 0x%02x, want RFC 9000 1-RTT Short Header (0x40 mask)", buf[0])
		}

		// Pinhole #2 fires from tickMaintenance at +550ms when no ClientInitial arrives.
		_ = sockB.SetReadDeadline(time.Now().Add(1 * time.Second))
		n2, _, err := sockB.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("read backup pinhole #2: %v", err)
		}
		if n2 < vquicPinholeMinLen || n2 > vquicPinholeMinLen+vquicPinholeLenSpan-1 || buf[0]&0xc0 != 0x40 {
			t.Fatalf("pinhole #2 invalid: len=%d first=0x%02x", n2, buf[0])
		}

		// No third pinhole should ever be transmitted.
		_ = sockB.SetReadDeadline(time.Now().Add(1 * time.Second))
		if n3, _, err := sockB.ReadFromUDPAddrPort(buf); err == nil {
			t.Fatalf("unexpected 3rd pinhole packet (%d bytes)", n3)
		}

		// Cancelling a pending backup pinhole suppresses Pinhole #2.
		if err := mgrA.SendPinhole(remoteB); err != nil {
			t.Fatalf("SendPinhole(2nd) err = %v", err)
		}
		_ = sockB.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, _, err := sockB.ReadFromUDPAddrPort(buf); err != nil {
			t.Fatalf("read pinhole #1 (cancel test): %v", err)
		}
		mgrA.mu.Lock()
		mgrA.cancelPendingPinholeLocked(remoteB)
		mgrA.mu.Unlock()

		_ = sockB.SetReadDeadline(time.Now().Add(1 * time.Second))
		if n, _, err := sockB.ReadFromUDPAddrPort(buf); err == nil {
			t.Fatalf("cancelled backup pinhole still transmitted (%d bytes)", n)
		}
	})
}

func TestVQUICDialPunchedAcrossPortRestrictedNATsAndKeepalive(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		netSim := simnet.NewNetwork(simnet.Config{
			Seed:        92,
			DefaultLink: simnet.LinkConfig{Latency: 10 * time.Millisecond},
		})
		defer netSim.Close()

		natA := netSim.AddNAT(simnet.PortRestrictedNATConfig(
			netip.MustParseAddr("11.10.0.1"),
			netip.MustParsePrefix("192.168.10.0/24"),
		))
		natB := netSim.AddNAT(simnet.PortRestrictedNATConfig(
			netip.MustParseAddr("11.20.0.1"),
			netip.MustParsePrefix("192.168.20.0/24"),
		))
		hostA := natA.Host("a")
		hostB := natB.Host("b")
		sockA, err := hostA.ListenUDP(netip.AddrPortFrom(hostA.Addr(), 40002))
		if err != nil {
			t.Fatal(err)
		}
		sockB, err := hostB.ListenUDP(netip.AddrPortFrom(hostB.Addr(), 40002))
		if err != nil {
			t.Fatal(err)
		}

		privA, _ := veil.GenerateX25519Key()
		privB, _ := veil.GenerateX25519Key()
		localA := newUnpublishedVQUICTestLocal(t, privA.PublicKey().Bytes(), time.Now())
		localB := newUnpublishedVQUICTestLocal(t, privB.PublicKey().Bytes(), time.Now())
		infoA := localA.Snapshot()
		infoB := localB.Snapshot()

		inboundEstablished := make(chan foundation.Hash, 2)
		mgrA, err := NewVQUICManager(VQUICManagerConfig{
			Peers:                      newTransportTestPeers(),
			StaticPrivate:              privA.Bytes(),
			NetworkID:                  105,
			AllowedSNIs:                []string{"fonts.gstatic.com"},
			AllowPublicNetwork:         true,
			RequirePublicPeerAddresses: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		mgrB, err := NewVQUICManager(VQUICManagerConfig{
			Peers:                      newTransportTestPeers(),
			StaticPrivate:              privB.Bytes(),
			NetworkID:                  105,
			AllowedSNIs:                []string{"fonts.gstatic.com"},
			AllowPublicNetwork:         true,
			RequirePublicPeerAddresses: true,
			OnSessionEstablished: func(peer foundation.Hash, inbound bool) {
				if inbound {
					inboundEstablished <- peer
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := mgrA.Start(t.Context(), TransportBindings{
			VQUIC:      sockA,
			LocalInfo:  localA,
			HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
			Clock:      WallClock{},
		}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()
		if err := mgrB.Start(t.Context(), TransportBindings{
			VQUIC:      sockB,
			LocalInfo:  localB,
			HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
			Clock:      WallClock{},
		}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

		// Port-preserving EIM external endpoints for A and B.
		extA := netip.MustParseAddrPort("11.10.0.1:40002")
		extB := netip.MustParseAddrPort("11.20.0.1:40002")

		// Responder B sends pinhole toward A's external endpoint first.
		if err := mgrB.SendPinhole(extA); err != nil {
			t.Fatalf("mgrB.SendPinhole() err = %v", err)
		}
		// Advance past 1-way latency so NAT B records the pinhole before A dials.
		<-time.After(15 * time.Millisecond)

		// Initiator A punches to B using B's unpublished RouterInfo + observed WAN addr.
		if err := mgrA.DialPunched(t.Context(), VQUICPunchDialRequest{
			Peer:       infoB.Hash(),
			RouterInfo: infoB,
			RemoteAddr: extB,
		}); err != nil {
			t.Fatalf("mgrA.DialPunched() err = %v", err)
		}

		select {
		case peer := <-inboundEstablished:
			if peer != infoA.Hash() {
				t.Fatalf("OnSessionEstablished peer = %x, want %x", peer, infoA.Hash())
			}
		case <-time.After(1 * time.Second):
			t.Fatal("Responder B did not fire OnSessionEstablished")
		}

		// Advance 75s idle (> 2.5x 30s NAT MappingTTL) and verify 20s NAT keepalive
		// preserved both Port-Restricted NAT mappings and session freshness.
		<-time.After(75 * time.Second)
		if !mgrA.HasFreshSession(infoB.Hash(), 25*time.Second) {
			t.Fatal("Initiator A session not fresh after 75s idle (20s NAT keepalive failed)")
		}
		if !mgrB.HasFreshSession(infoA.Hash(), 25*time.Second) {
			t.Fatal("Responder B session not fresh after 75s idle (20s NAT keepalive failed)")
		}
		// Re-calling DialPunched on a fresh session short-circuits with nil.
		if err := mgrA.DialPunched(t.Context(), VQUICPunchDialRequest{
			Peer:       infoB.Hash(),
			RouterInfo: infoB,
			RemoteAddr: extB,
		}); err != nil {
			t.Fatalf("second DialPunched short-circuit err = %v", err)
		}

		// OutboundOnly manager rejects SendPinhole and DialPunched.
		privC, _ := veil.GenerateX25519Key()
		mgrOut, err := NewVQUICManager(VQUICManagerConfig{
			StaticPrivate:      privC.Bytes(),
			NetworkID:          105,
			AllowPublicNetwork: true,
			OutboundOnly:       true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := mgrOut.SendPinhole(extB); !errors.Is(err, ErrVQUICSession) {
			t.Fatalf("OutboundOnly SendPinhole = %v, want ErrVQUICSession", err)
		}
		if err := mgrOut.DialPunched(t.Context(), VQUICPunchDialRequest{
			Peer: infoB.Hash(), RouterInfo: infoB, RemoteAddr: extB,
		}); !errors.Is(err, ErrVQUICSession) {
			t.Fatalf("OutboundOnly DialPunched = %v, want ErrVQUICSession", err)
		}
	})
}
