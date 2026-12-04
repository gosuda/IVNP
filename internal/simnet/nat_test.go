package simnet

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func readDatagramWithin(t *testing.T, conn *UDPConn, timeout time.Duration) ([]byte, netip.AddrPort, bool) {
	t.Helper()
	_ = conn.SetReadDeadline(conn.net.now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 256)
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil, netip.AddrPort{}, false
	}
	return buf[:n], from, true
}

func TestNATProfilesRFC4787Compliance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netw := NewNetwork(Config{
			Seed:   42,
			Prefix: netip.MustParsePrefix("198.18.0.0/16"),
		})
		defer netw.Close()

		srv1Host := netw.HostAt("srv1", netip.MustParseAddr("198.18.1.1"))
		srv2Host := netw.HostAt("srv2", netip.MustParseAddr("198.18.2.1"))
		srv1, err := srv1Host.ListenUDP(netip.MustParseAddrPort("198.18.1.1:443"))
		if err != nil {
			t.Fatal(err)
		}
		defer srv1.Close()
		srv1Alt, err := srv1Host.ListenUDP(netip.MustParseAddrPort("198.18.1.1:8443"))
		if err != nil {
			t.Fatal(err)
		}
		defer srv1Alt.Close()
		srv2, err := srv2Host.ListenUDP(netip.MustParseAddrPort("198.18.2.1:443"))
		if err != nil {
			t.Fatal(err)
		}
		defer srv2.Close()

		cases := []struct {
			name            string
			cfg             NATConfig
			wantSamePort    bool
			wantSameIP      bool
			wantPreserve    bool
			allowSameIPAltP bool // Address-Restricted permits reply from same IP, diff port
			allowAnyRemote  bool // Full Cone permits reply from unseen IP
		}{
			{
				name:            "FullCone",
				cfg:             FullConeNATConfig(netip.MustParseAddr("198.18.10.1"), netip.MustParsePrefix("192.168.10.0/24")),
				wantSamePort:    true,
				wantSameIP:      true,
				wantPreserve:    true,
				allowSameIPAltP: true,
				allowAnyRemote:  true,
			},
			{
				name:            "AddressRestrictedCone",
				cfg:             AddressRestrictedNATConfig(netip.MustParseAddr("198.18.11.1"), netip.MustParsePrefix("192.168.11.0/24"), 7),
				wantSamePort:    true,
				wantSameIP:      true,
				wantPreserve:    false,
				allowSameIPAltP: true,
				allowAnyRemote:  false,
			},
			{
				name:            "PortRestrictedCone",
				cfg:             PortRestrictedNATConfig(netip.MustParseAddr("198.18.12.1"), netip.MustParsePrefix("192.168.12.0/24")),
				wantSamePort:    true,
				wantSameIP:      true,
				wantPreserve:    true,
				allowSameIPAltP: false,
				allowAnyRemote:  false,
			},
			{
				name:            "SymmetricRandom",
				cfg:             SymmetricNATConfig(netip.MustParseAddr("198.18.13.1"), netip.MustParsePrefix("192.168.13.0/24"), 9),
				wantSamePort:    false,
				wantSameIP:      true,
				wantPreserve:    false,
				allowSameIPAltP: false,
				allowAnyRemote:  false,
			},
			{
				name:            "MultiWAN",
				cfg:             MultiWANNATConfig(netip.MustParseAddr("198.18.14.1"), netip.MustParseAddr("198.18.15.1"), netip.MustParsePrefix("192.168.14.0/24"), 11),
				wantSamePort:    false,
				wantSameIP:      false,
				wantPreserve:    false,
				allowSameIPAltP: false,
				allowAnyRemote:  false,
			},
		}

		for _, tc := range cases {
			gw := netw.AddNAT(tc.cfg)
			clientHost := gw.Host(tc.name)
			client, err := clientHost.ListenUDP(netip.AddrPortFrom(clientHost.Addr(), 41234))
			if err != nil {
				t.Fatalf("%s ListenUDP: %v", tc.name, err)
			}

			// Send to srv1 and observe mapped external endpoint.
			if _, err := client.WriteToUDPAddrPort([]byte("probe1"), srv1.AddrPort()); err != nil {
				t.Fatalf("%s write srv1: %v", tc.name, err)
			}
			_, obs1, ok := readDatagramWithin(t, srv1, time.Second)
			if !ok {
				t.Fatalf("%s: srv1 did not receive probe1", tc.name)
			}
			if tc.wantPreserve && obs1.Port() != 41234 {
				t.Fatalf("%s: got port %d, want preserved 41234", tc.name, obs1.Port())
			}
			if tc.cfg.Mapping == NATMappingEIMRandom && obs1.Port() == 41234 {
				t.Fatalf("%s: EIMRandom unexpectedly preserved local port", tc.name)
			}

			// Test filtering from unseen srv2 -> obs1 BEFORE client talks to srv2.
			if _, err := srv2.WriteToUDPAddrPort([]byte("unsolicited-srv2"), obs1); err != nil {
				t.Fatal(err)
			}
			_, _, gotSrv2 := readDatagramWithin(t, client, 100*time.Millisecond)
			if gotSrv2 != tc.allowAnyRemote {
				t.Fatalf("%s: unsolicited from srv2 delivered=%t, want %t", tc.name, gotSrv2, tc.allowAnyRemote)
			}

			// Test filtering from same IP (srv1) but alternate port (8443).
			if _, err := srv1Alt.WriteToUDPAddrPort([]byte("same-ip-alt-port"), obs1); err != nil {
				t.Fatal(err)
			}
			_, _, gotAlt := readDatagramWithin(t, client, 100*time.Millisecond)
			if gotAlt != tc.allowSameIPAltP {
				t.Fatalf("%s: same-IP alt-port delivered=%t, want %t", tc.name, gotAlt, tc.allowSameIPAltP)
			}

			// Reply from exact srv1:443 must ALWAYS succeed.
			if _, err := srv1.WriteToUDPAddrPort([]byte("reply-srv1"), obs1); err != nil {
				t.Fatal(err)
			}
			if _, _, gotExact := readDatagramWithin(t, client, time.Second); !gotExact {
				t.Fatalf("%s: exact reply from srv1 blocked", tc.name)
			}

			// Now send to srv2 and check EIM vs EDM / MultiWAN mapping behavior.
			if _, err := client.WriteToUDPAddrPort([]byte("probe2"), srv2.AddrPort()); err != nil {
				t.Fatal(err)
			}
			_, obs2, ok := readDatagramWithin(t, srv2, time.Second)
			if !ok {
				t.Fatalf("%s: srv2 did not receive probe2", tc.name)
			}
			if tc.wantSameIP && obs1.Addr() != obs2.Addr() {
				t.Fatalf("%s: WAN IP differed (%s vs %s)", tc.name, obs1.Addr(), obs2.Addr())
			}
			if !tc.wantSameIP && obs1.Addr() == obs2.Addr() {
				t.Fatalf("%s: MultiWAN unexpectedly reused same IP %s", tc.name, obs1.Addr())
			}
			if tc.wantSamePort && obs1.Port() != obs2.Port() {
				t.Fatalf("%s: EIM port differed (%d vs %d)", tc.name, obs1.Port(), obs2.Port())
			}
			if tc.cfg.Mapping == NATMappingEDMRandom && obs1.Port() == obs2.Port() {
				t.Fatalf("%s: EDM reused identical port %d", tc.name, obs1.Port())
			}
			_ = client.Close()
		}
	})
}

func TestNATTTLExpiryForceRebindDoubleNATAndHairpin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netw := NewNetwork(Config{
			Seed:   99,
			Prefix: netip.MustParsePrefix("198.18.0.0/16"),
		})
		defer netw.Close()

		var natDrops atomic.Uint64
		netw.SetHook(func(ev Event) {
			if ev.Kind == EventNATDrop {
				natDrops.Add(1)
			}
		})

		srvHost := netw.HostAt("srv", netip.MustParseAddr("198.18.1.1"))
		srv, err := srvHost.ListenUDP(netip.MustParseAddrPort("198.18.1.1:443"))
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		// Double-NAT: Home EIM behind ISP EIM CGNAT (100.64.20.0/24 -> 198.18.20.1).
		ispCGNAT := netw.AddNAT(NATConfig{
			WANAddr:    netip.MustParseAddr("198.18.20.1"),
			LANPrefix:  netip.MustParsePrefix("100.64.20.0/24"),
			Mapping:    NATMappingEIMPreserve,
			Filtering:  NATFilterAddressAndPortDependent,
			MappingTTL: 30 * time.Second,
			Refresh:    NATRefreshOutboundOnly,
		})
		homeNAT := netw.AddNAT(NATConfig{
			Parent:     ispCGNAT,
			LANPrefix:  netip.MustParsePrefix("192.168.20.0/24"),
			Mapping:    NATMappingEIMPreserve,
			Filtering:  NATFilterAddressAndPortDependent,
			MappingTTL: 30 * time.Second,
			Refresh:    NATRefreshOutboundOnly,
		})
		if got := homeNAT.OutermostWANAddr(); got != netip.MustParseAddr("198.18.20.1") {
			t.Fatalf("OutermostWANAddr = %s, want 198.18.20.1", got)
		}

		lanHost := homeNAT.Host("lan-peer")
		lanSock, err := lanHost.ListenUDP(netip.AddrPortFrom(lanHost.Addr(), 45000))
		if err != nil {
			t.Fatal(err)
		}
		defer lanSock.Close()

		if _, err := lanSock.WriteToUDPAddrPort([]byte("hello-double-nat"), srv.AddrPort()); err != nil {
			t.Fatal(err)
		}
		_, obs, ok := readDatagramWithin(t, srv, time.Second)
		if !ok || obs != netip.MustParseAddrPort("198.18.20.1:45000") {
			t.Fatalf("Double-NAT observed = %s (ok=%t), want 198.18.20.1:45000", obs, ok)
		}
		// Reply traverses CGNAT -> HomeNAT -> LAN.
		if _, err := srv.WriteToUDPAddrPort([]byte("reply"), obs); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := readDatagramWithin(t, lanSock, time.Second); !ok {
			t.Fatal("Double-NAT reply failed")
		}

		// Advance past 30s TTL -> mapping expires -> inbound reply dropped!
		netw.Advance(35 * time.Second)
		if _, err := srv.WriteToUDPAddrPort([]byte("after-ttl"), obs); err != nil {
			t.Fatal(err)
		}
		if _, _, got := readDatagramWithin(t, lanSock, 100*time.Millisecond); got {
			t.Fatal("packet unexpectedly passed expired NAT mapping")
		}
		if natDrops.Load() == 0 {
			t.Fatal("expected EventNATDrop after TTL expiry")
		}

		// ForceRebind + ChangeWANIP + Hairpinning disabled vs enabled + Static forwards.
		gwNoHairpin := netw.AddNAT(NATConfig{
			WANAddr:        netip.MustParseAddr("198.18.30.1"),
			LANPrefix:      netip.MustParsePrefix("192.168.30.0/24"),
			Mapping:        NATMappingEIMRandom,
			Filtering:      NATFilterAddressAndPortDependent,
			MappingTTL:     30 * time.Second,
			Hairpinning:    false,
			ConntrackLimit: 2,
		})
		aHost := gwNoHairpin.Host("a")
		bHost := gwNoHairpin.Host("b")
		aSock, err := aHost.ListenUDP(netip.AddrPortFrom(aHost.Addr(), 41001))
		if err != nil {
			t.Fatal(err)
		}
		defer aSock.Close()
		bSock, err := bHost.ListenUDP(netip.AddrPortFrom(bHost.Addr(), 41002))
		if err != nil {
			t.Fatal(err)
		}
		defer bSock.Close()

		// Open mappings for A and B to srv.
		_, _ = aSock.WriteToUDPAddrPort([]byte("a"), srv.AddrPort())
		_, obsA, okA := readDatagramWithin(t, srv, time.Second)
		_, _ = bSock.WriteToUDPAddrPort([]byte("b"), srv.AddrPort())
		_, obsB, okB := readDatagramWithin(t, srv, time.Second)
		if !okA || !okB {
			t.Fatal("expected mappings for A and B")
		}
		// Hairpinning disabled: A sending to obsB (same WAN) drops.
		_, _ = aSock.WriteToUDPAddrPort([]byte("hairpin"), obsB)
		if _, _, got := readDatagramWithin(t, bSock, 100*time.Millisecond); got {
			t.Fatal("hairpinning disabled yet packet delivered")
		}

		// ForceRebind + ChangeWANIP changes external endpoint.
		gwNoHairpin.ChangeWANIP(netip.MustParseAddr("198.18.31.1"))
		_, _ = aSock.WriteToUDPAddrPort([]byte("a2"), srv.AddrPort())
		_, obsA2, okA2 := readDatagramWithin(t, srv, time.Second)
		if !okA2 || obsA2.Addr() != netip.MustParseAddr("198.18.31.1") || obsA2 == obsA {
			t.Fatalf("after ChangeWANIP got %s (ok=%t), want 198.18.31.1", obsA2, okA2)
		}

		// Static TCP & UDP forwards allow unsolicited inbound on forwarded port 443.
		tcpLn, err := aHost.ListenTCP(netip.AddrPortFrom(aHost.Addr(), 40443))
		if err != nil {
			t.Fatal(err)
		}
		defer tcpLn.Close()
		// Without static forward, TCP dial to WAN:443 is refused.
		if _, err := srvHost.DialTCP(context.Background(), netip.MustParseAddrPort("198.18.31.1:443")); err == nil {
			t.Fatal("unforwarded inbound TCP unexpectedly succeeded")
		}
		gwNoHairpin.SetStaticTCPForward(443, netip.AddrPortFrom(aHost.Addr(), 40443))
		gwNoHairpin.SetStaticUDPForward(443, aSock.AddrPort())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			conn, aErr := tcpLn.Accept()
			if aErr == nil {
				_ = conn.Close()
			}
		}()
		dialConn, err := srvHost.DialTCP(context.Background(), netip.MustParseAddrPort("198.18.31.1:443"))
		if err != nil {
			t.Fatalf("forwarded inbound TCP failed: %v", err)
		}
		_ = dialConn.Close()
		<-acceptDone

		_, _ = srv.WriteToUDPAddrPort([]byte("static-udp"), netip.MustParseAddrPort("198.18.31.1:443"))
		if _, _, ok := readDatagramWithin(t, aSock, time.Second); !ok {
			t.Fatal("forwarded inbound UDP failed")
		}

		// P0-1 regression: external hosts MUST NOT bypass NAT by addressing private LAN or inner CGNAT IPs directly.
		_, _ = srv.WriteToUDPAddrPort([]byte("bypass-lan"), aSock.AddrPort())
		if _, _, got := readDatagramWithin(t, aSock, 100*time.Millisecond); got {
			t.Fatal("external host bypassed NAT and delivered UDP directly to private LAN IP")
		}
		_, _ = srv.WriteToUDPAddrPort([]byte("bypass-inner-cgnat"), lanSock.AddrPort())
		if _, _, got := readDatagramWithin(t, lanSock, 100*time.Millisecond); got {
			t.Fatal("external host bypassed Double-NAT and delivered UDP directly to inner LAN IP")
		}
		if _, err := srvHost.DialTCP(context.Background(), netip.AddrPortFrom(aHost.Addr(), 40443)); err == nil {
			t.Fatal("external host bypassed NAT and dialed private LAN TCP listener directly")
		}

		// P1-4 regression: two distinct NATs sharing overlapping 192.168.1.0/24 LANs MUST NOT cross-deliver.
		gwOverlap1 := netw.AddNAT(PortRestrictedNATConfig(netip.MustParseAddr("198.18.40.1"), netip.MustParsePrefix("192.168.1.0/24")))
		gwOverlap2 := netw.AddNAT(PortRestrictedNATConfig(netip.MustParseAddr("198.18.41.1"), netip.MustParsePrefix("192.168.1.0/24")))
		h1 := gwOverlap1.HostAt("o1", netip.MustParseAddr("192.168.1.10"))
		h2 := gwOverlap2.HostAt("o2", netip.MustParseAddr("192.168.1.20"))
		s1, err := h1.ListenUDP(netip.AddrPortFrom(h1.Addr(), 40001))
		if err != nil {
			t.Fatal(err)
		}
		defer s1.Close()
		s2, err := h2.ListenUDP(netip.AddrPortFrom(h2.Addr(), 40002))
		if err != nil {
			t.Fatal(err)
		}
		defer s2.Close()
		_, _ = s1.WriteToUDPAddrPort([]byte("cross-nat-lan"), s2.AddrPort())
		if _, _, got := readDatagramWithin(t, s2, 100*time.Millisecond); got {
			t.Fatal("distinct NAT gateways sharing 192.168.1.0/24 leaked UDP directly across LANs")
		}
	})
}
