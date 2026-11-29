package ivnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/state"
)

func TestVTLSAndVQUICRejectedOnPublicNetworkAndZeroLeakage(t *testing.T) {
	// 1. Go API must reject VTLS and VQUIC on netId=2 or NetworkProfilePublic.
	vtlsCfg := VeilTransportConfig{
		TransportConfig: TransportConfig{
			Enabled:     true,
			Bind:        netip.MustParseAddrPort("127.0.0.1:0"),
			MaxSessions: 16,
			IdleTimeout: time.Minute,
		},
	}
	if _, err := NewRouter(t.Context(), NewRouterConfig(
		NewNetwork("i2p", NetworkIDPublicI2P, WithVTLS(vtlsCfg)),
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewRouter(netId=2, VTLS) err = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewRouter(t.Context(), NewRouterConfig(
		NewNetwork("i2p", NetworkIDPublicI2P, WithVQUIC(vtlsCfg)),
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewRouter(netId=2, VQUIC) err = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewRouter(t.Context(), NewRouterConfig(
		NewNetwork("privpub", 77, WithVTLS(vtlsCfg)), // Profile defaults to NetworkProfilePublic!
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewRouter(Profile=public, VTLS) err = %v, want ErrInvalidConfig", err)
	}

	// 2. INI configuration parser must also reject [vtls]/[vquic] on netId=2.
	if _, err := state.ConfigurationParseOperating("[network]\nid = 2\nprofile = public\n[vtls]\nenabled = true\n", "/tmp/ivnp.conf"); !errors.Is(err, state.ConfigurationErrInvalidOperating) {
		t.Fatalf("ParseOperating(netId=2, vtls=true) err = %v, want ErrInvalidOperating", err)
	}
	if _, err := state.ConfigurationParseOperating("[network]\nid = 77\nprofile = dedicated\n[ntcp2]\nenabled = false\n[ssu2]\nenabled = false\n[vquic]\nenabled = true\nshort_id = deadbeef\nsni = fonts.gstatic.com,www.kernel.org\n", "/tmp/ivnp.conf"); err != nil {
		t.Fatalf("ParseOperating(dedicated VQUIC-only) unexpected error: %v", err)
	}

	// 3. Dual-context router serving public (netId=2) + dedicated (netId=77 with VTLS+VQUIC)
	// must leak ZERO VTLS/VQUIC addresses, ShortIDs, or SNIs into the public RouterInfo!
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	vtlsAddr := reserveLoopbackTCPPort(t)
	vquicAddr := reserveLoopbackUDPPort(t)
	const secretShortID = "c0ffee1234567890"
	const secretSNI = "swcdn.apple.com"

	pubNet := DefaultI2PNetwork()
	pubNet.Bootstrap = BootstrapConfig{} // no external reseed in unit test
	pubNet.NTCP2 = TransportConfig{Enabled: true, OutboundOnly: true, MaxSessions: 16, IdleTimeout: time.Minute}
	pubNet.SSU2 = TransportConfig{Enabled: true, OutboundOnly: true, MaxSessions: 16, IdleTimeout: time.Minute}

	privNet := NewDirectNetwork("priv", 77,
		WithDisableNTCP2(),
		WithDisableSSU2(),
		WithVTLS(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: vtlsAddr, Advertised: vtlsAddr},
			ShortID:         secretShortID,
			SNIs:            []string{secretSNI},
		}),
		WithVQUIC(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: vquicAddr, Advertised: vquicAddr},
			ShortID:         secretShortID,
			SNIs:            []string{"fonts.gstatic.com"},
		}),
	)

	cfg := NewRouterConfig(pubNet, privNet)
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := NewRouter(ctx, cfg)
	if err != nil {
		t.Fatalf("NewRouter dual-context: %v", err)
	}
	defer r.Close()

	pubRaw, err := r.ExportLocalRouterInfo("i2p")
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(i2p): %v", err)
	}
	if bytes.Contains(pubRaw, []byte("VTLS")) || bytes.Contains(pubRaw, []byte("VQUIC")) ||
		bytes.Contains(pubRaw, []byte(secretShortID)) || bytes.Contains(pubRaw, []byte(secretSNI)) {
		t.Fatal("public netId=2 RouterInfo leaked dedicated VTLS/VQUIC metadata")
	}
	pubRI, err := foundation.NetworkDatabaseParseRouterInfo(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	addrs := pubRI.Addresses()
	for {
		addr, ok, addrErr := addrs.Next()
		if addrErr != nil || !ok {
			break
		}
		if string(addr.TransportStyle) == "VTLS" || string(addr.TransportStyle) == "VQUIC" {
			t.Fatalf("public RouterInfo contains disallowed transport %q", string(addr.TransportStyle))
		}
	}

	privRaw, err := r.ExportLocalRouterInfo("priv")
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(priv): %v", err)
	}
	privRI, err := foundation.NetworkDatabaseParseRouterInfo(privRaw)
	if err != nil {
		t.Fatal(err)
	}
	var sawVTLS, sawVQUIC bool
	privAddrs := privRI.Addresses()
	for {
		addr, ok, addrErr := privAddrs.Next()
		if addrErr != nil || !ok {
			break
		}
		switch string(addr.TransportStyle) {
		case "VTLS":
			sawVTLS = true
		case "VQUIC":
			sawVQUIC = true
		}
	}
	if !sawVTLS || !sawVQUIC {
		t.Fatalf("dedicated RouterInfo missing expected transports: VTLS=%t VQUIC=%t", sawVTLS, sawVQUIC)
	}
}

func TestDedicatedHeterogeneousProtocolSetsInteroperateEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	const netID uint32 = 77
	const netName = "ivnp77"

	// Router A: {VTLS} only
	vtlsAddrA := reserveLoopbackTCPPort(t)
	cfgA := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithDisableNTCP2(),
		WithDisableSSU2(),
		WithVTLS(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: vtlsAddrA, Advertised: vtlsAddrA},
			SNIs:            []string{"swcdn.apple.com", "fonts.gstatic.com"},
		}),
	))
	cfgA.Logger = logger

	// Router B: {VQUIC} only
	vquicAddrB := reserveLoopbackUDPPort(t)
	cfgB := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithDisableNTCP2(),
		WithDisableSSU2(),
		WithVQUIC(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: vquicAddrB, Advertised: vquicAddrB},
			SNIs:            []string{"fonts.gstatic.com", "www.kernel.org"},
		}),
	))
	cfgB.Logger = logger

	// Router C: {VTLS, VQUIC, NTCP2} bridge router
	vtlsAddrC := reserveLoopbackTCPPort(t)
	vquicAddrC := reserveLoopbackUDPPort(t)
	ntcpAddrC := reserveLoopbackTCPPort(t)
	cfgC := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithListenAddress(ntcpAddrC, netip.AddrPort{}),
		WithAdvertisedAddress(ntcpAddrC, netip.AddrPort{}),
		WithDisableSSU2(),
		WithVTLS(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: vtlsAddrC, Advertised: vtlsAddrC},
			SNIs:            []string{"swcdn.apple.com", "fonts.gstatic.com"},
		}),
		WithVQUIC(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: vquicAddrC, Advertised: vquicAddrC},
			SNIs:            []string{"fonts.gstatic.com", "www.kernel.org"},
		}),
	))
	cfgC.Logger = logger

	// Router D: {NTCP2} only (legacy/standard transport subset)
	ntcpAddrD := reserveLoopbackTCPPort(t)
	cfgD := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithListenAddress(ntcpAddrD, netip.AddrPort{}),
		WithAdvertisedAddress(ntcpAddrD, netip.AddrPort{}),
		WithDisableSSU2(),
	))
	cfgD.Logger = logger

	startRouter := func(cfg RouterConfig) *Router {
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}
	routerA := startRouter(cfgA)
	routerB := startRouter(cfgB)
	routerC := startRouter(cfgC)
	routerD := startRouter(cfgD)

	// Exchange RouterInfos between C and every heterogeneous peer {A, B, D}.
	riA, err := routerA.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatal(err)
	}
	riB, err := routerB.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatal(err)
	}
	riC, err := routerC.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatal(err)
	}
	riD, err := routerD.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		r  *Router
		ri []byte
	}{
		{routerA, riC}, {routerC, riA},
		{routerB, riC}, {routerC, riB},
		{routerD, riC}, {routerC, riD},
	} {
		if _, err := pair.r.ImportRouterInfo(ctx, netName, pair.ri); err != nil {
			t.Fatalf("ImportRouterInfo: %v", err)
		}
	}
	for name, r := range map[string]*Router{"A(VTLS)": routerA, "B(VQUIC)": routerB, "C(Hub)": routerC, "D(NTCP2)": routerD} {
		if err := r.WaitReadyNetwork(ctx, netName); err != nil {
			t.Fatalf("WaitReadyNetwork(%s): %v", name, err)
		}
	}

	// Host an echo service on Router C ({VTLS, VQUIC, NTCP2}).
	serverDest, err := routerC.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatalf("C NewDestination: %v", err)
	}
	defer serverDest.Close()
	ln, err := serverDest.ListenContext(ctx, "stream", ":9000")
	if err != nil {
		t.Fatalf("C ListenContext: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	// Verify A ({VTLS} only), B ({VQUIC} only), and D ({NTCP2} only) all connect
	// to C's destination and complete full bidirectional I2P streaming echoes!
	for _, tc := range []struct {
		name    string
		client  *Router
		payload string
	}{
		{"A_VTLS_only_to_C", routerA, "hello-over-vtls-stream"},
		{"B_VQUIC_only_to_C", routerB, "hello-over-vquic-stream"},
		{"D_NTCP2_only_to_C", routerD, "hello-over-ntcp2-stream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientDest, destErr := tc.client.NewDestination(ctx, DestinationConfig{})
			if destErr != nil {
				t.Fatalf("NewDestination(%s): %v", tc.name, destErr)
			}
			defer clientDest.Close()

			conn, dialErr := clientDest.DialStream(ctx, net.JoinHostPort(serverDest.B32(), "9000"))
			if dialErr != nil {
				t.Fatalf("DialContext(%s): %v", tc.name, dialErr)
			}
			defer conn.Close()
			if _, writeErr := conn.Write([]byte(tc.payload)); writeErr != nil {
				t.Fatalf("Write(%s): %v", tc.name, writeErr)
			}
			reply := make([]byte, len(tc.payload))
			if _, readErr := io.ReadFull(conn, reply); readErr != nil {
				t.Fatalf("ReadFull(%s): %v", tc.name, readErr)
			}
			if string(reply) != tc.payload {
				t.Fatalf("%s echo = %q, want %q", tc.name, string(reply), tc.payload)
			}
		})
	}
}

func TestOfficialIVNP105DualHomedSharedPortAndHappyEyeballs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. Validate official DefaultIVNPRouterConfig preset defaults and public-IP propagation.
	pubPreset := DefaultIVNPRouterConfig(
		WithListenAddress(netip.MustParseAddrPort("0.0.0.0:443"), netip.MustParseAddrPort("0.0.0.0:443")),
		WithAdvertisedAddress(netip.MustParseAddrPort("203.0.113.10:443"), netip.MustParseAddrPort("203.0.113.10:443")),
	)
	if !pubPreset.SharedPorts || pubPreset.DefaultNetwork != NetworkNameIVNP || len(pubPreset.Networks) != 2 {
		t.Fatalf("DefaultIVNPRouterConfig unexpected shape: shared=%t def=%q nets=%d", pubPreset.SharedPorts, pubPreset.DefaultNetwork, len(pubPreset.Networks))
	}
	if pubPreset.Networks[0].NetworkID != NetworkIDIVNP || pubPreset.Networks[1].NetworkID != NetworkIDPublicI2P {
		t.Fatalf("DefaultIVNPRouterConfig netIDs = [%d, %d], want [105, 2]", pubPreset.Networks[0].NetworkID, pubPreset.Networks[1].NetworkID)
	}
	if pubPreset.Networks[1].NTCP2.Advertised != netip.MustParseAddrPort("203.0.113.10:443") ||
		pubPreset.Networks[1].SSU2.Advertised != netip.MustParseAddrPort("203.0.113.10:443") {
		t.Fatalf("DefaultIVNPRouterConfig did not mirror global-unicast Advertised onto i2p: ntcp2=%v ssu2=%v",
			pubPreset.Networks[1].NTCP2.Advertised, pubPreset.Networks[1].SSU2.Advertised)
	}
	if _, defNet, err := networkSpecs(pubPreset); err != nil || defNet != NetworkNameIVNP {
		t.Fatalf("networkSpecs(DefaultIVNPRouterConfig) def=%q err=%v", defNet, err)
	}

	// 2. Boot a real dual-homed DefaultIVNPRouterConfig (ivnp_net=105 + i2p=2) on
	// loopback ephemeral ports and verify:
	// - SINGLE shared OS TCP port across ivnp_net(VTLS, NTCP2) and i2p(NTCP2)
	// - SINGLE shared OS UDP port across ivnp_net(VQUIC, SSU2) and i2p(SSU2)
	// - Auto-pinned SNI bitsets (dv=1, sc, sb) on ivnp_net VTLS and VQUIC
	// - ZERO VTLS/VQUIC leakage into public i2p (netId=2) RouterInfo
	extractPortsAndOpts := func(t *testing.T, label string, raw []byte) (map[string]string, map[string]map[string]string) {
		t.Helper()
		ri, parseErr := foundation.NetworkDatabaseParseRouterInfo(raw)
		if parseErr != nil {
			t.Fatalf("%s parse RouterInfo: %v", label, parseErr)
		}
		ports := make(map[string]string)
		optsByStyle := make(map[string]map[string]string)
		addrs := ri.Addresses()
		for {
			addr, ok, nextErr := addrs.Next()
			if nextErr != nil || !ok {
				break
			}
			style := string(addr.TransportStyle)
			m := make(map[string]string)
			it := addr.Options.Iterator()
			for {
				k, v, hasNext, itErr := it.Next()
				if itErr != nil || !hasNext {
					break
				}
				m[string(k)] = string(v)
			}
			ports[style] = m["port"]
			optsByStyle[style] = m
		}
		return ports, optsByStyle
	}

	zero := netip.MustParseAddrPort("127.0.0.1:0")
	dualOfficialCfg := DefaultIVNPRouterConfig(
		WithListenAddress(zero, zero),
		WithAdvertisedAddress(zero, zero),
		WithDisableReseed(),
	)
	dualOfficialCfg.Logger = logger
	dualOfficialCfg.Networks[1].Profile = NetworkProfileDirect
	dualOfficialCfg.Networks[1].Bootstrap = BootstrapConfig{}
	dualOfficialCfg.Networks[1].TunnelPolicy.AllowZeroHopOnPublic = true
	dualOfficialCfg.Networks[1].NTCP2.Advertised = zero
	dualOfficialCfg.Networks[1].SSU2.Advertised = zero
	dualOfficialCfg.Networks[1].Exploratory = TunnelPoolConfig{
		Inbound:     TunnelDirectionConfig{ZeroHop: true, Count: 1},
		Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
		RenewBefore: 180 * time.Second,
	}
	officialRouter, err := NewRouter(ctx, dualOfficialCfg)
	if err != nil {
		t.Fatalf("NewRouter(official dual-homed): %v", err)
	}
	rawOfficialIVNP, err := officialRouter.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	rawOfficialI2P, err := officialRouter.ExportLocalRouterInfo(NetworkNamePublicI2P)
	if err != nil {
		t.Fatal(err)
	}
	_ = officialRouter.Close()

	for _, forbidden := range []string{"VTLS", "VQUIC"} {
		if bytes.Contains(rawOfficialI2P, []byte(forbidden)) {
			t.Fatalf("official dual-homed public netId=2 RouterInfo leaked %q", forbidden)
		}
	}
	ivnpPorts, ivnpOpts := extractPortsAndOpts(t, "official-ivnp", rawOfficialIVNP)
	i2pPorts, _ := extractPortsAndOpts(t, "official-i2p", rawOfficialI2P)
	for _, style := range []string{"VTLS", "VQUIC"} {
		opts := ivnpOpts[style]
		if opts["dv"] != "1" || strings.TrimSpace(opts["sc"]) == "" || strings.TrimSpace(opts["sb"]) == "" {
			t.Fatalf("official %s missing auto-pinned SNI bitset options: %+v", style, opts)
		}
	}
	if tcpPort := ivnpPorts["VTLS"]; tcpPort == "" || ivnpPorts["NTCP2"] != tcpPort || i2pPorts["NTCP2"] != tcpPort {
		t.Fatalf("official dual-homed TCP ports not shared across netId 105 & 2: ivnp=%+v i2p=%+v", ivnpPorts, i2pPorts)
	}
	if udpPort := ivnpPorts["VQUIC"]; udpPort == "" || ivnpPorts["SSU2"] != udpPort || i2pPorts["SSU2"] != udpPort {
		t.Fatalf("official dual-homed UDP ports not shared across netId 105 & 2: ivnp=%+v i2p=%+v", ivnpPorts, i2pPorts)
	}

	// 3. Full real-socket E2E between two dual-homed routers sharing ONE TCP port
	// and ONE UDP port across ivnp_net (netId=105, VQUIC+VTLS+NTCP2+SSU2 with
	// auto-pinned SNI bitsets) and secondary_net (netId=106, NTCP2+SSU2 only),
	// sharing ONE .b32.i2p destination with Happy Eyeballs ("ivnp").
	const secondaryName = "secondary_net"
	buildLoopbackDualRouter := func() RouterConfig {
		primary := DefaultIVNPNetwork(
			WithListenAddress(zero, zero),
			WithAdvertisedAddress(zero, zero),
			WithDisableReseed(),
		)
		primary.Profile = NetworkProfileDirect
		primary.Exploratory = TunnelPoolConfig{
			Inbound:     TunnelDirectionConfig{ZeroHop: true, Count: 2},
			Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 2},
			RenewBefore: 180 * time.Second,
		}
		secondary := NewDirectNetwork(secondaryName, NetworkIDIVNPTestnet,
			WithListenAddress(zero, zero),
			WithAdvertisedAddress(zero, zero),
			WithSharedPort(),
		)
		cfg := NewRouterConfig(primary, secondary)
		cfg.DefaultNetwork = NetworkNameIVNP
		cfg.SharedPorts = true
		cfg.Logger = logger
		return cfg
	}

	routerA, err := NewRouter(ctx, buildLoopbackDualRouter())
	if err != nil {
		t.Fatalf("NewRouter(A): %v", err)
	}
	defer routerA.Close()
	routerB, err := NewRouter(ctx, buildLoopbackDualRouter())
	if err != nil {
		t.Fatalf("NewRouter(B): %v", err)
	}
	defer routerB.Close()

	inspectPair := func(label string, r *Router) (raw105, raw106 []byte) {
		t.Helper()
		raw105, err = r.ExportLocalRouterInfo(NetworkNameIVNP)
		if err != nil {
			t.Fatal(err)
		}
		raw106, err = r.ExportLocalRouterInfo(secondaryName)
		if err != nil {
			t.Fatal(err)
		}
		p105, o105 := extractPortsAndOpts(t, label+"-105", raw105)
		p106, _ := extractPortsAndOpts(t, label+"-106", raw106)
		for _, style := range []string{"VTLS", "VQUIC"} {
			if o105[style]["dv"] != "1" || o105[style]["sc"] == "" || o105[style]["sb"] == "" {
				t.Fatalf("%s %s missing auto-pinned bitset options: %+v", label, style, o105[style])
			}
		}
		if tcpPort := p105["VTLS"]; tcpPort == "" || p105["NTCP2"] != tcpPort || p106["NTCP2"] != tcpPort {
			t.Fatalf("%s TCP port not shared: 105=%+v 106=%+v", label, p105, p106)
		}
		if udpPort := p105["VQUIC"]; udpPort == "" || p105["SSU2"] != udpPort || p106["SSU2"] != udpPort {
			t.Fatalf("%s UDP port not shared: 105=%+v 106=%+v", label, p105, p106)
		}
		return raw105, raw106
	}

	riA105, riA106 := inspectPair("RouterA", routerA)
	riB105, riB106 := inspectPair("RouterB", routerB)

	if _, err := routerA.ImportRouterInfo(ctx, NetworkNameIVNP, riB105); err != nil {
		t.Fatalf("A import B 105: %v", err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, NetworkNameIVNP, riA105); err != nil {
		t.Fatalf("B import A 105: %v", err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, secondaryName, riB106); err != nil {
		t.Fatalf("A import B 106: %v", err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, secondaryName, riA106); err != nil {
		t.Fatalf("B import A 106: %v", err)
	}
	if err := routerA.WaitReadyAll(ctx); err != nil {
		t.Fatalf("routerA.WaitReadyAll: %v", err)
	}
	if err := routerB.WaitReadyAll(ctx); err != nil {
		t.Fatalf("routerB.WaitReadyAll: %v", err)
	}

	// Bind ONE shared .b32.i2p destination on each router using IVNPDestinationConfig() shape!
	destCfg := IVNPDestinationConfig()
	if destCfg.ReadyMode != ReadyAnyNetwork || destCfg.DialPolicy.Strategy != DialHappyEyeballs ||
		len(destCfg.Networks) != 2 || destCfg.Networks[0] != NetworkNameIVNP || destCfg.Networks[1] != NetworkNamePublicI2P {
		t.Fatalf("IVNPDestinationConfig unexpected defaults: %+v", destCfg)
	}
	destCfg.Networks = []string{NetworkNameIVNP, secondaryName}
	destCfg.ReadyMode = ReadyBlocking
	destCfg.Tunnels = DirectDestinationConfig().Tunnels

	serverDest, err := routerB.NewDestination(ctx, destCfg)
	if err != nil {
		t.Fatalf("B NewDestination: %v", err)
	}
	defer serverDest.Close()

	// Single merged listener on "ivnp" accepts from BOTH ivnp_net (105) and secondary_net (106).
	ln, err := serverDest.ListenContext(ctx, "ivnp", ":8080")
	if err != nil {
		t.Fatalf("B ListenContext(ivnp): %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	clientDest, err := routerA.NewDestination(ctx, destCfg)
	if err != nil {
		t.Fatalf("A NewDestination: %v", err)
	}
	defer clientDest.Close()

	target := net.JoinHostPort(serverDest.B32(), "8080")

	// 1. Dial with "ivnp" -> Happy Eyeballs races ivnp_net (t=0) -> secondary_net (t=250ms).
	t.Run("happy_eyeballs_ivnp", func(t *testing.T) {
		conn, dialErr := clientDest.DialContext(ctx, "ivnp", target)
		if dialErr != nil {
			t.Fatalf("DialContext(ivnp): %v", dialErr)
		}
		defer conn.Close()
		if gotNet := ConnectionNetwork(conn); gotNet != NetworkNameIVNP && gotNet != secondaryName {
			t.Fatalf("ConnectionNetwork = %q, want %q or %q", gotNet, NetworkNameIVNP, secondaryName)
		}
		const msg = "hello-ivnp-happy-eyeballs"
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != msg {
			t.Fatalf("echo = %q, want %q", string(buf), msg)
		}
	})

	// 2. Explicit dial over ivnp_net (netId 105) via shared port + auto-pinned SNI bitset!
	t.Run("explicit_ivnp_net_105", func(t *testing.T) {
		conn, dialErr := clientDest.DialContext(ctx, NetworkNameIVNP, target)
		if dialErr != nil {
			t.Fatalf("DialContext(ivnp_net): %v", dialErr)
		}
		defer conn.Close()
		if gotNet := ConnectionNetwork(conn); gotNet != NetworkNameIVNP {
			t.Fatalf("ConnectionNetwork = %q, want %q", gotNet, NetworkNameIVNP)
		}
		const msg = "hello-dedicated-105"
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != msg {
			t.Fatalf("echo = %q, want %q", string(buf), msg)
		}
	})

	// 3. Explicit dial to the EXACT SAME .b32.i2p address over secondary_net (netId 106) on the SAME port!
	t.Run("explicit_secondary_net_106_same_port", func(t *testing.T) {
		conn, dialErr := clientDest.DialContext(ctx, secondaryName, target)
		if dialErr != nil {
			t.Fatalf("DialContext(secondary_net): %v", dialErr)
		}
		defer conn.Close()
		if gotNet := ConnectionNetwork(conn); gotNet != secondaryName {
			t.Fatalf("ConnectionNetwork = %q, want %q", gotNet, secondaryName)
		}
		const msg = "hello-secondary-same-port"
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != msg {
			t.Fatalf("echo = %q, want %q", string(buf), msg)
		}
	})
}
