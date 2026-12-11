package ivnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/state"
	"gosuda.org/ivnp/veil"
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

	pubNet := I2PNetwork()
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
		WithListenTCP(ntcpAddrC),
		WithAdvertiseTCP(ntcpAddrC),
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
		WithListenTCP(ntcpAddrD),
		WithAdvertiseTCP(ntcpAddrD),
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
	snapA, err := routerA.Metrics(netName)
	if err != nil {
		t.Fatalf("routerA.Metrics: %v", err)
	}
	if snapA.Transport.VTLSHandshakeX25519MLKEM768 == 0 || snapA.Transport.VTLSHandshakeX25519 != 0 {
		t.Fatalf("routerA VTLS handshake metrics = (pq=%d, x25519=%d), want pq>0 x25519=0",
			snapA.Transport.VTLSHandshakeX25519MLKEM768, snapA.Transport.VTLSHandshakeX25519)
	}
	snapB, err := routerB.Metrics(netName)
	if err != nil {
		t.Fatalf("routerB.Metrics: %v", err)
	}
	if snapB.Transport.VQUICHandshakeX25519MLKEM768 == 0 || snapB.Transport.VQUICHandshakeX25519 != 0 {
		t.Fatalf("routerB VQUIC handshake metrics = (pq=%d, x25519=%d), want pq>0 x25519=0",
			snapB.Transport.VQUICHandshakeX25519MLKEM768, snapB.Transport.VQUICHandshakeX25519)
	}
}

func TestOfficialIVNP105DualHomedSharedPortAndHappyEyeballs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. Validate official IVNPRouterConfig preset defaults and WithAllNetworks propagation.
	pubPreset := IVNPRouterConfig(
		WithAllNetworks(
			WithListen(netip.MustParseAddrPort("0.0.0.0:443")),
			WithAdvertise(netip.MustParseAddrPort("203.0.113.10:443")),
		),
	)
	if !pubPreset.SharedPorts || len(pubPreset.Networks) != 2 {
		t.Fatalf("IVNPRouterConfig unexpected shape: shared=%t nets=%d", pubPreset.SharedPorts, len(pubPreset.Networks))
	}
	if pubPreset.Networks[0].NetworkID != NetworkIDIVNP || pubPreset.Networks[1].NetworkID != NetworkIDPublicI2P {
		t.Fatalf("IVNPRouterConfig netIDs = [%d, %d], want [105, 2]", pubPreset.Networks[0].NetworkID, pubPreset.Networks[1].NetworkID)
	}
	if pubPreset.Networks[1].NTCP2.Advertised != netip.MustParseAddrPort("203.0.113.10:443") ||
		pubPreset.Networks[1].SSU2.Advertised != netip.MustParseAddrPort("203.0.113.10:443") {
		t.Fatalf("WithAllNetworks did not apply Advertised onto i2p: ntcp2=%v ssu2=%v",
			pubPreset.Networks[1].NTCP2.Advertised, pubPreset.Networks[1].SSU2.Advertised)
	}
	if _, defNet, err := networkSpecs(pubPreset); err != nil || defNet != NetworkNameIVNP {
		t.Fatalf("networkSpecs(IVNPRouterConfig) def=%q err=%v", defNet, err)
	}

	// 2. Boot a real dual-homed IVNPRouterConfig (ivnp_net=105 + i2p=2) on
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
	dualOfficialCfg := IVNPRouterConfig(
		WithAllNetworks(
			WithListen(zero),
			WithAdvertise(zero),
			WithPeerAddressPolicy(PeerAddressPolicyAny),
			WithDisableReseed(),
		),
		WithNetwork(NetworkNamePublicI2P,
			WithNetworkProfile(NetworkProfileDirect),
			WithAllowZeroHop(),
			WithListen(zero),
			WithAdvertise(zero),
			WithExploratoryPool(TunnelPoolConfig{
				Inbound:     TunnelDirectionConfig{ZeroHop: true, Count: 1},
				Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
				RenewBefore: 180 * time.Second,
			}),
		),
		WithLogger(logger),
	)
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
	wantDV := strconv.Itoa(int(veil.SNIDBVersion))
	for _, style := range []string{"VTLS", "VQUIC"} {
		opts := ivnpOpts[style]
		if opts["dv"] != wantDV || strings.TrimSpace(opts["sc"]) == "" || strings.TrimSpace(opts["sb"]) == "" {
			t.Fatalf("official %s missing auto-pinned SNI bitset options (want dv=%s): %+v", style, wantDV, opts)
		}
	}
	if ivnpOpts["VTLS"]["pq"] != "1" {
		t.Fatalf("official VTLS RouterAddress missing pq=1 option: %+v", ivnpOpts["VTLS"])
	}
	if ivnpOpts["VQUIC"]["pq"] != "1" {
		t.Fatalf("official VQUIC RouterAddress missing pq=1 option: %+v", ivnpOpts["VQUIC"])
	}
	if ivnpOpts["VTLS"]["sc"] != ivnpOpts["VQUIC"]["sc"] || ivnpOpts["VTLS"]["sb"] != ivnpOpts["VQUIC"]["sb"] {
		t.Fatalf("official VTLS and VQUIC auto-pin diverged on same node: vtls=%+v vquic=%+v", ivnpOpts["VTLS"], ivnpOpts["VQUIC"])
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
		primary := IVNPNetwork(
			WithListen(zero),
			WithAdvertise(zero),
			WithPeerAddressPolicy(PeerAddressPolicyAny),
			WithParticipation(ParticipationContributor),
			WithDisableReseed(),
		)
		primary.Profile = NetworkProfileDirect
		primary.Exploratory = TunnelPoolConfig{
			Inbound:     TunnelDirectionConfig{ZeroHop: true, Count: 2},
			Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 2},
			RenewBefore: 180 * time.Second,
		}
		secondary := NewDirectNetwork(secondaryName, NetworkIDIVNPTestnet,
			WithListen(zero),
			WithAdvertise(zero),
			WithSharedPort(),
		)
		return NewRouterConfig(primary, secondary).With(
			WithSharedPorts(),
			WithLogger(logger),
		)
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
			if o105[style]["dv"] != wantDV || o105[style]["sc"] == "" || o105[style]["sb"] == "" {
				t.Fatalf("%s %s missing auto-pinned bitset options (want dv=%s): %+v", label, style, wantDV, o105[style])
			}
		}
		if o105["VTLS"]["sc"] != o105["VQUIC"]["sc"] || o105["VTLS"]["sb"] != o105["VQUIC"]["sb"] {
			t.Fatalf("%s VTLS and VQUIC auto-pin diverged on same node: vtls=%+v vquic=%+v", label, o105["VTLS"], o105["VQUIC"])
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

	// Bind ONE shared .b32.i2p destination on each router using DefaultDestinationConfig():
	// empty Networks inherits both router networks [ivnp_net, secondary_net], and zero
	// Tunnels inherits each network's Direct profile (0-hop) automatically!
	destCfg := DefaultDestinationConfig(WithReadyMode(ReadyBlocking))
	if destCfg.ReadyMode != ReadyBlocking || destCfg.DialPolicy.Strategy != DialHappyEyeballs || len(destCfg.Networks) != 0 {
		t.Fatalf("DefaultDestinationConfig unexpected defaults: %+v", destCfg)
	}

	serverDest, err := routerB.NewDestination(ctx, destCfg)
	if err != nil {
		t.Fatalf("B NewDestination: %v", err)
	}
	defer serverDest.Close()
	if got := serverDest.Networks(); len(got) != 2 || got[0] != NetworkNameIVNP || got[1] != secondaryName {
		t.Fatalf("B inherited networks = %v, want [%s %s]", got, NetworkNameIVNP, secondaryName)
	}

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
		if info, ok := ConnInfo(conn); !ok || (info.Network != NetworkNameIVNP && info.Network != secondaryName) {
			t.Fatalf("ConnInfo = %+v (ok=%t), want %q or %q", info, ok, NetworkNameIVNP, secondaryName)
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
		if info, ok := ConnInfo(conn); !ok || info.Network != NetworkNameIVNP {
			t.Fatalf("ConnInfo = %+v (ok=%t), want %q", info, ok, NetworkNameIVNP)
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
		snapA, err := routerA.Metrics(NetworkNameIVNP)
		if err != nil {
			t.Fatalf("routerA.Metrics: %v", err)
		}
		snapB, err := routerB.Metrics(NetworkNameIVNP)
		if err != nil {
			t.Fatalf("routerB.Metrics: %v", err)
		}
		if snapA.Garlic.NewSessionSentMLKEM1024 == 0 || snapB.Garlic.NewSessionReceivedMLKEM1024 == 0 {
			t.Fatalf("expected ML-KEM-1024 Garlic NewSession between default IVNP destinations: A=%+v B=%+v", snapA.Garlic, snapB.Garlic)
		}
		if snapA.Garlic.NewSessionSentX25519 != 0 || snapB.Garlic.NewSessionReceivedX25519 != 0 {
			t.Fatalf("unexpected X25519 Garlic fallback between default IVNP destinations: A=%+v B=%+v", snapA.Garlic, snapB.Garlic)
		}
	})

	// 3. Explicit dial to the EXACT SAME .b32.i2p address over secondary_net (netId 106) on the SAME port!
	t.Run("explicit_secondary_net_106_same_port", func(t *testing.T) {
		conn, dialErr := clientDest.DialContext(ctx, secondaryName, target)
		if dialErr != nil {
			t.Fatalf("DialContext(secondary_net): %v", dialErr)
		}
		defer conn.Close()
		if info, ok := ConnInfo(conn); !ok || info.Network != secondaryName {
			t.Fatalf("ConnInfo = %+v (ok=%t), want %q", info, ok, secondaryName)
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
		snapA, err := routerA.Metrics(secondaryName)
		if err != nil {
			t.Fatalf("routerA.Metrics(%s): %v", secondaryName, err)
		}
		snapB, err := routerB.Metrics(secondaryName)
		if err != nil {
			t.Fatalf("routerB.Metrics(%s): %v", secondaryName, err)
		}
		if snapA.Garlic.NewSessionSentMLKEM1024 == 0 || snapB.Garlic.NewSessionReceivedMLKEM1024 == 0 {
			t.Fatalf("expected ML-KEM-1024 Garlic NewSession on %s: A=%+v B=%+v", secondaryName, snapA.Garlic, snapB.Garlic)
		}
		if snapA.Garlic.NewSessionSentX25519 != 0 || snapB.Garlic.NewSessionReceivedX25519 != 0 {
			t.Fatalf("unexpected X25519 Garlic fallback on %s: A=%+v B=%+v", secondaryName, snapA.Garlic, snapB.Garlic)
		}
	})
}

func TestVTLSOnlyForcedSNIAndRouterDrain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	buildVTLSOnly := func(forcedSNI string) RouterConfig {
		bind := netip.MustParseAddrPort("127.0.0.1:0")
		netCfg := NewDirectNetwork(NetworkNameIVNP, NetworkIDIVNP,
			WithDisableReseed(),
			WithDisableNTCP2(),
			WithDisableSSU2(),
			WithDisableVQUIC(),
			WithVTLS(VeilTransportConfig{
				TransportConfig: TransportConfig{
					Enabled:     true,
					Bind:        bind,
					Advertised:  bind,
					MaxSessions: 32,
					IdleTimeout: 5 * time.Minute,
				},
				SNIs:           []string{forcedSNI},
				DisableAutoPin: true,
			}),
		)
		return NewRouterConfig(netCfg).With(WithLogger(logger))
	}

	routerA, err := NewRouter(ctx, buildVTLSOnly("relay-a.example.com"))
	if err != nil {
		t.Fatalf("NewRouter(A): %v", err)
	}
	defer routerA.Close()
	routerB, err := NewRouter(ctx, buildVTLSOnly("relay-b.example.com"))
	if err != nil {
		t.Fatalf("NewRouter(B): %v", err)
	}
	defer routerB.Close()

	riA, err := routerA.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(A): %v", err)
	}
	riB, err := routerB.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(B): %v", err)
	}
	portsA, optsA := inspectVTLSAddresses(t, riA)
	if len(portsA) != 1 || portsA["VTLS"] == "" {
		t.Fatalf("VTLS-only RouterInfo addresses = %+v, want only VTLS", portsA)
	}
	if optsA["VTLS"]["sni"] != "relay-a.example.com" || optsA["VTLS"]["sc"] != "" || optsA["VTLS"]["sb"] != "" {
		t.Fatalf("VTLS forced SNI options = %+v, want sni=relay-a.example.com with no auto-pin bitsets", optsA["VTLS"])
	}

	if _, err := routerA.ImportRouterInfo(ctx, NetworkNameIVNP, riB); err != nil {
		t.Fatalf("A import B: %v", err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, NetworkNameIVNP, riA); err != nil {
		t.Fatalf("B import A: %v", err)
	}
	if err := routerA.WaitReady(ctx); err != nil {
		t.Fatalf("routerA.WaitReady: %v", err)
	}
	if err := routerB.WaitReady(ctx); err != nil {
		t.Fatalf("routerB.WaitReady: %v", err)
	}

	// Drain completes immediately when no participating transit tunnels exist and
	// marks the router draining in metrics.
	if err := routerA.Drain(ctx); err != nil {
		t.Fatalf("routerA.Drain: %v", err)
	}
	snap, err := routerA.Metrics(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("routerA.Metrics: %v", err)
	}
	if snap.Lifecycle.Draining != 1 || snap.Tunnel.ParticipatingActive != 0 {
		t.Fatalf("metrics after Drain = draining:%d participating:%d, want 1/0",
			snap.Lifecycle.Draining, snap.Tunnel.ParticipatingActive)
	}
}

func TestVQUICOneHopColdStartSmallDatagram3ReplyOrdering(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	makeNode := func() (*Router, *Destination) {
		netCfg := IVNPNetwork(
			WithListen(netip.MustParseAddrPort("127.0.0.1:0")),
			WithAdvertise(netip.MustParseAddrPort("127.0.0.1:0")),
			WithDisableNTCP2(),
			WithDisableSSU2(),
			WithDisableVTLS(),
			WithParticipation(ParticipationContributor),
			WithPeerAddressPolicy(PeerAddressPolicyAny),
			WithBucketSubnetQuota(0),
			WithIPRestriction(0),
			WithDisableReseed(),
			WithNetDBConfig(NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
		)
		cfg := NewRouterConfig(netCfg).With(WithLogger(logger))
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		d, err := r.NewDestination(ctx, DefaultDestinationConfig(
			WithReadyMode(ReadyAsync),
			WithHopsOn(NetworkNameIVNP, 1, 1),
			WithTunnelsOn(NetworkNameIVNP, TunnelPoolConfig{
				Inbound:  TunnelDirectionConfig{Count: 2, Backup: 2},
				Outbound: TunnelDirectionConfig{Count: 2, Backup: 2},
			}),
		))
		if err != nil {
			_ = r.Close()
			t.Fatalf("NewDestination: %v", err)
		}
		return r, d
	}

	routerA, destA := makeNode()
	defer routerA.Close()
	defer destA.Close()
	routerB, destB := makeNode()
	defer routerB.Close()
	defer destB.Close()

	riA, err := routerA.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(A): %v", err)
	}
	riB, err := routerB.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(B): %v", err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, NetworkNameIVNP, riB); err != nil {
		t.Fatalf("ImportRouterInfo(A<-B): %v", err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, NetworkNameIVNP, riA); err != nil {
		t.Fatalf("ImportRouterInfo(B<-A): %v", err)
	}
	if err := routerA.WaitReady(ctx); err != nil {
		t.Fatalf("routerA.WaitReady: %v", err)
	}
	if err := routerB.WaitReady(ctx); err != nil {
		t.Fatalf("routerB.WaitReady: %v", err)
	}
	if err := destA.WaitReady(ctx); err != nil {
		t.Fatalf("destA.WaitReady: %v", err)
	}
	if err := destB.WaitReady(ctx); err != nil {
		t.Fatalf("destB.WaitReady: %v", err)
	}

	dgA, err := destA.ListenUnauthPacketContext(ctx, NetworkNameIVNP+"-datagram3", ":4020")
	if err != nil {
		t.Fatalf("ListenUnauthPacketContext(A): %v", err)
	}
	dgB, err := destB.ListenUnauthPacketContext(ctx, NetworkNameIVNP+"-datagram3", ":0")
	if err != nil {
		_ = dgA.Close()
		t.Fatalf("ListenUnauthPacketContext(B): %v", err)
	}
	defer dgB.Close()

	addrA, err := ParseAddr(destA.B32() + ":4020")
	if err != nil {
		_ = dgA.Close()
		t.Fatalf("ParseAddr(A): %v", err)
	}
	addrB, err := ParseAddr(destB.B32() + ":" + strconv.Itoa(int(dgB.LocalAddr().Port)))
	if err != nil {
		_ = dgA.Close()
		t.Fatalf("ParseAddr(B): %v", err)
	}

	echoErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		n, _, readErr := dgA.ReadPacket(buf)
		if readErr != nil {
			echoErr <- readErr
			return
		}
		_, writeErr := dgA.WriteTo(buf[:n], addrB)
		echoErr <- writeErr
	}()
	echoJoined := false
	defer func() {
		_ = dgA.Close()
		if !echoJoined {
			<-echoErr
		}
	}()

	payload := []byte("ivnp-datagram3-proto20-ratchet-ping")
	if _, err := dgB.WriteTo(payload, addrA); err != nil {
		t.Fatalf("WriteTo(B->A): %v", err)
	}
	_ = dgB.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 512)
	n, _, err := dgB.ReadPacket(buf)
	if err != nil {
		t.Fatalf("cold-start Datagram3 reply lost or timed out: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("echo = %q, want %q", buf[:n], payload)
	}
	echoJoined = true
	if err := <-echoErr; err != nil {
		t.Fatalf("responder echo error: %v", err)
	}

	snapB, err := routerB.Metrics(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("routerB.Metrics: %v", err)
	}
	if snapB.Transport.VQUICHandshakeX25519MLKEM768+snapB.Transport.VQUICHandshakeX25519 == 0 {
		t.Fatalf("expected VQUIC transport session, metrics = %+v", snapB.Transport)
	}
}

func inspectVTLSAddresses(t *testing.T, raw []byte) (map[string]string, map[string]map[string]string) {
	t.Helper()
	ri, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		t.Fatalf("ParseRouterInfo: %v", err)
	}
	ports := make(map[string]string)
	optsByStyle := make(map[string]map[string]string)
	addrs := ri.Addresses()
	for {
		addr, ok, iterErr := addrs.Next()
		if iterErr != nil {
			t.Fatalf("Addresses.Next: %v", iterErr)
		}
		if !ok {
			break
		}
		style := string(addr.TransportStyle)
		opts := make(map[string]string)
		entries := addr.Options.Iterator()
		for {
			k, v, hasMore, mErr := entries.Next()
			if mErr != nil {
				t.Fatalf("Options.Next: %v", mErr)
			}
			if !hasMore {
				break
			}
			opts[string(k)] = string(v)
		}
		ports[style] = opts["port"]
		optsByStyle[style] = opts
	}
	return ports, optsByStyle
}
