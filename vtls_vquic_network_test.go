package ivnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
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
