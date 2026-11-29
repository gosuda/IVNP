package ivnp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

func reserveLoopbackUDPPort(t *testing.T) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestClientNetworkAndParticipationLightConfig(t *testing.T) {
	clientNet := NewClientNetwork("corp", 88)
	cfg := NewRouterConfig(clientNet)
	specs, def, err := networkSpecs(cfg)
	if err != nil {
		t.Fatalf("NewClientNetwork specs: %v", err)
	}
	if def != "corp" || len(specs) != 1 {
		t.Fatalf("def=%q len=%d", def, len(specs))
	}
	op := specs[0].Operating
	if op.Network.Profile != NetworkProfileClient || op.Router.Transit || op.Router.Floodfill || !op.Router.DisableRouterInfoPublish {
		t.Fatalf("client operating router/profile = %+v %+v", op.Network, op.Router)
	}
	if !op.NTCP2.OutboundOnly || !op.SSU2.OutboundOnly || op.NTCP2.Keepalive != 45*time.Second || op.SSU2.Keepalive != 22*time.Second {
		t.Fatalf("client operating transports = ntcp2:%+v ssu2:%+v", op.NTCP2, op.SSU2)
	}
	if op.Tunnel.Hops != 1 || op.Tunnel.ZeroHop || !op.Tunnel.OutboundZeroHop {
		t.Fatalf("client operating tunnel = %+v", op.Tunnel)
	}

	destCfg := ClientDestinationConfig()
	if !destCfg.Tunnels.Outbound.ZeroHop || destCfg.Tunnels.Outbound.Hops != 0 || destCfg.Tunnels.Inbound.ZeroHop || destCfg.Tunnels.Inbound.Hops != 1 {
		t.Fatalf("ClientDestinationConfig tunnels = %+v", destCfg.Tunnels)
	}

	lightNet := NewDedicatedNetwork("light", 89,
		WithPublicParticipation(ParticipationLight),
		WithTransitLimits(TransitLimits{MaxTunnels: 4, MaxBandwidthBytesS: 64 << 10}),
		WithOutboundOnly(),
	)
	lightSpecs, _, err := networkSpecs(NewRouterConfig(lightNet))
	if err != nil {
		t.Fatalf("ParticipationLight specs: %v", err)
	}
	lightOp := lightSpecs[0].Operating
	if !lightOp.Router.Transit || lightOp.Router.Floodfill || lightOp.Router.MaxTransitTunnels != 4 || lightOp.Router.MaxTransitBandwidthBytesPerSecond != 64<<10 {
		t.Fatalf("light router = %+v", lightOp.Router)
	}
	if !lightOp.NTCP2.OutboundOnly || !lightOp.SSU2.OutboundOnly {
		t.Fatalf("WithOutboundOnly not applied: ntcp2=%+v ssu2=%+v", lightOp.NTCP2, lightOp.SSU2)
	}
}

func TestClientModeOutboundOnlySSU2AndInboundReachability(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// Relay R exposes SSU2-only so Client C must use Connected-UDP outbound-only SSU2
	// with zero wildcard listeners on Client C.
	relayUDP := reserveLoopbackUDPPort(t)
	relayCfg := NewRouterConfig(NewDedicatedNetwork("corp", 95,
		WithListenAddress(netip.AddrPort{}, relayUDP),
		WithAdvertisedAddress(netip.AddrPort{}, relayUDP),
		WithTransportNTCP2(TransportConfig{}),
		WithIPRestriction(0),
		WithBucketSubnetQuota(0),
		WithNetDBConfig(NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
	))
	relayCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	relay, err := NewRouter(ctx, relayCfg)
	if err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() { _ = relay.Close() })

	relayRI, err := relay.ExportLocalRouterInfo("corp")
	if err != nil {
		t.Fatalf("export relay RI: %v", err)
	}

	serverUDP := reserveLoopbackUDPPort(t)
	serverCfg := NewRouterConfig(NewDedicatedNetwork("corp", 95,
		WithListenAddress(netip.AddrPort{}, serverUDP),
		WithAdvertisedAddress(netip.AddrPort{}, serverUDP),
		WithTransportNTCP2(TransportConfig{}),
		WithBootstrapRouterInfos(relayRI),
		WithIPRestriction(0),
		WithBucketSubnetQuota(0),
		WithNetDBConfig(NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
	))
	serverCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	serverRouter, err := NewRouter(ctx, serverCfg)
	if err != nil {
		t.Fatalf("start server router: %v", err)
	}
	t.Cleanup(func() { _ = serverRouter.Close() })

	// Client C runs NetworkProfileClient: zero listening sockets (Connected-UDP SSU2 + dial-only NTCP2),
	// ParticipationClient (no RouterInfo floodfill publish, no transit), asymmetric 0-hop out / 1-hop in.
	clientCfg := NewRouterConfig(NewClientNetwork("corp", 95,
		WithBootstrapRouterInfos(relayRI),
	))
	clientCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	clientRouter, err := NewRouter(ctx, clientCfg)
	if err != nil {
		t.Fatalf("start client router: %v", err)
	}
	t.Cleanup(func() { _ = clientRouter.Close() })

	if err := clientRouter.WaitReadyNetwork(ctx, "corp"); err != nil {
		t.Fatalf("client router WaitReadyNetwork: %v", err)
	}
	if err := serverRouter.WaitReadyNetwork(ctx, "corp"); err != nil {
		t.Fatalf("server router WaitReadyNetwork: %v", err)
	}

	serverDest, err := serverRouter.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatalf("create server dest: %v", err)
	}
	defer serverDest.Close()

	// Client destination inherits 0-Hop Out / 1-Hop In from NetworkProfileClient
	// and publishes its LeaseSet2 so peers can also dial INTO the zero-listener client.
	clientDest, err := clientRouter.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatalf("create client dest: %v", err)
	}
	defer clientDest.Close()

	// 1. Outbound stream: Client C -> Server S.
	serverLn, err := serverDest.ListenContext(ctx, "stream", ":7001")
	if err != nil {
		t.Fatalf("server listen: %v", err)
	}
	defer serverLn.Close()
	go echoOnce(serverLn)

	conn, err := clientDest.DialStream(ctx, net.JoinHostPort(serverDest.B32(), "7001"))
	if err != nil {
		t.Fatalf("client->server DialStream over Connected-UDP SSU2: %v", err)
	}
	payload := []byte("client-to-server-connected-udp-ssu2")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("client read: %v", err)
	}
	_ = conn.Close()
	if !bytes.Equal(reply, payload) {
		t.Fatalf("client->server echo = %q, want %q", reply, payload)
	}

	// 2. Inbound stream: Server S -> Client C (.b32.i2p virtual address with ZERO listening OS ports!).
	clientLn, err := clientDest.ListenContext(ctx, "stream", ":7002")
	if err != nil {
		t.Fatalf("client listen: %v", err)
	}
	defer clientLn.Close()
	go echoOnce(clientLn)

	inConn, err := serverDest.DialStream(ctx, net.JoinHostPort(clientDest.B32(), "7002"))
	if err != nil {
		t.Fatalf("server->client DialStream to zero-listener client: %v", err)
	}
	inPayload := []byte("server-to-zero-listener-client")
	if _, err := inConn.Write(inPayload); err != nil {
		t.Fatalf("server write to client: %v", err)
	}
	inReply := make([]byte, len(inPayload))
	if _, err := io.ReadFull(inConn, inReply); err != nil {
		t.Fatalf("server read from client: %v", err)
	}
	_ = inConn.Close()
	if !bytes.Equal(inReply, inPayload) {
		t.Fatalf("server->client echo = %q, want %q", inReply, inPayload)
	}
}

func TestClientModeCorporateFirewallNTCP2OnlyFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// Relay exposes NTCP2 only (simulating a corporate firewall blocking UDP).
	relayTCP := reserveLoopbackTCPPort(t)
	relayCfg := NewRouterConfig(NewDedicatedNetwork("corp", 96,
		WithListenAddress(relayTCP, netip.AddrPort{}),
		WithAdvertisedAddress(relayTCP, netip.AddrPort{}),
		WithTransportSSU2(TransportConfig{}),
		WithIPRestriction(0),
		WithBucketSubnetQuota(0),
		WithNetDBConfig(NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
	))
	relayCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	relay, err := NewRouter(ctx, relayCfg)
	if err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() { _ = relay.Close() })

	relayRI, err := relay.ExportLocalRouterInfo("corp")
	if err != nil {
		t.Fatalf("export relay RI: %v", err)
	}

	serverTCP := reserveLoopbackTCPPort(t)
	serverCfg := NewRouterConfig(NewDedicatedNetwork("corp", 96,
		WithListenAddress(serverTCP, netip.AddrPort{}),
		WithAdvertisedAddress(serverTCP, netip.AddrPort{}),
		WithTransportSSU2(TransportConfig{}),
		WithBootstrapRouterInfos(relayRI),
		WithIPRestriction(0),
		WithBucketSubnetQuota(0),
		WithNetDBConfig(NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
	))
	serverCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	serverRouter, err := NewRouter(ctx, serverCfg)
	if err != nil {
		t.Fatalf("start server router: %v", err)
	}
	t.Cleanup(func() { _ = serverRouter.Close() })

	// Client uses default NewClientNetwork (BOTH NTCP2 and SSU2 outbound-only enabled).
	clientCfg := NewRouterConfig(NewClientNetwork("corp", 96,
		WithBootstrapRouterInfos(relayRI),
	))
	clientCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	clientRouter, err := NewRouter(ctx, clientCfg)
	if err != nil {
		t.Fatalf("start client router: %v", err)
	}
	t.Cleanup(func() { _ = clientRouter.Close() })

	if err := clientRouter.WaitReadyNetwork(ctx, "corp"); err != nil {
		t.Fatalf("client WaitReadyNetwork: %v", err)
	}
	if err := serverRouter.WaitReadyNetwork(ctx, "corp"); err != nil {
		t.Fatalf("server WaitReadyNetwork: %v", err)
	}

	serverDest, err := serverRouter.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatalf("server dest: %v", err)
	}
	defer serverDest.Close()
	clientDest, err := clientRouter.NewDestination(ctx, DestinationConfig{DialOnly: true})
	if err != nil {
		t.Fatalf("client dest: %v", err)
	}
	defer clientDest.Close()

	ln, err := serverDest.ListenContext(ctx, "stream", ":7003")
	if err != nil {
		t.Fatalf("server listen: %v", err)
	}
	defer ln.Close()
	go echoOnce(ln)

	conn, err := clientDest.DialStream(ctx, net.JoinHostPort(serverDest.B32(), "7003"))
	if err != nil {
		t.Fatalf("client DialStream over NTCP2 fallback: %v", err)
	}
	payload := []byte("ntcp2-corporate-firewall-fallback")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read: %v", err)
	}
	_ = conn.Close()
	if !bytes.Equal(reply, payload) {
		t.Fatalf("echo = %q, want %q", reply, payload)
	}
}

func TestClientModeSingleRelayTwoZeroListenerClients(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Single standalone relay: zero other relays or transit-capable peers exist.
	relayUDP := reserveLoopbackUDPPort(t)
	relayTCP := reserveLoopbackTCPPort(t)
	relayCfg := NewRouterConfig(NewDedicatedNetwork("solo", 97,
		WithListenAddress(relayTCP, relayUDP),
		WithAdvertisedAddress(relayTCP, relayUDP),
		WithIPRestriction(0),
		WithBucketSubnetQuota(0),
		WithNetDBConfig(NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
	))
	relayCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	relay, err := NewRouter(ctx, relayCfg)
	if err != nil {
		t.Fatalf("start standalone relay: %v", err)
	}
	t.Cleanup(func() { _ = relay.Close() })

	relayRI, err := relay.ExportLocalRouterInfo("solo")
	if err != nil {
		t.Fatalf("export relay RI: %v", err)
	}

	newClient := func() *Router {
		cfg := NewRouterConfig(NewClientNetwork("solo", 97, WithBootstrapRouterInfos(relayRI)))
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		r, startErr := NewRouter(ctx, cfg)
		if startErr != nil {
			t.Fatalf("start zero-listener client: %v", startErr)
		}
		t.Cleanup(func() { _ = r.Close() })
		if err := r.WaitReadyNetwork(ctx, "solo"); err != nil {
			t.Fatalf("client WaitReadyNetwork: %v", err)
		}
		return r
	}

	clientA := newClient()
	clientB := newClient()

	destA, err := clientA.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatalf("client A destination: %v", err)
	}
	defer destA.Close()
	destB, err := clientB.NewDestination(ctx, DestinationConfig{DialOnly: true})
	if err != nil {
		t.Fatalf("client B destination: %v", err)
	}
	defer destB.Close()

	ln, err := destA.ListenContext(ctx, "stream", ":9000")
	if err != nil {
		t.Fatalf("client A listen: %v", err)
	}
	defer ln.Close()
	go echoOnce(ln)

	conn, err := destB.DialStream(ctx, net.JoinHostPort(destA.B32(), "9000"))
	if err != nil {
		t.Fatalf("client B -> client A over single relay: %v", err)
	}
	defer conn.Close()
	want := []byte("two-zero-listener-clients-over-one-relay")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo = %q, want %q", got, want)
	}
}

func echoOnce(ln net.Listener) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		return
	}
	_, _ = conn.Write(buf[:n])
}
