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
)

func reserveLoopbackTCPPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func directLoopbackNTCP2Network(t *testing.T, name string, netID uint32, opts ...NetworkOption) NetworkConfig {
	t.Helper()
	addr := reserveLoopbackTCPPort(t)
	base := []NetworkOption{
		WithListenAddress(addr, netip.AddrPort{}),
		WithAdvertisedAddress(addr, netip.AddrPort{}),
		WithTransportSSU2(TransportConfig{}),
	}
	base = append(base, opts...)
	return NewDirectNetwork(name, netID, base...)
}

func TestZeroHopDirectMeshStreamAndDatagram(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	newDirectRouter := func() *Router {
		cfg := NewRouterConfig(directLoopbackNTCP2Network(t, "lan", 91))
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}

	routerA := newDirectRouter()
	routerB := newDirectRouter()

	riA, err := routerA.ExportLocalRouterInfo("lan")
	if err != nil {
		t.Fatalf("export router A RI: %v", err)
	}
	riB, err := routerB.ExportLocalRouterInfo("lan")
	if err != nil {
		t.Fatalf("export router B RI: %v", err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, "lan", riB); err != nil {
		t.Fatalf("import B into A: %v", err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, "lan", riA); err != nil {
		t.Fatalf("import A into B: %v", err)
	}
	if err := routerA.WaitReadyNetwork(ctx, "lan"); err != nil {
		t.Fatalf("router A ready: %v", err)
	}
	if err := routerB.WaitReadyNetwork(ctx, "lan"); err != nil {
		t.Fatalf("router B ready: %v", err)
	}

	// Zero-value DestinationConfig inherits 0-hop direct tunnels and default PacketQueue.
	server, err := routerA.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatalf("create server dest: %v", err)
	}
	defer server.Close()
	client, err := routerB.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		t.Fatalf("create client dest: %v", err)
	}
	defer client.Close()

	ln, err := server.ListenContext(ctx, "stream", ":8080")
	if err != nil {
		t.Fatalf("server listen: %v", err)
	}
	defer ln.Close()

	echoErr := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			echoErr <- acceptErr
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		n, readErr := conn.Read(buf)
		if readErr != nil {
			echoErr <- readErr
			return
		}
		_, writeErr := conn.Write(buf[:n])
		echoErr <- writeErr
	}()

	conn, err := client.DialStream(ctx, net.JoinHostPort(server.B32(), "8080"))
	if err != nil {
		t.Fatalf("client DialStream over 0-hop direct mesh: %v", err)
	}
	defer conn.Close()
	want := []byte("zero-hop-ping")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("client write: %v", err)
	}
	reply := make([]byte, len(want))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(reply, want) {
		t.Fatalf("echo reply = %q, want %q", reply, want)
	}
	if err := <-echoErr; err != nil {
		t.Fatalf("server echo error: %v", err)
	}
}

func TestAsymmetricZeroHopOutOneHopInDialOnlyAsync(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()

	makeRouter := func(netCfg NetworkConfig) *Router {
		cfg := NewRouterConfig(netCfg)
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}

	// Relay R and Server S run direct contributor nodes; Client C runs 0-hop Out / 1-hop In, DialOnly, ReadyAsync.
	relay := makeRouter(directLoopbackNTCP2Network(t, "mesh", 92))
	serverRouter := makeRouter(directLoopbackNTCP2Network(t, "mesh", 92))
	clientRouter := makeRouter(directLoopbackNTCP2Network(t, "mesh", 92,
		WithPublicParticipation(ParticipationOnDemand),
		WithExploratoryPool(TunnelPoolConfig{
			Inbound:     TunnelDirectionConfig{Hops: 1, Count: 1},
			Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
			RenewBefore: 180 * time.Second,
		}),
	))

	riRelay, err := relay.ExportLocalRouterInfo("mesh")
	if err != nil {
		t.Fatal(err)
	}
	riServer, err := serverRouter.ExportLocalRouterInfo("mesh")
	if err != nil {
		t.Fatal(err)
	}
	riClient, err := clientRouter.ExportLocalRouterInfo("mesh")
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		target *Router
		ri     []byte
	}{
		{relay, riServer},
		{relay, riClient},
		{serverRouter, riRelay},
		{clientRouter, riRelay},
		{clientRouter, riServer},
	} {
		if _, err := pair.target.ImportRouterInfo(ctx, "mesh", pair.ri); err != nil {
			t.Fatal(err)
		}
	}

	serverDest, err := serverRouter.NewDestination(ctx, DestinationConfig{
		Tunnels: TunnelPoolConfig{
			Inbound:     TunnelDirectionConfig{Hops: 1, Count: 1},
			Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
			RenewBefore: 180 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("create server dest: %v", err)
	}
	defer serverDest.Close()

	ln, err := serverDest.ListenContext(ctx, "stream", ":9090")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		n, readErr := conn.Read(buf)
		if readErr != nil {
			serverDone <- readErr
			return
		}
		_, writeErr := conn.Write(buf[:n])
		serverDone <- writeErr
	}()

	// ReadyAsync returns immediately; DialStream transparently awaits the 0-hop Out / 1-hop In pair + local LeaseSet2.
	clientDest, err := clientRouter.NewDestination(ctx, DestinationConfig{
		DialOnly:  true,
		ReadyMode: ReadyAsync,
		Tunnels: TunnelPoolConfig{
			Inbound:     TunnelDirectionConfig{Hops: 1, Count: 1},
			Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
			RenewBefore: 180 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("create async dial-only client dest: %v", err)
	}
	defer clientDest.Close()

	conn, err := clientDest.DialStream(ctx, net.JoinHostPort(serverDest.B32(), "9090"))
	if err != nil {
		t.Fatalf("async dial-only asymmetric DialStream: %v", err)
	}
	defer conn.Close()
	want := []byte("asym-0out-1in")
	if _, err := conn.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("asymmetric echo = %q, want %q", got, want)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server echo error: %v", err)
	}
}

func TestHybridReadyAnyNetworkAndPublicZeroHopGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()

	// 1. Public profile blocks ZeroHop exploratory and destination pools by default.
	pubZeroExp := DefaultI2PNetwork()
	pubZeroExp.Exploratory = TunnelPoolConfig{
		Inbound:     TunnelDirectionConfig{ZeroHop: true, Count: 1},
		Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
		RenewBefore: 180 * time.Second,
	}
	if _, _, err := networkSpecs(NewRouterConfig(pubZeroExp)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("public zero-hop exploratory error = %v, want ErrInvalidConfig", err)
	}
	WithAllowZeroHopOnPublic()(&pubZeroExp)
	if _, _, err := networkSpecs(NewRouterConfig(pubZeroExp)); err != nil {
		t.Fatalf("public zero-hop with explicit opt-in failed: %v", err)
	}

	// 2. Hybrid ["lan", "offline_i2p"]: ReadyAnyNetwork returns immediately once "lan" is ready
	// even while "offline_i2p" has zero peers and cannot converge.
	offlinePub := DefaultI2PNetwork()
	offlinePub.Bootstrap = BootstrapConfig{}
	offlinePub.NTCP2.Bind = netip.MustParseAddrPort("127.0.0.1:0")
	offlinePub.SSU2 = TransportConfig{}

	lanA := directLoopbackNTCP2Network(t, "lan", 93)
	lanB := directLoopbackNTCP2Network(t, "lan", 93)

	cfgA := NewRouterConfig(lanA, offlinePub)
	cfgA.DefaultNetwork = "lan"
	cfgA.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	routerA, err := NewRouter(ctx, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	defer routerA.Close()

	cfgB := NewRouterConfig(lanB)
	cfgB.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	routerB, err := NewRouter(ctx, cfgB)
	if err != nil {
		t.Fatal(err)
	}
	defer routerB.Close()

	riA, err := routerA.ExportLocalRouterInfo("lan")
	if err != nil {
		t.Fatal(err)
	}
	riB, err := routerB.ExportLocalRouterInfo("lan")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, "lan", riB); err != nil {
		t.Fatal(err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, "lan", riA); err != nil {
		t.Fatal(err)
	}

	// Explicit ZeroHop on public "i2p" destination must be rejected when AllowZeroHopOnPublic is false.
	if bad, err := routerA.NewDestination(ctx, DestinationConfig{
		Networks: []string{"i2p"},
		Tunnels: TunnelPoolConfig{
			Inbound:     TunnelDirectionConfig{ZeroHop: true, Count: 1},
			Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
			RenewBefore: 180 * time.Second,
		},
	}); !errors.Is(err, ErrInvalidConfig) {
		if bad != nil {
			_ = bad.Close()
		}
		t.Fatalf("public zero-hop destination error = %v, want ErrInvalidConfig", err)
	}

	// Default ReadyAnyNetwork + omitted Tunnels (inherits 0-hop on "lan", 3-hop on "i2p") succeeds on "lan"!
	hybridDest, err := routerA.NewDestination(ctx, DestinationConfig{
		Networks: []string{"lan", "i2p"},
	})
	if err != nil {
		t.Fatalf("hybrid ReadyAnyNetwork failed while offline i2p was unreachable: %v", err)
	}
	defer hybridDest.Close()
}
