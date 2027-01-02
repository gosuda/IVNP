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
		WithListenTCP(addr),
		WithAdvertiseTCP(addr),
		WithDisableSSU2(),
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
		WithParticipation(ParticipationOnDemand),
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
	pubZeroExp := I2PNetwork()
	pubZeroExp.Exploratory = TunnelPoolConfig{
		Inbound:     TunnelDirectionConfig{ZeroHop: true, Count: 1},
		Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
		RenewBefore: 180 * time.Second,
	}
	if _, _, err := networkSpecs(NewRouterConfig(pubZeroExp)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("public zero-hop exploratory error = %v, want ErrInvalidConfig", err)
	}
	WithAllowZeroHop()(&pubZeroExp)
	if _, _, err := networkSpecs(NewRouterConfig(pubZeroExp)); err != nil {
		t.Fatalf("public zero-hop with explicit opt-in failed: %v", err)
	}

	// 2. Hybrid ["lan", "offline_i2p"]: ReadyAnyNetwork returns immediately once "lan" is ready
	// even while "offline_i2p" has zero peers and cannot converge.
	offlinePub := I2PNetwork()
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

	// WaitReadyNetwork targets a single bound network (or the primary bound
	// network when empty) without blocking on unreachable sibling networks.
	var nilDest *Destination
	if err := nilDest.WaitReadyNetwork(ctx, "lan"); !errors.Is(err, ErrDestinationRequired) {
		t.Fatalf("nil Destination.WaitReadyNetwork() err = %v, want ErrDestinationRequired", err)
	}
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if err := hybridDest.WaitReadyNetwork(canceledCtx, "lan"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled WaitReadyNetwork() err = %v, want context.Canceled", err)
	}
	if err := hybridDest.WaitReadyNetwork(ctx, "missing"); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("WaitReadyNetwork(missing) err = %v, want ErrUnsupportedNetwork", err)
	}
	if err := hybridDest.WaitReadyNetwork(ctx, "lan"); err != nil {
		t.Fatalf("WaitReadyNetwork(lan): %v", err)
	}
	if err := hybridDest.WaitReadyNetwork(ctx, ""); err != nil {
		t.Fatalf("WaitReadyNetwork(primary): %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer shortCancel()
	if err := hybridDest.WaitReadyNetwork(shortCtx, "i2p"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitReadyNetwork(offline i2p) err = %v, want context.DeadlineExceeded", err)
	}

	// Closing a ReadyAsync destination causes WaitReadyNetwork to fail with net.ErrClosed.
	closingDest, err := routerA.NewDestination(ctx, DestinationConfig{
		Networks:  []string{"lan", "i2p"},
		ReadyMode: ReadyAsync,
	})
	if err != nil {
		t.Fatalf("create ReadyAsync destination: %v", err)
	}
	if err := closingDest.WaitReadyNetwork(ctx, "lan"); err != nil {
		_ = closingDest.Close()
		t.Fatalf("closingDest.WaitReadyNetwork(lan): %v", err)
	}
	if err := closingDest.Close(); err != nil {
		t.Fatalf("closingDest.Close(): %v", err)
	}
	if err := closingDest.WaitReadyNetwork(ctx, "i2p"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WaitReadyNetwork after Close = %v, want net.ErrClosed", err)
	}

	// DialOnly ReadyAsync destination converges on "lan" via WaitReadyNetwork without waiting on "i2p".
	dialOnlyDest, err := routerA.NewDestination(ctx, DestinationConfig{
		Networks:  []string{"lan", "i2p"},
		DialOnly:  true,
		ReadyMode: ReadyAsync,
	})
	if err != nil {
		t.Fatalf("create DialOnly ReadyAsync destination: %v", err)
	}
	defer dialOnlyDest.Close()
	if err := dialOnlyDest.WaitReadyNetwork(ctx, "lan"); err != nil {
		t.Fatalf("dialOnlyDest.WaitReadyNetwork(lan): %v", err)
	}
}

// TestTwoRouterReadyAsyncWaitReadyNetworkDiscoverability verifies that in a
// 2-router loopback topology with ReadyAsync destinations, waiting for the
// peer destination's WaitReadyNetwork guarantees its LeaseSet2 is published and
// discoverable on the first Datagram3, Datagram2, and Stream send.
func TestTwoRouterReadyAsyncWaitReadyNetworkDiscoverability(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	makeNode := func() (*Router, *Destination) {
		netCfg := IVNPNetwork(
			WithListen(netip.MustParseAddrPort("127.0.0.1:0")),
			WithAdvertise(netip.MustParseAddrPort("127.0.0.1:0")),
			WithParticipation(ParticipationContributor),
			WithPeerAddressPolicy(PeerAddressPolicyAny),
			WithBucketSubnetQuota(0),
			WithIPRestriction(0),
			WithDisableReseed(),
			WithNetDBConfig(NetDBConfig{
				MinRouters:           1,
				RouterInfoFloodfillK: 1,
				LeaseSetFloodfillK:   1,
			}),
		)
		rCfg := NewRouterConfig(netCfg).With(WithSharedPorts(), WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
		r, err := NewRouter(ctx, rCfg)
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		d, err := r.NewDestination(ctx, DefaultDestinationConfig(
			WithReadyMode(ReadyAsync),
			WithHopsOn(NetworkNameIVNP, 1, 0),
			WithDirectFirstOn(NetworkNameIVNP),
			WithTunnelsOn(NetworkNameIVNP, TunnelPoolConfig{
				Inbound:  TunnelDirectionConfig{Count: 2, Backup: 2},
				Outbound: TunnelDirectionConfig{Count: 1, Backup: 2},
			}),
		))
		if err != nil {
			_ = r.Close()
			t.Fatalf("NewDestination: %v", err)
		}
		return r, d
	}

	routerA, destA := makeNode()
	defer func() { _ = destA.Close(); _ = routerA.Close() }()
	routerB, destB := makeNode()
	defer func() { _ = destB.Close(); _ = routerB.Close() }()

	riA, err := routerA.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(A): %v", err)
	}
	riB, err := routerB.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(B): %v", err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, NetworkNameIVNP, riB); err != nil {
		t.Fatalf("A.ImportRouterInfo(B): %v", err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, NetworkNameIVNP, riA); err != nil {
		t.Fatalf("B.ImportRouterInfo(A): %v", err)
	}
	if err := routerA.WaitReadyNetwork(ctx, NetworkNameIVNP); err != nil {
		t.Fatalf("routerA.WaitReadyNetwork: %v", err)
	}
	if err := routerB.WaitReadyNetwork(ctx, NetworkNameIVNP); err != nil {
		t.Fatalf("routerB.WaitReadyNetwork: %v", err)
	}
	if err := destA.WaitReadyNetwork(ctx, NetworkNameIVNP); err != nil {
		t.Fatalf("destA.WaitReadyNetwork: %v", err)
	}

	// 1. Datagram3 round-trip.
	dg3A, err := destA.ListenUnauthPacketContext(ctx, NetworkNameIVNP+"-datagram3", ":4020")
	if err != nil {
		t.Fatalf("ListenUnauthPacketContext(A): %v", err)
	}
	defer dg3A.Close()
	dg3B, err := destB.ListenUnauthPacketContext(ctx, NetworkNameIVNP+"-datagram3", ":0")
	if err != nil {
		t.Fatalf("ListenUnauthPacketContext(B): %v", err)
	}
	defer dg3B.Close()

	addrA, err := ParseAddr(net.JoinHostPort(destA.B32(), "4020"))
	if err != nil {
		t.Fatal(err)
	}
	addrB, err := ParseAddr(net.JoinHostPort(destB.B32(), strconv.Itoa(int(dg3B.LocalAddr().Port))))
	if err != nil {
		t.Fatal(err)
	}

	echoErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		n, _, rerr := dg3A.ReadPacket(buf)
		if rerr != nil {
			echoErr <- rerr
			return
		}
		_, rerr = dg3A.WriteTo(buf[:n], addrB)
		echoErr <- rerr
	}()

	payload := []byte("ready-async-wait-dest-dg3")
	if _, err := dg3B.WriteTo(payload, addrA); err != nil {
		t.Fatalf("dg3B.WriteTo() after destA.WaitReadyNetwork: %v", err)
	}
	_ = dg3B.SetReadDeadline(time.Now().Add(10 * time.Second))
	reply := make([]byte, 512)
	n, _, err := dg3B.ReadPacket(reply)
	if err != nil {
		t.Fatalf("dg3B.ReadPacket(): %v", err)
	}
	if !bytes.Equal(reply[:n], payload) {
		t.Fatalf("dg3 reply = %q, want %q", reply[:n], payload)
	}
	if err := <-echoErr; err != nil {
		t.Fatalf("dg3 echo server error: %v", err)
	}

	// 2. Datagram2 round-trip on the same port 4020.
	dg2A, err := destA.ListenPacketContext(ctx, NetworkNameIVNP+"-datagram2", ":4020")
	if err != nil {
		t.Fatalf("ListenPacketContext(A): %v", err)
	}
	defer dg2A.Close()
	dg2B, err := destB.ListenPacketContext(ctx, NetworkNameIVNP+"-datagram2", ":0")
	if err != nil {
		t.Fatalf("ListenPacketContext(B): %v", err)
	}
	defer dg2B.Close()

	dg2Err := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		rn, from, rerr := dg2A.ReadFrom(buf)
		if rerr != nil {
			dg2Err <- rerr
			return
		}
		_, rerr = dg2A.WriteTo(buf[:rn], from)
		dg2Err <- rerr
	}()

	dg2Payload := []byte("ready-async-wait-dest-dg2")
	if _, err := dg2B.WriteTo(dg2Payload, addrA); err != nil {
		t.Fatalf("dg2B.WriteTo(): %v", err)
	}
	_ = dg2B.SetReadDeadline(time.Now().Add(10 * time.Second))
	rn, _, err := dg2B.ReadFrom(reply)
	if err != nil {
		t.Fatalf("dg2B.ReadFrom(): %v", err)
	}
	if !bytes.Equal(reply[:rn], dg2Payload) {
		t.Fatalf("dg2 reply = %q, want %q", reply[:rn], dg2Payload)
	}
	if err := <-dg2Err; err != nil {
		t.Fatalf("dg2 echo server error: %v", err)
	}

	// 3. Stream round-trip.
	lnA, err := destA.ListenStream(ctx, ":4021")
	if err != nil {
		t.Fatalf("ListenStream(A): %v", err)
	}
	defer lnA.Close()

	streamErr := make(chan error, 1)
	go func() {
		conn, aerr := lnA.Accept()
		if aerr != nil {
			streamErr <- aerr
			return
		}
		defer conn.Close()
		_, cerr := io.Copy(conn, conn)
		streamErr <- cerr
	}()

	connB, err := destB.DialStream(ctx, net.JoinHostPort(destA.B32(), "4021"))
	if err != nil {
		t.Fatalf("DialStream(B->A): %v", err)
	}
	defer connB.Close()
	streamPayload := []byte("ready-async-wait-dest-stream")
	if _, err := connB.Write(streamPayload); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	gotStream := make([]byte, len(streamPayload))
	if _, err := io.ReadFull(connB, gotStream); err != nil {
		t.Fatalf("stream read: %v", err)
	}
	if !bytes.Equal(gotStream, streamPayload) {
		t.Fatalf("stream reply = %q, want %q", gotStream, streamPayload)
	}
	_ = connB.Close()
	if err := <-streamErr; err != nil {
		t.Fatalf("stream echo server error: %v", err)
	}
}
