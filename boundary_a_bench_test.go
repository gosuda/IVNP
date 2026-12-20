package ivnp

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func reserveBenchTCPPort(b *testing.B) netip.AddrPort {
	b.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	if err := ln.Close(); err != nil {
		b.Fatal(err)
	}
	return addr
}

func reserveBenchUDPPort(b *testing.B) netip.AddrPort {
	b.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := pc.Close(); err != nil {
		b.Fatal(err)
	}
	return addr
}

type benchTransportMode int

const (
	benchTransportVQUIC benchTransportMode = iota
	benchTransportVTLS
	benchTransportNTCP2
	benchTransportSSU2
)

func startBenchRouterPair(b *testing.B, mode benchTransportMode) (routerA, routerB *Router, netName string) {
	b.Helper()
	ctx := b.Context()
	netName = "bench"
	const netID = 105
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	makeNet := func() NetworkConfig {
		switch mode {
		case benchTransportVQUIC:
			addr := reserveBenchUDPPort(b)
			return NewDirectNetwork(netName, netID,
				WithDisableNTCP2(),
				WithDisableSSU2(),
				WithVQUIC(VeilTransportConfig{
					TransportConfig: TransportConfig{Enabled: true, Bind: addr, Advertised: addr},
					SNIs:            []string{"fonts.gstatic.com"},
				}),
			)
		case benchTransportVTLS:
			addr := reserveBenchTCPPort(b)
			return NewDirectNetwork(netName, netID,
				WithDisableNTCP2(),
				WithDisableSSU2(),
				WithVTLS(VeilTransportConfig{
					TransportConfig: TransportConfig{Enabled: true, Bind: addr, Advertised: addr},
					SNIs:            []string{"swcdn.apple.com"},
				}),
			)
		case benchTransportNTCP2:
			addr := reserveBenchTCPPort(b)
			return NewDirectNetwork(netName, netID,
				WithListenTCP(addr),
				WithAdvertiseTCP(addr),
				WithDisableSSU2(),
			)
		case benchTransportSSU2:
			addr := reserveBenchUDPPort(b)
			return NewDirectNetwork(netName, netID,
				WithDisableNTCP2(),
				WithListenUDP(addr),
				WithAdvertiseUDP(addr),
			)
		default:
			b.Fatalf("unknown mode %d", mode)
			return NetworkConfig{}
		}
	}

	cfgA := NewRouterConfig(makeNet())
	cfgA.Logger = logger
	cfgB := NewRouterConfig(makeNet())
	cfgB.Logger = logger

	var err error
	routerA, err = NewRouter(ctx, cfgA)
	if err != nil {
		b.Fatalf("NewRouter A: %v", err)
	}
	b.Cleanup(func() { _ = routerA.Close() })

	routerB, err = NewRouter(ctx, cfgB)
	if err != nil {
		b.Fatalf("NewRouter B: %v", err)
	}
	b.Cleanup(func() { _ = routerB.Close() })

	riA, err := routerA.ExportLocalRouterInfo(netName)
	if err != nil {
		b.Fatalf("ExportLocalRouterInfo A: %v", err)
	}
	riB, err := routerB.ExportLocalRouterInfo(netName)
	if err != nil {
		b.Fatalf("ExportLocalRouterInfo B: %v", err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, netName, riB); err != nil {
		b.Fatalf("ImportRouterInfo B->A: %v", err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, netName, riA); err != nil {
		b.Fatalf("ImportRouterInfo A->B: %v", err)
	}
	if err := routerA.WaitReadyNetwork(ctx, netName); err != nil {
		b.Fatalf("WaitReadyNetwork A: %v", err)
	}
	if err := routerB.WaitReadyNetwork(ctx, netName); err != nil {
		b.Fatalf("WaitReadyNetwork B: %v", err)
	}
	return routerA, routerB, netName
}

func runStreamBulkBench(b *testing.B, mode benchTransportMode, streams int) {
	ctx := b.Context()
	routerA, routerB, _ := startBenchRouterPair(b, mode)

	serverDest, err := routerB.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		b.Fatalf("server NewDestination: %v", err)
	}
	b.Cleanup(func() { _ = serverDest.Close() })

	clientDest, err := routerA.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		b.Fatalf("client NewDestination: %v", err)
	}
	b.Cleanup(func() { _ = clientDest.Close() })

	ln, err := serverDest.ListenContext(ctx, "stream", ":9000")
	if err != nil {
		b.Fatalf("ListenContext: %v", err)
	}
	b.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan net.Conn, streams)
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			accepted <- c
		}
	}()

	clients := make([]net.Conn, streams)
	servers := make([]net.Conn, streams)
	for i := range streams {
		dialCtx, dialCancel := context.WithTimeout(ctx, 30*time.Second)
		c, dialErr := clientDest.DialStream(dialCtx, net.JoinHostPort(serverDest.B32(), "9000"))
		dialCancel()
		if dialErr != nil {
			b.Fatalf("DialStream[%d]: %v", i, dialErr)
		}
		clients[i] = c
		b.Cleanup(func() { _ = c.Close() })

		select {
		case s := <-accepted:
			servers[i] = s
			b.Cleanup(func() { _ = s.Close() })
		case <-time.After(30 * time.Second):
			b.Fatalf("Accept[%d] timed out", i)
		}
	}

	const blockSize = 256 * 1024
	payload := make([]byte, blockSize)
	for i := range payload {
		payload[i] = byte(i)
	}

	// Warm up streams and congestion windows before timing.
	warmBuf := make([]byte, 32*1024)
	for i := range streams {
		done := make(chan error, 1)
		go func(s net.Conn) {
			buf := make([]byte, len(warmBuf))
			_, readErr := io.ReadFull(s, buf)
			done <- readErr
		}(servers[i])
		if _, err := clients[i].Write(warmBuf); err != nil {
			b.Fatalf("warmup write[%d]: %v", i, err)
		}
		if err := <-done; err != nil {
			b.Fatalf("warmup read[%d]: %v", i, err)
		}
	}

	b.SetBytes(int64(blockSize * streams))
	b.ReportAllocs()
	b.ResetTimer()

	for range b.N {
		var wg sync.WaitGroup
		errs := make(chan error, streams*2)
		for i := range streams {
			wg.Add(2)
			go func(c net.Conn) {
				defer wg.Done()
				if _, wErr := c.Write(payload); wErr != nil {
					errs <- wErr
				}
			}(clients[i])
			go func(s net.Conn) {
				defer wg.Done()
				buf := make([]byte, blockSize)
				if _, rErr := io.ReadFull(s, buf); rErr != nil {
					errs <- rErr
				}
			}(servers[i])
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkBoundaryAStreamBulk(b *testing.B) {
	b.Run("VQUIC_1Stream", func(b *testing.B) { runStreamBulkBench(b, benchTransportVQUIC, 1) })
	b.Run("VQUIC_4Streams", func(b *testing.B) { runStreamBulkBench(b, benchTransportVQUIC, 4) })
	b.Run("VTLS_1Stream", func(b *testing.B) { runStreamBulkBench(b, benchTransportVTLS, 1) })
	b.Run("NTCP2_1Stream", func(b *testing.B) { runStreamBulkBench(b, benchTransportNTCP2, 1) })
	b.Run("SSU2_1Stream", func(b *testing.B) { runStreamBulkBench(b, benchTransportSSU2, 1) })
}

func BenchmarkBoundaryADatagram3WriteTo(b *testing.B) {
	ctx := b.Context()
	routerA, routerB, _ := startBenchRouterPair(b, benchTransportNTCP2)

	serverDest, err := routerB.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		b.Fatalf("server NewDestination: %v", err)
	}
	b.Cleanup(func() { _ = serverDest.Close() })

	clientDest, err := routerA.NewDestination(ctx, DestinationConfig{})
	if err != nil {
		b.Fatalf("client NewDestination: %v", err)
	}
	b.Cleanup(func() { _ = clientDest.Close() })

	serverPC, err := serverDest.ListenUnauthPacketContext(ctx, "datagram3", ":9100")
	if err != nil {
		b.Fatalf("server ListenUnauthPacket: %v", err)
	}
	b.Cleanup(func() { _ = serverPC.Close() })

	clientPC, err := clientDest.ListenUnauthPacketContext(ctx, "datagram3", ":9101")
	if err != nil {
		b.Fatalf("client ListenUnauthPacket: %v", err)
	}
	b.Cleanup(func() { _ = clientPC.Close() })

	// Drain receiver continuously so server inbox never stalls.
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, rErr := serverPC.ReadPacket(buf); rErr != nil {
				return
			}
		}
	}()

	target := Addr{Hash: serverDest.Hash(), Port: 9100}
	payload := make([]byte, 512)
	for i := range payload {
		payload[i] = byte(i)
	}

	// Warm up route preparation and ECIES session establishment.
	for range 8 {
		if _, err := clientPC.WriteTo(payload, target); err != nil {
			b.Fatalf("warmup WriteTo: %v", err)
		}
	}

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := clientPC.WriteTo(payload, target); err != nil {
			b.Fatal(err)
		}
	}
}
