package ivnp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// Property under attack: two direct-network routers with VQUIC/VTLS/NTCP2/SSU2
// enabled and 0-hop destinations that simultaneously call dest.DialStream to
// each other must survive crossed-dial transport session tie-breaking and
// concurrent PrepareHandshake without surfacing RouterErrSessionUnavailable or
// RouterErrPreparedRouteMissing.
func TestDirectNetworkSimultaneousPeerDialStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	rounds := 12
	if testing.Short() {
		rounds = 4
	}
	var slowRounds int
	for round := range rounds {
		elapsed := runSimultaneousPeerDialRound(t, ctx, logger, round)
		if elapsed >= 1200*time.Millisecond {
			slowRounds++
			t.Logf("round %d simultaneous DialStream hit slow RTO stall: elapsed=%v", round, elapsed)
		}
	}
	t.Logf("completed %d simultaneous dial rounds (slow >=1.2s rounds: %d/%d)", rounds, slowRounds, rounds)
	if !testing.Short() && slowRounds > rounds/2 {
		t.Fatalf("excessive simultaneous DialStream RTO stalls: %d/%d rounds took >= 1.2s", slowRounds, rounds)
	}
}

func runSimultaneousPeerDialRound(t *testing.T, ctx context.Context, logger *slog.Logger, round int) time.Duration {
	t.Helper()
	const (
		netID   uint32 = 109
		netName        = "simdial"
		port           = "7777"
	)

	startDirectRouter := func() *Router {
		ntcpAddr := reserveLoopbackTCPPort(t)
		ssuAddr := reserveLoopbackUDPPort(t)
		vtlsAddr := reserveLoopbackTCPPort(t)
		vquicAddr := reserveLoopbackUDPPort(t)
		cfg := NewRouterConfig(NewDirectNetwork(netName, netID,
			WithListenTCP(ntcpAddr),
			WithAdvertiseTCP(ntcpAddr),
			WithListenUDP(ssuAddr),
			WithAdvertiseUDP(ssuAddr),
			WithVTLS(VeilTransportConfig{
				TransportConfig: TransportConfig{Enabled: true, Bind: vtlsAddr, Advertised: vtlsAddr},
				SNIs:            []string{"swcdn.apple.com"},
			}),
			WithVQUIC(VeilTransportConfig{
				TransportConfig: TransportConfig{Enabled: true, Bind: vquicAddr, Advertised: vquicAddr},
				SNIs:            []string{"fonts.gstatic.com"},
			}),
		))
		cfg.Logger = logger
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		return r
	}

	openEchoDest := func(r *Router) (*Destination, func()) {
		dest, err := r.NewDestination(ctx, DestinationConfig{})
		if err != nil {
			t.Fatalf("NewDestination: %v", err)
		}
		ln, err := dest.ListenContext(ctx, "stream", ":"+port)
		if err != nil {
			_ = dest.Close()
			t.Fatalf("ListenContext: %v", err)
		}
		var acceptWG sync.WaitGroup
		acceptWG.Add(1)
		go func() {
			defer acceptWG.Done()
			for {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				acceptWG.Add(1)
				go func(c io.ReadWriteCloser) {
					defer acceptWG.Done()
					defer c.Close()
					_, _ = io.Copy(c, c)
				}(conn)
			}
		}()
		return dest, func() {
			_ = ln.Close()
			_ = dest.Close()
			acceptWG.Wait()
		}
	}

	routerA := startDirectRouter()
	defer func() { _ = routerA.Close() }()
	routerB := startDirectRouter()
	defer func() { _ = routerB.Close() }()

	riA, err := routerA.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatalf("round %d ExportLocalRouterInfo(A): %v", round, err)
	}
	riB, err := routerB.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatalf("round %d ExportLocalRouterInfo(B): %v", round, err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, netName, riB); err != nil {
		t.Fatalf("round %d ImportRouterInfo(A<-B): %v", round, err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, netName, riA); err != nil {
		t.Fatalf("round %d ImportRouterInfo(B<-A): %v", round, err)
	}
	if err := routerA.WaitReadyNetwork(ctx, netName); err != nil {
		t.Fatalf("round %d WaitReadyNetwork(A): %v", round, err)
	}
	if err := routerB.WaitReadyNetwork(ctx, netName); err != nil {
		t.Fatalf("round %d WaitReadyNetwork(B): %v", round, err)
	}

	destA, closeDestA := openEchoDest(routerA)
	defer closeDestA()
	destB, closeDestB := openEchoDest(routerB)
	defer closeDestB()

	addrA := destA.B32() + ":" + port
	addrB := destB.B32() + ":" + port
	start := make(chan struct{})
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()

	runDial := func(label string, dest *Destination, target string) error {
		<-start
		conn, dialErr := dest.DialStream(dialCtx, target)
		if dialErr != nil {
			return fmt.Errorf("%s DialStream: %w", label, dialErr)
		}
		defer conn.Close()
		payload := []byte("ping-" + label)
		if _, wErr := conn.Write(payload); wErr != nil {
			return fmt.Errorf("%s Write: %w", label, wErr)
		}
		reply := make([]byte, len(payload))
		if _, rErr := io.ReadFull(conn, reply); rErr != nil {
			return fmt.Errorf("%s ReadFull: %w", label, rErr)
		}
		if !bytes.Equal(reply, payload) {
			return fmt.Errorf("%s echo = %q, want %q", label, reply, payload)
		}
		return nil
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	t0 := time.Now()
	go func() {
		defer wg.Done()
		errCh <- runDial("A->B", destA, addrB)
	}()
	go func() {
		defer wg.Done()
		errCh <- runDial("B->A", destB, addrA)
	}()
	close(start)
	wg.Wait()
	elapsed := time.Since(t0)
	close(errCh)

	var errs []error
	for e := range errCh {
		if e != nil {
			errs = append(errs, e)
		}
	}
	if len(errs) > 0 {
		t.Fatalf("round %d simultaneous DialStream failed (elapsed=%v): %v", round, elapsed, errs)
	}
	return elapsed
}
