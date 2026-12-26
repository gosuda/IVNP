package ivnp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPeerRouteInfoAndCallbackDirectVQUICShapedAndUnshaped(t *testing.T) {
	runCase := func(t *testing.T, disablePad bool, wantPayload int) {
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))

		const netID uint32 = 91
		const netName = "vpn91"
		addrA := reserveLoopbackUDPPort(t)
		addrB := reserveLoopbackUDPPort(t)

		vquicA := VeilTransportConfig{
			TransportConfig:      TransportConfig{Enabled: true, Bind: addrA, Advertised: addrA},
			SNIs:                 []string{"fonts.gstatic.com"},
			DisableRecordPadding: disablePad,
		}
		vquicB := VeilTransportConfig{
			TransportConfig:      TransportConfig{Enabled: true, Bind: addrB, Advertised: addrB},
			SNIs:                 []string{"fonts.gstatic.com"},
			DisableRecordPadding: disablePad,
		}
		cfgA := NewRouterConfig(NewDirectNetwork(netName, netID, WithDisableNTCP2(), WithDisableSSU2(), WithVQUIC(vquicA)))
		cfgA.Logger = logger
		cfgB := NewRouterConfig(NewDirectNetwork(netName, netID, WithDisableNTCP2(), WithDisableSSU2(), WithVQUIC(vquicB)))
		cfgB.Logger = logger

		rA, err := NewRouter(ctx, cfgA)
		if err != nil {
			t.Fatal(err)
		}
		defer rA.Close()
		rB, err := NewRouter(ctx, cfgB)
		if err != nil {
			t.Fatal(err)
		}
		defer rB.Close()

		riA, err := rA.ExportLocalRouterInfo(netName)
		if err != nil {
			t.Fatal(err)
		}
		riB, err := rB.ExportLocalRouterInfo(netName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rA.ImportRouterInfo(ctx, netName, riB); err != nil {
			t.Fatal(err)
		}
		if _, err := rB.ImportRouterInfo(ctx, netName, riA); err != nil {
			t.Fatal(err)
		}
		if err := rA.WaitReadyNetwork(ctx, netName); err != nil {
			t.Fatal(err)
		}
		if err := rB.WaitReadyNetwork(ctx, netName); err != nil {
			t.Fatal(err)
		}

		eventCh := make(chan PeerRouteInfo, 8)
		var firstPanic atomic.Bool
		destA, err := rA.NewDestination(ctx, DirectDestinationConfig(
			WithOnPeerPathChanged(func(info PeerRouteInfo) {
				eventCh <- info
				if !firstPanic.Swap(true) {
					panic("synthetic callback panic must be contained")
				}
			}),
		))
		if err != nil {
			t.Fatal(err)
		}
		defer destA.Close()
		destB, err := rB.NewDestination(ctx, DirectDestinationConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer destB.Close()

		// Before any traffic, PeerRouteInfo must return false and PeerRoutes nil.
		if _, ok := destA.PeerRouteInfo(netName, destB.Hash()); ok {
			t.Fatal("expected PeerRouteInfo=false before route preparation")
		}
		if routes := destA.PeerRoutes(netName); len(routes) != 0 {
			t.Fatalf("expected 0 routes before traffic, got %d", len(routes))
		}

		pcA, err := destA.ListenPacketContext(ctx, "session", ":51821")
		if err != nil {
			t.Fatal(err)
		}
		defer pcA.Close()
		pcB, err := destB.ListenPacketContext(ctx, "session", ":51821")
		if err != nil {
			t.Fatal(err)
		}
		defer pcB.Close()

		payload := bytes.Repeat([]byte{0x42}, 64)
		if _, err := pcA.WriteToAddr(payload, Addr{Hash: destB.Hash(), Port: 51821}); err != nil {
			t.Fatalf("WriteToAddr: %v", err)
		}
		buf := make([]byte, 512)
		_ = pcB.SetReadDeadline(time.Now().Add(15 * time.Second))
		n, _, err := pcB.ReadFromAddr(buf)
		if err != nil || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("ReadFromAddr = (%d, %v), want %d bytes", n, err, len(payload))
		}

		select {
		case ev := <-eventCh:
			if ev.Network != netName || ev.Remote != destB.Hash() || ev.Path != ConnectionPathDirect {
				t.Fatalf("callback PeerRouteInfo = %+v", ev)
			}
			if ev.Transport != TransportVQUIC || !ev.UnreliableDatagrams || ev.OutboundHops != 0 || ev.RecommendedPayload != wantPayload {
				t.Fatalf("callback transport fields = %+v, want VQUIC/unreliable/0hop/payload=%d", ev, wantPayload)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for WithOnPeerPathChanged callback")
		}

		// Inspect via both explicit network and empty (preference-order) lookup.
		info, ok := destA.PeerRouteInfo("", destB.Hash())
		if !ok {
			t.Fatal("PeerRouteInfo('', destB) = false, want true")
		}
		identityMatch := info.Network == netName && info.Remote == destB.Hash() && info.Path == ConnectionPathDirect
		transportMatch := info.Transport == TransportVQUIC && info.UnreliableDatagrams && info.OutboundHops == 0
		telemetryMatch := info.RecommendedPayload == wantPayload && !info.LastActivity.IsZero() && info.RouteGeneration != 0
		if !identityMatch || !transportMatch || !telemetryMatch {
			t.Fatalf("PeerRouteInfo = %+v, want payload=%d", info, wantPayload)
		}
		if _, ok := destA.PeerRouteInfo("nonexistent", destB.Hash()); ok {
			t.Fatal("PeerRouteInfo(nonexistent) = true, want false")
		}
		all := destA.PeerRoutes("")
		if len(all) != 1 || all[0].Remote != destB.Hash() || all[0].Network != netName {
			t.Fatalf("PeerRoutes('') = %+v, want 1 route to destB", all)
		}
		if routes := destA.PeerRoutes("nonexistent"); routes != nil {
			t.Fatalf("PeerRoutes(nonexistent) = %+v, want nil", routes)
		}

		// Closing destA must cleanly drain notifier and make inspection return false/nil.
		if err := destA.Close(); err != nil {
			t.Fatalf("destA.Close: %v", err)
		}
		if _, ok := destA.PeerRouteInfo(netName, destB.Hash()); ok {
			t.Fatal("PeerRouteInfo after Close = true, want false")
		}
		if routes := destA.PeerRoutes(""); routes != nil {
			t.Fatalf("PeerRoutes after Close = %+v, want nil", routes)
		}
	}

	t.Run("ShapedVQUIC", func(t *testing.T) { runCase(t, false, 1074) })
	t.Run("UnshapedVQUIC", func(t *testing.T) { runCase(t, true, 1280) })
}

func TestPeerRouteInfoDirectVTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	const netID uint32 = 92
	const netName = "vtls92"
	addrA := reserveLoopbackTCPPort(t)
	addrB := reserveLoopbackTCPPort(t)

	cfgA := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithDisableNTCP2(), WithDisableSSU2(),
		WithVTLS(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: addrA, Advertised: addrA},
			SNIs:            []string{"fonts.gstatic.com"},
		}),
	))
	cfgA.Logger = logger
	cfgB := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithDisableNTCP2(), WithDisableSSU2(),
		WithVTLS(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: addrB, Advertised: addrB},
			SNIs:            []string{"fonts.gstatic.com"},
		}),
	))
	cfgB.Logger = logger

	rA, err := NewRouter(ctx, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	defer rA.Close()
	rB, err := NewRouter(ctx, cfgB)
	if err != nil {
		t.Fatal(err)
	}
	defer rB.Close()

	riA, err := rA.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatal(err)
	}
	riB, err := rB.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rA.ImportRouterInfo(ctx, netName, riB); err != nil {
		t.Fatal(err)
	}
	if _, err := rB.ImportRouterInfo(ctx, netName, riA); err != nil {
		t.Fatal(err)
	}
	if err := rA.WaitReadyNetwork(ctx, netName); err != nil {
		t.Fatal(err)
	}
	if err := rB.WaitReadyNetwork(ctx, netName); err != nil {
		t.Fatal(err)
	}

	destA, err := rA.NewDestination(ctx, DirectDestinationConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer destA.Close()
	destB, err := rB.NewDestination(ctx, DirectDestinationConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer destB.Close()

	pcA, err := destA.ListenPacketContext(ctx, "session", ":51822")
	if err != nil {
		t.Fatal(err)
	}
	defer pcA.Close()
	pcB, err := destB.ListenPacketContext(ctx, "session", ":51822")
	if err != nil {
		t.Fatal(err)
	}
	defer pcB.Close()

	if _, err := pcA.WriteToAddr([]byte("vtls-vpn"), Addr{Hash: destB.Hash(), Port: 51822}); err != nil {
		t.Fatalf("WriteToAddr: %v", err)
	}
	buf := make([]byte, 128)
	_ = pcB.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, _, err := pcB.ReadFromAddr(buf); err != nil {
		t.Fatalf("ReadFromAddr: %v", err)
	}

	info, ok := destA.PeerRouteInfo(netName, destB.Hash())
	if !ok {
		t.Fatal("PeerRouteInfo(vtls92, destB) = false, want true")
	}
	if info.Path != ConnectionPathDirect || info.Transport != TransportVTLS ||
		info.UnreliableDatagrams || info.OutboundHops != 0 || info.RecommendedPayload != 1280 {
		t.Fatalf("Direct VTLS PeerRouteInfo = %+v", info)
	}
}

func TestPeerPathNotifierCoalescingOverflowPanicAndClose(t *testing.T) {
	// Verify coalescing, out-of-order sequence rejection, pre-activation gating,
	// overflow bounding, panic containment, and clean close.
	gate := make(chan struct{})
	started := make(chan struct{})
	deliveredCh := make(chan PeerRouteInfo, maxPendingPeerPathEvents+64)
	var panicked atomic.Bool

	notifier := newPeerPathNotifier(func(info PeerRouteInfo) {
		if !panicked.Swap(true) {
			close(started)
			<-gate
			panic("boom")
		}
		deliveredCh <- info
	})
	defer notifier.close()
	notifier.activate()

	// Enqueue initial event to block worker on gate.
	h0 := Hash{1}
	notifier.enqueue(PeerRouteInfo{Network: "net", Remote: h0, Path: ConnectionPathRelayed}, 1)
	<-started

	// While worker is blocked, enqueue rapid state changes for h1 -> must coalesce to latest state.
	h1 := Hash{2}
	notifier.enqueue(PeerRouteInfo{Network: "net", Remote: h1, Path: ConnectionPathRelayed}, 2)
	notifier.enqueue(PeerRouteInfo{Network: "net", Remote: h1, Path: ConnectionPathDirect, Transport: TransportVQUIC, UnreliableDatagrams: true, RecommendedPayload: 1074}, 3)

	// Flood beyond maxPendingPeerPathEvents to verify bounded memory & oldest eviction.
	for i := range maxPendingPeerPathEvents + 32 {
		var h Hash
		h[0] = byte(i >> 8)
		h[1] = byte(i)
		h[2] = 0xff
		notifier.enqueue(PeerRouteInfo{Network: "flood", Remote: h, Path: ConnectionPathRelayed}, uint64(10+i))
	}
	notifier.mu.Lock()
	pendingLen := len(notifier.pending)
	orderLen := len(notifier.order)
	notifier.mu.Unlock()
	if pendingLen > maxPendingPeerPathEvents || orderLen > maxPendingPeerPathEvents {
		t.Fatalf("pending bounded queue exceeded cap: pending=%d order=%d cap=%d", pendingLen, orderLen, maxPendingPeerPathEvents)
	}

	// Release gate -> first callback panics and is contained; subsequent callbacks still deliver.
	close(gate)
	select {
	case <-deliveredCh:
	case <-time.After(3 * time.Second):
		t.Fatal("expected subsequent callbacks to be delivered after contained panic")
	}

	// Verify coalescing AND out-of-order sequence rejection on a clean notifier.
	cDone := make(chan struct{})
	var cMu sync.Mutex
	var cGot []PeerRouteInfo
	cGate := make(chan struct{})
	cStarted := make(chan struct{})
	var cFirst atomic.Bool
	n2 := newPeerPathNotifier(func(info PeerRouteInfo) {
		if !cFirst.Swap(true) {
			close(cStarted)
			<-cGate
		}
		cMu.Lock()
		cGot = append(cGot, info)
		done := len(cGot) == 2
		cMu.Unlock()
		if done {
			close(cDone)
		}
	})
	n2.activate()
	n2.enqueue(PeerRouteInfo{Network: "net", Remote: Hash{10}, Path: ConnectionPathRelayed}, 1)
	<-cStarted
	// Enqueue newer seq=5 Direct, then unsequenced seq=0 domain switch, then stale seq=3 Relayed -> Direct must win!
	n2.enqueue(PeerRouteInfo{Network: "net", Remote: Hash{11}, Path: ConnectionPathDirect, Transport: TransportVQUIC}, 5)
	n2.enqueue(PeerRouteInfo{Network: "net", Remote: Hash{11}, Path: ConnectionPathRelayed, Transport: TransportVTLS}, 0)
	n2.enqueue(PeerRouteInfo{Network: "net", Remote: Hash{11}, Path: ConnectionPathRelayed, Transport: TransportVTLS}, 3)
	close(cGate)
	select {
	case <-cDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for coalesced callback delivery")
	}
	// After seq=5 was popped and delivered, a delayed stale seq=4 must STILL be rejected!
	n2.enqueue(PeerRouteInfo{Network: "net", Remote: Hash{11}, Path: ConnectionPathRelayed, Transport: TransportVTLS}, 4)
	n2.close()
	cMu.Lock()
	defer cMu.Unlock()
	if len(cGot) != 2 || cGot[1].Remote != (Hash{11}) || cGot[1].Path != ConnectionPathDirect || cGot[1].Transport != TransportVQUIC {
		t.Fatalf("coalesced delivery = %+v, want 2 events with latest Direct/VQUIC for Hash{11}", cGot)
	}

	// Verify pre-activation gating: buffered events must NOT fire if closed before activate().
	var preFired atomic.Bool
	n3 := newPeerPathNotifier(func(PeerRouteInfo) {
		preFired.Store(true)
	})
	n3.enqueue(PeerRouteInfo{Network: "net", Remote: Hash{12}, Path: ConnectionPathDirect}, 1)
	n3.close()
	if preFired.Load() {
		t.Fatal("callback fired before peerPathNotifier.activate()")
	}

	// Verify nil Destination receiver and zero Hash return false/nil cleanly.
	var nilDest *Destination
	if _, ok := nilDest.PeerRouteInfo("", Hash{1}); ok {
		t.Fatal("nil Destination.PeerRouteInfo = true, want false")
	}
	if routes := nilDest.PeerRoutes(""); routes != nil {
		t.Fatalf("nil Destination.PeerRoutes = %+v, want nil", routes)
	}
}
