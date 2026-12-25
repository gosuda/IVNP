package ivnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/state"
)

func TestProtocol241ZeroHopVQUIC1280BEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	const netID uint32 = 88
	const netName = "vpn88"
	addrA := reserveLoopbackUDPPort(t)
	addrB := reserveLoopbackUDPPort(t)

	cfgA := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithDisableNTCP2(),
		WithDisableSSU2(),
		WithVQUIC(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: addrA, Advertised: addrA},
			SNIs:            []string{"fonts.gstatic.com"},
			PadSmallRecords: true,
		}),
	))
	cfgA.Logger = logger
	cfgB := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithDisableNTCP2(),
		WithDisableSSU2(),
		WithVQUIC(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: addrB, Advertised: addrB},
			SNIs:            []string{"fonts.gstatic.com"},
			PadSmallRecords: true,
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

	pcA, err := destA.ListenPacketContext(ctx, "session", ":51820")
	if err != nil {
		t.Fatalf("destA ListenPacket(session): %v", err)
	}
	defer pcA.Close()
	pcB, err := destB.ListenPacketContext(ctx, "session", ":51820")
	if err != nil {
		t.Fatalf("destB ListenPacket(session): %v", err)
	}
	defer pcB.Close()

	// Send both a small 32-byte keepalive and a full 1280-byte IPv6 VPN packet
	// (testing both NewSession and ExistingSession unreliable VQUIC datagrams).
	for i, payload := range [][]byte{
		bytes.Repeat([]byte{0x11}, 32),
		append([]byte{0x60}, bytes.Repeat([]byte{0xab}, 1279)...),
		append([]byte{0x60}, bytes.Repeat([]byte{0xcd}, 1279)...),
	} {
		targetB := Addr{Hash: destB.Hash(), Port: 51820}
		if _, err := pcA.WriteToAddr(payload, targetB); err != nil {
			t.Fatalf("WriteToAddr[%d]: %v", i, err)
		}
		buf := make([]byte, 1500)
		_ = pcB.SetReadDeadline(time.Now().Add(15 * time.Second))
		n, from, err := pcB.ReadFromAddr(buf)
		if err != nil {
			t.Fatalf("ReadFromAddr[%d]: %v", i, err)
		}
		if from.Hash != destA.Hash() || from.Port != 51820 {
			t.Fatalf("ReadFromAddr[%d] from = %v, want %v", i, from, Addr{Hash: destA.Hash(), Port: 51820})
		}
		if !bytes.Equal(buf[:n], payload) {
			t.Fatalf("ReadFromAddr[%d] payload len=%d mismatch", i, n)
		}
		// Reply back from B -> A over authenticated from Addr.
		if _, err := pcB.WriteToAddr(buf[:n], from); err != nil {
			t.Fatalf("reply WriteToAddr[%d]: %v", i, err)
		}
		_ = pcA.SetReadDeadline(time.Now().Add(15 * time.Second))
		rn, rfrom, err := pcA.ReadFromAddr(buf)
		if err != nil {
			t.Fatalf("reply ReadFromAddr[%d]: %v", i, err)
		}
		if rfrom.Hash != destB.Hash() || !bytes.Equal(buf[:rn], payload) {
			t.Fatalf("reply[%d] mismatch from=%v len=%d", i, rfrom, rn)
		}
	}
}

func TestWithPartitionKeyValidationIsolationAndRedaction(t *testing.T) {
	keyA := [32]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4}
	keyB := [32]byte{0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8}
	vquicCfg := VeilTransportConfig{
		TransportConfig: TransportConfig{
			Enabled:     true,
			Bind:        netip.MustParseAddrPort("127.0.0.1:0"),
			MaxSessions: 16,
			IdleTimeout: time.Minute,
		},
	}

	// 1. Fail-closed validation: PartitionKey rejected on public I2P, or when NTCP2/SSU2 enabled.
	if _, err := NewRouter(t.Context(), NewRouterConfig(
		I2PNetwork(WithPartitionKey(keyA)),
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("I2PNetwork + WithPartitionKey err = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewRouter(t.Context(), NewRouterConfig(
		NewDirectNetwork("badntcp", 90, WithVQUIC(vquicCfg), WithDisableSSU2(), WithPartitionKey(keyA)),
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NTCP2 enabled + WithPartitionKey err = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewRouter(t.Context(), NewRouterConfig(
		NewDirectNetwork("badssu", 90, WithVQUIC(vquicCfg), WithDisableNTCP2(), WithPartitionKey(keyA)),
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("SSU2 enabled + WithPartitionKey err = %v, want ErrInvalidConfig", err)
	}

	// Verify Operating.String() never leaks PartitionKey bytes.
	op := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDirect)
	op.Network.PartitionKey = keyA
	if strings.Contains(op.String(), "aabbccdd") {
		t.Fatal("Operating.String() leaked PartitionKey")
	}

	// 2. End-to-end Veil partition isolation: A1 and A2 share keyA and connect;
	// B has keyB (same netId=91) and cannot connect to A1.
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const netID uint32 = 91
	const netName = "mesh91"

	addrA1 := reserveLoopbackUDPPort(t)
	addrA2 := reserveLoopbackUDPPort(t)
	addrB := reserveLoopbackUDPPort(t)

	mkRouter := func(bind netip.AddrPort, key [32]byte) *Router {
		cfg := NewRouterConfig(NewDirectNetwork(netName, netID,
			WithDisableNTCP2(),
			WithDisableSSU2(),
			WithVQUIC(VeilTransportConfig{
				TransportConfig: TransportConfig{Enabled: true, Bind: bind, Advertised: bind},
				SNIs:            []string{"fonts.gstatic.com"},
			}),
			WithPartitionKey(key),
		))
		cfg.Logger = logger
		r, err := NewRouter(ctx, cfg)
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}

	rA1 := mkRouter(addrA1, keyA)
	rA2 := mkRouter(addrA2, keyA)
	rB := mkRouter(addrB, keyB)

	// Verify Controller.Config() redacts PartitionKey.
	if gotKey := rA1.core.Context(netName).Config().Network.PartitionKey; gotKey != ([32]byte{}) {
		t.Fatalf("Controller.Config() leaked PartitionKey: %x", gotKey)
	}

	riA1, err := rA1.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatal(err)
	}
	riA2, err := rA2.ExportLocalRouterInfo(netName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rA1.ImportRouterInfo(ctx, netName, riA2); err != nil {
		t.Fatal(err)
	}
	if _, err := rA2.ImportRouterInfo(ctx, netName, riA1); err != nil {
		t.Fatal(err)
	}
	if _, err := rB.ImportRouterInfo(ctx, netName, riA1); err != nil {
		t.Fatal(err)
	}
	if err := rA1.WaitReadyNetwork(ctx, netName); err != nil {
		t.Fatal(err)
	}
	if err := rA2.WaitReadyNetwork(ctx, netName); err != nil {
		t.Fatal(err)
	}

	// Same-partition peers (A1 <-> A2) exchange session packets.
	destA1, err := rA1.NewDestination(ctx, DirectDestinationConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer destA1.Close()
	destA2, err := rA2.NewDestination(ctx, DirectDestinationConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer destA2.Close()
	pc1, err := destA1.ListenPacketContext(ctx, "session", ":5000")
	if err != nil {
		t.Fatal(err)
	}
	defer pc1.Close()
	pc2, err := destA2.ListenPacketContext(ctx, "session", ":5000")
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()
	if _, err := pc1.WriteToAddr([]byte("same-partition-ok"), Addr{Hash: destA2.Hash(), Port: 5000}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	_ = pc2.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, _, err := pc2.ReadFromAddr(buf)
	if err != nil || string(buf[:n]) != "same-partition-ok" {
		t.Fatalf("same-partition ReadFromAddr = (%q, %v)", string(buf[:n]), err)
	}

	// Open a real streaming listener on destA1 so positive and negative stream
	// dials test genuine partition isolation (never vacuous missing-listener errors).
	lnA1, err := destA1.ListenContext(ctx, "stream", ":5001")
	if err != nil {
		t.Fatal(err)
	}
	defer lnA1.Close()
	go func() {
		for {
			c, aErr := lnA1.Accept()
			if aErr != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("stream-ok"))
			}()
		}
	}()
	sConn, err := destA2.DialContext(ctx, "stream", destA1.B32()+":5001")
	if err != nil {
		t.Fatalf("same-partition stream dial A2 -> A1: %v", err)
	}
	sBuf := make([]byte, 16)
	sn0, sErr := io.ReadFull(sConn, sBuf[:len("stream-ok")])
	_ = sConn.Close()
	if sErr != nil || string(sBuf[:sn0]) != "stream-ok" {
		t.Fatalf("same-partition stream read = (%q, %v)", string(sBuf[:sn0]), sErr)
	}

	// Wrong-partition peer (B with keyB) cannot establish a transport session to A1
	// over either stream or session datagrams.
	badCtx, badCancel := context.WithTimeout(ctx, 2*time.Second)
	defer badCancel()
	if err := rB.core.Context(netName).Status().Error; err != nil {
		t.Fatal(err)
	}
	destB, err := rB.NewDestination(ctx, DirectDestinationConfig(WithReadyMode(ReadyAsync)))
	if err != nil {
		t.Fatal(err)
	}
	defer destB.Close()
	if _, err := destB.DialContext(badCtx, "stream", destA1.B32()+":5001"); err == nil {
		t.Fatal("expected wrong-partition stream dial from B to A1 to fail")
	}
	pcB, err := destB.ListenPacketContext(ctx, "session", ":5000")
	if err != nil {
		t.Fatal(err)
	}
	defer pcB.Close()
	_, _ = pcB.WriteToAddr([]byte("wrong-partition-drop"), Addr{Hash: destA1.Hash(), Port: 5000})
	_ = pc1.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if rn, _, rErr := pc1.ReadFromAddr(buf); rErr == nil {
		t.Fatalf("wrong-partition peer B delivered packet %q to A1", string(buf[:rn]))
	}

	// 3. SharedPortMux two-partition isolation on the SAME TCP + UDP port:
	// Hub hosts partition A (netId 93, keyA) and partition B (netId 94, keyB)
	// sharing one TCP port and one UDP port. Clients on each partition reach
	// only their matching partition.
	sharedTCP := reserveLoopbackTCPPort(t)
	sharedUDP := reserveLoopbackUDPPort(t)
	hubCfg := NewRouterConfig(
		NewDirectNetwork("partA", 93,
			WithDisableNTCP2(), WithDisableSSU2(),
			WithVTLS(VeilTransportConfig{
				TransportConfig: TransportConfig{Enabled: true, Bind: sharedTCP, Advertised: sharedTCP},
				SNIs:            []string{"swcdn.apple.com"},
			}),
			WithVQUIC(VeilTransportConfig{
				TransportConfig: TransportConfig{Enabled: true, Bind: sharedUDP, Advertised: sharedUDP},
				SNIs:            []string{"fonts.gstatic.com"},
			}),
			WithPartitionKey(keyA),
		),
		NewDirectNetwork("partB", 94,
			WithDisableNTCP2(), WithDisableSSU2(),
			WithVTLS(VeilTransportConfig{
				TransportConfig: TransportConfig{Enabled: true, Bind: sharedTCP, Advertised: sharedTCP},
				SNIs:            []string{"swcdn.apple.com"},
			}),
			WithVQUIC(VeilTransportConfig{
				TransportConfig: TransportConfig{Enabled: true, Bind: sharedUDP, Advertised: sharedUDP},
				SNIs:            []string{"fonts.gstatic.com"},
			}),
			WithPartitionKey(keyB),
		),
	).With(WithSharedPorts())
	hubCfg.Logger = logger
	hub, err := NewRouter(ctx, hubCfg)
	if err != nil {
		t.Fatalf("NewRouter shared-port dual-partition hub: %v", err)
	}
	defer hub.Close()

	// cliA connects over VQUIC (UDP) to partA on the shared port.
	cliAUDP := reserveLoopbackUDPPort(t)
	cliACfg := NewRouterConfig(NewDirectNetwork("partA", 93,
		WithDisableNTCP2(), WithDisableSSU2(), WithDisableVTLS(),
		WithVQUIC(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: cliAUDP, Advertised: cliAUDP},
			SNIs:            []string{"fonts.gstatic.com"},
		}),
		WithPartitionKey(keyA),
	))
	cliACfg.Logger = logger
	cliA, err := NewRouter(ctx, cliACfg)
	if err != nil {
		t.Fatalf("NewRouter cliA: %v", err)
	}
	defer cliA.Close()

	hubRIA, err := hub.ExportLocalRouterInfo("partA")
	if err != nil {
		t.Fatal(err)
	}
	cliARIA, err := cliA.ExportLocalRouterInfo("partA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.ImportRouterInfo(ctx, "partA", cliARIA); err != nil {
		t.Fatal(err)
	}
	if _, err := cliA.ImportRouterInfo(ctx, "partA", hubRIA); err != nil {
		t.Fatal(err)
	}
	if err := cliA.WaitReadyNetwork(ctx, "partA"); err != nil {
		t.Fatal(err)
	}
	hubDestA, err := hub.NewDestination(ctx, DirectDestinationConfig(WithNetworks("partA")))
	if err != nil {
		t.Fatal(err)
	}
	defer hubDestA.Close()
	cliDestA, err := cliA.NewDestination(ctx, DirectDestinationConfig(WithNetworks("partA")))
	if err != nil {
		t.Fatal(err)
	}
	defer cliDestA.Close()
	hubPCA, err := hubDestA.ListenPacketContext(ctx, "partA-session", ":7000")
	if err != nil {
		t.Fatal(err)
	}
	defer hubPCA.Close()
	cliPCA, err := cliDestA.ListenPacketContext(ctx, "partA-session", ":7000")
	if err != nil {
		t.Fatal(err)
	}
	defer cliPCA.Close()
	if _, err := cliPCA.WriteToAddr([]byte("shared-port-partA"), Addr{Hash: hubDestA.Hash(), Port: 7000}); err != nil {
		t.Fatal(err)
	}
	_ = hubPCA.SetReadDeadline(time.Now().Add(15 * time.Second))
	sn, _, err := hubPCA.ReadFromAddr(buf)
	if err != nil || string(buf[:sn]) != "shared-port-partA" {
		t.Fatalf("shared-port partA ReadFromAddr = (%q, %v)", string(buf[:sn]), err)
	}

	// Verify second partition (partB, keyB) works over VTLS (TCP) on the exact
	// same shared TCP port so both TCP (VTLS) and UDP (VQUIC) AuthDomain demux
	// are exercised end-to-end.
	cliBTCP := reserveLoopbackTCPPort(t)
	cliBCfg := NewRouterConfig(NewDirectNetwork("partB", 94,
		WithDisableNTCP2(), WithDisableSSU2(), WithDisableVQUIC(),
		WithVTLS(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: cliBTCP, Advertised: cliBTCP},
			SNIs:            []string{"swcdn.apple.com"},
		}),
		WithPartitionKey(keyB),
	))
	cliBCfg.Logger = logger
	cliB, err := NewRouter(ctx, cliBCfg)
	if err != nil {
		t.Fatalf("NewRouter cliB: %v", err)
	}
	defer cliB.Close()
	hubRIB, err := hub.ExportLocalRouterInfo("partB")
	if err != nil {
		t.Fatal(err)
	}
	cliBRIB, err := cliB.ExportLocalRouterInfo("partB")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.ImportRouterInfo(ctx, "partB", cliBRIB); err != nil {
		t.Fatal(err)
	}
	if _, err := cliB.ImportRouterInfo(ctx, "partB", hubRIB); err != nil {
		t.Fatal(err)
	}
	if err := cliB.WaitReadyNetwork(ctx, "partB"); err != nil {
		t.Fatal(err)
	}
	hubDestB, err := hub.NewDestination(ctx, DirectDestinationConfig(WithNetworks("partB")))
	if err != nil {
		t.Fatal(err)
	}
	defer hubDestB.Close()
	cliDestB, err := cliB.NewDestination(ctx, DirectDestinationConfig(WithNetworks("partB")))
	if err != nil {
		t.Fatal(err)
	}
	defer cliDestB.Close()
	hubPCB, err := hubDestB.ListenPacketContext(ctx, "partB-session", ":7001")
	if err != nil {
		t.Fatal(err)
	}
	defer hubPCB.Close()
	cliPCB, err := cliDestB.ListenPacketContext(ctx, "partB-session", ":7001")
	if err != nil {
		t.Fatal(err)
	}
	defer cliPCB.Close()
	if _, err := cliPCB.WriteToAddr([]byte("shared-port-partB"), Addr{Hash: hubDestB.Hash(), Port: 7001}); err != nil {
		t.Fatal(err)
	}
	_ = hubPCB.SetReadDeadline(time.Now().Add(15 * time.Second))
	snB, _, err := hubPCB.ReadFromAddr(buf)
	if err != nil || string(buf[:snB]) != "shared-port-partB" {
		t.Fatalf("shared-port partB ReadFromAddr = (%q, %v)", string(buf[:snB]), err)
	}
}

func TestDynamicPeerAdmissionUpdateAndDisconnectEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	const netID uint32 = 92
	const netName = "rev92"
	addrA := reserveLoopbackUDPPort(t)
	addrB := reserveLoopbackUDPPort(t)

	cfgA := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithDisableNTCP2(),
		WithDisableSSU2(),
		WithVQUIC(VeilTransportConfig{
			TransportConfig: TransportConfig{Enabled: true, Bind: addrA, Advertised: addrA},
			SNIs:            []string{"fonts.gstatic.com"},
		}),
	))
	cfgA.Logger = logger
	cfgB := NewRouterConfig(NewDirectNetwork(netName, netID,
		WithDisableNTCP2(),
		WithDisableSSU2(),
		WithVQUIC(VeilTransportConfig{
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
	pcA, err := destA.ListenPacketContext(ctx, "session", ":6000")
	if err != nil {
		t.Fatal(err)
	}
	defer pcA.Close()
	pcB, err := destB.ListenPacketContext(ctx, "session", ":6000")
	if err != nil {
		t.Fatal(err)
	}
	defer pcB.Close()

	// 1. Before revocation: B -> A succeeds.
	if _, err := pcB.WriteToAddr([]byte("before-revoke"), Addr{Hash: destA.Hash(), Port: 6000}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	_ = pcA.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, _, err := pcA.ReadFromAddr(buf)
	if err != nil || string(buf[:n]) != "before-revoke" {
		t.Fatalf("before-revoke ReadFromAddr = (%q, %v)", string(buf[:n]), err)
	}

	lnA, err := destA.ListenContext(ctx, "stream", ":6001")
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	go func() {
		for {
			c, aErr := lnA.Accept()
			if aErr != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("admit-stream-ok"))
			}()
		}
	}()
	cBefore, err := destB.DialContext(ctx, "stream", destA.B32()+":6001")
	if err != nil {
		t.Fatalf("before-revoke stream dial B -> A: %v", err)
	}
	sBuf := make([]byte, 32)
	snBefore, sErr := io.ReadFull(cBefore, sBuf[:len("admit-stream-ok")])
	_ = cBefore.Close()
	if sErr != nil || string(sBuf[:snBefore]) != "admit-stream-ok" {
		t.Fatalf("before-revoke stream read = (%q, %v)", string(sBuf[:snBefore]), sErr)
	}

	// 2. Unilaterally revoke B on A via UpdatePeerAdmission + DisconnectPeer
	// (without disconnecting on B's side first).
	if err := rA.UpdatePeerAdmission(netName, RejectPeers(rB.Hash())); err != nil {
		t.Fatalf("UpdatePeerAdmission: %v", err)
	}
	if err := rA.DisconnectPeer(netName, rB.Hash()); err != nil {
		t.Fatalf("DisconnectPeer: %v", err)
	}
	// Live session packets sent by B over its pre-existing state must NOT reach A.
	_, _ = pcB.WriteToAddr([]byte("revoked-live-packet"), Addr{Hash: destA.Hash(), Port: 6000})
	_ = pcA.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if rn, _, rErr := pcA.ReadFromAddr(buf); rErr == nil {
		t.Fatalf("revoked peer B delivered live packet %q to A after unilateral DisconnectPeer", string(buf[:rn]))
	}
	// Dialing the real stream listener on destA must also fail while revoked.
	blockedCtx, blockedCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer blockedCancel()
	if cBlocked, err := destB.DialContext(blockedCtx, "stream", destA.B32()+":6001"); err == nil {
		_ = cBlocked.Close()
		t.Fatal("expected revoked peer B dial to real stream listener on A to fail before re-admission")
	}
	// Verify ImportRouterInfo now rejects B with ErrPeerDenied.
	if _, err := rA.ImportRouterInfo(ctx, netName, riB); !errors.Is(err, ErrPeerDenied) {
		t.Fatalf("ImportRouterInfo(revoked B) err = %v, want ErrPeerDenied", err)
	}
	// Verify a panicking PeerAdmissionFunc in ImportRouterInfo is contained as ErrPeerDenied.
	if err := rA.UpdatePeerAdmission(netName, func(context.Context, PeerAdmission) error {
		panic("boom-in-import-admission")
	}); err != nil {
		t.Fatalf("UpdatePeerAdmission(panic): %v", err)
	}
	if _, err := rA.ImportRouterInfo(ctx, netName, riB); !errors.Is(err, ErrPeerDenied) {
		t.Fatalf("ImportRouterInfo(panicking callback) err = %v, want ErrPeerDenied", err)
	}
	// Verify ErrPeerDenied never triggers a fatal router lifecycle error on A.
	if err := rA.core.Context(netName).Status().Error; err != nil {
		t.Fatalf("unexpected fatal lifecycle error on A after peer denial: %v", err)
	}

	// 3. Verify transport-aware PeerAdmissionFunc permitting only PeerTransportVQUIC
	// succeeds in ImportRouterInfo on this VQUIC-only network (must not hardcode NTCP2).
	if err := rA.UpdatePeerAdmission(netName, func(_ context.Context, p PeerAdmission) error {
		if p.Transport != PeerTransportVQUIC {
			return ErrPeerDenied
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdatePeerAdmission(VQUIC-only): %v", err)
	}
	if _, err := rA.ImportRouterInfo(ctx, netName, riB); err != nil {
		t.Fatalf("ImportRouterInfo(VQUIC-only policy): %v", err)
	}
	if err := rB.DisconnectPeer(netName, rA.Hash()); err != nil {
		t.Fatalf("rB.DisconnectPeer: %v", err)
	}
	if _, err := pcB.WriteToAddr([]byte("after-readmit"), Addr{Hash: destA.Hash(), Port: 6000}); err != nil {
		t.Fatalf("after-readmit WriteToAddr: %v", err)
	}
	_ = pcA.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, _, err = pcA.ReadFromAddr(buf)
	if err != nil || string(buf[:n]) != "after-readmit" {
		t.Fatalf("after-readmit ReadFromAddr = (%q, %v)", string(buf[:n]), err)
	}
	cAfter, err := destB.DialContext(ctx, "stream", destA.B32()+":6001")
	if err != nil {
		t.Fatalf("after-readmit stream dial B -> A: %v", err)
	}
	snAfter, sErr := io.ReadFull(cAfter, sBuf[:len("admit-stream-ok")])
	_ = cAfter.Close()
	if sErr != nil || string(sBuf[:snAfter]) != "admit-stream-ok" {
		t.Fatalf("after-readmit stream read = (%q, %v)", string(sBuf[:snAfter]), sErr)
	}
}

func TestINIPadSmallRecordsAndPartitionKeyRejected(t *testing.T) {
	cfg, err := state.ConfigurationParseOperating(
		"[network]\nid = 77\nprofile = direct\n[ntcp2]\nenabled = false\n[ssu2]\nenabled = false\n[vtls]\nenabled = true\npad_small_records = true\n[vquic]\nenabled = true\npad_small_records = true\n",
		"/tmp/ivnp.conf",
	)
	if err != nil {
		t.Fatalf("ParseOperating(pad_small_records=true): %v", err)
	}
	if !cfg.VTLS.PadSmallRecords || !cfg.VQUIC.PadSmallRecords {
		t.Fatalf("PadSmallRecords = (vtls=%t, vquic=%t), want (true, true)", cfg.VTLS.PadSmallRecords, cfg.VQUIC.PadSmallRecords)
	}
	if _, err := state.ConfigurationParseOperating(
		"[network]\nid = 77\nprofile = direct\npartition_key = deadbeef\n",
		"/tmp/ivnp.conf",
	); !errors.Is(err, state.ConfigurationErrInvalidOperating) {
		t.Fatalf("ParseOperating(partition_key in INI) err = %v, want ConfigurationErrInvalidOperating", err)
	}
}

func TestVeilTrafficShapingDefaultOnAndPrecedence(t *testing.T) {
	bindTCP := netip.MustParseAddrPort("127.0.0.1:0")
	bindUDP := netip.MustParseAddrPort("127.0.0.1:0")

	// 1. Non-public presets (IVNPNetwork, Dedicated, Direct, Client) enable
	// PadSmallRecords by default on enabled Veil transports.
	for _, tc := range []struct {
		name string
		net  NetworkConfig
	}{
		{"ivnp", IVNPNetwork()},
		{"dedicated", NewDedicatedNetwork("ded", 77,
			WithVTLS(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, Bind: bindTCP, MaxSessions: 16, IdleTimeout: time.Minute}}),
			WithVQUIC(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, Bind: bindUDP, MaxSessions: 16, IdleTimeout: time.Minute}}),
		)},
		{"direct", NewDirectNetwork("dir", 78,
			WithVTLS(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, Bind: bindTCP, MaxSessions: 16, IdleTimeout: time.Minute}}),
			WithVQUIC(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, Bind: bindUDP, MaxSessions: 16, IdleTimeout: time.Minute}}),
		)},
		{"client", NewClientNetwork("cli", 79,
			WithVTLS(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, OutboundOnly: true, MaxSessions: 16, IdleTimeout: time.Minute}}),
			WithVQUIC(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, OutboundOnly: true, MaxSessions: 16, IdleTimeout: time.Minute}}),
		)},
	} {
		specs, _, err := networkSpecs(NewRouterConfig(tc.net))
		if err != nil {
			t.Fatalf("%s networkSpecs: %v", tc.name, err)
		}
		if !specs[0].Operating.VTLS.PadSmallRecords || !specs[0].Operating.VQUIC.PadSmallRecords {
			t.Fatalf("%s default PadSmallRecords = (vtls=%t, vquic=%t), want (true, true)",
				tc.name, specs[0].Operating.VTLS.PadSmallRecords, specs[0].Operating.VQUIC.PadSmallRecords)
		}
	}

	// Disabled Veil transports on non-public presets must remain valid and false.
	specsDisabled, _, err := networkSpecs(NewRouterConfig(NewDirectNetwork("noveil", 80)))
	if err != nil {
		t.Fatalf("NewDirectNetwork without Veil: %v", err)
	}
	if specsDisabled[0].Operating.VTLS.PadSmallRecords || specsDisabled[0].Operating.VQUIC.PadSmallRecords {
		t.Fatal("disabled Veil transports must have PadSmallRecords == false")
	}

	// 2. DisableRecordPadding opts out on non-public Veil transports.
	specsOptOut, _, err := networkSpecs(NewRouterConfig(NewDirectNetwork("optout", 81,
		WithVTLS(VeilTransportConfig{
			TransportConfig:      TransportConfig{Enabled: true, Bind: bindTCP, MaxSessions: 16, IdleTimeout: time.Minute},
			DisableRecordPadding: true,
		}),
		WithVQUIC(VeilTransportConfig{
			TransportConfig:      TransportConfig{Enabled: true, Bind: bindUDP, MaxSessions: 16, IdleTimeout: time.Minute},
			DisableRecordPadding: true,
		}),
	)))
	if err != nil {
		t.Fatalf("DisableRecordPadding opt-out: %v", err)
	}
	if specsOptOut[0].Operating.VTLS.PadSmallRecords || specsOptOut[0].Operating.VQUIC.PadSmallRecords {
		t.Fatalf("opt-out PadSmallRecords = (vtls=%t, vquic=%t), want (false, false)",
			specsOptOut[0].Operating.VTLS.PadSmallRecords, specsOptOut[0].Operating.VQUIC.PadSmallRecords)
	}

	// 3. Conflicting PadSmallRecords=true && DisableRecordPadding=true fails validation.
	if _, _, err := networkSpecs(NewRouterConfig(NewDirectNetwork("conflict", 82,
		WithVTLS(VeilTransportConfig{
			TransportConfig:      TransportConfig{Enabled: true, Bind: bindTCP, MaxSessions: 16, IdleTimeout: time.Minute},
			PadSmallRecords:      true,
			DisableRecordPadding: true,
		}),
	))); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("conflicting PadSmallRecords+DisableRecordPadding err = %v, want ErrInvalidConfig", err)
	}

	// 4. DisableRecordPadding=true on disabled transport fails validation.
	if _, _, err := networkSpecs(NewRouterConfig(NewDirectNetwork("disabledpad", 83,
		WithVQUIC(VeilTransportConfig{DisableRecordPadding: true}),
	))); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("DisableRecordPadding on disabled transport err = %v, want ErrInvalidConfig", err)
	}

	// 5. Public default (netId=2 with VeilPolicy=PolicyAllow) defaults PadSmallRecords
	// to false and honors explicit PadSmallRecords=true opt-in.
	pubNet := I2PNetwork()
	pubNet.VeilPolicy = PolicyAllow
	pubNet.VTLS = VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, Bind: bindTCP, MaxSessions: 16, IdleTimeout: time.Minute}}
	pubNet.VQUIC = VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, Bind: bindUDP, MaxSessions: 16, IdleTimeout: time.Minute}, PadSmallRecords: true}
	specsPub, _, err := networkSpecs(NewRouterConfig(pubNet))
	if err != nil {
		t.Fatalf("public network with VeilPolicy=Allow: %v", err)
	}
	if specsPub[0].Operating.VTLS.PadSmallRecords {
		t.Fatal("public default VTLS.PadSmallRecords = true, want false")
	}
	if !specsPub[0].Operating.VQUIC.PadSmallRecords {
		t.Fatal("public explicit opt-in VQUIC.PadSmallRecords = false, want true")
	}
}
