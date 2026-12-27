package ivnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/interfaces/destination"
)

type queuedBatchSub struct {
	mu       sync.Mutex
	items    []destination.Delivery
	closeErr error
	closed   bool
}

func (q *queuedBatchSub) push(d destination.Delivery) {
	q.mu.Lock()
	q.items = append(q.items, d)
	q.mu.Unlock()
}

func (q *queuedBatchSub) TryReceive() (*destination.ReceivedMessage, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) > 0 {
		d := q.items[0]
		q.items = q.items[1:]
		return destination.NewReceivedMessage(d, nil), true, nil
	}
	if q.closed {
		if q.closeErr != nil {
			return nil, false, q.closeErr
		}
		return nil, false, net.ErrClosed
	}
	return nil, false, nil
}

func (q *queuedBatchSub) Receive(ctx context.Context) (*destination.ReceivedMessage, error) {
	msg, ok, err := q.TryReceive()
	if err != nil {
		return nil, err
	}
	if ok {
		return msg, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (q *queuedBatchSub) Close() error {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	return nil
}

func newTestSessionPacketConn(t *testing.T, sub destination.MessageSubscription) (*PacketConn, *Destination) {
	t.Helper()
	localHash := Hash{0x42}
	ep := &packetTestEndpoint{hash: localHash}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Router{
		defaultNetwork: "i2p",
		packetBudget:   newPacketBudget(1 << 20),
		packetWrites:   make(chan struct{}, 16),
		ctx:            ctx,
		cancel:         cancel,
	}
	d := &Destination{
		endpoints: map[string]destination.DestinationEndpoint{"i2p": &customSubEndpoint{packetTestEndpoint: ep, sub: sub}},
		nets:      []string{"i2p"},
		owner:     r,
		ctx:       ctx,
		cancel:    cancel,
		hash:      localHash,
		b32:       ep.B32(),
		resources: make(map[io.Closer]struct{}),
	}
	t.Cleanup(func() {
		_ = d.Close()
		cancel()
	})
	pc, err := d.ListenPacket("session", ":8000")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	return pc, d
}

type customSubEndpoint struct {
	*packetTestEndpoint
	sub destination.MessageSubscription
}

func (e *customSubEndpoint) Subscribe(destination.DestinationRoute, int) (destination.MessageSubscription, error) {
	return e.sub, nil
}

func (e *customSubEndpoint) SubscribeBounded(destination.DestinationRoute, int, int64, destination.ByteBudget) (destination.MessageSubscription, error) {
	return e.sub, nil
}

func (e *customSubEndpoint) Close() error { return nil }

func TestPacketConnReadBatchAddrEdgeCases(t *testing.T) {
	t.Parallel()

	sub := &queuedBatchSub{}
	pc, dest := newTestSessionPacketConn(t, sub)

	// Empty bufs returns (0, nil).
	if n, err := pc.ReadBatchAddr(nil, nil, nil); err != nil || n != 0 {
		t.Fatalf("empty ReadBatchAddr = (%d, %v), want (0, nil)", n, err)
	}

	// Short sizes/addrs rejected.
	bufs := [][]byte{make([]byte, 32), make([]byte, 32)}
	if _, err := pc.ReadBatchAddr(bufs, make([]int, 1), make([]Addr, 2)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short sizes err = %v, want io.ErrShortBuffer", err)
	}
	if _, err := pc.ReadBatchAddr(bufs, make([]int, 2), make([]Addr, 1)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short addrs err = %v, want io.ErrShortBuffer", err)
	}

	from := Hash{0x07}
	// Invalid (zero From) skipped; 2 valid frames + 1 oversized truncated frame.
	sub.push(destination.Delivery{From: Hash{}, To: dest.hash, FromPort: 1, ToPort: 8000, Protocol: dataplane.DatagramProtocolSession, Payload: []byte("drop")})
	sub.push(destination.Delivery{From: from, To: dest.hash, FromPort: 10, ToPort: 8000, Protocol: dataplane.DatagramProtocolSession, Payload: []byte("pkt-1")})
	sub.push(destination.Delivery{From: from, To: dest.hash, FromPort: 11, ToPort: 8000, Protocol: dataplane.DatagramProtocolSession, Payload: []byte("pkt-2")})
	sub.push(destination.Delivery{From: from, To: dest.hash, FromPort: 12, ToPort: 8000, Protocol: dataplane.DatagramProtocolSession, Payload: bytes.Repeat([]byte("X"), 64)})

	b4 := [][]byte{make([]byte, 16), make([]byte, 16), make([]byte, 16), make([]byte, 16)}
	sizes := make([]int, 4)
	addrs := make([]Addr, 4)
	n, err := pc.ReadBatchAddr(b4, sizes, addrs)
	if !errors.Is(err, ErrMessageTruncated) || n != 3 {
		t.Fatalf("truncation ReadBatchAddr = (%d, %v), want (3, ErrMessageTruncated)", n, err)
	}
	if string(b4[0][:sizes[0]]) != "pkt-1" || addrs[0].Port != 10 {
		t.Fatalf("slot 0 = (%q, port=%d)", string(b4[0][:sizes[0]]), addrs[0].Port)
	}
	if string(b4[1][:sizes[1]]) != "pkt-2" || addrs[1].Port != 11 {
		t.Fatalf("slot 1 = (%q, port=%d)", string(b4[1][:sizes[1]]), addrs[1].Port)
	}
	if sizes[2] != 16 || addrs[2].Port != 12 {
		t.Fatalf("truncated slot 2 = (size=%d, port=%d), want (16, 12)", sizes[2], addrs[2].Port)
	}

	// Non-truncation stop condition after >=1 valid packet returns (count, nil).
	sub.push(destination.Delivery{From: from, To: dest.hash, FromPort: 20, ToPort: 8000, Protocol: dataplane.DatagramProtocolSession, Payload: []byte("final")})
	sub.mu.Lock()
	sub.closed = true
	sub.closeErr = net.ErrClosed
	sub.mu.Unlock()

	n, err = pc.ReadBatchAddr(b4, sizes, addrs)
	if err != nil || n != 1 || string(b4[0][:sizes[0]]) != "final" {
		t.Fatalf("close-after-one ReadBatchAddr = (%d, %v, %q), want (1, nil, final)", n, err, string(b4[0][:sizes[0]]))
	}
}

func newDirectVQUICTestConfig(netID uint32, highThroughput bool) RouterConfig {
	vquicCfg := VeilTransportConfig{
		TransportConfig: TransportConfig{
			Enabled:     true,
			Bind:        netip.MustParseAddrPort("127.0.0.1:0"),
			MaxSessions: 16,
			IdleTimeout: time.Minute,
		},
		HighThroughput: highThroughput,
	}
	return NewRouterConfig(
		NewDirectNetwork("mesh", netID,
			WithDisableNTCP2(),
			WithDisableSSU2(),
			WithVQUIC(vquicCfg),
		),
	)
}

func TestPacketConnSessionWriteNonRetentionLoopback(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := newDirectVQUICTestConfig(109, false)
	r, err := NewRouter(ctx, cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()

	d, err := r.NewDestination(ctx, DirectDestinationConfig(WithReadyMode(ReadyAsync)))
	if err != nil {
		t.Fatalf("NewDestination: %v", err)
	}
	defer d.Close()

	pc, err := d.ListenPacket("session", ":7001")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	orig := []byte("session-zero-copy-non-retention-check")
	buf := append([]byte(nil), orig...)
	target := Addr{Hash: d.Hash(), Port: 7001}
	if _, err := pc.WriteToAddr(buf, target); err != nil {
		t.Fatalf("WriteToAddr: %v", err)
	}
	// Mutate and clear caller slice immediately after SendMessage returns.
	for i := range buf {
		buf[i] = 0xff
	}
	clear(buf)

	rxBufs := [][]byte{make([]byte, 128)}
	sizes := make([]int, 1)
	addrs := make([]Addr, 1)
	if err := pc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := pc.ReadBatchAddr(rxBufs, sizes, addrs)
	if err != nil || n != 1 {
		t.Fatalf("ReadBatchAddr = (%d, %v), want (1, nil)", n, err)
	}
	if !bytes.Equal(rxBufs[0][:sizes[0]], orig) {
		t.Fatalf("received payload corrupted after caller wipe: got %q, want %q", rxBufs[0][:sizes[0]], orig)
	}
}

func TestVeilTransportHighThroughputValidation(t *testing.T) {
	t.Parallel()

	valid := newDirectVQUICTestConfig(107, true)
	if _, _, err := routerSettings(valid); err != nil {
		t.Fatalf("valid VQUIC HighThroughput rejected: %v", err)
	}

	// Disabled VQUIC with HighThroughput must be rejected.
	disabled := valid.With()
	disabled.Networks[0].VQUIC = VeilTransportConfig{HighThroughput: true}
	disabled.Networks[0].VTLS = VeilTransportConfig{
		TransportConfig: TransportConfig{
			Enabled:     true,
			Bind:        netip.MustParseAddrPort("127.0.0.1:0"),
			MaxSessions: 16,
			IdleTimeout: time.Minute,
		},
	}
	if _, _, err := routerSettings(disabled); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("disabled VQUIC HighThroughput err = %v, want ErrInvalidConfig", err)
	}

	// VTLS with HighThroughput must be rejected.
	onVTLS := valid.With()
	onVTLS.Networks[0].VTLS = VeilTransportConfig{
		TransportConfig: TransportConfig{
			Enabled:     true,
			Bind:        netip.MustParseAddrPort("127.0.0.1:0"),
			MaxSessions: 16,
			IdleTimeout: time.Minute,
		},
		HighThroughput: true,
	}
	if _, _, err := routerSettings(onVTLS); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("VTLS HighThroughput err = %v, want ErrInvalidConfig", err)
	}

	// Public netId == 2 with HighThroughput must be rejected even with VeilPolicyAllow.
	onPublic := valid.With()
	onPublic.Networks[0].NetworkID = 2
	onPublic.Networks[0].VeilPolicy = PolicyAllow
	if _, _, err := routerSettings(onPublic); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("netId=2 HighThroughput err = %v, want ErrInvalidConfig", err)
	}
}

func reserveLoopbackUDPAddr(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	ap := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = pc.Close()
	return ap
}

func newDirectVQUICAdvertisedConfig(netID uint32, addr netip.AddrPort, highThroughput bool) RouterConfig {
	vquicCfg := VeilTransportConfig{
		TransportConfig: TransportConfig{
			Enabled:     true,
			Bind:        addr,
			Advertised:  addr,
			MaxSessions: 16,
			IdleTimeout: time.Minute,
		},
		HighThroughput: highThroughput,
	}
	return NewRouterConfig(
		NewDirectNetwork("mesh", netID,
			WithIPRestriction(0),
			WithDisableNTCP2(),
			WithDisableSSU2(),
			WithVQUIC(vquicCfg),
		),
	)
}

func TestPreparedRouteSenderSessionWriteNonRetention(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	rA, err := NewRouter(ctx, newDirectVQUICAdvertisedConfig(110, reserveLoopbackUDPAddr(t), true))
	if err != nil {
		t.Fatalf("NewRouter(A): %v", err)
	}
	defer rA.Close()
	rB, err := NewRouter(ctx, newDirectVQUICAdvertisedConfig(110, reserveLoopbackUDPAddr(t), true))
	if err != nil {
		t.Fatalf("NewRouter(B): %v", err)
	}
	defer rB.Close()

	riA, err := rA.ExportLocalRouterInfo("mesh")
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(A): %v", err)
	}
	riB, err := rB.ExportLocalRouterInfo("mesh")
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(B): %v", err)
	}
	if _, err := rA.ImportRouterInfo(ctx, "mesh", riB); err != nil {
		t.Fatalf("ImportRouterInfo(A<-B): %v", err)
	}
	if _, err := rB.ImportRouterInfo(ctx, "mesh", riA); err != nil {
		t.Fatalf("ImportRouterInfo(B<-A): %v", err)
	}

	dA, err := rA.NewDestination(ctx, DirectDestinationConfig(WithReadyMode(ReadyAsync)))
	if err != nil {
		t.Fatalf("NewDestination(A): %v", err)
	}
	defer dA.Close()
	dB, err := rB.NewDestination(ctx, DirectDestinationConfig(WithReadyMode(ReadyAsync)))
	if err != nil {
		t.Fatalf("NewDestination(B): %v", err)
	}
	defer dB.Close()

	// Warm direct route via a brief reliable stream handshake between A and B.
	lnB, err := dB.ListenContext(ctx, "mesh", ":7002")
	if err != nil {
		t.Fatalf("ListenContext(B): %v", err)
	}
	defer lnB.Close()
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		if c, aerr := lnB.Accept(); aerr == nil {
			_ = c.Close()
		}
	}()
	cA, err := dA.DialContext(ctx, "mesh", dB.B32()+":7002")
	if err != nil {
		t.Fatalf("DialContext(A->B): %v", err)
	}
	_ = cA.Close()
	<-acceptDone

	pcA, err := dA.ListenPacket("session", ":7003")
	if err != nil {
		t.Fatalf("ListenPacket(A): %v", err)
	}
	defer pcA.Close()
	pcB, err := dB.ListenPacket("session", ":7003")
	if err != nil {
		t.Fatalf("ListenPacket(B): %v", err)
	}
	defer pcB.Close()

	// Exercise both NewSession (first datagram) and ExistingSession (subsequent datagrams).
	target := Addr{Hash: dB.Hash(), Port: 7003}
	rxBufs := [][]byte{make([]byte, 2048)}
	sizes := make([]int, 1)
	addrs := make([]Addr, 1)
	for i := range 8 {
		orig := bytes.Repeat([]byte{byte(0x30 + i)}, 1000)
		buf := append([]byte(nil), orig...)
		if _, err := pcA.WriteToAddr(buf, target); err != nil {
			t.Fatalf("iter %d WriteToAddr: %v", i, err)
		}
		// Immediately corrupt and zero caller slice after WriteToAddr returns.
		for j := range buf {
			buf[j] ^= 0xff
		}
		clear(buf)

		if err := pcB.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, err := pcB.ReadBatchAddr(rxBufs, sizes, addrs)
		if err != nil || n != 1 {
			t.Fatalf("iter %d ReadBatchAddr = (%d, %v), want (1, nil)", i, n, err)
		}
		if !bytes.Equal(rxBufs[0][:sizes[0]], orig) {
			t.Fatalf("iter %d remote payload corrupted after caller wipe", i)
		}
	}
}
