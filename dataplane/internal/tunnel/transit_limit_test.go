package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
)

type countingTransitSender struct {
	sent atomic.Int64
}

func (s *countingTransitSender) Send(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage) error {
	s.sent.Add(1)
	return nil
}

func TestRuntimeTransitBandwidthCapDropsExcessFrames(t *testing.T) {
	var nowMillis atomic.Uint64
	nowMillis.Store(10_000)

	sender := &countingTransitSender{}
	rt := NewRuntime(RuntimeConfig{
		Sender:                         sender,
		Local:                          foundation.Hash{1},
		TransitBandwidthBytesPerSecond: 10 * foundation.I2NPTunnelDataMessageLen,
		Now:                            func() uint64 { return nowMillis.Load() },
	})

	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:      77,
		Forward: &Forward{Peer: foundation.Hash{2}, TunnelID: 88},
	}); err != nil {
		t.Fatal(err)
	}

	frame := make([]byte, foundation.I2NPTunnelDataMessageLen)
	binary.BigEndian.PutUint32(frame[:4], 77)
	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 1, Expiration: 60_000},
		Payload: frame,
	}

	// Initial burst allows 8 frames; sending 20 at the same timestamp must drop excess frames.
	for range 20 {
		if err := rt.HandleContext(t.Context(), msg); err != nil {
			t.Fatalf("HandleContext: %v", err)
		}
	}
	if got := sender.sent.Load(); got != 8 {
		t.Fatalf("forwarded during initial burst = %d, want 8", got)
	}

	// Advancing clock by 500ms replenishes 5 frames at 10 frames/sec.
	nowMillis.Add(500)
	for range 10 {
		if err := rt.HandleContext(t.Context(), msg); err != nil {
			t.Fatalf("HandleContext after refill: %v", err)
		}
	}
	if got := sender.sent.Load(); got != 13 {
		t.Fatalf("forwarded after 500ms refill = %d, want 13", got)
	}

	// Backward clock step must not stall future refills.
	nowMillis.Store(5_000)
	_ = rt.HandleContext(t.Context(), msg)
	nowMillis.Store(5_500)
	for range 10 {
		if err := rt.HandleContext(t.Context(), msg); err != nil {
			t.Fatalf("HandleContext after backward step: %v", err)
		}
	}
	if got := sender.sent.Load(); got != 18 {
		t.Fatalf("forwarded after backward clock step + 500ms refill = %d, want 18", got)
	}
}

func TestRuntimeTransitBandwidthCapMetersParticipatingIBGWAndOBEPAndGuardsGateway(t *testing.T) {
	var nowMillis atomic.Uint64
	nowMillis.Store(20_000)

	sender := &countingTransitSender{}
	rt := NewRuntime(RuntimeConfig{
		Sender:                         sender,
		Local:                          foundation.Hash{1},
		TransitBandwidthBytesPerSecond: 10 * foundation.I2NPTunnelDataMessageLen,
		Now:                            func() uint64 { return nowMillis.Load() },
	})

	// Participating IBGW must be metered by TransitBandwidthBytesPerSecond and
	// excluded from local ActiveTunnelCounts.
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            101,
		FirstHop:      foundation.Hash{2},
		NextTunnelID:  202,
		Participating: true,
	}); err != nil {
		t.Fatal(err)
	}

	var localDelivered atomic.Int64
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            103,
		Endpoint:      NewEndpoint(32, 0),
		Local:         func(foundation.I2NPMessage) error { localDelivered.Add(1); return nil },
		Participating: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Zero-hop local outbound circuit and destination-owned outbound circuit
	// must reject external HandleGatewayContext injection.
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:      104,
		ZeroHop: true,
		Local:   func(foundation.I2NPMessage) error { localDelivered.Add(1); return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:           105,
		Owner:        foundation.Hash{9},
		FirstHop:     foundation.Hash{3},
		NextTunnelID: 303,
	}); err != nil {
		t.Fatal(err)
	}

	expIn, expOut, cliIn, cliOut := rt.ActiveTunnelCounts()
	if expIn != 0 || expOut != 1 || cliIn != 0 || cliOut != 1 {
		t.Fatalf("ActiveTunnelCounts() = (%d, %d, %d, %d), want (0, 1, 0, 1)", expIn, expOut, cliIn, cliOut)
	}

	embedded := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 1, Expiration: 60_000},
		Payload: make([]byte, 12),
	}
	if err := rt.HandleGatewayContext(t.Context(), 104, embedded); !errors.Is(err, ErrCircuitDirection) {
		t.Fatalf("HandleGatewayContext on zero-hop outbound error = %v, want %v", err, ErrCircuitDirection)
	}
	if err := rt.HandleGatewayContext(t.Context(), 105, embedded); !errors.Is(err, ErrCircuitDirection) {
		t.Fatalf("HandleGatewayContext on destination outbound error = %v, want %v", err, ErrCircuitDirection)
	}
	if err := rt.HandleGatewayContext(t.Context(), 9999, embedded); !errors.Is(err, ErrCircuitNotFound) {
		t.Fatalf("HandleGatewayContext on unknown tunnel error = %v, want %v", err, ErrCircuitNotFound)
	}
	if localDelivered.Load() != 0 {
		t.Fatalf("blocked HandleGatewayContext unexpectedly delivered %d messages", localDelivered.Load())
	}

	// Send 15 frames through participating IBGW: initial burst caps at 8.
	for range 15 {
		if err := rt.HandleGatewayContext(t.Context(), 101, embedded); err != nil {
			t.Fatalf("HandleGatewayContext participating IBGW: %v", err)
		}
	}
	if got := sender.sent.Load(); got != 8 {
		t.Fatalf("participating IBGW forwarded = %d, want 8", got)
	}

	// Participating OBEP shares the same transit bucket: when tokens are empty,
	// frames are dropped before endpoint reassembly.
	rawEmbedded := make([]byte, embedded.EncodedLen())
	if _, err := embedded.MarshalTo(rawEmbedded); err != nil {
		t.Fatal(err)
	}
	pktBuf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
	if !ok {
		t.Fatal("packet.Acquire failed")
	}
	defer pktBuf.Release()
	if err := NewGateway(nil).Encode(103, []Block{{Delivery: DeliveryLocal, Last: true, Data: rawEmbedded}}, pktBuf); err != nil {
		t.Fatalf("Gateway.Encode: %v", err)
	}
	rawFrame, ok := pktBuf.Bytes()
	if !ok {
		t.Fatal("pktBuf.Bytes failed")
	}
	obepMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 2, Expiration: 60_000},
		Payload: append([]byte(nil), rawFrame...),
	}

	// Bucket is exhausted after IBGW burst -> OBEP frame must drop cleanly.
	if err := rt.HandleContext(t.Context(), obepMsg); err != nil {
		t.Fatalf("HandleContext participating OBEP when exhausted: %v", err)
	}
	if localDelivered.Load() != 0 {
		t.Fatalf("participating OBEP delivered %d frames while transit bucket empty, want 0", localDelivered.Load())
	}

	// Advance clock by 200ms -> 2 frames refilled -> 2 OBEP deliveries allowed, rest dropped.
	nowMillis.Add(200)
	for range 5 {
		if err := rt.HandleContext(t.Context(), obepMsg); err != nil {
			t.Fatalf("HandleContext participating OBEP after refill: %v", err)
		}
	}
	if localDelivered.Load() != 2 {
		t.Fatalf("participating OBEP delivered %d frames after 200ms refill, want 2", localDelivered.Load())
	}
}
