package tunnel

import (
	"context"
	"encoding/binary"
	"sync/atomic"
	"testing"

	"gosuda.org/ivnp/foundation"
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
}
