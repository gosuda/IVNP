package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestTunnelGatewayFragmentEncodeParityAndErrorCleanliness(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		mode := t.Draw("mode", gen.IntRange(0, 1))
		t.Cover("mode_single_cell_boundary", 40, mode == 0)
		t.Cover("mode_encode_error_clean_dst", 40, mode == 1)

		switch mode {
		case 0:
			// Whenever an unfragmented block fits in 1 cell via Gateway.Encode,
			// Gateway.Fragment MUST also encode it into 1 cell (never unnecessarily split
			// or fail with ErrGatewayOutput when len(dst) == 1).
			delivery := t.Draw("delivery", gen.OneOf(DeliveryLocal, DeliveryTunnel, DeliveryRouter))
			payloadLen := t.Draw("payload_len", gen.IntRange(955, 1003))
			var gw [32]byte
			gw[0] = 0x42
			block := Block{
				Delivery: delivery,
				Gateway:  gw,
				TunnelID: 7,
				Last:     true,
				Data:     bytes.Repeat([]byte{0x5a}, payloadLen),
			}
			g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, foundation.I2NPTunnelDataMessageLen*4)))

			encBuf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
			if !ok {
				t.Fatalf("packet.Acquire failed")
			}
			defer encBuf.Release()
			encErr := g.Encode(9, []Block{block}, encBuf)
			if encErr != nil {
				return
			}

			fragBuf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
			if !ok {
				t.Fatalf("packet.Acquire failed")
			}
			defer fragBuf.Release()
			t.FailureID("tunnel:gateway_fragment_4byte_off_by_one")
			n, fragErr := g.Fragment(9, block, []*packet.Buffer{fragBuf})
			if fragErr != nil || n != 1 {
				t.Fatalf("Gateway.Encode fit delivery=%d len=%d in 1 cell, but Gateway.Fragment(len(dst)=1) returned n=%d err=%v",
					delivery, payloadLen, n, fragErr)
			}

		case 1:
			// If Gateway.Encode fails while reading padding entropy, dst must remain unmodified (len 0).
			buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
			if !ok {
				t.Fatalf("packet.Acquire failed")
			}
			defer buf.Release()
			g := NewGateway(failingReader{})
			err := g.Encode(9, []Block{{Delivery: DeliveryLocal, Last: true, Data: []byte("abc")}}, buf)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("Encode(failingReader) err = %v, want io.ErrUnexpectedEOF", err)
			}
			if payload, ok := buf.Payload(); ok && len(payload) != 0 {
				t.FailureID("tunnel:gateway_encode_corrupts_dst_on_error")
				t.Fatalf("Encode left %d garbage bytes in dst after padding error", len(payload))
			}
		}
	}, homun.WithChecks(200), homun.WithSwarm(), homun.WithMaxFailures(2), homun.WithPropID("tunnel_gateway_fragment_encode_parity"))
}

func TestTunnelRuntimeTransitRateLimiterIdleMessageAndActivity(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		// On an idle router with valid TransitBandwidthBytesPerSecond (e.g. 32 KB/s),
		// a valid multi-fragment participating IBGW message (10..32 KB) must not be
		// permanently starved by burst = max(bps/4, 8*1028).
		bps := t.Draw("bps", gen.IntRange[int64](16*1024, 64*1024))
		msgBytes := t.Draw("msg_bytes", gen.IntRange(9*1024, 32*1024))

		lim := newTransitRateLimiter(bps)
		frames := (msgBytes + maxBlockBytes - 8) / (maxBlockBytes - 7)
		if frames < 1 {
			frames = 1
		}
		cost := int64(frames) * foundation.I2NPTunnelDataMessageLen
		if !lim.allow(1_000_000, cost) {
			t.FailureID("tunnel:transit_rate_limiter_permanent_starvation")
			t.Fatalf("idle transitRateLimiter(bps=%d) permanently rejected valid %d-byte IBGW message (%d frames, cost=%d > burst=%.0f)",
				bps, msgBytes, frames, cost, lim.burst)
		}
		// While carrying token debt from the oversized burst, an immediate follow-up frame must be rejected.
		if float64(cost) > lim.burst && lim.allow(1_000_000, foundation.I2NPTunnelDataMessageLen) {
			t.Fatalf("rate limiter admitted immediate follow-up frame while carrying debt (cost=%d burst=%.0f)", cost, lim.burst)
		}
		// After repaying the debt + 1 frame at bps, the next frame must be admitted again.
		repayMs := uint64((cost*1000)/bps) + 2000
		if !lim.allow(1_000_000+repayMs, foundation.I2NPTunnelDataMessageLen) {
			t.Fatalf("rate limiter failed to admit frame after full debt repayment (%dms)", repayMs)
		}
		_ = context.Background()
	}, homun.WithChecks(60), homun.WithSwarm(), homun.WithPropID("tunnel_transit_rate_limiter_starvation"))
}
