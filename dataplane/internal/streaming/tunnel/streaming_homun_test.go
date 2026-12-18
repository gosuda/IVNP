package streamingtunnel

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	"gosuda.org/ivnp/foundation"
)

func TestStreamingTunnelUint32SeqZeroWraparoundDelivery(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		payload1 := t.Draw("payload_ffff", gen.Bytes(1, 32))
		payload2 := t.Draw("payload_zero", gen.Bytes(1, 32))
		payload3 := t.Draw("payload_one", gen.Bytes(1, 32))

		var netState dataplanestreaming.State
		netState.Status = dataplanestreaming.Open
		netState.SendStreamID = 11
		netState.ReceiveStreamID = 22
		for _, tc := range []struct {
			seq     uint32
			payload []byte
		}{
			{0xFFFFFFFF, payload1},
			{0x00000000, payload2},
			{0x00000001, payload3},
		} {
			action := netState.OnPacket(dataplanestreaming.Packet{
				SendStreamID:    22,
				ReceiveStreamID: 11,
				Sequence:        tc.seq,
				Payload:         tc.payload,
			})
			if !action.SendACK {
				t.Fatalf("streaming.State.OnPacket(seq=%#x len=%d) SendACK=false, want true", tc.seq, len(tc.payload))
			}
		}

		// Exercise full tunnelConn.handle() delivery across 0xFFFFFFFF -> 0 -> 1.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		network := &TunnelNetwork{
			ctx:          ctx,
			done:         make(chan struct{}),
			outbound:     make(chan sendRequest, 32),
			retryUpdates: make(chan *tunnelConn, 16),
			retransmit:   time.Second,
			maxRetries:   4,
			readCapacity: 32,
		}
		conn := network.newConn(11, 22, foundation.Hash{1}, foundation.Identity{}, 10, 20, true)
		conn.mu.Lock()
		conn.expect = 0xFFFFFFFF
		conn.mu.Unlock()
		defer func() {
			conn.closeApplication()
			conn.drainReads()
			conn.abort(false)
			for len(network.outbound) > 0 {
				req := <-network.outbound
				req.lease.release()
			}
		}()

		for _, tc := range []struct {
			seq     uint32
			payload []byte
		}{
			{0xFFFFFFFF, payload1},
			{0x00000000, payload2},
			{0x00000001, payload3},
		} {
			if err := conn.handle(ctx, Delivery{From: foundation.Hash{1}}, dataplanestreaming.Packet{
				SendStreamID:    11,
				ReceiveStreamID: 22,
				Sequence:        tc.seq,
				Payload:         tc.payload,
			}); err != nil {
				t.Fatalf("conn.handle(seq=%#x): %v", tc.seq, err)
			}
		}

		want := make([]byte, 0, len(payload1)+len(payload2)+len(payload3))
		want = append(want, payload1...)
		want = append(want, payload2...)
		want = append(want, payload3...)

		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		got := make([]byte, len(want))
		readTotal := 0
		for readTotal < len(want) {
			n, err := conn.Read(got[readTotal:])
			if err != nil {
				t.Fatalf("Read after wraparound (readTotal=%d/%d): %v", readTotal, len(want), err)
			}
			readTotal += n
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("wraparound payload mismatch: got %x, want %x", got, want)
		}
	}, homun.WithChecks(80), homun.WithPropID("streaming_tunnel_uint32_seq_zero_wraparound"))
}

func TestStreamingTunnelFastRetransmitBackpressureDoesNotAbort(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		payload := t.Draw("payload", gen.Bytes(1, 64))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		network := &TunnelNetwork{
			ctx:          ctx,
			done:         make(chan struct{}),
			outbound:     make(chan sendRequest, 1),
			retryUpdates: make(chan *tunnelConn, 16),
			retransmit:   time.Second,
			maxRetries:   4,
			readCapacity: 16,
		}
		// Fill outbound channel to capacity=1 to trigger ErrTunnelBackpressure on fast retransmit.
		network.outbound <- sendRequest{}

		conn := network.newConn(11, 22, foundation.Hash{2}, foundation.Identity{}, 10, 20, true)
		wire, lease := leaseWire(payload)
		conn.mu.Lock()
		conn.nextSequence = 2
		conn.putPendingLocked(1, uint16(len(wire)), lease, network.now(), false)
		conn.mu.Unlock()

		defer func() {
			conn.closeApplication()
			conn.drainReads()
			conn.abort(false)
			for len(network.outbound) > 0 {
				req := <-network.outbound
				req.lease.release()
			}
		}()

		// Send 3 NACKs for seq 1; the 3rd NACK triggers fast-retransmit under outbound backpressure.
		var nackBuf [4]byte
		nackBuf[3] = 1
		for attempt := range 3 {
			err := conn.handle(ctx, Delivery{From: foundation.Hash{2}}, dataplanestreaming.Packet{
				SendStreamID:    11,
				ReceiveStreamID: 22,
				AckThrough:      1,
				NACKs:           nackBuf[:],
			})
			if err != nil {
				t.Fatalf("handle() on NACK #%d under outbound backpressure returned err=%v, want nil", attempt+1, err)
			}
		}
		conn.mu.Lock()
		closed := conn.isDoneLocked()
		pending := conn.pendingCount
		conn.mu.Unlock()
		if closed {
			t.Fatalf("healthy connection aborted due to transient fast-retransmit backpressure")
		}
		if pending != 1 {
			t.Fatalf("pendingCount = %d after backpressured fast-retransmit, want 1", pending)
		}
	}, homun.WithChecks(40), homun.WithPropID("streaming_tunnel_fast_retransmit_backpressure"))
}
