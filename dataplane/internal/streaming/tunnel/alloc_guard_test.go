//go:build !race

package streamingtunnel

import (
	"bytes"
	"io"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

func TestStreamingHotPathZeroAllocGuard(t *testing.T) {
	t.Run("EstablishedWrite", func(t *testing.T) {
		connection, peer := newAcknowledgedWrite(t)
		for range 64 {
			if _, err := connection.Write(peer.payload); err != nil {
				t.Fatal(err)
			}
		}
		allocs := testing.AllocsPerRun(100, func() {
			if _, err := connection.Write(peer.payload); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("established Write allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("EstablishedWriteWithDeadline", func(t *testing.T) {
		connection, peer := newAcknowledgedWrite(t)
		deadline := time.Now().Add(time.Hour)
		if err := connection.SetWriteDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		for range 64 {
			if _, err := connection.Write(peer.payload); err != nil {
				t.Fatal(err)
			}
		}
		allocs := testing.AllocsPerRun(100, func() {
			if err := connection.SetWriteDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if _, err := connection.Write(peer.payload); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("established Write with deadline allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("OutOfOrderReassemblyAndNACK", func(t *testing.T) {
		network := &TunnelNetwork{retransmit: time.Second, maxRetries: 4, readCapacity: 64}
		conn := network.newConn(1, 2, foundation.Hash{9}, foundation.Identity{}, 100, 200, false)
		defer conn.abort(false)

		payload := bytes.Repeat([]byte{0x5A}, 1024)
		readBuf := make([]byte, 1024)
		var nackBuf [255 * 4]byte

		runCycle := func(base uint32) {
			conn.mu.Lock()
			for offset := uint32(1); offset <= 3; offset++ {
				conn.handleSequenceLocked(Packet{Sequence: base + offset, Payload: payload})
				through, nacks := conn.acknowledgmentsLocked(nackBuf[:])
				if through != base+offset || len(nacks) != 4 {
					conn.mu.Unlock()
					t.Fatalf("unexpected ack=%d nacks=%d", through, len(nacks))
				}
			}
			conn.handleSequenceLocked(Packet{Sequence: base, Payload: payload})
			conn.mu.Unlock()
			for range 4 {
				if _, err := io.ReadFull(conn, readBuf); err != nil {
					t.Fatal(err)
				}
			}
		}

		seq := uint32(1)
		for range 16 {
			runCycle(seq)
			seq += 4
		}

		allocs := testing.AllocsPerRun(100, func() {
			runCycle(seq)
			seq += 4
		})
		if allocs != 0 {
			t.Fatalf("OOO reassembly + NACK allocs/run = %.2f, want 0", allocs)
		}
	})
}
