package tunnel

import (
	"context"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

func TestTransitRateLimiterLockFreeEdgeCases(t *testing.T) {
	lim := newTransitRateLimiter(10 * foundation.I2NPTunnelDataMessageLen)
	// Cost <= 0 always admitted.
	if !lim.allow(0, 0) || !lim.allow(0, -5) {
		t.Fatal("non-positive cost rejected")
	}
	// Timestamp 0 and backward clock jumps must never underflow or panic.
	limZero := newTransitRateLimiter(10 * foundation.I2NPTunnelDataMessageLen)
	if !limZero.allow(0, foundation.I2NPTunnelDataMessageLen) {
		t.Fatal("timestamp 0 rejected")
	}
	limHigh := newTransitRateLimiter(10 * foundation.I2NPTunnelDataMessageLen)
	if !limHigh.allow(math.MaxUint64-10, foundation.I2NPTunnelDataMessageLen) {
		t.Fatal("high uint64 timestamp rejected")
	}
	// Backward jump below baseMillis must not underflow.
	if !limHigh.allow(100, foundation.I2NPTunnelDataMessageLen) {
		t.Fatal("backward clock jump broke burst admission")
	}
	// Huge cost exceeding bits.Div64 / signed overflow guard must cleanly return false without panic.
	limSmall := newTransitRateLimiter(1)
	if limSmall.allow(1_000, math.MaxInt64) {
		t.Fatal("overflowing cost unexpectedly admitted")
	}
}

type asyncTestSender struct {
	sent      atomic.Int32
	sentCh    chan struct{}
	blockPeer foundation.Hash
	blockCh   chan struct{}
}

func (s *asyncTestSender) Send(ctx context.Context, peer foundation.Hash, _ foundation.I2NPMessage) error {
	if peer == s.blockPeer {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.blockCh:
		}
	}
	s.sent.Add(1)
	if s.sentCh != nil {
		select {
		case s.sentCh <- struct{}{}:
		default:
		}
	}
	return nil
}

func TestRuntimeAsyncTransitWorkersForwardStallAndClose(t *testing.T) {
	goodPeer := foundation.Hash{1}
	slowPeer := foundation.Hash{2}
	sender := &asyncTestSender{
		sentCh:    make(chan struct{}, 16),
		blockPeer: slowPeer,
		blockCh:   make(chan struct{}),
	}
	metrics := observability.NewRegistry()
	rt := NewRuntime(RuntimeConfig{
		Sender:              sender,
		Metrics:             metrics,
		AsyncTransitWorkers: 2,
		Now:                 func() uint64 { return 1_000_000 },
	})
	defer func() {
		close(sender.blockCh)
		_ = rt.Close()
	}()

	enc, err := NewLayerEncryptor(make([]byte, 32), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            101,
		Transforms:    []LayerCipher{enc},
		Forward:       &Forward{Peer: goodPeer, TunnelID: 201},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	enc2, err := NewLayerEncryptor(make([]byte, 32), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            102,
		Transforms:    []LayerCipher{enc2},
		Forward:       &Forward{Peer: slowPeer, TunnelID: 202},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}

	makeCell := func(tid uint32) foundation.I2NPMessage {
		payload := make([]byte, foundation.I2NPTunnelDataMessageLen)
		payload[0] = byte(tid >> 24)
		payload[1] = byte(tid >> 16)
		payload[2] = byte(tid >> 8)
		payload[3] = byte(tid)
		return foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 1, Expiration: 2_000_000},
			Payload: payload,
		}
	}

	for range 8 {
		if err := rt.HandleContext(t.Context(), makeCell(101)); err != nil {
			t.Fatalf("HandleContext(goodPeer): %v", err)
		}
	}
	// Exceed per-peer async queue cap for slowPeer so drops are recorded cleanly.
	for range asyncTransitMaxPeerQueued + 4 {
		if err := rt.HandleContext(t.Context(), makeCell(102)); err != nil {
			t.Fatalf("HandleContext(slowPeer): %v", err)
		}
	}
	if dropped := metrics.Snapshot().Tunnel.ParticipatingDropped; dropped < 3 {
		t.Fatalf("ParticipatingDropped = %d, want >= 3 after exceeding per-peer queue cap", dropped)
	}

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for range 8 {
		select {
		case <-sender.sentCh:
		case <-timer.C:
			t.Fatalf("timed out waiting for async forwards: got %d, want 8", sender.sent.Load())
		}
	}
	if got := sender.sent.Load(); got != 8 {
		t.Fatalf("async forwarded count = %d, want 8", got)
	}

	// Close must cancel slowPeer's in-flight send and return promptly.
	done := make(chan struct{})
	go func() {
		_ = rt.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Runtime.Close hung waiting on stalled async transit peer")
	}
}
