package tunnel

import (
	"context"
	"errors"
	"math"
	"runtime"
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

var errSyntheticTransitSendFailure = errors.New("synthetic transit send failure")

type asyncTestSender struct {
	sent      atomic.Int32
	sentCh    chan struct{}
	blockPeer foundation.Hash
	blockCh   chan struct{}
	failPeer  foundation.Hash
	failCh    chan struct{}
}

func (s *asyncTestSender) Send(ctx context.Context, peer foundation.Hash, _ foundation.I2NPMessage) error {
	if peer == s.failPeer {
		if s.failCh != nil {
			select {
			case s.failCh <- struct{}{}:
			default:
			}
		}
		return errSyntheticTransitSendFailure
	}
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

	// Close must cancel slowPeer's in-flight send and return promptly, recording dropped cells.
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
	// Post-close enqueue must also record a drop.
	beforeClosed := metrics.Snapshot().Tunnel.ParticipatingDropped
	if err := rt.HandleContext(t.Context(), makeCell(101)); err != nil {
		t.Fatalf("post-close HandleContext = %v, want nil", err)
	}
	if got := metrics.Snapshot().Tunnel.ParticipatingDropped; got != beforeClosed+1 {
		t.Fatalf("post-close ParticipatingDropped = %d, want %d", got, beforeClosed+1)
	}
}

func TestRuntimeTransitDropMetricsRateLimitAndSendFailure(t *testing.T) {
	failPeer := foundation.Hash{9}
	sender := &asyncTestSender{
		failPeer: failPeer,
		failCh:   make(chan struct{}, 8),
	}
	metrics := observability.NewRegistry()
	rt := NewRuntime(RuntimeConfig{
		Sender:                         sender,
		Metrics:                        metrics,
		TransitBandwidthBytesPerSecond: foundation.I2NPTunnelDataMessageLen,
		AsyncTransitWorkers:            1,
		Now:                            func() uint64 { return 1_000_000 },
	})
	defer func() {
		_ = rt.Close()
	}()
	enc, err := NewLayerEncryptor(make([]byte, 32), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            301,
		Transforms:    []LayerCipher{enc},
		Forward:       &Forward{Peer: failPeer, TunnelID: 401},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, foundation.I2NPTunnelDataMessageLen)
	payload[2], payload[3] = 0x01, 0x2d // 301
	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 1, Expiration: 2_000_000},
		Payload: payload,
	}
	// Minimum burst is 8 cells; sending 10 cells at one timestamp triggers 2 rate_limit drops
	// and enqueues 8 cells whose worker sends fail with send_failed.
	for range 10 {
		if err := rt.HandleContext(t.Context(), msg); err != nil {
			t.Fatalf("HandleContext = %v", err)
		}
	}
	// Wait for all 8 async send_failed attempts AND their drop counter increments
	// BEFORE calling Close() so shutdown cannot account them as "closed".
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for range 8 {
		select {
		case <-sender.failCh:
		case <-deadline.C:
			t.Fatalf("timed out waiting for async send_failed attempts")
		}
	}
	for metrics.Snapshot().Tunnel.ParticipatingDropped < 10 {
		select {
		case <-deadline.C:
			t.Fatalf("ParticipatingDropped = %d before Close, want 10 (2 rate_limit + 8 send_failed)",
				metrics.Snapshot().Tunnel.ParticipatingDropped)
		default:
			runtime.Gosched()
		}
	}
	if got := metrics.Snapshot().Tunnel.ParticipatingDropped; got != 10 {
		t.Fatalf("ParticipatingDropped = %d before Close, want 10 (2 rate_limit + 8 send_failed)", got)
	}
	if err := rt.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
}

func TestTransitShardIndexDecorrelatesLowBitsAcrossSalts(t *testing.T) {
	base := foundation.Hash{0x05, 0x10, 0x20, 0x30, 0x01}
	// Edge guards: workers <= 1 and salt == 0 must never panic or return out-of-range.
	for _, workers := range []int{-1, 0, 1} {
		if got := transitShardIndex(base, 0, workers); got != 0 {
			t.Fatalf("workers=%d salt=0 returned %d, want 0", workers, got)
		}
	}

	// Perturb bytes across every 64-bit word, including the top 3 bits of peer[31].
	variants := []foundation.Hash{
		func() foundation.Hash { h := base; h[4] ^= 0x03; return h }(),
		func() foundation.Hash { h := base; h[15] ^= 0x80; return h }(),
		func() foundation.Hash { h := base; h[23] ^= 0x80; return h }(),
		func() foundation.Hash { h := base; h[31] ^= 0x80; return h }(),
		func() foundation.Hash { h := base; h[31] ^= 0x40; return h }(),
		func() foundation.Hash { h := base; h[31] ^= 0x20; return h }(),
		func() foundation.Hash { h := base; h[7] ^= 0x80; h[12] ^= 0x02; h[15] ^= 0x80; return h }(),
	}

	for _, workers := range []int{2, 3, 4, 8, 16} {
		if got1, got2 := transitShardIndex(base, 0, workers), transitShardIndex(base, 0, workers); got1 != got2 || got1 < 0 || got1 >= workers {
			t.Fatalf("workers=%d salt=0 non-deterministic or out-of-range: %d vs %d", workers, got1, got2)
		}
		for vi, peerB := range variants {
			splitSeen := false
			sameSeen := false
			for s := range uint64(64) {
				salt := s * 0x9e3779b97f4a7c15
				iA := transitShardIndex(base, salt, workers)
				iB := transitShardIndex(peerB, salt, workers)
				if iA < 0 || iA >= workers || iB < 0 || iB >= workers {
					t.Fatalf("workers=%d variant=%d out-of-range shard: %d, %d", workers, vi, iA, iB)
				}
				if iA != iB {
					splitSeen = true
				} else {
					sameSeen = true
				}
			}
			if !splitSeen {
				t.Fatalf("workers=%d variant=%d collided across all 64 salts", workers, vi)
			}
			if workers <= 4 && !sameSeen {
				t.Fatalf("workers=%d variant=%d never shared a shard across 64 salts (deterministic flip)", workers, vi)
			}
		}
	}
}
