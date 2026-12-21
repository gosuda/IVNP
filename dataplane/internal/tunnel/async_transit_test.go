package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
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

type recordedTransitSend struct {
	peer foundation.Hash
	msg  foundation.I2NPMessage
}

type asyncTestSender struct {
	sent      atomic.Int32
	sentCh    chan struct{}
	recordMu  sync.Mutex
	records   []recordedTransitSend
	recordCh  chan recordedTransitSend
	blockPeer foundation.Hash
	blockCh   chan struct{}
	failPeer  foundation.Hash
	failCh    chan struct{}
}

func (s *asyncTestSender) Send(ctx context.Context, peer foundation.Hash, msg foundation.I2NPMessage) error {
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
	if s.recordCh != nil {
		rec := recordedTransitSend{
			peer: peer,
			msg: foundation.I2NPMessage{
				Header:  msg.Header,
				Payload: append([]byte(nil), msg.Payload...),
			},
		}
		s.recordMu.Lock()
		s.records = append(s.records, rec)
		s.recordMu.Unlock()
		select {
		case s.recordCh <- rec:
		default:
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

func TestRuntimeAsyncTransitParticipatingIBGWAndOBEP(t *testing.T) {
	goodPeer := foundation.Hash{0x11}
	slowPeer := foundation.Hash{0x22}
	sender := &asyncTestSender{
		recordCh:  make(chan recordedTransitSend, 16),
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

	// Register participating IBGWs (goodPeer + slowPeer).
	encGood, err := NewLayerEncryptor(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            501,
		FirstHop:      goodPeer,
		NextTunnelID:  601,
		Transforms:    []LayerCipher{encGood},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	encSlow, err := NewLayerEncryptor(bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            502,
		FirstHop:      slowPeer,
		NextTunnelID:  602,
		Transforms:    []LayerCipher{encSlow},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}

	// Register participating OBEP (identity transform for test framing).
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            503,
		Endpoint:      NewEndpoint(16, 45_000),
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}

	embedded := foundation.I2NPMessage{
		Header: foundation.I2NPHeader{
			Type:       foundation.I2NPData,
			ID:         0x01020304,
			Expiration: 1_900_000,
		},
		Payload: []byte("obep-router-payload"),
	}
	embeddedRaw := make([]byte, embedded.EncodedLen())
	if _, err := embedded.MarshalTo(embeddedRaw); err != nil {
		t.Fatal(err)
	}

	buildOBEPCell := func(blk Block) foundation.I2NPMessage {
		gw := NewGateway(nil)
		buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
		if !ok {
			t.Fatal("packet.Acquire failed")
		}
		defer buf.Release()
		n, err := gw.Fragment(503, blk, []*packet.Buffer{buf})
		if err != nil || n != 1 {
			t.Fatalf("Fragment = %d, %v", n, err)
		}
		cell, ok := buf.Payload()
		if !ok {
			t.Fatal("buf.Payload failed")
		}
		return foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 9, Expiration: 2_000_000},
			Payload: append([]byte(nil), cell...),
		}
	}

	// 1. Stalled downstream peer on participating IBGW & OBEP must NOT block ingress caller.
	start := time.Now()
	if err := rt.HandleGatewayContext(t.Context(), 502, embedded); err != nil {
		t.Fatalf("HandleGatewayContext(slowPeer): %v", err)
	}
	if err := rt.HandleContext(t.Context(), buildOBEPCell(Block{
		Delivery: DeliveryRouter,
		Gateway:  slowPeer,
		Last:     true,
		Data:     embeddedRaw,
	})); err != nil {
		t.Fatalf("HandleContext(slowPeer OBEP DeliveryRouter): %v", err)
	}
	if err := rt.HandleContext(t.Context(), buildOBEPCell(Block{
		Delivery: DeliveryTunnel,
		Gateway:  slowPeer,
		TunnelID: 777,
		Last:     true,
		Data:     embeddedRaw,
	})); err != nil {
		t.Fatalf("HandleContext(slowPeer OBEP DeliveryTunnel): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("participating IBGW/OBEP toward stalled peer blocked ingress for %v", elapsed)
	}

	// 2. Participating IBGW + OBEP DeliveryRouter + OBEP DeliveryTunnel toward goodPeer deliver asynchronously.
	if err := rt.HandleGatewayContext(t.Context(), 501, embedded); err != nil {
		t.Fatalf("HandleGatewayContext(goodPeer): %v", err)
	}
	if err := rt.HandleContext(t.Context(), buildOBEPCell(Block{
		Delivery: DeliveryRouter,
		Gateway:  goodPeer,
		Last:     true,
		Data:     embeddedRaw,
	})); err != nil {
		t.Fatalf("HandleContext(goodPeer OBEP DeliveryRouter): %v", err)
	}
	if err := rt.HandleContext(t.Context(), buildOBEPCell(Block{
		Delivery: DeliveryTunnel,
		Gateway:  goodPeer,
		TunnelID: 888,
		Last:     true,
		Data:     embeddedRaw,
	})); err != nil {
		t.Fatalf("HandleContext(goodPeer OBEP DeliveryTunnel): %v", err)
	}

	var sawTunnelData, sawDeliveryRouter, sawDeliveryTunnel bool
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for range 3 {
		select {
		case rec := <-sender.recordCh:
			if rec.peer != goodPeer {
				t.Fatalf("unexpected peer %x", rec.peer)
			}
			switch rec.msg.Header.Type {
			case foundation.I2NPTunnelData:
				if len(rec.msg.Payload) != foundation.I2NPTunnelDataMessageLen || binary.BigEndian.Uint32(rec.msg.Payload[:4]) != 601 {
					t.Fatalf("unexpected IBGW TunnelData payload len=%d tid=%d", len(rec.msg.Payload), binary.BigEndian.Uint32(rec.msg.Payload[:4]))
				}
				sawTunnelData = true
			case foundation.I2NPData:
				if rec.msg.Header != embedded.Header || !bytes.Equal(rec.msg.Payload, embedded.Payload) {
					t.Fatalf("OBEP DeliveryRouter altered message: got %#v want %#v", rec.msg, embedded)
				}
				sawDeliveryRouter = true
			case foundation.I2NPTunnelGateway:
				if len(rec.msg.Payload) < 6 || binary.BigEndian.Uint32(rec.msg.Payload[:4]) != 888 {
					t.Fatalf("unexpected OBEP DeliveryTunnel gateway header: %x", rec.msg.Payload)
				}
				innerLen := int(binary.BigEndian.Uint16(rec.msg.Payload[4:6]))
				if !bytes.Equal(rec.msg.Payload[6:6+innerLen], embeddedRaw) {
					t.Fatalf("OBEP DeliveryTunnel inner frame mismatch")
				}
				sawDeliveryTunnel = true
			default:
				t.Fatalf("unexpected forwarded I2NP type %d", rec.msg.Header.Type)
			}
		case <-deadline.C:
			t.Fatalf("timed out waiting for async IBGW/OBEP forwards (td=%t dr=%t dt=%t)", sawTunnelData, sawDeliveryRouter, sawDeliveryTunnel)
		}
	}
	if !sawTunnelData || !sawDeliveryRouter || !sawDeliveryTunnel {
		t.Fatalf("missing async transit deliveries: td=%t dr=%t dt=%t", sawTunnelData, sawDeliveryRouter, sawDeliveryTunnel)
	}
	for metrics.Snapshot().Tunnel.ParticipatingForwarded < 3 {
		select {
		case <-deadline.C:
			t.Fatalf("ParticipatingForwarded = %d, want 3", metrics.Snapshot().Tunnel.ParticipatingForwarded)
		default:
			runtime.Gosched()
		}
	}
}

func TestRuntimeAsyncTransitBatchAtomicityOBEPQuotaAndSendBlock(t *testing.T) {
	targetPeer := foundation.Hash{0x44}
	blockCh := make(chan struct{})
	sender := &asyncTestSender{
		recordCh:  make(chan recordedTransitSend, 128),
		blockPeer: targetPeer,
		blockCh:   blockCh,
	}
	metrics := observability.NewRegistry()
	rt := NewRuntime(RuntimeConfig{
		Sender:              sender,
		Metrics:             metrics,
		AsyncTransitWorkers: 1,
		Now:                 func() uint64 { return 1_000_000 },
	})
	closedBlock := false
	unblock := func() {
		if !closedBlock {
			closedBlock = true
			close(blockCh)
		}
	}
	defer func() {
		unblock()
		_ = rt.Close()
	}()

	enc, err := NewLayerEncryptor(bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            701,
		FirstHop:      targetPeer,
		NextTunnelID:  801,
		Transforms:    []LayerCipher{enc},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	encMid, err := NewLayerEncryptor(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            702,
		Transforms:    []LayerCipher{encMid},
		Forward:       &Forward{Peer: targetPeer, TunnelID: 802},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            703,
		Endpoint:      NewEndpoint(16, 45_000),
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Direct SendBlock on a participating outbound circuit must NOT leak errTransitDeferred.
	smallMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 1, Expiration: 2_000_000},
		Payload: []byte("hello"),
	}
	smallRaw := make([]byte, smallMsg.EncodedLen())
	if _, err := smallMsg.MarshalTo(smallRaw); err != nil {
		t.Fatal(err)
	}
	if err := rt.SendBlock(t.Context(), 701, Block{Delivery: DeliveryLocal, Last: true, Data: smallRaw}); err != nil {
		t.Fatalf("SendBlock(participating async) = %v, want nil", err)
	}

	// Wait until worker has pulled that first job and is blocked in sender.Send.
	shard := rt.transitShards[0]
	waitTimer := time.NewTimer(time.Second)
	defer waitTimer.Stop()
	for {
		shard.mu.Lock()
		queued := shard.peerQueued[targetPeer]
		shard.mu.Unlock()
		if queued == 0 {
			break
		}
		select {
		case <-waitTimer.C:
			t.Fatal("worker did not dequeue initial blocking job")
		default:
			runtime.Gosched()
		}
	}

	// 2. OBEP saturation must hit asyncTransitOBEPMaxPeerQueued without starving build-authenticated transit.
	buildOBEP := func(id uint32) foundation.I2NPMessage {
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: id, Expiration: 2_000_000},
			Payload: []byte("obep-probe"),
		}
		raw := make([]byte, msg.EncodedLen())
		if _, err := msg.MarshalTo(raw); err != nil {
			t.Fatal(err)
		}
		gw := NewGateway(nil)
		buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
		if !ok {
			t.Fatal("packet.Acquire failed")
		}
		defer buf.Release()
		if _, err := gw.Fragment(703, Block{Delivery: DeliveryRouter, Gateway: targetPeer, Last: true, Data: raw}, []*packet.Buffer{buf}); err != nil {
			t.Fatal(err)
		}
		cell, _ := buf.Payload()
		return foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: id, Expiration: 2_000_000},
			Payload: append([]byte(nil), cell...),
		}
	}
	for i := range asyncTransitOBEPMaxPeerQueued + 5 {
		if err := rt.HandleContext(t.Context(), buildOBEP(uint32(100+i))); err != nil {
			t.Fatalf("HandleContext(OBEP %d): %v", i, err)
		}
	}
	shard.mu.Lock()
	obepQueued := shard.obepPeerQueued[targetPeer]
	peerQueued := shard.peerQueued[targetPeer]
	shard.mu.Unlock()
	if obepQueued != asyncTransitOBEPMaxPeerQueued {
		t.Fatalf("obepPeerQueued = %d, want %d", obepQueued, asyncTransitOBEPMaxPeerQueued)
	}
	if peerQueued != asyncTransitOBEPMaxPeerQueued {
		t.Fatalf("peerQueued = %d, want %d", peerQueued, asyncTransitOBEPMaxPeerQueued)
	}

	// Intermediate hop targeting the SAME peer must still succeed despite OBEP hitting its sub-cap.
	midCell := make([]byte, foundation.I2NPTunnelDataMessageLen)
	binary.BigEndian.PutUint32(midCell[:4], 702)
	if err := rt.HandleContext(t.Context(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 999, Expiration: 2_000_000},
		Payload: midCell,
	}); err != nil {
		t.Fatalf("intermediate hop blocked by OBEP sub-cap: %v", err)
	}
	shard.mu.Lock()
	afterMidQueued := shard.peerQueued[targetPeer]
	shard.mu.Unlock()
	if afterMidQueued != asyncTransitOBEPMaxPeerQueued+1 {
		t.Fatalf("peerQueued after intermediate hop = %d, want %d", afterMidQueued, asyncTransitOBEPMaxPeerQueued+1)
	}

	// 3. Atomic batch rejection: a 50-fragment IBGW message cannot fit in remaining 39 slots ->
	//    MUST enqueue 0 orphan fragments (peerQueued stays unchanged).
	largeMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 500, Expiration: 2_000_000},
		Payload: bytes.Repeat([]byte{0x5a}, 50_000),
	}
	if err := rt.HandleGatewayContext(t.Context(), 701, largeMsg); err != nil {
		t.Fatalf("HandleGatewayContext(atomic reject): %v", err)
	}
	shard.mu.Lock()
	afterRejectQueued := shard.peerQueued[targetPeer]
	shard.mu.Unlock()
	if afterRejectQueued != afterMidQueued {
		t.Fatalf("partial-batch orphan fragments committed: peerQueued=%d, want unchanged %d", afterRejectQueued, afterMidQueued)
	}

	// 4. Unblock and drain, then verify a max-size 63-fragment participating IBGW message succeeds atomically.
	unblock()
	drainTimer := time.NewTimer(2 * time.Second)
	defer drainTimer.Stop()
	for {
		shard.mu.Lock()
		q := shard.peerQueued[targetPeer]
		shard.mu.Unlock()
		if q == 0 && len(shard.jobs) == 0 {
			break
		}
		select {
		case <-drainTimer.C:
			t.Fatal("timed out draining async transit shard")
		default:
			runtime.Gosched()
		}
	}
	// Reset stall cooldown if initial blocked send timed out before unblock.
	shard.mu.Lock()
	delete(shard.stallState, targetPeer)
	shard.mu.Unlock()

	beforeSent := sender.sent.Load()
	maxMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 600, Expiration: 2_000_000},
		Payload: bytes.Repeat([]byte{0x7c}, foundation.I2NPI2PDMaxPayload-32),
	}
	if err := rt.HandleGatewayContext(t.Context(), 701, maxMsg); err != nil {
		t.Fatalf("HandleGatewayContext(max-size 63-fragment): %v", err)
	}
	wantFragments := int32(max(1, (maxMsg.EncodedLen()+maxBlockBytes-1)/maxBlockBytes))
	if wantFragments < 60 {
		t.Fatalf("expected >= 60 fragments for max-size message, got %d", wantFragments)
	}
	maxTimer := time.NewTimer(2 * time.Second)
	defer maxTimer.Stop()
	for sender.sent.Load()-beforeSent < wantFragments {
		select {
		case <-maxTimer.C:
			t.Fatalf("max-size participating IBGW delivered %d/%d fragments", sender.sent.Load()-beforeSent, wantFragments)
		default:
			runtime.Gosched()
		}
	}
}

func TestRuntimeAsyncTransitStallHistoryBoundedAndExpires(t *testing.T) {
	rt := NewRuntime(RuntimeConfig{
		AsyncTransitWorkers: 1,
		Now:                 func() uint64 { return 1_000_000 },
	})
	defer func() {
		_ = rt.Close()
	}()
	shard := rt.transitShards[0]
	base := time.Unix(1_700_000_000, 0)

	// Marking more distinct peers than asyncTransitMaxStalledPeers must stay strictly bounded.
	for i := range asyncTransitMaxStalledPeers + 64 {
		var peer foundation.Hash
		binary.BigEndian.PutUint32(peer[:4], uint32(i+1))
		rt.markTransitPeerStalled(shard, peer, base.Add(time.Duration(i)*time.Millisecond))
	}
	shard.mu.Lock()
	countAfterBurst := len(shard.stallState)
	shard.mu.Unlock()
	if countAfterBurst > asyncTransitMaxStalledPeers {
		t.Fatalf("stallState len = %d, want <= %d", countAfterBurst, asyncTransitMaxStalledPeers)
	}

	// Repeated stalls on one peer escalate cooldown exponentially while within history TTL,
	// and expire cleanly after until + asyncTransitStallHistoryTTL.
	var repeatPeer foundation.Hash
	repeatPeer[0] = 0xfe
	rt.markTransitPeerStalled(shard, repeatPeer, base)
	shard.mu.Lock()
	st1 := shard.stallState[repeatPeer]
	shard.mu.Unlock()
	if st1.count != 1 || st1.until.Sub(base) != asyncTransitStallCooldown {
		t.Fatalf("first stall = %+v, want count=1 cooldown=%v", st1, asyncTransitStallCooldown)
	}

	retryAt := st1.until.Add(time.Millisecond)
	shard.mu.Lock()
	reason := transitShardRejectReasonLocked(shard, repeatPeer, 1, foundation.I2NPTunnelDataMessageLen, false, retryAt)
	_, stillPresent := shard.stallState[repeatPeer]
	shard.mu.Unlock()
	if reason != "" || !stillPresent {
		t.Fatalf("retry after cooldown = (%q, present=%t), want (\"\", true) to preserve backoff history", reason, stillPresent)
	}

	rt.markTransitPeerStalled(shard, repeatPeer, retryAt)
	shard.mu.Lock()
	st2 := shard.stallState[repeatPeer]
	shard.mu.Unlock()
	if st2.count != 2 || st2.until.Sub(retryAt) != 2*asyncTransitStallCooldown {
		t.Fatalf("second stall = %+v, want count=2 cooldown=%v", st2, 2*asyncTransitStallCooldown)
	}

	expiredAt := st2.expiresAt.Add(time.Millisecond)
	shard.mu.Lock()
	reasonExpired := transitShardRejectReasonLocked(shard, repeatPeer, 1, foundation.I2NPTunnelDataMessageLen, false, expiredAt)
	_, presentAfterTTL := shard.stallState[repeatPeer]
	shard.mu.Unlock()
	if reasonExpired != "" || presentAfterTTL {
		t.Fatalf("after TTL = (%q, present=%t), want (\"\", false)", reasonExpired, presentAfterTTL)
	}
}
