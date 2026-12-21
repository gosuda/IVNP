package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

type capturedTunnelMessage struct {
	peer    foundation.Hash
	message foundation.I2NPMessage
}

type captureTunnelSender struct {
	mu sync.Mutex
	// +checklocks:mu
	messages []capturedTunnelMessage
}

func (s *captureTunnelSender) Send(_ context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	copy := message
	copy.Payload = append([]byte(nil), message.Payload...)
	s.mu.Lock()
	s.messages = append(s.messages, capturedTunnelMessage{peer: peer, message: copy})
	s.mu.Unlock()
	return nil
}

func (s *captureTunnelSender) take() []capturedTunnelMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	messages := s.messages
	s.messages = nil
	return messages
}

type discardTunnelSender struct{}

func (discardTunnelSender) Send(context.Context, foundation.Hash, foundation.I2NPMessage) error {
	return nil
}

func deliveryStatusFrame(t testing.TB, id uint32) []byte {
	t.Helper()
	payload := make([]byte, 12)
	binary.BigEndian.PutUint32(payload[:4], id)
	binary.BigEndian.PutUint64(payload[4:], 1234)
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: id, Expiration: 1_000_000}, Payload: payload}
	frame := make([]byte, message.EncodedLen())
	if _, err := message.MarshalTo(frame); err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestRuntimeTunnelRoundTrip(t *testing.T) {
	var layer, iv [32]byte
	for index := range layer {
		layer[index] = byte(index + 1)
		iv[index] = byte(255 - index)
	}
	encrypt, err := NewLayerEncryptor(layer[:], iv[:])
	if err != nil {
		t.Fatal(err)
	}
	decrypt, err := NewLayerDecryptor(layer[:], iv[:])
	if err != nil {
		t.Fatal(err)
	}

	var firstHop foundation.Hash
	firstHop[0] = 1
	outboundSender := new(captureTunnelSender)
	outbound := NewRuntime(RuntimeConfig{Sender: outboundSender, Now: func() uint64 { return 100 }})
	if _, err := outbound.RegisterOutbound(OutboundCircuit{
		ID: 1, FirstHop: firstHop, NextTunnelID: 77, Transforms: []LayerCipher{encrypt},
	}); err != nil {
		t.Fatal(err)
	}
	frame := deliveryStatusFrame(t, 9)
	if err := outbound.SendBlock(context.Background(), 1, Block{Delivery: DeliveryLocal, Last: true, Data: frame}); err != nil {
		t.Fatal(err)
	}
	sent := outboundSender.take()
	if len(sent) != 1 || sent[0].peer != firstHop || sent[0].message.Header.Type != foundation.I2NPTunnelData {
		t.Fatalf("outbound message = %#v", sent)
	}

	var received foundation.I2NPMessage
	inbound := NewRuntime(RuntimeConfig{Now: func() uint64 { return 100 }})
	if _, err := inbound.RegisterInbound(InboundCircuit{
		ID: 77, Transforms: []LayerCipher{decrypt}, Endpoint: NewEndpoint(8, 4096),
		Local: func(message foundation.I2NPMessage) error {
			received = message
			received.Payload = bytes.Clone(message.Payload)
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := inbound.Handle(sent[0].message); err != nil {
		t.Fatal(err)
	}
	if received.Header.Type != foundation.I2NPDeliveryStatus || !bytes.Equal(received.Payload, frame[foundation.I2NPStandardHeaderLen:]) {
		t.Fatalf("local delivery = %#v", received)
	}
}

func TestRuntimeTransitForwarding(t *testing.T) {
	var layer, iv [32]byte
	layer[0], iv[0] = 1, 2
	encrypt, err := NewLayerEncryptor(layer[:], iv[:])
	if err != nil {
		t.Fatal(err)
	}
	decrypt, err := NewLayerDecryptor(layer[:], iv[:])
	if err != nil {
		t.Fatal(err)
	}
	frame := deliveryStatusFrame(t, 5)
	plain := NewGateway(bytes.NewReader(bytes.Repeat([]byte{7}, foundation.I2NPTunnelDataMessageLen)))
	buffer := make([]byte, foundation.I2NPTunnelDataMessageLen)
	// Use a pooled buffer through an outbound circuit to make a valid payload.
	producerSender := new(captureTunnelSender)
	producer := NewRuntime(RuntimeConfig{Sender: producerSender, Gateway: plain, Now: func() uint64 { return 100 }})
	if _, err := producer.RegisterOutbound(OutboundCircuit{ID: 1, NextTunnelID: 44}); err != nil {
		t.Fatal(err)
	}
	if err := producer.SendBlock(context.Background(), 1, Block{Delivery: DeliveryLocal, Last: true, Data: frame}); err != nil {
		t.Fatal(err)
	}
	produced := producerSender.take()
	if len(produced) != 1 || len(buffer) != foundation.I2NPTunnelDataMessageLen {
		t.Fatal("producer failed")
	}

	var nextPeer foundation.Hash
	nextPeer[0] = 99
	transitSender := new(captureTunnelSender)
	transit := NewRuntime(RuntimeConfig{Sender: transitSender, Now: func() uint64 { return 100 }})
	if _, err := transit.RegisterInbound(InboundCircuit{ID: 44, Transforms: []LayerCipher{encrypt}, Forward: &Forward{Peer: nextPeer, TunnelID: 45}}); err != nil {
		t.Fatal(err)
	}
	if err := transit.Handle(produced[0].message); err != nil {
		t.Fatal(err)
	}
	forwarded := transitSender.take()
	if len(forwarded) != 1 || forwarded[0].peer != nextPeer {
		t.Fatalf("forwarded = %#v", forwarded)
	}
	data, err := foundation.I2NPParseTunnelData(forwarded[0].message.Payload)
	if err != nil || data.TunnelID != 45 {
		t.Fatalf("forwarded tunnel data = %#v, %v", data, err)
	}
	if err := decrypt.Transform(data.Data, data.Data); err != nil {
		t.Fatal(err)
	}
	decoded := make([]byte, foundation.I2NPTunnelDataMessageLen)
	binary.BigEndian.PutUint32(decoded[:4], data.TunnelID)
	copy(decoded[4:], data.Data)
	blocks := make([]Block, 1)
	count, err := NewEndpoint(1, 4096).Parse(decoded, blocks, 0)
	if err != nil || count != 1 || !bytes.Equal(blocks[0].Data, frame) {
		t.Fatalf("transit result = %d, %#v, %v", count, blocks[0], err)
	}
}

func TestRuntimeRejectsInvalidCircuitDirections(t *testing.T) {
	runtime := NewRuntime(RuntimeConfig{})
	if _, err := runtime.RegisterInbound(InboundCircuit{ID: 1}); err != ErrCircuitDirection {
		t.Fatalf("missing endpoint/forward error = %v", err)
	}
	if _, err := runtime.RegisterInbound(InboundCircuit{ID: 1, Endpoint: NewEndpoint(1, 1), Forward: &Forward{TunnelID: 2}}); err != ErrCircuitDirection {
		t.Fatalf("dual endpoint/forward error = %v", err)
	}
	if _, err := runtime.RegisterOutbound(OutboundCircuit{ID: 1}); err != ErrCircuitID {
		t.Fatalf("missing next tunnel ID error = %v", err)
	}
}

func TestRuntimeExpiresCircuitLifecycle(t *testing.T) {
	now := uint64(100)
	runtime := NewRuntime(RuntimeConfig{Now: func() uint64 { return now }})
	if _, err := runtime.RegisterOutbound(OutboundCircuit{ID: 1, NextTunnelID: 2, ExpiresAt: 101}); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterInbound(InboundCircuit{ID: 3, Endpoint: NewEndpoint(1, 1), ExpiresAt: 101}); err != nil {
		t.Fatal(err)
	}
	now = 101
	block := Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, 1)}
	if err := runtime.SendBlock(context.Background(), 1, block); err != ErrCircuitExpired {
		t.Fatalf("expired send = %v", err)
	}
	if removed := runtime.Expire(now); removed != 2 {
		t.Fatalf("Expire() = %d, want 2", removed)
	}
	if err := runtime.SendBlock(context.Background(), 1, block); err != ErrCircuitNotFound {
		t.Fatalf("removed send = %v", err)
	}
	if _, err := runtime.RegisterOutbound(OutboundCircuit{ID: 5, NextTunnelID: 6, ExpiresAt: now}); err != ErrCircuitExpired {
		t.Fatalf("register expired circuit = %v", err)
	}
}

// +checklocksignore
func TestRuntimeExpiresIncompleteEndpointReassemblies(t *testing.T) {
	const started = uint64(1_000)
	lifetime := uint64(fragmentReassemblyLifetime / time.Millisecond)
	now := started
	endpoint := NewEndpoint(2, 64)
	meta := deliveryMeta{messageID: 7, delivery: DeliveryLocal}
	if _, _, _, _, err := endpoint.reasm.addBlockLocked(Fragment{MessageID: 7, Data: []byte("partial")}, &meta, true, false, now); err != nil {
		t.Fatal(err)
	}
	runtime := NewRuntime(RuntimeConfig{Now: func() uint64 { return now }})
	if _, err := runtime.RegisterInbound(InboundCircuit{ID: 3, Endpoint: endpoint, ExpiresAt: started + 2*lifetime}); err != nil {
		t.Fatal(err)
	}

	now = started + lifetime - 1
	if removed := runtime.Expire(now); removed != 0 || len(endpoint.reasm.entries) != 1 || !endpoint.reasm.entries[7].hasMeta {
		t.Fatalf("early expiry removed circuits=%d reassemblies=%d", removed, len(endpoint.reasm.entries))
	}
	now++
	if removed := runtime.Expire(now); removed != 0 || len(endpoint.reasm.entries) != 0 {
		t.Fatalf("deadline expiry removed circuits=%d reassemblies=%d", removed, len(endpoint.reasm.entries))
	}
	if _, exists := runtime.InspectCircuit(3); !exists {
		t.Fatal("endpoint cleanup removed the live circuit")
	}
}

func TestRuntimeActiveTunnelCountsSeparateOwnersAndTransit(t *testing.T) {
	now := uint64(100)
	metrics := observability.NewRegistry()
	runtime := NewRuntime(RuntimeConfig{Now: func() uint64 { return now }, Metrics: metrics})
	var client foundation.Hash
	client[0] = 1
	for _, circuit := range []InboundCircuit{
		{ID: 1, Endpoint: NewEndpoint(1, 1), ExpiresAt: 200},
		{ID: 2, Owner: client, Endpoint: NewEndpoint(1, 1), ExpiresAt: 200},
		{ID: 3, Forward: &Forward{TunnelID: 30}, ExpiresAt: 200},
	} {
		if _, err := runtime.RegisterInbound(circuit); err != nil {
			t.Fatal(err)
		}
	}
	for _, circuit := range []OutboundCircuit{
		{ID: 4, NextTunnelID: 40, ExpiresAt: 200},
		{ID: 5, Owner: client, NextTunnelID: 50, ExpiresAt: 200},
	} {
		if _, err := runtime.RegisterOutbound(circuit); err != nil {
			t.Fatal(err)
		}
	}
	if in, out, clientIn, clientOut := runtime.ActiveTunnelCounts(); in != 1 || out != 1 || clientIn != 1 || clientOut != 1 {
		t.Fatalf("active counts = (%d, %d, %d, %d)", in, out, clientIn, clientOut)
	}
	snapshot := metrics.Snapshot().Tunnel
	if snapshot.ExploratoryInboundActive != 1 || snapshot.ExploratoryOutboundActive != 1 || snapshot.ClientInboundActive != 1 || snapshot.ClientOutboundActive != 1 {
		t.Fatalf("published active counts = %+v", snapshot)
	}
	now = 200
	if in, out, clientIn, clientOut := runtime.ActiveTunnelCounts(); in != 0 || out != 0 || clientIn != 0 || clientOut != 0 {
		t.Fatalf("expired active counts = (%d, %d, %d, %d)", in, out, clientIn, clientOut)
	}
	if removed := runtime.Expire(now); removed != 5 {
		t.Fatalf("expired circuits = %d, want 5", removed)
	}
	snapshot = metrics.Snapshot().Tunnel
	if snapshot.ExploratoryInboundActive != 0 || snapshot.ExploratoryOutboundActive != 0 || snapshot.ClientInboundActive != 0 || snapshot.ClientOutboundActive != 0 {
		t.Fatalf("published expired counts = %+v", snapshot)
	}
}

func TestRuntimeHandlesHundredsOfConcurrentCircuits(t *testing.T) {
	const circuits = 512
	runtime := NewRuntime(RuntimeConfig{Sender: discardTunnelSender{}})
	for id := uint32(1); id <= circuits; id++ {
		if _, err := runtime.RegisterOutbound(OutboundCircuit{ID: id, NextTunnelID: id + circuits}); err != nil {
			t.Fatal(err)
		}
	}
	block := Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, 1)}
	start := make(chan struct{})
	errs := make(chan error, circuits)
	var workers sync.WaitGroup
	for id := uint32(1); id <= circuits; id++ {
		workers.Add(1)
		go func(circuitID uint32) {
			defer workers.Done()
			<-start
			for range 32 {
				if err := runtime.SendBlock(context.Background(), circuitID, block); err != nil {
					errs <- err
					return
				}
			}
		}(id)
	}
	close(start)
	workers.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func BenchmarkRuntimeSendBlockParallel(b *testing.B) {
	frame := deliveryStatusFrame(b, 1)
	runtime := NewRuntime(RuntimeConfig{Sender: discardTunnelSender{}})
	if _, err := runtime.RegisterOutbound(OutboundCircuit{ID: 1, NextTunnelID: 2}); err != nil {
		b.Fatal(err)
	}
	block := Block{Delivery: DeliveryLocal, Last: true, Data: frame}
	b.ReportAllocs()
	b.RunParallel(func(parallel *testing.PB) {
		for parallel.Next() {
			if err := runtime.SendBlock(context.Background(), 1, block); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestRuntimeHandleGatewayContextRejectsMissingCircuit(t *testing.T) {
	rt := NewRuntime(RuntimeConfig{Sender: discardTunnelSender{}, Now: func() uint64 { return 100 }})
	frame := deliveryStatusFrame(t, 42)
	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 1, Expiration: 1_000_000},
		Payload: frame[foundation.I2NPStandardHeaderLen:],
	}
	if err := rt.HandleGatewayContext(context.Background(), 999, msg); !errors.Is(err, ErrCircuitNotFound) {
		t.Fatalf("HandleGatewayContext missing circuit error = %v, want %v", err, ErrCircuitNotFound)
	}
}

type blockingContextSender struct {
	mu sync.Mutex
	// +checklocks:mu
	seen []context.Context
	wait bool
}

func (s *blockingContextSender) Send(ctx context.Context, _ foundation.Hash, _ foundation.I2NPMessage) error {
	s.mu.Lock()
	s.seen = append(s.seen, ctx)
	wait := s.wait
	s.mu.Unlock()
	if wait {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func TestRuntimeCoarseForwardTimeoutExpiresAndRotates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender := &blockingContextSender{}
		rt := NewRuntime(RuntimeConfig{
			Sender: sender,
			Now:    func() uint64 { return 100 },
		})
		if _, err := rt.RegisterInbound(InboundCircuit{
			ID:      44,
			Forward: &Forward{Peer: foundation.Hash{9}, TunnelID: 45},
		}); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, foundation.I2NPTunnelDataMessageLen)
		binary.BigEndian.PutUint32(payload[:4], 44)
		msg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: payload}

		// Two packets in the same 1s bucket reuse the exact same coarse context.
		if err := rt.Handle(msg); err != nil {
			t.Fatal(err)
		}
		<-time.After(500 * time.Millisecond)
		if err := rt.Handle(msg); err != nil {
			t.Fatal(err)
		}
		// After the 1s rotation interval, a new coarse context is created without
		// prematurely cancelling the prior bucket's context.
		<-time.After(600 * time.Millisecond)
		if err := rt.Handle(msg); err != nil {
			t.Fatal(err)
		}

		sender.mu.Lock()
		seen := append([]context.Context(nil), sender.seen...)
		sender.mu.Unlock()
		if len(seen) != 3 {
			t.Fatalf("captured contexts = %d, want 3", len(seen))
		}
		if seen[0] != seen[1] {
			t.Fatal("packets within the same 1s bucket did not share coarse timeout context")
		}
		if seen[2] == seen[0] {
			t.Fatal("packet after 1s bucket interval did not rotate coarse timeout context")
		}
		if err := seen[0].Err(); err != nil {
			t.Fatalf("prior coarse bucket prematurely cancelled on rotation: %v", err)
		}

		// Blocking send must expire with DeadlineExceeded within forwardSendTimeout.
		sender.mu.Lock()
		sender.wait = true
		sender.mu.Unlock()
		start := time.Now()
		err := rt.Handle(msg)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocking transit send error = %v, want DeadlineExceeded", err)
		}
		if elapsed > forwardSendTimeout {
			t.Fatalf("blocking transit send took %v, exceeded %v", elapsed, forwardSendTimeout)
		}
	})
}

func TestRuntimeForwardTimeoutHonorsCallerCancelAndTighterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender := &blockingContextSender{wait: true}
		rt := NewRuntime(RuntimeConfig{
			Sender: sender,
			Now:    func() uint64 { return 100 },
		})
		if _, err := rt.RegisterInbound(InboundCircuit{
			ID:      44,
			Forward: &Forward{Peer: foundation.Hash{9}, TunnelID: 45},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := rt.RegisterOutbound(OutboundCircuit{
			ID:            101,
			FirstHop:      foundation.Hash{2},
			NextTunnelID:  202,
			Participating: true,
		}); err != nil {
			t.Fatal(err)
		}

		payload := make([]byte, foundation.I2NPTunnelDataMessageLen)
		binary.BigEndian.PutUint32(payload[:4], 44)
		transitMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: payload}

		// Caller cancellation must abort blocking transit send immediately.
		cancelCtx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- rt.HandleContext(cancelCtx, transitMsg)
		}()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled transit send error = %v, want Canceled", err)
		}

		// Caller tighter deadline must be preserved directly without extending to 10s.
		shortCtx, shortCancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer shortCancel()
		start := time.Now()
		err := rt.HandleContext(shortCtx, transitMsg)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("tighter deadline send error = %v, want DeadlineExceeded", err)
		}
		if elapsed != 200*time.Millisecond {
			t.Fatalf("tighter deadline elapsed = %v, want 200ms", elapsed)
		}

		// Caller cancellation must also abort HandleGatewayContext.
		gwCtx, gwCancel := context.WithCancel(t.Context())
		gwMsg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 1, Expiration: 60_000},
			Payload: make([]byte, 12),
		}
		go func() {
			done <- rt.HandleGatewayContext(gwCtx, 101, gwMsg)
		}()
		synctest.Wait()
		gwCancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled gateway send error = %v, want Canceled", err)
		}
	})
}

func TestReassemblerAndEndpointEvictAtMaxUint64(t *testing.T) {
	reasm := NewReassembler(2, 1024)
	for id := uint32(1); id <= 4; id++ {
		if _, _, err := reasm.Add(Fragment{MessageID: id, Number: 0, Last: false, Data: []byte("part")}, ^uint64(0)); err != nil {
			t.Fatalf("Reassembler.Add %d: %v", id, err)
		}
	}
	reasm.mu.Lock()
	gotEntries := len(reasm.entries)
	reasm.mu.Unlock()
	if gotEntries != 2 {
		t.Fatalf("Reassembler entries = %d, want 2 cap enforced at ^uint64(0)", gotEntries)
	}

	ep := NewEndpoint(2, 1024)
	ep.reasm.mu.Lock()
	for id := uint32(1); id <= 4; id++ {
		meta := deliveryMeta{messageID: id, delivery: DeliveryLocal}
		if _, _, _, _, err := ep.reasm.addBlockLocked(Fragment{MessageID: id, Number: 0, Data: []byte("part")}, &meta, true, false, ^uint64(0)); err != nil {
			ep.reasm.mu.Unlock()
			t.Fatalf("Endpoint addBlockLocked %d: %v", id, err)
		}
	}
	gotEntries = len(ep.reasm.entries)
	ep.reasm.mu.Unlock()
	if gotEntries != 2 {
		t.Fatalf("Endpoint entries = %d, want 2 cap enforced at ^uint64(0)", gotEntries)
	}
}

func TestGatewayFragmentNilPaddingFallsBackToCryptoRand(t *testing.T) {
	var zeroGateway *Gateway
	buf := testPacketBuffer(t)
	defer buf.Release()
	n, err := zeroGateway.Fragment(7, Block{Delivery: DeliveryLocal, Last: true, Data: []byte("hello")}, []*packet.Buffer{buf})
	if err != nil || n != 1 {
		t.Fatalf("(*Gateway)(nil).Fragment = (%d, %v), want (1, nil)", n, err)
	}
}

func TestRuntimeHandleContextOverflowsSmallBlocksWithFragment(t *testing.T) {
	gateway := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, 4*foundation.I2NPTunnelDataMessageLen)))

	// Stage initial fragment in frame 1 so frame 2 completes it alongside 11 unfragmented blocks (>8 stack fast-path).
	fragFrame := deliveryStatusFrame(t, 100)
	half := len(fragFrame) / 2
	frame1Buf := testPacketBuffer(t)
	defer frame1Buf.Release()
	if err := gateway.Encode(77, []Block{
		{Delivery: DeliveryLocal, MessageID: 555, Last: false, Data: fragFrame[:half]},
	}, frame1Buf); err != nil {
		t.Fatal(err)
	}

	blocks := make([]Block, 0, 12)
	blocks = append(blocks, Block{FollowOn: true, MessageID: 555, Fragment: 1, Last: true, Data: fragFrame[half:]})
	for i := uint32(1); i <= 11; i++ {
		blocks = append(blocks, Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, i)})
	}
	frame2Buf := testPacketBuffer(t)
	defer frame2Buf.Release()
	if err := gateway.Encode(77, blocks, frame2Buf); err != nil {
		t.Fatal(err)
	}

	var deliveredIDs []uint32
	inbound := NewRuntime(RuntimeConfig{
		Now:    func() uint64 { return 100 },
		Logger: slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if _, err := inbound.RegisterInbound(InboundCircuit{
		ID:       77,
		Endpoint: NewEndpoint(8, 4096),
		Local: func(message foundation.I2NPMessage) error {
			deliveredIDs = append(deliveredIDs, message.Header.ID)
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}

	p1, _ := frame1Buf.Payload()
	if err := inbound.Handle(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: p1}); err != nil {
		t.Fatalf("Handle frame1: %v", err)
	}
	p2, _ := frame2Buf.Payload()
	if err := inbound.Handle(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: p2}); err != nil {
		t.Fatalf("Handle frame2: %v", err)
	}
	wantIDs := []uint32{100, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	if len(deliveredIDs) != len(wantIDs) {
		t.Fatalf("delivered %d messages (%v), want %d (%v)", len(deliveredIDs), deliveredIDs, len(wantIDs), wantIDs)
	}
	for i, want := range wantIDs {
		if deliveredIDs[i] != want {
			t.Fatalf("delivered[%d] = %d, want %d", i, deliveredIDs[i], want)
		}
	}
}

func TestEndpointParseLeasedReleasesFragmentLeases(t *testing.T) {
	message := bytes.Repeat([]byte("leased fragment "), 120)
	block := Block{Delivery: DeliveryLocal, Last: true, Data: message}
	buffers := make([]*packet.Buffer, 4)
	for i := range buffers {
		buffers[i] = testPacketBuffer(t)
		defer buffers[i].Release()
	}
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, 4*foundation.I2NPTunnelDataMessageLen)))
	n, err := g.Fragment(13, block, buffers)
	if err != nil || n < 2 {
		t.Fatalf("Fragment = (%d, %v)", n, err)
	}
	endpoint := NewEndpoint(4, len(message))
	out := make([]Block, 2)
	leases := make([]*pool.Lease, 2)
	for i := range n - 1 {
		payload, _ := buffers[i].Payload()
		if count, err := endpoint.ParseLeased(payload, out, leases, uint64(i)); err != nil || count != 0 {
			t.Fatalf("fragment %d = %d, %v", i, count, err)
		}
	}
	payload, _ := buffers[n-1].Payload()
	count, err := endpoint.ParseLeased(payload, out, leases, uint64(n))
	if err != nil || count != 1 || leases[0] == nil || !bytes.Equal(out[0].Data, message) {
		t.Fatalf("final ParseLeased = %d, lease=%v, err=%v", count, leases[0], err)
	}
	leases[0].ReleaseSensitive()
}

func TestRuntimeHandleContextWipesCellAndReassembledLeases(t *testing.T) {
	// Build a fragmented I2NP Data message with a distinct plaintext marker so both
	// the decrypted 1028B cell lease and reassembled message lease are exercised.
	marker := bytes.Repeat([]byte{0xB9, 0x7E, 0x3C, 0x1A}, 600)
	dataMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 55, Expiration: 200},
		Payload: marker,
	}
	rawMsg := make([]byte, dataMsg.EncodedLen())
	if _, err := dataMsg.MarshalTo(rawMsg); err != nil {
		t.Fatal(err)
	}
	buffers := make([]*packet.Buffer, 4)
	for i := range buffers {
		buffers[i] = testPacketBuffer(t)
		defer buffers[i].Release()
	}
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x55}, 4*foundation.I2NPTunnelDataMessageLen)))
	n, err := g.Fragment(99, Block{Delivery: DeliveryLocal, Last: true, Data: rawMsg}, buffers)
	if err != nil || n < 2 {
		t.Fatalf("Fragment = (%d, %v)", n, err)
	}

	rt := NewRuntime(RuntimeConfig{Now: func() uint64 { return 100 }})
	var delivered []byte
	_, err = rt.RegisterInbound(InboundCircuit{
		ID:       99,
		Endpoint: NewEndpoint(8, len(rawMsg)+64),
		Local: func(m foundation.I2NPMessage) error {
			delivered = append([]byte(nil), m.Payload...)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := range n {
		payload, _ := buffers[i].Payload()
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData},
			Payload: payload,
		}
		if err := rt.HandleContext(t.Context(), msg); err != nil {
			t.Fatalf("HandleContext fragment %d: %v", i, err)
		}
	}
	if !bytes.Equal(delivered, marker) {
		t.Fatalf("delivered payload len=%d, want %d matching marker", len(delivered), len(marker))
	}

	// Re-acquiring leases from both the 1028B cell class and the reassembled
	// message class must not expose unwiped marker bytes.
	for _, size := range []int{foundation.I2NPTunnelDataMessageLen, len(rawMsg)} {
		for range 4 {
			lease, ok := pool.AcquireLease(size)
			if !ok {
				t.Fatalf("AcquireLease(%d) failed", size)
			}
			buf, ok := lease.Bytes(size)
			if !ok {
				lease.Release()
				t.Fatalf("Bytes(%d) failed", size)
			}
			if bytes.Contains(buf, marker[:16]) {
				lease.ReleaseSensitive()
				t.Fatalf("slab class for size %d retained plaintext bytes after HandleContext", size)
			}
			lease.Release()
		}
	}
}

func BenchmarkRuntimeHandleContextEndpoint(b *testing.B) {
	frame := deliveryStatusFrame(b, 1)
	buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
	if !ok {
		b.Fatal("packet.Acquire failed")
	}
	defer buf.Release()
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, foundation.I2NPTunnelDataMessageLen)))
	if err := g.Encode(77, []Block{{Delivery: DeliveryLocal, Last: true, Data: frame}}, buf); err != nil {
		b.Fatal(err)
	}
	payload, _ := buf.Payload()
	msg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: payload}

	inbound := NewRuntime(RuntimeConfig{
		Now:    func() uint64 { return 100 },
		Logger: slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if _, err := inbound.RegisterInbound(InboundCircuit{
		ID:       77,
		Endpoint: NewEndpoint(8, 4096),
		Local:    func(foundation.I2NPMessage) error { return nil },
	}); err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if err := inbound.HandleContext(ctx, msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRuntimeHandleTransit(b *testing.B) {
	var layer, iv [32]byte
	layer[0], iv[0] = 1, 2
	encrypt, err := NewLayerEncryptor(layer[:], iv[:])
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, foundation.I2NPTunnelDataMessageLen)
	binary.BigEndian.PutUint32(payload[:4], 44)
	msg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: payload}

	rt := NewRuntime(RuntimeConfig{
		Sender: discardTunnelSender{},
		Now:    func() uint64 { return 100 },
	})
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:         44,
		Transforms: []LayerCipher{encrypt},
		Forward:    &Forward{Peer: foundation.Hash{9}, TunnelID: 45},
	}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := rt.Handle(msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRuntimeHandleGateway(b *testing.B) {
	rt := NewRuntime(RuntimeConfig{
		Sender: discardTunnelSender{},
		Now:    func() uint64 { return 100 },
	})
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            101,
		FirstHop:      foundation.Hash{2},
		NextTunnelID:  202,
		Participating: true,
	}); err != nil {
		b.Fatal(err)
	}
	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 1, Expiration: 60_000},
		Payload: make([]byte, 12),
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := rt.HandleGateway(101, msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRuntimeHandleContextEndpointNonLocal(b *testing.B) {
	frame := deliveryStatusFrame(b, 1)
	buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
	if !ok {
		b.Fatal("packet.Acquire failed")
	}
	defer buf.Release()
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, foundation.I2NPTunnelDataMessageLen)))
	if err := g.Encode(77, []Block{{Delivery: DeliveryRouter, Gateway: foundation.Hash{5}, Last: true, Data: frame}}, buf); err != nil {
		b.Fatal(err)
	}
	payload, _ := buf.Payload()
	msg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: payload}

	inbound := NewRuntime(RuntimeConfig{
		Sender: discardTunnelSender{},
		Now:    func() uint64 { return 100 },
	})
	if _, err := inbound.RegisterInbound(InboundCircuit{
		ID:            77,
		Endpoint:      NewEndpoint(8, 4096),
		Participating: true,
	}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := inbound.Handle(msg); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRuntimeNonParticipatingInboundRejectsNonLocalDelivery(t *testing.T) {
	frame := deliveryStatusFrame(t, 42)
	localRouter := foundation.Hash{1}
	attackerRouter := foundation.Hash{9}

	for _, tc := range []struct {
		name  string
		block Block
	}{
		{"DeliveryRouter", Block{Delivery: DeliveryRouter, Gateway: attackerRouter, Last: true, Data: frame}},
		{"DeliveryTunnelRemote", Block{Delivery: DeliveryTunnel, Gateway: attackerRouter, TunnelID: 99, Last: true, Data: frame}},
		{"DeliveryTunnelSelfSplice", Block{Delivery: DeliveryTunnel, Gateway: localRouter, TunnelID: 101, Last: true, Data: frame}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
			if !ok {
				t.Fatal("packet.Acquire failed")
			}
			defer buf.Release()
			g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, foundation.I2NPTunnelDataMessageLen)))
			if err := g.Encode(77, []Block{tc.block}, buf); err != nil {
				t.Fatal(err)
			}
			payload, _ := buf.Payload()
			msg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: payload}

			sender := new(captureTunnelSender)
			var spliced, delivered int
			rt := NewRuntime(RuntimeConfig{
				Local:  localRouter,
				Sender: sender,
				Now:    func() uint64 { return 100 },
			})
			if _, err := rt.RegisterInbound(InboundCircuit{
				ID:        101,
				ZeroHop:   true,
				ExpiresAt: 100_000,
				Local: func(foundation.I2NPMessage) error {
					spliced++
					return nil
				},
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := rt.RegisterInbound(InboundCircuit{
				ID:            77,
				Endpoint:      NewEndpoint(8, 4096),
				Participating: false,
				Local: func(foundation.I2NPMessage) error {
					delivered++
					return nil
				},
			}); err != nil {
				t.Fatal(err)
			}
			if err := rt.Handle(msg); !errors.Is(err, ErrGatewayBlock) {
				t.Fatalf("Handle(%s) = %v, want ErrGatewayBlock", tc.name, err)
			}
			if len(sender.take()) != 0 || spliced != 0 || delivered != 0 {
				t.Fatalf("non-participating IBEP executed %s: spliced=%d delivered=%d", tc.name, spliced, delivered)
			}
		})
	}
}

func TestRuntimeParticipatingForwardedCountsAllHopRoles(t *testing.T) {
	metrics := observability.NewRegistry()
	sender := new(captureTunnelSender)
	rt := NewRuntime(RuntimeConfig{
		Sender:  sender,
		Metrics: metrics,
		Now:     func() uint64 { return 100 },
	})

	// 1) Participating IBGW (HandleGateway on participating outbound circuit).
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            101,
		FirstHop:      foundation.Hash{2},
		NextTunnelID:  202,
		Participating: true,
	}); err != nil {
		t.Fatal(err)
	}
	inner := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 11, Expiration: 60_000},
		Payload: make([]byte, 12),
	}
	if err := rt.HandleGateway(101, inner); err != nil {
		t.Fatalf("HandleGateway: %v", err)
	}
	ibgwSent := sender.take()
	if len(ibgwSent) != 1 {
		t.Fatalf("IBGW sent %d frames, want 1", len(ibgwSent))
	}

	// 2) Participating intermediate hop (Forward on participating inbound circuit).
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            202,
		Participating: true,
		Forward:       &Forward{Peer: foundation.Hash{3}, TunnelID: 303},
	}); err != nil {
		t.Fatal(err)
	}
	if err := rt.Handle(ibgwSent[0].message); err != nil {
		t.Fatalf("Handle(intermediate): %v", err)
	}
	hopSent := sender.take()
	if len(hopSent) != 1 {
		t.Fatalf("intermediate hop sent %d frames, want 1", len(hopSent))
	}

	// 3) Participating OBEP (Endpoint delivering to remote router on participating inbound circuit).
	frame := deliveryStatusFrame(t, 22)
	buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
	if !ok {
		t.Fatal("packet.Acquire failed")
	}
	defer buf.Release()
	gw := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x55}, foundation.I2NPTunnelDataMessageLen)))
	if err := gw.Encode(404, []Block{{Delivery: DeliveryRouter, Gateway: foundation.Hash{4}, Last: true, Data: frame}}, buf); err != nil {
		t.Fatal(err)
	}
	obepPayload, _ := buf.Payload()
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            404,
		Participating: true,
		Endpoint:      NewEndpoint(8, 4096),
	}); err != nil {
		t.Fatal(err)
	}
	if err := rt.Handle(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: obepPayload}); err != nil {
		t.Fatalf("Handle(OBEP): %v", err)
	}

	if got := metrics.Snapshot().Tunnel.ParticipatingForwarded; got != 3 {
		t.Fatalf("ParticipatingForwarded = %d, want 3 (IBGW + intermediate + OBEP)", got)
	}
}

type failingTunnelSender struct{ err error }

func (f failingTunnelSender) Send(context.Context, foundation.Hash, foundation.I2NPMessage) error {
	return f.err
}

func TestRuntimeTransitSessionMissingInvokedOnlyForParticipating(t *testing.T) {
	sessionErr := errors.New("session unavailable")
	var missingPeers []foundation.Hash
	rt := NewRuntime(RuntimeConfig{
		Sender: failingTunnelSender{err: sessionErr},
		Now:    func() uint64 { return 100 },
		OnTransitSessionMissing: func(peer foundation.Hash, _ foundation.I2NPMessage, err error) bool {
			if !errors.Is(err, sessionErr) {
				t.Errorf("OnTransitSessionMissing err = %v, want %v", err, sessionErr)
			}
			missingPeers = append(missingPeers, peer)
			return true
		},
	})

	// Creator outbound circuit (Participating: false) must NOT trigger OnTransitSessionMissing.
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:           10,
		FirstHop:     foundation.Hash{1},
		NextTunnelID: 11,
	}); err != nil {
		t.Fatal(err)
	}
	if err := rt.SendBlock(context.Background(), 10, Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, 1)}); !errors.Is(err, sessionErr) {
		t.Fatalf("creator SendBlock err = %v, want %v", err, sessionErr)
	}
	if len(missingPeers) != 0 {
		t.Fatalf("creator path invoked OnTransitSessionMissing: %v", missingPeers)
	}

	// Participating IBGW must invoke OnTransitSessionMissing and suppress send error when queued.
	ibgwPeer := foundation.Hash{2}
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            20,
		FirstHop:      ibgwPeer,
		NextTunnelID:  21,
		Participating: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := rt.HandleGateway(20, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 2, Expiration: 60_000},
		Payload: make([]byte, 12),
	}); err != nil {
		t.Fatalf("participating HandleGateway err = %v, want nil when queued", err)
	}
	if len(missingPeers) != 1 || missingPeers[0] != ibgwPeer {
		t.Fatalf("participating missing peers = %v, want [%v]", missingPeers, ibgwPeer)
	}
}
