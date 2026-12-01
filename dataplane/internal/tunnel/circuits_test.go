package tunnel

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"gosuda.org/ivnp/foundation"
)

type gatedCircuitSender struct {
	captureTunnelSender
	once    sync.Once
	entered chan struct{}
	resume  chan struct{}
}

func (s *gatedCircuitSender) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	s.once.Do(func() {
		close(s.entered)
		<-s.resume
	})
	return s.captureTunnelSender.Send(ctx, peer, message)
}

func TestCircuitRetirementPinsFragmentedGeneration(t *testing.T) {
	for _, operation := range []string{"replace", "remove", "owner", "expire"} {
		t.Run(operation, func(t *testing.T) {
			var now atomic.Uint64
			now.Store(100)
			sender := &gatedCircuitSender{entered: make(chan struct{}), resume: make(chan struct{})}
			runtime := NewRuntime(RuntimeConfig{Sender: sender, Now: now.Load})
			owner := foundation.Hash{7}
			layer, iv := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
			encryptor, err := NewLayerEncryptor(layer, iv)
			if err != nil {
				t.Fatal(err)
			}
			decryptor, err := NewLayerDecryptor(layer, iv)
			if err != nil {
				t.Fatal(err)
			}
			original := OutboundCircuit{ID: 1, Owner: owner, FirstHop: foundation.Hash{8}, NextTunnelID: 2, Transforms: []LayerCipher{encryptor}, ExpiresAt: 200}
			token, err := runtime.RegisterOutbound(original)
			if err != nil {
				t.Fatal(err)
			}
			message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPData, ID: 9, Expiration: 1000}, Payload: bytes.Repeat([]byte{42}, 5000)}
			frame := make([]byte, message.EncodedLen())
			if _, err := message.MarshalTo(frame); err != nil {
				t.Fatal(err)
			}
			block := Block{Delivery: DeliveryLocal, Last: true, Data: frame}
			finished := make(chan error, 1)
			var unblock sync.Once
			var join sync.Once
			var sendErr error
			wait := func() { join.Do(func() { sendErr = <-finished }) }
			t.Cleanup(func() { unblock.Do(func() { close(sender.resume) }); wait() })
			go func() { finished <- runtime.SendBlockPrepared(context.Background(), token, block) }()
			<-sender.entered
			replacement := OutboundCircuit{ID: 1, Owner: owner, FirstHop: foundation.Hash{9}, NextTunnelID: 3, ExpiresAt: 300}
			var current CircuitToken
			switch operation {
			case "replace":
				current, err = runtime.ReplaceOutbound(token, replacement)
			case "remove":
				if !runtime.RemoveCircuit(token) {
					t.Fatal("live token did not retire circuit")
				}
			case "owner":
				runtime.RemoveOwner(owner)
			case "expire":
				now.Store(200)
				if err := runtime.SendBlockPrepared(context.Background(), token, block); !errors.Is(err, ErrCircuitExpired) {
					t.Fatalf("deadline send = %v, want expired", err)
				}
				if removed := runtime.Expire(200); removed != 1 {
					t.Fatalf("expired = %d, want 1", removed)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if operation != "replace" {
				current, err = runtime.RegisterOutbound(replacement)
				if err != nil {
					t.Fatal(err)
				}
			}
			if runtime.RemoveCircuit(token) {
				t.Fatal("stale token removed replacement")
			}
			if err := runtime.SendBlockPrepared(context.Background(), token, block); !errors.Is(err, ErrCircuitNotFound) {
				t.Fatalf("stale prepared send = %v, want not found", err)
			}
			unblock.Do(func() { close(sender.resume) })
			wait()
			if sendErr != nil {
				t.Fatalf("pinned send failed: %v", sendErr)
			}
			var delivered []byte
			endpoint := NewRuntime(RuntimeConfig{Now: now.Load})
			if _, err := endpoint.RegisterInbound(InboundCircuit{ID: 2, Transforms: []LayerCipher{decryptor}, Endpoint: NewEndpoint(8, 8192), Local: func(got foundation.I2NPMessage) error { delivered = append([]byte(nil), got.Payload...); return nil }}); err != nil {
				t.Fatal(err)
			}
			for _, sent := range sender.take() {
				if sent.peer != original.FirstHop {
					t.Fatalf("retired flight changed peer to %x", sent.peer)
				}
				if err := endpoint.Handle(sent.message); err != nil {
					t.Fatalf("retired flight corrupted: %v", err)
				}
			}
			if !bytes.Equal(delivered, message.Payload) {
				t.Fatal("retirement interrupted fragmented delivery")
			}
			if err := runtime.SendBlockPrepared(context.Background(), current, Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, 1)}); err != nil {
				t.Fatal(err)
			}
			sent := sender.take()
			if len(sent) != 1 || sent[0].peer != replacement.FirstHop {
				t.Fatalf("replacement route = %#v", sent)
			}
		})
	}
}

func TestInboundOwnerRemovalKeepsAdmittedCallbackIsolated(t *testing.T) {
	producerSender := new(captureTunnelSender)
	producer := NewRuntime(RuntimeConfig{Sender: producerSender})
	if _, err := producer.RegisterOutbound(OutboundCircuit{ID: 1, NextTunnelID: 2}); err != nil {
		t.Fatal(err)
	}
	if err := producer.SendBlock(context.Background(), 1, Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, 5)}); err != nil {
		t.Fatal(err)
	}
	packet := producerSender.take()[0].message
	runtime := NewRuntime(RuntimeConfig{})
	entered, resume := make(chan struct{}), make(chan struct{})
	oldEndpoint := NewEndpoint(8, 4096)
	token, err := runtime.RegisterInbound(InboundCircuit{ID: 2, Owner: foundation.Hash{1}, Endpoint: oldEndpoint, Local: func(foundation.I2NPMessage) error { close(entered); <-resume; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	var unblock, join sync.Once
	var receiveErr error
	wait := func() { join.Do(func() { receiveErr = <-finished }) }
	t.Cleanup(func() { unblock.Do(func() { close(resume) }); wait() })
	go func() { finished <- runtime.Handle(packet) }()
	<-entered
	runtime.RemoveOwner(foundation.Hash{1})
	if err := runtime.Handle(packet); !errors.Is(err, ErrCircuitNotFound) {
		t.Fatalf("removed receive = %v", err)
	}
	if _, err := runtime.RegisterInbound(InboundCircuit{ID: 2, Owner: foundation.Hash{2}, Endpoint: oldEndpoint}); !errors.Is(err, ErrCircuitExists) {
		t.Fatalf("reused endpoint = %v", err)
	}
	var delivered int
	if _, err := runtime.RegisterInbound(InboundCircuit{ID: 2, Owner: foundation.Hash{2}, Endpoint: NewEndpoint(8, 4096), Local: func(foundation.I2NPMessage) error { delivered++; return nil }}); err != nil {
		t.Fatal(err)
	}
	if runtime.RemoveCircuit(token) {
		t.Fatal("retired owner token removed new owner's circuit")
	}
	runtime.RemoveOwner(foundation.Hash{1})
	if err := runtime.Handle(packet); err != nil {
		t.Fatal(err)
	}
	if delivered != 1 {
		t.Fatalf("new owner's deliveries = %d, want 1", delivered)
	}
	unblock.Do(func() { close(resume) })
	wait()
	if receiveErr != nil {
		t.Fatalf("admitted receive failed after retirement: %v", receiveErr)
	}
}

func TestCircuitReplacementRejectsOwnerAndRuntimeMismatch(t *testing.T) {
	runtime := NewRuntime(RuntimeConfig{})
	circuit := OutboundCircuit{ID: 1, Owner: foundation.Hash{1}, NextTunnelID: 2}
	token, err := runtime.RegisterOutbound(circuit)
	if err != nil {
		t.Fatal(err)
	}
	other := NewRuntime(RuntimeConfig{})
	if _, err := other.RegisterOutbound(circuit); err != nil {
		t.Fatal(err)
	}
	if other.RemoveCircuit(token) {
		t.Fatal("token crossed runtime boundary")
	}
	circuit.Owner = foundation.Hash{2}
	if _, err := runtime.ReplaceOutbound(token, circuit); !errors.Is(err, ErrCircuitOwner) {
		t.Fatalf("owner-changing replacement = %v", err)
	}
	if _, err := runtime.RegisterOutbound(circuit); !errors.Is(err, ErrCircuitExists) {
		t.Fatalf("duplicate registration = %v", err)
	}
	if !runtime.RemoveCircuit(token) {
		t.Fatal("failed replacement retired original")
	}
}

func TestCircuitTokenValueSizeAndReuseUniqueness(t *testing.T) {
	tokenType := reflect.TypeFor[CircuitToken]()
	if size := tokenType.Size(); size != 16 {
		t.Fatalf("CircuitToken size = %d, want 16", size)
	}
	for i := range tokenType.NumField() {
		if tokenType.Field(i).Type.Kind() == reflect.Pointer {
			t.Fatalf("CircuitToken field %s must not be a pointer", tokenType.Field(i).Name)
		}
	}

	rt := NewRuntime(RuntimeConfig{Sender: discardTunnelSender{}})
	tokens := make([]CircuitToken, 3)
	for i := range tokens {
		tok, err := rt.RegisterOutbound(OutboundCircuit{ID: 1, NextTunnelID: uint32(i + 2)})
		if err != nil {
			t.Fatalf("register %d: %v", i, err)
		}
		tokens[i] = tok
		if !rt.RemoveCircuit(tok) {
			t.Fatalf("remove %d failed", i)
		}
	}
	if tokens[0] == tokens[1] || tokens[1] == tokens[2] || tokens[0] == tokens[2] {
		t.Fatalf("reused ID produced duplicate tokens: %+v", tokens)
	}
	live, err := rt.RegisterOutbound(OutboundCircuit{ID: 1, NextTunnelID: 99})
	if err != nil {
		t.Fatal(err)
	}
	for i, stale := range tokens {
		if rt.RemoveCircuit(stale) {
			t.Fatalf("stale token %d removed live circuit", i)
		}
		if err := rt.SendBlockPrepared(context.Background(), stale, Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, 1)}); !errors.Is(err, ErrCircuitNotFound) {
			t.Fatalf("stale token %d SendBlockPrepared = %v, want %v", i, err, ErrCircuitNotFound)
		}
	}
	if !rt.RemoveCircuit(live) {
		t.Fatal("live token failed to remove circuit")
	}
}

func TestCircuitInlineAndOverflowTransformsRoundTripAndWipe(t *testing.T) {
	for _, hops := range []int{0, 1, 3, 5} {
		name := "inline"
		if hops > inlineTransformCap {
			name = "overflow"
		}
		t.Run(name, func(t *testing.T) {
			enc := make([]LayerCipher, hops)
			dec := make([]LayerCipher, hops)
			encStates := make([]*layerCipherState, hops)
			decStates := make([]*layerCipherState, hops)
			for i := range hops {
				layer := bytes.Repeat([]byte{byte(i + 1)}, 32)
				iv := bytes.Repeat([]byte{byte(i + 50)}, 32)
				var err error
				if enc[i], err = NewLayerEncryptor(layer, iv); err != nil {
					t.Fatal(err)
				}
				if dec[hops-1-i], err = NewLayerDecryptor(layer, iv); err != nil {
					t.Fatal(err)
				}
				encStates[i] = enc[i].state
				decStates[hops-1-i] = dec[hops-1-i].state
			}

			sender := new(captureTunnelSender)
			outRT := NewRuntime(RuntimeConfig{Sender: sender, Now: func() uint64 { return 100 }})
			outTok, err := outRT.RegisterOutbound(OutboundCircuit{
				ID: 10, FirstHop: foundation.Hash{1}, NextTunnelID: 20, Transforms: enc,
			})
			if err != nil {
				t.Fatal(err)
			}

			var received foundation.I2NPMessage
			inRT := NewRuntime(RuntimeConfig{Now: func() uint64 { return 100 }})
			inTok, err := inRT.RegisterInbound(InboundCircuit{
				ID: 20, Transforms: dec, Endpoint: NewEndpoint(8, 4096),
				Local: func(msg foundation.I2NPMessage) error {
					received = msg
					received.Payload = bytes.Clone(msg.Payload)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			frame := deliveryStatusFrame(t, uint32(hops+1))
			if err := outRT.SendBlockPrepared(context.Background(), outTok, Block{Delivery: DeliveryLocal, Last: true, Data: frame}); err != nil {
				t.Fatal(err)
			}
			sent := sender.take()
			if len(sent) != 1 {
				t.Fatalf("sent = %d, want 1", len(sent))
			}
			if err := inRT.Handle(sent[0].message); err != nil {
				t.Fatal(err)
			}
			if received.Header.Type != foundation.I2NPDeliveryStatus || !bytes.Equal(received.Payload, frame[foundation.I2NPStandardHeaderLen:]) {
				t.Fatalf("hops=%d delivered mismatch", hops)
			}

			if !outRT.RemoveCircuit(outTok) || !inRT.RemoveCircuit(inTok) {
				t.Fatal("failed to remove circuits")
			}
			for i, st := range encStates {
				if st.layerBlock != nil || st.ivBlock != nil {
					t.Fatalf("outbound hop %d key schedules not wiped on retirement", i)
				}
			}
			for i, st := range decStates {
				if st.layerBlock != nil || st.ivBlock != nil {
					t.Fatalf("inbound hop %d key schedules not wiped on retirement", i)
				}
			}
		})
	}
}

func TestCircuitDrainedSlotRecyclingAndMultiChunkGrowth(t *testing.T) {
	t.Run("outbound", func(t *testing.T) {
		sender := &gatedCircuitSender{entered: make(chan struct{}), resume: make(chan struct{})}
		rt := NewRuntime(RuntimeConfig{Sender: sender})
		layer, iv := bytes.Repeat([]byte{0x5a}, 32), bytes.Repeat([]byte{0xa5}, 32)
		enc, err := NewLayerEncryptor(layer, iv)
		if err != nil {
			t.Fatal(err)
		}
		encState := enc.state

		baseID := uint32(1)
		tok0, err := rt.RegisterOutbound(OutboundCircuit{
			ID: baseID, FirstHop: foundation.Hash{1}, NextTunnelID: 2, Transforms: []LayerCipher{enc},
		})
		if err != nil {
			t.Fatal(err)
		}
		block := Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, 7)}
		done := make(chan error, 1)
		var unblock, join sync.Once
		var sendErr error
		wait := func() { join.Do(func() { sendErr = <-done }) }
		t.Cleanup(func() { unblock.Do(func() { close(sender.resume) }); wait() })
		go func() { done <- rt.SendBlockPrepared(context.Background(), tok0, block) }()
		<-sender.entered

		// Grow the same shard across multiple chunks while tok0 is pinned in chunk 0.
		extra := circuitChunkSize*2 + 3
		extraTokens := make([]CircuitToken, extra)
		for i := range extra {
			id := baseID + uint32(i+1)*circuitShards
			tok, regErr := rt.RegisterOutbound(OutboundCircuit{ID: id, NextTunnelID: id + 1})
			if regErr != nil {
				t.Fatalf("register same-shard %d: %v", i, regErr)
			}
			extraTokens[i] = tok
		}

		if !rt.RemoveCircuit(tok0) {
			t.Fatal("RemoveCircuit(tok0) returned false")
		}
		shard := rt.shard(baseID)
		shard.mu.RLock()
		freeBefore := len(shard.outboundFree)
		coldBefore := *shard.outboundColdSlot(0)
		lenBefore := shard.outboundLen
		shard.mu.RUnlock()
		if freeBefore != 0 || !coldBefore.retired || coldBefore.drained {
			t.Fatalf("retired in-flight slot state = free:%d retired:%v drained:%v", freeBefore, coldBefore.retired, coldBefore.drained)
		}
		if encState.layerBlock == nil {
			t.Fatal("retired in-flight transform wiped before drain")
		}

		unblock.Do(func() { close(sender.resume) })
		wait()
		if sendErr != nil {
			t.Fatalf("pinned send failed: %v", sendErr)
		}

		shard.mu.RLock()
		freeAfter := len(shard.outboundFree)
		coldAfter := *shard.outboundColdSlot(0)
		shard.mu.RUnlock()
		if freeAfter != 1 || !coldAfter.drained {
			t.Fatalf("drained slot state = free:%d drained:%v", freeAfter, coldAfter.drained)
		}
		if encState.layerBlock != nil || encState.ivBlock != nil {
			t.Fatal("transform not wiped after drain")
		}

		// Re-registering on the same shard must pop the recycled slot without growing outboundLen.
		reusedID := baseID + uint32(extra+1)*circuitShards
		if _, err := rt.RegisterOutbound(OutboundCircuit{ID: reusedID, NextTunnelID: reusedID + 1}); err != nil {
			t.Fatal(err)
		}
		shard.mu.RLock()
		reusedIdx := shard.outboundIdx[reusedID]
		lenAfter := shard.outboundLen
		freeReused := len(shard.outboundFree)
		shard.mu.RUnlock()
		if reusedIdx != 0 || lenAfter != lenBefore || freeReused != 0 {
			t.Fatalf("slot reuse = idx:%d len:%d->%d free:%d", reusedIdx, lenBefore, lenAfter, freeReused)
		}
		for _, tok := range extraTokens {
			rt.RemoveCircuit(tok)
		}
	})

	t.Run("inbound", func(t *testing.T) {
		producerSender := new(captureTunnelSender)
		producer := NewRuntime(RuntimeConfig{Sender: producerSender})
		if _, err := producer.RegisterOutbound(OutboundCircuit{ID: 1, NextTunnelID: 2}); err != nil {
			t.Fatal(err)
		}
		if err := producer.SendBlock(context.Background(), 1, Block{Delivery: DeliveryLocal, Last: true, Data: deliveryStatusFrame(t, 8)}); err != nil {
			t.Fatal(err)
		}
		pkt := producerSender.take()[0].message

		rt := NewRuntime(RuntimeConfig{})
		entered, resume := make(chan struct{}), make(chan struct{})
		baseID := uint32(2)
		tok0, err := rt.RegisterInbound(InboundCircuit{
			ID:       baseID,
			Endpoint: NewEndpoint(8, 4096),
			Local:    func(foundation.I2NPMessage) error { close(entered); <-resume; return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		var unblock, join sync.Once
		var recvErr error
		wait := func() { join.Do(func() { recvErr = <-done }) }
		t.Cleanup(func() { unblock.Do(func() { close(resume) }); wait() })
		go func() { done <- rt.Handle(pkt) }()
		<-entered

		extra := circuitChunkSize*2 + 3
		for i := range extra {
			id := baseID + uint32(i+1)*circuitShards
			if _, regErr := rt.RegisterInbound(InboundCircuit{
				ID:      id,
				Forward: &Forward{Peer: foundation.Hash{byte(i + 1)}, TunnelID: id + 1},
			}); regErr != nil {
				t.Fatalf("register same-shard inbound %d: %v", i, regErr)
			}
		}

		if !rt.RemoveCircuit(tok0) {
			t.Fatal("RemoveCircuit(tok0) returned false")
		}
		shard := rt.shard(baseID)
		shard.mu.RLock()
		freeBefore := len(shard.inboundFree)
		coldBefore := *shard.inboundColdSlot(0)
		lenBefore := shard.inboundLen
		shard.mu.RUnlock()
		if freeBefore != 0 || !coldBefore.retired || coldBefore.drained {
			t.Fatalf("retired in-flight inbound slot = free:%d retired:%v drained:%v", freeBefore, coldBefore.retired, coldBefore.drained)
		}

		unblock.Do(func() { close(resume) })
		wait()
		if recvErr != nil {
			t.Fatalf("pinned receive failed: %v", recvErr)
		}

		shard.mu.RLock()
		freeAfter := len(shard.inboundFree)
		coldAfter := *shard.inboundColdSlot(0)
		shard.mu.RUnlock()
		if freeAfter != 1 || !coldAfter.drained {
			t.Fatalf("drained inbound slot = free:%d drained:%v", freeAfter, coldAfter.drained)
		}

		reusedID := baseID + uint32(extra+1)*circuitShards
		if _, err := rt.RegisterInbound(InboundCircuit{
			ID:      reusedID,
			Forward: &Forward{Peer: foundation.Hash{9}, TunnelID: 99},
		}); err != nil {
			t.Fatal(err)
		}
		shard.mu.RLock()
		reusedIdx := shard.inboundIdx[reusedID]
		lenAfter := shard.inboundLen
		freeReused := len(shard.inboundFree)
		shard.mu.RUnlock()
		if reusedIdx != 0 || lenAfter != lenBefore || freeReused != 0 {
			t.Fatalf("inbound slot reuse = idx:%d len:%d->%d free:%d", reusedIdx, lenBefore, lenAfter, freeReused)
		}
	})
}
