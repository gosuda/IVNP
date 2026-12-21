//go:build leakcheck

package tunnel

import (
	"bytes"
	"context"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
	"gosuda.org/ivnp/internal/pool"
)

func assertTunnelZeroLeaseDelta(t *testing.T, before int64, label string) {
	t.Helper()
	if after := pool.ActiveLeases(); after != before {
		t.Fatalf("%s: leaked %d slab leases (before=%d after=%d)", label, after-before, before, after)
	}
}

func testFragmentedI2NPMessage(t *testing.T, id uint32, size int) (foundation.I2NPMessage, []byte) {
	t.Helper()
	payload := bytes.Repeat([]byte{byte(id), 0xA5, 0x3C, 0x7E}, (size+3)/4)[:size]
	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: id, Expiration: 1_000_000},
		Payload: payload,
	}
	raw := make([]byte, msg.EncodedLen())
	if _, err := msg.MarshalTo(raw); err != nil {
		t.Fatalf("MarshalTo: %v", err)
	}
	return msg, raw
}

func TestLeakCheckFragmentedGatewayEndpointRoundTrip(t *testing.T) {
	before := pool.ActiveLeases()

	var layer, iv [32]byte
	for i := range layer {
		layer[i] = byte(i + 1)
		iv[i] = byte(255 - i)
	}
	enc, err := NewLayerEncryptor(layer[:], iv[:])
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewLayerDecryptor(layer[:], iv[:])
	if err != nil {
		t.Fatal(err)
	}

	outSender := new(captureTunnelSender)
	var firstHop, remoteGW foundation.Hash
	firstHop[0] = 1
	remoteGW[0] = 2

	outbound := NewRuntime(RuntimeConfig{Sender: outSender, Now: func() uint64 { return 1_000 }})
	outTok, err := outbound.RegisterOutbound(OutboundCircuit{
		ID:            11,
		FirstHop:      firstHop,
		NextTunnelID:  22,
		Transforms:    []LayerCipher{enc},
		Participating: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	forwardSender := new(captureTunnelSender)
	inbound := NewRuntime(RuntimeConfig{Sender: forwardSender, Now: func() uint64 { return 1_000 }})
	var localDeliveries int
	inTok, err := inbound.RegisterInbound(InboundCircuit{
		ID:            22,
		Transforms:    []LayerCipher{dec},
		Endpoint:      NewEndpoint(16, 16384),
		Participating: true,
		Local: func(m foundation.I2NPMessage) error {
			localDeliveries++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Multi-fragment local delivery via SendBlock -> HandleContext.
	_, rawLocal := testFragmentedI2NPMessage(t, 1, 3500)
	if err := outbound.SendBlock(context.Background(), 11, Block{Delivery: DeliveryLocal, Last: true, Data: rawLocal}); err != nil {
		t.Fatalf("SendBlock(local): %v", err)
	}
	// 2. Multi-fragment HandleGateway splice -> HandleContext.
	gwMsg, _ := testFragmentedI2NPMessage(t, 2, 2600)
	if err := outbound.HandleGatewayContext(context.Background(), 11, gwMsg); err != nil {
		t.Fatalf("HandleGatewayContext: %v", err)
	}
	// 3. Multi-fragment DeliveryTunnel (exercises gwLease in Runtime.deliver).
	_, rawTunnel := testFragmentedI2NPMessage(t, 3, 2400)
	if err := outbound.SendBlock(context.Background(), 11, Block{
		Delivery: DeliveryTunnel,
		Gateway:  remoteGW,
		TunnelID: 333,
		Last:     true,
		Data:     rawTunnel,
	}); err != nil {
		t.Fatalf("SendBlock(tunnel): %v", err)
	}

	cells := outSender.take()
	if len(cells) < 6 {
		t.Fatalf("expected fragmented tunnel cells >= 6, got %d", len(cells))
	}
	for i, c := range cells {
		if err := inbound.HandleContext(context.Background(), c.message); err != nil {
			t.Fatalf("HandleContext cell %d: %v", i, err)
		}
	}
	if localDeliveries != 2 {
		t.Fatalf("localDeliveries = %d, want 2", localDeliveries)
	}
	if forwarded := forwardSender.take(); len(forwarded) != 1 || forwarded[0].message.Header.Type != foundation.I2NPTunnelGateway {
		t.Fatalf("expected 1 forwarded TunnelGateway message, got %d", len(forwarded))
	}

	// 4. Direct Gateway.Fragment + Endpoint.ParseLeased roundtrip.
	buffers := make([]*packet.Buffer, 4)
	for i := range buffers {
		buffers[i] = testPacketBuffer(t)
	}
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x5a}, 4*foundation.I2NPTunnelDataMessageLen)))
	n, err := g.Fragment(44, Block{Delivery: DeliveryLocal, Last: true, Data: rawLocal}, buffers)
	if err != nil || n < 2 {
		t.Fatalf("Gateway.Fragment = (%d, %v)", n, err)
	}
	ep := NewEndpoint(8, len(rawLocal)+64)
	outBlocks := make([]Block, 2)
	outLeases := make([]*pool.Lease, 2)
	var reassembled bool
	for i := range n {
		payload, _ := buffers[i].Payload()
		count, parseErr := ep.ParseLeased(payload, outBlocks, outLeases, uint64(i+1))
		if parseErr != nil {
			t.Fatalf("ParseLeased(%d): %v", i, parseErr)
		}
		for j := range count {
			if bytes.Equal(outBlocks[j].Data, rawLocal) {
				reassembled = true
			}
			if outLeases[j] != nil {
				outLeases[j].ReleaseSensitive()
				outLeases[j] = nil
			}
		}
	}
	for _, b := range buffers {
		b.Release()
	}
	if !reassembled {
		t.Fatal("Endpoint.ParseLeased did not reassemble fragmented message")
	}

	outbound.RemoveCircuit(outTok)
	inbound.RemoveCircuit(inTok)
	assertTunnelZeroLeaseDelta(t, before, "fragmented gateway/endpoint roundtrip")
}

func TestLeakCheckExpiredAndConflictingPartialReassemblies(t *testing.T) {
	before := pool.ActiveLeases()

	now := uint64(10_000)
	lifetime := uint64(fragmentReassemblyLifetime / time.Millisecond)

	// 1. Standalone Reassembler expiry, conflict, and capacity eviction.
	r := NewReassembler(2, 8192)
	for msgID := uint32(1); msgID <= 4; msgID++ {
		if _, _, _, err := r.AddLeased(Fragment{MessageID: msgID, Number: 0, Data: bytes.Repeat([]byte{byte(msgID)}, 500)}, now+uint64(msgID)); err != nil {
			t.Fatalf("AddLeased(%d): %v", msgID, err)
		}
	}
	if pool.ActiveLeases() <= before {
		t.Fatalf("expected active leases for retained partial fragments, delta=%d", pool.ActiveLeases()-before)
	}
	// Duplicate fragment with mismatched payload triggers conflict cleanup.
	if _, _, _, err := r.AddLeased(Fragment{MessageID: 4, Number: 0, Data: bytes.Repeat([]byte{0xff}, 500)}, now+5); err == nil {
		t.Fatal("expected fragment conflict error")
	}
	r.Expire(now + 100)
	assertTunnelZeroLeaseDelta(t, before, "standalone Reassembler conflict, eviction, and expiry")

	// 2. Runtime.Expire cleans up expired partial fragments on live inbound circuits.
	_, rawMsg := testFragmentedI2NPMessage(t, 77, 3200)
	buffers := make([]*packet.Buffer, 4)
	for i := range buffers {
		buffers[i] = testPacketBuffer(t)
	}
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x44}, 4*foundation.I2NPTunnelDataMessageLen)))
	n, err := g.Fragment(55, Block{Delivery: DeliveryLocal, Last: true, Data: rawMsg}, buffers)
	if err != nil || n < 2 {
		t.Fatalf("Fragment = (%d, %v)", n, err)
	}

	rt := NewRuntime(RuntimeConfig{Now: func() uint64 { return now }})
	tok, err := rt.RegisterInbound(InboundCircuit{
		ID:        55,
		Endpoint:  NewEndpoint(8, len(rawMsg)+64),
		ExpiresAt: now + 3*lifetime,
		Local:     func(foundation.I2NPMessage) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Deliver only the first fragment so the reassembly remains incomplete.
	firstPayload, _ := buffers[0].Payload()
	firstCell := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData},
		Payload: append([]byte(nil), firstPayload...),
	}
	for _, b := range buffers {
		b.Release()
	}

	if err := rt.HandleContext(context.Background(), firstCell); err != nil {
		t.Fatalf("HandleContext(partial): %v", err)
	}
	if pool.ActiveLeases() <= before {
		t.Fatalf("expected active lease for buffered partial fragment in Runtime, delta=%d", pool.ActiveLeases()-before)
	}

	now += lifetime
	rt.Expire(now)
	assertTunnelZeroLeaseDelta(t, before, "Runtime.Expire partial fragment cleanup")

	rt.RemoveCircuit(tok)
	assertTunnelZeroLeaseDelta(t, before, "Runtime circuit removal after expiry")
}

func TestLeakCheckRuntimeTeardownReleasesPartialLeases(t *testing.T) {
	before := pool.ActiveLeases()
	now := uint64(5_000)

	_, rawMsg := testFragmentedI2NPMessage(t, 88, 3000)
	makeFirstCell := func(tunnelID uint32) foundation.I2NPMessage {
		t.Helper()
		buffers := make([]*packet.Buffer, 4)
		for i := range buffers {
			buffers[i] = testPacketBuffer(t)
		}
		g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x66}, 4*foundation.I2NPTunnelDataMessageLen)))
		n, err := g.Fragment(tunnelID, Block{Delivery: DeliveryLocal, Last: true, Data: rawMsg}, buffers)
		if err != nil || n < 2 {
			t.Fatalf("Fragment(%d) = (%d, %v)", tunnelID, n, err)
		}
		payload, _ := buffers[0].Payload()
		owned := append([]byte(nil), payload...)
		for _, b := range buffers {
			b.Release()
		}
		return foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData}, Payload: owned}
	}

	rt := NewRuntime(RuntimeConfig{Now: func() uint64 { return now }})
	var owner foundation.Hash
	owner[0] = 0xAA

	tokRemove, err := rt.RegisterInbound(InboundCircuit{ID: 101, Endpoint: NewEndpoint(8, 8192), ExpiresAt: now + 60_000, Local: func(foundation.I2NPMessage) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(InboundCircuit{ID: 102, Owner: owner, Endpoint: NewEndpoint(8, 8192), ExpiresAt: now + 60_000, Local: func(foundation.I2NPMessage) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	tokReplace, err := rt.RegisterInbound(InboundCircuit{ID: 103, Endpoint: NewEndpoint(8, 8192), ExpiresAt: now + 60_000, Local: func(foundation.I2NPMessage) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(InboundCircuit{ID: 104, Endpoint: NewEndpoint(8, 8192), ExpiresAt: now + 10_000, Local: func(foundation.I2NPMessage) error { return nil }}); err != nil {
		t.Fatal(err)
	}

	for _, id := range []uint32{101, 102, 103, 104} {
		if err := rt.HandleContext(context.Background(), makeFirstCell(id)); err != nil {
			t.Fatalf("HandleContext(%d): %v", id, err)
		}
	}
	if pool.ActiveLeases() <= before {
		t.Fatalf("expected active leases across 4 partial circuits, delta=%d", pool.ActiveLeases()-before)
	}

	if !rt.RemoveCircuit(tokRemove) {
		t.Fatal("RemoveCircuit(101) returned false")
	}
	rt.RemoveOwner(owner)
	tokReplaced, err := rt.ReplaceInbound(tokReplace, InboundCircuit{ID: 103, Endpoint: NewEndpoint(8, 8192), ExpiresAt: now + 60_000, Local: func(foundation.I2NPMessage) error { return nil }})
	if err != nil {
		t.Fatalf("ReplaceInbound(103): %v", err)
	}
	rt.RemoveCircuit(tokReplaced)
	now += 10_000
	if removed := rt.Expire(now); removed != 1 {
		t.Fatalf("Expire(104) removed = %d, want 1", removed)
	}

	assertTunnelZeroLeaseDelta(t, before, "Runtime teardown (RemoveCircuit/RemoveOwner/ReplaceInbound/Expire)")
}

func TestLeakCheckAsyncTransitParticipatingIBGWAndOBEP(t *testing.T) {
	before := pool.ActiveLeases()

	goodPeer := foundation.Hash{0x31}
	slowPeer := foundation.Hash{0x32}
	blockCh := make(chan struct{})
	sender := &asyncTestSender{
		sentCh:    make(chan struct{}, 64),
		blockPeer: slowPeer,
		blockCh:   blockCh,
	}
	rt := NewRuntime(RuntimeConfig{
		Sender:              sender,
		AsyncTransitWorkers: 2,
		Now:                 func() uint64 { return 1_000_000 },
	})

	encGood, err := NewLayerEncryptor(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	encSlow, err := NewLayerEncryptor(bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            901,
		FirstHop:      goodPeer,
		NextTunnelID:  911,
		Transforms:    []LayerCipher{encGood},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterOutbound(OutboundCircuit{
		ID:            902,
		FirstHop:      slowPeer,
		NextTunnelID:  912,
		Transforms:    []LayerCipher{encSlow},
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RegisterInbound(InboundCircuit{
		ID:            903,
		Endpoint:      NewEndpoint(16, 45_000),
		Participating: true,
		ExpiresAt:     2_000_000,
	}); err != nil {
		t.Fatal(err)
	}

	// Multi-fragment IBGW (good + stalled + over-cap drop).
	gwMsg, rawMsg := testFragmentedI2NPMessage(t, 11, 3500)
	if err := rt.HandleGatewayContext(context.Background(), 901, gwMsg); err != nil {
		t.Fatalf("HandleGatewayContext(good): %v", err)
	}
	for range 20 {
		if err := rt.HandleGatewayContext(context.Background(), 902, gwMsg); err != nil {
			t.Fatalf("HandleGatewayContext(slow): %v", err)
		}
	}

	// Participating OBEP DeliveryRouter + DeliveryTunnel (good + stalled).
	gw := NewGateway(nil)
	sendOBEP := func(delivery DeliveryType, peer foundation.Hash, tid uint32) {
		var bufs [8]*packet.Buffer
		for i := range bufs {
			b, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
			if !ok {
				t.Fatal("packet.Acquire failed")
			}
			bufs[i] = b
		}
		n, err := gw.Fragment(903, Block{Delivery: delivery, Gateway: peer, TunnelID: tid, Last: true, Data: rawMsg}, bufs[:])
		if err != nil {
			t.Fatal(err)
		}
		for i := range n {
			p, _ := bufs[i].Payload()
			cell := foundation.I2NPMessage{
				Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: uint32(i + 1), Expiration: 2_000_000},
				Payload: append([]byte(nil), p...),
			}
			if err := rt.HandleContext(context.Background(), cell); err != nil {
				t.Fatalf("HandleContext(OBEP): %v", err)
			}
		}
		for _, b := range bufs {
			b.Release()
		}
	}
	sendOBEP(DeliveryRouter, goodPeer, 0)
	sendOBEP(DeliveryTunnel, goodPeer, 999)
	sendOBEP(DeliveryRouter, slowPeer, 0)
	sendOBEP(DeliveryTunnel, slowPeer, 998)

	close(blockCh)
	if err := rt.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rt.Expire(^uint64(0))

	assertTunnelZeroLeaseDelta(t, before, "Async transit participating IBGW/OBEP + Close drain")
}
