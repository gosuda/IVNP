package tunnel

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"gosuda.org/ivnp/foundation"
)

type captureZeroHopSender struct {
	sent []struct {
		peer foundation.Hash
		msg  foundation.I2NPMessage
	}
}

func (s *captureZeroHopSender) Send(_ context.Context, peer foundation.Hash, msg foundation.I2NPMessage) error {
	payload := append([]byte(nil), msg.Payload...)
	msg.Payload = payload
	s.sent = append(s.sent, struct {
		peer foundation.Hash
		msg  foundation.I2NPMessage
	}{peer: peer, msg: msg})
	return nil
}

func TestZeroHopOutboundAndInboundDeliverWithoutTunnelData(t *testing.T) {
	now := uint64(10_000)
	localRouter := foundation.Hash{0xaa}
	remoteRouter := foundation.Hash{0xbb}
	sender := new(captureZeroHopSender)
	rt := NewRuntime(RuntimeConfig{
		Sender: sender,
		Local:  localRouter,
		Now:    func() uint64 { return now },
	})

	var received []foundation.I2NPMessage
	inToken, err := rt.RegisterInbound(InboundCircuit{
		ID:        101,
		ZeroHop:   true,
		ExpiresAt: now + 60_000,
		Local: func(msg foundation.I2NPMessage) error {
			msg.Payload = append([]byte(nil), msg.Payload...)
			received = append(received, msg)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RegisterInbound zero-hop: %v", err)
	}
	defer rt.RemoveCircuit(inToken)

	outToken, err := rt.RegisterOutbound(OutboundCircuit{
		ID:        202,
		ZeroHop:   true,
		ExpiresAt: now + 60_000,
		Local: func(msg foundation.I2NPMessage) error {
			msg.Payload = append([]byte(nil), msg.Payload...)
			received = append(received, msg)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RegisterOutbound zero-hop: %v", err)
	}
	defer rt.RemoveCircuit(outToken)

	inner := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 77, Expiration: now + 30_000},
		Payload: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
	}
	frame := make([]byte, inner.EncodedLen())
	if _, err := inner.MarshalTo(frame); err != nil {
		t.Fatal(err)
	}

	// 1. Remote DeliveryTunnel emits I2NPTunnelGateway directly (no 1028-byte TunnelData).
	if err := rt.SendBlockPrepared(context.Background(), outToken, Block{
		Delivery: DeliveryTunnel, Gateway: remoteRouter, TunnelID: 999, Last: true, Data: frame,
	}); err != nil {
		t.Fatalf("zero-hop remote DeliveryTunnel: %v", err)
	}
	if len(sender.sent) != 1 || sender.sent[0].peer != remoteRouter || sender.sent[0].msg.Header.Type != foundation.I2NPTunnelGateway {
		t.Fatalf("remote DeliveryTunnel sent = %+v, want single I2NPTunnelGateway to remoteRouter", sender.sent)
	}

	// 2. Remote DeliveryRouter emits raw inner I2NP message directly.
	if err := rt.SendBlockPrepared(context.Background(), outToken, Block{
		Delivery: DeliveryRouter, Gateway: remoteRouter, Last: true, Data: frame,
	}); err != nil {
		t.Fatalf("zero-hop remote DeliveryRouter: %v", err)
	}
	if len(sender.sent) != 2 || sender.sent[1].msg.Header.Type != foundation.I2NPDeliveryStatus {
		t.Fatalf("remote DeliveryRouter sent = %+v, want raw DeliveryStatus", sender.sent)
	}

	// 3. Self DeliveryTunnel splices locally into the 0-hop inbound endpoint with zero transport I/O.
	if err := rt.SendBlockPrepared(context.Background(), outToken, Block{
		Delivery: DeliveryTunnel, Gateway: localRouter, TunnelID: 101, Last: true, Data: frame,
	}); err != nil {
		t.Fatalf("zero-hop self DeliveryTunnel splice: %v", err)
	}
	if len(sender.sent) != 2 {
		t.Fatalf("self DeliveryTunnel touched transport sender: sent=%d", len(sender.sent))
	}
	if len(received) != 1 || !bytes.Equal(received[0].Payload, inner.Payload) {
		t.Fatalf("zero-hop inbound local delivery = %+v", received)
	}
	if act, ok := rt.InboundActivity(101); !ok || act != 1 {
		t.Fatalf("zero-hop InboundActivity = %d, %v; want 1, true", act, ok)
	}
	if act, ok := rt.OutboundActivity(202); !ok || act != 3 {
		t.Fatalf("zero-hop OutboundActivity = %d, %v; want 3, true", act, ok)
	}

	// 4. Raw TunnelData must be rejected on a 0-hop inbound endpoint.
	tunnelData := make([]byte, foundation.I2NPTunnelDataMessageLen)
	tunnelData[3] = 101
	err = rt.HandleContext(context.Background(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 88, Expiration: now + 30_000},
		Payload: tunnelData,
	})
	if !errors.Is(err, ErrCircuitDirection) {
		t.Fatalf("TunnelData on zero-hop inbound error = %v, want %v", err, ErrCircuitDirection)
	}
}
