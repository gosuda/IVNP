package streamingtunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	"gosuda.org/ivnp/foundation"
)

type protocolReplyGate struct {
	started    chan struct{}
	stopped    chan struct{}
	release    chan struct{}
	err        error
	wireIntact bool
}

func (s *protocolReplyGate) SendTunnel(ctx context.Context, delivery Delivery) error {
	original := append([]byte(nil), delivery.Payload...)
	close(s.started)
	select {
	case <-ctx.Done():
		s.err = ctx.Err()
	case <-s.release:
	}
	s.wireIntact = bytes.Equal(delivery.Payload, original)
	close(s.stopped)
	return s.err
}

func TestInboundRepliesDoNotWaitForRoutePreparation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, time.Hour)
		gate := &protocolReplyGate{started: make(chan struct{}), stopped: make(chan struct{})}
		server.sender = gate
		listener, err := server.ListenI2P(context.Background(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		syn := Packet{ReceiveStreamID: 123, NACKCount: 8, NACKs: server.localHash[:], Flags: FlagSynchronize | FlagNoACK}
		wire, err := client.signedControl(syn, controlOptions{includeFrom: true, includeMax: true})
		if err != nil {
			t.Fatal(err)
		}
		delivery := Delivery{From: client.localHash, To: server.localHash, FromPort: 1234, ToPort: 80, Protocol: ProtocolStreaming, Payload: wire}
		ingress, cancel := context.WithCancel(context.Background())
		defer cancel()
		returned := make(chan error, 1)
		go func() { returned <- server.HandleDelivery(ingress, delivery) }()
		<-gate.started
		synctest.Wait()
		select {
		case err := <-returned:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("SYN handler waited for blocked route preparation")
		}
		cancel()
		synctest.Wait()
		select {
		case <-gate.stopped:
			t.Fatal("protocol reply borrowed the ingress context")
		default:
		}
		accepted, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		connection := accepted.(*tunnelConn)
		connection.mu.Lock()
		syncLease := connection.coldState.synchronizeLease
		connection.mu.Unlock()
		payload := []byte("authenticated data while SYN-ACK waits for NSR")
		data, err := marshalPacket(Packet{SendStreamID: connection.localID, ReceiveStreamID: 123, Sequence: 1, Payload: payload})
		if err != nil {
			t.Fatal(err)
		}
		delivery.Payload = data
		go func() { returned <- server.HandleDelivery(context.Background(), delivery) }()
		synctest.Wait()
		select {
		case err := <-returned:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("data handler waited for its ACK behind blocked SYN-ACK")
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(accepted, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("inbound data = %q, %v", got, err)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-gate.stopped:
		default:
			t.Fatal("shutdown did not join the blocked sender")
		}
		if !gate.wireIntact || !errors.Is(gate.err, context.Canceled) {
			t.Fatalf("blocked send retirement: intact=%t error=%v", gate.wireIntact, gate.err)
		}
		if syncLease == nil || syncLease.slab != nil {
			t.Fatal("shutdown retained the SYN-ACK wire lease")
		}
	})
}

func TestFailedAsynchronousSynchronizeReplyClosesConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, time.Hour)
		sendErr := errors.New("route preparation failed")
		gate := &protocolReplyGate{started: make(chan struct{}), stopped: make(chan struct{}), release: make(chan struct{}), err: sendErr}
		server.sender = gate
		listener, err := server.ListenI2P(context.Background(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		wire, err := client.signedControl(Packet{ReceiveStreamID: 123, Flags: FlagSynchronize | FlagNoACK}, controlOptions{includeFrom: true, includeMax: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := server.HandleDelivery(context.Background(), Delivery{From: client.localHash, To: server.localHash, FromPort: 1234, ToPort: 80, Protocol: ProtocolStreaming, Payload: wire}); err != nil {
			t.Fatal(err)
		}
		accepted, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		connection := accepted.(*tunnelConn)
		<-gate.started
		close(gate.release)
		<-connection.done
		synctest.Wait()
		if count := server.Stats().Connections; count != 0 {
			t.Fatalf("failed SYN-ACK retained %d connections", count)
		}
		if _, err := connection.Write([]byte("must not send")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("write after failed SYN-ACK = %v", err)
		}
	})
}

func TestFullProtocolQueueRetiresConnectionAndWire(t *testing.T) {
	network := &TunnelNetwork{
		ctx: context.Background(), done: make(chan struct{}), outbound: make(chan sendRequest, 1),
		byID: make(map[uint32]*tunnelConn), inbound: make(map[inboundKey]*tunnelConn),
		readCapacity: 1, retransmit: time.Second,
	}
	connection := network.newConn(1, 2, foundation.Hash{1}, foundation.Identity{}, 80, 1234, false)
	if err := network.register(connection); err != nil {
		t.Fatal(err)
	}
	network.outbound <- sendRequest{}
	wire, lease, err := marshalPacketLeased(Packet{SendStreamID: 2, ReceiveStreamID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.queueProtocolOwned(wire, lease); !errors.Is(err, ErrTunnelBackpressure) {
		t.Fatalf("full protocol queue = %v", err)
	}
	select {
	case <-connection.done:
	default:
		t.Fatal("queue rejection left the connection active")
	}
	if lease.slab != nil {
		t.Fatal("queue rejection retained the wire lease")
	}
	if count := network.Stats().Connections; count != 0 {
		t.Fatalf("queue rejection retained %d connections", count)
	}
}

var errTestTransientTransportStall = errors.New("transient transport stall")

func TestTransientACKDeliveryFailureDoesNotCloseConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, time.Second)
		listener, err := server.ListenI2P(context.Background(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		outbound, err := client.DialI2P(context.Background(), server.B32()+":80")
		if err != nil {
			t.Fatal(err)
		}
		inbound, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		ackFailed := make(chan struct{})
		failedOnce := false
		server.sender = handshakeSendFunc(func(ctx context.Context, delivery Delivery) error {
			if !failedOnce {
				failedOnce = true
				close(ackFailed)
				return errTestTransientTransportStall
			}
			return fabric.SendTunnel(ctx, delivery)
		})

		request := []byte("rebound-request")
		if _, err := outbound.Write(request); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(request))
		if _, err := io.ReadFull(inbound, got); err != nil || !bytes.Equal(got, request) {
			t.Fatalf("inbound read = %q, %v", got, err)
		}
		<-ackFailed
		synctest.Wait()

		response := []byte("rebound-response")
		if _, err := inbound.Write(response); err != nil {
			t.Fatalf("write after transient ACK send failure = %v", err)
		}
		gotResp := make([]byte, len(response))
		if _, err := io.ReadFull(outbound, gotResp); err != nil || !bytes.Equal(gotResp, response) {
			t.Fatalf("outbound read = %q, %v", gotResp, err)
		}
	})
}

func TestSimultaneousClosePreservesPeerFINACKBeforeAbort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, 100*time.Millisecond)
		listener, err := server.ListenStream(context.Background(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		outbound, err := client.DialI2P(context.Background(), server.B32()+":80")
		if err != nil {
			t.Fatal(err)
		}
		inbound, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		// Exchange one request/response so both sides sit at seq=1, next=2.
		if _, err := outbound.Write([]byte("GET /")); err != nil {
			t.Fatal(err)
		}
		reqBuf := make([]byte, 5)
		if _, err := io.ReadFull(inbound, reqBuf); err != nil {
			t.Fatal(err)
		}
		if _, err := inbound.Write([]byte("200 OK")); err != nil {
			t.Fatal(err)
		}
		respBuf := make([]byte, 6)
		if _, err := io.ReadFull(outbound, respBuf); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		// Deterministically create the simultaneous-close interleaving:
		// 1. Server (standardConn=true) closes -> queues FIN_S (seq=2), held at finGate.
		// 2. Client (standardConn=false) calls Close() -> sends FIN_C (seq=2) and blocks
		//    waiting for Server's ACK of FIN_C.
		// 3. Server handles FIN_C -> queues ACK(ack=2) while FIN_S is still pending
		//    (so finishClose==false on FIN_C). Hold Server's outbound worker from sending
		//    ACK(ack=2) until FIN_S is delivered, Client ACKs FIN_S, and Server runs
		//    finishClose -> c.abort(false).
		// 4. Release the gate -> Server's queued ACK(ack=2) must NOT be dropped by
		//    c.isDone() because it acknowledges a peer FlagClose (allowClosed=true).
		var (
			mu          sync.Mutex
			heldServer  []Delivery
			holdServer  = true
			finReceived = make(chan struct{})
			finOnce     sync.Once
		)
		server.sender = handshakeSendFunc(func(ctx context.Context, delivery Delivery) error {
			mu.Lock()
			if holdServer {
				copied := delivery
				copied.Payload = append([]byte(nil), delivery.Payload...)
				heldServer = append(heldServer, copied)
				pkt, parseErr := dataplanestreaming.ParseWithLimit(delivery.Payload, MaxPacketSize)
				if parseErr == nil && pkt.Flags&FlagClose == 0 && pkt.AckThrough >= 2 {
					finOnce.Do(func() { close(finReceived) })
				}
				mu.Unlock()
				return nil
			}
			mu.Unlock()
			return fabric.SendTunnel(ctx, delivery)
		})

		if err := inbound.Close(); err != nil {
			t.Fatalf("server Close: %v", err)
		}
		synctest.Wait()

		clientCloseDone := make(chan error, 1)
		_ = outbound.SetWriteDeadline(time.Now().Add(5 * time.Second))
		go func() {
			clientCloseDone <- outbound.Close()
		}()

		// Wait until Server has received FIN_C and emitted its ACK(ack=2) into heldServer.
		<-finReceived
		synctest.Wait()

		// Now deliver ONLY Server's FIN_S to Client so Client ACKs FIN_S, causing Server
		// to hit finishClose -> abort(false) BEFORE Server's ACK(ack=2) reaches Client,
		// and also verify direct handleOutboundRequest / deliveryWorker behavior.
		mu.Lock()
		var serverFIN Delivery
		var serverFINACK Delivery
		var foundFIN, foundACK bool
		for _, d := range heldServer {
			pkt, pErr := dataplanestreaming.ParseWithLimit(d.Payload, MaxPacketSize)
			if pErr != nil {
				continue
			}
			if pkt.Flags&FlagClose != 0 {
				serverFIN = d
				foundFIN = true
			} else if pkt.AckThrough >= 2 {
				serverFINACK = d
				foundACK = true
			}
		}
		holdServer = false
		mu.Unlock()
		if !foundFIN || !foundACK {
			t.Fatalf("expected server FIN (%t) and FIN-ACK (%t) to be emitted", foundFIN, foundACK)
		}
		// Deliver FIN_S so Client sends ACK(FIN_S) -> Server tears down (finishClose).
		if err := fabric.SendTunnel(context.Background(), serverFIN); err != nil {
			t.Fatalf("deliver server FIN_S: %v", err)
		}
		synctest.Wait()
		if count := server.Stats().Connections; count != 0 {
			t.Fatalf("server connections after ACK(FIN_S) = %d, want 0", count)
		}
		// Deliver the FIN-ACK that was queued before Server aborted.
		if err := fabric.SendTunnel(context.Background(), serverFINACK); err != nil {
			t.Fatalf("deliver server FIN-ACK: %v", err)
		}
		synctest.Wait()

		select {
		case err := <-clientCloseDone:
			if err != nil {
				t.Fatalf("client Close() failed: %v", err)
			}
		default:
			t.Fatal("client Close() remained blocked after simultaneous close")
		}
	})
}

func TestQueuedPeerFINACKDrainsAfterGracefulAbort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var delivered atomic.Int32
		gate := make(chan struct{})
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(local.ReleaseSensitive)
		netw, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination: local,
			Sender: handshakeSendFunc(func(_ context.Context, delivery Delivery) error {
				<-gate
				pkt, pErr := dataplanestreaming.ParseWithLimit(delivery.Payload, MaxPacketSize)
				if pErr == nil && pkt.AckThrough == 2 {
					delivered.Add(1)
				}
				return nil
			}),
			RetransmitAfter: time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netw.Close() })

		conn := netw.newConn(10, 20, foundation.Hash{9}, foundation.Identity{}, 80, 1234, false)
		conn.mu.Lock()
		conn.expect = 3
		conn.peerClosedOK = true
		conn.mu.Unlock()
		if err := netw.register(conn); err != nil {
			t.Fatal(err)
		}

		// Queue FIN-ACK with allowClosed=false (simulating Packet 1 before finishClose);
		// sendACKWithDelay must upgrade allowClosed because peerClosedOK && !reset.
		if err := conn.sendACKWithDelay(false, 0); err != nil {
			t.Fatalf("sendACKWithDelay(peerClosedOK): %v", err)
		}
		// Now abort gracefully BEFORE deliveryWorker runs (simulating Packet 2 finishClose).
		conn.abort(false)

		// Also verify Interleaving B: sendACKWithDelay called AFTER graceful abort still sends.
		if err := conn.sendACKWithDelay(true, 0); err != nil {
			t.Fatalf("sendACKWithDelay(after graceful abort): %v", err)
		}

		close(gate)
		synctest.Wait()
		if got := delivered.Load(); got != 2 {
			t.Fatalf("delivered FIN-ACKs after graceful abort = %d, want 2", got)
		}

		// Contrast: after Reset(), sendACKWithDelay must NOT emit a post-abort ACK.
		resetConn := netw.newConn(11, 21, foundation.Hash{8}, foundation.Identity{}, 81, 1235, false)
		resetConn.mu.Lock()
		resetConn.expect = 3
		resetConn.peerClosedOK = true
		resetConn.reset = true
		resetConn.mu.Unlock()
		if err := netw.register(resetConn); err != nil {
			t.Fatal(err)
		}
		resetConn.abort(false)
		if err := resetConn.sendACKWithDelay(true, 0); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("sendACKWithDelay after Reset = %v, want net.ErrClosed", err)
		}
	})
}
