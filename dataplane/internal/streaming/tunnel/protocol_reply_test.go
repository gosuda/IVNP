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

		// Deterministically create the simultaneous-close race through the real
		// deliveryWorker pipeline:
		// 1. Server (standardConn=true) closes -> queues FIN_S (seq=2). Server's
		//    deliveryWorker enters server.sender, captures a copy of FIN_S, and
		//    blocks on releaseServerDelivery.
		// 2. Client (standardConn=false) calls Close() -> sends FIN_C (seq=2)
		//    and waits for Server's ACK(ack=2).
		// 3. Server handles FIN_C while FIN_S is still pending (finishClose==false)
		//    and queues ACK(ack=2) into ackDeliveryQueues behind the blocked
		//    deliveryWorker.
		// 4. Deliver the captured FIN_S to Client -> Client ACKs FIN_S -> Server
		//    runs finishClose -> abort(false) (Connections == 0, isDone == true)
		//    while ACK(ack=2) is STILL queued in ackDeliveryQueues.
		// 5. Release releaseServerDelivery -> deliveryWorker drains the queued
		//    ACK(ack=2) after conn.isDone()==true; without allowClosed=true,
		//    runDeliveryRequest drops it and Client's Close() stalls.
		var (
			mu                    sync.Mutex
			serverFIN             Delivery
			finSBlocked           = make(chan struct{})
			finSOnce              sync.Once
			releaseServerDelivery = make(chan struct{})
		)
		server.sender = handshakeSendFunc(func(ctx context.Context, delivery Delivery) error {
			pkt, parseErr := dataplanestreaming.ParseWithLimit(delivery.Payload, MaxPacketSize)
			if parseErr == nil && pkt.Flags&FlagClose != 0 {
				var block bool
				finSOnce.Do(func() {
					copied := delivery
					copied.Payload = append([]byte(nil), delivery.Payload...)
					mu.Lock()
					serverFIN = copied
					mu.Unlock()
					close(finSBlocked)
					block = true
				})
				if block {
					<-releaseServerDelivery
					// FIN_S was already delivered manually before releaseServerDelivery closed.
					return nil
				}
			}
			return fabric.SendTunnel(ctx, delivery)
		})

		if err := inbound.Close(); err != nil {
			t.Fatalf("server Close: %v", err)
		}
		<-finSBlocked
		synctest.Wait()

		clientCloseDone := make(chan error, 1)
		_ = outbound.SetWriteDeadline(time.Now().Add(5 * time.Second))
		go func() {
			clientCloseDone <- outbound.Close()
		}()
		// Wait until Client has sent FIN_C and Server has queued ACK(ack=2) into
		// ackDeliveryQueues behind the blocked deliveryWorker.
		synctest.Wait()

		// Deliver FIN_S so Client sends ACK(FIN_S) -> Server tears down (finishClose -> abort(false))
		// while Server's ACK(ack=2) is still queued in deliveryWorker.
		mu.Lock()
		capturedFIN := serverFIN
		mu.Unlock()
		if err := fabric.SendTunnel(context.Background(), capturedFIN); err != nil {
			t.Fatalf("deliver server FIN_S: %v", err)
		}
		synctest.Wait()
		if count := server.Stats().Connections; count != 0 {
			t.Fatalf("server connections after ACK(FIN_S) = %d, want 0", count)
		}
		select {
		case err := <-clientCloseDone:
			t.Fatalf("client Close() unexpectedly completed before server FIN-ACK drained: %v", err)
		default:
		}

		// Unblock Server's deliveryWorker so the queued ACK(ack=2) drains after abort(false).
		close(releaseServerDelivery)
		synctest.Wait()

		select {
		case err := <-clientCloseDone:
			if err != nil {
				t.Fatalf("client Close() failed: %v", err)
			}
		default:
			t.Fatal("client Close() remained blocked because queued peer FIN-ACK was dropped after abort")
		}
	})
}

func TestQueuedPeerFINACKDrainsAfterGracefulAbort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var delivered atomic.Int32
		senderEntered := make(chan struct{})
		senderOnce := sync.Once{}
		gate := make(chan struct{})
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(local.ReleaseSensitive)
		netw, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination: local,
			Sender: handshakeSendFunc(func(_ context.Context, delivery Delivery) error {
				senderOnce.Do(func() { close(senderEntered) })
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
		conn.expect = 1
		conn.mu.Unlock()
		if err := netw.register(conn); err != nil {
			t.Fatal(err)
		}

		// Park deliveryWorker inside Sender with a sentinel ACK (AckThrough == 0)
		// so subsequent queued ACKs deterministically sit behind it until gate opens.
		if err := conn.sendACKWithDelay(false, 0); err != nil {
			t.Fatalf("sentinel sendACKWithDelay: %v", err)
		}
		<-senderEntered
		synctest.Wait()

		// Queue FIN-ACK with allowClosed=false (simulating Packet 1 before finishClose);
		// sendACKWithDelay must upgrade allowClosed because peerClosedOK && !reset && !localReset.
		conn.mu.Lock()
		conn.expect = 3
		conn.peerClosedOK = true
		conn.mu.Unlock()
		if err := conn.sendACKWithDelay(false, 0); err != nil {
			t.Fatalf("sendACKWithDelay(peerClosedOK): %v", err)
		}
		synctest.Wait()

		// Abort gracefully while the queued FIN-ACK is still waiting behind the
		// parked deliveryWorker (simulating Packet 2 finishClose).
		conn.abort(false)

		// Also verify Interleaving B: sendACKWithDelay called AFTER graceful abort still sends.
		if err := conn.sendACKWithDelay(true, 0); err != nil {
			t.Fatalf("sendACKWithDelay(after graceful abort): %v", err)
		}
		synctest.Wait()

		close(gate)
		synctest.Wait()
		if got := delivered.Load(); got != 2 {
			t.Fatalf("delivered FIN-ACKs after graceful abort = %d, want 2", got)
		}

		// Contrast 1: after local Reset() on a half-closed stream, sendACKWithDelay must NOT emit an ACK.
		localResetConn := netw.newConn(11, 21, foundation.Hash{8}, foundation.Identity{}, 81, 1235, false)
		localResetConn.mu.Lock()
		localResetConn.expect = 3
		localResetConn.peerClosedOK = true
		localResetConn.mu.Unlock()
		if err := netw.register(localResetConn); err != nil {
			t.Fatal(err)
		}
		if err := localResetConn.Reset(); err != nil {
			t.Fatalf("localResetConn.Reset(): %v", err)
		}
		if err := localResetConn.sendACKWithDelay(true, 0); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("sendACKWithDelay after local Reset() = %v, want net.ErrClosed", err)
		}

		// Contrast 2: after remote FlagReset (both before and after abort), sendACKWithDelay must reject.
		remoteResetConn := netw.newConn(12, 22, foundation.Hash{7}, foundation.Identity{}, 82, 1236, false)
		remoteResetConn.mu.Lock()
		remoteResetConn.expect = 3
		remoteResetConn.peerClosedOK = true
		remoteResetConn.reset = true
		remoteResetConn.mu.Unlock()
		if err := netw.register(remoteResetConn); err != nil {
			t.Fatal(err)
		}
		if err := remoteResetConn.sendACKWithDelay(true, 0); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("sendACKWithDelay during remote FlagReset window = %v, want net.ErrClosed", err)
		}
		remoteResetConn.abort(false)
		if err := remoteResetConn.sendACKWithDelay(true, 0); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("sendACKWithDelay after remote FlagReset abort = %v, want net.ErrClosed", err)
		}
	})
}

func TestHandleOutboundRequestCapsPacingHeapAndCoalescesDuplicateSYN(t *testing.T) {
	network := &TunnelNetwork{
		ctx:          context.Background(),
		done:         make(chan struct{}),
		outbound:     make(chan sendRequest, 32),
		byID:         make(map[uint32]*tunnelConn),
		inbound:      make(map[inboundKey]*tunnelConn),
		readCapacity: 8,
		retransmit:   time.Second,
	}
	now := network.now()
	conn := network.newConn(1, 2, foundation.Hash{1}, foundation.Identity{}, 80, 1234, false)
	conn.mu.Lock()
	// Simulate FlagDelayRequested keeping nextPacedNano in the future.
	conn.paceCredits = 0
	conn.nextPacedNano = now + int64(time.Minute)
	conn.mu.Unlock()

	var requests sendSchedule
	var retries retrySchedule
	reserve := streamingControlReserve(cap(network.outbound))
	retryCap := max(1, cap(network.outbound)-reserve)
	hardCap := cap(network.outbound) + reserve

	// 1. Expendable frames cap strictly at retryCap.
	for range hardCap + 10 {
		network.handleOutboundRequest(sendRequest{
			connection: conn,
			ctx:        context.Background(),
			expendable: true,
		}, &requests, &retries)
	}
	if got := len(requests.items); got != retryCap {
		t.Fatalf("expendable heap size = %d, want retryCap=%d", got, retryCap)
	}

	// 2. Non-expendable control frames may use reserve up to hardCap, never unbounded.
	for range hardCap + 20 {
		network.handleOutboundRequest(sendRequest{
			connection: conn,
			ctx:        context.Background(),
		}, &requests, &retries)
	}
	if got := len(requests.items); got != hardCap {
		t.Fatalf("control heap size = %d, want hardCap=%d", got, hardCap)
	}

	// 3. Duplicate SYN resend coalescing caps a single connection to 1 pending resend.
	conn.mu.Lock()
	conn.coldState.syncResendPending = true
	conn.mu.Unlock()
	if err := conn.resendInboundSynchronize(context.Background()); err != nil {
		t.Fatalf("coalesced resendInboundSynchronize = %v, want nil", err)
	}
	if got := len(network.outbound); got != 0 {
		t.Fatalf("coalesced duplicate SYN queued %d items, want 0", got)
	}
}
