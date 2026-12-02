package streamingtunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/stream"
)

func TestStreamPortOwnershipAndSetupContexts(t *testing.T) {
	fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
	client, server := newTunnelNetworkPair(t, fabric, DefaultRetransmitAfter)
	ctx, cancel := context.WithCancel(context.Background())
	listener, err := server.ListenStream(ctx, ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	port := listener.Addr().(tunnelAddr).port
	if port < 49152 {
		t.Fatalf("ephemeral port = %d", port)
	}
	outbound, err := client.DialStream(ctx, listener.Addr().String(), 4242)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outbound.Close() })
	cancel()
	inbound, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inbound.Close() })
	if _, err := client.ListenStream(context.Background(), ":4242"); !errors.Is(err, stream.ErrAddressInUse) {
		t.Fatalf("live dial port bind = %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	returnListener, err := client.ListenStream(context.Background(), ":9000")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = returnListener.Close() })
	if dialed, err := server.DialStream(context.Background(), returnListener.Addr().String(), port); !errors.Is(err, stream.ErrAddressInUse) {
		if dialed != nil {
			_ = dialed.Close()
		}
		t.Fatalf("dial claimed port retained by accepted stream: %v", err)
	}
	replacement, err := server.ListenStream(context.Background(), listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replacement.Close() })
	if _, err := outbound.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	var data [2]byte
	if _, err := io.ReadFull(inbound, data[:]); err != nil || string(data[:]) != "ok" {
		t.Fatalf("read after setup cancellation/listener close = %q, %v", data, err)
	}
	if err := inbound.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := server.ListenStream(context.Background(), replacement.Addr().String()); !errors.Is(err, stream.ErrAddressInUse) {
		t.Fatalf("accepted close released replacement = %v", err)
	}
	if err := outbound.Close(); err != nil {
		t.Fatal(err)
	}
	reused, err := client.ListenStream(context.Background(), ":4242")
	if err != nil {
		t.Fatal(err)
	}
	_ = reused.Close()
	if _, err := outbound.Read(data[:]); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after Close = %v", err)
	}
}

func TestStreamPendingReadObservesDeadlineChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, DefaultRetransmitAfter)
		listener, err := server.ListenStream(context.Background(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		outbound, err := client.DialStream(context.Background(), listener.Addr().String(), 0)
		if err != nil {
			t.Fatal(err)
		}
		defer outbound.Close()
		inbound, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer inbound.Close()
		result := make(chan error, 1)
		go func() { var b [1]byte; _, err := inbound.Read(b[:]); result <- err }()
		synctest.Wait()
		if err := inbound.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := inbound.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		observation := time.NewTimer(time.Hour)
		defer observation.Stop()
		<-observation.C
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("cleared deadline woke read: %v", err)
		default:
		}
		if err := inbound.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("pending read timeout = %v", err)
		}
		if err := inbound.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		if _, err := outbound.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := inbound.Read(b[:]); err != nil || b[0] != 'x' {
			t.Fatalf("read after clearing expired deadline = %q, %v", b, err)
		}
	})
}

func TestStreamPendingWriteObservesDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		identity, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer identity.ReleaseSensitive()
		sender := &blockingTunnelSender{started: make(chan struct{})}
		network, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: identity, Sender: sender})
		if err != nil {
			t.Fatal(err)
		}
		defer network.Close()
		connection := network.newConn(1, 2, foundation.Hash{1}, foundation.Identity{}, 4242, 80, true)
		if err := network.register(connection); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { _, err := connection.Write([]byte("data")); result <- err }()
		<-sender.started
		if err := connection.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("pending write timeout = %v", err)
		}
	})
}

func TestStreamDrainsReceivedBytesAfterProtocolClose(t *testing.T) {
	fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
	client, server := newTunnelNetworkPair(t, fabric, DefaultRetransmitAfter)
	listener, err := server.ListenStream(t.Context(), ":80")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	outbound, err := client.DialStream(t.Context(), listener.Addr().String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer outbound.Close()
	inbound, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()
	if _, err := inbound.Write([]byte("final response")); err != nil {
		t.Fatal(err)
	}
	if err := inbound.(*tunnelConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := outbound.(*tunnelConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-outbound.(*tunnelConn).done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not finish protocol close")
	}
	data, err := io.ReadAll(outbound)
	if err != nil || string(data) != "final response" {
		t.Fatalf("final buffered response = %q, %v", data, err)
	}
}

func TestStreamWriteAllowedAfterPeerHalfClose(t *testing.T) {
	fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
	client, server := newTunnelNetworkPair(t, fabric, DefaultRetransmitAfter)
	listener, err := server.ListenStream(t.Context(), ":80")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	outbound, err := client.DialStream(t.Context(), listener.Addr().String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer outbound.Close()
	inbound, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()

	// Client sends request and half-closes its write side.
	if _, err := outbound.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := outbound.(*tunnelConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	// Server reads to EOF, then writes response on the still-open reverse half.
	req, err := io.ReadAll(inbound)
	if err != nil || string(req) != "request" {
		t.Fatalf("server ReadAll = %q, %v; want %q, nil", req, err, "request")
	}
	const wantResp = "response after peer half-close"
	if _, err := inbound.Write([]byte(wantResp)); err != nil {
		t.Fatalf("server Write after peer CloseWrite failed: %v", err)
	}
	if err := inbound.(*tunnelConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	gotResp, err := io.ReadAll(outbound)
	if err != nil || string(gotResp) != wantResp {
		t.Fatalf("client ReadAll = %q, %v; want %q, nil", gotResp, err, wantResp)
	}
}

func TestStreamSelectiveACKOfCloseRetransmitsEarlierNACKedData(t *testing.T) {
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	remote, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()

	var sentCount int
	sender := handshakeSendFunc(func(context.Context, Delivery) error {
		sentCount++
		return nil
	})
	network, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: local, Sender: sender})
	if err != nil {
		t.Fatal(err)
	}
	defer network.Close()

	remoteIdentity, err := remote.Identity()
	if err != nil {
		t.Fatal(err)
	}
	conn := network.newConn(101, 202, remote.Hash(), remoteIdentity, 4242, 80, true)
	if err := network.register(conn); err != nil {
		t.Fatal(err)
	}
	// Mark peer as having half-closed cleanly while we write data (seq 1) and CLOSE (seq 2).
	conn.mu.Lock()
	conn.peerClosedOK = true
	conn.mu.Unlock()
	if _, err := conn.Write([]byte("critical tail")); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	// Peer selectively ACKs CLOSE (seq 2) while NACKing data packet seq 1.
	// Connection must NOT abort because pendingCount is still 1.
	var nackBytes [4]byte
	binary.BigEndian.PutUint32(nackBytes[:], 1)
	nackPacket := dataplanestreaming.Packet{
		SendStreamID:    101,
		ReceiveStreamID: 202,
		AckThrough:      2,
		NACKCount:       1,
		NACKs:           nackBytes[:],
	}
	var wire [256]byte
	n, err := nackPacket.MarshalTo(wire[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := network.HandleDelivery(t.Context(), Delivery{From: remote.Hash(), To: local.Hash(), Protocol: ProtocolStreaming, Payload: wire[:n]}); err != nil {
		t.Fatalf("HandleDelivery(selective ACK of CLOSE) = %v", err)
	}
	if conn.isDone() {
		t.Fatal("connection aborted while seq 1 was still NACKed")
	}
	conn.mu.Lock()
	remaining := conn.pendingCount
	conn.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("pendingCount after selective ACK = %d, want 1", remaining)
	}

	// Once peer ACKs through seq 2 with no NACKs, pendingCount drops to 0 and closes cleanly.
	fullAck := dataplanestreaming.Packet{
		SendStreamID:    101,
		ReceiveStreamID: 202,
		AckThrough:      2,
	}
	n, err = fullAck.MarshalTo(wire[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := network.HandleDelivery(t.Context(), Delivery{From: remote.Hash(), To: local.Hash(), Protocol: ProtocolStreaming, Payload: wire[:n]}); err != nil {
		t.Fatalf("HandleDelivery(full ACK) = %v", err)
	}
	if !conn.isDone() {
		t.Fatal("connection did not finish once all pending frames were acknowledged")
	}
	if sentCount == 0 {
		t.Fatal("expected outbound frames to be sent")
	}
}

func TestDedicatedStreamingProfileSetsFastInitialRTOAndRetryBudget(t *testing.T) {
	p := DedicatedStreamingProfile()
	if p.InitialRTO != 1500*time.Millisecond {
		t.Fatalf("DedicatedStreamingProfile().InitialRTO = %v, want 1.5s", p.InitialRTO)
	}
	if p.MaxRetries != 10 {
		t.Fatalf("DedicatedStreamingProfile().MaxRetries = %d, want 10", p.MaxRetries)
	}
}
