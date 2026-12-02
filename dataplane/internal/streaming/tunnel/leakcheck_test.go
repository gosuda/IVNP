//go:build leakcheck

package streamingtunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

func assertZeroLeaseDelta(t *testing.T, before int64, label string) {
	t.Helper()
	if after := pool.ActiveLeases(); after != before {
		t.Fatalf("%s: leaked %d slab leases (before=%d after=%d)", label, after-before, before, after)
	}
}

func dialAndAcceptLeakPair(t *testing.T, client, server *TunnelNetwork, port string) (net.Listener, net.Conn, net.Conn) {
	t.Helper()
	listener, err := server.ListenStream(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, aErr := listener.Accept()
		if aErr != nil {
			acceptErr <- aErr
			return
		}
		accepted <- conn
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	outbound, err := client.DialStream(ctx, listener.Addr().String(), 0)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	select {
	case inbound := <-accepted:
		return listener, outbound, inbound
	case err := <-acceptErr:
		_ = outbound.Close()
		_ = listener.Close()
		t.Fatal(err)
		return nil, nil, nil
	}
}

func TestLeakCheckBidirectionalTransfer(t *testing.T) {
	before := pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, 20*time.Millisecond)
		listener, outbound, inbound := dialAndAcceptLeakPair(t, client, server, ":8101")

		req := bytes.Repeat([]byte("bidirectional-req-"), 512)
		resp := bytes.Repeat([]byte("bidirectional-resp-"), 384)

		writeErr := make(chan error, 1)
		go func() {
			_, err := outbound.Write(req)
			writeErr <- err
		}()
		gotReq := make([]byte, len(req))
		if _, err := io.ReadFull(inbound, gotReq); err != nil {
			t.Fatalf("read request: %v", err)
		}
		if err := <-writeErr; err != nil {
			t.Fatalf("write request: %v", err)
		}
		if !bytes.Equal(gotReq, req) {
			t.Fatal("request payload mismatch")
		}

		go func() {
			_, err := inbound.Write(resp)
			writeErr <- err
		}()
		gotResp := make([]byte, len(resp))
		if _, err := io.ReadFull(outbound, gotResp); err != nil {
			t.Fatalf("read response: %v", err)
		}
		if err := <-writeErr; err != nil {
			t.Fatalf("write response: %v", err)
		}
		if !bytes.Equal(gotResp, resp) {
			t.Fatal("response payload mismatch")
		}

		if err := outbound.Close(); err != nil {
			t.Fatalf("outbound Close: %v", err)
		}
		if n, err := inbound.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("inbound Read after Close = (%d, %v), want (0, io.EOF)", n, err)
		}
		if err := inbound.Close(); err != nil {
			t.Fatalf("inbound Close: %v", err)
		}
		if err := listener.Close(); err != nil {
			t.Fatalf("listener Close: %v", err)
		}
		_ = client.Close()
		_ = server.Close()
	})
	assertZeroLeaseDelta(t, before, "bidirectional streaming transfer")
}

func TestLeakCheckOutOfOrderDropsAndClose(t *testing.T) {
	before := pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		var dropSeq1Once atomic.Bool
		fabric := &streamFabric{
			networks: make(map[foundation.Hash]*TunnelNetwork),
			beforeSend: func(_ context.Context, _ Delivery, pkt Packet) (bool, error) {
				if pkt.Sequence == 1 && len(pkt.Payload) > 0 && dropSeq1Once.CompareAndSwap(false, true) {
					return true, nil
				}
				return false, nil
			},
		}
		client, server := newTunnelNetworkPair(t, fabric, 20*time.Millisecond)
		listener, outbound, inbound := dialAndAcceptLeakPair(t, client, server, ":8102")

		// Multi-segment write: seq 1 is dropped once while seq 2..N populate reordered slabs.
		payload := bytes.Repeat([]byte{0x5A}, 4*localMaxPayloadSize)
		writeDone := make(chan error, 1)
		go func() {
			_, err := outbound.Write(payload)
			writeDone <- err
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(inbound, got); err != nil {
			t.Fatalf("ReadFull after OOO drop: %v", err)
		}
		if err := <-writeDone; err != nil {
			t.Fatalf("Write after OOO drop: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("reordered payload mismatch")
		}
		_ = outbound.Close()
		_ = inbound.Close()
		_ = listener.Close()
		_ = client.Close()
		_ = server.Close()
	})
	assertZeroLeaseDelta(t, before, "out-of-order drop recovery")

	// Also verify closing while out-of-order packets remain buffered in reordered slots releases all leases.
	before = pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		reorderedSeen := make(chan struct{})
		var reorderedOnce sync.Once
		fabric := &streamFabric{
			networks: make(map[foundation.Hash]*TunnelNetwork),
			beforeSend: func(_ context.Context, _ Delivery, pkt Packet) (bool, error) {
				if pkt.Sequence == 1 && len(pkt.Payload) > 0 {
					return true, nil
				}
				if pkt.Sequence >= 2 && len(pkt.Payload) > 0 {
					reorderedOnce.Do(func() { close(reorderedSeen) })
				}
				return false, nil
			},
		}
		client, server := newTunnelNetworkPair(t, fabric, 50*time.Millisecond)
		listener, outbound, inbound := dialAndAcceptLeakPair(t, client, server, ":8103")

		payload := bytes.Repeat([]byte{0xA5}, 4*localMaxPayloadSize)
		writeDone := make(chan error, 1)
		go func() {
			_, err := outbound.Write(payload)
			writeDone <- err
		}()
		<-reorderedSeen
		synctest.Wait()
		if pool.ActiveLeases() <= before {
			t.Fatalf("expected active leases while OOO packets are buffered, delta=%d", pool.ActiveLeases()-before)
		}

		_ = inbound.Close()
		_ = outbound.Close()
		<-writeDone
		_ = listener.Close()
		_ = client.Close()
		_ = server.Close()
	})
	assertZeroLeaseDelta(t, before, "close with buffered out-of-order packets")
}

func TestLeakCheckCloseWithUnreadBufferedPackets(t *testing.T) {
	before := pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, 20*time.Millisecond)
		listener, outbound, inbound := dialAndAcceptLeakPair(t, client, server, ":8104")

		payload := bytes.Repeat([]byte{0x33}, 3*localMaxPayloadSize)
		if _, err := outbound.Write(payload); err != nil {
			t.Fatalf("Write: %v", err)
		}
		synctest.Wait()
		if pool.ActiveLeases() <= before {
			t.Fatalf("expected active leases for unread buffered chunks, delta=%d", pool.ActiveLeases()-before)
		}

		// Close receiver without draining any buffered bytes.
		_ = inbound.Close()
		_ = outbound.Close()
		_ = listener.Close()
		_ = client.Close()
		_ = server.Close()
	})
	assertZeroLeaseDelta(t, before, "close with unread buffered packets")
}

func TestLeakCheckResetReleasesLeases(t *testing.T) {
	before := pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{
			networks: make(map[foundation.Hash]*TunnelNetwork),
			beforeSend: func(_ context.Context, _ Delivery, pkt Packet) (bool, error) {
				if pkt.Sequence == 2 && len(pkt.Payload) > 0 {
					return true, nil
				}
				return false, nil
			},
		}
		client, server := newTunnelNetworkPair(t, fabric, 50*time.Millisecond)
		listener, outbound, inbound := dialAndAcceptLeakPair(t, client, server, ":8105")

		payload := bytes.Repeat([]byte{0x77}, 4*localMaxPayloadSize)
		writeDone := make(chan error, 1)
		go func() {
			_, err := outbound.Write(payload)
			writeDone <- err
		}()
		synctest.Wait()
		if pool.ActiveLeases() <= before {
			t.Fatalf("expected active leases before Reset, delta=%d", pool.ActiveLeases()-before)
		}

		if err := outbound.(*tunnelConn).Reset(); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		<-writeDone
		synctest.Wait()
		_ = inbound.Close()
		_ = listener.Close()
		_ = client.Close()
		_ = server.Close()
	})
	assertZeroLeaseDelta(t, before, "stream Reset with unread and pending leases")
}

func TestLeakCheckListenerCloseWithPendingAccepts(t *testing.T) {
	before := pool.ActiveLeases()
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, 50*time.Millisecond)
		server.sender = discardTunnelSender{}

		listener, err := server.ListenStream(context.Background(), ":8106")
		if err != nil {
			t.Fatal(err)
		}

		// Queue multiple incoming SYN connections carrying unread payload bytes without calling Accept.
		synPayload := bytes.Repeat([]byte("pending-syn-payload-"), 64)
		for i := uint32(1); i <= 3; i++ {
			pkt := Packet{
				ReceiveStreamID: i,
				Sequence:        0,
				NACKCount:       8,
				NACKs:           server.localHash[:],
				Flags:           FlagSynchronize | FlagNoACK,
				Payload:         synPayload,
			}
			wire, err := client.signedControl(pkt, controlOptions{includeFrom: true, includeMax: true})
			if err != nil {
				t.Fatalf("signedControl(%d): %v", i, err)
			}
			err = server.HandleDelivery(context.Background(), Delivery{
				From:     client.localHash,
				To:       server.localHash,
				FromPort: uint16(1000 + i),
				ToPort:   8106,
				Protocol: ProtocolStreaming,
				Payload:  wire,
			})
			if err != nil {
				t.Fatalf("HandleDelivery(%d): %v", i, err)
			}
		}

		if pool.ActiveLeases() <= before {
			t.Fatalf("expected active leases for queued unaccepted SYN payloads, delta=%d", pool.ActiveLeases()-before)
		}
		if err := listener.Close(); err != nil {
			t.Fatalf("listener.Close: %v", err)
		}
		_ = client.Close()
		_ = server.Close()
	})
	assertZeroLeaseDelta(t, before, "listener.Close with pending unaccepted connections")
}
