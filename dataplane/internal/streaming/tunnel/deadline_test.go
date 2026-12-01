package streamingtunnel

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
)

type gatedWriteSender struct {
	block    atomic.Bool
	started  chan struct{}
	sendErrs chan error
}

func (s *gatedWriteSender) SendTunnel(ctx context.Context, _ Delivery) error {
	if !s.block.Load() {
		return nil
	}
	select {
	case s.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	err := ctx.Err()
	select {
	case s.sendErrs <- err:
	default:
	}
	return err
}

func TestWriteDeadlineUpdateClearExpireAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		identity, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer identity.ReleaseSensitive()
		sender := &gatedWriteSender{
			started:  make(chan struct{}, 4),
			sendErrs: make(chan error, 4),
		}
		sender.block.Store(true)
		network, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:     identity,
			Sender:          sender,
			RetransmitAfter: time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer network.Close()
		conn := network.newConn(1, 2, foundation.Hash{9}, foundation.Identity{}, 4242, 80, true)
		if err := network.register(conn); err != nil {
			t.Fatal(err)
		}

		// Start blocked write without deadline, set future deadline, extend, clear,
		// verify it stays blocked past the original deadline, then expire with past deadline.
		writeErr := make(chan error, 1)
		go func() { _, werr := conn.Write([]byte("first")); writeErr <- werr }()
		<-sender.started

		if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		obs := time.NewTimer(15 * time.Second)
		defer obs.Stop()
		<-obs.C
		synctest.Wait()
		select {
		case werr := <-writeErr:
			t.Fatalf("cleared write deadline woke blocked write: %v", werr)
		default:
		}

		if err := conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if werr := <-writeErr; !errors.Is(werr, os.ErrDeadlineExceeded) {
			t.Fatalf("expired write = %v, want %v", werr, os.ErrDeadlineExceeded)
		}
		if serr := <-sender.sendErrs; !errors.Is(serr, os.ErrDeadlineExceeded) {
			t.Fatalf("delivery worker ctx.Err = %v, want %v", serr, os.ErrDeadlineExceeded)
		}

		// Clearing the expired deadline allows subsequent writes to succeed.
		if err := conn.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		sender.block.Store(false)
		if n, werr := conn.Write([]byte("recovered")); werr != nil || n != len("recovered") {
			t.Fatalf("Write after clearing expired deadline = %d, %v", n, werr)
		}

		// Future deadline fires via timer and cancels both Write and SendTunnel.
		sender.block.Store(true)
		if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		go func() { _, werr := conn.Write([]byte("timed")); writeErr <- werr }()
		<-sender.started
		if werr := <-writeErr; !errors.Is(werr, os.ErrDeadlineExceeded) {
			t.Fatalf("timer-expired write = %v, want %v", werr, os.ErrDeadlineExceeded)
		}
		if serr := <-sender.sendErrs; !errors.Is(serr, os.ErrDeadlineExceeded) {
			t.Fatalf("timer-expired delivery ctx.Err = %v, want %v", serr, os.ErrDeadlineExceeded)
		}

		// Aborting the connection wakes a blocked write with net.ErrClosed, never context.Canceled.
		if err := conn.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		go func() { _, werr := conn.Write([]byte("aborted")); writeErr <- werr }()
		<-sender.started
		conn.abort(false)
		if werr := <-writeErr; !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("aborted write = %v, want %v", werr, net.ErrClosed)
		}
	})
}

func TestConcurrentWritersUseFallbackCompletionPool(t *testing.T) {
	conn, peer := newAcknowledgedWrite(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 16 {
				if _, err := conn.Write(peer.payload); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Write failed: %v", err)
	}
}

func TestLocalAndRemoteAddrBinary(t *testing.T) {
	var nilConn *tunnelConn
	if hash, port := nilConn.LocalAddrBinary(); hash != (foundation.Hash{}) || port != 0 {
		t.Fatalf("nil LocalAddrBinary = %x:%d, want zero", hash, port)
	}
	if hash, port := nilConn.RemoteAddrBinary(); hash != (foundation.Hash{}) || port != 0 {
		t.Fatalf("nil RemoteAddrBinary = %x:%d, want zero", hash, port)
	}

	conn, _ := newAcknowledgedWrite(t)
	localHash, localPort := conn.LocalAddrBinary()
	if localHash != conn.network.localHash || localPort != 100 {
		t.Fatalf("LocalAddrBinary = %x:%d, want %x:100", localHash, localPort, conn.network.localHash)
	}
	wantRemote := foundation.Hash{3}
	remoteHash, remotePort := conn.RemoteAddrBinary()
	if remoteHash != wantRemote || remotePort != 200 {
		t.Fatalf("RemoteAddrBinary = %x:%d, want %x:200", remoteHash, remotePort, wantRemote)
	}

	var gotHash foundation.Hash
	var gotPort uint16
	allocs := testing.AllocsPerRun(100, func() {
		gotHash, gotPort = conn.LocalAddrBinary()
		gotHash, gotPort = conn.RemoteAddrBinary()
	})
	if allocs != 0 {
		t.Fatalf("LocalAddrBinary/RemoteAddrBinary allocs = %v, want 0", allocs)
	}
	if gotHash != wantRemote || gotPort != 200 {
		t.Fatalf("unexpected addr after alloc check: %x:%d", gotHash, gotPort)
	}
}
