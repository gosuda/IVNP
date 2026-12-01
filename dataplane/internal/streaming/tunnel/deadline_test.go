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

func TestPastToPastDeadlineNeverClearsExpired(t *testing.T) {
	d := newConnDeadline()
	defer d.close()

	d.set(time.Now().Add(-2 * time.Second))
	firstDone := d.Done()
	if !errors.Is(d.Err(), os.ErrDeadlineExceeded) {
		t.Fatalf("initial past Err = %v, want %v", d.Err(), os.ErrDeadlineExceeded)
	}

	stop := make(chan struct{})
	var sawNil atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if d.Err() == nil {
					sawNil.Store(true)
					return
				}
			}
		}
	}()

	for i := range 2000 {
		d.set(time.Now().Add(-time.Duration(i+1) * time.Millisecond))
		if d.Done() != firstDone {
			close(stop)
			wg.Wait()
			t.Fatal("past-to-past deadline update replaced already-closed Done channel")
		}
		if !errors.Is(d.Err(), os.ErrDeadlineExceeded) {
			close(stop)
			wg.Wait()
			t.Fatalf("past-to-past deadline Err = %v, want %v", d.Err(), os.ErrDeadlineExceeded)
		}
	}
	close(stop)
	wg.Wait()
	if sawNil.Load() {
		t.Fatal("concurrent Err() transiently observed nil during past-to-past deadline update")
	}
}

func TestWriteDeadlineCtxReportsParentCancelImmediately(t *testing.T) {
	// 1. Parent cancels while write deadline is not expired.
	parent1, cancel1 := context.WithCancel(t.Context())
	d1 := newWriteDeadline(parent1)
	defer d1.close()
	d1.set(time.Now().Add(time.Hour))
	wctx1 := d1.writeContext()
	if err := wctx1.Err(); err != nil {
		t.Fatalf("active writeContext.Err = %v, want nil", err)
	}
	cancel1()
	if !errors.Is(wctx1.Err(), context.Canceled) {
		t.Fatalf("after parent cancel writeContext.Err = %v, want context.Canceled", wctx1.Err())
	}

	// 2. Parent cancels first, then write deadline is set in the past: parent cancellation
	// must not be masked as os.ErrDeadlineExceeded.
	d1.set(time.Now().Add(-time.Second))
	if !errors.Is(wctx1.Err(), context.Canceled) {
		t.Fatalf("after parent cancel + past deadline writeContext.Err = %v, want context.Canceled", wctx1.Err())
	}

	// 3. Parent already canceled before writeContext() is ever called.
	parent2, cancel2 := context.WithCancel(t.Context())
	cancel2()
	d2 := newWriteDeadline(parent2)
	defer d2.close()
	d2.set(time.Now().Add(-time.Second))
	wctx2 := d2.writeContext()
	if !errors.Is(wctx2.Err(), context.Canceled) {
		t.Fatalf("pre-canceled parent writeContext.Err = %v, want context.Canceled", wctx2.Err())
	}
}

func TestConnCloseResetAndListenerCloseDrainReadLeases(t *testing.T) {
	newNetwork := func(t *testing.T) *TunnelNetwork {
		t.Helper()
		id, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(id.ReleaseSensitive)
		netw, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:     id,
			Sender:          &gatedWriteSender{},
			RetransmitAfter: time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netw.Close() })
		return netw
	}

	seedBufferedReads := func(t *testing.T, c *tunnelConn) {
		t.Helper()
		c.mu.Lock()
		for i := range 3 {
			if !c.enqueuePayloadLocked([]byte("buffered-payload-" + string(rune('0'+i)))) {
				c.mu.Unlock()
				t.Fatalf("enqueuePayloadLocked %d failed", i)
			}
		}
		c.mu.Unlock()
		// Read 1 byte so readCurrentLease holds the first chunk while readRing retains the rest.
		var one [1]byte
		if n, err := c.Read(one[:]); err != nil || n != 1 {
			t.Fatalf("partial Read = %d, %v", n, err)
		}
		c.readMu.Lock()
		hasCurrent := c.readCurrentLease != nil
		c.readMu.Unlock()
		c.mu.Lock()
		queued := c.readLen
		c.mu.Unlock()
		if !hasCurrent || queued != 2 {
			t.Fatalf("seeded state hasCurrent=%t queued=%d, want true/2", hasCurrent, queued)
		}
	}

	assertDrained := func(t *testing.T, name string, c *tunnelConn) {
		t.Helper()
		c.readMu.Lock()
		cur := c.readCurrentLease
		c.readMu.Unlock()
		c.mu.Lock()
		qLen := c.readLen
		ring := c.readRing
		c.mu.Unlock()
		if cur != nil || qLen != 0 || ring != nil {
			t.Fatalf("%s left unread leases: readCurrentLease=%v readLen=%d readRingLen=%d", name, cur, qLen, len(ring))
		}
	}

	t.Run("standardConn.Close", func(t *testing.T) {
		netw := newNetwork(t)
		conn := netw.newConn(10, 20, foundation.Hash{1}, foundation.Identity{}, 5000, 80, true)
		conn.cold.standardConn = true
		if err := netw.register(conn); err != nil {
			t.Fatal(err)
		}
		seedBufferedReads(t, conn)
		if err := conn.Close(); err != nil {
			t.Fatalf("standardConn.Close: %v", err)
		}
		assertDrained(t, "standardConn.Close", conn)
	})

	t.Run("tunnelConn.Reset", func(t *testing.T) {
		netw := newNetwork(t)
		conn := netw.newConn(11, 21, foundation.Hash{2}, foundation.Identity{}, 5001, 80, true)
		if err := netw.register(conn); err != nil {
			t.Fatal(err)
		}
		seedBufferedReads(t, conn)
		if err := conn.Reset(); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		assertDrained(t, "tunnelConn.Reset", conn)
	})

	t.Run("tunnelListener.Close", func(t *testing.T) {
		netw := newNetwork(t)
		ln, err := netw.ListenStream(t.Context(), ":8080")
		if err != nil {
			t.Fatal(err)
		}
		tl := ln.(*tunnelListener)
		conn := netw.newConn(12, 22, foundation.Hash{3}, foundation.Identity{}, 8080, 9000, false)
		conn.cold.standardConn = true
		if err := netw.register(conn); err != nil {
			t.Fatal(err)
		}
		conn.mu.Lock()
		if !conn.enqueuePayloadLocked([]byte("unaccepted-syn-payload")) {
			conn.mu.Unlock()
			t.Fatal("enqueuePayloadLocked failed")
		}
		conn.mu.Unlock()
		tl.incoming <- conn

		if err := ln.Close(); err != nil {
			t.Fatalf("listener.Close: %v", err)
		}
		assertDrained(t, "tunnelListener.Close", conn)
	})
}
