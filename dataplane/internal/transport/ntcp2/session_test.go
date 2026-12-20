package ntcp2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/cryptography"
)

func TestSessionBidirectionalFrames(t *testing.T) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	leftSend, _ := NewDirection(key, sipKey, sipIV)
	leftReceive, _ := NewDirection(key, sipKey, sipIV)
	rightSend, _ := NewDirection(key, sipKey, sipIV)
	rightReceive, _ := NewDirection(key, sipKey, sipIV)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	client := NewSession(left, leftSend, leftReceive)
	server := NewSession(right, rightSend, rightReceive)
	done := make(chan error, 1)
	go func() { done <- client.Write([]byte("hello")) }()
	got, err := server.Read(make([]byte, 5))
	if err != nil || !bytes.Equal(got, []byte("hello")) {
		t.Fatalf("server read=%q err=%v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSessionCloseReleasesDirections(t *testing.T) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	send, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	receive, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	session := NewSession(left, send, receive)
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	sessionCloseReleasesDirectionsRejected := !send.released || !receive.released || send.sip != (SipState{}) || receive.sip != (SipState{}) || send.nonceBuf != [cryptography.ChaChaNonceSize]byte{}
	if !sessionCloseReleasesDirectionsRejected {
		sessionCloseReleasesDirectionsRejected = receive.nonceBuf != [cryptography.ChaChaNonceSize]byte{}
	}
	if sessionCloseReleasesDirectionsRejected {
		t.Fatal("session close retained directional state")
	}
	if err := session.Write(nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v", err)
	}
}

func TestSessionConcurrentReadIsRaceFreeAndNilConnSafe(t *testing.T) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	leftSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	leftReceive, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	rightSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	rightReceive, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	client := NewSession(left, leftSend, leftReceive)
	server := NewSession(right, rightSend, rightReceive)
	defer client.Close()
	defer server.Close()

	const totalFrames = 32
	expected := make(map[string]bool, totalFrames)
	for i := range totalFrames {
		expected[fmt.Sprintf("frame-%02d", i)] = true
	}

	var mu sync.Mutex
	got := make(map[string]bool, totalFrames)
	var readers sync.WaitGroup
	errCh := make(chan error, 4)
	for range 2 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			buf := make([]byte, 32)
			for range totalFrames / 2 {
				plain, readErr := server.Read(buf)
				if readErr != nil {
					errCh <- readErr
					return
				}
				mu.Lock()
				got[string(plain)] = true
				mu.Unlock()
			}
		}()
	}

	for i := range totalFrames {
		if writeErr := client.Write([]byte(fmt.Sprintf("frame-%02d", i))); writeErr != nil {
			t.Fatalf("Write(%d): %v", i, writeErr)
		}
	}
	readers.Wait()
	close(errCh)
	for readErr := range errCh {
		t.Fatalf("concurrent Read error: %v", readErr)
	}
	if len(got) != len(expected) {
		t.Fatalf("received %d distinct frames, want %d", len(got), len(expected))
	}

	// Nil conn guards in Write, Read, and Close must never panic.
	nilSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	nilRecv, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	nilSess := NewSession(nil, nilSend, nilRecv)
	if err := nilSess.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write(nil conn) = %v, want net.ErrClosed", err)
	}
	if _, err := nilSess.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read(nil conn) = %v, want net.ErrClosed", err)
	}
	if err := nilSess.Close(); err != nil {
		t.Fatalf("Close(nil conn) = %v, want nil", err)
	}
	if !nilSend.released || !nilRecv.released {
		t.Fatal("Close(nil conn) did not release directions")
	}
}

func TestSessionWriteInPlaceAndReadFrameInPlaceRoundTrip(t *testing.T) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	for i := range key {
		key[i] = byte(i + 1)
	}
	leftSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	leftRecv, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	rightSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	rightRecv, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	client := NewSession(left, leftSend, leftRecv)
	server := NewSession(right, rightSend, rightRecv)
	defer client.Close()
	defer server.Close()

	payload := bytes.Repeat([]byte("ntcp2-inplace-"), 100)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		wireBuf := make([]byte, FrameLengthLen+len(payload)+FrameTagLen)
		copy(wireBuf[FrameLengthLen:], payload)
		done <- client.WriteInPlaceContext(ctx, wireBuf, len(payload))
	}()

	// Full MaxEncryptedFrame buffer exercises the in-place zero-pool ReadFrame path.
	recvBuf := make([]byte, MaxEncryptedFrame)
	got, err := server.Read(recvBuf)
	if err != nil {
		t.Fatalf("Read(MaxEncryptedFrame): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("in-place Read mismatch: len=%d want=%d", len(got), len(payload))
	}
	if err := <-done; err != nil {
		t.Fatalf("WriteInPlaceContext: %v", err)
	}
}

type discardNetConn struct{}

func (discardNetConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (discardNetConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardNetConn) Close() error                     { return nil }
func (discardNetConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (discardNetConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (discardNetConn) SetDeadline(time.Time) error      { return nil }
func (discardNetConn) SetReadDeadline(time.Time) error  { return nil }
func (discardNetConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkSessionWriteInPlaceContext(b *testing.B) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	send, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		b.Fatal(err)
	}
	sess := NewSession(discardNetConn{}, send, nil)
	defer sess.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const plainLen = 1024
	buf := make([]byte, FrameLengthLen+plainLen+FrameTagLen)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := sess.WriteInPlaceContext(ctx, buf, plainLen); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDirectionReadFrameInPlace(b *testing.B) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	sender, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		b.Fatal(err)
	}
	receiver, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		b.Fatal(err)
	}
	const plainLen = 1024
	plain := make([]byte, plainLen)
	wireBuf := make([]byte, FrameLengthLen+plainLen+FrameTagLen)
	dst := make([]byte, MaxEncryptedFrame)
	var reader bytes.Reader
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		encoded, err := sender.SealTo(wireBuf, plain)
		if err != nil {
			b.Fatal(err)
		}
		reader.Reset(encoded)
		if _, err := receiver.ReadFrame(&reader, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSessionCloseWritesSealsWritesAndPreservesReadHalf(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
		for i := range key {
			key[i] = byte(i + 7)
		}
		leftSend, err := NewDirection(key, sipKey, sipIV)
		if err != nil {
			t.Fatal(err)
		}
		leftRecv, err := NewDirection(key, sipKey, sipIV)
		if err != nil {
			t.Fatal(err)
		}
		rightSend, err := NewDirection(key, sipKey, sipIV)
		if err != nil {
			t.Fatal(err)
		}
		rightRecv, err := NewDirection(key, sipKey, sipIV)
		if err != nil {
			t.Fatal(err)
		}
		left, right := net.Pipe()
		client := NewSession(left, leftSend, leftRecv)
		server := NewSession(right, rightSend, rightRecv)
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})

		// First exercise the writeQueue contention window: fill the ring so
		// WriteInPlaceContext parks on notFull, then verify CloseWrites seals
		// writes, transmits term strictly last, and wakes queued writers.
		queuedCtx, cancelQueued := context.WithCancel(t.Context())
		defer cancelQueued()
		queuedFrame := make([]byte, FrameLengthLen+8+FrameTagLen)
		queuedDone := make(chan error, 1)
		go func() {
			queuedDone <- client.WriteInPlaceContext(queuedCtx, queuedFrame, 8)
		}()
		synctest.Wait()

		term := [BlockHeaderLen + 9]byte{BlockTermination, 0, 9}
		closeWritesDone := make(chan error, 1)
		go func() {
			closeWritesDone <- client.CloseWrites(term[:])
		}()
		synctest.Wait()

		// Drain whichever frames arrive on server until we observe term.
		gotTermCh := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 64)
			for {
				got, readErr := server.Read(buf)
				if readErr != nil {
					return
				}
				if bytes.Equal(got, term[:]) {
					gotTermCh <- bytes.Clone(got)
					return
				}
			}
		}()
		if err := <-closeWritesDone; err != nil {
			t.Fatalf("CloseWrites: %v", err)
		}
		<-gotTermCh
		qErr := <-queuedDone
		if qErr != nil && !errors.Is(qErr, ErrWriteClosed) {
			t.Fatalf("concurrent WriteInPlaceContext = %v, want nil or ErrWriteClosed", qErr)
		}

		// All write entrypoints must return ErrWriteClosed; duplicate CloseWrites is idempotent.
		if err := client.Write([]byte("after")); !errors.Is(err, ErrWriteClosed) {
			t.Fatalf("Write after CloseWrites = %v, want ErrWriteClosed", err)
		}
		if err := client.WriteInPlace(make([]byte, FrameLengthLen+5+FrameTagLen), 5); !errors.Is(err, ErrWriteClosed) {
			t.Fatalf("WriteInPlace after CloseWrites = %v, want ErrWriteClosed", err)
		}
		if err := client.WriteInPlaceContext(queuedCtx, make([]byte, FrameLengthLen+5+FrameTagLen), 5); !errors.Is(err, ErrWriteClosed) {
			t.Fatalf("WriteInPlaceContext after CloseWrites = %v, want ErrWriteClosed", err)
		}
		if err := client.CloseWrites(term[:]); !errors.Is(err, ErrWriteClosed) {
			t.Fatalf("duplicate CloseWrites = %v, want ErrWriteClosed", err)
		}

		// CloseWrites on an already-closed session must return net.ErrClosed and must
		// NOT flip writeClosedFlag to report ErrWriteClosed instead of net.ErrClosed.
		sendClosed, err := NewDirection(key, sipKey, sipIV)
		if err != nil {
			t.Fatal(err)
		}
		closedSess := NewSession(discardNetConn{}, sendClosed, nil)
		if err := closedSess.Close(); err != nil {
			t.Fatalf("closedSess.Close: %v", err)
		}
		if err := closedSess.CloseWrites(term[:]); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("CloseWrites on closed session = %v, want net.ErrClosed", err)
		}
		if err := closedSess.Write([]byte("after-close")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after Close+CloseWrites = %v, want net.ErrClosed", err)
		}

		// Read half must remain open so peer frames drain cleanly after CloseWrites.
		drainPayload := []byte("peer-drain-after-closewrites")
		srvWriteDone := make(chan error, 1)
		go func() {
			srvWriteDone <- server.Write(drainPayload)
		}()
		gotDrain, err := client.Read(make([]byte, 64))
		if err != nil {
			t.Fatalf("client.Read after CloseWrites: %v", err)
		}
		if !bytes.Equal(gotDrain, drainPayload) {
			t.Fatalf("client.Read = %q, want %q", gotDrain, drainPayload)
		}
		if err := <-srvWriteDone; err != nil {
			t.Fatalf("server.Write after client CloseWrites: %v", err)
		}

		// Deterministic writeClosedFlag check: caller sees ErrWriteClosed immediately
		// without spawning writeLoop.
		send2, err := NewDirection(key, sipKey, sipIV)
		if err != nil {
			t.Fatal(err)
		}
		sess2 := NewSession(discardNetConn{}, send2, nil)
		t.Cleanup(func() { _ = sess2.Close() })
		sess2.writeQueue.mu.Lock()
		sess2.writeQueue.writeClosed = true
		sess2.writeQueue.mu.Unlock()
		sess2.writeClosedFlag.Store(true)
		if err := sess2.WriteInPlaceContext(queuedCtx, make([]byte, FrameLengthLen+8+FrameTagLen), 8); !errors.Is(err, ErrWriteClosed) {
			t.Fatalf("post-writeClosed WriteInPlaceContext = %v, want ErrWriteClosed", err)
		}
		sess2.writeQueue.mu.Lock()
		loopStarted := sess2.writeQueue.writeLoopDone != nil
		sess2.writeQueue.mu.Unlock()
		if loopStarted {
			t.Fatal("WriteInPlaceContext spawned writeLoop after writeClosedFlag was set")
		}
	})
}

func TestSessionConcurrentSmallSyncWritesExceedBatchWaiters(t *testing.T) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	leftSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	rightReceive, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	client := NewSession(left, leftSend, nil)
	server := NewSession(right, nil, rightReceive)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	// 48 concurrent 50-byte synchronous writes exceed fixed batchWaiters (33)
	// while remaining well under writeBatchBufBytes (32 KiB).
	const total = 48
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		for range total {
			got, readErr := server.Read(buf)
			if readErr != nil {
				readDone <- readErr
				return
			}
			if len(got) != 50 {
				readDone <- fmt.Errorf("unexpected payload length %d", len(got))
				return
			}
		}
		readDone <- nil
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, total)
	payload := bytes.Repeat([]byte{'a'}, 50)
	for range total {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if writeErr := client.Write(payload); writeErr != nil {
				errCh <- writeErr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for writeErr := range errCh {
		t.Fatalf("concurrent small sync Write failed: %v", writeErr)
	}
	if readErr := <-readDone; readErr != nil {
		t.Fatalf("server.Read failed: %v", readErr)
	}
}
