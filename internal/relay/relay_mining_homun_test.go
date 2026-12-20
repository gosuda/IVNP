package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sched"
)

type scriptedConn struct {
	mu          sync.Mutex
	readChunks  [][]byte
	readErr     error
	readErrAt   int
	reads       int
	written     bytes.Buffer
	writeErr    error
	writeErrAt  int
	writes      int
	shortDelta  int
	closed      bool
	writeClosed bool
	hasCW       bool
	deadlineErr error
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.readErr != nil && c.reads >= c.readErrAt {
		return 0, c.readErr
	}
	if len(c.readChunks) == 0 {
		return 0, io.EOF
	}
	chunk := c.readChunks[0]
	n := copy(p, chunk)
	if n == len(chunk) {
		c.readChunks = c.readChunks[1:]
	} else {
		c.readChunks[0] = chunk[n:]
	}
	c.reads++
	return n, nil
}

func (c *scriptedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.writeClosed {
		return 0, net.ErrClosed
	}
	if c.writeErr != nil && c.writes >= c.writeErrAt {
		return 0, c.writeErr
	}
	c.writes++
	if c.shortDelta != 0 {
		return len(p) + c.shortDelta, nil
	}
	return c.written.Write(p)
}

func (c *scriptedConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func (c *scriptedConn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeClosed = true
	return nil
}

func (c *scriptedConn) LocalAddr() net.Addr              { return dummyAddr{} }
func (c *scriptedConn) RemoteAddr() net.Addr             { return dummyAddr{} }
func (c *scriptedConn) SetDeadline(time.Time) error      { return c.deadlineErr }
func (c *scriptedConn) SetReadDeadline(time.Time) error  { return c.deadlineErr }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return c.deadlineErr }

func TestMiningRelaySwallowsWrappedNetErrClosedOnSecondDirection(t *testing.T) {
	// On a full-duplex CloseWrite-capable connection, direction 0 finishing with EOF
	// calls CloseWrite() on right (NOT Close()), so right.Read MUST NOT fail with
	// a spurious net.ErrClosed. If right.Read fails with a real error wrapping net.ErrClosed
	// (e.g., remote reset/closed error), Bidirectional silently swallows it and returns nil!
	homun.Check(t, func(t *homun.T) {
		firstDir := t.Draw("first_dir", gen.IntRange(0, 1))
		leftPayload := t.Draw("left_payload", gen.Bytes(1, 32))
		rightPayload := t.Draw("right_payload", gen.Bytes(1, 32))
		wrappedErr := fmt.Errorf("upstream read failed unexpectedly: %w", net.ErrClosed)

		var gotErr error
		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(ctx context.Context) {
			left := &scriptedConn{readChunks: [][]byte{leftPayload}}
			right := &scriptedConn{readChunks: [][]byte{rightPayload}}
			if firstDir == 0 {
				right.readErr = wrappedErr
				right.readErrAt = 1
			} else {
				left.readErr = wrappedErr
				left.readErrAt = 1
			}
			gotErr = Bidirectional(left, right, nil)
		})
		if gotErr == nil {
			t.Fatalf("Bidirectional swallowed real second-direction error %v on CloseWrite-capable conn and returned nil", wrappedErr)
		}
	}, homun.WithWorkers(1), homun.WithChecks(40))
}

func TestMiningRelaySchedHalfCloseAndErrorRaces(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		leftErr := t.Draw("left_err", gen.Bool())
		rightErr := t.Draw("right_err", gen.Bool())
		leftData := t.Draw("left_data", gen.Bytes(0, 64))
		rightData := t.Draw("right_data", gen.Bytes(0, 64))
		leftPanic := t.Draw("left_panic", gen.Chance(1, 8))
		recoverNil := t.Draw("recover_nil", gen.Bool())
		customErr := errors.New("boom")

		var gotErr error
		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(ctx context.Context) {
			left := &scriptedConn{}
			right := &scriptedConn{}
			if len(leftData) > 0 {
				left.readChunks = [][]byte{leftData}
			}
			if len(rightData) > 0 {
				right.readChunks = [][]byte{rightData}
			}
			if leftErr {
				left.readErr = customErr
				left.readErrAt = 0
			}
			if rightErr {
				right.readErr = customErr
				right.readErrAt = 0
			}
			var src io.Reader = left
			if leftPanic {
				src = panicReadReader{writeBytes: []byte("secret")}
			}
			var rec func(any) error
			if !recoverNil {
				rec = func(v any) error { return fmt.Errorf("recovered: %v", v) }
			}
			gotErr = BidirectionalContained(left, right, src, rec)
		})

		if leftPanic && gotErr == nil {
			t.Fatalf("expected error on panic")
		}
		if (leftErr || rightErr) && gotErr == nil {
			t.Fatalf("expected error when side errors (leftErr=%t rightErr=%t)", leftErr, rightErr)
		}
		if !leftPanic && !leftErr && !rightErr && gotErr != nil {
			t.Fatalf("unexpected error on clean duplex EOF: %v", gotErr)
		}
	}, homun.WithWorkers(1), homun.WithChecks(100), homun.WithSwarm())
}

var errInfiniteLoopDetected = errors.New("infinite loop detected")

type negReadReader struct {
	calls atomic.Int32
}

func (r *negReadReader) Read([]byte) (int, error) {
	if r.calls.Add(1) > 10 {
		return 0, errInfiniteLoopDetected
	}
	return -1, nil
}

func TestMiningRelayNegativeReadReturn(t *testing.T) {
	t.Parallel()
	var dst plainWriter
	_, err := copyStream(&dst, &negReadReader{}, &buffers)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestMiningRelayNilRecoverCallbackStillErrors(t *testing.T) {
	t.Parallel()
	left := &scriptedConn{}
	right := &scriptedConn{}
	err := BidirectionalContained(left, right, panicReadReader{writeBytes: []byte("secret")}, func(any) error { return nil })
	if !errors.Is(err, ErrRecoveredPanic) {
		t.Fatalf("BidirectionalContained err = %v, want ErrRecoveredPanic", err)
	}
}
