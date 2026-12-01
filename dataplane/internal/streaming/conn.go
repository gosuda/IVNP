package streaming

import (
	"cmp"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const DefaultWriteQueue = 16

var (
	minDeadlineTime = time.Unix(0, math.MinInt64/2)
	maxDeadlineTime = time.Unix(0, math.MaxInt64/2)
)

// ByteStream represents the underlying transport for a streaming connection.
type ByteStream interface {
	io.Reader
	io.Writer
	io.Closer
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type writeDeadlineSnapshot struct {
	changed    chan struct{}
	deadlineNs int64
}

// Conn wraps a ByteStream as a net.Conn with bounded write queuing and state tracking.
//
// Lock hierarchy: readMu -> deadlineMu; stateMu is independent and never held
// alongside readMu or deadlineMu.
type Conn struct {
	stream        ByteStream
	closeErr      error
	writes        chan *writeRequest
	done          chan struct{}
	writeDeadline atomic.Pointer[writeDeadlineSnapshot]
	// +checklocks:deadlineMu
	activeRequest *writeRequest
	requestPool   sync.Pool

	// +checklocks:deadlineMu
	readDeadlineNs int64
	// +checklocks:deadlineMu
	activeWriteDeadlineNs int64
	writeDeadlineNs       atomic.Int64

	once sync.Once
	// +checklocks:deadlineMu
	writeActive bool

	// readMu serializes Read calls and precedes deadlineMu.
	readMu     sync.Mutex
	deadlineMu sync.Mutex
	stateMu    sync.Mutex

	// +checklocks:stateMu
	state State
}

type writeRequest struct {
	data            []byte
	result          chan writeResult
	deadlineNs      int64
	refs            atomic.Int32
	canceled        atomic.Bool
	active          atomic.Bool
	deadlineApplied atomic.Bool
}

type writeResult struct {
	n   int
	err error
}

// NewConn constructs a Conn wrapping the given ByteStream and initial State.
func NewConn(stream ByteStream, state State, queueSize ...int) *Conn {
	size := DefaultWriteQueue
	if len(queueSize) > 0 && queueSize[0] > 0 {
		size = queueSize[0]
	}
	conn := &Conn{
		stream: stream,
		writes: make(chan *writeRequest, size),
		done:   make(chan struct{}),
		state:  state,
	}
	conn.writeDeadline.Store(&writeDeadlineSnapshot{changed: make(chan struct{})})
	go conn.writeLoop()
	return conn
}

// State returns a snapshot of the current streaming connection state.
func (c *Conn) State() State {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.state
}

// OnPacket processes an incoming streaming packet and transitions the connection state.
func (c *Conn) OnPacket(packet Packet) Action {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.state.OnPacket(packet)
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.isClosed() {
		return 0, net.ErrClosed
	}
	if err := c.applyReadDeadline(); err != nil {
		return 0, err
	}
	n, err := c.stream.Read(p)
	if err != nil && c.isClosed() {
		return n, net.ErrClosed
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		if c.isClosed() {
			return 0, net.ErrClosed
		}
		return 0, nil
	}
	if c.isClosed() {
		return 0, net.ErrClosed
	}

	request := c.acquireWriteRequest(p, c.writeDeadlineNs.Load())
	defer c.releaseWriteRequest(request)
	if err := c.enqueue(request); err != nil {
		c.releaseWriteRequest(request)
		return 0, err
	}
	return c.awaitWrite(request)
}

func (c *Conn) acquireWriteRequest(p []byte, deadlineNs int64) *writeRequest {
	request, _ := c.requestPool.Get().(*writeRequest)
	if request == nil {
		request = &writeRequest{result: make(chan writeResult, 1)}
	}
	select {
	case <-request.result:
	default:
	}
	request.data = p
	request.deadlineNs = deadlineNs
	request.refs.Store(2)
	request.canceled.Store(false)
	request.active.Store(false)
	request.deadlineApplied.Store(false)
	return request
}

func (c *Conn) releaseWriteRequest(request *writeRequest) {
	if request.refs.Add(-1) == 0 {
		request.data = nil
		c.requestPool.Put(request)
	}
}

func (c *Conn) enqueue(request *writeRequest) error {
	if c.writeDeadlineNs.Load() == 0 {
		select {
		case c.writes <- request:
			return nil
		case <-c.done:
			return net.ErrClosed
		default:
		}
	}
	for {
		deadlineNs, changed := c.currentWriteDeadlineState()
		if deadlineNs != 0 && time.Now().UnixNano() >= deadlineNs {
			return timeoutError{}
		}
		timer, timeout := deadlineTimer(deadlineNs)
		select {
		case c.writes <- request:
			if timer != nil {
				timer.Stop()
			}
			return nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return net.ErrClosed
		case <-timeout:
			return timeoutError{}
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *Conn) awaitWrite(request *writeRequest) (int, error) {
	for {
		deadlineNs, changed := c.currentWriteDeadlineState()
		if deadlineNs != 0 && time.Now().UnixNano() >= deadlineNs {
			select {
			case result := <-request.result:
				return c.normalizeWriteResult(request, result)
			default:
			}
			request.deadlineApplied.Store(true)
			request.canceled.Store(true)
			if request.active.Load() {
				result := <-request.result
				return c.normalizeWriteResult(request, result)
			}
			return 0, timeoutError{}
		}
		timer, timeout := deadlineTimer(deadlineNs)
		select {
		case result := <-request.result:
			if timer != nil {
				timer.Stop()
			}
			return c.normalizeWriteResult(request, result)
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			request.canceled.Store(true)
			if request.active.Load() {
				result := <-request.result
				return c.normalizeWriteResult(request, result)
			}
			return 0, net.ErrClosed
		case <-timeout:
			request.deadlineApplied.Store(true)
			request.canceled.Store(true)
			if request.active.Load() {
				result := <-request.result
				return c.normalizeWriteResult(request, result)
			}
			return 0, timeoutError{}
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *Conn) writeLoop() {
	for {
		select {
		case <-c.done:
			c.failQueuedWrites()
			return
		case request := <-c.writes:
			c.processWriteRequest(request)
		}
	}
}

func (c *Conn) processWriteRequest(request *writeRequest) {
	defer c.releaseWriteRequest(request)
	// Once a request leaves the queue its caller must wait for this
	// worker's result, even if Close or its deadline races dequeue.
	request.active.Store(true)
	if request.canceled.Load() {
		if c.isClosed() {
			request.result <- writeResult{err: net.ErrClosed}
		} else {
			request.result <- writeResult{err: timeoutError{}}
		}
		return
	}
	if c.isClosed() {
		request.result <- writeResult{err: net.ErrClosed}
		return
	}
	if err := c.beginWrite(request); err != nil {
		request.result <- writeResult{err: err}
		return
	}
	n, err := c.stream.Write(request.data)
	activeDeadlineNs := c.endWrite()
	deadlineFailure := err != nil && activeDeadlineNs != 0
	if deadlineFailure && (deadlineExpired(activeDeadlineNs) || c.isClosed()) {
		// A deadline installed on an already-active request remains
		// its outcome if Close races the underlying stream's wake-up.
		err = timeoutError{}
	} else if err != nil && c.isClosed() && !isTimeoutError(err) {
		err = net.ErrClosed
	}
	request.result <- writeResult{n: n, err: err}
}

func (c *Conn) failQueuedWrites() {
	for {
		select {
		case request := <-c.writes:
			request.result <- writeResult{err: net.ErrClosed}
			c.releaseWriteRequest(request)
		default:
			return
		}
	}
}

func (c *Conn) Close() error {
	called := false
	c.once.Do(func() {
		called = true
		close(c.done)
		c.stateMu.Lock()
		if c.state.Status != Reset {
			c.state.Status = Closed
		}
		c.stateMu.Unlock()
		c.closeErr = c.stream.Close()
	})
	if !called {
		return net.ErrClosed
	}
	return c.closeErr
}

func (c *Conn) LocalAddr() net.Addr {
	if stream, ok := c.stream.(interface{ LocalAddr() net.Addr }); ok {
		return stream.LocalAddr()
	}
	return streamAddr("stream")
}

func (c *Conn) RemoteAddr() net.Addr {
	if stream, ok := c.stream.(interface{ RemoteAddr() net.Addr }); ok {
		return stream.RemoteAddr()
	}
	return streamAddr("stream")
}

func (c *Conn) SetDeadline(deadline time.Time) error {
	deadlineNs := deadlineToNanos(deadline)
	c.deadlineMu.Lock()
	c.readDeadlineNs = deadlineNs
	c.updateWriteDeadlineLocked(deadlineNs)
	readErr := c.stream.SetReadDeadline(deadline)
	var writeErr error
	if c.writeActive {
		c.activeWriteDeadlineNs = deadlineNs
		c.activeRequest.deadlineApplied.Store(true)
		writeErr = c.stream.SetWriteDeadline(deadline)
	}
	c.deadlineMu.Unlock()
	return errors.Join(readErr, writeErr)
}

func (c *Conn) SetReadDeadline(deadline time.Time) error {
	deadlineNs := deadlineToNanos(deadline)
	c.deadlineMu.Lock()
	c.readDeadlineNs = deadlineNs
	err := c.stream.SetReadDeadline(deadline)
	c.deadlineMu.Unlock()
	return err
}

func (c *Conn) SetWriteDeadline(deadline time.Time) error {
	deadlineNs := deadlineToNanos(deadline)
	c.deadlineMu.Lock()
	c.updateWriteDeadlineLocked(deadlineNs)
	var err error
	if c.writeActive {
		c.activeWriteDeadlineNs = deadlineNs
		c.activeRequest.deadlineApplied.Store(true)
		err = c.stream.SetWriteDeadline(deadline)
	}
	c.deadlineMu.Unlock()
	return err
}

// +checklocks:c.deadlineMu
func (c *Conn) updateWriteDeadlineLocked(deadlineNs int64) {
	prev := c.writeDeadline.Load()
	if prev != nil && prev.deadlineNs == deadlineNs {
		return
	}
	c.writeDeadlineNs.Store(deadlineNs)
	next := &writeDeadlineSnapshot{
		changed:    make(chan struct{}),
		deadlineNs: deadlineNs,
	}
	c.writeDeadline.Store(next)
	if prev != nil && prev.changed != nil {
		close(prev.changed)
	}
}

func (c *Conn) currentWriteDeadlineState() (int64, <-chan struct{}) {
	snap := c.writeDeadline.Load()
	return snap.deadlineNs, snap.changed
}

// +checklocks:c.readMu
// +checklocksexclude:c.deadlineMu
// +checklocksexclude:c.stateMu
func (c *Conn) applyReadDeadline() error {
	c.deadlineMu.Lock()
	err := c.stream.SetReadDeadline(nanosToDeadline(c.readDeadlineNs))
	c.deadlineMu.Unlock()
	return err
}

// +checklocksexclude:c.readMu
// +checklocksexclude:c.deadlineMu
// +checklocksexclude:c.stateMu
func (c *Conn) beginWrite(request *writeRequest) error {
	c.deadlineMu.Lock()
	deadlineNs := c.writeDeadlineNs.Load()
	if deadlineNs != 0 {
		request.deadlineApplied.Store(true)
	}
	c.writeActive, c.activeWriteDeadlineNs, c.activeRequest = true, deadlineNs, request
	err := c.stream.SetWriteDeadline(nanosToDeadline(deadlineNs))
	if err != nil {
		c.writeActive = false
		c.activeWriteDeadlineNs = 0
		c.activeRequest = nil
	}
	c.deadlineMu.Unlock()
	return err
}

// +checklocksexclude:c.readMu
// +checklocksexclude:c.deadlineMu
// +checklocksexclude:c.stateMu
func (c *Conn) endWrite() int64 {
	c.deadlineMu.Lock()
	deadlineNs := cmp.Or(c.activeWriteDeadlineNs, c.writeDeadlineNs.Load())
	c.writeActive = false
	c.activeWriteDeadlineNs = 0
	c.activeRequest = nil
	c.deadlineMu.Unlock()
	return deadlineNs
}

func (c *Conn) normalizeWriteResult(request *writeRequest, result writeResult) (int, error) {
	if c.isClosed() && isTimeoutError(result.err) && request.deadlineNs == 0 && !request.deadlineApplied.Load() {
		return result.n, net.ErrClosed
	}
	return result.n, result.err
}

func isTimeoutError(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

func deadlineExpired(deadlineNs int64) bool {
	// Timers can wake the writer that observes closure a scheduling quantum
	// after the caller whose matching deadline has already expired. Preserve
	// the deadline result at that boundary instead of changing it to closed.
	if deadlineNs == 0 {
		return false
	}
	nowNs := time.Now().UnixNano()
	return deadlineNs <= nowNs || time.Duration(deadlineNs-nowNs) <= time.Millisecond
}

func (c *Conn) isClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func deadlineTimer(deadlineNs int64) (*time.Timer, <-chan time.Time) {
	if deadlineNs == 0 {
		return nil, nil
	}
	nowNs := time.Now().UnixNano()
	var d time.Duration
	if deadlineNs > nowNs {
		d = time.Duration(deadlineNs - nowNs)
	}
	timer := time.NewTimer(d)
	return timer, timer.C
}

func deadlineToNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	if t.Before(minDeadlineTime) {
		return 1
	}
	if t.After(maxDeadlineTime) {
		return math.MaxInt64 / 2
	}
	ns := t.UnixNano()
	if ns == 0 {
		return 1
	}
	return ns
}

func nanosToDeadline(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type streamAddr string

func (a streamAddr) Network() string { return "stream" }
func (a streamAddr) String() string  { return string(a) }
