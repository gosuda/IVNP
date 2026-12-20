package ntcp2

import (
	"bufio"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/internal/wire"
)

// ErrWriteClosed is returned strictly before writing any bytes when outbound
// writes on an NTCP2 session have been sealed (for example, during crossed-dial
// draining while the read half remains open).
var ErrWriteClosed = errors.New("ntcp2: session writes closed")

const (
	sessionReadBufferSize = 64 * 1024
	writeQueueCap         = 32
	writeQueueMaxBytes    = 256 << 10
	writeBatchBufBytes    = 32 << 10
)

const (
	reqEmpty uint8 = iota
	reqQueued
	reqSealing
	reqCancelled
)

type ntcp2WriteReq struct {
	lease        *pool.Lease
	frame        []byte
	waiter       chan error
	seq          uint64
	plaintextLen int
	wireLen      int
	inPlace      bool
	state        uint8
}

type ntcp2WriteQueue struct {
	mu sync.Mutex
	// +checklocks:mu
	ring [writeQueueCap]ntcp2WriteReq
	// +checklocks:mu
	finalReq ntcp2WriteReq
	// +checklocks:mu
	head int
	// +checklocks:mu
	count int
	// +checklocks:mu
	pendingBytes int
	// +checklocks:mu
	nextSeq uint64
	// +checklocks:mu
	writeLoopDone chan struct{}
	// +checklocks:mu
	writeErr error
	// +checklocks:mu
	writeLoopStarted bool
	// +checklocks:mu
	writeClosed bool
	// +checklocks:mu
	hasFinalReq bool
	// +checklocks:mu
	closed bool

	notify  chan struct{}
	notFull chan struct{}
}

// Session manages an established NTCP2 connection with directional encryption states.
//
// Lock hierarchy: writeQueue.mu and readMu are independent leaf locks.
// send is owned exclusively by writeLoop until writeLoopDone closes, then
// released by Close after joining writeLoopDone.
type Session struct {
	conn net.Conn
	// +checklocks:readMu
	reader *bufio.Reader
	send   *Direction
	// +checklocks:readMu
	receive *Direction

	writeQueue      ntcp2WriteQueue
	closeCh         chan struct{}
	writeStop       chan struct{}
	syncWaiter      chan error
	syncWaiterInUse atomic.Bool

	readMu          sync.Mutex
	closeOnce       sync.Once
	writeStopOnce   sync.Once
	hasSend         bool
	closedFlag      atomic.Bool
	writeClosedFlag atomic.Bool
}

func NewSession(conn net.Conn, send, receive *Direction) *Session {
	var reader *bufio.Reader
	if conn != nil && receive != nil {
		reader = bufio.NewReaderSize(conn, sessionReadBufferSize)
	}
	return &Session{
		conn:    conn,
		reader:  reader,
		send:    send,
		receive: receive,
		hasSend: send != nil,
		writeQueue: ntcp2WriteQueue{
			notify:  make(chan struct{}, 1),
			notFull: make(chan struct{}, 1),
		},
		closeCh:    make(chan struct{}),
		writeStop:  make(chan struct{}),
		syncWaiter: make(chan error, 1),
	}
}

func (s *Session) acquireWriteWaiter() (chan error, bool) {
	if s.syncWaiter != nil && !s.syncWaiterInUse.Swap(true) {
		select {
		case <-s.syncWaiter:
		default:
		}
		return s.syncWaiter, true
	}
	return make(chan error, 1), false
}

func (s *Session) releaseWriteWaiter(ch chan error, inline bool) {
	if !inline || ch == nil {
		return
	}
	select {
	case <-ch:
	default:
	}
	s.syncWaiterInUse.Store(false)
}

func (s *Session) Conn() net.Conn { return s.conn }

// Closed reports whether Close has been initiated on this session.
func (s *Session) Closed() bool {
	if s == nil {
		return true
	}
	return s.closedFlag.Load()
}

func (s *Session) closeWriteStop() {
	s.writeStopOnce.Do(func() { close(s.writeStop) })
}

func (s *Session) signalNotify() {
	select {
	case s.writeQueue.notify <- struct{}{}:
	default:
	}
}

func (s *Session) signalNotFull() {
	select {
	case s.writeQueue.notFull <- struct{}{}:
	default:
	}
}

// +checklocks:s.writeQueue.mu
func (s *Session) closedWriteErrLocked() error {
	if s.writeQueue.closed || s.closedFlag.Load() {
		return net.ErrClosed
	}
	if s.writeQueue.writeErr != nil {
		return s.writeQueue.writeErr
	}
	return ErrWriteClosed
}

// +checklocksexclude:s.writeQueue.mu
func (s *Session) closedWriteErr() error {
	if s.closedFlag.Load() {
		return net.ErrClosed
	}
	s.writeQueue.mu.Lock()
	err := s.closedWriteErrLocked()
	s.writeQueue.mu.Unlock()
	return err
}

// +checklocks:s.writeQueue.mu
func (s *Session) ensureWriteLoopLocked() chan struct{} {
	if !s.writeQueue.writeLoopStarted {
		s.writeQueue.writeLoopStarted = true
		done := make(chan struct{})
		s.writeQueue.writeLoopDone = done
		go s.writeLoop(done)
	}
	return s.writeQueue.writeLoopDone
}

// CloseWrites atomically seals outbound writes against subsequent callers and
// transmits finalPlaintext (such as a BlockTermination frame) as the final
// outbound NTCP2 frame while keeping the read half open for crossed-dial drain.
//
// +checklocksexclude:s.writeQueue.mu
func (s *Session) CloseWrites(finalPlaintext []byte) error {
	if s == nil || s.conn == nil || !s.hasSend || s.closedFlag.Load() {
		return net.ErrClosed
	}
	if len(finalPlaintext) > MaxPlaintextFrame {
		return ErrFrameTooLarge
	}
	q := &s.writeQueue
	q.mu.Lock()
	if q.closed || s.closedFlag.Load() {
		q.mu.Unlock()
		return net.ErrClosed
	}
	if q.writeClosed {
		err := s.closedWriteErrLocked()
		q.mu.Unlock()
		return err
	}
	q.writeClosed = true
	s.writeClosedFlag.Store(true)
	s.signalNotFull()
	if !q.writeLoopStarted && q.count == 0 && len(finalPlaintext) == 0 {
		q.mu.Unlock()
		s.closeWriteStop()
		return nil
	}
	waiter, inlineWaiter := s.acquireWriteWaiter()
	wireLen := 0
	if len(finalPlaintext) > 0 {
		wireLen = FrameLengthLen + len(finalPlaintext) + FrameTagLen
	}
	q.nextSeq++
	q.finalReq = ntcp2WriteReq{
		frame:        finalPlaintext,
		waiter:       waiter,
		seq:          q.nextSeq,
		plaintextLen: len(finalPlaintext),
		wireLen:      wireLen,
		inPlace:      false,
		state:        reqQueued,
	}
	q.hasFinalReq = true
	done := s.ensureWriteLoopLocked()
	q.mu.Unlock()
	s.signalNotify()

	var err error
	select {
	case err = <-waiter:
	case <-done:
		select {
		case err = <-waiter:
		default:
			err = s.closedWriteErr()
		}
	}
	s.releaseWriteWaiter(waiter, inlineWaiter)
	return err
}

// +checklocksexclude:s.writeQueue.mu
func (s *Session) Write(plaintext []byte) error {
	if s == nil || s.conn == nil || !s.hasSend {
		return net.ErrClosed
	}
	if len(plaintext) > MaxPlaintextFrame {
		return ErrFrameTooLarge
	}
	if s.closedFlag.Load() {
		return net.ErrClosed
	}
	if s.writeClosedFlag.Load() {
		return s.closedWriteErr()
	}
	return s.enqueueSync(context.Background(), plaintext, len(plaintext), false)
}

// WriteInPlace encrypts plaintext already placed at
// frame[FrameLengthLen : FrameLengthLen+plaintextLen] in place and writes the
// complete NTCP2 frame to the underlying connection.
//
// +checklocksexclude:s.writeQueue.mu
func (s *Session) WriteInPlace(frame []byte, plaintextLen int) error {
	if s == nil || s.conn == nil || !s.hasSend {
		return net.ErrClosed
	}
	if plaintextLen < 0 || plaintextLen > MaxPlaintextFrame {
		return ErrFrameTooLarge
	}
	if len(frame) < FrameLengthLen+plaintextLen+FrameTagLen {
		return wire.ErrShortBuffer
	}
	if s.closedFlag.Load() {
		return net.ErrClosed
	}
	if s.writeClosedFlag.Load() {
		return s.closedWriteErr()
	}
	return s.enqueueSync(context.Background(), frame, plaintextLen, true)
}

// WriteInPlaceContext seals and writes an in-place frame while honoring ctx
// cancellation with zero per-send heap allocations. Cancellation while queued
// returns ctx.Err() without closing the session; cancellation while sealing or
// writing closes the session so a partial frame cannot desync the cipher nonce.
//
// +checklocksexclude:s.writeQueue.mu
func (s *Session) WriteInPlaceContext(ctx context.Context, frame []byte, plaintextLen int) error {
	if s == nil || s.conn == nil || !s.hasSend {
		return net.ErrClosed
	}
	if plaintextLen < 0 || plaintextLen > MaxPlaintextFrame {
		return ErrFrameTooLarge
	}
	if len(frame) < FrameLengthLen+plaintextLen+FrameTagLen {
		return wire.ErrShortBuffer
	}
	if ctx == nil || ctx.Done() == nil {
		return s.WriteInPlace(frame, plaintextLen)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closedFlag.Load() {
		return net.ErrClosed
	}
	if s.writeClosedFlag.Load() {
		return s.closedWriteErr()
	}
	return s.enqueueSync(ctx, frame, plaintextLen, true)
}

// WriteInPlaceLeaseContext takes unconditional ownership of lease, seals the
// in-place plaintext at buf[FrameLengthLen : FrameLengthLen+plaintextLen] on
// the session writer loop, and coalesces consecutive frames into a pooled 32 KiB
// burst write. Context cancellation applies strictly while waiting for queue
// admission; once admitted, the frame is committed to the TCP stream.
//
// +checklocksexclude:s.writeQueue.mu
func (s *Session) WriteInPlaceLeaseContext(ctx context.Context, lease *pool.Lease, plaintextLen int) error {
	if s == nil || s.conn == nil || !s.hasSend {
		lease.ReleaseSensitive()
		return net.ErrClosed
	}
	if plaintextLen < 0 || plaintextLen > MaxPlaintextFrame {
		lease.ReleaseSensitive()
		return ErrFrameTooLarge
	}
	wireLen := FrameLengthLen + plaintextLen + FrameTagLen
	if lease == nil {
		return wire.ErrShortBuffer
	}
	frame, ok := lease.Bytes(wireLen)
	if !ok || len(frame) < wireLen {
		lease.ReleaseSensitive()
		return wire.ErrShortBuffer
	}
	if ctx != nil && ctx.Done() != nil {
		if err := ctx.Err(); err != nil {
			lease.ReleaseSensitive()
			return err
		}
	}
	if s.closedFlag.Load() {
		lease.ReleaseSensitive()
		return net.ErrClosed
	}
	if s.writeClosedFlag.Load() {
		lease.ReleaseSensitive()
		return s.closedWriteErr()
	}

	q := &s.writeQueue
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	woken := false
	for {
		q.mu.Lock()
		if q.closed || s.closedFlag.Load() {
			q.mu.Unlock()
			if woken {
				s.signalNotFull()
			}
			lease.ReleaseSensitive()
			return net.ErrClosed
		}
		if q.writeClosed {
			err := s.closedWriteErrLocked()
			q.mu.Unlock()
			if woken {
				s.signalNotFull()
			}
			lease.ReleaseSensitive()
			return err
		}
		if ctxDone != nil && ctx.Err() != nil {
			q.mu.Unlock()
			if woken {
				s.signalNotFull()
			}
			lease.ReleaseSensitive()
			return ctx.Err()
		}
		if q.count < writeQueueCap && q.pendingBytes+wireLen <= writeQueueMaxBytes {
			idx := (q.head + q.count) % writeQueueCap
			q.nextSeq++
			q.ring[idx] = ntcp2WriteReq{
				lease:        lease,
				frame:        frame,
				seq:          q.nextSeq,
				plaintextLen: plaintextLen,
				wireLen:      wireLen,
				inPlace:      true,
				state:        reqQueued,
			}
			q.count++
			q.pendingBytes += wireLen
			relayMore := woken && q.count < writeQueueCap && q.pendingBytes < writeQueueMaxBytes
			s.ensureWriteLoopLocked()
			q.mu.Unlock()
			s.signalNotify()
			if relayMore {
				s.signalNotFull()
			}
			return nil
		}
		q.mu.Unlock()
		woken = false
		if ctxDone != nil {
			select {
			case <-q.notFull:
				woken = true
			case <-s.writeStop:
				lease.ReleaseSensitive()
				return s.closedWriteErr()
			case <-s.closeCh:
				lease.ReleaseSensitive()
				return net.ErrClosed
			case <-ctxDone:
				lease.ReleaseSensitive()
				return ctx.Err()
			}
		} else {
			select {
			case <-q.notFull:
				woken = true
			case <-s.writeStop:
				lease.ReleaseSensitive()
				return s.closedWriteErr()
			case <-s.closeCh:
				lease.ReleaseSensitive()
				return net.ErrClosed
			}
		}
	}
}

// +checklocksexclude:s.writeQueue.mu
func (s *Session) enqueueSync(ctx context.Context, frame []byte, plaintextLen int, inPlace bool) error {
	wireLen := FrameLengthLen + plaintextLen + FrameTagLen
	q := &s.writeQueue
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	waiter, inlineWaiter := s.acquireWriteWaiter()
	woken := false
	var (
		slotIdx int
		mySeq   uint64
		done    chan struct{}
	)
	for {
		q.mu.Lock()
		if q.closed || s.closedFlag.Load() {
			q.mu.Unlock()
			if woken {
				s.signalNotFull()
			}
			s.releaseWriteWaiter(waiter, inlineWaiter)
			return net.ErrClosed
		}
		if q.writeClosed {
			err := s.closedWriteErrLocked()
			q.mu.Unlock()
			if woken {
				s.signalNotFull()
			}
			s.releaseWriteWaiter(waiter, inlineWaiter)
			return err
		}
		if ctxDone != nil && ctx.Err() != nil {
			q.mu.Unlock()
			if woken {
				s.signalNotFull()
			}
			s.releaseWriteWaiter(waiter, inlineWaiter)
			return ctx.Err()
		}
		if q.count < writeQueueCap && q.pendingBytes+wireLen <= writeQueueMaxBytes {
			slotIdx = (q.head + q.count) % writeQueueCap
			q.nextSeq++
			mySeq = q.nextSeq
			q.ring[slotIdx] = ntcp2WriteReq{
				frame:        frame,
				waiter:       waiter,
				seq:          mySeq,
				plaintextLen: plaintextLen,
				wireLen:      wireLen,
				inPlace:      inPlace,
				state:        reqQueued,
			}
			q.count++
			q.pendingBytes += wireLen
			relayMore := woken && q.count < writeQueueCap && q.pendingBytes < writeQueueMaxBytes
			done = s.ensureWriteLoopLocked()
			q.mu.Unlock()
			s.signalNotify()
			if relayMore {
				s.signalNotFull()
			}
			break
		}
		q.mu.Unlock()
		woken = false
		if ctxDone != nil {
			select {
			case <-q.notFull:
				woken = true
			case <-s.writeStop:
				s.releaseWriteWaiter(waiter, inlineWaiter)
				return s.closedWriteErr()
			case <-s.closeCh:
				s.releaseWriteWaiter(waiter, inlineWaiter)
				return net.ErrClosed
			case <-ctxDone:
				s.releaseWriteWaiter(waiter, inlineWaiter)
				return ctx.Err()
			}
		} else {
			select {
			case <-q.notFull:
				woken = true
			case <-s.writeStop:
				s.releaseWriteWaiter(waiter, inlineWaiter)
				return s.closedWriteErr()
			case <-s.closeCh:
				s.releaseWriteWaiter(waiter, inlineWaiter)
				return net.ErrClosed
			}
		}
	}

	if ctxDone == nil {
		var err error
		select {
		case err = <-waiter:
		case <-done:
			select {
			case err = <-waiter:
			default:
				err = s.closedWriteErr()
			}
		}
		s.releaseWriteWaiter(waiter, inlineWaiter)
		return err
	}

	select {
	case err := <-waiter:
		s.releaseWriteWaiter(waiter, inlineWaiter)
		return err
	case <-done:
		var err error
		select {
		case err = <-waiter:
		default:
			err = s.closedWriteErr()
		}
		s.releaseWriteWaiter(waiter, inlineWaiter)
		return err
	case <-ctxDone:
		// Attempt clean pre-seal cancellation under q.mu before retiring conn.
		q.mu.Lock()
		if q.ring[slotIdx].seq == mySeq && q.ring[slotIdx].state == reqQueued {
			q.ring[slotIdx].state = reqCancelled
			q.ring[slotIdx].frame = nil
			q.ring[slotIdx].waiter = nil
			q.pendingBytes -= wireLen
			q.mu.Unlock()
			s.signalNotFull()
			s.releaseWriteWaiter(waiter, inlineWaiter)
			return ctx.Err()
		}
		q.mu.Unlock()

		// If the write already completed cleanly before cancellation was observed,
		// return its result without retiring a healthy session.
		select {
		case err := <-waiter:
			s.releaseWriteWaiter(waiter, inlineWaiter)
			return err
		default:
		}

		// Once sealing or TCP write has started, retiring the session unblocks
		// conn.Write and guarantees writeLoop finishes touching frame before return.
		_ = s.Close()
		var err error
		select {
		case err = <-waiter:
		case <-done:
			select {
			case err = <-waiter:
			default:
				err = net.ErrClosed
			}
		}
		s.releaseWriteWaiter(waiter, inlineWaiter)
		return errors.Join(ctx.Err(), err)
	}
}

// +checklocksexclude:s.writeQueue.mu
func (s *Session) popWriteReq(wait bool) (req ntcp2WriteReq, isFinal bool, ok bool) {
	q := &s.writeQueue
	for {
		q.mu.Lock()
		if q.closed || s.closedFlag.Load() {
			q.mu.Unlock()
			return ntcp2WriteReq{}, false, false
		}
		for q.count > 0 {
			entry := q.ring[q.head]
			q.ring[q.head] = ntcp2WriteReq{}
			q.head = (q.head + 1) % writeQueueCap
			q.count--
			if entry.state == reqCancelled {
				s.signalNotFull()
				continue
			}
			q.pendingBytes -= entry.wireLen
			entry.state = reqSealing
			q.mu.Unlock()
			s.signalNotFull()
			return entry, false, true
		}
		if q.hasFinalReq {
			entry := q.finalReq
			q.finalReq = ntcp2WriteReq{}
			q.hasFinalReq = false
			entry.state = reqSealing
			q.mu.Unlock()
			return entry, true, true
		}
		if q.writeClosed {
			q.mu.Unlock()
			return ntcp2WriteReq{}, false, false
		}
		q.mu.Unlock()
		if !wait {
			return ntcp2WriteReq{}, false, false
		}
		select {
		case <-q.notify:
		case <-s.closeCh:
			return ntcp2WriteReq{}, false, false
		}
	}
}

// +checklocksexclude:s.writeQueue.mu
func (s *Session) drainWriteQueue(err error) {
	q := &s.writeQueue
	var drained [writeQueueCap + 1]ntcp2WriteReq
	n := 0
	q.mu.Lock()
	for q.count > 0 {
		entry := q.ring[q.head]
		q.ring[q.head] = ntcp2WriteReq{}
		q.head = (q.head + 1) % writeQueueCap
		q.count--
		if entry.state == reqCancelled {
			continue
		}
		q.pendingBytes -= entry.wireLen
		drained[n] = entry
		n++
	}
	if q.hasFinalReq {
		drained[n] = q.finalReq
		q.finalReq = ntcp2WriteReq{}
		q.hasFinalReq = false
		n++
	}
	q.mu.Unlock()
	s.signalNotFull()
	for i := range n {
		if drained[i].lease != nil {
			drained[i].lease.ReleaseSensitive()
		}
		if drained[i].waiter != nil {
			drained[i].waiter <- err
		}
	}
}

func (s *Session) writeLoop(done chan struct{}) {
	defer func() {
		s.writeClosedFlag.Store(true)
		s.closeWriteStop()
		s.drainWriteQueue(s.closedWriteErr())
		close(done)
	}()

	var batchWaiters [writeQueueCap + 1]chan error
	for {
		first, isFinal, ok := s.popWriteReq(true)
		if !ok {
			return
		}
		stop, batchN, failedReq, err := s.drainWriteBatch(first, isFinal, &batchWaiters)
		if err != nil {
			s.failWriteLoop(err, batchWaiters[:batchN], failedReq)
			return
		}
		if stop {
			return
		}
	}
}

func (s *Session) failWriteLoop(err error, batchWaiters []chan error, curReq *ntcp2WriteReq) {
	q := &s.writeQueue
	q.mu.Lock()
	if q.writeErr == nil {
		q.writeErr = err
	}
	q.writeClosed = true
	q.mu.Unlock()
	s.writeClosedFlag.Store(true)
	s.closeWriteStop()
	_ = s.conn.Close()
	for i := range batchWaiters {
		batchWaiters[i] <- err
		batchWaiters[i] = nil
	}
	if curReq != nil {
		if curReq.lease != nil {
			curReq.lease.ReleaseSensitive()
			curReq.lease = nil
		}
		if curReq.waiter != nil {
			curReq.waiter <- err
			curReq.waiter = nil
		}
	}
	s.drainWriteQueue(err)
}

func (s *Session) drainWriteBatch(
	first ntcp2WriteReq,
	isFinal bool,
	batchWaiters *[writeQueueCap + 1]chan error,
) (stop bool, batchN int, failedReq *ntcp2WriteReq, err error) {
	batchLease, acquired := pool.AcquireLease(writeBatchBufBytes)
	if !acquired {
		return true, 0, &first, ErrFrameTooLarge
	}
	batchBuf, bytesOK := batchLease.Bytes(writeBatchBufBytes)
	if !bytesOK {
		batchLease.ReleaseSensitive()
		return true, 0, &first, ErrFrameLength
	}

	batchLen := 0
	maxBatchUsed := 0
	defer func() {
		batchLease.ReleaseSensitiveBytes(maxBatchUsed)
	}()

	flushBatch := func() error {
		if batchLen == 0 {
			return nil
		}
		if writeErr := writeFullFrame(s.conn, batchBuf[:batchLen]); writeErr != nil {
			return writeErr
		}
		for i := range batchN {
			batchWaiters[i] <- nil
			batchWaiters[i] = nil
		}
		batchLen = 0
		batchN = 0
		return nil
	}

	req := first
	final := isFinal
	for {
		if final && req.plaintextLen == 0 {
			// CloseWrites(nil): flush prior frames cleanly without emitting a 0-byte frame.
			if writeErr := flushBatch(); writeErr != nil {
				return true, batchN, &req, writeErr
			}
			if req.waiter != nil {
				req.waiter <- nil
			}
			return true, 0, nil, nil
		}
		if writeErr := s.appendOrWriteRequest(batchBuf, &batchLen, &maxBatchUsed, batchWaiters, &batchN, flushBatch, &req); writeErr != nil {
			return true, batchN, &req, writeErr
		}
		if final {
			if writeErr := flushBatch(); writeErr != nil {
				return true, batchN, nil, writeErr
			}
			return true, 0, nil, nil
		}
		nextReq, nextFinal, hasNext := s.popWriteReq(false)
		if !hasNext {
			if writeErr := flushBatch(); writeErr != nil {
				return true, batchN, nil, writeErr
			}
			return false, 0, nil, nil
		}
		req = nextReq
		final = nextFinal
	}
}

func (s *Session) appendOrWriteRequest(
	batchBuf []byte,
	batchLen, maxBatchUsed *int,
	batchWaiters *[writeQueueCap + 1]chan error,
	batchN *int,
	flushBatch func() error,
	req *ntcp2WriteReq,
) error {
	if req.wireLen > len(batchBuf) {
		// Large Spec 111 frame (> 32 KiB up to 65537 B): flush prior bytes
		// first, then seal directly and write.
		if err := flushBatch(); err != nil {
			return err
		}
		if err := s.writeLargeRequest(req); err != nil {
			return err
		}
		if req.waiter != nil {
			req.waiter <- nil
		}
		return nil
	}
	needFlush := *batchLen+req.wireLen > len(batchBuf) || (req.waiter != nil && *batchN >= len(batchWaiters))
	if needFlush {
		if err := flushBatch(); err != nil {
			return err
		}
	}
	if end := *batchLen + req.wireLen; end > *maxBatchUsed {
		*maxBatchUsed = end
	}
	if err := s.sealRequestIntoBatch(batchBuf[*batchLen:*batchLen+req.wireLen], req); err != nil {
		return err
	}
	*batchLen += req.wireLen
	if req.waiter != nil {
		batchWaiters[*batchN] = req.waiter
		*batchN++
	}
	return nil
}

// +checklocksexclude:s.readMu
func (s *Session) sealRequestIntoBatch(dst []byte, req *ntcp2WriteReq) error {
	plain := req.frame[:req.plaintextLen]
	if req.inPlace {
		plain = req.frame[FrameLengthLen : FrameLengthLen+req.plaintextLen]
	}
	_, sealErr := s.send.SealTo(dst, plain)
	if req.lease != nil {
		req.lease.ReleaseSensitiveBytes(FrameLengthLen + req.plaintextLen)
		req.lease = nil
	} else if req.inPlace {
		clear(plain)
	}
	return sealErr
}

func (s *Session) writeLargeRequest(req *ntcp2WriteReq) error {
	if req.inPlace {
		encoded, sealErr := s.send.SealInPlace(req.frame, req.plaintextLen)
		if sealErr != nil {
			return sealErr
		}
		writeErr := writeFullFrame(s.conn, encoded)
		if req.lease != nil {
			// SealInPlace overwrote plaintext with ciphertext in place cleanly.
			req.lease.Release()
			req.lease = nil
		}
		return writeErr
	}
	tmpLease, tmpOK := pool.AcquireLease(req.wireLen)
	if !tmpOK {
		return ErrFrameTooLarge
	}
	tmpBuf, bufOK := tmpLease.Bytes(req.wireLen)
	if !bufOK {
		tmpLease.Release()
		return ErrFrameLength
	}
	encoded, sealErr := s.send.SealTo(tmpBuf, req.frame[:req.plaintextLen])
	if sealErr != nil {
		tmpLease.Release()
		return sealErr
	}
	writeErr := writeFullFrame(s.conn, encoded)
	tmpLease.Release()
	return writeErr
}

// +checklocksexclude:s.readMu
func (s *Session) Read(dst []byte) ([]byte, error) {
	if s == nil || s.conn == nil {
		return nil, net.ErrClosed
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.receive == nil {
		return nil, net.ErrClosed
	}
	if s.reader != nil {
		return s.receive.ReadFrame(s.reader, dst)
	}
	return s.receive.ReadFrame(s.conn, dst)
}

// +checklocksexclude:s.writeQueue.mu
// +checklocksexclude:s.readMu
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		s.closedFlag.Store(true)
		s.writeClosedFlag.Store(true)
		s.writeQueue.mu.Lock()
		s.writeQueue.closed = true
		s.writeQueue.writeClosed = true
		done := s.writeQueue.writeLoopDone
		s.writeQueue.mu.Unlock()

		close(s.closeCh)
		s.closeWriteStop()
		s.signalNotFull()
		s.signalNotify()

		if s.conn != nil {
			err = s.conn.Close()
		}
		if done != nil {
			<-done
		} else {
			s.drainWriteQueue(net.ErrClosed)
		}
		if s.send != nil {
			s.send.ReleaseSensitive()
			s.send = nil
		}
		s.readMu.Lock()
		if s.receive != nil {
			s.receive.ReleaseSensitive()
			s.receive = nil
		}
		s.reader = nil
		s.readMu.Unlock()
	})
	return err
}
