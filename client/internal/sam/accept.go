package sam

import (
	"context"
	"net"

	"gosuda.org/ivnp/internal/ingress"
)

type acceptRequest struct {
	ctx    context.Context
	result chan acceptResult
}

type acceptResult struct {
	connection net.Conn
	err        error
}

// acceptAttachment queues the SAM attachment, not the I2P connection. One
// session-owned worker performs Listener.Accept in request order, providing the
// FIFO guarantee required when multiple STREAM ACCEPT sockets are pending.
func (s *samSession) acceptAttachment(ctx context.Context) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !s.beginAccept() {
		if s.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		return nil, ErrProtocol
	}

	reservation := s.server.config.AcceptReservationBytes
	if !s.reserve(reservation) {
		return nil, errQueueBudget
	}
	defer s.release(reservation)
	listener, err := s.ensureListener()
	if err != nil {
		return nil, err
	}
	s.acceptOnce.Do(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ctx.Err() != nil {
			return
		}
		if s.acceptRequests == nil {
			s.acceptRequests = make(chan acceptRequest, s.server.config.SessionQueue)
		}
		s.acceptIncoming = make(chan acceptResult, 1)
		s.acceptDone = make(chan struct{})
		s.wg.Add(2)
		go s.acceptIncomingLoop(listener, s.acceptIncoming)
		go s.acceptLoop(listener, s.acceptIncoming, s.acceptDone)
	})
	if s.acceptIncoming == nil {
		return nil, net.ErrClosed
	}
	select {
	case <-s.acceptDone:
		return nil, s.terminalAcceptErr()
	default:
	}
	request := acceptRequest{ctx: ctx, result: make(chan acceptResult)}
	select {
	case s.acceptRequests <- request:
		s.acceptAdmissions.Add(1)
	case <-s.acceptDone:
		return nil, s.terminalAcceptErr()
	case <-s.ctx.Done():
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case result := <-request.result:
		return result.connection, result.err
	case <-s.acceptDone:
		return nil, s.terminalAcceptErr()
	case <-s.ctx.Done():
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *samSession) acceptIncomingLoop(listener net.Listener, incoming chan<- acceptResult) {
	defer s.wg.Done()
	var workerErr error
	defer func() {
		if value := recover(); value != nil {
			workerErr = ingress.Report(value, s.server.config.PanicReporter, ingress.BoundarySAMWorker, listener.Addr())
		}
		_ = listener.Close()
		if workerErr != nil {
			select {
			case incoming <- acceptResult{err: workerErr}:
			case <-s.ctx.Done():
			}
		}
		close(incoming)
	}()
	for {
		connection, err := listener.Accept()
		if err != nil {
			workerErr = err
			return
		}
		select {
		case incoming <- acceptResult{connection: connection}:
		case <-s.ctx.Done():
			_ = connection.Close()
			return
		}
	}
}

type acceptRing struct {
	buf   []acceptRequest
	head  int
	count int
}

func newAcceptRing(capacity int) acceptRing {
	return acceptRing{buf: make([]acceptRequest, max(1, capacity))}
}

func (r *acceptRing) len() int   { return r.count }
func (r *acceptRing) full() bool { return r.count == len(r.buf) }

func (r *acceptRing) peek() acceptRequest { return r.buf[r.head] }

func (r *acceptRing) push(request acceptRequest) {
	tail := (r.head + r.count) % len(r.buf)
	r.buf[tail] = request
	r.count++
}

func (r *acceptRing) pop() acceptRequest {
	request := r.buf[r.head]
	r.buf[r.head] = acceptRequest{}
	r.head = (r.head + 1) % len(r.buf)
	r.count--
	return request
}

// acceptLoop independently accepts inbound streams and assigns each stream to
// the oldest attachment whose context is still live. Cancellation therefore
// cannot leave a dead attachment at the head or consume the next stream.
func (s *samSession) acceptLoop(listener net.Listener, incoming <-chan acceptResult, acceptDone chan struct{}) {
	defer s.wg.Done()
	pending := newAcceptRing(s.server.config.SessionQueue)
	var held acceptResult
	haveHeld := false
	var terminalErr error
	defer func() {
		if value := recover(); value != nil {
			terminalErr = ingress.Report(value, s.server.config.PanicReporter, ingress.BoundarySAMWorker, listener.Addr())
		}
		if terminalErr == nil {
			terminalErr = net.ErrClosed
		}
		clear(pending.buf)
		s.setAcceptErr(terminalErr)
		close(acceptDone)
		_ = listener.Close()
		if haveHeld && held.connection != nil {
			_ = held.connection.Close()
		}
		for {
			select {
			case item, ok := <-incoming:
				if !ok {
					return
				}
				if item.connection != nil {
					_ = item.connection.Close()
				}
			default:
				return
			}
		}
	}()
	for {
		for pending.len() != 0 && pending.peek().ctx.Err() != nil {
			s.acceptCancellations.Add(1)
			_ = pending.pop()
		}
		if haveHeld && held.err != nil {
			terminalErr = held.err
			return
		}
		if haveHeld && pending.len() != 0 {
			request := pending.pop()
			select {
			case request.result <- held:
				haveHeld = false
				held = acceptResult{}
			case <-request.ctx.Done():
				s.acceptCancellations.Add(1)
				continue
			case <-s.ctx.Done():
				terminalErr = net.ErrClosed
				return
			}
			continue
		}
		if pending.len() == 0 {
			select {
			case request := <-s.acceptRequests:
				pending.push(request)
			case <-s.ctx.Done():
				terminalErr = net.ErrClosed
				return
			}
			continue
		}
		requests := s.acceptRequests
		if pending.full() {
			requests = nil
		}
		select {
		case request := <-requests:
			pending.push(request)
		case <-pending.peek().ctx.Done():
			s.acceptCancellations.Add(1)
			_ = pending.pop()
		case result, ok := <-incoming:
			if !ok {
				terminalErr = net.ErrClosed
				return
			}
			held, haveHeld = result, true
		case <-s.ctx.Done():
			terminalErr = net.ErrClosed
			return
		}
	}
}
