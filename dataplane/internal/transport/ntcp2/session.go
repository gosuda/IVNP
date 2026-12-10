package ntcp2

import (
	"bufio"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
)

// ErrWriteClosed is returned strictly before writing any bytes when outbound
// writes on an NTCP2 session have been sealed (for example, during crossed-dial
// draining while the read half remains open).
var ErrWriteClosed = errors.New("ntcp2: session writes closed")

const sessionReadBufferSize = 64 * 1024

type ntcp2WriteReq struct {
	frame        []byte
	plaintextLen int
}

// Session manages an established NTCP2 connection with directional encryption states.
//
// Lock hierarchy: writeSem -> writeLoopMu; writeMu and readMu are independent leaf locks.
type Session struct {
	conn net.Conn
	// +checklocks:readMu
	reader *bufio.Reader
	// +checklocks:writeMu
	send *Direction
	// +checklocks:readMu
	receive *Direction

	closeCh   chan struct{}
	writeSem  chan struct{}
	writeReq  chan ntcp2WriteReq
	writeResp chan error

	// +checklocks:writeLoopMu
	writeLoopDone chan struct{}

	writeMu     sync.Mutex
	readMu      sync.Mutex
	writeLoopMu sync.Mutex
	closeOnce   sync.Once
	// +checklocks:writeLoopMu
	writeLoopStarted bool
	// +checklocks:writeLoopMu
	closed bool
	// +checklocks:writeMu
	writeClosed     bool
	writeClosedFlag atomic.Bool
}

func NewSession(conn net.Conn, send, receive *Direction) *Session {
	var reader *bufio.Reader
	if conn != nil && receive != nil {
		reader = bufio.NewReaderSize(conn, sessionReadBufferSize)
	}
	return &Session{
		conn:      conn,
		reader:    reader,
		send:      send,
		receive:   receive,
		closeCh:   make(chan struct{}),
		writeSem:  make(chan struct{}, 1),
		writeReq:  make(chan ntcp2WriteReq, 1),
		writeResp: make(chan error, 1),
	}
}

func (s *Session) Conn() net.Conn { return s.conn }

// Closed reports whether Close has been initiated on this session.
func (s *Session) Closed() bool {
	if s == nil {
		return true
	}
	select {
	case <-s.closeCh:
		return true
	default:
		return false
	}
}

// CloseWrites atomically seals outbound writes against subsequent callers and
// transmits finalPlaintext (such as a BlockTermination frame) as the final
// outbound NTCP2 frame while keeping the read half open for crossed-dial drain.
//
// +checklocksexclude:s.writeMu
func (s *Session) CloseWrites(finalPlaintext []byte) error {
	if s == nil || s.conn == nil || s.Closed() {
		return net.ErrClosed
	}
	select {
	case s.writeSem <- struct{}{}:
	default:
		select {
		case s.writeSem <- struct{}{}:
		case <-s.closeCh:
			return net.ErrClosed
		}
	}
	s.writeMu.Lock()
	var err error
	if s.send == nil || s.Closed() {
		err = net.ErrClosed
	} else if s.writeClosed {
		err = ErrWriteClosed
	} else {
		s.writeClosed = true
		s.writeClosedFlag.Store(true)
		if len(finalPlaintext) > 0 {
			err = s.send.WriteFrame(s.conn, finalPlaintext)
		}
	}
	s.writeMu.Unlock()
	<-s.writeSem
	return err
}

// +checklocksexclude:s.writeMu
func (s *Session) Write(plaintext []byte) error {
	if s == nil || s.conn == nil {
		return net.ErrClosed
	}
	if s.writeClosedFlag.Load() {
		return ErrWriteClosed
	}
	select {
	case s.writeSem <- struct{}{}:
	default:
		select {
		case s.writeSem <- struct{}{}:
		case <-s.closeCh:
			return net.ErrClosed
		}
	}
	s.writeMu.Lock()
	var err error
	if s.writeClosed {
		err = ErrWriteClosed
	} else if s.send == nil {
		err = net.ErrClosed
	} else {
		err = s.send.WriteFrame(s.conn, plaintext)
	}
	s.writeMu.Unlock()
	<-s.writeSem
	return err
}

// WriteInPlace encrypts plaintext already placed at
// frame[FrameLengthLen : FrameLengthLen+plaintextLen] in place and writes the
// complete NTCP2 frame to the underlying connection.
//
// +checklocksexclude:s.writeMu
func (s *Session) WriteInPlace(frame []byte, plaintextLen int) error {
	if s == nil || s.conn == nil {
		return net.ErrClosed
	}
	if s.writeClosedFlag.Load() {
		return ErrWriteClosed
	}
	select {
	case s.writeSem <- struct{}{}:
	default:
		select {
		case s.writeSem <- struct{}{}:
		case <-s.closeCh:
			return net.ErrClosed
		}
	}
	err := s.writeInPlaceLocked(frame, plaintextLen)
	<-s.writeSem
	return err
}

// +checklocksexclude:s.writeMu
func (s *Session) writeInPlaceLocked(frame []byte, plaintextLen int) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeClosed {
		return ErrWriteClosed
	}
	if s.send == nil {
		return net.ErrClosed
	}
	return s.send.WriteFrameInPlace(s.conn, frame, plaintextLen)
}

// WriteInPlaceContext seals and writes an in-place frame while honoring ctx
// cancellation with zero per-send heap allocations. Cancellation while queued
// returns ctx.Err() without closing the session; cancellation while a TCP write
// is in flight closes the session so a partial frame cannot desync the cipher nonce.
//
// +checklocksexclude:s.writeMu
// +checklocksexclude:s.writeLoopMu
func (s *Session) WriteInPlaceContext(ctx context.Context, frame []byte, plaintextLen int) error {
	if s == nil || s.conn == nil {
		return net.ErrClosed
	}
	if ctx == nil || ctx.Done() == nil {
		return s.WriteInPlace(frame, plaintextLen)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.writeClosedFlag.Load() {
		return ErrWriteClosed
	}
	select {
	case s.writeSem <- struct{}{}:
	default:
		select {
		case s.writeSem <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		case <-s.closeCh:
			return net.ErrClosed
		}
	}
	if err := ctx.Err(); err != nil {
		<-s.writeSem
		return err
	}
	if s.writeClosedFlag.Load() {
		<-s.writeSem
		return ErrWriteClosed
	}
	done, ok := s.ensureWriteLoop()
	if !ok {
		<-s.writeSem
		return net.ErrClosed
	}
	select {
	case s.writeReq <- ntcp2WriteReq{frame: frame, plaintextLen: plaintextLen}:
	case <-s.closeCh:
		<-s.writeSem
		return net.ErrClosed
	}
	select {
	case err := <-s.writeResp:
		<-s.writeSem
		return err
	case <-done:
		select {
		case err := <-s.writeResp:
			<-s.writeSem
			return err
		default:
			<-s.writeSem
			return net.ErrClosed
		}
	case <-ctx.Done():
		// If the write already completed cleanly before cancellation was observed,
		// return its result without retiring a healthy session.
		select {
		case err := <-s.writeResp:
			<-s.writeSem
			return err
		default:
		}
		// A partial TCP frame consumes the cipher nonce. Retire exactly this
		// session to unblock conn.Write and wait until writeLoop stops accessing frame.
		_ = s.Close()
		var err error
		select {
		case err = <-s.writeResp:
		case <-done:
			select {
			case err = <-s.writeResp:
			default:
				err = net.ErrClosed
			}
		}
		<-s.writeSem
		return errors.Join(ctx.Err(), err)
	}
}

// +checklocksexclude:s.writeLoopMu
func (s *Session) ensureWriteLoop() (chan struct{}, bool) {
	s.writeLoopMu.Lock()
	if s.closed {
		s.writeLoopMu.Unlock()
		return nil, false
	}
	if !s.writeLoopStarted {
		s.writeLoopStarted = true
		s.writeLoopDone = make(chan struct{})
		done := s.writeLoopDone
		go s.writeLoop(done)
	}
	done := s.writeLoopDone
	s.writeLoopMu.Unlock()
	return done, true
}

func (s *Session) writeLoop(done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-s.closeCh:
			return
		case req := <-s.writeReq:
			select {
			case <-s.closeCh:
				s.writeResp <- net.ErrClosed
				return
			default:
			}
			err := s.writeInPlaceLocked(req.frame, req.plaintextLen)
			s.writeResp <- err
		}
	}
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

// +checklocksexclude:s.writeLoopMu
// +checklocksexclude:s.writeMu
// +checklocksexclude:s.readMu
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		s.writeLoopMu.Lock()
		s.closed = true
		close(s.closeCh)
		done := s.writeLoopDone
		s.writeLoopMu.Unlock()

		if s.conn != nil {
			err = s.conn.Close()
		}
		if done != nil {
			<-done
		}
		s.writeMu.Lock()
		if s.send != nil {
			s.send.ReleaseSensitive()
			s.send = nil
		}
		s.writeMu.Unlock()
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
