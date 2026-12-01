package ntcp2

import (
	"bufio"
	"net"
	"sync"
)

const sessionReadBufferSize = 64 * 1024

// Session manages an established NTCP2 connection with directional encryption states.
//
// Lock hierarchy: lifecycle -> writeMu, lifecycle -> readMu.
type Session struct {
	conn net.Conn
	// +checklocks:lifecycle
	// +checklocks:readMu
	reader *bufio.Reader
	// +checklocks:lifecycle
	// +checklocks:writeMu
	send *Direction
	// +checklocks:lifecycle
	// +checklocks:readMu
	receive   *Direction
	writeMu   sync.Mutex
	readMu    sync.Mutex
	lifecycle sync.RWMutex
	closeOnce sync.Once
}

func NewSession(conn net.Conn, send, receive *Direction) *Session {
	var reader *bufio.Reader
	if conn != nil && receive != nil {
		reader = bufio.NewReaderSize(conn, sessionReadBufferSize)
	}
	return &Session{conn: conn, reader: reader, send: send, receive: receive}
}
func (s *Session) Conn() net.Conn { return s.conn }

// +checklocksexclude:s.lifecycle
// +checklocksexclude:s.writeMu
func (s *Session) Write(plaintext []byte) error {
	if s == nil || s.conn == nil {
		return net.ErrClosed
	}
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.send == nil {
		return net.ErrClosed
	}
	return s.send.WriteFrame(s.conn, plaintext)
}

// +checklocksexclude:s.lifecycle
// +checklocksexclude:s.readMu
func (s *Session) Read(dst []byte) ([]byte, error) {
	if s == nil || s.conn == nil {
		return nil, net.ErrClosed
	}
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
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

// +checklocksexclude:s.lifecycle
// +checklocksexclude:s.writeMu
// +checklocksexclude:s.readMu
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		if s.conn != nil {
			err = s.conn.Close()
		}
		s.lifecycle.Lock()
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
		s.lifecycle.Unlock()
	})
	return err
}
