package vtls

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const defaultKeyUpdateBytes = 64 << 20 // Rotate non-ratcheting traffic secret every 64 MiB.

// Session is an established, non-ratcheting VTLS TLS 1.3 transport session.
type Session struct {
	conn net.Conn

	writeMu sync.Mutex
	// +checklocks:writeMu
	sendCipher *TrafficCipher
	// +checklocks:writeMu
	sendScratch []byte
	// +checklocks:writeMu
	sentSinceRotate uint64
	// +checklocks:writeMu
	sendRotations uint64

	readMu sync.Mutex
	// +checklocks:readMu
	recvCipher *TrafficCipher
	// +checklocks:readMu
	readScratch []byte
	// +checklocks:readMu
	recvRotations uint64

	closed           atomic.Bool
	pendingKeyUpdate atomic.Bool
	closeOnce        sync.Once
}

func newSession(conn net.Conn, suite uint16, sendSecret, recvSecret [32]byte) (*Session, error) {
	sendCipher, err := newTrafficCipher(suite, sendSecret)
	if err != nil {
		return nil, err
	}
	recvCipher, err := newTrafficCipher(suite, recvSecret)
	if err != nil {
		sendCipher.Wipe()
		return nil, err
	}
	return &Session{
		conn:        conn,
		sendCipher:  sendCipher,
		recvCipher:  recvCipher,
		sendScratch: make([]byte, 0, maxRecordCiphertext+tlsRecordHeaderLen),
		readScratch: make([]byte, maxRecordCiphertext),
	}, nil
}

// Conn returns the underlying TCP connection.
func (s *Session) Conn() net.Conn { return s.conn }

// RemoteAddr returns the remote TCP address.
func (s *Session) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// LocalAddr returns the local TCP address.
func (s *Session) LocalAddr() net.Addr { return s.conn.LocalAddr() }

// SetReadDeadline sets the read deadline on the underlying TCP connection.
func (s *Session) SetReadDeadline(t time.Time) error { return s.conn.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline on the underlying TCP connection.
func (s *Session) SetWriteDeadline(t time.Time) error { return s.conn.SetWriteDeadline(t) }

// WriteFrame writes one inner frame, transparently chunking payloads larger than
// maxFrameChunk across consecutive TLS 1.3 ApplicationData records.
func (s *Session) WriteFrame(frameType uint8, payload []byte) error {
	if s.closed.Load() {
		return ErrClosed
	}
	if len(payload) > maxAssembledFrame {
		return ErrFrame
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return ErrClosed
	}
	if s.pendingKeyUpdate.Swap(false) {
		if err := s.rotateSendKeyLocked(false); err != nil {
			return err
		}
	}
	if len(payload) == 0 {
		return s.writeChunkLocked(frameType, 0, nil)
	}
	for offset := 0; offset < len(payload); offset += maxFrameChunk {
		end := min(offset+maxFrameChunk, len(payload))
		flags := uint8(0)
		if end < len(payload) {
			flags = frameFlagMore
		}
		if err := s.writeChunkLocked(frameType, flags, payload[offset:end]); err != nil {
			return err
		}
	}
	if s.sentSinceRotate >= defaultKeyUpdateBytes {
		return s.rotateSendKeyLocked(false)
	}
	return nil
}

// WriteKeepalive sends a zero-length keepalive frame inside a TLS 1.3 ApplicationData record.
func (s *Session) WriteKeepalive() error {
	return s.WriteFrame(FrameKeepalive, nil)
}

// RotateSendKey sends an RFC 8446 KeyUpdate handshake record and advances the
// outbound traffic secret without DH ratcheting.
func (s *Session) RotateSendKey(requestPeerUpdate bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return ErrClosed
	}
	return s.rotateSendKeyLocked(requestPeerUpdate)
}

// +checklocks:s.writeMu
func (s *Session) rotateSendKeyLocked(requestPeerUpdate bool) error {
	msg := veil.BuildKeyUpdate(requestPeerUpdate)
	sealed, err := s.sendCipher.SealRecord(s.sendScratch[:0], veil.TLSRecordHandshake, msg, 0)
	if err != nil {
		return err
	}
	s.sendScratch = sealed
	if err = writeAll(s.conn, sealed); err != nil {
		return err
	}
	if err = s.sendCipher.Rotate(); err != nil {
		return err
	}
	s.sentSinceRotate = 0
	s.sendRotations++
	return nil
}

// +checklocks:s.writeMu
func (s *Session) writeChunkLocked(frameType, flags uint8, chunk []byte) error {
	plain := make([]byte, frameHeaderLen+len(chunk))
	plain[0] = frameType
	plain[1] = flags
	binary.BigEndian.PutUint16(plain[2:4], uint16(len(chunk)))
	copy(plain[4:], chunk)
	sealed, err := s.sendCipher.SealRecord(s.sendScratch[:0], veil.TLSRecordApplicationData, plain, 0)
	if err != nil {
		return err
	}
	s.sendScratch = sealed
	if err = writeAll(s.conn, sealed); err != nil {
		return err
	}
	s.sentSinceRotate += uint64(len(chunk))
	return nil
}

// ReadFrame reads the next complete inner frame, reassembling chunked records
// and transparently handling RFC 8446 KeyUpdate records.
func (s *Session) ReadFrame() (frameType uint8, payload []byte, err error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	var assembled []byte
	assembling := false
	var assembledType uint8

	for {
		header, raw, readErr := readTLSRecord(s.conn, s.readScratch)
		if readErr != nil {
			return 0, nil, readErr
		}
		if cap(raw) > cap(s.readScratch) {
			s.readScratch = raw[:cap(raw)]
		}
		innerType, plain, openErr := s.recvCipher.OpenRecord(header, raw)
		if openErr != nil {
			return 0, nil, openErr
		}
		if innerType == veil.TLSRecordHandshake {
			if err := s.handleInboundHandshakeLocked(plain); err != nil {
				return 0, nil, err
			}
			continue
		}
		if innerType == veil.TLSRecordAlert {
			return 0, nil, ErrClosed
		}
		if innerType != veil.TLSRecordApplicationData || len(plain) < frameHeaderLen {
			return 0, nil, ErrFrame
		}
		ft := plain[0]
		flags := plain[1]
		chunkLen := int(binary.BigEndian.Uint16(plain[2:4]))
		if len(plain) < frameHeaderLen+chunkLen {
			return 0, nil, ErrFrame
		}
		chunk := plain[frameHeaderLen : frameHeaderLen+chunkLen]
		if ft == FrameKeepalive && !assembling {
			continue
		}
		if !assembling {
			if flags&frameFlagMore == 0 {
				return ft, append([]byte(nil), chunk...), nil
			}
			assembling = true
			assembledType = ft
			assembled = append(assembled[:0], chunk...)
			continue
		}
		if ft != assembledType || len(assembled)+len(chunk) > maxAssembledFrame {
			return 0, nil, ErrFrame
		}
		assembled = append(assembled, chunk...)
		if flags&frameFlagMore == 0 {
			return assembledType, assembled, nil
		}
	}
}

// +checklocks:s.readMu
func (s *Session) handleInboundHandshakeLocked(plain []byte) error {
	msgType, raw, _, ok, err := veil.NextHandshakeMessage(plain)
	if err != nil || !ok || msgType != veil.TLSHandshakeKeyUpdate || len(raw) != 5 {
		return ErrRecord
	}
	if err := s.recvCipher.Rotate(); err != nil {
		return err
	}
	s.recvRotations++
	if raw[4] == 1 {
		// Defer reciprocal KeyUpdate to the next outbound write so the read
		// loop can never deadlock against a peer whose write buffer is full.
		s.pendingKeyUpdate.Store(true)
	}
	return nil
}

// KeyRotationCounts returns (sendRotations, recvRotations) for observability and testing.
func (s *Session) KeyRotationCounts() (sendCount, recvCount uint64) {
	s.writeMu.Lock()
	sendCount = s.sendRotations
	s.writeMu.Unlock()
	s.readMu.Lock()
	recvCount = s.recvRotations
	s.readMu.Unlock()
	return sendCount, recvCount
}

// Close closes the underlying TCP connection and wipes all traffic keys.
func (s *Session) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		closeErr = s.conn.Close()
		s.writeMu.Lock()
		s.sendCipher.Wipe()
		s.writeMu.Unlock()
		s.readMu.Lock()
		s.recvCipher.Wipe()
		s.readMu.Unlock()
	})
	return closeErr
}
