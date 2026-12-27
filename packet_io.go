package ivnp

import (
	"errors"
	"io"
	"math"
	"net"
	"os"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/packet"
)

type packetDeadline uint8

const (
	packetReadDeadline packetDeadline = 1 << iota
	packetWriteDeadline
	packetBothDeadlines = packetReadDeadline | packetWriteDeadline
)

func (s *packetSocket) initDeadlines() {
	readCtx := newSocketDeadlineContext(s, packetReadDeadline)
	writeCtx := newSocketDeadlineContext(s, packetWriteDeadline)
	s.mu.Lock()
	s.readEpoch = readCtx
	s.writeEpoch = writeCtx
	s.mu.Unlock()
	s.readCtx.Store(readCtx)
	s.writeCtx.Store(writeCtx)
}

func (s *packetSocket) beginOp() error {
	for {
		v := s.opState.Load()
		if v&(packetSocketClosingBit|packetSocketDrainingBit) != 0 {
			return net.ErrClosed
		}
		if s.opState.CompareAndSwap(v, v+1) {
			return nil
		}
	}
}

func (s *packetSocket) endOp() {
	if s.opState.Add(-1)&(packetSocketDrainingBit|packetSocketActiveMask) == packetSocketDrainingBit {
		close(s.opsDrained)
	}
}

func (s *packetSocket) isClosing() bool {
	return s.opState.Load()&(packetSocketClosingBit|packetSocketDrainingBit) != 0
}

func (s *packetSocket) markOwnerClosing() {
	for {
		v := s.opState.Load()
		if v&packetSocketClosingBit != 0 {
			return
		}
		if s.opState.CompareAndSwap(v, v|packetSocketClosingBit) {
			return
		}
	}
}

// markDraining must be called at most once (guarded by s.closed under s.mu).
func (s *packetSocket) markDraining() {
	for {
		v := s.opState.Load()
		next := v | packetSocketClosingBit | packetSocketDrainingBit
		if s.opState.CompareAndSwap(v, next) {
			if next&packetSocketActiveMask == 0 {
				close(s.opsDrained)
			}
			return
		}
	}
}

func (s *packetSocket) deadlineToNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	rel := int64(t.Sub(s.baseTime))
	if rel == 0 {
		// 0 is reserved for "no deadline"; t == baseTime is already <= now.
		return -1
	}
	return rel
}

func (s *packetSocket) deadlineFor(dir packetDeadline) (time.Time, bool) {
	var dl int64
	if dir == packetWriteDeadline {
		dl = s.writeDeadlineNano.Load()
	} else {
		dl = s.readDeadlineNano.Load()
	}
	if dl == 0 {
		return time.Time{}, false
	}
	return s.baseTime.Add(time.Duration(dl)), true
}

func (s *packetSocket) deadlineExpiredNow(dir packetDeadline) bool {
	var dl int64
	if dir == packetWriteDeadline {
		dl = s.writeDeadlineNano.Load()
	} else {
		dl = s.readDeadlineNano.Load()
	}
	if dl == 0 {
		return false
	}
	return int64(time.Since(s.baseTime)) >= dl
}

// +checklocks:s.mu
func (s *packetSocket) expireDirectionLocked(dir packetDeadline, reason uint32) {
	if dir == packetWriteDeadline {
		if !s.writeEpochClosed && s.writeEpoch != nil {
			s.writeEpoch.reason.CompareAndSwap(packetDeadlineNone, reason)
			close(s.writeEpoch.done)
			s.writeEpochClosed = true
		}
		return
	}
	if !s.readEpochClosed && s.readEpoch != nil {
		s.readEpoch.reason.CompareAndSwap(packetDeadlineNone, reason)
		close(s.readEpoch.done)
		s.readEpochClosed = true
	}
}

// +checklocks:s.mu
func (s *packetSocket) stopTimersLocked() {
	if s.readTimer != nil {
		s.readTimer.Stop()
	}
	if s.writeTimer != nil {
		s.writeTimer.Stop()
	}
}

// +checklocks:s.mu
func (s *packetSocket) closeContextsLocked() {
	s.expireDirectionLocked(packetReadDeadline, packetDeadlineClosed)
	s.expireDirectionLocked(packetWriteDeadline, packetDeadlineClosed)
}

// +checklocksexclude:s.owner.mu
func (s *packetSocket) closeFromOwner() {
	s.markOwnerClosing()
	s.mu.Lock()
	s.ownerClosed = true
	s.closeContextsLocked()
	s.stopTimersLocked()
	s.mu.Unlock()
}

// +checklocks:s.mu
func (s *packetSocket) armReadLocked(t, now time.Time) {
	s.readDeadline = t
	s.readDeadlineNano.Store(s.deadlineToNano(t))
	if t.IsZero() {
		if s.readTimer != nil {
			s.readTimer.Stop()
		}
		if s.readEpochClosed {
			fresh := newSocketDeadlineContext(s, packetReadDeadline)
			s.readEpoch = fresh
			s.readEpochClosed = false
			s.readCtx.Store(fresh)
		}
		return
	}
	if !now.Before(t) {
		if s.readTimer != nil {
			s.readTimer.Stop()
		}
		s.expireDirectionLocked(packetReadDeadline, packetDeadlineExpired)
		return
	}
	if s.readEpochClosed {
		fresh := newSocketDeadlineContext(s, packetReadDeadline)
		s.readEpoch = fresh
		s.readEpochClosed = false
		s.readCtx.Store(fresh)
	}
	delay := t.Sub(now)
	if s.readTimer == nil {
		s.readTimer = time.AfterFunc(delay, func() {
			s.onDeadlineTimer(packetReadDeadline)
		})
	} else {
		s.readTimer.Reset(delay)
	}
}

// +checklocks:s.mu
func (s *packetSocket) armWriteLocked(t, now time.Time) {
	s.writeDeadline = t
	s.writeDeadlineNano.Store(s.deadlineToNano(t))
	if t.IsZero() {
		if s.writeTimer != nil {
			s.writeTimer.Stop()
		}
		if s.writeEpochClosed {
			fresh := newSocketDeadlineContext(s, packetWriteDeadline)
			s.writeEpoch = fresh
			s.writeEpochClosed = false
			s.writeCtx.Store(fresh)
		}
		return
	}
	if !now.Before(t) {
		if s.writeTimer != nil {
			s.writeTimer.Stop()
		}
		s.expireDirectionLocked(packetWriteDeadline, packetDeadlineExpired)
		return
	}
	if s.writeEpochClosed {
		fresh := newSocketDeadlineContext(s, packetWriteDeadline)
		s.writeEpoch = fresh
		s.writeEpochClosed = false
		s.writeCtx.Store(fresh)
	}
	delay := t.Sub(now)
	if s.writeTimer == nil {
		s.writeTimer = time.AfterFunc(delay, func() {
			s.onDeadlineTimer(packetWriteDeadline)
		})
	} else {
		s.writeTimer.Reset(delay)
	}
}

// Timers are rechecked under s.mu so a stale callback never cancels an
// extended or cleared deadline.
//
// +checklocksexclude:s.owner.mu
func (s *packetSocket) onDeadlineTimer(dir packetDeadline) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ownerClosed {
		return
	}
	if dir == packetWriteDeadline {
		if s.writeEpochClosed || s.writeDeadline.IsZero() {
			return
		}
		now := time.Now()
		if now.Before(s.writeDeadline) {
			if s.writeTimer != nil {
				s.writeTimer.Reset(s.writeDeadline.Sub(now))
			}
			return
		}
		s.expireDirectionLocked(packetWriteDeadline, packetDeadlineExpired)
		return
	}
	if s.readEpochClosed || s.readDeadline.IsZero() {
		return
	}
	now := time.Now()
	if now.Before(s.readDeadline) {
		if s.readTimer != nil {
			s.readTimer.Reset(s.readDeadline.Sub(now))
		}
		return
	}
	s.expireDirectionLocked(packetReadDeadline, packetDeadlineExpired)
}

// +checklocksexclude:s.owner.mu
func (s *packetSocket) setDeadline(t time.Time, directions packetDeadline) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ownerClosed || s.owner.ctx.Err() != nil {
		return net.ErrClosed
	}
	var now time.Time
	if !t.IsZero() {
		now = time.Now()
	}
	if directions&packetReadDeadline != 0 {
		s.armReadLocked(t, now)
	}
	if directions&packetWriteDeadline != 0 {
		s.armWriteLocked(t, now)
	}
	return nil
}

func (s *packetSocket) checkContext(ctx *socketDeadlineContext, dir packetDeadline) error {
	switch ctx.reason.Load() {
	case packetDeadlineExpired:
		return os.ErrDeadlineExceeded
	case packetDeadlineClosed:
		return net.ErrClosed
	}
	if s.isClosing() {
		return net.ErrClosed
	}
	if s.deadlineExpiredNow(dir) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (s *packetSocket) operationError(ctx *socketDeadlineContext, err error) error {
	switch ctx.reason.Load() {
	case packetDeadlineExpired:
		return os.ErrDeadlineExceeded
	case packetDeadlineClosed:
		return net.ErrClosed
	}
	if s.isClosing() {
		return net.ErrClosed
	}
	return err
}

func (s *packetSocket) opError(op string, remote net.Addr, err error) error {
	if err == nil {
		return nil
	}
	return &net.OpError{Op: op, Net: s.network, Source: s.local, Addr: remote, Err: err}
}

func (c *PacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, source, _, err := c.socket.read(p)
	if err == nil || errors.Is(err, ErrMessageTruncated) {
		addr = source
	}
	return n, addr, err
}

// ReadFromAddr reads one datagram into p and returns the authenticated source
// address directly without boxing Addr into a net.Addr interface.
func (c *PacketConn) ReadFromAddr(p []byte) (int, Addr, error) {
	n, source, _, err := c.socket.read(p)
	if err != nil && !errors.Is(err, ErrMessageTruncated) {
		return n, Addr{}, err
	}
	return n, source, err
}

// ReadBatchAddr blocks for the first valid datagram and then non-blockingly
// drains up to len(bufs) total datagrams into bufs/sizes/addrs, amortizing
// operation tracking and deadline checks across the batch. If slot i truncates,
// it records the truncated copy at i and returns (i+1, ErrMessageTruncated).
func (c *PacketConn) ReadBatchAddr(bufs [][]byte, sizes []int, addrs []Addr) (int, error) {
	return c.socket.readBatch(bufs, sizes, addrs)
}

func (s *packetSocket) readBatch(bufs [][]byte, sizes []int, addrs []Addr) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	if len(sizes) < len(bufs) || len(addrs) < len(bufs) {
		return 0, s.opError("read", nil, io.ErrShortBuffer)
	}
	if err := s.beginOp(); err != nil {
		return 0, s.opError("read", nil, err)
	}
	defer s.endOp()
	ctx := s.readCtx.Load()

	// Wait for the first valid datagram.
	count := 0
	for count == 0 {
		if err := s.checkContext(ctx, packetReadDeadline); err != nil {
			return 0, s.opError("read", nil, err)
		}
		var (
			message    *destination.ReceivedMessage
			receiveErr error
		)
		if s.tryRecv != nil {
			var ok bool
			message, ok, receiveErr = s.tryRecv.TryReceive()
			if !ok && receiveErr == nil {
				message, receiveErr = s.subscription.Receive(ctx)
			}
		} else {
			message, receiveErr = s.subscription.Receive(ctx)
		}
		if receiveErr != nil {
			return 0, s.opError("read", nil, s.operationError(ctx, receiveErr))
		}
		if message == nil {
			continue
		}
		payload, from, _, valid := s.decode(message.Delivery)
		if !valid {
			message.Release()
			continue
		}
		if err := s.checkContext(ctx, packetReadDeadline); err != nil {
			message.Release()
			return 0, s.opError("read", nil, err)
		}
		n := copy(bufs[0], payload)
		sizes[0] = n
		addrs[0] = from
		truncated := n < len(payload)
		message.Release()
		count = 1
		if truncated {
			return count, s.opError("read", nil, ErrMessageTruncated)
		}
	}

	if s.tryRecv == nil {
		return count, nil
	}

	// Non-blockingly drain remaining queued datagrams up to len(bufs).
	for count < len(bufs) {
		if s.checkContext(ctx, packetReadDeadline) != nil {
			// Return already-copied packets so callers never lose received data;
			// the next read observes cancellation or deadline expiry.
			return count, nil
		}
		message, ok, receiveErr := s.tryRecv.TryReceive()
		if receiveErr != nil || !ok {
			return count, nil
		}
		if message == nil {
			continue
		}
		payload, from, _, valid := s.decode(message.Delivery)
		if !valid {
			message.Release()
			continue
		}
		n := copy(bufs[count], payload)
		sizes[count] = n
		addrs[count] = from
		truncated := n < len(payload)
		message.Release()
		count++
		if truncated {
			return count, s.opError("read", nil, ErrMessageTruncated)
		}
	}
	return count, nil
}

func (c *UnauthPacketConn) ReadPacket(p []byte) (int, UnauthPacket, error) {
	n, _, meta, err := c.socket.read(p)
	return n, meta, err
}

func (s *packetSocket) read(p []byte) (n int, source Addr, meta UnauthPacket, err error) {
	defer func() {
		if err != nil {
			err = s.opError("read", nil, err)
		}
	}()
	if err = s.beginOp(); err != nil {
		return 0, source, meta, err
	}
	defer s.endOp()
	ctx := s.readCtx.Load()
	for {
		if err = s.checkContext(ctx, packetReadDeadline); err != nil {
			return 0, Addr{}, UnauthPacket{}, err
		}
		var (
			message    *destination.ReceivedMessage
			receiveErr error
		)
		if s.tryRecv != nil {
			var ok bool
			message, ok, receiveErr = s.tryRecv.TryReceive()
			if !ok && receiveErr == nil {
				message, receiveErr = s.subscription.Receive(ctx)
			}
		} else {
			message, receiveErr = s.subscription.Receive(ctx)
		}
		if receiveErr != nil {
			return 0, Addr{}, UnauthPacket{}, s.operationError(ctx, receiveErr)
		}
		if message == nil {
			continue
		}
		payload, from, info, valid := s.decode(message.Delivery)
		if !valid {
			message.Release()
			continue
		}
		if err = s.checkContext(ctx, packetReadDeadline); err != nil {
			message.Release()
			return 0, Addr{}, UnauthPacket{}, err
		}
		n = copy(p, payload)
		if n < len(payload) {
			err = ErrMessageTruncated
		}
		message.Release()
		return n, from, info, err
	}
}
func (s *packetSocket) decode(delivery destination.Delivery) ([]byte, Addr, UnauthPacket, bool) {
	var source Addr
	var meta UnauthPacket
	if delivery.Protocol != s.protocol || delivery.ToPort != s.local.Port || len(delivery.Payload) > MaxReceiveDatagramSize {
		return nil, source, meta, false
	}
	if delivery.To != (Hash{}) && delivery.To != s.local.Hash {
		return nil, source, meta, false
	}
	var payload []byte
	switch s.protocol {
	case 17:
		packet, err := dataplane.DatagramParseV1(delivery.Payload)
		if err != nil {
			return nil, source, meta, false
		}
		valid, err := packet.Verify()
		if err != nil || !valid {
			return nil, source, meta, false
		}
		source.Hash = packet.From.Hash()
		payload = packet.Payload
	case 19:
		packet, err := dataplane.DatagramParseV2(delivery.Payload)
		if err != nil {
			return nil, source, meta, false
		}
		now := time.Now().Unix()
		if now < 0 || now > math.MaxUint32 {
			return nil, source, meta, false
		}
		valid, err := packet.VerifyTargetAt(s.local.Hash, uint32(now))
		if err != nil || !valid {
			return nil, source, meta, false
		}
		source.Hash = packet.From.Hash()
		payload = packet.Payload
	case 20:
		packet, err := dataplane.DatagramParseV3(delivery.Payload)
		if err != nil {
			return nil, source, meta, false
		}
		meta = UnauthPacket{ClaimedSource: packet.From, HasClaimedSource: true, FromPort: delivery.FromPort}
		payload = packet.Payload
	case 18:
		meta.FromPort = delivery.FromPort
		payload = delivery.Payload
	case dataplane.DatagramProtocolSession:
		if delivery.From == (Hash{}) {
			return nil, Addr{}, UnauthPacket{}, false
		}
		source.Hash = delivery.From
		source.Port = delivery.FromPort
		payload = delivery.Payload
	default:
		return nil, source, meta, false
	}
	if s.protocol == 17 || s.protocol == 19 {
		if delivery.From != (Hash{}) && delivery.From != source.Hash {
			return nil, Addr{}, UnauthPacket{}, false
		}
		source.Port = delivery.FromPort
	}
	return payload, source, meta, true
}

func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var target Addr
	switch value := addr.(type) {
	case Addr:
		target = value
	case *Addr:
		if value != nil {
			target = *value
		}
	}
	return c.socket.write(p, target)
}

// WriteToAddr writes one datagram to target directly without boxing Addr into
// a net.Addr interface.
func (c *PacketConn) WriteToAddr(p []byte, target Addr) (int, error) {
	return c.socket.write(p, target)
}

func (c *UnauthPacketConn) WriteTo(p []byte, target Addr) (int, error) {
	return c.socket.write(p, target)
}

func (s *packetSocket) write(p []byte, target Addr) (n int, err error) {
	defer func() {
		if err != nil {
			err = s.opError("write", target, err)
		}
	}()
	if err = s.beginOp(); err != nil {
		return 0, err
	}
	defer s.endOp()
	ctx := s.writeCtx.Load()
	if err = s.checkContext(ctx, packetWriteDeadline); err != nil {
		return 0, err
	}
	if target.Hash == (Hash{}) || target.Port == 0 {
		return 0, ErrAddressInvalid
	}
	if len(p) > s.maxPayload {
		return 0, ErrMessageTooLarge
	}
	select {
	case s.owner.owner.packetWrites <- struct{}{}:
		defer func() { <-s.owner.owner.packetWrites }()
	default:
		return 0, ErrResourceLimit
	}
	if err = s.checkContext(ctx, packetWriteDeadline); err != nil {
		return 0, err
	}
	if target.Hash != s.local.Hash {
		if s.preparing == nil {
			return 0, ErrUnsupportedIdentity
		}
		if err = s.preparing.PrepareDestination(ctx, target.Hash); err != nil {
			return 0, s.operationError(ctx, err)
		}
	}
	if err = s.checkContext(ctx, packetWriteDeadline); err != nil {
		return 0, err
	}
	if s.protocol == dataplane.DatagramProtocolSession {
		// Protocol 241 carries no additional datagram framing header and
		// DestinationEndpoint.SendMessage synchronously consumes/copies Payload
		// before returning, so skip intermediate slab acquisition and copying.
		err = s.endpoint.SendMessage(ctx, destination.Delivery{
			From:     s.local.Hash,
			To:       target.Hash,
			FromPort: s.local.Port,
			ToPort:   target.Port,
			Protocol: s.protocol,
			Payload:  p,
		})
		if err != nil {
			return 0, s.operationError(ctx, err)
		}
		return len(p), nil
	}
	frameSize := len(p) + MaxSendDatagramSize - s.maxPayload
	storage, ok := packet.Acquire(0, frameSize)
	if !ok {
		return 0, ErrResourceLimit
	}
	defer storage.Release()
	buffer, ok := storage.Append(frameSize)
	if !ok {
		return 0, ErrResourceLimit
	}
	defer clear(buffer)
	var encoded int
	switch s.protocol {
	case 17:
		encoded, err = s.endpoint.MarshalDatagramV1To(buffer[:], p)
	case 19:
		encoded, err = s.modern.MarshalDatagramV2To(buffer[:], target.Hash, p)
	case 20:
		encoded, err = s.modern.MarshalDatagramV3To(buffer[:], p)
	case 18:
		encoded = copy(buffer[:], p)
	}
	if err != nil {
		return 0, s.operationError(ctx, err)
	}
	if encoded < 0 || encoded > len(buffer) {
		return 0, ErrMessageTooLarge
	}
	if err = s.checkContext(ctx, packetWriteDeadline); err != nil {
		return 0, err
	}
	err = s.endpoint.SendMessage(ctx, destination.Delivery{From: s.local.Hash, To: target.Hash, FromPort: s.local.Port, ToPort: target.Port, Protocol: s.protocol, Payload: buffer[:encoded]})
	if err != nil {
		return 0, s.operationError(ctx, err)
	}
	return len(p), nil
}
