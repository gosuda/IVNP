package vtls

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
)

const (
	minKeyUpdateBytes = 128 << 20 // 128 MiB minimum before automatic KeyUpdate
	maxKeyUpdateBytes = 512 << 20 // 512 MiB maximum before automatic KeyUpdate

	vtlsSteadyPadThreshold = 2176
	vtlsSteadyMaxPad       = 144
	vtlsClientBoostCeiling = 1400
	vtlsServerBoostCeiling = 4096

	initialWriteQueueCap = 16
	writeQueueCapacity   = 64
	writeQueueMaxBytes   = 512 << 10                                            // 512 KiB per-session send queue budget (keeps kernel TCP backpressure tight)
	maxBatchRecords      = 1                                                    // flush each authentic 16 KiB Chrome TLS 1.3 record directly to TCP
	maxTLSRecordWire     = tlsRecordHeaderLen + maxRecordPlaintext + aeadTagLen // 16405 B
	wireBufPoolBytes     = maxTLSRecordWire                                     // maps to slab32768 (16405 B max record)
	readBufferBytes      = 64 << 10                                             // 64 KiB sliding TCP read buffer
)

// Compile-time DPI camouflage invariant: VTLS must always flush each authentic
// 16 KiB Chrome TLS 1.3 ApplicationData record individually (maxBatchRecords == 1).
var (
	_ [1 - maxBatchRecords]byte
	_ [maxBatchRecords - 1]byte
)

type vtlsWriteReq struct {
	lease       *pool.Lease
	done        chan error
	n           int
	inline      [frameHeaderLen]byte
	useInline   bool
	isKeepalive bool
	isAppFrame  bool
	keyUpdate   bool
	requestUpd  bool
	flushSync   bool
}

type vtlsWriteQueue struct {
	// +checklocks:mu
	ring []vtlsWriteReq
	// +checklocks:mu
	finalReq vtlsWriteReq
	// +checklocks:mu
	notFull chan struct{}
	notify  chan struct{}
	// +checklocks:mu
	head int
	// +checklocks:mu
	count int
	// +checklocks:mu
	pendingBytes int
	mu           sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	hasFinalReq bool
}

// Session is an established, non-ratcheting VTLS TLS 1.3 transport session
// carrying a continuous 3-byte-framed byte stream across full 16 KiB TLS 1.3
// ApplicationData records.
type Session struct {
	// Read-mostly immutable handles and lifecycle flags (isolated from hot
	// TX/RX per-record counters so readers never bounce against writeLoop).
	conn                  net.Conn
	clock                 func() time.Time
	epoch                 time.Time
	closeCh               chan struct{}
	writeStop             chan struct{}
	writeDone             chan struct{}
	closed                atomic.Bool
	writeClosed           atomic.Bool
	pendingKeyUpdate      atomic.Bool
	manualAppRelNano      atomic.Int64
	padSmallRecords       bool
	isServer              bool
	clientSupportsRICache bool
	negotiatedGroup       uint16
	negotiatedSuite       uint16
	closeOnce             sync.Once

	// Owned exclusively by writeLoop until writeDone closes (isolated from
	// read-mostly fields and RX state).
	_                parallelism.CacheLinePad
	sendCipher       *TrafficCipher
	sentSinceRotate  uint64
	keyUpdateTarget  uint64
	txBytesTotal     uint64
	shaper           veil.TrafficShaper
	sendRotations    atomic.Uint64
	txBytes          atomic.Uint64
	lastTxAppRelNano atomic.Int64

	_          parallelism.CacheLinePad
	writeQueue vtlsWriteQueue
	writeErrMu sync.Mutex
	// +checklocks:writeErrMu
	writeErr error

	// Isolated RX single-writer state (written only under readMu).
	_      parallelism.CacheLinePad
	readMu sync.Mutex
	// +checklocks:readMu
	recvCipher *TrafficCipher
	// +checklocks:readMu
	rawBuf []byte
	// +checklocks:readMu
	rawOff int
	// +checklocks:readMu
	rawEnd int
	// +checklocks:readMu
	plainBuf []byte
	// +checklocks:readMu
	plainOff int
	// +checklocks:readMu
	plainEnd int
	// +checklocks:readMu
	rxBytesTotal uint64
	// +checklocks:readMu
	recordRxRelNano int64
	// +checklocks:readMu
	recordAppMarked bool
	// +checklocks:readMu
	readFramesActive bool
	// +checklocks:readMu
	wipePending bool

	recvRotations    atomic.Uint64
	rxBytes          atomic.Uint64
	lastRxRelNano    atomic.Int64
	lastRxAppRelNano atomic.Int64
}

func (s *Session) nextRecordPadLenAt(plainLen, maxExtra int, nowNano int64) int {
	if maxExtra <= 0 {
		s.shaper.RecordTX(nowNano)
		return 0
	}
	boostCeiling := vtlsClientBoostCeiling
	if s.isServer {
		boostCeiling = vtlsServerBoostCeiling
	}
	return s.shaper.NextPadLen(nowNano, plainLen, maxExtra, vtlsSteadyPadThreshold, vtlsSteadyMaxPad, boostCeiling)
}

func nextKeyUpdateTarget() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	span := uint64(maxKeyUpdateBytes - minKeyUpdateBytes)
	return minKeyUpdateBytes + (binary.LittleEndian.Uint64(b[:]) % span)
}

type vtlsSessionOptions struct {
	clock                 func() time.Time
	padSmallRecords       bool
	isServer              bool
	clientSupportsRICache bool
}

func newSession(conn net.Conn, suite uint16, negotiatedGroup uint16, sendSecret, recvSecret [32]byte) (*Session, error) {
	sendCipher, err := newTrafficCipher(suite, sendSecret)
	if err != nil {
		return nil, err
	}
	recvCipher, err := newTrafficCipher(suite, recvSecret)
	if err != nil {
		sendCipher.Wipe()
		return nil, err
	}
	return newSessionWithCiphers(conn, negotiatedGroup, sendCipher, recvCipher, nil, vtlsSessionOptions{}), nil
}

func newSessionWithCiphers(conn net.Conn, negotiatedGroup uint16, sendCipher, recvCipher *TrafficCipher, initialRx []byte, opts vtlsSessionOptions) *Session {
	rawBuf := make([]byte, readBufferBytes)
	var plainBuf []byte
	plainEnd := 0
	if len(initialRx) > 0 {
		if len(initialRx) <= len(rawBuf) {
			copy(rawBuf, initialRx)
			plainBuf = rawBuf[:len(initialRx)]
		} else {
			plainBuf = append([]byte(nil), initialRx...)
		}
		plainEnd = len(initialRx)
	}
	var suite uint16
	if sendCipher != nil {
		suite = sendCipher.suite
	}
	clock := opts.clock
	if clock == nil {
		clock = time.Now
	}
	var shaper veil.TrafficShaper
	if opts.padSmallRecords {
		shaper = veil.NewTrafficShaper(veil.TransportVTLS, opts.isServer)
	}
	s := &Session{
		conn:                  conn,
		negotiatedGroup:       negotiatedGroup,
		negotiatedSuite:       suite,
		sendCipher:            sendCipher,
		clock:                 clock,
		epoch:                 clock(),
		keyUpdateTarget:       nextKeyUpdateTarget(),
		shaper:                shaper,
		padSmallRecords:       opts.padSmallRecords,
		isServer:              opts.isServer,
		clientSupportsRICache: opts.clientSupportsRICache,
		writeQueue: vtlsWriteQueue{
			notify: make(chan struct{}, 1),
		},
		closeCh:    make(chan struct{}),
		writeStop:  make(chan struct{}),
		writeDone:  make(chan struct{}),
		recvCipher: recvCipher,
		rawBuf:     rawBuf,
		plainBuf:   plainBuf,
		plainEnd:   plainEnd,
	}
	go s.writeLoop()
	return s
}

// Conn returns the underlying TCP connection.
func (s *Session) Conn() net.Conn { return s.conn }

// NegotiatedGroup returns the TLS 1.3 key_share group negotiated during the
// handshake (veil.GroupX25519MLKEM768 or veil.GroupX25519).
func (s *Session) NegotiatedGroup() uint16 {
	if s == nil {
		return 0
	}
	return s.negotiatedGroup
}

// NegotiatedCipherSuite returns the TLS 1.3 cipher suite negotiated during the
// handshake (veil.CipherSuiteAES128GCM or veil.CipherSuiteChaCha20Poly1305).
func (s *Session) NegotiatedCipherSuite() uint16 {
	if s == nil {
		return 0
	}
	return s.negotiatedSuite
}

// ClientSupportsRICache reports whether the authenticated client advertised
// veil.AuthFlagRouterInfoCache during the TLS 1.3 handshake.
func (s *Session) ClientSupportsRICache() bool {
	if s == nil {
		return false
	}
	return s.clientSupportsRICache
}

// TotalBytes returns cumulative encrypted RX + TX record bytes on this session
// (never reset by RFC 8446 KeyUpdate).
func (s *Session) TotalBytes() uint64 {
	if s == nil {
		return 0
	}
	return s.txBytes.Load() + s.rxBytes.Load()
}

// LastRxTime returns the timestamp of the most recently authenticated inbound
// TLS 1.3 record in the session clock domain.
func (s *Session) LastRxTime() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.epoch.Add(time.Duration(s.lastRxRelNano.Load()))
}

// LastAppActivityTime returns the timestamp of the most recent application-data
// activity (FrameI2NP TX or RX), excluding keepalives and control frames.
func (s *Session) LastAppActivityTime() time.Time {
	if s == nil {
		return time.Time{}
	}
	rel := max(s.lastTxAppRelNano.Load(), s.lastRxAppRelNano.Load(), s.manualAppRelNano.Load())
	return s.epoch.Add(time.Duration(rel))
}

// RecordAppActivity records application-layer activity in the session clock domain.
func (s *Session) RecordAppActivity() {
	if s == nil {
		return
	}
	rel := int64(s.clock().Sub(s.epoch))
	for {
		cur := s.manualAppRelNano.Load()
		if rel <= cur || s.manualAppRelNano.CompareAndSwap(cur, rel) {
			return
		}
	}
}

// RemoteAddr returns the remote TCP address.
func (s *Session) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// LocalAddr returns the local TCP address.
func (s *Session) LocalAddr() net.Addr { return s.conn.LocalAddr() }

// WriteClosed reports whether outbound writes have been sealed via CloseWrites
// or Close.
func (s *Session) WriteClosed() bool {
	return s == nil || s.closed.Load() || s.writeClosed.Load()
}

// CloseWrites atomically seals the outbound write queue against subsequent
// callers and schedules one final control frame (such as FrameClose) to be
// transmitted strictly after all already-queued frames while keeping the read
// half open for crossed-dial draining.
func (s *Session) CloseWrites(frameType uint8) error {
	if s == nil || s.closed.Load() {
		return ErrClosed
	}
	req := vtlsWriteReq{
		inline:    [frameHeaderLen]byte{frameType, 0, 0},
		useInline: true,
	}
	q := &s.writeQueue
	q.mu.Lock()
	if q.closed || s.closed.Load() {
		q.mu.Unlock()
		return s.closedWriteErr()
	}
	q.closed = true
	s.writeClosed.Store(true)
	q.finalReq = req
	q.hasFinalReq = true
	if q.notFull != nil {
		close(q.notFull)
		q.notFull = nil
	}
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return nil
}

// SetReadDeadline sets the read deadline on the underlying TCP connection.
func (s *Session) SetReadDeadline(t time.Time) error { return s.conn.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline on the underlying TCP connection.
func (s *Session) SetWriteDeadline(t time.Time) error { return s.conn.SetWriteDeadline(t) }

func (s *Session) loadWriteErr() error {
	s.writeErrMu.Lock()
	err := s.writeErr
	s.writeErrMu.Unlock()
	return err
}

func (s *Session) storeWriteErr(err error) {
	if err == nil {
		return
	}
	s.writeErrMu.Lock()
	if s.writeErr == nil {
		s.writeErr = err
	}
	s.writeErrMu.Unlock()
}

// WriteFrame enqueues one inner frame onto the pipelined TLS 1.3 byte stream.
func (s *Session) WriteFrame(frameType uint8, payload []byte) error {
	return s.WriteFramePartsContext(context.Background(), frameType, payload, nil)
}

// WriteFrameContext enqueues one inner frame while honoring ctx cancellation
// without tearing down the session on backpressure cancellation.
func (s *Session) WriteFrameContext(ctx context.Context, frameType uint8, payload []byte) error {
	return s.WriteFramePartsContext(ctx, frameType, payload, nil)
}

// WriteFramePartsContext concatenates part1 and part2 into one inner frame
// directly inside a pooled slab lease (zero heap allocations in steady state).
func (s *Session) WriteFramePartsContext(ctx context.Context, frameType uint8, part1, part2 []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() || s.writeClosed.Load() {
		return s.closedWriteErr()
	}
	totalLen := len(part1) + len(part2)
	if totalLen > maxAssembledFrame {
		return ErrFrame
	}
	req, err := buildWriteReq(frameType, part1, part2, false)
	if err != nil {
		return err
	}
	return s.enqueueWrite(ctx, req)
}

// WriteFrameSync writes one inner frame and waits until writeLoop flushes it
// to the underlying TCP connection. Used during handshake RouterInfo exchange.
func (s *Session) WriteFrameSync(ctx context.Context, frameType uint8, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() || s.writeClosed.Load() {
		return s.closedWriteErr()
	}
	if len(payload) > maxAssembledFrame {
		return ErrFrame
	}
	req, err := buildWriteReq(frameType, payload, nil, true)
	if err != nil {
		return err
	}
	if err := s.enqueueWrite(ctx, req); err != nil {
		return err
	}
	select {
	case err := <-req.done:
		return err
	case <-s.writeDone:
		if werr := s.loadWriteErr(); werr != nil {
			return werr
		}
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func buildWriteReq(frameType uint8, part1, part2 []byte, flushSync bool) (vtlsWriteReq, error) {
	totalLen := len(part1) + len(part2)
	var done chan error
	if flushSync {
		done = make(chan error, 1)
	}
	isKeepalive := frameType == FrameKeepalive
	isAppFrame := frameType == FrameI2NP
	if totalLen == 0 {
		return vtlsWriteReq{
			inline:      [frameHeaderLen]byte{frameType, 0, 0},
			useInline:   true,
			isKeepalive: isKeepalive,
			isAppFrame:  isAppFrame,
			flushSync:   flushSync,
			done:        done,
		}, nil
	}
	wireLen := frameHeaderLen + totalLen
	lease, ok := pool.AcquireLease(wireLen)
	if !ok {
		return vtlsWriteReq{}, ErrFrame
	}
	buf, ok := lease.Bytes(wireLen)
	if !ok {
		lease.Release()
		return vtlsWriteReq{}, ErrFrame
	}
	buf[0] = frameType
	binary.BigEndian.PutUint16(buf[1:3], uint16(totalLen))
	n := copy(buf[frameHeaderLen:], part1)
	copy(buf[frameHeaderLen+n:], part2)
	return vtlsWriteReq{
		lease:       lease,
		n:           wireLen,
		isKeepalive: isKeepalive,
		isAppFrame:  isAppFrame,
		flushSync:   flushSync,
		done:        done,
	}, nil
}

func (s *Session) closedWriteErr() error {
	if werr := s.loadWriteErr(); werr != nil {
		return werr
	}
	return ErrClosed
}

// +checklocks:q.mu
func (q *vtlsWriteQueue) growLocked() {
	if len(q.ring) == 0 {
		q.ring = make([]vtlsWriteReq, initialWriteQueueCap)
		q.head = 0
		return
	}
	newCap := min(len(q.ring)*2, writeQueueCapacity)
	grown := make([]vtlsWriteReq, newCap)
	first := copy(grown, q.ring[q.head:])
	if first < q.count {
		copy(grown[first:], q.ring[:q.count-first])
	}
	clear(q.ring)
	q.ring = grown
	q.head = 0
}

func (s *Session) writeQueueLen() int {
	q := &s.writeQueue
	q.mu.Lock()
	n := q.count
	q.mu.Unlock()
	return n
}

func (s *Session) writeQueueBytes() int {
	q := &s.writeQueue
	q.mu.Lock()
	n := q.pendingBytes
	q.mu.Unlock()
	return n
}

func (s *Session) drainWriteQueue(err error) {
	q := &s.writeQueue
	q.mu.Lock()
	q.closed = true
	for q.count > 0 {
		req := q.ring[q.head]
		q.ring[q.head] = vtlsWriteReq{}
		q.head = (q.head + 1) & (len(q.ring) - 1)
		q.count--
		req.release()
		if req.done != nil {
			req.done <- err
		}
	}
	q.head = 0
	q.pendingBytes = 0
	q.ring = nil
	if q.hasFinalReq {
		q.finalReq.release()
		q.finalReq = vtlsWriteReq{}
		q.hasFinalReq = false
	}
	if q.notFull != nil {
		close(q.notFull)
		q.notFull = nil
	}
	q.mu.Unlock()
}

func (s *Session) enqueueWrite(ctx context.Context, req vtlsWriteReq) error {
	q := &s.writeQueue
	reqBytes := req.queuedBytes()
	for {
		if s.closed.Load() || s.writeClosed.Load() {
			req.release()
			return s.closedWriteErr()
		}
		q.mu.Lock()
		if q.closed || s.closed.Load() {
			q.mu.Unlock()
			req.release()
			return s.closedWriteErr()
		}
		if q.count < writeQueueCapacity && q.pendingBytes+reqBytes <= writeQueueMaxBytes {
			if q.count == len(q.ring) {
				q.growLocked()
			}
			tail := (q.head + q.count) & (len(q.ring) - 1)
			q.ring[tail] = req
			wasEmpty := q.count == 0
			q.count++
			q.pendingBytes += reqBytes
			q.mu.Unlock()
			if wasEmpty {
				select {
				case q.notify <- struct{}{}:
				default:
				}
			}
			return nil
		}
		if q.notFull == nil {
			q.notFull = make(chan struct{})
		}
		waitCh := q.notFull
		q.mu.Unlock()

		select {
		case <-waitCh:
		case <-s.closeCh:
			req.release()
			return s.closedWriteErr()
		case <-s.writeStop:
			req.release()
			return s.closedWriteErr()
		case <-ctx.Done():
			req.release()
			return ctx.Err()
		}
	}
}

func (s *Session) popWriteReq() (vtlsWriteReq, bool) {
	q := &s.writeQueue
	for {
		if s.closed.Load() {
			return vtlsWriteReq{}, false
		}
		q.mu.Lock()
		if q.count > 0 {
			req := q.ring[q.head]
			q.ring[q.head] = vtlsWriteReq{}
			q.head = (q.head + 1) & (len(q.ring) - 1)
			q.count--
			q.pendingBytes -= req.queuedBytes()
			if q.notFull != nil {
				close(q.notFull)
				q.notFull = nil
			}
			q.mu.Unlock()
			return req, true
		}
		if q.hasFinalReq {
			req := q.finalReq
			q.finalReq = vtlsWriteReq{}
			q.hasFinalReq = false
			q.mu.Unlock()
			return req, true
		}
		closed := q.closed
		q.mu.Unlock()
		if closed {
			return vtlsWriteReq{}, false
		}
		select {
		case <-q.notify:
		case <-s.closeCh:
			return vtlsWriteReq{}, false
		}
	}
}

func (s *Session) tryPopWriteReq() (vtlsWriteReq, bool) {
	if s.closed.Load() {
		return vtlsWriteReq{}, false
	}
	q := &s.writeQueue
	q.mu.Lock()
	if q.count == 0 {
		if q.hasFinalReq {
			req := q.finalReq
			q.finalReq = vtlsWriteReq{}
			q.hasFinalReq = false
			q.mu.Unlock()
			return req, true
		}
		q.mu.Unlock()
		return vtlsWriteReq{}, false
	}
	req := q.ring[q.head]
	q.ring[q.head] = vtlsWriteReq{}
	q.head = (q.head + 1) & (len(q.ring) - 1)
	q.count--
	q.pendingBytes -= req.queuedBytes()
	if q.notFull != nil {
		close(q.notFull)
		q.notFull = nil
	}
	q.mu.Unlock()
	return req, true
}

func (r *vtlsWriteReq) queuedBytes() int {
	if r.useInline {
		return frameHeaderLen
	}
	return r.n
}

func (r *vtlsWriteReq) release() {
	if r.lease != nil {
		r.lease.ReleaseSensitive()
		r.lease = nil
	}
	clear(r.inline[:])
	r.n = 0
}

// WriteKeepalive sends a zero-length keepalive frame inside a TLS 1.3 ApplicationData record.
func (s *Session) WriteKeepalive() error {
	return s.WriteFrame(FrameKeepalive, nil)
}

// RotateSendKey sends an RFC 8446 KeyUpdate handshake record and advances the
// outbound traffic secret without DH ratcheting.
func (s *Session) RotateSendKey(requestPeerUpdate bool) error {
	if s.closed.Load() || s.writeClosed.Load() {
		return s.closedWriteErr()
	}
	req := vtlsWriteReq{
		keyUpdate:  true,
		requestUpd: requestPeerUpdate,
		done:       make(chan error, 1),
	}
	if err := s.enqueueWrite(context.Background(), req); err != nil {
		return err
	}
	select {
	case err := <-req.done:
		return err
	case <-s.writeDone:
		if werr := s.loadWriteErr(); werr != nil {
			return werr
		}
		return ErrClosed
	}
}

type vtlsWriterState struct {
	s               *Session
	wireBuf         []byte
	recStart        int
	plainLen        int
	recordsInBatch  int
	dirtyHighWater  int
	hasNonKeepalive bool
	hasAppFrame     bool
}

func (w *vtlsWriterState) markDirty(end int) {
	if end > w.dirtyHighWater {
		w.dirtyHighWater = end
	}
}

func (w *vtlsWriterState) sealCurrentRecord() error {
	if w.plainLen == 0 {
		w.hasNonKeepalive = false
		w.hasAppFrame = false
		return nil
	}
	hasNonKeepalive := w.hasNonKeepalive
	hasAppFrame := w.hasAppFrame
	w.hasNonKeepalive = false
	w.hasAppFrame = false
	maxExtra := min(maxAppRecordPayload-w.plainLen, len(w.wireBuf)-w.recStart-tlsRecordHeaderLen-w.plainLen-1-aeadTagLen)
	wantPad := w.s.padSmallRecords && hasNonKeepalive
	var nowNano int64
	if wantPad || hasAppFrame {
		nowNano = int64(w.s.clock().Sub(w.s.epoch))
	}
	padLen := 0
	if wantPad {
		padLen = w.s.nextRecordPadLenAt(w.plainLen, maxExtra, nowNano)
	}
	w.markDirty(w.recStart + tlsRecordHeaderLen + w.plainLen + 1 + padLen + aeadTagLen)
	rec, err := w.s.sendCipher.SealRecordInPlaceWithPadding(w.wireBuf[w.recStart:], w.plainLen, padLen, veil.TLSRecordApplicationData)
	if err != nil {
		return err
	}
	w.recStart += len(rec)
	w.markDirty(w.recStart)
	w.s.sentSinceRotate += uint64(w.plainLen + padLen)
	w.s.txBytesTotal += uint64(len(rec))
	w.s.txBytes.Store(w.s.txBytesTotal)
	if hasAppFrame {
		w.s.lastTxAppRelNano.Store(nowNano)
	}
	w.plainLen = 0
	w.recordsInBatch++
	return nil
}

func (w *vtlsWriterState) flushWire() error {
	if err := w.sealCurrentRecord(); err != nil {
		return err
	}
	if w.recStart == 0 {
		return nil
	}
	err := writeAll(w.s.conn, w.wireBuf[:w.recStart])
	w.recStart = 0
	w.recordsInBatch = 0
	return err
}

func (w *vtlsWriterState) sendKeyUpdate(requestPeerUpdate bool) error {
	if err := w.flushWire(); err != nil {
		return err
	}
	msg := veil.BuildKeyUpdate(requestPeerUpdate)
	w.markDirty(tlsRecordHeaderLen + len(msg) + 1 + aeadTagLen)
	sealed, err := w.s.sendCipher.SealRecord(w.wireBuf[:0], veil.TLSRecordHandshake, msg, 0)
	if err != nil {
		return err
	}
	w.markDirty(len(sealed))
	if err = writeAll(w.s.conn, sealed); err != nil {
		return err
	}
	if err = w.s.sendCipher.Rotate(); err != nil {
		return err
	}
	w.s.sentSinceRotate = 0
	w.s.keyUpdateTarget = nextKeyUpdateTarget()
	w.s.sendRotations.Add(1)
	return nil
}

func (w *vtlsWriterState) appendStream(data []byte, isKeepalive, isAppFrame bool) error {
	for len(data) > 0 {
		if w.plainLen == 0 && w.recStart+maxTLSRecordWire > len(w.wireBuf) {
			if err := w.flushWire(); err != nil {
				return err
			}
		}
		space := maxAppRecordPayload - w.plainLen
		dstStart := w.recStart + tlsRecordHeaderLen + w.plainLen
		copyLen := min(len(data), space)
		w.markDirty(dstStart + copyLen)
		n := copy(w.wireBuf[dstStart:w.recStart+tlsRecordHeaderLen+maxAppRecordPayload], data)
		w.plainLen += n
		if !isKeepalive {
			w.hasNonKeepalive = true
		}
		if isAppFrame {
			w.hasAppFrame = true
		}
		data = data[n:]
		if n < space {
			continue
		}
		if err := w.sealCurrentRecord(); err != nil {
			return err
		}
		if w.recordsInBatch < maxBatchRecords && w.recStart+maxTLSRecordWire <= len(w.wireBuf) {
			continue
		}
		if err := w.flushWire(); err != nil {
			return err
		}
		if w.s.sentSinceRotate >= w.s.keyUpdateTarget {
			if err := w.sendKeyUpdate(false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *vtlsWriterState) failLoop(err error, pendingDone chan error) {
	w.s.storeWriteErr(err)
	w.s.closed.Store(true)
	_ = w.s.conn.Close()
	if pendingDone != nil {
		pendingDone <- err
	}
}

func (w *vtlsWriterState) processReq(req vtlsWriteReq) error {
	if req.keyUpdate {
		err := w.sendKeyUpdate(req.requestUpd)
		if err != nil {
			w.failLoop(err, req.done)
			return err
		}
		if req.done != nil {
			req.done <- nil
		}
		return nil
	}
	var data []byte
	if req.useInline {
		data = req.inline[:]
	} else if req.lease != nil {
		var ok bool
		data, ok = req.lease.Bytes(req.n)
		if !ok {
			req.release()
			if req.done != nil {
				req.done <- ErrFrame
			}
			return nil
		}
	}
	err := w.appendStream(data, req.isKeepalive, req.isAppFrame)
	req.release()
	if err != nil {
		w.failLoop(err, req.done)
		return err
	}
	if !req.flushSync {
		return nil
	}
	if err = w.flushWire(); err != nil {
		w.failLoop(err, req.done)
		return err
	}
	if req.done != nil {
		req.done <- nil
	}
	return nil
}

func (w *vtlsWriterState) runBurst(first vtlsWriteReq) error {
	if w.s.pendingKeyUpdate.Load() && w.s.pendingKeyUpdate.Swap(false) {
		if err := w.sendKeyUpdate(false); err != nil {
			first.release()
			w.failLoop(err, first.done)
			return err
		}
	}
	if err := w.processReq(first); err != nil {
		return err
	}
	for {
		next, ok := w.s.tryPopWriteReq()
		if !ok {
			break
		}
		if err := w.processReq(next); err != nil {
			return err
		}
		if w.recordsInBatch >= maxBatchRecords || w.recStart+maxTLSRecordWire > len(w.wireBuf) {
			if err := w.flushWire(); err != nil {
				w.failLoop(err, nil)
				return err
			}
			if w.s.sentSinceRotate >= w.s.keyUpdateTarget {
				if err := w.sendKeyUpdate(false); err != nil {
					w.failLoop(err, nil)
					return err
				}
			}
		}
	}
	if err := w.flushWire(); err != nil {
		w.failLoop(err, nil)
		return err
	}
	if w.s.sentSinceRotate >= w.s.keyUpdateTarget {
		if err := w.sendKeyUpdate(false); err != nil {
			w.failLoop(err, nil)
			return err
		}
	}
	return nil
}

func (s *Session) writeLoop() {
	defer func() {
		// Mark only outbound writes closed here so a clean CloseWrites exit
		// keeps the read half open for crossed-dial draining; fatal write
		// errors (failLoop) and full teardown (Close) set s.closed directly.
		s.writeClosed.Store(true)
		close(s.writeStop)
		s.drainWriteQueue(s.closedWriteErr())
		close(s.writeDone)
	}()

	w := vtlsWriterState{s: s}
	for {
		first, ok := s.popWriteReq()
		if !ok {
			return
		}
		wireLease, ok := pool.AcquireLease(wireBufPoolBytes)
		if !ok {
			first.release()
			w.failLoop(ErrFrame, first.done)
			return
		}
		wireBuf, ok := wireLease.Bytes(wireBufPoolBytes)
		if !ok {
			wireLease.ReleaseSensitive()
			first.release()
			w.failLoop(ErrFrame, first.done)
			return
		}
		w.wireBuf = wireBuf
		w.recStart = 0
		w.plainLen = 0
		w.recordsInBatch = 0
		w.dirtyHighWater = 0
		w.hasNonKeepalive = false
		w.hasAppFrame = false

		err := w.runBurst(first)
		dirty := w.dirtyHighWater
		w.wireBuf = nil
		wireLease.ReleaseSensitiveBytes(dirty)
		if err != nil {
			return
		}
	}
}

// ReadFrames invokes handler for each received inner frame until handler
// returns a non-nil error or the session closes. Only one active reader
// (ReadFrames or ReadFrame) may operate on a Session at a time. The payload
// slice passed to handler is borrowed directly from the session receive buffer
// (or a pooled lease for cross-record frames), is valid strictly for the
// duration of the callback, and is wiped immediately when handler returns.
func (s *Session) ReadFrames(handler func(frameType uint8, payload []byte) error) error {
	for {
		s.readMu.Lock()
		if s.readFramesActive {
			s.readMu.Unlock()
			return ErrFrame
		}
		ft, payload, scrubView, lease, err := s.nextFrameViewLocked()
		if err != nil {
			s.readMu.Unlock()
			return err
		}
		s.readFramesActive = true
		s.readMu.Unlock()
		handlerErr, wasWiped := s.callVTLSFrameHandler(handler, ft, payload, scrubView, lease)
		if handlerErr != nil {
			return handlerErr
		}
		if wasWiped {
			return ErrClosed
		}
	}
}

// +checklocksexclude:s.readMu
func (s *Session) callVTLSFrameHandler(handler func(uint8, []byte) error, ft uint8, payload, scrubView []byte, lease *pool.Lease) (handlerErr error, wasWiped bool) {
	defer func() {
		if lease != nil {
			lease.ReleaseSensitive()
		} else if len(scrubView) > 0 {
			clear(scrubView)
		}
		s.readMu.Lock()
		s.readFramesActive = false
		if s.wipePending {
			clear(s.plainBuf)
			clear(s.rawBuf)
			s.plainBuf = nil
			s.plainOff = 0
			s.plainEnd = 0
			s.rawOff = 0
			s.rawEnd = 0
			s.wipePending = false
			wasWiped = true
		}
		s.readMu.Unlock()
	}()
	return handler(ft, payload), false
}

// ReadFrame reads the next complete inner frame, returning an owned payload copy
// and transparently handling RFC 8446 KeyUpdate records.
func (s *Session) ReadFrame() (frameType uint8, payload []byte, err error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.readFramesActive {
		return 0, nil, ErrFrame
	}

	ft, view, scrubView, lease, err := s.nextFrameViewLocked()
	if err != nil {
		return 0, nil, err
	}
	if len(view) == 0 {
		if lease != nil {
			lease.ReleaseSensitive()
		} else if len(scrubView) > 0 {
			clear(scrubView)
		}
		return ft, nil, nil
	}
	owned := make([]byte, len(view))
	copy(owned, view)
	if lease != nil {
		lease.ReleaseSensitive()
	} else if len(scrubView) > 0 {
		clear(scrubView)
	}
	return ft, owned, nil
}

// +checklocks:s.readMu
func (s *Session) nextFrameViewLocked() (uint8, []byte, []byte, *pool.Lease, error) {
	for {
		if s.closed.Load() {
			return 0, nil, nil, nil, ErrClosed
		}
		if s.plainOff == s.plainEnd {
			if err := s.readNextAppRecordLocked(); err != nil {
				return 0, nil, nil, nil, err
			}
		}
		avail := s.plainEnd - s.plainOff
		if avail >= frameHeaderLen {
			frameHeaderStart := s.plainOff
			ft := s.plainBuf[frameHeaderStart]
			flen := int(binary.BigEndian.Uint16(s.plainBuf[frameHeaderStart+1 : frameHeaderStart+3]))
			if avail >= frameHeaderLen+flen {
				payloadStart := frameHeaderStart + frameHeaderLen
				payloadEnd := payloadStart + flen
				s.plainOff = payloadEnd
				scrubView := s.plainBuf[frameHeaderStart:payloadEnd]
				if ft == FrameKeepalive {
					clear(scrubView)
					continue
				}
				if ft == FrameI2NP && !s.recordAppMarked {
					s.recordAppMarked = true
					s.lastRxAppRelNano.Store(s.recordRxRelNano)
				}
				if flen == 0 {
					return ft, nil, scrubView, nil, nil
				}
				return ft, s.plainBuf[payloadStart:payloadEnd:payloadEnd], scrubView, nil, nil
			}
			// Frame payload crosses TLS record boundary; borrow a pooled slab only for this frame.
			s.plainOff += frameHeaderLen
			lease, dst, ok := acquireAssembleLease(flen)
			if !ok {
				return 0, nil, nil, nil, ErrFrame
			}
			copied := copy(dst, s.plainBuf[s.plainOff:s.plainEnd])
			clear(s.plainBuf[frameHeaderStart:s.plainEnd])
			s.plainOff = s.plainEnd
			if err := s.readStreamBytesLocked(dst[copied:flen]); err != nil {
				lease.ReleaseSensitive()
				return 0, nil, nil, nil, err
			}
			if ft == FrameKeepalive {
				lease.ReleaseSensitive()
				continue
			}
			if ft == FrameI2NP && !s.recordAppMarked {
				s.recordAppMarked = true
				s.lastRxAppRelNano.Store(s.recordRxRelNano)
			}
			return ft, dst[:flen:flen], nil, lease, nil
		}

		// 3-byte frame header spans a TLS record boundary.
		var hdr [frameHeaderLen]byte
		if err := s.readStreamBytesLocked(hdr[:]); err != nil {
			return 0, nil, nil, nil, err
		}
		ft := hdr[0]
		flen := int(binary.BigEndian.Uint16(hdr[1:3]))
		if flen == 0 {
			if ft == FrameKeepalive {
				continue
			}
			if ft == FrameI2NP && !s.recordAppMarked {
				s.recordAppMarked = true
				s.lastRxAppRelNano.Store(s.recordRxRelNano)
			}
			return ft, nil, nil, nil, nil
		}
		lease, dst, ok := acquireAssembleLease(flen)
		if !ok {
			return 0, nil, nil, nil, ErrFrame
		}
		if err := s.readStreamBytesLocked(dst[:flen]); err != nil {
			lease.ReleaseSensitive()
			return 0, nil, nil, nil, err
		}
		if ft == FrameKeepalive {
			lease.ReleaseSensitive()
			continue
		}
		if ft == FrameI2NP && !s.recordAppMarked {
			s.recordAppMarked = true
			s.lastRxAppRelNano.Store(s.recordRxRelNano)
		}
		return ft, dst[:flen:flen], nil, lease, nil
	}
}

func acquireAssembleLease(n int) (*pool.Lease, []byte, bool) {
	lease, ok := pool.AcquireLease(n)
	if !ok {
		return nil, nil, false
	}
	dst, ok := lease.Bytes(n)
	if !ok {
		lease.Release()
		return nil, nil, false
	}
	return lease, dst, true
}

// +checklocks:s.readMu
func (s *Session) readStreamBytesLocked(dst []byte) error {
	for len(dst) > 0 {
		if s.plainOff == s.plainEnd {
			if err := s.readNextAppRecordLocked(); err != nil {
				return err
			}
		}
		prevOff := s.plainOff
		n := copy(dst, s.plainBuf[s.plainOff:s.plainEnd])
		s.plainOff += n
		clear(s.plainBuf[prevOff:s.plainOff])
		dst = dst[n:]
	}
	return nil
}

// +checklocks:s.readMu
func (s *Session) readNextAppRecordLocked() error {
	if len(s.plainBuf) > 0 {
		clear(s.plainBuf)
		s.plainBuf = nil
		s.plainOff = 0
		s.plainEnd = 0
	}
	for {
		header, raw, err := s.readRawTLSRecordLocked()
		if err != nil {
			return err
		}
		innerType, plain, openErr := s.recvCipher.OpenRecord(header, raw)
		if openErr != nil {
			return openErr
		}
		rxRelNano := int64(s.clock().Sub(s.epoch))
		s.rxBytesTotal += uint64(tlsRecordHeaderLen + len(raw))
		s.rxBytes.Store(s.rxBytesTotal)
		s.lastRxRelNano.Store(rxRelNano)
		s.recordRxRelNano = rxRelNano
		s.recordAppMarked = false
		switch innerType {
		case veil.TLSRecordHandshake:
			err := s.handleInboundHandshakeLocked(plain)
			clear(plain)
			if err != nil {
				return err
			}
		case veil.TLSRecordAlert:
			clear(plain)
			return ErrClosed
		case veil.TLSRecordApplicationData:
			if len(plain) == 0 {
				clear(plain)
				continue
			}
			s.plainBuf = plain
			s.plainOff = 0
			s.plainEnd = len(plain)
			return nil
		default:
			clear(plain)
			return ErrFrame
		}
	}
}

// +checklocks:s.readMu
func (s *Session) readRawTLSRecordLocked() (header [tlsRecordHeaderLen]byte, payload []byte, err error) {
	if s.rawEnd-s.rawOff < tlsRecordHeaderLen {
		if err = s.fillRawLocked(tlsRecordHeaderLen); err != nil {
			return header, nil, err
		}
	}
	copy(header[:], s.rawBuf[s.rawOff:s.rawOff+tlsRecordHeaderLen])
	length := int(binary.BigEndian.Uint16(header[3:5]))
	if length == 0 || length > maxRecordCiphertext {
		return header, nil, ErrRecord
	}
	need := tlsRecordHeaderLen + length
	if s.rawEnd-s.rawOff < need {
		if err = s.fillRawLocked(need); err != nil {
			return header, nil, err
		}
	}
	payload = s.rawBuf[s.rawOff+tlsRecordHeaderLen : s.rawOff+need]
	s.rawOff += need
	if s.rawOff == s.rawEnd {
		s.rawOff = 0
		s.rawEnd = 0
	}
	return header, payload, nil
}

// +checklocks:s.readMu
func (s *Session) fillRawLocked(minBytes int) error {
	if len(s.rawBuf)-s.rawOff < minBytes {
		if s.rawOff > 0 {
			remaining := s.rawEnd - s.rawOff
			copy(s.rawBuf[:remaining], s.rawBuf[s.rawOff:s.rawEnd])
			clear(s.rawBuf[remaining:s.rawEnd])
			s.rawOff = 0
			s.rawEnd = remaining
		}
		if len(s.rawBuf) < minBytes {
			grown := make([]byte, max(minBytes, readBufferBytes))
			copy(grown, s.rawBuf[:s.rawEnd])
			clear(s.rawBuf)
			s.rawBuf = grown
		}
	}
	for s.rawEnd-s.rawOff < minBytes {
		n, err := s.conn.Read(s.rawBuf[s.rawEnd:])
		if n > 0 {
			s.rawEnd += n
		}
		if err != nil {
			if s.rawEnd-s.rawOff >= minBytes {
				return nil
			}
			if errors.Is(err, io.EOF) && s.rawEnd-s.rawOff > 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// +checklocks:s.readMu
func (s *Session) handleInboundHandshakeLocked(plain []byte) error {
	msgType, raw, rest, ok, err := veil.NextHandshakeMessage(plain)
	if err != nil || !ok || len(rest) != 0 {
		return ErrRecord
	}
	if msgType != veil.TLSHandshakeKeyUpdate || len(raw) != 5 || raw[4] > 1 {
		return ErrRecord
	}
	if err = s.recvCipher.Rotate(); err != nil {
		return err
	}
	s.recvRotations.Add(1)
	if raw[4] == 1 {
		// Defer reciprocal KeyUpdate to the next outbound write so the read
		// loop can never deadlock against a peer whose write buffer is full.
		s.pendingKeyUpdate.Store(true)
	}
	return nil
}

// KeyRotationCounts returns (sendRotations, recvRotations) for observability and testing.
func (s *Session) KeyRotationCounts() (sendCount, recvCount uint64) {
	return s.sendRotations.Load(), s.recvRotations.Load()
}

// Close closes the underlying TCP connection, stops the writer loop, and wipes
// traffic keys and buffered receive plaintext.
func (s *Session) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closeCh)
		closeErr = s.conn.Close()
		<-s.writeDone
		s.sendCipher.Wipe()
		s.readMu.Lock()
		s.recvCipher.Wipe()
		if s.readFramesActive {
			s.wipePending = true
		} else {
			clear(s.plainBuf)
			clear(s.rawBuf)
			s.plainBuf = nil
			s.plainOff = 0
			s.plainEnd = 0
			s.rawOff = 0
			s.rawEnd = 0
		}
		s.readMu.Unlock()
	})
	return closeErr
}
