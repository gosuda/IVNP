package router

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	dataplanentcp2 "gosuda.org/ivnp/dataplane/internal/transport/ntcp2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/netaddr"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

const (
	defaultNTCP2HandshakeTimeout = 30 * time.Second
	defaultNTCP2MaxSessions      = 256
	defaultNTCP2MaxPending       = 64
	defaultNTCP2MaxClockSkew     = 2 * time.Minute
	ntcp2ReplayEntries           = 4096
	ntcp2ReplayTableSize         = ntcp2ReplayEntries * 2
	ntcp2ReplayTableMask         = ntcp2ReplayTableSize - 1
)

var (
	ErrNTCP2ManagerConfig = errors.New("router: invalid NTCP2 manager configuration")
	ErrNTCP2Peer          = errors.New("router: invalid NTCP2 peer RouterInfo")
	ErrNTCP2Session       = errors.New("router: NTCP2 session unavailable")
	errNTCP2FrameRejected = errors.New("router: NTCP2 frame rejected")
)

// NTCP2ManagerConfig contains the persisted NTCP2 static key and IV that are
// advertised in the local RouterInfo. StaticPrivate and StaticIV are copied at
// construction; callers must republish matching `s`, `i`, and `v=2` address
// options before starting the manager.
type NTCP2ManagerConfig struct {
	Peers            TransportPeerSource
	StaticPrivate    []byte
	StaticIV         []byte
	NetworkID        uint8
	HandshakeTimeout time.Duration
	// IdleTimeout closes established connections after inactivity. Zero disables it.
	IdleTimeout time.Duration
	// Keepalive sends variable-length BlockPadding frames after inactivity to refresh
	// NAT/firewall state on established sessions. Zero disables it.
	Keepalive     time.Duration
	MaxClockSkew  time.Duration
	MaxSessions   int
	MaxPending    int
	PanicReporter ingress.Reporter
	Metrics       *observability.Registry
	Logger        *slog.Logger
	// AdmitPeer gates transport sessions after the peer RouterInfo is verified
	// and netId-matched. A non-nil result denies session installation.
	AdmitPeer PeerAdmissionFunc
	// RequirePublicPeerAddresses refuses to dial RouterInfo hosts that are not
	// globally routable unicast IP literals. Hostnames are never dialed.
	RequirePublicPeerAddresses bool
}

type ntcp2SessionRequestReader func(io.Reader, []byte, []byte, []byte, uint8, bool) (*dataplanentcp2.Responder, dataplanentcp2.SessionRequestOptions, error)
type ntcp2InitiatorFactory func([]byte) (*dataplanentcp2.Initiator, error)

// NTCP2Manager is the concrete TCP NTCP2 transport manager. It authenticates
// SessionRequest/Created/Confirmed, validates the peer RouterInfo/static-key
// binding, derives data-phase directions, and routes authenticated I2NP blocks
// through Router's TransportBindings callback.
type ntcp2DialAttempt struct {
	done    chan struct{}
	err     error
	cancel  context.CancelCauseFunc
	waiters int
}

// ntcp2ReplayRing is a pointer-free (noscan) open-addressed anti-replay ring
// for NTCP2 SessionRequest ephemeral key digests.
type ntcp2ReplayRing struct {
	entries [ntcp2ReplayEntries][32]byte
	table   [ntcp2ReplayTableSize]uint16 // 0 = empty, otherwise slot+1
	count   uint16
	next    uint16
}

func (r *ntcp2ReplayRing) seenOrInsert(key [32]byte) bool {
	idx := int(binary.LittleEndian.Uint16(key[:2])) & ntcp2ReplayTableMask
	for {
		entry := r.table[idx]
		if entry == 0 {
			break
		}
		if r.entries[entry-1] == key {
			return true
		}
		idx = (idx + 1) & ntcp2ReplayTableMask
	}
	slot := int(r.next)
	if r.count == ntcp2ReplayEntries {
		r.deleteSlot(r.entries[slot], slot)
		r.entries[slot] = key
		r.insertSlot(key, slot)
	} else {
		r.count++
		r.entries[slot] = key
		r.table[idx] = uint16(slot + 1)
	}
	r.next = uint16((slot + 1) & (ntcp2ReplayEntries - 1))
	return false
}

func (r *ntcp2ReplayRing) insertSlot(key [32]byte, slot int) {
	idx := int(binary.LittleEndian.Uint16(key[:2])) & ntcp2ReplayTableMask
	for r.table[idx] != 0 {
		idx = (idx + 1) & ntcp2ReplayTableMask
	}
	r.table[idx] = uint16(slot + 1)
}

func (r *ntcp2ReplayRing) deleteSlot(key [32]byte, slot int) {
	target := uint16(slot + 1)
	idx := int(binary.LittleEndian.Uint16(key[:2])) & ntcp2ReplayTableMask
	for {
		entry := r.table[idx]
		if entry == 0 {
			return
		}
		if entry == target {
			r.deleteAt(idx)
			return
		}
		idx = (idx + 1) & ntcp2ReplayTableMask
	}
}

func (r *ntcp2ReplayRing) deleteAt(hole int) {
	idx := (hole + 1) & ntcp2ReplayTableMask
	for {
		entry := r.table[idx]
		if entry == 0 {
			r.table[hole] = 0
			return
		}
		home := int(binary.LittleEndian.Uint16(r.entries[entry-1][:2])) & ntcp2ReplayTableMask
		if (uint(hole-home) & ntcp2ReplayTableMask) < (uint(idx-home) & ntcp2ReplayTableMask) {
			r.table[hole] = entry
			hole = idx
		}
		idx = (idx + 1) & ntcp2ReplayTableMask
	}
}

func (r *ntcp2ReplayRing) wipe() {
	clear(r.entries[:])
	clear(r.table[:])
	r.count, r.next = 0, 0
}

type transportRuntimeState struct {
	bindings TransportBindings
	ctx      context.Context
}

type NTCP2Manager struct {
	peers        TransportPeerSource
	runtimeState atomic.Pointer[transportRuntimeState]
	// +checklocks:mu
	listener net.Listener
	// +checklocks:mu
	bindings TransportBindings
	// +checklocks:mu
	ctx context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// +checklocks:mu
	err            error
	done           chan struct{}
	pending        chan struct{}
	inboundPending *inboundPendingTracker
	// sessionsSnap publishes an immutable COW map for lock-free TX lookups.
	sessionsSnap atomic.Pointer[map[foundation.Hash]*dataplanentcp2.Session]
	// +checklocks:mu
	sessions map[foundation.Hash]*dataplanentcp2.Session
	// +checklocks:mu
	sessionsInbound map[foundation.Hash]bool
	// +checklocks:mu
	sessionsCreated map[foundation.Hash]time.Time
	// +checklocks:mu
	drainingSessions map[*dataplanentcp2.Session]foundation.Hash
	// +checklocks:mu
	dialing map[foundation.Hash]*ntcp2DialAttempt
	// +checklocks:replayMu
	replay             *ntcp2ReplayRing
	reporter           ingress.Reporter
	metrics            *observability.Registry
	logger             *slog.Logger
	readSessionRequest ntcp2SessionRequestReader
	newInitiator       ntcp2InitiatorFactory
	admitPeer          atomic.Pointer[PeerAdmissionFunc]
	admissionGen       atomic.Uint64

	timeout        time.Duration
	idleTimeout    time.Duration
	keepalive      time.Duration
	maxClockSkew   time.Duration
	maxSessions    int
	wg             sync.WaitGroup
	mu             sync.RWMutex
	replayMu       sync.Mutex
	close          sync.Once
	releaseOnce    sync.Once
	activeSessions atomic.Int32
	staticPrivate  [32]byte
	staticIV       [aes.BlockSize]byte
	addressPolicy  dialAddressPolicy
	networkID      uint8
	closedFlag     atomic.Bool
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
}

// +checklocksexclude:m.replayMu
func (m *NTCP2Manager) releaseSensitive() {
	m.releaseOnce.Do(func() {
		clear(m.staticPrivate[:])
		clear(m.staticIV[:])
		m.replayMu.Lock()
		if m.replay != nil {
			m.replay.wipe()
		}
		m.replayMu.Unlock()
	})
}

// NewNTCP2Manager constructs a transport manager without opening sockets.
func NewNTCP2Manager(config NTCP2ManagerConfig) (*NTCP2Manager, error) {
	if len(config.StaticPrivate) != 32 || len(config.StaticIV) != aes.BlockSize {
		return nil, ErrNTCP2ManagerConfig
	}
	if _, err := ecdh.X25519().NewPrivateKey(config.StaticPrivate); err != nil {
		return nil, ErrNTCP2ManagerConfig
	}
	if config.IdleTimeout < 0 || config.Keepalive < 0 {
		return nil, ErrNTCP2ManagerConfig
	}
	if config.HandshakeTimeout <= 0 {
		config.HandshakeTimeout = defaultNTCP2HandshakeTimeout
	}
	if config.MaxClockSkew <= 0 {
		config.MaxClockSkew = defaultNTCP2MaxClockSkew
	}
	if config.MaxSessions <= 0 {
		config.MaxSessions = defaultNTCP2MaxSessions
	}
	if config.MaxPending <= 0 {
		config.MaxPending = defaultNTCP2MaxPending
	}
	manager := &NTCP2Manager{
		peers:              config.Peers,
		networkID:          config.NetworkID,
		timeout:            config.HandshakeTimeout,
		idleTimeout:        config.IdleTimeout,
		keepalive:          config.Keepalive,
		maxClockSkew:       config.MaxClockSkew,
		maxSessions:        config.MaxSessions,
		done:               make(chan struct{}),
		pending:            make(chan struct{}, config.MaxPending),
		inboundPending:     newInboundPendingTracker(config.MaxPending, defaultMaxInboundPendingPerHost),
		sessions:           make(map[foundation.Hash]*dataplanentcp2.Session),
		sessionsInbound:    make(map[foundation.Hash]bool),
		sessionsCreated:    make(map[foundation.Hash]time.Time),
		drainingSessions:   make(map[*dataplanentcp2.Session]foundation.Hash),
		dialing:            make(map[foundation.Hash]*ntcp2DialAttempt),
		reporter:           config.PanicReporter,
		metrics:            config.Metrics,
		logger:             config.Logger,
		addressPolicy:      dialAddressPolicyFor(config.RequirePublicPeerAddresses),
		readSessionRequest: dataplanentcp2.ReadSessionRequest,
		newInitiator:       dataplanentcp2.NewInitiator,
	}
	copy(manager.staticPrivate[:], config.StaticPrivate)
	copy(manager.staticIV[:], config.StaticIV)
	if config.AdmitPeer != nil {
		admit := config.AdmitPeer
		manager.admitPeer.Store(&admit)
	}
	empty := make(map[foundation.Hash]*dataplanentcp2.Session)
	manager.sessionsSnap.Store(&empty)
	return manager, nil
}

// +checklocks:m.mu
func (m *NTCP2Manager) publishSessionsLocked() {
	if m.closed {
		empty := make(map[foundation.Hash]*dataplanentcp2.Session)
		m.sessionsSnap.Store(&empty)
		return
	}
	snap := maps.Clone(m.sessions)
	m.sessionsSnap.Store(&snap)
}

var (
	_ PeerAdmissionUpdater = (*NTCP2Manager)(nil)
	_ PeerDisconnector     = (*NTCP2Manager)(nil)
)

// Start accepts inbound NTCP2 connections from bindings.NTCP2. A nil listener
// is valid for an outbound-only router.
//
// +checklocksexclude:m.mu
func (m *NTCP2Manager) Start(parent context.Context, bindings TransportBindings) error {
	if bindings.LocalInfo == nil || bindings.HandleI2NP == nil || bindings.Clock == nil {
		return ErrNTCP2ManagerConfig
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return ErrNTCP2Session
	}
	var staticPrivate [32]byte
	var staticIV [16]byte
	copy(staticPrivate[:], m.staticPrivate[:])
	copy(staticIV[:], m.staticIV[:])
	m.mu.RUnlock()
	defer func() {
		clear(staticPrivate[:])
		clear(staticIV[:])
	}()
	staticPublic, err := ecdhPublic(staticPrivate[:])
	if err != nil {
		return ErrNTCP2ManagerConfig
	}
	if _, err := localHandshakePayloadWithStatic(bindings.LocalInfo, staticPublic); err != nil {
		return err
	}
	if bindings.NTCP2 != nil && !hasNTCP2LocalAddress(bindings.LocalInfo.Snapshot(), staticPublic, staticIV[:]) {
		return ErrNTCP2ManagerConfig
	}
	if parent ==
		nil {
		parent = context.Background()
	}

	if err := parent.Err(); err != nil {
		return err
	}

	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return ErrStarted
	}
	if m.closed {
		m.mu.Unlock()
		return ErrNTCP2Session
	}
	m.started = true
	m.listener = bindings.NTCP2
	m.bindings = bindings
	m.ctx, m.cancel = context.WithCancel(parent)
	ctx := m.ctx
	m.runtimeState.Store(&transportRuntimeState{bindings: bindings, ctx: ctx})
	m.mu.Unlock()

	m.wg.Go(func() {
		<-ctx.Done()
		_ = m.Close()
	})
	if bindings.NTCP2 != nil {
		m.wg.Add(1)
		go m.acceptLoop(bindings.NTCP2)
	}
	if m.keepalive > 0 {
		m.wg.Add(1)
		go m.keepaliveLoop(ctx)
	}
	go func() {
		m.wg.Wait()
		close(m.done)
	}()
	return nil
}

// Close stops accepting, closes established sessions, and unblocks Wait.
func (m *NTCP2Manager) Close() error {
	var closeErr error
	m.close.Do(func() {
		m.closedFlag.Store(true)
		m.mu.Lock()
		m.closed = true
		listener := m.listener
		cancel := m.cancel
		sessions := make([]*dataplanentcp2.Session, 0, len(m.sessions)+len(m.drainingSessions))
		for _, session := range m.sessions {
			sessions = append(sessions, session)
		}
		for session := range m.drainingSessions {
			sessions = append(sessions, session)
		}
		m.publishSessionsLocked()
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if listener != nil {
			closeErr = listener.Close()
		}
		for _, session := range sessions {
			if err := session.Close(); closeErr == nil && err != nil {
				closeErr = err
			}
		}
	})
	return closeErr
}

// Wait blocks until all handshake and data workers have stopped. It is the
// manager-owned secret-clear barrier after Close.
//
// +checklocksexclude:m.mu
// +checklocksexclude:m.replayMu
func (m *NTCP2Manager) Wait() error {
	m.mu.Lock()
	started := m.started
	done := m.done
	if !started {
		m.closed = true
		m.closedFlag.Store(true)
		m.releaseSensitive()
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	<-done
	m.releaseSensitive()
	m.mu.RLock()
	err := m.err
	m.mu.RUnlock()
	return err
}

// Status reports whether the manager remains active and its first terminal
// listener error, if any.
//
// +checklocksexclude:m.mu
func (m *NTCP2Manager) Status() TransportStatus {
	m.mu.RLock()
	status := TransportStatus{Running: m.started && m.ctx != nil && m.ctx.Err() == nil, Error: m.err}
	m.mu.RUnlock()
	return status
}

// EnsureSession authenticates a bidirectional NTCP2 session without emitting
// an I2NP message.
//
// +checklocksexclude:m.mu
func (m *NTCP2Manager) EnsureSession(ctx context.Context, peer foundation.Hash) error {

	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.Unlock()
		return ErrNTCP2Session
	}
	if m.sessions[peer] != nil {
		m.mu.Unlock()
		return nil
	}
	pending := m.dialing[peer]
	if pending != nil {
		pending.waiters++
		done := pending.done
		m.mu.Unlock()
		return m.waitForDialAttempt(ctx, peer, pending, done)
	}
	select {
	case m.pending <- struct{}{}:
	default:
		m.mu.Unlock()
		return ErrNTCP2Session
	}
	m.wg.Add(1)
	timeoutCtx, cancelTimeout := context.WithTimeout(m.ctx, m.timeout)
	setupCtx, cancelSetup := context.WithCancelCause(timeoutCtx)
	pending = &ntcp2DialAttempt{done: make(chan struct{}), waiters: 1, cancel: cancelSetup}
	m.dialing[peer] = pending
	done := pending.done
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer func() { <-m.pending }()
		defer cancelTimeout()
		defer cancelSetup(nil)
		err := m.openOutbound(setupCtx, peer)
		cause := context.Cause(setupCtx)
		if errors.Is(cause, ErrPeerDenied) {
			err = ErrPeerDenied
		} else if m.session(peer) != nil {
			err = nil
		}
		result := err
		if shouldWrapOutboundTransportError(err, ErrNTCP2Peer, ErrNTCP2Session, ErrNTCP2ManagerConfig) {
			result = wrapTransportError(ErrNTCP2Peer, err)
		}
		canceled := errors.Is(cause, context.Canceled) || errors.Is(cause, ErrPeerDenied) || (setupCtx.Err() == nil && errors.Is(err, context.Canceled))
		if err != nil && !canceled {
			if m.metrics != nil {
				m.metrics.IncTransportHandshakeFailures()
			}
			if m.logger != nil {
				m.logger.Warn("public transport handshake failed", "transport", "NTCP2", "peer", routerHashDiagnostic(peer), "phase", ntcp2FailurePhase(err), "error", err)
			}
		}
		m.mu.Lock()
		if m.dialing[peer] == pending {
			delete(m.dialing, peer)
		}
		pending.err = result
		close(pending.done)
		m.mu.Unlock()
	}()
	return m.waitForDialAttempt(ctx, peer, pending, done)
}

// +checklocksexclude:m.mu
func (m *NTCP2Manager) waitForDialAttempt(ctx context.Context, peer foundation.Hash, pending *ntcp2DialAttempt, done <-chan struct{}) error {
	select {
	case <-ctx.Done():
		m.mu.Lock()
		pending.waiters--
		installed := m.sessions[peer] != nil
		if !installed && pending.waiters == 0 && m.dialing[peer] == pending {
			delete(m.dialing, peer)
			pending.cancel(ctx.Err())
		}
		m.mu.Unlock()
		if installed {
			return nil
		}
		return ctx.Err()
	case <-done:
		if m.session(peer) != nil {
			return nil
		}
		return pending.err
	}
}

func (m *NTCP2Manager) HasAnySession() bool {
	return m != nil && m.activeSessions.Load() > 0
}

func (m *NTCP2Manager) HasSession(peer foundation.Hash) bool {
	return m != nil && m.contextErr() == nil && m.session(peer) != nil
}

func (m *NTCP2Manager) SessionViable(peer foundation.Hash) bool {
	return m.HasSession(peer)
}

// InspectPeerSession returns a read-only snapshot of the active NTCP2 session
// for peer without exposing mutable session state.
func (m *NTCP2Manager) InspectPeerSession(peer foundation.Hash) (PeerSessionSnapshot, bool) {
	if m == nil || m.contextErr() != nil {
		return PeerSessionSnapshot{}, false
	}
	session := m.session(peer)
	if session == nil {
		return PeerSessionSnapshot{}, false
	}
	var lastActivity time.Time
	if tracked, ok := session.Conn().(*ntcp2IdleConn); ok {
		elapsed := max(time.Since(tracked.lastActivity()), 0)
		now := time.Now()
		if bindings := m.currentBindings(); bindings.Clock != nil {
			now = bindings.Clock.Now()
		}
		lastActivity = now.Add(-elapsed)
	}
	return PeerSessionSnapshot{
		Transport:    TransportNTCP2,
		LastActivity: lastActivity,
	}, true
}

func (m *NTCP2Manager) PreparedViableSession(peer foundation.Hash) (SessionSender, bool, bool) {
	if m == nil || m.contextErr() != nil {
		return nil, false, false
	}
	session := m.session(peer)
	if session == nil {
		return nil, false, false
	}
	return ntcp2SessionSender{manager: m, peer: peer, session: session}, true, true
}

func (m *NTCP2Manager) DropSession(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	session := m.sessions[peer]
	var deadline time.Time
	if session != nil {
		delete(m.sessions, peer)
		delete(m.sessionsInbound, peer)
		delete(m.sessionsCreated, peer)
		m.publishSessionsLocked()
		m.activeSessions.Store(int32(len(m.sessions)))
		deadline = m.clockNowLocked().Add(50 * time.Millisecond)
		if m.metrics != nil {
			m.metrics.IncTransportDisconnections()
			m.metrics.SetTransportNTCP2Sessions(uint64(len(m.sessions)))
		}
	}
	m.mu.Unlock()
	if session == nil {
		return false
	}
	// Best-effort normal-close Termination block before closing TCP so the
	// remote peer removes the session immediately rather than writing into a
	// half-closed socket while FIN is still in flight.
	if conn := session.Conn(); conn != nil {
		_ = conn.SetWriteDeadline(deadline)
		var term = [dataplanentcp2.BlockHeaderLen + 9]byte{dataplanentcp2.BlockTermination, 0, 9}
		_ = session.CloseWrites(term[:])
	}
	_ = session.Close()
	return true
}

// SetPeerAdmission atomically updates the peer admission callback and advances
// the admission generation so handshakes validated under an older policy cannot
// install sessions after the update.
//
// +checklocksexclude:m.mu
func (m *NTCP2Manager) SetPeerAdmission(fn PeerAdmissionFunc) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if fn == nil {
		m.admitPeer.Store(nil)
	} else {
		cb := fn
		m.admitPeer.Store(&cb)
	}
	m.admissionGen.Add(1)
	m.mu.Unlock()
}

func (m *NTCP2Manager) currentPeerAdmission() PeerAdmissionFunc {
	if m == nil {
		return nil
	}
	if p := m.admitPeer.Load(); p != nil {
		return *p
	}
	return nil
}

// DisconnectPeer closes any active or draining NTCP2 session and cancels any
// active outbound dial for peer.
//
// +checklocksexclude:m.mu
func (m *NTCP2Manager) DisconnectPeer(peer foundation.Hash) int {
	if m == nil {
		return 0
	}
	dropped := 0
	if m.DropSession(peer) {
		dropped++
	}
	var cancelDial context.CancelCauseFunc
	var dialDone <-chan struct{}
	var draining []*dataplanentcp2.Session
	m.mu.Lock()
	if pending := m.dialing[peer]; pending != nil {
		delete(m.dialing, peer)
		cancelDial = pending.cancel
		dialDone = pending.done
	}
	for session, drainPeer := range m.drainingSessions {
		if drainPeer == peer {
			delete(m.drainingSessions, session)
			draining = append(draining, session)
		}
	}
	m.mu.Unlock()
	if cancelDial != nil {
		cancelDial(ErrPeerDenied)
		if dialDone != nil {
			<-dialDone
		}
		if m.DropSession(peer) {
			dropped++
		}
	}
	for _, session := range draining {
		_ = session.Close()
		dropped++
	}
	return dropped
}

// ResetSessions immediately closes established sessions and cancels in-flight
// outbound dials without sending per-peer Termination blocks or closing the
// listening socket.
//
// +checklocksexclude:m.mu
func (m *NTCP2Manager) ResetSessions() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	sessions := make([]*dataplanentcp2.Session, 0, len(m.sessions)+len(m.drainingSessions))
	for peer, session := range m.sessions {
		sessions = append(sessions, session)
		delete(m.sessions, peer)
		delete(m.sessionsInbound, peer)
		delete(m.sessionsCreated, peer)
	}
	for session := range m.drainingSessions {
		sessions = append(sessions, session)
		delete(m.drainingSessions, session)
	}
	m.publishSessionsLocked()
	cancels := make([]context.CancelCauseFunc, 0, len(m.dialing))
	for peer, pending := range m.dialing {
		if pending.cancel != nil {
			cancels = append(cancels, pending.cancel)
		}
		delete(m.dialing, peer)
	}
	m.activeSessions.Store(0)
	if m.metrics != nil {
		for range len(sessions) {
			m.metrics.IncTransportDisconnections()
		}
		m.metrics.SetTransportNTCP2Sessions(0)
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel(context.Canceled)
	}
	for _, session := range sessions {
		_ = session.Close()
	}
	return len(sessions)
}

// Send consumes an installed authenticated session without initiating setup.
func (m *NTCP2Manager) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return sendPreparedSession(ctx, m, peer, message)
}

func (m *NTCP2Manager) writeI2NP(session *dataplanentcp2.Session, message foundation.I2NPMessage) error {
	return m.writeI2NPContext(context.Background(), session, message)
}

func (m *NTCP2Manager) writeI2NPContext(ctx context.Context, session *dataplanentcp2.Session, message foundation.I2NPMessage) error {
	err := writeNTCP2I2NPContext(ctx, session, message)
	if err == nil && m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(dataplanentcp2.BlockHeaderLen + foundation.I2NPTransportHeaderLen + len(message.Payload)))
	}
	return err
}

func (m *NTCP2Manager) acceptLoop(listener net.Listener) {
	defer m.wg.Done()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if m.contextErr() == nil && !errors.Is(err, net.ErrClosed) {
				m.recordError(err)
				_ = m.Close()
			}
			return
		}
		release, ok := m.inboundPending.acquire(conn.RemoteAddr())
		if !ok {
			_ = conn.Close()
			continue
		}
		m.wg.Go(func() {
			defer release()
			m.acceptOne(conn)
		})
	}
}

func (m *NTCP2Manager) acceptOne(conn net.Conn) {
	peerAddress := conn.RemoteAddr()
	reject := func(stage string, err error) {
		if m.logger != nil {
			m.logger.Debug("ntcp2 inbound handshake rejected", "remote", peerAddress, "stage", stage, "error", err)
		}
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryNTCP2Handshake, peerAddress)
		}
	}()
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	fullDeadline := time.Now().Add(m.timeout)
	initDeadline := time.Now().Add(min(m.timeout, defaultInitialHandshakeRead))
	if err := conn.SetDeadline(initDeadline); err != nil {
		reject("deadline", err)
		return
	}
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		reject("bindings", ErrNTCP2Session)
		return
	}
	localHash := bindings.LocalInfo.Hash()
	var requestWire bytes.Buffer
	responder, request, err := m.readSessionRequest(io.TeeReader(conn, &requestWire), m.staticPrivate[:], localHash[:], m.staticIV[:], m.networkID, false)
	if err != nil {
		reject("session_request", err)
		return
	}
	defer responder.ReleaseSensitive()
	if err := conn.SetDeadline(fullDeadline); err != nil {
		reject("deadline", err)
		return
	}
	if !m.timestampValid(request.Timestamp) || m.replayedRequest(requestWire.Bytes()[:32]) {
		reject("replay", ErrNTCP2Peer)
		return
	}
	padding := make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, padding); err != nil {
		reject("padding", err)
		return
	}
	created, err := responder.BuildSessionCreated(make([]byte, dataplanentcp2.SessionRequestCiphertextLen+len(padding)), localHash[:], padding, dataplanentcp2.SessionCreatedOptions{PaddingLength: uint16(len(padding)), Timestamp: uint32(bindings.Clock.Now().Unix())})
	if err != nil || writeAll(conn, created) != nil {
		reject("session_created", err)
		return
	}
	if request.Message3Part2Length < dataplanentcp2.FrameTagLen {
		reject("confirmed_length", ErrNTCP2Peer)
		return
	}
	confirmedLen := 48 + int(request.Message3Part2Length)
	if confirmedLen < 64 || confirmedLen > dataplanentcp2.MaxSessionRequestLen {
		reject("confirmed_length", ErrNTCP2Peer)
		return
	}
	confirmed := make([]byte, confirmedLen)
	if _, err = io.ReadFull(conn, confirmed); err != nil {
		reject("confirmed_read", err)
		return
	}
	static, payload, err := responder.ParseSessionConfirmed(confirmed)
	if err != nil {
		reject("confirmed_parse", err)
		return
	}
	peer, err := validateNTCP2HandshakePayload(payload, static)
	nowMillis := uint64(bindings.Clock.Now().UnixMilli())
	if err != nil {
		reject("payload", err)
		return
	}
	if peer.Hash() == localHash {
		reject("self", ErrNTCP2Peer)
		return
	}
	admitGen, admitted := m.admitInboundPeerWithGen(peer, static, nowMillis, peerAddress)
	if !admitted {
		reject("admission", ErrPeerDenied)
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		reject("deadline_clear", err)
		return
	}
	conn = m.establishedConn(unwrapDrainedConn(conn))
	session, err := responder.NewDataSession(conn)
	if err != nil {
		reject("data_session", err)
		return
	}
	conn = nil
	if !m.installContext(context.Background(), peer.Hash(), session, true, admitGen) {
		reject("install", ErrNTCP2Session)
		return
	}
	if m.logger != nil {
		m.logger.Info("authenticated public transport session established", "transport", "NTCP2", "peer", routerHashDiagnostic(peer.Hash()), "direction", "inbound")
	}
}

func (m *NTCP2Manager) openOutbound(ctx context.Context, peer foundation.Hash) error {
	m.mu.RLock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.RUnlock()
		return ErrNTCP2Session
	}
	bindings := m.bindings
	m.mu.RUnlock()
	if m.peers == nil {
		return ErrNTCP2Session
	}
	info, err := m.peers.DialRouterInfo(peer, uint64(bindings.Clock.Now().UnixMilli()))
	if err != nil {
		return wrapTransportError(ErrNTCP2Peer, err)
	}
	if !routerInfoMatchesNetwork(info, m.networkID) {
		return ErrNTCP2Peer
	}
	remote, err := selectNTCP2AddressForNetwork(info, ntcp2AddressSelection(bindings.NTCP2), m.addressPolicy)
	if err != nil {
		return err
	}
	admitGen := m.admissionGen.Load()
	if admitFn := m.currentPeerAdmission(); admitFn != nil {
		remoteAddr := &net.TCPAddr{Port: int(remote.port)}
		if ip, ok := netaddr.Parse(remote.host); ok {
			remoteAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, remote.port))
		}
		request := PeerAdmission{Peer: peer, RouterInfo: info, Transport: PeerTransportNTCP2, RemoteAddr: remoteAddr}
		if admitErr := runPeerAdmission(ctx, admitFn, m.reporter, ingress.BoundaryNTCP2Handshake, request); admitErr != nil {
			return admitErr
		}
	}
	if m.logger != nil {
		m.logger.Info("public transport peer selected", "transport", "NTCP2", "peer", routerHashDiagnostic(peer), "endpoint", net.JoinHostPort(remote.host, strconv.Itoa(int(remote.port))), "phase", "dial")
	}
	payload, err := m.localHandshakePayload(bindings.LocalInfo)
	if err != nil {
		return err
	}
	if len(payload)+64 > dataplanentcp2.MaxSessionRequestLen || len(payload)+dataplanentcp2.FrameTagLen > 0xffff {
		return ErrNTCP2Peer
	}

	dial := bindings.DialStream
	if dial == nil {
		dial = func(ctx context.Context, endpoint Endpoint) (net.Conn, error) {
			d := newHardenedTCPDialer()
			return d.DialContext(ctx, endpoint.Network, endpoint.Address)
		}
	}
	conn, err := dial(ctx, Endpoint{Network: "tcp", Address: net.JoinHostPort(remote.host, strconv.Itoa(int(remote.port)))})
	if err != nil {
		return err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	if m.logger != nil {
		m.logger.Debug("public transport handshake phase", "transport", "NTCP2", "peer", routerHashDiagnostic(peer), "phase", "tcp_connected")
	}
	keep := false
	defer func() {
		if !keep {
			_ = conn.Close()
		}
	}()
	if err = conn.SetDeadline(time.Now().Add(m.timeout)); err != nil {
		return err
	}
	initiator, err := m.newInitiator(remote.static[:])
	if err != nil {
		return err
	}
	defer initiator.ReleaseSensitive()
	padding := make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, padding); err != nil {
		return err
	}
	request, err := initiator.BuildSessionRequest(make([]byte, dataplanentcp2.SessionRequestCiphertextLen+len(padding)), peer[:], remote.iv[:], padding, dataplanentcp2.SessionRequestOptions{
		NetworkID:           m.networkID,
		Version:             2,
		PaddingLength:       uint16(len(padding)),
		Message3Part2Length: uint16(len(payload) + dataplanentcp2.FrameTagLen),
		Timestamp:           uint32(bindings.Clock.Now().Unix()),
	}, false)
	if err != nil {
		return err
	}
	if err = writeAll(conn, request); err != nil {
		return err
	}
	if m.logger != nil {
		m.logger.Debug("public transport handshake phase", "transport", "NTCP2", "peer", routerHashDiagnostic(peer), "phase", "session_request_sent")
	}
	created, err := initiator.ReadSessionCreated(conn, peer[:])
	if err != nil || !m.timestampValid(created.Timestamp) {

		if err ==
			nil {
			err = ErrNTCP2Peer
		}
		return err
	}
	if m.logger != nil {
		m.logger.Debug("public transport handshake phase", "transport", "NTCP2", "peer", routerHashDiagnostic(peer), "phase", "session_created_authenticated")
	}
	confirmed, err := initiator.BuildSessionConfirmed(make([]byte, 64+len(payload)), m.staticPrivate[:], payload)
	if err != nil {
		return err
	}
	if err = writeAll(conn, confirmed); err != nil {
		return err
	}
	if m.logger != nil {
		m.logger.Debug("public transport handshake phase", "transport", "NTCP2", "peer", routerHashDiagnostic(peer), "phase", "session_confirmed_sent")
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	dataConn := m.establishedConn(conn)
	defer func() {
		if !keep {
			_ = dataConn.Close()
		}
	}()
	session, err := initiator.NewDataSession(dataConn)
	if err != nil {
		return err
	}
	keep = true
	if !stopClose() {
		_ = session.Close()
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrNTCP2Session
	}
	if !m.installContext(ctx, peer, session, false, admitGen) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.admissionGen.Load() != admitGen {
			return ErrPeerDenied
		}
		return ErrNTCP2Session
	}
	if m.logger != nil {
		m.logger.Info("authenticated public transport session established", "transport", "NTCP2", "peer", routerHashDiagnostic(peer), "direction", "outbound")
	}
	return nil
}

// install registers an authenticated session. Crossed dials produce one
// connection per direction; both ends must converge on the same winner or
// each retains the session the peer already rejected. The connection
// initiated by the lower identity hash wins; between same-direction sessions
// the newest handshake wins. The displaced session is closed after m.mu is
// dropped so its read loop cannot remove the replacement.
//
// +checklocksexclude:m.mu
func (m *NTCP2Manager) install(peer foundation.Hash, session *dataplanentcp2.Session, inbound bool) bool {
	return m.installContext(context.Background(), peer, session, inbound, m.admissionGen.Load())
}

const (
	ntcp2CrossedDialGrace    = 3 * time.Second
	ntcp2CrossedDrainTimeout = 250 * time.Millisecond
	ntcp2MaxDrainingSessions = 64
)

// +checklocksexclude:m.mu
func (m *NTCP2Manager) installContext(ctx context.Context, peer foundation.Hash, session *dataplanentcp2.Session, inbound bool, expectedAdmissionGen uint64) bool {
	m.mu.Lock()
	if m.closed || m.ctx == nil || m.ctx.Err() != nil || ctx.Err() != nil || m.admissionGen.Load() != expectedAdmissionGen {
		m.mu.Unlock()
		_ = session.Close()
		return false
	}
	now := m.clockNowLocked()
	if m.sessionsCreated == nil {
		m.sessionsCreated = make(map[foundation.Hash]time.Time)
	}
	displaced := m.sessions[peer]
	if displaced == nil {
		if len(m.sessions) >= m.maxSessions {
			m.mu.Unlock()
			_ = session.Close()
			return false
		}
		m.sessions[peer] = session
		m.sessionsInbound[peer] = inbound
		m.sessionsCreated[peer] = now
		m.publishSessionsLocked()
		m.activeSessions.Store(int32(len(m.sessions)))
		if m.metrics != nil {
			m.metrics.IncTransportConnections()
			m.metrics.SetTransportNTCP2Sessions(uint64(len(m.sessions)))
		}
		m.wg.Add(1)
		cancelDial := m.takePreferredInboundDialCancelLocked(peer, inbound)
		m.mu.Unlock()
		if cancelDial != nil {
			cancelDial(context.Canceled)
		}
		go m.readSession(peer, session)
		return true
	}
	createdAt := m.sessionsCreated[peer]
	freshOpposite := m.sessionsInbound[peer] != inbound && !createdAt.IsZero() && now.Sub(createdAt) < ntcp2CrossedDialGrace
	if freshOpposite && m.sessionsInbound[peer] == preferInboundSession(m.bindings.LocalInfo, peer) {
		if len(m.drainingSessions) < ntcp2MaxDrainingSessions {
			m.drainingSessions[session] = peer
			m.wg.Add(1)
			m.mu.Unlock()
			retireCrossedNTCP2Session(session, now)
			go m.readSession(peer, session)
			return false
		}
		m.mu.Unlock()
		_ = session.Close()
		return false
	}
	m.sessions[peer] = session
	m.sessionsInbound[peer] = inbound
	m.sessionsCreated[peer] = now
	m.publishSessionsLocked()
	drainDisplaced := freshOpposite && len(m.drainingSessions) < ntcp2MaxDrainingSessions
	if drainDisplaced {
		m.drainingSessions[displaced] = peer
	}
	m.wg.Add(1)
	cancelDial := m.takePreferredInboundDialCancelLocked(peer, inbound)
	m.mu.Unlock()
	if cancelDial != nil {
		cancelDial(context.Canceled)
	}
	go m.readSession(peer, session)
	if drainDisplaced {
		retireCrossedNTCP2Session(displaced, now)
	} else {
		_ = displaced.Close()
	}
	return true
}

// +checklocks:m.mu
func (m *NTCP2Manager) takePreferredInboundDialCancelLocked(peer foundation.Hash, inbound bool) context.CancelCauseFunc {
	if !inbound || !preferInboundSession(m.bindings.LocalInfo, peer) {
		return nil
	}
	pending := m.dialing[peer]
	if pending == nil {
		return nil
	}
	delete(m.dialing, peer)
	return pending.cancel
}

// retireCrossedNTCP2Session seals subsequent outbound writes and notifies the
// peer via a normal-close Termination block while bounding remaining reads on
// the losing crossed-dial socket so in-flight I2NP frames drain cleanly.
func retireCrossedNTCP2Session(session *dataplanentcp2.Session, now time.Time) {
	if conn := session.Conn(); conn != nil {
		_ = conn.SetReadDeadline(now.Add(ntcp2CrossedDrainTimeout))
		_ = conn.SetWriteDeadline(now.Add(50 * time.Millisecond))
		var term = [dataplanentcp2.BlockHeaderLen + 9]byte{dataplanentcp2.BlockTermination, 0, 9}
		_ = session.CloseWrites(term[:])
	}
}

// The inactivity timer never changes socket deadlines: caller deadlines and
// handshake deadlines remain independent of the established transport lifetime.
func (m *NTCP2Manager) establishedConn(conn net.Conn) net.Conn {
	if m.idleTimeout == 0 && m.keepalive == 0 {
		return conn
	}
	now := time.Now()
	idle := &ntcp2IdleConn{Conn: conn, epoch: now, timeout: m.idleTimeout}
	idle.recordActivity()
	if m.keepalive > 0 {
		idle.nextKeepaliveNano.Store(monoTimeNano(now.Add(idle.keepaliveJitter.Next(m.keepalive)), now))
	}
	if m.idleTimeout > 0 {
		idle.mu.Lock()
		idle.timer = time.AfterFunc(idle.timeout, idle.expire)
		idle.mu.Unlock()
	}
	return idle
}

type ntcp2IdleConn struct {
	net.Conn
	epochOnce         sync.Once
	epoch             time.Time
	mu                sync.Mutex
	timeout           time.Duration
	lastActivityNano  atomic.Int64
	nextKeepaliveNano atomic.Int64
	keepaliveJitter   keepaliveJitterState
	keepaliveInFlight atomic.Bool
	// +checklocks:mu
	timer *time.Timer
	// +checklocks:mu
	closed bool
}

func (c *ntcp2IdleConn) monoBase() time.Time {
	c.epochOnce.Do(func() {
		if c.epoch.IsZero() {
			c.epoch = time.Now()
		}
	})
	return c.epoch
}

func (c *ntcp2IdleConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.recordActivity()
	}
	return n, err
}

func (c *ntcp2IdleConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.recordActivity()
	}
	return n, err
}

func (c *ntcp2IdleConn) recordActivity() {
	base := c.monoBase()
	c.lastActivityNano.Store(int64(time.Since(base)))
}

func (c *ntcp2IdleConn) lastActivity() time.Time {
	base := c.monoBase()
	return base.Add(time.Duration(c.lastActivityNano.Load()))
}

func (c *ntcp2IdleConn) expire() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if remaining := c.timeout - time.Since(c.lastActivity()); remaining > 0 {
		c.timer.Reset(remaining)
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()
	_ = c.Conn.Close()
}

func (c *ntcp2IdleConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	return c.Conn.Close()
}

func (m *NTCP2Manager) keepaliveLoop(ctx context.Context) {
	defer m.wg.Done()
	tickInterval := min(max(m.keepalive/4, 10*time.Millisecond), time.Second)
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	var snapshot []*dataplanentcp2.Session
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			m.mu.RLock()
			snapshot = snapshot[:0]
			for _, session := range m.sessions {
				snapshot = append(snapshot, session)
			}
			m.mu.RUnlock()
			m.sendKeepalives(ctx, now, snapshot)
			clear(snapshot)
		}
	}
}

const ntcp2KeepaliveWriteTimeout = 10 * time.Second

func (m *NTCP2Manager) sendKeepalives(ctx context.Context, now time.Time, sessions []*dataplanentcp2.Session) {
	minIdle := keepaliveMinIdle(m.keepalive)
	for _, session := range sessions {
		tracked, ok := session.Conn().(*ntcp2IdleConn)
		if !ok {
			continue
		}
		base := tracked.monoBase()
		nowNano := monoTimeNano(now, base)
		nextNano := tracked.nextKeepaliveNano.Load()
		if nextNano == 0 {
			tracked.nextKeepaliveNano.Store(nowNano + int64(tracked.keepaliveJitter.Next(m.keepalive)))
			continue
		}
		if nowNano < nextNano {
			continue
		}
		last := tracked.lastActivity()
		if now.Sub(last) < minIdle {
			tracked.nextKeepaliveNano.Store(monoTimeNano(last.Add(tracked.keepaliveJitter.Next(m.keepalive)), base))
			continue
		}
		tracked.nextKeepaliveNano.Store(nowNano + int64(tracked.keepaliveJitter.Next(m.keepalive)))
		if tracked.keepaliveInFlight.Swap(true) {
			continue
		}
		m.wg.Go(func() {
			defer tracked.keepaliveInFlight.Store(false)
			m.writeKeepaliveFrame(ctx, session)
		})
	}
}

func (m *NTCP2Manager) writeKeepaliveFrame(ctx context.Context, session *dataplanentcp2.Session) {
	padLen := keepalivePaddingLen(ntcp2KeepalivePadMean, ntcp2KeepalivePadStd, 0, ntcp2KeepaliveMaxPad)
	var paddingFrame [dataplanentcp2.BlockHeaderLen + ntcp2KeepaliveMaxPad]byte
	paddingFrame[0] = dataplanentcp2.BlockPadding
	paddingFrame[1] = byte(padLen >> 8)
	paddingFrame[2] = byte(padLen)
	frame := paddingFrame[:dataplanentcp2.BlockHeaderLen+padLen]
	writeCtx, cancel := context.WithTimeout(ctx, ntcp2KeepaliveWriteTimeout)
	defer cancel()
	stop := context.AfterFunc(writeCtx, func() {
		_ = session.Close()
	})
	err := session.Write(frame)
	stopped := stop()
	if err != nil || !stopped {
		if stopped && errors.Is(err, dataplanentcp2.ErrWriteClosed) {
			return
		}
		_ = session.Close()
		return
	}
	if m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(len(frame)))
	}
}

// +checklocks:m.mu
func (m *NTCP2Manager) clockNowLocked() time.Time {
	if m.bindings.Clock != nil {
		return m.bindings.Clock.Now()
	}
	return time.Now()
}

func (m *NTCP2Manager) readSession(peer foundation.Hash, session *dataplanentcp2.Session) {
	defer m.wg.Done()
	defer func() {
		if recovered := recover(); recovered != nil {
			err := ingress.Report(recovered, m.reporter, ingress.BoundaryNTCP2Frame, nil)
			if m.logger != nil {
				m.logger.Warn("closed NTCP2 session after recovered frame panic", "peer", routerHashDiagnostic(peer), "error", err)
			}
			// The session cleanup below removes only this peer. A frame-local
			// panic must never close unrelated authenticated sessions.
		}
	}()
	var readErr error
	defer func() {
		m.retireSession(peer, session, readErr)
	}()
	frameBuf := make([]byte, dataplanentcp2.MaxEncryptedFrame)
	defer clear(frameBuf)
	for {
		frame, err := session.Read(frameBuf)
		if err != nil {
			readErr = err
			return
		}
		if m.metrics != nil {
			m.metrics.AddTransportReceivedBytes(uint64(len(frame)))
		}
		if !m.handleNTCP2Frame(peer, frame) {
			readErr = errNTCP2FrameRejected
			return
		}
	}
}

func (m *NTCP2Manager) handleNTCP2Frame(peer foundation.Hash, frame []byte) bool {
	iterator := dataplanentcp2.NewBlockIterator(frame)
	terminated := false
	for {
		block, ok, err := iterator.Next()
		if err != nil {
			return false
		}
		if !ok {
			return !terminated
		}
		switch block.Type {
		case dataplanentcp2.BlockDateTime:
			if len(block.Data) != 4 {
				return false
			}
		case dataplanentcp2.BlockI2NP:
			if !m.handleNTCP2I2NPBlock(peer, block.Data) {
				return false
			}
		case dataplanentcp2.BlockRouterInfo:
			if !m.handleNTCP2RouterInfoBlock(peer, block.Data) {
				return false
			}
		case dataplanentcp2.BlockTermination:
			terminated = true
		}
	}
}

func (m *NTCP2Manager) handleNTCP2I2NPBlock(peer foundation.Hash, data []byte) bool {
	bindings := m.currentBindings()
	nowMillis := uint64(bindings.Clock.Now().UnixMilli())
	var (
		message   foundation.I2NPMessage
		err       error
		handleErr error
	)
	switch {
	case bindings.HandleI2NPFrom != nil:
		message, err = decodeNTCP2I2NPView(data)
		if err != nil {
			return false
		}
		handleErr = bindings.HandleI2NPFrom(peer, message, nowMillis, false)
	case bindings.HandleI2NP == nil && bindings.HandleI2NPContext != nil:
		message, err = decodeNTCP2I2NPView(data)
		if err != nil {
			return false
		}
		handleErr = bindings.HandleI2NPContext(m.currentContext(), peer, message, nowMillis, false)
	case bindings.HandleI2NP == nil:
		if _, err = decodeNTCP2I2NPView(data); err != nil {
			return false
		}
		handleErr = ErrNTCP2Session
	default:
		message, err = decodeNTCP2I2NP(data)
		if err != nil {
			return false
		}
		handleErr = bindings.HandleI2NP(message, nowMillis, false)
	}
	if handleErr != nil && m.logger != nil {
		m.logger.Debug("authenticated I2NP handler rejected NTCP2 frame",
			"peer", routerHashDiagnostic(peer), "message_type", message.Header.Type, "message_id", message.Header.ID, "error", handleErr)
	}
	return true
}

func (m *NTCP2Manager) handleNTCP2RouterInfoBlock(peer foundation.Hash, data []byte) bool {
	if len(data) < 2 || data[0]&^byte(1) != 0 {
		return false
	}
	info, err := foundation.NetworkDatabaseParseRouterInfo(data[1:])
	if err != nil || info.Hash() != peer || !routerInfoMatchesNetwork(info, m.networkID) {
		return false
	}
	valid, err := info.Verify()
	if err != nil || !valid {
		return false
	}
	if m.peers == nil {
		return true
	}
	bindings := m.currentBindings()
	now := bindings.Clock.Now()
	return m.peers.AdmitRouterInfo(info, uint64(now.UnixMilli())) == nil
}

func (m *NTCP2Manager) localHandshakePayload(local TransportLocalInfo) ([]byte, error) {
	staticPublic, err := ecdhPublic(m.staticPrivate[:])
	if err != nil {
		return nil, ErrNTCP2ManagerConfig
	}
	return localHandshakePayloadWithStatic(local, staticPublic)
}

func localHandshakePayloadWithStatic(local TransportLocalInfo, staticPublic []byte) ([]byte, error) {
	if local == nil {
		return nil, ErrNTCP2ManagerConfig
	}
	info := local.Snapshot()
	if len(info.Bytes()) == 0 {
		return nil, ErrNTCP2ManagerConfig
	}
	valid, err := info.Verify()
	if err != nil || !valid {
		return nil, ErrNTCP2ManagerConfig
	}
	if !hasNTCP2Static(info, staticPublic) {
		return nil, ErrNTCP2ManagerConfig
	}
	if len(info.Bytes())+1 > dataplanentcp2.MaxBlockData {
		return nil, ErrNTCP2Peer
	}
	payload := make([]byte, dataplanentcp2.BlockHeaderLen+1+len(info.Bytes()))
	payload[0] = dataplanentcp2.BlockRouterInfo
	binary.BigEndian.PutUint16(payload[1:3], uint16(1+len(info.Bytes())))
	payload[3] = 0 // local-store RouterInfo
	copy(payload[4:], info.Bytes())
	return payload, nil
}

func validateNTCP2HandshakePayload(payload, static []byte) (foundation.NetworkDatabaseRouterInfo, error) {
	iterator := dataplanentcp2.NewBlockIterator(payload)
	first, ok, err := iterator.Next()
	if err != nil || !ok || first.Type != dataplanentcp2.BlockRouterInfo || len(first.Data) < 2 || first.Data[0]&^byte(1) != 0 {
		return foundation.NetworkDatabaseRouterInfo{}, ErrNTCP2Peer
	}
	info, err := foundation.NetworkDatabaseParseRouterInfo(first.Data[1:])
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, err
	}
	valid, err := info.Verify()
	if err != nil || !valid || !hasNTCP2Static(info, static) {
		return foundation.NetworkDatabaseRouterInfo{}, ErrNTCP2Peer
	}
	for {
		block, ok, err := iterator.Next()
		if err != nil {
			return foundation.NetworkDatabaseRouterInfo{}, err
		}
		if !ok {
			return info, nil
		}
		if block.Type == dataplanentcp2.BlockOptions && len(block.Data) >= 12 {
			continue
		}
		if block.Type == dataplanentcp2.BlockPadding {
			continue
		}
		return foundation.NetworkDatabaseRouterInfo{}, ErrNTCP2Peer
	}
}

func (m *NTCP2Manager) admitInboundPeer(peer foundation.NetworkDatabaseRouterInfo, static []byte, nowMillis uint64, remote net.Addr) bool {
	_, ok := m.admitInboundPeerWithGen(peer, static, nowMillis, remote)
	return ok
}

func (m *NTCP2Manager) admitInboundPeerWithGen(peer foundation.NetworkDatabaseRouterInfo, static []byte, nowMillis uint64, remote net.Addr) (uint64, bool) {
	if m.peers == nil || !routerInfoMatchesNetwork(peer, m.networkID) {
		return 0, false
	}
	if current, ok := m.peers.RouterInfo(peer.Hash()); ok && current.Published > peer.Published {
		// The current, newer RouterInfo owns the live static key. An archived
		// RouterInfo can authenticate only if its handshake key still matches,
		// and Database admission below retains the newer wire record.
		if !routerInfoMatchesNetwork(current, m.networkID) || !hasNTCP2Static(current, static) {
			return 0, false
		}
	}
	// Policy denial precedes NetDB admission so a rejected peer's RouterInfo
	// is never stored by this context.
	admitGen := m.admissionGen.Load()
	ctx := m.currentContext()
	request := PeerAdmission{Peer: peer.Hash(), RouterInfo: peer, Transport: PeerTransportNTCP2, Inbound: true, RemoteAddr: remote}
	if admitErr := runPeerAdmission(ctx, m.currentPeerAdmission(), m.reporter, ingress.BoundaryNTCP2Handshake, request); admitErr != nil {
		if m.logger != nil {
			m.logger.Warn("transport session denied", "transport", "NTCP2", "peer", routerHashDiagnostic(peer.Hash()), "direction", "inbound", "error", admitErr)
		}
		return admitGen, false
	}
	return admitGen, m.peers.AdmitRouterInfo(peer, nowMillis) == nil
}

func hasNTCP2Static(info foundation.NetworkDatabaseRouterInfo, static []byte) bool {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		if !bytes.Equal(address.TransportStyle, []byte("NTCP")) && !bytes.Equal(address.TransportStyle, []byte("NTCP2")) {
			continue
		}
		options := address.Options.Iterator()
		var key []byte
		version := ""
		for {
			name, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			switch string(name) {
			case "s":
				key = value
			case "v":
				version = string(value)
			}
		}
		decoded, err := foundation.DecodeI2PBase64(key)
		if err == nil && len(decoded) == 32 && bytes.Equal(decoded, static) && supportsNTCP2Version(version) {
			return true
		}
	}
}

func hasNTCP2LocalAddress(info foundation.NetworkDatabaseRouterInfo, static, iv []byte) bool {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		if !bytes.Equal(address.TransportStyle, []byte("NTCP")) && !bytes.Equal(address.TransportStyle, []byte("NTCP2")) {
			continue
		}
		var host, port, key, advertisedIV, version []byte
		options := address.Options.Iterator()
		for {
			name, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			switch string(name) {
			case "host":
				host = value
			case "port":
				port = value
			case "s":
				key = value
			case "i":
				advertisedIV = value
			case "v":
				version = value
			}
		}
		if !supportsNTCP2Version(string(version)) || len(host) == 0 != (len(port) == 0) {
			continue
		}
		if len(port) != 0 {
			portNumber, err := strconv.ParseUint(string(port), 10, 16)
			if err != nil || portNumber == 0 {
				continue
			}
		}
		decodedKey, keyErr := foundation.DecodeI2PBase64(key)
		decodedIV, ivErr := foundation.DecodeI2PBase64(advertisedIV)
		if keyErr == nil && ivErr == nil && bytes.Equal(decodedKey, static) && bytes.Equal(decodedIV, iv) {
			return true
		}
	}
}

type ntcp2Address struct {
	host   string
	port   uint16
	static [32]byte
	iv     [aes.BlockSize]byte
}

type ntcp2AddressMode uint8

const (
	ntcp2AddressAny ntcp2AddressMode = iota
	ntcp2AddressPreferIPv4
	ntcp2AddressRequireIPv4
)

func selectNTCP2Address(info foundation.NetworkDatabaseRouterInfo) (ntcp2Address, error) {
	return selectNTCP2AddressForNetwork(info, ntcp2AddressAny, dialAnyAddress)
}

// selectNTCP2AddressForNetwork picks a dialable NTCP2 address. Only IP literal
// hosts are eligible, and policy may additionally skip non-public ones.
func selectNTCP2AddressForNetwork(info foundation.NetworkDatabaseRouterInfo, mode ntcp2AddressMode, policy dialAddressPolicy) (ntcp2Address, error) {
	var fallback ntcp2Address
	found := false
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil {
			return ntcp2Address{}, err
		}
		if !ok {
			if found && mode != ntcp2AddressRequireIPv4 {
				return fallback, nil
			}
			return ntcp2Address{}, ErrNTCP2Peer
		}
		if !bytes.Equal(address.TransportStyle, []byte("NTCP")) && !bytes.Equal(address.TransportStyle, []byte("NTCP2")) {
			continue
		}
		var host, port, static, iv, version string
		options := address.Options.Iterator()
		for {
			name, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			switch string(name) {
			case "host":
				host = string(value)
			case "port":
				port = string(value)
			case "s":
				static = string(value)
			case "i":
				iv = string(value)
			case "v":
				version = string(value)
			}
		}
		portNumber, err := strconv.ParseUint(port, 10, 16)
		ip, ipErr := netip.ParseAddr(host)
		if err != nil || ipErr != nil || portNumber == 0 || !supportsNTCP2Version(version) || !policy.allows(ip) {
			continue
		}
		staticKey, staticErr := foundation.DecodeI2PBase64([]byte(static))
		ivBytes, ivErr := foundation.DecodeI2PBase64([]byte(iv))
		if staticErr != nil || ivErr != nil || len(staticKey) != 32 || len(ivBytes) != aes.BlockSize {
			continue
		}
		var selected ntcp2Address
		selected.host, selected.port = host, uint16(portNumber)
		copy(selected.static[:], staticKey)
		copy(selected.iv[:], ivBytes)
		if !found {
			fallback, found = selected, true
		}
		if mode == ntcp2AddressAny || ip.Unmap().Is4() {
			return selected, nil
		}
	}
}

func ntcp2AddressSelection(listener net.Listener) ntcp2AddressMode {
	if listener == nil {
		return ntcp2AddressPreferIPv4
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		return ntcp2AddressAny
	}
	if address.IP.To4() != nil {
		return ntcp2AddressRequireIPv4
	}
	if address.IP.IsUnspecified() {
		return ntcp2AddressPreferIPv4
	}
	return ntcp2AddressAny
}

func supportsNTCP2Version(version string) bool {
	for part := range strings.SplitSeq(version, ",") {
		if part == "2" {
			return true
		}
	}
	return false
}

func ecdhPublic(private []byte) ([]byte, error) {
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}

func marshalNTCP2I2NP(message foundation.I2NPMessage) ([]byte, error) {
	encoded := make([]byte, foundation.I2NPTransportHeaderLen+len(message.Payload))
	if err := marshalNTCP2I2NPTo(encoded, message); err != nil {
		return nil, err
	}
	return encoded, nil
}

func marshalNTCP2I2NPTo(dst []byte, message foundation.I2NPMessage) error {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	expiration, ok := foundation.I2NPEncodeTransportExpiration(message.Header.Expiration)
	if !ok {
		return foundation.I2NPErrPayloadTooLarge
	}
	encodedLen := foundation.I2NPTransportHeaderLen + len(message.Payload)
	if len(dst) < encodedLen {
		return io.ErrShortBuffer
	}
	dst[0] = byte(message.Header.Type)
	binary.BigEndian.PutUint32(dst[1:5], message.Header.ID)
	binary.BigEndian.PutUint32(dst[5:9], expiration)
	copy(dst[foundation.I2NPTransportHeaderLen:encodedLen], message.Payload)
	return nil
}

func decodeNTCP2I2NP(data []byte) (foundation.I2NPMessage, error) {
	header, err := foundation.I2NPParseTransportHeader(data)
	if err != nil {
		return foundation.I2NPMessage{}, err
	}
	return foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: header.Type, ID: header.ID, Expiration: header.Expiration},
		Payload: append([]byte(nil), data[foundation.I2NPTransportHeaderLen:]...),
	}, nil
}

// decodeNTCP2I2NPView returns a zero-copy I2NPMessage view backed by data.
// Callers must not retain message.Payload beyond the synchronous dispatch call.
func decodeNTCP2I2NPView(data []byte) (foundation.I2NPMessage, error) {
	header, err := foundation.I2NPParseTransportHeader(data)
	if err != nil {
		return foundation.I2NPMessage{}, err
	}
	payload := data[foundation.I2NPTransportHeaderLen:]
	return foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: header.Type, ID: header.ID, Expiration: header.Expiration},
		Payload: payload[:len(payload):len(payload)],
	}, nil
}

func writeNTCP2I2NP(session *dataplanentcp2.Session, message foundation.I2NPMessage) error {
	return writeNTCP2I2NPContext(context.Background(), session, message)
}

func writeNTCP2I2NPContext(ctx context.Context, session *dataplanentcp2.Session, message foundation.I2NPMessage) (err error) {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	plaintextLen := dataplanentcp2.BlockHeaderLen + foundation.I2NPTransportHeaderLen + len(message.Payload)
	wireLen := dataplanentcp2.FrameLengthLen + plaintextLen + dataplanentcp2.FrameTagLen
	lease, ok := pool.AcquireLease(wireLen)
	if !ok {
		return foundation.I2NPErrPayloadTooLarge
	}
	defer func() {
		if lease != nil {
			lease.ReleaseSensitive()
		}
	}()
	buf, ok := lease.Bytes(wireLen)
	if !ok {
		return io.ErrShortBuffer
	}
	plaintext := buf[dataplanentcp2.FrameLengthLen : dataplanentcp2.FrameLengthLen+plaintextLen]
	plaintext[0] = dataplanentcp2.BlockI2NP
	binary.BigEndian.PutUint16(plaintext[1:3], uint16(plaintextLen-dataplanentcp2.BlockHeaderLen))
	if err = marshalNTCP2I2NPTo(plaintext[dataplanentcp2.BlockHeaderLen:], message); err != nil {
		return err
	}
	transferred := lease
	lease = nil
	return session.WriteInPlaceLeaseContext(ctx, transferred, plaintextLen)
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) != 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// +checklocksexclude:m.mu
func (m *NTCP2Manager) retireSession(peer foundation.Hash, session *dataplanentcp2.Session, cause error) {
	if m == nil || session == nil {
		return
	}
	removed := false
	m.mu.Lock()
	delete(m.drainingSessions, session)
	if m.sessions[peer] == session {
		delete(m.sessions, peer)
		delete(m.sessionsInbound, peer)
		delete(m.sessionsCreated, peer)
		m.publishSessionsLocked()
		m.activeSessions.Store(int32(len(m.sessions)))
		removed = true
		if m.metrics != nil {
			m.metrics.IncTransportDisconnections()
			m.metrics.SetTransportNTCP2Sessions(uint64(len(m.sessions)))
		}
	}
	m.mu.Unlock()
	if removed && m.logger != nil {
		m.logger.Debug("ntcp2 session removed", "peer", routerHashDiagnostic(peer), "error", cause)
	}
	_ = session.Close()
}

// +checklocksexclude:m.mu
func (m *NTCP2Manager) session(peer foundation.Hash) *dataplanentcp2.Session {
	if snap := m.sessionsSnap.Load(); snap != nil {
		return (*snap)[peer]
	}
	m.mu.RLock()
	session := m.sessions[peer]
	m.mu.RUnlock()
	return session
}

// +checklocksexclude:m.mu
func (m *NTCP2Manager) currentBindings() TransportBindings {
	if st := m.runtimeState.Load(); st != nil {
		return st.bindings
	}
	m.mu.RLock()
	bindings := m.bindings
	m.mu.RUnlock()
	return bindings
}

// +checklocksexclude:m.mu
func (m *NTCP2Manager) currentContext() context.Context {
	if st := m.runtimeState.Load(); st != nil {
		return st.ctx
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	return ctx
}

// +checklocksexclude:m.mu
func (m *NTCP2Manager) contextErr() error {
	if m.closedFlag.Load() {
		return ErrNTCP2Session
	}
	if st := m.runtimeState.Load(); st != nil {
		return st.ctx.Err()
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	if ctx == nil {
		return ErrNTCP2Session
	}
	return ctx.Err()
}

func (m *NTCP2Manager) timestampValid(timestamp uint32) bool {
	bindings := m.currentBindings()
	clock := bindings.Clock
	current := clock.Now()
	now := current.Unix()
	delta := now - int64(timestamp)
	if delta < 0 {
		delta = -delta
	}
	return delta <= int64(m.maxClockSkew/time.Second)
}

// +checklocksexclude:m.mu
// +checklocksexclude:m.replayMu
func (m *NTCP2Manager) replayedRequest(obfuscatedEphemeral []byte) bool {
	if len(obfuscatedEphemeral) != 32 {
		return true
	}
	key := foundation.Sum(obfuscatedEphemeral)
	m.replayMu.Lock()
	defer m.replayMu.Unlock()
	if m.replay == nil {
		m.replay = new(ntcp2ReplayRing)
	}
	return m.replay.seenOrInsert(key)
}

// +checklocksexclude:m.mu
func (m *NTCP2Manager) recordError(err error) {
	m.mu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.mu.Unlock()
}

func ntcp2FailurePhase(err error) string {
	var operation *net.OpError
	if errors.As(err, &operation) && operation.Op == "dial" {
		return "dial"
	}
	if errors.Is(err, ErrPeerDenied) {
		return "admission_denied"
	}
	if errors.Is(err, ErrNTCP2Peer) {
		return "router_info_or_created_validation"
	}
	if errors.Is(err, ErrNTCP2Session) {
		return "session_install"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "session_created_read"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "session_created_reset"
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "session_created_timeout"
	}
	return "handshake"
}
