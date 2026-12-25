package router

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevtls "gosuda.org/ivnp/dataplane/internal/transport/vtls"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/netaddr"
	"gosuda.org/ivnp/observability"
)

const (
	defaultVTLSHandshakeTimeout = 30 * time.Second
	defaultVTLSMaxSessions      = 256
	defaultVTLSMaxPending       = 64
	defaultVTLSMaxClockSkew     = 2 * time.Minute
	vtlsKeepaliveWriteTimeout   = 10 * time.Second
	vtlsCrossedDialGrace        = 3 * time.Second
	vtlsCrossedDrainTimeout     = 250 * time.Millisecond
	vtlsMaxDrainingSessions     = 64
	vtlsPublicNetworkID         = 2
)

var (
	ErrVTLSManagerConfig = errors.New("router: invalid VTLS manager configuration")
	ErrVTLSPeer          = errors.New("router: invalid VTLS peer RouterInfo")
	ErrVTLSSession       = errors.New("router: VTLS session unavailable")
	errVTLSFrameRejected = errors.New("router: VTLS frame rejected")
)

// VTLSManagerConfig configures the VTLS TCP transport manager.
// NetworkID == 2 (public I2P) is rejected by default unless AllowPublicNetwork is true.
type VTLSManagerConfig struct {
	Peers                      TransportPeerSource
	StaticPrivate              []byte
	AllowedSNIs                []string
	FallbackAddr               string
	FallbackDial               func(context.Context, string) (net.Conn, error)
	SNIPicker                  *veil.SNIPicker
	SignControl                func([]byte) ([]byte, error)
	PanicReporter              ingress.Reporter
	Metrics                    *observability.Registry
	Logger                     *slog.Logger
	AdmitPeer                  PeerAdmissionFunc
	OnSessionEstablished       func(peer foundation.Hash, inbound bool)
	SNIPolicy                  veil.SNIServerPolicy
	FallbackPolicy             veil.FallbackPolicy
	SNISlots                   veil.SNISlotBitset
	HandshakeTimeout           time.Duration
	IdleTimeout                time.Duration
	Keepalive                  time.Duration
	MaxClockSkew               time.Duration
	MaxSessions                int
	MaxPending                 int
	SNIClasses                 veil.SNIClassMask
	DeniedProviders            veil.SNIProviderMask
	ShortID                    [veil.ShortIDSize]byte
	AuthDomain                 [32]byte
	NetworkID                  uint8
	HasAuthDomain              bool
	PreferChaCha20             bool
	PadSmallRecords            bool
	AllowPublicNetwork         bool
	AllowMITMBypass            bool
	DisableAutoPin             bool
	RequirePublicPeerAddresses bool
}

type vtlsDialAttempt struct {
	done    chan struct{}
	err     error
	cancel  context.CancelCauseFunc
	waiters int
}

// VTLSManager manages dedicated-network XTLS's REALITY-inspired TLS 1.3 TCP
// sessions without TLS-over-TLS nesting.
type VTLSManager struct {
	peers           TransportPeerSource
	runtimeState    atomic.Pointer[transportRuntimeState]
	sniPolicy       veil.SNIServerPolicy
	fallbackDial    func(context.Context, string) (net.Conn, error)
	fallbackLimiter *veil.FallbackLimiter
	sniPicker       *veil.SNIPicker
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
	sessionsSnap atomic.Pointer[map[foundation.Hash]*dataplanevtls.Session]
	// +checklocks:mu
	sessions map[foundation.Hash]*dataplanevtls.Session
	// +checklocks:mu
	sessionsInbound map[foundation.Hash]bool
	// +checklocks:mu
	sessionsCreated map[foundation.Hash]time.Time
	// +checklocks:mu
	drainingSessions map[*dataplanevtls.Session]foundation.Hash
	// +checklocks:mu
	dialing              map[foundation.Hash]*vtlsDialAttempt
	replay               *veil.ReplayRing
	originProfile        atomic.Pointer[OriginProfile]
	signControl          func([]byte) ([]byte, error)
	reporter             ingress.Reporter
	metrics              *observability.Registry
	logger               *slog.Logger
	admitPeer            atomic.Pointer[PeerAdmissionFunc]
	admissionGen         atomic.Uint64
	onSessionEstablished atomic.Pointer[func(foundation.Hash, bool)]

	timeout            time.Duration
	idleTimeout        time.Duration
	keepalive          time.Duration
	maxClockSkew       time.Duration
	maxSessions        int
	wg                 sync.WaitGroup
	mu                 sync.RWMutex
	close              sync.Once
	releaseOnce        sync.Once
	activeSessions     atomic.Int32
	staticPrivate      [32]byte
	shortID            [veil.ShortIDSize]byte
	authDomain         [32]byte
	networkID          uint8
	hasAuthDomain      bool
	preferChaCha20     bool
	padSmallRecords    bool
	allowPublicNetwork bool
	closedFlag         atomic.Bool
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed        bool
	addressPolicy dialAddressPolicy
}

var _ TransportManager = (*VTLSManager)(nil)
var _ SessionProvider = (*VTLSManager)(nil)
var _ SessionLivenessRegistry = (*VTLSManager)(nil)
var _ NTCP2PeerInspector = (*VTLSManager)(nil)

// NewVTLSManager constructs a VTLS manager without opening sockets.
// It rejects NetworkID == 2 unless config.AllowPublicNetwork is true.
func NewVTLSManager(config VTLSManagerConfig) (*VTLSManager, error) {
	if (config.NetworkID == vtlsPublicNetworkID && !config.AllowPublicNetwork) || len(config.StaticPrivate) != 32 {
		return nil, ErrVTLSManagerConfig
	}
	pubSeed, err := veilPublicSeed(config.StaticPrivate)
	if err != nil {
		return nil, ErrVTLSManagerConfig
	}
	if config.HandshakeTimeout < 0 || config.MaxClockSkew < 0 || config.IdleTimeout < 0 || config.Keepalive < 0 {
		return nil, ErrVTLSManagerConfig
	}
	if config.MaxSessions < 0 || config.MaxPending < 0 {
		return nil, ErrVTLSManagerConfig
	}
	policy := resolveManagerSNIPolicy(
		pubSeed,
		veil.TransportVTLS,
		config.SNIPolicy,
		config.SNIClasses,
		config.SNISlots,
		config.AllowedSNIs,
		config.FallbackAddr,
		config.DeniedProviders,
		config.DisableAutoPin,
	)
	picker := config.SNIPicker
	if picker == nil {
		picker = veil.NewSNIPicker(veil.SNIPickerConfig{
			LocalSeed:       pubSeed,
			DeniedProviders: config.DeniedProviders,
			AllowMITMBypass: config.AllowMITMBypass,
		})
	}
	fbPolicy := config.FallbackPolicy
	if fbPolicy == (veil.FallbackPolicy{}) && veil.IsLoopbackFallbackAddr(policy.FallbackAddr) {
		fbPolicy = veil.DefaultLocalFallbackPolicy()
	}
	manager := &VTLSManager{
		peers:              config.Peers,
		shortID:            config.ShortID,
		authDomain:         config.AuthDomain,
		networkID:          config.NetworkID,
		hasAuthDomain:      config.HasAuthDomain,
		preferChaCha20:     config.PreferChaCha20,
		padSmallRecords:    config.PadSmallRecords,
		allowPublicNetwork: config.AllowPublicNetwork,
		sniPolicy:          policy,
		fallbackDial:       config.FallbackDial,
		fallbackLimiter:    veil.NewFallbackLimiter(fbPolicy, nil),
		sniPicker:          picker,
		timeout:            cmp.Or(config.HandshakeTimeout, defaultVTLSHandshakeTimeout),
		idleTimeout:        config.IdleTimeout,
		keepalive:          config.Keepalive,
		maxClockSkew:       cmp.Or(config.MaxClockSkew, defaultVTLSMaxClockSkew),
		maxSessions:        cmp.Or(config.MaxSessions, defaultVTLSMaxSessions),
		done:               make(chan struct{}),
		pending:            make(chan struct{}, cmp.Or(config.MaxPending, defaultVTLSMaxPending)),
		inboundPending:     newInboundPendingTracker(cmp.Or(config.MaxPending, defaultVTLSMaxPending), defaultMaxInboundPendingPerHost),
		sessions:           make(map[foundation.Hash]*dataplanevtls.Session),
		sessionsInbound:    make(map[foundation.Hash]bool),
		sessionsCreated:    make(map[foundation.Hash]time.Time),
		drainingSessions:   make(map[*dataplanevtls.Session]foundation.Hash),
		dialing:            make(map[foundation.Hash]*vtlsDialAttempt),
		replay:             veil.NewReplayRing(),
		signControl:        config.SignControl,
		reporter:           config.PanicReporter,
		metrics:            config.Metrics,
		logger:             config.Logger,
		addressPolicy:      dialAddressPolicyFor(config.RequirePublicPeerAddresses),
	}
	copy(manager.staticPrivate[:], config.StaticPrivate)
	if config.AdmitPeer != nil {
		admit := config.AdmitPeer
		manager.admitPeer.Store(&admit)
	}
	if config.OnSessionEstablished != nil {
		fn := config.OnSessionEstablished
		manager.onSessionEstablished.Store(&fn)
	}
	empty := make(map[foundation.Hash]*dataplanevtls.Session)
	manager.sessionsSnap.Store(&empty)
	return manager, nil
}

// +checklocks:m.mu
func (m *VTLSManager) publishSessionsLocked() {
	if m.closed {
		empty := make(map[foundation.Hash]*dataplanevtls.Session)
		m.sessionsSnap.Store(&empty)
		return
	}
	snap := maps.Clone(m.sessions)
	m.sessionsSnap.Store(&snap)
}

// EffectiveSNIPolicy returns the resolved server SNI bitset/fallback policy
// enforced by this VTLS manager (including any auto-pinned class and slots).
func (m *VTLSManager) EffectiveSNIPolicy() veil.SNIServerPolicy {
	if m == nil {
		return veil.SNIServerPolicy{}
	}
	policy := m.sniPolicy
	policy.CustomSNIs = slices.Clone(policy.CustomSNIs)
	return policy
}

func (m *VTLSManager) releaseSensitive() {
	m.releaseOnce.Do(func() {
		clear(m.staticPrivate[:])
		clear(m.shortID[:])
		clear(m.authDomain[:])
		if m.replay != nil {
			m.replay.Wipe()
		}
	})
}

// SetPeerAdmission atomically updates the peer admission callback and advances
// the admission generation so handshakes validated under an older policy cannot
// install sessions after the update.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) SetPeerAdmission(fn PeerAdmissionFunc) {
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

func (m *VTLSManager) currentPeerAdmission() PeerAdmissionFunc {
	if m == nil {
		return nil
	}
	if p := m.admitPeer.Load(); p != nil {
		return *p
	}
	return nil
}

// DisconnectPeer closes any active or draining VTLS session and cancels any
// active outbound dial for peer.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) DisconnectPeer(peer foundation.Hash) int {
	if m == nil {
		return 0
	}
	dropped := 0
	if m.DropSession(peer) {
		dropped++
	}
	var cancelDial context.CancelCauseFunc
	var dialDone <-chan struct{}
	var draining []*dataplanevtls.Session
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

var (
	_ PeerAdmissionUpdater = (*VTLSManager)(nil)
	_ PeerDisconnector     = (*VTLSManager)(nil)
)

// Start begins accepting inbound VTLS sessions from bindings.VTLS (when non-nil)
// and enables outbound dials.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) Start(parent context.Context, bindings TransportBindings) error {
	if bindings.LocalInfo == nil || bindings.HandleI2NP == nil || bindings.Clock == nil {
		return ErrVTLSManagerConfig
	}
	if _, _, _, err := snapshotLocalVeilInfo(bindings.LocalInfo, m.signControl, m.networkID, ErrVTLSManagerConfig); err != nil {
		return err
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return ErrVTLSSession
	}
	var staticPrivate [32]byte
	copy(staticPrivate[:], m.staticPrivate[:])
	m.mu.RUnlock()
	defer clear(staticPrivate[:])
	staticPublic, err := ecdhPublic(staticPrivate[:])
	if err != nil {
		return ErrVTLSManagerConfig
	}
	if bindings.VTLS != nil && !hasVTLSLocalAddress(bindings.LocalInfo.Snapshot(), staticPublic) {
		return ErrVTLSManagerConfig
	}
	if parent == nil {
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
		return ErrVTLSSession
	}
	m.started = true
	m.listener = bindings.VTLS
	m.bindings = bindings
	m.ctx, m.cancel = context.WithCancel(parent)
	ctx := m.ctx
	m.runtimeState.Store(&transportRuntimeState{bindings: bindings, ctx: ctx})
	m.mu.Unlock()

	m.wg.Go(func() {
		<-ctx.Done()
		_ = m.Close()
	})
	if bindings.VTLS != nil {
		m.wg.Add(1)
		go m.acceptLoop(bindings.VTLS)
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

// Close stops accepting new VTLS connections, closes active sessions, and unblocks Wait.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) Close() error {
	var closeErr error
	m.close.Do(func() {
		m.closedFlag.Store(true)
		m.mu.Lock()
		m.closed = true
		listener := m.listener
		cancel := m.cancel
		sessions := make([]*dataplanevtls.Session, 0, len(m.sessions)+len(m.drainingSessions))
		for _, session := range m.sessions {
			sessions = append(sessions, session)
		}
		for session := range m.drainingSessions {
			sessions = append(sessions, session)
		}
		m.publishSessionsLocked()
		m.activeSessions.Store(0)
		if m.metrics != nil {
			m.metrics.SetTransportVTLSSessions(0)
		}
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

// Wait blocks until all workers terminate and wipes sensitive keys.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) Wait() error {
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

// Status reports manager liveness and terminal listener error.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) Status() TransportStatus {
	m.mu.RLock()
	status := TransportStatus{Running: m.started && m.ctx != nil && m.ctx.Err() == nil, Error: m.err}
	m.mu.RUnlock()
	return status
}

// ActiveSessionCount returns the number of established VTLS sessions.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) ActiveSessionCount() int {
	m.mu.RLock()
	n := len(m.sessions)
	m.mu.RUnlock()
	return n
}

func (m *VTLSManager) HasAnySession() bool {
	return m != nil && m.activeSessions.Load() > 0
}

func (m *VTLSManager) HasSession(peer foundation.Hash) bool {
	return m != nil && m.contextErr() == nil && m.session(peer) != nil
}

func (m *VTLSManager) SessionViable(peer foundation.Hash) bool {
	return m.HasSession(peer)
}

func (m *VTLSManager) PreparedViableSession(peer foundation.Hash) (SessionSender, bool, bool) {
	if m == nil || m.contextErr() != nil {
		return nil, false, false
	}
	session := m.session(peer)
	if session == nil {
		return nil, false, false
	}
	return vtlsSessionSender{manager: m, peer: peer, session: session}, true, true
}

// PeerReachable reports whether info carries a dialable VTLS address matching
// this manager's network ID and address policy.
func (m *VTLSManager) PeerReachable(info foundation.NetworkDatabaseRouterInfo) bool {
	if m == nil || !routerInfoMatchesNetwork(info, m.networkID) {
		return false
	}
	_, err := selectVTLSAddressForNetwork(info, ntcp2AddressSelection(m.currentBindings().VTLS), m.addressPolicy)
	return err == nil
}

// DropSession closes and removes any active VTLS session to peer.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) DropSession(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	session := m.sessions[peer]
	if session != nil {
		delete(m.sessions, peer)
		delete(m.sessionsInbound, peer)
		delete(m.sessionsCreated, peer)
		m.publishSessionsLocked()
		m.activeSessions.Store(int32(len(m.sessions)))
		if m.metrics != nil {
			m.metrics.SetTransportVTLSSessions(uint64(len(m.sessions)))
			m.metrics.IncTransportDisconnections()
		}
	}
	m.mu.Unlock()
	if session == nil {
		return false
	}
	_ = session.Close()
	return true
}

// ResetSessions closes established VTLS sessions and cancels in-flight dials
// without closing the listening socket.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) ResetSessions() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	sessions := make([]*dataplanevtls.Session, 0, len(m.sessions)+len(m.drainingSessions))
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
		m.metrics.SetTransportVTLSSessions(0)
		for range len(sessions) {
			m.metrics.IncTransportDisconnections()
		}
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

// EnsureSession establishes an authenticated VTLS session to peer without
// emitting an I2NP message.
//
// +checklocksexclude:m.mu
func (m *VTLSManager) EnsureSession(ctx context.Context, peer foundation.Hash) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.Unlock()
		return ErrVTLSSession
	}
	if m.sessions[peer] != nil {
		m.mu.Unlock()
		return nil
	}
	if pending := m.dialing[peer]; pending != nil {
		pending.waiters++
		done := pending.done
		m.mu.Unlock()
		return m.waitForDialAttempt(ctx, peer, pending, done)
	}
	select {
	case m.pending <- struct{}{}:
	default:
		m.mu.Unlock()
		return ErrVTLSSession
	}
	m.wg.Add(1)
	timeoutCtx, cancelTimeout := context.WithTimeout(m.ctx, m.timeout)
	setupCtx, cancelSetup := context.WithCancelCause(timeoutCtx)
	pending := &vtlsDialAttempt{done: make(chan struct{}), waiters: 1, cancel: cancelSetup}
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
		if shouldWrapOutboundTransportError(err, ErrVTLSPeer, ErrVTLSSession, ErrVTLSManagerConfig) {
			result = wrapTransportError(ErrVTLSPeer, err)
		}
		canceled := errors.Is(cause, context.Canceled) || errors.Is(cause, ErrPeerDenied) || (setupCtx.Err() == nil && errors.Is(err, context.Canceled))
		if err != nil && !canceled {
			if m.metrics != nil {
				m.metrics.IncTransportHandshakeFailures()
			}
			if m.logger != nil {
				m.logger.Warn("vtls transport handshake failed", "transport", "VTLS", "peer", routerHashDiagnostic(peer), "error", err)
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
func (m *VTLSManager) waitForDialAttempt(ctx context.Context, peer foundation.Hash, pending *vtlsDialAttempt, done <-chan struct{}) error {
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

type vtlsSessionSender struct {
	manager *VTLSManager
	peer    foundation.Hash
	session *dataplanevtls.Session
}

func (m *VTLSManager) PreparedSession(peer foundation.Hash) (SessionSender, error) {
	session := m.session(peer)
	if session == nil || m.contextErr() != nil {
		return nil, ErrSessionUnavailable
	}
	return vtlsSessionSender{manager: m, peer: peer, session: session}, nil
}

func (s vtlsSessionSender) Send(ctx context.Context, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	if s.manager.contextErr() != nil || s.manager.session(s.peer) != s.session {
		return ErrSessionUnavailable
	}
	err := s.manager.writeI2NP(ctx, s.session, message)
	if err == nil {
		return nil
	}
	// WriteFramePartsContext is strictly async enqueue-only: any non-canceled,
	// non-framing error observed after the session closed/write-closed and was
	// displaced guarantees zero bytes of message were enqueued.
	ctxOrFrameErr := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, dataplanevtls.ErrFrame) || errors.Is(err, foundation.I2NPErrPayloadTooLarge)
	displacedClosed := !ctxOrFrameErr && s.session.WriteClosed() && s.manager.contextErr() == nil && s.manager.session(s.peer) != s.session
	if displacedClosed {
		return ErrSessionUnavailable
	}
	return err
}

func (m *VTLSManager) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return sendPreparedSession(ctx, m, peer, message)
}

func (m *VTLSManager) writeI2NP(ctx context.Context, session *dataplanevtls.Session, message foundation.I2NPMessage) error {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	var hdr [foundation.I2NPTransportHeaderLen]byte
	hdr[0] = uint8(message.Header.Type)
	binary.BigEndian.PutUint32(hdr[1:5], message.Header.ID)
	binary.BigEndian.PutUint32(hdr[5:9], uint32(message.Header.Expiration/1000))
	if err := session.WriteFramePartsContext(ctx, dataplanevtls.FrameI2NP, hdr[:], message.Payload); err != nil {
		return err
	}
	if m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(foundation.I2NPTransportHeaderLen + len(message.Payload)))
	}
	return nil
}

func (m *VTLSManager) acceptLoop(listener net.Listener) {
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
			var releaseOnce sync.Once
			releaseSlot := func() { releaseOnce.Do(release) }
			defer releaseSlot()
			m.acceptOne(conn, releaseSlot)
		})
	}
}

func (m *VTLSManager) acceptOne(conn net.Conn, onFallback func()) {
	peerAddress := conn.RemoteAddr()
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryVTLSHandshake, peerAddress)
		}
	}()
	keep := false
	defer func() {
		if !keep && conn != nil {
			_ = conn.Close()
		}
	}()
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return
	}
	localRI, err := m.localRouterInfoBytes(bindings.LocalInfo)
	if err != nil {
		return
	}
	localHash := bindings.LocalInfo.Hash()
	parentCtx := m.currentContext()
	if parentCtx == nil {
		return
	}
	hsCtx, cancel := context.WithTimeout(parentCtx, m.timeout)
	defer cancel()

	var verifiedPeer foundation.NetworkDatabaseRouterInfo
	verifyClientAuth := func(riBytes, preimage, sig []byte) error {
		peerInfo, verifyErr := verifyVeilClientAuth(riBytes, preimage, sig, localHash, m.networkID)
		if verifyErr != nil {
			return verifyErr
		}
		verifiedPeer = peerInfo
		return nil
	}

	session, _, err := dataplanevtls.ServerHandshake(hsCtx, conn, dataplanevtls.ServerConfig{
		StaticPrivate:    m.staticPrivate[:],
		NetworkID:        m.networkID,
		ShortID:          m.shortID,
		AuthDomain:       m.authDomain,
		HasAuthDomain:    m.hasAuthDomain,
		PreferChaCha20:   m.preferChaCha20,
		PadSmallRecords:  m.padSmallRecords,
		SNIPolicy:        m.sniPolicy,
		FallbackDial:     m.fallbackDial,
		FallbackLimiter:  m.fallbackLimiter,
		OnFallback:       onFallback,
		WrapEstablished:  m.establishedConn,
		LocalRouterInfo:  localRI,
		LocalRouterHash:  localHash,
		VerifyClientAuth: verifyClientAuth,
		Replay:           m.replay,
		OriginProfile:    m.originProfile.Load().rawCache(),
		Clock:            bindings.Clock.Now,
	})
	if err != nil {
		if errors.Is(err, dataplanevtls.ErrFallbackSplice) {
			if m.logger != nil {
				m.logger.Debug("vtls unauthenticated probe spliced to fallback", "remote", peerAddress)
			}
			return
		}
		if errors.Is(err, veil.ErrClientAuth) {
			if m.metrics != nil {
				m.metrics.IncTransportHandshakeFailures()
			}
			if m.logger != nil {
				m.logger.Warn("vtls inbound client proof-of-possession failed", "remote", peerAddress, "error", err)
			}
			return
		}
		if m.logger != nil {
			m.logger.Debug("vtls inbound handshake rejected", "remote", peerAddress, "error", err)
		}
		return
	}
	peerInfo := verifiedPeer
	nowMillis := uint64(bindings.Clock.Now().UnixMilli())
	admitGen, admitted := m.admitInboundPeerWithGen(peerInfo, nowMillis, peerAddress)
	if !admitted {
		_ = session.Close()
		return
	}
	keep = true
	if !m.installContext(context.Background(), peerInfo.Hash(), session, true, admitGen) {
		return
	}
	if m.logger != nil {
		m.logger.Info("authenticated vtls session established", "transport", "VTLS", "peer", routerHashDiagnostic(peerInfo.Hash()), "direction", "inbound", "group", veil.KeyShareGroupName(session.NegotiatedGroup()))
	}
}

func (m *VTLSManager) openOutbound(ctx context.Context, peer foundation.Hash) error {
	m.mu.RLock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.RUnlock()
		return ErrVTLSSession
	}
	bindings := m.bindings
	m.mu.RUnlock()
	if m.peers == nil {
		return ErrVTLSSession
	}
	now := bindings.Clock.Now()
	info, err := m.peers.DialRouterInfo(peer, uint64(now.UnixMilli()))
	if err != nil {
		return wrapTransportError(ErrVTLSPeer, err)
	}
	if !routerInfoMatchesNetwork(info, m.networkID) {
		return ErrVTLSPeer
	}
	remote, err := selectVTLSAddressForNetwork(info, ntcp2AddressSelection(bindings.VTLS), m.addressPolicy)
	if err != nil {
		return err
	}
	admitGen := m.admissionGen.Load()
	if admitFn := m.currentPeerAdmission(); admitFn != nil {
		remoteAddr := &net.TCPAddr{Port: int(remote.port)}
		if ip, ok := netaddr.Parse(remote.host); ok {
			remoteAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, remote.port))
		}
		request := PeerAdmission{Peer: peer, RouterInfo: info, Transport: PeerTransportVTLS, RemoteAddr: remoteAddr}
		if admitErr := runPeerAdmission(ctx, admitFn, m.reporter, ingress.BoundaryVTLSHandshake, request); admitErr != nil {
			return admitErr
		}
	}
	localRI, _, clientSigner, err := snapshotLocalVeilInfo(bindings.LocalInfo, m.signControl, m.networkID, ErrVTLSManagerConfig)
	if err != nil {
		return err
	}
	dial := bindings.DialStream
	if dial == nil {
		dial = func(dialCtx context.Context, endpoint Endpoint) (net.Conn, error) {
			d := newHardenedTCPDialer()
			return d.DialContext(dialCtx, endpoint.Network, endpoint.Address)
		}
	}
	conn, err := dial(ctx, Endpoint{Network: "tcp", Address: net.JoinHostPort(remote.host, strconv.Itoa(int(remote.port)))})
	if err != nil {
		return err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	keep := false
	closeConn := conn
	defer func() {
		if !keep {
			_ = closeConn.Close()
		}
	}()

	picked, _ := m.sniPicker.Pick(veil.SNIPickRequest{
		Peer:          peer,
		Transport:     veil.TransportVTLS,
		PeerDBVersion: remote.dbVersion,
		PeerClasses:   remote.classes,
		PeerSlots:     remote.slots,
		AllowedSNIs:   remote.snis,
		Now:           now,
	})
	wrapped := m.establishedConn(conn)
	closeConn = wrapped
	session, serverRIBytes, err := dataplanevtls.ClientHandshake(ctx, wrapped, dataplanevtls.ClientConfig{
		ServerStaticPublic: remote.static[:],
		ServerRouterHash:   peer,
		NetworkID:          m.networkID,
		ShortID:            remote.shortID,
		AuthDomain:         m.authDomain,
		HasAuthDomain:      m.hasAuthDomain,
		PreferChaCha20:     m.preferChaCha20,
		PadSmallRecords:    m.padSmallRecords,
		SNI:                picked.Host,
		ALPN:               picked.ALPN,
		LocalRouterInfo:    localRI,
		SignClientAuth:     clientSigner,
		Clock:              bindings.Clock.Now,
	})
	if err != nil {
		if ctx.Err() == nil {
			if errors.Is(err, veil.ErrServerBind) {
				m.sniPicker.ReportMITMSuspected(peer, veil.TransportVTLS, picked.Host, bindings.Clock.Now())
			} else {
				m.sniPicker.ReportFailure(peer, veil.TransportVTLS, picked.Host, bindings.Clock.Now())
			}
		}
		return err
	}
	serverRI, err := foundation.NetworkDatabaseParseRouterInfo(serverRIBytes)
	if err != nil {
		_ = session.Close()
		return wrapTransportError(ErrVTLSPeer, err)
	}
	valid, err := serverRI.Verify()
	if err != nil || !valid || serverRI.Hash() != peer || !routerInfoMatchesNetwork(serverRI, m.networkID) || !hasVTLSStatic(serverRI, remote.static[:]) {
		_ = session.Close()
		return ErrVTLSPeer
	}
	if m.peers != nil {
		_ = m.peers.AdmitRouterInfo(serverRI, uint64(bindings.Clock.Now().UnixMilli()))
	}
	keep = true
	if !stopClose() {
		_ = session.Close()
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrVTLSSession
	}
	if !m.installContext(ctx, peer, session, false, admitGen) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.admissionGen.Load() != admitGen {
			return ErrPeerDenied
		}
		return ErrVTLSSession
	}
	if m.logger != nil {
		m.logger.Info("authenticated vtls session established", "transport", "VTLS", "peer", routerHashDiagnostic(peer), "direction", "outbound", "sni", picked.Host, "group", veil.KeyShareGroupName(session.NegotiatedGroup()))
	}
	return nil
}

func (m *VTLSManager) recordHandshakeGroup(group uint16) {
	if m.metrics == nil {
		return
	}
	switch group {
	case veil.GroupX25519MLKEM768:
		m.metrics.IncTransportVTLSHandshakeX25519MLKEM768()
	case veil.GroupX25519:
		m.metrics.IncTransportVTLSHandshakeX25519()
	}
}

// +checklocksexclude:m.mu
func (m *VTLSManager) installContext(ctx context.Context, peer foundation.Hash, session *dataplanevtls.Session, inbound bool, expectedAdmissionGen uint64) bool {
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
			m.metrics.SetTransportVTLSSessions(uint64(len(m.sessions)))
			m.metrics.IncTransportConnections()
			m.recordHandshakeGroup(session.NegotiatedGroup())
		}
		m.wg.Add(1)
		cancelDial := m.takePreferredInboundDialCancelLocked(peer, inbound)
		m.mu.Unlock()
		if cancelDial != nil {
			cancelDial(context.Canceled)
		}
		go m.readSession(peer, session)
		m.notifySessionEstablished(peer, inbound)
		return true
	}
	createdAt := m.sessionsCreated[peer]
	freshOpposite := m.sessionsInbound[peer] != inbound && !createdAt.IsZero() && now.Sub(createdAt) < vtlsCrossedDialGrace
	if freshOpposite && m.sessionsInbound[peer] == preferInboundSession(m.bindings.LocalInfo, peer) {
		if len(m.drainingSessions) < vtlsMaxDrainingSessions {
			m.drainingSessions[session] = peer
			m.wg.Add(1)
			m.mu.Unlock()
			retireCrossedVTLSSession(session, now)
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
	if m.metrics != nil {
		m.recordHandshakeGroup(session.NegotiatedGroup())
	}
	drainDisplaced := freshOpposite && len(m.drainingSessions) < vtlsMaxDrainingSessions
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
		retireCrossedVTLSSession(displaced, now)
	} else {
		_ = displaced.Close()
	}
	m.notifySessionEstablished(peer, inbound)
	return true
}

// +checklocks:m.mu
func (m *VTLSManager) takePreferredInboundDialCancelLocked(peer foundation.Hash, inbound bool) context.CancelCauseFunc {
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

// SetOriginProfile installs the lock-free origin server fingerprint cache
// consulted by inbound VTLS handshakes.
func (m *VTLSManager) SetOriginProfile(profile *OriginProfile) {
	if m == nil {
		return
	}
	m.originProfile.Store(profile)
}

// SetOnSessionEstablished registers a callback fired outside locks whenever an
// authenticated VTLS session is installed.
func (m *VTLSManager) SetOnSessionEstablished(fn func(peer foundation.Hash, inbound bool)) {
	if m == nil {
		return
	}
	if fn == nil {
		m.onSessionEstablished.Store(nil)
		return
	}
	m.onSessionEstablished.Store(&fn)
}

func (m *VTLSManager) notifySessionEstablished(peer foundation.Hash, inbound bool) {
	if cb := m.onSessionEstablished.Load(); cb != nil && *cb != nil {
		(*cb)(peer, inbound)
	}
}

func retireCrossedVTLSSession(session *dataplanevtls.Session, now time.Time) {
	if conn := session.Conn(); conn != nil {
		_ = conn.SetReadDeadline(now.Add(vtlsCrossedDrainTimeout))
		_ = conn.SetWriteDeadline(now.Add(50 * time.Millisecond))
		_ = session.CloseWrites(dataplanevtls.FrameClose)
	}
}

func (m *VTLSManager) establishedConn(conn net.Conn) net.Conn {
	if m.idleTimeout == 0 && m.keepalive == 0 {
		return conn
	}
	idle := &ntcp2IdleConn{Conn: conn, timeout: m.idleTimeout}
	idle.recordActivity()
	if m.keepalive > 0 {
		idle.nextKeepaliveNano.Store(time.Now().Add(idle.keepaliveJitter.Next(m.keepalive)).UnixNano())
	}
	if m.idleTimeout > 0 {
		idle.mu.Lock()
		idle.timer = time.AfterFunc(idle.timeout, idle.expire)
		idle.mu.Unlock()
	}
	return idle
}

func (m *VTLSManager) keepaliveLoop(ctx context.Context) {
	defer m.wg.Done()
	tickInterval := min(max(m.keepalive/4, 10*time.Millisecond), time.Second)
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	var snapshot []*dataplanevtls.Session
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

func (m *VTLSManager) sendKeepalives(ctx context.Context, now time.Time, sessions []*dataplanevtls.Session) {
	nowNano := now.UnixNano()
	minIdle := keepaliveMinIdle(m.keepalive)
	for _, session := range sessions {
		tracked, ok := session.Conn().(*ntcp2IdleConn)
		if !ok {
			continue
		}
		nextNano := tracked.nextKeepaliveNano.Load()
		if nextNano == 0 {
			tracked.nextKeepaliveNano.Store(now.Add(tracked.keepaliveJitter.Next(m.keepalive)).UnixNano())
			continue
		}
		if nowNano < nextNano {
			continue
		}
		last := tracked.lastActivity()
		if now.Sub(last) < minIdle {
			tracked.nextKeepaliveNano.Store(last.Add(tracked.keepaliveJitter.Next(m.keepalive)).UnixNano())
			continue
		}
		tracked.nextKeepaliveNano.Store(now.Add(tracked.keepaliveJitter.Next(m.keepalive)).UnixNano())
		if session.WriteClosed() || tracked.keepaliveInFlight.Swap(true) {
			continue
		}
		m.wg.Go(func() {
			defer tracked.keepaliveInFlight.Store(false)
			m.writeKeepaliveFrame(ctx, session)
		})
	}
}

func (m *VTLSManager) writeKeepaliveFrame(ctx context.Context, session *dataplanevtls.Session) {
	writeCtx, cancel := context.WithTimeout(ctx, vtlsKeepaliveWriteTimeout)
	defer cancel()
	stop := context.AfterFunc(writeCtx, func() { _ = session.Close() })
	var pad [vtlsKeepaliveMaxPad]byte
	padLen := keepalivePaddingLen(vtlsKeepalivePadMean, vtlsKeepalivePadStd, 0, vtlsKeepaliveMaxPad)
	err := session.WriteFrame(dataplanevtls.FrameKeepalive, pad[:padLen])
	stopped := stop()
	if err != nil || !stopped {
		if stopped && session.WriteClosed() && errors.Is(err, dataplanevtls.ErrClosed) {
			return
		}
		_ = session.Close()
	}
}

func (m *VTLSManager) readSession(peer foundation.Hash, session *dataplanevtls.Session) {
	defer m.wg.Done()
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryVTLSFrame, nil)
		}
	}()
	var readErr error
	defer func() {
		m.mu.Lock()
		delete(m.drainingSessions, session)
		if m.sessions[peer] == session {
			delete(m.sessions, peer)
			delete(m.sessionsInbound, peer)
			delete(m.sessionsCreated, peer)
			m.publishSessionsLocked()
			m.activeSessions.Store(int32(len(m.sessions)))
			if m.metrics != nil {
				m.metrics.SetTransportVTLSSessions(uint64(len(m.sessions)))
				m.metrics.IncTransportDisconnections()
			}
			if m.logger != nil {
				m.logger.Debug("vtls session removed", "peer", routerHashDiagnostic(peer), "error", readErr)
			}
		}
		m.mu.Unlock()
		_ = session.Close()
	}()
	readErr = session.ReadFrames(func(frameType uint8, payload []byte) error {
		if m.metrics != nil {
			m.metrics.AddTransportReceivedBytes(uint64(len(payload)))
		}
		switch frameType {
		case dataplanevtls.FrameI2NP:
			if !m.handleVTLSI2NP(peer, payload) {
				return errVTLSFrameRejected
			}
		case dataplanevtls.FrameRouterInfo:
			if !m.handleVTLSRouterInfo(peer, payload) {
				return errVTLSFrameRejected
			}
		case dataplanevtls.FrameKeepalive:
			// No-op keepalive frame.
		case dataplanevtls.FrameClose:
			return dataplanevtls.ErrClosed
		default:
			return errVTLSFrameRejected
		}
		return nil
	})
}

func (m *VTLSManager) handleVTLSI2NP(peer foundation.Hash, data []byte) bool {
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
		handleErr = ErrVTLSSession
	default:
		message, err = decodeNTCP2I2NP(data)
		if err != nil {
			return false
		}
		handleErr = bindings.HandleI2NP(message, nowMillis, false)
	}
	if handleErr != nil && m.logger != nil {
		m.logger.Debug("authenticated I2NP handler rejected VTLS frame",
			"peer", routerHashDiagnostic(peer), "message_type", message.Header.Type, "message_id", message.Header.ID, "error", handleErr)
	}
	return true
}

func (m *VTLSManager) handleVTLSRouterInfo(peer foundation.Hash, data []byte) bool {
	info, err := foundation.NetworkDatabaseParseRouterInfo(data)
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
	return m.peers.AdmitRouterInfo(info, uint64(bindings.Clock.Now().UnixMilli())) == nil
}

func (m *VTLSManager) admitInboundPeer(peer foundation.NetworkDatabaseRouterInfo, nowMillis uint64, remote net.Addr) bool {
	_, ok := m.admitInboundPeerWithGen(peer, nowMillis, remote)
	return ok
}

func (m *VTLSManager) admitInboundPeerWithGen(peer foundation.NetworkDatabaseRouterInfo, nowMillis uint64, remote net.Addr) (uint64, bool) {
	if m.peers == nil || !routerInfoMatchesNetwork(peer, m.networkID) {
		return 0, false
	}
	admitGen := m.admissionGen.Load()
	ctx := m.currentContext()
	request := PeerAdmission{Peer: peer.Hash(), RouterInfo: peer, Transport: PeerTransportVTLS, Inbound: true, RemoteAddr: remote}
	if admitErr := runPeerAdmission(ctx, m.currentPeerAdmission(), m.reporter, ingress.BoundaryVTLSHandshake, request); admitErr != nil {
		if m.logger != nil {
			m.logger.Warn("transport session denied", "transport", "VTLS", "peer", routerHashDiagnostic(peer.Hash()), "direction", "inbound", "error", admitErr)
		}
		return admitGen, false
	}
	return admitGen, m.peers.AdmitRouterInfo(peer, nowMillis) == nil
}

func (m *VTLSManager) localRouterInfoBytes(local TransportLocalInfo) ([]byte, error) {
	if local == nil {
		return nil, ErrVTLSManagerConfig
	}
	info := local.Snapshot()
	if len(info.Bytes()) == 0 || !routerInfoMatchesNetwork(info, m.networkID) {
		return nil, ErrVTLSManagerConfig
	}
	valid, err := info.Verify()
	if err != nil || !valid {
		return nil, ErrVTLSManagerConfig
	}
	return append([]byte(nil), info.Bytes()...), nil
}

// +checklocksexclude:m.mu
func (m *VTLSManager) session(peer foundation.Hash) *dataplanevtls.Session {
	if snap := m.sessionsSnap.Load(); snap != nil {
		return (*snap)[peer]
	}
	m.mu.RLock()
	session := m.sessions[peer]
	m.mu.RUnlock()
	return session
}

// +checklocksexclude:m.mu
func (m *VTLSManager) currentBindings() TransportBindings {
	if st := m.runtimeState.Load(); st != nil {
		return st.bindings
	}
	m.mu.RLock()
	bindings := m.bindings
	m.mu.RUnlock()
	return bindings
}

// +checklocksexclude:m.mu
func (m *VTLSManager) currentContext() context.Context {
	if st := m.runtimeState.Load(); st != nil {
		return st.ctx
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	return ctx
}

// +checklocksexclude:m.mu
func (m *VTLSManager) contextErr() error {
	if m.closedFlag.Load() {
		return ErrVTLSSession
	}
	if st := m.runtimeState.Load(); st != nil {
		return st.ctx.Err()
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	if ctx == nil {
		return ErrVTLSSession
	}
	return ctx.Err()
}

// +checklocks:m.mu
func (m *VTLSManager) clockNowLocked() time.Time {
	if m.bindings.Clock != nil {
		return m.bindings.Clock.Now()
	}
	return time.Now()
}

// +checklocksexclude:m.mu
func (m *VTLSManager) recordError(err error) {
	m.mu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.mu.Unlock()
}

type veilAddress struct {
	host      string
	port      uint16
	static    [32]byte
	shortID   [veil.ShortIDSize]byte
	dbVersion uint16
	classes   veil.SNIClassMask
	slots     veil.SNISlotBitset
	snis      []string
}

func veilPublicSeed(staticPrivate []byte) ([32]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(staticPrivate)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(priv.PublicKey().Bytes()), nil
}

func resolveManagerSNIPolicy(
	pubSeed [32]byte,
	kind veil.TransportKind,
	explicit veil.SNIServerPolicy,
	classes veil.SNIClassMask,
	slots veil.SNISlotBitset,
	allowedSNIs []string,
	fallbackAddr string,
	denied veil.SNIProviderMask,
	disableAutoPin bool,
) veil.SNIServerPolicy {
	trimmedFallback := strings.TrimSpace(fallbackAddr)
	if explicit.IsRestricted() || strings.TrimSpace(explicit.FallbackAddr) != "" || explicit.DBVersion != 0 {
		policy := explicit
		if policy.DBVersion == 0 {
			policy.DBVersion = veil.SNIDBVersion
		}
		if strings.TrimSpace(policy.FallbackAddr) == "" {
			policy.FallbackAddr = trimmedFallback
		}
		if len(policy.CustomSNIs) == 0 && len(allowedSNIs) > 0 {
			policy.CustomSNIs = slices.Clone(allowedSNIs)
		} else {
			policy.CustomSNIs = slices.Clone(policy.CustomSNIs)
		}
		return policy
	}
	if classes != 0 || !slots.IsZero() || len(allowedSNIs) > 0 {
		if classes != 0 && slots.IsZero() && len(allowedSNIs) == 0 {
			policy := veil.PinClassPolicy(classes, kind, pubSeed, denied)
			if trimmedFallback != "" {
				policy.FallbackAddr = trimmedFallback
			}
			return policy
		}
		policy := veil.SNIServerPolicy{
			DBVersion:    veil.SNIDBVersion,
			Classes:      classes,
			Slots:        slots,
			CustomSNIs:   slices.Clone(allowedSNIs),
			FallbackAddr: trimmedFallback,
		}
		if policy.FallbackAddr == "" {
			policy.FallbackAddr = defaultPinnedFallback(policy, kind)
		}
		return policy
	}
	if !disableAutoPin {
		policy := veil.AutoPinServerPolicy(pubSeed, kind, denied)
		if trimmedFallback != "" {
			policy.FallbackAddr = trimmedFallback
		}
		return policy
	}
	return veil.SNIServerPolicy{
		DBVersion:    veil.SNIDBVersion,
		FallbackAddr: trimmedFallback,
	}
}

func defaultPinnedFallback(policy veil.SNIServerPolicy, kind veil.TransportKind) string {
	for _, host := range policy.CustomSNIs {
		if profile, ok := veil.LookupSNIProfile(host); ok && profile.MatchesTransport(kind) && profile.ActiveInVersion(policy.DBVersion) {
			return profile.FallbackAddr
		}
	}
	if !policy.Slots.IsZero() {
		for slot := range uint16(veil.MaxSNISlots) {
			if !policy.Slots.Has(slot) {
				continue
			}
			if profile, ok := veil.LookupSNISlot(slot); ok && profile.MatchesTransport(kind) && profile.ActiveInVersion(policy.DBVersion) {
				return profile.FallbackAddr
			}
		}
	}
	return ""
}

func selectVeilAddressForNetwork(info foundation.NetworkDatabaseRouterInfo, style []byte, mode ntcp2AddressMode, policy dialAddressPolicy, notFoundErr error) (veilAddress, error) {
	var fallback veilAddress
	found := false
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil {
			return veilAddress{}, err
		}
		if !ok {
			if found && mode != ntcp2AddressRequireIPv4 {
				return fallback, nil
			}
			return veilAddress{}, notFoundErr
		}
		if !bytes.Equal(address.TransportStyle, style) {
			continue
		}
		selected, ok := parseVeilAddressOptions(address.Options, policy)
		if !ok {
			continue
		}
		if !found {
			fallback, found = selected, true
		}
		ip, _ := netip.ParseAddr(selected.host)
		if mode == ntcp2AddressAny || ip.Unmap().Is4() {
			return selected, nil
		}
	}
}

func parseVeilCryptoOptions(mapping foundation.Mapping) (veilAddress, string, string, bool) {
	var host, port, pk, sid, sni, dv, sc, sb, version string
	options := mapping.Iterator()
	for {
		name, value, ok, err := options.Next()
		if err != nil || !ok {
			break
		}
		switch string(name) {
		case "dv":
			dv = string(value)
		case "host":
			host = string(value)
		case "port":
			port = string(value)
		case "pk":
			pk = string(value)
		case "sb":
			sb = string(value)
		case "sc":
			sc = string(value)
		case "sid":
			sid = string(value)
		case "sni":
			sni = string(value)
		case "v":
			version = string(value)
		}
	}
	if !supportsVeilVersion(version) {
		return veilAddress{}, "", "", false
	}
	staticKey, staticErr := foundation.DecodeI2PBase64([]byte(pk))
	if staticErr != nil || len(staticKey) != 32 {
		return veilAddress{}, "", "", false
	}
	var parsed veilAddress
	copy(parsed.static[:], staticKey)
	if sid != "" {
		rawSID, sidErr := hex.DecodeString(strings.TrimSpace(sid))
		if sidErr != nil || len(rawSID) > veil.ShortIDSize {
			return veilAddress{}, "", "", false
		}
		copy(parsed.shortID[:], rawSID)
	}
	if dv != "" {
		parsedDV, dvErr := strconv.ParseUint(strings.TrimSpace(dv), 10, 16)
		if dvErr != nil || parsedDV == 0 {
			return veilAddress{}, "", "", false
		}
		parsed.dbVersion = uint16(parsedDV)
	}
	if sc != "" {
		parsedClasses, scErr := veil.ParseSNIClassMask(sc)
		if scErr != nil {
			return veilAddress{}, "", "", false
		}
		parsed.classes = parsedClasses
	}
	if sb != "" {
		parsedSlots, sbErr := veil.ParseSNISlotBitset(sb)
		if sbErr != nil {
			return veilAddress{}, "", "", false
		}
		parsed.slots = parsedSlots
	}
	if sni != "" {
		for item := range strings.SplitSeq(sni, ",") {
			if trimmed := strings.ToLower(strings.TrimSpace(item)); trimmed != "" {
				parsed.snis = append(parsed.snis, trimmed)
			}
		}
	}
	return parsed, host, port, true
}

func selectVeilCryptoOptions(info foundation.NetworkDatabaseRouterInfo, style []byte, notFoundErr error) (veilAddress, error) {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil {
			return veilAddress{}, err
		}
		if !ok {
			return veilAddress{}, notFoundErr
		}
		if !bytes.Equal(address.TransportStyle, style) {
			continue
		}
		if parsed, _, _, valid := parseVeilCryptoOptions(address.Options); valid {
			return parsed, nil
		}
	}
}

func parseVeilAddressOptions(mapping foundation.Mapping, policy dialAddressPolicy) (veilAddress, bool) {
	parsed, host, port, ok := parseVeilCryptoOptions(mapping)
	if !ok {
		return veilAddress{}, false
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	ip, ipErr := netip.ParseAddr(host)
	if err != nil || ipErr != nil || portNumber == 0 || !policy.allows(ip) {
		return veilAddress{}, false
	}
	parsed.host = host
	parsed.port = uint16(portNumber)
	return parsed, true
}

func selectVTLSAddress(info foundation.NetworkDatabaseRouterInfo) (veilAddress, error) {
	return selectVeilAddressForNetwork(info, []byte("VTLS"), ntcp2AddressAny, dialAnyAddress, ErrVTLSPeer)
}

func selectVTLSAddressForNetwork(info foundation.NetworkDatabaseRouterInfo, mode ntcp2AddressMode, policy dialAddressPolicy) (veilAddress, error) {
	return selectVeilAddressForNetwork(info, []byte("VTLS"), mode, policy, ErrVTLSPeer)
}

func hasVeilStatic(info foundation.NetworkDatabaseRouterInfo, style, static []byte) bool {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		if !bytes.Equal(address.TransportStyle, style) {
			continue
		}
		var key []byte
		version := ""
		options := address.Options.Iterator()
		for {
			name, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			switch string(name) {
			case "pk":
				key = value
			case "v":
				version = string(value)
			}
		}
		decoded, err := foundation.DecodeI2PBase64(key)
		if err == nil && len(decoded) == 32 && bytes.Equal(decoded, static) && supportsVeilVersion(version) {
			return true
		}
	}
}

func hasVeilLocalAddress(info foundation.NetworkDatabaseRouterInfo, style, static []byte) bool {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		if !bytes.Equal(address.TransportStyle, style) {
			continue
		}
		var host, port, key, version []byte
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
			case "pk":
				key = value
			case "v":
				version = value
			}
		}
		if !supportsVeilVersion(string(version)) || len(host) == 0 != (len(port) == 0) {
			continue
		}
		if len(port) != 0 {
			portNumber, err := strconv.ParseUint(string(port), 10, 16)
			if err != nil || portNumber == 0 {
				continue
			}
		}
		decoded, err := foundation.DecodeI2PBase64(key)
		if err == nil && len(decoded) == 32 && bytes.Equal(decoded, static) {
			return true
		}
	}
}

func hasVTLSStatic(info foundation.NetworkDatabaseRouterInfo, static []byte) bool {
	return hasVeilStatic(info, []byte("VTLS"), static)
}

func hasVTLSLocalAddress(info foundation.NetworkDatabaseRouterInfo, static []byte) bool {
	return hasVeilLocalAddress(info, []byte("VTLS"), static)
}

// PeerCapable reports whether info advertises a valid, non-expired VTLS v2
// address allowed by this manager's network policy.
func (m *VTLSManager) PeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	return VTLSPeerCapableWithPolicy(info, nowMillis, m != nil && m.allowPublicNetwork)
}

// VTLSPeerCapable reports whether info advertises a valid, non-expired VTLS v2
// address on a non-public network (netId != 2).
func VTLSPeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	return VTLSPeerCapableWithPolicy(info, nowMillis, false)
}

// VTLSPeerCapableWithPolicy reports whether info advertises a valid,
// non-expired VTLS v2 address, optionally permitting netId == 2 when
// allowPublic is true.
func VTLSPeerCapableWithPolicy(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64, allowPublic bool) bool {
	if !allowPublic && routerInfoMatchesNetwork(info, vtlsPublicNetworkID) {
		return false
	}
	if _, err := selectVTLSAddress(info); err != nil {
		return false
	}
	return hasCurrentTransportAddress(info, nowMillis, []byte("VTLS"), []byte("VTLS"))
}
