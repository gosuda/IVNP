package router

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/observability"
)

const (
	defaultVQUICHandshakeTimeout = 30 * time.Second
	defaultVQUICMaxSessions      = 256
	defaultVQUICMaxPending       = 64
	defaultVQUICMaxClockSkew     = 2 * time.Minute
	defaultVQUICIdleTimeout      = 10 * time.Minute
	vquicMaxChunkPayload         = 1150
	vquicHandshakeRetransmit     = 400 * time.Millisecond
	vquicDataInitialRTO          = 250 * time.Millisecond
	vquicDataMaxRTO              = 4 * time.Second
	vquicDataMaxRetries          = 6
	vquicMaxInFlightPackets      = 512
	vquicMaxReassemblyMessages   = 64
	vquicMaxReassemblyBytes      = 4 * foundation.I2NPI2PDMaxPayload
	vquicReassemblyTTL           = 30 * time.Second
	vquicPendingInboundTTL       = 10 * time.Second
	vquicKeyPhaseRotateBytes     = 64 << 20
	vquicFallbackMaxFlows        = 128
	vquicFallbackIdleTTL         = 15 * time.Second
	vquicPublicNetworkID         = 2
)

var (
	ErrVQUICManagerConfig = errors.New("router: invalid VQUIC manager configuration")
	ErrVQUICPeer          = errors.New("router: invalid VQUIC peer RouterInfo")
	ErrVQUICSession       = errors.New("router: VQUIC session unavailable")
)

// VQUICManagerConfig configures the dedicated-network VQUIC UDP transport
// manager. NetworkID must never be 2 (public I2P).
type VQUICManagerConfig struct {
	Peers                      TransportPeerSource
	StaticPrivate              []byte
	ShortID                    [veil.ShortIDSize]byte
	NetworkID                  uint8
	SNIPolicy                  veil.SNIServerPolicy
	SNIClasses                 veil.SNIClassMask
	SNISlots                   veil.SNISlotBitset
	AllowedSNIs                []string
	DeniedProviders            veil.SNIProviderMask
	AllowMITMBypass            bool
	DisableAutoPin             bool
	FallbackAddr               string
	FallbackDial               func(context.Context, string) (net.Conn, error)
	FallbackPolicy             veil.FallbackPolicy
	SNIPicker                  *veil.SNIPicker
	HandshakeTimeout           time.Duration
	IdleTimeout                time.Duration
	Keepalive                  time.Duration
	MaxClockSkew               time.Duration
	MaxSessions                int
	MaxPending                 int
	OutboundOnly               bool
	PanicReporter              ingress.Reporter
	Metrics                    *observability.Registry
	Logger                     *slog.Logger
	AdmitPeer                  PeerAdmissionFunc
	RequirePublicPeerAddresses bool
}

type vquicDialAttempt struct {
	done    chan struct{}
	err     error
	waiters int
	cancel  context.CancelCauseFunc
}

type vquicOutboundHandshake struct {
	scid           [dataplanevquic.ConnIDLen]byte
	serverFlightCh chan []byte
	replyCh        chan []byte
}

type vquicInboundPending struct {
	state          *dataplanevquic.ServerHandshakeState
	remote         netip.AddrPort
	expiresAt      time.Time
	completedReply []byte
}

type vquicInFlightPacket struct {
	payload  []byte
	sentAt   time.Time
	nextSend time.Time
	rto      time.Duration
	retries  int
}

type vquicReassemblyEntry struct {
	totalLen  int
	buf       []byte
	received  int
	chunks    map[int]int
	createdAt time.Time
}

type vquicSession struct {
	peer     foundation.Hash
	inbound  bool
	localCID [dataplanevquic.ConnIDLen]byte
	peerCID  [dataplanevquic.ConnIDLen]byte

	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	remote netip.AddrPort
	// +checklocks:mu
	sendCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	recvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	prevRecvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	nextRecvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	nextSendPN uint64
	// +checklocks:mu
	sendBytesPhase uint64
	// +checklocks:mu
	largestRecvPN uint64
	// +checklocks:mu
	recvMask uint64
	// +checklocks:mu
	hasRecvPN bool
	// +checklocks:mu
	nextMsgID uint32
	// +checklocks:mu
	lastActivity time.Time
	// +checklocks:mu
	nextKeepalive time.Time
	// +checklocks:mu
	inFlight map[uint64]*vquicInFlightPacket
	// +checklocks:mu
	reassembly map[uint32]*vquicReassemblyEntry
	// +checklocks:mu
	reassemblyBytes int
}

// +checklocksexclude:s.mu
func (s *vquicSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if s.sendCipher != nil {
		s.sendCipher.Wipe()
		s.sendCipher = nil
	}
	if s.recvCipher != nil {
		s.recvCipher.Wipe()
		s.recvCipher = nil
	}
	if s.prevRecvCipher != nil {
		s.prevRecvCipher.Wipe()
		s.prevRecvCipher = nil
	}
	if s.nextRecvCipher != nil {
		s.nextRecvCipher.Wipe()
		s.nextRecvCipher = nil
	}
	clear(s.inFlight)
	clear(s.reassembly)
	s.reassemblyBytes = 0
	s.mu.Unlock()
}

// VQUICManager manages dedicated-network XTLS's REALITY-inspired RFC 9000/9001
// QUIC v1 UDP sessions with connection migration, chunk reassembly, reliable
// retransmission, Key Phase rotation, and active-probe UDP fallback.
type VQUICManager struct {
	peers         TransportPeerSource
	staticPrivate [32]byte
	shortID       [veil.ShortIDSize]byte
	networkID     uint8
	sniPolicy     veil.SNIServerPolicy
	sniPicker     *veil.SNIPicker
	timeout       time.Duration
	idleTimeout   time.Duration
	keepalive     time.Duration
	maxClockSkew  time.Duration
	maxSessions   int
	maxPending    int
	outboundOnly  bool

	mu sync.RWMutex
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	conn UDPSocket
	// +checklocks:mu
	bindings TransportBindings
	// +checklocks:mu
	ctx context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// +checklocks:mu
	err   error
	done  chan struct{}
	close sync.Once
	wg    sync.WaitGroup

	ipv6Available atomic.Bool
	pending       chan struct{}
	// +checklocks:mu
	sessionsByPeer map[foundation.Hash]*vquicSession
	// +checklocks:mu
	sessionsByCID map[[dataplanevquic.ConnIDLen]byte]*vquicSession
	// +checklocks:mu
	dialing map[foundation.Hash]*vquicDialAttempt
	// +checklocks:mu
	outboundBySCID map[[dataplanevquic.ConnIDLen]byte]*vquicOutboundHandshake
	// +checklocks:mu
	inboundBySCID map[[dataplanevquic.ConnIDLen]byte]*vquicInboundPending

	replay        *veil.ReplayRing
	fallback      *dataplanevquic.UDPFallbackProxy
	reporter      ingress.Reporter
	metrics       *observability.Registry
	logger        *slog.Logger
	admitPeer     PeerAdmissionFunc
	addressPolicy dialAddressPolicy
}

var _ TransportManager = (*VQUICManager)(nil)
var _ SessionProvider = (*VQUICManager)(nil)
var _ SessionLivenessRegistry = (*VQUICManager)(nil)
var _ NTCP2PeerInspector = (*VQUICManager)(nil)

// NewVQUICManager constructs a VQUIC transport manager without opening sockets.
// It rejects NetworkID == 2 to guarantee zero public-I2P exposure.
func NewVQUICManager(config VQUICManagerConfig) (*VQUICManager, error) {
	if config.NetworkID == vquicPublicNetworkID || len(config.StaticPrivate) != 32 {
		return nil, ErrVQUICManagerConfig
	}
	pubSeed, err := veilPublicSeed(config.StaticPrivate)
	if err != nil {
		return nil, ErrVQUICManagerConfig
	}
	if config.IdleTimeout < 0 || config.Keepalive < 0 {
		return nil, ErrVQUICManagerConfig
	}
	policy := resolveManagerSNIPolicy(
		pubSeed,
		veil.TransportVQUIC,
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
	fallbackPolicy := config.FallbackPolicy
	if fallbackPolicy == (veil.FallbackPolicy{}) {
		fallbackPolicy = veil.DefaultUDPFallbackPolicy()
	}
	fallbackLimiter := veil.NewFallbackLimiter(fallbackPolicy, nil)
	maxPending := cmp.Or(config.MaxPending, defaultVQUICMaxPending)
	idleTimeout := cmp.Or(config.IdleTimeout, defaultVQUICIdleTimeout)
	manager := &VQUICManager{
		peers:          config.Peers,
		shortID:        config.ShortID,
		networkID:      config.NetworkID,
		sniPolicy:      policy,
		sniPicker:      picker,
		timeout:        cmp.Or(config.HandshakeTimeout, defaultVQUICHandshakeTimeout),
		idleTimeout:    idleTimeout,
		keepalive:      config.Keepalive,
		maxClockSkew:   cmp.Or(config.MaxClockSkew, defaultVQUICMaxClockSkew),
		maxSessions:    cmp.Or(config.MaxSessions, defaultVQUICMaxSessions),
		maxPending:     maxPending,
		outboundOnly:   config.OutboundOnly,
		done:           make(chan struct{}),
		pending:        make(chan struct{}, maxPending),
		sessionsByPeer: make(map[foundation.Hash]*vquicSession),
		sessionsByCID:  make(map[[dataplanevquic.ConnIDLen]byte]*vquicSession),
		dialing:        make(map[foundation.Hash]*vquicDialAttempt),
		outboundBySCID: make(map[[dataplanevquic.ConnIDLen]byte]*vquicOutboundHandshake),
		inboundBySCID:  make(map[[dataplanevquic.ConnIDLen]byte]*vquicInboundPending),
		replay:         veil.NewReplayRing(),
		fallback:       dataplanevquic.NewUDPFallbackProxyWithLimiter(vquicFallbackMaxFlows, vquicFallbackIdleTTL, config.FallbackDial, fallbackLimiter),
		reporter:       config.PanicReporter,
		metrics:        config.Metrics,
		logger:         config.Logger,
		admitPeer:      config.AdmitPeer,
		addressPolicy:  dialAddressPolicyFor(config.RequirePublicPeerAddresses),
	}
	copy(manager.staticPrivate[:], config.StaticPrivate)
	return manager, nil
}

// EffectiveSNIPolicy returns the resolved server SNI bitset/fallback policy
// enforced by this VQUIC manager (including any auto-pinned class and slots).
func (m *VQUICManager) EffectiveSNIPolicy() veil.SNIServerPolicy {
	if m == nil {
		return veil.SNIServerPolicy{}
	}
	policy := m.sniPolicy
	policy.CustomSNIs = slices.Clone(policy.CustomSNIs)
	return policy
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseSensitive() {
	clear(m.staticPrivate[:])
	clear(m.shortID[:])
	if m.replay != nil {
		m.replay.Wipe()
	}
}

// Start binds the VQUIC UDP socket and starts packet receive and maintenance loops.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Start(parent context.Context, bindings TransportBindings) error {
	if bindings.VQUIC == nil || bindings.LocalInfo == nil || bindings.HandleI2NP == nil || bindings.Clock == nil {
		return ErrVQUICManagerConfig
	}
	if _, err := m.localRouterInfoBytes(bindings.LocalInfo); err != nil {
		return err
	}
	staticPublic, err := ecdhPublic(m.staticPrivate[:])
	if err != nil {
		return ErrVQUICManagerConfig
	}
	if !m.outboundOnly && !hasVQUICLocalAddress(bindings.LocalInfo.Snapshot(), staticPublic) {
		return ErrVQUICManagerConfig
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
	m.started = true
	m.conn = bindings.VQUIC
	m.bindings = bindings
	m.ctx, m.cancel = context.WithCancel(parent)
	ctx := m.ctx
	m.ipv6Available.Store(udpSocketSupportsIPv6(bindings.VQUIC))
	m.mu.Unlock()

	m.wg.Go(func() {
		<-ctx.Done()
		_ = m.Close()
	})
	m.wg.Add(2)
	go m.readLoop(bindings.VQUIC)
	go m.maintenanceLoop(ctx)
	go func() {
		m.wg.Wait()
		close(m.done)
	}()
	return nil
}

func udpSocketSupportsIPv6(sock UDPSocket) bool {
	if sock == nil {
		return false
	}
	addr, ok := sock.LocalAddr().(*net.UDPAddr)
	if !ok || addr == nil || addr.IP == nil {
		return true
	}
	return addr.IP.To4() == nil
}

// Close closes the VQUIC socket, fallback proxy, and all active sessions.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Close() error {
	var closeErr error
	m.close.Do(func() {
		m.mu.Lock()
		m.closed = true
		conn := m.conn
		cancel := m.cancel
		sessions := make([]*vquicSession, 0, len(m.sessionsByPeer))
		for _, sess := range m.sessionsByPeer {
			sessions = append(sessions, sess)
		}
		clear(m.sessionsByPeer)
		clear(m.sessionsByCID)
		for _, pending := range m.inboundBySCID {
			pending.state.Wipe()
			if pending.state.Client1RTT != nil {
				pending.state.Client1RTT.Wipe()
			}
			if pending.state.Server1RTT != nil {
				pending.state.Server1RTT.Wipe()
			}
		}
		clear(m.inboundBySCID)
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if m.fallback != nil {
			m.fallback.Close()
		}
		if conn != nil {
			closeErr = conn.Close()
		}
		for _, sess := range sessions {
			sess.close()
		}
	})
	return closeErr
}

// Wait blocks until all workers stop and wipes static keys.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Wait() error {
	m.mu.RLock()
	started := m.started
	done := m.done
	m.mu.RUnlock()
	if !started {
		m.releaseSensitive()
		return nil
	}
	<-done
	m.releaseSensitive()
	m.mu.RLock()
	err := m.err
	m.mu.RUnlock()
	return err
}

// Status reports manager liveness and terminal socket error.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Status() TransportStatus {
	m.mu.RLock()
	status := TransportStatus{Running: m.started && m.ctx != nil && m.ctx.Err() == nil, Error: m.err}
	m.mu.RUnlock()
	return status
}

// ActiveSessionCount returns the number of established VQUIC sessions.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) ActiveSessionCount() int {
	m.mu.RLock()
	n := len(m.sessionsByPeer)
	m.mu.RUnlock()
	return n
}

func (m *VQUICManager) HasSession(peer foundation.Hash) bool {
	return m != nil && m.contextErr() == nil && m.session(peer) != nil
}

func (m *VQUICManager) SessionViable(peer foundation.Hash) bool {
	return m.HasSession(peer)
}

// PeerReachable reports whether info carries a dialable VQUIC address matching
// this manager's network ID and address policy.
func (m *VQUICManager) PeerReachable(info foundation.NetworkDatabaseRouterInfo) bool {
	if m == nil || !routerInfoMatchesNetwork(info, m.networkID) {
		return false
	}
	mode := ntcp2AddressRequireIPv4
	if m.ipv6Available.Load() {
		mode = ntcp2AddressPreferIPv4
	}
	_, err := selectVQUICAddressForNetwork(info, mode, m.addressPolicy)
	return err == nil
}

// DropSession closes and removes any active VQUIC session for peer.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) DropSession(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	sess := m.sessionsByPeer[peer]
	if sess != nil {
		delete(m.sessionsByPeer, peer)
		delete(m.sessionsByCID, sess.localCID)
		if m.metrics != nil {
			m.metrics.IncTransportDisconnections()
		}
	}
	m.mu.Unlock()
	if sess == nil {
		return false
	}
	m.sendCloseFrame(sess)
	sess.close()
	return true
}

// EnsureSession establishes an authenticated VQUIC session to peer without
// emitting an I2NP message.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) EnsureSession(ctx context.Context, peer foundation.Hash) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if !m.started || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	if m.sessionsByPeer[peer] != nil {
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
		return ErrVQUICSession
	}
	m.wg.Add(1)
	timeoutCtx, cancelTimeout := context.WithTimeout(m.ctx, m.timeout)
	setupCtx, cancelSetup := context.WithCancelCause(timeoutCtx)
	pending := &vquicDialAttempt{done: make(chan struct{}), waiters: 1, cancel: cancelSetup}
	m.dialing[peer] = pending
	done := pending.done
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer func() { <-m.pending }()
		defer cancelTimeout()
		defer cancelSetup(nil)
		err := m.openOutbound(setupCtx, peer)
		if m.session(peer) != nil {
			err = nil
		}
		result := err
		if err != nil {
			result = errors.Join(ErrVQUICPeer, err)
		}
		m.mu.Lock()
		if m.dialing[peer] == pending {
			delete(m.dialing, peer)
		}
		pending.err = result
		close(pending.done)
		m.mu.Unlock()
		canceled := errors.Is(context.Cause(setupCtx), context.Canceled) || (setupCtx.Err() == nil && errors.Is(err, context.Canceled))
		if err != nil && !canceled {
			if m.metrics != nil {
				m.metrics.IncTransportHandshakeFailures()
			}
			if m.logger != nil {
				m.logger.Warn("vquic transport handshake failed", "transport", "VQUIC", "peer", routerHashDiagnostic(peer), "error", err)
			}
		}
	}()
	return m.waitForDialAttempt(ctx, peer, pending, done)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) waitForDialAttempt(ctx context.Context, peer foundation.Hash, pending *vquicDialAttempt, done <-chan struct{}) error {
	select {
	case <-ctx.Done():
		m.mu.Lock()
		pending.waiters--
		installed := m.sessionsByPeer[peer] != nil
		if pending.waiters == 0 && m.dialing[peer] == pending {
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

type vquicSessionSender struct {
	manager *VQUICManager
	peer    foundation.Hash
	session *vquicSession
}

func (m *VQUICManager) PreparedSession(peer foundation.Hash) (SessionSender, error) {
	sess := m.session(peer)
	if sess == nil || m.contextErr() != nil {
		return nil, ErrSessionUnavailable
	}
	return vquicSessionSender{manager: m, peer: peer, session: sess}, nil
}

func (s vquicSessionSender) Send(ctx context.Context, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.manager.contextErr() != nil || s.manager.session(s.peer) != s.session {
		return ErrSessionUnavailable
	}
	return s.manager.sendI2NP(s.session, message)
}

func (m *VQUICManager) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	sender, err := m.PreparedSession(peer)
	if err != nil {
		return err
	}
	return sender.Send(ctx, message)
}

func (m *VQUICManager) sendI2NP(sess *vquicSession, message foundation.I2NPMessage) error {
	encoded, err := marshalNTCP2I2NP(message)
	if err != nil {
		return err
	}
	now := m.now()
	sess.mu.Lock()
	if sess.closed || sess.sendCipher == nil {
		sess.mu.Unlock()
		return ErrSessionUnavailable
	}
	if len(sess.inFlight) >= vquicMaxInFlightPackets {
		sess.mu.Unlock()
		return ErrVQUICSession
	}
	sess.nextMsgID++
	msgID := sess.nextMsgID
	totalLen := len(encoded)
	if totalLen > 0xffff {
		sess.mu.Unlock()
		return foundation.I2NPErrPayloadTooLarge
	}
	type outgoingPkt struct {
		wire   []byte
		remote netip.AddrPort
	}
	var toSend []outgoingPkt
	for offset := 0; offset < totalLen || (totalLen == 0 && offset == 0); offset += vquicMaxChunkPayload {
		end := min(offset+vquicMaxChunkPayload, totalLen)
		payload := dataplanevquic.AppendI2NPFrame(nil, dataplanevquic.I2NPChunk{
			MsgID:    msgID,
			TotalLen: uint16(totalLen),
			Offset:   uint16(offset),
			Data:     encoded[offset:end],
		})
		wire, remote, sealErr := m.sealShortHeaderLocked(sess, payload, true, now)
		if sealErr != nil {
			sess.mu.Unlock()
			return sealErr
		}
		toSend = append(toSend, outgoingPkt{wire: wire, remote: remote})
		if totalLen == 0 {
			break
		}
	}
	sess.mu.Unlock()
	for _, pkt := range toSend {
		if err := m.writeUDP(pkt.remote, pkt.wire); err != nil {
			return err
		}
	}
	if m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(len(encoded)))
	}
	return nil
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderLocked(sess *vquicSession, payload []byte, trackReliable bool, now time.Time) ([]byte, netip.AddrPort, error) {
	if sess.closed || sess.sendCipher == nil {
		return nil, netip.AddrPort{}, ErrSessionUnavailable
	}
	if sess.sendBytesPhase >= vquicKeyPhaseRotateBytes {
		next, err := sess.sendCipher.NextKeyPhase()
		if err != nil {
			return nil, netip.AddrPort{}, err
		}
		sess.sendCipher.Wipe()
		sess.sendCipher = next
		sess.sendBytesPhase = 0
	}
	pn := sess.nextSendPN
	sess.nextSendPN++
	wire, err := dataplanevquic.BuildShortHeaderPacket(sess.peerCID, pn, sess.sendCipher.KeyPhase(), payload, sess.sendCipher)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	sess.sendBytesPhase += uint64(len(payload))
	sess.lastActivity = now
	if trackReliable {
		sess.inFlight[pn] = &vquicInFlightPacket{
			payload:  payload,
			sentAt:   now,
			nextSend: now.Add(vquicDataInitialRTO),
			rto:      vquicDataInitialRTO,
		}
	}
	return wire, sess.remote, nil
}

func (m *VQUICManager) sendCloseFrame(sess *vquicSession) {
	now := m.now()
	sess.mu.Lock()
	wire, remote, err := m.sealShortHeaderLocked(sess, dataplanevquic.AppendCloseFrame(nil), false, now)
	sess.mu.Unlock()
	if err == nil {
		_ = m.writeUDP(remote, wire)
	}
}

func (m *VQUICManager) openOutbound(ctx context.Context, peer foundation.Hash) error {
	m.mu.RLock()
	if !m.started || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.RUnlock()
		return ErrVQUICSession
	}
	bindings := m.bindings
	m.mu.RUnlock()
	if m.peers == nil {
		return ErrVQUICSession
	}
	now := bindings.Clock.Now()
	info, err := m.peers.DialRouterInfo(peer, uint64(now.UnixMilli()))
	if err != nil {
		return errors.Join(ErrVQUICPeer, err)
	}
	if !routerInfoMatchesNetwork(info, m.networkID) {
		return ErrVQUICPeer
	}
	mode := ntcp2AddressRequireIPv4
	if m.ipv6Available.Load() {
		mode = ntcp2AddressPreferIPv4
	}
	remoteInfo, err := selectVQUICAddressForNetwork(info, mode, m.addressPolicy)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(remoteInfo.host)
	if err != nil {
		return ErrVQUICPeer
	}
	remoteAddr := netip.AddrPortFrom(ip.Unmap(), remoteInfo.port)
	if m.admitPeer != nil {
		udpAddr := net.UDPAddrFromAddrPort(remoteAddr)
		request := PeerAdmission{Peer: peer, RouterInfo: info, Transport: PeerTransportVQUIC, RemoteAddr: udpAddr}
		if admitErr := runPeerAdmission(ctx, m.admitPeer, m.reporter, ingress.BoundaryVQUICPacket, request); admitErr != nil {
			return errors.Join(ErrVQUICPeer, admitErr)
		}
	}
	localRI, err := m.localRouterInfoBytes(bindings.LocalInfo)
	if err != nil {
		return err
	}
	picked, _ := m.sniPicker.Pick(veil.SNIPickRequest{
		Peer:          peer,
		Transport:     veil.TransportVQUIC,
		PeerDBVersion: remoteInfo.dbVersion,
		PeerClasses:   remoteInfo.classes,
		PeerSlots:     remoteInfo.slots,
		AllowedSNIs:   remoteInfo.snis,
		Now:           now,
	})
	clientHS, initDatagram, err := dataplanevquic.BuildClientInitial(dataplanevquic.ClientConfig{
		ServerStaticPublic: remoteInfo.static[:],
		NetworkID:          m.networkID,
		ShortID:            remoteInfo.shortID,
		SNI:                picked.Host,
		LocalRouterInfo:    localRI,
		Clock:              bindings.Clock.Now,
	})
	if err != nil {
		return err
	}
	defer clientHS.Wipe()

	localSCID := clientHS.LocalSCID()
	tracker := &vquicOutboundHandshake{
		scid:           localSCID,
		serverFlightCh: make(chan []byte, 4),
		replyCh:        make(chan []byte, 4),
	}
	m.mu.Lock()
	m.outboundBySCID[localSCID] = tracker
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.outboundBySCID, localSCID)
		m.mu.Unlock()
	}()

	serverFlight, err := m.sendAndAwait(ctx, remoteAddr, initDatagram, tracker.serverFlightCh)
	if err != nil {
		if ctx.Err() == nil {
			m.sniPicker.ReportFailure(peer, veil.TransportVQUIC, picked.Host, bindings.Clock.Now())
		}
		return err
	}
	clientFin, client1RTT, server1RTT, peerDCID, err := clientHS.ProcessServerFlight(serverFlight)
	if err != nil {
		if ctx.Err() == nil {
			if errors.Is(err, veil.ErrServerBind) {
				m.sniPicker.ReportMITMSuspected(peer, veil.TransportVQUIC, picked.Host, bindings.Clock.Now())
			} else {
				m.sniPicker.ReportFailure(peer, veil.TransportVQUIC, picked.Host, bindings.Clock.Now())
			}
		}
		return err
	}
	keepCiphers := false
	defer func() {
		if !keepCiphers {
			client1RTT.Wipe()
			server1RTT.Wipe()
		}
	}()

	serverReply, err := m.sendAndAwait(ctx, remoteAddr, clientFin, tracker.replyCh)
	if err != nil {
		return err
	}
	_, replyPN, _, replyPlain, err := dataplanevquic.OpenShortHeaderPacket(serverReply, server1RTT, func(bool) *dataplanevquic.PacketCipher { return server1RTT }, 0)
	if err != nil {
		return err
	}
	replyFrames, err := dataplanevquic.ParseFrames(replyPlain)
	if err != nil || len(replyFrames.RouterInfos) == 0 {
		return ErrVQUICPeer
	}
	serverRI, err := foundation.NetworkDatabaseParseRouterInfo(replyFrames.RouterInfos[0])
	if err != nil {
		return errors.Join(ErrVQUICPeer, err)
	}
	valid, err := serverRI.Verify()
	if err != nil || !valid || serverRI.Hash() != peer || !routerInfoMatchesNetwork(serverRI, m.networkID) || !hasVQUICStatic(serverRI, remoteInfo.static[:]) {
		return ErrVQUICPeer
	}
	if m.peers != nil {
		_ = m.peers.AdmitRouterInfo(serverRI, uint64(bindings.Clock.Now().UnixMilli()))
	}
	sess := m.newSession(peer, false, localSCID, peerDCID, remoteAddr, client1RTT, server1RTT, 1, replyPN, bindings.Clock.Now())
	keepCiphers = true
	if !m.installSession(ctx, sess) {
		sess.close()
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrVQUICSession
	}
	if m.logger != nil {
		m.logger.Info("authenticated vquic session established", "transport", "VQUIC", "peer", routerHashDiagnostic(peer), "direction", "outbound", "sni", picked.Host)
	}
	return nil
}

func (m *VQUICManager) sendAndAwait(ctx context.Context, remote netip.AddrPort, datagram []byte, ch <-chan []byte) ([]byte, error) {
	if err := m.writeUDP(remote, datagram); err != nil {
		return nil, err
	}
	ticker := time.NewTicker(vquicHandshakeRetransmit)
	defer ticker.Stop()
	for range 6 {
		select {
		case resp := <-ch:
			return resp, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			if err := m.writeUDP(remote, datagram); err != nil {
				return nil, err
			}
		}
	}
	return nil, ErrVQUICPeer
}

func (m *VQUICManager) newSession(peer foundation.Hash, inbound bool, localCID, peerCID [dataplanevquic.ConnIDLen]byte, remote netip.AddrPort, sendCipher, recvCipher *dataplanevquic.PacketCipher, nextSendPN, initialRecvPN uint64, now time.Time) *vquicSession {
	sess := &vquicSession{
		peer:          peer,
		inbound:       inbound,
		localCID:      localCID,
		peerCID:       peerCID,
		remote:        remote,
		sendCipher:    sendCipher,
		recvCipher:    recvCipher,
		nextSendPN:    nextSendPN,
		largestRecvPN: initialRecvPN,
		hasRecvPN:     true,
		lastActivity:  now,
		inFlight:      make(map[uint64]*vquicInFlightPacket),
		reassembly:    make(map[uint32]*vquicReassemblyEntry),
	}
	if m.keepalive > 0 {
		sess.nextKeepalive = now.Add(jitteredKeepalive(m.keepalive))
	}
	return sess
}

// +checklocksexclude:m.mu
func (m *VQUICManager) installSession(ctx context.Context, sess *vquicSession) bool {
	m.mu.Lock()
	if m.closed || m.ctx == nil || m.ctx.Err() != nil || ctx.Err() != nil {
		m.mu.Unlock()
		return false
	}
	displaced := m.sessionsByPeer[sess.peer]
	if displaced == nil {
		if len(m.sessionsByPeer) >= m.maxSessions {
			m.mu.Unlock()
			return false
		}
		m.sessionsByPeer[sess.peer] = sess
		m.sessionsByCID[sess.localCID] = sess
		if m.metrics != nil {
			m.metrics.IncTransportConnections()
		}
		m.mu.Unlock()
		return true
	}
	if displaced.inbound == preferInboundSession(m.bindings.LocalInfo, sess.peer) && displaced.inbound != sess.inbound {
		m.mu.Unlock()
		return false
	}
	delete(m.sessionsByCID, displaced.localCID)
	m.sessionsByPeer[sess.peer] = sess
	m.sessionsByCID[sess.localCID] = sess
	m.mu.Unlock()
	displaced.close()
	return true
}

func (m *VQUICManager) readLoop(conn UDPSocket) {
	defer m.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if m.contextErr() == nil && !errors.Is(err, net.ErrClosed) {
				m.recordError(err)
				_ = m.Close()
			}
			return
		}
		if n < 16 {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		m.handleDatagram(pkt, remote)
	}
}

func (m *VQUICManager) handleDatagram(pkt []byte, remote netip.AddrPort) {
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryVQUICPacket, net.UDPAddrFromAddrPort(remote))
		}
	}()
	if pkt[0]&0x80 != 0 {
		m.handleLongHeader(pkt, remote)
		return
	}
	m.handleShortHeader(pkt, remote)
}

func (m *VQUICManager) handleLongHeader(pkt []byte, remote netip.AddrPort) {
	pktType, version, dcid, _, ok := dataplanevquic.PeekLongHeader(pkt)
	if !ok || version != dataplanevquic.QUICVersion1 {
		if !m.outboundOnly {
			m.forwardFallback(remote, "", pkt)
		}
		return
	}
	var dcidArr [dataplanevquic.ConnIDLen]byte
	hasDCID := len(dcid) == dataplanevquic.ConnIDLen
	if hasDCID {
		copy(dcidArr[:], dcid)
	}
	switch pktType {
	case dataplanevquic.PacketTypeInitial:
		if hasDCID {
			m.mu.RLock()
			outbound := m.outboundBySCID[dcidArr]
			m.mu.RUnlock()
			if outbound != nil {
				select {
				case outbound.serverFlightCh <- pkt:
				default:
				}
				return
			}
		}
		if !m.outboundOnly {
			m.handleInboundInitial(pkt, remote)
		}
	case dataplanevquic.PacketTypeHandshake:
		if hasDCID && !m.outboundOnly {
			m.handleInboundFinished(dcidArr, pkt, remote)
		}
	}
}

func (m *VQUICManager) handleInboundInitial(pkt []byte, remote netip.AddrPort) {
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return
	}
	localRI, err := m.localRouterInfoBytes(bindings.LocalInfo)
	if err != nil {
		return
	}
	state, serverFlight, sni, err := dataplanevquic.AcceptClientInitial(pkt, dataplanevquic.ServerConfig{
		StaticPrivate:   m.staticPrivate[:],
		NetworkID:       m.networkID,
		ShortID:         m.shortID,
		SNIPolicy:       m.sniPolicy,
		LocalRouterInfo: localRI,
		Replay:          m.replay,
		Clock:           bindings.Clock.Now,
	})
	if err != nil {
		if errors.Is(err, dataplanevquic.ErrFallbackProbe) {
			m.forwardFallback(remote, sni, pkt)
		}
		return
	}
	now := bindings.Clock.Now()
	m.mu.Lock()
	if m.closed || len(m.inboundBySCID) >= m.maxPending {
		m.mu.Unlock()
		state.Wipe()
		state.Client1RTT.Wipe()
		state.Server1RTT.Wipe()
		return
	}
	m.inboundBySCID[state.ServerSCID] = &vquicInboundPending{
		state:     state,
		remote:    remote,
		expiresAt: now.Add(vquicPendingInboundTTL),
	}
	m.mu.Unlock()
	_ = m.writeUDP(remote, serverFlight)
}

func (m *VQUICManager) handleInboundFinished(serverSCID [dataplanevquic.ConnIDLen]byte, pkt []byte, remote netip.AddrPort) {
	m.mu.Lock()
	pending := m.inboundBySCID[serverSCID]
	if pending == nil {
		m.mu.Unlock()
		return
	}
	if len(pending.completedReply) != 0 {
		reply := pending.completedReply
		m.mu.Unlock()
		_ = m.writeUDP(remote, reply)
		return
	}
	state := pending.state
	delete(m.inboundBySCID, serverSCID)
	m.mu.Unlock()

	replyPkt, clientRIBytes, err := state.ProcessClientFinished(pkt)
	if err != nil {
		state.Wipe()
		state.Client1RTT.Wipe()
		state.Server1RTT.Wipe()
		return
	}
	state.Wipe()

	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		state.Client1RTT.Wipe()
		state.Server1RTT.Wipe()
		return
	}
	peerInfo, err := foundation.NetworkDatabaseParseRouterInfo(clientRIBytes)
	if err != nil {
		state.Client1RTT.Wipe()
		state.Server1RTT.Wipe()
		return
	}
	valid, err := peerInfo.Verify()
	if err != nil || !valid || peerInfo.Hash() == bindings.LocalInfo.Hash() {
		state.Client1RTT.Wipe()
		state.Server1RTT.Wipe()
		return
	}
	now := bindings.Clock.Now()
	if !m.admitInboundPeer(peerInfo, uint64(now.UnixMilli()), net.UDPAddrFromAddrPort(remote)) {
		state.Client1RTT.Wipe()
		state.Server1RTT.Wipe()
		return
	}

	sess := m.newSession(peerInfo.Hash(), true, state.ServerSCID, state.ClientSCID, remote, state.Server1RTT, state.Client1RTT, 1, 0, now)
	if !m.installSession(context.Background(), sess) {
		sess.close()
		return
	}
	// Cache completed reply briefly in case the client retransmits Finished due to UDP loss.
	m.mu.Lock()
	if !m.closed && len(m.inboundBySCID) < m.maxPending {
		m.inboundBySCID[serverSCID] = &vquicInboundPending{
			state:          &dataplanevquic.ServerHandshakeState{},
			remote:         remote,
			expiresAt:      now.Add(5 * time.Second),
			completedReply: replyPkt,
		}
	}
	m.mu.Unlock()
	_ = m.writeUDP(remote, replyPkt)
	if m.logger != nil {
		m.logger.Info("authenticated vquic session established", "transport", "VQUIC", "peer", routerHashDiagnostic(peerInfo.Hash()), "direction", "inbound")
	}
}

func (m *VQUICManager) handleShortHeader(pkt []byte, remote netip.AddrPort) {
	if len(pkt) < 1+dataplanevquic.ConnIDLen+1+16 {
		return
	}
	var dcid [dataplanevquic.ConnIDLen]byte
	copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])

	m.mu.RLock()
	sess := m.sessionsByCID[dcid]
	outbound := m.outboundBySCID[dcid]
	m.mu.RUnlock()

	if sess == nil {
		if outbound != nil {
			select {
			case outbound.replyCh <- pkt:
			default:
			}
		}
		return
	}
	m.processShortHeaderForSession(sess, pkt, remote)
}

func (m *VQUICManager) processShortHeaderForSession(sess *vquicSession, pkt []byte, remote netip.AddrPort) {
	now := m.now()
	sess.mu.Lock()
	if sess.closed || sess.recvCipher == nil {
		sess.mu.Unlock()
		return
	}
	largestPN := sess.largestRecvPN
	curRecv := sess.recvCipher
	prevRecv := sess.prevRecvCipher
	nextRecv := sess.nextRecvCipher
	createdNext := false
	selectCipher := func(kp bool) *dataplanevquic.PacketCipher {
		if kp == curRecv.KeyPhase() {
			return curRecv
		}
		if prevRecv != nil && kp == prevRecv.KeyPhase() {
			return prevRecv
		}
		if nextRecv == nil {
			if next, nextErr := curRecv.NextKeyPhase(); nextErr == nil {
				nextRecv = next
				createdNext = true
			}
		}
		return nextRecv
	}
	_, pn, kp, plain, err := dataplanevquic.OpenShortHeaderPacket(pkt, curRecv, selectCipher, largestPN)
	if err != nil {
		if createdNext && nextRecv != nil {
			nextRecv.Wipe()
		}
		sess.mu.Unlock()
		return
	}
	if createdNext {
		sess.nextRecvCipher = nextRecv
	}
	// Promote key phase when authenticated packet arrives on nextRecvCipher.
	if sess.nextRecvCipher != nil && kp == sess.nextRecvCipher.KeyPhase() {
		if sess.prevRecvCipher != nil {
			sess.prevRecvCipher.Wipe()
		}
		sess.prevRecvCipher = sess.recvCipher
		sess.recvCipher = sess.nextRecvCipher
		sess.nextRecvCipher = nil
	}
	// Seamless QUIC connection migration: update peer remote address after authentication.
	if remote.IsValid() && remote != sess.remote {
		sess.remote = remote
	}
	sess.lastActivity = now
	if !sess.hasRecvPN {
		sess.largestRecvPN = pn
		sess.recvMask = 0
		sess.hasRecvPN = true
	} else if pn > sess.largestRecvPN {
		shift := pn - sess.largestRecvPN
		if shift >= 64 {
			sess.recvMask = 0
		} else {
			sess.recvMask = (sess.recvMask << shift) | (uint64(1) << (shift - 1))
		}
		sess.largestRecvPN = pn
	} else if pn < sess.largestRecvPN {
		if diff := sess.largestRecvPN - pn; diff <= 64 {
			sess.recvMask |= uint64(1) << (diff - 1)
		}
	}
	frames, parseErr := dataplanevquic.ParseFrames(plain)
	if parseErr != nil {
		sess.mu.Unlock()
		return
	}
	if frames.HasACK {
		delete(sess.inFlight, frames.ACKLargest)
		for bit := range 64 {
			if frames.ACKMask&(uint64(1)<<bit) != 0 && frames.ACKLargest >= uint64(bit+1) {
				delete(sess.inFlight, frames.ACKLargest-uint64(bit+1))
			}
		}
	}
	var completedI2NP [][]byte
	for _, chunk := range frames.I2NPChunks {
		if assembled := reassembleVQUICChunkLocked(sess, chunk, now); assembled != nil {
			completedI2NP = append(completedI2NP, assembled)
		}
	}
	needACK := frames.HasPing || len(frames.I2NPChunks) > 0 || len(frames.RouterInfos) > 0
	var ackWire []byte
	var ackRemote netip.AddrPort
	if needACK && !frames.HasClose {
		ackPayload := dataplanevquic.AppendACKFrame(nil, sess.largestRecvPN, sess.recvMask)
		ackWire, ackRemote, _ = m.sealShortHeaderLocked(sess, ackPayload, false, now)
	}
	closedByPeer := frames.HasClose
	peer := sess.peer
	sess.mu.Unlock()

	if len(ackWire) > 0 {
		_ = m.writeUDP(ackRemote, ackWire)
	}
	if m.metrics != nil {
		m.metrics.AddTransportReceivedBytes(uint64(len(plain)))
	}
	for _, rawI2NP := range completedI2NP {
		m.handleVQUICI2NP(peer, rawI2NP)
	}
	for _, rawRI := range frames.RouterInfos {
		m.handleVQUICRouterInfo(peer, rawRI)
	}
	if closedByPeer {
		m.removeSession(sess)
	}
}

// +checklocks:sess.mu
func reassembleVQUICChunkLocked(sess *vquicSession, chunk dataplanevquic.I2NPChunk, now time.Time) []byte {
	total := int(chunk.TotalLen)
	offset := int(chunk.Offset)
	if total == 0 || total > foundation.I2NPTransportHeaderLen+foundation.I2NPI2PDMaxPayload || offset+len(chunk.Data) > total {
		return nil
	}
	if offset == 0 && len(chunk.Data) == total {
		return append([]byte(nil), chunk.Data...)
	}
	entry := sess.reassembly[chunk.MsgID]
	if entry == nil {
		if len(sess.reassembly) >= vquicMaxReassemblyMessages || sess.reassemblyBytes+total > vquicMaxReassemblyBytes {
			return nil
		}
		entry = &vquicReassemblyEntry{
			totalLen:  total,
			buf:       make([]byte, total),
			chunks:    make(map[int]int),
			createdAt: now,
		}
		sess.reassembly[chunk.MsgID] = entry
		sess.reassemblyBytes += total
	}
	if entry.totalLen != total {
		return nil
	}
	if _, dup := entry.chunks[offset]; !dup {
		copy(entry.buf[offset:], chunk.Data)
		entry.chunks[offset] = len(chunk.Data)
		entry.received += len(chunk.Data)
	}
	if entry.received < entry.totalLen {
		return nil
	}
	delete(sess.reassembly, chunk.MsgID)
	sess.reassemblyBytes -= entry.totalLen
	return entry.buf
}

func (m *VQUICManager) handleVQUICI2NP(peer foundation.Hash, data []byte) {
	message, err := decodeNTCP2I2NP(data)
	if err != nil {
		return
	}
	bindings := m.currentBindings()
	nowMillis := uint64(bindings.Clock.Now().UnixMilli())
	switch {
	case bindings.HandleI2NPFrom != nil:
		_ = bindings.HandleI2NPFrom(peer, message, nowMillis, false)
	case bindings.HandleI2NP != nil:
		_ = bindings.HandleI2NP(message, nowMillis, false)
	}
}

func (m *VQUICManager) handleVQUICRouterInfo(peer foundation.Hash, data []byte) {
	info, err := foundation.NetworkDatabaseParseRouterInfo(data)
	if err != nil || info.Hash() != peer || !routerInfoMatchesNetwork(info, m.networkID) {
		return
	}
	valid, err := info.Verify()
	if err != nil || !valid || m.peers == nil {
		return
	}
	_ = m.peers.AdmitRouterInfo(info, uint64(m.now().UnixMilli()))
}

func (m *VQUICManager) maintenanceLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.tickMaintenance()
		}
	}
}

func (m *VQUICManager) tickMaintenance() {
	now := m.now()
	m.mu.Lock()
	for scid, pending := range m.inboundBySCID {
		if now.After(pending.expiresAt) {
			pending.state.Wipe()
			if len(pending.completedReply) == 0 {
				if pending.state.Client1RTT != nil {
					pending.state.Client1RTT.Wipe()
				}
				if pending.state.Server1RTT != nil {
					pending.state.Server1RTT.Wipe()
				}
			}
			delete(m.inboundBySCID, scid)
		}
	}
	sessions := make([]*vquicSession, 0, len(m.sessionsByPeer))
	for _, sess := range m.sessionsByPeer {
		sessions = append(sessions, sess)
	}
	m.mu.Unlock()

	for _, sess := range sessions {
		m.maintainSession(sess, now)
	}
}

func (m *VQUICManager) maintainSession(sess *vquicSession, now time.Time) {
	type resend struct {
		wire   []byte
		remote netip.AddrPort
	}
	var toSend []resend
	expired := false

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if m.idleTimeout > 0 && now.Sub(sess.lastActivity) >= m.idleTimeout {
		expired = true
	} else {
		for msgID, entry := range sess.reassembly {
			if now.Sub(entry.createdAt) >= vquicReassemblyTTL {
				sess.reassemblyBytes -= entry.totalLen
				delete(sess.reassembly, msgID)
			}
		}
		var retransmitKeys []uint64
		for pn, pkt := range sess.inFlight {
			if !now.Before(pkt.nextSend) {
				retransmitKeys = append(retransmitKeys, pn)
			}
		}
		for _, oldPN := range retransmitKeys {
			pkt := sess.inFlight[oldPN]
			delete(sess.inFlight, oldPN)
			if pkt.retries >= vquicDataMaxRetries {
				expired = true
				break
			}
			wire, remote, err := m.sealShortHeaderLocked(sess, pkt.payload, false, now)
			if err != nil {
				expired = true
				break
			}
			nextRTO := min(pkt.rto*2, vquicDataMaxRTO)
			newPN := sess.nextSendPN - 1
			sess.inFlight[newPN] = &vquicInFlightPacket{
				payload:  pkt.payload,
				sentAt:   now,
				nextSend: now.Add(nextRTO),
				rto:      nextRTO,
				retries:  pkt.retries + 1,
			}
			toSend = append(toSend, resend{wire: wire, remote: remote})
		}
		if !expired && m.keepalive > 0 && !now.Before(sess.nextKeepalive) {
			sess.nextKeepalive = now.Add(jitteredKeepalive(m.keepalive))
			if wire, remote, err := m.sealShortHeaderLocked(sess, []byte{dataplanevquic.FramePing}, false, now); err == nil {
				toSend = append(toSend, resend{wire: wire, remote: remote})
			}
		}
	}
	sess.mu.Unlock()

	if expired {
		m.removeSession(sess)
		return
	}
	for _, pkt := range toSend {
		_ = m.writeUDP(pkt.remote, pkt.wire)
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) removeSession(sess *vquicSession) {
	m.mu.Lock()
	if m.sessionsByPeer[sess.peer] == sess {
		delete(m.sessionsByPeer, sess.peer)
		delete(m.sessionsByCID, sess.localCID)
		if m.metrics != nil {
			m.metrics.IncTransportDisconnections()
		}
	}
	m.mu.Unlock()
	sess.close()
}

func (m *VQUICManager) forwardFallback(remote netip.AddrPort, sni string, pkt []byte) {
	if m.fallback == nil {
		return
	}
	target := m.resolveFallbackTarget(sni)
	if target == "" {
		return
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	if ctx == nil {
		return
	}
	_ = m.fallback.Forward(ctx, remote, target, pkt, func(to netip.AddrPort, resp []byte) {
		_ = m.writeUDP(to, resp)
	})
}

func (m *VQUICManager) resolveFallbackTarget(sni string) string {
	return m.sniPolicy.ResolveFallbackAddr(sni, veil.TransportVQUIC)
}

func (m *VQUICManager) writeUDP(remote netip.AddrPort, data []byte) error {
	m.mu.RLock()
	conn := m.conn
	m.mu.RUnlock()
	if conn == nil {
		return ErrVQUICSession
	}
	_, err := conn.WriteToUDPAddrPort(data, remote)
	return err
}

func (m *VQUICManager) admitInboundPeer(peer foundation.NetworkDatabaseRouterInfo, nowMillis uint64, remote net.Addr) bool {
	if m.peers == nil || !routerInfoMatchesNetwork(peer, m.networkID) {
		return false
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	request := PeerAdmission{Peer: peer.Hash(), RouterInfo: peer, Transport: PeerTransportVQUIC, Inbound: true, RemoteAddr: remote}
	if admitErr := runPeerAdmission(ctx, m.admitPeer, m.reporter, ingress.BoundaryVQUICPacket, request); admitErr != nil {
		if m.logger != nil {
			m.logger.Warn("transport session denied", "transport", "VQUIC", "peer", routerHashDiagnostic(peer.Hash()), "direction", "inbound", "error", admitErr)
		}
		return false
	}
	return m.peers.AdmitRouterInfo(peer, nowMillis) == nil
}

func (m *VQUICManager) localRouterInfoBytes(local TransportLocalInfo) ([]byte, error) {
	if local == nil {
		return nil, ErrVQUICManagerConfig
	}
	info := local.Snapshot()
	if len(info.Bytes()) == 0 || !routerInfoMatchesNetwork(info, m.networkID) {
		return nil, ErrVQUICManagerConfig
	}
	valid, err := info.Verify()
	if err != nil || !valid {
		return nil, ErrVQUICManagerConfig
	}
	return append([]byte(nil), info.Bytes()...), nil
}

// +checklocksexclude:m.mu
func (m *VQUICManager) session(peer foundation.Hash) *vquicSession {
	m.mu.RLock()
	sess := m.sessionsByPeer[peer]
	m.mu.RUnlock()
	return sess
}

// +checklocksexclude:m.mu
func (m *VQUICManager) currentBindings() TransportBindings {
	m.mu.RLock()
	bindings := m.bindings
	m.mu.RUnlock()
	return bindings
}

// +checklocksexclude:m.mu
func (m *VQUICManager) contextErr() error {
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	if ctx == nil {
		return ErrVQUICSession
	}
	return ctx.Err()
}

func (m *VQUICManager) now() time.Time {
	bindings := m.currentBindings()
	if bindings.Clock != nil {
		return bindings.Clock.Now()
	}
	return time.Now()
}

// +checklocksexclude:m.mu
func (m *VQUICManager) recordError(err error) {
	m.mu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.mu.Unlock()
}

func selectVQUICAddress(info foundation.NetworkDatabaseRouterInfo) (veilAddress, error) {
	return selectVeilAddressForNetwork(info, []byte("VQUIC"), ntcp2AddressAny, dialAnyAddress, ErrVQUICPeer)
}

func selectVQUICAddressForNetwork(info foundation.NetworkDatabaseRouterInfo, mode ntcp2AddressMode, policy dialAddressPolicy) (veilAddress, error) {
	return selectVeilAddressForNetwork(info, []byte("VQUIC"), mode, policy, ErrVQUICPeer)
}

func hasVQUICStatic(info foundation.NetworkDatabaseRouterInfo, static []byte) bool {
	return hasVeilStatic(info, []byte("VQUIC"), static)
}

func hasVQUICLocalAddress(info foundation.NetworkDatabaseRouterInfo, static []byte) bool {
	return hasVeilLocalAddress(info, []byte("VQUIC"), static)
}

// VQUICPeerCapable reports whether info advertises a valid, non-expired VQUIC v1
// address on a non-public network (netId != 2).
func VQUICPeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	if routerInfoMatchesNetwork(info, vquicPublicNetworkID) {
		return false
	}
	if _, err := selectVQUICAddress(info); err != nil {
		return false
	}
	return hasCurrentTransportAddress(info, nowMillis, []byte("VQUIC"), []byte("VQUIC"))
}
