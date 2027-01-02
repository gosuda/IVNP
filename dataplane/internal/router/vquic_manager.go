package router

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/observability"
)

const (
	defaultVQUICHandshakeTimeout = 30 * time.Second
	defaultVQUICMaxSessions      = 256
	defaultVQUICMaxPending       = 64
	defaultVQUICMaxClockSkew     = 2 * time.Minute
	defaultVQUICIdleTimeout      = 10 * time.Minute

	vquicTargetPayload               = 1320 // 1-RTT plaintext target (1320 + 11 hdr + 16 tag = 1347 B UDP)
	vquicMaxFragPayload              = 1280 // Max chunk data per FrameI2NPFrag
	vquicShapedTargetPayload         = 1221 // Shaped 1-RTT plaintext ceiling (1221 + 29 B worst-case C->S hdr+tag = 1250 B UDP)
	vquicShapedZeroPeerTargetPayload = 1229 // Shaped 1-RTT plaintext ceiling when peer DCID is 0 B (1229 + 21 B worst-case S->C hdr+tag = 1250 B UDP)
	vquicShapedMaxFragPayload        = 1190 // Shaped max chunk data per FrameI2NPFrag (11 + 1190 = 1201 B <= 1221 B)
	// vquicMaxUnreliableDatagram accommodates a full 1280 B IPv6 VPN packet plus
	// zero-hop Protocol 241 ECIES/I2NP framing (1411 B) inside a single 1-RTT
	// FrameDatagramLen packet (<= 1452 B UDP payload with up to 4 B PN, within
	// the 1452 B IPv6 UDP MTU).
	vquicMaxUnreliableDatagram             = 1420
	vquicMaxUnreliableBytes                = 256 << 10
	vquicMaxUnreliableFrames               = 256
	vquicHighThroughputMaxUnreliableBytes  = 512 << 10
	vquicHighThroughputMaxUnreliableFrames = 1024
	vquicPadPlainCeiling                   = 1200
	vquicPadWireCeiling                    = 1229
	vquicShapedBulkWireTarget              = dataplanevquic.ChromeInitialBytes
	vquicShapedMaxBurstPackets             = 16
	vquicPacingMinBurstAllowance           = 500 * time.Microsecond
	vquicPacingMaxBurstAllowance           = time.Millisecond
	vquicShapedPacingMinRTT                = 2 * time.Millisecond
	vquicUnshapedPacingMinRTT              = 15 * time.Millisecond
	vquicMaxParkedPacedSessions            = 64
	vquicMinPaceTimerWait                  = 50 * time.Microsecond
	vquicPadSteadyMax                      = 160
	vquicHandshakeRetransmit               = 400 * time.Millisecond
	vquicMaxServerFlightRetransmits        = 6
	vquicMaxOutboundRecvEvents             = 24
	vquicMaxServerReplyRecvEvents          = 256
	vquicDataInitialRTO                    = 333 * time.Millisecond // RFC 9002 §6.2.2 initial RTT
	vquicDataMinPTO                        = 8 * time.Millisecond
	vquicMaxAckDelay                       = 4 * time.Millisecond // vquicDelayedACKTimeout (1ms) + scheduler slack
	vquicDataMaxRTO                        = 2 * time.Second
	vquicDataMaxRetries                    = 8
	vquicFastRetransmitGap                 = 4
	vquicInitialCWND                       = 256 << 10 // 256 KiB
	vquicMinCWND                           = 64 << 10  // 64 KiB
	vquicMaxCWND                           = 8 << 20   // 8 MiB
	vquicHighThroughputMaxCWND             = 32 << 20  // 32 MiB
	vquicMaxPendingBytes                   = 4 << 20   // 4 MiB hard cap per-session bulk send queue
	vquicMaxPendingFrames                  = 1024
	vquicMaxPriorityBytes                  = 512 << 10 // 512 KiB dedicated control/probe queue headroom
	vquicMaxPriorityFrames                 = 256
	vquicDelayedACKThreshold               = 8
	vquicDelayedACKTimeout                 = 1 * time.Millisecond
	vquicMaintenanceTick                   = 2 * time.Millisecond
	vquicHeavySweepInterval                = 50 // 50 * 2ms = 100ms
	vquicPathValidationTTL                 = 10 * time.Second
	vquicPathChallengePace                 = 100 * time.Millisecond
	vquicPathChallengeMaxRetries           = 3
	vquicPathChallengeWireOverhead         = 64
	vquicMaxACKRanges                      = 32
	vquicMaxReassemblyMessages             = 512
	vquicMaxReassemblyBytes                = 4 << 20 // 4 MiB matching vquicMaxPendingBytes
	vquicReassemblyTTL                     = 10 * time.Second
	vquicPendingInboundTTL                 = 10 * time.Second
	vquicKeyPhaseMinBytes                  = 128 << 20
	vquicKeyPhaseMaxBytes                  = 512 << 20
	vquicFallbackMaxFlows                  = 128
	vquicFallbackIdleTTL                   = 15 * time.Second
	vquicPublicNetworkID                   = 2
	vquicBatchSize                         = 32
	vquicAuthQueuePerWorker                = 2048
	vquicDispatchQueuePerWorker            = 2048
	vquicEgressQueueSize                   = 1024
	vquicMaxWireDatagram                   = 4096
	vquicInFlightInitialCap                = 64
	vquicInFlightMaxCap                    = 8192
	vquicHighThroughputInFlightCap         = 32768
)

var (
	ErrVQUICManagerConfig = errors.New("router: invalid VQUIC manager configuration")
	ErrVQUICPeer          = errors.New("router: invalid VQUIC peer RouterInfo")
	ErrVQUICSession       = errors.New("router: VQUIC session unavailable")
)

// VQUICManagerConfig configures the VQUIC UDP transport manager.
// NetworkID == 2 (public I2P) is rejected by default unless AllowPublicNetwork is true.
type VQUICManagerConfig struct {
	Peers                      TransportPeerSource
	StaticPrivate              []byte
	AllowedSNIs                []string
	FallbackAddr               string
	FallbackDial               func(context.Context, string) (net.Conn, error)
	SNIPicker                  *veil.SNIPicker
	PanicReporter              ingress.Reporter
	Metrics                    *observability.Registry
	Logger                     *slog.Logger
	AdmitPeer                  PeerAdmissionFunc
	OnSessionEstablished       func(peer foundation.Hash, inbound bool)
	SignControl                func([]byte) ([]byte, error)
	PublishPeerTestResult      func(context.Context, PeerTestResult)
	OnPeerTestResult           func(PeerTestResult)
	OnPeerTestUnavailable      func(context.Context)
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
	PadSmallPackets            bool
	HighThroughput             bool
	AllowPublicNetwork         bool
	AllowMITMBypass            bool
	DisableAutoPin             bool
	OutboundOnly               bool
	DisablePeerTestHelper      bool
	EnableStartupPeerTest      bool
	RequirePublicPeerAddresses bool
}

type vquicZeroCIDKey struct {
	remote    netip.AddrPort
	socketGen uint64
}

type vquicRuntimeState struct {
	bindings       TransportBindings
	ctx            context.Context
	conn           UDPSocket
	authQueues     []chan vquicInboundJob
	dispatchQueues []chan vquicDispatchItem
	egressRings    []*vquicEgressRing
}

type vquicSessionMaps struct {
	byPeer   map[foundation.Hash]*vquicSession
	byCID    map[[dataplanevquic.ConnIDLen]byte]*vquicSession
	byRemote map[vquicZeroCIDKey]*vquicSession
}

// VQUICManager is the dedicated-network QUIC v1 UDP transport manager.
// It performs REALITY-inspired active-probing-resistant handshakes, supports
// seamless UDP connection migration and non-ratcheting Key Phase updates, and
// runs a 4-stage batched zero-alloc datagram pipeline.
type VQUICManager struct {
	peers     TransportPeerSource
	sniPolicy veil.SNIServerPolicy
	sniPicker *veil.SNIPicker
	// +checklocks:mu
	conn UDPSocket
	// +checklocks:mu
	batchConn ssu2BatchCapabilities
	// +checklocks:mu
	directSocket directDeliverUDPSocket
	// +checklocks:mu
	bindings TransportBindings
	// +checklocks:mu
	ctx context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// +checklocks:mu
	err          error
	done         chan struct{}
	pending      chan struct{}
	punchPending chan struct{}
	// runtimeState publishes immutable post-Start bindings, context, socket,
	// and pipeline channels for lock-free hot-path access.
	runtimeState atomic.Pointer[vquicRuntimeState]
	// sessionMaps publishes immutable COW session-lookup maps for lock-free RX/TX.
	sessionMaps atomic.Pointer[vquicSessionMaps]
	// +checklocks:mu
	sessionsByPeer map[foundation.Hash]*vquicSession
	// +checklocks:mu
	drainingByPeer map[foundation.Hash]*vquicSession
	// +checklocks:mu
	sessionsByCID map[[dataplanevquic.ConnIDLen]byte]*vquicSession
	// +checklocks:mu
	sessionsByRemote map[vquicZeroCIDKey]*vquicSession
	// +checklocks:mu
	dialing map[foundation.Hash]*vquicDialAttempt
	// +checklocks:mu
	outboundBySCID map[[dataplanevquic.ConnIDLen]byte]*vquicOutboundHandshake
	// +checklocks:mu
	outboundByRemote map[vquicZeroCIDKey]*vquicOutboundHandshake
	// +checklocks:mu
	zeroCIDReserved map[vquicZeroCIDKey]struct{}
	// +checklocks:mu
	retiringGen map[vquicZeroCIDKey]int
	// +checklocks:mu
	dialingGen map[vquicZeroCIDKey]int
	// +checklocks:mu
	drainRNG veil.SmallPadRNG
	// +checklocks:mu
	inboundBySCID map[[dataplanevquic.ConnIDLen]byte]*vquicInboundPending
	// +checklocks:mu
	pendingPinholes       map[netip.AddrPort]*vquicPendingPinhole
	nextProbeWorkNano     atomic.Int64
	initialAssembler      *dataplanevquic.InitialAssembler
	replay                *veil.ReplayRing
	ticketIssuer          *veil.RICacheTicketIssuer
	serverRICache         *veil.ServerRICache
	clientTicketCache     *veil.ClientRICache
	localRIHashes         veilLocalRIHashTracker
	originProfile         atomic.Pointer[OriginProfile]
	fallback              *dataplanevquic.UDPFallbackProxy
	reporter              ingress.Reporter
	metrics               *observability.Registry
	logger                *slog.Logger
	admitPeer             atomic.Pointer[PeerAdmissionFunc]
	admissionGen          atomic.Uint64
	resetGen              atomic.Uint64
	rotationOverride      atomic.Pointer[veilRotationThresholds]
	onSessionEstablished  atomic.Pointer[func(foundation.Hash, bool)]
	signControl           func([]byte) ([]byte, error)
	publishPeerTestResult func(context.Context, PeerTestResult)
	onPeerTestResult      func(PeerTestResult)
	onPeerTestUnavailable func(context.Context)
	peerTestPending       atomic.Bool
	// +checklocks:mu
	peerTest vquicPeerTestState

	timeout               time.Duration
	idleTimeout           time.Duration
	keepalive             time.Duration
	maxClockSkew          time.Duration
	maxSessions           int
	maxPending            int
	wg                    sync.WaitGroup
	mu                    sync.RWMutex
	close                 sync.Once
	releaseOnce           sync.Once
	epochOnce             sync.Once
	epoch                 time.Time
	activeSessions        atomic.Int32
	drainingCount         atomic.Int32
	inboundPendingCount   atomic.Int32
	outboundPendingCount  atomic.Int32
	pendingProbeCount     atomic.Int32
	staticPrivate         [32]byte
	staticPublic          [32]byte
	shortID               [veil.ShortIDSize]byte
	authDomain            [32]byte
	closing               atomic.Bool
	ipv6Available         atomic.Bool
	networkID             uint8
	hasAuthDomain         bool
	preferChaCha20        bool
	padSmallPackets       bool
	highThroughput        bool
	allowPublicNetwork    bool
	outboundOnly          bool
	disablePeerTestHelper bool
	enableStartupPeerTest bool
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	natObserver vquicNATObserver
	// +checklocks:mu
	natResetGen   uint64
	addressPolicy dialAddressPolicy
}

var _ TransportManager = (*VQUICManager)(nil)

var _ SessionProvider = (*VQUICManager)(nil)

var _ SessionLivenessRegistry = (*VQUICManager)(nil)

var _ PeerSessionInspector = (*VQUICManager)(nil)

var _ SessionRoamingResetter = (*VQUICManager)(nil)

var _ NTCP2PeerInspector = (*VQUICManager)(nil)

var (
	_ PeerAdmissionUpdater = (*VQUICManager)(nil)
	_ PeerDisconnector     = (*VQUICManager)(nil)
)

// NewVQUICManager constructs a VQUIC transport manager without opening sockets.
// It rejects NetworkID == 2 unless config.AllowPublicNetwork is true.
func NewVQUICManager(config VQUICManagerConfig) (*VQUICManager, error) {
	if (config.NetworkID == vquicPublicNetworkID && !config.AllowPublicNetwork) || len(config.StaticPrivate) != 32 {
		return nil, ErrVQUICManagerConfig
	}
	pubSeed, err := veilPublicSeed(config.StaticPrivate)
	if err != nil {
		return nil, ErrVQUICManagerConfig
	}
	staticPubBytes, err := ecdhPublic(config.StaticPrivate)
	if err != nil {
		return nil, ErrVQUICManagerConfig
	}
	if config.HandshakeTimeout < 0 || config.MaxClockSkew < 0 || config.IdleTimeout < 0 || config.Keepalive < 0 {
		return nil, ErrVQUICManagerConfig
	}
	if config.MaxSessions < 0 || config.MaxPending < 0 {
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
	timeout := cmp.Or(config.HandshakeTimeout, defaultVQUICHandshakeTimeout)
	maxSessions := cmp.Or(config.MaxSessions, defaultVQUICMaxSessions)
	maxPending := cmp.Or(config.MaxPending, defaultVQUICMaxPending)
	maxClockSkew := cmp.Or(config.MaxClockSkew, defaultVQUICMaxClockSkew)
	idleTimeout := cmp.Or(config.IdleTimeout, defaultVQUICIdleTimeout)
	fbPolicy := config.FallbackPolicy
	if fbPolicy == (veil.FallbackPolicy{}) {
		if veil.IsLoopbackFallbackAddr(policy.FallbackAddr) {
			fbPolicy = veil.DefaultLocalFallbackPolicy()
		} else {
			fbPolicy = veil.DefaultUDPFallbackPolicy()
		}
	}
	fbLimiter := veil.NewFallbackLimiter(fbPolicy, nil)
	m := &VQUICManager{
		peers:                 config.Peers,
		shortID:               config.ShortID,
		networkID:             config.NetworkID,
		allowPublicNetwork:    config.AllowPublicNetwork,
		sniPolicy:             policy,
		sniPicker:             picker,
		timeout:               timeout,
		idleTimeout:           idleTimeout,
		keepalive:             config.Keepalive,
		maxClockSkew:          maxClockSkew,
		maxSessions:           maxSessions,
		maxPending:            maxPending,
		outboundOnly:          config.OutboundOnly,
		disablePeerTestHelper: config.DisablePeerTestHelper || config.OutboundOnly,
		enableStartupPeerTest: config.EnableStartupPeerTest,
		done:                  make(chan struct{}),
		pending:               make(chan struct{}, maxPending),
		punchPending:          make(chan struct{}, vquicMaxPunchPending),
		sessionsByPeer:        make(map[foundation.Hash]*vquicSession),
		drainingByPeer:        make(map[foundation.Hash]*vquicSession),
		sessionsByCID:         make(map[[dataplanevquic.ConnIDLen]byte]*vquicSession),
		sessionsByRemote:      make(map[vquicZeroCIDKey]*vquicSession),
		dialing:               make(map[foundation.Hash]*vquicDialAttempt),
		outboundBySCID:        make(map[[dataplanevquic.ConnIDLen]byte]*vquicOutboundHandshake),
		outboundByRemote:      make(map[vquicZeroCIDKey]*vquicOutboundHandshake),
		zeroCIDReserved:       make(map[vquicZeroCIDKey]struct{}),
		retiringGen:           make(map[vquicZeroCIDKey]int),
		dialingGen:            make(map[vquicZeroCIDKey]int),
		drainRNG:              veil.NewSmallPadRNG(),
		inboundBySCID:         make(map[[dataplanevquic.ConnIDLen]byte]*vquicInboundPending),
		pendingPinholes:       make(map[netip.AddrPort]*vquicPendingPinhole),
		peerTest:              newVQUICPeerTestState(),
		initialAssembler:      dataplanevquic.NewInitialAssembler(),
		replay:                veil.NewReplayRing(),
		ticketIssuer:          veil.NewRICacheTicketIssuer(),
		serverRICache:         veil.NewServerRICache(veil.RICacheServerMaxEntries),
		clientTicketCache:     veil.NewClientRICache(veil.RICacheClientMaxEntries),
		fallback:              dataplanevquic.NewUDPFallbackProxyWithLimiter(vquicFallbackMaxFlows, vquicFallbackIdleTTL, config.FallbackDial, fbLimiter),
		reporter:              config.PanicReporter,
		metrics:               config.Metrics,
		logger:                config.Logger,
		authDomain:            config.AuthDomain,
		hasAuthDomain:         config.HasAuthDomain,
		preferChaCha20:        config.PreferChaCha20,
		padSmallPackets:       config.PadSmallPackets,
		highThroughput:        config.HighThroughput,
		signControl:           config.SignControl,
		publishPeerTestResult: config.PublishPeerTestResult,
		onPeerTestResult:      config.OnPeerTestResult,
		onPeerTestUnavailable: config.OnPeerTestUnavailable,
		addressPolicy:         dialAddressPolicyFor(config.RequirePublicPeerAddresses),
	}
	copy(m.staticPrivate[:], config.StaticPrivate)
	copy(m.staticPublic[:], staticPubBytes)
	if config.AdmitPeer != nil {
		fn := config.AdmitPeer
		m.admitPeer.Store(&fn)
	}
	if config.OnSessionEstablished != nil {
		fn := config.OnSessionEstablished
		m.onSessionEstablished.Store(&fn)
	}
	m.sessionMaps.Store(&vquicSessionMaps{})
	return m, nil
}

// +checklocks:m.mu
func (m *VQUICManager) publishSessionMapsLocked() {
	if m.closed {
		m.sessionMaps.Store(&vquicSessionMaps{})
		return
	}
	m.sessionMaps.Store(&vquicSessionMaps{
		byPeer:   maps.Clone(m.sessionsByPeer),
		byCID:    maps.Clone(m.sessionsByCID),
		byRemote: maps.Clone(m.sessionsByRemote),
	})
}

// +checklocks:m.mu
func (m *VQUICManager) syncOutboundPendingCountLocked() {
	m.outboundPendingCount.Store(int32(len(m.outboundBySCID) + len(m.outboundByRemote)))
}

// +checklocks:m.mu
func (m *VQUICManager) syncPendingProbeCountLocked() {
	m.pendingProbeCount.Store(int32(len(m.peerTest.pendingProbes)))
}

func (m *VQUICManager) egressRingForSession(rt *vquicRuntimeState, sess *vquicSession) *vquicEgressRing {
	if rt == nil || len(rt.egressRings) == 0 {
		return nil
	}
	if sess == nil {
		return rt.egressRings[0]
	}
	return rt.egressRings[int(sess.peer[0])%len(rt.egressRings)]
}

// SetOriginProfile installs the lock-free origin server fingerprint cache
// consulted by inbound VQUIC handshakes.
func (m *VQUICManager) SetOriginProfile(profile *OriginProfile) {
	if m == nil {
		return
	}
	m.originProfile.Store(profile)
}

// EffectiveSNIPolicy returns the resolved server SNI bitset policy (including
// any deterministic per-node auto-pinning) for RouterInfo publication.
func (m *VQUICManager) EffectiveSNIPolicy() veil.SNIServerPolicy {
	if m == nil {
		return veil.SNIServerPolicy{}
	}
	policy := m.sniPolicy
	policy.CustomSNIs = slices.Clone(policy.CustomSNIs)
	return policy
}

// Start binds the UDP socket and starts the 4-stage VQUIC datagram pipeline.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Start(parent context.Context, bindings TransportBindings) error {
	if bindings.VQUIC == nil || bindings.LocalInfo == nil || bindings.HandleI2NP == nil || bindings.Clock == nil {
		return ErrVQUICManagerConfig
	}
	if _, _, _, _, err := snapshotLocalVeilInfo(bindings.LocalInfo, m.signControl, m.networkID, ErrVQUICManagerConfig); err != nil {
		return err
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return ErrVQUICSession
	}
	var staticPrivate [32]byte
	copy(staticPrivate[:], m.staticPrivate[:])
	m.mu.RUnlock()
	defer clear(staticPrivate[:])
	staticPublic, err := ecdhPublic(staticPrivate[:])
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

	var batchConn ssu2BatchCapabilities
	if existing, ok := bindings.VQUIC.(ssu2BatchCapabilities); ok {
		batchConn = existing
	} else {
		var batchErr error
		batchConn, batchErr = dataplanessu2.NewUDPBatchConnWithOptions(bindings.VQUIC, dataplanessu2.BatchOptions{EnableGRO: true})
		if batchErr != nil {
			return batchErr
		}
	}

	workers := parallelism.Workers(vquicAuthQueuePerWorker)
	authQueues := make([]chan vquicInboundJob, workers)
	dispatchQueues := make([]chan vquicDispatchItem, workers)
	for i := range workers {
		authQueues[i] = make(chan vquicInboundJob, vquicAuthQueuePerWorker)
		dispatchQueues[i] = make(chan vquicDispatchItem, vquicDispatchQueuePerWorker)
	}
	egressWorkers := vquicEgressWorkerCount()
	egressRings := make([]*vquicEgressRing, egressWorkers)
	ringCap := max(vquicEgressQueueSize, 512)
	txCap := max(m.maxSessions*2, 512)
	for i := range egressWorkers {
		egressRings[i] = newVQUICEgressRing(ringCap, txCap)
	}

	directSock, useDirect := bindings.VQUIC.(directDeliverUDPSocket)

	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return ErrStarted
	}
	if m.closed {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	m.started = true
	m.conn = bindings.VQUIC
	m.batchConn = batchConn
	if useDirect {
		m.directSocket = directSock
	}
	m.bindings = bindings
	m.ctx, m.cancel = context.WithCancel(parent)
	ctx := m.ctx
	startNano := m.monoNano(bindings.Clock.Now())
	m.resetNATStateLocked()
	if m.enableStartupPeerTest && !m.outboundOnly && HasPublishedVQUICAddress(bindings.LocalInfo.Snapshot()) {
		m.peerTestPending.Store(true)
		m.peerTest.armedAtNano = startNano
		m.peerTest.unavailableFired = false
		m.recomputeNextProbeWorkLocked()
	}
	m.ipv6Available.Store(udpSocketSupportsIPv6(bindings.VQUIC))
	m.runtimeState.Store(&vquicRuntimeState{
		bindings:       bindings,
		ctx:            ctx,
		conn:           bindings.VQUIC,
		authQueues:     authQueues,
		dispatchQueues: dispatchQueues,
		egressRings:    egressRings,
	})
	m.mu.Unlock()

	if useDirect {
		directSock.setDirectDeliver(m.enqueueInboundLease)
	}
	if fallbackReg, ok := bindings.VQUIC.(vquicFallbackFlowRegistrar); ok && !m.outboundOnly {
		fallbackReg.setFallbackFlowChecker(m.HasActiveFallbackFlow)
	}

	m.wg.Go(func() {
		<-ctx.Done()
		_ = m.Close()
	})
	extraLoops := 1 + egressWorkers // egressLoops + maintenanceLoop
	if !useDirect {
		extraLoops++ // readLoop
	}
	m.wg.Add(extraLoops + 2*workers)
	if !useDirect {
		go m.readLoop(batchConn)
	}
	for i := range workers {
		go m.authLoop(ctx, authQueues[i], dispatchQueues[i])
		go m.dispatchLoop(ctx, dispatchQueues[i])
	}
	for _, ring := range egressRings {
		go m.egressLoop(ctx, batchConn, ring)
	}
	go m.maintenanceLoop(ctx)
	go func() {
		m.wg.Wait()
		m.drainPipelineQueues()
		close(m.done)
	}()
	return nil
}

func drainVQUICAuthQueue(q chan vquicInboundJob) {
	for {
		select {
		case job := <-q:
			if job.lease != nil {
				job.lease.Release()
			}
		default:
			return
		}
	}
}

func (m *VQUICManager) drainPipelineQueues() {
	rt := m.runtimeState.Load()
	if rt == nil {
		return
	}
	for _, q := range rt.authQueues {
		drainVQUICAuthQueue(q)
	}
	for _, q := range rt.dispatchQueues {
		for {
			select {
			case item := <-q:
				item.lease.ReleaseSensitive()
			default:
				goto nextDisp
			}
		}
	nextDisp:
	}
	for _, ring := range rt.egressRings {
		if ring != nil {
			ring.closeAndDrain()
		}
	}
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
		m.closing.Store(true)
		m.resetGen.Add(1)
		m.mu.Lock()
		m.closed = true
		conn := m.conn
		batchConn := m.batchConn
		directSock := m.directSocket
		cancel := m.cancel
		sessions := make([]*vquicSession, 0, len(m.sessionsByPeer)+len(m.drainingByPeer))
		for _, sess := range m.sessionsByPeer {
			sessions = append(sessions, sess)
		}
		for _, sess := range m.drainingByPeer {
			sessions = append(sessions, sess)
		}
		clear(m.sessionsByPeer)
		clear(m.drainingByPeer)
		clear(m.sessionsByCID)
		clear(m.sessionsByRemote)
		clear(m.zeroCIDReserved)
		var dialCancels []context.CancelCauseFunc
		if len(m.dialing) > 0 {
			dialCancels = make([]context.CancelCauseFunc, 0, len(m.dialing))
			for peer, pending := range m.dialing {
				if pending.cancel != nil {
					dialCancels = append(dialCancels, pending.cancel)
				}
				delete(m.dialing, peer)
			}
		}
		m.publishSessionMapsLocked()
		m.activeSessions.Store(0)
		m.drainingCount.Store(0)
		if m.metrics != nil {
			m.metrics.SetTransportVQUICSessions(0)
		}
		for _, pending := range m.inboundBySCID {
			if pending == nil || pending.state == nil {
				continue
			}
			pending.state.Wipe()
			wipePendingHandshakeKeys(pending.state)
		}
		clear(m.inboundBySCID)
		m.inboundPendingCount.Store(0)
		m.clearPendingPinholesLocked()
		pendingProbes := m.drainPendingProbesLocked()
		m.peerTestPending.Store(false)
		m.peerTest.armedAtNano = 0
		m.peerTest.unavailableFired = false
		clear(m.peerTest.failedBobs)
		clear(m.peerTest.rejectedBobs)
		m.recomputeNextProbeWorkLocked()
		m.resetNATStateLocked()
		if m.serverRICache != nil {
			m.serverRICache.Clear()
		}
		if m.clientTicketCache != nil {
			m.clientTicketCache.Clear()
		}
		m.mu.Unlock()

		for _, cancelDial := range dialCancels {
			cancelDial(context.Canceled)
		}
		m.wipeAndUnregisterProbes(pendingProbes)

		if directSock != nil {
			directSock.setDirectDeliver(nil)
		}
		if fallbackReg, ok := conn.(vquicFallbackFlowRegistrar); ok {
			fallbackReg.setFallbackFlowChecker(nil)
		}
		if cancel != nil {
			cancel()
		}
		if rt := m.runtimeState.Load(); rt != nil {
			for _, ring := range rt.egressRings {
				if ring != nil {
					ring.closeAndDrain()
				}
			}
		}
		if m.fallback != nil {
			m.fallback.Close()
		}
		for _, sess := range sessions {
			m.releaseSessionRoute(sess, false)
		}
		if batchConn != nil {
			closeErr = batchConn.Close()
		} else if conn != nil {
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
	m.mu.Lock()
	started := m.started
	done := m.done
	if !started {
		m.closed = true
		m.closing.Store(true)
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
	return int(m.activeSessions.Load())
}

func (m *VQUICManager) HasAnySession() bool {
	return m != nil && m.activeSessions.Load() > 0
}

func (m *VQUICManager) HasSession(peer foundation.Hash) bool {
	return m != nil && m.contextErr() == nil && m.session(peer) != nil
}

func (m *VQUICManager) SessionViable(peer foundation.Hash) bool {
	return m.HasSession(peer)
}

// InspectPeerSession returns a read-only snapshot of the active VQUIC session
// for peer without exposing mutable session state.
func (m *VQUICManager) InspectPeerSession(peer foundation.Hash) (PeerSessionSnapshot, bool) {
	if m == nil || m.contextErr() != nil {
		return PeerSessionSnapshot{}, false
	}
	sess := m.session(peer)
	if sess == nil {
		return PeerSessionSnapshot{}, false
	}
	sess.mu.Lock()
	if sess.closed || sess.draining {
		sess.mu.Unlock()
		return PeerSessionSnapshot{}, false
	}
	datagramCapable := sess.datagramCapable
	var srtt time.Duration
	if sess.hasRTT {
		srtt = sess.srtt
	}
	lastNano := max(sess.lastActivityNano, sess.lastAppActivityNano)
	sess.mu.Unlock()
	var lastActivity time.Time
	if lastNano != 0 {
		now := m.now()
		nowNano := m.monoNano(now)
		elapsed := max(nowNano-lastNano, 0)
		lastActivity = now.Add(-time.Duration(elapsed))
	}
	return PeerSessionSnapshot{
		Transport:       TransportVQUIC,
		DatagramCapable: datagramCapable,
		PadSmallPackets: m.padSmallPackets,
		SRTT:            srtt,
		LastActivity:    lastActivity,
	}, true
}

func (m *VQUICManager) PreparedViableSession(peer foundation.Hash) (SessionSender, bool, bool) {
	if m == nil || m.contextErr() != nil {
		return nil, false, false
	}
	sess := m.session(peer)
	if sess == nil {
		return nil, false, false
	}
	return vquicSessionSender{manager: m, peer: peer, session: sess}, true, true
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

// SetPeerAdmission atomically replaces the peer admission callback and advances
// admissionGen under m.mu so concurrent handshakes cannot install stale peers.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) SetPeerAdmission(fn PeerAdmissionFunc) {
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
	if m.serverRICache != nil {
		m.serverRICache.Clear()
	}
	if m.clientTicketCache != nil {
		m.clientTicketCache.Clear()
	}
	m.mu.Unlock()
}

func (m *VQUICManager) currentPeerAdmission() PeerAdmissionFunc {
	if m == nil {
		return nil
	}
	if p := m.admitPeer.Load(); p != nil {
		return *p
	}
	return nil
}

// DisconnectPeer tears down any established session, cancels active outbound
// dials, and evicts pending inbound replies and pinholes for peer.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) DisconnectPeer(peer foundation.Hash) int {
	if m == nil {
		return 0
	}
	dropped := 0
	if m.DropSession(peer) {
		dropped++
	}
	var evictedDial bool
	var dialDone <-chan struct{}
	var cancelDial context.CancelCauseFunc
	var evictedSCIDs [][dataplanevquic.ConnIDLen]byte
	var draining *vquicSession
	var retireDrainingGen bool
	m.mu.Lock()
	if pending := m.dialing[peer]; pending != nil {
		delete(m.dialing, peer)
		evictedDial = true
		dialDone = pending.done
		cancelDial = pending.cancel
	}
	if d := m.drainingByPeer[peer]; d != nil {
		draining = d
		delete(m.drainingByPeer, peer)
		if d.zeroLocalCID {
			if m.sessionsByRemote[d.zeroCIDKey()] == d {
				delete(m.sessionsByRemote, d.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[d.localCID] == d {
				delete(m.sessionsByCID, d.localCID)
			}
		}
		m.publishSessionMapsLocked()
		m.drainingCount.Store(int32(len(m.drainingByPeer)))
		retireDrainingGen = m.prepareRetireSessionGenLocked(d)
	}
	for scid, pend := range m.inboundBySCID {
		if pend != nil && pend.peer == peer {
			if pend.state != nil {
				pend.state.Wipe()
			}
			delete(m.inboundBySCID, scid)
			evictedSCIDs = append(evictedSCIDs, scid)
		}
	}
	if len(evictedSCIDs) > 0 {
		m.inboundPendingCount.Store(int32(len(m.inboundBySCID)))
	}
	pinholeEvicted := false
	for addr, ph := range m.pendingPinholes {
		if ph != nil && ph.peer == peer {
			clear(ph.pkt)
			delete(m.pendingPinholes, addr)
			pinholeEvicted = true
		}
	}
	if pinholeEvicted {
		m.recomputeNextProbeWorkLocked()
	}
	if m.serverRICache != nil {
		m.serverRICache.DeletePeer(peer)
	}
	if m.clientTicketCache != nil {
		m.clientTicketCache.Delete(peer)
	}
	m.mu.Unlock()
	if cancelDial != nil {
		cancelDial(ErrPeerDenied)
	}
	if evictedDial {
		if dialDone != nil {
			<-dialDone
		}
		if m.DropSession(peer) {
			dropped++
		}
		m.mu.Lock()
		if m.serverRICache != nil {
			m.serverRICache.DeletePeer(peer)
		}
		if m.clientTicketCache != nil {
			m.clientTicketCache.Delete(peer)
		}
		m.mu.Unlock()
	}
	if draining != nil {
		m.sendCloseFrame(draining)
		draining.close()
		m.releaseSessionRoute(draining, retireDrainingGen)
		dropped++
	}
	for _, scid := range evictedSCIDs {
		m.unregisterCID(scid)
	}
	return dropped
}

// DropSession terminates any established VQUIC session to peer.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) DropSession(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	sess := m.sessionsByPeer[peer]
	retireGen := false
	if sess != nil {
		delete(m.sessionsByPeer, peer)
		if sess.zeroLocalCID {
			if m.sessionsByRemote[sess.zeroCIDKey()] == sess {
				delete(m.sessionsByRemote, sess.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[sess.localCID] == sess {
				delete(m.sessionsByCID, sess.localCID)
			}
		}
		m.publishSessionMapsLocked()
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
		if m.metrics != nil {
			m.metrics.SetTransportVQUICSessions(uint64(len(m.sessionsByPeer)))
			m.metrics.IncTransportDisconnections()
		}
		retireGen = m.prepareRetireSessionGenLocked(sess)
	}
	m.mu.Unlock()
	if sess == nil {
		return false
	}
	m.sendCloseFrame(sess)
	sess.close()
	m.releaseSessionRoute(sess, retireGen)
	return true
}

// ResetSessions drops established VQUIC sessions, cancels in-flight dials, and
// clears outbound-only connected UDP peers and RI caches without closing the
// listening socket.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) ResetSessions() int {
	return m.resetSessions(true)
}

// ResetSessionsForNetworkChange tears down established VQUIC sessions, cancels
// in-flight dials, clears server RI cache entries, and resets NAT state after
// an OS network change. On dedicated non-public networks it preserves client
// RI-cache tickets whose local RouterInfo identity digest still matches; on
// public anonymity networks (netId=2) it clears client tickets as well.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) ResetSessionsForNetworkChange() int {
	if m == nil {
		return 0
	}
	return m.resetSessions(m.networkID == vquicPublicNetworkID)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) resetSessions(clearClientTickets bool) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	m.resetGen.Add(1)
	activeCount := len(m.sessionsByPeer)
	sessions := make([]*vquicSession, 0, activeCount+len(m.drainingByPeer))
	for peer, sess := range m.sessionsByPeer {
		sessions = append(sessions, sess)
		delete(m.sessionsByPeer, peer)
	}
	for peer, sess := range m.drainingByPeer {
		sessions = append(sessions, sess)
		delete(m.drainingByPeer, peer)
	}
	clear(m.sessionsByCID)
	clear(m.sessionsByRemote)
	m.publishSessionMapsLocked()
	if m.serverRICache != nil {
		m.serverRICache.Clear()
	}
	if clearClientTickets && m.clientTicketCache != nil {
		m.clientTicketCache.Clear()
	}
	var dialCancels []context.CancelCauseFunc
	if len(m.dialing) > 0 {
		dialCancels = make([]context.CancelCauseFunc, 0, len(m.dialing))
		for peer, pending := range m.dialing {
			if pending.cancel != nil {
				dialCancels = append(dialCancels, pending.cancel)
			}
			delete(m.dialing, peer)
		}
	}
	conn := m.conn
	m.activeSessions.Store(0)
	m.drainingCount.Store(0)
	if m.metrics != nil {
		m.metrics.SetTransportVQUICSessions(0)
		for range activeCount {
			m.metrics.IncTransportDisconnections()
		}
	}
	var expiredInboundCIDs [][dataplanevquic.ConnIDLen]byte
	for scid, pending := range m.inboundBySCID {
		if pending == nil {
			delete(m.inboundBySCID, scid)
			continue
		}
		if pending.state != nil {
			pending.state.Wipe()
		}
		if len(pending.completedReply) == 0 || !pending.sessionInstalled {
			if len(pending.completedReply) == 0 {
				wipePendingHandshakeKeys(pending.state)
			}
			expiredInboundCIDs = append(expiredInboundCIDs, scid)
		}
		delete(m.inboundBySCID, scid)
	}
	m.inboundPendingCount.Store(0)
	m.clearPendingPinholesLocked()
	resetProbes := m.resetPeerTestStateLocked()
	m.resetNATStateLocked()
	retireFlags := make([]bool, len(sessions))
	for i, sess := range sessions {
		retireFlags[i] = m.prepareRetireSessionGenLocked(sess)
	}
	m.mu.Unlock()
	for _, scid := range expiredInboundCIDs {
		m.unregisterCID(scid)
	}
	for _, cancelDial := range dialCancels {
		cancelDial(context.Canceled)
	}
	m.wipeAndUnregisterProbes(resetProbes)
	for i, sess := range sessions {
		sess.close()
		m.releaseSessionRoute(sess, retireFlags[i])
	}
	if dropper, ok := conn.(interface{ DropAllPeers() }); ok {
		dropper.DropAllPeers()
	}
	return len(sessions)
}

// +checklocksread:m.mu
func (m *VQUICManager) socketGenInUseLocked(remote netip.AddrPort, gen uint64) bool {
	if gen == 0 || !remote.IsValid() {
		return false
	}
	norm := normalizeVQUICRemote(remote)
	key := vquicZeroCIDKey{remote: norm, socketGen: gen}
	if m.retiringGen[key] > 0 || m.dialingGen[key] > 0 {
		return true
	}
	if m.outboundByRemote[key] != nil {
		return true
	}
	for _, ob := range m.outboundBySCID {
		if ob != nil && ob.socketGen == gen && normalizeVQUICRemote(ob.remote) == norm {
			return true
		}
	}
	for _, s := range m.sessionsByPeer {
		if s != nil && s.socketGen == gen && s.socketRemote == norm {
			return true
		}
	}
	for _, s := range m.drainingByPeer {
		if s != nil && s.socketGen == gen && s.socketRemote == norm {
			return true
		}
	}
	return false
}

// +checklocks:m.mu
func (m *VQUICManager) prepareRetireGenLocked(remote netip.AddrPort, gen uint64) bool {
	if gen == 0 || !remote.IsValid() {
		return false
	}
	norm := normalizeVQUICRemote(remote)
	if m.socketGenInUseLocked(norm, gen) {
		return false
	}
	key := vquicZeroCIDKey{remote: norm, socketGen: gen}
	m.retiringGen[key]++
	return true
}

// +checklocks:m.mu
func (m *VQUICManager) prepareRetireSessionGenLocked(sess *vquicSession) bool {
	if sess == nil {
		return false
	}
	return m.prepareRetireGenLocked(sess.socketRemote, sess.socketGen)
}

func (m *VQUICManager) finishRetireSessionGen(remote netip.AddrPort, gen uint64) {
	if genSock, ok := m.currentConn().(connectedUDPGenSocket); ok {
		genSock.RetirePeerGen(remote, gen)
	}
	key := vquicZeroCIDKey{remote: remote, socketGen: gen}
	m.mu.Lock()
	if n := m.retiringGen[key]; n <= 1 {
		delete(m.retiringGen, key)
	} else {
		m.retiringGen[key] = n - 1
	}
	m.mu.Unlock()
}

func (m *VQUICManager) releaseSessionRoute(sess *vquicSession, retireGen bool) {
	if sess == nil {
		return
	}
	if retireGen && sess.socketGen != 0 && sess.socketRemote.IsValid() {
		m.finishRetireSessionGen(sess.socketRemote, sess.socketGen)
	}
	if sess.zeroLocalCID {
		m.releaseZeroCIDIfUnusedGen(sess.zeroCIDKey())
		return
	}
	m.unregisterCID(sess.localCID)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) reserveZeroCIDRemote(remote netip.AddrPort) bool {
	return m.reserveZeroCIDRemoteGen(vquicZeroCIDKey{remote: remote})
}

// +checklocksexclude:m.mu
func (m *VQUICManager) reserveZeroCIDRemoteGen(key vquicZeroCIDKey) bool {
	m.mu.Lock()
	if m.closed || m.outboundByRemote[key] != nil || m.sessionsByRemote[key] != nil {
		m.mu.Unlock()
		return false
	}
	if _, exists := m.zeroCIDReserved[key]; exists {
		m.mu.Unlock()
		return false
	}
	m.zeroCIDReserved[key] = struct{}{}
	m.mu.Unlock()
	if key.socketGen == 0 && !m.claimZeroCIDRemote(key.remote) {
		m.mu.Lock()
		delete(m.zeroCIDReserved, key)
		m.mu.Unlock()
		return false
	}
	return true
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseZeroCIDReservation(remote netip.AddrPort) {
	m.releaseZeroCIDReservationGen(vquicZeroCIDKey{remote: remote})
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseZeroCIDReservationGen(key vquicZeroCIDKey) {
	m.mu.Lock()
	unused := m.outboundByRemote[key] == nil && m.sessionsByRemote[key] == nil
	if !unused || key.socketGen != 0 {
		delete(m.zeroCIDReserved, key)
		m.mu.Unlock()
		return
	}
	// Keep remote reserved across releaseZeroCIDRemote so a concurrent dial
	// cannot claim the same SharedPortMux entry and have this release delete it.
	m.zeroCIDReserved[key] = struct{}{}
	m.mu.Unlock()
	m.releaseZeroCIDRemote(key.remote)
	m.mu.Lock()
	delete(m.zeroCIDReserved, key)
	m.mu.Unlock()
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseZeroCIDIfUnused(remote netip.AddrPort) {
	m.releaseZeroCIDIfUnusedGen(vquicZeroCIDKey{remote: remote})
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseZeroCIDIfUnusedGen(key vquicZeroCIDKey) {
	if key.socketGen != 0 {
		return
	}
	m.mu.Lock()
	_, reserved := m.zeroCIDReserved[key]
	if reserved || m.outboundByRemote[key] != nil || m.sessionsByRemote[key] != nil {
		m.mu.Unlock()
		return
	}
	m.zeroCIDReserved[key] = struct{}{}
	m.mu.Unlock()
	m.releaseZeroCIDRemote(key.remote)
	m.mu.Lock()
	delete(m.zeroCIDReserved, key)
	m.mu.Unlock()
}

func (m *VQUICManager) currentConn() UDPSocket {
	if rt := m.runtimeState.Load(); rt != nil {
		return rt.conn
	}
	m.mu.RLock()
	conn := m.conn
	m.mu.RUnlock()
	return conn
}

func (m *VQUICManager) claimZeroCIDRemote(remote netip.AddrPort) bool {
	if c, ok := m.currentConn().(vquicZeroCIDRemoteClaimer); ok {
		return c.ClaimVQUICZeroCIDRemote(remote)
	}
	return true
}

func (m *VQUICManager) releaseZeroCIDRemote(remote netip.AddrPort) {
	if c, ok := m.currentConn().(vquicZeroCIDRemoteClaimer); ok {
		c.ReleaseVQUICZeroCIDRemote(remote)
	}
}

func (m *VQUICManager) unregisterCID(cid [dataplanevquic.ConnIDLen]byte) {
	if u, ok := m.currentConn().(vquicCIDUnregisterer); ok {
		u.UnregisterVQUICCID(cid)
	}
}

// HasActiveFallbackFlow reports whether remote currently has an active
// HTTP/3 fallback relay slot on this VQUICManager.
func (m *VQUICManager) HasActiveFallbackFlow(remote netip.AddrPort) bool {
	if m == nil || m.outboundOnly || m.fallback == nil {
		return false
	}
	return m.fallback.HasFlow(remote)
}

// forwardExistingFallback relays follow-up QUIC packets (Handshake, 0-RTT,
// 1-RTT Short Header) strictly through an already-open fallback slot. Passing
// an empty target guarantees UDPFallbackProxy.Forward never opens a fresh
// upstream socket or budget if the slot closed concurrently.
func (m *VQUICManager) forwardExistingFallback(remote netip.AddrPort, pkt []byte) {
	if m.fallback == nil || !m.fallback.HasFlow(remote) {
		return
	}
	var ctx context.Context
	if rt := m.runtimeState.Load(); rt != nil {
		ctx = rt.ctx
	} else {
		m.mu.RLock()
		ctx = m.ctx
		m.mu.RUnlock()
	}
	if ctx == nil {
		return
	}
	_ = m.fallback.Forward(ctx, remote, "", pkt, func(to netip.AddrPort, resp []byte) {
		_ = m.writeUDP(to, resp)
	})
}

func (m *VQUICManager) forwardFallback(remote netip.AddrPort, sni string, pkt []byte) {
	if m.fallback == nil {
		return
	}
	target := m.resolveFallbackTarget(sni)
	if target == "" && !m.fallback.HasFlow(remote) {
		return
	}
	var ctx context.Context
	if rt := m.runtimeState.Load(); rt != nil {
		ctx = rt.ctx
	} else {
		m.mu.RLock()
		ctx = m.ctx
		m.mu.RUnlock()
	}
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
	return m.writeUDPGen(remote, 0, data)
}

func (m *VQUICManager) writeUDPGen(remote netip.AddrPort, socketGen uint64, data []byte) error {
	var conn UDPSocket
	if rt := m.runtimeState.Load(); rt != nil {
		conn = rt.conn
	} else {
		m.mu.RLock()
		conn = m.conn
		m.mu.RUnlock()
	}
	if conn == nil {
		return ErrVQUICSession
	}
	if socketGen != 0 {
		if genSock, ok := conn.(connectedUDPGenSocket); ok {
			_, err := genSock.WriteToUDPAddrPortGen(data, remote, socketGen)
			return err
		}
	}
	_, err := conn.WriteToUDPAddrPort(data, remote)
	return err
}

// +checklocksexclude:m.mu
func (m *VQUICManager) session(peer foundation.Hash) *vquicSession {
	if snap := m.sessionMaps.Load(); snap != nil {
		return snap.byPeer[peer]
	}
	m.mu.RLock()
	sess := m.sessionsByPeer[peer]
	m.mu.RUnlock()
	return sess
}

// +checklocksexclude:m.mu
func (m *VQUICManager) currentBindings() TransportBindings {
	if rt := m.runtimeState.Load(); rt != nil {
		return rt.bindings
	}
	m.mu.RLock()
	bindings := m.bindings
	m.mu.RUnlock()
	return bindings
}

// +checklocksexclude:m.mu
func (m *VQUICManager) contextErr() error {
	if rt := m.runtimeState.Load(); rt != nil {
		if m.closing.Load() {
			if err := rt.ctx.Err(); err != nil {
				return err
			}
			return ErrVQUICSession
		}
		return rt.ctx.Err()
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	if ctx == nil {
		return ErrVQUICSession
	}
	return ctx.Err()
}

func (m *VQUICManager) now() time.Time {
	if rt := m.runtimeState.Load(); rt != nil {
		if rt.bindings.Clock != nil {
			return rt.bindings.Clock.Now()
		}
		return time.Now()
	}
	bindings := m.currentBindings()
	if bindings.Clock != nil {
		return bindings.Clock.Now()
	}
	return time.Now()
}

func (m *VQUICManager) monoNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	m.epochOnce.Do(func() {
		m.epoch = t
	})
	return monoTimeNano(t, m.epoch)
}

func (m *VQUICManager) nowNano() int64 {
	return m.monoNano(m.now())
}

// +checklocksread:m.mu
func (m *VQUICManager) nowNanoLocked() int64 {
	if m.bindings.Clock != nil {
		return m.monoNano(m.bindings.Clock.Now())
	}
	return m.monoNano(time.Now())
}

// +checklocksexclude:m.mu
func (m *VQUICManager) recordError(err error) {
	m.mu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.mu.Unlock()
}

func (m *VQUICManager) releaseSensitive() {
	m.releaseOnce.Do(func() {
		clear(m.staticPrivate[:])
		clear(m.staticPublic[:])
		clear(m.shortID[:])
		clear(m.authDomain[:])
		if m.replay != nil {
			m.replay.Wipe()
		}
		if m.ticketIssuer != nil {
			m.ticketIssuer.Wipe()
		}
		if m.serverRICache != nil {
			m.serverRICache.Clear()
		}
		if m.clientTicketCache != nil {
			m.clientTicketCache.Clear()
		}
	})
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

// PeerCapable reports whether info advertises a valid, non-expired VQUIC v2
// address allowed by this manager's network policy.
func (m *VQUICManager) PeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	return VQUICPeerCapableWithPolicy(info, nowMillis, m != nil && m.allowPublicNetwork)
}

// VQUICPeerCapable reports whether info advertises a valid, non-expired VQUIC v2
// address on a non-public network (netId != 2).
func VQUICPeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	return VQUICPeerCapableWithPolicy(info, nowMillis, false)
}

// VQUICPeerCapableWithPolicy reports whether info advertises a valid,
// non-expired VQUIC v2 address, optionally permitting netId == 2 when
// allowPublic is true.
func VQUICPeerCapableWithPolicy(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64, allowPublic bool) bool {
	if !allowPublic && routerInfoMatchesNetwork(info, vquicPublicNetworkID) {
		return false
	}
	if _, err := selectVQUICAddress(info); err != nil {
		return false
	}
	return hasCurrentTransportAddress(info, nowMillis, []byte("VQUIC"), []byte("VQUIC"))
}
