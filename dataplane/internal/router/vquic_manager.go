package router

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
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
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

const (
	defaultVQUICHandshakeTimeout = 30 * time.Second
	defaultVQUICMaxSessions      = 256
	defaultVQUICMaxPending       = 64
	defaultVQUICMaxClockSkew     = 2 * time.Minute
	defaultVQUICIdleTimeout      = 10 * time.Minute

	vquicTargetPayload          = 1320 // 1-RTT plaintext target (1320 + 11 hdr + 16 tag = 1347 B UDP)
	vquicMaxFragPayload         = 1280 // Max chunk data per FrameI2NPFrag
	vquicHandshakeRetransmit    = 400 * time.Millisecond
	vquicDataInitialRTO         = 60 * time.Millisecond
	vquicDataMinPTO             = 5 * time.Millisecond
	vquicDataMaxRTO             = 2 * time.Second
	vquicDataMaxRetries         = 8
	vquicFastRetransmitGap      = 3
	vquicInitialCWND            = 256 << 10 // 256 KiB
	vquicMinCWND                = 32 << 10  // 32 KiB
	vquicMaxCWND                = 8 << 20   // 8 MiB
	vquicMaxPendingBytes        = 4 << 20   // 4 MiB per-session send queue budget
	vquicMaxPendingFrames       = 1024
	vquicDelayedACKThreshold    = 8
	vquicDelayedACKTimeout      = 1 * time.Millisecond
	vquicMaintenanceTick        = 2 * time.Millisecond
	vquicHeavySweepInterval     = 50 // 50 * 2ms = 100ms
	vquicMaxACKRanges           = 32
	vquicMaxReassemblyMessages  = 128
	vquicMaxReassemblyBytes     = 8 * foundation.I2NPI2PDMaxPayload
	vquicReassemblyTTL          = 30 * time.Second
	vquicPendingInboundTTL      = 10 * time.Second
	vquicKeyPhaseMinBytes       = 128 << 20
	vquicKeyPhaseMaxBytes       = 512 << 20
	vquicFallbackMaxFlows       = 128
	vquicFallbackIdleTTL        = 15 * time.Second
	vquicPublicNetworkID        = 2
	vquicBatchSize              = 32
	vquicAuthQueuePerWorker     = 512
	vquicDispatchQueuePerWorker = 512
	vquicEgressQueueSize        = 1024
	vquicMaxWireDatagram        = 2048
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
	ShortID                    [veil.ShortIDSize]byte
	NetworkID                  uint8
	AllowPublicNetwork         bool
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
	pn                uint64
	payloadLease      *pool.Lease
	payloadLen        int
	wireBytes         int
	sentAt            time.Time
	nextSend          time.Time
	rto               time.Duration
	retries           int
	fastRetransmitted bool
}

func (p *vquicInFlightPacket) release() {
	if p != nil && p.payloadLease != nil {
		p.payloadLease.Release()
		p.payloadLease = nil
	}
}

type vquicPendingFrame struct {
	lease *pool.Lease
	n     int
}

func (f *vquicPendingFrame) release() {
	if f.lease != nil {
		f.lease.Release()
		f.lease = nil
	}
}

type vquicInboundJob struct {
	lease  *pool.Lease
	n      int
	remote netip.AddrPort
}

type vquicDispatchItem struct {
	peer  foundation.Hash
	lease *pool.Lease
	n     int
}

type vquicEgressPacket struct {
	lease  *pool.Lease
	n      int
	remote netip.AddrPort
}

type vquicChunkRange struct {
	start int
	end   int
}

type vquicReassemblyEntry struct {
	totalLen  int
	buf       []byte
	received  int
	ranges    []vquicChunkRange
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
	keyPhaseTarget uint64
	// +checklocks:mu
	largestRecvPN uint64
	// +checklocks:mu
	largestRecvAt time.Time
	// +checklocks:mu
	hasRecvPN bool
	// +checklocks:mu
	ackRanges []dataplanevquic.ACKRange
	// +checklocks:mu
	unackedRecvCount int
	// +checklocks:mu
	ackPending bool
	// +checklocks:mu
	ackPendingSince time.Time
	// +checklocks:mu
	nextMsgID uint32
	// +checklocks:mu
	lastActivity time.Time
	// +checklocks:mu
	nextKeepalive time.Time

	// Congestion control & loss recovery.
	// +checklocks:mu
	cwnd int
	// +checklocks:mu
	ssthresh int
	// +checklocks:mu
	bytesInFlight int
	// +checklocks:mu
	largestAckedPN uint64
	// +checklocks:mu
	hasAckedPN bool
	// +checklocks:mu
	srtt time.Duration
	// +checklocks:mu
	rttvar time.Duration
	// +checklocks:mu
	minRTT time.Duration
	// +checklocks:mu
	hasRTT bool
	// +checklocks:mu
	lastLossReduction time.Time
	// +checklocks:mu
	inFlight map[uint64]*vquicInFlightPacket

	// Multi-frame coalescing send queue with backpressure notification.
	// +checklocks:mu
	pendingFrames []vquicPendingFrame
	// +checklocks:mu
	pendingHead int
	// +checklocks:mu
	pendingBytes int
	// +checklocks:mu
	spaceWait chan struct{}

	// +checklocks:mu
	reassembly map[uint32]*vquicReassemblyEntry
	// +checklocks:mu
	reassemblyBytes int
}

func nextVQUICKeyPhaseTarget() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	span := uint64(vquicKeyPhaseMaxBytes - vquicKeyPhaseMinBytes)
	return vquicKeyPhaseMinBytes + (binary.LittleEndian.Uint64(b[:]) % span)
}

// +checklocks:s.mu
func (s *vquicSession) notifySpaceLocked() {
	if s.spaceWait != nil {
		close(s.spaceWait)
		s.spaceWait = nil
	}
}

// +checklocks:s.mu
func (s *vquicSession) spaceWaitChLocked() <-chan struct{} {
	if s.spaceWait == nil {
		s.spaceWait = make(chan struct{})
	}
	return s.spaceWait
}

// +checklocks:s.mu
func (s *vquicSession) oldestUnackedPNLocked() uint64 {
	if len(s.inFlight) == 0 {
		return s.nextSendPN
	}
	oldest := s.nextSendPN
	for pn := range s.inFlight {
		if pn < oldest {
			oldest = pn
		}
	}
	return oldest
}

// +checklocks:s.mu
func (s *vquicSession) currentPTOLocked() time.Duration {
	if !s.hasRTT {
		return vquicDataInitialRTO
	}
	pto := s.srtt + max(4*s.rttvar, 2*time.Millisecond)
	return min(max(pto, vquicDataMinPTO), vquicDataMaxRTO)
}

// +checklocks:s.mu
func (s *vquicSession) updateRTTLocked(sample time.Duration, ackDelay time.Duration) {
	if sample <= 0 {
		sample = time.Millisecond
	}
	if !s.hasRTT {
		s.minRTT = sample
		s.srtt = sample
		s.rttvar = sample / 2
		s.hasRTT = true
		return
	}
	if sample < s.minRTT {
		s.minRTT = sample
	}
	adjusted := sample
	if sample > s.minRTT+ackDelay {
		adjusted = sample - ackDelay
	}
	diff := s.srtt - adjusted
	if diff < 0 {
		diff = -diff
	}
	s.rttvar = (3*s.rttvar + diff) / 4
	s.srtt = (7*s.srtt + adjusted) / 8
}

// +checklocks:s.mu
func (s *vquicSession) recordRecvPNLocked(pn uint64, now time.Time) (outOfOrder bool) {
	if !s.hasRecvPN {
		s.hasRecvPN = true
		s.largestRecvPN = pn
		s.largestRecvAt = now
		s.ackRanges = append(s.ackRanges[:0], dataplanevquic.ACKRange{Start: pn, End: pn})
		return false
	}
	if pn > s.largestRecvPN {
		if pn > s.largestRecvPN+1 {
			outOfOrder = true
		}
		s.largestRecvPN = pn
		s.largestRecvAt = now
	} else if pn < s.largestRecvPN {
		outOfOrder = true
	}

	// Insert pn into descending, non-overlapping, non-adjacent ackRanges.
	ranges := s.ackRanges
	pos := 0
	for pos < len(ranges) && pn+1 < ranges[pos].Start {
		pos++
	}
	if pos < len(ranges) && pn >= ranges[pos].Start && pn <= ranges[pos].End {
		// Duplicate PN already recorded.
		return false
	}
	if pos < len(ranges) && pn == ranges[pos].End+1 {
		ranges[pos].End = pn
		if pos > 0 && ranges[pos-1].Start == ranges[pos].End+1 {
			ranges[pos-1].Start = ranges[pos].Start
			ranges = slices.Delete(ranges, pos, pos+1)
		}
	} else if pos < len(ranges) && pn+1 == ranges[pos].Start {
		ranges[pos].Start = pn
		if pos+1 < len(ranges) && ranges[pos].Start == ranges[pos+1].End+1 {
			ranges[pos].Start = ranges[pos+1].Start
			ranges = slices.Delete(ranges, pos+1, pos+2)
		}
	} else {
		ranges = slices.Insert(ranges, pos, dataplanevquic.ACKRange{Start: pn, End: pn})
	}
	if len(ranges) > vquicMaxACKRanges {
		ranges = ranges[:vquicMaxACKRanges]
	}
	s.ackRanges = ranges
	return outOfOrder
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
	for _, pkt := range s.inFlight {
		pkt.release()
	}
	clear(s.inFlight)
	s.bytesInFlight = 0
	for i := s.pendingHead; i < len(s.pendingFrames); i++ {
		s.pendingFrames[i].release()
	}
	s.pendingFrames = nil
	s.pendingHead = 0
	s.pendingBytes = 0
	clear(s.reassembly)
	s.reassemblyBytes = 0
	s.notifySpaceLocked()
	s.mu.Unlock()
}

// VQUICManager is the dedicated-network QUIC v1 UDP transport manager.
// It performs REALITY-inspired active-probing-resistant handshakes, supports
// seamless UDP connection migration and non-ratcheting Key Phase updates, and
// runs a 4-stage batched zero-alloc datagram pipeline.
type VQUICManager struct {
	peers              TransportPeerSource
	staticPrivate      [32]byte
	shortID            [veil.ShortIDSize]byte
	networkID          uint8
	allowPublicNetwork bool
	sniPolicy          veil.SNIServerPolicy
	sniPicker          *veil.SNIPicker
	timeout            time.Duration
	idleTimeout        time.Duration
	keepalive          time.Duration
	maxClockSkew       time.Duration
	maxSessions        int
	maxPending         int
	outboundOnly       bool

	mu sync.RWMutex
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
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
	err   error
	done  chan struct{}
	close sync.Once
	wg    sync.WaitGroup

	closing        atomic.Bool
	ipv6Available  atomic.Bool
	activeSessions atomic.Int32
	pending        chan struct{}
	pipelineMu     sync.RWMutex
	// +checklocks:pipelineMu
	pipelineDrained bool
	// +checklocks:pipelineMu
	authQueues []chan vquicInboundJob
	// +checklocks:pipelineMu
	dispatchQueues []chan vquicDispatchItem
	// +checklocks:pipelineMu
	egressQueue chan vquicEgressPacket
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
// It rejects NetworkID == 2 unless config.AllowPublicNetwork is true.
func NewVQUICManager(config VQUICManagerConfig) (*VQUICManager, error) {
	if (config.NetworkID == vquicPublicNetworkID && !config.AllowPublicNetwork) || len(config.StaticPrivate) != 32 {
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
		peers:              config.Peers,
		shortID:            config.ShortID,
		networkID:          config.NetworkID,
		allowPublicNetwork: config.AllowPublicNetwork,
		sniPolicy:          policy,
		sniPicker:          picker,
		timeout:            timeout,
		idleTimeout:        idleTimeout,
		keepalive:          config.Keepalive,
		maxClockSkew:       maxClockSkew,
		maxSessions:        maxSessions,
		maxPending:         maxPending,
		outboundOnly:       config.OutboundOnly,
		done:               make(chan struct{}),
		pending:            make(chan struct{}, maxPending),
		sessionsByPeer:     make(map[foundation.Hash]*vquicSession),
		sessionsByCID:      make(map[[dataplanevquic.ConnIDLen]byte]*vquicSession),
		dialing:            make(map[foundation.Hash]*vquicDialAttempt),
		outboundBySCID:     make(map[[dataplanevquic.ConnIDLen]byte]*vquicOutboundHandshake),
		inboundBySCID:      make(map[[dataplanevquic.ConnIDLen]byte]*vquicInboundPending),
		replay:             veil.NewReplayRing(),
		fallback:           dataplanevquic.NewUDPFallbackProxyWithLimiter(vquicFallbackMaxFlows, vquicFallbackIdleTTL, config.FallbackDial, fbLimiter),
		reporter:           config.PanicReporter,
		metrics:            config.Metrics,
		logger:             config.Logger,
		admitPeer:          config.AdmitPeer,
		addressPolicy:      dialAddressPolicyFor(config.RequirePublicPeerAddresses),
	}
	copy(m.staticPrivate[:], config.StaticPrivate)
	return m, nil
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

	var batchConn ssu2BatchCapabilities
	if existing, ok := bindings.VQUIC.(ssu2BatchCapabilities); ok {
		batchConn = existing
	} else {
		var batchErr error
		batchConn, batchErr = dataplanessu2.NewUDPBatchConn(bindings.VQUIC)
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
	egressQueue := make(chan vquicEgressPacket, vquicEgressQueueSize)

	directSock, useDirect := bindings.VQUIC.(directDeliverUDPSocket)

	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return ErrStarted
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
	m.ipv6Available.Store(udpSocketSupportsIPv6(bindings.VQUIC))
	m.mu.Unlock()

	m.pipelineMu.Lock()
	m.pipelineDrained = false
	m.authQueues = authQueues
	m.dispatchQueues = dispatchQueues
	m.egressQueue = egressQueue
	m.pipelineMu.Unlock()

	if useDirect {
		directSock.setDirectDeliver(m.enqueueInboundLease)
	}

	m.wg.Go(func() {
		<-ctx.Done()
		_ = m.Close()
	})
	extraLoops := 2 // egressLoop + maintenanceLoop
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
	go m.egressLoop(ctx, batchConn, egressQueue)
	go m.maintenanceLoop(ctx)
	go func() {
		m.wg.Wait()
		m.drainPipelineQueues()
		close(m.done)
	}()
	return nil
}

func (m *VQUICManager) drainPipelineQueues() {
	m.pipelineMu.Lock()
	defer m.pipelineMu.Unlock()
	m.pipelineDrained = true
	for _, q := range m.authQueues {
		for {
			select {
			case job := <-q:
				job.lease.Release()
			default:
				goto nextAuth
			}
		}
	nextAuth:
	}
	for _, q := range m.dispatchQueues {
		for {
			select {
			case item := <-q:
				item.lease.Release()
			default:
				goto nextDisp
			}
		}
	nextDisp:
	}
	if m.egressQueue != nil {
		for {
			select {
			case pkt := <-m.egressQueue:
				pkt.lease.Release()
			default:
				return
			}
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
		m.mu.Lock()
		m.closed = true
		conn := m.conn
		batchConn := m.batchConn
		directSock := m.directSocket
		cancel := m.cancel
		sessions := make([]*vquicSession, 0, len(m.sessionsByPeer))
		for _, sess := range m.sessionsByPeer {
			sessions = append(sessions, sess)
		}
		clear(m.sessionsByPeer)
		clear(m.sessionsByCID)
		m.activeSessions.Store(0)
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

		if directSock != nil {
			directSock.setDirectDeliver(nil)
		}
		if cancel != nil {
			cancel()
		}
		if m.fallback != nil {
			m.fallback.Close()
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

// DropSession terminates any established VQUIC session to peer.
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
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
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

// ResetSessions drops established VQUIC sessions, cancels in-flight dials, and
// clears outbound-only connected UDP peers without closing the listening socket.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) ResetSessions() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	sessions := make([]*vquicSession, 0, len(m.sessionsByPeer))
	for peer, sess := range m.sessionsByPeer {
		sessions = append(sessions, sess)
		delete(m.sessionsByPeer, peer)
	}
	clear(m.sessionsByCID)
	cancels := make([]context.CancelCauseFunc, 0, len(m.dialing))
	for peer, pending := range m.dialing {
		if pending.cancel != nil {
			cancels = append(cancels, pending.cancel)
		}
		delete(m.dialing, peer)
	}
	conn := m.conn
	m.activeSessions.Store(0)
	if m.metrics != nil {
		for range len(sessions) {
			m.metrics.IncTransportDisconnections()
		}
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel(context.Canceled)
	}
	for _, sess := range sessions {
		sess.close()
	}
	if dropper, ok := conn.(interface{ DropAllPeers() }); ok {
		dropper.DropAllPeers()
	}
	return len(sessions)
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
	if m.contextErr() != nil {
		return ErrVQUICSession
	}
	if m.session(peer) != nil {
		return nil
	}
	m.mu.Lock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	if m.sessionsByPeer[peer] != nil {
		m.mu.Unlock()
		return nil
	}
	pending := m.dialing[peer]
	if pending != nil {
		pending.waiters++
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			pending.waiters--
			if pending.waiters == 0 && pending.cancel != nil {
				pending.cancel(context.Canceled)
			}
			m.mu.Unlock()
		}()
		select {
		case <-pending.done:
			if m.session(peer) != nil {
				return nil
			}
			return pending.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if len(m.sessionsByPeer)+len(m.dialing) >= m.maxSessions {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	select {
	case m.pending <- struct{}{}:
	default:
		m.mu.Unlock()
		return ErrVQUICSession
	}
	dialCtx, cancel := context.WithCancelCause(m.ctx)
	pending = &vquicDialAttempt{done: make(chan struct{}), waiters: 1, cancel: cancel}
	m.dialing[peer] = pending
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer func() { <-m.pending }()
		defer cancel(nil)
		dialTimeoutCtx, stopTimeout := context.WithTimeout(dialCtx, m.timeout)
		defer stopTimeout()
		err := m.openOutbound(dialTimeoutCtx, peer)
		m.mu.Lock()
		pending.err = err
		if m.dialing[peer] == pending {
			delete(m.dialing, peer)
		}
		close(pending.done)
		m.mu.Unlock()
	}()

	select {
	case <-pending.done:
		m.mu.Lock()
		pending.waiters--
		m.mu.Unlock()
		if m.session(peer) != nil {
			return nil
		}
		return pending.err
	case <-ctx.Done():
		m.mu.Lock()
		pending.waiters--
		if pending.waiters == 0 && pending.cancel != nil {
			pending.cancel(context.Canceled)
		}
		m.mu.Unlock()
		return ctx.Err()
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
	return s.manager.sendI2NP(ctx, s.session, message)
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

func (m *VQUICManager) sendI2NP(ctx context.Context, sess *vquicSession, message foundation.I2NPMessage) error {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	totalLen := foundation.I2NPTransportHeaderLen + len(message.Payload)
	if totalLen > 0xffff {
		return foundation.I2NPErrPayloadTooLarge
	}

	var i2npHdr [foundation.I2NPTransportHeaderLen]byte
	i2npHdr[0] = uint8(message.Header.Type)
	binary.BigEndian.PutUint32(i2npHdr[1:5], message.Header.ID)
	binary.BigEndian.PutUint32(i2npHdr[5:9], uint32(message.Header.Expiration/1000))

	// Wait for queue budget cleanly honoring ctx.Done() instead of hard-dropping.
	for {
		sess.mu.Lock()
		if sess.closed || sess.sendCipher == nil {
			sess.mu.Unlock()
			return ErrSessionUnavailable
		}
		queuedCount := len(sess.pendingFrames) - sess.pendingHead
		if sess.pendingBytes+totalLen <= vquicMaxPendingBytes && queuedCount < vquicMaxPendingFrames {
			break
		}
		waitCh := sess.spaceWaitChLocked()
		sess.mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// Encode compact FrameI2NPSingle (2-3B overhead) if it fits in one MTU,
	// otherwise slice into FrameI2NPFrag chunks directly inside pooled slabs.
	maxSingle := vquicTargetPayload - 32 // leave headroom for piggybacked ACK
	if totalLen <= maxSingle {
		frameLen := 1 + dataplanevquic.VarIntLen(uint64(totalLen)) + totalLen
		lease, ok := pool.AcquireLease(frameLen)
		if !ok {
			sess.mu.Unlock()
			return ErrVQUICSession
		}
		buf, ok := lease.Bytes(frameLen)
		if !ok {
			lease.Release()
			sess.mu.Unlock()
			return ErrVQUICSession
		}
		dst := buf[:0]
		dst = append(dst, dataplanevquic.FrameI2NPSingle)
		dst = dataplanevquic.AppendVarInt(dst, uint64(totalLen))
		dst = append(dst, i2npHdr[:]...)
		dst = append(dst, message.Payload...)
		sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: lease, n: len(dst)})
		sess.pendingBytes += len(dst)
	} else {
		sess.nextMsgID++
		msgID := sess.nextMsgID
		for offset := 0; offset < totalLen; offset += vquicMaxFragPayload {
			chunkLen := min(vquicMaxFragPayload, totalLen-offset)
			frameLen := 1 + 10 + chunkLen
			lease, ok := pool.AcquireLease(frameLen)
			if !ok {
				sess.mu.Unlock()
				return ErrVQUICSession
			}
			buf, ok := lease.Bytes(frameLen)
			if !ok {
				lease.Release()
				sess.mu.Unlock()
				return ErrVQUICSession
			}
			buf[0] = dataplanevquic.FrameI2NPFrag
			binary.BigEndian.PutUint32(buf[1:5], msgID)
			binary.BigEndian.PutUint16(buf[5:7], uint16(totalLen))
			binary.BigEndian.PutUint16(buf[7:9], uint16(offset))
			binary.BigEndian.PutUint16(buf[9:11], uint16(chunkLen))
			writeVQUICSlice(buf[11:11+chunkLen], i2npHdr[:], message.Payload, offset)
			sess.pendingFrames = append(sess.pendingFrames, vquicPendingFrame{lease: lease, n: frameLen})
			sess.pendingBytes += frameLen
		}
	}

	now := m.now()
	var egressScratch [16]vquicEgressPacket
	toSend := m.flushSessionTXLocked(sess, now, egressScratch[:0])
	sess.mu.Unlock()

	for _, pkt := range toSend {
		m.enqueueEgress(pkt)
	}
	if m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(totalLen))
	}
	return nil
}

func writeVQUICSlice(dst, hdr, body []byte, offset int) {
	if offset < len(hdr) {
		n := copy(dst, hdr[offset:])
		copy(dst[n:], body)
		return
	}
	copy(dst, body[offset-len(hdr):])
}

// +checklocks:sess.mu
func (m *VQUICManager) flushSessionTXLocked(sess *vquicSession, now time.Time, dst []vquicEgressPacket) []vquicEgressPacket {
	if sess.closed || sess.sendCipher == nil {
		return dst
	}
	var plainBuf [vquicTargetPayload + 64]byte
	for sess.pendingHead < len(sess.pendingFrames) && len(dst) < vquicBatchSize {
		if sess.bytesInFlight >= sess.cwnd && sess.bytesInFlight > 0 {
			break
		}
		plain := plainBuf[:0]
		// Piggyback pending RFC 9000 Range ACK into outbound data packet!
		if sess.ackPending && len(sess.ackRanges) > 0 {
			ackDelayUs := uint64(max(now.Sub(sess.largestRecvAt).Microseconds(), 0))
			plain = dataplanevquic.AppendACKRanges(plain, ackDelayUs, sess.ackRanges)
			sess.ackPending = false
			sess.unackedRecvCount = 0
		}
		packed := 0
		for sess.pendingHead < len(sess.pendingFrames) {
			f := &sess.pendingFrames[sess.pendingHead]
			if packed > 0 && len(plain)+f.n > vquicTargetPayload {
				break
			}
			if data, ok := f.lease.Bytes(f.n); ok {
				plain = append(plain, data...)
			}
			sess.pendingBytes -= f.n
			f.release()
			sess.pendingFrames[sess.pendingHead] = vquicPendingFrame{}
			sess.pendingHead++
			packed++
		}
		if packed == 0 {
			break
		}
		pkt, err := m.sealShortHeaderLocked(sess, plain, true, now)
		if err != nil {
			break
		}
		dst = append(dst, pkt)
	}
	if sess.pendingHead > 0 && (sess.pendingHead == len(sess.pendingFrames) || sess.pendingHead >= 128) {
		remaining := copy(sess.pendingFrames, sess.pendingFrames[sess.pendingHead:])
		clear(sess.pendingFrames[remaining:])
		sess.pendingFrames = sess.pendingFrames[:remaining]
		sess.pendingHead = 0
	}
	if sess.pendingBytes < vquicMaxPendingBytes && (len(sess.pendingFrames)-sess.pendingHead) < vquicMaxPendingFrames {
		sess.notifySpaceLocked()
	}
	return dst
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderLocked(sess *vquicSession, payload []byte, trackReliable bool, now time.Time) (vquicEgressPacket, error) {
	if sess.closed || sess.sendCipher == nil {
		return vquicEgressPacket{}, ErrSessionUnavailable
	}
	if sess.sendBytesPhase >= sess.keyPhaseTarget {
		next, err := sess.sendCipher.NextKeyPhase()
		if err != nil {
			return vquicEgressPacket{}, err
		}
		sess.sendCipher.Wipe()
		sess.sendCipher = next
		sess.sendBytesPhase = 0
		sess.keyPhaseTarget = nextVQUICKeyPhaseTarget()
	}
	pn := sess.nextSendPN
	sess.nextSendPN++
	pnLen := dataplanevquic.ChoosePNLen(pn, sess.oldestUnackedPNLocked())

	wireCap := 1 + dataplanevquic.ConnIDLen + pnLen + max(len(payload), 16) + dataplanevquic.AEADTagLen
	wireLease, ok := pool.AcquireLease(wireCap)
	if !ok {
		return vquicEgressPacket{}, ErrVQUICSession
	}
	wireBuf, ok := wireLease.Bytes(wireCap)
	if !ok {
		wireLease.Release()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	wire, err := dataplanevquic.BuildShortHeaderPacketTo(wireBuf[:0], sess.peerCID, pn, pnLen, sess.sendCipher.KeyPhase(), payload, sess.sendCipher)
	if err != nil {
		wireLease.Release()
		return vquicEgressPacket{}, err
	}
	sess.sendBytesPhase += uint64(len(payload))
	sess.lastActivity = now
	if trackReliable {
		retxLease, ok := pool.AcquireLease(len(payload))
		if ok {
			if retxBuf, ok := retxLease.Bytes(len(payload)); ok {
				copy(retxBuf, payload)
				pto := sess.currentPTOLocked()
				sess.inFlight[pn] = &vquicInFlightPacket{
					pn:           pn,
					payloadLease: retxLease,
					payloadLen:   len(payload),
					wireBytes:    len(wire),
					sentAt:       now,
					nextSend:     now.Add(pto),
					rto:          pto,
				}
				sess.bytesInFlight += len(wire)
			} else {
				retxLease.Release()
			}
		}
	}
	return vquicEgressPacket{lease: wireLease, n: len(wire), remote: sess.remote}, nil
}

func (m *VQUICManager) enqueueEgress(pkt vquicEgressPacket) {
	if pkt.lease == nil {
		return
	}
	if m.closing.Load() {
		pkt.lease.Release()
		return
	}
	m.pipelineMu.RLock()
	if m.pipelineDrained || m.egressQueue == nil {
		m.pipelineMu.RUnlock()
		pkt.lease.Release()
		return
	}
	select {
	case m.egressQueue <- pkt:
		m.pipelineMu.RUnlock()
		return
	default:
		m.pipelineMu.RUnlock()
	}
	// Fallback to direct write if egress queue momentarily saturated so
	// control/retransmit packets are never silently dropped.
	if data, ok := pkt.lease.Bytes(pkt.n); ok {
		_ = m.writeUDP(pkt.remote, data)
	}
	pkt.lease.Release()
}

func (m *VQUICManager) sendCloseFrame(sess *vquicSession) {
	now := m.now()
	var buf [2]byte
	payload := dataplanevquic.AppendCloseFrame(buf[:0])
	sess.mu.Lock()
	pkt, err := m.sealShortHeaderLocked(sess, payload, false, now)
	sess.mu.Unlock()
	if err == nil && pkt.lease != nil {
		if data, ok := pkt.lease.Bytes(pkt.n); ok {
			_ = m.writeUDP(pkt.remote, data)
		}
		pkt.lease.Release()
	}
}

func (m *VQUICManager) openOutbound(ctx context.Context, peer foundation.Hash) error {
	m.mu.RLock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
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
		peer:           peer,
		inbound:        inbound,
		localCID:       localCID,
		peerCID:        peerCID,
		remote:         remote,
		sendCipher:     sendCipher,
		recvCipher:     recvCipher,
		nextSendPN:     nextSendPN,
		keyPhaseTarget: nextVQUICKeyPhaseTarget(),
		largestRecvPN:  initialRecvPN,
		largestRecvAt:  now,
		hasRecvPN:      true,
		ackRanges:      []dataplanevquic.ACKRange{{Start: initialRecvPN, End: initialRecvPN}},
		lastActivity:   now,
		cwnd:           vquicInitialCWND,
		ssthresh:       vquicMaxCWND,
		inFlight:       make(map[uint64]*vquicInFlightPacket, 64),
		reassembly:     make(map[uint32]*vquicReassemblyEntry),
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
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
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
	m.activeSessions.Store(int32(len(m.sessionsByPeer)))
	m.mu.Unlock()
	displaced.close()
	return true
}

func (m *VQUICManager) enqueueInboundLease(lease *pool.Lease, n int, remote netip.AddrPort) {
	if lease == nil {
		return
	}
	if n < 16 || m.closing.Load() {
		lease.Release()
		return
	}
	data, ok := lease.Bytes(n)
	if !ok {
		lease.Release()
		return
	}
	m.pipelineMu.RLock()
	if m.pipelineDrained || len(m.authQueues) == 0 {
		m.pipelineMu.RUnlock()
		lease.Release()
		return
	}
	// Shard deterministically by DCID[0] for Short Headers so all packets of one
	// session stay ordered on the same auth worker with zero lock contention.
	workerIdx := 0
	if data[0]&0x80 == 0 && len(data) >= 1+dataplanevquic.ConnIDLen {
		workerIdx = int(data[1]) % len(m.authQueues)
	}
	select {
	case m.authQueues[workerIdx] <- vquicInboundJob{lease: lease, n: n, remote: remote}:
		m.pipelineMu.RUnlock()
	default:
		m.pipelineMu.RUnlock()
		lease.Release()
	}
}

func (m *VQUICManager) readLoop(batchConn ssu2BatchCapabilities) {
	defer m.wg.Done()
	batch, err := dataplanessu2.NewBatch(vquicBatchSize, vquicMaxWireDatagram)
	if err != nil {
		m.recordError(err)
		_ = m.Close()
		return
	}
	pkts := batch.Packets()
	for {
		n, readErr := batchConn.ReadBatch(batch)
		for i := range n {
			p := &pkts[i]
			if p.Len < 16 {
				continue
			}
			lease, ok := pool.AcquireLease(p.Len)
			if !ok {
				continue
			}
			dst, ok := lease.Bytes(p.Len)
			if !ok {
				lease.Release()
				continue
			}
			copy(dst, p.Data[:p.Len])
			m.enqueueInboundLease(lease, p.Len, p.Addr)
		}
		if readErr != nil && !errors.Is(readErr, dataplanessu2.ErrDatagramTruncated) {
			if m.contextErr() == nil && !errors.Is(readErr, net.ErrClosed) {
				m.recordError(readErr)
				_ = m.Close()
			}
			return
		}
	}
}

func (m *VQUICManager) authLoop(ctx context.Context, in <-chan vquicInboundJob, dispatch chan<- vquicDispatchItem) {
	defer m.wg.Done()
	var parsed dataplanevquic.ParsedFrames
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-in:
			data, ok := job.lease.Bytes(job.n)
			if ok {
				m.handleDatagram(data, job.remote, &parsed, dispatch)
			}
			job.lease.Release()
		}
	}
}

func (m *VQUICManager) dispatchLoop(ctx context.Context, in <-chan vquicDispatchItem) {
	defer m.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-in:
			if data, ok := item.lease.Bytes(item.n); ok {
				m.handleVQUICI2NP(item.peer, data)
			}
			item.lease.Release()
		}
	}
}

func (m *VQUICManager) egressLoop(ctx context.Context, batchConn ssu2BatchCapabilities, in <-chan vquicEgressPacket) {
	defer m.wg.Done()
	batch, err := dataplanessu2.NewBatch(vquicBatchSize, vquicMaxWireDatagram)
	if err != nil {
		return
	}
	pkts := batch.Packets()
	for {
		var first vquicEgressPacket
		select {
		case <-ctx.Done():
			return
		case first = <-in:
		}
		count := 0
		pack := func(pkt vquicEgressPacket) {
			if data, ok := pkt.lease.Bytes(pkt.n); ok && len(data) <= len(pkts[count].Data) {
				pkts[count].Len = copy(pkts[count].Data, data)
				pkts[count].Addr = pkt.remote
				pkts[count].Zone = 0
				count++
			}
			pkt.lease.Release()
		}
		pack(first)
		for count < vquicBatchSize {
			select {
			case next := <-in:
				pack(next)
			default:
				goto flush
			}
		}
	flush:
		if count > 0 {
			_, _ = batchConn.WriteBatchPrefix(batch, count)
		}
	}
}

func (m *VQUICManager) handleDatagram(pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryVQUICPacket, net.UDPAddrFromAddrPort(remote))
		}
	}()
	if pkt[0]&0x80 != 0 {
		// Copy Long Header handshake/fallback packets since callers may retain them asynchronously.
		owned := append([]byte(nil), pkt...)
		m.handleLongHeader(owned, remote)
		return
	}
	m.handleShortHeader(pkt, remote, parsed, dispatch)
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

func (m *VQUICManager) handleShortHeader(pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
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
			owned := append([]byte(nil), pkt...)
			select {
			case outbound.replyCh <- owned:
			default:
			}
		}
		return
	}
	m.processShortHeaderForSession(sess, pkt, remote, parsed, dispatch)
}

func (m *VQUICManager) processShortHeaderForSession(sess *vquicSession, pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	now := m.now()
	var egressScratch [16]vquicEgressPacket
	toSend := egressScratch[:0]
	var dispatchScratch [8]vquicDispatchItem
	toDispatch := dispatchScratch[:0]
	var riScratch [2][]byte
	toRI := riScratch[:0]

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
	_, pn, kp, plain, err := dataplanevquic.OpenShortHeaderPacketInPlace(pkt, curRecv, selectCipher, largestPN)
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
	if sess.nextRecvCipher != nil && kp == sess.nextRecvCipher.KeyPhase() {
		if sess.prevRecvCipher != nil {
			sess.prevRecvCipher.Wipe()
		}
		sess.prevRecvCipher = sess.recvCipher
		sess.recvCipher = sess.nextRecvCipher
		sess.nextRecvCipher = nil
	}
	// Seamless QUIC connection migration after AEAD authentication.
	if remote.IsValid() && remote != sess.remote {
		sess.remote = remote
	}
	sess.lastActivity = now
	outOfOrder := sess.recordRecvPNLocked(pn, now)

	if parseErr := dataplanevquic.ParseFramesInto(plain, parsed, false); parseErr != nil {
		sess.mu.Unlock()
		return
	}
	plainLen := len(plain)

	// 1. Process RFC 9000 Range ACK: update RTT, CWND, and trigger 3-packet-gap Fast Retransmit.
	if parsed.HasACK {
		toSend = m.processACKLocked(sess, parsed, now, toSend)
	}

	// 2. Extract compact single-frame I2NP messages + reassemble fragmented messages.
	for _, single := range parsed.I2NPSingles {
		if lease, ok := pool.AcquireLease(len(single)); ok {
			if dst, ok := lease.Bytes(len(single)); ok {
				copy(dst, single)
				toDispatch = append(toDispatch, vquicDispatchItem{peer: sess.peer, lease: lease, n: len(single)})
			} else {
				lease.Release()
			}
		}
	}
	for _, chunk := range parsed.I2NPChunks {
		if assembled := reassembleVQUICChunkLocked(sess, chunk, now); assembled != nil {
			if lease, ok := pool.AcquireLease(len(assembled)); ok {
				if dst, ok := lease.Bytes(len(assembled)); ok {
					copy(dst, assembled)
					toDispatch = append(toDispatch, vquicDispatchItem{peer: sess.peer, lease: lease, n: len(assembled)})
				} else {
					lease.Release()
				}
			}
		}
	}
	for _, ri := range parsed.RouterInfos {
		toRI = append(toRI, append([]byte(nil), ri...))
	}

	// 3. Delayed & piggybacked ACK logic (no 1:1 synchronous ACK storm!).
	ackEliciting := parsed.HasPing || len(parsed.I2NPSingles) > 0 || len(parsed.I2NPChunks) > 0 || len(parsed.RouterInfos) > 0
	if ackEliciting && !parsed.HasClose {
		if !sess.ackPending {
			sess.ackPending = true
			sess.ackPendingSince = now
		}
		sess.unackedRecvCount++
	}

	// 4. Flush pending outbound TX frames (piggybacking ACK if pending).
	if !parsed.HasClose && sess.pendingHead < len(sess.pendingFrames) {
		toSend = m.flushSessionTXLocked(sess, now, toSend)
	}

	// 5. Emit standalone ACK immediately only on threshold, OOO/gap, Ping, or RouterInfo.
	immediateACK := sess.ackPending && !parsed.HasClose && (sess.unackedRecvCount >= vquicDelayedACKThreshold || outOfOrder || parsed.HasPing || len(parsed.RouterInfos) > 0)
	if immediateACK && len(sess.ackRanges) > 0 {
		var ackBuf [128]byte
		ackDelayUs := uint64(max(now.Sub(sess.largestRecvAt).Microseconds(), 0))
		ackPayload := dataplanevquic.AppendACKRanges(ackBuf[:0], ackDelayUs, sess.ackRanges)
		if ackPkt, ackErr := m.sealShortHeaderLocked(sess, ackPayload, false, now); ackErr == nil {
			toSend = append(toSend, ackPkt)
			sess.ackPending = false
			sess.unackedRecvCount = 0
		}
	}

	closedByPeer := parsed.HasClose
	peer := sess.peer
	sess.mu.Unlock()

	for _, pktOut := range toSend {
		m.enqueueEgress(pktOut)
	}
	if m.metrics != nil {
		m.metrics.AddTransportReceivedBytes(uint64(plainLen))
	}
	for _, item := range toDispatch {
		select {
		case dispatch <- item:
		default:
			// Preserve delivery under burst by handling inline if dispatch queue is momentarily full.
			if data, ok := item.lease.Bytes(item.n); ok {
				m.handleVQUICI2NP(item.peer, data)
			}
			item.lease.Release()
		}
	}
	for _, rawRI := range toRI {
		m.handleVQUICRouterInfo(peer, rawRI)
	}
	if closedByPeer {
		m.removeSession(sess)
	}
}

// +checklocks:sess.mu
func (m *VQUICManager) processACKLocked(sess *vquicSession, parsed *dataplanevquic.ParsedFrames, now time.Time, toSend []vquicEgressPacket) []vquicEgressPacket {
	ackedBytes := 0
	var largestNewlyAckedPN uint64
	var largestNewlyAckedSentAt time.Time
	hasNewlyAcked := false

	if !sess.hasAckedPN || parsed.ACKLargest > sess.largestAckedPN {
		sess.largestAckedPN = parsed.ACKLargest
		sess.hasAckedPN = true
	}

	ackOne := func(pn uint64, pkt *vquicInFlightPacket) {
		ackedBytes += pkt.wireBytes
		sess.bytesInFlight = max(sess.bytesInFlight-pkt.wireBytes, 0)
		if !hasNewlyAcked || pn > largestNewlyAckedPN {
			hasNewlyAcked = true
			largestNewlyAckedPN = pn
			largestNewlyAckedSentAt = pkt.sentAt
		}
		delete(sess.inFlight, pn)
		pkt.release()
	}

	for _, r := range parsed.ACKRanges {
		if uint64(len(sess.inFlight)) <= (r.End-r.Start)+1 {
			for pn, pkt := range sess.inFlight {
				if pn >= r.Start && pn <= r.End {
					ackOne(pn, pkt)
				}
			}
		} else {
			for pn := r.Start; pn <= r.End; pn++ {
				if pkt, ok := sess.inFlight[pn]; ok {
					ackOne(pn, pkt)
				}
			}
		}
	}

	if hasNewlyAcked && largestNewlyAckedPN == parsed.ACKLargest {
		sample := now.Sub(largestNewlyAckedSentAt)
		ackDelay := time.Duration(parsed.ACKDelayMicros) * time.Microsecond
		sess.updateRTTLocked(sample, ackDelay)
	}
	if ackedBytes > 0 {
		if sess.cwnd < sess.ssthresh {
			sess.cwnd = min(sess.cwnd+ackedBytes, vquicMaxCWND)
		} else {
			inc := max((vquicTargetPayload*ackedBytes)/max(sess.cwnd, 1), 1)
			sess.cwnd = min(sess.cwnd+inc, vquicMaxCWND)
		}
		sess.notifySpaceLocked()
	}

	// RFC 9002 3-Packet Threshold Fast Retransmit.
	if sess.hasAckedPN && sess.largestAckedPN >= vquicFastRetransmitGap {
		lossThreshold := sess.largestAckedPN - vquicFastRetransmitGap
		var lostPNs [8]uint64
		lost := lostPNs[:0]
		for pn, pkt := range sess.inFlight {
			if pn <= lossThreshold && !pkt.fastRetransmitted && len(lost) < cap(lostPNs) {
				lost = append(lost, pn)
			}
		}
		if len(lost) > 0 {
			minInterval := max(sess.srtt, 10*time.Millisecond)
			if now.Sub(sess.lastLossReduction) >= minInterval {
				sess.ssthresh = max((sess.cwnd*7)/10, vquicMinCWND)
				sess.cwnd = sess.ssthresh
				sess.lastLossReduction = now
			}
			for _, oldPN := range lost {
				pkt := sess.inFlight[oldPN]
				if pkt == nil || pkt.retries >= vquicDataMaxRetries {
					continue
				}
				payload, ok := pkt.payloadLease.Bytes(pkt.payloadLen)
				if !ok {
					continue
				}
				delete(sess.inFlight, oldPN)
				sess.bytesInFlight = max(sess.bytesInFlight-pkt.wireBytes, 0)
				rebuilt, err := m.sealShortHeaderLocked(sess, payload, false, now)
				if err == nil {
					pto := sess.currentPTOLocked()
					newPN := sess.nextSendPN - 1
					pkt.pn = newPN
					pkt.wireBytes = rebuilt.n
					pkt.sentAt = now
					pkt.nextSend = now.Add(pto)
					pkt.rto = pto
					pkt.retries++
					pkt.fastRetransmitted = false
					sess.inFlight[newPN] = pkt
					sess.bytesInFlight += rebuilt.n
					toSend = append(toSend, rebuilt)
				} else {
					pkt.release()
				}
			}
		}
	}
	return toSend
}

// +checklocks:sess.mu
func reassembleVQUICChunkLocked(sess *vquicSession, chunk dataplanevquic.I2NPChunk, now time.Time) []byte {
	total := int(chunk.TotalLen)
	offset := int(chunk.Offset)
	chunkLen := len(chunk.Data)
	invalidTotal := total == 0 || total > foundation.I2NPTransportHeaderLen+foundation.I2NPI2PDMaxPayload
	invalidRange := chunkLen == 0 || offset < 0 || chunkLen > total || offset > total-chunkLen
	if invalidTotal || invalidRange {
		return nil
	}
	if offset == 0 && chunkLen == total {
		return chunk.Data
	}
	entry := sess.reassembly[chunk.MsgID]
	if entry == nil {
		if len(sess.reassembly) >= vquicMaxReassemblyMessages || sess.reassemblyBytes+total > vquicMaxReassemblyBytes {
			return nil
		}
		entry = &vquicReassemblyEntry{
			totalLen:  total,
			buf:       make([]byte, total),
			createdAt: now,
		}
		sess.reassembly[chunk.MsgID] = entry
		sess.reassemblyBytes += total
	}
	if entry.totalLen != total {
		return nil
	}
	end := offset + chunkLen
	pos, _ := slices.BinarySearchFunc(entry.ranges, offset, func(r vquicChunkRange, target int) int {
		return cmp.Compare(r.start, target)
	})
	if pos > 0 && entry.ranges[pos-1].end > offset {
		return nil
	}
	if pos < len(entry.ranges) && end > entry.ranges[pos].start {
		return nil
	}
	copy(entry.buf[offset:], chunk.Data)
	entry.received += chunkLen
	mergePrev := pos > 0 && entry.ranges[pos-1].end == offset
	mergeNext := pos < len(entry.ranges) && end == entry.ranges[pos].start
	switch {
	case mergePrev && mergeNext:
		entry.ranges[pos-1].end = entry.ranges[pos].end
		entry.ranges = slices.Delete(entry.ranges, pos, pos+1)
	case mergePrev:
		entry.ranges[pos-1].end = end
	case mergeNext:
		entry.ranges[pos].start = offset
	default:
		entry.ranges = slices.Insert(entry.ranges, pos, vquicChunkRange{start: offset, end: end})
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
	ticker := time.NewTicker(vquicMaintenanceTick)
	defer ticker.Stop()
	tickCount := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCount++
			m.tickMaintenance(tickCount%vquicHeavySweepInterval == 0)
		}
	}
}

func (m *VQUICManager) sweepExpiredInbound(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for scid, pending := range m.inboundBySCID {
		if !now.After(pending.expiresAt) {
			continue
		}
		pending.state.Wipe()
		if len(pending.completedReply) == 0 {
			wipePendingHandshakeKeys(pending.state)
		}
		delete(m.inboundBySCID, scid)
	}
}

func wipePendingHandshakeKeys(state *dataplanevquic.ServerHandshakeState) {
	if state.Client1RTT != nil {
		state.Client1RTT.Wipe()
	}
	if state.Server1RTT != nil {
		state.Server1RTT.Wipe()
	}
}

func (m *VQUICManager) tickMaintenance(heavySweep bool) {
	now := m.now()
	if heavySweep {
		m.sweepExpiredInbound(now)
	}
	if m.activeSessions.Load() == 0 {
		return
	}
	m.mu.RLock()
	sessions := make([]*vquicSession, 0, len(m.sessionsByPeer))
	for _, sess := range m.sessionsByPeer {
		sessions = append(sessions, sess)
	}
	m.mu.RUnlock()

	for _, sess := range sessions {
		m.maintainSession(sess, now, heavySweep)
	}
}

// +checklocks:sess.mu
func sweepSessionReassemblyLocked(sess *vquicSession, now time.Time) {
	for msgID, entry := range sess.reassembly {
		if now.Sub(entry.createdAt) >= vquicReassemblyTTL {
			sess.reassemblyBytes -= entry.totalLen
			delete(sess.reassembly, msgID)
		}
	}
}

// +checklocks:sess.mu
func (m *VQUICManager) processPTORetransmitsLocked(sess *vquicSession, now time.Time, toSend []vquicEgressPacket) ([]vquicEgressPacket, bool) {
	if len(sess.inFlight) == 0 {
		return toSend, false
	}
	var retransmitKeys [16]uint64
	retx := retransmitKeys[:0]
	for pn, pkt := range sess.inFlight {
		if !now.Before(pkt.nextSend) && len(retx) < cap(retransmitKeys) {
			retx = append(retx, pn)
		}
	}
	if len(retx) == 0 {
		return toSend, false
	}
	minInterval := max(sess.srtt, 10*time.Millisecond)
	if now.Sub(sess.lastLossReduction) >= minInterval {
		sess.ssthresh = max((sess.cwnd*7)/10, vquicMinCWND)
		sess.cwnd = sess.ssthresh
		sess.lastLossReduction = now
	}
	for _, oldPN := range retx {
		pkt := sess.inFlight[oldPN]
		if pkt == nil {
			continue
		}
		delete(sess.inFlight, oldPN)
		sess.bytesInFlight = max(sess.bytesInFlight-pkt.wireBytes, 0)
		if pkt.retries >= vquicDataMaxRetries {
			pkt.release()
			return toSend, true
		}
		payload, ok := pkt.payloadLease.Bytes(pkt.payloadLen)
		if !ok {
			pkt.release()
			continue
		}
		rebuilt, err := m.sealShortHeaderLocked(sess, payload, false, now)
		if err != nil {
			pkt.release()
			return toSend, true
		}
		nextRTO := min(max(pkt.rto*2, vquicDataMinPTO), vquicDataMaxRTO)
		newPN := sess.nextSendPN - 1
		pkt.pn = newPN
		pkt.wireBytes = rebuilt.n
		pkt.sentAt = now
		pkt.nextSend = now.Add(nextRTO)
		pkt.rto = nextRTO
		pkt.retries++
		pkt.fastRetransmitted = false
		sess.inFlight[newPN] = pkt
		sess.bytesInFlight += rebuilt.n
		toSend = append(toSend, rebuilt)
	}
	return toSend, false
}

func (m *VQUICManager) maintainSession(sess *vquicSession, now time.Time, heavySweep bool) {
	var egressScratch [16]vquicEgressPacket
	toSend := egressScratch[:0]

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if heavySweep && m.idleTimeout > 0 && now.Sub(sess.lastActivity) >= m.idleTimeout {
		sess.mu.Unlock()
		m.removeSession(sess)
		return
	}
	if heavySweep {
		sweepSessionReassemblyLocked(sess, now)
	}
	if sess.ackPending && len(sess.ackRanges) > 0 && now.Sub(sess.ackPendingSince) >= vquicDelayedACKTimeout {
		var ackBuf [128]byte
		ackDelayUs := uint64(max(now.Sub(sess.largestRecvAt).Microseconds(), 0))
		ackPayload := dataplanevquic.AppendACKRanges(ackBuf[:0], ackDelayUs, sess.ackRanges)
		if ackPkt, err := m.sealShortHeaderLocked(sess, ackPayload, false, now); err == nil {
			toSend = append(toSend, ackPkt)
			sess.ackPending = false
			sess.unackedRecvCount = 0
		}
	}
	toSend, expired := m.processPTORetransmitsLocked(sess, now, toSend)
	if !expired && sess.pendingHead < len(sess.pendingFrames) {
		toSend = m.flushSessionTXLocked(sess, now, toSend)
	}
	if !expired && heavySweep && m.keepalive > 0 && !now.Before(sess.nextKeepalive) {
		sess.nextKeepalive = now.Add(jitteredKeepalive(m.keepalive))
		if pingPkt, err := m.sealShortHeaderLocked(sess, []byte{dataplanevquic.FramePing}, false, now); err == nil {
			toSend = append(toSend, pingPkt)
		}
	}
	sess.mu.Unlock()

	if expired {
		for _, pkt := range toSend {
			if pkt.lease != nil {
				pkt.lease.Release()
			}
		}
		m.removeSession(sess)
		return
	}
	for _, pkt := range toSend {
		m.enqueueEgress(pkt)
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) removeSession(sess *vquicSession) {
	m.mu.Lock()
	if m.sessionsByPeer[sess.peer] == sess {
		delete(m.sessionsByPeer, sess.peer)
		delete(m.sessionsByCID, sess.localCID)
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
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

func (m *VQUICManager) releaseSensitive() {
	clear(m.staticPrivate[:])
	clear(m.shortID[:])
	if m.replay != nil {
		m.replay.Wipe()
	}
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

// PeerCapable reports whether info advertises a valid, non-expired VQUIC v1
// address allowed by this manager's network policy.
func (m *VQUICManager) PeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	return VQUICPeerCapableWithPolicy(info, nowMillis, m != nil && m.allowPublicNetwork)
}

// VQUICPeerCapable reports whether info advertises a valid, non-expired VQUIC v1
// address on a non-public network (netId != 2).
func VQUICPeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	return VQUICPeerCapableWithPolicy(info, nowMillis, false)
}

// VQUICPeerCapableWithPolicy reports whether info advertises a valid,
// non-expired VQUIC v1 address, optionally permitting netId == 2 when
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
