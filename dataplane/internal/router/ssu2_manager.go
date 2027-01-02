package router

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/observability"
)

const (
	defaultSSU2HandshakeTimeout    = 30 * time.Second
	defaultSSU2MaxSessions         = 256
	defaultSSU2MaxPending          = 64
	defaultSSU2MaxClockSkew        = 2 * time.Minute
	defaultSSU2TokenLifetime       = 10 * time.Minute
	ssu2RetransmitInterval         = time.Second
	ssu2DedicatedMinRTO            = 50 * time.Millisecond
	ssu2MaximumRTO                 = time.Minute
	ssu2MaxRetransmits             = 5
	ssu2MaxFastRetransmitsPerPass  = 8
	ssu2MaxRTORetransmitsPerPass   = 2
	ssu2MaxTrackedPackets          = 512
	ssu2DedicatedMaxTrackedPackets = 2048
	ssu2InUseMaskWords             = ssu2DedicatedMaxTrackedPackets / 64
	ssu2InitialTrackedPackets      = 16
	ssu2InitialPNTableCap          = 64
	// ssu2SentSlotIdleShrinkTicks bounds how many consecutive
	// ssu2RetransmitInterval ticks a session's sentSlots must stay under-half
	// utilized before its most recently grown chunk is released. This is a
	// plain idle watermark, not a forecast: it only ever undoes the most
	// recent doubling step, and only once every slot in that chunk is free.
	ssu2SentSlotIdleShrinkTicks    = 30
	ssu2MaximumSendWindow          = 1024 * 1024
	ssu2DedicatedMaximumSendWindow = 4 * 1024 * 1024
	ssu2InitialSlowStart           = ssu2MaximumSendWindow / 2
	// ssu2MaxGlobalRetransmitBytes bounds dynamic retransmit buffer growth
	// across all sessions (excluding each session's initial 16-slot chunk).
	ssu2MaxGlobalRetransmitBytes = 64 << 20
	ssu2MaxACKBlocksPerPacket    = 2
	ssu2MinimumNetworkMTU        = 1280
	ssu2MaximumNetworkMTU        = 1500
	ssu2MTUStep                  = 64
	ssu2DefaultIdleTimeout       = 10 * time.Minute
	ssu2MaxFragmentedMessages    = 64
	ssu2FragmentLifetime         = 30 * time.Second
	// ssu2MaxFragmentBytesPerSession bounds the bytes one session may hold in
	// incomplete reassembly: four maximum-size I2NP messages.
	ssu2MaxFragmentBytesPerSession = 4 * foundation.I2NPI2PDMaxPayload
	// ssu2MaxFragmentBytes bounds incomplete reassembly across all sessions.
	ssu2MaxFragmentBytes         = 16 << 20
	ssu2MinimumIPv4PacketSize    = ssu2MinimumNetworkMTU - 20 - 8
	ssu2MinimumIPv6PacketSize    = ssu2MinimumNetworkMTU - 40 - 8
	ssu2EstablishRetransmitDelay = 1250 * time.Millisecond
	ssu2RelayResponseTimeout     = 15 * time.Second
	// ssu2InboundHalfOpenTimeout bounds how long an inbound handshake may wait
	// for SessionConfirmed after SessionCreated is sent. The initiator sends
	// SessionConfirmed as soon as SessionCreated arrives, so this only has to
	// cover one round trip, not the full handshake timeout.
	ssu2InboundHalfOpenTimeout = 5 * time.Second
	// ssu2MaxInboundPendingPerSource caps inbound half-open handshakes from one
	// IPv4 address or IPv6 /64. One honest router needs one; the headroom
	// allows a few routers behind a shared NAT address.
	ssu2MaxInboundPendingPerSource = 4
	// ssu2MaxRetriesPerSource caps the Retry packets sent to one IPv4 address
	// or IPv6 /64 per ssu2RetryWindow. One handshake needs one Retry, so the
	// cap leaves room for retransmits and several routers behind one NAT.
	ssu2MaxRetriesPerSource = 16
	ssu2RetryWindow         = time.Second
	// ssu2RetryLimiterSlots is the fixed number of per-source Retry counters.
	ssu2RetryLimiterSlots = 1024

	ssu2ReceiveBatchCount  = 8
	ssu2ReceiveBatchSize   = 32
	ssu2AuthQueuePerWorker = 512
	ssu2DispatchQueueSize  = 512
	// ssu2DispatchStall bounds the backpressure an authenticated receive worker
	// applies when the dispatch shard is full. It must exceed the receiver's
	// ACK cadence so bursts stay reliable, while staying short enough that a
	// wedged dispatch stage cannot starve inbound ACK handling for long.
	ssu2DispatchStall = 4 * time.Second
	// ssu2SendStall bounds one wait for congestion capacity. The wait holds the
	// session's send serialization, so an unresponsive peer must fail the send
	// (not every other sender queued behind it) once no capacity signal
	// arrives within a retransmit interval.
	ssu2SendStall = ssu2RetransmitInterval
	// ssu2SessionDegradedCooldown is how long a send-capacity stall marks the
	// session degraded for transport selection. A stall means in-flight bytes
	// stayed unacknowledged beyond one bound, so callers should prefer an
	// alternate transport until sends prove capacity again.
	ssu2SessionDegradedCooldown     = 2 * ssu2DispatchStall
	ssu2EgressSlots                 = 128
	ssu2EgressBatchSize             = dataplanessu2.MaxBatch
	ssu2BulkEgressPermits           = ssu2EgressSlots - 16
	ssu2ACKDelay                    = time.Millisecond
	ssu2ImmediateACKPacketThreshold = 12
	ssu2MaxNewTokens                = 1024
	ssu2RelayTarget                 = 3
	ssu2RelayPublishMin             = 100 * time.Millisecond
	ssu2RelayPublishMax             = 30 * time.Second
	ssu2ACKIdle                     = false
	ssu2ACKPending                  = true
)

var (
	ErrSSU2ManagerConfig = errors.New("router: invalid SSU2 manager configuration")
	ErrSSU2Peer          = errors.New("router: invalid SSU2 peer RouterInfo")
	ErrSSU2Session       = errors.New("router: SSU2 session unavailable")
	ErrSSU2Introduction  = errors.New("router: SSU2 introduction unavailable")
	// ErrSSU2DispatchSaturated reports an I2NP batch dropped because every
	// dispatch queue was full; the datagram layer remains lossy under overload.
	ErrSSU2DispatchSaturated = errors.New("router: SSU2 dispatch queue saturated")
	// ErrSSU2SendStalled reports an I2NP send dropped after the congestion
	// window produced no capacity for a full stall bound. Nothing was written,
	// so callers may retry or reroute exactly as after a failed setup.
	ErrSSU2SendStalled = errors.New("router: SSU2 send capacity stalled")
)

// SSU2ManagerConfig contains the private static X25519 key and public SSU2
// introduction key advertised in the local RouterInfo's SSU/SSU2 address.
type SSU2ManagerConfig struct {
	Peers            TransportPeerSource
	StaticPrivate    []byte
	IntroKey         []byte
	NetworkID        uint8
	HandshakeTimeout time.Duration
	MaxClockSkew     time.Duration
	TokenLifetime    time.Duration
	IdleTimeout      time.Duration
	// Keepalive sends ACK-eliciting BlockPadding probes after inactivity to
	// maintain NAT bindings and detect dead sessions. Zero disables it.
	Keepalive   time.Duration
	MaxSessions int
	MaxPending  int
	OnPeerTest  func(dataplanessu2.PeerTestBlock, net.Addr)
	// OnPeerTestResult observes a completed authenticated Peer Test outcome.
	// LocalInfo is updated and signed before this callback is invoked.
	OnPeerTestResult      func(PeerTestResult)
	PublishPeerTestResult func(context.Context, PeerTestResult)
	PanicReporter         ingress.Reporter
	Metrics               *observability.Registry
	Logger                *slog.Logger
	// SignControl signs SSU2 relay control inputs. It is required when
	// LocalInfo does not expose the concrete local signing owner.
	SignControl func([]byte) ([]byte, error)
	// IntroductionEndpoint returns the observed or configured external UDP
	// endpoint used in Relay Responses and Requests for firewalled routers.
	IntroductionEndpoint func() (netip.AddrPort, error)
	// AdmitPeer gates transport sessions after the peer RouterInfo is verified
	// and netId-matched. A non-nil result denies session installation.
	AdmitPeer PeerAdmissionFunc
	// RequirePublicPeerAddresses refuses to send handshakes to RouterInfo or
	// relay-introduced endpoints that are not globally routable unicast.
	RequirePublicPeerAddresses bool
	// DisableIntroducers prevents background RelayTagRequest solicitation and
	// renewal of advertised SSU2 introducers.
	DisableIntroducers bool
	// DisableRelayGrants refuses inbound RelayTagRequest messages so this
	// router does not act as an SSU2 introducer for other peers.
	DisableRelayGrants bool
	// DisablePeerTestHelper refuses inbound PeerTest Bob/Charlie helper roles
	// so this router does not send out-of-session probes to third-party IPs.
	DisablePeerTestHelper bool
	// OutboundOnly disables unsolicited inbound handshakes, Alice-side PeerTest
	// probes, introducer solicitation, relay grants, and PeerTest helper roles.
	OutboundOnly bool
}

type ssu2BatchConnection interface {
	ReadBatch(*dataplanessu2.Batch) (int, error)
	WriteBatchPrefix(*dataplanessu2.Batch, int) (int, error)
	KernelDrops() uint64
	Close() error
}

type ssu2BatchCapabilities interface {
	ssu2BatchConnection
	VectorIOEnabled() bool
	KernelDropAccounting() bool
}

type ssu2Runtime struct {
	bindings          TransportBindings
	ctx               context.Context
	ctxDone           <-chan struct{}
	conn              UDPSocket
	batchConn         ssu2BatchConnection
	dispatchQueues    []chan *ssu2DispatchBatch
	dispatchFree      chan *ssu2DispatchBatch
	egressFree        chan *ssu2EgressSlot
	egressQueue       chan *ssu2EgressSlot
	bulkEgressPermits chan struct{}
	ackQueue          chan *ssu2TransportSession
}

type ssu2SessionMaps struct {
	byPeer map[foundation.Hash]*ssu2TransportSession
	byID   map[uint64]*ssu2TransportSession
}

// SSU2Manager is the native UDP SSU2 transport manager. It performs the
// address-validation retry exchange, Noise XK setup, fragmented Session
// Confirmed reassembly, RouterInfo/static-key binding validation, and delivery
// of complete SSU2 I2NP blocks to Router's transport callback.
type SSU2Manager struct {
	peers                 TransportPeerSource
	staticPrivate         []byte
	introKey              []byte
	onPeerTest            func(dataplanessu2.PeerTestBlock, net.Addr)
	onPeerTestResult      func(PeerTestResult)
	publishPeerTestResult func(context.Context, PeerTestResult)
	signControl           func([]byte) ([]byte, error)
	introductionEndpoint  func() (netip.AddrPort, error)
	// runtime publishes immutable post-Start state for lock-free hot-path reads.
	runtime atomic.Pointer[ssu2Runtime]
	// sessionMaps publishes immutable COW session-lookup maps for lock-free RX/TX.
	sessionMaps atomic.Pointer[ssu2SessionMaps]
	// +checklocks:mu
	conn UDPSocket
	// +checklocks:mu
	batchConn ssu2BatchConnection
	// +checklocks:mu
	directSocket directDeliverUDPSocket
	// +checklocks:mu
	bindings TransportBindings
	// +checklocks:mu
	ctx context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// +checklocks:mu
	err               error
	done              chan struct{}
	setupSlots        chan struct{}
	receiveFree       chan *ssu2ReceiveBatch
	authQueues        []chan ssu2ReceiveJob
	setupFree         chan *ssu2SetupPacket
	setupQueue        chan *ssu2SetupPacket
	dispatchQueues    []chan *ssu2DispatchBatch
	dispatchFree      chan *ssu2DispatchBatch
	ackQueue          chan *ssu2TransportSession
	retransmitWake    chan struct{}
	egressFree        chan *ssu2EgressSlot
	egressQueue       chan *ssu2EgressSlot
	bulkEgressPermits chan struct{}
	metrics           *observability.Registry
	logger            *slog.Logger
	// +checklocks:mu
	sessionsByPeer map[foundation.Hash]*ssu2TransportSession
	// +checklocks:mu
	sessionsByID map[uint64]*ssu2TransportSession
	// +checklocks:mu
	outbound map[foundation.Hash]*ssu2OutboundPending
	// +checklocks:mu
	outboundAddr map[netip.AddrPort]*ssu2OutboundPending
	// +checklocks:mu
	inbound map[uint64]*ssu2InboundPending
	// retryLimits bounds Retry packets per source; lazily allocated on first
	// allowRetryLocked so outbound-only routers pay 0 bytes.
	//
	// +checklocks:mu
	retryLimits *ssu2RetryLimiter
	// +checklocks:mu
	introducers map[uint32]foundation.Hash
	// +checklocks:mu
	relayGrants map[foundation.Hash]ssu2RelayTagLease
	// +checklocks:mu
	advertisedRelays map[foundation.Hash]ssu2RelayTagLease
	// +checklocks:mu
	relayTagPending map[foundation.Hash]int64
	relayPublish    chan struct{}
	// +checklocks:mu
	newTokens map[string]ssu2NewTokenLease
	// +checklocks:mu
	peerTests map[uint32]*ssu2PeerTestState
	// +checklocks:mu
	symmetricEvidence map[string]ssu2PeerTestEvidence
	// +checklocks:mu
	relayRequests map[uint32]*ssu2RelayRequest
	// +checklocks:mu
	relayForwards map[uint32]ssu2RelayForward
	// +checklocks:mu
	deferredRelayIntros map[uint32]ssu2DeferredRelayIntro
	// +checklocks:mu
	relayIntros    map[uint32]ssu2RelayIntroClaim
	relayStoreJobs chan ssu2RelayStoreJob
	// +checklocks:routerInfoStoresMu
	routerInfoStores map[foundation.Hash]ssu2RouterInfoStoreSnapshot
	reporter         ingress.Reporter
	admitPeer        atomic.Pointer[PeerAdmissionFunc]
	admissionGen     atomic.Uint64

	timeout       time.Duration
	maxClockSkew  time.Duration
	tokenLifetime time.Duration
	idleTimeout   time.Duration
	keepalive     time.Duration
	maxSessions   int
	maxPending    int
	// +checklocks:mu
	inboundSequence uint64
	// +checklocks:mu
	relayRevision uint64
	// +checklocks:mu
	// +checklocks:relayPublishMu
	// +checklocksreadany
	publishedRevision uint64
	ioStats           ssu2IOStats
	kernelDrops       atomic.Uint64
	// fragmentBytes is the reassembly memory held by all sessions.
	fragmentBytes atomic.Int64
	// retransmitBytes is the dynamic retransmit chunk memory held by all sessions.
	retransmitBytes    atomic.Int64
	wg                 sync.WaitGroup
	mu                 sync.RWMutex
	directMu           sync.RWMutex
	egressMu           sync.RWMutex
	routerInfoStoresMu sync.RWMutex
	relayPublishMu     sync.Mutex
	close              sync.Once
	releaseOnce        sync.Once
	// setupFreeBudget bounds total ssu2SetupPacket values ever allocated for
	// setupFree at maxPending, same as before, but lets them come into
	// existence lazily under load instead of all at Start().
	setupFreeBudget atomic.Int32
	// dispatchFreeBudget bounds the number of ssu2DispatchBatch values ever
	// allocated for dispatchFree at ssu2DispatchQueueSize, same as before, but
	// lets them come into existence lazily under load instead of all at
	// Start().
	dispatchFreeBudget    atomic.Int32
	activeSessions        atomic.Int32
	outboundPendingCount  atomic.Int32
	inboundPendingCount   atomic.Int32
	tokenSecret           [sha256.Size]byte
	ipv6Available         atomic.Bool
	closing               atomic.Bool
	networkID             uint8
	outboundOnly          bool
	disableIntroducers    bool
	disableRelayGrants    bool
	disablePeerTestHelper bool
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
	// +checklocks:directMu
	directDrained bool
	// egressDrained, guarded by egressMu, is set once failQueuedEgress runs.
	// Enqueues holding the read lock check it so a slot can never land in
	// the queue after the final drain, where no sender would report done.
	//
	// +checklocks:egressMu
	egressDrained bool
	addressPolicy dialAddressPolicy
}

// IOStats is the single atomic source for SSU2 socket accounting.
type IOStats struct {
	DatagramsReceived uint64
	DatagramsSent     uint64
	BytesReceived     uint64
	BytesSent         uint64
	Dropped           uint64
}

type ssu2IOStats struct {
	datagramsReceived atomic.Uint64
	datagramsSent     atomic.Uint64
	bytesReceived     atomic.Uint64
	bytesSent         atomic.Uint64
	dropped           atomic.Uint64
}

func (s *ssu2IOStats) snapshot() IOStats {
	return IOStats{
		DatagramsReceived: s.datagramsReceived.Load(),
		DatagramsSent:     s.datagramsSent.Load(),
		BytesReceived:     s.bytesReceived.Load(),
		BytesSent:         s.bytesSent.Load(),
		Dropped:           s.dropped.Load(),
	}
}

func (m *SSU2Manager) releaseSensitive() {
	m.releaseOnce.Do(func() {
		clear(m.staticPrivate)
		clear(m.introKey)
		clear(m.tokenSecret[:])
		m.clearIOBuffers()
	})
}

func (m *SSU2Manager) clearIOBuffers() {
	if m == nil {
		return
	}
	clearReceive := func(received *ssu2ReceiveBatch) {
		if received == nil || received.batch == nil {
			return
		}
		for index := range received.batch.Packets() {
			clear(received.batch.Packets()[index].Data)
			received.batch.Packets()[index].Len = 0
		}
	}
	clearSlot := func(slot *ssu2EgressSlot) {
		if slot != nil {
			clear(slot.data[:])
			slot.length = 0
		}
	}
	clearDispatch := func(batch *ssu2DispatchBatch) {
		if batch != nil {
			batch.wipe()
			clear(batch.arena[:])
		}
	}
drainMain:
	for {
		select {
		case received := <-m.receiveFree:
			clearReceive(received)
		case job := <-m.setupFree:
			clear(job.data[:])
		case job := <-m.setupQueue:
			clear(job.data[:])
		case batch := <-m.dispatchFree:
			clearDispatch(batch)
		case slot := <-m.egressFree:
			clearSlot(slot)
		case slot := <-m.egressQueue:
			clearSlot(slot)
		default:
			break drainMain
		}
	}
	for _, q := range m.authQueues {
		for {
			select {
			case job := <-q:
				if job.lease != nil {
					job.lease.ReleaseSensitive()
				} else {
					clearReceive(job.batch)
				}
			default:
				goto nextAuthQueue
			}
		}
	nextAuthQueue:
	}
	for _, queue := range m.dispatchQueues {
		for {
			select {
			case batch := <-queue:
				clearDispatch(batch)
			default:
				goto nextDispatchQueue
			}
		}
	nextDispatchQueue:
	}
}

func ssu2TimeNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func ssu2MonoNano(t time.Time) int64 {
	return monoTimeNano(t, time.Time{})
}

// NewSSU2Manager constructs an SSU2 manager without opening a UDP socket.
func NewSSU2Manager(config SSU2ManagerConfig) (*SSU2Manager, error) {
	if len(config.StaticPrivate) != 32 || len(config.IntroKey) != 32 {
		return nil, ErrSSU2ManagerConfig
	}
	if _, err := ecdh.X25519().NewPrivateKey(config.StaticPrivate); err != nil {
		return nil, ErrSSU2ManagerConfig
	}
	if config.HandshakeTimeout <= 0 {
		config.HandshakeTimeout = defaultSSU2HandshakeTimeout
	}
	if config.MaxClockSkew <= 0 {
		config.MaxClockSkew = defaultSSU2MaxClockSkew
	}
	if config.TokenLifetime <= 0 {
		config.TokenLifetime = defaultSSU2TokenLifetime
	}
	if config.IdleTimeout < 0 || config.Keepalive < 0 {
		return nil, ErrSSU2ManagerConfig
	}
	if config.IdleTimeout == 0 {
		config.IdleTimeout = ssu2DefaultIdleTimeout
	}
	if config.MaxSessions <= 0 {
		config.MaxSessions = defaultSSU2MaxSessions
	}
	if config.MaxPending <= 0 {
		config.MaxPending = defaultSSU2MaxPending
	}
	if config.OutboundOnly {
		config.DisableIntroducers = true
		config.DisableRelayGrants = true
		config.DisablePeerTestHelper = true
	}
	var tokenSecret [sha256.Size]byte
	if _, err := rand.Read(tokenSecret[:]); err != nil {
		return nil, err
	}
	manager := &SSU2Manager{
		peers:                 config.Peers,
		staticPrivate:         append([]byte(nil), config.StaticPrivate...),
		introKey:              append([]byte(nil), config.IntroKey...),
		tokenSecret:           tokenSecret,
		networkID:             config.NetworkID,
		timeout:               config.HandshakeTimeout,
		maxClockSkew:          config.MaxClockSkew,
		tokenLifetime:         config.TokenLifetime,
		idleTimeout:           config.IdleTimeout,
		keepalive:             config.Keepalive,
		maxSessions:           config.MaxSessions,
		maxPending:            config.MaxPending,
		outboundOnly:          config.OutboundOnly,
		disableIntroducers:    config.DisableIntroducers,
		disableRelayGrants:    config.DisableRelayGrants,
		disablePeerTestHelper: config.DisablePeerTestHelper,
		signControl:           config.SignControl,
		introductionEndpoint:  config.IntroductionEndpoint,
		onPeerTestResult:      config.OnPeerTestResult,
		publishPeerTestResult: config.PublishPeerTestResult,
		onPeerTest:            config.OnPeerTest,
		reporter:              config.PanicReporter,
		addressPolicy:         dialAddressPolicyFor(config.RequirePublicPeerAddresses),
		metrics:               config.Metrics,
		logger:                config.Logger,
		done:                  make(chan struct{}),
		setupSlots:            make(chan struct{}, config.MaxPending),
		sessionsByPeer:        make(map[foundation.Hash]*ssu2TransportSession),
		sessionsByID:          make(map[uint64]*ssu2TransportSession),
		outbound:              make(map[foundation.Hash]*ssu2OutboundPending),
		outboundAddr:          make(map[netip.AddrPort]*ssu2OutboundPending),
		inbound:               make(map[uint64]*ssu2InboundPending),
		introducers:           make(map[uint32]foundation.Hash),
		relayGrants:           make(map[foundation.Hash]ssu2RelayTagLease),
		advertisedRelays:      make(map[foundation.Hash]ssu2RelayTagLease),
		relayTagPending:       make(map[foundation.Hash]int64),
		newTokens:             make(map[string]ssu2NewTokenLease),
		peerTests:             make(map[uint32]*ssu2PeerTestState),
		symmetricEvidence:     make(map[string]ssu2PeerTestEvidence),
		relayRequests:         make(map[uint32]*ssu2RelayRequest),
		relayForwards:         make(map[uint32]ssu2RelayForward),
		deferredRelayIntros:   make(map[uint32]ssu2DeferredRelayIntro),
		relayIntros:           make(map[uint32]ssu2RelayIntroClaim),
		routerInfoStores:      make(map[foundation.Hash]ssu2RouterInfoStoreSnapshot),
	}
	if config.AdmitPeer != nil {
		admit := config.AdmitPeer
		manager.admitPeer.Store(&admit)
	}
	manager.sessionMaps.Store(&ssu2SessionMaps{})
	return manager, nil
}

// +checklocks:m.mu
func (m *SSU2Manager) publishSessionMapsLocked() {
	if m.closed {
		m.sessionMaps.Store(&ssu2SessionMaps{})
		return
	}
	m.sessionMaps.Store(&ssu2SessionMaps{
		byPeer: maps.Clone(m.sessionsByPeer),
		byID:   maps.Clone(m.sessionsByID),
	})
}

// +checklocks:m.mu
func (m *SSU2Manager) syncOutboundPendingCountLocked() {
	m.outboundPendingCount.Store(int32(len(m.outboundAddr)))
}

// +checklocks:m.mu
func (m *SSU2Manager) syncInboundPendingCountLocked() {
	m.inboundPendingCount.Store(int32(len(m.inbound)))
}

var (
	_ TransportManager     = (*SSU2Manager)(nil)
	_ PeerAdmissionUpdater = (*SSU2Manager)(nil)
	_ PeerDisconnector     = (*SSU2Manager)(nil)
)

// Start takes ownership of bindings.SSU2 and begins receiving authenticated
// UDP packets. A local signed SSU2 RouterInfo address must bind both configured
// key materials before the manager will process network traffic.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) Start(parent context.Context, bindings TransportBindings) error {
	if bindings.SSU2 == nil || bindings.LocalInfo == nil ||
		bindings.HandleI2NPContext == nil || bindings.Clock == nil {
		return ErrSSU2ManagerConfig
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return ErrSSU2Session
	}
	staticPrivate := append([]byte(nil), m.staticPrivate...)
	introKey := append([]byte(nil), m.introKey...)
	m.mu.RUnlock()
	defer func() {
		clear(staticPrivate)
		clear(introKey)
	}()
	staticPublic, err := ecdhPublic(staticPrivate)
	if err != nil || !hasSSU2Keys(bindings.LocalInfo.Snapshot(), staticPublic, introKey) {
		return ErrSSU2ManagerConfig
	}
	if parent ==
		nil {
		parent = context.Background()
	}

	if err := parent.Err(); err != nil {
		return err
	}
	var batchConn ssu2BatchCapabilities
	if existing, ok := bindings.SSU2.(ssu2BatchCapabilities); ok {
		batchConn = existing
	} else {
		var batchErr error
		batchConn, batchErr = dataplanessu2.NewUDPBatchConn(bindings.SSU2)
		if batchErr != nil {
			return batchErr
		}
	}
	directSock, useDirect := bindings.SSU2.(directDeliverUDPSocket)
	var receiveFree chan *ssu2ReceiveBatch
	if !useDirect {
		receiveFree = make(chan *ssu2ReceiveBatch, ssu2ReceiveBatchCount)
		for range ssu2ReceiveBatchCount {
			batch, err := dataplanessu2.NewBatch(ssu2ReceiveBatchSize, dataplanessu2.MaxIPv4PacketLen)
			if err != nil {
				return err
			}
			receiveFree <- &ssu2ReceiveBatch{batch: batch}
		}
	}
	egressFree := make(chan *ssu2EgressSlot, ssu2EgressSlots)
	for range ssu2EgressSlots {
		egressFree <- &ssu2EgressSlot{done: make(chan error, 1)}
	}

	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return ErrStarted
	}
	if m.closed {
		m.mu.Unlock()
		return ErrSSU2Session
	}
	m.started = true
	m.conn = bindings.SSU2
	m.batchConn = batchConn
	if useDirect {
		m.directSocket = directSock
	}
	m.ipv6Available.Store(ssu2IPv6Available(bindings.SSU2))
	m.bindings = bindings
	m.ctx, m.cancel = context.WithCancel(parent)
	ctx := m.ctx
	m.relayStoreJobs = make(chan ssu2RelayStoreJob, m.maxPending)
	m.relayPublish = make(chan struct{}, 1)
	m.receiveFree = receiveFree
	authWorkers := parallelism.Workers(ssu2AuthQueuePerWorker)
	m.authQueues = make([]chan ssu2ReceiveJob, authWorkers)
	for i := range m.authQueues {
		m.authQueues[i] = make(chan ssu2ReceiveJob, ssu2AuthQueuePerWorker)
	}
	m.setupFree = make(chan *ssu2SetupPacket, m.maxPending)
	m.setupFreeBudget.Store(int32(m.maxPending))
	m.setupQueue = make(chan *ssu2SetupPacket, m.maxPending)
	m.ackQueue = make(chan *ssu2TransportSession, m.maxSessions)
	m.retransmitWake = make(chan struct{}, 1)
	dispatchWorkers := parallelism.Workers(ssu2DispatchQueueSize)
	relayWorkers := parallelism.Workers(m.maxPending)
	setupWorkers := parallelism.Workers(m.maxPending)
	dispatchCapacity := ssu2DispatchQueueSize
	m.dispatchQueues = make([]chan *ssu2DispatchBatch, dispatchWorkers)
	for index := range m.dispatchQueues {
		m.dispatchQueues[index] = make(chan *ssu2DispatchBatch, dispatchCapacity)
	}
	m.dispatchFree = make(chan *ssu2DispatchBatch, ssu2DispatchQueueSize)
	m.dispatchFreeBudget.Store(ssu2DispatchQueueSize)
	m.egressFree = egressFree
	m.egressQueue = make(chan *ssu2EgressSlot, ssu2EgressSlots)
	m.bulkEgressPermits = make(chan struct{}, ssu2BulkEgressPermits)
	if m.metrics != nil {
		if batchConn.VectorIOEnabled() {
			m.metrics.SetSSU2VectorIOEnabled(1)
		}
		if batchConn.KernelDropAccounting() {
			m.metrics.SetSSU2KernelDropAccounting(1)
		}
	}
	m.publishRuntimeLocked()
	m.mu.Unlock()

	m.directMu.Lock()
	m.directDrained = false
	m.directMu.Unlock()

	if useDirect {
		directSock.setDirectDeliver(m.enqueueInboundLease)
	}

	extraLoops := 5
	if !useDirect {
		extraLoops++
	}
	m.wg.Add(extraLoops + authWorkers + dispatchWorkers + relayWorkers + setupWorkers)
	if !useDirect {
		go m.readLoop()
	}
	for _, queue := range m.authQueues {
		go m.authLoop(queue)
	}
	for range setupWorkers {
		go m.setupLoop()
	}
	for _, queue := range m.dispatchQueues {
		go m.dispatchLoop(queue)
	}
	go m.ackLoop()
	go m.egressLoop()
	go m.retransmitLoop()
	for range relayWorkers {
		go m.relayStoreLoop()
	}
	go m.relayPublicationLoop()
	go func() {
		defer m.wg.Done()
		<-ctx.Done()
		_ = m.Close()
	}()
	go func() {
		m.wg.Wait()
		m.drainDirectAuthQueue()
		close(m.done)
	}()
	return nil
}

func (m *SSU2Manager) drainDirectAuthQueue() {
	m.directMu.Lock()
	m.directDrained = true
	for _, q := range m.authQueues {
		for {
			select {
			case job := <-q:
				if job.lease != nil {
					job.lease.ReleaseSensitive()
				}
			default:
				goto nextQueue
			}
		}
	nextQueue:
	}
	m.directMu.Unlock()
}

// Close unblocks UDP reception and releases all callers waiting for a pending
// retry or handshake result.
func (m *SSU2Manager) Close() error {
	var closeErr error
	m.close.Do(func() {
		m.closing.Store(true)
		sessions := make(map[*ssu2TransportSession]struct{})
		m.mu.Lock()
		m.closed = true
		outbounds := make([]*ssu2OutboundPending, 0, len(m.outbound))
		inbounds := make([]*ssu2InboundPending, 0, len(m.inbound))
		batchConn := m.batchConn
		conn := m.conn
		directSock := m.directSocket
		cancel := m.cancel
		for _, pending := range m.outbound {
			if m.finishOutboundLocked(pending, ErrSSU2Session) {
				outbounds = append(outbounds, pending)
			}
		}
		for id, pending := range m.inbound {
			if pending.timer != nil {
				pending.timer.Stop()
			}
			delete(m.inbound, id)
			inbounds = append(inbounds, pending)
		}
		for _, session := range m.sessionsByID {
			sessions[session] = struct{}{}
		}
		for nonce, relay := range m.relayRequests {
			m.finishRelayRequestLocked(nonce, relay, ErrSSU2Session)
		}
		clear(m.relayForwards)
		for _, deferred := range m.deferredRelayIntros {
			if deferred.timer != nil {
				deferred.timer.Stop()
			}
		}
		clear(m.deferredRelayIntros)
		clear(m.relayIntros)
		clear(m.introducers)
		clear(m.relayGrants)
		clear(m.advertisedRelays)
		clear(m.relayTagPending)
		m.relayRevision++
		clear(m.newTokens)
		clear(m.symmetricEvidence)
		for _, state := range m.peerTests {
			if state.timer != nil {
				state.timer.Stop()
			}
			if state.sixTimer != nil {
				state.sixTimer.Stop()
			}
		}
		clear(m.peerTests)
		clear(m.sessionsByPeer)
		clear(m.sessionsByID)
		m.publishSessionMapsLocked()
		m.syncOutboundPendingCountLocked()
		m.inboundPendingCount.Store(0)
		m.activeSessions.Store(0)
		m.mu.Unlock()
		if directSock != nil {
			directSock.setDirectDeliver(nil)
		}
		if cancel != nil {
			cancel()
		}
		if batchConn != nil {
			closeErr = batchConn.Close()
		} else if conn != nil {
			closeErr = conn.Close()
		}
		for _, pending := range outbounds {
			pending.releaseSensitive()
		}
		for _, pending := range inbounds {
			pending.releaseSensitive()
		}
		m.syncRelayTagPublication()
		publishCtx, publishCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = m.publishRelaySnapshot(publishCtx)
		publishCancel()
		for session := range sessions {
			session.ReleaseSensitive()
		}
	})
	return closeErr
}

// Wait blocks until packet reception has stopped. After it returns, manager
// permanent key copies have been overwritten.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) Wait() error {
	m.mu.Lock()
	started, done := m.started, m.done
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

func (m *SSU2Manager) Status() TransportStatus {
	m.mu.RLock()
	status := TransportStatus{Running: m.started && m.ctx != nil && m.ctx.Err() == nil, Error: m.err}
	m.mu.RUnlock()
	return status
}

// EnsureSession authenticates a bidirectional SSU2 session without emitting an
// I2NP message.
func (m *SSU2Manager) EnsureSession(ctx context.Context, peer foundation.Hash) error {
	if ctx ==
		nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if m.SessionViable(peer) {
		return nil
	}
	select {
	case m.setupSlots <- struct{}{}:
		defer func() { <-m.setupSlots }()
	case <-ctx.Done():
		return ctx.Err()
	case <-m.contextDone():
		return ErrSSU2Session
	}
	_, err := m.establish(ctx, peer)
	if errors.Is(err, ErrSSU2Peer) {
		if err = m.introduceFromRouterInfo(ctx, peer); err == nil {
			_, err = m.establish(ctx, peer)
		}
	}
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(ctx.Err(), context.Canceled) && !errors.Is(err, ErrPeerDenied) {
		m.recordOutboundFailure(peer, err)
	}
	return err
}

func (m *SSU2Manager) HasAnySession() bool {
	return m != nil && m.activeSessions.Load() > 0
}

func (m *SSU2Manager) HasSession(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	return m.sessionForSend(peer) != nil
}

func (m *SSU2Manager) PreparedViableSession(peer foundation.Hash) (SessionSender, bool, bool) {
	if m == nil {
		return nil, false, false
	}
	session := m.sessionForSend(peer)
	if session == nil {
		return nil, false, false
	}
	session.sendMu.Lock()
	viable := !session.closing && session.send != nil && (session.degradedUntilNano == 0 || ssu2TimeNano(m.now()) >= session.degradedUntilNano)
	session.sendMu.Unlock()
	return ssu2SessionSender{manager: m, session: session}, true, viable
}

// SessionViable reports whether the authenticated session can currently send:
// it exists, is not closing, and has not exhausted a congestion-capacity wait
// within the degradation cooldown. A stalled session still exists for
// retransmission bookkeeping but must not suppress establishing an alternate
// transport.
func (m *SSU2Manager) SessionViable(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	session := m.sessionForSend(peer)
	if session == nil {
		return false
	}
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
	if session.closing || session.send == nil {
		return false
	}
	return session.degradedUntilNano == 0 || ssu2TimeNano(m.now()) >= session.degradedUntilNano
}

// InspectPeerSession returns a read-only snapshot of the active viable SSU2
// session for peer without exposing mutable session state.
func (m *SSU2Manager) InspectPeerSession(peer foundation.Hash) (PeerSessionSnapshot, bool) {
	if m == nil {
		return PeerSessionSnapshot{}, false
	}
	session := m.sessionForSend(peer)
	if session == nil {
		return PeerSessionSnapshot{}, false
	}
	session.sendMu.Lock()
	viable := !session.closing && session.send != nil && (session.degradedUntilNano == 0 || ssu2TimeNano(m.now()) >= session.degradedUntilNano)
	srtt := session.rtt
	session.sendMu.Unlock()
	if !viable {
		return PeerSessionSnapshot{}, false
	}
	var lastActivity time.Time
	if lastNano := session.lastActivityNano.Load(); lastNano != 0 {
		now := m.now()
		elapsed := max(ssu2MonoNano(now)-lastNano, 0)
		lastActivity = now.Add(-time.Duration(elapsed))
	}
	return PeerSessionSnapshot{
		Transport:    TransportSSU2,
		SRTT:         srtt,
		LastActivity: lastActivity,
	}, true
}

func (m *SSU2Manager) ActiveSessionCount() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	count := len(m.sessionsByPeer)
	m.mu.RUnlock()
	return count
}

func (m *SSU2Manager) DropSession(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	session := m.sessionsByPeer[peer]
	conn := m.conn
	var remote netip.AddrPort
	var hasRemote bool
	if session != nil {
		remote, hasRemote = addrPortKey(session.remoteAddr())
		m.removeSessionLocked(session)
	}
	type drainedSSU2 struct {
		session   *ssu2TransportSession
		remote    netip.AddrPort
		hasRemote bool
	}
	var drained []drainedSSU2
	for _, candidate := range m.sessionsByID {
		if candidate.peer == peer {
			candRemote, candHasRemote := addrPortKey(candidate.remoteAddr())
			m.removeSessionLocked(candidate)
			drained = append(drained, drainedSSU2{session: candidate, remote: candRemote, hasRemote: candHasRemote})
		}
	}
	m.mu.Unlock()
	for _, extra := range drained {
		extra.session.ReleaseSensitive()
		if extra.hasRemote && (!hasRemote || extra.remote != remote) {
			m.dropPeerSocketIfUnused(extra.remote)
		}
	}
	if session == nil {
		return len(drained) > 0
	}
	if hasRemote {
		m.sendSessionTermination(session, conn, remote)
	}
	session.ReleaseSensitive()
	if hasRemote {
		m.dropPeerSocketIfUnused(remote)
	}
	return true
}

// SetPeerAdmission atomically replaces the peer admission callback and advances
// the admission generation so in-flight handshakes validated under an older
// policy cannot install sessions after the update.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) SetPeerAdmission(fn PeerAdmissionFunc) {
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

func (m *SSU2Manager) currentPeerAdmission() PeerAdmissionFunc {
	if m == nil {
		return nil
	}
	if p := m.admitPeer.Load(); p != nil {
		return *p
	}
	return nil
}

// DisconnectPeer tears down established sessions, cancels active outbound
// handshakes, and clears relay/token state for peer.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) DisconnectPeer(peer foundation.Hash) int {
	if m == nil {
		return 0
	}
	dropped := 0
	if m.DropSession(peer) {
		dropped++
	}
	var canceledOutbound *ssu2OutboundPending
	m.mu.Lock()
	if pending := m.outbound[peer]; pending != nil {
		if m.finishOutboundLocked(pending, ErrPeerDenied) {
			canceledOutbound = pending
		}
	}
	m.clearPeerRelayStateLocked(peer)
	for key, lease := range m.newTokens {
		if lease.peer == peer {
			delete(m.newTokens, key)
		}
	}
	for nonce, relay := range m.relayRequests {
		if relay != nil && (relay.target == peer || relay.introducer == peer) {
			m.finishRelayRequestLocked(nonce, relay, ErrPeerDenied)
		}
	}
	for nonce, forward := range m.relayForwards {
		aliceMatch := forward.alice != nil && forward.alice.peer == peer
		charlieMatch := forward.charlie != nil && forward.charlie.peer == peer
		if aliceMatch || charlieMatch {
			delete(m.relayForwards, nonce)
		}
	}
	for nonce, deferred := range m.deferredRelayIntros {
		if (deferred.bob != nil && deferred.bob.peer == peer) || foundation.Hash(deferred.intro.AliceHash) == peer {
			if deferred.timer != nil {
				deferred.timer.Stop()
			}
			delete(m.deferredRelayIntros, nonce)
		}
	}
	m.mu.Unlock()
	if m.DropSession(peer) {
		dropped++
	}
	if canceledOutbound != nil {
		canceledOutbound.releaseSensitive()
		if remote, ok := addrPortKey(canceledOutbound.remote); ok {
			m.dropPeerSocketIfUnused(remote)
		}
	}
	return dropped
}

// ResetSessions detaches all established SSU2 sessions and in-flight outbound
// handshakes, clears IP-bound NewToken leases, and drops outbound-only
// connected UDP peer sockets without closing the listening UDP socket.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) ResetSessions() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	outbounds := make([]*ssu2OutboundPending, 0, len(m.outbound))
	for _, pending := range m.outbound {
		if m.finishOutboundLocked(pending, ErrSSU2Session) {
			outbounds = append(outbounds, pending)
		}
	}
	sessions := make([]*ssu2TransportSession, 0, len(m.sessionsByID))
	seen := make(map[*ssu2TransportSession]struct{}, len(m.sessionsByID))
	for _, session := range m.sessionsByID {
		if _, dup := seen[session]; !dup {
			seen[session] = struct{}{}
			sessions = append(sessions, session)
		}
	}
	for _, session := range sessions {
		m.removeSessionLocked(session)
	}
	clear(m.newTokens)
	conn := m.conn
	m.mu.Unlock()
	for _, pending := range outbounds {
		pending.releaseSensitive()
	}
	for _, session := range sessions {
		session.ReleaseSensitive()
	}
	if dropper, ok := conn.(interface{ DropAllPeers() }); ok {
		dropper.DropAllPeers()
	}
	return len(sessions)
}

func (m *SSU2Manager) sendSessionTermination(session *ssu2TransportSession, conn UDPSocket, remote netip.AddrPort) {
	if session == nil || conn == nil || !remote.IsValid() {
		return
	}
	session.lifetimeMu.RLock()
	session.packetMu.Lock()
	session.sendMu.Lock()
	var wire [dataplanessu2.ShortHeaderLen + 12 + dataplanessu2.PacketTagLen]byte
	var packet []byte
	if !session.closing && session.send != nil && session.nextPacket != 0 {
		// SSU2 Termination block: type=6, len=9 (8B valid data count + 1B reason=0 normal close).
		var term = [12]byte{dataplanessu2.BlockTermination, 0, 9}
		if sealed, err := session.send.SealDataToUnlocked(wire[:], ssu2DataHeader(session.sendID, session.nextPacket, false), term[:]); err == nil {
			session.nextPacket++
			packet = sealed
		}
	}
	session.sendMu.Unlock()
	session.packetMu.Unlock()
	session.lifetimeMu.RUnlock()
	if len(packet) > 0 {
		_, _ = conn.WriteToUDP(packet, net.UDPAddrFromAddrPort(remote))
	}
}

// Send consumes an installed authenticated session without initiating setup.
func (m *SSU2Manager) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return sendPreparedSession(ctx, m, peer, message)
}

// +checklocks:m.mu
func (m *SSU2Manager) publishRuntimeLocked() {
	var ctxDone <-chan struct{}
	if m.ctx != nil {
		ctxDone = m.ctx.Done()
	}
	m.runtime.Store(&ssu2Runtime{
		bindings:          m.bindings,
		ctx:               m.ctx,
		ctxDone:           ctxDone,
		conn:              m.conn,
		batchConn:         m.batchConn,
		dispatchQueues:    m.dispatchQueues,
		dispatchFree:      m.dispatchFree,
		egressFree:        m.egressFree,
		egressQueue:       m.egressQueue,
		bulkEgressPermits: m.bulkEgressPermits,
		ackQueue:          m.ackQueue,
	})
}

func (m *SSU2Manager) runtimeRunning(rt *ssu2Runtime) bool {
	return rt != nil && !m.closing.Load() && rt.ctx != nil && rt.ctx.Err() == nil
}

// +checklocksread:m.mu
func (m *SSU2Manager) runningLocked() bool {
	return m.started && !m.closed && m.ctx != nil && m.ctx.Err() == nil
}

// +checklocksexclude:m.mu
func (m *SSU2Manager) currentBindings() TransportBindings {
	if rt := m.runtime.Load(); rt != nil {
		return rt.bindings
	}
	m.mu.RLock()
	bindings := m.bindings
	m.mu.RUnlock()
	return bindings
}

// +checklocksexclude:m.mu
func (m *SSU2Manager) currentContext() context.Context {
	if rt := m.runtime.Load(); rt != nil {
		return rt.ctx
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	return ctx
}

func (m *SSU2Manager) contextDone() <-chan struct{} {
	if rt := m.runtime.Load(); rt != nil {
		if rt.ctx == nil {
			return closedSSU2Context
		}
		return rt.ctxDone
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	if ctx == nil {
		return closedSSU2Context
	}
	return ctx.Done()
}

var closedSSU2Context = func() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}()

func (m *SSU2Manager) contextErr() error {
	if rt := m.runtime.Load(); rt != nil {
		if rt.ctx == nil {
			return ErrSSU2Session
		}
		if err := rt.ctx.Err(); err != nil {
			return err
		}
		if m.closing.Load() {
			return ErrSSU2Session
		}
		return nil
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	if ctx == nil {
		return ErrSSU2Session
	}
	return ctx.Err()
}

// IOStats reports SSU2 vector socket activity. These counters are updated only
// at the read and write vector boundaries.
func (m *SSU2Manager) IOStats() IOStats {
	if m == nil {
		return IOStats{}
	}
	return m.ioStats.snapshot()
}

func (m *SSU2Manager) recordSSU2Error(err error) {
	m.mu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.mu.Unlock()
}

func (m *SSU2Manager) now() time.Time {
	if rt := m.runtime.Load(); rt != nil {
		return rt.bindings.Clock.Now()
	}
	return m.currentBindings().Clock.Now()
}

// +checklocksread:m.mu
func (m *SSU2Manager) nowLocked() time.Time {
	if m.bindings.Clock != nil {
		return m.bindings.Clock.Now()
	}
	return time.Now()
}

func ssu2SessionPacketSize(session *ssu2TransportSession) int {
	if session == nil {
		return ssu2MinimumIPv4PacketSize
	}
	mtu := cmp.Or(int(session.mtu.Load()), ssu2MinimumNetworkMTU)
	return ssu2RemotePacketSizeForMTU(session.remoteAddr(), mtu)
}

func ssu2RemotePacketSize(remote net.Addr) int {
	return ssu2RemotePacketSizeForMTU(remote, ssu2MinimumNetworkMTU)
}

func ssu2RemotePacketSizeForMTU(remote net.Addr, mtu int) int {
	if mtu <= 0 {
		mtu = ssu2MaximumNetworkMTU
	}
	mtu = min(max(mtu, ssu2MinimumNetworkMTU), ssu2MaximumNetworkMTU)
	if endpoint, ok := addrPortKey(remote); ok && endpoint.Addr().Is6() {
		return mtu - 40 - 8
	}
	return mtu - 20 - 8
}

func ssu2NetworkPacketSize(remote net.Addr, udpPayload int) int {
	if endpoint, ok := addrPortKey(remote); ok && endpoint.Addr().Is6() {
		return udpPayload + 40 + 8
	}
	return udpPayload + 20 + 8
}

func (m *SSU2Manager) selectSSU2Address(info foundation.NetworkDatabaseRouterInfo) (ssu2PeerAddress, error) {
	m.mu.RLock()
	conn := m.conn
	m.mu.RUnlock()
	available := ssu2IPv6Available(conn)
	m.ipv6Available.Store(available)
	return selectSSU2AddressForNetwork(info, available, m.addressPolicy)
}

func ssu2IPv6Available(conn UDPSocket) bool {
	if conn == nil {
		return false
	}
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local.IP.To4() != nil {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr()
			if ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
				return true
			}
		}
	}
	return false
}

func (m *SSU2Manager) ssu2LargeMTU(remote net.Addr, advertised int) int {
	large := ssu2MaximumNetworkMTU
	if advertised > ssu2MinimumNetworkMTU {
		large = min(large, advertised)
	}
	endpoint, _ := addrPortKey(remote)
	m.mu.RLock()
	conn := m.conn
	m.mu.RUnlock()
	if local := ssu2LocalMTU(conn, endpoint.Addr().Is6()); local != 0 {
		large = min(large, local)
	}
	return min(max(large, ssu2MinimumNetworkMTU), ssu2MaximumNetworkMTU)
}

func ssu2LocalMTU(conn UDPSocket, ipv6 bool) int {
	if conn == nil {
		return 0
	}
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return 0
	}
	bound, _ := netip.AddrFromSlice(local.IP)
	if bound.IsValid() {
		bound = bound.Unmap()
	}
	best := 0
	interfaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 || networkInterface.MTU < ssu2MinimumNetworkMTU {
			continue
		}
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr().Unmap()
			if ip.Is6() != ipv6 {
				continue
			}
			if bound.IsValid() && !bound.IsUnspecified() && ip != bound {
				continue
			}
			best = max(best, min(networkInterface.MTU, ssu2MaximumNetworkMTU))
		}
	}
	return best
}

func ssu2AdvertisedMTU(info foundation.NetworkDatabaseRouterInfo, remote net.Addr) int {
	endpoint, ok := addrPortKey(remote)
	if !ok {
		return 0
	}
	addresses := info.Addresses()
	for {
		address, next, err := addresses.Next()
		if err != nil || !next {
			return 0
		}
		if !bytes.Equal(address.TransportStyle, []byte("SSU")) && !bytes.Equal(address.TransportStyle, []byte("SSU2")) {
			continue
		}
		if mtu, matched := ssu2AddressMTUForEndpoint(address, endpoint.Addr()); matched {
			return mtu
		}
	}
}

func ssu2AddressMTUForEndpoint(address foundation.NetworkDatabaseRouterAddress, target netip.Addr) (int, bool) {
	var host, version string
	mtu := 0
	options := address.Options.Iterator()
	for {
		name, value, next, err := options.Next()
		if err != nil || !next {
			break
		}
		switch string(name) {
		case "host":
			host = string(value)
		case "mtu":
			mtu, _ = strconv.Atoi(string(value))
		case "v":
			version = string(value)
		}
	}
	if !supportsSSU2Version(version) {
		return 0, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Unmap() != target.Unmap() {
		return 0, false
	}
	if mtu <= 0 {
		return 0, true
	}
	return min(max(mtu, ssu2MinimumNetworkMTU), ssu2MaximumNetworkMTU), true
}

func selectSSU2Address(info foundation.NetworkDatabaseRouterInfo) (ssu2PeerAddress, error) {
	return selectSSU2AddressForNetwork(info, true, dialAnyAddress)
}

// selectSSU2AddressForNetwork picks a direct SSU2 address whose host policy
// admits.
func selectSSU2AddressForNetwork(info foundation.NetworkDatabaseRouterInfo, allowIPv6 bool, policy dialAddressPolicy) (ssu2PeerAddress, error) {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil {
			return ssu2PeerAddress{}, err
		}
		if !ok {
			return ssu2PeerAddress{}, ErrSSU2Peer
		}
		if !bytes.Equal(address.TransportStyle, []byte("SSU")) && !bytes.Equal(address.TransportStyle, []byte("SSU2")) {
			continue
		}
		var host, port, mtu, caps, static, intro, version string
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
			case "mtu":
				mtu = string(value)
			case "caps":
				caps = string(value)
			case "s":
				static = string(value)
			case "i":
				intro = string(value)
			case "v":
				version = string(value)
			}
		}
		portNumber, err := strconv.ParseUint(port, 10, 16)
		ip, ipErr := netip.ParseAddr(host)
		invalidEndpoint := err != nil || ipErr != nil || portNumber == 0 || !policy.allows(ip)
		if invalidEndpoint || !supportsSSU2Version(version) {
			continue
		}
		if !allowIPv6 && ip.Is6() {
			continue
		}
		staticKey, staticErr := foundation.DecodeI2PBase64([]byte(static))
		introKey, introErr := foundation.DecodeI2PBase64([]byte(intro))
		if staticErr != nil || introErr != nil || len(staticKey) != 32 || len(introKey) != 32 {
			continue
		}
		var selected ssu2PeerAddress
		selected.host, selected.port = host, uint16(portNumber)
		selected.introducer = strings.ContainsRune(caps, 'C')
		if advertisedMTU, mtuErr := strconv.Atoi(mtu); mtuErr == nil {
			selected.mtu = min(max(advertisedMTU, ssu2MinimumNetworkMTU), ssu2MaximumNetworkMTU)
		}
		copy(selected.static[:], staticKey)
		copy(selected.intro[:], introKey)
		return selected, nil
	}
}

func supportsSSU2Version(version string) bool {
	for part := range strings.SplitSeq(version, ",") {
		if part == "2" {
			return true
		}
	}
	return false
}

func addrPortKey(remote net.Addr) (netip.AddrPort, bool) {
	endpoint, ok := remote.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		return netip.AddrPort{}, false
	}
	addr := endpoint.AddrPort()
	if !addr.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), true
}

func sameUDPAddress(expected, actual net.Addr) bool {
	left, leftOK := addrPortKey(expected)
	right, rightOK := addrPortKey(actual)
	return leftOK && rightOK && left == right
}

func cloneUDPAddress(remote net.Addr) net.Addr {
	endpoint, ok := addrPortKey(remote)
	if !ok {
		return remote
	}
	return net.UDPAddrFromAddrPort(endpoint)
}

func randomConnectionIDs() (uint64, uint64, error) {
	left, err := randomUint64()
	if err != nil {
		return 0, 0, err
	}
	for right := uint64(0); right == 0 || right == left; {
		right, err = randomUint64()
		if err != nil {
			return 0, 0, err
		}
		if left != 0 && right != 0 && right != left {
			return left, right, nil
		}
	}
	return 0, 0, ErrSSU2Session
}

func randomPacketNumber() (uint32, error) {
	var bytes [4]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(bytes[:]), nil
}

func randomUint64() (uint64, error) {
	var bytes [8]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(bytes[:]), nil
}
