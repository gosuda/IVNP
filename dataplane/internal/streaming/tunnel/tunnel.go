package streamingtunnel

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/interfaces/stream"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

type Packet = dataplanestreaming.Packet

const (
	HeaderLen       = dataplanestreaming.HeaderLen
	MaxPacketSize   = dataplanestreaming.MaxPacketSize
	InitialWindow   = dataplanestreaming.InitialWindow
	MaxWindow       = dataplanestreaming.MaxWindow
	FlagSynchronize = dataplanestreaming.FlagSynchronize
	FlagClose       = dataplanestreaming.FlagClose
	FlagReset       = dataplanestreaming.FlagReset
	FlagNoACK       = dataplanestreaming.FlagNoACK
)
const (
	// ProtocolStreaming is the I2CP protocol number for streaming packets (6).
	ProtocolStreaming uint8 = 6
	// ProtocolDirectControl is the private-use I2CP protocol number (240) for
	// bound PathDirectFirst direct-connect coordination messages.
	ProtocolDirectControl uint8 = 240

	DefaultTunnelAcceptQueue  = 64
	DefaultTunnelReadQueue    = 256
	DefaultTunnelSendQueue    = 128
	DefaultRetransmitAfter    = dataplanestreaming.InitialRTO
	DefaultTunnelRetries      = 8
	DefaultHandshakeTimeout   = 45 * time.Second
	gracefulDisconnectTimeout = 5 * time.Minute
	localMaxPayloadSize       = MaxPacketSize - HeaderLen
	defaultPeerMaxPayloadSize = 1730
	minPeerMaxPayloadSize     = 512
	tunnelRetryUpdateIdle     = false
	tunnelRetryUpdatePending  = true
	tunnelCompletionIdle      = false
	tunnelCompletionInUse     = true
	// maxInboundStreamsPerPeer bounds the live inbound streams one remote
	// destination can hold. Each stream may buffer about 1.18 MB (read queue
	// plus reorder window), so the cap also bounds per-peer buffered bytes.
	maxInboundStreamsPerPeer = 32
	// silentHandshakeEvidenceRetries counts the initial SYN send, so 2 means
	// at least one retransmit also went unanswered when the caller leaves.
	silentHandshakeEvidenceRetries = 2
	// maxInboundSYNPrep bounds concurrent PrepareHandshake calls so inbound
	// SYN bursts cannot stall the authenticated delivery worker. When every
	// slot is held, a new SYN evicts the oldest pending preparation, so peers
	// whose route preparation stalls cannot keep the slots for the whole
	// handshake timeout.
	maxInboundSYNPrep = 8
	// maxInboundSYNPrepPerPeer bounds the slots one remote destination can hold.
	maxInboundSYNPrepPerPeer = 2
	// maxInboundSYNPrepRunning bounds preparation goroutines, including evicted
	// ones that have not yet observed cancellation.
	maxInboundSYNPrepRunning = 2 * maxInboundSYNPrep

	pendingInitialCap   = 16
	reorderedInitialCap = 16
	readRingInitialCap  = 8

	// monoNanoOrigin offsets epoch-relative monotonic timestamps so valid
	// timestamps remain strictly positive even for historical test offsets,
	// reserving 0 as the unset sentinel.
	monoNanoOrigin = int64(365 * 24 * time.Hour)
)

const (
	FlagSignatureIncluded = 0x0008
	FlagFromIncluded      = 0x0020
	FlagDelayRequested    = 0x0040
	FlagMaxPacketSize     = 0x0080
	FlagOfflineSignature  = 0x0800
	streamingKnownFlags   = FlagSynchronize | FlagClose | FlagReset | FlagSignatureIncluded | FlagFromIncluded | FlagDelayRequested | FlagMaxPacketSize | FlagNoACK | FlagOfflineSignature
)

var (
	ErrTunnelSender       = errors.New("streaming: missing tunnel sender")
	ErrTunnelAddress      = errors.New("streaming: invalid I2P stream address")
	ErrTunnelProtocol     = errors.New("streaming: invalid tunnel delivery protocol")
	ErrTunnelDestination  = errors.New("streaming: delivery addressed to another destination")
	ErrTunnelIdentity     = errors.New("streaming: invalid local or peer destination")
	ErrTunnelSignature    = errors.New("streaming: invalid streaming control signature")
	ErrTunnelPacket       = errors.New("streaming: invalid tunnel streaming packet")
	ErrTunnelBackpressure = errors.New("streaming: connection receive queue is full")
	ErrTunnelReset        = errors.New("streaming: peer reset the connection")
)

type Delivery = destination.Delivery

// TunnelSender wraps and delivers Streaming payloads through outbound tunnels.
type TunnelSender interface {
	SendTunnel(context.Context, Delivery) error
}

// HandshakeFeedback pins SYN sends to the route observed by its terminal
// feedback. Caller cancellation invokes neither terminal method.
type HandshakeFeedback interface {
	TunnelSender
	Established()
	NoResponse()
}

// HandshakePathProvider is an optional interface implemented by HandshakeFeedback
// instances that report whether the route is direct (0-hop) or relayed.
type HandshakePathProvider interface {
	ConnectionPath() destination.ConnectionPath
}

// CancelableHandshakeFeedback is an optional interface implemented by probe
// HandshakeFeedback instances that hold transient probe routes requiring
// cleanup when a handshake is cancelled or loses a Happy Eyeballs race.
type CancelableHandshakeFeedback interface {
	Cancel()
}

// DirectFallbackPlan describes a two-leg Happy Eyeballs dial plan returned by
// DirectFallbackDialer. Primary is dialed at t=0; Fallback starts after
// FallbackDelay (or immediately if Primary fails synchronously). A nil Fallback
// runs Primary as a standard single-leg dial.
type DirectFallbackPlan struct {
	Primary       HandshakeFeedback
	Fallback      HandshakeFeedback
	FallbackDelay time.Duration
}

// DirectFallbackDialer is an optional capability interface on HandshakeObserver
// that supplies primary (direct 0-hop) and fallback (relayed) probe routes for
// Happy Eyeballs racing within a single streaming dial.
type DirectFallbackDialer interface {
	PrepareDirectFallback(context.Context, foundation.Hash) (DirectFallbackPlan, error)
}

// HandshakeObserver prepares the first-stream route in the dial goroutine,
// before a delivery worker admits the SYN. Established streams use Sender.
type HandshakeObserver interface {
	PrepareHandshake(context.Context, foundation.Hash) (HandshakeFeedback, error)
}

// FastHandshakeObserver is an optional capability on HandshakeObserver that
// returns a HandshakeFeedback without blocking when a confirmed, usable route
// to remote is already installed.
type FastHandshakeObserver interface {
	TryPreparedHandshake(remote foundation.Hash) (HandshakeFeedback, bool)
}

// SilentRouteRotator is an optional capability on HandshakeFeedback that
// retires the currently pinned route after consecutive unanswered SYN
// retransmissions so subsequent retries resolve another outbound circuit or
// remote inbound lease within the same Dial call.
type SilentRouteRotator interface {
	RotateSilent()
}

// InboundHandshakeObserver is an optional capability on HandshakeObserver that
// receives the authenticated InboundNetwork on which an inbound SYN arrived.
type InboundHandshakeObserver interface {
	PrepareInboundHandshake(ctx context.Context, remote foundation.Hash, inboundNetwork string) (HandshakeFeedback, error)
}

// RouteFailureObserver lets an established stream notify its sender after
// consecutive unanswered RTO retransmissions so the control plane can rotate
// away from a silently broken outbound circuit or retired remote inbound lease.
type RouteFailureObserver interface {
	ReportRouteSilent(foundation.Hash)
}

// RouteTelemetryObserver receives strictly non-blocking dataplane observations
// for control-plane route policy evaluation and responder return-path switching.
// Implementations must never block or acquire locks that call back into TunnelNetwork.
type RouteTelemetryObserver interface {
	ObserveRouteRTT(remote foundation.Hash, network string, rtt time.Duration)
	ObserveRoutePacketOutcome(remote foundation.Hash, network string, sent, retransmitted uint64)
	ObserveInboundNetwork(remote foundation.Hash, inboundNetwork string, current bool)
}

// MultiLegDial describes one scheduled SYN leg inside a single-tunnelConn
// multi-leg dial race (sharing one ReceiveStreamID across all legs).
type MultiLegDial struct {
	Network  string
	Feedback HandshakeFeedback
	After    time.Duration
}

// MultiLegPlan schedules one or more SYN legs sharing a single local stream ID.
type MultiLegPlan struct {
	Legs            []MultiLegDial
	FastFailAdvance bool
}

// MultiLegDialer is an optional capability interface on HandshakeObserver for
// single-tunnelConn multi-leg dial racing across leases or MigrationDomain networks.
type MultiLegDialer interface {
	PrepareMultiLeg(ctx context.Context, remote foundation.Hash, pinnedNetwork string) (MultiLegPlan, error)
}

// StreamingProfile tunes wire-compatible I2P Streaming (protocol 6) parameters
// such as advertised MSS, congestion window bounds, queue depths, and ACK
// coalescing. The zero value preserves conservative public I2P defaults.
type StreamingProfile struct {
	MaxPacketSize       int
	ReadQueue           int
	SendQueue           int
	DelayedACKPackets   int
	MaxRetries          int
	DelayedACKTimeout   time.Duration
	InitialRTO          time.Duration
	MinRTO              time.Duration
	InitialWindow       uint16
	MaxWindow           uint16
	DisableMinPaceFloor bool
	GentleBackoff       bool
	SoftBackpressure    bool
	WideRTOMargin       bool
	PipelinedWrite      bool
	Cubic               bool
}

// DedicatedStreamingProfile returns the high-throughput, wire-compatible
// Streaming profile used by dedicated IVNP networks. Peers advertising a
// smaller FlagMaxPacketSize automatically negotiate down to min(local, peer).
func DedicatedStreamingProfile() StreamingProfile {
	return StreamingProfile{
		MaxPacketSize:       dataplanestreaming.MaxExtendedPacketSize,
		InitialWindow:       32,
		MaxWindow:           512,
		ReadQueue:           1024,
		SendQueue:           512,
		DelayedACKPackets:   8,
		DelayedACKTimeout:   2 * time.Millisecond,
		DisableMinPaceFloor: true,
		GentleBackoff:       true,
		InitialRTO:          1500 * time.Millisecond,
		MinRTO:              50 * time.Millisecond,
		MaxRetries:          10,
		SoftBackpressure:    true,
		WideRTOMargin:       true,
		PipelinedWrite:      true,
		Cubic:               true,
	}
}

// TunnelNetworkConfig configures a local tunnel-backed streaming network.
type TunnelNetworkConfig struct {
	Destination     *foundation.LocalDestination
	Sender          TunnelSender
	AcceptQueue     int
	ReadQueue       int
	RetransmitAfter time.Duration
	MaxRetries      int
	// Nonpositive HandshakeTimeout selects DefaultHandshakeTimeout.
	HandshakeTimeout  time.Duration
	HandshakeObserver HandshakeObserver
	TelemetryObserver RouteTelemetryObserver
	Metrics           *observability.Registry
	NetworkName       string
	Profile           StreamingProfile
}

// TunnelNetwork manages streaming connections routed over I2P tunnels.
//
// Lock hierarchy:
//   - TunnelNetwork.mu and TunnelNetwork.outboundMu are independent and never held
//     while acquiring tunnelConn.mu or tunnelConn.readMu.
//   - Within a tunnelConn: readMu -> mu, and readMu -> readLimit.mu;
//     tunnelConn.mu is never held while acquiring TunnelNetwork.mu,
//     TunnelNetwork.outboundMu, readLimit.mu, or writeLimit.mu.
type TunnelNetwork struct {
	// Pointer-bearing fields grouped first to minimize GC ptrSpan.
	localIdentity        foundation.Identity
	completionPool       sync.Pool
	localRaw             []byte
	offlineAuthorization []byte
	ackDeliveryQueues    []chan sendRequest
	deliveryQueues       []chan sendRequest
	epoch                time.Time
	sender               TunnelSender
	handshakeObserver    HandshakeObserver
	routeFailureObserver RouteFailureObserver
	telemetryObserver    RouteTelemetryObserver
	ctx                  context.Context
	localB32             string
	networkName          string
	sign                 func([]byte) ([]byte, error)
	cancel               context.CancelFunc
	metrics              *observability.Registry
	done                 chan struct{}
	outbound             chan sendRequest
	bulkOutboundPermits  chan struct{}
	retryUpdates         chan *tunnelConn
	cleanup              chan struct{}
	// +checklocks:mu
	listeners map[uint16]*tunnelListener
	// +checklocks:mu
	byID map[uint32]*tunnelConn
	// +checklocks:mu
	outboundPorts map[uint16]int
	// +checklocks:mu
	inboundPorts map[uint16]int
	// inboundPeers counts registered inbound streams per remote destination.
	// +checklocks:mu
	inboundPeers map[foundation.Hash]int
	// +checklocks:mu
	inbound map[inboundKey]*tunnelConn
	// +checklocks:mu
	synPending map[inboundKey]*inboundSYNPrep
	// +checklocks:mu
	synPeerPending map[foundation.Hash]int

	// Non-pointer scalar fields below this line (not scanned by GC).
	localHash          foundation.Hash
	mu                 sync.RWMutex
	outboundMu         sync.RWMutex
	localSignatureSize int
	acceptCapacity     int
	readCapacity       int
	retransmit         time.Duration
	maxRetries         int
	handshakeTimeout   time.Duration
	maxPacketSize      int
	delayedACKPackets  int
	delayedACKTimeout  time.Duration
	minRTO             time.Duration
	// +checklocks:mu
	synRunning int
	// +checklocks:mu
	synOrder            uint64
	wg                  sync.WaitGroup
	closeOnce           sync.Once
	idSeq               atomic.Uint32
	initialWindow       uint16
	maxWindow           uint16
	disableMinPaceFloor bool
	gentleBackoff       bool
	softBackpressure    bool
	wideRTOMargin       bool
	pipelinedWrite      bool
	cubic               bool
	// +checklocks:mu
	closed bool
}

// NetworkStats holds connection count and aggregate flow-control metrics.
type NetworkStats struct {
	Connections        int
	PendingPackets     int
	CongestionWindow   uint64
	SlowStartThreshold uint64
}

type inboundKey struct {
	from foundation.Hash
	id   uint32
}

// inboundSYNPrep is one admitted inbound SYN whose route preparation runs off
// the delivery worker. order records admission order for eviction.
type inboundSYNPrep struct {
	order  uint64
	cancel context.CancelFunc
}

// NewTunnelNetwork creates a TunnelNetwork with the given configuration.
func NewTunnelNetwork(config TunnelNetworkConfig) (*TunnelNetwork, error) {
	if config.Sender == nil {
		return nil, ErrTunnelSender
	}
	if config.Destination == nil {
		return nil, ErrTunnelIdentity
	}
	identity, err := config.Destination.Identity()
	if err != nil {
		return nil, ErrTunnelIdentity
	}
	if identity.CryptoKeyType() != foundation.CryptoElGamal {
		return nil, ErrTunnelIdentity
	}
	raw, localHash, sign := identity.Bytes(), config.Destination.Hash(), config.Destination.Sign
	signingType := identity.SigningKeyType()
	var offlineAuthorization []byte
	if offline, ok := config.Destination.OfflineSignature(); ok {
		offlineAuthorization = make([]byte, offline.SignedContentLen()+len(offline.Signature))
		written, err := offline.MarshalSignedContentTo(offlineAuthorization)
		if err != nil {
			return nil, ErrTunnelIdentity
		}
		copy(offlineAuthorization[written:], offline.Signature)
		signingType = offline.Type
	}
	localSignatureSize, ok := signingType.SignatureLen()
	if !ok {
		return nil, ErrTunnelIdentity
	}
	profile := config.Profile
	maxPacketSize := profile.MaxPacketSize
	if maxPacketSize <= 0 {
		maxPacketSize = MaxPacketSize
	}
	if maxPacketSize < HeaderLen+minPeerMaxPayloadSize {
		maxPacketSize = HeaderLen + minPeerMaxPayloadSize
	} else if maxPacketSize > dataplanestreaming.MaxExtendedPacketSize {
		maxPacketSize = dataplanestreaming.MaxExtendedPacketSize
	}
	initialWindow := cmp.Or(profile.InitialWindow, InitialWindow)
	maxWindow := cmp.Or(profile.MaxWindow, MaxWindow)
	initialWindow = min(initialWindow, maxWindow)
	delayedACKPackets := max(1, profile.DelayedACKPackets)
	delayedACKTimeout := profile.DelayedACKTimeout
	if delayedACKPackets > 1 && delayedACKTimeout <= 0 {
		delayedACKTimeout = 2 * time.Millisecond
	}
	minRTO := profile.MinRTO
	if minRTO <= 0 {
		minRTO = dataplanestreaming.MinRTO
	}
	sendQueue := profile.SendQueue
	if sendQueue <= 0 {
		sendQueue = DefaultTunnelSendQueue
	}
	if config.AcceptQueue <= 0 {
		config.AcceptQueue = DefaultTunnelAcceptQueue
	}
	if config.ReadQueue <= 0 {
		if profile.ReadQueue > 0 {
			config.ReadQueue = profile.ReadQueue
		} else {
			config.ReadQueue = DefaultTunnelReadQueue
		}
	}
	if config.RetransmitAfter <= 0 {
		if profile.InitialRTO > 0 {
			config.RetransmitAfter = profile.InitialRTO
		} else {
			config.RetransmitAfter = DefaultRetransmitAfter
		}
	}
	if config.MaxRetries <= 0 {
		if profile.MaxRetries > 0 {
			config.MaxRetries = profile.MaxRetries
		} else {
			config.MaxRetries = DefaultTunnelRetries
		}
	}
	if config.HandshakeTimeout <= 0 {
		config.HandshakeTimeout = DefaultHandshakeTimeout
	}
	lifetime, cancel := context.WithCancel(context.Background())
	deliveryWorkers := parallelism.Workers(sendQueue)
	// All sends to one peer hash to one delivery shard; give every shard
	// at least sendQueue depth so single-peer bursts do not drop on high-core hosts.
	deliveryCapacity := sendQueue
	if profile.SendQueue > 0 {
		deliveryCapacity = max(sendQueue, 1024)
	}
	var routeFailureObserver RouteFailureObserver
	if observer, ok := config.Sender.(RouteFailureObserver); ok {
		routeFailureObserver = observer
	} else if observer, ok := config.HandshakeObserver.(RouteFailureObserver); ok {
		routeFailureObserver = observer
	}
	telemetryObserver := config.TelemetryObserver
	if telemetryObserver == nil {
		if observer, ok := config.Sender.(RouteTelemetryObserver); ok {
			telemetryObserver = observer
		} else if observer, ok := config.HandshakeObserver.(RouteTelemetryObserver); ok {
			telemetryObserver = observer
		}
	}
	network := &TunnelNetwork{
		epoch:                time.Now(),
		localHash:            localHash,
		localIdentity:        identity,
		localRaw:             raw,
		localB32:             hashB32(localHash),
		sign:                 sign,
		localSignatureSize:   localSignatureSize,
		offlineAuthorization: offlineAuthorization,
		sender:               config.Sender,
		acceptCapacity:       config.AcceptQueue,
		readCapacity:         config.ReadQueue,
		retransmit:           config.RetransmitAfter,
		maxRetries:           config.MaxRetries,
		handshakeTimeout:     config.HandshakeTimeout,
		handshakeObserver:    config.HandshakeObserver,
		routeFailureObserver: routeFailureObserver,
		telemetryObserver:    telemetryObserver,
		metrics:              config.Metrics,
		networkName:          config.NetworkName,
		maxPacketSize:        maxPacketSize,
		initialWindow:        initialWindow,
		maxWindow:            maxWindow,
		delayedACKPackets:    delayedACKPackets,
		delayedACKTimeout:    delayedACKTimeout,
		disableMinPaceFloor:  profile.DisableMinPaceFloor,
		gentleBackoff:        profile.GentleBackoff,
		minRTO:               minRTO,
		softBackpressure:     profile.SoftBackpressure,
		wideRTOMargin:        profile.WideRTOMargin,
		pipelinedWrite:       profile.PipelinedWrite,
		cubic:                profile.Cubic,
		listeners:            make(map[uint16]*tunnelListener),
		byID:                 make(map[uint32]*tunnelConn),
		outboundPorts:        make(map[uint16]int),
		inboundPorts:         make(map[uint16]int),
		inboundPeers:         make(map[foundation.Hash]int),
		inbound:              make(map[inboundKey]*tunnelConn),
		synPending:           make(map[inboundKey]*inboundSYNPrep),
		synPeerPending:       make(map[foundation.Hash]int),
		ctx:                  lifetime,
		cancel:               cancel,
		done:                 make(chan struct{}),
		outbound:             make(chan sendRequest, sendQueue),
		bulkOutboundPermits:  make(chan struct{}, max(1, sendQueue-streamingControlReserve(sendQueue))),
		retryUpdates:         make(chan *tunnelConn, sendQueue),
		cleanup:              make(chan struct{}, 1),
		ackDeliveryQueues:    make([]chan sendRequest, deliveryWorkers),
		deliveryQueues:       make([]chan sendRequest, deliveryWorkers),
	}
	network.wg.Add(1 + deliveryWorkers)
	for index := range network.deliveryQueues {
		network.ackDeliveryQueues[index] = make(chan sendRequest, deliveryCapacity)
		network.deliveryQueues[index] = make(chan sendRequest, deliveryCapacity)
		go network.deliveryWorker(network.ackDeliveryQueues[index], network.deliveryQueues[index])
	}
	go network.maintain()
	return network, nil
}

// now returns a strictly positive monotonic timestamp in nanoseconds relative
// to this network's epoch (preserving synctest and DST virtual clocks).
func (n *TunnelNetwork) now() int64 {
	return n.monoNano(time.Now())
}

func (n *TunnelNetwork) monoNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	if n != nil && !n.epoch.IsZero() {
		return monoNanoOrigin + int64(t.Sub(n.epoch))
	}
	return t.UnixNano()
}

// Stats snapshots live connection and congestion state without exposing
// connection objects or payload buffers.
func (n *TunnelNetwork) Stats() NetworkStats {
	if n == nil {
		return NetworkStats{}
	}
	n.mu.RLock()
	connections := make([]*tunnelConn, 0, len(n.byID))
	for _, connection := range n.byID {
		connections = append(connections, connection)
	}
	n.mu.RUnlock()

	stats := NetworkStats{Connections: len(connections)}
	for _, connection := range connections {
		connection.mu.Lock()
		stats.PendingPackets += int(connection.pendingCount)
		stats.CongestionWindow += uint64(connection.congestion.Window())
		stats.SlowStartThreshold += uint64(connection.congestion.SlowStartThreshold())
		connection.mu.Unlock()
	}
	return stats
}

// B32 returns this endpoint's canonical b32.i2p host name.
func (n *TunnelNetwork) B32() string { return n.localB32 }

// Destination returns the canonical public Destination encoding.
func (n *TunnelNetwork) Destination() []byte {
	if n == nil {
		return nil
	}
	return []byte(foundation.EncodeI2PBase64(n.localRaw))
}

// DialI2P opens an authenticated Streaming connection with an ephemeral local
// virtual port. address must be a b32 hostname or an I2P-base64 Destination
// followed by a virtual I2P port.
func (n *TunnelNetwork) DialI2P(ctx context.Context, address string) (net.Conn, error) {
	return n.DialI2PFromPort(ctx, address, 0)
}

// DialI2PFromPort opens an authenticated Streaming connection using localPort.
// A zero localPort selects a cryptographically-random ephemeral virtual port.
func (n *TunnelNetwork) DialI2PFromPort(ctx context.Context, address string, localPort uint16) (_ net.Conn, err error) {
	return n.dialStream(ctx, address, localPort, false, "")
}

func (n *TunnelNetwork) DialStream(ctx context.Context, address string, localPort uint16) (net.Conn, error) {
	return n.dialStream(ctx, address, localPort, true, "")
}

// DialPinned opens an authenticated Streaming connection pinned strictly to
// pinnedNetwork (when non-empty), bypassing cross-network migration for that stream.
func (n *TunnelNetwork) DialPinned(ctx context.Context, address string, localPort uint16, pinnedNetwork string, exclusive bool) (net.Conn, error) {
	return n.dialStream(ctx, address, localPort, exclusive, pinnedNetwork)
}

// NotifyPathMigrated notifies active non-pinned connections to remote that the
// active path switched to (network, path), opening a brief reordering grace
// window to suppress spurious fast-recovery cwnd collapse and softening RTO
// variance for rapid adaptation.
//
// +checklocksexclude:n.mu
func (n *TunnelNetwork) NotifyPathMigrated(remote foundation.Hash, network string, path destination.ConnectionPath) {
	if n == nil || remote == (foundation.Hash{}) {
		return
	}
	n.mu.RLock()
	var matched []*tunnelConn
	for _, conn := range n.byID {
		networkMatches := network == "" || conn.cold.pinnedNetwork == ""
		if conn.peer == remote && networkMatches && !conn.isDone() {
			matched = append(matched, conn)
		}
	}
	n.mu.RUnlock()
	if len(matched) == 0 {
		return
	}
	now := n.now()
	for _, conn := range matched {
		conn.mu.Lock()
		if !conn.isDoneLocked() {
			srtt := conn.rto.SRTT()
			grace := 500 * time.Millisecond
			if srtt > 0 {
				grace = min(max(2*srtt, 250*time.Millisecond), 2*time.Second)
			}
			conn.migrationGraceUntil.Store(now + int64(grace))
			conn.rto.SoftenForMigration()
			conn.inRecovery = false
			if network != "" {
				conn.setActiveNetwork(network)
			}
			if path != destination.ConnectionPathUnknown {
				conn.path.Store(uint32(path))
			}
			conn.cold.migrations.Add(1)
		}
		conn.mu.Unlock()
	}
}

const defaultDirectFallbackDelay = 250 * time.Millisecond

func feedbackConnectionPath(feedback HandshakeFeedback) destination.ConnectionPath {
	if provider, ok := feedback.(HandshakePathProvider); ok {
		return provider.ConnectionPath()
	}
	return destination.ConnectionPathUnknown
}

func cancelHandshakeFeedback(feedback HandshakeFeedback) {
	if cancelable, ok := feedback.(CancelableHandshakeFeedback); ok {
		cancelable.Cancel()
	}
}

type raceHandshakeFeedback struct {
	inner          HandshakeFeedback
	claimed        *atomic.Bool
	won            atomic.Bool
	settled        atomic.Bool
	failOnCancel   atomic.Bool
	noResponseDone atomic.Bool
}

func (f *raceHandshakeFeedback) SendTunnel(ctx context.Context, delivery Delivery) error {
	return f.inner.SendTunnel(ctx, delivery)
}

func (f *raceHandshakeFeedback) Established() {
	if f.settled.Swap(true) {
		return
	}
	if !f.claimed.Swap(true) {
		f.won.Store(true)
		f.inner.Established()
		return
	}
	cancelHandshakeFeedback(f.inner)
}

func (f *raceHandshakeFeedback) NoResponse() {
	if f.settled.Swap(true) {
		return
	}
	if !f.noResponseDone.Swap(true) {
		f.inner.NoResponse()
	}
}

func (f *raceHandshakeFeedback) Cancel() {
	if f.settled.Swap(true) {
		return
	}
	if f.failOnCancel.Load() {
		if !f.noResponseDone.Swap(true) {
			f.inner.NoResponse()
		}
		return
	}
	cancelHandshakeFeedback(f.inner)
}

func (f *raceHandshakeFeedback) forceNoResponse() {
	f.settled.Store(true)
	if !f.noResponseDone.Swap(true) {
		f.inner.NoResponse()
	}
}

func (f *raceHandshakeFeedback) ConnectionPath() destination.ConnectionPath {
	return feedbackConnectionPath(f.inner)
}

type dialLegOutcome struct {
	primary bool
	conn    *tunnelConn
	race    *raceHandshakeFeedback
	err     error
}

func (n *TunnelNetwork) dialStream(ctx context.Context, address string, localPort uint16, exclusive bool, pinnedNetwork string) (net.Conn, error) {
	target, port, err := parsePeerAddress(address)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	handshake, cancel := context.WithTimeout(ctx, n.handshakeTimeout)
	stopNetwork := context.AfterFunc(n.ctx, cancel)
	defer stopNetwork()
	defer cancel()
	if !exclusive {
		localPort = cmp.Or(localPort, n.sharedPort())
	}
	if dialer, ok := n.handshakeObserver.(MultiLegDialer); ok {
		plan, planErr := dialer.PrepareMultiLeg(handshake, target, pinnedNetwork)
		if planErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, planErr
		}
		if len(plan.Legs) > 0 {
			return n.dialMultiLeg(ctx, handshake, target, port, localPort, exclusive, pinnedNetwork, plan)
		}
	}
	if dialer, ok := n.handshakeObserver.(DirectFallbackDialer); ok {
		plan, planErr := dialer.PrepareDirectFallback(handshake, target)
		if planErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, planErr
		}
		if plan.Fallback != nil {
			return n.dialDirectFallback(ctx, handshake, target, port, localPort, exclusive, plan)
		}
		return n.dialLegPinned(ctx, handshake, target, port, localPort, exclusive, pinnedNetwork, plan.Primary)
	}
	var feedback HandshakeFeedback
	if n.handshakeObserver != nil {
		feedback, err = n.handshakeObserver.PrepareHandshake(handshake, target)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
	}
	return n.dialLegPinned(ctx, handshake, target, port, localPort, exclusive, pinnedNetwork, feedback)
}

func (n *TunnelNetwork) dialDirectFallback(
	parentCtx, handshake context.Context,
	target foundation.Hash,
	port, localPort uint16,
	exclusive bool,
	plan DirectFallbackPlan,
) (net.Conn, error) {
	delay := cmp.Or(plan.FallbackDelay, defaultDirectFallbackDelay)
	if exclusive && localPort != 0 {
		return n.dialDirectFallbackSequential(parentCtx, handshake, target, port, localPort, delay, plan)
	}
	raceCtx, raceCancel := context.WithCancel(parentCtx)
	stopNetwork := context.AfterFunc(n.ctx, raceCancel)
	defer stopNetwork()
	defer raceCancel()
	legHandshake := raceCtx
	var cancelDeadline context.CancelFunc
	if deadline, ok := handshake.Deadline(); ok {
		legHandshake, cancelDeadline = context.WithDeadline(raceCtx, deadline)
		defer cancelDeadline()
	}

	var claimed atomic.Bool
	primaryRace := &raceHandshakeFeedback{inner: plan.Primary, claimed: &claimed}
	fallbackRace := &raceHandshakeFeedback{inner: plan.Fallback, claimed: &claimed}
	results := make(chan dialLegOutcome, 2)
	startLeg := func(primary bool, race *raceHandshakeFeedback) {
		go func() {
			conn, err := n.dialLeg(raceCtx, legHandshake, target, port, localPort, exclusive, race)
			results <- dialLegOutcome{primary: primary, conn: conn, race: race, err: err}
		}()
	}

	startLeg(true, primaryRace)
	timer := time.NewTimer(delay)
	defer timer.Stop()

	launchedFallback := false
	var first dialLegOutcome
	select {
	case first = <-results:
		timer.Stop()
		if first.err == nil && first.race.won.Load() {
			fallbackRace.Cancel()
			return first.conn, nil
		}
		if first.conn != nil {
			first.conn.closeApplication()
			first.conn.abort(true)
			first.conn.drainReads()
		}
		if parentCtx.Err() != nil {
			fallbackRace.Cancel()
			return nil, parentCtx.Err()
		}
		// Primary failed before FallbackDelay: start Fallback immediately.
		conn, err := n.dialLeg(parentCtx, handshake, target, port, localPort, exclusive, fallbackRace)
		if err == nil {
			primaryRace.forceNoResponse()
			return conn, nil
		}
		return nil, err
	case <-timer.C:
		launchedFallback = true
		startLeg(false, fallbackRace)
	}

	remaining := 2
	if !launchedFallback {
		remaining = 1
	}
	return n.awaitDirectFallbackRace(parentCtx, results, remaining, raceCancel, primaryRace, fallbackRace)
}

func (n *TunnelNetwork) awaitDirectFallbackRace(
	parentCtx context.Context,
	results <-chan dialLegOutcome,
	remaining int,
	raceCancel context.CancelFunc,
	primaryRace, fallbackRace *raceHandshakeFeedback,
) (net.Conn, error) {
	var primaryErr, fallbackErr error
	var winner *tunnelConn
	var winnerPrimary bool
	for remaining > 0 {
		outcome := <-results
		remaining--
		if outcome.err == nil && outcome.race.won.Load() && winner == nil {
			winner = outcome.conn
			winnerPrimary = outcome.primary
			if !winnerPrimary {
				primaryRace.failOnCancel.Store(true)
			}
			raceCancel()
			continue
		}
		if outcome.conn != nil {
			outcome.conn.closeApplication()
			outcome.conn.abort(true)
			outcome.conn.drainReads()
		}
		if outcome.primary {
			primaryErr = outcome.err
		} else {
			fallbackErr = outcome.err
		}
	}
	if winner != nil {
		if winnerPrimary {
			fallbackRace.Cancel()
		} else {
			primaryRace.forceNoResponse()
		}
		return winner, nil
	}
	if err := parentCtx.Err(); err != nil {
		return nil, err
	}
	if fallbackErr != nil {
		return nil, fallbackErr
	}
	return nil, primaryErr
}

func (n *TunnelNetwork) dialDirectFallbackSequential(
	parentCtx, handshake context.Context,
	target foundation.Hash,
	port, localPort uint16,
	delay time.Duration,
	plan DirectFallbackPlan,
) (net.Conn, error) {
	primaryCtx, primaryCancel := context.WithTimeout(handshake, delay)
	conn, err := n.dialLeg(primaryCtx, primaryCtx, target, port, localPort, true, plan.Primary)
	primaryCancel()
	if err == nil {
		cancelHandshakeFeedback(plan.Fallback)
		return conn, nil
	}
	if parentCtx.Err() != nil {
		cancelHandshakeFeedback(plan.Fallback)
		return nil, parentCtx.Err()
	}
	fallbackConn, fallbackErr := n.dialLeg(parentCtx, handshake, target, port, localPort, true, plan.Fallback)
	if fallbackErr == nil {
		plan.Primary.NoResponse()
		return fallbackConn, nil
	}
	return nil, fallbackErr
}

func (n *TunnelNetwork) dialLeg(
	parentCtx, handshake context.Context,
	target foundation.Hash,
	port, localPort uint16,
	exclusive bool,
	feedback HandshakeFeedback,
) (*tunnelConn, error) {
	return n.dialLegPinned(parentCtx, handshake, target, port, localPort, exclusive, "", feedback)
}

func (n *TunnelNetwork) dialLegPinned(
	parentCtx, handshake context.Context,
	target foundation.Hash,
	port, localPort uint16,
	exclusive bool,
	pinnedNetwork string,
	feedback HandshakeFeedback,
) (_ *tunnelConn, err error) {
	localID, err := n.allocateID()
	if err != nil {
		cancelHandshakeFeedback(feedback)
		return nil, err
	}
	connection := n.newConn(localID, 0, target, foundation.Identity{}, localPort, port, true)
	connection.cold.exclusivePort = exclusive
	connection.cold.standardConn = exclusive
	connection.cold.pinnedNetwork = pinnedNetwork
	connection.setActiveNetwork(cmp.Or(pinnedNetwork, n.networkName))
	connection.cold.handshakeCtx = handshake
	connection.path.Store(uint32(feedbackConnectionPath(feedback)))
	if err = n.register(connection); err != nil {
		cancelHandshakeFeedback(feedback)
		return nil, err
	}
	defer func() {
		if err != nil {
			connection.closeApplication()
			connection.abort(false)
			connection.drainReads()
		}
	}()
	connection.mu.Lock()
	connection.coldState.handshakeFeedback = feedback
	connection.mu.Unlock()
	if err = connection.sendSynchronize(handshake, true); err != nil {
		if parentCtx.Err() != nil {
			err = parentCtx.Err()
		} else {
			connection.mu.Lock()
			reset := connection.reset
			connection.mu.Unlock()
			if reset {
				err = ErrTunnelReset
			}
		}
		return nil, err
	}
	select {
	case <-connection.cold.established:
	case <-connection.done:
	case <-connection.peerClosed:
	case <-handshake.Done():
	}
	connection.mu.Lock()
	unanswered := connection.remoteID == 0
	retriesExhausted := connection.coldState.handshakeFailed
	reset := connection.reset
	// Silence evidence comes from the protocol's own machinery, not caller
	// patience: the handshake timer, the SYN retry budget, or retransmits
	// already observed when the caller leaves early. A dial abandoned before
	// the first retry proves nothing about the route.
	peerTimedOut := !reset && unanswered && (retriesExhausted || connection.coldState.syncRetries >= silentHandshakeEvidenceRetries ||
		(errors.Is(handshake.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil))
	if peerTimedOut {
		connection.coldState.handshakeFailed = true
	}
	connection.mu.Unlock()
	if err = parentCtx.Err(); err != nil {
		return nil, err
	}
	if reset {
		return nil, ErrTunnelReset
	}
	if !unanswered && !connection.isDone() {
		<-connection.cold.established
		connection.mu.Lock()
		activeFeedback := connection.coldState.handshakeFeedback
		connection.coldState.handshakeFeedback = nil
		connection.mu.Unlock()
		if activeFeedback != nil {
			activeFeedback.Established()
			nextPath := feedbackConnectionPath(activeFeedback)
			connection.mu.Lock()
			if connection.cold.migrations.Load() == 0 {
				connection.path.Store(uint32(nextPath))
			}
			connection.mu.Unlock()
		}
		if err = connection.sendACK(false); err != nil && !errors.Is(err, ErrTunnelBackpressure) {
			connection.closeApplication()
			connection.abort(false)
			connection.drainReads()
			return nil, err
		}
		return connection, nil
	}
	if peerTimedOut {
		connection.closeApplication()
		connection.abort(false)
		connection.drainReads()
		return nil, timeoutError{}
	}
	return nil, net.ErrClosed
}

// ListenI2P registers one local virtual I2P port. An address host is optional;
// when supplied it must equal this network's B32 hostname.
func (n *TunnelNetwork) ListenI2P(ctx context.Context, address string) (net.Listener, error) {
	host, port, err := splitI2PAddress(address)
	if err != nil || (host != "" && !ascii.EqualFold(host, n.localB32)) {
		return nil, ErrTunnelAddress
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	listener := &tunnelListener{network: n, port: port, incoming: make(chan net.Conn, n.acceptCapacity), closed: make(chan struct{})}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, net.ErrClosed
	}
	if _, exists := n.listeners[port]; exists {
		return nil, stream.ErrAddressInUse
	}
	for _, connection := range n.byID {
		if connection.cold.exclusivePort && connection.cold.portReserved && connection.localPort == port {
			return nil, stream.ErrAddressInUse
		}
	}
	n.listeners[port] = listener
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-listener.closed:
		case <-n.done:
		}
	}()
	return listener, nil
}

func (n *TunnelNetwork) ListenStream(ctx context.Context, address string) (net.Listener, error) {
	host, port, err := splitI2PAddress(address)
	if err != nil || (host != "" && !ascii.EqualFold(host, n.localB32)) {
		return nil, ErrTunnelAddress
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, net.ErrClosed
	}
	port, err = n.availablePortLocked(port, nil)
	if err != nil {
		return nil, err
	}
	listener := &tunnelListener{network: n, port: port, incoming: make(chan net.Conn, n.acceptCapacity), closed: make(chan struct{})}
	listener.standardConn = true
	n.listeners[port] = listener
	return listener, nil
}

// +checklocks:n.mu
// +checklocksexclude:n.outboundMu
func (n *TunnelNetwork) availablePortLocked(port uint16, accepted map[uint16]int) (uint16, error) {
	if port != 0 {
		if n.listeners[port] != nil || n.outboundPorts[port] != 0 || accepted[port] != 0 {
			return 0, stream.ErrAddressInUse
		}
		return port, nil
	}
	for candidate := 49152; candidate <= 65535; candidate++ {
		port := uint16(candidate)
		if n.listeners[port] == nil && n.outboundPorts[port] == 0 && accepted[port] == 0 {
			return port, nil
		}
	}
	return 0, stream.ErrNoPortsAvailable
}

// HandleDelivery accepts one routed I2CP protocol-6 payload. The caller must
// invoke it only after Garlic authentication, destination selection, and
// tunnel reassembly; it never treats a native socket as an I2P stream.
func (n *TunnelNetwork) HandleDelivery(ctx context.Context, delivery Delivery) error {
	if delivery.Protocol != ProtocolStreaming {
		return ErrTunnelProtocol
	}
	if delivery.To != n.localHash {
		return ErrTunnelDestination
	}
	packet, err := dataplanestreaming.ParseWithLimit(delivery.Payload, n.effectiveMaxPacketSize())
	if err != nil {
		return err
	}
	if packet.Flags&^streamingKnownFlags != 0 {
		return invalidTunnelPacket("unknown flags", packet)
	}
	if packet.SendStreamID == 0 && packet.Flags&FlagSynchronize != 0 {
		return n.handleSynchronize(ctx, delivery, packet)
	}
	if packet.SendStreamID == 0 || (packet.ReceiveStreamID == 0 && packet.Flags&FlagReset == 0) {
		return invalidTunnelPacket("missing stream ID", packet)
	}
	n.mu.RLock()
	// After SYN, the sender writes the stream ID chosen by the packet
	// recipient into SendStreamID. A pending originator has no peer-assigned
	// ID yet, so its SYN reply is the sole ReceiveStreamID lookup.
	connection := n.byID[packet.SendStreamID]
	if connection == nil && packet.Flags&FlagSynchronize != 0 {
		connection = n.byID[packet.ReceiveStreamID]
	}
	n.mu.RUnlock()
	if connection == nil {
		return invalidTunnelPacket("unknown stream", packet)
	}
	return connection.handle(ctx, delivery, packet)
}

func invalidTunnelPacket(reason string, packet Packet) error {
	return fmt.Errorf("%w: %s flags=%#x send=%d receive=%d sequence=%d ack=%d nacks=%d payload=%d options=%d",
		ErrTunnelPacket, reason, packet.Flags, packet.SendStreamID, packet.ReceiveStreamID,
		packet.Sequence, packet.AckThrough, packet.NACKCount, len(packet.Payload), len(packet.Options))
}

// Close unregisters listeners and connections, then stops the single
// retransmission worker. It is safe to call more than once.
func (n *TunnelNetwork) Close() error {
	n.closeOnce.Do(func() {
		n.cancel()
		close(n.done)
		n.mu.Lock()
		n.closed = true
		listeners := make([]*tunnelListener, 0, len(n.listeners))
		for _, listener := range n.listeners {
			listeners = append(listeners, listener)
		}
		connections := make([]*tunnelConn, 0, len(n.byID))
		for _, connection := range n.byID {
			connections = append(connections, connection)
		}
		n.mu.Unlock()
		for _, listener := range listeners {
			_ = listener.Close()
		}
		for _, connection := range connections {
			connection.closeApplication()
			connection.abort(false)
			connection.drainReads()
		}
	})
	n.wg.Wait()
	return nil
}

func (n *TunnelNetwork) handleSynchronize(ctx context.Context, delivery Delivery, packet Packet) error {
	validNACKs := packet.NACKCount == 0 && len(packet.NACKs) == 0
	if packet.NACKCount == 8 && len(packet.NACKs) == foundation.HashLength {
		var target foundation.Hash
		copy(target[:], packet.NACKs)
		validNACKs = target == n.localHash
	}
	handleSynchronizeRejected := packet.ReceiveStreamID == 0 || packet.Sequence != 0 || packet.Flags&FlagNoACK == 0 || !validNACKs
	if handleSynchronizeRejected {
		return invalidTunnelPacket("invalid SYN", packet)
	}
	peer, peerMaxPayloadSize, err := verifyControl(packet, delivery.Payload, delivery.From, nil, true)
	if err != nil {
		return fmt.Errorf("streaming SYN control: %w", err)
	}
	key := inboundKey{from: delivery.From, id: packet.ReceiveStreamID}
	n.mu.RLock()
	existing := n.inbound[key]
	listener := n.listeners[delivery.ToPort]
	if listener == nil {
		listener = n.listeners[0]
	}
	peerFull := n.inboundPeers[key.from] >= maxInboundStreamsPerPeer
	n.mu.RUnlock()
	if existing != nil {
		// Repeated SYNs while our SYN-ACK remains unacknowledged prove the
		// reply route is silent (e.g. the peer rebuilt a dead inbound tunnel
		// and bundled a fresh LeaseSet). Rotate the silent route before
		// replying so the next SYN-ACK resolves a live outbound circuit/lease.
		existing.mu.Lock()
		if existing.remoteID == 0 || existing.isDoneLocked() || existing.reset || existing.coldState.localReset {
			existing.mu.Unlock()
			return net.ErrClosed
		}
		if len(existing.coldState.synchronize) != 0 {
			existing.updatePeerMaxPayloadSizeLocked(peerMaxPayloadSize)
		}
		rotate := len(existing.coldState.synchronize) != 0 && existing.coldState.syncRetries >= 2
		var rotator SilentRouteRotator
		if rotate {
			rotator, _ = existing.coldState.handshakeFeedback.(SilentRouteRotator)
		}
		existing.mu.Unlock()
		if rotator != nil {
			rotator.RotateSilent()
		} else if rotate && n.routeFailureObserver != nil {
			n.routeFailureObserver.ReportRouteSilent(existing.peer)
		}
		return existing.resendInboundSynchronize(ctx)
	}
	if peerFull {
		return ErrTunnelBackpressure
	}
	if listener == nil {
		return ErrTunnelAddress
	}
	if n.handshakeObserver == nil {
		return n.finishSynchronize(ctx, delivery, packet, key, nil, listener, peer, peerMaxPayloadSize, nil)
	}
	if delivery.InboundNetwork == "" {
		if fast, ok := n.handshakeObserver.(FastHandshakeObserver); ok {
			if feedback, ready := fast.TryPreparedHandshake(delivery.From); ready {
				return n.finishSynchronize(ctx, delivery, packet, key, nil, listener, peer, peerMaxPayloadSize, feedback)
			}
		}
	}
	// Route preparation can block for the whole handshake timeout, so it runs
	// off the delivery worker under a bounded permit. synPending dedups SYN
	// retransmits that arrive while preparation is still in flight. One peer
	// holds at most maxInboundSYNPrepPerPeer permits, and a full table evicts
	// its oldest preparation so stalled peers cannot block new streams.
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return net.ErrClosed
	}
	if _, pending := n.synPending[key]; pending {
		n.mu.Unlock()
		return nil
	}
	if n.synPeerPending[key.from] >= maxInboundSYNPrepPerPeer || n.synRunning >= maxInboundSYNPrepRunning {
		n.mu.Unlock()
		return ErrTunnelBackpressure
	}
	if len(n.synPending) >= maxInboundSYNPrep {
		n.evictOldestInboundSYNLocked()
	}
	ctx, cancel := context.WithTimeout(n.ctx, n.handshakeTimeout)
	n.synOrder++
	prep := &inboundSYNPrep{order: n.synOrder, cancel: cancel}
	n.synPending[key] = prep
	n.synPeerPending[key.from]++
	n.synRunning++
	n.wg.Add(1)
	n.mu.Unlock()
	owned := delivery
	owned.Payload = append([]byte(nil), delivery.Payload...)
	go n.runInboundSYN(ctx, key, prep, owned, listener)
	return nil
}

// evictOldestInboundSYNLocked cancels the longest-pending inbound SYN
// preparation and releases its permit. The evicted goroutine keeps counting
// against maxInboundSYNPrepRunning until it observes cancellation and exits.
//
// +checklocks:n.mu
func (n *TunnelNetwork) evictOldestInboundSYNLocked() {
	var oldestKey inboundKey
	var oldest *inboundSYNPrep
	for key, prep := range n.synPending {
		if oldest == nil || prep.order < oldest.order {
			oldestKey, oldest = key, prep
		}
	}
	if oldest == nil {
		return
	}
	n.releaseInboundSYNLocked(oldestKey, oldest)
	oldest.cancel()
}

// releaseInboundSYNLocked drops prep's permit if it still owns key.
//
// +checklocks:n.mu
func (n *TunnelNetwork) releaseInboundSYNLocked(key inboundKey, prep *inboundSYNPrep) {
	if n.synPending[key] != prep {
		return
	}
	delete(n.synPending, key)
	if n.synPeerPending[key.from] <= 1 {
		delete(n.synPeerPending, key.from)
	} else {
		n.synPeerPending[key.from]--
	}
}

// runInboundSYN completes an admitted SYN off the delivery worker: it
// re-parses the owned payload, prepares the handshake route, then registers
// the connection exactly as the synchronous path did.
func (n *TunnelNetwork) runInboundSYN(ctx context.Context, key inboundKey, prep *inboundSYNPrep, delivery Delivery, listener *tunnelListener) {
	defer n.wg.Done()
	defer func() {
		prep.cancel()
		n.mu.Lock()
		n.releaseInboundSYNLocked(key, prep)
		n.synRunning--
		n.mu.Unlock()
	}()
	packet, err := dataplanestreaming.ParseWithLimit(delivery.Payload, n.effectiveMaxPacketSize())
	if err != nil {
		return
	}
	peer, peerMaxPayloadSize, err := verifyControl(packet, delivery.Payload, delivery.From, nil, true)
	if err != nil {
		return
	}
	var feedback HandshakeFeedback
	if inboundObs, ok := n.handshakeObserver.(InboundHandshakeObserver); ok && delivery.InboundNetwork != "" {
		feedback, err = inboundObs.PrepareInboundHandshake(ctx, delivery.From, delivery.InboundNetwork)
	} else {
		feedback, err = n.handshakeObserver.PrepareHandshake(ctx, delivery.From)
	}
	if err != nil {
		return
	}
	_ = n.finishSynchronize(ctx, delivery, packet, key, prep, listener, peer, peerMaxPayloadSize, feedback)
}

func (n *TunnelNetwork) finishSynchronize(ctx context.Context, delivery Delivery, packet Packet, key inboundKey, prep *inboundSYNPrep, listener *tunnelListener, peer controlPeer, peerMaxPayloadSize int, feedback HandshakeFeedback) error {
	if err := ctx.Err(); err != nil {
		cancelHandshakeFeedback(feedback)
		return err
	}
	localID, err := n.allocateID()
	if err != nil {
		cancelHandshakeFeedback(feedback)
		return err
	}
	connection := n.newConn(localID, packet.ReceiveStreamID, delivery.From, peer.identity, delivery.ToPort, delivery.FromPort, false)
	connection.cold.standardConn = listener.standardConn
	connection.setActiveNetwork(cmp.Or(delivery.InboundNetwork, n.networkName))
	connection.path.Store(uint32(feedbackConnectionPath(feedback)))
	connection.mu.Lock()
	connection.coldState.handshakeFeedback = feedback
	connection.setPeerControlLocked(peer)
	if len(packet.Payload) != 0 && !connection.enqueuePayloadLocked(packet.Payload) {
		connection.mu.Unlock()
		connection.closeApplication()
		connection.abort(false)
		connection.drainReads()
		return ErrTunnelBackpressure
	}
	connection.updatePeerMaxPayloadSizeLocked(peerMaxPayloadSize)
	connection.mu.Unlock()
	if err = n.registerInbound(ctx, key, prep, connection); err != nil {
		connection.closeApplication()
		connection.abort(false)
		connection.drainReads()
		return err
	}
	if err = connection.sendSynchronize(ctx, false); err != nil {
		connection.closeApplication()
		connection.abort(false)
		connection.drainReads()
		return err
	}
	n.mu.RLock()
	if n.listeners[listener.port] != listener {
		n.mu.RUnlock()
		connection.closeApplication()
		connection.abort(true)
		connection.drainReads()
		return net.ErrClosed
	}
	select {
	case listener.incoming <- connection:
		n.mu.RUnlock()
		return nil
	default:
		n.mu.RUnlock()
		connection.closeApplication()
		connection.abort(true)
		connection.drainReads()
		return ErrTunnelBackpressure
	}
}

func (n *TunnelNetwork) effectiveMaxPacketSize() int {
	if n == nil || n.maxPacketSize <= 0 {
		return MaxPacketSize
	}
	return n.maxPacketSize
}

func (n *TunnelNetwork) effectiveLocalMaxPayloadSize() int {
	return n.effectiveMaxPacketSize() - HeaderLen
}

func (n *TunnelNetwork) effectiveInitialWindow() uint16 {
	if n == nil || n.initialWindow == 0 {
		return InitialWindow
	}
	return n.initialWindow
}

func (n *TunnelNetwork) effectiveMaxWindow() uint16 {
	if n == nil || n.maxWindow == 0 {
		return MaxWindow
	}
	return n.maxWindow
}

func (n *TunnelNetwork) effectiveMaxNACKs() int {
	return min(int(n.effectiveMaxWindow()), 255)
}

func (n *TunnelNetwork) effectiveDelayedACKPackets() int {
	if n == nil || n.delayedACKPackets <= 1 {
		return 1
	}
	return n.delayedACKPackets
}

func (n *TunnelNetwork) effectiveMinRTO() time.Duration {
	if n == nil || n.minRTO <= 0 {
		return dataplanestreaming.MinRTO
	}
	return n.minRTO
}

func (n *TunnelNetwork) effectiveReadCapacity() int {
	if n == nil || n.readCapacity <= 0 {
		return DefaultTunnelReadQueue
	}
	return n.readCapacity
}

func (n *TunnelNetwork) newConn(localID, remoteID uint32, peer foundation.Hash, peerIdentity foundation.Identity, localPort, remotePort uint16, outbound bool) *tunnelConn {
	var parentCtx context.Context
	if n != nil {
		parentCtx = n.ctx
	}
	cold := &tunnelConnCold{
		state: tunnelConnState{
			peerIdentity: peerIdentity,
		},
		established: make(chan struct{}),
		readLimit:   newConnDeadline(),
		writeLimit:  newWriteDeadline(parentCtx),
		outbound:    outbound,
	}
	if n != nil && n.cubic {
		cold.state.cubic.SetEnabled(true)
	}
	connection := &tunnelConn{
		network:            n,
		cold:               cold,
		coldState:          &cold.state,
		readNotify:         make(chan struct{}, 1),
		peerClosed:         make(chan struct{}),
		done:               make(chan struct{}),
		applicationDone:    make(chan struct{}),
		wake:               make(chan struct{}, 1),
		syncCompletion:     sendCompletion{value: make(chan error, 1)},
		peer:               peer,
		rto:                dataplanestreaming.NewRTOEstimatorWithOptions(n.retransmit, n.effectiveMinRTO(), n != nil && n.wideRTOMargin),
		retryHeapIdx:       -1,
		readQueueLimit:     int32(n.effectiveReadCapacity()),
		peerMaxPayloadSize: uint16(min(defaultPeerMaxPayloadSize, n.effectiveLocalMaxPayloadSize())),
		localID:            localID,
		remoteID:           remoteID,
		nextSequence:       1,
		expect:             1,
		congestion: dataplanestreaming.NewCongestionWindowWithConfig(dataplanestreaming.CongestionWindowConfig{
			InitialWindow: n.effectiveInitialWindow(),
			MaxWindow:     n.effectiveMaxWindow(),
			GentleBackoff: n != nil && n.gentleBackoff,
		}),
		localPort:  localPort,
		remotePort: remotePort,
	}
	if remoteID != 0 {
		connection.markEstablished()
	}
	return connection
}

// +checklocksexclude:n.mu
// +checklocksexclude:n.outboundMu
// +checklocksexclude:connection.mu
// +checklocksexclude:connection.readMu
func (n *TunnelNetwork) register(connection *tunnelConn) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return net.ErrClosed
	}
	if _, exists := n.byID[connection.localID]; exists {
		return ErrTunnelPacket
	}
	if !connection.cold.exclusivePort && connection.cold.outbound {
		if listener := n.listeners[connection.localPort]; listener != nil && listener.standardConn {
			return stream.ErrAddressInUse
		}
		for _, existing := range n.byID {
			if existing.cold.exclusivePort && existing.cold.portReserved && existing.localPort == connection.localPort {
				return stream.ErrAddressInUse
			}
		}
	}
	if connection.cold.exclusivePort {
		port, err := n.availablePortLocked(connection.localPort, n.inboundPorts)
		if err != nil {
			return err
		}
		connection.localPort = port
	}
	if connection.cold.outbound {
		n.outboundPorts[connection.localPort]++
		connection.cold.portReserved = true
	}
	n.byID[connection.localID] = connection
	return nil
}

// +checklocksexclude:n.mu
// +checklocksexclude:n.outboundMu
// +checklocksexclude:connection.mu
// +checklocksexclude:connection.readMu
func (n *TunnelNetwork) registerInbound(ctx context.Context, key inboundKey, prep *inboundSYNPrep, connection *tunnelConn) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return net.ErrClosed
	}
	if prep != nil {
		if n.synPending[key] != prep {
			return context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if _, exists := n.byID[connection.localID]; exists {
		return ErrTunnelPacket
	}
	if _, exists := n.inbound[key]; exists {
		return ErrTunnelPacket
	}
	if n.inboundPeers[key.from] >= maxInboundStreamsPerPeer {
		return ErrTunnelBackpressure
	}
	n.byID[connection.localID] = connection
	n.inbound[key] = connection
	n.inboundPeers[key.from]++
	connection.cold.inboundKey = &key
	n.inboundPorts[connection.localPort]++
	connection.cold.portReserved = true
	if prep != nil {
		n.releaseInboundSYNLocked(key, prep)
	}
	return nil
}

// +checklocksexclude:n.mu
// +checklocksexclude:n.outboundMu
// +checklocksexclude:connection.mu
// +checklocksexclude:connection.readMu
func (n *TunnelNetwork) unregister(connection *tunnelConn) {
	n.mu.Lock()
	if n.byID[connection.localID] == connection {
		delete(n.byID, connection.localID)
		n.releasePortLocked(connection)
	}
	if connection.cold.inboundKey != nil && n.inbound[*connection.cold.inboundKey] == connection {
		delete(n.inbound, *connection.cold.inboundKey)
		if from := connection.cold.inboundKey.from; n.inboundPeers[from] <= 1 {
			delete(n.inboundPeers, from)
		} else {
			n.inboundPeers[from]--
		}
	}
	n.mu.Unlock()
}

// +checklocks:n.mu
// +checklocksexclude:n.outboundMu
// +checklocksexclude:connection.mu
// +checklocksexclude:connection.readMu
func (n *TunnelNetwork) releasePortLocked(connection *tunnelConn) {
	if !connection.cold.portReserved {
		return
	}
	connection.cold.portReserved = false
	ports := n.outboundPorts
	if !connection.cold.outbound {
		ports = n.inboundPorts
	}
	ports[connection.localPort]--
	if ports[connection.localPort] == 0 {
		delete(ports, connection.localPort)
	}
}

func (n *TunnelNetwork) allocateID() (uint32, error) {
	if deterministicStreamSeed.Load() != nil {
		return n.allocateSequentialID()
	}
	var encoded [4]byte
	for range 128 {
		if _, err := rand.Read(encoded[:]); err != nil {
			return 0, err
		}
		id := uint32(encoded[0])<<24 | uint32(encoded[1])<<16 | uint32(encoded[2])<<8 | uint32(encoded[3])
		if id == 0 {
			continue
		}
		n.mu.RLock()
		_, exists := n.byID[id]
		closed := n.closed
		n.mu.RUnlock()
		if closed {
			return 0, net.ErrClosed
		}
		if !exists {
			return id, nil
		}
	}
	return 0, ErrTunnelBackpressure
}

// allocateSequentialID issues collision-free stream IDs in counter order so a
// pinned simulation never burns retries on random ID collisions.
func (n *TunnelNetwork) allocateSequentialID() (uint32, error) {
	for range 128 {
		id := n.idSeq.Add(1)
		if id == 0 {
			continue
		}
		n.mu.RLock()
		_, exists := n.byID[id]
		closed := n.closed
		n.mu.RUnlock()
		if closed {
			return 0, net.ErrClosed
		}
		if !exists {
			return id, nil
		}
	}
	return 0, ErrTunnelBackpressure
}

func (n *TunnelNetwork) maintain() {
	defer n.wg.Done()
	defer func() {
		for _, queue := range n.ackDeliveryQueues {
			close(queue)
		}
		for _, queue := range n.deliveryQueues {
			close(queue)
		}
	}()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	var armedDue int64
	timerArmed := false
	requests := sendSchedule{items: make([]scheduledSend, 0, cap(n.outbound))}
	retries := retrySchedule{}
	for {
		due, hasDue := earliestScheduleDue(&requests, &retries)
		if hasDue && (!timerArmed || due < armedDue) {
			timer.Reset(max(time.Nanosecond, time.Duration(due-n.now())))
			armedDue = due
			timerArmed = true
		}
		var timerC <-chan time.Time
		if timerArmed {
			timerC = timer.C
		}
		select {
		case <-n.done:
			n.drainPendingOutbound(&requests)
			return
		case request := <-n.outbound:
			n.handleOutboundRequest(request, &requests, &retries)
		case connection := <-n.retryUpdates:
			connection.retryUpdateQueued.Store(tunnelRetryUpdateIdle)
			retries.upsert(connection, connection.retryDue())
		case <-n.cleanup:
			cleanupSchedules(&requests, &retries)
		case <-timerC:
			timerArmed = false
			now := n.now()
			n.queueDueRetries(now, &requests, &retries)
			n.dispatchDue(now, &requests, &retries)
		}
	}
}

func earliestScheduleDue(requests *sendSchedule, retries *retrySchedule) (int64, bool) {
	var due int64
	hasDue := false
	if request, ok := requests.peek(); ok {
		due, hasDue = request.due, true
	}
	if retry, ok := retries.peek(); ok && (!hasDue || retry.due < due) {
		due, hasDue = retry.due, true
	}
	return due, hasDue
}

func (n *TunnelNetwork) drainPendingOutbound(requests *sendSchedule) {
	n.outboundMu.Lock()
	pending := requests.drainAll(nil)
drainOutbound:
	for {
		select {
		case request := <-n.outbound:
			pending = append(pending, request)
		default:
			break drainOutbound
		}
	}
	n.outboundMu.Unlock()
	for _, request := range pending {
		request.finish(net.ErrClosed)
	}
}

func streamingControlReserve(sendQueue int) int {
	return min(64, max(16, sendQueue/4))
}

// failPipelinedOnMaintain handles a pre-deliver failure of a sendRequest on the
// maintain goroutine without calling n.scheduleRetry (which would self-deadlock
// on n.retryUpdates).
func (n *TunnelNetwork) failPipelinedOnMaintain(request sendRequest, err error, retries *retrySchedule) {
	if request.pipelined && request.connection != nil && !request.connection.isDone() {
		request.connection.markPendingSent(request.sequence, n.now())
		if retries != nil {
			retries.upsert(request.connection, request.connection.retryDue())
		}
	}
	request.finish(err)
}

func (n *TunnelNetwork) handleOutboundRequest(request sendRequest, requests *sendSchedule, retries *retrySchedule) {
	if request.connection == nil {
		request.finish(ErrTunnelBackpressure)
		return
	}
	if request.connection.isDone() && !request.allowClosed {
		request.finish(net.ErrClosed)
		return
	}
	if request.unpaced {
		if err := request.ctx.Err(); err != nil {
			n.failPipelinedOnMaintain(request, err, retries)
			return
		}
		n.dispatchDelivery(request, retries)
		return
	}
	// Enforce strict bounded pacing-heap tiers:
	//  - expendable frames (e.g. duplicate SYN-ACKs on established streams) stay
	//    within retryCap so adversarial replays never touch control reserve;
	//  - bulk/retransmit/sync writes stay bounded at cap(n.outbound);
	//  - non-expendable protocol control frames (SYN, CLOSE, RESET, ACK) may use
	//    the dedicated control reserve above cap(n.outbound) up to hardCap, but
	//    requests.items is NEVER unbounded.
	reserve := streamingControlReserve(cap(n.outbound))
	retryCap := max(1, cap(n.outbound)-reserve)
	hardCap := cap(n.outbound) + reserve
	if request.expendable && len(requests.items) >= retryCap {
		n.failPipelinedOnMaintain(request, ErrTunnelBackpressure, retries)
		return
	}
	boundedWrite := request.pipelined || request.retransmit || request.result != nil
	if boundedWrite && len(requests.items) >= cap(n.outbound) {
		n.failPipelinedOnMaintain(request, ErrTunnelBackpressure, retries)
		return
	}
	if len(requests.items) >= hardCap {
		n.failPipelinedOnMaintain(request, ErrTunnelBackpressure, retries)
		return
	}
	now := n.now()
	if len(requests.items) == 0 {
		ctxErr := request.ctx.Err()
		paceDue, retryDue, dispatched := request.connection.schedulePacedSend(now, ctxErr == nil)
		retries.upsert(request.connection, retryDue)
		if dispatched {
			n.dispatchDelivery(request, retries)
			return
		}
		if ctxErr != nil {
			n.failPipelinedOnMaintain(request, ctxErr, retries)
			return
		}
		requests.push(request, paceDue)
		return
	}
	paceDue, retryDue, _ := request.connection.schedulePacedSend(now, false)
	requests.push(request, paceDue)
	retries.upsert(request.connection, retryDue)
	n.dispatchDue(now, requests, retries)
}

func cleanupSchedules(requests *sendSchedule, retries *retrySchedule) {
	pendingRetries := retries.items
	retries.items = retries.items[:0]
	for _, scheduled := range pendingRetries {
		if scheduled.connection.isDone() {
			scheduled.connection.retryHeapIdx = -1
		} else {
			scheduled.connection.retryHeapIdx = len(retries.items)
			retries.items = append(retries.items, scheduled)
		}
	}
	clear(pendingRetries[len(retries.items):])
	for index := len(retries.items)/2 - 1; index >= 0; index-- {
		retries.down(index)
	}
	// Rebuild the pacing heap without retaining abandoned packet leases.
	pending := requests.items
	requests.items = requests.items[:0]
	for _, scheduled := range pending {
		if scheduled.request.connection.isDone() && !scheduled.request.allowClosed {
			scheduled.request.finish(net.ErrClosed)
		} else {
			requests.items = append(requests.items, scheduled)
		}
	}
	clear(pending[len(requests.items):])
	for index := len(requests.items)/2 - 1; index >= 0; index-- {
		requests.down(index)
	}
}

func (n *TunnelNetwork) dispatchDue(now int64, requests *sendSchedule, retries *retrySchedule) {
	for {
		scheduled, ok := requests.peek()
		if !ok {
			return
		}
		ctxErr := scheduled.request.ctx.Err()
		actualDue, ready := scheduled.request.connection.tryAdvancePace(now, scheduled.due, ctxErr == nil)
		if actualDue > scheduled.due {
			requests.updateTop(actualDue)
			continue
		}
		if !ready {
			return
		}
		request := requests.pop().request
		if ctxErr != nil {
			n.failPipelinedOnMaintain(request, ctxErr, retries)
			continue
		}
		n.dispatchDelivery(request, retries)
	}
}

func (n *TunnelNetwork) queueDueRetries(now int64, requests *sendSchedule, retries *retrySchedule) {
	retryCap := max(1, cap(n.outbound)-streamingControlReserve(cap(n.outbound)))
	for {
		scheduled, ok := retries.peek()
		if !ok || now < scheduled.due {
			return
		}
		connection := retries.pop().connection
		resends, deliveryCtx, paceDue, nextRetry := connection.retryWithSchedule(now)
		for index, resend := range resends {
			if len(requests.items) >= retryCap {
				for _, unqueued := range resends[index:] {
					unqueued.lease.release()
				}
				break
			}
			requests.push(sendRequest{connection: connection, wire: resend.wire, lease: resend.lease, ctx: deliveryCtx, retransmit: true}, paceDue)
		}
		retries.upsert(connection, nextRetry)
	}
}

func (n *TunnelNetwork) scheduleRetry(connection *tunnelConn) {
	if connection == nil || !connection.retryUpdateQueued.CompareAndSwap(tunnelRetryUpdateIdle, tunnelRetryUpdatePending) {
		return
	}
	select {
	case n.retryUpdates <- connection:
	case <-n.done:
		connection.retryUpdateQueued.Store(tunnelRetryUpdateIdle)
	}
}

func (n *TunnelNetwork) dispatchDelivery(request sendRequest, retries *retrySchedule) {
	shard := int(binary.BigEndian.Uint64(request.connection.peer[:8]) % uint64(len(n.deliveryQueues)))
	target := n.deliveryQueues[shard]
	if request.unpaced && len(n.ackDeliveryQueues) > shard {
		target = n.ackDeliveryQueues[shard]
	}
	select {
	case target <- request:
	case <-n.done:
		request.finish(net.ErrClosed)
	default:
		n.failPipelinedOnMaintain(request, ErrTunnelBackpressure, retries)
	}
}

func (n *TunnelNetwork) runDeliveryRequest(request sendRequest) {
	if err := request.ctx.Err(); err != nil {
		if request.pipelined && request.connection != nil && !request.connection.isDone() {
			request.connection.markPendingSent(request.sequence, n.now())
			n.scheduleRetry(request.connection)
		}
		request.finish(err)
	} else if request.connection.isDone() && !request.allowClosed {
		request.finish(net.ErrClosed)
	} else {
		if request.pipelined && request.connection != nil {
			if request.connection.markPendingSent(request.sequence, n.now()) {
				n.scheduleRetry(request.connection)
			}
		}
		err := n.deliver(request.ctx, request.connection, request.wire, request.retransmit)
		if err != nil && request.pipelined && request.connection != nil && !request.connection.isDone() {
			n.scheduleRetry(request.connection)
		}
		request.finish(err)
	}
}

func (n *TunnelNetwork) deliveryWorker(ackJobs, bulkJobs <-chan sendRequest) {
	defer n.wg.Done()
	for ackJobs != nil || bulkJobs != nil {
		if ackJobs != nil {
			select {
			case request, ok := <-ackJobs:
				if !ok {
					ackJobs = nil
					continue
				}
				n.runDeliveryRequest(request)
				continue
			default:
			}
		}
		select {
		case request, ok := <-ackJobs:
			if !ok {
				ackJobs = nil
				continue
			}
			n.runDeliveryRequest(request)
		case request, ok := <-bulkJobs:
			if !ok {
				bulkJobs = nil
				continue
			}
			n.runDeliveryRequest(request)
		}
	}
}

type sendRequest struct {
	connection     *tunnelConn
	wire           []byte
	lease          *wireLease
	slabLease      *pool.Lease
	ctx            context.Context
	result         *sendCompletion
	sequence       uint32
	abortOnFailure bool
	allowClosed    bool
	unpaced        bool
	expendable     bool
	retransmit     bool
	pipelined      bool
	syncResend     bool
}

func (r sendRequest) finish(err error) {
	if r.syncResend && r.connection != nil {
		r.connection.mu.Lock()
		r.connection.coldState.syncResendPending = false
		r.connection.mu.Unlock()
	}
	if r.pipelined && r.connection != nil {
		r.connection.mu.Lock()
		if r.connection.pipelinedInFlight > 0 {
			r.connection.pipelinedInFlight--
		}
		r.connection.signalWakeLocked()
		r.connection.mu.Unlock()
		if r.connection.network != nil && r.connection.network.bulkOutboundPermits != nil {
			select {
			case <-r.connection.network.bulkOutboundPermits:
			default:
			}
		}
	}
	if r.result != nil {
		r.result.value <- err
		r.result.release()
	}
	r.lease.release()
	if r.slabLease != nil {
		r.slabLease.ReleaseSensitive()
	}
	if err != nil && r.abortOnFailure {
		r.connection.abort(false)
	}
}

type sendCompletion struct {
	owner *sync.Pool
	value chan error
	refs  atomic.Int32
	inUse atomic.Bool
}

func (n *TunnelNetwork) acquireCompletion() *sendCompletion {
	completion, _ := n.completionPool.Get().(*sendCompletion)
	if completion == nil {
		completion = &sendCompletion{value: make(chan error, 1)}
	}
	select {
	case <-completion.value:
	default:
	}
	completion.owner = &n.completionPool
	completion.refs.Store(2)
	return completion
}

func (c *sendCompletion) release() {
	if c.refs.Add(-1) == 0 {
		if c.owner != nil {
			c.owner.Put(c)
		} else {
			c.inUse.Store(tunnelCompletionIdle)
		}
	}
}

func (n *TunnelNetwork) isClosed() bool {
	return n != nil && n.ctx != nil && n.ctx.Err() != nil
}

func (n *TunnelNetwork) isNetworkBoundContext(ctx context.Context) bool {
	if n == nil || n.ctx == nil {
		return false
	}
	if ctx.Done() == n.ctx.Done() {
		return true
	}
	w, ok := ctx.(*writeDeadlineCtx)
	return ok && w.parent == n.ctx
}

func (n *TunnelNetwork) deliver(ctx context.Context, connection *tunnelConn, wire []byte, retransmit bool) error {
	if err := n.ctx.Err(); err != nil {
		return err
	}
	if !n.isNetworkBoundContext(ctx) {
		requestCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(n.ctx, cancel)
		defer func() {
			stop()
			cancel()
		}()
		ctx = requestCtx
	}
	sender := n.sender
	connection.mu.Lock()
	if connection.coldState.handshakeFeedback != nil {
		sender = connection.coldState.handshakeFeedback
	}
	connection.mu.Unlock()
	if n.metrics != nil {
		n.metrics.AddStreamingPacketsSent(1)
		if retransmit {
			n.metrics.AddStreamingPacketsRetransmitted(1)
		}
	}
	if n.telemetryObserver != nil {
		var retrans uint64
		if retransmit {
			graceUntil := connection.migrationGraceUntil.Load()
			if graceUntil == 0 || n.now() >= graceUntil {
				retrans = 1
			}
		}
		n.telemetryObserver.ObserveRoutePacketOutcome(connection.peer, connection.ActiveNetwork(), 1, retrans)
	}
	return sender.SendTunnel(ctx, Delivery{
		From: n.localHash, To: connection.peer, FromPort: connection.localPort, ToPort: connection.remotePort,
		Protocol: ProtocolStreaming, Payload: wire, PinnedNetwork: connection.cold.pinnedNetwork,
	})
}

type scheduledSend struct {
	request sendRequest
	due     int64
	order   uint64
}

type sendSchedule struct {
	items []scheduledSend
	order uint64
}

func (h *sendSchedule) less(left, right int) bool {
	if h.items[left].due == h.items[right].due {
		return h.items[left].order < h.items[right].order
	}
	return h.items[left].due < h.items[right].due
}

func (h *sendSchedule) swap(left, right int) {
	h.items[left], h.items[right] = h.items[right], h.items[left]
}

func (h *sendSchedule) push(request sendRequest, due int64) {
	h.order++
	h.items = append(h.items, scheduledSend{request: request, due: due, order: h.order})
	for index := len(h.items) - 1; index > 0; {
		parent := (index - 1) / 2
		if !h.less(index, parent) {
			break
		}
		h.swap(index, parent)
		index = parent
	}
}

func (h *sendSchedule) peek() (scheduledSend, bool) {
	if len(h.items) == 0 {
		return scheduledSend{}, false
	}
	return h.items[0], true
}

func (h *sendSchedule) pop() scheduledSend {
	item := h.items[0]
	last := len(h.items) - 1
	h.items[0] = h.items[last]
	h.items[last] = scheduledSend{}
	h.items = h.items[:last]
	h.down(0)
	return item
}

func (h *sendSchedule) updateTop(due int64) {
	h.items[0].due = due
	h.down(0)
}

func (h *sendSchedule) down(index int) {
	for {
		left := 2*index + 1
		if left >= len(h.items) {
			return
		}
		child := left
		if right := left + 1; right < len(h.items) && h.less(right, left) {
			child = right
		}
		if !h.less(child, index) {
			return
		}
		h.swap(index, child)
		index = child
	}
}

func (h *sendSchedule) drainAll(dst []sendRequest) []sendRequest {
	for len(h.items) != 0 {
		dst = append(dst, h.pop().request)
	}
	return dst
}

type scheduledRetry struct {
	connection *tunnelConn
	due        int64
}

type retrySchedule struct {
	items []scheduledRetry
}

func (h *retrySchedule) less(left, right int) bool {
	return h.items[left].due < h.items[right].due
}

func (h *retrySchedule) swap(left, right int) {
	h.items[left], h.items[right] = h.items[right], h.items[left]
	h.items[left].connection.retryHeapIdx = left
	h.items[right].connection.retryHeapIdx = right
}

func (h *retrySchedule) upsert(connection *tunnelConn, due int64) {
	index := connection.retryHeapIdx
	if due == 0 {
		if index >= 0 {
			h.remove(index)
		}
		return
	}
	if index >= 0 {
		h.items[index].due = due
		h.fix(index)
		return
	}
	index = len(h.items)
	h.items = append(h.items, scheduledRetry{connection: connection, due: due})
	connection.retryHeapIdx = index
	for index > 0 {
		parent := (index - 1) / 2
		if !h.less(index, parent) {
			break
		}
		h.swap(index, parent)
		index = parent
	}
}

func (h *retrySchedule) peek() (scheduledRetry, bool) {
	if len(h.items) == 0 {
		return scheduledRetry{}, false
	}
	return h.items[0], true
}

func (h *retrySchedule) pop() scheduledRetry {
	return h.remove(0)
}

func (h *retrySchedule) remove(index int) scheduledRetry {
	item := h.items[index]
	item.connection.retryHeapIdx = -1
	last := len(h.items) - 1
	if index != last {
		h.items[index] = h.items[last]
		h.items[index].connection.retryHeapIdx = index
	}
	h.items[last] = scheduledRetry{}
	h.items = h.items[:last]
	if index < len(h.items) {
		h.fix(index)
	}
	return item
}

func (h *retrySchedule) down(index int) {
	for {
		left := 2*index + 1
		if left >= len(h.items) {
			return
		}
		child := left
		if right := left + 1; right < len(h.items) && h.less(right, left) {
			child = right
		}
		if !h.less(child, index) {
			return
		}
		h.swap(index, child)
		index = child
	}
}

func (h *retrySchedule) fix(index int) {
	for index > 0 {
		parent := (index - 1) / 2
		if !h.less(index, parent) {
			break
		}
		h.swap(index, parent)
		index = parent
	}
	h.down(index)
}

type multiLegEntry struct {
	network  string
	feedback HandshakeFeedback
	launched bool
	failed   bool
}

const (
	pendingFlagPresent       uint8 = 1 << 0
	pendingFlagRetransmitted uint8 = 1 << 1

	reorderedFlagPresent uint8 = 1 << 0
	reorderedFlagClose   uint8 = 1 << 1
)

// pendingMeta holds hot per-packet metadata in a 16-byte noscan struct
// (4 entries per 64B cache line, zero GC pointers) paired with pendingLease.
type pendingMeta struct {
	sentNano int64
	wireLen  uint16
	retries  uint8
	nacks    uint8
	flags    uint8
	_        [3]byte
}

// reorderedSlot stores one out-of-order received segment backed directly by a
// pooled slab lease so in-order draining transfers ownership without a second copy.
type reorderedSlot struct {
	lease  *pool.Lease
	length uint16
	flags  uint8
}

// readChunk holds one queued readable payload backed by a pooled slab lease.
type readChunk struct {
	lease  *pool.Lease
	length uint32
}

// tunnelConnState holds cold mu-guarded connection state (handshake, peer
// identity verification, delayed-ACK timer, and close sequence). Accessed
// exclusively via tunnelConn.coldState while holding tunnelConn.mu.
type tunnelConnState struct {
	peerIdentity      foundation.Identity
	peerSigningPublic []byte
	handshakeFeedback HandshakeFeedback
	multiLegs         []multiLegEntry
	preSynchronize    []deferredDelivery
	synchronize       []byte
	synchronizeLease  *wireLease
	ackTimer          *time.Timer

	syncSentNano       int64
	lastAckAdvanceNano int64
	cubic              dataplanestreaming.CubicState
	syncRetries        int
	peerOnce           sync.Once
	localCloseSequence uint32
	peerSigningType    foundation.SigningKeyType
	handshakeFailed    bool
	localReset         bool
	syncResendPending  bool
}

// tunnelConnCold holds cold connection metadata, deadlines, handshake/close
// coordination, and embedded mu-guarded cold state. Allocated once per
// connection so hot tunnelConn stays compact with a small GC scan span.
type tunnelConnCold struct {
	state         tunnelConnState
	readLimit     connDeadline
	writeLimit    connDeadline
	handshakeCtx  context.Context
	pinnedNetwork string
	activeNetwork atomic.Pointer[string]
	inboundKey    *inboundKey
	established   chan struct{}

	migrations      atomic.Uint64
	establishOnce   sync.Once
	applicationOnce sync.Once
	closeOnce       sync.Once
	gracefulOnce    sync.Once
	closeTimerOnce  sync.Once
	outbound        bool
	exclusivePort   bool
	standardConn    bool
	portReserved    bool
}

type tunnelConn struct {
	// Pointer-bearing hot fields grouped first to minimize GC ptrSpan.
	// +checklocks:readMu
	readCurrentLease *pool.Lease
	network          *TunnelNetwork
	cold             *tunnelConnCold
	// +checklocks:mu
	coldState *tunnelConnState
	// +checklocks:mu
	pendingMeta []pendingMeta
	// +checklocks:mu
	pendingLease []*wireLease
	// +checklocks:mu
	reordered []reorderedSlot
	// +checklocks:mu
	readRing        []readChunk
	readNotify      chan struct{}
	peerClosed      chan struct{}
	done            chan struct{}
	applicationDone chan struct{}
	wake            chan struct{}
	syncCompletion  sendCompletion

	// Non-pointer (noscan) hot fields below this line (not scanned by GC).
	mu   sync.Mutex
	peer foundation.Hash
	// +checklocks:mu
	rto dataplanestreaming.RTOEstimator
	// +checklocks:mu
	nextPacedNano int64
	// +checklocks:mu
	oldestSentNano      int64
	migrationGraceUntil atomic.Int64
	retryHeapIdx        int // owned exclusively by TunnelNetwork.maintain
	readQueueLimit      int32
	// +checklocks:mu
	readHead int32
	// +checklocks:mu
	readLen int32
	localID uint32
	// +checklocks:mu
	remoteID uint32
	// +checklocks:mu
	nextSequence uint32
	// +checklocks:mu
	expect uint32
	// +checklocks:mu
	highestAcked uint32
	// +checklocks:mu
	pendingBase uint32
	// +checklocks:mu
	pendingEnd uint32
	// +checklocks:mu
	recoverySeq       uint32
	path              atomic.Uint32
	applicationClosed atomic.Bool
	retryUpdateQueued atomic.Bool
	reorderedPending  atomic.Bool
	// +checklocks:mu
	congestion dataplanestreaming.CongestionWindow
	// +checklocks:mu
	pendingCount uint16
	// +checklocks:mu
	reorderedCount uint16
	// +checklocks:mu
	peerMaxPayloadSize uint16
	// +checklocks:mu
	unackedInOrder uint16
	localPort      uint16
	remotePort     uint16
	// +checklocks:mu
	paceCredits uint16
	// +checklocks:mu
	pipelinedInFlight uint16
	// +checklocks:mu
	inRecovery bool
	// +checklocks:mu
	peerClosedOK bool
	// +checklocks:mu
	localWriteClosed bool
	// +checklocks:mu
	reset bool
	// +checklocks:mu
	ackPending bool
	// +checklocks:mu
	pendingNonMonotonic bool

	readMu sync.Mutex
	// +checklocks:readMu
	readCurrentOff uint16
	// +checklocks:readMu
	readCurrentLen uint16
}

func (c *tunnelConn) deliveryContext() context.Context {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deliveryContextLocked()
}

// +checklocks:c.mu
func (c *tunnelConn) deliveryContextLocked() context.Context {
	if c.remoteID == 0 && c.cold.handshakeCtx != nil {
		return c.cold.handshakeCtx
	}
	return c.network.ctx
}

func (c *tunnelConn) acquireCompletion() *sendCompletion {
	if c.syncCompletion.value != nil && c.syncCompletion.inUse.CompareAndSwap(tunnelCompletionIdle, tunnelCompletionInUse) {
		select {
		case <-c.syncCompletion.value:
		default:
		}
		c.syncCompletion.refs.Store(2)
		return &c.syncCompletion
	}
	return c.network.acquireCompletion()
}

// +checklocks:c.mu
func (c *tunnelConn) growPendingLocked(neededSpan int) {
	newCap := max(pendingInitialCap, nextPow2(neededSpan))
	newMeta := make([]pendingMeta, newCap)
	newLease := make([]*wireLease, newCap)
	if len(c.pendingMeta) != 0 && c.pendingCount != 0 {
		oldMeta := c.pendingMeta
		oldLease := c.pendingLease
		oldMask := uint32(len(oldMeta) - 1)
		newMask := uint32(newCap - 1)
		for seq := c.pendingBase; seq != c.pendingEnd; seq++ {
			oldSlot := seq & oldMask
			if oldMeta[oldSlot].flags&pendingFlagPresent != 0 {
				newSlot := seq & newMask
				newMeta[newSlot] = oldMeta[oldSlot]
				newLease[newSlot] = oldLease[oldSlot]
			}
		}
	}
	c.pendingMeta = newMeta
	c.pendingLease = newLease
}

// +checklocks:c.mu
func (c *tunnelConn) putPendingLocked(seq uint32, wireLen uint16, lease *wireLease, sentNano int64, retransmitted bool) {
	flags := pendingFlagPresent
	if retransmitted {
		flags |= pendingFlagRetransmitted
	}
	if c.pendingCount == 0 {
		if len(c.pendingMeta) == 0 {
			c.pendingMeta = make([]pendingMeta, pendingInitialCap)
			c.pendingLease = make([]*wireLease, pendingInitialCap)
		}
		c.pendingBase = seq
		c.pendingEnd = seq + 1
		c.pendingCount = 1
		c.pendingNonMonotonic = false
		slot := seq & uint32(len(c.pendingMeta)-1)
		c.pendingMeta[slot] = pendingMeta{sentNano: sentNano, wireLen: wireLen, flags: flags}
		c.pendingLease[slot] = lease
		c.oldestSentNano = sentNano
		return
	}
	oldMask := uint32(len(c.pendingMeta) - 1)
	if seq != c.pendingEnd {
		c.pendingNonMonotonic = true
	} else if sentNano != 0 {
		prevSent := c.pendingMeta[(c.pendingEnd-1)&oldMask].sentNano
		if prevSent == 0 || sentNano < prevSent {
			c.pendingNonMonotonic = true
		}
	}
	newBase := c.pendingBase
	newEnd := c.pendingEnd
	if sequenceAfter(newBase, seq) {
		newBase = seq
		c.pendingNonMonotonic = true
	}
	if sequenceBeforeOrEqual(newEnd, seq) {
		newEnd = seq + 1
	}
	neededSpan := int(newEnd - newBase)
	if neededSpan > len(c.pendingMeta) {
		c.growPendingLocked(neededSpan)
	}
	c.pendingBase = newBase
	c.pendingEnd = newEnd
	slot := seq & uint32(len(c.pendingMeta)-1)
	overwroteOldest := false
	if c.pendingMeta[slot].flags&pendingFlagPresent != 0 {
		overwroteOldest = c.pendingMeta[slot].sentNano == c.oldestSentNano
		c.pendingLease[slot].release()
	} else {
		c.pendingCount++
	}
	c.pendingMeta[slot] = pendingMeta{sentNano: sentNano, wireLen: wireLen, flags: flags}
	c.pendingLease[slot] = lease
	if overwroteOldest {
		c.recomputeOldestSentLocked()
	} else if sentNano != 0 && (c.oldestSentNano == 0 || sentNano < c.oldestSentNano) {
		c.oldestSentNano = sentNano
	}
}

// markPendingSent stamps the wire-send timestamp on a pipelined pending entry
// whose sentNano was initially 0 and reports whether retry scheduling needs an
// update because oldestSentNano moved earlier (or was armed from 0).
//
// +checklocksexclude:c.mu
func (c *tunnelConn) markPendingSent(seq uint32, now int64) bool {
	if now <= 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasPendingLocked(seq) {
		return false
	}
	mask := uint32(len(c.pendingMeta) - 1)
	m := &c.pendingMeta[seq&mask]
	if m.sentNano != 0 {
		return false
	}
	m.sentNano = now
	retryNeeded := false
	if c.oldestSentNano == 0 || now < c.oldestSentNano {
		c.oldestSentNano = now
		retryNeeded = true
	}
	if seq == c.pendingBase {
		if c.oldestSentNano != 0 && now > c.oldestSentNano {
			c.pendingNonMonotonic = true
		}
	} else if !c.hasPendingLocked(seq - 1) {
		c.pendingNonMonotonic = true
	} else if prevSent := c.pendingMeta[(seq-1)&mask].sentNano; prevSent == 0 || prevSent > now {
		c.pendingNonMonotonic = true
	}
	return retryNeeded
}

// +checklocks:c.mu
func (c *tunnelConn) hasPendingLocked(seq uint32) bool {
	if c.pendingCount == 0 {
		return false
	}
	if sequenceAfter(c.pendingBase, seq) || !sequenceAfter(c.pendingEnd, seq) {
		return false
	}
	slot := seq & uint32(len(c.pendingMeta)-1)
	return c.pendingMeta[slot].flags&pendingFlagPresent != 0
}

// +checklocks:c.mu
func (c *tunnelConn) advancePendingBaseLocked() {
	mask := uint32(len(c.pendingMeta) - 1)
	for c.pendingBase != c.pendingEnd && c.pendingMeta[c.pendingBase&mask].flags&pendingFlagPresent == 0 {
		c.pendingBase++
	}
}

// +checklocks:c.mu
func (c *tunnelConn) retractPendingEndLocked() {
	mask := uint32(len(c.pendingMeta) - 1)
	for c.pendingEnd != c.pendingBase && c.pendingMeta[(c.pendingEnd-1)&mask].flags&pendingFlagPresent == 0 {
		c.pendingEnd--
	}
}

// +checklocks:c.mu
func (c *tunnelConn) recomputeOldestSentLocked() {
	if c.pendingCount == 0 {
		c.oldestSentNano = 0
		return
	}
	meta := c.pendingMeta
	mask := uint32(len(meta) - 1)
	var oldest int64
	for seq := c.pendingBase; seq != c.pendingEnd; seq++ {
		m := &meta[seq&mask]
		if m.flags&pendingFlagPresent == 0 || m.sentNano == 0 {
			continue
		}
		if oldest == 0 || m.sentNano < oldest {
			oldest = m.sentNano
		}
	}
	c.oldestSentNano = oldest
}

// +checklocks:c.mu
func (c *tunnelConn) refreshOldestSentLocked() {
	if c.pendingCount == 0 {
		c.oldestSentNano = 0
		c.pendingNonMonotonic = false
		return
	}
	mask := uint32(len(c.pendingMeta) - 1)
	head := &c.pendingMeta[c.pendingBase&mask]
	if c.pendingCount == 1 {
		c.oldestSentNano = head.sentNano
		c.pendingNonMonotonic = false
		return
	}
	if !c.pendingNonMonotonic && head.flags&pendingFlagRetransmitted == 0 && head.sentNano != 0 {
		c.oldestSentNano = head.sentNano
		return
	}
	c.recomputeOldestSentLocked()
}

// +checklocks:c.mu
func (c *tunnelConn) deletePendingLocked(seq uint32) {
	if !c.hasPendingLocked(seq) {
		return
	}
	mask := uint32(len(c.pendingMeta) - 1)
	slot := seq & mask
	removedSent := c.pendingMeta[slot].sentNano
	c.pendingLease[slot].release()
	c.pendingLease[slot] = nil
	c.pendingMeta[slot] = pendingMeta{}
	c.pendingCount--
	if c.pendingCount == 0 {
		c.pendingBase = 0
		c.pendingEnd = 0
		c.oldestSentNano = 0
		c.pendingNonMonotonic = false
		return
	}
	if seq == c.pendingBase {
		c.advancePendingBaseLocked()
	}
	if seq+1 == c.pendingEnd {
		c.retractPendingEndLocked()
	}
	if removedSent != 0 && removedSent == c.oldestSentNano {
		c.refreshOldestSentLocked()
	}
}

// +checklocks:c.mu
func (c *tunnelConn) clearPendingLocked() {
	if c.pendingCount != 0 {
		mask := uint32(len(c.pendingMeta) - 1)
		for seq := c.pendingBase; seq != c.pendingEnd; seq++ {
			slot := seq & mask
			if c.pendingMeta[slot].flags&pendingFlagPresent != 0 {
				c.pendingLease[slot].release()
				c.pendingLease[slot] = nil
				c.pendingMeta[slot] = pendingMeta{}
			}
		}
	}
	c.pendingBase = 0
	c.pendingEnd = 0
	c.pendingCount = 0
	c.oldestSentNano = 0
	c.pendingNonMonotonic = false
	c.pendingMeta = nil
	c.pendingLease = nil
}

// +checklocks:c.mu
func (c *tunnelConn) growReorderedLocked(needed int) {
	newCap := max(reorderedInitialCap, nextPow2(needed))
	newRing := make([]reorderedSlot, newCap)
	if len(c.reordered) != 0 && c.reorderedCount != 0 {
		oldRing := c.reordered
		oldMask := uint32(len(oldRing) - 1)
		newMask := uint32(newCap - 1)
		for d := uint32(0); d < uint32(len(oldRing)); d++ {
			seq := c.expect + d
			oldSlot := oldRing[seq&oldMask]
			if oldSlot.flags&reorderedFlagPresent != 0 {
				newRing[seq&newMask] = oldSlot
			}
		}
	}
	c.reordered = newRing
}

// +checklocks:c.mu
func (c *tunnelConn) hasReorderedLocked(seq uint32) bool {
	if c.reorderedCount == 0 {
		return false
	}
	dist := seq - c.expect
	if dist >= uint32(len(c.reordered)) {
		return false
	}
	return c.reordered[seq&uint32(len(c.reordered)-1)].flags&reorderedFlagPresent != 0
}

// +checklocks:c.mu
func (c *tunnelConn) putReorderedLocked(seq uint32, payload []byte, closeFlag bool) bool {
	dist := seq - c.expect
	if int(dist) >= len(c.reordered) {
		c.growReorderedLocked(int(dist) + 1)
	}
	mask := uint32(len(c.reordered) - 1)
	slot := &c.reordered[seq&mask]
	if slot.flags&reorderedFlagPresent != 0 {
		return true
	}
	var lease *pool.Lease
	payloadLen := uint16(0)
	if len(payload) > 0 && !c.applicationClosed.Load() {
		var ok bool
		lease, ok = pool.AcquireLease(len(payload))
		if !ok {
			return false
		}
		dst, ok := lease.Bytes(len(payload))
		if !ok {
			lease.ReleaseSensitive()
			return false
		}
		copy(dst, payload)
		payloadLen = uint16(len(payload))
	}
	flags := reorderedFlagPresent
	if closeFlag {
		flags |= reorderedFlagClose
	}
	*slot = reorderedSlot{
		lease:  lease,
		length: payloadLen,
		flags:  flags,
	}
	c.reorderedCount++
	return true
}

// +checklocks:c.mu
func (c *tunnelConn) clearReorderedLocked() {
	for i := range c.reordered {
		if c.reordered[i].lease != nil {
			c.reordered[i].lease.ReleaseSensitive()
			c.reordered[i].lease = nil
		}
	}
	c.reordered = nil
	c.reorderedCount = 0
	c.reorderedPending.Store(false)
}

// +checklocks:c.mu
func (c *tunnelConn) growReadRingLocked() {
	oldCap := len(c.readRing)
	maxCap := nextPow2(int(c.readQueueLimit))
	newCap := min(cmp.Or(oldCap*2, min(readRingInitialCap, maxCap)), maxCap)
	newRing := make([]readChunk, newCap)
	if c.readLen > 0 {
		head := int(c.readHead)
		count := int(c.readLen)
		first := min(count, oldCap-head)
		copy(newRing, c.readRing[head:head+first])
		if first < count {
			copy(newRing[first:], c.readRing[:count-first])
		}
	}
	c.readRing = newRing
	c.readHead = 0
}

// +checklocks:c.mu
func (c *tunnelConn) pushReadChunkLocked(chunk readChunk) bool {
	if c.readLen >= c.readQueueLimit {
		return false
	}
	if int(c.readLen) == len(c.readRing) {
		c.growReadRingLocked()
	}
	mask := len(c.readRing) - 1
	tail := (int(c.readHead) + int(c.readLen)) & mask
	c.readRing[tail] = chunk
	c.readLen++
	select {
	case c.readNotify <- struct{}{}:
	default:
	}
	return true
}

// +checklocks:c.mu
func (c *tunnelConn) popReadChunkLocked() (readChunk, bool) {
	if c.readLen == 0 {
		return readChunk{}, false
	}
	head := int(c.readHead)
	chunk := c.readRing[head]
	c.readRing[head] = readChunk{}
	c.readHead = int32((head + 1) & (len(c.readRing) - 1))
	c.readLen--
	return chunk, true
}

func (c *tunnelConn) paceDue(now int64) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paceDueLocked(now)
}

// +checklocks:c.mu
func (c *tunnelConn) paceDueLocked(now int64) int64 {
	if c.nextPacedNano == 0 {
		return now
	}
	return c.nextPacedNano
}

func (c *tunnelConn) advancePace(now int64) {
	c.mu.Lock()
	c.advancePaceLocked(now)
	c.mu.Unlock()
}

// paceQuantumLocked returns the token-bucket pacing burst quantum for dedicated
// networks with disableMinPaceFloor enabled, and 1 otherwise.
//
// +checklocks:c.mu
func (c *tunnelConn) paceQuantumLocked() int {
	if c.network == nil || !c.network.disableMinPaceFloor {
		return 1
	}
	window := max(time.Duration(c.congestion.Window()), 1)
	maxQ := min(64, max(4, int(window)/4))
	rtt := c.rto.SRTT()
	if rtt <= 0 {
		rtt = c.rto.RTO()
	}
	interval := rtt / (window * 8)
	if interval > 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	if rtt < 2*time.Millisecond || interval <= 0 {
		return maxQ
	}
	if interval >= time.Millisecond {
		return 1
	}
	q := int((time.Millisecond + interval - 1) / interval)
	return min(max(q, 1), maxQ)
}

// +checklocks:c.mu
func (c *tunnelConn) advancePaceLocked(now int64) {
	window := max(time.Duration(c.congestion.Window()), 1)
	rtt := c.rto.SRTT()
	if rtt <= 0 {
		rtt = c.rto.RTO()
	}
	interval := rtt / (window * 8)
	if c.network != nil && c.network.disableMinPaceFloor {
		if rtt < 2*time.Millisecond || interval <= 0 {
			c.paceCredits = 0
			if c.nextPacedNano <= now {
				c.nextPacedNano = 0
			}
			return
		}
		if interval > 10*time.Millisecond {
			interval = 10 * time.Millisecond
		}
		quantum := c.paceQuantumLocked()
		if quantum <= 1 {
			c.paceCredits = 0
			if next := now + int64(interval); next > c.nextPacedNano {
				c.nextPacedNano = next
			}
			return
		}
		if now < c.nextPacedNano && c.paceCredits == 0 {
			return
		}
		if c.paceCredits == 0 {
			c.paceCredits = uint16(quantum)
		} else {
			c.paceCredits = min(c.paceCredits, uint16(quantum))
		}
		c.paceCredits--
		if c.paceCredits == 0 {
			if next := now + int64(quantum)*int64(interval); next > c.nextPacedNano {
				c.nextPacedNano = next
			}
		}
		return
	}
	if interval < 25*time.Microsecond {
		interval = 25 * time.Microsecond
	}
	if interval > 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	if interval == 0 {
		if c.nextPacedNano <= now {
			c.nextPacedNano = 0
		}
	} else if next := now + int64(interval); next > c.nextPacedNano {
		c.nextPacedNano = next
	}
}

func (c *tunnelConn) schedulePacedSend(now int64, dispatchIfReady bool) (paceDue, retryDue int64, dispatched bool) {
	c.mu.Lock()
	paceDue = c.paceDueLocked(now)
	retryDue = c.retryDueLocked()
	if dispatchIfReady && now >= paceDue {
		c.advancePaceLocked(now)
		dispatched = true
	}
	c.mu.Unlock()
	return paceDue, retryDue, dispatched
}

func (c *tunnelConn) tryAdvancePace(now, scheduledDue int64, advance bool) (actualDue int64, ready bool) {
	c.mu.Lock()
	actualDue = c.paceDueLocked(now)
	if actualDue <= scheduledDue && now >= actualDue {
		ready = true
		if advance {
			c.advancePaceLocked(now)
		}
	}
	c.mu.Unlock()
	return actualDue, ready
}

func (c *tunnelConn) retryDue() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.retryDueLocked()
}

// +checklocks:c.mu
func (c *tunnelConn) retryDueLocked() int64 {
	if c.isDoneLocked() {
		return 0
	}
	var due int64
	rto := int64(c.rto.RTO())
	if len(c.coldState.synchronize) != 0 && c.coldState.syncSentNano != 0 {
		due = c.coldState.syncSentNano + rto
	}
	if c.oldestSentNano != 0 {
		candidate := c.oldestSentNano + rto
		if due == 0 || candidate < due {
			due = candidate
		}
	}
	return due
}

func (c *tunnelConn) handle(ctx context.Context, delivery Delivery, packet Packet) error {
	handleRejected := delivery.From != c.peer || (delivery.FromPort != 0 && delivery.FromPort != c.remotePort)
	if !handleRejected {
		handleRejected = (delivery.ToPort != 0 && delivery.ToPort != c.localPort)
	}
	if handleRejected {
		return ErrTunnelDestination
	}

	var sendACK, sendReset, finishClose, startCloseTimer, peerClosedOK bool
	var throttleDelayMs uint16
	var fastRetransmit []leasedSend
	var deferred []deferredDelivery
	var rttBuf [16]time.Duration
	rttSamples := rttBuf[:0]
	var canceledMultiLegs []HandshakeFeedback
	var establishedFeedback HandshakeFeedback
	var inboundCurrent bool
	now := c.network.now()
	c.mu.Lock()
	if c.isDoneLocked() || c.coldState.handshakeFailed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.remoteID == 0 && packet.Flags&(FlagSynchronize|FlagReset) == 0 {
		err := c.queuePreSynchronizeLocked(delivery, packet)
		c.mu.Unlock()
		return err
	}
	// A repeated SYN reply means the peer may have lost our initial ACK.
	sendACK = c.remoteID != 0 && packet.Flags&FlagSynchronize != 0
	if packet.Flags&FlagReset == 0 && packet.Flags&FlagDelayRequested != 0 && len(packet.Options) < 2 {
		c.mu.Unlock()
		return invalidTunnelPacket("truncated delay option", packet)
	}
	var peerSynRTT time.Duration
	var peerWinFeedback HandshakeFeedback
	var becameEstablished bool
	var err error
	peerSynRTT, peerWinFeedback, canceledMultiLegs, becameEstablished, err = c.preparePeerLocked(delivery, packet, now)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	if peerSynRTT > 0 {
		rttSamples = append(rttSamples, peerSynRTT)
	}
	if peerWinFeedback != nil {
		establishedFeedback = peerWinFeedback
	}
	if packet.Flags&FlagReset != 0 {
		c.reset = true
		c.peerClosedOK = true
		c.signalPeerClosedLocked()
		c.mu.Unlock()
		c.network.mu.Lock()
		c.network.releasePortLocked(c)
		c.network.mu.Unlock()
		c.abort(false)
		return ErrTunnelReset
	}
	// Classify whether this authenticated packet is current/advancing before
	// handleSequenceLocked advances c.expect, so responder return-path switching
	// can distinguish fresh packets from tail-of-upload duplicate retransmissions.
	hasSequenceData := packet.Flags&FlagSynchronize == 0 && (packet.Sequence != 0 || len(packet.Payload) != 0 || packet.Flags&FlagClose != 0)
	inboundCurrent = packet.Flags&FlagSynchronize != 0 ||
		(hasSequenceData && !sequenceAfter(c.expect, packet.Sequence)) ||
		(packet.Flags&FlagNoACK == 0 && sequenceAfter(packet.AckThrough, c.highestAcked))
	if packet.Flags&FlagNoACK == 0 && sequenceAfter(packet.AckThrough, c.highestAcked) {
		c.highestAcked = packet.AckThrough
		c.coldState.lastAckAdvanceNano = now
	}
	if packet.Flags&FlagDelayRequested != 0 {
		delayMs := binary.BigEndian.Uint16(packet.Options[:2])
		if delayMs > 0 {
			c.paceCredits = 0
			pauseMs := min(uint32(delayMs), 200)
			if delayUntil := now + int64(time.Duration(pauseMs)*time.Millisecond); delayUntil > c.nextPacedNano {
				c.nextPacedNano = delayUntil
			}
			if delayMs >= 60000 {
				c.congestion.FastRecoveryCubic(now, &c.coldState.cubic)
			}
		}
	}
	if c.remoteID != 0 && len(c.coldState.preSynchronize) != 0 {
		deferred, c.coldState.preSynchronize = c.coldState.preSynchronize, nil
	}
	retryChanged := packet.Flags&FlagNoACK == 0
	if retryChanged {
		if !containsNACK(packet.NACKs, 0) {
			if synRTT := c.observeSynchronizeRTTLocked(now); synRTT > 0 {
				rttSamples = append(rttSamples, synRTT)
			}
			c.releaseSynchronizeLocked()
			if c.coldState.handshakeFeedback != nil {
				establishedFeedback = c.coldState.handshakeFeedback
				c.coldState.handshakeFeedback = nil
			}
		}
		pendingBefore := c.pendingCount
		fastRetransmit, rttSamples = c.acknowledgeWithRTTLocked(packet.AckThrough, packet.NACKs, now, rttSamples)
		if c.pendingCount < pendingBefore {
			c.coldState.lastAckAdvanceNano = now
		}
	}
	if hasSequenceData {
		var needACK, immediateACK bool
		needACK, sendReset, immediateACK, throttleDelayMs = c.handleSequenceLocked(packet)
		if needACK {
			if immediateACK || sendACK || c.network.effectiveDelayedACKPackets() <= 1 {
				sendACK = true
			} else {
				c.scheduleDelayedACKLocked()
			}
		}
		if c.coldState.handshakeFeedback != nil {
			establishedFeedback = c.coldState.handshakeFeedback
			c.coldState.handshakeFeedback = nil
		}
	}
	if c.localWriteClosed {
		if c.pendingCount == 0 {
			finishClose = c.peerClosedOK
			startCloseTimer = !finishClose
		}
	}
	peerClosedOK = c.peerClosedOK && !c.reset && !c.coldState.localReset
	if finishClose && c.ackPending {
		sendACK = true
	}
	c.mu.Unlock()
	if establishedFeedback != nil {
		establishedFeedback.Established()
		nextPath := feedbackConnectionPath(establishedFeedback)
		c.mu.Lock()
		if c.cold.migrations.Load() == 0 {
			c.path.Store(uint32(nextPath))
		}
		c.mu.Unlock()
	}
	for _, losing := range canceledMultiLegs {
		cancelHandshakeFeedback(losing)
	}
	if becameEstablished {
		c.markEstablished()
	}
	if len(rttSamples) != 0 {
		activeNet := c.ActiveNetwork()
		for _, sample := range rttSamples {
			if c.network.metrics != nil {
				c.network.metrics.RecordStreamingRTTMicros(uint64(max(sample.Microseconds(), 1)))
			}
			if c.network.telemetryObserver != nil {
				c.network.telemetryObserver.ObserveRouteRTT(c.peer, activeNet, sample)
			}
		}
	}
	if delivery.InboundNetwork != "" && c.network.telemetryObserver != nil {
		c.network.telemetryObserver.ObserveInboundNetwork(c.peer, delivery.InboundNetwork, inboundCurrent)
	}
	if retryChanged {
		c.network.scheduleRetry(c)
	}
	if sendReset {
		c.abort(true)
		for _, unsent := range fastRetransmit {
			unsent.lease.release()
		}
		return ErrTunnelBackpressure
	}
	for index, resend := range fastRetransmit {
		if err := c.queueProtocolRequest(sendRequest{connection: c, wire: resend.wire, lease: resend.lease, ctx: c.network.ctx, retransmit: true, expendable: true}); err != nil {
			for _, unsent := range fastRetransmit[index+1:] {
				unsent.lease.release()
			}
			if !errors.Is(err, ErrTunnelBackpressure) {
				return err
			}
			break
		}
	}
	if sendACK {
		// Allow final ACKs acknowledging a peer FlagClose to drain even if a
		// simultaneous close tears down the connection before delivery runs.
		if err := c.sendACKWithDelay(finishClose || peerClosedOK, throttleDelayMs); err != nil && !errors.Is(err, ErrTunnelBackpressure) {
			return err
		}
	}
	if finishClose {
		c.abort(false)
	} else if startCloseTimer {
		c.scheduleGracefulCleanup()
	}
	for _, pending := range deferred {
		if err := c.network.HandleDelivery(ctx, pending.delivery); err != nil {
			return err
		}
	}
	return nil
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) preparePeerLocked(delivery Delivery, packet Packet, now int64) (time.Duration, HandshakeFeedback, []HandshakeFeedback, bool, error) {
	if c.remoteID != 0 || packet.Flags&FlagReset != 0 {
		// Java authenticates RESET by recipient ID and signature, not reply ID.
		if packet.SendStreamID != c.localID || (packet.Flags&FlagReset == 0 && packet.ReceiveStreamID != c.remoteID) {
			return 0, nil, nil, false, invalidTunnelPacket("stream ID mismatch", packet)
		}
		if packet.Flags&(FlagSynchronize|FlagClose|FlagReset) == 0 {
			return 0, nil, nil, false, nil
		}
		known := controlPeer{
			identity: c.coldState.peerIdentity, signingType: c.coldState.peerSigningType,
			signingPublic: c.coldState.peerSigningPublic,
		}
		_, peerMaxPayloadSize, err := verifyControl(packet, delivery.Payload, delivery.From, &known, c.remoteID == 0 || packet.Flags&FlagSynchronize != 0)
		if err != nil {
			return 0, nil, nil, false, err
		}
		c.updatePeerMaxPayloadSizeLocked(peerMaxPayloadSize)
		return 0, nil, nil, false, nil
	}
	if packet.Flags&FlagSynchronize == 0 {
		return 0, nil, nil, false, invalidTunnelPacket("invalid packet before SYN reply", packet)
	}
	invalidSynchronize := packet.Flags&FlagNoACK != 0 ||
		packet.SendStreamID != c.localID || packet.ReceiveStreamID == 0 ||
		packet.Sequence != 0 || packet.NACKCount != 0
	if invalidSynchronize {
		return 0, nil, nil, false, invalidTunnelPacket("invalid SYN reply", packet)
	}
	peer, peerMaxPayloadSize, err := verifyControl(packet, delivery.Payload, delivery.From, nil, true)
	if err != nil {
		return 0, nil, nil, false, fmt.Errorf("streaming SYN reply control: %w", err)
	}
	if !c.enqueuePayloadLocked(packet.Payload) {
		return 0, nil, nil, false, ErrTunnelBackpressure
	}
	c.setPeerControlLocked(peer)
	c.updatePeerMaxPayloadSizeLocked(peerMaxPayloadSize)
	c.remoteID = packet.ReceiveStreamID
	synRTT := c.observeSynchronizeRTTLocked(now)
	c.releaseSynchronizeLocked()
	winFeedback, loseFeedbacks := c.settleMultiLegsLocked(delivery.InboundNetwork)
	if winFeedback == nil && delivery.InboundNetwork != "" {
		c.setActiveNetwork(delivery.InboundNetwork)
	}
	return synRTT, winFeedback, loseFeedbacks, true, nil
}

type deferredDelivery struct {
	sequence uint32
	flags    uint16
	delivery Delivery
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) queuePreSynchronizeLocked(delivery Delivery, packet Packet) error {
	initialWindow := int(c.network.effectiveInitialWindow())
	if packet.SendStreamID != c.localID || packet.ReceiveStreamID == 0 || packet.Sequence >= uint32(initialWindow) {
		return invalidTunnelPacket("invalid packet before SYN reply", packet)
	}
	retained := deferredDelivery{sequence: packet.Sequence, flags: packet.Flags, delivery: delivery}
	retained.delivery.Payload = append([]byte(nil), delivery.Payload...)
	for index := range c.coldState.preSynchronize {
		existing := &c.coldState.preSynchronize[index]
		if existing.sequence == retained.sequence && existing.flags == retained.flags {
			*existing = retained
			return nil
		}
	}
	if len(c.coldState.preSynchronize) >= initialWindow {
		return ErrTunnelBackpressure
	}
	c.coldState.preSynchronize = append(c.coldState.preSynchronize, retained)
	return nil
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) handleSequenceLocked(packet Packet) (needACK, sendReset, immediateACK bool, throttleDelayMs uint16) {
	soft := c.network != nil && c.network.softBackpressure
	closeFlag := packet.Flags&FlagClose != 0
	if packet.Sequence == c.expect {
		if soft && c.hasReorderedLocked(c.expect) {
			c.drainReorderedLocked()
			return true, false, true, 50
		}
		hadReordered := c.reorderedCount != 0
		delivered, ok := c.enqueueExpectedLocked(packet.Payload, closeFlag, soft)
		if !ok {
			if soft {
				return true, false, true, 50
			}
			return false, true, false, 0
		}
		c.unackedInOrder += uint16(delivered)
		if soft && c.readQueueLimit >= 4 && c.readLen >= (3*c.readQueueLimit)/4 {
			throttleDelayMs = 15
		}
		immediateACK = hadReordered || c.reorderedCount != 0 || closeFlag || throttleDelayMs != 0 ||
			int(c.unackedInOrder) >= c.network.effectiveDelayedACKPackets()
		return true, false, immediateACK, throttleDelayMs
	}
	if !sequenceAfter(packet.Sequence, c.expect) {
		return true, false, true, 0
	}
	dist := packet.Sequence - c.expect
	maxWin := int(c.network.effectiveMaxWindow())
	maxCap := nextPow2(maxWin + 2)
	if dist >= uint32(maxCap) {
		return true, false, true, 0
	}
	if int(c.reorderedCount) >= maxWin {
		if soft {
			return true, false, true, 50
		}
		return false, true, false, 0
	}
	if !c.hasReorderedLocked(packet.Sequence) {
		if !c.putReorderedLocked(packet.Sequence, packet.Payload, closeFlag) {
			if soft {
				return true, false, true, 50
			}
			return false, true, false, 0
		}
	}
	if soft && c.readQueueLimit >= 4 && c.readLen >= (3*c.readQueueLimit)/4 {
		return true, false, true, 25
	}
	return true, false, true, 0
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) enqueueExpectedLocked(payload []byte, closeFlag, soft bool) (int, bool) {
	if !c.enqueuePayloadLocked(payload) {
		return 0, false
	}
	if closeFlag {
		c.peerClosedOK = true
		c.signalPeerClosedLocked()
	}
	c.expect++
	delivered, complete := c.drainReorderedLocked()
	return 1 + delivered, complete || soft
}

// drainReorderedLocked moves contiguous entries from c.reordered into c.readRing
// starting at c.expect without copying payloads a second time. Under
// softBackpressure, any remaining contiguous entry stays parked in c.reordered
// until Read drains c.readRing so already-ACKed packets are never discarded.
//
// +checklocks:c.mu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) drainReorderedLocked() (int, bool) {
	if c.reorderedCount == 0 {
		c.reorderedPending.Store(false)
		return 0, true
	}
	ring := c.reordered
	mask := uint32(len(ring) - 1)
	delivered := 0
	for c.reorderedCount > 0 {
		slot := &ring[c.expect&mask]
		if slot.flags&reorderedFlagPresent == 0 {
			c.reorderedPending.Store(false)
			return delivered, true
		}
		if !c.enqueueLeasedReceivedLocked(slot.lease, slot.length, slot.flags&reorderedFlagClose != 0) {
			c.reorderedPending.Store(true)
			return delivered, false
		}
		*slot = reorderedSlot{}
		c.reorderedCount--
		c.expect++
		delivered++
	}
	c.reorderedPending.Store(false)
	return delivered, true
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) acknowledgeLocked(through uint32, nacks []byte, now int64) []leasedSend {
	resend, _ := c.acknowledgeWithRTTLocked(through, nacks, now, nil)
	return resend
}

// +checklocks:c.mu
func (c *tunnelConn) observeAckRTTLocked(meta pendingMeta, now int64) time.Duration {
	if meta.flags&pendingFlagRetransmitted != 0 || meta.sentNano == 0 {
		return 0
	}
	sample := time.Duration(now - meta.sentNano)
	if sample <= 0 {
		return 0
	}
	c.rto.Observe(sample)
	return sample
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) acknowledgeWithRTTLocked(through uint32, nacks []byte, now int64, rttSamples []time.Duration) ([]leasedSend, []time.Duration) {
	if len(nacks)%4 != 0 || len(nacks) > 4*c.network.effectiveMaxNACKs() {
		return nil, rttSamples
	}
	if c.pendingCount == 0 || sequenceAfter(c.pendingBase, through) {
		return nil, rttSamples
	}
	inMigrationGrace := now < c.migrationGraceUntil.Load()
	recordRTT := c.network != nil && (c.network.metrics != nil || c.network.telemetryObserver != nil)
	limit := c.pendingEnd
	if !sequenceBeforeOrEqual(c.pendingEnd-1, through) {
		limit = through + 1
	}
	meta := c.pendingMeta
	leases := c.pendingLease
	mask := uint32(len(meta) - 1)
	var acknowledged uint16
	var resend []leasedSend
	oldestDirty := false
	span := limit - c.pendingBase
	useBitset := len(nacks) > 0 && span <= 2048
	var nackBits [32]uint64
	if useBitset {
		for offset := 0; offset+4 <= len(nacks); offset += 4 {
			nackSeq := binary.BigEndian.Uint32(nacks[offset : offset+4])
			diff := nackSeq - c.pendingBase
			if diff < span {
				nackBits[diff>>6] |= uint64(1) << (diff & 63)
			}
		}
	}
	for seq := c.pendingBase; seq != limit; seq++ {
		slot := seq & mask
		m := &meta[slot]
		if m.flags&pendingFlagPresent == 0 {
			continue
		}
		isNACKed := false
		if len(nacks) > 0 {
			if useBitset {
				diff := seq - c.pendingBase
				isNACKed = (nackBits[diff>>6] & (uint64(1) << (diff & 63))) != 0
			} else {
				isNACKed = containsNACK(nacks, seq)
			}
		}
		if !isNACKed {
			if sample := c.observeAckRTTLocked(*m, now); sample > 0 && recordRTT {
				rttSamples = append(rttSamples, sample)
			}
			if m.sentNano == c.oldestSentNano {
				oldestDirty = true
			}
			leases[slot].release()
			leases[slot] = nil
			*m = pendingMeta{}
			c.pendingCount--
			acknowledged++
			continue
		}
		// During the brief migration grace window, suppress NACK fast-retransmit
		// and cwnd collapse caused by temporary packet reordering across old vs new paths.
		if inMigrationGrace {
			continue
		}
		// Every data packet carries an ACK; only explicit NACKs signal loss.
		// Fast retransmit once per packet so an in-flight retry cannot exhaust
		// the retry budget on more copies of the same loss report.
		if m.nacks >= 3 || m.sentNano == 0 {
			continue
		}
		m.nacks++
		if m.nacks == 3 && int(m.retries) < c.network.maxRetries {
			if m.sentNano == c.oldestSentNano {
				oldestDirty = true
			}
			if m.retries < 255 {
				m.retries++
			}
			m.flags |= pendingFlagRetransmitted
			m.sentNano = now
			lease := leases[slot]
			lease.retain()
			resend = append(resend, leasedSend{wire: lease.bytes(int(m.wireLen)), lease: lease})
		}
	}
	if c.pendingCount == 0 {
		c.pendingBase = 0
		c.pendingEnd = 0
		c.oldestSentNano = 0
		c.pendingNonMonotonic = false
	} else {
		if acknowledged != 0 {
			c.advancePendingBaseLocked()
			c.retractPendingEndLocked()
		}
		if oldestDirty {
			c.refreshOldestSentLocked()
		}
	}
	if acknowledged != 0 {
		if c.inRecovery && sequenceBeforeOrEqual(c.recoverySeq, through) {
			c.inRecovery = false
		}
		c.rto.ResetBackoff()
		rtt := c.rto.SRTT()
		if rtt <= 0 {
			rtt = c.rto.RTO()
		}
		c.congestion.AcknowledgeCubic(acknowledged, now, rtt, &c.coldState.cubic)
		c.signalWakeLocked()
	}
	if len(resend) != 0 {
		// RFC 6582: reduce the congestion window at most once per recovery flight.
		if !c.inRecovery {
			c.inRecovery = true
			c.recoverySeq = c.nextSequence - 1
			c.congestion.FastRecoveryCubic(now, &c.coldState.cubic)
		}
		if int(c.pendingCount) < int(c.congestion.Window()) {
			c.signalWakeLocked()
		}
	}
	return resend, rttSamples
}

// +checklocks:c.mu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) enqueueLeasedReceivedLocked(lease *pool.Lease, length uint16, closeFlag bool) bool {
	if c.applicationClosed.Load() {
		if lease != nil {
			lease.ReleaseSensitive()
		}
	} else if length != 0 && !c.pushReadChunkLocked(readChunk{lease: lease, length: uint32(length)}) {
		return false
	}
	if closeFlag {
		c.peerClosedOK = true
		c.signalPeerClosedLocked()
	}
	return true
}

// +checklocks:c.mu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) enqueuePayloadLocked(payload []byte) bool {
	if len(payload) == 0 || c.applicationClosed.Load() {
		return true
	}
	if c.readLen >= c.readQueueLimit {
		return false
	}
	lease, ok := pool.AcquireLease(len(payload))
	if !ok {
		return false
	}
	copyPayload, ok := lease.Bytes(len(payload))
	if !ok {
		lease.ReleaseSensitive()
		return false
	}
	copy(copyPayload, payload)
	if !c.pushReadChunkLocked(readChunk{lease: lease, length: uint32(len(payload))}) {
		lease.ReleaseSensitive()
		return false
	}
	return true
}

func (c *tunnelConn) sendSynchronize(ctx context.Context, originator bool) error {
	c.mu.Lock()
	var packet Packet
	if originator {
		packet = Packet{ReceiveStreamID: c.localID, Sequence: 0, NACKCount: 8, NACKs: c.peer[:], Flags: FlagSynchronize | FlagSignatureIncluded | FlagFromIncluded | FlagMaxPacketSize | FlagNoACK}
	} else {
		packet = Packet{SendStreamID: c.remoteID, ReceiveStreamID: c.localID, Sequence: 0, Flags: FlagSynchronize | FlagSignatureIncluded | FlagFromIncluded | FlagMaxPacketSize}
	}
	wire, err := c.network.signedControl(packet, controlOptions{includeFrom: true, includeMax: true})
	var lease *wireLease
	abortOnFailure := !originator && c.coldState.handshakeFeedback == nil
	if err == nil {
		wire, lease = leaseWire(wire)
		c.releaseSynchronizeLocked()
		c.coldState.synchronize = wire
		c.coldState.synchronizeLease = lease
		c.coldState.syncSentNano = c.network.now()
		c.coldState.syncRetries++
		lease.retain()
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if originator {
		err = c.sendWireOwned(ctx, wire, lease)
	} else {
		err = c.queueProtocolRequest(sendRequest{connection: c, wire: wire, lease: lease, ctx: c.network.ctx, abortOnFailure: abortOnFailure})
	}
	if err != nil {
		c.mu.Lock()
		if len(c.coldState.synchronize) != 0 && &c.coldState.synchronize[0] == &wire[0] {
			c.releaseSynchronizeLocked()
		}
		c.mu.Unlock()
	}
	return err
}

// resendInboundSynchronize replies to a duplicate SYN atomically under c.mu.
// Established streams receive a stateless, expendable SYN-ACK without
// re-arming SYN-ACK retransmissions or aborting the live stream on backpressure.
func (c *tunnelConn) resendInboundSynchronize(_ context.Context) error {
	c.mu.Lock()
	if c.remoteID == 0 || c.isDoneLocked() || c.reset || c.coldState.localReset {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.coldState.syncResendPending {
		c.mu.Unlock()
		return nil
	}
	c.coldState.syncResendPending = true
	packet := Packet{
		SendStreamID:    c.remoteID,
		ReceiveStreamID: c.localID,
		Sequence:        0,
		Flags:           FlagSynchronize | FlagSignatureIncluded | FlagFromIncluded | FlagMaxPacketSize,
	}
	if len(c.coldState.synchronize) == 0 {
		c.mu.Unlock()
		wire, err := c.network.signedControl(packet, controlOptions{includeFrom: true, includeMax: true})
		if err != nil {
			c.mu.Lock()
			c.coldState.syncResendPending = false
			c.mu.Unlock()
			return err
		}
		wire, lease := leaseWire(wire)
		return c.queueProtocolRequest(sendRequest{
			connection: c,
			wire:       wire,
			lease:      lease,
			ctx:        c.network.ctx,
			expendable: true,
			syncResend: true,
		})
	}
	wire, err := c.network.signedControl(packet, controlOptions{includeFrom: true, includeMax: true})
	var lease *wireLease
	abortOnFailure := c.coldState.handshakeFeedback == nil
	if err == nil {
		wire, lease = leaseWire(wire)
		c.releaseSynchronizeLocked()
		c.coldState.synchronize = wire
		c.coldState.synchronizeLease = lease
		c.coldState.syncSentNano = c.network.now()
		c.coldState.syncRetries++
		lease.retain()
	} else {
		c.coldState.syncResendPending = false
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	err = c.queueProtocolRequest(sendRequest{connection: c, wire: wire, lease: lease, ctx: c.network.ctx, abortOnFailure: abortOnFailure, syncResend: true})
	if err != nil {
		c.mu.Lock()
		if len(c.coldState.synchronize) != 0 && &c.coldState.synchronize[0] == &wire[0] {
			c.releaseSynchronizeLocked()
		}
		c.mu.Unlock()
	}
	return err
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) observeSynchronizeRTTLocked(now int64) time.Duration {
	if len(c.coldState.synchronize) == 0 || c.coldState.syncRetries != 1 || c.coldState.syncSentNano == 0 || c.rto.SRTT() > 0 {
		return 0
	}
	if sample := time.Duration(now - c.coldState.syncSentNano); sample > 0 {
		c.rto.Observe(sample)
		return sample
	}
	return 0
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) releaseSynchronizeLocked() {
	if len(c.coldState.synchronize) != 0 {
		c.nextPacedNano = 0
		c.paceCredits = 0
	}
	c.coldState.synchronizeLease.release()
	c.coldState.synchronize = nil
	c.coldState.synchronizeLease = nil
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) clearPendingACKLocked() {
	c.unackedInOrder = 0
	c.ackPending = false
	if c.coldState.ackTimer != nil {
		c.coldState.ackTimer.Stop()
	}
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) scheduleDelayedACKLocked() {
	timeout := c.network.delayedACKTimeout
	if timeout <= 0 {
		timeout = 2 * time.Millisecond
	}
	c.ackPending = true
	if c.coldState.ackTimer == nil {
		c.coldState.ackTimer = time.AfterFunc(timeout, c.flushDelayedACK)
	} else {
		c.coldState.ackTimer.Reset(timeout)
	}
}

// +checklocksexclude:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) flushDelayedACK() {
	c.mu.Lock()
	if !c.ackPending || c.remoteID == 0 || c.isDoneLocked() {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	_ = c.sendACK(false)
}

// +checklocksexclude:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) sendACK(allowClosed bool) error {
	return c.sendACKWithDelay(allowClosed, 0)
}

// +checklocksexclude:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) sendACKWithDelay(allowClosed bool, delayMs uint16) error {
	var nackBuf [255 * 4]byte
	optLen := 0
	if delayMs > 0 {
		optLen = 2
	}
	c.mu.Lock()
	wasReset := c.reset || c.coldState.localReset
	peerClosedGracefully := c.peerClosedOK && !wasReset
	allowClosed = allowClosed || peerClosedGracefully
	closedRejected := c.isDoneLocked() && !peerClosedGracefully
	if c.remoteID == 0 || wasReset || closedRejected {
		c.mu.Unlock()
		return net.ErrClosed
	}
	wasPending := c.ackPending
	prevUnacked := c.unackedInOrder
	maxNACKBytes := max(min(int(c.peerMaxPayloadSize), c.network.effectiveLocalMaxPayloadSize())-optLen, 0)
	maxNACKBytes = min(maxNACKBytes, len(nackBuf)) &^ 3
	c.clearPendingACKLocked()
	through, nacks := c.acknowledgmentsLocked(nackBuf[:maxNACKBytes])
	remoteID := c.remoteID
	c.mu.Unlock()

	packet := Packet{SendStreamID: remoteID, ReceiveStreamID: c.localID, AckThrough: through, NACKs: nacks}
	var delayOpt [2]byte
	if delayMs > 0 {
		binary.BigEndian.PutUint16(delayOpt[:], delayMs)
		packet.Flags |= FlagDelayRequested
		packet.Options = delayOpt[:]
	}

	wire, slabLease, err := c.network.marshalPacketSlab(packet)
	if err == nil {
		err = c.queueProtocolRequest(sendRequest{
			connection:  c,
			wire:        wire,
			slabLease:   slabLease,
			ctx:         c.network.ctx,
			allowClosed: allowClosed,
			unpaced:     true,
			expendable:  true,
		})
	}
	if err != nil {
		c.mu.Lock()
		if c.remoteID != 0 && !c.isDoneLocked() && !c.ackPending {
			if wasPending && c.unackedInOrder < prevUnacked {
				c.unackedInOrder = prevUnacked
			}
			c.scheduleDelayedACKLocked()
		}
		c.mu.Unlock()
	}
	return err
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) acknowledgmentsLocked(buf []byte) (uint32, []byte) {
	through := c.expect - 1
	if c.reorderedCount == 0 {
		return through, nil
	}
	ring := c.reordered
	mask := uint32(len(ring) - 1)
	maxNACKBytes := min(4*c.network.effectiveMaxNACKs(), len(buf)&^3)
	nackLen, nackBytes := 0, 0
	remaining := c.reorderedCount
	for d := uint32(0); d < uint32(len(ring)) && remaining > 0; d++ {
		seq := c.expect + d
		if ring[seq&mask].flags&reorderedFlagPresent != 0 {
			through = seq
			nackBytes = nackLen
			remaining--
			continue
		}
		if nackLen == maxNACKBytes {
			// Stop at the last received packet whose holes fit in the NACK list.
			break
		}
		binary.BigEndian.PutUint32(buf[nackLen:nackLen+4], seq)
		nackLen += 4
	}
	if nackBytes == 0 {
		return through, nil
	}
	return through, buf[:nackBytes]
}

// +checklocksexclude:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) sendWire(ctx context.Context, wire []byte) error {
	return c.sendWireOwned(ctx, wire, nil)
}

// Automatic protocol replies must not hold an ingress worker across route
// preparation. The queue owns the wire until delivery or explicit rejection.
// A delivery failure only drops this copy: SYN-ACK and CLOSE state live in
// synchronize/pending and are retried by the retransmission schedule, while a
// bare ACK is superseded by the next inbound packet.
//
// +checklocksexclude:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) queueProtocolOwned(wire []byte, lease *wireLease) error {
	return c.queueProtocolRequest(sendRequest{connection: c, wire: wire, lease: lease, ctx: c.network.ctx})
}

// +checklocksexclude:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) queueProtocolRequest(request sendRequest) error {
	var err error
	c.network.outboundMu.RLock()
	select {
	case <-c.network.done:
		err = net.ErrClosed
	default:
		select {
		case c.network.outbound <- request:
		case <-c.network.done:
			err = net.ErrClosed
		default:
			err = ErrTunnelBackpressure
		}
	}
	c.network.outboundMu.RUnlock()
	if err != nil {
		request.finish(err)
		if !request.allowClosed && !request.expendable {
			c.abort(false)
		}
	}
	return err
}

func (c *tunnelConn) sendContextErr(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	if c.network.isNetworkBoundContext(ctx) {
		return net.ErrClosed
	}
	return err
}

// +checklocksexclude:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) sendWireOwned(ctx context.Context, wire []byte, lease *wireLease) error {
	if err := c.sendContextErr(ctx); err != nil {
		lease.release()
		return err
	}
	completion := c.acquireCompletion()
	request := sendRequest{connection: c, wire: wire, lease: lease, ctx: ctx, result: completion}
	c.network.outboundMu.RLock()
	select {
	case <-c.network.done:
		c.network.outboundMu.RUnlock()
		completion.release()
		completion.release()
		lease.release()
		return net.ErrClosed
	default:
	}
	select {
	case c.network.outbound <- request:
		c.network.outboundMu.RUnlock()
	case <-c.network.done:
		c.network.outboundMu.RUnlock()
		completion.release()
		completion.release()
		lease.release()
		return net.ErrClosed
	case <-c.applicationDone:
		c.network.outboundMu.RUnlock()
		completion.release()
		completion.release()
		lease.release()
		return net.ErrClosed
	case <-c.done:
		c.network.outboundMu.RUnlock()
		completion.release()
		completion.release()
		lease.release()
		return net.ErrClosed
	case <-ctx.Done():
		c.network.outboundMu.RUnlock()
		completion.release()
		completion.release()
		lease.release()
		return c.sendContextErr(ctx)
	}
	defer completion.release()
	select {
	case err := <-completion.value:
		if ctxErr := c.sendContextErr(ctx); ctxErr != nil {
			return ctxErr
		}
		return err
	case <-c.network.done:
		return net.ErrClosed
	case <-c.done:
		return net.ErrClosed
	case <-c.applicationDone:
		return net.ErrClosed
	case <-ctx.Done():
		return c.sendContextErr(ctx)
	}
}

func (c *tunnelConn) retry(now int64) []leasedSend {
	resend, _, _, _ := c.retryWithSchedule(now)
	return resend
}

// +checklocks:c.mu
func (c *tunnelConn) retrySynchronizeLocked(now, rto int64) (resend []leasedSend, closeConnection, reportSilent bool, rotateHandshake SilentRouteRotator) {
	if len(c.coldState.synchronize) == 0 || c.coldState.syncSentNano == 0 || now-c.coldState.syncSentNano < rto {
		return nil, false, false, nil
	}
	if c.coldState.syncRetries >= c.network.maxRetries {
		c.coldState.handshakeFailed = true
		return nil, true, false, nil
	}
	const maxRotatingSyncRTO = 6 * time.Second
	c.coldState.syncRetries++
	c.coldState.syncSentNano = now
	switch {
	case c.remoteID != 0 && c.coldState.syncRetries >= 2:
		reportSilent = true
		c.rto.Backoff()
	case c.remoteID == 0 && c.coldState.syncRetries >= 3:
		if rotator, ok := c.coldState.handshakeFeedback.(SilentRouteRotator); ok {
			rotateHandshake = rotator
			c.rto.BackoffCapped(maxRotatingSyncRTO)
		} else {
			c.rto.Backoff()
		}
	default:
		c.rto.Backoff()
	}
	c.coldState.synchronizeLease.retain()
	resend = append(resend, leasedSend{wire: c.coldState.synchronize, lease: c.coldState.synchronizeLease})
	return resend, false, reportSilent, rotateHandshake
}

func (c *tunnelConn) retryWithSchedule(now int64) (resend []leasedSend, deliveryCtx context.Context, paceDue, nextRetry int64) {
	closeConnection := false
	reportSilent := false
	var rotateHandshake SilentRouteRotator
	c.mu.Lock()
	if c.isDoneLocked() {
		c.mu.Unlock()
		return nil, nil, 0, 0
	}
	rto := int64(c.rto.RTO())
	resend, closeConnection, reportSilent, rotateHandshake = c.retrySynchronizeLocked(now, rto)
	lost := false
	repeatedLoss := false
	if c.pendingCount > 0 && c.oldestSentNano != 0 && now-c.oldestSentNano >= rto {
		meta := c.pendingMeta
		leases := c.pendingLease
		mask := uint32(len(meta) - 1)
		removedAny := false
		oldestDirty := false
		for seq := c.pendingBase; seq != c.pendingEnd; seq++ {
			slot := seq & mask
			m := &meta[slot]
			if m.flags&pendingFlagPresent == 0 || m.sentNano == 0 || now-m.sentNano < rto {
				continue
			}
			if int(m.retries) >= c.network.maxRetries {
				if m.sentNano == c.oldestSentNano {
					oldestDirty = true
				}
				leases[slot].release()
				leases[slot] = nil
				*m = pendingMeta{}
				c.pendingCount--
				removedAny = true
				closeConnection = true
				continue
			}
			if m.sentNano == c.oldestSentNano {
				oldestDirty = true
			}
			if m.retries < 255 {
				m.retries++
			}
			if m.retries >= 2 {
				repeatedLoss = true
			}
			m.flags |= pendingFlagRetransmitted
			m.sentNano = now
			lease := leases[slot]
			lease.retain()
			resend = append(resend, leasedSend{wire: lease.bytes(int(m.wireLen)), lease: lease})
			lost = true
			routeSilent := c.coldState.lastAckAdvanceNano == 0 || now-c.coldState.lastAckAdvanceNano >= rto
			if routeSilent && m.retries >= 2 && !(c.localWriteClosed && seq == c.coldState.localCloseSequence) {
				reportSilent = true
			}
		}
		if c.pendingCount == 0 {
			c.pendingBase = 0
			c.pendingEnd = 0
			c.oldestSentNano = 0
			c.pendingNonMonotonic = false
		} else {
			if removedAny {
				c.advancePendingBaseLocked()
				c.retractPendingEndLocked()
			}
			if oldestDirty {
				c.refreshOldestSentLocked()
			}
		}
	}
	if lost {
		if c.network != nil && c.network.gentleBackoff && !repeatedLoss {
			c.congestion.FastRecoveryCubic(now, &c.coldState.cubic)
		} else {
			c.congestion.LossCubic(now, &c.coldState.cubic)
		}
		c.rto.Backoff()
	}
	if !closeConnection {
		nextRetry = c.retryDueLocked()
		if len(resend) != 0 {
			deliveryCtx = c.deliveryContextLocked()
			paceDue = c.paceDueLocked(now)
		}
	}
	c.mu.Unlock()
	if closeConnection {
		for _, unsent := range resend {
			unsent.lease.release()
		}
		resend = nil
		c.abort(true)
	} else {
		if rotateHandshake != nil {
			rotateHandshake.RotateSilent()
		}
		if reportSilent && c.network.routeFailureObserver != nil {
			c.network.routeFailureObserver.ReportRouteSilent(c.peer)
		}
	}
	return resend, deliveryCtx, paceDue, nextRetry
}

func (c *tunnelConn) Read(dst []byte) (int, error) {
	if c.applicationClosed.Load() {
		return 0, net.ErrClosed
	}
	if len(dst) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if c.applicationClosed.Load() {
			if c.readCurrentLease != nil {
				c.readCurrentLease.ReleaseSensitive()
				c.readCurrentLease = nil
				c.readCurrentOff = 0
				c.readCurrentLen = 0
			}
			return 0, net.ErrClosed
		}
		if err := c.cold.readLimit.Err(); err != nil {
			return 0, err
		}
		if c.readCurrentOff < c.readCurrentLen && c.readCurrentLease != nil {
			buf, _ := c.readCurrentLease.Bytes(int(c.readCurrentLen))
			n := copy(dst, buf[c.readCurrentOff:])
			c.readCurrentOff += uint16(n)
			if c.readCurrentOff >= c.readCurrentLen {
				c.readCurrentLease.ReleaseSensitive()
				c.readCurrentLease = nil
				c.readCurrentOff = 0
				c.readCurrentLen = 0
			}
			return n, nil
		}
		c.mu.Lock()
		if c.reorderedPending.Load() && !c.isDoneLocked() {
			c.drainReorderedLocked()
		}
		chunk, ok := c.popReadChunkLocked()
		if ok {
			if c.reorderedPending.Load() && !c.isDoneLocked() {
				c.drainReorderedLocked()
			}
			c.mu.Unlock()
			c.readCurrentLease = chunk.lease
			c.readCurrentOff = 0
			c.readCurrentLen = uint16(chunk.length)
			continue
		}
		peerClosed := c.isPeerClosed()
		reset := c.reset
		done := c.isDoneLocked()
		c.mu.Unlock()
		if peerClosed {
			if reset {
				return 0, ErrTunnelReset
			}
			return 0, io.EOF
		}
		if done {
			return 0, net.ErrClosed
		}
		select {
		case <-c.readNotify:
		case <-c.done:
		case <-c.applicationDone:
			return 0, net.ErrClosed
		case <-c.peerClosed:
		case <-c.cold.readLimit.Done():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *tunnelConn) acquireBulkOutboundPermit(ctx context.Context) (bool, error) {
	if c.network == nil || c.network.bulkOutboundPermits == nil {
		return false, nil
	}
	if err := c.sendContextErr(ctx); err != nil {
		return false, err
	}
	select {
	case c.network.bulkOutboundPermits <- struct{}{}:
		return true, nil
	case <-ctx.Done():
		return false, c.sendContextErr(ctx)
	case <-c.applicationDone:
		return false, net.ErrClosed
	case <-c.done:
		return false, net.ErrClosed
	case <-c.network.done:
		return false, net.ErrClosed
	}
}

func (c *tunnelConn) releaseBulkOutboundPermit() {
	if c.network != nil && c.network.bulkOutboundPermits != nil {
		select {
		case <-c.network.bulkOutboundPermits:
		default:
		}
	}
}

func (c *tunnelConn) enqueuePipelinedRequest(writeCtx context.Context, request sendRequest) error {
	if err := c.sendContextErr(writeCtx); err != nil {
		return err
	}
	c.network.outboundMu.RLock()
	var err error
	select {
	case <-c.network.done:
		err = net.ErrClosed
	default:
		select {
		case c.network.outbound <- request:
		case <-writeCtx.Done():
			err = c.sendContextErr(writeCtx)
		case <-c.applicationDone:
			err = net.ErrClosed
		case <-c.done:
			err = net.ErrClosed
		case <-c.network.done:
			err = net.ErrClosed
		}
	}
	c.network.outboundMu.RUnlock()
	return err
}

func (c *tunnelConn) Write(src []byte) (int, error) {
	if len(src) == 0 {
		if c.isDone() || c.applicationClosed.Load() {
			return 0, net.ErrClosed
		}
		return 0, nil
	}
	var nackBuf [255 * 4]byte
	written := 0
	pipelined := c.network != nil && c.network.pipelinedWrite
	for len(src) != 0 {
		if err := c.waitForWindow(); err != nil {
			return written, err
		}
		writeCtx := c.cold.writeLimit.writeContext()
		permitHeld := false
		if pipelined {
			var err error
			permitHeld, err = c.acquireBulkOutboundPermit(writeCtx)
			if err != nil {
				return written, err
			}
		}
		c.mu.Lock()
		if c.remoteID == 0 || c.isDoneLocked() || c.reset || c.localWriteClosed {
			c.mu.Unlock()
			if permitHeld {
				c.releaseBulkOutboundPermit()
			}
			return written, net.ErrClosed
		}
		peerMax := int(c.peerMaxPayloadSize)
		chunkLen := min(len(src), peerMax)
		through, nacks := c.acknowledgmentsLocked(nackBuf[:])
		if len(nacks) > 0 && chunkLen+len(nacks) > peerMax {
			if peerMax > len(nacks) {
				chunkLen = peerMax - len(nacks)
			} else {
				through, nacks = c.expect-1, nil
			}
		}
		chunk := src[:chunkLen]
		sequence := c.nextSequence
		packet := Packet{SendStreamID: c.remoteID, ReceiveStreamID: c.localID, Sequence: sequence, AckThrough: through, NACKs: nacks, Payload: chunk}
		wire, lease, err := c.network.marshalPacketLeased(packet)
		var deliveryCtx context.Context
		if err == nil {
			c.clearPendingACKLocked()
			c.nextSequence++
			if pipelined {
				c.putPendingLocked(sequence, uint16(len(wire)), lease, 0, false)
				c.pipelinedInFlight++
				deliveryCtx = c.deliveryContextLocked()
			} else {
				c.putPendingLocked(sequence, uint16(len(wire)), lease, c.network.now(), false)
			}
			lease.retain()
		}
		c.mu.Unlock()
		if err != nil {
			if permitHeld {
				c.releaseBulkOutboundPermit()
			}
			return written, err
		}
		if pipelined {
			request := sendRequest{
				connection: c,
				wire:       wire,
				lease:      lease,
				ctx:        deliveryCtx,
				sequence:   sequence,
				pipelined:  true,
			}
			if err = c.enqueuePipelinedRequest(writeCtx, request); err != nil {
				if !c.isDone() && !c.network.isClosed() {
					c.markPendingSent(sequence, c.network.now())
					c.network.scheduleRetry(c)
					request.finish(err)
					return written + chunkLen, err
				}
				c.mu.Lock()
				c.deletePendingLocked(sequence)
				c.mu.Unlock()
				request.finish(net.ErrClosed)
				return written, net.ErrClosed
			}
			written += chunkLen
			src = src[chunkLen:]
			continue
		}
		if err = c.sendWireOwned(writeCtx, wire, lease); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) || c.applicationClosed.Load() {
				c.network.scheduleRetry(c)
				return written + chunkLen, err
			}
			if c.isDone() || c.network.isClosed() {
				c.mu.Lock()
				c.deletePendingLocked(sequence)
				c.signalWakeLocked()
				c.mu.Unlock()
				return written, err
			}
			// The send failed before the packet reached the wire, but its
			// sequence is consumed: dropping the pending entry would leave a
			// permanent hole the receiver parks every later packet on. Keep
			// it queued (the retry machinery owns delivery) and continue
			// writing remaining chunks to honor io.Writer (n == len(p) on nil err).
			c.network.scheduleRetry(c)
			written += chunkLen
			src = src[chunkLen:]
			continue
		}
		written += chunkLen
		src = src[chunkLen:]
	}
	return written, nil
}

func (c *tunnelConn) waitForWindow() error {
	maxPendingSpan := 2 * int(c.network.effectiveMaxWindow())
	pipelined := c.network != nil && c.network.pipelinedWrite
	for {
		if err := c.cold.writeLimit.Err(); err != nil {
			return err
		}
		c.mu.Lock()
		if c.isDoneLocked() || c.localWriteClosed || c.applicationClosed.Load() {
			c.mu.Unlock()
			return net.ErrClosed
		}
		if c.remoteID == 0 {
			c.mu.Unlock()
			return ErrTunnelPacket
		}
		win := int(c.congestion.Window())
		pipelineOK := true
		if pipelined {
			maxPipelined := min(win, max(c.paceQuantumLocked()*2, 16))
			pipelineOK = int(c.pipelinedInFlight) < maxPipelined
		}
		spanOK := c.pendingCount == 0 || int(c.nextSequence-c.pendingBase) < maxPendingSpan
		if int(c.pendingCount) < win && pipelineOK && spanOK {
			c.mu.Unlock()
			return nil
		}
		c.mu.Unlock()
		select {
		case <-c.wake:
		case <-c.done:
			return net.ErrClosed
		case <-c.applicationDone:
			return net.ErrClosed
		case <-c.cold.writeLimit.Done():
			return os.ErrDeadlineExceeded
		}
	}
}

func (c *tunnelConn) Close() error {
	if c.cold.standardConn {
		c.cold.applicationOnce.Do(func() {
			c.applicationClosed.Store(true)
			close(c.applicationDone)
			if err := c.initiateClose(); err != nil {
				c.abort(false)
			}
			c.drainReads()
			c.network.mu.Lock()
			c.network.releasePortLocked(c)
			c.network.mu.Unlock()
			c.scheduleGracefulCleanup()
		})
		return nil
	}
	if err := c.initiateClose(); err != nil {
		c.abort(false)
		// initiateClose only surfaces a send error when the connection was
		// already torn down, when there is nothing left to close.
		if errors.Is(err, net.ErrClosed) || c.isDone() {
			return nil
		}
		return err
	}
	for {
		c.mu.Lock()
		acknowledged := c.localWriteClosed && c.pendingCount == 0
		peerClosed := c.peerClosedOK
		wasReset := c.reset || c.coldState.localReset
		ackPending := c.ackPending
		done := c.isDoneLocked()
		c.mu.Unlock()
		if acknowledged {
			if peerClosed {
				if ackPending && !wasReset {
					_ = c.sendACK(true)
				}
				c.abort(false)
			} else {
				c.scheduleGracefulCleanup()
			}
			return nil
		}
		if done {
			return nil
		}
		timeout := c.cold.writeLimit.Done()
		select {
		case <-c.wake:
		case <-c.done:
		case <-timeout:
			c.abort(false)
			return timeoutError{}
		}
	}
}

func (c *tunnelConn) scheduleGracefulCleanup() {
	c.cold.closeTimerOnce.Do(func() {
		time.AfterFunc(gracefulDisconnectTimeout, func() {
			c.abort(false)
		})
	})
}

func (c *tunnelConn) abort(sendReset bool) {
	c.mu.Lock()
	var noResponseFeedback HandshakeFeedback
	var canceledFeedback HandshakeFeedback
	if c.coldState.handshakeFeedback != nil {
		if c.coldState.handshakeFailed {
			noResponseFeedback = c.coldState.handshakeFeedback
		} else {
			canceledFeedback = c.coldState.handshakeFeedback
		}
		c.coldState.handshakeFeedback = nil
	}
	remainingLegs := c.coldState.multiLegs
	c.coldState.multiLegs = nil
	failed := c.coldState.handshakeFailed
	c.mu.Unlock()
	if noResponseFeedback != nil {
		noResponseFeedback.NoResponse()
	} else if canceledFeedback != nil {
		cancelHandshakeFeedback(canceledFeedback)
	}
	for _, leg := range remainingLegs {
		if leg.feedback == nil {
			continue
		}
		if failed && leg.launched && !leg.failed {
			leg.feedback.NoResponse()
		} else {
			cancelHandshakeFeedback(leg.feedback)
		}
	}
	if sendReset {
		c.mu.Lock()
		c.coldState.localReset = true
		var wire []byte
		if c.remoteID != 0 && !c.isDoneLocked() {
			packet := Packet{SendStreamID: c.remoteID, ReceiveStreamID: c.localID, Flags: FlagReset | FlagSignatureIncluded}
			wire, _ = c.network.signedControl(packet, controlOptions{})
		}
		c.mu.Unlock()
		if len(wire) != 0 {
			wire, lease := leaseWire(wire)
			_ = c.queueProtocolRequest(sendRequest{connection: c, wire: wire, lease: lease, ctx: c.network.ctx, allowClosed: true})
		}
	}
	c.cold.closeOnce.Do(func() {
		close(c.done)
		c.cold.readLimit.close()
		c.cold.writeLimit.close()
		c.mu.Lock()
		c.clearPendingLocked()
		c.releaseSynchronizeLocked()
		c.clearPendingACKLocked()
		c.coldState.ackTimer = nil
		c.coldState.preSynchronize = nil
		c.clearReorderedLocked()
		if c.applicationClosed.Load() {
			c.clearReadRingLocked()
		}
		c.mu.Unlock()
		c.network.unregister(c)
		c.signalWake()
		select {
		case c.network.cleanup <- struct{}{}:
		default:
		}
	})
}

func (c *tunnelConn) SetDeadline(deadline time.Time) error {
	if c.isDone() || c.applicationClosed.Load() {
		return net.ErrClosed
	}
	c.cold.readLimit.set(deadline)
	c.cold.writeLimit.set(deadline)
	return nil
}

func (c *tunnelConn) markEstablished() {
	c.cold.establishOnce.Do(func() { close(c.cold.established) })
}

// LocalDestination and RemoteDestination expose authenticated public metadata
// to local protocol adapters such as SAM.
func (c *tunnelConn) LocalDestination() []byte {
	return c.network.Destination()
}

func (c *tunnelConn) closeApplication() {
	c.cold.applicationOnce.Do(func() {
		c.applicationClosed.Store(true)
		close(c.applicationDone)
	})
}

// +checklocks:c.mu
func (c *tunnelConn) clearReadRingLocked() {
	for c.readLen > 0 {
		chunk, ok := c.popReadChunkLocked()
		if ok && chunk.lease != nil {
			chunk.lease.ReleaseSensitive()
		}
	}
	c.readRing = nil
	c.readHead = 0
}

// +checklocksexclude:c.readMu
// +checklocksexclude:c.mu
func (c *tunnelConn) drainReads() {
	c.readMu.Lock()
	if c.readCurrentLease != nil {
		c.readCurrentLease.ReleaseSensitive()
		c.readCurrentLease = nil
		c.readCurrentOff = 0
		c.readCurrentLen = 0
	}
	c.mu.Lock()
	c.clearReadRingLocked()
	c.mu.Unlock()
	c.readMu.Unlock()
}

func (c *tunnelConn) RemoteDestination() []byte {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return []byte(foundation.EncodeI2PBase64(c.coldState.peerIdentity.Bytes()))
}

func (c *tunnelConn) LocalI2PPort() uint16  { return c.localPort }
func (c *tunnelConn) RemoteI2PPort() uint16 { return c.remotePort }

func (c *tunnelConn) setActiveNetwork(name string) {
	if c == nil || name == "" {
		return
	}
	owned := name
	c.cold.activeNetwork.Store(&owned)
}

// ActiveNetwork returns the connection's current active network name.
func (c *tunnelConn) ActiveNetwork() string {
	if c == nil {
		return ""
	}
	if p := c.cold.activeNetwork.Load(); p != nil {
		return *p
	}
	if c.network != nil {
		return c.network.networkName
	}
	return ""
}

// ConnectionPath reports whether this connection is currently routed directly
// (0-hop) or through a relayed tunnel path.
func (c *tunnelConn) ConnectionPath() destination.ConnectionPath {
	if c == nil {
		return destination.ConnectionPathUnknown
	}
	return destination.ConnectionPath(c.path.Load())
}

// ConnectionState implements destination.ConnectionState, returning the live
// active network, path mode, and migration count for this stream connection.
func (c *tunnelConn) ConnectionState() (string, destination.ConnectionPath, uint64) {
	if c == nil {
		return "", destination.ConnectionPathUnknown, 0
	}
	return c.ActiveNetwork(), c.ConnectionPath(), c.cold.migrations.Load()
}

// Reset immediately aborts the connection and emits an authenticated I2P
// Streaming FlagReset packet so the remote reader fails with ErrTunnelReset.
func (c *tunnelConn) Reset() error {
	if c == nil {
		return nil
	}
	c.closeApplication()
	c.abort(true)
	c.drainReads()
	return nil
}

// CloseWrite sends a sequenced, retransmittable Streaming CLOSE without
// discarding the readable half. Close waits until that CLOSE and all preceding
// data are acknowledged (or the connection's retry/deadline policy expires)
// before releasing the connection.
func (c *tunnelConn) CloseWrite() error {
	if c.applicationClosed.Load() {
		return net.ErrClosed
	}
	return c.initiateClose()
}

func (c *tunnelConn) initiateClose() error {
	var result error
	c.cold.gracefulOnce.Do(func() {
		c.mu.Lock()
		if c.remoteID == 0 || c.isDoneLocked() {
			result = net.ErrClosed
			c.mu.Unlock()
			return
		}
		sequence := c.nextSequence
		packet := Packet{SendStreamID: c.remoteID, ReceiveStreamID: c.localID, Sequence: sequence, AckThrough: c.expect - 1, Flags: FlagClose | FlagSignatureIncluded}
		wire, err := c.network.signedControl(packet, controlOptions{})
		var lease *wireLease
		if err == nil {
			c.clearPendingACKLocked()
			wire, lease = leaseWire(wire)
			c.nextSequence++
			c.localWriteClosed = true
			c.coldState.localCloseSequence = sequence
			c.putPendingLocked(sequence, uint16(len(wire)), lease, c.network.now(), false)
			lease.retain()
		}
		c.mu.Unlock()
		if err != nil {
			result = err
			return
		}
		if c.cold.standardConn {
			result = c.queueProtocolOwned(wire, lease)
			return
		}
		if result = c.sendWireOwned(c.network.ctx, wire, lease); result != nil {
			c.mu.Lock()
			c.deletePendingLocked(sequence)
			c.signalWakeLocked()
			c.mu.Unlock()
		}
	})
	return result
}
func (c *tunnelConn) LocalAddr() net.Addr {
	return tunnelAddr{host: c.network.localB32, port: c.localPort}
}

func (c *tunnelConn) RemoteAddr() net.Addr {
	return tunnelAddr{host: hashB32(c.peer), port: c.remotePort}
}

// LocalAddrBinary returns the local destination hash and virtual I2P port
// without Base32 string formatting.
func (c *tunnelConn) LocalAddrBinary() (foundation.Hash, uint16) {
	if c == nil || c.network == nil {
		return foundation.Hash{}, 0
	}
	return c.network.localHash, c.localPort
}

// RemoteAddrBinary returns the remote destination hash and virtual I2P port
// without Base32 string formatting.
func (c *tunnelConn) RemoteAddrBinary() (foundation.Hash, uint16) {
	if c == nil {
		return foundation.Hash{}, 0
	}
	return c.peer, c.remotePort
}

func (c *tunnelConn) SetReadDeadline(deadline time.Time) error {
	if c.isDone() || c.applicationClosed.Load() {
		return net.ErrClosed
	}
	c.cold.readLimit.set(deadline)
	return nil
}

func (c *tunnelConn) SetWriteDeadline(deadline time.Time) error {
	if c.isDone() || c.applicationClosed.Load() {
		return net.ErrClosed
	}
	c.cold.writeLimit.set(deadline)
	return nil
}

// +checklocks:c.mu
func (c *tunnelConn) signalPeerClosedLocked() {
	c.coldState.peerOnce.Do(func() { close(c.peerClosed) })
}

// +checklocks:c.mu
func (c *tunnelConn) signalWakeLocked() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *tunnelConn) signalWake() {
	c.mu.Lock()
	c.signalWakeLocked()
	c.mu.Unlock()
}

func (c *tunnelConn) isDone() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// +checklocks:c.mu
func (c *tunnelConn) isDoneLocked() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *tunnelConn) isPeerClosed() bool {
	select {
	case <-c.peerClosed:
		return true
	default:
		return false
	}
}

type tunnelListener struct {
	network      *TunnelNetwork
	incoming     chan net.Conn
	closed       chan struct{}
	once         sync.Once
	port         uint16
	standardConn bool
}

func (l *tunnelListener) Accept() (net.Conn, error) {
	select {
	case connection := <-l.incoming:
		select {
		case <-l.closed:
			conn := connection.(*tunnelConn)
			conn.closeApplication()
			conn.abort(false)
			conn.drainReads()
			return nil, net.ErrClosed
		default:
		}
		return connection, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-l.network.done:
		return nil, net.ErrClosed
	}
}

func (l *tunnelListener) Close() error {
	l.once.Do(func() {
		l.network.mu.Lock()
		close(l.closed)
		if l.network.listeners[l.port] == l {
			delete(l.network.listeners, l.port)
		}
		l.network.mu.Unlock()
		for {
			select {
			case connection := <-l.incoming:
				conn := connection.(*tunnelConn)
				conn.closeApplication()
				conn.abort(false)
				conn.drainReads()
			default:
				return
			}
		}
	})
	return nil
}

func (l *tunnelListener) Addr() net.Addr { return tunnelAddr{host: l.network.localB32, port: l.port} }

type tunnelAddr struct {
	host string
	port uint16
}

func (a tunnelAddr) Network() string { return "i2p" }
func (a tunnelAddr) String() string  { return net.JoinHostPort(a.host, strconv.Itoa(int(a.port))) }

type controlOptions struct {
	includeFrom bool
	includeMax  bool
}

func (n *TunnelNetwork) signedControl(packet Packet, options controlOptions) ([]byte, error) {
	if n.sign == nil || n.localSignatureSize <= 0 {
		return nil, ErrTunnelIdentity
	}
	if options.includeFrom {
		packet.Flags |= FlagFromIncluded
		packet.Options = append(packet.Options, n.localRaw...)
	}
	if options.includeMax {
		maxPayload := n.effectiveLocalMaxPayloadSize()
		packet.Flags |= FlagMaxPacketSize
		packet.Options = append(packet.Options, byte(maxPayload>>8), byte(maxPayload&0xff))
	}
	if options.includeFrom && len(n.offlineAuthorization) != 0 {
		packet.Flags |= FlagOfflineSignature
		packet.Options = append(packet.Options, n.offlineAuthorization...)
	}
	packet.Flags |= FlagSignatureIncluded
	packet.Options = append(packet.Options, make([]byte, n.localSignatureSize)...)
	wire, err := n.marshalPacket(packet)
	if err != nil {
		return nil, err
	}
	signature, err := n.sign(wire)
	if err != nil || len(signature) != n.localSignatureSize {
		return nil, ErrTunnelIdentity
	}
	signatureOffset := 17 + len(packet.NACKs) + 5 + len(packet.Options) - len(signature)
	if signatureOffset < 0 || signatureOffset+len(signature) > len(wire) {
		return nil, ErrTunnelPacket
	}
	copy(wire[signatureOffset:signatureOffset+len(signature)], signature)
	return wire, nil
}

type controlPeer struct {
	identity      foundation.Identity
	signingType   foundation.SigningKeyType
	signingPublic []byte
}

// +checklocks:c.mu
func (c *tunnelConn) setPeerControlLocked(peer controlPeer) {
	c.coldState.peerIdentity = peer.identity
	c.coldState.peerSigningType = peer.signingType
	c.coldState.peerSigningPublic = peer.signingPublic
}

func verifyControl(packet Packet, wire []byte, claimed foundation.Hash, known *controlPeer, requireFrom bool) (controlPeer, int, error) {
	if packet.Flags&FlagSignatureIncluded == 0 || packet.Flags&^streamingKnownFlags != 0 {
		return controlPeer{}, 0, ErrTunnelPacket
	}
	peer := controlPeer{}
	offset := 0
	if packet.Flags&FlagDelayRequested != 0 {
		if len(packet.Options) < 2 {
			return controlPeer{}, 0, ErrTunnelPacket
		}
		offset += 2
	}
	if packet.Flags&FlagFromIncluded != 0 {
		_, consumed, err := foundation.ParseIdentity(packet.Options[offset:])
		if err != nil {
			return controlPeer{}, 0, ErrTunnelIdentity
		}
		raw := append([]byte(nil), packet.Options[offset:offset+consumed]...)
		identity, parsed, err := foundation.ParseIdentity(raw)
		if err != nil || parsed != len(raw) || identity.Hash() != claimed {
			return controlPeer{}, 0, ErrTunnelIdentity
		}
		peer.identity = identity
		offset += len(raw)
	} else {
		if requireFrom || known == nil {
			return controlPeer{}, 0, ErrTunnelIdentity
		}
		peer = *known
	}
	peerMaxPayloadSize := -1
	if packet.Flags&FlagMaxPacketSize != 0 {
		if len(packet.Options)-offset < 2 {
			return controlPeer{}, 0, ErrTunnelPacket
		}
		peerMaxPayloadSize = int(binary.BigEndian.Uint16(packet.Options[offset : offset+2]))
		offset += 2
	}
	signingType := peer.identity.SigningKeyType()
	signingPublic := peer.signingPublic
	if len(signingPublic) != 0 {
		signingType = peer.signingType
	}
	if packet.Flags&FlagOfflineSignature != 0 {
		if packet.Flags&FlagFromIncluded == 0 || len(packet.Options)-offset < 6 {
			return controlPeer{}, 0, ErrTunnelPacket
		}
		offlineStart := offset
		expires := binary.BigEndian.Uint32(packet.Options[offset : offset+4])
		transientType := foundation.SigningKeyType(binary.BigEndian.Uint16(packet.Options[offset+4 : offset+6]))
		transientKeyLen, keyOK := transientType.PublicKeyLen()
		offlineSignatureLen, signatureOK := peer.identity.SigningKeyType().SignatureLen()
		offset += 6
		if !keyOK || !signatureOK || len(packet.Options)-offset < transientKeyLen+offlineSignatureLen {
			return controlPeer{}, 0, ErrTunnelPacket
		}
		transientPublic := packet.Options[offset : offset+transientKeyLen]
		offset += transientKeyLen
		offlineSignature := packet.Options[offset : offset+offlineSignatureLen]
		offset += offlineSignatureLen
		if uint64(expires)*1000 < uint64(time.Now().UnixMilli()) {
			return controlPeer{}, 0, ErrTunnelSignature
		}
		valid, err := peer.identity.Verify(packet.Options[offlineStart:offlineStart+6+transientKeyLen], offlineSignature)
		if err != nil || !valid {
			return controlPeer{}, 0, ErrTunnelSignature
		}
		signingType = transientType
		signingPublic = transientPublic
	}
	signatureLen, ok := signingType.SignatureLen()
	if !ok || len(packet.Options)-offset != signatureLen {
		return controlPeer{}, 0, ErrTunnelPacket
	}
	optionStart := 17 + len(packet.NACKs) + 5
	signatureOffset := optionStart + offset
	if signatureOffset < 0 || signatureOffset+signatureLen > len(wire) {
		return controlPeer{}, 0, ErrTunnelPacket
	}
	signed := append([]byte(nil), wire...)
	signature := append([]byte(nil), signed[signatureOffset:signatureOffset+signatureLen]...)
	clear(signed[signatureOffset : signatureOffset+signatureLen])
	var valid bool
	var err error
	if len(signingPublic) != 0 {
		valid, err = foundation.VerifySignature(signingType, signingPublic, nil, signed, signature)
	} else {
		valid, err = peer.identity.Verify(signed, signature)
	}
	clear(signed)
	clear(signature)
	if err != nil || !valid {
		return controlPeer{}, 0, ErrTunnelSignature
	}
	if packet.Flags&FlagOfflineSignature != 0 {
		peer.signingType = signingType
		peer.signingPublic = append([]byte(nil), signingPublic...)
	}
	return peer, peerMaxPayloadSize, nil
}

func (c *tunnelConn) setPeerMaxPayloadSize(advertised int) {
	c.mu.Lock()
	c.updatePeerMaxPayloadSizeLocked(advertised)
	c.mu.Unlock()
}

// +checklocks:c.mu
func (c *tunnelConn) updatePeerMaxPayloadSizeLocked(advertised int) {
	if advertised < 0 {
		return
	}
	maxLocal := c.network.effectiveLocalMaxPayloadSize()
	if advertised < minPeerMaxPayloadSize {
		advertised = minPeerMaxPayloadSize
	} else if advertised > maxLocal {
		advertised = maxLocal
	}
	c.peerMaxPayloadSize = uint16(advertised)
}

func (n *TunnelNetwork) marshalPacket(packet Packet) ([]byte, error) {
	return marshalPacketWithLimit(packet, n.effectiveMaxPacketSize())
}

func marshalPacket(packet Packet) ([]byte, error) {
	return marshalPacketWithLimit(packet, MaxPacketSize)
}

func marshalPacketWithLimit(packet Packet, maxPacketSize int) ([]byte, error) {
	encodedLen := packet.EncodedLenWithLimit(maxPacketSize)
	if encodedLen < HeaderLen {
		return nil, ErrTunnelPacket
	}
	wire := make([]byte, encodedLen)
	if _, err := packet.MarshalToWithLimit(wire, maxPacketSize); err != nil {
		return nil, err
	}
	return wire, nil
}

type leasedSend struct {
	wire  []byte
	lease *wireLease
}

type wireLease struct {
	slab *pool.Lease
	refs atomic.Int32
}

var wireLeasePool sync.Pool

func acquireWireLease(size int) ([]byte, *wireLease, bool) {
	slab, ok := pool.AcquireLease(size)
	if !ok {
		return nil, nil, false
	}
	wire, ok := slab.Bytes(size)
	if !ok {
		slab.ReleaseSensitive()
		return nil, nil, false
	}
	lease, _ := wireLeasePool.Get().(*wireLease)
	if lease == nil {
		lease = &wireLease{}
	}
	lease.slab = slab
	lease.refs.Store(1)
	return wire, lease, true
}

func (l *wireLease) bytes(n int) []byte {
	if l == nil || l.slab == nil {
		return nil
	}
	b, _ := l.slab.Bytes(n)
	return b
}

func (l *wireLease) retain() {
	if l != nil {
		l.refs.Add(1)
	}
}

func (l *wireLease) release() {
	if l == nil || l.refs.Add(-1) != 0 {
		return
	}
	l.slab.ReleaseSensitive()
	l.slab = nil
	wireLeasePool.Put(l)
}

func (n *TunnelNetwork) marshalPacketLeased(packet Packet) ([]byte, *wireLease, error) {
	return marshalPacketLeasedWithLimit(packet, n.effectiveMaxPacketSize())
}

func (n *TunnelNetwork) marshalPacketSlab(packet Packet) ([]byte, *pool.Lease, error) {
	return marshalPacketSlabWithLimit(packet, n.effectiveMaxPacketSize())
}

func marshalPacketSlabWithLimit(packet Packet, maxPacketSize int) ([]byte, *pool.Lease, error) {
	encodedLen := packet.EncodedLenWithLimit(maxPacketSize)
	if encodedLen < HeaderLen {
		return nil, nil, ErrTunnelPacket
	}
	slab, ok := pool.AcquireLease(encodedLen)
	if !ok {
		return nil, nil, ErrTunnelBackpressure
	}
	wire, ok := slab.Bytes(encodedLen)
	if !ok {
		slab.ReleaseSensitive()
		return nil, nil, ErrTunnelBackpressure
	}
	if _, err := packet.MarshalToWithLimit(wire, maxPacketSize); err != nil {
		slab.ReleaseSensitive()
		return nil, nil, err
	}
	return wire, slab, nil
}

func marshalPacketLeased(packet Packet) ([]byte, *wireLease, error) {
	return marshalPacketLeasedWithLimit(packet, MaxPacketSize)
}

func marshalPacketLeasedWithLimit(packet Packet, maxPacketSize int) ([]byte, *wireLease, error) {
	encodedLen := packet.EncodedLenWithLimit(maxPacketSize)
	if encodedLen < HeaderLen {
		return nil, nil, ErrTunnelPacket
	}
	wire, lease, ok := acquireWireLease(encodedLen)
	if !ok {
		return nil, nil, ErrTunnelBackpressure
	}
	if _, err := packet.MarshalToWithLimit(wire, maxPacketSize); err != nil {
		lease.release()
		return nil, nil, err
	}
	return wire, lease, nil
}

func leaseWire(src []byte) ([]byte, *wireLease) {
	dst, lease, _ := acquireWireLease(len(src))
	copy(dst, src)
	return dst, lease
}

func splitI2PAddress(address string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, ErrTunnelAddress
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", 0, ErrTunnelAddress
	}
	return host, uint16(value), nil
}

func parsePeerAddress(address string) (foundation.Hash, uint16, error) {
	host, port, err := splitI2PAddress(address)
	if err != nil || host == "" {
		return foundation.Hash{}, 0, ErrTunnelAddress
	}
	hash, err := parseDestinationHost(host)
	if err != nil {
		return foundation.Hash{}, 0, err
	}
	return hash, port, nil
}

func parseDestinationHost(host string) (foundation.Hash, error) {
	var hash foundation.Hash
	if encoded, ok := ascii.CutSuffixFold(host, ".b32.i2p"); ok {
		if len(encoded) != 52 || !ascii.IsASCII(encoded) {
			return hash, ErrTunnelAddress
		}
		decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(encoded))
		if err != nil || len(decoded) != len(hash) {
			return hash, ErrTunnelAddress
		}
		copy(hash[:], decoded)
		return hash, nil
	}
	identity, _, err := decodeDestination([]byte(host))
	if err != nil {
		return hash, ErrTunnelAddress
	}
	return identity.Hash(), nil
}

func decodeDestination(encoded []byte) (foundation.Identity, []byte, error) {
	identity, err := foundation.ParseDestination(encoded)
	if err != nil {
		return foundation.Identity{}, nil, ErrTunnelIdentity
	}
	return identity, append([]byte(nil), identity.Bytes()...), nil
}

func hashB32(hash foundation.Hash) string { return foundation.B32(hash) }

func nextPow2(n int) int {
	if n <= 1 {
		return 1
	}
	return 1 << bits.Len(uint(n-1))
}

func sequenceAfter(left, right uint32) bool         { return int32(left-right) > 0 }
func sequenceBeforeOrEqual(left, right uint32) bool { return int32(left-right) <= 0 }

func containsNACK(nacks []byte, sequence uint32) bool {
	for len(nacks) >= 4 {
		if uint32(nacks[0])<<24|uint32(nacks[1])<<16|uint32(nacks[2])<<8|uint32(nacks[3]) == sequence {
			return true
		}
		nacks = nacks[4:]
	}
	return false
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
func (timeoutError) Unwrap() error   { return os.ErrDeadlineExceeded }

func randomPort() uint16 {
	var encoded [2]byte
	if _, err := rand.Read(encoded[:]); err != nil {
		return 0
	}
	return uint16(encoded[0])<<8 | uint16(encoded[1])
}

// sharedPort picks a non-exclusive dial port. A pinned simulation scans
// upward from 49152, skipping the ports register() would reject, so the
// choice is deterministic and cannot collide with listener or exclusive
// reservations. Falls back to a crypto draw when unpinned or exhausted.
func (n *TunnelNetwork) sharedPort() uint16 {
	if deterministicStreamSeed.Load() == nil {
		return randomPort()
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	for candidate := uint16(49152); candidate != 0; candidate++ {
		if listener := n.listeners[candidate]; listener != nil && listener.standardConn {
			continue
		}
		reserved := false
		for _, existing := range n.byID {
			if existing.cold.exclusivePort && existing.cold.portReserved && existing.localPort == candidate {
				reserved = true
				break
			}
		}
		if !reserved {
			return candidate
		}
	}
	return randomPort()
}

func (c *tunnelConn) String() string {
	return fmt.Sprintf("%s -> %s", c.LocalAddr(), c.RemoteAddr())
}
