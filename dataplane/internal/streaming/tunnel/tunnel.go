package streamingtunnel

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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
)

const (
	FlagSignatureIncluded  = 0x0008
	FlagFromIncluded       = 0x0020
	FlagDelayRequested     = 0x0040
	FlagMaxPacketSize      = 0x0080
	FlagOfflineSignature   = 0x0800
	streamingKnownFlags    = FlagSynchronize | FlagClose | FlagReset | FlagSignatureIncluded | FlagFromIncluded | FlagDelayRequested | FlagMaxPacketSize | FlagNoACK | FlagOfflineSignature
	streamingSignatureSize = ed25519.SignatureSize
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
	InitialWindow       uint16
	MaxWindow           uint16
	ReadQueue           int
	SendQueue           int
	DelayedACKPackets   int
	DelayedACKTimeout   time.Duration
	DisableMinPaceFloor bool
	GentleBackoff       bool
	MinRTO              time.Duration
	SoftBackpressure    bool
}

// DedicatedStreamingProfile returns the high-throughput, wire-compatible
// Streaming profile used by dedicated IVNP networks. Peers advertising a
// smaller FlagMaxPacketSize automatically negotiate down to min(local, peer).
func DedicatedStreamingProfile() StreamingProfile {
	return StreamingProfile{
		MaxPacketSize:       dataplanestreaming.MaxExtendedPacketSize,
		InitialWindow:       16,
		MaxWindow:           512,
		ReadQueue:           1024,
		SendQueue:           512,
		DelayedACKPackets:   8,
		DelayedACKTimeout:   2 * time.Millisecond,
		DisableMinPaceFloor: true,
		GentleBackoff:       true,
		MinRTO:              50 * time.Millisecond,
		SoftBackpressure:    true,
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
	localHash            foundation.Hash
	localIdentity        foundation.Identity
	localRaw             []byte
	localB32             string
	sign                 func([]byte) ([]byte, error)
	offlineAuthorization []byte
	sender               TunnelSender
	acceptCapacity       int
	readCapacity         int
	retransmit           time.Duration
	maxRetries           int
	handshakeTimeout     time.Duration
	handshakeObserver    HandshakeObserver
	routeFailureObserver RouteFailureObserver
	telemetryObserver    RouteTelemetryObserver
	metrics              *observability.Registry
	networkName          string
	maxPacketSize        int
	initialWindow        uint16
	maxWindow            uint16
	delayedACKPackets    int
	delayedACKTimeout    time.Duration
	disableMinPaceFloor  bool
	gentleBackoff        bool
	minRTO               time.Duration
	softBackpressure     bool

	mu sync.RWMutex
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
	// +checklocks:mu
	synRunning int
	// +checklocks:mu
	synOrder uint64
	idSeq    atomic.Uint32
	// +checklocks:mu
	closed         bool
	ctx            context.Context
	cancel         context.CancelFunc
	done           chan struct{}
	outboundMu     sync.RWMutex
	outbound       chan sendRequest
	retryUpdates   chan *tunnelConn
	cleanup        chan struct{}
	completionPool sync.Pool
	deliveryQueues []chan sendRequest
	closeOnce      sync.Once
	wg             sync.WaitGroup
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
	var offlineAuthorization []byte
	if offline, ok := config.Destination.OfflineSignature(); ok {
		offlineAuthorization = make([]byte, offline.SignedContentLen()+len(offline.Signature))
		written, err := offline.MarshalSignedContentTo(offlineAuthorization)
		if err != nil {
			return nil, ErrTunnelIdentity
		}
		copy(offlineAuthorization[written:], offline.Signature)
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
		config.RetransmitAfter = DefaultRetransmitAfter
	}
	if config.MaxRetries <= 0 {
		config.MaxRetries = DefaultTunnelRetries
	}
	if config.HandshakeTimeout <= 0 {
		config.HandshakeTimeout = DefaultHandshakeTimeout
	}
	lifetime, cancel := context.WithCancel(context.Background())
	deliveryWorkers := parallelism.Workers(sendQueue)
	deliveryCapacity := max(1, (sendQueue+deliveryWorkers-1)/deliveryWorkers)
	if profile.SendQueue > 0 {
		// All sends to one peer hash to one delivery shard; give dedicated
		// shards enough depth for a full single-peer burst.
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
		localHash:            localHash,
		localIdentity:        identity,
		localRaw:             raw,
		localB32:             hashB32(localHash),
		sign:                 sign,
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
		retryUpdates:         make(chan *tunnelConn, sendQueue),
		cleanup:              make(chan struct{}, 1),
		deliveryQueues:       make([]chan sendRequest, deliveryWorkers),
	}
	network.wg.Add(1 + deliveryWorkers)
	for index := range network.deliveryQueues {
		network.deliveryQueues[index] = make(chan sendRequest, deliveryCapacity)
		go network.deliveryWorker(network.deliveryQueues[index])
	}
	go network.maintain()
	return network, nil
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
		stats.PendingPackets += len(connection.pending)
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
		if conn.peer == remote && conn.pinnedNetwork == "" && !conn.isDone() {
			matched = append(matched, conn)
		}
	}
	n.mu.RUnlock()
	if len(matched) == 0 {
		return
	}
	now := time.Now()
	for _, conn := range matched {
		conn.mu.Lock()
		if !conn.isDoneLocked() {
			srtt := conn.rto.SRTT()
			grace := 500 * time.Millisecond
			if srtt > 0 {
				grace = min(max(2*srtt, 250*time.Millisecond), 2*time.Second)
			}
			conn.migrationGraceUntil.Store(now.Add(grace).UnixNano())
			conn.rto.SoftenForMigration()
			conn.inRecovery = false
			if network != "" {
				conn.setActiveNetwork(network)
			}
			if path != destination.ConnectionPathUnknown {
				conn.path.Store(uint32(path))
			}
			conn.migrations.Add(1)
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
			first.conn.abort(true)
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
			outcome.conn.abort(true)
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
	connection.exclusivePort = exclusive
	connection.standardConn = exclusive
	connection.pinnedNetwork = pinnedNetwork
	connection.setActiveNetwork(cmp.Or(pinnedNetwork, n.networkName))
	connection.handshakeCtx = handshake
	connection.path.Store(uint32(feedbackConnectionPath(feedback)))
	if err = n.register(connection); err != nil {
		cancelHandshakeFeedback(feedback)
		return nil, err
	}
	defer func() {
		if err != nil {
			connection.abort(false)
		}
	}()
	connection.mu.Lock()
	connection.handshakeFeedback = feedback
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
	case <-connection.established:
	case <-connection.done:
	case <-connection.peerClosed:
	case <-handshake.Done():
	}
	connection.mu.Lock()
	unanswered := connection.remoteID == 0
	retriesExhausted := connection.handshakeFailed
	reset := connection.reset
	// Silence evidence comes from the protocol's own machinery, not caller
	// patience: the handshake timer, the SYN retry budget, or retransmits
	// already observed when the caller leaves early. A dial abandoned before
	// the first retry proves nothing about the route.
	peerTimedOut := !reset && unanswered && (retriesExhausted || connection.syncRetries >= silentHandshakeEvidenceRetries ||
		(errors.Is(handshake.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil))
	if peerTimedOut {
		connection.handshakeFailed = true
	}
	connection.mu.Unlock()
	if err = parentCtx.Err(); err != nil {
		return nil, err
	}
	if reset {
		return nil, ErrTunnelReset
	}
	if !unanswered && !connection.isDone() {
		connection.mu.Lock()
		activeFeedback := connection.handshakeFeedback
		connection.handshakeFeedback = nil
		connection.mu.Unlock()
		if activeFeedback != nil {
			activeFeedback.Established()
			connection.path.Store(uint32(feedbackConnectionPath(activeFeedback)))
		}
		if err = connection.sendACK(false); err != nil && !errors.Is(err, ErrTunnelBackpressure) {
			connection.abort(false)
			return nil, err
		}
		return connection, nil
	}
	if peerTimedOut {
		connection.abort(false)
		return nil, timeoutError{}
	}
	return nil, net.ErrClosed
}

// ListenI2P registers one local virtual I2P port. An address host is optional;
// when supplied it must equal this network's B32 hostname.
func (n *TunnelNetwork) ListenI2P(ctx context.Context, address string) (net.Listener, error) {
	host, port, err := splitI2PAddress(address)
	if err != nil || (host != "" && !strings.EqualFold(host, n.localB32)) {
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
		if connection.exclusivePort && connection.portReserved && connection.localPort == port {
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
	if err != nil || (host != "" && !strings.EqualFold(host, n.localB32)) {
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
			connection.abort(false)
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
		existing.setPeerMaxPayloadSize(peerMaxPayloadSize)
		return existing.sendSynchronize(ctx, false)
	}
	if peerFull {
		return ErrTunnelBackpressure
	}
	if listener == nil {
		return ErrTunnelAddress
	}
	if n.handshakeObserver == nil {
		return n.finishSynchronize(ctx, delivery, packet, key, listener, peer, peerMaxPayloadSize, nil)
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
	_ = n.finishSynchronize(ctx, delivery, packet, key, listener, peer, peerMaxPayloadSize, feedback)
}

func (n *TunnelNetwork) finishSynchronize(ctx context.Context, delivery Delivery, packet Packet, key inboundKey, listener *tunnelListener, peer controlPeer, peerMaxPayloadSize int, feedback HandshakeFeedback) error {
	localID, err := n.allocateID()
	if err != nil {
		cancelHandshakeFeedback(feedback)
		return err
	}
	connection := n.newConn(localID, packet.ReceiveStreamID, delivery.From, peer.identity, delivery.ToPort, delivery.FromPort, false)
	connection.standardConn = listener.standardConn
	connection.setActiveNetwork(cmp.Or(delivery.InboundNetwork, n.networkName))
	connection.path.Store(uint32(feedbackConnectionPath(feedback)))
	connection.mu.Lock()
	connection.handshakeFeedback = feedback
	connection.setPeerControlLocked(peer)
	if len(packet.Payload) != 0 && !connection.enqueuePayloadLocked(packet.Payload) {
		connection.mu.Unlock()
		connection.abort(false)
		return ErrTunnelBackpressure
	}
	connection.updatePeerMaxPayloadSizeLocked(peerMaxPayloadSize)
	connection.mu.Unlock()
	if err = n.registerInbound(key, connection); err != nil {
		connection.abort(false)
		connection.drainReads()
		return err
	}
	if err = connection.sendSynchronize(ctx, false); err != nil {
		connection.abort(false)
		connection.drainReads()
		return err
	}
	n.mu.RLock()
	if n.listeners[listener.port] != listener {
		n.mu.RUnlock()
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
	connection := &tunnelConn{
		network:            n,
		localID:            localID,
		remoteID:           remoteID,
		peer:               peer,
		peerIdentity:       peerIdentity,
		localPort:          localPort,
		remotePort:         remotePort,
		outbound:           outbound,
		nextSequence:       1,
		peerMaxPayloadSize: defaultPeerMaxPayloadSize,
		expect:             1,
		pending:            make(map[uint32]pendingPacket),
		reordered:          make(map[uint32]receivedPacket),
		reads:              make(chan readChunk, n.effectiveReadCapacity()),
		established:        make(chan struct{}),
		peerClosed:         make(chan struct{}),
		done:               make(chan struct{}),
		applicationDone:    make(chan struct{}),
		wake:               make(chan struct{}, 1),
		readLimit:          newConnDeadline(),
		writeLimit:         newConnDeadline(),
		rto:                dataplanestreaming.NewRTOEstimatorWithMin(n.retransmit, n.effectiveMinRTO()),
		congestion: dataplanestreaming.NewCongestionWindowWithConfig(dataplanestreaming.CongestionWindowConfig{
			InitialWindow: n.effectiveInitialWindow(),
			MaxWindow:     n.effectiveMaxWindow(),
			GentleBackoff: n != nil && n.gentleBackoff,
		}),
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
	if !connection.exclusivePort && connection.outbound {
		if listener := n.listeners[connection.localPort]; listener != nil && listener.standardConn {
			return stream.ErrAddressInUse
		}
		for _, existing := range n.byID {
			if existing.exclusivePort && existing.portReserved && existing.localPort == connection.localPort {
				return stream.ErrAddressInUse
			}
		}
	}
	if connection.exclusivePort {
		port, err := n.availablePortLocked(connection.localPort, n.inboundPorts)
		if err != nil {
			return err
		}
		connection.localPort = port
	}
	if connection.outbound {
		n.outboundPorts[connection.localPort]++
		connection.portReserved = true
	}
	n.byID[connection.localID] = connection
	return nil
}

// +checklocksexclude:n.mu
// +checklocksexclude:n.outboundMu
// +checklocksexclude:connection.mu
// +checklocksexclude:connection.readMu
func (n *TunnelNetwork) registerInbound(key inboundKey, connection *tunnelConn) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return net.ErrClosed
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
	connection.inboundKey = &key
	n.inboundPorts[connection.localPort]++
	connection.portReserved = true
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
	if connection.inboundKey != nil && n.inbound[*connection.inboundKey] == connection {
		delete(n.inbound, *connection.inboundKey)
		if from := connection.inboundKey.from; n.inboundPeers[from] <= 1 {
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
	if !connection.portReserved {
		return
	}
	connection.portReserved = false
	ports := n.outboundPorts
	if !connection.outbound {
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
		for _, queue := range n.deliveryQueues {
			close(queue)
		}
	}()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	requests := sendSchedule{items: make([]scheduledSend, 0, cap(n.outbound))}
	retries := retrySchedule{indices: make(map[*tunnelConn]int)}
	for {
		now := time.Now()
		due := now.Add(time.Hour)
		if request, ok := requests.peek(); ok {
			due = request.due
		}
		if retry, ok := retries.peek(); ok && retry.due.Before(due) {
			due = retry.due
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(max(time.Nanosecond, time.Until(due)))
		select {
		case <-n.done:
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
			return
		case request := <-n.outbound:
			if request.connection == nil {
				request.finish(ErrTunnelBackpressure)
				continue
			}
			if request.connection.isDone() && !request.allowClosed {
				request.finish(net.ErrClosed)
				continue
			}
			if request.unpaced {
				if err := request.ctx.Err(); err != nil {
					request.finish(err)
				} else {
					n.dispatchDelivery(request)
				}
				continue
			}
			if len(requests.items) == cap(n.outbound) {
				request.finish(ErrTunnelBackpressure)
				continue
			}
			now = time.Now()
			requests.push(request, request.connection.paceDue(now))
			retries.upsert(request.connection, request.connection.retryDue())
			n.dispatchDue(now, &requests)
		case connection := <-n.retryUpdates:
			connection.retryUpdateQueued.Store(tunnelRetryUpdateIdle)
			retries.upsert(connection, connection.retryDue())
		case <-n.cleanup:
			for index := len(retries.items) - 1; index >= 0; index-- {
				if retries.items[index].connection.isDone() {
					retries.remove(index)
				}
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
		case <-timer.C:
			now = time.Now()
			n.queueDueRetries(now, &requests, &retries)
			n.dispatchDue(now, &requests)
		}
	}
}

func (n *TunnelNetwork) dispatchDue(now time.Time, requests *sendSchedule) {
	for {
		scheduled, ok := requests.peek()
		if !ok {
			return
		}
		actualDue := scheduled.request.connection.paceDue(now)
		if actualDue.After(scheduled.due) {
			requests.updateTop(actualDue)
			continue
		}
		if now.Before(actualDue) {
			return
		}
		request := requests.pop().request
		if err := request.ctx.Err(); err != nil {
			request.finish(err)
			continue
		}
		request.connection.advancePace(now)
		n.dispatchDelivery(request)
	}
}

func (n *TunnelNetwork) queueDueRetries(now time.Time, requests *sendSchedule, retries *retrySchedule) {
	for {
		scheduled, ok := retries.peek()
		if !ok || now.Before(scheduled.due) {
			return
		}
		connection := retries.pop().connection
		resends := connection.retry(now)
		for index, resend := range resends {
			if len(requests.items) == cap(n.outbound) {
				for _, unqueued := range resends[index:] {
					unqueued.lease.release()
				}
				break
			}
			requests.push(sendRequest{connection: connection, wire: resend.wire, lease: resend.lease, ctx: connection.deliveryContext(), retransmit: true}, connection.paceDue(now))
		}
		retries.upsert(connection, connection.retryDue())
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

func (n *TunnelNetwork) dispatchDelivery(request sendRequest) {
	shard := int(binary.BigEndian.Uint64(request.connection.peer[:8]) % uint64(len(n.deliveryQueues)))
	select {
	case n.deliveryQueues[shard] <- request:
	case <-n.done:
		request.finish(net.ErrClosed)
	default:
		request.finish(ErrTunnelBackpressure)
	}
}

func (n *TunnelNetwork) deliveryWorker(jobs <-chan sendRequest) {
	defer n.wg.Done()
	for request := range jobs {
		if err := request.ctx.Err(); err != nil {
			request.finish(err)
		} else if request.connection.isDone() && !request.allowClosed {
			request.finish(net.ErrClosed)
		} else {
			request.finish(n.deliver(request.ctx, request.connection, request.wire, request.retransmit))
		}
	}
}

type sendRequest struct {
	connection     *tunnelConn
	wire           []byte
	lease          *wireLease
	ctx            context.Context
	result         *sendCompletion
	abortOnFailure bool
	allowClosed    bool
	unpaced        bool
	expendable     bool
	retransmit     bool
}

func (r sendRequest) finish(err error) {
	if r.result != nil {
		r.result.value <- err
		r.result.release()
	}
	r.lease.release()
	if err != nil && r.abortOnFailure {
		r.connection.abort(false)
	}
}

type sendCompletion struct {
	owner *sync.Pool
	value chan error
	refs  atomic.Int32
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
		c.owner.Put(c)
	}
}

func (n *TunnelNetwork) deliver(ctx context.Context, connection *tunnelConn, wire []byte, retransmit bool) error {
	if err := n.ctx.Err(); err != nil {
		return err
	}
	if ctx.Done() != n.ctx.Done() {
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
	if connection.handshakeFeedback != nil {
		sender = connection.handshakeFeedback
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
			retrans = 1
		}
		n.telemetryObserver.ObserveRoutePacketOutcome(connection.peer, connection.ActiveNetwork(), 1, retrans)
	}
	return sender.SendTunnel(ctx, Delivery{
		From: n.localHash, To: connection.peer, FromPort: connection.localPort, ToPort: connection.remotePort,
		Protocol: ProtocolStreaming, Payload: wire, PinnedNetwork: connection.pinnedNetwork,
	})
}

type scheduledSend struct {
	request sendRequest
	due     time.Time
	order   uint64
}

type sendSchedule struct {
	items []scheduledSend
	order uint64
}

func (h *sendSchedule) less(left, right int) bool {
	if h.items[left].due.Equal(h.items[right].due) {
		return h.items[left].order < h.items[right].order
	}
	return h.items[left].due.Before(h.items[right].due)
}

func (h *sendSchedule) swap(left, right int) {
	h.items[left], h.items[right] = h.items[right], h.items[left]
}

func (h *sendSchedule) push(request sendRequest, due time.Time) {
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

func (h *sendSchedule) updateTop(due time.Time) {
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
	due        time.Time
}

type retrySchedule struct {
	items   []scheduledRetry
	indices map[*tunnelConn]int
}

func (h *retrySchedule) less(left, right int) bool {
	return h.items[left].due.Before(h.items[right].due)
}

func (h *retrySchedule) swap(left, right int) {
	h.items[left], h.items[right] = h.items[right], h.items[left]
	h.indices[h.items[left].connection] = left
	h.indices[h.items[right].connection] = right
}

func (h *retrySchedule) upsert(connection *tunnelConn, due time.Time) {
	index, exists := h.indices[connection]
	if due.IsZero() {
		if exists {
			h.remove(index)
		}
		return
	}
	if exists {
		h.items[index].due = due
		h.fix(index)
		return
	}
	h.items = append(h.items, scheduledRetry{connection: connection, due: due})
	index = len(h.items) - 1
	h.indices[connection] = index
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
	delete(h.indices, item.connection)
	last := len(h.items) - 1
	if index != last {
		h.items[index] = h.items[last]
		h.indices[h.items[index].connection] = index
	}
	h.items[last] = scheduledRetry{}
	h.items = h.items[:last]
	if index < len(h.items) {
		h.fix(index)
	}
	return item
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

type multiLegEntry struct {
	network  string
	feedback HandshakeFeedback
	launched bool
	failed   bool
}

type tunnelConn struct {
	network *TunnelNetwork
	// +checklocks:mu
	handshakeFeedback HandshakeFeedback
	// +checklocks:mu
	multiLegs []multiLegEntry

	localID uint32
	// +checklocks:mu
	remoteID uint32
	peer     foundation.Hash
	// +checklocks:mu
	peerIdentity foundation.Identity
	// +checklocks:mu
	peerSigningType foundation.SigningKeyType
	// +checklocks:mu
	peerSigningPublic   []byte
	localPort           uint16
	remotePort          uint16
	outbound            bool
	exclusivePort       bool
	standardConn        bool
	portReserved        bool
	pinnedNetwork       string
	activeNetwork       atomic.Pointer[string]
	applicationClosed   atomic.Bool
	path                atomic.Uint32
	migrations          atomic.Uint64
	migrationGraceUntil atomic.Int64
	inboundKey          *inboundKey
	handshakeCtx        context.Context
	// +checklocks:mu
	handshakeFailed bool

	mu sync.Mutex
	// +checklocks:mu
	nextSequence uint32
	// +checklocks:mu
	expect uint32
	// +checklocks:mu
	highestAcked uint32
	// +checklocks:mu
	pending map[uint32]pendingPacket
	// +checklocks:mu
	reordered map[uint32]receivedPacket
	// +checklocks:mu
	preSynchronize []deferredDelivery
	// +checklocks:mu
	synchronize []byte
	// +checklocks:mu
	synchronizeLease *wireLease
	// +checklocks:mu
	syncSent time.Time
	// +checklocks:mu
	syncRetries int
	// +checklocks:mu
	rto dataplanestreaming.RTOEstimator
	// +checklocks:mu
	congestion dataplanestreaming.CongestionWindow
	// +checklocks:mu
	inRecovery bool
	// +checklocks:mu
	recoverySeq uint32
	// +checklocks:mu
	peerMaxPayloadSize int
	retryUpdateQueued  atomic.Bool
	// +checklocks:mu
	nextPaced time.Time
	// +checklocks:mu
	peerClosedOK bool
	// +checklocks:mu
	localWriteClosed bool
	// +checklocks:mu
	localCloseSequence uint32
	// +checklocks:mu
	reset bool
	// +checklocks:mu
	unackedInOrder int
	// +checklocks:mu
	ackPending bool
	// +checklocks:mu
	ackTimer         *time.Timer
	reorderedPending atomic.Bool

	reads chan readChunk
	// +checklocks:readMu
	readCurrent []byte
	// +checklocks:readMu
	readCurrentLease *pool.Lease
	readMu           sync.Mutex
	peerClosed       chan struct{}
	// +checklocks:mu
	peerOnce        sync.Once
	established     chan struct{}
	establishOnce   sync.Once
	done            chan struct{}
	applicationDone chan struct{}
	applicationOnce sync.Once
	closeOnce       sync.Once
	gracefulOnce    sync.Once
	closeTimerOnce  sync.Once
	wake            chan struct{}

	readLimit  connDeadline
	writeLimit connDeadline
}

type pendingPacket struct {
	wire          []byte
	lease         *wireLease
	sent          time.Time
	retries       int
	nacks         uint8
	retransmitted bool
}

func (c *tunnelConn) deliveryContext() context.Context {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.remoteID == 0 && c.handshakeCtx != nil {
		return c.handshakeCtx
	}
	return c.network.ctx
}

func (p pendingPacket) release() {
	p.lease.release()
}

type receivedPacket struct {
	payload []byte
	close   bool
}

type readChunk struct {
	data  []byte
	lease *pool.Lease
}

func (c *tunnelConn) paceDue(now time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nextPaced.IsZero() {
		return now
	}
	return c.nextPaced
}

func (c *tunnelConn) advancePace(now time.Time) {
	c.mu.Lock()
	window := time.Duration(c.congestion.Window())
	rtt := c.rto.SRTT()
	if rtt <= 0 {
		rtt = c.rto.RTO()
	}
	interval := rtt / (window * 8)
	if c.network != nil && c.network.disableMinPaceFloor {
		if rtt < 2*time.Millisecond {
			interval = 0
		}
	} else if interval < 25*time.Microsecond {
		interval = 25 * time.Microsecond
	}
	if interval > 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	if interval == 0 {
		if !c.nextPaced.After(now) {
			c.nextPaced = time.Time{}
		}
	} else if next := now.Add(interval); next.After(c.nextPaced) {
		c.nextPaced = next
	}
	c.mu.Unlock()
}

func (c *tunnelConn) retryDue() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isDoneLocked() {
		return time.Time{}
	}
	var due time.Time
	rto := c.rto.RTO()
	if len(c.synchronize) != 0 {
		due = c.syncSent.Add(rto)
	}
	for _, pending := range c.pending {
		if pending.sent.IsZero() {
			continue
		}
		candidate := pending.sent.Add(rto)
		if due.IsZero() || candidate.Before(due) {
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

	var sendACK, sendReset, finishClose, startCloseTimer bool
	var throttleDelayMs uint16
	var fastRetransmit []leasedSend
	var deferred []deferredDelivery
	var rttSamples []time.Duration
	var canceledMultiLegs []HandshakeFeedback
	var establishedFeedback HandshakeFeedback
	var inboundCurrent bool
	now := time.Now()
	c.mu.Lock()
	if c.isDoneLocked() || c.handshakeFailed {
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
	var peerSynRTT time.Duration
	var peerWinFeedback HandshakeFeedback
	var err error
	peerSynRTT, peerWinFeedback, canceledMultiLegs, err = c.preparePeerLocked(delivery, packet, now)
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
	inboundCurrent = packet.Flags&FlagSynchronize != 0 ||
		(packet.Sequence != 0 && !sequenceAfter(c.expect, packet.Sequence)) ||
		(packet.Flags&FlagNoACK == 0 && sequenceAfter(packet.AckThrough, c.highestAcked))
	if packet.Flags&FlagNoACK == 0 && sequenceAfter(packet.AckThrough, c.highestAcked) {
		c.highestAcked = packet.AckThrough
	}
	if packet.Flags&FlagDelayRequested != 0 {
		if len(packet.Options) < 2 {
			c.mu.Unlock()
			return invalidTunnelPacket("truncated delay option", packet)
		}
		delayMs := binary.BigEndian.Uint16(packet.Options[:2])
		if delayMs > 0 {
			pauseMs := min(uint32(delayMs), 200)
			if delayUntil := now.Add(time.Duration(pauseMs) * time.Millisecond); delayUntil.After(c.nextPaced) {
				c.nextPaced = delayUntil
			}
			if delayMs >= 60000 {
				c.congestion.FastRecovery()
			}
		}
	}
	if c.remoteID != 0 && len(c.preSynchronize) != 0 {
		deferred, c.preSynchronize = c.preSynchronize, nil
	}
	retryChanged := packet.Flags&FlagNoACK == 0
	if retryChanged {
		if !containsNACK(packet.NACKs, 0) {
			if synRTT := c.observeSynchronizeRTTLocked(now); synRTT > 0 {
				rttSamples = append(rttSamples, synRTT)
			}
			c.releaseSynchronizeLocked()
			if c.handshakeFeedback != nil {
				establishedFeedback = c.handshakeFeedback
				c.handshakeFeedback = nil
			}
		}
		var ackRTTs []time.Duration
		fastRetransmit, ackRTTs = c.acknowledgeWithRTTLocked(packet.AckThrough, packet.NACKs, now)
		if len(ackRTTs) != 0 {
			rttSamples = append(rttSamples, ackRTTs...)
		}
	}
	if packet.Sequence != 0 {
		var needACK, immediateACK bool
		needACK, sendReset, immediateACK, throttleDelayMs = c.handleSequenceLocked(packet)
		if needACK {
			if immediateACK || sendACK || c.network.effectiveDelayedACKPackets() <= 1 {
				sendACK = true
			} else {
				c.scheduleDelayedACKLocked()
			}
		}
		if c.handshakeFeedback != nil {
			establishedFeedback = c.handshakeFeedback
			c.handshakeFeedback = nil
		}
	}
	if c.localWriteClosed {
		_, closePending := c.pending[c.localCloseSequence]
		if !closePending {
			finishClose = c.peerClosedOK
			startCloseTimer = !finishClose
		}
	}
	if finishClose && c.ackPending {
		sendACK = true
	}
	c.mu.Unlock()
	if establishedFeedback != nil {
		establishedFeedback.Established()
		c.path.Store(uint32(feedbackConnectionPath(establishedFeedback)))
	}
	for _, losing := range canceledMultiLegs {
		cancelHandshakeFeedback(losing)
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
		if err := c.queueProtocolRequest(sendRequest{connection: c, wire: resend.wire, lease: resend.lease, ctx: c.network.ctx, retransmit: true}); err != nil {
			for _, unsent := range fastRetransmit[index+1:] {
				unsent.lease.release()
			}
			return err
		}
	}
	if sendACK {
		// When finishClose tears down the connection immediately below, allow
		// the queued final ACK to drain out so the peer's Close completes.
		if err := c.sendACKWithDelay(finishClose, throttleDelayMs); err != nil && !errors.Is(err, ErrTunnelBackpressure) {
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
func (c *tunnelConn) preparePeerLocked(delivery Delivery, packet Packet, now time.Time) (time.Duration, HandshakeFeedback, []HandshakeFeedback, error) {
	if c.remoteID != 0 || packet.Flags&FlagReset != 0 {
		// Java authenticates RESET by recipient ID and signature, not reply ID.
		if packet.SendStreamID != c.localID || (packet.Flags&FlagReset == 0 && packet.ReceiveStreamID != c.remoteID) {
			return 0, nil, nil, invalidTunnelPacket("stream ID mismatch", packet)
		}
		if packet.Flags&(FlagSynchronize|FlagClose|FlagReset) == 0 {
			return 0, nil, nil, nil
		}
		known := controlPeer{
			identity: c.peerIdentity, signingType: c.peerSigningType,
			signingPublic: c.peerSigningPublic,
		}
		_, peerMaxPayloadSize, err := verifyControl(packet, delivery.Payload, delivery.From, &known, c.remoteID == 0 || packet.Flags&FlagSynchronize != 0)
		if err != nil {
			return 0, nil, nil, err
		}
		c.updatePeerMaxPayloadSizeLocked(peerMaxPayloadSize)
		return 0, nil, nil, nil
	}
	if packet.Flags&FlagSynchronize == 0 {
		return 0, nil, nil, invalidTunnelPacket("invalid packet before SYN reply", packet)
	}
	invalidSynchronize := packet.Flags&FlagNoACK != 0 ||
		packet.SendStreamID != c.localID || packet.ReceiveStreamID == 0 ||
		packet.Sequence != 0 || packet.NACKCount != 0
	if invalidSynchronize {
		return 0, nil, nil, invalidTunnelPacket("invalid SYN reply", packet)
	}
	peer, peerMaxPayloadSize, err := verifyControl(packet, delivery.Payload, delivery.From, nil, true)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("streaming SYN reply control: %w", err)
	}
	if !c.enqueuePayloadLocked(packet.Payload) {
		return 0, nil, nil, ErrTunnelBackpressure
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
	c.markEstablished()
	return synRTT, winFeedback, loseFeedbacks, nil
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
	for index := range c.preSynchronize {
		existing := &c.preSynchronize[index]
		if existing.sequence == retained.sequence && existing.flags == retained.flags {
			*existing = retained
			return nil
		}
	}
	if len(c.preSynchronize) >= initialWindow {
		return ErrTunnelBackpressure
	}
	c.preSynchronize = append(c.preSynchronize, retained)
	return nil
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) handleSequenceLocked(packet Packet) (needACK, sendReset, immediateACK bool, throttleDelayMs uint16) {
	soft := c.network != nil && c.network.softBackpressure
	received := receivedPacket{payload: packet.Payload, close: packet.Flags&FlagClose != 0}
	if packet.Sequence == c.expect {
		if soft {
			if _, buffered := c.reordered[c.expect]; buffered {
				c.drainReorderedLocked()
				return true, false, true, 50
			}
		}
		hadReordered := len(c.reordered) != 0
		delivered, ok := c.enqueueExpectedLocked(received, soft)
		if !ok {
			if soft {
				return true, false, true, 50
			}
			return false, true, false, 0
		}
		c.unackedInOrder += delivered
		if soft && cap(c.reads) >= 4 && len(c.reads) >= (3*cap(c.reads))/4 {
			throttleDelayMs = 15
		}
		immediateACK = hadReordered || len(c.reordered) != 0 || received.close || throttleDelayMs != 0 ||
			c.unackedInOrder >= c.network.effectiveDelayedACKPackets()
		return true, false, immediateACK, throttleDelayMs
	}
	if !sequenceAfter(packet.Sequence, c.expect) {
		return true, false, true, 0
	}
	if len(c.reordered) >= int(c.network.effectiveMaxWindow()) {
		if soft {
			return true, false, true, 50
		}
		return false, true, false, 0
	}
	if _, exists := c.reordered[packet.Sequence]; !exists {
		received.payload = append([]byte(nil), received.payload...)
		c.reordered[packet.Sequence] = received
	}
	if soft && cap(c.reads) >= 4 && len(c.reads) >= (3*cap(c.reads))/4 {
		return true, false, true, 25
	}
	return true, false, true, 0
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) enqueueExpectedLocked(received receivedPacket, soft bool) (int, bool) {
	if !c.enqueueReceivedLocked(received) {
		return 0, false
	}
	c.expect++
	delivered, complete := c.drainReorderedLocked()
	return 1 + delivered, complete || soft
}

// drainReorderedLocked moves contiguous entries from c.reordered into c.reads
// starting at c.expect. Under softBackpressure, any remaining contiguous entry
// stays parked in c.reordered until Read drains c.reads so already-ACKed
// packets are never discarded.
//
// +checklocks:c.mu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) drainReorderedLocked() (int, bool) {
	delivered := 0
	for {
		reordered, exists := c.reordered[c.expect]
		if !exists {
			c.reorderedPending.Store(false)
			return delivered, true
		}
		if !c.enqueueReceivedLocked(reordered) {
			c.reorderedPending.Store(true)
			return delivered, false
		}
		delete(c.reordered, c.expect)
		c.expect++
		delivered++
	}
}

func (c *tunnelConn) drainReordered() {
	c.mu.Lock()
	if !c.isDoneLocked() {
		c.drainReorderedLocked()
	}
	c.mu.Unlock()
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) acknowledgeLocked(through uint32, nacks []byte, now time.Time) []leasedSend {
	resend, _ := c.acknowledgeWithRTTLocked(through, nacks, now)
	return resend
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) acknowledgeWithRTTLocked(through uint32, nacks []byte, now time.Time) ([]leasedSend, []time.Duration) {
	if len(nacks)%4 != 0 || len(nacks) > 4*c.network.effectiveMaxNACKs() {
		return nil, nil
	}
	inMigrationGrace := now.UnixNano() < c.migrationGraceUntil.Load()
	var acknowledged uint16
	var resend []leasedSend
	var rttSamples []time.Duration
	for sequence, pending := range c.pending {
		if !sequenceBeforeOrEqual(sequence, through) {
			continue
		}
		if !containsNACK(nacks, sequence) {
			if !pending.retransmitted && !pending.sent.IsZero() {
				if sample := now.Sub(pending.sent); sample > 0 {
					c.rto.Observe(sample)
					rttSamples = append(rttSamples, sample)
				}
			}
			pending.release()
			delete(c.pending, sequence)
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
		if pending.nacks >= 3 || pending.sent.IsZero() {
			continue
		}
		pending.nacks++
		if pending.nacks == 3 && pending.retries < c.network.maxRetries {
			pending.retries++
			pending.retransmitted = true
			pending.sent = now
			pending.lease.retain()
			resend = append(resend, leasedSend{wire: pending.wire, lease: pending.lease})
		}
		c.pending[sequence] = pending
	}
	if acknowledged != 0 {
		if c.inRecovery && sequenceBeforeOrEqual(c.recoverySeq, through) {
			c.inRecovery = false
		}
		c.congestion.Acknowledge(acknowledged)
		c.signalWakeLocked()
	}
	if len(resend) != 0 {
		// RFC 6582: reduce the congestion window at most once per recovery flight.
		if !c.inRecovery {
			c.inRecovery = true
			c.recoverySeq = c.nextSequence - 1
			c.congestion.FastRecovery()
		}
		if len(c.pending) < int(c.congestion.Window()) {
			c.signalWakeLocked()
		}
	}
	return resend, rttSamples
}

// +checklocks:c.mu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) enqueueReceivedLocked(packet receivedPacket) bool {
	if !c.enqueuePayloadLocked(packet.payload) {
		return false
	}
	if packet.close {
		c.peerClosedOK = true
		c.signalPeerClosedLocked()
	}
	return true
}

// +checklocks:c.mu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) enqueuePayloadLocked(payload []byte) bool {
	if len(payload) == 0 {
		return true
	}
	lease, ok := pool.AcquireLease(len(payload))
	if !ok {
		return false
	}
	copyPayload, ok := lease.Bytes(len(payload))
	if !ok {
		lease.Release()
		return false
	}
	copy(copyPayload, payload)
	select {
	case c.reads <- readChunk{data: copyPayload, lease: lease}:
		return true
	default:
		lease.Release()
		return false
	}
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
	abortOnFailure := !originator && c.handshakeFeedback == nil
	if err == nil {
		wire, lease = leaseWire(wire)
		c.releaseSynchronizeLocked()
		c.synchronize = wire
		c.synchronizeLease = lease
		c.syncSent = time.Now()
		c.syncRetries++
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
		if len(c.synchronize) != 0 && &c.synchronize[0] == &wire[0] {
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
func (c *tunnelConn) observeSynchronizeRTTLocked(now time.Time) time.Duration {
	if len(c.synchronize) == 0 || c.syncRetries != 1 || c.syncSent.IsZero() || c.rto.SRTT() > 0 {
		return 0
	}
	if sample := now.Sub(c.syncSent); sample > 0 {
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
	if len(c.synchronize) != 0 {
		c.nextPaced = time.Time{}
	}
	c.synchronizeLease.release()
	c.synchronize = nil
	c.synchronizeLease = nil
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) clearPendingACKLocked() {
	c.unackedInOrder = 0
	c.ackPending = false
	if c.ackTimer != nil {
		c.ackTimer.Stop()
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
	if c.ackTimer == nil {
		c.ackTimer = time.AfterFunc(timeout, c.flushDelayedACK)
	} else {
		c.ackTimer.Reset(timeout)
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
	c.mu.Lock()
	if c.remoteID == 0 || c.isDoneLocked() {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.clearPendingACKLocked()
	through, nacks := c.acknowledgmentsLocked()
	packet := Packet{SendStreamID: c.remoteID, ReceiveStreamID: c.localID, AckThrough: through, NACKs: nacks}
	var delayOpt [2]byte
	if delayMs > 0 {
		binary.BigEndian.PutUint16(delayOpt[:], delayMs)
		packet.Flags |= FlagDelayRequested
		packet.Options = delayOpt[:]
	}

	wire, lease, err := c.network.marshalPacketLeased(packet)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.queueProtocolRequest(sendRequest{
		connection:  c,
		wire:        wire,
		lease:       lease,
		ctx:         c.network.ctx,
		allowClosed: allowClosed,
		unpaced:     true,
		expendable:  true,
	})
}

// +checklocks:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) acknowledgmentsLocked() (uint32, []byte) {
	highest := c.expect - 1
	for sequence := range c.reordered {
		if sequenceAfter(sequence, highest) {
			highest = sequence
		}
	}
	if highest == c.expect-1 {
		return highest, nil
	}
	maxNACKs := c.network.effectiveMaxNACKs()
	nacks := make([]byte, 0, min(maxNACKs, int(highest-c.expect))*4)
	through, nackBytes := c.expect-1, 0
	for sequence := c.expect; sequenceBeforeOrEqual(sequence, highest); sequence++ {
		if _, received := c.reordered[sequence]; received {
			through, nackBytes = sequence, len(nacks)
			continue
		}
		if len(nacks) == 4*maxNACKs {
			// Stop at the last received packet whose holes fit in the NACK list.
			break
		}
		nacks = append(nacks, byte(sequence>>24), byte(sequence>>16), byte(sequence>>8), byte(sequence))
	}
	return through, nacks[:nackBytes]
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

// +checklocksexclude:c.mu
// +checklocksexclude:c.readMu
// +checklocksexclude:c.network.mu
// +checklocksexclude:c.network.outboundMu
func (c *tunnelConn) sendWireOwned(ctx context.Context, wire []byte, lease *wireLease) error {
	if err := ctx.Err(); err != nil {
		lease.release()
		return err
	}
	completion := c.network.acquireCompletion()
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
		return ctx.Err()
	}
	defer completion.release()
	select {
	case err := <-completion.value:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	case <-c.network.done:
		return net.ErrClosed
	case <-c.done:
		return net.ErrClosed
	case <-c.applicationDone:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *tunnelConn) retry(now time.Time) []leasedSend {
	var resend []leasedSend
	closeConnection := false
	reportSilent := false
	c.mu.Lock()
	if c.isDoneLocked() {
		c.mu.Unlock()
		return nil
	}
	rto := c.rto.RTO()
	if len(c.synchronize) != 0 && now.Sub(c.syncSent) >= rto {
		if c.syncRetries >= c.network.maxRetries {
			c.handshakeFailed = true
			closeConnection = true
		} else {
			c.syncRetries++
			c.syncSent = now
			c.rto.Backoff()
			c.synchronizeLease.retain()
			resend = append(resend, leasedSend{wire: c.synchronize, lease: c.synchronizeLease})
			if c.remoteID != 0 && c.syncRetries >= 2 {
				reportSilent = true
			}
		}
	}
	lost := false
	for sequence, pending := range c.pending {
		if pending.sent.IsZero() || now.Sub(pending.sent) < rto {
			continue
		}
		if pending.retries >= c.network.maxRetries {
			pending.release()
			delete(c.pending, sequence)
			closeConnection = true
			continue
		}
		pending.retries++
		pending.retransmitted = true
		pending.sent = now
		c.pending[sequence] = pending
		pending.lease.retain()
		resend = append(resend, leasedSend{wire: pending.wire, lease: pending.lease})
		lost = true
		if pending.retries >= 2 && !(c.localWriteClosed && sequence == c.localCloseSequence) {
			reportSilent = true
		}
	}
	if lost {
		c.congestion.Loss()
		c.rto.Backoff()
	}
	c.mu.Unlock()
	if closeConnection {
		c.abort(true)
	} else if reportSilent && c.network.routeFailureObserver != nil {
		c.network.routeFailureObserver.ReportRouteSilent(c.peer)
	}
	return resend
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
				c.readCurrentLease.Release()
				c.readCurrentLease = nil
				c.readCurrent = nil
			}
			return 0, net.ErrClosed
		}
		if err := c.readLimit.Err(); err != nil {
			return 0, err
		}
		if len(c.readCurrent) != 0 {
			n := copy(dst, c.readCurrent)
			c.readCurrent = c.readCurrent[n:]
			if len(c.readCurrent) == 0 && c.readCurrentLease != nil {
				c.readCurrentLease.Release()
				c.readCurrentLease = nil
			}
			return n, nil
		}
		if c.reorderedPending.Load() {
			c.drainReordered()
		}
		select {
		case chunk := <-c.reads:
			c.readCurrent = chunk.data
			c.readCurrentLease = chunk.lease
			if c.reorderedPending.Load() {
				c.drainReordered()
			}
			continue
		default:
		}
		if c.isPeerClosed() {
			c.mu.Lock()
			reset := c.reset
			c.mu.Unlock()
			if reset {
				return 0, ErrTunnelReset
			}
			return 0, io.EOF
		}
		if c.isDone() {
			return 0, net.ErrClosed
		}
		select {
		case chunk := <-c.reads:
			c.readCurrent = chunk.data
			c.readCurrentLease = chunk.lease
			if c.reorderedPending.Load() {
				c.drainReordered()
			}
		case <-c.done:
			continue
		case <-c.applicationDone:
			return 0, net.ErrClosed
		case <-c.peerClosed:
			continue
		case <-c.readLimit.Done():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *tunnelConn) Write(src []byte) (int, error) {
	if len(src) == 0 {
		if c.isDone() || c.applicationClosed.Load() {
			return 0, net.ErrClosed
		}
		return 0, nil
	}
	written := 0
	for len(src) != 0 {
		if err := c.waitForWindow(); err != nil {
			return written, err
		}
		c.mu.Lock()
		if c.remoteID == 0 || c.isDoneLocked() || c.peerClosedOK || c.localWriteClosed {
			c.mu.Unlock()
			return written, net.ErrClosed
		}
		chunkLen := min(len(src), c.peerMaxPayloadSize)
		through, nacks := c.acknowledgmentsLocked()
		if len(nacks) > 0 && chunkLen+len(nacks) > c.peerMaxPayloadSize {
			if c.peerMaxPayloadSize > len(nacks) {
				chunkLen = c.peerMaxPayloadSize - len(nacks)
			} else {
				through, nacks = c.expect-1, nil
			}
		}
		chunk := src[:chunkLen]
		sequence := c.nextSequence
		packet := Packet{SendStreamID: c.remoteID, ReceiveStreamID: c.localID, Sequence: sequence, AckThrough: through, NACKs: nacks, Payload: chunk}
		wire, lease, err := c.network.marshalPacketLeased(packet)
		if err == nil {
			c.clearPendingACKLocked()
			c.nextSequence++
			c.pending[sequence] = pendingPacket{wire: wire, lease: lease, sent: time.Now()}
			lease.retain()
		}
		c.mu.Unlock()
		if err != nil {
			return written, err
		}
		if err = c.sendWireOwned(writeContext{Context: c.network.ctx, limit: &c.writeLimit, done: c.writeLimit.Done()}, wire, lease); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) || c.applicationClosed.Load() {
				c.network.scheduleRetry(c)
				return written + chunkLen, err
			}
			if c.isDone() {
				c.mu.Lock()
				pending := c.pending[sequence]
				delete(c.pending, sequence)
				pending.release()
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
	for {
		if err := c.writeLimit.Err(); err != nil {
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
		if len(c.pending) < int(c.congestion.Window()) {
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
		case <-c.writeLimit.Done():
			return os.ErrDeadlineExceeded
		}
	}
}

func (c *tunnelConn) Close() error {
	if c.standardConn {
		c.applicationOnce.Do(func() {
			c.applicationClosed.Store(true)
			close(c.applicationDone)
			if err := c.initiateClose(); err != nil {
				c.abort(false)
			}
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
		_, pending := c.pending[c.localCloseSequence]
		acknowledged := c.localWriteClosed && !pending
		peerClosed := c.peerClosedOK
		done := c.isDoneLocked()
		c.mu.Unlock()
		if acknowledged {
			if peerClosed {
				c.abort(false)
			} else {
				c.scheduleGracefulCleanup()
			}
			return nil
		}
		if done {
			return nil
		}
		timeout := c.writeLimit.Done()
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
	c.closeTimerOnce.Do(func() {
		time.AfterFunc(gracefulDisconnectTimeout, func() {
			c.abort(false)
		})
	})
}

func (c *tunnelConn) abort(sendReset bool) {
	c.mu.Lock()
	var noResponseFeedback HandshakeFeedback
	var canceledFeedback HandshakeFeedback
	if c.handshakeFeedback != nil {
		if c.handshakeFailed {
			noResponseFeedback = c.handshakeFeedback
		} else {
			canceledFeedback = c.handshakeFeedback
		}
		c.handshakeFeedback = nil
	}
	remainingLegs := c.multiLegs
	c.multiLegs = nil
	failed := c.handshakeFailed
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
	c.closeOnce.Do(func() {
		close(c.done)
		c.readLimit.set(time.Time{})
		c.writeLimit.set(time.Time{})
		c.mu.Lock()
		for sequence, pending := range c.pending {
			pending.release()
			delete(c.pending, sequence)
		}
		c.releaseSynchronizeLocked()
		c.clearPendingACKLocked()
		c.ackTimer = nil
		c.preSynchronize = nil
		clear(c.reordered)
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
	c.readLimit.set(deadline)
	c.writeLimit.set(deadline)
	return nil
}

func (c *tunnelConn) markEstablished() {
	c.establishOnce.Do(func() { close(c.established) })
}

// LocalDestination and RemoteDestination expose authenticated public metadata
// to local protocol adapters such as SAM.
func (c *tunnelConn) LocalDestination() []byte {
	return c.network.Destination()
}

func (c *tunnelConn) drainReads() {
	for {
		select {
		case chunk := <-c.reads:
			if chunk.lease != nil {
				chunk.lease.Release()
			}
		default:
			return
		}
	}
}

func (c *tunnelConn) RemoteDestination() []byte {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return []byte(foundation.EncodeI2PBase64(c.peerIdentity.Bytes()))
}

func (c *tunnelConn) LocalI2PPort() uint16  { return c.localPort }
func (c *tunnelConn) RemoteI2PPort() uint16 { return c.remotePort }

func (c *tunnelConn) setActiveNetwork(name string) {
	if c == nil || name == "" {
		return
	}
	owned := name
	c.activeNetwork.Store(&owned)
}

// ActiveNetwork returns the connection's current active network name.
func (c *tunnelConn) ActiveNetwork() string {
	if c == nil {
		return ""
	}
	if p := c.activeNetwork.Load(); p != nil {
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
	return c.ActiveNetwork(), c.ConnectionPath(), c.migrations.Load()
}

// Reset immediately aborts the connection and emits an authenticated I2P
// Streaming FlagReset packet so the remote reader fails with ErrTunnelReset.
func (c *tunnelConn) Reset() error {
	if c == nil {
		return nil
	}
	c.applicationOnce.Do(func() {
		c.applicationClosed.Store(true)
		close(c.applicationDone)
	})
	c.abort(true)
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
	c.gracefulOnce.Do(func() {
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
			c.localCloseSequence = sequence
			c.pending[sequence] = pendingPacket{wire: wire, lease: lease, sent: time.Now()}
			lease.retain()
		}
		c.mu.Unlock()
		if err != nil {
			result = err
			return
		}
		if c.standardConn {
			result = c.queueProtocolOwned(wire, lease)
			return
		}
		if result = c.sendWireOwned(c.network.ctx, wire, lease); result != nil {
			c.mu.Lock()
			pending := c.pending[sequence]
			delete(c.pending, sequence)
			pending.release()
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

func (c *tunnelConn) SetReadDeadline(deadline time.Time) error {
	if c.isDone() || c.applicationClosed.Load() {
		return net.ErrClosed
	}
	c.readLimit.set(deadline)
	return nil
}

func (c *tunnelConn) SetWriteDeadline(deadline time.Time) error {
	if c.isDone() || c.applicationClosed.Load() {
		return net.ErrClosed
	}
	c.writeLimit.set(deadline)
	return nil
}

// +checklocks:c.mu
func (c *tunnelConn) signalPeerClosedLocked() {
	c.peerOnce.Do(func() { close(c.peerClosed) })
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
	port         uint16
	standardConn bool
	incoming     chan net.Conn
	closed       chan struct{}
	once         sync.Once
}

func (l *tunnelListener) Accept() (net.Conn, error) {
	select {
	case connection := <-l.incoming:
		select {
		case <-l.closed:
			connection.(*tunnelConn).abort(false)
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
				connection.(*tunnelConn).abort(false)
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
	if n.sign == nil {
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
	packet.Options = append(packet.Options, make([]byte, streamingSignatureSize)...)
	wire, err := n.marshalPacket(packet)
	if err != nil {
		return nil, err
	}
	signature, err := n.sign(wire)
	if err != nil || len(signature) != streamingSignatureSize {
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
	c.peerIdentity = peer.identity
	c.peerSigningType = peer.signingType
	c.peerSigningPublic = peer.signingPublic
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
	c.peerMaxPayloadSize = advertised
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
		slab.Release()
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

func (l *wireLease) retain() {
	if l != nil {
		l.refs.Add(1)
	}
}

func (l *wireLease) release() {
	if l == nil || l.refs.Add(-1) != 0 {
		return
	}
	l.slab.Release()
	l.slab = nil
	wireLeasePool.Put(l)
}

func (n *TunnelNetwork) marshalPacketLeased(packet Packet) ([]byte, *wireLease, error) {
	return marshalPacketLeasedWithLimit(packet, n.effectiveMaxPacketSize())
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
	if before, ok := strings.CutSuffix(strings.ToLower(host), ".b32.i2p"); ok {
		encoded := before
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
			if existing.exclusivePort && existing.portReserved && existing.localPort == candidate {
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
