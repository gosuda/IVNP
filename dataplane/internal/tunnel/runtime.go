package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"math"
	"math/bits"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

const (
	defaultTunnelTTL = time.Minute
	// Java I2P FragmentHandler removes incomplete messages after 45 seconds.
	fragmentReassemblyLifetime = 45 * time.Second
	defaultDeliveryBlocks      = TunnelPayloadLen / 3
	circuitShards              = 64
	circuitChunkShift          = 3 // 8 slots per fixed chunk; slot pointers never move on growth
	circuitChunkSize           = 1 << circuitChunkShift
	circuitChunkMask           = circuitChunkSize - 1
	inlineTransformCap         = 3
	// forwardSendTimeout bounds ingress-driven hand-off to a directly connected
	// peer. Transit and endpoint delivery must degrade to loss rather than
	// backpressure authenticated packet reception indefinitely.
	forwardSendTimeout           = 10 * time.Second
	forwardTimeoutBucketInterval = time.Second

	asyncTransitMaxWorkers        = 16
	asyncTransitShardQueueCap     = 256
	asyncTransitMaxPeerQueued     = 64        // >= max 64 fragments per legal I2NP message
	asyncTransitMaxPeerBytes      = 512 << 10 // 512 KiB queued payload cap per peer
	asyncTransitMaxShardBytes     = 2 << 20   // 2 MiB queued payload cap per shard
	asyncTransitOBEPMaxPeerQueued = 24        // sub-cap for OBEP-targeted deliveries per peer
	asyncTransitOBEPMaxPeerBytes  = 256 << 10 // 256 KiB sub-cap for OBEP deliveries per peer
	asyncTransitSendTimeout       = 500 * time.Millisecond
	asyncTransitSlowSendThreshold = 250 * time.Millisecond
	asyncTransitStallCooldown     = 500 * time.Millisecond
	asyncTransitMaxStallCooldown  = 16 * time.Second
	asyncTransitStallHistoryTTL   = 2 * asyncTransitMaxStallCooldown
	asyncTransitMaxStalledPeers   = 256
)

var nextRuntimeID atomic.Uint32

func allocRuntimeID() uint32 {
	for {
		if id := nextRuntimeID.Add(1); id != 0 {
			return id
		}
	}
}

var (
	ErrCircuitID        = errors.New("tunnel: invalid circuit ID")
	ErrCircuitExists    = errors.New("tunnel: circuit already exists")
	ErrCircuitOwner     = errors.New("tunnel: replacement owner mismatch")
	ErrCircuitNotFound  = errors.New("tunnel: circuit not found")
	ErrCircuitExpired   = errors.New("tunnel: circuit expired")
	ErrCircuitDirection = errors.New("tunnel: invalid circuit direction")
	ErrTunnelSender     = errors.New("tunnel: sender unavailable")
	ErrDeliveryHandler  = errors.New("tunnel: local delivery handler unavailable")
	errTransitDeferred  = errors.New("tunnel: transit delivery deferred")
	errTransitDropped   = errors.New("tunnel: transit delivery dropped")
)

// Sender sends an I2NP message to a directly connected router.
type Sender interface {
	Send(context.Context, foundation.Hash, foundation.I2NPMessage) error
}

// UnreliableSender is an optional transport sender extension for best-effort
// zero-hop delivery (for example RFC 9221 VQUIC FrameDatagram). Implementations
// fall back to reliable delivery when the active transport or peer does not
// support unreliable frames.
type UnreliableSender interface {
	SendUnreliable(context.Context, foundation.Hash, foundation.I2NPMessage) error
}

// Forward identifies the next hop in a transit tunnel.
type Forward struct {
	Peer     foundation.Hash
	TunnelID uint32
}

// OutboundCircuit represents the local gateway for an outbound tunnel.
type OutboundCircuit struct {
	ID            uint32
	Owner         foundation.Hash
	FirstHop      foundation.Hash
	NextTunnelID  uint32
	Transforms    []LayerCipher
	ZeroHop       bool
	Participating bool
	Local         func(foundation.I2NPMessage) error
	ExpiresAt     uint64
}

// InboundCircuit represents either a transit participant or local endpoint inbound tunnel.
type InboundCircuit struct {
	ID            uint32
	Owner         foundation.Hash
	Transforms    []LayerCipher
	Forward       *Forward
	Endpoint      *Endpoint
	ZeroHop       bool
	Participating bool
	Local         func(foundation.I2NPMessage) error
	ExpiresAt     uint64
}

type inboundCircuitHot struct {
	// Pointer-bearing fields lead to keep GC ptrdata minimal.
	transforms       []LayerCipher
	inlineTransforms [inlineTransformCap]LayerCipher
	endpoint         *Endpoint
	local            func(foundation.I2NPMessage) error

	refs            atomic.Int64
	activity        atomic.Uint64
	expiresAt       uint64
	gen             uint64
	forwardPeer     foundation.Hash
	forwardTunnelID uint32
	hasForward      bool
	zeroHop         bool
	participating   bool
}

type inboundCircuitCold struct {
	owner         foundation.Hash
	participating bool
	retired       bool
	drained       bool
}

type outboundCircuitHot struct {
	// Pointer-bearing fields lead to keep GC ptrdata minimal.
	transforms       []LayerCipher
	inlineTransforms [inlineTransformCap]LayerCipher
	local            func(foundation.I2NPMessage) error

	refs          atomic.Int64
	activity      atomic.Uint64
	expiresAt     uint64
	gen           uint64
	firstHop      foundation.Hash
	nextTunnelID  uint32
	zeroHop       bool
	participating bool
}

type outboundCircuitCold struct {
	owner         foundation.Hash
	participating bool
	retired       bool
	drained       bool
}

type circuitShard struct {
	mu sync.RWMutex
	// +checklocks:mu
	inboundIdx map[uint32]uint32
	// +checklocks:mu
	inboundHot []*[circuitChunkSize]inboundCircuitHot
	// +checklocks:mu
	inboundCold []*[circuitChunkSize]inboundCircuitCold
	// +checklocks:mu
	inboundFree []uint32
	// +checklocks:mu
	inboundLen uint32

	// +checklocks:mu
	outboundIdx map[uint32]uint32
	// +checklocks:mu
	outboundHot []*[circuitChunkSize]outboundCircuitHot
	// +checklocks:mu
	outboundCold []*[circuitChunkSize]outboundCircuitCold
	// +checklocks:mu
	outboundFree []uint32
	// +checklocks:mu
	outboundLen uint32

	_ parallelism.CacheLinePad
}

type senderBox struct{ sender Sender }

type forwardTimeoutBucket struct {
	ctx      context.Context
	cancel   context.CancelFunc
	rotateAt time.Time
}

// RuntimeConfig configures a tunnel Runtime instance.
type RuntimeConfig struct {
	Sender  Sender
	Gateway *Gateway
	// Local identifies this router for endpoint delivery instructions that name
	// the runtime owner; a zero hash disables the self-delivery shortcut.
	Local foundation.Hash
	// TransitBandwidthBytesPerSecond caps aggregate forwarded transit tunnel
	// traffic via a non-blocking token bucket. Zero disables transit pacing.
	TransitBandwidthBytesPerSecond int64
	// AsyncTransitWorkers enables opt-in sharded asynchronous transit forwarding
	// when > 0. Zero keeps participating transit forwarding synchronous.
	AsyncTransitWorkers int
	// OnTransitSessionMissing is invoked non-blockingly when a participating
	// transit circuit fails to send on an established session. Returning true
	// means the control plane accepted a bounded copy for asynchronous session
	// establishment and delivery.
	OnTransitSessionMissing func(peer foundation.Hash, message foundation.I2NPMessage, sendErr error) bool
	Now                     func() uint64
	Metrics                 *observability.Registry
	Logger                  *slog.Logger
}

type gcraAnchor struct {
	anchorMs  uint64
	baseRelMs uint64
}

type transitRateLimiter struct {
	clockMu        sync.Mutex
	anchor         atomic.Pointer[gcraAnchor]
	bytesPerSecond int64
	burst          float64
	burstNs        int64
	cellEmissionNs int64
	_              parallelism.CacheLinePad
	lastWallMs     atomic.Uint64
	_              parallelism.CacheLinePad
	tatNs          atomic.Int64
	_              parallelism.CacheLinePad
}

func computeEmissionNs(cost, bytesPerSecond int64) (int64, bool) {
	hi, lo := bits.Mul64(uint64(cost), 1_000_000_000)
	bps := uint64(bytesPerSecond)
	if hi >= bps {
		return 0, false
	}
	q, rem := bits.Div64(hi, lo, bps)
	if rem > 0 {
		q++
	}
	if q > math.MaxInt64/4 {
		return 0, false
	}
	return int64(q), true
}

func newTransitRateLimiter(bytesPerSecond int64) *transitRateLimiter {
	if bytesPerSecond <= 0 {
		return nil
	}
	burst := max(float64(bytesPerSecond)/4, float64(8*foundation.I2NPTunnelDataMessageLen))
	hi, lo := bits.Mul64(uint64(burst), 1_000_000_000)
	var burstNs int64
	if hi >= uint64(bytesPerSecond) {
		burstNs = math.MaxInt64 / 4
	} else {
		q, _ := bits.Div64(hi, lo, uint64(bytesPerSecond))
		if q > math.MaxInt64/4 {
			burstNs = math.MaxInt64 / 4
		} else {
			burstNs = int64(q)
		}
	}
	cellEmissionNs, ok := computeEmissionNs(foundation.I2NPTunnelDataMessageLen, bytesPerSecond)
	if !ok {
		cellEmissionNs = -1
	}
	return &transitRateLimiter{
		bytesPerSecond: bytesPerSecond,
		burst:          burst,
		burstNs:        burstNs,
		cellEmissionNs: cellEmissionNs,
	}
}

const transitBackwardStepThresholdMs = 100

func (l *transitRateLimiter) initAnchor(nowMillis uint64) *gcraAnchor {
	l.clockMu.Lock()
	defer l.clockMu.Unlock()
	if cur := l.anchor.Load(); cur != nil {
		return cur
	}
	next := &gcraAnchor{anchorMs: nowMillis}
	l.lastWallMs.Store(nowMillis)
	l.anchor.Store(next)
	return next
}

func (l *transitRateLimiter) handleBackwardStep(nowMillis uint64) *gcraAnchor {
	l.clockMu.Lock()
	defer l.clockMu.Unlock()
	cur := l.anchor.Load()
	if cur == nil {
		next := &gcraAnchor{anchorMs: nowMillis}
		l.lastWallMs.Store(nowMillis)
		l.anchor.Store(next)
		return next
	}
	prev := l.lastWallMs.Load()
	if nowMillis >= cur.anchorMs && (prev <= nowMillis || prev-nowMillis <= transitBackwardStepThresholdMs) {
		return cur
	}
	prevRelMs := cur.baseRelMs
	if prev > cur.anchorMs {
		delta := prev - cur.anchorMs
		if prevRelMs > math.MaxUint64-delta {
			prevRelMs = math.MaxUint64
		} else {
			prevRelMs += delta
		}
	}
	next := &gcraAnchor{anchorMs: nowMillis, baseRelMs: prevRelMs}
	l.lastWallMs.Store(nowMillis)
	l.anchor.Store(next)
	return next
}

func (l *transitRateLimiter) allow(nowMillis uint64, cost int64) bool {
	if l == nil || cost <= 0 {
		return true
	}
	anchor := l.anchor.Load()
	if anchor == nil {
		anchor = l.initAnchor(nowMillis)
	}
	if nowMillis < anchor.anchorMs {
		anchor = l.handleBackwardStep(nowMillis)
	} else if prev := l.lastWallMs.Load(); nowMillis < prev {
		if prev-nowMillis > transitBackwardStepThresholdMs {
			anchor = l.handleBackwardStep(nowMillis)
		}
	} else if nowMillis-prev >= 64 {
		l.lastWallMs.CompareAndSwap(prev, nowMillis)
	}

	var deltaMillis uint64
	if nowMillis > anchor.anchorMs {
		deltaMillis = nowMillis - anchor.anchorMs
	}
	var totalRelMs uint64
	if anchor.baseRelMs > math.MaxUint64-deltaMillis {
		totalRelMs = math.MaxUint64
	} else {
		totalRelMs = anchor.baseRelMs + deltaMillis
	}
	const maxRelNs = math.MaxInt64 / 2
	var relNs int64
	if totalRelMs > uint64(maxRelNs/1_000_000) {
		relNs = maxRelNs
	} else {
		relNs = int64(totalRelMs) * 1_000_000
	}

	var emissionNs int64
	if cost == foundation.I2NPTunnelDataMessageLen {
		if l.cellEmissionNs < 0 {
			return false
		}
		emissionNs = l.cellEmissionNs
	} else {
		var ok bool
		emissionNs, ok = computeEmissionNs(cost, l.bytesPerSecond)
		if !ok {
			return false
		}
	}

	for {
		tat := l.tatNs.Load()
		if tat <= relNs {
			// Idle bucket: admit even if emissionNs > burstNs and carry the exact
			// emission debt so valid multi-fragment IBGW messages never starve.
			if l.tatNs.CompareAndSwap(tat, relNs+emissionNs) {
				return true
			}
			continue
		}
		if tat > maxRelNs {
			return false
		}
		newTAT := tat + emissionNs
		if newTAT-relNs > l.burstNs {
			return false
		}
		if l.tatNs.CompareAndSwap(tat, newTAT) {
			return true
		}
	}
}

type transitJob struct {
	lease           *pool.Lease
	payloadLen      int
	queuedBytes     int
	header          foundation.I2NPHeader
	forwardPeer     foundation.Hash
	forwardTunnelID uint32
	inboundTunnelID uint32
	kind            foundation.I2NPMessageType
	hasHeader       bool
	obep            bool
}

type transitPeerStall struct {
	until     time.Time
	expiresAt time.Time
	count     uint8
}

type transitShard struct {
	jobs chan transitJob
	mu   sync.Mutex
	// +checklocks:mu
	queuedBytes int
	// +checklocks:mu
	peerQueued map[foundation.Hash]int
	// +checklocks:mu
	peerQueuedBytes map[foundation.Hash]int
	// +checklocks:mu
	obepPeerQueued map[foundation.Hash]int
	// +checklocks:mu
	obepPeerBytes map[foundation.Hash]int
	// +checklocks:mu
	stallState map[foundation.Hash]transitPeerStall
}

// Runtime manages active inbound and outbound tunnel circuits and routes tunnel messages.
//
// Lock hierarchy: metricsMu -> shards[i].mu -> Reassembler.mu.
// shards[i].mu is never held while acquiring metricsMu.
type Runtime struct {
	gateway                 *Gateway
	now                     func() uint64
	transitLimiter          *transitRateLimiter
	onTransitSessionMissing func(peer foundation.Hash, message foundation.I2NPMessage, sendErr error) bool
	metrics                 *observability.Registry
	logger                  *slog.Logger
	sender                  atomic.Pointer[senderBox]
	forwardTimeout          atomic.Pointer[forwardTimeoutBucket]
	forwardTimeoutMu        sync.Mutex
	transitCtx              context.Context
	transitCancel           context.CancelFunc
	transitShards           []*transitShard
	transitMu               sync.RWMutex
	// +checklocks:transitMu
	transitShardSalt uint64
	// +checklocks:transitMu
	transitClosed bool
	transitWG     sync.WaitGroup
	closeOnce     sync.Once
	local         foundation.Hash
	runtimeID     uint32

	_      parallelism.CacheLinePad
	nextID atomic.Uint32
	_      parallelism.CacheLinePad

	shards [circuitShards]circuitShard
	blocks sync.Pool // *blockBatch with defaultDeliveryBlocks capacity
	// metricsMu serializes active tunnel count gauge updates and precedes shards[i].mu.
	metricsMu sync.Mutex
	nextGen   atomic.Uint64
}

// NewRuntime constructs a tunnel runtime without network I/O.
func NewRuntime(cfg RuntimeConfig) *Runtime {
	now := cfg.Now
	if now == nil {
		now = func() uint64 { return uint64(time.Now().UnixMilli()) }
	}

	gateway := cfg.Gateway
	if gateway == nil {
		gateway = NewGateway(nil)
	}

	var (
		seed      [12]byte
		initID    uint32
		shardSalt uint64
	)
	if _, err := rand.Read(seed[:]); err == nil {
		initID = binary.BigEndian.Uint32(seed[:4])
		shardSalt = binary.LittleEndian.Uint64(seed[4:])
	}
	clear(seed[:])

	transitCtx, transitCancel := context.WithCancel(context.Background())
	runtime := &Runtime{
		gateway:                 gateway,
		now:                     now,
		local:                   cfg.Local,
		runtimeID:               allocRuntimeID(),
		transitLimiter:          newTransitRateLimiter(cfg.TransitBandwidthBytesPerSecond),
		onTransitSessionMissing: cfg.OnTransitSessionMissing,
		metrics:                 cfg.Metrics,
		logger:                  cfg.Logger,
		transitCtx:              transitCtx,
		transitCancel:           transitCancel,
		transitShardSalt:        shardSalt,
	}
	runtime.nextID.Store(initID)
	runtime.sender.Store(&senderBox{sender: cfg.Sender})
	runtime.blocks.New = func() any {
		return &blockBatch{
			blocks: make([]Block, defaultDeliveryBlocks),
			leases: make([]*pool.Lease, defaultDeliveryBlocks),
		}
	}
	if cfg.AsyncTransitWorkers > 0 {
		workers := min(cfg.AsyncTransitWorkers, asyncTransitMaxWorkers)
		runtime.transitShards = make([]*transitShard, workers)
		for i := range workers {
			shard := &transitShard{
				jobs:            make(chan transitJob, asyncTransitShardQueueCap),
				peerQueued:      make(map[foundation.Hash]int),
				peerQueuedBytes: make(map[foundation.Hash]int),
				obepPeerQueued:  make(map[foundation.Hash]int),
				obepPeerBytes:   make(map[foundation.Hash]int),
				stallState:      make(map[foundation.Hash]transitPeerStall),
			}
			runtime.transitShards[i] = shard
		}
		runtime.transitWG.Add(workers)
		for _, shard := range runtime.transitShards {
			go runtime.transitWorker(shard)
		}
	}
	return runtime
}

// Close cancels runtime-owned forward timeout contexts and stops any optional
// async transit workers, draining and wiping all queued cells before returning.
func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		if r.transitCancel != nil {
			r.transitCancel()
		}
		r.forwardTimeoutMu.Lock()
		if old := r.forwardTimeout.Swap(nil); old != nil {
			old.cancel()
		}
		r.forwardTimeoutMu.Unlock()

		r.transitMu.Lock()
		r.transitClosed = true
		r.transitShardSalt = 0
		for _, shard := range r.transitShards {
			close(shard.jobs)
		}
		r.transitMu.Unlock()

		r.transitWG.Wait()

		for _, shard := range r.transitShards {
			shard.mu.Lock()
			shard.queuedBytes = 0
			clear(shard.peerQueued)
			clear(shard.peerQueuedBytes)
			clear(shard.obepPeerQueued)
			clear(shard.obepPeerBytes)
			clear(shard.stallState)
			shard.mu.Unlock()
		}
	})
	return nil
}

func (r *Runtime) recordTransitDrop(ctx context.Context, inboundTunnel, nextTunnel uint32, peer foundation.Hash, reason string) {
	if r.metrics != nil {
		r.metrics.IncTunnelParticipatingDropped()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r.debugEnabled(ctx) {
		r.logger.Debug("tunnel transit dropped", "reason", reason, "tunnel", inboundTunnel,
			"next_tunnel", nextTunnel, "peer", foundation.EncodeI2PBase64(peer[:]))
	}
}

func transitShardIndex(peer foundation.Hash, salt uint64, workers int) int {
	if workers <= 1 {
		return 0
	}
	h := salt ^ 0x9e3779b97f4a7c15
	for off := 0; off < len(peer); off += 8 {
		hi, lo := bits.Mul64(h^binary.LittleEndian.Uint64(peer[off:off+8]), 0xbf58476d1ce4e5b9)
		h = hi ^ lo
	}
	hi, lo := bits.Mul64(h^(h>>30), 0x94d049bb133111eb)
	h = hi ^ lo
	return int(h % uint64(workers))
}

func transitJobQueuedBytes(payloadLen int) int {
	if payloadLen < foundation.I2NPTunnelDataMessageLen {
		return foundation.I2NPTunnelDataMessageLen
	}
	return payloadLen
}

// +checklocks:shard.mu
func transitShardRejectReasonLocked(shard *transitShard, peer foundation.Hash, count, totalBytes int, obep bool, now time.Time) string {
	if st, ok := shard.stallState[peer]; ok {
		if now.Before(st.until) {
			return "peer_stalled"
		}
		if !now.Before(st.expiresAt) {
			delete(shard.stallState, peer)
		}
	}
	if obep {
		if shard.obepPeerQueued[peer]+count > asyncTransitOBEPMaxPeerQueued {
			return "obep_queue_limit"
		}
		if shard.obepPeerBytes[peer]+totalBytes > asyncTransitOBEPMaxPeerBytes {
			return "obep_byte_limit"
		}
	}
	if shard.peerQueued[peer]+count > asyncTransitMaxPeerQueued {
		return "peer_queue_limit"
	}
	if shard.peerQueuedBytes[peer]+totalBytes > asyncTransitMaxPeerBytes {
		return "peer_byte_limit"
	}
	if shard.queuedBytes+totalBytes > asyncTransitMaxShardBytes {
		return "shard_byte_limit"
	}
	if cap(shard.jobs)-len(shard.jobs) < count {
		return "queue_full"
	}
	return ""
}

func (r *Runtime) canEnqueueTransit(peer foundation.Hash, count, totalBytes int, obep bool) (bool, string) {
	r.transitMu.RLock()
	defer r.transitMu.RUnlock()
	if r.transitClosed || len(r.transitShards) == 0 {
		return false, "closed"
	}
	shard := r.transitShards[transitShardIndex(peer, r.transitShardSalt, len(r.transitShards))]
	now := time.Now()
	shard.mu.Lock()
	reason := transitShardRejectReasonLocked(shard, peer, count, totalBytes, obep, now)
	shard.mu.Unlock()
	return reason == "", reason
}

func (r *Runtime) enqueueTransitJob(ctx context.Context, job transitJob) bool {
	var single [1]transitJob
	single[0] = job
	return r.enqueueTransitBatch(ctx, job.forwardPeer, single[:], job.obep)
}

func (r *Runtime) enqueueTransitBatch(ctx context.Context, peer foundation.Hash, jobs []transitJob, obep bool) bool {
	if len(jobs) == 0 {
		return true
	}
	totalBytes := 0
	for i := range jobs {
		b := transitJobQueuedBytes(jobs[i].payloadLen)
		jobs[i].queuedBytes = b
		jobs[i].obep = obep
		totalBytes += b
	}
	r.transitMu.RLock()
	defer r.transitMu.RUnlock()
	if r.transitClosed || len(r.transitShards) == 0 {
		for i := range jobs {
			r.recordTransitDrop(ctx, jobs[i].inboundTunnelID, jobs[i].forwardTunnelID, peer, "closed")
		}
		return false
	}
	shard := r.transitShards[transitShardIndex(peer, r.transitShardSalt, len(r.transitShards))]
	now := time.Now()
	shard.mu.Lock()
	if reason := transitShardRejectReasonLocked(shard, peer, len(jobs), totalBytes, obep, now); reason != "" {
		shard.mu.Unlock()
		for i := range jobs {
			r.recordTransitDrop(ctx, jobs[i].inboundTunnelID, jobs[i].forwardTunnelID, peer, reason)
		}
		return false
	}
	shard.queuedBytes += totalBytes
	shard.peerQueued[peer] += len(jobs)
	shard.peerQueuedBytes[peer] += totalBytes
	if obep {
		shard.obepPeerQueued[peer] += len(jobs)
		shard.obepPeerBytes[peer] += totalBytes
	}
	// Every producer pushes under shard.mu and transitShardRejectReasonLocked
	// verified cap(shard.jobs)-len(shard.jobs) >= len(jobs), so all sends below
	// are non-blocking and atomic as a batch.
	for i := range jobs {
		shard.jobs <- jobs[i]
	}
	shard.mu.Unlock()
	return true
}

func (r *Runtime) markTransitPeerStalled(shard *transitShard, peer foundation.Hash, now time.Time) {
	shard.mu.Lock()
	if len(shard.stallState) >= asyncTransitMaxStalledPeers {
		for p, st := range shard.stallState {
			if !now.Before(st.expiresAt) {
				delete(shard.stallState, p)
			}
		}
	}
	st, exists := shard.stallState[peer]
	if exists && !now.Before(st.expiresAt) {
		delete(shard.stallState, peer)
		st = transitPeerStall{}
		exists = false
	}
	if !exists && len(shard.stallState) >= asyncTransitMaxStalledPeers {
		var (
			victim  foundation.Hash
			soonest time.Time
			found   bool
		)
		for p, cand := range shard.stallState {
			if !found || cand.expiresAt.Before(soonest) {
				victim = p
				soonest = cand.expiresAt
				found = true
			}
		}
		if found {
			delete(shard.stallState, victim)
		}
	}
	if st.count < 6 {
		st.count++
	}
	cooldown := min(asyncTransitMaxStallCooldown, asyncTransitStallCooldown<<(st.count-1))
	st.until = now.Add(cooldown)
	st.expiresAt = st.until.Add(asyncTransitStallHistoryTTL)
	shard.stallState[peer] = st
	shard.mu.Unlock()
}

func isTransitTimeoutError(ctx context.Context, err error) bool {
	if ctx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (r *Runtime) transitWorker(shard *transitShard) {
	defer r.transitWG.Done()
	for job := range shard.jobs {
		now := time.Now()
		stalled := false
		shard.mu.Lock()
		shard.queuedBytes = max(0, shard.queuedBytes-job.queuedBytes)
		if n := shard.peerQueued[job.forwardPeer] - 1; n <= 0 {
			delete(shard.peerQueued, job.forwardPeer)
		} else {
			shard.peerQueued[job.forwardPeer] = n
		}
		if b := shard.peerQueuedBytes[job.forwardPeer] - job.queuedBytes; b <= 0 {
			delete(shard.peerQueuedBytes, job.forwardPeer)
		} else {
			shard.peerQueuedBytes[job.forwardPeer] = b
		}
		if job.obep {
			if n := shard.obepPeerQueued[job.forwardPeer] - 1; n <= 0 {
				delete(shard.obepPeerQueued, job.forwardPeer)
			} else {
				shard.obepPeerQueued[job.forwardPeer] = n
			}
			if b := shard.obepPeerBytes[job.forwardPeer] - job.queuedBytes; b <= 0 {
				delete(shard.obepPeerBytes, job.forwardPeer)
			} else {
				shard.obepPeerBytes[job.forwardPeer] = b
			}
		}
		if st, ok := shard.stallState[job.forwardPeer]; ok {
			if now.Before(st.until) {
				stalled = true
			} else if !now.Before(st.expiresAt) {
				delete(shard.stallState, job.forwardPeer)
			}
		}
		shard.mu.Unlock()

		if stalled {
			r.recordTransitDrop(r.transitCtx, job.inboundTunnelID, job.forwardTunnelID, job.forwardPeer, "peer_stalled")
			if job.lease != nil {
				job.lease.ReleaseSensitive()
			}
			continue
		}
		if r.transitCtx.Err() != nil {
			r.recordTransitDrop(r.transitCtx, job.inboundTunnelID, job.forwardTunnelID, job.forwardPeer, "closed")
			if job.lease != nil {
				job.lease.ReleaseSensitive()
			}
			continue
		}
		sender := r.currentSender()
		if sender == nil {
			r.recordTransitDrop(r.transitCtx, job.inboundTunnelID, job.forwardTunnelID, job.forwardPeer, "no_sender")
			if job.lease != nil {
				job.lease.ReleaseSensitive()
			}
			continue
		}
		var payload []byte
		if job.payloadLen > 0 {
			var ok bool
			if job.lease != nil {
				payload, ok = job.lease.Bytes(job.payloadLen)
			}
			if !ok {
				r.recordTransitDrop(r.transitCtx, job.inboundTunnelID, job.forwardTunnelID, job.forwardPeer, "invalid_lease")
				if job.lease != nil {
					job.lease.ReleaseSensitive()
				}
				continue
			}
		}
		sendStart := time.Now()
		sendCtx, cancel := context.WithTimeout(r.transitCtx, asyncTransitSendTimeout)
		var sendErr error
		if job.hasHeader {
			msg := foundation.I2NPMessage{Header: job.header, Payload: payload}
			sendErr = sender.Send(sendCtx, job.forwardPeer, msg)
			if sendErr != nil && r.onTransitSessionMissing != nil && r.onTransitSessionMissing(job.forwardPeer, msg, sendErr) {
				sendErr = errTransitDeferred
			}
		} else {
			sendErr = r.sendMessage(sendCtx, sender, job.forwardPeer, job.kind, payload, true)
		}
		cancel()
		elapsed := time.Since(sendStart)
		if job.lease != nil {
			job.lease.ReleaseSensitive()
		}

		if sendErr == nil {
			if elapsed >= asyncTransitSlowSendThreshold {
				r.markTransitPeerStalled(shard, job.forwardPeer, time.Now())
			} else {
				shard.mu.Lock()
				delete(shard.stallState, job.forwardPeer)
				shard.mu.Unlock()
			}
			if r.metrics != nil {
				r.metrics.IncTunnelParticipatingForwarded()
			}
			continue
		}
		if errors.Is(sendErr, errTransitDeferred) {
			continue
		}
		reason := "send_failed"
		if isTransitTimeoutError(sendCtx, sendErr) {
			r.markTransitPeerStalled(shard, job.forwardPeer, time.Now())
			reason = "send_timeout"
		} else if r.transitCtx.Err() != nil {
			reason = "closed"
		}
		r.recordTransitDrop(r.transitCtx, job.inboundTunnelID, job.forwardTunnelID, job.forwardPeer, reason)
		if r.debugEnabled(r.transitCtx) {
			r.logger.Debug("async tunnel forward failed", "tunnel", job.inboundTunnelID, "next_tunnel", job.forwardTunnelID,
				"peer", foundation.EncodeI2PBase64(job.forwardPeer[:]), "error", sendErr)
		}
	}
}

func (r *Runtime) nextCircuitGen() uint64 {
	for {
		if gen := r.nextGen.Add(1); gen != 0 {
			return gen
		}
	}
}

// SetSender atomically changes the direct transport hand-off. Existing packet
// processing observes either the old or new sender without blocking on a
// registry mutation.
func (r *Runtime) SetSender(sender Sender) {
	if r != nil {
		r.sender.Store(&senderBox{sender: sender})
	}
}

// RegisterOutbound installs an unoccupied local gateway circuit.
func (r *Runtime) RegisterOutbound(circuit OutboundCircuit) (CircuitToken, error) {
	return r.installOutbound(circuit, CircuitToken{})
}

func (r *Runtime) installOutbound(circuit OutboundCircuit, previous CircuitToken) (CircuitToken, error) {
	if r == nil || circuit.ID == 0 {
		return CircuitToken{}, ErrCircuitID
	}
	if circuit.ZeroHop {
		if circuit.NextTunnelID != 0 || circuit.FirstHop != (foundation.Hash{}) || len(circuit.Transforms) != 0 {
			return CircuitToken{}, ErrCircuitDirection
		}
	} else if circuit.NextTunnelID == 0 {
		return CircuitToken{}, ErrCircuitID
	}
	shard := r.shard(circuit.ID)
	shard.mu.Lock()
	if r.expired(circuit.ExpiresAt) {
		shard.mu.Unlock()
		return CircuitToken{}, ErrCircuitExpired
	}
	oldIdx, hasOld := shard.outboundIdx[circuit.ID]
	if previous.gen != 0 {
		if !hasOld || shard.outboundHotSlot(oldIdx).gen != previous.gen {
			shard.mu.Unlock()
			return CircuitToken{}, ErrCircuitNotFound
		}
		if shard.outboundColdSlot(oldIdx).owner != circuit.Owner {
			shard.mu.Unlock()
			return CircuitToken{}, ErrCircuitOwner
		}
	} else {
		_, hasInbound := shard.inboundIdx[circuit.ID]
		if hasOld || hasInbound {
			shard.mu.Unlock()
			return CircuitToken{}, ErrCircuitExists
		}
	}
	gen := r.nextCircuitGen()
	idx, hot, cold := shard.allocOutboundLocked()
	hot.transforms = setInlineTransforms(&hot.inlineTransforms, circuit.Transforms)
	hot.local = circuit.Local
	hot.activity.Store(0)
	hot.expiresAt = circuit.ExpiresAt
	hot.gen = gen
	hot.firstHop = circuit.FirstHop
	hot.nextTunnelID = circuit.NextTunnelID
	hot.zeroHop = circuit.ZeroHop
	hot.participating = circuit.Participating
	hot.refs.Store(1)
	*cold = outboundCircuitCold{
		owner:         circuit.Owner,
		participating: circuit.Participating,
	}
	if shard.outboundIdx == nil {
		shard.outboundIdx = make(map[uint32]uint32)
	}
	shard.outboundIdx[circuit.ID] = idx
	if hasOld {
		shard.retireOutboundLocked(oldIdx)
	}
	shard.mu.Unlock()
	r.publishActiveTunnelCounts()
	return CircuitToken{gen: gen, id: circuit.ID, runtimeID: r.runtimeID}, nil
}

// RegisterInbound takes exclusive ownership of Endpoint on success. Endpoint
// state cannot be installed again, including after its circuit is retired.
func (r *Runtime) RegisterInbound(circuit InboundCircuit) (CircuitToken, error) {
	return r.installInbound(circuit, CircuitToken{})
}

func (r *Runtime) installInbound(circuit InboundCircuit, previous CircuitToken) (CircuitToken, error) {
	if r == nil || circuit.ID == 0 {
		return CircuitToken{}, ErrCircuitID
	}
	if circuit.ZeroHop {
		if circuit.Forward != nil || circuit.Endpoint != nil || len(circuit.Transforms) != 0 || circuit.Local == nil {
			return CircuitToken{}, ErrCircuitDirection
		}
	} else if (circuit.Forward == nil) == (circuit.Endpoint == nil) {
		return CircuitToken{}, ErrCircuitDirection
	}
	var hasForward bool
	var forwardPeer foundation.Hash
	var forwardTunnelID uint32
	if circuit.Forward != nil {
		if circuit.Forward.TunnelID == 0 {
			return CircuitToken{}, ErrCircuitID
		}
		hasForward = true
		forwardPeer = circuit.Forward.Peer
		forwardTunnelID = circuit.Forward.TunnelID
	}
	shard := r.shard(circuit.ID)
	shard.mu.Lock()
	if r.expired(circuit.ExpiresAt) {
		shard.mu.Unlock()
		return CircuitToken{}, ErrCircuitExpired
	}
	oldIdx, hasOld := shard.inboundIdx[circuit.ID]
	if previous.gen != 0 {
		if !hasOld || shard.inboundHotSlot(oldIdx).gen != previous.gen {
			shard.mu.Unlock()
			return CircuitToken{}, ErrCircuitNotFound
		}
		if shard.inboundColdSlot(oldIdx).owner != circuit.Owner {
			shard.mu.Unlock()
			return CircuitToken{}, ErrCircuitOwner
		}
	} else {
		_, hasOutbound := shard.outboundIdx[circuit.ID]
		if hasOld || hasOutbound {
			shard.mu.Unlock()
			return CircuitToken{}, ErrCircuitExists
		}
	}
	if circuit.Endpoint != nil && circuit.Endpoint.installed.Swap(true) {
		shard.mu.Unlock()
		return CircuitToken{}, ErrCircuitExists
	}
	gen := r.nextCircuitGen()
	idx, hot, cold := shard.allocInboundLocked()
	hot.transforms = setInlineTransforms(&hot.inlineTransforms, circuit.Transforms)
	hot.endpoint = circuit.Endpoint
	hot.local = circuit.Local
	hot.activity.Store(0)
	hot.expiresAt = circuit.ExpiresAt
	hot.gen = gen
	hot.forwardPeer = forwardPeer
	hot.forwardTunnelID = forwardTunnelID
	hot.hasForward = hasForward
	hot.zeroHop = circuit.ZeroHop
	hot.participating = circuit.Participating
	hot.refs.Store(1)
	*cold = inboundCircuitCold{
		owner:         circuit.Owner,
		participating: circuit.Participating,
	}
	if shard.inboundIdx == nil {
		shard.inboundIdx = make(map[uint32]uint32)
	}
	shard.inboundIdx[circuit.ID] = idx
	if hasOld {
		shard.retireInboundLocked(oldIdx)
	}
	shard.mu.Unlock()
	r.publishActiveTunnelCounts()
	return CircuitToken{gen: gen, id: circuit.ID, runtimeID: r.runtimeID}, nil
}

// CircuitOwner reports the immutable creator owner for a currently installed
// circuit. It is intentionally an inspection API; installation and removal
// remain controlled by build/runtime owners.
func (r *Runtime) CircuitOwner(id uint32) (foundation.Hash, bool) {
	if r == nil || id == 0 {
		return foundation.Hash{}, false
	}
	shard := r.shard(id)
	shard.mu.RLock()
	if idx, ok := shard.inboundIdx[id]; ok {
		owner := shard.inboundColdSlot(idx).owner
		shard.mu.RUnlock()
		return owner, true
	}
	if idx, ok := shard.outboundIdx[id]; ok {
		owner := shard.outboundColdSlot(idx).owner
		shard.mu.RUnlock()
		return owner, true
	}
	shard.mu.RUnlock()
	return foundation.Hash{}, false
}

// OutboundActivity returns the number of successfully handed-off blocks on a
// live local outbound circuit. Health checks use it only as passive evidence;
// it does not alter circuit selection.
func (r *Runtime) OutboundActivity(id uint32) (uint64, bool) {
	if r == nil || id == 0 {
		return 0, false
	}
	shard := r.shard(id)
	shard.mu.RLock()
	idx, ok := shard.outboundIdx[id]
	if !ok {
		shard.mu.RUnlock()
		return 0, false
	}
	hot := shard.outboundHotSlot(idx)
	expiresAt := hot.expiresAt
	activity := hot.activity.Load()
	shard.mu.RUnlock()
	if r.expired(expiresAt) {
		return 0, false
	}
	return activity, true
}

// InboundActivity returns the number of successfully parsed and locally
// delivered tunnel messages on a live inbound endpoint circuit.
func (r *Runtime) InboundActivity(id uint32) (uint64, bool) {
	if r == nil || id == 0 {
		return 0, false
	}
	shard := r.shard(id)
	shard.mu.RLock()
	idx, ok := shard.inboundIdx[id]
	if !ok {
		shard.mu.RUnlock()
		return 0, false
	}
	hot := shard.inboundHotSlot(idx)
	expiresAt := hot.expiresAt
	activity := hot.activity.Load()
	shard.mu.RUnlock()
	if r.expired(expiresAt) {
		return 0, false
	}
	return activity, true
}

// RemoveCircuit retires only the installation identified by token. It never
// waits for a packet or callback; sensitive state is released by the last user.
func (r *Runtime) RemoveCircuit(token CircuitToken) bool {
	if r == nil || !token.validFor(r.runtimeID) {
		return false
	}
	shard := r.shard(token.id)
	shard.mu.Lock()
	removed := false
	if idx, ok := shard.inboundIdx[token.id]; ok && shard.inboundHotSlot(idx).gen == token.gen {
		delete(shard.inboundIdx, token.id)
		shard.retireInboundLocked(idx)
		removed = true
	}
	if idx, ok := shard.outboundIdx[token.id]; ok && shard.outboundHotSlot(idx).gen == token.gen {
		delete(shard.outboundIdx, token.id)
		shard.retireOutboundLocked(idx)
		removed = true
	}
	shard.mu.Unlock()
	if removed {
		r.publishActiveTunnelCounts()
	}
	return removed
}

// RemoveOwner removes all local endpoint and gateway circuits installed for
// one Destination owner. Router exploratory and transit circuits use the zero
// owner and are deliberately unaffected.
func (r *Runtime) RemoveOwner(owner foundation.Hash) {
	if r == nil || owner == (foundation.Hash{}) {
		return
	}
	for index := range r.shards {
		shard := &r.shards[index]
		shard.mu.Lock()
		for id, idx := range shard.inboundIdx {
			if shard.inboundColdSlot(idx).owner == owner {
				delete(shard.inboundIdx, id)
				shard.retireInboundLocked(idx)
			}
		}
		for id, idx := range shard.outboundIdx {
			if shard.outboundColdSlot(idx).owner == owner {
				delete(shard.outboundIdx, id)
				shard.retireOutboundLocked(idx)
			}
		}
		shard.mu.Unlock()
	}
	r.publishActiveTunnelCounts()
}

// Expire removes circuits whose configured deadline is at or before nowMillis.
// It is safe to call from a builder maintenance loop while tunnel packet paths
// run on other goroutines.
func (r *Runtime) Expire(nowMillis uint64) (removed int) {
	if r == nil {
		return 0
	}
	fragmentLifetimeMillis := uint64(fragmentReassemblyLifetime / time.Millisecond)
	expireFragments := nowMillis >= fragmentLifetimeMillis
	var fragmentCutoff uint64
	if expireFragments {
		fragmentCutoff = nowMillis - fragmentLifetimeMillis
	}
	for index := range r.shards {
		shard := &r.shards[index]
		shard.mu.Lock()
		for id, idx := range shard.inboundIdx {
			hot := shard.inboundHotSlot(idx)
			if hot.expiresAt != 0 && hot.expiresAt <= nowMillis {
				delete(shard.inboundIdx, id)
				shard.retireInboundLocked(idx)
				removed++
				continue
			}
			if expireFragments && hot.endpoint != nil {
				hot.endpoint.Expire(fragmentCutoff)
			}
		}
		for id, idx := range shard.outboundIdx {
			hot := shard.outboundHotSlot(idx)
			if hot.expiresAt != 0 && hot.expiresAt <= nowMillis {
				delete(shard.outboundIdx, id)
				shard.retireOutboundLocked(idx)
				removed++
			}
		}
		shard.mu.Unlock()
	}
	if removed != 0 {
		r.publishActiveTunnelCounts()
	}
	return removed
}

// ActiveTunnelCounts reports active local endpoint/gateway circuits separated
// by exploratory (zero owner) and client Destination ownership. Transit
// forwarding circuits are deliberately excluded.
func (r *Runtime) ActiveTunnelCounts() (exploratoryInbound, exploratoryOutbound, clientInbound, clientOutbound uint64) {
	if r == nil {
		return
	}
	for index := range r.shards {
		shard := &r.shards[index]
		shard.mu.RLock()
		for _, idx := range shard.inboundIdx {
			hot := shard.inboundHotSlot(idx)
			cold := shard.inboundColdSlot(idx)
			if hot.hasForward || cold.participating || r.expired(hot.expiresAt) {
				continue
			}
			if cold.owner == (foundation.Hash{}) {
				exploratoryInbound++
			} else {
				clientInbound++
			}
		}
		for _, idx := range shard.outboundIdx {
			hot := shard.outboundHotSlot(idx)
			cold := shard.outboundColdSlot(idx)
			if cold.participating || r.expired(hot.expiresAt) {
				continue
			}
			if cold.owner == (foundation.Hash{}) {
				exploratoryOutbound++
			} else {
				clientOutbound++
			}
		}
		shard.mu.RUnlock()
	}
	return
}

// +checklocksexclude:r.metricsMu
func (r *Runtime) publishActiveTunnelCounts() {
	if r == nil || r.metrics == nil {
		return
	}
	r.metricsMu.Lock()
	exploratoryInbound, exploratoryOutbound, clientInbound, clientOutbound := r.ActiveTunnelCounts()
	r.metrics.SetTunnelExploratoryInboundActive(exploratoryInbound)
	r.metrics.SetTunnelExploratoryOutboundActive(exploratoryOutbound)
	r.metrics.SetTunnelClientInboundActive(clientInbound)
	r.metrics.SetTunnelClientOutboundActive(clientOutbound)
	r.metrics.SetTunnelActive(exploratoryInbound + exploratoryOutbound + clientInbound + clientOutbound)
	r.metricsMu.Unlock()
}

// SendBlock injects one embedded standard I2NP frame into a local outbound
// tunnel. Large frames are fragmented using i2pd tunnel block rules. It uses a
// fixed 64-slot stack batch and releases each pooled slab as soon as the direct
// transport returns, bounding memory during bursts.
func (r *Runtime) SendBlock(ctx context.Context, circuitID uint32, block Block) error {
	return r.sendBlock(ctx, circuitID, 0, block)
}

// SendBlockPrepared executes only the installation selected by control policy.
func (r *Runtime) SendBlockPrepared(ctx context.Context, token CircuitToken, block Block) error {
	if r == nil || !token.validFor(r.runtimeID) {
		return ErrCircuitNotFound
	}
	return r.sendBlock(ctx, token.id, token.gen, block)
}

func (r *Runtime) sendBlock(ctx context.Context, circuitID uint32, expectedGen uint64, block Block) error {
	if r == nil {
		return ErrCircuitNotFound
	}
	shard := r.shard(circuitID)
	shard.mu.RLock()
	idx, exists := shard.outboundIdx[circuitID]
	if !exists {
		shard.mu.RUnlock()
		return ErrCircuitNotFound
	}
	hot := shard.outboundHotSlot(idx)
	if expectedGen != 0 && hot.gen != expectedGen {
		shard.mu.RUnlock()
		return ErrCircuitNotFound
	}
	if r.expired(hot.expiresAt) {
		shard.mu.RUnlock()
		return ErrCircuitExpired
	}
	hot.refs.Add(1)
	shard.mu.RUnlock()
	defer r.releaseOutbound(shard, idx, hot)
	err := r.sendBlockPinned(ctx, circuitID, hot, block)
	if errors.Is(err, errTransitDeferred) || errors.Is(err, errTransitDropped) {
		return nil
	}
	return err
}

func (r *Runtime) sendBlockPinned(ctx context.Context, circuitID uint32, hot *outboundCircuitHot, block Block) error {
	sender := r.currentSender()
	if block.FollowOn || block.Delivery > DeliveryRouter || len(block.Data) == 0 || len(block.Data) > foundation.I2NPI2PDMaxPayload {
		return ErrGatewayBlock
	}
	if hot.zeroHop {
		if block.Delivery == DeliveryTunnel && block.TunnelID == 0 {
			return ErrGatewayBlock
		}
		if err := r.deliver(ctx, sender, hot.local, block, circuitID, false); err != nil {
			return err
		}
		hot.activity.Add(1)
		return nil
	}
	if sender == nil {
		return ErrTunnelSender
	}

	singleHeader, err := firstBlockLen(block, false)
	if err != nil {
		return err
	}
	count := 1
	if len(block.Data) > maxBlockBytes-singleHeader {
		firstHeader, err := firstBlockLen(block, true)
		if err != nil {
			return err
		}
		firstData := maxBlockBytes - firstHeader
		count += (len(block.Data) - firstData + maxBlockBytes - 8) / (maxBlockBytes - 7)
	}
	if count > 64 {
		return ErrGatewayOutput
	}
	if hot.participating && len(r.transitShards) > 0 {
		if ok, reason := r.canEnqueueTransit(hot.firstHop, count, count*foundation.I2NPTunnelDataMessageLen, false); !ok {
			for range count {
				r.recordTransitDrop(ctx, circuitID, hot.nextTunnelID, hot.firstHop, reason)
			}
			return errTransitDropped
		}
	}
	var buffers [64]*packet.Buffer
	for index := range count {
		buffer, acquired := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
		if !acquired {
			releaseBuffers(buffers[:index])
			return ErrGatewayOutput
		}
		buffers[index] = buffer
	}
	written, err := r.gateway.Fragment(hot.nextTunnelID, block, buffers[:count])
	if err != nil {
		releaseBuffers(buffers[:count])
		return err
	}
	count = written
	if hot.participating && len(r.transitShards) > 0 {
		var jobs [64]transitJob
		releaseJobs := func(n int) {
			for j := range n {
				if jobs[j].lease != nil {
					jobs[j].lease.ReleaseSensitive()
					jobs[j].lease = nil
				}
			}
		}
		for index := range count {
			buffer := buffers[index]
			payload, ok := buffer.Payload()
			if !ok {
				releaseBufferSensitive(buffer)
				releaseBuffers(buffers[index+1 : count])
				releaseJobs(index)
				return ErrGatewayOutput
			}
			for tIdx := range hot.transforms {
				if err := hot.transforms[tIdx].Transform(payload[4:], payload[4:]); err != nil {
					releaseBufferSensitive(buffer)
					releaseBuffers(buffers[index+1 : count])
					releaseJobs(index)
					return err
				}
			}
			cellLease, acquired := pool.AcquireLease(foundation.I2NPTunnelDataMessageLen)
			if !acquired {
				releaseBufferSensitive(buffer)
				releaseBuffers(buffers[index+1 : count])
				releaseJobs(index)
				return ErrGatewayOutput
			}
			cellBuf, ok := cellLease.Bytes(foundation.I2NPTunnelDataMessageLen)
			if !ok {
				cellLease.ReleaseSensitive()
				releaseBufferSensitive(buffer)
				releaseBuffers(buffers[index+1 : count])
				releaseJobs(index)
				return ErrGatewayOutput
			}
			copy(cellBuf, payload)
			releaseBufferSensitive(buffer)
			jobs[index] = transitJob{
				lease:           cellLease,
				payloadLen:      foundation.I2NPTunnelDataMessageLen,
				kind:            foundation.I2NPTunnelData,
				forwardPeer:     hot.firstHop,
				forwardTunnelID: hot.nextTunnelID,
				inboundTunnelID: circuitID,
			}
		}
		if !r.enqueueTransitBatch(ctx, hot.firstHop, jobs[:count], false) {
			releaseJobs(count)
			return errTransitDropped
		}
		hot.activity.Add(1)
		return errTransitDeferred
	}
	deferred := false
	for index := range count {
		buffer := buffers[index]
		payload, ok := buffer.Payload()
		if !ok {
			releaseBufferSensitive(buffer)
			releaseBuffers(buffers[index+1 : count])
			return ErrGatewayOutput
		}
		err = r.sendTunnelData(ctx, sender, hot.firstHop, hot.transforms, payload, hot.participating)
		releaseBufferSensitive(buffer)
		if errors.Is(err, errTransitDeferred) {
			deferred = true
			continue
		}
		if err != nil {
			releaseBuffers(buffers[index+1 : count])
			if r.debugEnabled(ctx) {
				r.logger.Debug("tunnel outbound fragment send failed", "circuit", circuitID,
					"peer", foundation.EncodeI2PBase64(hot.firstHop[:]), "fragment", index, "error", err)
			}
			return err
		}
	}
	hot.activity.Add(1)
	if deferred {
		return errTransitDeferred
	}
	return nil
}

// HandleGateway injects an embedded standard I2NP message received in a
// TunnelGateway envelope into the named local gateway circuit. ParseTunnelGateway
// has already validated the embedded frame; its payload remains opaque so an
// IBGW can relay future I2NP types exactly as Java I2P does.
func (r *Runtime) HandleGateway(tunnelID uint32, message foundation.I2NPMessage) error {
	return r.HandleGatewayContext(context.Background(), tunnelID, message)
}

// HandleGatewayContext injects an embedded standard I2NP message into the
// named gateway circuit while honoring caller cancellation and transit pacing.
func (r *Runtime) HandleGatewayContext(ctx context.Context, tunnelID uint32, message foundation.I2NPMessage) error {
	err := r.handleGatewayContext(ctx, tunnelID, message)
	if errors.Is(err, errTransitDeferred) || errors.Is(err, errTransitDropped) {
		return nil
	}
	return err
}

func (r *Runtime) handleGatewayContext(ctx context.Context, tunnelID uint32, message foundation.I2NPMessage) error {
	if r == nil {
		return ErrCircuitNotFound
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	shard := r.shard(tunnelID)
	shard.mu.RLock()
	if inIdx, ok := shard.inboundIdx[tunnelID]; ok {
		inHot := shard.inboundHotSlot(inIdx)
		if inHot.zeroHop {
			if r.expired(inHot.expiresAt) {
				shard.mu.RUnlock()
				return ErrCircuitExpired
			}
			inHot.refs.Add(1)
			shard.mu.RUnlock()
			return r.deliverZeroHopInbound(shard, inIdx, inHot, message)
		}
	}
	outIdx, outOK := shard.outboundIdx[tunnelID]
	if !outOK {
		shard.mu.RUnlock()
		return ErrCircuitNotFound
	}
	outHot := shard.outboundHotSlot(outIdx)
	participating := outHot.participating
	if !participating {
		if outHot.zeroHop || shard.outboundColdSlot(outIdx).owner != (foundation.Hash{}) {
			shard.mu.RUnlock()
			return ErrCircuitDirection
		}
	}
	if r.expired(outHot.expiresAt) {
		shard.mu.RUnlock()
		return ErrCircuitExpired
	}
	outHot.refs.Add(1)
	shard.mu.RUnlock()
	defer r.releaseOutbound(shard, outIdx, outHot)
	encodedLen := message.EncodedLen()
	frames := max(1, (encodedLen+maxBlockBytes-1)/maxBlockBytes)
	if participating && len(r.transitShards) > 0 {
		if ok, reason := r.canEnqueueTransit(outHot.firstHop, frames, frames*foundation.I2NPTunnelDataMessageLen, false); !ok {
			for range frames {
				r.recordTransitDrop(ctx, tunnelID, outHot.nextTunnelID, outHot.firstHop, reason)
			}
			return errTransitDropped
		}
	}
	if participating && r.transitLimiter != nil {
		if !r.transitLimiter.allow(r.now(), int64(frames)*foundation.I2NPTunnelDataMessageLen) {
			r.recordTransitDrop(ctx, tunnelID, outHot.nextTunnelID, outHot.firstHop, "rate_limit")
			return errTransitDropped
		}
	}
	lease, ok := pool.AcquireLease(encodedLen)
	if !ok {
		return ErrGatewayOutput
	}
	defer lease.ReleaseSensitive()
	frame, ok := lease.Bytes(encodedLen)
	if !ok {
		return ErrGatewayOutput
	}
	if _, err := message.MarshalTo(frame); err != nil {
		return err
	}
	var (
		sendCtx = ctx
		cancel  context.CancelFunc
	)
	if !participating || len(r.transitShards) == 0 {
		sendCtx, cancel = r.forwardTimeoutContext(ctx)
	}
	err := r.sendBlockPinned(sendCtx, tunnelID, outHot, Block{Delivery: DeliveryLocal, Last: true, Data: frame})
	if cancel != nil {
		cancel()
	}
	if errors.Is(err, errTransitDeferred) || errors.Is(err, errTransitDropped) {
		return err
	}
	if err == nil && participating && r.metrics != nil {
		r.metrics.IncTunnelParticipatingForwarded()
	}
	if err != nil && r.debugEnabled(ctx) {
		r.logger.Debug("tunnel gateway splice failed", "tunnel", tunnelID, "message_type", message.Header.Type, "error", err)
	}
	return err
}

func (r *Runtime) deliverZeroHopInbound(shard *circuitShard, idx uint32, hot *inboundCircuitHot, message foundation.I2NPMessage) error {
	defer r.releaseInbound(shard, idx, hot)
	err := hot.local(message)
	if err == nil {
		hot.activity.Add(1)
	}
	return err
}

// Handle accepts a directly received TunnelData I2NP message using Background.
// Use HandleContext when delivery is coupled to a request lifetime.
func (r *Runtime) Handle(message foundation.I2NPMessage) error {
	return r.HandleContext(context.Background(), message)
}

// HandleContext transforms one registered receive-side circuit then either
// forwards it to the next participant or dispatches complete endpoint blocks.
func (r *Runtime) HandleContext(ctx context.Context, message foundation.I2NPMessage) error {
	if r == nil || message.Header.Type != foundation.I2NPTunnelData {
		return ErrCircuitDirection
	}
	data, err := foundation.I2NPParseTunnelData(message.Payload)
	if err != nil {
		return err
	}
	shard := r.shard(data.TunnelID)
	shard.mu.RLock()
	idx, exists := shard.inboundIdx[data.TunnelID]
	if !exists {
		shard.mu.RUnlock()
		if r.debugEnabled(ctx) {
			r.logger.Debug("tunnel data for unknown inbound circuit", "tunnel", data.TunnelID)
		}
		return ErrCircuitNotFound
	}
	hot := shard.inboundHotSlot(idx)
	if r.expired(hot.expiresAt) {
		shard.mu.RUnlock()
		if r.debugEnabled(ctx) {
			r.logger.Debug("tunnel data for expired inbound circuit", "tunnel", data.TunnelID)
		}
		return ErrCircuitExpired
	}
	if hot.zeroHop {
		shard.mu.RUnlock()
		return ErrCircuitDirection
	}
	hot.refs.Add(1)
	shard.mu.RUnlock()
	defer r.releaseInbound(shard, idx, hot)

	isTransit := hot.hasForward || hot.participating
	if isTransit && r.transitLimiter != nil && !r.transitLimiter.allow(r.now(), foundation.I2NPTunnelDataMessageLen) {
		r.recordTransitDrop(ctx, data.TunnelID, hot.forwardTunnelID, hot.forwardPeer, "rate_limit")
		return nil
	}

	cellLease, ok := pool.AcquireLease(foundation.I2NPTunnelDataMessageLen)
	if !ok {
		return ErrGatewayOutput
	}
	defer func() {
		if cellLease != nil {
			cellLease.ReleaseSensitive()
		}
	}()
	payload, ok := cellLease.Bytes(foundation.I2NPTunnelDataMessageLen)
	if !ok {
		return ErrGatewayOutput
	}
	binary.BigEndian.PutUint32(payload[:4], data.TunnelID)
	copy(payload[4:], data.Data)
	for index := range hot.transforms {
		if err := hot.transforms[index].Transform(payload[4:], payload[4:]); err != nil {
			if r.debugEnabled(ctx) {
				r.logger.Debug("tunnel inbound transform failed", "tunnel", data.TunnelID, "error", err)
			}
			return err
		}
	}

	if hot.hasForward {
		binary.BigEndian.PutUint32(payload[:4], hot.forwardTunnelID)
		sender := r.currentSender()
		if sender == nil {
			return ErrTunnelSender
		}
		if len(r.transitShards) > 0 {
			if r.enqueueTransitJob(ctx, transitJob{
				lease:           cellLease,
				payloadLen:      foundation.I2NPTunnelDataMessageLen,
				kind:            foundation.I2NPTunnelData,
				forwardPeer:     hot.forwardPeer,
				forwardTunnelID: hot.forwardTunnelID,
				inboundTunnelID: data.TunnelID,
			}) {
				cellLease = nil
				hot.activity.Add(1)
			}
			return nil
		}
		sendCtx, cancel := r.forwardTimeoutContext(ctx)
		err := r.sendTunnelData(sendCtx, sender, hot.forwardPeer, nil, payload, true)
		if cancel != nil {
			cancel()
		}
		if errors.Is(err, errTransitDeferred) {
			hot.activity.Add(1)
			return nil
		}
		if err != nil && r.debugEnabled(ctx) {
			r.logger.Debug("tunnel forward failed", "tunnel", data.TunnelID, "next_tunnel", hot.forwardTunnelID,
				"peer", foundation.EncodeI2PBase64(hot.forwardPeer[:]), "error", err)
		}
		if err == nil && r.metrics != nil {
			r.metrics.IncTunnelParticipatingForwarded()
		}
		return err
	}

	var smallBlocks [8]Block
	var smallLeases [8]*pool.Lease
	blocks, leases, pooled, count, err := hot.endpoint.parseInto(payload, smallBlocks[:], smallLeases[:], r.now(), &r.blocks)
	directDelivered := 0
	deferredDelivered := 0
	if err == nil {
		sender := r.currentSender()
		var sendCtx context.Context
		var cancel context.CancelFunc
		for index := range count {
			block := blocks[index]
			if !hot.participating && block.Delivery != DeliveryLocal {
				// Local inbound tunnel endpoints (IBEP) only accept DeliveryLocal;
				// executing IBGW-chosen DeliveryRouter or DeliveryTunnel blocks
				// would let an untrusted IBGW deanonymize the IBEP router or
				// splice into local gateway circuits.
				err = ErrGatewayBlock
				break
			}
			deliverCtx := ctx
			if block.Delivery != DeliveryLocal && (!hot.participating || len(r.transitShards) == 0) {
				if sendCtx == nil {
					sendCtx, cancel = r.forwardTimeoutContext(ctx)
				}
				deliverCtx = sendCtx
			}
			deliverErr := r.deliver(deliverCtx, sender, hot.local, block, data.TunnelID, hot.participating)
			if errors.Is(deliverErr, errTransitDeferred) {
				deferredDelivered++
				continue
			}
			if errors.Is(deliverErr, errTransitDropped) {
				continue
			}
			if deliverErr != nil {
				err = deliverErr
				if r.debugEnabled(ctx) {
					r.logger.Debug("tunnel endpoint delivery failed", "tunnel", data.TunnelID,
						"delivery", block.Delivery, "gateway", foundation.EncodeI2PBase64(block.Gateway[:]),
						"next_tunnel", block.TunnelID, "error", err)
				}
				break
			}
			directDelivered++
		}
		if cancel != nil {
			cancel()
		}
	} else if r.debugEnabled(ctx) {
		r.logger.Debug("tunnel endpoint parse failed", "tunnel", data.TunnelID, "error", err)
	}
	for index := range count {
		if leases[index] != nil {
			leases[index].ReleaseSensitive()
			leases[index] = nil
		}
	}
	if pooled != nil {
		clear(pooled.blocks[:count])
		r.blocks.Put(pooled)
	}
	if err == nil {
		if !hot.participating || directDelivered > 0 || deferredDelivered > 0 {
			hot.activity.Add(1)
		}
		if hot.participating && directDelivered > 0 && r.metrics != nil {
			r.metrics.IncTunnelParticipatingForwarded()
		}
	}
	return err
}

func (r *Runtime) forwardTimeoutContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil || ctx == context.Background() || ctx == context.TODO() {
		return r.coarseForwardContext(), nil
	}
	if ctx.Err() != nil {
		return ctx, nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= forwardSendTimeout {
		return ctx, nil
	}
	return context.WithTimeout(ctx, forwardSendTimeout)
}

func (r *Runtime) coarseForwardContext() context.Context {
	now := time.Now()
	if bucket := r.forwardTimeout.Load(); bucket != nil && now.Before(bucket.rotateAt) {
		return bucket.ctx
	}
	r.forwardTimeoutMu.Lock()
	defer r.forwardTimeoutMu.Unlock()
	now = time.Now()
	old := r.forwardTimeout.Load()
	if old != nil && now.Before(old.rotateAt) {
		return old.ctx
	}
	if old != nil && old.ctx.Err() != nil {
		old.cancel()
	}
	parent := r.transitCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithDeadline(parent, now.Add(forwardSendTimeout))
	r.forwardTimeout.Store(&forwardTimeoutBucket{
		ctx:      ctx,
		cancel:   cancel,
		rotateAt: now.Add(forwardTimeoutBucketInterval),
	})
	return ctx
}

func (r *Runtime) debugEnabled(ctx context.Context) bool {
	return r.logger != nil && r.logger.Enabled(ctx, slog.LevelDebug)
}

func (r *Runtime) deliver(ctx context.Context, sender Sender, local func(foundation.I2NPMessage) error, block Block, inboundTunnel uint32, transitFallback bool) error {
	message, used, err := foundation.I2NPParseUnchecked(block.Data)
	if err != nil {
		return err
	}
	if used != len(block.Data) {
		return foundation.I2NPErrMalformed
	}
	if r.debugEnabled(ctx) {
		r.logger.Debug("tunnel endpoint block", "tunnel", inboundTunnel, "delivery", block.Delivery,
			"gateway", foundation.EncodeI2PBase64(block.Gateway[:]), "next_tunnel", block.TunnelID,
			"message_type", message.Header.Type)
	}
	switch block.Delivery {
	case DeliveryLocal:
		if local == nil {
			return ErrDeliveryHandler
		}
		return local(message)
	case DeliveryRouter:
		if r.local != (foundation.Hash{}) && block.Gateway == r.local {
			if local == nil {
				return ErrDeliveryHandler
			}
			return local(message)
		}
		if sender == nil {
			return ErrTunnelSender
		}
		if transitFallback && len(r.transitShards) > 0 {
			payloadLen := len(message.Payload)
			if ok, reason := r.canEnqueueTransit(block.Gateway, 1, transitJobQueuedBytes(payloadLen), true); !ok {
				r.recordTransitDrop(ctx, inboundTunnel, 0, block.Gateway, reason)
				return errTransitDropped
			}
			payloadLease, ok := pool.AcquireLease(payloadLen)
			if !ok {
				return ErrGatewayOutput
			}
			if payloadLen > 0 {
				dst, ok := payloadLease.Bytes(payloadLen)
				if !ok {
					payloadLease.ReleaseSensitive()
					return ErrGatewayOutput
				}
				copy(dst, message.Payload)
			}
			if !r.enqueueTransitJob(ctx, transitJob{
				lease:           payloadLease,
				payloadLen:      payloadLen,
				header:          message.Header,
				forwardPeer:     block.Gateway,
				inboundTunnelID: inboundTunnel,
				hasHeader:       true,
				obep:            true,
			}) {
				payloadLease.ReleaseSensitive()
				return errTransitDropped
			}
			return errTransitDeferred
		}
		var sendErr error
		if block.Unreliable && !transitFallback {
			if unreliable, ok := sender.(UnreliableSender); ok {
				sendErr = unreliable.SendUnreliable(ctx, block.Gateway, message)
			} else {
				sendErr = sender.Send(ctx, block.Gateway, message)
			}
		} else {
			sendErr = sender.Send(ctx, block.Gateway, message)
		}
		if sendErr != nil && transitFallback && r.onTransitSessionMissing != nil && r.onTransitSessionMissing(block.Gateway, message, sendErr) {
			return errTransitDeferred
		}
		return sendErr
	case DeliveryTunnel:
		if r.local != (foundation.Hash{}) && block.Gateway == r.local {
			// The endpoint is also the named gateway: splice the embedded
			// message into the local gateway circuit instead of opening a
			// transport session to self.
			return r.handleGatewayContext(ctx, block.TunnelID, message)
		}
		if sender == nil {
			return ErrTunnelSender
		}
		totalLen := foundation.I2NPTunnelGatewayHeaderLen + message.EncodedLen()
		if transitFallback && len(r.transitShards) > 0 {
			if ok, reason := r.canEnqueueTransit(block.Gateway, 1, transitJobQueuedBytes(totalLen), true); !ok {
				r.recordTransitDrop(ctx, inboundTunnel, block.TunnelID, block.Gateway, reason)
				return errTransitDropped
			}
		}
		gwLease, ok := pool.AcquireLease(totalLen)
		if !ok {
			return ErrGatewayOutput
		}
		defer func() {
			if gwLease != nil {
				gwLease.ReleaseSensitive()
			}
		}()
		payload, ok := gwLease.Bytes(totalLen)
		if !ok {
			return ErrGatewayOutput
		}
		binary.BigEndian.PutUint32(payload[:4], block.TunnelID)
		binary.BigEndian.PutUint16(payload[4:6], uint16(message.EncodedLen()))
		if _, err := message.MarshalTo(payload[6:]); err != nil {
			return err
		}
		if transitFallback && len(r.transitShards) > 0 {
			if r.enqueueTransitJob(ctx, transitJob{
				lease:           gwLease,
				payloadLen:      totalLen,
				kind:            foundation.I2NPTunnelGateway,
				forwardPeer:     block.Gateway,
				forwardTunnelID: block.TunnelID,
				inboundTunnelID: inboundTunnel,
				obep:            true,
			}) {
				gwLease = nil
				return errTransitDeferred
			}
			return errTransitDropped
		}
		return r.sendMessageWithMode(ctx, sender, block.Gateway, foundation.I2NPTunnelGateway, payload, transitFallback, block.Unreliable && !transitFallback)
	default:
		return ErrGatewayBlock
	}
}

func (r *Runtime) sendTunnelData(ctx context.Context, sender Sender, peer foundation.Hash, transforms []LayerCipher, payload []byte, transitFallback bool) error {
	if len(payload) != foundation.I2NPTunnelDataMessageLen {
		return ErrGatewayPayload
	}
	for index := range transforms {
		if err := transforms[index].Transform(payload[4:], payload[4:]); err != nil {
			return err
		}
	}
	return r.sendMessage(ctx, sender, peer, foundation.I2NPTunnelData, payload, transitFallback)
}

func (r *Runtime) sendMessage(ctx context.Context, sender Sender, peer foundation.Hash, kind foundation.I2NPMessageType, payload []byte, transitFallback bool) error {
	return r.sendMessageWithMode(ctx, sender, peer, kind, payload, transitFallback, false)
}

func (r *Runtime) sendMessageWithMode(ctx context.Context, sender Sender, peer foundation.Hash, kind foundation.I2NPMessageType, payload []byte, transitFallback, unreliable bool) error {
	if sender == nil {
		return ErrTunnelSender
	}
	msg := foundation.I2NPMessage{Header: foundation.I2NPHeader{
		Type:       kind,
		ID:         r.messageID(),
		Expiration: r.now() + uint64(defaultTunnelTTL/time.Millisecond),
	}, Payload: payload}
	var sendErr error
	if unreliable {
		if us, ok := sender.(UnreliableSender); ok {
			sendErr = us.SendUnreliable(ctx, peer, msg)
		} else {
			sendErr = sender.Send(ctx, peer, msg)
		}
	} else {
		sendErr = sender.Send(ctx, peer, msg)
	}
	if sendErr != nil && transitFallback && r.onTransitSessionMissing != nil && r.onTransitSessionMissing(peer, msg, sendErr) {
		return errTransitDeferred
	}
	return sendErr
}

func (r *Runtime) messageID() uint32 {
	for {
		id := r.nextID.Add(1)
		if id != 0 {
			return id
		}
	}
}

func (r *Runtime) currentSender() Sender {
	if current := r.sender.Load(); current != nil {
		return current.sender
	}
	return nil
}

func (r *Runtime) expired(expiresAt uint64) bool {
	return expiresAt != 0 && expiresAt <= r.now()
}

func (r *Runtime) shard(id uint32) *circuitShard {
	return &r.shards[id&(circuitShards-1)]
}

func releaseBufferSensitive(buffer *packet.Buffer) {
	if buffer == nil {
		return
	}
	if data, ok := buffer.Bytes(); ok {
		clear(data)
	}
	buffer.Release()
}

func releaseBuffers(buffers []*packet.Buffer) {
	for _, buffer := range buffers {
		releaseBufferSensitive(buffer)
	}
}
