package tunnel

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"log/slog"
	"math"
	goruntime "runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

const (
	defaultMaxPendingBuilds   = 32 // default concurrent build limit per destination
	shortBuildPastSkew        = 8 * 60_000
	shortBuildFutureSkew      = 5 * 60_000
	buildMessageLifetime      = 60_000
	nextHopSendTimeout        = 25_000
	buildMessageFuzz          = 20_000
	normalBuildRequestTimeout = 5_000
	slowBuildRequestTimeout   = 10_000
	buildReplyGracePeriod     = 60_000 // Java BuildExecutor.GRACE_PERIOD
)

const (
	// variableBuildReplayLifetime covers the long ECIES VariableTunnelBuild
	// timestamp window. ShortTunnelBuild records instead stay in the replay
	// table until their own request timestamp stops being accepted.
	variableBuildReplayLifetime = 10 * 60_000
	// transitReplayCapacity bounds the transit build records remembered for
	// replay detection across all previous hops. It is independent of the
	// creator-side pending build capacity.
	transitReplayCapacity = 16_384
	// transitReplayPerSource bounds the records one previous hop can hold in the
	// replay table, so a single peer cannot fill it for everyone else.
	transitReplayPerSource = 256
	// transitSweepInterval bounds how often admission scans transit state for
	// expired entries.
	transitSweepInterval = 1_000
	// defaultMaxParticipating bounds concurrently installed transit tunnels.
	defaultMaxParticipating = 2_048
	// replyTunnelTimeoutThreshold is the number of consecutive outbound build
	// timeouts on a remote reply tunnel (without an intervening reply) before
	// that relayed inbound reply tunnel is retired and replaced.
	replyTunnelTimeoutThreshold = 3
	maxTrackedReplyTimeouts     = 64
	// buildSendRetryDelay bounds immediate re-wake after a synchronous build
	// send or session-setup failure so tunnelMaintenanceLoop cannot spin in a
	// zero-delay loop against a dead carrier or unreachable peer.
	buildSendRetryDelay = 100 * time.Millisecond
)

var (
	ErrBuildConfig     = errors.New("tunnel: invalid build configuration")
	ErrBuildPending    = errors.New("tunnel: build is not pending")
	ErrBuildRejected   = errors.New("tunnel: build rejected")
	ErrBuildTransit    = errors.New("tunnel: invalid transit build")
	ErrBuildFakeRecord = errors.New("tunnel: inbound creator fake record modified")
)

func buildRequestTimeout() uint64 {
	return buildRequestTimeoutForSystem(goruntime.GOOS, goruntime.GOARCH, goruntime.NumCPU())
}

func buildRequestTimeoutForSystem(goos, goarch string, cores int) uint64 {
	slowARM := goarch == "arm" || goarch == "arm64" && goos != "darwin" && cores < 5
	if goos == "android" || slowARM {
		return slowBuildRequestTimeout
	}
	return normalBuildRequestTimeout
}

func saturatingDeadline(now, delay uint64) uint64 {
	if ^uint64(0)-now < delay {
		return ^uint64(0)
	}
	return now + delay
}

// BuildReplyKeyCapacity returns the maximum active and grace-retained reply
// keys one manager can hold under the shortest Java request timeout.
func BuildReplyKeyCapacity(maxPending int) int {
	if maxPending <= 0 {
		maxPending = defaultMaxPendingBuilds
	}
	graceBatches := int((buildReplyGracePeriod + normalBuildRequestTimeout - 1) / normalBuildRequestTimeout)
	factor := graceBatches + 1
	maxInt := int(^uint(0) >> 1)
	if maxPending > maxInt/factor {
		return maxInt
	}
	return maxPending * factor
}

func randomizedBuildMessageDeadline(now uint64, random io.Reader) (uint64, error) {
	fuzz, err := randomUint32(random)
	if err != nil {
		return 0, err
	}
	return saturatingDeadline(now, buildMessageLifetime+uint64(fuzz%buildMessageFuzz)), nil
}

// ShortBuildHop is one ECIES-X25519 participant in path order.
type ShortBuildHop struct {
	Router          foundation.Hash
	StaticKey       [32]byte
	ReceiveTunnelID uint32
	Options         ShortBuildOptions
}

// ShortBuildOptions are optional per-hop bandwidth parameters. Zero omits a
// parameter; nonzero values are tunnel-message KBps.
type ShortBuildOptions struct {
	Minimum   uint32
	Requested uint32
	Limit     uint32
}

// OutboundBuild describes one modern short-record outbound tunnel. ReplyRouter
// and ReplyTunnelID identify an existing inbound tunnel used by the OBEP for
// the OutboundTunnelBuildReply.
type OutboundBuild struct {
	CircuitID           uint32
	Hops                []ShortBuildHop
	ZeroHop             bool
	ReplyRouter         foundation.Hash
	ReplyTunnelID       uint32
	ExpiresAt           uint64
	AllowCoalescedReply bool

	// retireID is assigned by Rotator for a renewal. It is intentionally kept
	// out of the source-facing build contract: no caller may retire a tunnel
	// unless the rotator selected it from the renewal window.
	retireID uint32
	attempt  *creatorAttempt
}

// InboundBuild describes a modern short-record inbound tunnel.
type InboundBuild struct {
	CircuitID        uint32
	OutboundTunnelID uint32
	CarrierEndpoint  foundation.Hash
	Hops             []ShortBuildHop
	ZeroHop          bool
	ExpiresAt        uint64

	// retireID is assigned by paired maintenance for a renewal. It stays
	// private so only a selection made from the renewal window can retire a
	// live inbound path.
	retireID uint32
	attempt  *creatorAttempt
}

// BuildReplySender garlic-wraps the OBEP reply using the one-time key
// material derived from its endpoint build record and delivers it through the
// requested inbound tunnel. Implementations own the ECIES existing-session
// packet codec; BuildManager owns neither a garlic session nor packet buffers.
type BuildReplySender interface {
	SendBuildReply(context.Context, foundation.Hash, uint32, dataplane.GarlicReplyKey, foundation.I2NPMessage) error
}

// BuildAdmission decides whether a valid transit request may consume local
// tunnel capacity. It is invoked only after the request is authenticated and
// passes the protocol's time, lifetime, loop, and collision checks.
type BuildAdmission func(ShortBuildRequest) bool

// BuildBandwidth returns the KBps available to an authenticated transit build.
type BuildBandwidth func(ShortBuildRequest) uint32

// BuildStaticKeyLookup returns a retained RouterInfo identity encryption key.
type BuildStaticKeyLookup func(foundation.Hash) ([32]byte, bool)

// RouterInfoSeeder sends a RouterInfo to one tunnel endpoint before traffic
// that depends on the endpoint routing to that router.
type RouterInfoSeeder func(context.Context, foundation.Hash, foundation.Hash) error

// BuildSource identifies how a build reached the local router. Direct sources
// are authenticated transport peers; a zero source is tunnel-originated.
type BuildSource struct {
	Router foundation.Hash
	Direct bool
}

type synchronizedReader struct {
	mu sync.Mutex
	// +checklocks:mu
	reader io.Reader
	// +checklocks:mu
	scratch [256]byte
}

func (r *synchronizedReader) Read(dst []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reader.Read(dst)
}

func (r *synchronizedReader) readFull(dst []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(dst) > 0 {
		n := min(len(dst), len(r.scratch))
		if _, err := io.ReadFull(r.reader, r.scratch[:n]); err != nil {
			clear(r.scratch[:n])
			return err
		}
		copy(dst[:n], r.scratch[:n])
		clear(r.scratch[:n])
		dst = dst[n:]
	}
	return nil
}

// BuildScheduleFunc schedules one bounded build-deadline or retry-backoff
// callback and returns an idempotent cancellation function. The callback must
// not run synchronously and must not hold locks acquired by BuildScheduleFunc
// itself; per-timer joining cancellation locks are supported.
type BuildScheduleFunc func(time.Duration, func()) func()

// BuildManager creates and processes short-record and compatibility variable
// tunnel builds. Active creator and transit replay state is capacity-bounded;
// timed-out creator state is retained for Java's fixed late-reply grace period.
//
// Lock order: lifecycleMu -> mu -> {creatorBudget.mu, pool.mu}.
type BuildManager struct {
	runtime     dataplane.TunnelCircuitRuntime
	sender      dataplane.TunnelSender
	replyKeys   dataplane.GarlicReplyKeyRegistryContract
	replySender BuildReplySender
	// +checklocks:lifecycleMu
	random io.Reader
	ctx    context.Context
	pool   *Pool
	// +checklocks:lifecycleMu
	staticPrivateKey *ecdh.PrivateKey
	// +checklocks:lifecycleMu
	staticKey            *cryptography.X25519PrivateKey
	admit                BuildAdmission
	bandwidth            BuildBandwidth
	staticKeyLookup      BuildStaticKeyLookup
	localDelivery        func(foundation.I2NPMessage) error
	transitLocalDelivery func(foundation.I2NPMessage) error
	now                  func() uint64
	profiles             *PeerProfiles
	logger               *slog.Logger
	metrics              *observability.Registry
	onBuildEvent         func()
	schedule             BuildScheduleFunc
	deadlineFire         func()
	retryFire            func()
	creatorBudget        *CreatorBudget
	stats                *BuildStatistics
	cancel               context.CancelFunc
	// +checklocks:mu
	deadlineTimer *time.Timer
	// +checklocks:mu
	deadlineAt uint64
	// +checklocks:mu
	deadlineGen uint64
	// +checklocks:mu
	deadlineArmed     bool
	deadlineActiveGen atomic.Uint64
	// +checklocks:mu
	retryTimer *time.Timer
	// +checklocks:mu
	retryCancel func()
	// +checklocks:mu
	retryGen uint64
	// +checklocks:mu
	retryArmed bool
	// +checklocks:mu
	creators map[*creatorAttempt]struct{}
	// +checklocks:mu
	claims map[*creatorClaim]struct{}
	// +checklocks:mu
	pending map[uint32]*pendingOutboundBuild
	// +checklocks:mu
	pendingInbound map[uint32]*pendingInboundBuild
	// +checklocks:mu
	pendingVariable map[uint32]*pendingVariableBuild
	// +checklocks:mu
	recent map[uint32]recentCreatorBuild
	// +checklocks:mu
	transit map[uint32]uint64
	// +checklocks:mu
	transitRecords map[[32]byte]transitReplayRecord
	// +checklocks:mu
	transitSources map[foundation.Hash]int
	// +checklocks:mu
	participating map[uint32]uint64
	// +checklocks:mu
	replyTimeouts map[uint32]uint8

	maxPending       int
	maxParticipating int
	// +checklocks:mu
	transitSweepAt uint64
	lifecycleMu    sync.RWMutex
	mu             sync.Mutex
	local          foundation.Hash
	// +checklocks:lifecycleMu
	legacyPrivate cryptography.ElGamalPrivateKey
	// +checklocks:lifecycleMu
	legacyEnabled       bool
	dropRejectedTransit bool
	// +checklocks:mu
	draining bool
	// +checklocks:mu
	// +checklocks:lifecycleMu
	// +checklocksreadany
	released bool
}

type transitReplayRecord struct {
	deadline uint64
	source   foundation.Hash
}

type pendingOutboundBuild struct {
	build          OutboundBuild
	keys           []ShortBuildKeys
	positions      []uint8
	replyID        uint32
	replyTag       [8]byte
	recordCount    uint8
	hopCount       uint8
	startedAt      uint64
	sentAt         atomic.Uint64
	deadline       uint64
	timedOut       bool
	pooled         bool
	cancelDeadline func()

	keyStorage      [foundation.I2NPMaxVariableBuildRecords]ShortBuildKeys
	positionStorage [foundation.I2NPMaxVariableBuildRecords]uint8
	hopStorage      [foundation.I2NPMaxVariableBuildRecords]ShortBuildHop
}

type pendingInboundBuild struct {
	build          InboundBuild
	keys           []ShortBuildKeys
	positions      []uint8
	replyID        uint32
	recordCount    uint8
	hopCount       uint8
	fakePosition   uint8
	fakeHash       [32]byte
	startedAt      uint64
	sentAt         atomic.Uint64
	deadline       uint64
	pooled         bool
	cancelDeadline func()

	keyStorage      [foundation.I2NPMaxVariableBuildRecords]ShortBuildKeys
	positionStorage [foundation.I2NPMaxVariableBuildRecords]uint8
	hopStorage      [foundation.I2NPMaxVariableBuildRecords]ShortBuildHop
}

var (
	pendingOutboundPool = sync.Pool{
		New: func() any {
			return &pendingOutboundBuild{pooled: true}
		},
	}
	pendingInboundPool = sync.Pool{
		New: func() any {
			return &pendingInboundBuild{pooled: true}
		},
	}
)

func acquirePendingOutbound() *pendingOutboundBuild {
	p := pendingOutboundPool.Get().(*pendingOutboundBuild)
	p.pooled = true
	return p
}

func releasePendingOutbound(p *pendingOutboundBuild) {
	if p == nil {
		return
	}
	clearBuildKeys(p.keys)
	clear(p.keyStorage[:])
	clear(p.positions)
	clear(p.positionStorage[:])
	clear(p.hopStorage[:])
	clear(p.replyTag[:])
	p.build.attempt = nil
	p.cancelDeadline = nil
	if !p.pooled {
		return
	}
	*p = pendingOutboundBuild{pooled: true}
	pendingOutboundPool.Put(p)
}

func acquirePendingInbound() *pendingInboundBuild {
	p := pendingInboundPool.Get().(*pendingInboundBuild)
	p.pooled = true
	return p
}

func releasePendingInbound(p *pendingInboundBuild) {
	if p == nil {
		return
	}
	clearBuildKeys(p.keys)
	clear(p.keyStorage[:])
	clear(p.positions)
	clear(p.positionStorage[:])
	clear(p.hopStorage[:])
	clear(p.fakeHash[:])
	p.build.attempt = nil
	p.cancelDeadline = nil
	if !p.pooled {
		return
	}
	*p = pendingInboundBuild{pooled: true}
	pendingInboundPool.Put(p)
}

type expiredBuildSummary struct {
	replyID           uint32
	replyRouter       foundation.Hash
	replyTunnelID     uint32
	hopCount          uint8
	hops              [foundation.I2NPMaxVariableBuildRecords]foundation.Hash
	retireReplyTunnel bool
}

func summarizeShortHops(hops []ShortBuildHop) (uint8, [foundation.I2NPMaxVariableBuildRecords]foundation.Hash) {
	var out [foundation.I2NPMaxVariableBuildRecords]foundation.Hash
	n := min(len(hops), len(out))
	for index := range n {
		out[index] = hops[index].Router
	}
	return uint8(n), out
}

func summarizeVariableHops(hops []VariableBuildHop) (uint8, [foundation.I2NPMaxVariableBuildRecords]foundation.Hash) {
	var out [foundation.I2NPMaxVariableBuildRecords]foundation.Hash
	n := min(len(hops), len(out))
	for index := range n {
		out[index] = hops[index].Router
	}
	return uint8(n), out
}

type pendingVariableBuild struct {
	build          VariableOutboundBuild
	keys           []VariableBuildKeys
	positions      []uint8
	replyID        uint32
	recordCount    uint8
	deadline       uint64
	cancelDeadline func()
}

type recentCreatorBuild struct {
	replyID  uint32
	deadline uint64
	outbound *pendingOutboundBuild
	inbound  *pendingInboundBuild
	variable *pendingVariableBuild
}

// VariableOutboundBuild creates the historical 528-byte VariableTunnelBuild
// form. It is only for mixed ElGamal/long-ECIES interoperability.
type VariableOutboundBuild struct {
	CircuitID     uint32
	Hops          []VariableBuildHop
	ReplyRouter   foundation.Hash
	ReplyTunnelID uint32
	ExpiresAt     uint64
	retireID      uint32
	attempt       *creatorAttempt
}

// BuildManagerConfig provides the network handoff and local ECIES or legacy
// ElGamal identity needed by short and compatibility build processing.
type BuildManagerConfig struct {
	Runtime         dataplane.TunnelCircuitRuntime
	Pool            *Pool
	Sender          dataplane.TunnelSender
	ReplyKeys       dataplane.GarlicReplyKeyRegistryContract
	ReplySender     BuildReplySender
	LocalRouter     foundation.Hash
	StaticPrivate   []byte
	LegacyPrivate   []byte
	Admission       BuildAdmission
	Bandwidth       BuildBandwidth
	StaticKeyLookup BuildStaticKeyLookup
	LocalDelivery   func(foundation.I2NPMessage) error
	// TransitLocalDelivery receives I2NP frames delivered by participating OBEP
	// circuits. Callers should tag these with Transit provenance so untrusted
	// transit traffic cannot be classified as private client lookup replies.
	// When nil, falls back to LocalDelivery.
	TransitLocalDelivery func(foundation.I2NPMessage) error
	Now                  func() uint64
	Random               io.Reader
	// Profiles receives terminal authenticated build observations. It is
	// optional for compatibility-only runtimes without tunnel selection.
	Profiles   *PeerProfiles
	MaxPending int
	Logger     *slog.Logger
	Metrics    *observability.Registry
	// OnBuildEvent must enqueue maintenance without blocking or reentering build APIs.
	OnBuildEvent func()
	Schedule     BuildScheduleFunc
	// CreatorBudget is shared by router owners; nil gives this manager a private budget.
	CreatorBudget *CreatorBudget
	Stats         *BuildStatistics

	// MaxParticipating bounds concurrently installed transit tunnels; zero
	// selects defaultMaxParticipating.
	MaxParticipating int
	// DropRejectedTransit stops rejected inbound transit builds locally instead
	// of forwarding rejection replies to request.NextRouter.
	DropRejectedTransit bool
}

func NewBuildManager(config BuildManagerConfig) (*BuildManager, error) {
	newBuildManagerRejected := config.Runtime == nil || config.Sender == nil || config.ReplyKeys == nil || config.Now == nil || len(config.StaticPrivate) != 0 && len(config.StaticPrivate) != 32
	if !newBuildManagerRejected {
		newBuildManagerRejected = len(config.LegacyPrivate) != 0 && len(config.LegacyPrivate) != cryptography.ElGamalPrivateKeySize
	}
	if newBuildManagerRejected {
		return nil, ErrBuildConfig
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	if config.MaxPending <= 0 {
		config.MaxPending = defaultMaxPendingBuilds
	}
	if config.MaxParticipating <= 0 {
		config.MaxParticipating = defaultMaxParticipating
	}
	if config.CreatorBudget == nil {
		config.CreatorBudget = NewCreatorBudget(config.MaxPending, 1)
	}
	if config.Stats == nil {
		config.Stats = NewBuildStatistics()
	}
	var (
		staticPrivateKey *ecdh.PrivateKey
		staticKey        *cryptography.X25519PrivateKey
	)
	if len(config.StaticPrivate) != 0 {
		var err error
		staticPrivateKey, err = ecdh.X25519().NewPrivateKey(config.StaticPrivate)
		if err != nil {
			return nil, ErrBuildConfig
		}
		staticKey, err = cryptography.NewX25519PrivateKey(config.StaticPrivate)
		if err != nil {
			return nil, ErrBuildConfig
		}
	}
	transitDelivery := config.TransitLocalDelivery
	if transitDelivery == nil {
		transitDelivery = config.LocalDelivery
	}
	lifecycle, cancel := context.WithCancel(context.Background())
	manager := &BuildManager{
		runtime: config.Runtime, pool: config.Pool, sender: config.Sender, replyKeys: config.ReplyKeys, replySender: config.ReplySender,
		local:                config.LocalRouter,
		admit:                config.Admission,
		bandwidth:            config.Bandwidth,
		staticKeyLookup:      config.StaticKeyLookup,
		localDelivery:        config.LocalDelivery,
		transitLocalDelivery: transitDelivery,
		now:                  config.Now,
		random:               &synchronizedReader{reader: config.Random},
		profiles:             config.Profiles,
		maxPending:           config.MaxPending, pending: make(map[uint32]*pendingOutboundBuild),
		pendingInbound: make(map[uint32]*pendingInboundBuild), pendingVariable: make(map[uint32]*pendingVariableBuild), recent: make(map[uint32]recentCreatorBuild),
		transit: make(map[uint32]uint64), transitRecords: make(map[[32]byte]transitReplayRecord), staticPrivateKey: staticPrivateKey, staticKey: staticKey,
		logger: config.Logger, metrics: config.Metrics, onBuildEvent: config.OnBuildEvent, schedule: config.Schedule,
		ctx: lifecycle, cancel: cancel,
		creatorBudget: config.CreatorBudget, creators: make(map[*creatorAttempt]struct{}), claims: make(map[*creatorClaim]struct{}),
		stats: config.Stats, transitSources: make(map[foundation.Hash]int), participating: make(map[uint32]uint64),
		replyTimeouts:       make(map[uint32]uint8),
		maxParticipating:    config.MaxParticipating,
		dropRejectedTransit: config.DropRejectedTransit,
	}
	manager.deadlineFire = manager.handleDeadlineTimer
	manager.retryFire = manager.handleRetryTimer
	if len(config.LegacyPrivate) != 0 {
		copy(manager.legacyPrivate[:], config.LegacyPrivate)
		manager.legacyEnabled = true
	}
	if !manager.creatorBudget.register(manager) {
		cancel()
		if manager.staticKey != nil {
			manager.staticKey.ReleaseSensitive()
			manager.staticKey = nil
		}
		return nil, ErrBuildConfig
	}
	return manager, nil
}

// ReleaseSensitive retires the manager after its lifecycle owner has stopped
// build work. It clears all retained pending build keys and IVNP-owned static
// private material; the standard-library X25519 key is dropped as an opaque
// reference because its internals are not erasable by callers.
func (m *BuildManager) ReleaseSensitive() {
	if m == nil {
		return
	}
	if m.cancel != nil {
		m.cancel()
	}
	m.lifecycleMu.Lock()
	m.mu.Lock()
	if m.released {
		m.mu.Unlock()
		m.lifecycleMu.Unlock()
		return
	}
	m.released = true
	if m.deadlineTimer != nil {
		m.deadlineTimer.Stop()
		m.deadlineTimer = nil
	}
	m.deadlineArmed = false
	m.deadlineAt = 0
	m.deadlineGen++
	m.deadlineActiveGen.Store(m.deadlineGen)
	if m.retryTimer != nil {
		m.retryTimer.Stop()
		m.retryTimer = nil
	}
	retryCancel := m.retryCancel
	m.retryCancel = nil
	m.retryArmed = false
	var cancels []func()
	if retryCancel != nil {
		cancels = append(cancels, retryCancel)
	}
	for attempt := range m.creators {
		m.finishCreatorLocked(attempt)
	}
	m.creatorBudget.unregister(m)
	clear(m.claims)
	for id, pending := range m.pending {
		if pending.replyTag != ([8]byte{}) {
			m.replyKeys.RemoveGarlicReplyKey(pending.replyTag)
		}
		if pending.cancelDeadline != nil {
			cancels = append(cancels, pending.cancelDeadline)
			pending.cancelDeadline = nil
		}
		releasePendingOutbound(pending)
		delete(m.pending, id)
	}
	for id, recent := range m.recent {
		m.finishRecentCreatorLocked(recent)
		if cancel := takeRecentCancelDeadline(recent); cancel != nil {
			cancels = append(cancels, cancel)
		}
		m.clearRecentCreatorBuild(recent)
		delete(m.recent, id)
	}
	for id, pending := range m.pendingInbound {
		if pending.cancelDeadline != nil {
			cancels = append(cancels, pending.cancelDeadline)
			pending.cancelDeadline = nil
		}
		releasePendingInbound(pending)
		delete(m.pendingInbound, id)
	}
	for id, pending := range m.pendingVariable {
		clear(pending.keys)
		clear(pending.positions)
		if pending.cancelDeadline != nil {
			cancels = append(cancels, pending.cancelDeadline)
			pending.cancelDeadline = nil
		}
		delete(m.pendingVariable, id)
	}
	clear(m.transit)
	clear(m.transitRecords)
	clear(m.transitSources)
	clear(m.participating)
	clear(m.replyTimeouts)
	m.staticPrivateKey = nil
	if m.staticKey != nil {
		m.staticKey.ReleaseSensitive()
		m.staticKey = nil
	}
	clear(m.legacyPrivate[:])
	m.legacyEnabled = false
	m.random = nil
	m.mu.Unlock()
	m.lifecycleMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func takeRecentCancelDeadline(recent recentCreatorBuild) func() {
	if pending := recent.outbound; pending != nil {
		cancel := pending.cancelDeadline
		pending.cancelDeadline = nil
		return cancel
	}
	if pending := recent.inbound; pending != nil {
		cancel := pending.cancelDeadline
		pending.cancelDeadline = nil
		return cancel
	}
	if pending := recent.variable; pending != nil {
		cancel := pending.cancelDeadline
		pending.cancelDeadline = nil
		return cancel
	}
	return nil
}

func sameRecentCreatorBuild(a, b recentCreatorBuild) bool {
	return a.replyID == b.replyID && a.outbound == b.outbound && a.inbound == b.inbound && a.variable == b.variable
}

func (m *BuildManager) installRecentCancelDeadline(recent recentCreatorBuild, cancel func()) {
	if cancel == nil {
		return
	}
	m.mu.Lock()
	if m.released {
		m.mu.Unlock()
		cancel()
		return
	}
	current, ok := m.recent[recent.replyID]
	if !ok || !sameRecentCreatorBuild(current, recent) {
		m.mu.Unlock()
		cancel()
		return
	}
	installed := false
	switch {
	case current.outbound != nil && current.outbound.cancelDeadline == nil:
		current.outbound.cancelDeadline = cancel
		installed = true
	case current.inbound != nil && current.inbound.cancelDeadline == nil:
		current.inbound.cancelDeadline = cancel
		installed = true
	case current.variable != nil && current.variable.cancelDeadline == nil:
		current.variable.cancelDeadline = cancel
		installed = true
	}
	m.mu.Unlock()
	if !installed {
		cancel()
	}
}

func (m *BuildManager) clearRecentCreatorBuild(recent recentCreatorBuild) {
	if pending := recent.outbound; pending != nil {
		if pending.replyTag != ([8]byte{}) {
			m.replyKeys.RemoveGarlicReplyKey(pending.replyTag)
		}
		releasePendingOutbound(pending)
		return
	}
	if pending := recent.inbound; pending != nil {
		releasePendingInbound(pending)
		return
	}
	if pending := recent.variable; pending != nil {
		clearVariableBuildKeys(pending.keys)
		clear(pending.positions)
	}
}

// Close cancels and joins active build work before clearing pending sensitive
// keys. ReleaseSensitive remains the sensitive-owner spelling.
func (m *BuildManager) Close() error {
	m.ReleaseSensitive()
	return nil
}

// +checklocksexclude:m.mu
func (m *BuildManager) isReleased() bool {
	if m == nil {
		return true
	}
	m.mu.Lock()
	released := m.released
	m.mu.Unlock()
	return released
}

func (recent recentCreatorBuild) direction() string {
	if recent.inbound != nil {
		return "inbound"
	}
	if recent.variable != nil {
		return "legacy"
	}
	return "outbound"
}

// StartOutbound creates, conceals, and sends one ShortTunnelBuild message. The
// returned ID identifies the expected OutboundTunnelBuildReply.
func (m *BuildManager) StartOutbound(ctx context.Context, build OutboundBuild) (uint32, error) {
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	if m.isReleased() {
		return 0, ErrBuildConfig
	}
	if ctx == nil || ctx == context.Background() || ctx == context.TODO() {
		ctx = m.ctx
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		stop := context.AfterFunc(m.ctx, cancel)
		defer func() {
			stop()
			cancel()
		}()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := m.now()
	if build.attempt == nil {
		var err error
		build.attempt, err = m.acquireCreator(Outbound, build.retireID)
		if err != nil {
			return 0, err
		}
	}
	transferred := false
	defer func() {
		if !transferred {
			build.attempt.failPreparation()
		}
	}()
	if build.ZeroHop {
		if build.CircuitID == 0 || len(build.Hops) != 0 || m.local == (foundation.Hash{}) || build.ExpiresAt <= now {
			return 0, ErrBuildConfig
		}
		owner := foundation.Hash{}
		if m.pool != nil {
			owner = m.pool.Owner()
		}
		circuit := dataplane.TunnelOutboundCircuit{
			ID: build.CircuitID, Owner: owner, ZeroHop: true, Local: m.inboundLocalDelivery, ExpiresAt: build.ExpiresAt,
		}
		token, err := m.runtime.RegisterOutbound(circuit)
		if err != nil {
			return 0, err
		}
		entry := Entry{Circuit: token, ID: circuit.ID, Direction: Outbound, Expires: circuit.ExpiresAt, Owner: owner, HopCount: 0}
		if m.pool != nil {
			if _, _, poolErr := m.installCreatorEntry(entry, build.attempt, build.retireID, now); poolErr != nil {
				m.runtime.RemoveCircuit(token)
				if errors.Is(poolErr, ErrBuildPending) {
					m.recordBuildSuccess(Outbound, nil, 0)
					transferred = true
					build.attempt.finish()
					m.notifyBuildEvent()
				}
				return 0, poolErr
			}
		}
		transferred = true
		build.attempt.finish()
		m.recordBuildSuccess(Outbound, nil, 0)
		if m.metrics != nil {
			m.metrics.IncTunnelBuilds()
			m.metrics.IncTunnelBuildSuccesses()
			m.metrics.IncTunnelBuildSuccess(m.metricOwner(), observability.TunnelDirectionOutbound)
		}
		m.notifyBuildEvent()
		return 0, nil
	}
	startOutboundRejected := build.CircuitID == 0 || len(build.Hops) < 1 || len(build.Hops) > foundation.I2NPMaxVariableBuildRecords || build.ReplyRouter == (foundation.Hash{}) || build.ReplyTunnelID == 0 || (!build.AllowCoalescedReply && build.Hops[len(build.Hops)-1].Router == build.ReplyRouter)
	if !startOutboundRejected {
		startOutboundRejected = build.ExpiresAt <= now
	}
	if startOutboundRejected {
		return 0, ErrBuildConfig
	}
	for index, hop := range build.Hops {
		if hop.ReceiveTunnelID == 0 || hop.Router == (foundation.Hash{}) || hop.StaticKey == ([32]byte{}) || !validShortBuildOptions(hop.Options, false) || !m.validHopStaticKey(hop) {
			return 0, ErrBuildConfig
		}
		for previous := range index {
			if build.Hops[previous].Router == hop.Router || build.Hops[previous].ReceiveTunnelID == hop.ReceiveTunnelID {
				return 0, ErrBuildConfig
			}
		}
	}
	m.noteSessionSetup(build.attempt, build.Hops[0].Router)
	if err := m.ensureBuildSession(ctx, build.Hops[0].Router, build.Hops, "outbound", "first_hop"); err != nil {
		return 0, err
	}

	var messageIDStorage [foundation.I2NPMaxVariableBuildRecords + 1]uint32
	messageIDs := messageIDStorage[:len(build.Hops)+1]
	for index := range messageIDs {
		id, err := m.uniqueMessageID(messageIDs[:index])
		if err != nil {
			return 0, err
		}
		messageIDs[index] = id
	}
	hopCount := len(build.Hops)
	recordCount := max(4, hopCount)
	pending := acquirePendingOutbound()
	installedInMap := false
	defer func() {
		if !installedInMap {
			releasePendingOutbound(pending)
		}
	}()
	pending.hopCount = uint8(hopCount)
	pending.keys = pending.keyStorage[:hopCount]
	pending.positions = pending.positionStorage[:hopCount]
	if err := m.randomPositionsInto(pending.positions, recordCount); err != nil {
		return 0, err
	}
	payloadLen := 1 + recordCount*ShortBuildRecordSize
	payloadLease, ok := pool.AcquireLease(payloadLen)
	if !ok {
		return 0, ErrBuildConfig
	}
	defer payloadLease.ReleaseSensitive()
	payload, ok := payloadLease.Bytes(payloadLen)
	if !ok {
		return 0, ErrBuildConfig
	}
	payload[0] = byte(recordCount)
	if _, err := io.ReadFull(m.random, payload[1:]); err != nil {
		return 0, err
	}
	for index, hop := range build.Hops {
		nextRouter, nextTunnel := build.ReplyRouter, build.ReplyTunnelID
		if index+1 < hopCount {
			nextRouter = build.Hops[index+1].Router
			nextTunnel = build.Hops[index+1].ReceiveTunnelID
		}
		request := ShortBuildRequest{
			ReceiveTunnelID: hop.ReceiveTunnelID,
			NextTunnelID:    nextTunnel,
			NextRouter:      nextRouter,
			Endpoint:        index+1 == hopCount,
			RequestMinutes:  uint32(now / 60_000),
			LifetimeSeconds: shortBuildLifetime,
			NextMessageID:   messageIDs[index+1],
		}
		var plaintext [ShortBuildRequestPlainSize]byte
		options, optionsErr := marshalShortBuildOptions(hop.Options)
		if optionsErr != nil {
			return 0, optionsErr
		}
		if err := marshalShortBuildRequest(plaintext[:], request, options, m.random); err != nil {
			return 0, err
		}
		offset := 1 + int(pending.positions[index])*ShortBuildRecordSize
		var err error
		pending.keys[index], err = encryptShortBuildRequest(payload[offset:offset+ShortBuildRecordSize], hop.Router, hop.StaticKey[:], plaintext[:], m.random)
		clear(plaintext[:])
		if err != nil {
			return 0, err
		}
	}
	if err := PreprocessShortBuildRecords(payload[1:], pending.keys, pending.positions); err != nil {
		return 0, err
	}
	deadlineRand := m.random
	if keyed := deterministicDeadlineReader(func(h hash.Hash) {
		for _, hop := range build.Hops {
			h.Write(hop.Router[:])
			var id [4]byte
			binary.BigEndian.PutUint32(id[:], hop.ReceiveTunnelID)
			h.Write(id[:])
		}
	}); keyed != nil {
		deadlineRand = keyed
	}
	messageDeadline, err := randomizedBuildMessageDeadline(now, deadlineRand)
	if err != nil {
		return 0, err
	}

	replyID := messageIDs[len(messageIDs)-1]
	endpointKeys := pending.keys[hopCount-1]
	defer clearBuildKey(&endpointKeys)
	if !endpointKeys.HasGarlicKeys {
		return 0, ErrBuildConfig
	}
	pending.build = build
	pending.build.Hops = pending.hopStorage[:hopCount]
	copy(pending.build.Hops, build.Hops)
	pending.replyID = replyID
	pending.replyTag = endpointKeys.GarlicTag
	pending.recordCount = uint8(recordCount)
	pending.startedAt = now
	pending.sentAt.Store(0)
	pending.deadline = build.ExpiresAt
	pending.timedOut = false
	pending.cancelDeadline = nil

	m.mu.Lock()
	if m.replyIDInUseLocked(replyID) {
		m.mu.Unlock()
		return 0, ErrBuildPending
	}
	m.pending[replyID] = pending
	installedInMap = true
	transferred = true
	m.mu.Unlock()
	var replyOwner foundation.Hash
	if m.pool != nil {
		replyOwner = m.pool.Owner()
	}
	replyKeyExpiresAt := saturatingDeadline(now, 2*buildMessageLifetime)
	replyKey := dataplane.GarlicReplyKey{
		Key:       endpointKeys.GarlicKey,
		Tag:       endpointKeys.GarlicTag,
		ExpiresAt: replyKeyExpiresAt,
		Kind:      dataplane.GarlicReplyKeyTunnelBuild,
		Owner:     replyOwner,
	}
	if regAt, ok := m.replyKeys.(interface {
		RegisterGarlicReplyKeyAt(dataplane.GarlicReplyKey, uint64) error
	}); ok {
		err = regAt.RegisterGarlicReplyKeyAt(replyKey, now)
	} else {
		err = m.replyKeys.RegisterGarlicReplyKey(replyKey)
	}
	clear(replyKey.Key[:])
	if err != nil {
		m.removePending(replyID)
		return 0, err
	}

	if m.metrics != nil {
		m.metrics.IncTunnelBuilds()
	}
	if m.logger != nil {
		ownerKind, owner := m.logOwner()
		m.logger.Info("tunnel build reply stage", "stage", "creator_registered", "owner_kind", ownerKind, "owner", owner, "direction", "outbound", "reply_id", replyID, "reply_router", foundation.EncodeI2PBase64(build.ReplyRouter[:]), "reply_tunnel_id", build.ReplyTunnelID, "hop_count", hopCount, "peers", buildPeerDiagnostics(build.Hops))
	}
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: messageIDs[0], Expiration: messageDeadline}, Payload: payload}
	if err = m.sender.Send(ctx, build.Hops[0].Router, message); err != nil {
		m.removePending(replyID)
		if m.stats != nil {
			m.stats.Record(Outbound, false)
		}
		if m.profiles != nil {
			m.profiles.RecordTransportFailure(build.Hops[0].Router, m.now())
		}
		if m.metrics != nil {
			m.metrics.IncTunnelBuildFailures()
		}
		if m.logger != nil {
			ownerKind, owner := m.logOwner()
			m.logger.Warn("tunnel build send failed", "owner_kind", ownerKind, "owner", owner, "direction", "outbound", "reply_id", replyID, "peer", foundation.EncodeI2PBase64(build.Hops[0].Router[:]), "error", err)
		}
		m.scheduleBuildRetry()
		return 0, err
	}
	sentAt := m.now()
	if m.profiles != nil {
		m.profiles.RecordTransportSuccess(build.Hops[0].Router, sentAt)
	}
	m.armOutboundDeadline(replyID, sentAt)
	return replyID, nil
}

// StartInbound creates an inbound short-build request. Normally it injects the
// request through an already-established outbound tunnel. During startup only,
// OutboundTunnelID zero is the explicit fake zero-hop outbound path and sends
// the request directly to its selected inbound gateway.
func (m *BuildManager) StartInbound(ctx context.Context, build InboundBuild) (uint32, error) {
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	if m.isReleased() {
		return 0, ErrBuildConfig
	}
	if ctx == nil || ctx == context.Background() || ctx == context.TODO() {
		ctx = m.ctx
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		stop := context.AfterFunc(m.ctx, cancel)
		defer func() {
			stop()
			cancel()
		}()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := m.now()
	if build.attempt == nil {
		var err error
		build.attempt, err = m.acquireCreator(Inbound, build.retireID)
		if err != nil {
			return 0, err
		}
	}
	transferred := false
	defer func() {
		if !transferred {
			build.attempt.failPreparation()
		}
	}()
	if build.ZeroHop {
		if build.CircuitID == 0 || len(build.Hops) != 0 || m.local == (foundation.Hash{}) || m.localDelivery == nil || build.ExpiresAt <= now {
			return 0, ErrBuildConfig
		}
		owner := foundation.Hash{}
		if m.pool != nil {
			owner = m.pool.Owner()
		}
		circuit := dataplane.TunnelInboundCircuit{
			ID: build.CircuitID, Owner: owner, ZeroHop: true, Local: m.inboundLocalDelivery, ExpiresAt: build.ExpiresAt,
		}
		token, err := m.runtime.RegisterInbound(circuit)
		if err != nil {
			return 0, err
		}
		entry := Entry{
			Circuit: token, ID: circuit.ID, Direction: Inbound, Expires: circuit.ExpiresAt, Owner: owner,
			Gateway: m.local, GatewayTunnelID: circuit.ID, HopCount: 0,
		}
		if m.pool != nil {
			if _, _, poolErr := m.installCreatorEntry(entry, build.attempt, build.retireID, now); poolErr != nil {
				m.runtime.RemoveCircuit(token)
				if errors.Is(poolErr, ErrBuildPending) {
					m.recordBuildSuccess(Inbound, nil, 0)
					transferred = true
					build.attempt.finish()
					m.notifyBuildEvent()
				}
				return 0, poolErr
			}
		}
		transferred = true
		build.attempt.finish()
		m.recordBuildSuccess(Inbound, nil, 0)
		if m.metrics != nil {
			m.metrics.IncTunnelBuilds()
			m.metrics.IncTunnelBuildSuccesses()
			m.metrics.IncTunnelBuildSuccess(m.metricOwner(), observability.TunnelDirectionInbound)
		}
		m.notifyBuildEvent()
		return 0, nil
	}
	carrierEndpoint := build.CarrierEndpoint
	if build.OutboundTunnelID != 0 && carrierEndpoint == (foundation.Hash{}) && m.pool != nil {
		if carrier, ok := m.pool.Get(build.OutboundTunnelID, now); ok && carrier.Direction == Outbound && carrier.HopCount != 0 {
			carrierEndpoint = carrier.Hops[carrier.HopCount-1]
		}
	}
	if build.OutboundTunnelID != 0 && carrierEndpoint == (foundation.Hash{}) {
		return 0, ErrBuildConfig
	}
	startInboundRejected := build.CircuitID == 0 || build.CircuitID == build.OutboundTunnelID || m.local == (foundation.Hash{}) || m.localDelivery == nil || build.ExpiresAt <= now || len(build.Hops) < 1
	if !startInboundRejected {
		startInboundRejected = len(build.Hops) >= foundation.I2NPMaxVariableBuildRecords
	}
	if startInboundRejected {
		return 0, ErrBuildConfig
	}
	if err := validateShortBuildHops(build.Hops); err != nil {
		return 0, err
	}
	for index, hop := range build.Hops {
		if !validShortBuildOptions(hop.Options, index == 0) || !m.validHopStaticKey(hop) {
			return 0, ErrBuildConfig
		}
	}
	var carrier dataplane.TunnelCircuitInfo
	if build.OutboundTunnelID != 0 {
		var exists bool
		carrier, exists = m.runtime.InspectCircuit(build.OutboundTunnelID)
		if !exists {
			return 0, dataplane.TunnelErrCircuitNotFound
		}
		if m.pool != nil && carrier.Owner != m.pool.Owner() {
			return 0, ErrPoolOwner
		}
		m.noteSessionSetup(build.attempt, carrier.FirstHop)
		if err := m.ensureBuildSession(ctx, carrier.FirstHop, build.Hops, "inbound", "carrier"); err != nil {
			return 0, err
		}
	}
	if build.OutboundTunnelID == 0 {
		m.noteSessionSetup(build.attempt, build.Hops[0].Router, build.Hops[len(build.Hops)-1].Router)
		if err := m.ensureBootstrapSessions(ctx, build.Hops); err != nil {
			return 0, err
		}
	}
	hopCount := len(build.Hops)
	var messageIDStorage [foundation.I2NPMaxVariableBuildRecords + 1]uint32
	messageIDs := messageIDStorage[:hopCount+1]
	for index := range messageIDs {
		id, err := m.uniqueMessageID(messageIDs[:index])
		if err != nil {
			return 0, err
		}
		messageIDs[index] = id
	}
	recordCount := max(4, hopCount+1)
	var allPositions [foundation.I2NPMaxVariableBuildRecords]uint8
	if err := m.randomPositionsInto(allPositions[:hopCount+1], recordCount); err != nil {
		return 0, err
	}
	pending := acquirePendingInbound()
	installedInMap := false
	defer func() {
		if !installedInMap {
			releasePendingInbound(pending)
		}
	}()
	pending.hopCount = uint8(hopCount)
	pending.keys = pending.keyStorage[:hopCount]
	pending.positions = pending.positionStorage[:hopCount]
	copy(pending.positions, allPositions[:hopCount])
	fakePosition := allPositions[hopCount]

	payloadLen := 1 + recordCount*ShortBuildRecordSize
	payloadLease, ok := pool.AcquireLease(payloadLen)
	if !ok {
		return 0, ErrBuildConfig
	}
	defer payloadLease.ReleaseSensitive()
	payload, ok := payloadLease.Bytes(payloadLen)
	if !ok {
		return 0, ErrBuildConfig
	}
	payload[0] = byte(recordCount)
	if _, err := io.ReadFull(m.random, payload[1:]); err != nil {
		return 0, err
	}
	fakeOffset := 1 + int(fakePosition)*ShortBuildRecordSize
	fakeRecord := payload[fakeOffset : fakeOffset+ShortBuildRecordSize]
	copy(fakeRecord[:shortBuildPeerSize], m.local[:shortBuildPeerSize])
	var fakeScalar [shortBuildEphemeralSize]byte
	if err := readRandomBytes(m.random, fakeScalar[:]); err != nil {
		clear(fakeScalar[:])
		return 0, err
	}
	var fakePrivate cryptography.X25519PrivateKey
	err := cryptography.InitX25519PrivateKey(&fakePrivate, fakeScalar[:])
	clear(fakeScalar[:])
	if err != nil {
		return 0, err
	}
	var fakePublic [shortBuildEphemeralSize]byte
	err = fakePrivate.PublicKey(&fakePublic)
	fakePrivate.ReleaseSensitive()
	if err != nil {
		return 0, err
	}
	copy(fakeRecord[shortBuildPeerSize:shortBuildCipherOffset], fakePublic[:])
	var originalFake [ShortBuildRecordSize]byte
	copy(originalFake[:], fakeRecord)
	fakeHash := sha256.Sum256(originalFake[:])
	for index, hop := range build.Hops {
		nextRouter, nextTunnel := m.local, build.CircuitID
		if index+1 < hopCount {
			nextRouter, nextTunnel = build.Hops[index+1].Router, build.Hops[index+1].ReceiveTunnelID
		}
		request := ShortBuildRequest{
			ReceiveTunnelID: hop.ReceiveTunnelID,
			NextTunnelID:    nextTunnel,
			NextRouter:      nextRouter,
			Gateway:         index == 0,
			RequestMinutes:  uint32(now / 60_000),
			LifetimeSeconds: shortBuildLifetime,
			NextMessageID:   messageIDs[index+1],
		}
		var plaintext [ShortBuildRequestPlainSize]byte
		options, optionsErr := marshalShortBuildOptions(hop.Options)
		if optionsErr != nil {
			clear(originalFake[:])
			return 0, optionsErr
		}
		if err = marshalShortBuildRequest(plaintext[:], request, options, m.random); err != nil {
			clear(originalFake[:])
			return 0, err
		}
		offset := 1 + int(pending.positions[index])*ShortBuildRecordSize
		pending.keys[index], err = encryptShortBuildRequest(payload[offset:offset+ShortBuildRecordSize], hop.Router, hop.StaticKey[:], plaintext[:], m.random)
		clear(plaintext[:])
		if err != nil {
			clear(originalFake[:])
			return 0, err
		}
	}
	if err = PreprocessShortBuildRecords(payload[1:], pending.keys, pending.positions); err != nil {
		clear(originalFake[:])
		return 0, err
	}
	for _, key := range pending.keys[:hopCount-1] {
		if err = TransformShortBuildRecord(fakeRecord, fakeRecord, key.ReplyKey, fakePosition); err != nil {
			clear(originalFake[:])
			return 0, err
		}
	}
	clear(originalFake[:])
	replyID := messageIDs[len(messageIDs)-1]
	pending.build = build
	pending.build.Hops = pending.hopStorage[:hopCount]
	copy(pending.build.Hops, build.Hops)
	pending.replyID = replyID
	pending.recordCount = uint8(recordCount)
	pending.fakePosition = fakePosition
	pending.fakeHash = fakeHash
	pending.startedAt = now
	pending.sentAt.Store(0)
	pending.deadline = build.ExpiresAt
	pending.cancelDeadline = nil

	m.mu.Lock()
	if m.replyIDInUseLocked(replyID) {
		m.mu.Unlock()
		return 0, ErrBuildPending
	}
	m.pendingInbound[replyID] = pending
	installedInMap = true
	transferred = true
	m.mu.Unlock()
	if m.metrics != nil {
		m.metrics.IncTunnelBuilds()
	}
	if m.logger != nil {
		ownerKind, owner := m.logOwner()
		m.logger.Info("tunnel build send", "owner_kind", ownerKind, "owner", owner, "direction", "inbound", "reply_id", replyID, "hop_count", hopCount, "peers", buildPeerDiagnostics(build.Hops), "carrier_tunnel_id", build.OutboundTunnelID)
	}
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: messageIDs[0], Expiration: now + buildMessageLifetime}, Payload: payload}
	if build.OutboundTunnelID == 0 {
		if err = m.sender.Send(ctx, build.Hops[0].Router, message); err != nil {
			m.removeInboundPending(replyID)
			if m.stats != nil {
				m.stats.Record(Inbound, false)
			}
			if m.profiles != nil {
				m.profiles.RecordTransportFailure(build.Hops[0].Router, m.now())
			}
			if m.metrics != nil {
				m.metrics.IncTunnelBuildFailures()
			}
			if m.logger != nil {
				ownerKind, owner := m.logOwner()
				m.logger.Warn("tunnel build send failed", "owner_kind", ownerKind, "owner", owner, "direction", "inbound", "reply_id", replyID, "peer", foundation.EncodeI2PBase64(build.Hops[0].Router[:]), "error", err)
			}
			m.scheduleBuildRetry()
			return 0, err
		}
		sentAt := m.now()
		if m.profiles != nil {
			m.profiles.RecordTransportSuccess(build.Hops[0].Router, sentAt)
		}
		m.armInboundDeadline(replyID, sentAt)
		return replyID, nil
	}
	frameMessage := message
	if carrierEndpoint != build.Hops[0].Router {
		encLen := 32 + 7 + 3 + 10 + message.EncodedLen() + 16
		encLease, encOK := pool.AcquireLease(encLen)
		if !encOK {
			m.removeInboundPending(replyID)
			return 0, ErrBuildConfig
		}
		defer encLease.ReleaseSensitive()
		encrypted, encOK := encLease.Bytes(encLen)
		if !encOK {
			m.removeInboundPending(replyID)
			return 0, ErrBuildConfig
		}
		sealed, wrapErr := dataplane.GarlicECIESSealRouterMessage(encrypted, build.Hops[0].StaticKey[:], message, now, m.random)
		if wrapErr != nil {
			m.removeInboundPending(replyID)
			return 0, wrapErr
		}
		garlicLen := 4 + len(sealed)
		garlicLease, garlicOK := pool.AcquireLease(garlicLen)
		if !garlicOK {
			m.removeInboundPending(replyID)
			return 0, ErrBuildConfig
		}
		defer garlicLease.ReleaseSensitive()
		garlicPayload, garlicOK := garlicLease.Bytes(garlicLen)
		if !garlicOK {
			m.removeInboundPending(replyID)
			return 0, ErrBuildConfig
		}
		binary.BigEndian.PutUint32(garlicPayload[:4], uint32(len(sealed)))
		copy(garlicPayload[4:], sealed)
		frameMessage = foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: messageIDs[0] ^ replyID, Expiration: now + buildMessageLifetime}, Payload: garlicPayload}
	}
	frameLen := frameMessage.EncodedLen()
	frameLease, frameOK := pool.AcquireLease(frameLen)
	if !frameOK {
		m.removeInboundPending(replyID)
		return 0, ErrBuildConfig
	}
	defer frameLease.ReleaseSensitive()
	frame, frameOK := frameLease.Bytes(frameLen)
	if !frameOK {
		m.removeInboundPending(replyID)
		return 0, ErrBuildConfig
	}
	if _, err = frameMessage.MarshalTo(frame); err != nil {
		m.removeInboundPending(replyID)
		return 0, err
	}
	if err = m.runtime.SendBlockPrepared(ctx, carrier.Token, dataplane.TunnelBlock{Delivery: dataplane.TunnelDeliveryRouter, Gateway: build.Hops[0].Router, Last: true, Data: frame}); err != nil {
		m.removeInboundPending(replyID)
		if m.stats != nil {
			m.stats.Record(Inbound, false)
		}
		m.scheduleBuildRetry()
		return 0, err
	}
	sentAt := m.now()
	if m.logger != nil {
		m.logger.Debug("tunnel build sent", "direction", "inbound", "reply_id", replyID, "phase", "outbound_carrier")
	}
	m.armInboundDeadline(replyID, sentAt)
	return replyID, nil
}

// HandleInboundReply claims only a creator-side inbound short-build reply.
// ErrBuildPending means this manager does not own the reply ID; callers may
// safely continue to another destination manager or transit handling.
func (m *BuildManager) HandleInboundReply(message foundation.I2NPMessage) error {
	if m == nil {
		return ErrBuildPending
	}
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	if m.isReleased() {
		return ErrBuildPending
	}
	if message.Header.Type != foundation.I2NPShortTunnelBuild || !m.hasInboundPending(message.Header.ID) {
		return ErrBuildPending
	}
	return m.handleInboundReply(message)
}

// SessionEnsurer ensures an authenticated session with a peer router.
type SessionEnsurer interface {
	EnsureSession(context.Context, foundation.Hash) error
}

type sessionReporter interface {
	HasSession(foundation.Hash) bool
}

// noteSessionSetup tells the maintenance pass that owns attempt that the
// attempt must wait for a new transport session to one of peers.
func (m *BuildManager) noteSessionSetup(attempt *creatorAttempt, peers ...foundation.Hash) {
	if attempt == nil || attempt.sessionSetup == nil {
		return
	}
	sessions, ok := m.sender.(sessionReporter)
	if !ok {
		return
	}
	for _, peer := range peers {
		if !sessions.HasSession(peer) {
			attempt.sessionSetup()
			return
		}
	}
}

// HandleBuildContext processes a creator reply or an authenticated transit
// request. A zero BuildSource denotes delivery through a local tunnel.
func (m *BuildManager) HandleBuildContext(ctx context.Context, source BuildSource, message foundation.I2NPMessage) error {
	if m == nil {
		return ErrBuildConfig
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	defer func() {
		stop()
		cancel()
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	if m.isReleased() {
		return ErrBuildConfig
	}
	switch message.Header.Type {
	case foundation.I2NPShortTunnelBuild:
		if m.hasInboundPending(message.Header.ID) {
			return m.handleInboundReply(message)
		}
		return m.handleTransit(ctx, source, message)
	case foundation.I2NPVariableTunnelBuild:
		return m.handleVariableTransit(ctx, source, message)
	default:
		return ErrBuildConfig
	}
}

func (m *BuildManager) handleInboundReply(message foundation.I2NPMessage) error {
	pending := m.takeInboundPending(message.Header.ID)
	if pending == nil {
		return ErrBuildPending
	}
	defer releasePendingInbound(pending)
	defer m.notifyBuildEvent()
	defer pending.build.attempt.finish()
	success := false
	defer func() {
		if !success {
			if m.stats != nil {
				m.stats.Record(Inbound, false)
			}
			if m.metrics != nil {
				m.metrics.IncTunnelBuildFailures()
			}
		}
	}()
	records, err := foundation.I2NPParseBuildRecords(foundation.I2NPShortTunnelBuild, message.Payload)
	if err != nil {
		return err
	}
	now := m.now()
	if pending.deadline <= now || records.Count != pending.recordCount {
		return ErrBuildPending
	}
	fake := records.Records[int(pending.fakePosition)*ShortBuildRecordSize : (int(pending.fakePosition)+1)*ShortBuildRecordSize]
	var verifiedFake [ShortBuildRecordSize]byte
	copy(verifiedFake[:], fake)
	if err = TransformShortBuildRecord(verifiedFake[:], verifiedFake[:], pending.keys[len(pending.keys)-1].ReplyKey, pending.fakePosition); err != nil {
		clear(verifiedFake[:])
		return err
	}
	actualFakeHash := sha256.Sum256(verifiedFake[:])
	clear(verifiedFake[:])
	if subtle.ConstantTimeCompare(actualFakeHash[:], pending.fakeHash[:]) != 1 {
		return ErrBuildFakeRecord
	}
	if len(pending.keys) > foundation.I2NPMaxVariableBuildRecords {
		return ErrShortBuildRecord
	}
	var replyBuf [foundation.I2NPMaxVariableBuildRecords * ShortBuildReplyPlainSize]byte
	replies := replyBuf[:len(pending.keys)*ShortBuildReplyPlainSize]
	defer clear(replies)
	if err = OpenShortBuildReplies(records.Records, pending.keys, pending.positions, replies); err != nil {
		return err
	}
	for hop := range pending.keys {
		if replies[(hop+1)*ShortBuildReplyPlainSize-1] != 0 {
			m.recordBuildPeer(pending.build.Hops[hop].Router, false, 0, now)
			return ErrBuildRejected
		}
	}
	transforms := make([]dataplane.TunnelLayerCipher, len(pending.keys))
	for hop := range pending.keys {
		key := pending.keys[len(pending.keys)-1-hop]
		transforms[hop], err = dataplane.TunnelNewLayerDecryptor(key.LayerKey[:], key.IVKey[:])
		if err != nil {
			return err
		}
	}
	owner := foundation.Hash{}
	if m.pool != nil {
		owner = m.pool.Owner()
	}
	circuit := dataplane.TunnelInboundCircuit{ID: pending.build.CircuitID, Owner: owner, Transforms: transforms, Endpoint: dataplane.TunnelNewEndpoint(256, 0), Local: m.inboundLocalDelivery, ExpiresAt: pending.build.ExpiresAt}
	entry := Entry{
		ID: circuit.ID, Direction: Inbound, Expires: circuit.ExpiresAt, Owner: owner,
		Gateway: pending.build.Hops[0].Router, GatewayTunnelID: pending.build.Hops[0].ReceiveTunnelID,
		LatencyMicros: m.measuredBuildLatencyMicros(pending.build.Hops, pending.startedAt, pending.sentAt.Load(), now),
	}
	setEntryHops(&entry, pending.build.Hops)
	entry.Circuit, err = m.runtime.RegisterInbound(circuit)
	if err != nil {
		return err
	}
	if m.pool != nil {
		_, _, poolErr := m.installCreatorEntry(entry, pending.build.attempt, pending.build.retireID, now)
		if poolErr != nil {
			m.runtime.RemoveCircuit(entry.Circuit)
			if errors.Is(poolErr, ErrBuildPending) {
				m.recordBuildSuccess(Inbound, pending.build.Hops, now-pending.startedAt)
				success = true
				if m.metrics != nil {
					m.metrics.IncTunnelBuildSuccesses()
					m.metrics.IncTunnelBuildSuccess(m.metricOwner(), observability.TunnelDirectionInbound)
				}
			}
			return poolErr
		}
	}
	m.recordBuildSuccess(Inbound, pending.build.Hops, now-pending.startedAt)
	success = true
	if m.metrics != nil {
		m.metrics.IncTunnelBuildSuccesses()
		m.metrics.IncTunnelBuildSuccess(m.metricOwner(), observability.TunnelDirectionInbound)
	}
	if m.logger != nil {
		ownerKind, owner := m.logOwner()
		m.logger.Info("tunnel build reply authenticated", "owner_kind", ownerKind, "owner", owner, "direction", "inbound", "reply_id", message.Header.ID, "latency_ms", now-pending.startedAt, "hop_count", len(pending.build.Hops))
	}
	return nil
}

func (m *BuildManager) inboundLocalDelivery(message foundation.I2NPMessage) error {
	if message.Header.Type == foundation.I2NPOutboundTunnelBuildReply {
		if err := m.HandleReply(message); !errors.Is(err, ErrBuildPending) {
			return err
		}
	}
	if m.localDelivery == nil {
		return nil
	}
	return m.localDelivery(message)
}

// +checklocksexclude:m.mu
func (m *BuildManager) hasInboundPending(id uint32) bool {
	m.mu.Lock()
	_, active := m.pendingInbound[id]
	recent, late := m.recent[id]
	m.mu.Unlock()
	return active || late && recent.inbound != nil
}

// +checklocksread:m.lifecycleMu
func (m *BuildManager) handleTransit(ctx context.Context, source BuildSource, message foundation.I2NPMessage) (result error) {
	if m.local == (foundation.Hash{}) || m.staticKey == nil {
		return ErrBuildConfig
	}
	records, err := foundation.I2NPParseBuildRecords(foundation.I2NPShortTunnelBuild, message.Payload)
	if err != nil {
		return err
	}
	now := m.now()
	var plaintext [ShortBuildRequestPlainSize]byte
	defer clear(plaintext[:])
	slot := -1
	for index := range records.Count {
		offset := int(index) * ShortBuildRecordSize
		record := records.Records[offset : offset+ShortBuildRecordSize]
		if subtle.ConstantTimeCompare(record[:shortBuildPeerSize], m.local[:shortBuildPeerSize]) == 1 {
			if slot >= 0 {
				clear(plaintext[:])
				return ErrBuildTransit
			}
			slot = int(index)
		}
	}
	if slot < 0 {
		return ErrBuildTransit
	}
	record := records.Records[slot*ShortBuildRecordSize : (slot+1)*ShortBuildRecordSize]
	replayHash := sha256.Sum256(record)
	_, keys, err := decryptShortBuildRequestWithKey(plaintext[:], record, m.local, m.staticKey)
	if err != nil {
		clear(plaintext[:])
		return err
	}
	request, err := ParseShortBuildRequest(plaintext[:])
	if err != nil {
		return err
	}
	defer clearBuildKey(&keys)
	if !m.validTransitRequest(request, keys, now, source) {
		return ErrBuildRejected
	}
	if source.Direct && source.Router != (foundation.Hash{}) && m.profiles != nil {
		m.profiles.RecordTransportSuccess(source.Router, now)
	}
	if !m.reserveTransit(message.Header.ID, replayHash, source.Router, shortBuildReplayDeadline(request), now) {
		return ErrBuildTransit
	}
	if _, exists := m.runtime.InspectCircuit(request.ReceiveTunnelID); exists {
		m.releaseTransit(message.Header.ID, replayHash)
		return ErrBuildRejected
	}
	options := request.Bandwidth
	needsBandwidth := options.Minimum != 0 || options.Requested != 0
	available := uint32(0)
	if needsBandwidth && m.bandwidth != nil {
		available = m.bandwidth(request)
	}
	accept := !needsBandwidth || available != 0 && available >= options.Minimum
	if accept && m.admit != nil {
		accept = m.admit(request)
	}
	participating := accept && m.reserveParticipating(request.ReceiveTunnelID, now+uint64(request.LifetimeSeconds)*1_000)
	accept = participating
	var installed dataplane.TunnelCircuitToken
	defer func() {
		if result != nil {
			m.runtime.RemoveCircuit(installed)
			if participating {
				m.releaseParticipating(request.ReceiveTunnelID)
			}
		}
	}()
	if accept {
		installed, err = m.installTransitCircuit(request, keys, now)
		accept = err == nil
		if !accept {
			m.releaseParticipating(request.ReceiveTunnelID)
			participating = false
		}
	}
	if !accept && m.dropRejectedTransit {
		return ErrBuildRejected
	}
	replyCode := byte(30)
	if accept {
		replyCode = 0
	}
	if err = sealBuildReply(record, keys, uint8(slot), m.random, replyCode, available, accept && needsBandwidth); err != nil {
		return err
	}
	for index := range records.Count {
		if int(index) == slot {
			continue
		}
		offset := int(index) * ShortBuildRecordSize
		other := records.Records[offset : offset+ShortBuildRecordSize]
		if err = TransformShortBuildRecord(other, other, keys.ReplyKey, uint8(index)); err != nil {
			return err
		}
	}
	if request.Endpoint {
		// The ECIES wrapper requires derived garlic material only for a remote
		// reply gateway. Java I2P and i2pd both allow the matching local
		// gateway to receive the unwrapped reply through local Service.
		canReply := m.replySender != nil && request.NextRouter != (foundation.Hash{}) && request.NextTunnelID != 0 && (request.NextRouter == m.local || keys.HasGarlicKeys)
		if !canReply {
			return ErrBuildRejected
		}
		reply := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPOutboundTunnelBuildReply, ID: request.NextMessageID, Expiration: saturatingDeadline(now, nextHopSendTimeout)}, Payload: message.Payload}
		key := dataplane.GarlicReplyKey{Key: keys.GarlicKey, Tag: keys.GarlicTag, ExpiresAt: saturatingDeadline(now, nextHopSendTimeout)}
		if err = m.replySender.SendBuildReply(ctx, request.NextRouter, request.NextTunnelID, key, reply); err != nil {
			if m.profiles != nil && request.NextRouter != m.local && !errors.Is(err, context.Canceled) {
				m.profiles.RecordTransportFailure(request.NextRouter, m.now())
			}
			return err
		}
		if !accept {
			return ErrBuildRejected
		}
		return nil
	}
	forward := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: request.NextMessageID, Expiration: saturatingDeadline(now, nextHopSendTimeout)}, Payload: message.Payload}
	if err = m.sender.Send(ctx, request.NextRouter, forward); err != nil {
		if m.profiles != nil && request.NextRouter != m.local && !errors.Is(err, context.Canceled) {
			m.profiles.RecordTransportFailure(request.NextRouter, m.now())
		}
		return err
	}
	if !accept {
		return ErrBuildRejected
	}
	return nil
}

func (m *BuildManager) validTransitRequest(request ShortBuildRequest, keys ShortBuildKeys, now uint64, source BuildSource) bool {
	requestTime := uint64(request.RequestMinutes) * 60_000
	roundedNow := now - now%60_000
	validTransitRequestRejected := !source.Direct || source.Router == (foundation.Hash{}) || source.Router == m.local
	if !validTransitRequestRejected {
		validTransitRequestRejected = !request.Gateway && !request.Endpoint && request.NextRouter == source.Router
	}
	if validTransitRequestRejected {
		return false
	}
	validTransitRequestRejected = request.LifetimeSeconds != shortBuildLifetime || request.ReceiveTunnelID == 0 || request.NextTunnelID == 0 || request.NextMessageID == 0 || request.NextRouter == (foundation.Hash{}) || !request.Endpoint && request.NextRouter == m.local
	if !validTransitRequestRejected {
		validTransitRequestRejected = request.ReceiveTunnelID == request.NextTunnelID
	}
	if validTransitRequestRejected {
		return false
	}
	if requestTime > roundedNow+shortBuildFutureSkew || requestTime+shortBuildPastSkew < roundedNow {
		return false
	}
	if !validShortBuildOptions(request.Bandwidth, request.Gateway) {
		return false
	}
	return !request.Endpoint || m.replySender != nil && m.transitLocalDelivery != nil && keys.HasGarlicKeys
}

func (m *BuildManager) installTransitCircuit(request ShortBuildRequest, keys ShortBuildKeys, now uint64) (dataplane.TunnelCircuitToken, error) {
	expiresAt := now + uint64(request.LifetimeSeconds)*1_000
	if expiresAt < now {
		return dataplane.TunnelCircuitToken{}, ErrBuildTransit
	}
	if request.Gateway {
		encryptor, err := dataplane.TunnelNewLayerEncryptor(keys.LayerKey[:], keys.IVKey[:])
		if err != nil {
			return dataplane.TunnelCircuitToken{}, err
		}
		return m.runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{
			ID: request.ReceiveTunnelID, FirstHop: request.NextRouter, NextTunnelID: request.NextTunnelID,
			Transforms: []dataplane.TunnelLayerCipher{encryptor}, ExpiresAt: expiresAt, Participating: true,
		})
	}
	encryptor, err := dataplane.TunnelNewLayerEncryptor(keys.LayerKey[:], keys.IVKey[:])
	if err != nil {
		return dataplane.TunnelCircuitToken{}, err
	}
	circuit := dataplane.TunnelInboundCircuit{ID: request.ReceiveTunnelID, Transforms: []dataplane.TunnelLayerCipher{encryptor}, ExpiresAt: expiresAt, Participating: true}
	if request.Endpoint {
		// OBEP terminates the outbound tunnel and delivers decrypted blocks.
		circuit.Endpoint = dataplane.TunnelNewEndpoint(256, 0)
		circuit.Local = m.transitLocalDelivery
	} else {
		// Intermediate hops peel one layer and forward.
		circuit.Forward = &dataplane.TunnelForward{Peer: request.NextRouter, TunnelID: request.NextTunnelID}
	}
	return m.runtime.RegisterInbound(circuit)
}

// shortBuildReplayDeadline returns the first time validTransitRequest rejects
// request because of its timestamp, so a replayed record is caught for as long
// as it could otherwise be accepted.
func shortBuildReplayDeadline(request ShortBuildRequest) uint64 {
	return uint64(request.RequestMinutes)*60_000 + shortBuildPastSkew + 60_000
}

// reserveTransit records a transit build message ID and record hash for replay
// detection. The replay table has its own global and per-previous-hop bounds;
// it does not limit how many tunnels this router participates in.
//
// +checklocksexclude:m.mu
func (m *BuildManager) reserveTransit(id uint32, recordHash [32]byte, source foundation.Hash, deadline, now uint64) bool {
	if id == 0 || deadline <= now {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now >= m.transitSweepAt {
		m.sweepTransitLocked(now)
		m.transitSweepAt = now + transitSweepInterval
	}
	if _, exists := m.transit[id]; exists {
		return false
	}
	if _, exists := m.transitRecords[recordHash]; exists {
		return false
	}
	if len(m.transitRecords) >= transitReplayCapacity || m.transitSources[source] >= transitReplayPerSource {
		return false
	}
	m.transit[id] = now + buildMessageLifetime
	m.transitRecords[recordHash] = transitReplayRecord{deadline: deadline, source: source}
	m.transitSources[source]++
	return true
}

// +checklocksexclude:m.mu
func (m *BuildManager) releaseTransit(id uint32, recordHash [32]byte) {
	m.mu.Lock()
	delete(m.transit, id)
	m.dropTransitRecordLocked(recordHash)
	m.mu.Unlock()
}

// +checklocks:m.mu
func (m *BuildManager) dropTransitRecordLocked(recordHash [32]byte) {
	record, exists := m.transitRecords[recordHash]
	if !exists {
		return
	}
	delete(m.transitRecords, recordHash)
	if count := m.transitSources[record.source] - 1; count > 0 {
		m.transitSources[record.source] = count
	} else {
		delete(m.transitSources, record.source)
	}
}

// +checklocks:m.mu
func (m *BuildManager) sweepTransitLocked(now uint64) {
	for id, deadline := range m.transit {
		if deadline <= now {
			delete(m.transit, id)
		}
	}
	for hash, record := range m.transitRecords {
		if record.deadline <= now {
			m.dropTransitRecordLocked(hash)
		}
	}
	for id, expiresAt := range m.participating {
		if expiresAt <= now {
			delete(m.participating, id)
		}
	}
}

// SetDraining stops admitting new participating transit tunnels when true while
// allowing existing participating tunnels to run until their natural expiry.
//
// +checklocksexclude:m.mu
func (m *BuildManager) SetDraining(draining bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.draining = draining
	m.mu.Unlock()
}

// Draining reports whether new participating transit builds are being rejected
// for graceful shutdown.
//
// +checklocksexclude:m.mu
func (m *BuildManager) Draining() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	draining := m.draining
	m.mu.Unlock()
	return draining
}

// ActiveParticipatingCount prunes expired participating transit tunnels as of
// now (Unix milliseconds) and returns the number still active.
//
// +checklocksexclude:m.mu
func (m *BuildManager) ActiveParticipatingCount(now uint64) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	for id, expiresAt := range m.participating {
		if expiresAt <= now {
			delete(m.participating, id)
		}
	}
	count := len(m.participating)
	m.mu.Unlock()
	return count
}

// reserveParticipating admits one installed transit tunnel against the
// participating-tunnel limit until expiresAt.
//
// +checklocksexclude:m.mu
func (m *BuildManager) reserveParticipating(id uint32, expiresAt uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.draining {
		return false
	}
	if _, exists := m.participating[id]; exists || len(m.participating) >= m.maxParticipating {
		return false
	}
	m.participating[id] = expiresAt
	return true
}

// +checklocksexclude:m.mu
func (m *BuildManager) releaseParticipating(id uint32) {
	m.mu.Lock()
	delete(m.participating, id)
	m.mu.Unlock()
}

func sealBuildReply(record []byte, keys ShortBuildKeys, slot uint8, random io.Reader, code byte, bandwidth uint32, includeBandwidth bool) error {
	var reply [ShortBuildReplyPlainSize]byte
	optionsLen := 2
	if includeBandwidth {
		var value [10]byte
		digits := strconv.AppendUint(value[:0], uint64(bandwidth), 10)
		n, err := foundation.MarshalMappingTo(reply[:], []foundation.MappingEntry{{Key: []byte("b"), Value: digits}})
		if err != nil {
			return err
		}
		optionsLen = n
	}
	if err := readRandomBytes(random, reply[optionsLen:len(reply)-1]); err != nil {
		clear(reply[:])
		return err
	}
	reply[len(reply)-1] = code
	_, err := SealShortBuildReply(record, reply[:], keys, slot)
	clear(reply[:])
	return err
}

// HandleReply authenticates all hop replies and installs the outbound circuit.
func (m *BuildManager) HandleReply(message foundation.I2NPMessage) error {
	if message.Header.Type == foundation.I2NPVariableTunnelBuildReply {
		return m.HandleVariableReply(message)
	}
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	if m.isReleased() {
		return ErrBuildPending
	}
	if message.Header.Type != foundation.I2NPOutboundTunnelBuildReply {
		return ErrBuildConfig
	}
	pending := m.takePending(message.Header.ID)
	if pending == nil {
		return ErrBuildPending
	}
	defer releasePendingOutbound(pending)
	if m.logger != nil {
		ownerKind, owner := m.logOwner()
		m.logger.Info("tunnel build reply stage", "stage", "creator_received", "owner_kind", ownerKind, "owner", owner, "direction", "outbound", "reply_id", message.Header.ID, "late", pending.timedOut)
	}
	defer m.notifyBuildEvent()
	defer pending.build.attempt.finish()
	m.replyKeys.RemoveGarlicReplyKey(pending.replyTag)
	success := false
	defer func() {
		if !success {
			if m.stats != nil {
				m.stats.Record(Outbound, false)
			}
			if m.metrics != nil {
				m.metrics.IncTunnelBuildFailures()
			}
		}
	}()
	records, err := foundation.I2NPParseBuildRecords(message.Header.Type, message.Payload)
	if err != nil {
		return err
	}
	now := m.now()
	if pending.deadline <= now || records.Count != pending.recordCount {
		return ErrBuildPending
	}
	if len(pending.keys) > foundation.I2NPMaxVariableBuildRecords {
		return ErrShortBuildRecord
	}
	var replyBuf [foundation.I2NPMaxVariableBuildRecords * ShortBuildReplyPlainSize]byte
	replies := replyBuf[:len(pending.keys)*ShortBuildReplyPlainSize]
	defer clear(replies)
	if err = OpenShortBuildReplies(records.Records, pending.keys, pending.positions, replies); err != nil {
		return err
	}
	if pending.build.ReplyTunnelID != 0 {
		m.clearReplyTimeouts(pending.build.ReplyTunnelID)
	}
	for hop := range pending.keys {
		if replies[(hop+1)*ShortBuildReplyPlainSize-1] != 0 {
			m.recordBuildPeer(pending.build.Hops[hop].Router, false, 0, now)
			return ErrBuildRejected
		}
	}
	transforms := make([]dataplane.TunnelLayerCipher, len(pending.keys))
	for hop := range pending.keys {
		key := pending.keys[len(pending.keys)-1-hop]
		transforms[hop], err = dataplane.TunnelNewLayerDecryptor(key.LayerKey[:], key.IVKey[:])
		if err != nil {
			return err
		}
	}
	owner := foundation.Hash{}
	if m.pool != nil {
		owner = m.pool.Owner()
	}
	circuit := dataplane.TunnelOutboundCircuit{
		ID: pending.build.CircuitID, Owner: owner, FirstHop: pending.build.Hops[0].Router,
		NextTunnelID: pending.build.Hops[0].ReceiveTunnelID, Transforms: transforms,
		ExpiresAt: pending.build.ExpiresAt,
	}
	entry := Entry{
		ID: circuit.ID, Direction: Outbound, Expires: circuit.ExpiresAt, Owner: owner,
		LatencyMicros: m.measuredBuildLatencyMicros(pending.build.Hops, pending.startedAt, pending.sentAt.Load(), now),
	}
	setEntryHops(&entry, pending.build.Hops)
	entry.Circuit, err = m.runtime.RegisterOutbound(circuit)
	if err != nil {
		return err
	}
	if m.pool != nil {
		_, _, poolErr := m.installCreatorEntry(entry, pending.build.attempt, pending.build.retireID, now)
		if poolErr != nil {
			m.runtime.RemoveCircuit(entry.Circuit)
			if errors.Is(poolErr, ErrBuildPending) {
				m.recordBuildSuccess(Outbound, pending.build.Hops, now-pending.startedAt)
				success = true
				if m.metrics != nil {
					m.metrics.IncTunnelBuildSuccesses()
					m.metrics.IncTunnelBuildSuccess(m.metricOwner(), observability.TunnelDirectionOutbound)
				}
			}
			return poolErr
		}
	}
	m.recordBuildSuccess(Outbound, pending.build.Hops, now-pending.startedAt)
	success = true
	if m.metrics != nil {
		m.metrics.IncTunnelBuildSuccesses()
		m.metrics.IncTunnelBuildSuccess(m.metricOwner(), observability.TunnelDirectionOutbound)
	}
	if m.logger != nil {
		ownerKind, owner := m.logOwner()
		m.logger.Info("tunnel build reply stage", "stage", "creator_authenticated", "owner_kind", ownerKind, "owner", owner, "direction", "outbound", "reply_id", message.Header.ID, "late", pending.timedOut, "latency_ms", now-pending.startedAt, "hop_count", len(pending.build.Hops))
	}
	return nil
}

func (m *BuildManager) Expire(nowMillis uint64) int {
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	return m.expireUnderLifecycleLock(nowMillis, false, 0)
}

// +checklocksread:m.lifecycleMu
func (m *BuildManager) expireUnderLifecycleLock(nowMillis uint64, fromTimer bool, firedGen uint64) int {
	m.mu.Lock()
	if m.released {
		m.mu.Unlock()
		return 0
	}
	if fromTimer && m.schedule == nil && m.deadlineGen == firedGen {
		m.deadlineArmed = false
	}
	for claim := range m.claims {
		if claim.done && claim.retire.Expires <= nowMillis {
			delete(m.claims, claim)
		}
	}
	var (
		expiredOutbound []expiredBuildSummary
		expiredInbound  []expiredBuildSummary
		expiredVariable []expiredBuildSummary
		expiredRecent   []recentCreatorBuild
		cancels         []func()
		graceSchedules  []recentCreatorBuild
	)
	for id, recent := range m.recent {
		if recent.deadline <= nowMillis {
			delete(m.recent, id)
			m.finishRecentCreatorLocked(recent)
			if cancel := takeRecentCancelDeadline(recent); cancel != nil {
				cancels = append(cancels, cancel)
			}
			expiredRecent = append(expiredRecent, recent)
		}
	}
	for id, pending := range m.pending {
		if pending.deadline <= nowMillis {
			delete(m.pending, id)
			m.timeoutCreatorLocked(pending.build.attempt)
			pending.timedOut = true
			hopCount, hops := summarizeShortHops(pending.build.Hops)
			summary := expiredBuildSummary{
				replyID:       pending.replyID,
				replyRouter:   pending.build.ReplyRouter,
				replyTunnelID: pending.build.ReplyTunnelID,
				hopCount:      hopCount,
				hops:          hops,
			}
			if pending.build.ReplyTunnelID != 0 && pending.build.ReplyRouter != (foundation.Hash{}) && pending.build.ReplyRouter != m.local {
				if len(m.replyTimeouts) >= maxTrackedReplyTimeouts {
					clear(m.replyTimeouts)
				}
				count := m.replyTimeouts[pending.build.ReplyTunnelID] + 1
				if count >= replyTunnelTimeoutThreshold {
					delete(m.replyTimeouts, pending.build.ReplyTunnelID)
					summary.retireReplyTunnel = true
				} else {
					m.replyTimeouts[pending.build.ReplyTunnelID] = count
				}
			}
			graceDeadline := saturatingDeadline(pending.deadline, buildReplyGracePeriod)
			pending.deadline = graceDeadline
			if pending.cancelDeadline != nil {
				cancels = append(cancels, pending.cancelDeadline)
				pending.cancelDeadline = nil
			}
			recent := recentCreatorBuild{replyID: id, deadline: graceDeadline, outbound: pending}
			if graceDeadline <= nowMillis {
				m.finishRecentCreatorLocked(recent)
				expiredRecent = append(expiredRecent, recent)
			} else {
				if m.schedule != nil {
					graceSchedules = append(graceSchedules, recent)
				}
				m.recent[id] = recent
			}
			expiredOutbound = append(expiredOutbound, summary)
		}
	}
	for id, pending := range m.pendingInbound {
		if pending.deadline <= nowMillis {
			delete(m.pendingInbound, id)
			m.timeoutCreatorLocked(pending.build.attempt)
			hopCount, hops := summarizeShortHops(pending.build.Hops)
			summary := expiredBuildSummary{
				replyID:  pending.replyID,
				hopCount: hopCount,
				hops:     hops,
			}
			graceDeadline := saturatingDeadline(pending.deadline, buildReplyGracePeriod)
			pending.deadline = graceDeadline
			if pending.cancelDeadline != nil {
				cancels = append(cancels, pending.cancelDeadline)
				pending.cancelDeadline = nil
			}
			recent := recentCreatorBuild{replyID: id, deadline: graceDeadline, inbound: pending}
			if graceDeadline <= nowMillis {
				m.finishRecentCreatorLocked(recent)
				expiredRecent = append(expiredRecent, recent)
			} else {
				if m.schedule != nil {
					graceSchedules = append(graceSchedules, recent)
				}
				m.recent[id] = recent
			}
			expiredInbound = append(expiredInbound, summary)
		}
	}
	for id, pending := range m.pendingVariable {
		if pending.deadline <= nowMillis {
			delete(m.pendingVariable, id)
			m.timeoutCreatorLocked(pending.build.attempt)
			hopCount, hops := summarizeVariableHops(pending.build.Hops)
			summary := expiredBuildSummary{
				replyID:  pending.replyID,
				hopCount: hopCount,
				hops:     hops,
			}
			graceDeadline := saturatingDeadline(pending.deadline, buildReplyGracePeriod)
			pending.deadline = graceDeadline
			if pending.cancelDeadline != nil {
				cancels = append(cancels, pending.cancelDeadline)
				pending.cancelDeadline = nil
			}
			recent := recentCreatorBuild{replyID: id, deadline: graceDeadline, variable: pending}
			if graceDeadline <= nowMillis {
				m.finishRecentCreatorLocked(recent)
				expiredRecent = append(expiredRecent, recent)
			} else {
				if m.schedule != nil {
					graceSchedules = append(graceSchedules, recent)
				}
				m.recent[id] = recent
			}
			expiredVariable = append(expiredVariable, summary)
		}
	}
	m.sweepTransitLocked(nowMillis)
	m.resyncSharedDeadlineLocked(nowMillis)
	m.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	for _, recent := range graceSchedules {
		cancel := m.scheduleCustomDeadline(nowMillis, recent.deadline)
		m.installRecentCancelDeadline(recent, cancel)
	}

	return m.finishExpiredBuilds(expiredOutbound, expiredInbound, expiredVariable, expiredRecent, nowMillis)
}

func (m *BuildManager) finishExpiredBuilds(expiredOutbound, expiredInbound, expiredVariable []expiredBuildSummary, expiredRecent []recentCreatorBuild, nowMillis uint64) int {
	expiredCount := len(expiredOutbound) + len(expiredInbound) + len(expiredVariable)
	if expiredCount != 0 {
		if m.stats != nil {
			for range len(expiredOutbound) + len(expiredVariable) {
				m.stats.Record(Outbound, false)
			}
			for range len(expiredInbound) {
				m.stats.Record(Inbound, false)
			}
		}
		if m.metrics != nil {
			for range expiredCount {
				m.metrics.IncTunnelBuildFailures()
			}
			m.metrics.AddTunnelBuildTimeouts(m.metricOwner(), observability.TunnelDirectionOutbound, uint64(len(expiredOutbound)+len(expiredVariable)))
			m.metrics.AddTunnelBuildTimeouts(m.metricOwner(), observability.TunnelDirectionInbound, uint64(len(expiredInbound)))
		}
		if m.logger != nil {
			ownerKind, owner := m.logOwner()
			m.logger.Warn("tunnel build reply timeout", "owner_kind", ownerKind, "owner", owner, "outbound", len(expiredOutbound), "inbound", len(expiredInbound), "legacy", len(expiredVariable), "now_ms", nowMillis)
			for _, summary := range expiredOutbound {
				m.logger.Warn("tunnel build reply stage", "stage", "creator_timeout", "owner_kind", ownerKind, "owner", owner, "direction", "outbound", "reply_id", summary.replyID, "reply_router", foundation.EncodeI2PBase64(summary.replyRouter[:]), "reply_tunnel_id", summary.replyTunnelID)
			}
		}
	}
	for _, summary := range expiredOutbound {
		for _, peer := range summary.hops[:summary.hopCount] {
			m.recordBuildPeer(peer, false, 0, nowMillis)
		}
		if summary.retireReplyTunnel {
			m.retireUnresponsiveReplyTunnel(summary.replyRouter, summary.replyTunnelID, nowMillis)
		}
	}
	for _, summary := range expiredInbound {
		for _, peer := range summary.hops[:summary.hopCount] {
			m.recordBuildPeer(peer, false, 0, nowMillis)
		}
	}
	for _, summary := range expiredVariable {
		for _, peer := range summary.hops[:summary.hopCount] {
			m.recordBuildPeer(peer, false, 0, nowMillis)
		}
	}
	for _, recent := range expiredRecent {
		m.clearRecentCreatorBuild(recent)
		if m.logger != nil {
			ownerKind, owner := m.logOwner()
			m.logger.Warn("tunnel build reply stage", "stage", "creator_grace_expired", "owner_kind", ownerKind, "owner", owner, "direction", recent.direction(), "reply_id", recent.replyID)
		}
	}
	if expiredCount != 0 {
		if m.ctx == nil || m.ctx.Err() == nil {
			m.notifyBuildEvent()
		}
	}
	return expiredCount
}

// +checklocksexclude:m.mu
func (m *BuildManager) clearReplyTimeouts(replyTunnelID uint32) {
	m.mu.Lock()
	delete(m.replyTimeouts, replyTunnelID)
	m.mu.Unlock()
}

func (m *BuildManager) retireUnresponsiveReplyTunnel(replyRouter foundation.Hash, replyTunnelID uint32, nowMillis uint64) {
	if m.pool == nil || replyRouter == (foundation.Hash{}) || replyRouter == m.local || replyTunnelID == 0 {
		return
	}
	entry, ok := m.pool.FindInboundByGateway(replyRouter, replyTunnelID, nowMillis)
	if !ok || entry.HopCount == 0 || entry.Gateway == m.local {
		return
	}
	if !m.pool.Remove(entry) {
		return
	}
	m.runtime.RemoveCircuit(entry.Circuit)
	if m.profiles != nil {
		for _, hop := range entry.Hops[:entry.HopCount] {
			if hop != (foundation.Hash{}) {
				m.profiles.Record(hop, Observation{Kind: DeliveryObservation, Success: false, AtMillis: nowMillis})
			}
		}
	}
	if m.logger != nil {
		ownerKind, owner := m.logOwner()
		m.logger.Warn("retired unresponsive inbound reply tunnel", "owner_kind", ownerKind, "owner", owner, "tunnel_id", entry.ID, "reply_router", foundation.EncodeI2PBase64(entry.Gateway[:]), "reply_tunnel_id", entry.GatewayTunnelID)
	}
}

// Pending counts creators preparing requests or awaiting replies, excluding grace.
func (m *BuildManager) Pending() int {
	m.mu.Lock()
	count := m.pendingDirectionLocked(Inbound) + m.pendingDirectionLocked(Outbound)
	m.mu.Unlock()
	return count
}

// PendingDirection includes preflight and cryptographic preparation.
func (m *BuildManager) PendingDirection(direction Direction) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pendingDirectionLocked(direction)
}

// +checklocks:m.mu
func (m *BuildManager) pendingDirectionLocked(direction Direction) int {
	count := 0
	for attempt := range m.creators {
		if attempt.direction == direction {
			count++
		}
	}
	if direction == Inbound {
		for _, pending := range m.pendingInbound {
			if pending.build.attempt == nil {
				count++
			}
		}
	}
	if direction == Outbound {
		for _, pending := range m.pending {
			if pending.build.attempt == nil {
				count++
			}
		}
		for _, pending := range m.pendingVariable {
			if pending.build.attempt == nil {
				count++
			}
		}
	}
	return count
}

// +checklocksread:m.lifecycleMu
func (m *BuildManager) randomPositionsInto(dst []uint8, slots int) error {
	if len(dst) < 1 || len(dst) > slots || slots > foundation.I2NPMaxVariableBuildRecords {
		return ErrBuildConfig
	}
	var shuffled [foundation.I2NPMaxVariableBuildRecords]uint8
	for index := range slots {
		shuffled[index] = uint8(index)
	}
	for index := slots - 1; index > 0; index-- {
		value, err := randomUint32(m.random)
		if err != nil {
			return err
		}
		swap := int(value % uint32(index+1))
		shuffled[index], shuffled[swap] = shuffled[swap], shuffled[index]
	}
	copy(dst, shuffled[:len(dst)])
	return nil
}

// +checklocksread:m.lifecycleMu
func (m *BuildManager) randomPositions(hops, slots int) ([]uint8, error) {
	if hops < 1 || hops > slots || slots > foundation.I2NPMaxVariableBuildRecords {
		return nil, ErrBuildConfig
	}
	positions := make([]uint8, hops)
	if err := m.randomPositionsInto(positions, slots); err != nil {
		return nil, err
	}
	return positions, nil
}

// +checklocksread:m.lifecycleMu
func (m *BuildManager) uniqueMessageID(existing []uint32) (uint32, error) {
	for range 16 {
		id, err := randomUint32(m.random)
		if err != nil {
			return 0, err
		}
		if id == 0 {
			continue
		}
		unique := !slices.Contains(existing, id)
		if unique {
			return id, nil
		}
	}
	return 0, ErrBuildConfig
}

func randomUint32(random io.Reader) (uint32, error) {
	var wire [4]byte
	if err := readRandomBytes(random, wire[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(wire[:]), nil
}

func validShortBuildOptions(options ShortBuildOptions, gateway bool) bool {
	if options.Limit != 0 && !gateway {
		return false
	}
	if options.Minimum != 0 && options.Requested != 0 && options.Minimum > options.Requested {
		return false
	}
	if options.Requested != 0 && options.Limit != 0 && options.Requested > options.Limit {
		return false
	}
	return options.Minimum == 0 || options.Limit == 0 || options.Minimum <= options.Limit
}

func marshalShortBuildOptions(options ShortBuildOptions) ([]byte, error) {
	if options == (ShortBuildOptions{}) {
		return nil, nil
	}
	entries := make([]foundation.MappingEntry, 0, 3)
	if options.Limit != 0 {
		entries = append(entries, foundation.MappingEntry{Key: []byte("l"), Value: []byte(strconv.FormatUint(uint64(options.Limit), 10))})
	}
	if options.Minimum != 0 {
		entries = append(entries, foundation.MappingEntry{Key: []byte("m"), Value: []byte(strconv.FormatUint(uint64(options.Minimum), 10))})
	}
	if options.Requested != 0 {
		entries = append(entries, foundation.MappingEntry{Key: []byte("r"), Value: []byte(strconv.FormatUint(uint64(options.Requested), 10))})
	}
	size, err := foundation.MappingEncodedLen(entries)
	if err != nil {
		return nil, err
	}
	wire := make([]byte, size)
	if _, err = foundation.MarshalMappingTo(wire, entries); err != nil {
		return nil, err
	}
	return wire, nil
}

func parseShortBuildOptions(mapping foundation.Mapping, gateway bool) (ShortBuildOptions, bool) {
	var options ShortBuildOptions
	it := mapping.Iterator()
	for {
		key, value, ok, err := it.Next()
		if err != nil {
			return ShortBuildOptions{}, false
		}
		if !ok {
			break
		}
		var target *uint32
		switch string(key) {
		case "l":
			target = &options.Limit
		case "m":
			target = &options.Minimum
		case "r":
			target = &options.Requested
		default:
			continue
		}
		parsed, err := strconv.ParseUint(string(value), 10, 32)
		if err != nil || parsed == 0 {
			return ShortBuildOptions{}, false
		}
		*target = uint32(parsed)
	}
	return options, validShortBuildOptions(options, gateway)
}

func (m *BuildManager) validHopStaticKey(hop ShortBuildHop) bool {
	if m.staticKeyLookup == nil {
		return true
	}
	identityKey, ok := m.staticKeyLookup(hop.Router)
	return !ok || subtle.ConstantTimeCompare(identityKey[:], hop.StaticKey[:]) == 1
}

func validateShortBuildHops(hops []ShortBuildHop) error {
	for index, hop := range hops {
		if hop.ReceiveTunnelID == 0 || hop.Router == (foundation.Hash{}) || hop.StaticKey == ([32]byte{}) {
			return ErrBuildConfig
		}
		for previous := range index {
			if hops[previous].Router == hop.Router || hops[previous].ReceiveTunnelID == hop.ReceiveTunnelID {
				return ErrBuildConfig
			}
		}
	}
	return nil
}

// +checklocks:m.mu
func (m *BuildManager) replyIDInUseLocked(id uint32) bool {
	if m.pending[id] != nil || m.pendingInbound[id] != nil || m.pendingVariable[id] != nil {
		return true
	}
	_, recent := m.recent[id]
	return recent
}

// +checklocksexclude:m.mu
func (m *BuildManager) takePending(id uint32) *pendingOutboundBuild {
	m.mu.Lock()
	pending := m.pending[id]
	delete(m.pending, id)
	if pending == nil {
		if recent, ok := m.recent[id]; ok && recent.outbound != nil {
			pending = recent.outbound
			delete(m.recent, id)
		}
	}
	if pending != nil && m.schedule == nil {
		m.stopSharedDeadlineIfEmptyLocked()
	}
	m.mu.Unlock()
	if pending != nil {
		cancelBuildDeadline(pending.cancelDeadline)
		pending.cancelDeadline = nil
	}
	return pending
}

func (m *BuildManager) removePending(id uint32) {
	pending := m.takePending(id)
	if pending != nil {
		pending.build.attempt.failPreparation()
		m.replyKeys.RemoveGarlicReplyKey(pending.replyTag)
		releasePendingOutbound(pending)
	}
}

// +checklocksexclude:m.mu
func (m *BuildManager) takeInboundPending(id uint32) *pendingInboundBuild {
	m.mu.Lock()
	pending := m.pendingInbound[id]
	delete(m.pendingInbound, id)
	if pending == nil {
		if recent, ok := m.recent[id]; ok && recent.inbound != nil {
			pending = recent.inbound
			delete(m.recent, id)
		}
	}
	if pending != nil && m.schedule == nil {
		m.stopSharedDeadlineIfEmptyLocked()
	}
	m.mu.Unlock()
	if pending != nil {
		cancelBuildDeadline(pending.cancelDeadline)
		pending.cancelDeadline = nil
	}
	return pending
}

func (m *BuildManager) removeInboundPending(id uint32) {
	pending := m.takeInboundPending(id)
	if pending != nil {
		pending.build.attempt.failPreparation()
		releasePendingInbound(pending)
	}
}

func (m *BuildManager) recordBuildSuccess(direction Direction, hops []ShortBuildHop, latency uint64) {
	if m.stats != nil {
		m.stats.Record(direction, true)
	}
	if m.profiles == nil {
		return
	}
	now := m.now()
	for _, hop := range hops {
		m.recordBuildPeer(hop.Router, true, latency, now)
	}
}

// Statistics reports the atomic tunnel build statistics tracker.
func (m *BuildManager) Statistics() *BuildStatistics {
	if m == nil {
		return nil
	}
	return m.stats
}

// ParallelLimit calculates how many parallel builds to attempt given the needed
// deficit, taking into account empirical success rate and bounded by maxPending.
func (m *BuildManager) ParallelLimit(direction Direction, needed int) int {
	if m == nil {
		return needed
	}
	if m.stats == nil {
		if needed > m.maxPending {
			return m.maxPending
		}
		return needed
	}
	return m.stats.ParallelLimit(direction, needed, m.maxPending)
}

func setEntryHops(entry *Entry, hops []ShortBuildHop) {
	entry.HopCount = uint8(min(len(hops), len(entry.Hops)))
	for index := range int(entry.HopCount) {
		entry.Hops[index] = hops[index].Router
	}
}

func clearBuildKeys(keys []ShortBuildKeys) {
	clear(keys)
}

func clearBuildKey(key *ShortBuildKeys) {
	if key != nil {
		*key = ShortBuildKeys{}
	}
}

func (m *BuildManager) metricOwner() observability.TunnelOwner {
	if m.pool != nil && m.pool.Owner() != (foundation.Hash{}) {
		return observability.TunnelOwnerClient
	}
	return observability.TunnelOwnerExploratory
}

func (m *BuildManager) logOwner() (string, string) {
	if m.pool == nil {
		return "exploratory", "exploratory"
	}
	owner := m.pool.Owner()
	if owner == (foundation.Hash{}) {
		return "exploratory", "exploratory"
	}
	return "client", foundation.EncodeI2PBase64(owner[:])
}

func (m *BuildManager) ensureBuildSession(ctx context.Context, peer foundation.Hash, hops []ShortBuildHop, direction, role string) error {
	ensurer, ok := m.sender.(SessionEnsurer)
	if !ok {
		return nil
	}
	if err := ensurer.EnsureSession(ctx, peer); err != nil {
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return err
		}
		if m.profiles != nil {
			m.profiles.RecordTransportFailure(peer, m.now())
		}
		if m.logger != nil {
			ownerKind, owner := m.logOwner()
			m.logger.Warn("tunnel build session failed", "owner_kind", ownerKind, "owner", owner, "direction", direction, "role", role, "peer", foundation.EncodeI2PBase64(peer[:]), "error", err)
		}
		m.scheduleBuildRetry()
		return err
	}
	if m.profiles != nil {
		m.profiles.RecordTransportSuccess(peer, m.now())
	}
	return nil
}

func (m *BuildManager) ensureBootstrapSessions(ctx context.Context, hops []ShortBuildHop) error {
	first, last := hops[0].Router, hops[len(hops)-1].Router
	if first == last {
		return m.ensureBuildSession(ctx, first, hops, "inbound", "first_hop")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 2)
	go func() { results <- m.ensureBuildSession(ctx, first, hops, "inbound", "first_hop") }()
	go func() { results <- m.ensureBuildSession(ctx, last, hops, "inbound", "reply_hop") }()
	firstErr := <-results
	if firstErr != nil {
		cancel()
	}
	secondErr := <-results
	if firstErr != nil && errors.Is(secondErr, context.Canceled) {
		return firstErr
	}
	return errors.Join(firstErr, secondErr)
}

func (m *BuildManager) recordBuildPeer(peer foundation.Hash, success bool, latency, now uint64) {
	if m.profiles == nil {
		return
	}
	m.profiles.Record(peer, Observation{Kind: BuildObservation, Success: success, LatencyMillis: latency, AtMillis: now})
}

func buildPeerDiagnostics(hops []ShortBuildHop) []string {
	peers := make([]string, len(hops))
	for index := range hops {
		peers[index] = foundation.EncodeI2PBase64(hops[index].Router[:])
	}
	return peers
}

// +checklocksexclude:m.mu
func (m *BuildManager) armOutboundDeadline(replyID uint32, sentAt uint64) {
	now := m.now()
	m.mu.Lock()
	pending := m.pending[replyID]
	if pending == nil || m.released {
		m.mu.Unlock()
		return
	}
	pending.sentAt.Store(sentAt)
	pending.deadline = min(pending.build.ExpiresAt, saturatingDeadline(now, buildRequestTimeout()))
	if m.schedule == nil {
		m.armSharedDeadlineLocked(now, pending.deadline)
		m.mu.Unlock()
		return
	}
	deadline := pending.deadline
	m.mu.Unlock()
	cancel := m.scheduleCustomDeadline(now, deadline)
	m.mu.Lock()
	if !m.released && m.pending[replyID] == pending && pending.cancelDeadline == nil {
		pending.cancelDeadline = cancel
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	cancelBuildDeadline(cancel)
}

// +checklocksexclude:m.mu
func (m *BuildManager) armInboundDeadline(replyID uint32, sentAt uint64) {
	now := m.now()
	m.mu.Lock()
	pending := m.pendingInbound[replyID]
	if pending == nil || m.released {
		m.mu.Unlock()
		return
	}
	pending.sentAt.Store(sentAt)
	pending.deadline = min(pending.build.ExpiresAt, saturatingDeadline(now, buildRequestTimeout()))
	if m.schedule == nil {
		m.armSharedDeadlineLocked(now, pending.deadline)
		m.mu.Unlock()
		return
	}
	deadline := pending.deadline
	m.mu.Unlock()
	cancel := m.scheduleCustomDeadline(now, deadline)
	m.mu.Lock()
	if !m.released && m.pendingInbound[replyID] == pending && pending.cancelDeadline == nil {
		pending.cancelDeadline = cancel
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	cancelBuildDeadline(cancel)
}

const maxSharedDeadlineDelayMillis = uint64(math.MaxInt64 / int64(time.Millisecond))

func sharedDeadlineDelay(nowMillis, deadline uint64) time.Duration {
	if deadline <= nowMillis {
		return time.Millisecond
	}
	diff := deadline - nowMillis
	if diff > maxSharedDeadlineDelayMillis {
		return time.Duration(maxSharedDeadlineDelayMillis) * time.Millisecond
	}
	return time.Duration(diff) * time.Millisecond
}

func customDeadlineDelay(nowMillis, deadline uint64) time.Duration {
	if deadline <= nowMillis {
		return 0
	}
	diff := deadline - nowMillis
	if diff > maxSharedDeadlineDelayMillis {
		return time.Duration(maxSharedDeadlineDelayMillis) * time.Millisecond
	}
	return time.Duration(diff) * time.Millisecond
}

// +checklocksexclude:m.lifecycleMu
// +checklocksexclude:m.mu
func (m *BuildManager) handleDeadlineTimer() {
	// TryRLock avoids a 3-way RWMutex deadlock with ReleaseSensitive when a
	// custom BuildScheduleFunc holds a lock while invoking callbacks; if
	// TryRLock fails, ReleaseSensitive is already tearing down the manager.
	if !m.lifecycleMu.TryRLock() {
		return
	}
	defer m.lifecycleMu.RUnlock() // +checklocksignore
	m.mu.Lock()
	released := m.released
	m.mu.Unlock()
	if released {
		return
	}
	firedGen := m.deadlineActiveGen.Load()
	m.expireUnderLifecycleLock(m.now(), true, firedGen) // +checklocksignore
}

// +checklocksexclude:m.mu
func (m *BuildManager) scheduleBuildDeadline(now, deadline uint64) func() {
	if m.schedule == nil {
		m.mu.Lock()
		m.armSharedDeadlineLocked(now, deadline)
		m.mu.Unlock()
		return nil
	}
	return m.scheduleCustomDeadline(now, deadline)
}

// scheduleCustomDeadline wraps a custom deadline timer so that once its
// callback begins executing, cancel skips invoking the scheduler's raw cancel
// hook. This prevents self-deadlock (and pairwise AB-BA deadlock across
// concurrently firing timers) when a custom BuildScheduleFunc implements
// per-timer joining cancellation.
//
// +checklocksexclude:m.mu
func (m *BuildManager) scheduleCustomDeadline(now, deadline uint64) func() {
	var fired atomic.Bool
	rawCancel := m.schedule(customDeadlineDelay(now, deadline), func() {
		fired.Store(true)
		m.deadlineFire()
	})
	if rawCancel == nil {
		return nil
	}
	return func() {
		if fired.Load() {
			return
		}
		rawCancel()
	}
}

// +checklocks:m.mu
func (m *BuildManager) armSharedDeadlineLocked(now, deadline uint64) {
	if m.released {
		return
	}
	if m.deadlineArmed && deadline >= m.deadlineAt {
		return
	}
	delay := sharedDeadlineDelay(now, deadline)
	m.deadlineAt = deadline
	m.deadlineArmed = true
	m.deadlineGen++
	m.deadlineActiveGen.Store(m.deadlineGen)
	if m.deadlineTimer == nil {
		m.deadlineTimer = time.AfterFunc(delay, m.deadlineFire)
		return
	}
	m.deadlineTimer.Reset(delay)
}

// +checklocks:m.mu
func (m *BuildManager) stopSharedDeadlineIfEmptyLocked() {
	if len(m.pending) != 0 || len(m.pendingInbound) != 0 || len(m.pendingVariable) != 0 || len(m.recent) != 0 {
		return
	}
	if m.deadlineTimer != nil && m.deadlineArmed {
		m.deadlineTimer.Stop()
	}
	m.deadlineArmed = false
	m.deadlineAt = 0
	m.deadlineGen++
	m.deadlineActiveGen.Store(m.deadlineGen)
}

// +checklocks:m.mu
func (m *BuildManager) resyncSharedDeadlineLocked(nowMillis uint64) {
	if m.schedule != nil || m.released {
		return
	}
	nextDeadline, hasNext := m.earliestDeadlineLocked()
	if !hasNext {
		if m.deadlineTimer != nil && m.deadlineArmed {
			m.deadlineTimer.Stop()
		}
		m.deadlineArmed = false
		m.deadlineAt = 0
		m.deadlineGen++
		m.deadlineActiveGen.Store(m.deadlineGen)
		return
	}
	if m.deadlineArmed && m.deadlineAt > nowMillis && nextDeadline >= m.deadlineAt {
		return
	}
	delay := sharedDeadlineDelay(nowMillis, nextDeadline)
	m.deadlineAt = nextDeadline
	m.deadlineArmed = true
	m.deadlineGen++
	m.deadlineActiveGen.Store(m.deadlineGen)
	if m.deadlineTimer == nil {
		m.deadlineTimer = time.AfterFunc(delay, m.deadlineFire)
		return
	}
	m.deadlineTimer.Reset(delay)
}

// +checklocks:m.mu
func (m *BuildManager) earliestDeadlineLocked() (uint64, bool) {
	var earliest uint64
	found := false
	for _, pending := range m.pending {
		if !found || pending.deadline < earliest {
			earliest = pending.deadline
			found = true
		}
	}
	for _, pending := range m.pendingInbound {
		if !found || pending.deadline < earliest {
			earliest = pending.deadline
			found = true
		}
	}
	for _, pending := range m.pendingVariable {
		if !found || pending.deadline < earliest {
			earliest = pending.deadline
			found = true
		}
	}
	for _, recent := range m.recent {
		if !found || recent.deadline < earliest {
			earliest = recent.deadline
			found = true
		}
	}
	return earliest, found
}

// +checklocksexclude:m.mu
func (m *BuildManager) scheduleBuildRetry() {
	if m == nil || m.onBuildEvent == nil {
		return
	}
	if m.ctx != nil && m.ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	if m.released || m.retryArmed {
		m.mu.Unlock()
		return
	}
	m.retryArmed = true
	m.retryGen++
	gen := m.retryGen
	if m.schedule != nil {
		schedule := m.schedule
		fire := m.retryFire
		m.mu.Unlock()
		cancel := schedule(buildSendRetryDelay, fire)
		m.mu.Lock()
		if m.released || !m.retryArmed || m.retryGen != gen {
			m.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			return
		}
		m.retryCancel = cancel
		m.mu.Unlock()
		return
	}
	if m.retryTimer == nil {
		m.retryTimer = time.AfterFunc(buildSendRetryDelay, m.retryFire)
	} else {
		m.retryTimer.Reset(buildSendRetryDelay)
	}
	m.mu.Unlock()
}

// +checklocksexclude:m.lifecycleMu
// +checklocksexclude:m.mu
func (m *BuildManager) handleRetryTimer() {
	// TryRLock avoids a 3-way RWMutex deadlock with ReleaseSensitive when a
	// custom BuildScheduleFunc holds a lock while invoking callbacks.
	if !m.lifecycleMu.TryRLock() {
		return
	}
	defer m.lifecycleMu.RUnlock() // +checklocksignore
	m.mu.Lock()
	if m.released {
		m.retryArmed = false
		m.retryCancel = nil
		m.mu.Unlock()
		return
	}
	m.retryArmed = false
	m.retryCancel = nil
	m.mu.Unlock()
	if m.ctx == nil || m.ctx.Err() == nil {
		m.notifyBuildEvent()
	}
}

func (m *BuildManager) notifyBuildEvent() {
	if m != nil && m.onBuildEvent != nil {
		m.onBuildEvent()
	}
}

func cancelBuildDeadline(cancel func()) {
	if cancel != nil {
		cancel()
	}
}

func (m *BuildManager) measuredBuildLatencyMicros(hops []ShortBuildHop, startedAt, sentAt, now uint64) uint64 {
	if m != nil && m.profiles != nil && len(hops) == 1 {
		if meanMicros, ok := m.profiles.MeanRTTMicros(hops[0].Router); ok && meanMicros > 0 {
			return meanMicros
		}
	}
	begin := cmp.Or(sentAt, startedAt)
	if now <= begin {
		return 500
	}
	return (now - begin) * 1000
}
