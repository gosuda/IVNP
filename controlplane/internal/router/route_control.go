package router

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"log/slog"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	controlplanetunnel "gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/observability"
)

const (
	streamingSeedCacheCapacity  = 64
	streamingSeedFailureBackoff = 10_000
	routeReuseMargin            = 10_000
	routeFastCacheCapacity      = 128
	routeFastCacheTTL           = 5_000
	gatewayEvictionHistory      = 64
)

type StreamingTunnelSenderConfig struct {
	Database *controlplanenetdb.Database
	Requests *controlplanenetdb.RequestManager
	// Garlic is retained solely for explicitly stored legacy remote LeaseSets.
	// Local destinations use Ratchet and LS2/ELS2 by default.
	Garlic  *dataplane.GarlicSessionManager
	Ratchet *dataplane.GarlicRatchetManager
	// RemoteELS authorizes ELS2 lookup and decryption for an unblinded remote
	// destination. Presence forbids plaintext LS2 or legacy downgrade.
	RemoteELS             map[foundation.Hash]RemoteELSContext
	Tunnels               *dataplane.TunnelRuntime
	Pool                  *controlplanetunnel.Pool
	SeedRouterInfo        controlplanetunnel.RouterInfoSeeder
	PrepareTunnel         func(context.Context, foundation.Hash) error
	AwaitControl          func(context.Context) error
	Now                   func() uint64
	NextID                dataplane.RouterMessageIDSource
	Limiter               *dataplane.RouterDestinationBandwidthLimiter
	Metrics               *observability.Registry
	Logger                *slog.Logger
	DirectOutbound        func(uint64) (controlplanetunnel.Entry, bool)
	HasSession            func(foundation.Hash) bool
	InspectPeerSession    func(foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool)
	CanDialDirect         func(foundation.Hash) bool
	OnRelayedEstablished  func(remote foundation.Hash)
	OnPathMigrated        func(remote foundation.Hash, path destination.ConnectionPath)
	OnPeerRouteChanged    func(destination.PeerRouteSnapshot)
	NetworkName           string
	Profiles              *controlplanetunnel.PeerProfiles
	RoutePolicy           destination.RoutePolicy
	OnPreparedRoute       func(remote foundation.Hash, exec *dataplane.RouterPreparedRouteSender)
	OnOutboundUnreachable func(entry controlplanetunnel.Entry, firstHop foundation.Hash)

	// OutboundCryptoTypes orders the remote LeaseSet2 encryption key types
	// accepted when initiating outbound garlic sessions. When empty, defaults to
	// [CryptoMLKEM768X25519, CryptoMLKEM1024X25519, CryptoX25519].
	OutboundCryptoTypes []foundation.CryptoKeyType

	Owner               foundation.Hash
	LocalRouter         foundation.Hash
	PathPolicy          destination.PathPolicy
	RouteCapacity       int
	PreparationCapacity int
	WaiterCapacity      int
	PreparationTimeout  time.Duration
	DirectByDefault     bool
}

// RemoteELSContext supplies the unblinded identity, blinding secret, and
// optional DH or PSK credential for one remote encrypted LeaseSet.
type RemoteELSContext struct {
	Identity      foundation.Identity
	Secret        []byte
	Authorization controlplanenetdb.ELSClientAuthorization
}

// StreamingTunnelSender coordinates route resolution, reply reservations, and
// failure exclusions for a destination's outbound tunnel sends.
//
// Lock order: lifecycleMu -> replyPolicyMu -> evictionMu -> remoteMu -> seedMu.
type StreamingTunnelSender struct {
	execution             *dataplane.RouterPreparedRouteSender
	database              *controlplanenetdb.Database
	requests              *controlplanenetdb.RequestManager
	pool                  *controlplanetunnel.Pool
	seedRouterInfo        controlplanetunnel.RouterInfoSeeder
	prepareTunnel         func(context.Context, foundation.Hash) error
	awaitControl          func(context.Context) error
	tunnels               *dataplane.TunnelRuntime
	replySlots            chan struct{}
	logger                *slog.Logger
	now                   func() uint64
	preparationCtx        context.Context
	cancelPreparation     context.CancelFunc
	directOutbound        func(uint64) (controlplanetunnel.Entry, bool)
	hasSession            func(foundation.Hash) bool
	inspectPeerSession    func(foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool)
	canDialDirect         func(foundation.Hash) bool
	onRelayedEstablished  func(remote foundation.Hash)
	onPathMigrated        atomic.Pointer[func(foundation.Hash, destination.ConnectionPath)]
	onPeerRouteChanged    atomic.Pointer[func(destination.PeerRouteSnapshot)]
	networkName           string
	profiles              *controlplanetunnel.PeerProfiles
	routePolicy           destination.RoutePolicy
	onPreparedRoute       func(remote foundation.Hash, exec *dataplane.RouterPreparedRouteSender)
	onOutboundUnreachable func(entry controlplanetunnel.Entry, firstHop foundation.Hash)
	outboundCryptoTypes   []foundation.CryptoKeyType
	metrics               *observability.Registry
	// +checklocks:remoteMu
	replyGates map[foundation.Hash]*ratchetReplyGate
	// +checklocks:remoteMu
	remoteELS map[foundation.Hash]RemoteELSContext
	// +checklocks:remoteMu
	pending map[routePreparationKey]*routePreparation
	// +checklocks:remoteMu
	routeUsers map[foundation.Hash]int
	// +checklocks:remoteMu
	handshakes map[foundation.Hash]handshakeState
	// +checklocks:remoteMu
	handshakeSeq uint64
	// +checklocks:remoteMu
	drainingGateways map[foundation.Hash]*gatewayDrain
	// +checklocks:remoteMu
	evictionSeq uint64
	// +checklocks:remoteMu
	evictedGateways [gatewayEvictionHistory]foundation.Hash
	// +checklocks:remoteMu
	failedRoutes map[failedRoutePath]uint64
	// +checklocks:remoteMu
	failedLeases map[failedLeasePath]failedLeaseEvidence
	// +checklocks:remoteMu
	directFailed map[foundation.Hash]uint64
	// +checklocks:seedMu
	inflightSeeds map[seedCacheKey]chan struct{}
	pathTelemetry atomic.Pointer[map[failedLeasePath]*leaseTelemetry]
	// +checklocks:routeCacheMu
	routeCache map[foundation.Hash]routeFastCacheEntry
	// +checklocks:peerRouteNotifyMu
	lastPeerRouteState map[foundation.Hash]peerRouteNotifyState

	owner       foundation.Hash
	localRouter foundation.Hash
	// +checklocks:remoteMu
	localPublication   foundation.Hash
	pathPolicy         destination.PathPolicy
	replies            sync.WaitGroup
	preparing          sync.WaitGroup
	lifecycleMu        sync.RWMutex
	releaseOnce        sync.Once
	evictionMu         sync.Mutex
	localRefreshMu     sync.Mutex
	remoteMu           sync.RWMutex
	replyPolicyMu      sync.RWMutex
	seedMu             sync.Mutex
	telemetryMu        sync.Mutex
	routeCacheMu       sync.RWMutex
	peerRouteNotifyMu  sync.Mutex
	replyGateCount     atomic.Int32
	leaseNext          atomic.Uint64
	localLSGen         atomic.Uint64
	peerRouteNotifySeq atomic.Uint64
	releasedFlag       atomic.Bool
	// +checklocks:remoteMu
	generation uint64
	// +checklocks:replyPolicyMu
	// +checklocks:remoteMu
	// +checklocksreadany
	policyGeneration uint64
	// +checklocks:lifecycleMu
	// +checklocks:remoteMu
	replyGateCapacity int
	// +checklocks:remoteMu
	pendingCapacity int
	// +checklocks:remoteMu
	waiterCapacity int
	// +checklocks:remoteMu
	waiters            int
	preparationTimeout time.Duration
	// +checklocks:remoteMu
	failedRouteCapacity int
	telemetryCap        int
	// +checklocks:seedMu
	seedCache [streamingSeedCacheCapacity]streamingSeedCacheEntry
	// +checklocks:lifecycleMu
	released bool
	// +checklocks:remoteMu
	localPublicationType foundation.I2NPStoreType
	// +checklocks:seedMu
	seedNext        uint8
	directByDefault bool
}

type leaseTelemetry struct {
	ewmaMicros    atomic.Uint64
	samples       atomic.Uint64
	sent          atomic.Uint64
	retransmitted atomic.Uint64
	lastUsed      atomic.Uint64
}

type peerRouteNotifyState struct {
	path                destination.ConnectionPath
	transport           string
	unreliableDatagrams bool
	recommendedPayload  int
	gateway             foundation.Hash
	nextHop             foundation.Hash
	generation          uint64
	installation        uint64
	lastSeen            uint64
}

type routeFastCacheEntry struct {
	routeGeneration uint64
	installation    uint64
	lsKey           foundation.Hash
	lsRevision      uint64
	verifiedUntil   uint64
}

type gatewayDrain struct {
	active int
	done   chan struct{}
}

type routePreparationKey struct {
	remote     foundation.Hash
	generation uint64
}
type routePreparation struct {
	remote foundation.Hash
	// remoteMu orders eviction against failure recording and installation.
	gateway            foundation.Hash
	initialEvictionSeq uint64
	evictedAt          uint64
	done               chan struct{}
	err                error
	cancel             context.CancelFunc
	receipt            dataplane.RouterPreparedRouteReceipt
	waiters            int
}

type failedRoutePath struct {
	remote   foundation.Hash
	circuit  dataplane.TunnelCircuitToken
	gateway  foundation.Hash
	tunnelID uint32
}

// failedLeasePath identifies only the remote side of a route (the lease a
// remote LeaseSet advertises). Silence observed under a single local circuit
// is ambiguous (the circuit may be dead), so the lease is excluded only
// after distinct circuits each produced a silent handshake: no single dead
// local circuit can explain that. Accumulating evidence by remote path
// rather than per (lease, circuit) pair keeps the exclusion reachable under
// outbound churn, where pair-keyed marks would never cover the matrix.
type failedLeasePath struct {
	remote   foundation.Hash
	gateway  foundation.Hash
	tunnelID uint32
}

func failedLeasePathLess(a, b failedLeasePath) bool {
	if c := bytes.Compare(a.remote[:], b.remote[:]); c != 0 {
		return c < 0
	}
	if c := bytes.Compare(a.gateway[:], b.gateway[:]); c != 0 {
		return c < 0
	}
	return a.tunnelID < b.tunnelID
}

type failedLeaseEvidence struct {
	expires  uint64
	circuits [silentLeaseCircuitThreshold]dataplane.TunnelCircuitToken
	count    uint8
}

func (e *failedLeaseEvidence) recordCircuit(circuit dataplane.TunnelCircuitToken) {
	for i := range int(e.count) {
		if e.circuits[i] == circuit {
			return
		}
	}
	if int(e.count) < len(e.circuits) {
		e.circuits[e.count] = circuit
		e.count++
	}
}

// silentLeaseCircuitThreshold is how many distinct local circuits must each
// produce a silent handshake before the remote lease itself is excluded.
const (
	silentLeaseCircuitThreshold = 2
	maxHandshakeRouteReacquire  = 8
)

// Only the latest successful preparation owns silence feedback for a shared
// unconfirmed installation, including the gap before its first send.
type handshakeState struct {
	installation uint64
	owner        uint64
	preparing    int
	silent       *dataplane.RouterPreparedRouteReceipt
}

type streamingHandshakeFeedback struct {
	sender  *StreamingTunnelSender
	attempt uint64
	mu      sync.Mutex
	// +checklocks:mu
	receipt dataplane.RouterPreparedRouteReceipt
}

func noopCancel() {}

func (s *StreamingTunnelSender) prepareContext(ctx context.Context) (context.Context, func()) {
	isDefaultCtx := ctx == nil || ctx == context.Background() || ctx == context.TODO() || ctx == s.preparationCtx
	if s.preparationCtx != nil && isDefaultCtx {
		return s.preparationCtx, noopCancel
	}
	if ctx == nil {
		ctx = context.Background()
	}
	derived, cancel := context.WithCancel(ctx)
	if s.preparationCtx == nil {
		return derived, cancel
	}
	stop := context.AfterFunc(s.preparationCtx, cancel)
	return derived, func() {
		stop()
		cancel()
	}
}

// +checklocks:s.remoteMu
func (s *StreamingTunnelSender) setReplyGateLocked(target foundation.Hash, gate *ratchetReplyGate) {
	if _, exists := s.replyGates[target]; !exists {
		s.replyGateCount.Add(1)
	}
	s.replyGates[target] = gate
}

// +checklocks:s.remoteMu
func (s *StreamingTunnelSender) deleteReplyGateLocked(target foundation.Hash) {
	if _, exists := s.replyGates[target]; exists {
		delete(s.replyGates, target)
		s.replyGateCount.Add(-1)
	}
}

// +checklocksexclude:s.routeCacheMu
func (s *StreamingTunnelSender) clearRouteFastCache() {
	s.routeCacheMu.Lock()
	clear(s.routeCache)
	s.routeCacheMu.Unlock()
}

// +checklocksexclude:s.routeCacheMu
func (s *StreamingTunnelSender) invalidateRouteFastCache(remote foundation.Hash) {
	s.routeCacheMu.Lock()
	delete(s.routeCache, remote)
	s.routeCacheMu.Unlock()
}

// +checklocksexclude:s.routeCacheMu
func (s *StreamingTunnelSender) putRouteFastCache(remote foundation.Hash, receipt dataplane.RouterPreparedRouteReceipt, lsKey foundation.Hash, lsRev uint64) {
	if lsRev == 0 || receipt.Installation() == 0 {
		return
	}
	now := s.now()
	if receipt.Expires <= now || receipt.Expires-now <= routeReuseMargin {
		return
	}
	verifiedUntil := min(routeDeadline(now, routeFastCacheTTL), receipt.Expires-routeReuseMargin)
	if verifiedUntil <= now {
		return
	}
	s.routeCacheMu.Lock()
	if current, ok := s.execution.RouteReceipt(remote); !ok || current.Installation() != receipt.Installation() {
		s.routeCacheMu.Unlock()
		return
	}
	if s.routeCache == nil {
		s.routeCache = make(map[foundation.Hash]routeFastCacheEntry, 16)
	}
	if _, exists := s.routeCache[remote]; !exists && len(s.routeCache) >= routeFastCacheCapacity {
		var oldestKey foundation.Hash
		var oldestUntil uint64
		first := true
		for k, v := range s.routeCache {
			if v.verifiedUntil <= now {
				delete(s.routeCache, k)
				continue
			}
			earlier := v.verifiedUntil < oldestUntil
			tieBreak := v.verifiedUntil == oldestUntil && bytes.Compare(k[:], oldestKey[:]) < 0
			if first || earlier || tieBreak {
				oldestKey, oldestUntil, first = k, v.verifiedUntil, false
			}
		}
		if len(s.routeCache) >= routeFastCacheCapacity && !first {
			delete(s.routeCache, oldestKey)
		}
	}
	s.routeCache[remote] = routeFastCacheEntry{
		routeGeneration: receipt.Generation,
		installation:    receipt.Installation(),
		lsKey:           lsKey,
		lsRevision:      lsRev,
		verifiedUntil:   verifiedUntil,
	}
	s.routeCacheMu.Unlock()
}

// +checklocksread:s.lifecycleMu
// +checklocksexclude:s.routeCacheMu
func (s *StreamingTunnelSender) tryPreparedRouteFastPath(remote foundation.Hash) bool {
	s.routeCacheMu.RLock()
	cached, ok := s.routeCache[remote]
	s.routeCacheMu.RUnlock()
	if !ok {
		return false
	}
	now := s.now()
	if now >= cached.verifiedUntil {
		return false
	}
	receipt, ok := s.execution.HasFreshPreparedRoute(remote, now, routeReuseMargin)
	if !ok || receipt.Generation != cached.routeGeneration || receipt.Installation() != cached.installation {
		return false
	}
	if rev := s.database.LeaseSetRevisionFor(s.owner, cached.lsKey); rev == 0 || rev != cached.lsRevision {
		return false
	}
	nextHop, valid := s.findUsableRouteNextHop(receipt, now)
	if !valid {
		return false
	}
	if s.hasSession != nil && nextHop != (foundation.Hash{}) && nextHop != s.localRouter && !s.hasSession(nextHop) {
		return false
	}
	return true
}

// +checklocksexclude:s.remoteMu
// +checklocksexclude:s.routeCacheMu
func (s *StreamingTunnelSender) beginRouteUse(remote foundation.Hash, handshake *streamingHandshakeFeedback) {
	var unconfirmed *dataplane.RouterPreparedRouteReceipt
	if handshake != nil {
		if receipt, ok := s.execution.RouteReceipt(remote); ok {
			if !s.routeStillUsable(receipt) {
				s.retireUnresponsiveRoute(receipt, receipt.Expires, false)
			} else if !receipt.Confirmed() {
				unconfirmed = &receipt
			}
		}
	}
	s.remoteMu.Lock()
	retired := unconfirmed != nil && s.routeUsers[remote] == 0 && s.execution.RetireUnresponsiveRoute(*unconfirmed)
	s.routeUsers[remote]++
	if handshake != nil {
		s.handshakeSeq++
		handshake.attempt = s.handshakeSeq
		state := s.handshakeStateLocked(remote)
		state.preparing++
		s.handshakes[remote] = state
	}
	s.remoteMu.Unlock()
	if retired {
		s.invalidateRouteFastCache(remote)
	}
}

// +checklocks:s.remoteMu
func (s *StreamingTunnelSender) handshakeStateLocked(remote foundation.Hash) handshakeState {
	state, exists := s.handshakes[remote]
	if exists || len(s.handshakes) < s.failedRouteCapacity {
		return state
	}
	for peer, previous := range s.handshakes {
		if previous.preparing != 0 {
			continue
		}
		current, ok := s.execution.RouteReceipt(peer)
		if !ok || current.Confirmed() || current.Installation() != previous.installation {
			delete(s.handshakes, peer)
		}
	}
	return state
}

// +checklocks:s.remoteMu
func (s *StreamingTunnelSender) claimHandshakeLocked(state *handshakeState, attempt uint64, receipt dataplane.RouterPreparedRouteReceipt) {
	if attempt == 0 || receipt.Installation() == 0 || receipt.Confirmed() {
		return
	}
	if state.installation == receipt.Installation() && attempt <= state.owner {
		return
	}
	current, ok := s.execution.RouteReceipt(receipt.Remote)
	if !ok || current.Confirmed() || current.Installation() != receipt.Installation() {
		return
	}
	state.installation = receipt.Installation()
	state.owner = attempt
	state.silent = nil
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) finishHandshake(remote foundation.Hash, feedback *streamingHandshakeFeedback) {
	feedback.mu.Lock()
	receipt := feedback.receipt
	feedback.mu.Unlock()
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	if s.releasedFlag.Load() {
		delete(s.handshakes, remote)
		return
	}
	state := s.handshakes[remote]
	s.claimHandshakeLocked(&state, feedback.attempt, receipt)
	state.preparing--
	if state.preparing == 0 && state.silent != nil {
		s.retireSilentRouteLocked(*state.silent)
		state.silent = nil
	}
	if state.preparing == 0 && state.owner == 0 {
		delete(s.handshakes, remote)
	} else {
		s.handshakes[remote] = state
	}
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) endRouteUse(remote foundation.Hash) {
	s.remoteMu.Lock()
	s.routeUsers[remote]--
	if s.routeUsers[remote] == 0 {
		delete(s.routeUsers, remote)
	}
	s.remoteMu.Unlock()
}

func (s *StreamingTunnelSender) PrepareHandshake(ctx context.Context, remote foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error) {
	if s == nil {
		return nil, dataplane.RouterErrDataPlaneConfig
	}
	if ctx == nil {
		ctx = context.Background()
	}
	feedback := &streamingHandshakeFeedback{sender: s}
	s.beginRouteUse(remote, feedback)
	defer s.endRouteUse(remote)
	defer s.finishHandshake(remote, feedback)
	if s.awaitControl != nil {
		prepCtx, cancel := s.prepareContext(ctx)
		err := s.awaitControl(prepCtx)
		cancel()
		if err != nil {
			senderReleased := s.preparationCtx != nil && s.preparationCtx.Err() != nil
			callerAlive := ctx.Err() == nil
			if senderReleased && callerAlive {
				return nil, dataplane.RouterErrDataPlaneConfig
			}
			return nil, err
		}
	}
	if s.pathPolicy.Mode != destination.PathRelayed && s.directOutbound != nil {
		prepCtx, cancel := s.prepareContext(ctx)
		s.lifecycleMu.RLock()
		released := s.released
		var directReceipt dataplane.RouterPreparedRouteReceipt
		var ok bool
		if !released {
			directReceipt, ok = s.tryPrepareConnectedDirectReplyReceipt(prepCtx, remote)
		}
		s.lifecycleMu.RUnlock()
		cancel()
		if ok {
			s.maybeNotifyPeerRouteChanged(remote)
			feedback.mu.Lock()
			feedback.receipt = directReceipt
			feedback.mu.Unlock()
			return feedback, nil
		}
		if released {
			return nil, dataplane.RouterErrDataPlaneConfig
		}
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return nil, dataplane.RouterErrDataPlaneConfig
	}
	receipt, err := s.prepareCurrentGeneration(ctx, remote)
	if err != nil {
		return nil, err
	}
	feedback.mu.Lock()
	feedback.receipt = receipt
	feedback.mu.Unlock()
	return feedback, nil
}

// TryPreparedHandshake returns a handshake feedback without blocking when a
// confirmed, usable route to remote is already installed.
func (s *StreamingTunnelSender) TryPreparedHandshake(remote foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, bool) {
	if s == nil {
		return nil, false
	}
	s.lifecycleMu.RLock()
	released := s.released
	s.lifecycleMu.RUnlock()
	if released {
		return nil, false
	}
	receipt, ok := s.execution.RouteReceipt(remote)
	if !ok || !receipt.Confirmed() || !s.routeStillUsable(receipt) {
		return nil, false
	}
	if s.pathPolicy.Mode != destination.PathRelayed && s.directOutbound != nil && !receipt.Direct {
		return nil, false
	}
	return &streamingHandshakeFeedback{sender: s, receipt: receipt}, true
}

func (f *streamingHandshakeFeedback) ConnectionPath() destination.ConnectionPath {
	f.mu.Lock()
	direct := f.receipt.Direct
	f.mu.Unlock()
	if direct {
		return destination.ConnectionPathDirect
	}
	return destination.ConnectionPathRelayed
}

func (f *streamingHandshakeFeedback) SendTunnel(ctx context.Context, delivery dataplane.StreamingTunnelDelivery) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s := f.sender
	s.beginRouteUse(delivery.To, nil)
	defer s.endRouteUse(delivery.To)
	notifyDirect, err := f.sendTunnelLocked(ctx, delivery)
	if notifyDirect {
		s.maybeNotifyPeerRouteChanged(delivery.To)
	}
	return err
}

func (f *streamingHandshakeFeedback) sendTunnelLocked(ctx context.Context, delivery dataplane.StreamingTunnelDelivery) (bool, error) {
	s := f.sender
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return false, dataplane.RouterErrDataPlaneConfig
	}
	prepCtx, cancelPrep := s.prepareContext(ctx)
	defer cancelPrep()
	if err := s.waitForRatchetReply(prepCtx, delivery.To); err != nil {
		return false, err
	}
	notifyDirect := false
	var lastErr error
	for attempt := range maxHandshakeRouteReacquire {
		f.mu.Lock()
		receipt := f.receipt
		f.mu.Unlock()
		err := s.execution.SendTunnelOnRoute(prepCtx, delivery, receipt)
		if err == nil {
			return notifyDirect, nil
		}
		if !errors.Is(err, dataplane.RouterErrPreparedRouteMissing) {
			// The payload was admitted to the failed installation; replaying it on
			// a replacement route would duplicate the delivery.
			return notifyDirect, s.retireFailedRoute(receipt, err)
		}
		lastErr = err
		if ctxErr := ctx.Err(); ctxErr != nil {
			return notifyDirect, ctxErr
		}
		if attempt == maxHandshakeRouteReacquire-1 {
			break
		}
		nextReceipt, ok := s.tryPrepareConnectedDirectReplyReceipt(prepCtx, delivery.To)
		if ok {
			notifyDirect = true
		} else {
			if s.preparationCtx != nil && s.preparationCtx.Err() != nil && ctx.Err() == nil {
				return notifyDirect, dataplane.RouterErrDataPlaneConfig
			}
			var prepErr error
			nextReceipt, prepErr = s.prepareCurrentGeneration(prepCtx, delivery.To)
			if prepErr != nil {
				if s.preparationCtx != nil && s.preparationCtx.Err() != nil && ctx.Err() == nil {
					return notifyDirect, dataplane.RouterErrDataPlaneConfig
				}
				return notifyDirect, prepErr
			}
		}
		s.remoteMu.Lock()
		if f.attempt != 0 && !nextReceipt.Confirmed() {
			state := s.handshakeStateLocked(delivery.To)
			s.claimHandshakeLocked(&state, f.attempt, nextReceipt)
			if state.owner != 0 {
				s.handshakes[delivery.To] = state
			}
		}
		f.mu.Lock()
		f.receipt = nextReceipt
		f.mu.Unlock()
		s.remoteMu.Unlock()
	}
	return notifyDirect, lastErr
}

func (f *streamingHandshakeFeedback) Established() {
	s := f.sender
	f.mu.Lock()
	receipt := f.receipt
	f.mu.Unlock()
	// A proven path vindicates the lease: silence marks recorded for it
	// were misattributed to the remote and must not keep it excluded.
	s.clearPathEvidence(receipt.Remote, receipt.Gateway, receipt.TunnelID, receipt.Direct)
	s.execution.MarkRouteResponsive(receipt)
	if !receipt.Direct && s.pathPolicy.Mode == destination.PathDirectFirst && s.onRelayedEstablished != nil {
		s.onRelayedEstablished(receipt.Remote)
	}
}

func (f *streamingHandshakeFeedback) NoResponse() {
	s := f.sender
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	f.mu.Lock()
	receipt := f.receipt
	f.mu.Unlock()
	// A silent path absorbed a full handshake: the remote lease stays
	// excluded for the route's remaining validity, otherwise the next
	// attempt repicks it before exhaustion can force a LeaseSet refresh.
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	if !receipt.Confirmed() {
		state := s.handshakes[receipt.Remote]
		if state.installation == receipt.Installation() && state.owner > f.attempt {
			return
		}
		if state.preparing != 0 {
			if current, ok := s.execution.RouteReceipt(receipt.Remote); ok && current.Installation() == receipt.Installation() {
				state.silent = &receipt
				s.handshakes[receipt.Remote] = state
			}
			return
		}
	}
	s.retireSilentRouteLocked(receipt)
}

func (f *streamingHandshakeFeedback) Cancel() {
	s := f.sender
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	f.mu.Lock()
	receipt := f.receipt
	f.mu.Unlock()
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	state := s.handshakes[receipt.Remote]
	if state.installation != receipt.Installation() || state.owner != f.attempt {
		return
	}
	state.owner = 0
	if state.preparing == 0 {
		delete(s.handshakes, receipt.Remote)
		return
	}
	s.handshakes[receipt.Remote] = state
}

func (f *streamingHandshakeFeedback) RotateSilent() {
	f.NoResponse()
}

// ReportRouteSilent retires the currently installed route for remote after
// repeated unanswered streaming RTO retransmissions so subsequent retries
// rotate outbound circuits, exclude a dead remote lease, and refresh the
// remote LeaseSet when cached leases are exhausted.
func (s *StreamingTunnelSender) ReportRouteSilent(remote foundation.Hash) {
	if s == nil {
		return
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	receipt, ok := s.execution.RouteReceipt(remote)
	if !ok {
		return
	}
	s.remoteMu.Lock()
	s.retireSilentRouteLocked(receipt)
	s.remoteMu.Unlock()
}

// sendFailureMarkMillis bounds the exclusion recorded for a send error:
// transport failures can be transient, so the mark only needs to outlive the
// immediate re-resolution that follows the failed send.
const sendFailureMarkMillis = 10_000

// The caller holds lifecycleMu; reacquiring it can deadlock behind release.
// +checklocksexclude:s.remoteMu
// +checklocksexclude:s.routeCacheMu
func (s *StreamingTunnelSender) retireUnresponsiveRoute(receipt dataplane.RouterPreparedRouteReceipt, markExpires uint64, recordDirectFailure bool) {
	s.remoteMu.Lock()
	retired := s.execution.RetireUnresponsiveRoute(receipt)
	if retired {
		if recordDirectFailure && receipt.Direct && s.pathPolicy.Mode != destination.PathRelayed {
			s.recordDirectFailureLocked(receipt.Remote)
		}
		s.recordFailedRouteLocked(receipt, markExpires)
	}
	s.remoteMu.Unlock()
	if retired {
		s.invalidateRouteFastCache(receipt.Remote)
	}
}

// retireSilentRouteLocked retires the installation and records silence evidence
// for the remote lease it used: the pair mark forces the next attempt onto
// a different circuit, and once distinct circuits each went silent the
// lease itself is excluded for the route's remaining validity. When the
// retired route was a 0-hop direct route (e.g., after a peer's silent WAN
// handover), it also records a direct-failure cooldown so reply/retry
// re-resolution falls back to a relayed lease immediately instead of
// re-installing the dead direct session until transport PTO expiry.
// +checklocks:s.remoteMu
// +checklocksexclude:s.routeCacheMu
func (s *StreamingTunnelSender) retireSilentRouteLocked(receipt dataplane.RouterPreparedRouteReceipt) {
	if !s.execution.RetireSilentRoute(receipt) {
		return
	}
	if receipt.Direct && s.pathPolicy.Mode != destination.PathRelayed {
		s.recordDirectFailureLocked(receipt.Remote)
	}
	s.recordFailedRouteLocked(receipt, receipt.Expires)
	s.recordFailedLeaseLocked(receipt)
	s.invalidateRouteFastCache(receipt.Remote)
}

// +checklocks:s.remoteMu
func (s *StreamingTunnelSender) recordFailedRouteLocked(receipt dataplane.RouterPreparedRouteReceipt, markExpires uint64) {
	now := s.now()
	var oldest failedRoutePath
	var earliest uint64
	for path, expires := range s.failedRoutes {
		if expires <= now {
			delete(s.failedRoutes, path)
			continue
		}
		if earliest == 0 || expires < earliest {
			oldest, earliest = path, expires
		}
	}
	if len(s.failedRoutes) >= s.failedRouteCapacity {
		delete(s.failedRoutes, oldest)
	}
	s.failedRoutes[failedRoutePath{remote: receipt.Remote, circuit: receipt.Circuit, gateway: receipt.Gateway, tunnelID: receipt.TunnelID}] = markExpires
}

// +checklocks:s.remoteMu
func (s *StreamingTunnelSender) recordFailedLeaseLocked(receipt dataplane.RouterPreparedRouteReceipt) {
	now := s.now()
	path := failedLeasePath{remote: receipt.Remote, gateway: receipt.Gateway, tunnelID: receipt.TunnelID}
	evidence := s.failedLeases[path]
	evidence.recordCircuit(receipt.Circuit)
	evidence.expires = max(evidence.expires, receipt.Expires)
	if len(s.failedLeases) < s.failedRouteCapacity {
		s.failedLeases[path] = evidence
		return
	}
	var oldest failedLeasePath
	var earliest uint64
	for candidate, ev := range s.failedLeases {
		if ev.expires <= now {
			delete(s.failedLeases, candidate)
			continue
		}
		if earliest == 0 || ev.expires < earliest {
			oldest, earliest = candidate, ev.expires
		}
	}
	if len(s.failedLeases) >= s.failedRouteCapacity {
		delete(s.failedLeases, oldest)
	}
	s.failedLeases[path] = evidence
}

// clearFailureMarks drops recorded send and silence evidence for remote after
// a completed refresh. An identical LeaseSet means the marks measured
// transient loss rather than a dead remote path; a rotated LeaseSet cannot
// match their (gateway, tunnelID) keys anyway.
// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) clearFailureMarks(remote foundation.Hash) {
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	for path := range s.failedRoutes {
		if path.remote == remote {
			delete(s.failedRoutes, path)
		}
	}
	for path := range s.failedLeases {
		if path.remote == remote {
			delete(s.failedLeases, path)
		}
	}
}

var defaultOutboundCryptoTypes = [...]foundation.CryptoKeyType{
	foundation.CryptoMLKEM768X25519,
	foundation.CryptoMLKEM1024X25519,
	foundation.CryptoX25519,
}

func normalizeOutboundCryptoTypes(requested []foundation.CryptoKeyType) ([]foundation.CryptoKeyType, error) {
	if len(requested) == 0 {
		return append([]foundation.CryptoKeyType(nil), defaultOutboundCryptoTypes[:]...), nil
	}
	if len(requested) > 3 {
		return nil, dataplane.RouterErrDataPlaneConfig
	}
	out := make([]foundation.CryptoKeyType, 0, len(requested))
	for _, ct := range requested {
		switch ct {
		case foundation.CryptoX25519, foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM1024X25519:
		default:
			return nil, dataplane.RouterErrDataPlaneConfig
		}
		if slices.Contains(out, ct) {
			return nil, dataplane.RouterErrDataPlaneConfig
		}
		out = append(out, ct)
	}
	return out, nil
}

func (s *StreamingTunnelSender) allowsOutboundX25519() bool {
	return slices.Contains(s.outboundCryptoTypes, foundation.CryptoX25519)
}

func NewStreamingTunnelSender(config StreamingTunnelSenderConfig) (*StreamingTunnelSender, error) {
	missingResolution := config.Database == nil || config.Requests == nil
	missingTunnels := config.Tunnels == nil || config.Pool == nil
	invalidBounds := config.PreparationCapacity < 0 || config.WaiterCapacity < 0 || config.PreparationTimeout < 0
	if missingResolution || missingTunnels || invalidBounds {
		return nil, dataplane.RouterErrDataPlaneConfig
	}
	outboundCryptoTypes, err := normalizeOutboundCryptoTypes(config.OutboundCryptoTypes)
	if err != nil {
		return nil, err
	}
	policies, err := cloneValidatedRemoteELS(config.RemoteELS)
	if err != nil {
		return nil, err
	}
	execution, err := dataplane.RouterNewPreparedRouteSender(dataplane.RouterPreparedRouteSenderConfig{
		Owner: config.Owner, Garlic: config.Garlic, Ratchet: config.Ratchet, Tunnels: config.Tunnels,
		Now: config.Now, NextID: config.NextID, Limiter: config.Limiter, Metrics: config.Metrics, Logger: config.Logger, RouteCapacity: config.RouteCapacity,
	})
	if err != nil {
		releaseRemoteELSPolicies(policies)
		return nil, err
	}
	if config.PreparationCapacity == 0 {
		config.PreparationCapacity = 16
	}
	if config.RouteCapacity == 0 {
		config.RouteCapacity = 64
	}
	if config.WaiterCapacity == 0 {
		config.WaiterCapacity = 256
	}
	if config.PreparationTimeout == 0 {
		config.PreparationTimeout = 30 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	publication, publicationType := localPublicationFingerprint(config.Database, config.Owner)
	sender := &StreamingTunnelSender{
		execution: execution, owner: config.Owner, localRouter: config.LocalRouter, database: config.Database, requests: config.Requests, pool: config.Pool,
		tunnels: config.Tunnels, prepareTunnel: config.PrepareTunnel, replySlots: make(chan struct{}, config.PreparationCapacity), logger: config.Logger,
		awaitControl: config.AwaitControl,
		replyGates:   make(map[foundation.Hash]*ratchetReplyGate), replyGateCapacity: config.RouteCapacity,
		failedRoutes: make(map[failedRoutePath]uint64), failedLeases: make(map[failedLeasePath]failedLeaseEvidence),
		directFailed: make(map[foundation.Hash]uint64), failedRouteCapacity: config.RouteCapacity,
		pathPolicy: config.PathPolicy, directOutbound: config.DirectOutbound, hasSession: config.HasSession, inspectPeerSession: config.InspectPeerSession, canDialDirect: config.CanDialDirect,
		onRelayedEstablished: config.OnRelayedEstablished, directByDefault: config.DirectByDefault,
		networkName: config.NetworkName, profiles: config.Profiles, routePolicy: config.RoutePolicy, onPreparedRoute: config.OnPreparedRoute, onOutboundUnreachable: config.OnOutboundUnreachable,
		outboundCryptoTypes: outboundCryptoTypes,
		metrics:             config.Metrics, telemetryCap: max(config.RouteCapacity*2, 128),
		routeCache:     make(map[foundation.Hash]routeFastCacheEntry, min(config.RouteCapacity, routeFastCacheCapacity)),
		seedRouterInfo: config.SeedRouterInfo, now: config.Now, remoteELS: policies, generation: 1, policyGeneration: 1,
		localPublication: publication, localPublicationType: publicationType,
		pending: make(map[routePreparationKey]*routePreparation), pendingCapacity: config.PreparationCapacity,
		routeUsers:       make(map[foundation.Hash]int),
		handshakes:       make(map[foundation.Hash]handshakeState),
		drainingGateways: make(map[foundation.Hash]*gatewayDrain),
		waiterCapacity:   config.WaiterCapacity, preparationTimeout: config.PreparationTimeout, preparationCtx: ctx, cancelPreparation: cancel,
	}
	emptyTelemetry := make(map[failedLeasePath]*leaseTelemetry, config.RouteCapacity)
	sender.pathTelemetry.Store(&emptyTelemetry)
	if config.OnPathMigrated != nil {
		sender.SetOnPathMigrated(config.OnPathMigrated)
	}
	if config.OnPeerRouteChanged != nil {
		sender.SetOnPeerRouteChanged(config.OnPeerRouteChanged)
	}
	return sender, nil
}

// SetOnPeerRouteChanged registers a callback fired outside all locks whenever
// a remote peer's effective route path, underlying transport, or unreliable
// datagram capability changes.
func (s *StreamingTunnelSender) SetOnPeerRouteChanged(fn func(destination.PeerRouteSnapshot)) {
	if s == nil {
		return
	}
	if fn == nil {
		s.onPeerRouteChanged.Store(nil)
		return
	}
	s.onPeerRouteChanged.Store(&fn)
}

// PeerRouteSnapshot returns a read-only point-in-time snapshot of the active
// prepared route for remote, or false when no active non-expired route exists.
func (s *StreamingTunnelSender) PeerRouteSnapshot(remote foundation.Hash) (destination.PeerRouteSnapshot, bool) {
	if s == nil || remote == (foundation.Hash{}) {
		return destination.PeerRouteSnapshot{}, false
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return destination.PeerRouteSnapshot{}, false
	}
	receipt, ok := s.execution.RouteReceipt(remote)
	if !ok {
		return destination.PeerRouteSnapshot{}, false
	}
	snap, _ := s.buildPeerRouteSnapshot(receipt)
	return snap, true
}

// PeerRouteSnapshots returns read-only point-in-time snapshots of all active
// prepared routes on this destination, sorted deterministically by Remote hash.
func (s *StreamingTunnelSender) PeerRouteSnapshots() []destination.PeerRouteSnapshot {
	if s == nil {
		return nil
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return nil
	}
	receipts := s.execution.RouteReceipts()
	if len(receipts) == 0 {
		return nil
	}
	out := make([]destination.PeerRouteSnapshot, 0, len(receipts))
	for _, receipt := range receipts {
		snap, _ := s.buildPeerRouteSnapshot(receipt)
		out = append(out, snap)
	}
	return out
}

func (s *StreamingTunnelSender) buildPeerRouteSnapshot(receipt dataplane.RouterPreparedRouteReceipt) (destination.PeerRouteSnapshot, foundation.Hash) {
	now := s.now()
	path := destination.ConnectionPathRelayed
	if receipt.Direct {
		path = destination.ConnectionPathDirect
	}
	outboundHops := 0
	nextHop := receipt.Gateway
	if !receipt.Direct {
		if entry, ok := s.pool.LookupOutboundByCircuit(receipt.Circuit, now); ok && entry.Owner == s.owner {
			outboundHops = int(entry.HopCount)
			if entry.HopCount > 0 {
				nextHop = entry.Hops[0]
			}
		} else {
			outboundHops = 1
			nextHop = foundation.Hash{}
		}
	}

	var (
		sessSnap dataplane.RouterPeerSessionSnapshot
		hasSess  bool
	)
	if s.inspectPeerSession != nil && nextHop != (foundation.Hash{}) && nextHop != s.localRouter {
		sessSnap, hasSess = s.inspectPeerSession(nextHop)
	}

	unreliable := !receipt.Legacy && outboundHops == 0 && hasSess && sessSnap.Transport == dataplane.RouterTransportVQUIC && sessSnap.DatagramCapable
	recommendedPayload := dataplane.RouterStandardVPNRecommendedPayload
	if unreliable && sessSnap.PadSmallPackets {
		recommendedPayload = dataplane.RouterShapedVQUICRecommendedPayload
	}

	var srtt time.Duration
	var lastActivity time.Time
	if snap := s.pathTelemetry.Load(); snap != nil {
		if entry := (*snap)[failedLeasePath{remote: receipt.Remote, gateway: receipt.Gateway, tunnelID: receipt.TunnelID}]; entry != nil {
			if ewma := entry.ewmaMicros.Load(); ewma > 0 && entry.samples.Load() > 0 {
				srtt = time.Duration(ewma) * time.Microsecond
			}
			if lastMs := entry.lastUsed.Load(); lastMs > 0 {
				lastActivity = time.UnixMilli(int64(min(lastMs, uint64(math.MaxInt64))))
			}
		}
	}
	// On direct routes, transport-level SRTT and last activity belong solely to
	// the peer link; on relayed routes, never mix shared first-hop relay timing
	// into per-destination SRTT or activity.
	if receipt.Direct && hasSess {
		if sessSnap.SRTT > 0 {
			srtt = sessSnap.SRTT
		}
		if sessSnap.LastActivity.After(lastActivity) {
			lastActivity = sessSnap.LastActivity
		}
	}

	var cooldownUntil time.Time
	s.remoteMu.RLock()
	if exp := s.directFailed[receipt.Remote]; exp > now {
		cooldownUntil = time.UnixMilli(int64(min(exp, uint64(math.MaxInt64))))
	}
	s.remoteMu.RUnlock()

	return destination.PeerRouteSnapshot{
		Network:             s.networkName,
		Remote:              receipt.Remote,
		Path:                path,
		Transport:           string(sessSnap.Transport),
		UnreliableDatagrams: unreliable,
		OutboundHops:        outboundHops,
		RecommendedPayload:  recommendedPayload,
		SRTT:                srtt,
		LastActivity:        lastActivity,
		DirectCooldownUntil: cooldownUntil,
		RouteGeneration:     receipt.Generation,
	}, nextHop
}

// maybeNotifyPeerRouteChanged checks whether remote's effective route summary
// changed since the previous notification and invokes the registered callback
// strictly outside all sender locks.
func (s *StreamingTunnelSender) maybeNotifyPeerRouteChanged(remote foundation.Hash) {
	if s == nil || remote == (foundation.Hash{}) || s.releasedFlag.Load() {
		return
	}
	if cb := s.onPeerRouteChanged.Load(); cb == nil || *cb == nil {
		return
	}
	s.lifecycleMu.RLock()
	if s.released {
		s.lifecycleMu.RUnlock()
		return
	}
	receipt, ok := s.execution.RouteReceipt(remote)
	if !ok {
		s.lifecycleMu.RUnlock()
		return
	}
	snap, cb, notify := s.preparePeerRouteNotification(receipt)
	s.lifecycleMu.RUnlock()
	if notify && cb != nil {
		cb(snap)
	}
}

// preparePeerRouteNotificationForReceipt evaluates route-change notification
// for receipt without acquiring s.lifecycleMu.RLock or invoking the callback.
// Callers must already be tracked by s.preparing (joined by ReleaseSensitive
// before state teardown) and must invoke the returned callback only after
// unblocking any waiters holding s.lifecycleMu.RLock.
func (s *StreamingTunnelSender) preparePeerRouteNotificationForReceipt(receipt dataplane.RouterPreparedRouteReceipt) (destination.PeerRouteSnapshot, func(destination.PeerRouteSnapshot), bool) {
	if s == nil || receipt.Remote == (foundation.Hash{}) || s.releasedFlag.Load() {
		return destination.PeerRouteSnapshot{}, nil, false
	}
	if cb := s.onPeerRouteChanged.Load(); cb == nil || *cb == nil {
		return destination.PeerRouteSnapshot{}, nil, false
	}
	return s.preparePeerRouteNotification(receipt)
}

// NotifyNextHopTransportChanged re-evaluates route-change notifications for any
// active prepared route whose next-hop router matches peer.
// Callers may invoke this outside transport locks when a direct transport
// session is established or torn down.
func (s *StreamingTunnelSender) NotifyNextHopTransportChanged(peer foundation.Hash) {
	if s == nil || peer == (foundation.Hash{}) || s.releasedFlag.Load() {
		return
	}
	if cb := s.onPeerRouteChanged.Load(); cb == nil || *cb == nil {
		return
	}
	s.lifecycleMu.RLock()
	if s.released {
		s.lifecycleMu.RUnlock()
		return
	}
	var stackBuf [16]dataplane.RouterPreparedRouteReceipt
	receipts := s.execution.AppendRouteReceipts(stackBuf[:0])
	type pendingNotify struct {
		snap destination.PeerRouteSnapshot
		cb   func(destination.PeerRouteSnapshot)
	}
	var toFire []pendingNotify
	for _, receipt := range receipts {
		if snap, cb, notify := s.preparePeerRouteNotificationIfNextHop(receipt, peer); notify && cb != nil {
			toFire = append(toFire, pendingNotify{snap: snap, cb: cb})
		}
	}
	s.lifecycleMu.RUnlock()
	for _, item := range toFire {
		item.cb(item.snap)
	}
}

func (s *StreamingTunnelSender) preparePeerRouteNotificationIfNextHop(receipt dataplane.RouterPreparedRouteReceipt, peer foundation.Hash) (destination.PeerRouteSnapshot, func(destination.PeerRouteSnapshot), bool) {
	now := s.now()
	nextHop := receipt.Gateway
	if !receipt.Direct {
		if entry, ok := s.pool.LookupOutboundByCircuit(receipt.Circuit, now); ok && entry.Owner == s.owner {
			if entry.HopCount > 0 {
				nextHop = entry.Hops[0]
			}
		} else {
			nextHop = foundation.Hash{}
		}
	}
	if nextHop == (foundation.Hash{}) || nextHop != peer {
		return destination.PeerRouteSnapshot{}, nil, false
	}
	return s.preparePeerRouteNotification(receipt)
}

func (s *StreamingTunnelSender) preparePeerRouteNotification(receipt dataplane.RouterPreparedRouteReceipt) (destination.PeerRouteSnapshot, func(destination.PeerRouteSnapshot), bool) {
	cbPtr := s.onPeerRouteChanged.Load()
	if cbPtr == nil || *cbPtr == nil || s.releasedFlag.Load() {
		return destination.PeerRouteSnapshot{}, nil, false
	}
	inst := receipt.Installation()
	s.peerRouteNotifyMu.Lock()
	defer s.peerRouteNotifyMu.Unlock()
	if s.releasedFlag.Load() {
		return destination.PeerRouteSnapshot{}, nil, false
	}
	cbPtr = s.onPeerRouteChanged.Load()
	if cbPtr == nil || *cbPtr == nil {
		return destination.PeerRouteSnapshot{}, nil, false
	}
	cur, active := s.execution.RouteReceipt(receipt.Remote)
	if !active || cur.Generation != receipt.Generation || cur.Installation() != inst {
		return destination.PeerRouteSnapshot{}, nil, false
	}
	snap, nextHop := s.buildPeerRouteSnapshot(cur)
	state := peerRouteNotifyState{
		path:                snap.Path,
		transport:           snap.Transport,
		unreliableDatagrams: snap.UnreliableDatagrams,
		recommendedPayload:  snap.RecommendedPayload,
		gateway:             cur.Gateway,
		nextHop:             nextHop,
		generation:          cur.Generation,
		installation:        inst,
	}
	if s.lastPeerRouteState == nil {
		s.lastPeerRouteState = make(map[foundation.Hash]peerRouteNotifyState, 16)
	}
	prev, exists := s.lastPeerRouteState[cur.Remote]
	if exists {
		staleOrder := state.generation < prev.generation ||
			(state.generation == prev.generation && state.installation < prev.installation)
		if staleOrder {
			return destination.PeerRouteSnapshot{}, nil, false
		}
	}
	seq := s.peerRouteNotifySeq.Add(1)
	state.lastSeen = seq
	changed := !exists ||
		prev.path != state.path ||
		prev.transport != state.transport ||
		prev.unreliableDatagrams != state.unreliableDatagrams ||
		prev.recommendedPayload != state.recommendedPayload
	if !changed {
		s.lastPeerRouteState[cur.Remote] = state
		return destination.PeerRouteSnapshot{}, nil, false
	}
	if !exists && len(s.lastPeerRouteState) >= s.telemetryCap {
		s.evictPeerRouteNotifyStateLocked()
	}
	s.lastPeerRouteState[cur.Remote] = state
	snap.Sequence = seq
	return snap, *cbPtr, true
}

// +checklocks:s.peerRouteNotifyMu
func (s *StreamingTunnelSender) evictPeerRouteNotifyStateLocked() {
	for k := range s.lastPeerRouteState {
		if _, active := s.execution.RouteReceipt(k); !active {
			delete(s.lastPeerRouteState, k)
		}
	}
	if len(s.lastPeerRouteState) < s.telemetryCap {
		return
	}
	var evictKey foundation.Hash
	var oldestSeen uint64
	first := true
	for k, v := range s.lastPeerRouteState {
		earlier := v.lastSeen < oldestSeen
		tieBreak := v.lastSeen == oldestSeen && bytes.Compare(k[:], evictKey[:]) < 0
		if first || earlier || tieBreak {
			evictKey = k
			oldestSeen = v.lastSeen
			first = false
		}
	}
	if !first {
		delete(s.lastPeerRouteState, evictKey)
	}
}

func (s *StreamingTunnelSender) clearPeerRouteNotifyState() {
	if s == nil || s.onPeerRouteChanged.Load() == nil {
		return
	}
	s.peerRouteNotifyMu.Lock()
	clear(s.lastPeerRouteState)
	s.peerRouteNotifyMu.Unlock()
}

// SetOnPathMigrated registers a callback fired outside locks whenever
// PromoteDirectRoute switches active streaming connections for remote onto a
// newly installed path.
func (s *StreamingTunnelSender) SetOnPathMigrated(fn func(remote foundation.Hash, path destination.ConnectionPath)) {
	if s == nil {
		return
	}
	if fn == nil {
		s.onPathMigrated.Store(nil)
		return
	}
	s.onPathMigrated.Store(&fn)
}

func (s *StreamingTunnelSender) notifyPathMigrated(remote foundation.Hash, path destination.ConnectionPath) {
	if cb := s.onPathMigrated.Load(); cb != nil && *cb != nil {
		(*cb)(remote, path)
	}
}

func (s *StreamingTunnelSender) BandwidthSnapshot() dataplane.RouterDestinationBandwidthSnapshot {
	if s == nil {
		return dataplane.RouterDestinationBandwidthSnapshot{}
	}
	return s.execution.BandwidthSnapshot()
}

// MaintainScratch shrinks this destination's pooled send-scratch buffers that
// grew for a large message but have gone unused at that size since the last
// periodic maintenance pass. See PreparedRouteSender.MaintainScratch.
func (s *StreamingTunnelSender) MaintainScratch() {
	if s == nil {
		return
	}
	s.execution.MaintainScratch()
}

func (s *StreamingTunnelSender) UpdateRemoteELS(policies map[foundation.Hash]RemoteELSContext) error {
	if s == nil {
		return dataplane.RouterErrDataPlaneConfig
	}
	updated, err := cloneValidatedRemoteELS(policies)
	if err != nil {
		return err
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		releaseRemoteELSPolicies(updated)
		return dataplane.RouterErrDataPlaneConfig
	}
	s.replyPolicyMu.Lock()
	defer s.replyPolicyMu.Unlock()
	s.remoteMu.Lock()
	previous := s.remoteELS
	s.remoteELS = updated
	s.policyGeneration++
	s.generation++
	generation := s.generation
	releaseRemoteELSPolicies(previous)
	s.remoteMu.Unlock()
	s.clearRouteFastCache()
	s.execution.InvalidateRoutes(generation)
	s.clearPeerRouteNotifyState()
	return nil
}

// RefreshLocalLeaseSet updates the local LeaseSet bundled onto outbound Garlic
// messages. When a new valid local LeaseSet is stored, it updates the L4
// PreparedRouteSender snapshot atomically in place without invalidating active
// peer routes; if the local LeaseSet has expired/disappeared, routes are invalidated.
func (s *StreamingTunnelSender) RefreshLocalLeaseSet() error {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return dataplane.RouterErrDataPlaneConfig
	}
	s.localRefreshMu.Lock()
	defer s.localRefreshMu.Unlock()
	storeType, stored, ok := s.database.StoredLocalLeaseSet(s.owner)
	if !ok {
		s.remoteMu.Lock()
		changed := s.localPublication != (foundation.Hash{}) || s.localPublicationType != 0
		s.localPublication, s.localPublicationType = foundation.Hash{}, 0
		if changed {
			s.generation++
		}
		generation := s.generation
		s.execution.UpdateLocalLeaseSet(0, nil, false, 0)
		s.remoteMu.Unlock()
		if changed {
			s.clearRouteFastCache()
			s.execution.InvalidateRoutes(generation)
			s.clearPeerRouteNotifyState()
		}
		return nil
	}
	pubHash := foundation.Sum(stored)
	localExpires, deadlineErr := localLeaseSetDeadline(storeType, stored, s.now())
	if deadlineErr != nil {
		s.remoteMu.Lock()
		changed := s.localPublication != (foundation.Hash{}) || s.localPublicationType != 0
		s.localPublication, s.localPublicationType = foundation.Hash{}, 0
		if changed {
			s.generation++
		}
		generation := s.generation
		s.execution.UpdateLocalLeaseSet(0, nil, false, 0)
		s.remoteMu.Unlock()
		if changed {
			s.clearRouteFastCache()
			s.execution.InvalidateRoutes(generation)
			s.clearPeerRouteNotifyState()
		}
		return nil
	}
	storeBytes, err := foundation.NetworkDatabaseMarshalDatabaseStore(s.owner, storeType, stored, 0, foundation.Hash{}, 0)
	if err != nil {
		return err
	}
	s.remoteMu.Lock()
	if pubHash == s.localPublication && storeType == s.localPublicationType {
		s.remoteMu.Unlock()
		return nil
	}
	s.localPublication, s.localPublicationType = pubHash, storeType
	lsGen := s.localLSGen.Add(1)
	s.execution.UpdateLocalLeaseSet(lsGen, storeBytes, storeType == foundation.I2NPStoreLeaseSet2, localExpires)
	s.remoteMu.Unlock()
	return nil
}

// Execution returns the L4 PreparedRouteSender owned by this control-plane sender.
func (s *StreamingTunnelSender) Execution() *dataplane.RouterPreparedRouteSender {
	if s == nil {
		return nil
	}
	return s.execution
}

// PoolReadyCounts reports live inbound and outbound tunnel counts in this sender's pool.
func (s *StreamingTunnelSender) PoolReadyCounts() (inbound, outbound int) {
	if s == nil || s.pool == nil || s.now == nil {
		return 0, 0
	}
	return s.pool.ReadyCounts(s.now())
}

// EvictGateway retires every prepared route whose gateway matches gateway,
// clears matching route/lease failure marks, and clears the route fast cache so
// subsequent sends cannot reuse routes through a revoked peer and can recover
// promptly if the peer is re-admitted.
func (s *StreamingTunnelSender) EvictGateway(gateway foundation.Hash) {
	if s == nil || gateway == (foundation.Hash{}) {
		return
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	s.evictionMu.Lock()
	s.remoteMu.Lock()
	drain := s.drainingGateways[gateway]
	if drain == nil {
		drain = &gatewayDrain{done: make(chan struct{})}
		s.drainingGateways[gateway] = drain
	}
	drain.active++
	s.evictedGateways[s.evictionSeq%gatewayEvictionHistory] = gateway
	s.evictionSeq++
	for _, pending := range s.pending {
		if pending.gateway == gateway && pending.evictedAt == 0 {
			pending.evictedAt = s.evictionSeq
			pending.cancel()
		}
	}
	s.remoteMu.Unlock()

	s.evictionMu.Unlock()

	if s.execution != nil {
		s.execution.EvictGateway(gateway)
	}

	s.remoteMu.Lock()
	for path := range s.failedRoutes {
		if path.gateway == gateway {
			delete(s.failedRoutes, path)
			delete(s.directFailed, path.remote)
		}
	}
	for leaseKey := range s.failedLeases {
		if leaseKey.gateway == gateway {
			delete(s.failedLeases, leaseKey)
			delete(s.directFailed, leaseKey.remote)
		}
	}
	s.remoteMu.Unlock()
	s.clearRouteFastCache()
	if s.onPeerRouteChanged.Load() != nil {
		s.peerRouteNotifyMu.Lock()
		for remote, state := range s.lastPeerRouteState {
			if state.gateway == gateway || state.nextHop == gateway {
				delete(s.lastPeerRouteState, remote)
			}
		}
		s.peerRouteNotifyMu.Unlock()
	}
	s.remoteMu.Lock()
	drain.active--
	if drain.active == 0 {
		delete(s.drainingGateways, gateway)
		close(drain.done)
	}
	s.remoteMu.Unlock()
}

// ResetPreparedRoutes invalidates all cached prepared routes so subsequent
// dials re-establish transport sessions after an OS network-change session reset.
func (s *StreamingTunnelSender) ResetPreparedRoutes() {
	if s == nil {
		return
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	s.remoteMu.Lock()
	clear(s.failedRoutes)
	clear(s.failedLeases)
	clear(s.directFailed)
	s.generation++
	generation := s.generation
	s.remoteMu.Unlock()
	s.clearRouteFastCache()
	s.execution.InvalidateRoutes(generation)
	s.clearPeerRouteNotifyState()
}

// ClearFailurePenalties removes cached route/lease/direct failure marks so
// recovery after an OS network change is not delayed by stale penalties.
func (s *StreamingTunnelSender) ClearFailurePenalties() {
	if s == nil {
		return
	}
	s.remoteMu.Lock()
	clear(s.failedRoutes)
	clear(s.failedLeases)
	clear(s.directFailed)
	s.remoteMu.Unlock()
}

// RetireFailedRemote retires the currently installed route for remote after an
// L4 DomainRouteTable transport/circuit send failure.
func (s *StreamingTunnelSender) RetireFailedRemote(remote foundation.Hash, err error) {
	if s == nil || remote == (foundation.Hash{}) {
		return
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	if receipt, ok := s.execution.RouteReceipt(remote); ok {
		_ = s.retireFailedRoute(receipt, err)
	}
}

func (s *StreamingTunnelSender) notifyPreparedRoute(remote foundation.Hash) {
	if s != nil && s.onPreparedRoute != nil && remote != (foundation.Hash{}) {
		s.onPreparedRoute(remote, s.execution)
	}
}

// ObserveRouteRTT records a clean Karn's-rule streaming RTT observation on the
// currently active lease for remote and updates gateway peer profiles.
func (s *StreamingTunnelSender) ObserveRouteRTT(remote foundation.Hash, _ string, rtt time.Duration) {
	if s == nil || remote == (foundation.Hash{}) || rtt <= 0 {
		return
	}
	receipt, ok := s.execution.RouteReceipt(remote)
	if !ok {
		return
	}
	rttMicros := uint64(max(rtt.Microseconds(), 1))
	if s.profiles != nil && receipt.Gateway != (foundation.Hash{}) {
		s.profiles.RecordTransportRTT(receipt.Gateway, rttMicros)
	}
	key := failedLeasePath{remote: remote, gateway: receipt.Gateway, tunnelID: receipt.TunnelID}
	now := s.now()
	s.telemetryMu.Lock()
	entry := s.getOrInsertTelemetryLocked(key, now)
	samples := entry.samples.Load()
	ewma := entry.ewmaMicros.Load()
	if samples == 0 || ewma == 0 {
		entry.ewmaMicros.Store(rttMicros)
	} else {
		entry.ewmaMicros.Store((ewma*7 + rttMicros) / 8)
	}
	entry.samples.Store(samples + 1)
	entry.lastUsed.Store(now)
	s.telemetryMu.Unlock()
}

// ObserveRoutePacketOutcome records sent/retransmitted packet counts on the
// currently active lease for remote.
func (s *StreamingTunnelSender) ObserveRoutePacketOutcome(remote foundation.Hash, _ string, sent, retransmitted uint64) {
	noCounts := sent == 0 && retransmitted == 0
	if s == nil || remote == (foundation.Hash{}) || noCounts {
		return
	}
	receipt, ok := s.execution.RouteReceipt(remote)
	if !ok {
		return
	}
	key := failedLeasePath{remote: remote, gateway: receipt.Gateway, tunnelID: receipt.TunnelID}
	now := s.now()
	var entry *leaseTelemetry
	if snap := s.pathTelemetry.Load(); snap != nil {
		entry = (*snap)[key]
	}
	if entry == nil {
		s.telemetryMu.Lock()
		entry = s.getOrInsertTelemetryLocked(key, now)
		s.telemetryMu.Unlock()
	}
	newSent := entry.sent.Load()
	if sent > 0 {
		newSent = entry.sent.Add(sent)
	}
	if retransmitted > 0 {
		entry.retransmitted.Add(retransmitted)
	}
	entry.lastUsed.Store(now)
	// Keep window bounded so recent recovery isn't drowned by ancient history.
	if newSent > 4096 {
		s.telemetryMu.Lock()
		if curSent := entry.sent.Load(); curSent > 4096 {
			subSent := curSent / 2
			entry.sent.Add(^subSent + 1)
			if curRetx := entry.retransmitted.Load(); curRetx > 0 {
				subRetx := curRetx / 2
				if subRetx > 0 {
					entry.retransmitted.Add(^subRetx + 1)
				}
			}
		}
		s.telemetryMu.Unlock()
	}
}

// ObserveInboundNetwork is a no-op for single-network senders; cross-network
// MigrationDomains handle inbound network observations in L7 MigrationCoordinator.
func (s *StreamingTunnelSender) ObserveInboundNetwork(foundation.Hash, string, bool) {}

// +checklocks:s.telemetryMu
func (s *StreamingTunnelSender) getOrInsertTelemetryLocked(key failedLeasePath, now uint64) *leaseTelemetry {
	var current map[failedLeasePath]*leaseTelemetry
	if snap := s.pathTelemetry.Load(); snap != nil {
		current = *snap
		if entry, ok := current[key]; ok {
			return entry
		}
	}
	next := make(map[failedLeasePath]*leaseTelemetry, len(current)+1)
	maps.Copy(next, current)
	if s.telemetryCap > 0 && len(next) >= s.telemetryCap {
		var oldestKey failedLeasePath
		var oldestTime uint64
		first := true
		for k, v := range next {
			used := v.lastUsed.Load()
			earlier := used < oldestTime
			tieBreak := used == oldestTime && failedLeasePathLess(k, oldestKey)
			if first || earlier || tieBreak {
				oldestKey, oldestTime, first = k, used, false
			}
		}
		if !first {
			delete(next, oldestKey)
		}
	}
	entry := &leaseTelemetry{}
	entry.lastUsed.Store(now)
	next[key] = entry
	s.pathTelemetry.Store(&next)
	return entry
}

func telemetryScoreMicros(entry *leaseTelemetry) (uint64, bool) {
	if entry == nil {
		return 0, false
	}
	ewma := entry.ewmaMicros.Load()
	if entry.samples.Load() == 0 || ewma == 0 {
		return 0, false
	}
	var loss float64
	if sent := entry.sent.Load(); sent > 0 {
		loss = float64(entry.retransmitted.Load()) / float64(sent)
	}
	return uint64(float64(ewma) * (1 + 8*loss)), true
}

func localPublicationFingerprint(database *controlplanenetdb.Database, owner foundation.Hash) (foundation.Hash, foundation.I2NPStoreType) {
	kind, raw, ok := database.StoredLocalLeaseSet(owner)
	if !ok {
		return foundation.Hash{}, 0
	}
	return foundation.Sum(raw), kind
}

func (s *StreamingTunnelSender) ReleaseSensitive() {
	if s == nil {
		return
	}
	s.releaseOnce.Do(func() {
		s.releasedFlag.Store(true)
		if s.cancelPreparation != nil {
			s.cancelPreparation()
		}
		s.execution.BeginRelease()
		s.lifecycleMu.Lock()
		s.released = true
		s.lifecycleMu.Unlock()
		s.releaseReplyReservations()
		s.replies.Wait()
		s.preparing.Wait()
		s.execution.ReleaseSensitive()
		s.remoteMu.Lock()
		releaseRemoteELSPolicies(s.remoteELS)
		s.remoteELS = nil
		clear(s.replyGates)
		clear(s.handshakes)
		s.replyGateCount.Store(0)
		clear(s.failedRoutes)
		clear(s.failedLeases)
		clear(s.directFailed)
		s.remoteMu.Unlock()
		s.clearRouteFastCache()
		s.seedMu.Lock()
		clear(s.seedCache[:])
		clear(s.inflightSeeds)
		s.seedMu.Unlock()
		s.onPeerRouteChanged.Store(nil)
		s.peerRouteNotifyMu.Lock()
		clear(s.lastPeerRouteState)
		s.peerRouteNotifyMu.Unlock()
	})
}

func (s *StreamingTunnelSender) SendTunnel(ctx context.Context, delivery dataplane.StreamingTunnelDelivery) error {
	if s == nil || delivery.Protocol == 0 {
		return dataplane.StreamingTunnelErrTunnelProtocol
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.beginRouteUse(delivery.To, nil)
	defer s.endRouteUse(delivery.To)
	shouldNotifyPunch, err := s.sendTunnelLocked(ctx, delivery)
	if err == nil && shouldNotifyPunch {
		// Invoke outside lifecycleMu.RLock() to keep lock ordering acyclic.
		s.onRelayedEstablished(delivery.To)
	}
	return err
}

func (s *StreamingTunnelSender) sendTunnelLocked(ctx context.Context, delivery dataplane.StreamingTunnelDelivery) (bool, error) {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return false, dataplane.RouterErrDataPlaneConfig
	}
	if delivery.From != s.owner {
		return false, dataplane.RouterErrGarlicDestination
	}
	sendCtx, cancelSend := s.prepareContext(ctx)
	defer cancelSend()
	for {
		if err := sendCtx.Err(); err != nil {
			return false, err
		}
		if err := s.waitForRatchetReply(sendCtx, delivery.To); err != nil {
			return false, err
		}
		receipt, err := s.execution.SendTunnelWithReceipt(sendCtx, delivery)
		if err == nil {
			shouldNotifyPunch := !receipt.Direct &&
				delivery.Protocol == dataplane.DatagramProtocolSession &&
				s.pathPolicy.Mode == destination.PathDirectFirst &&
				s.onRelayedEstablished != nil
			return shouldNotifyPunch, nil
		}
		if !errors.Is(err, dataplane.RouterErrPreparedRouteMissing) {
			if s.logger != nil {
				s.logger.Debug("streaming tunnel send failed", "target", foundation.EncodeI2PBase64(delivery.To[:]), "error", err)
			}
			// The payload was admitted to the failed installation; replaying
			// it on a re-acquired route would duplicate the delivery.
			return false, s.retireFailedRoute(receipt, err)
		}
		if s.preparationCtx != nil && s.preparationCtx.Err() != nil && ctx.Err() == nil {
			return false, dataplane.RouterErrDataPlaneConfig
		}
		// A missing or superseded route has not transmitted this payload.
		// Publication renewal may replace it while preparation is in flight.
		if _, err = s.prepare(ctx, delivery.To); err != nil && !errors.Is(err, dataplane.RouterErrRouteGeneration) {
			if s.logger != nil {
				s.logger.Debug("streaming route preparation failed", "target", foundation.EncodeI2PBase64(delivery.To[:]), "error", err)
			}
			return false, err
		}
	}
}

func (s *StreamingTunnelSender) retireFailedRoute(receipt dataplane.RouterPreparedRouteReceipt, err error) error {
	if errors.Is(err, dataplane.TunnelErrCircuitNotFound) || errors.Is(err, dataplane.RouterErrSessionUnavailable) ||
		errors.Is(err, dataplane.RouterErrSSU2Session) || errors.Is(err, dataplane.RouterErrSSU2SendStalled) {
		recordDirect := !errors.Is(err, dataplane.TunnelErrCircuitNotFound)
		s.retireUnresponsiveRoute(receipt, min(receipt.Expires, s.now()+sendFailureMarkMillis), recordDirect)
	}
	return err
}

// PrepareDestination resolves and caches a route without sending application data.
// The last departing waiter cancels and joins its coalesced preparation worker.
func (s *StreamingTunnelSender) PrepareDestination(ctx context.Context, remote foundation.Hash) error {
	if s == nil {
		return dataplane.RouterErrDataPlaneConfig
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return dataplane.RouterErrDataPlaneConfig
	}
	s.beginRouteUse(remote, nil)
	defer s.endRouteUse(remote)
	if s.tryPreparedRouteFastPath(remote) {
		return nil
	}
	_, err := s.prepareCurrentGeneration(ctx, remote)
	return err
}

// +checklocksread:s.lifecycleMu
// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) prepareCurrentGeneration(ctx context.Context, remote foundation.Hash) (dataplane.RouterPreparedRouteReceipt, error) {
	for {
		receipt, err := s.prepare(ctx, remote)
		if !errors.Is(err, dataplane.RouterErrRouteGeneration) {
			return receipt, err
		}
	}
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) prepare(ctx context.Context, remote foundation.Hash) (dataplane.RouterPreparedRouteReceipt, error) {
	if err := ctx.Err(); err != nil {
		return dataplane.RouterPreparedRouteReceipt{}, err
	}
	s.remoteMu.Lock()
	if s.waiters >= s.waiterCapacity {
		s.remoteMu.Unlock()
		return dataplane.RouterPreparedRouteReceipt{}, dataplane.RouterErrRoutePreparationBusy
	}
	s.waiters++
	joinedAt := s.evictionSeq
	s.remoteMu.Unlock()
	defer func() { s.remoteMu.Lock(); s.waiters--; s.remoteMu.Unlock() }()
	pending, receipt, err := s.startPreparation(ctx, remote)
	if err != nil {
		return dataplane.RouterPreparedRouteReceipt{}, err
	}
	if pending == nil {
		return receipt, nil
	}
	defer func() {
		s.remoteMu.Lock()
		pending.waiters--
		last := pending.waiters == 0
		if last {
			pending.cancel()
		}
		s.remoteMu.Unlock()
		if last {
			<-pending.done
		}
	}()
	select {
	case <-pending.done:
		if pending.evictedAt != 0 && joinedAt >= pending.evictedAt {
			return dataplane.RouterPreparedRouteReceipt{}, dataplane.RouterErrRouteGeneration
		}
		return pending.receipt, pending.err
	case <-ctx.Done():
		return dataplane.RouterPreparedRouteReceipt{}, ctx.Err()
	}
}

// +checklocksexclude:s.remoteMu
// +checklocksexclude:s.routeCacheMu
func (s *StreamingTunnelSender) startPreparation(waitCtx context.Context, remote foundation.Hash) (*routePreparation, dataplane.RouterPreparedRouteReceipt, error) {
	s.remoteMu.Lock()
	key := routePreparationKey{remote: remote, generation: s.generation}
	if pending, ok := s.pending[key]; ok {
		if pending.evictedAt != 0 {
			// A new caller must not inherit the disconnected attempt's
			// result. Let the old worker relinquish its bounded slot.
			s.remoteMu.Unlock()
			select {
			case <-pending.done:
				return nil, dataplane.RouterPreparedRouteReceipt{}, dataplane.RouterErrRouteGeneration
			case <-waitCtx.Done():
				return nil, dataplane.RouterPreparedRouteReceipt{}, waitCtx.Err()
			}
		}
		pending.waiters++
		s.remoteMu.Unlock()
		return pending, dataplane.RouterPreparedRouteReceipt{}, nil
	}
	_, isELS := s.remoteELS[remote]
	if s.execution.HasRoute(remote, s.generation) {
		if receipt, ok := s.execution.RouteReceipt(remote); ok && s.drainingGateways[receipt.Gateway] == nil {
			var revBefore uint64
			if !isELS {
				revBefore = s.database.LeaseSetRevisionFor(s.owner, remote)
			}
			if s.routeStillUsable(receipt) {
				s.remoteMu.Unlock()
				if !isELS && revBefore != 0 && s.database.LeaseSetRevisionFor(s.owner, remote) == revBefore {
					s.putRouteFastCache(remote, receipt, remote, revBefore)
				}
				return nil, receipt, nil
			}
			if s.execution.RetireUnresponsiveRoute(receipt) {
				s.recordFailedRouteLocked(receipt, receipt.Expires)
			}
		}
	}
	if len(s.pending) >= s.pendingCapacity {
		s.remoteMu.Unlock()
		return nil, dataplane.RouterPreparedRouteReceipt{}, dataplane.RouterErrRoutePreparationBusy
	}
	policy, encrypted := s.remoteELS[remote]
	if encrypted {
		policy.Secret = append([]byte(nil), policy.Secret...)
	}
	ctx, cancel := context.WithTimeout(s.preparationCtx, s.preparationTimeout)
	pending := &routePreparation{
		remote: remote, initialEvictionSeq: s.evictionSeq,
		done: make(chan struct{}), cancel: cancel, waiters: 1,
	}
	s.pending[key] = pending
	s.preparing.Add(1)
	s.remoteMu.Unlock()
	go func() {
		doneClosed := false
		defer func() {
			if !doneClosed {
				close(pending.done)
			}
		}()
		defer s.preparing.Done()
		defer clear(policy.Secret)
		defer clear(policy.Authorization.DHPrivate[:])
		defer clear(policy.Authorization.PSK[:])
		defer cancel()
		route, lsRev, err := s.resolveRouteWithRevision(ctx, pending, key.generation, policy, encrypted)
		var receipt dataplane.RouterPreparedRouteReceipt
		var retirePrevious func()
		s.remoteMu.Lock()
		if err == nil {
			switch {
			case pending.evictedAt != 0:
				err = context.Canceled
			case s.generation != key.generation:
				err = dataplane.RouterErrRouteGeneration
			default:
				receipt, retirePrevious, err = s.execution.InstallRouteWithReceiptDeferred(route)
			}
		}
		pending.receipt = receipt
		pending.err = err
		delete(s.pending, key)
		s.remoteMu.Unlock()
		clear(route.KeyData)
		clear(route.UnboundKeyData[:])
		clear(route.LegacyKey[:])
		clear(route.LocalLeaseSet)
		var (
			notifySnap destination.PeerRouteSnapshot
			notifyCB   func(destination.PeerRouteSnapshot)
			shouldFire bool
		)
		if err == nil {
			if !encrypted && lsRev != 0 && s.database.LeaseSetRevisionFor(s.owner, remote) == lsRev {
				s.putRouteFastCache(remote, receipt, remote, lsRev)
			}
			s.notifyPreparedRoute(remote)
			notifySnap, notifyCB, shouldFire = s.preparePeerRouteNotificationForReceipt(receipt)
		}
		close(pending.done)
		doneClosed = true
		if shouldFire && notifyCB != nil {
			notifyCB(notifySnap)
		}
		if retirePrevious != nil {
			retirePrevious()
		}
	}()
	return pending, dataplane.RouterPreparedRouteReceipt{}, nil
}

func (s *StreamingTunnelSender) resolveRoute(ctx context.Context, remote foundation.Hash, generation uint64, policy RemoteELSContext, encrypted bool) (dataplane.RouterPreparedRoute, error) {
	s.remoteMu.RLock()
	pending := &routePreparation{remote: remote, initialEvictionSeq: s.evictionSeq}
	s.remoteMu.RUnlock()
	route, _, err := s.resolveRouteWithRevision(ctx, pending, generation, policy, encrypted)
	return route, err
}

func (s *StreamingTunnelSender) resolveRouteWithRevision(ctx context.Context, pending *routePreparation, generation uint64, policy RemoteELSContext, encrypted bool) (dataplane.RouterPreparedRoute, uint64, error) {
	remote := pending.remote
	route := dataplane.RouterPreparedRoute{Owner: s.owner, Remote: remote, Generation: generation}
	var set2 *foundation.NetworkDatabaseLeaseSet2
	var legacy *foundation.NetworkDatabaseLeaseSet
	var err error
	var encryptedExpires uint64
	var lsRev uint64
	if encrypted {
		set2, encryptedExpires, err = s.resolveEncryptedLeaseSet(ctx, policy)
	} else {
		set2, legacy, lsRev, err = s.resolveLeaseSetWithRevision(ctx, remote)
	}
	if err != nil {
		return route, 0, err
	}
	if encrypted {
		defer func() {
			if set2 != nil {
				clear(set2.Bytes())
			}
		}()
	}
	now := s.now()
	var lease foundation.NetworkDatabaseLease
	var outbound controlplanetunnel.Entry
	var circuit dataplane.TunnelCircuitInfo
	var entries []controlplanetunnel.Entry
	found, exhausted := false, false
	var (
		lastPrepareErr        error
		preparedZeroHop       bool
		deadOutboundExhausted bool
	)
	for pass := 0; ; pass++ {
		pick := s.leaseNext.Add(1) - 1
		leaseCount := 0
		var leaseBuf [16]foundation.NetworkDatabaseLease
		var ranked2 []foundation.NetworkDatabaseLease
		if set2 != nil {
			key, keyErr := set2.SelectUsableEncryptionKey(now, s.outboundCryptoTypes...)
			if keyErr != nil {
				return route, 0, keyErr
			}
			clear(route.KeyData)
			route.KeyType, route.KeyData = key.Type, append([]byte(nil), key.Data...)
			clear(route.UnboundKeyData[:])
			route.HasUnboundX25519 = false
			if key.Type != foundation.CryptoX25519 && s.allowsOutboundX25519() {
				if xKey, xErr := set2.SelectEncryptionKey(foundation.CryptoX25519); xErr == nil && len(xKey.Data) == 32 {
					copy(route.UnboundKeyData[:], xKey.Data)
					route.HasUnboundX25519 = true
				}
			}
			ranked2, err = s.rankedLeases2Into(leaseBuf[:0], *set2, remote, now, pick)
			leaseCount = len(ranked2)
			if err == nil && leaseCount > 0 {
				lease = ranked2[0]
			}
			route.Expires = leaseSet2Deadline(*set2)
			if encrypted {
				route.Expires = min(route.Expires, encryptedExpires)
			}
		} else {
			if !s.allowsOutboundX25519() {
				return route, 0, foundation.NetworkDatabaseErrNoSupportedEncryptionKey
			}
			clear(route.KeyData)
			route.KeyData = nil
			clear(route.UnboundKeyData[:])
			route.HasUnboundX25519 = false
			route.Legacy = true
			lease, route.LegacyKey, err = selectLegacyLease(*legacy, now, pick)
			leaseCount = legacy.LeaseCount()
			route.Expires = lease.EndDate
		}
		if err != nil {
			return route, 0, err
		}
		entries = s.pool.SelectableOutbound(now)
		lease, outbound, circuit, found, exhausted, deadOutboundExhausted, lastPrepareErr, preparedZeroHop, err = s.selectRoutePass(
			ctx, pending, set2, legacy, ranked2, lease, leaseCount, pick, entries, now,
		)
		if err != nil {
			return route, 0, err
		}
		if deadOutboundExhausted {
			return route, 0, errors.Join(dataplane.TunnelErrCircuitNotFound, lastPrepareErr)
		}
		if found || pass > 0 || !exhausted {
			if !found && lastPrepareErr != nil {
				return route, 0, lastPrepareErr
			}
			break
		}
		// Every usable (lease, circuit) combination is failure-marked. The
		// cached LeaseSet may predate a peer-side tunnel rebuild, so refresh it
		// once and re-resolve before reporting exhaustion.
		if encrypted {
			key, keyErr := encryptedLeaseSetDHTKey(policy.Identity, policy.Secret, s.now())
			if keyErr != nil || !s.refreshRemoteLeaseSet(ctx, key) {
				break
			}
			refreshedSet, refreshedExpires, decErr := s.decryptCachedEncryptedLeaseSet(key, policy)
			if decErr != nil {
				break
			}
			if set2 != nil {
				clear(set2.Bytes())
			}
			set2, encryptedExpires = refreshedSet, refreshedExpires
		} else {
			if !s.refreshRemoteLeaseSet(ctx, remote) {
				break
			}
			revBefore := s.database.LeaseSetRevisionFor(s.owner, remote)
			if refreshed, ok := s.database.LeaseSet2For(s.owner, remote); ok {
				set2, legacy, route.Legacy = &refreshed, nil, false
				lsRev = revBefore
			} else if refreshed, ok := s.database.LeaseSetFor(s.owner, remote); ok {
				set2, legacy, route.Legacy = nil, &refreshed, true
				lsRev = revBefore
			} else {
				break
			}
		}
		// The fetched copy is the current truth even when byte-identical to
		// the cached one: retrying its leases is how recovery is observed.
		s.clearFailureMarks(remote)
		now = s.now()
	}
	if !found {
		if s.logger != nil {
			matched, marked := 0, 0
			for _, entry := range entries {
				if entry.Direction != controlplanetunnel.Outbound || entry.Owner != s.owner {
					continue
				}
				matched++
				candidate, ok := s.tunnels.InspectCircuit(entry.ID)
				if !ok || candidate.Token != entry.Circuit || candidate.Owner != s.owner {
					continue
				}
				s.remoteMu.RLock()
				failedUntil := s.failedRoutes[failedRoutePath{remote: remote, circuit: entry.Circuit, gateway: lease.Gateway, tunnelID: lease.TunnelID}]
				s.remoteMu.RUnlock()
				if failedUntil > now {
					marked++
				}
			}
			s.logger.Debug("route resolve exhausted: circuit not found", "remote", foundation.EncodeI2PBase64(remote[:]), "entries", len(entries), "owner_matched", matched, "failure_marked", marked, "exhausted", exhausted)
		}
		return route, 0, dataplane.TunnelErrCircuitNotFound
	}
	if route.Legacy {
		route.Expires = lease.EndDate
	}
	if circuit.ExpiresAt != 0 {
		route.Expires = min(route.Expires, circuit.ExpiresAt)
	}
	route.Gateway, route.TunnelID, route.Circuit = lease.Gateway, lease.TunnelID, outbound.Circuit
	route.Direct = s.directByDefault
	route.Expires = min(route.Expires, lease.EndDate, outbound.Expires)
	route.PathExpires = route.Expires
	if storeType, stored, ok := s.database.StoredLocalLeaseSet(s.owner); ok {
		if route.Legacy || storeType == foundation.I2NPStoreLeaseSet2 {
			localExpires, deadlineErr := localLeaseSetDeadline(storeType, stored, now)
			if deadlineErr != nil {
				return route, 0, deadlineErr
			}
			route.Expires = min(route.Expires, localExpires)
			route.LocalLeaseSet, err = foundation.NetworkDatabaseMarshalDatabaseStore(s.owner, storeType, stored, 0, foundation.Hash{}, 0)
			if err != nil {
				return route, 0, err
			}
			route.LocalLeaseSet2 = storeType == foundation.I2NPStoreLeaseSet2
		}
	}
	if route.Expires <= now {
		return route, 0, dataplane.RouterErrLeaseSetExpired
	}
	if s.prepareTunnel != nil && !preparedZeroHop {
		targetPeer := circuit.FirstHop
		if targetPeer == (foundation.Hash{}) {
			targetPeer = lease.Gateway
		}
		if targetPeer != (foundation.Hash{}) && targetPeer != s.localRouter {
			if err := s.prepareTunnel(ctx, targetPeer); err != nil {
				return route, 0, err
			}
		}
	}
	s.seedLeaseGateway(ctx, outbound, lease.Gateway)
	return route, lsRev, nil
}

type outboundRouteCandidate struct {
	entry    controlplanetunnel.Entry
	circuit  dataplane.TunnelCircuitInfo
	failures int
}

func (s *StreamingTunnelSender) prepareOutboundCandidates(
	dst []outboundRouteCandidate,
	remote foundation.Hash,
	entries []controlplanetunnel.Entry,
	now uint64,
) []outboundRouteCandidate {
	candidates := dst[:0]
	for _, entry := range entries {
		if entry.Direction != controlplanetunnel.Outbound || entry.Owner != s.owner {
			continue
		}
		candidate, ok := s.tunnels.InspectCircuit(entry.ID)
		if !ok || candidate.Token != entry.Circuit || candidate.Owner != s.owner {
			continue
		}
		if candidate.ExpiresAt != 0 && candidate.ExpiresAt <= now {
			continue
		}
		candidates = append(candidates, outboundRouteCandidate{entry: entry, circuit: candidate})
	}
	if len(candidates) == 0 {
		return candidates
	}
	s.remoteMu.RLock()
	if len(s.failedRoutes) > 0 {
		for path, until := range s.failedRoutes {
			if path.remote != remote || until <= now {
				continue
			}
			for i := range candidates {
				if candidates[i].entry.Circuit == path.circuit {
					candidates[i].failures++
				}
			}
		}
	}
	s.remoteMu.RUnlock()
	return candidates
}

func (s *StreamingTunnelSender) selectPreparationGateway(ctx context.Context, pending *routePreparation, gateway foundation.Hash) error {
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	for {
		if pending.evictedAt != 0 {
			return context.Canceled
		}
		if s.evictionSeq-pending.initialEvictionSeq > gatewayEvictionHistory {
			return dataplane.RouterErrRouteGeneration
		}
		for seq := pending.initialEvictionSeq; seq < s.evictionSeq; seq++ {
			if s.evictedGateways[seq%gatewayEvictionHistory] == gateway {
				pending.evictedAt = seq + 1
				return context.Canceled
			}
		}
		drain := s.drainingGateways[gateway]
		if drain == nil {
			pending.gateway = gateway
			return nil
		}
		s.remoteMu.Unlock()
		select {
		case <-drain.done:
		case <-ctx.Done():
		}
		s.remoteMu.Lock()
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

func (s *StreamingTunnelSender) selectRoutePass(
	ctx context.Context,
	pending *routePreparation,
	set2 *foundation.NetworkDatabaseLeaseSet2,
	legacy *foundation.NetworkDatabaseLeaseSet,
	ranked2 []foundation.NetworkDatabaseLease,
	initialLease foundation.NetworkDatabaseLease,
	leaseCount int,
	pick uint64,
	entries []controlplanetunnel.Entry,
	now uint64,
) (
	lease foundation.NetworkDatabaseLease,
	outbound controlplanetunnel.Entry,
	circuit dataplane.TunnelCircuitInfo,
	found, exhausted, deadOutboundExhausted bool,
	lastPrepareErr error,
	preparedZeroHop bool,
	err error,
) {
	remote := pending.remote
	lease = initialLease
	var candidateBuf [16]outboundRouteCandidate
	candidates := s.prepareOutboundCandidates(candidateBuf[:0], remote, entries, now)
	deadFirstHopFailed := false
	var (
		incompatLease    foundation.NetworkDatabaseLease
		incompatOutbound controlplanetunnel.Entry
		incompatCircuit  dataplane.TunnelCircuitInfo
		incompatFound    bool
	)
	for attempt := 0; attempt < leaseCount && !found; attempt++ {
		if attempt != 0 {
			lease, err = nextCandidateLease(set2, legacy, ranked2, now, pick+uint64(attempt), attempt)
			if err != nil {
				return lease, outbound, circuit, false, exhausted, false, lastPrepareErr, preparedZeroHop, err
			}
		}
		if err = s.selectPreparationGateway(ctx, pending, lease.Gateway); err != nil {
			return lease, outbound, circuit, false, exhausted, false, lastPrepareErr, preparedZeroHop, err
		}
		if err = ctx.Err(); err != nil {
			return lease, outbound, circuit, false, exhausted, false, lastPrepareErr, preparedZeroHop, err
		}
		var leasePrepErr error
		var leaseDeadFirstHop bool
		var leasePreparedZeroHop bool
		candidates, outbound, circuit, found, exhausted, leaseDeadFirstHop, leasePrepErr, leasePreparedZeroHop, incompatLease, incompatOutbound, incompatCircuit, incompatFound, err = s.selectLeaseOutbound(
			ctx, remote, lease, candidates, now, exhausted, incompatLease, incompatOutbound, incompatCircuit, incompatFound,
		)
		if err != nil {
			return lease, outbound, circuit, false, exhausted, false, leasePrepErr, leasePreparedZeroHop, err
		}
		if leaseDeadFirstHop {
			deadFirstHopFailed = true
		}
		if leasePrepErr != nil {
			lastPrepareErr = leasePrepErr
		}
		if leasePreparedZeroHop {
			preparedZeroHop = true
		}
	}
	if !found && incompatFound && !exhausted {
		if err = s.selectPreparationGateway(ctx, pending, incompatLease.Gateway); err != nil {
			return lease, outbound, circuit, false, exhausted, false, lastPrepareErr, preparedZeroHop, err
		}
		return incompatLease, incompatOutbound, incompatCircuit, true, exhausted, false, lastPrepareErr, preparedZeroHop, nil
	}
	deadOutboundExhausted = !found && deadFirstHopFailed && len(candidates) == 0
	return lease, outbound, circuit, found, exhausted, deadOutboundExhausted, lastPrepareErr, preparedZeroHop, nil
}

func (s *StreamingTunnelSender) selectLeaseOutbound(
	ctx context.Context,
	remote foundation.Hash,
	lease foundation.NetworkDatabaseLease,
	candidates []outboundRouteCandidate,
	now uint64,
	exhausted bool,
	incompatLease foundation.NetworkDatabaseLease,
	incompatOutbound controlplanetunnel.Entry,
	incompatCircuit dataplane.TunnelCircuitInfo,
	incompatFound bool,
) (
	[]outboundRouteCandidate,
	controlplanetunnel.Entry,
	dataplane.TunnelCircuitInfo,
	bool, bool, bool,
	error, bool,
	foundation.NetworkDatabaseLease,
	controlplanetunnel.Entry,
	dataplane.TunnelCircuitInfo,
	bool,
	error,
) {
	var lastPrepareErr error
	var deadFirstHopFailed bool
	for {
		outbound, circuit, found, leaseExhausted, entryExhausted, fbOut, fbCirc, fbFound := s.selectOutboundFromCandidates(remote, lease, candidates, now)
		if fbFound && !incompatFound {
			incompatLease, incompatOutbound, incompatCircuit, incompatFound = lease, fbOut, fbCirc, true
		}
		if leaseExhausted {
			return candidates, controlplanetunnel.Entry{}, dataplane.TunnelCircuitInfo{}, false, true, deadFirstHopFailed, lastPrepareErr, false, incompatLease, incompatOutbound, incompatCircuit, incompatFound, nil
		}
		if entryExhausted {
			exhausted = true
		}
		if !found || s.prepareTunnel == nil {
			return candidates, outbound, circuit, found, exhausted, deadFirstHopFailed, lastPrepareErr, false, incompatLease, incompatOutbound, incompatCircuit, incompatFound, nil
		}
		targetPeer := circuit.FirstHop
		if targetPeer == (foundation.Hash{}) {
			targetPeer = lease.Gateway
		}
		if targetPeer == (foundation.Hash{}) || targetPeer == s.localRouter {
			return candidates, outbound, circuit, true, exhausted, deadFirstHopFailed, lastPrepareErr, false, incompatLease, incompatOutbound, incompatCircuit, incompatFound, nil
		}
		prepErr := s.prepareTunnel(ctx, targetPeer)
		if prepErr == nil {
			return candidates, outbound, circuit, true, exhausted, deadFirstHopFailed, lastPrepareErr, true, incompatLease, incompatOutbound, incompatCircuit, incompatFound, nil
		}
		if !s.markPreparedRouteFailure(ctx, dataplane.RouterPreparedRouteReceipt{
			Remote: remote, Circuit: outbound.Circuit, Gateway: lease.Gateway, TunnelID: lease.TunnelID,
		}, min(outbound.Expires, now+sendFailureMarkMillis)) {
			return candidates, controlplanetunnel.Entry{}, dataplane.TunnelCircuitInfo{}, false, exhausted, deadFirstHopFailed, prepErr, false, incompatLease, incompatOutbound, incompatCircuit, incompatFound, prepErr
		}
		lastPrepareErr = prepErr
		if circuit.FirstHop == (foundation.Hash{}) {
			return candidates, controlplanetunnel.Entry{}, dataplane.TunnelCircuitInfo{}, false, true, deadFirstHopFailed, lastPrepareErr, false, incompatLease, incompatOutbound, incompatCircuit, incompatFound, nil
		}
		deadFirstHop := circuit.FirstHop
		deadFirstHopFailed = true
		candidates = s.dropDeadFirstHopCandidates(candidates, deadFirstHop)
		if incompatFound && incompatCircuit.FirstHop == deadFirstHop {
			incompatLease, incompatOutbound, incompatCircuit, incompatFound = foundation.NetworkDatabaseLease{}, controlplanetunnel.Entry{}, dataplane.TunnelCircuitInfo{}, false
		}
	}
}

func (s *StreamingTunnelSender) markPreparedRouteFailure(ctx context.Context, receipt dataplane.RouterPreparedRouteReceipt, expires uint64) bool {
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	// Eviction cancels the preparation under this same lock. A late failure
	// must not repopulate the exclusion just removed for this gateway.
	if ctx.Err() != nil {
		return false
	}
	s.recordFailedRouteLocked(receipt, expires)
	return true
}

func (s *StreamingTunnelSender) dropDeadFirstHopCandidates(candidates []outboundRouteCandidate, deadFirstHop foundation.Hash) []outboundRouteCandidate {
	kept := candidates[:0]
	for _, cand := range candidates {
		if cand.circuit.FirstHop == deadFirstHop {
			if s.onOutboundUnreachable != nil {
				s.onOutboundUnreachable(cand.entry, deadFirstHop)
			}
			continue
		}
		kept = append(kept, cand)
	}
	return kept
}

func nextCandidateLease(
	set2 *foundation.NetworkDatabaseLeaseSet2,
	legacy *foundation.NetworkDatabaseLeaseSet,
	ranked2 []foundation.NetworkDatabaseLease,
	now, pick uint64,
	attempt int,
) (foundation.NetworkDatabaseLease, error) {
	if set2 != nil {
		return ranked2[attempt], nil
	}
	lease, _, err := selectLegacyLease(*legacy, now, pick)
	return lease, err
}

func (s *StreamingTunnelSender) selectOutboundFromCandidates(
	remote foundation.Hash,
	lease foundation.NetworkDatabaseLease,
	candidates []outboundRouteCandidate,
	now uint64,
) (
	outbound controlplanetunnel.Entry,
	circuit dataplane.TunnelCircuitInfo,
	found, leaseExhausted, exhausted bool,
	fallbackOutbound controlplanetunnel.Entry,
	fallbackCircuit dataplane.TunnelCircuitInfo,
	fallbackFound bool,
) {
	var outboundFailures, fallbackOutboundFailures int
	var gwTransports uint8
	if s.database != nil && lease.Gateway != (foundation.Hash{}) {
		if desc, ok := s.database.Routers().PeerDescriptor(lease.Gateway); ok {
			gwTransports = desc.TunnelTransports
		}
	}
	s.remoteMu.RLock()
	if len(s.failedLeases) > 0 {
		if ev, marked := s.failedLeases[failedLeasePath{remote: remote, gateway: lease.Gateway, tunnelID: lease.TunnelID}]; marked && ev.expires > now && ev.count >= silentLeaseCircuitThreshold {
			s.remoteMu.RUnlock()
			return outbound, circuit, false, true, false, fallbackOutbound, fallbackCircuit, false
		}
	}
	hasFailedRoutes := len(s.failedRoutes) > 0
	for i := range candidates {
		cand := &candidates[i]
		if hasFailedRoutes {
			if failedUntil := s.failedRoutes[failedRoutePath{remote: remote, circuit: cand.entry.Circuit, gateway: lease.Gateway, tunnelID: lease.TunnelID}]; failedUntil > now {
				exhausted = true
				continue
			}
		}
		if s.obepTransportIncompatible(cand.entry, lease.Gateway, gwTransports) {
			if !fallbackFound || preferOutboundCircuit(cand.entry, cand.failures, fallbackOutbound, fallbackOutboundFailures) {
				fallbackOutbound, fallbackCircuit, fallbackOutboundFailures, fallbackFound = cand.entry, cand.circuit, cand.failures, true
			}
			continue
		}
		if found && !preferOutboundCircuit(cand.entry, cand.failures, outbound, outboundFailures) {
			continue
		}
		outbound, circuit, outboundFailures, found = cand.entry, cand.circuit, cand.failures, true
	}
	s.remoteMu.RUnlock()
	return outbound, circuit, found, false, exhausted, fallbackOutbound, fallbackCircuit, fallbackFound
}

func (s *StreamingTunnelSender) obepTransportIncompatible(entry controlplanetunnel.Entry, gateway foundation.Hash, gwTransports uint8) bool {
	if s.database == nil || gwTransports == 0 || entry.HopCount == 0 || gateway == (foundation.Hash{}) {
		return false
	}
	obep := entry.Hops[entry.HopCount-1]
	if obep == (foundation.Hash{}) || obep == gateway {
		return false
	}
	desc, ok := s.database.Routers().PeerDescriptor(obep)
	return ok && desc.TunnelTransports != 0 && desc.TunnelTransports&gwTransports == 0
}

func preferOutboundCircuit(candidate controlplanetunnel.Entry, candidateFailures int, current controlplanetunnel.Entry, currentFailures int) bool {
	if candidateFailures != currentFailures {
		return candidateFailures < currentFailures
	}
	if candidate.LatencyMicros > 0 && current.LatencyMicros > 0 && candidate.LatencyMicros != current.LatencyMicros {
		return candidate.LatencyMicros < current.LatencyMicros
	}
	return candidate.Expires > current.Expires
}

func leaseSet2Deadline(set foundation.NetworkDatabaseLeaseSet2) uint64 {
	expires := (uint64(set.Header.Published) + uint64(set.Header.Expires)) * 1000
	if set.Header.Offline.Present() {
		expires = min(expires, uint64(set.Header.Offline.Expires)*1000)
	}
	return expires
}

func localLeaseSetDeadline(kind foundation.I2NPStoreType, raw []byte, now uint64) (uint64, error) {
	if kind == foundation.I2NPStoreLeaseSet2 {
		set, err := foundation.NetworkDatabaseParseLeaseSet2(raw)
		if err != nil {
			return 0, err
		}
		var latest uint64
		leases := set.Leases()
		for {
			lease, ok, err := leases.Next()
			if err != nil {
				return 0, err
			}
			if !ok {
				break
			}
			latest = max(latest, uint64(lease.EndDate)*1000)
		}
		expires := min(leaseSet2Deadline(set), latest)
		if expires <= now {
			return 0, dataplane.RouterErrLeaseSetExpired
		}
		return expires, nil
	}
	set, err := foundation.NetworkDatabaseParseLeaseSet(raw)
	if err != nil {
		return 0, err
	}
	var expires uint64
	leases := set.Leases()
	for {
		lease, ok, err := leases.Next()
		if err != nil {
			return 0, err
		}
		if !ok {
			break
		}
		expires = max(expires, lease.EndDate)
	}
	if expires <= now {
		return 0, dataplane.RouterErrLeaseSetExpired
	}
	return expires, nil
}

type seedCacheKey struct {
	endpoint foundation.Hash
	gateway  foundation.Hash
}

type streamingSeedCacheEntry struct {
	endpoint   foundation.Hash
	gateway    foundation.Hash
	expires    uint64
	retryAfter uint64
	inFlight   bool
}

func ValidateRemoteELSContexts(policies map[foundation.Hash]RemoteELSContext) error {
	validated, err := cloneValidatedRemoteELS(policies)
	releaseRemoteELSPolicies(validated)
	return err
}

func cloneValidatedRemoteELS(policies map[foundation.Hash]RemoteELSContext) (map[foundation.Hash]RemoteELSContext, error) {
	updated := make(map[foundation.Hash]RemoteELSContext, len(policies))
	for hash, policy := range policies {
		cloneValidatedRemoteELSSelected := hash == (foundation.Hash{}) || policy.Identity.Hash() != hash || len(policy.Identity.Bytes()) == 0 || len(policy.Secret) > 0xffff
		if !cloneValidatedRemoteELSSelected {
			cloneValidatedRemoteELSSelected = (policy.Authorization.UseDH && policy.Authorization.UsePSK)
		}
		if cloneValidatedRemoteELSSelected {
			releaseRemoteELSPolicies(updated)
			return nil, dataplane.RouterErrDataPlaneConfig
		}
		if policy.Authorization.UseDH {
			private, privateErr := ecdh.X25519().NewPrivateKey(policy.Authorization.DHPrivate[:])
			public, publicErr := ecdh.X25519().NewPublicKey(policy.Authorization.DHPublic[:])
			if privateErr != nil || publicErr != nil || !bytes.Equal(private.PublicKey().Bytes(), public.Bytes()) {
				releaseRemoteELSPolicies(updated)
				return nil, dataplane.RouterErrDataPlaneConfig
			}
		}
		identity, consumed, err := foundation.ParseIdentity(append([]byte(nil), policy.Identity.Bytes()...))
		if err != nil || consumed != len(policy.Identity.Bytes()) {
			releaseRemoteELSPolicies(updated)
			return nil, dataplane.RouterErrDataPlaneConfig
		}
		policy.Identity = identity
		policy.Secret = append([]byte(nil), policy.Secret...)
		updated[hash] = policy
	}
	return updated, nil
}

func releaseRemoteELSPolicies(policies map[foundation.Hash]RemoteELSContext) {
	for hash, policy := range policies {
		clear(policy.Secret)
		clear(policy.Authorization.DHPrivate[:])
		clear(policy.Authorization.DHPublic[:])
		clear(policy.Authorization.PSK[:])
		policies[hash] = policy
		delete(policies, hash)
	}
}

// +checklocksexclude:s.seedMu
func (s *StreamingTunnelSender) seedLeaseGateway(ctx context.Context, outbound controlplanetunnel.Entry, gateway foundation.Hash) {
	// Direct OBEP RouterInfo seeding is permitted only on 1-hop private-network
	// tunnels where the OBEP is already our directly connected first hop.
	// Never directly dial a multi-hop OBEP (HopCount >= 2).
	if s.seedRouterInfo == nil || outbound.HopCount != 1 || gateway == (foundation.Hash{}) {
		return
	}
	endpoint := outbound.Hops[outbound.HopCount-1]
	if endpoint == (foundation.Hash{}) {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		now := s.now()
		s.seedMu.Lock()
		slot, done, waitDone, cached := s.claimSeedSlotLocked(endpoint, gateway, now)
		s.seedMu.Unlock()
		if cached {
			return
		}
		if waitDone != nil {
			select {
			case <-waitDone:
				continue
			case <-ctx.Done():
				return
			}
		}
		if slot == -1 {
			// Every cache slot is actively seeding; run directly without holding seedMu.
			_ = s.seedRouterInfo(ctx, endpoint, gateway)
			return
		}
		s.runClaimedSeed(ctx, slot, done, endpoint, gateway, outbound.Expires)
		return
	}
}

// +checklocks:s.seedMu
func (s *StreamingTunnelSender) claimSeedSlotLocked(endpoint, gateway foundation.Hash, now uint64) (slot int, done chan struct{}, waitDone <-chan struct{}, cached bool) {
	slot = -1
	key := seedCacheKey{endpoint: endpoint, gateway: gateway}
	for index := range s.seedCache {
		entry := s.seedCache[index]
		if entry.endpoint == endpoint && entry.gateway == gateway {
			if entry.inFlight {
				return -1, nil, s.inflightSeeds[key], false
			}
			if entry.expires > now || entry.retryAfter > now {
				return -1, nil, nil, true
			}
			slot = index
			break
		}
		if slot == -1 && !entry.inFlight && entry.expires <= now && entry.retryAfter <= now {
			slot = index
		}
	}
	if slot == -1 {
		for offset := range len(s.seedCache) {
			candidate := (int(s.seedNext) + offset) % len(s.seedCache)
			if !s.seedCache[candidate].inFlight {
				slot = candidate
				s.seedNext = uint8((candidate + 1) % len(s.seedCache))
				break
			}
		}
	}
	if slot == -1 {
		return -1, nil, nil, false
	}
	done = make(chan struct{})
	if s.inflightSeeds == nil {
		s.inflightSeeds = make(map[seedCacheKey]chan struct{}, 4)
	}
	s.inflightSeeds[key] = done
	s.seedCache[slot] = streamingSeedCacheEntry{
		endpoint: endpoint,
		gateway:  gateway,
		inFlight: true,
	}
	return slot, done, nil, false
}

// +checklocksexclude:s.seedMu
func (s *StreamingTunnelSender) runClaimedSeed(ctx context.Context, slot int, done chan struct{}, endpoint, gateway foundation.Hash, outboundExpires uint64) {
	key := seedCacheKey{endpoint: endpoint, gateway: gateway}
	updated := false
	defer func() {
		if !updated {
			s.seedMu.Lock()
			if s.inflightSeeds[key] == done {
				delete(s.inflightSeeds, key)
				if s.seedCache[slot].endpoint == endpoint && s.seedCache[slot].gateway == gateway && s.seedCache[slot].inFlight {
					s.seedCache[slot] = streamingSeedCacheEntry{}
				}
			}
			s.seedMu.Unlock()
		}
		close(done)
	}()

	err := s.seedRouterInfo(ctx, endpoint, gateway)
	if err != nil && ctx.Err() != nil {
		// Caller cancellation is not a peer failure; clear the slot so live
		// coalesced waiters can retry immediately without a 10s backoff.
		return
	}
	completedAt := s.now()
	entry := streamingSeedCacheEntry{endpoint: endpoint, gateway: gateway}
	if err != nil {
		entry.retryAfter = routeDeadline(completedAt, streamingSeedFailureBackoff)
	} else {
		entry.expires = outboundExpires
		if entry.expires <= completedAt {
			entry.expires = routeDeadline(completedAt, streamingSeedFailureBackoff)
		}
	}
	s.seedMu.Lock()
	if s.inflightSeeds[key] == done {
		delete(s.inflightSeeds, key)
		if s.seedCache[slot].endpoint == endpoint && s.seedCache[slot].gateway == gateway && s.seedCache[slot].inFlight {
			s.seedCache[slot] = entry
		}
	}
	updated = true
	s.seedMu.Unlock()
}

func (s *StreamingTunnelSender) routeStillUsable(receipt dataplane.RouterPreparedRouteReceipt) bool {
	now := s.now()
	nextHop, circuitValid := s.findUsableRouteNextHop(receipt, now)
	if !circuitValid {
		return false
	}
	if s.hasSession != nil && nextHop != (foundation.Hash{}) && nextHop != s.localRouter && !s.hasSession(nextHop) {
		return false
	}
	return s.remoteLeaseStillPresent(receipt, now)
}

func (s *StreamingTunnelSender) findUsableRouteNextHop(receipt dataplane.RouterPreparedRouteReceipt, now uint64) (foundation.Hash, bool) {
	if entry, ok := s.pool.HasOutbound(receipt.Circuit, now); ok && entry.Owner == s.owner && s.isLiveOwnedCircuit(entry.ID, entry.Circuit, now) {
		if entry.HopCount == 0 {
			return receipt.Gateway, true
		}
		return entry.Hops[0], true
	}
	if s.directOutbound == nil {
		return foundation.Hash{}, false
	}
	entry, ok := s.directOutbound(now)
	if !ok || entry.Circuit != receipt.Circuit || !s.isLiveOwnedCircuit(entry.ID, entry.Circuit, now) {
		return foundation.Hash{}, false
	}
	return receipt.Gateway, true
}

func (s *StreamingTunnelSender) isLiveOwnedCircuit(tunnelID uint32, token dataplane.TunnelCircuitToken, now uint64) bool {
	candidate, ok := s.tunnels.InspectCircuit(tunnelID)
	if !ok || candidate.Token != token || candidate.Owner != s.owner {
		return false
	}
	return candidate.ExpiresAt == 0 || candidate.ExpiresAt > now
}

func (s *StreamingTunnelSender) remoteLeaseStillPresent(receipt dataplane.RouterPreparedRouteReceipt, now uint64) bool {
	if set2, ok := s.database.LeaseSet2For(s.owner, receipt.Remote); ok {
		iter := set2.Leases()
		for {
			lease, ok, err := iter.Next()
			if !ok || err != nil {
				break
			}
			if uint64(lease.EndDate)*1000 > now && lease.Gateway == receipt.Gateway && lease.TunnelID == receipt.TunnelID {
				return true
			}
		}
		return false
	}
	if set, ok := s.database.LeaseSetFor(s.owner, receipt.Remote); ok {
		iter := set.Leases()
		for {
			lease, ok, err := iter.Next()
			if !ok || err != nil {
				break
			}
			if lease.EndDate > now && lease.Gateway == receipt.Gateway && lease.TunnelID == receipt.TunnelID {
				return true
			}
		}
		return false
	}
	return true
}

func (s *StreamingTunnelSender) resolveLeaseSet(ctx context.Context, target foundation.Hash) (*foundation.NetworkDatabaseLeaseSet2, *foundation.NetworkDatabaseLeaseSet, error) {
	set2, legacy, _, err := s.resolveLeaseSetWithRevision(ctx, target)
	return set2, legacy, err
}

func (s *StreamingTunnelSender) resolveLeaseSetWithRevision(ctx context.Context, target foundation.Hash) (*foundation.NetworkDatabaseLeaseSet2, *foundation.NetworkDatabaseLeaseSet, uint64, error) {
	if err := s.lookupLeaseSet(ctx, target); err != nil {
		return nil, nil, 0, err
	}
	revBefore := s.database.LeaseSetRevisionFor(s.owner, target)
	if set, ok := s.database.LeaseSet2For(s.owner, target); ok {
		return &set, nil, revBefore, nil
	}
	if set, ok := s.database.LeaseSetFor(s.owner, target); ok {
		return nil, &set, revBefore, nil
	}
	return nil, nil, 0, dataplane.RouterErrLeaseSetUnavailable
}

func (s *StreamingTunnelSender) resolveEncryptedLeaseSet(ctx context.Context, policy RemoteELSContext) (*foundation.NetworkDatabaseLeaseSet2, uint64, error) {
	key, err := encryptedLeaseSetDHTKey(policy.Identity, policy.Secret, s.now())
	if err != nil {
		return nil, 0, err
	}
	if err := s.lookupLeaseSet(ctx, key); err != nil {
		return nil, 0, err
	}
	return s.decryptCachedEncryptedLeaseSet(key, policy)
}

func (s *StreamingTunnelSender) decryptCachedEncryptedLeaseSet(key foundation.Hash, policy RemoteELSContext) (*foundation.NetworkDatabaseLeaseSet2, uint64, error) {
	set, found := s.database.EncryptedLeaseSetFor(s.owner, key)
	if !found {
		return nil, 0, dataplane.RouterErrLeaseSetUnavailable
	}
	inner, err := controlplanenetdb.DecryptEncryptedLeaseSet(set, policy.Identity, policy.Secret, policy.Authorization, s.now())
	if err != nil {
		return nil, 0, err
	}
	expires := (uint64(set.Published) + uint64(set.Expires)) * 1000
	if set.Offline.Present() {
		expires = min(expires, uint64(set.Offline.Expires)*1000)
	}
	// Blinding keys change at UTC midnight even if an outer record lives longer.
	expires = min(expires, (s.now()/86_400_000+1)*86_400_000)
	return &inner, expires, nil
}

func (s *StreamingTunnelSender) lookupLeaseSet(ctx context.Context, key foundation.Hash) error {
	result, err := s.requests.LookupLeaseSet(ctx, key)
	if err != nil {
		return err
	}
	select {
	case outcome, ok := <-result:
		if !ok {
			return dataplane.RouterErrLeaseSetUnavailable
		}
		return outcome.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// refreshRemoteLeaseSet forces one uncached LeaseSet lookup. A false return
// leaves the previously cached copy in place.
func (s *StreamingTunnelSender) refreshRemoteLeaseSet(ctx context.Context, remote foundation.Hash) bool {
	result, err := s.requests.LookupLeaseSetFresh(ctx, remote)
	if err != nil {
		return false
	}
	select {
	case outcome, ok := <-result:
		// A completed lookup may still carry a terminal error; only fresh
		// data justifies retrying marked combinations.
		return ok && outcome.Err == nil
	case <-ctx.Done():
		return false
	}
}
func encryptedLeaseSetDHTKey(identity foundation.Identity, secret []byte, now uint64) (foundation.Hash, error) {
	kind := identity.SigningKeyType()
	public, rest := identity.SigningKeyParts()
	if len(rest) != 0 {
		return foundation.Hash{}, controlplanenetdb.ErrEncryptedLeaseSet
	}
	blinded, err := foundation.BlindEncryptedLeaseSetPublic(kind, public, time.UnixMilli(int64(now)), secret)
	if err != nil {
		return foundation.Hash{}, err
	}
	var input [34]byte
	binary.BigEndian.PutUint16(input[:2], uint16(foundation.SigningRedDSASHA512Ed25519))
	copy(input[2:], blinded[:])
	return foundation.Sum(input[:]), nil
}

func (s *StreamingTunnelSender) rankedLeases2Into(dst []foundation.NetworkDatabaseLease, set foundation.NetworkDatabaseLeaseSet2, remote foundation.Hash, now, pick uint64) ([]foundation.NetworkDatabaseLease, error) {
	leases, err := collectUsableLeases2Into(dst, set, now)
	if err != nil {
		return nil, err
	}
	if len(leases) <= 1 {
		return leases, nil
	}
	deferZero := s.shouldDeferDirectLease0(set, remote, now, len(leases))
	preferDirectZero := s.pathPolicy.Mode != destination.PathRelayed && !deferZero && s.hasSession != nil && s.hasSession(leases[0].Gateway)
	type scoredLease struct {
		lease        foundation.NetworkDatabaseLease
		score        uint64
		order        uint64
		deferred     bool
		preferDirect bool
		hasScore     bool
		hasSession   bool
	}
	n := uint64(len(leases))
	offset := pick % n
	if deferZero && offset == 0 {
		offset = 1 % n
	}
	var itemsBuf [16]scoredLease
	var items []scoredLease
	if len(leases) <= len(itemsBuf) {
		items = itemsBuf[:len(leases)]
	} else {
		items = make([]scoredLease, len(leases))
	}
	anyMeasured := false
	if snap := s.pathTelemetry.Load(); snap != nil && len(*snap) > 0 {
		telemetry := *snap
		for i, l := range leases {
			if entry, ok := telemetry[failedLeasePath{remote: remote, gateway: l.Gateway, tunnelID: l.TunnelID}]; ok {
				if score, scored := telemetryScoreMicros(entry); scored {
					items[i].score = score
					items[i].hasScore = true
					anyMeasured = true
				}
			}
		}
	}
	for i, l := range leases {
		if !items[i].hasScore && s.profiles != nil && l.Gateway != (foundation.Hash{}) {
			if meanMicros, hasProfile := s.profiles.MeanRTTMicros(l.Gateway); hasProfile && meanMicros > 0 {
				items[i].score = meanMicros
				items[i].hasScore = true
				anyMeasured = true
			}
		}
		hasSess := s.hasSession != nil && s.hasSession(l.Gateway)
		if hasSess {
			anyMeasured = true
		}
		items[i].lease = l
		items[i].deferred = deferZero && i == 0
		items[i].preferDirect = preferDirectZero && i == 0
		items[i].hasSession = hasSess
		items[i].order = (uint64(i) + n - offset) % n
	}
	slices.SortStableFunc(items, func(a, b scoredLease) int {
		if a.deferred != b.deferred {
			if !a.deferred {
				return -1
			}
			return 1
		}
		if a.preferDirect != b.preferDirect {
			if a.preferDirect {
				return -1
			}
			return 1
		}
		if anyMeasured {
			if a.hasScore && b.hasScore && a.score != b.score {
				return cmp.Compare(a.score, b.score)
			}
			if a.hasScore != b.hasScore {
				if a.hasScore {
					return -1
				}
				return 1
			}
			if a.hasSession != b.hasSession {
				if a.hasSession {
					return -1
				}
				return 1
			}
		}
		return cmp.Compare(a.order, b.order)
	})
	for i, item := range items {
		leases[i] = item.lease
	}
	return leases, nil
}

func selectLease2(set foundation.NetworkDatabaseLeaseSet2, now uint64, pick uint64) (foundation.NetworkDatabaseLease, error) {
	iterator := set.Leases()
	var usable uint64
	for {
		lease, ok, err := iterator.Next()
		if err != nil {
			return foundation.NetworkDatabaseLease{}, err
		}
		if !ok {
			break
		}
		if uint64(lease.EndDate)*1000 > now {
			usable++
		}
	}
	if usable == 0 {
		return foundation.NetworkDatabaseLease{}, dataplane.RouterErrLeaseSetExpired
	}

	selected := pick % usable
	iterator = set.Leases()
	for {
		lease, ok, err := iterator.Next()
		if err != nil {
			return foundation.NetworkDatabaseLease{}, err
		}
		if !ok {
			return foundation.NetworkDatabaseLease{}, dataplane.RouterErrLeaseSetExpired
		}
		end := uint64(lease.EndDate) * 1000
		if end <= now {
			continue
		}
		if selected == 0 {
			return foundation.NetworkDatabaseLease{Gateway: lease.Gateway, TunnelID: lease.TunnelID, EndDate: end}, nil
		}
		selected--
	}
}

func selectLegacyLease(set foundation.NetworkDatabaseLeaseSet, now uint64, pick uint64) (foundation.NetworkDatabaseLease, cryptography.ElGamalPublicKey, error) {
	if len(set.EncryptionKey) != cryptography.ElGamalPublicKeySize {
		return foundation.NetworkDatabaseLease{}, cryptography.ElGamalPublicKey{}, dataplane.RouterErrUnsupportedEncryption
	}
	var recipient cryptography.ElGamalPublicKey
	copy(recipient[:], set.EncryptionKey)

	iterator := set.Leases()
	var usable uint64
	for {
		lease, ok, err := iterator.Next()
		if err != nil {
			return foundation.NetworkDatabaseLease{}, cryptography.ElGamalPublicKey{}, err
		}
		if !ok {
			break
		}
		if lease.EndDate > now {
			usable++
		}
	}
	if usable == 0 {
		return foundation.NetworkDatabaseLease{}, cryptography.ElGamalPublicKey{}, dataplane.RouterErrLeaseSetExpired
	}

	selected := pick % usable
	iterator = set.Leases()
	for {
		lease, ok, err := iterator.Next()
		if err != nil {
			return foundation.NetworkDatabaseLease{}, cryptography.ElGamalPublicKey{}, err
		}
		if !ok {
			return foundation.NetworkDatabaseLease{}, cryptography.ElGamalPublicKey{}, dataplane.RouterErrLeaseSetExpired
		}
		if lease.EndDate <= now {
			continue
		}
		if selected == 0 {
			return lease, recipient, nil
		}
		selected--
	}
}

func routeDeadline(now, lifetime uint64) uint64 {
	if ^uint64(0)-now < lifetime {
		return ^uint64(0)
	}
	return now + lifetime
}
