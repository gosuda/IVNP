package netdb

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/observability"
)

type lookupNotFoundError struct{}

func (lookupNotFoundError) Error() string {
	return "netdb: lookup key not found"
}

func (lookupNotFoundError) Is(target error) bool {
	return target == ErrRequestExpired
}

var (
	// ErrRequestManagerFull means the configured bounded pending-request limit
	// has been reached.
	ErrRequestManagerFull = errors.New("netdb: request manager is full")
	// ErrConflictingLookup means a lookup for the same key is already pending
	// with a different lookup type.
	ErrConflictingLookup = errors.New("netdb: conflicting lookup is pending")
	// ErrRequestExpired is delivered to every coalesced caller when a lookup
	// reaches its overall request deadline or when a RouterInfoLookup or
	// LeaseSetLookup exhausts after a silent attempt timeout, mixed failure,
	// skipped ineligible/unrefreshable floodfill, or referral/fallback dropped
	// at MaxCandidates. A terminal RequestSender.Send failure with no other
	// candidates or pending work returns the underlying send error directly.
	// ErrLookupNotFound also matches ErrRequestExpired one-way under errors.Is
	// for backward compatibility (the reverse is false); callers distinguishing
	// the two must check ErrLookupNotFound before ErrRequestExpired.
	ErrRequestExpired = errors.New("netdb: lookup request expired")
	// ErrLookupNotFound is delivered to coalesced RouterInfoLookup and
	// LeaseSetLookup callers when every queried floodfill (up to the 5-query
	// iterative search limit, bounded by MaxCandidates) answered negatively
	// with DatabaseSearchReply and no timeouts, send errors, skipped
	// ineligible/unrefreshable floodfills, or referrals/fallbacks dropped at
	// MaxCandidates occurred (known non-floodfills are skipped normally).
	// ExplorationLookup solicits DatabaseSearchReply peer referrals rather than
	// a stored record at Key and completes with nil on candidate or 5-query
	// exhaustion after querying at least one candidate (returning
	// ErrRequestExpired on overall deadline, ErrNoFloodfill if no eligible
	// floodfill exists, ErrRequestManagerClosed on close, or the underlying
	// send error on a terminal RequestSender.Send failure). errors.Is matches
	// ErrRequestExpired one-way for backward compatibility; check
	// ErrLookupNotFound before ErrRequestExpired.
	ErrLookupNotFound error = lookupNotFoundError{}
	// ErrNoFloodfill means no known floodfill (or searchable candidate) could
	// receive the lookup.
	ErrNoFloodfill                  = errors.New("netdb: no floodfill route for lookup")
	ErrInvalidReplyRoute            = errors.New("netdb: invalid lookup reply route")
	ErrRequestManagerClosed         = errors.New("netdb: request manager is closed")
	errRequestManagerDependencies   = errors.New("netdb: request manager requires database, sender, and reply route")
	errRequestManagerCapacity       = errors.New("netdb: request manager capacity must be positive")
	errRequestManagerCandidateLimit = errors.New("netdb: request manager candidate limit exceeds lookup exclusions")
	errRequestManagerTimeout        = errors.New("netdb: request manager timeout must be positive")
	errRequestManagerClock          = errors.New("netdb: request manager requires a clock")
	errUnknownLookupType            = errors.New("netdb: unknown lookup type")
)

const (
	databaseLookupEnvelopeLifetime  uint64 = 20_000
	databaseLookupAttemptTimeout    uint64 = 3_000
	javaIterativeSearchLimit               = 5
	javaIterativeSearchInitialPeers        = 5
)

// LookupType selects the I2NP DatabaseLookup object type.
type LookupType uint8

const (
	// RouterInfoLookup and LeaseSetLookup are the I2NP wire values, not an
	// internal ordinal. Zero is legacy "any" and is accepted only inbound.
	LeaseSetLookup    LookupType = 1
	RouterInfoLookup  LookupType = 2
	ExplorationLookup LookupType = 3
)

// RequestSender sends a DatabaseLookup to a directly reachable floodfill.
// Message.Payload is borrowed and may only be retained by copying it.
type RequestSender interface {
	Send(context.Context, RouterRef, foundation.I2NPMessage) error
}

// ReplyRoute supplies the route advertised in a DatabaseLookup. Gateway is the
// local router hash to which the floodfill should send the answer. When Tunnel
// is true, TunnelID must identify the inbound reply tunnel at that gateway.
type ReplyRoute interface {
	DatabaseLookupReplyRoute() (gateway foundation.Hash, tunnelID uint32, tunnel bool)
}

// RequestManagerConfig controls logical request lifetime and bounded work. Now
// returns Unix milliseconds. DatabaseLookup envelopes expire after a separate,
// fixed lifetime. Rand supplies I2NP message IDs and is injectable so tests can
// be deterministic.
type RequestManagerConfig struct {
	// Owner scopes LeaseSet cache presence checks to one local destination's
	// isolated private SubDB (zero uses the default/unscoped private SubDB).
	Owner              foundation.Hash
	Capacity           int
	MaxCandidates      int
	MaxWaiters         int
	TimeoutMillis      uint64
	HedgeTimeoutMillis uint64
	Now                func() uint64
	OnDeadlineChange   func()
	Rand               io.Reader
	Metrics            *observability.Registry
	Responders         *ResponderProfiles
	Logger             *slog.Logger
}

// LookupResult reports the terminal state of one caller's lookup. For
// RouterInfoLookup and LeaseSetLookup, the resolved object is retained in
// Database for callers to fetch when Err is nil. ExplorationLookup solicits
// DatabaseSearchReply referrals (triggering background RouterInfo lookups for
// unknown peers) and completes with nil when exploration exhausts after
// querying at least one candidate without hitting the overall request deadline
// or a terminal send failure.
type LookupResult struct {
	Key  foundation.Hash
	Type LookupType
	Err  error
}

type requestKey struct {
	key foundation.Hash
}

type lookupCandidate struct {
	hash       foundation.Hash
	attempted  bool
	sent       bool
	settled    bool
	replied    bool
	refreshing bool
	inFlight   bool
}

type pendingRequest struct {
	ctx              context.Context
	cancel           context.CancelFunc
	waiters          []chan LookupResult
	candidates       []lookupCandidate
	fallbacks        []foundation.Hash
	wakeupDeadline   time.Time
	key              foundation.Hash
	routingKey       foundation.Hash
	seed             foundation.Hash
	deadline         uint64
	responseDeadline uint64
	hedgeDeadline    uint64
	sentCount        int
	wakeups          int
	inFlightCount    int
	typeID           LookupType
	hedged           bool
	incomplete       bool
	completed        bool
}

type sendWork struct {
	request    *pendingRequest
	key        requestKey
	typeID     LookupType
	peer       RouterRef
	exclusions []foundation.Hash
	deadline   time.Time
}

// RequestManager drives bounded, iterative DatabaseLookup requests without a
// dependency on router or tunnel implementations. DatabaseStore admission is
// intentionally upstream: call HandleDatabaseStore only after Database has
// accepted the store.
//
// Lock hierarchy:
//   - RequestManager.mu -> ResponderProfiles.mu -> Table.mu (database.routers.mu)
//   - RequestManager.mu -> sender.Eligible (PairedPoolMaintainer.lifecycleMu)
//   - RequestManager.mu and RequestManager.randMu are disjoint; neither lock may
//     be held while acquiring the other.
//   - RequestManager.mu and Database.leasesMu are disjoint; lookupPresent
//     queries leasesMu outside RequestManager.mu.
type RequestManager struct {
	database *Database
	sender   RequestSender
	route    ReplyRoute
	owner    foundation.Hash

	metrics            *observability.Registry
	capacity           int
	maxCandidates      int
	maxWaiters         int
	timeoutMillis      uint64
	hedgeTimeoutMillis uint64
	now                func() uint64
	onDeadlineChange   func()
	responders         *ResponderProfiles
	// +checklocks:randMu
	rand   io.Reader
	logger *slog.Logger
	randMu sync.Mutex
	// +checklocks:randMu
	randBuf [64]byte
	// +checklocks:randMu
	randOff uint8
	// +checklocks:randMu
	randEnd uint8

	mu sync.Mutex
	// +checklocks:mu
	pending map[requestKey]*pendingRequest
	// +checklocks:mu
	closed  bool
	active  sync.WaitGroup
	workers sync.WaitGroup
	jobs    chan sendWork
	ctx     context.Context
	// +checklocks:mu
	cancel context.CancelFunc
}

// NewRequestManager creates a bounded request manager. A clock is required so
// expiry policy remains deterministic and owned by the caller's scheduler.
func NewRequestManager(database *Database, sender RequestSender, route ReplyRoute, config RequestManagerConfig) (*RequestManager, error) {
	if database == nil || sender == nil || route == nil {
		return nil, errRequestManagerDependencies
	}
	if config.Capacity <= 0 {
		return nil, errRequestManagerCapacity
	}
	if config.MaxCandidates <= 0 {
		config.MaxCandidates = 16
	}
	if config.MaxCandidates > foundation.I2NPMaxDatabaseLookupExcluded {
		return nil, errRequestManagerCandidateLimit
	}
	if config.MaxWaiters <= 0 {
		config.MaxWaiters = 64
	}
	if config.TimeoutMillis == 0 {
		return nil, errRequestManagerTimeout
	}
	if config.Now == nil {
		return nil, errRequestManagerClock
	}
	if config.Rand == nil {
		config.Rand = cryptorand.Reader
	}
	lifecycle, cancel := context.WithCancel(context.Background())
	workerCount := min(config.Capacity, max(8, 4*parallelism.Workers(config.Capacity)))
	jobCapacity := config.Capacity
	if config.HedgeTimeoutMillis > 0 {
		jobCapacity = config.Capacity * 2
	}
	manager := &RequestManager{
		database:           database,
		sender:             sender,
		route:              route,
		owner:              config.Owner,
		metrics:            config.Metrics,
		capacity:           config.Capacity,
		maxCandidates:      config.MaxCandidates,
		maxWaiters:         config.MaxWaiters,
		timeoutMillis:      config.TimeoutMillis,
		hedgeTimeoutMillis: config.HedgeTimeoutMillis,
		now:                config.Now,
		onDeadlineChange:   config.OnDeadlineChange,
		responders:         config.Responders,
		logger:             config.Logger,
		rand:               config.Rand,
		pending:            make(map[requestKey]*pendingRequest, config.Capacity),
		jobs:               make(chan sendWork, jobCapacity),
		ctx:                lifecycle,
		cancel:             cancel,
	}
	manager.workers.Add(workerCount)
	for range workerCount {
		go manager.worker()
	}
	return manager, nil
}

// LookupRouterInfo starts or coalesces a RouterInfo lookup.
func (m *RequestManager) LookupRouterInfo(ctx context.Context, key foundation.Hash) (<-chan LookupResult, error) {
	return m.Lookup(ctx, RouterInfoLookup, key)
}

// LookupLeaseSet starts or coalesces a LeaseSet lookup. Any LeaseSet store
// variant completes this request.
func (m *RequestManager) LookupLeaseSet(ctx context.Context, key foundation.Hash) (<-chan LookupResult, error) {
	return m.Lookup(ctx, LeaseSetLookup, key)
}

// LookupLeaseSetFresh starts or coalesces a LeaseSet lookup that bypasses the
// cached copy. Route exhaustion can outlive a cached LeaseSet whose leases
// all transit failed tunnels, so callers re-resolve after peer republishing.
func (m *RequestManager) LookupLeaseSetFresh(ctx context.Context, key foundation.Hash) (<-chan LookupResult, error) {
	return m.lookup(ctx, LeaseSetLookup, key, true)
}

// Lookup queues bounded send work and returns without waiting for transport I/O.
// The result channel reports completion; Expire enforces the shared request deadline.
func (m *RequestManager) Lookup(ctx context.Context, typeID LookupType, key foundation.Hash) (<-chan LookupResult, error) {
	return m.lookup(ctx, typeID, key, false)
}

func (m *RequestManager) lookup(ctx context.Context, typeID LookupType, key foundation.Hash, forceRefresh bool) (<-chan LookupResult, error) {
	if typeID != RouterInfoLookup && typeID != LeaseSetLookup && typeID != ExplorationLookup {
		return nil, errUnknownLookupType
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrRequestManagerClosed
	}
	m.mu.Unlock()
	result := make(chan LookupResult, 1)
	if !forceRefresh && m.lookupPresent(typeID, key) {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, ErrRequestManagerClosed
		}
		m.mu.Unlock()
		result <- LookupResult{Key: key, Type: typeID}
		close(result)
		return result, nil
	}

	lookupKey := requestKey{key: key}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrRequestManagerClosed
	}
	if existing := m.pending[lookupKey]; existing != nil {
		if existing.typeID != typeID {
			m.mu.Unlock()
			return nil, ErrConflictingLookup
		}
		if len(existing.waiters) == m.maxWaiters {
			m.mu.Unlock()
			return nil, ErrRequestManagerFull
		}
		existing.waiters = append(existing.waiters, result)
		m.mu.Unlock()
		return result, nil
	}
	if len(m.pending) == m.capacity {
		m.mu.Unlock()
		return nil, ErrRequestManagerFull
	}
	now := m.now()
	allTargets := m.database.eligibleFloodTargets(make([]RouterRef, m.maxCandidates), key, now, m.sender)
	deadline := now + m.timeoutMillis
	if deadline < now {
		deadline = ^uint64(0)
	}
	requestContext, cancelRequest := context.WithCancel(m.ctx)
	req := &pendingRequest{
		ctx:        requestContext,
		cancel:     cancelRequest,
		key:        key,
		typeID:     typeID,
		routingKey: RoutingKey(key, now),
		deadline:   deadline,
		waiters:    []chan LookupResult{result},
		candidates: make([]lookupCandidate, 0, m.maxCandidates),
		fallbacks:  make([]foundation.Hash, 0, len(allTargets)),
	}
	if m.responders != nil {
		var responsive [1]foundation.Hash
		for _, candidate := range m.responders.Candidates(responsive[:0], m.database) {
			if m.addCandidateLocked(req, candidate) {
				req.seed = candidate
			}
		}
	}
	for _, target := range allTargets {
		if req.candidateIndex(target.Hash) >= 0 {
			continue
		}
		if len(req.candidates) < javaIterativeSearchInitialPeers && m.addCandidateLocked(req, target.Hash) {
			continue
		}
		req.fallbacks = append(req.fallbacks, target.Hash)
	}
	m.pending[lookupKey] = req
	work, terminal := m.prepareSendLocked(lookupKey, req, 1)
	notify := false
	if terminal != nil {
		if m.completeLocked(lookupKey, req, terminal) {
			notify = true
		}
	} else {
		notify = true
	}
	m.mu.Unlock()
	if notify {
		m.notifyDeadlineChange()
	}
	if work != nil {
		dispatchContext := m.ctx
		if forceRefresh {
			dispatchContext = ctx
		}
		if err := m.dispatch(dispatchContext, *work); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// Explore sends a type-3 DatabaseLookup through the same bounded request
// lifecycle as ordinary lookup work.
func (m *RequestManager) Explore(ctx context.Context, key foundation.Hash) (<-chan LookupResult, error) {
	return m.Lookup(ctx, ExplorationLookup, key)
}

// BuildDatabaseLookup serializes the unencrypted RouterInfo or LeaseSet lookup
// format parsed by i2np.ParseDatabaseLookup. Exclusions are copied directly as
// 32-byte hashes and must be the peers already queried by this request.
func BuildDatabaseLookup(key foundation.Hash, typeID LookupType, route ReplyRoute, exclusions []foundation.Hash) ([]byte, error) {
	if route == nil || len(exclusions) > foundation.I2NPMaxDatabaseLookupExcluded {
		return nil, ErrInvalidReplyRoute
	}
	gateway, tunnelID, tunnel := route.DatabaseLookupReplyRoute()
	if gateway == (foundation.Hash{}) || (tunnel && tunnelID == 0) {
		return nil, ErrInvalidReplyRoute
	}
	flags := byte(typeID << 2)
	switch typeID {
	case RouterInfoLookup, LeaseSetLookup, ExplorationLookup:
	default:
		return nil, errUnknownLookupType
	}
	length := 32 + 32 + 1 + 2 + len(exclusions)*foundation.HashLength
	if tunnel {
		flags |= 1
		length += 4
	}
	payload := make([]byte, length)
	copy(payload[:32], key[:])
	copy(payload[32:64], gateway[:])
	payload[64] = flags
	off := 65
	if tunnel {
		binary.BigEndian.PutUint32(payload[off:off+4], tunnelID)
		off += 4
	}
	binary.BigEndian.PutUint16(payload[off:off+2], uint16(len(exclusions)))
	off += 2
	for _, exclusion := range exclusions {
		copy(payload[off:off+foundation.HashLength], exclusion[:])
		off += foundation.HashLength
	}
	return payload, nil
}

// HandleDatabaseSearchReply incorporates reachable peers from an answer to a
// live lookup and sends the next unqueried peer. Unknown referred RouterInfos
// are resolved before use; known floodfills remain immediately available so a
// stalled refresh cannot block the parent LeaseSet search. Unsolicited replies
// cannot steer a request: From must be one of the peers already queried.
func (m *RequestManager) HandleDatabaseSearchReply(ctx context.Context, reply foundation.I2NPDatabaseSearchReplyMessage) {
	if ctx.Err() != nil {
		return
	}
	lookupKey := requestKey{key: reply.Key}
	var refresh []foundation.Hash
	m.mu.Lock()
	req := m.pending[lookupKey]
	if req == nil {
		if m.logger != nil {
			m.logger.Debug("netdb search reply ignored", "reason", "not_pending", "key", foundation.EncodeI2PBase64(reply.Key[:]), "from", foundation.EncodeI2PBase64(reply.From[:]))
		}
		m.mu.Unlock()
		return
	}
	if !req.wasSent(reply.From) {
		m.mu.Unlock()
		if m.logger != nil {
			m.logger.Debug("netdb search reply ignored", "reason", "unexpected_sender", "key", foundation.EncodeI2PBase64(reply.Key[:]), "from", foundation.EncodeI2PBase64(reply.From[:]))
		}
		return
	}
	if m.responders != nil && req.deadline > m.now() && responderEligible(m.database, reply.From, m.now()) {
		m.responders.Record(reply.From)
	}
	// An authenticated answer from a queried peer proves it is reachable.
	m.database.routers.markTrusted(reply.From)
	req.markReplied(reply.From)
	if !req.hasUnsettledNonInFlightSent() {
		req.responseDeadline = 0
	}
	if req.activeCount() == 0 {
		req.hedgeDeadline = 0
	}
	refresh = m.collectSearchReplyPeersLocked(req, reply.Peers)
	var work *sendWork
	notify := false
	if m.shouldDeferWakeupLocked(req) {
		m.addWakeupLocked(ctx, req)
	} else {
		work, notify = m.advanceSearchReplyLocked(lookupKey, req)
	}
	completed := req.completed
	keepExplorationRefresh := req.typeID == ExplorationLookup && !m.closed && req.deadline > m.now()
	if completed && !keepExplorationRefresh {
		refresh = nil
	}
	if m.logger != nil {
		m.logger.Debug("netdb search reply accepted", "key", foundation.EncodeI2PBase64(reply.Key[:]), "from", foundation.EncodeI2PBase64(reply.From[:]), "peers", len(reply.Peers)/foundation.HashLength)
	}
	m.mu.Unlock()
	if notify {
		m.notifyDeadlineChange()
	}
	if work != nil {
		_ = m.dispatch(ctx, *work)
		work = nil
	}
	var refreshFailed []foundation.Hash
	for _, peer := range refresh {
		if _, err := m.lookup(ctx, RouterInfoLookup, peer, true); err != nil {
			refreshFailed = append(refreshFailed, peer)
		}
	}
	if !completed && len(refreshFailed) != 0 {
		var failedNotify bool
		work, failedNotify = m.clearFailedRefreshes(lookupKey, req, refreshFailed)
		if failedNotify {
			m.notifyDeadlineChange()
		}
	}
	if work != nil {
		_ = m.dispatch(ctx, *work)
	}
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) advanceSearchReplyLocked(lookupKey requestKey, req *pendingRequest) (*sendWork, bool) {
	work, terminal := m.prepareSendLocked(lookupKey, req, req.maxActiveLocked(m.hedgeTimeoutMillis))
	if (work != nil || terminal != nil) && !req.hasUnsettledNonInFlightSent() {
		req.responseDeadline = 0
	}
	notify := work != nil && m.hedgeTimeoutMillis > 0 && req.hedgeDeadline > 0
	if terminal != nil {
		return nil, m.completeLocked(lookupKey, req, terminal) || notify
	}
	if work == nil {
		if exhaustedErr, exhausted := m.lookupExhaustedLocked(req); exhausted {
			return nil, m.completeLocked(lookupKey, req, exhaustedErr) || notify
		}
	}
	return work, notify
}

func (m *RequestManager) clearFailedRefreshes(lookupKey requestKey, origReq *pendingRequest, failed []foundation.Hash) (*sendWork, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	req := m.pending[lookupKey]
	if req == nil || req != origReq {
		return nil, false
	}
	cleared := false
	for _, peer := range failed {
		if !req.clearRefreshing(peer) {
			continue
		}
		cleared = true
		req.incomplete = true
		if current, known := m.database.Routers().Get(peer); !known || !current.Floodfill || !targetEligible(m.sender, current) {
			req.markSkipped(peer)
		}
	}
	if !cleared {
		return nil, false
	}
	if m.hedgeTimeoutMillis == 0 && req.hasUnsettledSent() {
		return nil, false
	}
	if m.shouldDeferWakeupLocked(req) {
		if req.wakeups == 0 {
			m.addWakeupLocked(m.ctx, req)
		}
		return nil, false
	}
	work, terminal := m.prepareSendLocked(lookupKey, req, req.maxActiveLocked(m.hedgeTimeoutMillis))
	if terminal != nil {
		return nil, m.completeLocked(lookupKey, req, terminal)
	}
	if work == nil {
		if exhaustedErr, exhausted := m.lookupExhaustedLocked(req); exhausted {
			return nil, m.completeLocked(lookupKey, req, exhaustedErr)
		}
		return nil, false
	}
	return work, m.hedgeTimeoutMillis > 0 && req.hedgeDeadline > 0
}

// ExpectsDatabaseStore reports whether store can complete a live lookup.
// Callers use it before admission to keep lookup replies out of floodfill
// published-entry responses. A DatabaseStore with a non-zero ReplyToken is
// always a floodfill publication request, never a lookup reply.
func (m *RequestManager) ExpectsDatabaseStore(store foundation.I2NPDatabaseStoreMessage) bool {
	if store.ReplyToken != 0 {
		return false
	}
	m.mu.Lock()
	req := m.pending[requestKey{key: store.Key}]
	matched := req != nil && storeMatches(req.typeID, store.Type)
	m.mu.Unlock()
	return matched
}

// HandleDatabaseStore completes a matching request after the caller has
// verified and admitted the store into Database. A RouterInfo store also wakes
// lookups that learned its hash from a DatabaseSearchReply.
func (m *RequestManager) HandleDatabaseStore(ctx context.Context, store foundation.I2NPDatabaseStoreMessage) {
	if ctx.Err() != nil {
		return
	}
	var work []sendWork
	notify := false
	m.mu.Lock()
	lookupKey := requestKey{key: store.Key}
	if req := m.pending[lookupKey]; req != nil && storeMatches(req.typeID, store.Type) {
		if m.completeLocked(lookupKey, req, nil) {
			notify = true
		}
		if m.logger != nil {
			m.logger.Debug("netdb lookup completed by store", "key", foundation.EncodeI2PBase64(store.Key[:]), "store_type", uint8(store.Type))
		}
	}
	if store.Type == foundation.I2NPStoreRouterInfo {
		var wokeNotify bool
		work, wokeNotify = m.wakeRouterInfoRefreshesLocked(ctx, store.Key)
		notify = notify || wokeNotify
	}
	m.mu.Unlock()
	if notify {
		m.notifyDeadlineChange()
	}
	for i := range work {
		_ = m.dispatch(ctx, work[i])
	}
}

// +checklocks:m.mu
func (m *RequestManager) collectSearchReplyPeersLocked(req *pendingRequest, peers []byte) []foundation.Hash {
	if req.typeID != ExplorationLookup && req.sentCount >= min(m.maxCandidates, javaIterativeSearchLimit) {
		return nil
	}
	local := m.database.Routers().Local()
	var refresh []foundation.Hash
	addRefresh := func(peer foundation.Hash) {
		if !slices.Contains(refresh, peer) {
			refresh = append(refresh, peer)
		}
	}
	for off := 0; off < len(peers); off += foundation.HashLength {
		var peer foundation.Hash
		copy(peer[:], peers[off:off+foundation.HashLength])
		if peer == (foundation.Hash{}) || peer == local || peer == req.key {
			continue
		}
		current, known := m.database.Routers().Get(peer)
		if known && !current.Floodfill {
			continue
		}
		if req.typeID == ExplorationLookup {
			if !known {
				if len(refresh) < m.maxCandidates {
					addRefresh(peer)
				}
				continue
			}
			if len(req.candidates) < m.maxCandidates && m.addCandidateLocked(req, peer) && !targetEligible(m.sender, current) {
				req.setRefreshing(peer, true)
				addRefresh(peer)
			}
			continue
		}
		if len(req.candidates) >= m.maxCandidates {
			if req.candidateIndex(peer) < 0 {
				req.incomplete = true
				break
			}
			continue
		}
		if !m.addCandidateLocked(req, peer) {
			continue
		}
		if !known || !targetEligible(m.sender, current) {
			req.setRefreshing(peer, true)
			addRefresh(peer)
		}
	}
	return refresh
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) wakeRouterInfoRefreshesLocked(ctx context.Context, routerKey foundation.Hash) ([]sendWork, bool) {
	var work []sendWork
	notify := false
	stored, storedKnown := m.database.Routers().Get(routerKey)
	nonFloodfill := storedKnown && !stored.Floodfill
	eligible := storedKnown && stored.Floodfill && targetEligible(m.sender, stored)
	for key, req := range m.pending {
		next, reqNotify := m.wakeSingleRouterInfoRefreshLocked(ctx, key, req, routerKey, eligible, nonFloodfill)
		notify = notify || reqNotify
		if next != nil {
			work = append(work, *next)
		}
	}
	return work, notify
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) wakeSingleRouterInfoRefreshLocked(ctx context.Context, key requestKey, req *pendingRequest, routerKey foundation.Hash, eligible, nonFloodfill bool) (*sendWork, bool) {
	if !req.clearRefreshing(routerKey) {
		return nil, false
	}
	if !eligible {
		req.markSkipped(routerKey)
		if !nonFloodfill {
			req.incomplete = true
		}
	}
	if m.shouldDeferWakeupLocked(req) {
		m.addWakeupLocked(ctx, req)
		return nil, false
	}
	next, terminal := m.prepareSendLocked(key, req, req.maxActiveLocked(m.hedgeTimeoutMillis))
	if terminal != nil {
		return nil, m.completeLocked(key, req, terminal)
	}
	if next != nil {
		return next, m.hedgeTimeoutMillis > 0 && req.hedgeDeadline > 0
	}
	if exhaustedErr, exhausted := m.lookupExhaustedLocked(req); exhausted {
		return nil, m.completeLocked(key, req, exhaustedErr)
	}
	return nil, false
}

// NextDeadlineMillis returns the earliest actionable deadline across all
// pending lookups, or (0, false) if no pending lookup has an actionable
// deadline. Every deadline returned here is guaranteed to be cleared or
// retired by Expire(now) once now reaches it.
func (m *RequestManager) NextDeadlineMillis() (uint64, bool) {
	if m == nil {
		return 0, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var earliest uint64
	found := false
	consider := func(ts uint64) {
		if !found || ts < earliest {
			earliest = ts
			found = true
		}
	}
	maxSends := min(m.maxCandidates, javaIterativeSearchLimit)
	for _, req := range m.pending {
		consider(req.deadline)
		if req.responseDeadline > 0 && (req.hasUnsettledNonInFlightSent() || req.inFlightCount == 0) {
			consider(req.responseDeadline)
		}
		hedgeArmed := m.hedgeTimeoutMillis > 0 && !req.hedged && req.hedgeDeadline > 0
		hedgeEligible := req.activeCount() == 1 && req.inFlightCount < 2 && req.sentCount < maxSends
		if hedgeArmed && hedgeEligible {
			consider(req.hedgeDeadline)
		}
	}
	return earliest, found
}

// Expire retries a silent floodfill after the bounded per-attempt deadline,
// launches an opt-in hedged query when HedgeTimeoutMillis elapses, and
// completes requests whose overall deadline is no longer in the future.
func (m *RequestManager) Expire(nowMillis uint64) int {
	m.mu.Lock()
	before := len(m.pending)
	work := make([]sendWork, 0)
	notify := false
	for key, req := range m.pending {
		if m.expireLocked(key, req, nowMillis, &work) {
			notify = true
		}
	}
	removed := before - len(m.pending)
	m.mu.Unlock()
	if notify {
		m.notifyDeadlineChange()
	}
	for i := range work {
		_ = m.dispatch(m.ctx, work[i])
	}
	return removed
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) expireLocked(key requestKey, req *pendingRequest, nowMillis uint64, work *[]sendWork) bool {
	if req.deadline <= nowMillis {
		return m.completeLocked(key, req, ErrRequestExpired)
	}
	notify := false
	responseActionable := req.hasUnsettledNonInFlightSent() || req.inFlightCount == 0
	if req.responseDeadline > 0 && req.responseDeadline <= nowMillis && responseActionable {
		completed, respNotify := m.expireResponseDeadlineLocked(key, req, work)
		notify = notify || respNotify
		if completed {
			return notify
		}
	}
	if m.hedgeTimeoutMillis > 0 && !req.hedged && req.hedgeDeadline > 0 && nowMillis >= req.hedgeDeadline {
		_, hedgeNotify := m.expireHedgeDeadlineLocked(key, req, work)
		notify = notify || hedgeNotify
	}
	return notify
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) expireResponseDeadlineLocked(key requestKey, req *pendingRequest, work *[]sendWork) (bool, bool) {
	req.responseDeadline = 0
	if req.settleNonInFlightSent() {
		req.incomplete = true
	}
	if req.activeCount() == 0 {
		req.hedgeDeadline = 0
	}
	next, terminal := m.prepareSendLocked(key, req, req.maxActiveLocked(m.hedgeTimeoutMillis))
	if terminal != nil {
		return true, m.completeLocked(key, req, terminal)
	}
	if next != nil {
		*work = append(*work, *next)
		return false, m.hedgeTimeoutMillis > 0 && req.hedgeDeadline > 0
	}
	if exhaustedErr, exhausted := m.lookupExhaustedLocked(req); exhausted {
		return true, m.completeLocked(key, req, exhaustedErr)
	}
	return false, false
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) expireHedgeDeadlineLocked(key requestKey, req *pendingRequest, work *[]sendWork) (bool, bool) {
	req.hedgeDeadline = 0
	if req.activeCount() != 1 {
		return false, false
	}
	next, terminal := m.prepareSendLocked(key, req, 2)
	if terminal != nil {
		return true, m.completeLocked(key, req, terminal)
	}
	if next != nil {
		req.hedged = true
		*work = append(*work, *next)
		return false, false
	}
	if exhaustedErr, exhausted := m.lookupExhaustedLocked(req); exhausted {
		return true, m.completeLocked(key, req, exhaustedErr)
	}
	return false, false
}

// Close rejects new lookup work, completes every waiter, and joins any
// in-flight sender call before returning. It is safe to call more than once.
func (m *RequestManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	closing := false
	if !m.closed {
		if m.cancel != nil {
			m.cancel()
		}
		m.closed = true
		closing = true
		for key, req := range m.pending {
			m.completeLocked(key, req, ErrRequestManagerClosed)
		}
	}
	m.mu.Unlock()
	if closing {
		m.active.Wait()
		close(m.jobs)
	}
	m.workers.Wait()
	m.randMu.Lock()
	clear(m.randBuf[:])
	m.randOff = 0
	m.randEnd = 0
	m.randMu.Unlock()
	return nil
}

// Pending returns the number of distinct keys being looked up.
func (m *RequestManager) Pending() int {
	m.mu.Lock()
	n := len(m.pending)
	m.mu.Unlock()
	return n
}

// +checklocksexclude:m.mu
func (m *RequestManager) lookupPresent(typeID LookupType, key foundation.Hash) bool {
	switch typeID {
	case RouterInfoLookup:
		_, ok := m.database.Routers().Get(key)
		return ok
	case LeaseSetLookup:
		return m.database.hasUnexpiredLeaseFor(m.owner, key, m.now())
	default:
		return false
	}
}

func (r *pendingRequest) candidateIndex(peer foundation.Hash) int {
	for i := range r.candidates {
		if r.candidates[i].hash == peer {
			return i
		}
	}
	return -1
}

func (r *pendingRequest) wasSent(peer foundation.Hash) bool {
	idx := r.candidateIndex(peer)
	return idx >= 0 && r.candidates[idx].sent
}

func (r *pendingRequest) setRefreshing(peer foundation.Hash, refreshing bool) bool {
	idx := r.candidateIndex(peer)
	if idx < 0 {
		return false
	}
	r.candidates[idx].refreshing = refreshing
	return true
}

func (r *pendingRequest) clearRefreshing(peer foundation.Hash) bool {
	idx := r.candidateIndex(peer)
	if idx < 0 || !r.candidates[idx].refreshing {
		return false
	}
	r.candidates[idx].refreshing = false
	return true
}

func (r *pendingRequest) markSkipped(peer foundation.Hash) {
	idx := r.candidateIndex(peer)
	if idx >= 0 {
		r.candidates[idx].attempted = true
	}
}

func (r *pendingRequest) unmarkSent(peer foundation.Hash) {
	idx := r.candidateIndex(peer)
	if idx >= 0 && r.candidates[idx].sent {
		r.candidates[idx].sent = false
		r.candidates[idx].settled = false
		r.candidates[idx].replied = false
		r.sentCount--
	}
}

func (r *pendingRequest) markReplied(peer foundation.Hash) {
	idx := r.candidateIndex(peer)
	if idx >= 0 && r.candidates[idx].sent {
		r.candidates[idx].settled = true
		r.candidates[idx].replied = true
	}
}

func (r *pendingRequest) settleNonInFlightSent() bool {
	settled := false
	for i := range r.candidates {
		if r.candidates[i].sent && !r.candidates[i].inFlight && !r.candidates[i].settled {
			r.candidates[i].settled = true
			settled = true
		}
	}
	return settled
}

func (r *pendingRequest) allSentReplied() bool {
	if r.sentCount == 0 {
		return false
	}
	for i := range r.candidates {
		if r.candidates[i].sent && !r.candidates[i].replied {
			return false
		}
	}
	return true
}

func (r *pendingRequest) exhaustedError() error {
	if !r.incomplete && r.allSentReplied() {
		return ErrLookupNotFound
	}
	return ErrRequestExpired
}

func (r *pendingRequest) activeCount() int {
	n := 0
	for i := range r.candidates {
		if r.candidates[i].inFlight || (r.candidates[i].sent && !r.candidates[i].settled) {
			n++
		}
	}
	return n
}

func (r *pendingRequest) hasUnsettledNonInFlightSent() bool {
	for i := range r.candidates {
		if r.candidates[i].sent && !r.candidates[i].settled && !r.candidates[i].inFlight {
			return true
		}
	}
	return false
}

func (r *pendingRequest) setCandidateInFlight(peer foundation.Hash, inFlight bool) {
	if idx := r.candidateIndex(peer); idx >= 0 {
		r.candidates[idx].inFlight = inFlight
	}
}

func (r *pendingRequest) maxActiveLocked(hedgeTimeout uint64) int {
	if hedgeTimeout > 0 && r.hedged {
		return 2
	}
	return 1
}

// +checklocks:m.mu
func (m *RequestManager) shouldDeferWakeupLocked(req *pendingRequest) bool {
	if m.hedgeTimeoutMillis == 0 {
		return req.inFlightCount > 0
	}
	return req.inFlightCount > 0 && req.activeCount() >= req.maxActiveLocked(m.hedgeTimeoutMillis)
}

// +checklocksexclude:m.mu
func (m *RequestManager) notifyDeadlineChange() {
	if m.onDeadlineChange != nil {
		m.onDeadlineChange()
	}
}

func (r *pendingRequest) hasUnsettledSent() bool {
	for i := range r.candidates {
		if r.candidates[i].sent && !r.candidates[i].settled {
			return true
		}
	}
	return false
}

func (r *pendingRequest) hasRefreshing() bool {
	for i := range r.candidates {
		if r.candidates[i].refreshing {
			return true
		}
	}
	return false
}

// +checklocks:m.mu
func (m *RequestManager) lookupExhaustedLocked(req *pendingRequest) (error, bool) {
	if req.inFlightCount > 0 || req.hasUnsettledSent() {
		return nil, false
	}
	if req.sentCount < min(m.maxCandidates, javaIterativeSearchLimit) {
		if req.hasRefreshing() || !allCandidatesSent(req) {
			return nil, false
		}
	}
	if req.typeID == ExplorationLookup {
		return nil, true
	}
	return req.exhaustedError(), true
}

func (r *pendingRequest) anyAttempted() bool {
	for i := range r.candidates {
		if r.candidates[i].attempted {
			return true
		}
	}
	return false
}

// +checklocks:m.mu
func (m *RequestManager) addCandidateLocked(req *pendingRequest, peer foundation.Hash) bool {
	if len(req.candidates) == m.maxCandidates {
		return false
	}
	if req.candidateIndex(peer) >= 0 {
		return false
	}
	req.candidates = append(req.candidates, lookupCandidate{hash: peer})
	return true
}

// +checklocks:m.mu
func (m *RequestManager) promoteFallbackLocked(req *pendingRequest) {
	for len(req.fallbacks) != 0 && len(req.candidates) < m.maxCandidates {
		peer := req.fallbacks[0]
		req.fallbacks = req.fallbacks[1:]
		if m.addCandidateLocked(req, peer) {
			return
		}
	}
}

// +checklocks:m.mu
func (m *RequestManager) markTruncatedFallbacksIncompleteLocked(req *pendingRequest) {
	if len(req.fallbacks) == 0 || len(req.candidates) < m.maxCandidates {
		return
	}
	if req.sentCount >= min(m.maxCandidates, javaIterativeSearchLimit) {
		return
	}
	for _, peer := range req.fallbacks {
		if req.candidateIndex(peer) >= 0 {
			continue
		}
		if current, known := m.database.Routers().Get(peer); known && current.Floodfill && targetEligible(m.sender, current) {
			req.incomplete = true
			return
		}
	}
}

// +checklocks:m.mu
func (m *RequestManager) addWakeupLocked(ctx context.Context, req *pendingRequest) {
	if deadline, ok := ctx.Deadline(); ok {
		req.wakeupDeadline = earlierSendDeadline(req.wakeupDeadline, deadline)
	}
	if req.wakeups < m.maxCandidates {
		req.wakeups++
	}
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) prepareSendLocked(key requestKey, req *pendingRequest, maxActive int) (*sendWork, error) {
	if m.hedgeTimeoutMillis == 0 {
		if req.inFlightCount >= 1 {
			return nil, nil
		}
	} else {
		if maxActive < 1 {
			maxActive = 1
		}
		if req.activeCount() >= maxActive || req.inFlightCount >= maxActive {
			return nil, nil
		}
	}
	now := m.now()
	if req.deadline <= now {
		return nil, ErrRequestExpired
	}
	if req.sentCount >= min(m.maxCandidates, javaIterativeSearchLimit) {
		if req.inFlightCount > 0 || (req.hasUnsettledSent() && req.responseDeadline > now) {
			return nil, nil
		}
		if req.typeID == ExplorationLookup {
			return nil, nil
		}
		return nil, req.exhaustedError()
	}
	selectedIndex := -1
	var peer RouterRef
	if req.seed != (foundation.Hash{}) && !req.anyAttempted() {
		if idx := req.candidateIndex(req.seed); idx >= 0 {
			if current, known := m.database.Routers().Get(req.seed); known && current.Floodfill && responderRefEligible(current, now) && targetEligible(m.sender, current) {
				selectedIndex, peer = idx, current
			}
		}
	}
	if selectedIndex < 0 {
		for i := range req.candidates {
			candidate := &req.candidates[i]
			if candidate.attempted || candidate.refreshing {
				continue
			}
			current, known := m.database.Routers().Get(candidate.hash)
			if known && !current.Floodfill {
				candidate.attempted = true
				continue
			}
			if !known || !targetEligible(m.sender, current) {
				candidate.attempted = true
				req.incomplete = true
				continue
			}
			if candidate.hash == req.seed && !responderRefEligible(current, now) {
				candidate.attempted = true
				req.incomplete = true
				continue
			}
			if selectedIndex < 0 || distanceLess(req.routingKey, candidate.hash, req.candidates[selectedIndex].hash) {
				selectedIndex, peer = i, current
			}
		}
	}
	for selectedIndex < 0 && len(req.fallbacks) != 0 && len(req.candidates) < m.maxCandidates {
		prevLen := len(req.candidates)
		m.promoteFallbackLocked(req)
		if len(req.candidates) == prevLen {
			break
		}
		i := len(req.candidates) - 1
		candidate := &req.candidates[i]
		current, known := m.database.Routers().Get(candidate.hash)
		if !known || !current.Floodfill || !targetEligible(m.sender, current) {
			candidate.attempted = true
			if !known || current.Floodfill {
				req.incomplete = true
			}
			continue
		}
		selectedIndex, peer = i, current
	}
	if selectedIndex < 0 {
		m.markTruncatedFallbacksIncompleteLocked(req)
	}
	if selectedIndex >= 0 {
		req.candidates[selectedIndex].attempted = true
		if !req.candidates[selectedIndex].sent {
			req.candidates[selectedIndex].sent = true
			req.candidates[selectedIndex].settled = false
			req.candidates[selectedIndex].replied = false
			req.sentCount++
		}
		req.candidates[selectedIndex].inFlight = true
		req.inFlightCount++
		if m.hedgeTimeoutMillis > 0 && !req.hedged && req.activeCount() == 1 {
			req.hedgeDeadline = min(req.deadline, saturatingAddMillis(now, m.hedgeTimeoutMillis))
		}
		exclusions := make([]foundation.Hash, 0, req.sentCount)
		for i := range req.candidates {
			if req.candidates[i].sent {
				exclusions = append(exclusions, req.candidates[i].hash)
			}
		}
		return &sendWork{request: req, key: key, typeID: req.typeID, peer: peer, exclusions: exclusions, deadline: req.wakeupDeadline}, nil
	}
	if req.sentCount == 0 {
		return nil, ErrNoFloodfill
	}
	return nil, nil
}

// Queued sends own their lifetime; the handler may return and cancel its context
// before a worker starts. Preserve its deadline under the request lifetime.
func (m *RequestManager) dispatch(ctx context.Context, work sendWork) error {
	if deadline, ok := ctx.Deadline(); ok {
		work.deadline = earlierSendDeadline(work.deadline, deadline)
	}
	notify := false
	m.mu.Lock()
	if m.closed {
		work.request.inFlightCount--
		work.request.setCandidateInFlight(work.peer.Hash, false)
		if work.request.completed && work.request.inFlightCount == 0 {
			work.request.cancel()
		}
		m.mu.Unlock()
		return ErrRequestManagerClosed
	}
	if req := m.pending[work.key]; req != work.request {
		work.request.inFlightCount--
		work.request.setCandidateInFlight(work.peer.Hash, false)
		if work.request.completed && work.request.inFlightCount == 0 {
			work.request.cancel()
		}
		m.mu.Unlock()
		return nil
	}
	if err := ctx.Err(); err != nil {
		work.request.inFlightCount--
		work.request.setCandidateInFlight(work.peer.Hash, false)
		work.request.unmarkSent(work.peer.Hash)
		work.request.incomplete = true
		if work.request.activeCount() == 0 {
			work.request.hedgeDeadline = 0
		}
		if !work.request.hasUnsettledSent() && work.request.inFlightCount == 0 && !work.request.hasRefreshing() {
			if m.completeLocked(work.key, work.request, err) {
				notify = true
			}
		} else if work.request.inFlightCount == 0 && work.request.responseDeadline > 0 {
			notify = true
		}
		m.mu.Unlock()
		if notify {
			m.notifyDeadlineChange()
		}
		return err
	}
	m.active.Add(1)
	select {
	case m.jobs <- work:
		m.mu.Unlock()
		return nil
	default:
		m.active.Done()
		work.request.inFlightCount--
		work.request.setCandidateInFlight(work.peer.Hash, false)
		work.request.unmarkSent(work.peer.Hash)
		work.request.incomplete = true
		if work.request.activeCount() == 0 {
			work.request.hedgeDeadline = 0
		}
		if !work.request.hasUnsettledSent() && work.request.inFlightCount == 0 && !work.request.hasRefreshing() {
			if m.completeLocked(work.key, work.request, ErrRequestManagerFull) {
				notify = true
			}
		} else if work.request.inFlightCount == 0 && work.request.responseDeadline > 0 {
			notify = true
		}
		m.mu.Unlock()
		if notify {
			m.notifyDeadlineChange()
		}
		return ErrRequestManagerFull
	}
}

func (m *RequestManager) worker() {
	defer m.workers.Done()
	for work := range m.jobs {
		m.send(work)
		m.active.Done()
	}
}

func earlierSendDeadline(first, second time.Time) time.Time {
	if first.IsZero() || !second.IsZero() && second.Before(first) {
		return second
	}
	return first
}

func (m *RequestManager) send(work sendWork) {
	if m.abortIfRequestDone(work) {
		return
	}
	ctx := work.request.ctx
	if !work.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, work.deadline)
		defer cancel()
	}
	err := m.executeLookupSend(ctx, work)
	var next *sendWork
	var notify bool
	m.mu.Lock()
	if err == nil {
		next, notify = m.finishSendSuccessLocked(work)
	} else {
		next, notify = m.finishSendErrorLocked(work, ctx.Err(), err)
	}
	m.mu.Unlock()
	if notify {
		m.notifyDeadlineChange()
	}
	if next != nil {
		next.deadline = earlierSendDeadline(next.deadline, work.deadline)
		m.send(*next)
	}
}

func (m *RequestManager) abortIfRequestDone(work sendWork) bool {
	notify := false
	m.mu.Lock()
	completed := work.request.completed
	reqCanceled := !completed && work.request.ctx.Err() != nil
	if completed || reqCanceled {
		work.request.inFlightCount--
		work.request.setCandidateInFlight(work.peer.Hash, false)
		if reqCanceled {
			work.request.unmarkSent(work.peer.Hash)
			if req := m.pending[work.key]; req == work.request {
				notify = m.completeLocked(work.key, req, work.request.ctx.Err())
			}
		} else if work.request.inFlightCount == 0 {
			work.request.cancel()
		}
	}
	m.mu.Unlock()
	if notify {
		m.notifyDeadlineChange()
	}
	return completed || reqCanceled
}

func (m *RequestManager) executeLookupSend(ctx context.Context, work sendWork) error {
	var payload []byte
	err := ctx.Err()
	if err == nil {
		payload, err = BuildDatabaseLookup(work.key.key, work.typeID, m.route, work.exclusions)
	}
	if err == nil {
		var id uint32
		if id, err = m.nextMessageID(); err == nil {
			message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseLookup, ID: id, Expiration: databaseLookupExpiration(m.now())}, Payload: payload}
			err = m.sender.Send(ctx, work.peer, message)
			if m.logger != nil {
				m.logger.Debug("netdb lookup send", "key", foundation.EncodeI2PBase64(work.key.key[:]), "lookup_type", uint8(work.typeID), "peer", foundation.EncodeI2PBase64(work.peer.Hash[:]), "exclusions", len(work.exclusions))
			}
		}
	}
	if m.metrics != nil {
		if err == nil {
			m.metrics.IncNetDBLookups()
		} else {
			m.metrics.IncNetDBLookupFailures()
		}
	}
	if err != nil && m.logger != nil {
		m.logger.Debug("netdb lookup send failed", "key", foundation.EncodeI2PBase64(work.key.key[:]), "lookup_type", uint8(work.typeID), "peer", foundation.EncodeI2PBase64(work.peer.Hash[:]), "error", err)
	}
	return err
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) finishSendSuccessLocked(work sendWork) (*sendWork, bool) {
	req := m.pending[work.key]
	if req != work.request {
		work.request.inFlightCount--
		work.request.setCandidateInFlight(work.peer.Hash, false)
		if work.request.completed && work.request.inFlightCount == 0 {
			work.request.cancel()
		}
		return nil, false
	}
	req.inFlightCount--
	req.setCandidateInFlight(work.peer.Hash, false)
	if req.activeCount() == 0 {
		req.hedgeDeadline = 0
	}
	notify := false
	if req.hasUnsettledNonInFlightSent() {
		req.responseDeadline = min(req.deadline, saturatingAddMillis(m.now(), databaseLookupAttemptTimeout))
		notify = true
	} else {
		req.responseDeadline = 0
	}
	var next *sendWork
	var prepErr error
	if req.wakeups > 0 {
		next, prepErr, notify = m.drainSendWakeupLocked(work.key, req, notify)
	}
	if next == nil && prepErr == nil {
		if exhaustedErr, exhausted := m.lookupExhaustedLocked(req); exhausted {
			notify = m.completeLocked(work.key, req, exhaustedErr) || notify
		}
	}
	return next, notify
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) drainSendWakeupLocked(key requestKey, req *pendingRequest, notify bool) (*sendWork, error, bool) {
	req.wakeups--
	next, err := m.prepareSendLocked(key, req, req.maxActiveLocked(m.hedgeTimeoutMillis))
	if next != nil || err != nil {
		if !req.hasUnsettledNonInFlightSent() {
			req.responseDeadline = 0
		}
		if next != nil && m.hedgeTimeoutMillis > 0 && req.hedgeDeadline > 0 {
			notify = true
		}
	} else {
		req.wakeups = 0
	}
	if req.wakeups == 0 {
		req.wakeupDeadline = time.Time{}
	}
	if err != nil {
		notify = m.completeLocked(key, req, err) || notify
	}
	return next, err, notify
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) finishSendErrorLocked(work sendWork, ctxErr, sendErr error) (*sendWork, bool) {
	req := m.pending[work.key]
	if req != work.request {
		work.request.inFlightCount--
		work.request.setCandidateInFlight(work.peer.Hash, false)
		if work.request.completed && work.request.inFlightCount == 0 {
			work.request.cancel()
		}
		return nil, false
	}
	req.inFlightCount--
	req.setCandidateInFlight(work.peer.Hash, false)
	req.unmarkSent(work.peer.Hash)
	req.incomplete = true
	if req.activeCount() == 0 {
		req.hedgeDeadline = 0
	}
	if ctxErr != nil {
		if !req.hasUnsettledSent() && req.inFlightCount == 0 && !req.hasRefreshing() {
			return nil, m.completeLocked(work.key, req, ctxErr)
		}
		return nil, req.inFlightCount == 0 && req.responseDeadline > 0
	}
	m.promoteFallbackLocked(req)
	next, terminal := m.prepareSendLocked(work.key, req, req.maxActiveLocked(m.hedgeTimeoutMillis))
	if next == nil && (terminal == nil || errors.Is(terminal, ErrNoFloodfill)) {
		if !req.hasUnsettledSent() && req.inFlightCount == 0 && !req.hasRefreshing() {
			terminal = sendErr
		} else {
			terminal = nil
		}
	}
	if terminal != nil {
		return nil, m.completeLocked(work.key, req, terminal)
	}
	if next != nil && m.hedgeTimeoutMillis > 0 && req.hedgeDeadline > 0 {
		return next, true
	}
	return next, req.inFlightCount == 0 && req.responseDeadline > 0
}

func allCandidatesSent(req *pendingRequest) bool {
	for i := range req.candidates {
		if !req.candidates[i].attempted {
			return false
		}
	}
	return len(req.candidates) != 0
}

func saturatingAddMillis(now, delta uint64) uint64 {
	if ^uint64(0)-now < delta {
		return ^uint64(0)
	}
	return now + delta
}

// +checklocksexclude:m.mu
func (m *RequestManager) nextMessageID() (uint32, error) {
	m.randMu.Lock()
	if int(m.randEnd-m.randOff) < 4 {
		rem := copy(m.randBuf[:], m.randBuf[m.randOff:m.randEnd])
		n, err := io.ReadAtLeast(m.rand, m.randBuf[rem:], 4-rem)
		if err != nil && n == 0 && len(m.randBuf)-rem > 4 {
			n, err = io.ReadFull(m.rand, m.randBuf[rem:4])
		}
		if err != nil {
			m.randOff = 0
			m.randEnd = uint8(rem)
			m.randMu.Unlock()
			return 0, err
		}
		m.randOff = 0
		m.randEnd = uint8(rem + n)
	}
	off := m.randOff
	m.randOff += 4
	id := binary.BigEndian.Uint32(m.randBuf[off : off+4])
	m.randMu.Unlock()
	return id, nil
}

func databaseLookupExpiration(now uint64) uint64 {
	if ^uint64(0)-now < databaseLookupEnvelopeLifetime {
		return ^uint64(0)
	}
	return now + databaseLookupEnvelopeLifetime
}

type pendingCompletion struct {
	key requestKey
	req *pendingRequest
	err error
}

// +checklocks:m.mu
// +checklocksexclude:m.randMu
func (m *RequestManager) completeLocked(key requestKey, req *pendingRequest, err error) bool {
	var stack [4]pendingCompletion
	queue := append(stack[:0], pendingCompletion{key: key, req: req, err: err})
	armedDeadline := false
	for len(queue) != 0 {
		item := queue[0]
		queue = queue[1:]
		if item.req.completed {
			continue
		}
		item.req.completed = true
		// Do not cancel an in-flight Send context on successful completion: on fast
		// links the reply can arrive before Send returns, and canceling its context
		// causes stream transports (NTCP2/VTLS) to retire a healthy shared session.
		// The worker calls req.cancel() once every in-flight Send returns.
		if item.err != nil || item.req.inFlightCount == 0 || m.closed {
			item.req.cancel()
		}
		delete(m.pending, item.key)
		if item.req.typeID == RouterInfoLookup && item.err != nil && !m.closed {
			var wokeDeadline bool
			queue, wokeDeadline = m.wakeFailedRouterRefreshLocked(item.req.key, item.err, queue)
			armedDeadline = armedDeadline || wokeDeadline
		}
		result := LookupResult{Key: item.req.key, Type: item.req.typeID, Err: item.err}
		for _, waiter := range item.req.waiters {
			waiter <- result
			close(waiter)
		}
	}
	return armedDeadline
}

// +checklocks:m.mu
func (m *RequestManager) wakeFailedRouterRefreshLocked(routerKey foundation.Hash, refreshErr error, queue []pendingCompletion) ([]pendingCompletion, bool) {
	current, known := m.database.Routers().Get(routerKey)
	eligible := known && current.Floodfill && targetEligible(m.sender, current)
	refreshIncomplete := !errors.Is(refreshErr, ErrLookupNotFound) || (known && current.Floodfill && !eligible)
	now := max(m.now(), 1)
	armedDeadline := false
	for otherKey, other := range m.pending {
		idx := other.candidateIndex(routerKey)
		if idx < 0 || !other.candidates[idx].refreshing {
			continue
		}
		other.candidates[idx].refreshing = false
		if refreshIncomplete {
			other.incomplete = true
		}
		if !eligible {
			other.candidates[idx].attempted = true
		}
		if other.inFlightCount > 0 {
			m.addWakeupLocked(m.ctx, other)
			continue
		}
		if len(other.fallbacks) == 0 || len(other.candidates) >= m.maxCandidates {
			m.markTruncatedFallbacksIncompleteLocked(other)
			if exhaustedErr, exhausted := m.lookupExhaustedLocked(other); exhausted {
				queue = append(queue, pendingCompletion{key: otherKey, req: other, err: exhaustedErr})
				continue
			}
		}
		if other.responseDeadline == 0 {
			other.responseDeadline = now
			armedDeadline = true
		}
	}
	return queue, armedDeadline
}

func storeMatches(typeID LookupType, storeType foundation.I2NPStoreType) bool {
	if typeID == RouterInfoLookup {
		return storeType == foundation.I2NPStoreRouterInfo
	}
	switch storeType {
	case foundation.I2NPStoreLeaseSet, foundation.I2NPStoreLeaseSet2, foundation.I2NPStoreMetaLeaseSet, foundation.I2NPStoreEncryptedLeaseSet:
		return true
	default:
		return false
	}
}
