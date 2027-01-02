package router

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/cryptography"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
)

var (
	ErrPreparedRouteMissing = errors.New("router: prepared route unavailable")
	ErrRoutePreparationBusy = errors.New("router: route preparation capacity exhausted")
	ErrRouteGeneration      = errors.New("router: route policy generation changed")
)

// PreparedRoute is a control-plane validated snapshot. InstallRoute copies its
// byte slices; callers retain ownership of the supplied snapshot.
type PreparedRoute struct {
	KeyData          []byte
	LocalLeaseSet    []byte
	Circuit          dataplanetunnel.CircuitToken
	Generation       uint64
	Expires          uint64
	PathExpires      uint64
	TunnelID         uint32
	KeyType          foundation.CryptoKeyType
	Legacy           bool
	LocalLeaseSet2   bool
	Direct           bool
	HasUnboundX25519 bool
	Owner            foundation.Hash
	Remote           foundation.Hash
	Gateway          foundation.Hash
	UnboundKeyData   [32]byte
	LegacyKey        cryptography.ElGamalPublicKey
}

// PreparedRouteReceipt identifies one installation without retaining its keys.
// Copies remain safe after replacement, eviction, or policy invalidation.
type PreparedRouteReceipt struct {
	Circuit         dataplanetunnel.CircuitToken
	Generation      uint64
	Expires         uint64
	installation    uint64
	responseVersion uint64
	TunnelID        uint32
	Direct          bool
	Legacy          bool
	probe           bool
	Remote          foundation.Hash
	Gateway         foundation.Hash
	owner           foundation.Hash
}

// IsProbe reports whether this receipt references a transient Happy Eyeballs
// probe route rather than the active route table entry.
func (r PreparedRouteReceipt) IsProbe() bool {
	return r.probe
}

// Confirmed reports whether the route installation was observed to receive a peer response.
func (r PreparedRouteReceipt) Confirmed() bool {
	return r.responseVersion > 0
}

type preparedRouteEntry struct {
	// +checklocks:retireMu
	drained         chan struct{}
	route           PreparedRoute
	active          sync.WaitGroup
	used            atomic.Uint64
	lastSentLS2Gen  atomic.Uint64
	lastSentLS2At   atomic.Uint64
	lastDHSyncGen   atomic.Uint64
	lastDHSyncAt    atomic.Uint64
	installation    uint64
	responseVersion uint64
	retireMu        sync.Mutex
	activeCount     atomic.Int32
	// +checklocks:retireMu
	wiping bool
	// +checklocks:retireMu
	wiped bool
}

func (r *preparedRouteEntry) acquire() {
	r.active.Add(1)
	r.activeCount.Add(1)
}

func (r *preparedRouteEntry) release() {
	r.active.Done()
	r.activeCount.Add(-1)
}

type localLeaseSetSnapshot struct {
	raw        []byte
	generation uint64
	expires    uint64
	leaseSet2  bool
}

// RatchetReplyBarrier synchronizes outbound stream sends behind an in-flight
// ECIES NewSessionReply without requiring L4 to import control-plane state.
type RatchetReplyBarrier struct {
	done chan struct{}
	err  error
	once sync.Once
}

// NewRatchetReplyBarrier constructs an incomplete NSR ordering barrier.
func NewRatchetReplyBarrier() *RatchetReplyBarrier {
	return &RatchetReplyBarrier{done: make(chan struct{})}
}

// Complete releases all waiters with err. Calling Complete more than once is a no-op.
func (b *RatchetReplyBarrier) Complete(err error) {
	if b == nil {
		return
	}
	b.once.Do(func() {
		b.err = err
		close(b.done)
	})
}

func (r *preparedRouteEntry) retire() {
	r.active.Wait()
	r.retireMu.Lock()
	if r.wiped {
		r.retireMu.Unlock()
		return
	}
	if r.wiping {
		if r.drained == nil {
			r.drained = make(chan struct{})
		}
		ch := r.drained
		r.retireMu.Unlock()
		<-ch
		return
	}
	r.wiping = true
	r.retireMu.Unlock()

	clear(r.route.KeyData)
	clear(r.route.UnboundKeyData[:])
	clear(r.route.LegacyKey[:])
	clear(r.route.LocalLeaseSet)

	r.retireMu.Lock()
	r.wiped = true
	if r.drained != nil {
		close(r.drained)
	}
	r.retireMu.Unlock()
}

func (s *PreparedRouteSender) validateRoute(route PreparedRoute) error {
	missingIdentity := route.Owner != s.owner || route.Remote == (foundation.Hash{}) || route.Expires <= s.now()
	missingPath := route.Circuit == (dataplanetunnel.CircuitToken{}) || route.TunnelID == 0
	if missingIdentity || missingPath {
		return ErrDataPlaneConfig
	}
	if route.Legacy {
		return nil
	}
	supportedKey := route.KeyType == foundation.CryptoX25519 ||
		route.KeyType == foundation.CryptoMLKEM768X25519 ||
		route.KeyType == foundation.CryptoMLKEM1024X25519
	if !supportedKey {
		return ErrUnsupportedEncryption
	}
	length, ok := route.KeyType.LeaseSetPublicKeyLen()
	if !ok || len(route.KeyData) != length {
		return ErrUnsupportedEncryption
	}
	return nil
}

func (s *PreparedRouteSender) newRouteEntry(route PreparedRoute) *preparedRouteEntry {
	route.KeyData = append([]byte(nil), route.KeyData...)
	route.LocalLeaseSet = append([]byte(nil), route.LocalLeaseSet...)
	clock := s.routeClock.Add(2)
	entry := &preparedRouteEntry{route: route, installation: clock}
	entry.used.Store(clock - 1)
	return entry
}

func (s *PreparedRouteSender) touchRouteUsed(entry *preparedRouteEntry, nowMillis uint64) {
	tick := s.routeClock.Load()
	if sec := nowMillis / 1000; sec != s.lastClockSec.Load() {
		if s.lastClockSec.Swap(sec) != sec {
			tick = s.routeClock.Add(2)
		} else {
			tick = s.routeClock.Load()
		}
	}
	if entry.used.Load() != tick {
		entry.used.Store(tick)
	}
}

func (s *PreparedRouteSender) effectiveExpires(entry *preparedRouteEntry) uint64 {
	exp := entry.route.Expires
	if snap := s.localLS.Load(); snap != nil && snap.generation != 0 && snap.expires != 0 {
		if entry.route.PathExpires > 0 {
			exp = min(entry.route.PathExpires, snap.expires)
		} else if snap.expires < exp {
			exp = snap.expires
		}
	}
	return exp
}

func (s *PreparedRouteSender) receiptForEntry(entry *preparedRouteEntry, probe bool) PreparedRouteReceipt {
	route := &entry.route
	return PreparedRouteReceipt{
		Remote:          route.Remote,
		Generation:      route.Generation,
		Circuit:         route.Circuit,
		Gateway:         route.Gateway,
		TunnelID:        route.TunnelID,
		Expires:         s.effectiveExpires(entry),
		Direct:          route.Direct,
		Legacy:          route.Legacy,
		owner:           s.owner,
		installation:    entry.installation,
		responseVersion: entry.responseVersion,
		probe:           probe,
	}
}

// +checklocks:s.routesMu
func (s *PreparedRouteSender) evictForInstallLocked(remote foundation.Hash) *preparedRouteEntry {
	previous := s.routes[remote]
	if previous == nil && len(s.routes) >= s.routeCapacity {
		var oldestUsed uint64
		for _, candidate := range s.routes {
			candidateUsed := candidate.used.Load()
			if previous == nil || candidateUsed < oldestUsed {
				previous = candidate
				oldestUsed = candidateUsed
			}
		}
		delete(s.routes, previous.route.Remote)
	}
	if previous != nil {
		s.retiring[previous] = struct{}{}
	}
	return previous
}

// InstallRoute rejects stale preparation, including preparation racing policy
// replacement. Evicted snapshots are wiped only after their final active send.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) InstallRoute(route PreparedRoute) error {
	_, err := s.installRoute(route, false)
	return err
}

// InstallRouteWithReceipt atomically installs route and returns its
// PreparedRouteReceipt under routesMu, eliminating InstallRoute -> RouteReceipt
// TOCTOU windows under concurrent handshake preparation.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) InstallRouteWithReceipt(route PreparedRoute) (PreparedRouteReceipt, error) {
	return s.installRoute(route, false)
}

// InstallRouteWithReceiptDeferred atomically installs route and returns a
// non-nil retire function when a displaced route still has active in-flight
// sends. Callers holding higher-level locks must invoke retire after releasing
// those locks so they never wait for active sends under a mutex.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) InstallRouteWithReceiptDeferred(route PreparedRoute) (PreparedRouteReceipt, func(), error) {
	return s.installRouteDeferred(route, false)
}

// InstallConfirmedRoute atomically installs route with responseVersion = 1 so
// callers observe receipt.Confirmed() == true immediately and subsequent
// PrepareHandshake or PrepareDirectFallback calls retain the direct route.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) InstallConfirmedRoute(route PreparedRoute) error {
	_, err := s.InstallConfirmedRouteWithReceipt(route)
	return err
}

// InstallConfirmedRouteWithReceipt atomically installs route with
// responseVersion = 1 and returns the installation identity under routesMu.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) InstallConfirmedRouteWithReceipt(route PreparedRoute) (PreparedRouteReceipt, error) {
	return s.installRoute(route, true)
}

// InstallConfirmedRouteWithReceiptDeferred atomically installs a confirmed
// route and returns a non-nil retire function when a displaced route still has
// active in-flight sends. Callers holding higher-level locks must invoke retire
// after releasing those locks.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) InstallConfirmedRouteWithReceiptDeferred(route PreparedRoute) (PreparedRouteReceipt, func(), error) {
	return s.installRouteDeferred(route, true)
}

// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) installRoute(route PreparedRoute, confirmed bool) (PreparedRouteReceipt, error) {
	receipt, retire, err := s.installRouteDeferred(route, confirmed)
	if retire != nil {
		retire()
	}
	return receipt, err
}

// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) installRouteDeferred(route PreparedRoute, confirmed bool) (PreparedRouteReceipt, func(), error) {
	if err := s.validateRoute(route); err != nil {
		return PreparedRouteReceipt{}, nil, err
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return PreparedRouteReceipt{}, nil, ErrDataPlaneConfig
	}
	s.routesMu.Lock()
	if route.Generation != s.generation {
		s.routesMu.Unlock()
		return PreparedRouteReceipt{}, nil, ErrRouteGeneration
	}
	// Detached snapshots retain keys until their admitted writes finish.
	if len(s.routes)+len(s.retiring) >= 2*s.routeCapacity {
		s.routesMu.Unlock()
		return PreparedRouteReceipt{}, nil, ErrRoutePreparationBusy
	}
	previous := s.evictForInstallLocked(route.Remote)
	entry := s.newRouteEntry(route)
	if confirmed {
		entry.responseVersion = 1
	}
	s.routes[route.Remote] = entry
	receipt := s.receiptForEntry(entry, false)
	var retire func()
	if previous != nil {
		if previous.activeCount.Load() == 0 {
			delete(s.retiring, previous)
			previous.retire()
		} else {
			retire = func() { s.retireRouteEntry(previous) }
		}
	}
	s.routesMu.Unlock()
	return receipt, retire, nil
}

// InstallProbeRoute installs a transient route slot for a concurrent Happy
// Eyeballs handshake leg without replacing the active route for route.Remote.
// Callers must promote the winning probe with PromoteProbeRoute or release
// unused probes with RetireProbeRoute.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) InstallProbeRoute(route PreparedRoute) (PreparedRouteReceipt, error) {
	if err := s.validateRoute(route); err != nil {
		return PreparedRouteReceipt{}, err
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return PreparedRouteReceipt{}, ErrDataPlaneConfig
	}
	s.routesMu.Lock()
	if route.Generation != s.generation {
		s.routesMu.Unlock()
		return PreparedRouteReceipt{}, ErrRouteGeneration
	}
	if len(s.probes) >= s.routeCapacity || len(s.routes)+len(s.probes)+len(s.retiring) >= 3*s.routeCapacity {
		s.routesMu.Unlock()
		return PreparedRouteReceipt{}, ErrRoutePreparationBusy
	}
	entry := s.newRouteEntry(route)
	s.probes[entry.installation] = entry
	receipt := s.receiptForEntry(entry, true)
	s.routesMu.Unlock()
	return receipt, nil
}

// PromoteProbeRoute installs a winning probe entry into the active route table
// and marks it responsive, retiring any previously installed route for the same
// remote peer after its in-flight sends drain.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) PromoteProbeRoute(receipt PreparedRouteReceipt) (PreparedRouteReceipt, bool) {
	if !receipt.probe {
		return PreparedRouteReceipt{}, false
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return PreparedRouteReceipt{}, false
	}
	s.routesMu.Lock()
	entry := s.probes[receipt.installation]
	stale := !receipt.matches(s.owner, entry) || entry.route.Generation != s.generation || s.effectiveExpires(entry) <= s.now()
	if stale {
		s.routesMu.Unlock()
		return PreparedRouteReceipt{}, false
	}
	delete(s.probes, receipt.installation)
	previous := s.evictForInstallLocked(entry.route.Remote)
	entry.responseVersion++
	entry.used.Store(s.routeClock.Add(2) - 1)
	s.routes[entry.route.Remote] = entry
	promoted := s.receiptForEntry(entry, false)
	s.routesMu.Unlock()
	if previous != nil {
		s.retireRouteEntry(previous)
	}
	return promoted, true
}

// RetireProbeRoute detaches an unpromoted probe entry, waits for any in-flight
// sends using it to finish, and wipes its sensitive key material.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) RetireProbeRoute(receipt PreparedRouteReceipt) bool {
	if !receipt.probe {
		return false
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return false
	}
	s.routesMu.Lock()
	entry := s.probes[receipt.installation]
	if !receipt.matches(s.owner, entry) {
		s.routesMu.Unlock()
		return false
	}
	delete(s.probes, receipt.installation)
	s.retiring[entry] = struct{}{}
	s.routesMu.Unlock()
	s.retireRouteEntry(entry)
	return true
}

// UpdateLocalLeaseSet atomically refreshes the local LeaseSet snapshot bundled
// onto outbound Garlic messages without invalidating active peer routes.
//
// +checklocksexclude:s.lifecycleMu
func (s *PreparedRouteSender) UpdateLocalLeaseSet(generation uint64, raw []byte, leaseSet2 bool, expires uint64) {
	if s == nil {
		return
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	if len(raw) == 0 {
		s.localLS.Store(nil)
		return
	}
	owned := append([]byte(nil), raw...)
	s.localLS.Store(&localLeaseSetSnapshot{
		generation: generation,
		raw:        owned,
		leaseSet2:  leaseSet2,
		expires:    expires,
	})
}

// SetRatchetReplyBarrier installs an active NSR ordering barrier for remote.
func (s *PreparedRouteSender) SetRatchetReplyBarrier(remote foundation.Hash, barrier *RatchetReplyBarrier) {
	if s == nil || remote == (foundation.Hash{}) {
		return
	}
	s.replyBarrierMu.Lock()
	if s.replyBarriers != nil {
		if barrier == nil {
			delete(s.replyBarriers, remote)
		} else {
			s.replyBarriers[remote] = barrier
		}
		s.replyBarrierCount.Store(int32(len(s.replyBarriers)))
	}
	s.replyBarrierMu.Unlock()
}

// ClearRatchetReplyBarrier removes barrier for remote if it is still the active barrier.
func (s *PreparedRouteSender) ClearRatchetReplyBarrier(remote foundation.Hash, barrier *RatchetReplyBarrier) {
	if s == nil || remote == (foundation.Hash{}) {
		return
	}
	s.replyBarrierMu.Lock()
	if s.replyBarriers != nil && (barrier == nil || s.replyBarriers[remote] == barrier) {
		delete(s.replyBarriers, remote)
		s.replyBarrierCount.Store(int32(len(s.replyBarriers)))
	}
	s.replyBarrierMu.Unlock()
}

func (s *PreparedRouteSender) waitRatchetReply(ctx context.Context, remote foundation.Hash) error {
	if s.replyBarrierCount.Load() == 0 {
		return nil
	}
	for {
		s.replyBarrierMu.Lock()
		barrier := s.replyBarriers[remote]
		s.replyBarrierMu.Unlock()
		if barrier == nil {
			return nil
		}
		select {
		case <-barrier.done:
			if barrier.err != nil {
				return barrier.err
			}
			s.replyBarrierMu.Lock()
			same := s.replyBarriers[remote] == barrier
			s.replyBarrierMu.Unlock()
			if same {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-s.closedCh:
			return ErrDataPlaneConfig
		}
	}
}

func advanceAtomicUint64(target *atomic.Uint64, value uint64) {
	for {
		prev := target.Load()
		if value <= prev {
			return
		}
		if target.CompareAndSwap(prev, value) {
			return
		}
	}
}

// InvalidateRoutes advances policy generation before waiting for active uses.
// New sends cannot acquire retired routes while an old tunnel write drains.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) InvalidateRoutes(generation uint64) {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	s.routesMu.Lock()
	if generation > s.generation {
		s.generation = generation
		for remote, route := range s.routes {
			s.retiring[route] = struct{}{}
			delete(s.routes, remote)
		}
		for id, probe := range s.probes {
			s.retiring[probe] = struct{}{}
			delete(s.probes, id)
		}
	}
	previous := make([]*preparedRouteEntry, 0, len(s.retiring))
	for route := range s.retiring {
		if route.route.Generation < generation {
			previous = append(previous, route)
		}
	}
	s.routesMu.Unlock()
	for _, route := range previous {
		s.retireRouteEntry(route)
	}
}

// Installation returns the monotonic installation identifier assigned to this
// prepared route receipt.
func (r PreparedRouteReceipt) Installation() uint64 {
	return r.installation
}

// +checklocksread:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) acquireRoute(remote foundation.Hash) (*preparedRouteEntry, PreparedRouteReceipt, error) {
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	route := s.routes[remote]
	now := s.now()
	if route == nil || s.effectiveExpires(route) <= now {
		return nil, PreparedRouteReceipt{}, ErrPreparedRouteMissing
	}
	s.touchRouteUsed(route, now)
	route.acquire()
	return route, s.receiptForEntry(route, false), nil
}

// +checklocksread:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) acquireProbeRoute(receipt PreparedRouteReceipt) (*preparedRouteEntry, error) {
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	entry := s.probes[receipt.installation]
	if entry == nil {
		// Allow an in-flight handshake packet to complete on the same
		// installation immediately after PromoteProbeRoute moved it to routes.
		if active := s.routes[receipt.Remote]; receipt.matches(s.owner, active) {
			entry = active
		}
	}
	now := s.now()
	if !receipt.matches(s.owner, entry) || s.effectiveExpires(entry) <= now {
		return nil, ErrPreparedRouteMissing
	}
	s.touchRouteUsed(entry, now)
	entry.acquire()
	return entry, nil
}

// EvictGateway retires all active and probe routes whose Gateway matches
// gateway, draining admitted in-flight uses outside routesMu.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) EvictGateway(gateway foundation.Hash) {
	if s == nil || gateway == (foundation.Hash{}) {
		return
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	s.routesMu.Lock()
	var toRetire []*preparedRouteEntry
	for remote, entry := range s.routes {
		if entry != nil && entry.route.Gateway == gateway {
			delete(s.routes, remote)
			s.retiring[entry] = struct{}{}
			toRetire = append(toRetire, entry)
		}
	}
	for id, entry := range s.probes {
		if entry != nil && entry.route.Gateway == gateway {
			delete(s.probes, id)
			s.retiring[entry] = struct{}{}
			toRetire = append(toRetire, entry)
		}
	}
	s.routesMu.Unlock()
	for _, entry := range toRetire {
		s.retireRouteEntry(entry)
	}
}

// RetireRoute removes a failed execution plan without retrying its payload.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) RetireRoute(remote foundation.Hash) {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	s.routesMu.Lock()
	if previous := s.routes[remote]; previous != nil {
		delete(s.routes, remote)
		s.retiring[previous] = struct{}{}
	}
	previous := make([]*preparedRouteEntry, 0, len(s.retiring))
	for route := range s.retiring {
		if route.route.Remote == remote {
			previous = append(previous, route)
		}
	}
	s.routesMu.Unlock()
	for _, route := range previous {
		s.retireRouteEntry(route)
	}
}

// HasFreshPreparedRoute checks in one read-lock acquisition whether remote has
// an active route at the current generation with more than minRemaining ms left
// before expiry, returning its receipt snapshot built under routesMu.RLock.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) HasFreshPreparedRoute(remote foundation.Hash, now, minRemaining uint64) (PreparedRouteReceipt, bool) {
	if s == nil {
		return PreparedRouteReceipt{}, false
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return PreparedRouteReceipt{}, false
	}
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	entry := s.routes[remote]
	if entry == nil || entry.route.Generation != s.generation {
		return PreparedRouteReceipt{}, false
	}
	exp := s.effectiveExpires(entry)
	if exp <= now || exp-now <= minRemaining {
		return PreparedRouteReceipt{}, false
	}
	return s.receiptForEntry(entry, false), true
}

// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) HasRoute(remote foundation.Hash, generation uint64) bool {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return false
	}
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	route := s.routes[remote]
	return route != nil && route.route.Generation == generation && s.effectiveExpires(route) > s.now()
}

// AppendRouteReceipts appends active non-expired prepared route receipts at
// the current generation to dst in arbitrary order without sorting, letting
// callers pass a stack-backed slice for zero-allocation inspection.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) AppendRouteReceipts(dst []PreparedRouteReceipt) []PreparedRouteReceipt {
	if s == nil {
		return dst
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return dst
	}
	now := s.now()
	s.routesMu.RLock()
	for _, entry := range s.routes {
		if entry == nil || entry.route.Generation != s.generation || s.effectiveExpires(entry) <= now {
			continue
		}
		dst = append(dst, s.receiptForEntry(entry, false))
	}
	s.routesMu.RUnlock()
	return dst
}

// RouteReceipts returns a deterministic snapshot of all active non-expired
// prepared routes at the current generation, sorted by Remote hash.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) RouteReceipts() []PreparedRouteReceipt {
	receipts := s.AppendRouteReceipts(nil)
	if len(receipts) == 0 {
		return nil
	}
	slices.SortFunc(receipts, func(a, b PreparedRouteReceipt) int {
		return bytes.Compare(a.Remote[:], b.Remote[:])
	})
	return receipts
}

// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) RouteReceipt(remote foundation.Hash) (PreparedRouteReceipt, bool) {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	entry := s.routes[remote]
	if s.released || entry == nil || s.effectiveExpires(entry) <= s.now() {
		return PreparedRouteReceipt{}, false
	}
	return s.receiptForEntry(entry, false), true
}

// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) MarkRouteResponsive(receipt PreparedRouteReceipt) {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	s.routesMu.Lock()
	defer s.routesMu.Unlock()
	if entry := s.routes[receipt.Remote]; !s.released && receipt.matches(s.owner, entry) {
		entry.responseVersion++
	}
}

// RetireUnresponsiveRoute detaches the observed installation unless a later handshake succeeded.
// Admitted sends retain ownership until completion; retirement never resets crypto.
//
// +checklocksignore
func (s *PreparedRouteSender) RetireUnresponsiveRoute(receipt PreparedRouteReceipt) bool {
	s.lifecycleMu.RLock()
	s.routesMu.Lock()
	entry := s.routes[receipt.Remote]
	if s.released || !receipt.matches(s.owner, entry) || entry.responseVersion != receipt.responseVersion {
		s.routesMu.Unlock()
		s.lifecycleMu.RUnlock()
		return false
	}
	delete(s.routes, receipt.Remote)
	// Fast path: once detached under routesMu, no future caller can acquire
	// entry. When activeCount is already zero, active.Done() happened-before
	// activeCount.Add(-1), so entry.retire() is strictly non-blocking. Running
	// it before routesMu.Unlock() preserves the InvalidateRoutes key-wipe
	// barrier without occupying retiring capacity or spawning a goroutine.
	if entry.activeCount.Load() == 0 {
		entry.retire()
		s.routesMu.Unlock()
		s.lifecycleMu.RUnlock()
		return true
	}
	s.retiring[entry] = struct{}{}
	s.routesMu.Unlock()
	// The route-capacity bound also bounds these draining retirements. Release
	// joins them through the transferred lifecycle read lock.
	go func() {
		defer s.lifecycleMu.RUnlock()
		s.retireRouteEntry(entry)
	}()
	return true
}

func (r PreparedRouteReceipt) matches(owner foundation.Hash, entry *preparedRouteEntry) bool {
	return entry != nil && r.owner == owner && r.installation != 0 && r.installation == entry.installation && r.Generation == entry.route.Generation
}

// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) retireRouteEntry(route *preparedRouteEntry) {
	route.retire()
	s.routesMu.Lock()
	delete(s.retiring, route)
	s.routesMu.Unlock()
}
