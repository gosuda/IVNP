package tunnel

import (
	"cmp"
	"errors"
	"slices"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

var (
	ErrTunnelID  = errors.New("tunnel: invalid or duplicate tunnel ID")
	ErrPoolFull  = errors.New("tunnel: pool is full")
	ErrPoolOwner = errors.New("tunnel: circuit owner does not match pool")
)

type Direction uint8

const (
	Inbound Direction = iota
	Outbound
)

type Entry struct {
	Circuit   dataplane.TunnelCircuitToken
	ID        uint32
	Direction Direction
	Expires   uint64
	// Owner is immutable creator identity. A zero owner is reserved for
	// router exploratory/transit creator circuits.
	Owner foundation.Hash
	// Gateway and GatewayTunnelID identify the first hop of an inbound tunnel
	// and its receive-tunnel namespace. ID remains the creator's local circuit.
	Gateway         foundation.Hash
	GatewayTunnelID uint32
	// Hops is immutable creator-path metadata used only by bounded health
	// accounting. It avoids retaining a caller-owned slice in the pool.
	HopCount uint8
	Hops     [foundation.I2NPMaxVariableBuildRecords]foundation.Hash
	// LatencyMicros stores the rolling EWMA build/probe latency in microseconds
	// (0 means unmeasured).
	LatencyMicros  uint64
	ProbeSuccesses uint32
	ProbeFailures  uint32
	forceRenew     bool
}

// sameInstallation reports whether e and other refer to the same installed
// tunnel circuit, ignoring mutable probe/health telemetry fields updated in place.
func (e Entry) sameInstallation(other Entry) bool {
	return e.ID == other.ID &&
		e.Circuit == other.Circuit &&
		e.Direction == other.Direction &&
		e.Owner == other.Owner &&
		e.Expires == other.Expires
}

type poolView struct {
	activeOutbound         []Entry
	publishableInbound     []Entry
	minOutboundExpires     uint64
	maxStandbyExpires      uint64
	maxFreshStandbyExpires uint64
	minInboundExpires      uint64
	renewBefore            uint64
	outboundTarget         int
	hasUnpromotedOut       bool
	hasStandbyOutbound     bool
	hasForceRenewActive    bool
}

func (v *poolView) outboundValid(now uint64) bool {
	if v == nil {
		return false
	}
	if v.outboundTarget == 0 {
		return len(v.activeOutbound) == 0 || v.minOutboundExpires > now
	}
	if v.hasUnpromotedOut && v.maxStandbyExpires > now {
		return false
	}
	if v.hasForceRenewActive && v.maxFreshStandbyExpires > now {
		return false
	}
	if len(v.activeOutbound) == 0 {
		return true
	}
	if v.minOutboundExpires <= now {
		return false
	}
	if v.hasStandbyOutbound && v.maxStandbyExpires >= v.minOutboundExpires && v.minOutboundExpires <= saturatingDeadline(now, v.renewBefore) {
		return false
	}
	return true
}

func (v *poolView) inboundValid(now uint64) bool {
	return v != nil && (len(v.publishableInbound) == 0 || v.minInboundExpires > now)
}

// Pool stores active tunnel descriptors with capacity bounds and expiration tracking.
type Pool struct {
	// +checklocks:mu
	tunnels map[uint32]Entry
	// +checklocks:mu
	activeOutbound map[uint32]struct{}
	view           atomic.Pointer[poolView]

	mu    sync.RWMutex
	max   int
	owner foundation.Hash
	// +checklocks:mu
	outboundTarget int
	// +checklocks:mu
	renewBefore uint64
	// +checklocks:mu
	lastInboundPromotion uint64
}

func NewPool(max int) *Pool { return NewOwnedPool(foundation.Hash{}, max) }

// NewOwnedPool creates a Pool owned by the given Destination hash (or zero for router exploratory).
func NewOwnedPool(owner foundation.Hash, max int) *Pool {
	if max <= 0 {
		max = 64
	}
	p := &Pool{max: max, owner: owner, tunnels: make(map[uint32]Entry)}
	p.view.Store(&poolView{minOutboundExpires: ^uint64(0), minInboundExpires: ^uint64(0)})
	return p
}

// configureOutboundPromotion sets active outbound promotion policy and refreshes
// the copy-on-write snapshot atomically.
func (p *Pool) configureOutboundPromotion(target int, renewBefore uint64) {
	p.mu.Lock()
	p.outboundTarget = target
	p.renewBefore = renewBefore
	p.activeOutbound = make(map[uint32]struct{}, target)
	p.rebuildViewLocked()
	p.mu.Unlock()
}

// +checklocks:p.mu
func (p *Pool) rebuildViewLocked() *poolView {
	var activeOut []Entry
	var pubIn []Entry
	totalOut := 0
	minOut := ^uint64(0)
	maxStandbyOut := uint64(0)
	maxFreshStandbyOut := uint64(0)
	hasForceRenewActive := false
	minIn := ^uint64(0)
	for id, entry := range p.tunnels {
		if entry.Direction == Inbound {
			pubIn = append(pubIn, entry)
			if entry.Expires < minIn {
				minIn = entry.Expires
			}
			continue
		}
		totalOut++
		if p.outboundTarget > 0 {
			if _, active := p.activeOutbound[id]; !active {
				if entry.Expires > maxStandbyOut {
					maxStandbyOut = entry.Expires
				}
				if !entry.forceRenew && entry.Expires > maxFreshStandbyOut {
					maxFreshStandbyOut = entry.Expires
				}
				continue
			}
			if entry.forceRenew {
				hasForceRenewActive = true
			}
		}
		activeOut = append(activeOut, entry)
		if entry.Expires < minOut {
			minOut = entry.Expires
		}
	}
	slices.SortFunc(activeOut, compareEntryByID)
	sortPublishableInbound(pubIn)
	hasStandby := p.outboundTarget > 0 && totalOut > len(activeOut)
	v := &poolView{
		activeOutbound:         activeOut,
		publishableInbound:     pubIn,
		minOutboundExpires:     minOut,
		maxStandbyExpires:      maxStandbyOut,
		maxFreshStandbyExpires: maxFreshStandbyOut,
		minInboundExpires:      minIn,
		renewBefore:            p.renewBefore,
		outboundTarget:         p.outboundTarget,
		hasUnpromotedOut:       hasStandby && len(activeOut) < p.outboundTarget,
		hasStandbyOutbound:     hasStandby,
		hasForceRenewActive:    hasForceRenewActive,
	}
	p.view.Store(v)
	return v
}

func compareEntryByID(a, b Entry) int {
	return cmp.Compare(a.ID, b.ID)
}

func sortPublishableInbound(inbound []Entry) {
	slices.SortFunc(inbound, func(a, b Entry) int {
		// Keep non-forceRenew tunnels ahead of draining replacements.
		if a.forceRenew != b.forceRenew {
			if !a.forceRenew {
				return -1
			}
			return 1
		}
		// Partition measured tunnels ahead of unmeasured ones so the comparator
		// defines a strict weak ordering while preferring low-RTT IBGWs first.
		aMeasured := a.LatencyMicros > 0
		bMeasured := b.LatencyMicros > 0
		if aMeasured != bMeasured {
			if aMeasured {
				return -1
			}
			return 1
		}
		if aMeasured && a.LatencyMicros != b.LatencyMicros {
			return cmp.Compare(a.LatencyMicros, b.LatencyMicros)
		}
		if a.Expires != b.Expires {
			return cmp.Compare(b.Expires, a.Expires)
		}
		return cmp.Compare(a.ID, b.ID)
	})
}

// Owner is immutable for the life of a pool.
func (p *Pool) Owner() foundation.Hash {
	if p == nil {
		return foundation.Hash{}
	}
	return p.owner
}

// Add inserts a tunnel entry after expiring stale entries at now.
func (p *Pool) Add(entry Entry, now uint64) error {
	_, _, err := p.Replace(entry, 0, now)
	return err
}

// Replace records entry, optionally replacing retireID if at capacity.
func (p *Pool) Replace(entry Entry, retireID uint32, now uint64) (retired Entry, replaced bool, err error) {
	if entry.ID == 0 {
		return Entry{}, false, ErrTunnelID
	}
	if p == nil || entry.Owner != p.owner {
		return Entry{}, false, ErrPoolOwner
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	expired := p.expireLocked(now)
	if _, ok := p.tunnels[entry.ID]; ok {
		if expired != 0 {
			p.rebuildViewLocked()
		}
		return Entry{}, false, ErrTunnelID
	}
	if len(p.tunnels) < p.max {
		p.tunnels[entry.ID] = entry
		p.rebuildViewLocked()
		return Entry{}, false, nil
	}
	if retireID == 0 {
		if expired != 0 {
			p.rebuildViewLocked()
		}
		return Entry{}, false, ErrPoolFull
	}
	retired, replaced = p.tunnels[retireID]
	if !replaced {
		if expired != 0 {
			p.rebuildViewLocked()
		}
		return Entry{}, false, ErrPoolFull
	}
	delete(p.tunnels, retireID)
	delete(p.activeOutbound, retireID)
	p.tunnels[entry.ID] = entry
	p.rebuildViewLocked()
	return retired, true, nil
}

// RollbackReplace reverts a Replace operation if the new tunnel installation failed.
func (p *Pool) RollbackReplace(entry, retired Entry, replaced bool, now uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if current, ok := p.tunnels[entry.ID]; !ok || !current.sameInstallation(entry) {
		return
	}
	delete(p.tunnels, entry.ID)
	delete(p.activeOutbound, entry.ID)
	if replaced && retired.Expires > now && len(p.tunnels) < p.max {
		p.tunnels[retired.ID] = retired
	}
	p.rebuildViewLocked()
}

func (p *Pool) Remove(entry Entry) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if current, ok := p.tunnels[entry.ID]; !ok || !current.sameInstallation(entry) {
		return false
	}
	delete(p.tunnels, entry.ID)
	delete(p.activeOutbound, entry.ID)
	p.rebuildViewLocked()
	return true
}

// Clear empties the pool and returns the list of removed tunnel IDs in ascending order.
func (p *Pool) Clear() []uint32 {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	ids := make([]uint32, 0, len(p.tunnels))
	for id := range p.tunnels {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	clear(p.tunnels)
	clear(p.activeOutbound)
	p.rebuildViewLocked()
	p.mu.Unlock()
	return ids
}

func (p *Pool) Get(id uint32, now uint64) (Entry, bool) {
	p.mu.RLock()
	e, ok := p.tunnels[id]
	p.mu.RUnlock()
	return e, ok && e.Expires > now
}

// FindInboundByGateway returns an unexpired inbound tunnel matching gateway and
// gatewayTunnelID, if present.
func (p *Pool) FindInboundByGateway(gateway foundation.Hash, gatewayTunnelID uint32, now uint64) (Entry, bool) {
	if p == nil || gateway == (foundation.Hash{}) || gatewayTunnelID == 0 {
		return Entry{}, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, entry := range p.tunnels {
		if entry.Direction == Inbound && entry.Expires > now && entry.Gateway == gateway && entry.GatewayTunnelID == gatewayTunnelID {
			return entry, true
		}
	}
	return Entry{}, false
}

// HasOutbound reports whether token identifies a currently selectable outbound
// tunnel and returns its Entry without locking on the steady-state fast path.
func (p *Pool) HasOutbound(token dataplane.TunnelCircuitToken, now uint64) (Entry, bool) {
	if p == nil || token == (dataplane.TunnelCircuitToken{}) {
		return Entry{}, false
	}
	for _, entry := range p.SelectableOutbound(now) {
		if entry.Circuit == token && entry.Expires > now {
			return entry, true
		}
	}
	return Entry{}, false
}

// LookupOutboundByCircuit returns the unexpired outbound Entry for token,
// including draining outbound tunnels still transmitting in-flight routes
// outside the selectable active set.
func (p *Pool) LookupOutboundByCircuit(token dataplane.TunnelCircuitToken, now uint64) (Entry, bool) {
	if entry, ok := p.HasOutbound(token, now); ok {
		return entry, true
	}
	if p == nil || token == (dataplane.TunnelCircuitToken{}) {
		return Entry{}, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, entry := range p.tunnels {
		if entry.Direction == Outbound && entry.Circuit == token && entry.Expires > now {
			return entry, true
		}
	}
	return Entry{}, false
}

func selectBestExpiry(entries []Entry, now uint64) (Entry, bool) {
	var best Entry
	ok := false
	for _, e := range entries {
		if e.Expires <= now {
			continue
		}
		laterExpiry := e.Expires > best.Expires
		tieBreakID := e.Expires == best.Expires && e.ID < best.ID
		if !ok || laterExpiry || tieBreakID {
			best, ok = e, true
		}
	}
	return best, ok
}

func (p *Pool) Select(direction Direction, now uint64) (Entry, bool) {
	if v := p.view.Load(); v != nil {
		if direction == Outbound && v.outboundValid(now) {
			return selectBestExpiry(v.activeOutbound, now)
		}
		if direction == Inbound && v.inboundValid(now) {
			return selectBestExpiry(v.publishableInbound, now)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.promoteOutboundLocked(now) {
		p.rebuildViewLocked()
	}
	var best Entry
	ok := false
	for _, e := range p.tunnels {
		if direction == Outbound && p.outboundTarget > 0 {
			if _, active := p.activeOutbound[e.ID]; !active {
				continue
			}
		}
		selectSelected := e.Direction == direction && e.Expires > now
		if selectSelected {
			// Map iteration order must not break ties; lowest ID wins, as in promoteOutboundLocked.
			selectSelected = (!ok || e.Expires > best.Expires || e.Expires == best.Expires && e.ID < best.ID)
		}
		if selectSelected {
			best, ok = e, true
		}
	}
	return best, ok
}

func (p *Pool) Count(direction Direction, now uint64) int {
	p.mu.RLock()
	count := 0
	for _, entry := range p.tunnels {
		if entry.Direction == direction && entry.Expires > now && !entry.forceRenew {
			count++
		}
	}
	p.mu.RUnlock()
	return count
}

// ReadyCounts reports the total unexpired inbound and outbound tunnel counts
// (including warm backups and active tunnels).
func (p *Pool) ReadyCounts(now uint64) (inbound, outbound int) {
	if p == nil {
		return 0, 0
	}
	p.mu.RLock()
	for _, entry := range p.tunnels {
		if entry.Expires <= now {
			continue
		}
		if entry.Direction == Inbound {
			inbound++
		} else {
			outbound++
		}
	}
	p.mu.RUnlock()
	return inbound, outbound
}

// UpdateProbeOutcome records a health probe success or failure and updates
// the tunnel's rolling microsecond latency EWMA.
func (p *Pool) UpdateProbeOutcome(id uint32, success bool, rttMicros uint64) {
	if p == nil || id == 0 {
		return
	}
	p.mu.Lock()
	entry, ok := p.tunnels[id]
	if ok {
		if success {
			entry.ProbeSuccesses++
			if rttMicros > 0 {
				if entry.LatencyMicros == 0 {
					entry.LatencyMicros = rttMicros
				} else {
					entry.LatencyMicros = (entry.LatencyMicros*7 + rttMicros) / 8
				}
			}
		} else {
			entry.ProbeFailures++
		}
		p.tunnels[id] = entry
		p.rebuildViewLocked()
	}
	p.mu.Unlock()
}

func entryLossRate(e Entry) float64 {
	total := uint64(e.ProbeSuccesses) + uint64(e.ProbeFailures)
	if total == 0 {
		return 0
	}
	return float64(e.ProbeFailures) / float64(total)
}

func selectBestLowestLatency(entries []Entry, now uint64) (Entry, bool) {
	var best Entry
	ok := false
	for _, e := range entries {
		if e.Expires <= now {
			continue
		}
		if !ok {
			best, ok = e, true
			continue
		}
		eMeasured := e.LatencyMicros > 0
		bMeasured := best.LatencyMicros > 0
		better := false
		switch {
		case eMeasured && !bMeasured:
			better = true
		case !eMeasured && bMeasured:
			better = false
		case eMeasured && bMeasured && e.LatencyMicros != best.LatencyMicros:
			better = e.LatencyMicros < best.LatencyMicros
		default:
			better = e.Expires > best.Expires || (e.Expires == best.Expires && e.ID < best.ID)
		}
		if better {
			best = e
		}
	}
	return best, ok
}

// SelectLowestLatency selects the unexpired tunnel in direction with the lowest
// measured LatencyMicros (breaking ties by expiry then ID), falling back to
// unmeasured unexpired tunnels when none have latency samples.
func (p *Pool) SelectLowestLatency(direction Direction, now uint64) (Entry, bool) {
	if p == nil {
		return Entry{}, false
	}
	if v := p.view.Load(); v != nil {
		if direction == Outbound && v.outboundValid(now) {
			return selectBestLowestLatency(v.activeOutbound, now)
		}
		if direction == Inbound && v.inboundValid(now) {
			return selectBestLowestLatency(v.publishableInbound, now)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.promoteOutboundLocked(now) {
		p.rebuildViewLocked()
	}
	var best Entry
	ok := false
	for _, e := range p.tunnels {
		if e.Direction != direction || e.Expires <= now {
			continue
		}
		if direction == Outbound && p.outboundTarget > 0 {
			if _, active := p.activeOutbound[e.ID]; !active {
				continue
			}
		}
		if !ok {
			best, ok = e, true
			continue
		}
		eMeasured := e.LatencyMicros > 0
		bMeasured := best.LatencyMicros > 0
		better := false
		switch {
		case eMeasured && !bMeasured:
			better = true
		case !eMeasured && bMeasured:
			better = false
		case eMeasured && bMeasured && e.LatencyMicros != best.LatencyMicros:
			better = e.LatencyMicros < best.LatencyMicros
		default:
			better = e.Expires > best.Expires || (e.Expires == best.Expires && e.ID < best.ID)
		}
		if better {
			best = e
		}
	}
	return best, ok
}

// PromoteFasterBackup proactively swaps a healthy lower-latency warm backup
// tunnel into the active outbound set (and reports whether an inbound swap
// crossed the improvement threshold past inboundCooldownMillis so callers can
// refresh LeaseSet2 without publish storms).
func (p *Pool) PromoteFasterBackup(now, minImproveMicros uint64, minImproveRatio, maxLossRate float64, inboundCooldownMillis uint64) (promotedInbound, promotedOutbound bool) {
	if p == nil {
		return false, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := p.promoteOutboundLocked(now)

	// 1. Outbound proactive backup swap into activeOutbound.
	if p.outboundTarget > 0 && len(p.activeOutbound) >= p.outboundTarget {
		var slowestActive Entry
		hasSlowest := false
		for id := range p.activeOutbound {
			entry, exists := p.tunnels[id]
			if !exists || entry.Expires <= now || entry.LatencyMicros == 0 {
				continue
			}
			if !hasSlowest || entry.LatencyMicros > slowestActive.LatencyMicros {
				slowestActive = entry
				hasSlowest = true
			}
		}
		if hasSlowest {
			var fastestBackup Entry
			hasBackup := false
			for id, entry := range p.tunnels {
				if entry.Direction != Outbound || entry.Expires <= now || entry.LatencyMicros == 0 || entry.forceRenew {
					continue
				}
				if _, active := p.activeOutbound[id]; active {
					continue
				}
				if entryLossRate(entry) > maxLossRate {
					continue
				}
				if !hasBackup || entry.LatencyMicros < fastestBackup.LatencyMicros {
					fastestBackup = entry
					hasBackup = true
				}
			}
			if hasBackup && slowestActive.LatencyMicros > fastestBackup.LatencyMicros {
				diff := slowestActive.LatencyMicros - fastestBackup.LatencyMicros
				ratio := float64(diff) / float64(slowestActive.LatencyMicros)
				if diff >= minImproveMicros && ratio >= minImproveRatio {
					delete(p.activeOutbound, slowestActive.ID)
					p.activeOutbound[fastestBackup.ID] = struct{}{}
					promotedOutbound = true
					changed = true
				}
			}
		}
	}
	if changed {
		p.rebuildViewLocked()
	}

	// 2. Inbound proactive promotion cooldown check (PublishableInbound orders
	// low-latency healthy tunnels ahead; return true only past cooldown).
	if now >= p.lastInboundPromotion+inboundCooldownMillis {
		var fastest, slowest Entry
		measuredCount := 0
		for _, entry := range p.tunnels {
			if entry.Direction != Inbound || entry.Expires <= now || entry.LatencyMicros == 0 || entry.forceRenew {
				continue
			}
			if entryLossRate(entry) > maxLossRate {
				continue
			}
			if measuredCount == 0 || entry.LatencyMicros < fastest.LatencyMicros {
				fastest = entry
			}
			if measuredCount == 0 || entry.LatencyMicros > slowest.LatencyMicros {
				slowest = entry
			}
			measuredCount++
		}
		if measuredCount >= 2 && slowest.LatencyMicros > fastest.LatencyMicros {
			diff := slowest.LatencyMicros - fastest.LatencyMicros
			ratio := float64(diff) / float64(slowest.LatencyMicros)
			if diff >= minImproveMicros && ratio >= minImproveRatio {
				p.lastInboundPromotion = now
				promotedInbound = true
			}
		}
	}
	return promotedInbound, promotedOutbound
}

// MarkRelayedForReplacement flags all unexpired relayed (HopCount > 0) tunnels
// for immediate renewal without tearing them down prematurely, so maintenance
// builds fresh replacements over a newly active network interface.
func (p *Pool) MarkRelayedForReplacement(now uint64) int {
	inbound, outbound := p.MarkRelayedForReplacementByDirection(now)
	return inbound + outbound
}

// MarkRelayedForReplacementByDirection flags all unexpired relayed
// (HopCount > 0) tunnels for immediate renewal and returns the number of newly
// marked inbound and outbound tunnels separately.
func (p *Pool) MarkRelayedForReplacementByDirection(now uint64) (inbound, outbound int) {
	if p == nil {
		return 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, entry := range p.tunnels {
		if entry.Expires > now && entry.HopCount > 0 && !entry.forceRenew {
			entry.forceRenew = true
			p.tunnels[id] = entry
			if entry.Direction == Inbound {
				inbound++
			} else {
				outbound++
			}
		}
	}
	if inbound+outbound != 0 {
		p.rebuildViewLocked()
	}
	return inbound, outbound
}

// Snapshot returns a sorted slice of unexpired tunnel entries at now.
func (p *Pool) Snapshot(now uint64) []Entry {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	entries := make([]Entry, 0, len(p.tunnels))
	for _, entry := range p.tunnels {
		if entry.Expires > now {
			entries = append(entries, entry)
		}
	}
	p.mu.RUnlock()
	slices.SortFunc(entries, compareEntryByID)
	return entries
}

// renewalIDs returns live tunnels that must be replaced before cutoff, ordered
// by their deadline so a maintainer can assign explicit retirement candidates.
func (p *Pool) renewalIDs(direction Direction, now, cutoff uint64) []uint32 {
	p.mu.RLock()
	entries := make([]Entry, 0)
	for _, entry := range p.tunnels {
		needsRenew := entry.Expires <= cutoff || entry.forceRenew
		if entry.Direction == direction && entry.Expires > now && needsRenew {
			entries = append(entries, entry)
		}
	}
	p.mu.RUnlock()
	slices.SortFunc(entries, func(a, b Entry) int {
		if a.Expires != b.Expires {
			return cmp.Compare(a.Expires, b.Expires)
		}
		return cmp.Compare(a.ID, b.ID)
	})
	ids := make([]uint32, len(entries))
	for index, entry := range entries {
		ids[index] = entry.ID
	}
	return ids
}

// SelectableOutbound excludes reserves while preserving the active set until
// failure or renewal. Previously admitted circuit users retain their tokens.
func (p *Pool) SelectableOutbound(now uint64) []Entry {
	if p == nil {
		return nil
	}
	if v := p.view.Load(); v.outboundValid(now) {
		return v.activeOutbound[:len(v.activeOutbound):len(v.activeOutbound)]
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.promoteOutboundLocked(now) {
		v := p.rebuildViewLocked()
		return v.activeOutbound[:len(v.activeOutbound):len(v.activeOutbound)]
	}
	if v := p.view.Load(); v != nil && (len(v.activeOutbound) == 0 || v.minOutboundExpires > now) {
		return v.activeOutbound[:len(v.activeOutbound):len(v.activeOutbound)]
	}
	entries := make([]Entry, 0, p.outboundTarget)
	for id, entry := range p.tunnels {
		if entry.Direction != Outbound || entry.Expires <= now {
			continue
		}
		if p.outboundTarget > 0 {
			if _, active := p.activeOutbound[id]; !active {
				continue
			}
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, compareEntryByID)
	return entries
}

// +checklocks:p.mu
func (p *Pool) promoteOutboundLocked(now uint64) bool {
	if p.outboundTarget == 0 {
		return false
	}
	cutoff := saturatingDeadline(now, p.renewBefore)
	var removedBuf [16]uint32
	removed := removedBuf[:0]
	for id := range p.activeOutbound {
		entry, exists := p.tunnels[id]
		if !exists || entry.Expires <= cutoff || entry.forceRenew {
			delete(p.activeOutbound, id)
			removed = append(removed, id)
		}
	}
	addedNew := false
	readded := 0
	for len(p.activeOutbound) < p.outboundTarget {
		var best Entry
		for id, entry := range p.tunnels {
			if entry.Direction != Outbound || entry.Expires <= now {
				continue
			}
			if _, active := p.activeOutbound[id]; active {
				continue
			}
			if betterOutboundCandidate(entry, best) {
				best = entry
			}
		}
		if best.ID == 0 {
			break
		}
		p.activeOutbound[best.ID] = struct{}{}
		if slices.Contains(removed, best.ID) {
			readded++
		} else {
			addedNew = true
		}
	}
	return addedNew || readded != len(removed)
}

func betterOutboundCandidate(candidate, best Entry) bool {
	if best.ID == 0 {
		return true
	}
	if candidate.forceRenew != best.forceRenew {
		return !candidate.forceRenew
	}
	if candidate.Expires != best.Expires {
		return candidate.Expires > best.Expires
	}
	return candidate.ID < best.ID
}

// PublishableInbound includes ready reserves but bounds renewal overlap to the
// wire lease limit. Newer leases replace draining advertisements, not circuits.
func (p *Pool) PublishableInbound(now uint64) []Entry {
	if p == nil {
		return nil
	}
	if v := p.view.Load(); v.inboundValid(now) {
		n := min(len(v.publishableInbound), 16)
		return v.publishableInbound[:n:n]
	}
	p.mu.RLock()
	inbound := make([]Entry, 0, min(len(p.tunnels), 16))
	for _, entry := range p.tunnels {
		if entry.Direction == Inbound && entry.Expires > now {
			inbound = append(inbound, entry)
		}
	}
	p.mu.RUnlock()
	sortPublishableInbound(inbound)
	return inbound[:min(len(inbound), 16)]
}

func (p *Pool) Expire(now uint64) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	removed := p.expireLocked(now)
	if removed != 0 {
		p.rebuildViewLocked()
	}
	return removed
}

// +checklocks:p.mu
func (p *Pool) expireLocked(now uint64) (removed int) {
	for id, entry := range p.tunnels {
		if entry.Expires <= now {
			delete(p.tunnels, id)
			delete(p.activeOutbound, id)
			removed++
		}
	}
	return removed
}
