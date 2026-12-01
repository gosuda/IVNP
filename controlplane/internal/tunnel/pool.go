package tunnel

import (
	"errors"
	"slices"
	"sort"
	"sync"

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

// Pool stores active tunnel descriptors with capacity bounds and expiration tracking.
type Pool struct {
	mu    sync.RWMutex
	max   int
	owner foundation.Hash
	// +checklocks:mu
	tunnels map[uint32]Entry
	// +checklocks:mu
	activeOutbound map[uint32]struct{}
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
	return &Pool{max: max, owner: owner, tunnels: make(map[uint32]Entry)}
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
	p.expireLocked(now)
	if _, ok := p.tunnels[entry.ID]; ok {
		return Entry{}, false, ErrTunnelID
	}
	if len(p.tunnels) < p.max {
		p.tunnels[entry.ID] = entry
		return Entry{}, false, nil
	}
	if retireID == 0 {
		return Entry{}, false, ErrPoolFull
	}
	retired, replaced = p.tunnels[retireID]
	if !replaced {
		return Entry{}, false, ErrPoolFull
	}
	delete(p.tunnels, retireID)
	p.tunnels[entry.ID] = entry
	return retired, true, nil
}

// RollbackReplace reverts a Replace operation if the new tunnel installation failed.
func (p *Pool) RollbackReplace(entry, retired Entry, replaced bool, now uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if current, ok := p.tunnels[entry.ID]; !ok || current != entry {
		return
	}
	delete(p.tunnels, entry.ID)
	if replaced && retired.Expires > now && len(p.tunnels) < p.max {
		p.tunnels[retired.ID] = retired
	}
}
func (p *Pool) Remove(entry Entry) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if current, ok := p.tunnels[entry.ID]; !ok || current != entry {
		return false
	}
	delete(p.tunnels, entry.ID)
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
	p.mu.Unlock()
	return ids
}
func (p *Pool) Get(id uint32, now uint64) (Entry, bool) {
	p.mu.RLock()
	e, ok := p.tunnels[id]
	p.mu.RUnlock()
	return e, ok && e.Expires > now
}
func (p *Pool) Select(direction Direction, now uint64) (Entry, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.promoteOutboundLocked(now)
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

// SelectLowestLatency selects the unexpired tunnel in direction with the lowest
// measured LatencyMicros (breaking ties by expiry then ID), falling back to
// unmeasured unexpired tunnels when none have latency samples.
func (p *Pool) SelectLowestLatency(direction Direction, now uint64) (Entry, bool) {
	if p == nil {
		return Entry{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.promoteOutboundLocked(now)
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
	p.promoteOutboundLocked(now)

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
				}
			}
		}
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
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	marked := 0
	for id, entry := range p.tunnels {
		if entry.Expires > now && entry.HopCount > 0 && !entry.forceRenew {
			entry.forceRenew = true
			p.tunnels[id] = entry
			marked++
		}
	}
	return marked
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
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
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
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Expires == entries[j].Expires {
			return entries[i].ID < entries[j].ID
		}
		return entries[i].Expires < entries[j].Expires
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
	p.mu.Lock()
	defer p.mu.Unlock()
	p.promoteOutboundLocked(now)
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
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	return entries
}

// +checklocks:p.mu
func (p *Pool) promoteOutboundLocked(now uint64) {
	if p.outboundTarget == 0 {
		return
	}
	cutoff := saturatingDeadline(now, p.renewBefore)
	for id := range p.activeOutbound {
		entry, exists := p.tunnels[id]
		if !exists || entry.Expires <= cutoff {
			delete(p.activeOutbound, id)
		}
	}
	for len(p.activeOutbound) < p.outboundTarget {
		var best Entry
		for id, entry := range p.tunnels {
			if entry.Direction != Outbound || entry.Expires <= now {
				continue
			}
			if _, active := p.activeOutbound[id]; active {
				continue
			}
			if entry.Expires > best.Expires || entry.Expires == best.Expires && entry.ID < best.ID {
				best = entry
			}
		}
		if best.ID == 0 {
			break
		}
		p.activeOutbound[best.ID] = struct{}{}
	}
}

// PublishableInbound includes ready reserves but bounds renewal overlap to the
// wire lease limit. Newer leases replace draining advertisements, not circuits.
func (p *Pool) PublishableInbound(now uint64) []Entry {
	entries := p.Snapshot(now)
	inbound := entries[:0]
	for _, entry := range entries {
		if entry.Direction == Inbound {
			inbound = append(inbound, entry)
		}
	}
	sort.Slice(inbound, func(i, j int) bool {
		// Keep non-forceRenew tunnels ahead of draining replacements.
		if inbound[i].forceRenew != inbound[j].forceRenew {
			return !inbound[i].forceRenew
		}
		// When both have measured latency, prefer lower latency so LeaseSet2
		// advertises nearby low-RTT IBGWs first.
		li, lj := inbound[i].LatencyMicros, inbound[j].LatencyMicros
		if li > 0 && lj > 0 && li != lj {
			return li < lj
		}
		if inbound[i].Expires == inbound[j].Expires {
			return inbound[i].ID < inbound[j].ID
		}
		return inbound[i].Expires > inbound[j].Expires
	})
	return inbound[:min(len(inbound), 16)]
}

func (p *Pool) Expire(now uint64) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.expireLocked(now)
}

// +checklocks:p.mu
func (p *Pool) expireLocked(now uint64) (removed int) {
	for id, entry := range p.tunnels {
		if entry.Expires <= now {
			delete(p.tunnels, id)
			removed++
		}
	}
	return removed
}
