package router

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
)

const defaultDomainRouteMaxRemotes = 64

// DomainRouteFailure reports a dataplane send failure on a domain member slot
// so the control-plane MigrationCoordinator can asynchronously retire and
// re-prepare that network without performing lookups in the bulk data path.
type DomainRouteFailure struct {
	Remote  foundation.Hash
	Network string
	Err     error
}

// DomainRouteTableConfig configures an L4 DomainRouteTable execution switch.
type DomainRouteTableConfig struct {
	MaxRemotes    int
	OnSendFailure func(DomainRouteFailure)
}

const domainRouteSlotPaddedSize = ((89 + parallelism.CacheLineSize - 1) / parallelism.CacheLineSize) * parallelism.CacheLineSize

type domainRouteSlot struct {
	exec    *PreparedRouteSender
	network string
	// +checklocks:retireMu
	drained  chan struct{}
	remote   foundation.Hash
	active   sync.WaitGroup
	retireMu sync.Mutex
	// +checklocks:retireMu
	retired bool
	_       [domainRouteSlotPaddedSize - 89]byte
}

func newDomainRouteSlot(remote foundation.Hash, network string, exec *PreparedRouteSender) *domainRouteSlot {
	return &domainRouteSlot{
		remote:  remote,
		network: network,
		exec:    exec,
	}
}

func (s *domainRouteSlot) drain() {
	s.active.Wait()
	s.retireMu.Lock()
	if !s.retired {
		s.retired = true
		if s.drained != nil {
			close(s.drained)
		}
	}
	s.retireMu.Unlock()
}

type domainRemoteEntry struct {
	active      *domainRouteSlot
	slots       []*domainRouteSlot
	inlineSlots [2]*domainRouteSlot
	used        atomic.Uint64
	remote      foundation.Hash
}

func (e *domainRemoteEntry) findSlot(network string) (*domainRouteSlot, int) {
	for i, slot := range e.slots {
		if slot.network == network {
			return slot, i
		}
	}
	return nil, -1
}

func (e *domainRemoteEntry) removeSlotAt(idx int) {
	last := len(e.slots) - 1
	e.slots[idx] = e.slots[last]
	e.slots[last] = nil
	e.slots = e.slots[:last]
}

// DomainRouteTable is a pure L4 execution switch for a MigrationDomain. It
// dispatches outbound streaming deliveries strictly across pre-installed
// (network, *PreparedRouteSender) slots with WaitGroup drain guarantees before
// key release, and never performs NetDB lookups or peer dialing.
type DomainRouteTable struct {
	onSendFailure func(DomainRouteFailure)
	// +checklocks:mu
	remotes map[foundation.Hash]*domainRemoteEntry
	// +checklocks:mu
	retiring map[*domainRouteSlot]struct{}
	// +checklocks:mu
	retiredNetworks map[string]struct{}

	maxRemotes int
	mu         sync.RWMutex
	// +checklocks:mu
	closed bool

	_           parallelism.CacheLinePad
	clock       atomic.Uint64
	evictionGen atomic.Uint64
}

// EvictionGen returns a monotonically increasing generation counter incremented
// whenever any remote entry or slot is evicted or retired from the table.
func (t *DomainRouteTable) EvictionGen() uint64 {
	if t == nil {
		return 0
	}
	return t.evictionGen.Load()
}

var _ dataplanestreamingtunnel.TunnelSender = (*DomainRouteTable)(nil)

// NewDomainRouteTable constructs a bounded L4 DomainRouteTable.
func NewDomainRouteTable(config DomainRouteTableConfig) *DomainRouteTable {
	maxRemotes := config.MaxRemotes
	if maxRemotes <= 0 {
		maxRemotes = defaultDomainRouteMaxRemotes
	}
	return &DomainRouteTable{
		maxRemotes:      maxRemotes,
		onSendFailure:   config.OnSendFailure,
		remotes:         make(map[foundation.Hash]*domainRemoteEntry, min(maxRemotes, 64)),
		retiring:        make(map[*domainRouteSlot]struct{}),
		retiredNetworks: make(map[string]struct{}),
	}
}

// InstallSlot installs or replaces the execution slot for (remote, network).
// When makeActive is true (or no active network is set for remote), network
// becomes the active outbound slot atomically. Replaced or evicted slots drain
// outside t.mu.
func (t *DomainRouteTable) InstallSlot(remote foundation.Hash, network string, exec *PreparedRouteSender, makeActive bool) bool {
	if t == nil || remote == (foundation.Hash{}) || network == "" || exec == nil {
		return false
	}
	var toDrain []*domainRouteSlot
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return false
	}
	if _, retired := t.retiredNetworks[network]; retired {
		t.mu.Unlock()
		return false
	}
	entry := t.remotes[remote]
	if entry == nil {
		if len(t.remotes) >= t.maxRemotes {
			toDrain = append(toDrain, t.evictLRULocked()...)
		}
		entry = &domainRemoteEntry{remote: remote}
		entry.slots = entry.inlineSlots[:0]
		t.remotes[remote] = entry
	}
	entry.used.Store(t.clock.Add(2) - 1)
	if prev, idx := entry.findSlot(network); prev != nil {
		if prev.exec == exec {
			if makeActive || entry.active == nil {
				entry.active = prev
			}
			t.mu.Unlock()
			t.drainRetiringSlots(toDrain)
			return true
		}
		t.retiring[prev] = struct{}{}
		toDrain = append(toDrain, prev)
		slot := newDomainRouteSlot(remote, network, exec)
		entry.slots[idx] = slot
		if makeActive || entry.active == nil || entry.active == prev {
			entry.active = slot
		}
		t.mu.Unlock()
		t.drainRetiringSlots(toDrain)
		return true
	}
	slot := newDomainRouteSlot(remote, network, exec)
	entry.slots = append(entry.slots, slot)
	if makeActive || entry.active == nil {
		entry.active = slot
	}
	t.mu.Unlock()
	t.drainRetiringSlots(toDrain)
	return true
}

// SetActiveNetwork atomically promotes an already-installed standby slot for
// remote to be the active outbound slot.
func (t *DomainRouteTable) SetActiveNetwork(remote foundation.Hash, network string) bool {
	if t == nil || remote == (foundation.Hash{}) || network == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	entry := t.remotes[remote]
	if entry == nil {
		return false
	}
	slot, _ := entry.findSlot(network)
	if slot == nil {
		return false
	}
	entry.active = slot
	entry.used.Store(t.clock.Add(2) - 1)
	return true
}

// ActiveNetwork returns the currently active outbound network name for remote.
func (t *DomainRouteTable) ActiveNetwork(remote foundation.Hash) (string, bool) {
	if t == nil || remote == (foundation.Hash{}) {
		return "", false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	entry := t.remotes[remote]
	if entry == nil || entry.active == nil {
		return "", false
	}
	return entry.active.network, true
}

// HasSlot reports whether an execution slot is installed for (remote, network).
func (t *DomainRouteTable) HasSlot(remote foundation.Hash, network string) bool {
	if t == nil || remote == (foundation.Hash{}) || network == "" {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	entry := t.remotes[remote]
	if entry == nil {
		return false
	}
	slot, _ := entry.findSlot(network)
	return slot != nil
}

// RetireRemoteSlot detaches and drains the slot for (remote, network).
func (t *DomainRouteTable) RetireRemoteSlot(remote foundation.Hash, network string) {
	if t == nil || remote == (foundation.Hash{}) || network == "" {
		return
	}
	var toDrain []*domainRouteSlot
	t.mu.Lock()
	if entry := t.remotes[remote]; entry != nil {
		if existing, idx := entry.findSlot(network); existing != nil {
			t.retiring[existing] = struct{}{}
			entry.removeSlotAt(idx)
			if entry.active == existing {
				entry.active = pickFallbackSlotExcluding(entry.slots, "")
			}
			if len(entry.slots) == 0 {
				delete(t.remotes, remote)
			}
			t.evictionGen.Add(1)
		}
	}
	for slot := range t.retiring {
		if slot.remote == remote && slot.network == network {
			toDrain = append(toDrain, slot)
		}
	}
	t.mu.Unlock()
	t.drainRetiringSlots(toDrain)
}

// RetireSlot detaches and drains every slot across all remotes pointing to
// network. Call synchronously before wiping that member's PreparedRouteSender.
func (t *DomainRouteTable) RetireSlot(network string) {
	if t == nil || network == "" {
		return
	}
	var toDrain []*domainRouteSlot
	t.mu.Lock()
	t.retiredNetworks[network] = struct{}{}
	removed := false
	for remote, entry := range t.remotes {
		if slot, idx := entry.findSlot(network); slot != nil {
			removed = true
			t.retiring[slot] = struct{}{}
			entry.removeSlotAt(idx)
			if entry.active == slot {
				entry.active = pickFallbackSlotExcluding(entry.slots, "")
			}
			if len(entry.slots) == 0 {
				delete(t.remotes, remote)
			}
		}
	}
	if removed {
		t.evictionGen.Add(1)
	}
	for slot := range t.retiring {
		if slot.network == network {
			toDrain = append(toDrain, slot)
		}
	}
	t.mu.Unlock()
	t.drainRetiringSlots(toDrain)
}

// RetireAll closes the table to new sends and drains every in-flight slot send.
func (t *DomainRouteTable) RetireAll() {
	if t == nil {
		return
	}
	var toDrain []*domainRouteSlot
	t.mu.Lock()
	if !t.closed {
		t.closed = true
	}
	if len(t.remotes) > 0 {
		t.evictionGen.Add(1)
	}
	for remote, entry := range t.remotes {
		for _, slot := range entry.slots {
			t.retiring[slot] = struct{}{}
		}
		clear(entry.slots)
		entry.slots = nil
		entry.active = nil
		delete(t.remotes, remote)
	}
	for slot := range t.retiring {
		toDrain = append(toDrain, slot)
	}
	t.mu.Unlock()
	t.drainRetiringSlots(toDrain)
}

// +checklocksexclude:t.mu
func (t *DomainRouteTable) drainRetiringSlots(slots []*domainRouteSlot) {
	if len(slots) == 0 {
		return
	}
	for _, slot := range slots {
		slot.drain()
	}
	t.mu.Lock()
	for _, slot := range slots {
		delete(t.retiring, slot)
	}
	t.mu.Unlock()
}

// SendTunnel forwards delivery over an already-installed PreparedRouteSender
// slot. PinnedNetwork forces strict dispatch onto that member slot without
// fallback; unpinned deliveries may fail over immediately to a pre-warmed
// standby slot when the active slot returns ErrPreparedRouteMissing.
func (t *DomainRouteTable) SendTunnel(ctx context.Context, delivery dataplanestreamingtunnel.Delivery) error {
	if t == nil {
		return ErrDataPlaneConfig
	}
	if delivery.PinnedNetwork != "" {
		slot := t.acquireSlot(delivery.To, delivery.PinnedNetwork)
		if slot == nil {
			t.reportFailure(delivery.To, delivery.PinnedNetwork, ErrPreparedRouteMissing)
			return ErrPreparedRouteMissing
		}
		err := slot.exec.SendTunnel(ctx, delivery)
		slot.active.Done()
		if err != nil {
			t.reportFailure(delivery.To, slot.network, err)
		}
		return err
	}

	slot := t.acquireActiveSlot(delivery.To, "")
	if slot == nil {
		t.reportFailure(delivery.To, "", ErrPreparedRouteMissing)
		return ErrPreparedRouteMissing
	}
	err := slot.exec.SendTunnel(ctx, delivery)
	failedNet := slot.network
	slot.active.Done()
	if err == nil {
		return nil
	}
	t.reportFailure(delivery.To, failedNet, err)
	if !errors.Is(err, ErrPreparedRouteMissing) {
		return err
	}
	// The payload was not admitted to the missing route; immediately try one
	// pre-warmed standby slot if installed.
	standby := t.acquireActiveSlot(delivery.To, failedNet)
	if standby == nil {
		return err
	}
	standbyErr := standby.exec.SendTunnel(ctx, delivery)
	standbyNet := standby.network
	standby.active.Done()
	if standbyErr != nil {
		t.reportFailure(delivery.To, standbyNet, standbyErr)
		return standbyErr
	}
	t.SetActiveNetwork(delivery.To, standbyNet)
	return nil
}

func (t *DomainRouteTable) acquireSlot(remote foundation.Hash, network string) *domainRouteSlot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		return nil
	}
	entry := t.remotes[remote]
	if entry == nil {
		return nil
	}
	var slot *domainRouteSlot
	if entry.active != nil && entry.active.network == network {
		slot = entry.active
	} else {
		slot, _ = entry.findSlot(network)
	}
	if slot == nil {
		return nil
	}
	if tick := t.clock.Load(); entry.used.Load() != tick {
		entry.used.Store(tick)
	}
	slot.active.Add(1)
	return slot
}

func (t *DomainRouteTable) acquireActiveSlot(remote foundation.Hash, excludeNetwork string) *domainRouteSlot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		return nil
	}
	entry := t.remotes[remote]
	if entry == nil || len(entry.slots) == 0 {
		return nil
	}
	slot := entry.active
	if slot == nil || slot.network == excludeNetwork {
		slot = pickFallbackSlotExcluding(entry.slots, excludeNetwork)
	}
	if slot == nil {
		return nil
	}
	if tick := t.clock.Load(); entry.used.Load() != tick {
		entry.used.Store(tick)
	}
	slot.active.Add(1)
	return slot
}

func (t *DomainRouteTable) reportFailure(remote foundation.Hash, network string, err error) {
	if t.onSendFailure != nil {
		t.onSendFailure(DomainRouteFailure{Remote: remote, Network: network, Err: err})
	}
}

// +checklocks:t.mu
func (t *DomainRouteTable) evictLRULocked() []*domainRouteSlot {
	var oldest *domainRemoteEntry
	var oldestUsed uint64
	for _, candidate := range t.remotes {
		u := candidate.used.Load()
		if oldest == nil || u < oldestUsed {
			oldest = candidate
			oldestUsed = u
		}
	}
	if oldest == nil {
		return nil
	}
	delete(t.remotes, oldest.remote)
	t.evictionGen.Add(1)
	drained := make([]*domainRouteSlot, 0, len(oldest.slots))
	for _, slot := range oldest.slots {
		t.retiring[slot] = struct{}{}
		drained = append(drained, slot)
	}
	clear(oldest.slots)
	oldest.slots = nil
	oldest.active = nil
	return drained
}

func pickFallbackSlotExcluding(slots []*domainRouteSlot, exclude string) *domainRouteSlot {
	var best *domainRouteSlot
	for _, slot := range slots {
		if slot.network == exclude {
			continue
		}
		if best == nil || slot.network < best.network {
			best = slot
		}
	}
	return best
}
