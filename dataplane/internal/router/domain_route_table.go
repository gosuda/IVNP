package router

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"

	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	"gosuda.org/ivnp/foundation"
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

type domainRouteSlot struct {
	remote  foundation.Hash
	network string
	exec    *PreparedRouteSender
	active  sync.WaitGroup
	retired atomic.Bool
	drained chan struct{}
}

func newDomainRouteSlot(remote foundation.Hash, network string, exec *PreparedRouteSender) *domainRouteSlot {
	return &domainRouteSlot{
		remote:  remote,
		network: network,
		exec:    exec,
		drained: make(chan struct{}),
	}
}

func (s *domainRouteSlot) drain() {
	s.active.Wait()
	if !s.retired.Swap(true) {
		close(s.drained)
		return
	}
	<-s.drained
}

type domainRemoteEntry struct {
	remote        foundation.Hash
	activeNetwork string
	slots         map[string]*domainRouteSlot
	used          atomic.Uint64
}

// DomainRouteTable is a pure L4 execution switch for a MigrationDomain. It
// dispatches outbound streaming deliveries strictly across pre-installed
// (network, *PreparedRouteSender) slots with WaitGroup drain guarantees before
// key release, and never performs NetDB lookups or peer dialing.
type DomainRouteTable struct {
	maxRemotes    int
	onSendFailure func(DomainRouteFailure)
	clock         atomic.Uint64

	mu sync.RWMutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	remotes map[foundation.Hash]*domainRemoteEntry
	// +checklocks:mu
	retiring map[*domainRouteSlot]struct{}
	// +checklocks:mu
	retiredNetworks map[string]struct{}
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
		entry = &domainRemoteEntry{
			remote: remote,
			slots:  make(map[string]*domainRouteSlot, 2),
		}
		t.remotes[remote] = entry
	}
	entry.used.Store(t.clock.Add(1))
	if prev := entry.slots[network]; prev != nil {
		if prev.exec == exec {
			if makeActive || entry.activeNetwork == "" {
				entry.activeNetwork = network
			}
			t.mu.Unlock()
			t.drainRetiringSlots(toDrain)
			return true
		}
		t.retiring[prev] = struct{}{}
		toDrain = append(toDrain, prev)
	}
	entry.slots[network] = newDomainRouteSlot(remote, network, exec)
	if makeActive || entry.activeNetwork == "" {
		entry.activeNetwork = network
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
	if entry == nil || entry.slots[network] == nil {
		return false
	}
	entry.activeNetwork = network
	entry.used.Store(t.clock.Add(1))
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
	if entry == nil || entry.activeNetwork == "" || entry.slots[entry.activeNetwork] == nil {
		return "", false
	}
	return entry.activeNetwork, true
}

// HasSlot reports whether an execution slot is installed for (remote, network).
func (t *DomainRouteTable) HasSlot(remote foundation.Hash, network string) bool {
	if t == nil || remote == (foundation.Hash{}) || network == "" {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	entry := t.remotes[remote]
	return entry != nil && entry.slots[network] != nil
}

// RetireRemoteSlot detaches and drains the slot for (remote, network).
func (t *DomainRouteTable) RetireRemoteSlot(remote foundation.Hash, network string) {
	if t == nil || remote == (foundation.Hash{}) || network == "" {
		return
	}
	var toDrain []*domainRouteSlot
	t.mu.Lock()
	if entry := t.remotes[remote]; entry != nil {
		if existing, ok := entry.slots[network]; ok {
			t.retiring[existing] = struct{}{}
			delete(entry.slots, network)
			if entry.activeNetwork == network {
				entry.activeNetwork = pickFallbackSlotNetwork(entry.slots)
			}
			if len(entry.slots) == 0 {
				delete(t.remotes, remote)
			}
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
	for remote, entry := range t.remotes {
		if slot, ok := entry.slots[network]; ok {
			t.retiring[slot] = struct{}{}
			delete(entry.slots, network)
			if entry.activeNetwork == network {
				entry.activeNetwork = pickFallbackSlotNetwork(entry.slots)
			}
			if len(entry.slots) == 0 {
				delete(t.remotes, remote)
			}
		}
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
	for remote, entry := range t.remotes {
		for _, slot := range entry.slots {
			t.retiring[slot] = struct{}{}
		}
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
	slot := entry.slots[network]
	if slot == nil {
		return nil
	}
	entry.used.Store(t.clock.Add(1))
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
	var slot *domainRouteSlot
	if entry.activeNetwork != "" && entry.activeNetwork != excludeNetwork {
		slot = entry.slots[entry.activeNetwork]
	}
	if slot == nil {
		alt := pickFallbackSlotNetworkExcluding(entry.slots, excludeNetwork)
		if alt != "" {
			slot = entry.slots[alt]
		}
	}
	if slot == nil {
		return nil
	}
	entry.used.Store(t.clock.Add(1))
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
	drained := make([]*domainRouteSlot, 0, len(oldest.slots))
	for _, slot := range oldest.slots {
		t.retiring[slot] = struct{}{}
		drained = append(drained, slot)
	}
	return drained
}

func pickFallbackSlotNetwork(slots map[string]*domainRouteSlot) string {
	return pickFallbackSlotNetworkExcluding(slots, "")
}

func pickFallbackSlotNetworkExcluding(slots map[string]*domainRouteSlot, exclude string) string {
	if len(slots) == 0 {
		return ""
	}
	names := make([]string, 0, len(slots))
	for name := range slots {
		if name != exclude {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return names[0]
}
