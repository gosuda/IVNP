package tunnel

import (
	"sync"
)

var creatorAttemptPool = sync.Pool{
	New: func() any {
		return new(creatorAttempt)
	},
}

func recycleCreatorAttempt(a *creatorAttempt) {
	if a == nil {
		return
	}
	*a = creatorAttempt{}
	creatorAttemptPool.Put(a)
}

type creatorClaim struct {
	direction Direction
	retire    Entry
	target    int
	cutoff    uint64
	busy      *creatorAttempt
	refs      int
	done      bool
}

type creatorAttempt struct {
	manager    *BuildManager
	direction  Direction
	claim      *creatorClaim
	active     bool
	finished   bool
	maintained bool
	pooled     bool
	retire     Entry
	// sessionSetup, when set, is called once the attempt must wait for a new
	// transport session. It is set before the attempt starts.
	sessionSetup func()
}

// reserveCreator reserves a logical target before source selection or preflight.
// A timed-out attempt retains its claim but yields the active slot to a retry.
// +checklocksexclude:m.mu
func (m *BuildManager) reserveCreator(direction Direction, target, limit int, now, cutoff uint64) (*creatorAttempt, error) {
	return m.reserveCreatorWithCap(direction, target, target, limit, now, cutoff)
}

// +checklocksexclude:m.mu
func (m *BuildManager) reserveCreatorWithCap(direction Direction, target, claimCap, limit int, now, cutoff uint64) (*creatorAttempt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	active := 0
	for attempt := range m.creators {
		if attempt.direction == direction {
			active++
		}
	}
	if active >= limit {
		return nil, nil
	}
	usable := m.pool.Count(direction, cutoff)
	reserved := 0
	var retry *creatorClaim
	retirements := make(map[uint32]struct{})
	for claim := range m.claims {
		if claim.direction != direction {
			continue
		}
		if claim.retire.ID != 0 {
			retirements[claim.retire.ID] = struct{}{}
		}
		if claim.done {
			continue
		}
		reserved++
		if claim.busy == nil && retry == nil {
			retry = claim
		}
	}
	if usable >= target || retry == nil && usable+reserved >= claimCap {
		return nil, nil
	}
	if err := m.creatorAdmissionErrorLocked(); err != nil {
		m.creatorBudget.cancelWait(m)
		return nil, err
	}
	if !m.creatorBudget.acquireOrWait(m) {
		return nil, ErrBuildPending
	}
	attempt := m.newCreatorLocked(direction, false)
	attempt.maintained = true
	if retry == nil {
		retry = &creatorClaim{direction: direction, target: target, cutoff: cutoff}
		for _, id := range m.pool.renewalIDs(direction, now, cutoff) {
			if _, used := retirements[id]; !used {
				retry.retire, _ = m.pool.Get(id, now)
				break
			}
		}
		m.claims[retry] = struct{}{}
	}
	// Grace and retry attempts share retirement identity, but use the current window.
	retry.target, retry.cutoff = target, cutoff
	retry.busy = attempt
	retry.refs++
	attempt.claim = retry
	attempt.retire = retry.retire
	return attempt, nil
}

// +checklocksexclude:m.mu
func (m *BuildManager) acquireCreator(direction Direction, retireID uint32) (*creatorAttempt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.creatorAdmissionErrorLocked(); err != nil {
		return nil, err
	}
	if !m.creatorBudget.tryAcquire(m) {
		return nil, ErrBuildPending
	}
	attempt := m.newCreatorLocked(direction, true)
	if m.pool != nil {
		if retireID != 0 {
			attempt.retire, _ = m.pool.Get(retireID, m.now())
		}
		attempt.claim = &creatorClaim{direction: direction, retire: attempt.retire, busy: attempt, refs: 1}
		m.claims[attempt.claim] = struct{}{}
	}
	return attempt, nil
}

// +checklocks:m.mu
func (m *BuildManager) creatorAdmissionErrorLocked() error {
	if m.released || m.ctx.Err() != nil {
		return ErrBuildConfig
	}
	active := m.pendingDirectionLocked(Inbound) + m.pendingDirectionLocked(Outbound)
	if active >= m.maxPending || len(m.recent)+active >= BuildReplyKeyCapacity(m.maxPending) {
		return ErrBuildPending
	}
	return nil
}

// +checklocks:m.mu
func (m *BuildManager) newCreatorLocked(direction Direction, pooled bool) *creatorAttempt {
	var attempt *creatorAttempt
	if pooled {
		attempt = creatorAttemptPool.Get().(*creatorAttempt)
		*attempt = creatorAttempt{manager: m, direction: direction, active: true, pooled: true}
	} else {
		attempt = &creatorAttempt{manager: m, direction: direction, active: true}
	}
	m.creators[attempt] = struct{}{}
	return attempt
}

// +checklocks:m.mu
func (m *BuildManager) timeoutCreatorLocked(a *creatorAttempt) {
	if a == nil || !a.active {
		return
	}
	a.active = false
	delete(m.creators, a)
	if a.claim != nil && a.claim.busy == a {
		a.claim.busy = nil
	}
	m.creatorBudget.release()
}

// +checklocks:m.mu
func (m *BuildManager) finishCreatorLocked(a *creatorAttempt) {
	if a == nil || a.finished {
		return
	}
	m.timeoutCreatorLocked(a)
	a.finished = true
	if a.claim != nil {
		a.claim.refs--
		if a.claim.refs == 0 && (!a.claim.done || a.claim.retire.ID == 0) {
			delete(m.claims, a.claim)
		}
	}
}

// +checklocksexclude:a.manager.mu
func (a *creatorAttempt) finish() {
	if a == nil {
		return
	}
	m := a.manager
	m.mu.Lock()
	recycle := !a.finished && a.pooled && !m.released
	m.finishCreatorLocked(a)
	m.mu.Unlock()
	if recycle {
		recycleCreatorAttempt(a)
	}
}

// +checklocksexclude:a.manager.mu
func (a *creatorAttempt) failPreparation() {
	if a == nil {
		return
	}
	m := a.manager
	m.mu.Lock()
	if a.finished {
		m.mu.Unlock()
		return
	}
	// A failed preparation cannot consume the capacity its own release exposes.
	if a.maintained {
		m.creatorBudget.cancelWait(m)
	}
	recycle := a.pooled && !m.released
	m.finishCreatorLocked(a)
	m.mu.Unlock()
	if recycle {
		recycleCreatorAttempt(a)
	}
}

// Replacement retires pool selection, not the runtime circuit: peers may still
// send to its advertised lease until ExpiresAt. Runtime.Expire owns that deadline.
// +checklocksexclude:m.mu
func (m *BuildManager) installCreatorEntry(entry Entry, attempt *creatorAttempt, retireID uint32, now uint64) (Entry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if attempt == nil {
		return m.pool.Replace(entry, retireID, now)
	}
	claim := attempt.claim
	if claim != nil && claim.done {
		return Entry{}, false, ErrBuildPending
	}
	target, cutoff := 0, uint64(0)
	if claim != nil {
		target, cutoff = claim.target, claim.cutoff
	}
	retired, replaced, err := m.pool.replaceCreator(entry, attempt.retire, target, cutoff, now)
	if err == nil && claim != nil {
		claim.done = true
		if claim.retire.ID == 0 {
			delete(m.claims, claim)
		}
	}
	return retired, replaced, err
}

// +checklocks:m.mu
func (m *BuildManager) finishAndMaybeRecycleLocked(a *creatorAttempt) {
	if a == nil {
		return
	}
	recycle := !a.finished && a.pooled && !m.released
	m.finishCreatorLocked(a)
	if recycle {
		recycleCreatorAttempt(a)
	}
}

// +checklocks:m.mu
func (m *BuildManager) finishRecentCreatorLocked(recent recentCreatorBuild) {
	if recent.outbound != nil {
		a := recent.outbound.build.attempt
		recent.outbound.build.attempt = nil
		m.finishAndMaybeRecycleLocked(a)
	}
	if recent.inbound != nil {
		a := recent.inbound.build.attempt
		recent.inbound.build.attempt = nil
		m.finishAndMaybeRecycleLocked(a)
	}
	if recent.variable != nil {
		a := recent.variable.build.attempt
		recent.variable.build.attempt = nil
		m.finishAndMaybeRecycleLocked(a)
	}
}

// +checklocksexclude:p.mu
func (p *Pool) replaceCreator(entry, retire Entry, target int, cutoff, now uint64) (Entry, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	expired := p.expireLocked(now)
	if entry.ID == 0 || entry.Owner != p.owner {
		if expired != 0 {
			p.rebuildViewLocked()
		}
		return Entry{}, false, ErrPoolOwner
	}
	if _, exists := p.tunnels[entry.ID]; exists {
		if expired != 0 {
			p.rebuildViewLocked()
		}
		return Entry{}, false, ErrTunnelID
	}
	if current, exists := p.tunnels[retire.ID]; exists && !current.sameInstallation(retire) {
		if expired != 0 {
			p.rebuildViewLocked()
		}
		return Entry{}, false, ErrBuildPending
	}
	if target > 0 {
		usable := 0
		for _, current := range p.tunnels {
			if current.Direction == entry.Direction && current.Expires > max(now, cutoff) && !current.forceRenew {
				usable++
			}
		}
		if usable >= target {
			if expired != 0 {
				p.rebuildViewLocked()
			}
			return Entry{}, false, ErrBuildPending
		}
	}
	if len(p.tunnels) < p.max {
		p.tunnels[entry.ID] = entry
		p.rebuildViewLocked()
		return Entry{}, false, nil
	}
	if current, exists := p.tunnels[retire.ID]; exists && current.sameInstallation(retire) {
		delete(p.tunnels, retire.ID)
		delete(p.activeOutbound, retire.ID)
		p.tunnels[entry.ID] = entry
		p.rebuildViewLocked()
		return current, true, nil
	}
	if expired != 0 {
		p.rebuildViewLocked()
	}
	return Entry{}, false, ErrPoolFull
}
