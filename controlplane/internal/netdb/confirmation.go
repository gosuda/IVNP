package netdb

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/foundation"
)

const (
	PublicationConfirmTimeout       uint64 = 30_000
	PublicationSendRetryDelay       uint64 = 2_000
	publicationRecentLifetime       uint64 = 10 * 60_000
	publicationTargetSnapshot              = 12
	PublicationFloodfillK                  = 3
	LeaseSetPublicationFloodfillK          = 4
	RouterInfoPublicationFloodfillK        = 5
)

var ErrPublicationTokenExhausted = errors.New("netdb: publication token space exhausted")

// ConfirmedPublisher is a NetDB producer that advances only after a matching
// DeliveryStatus acknowledgement.
type ConfirmedPublisher interface {
	Maintain(context.Context) (int, error)
	HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage) bool
}

type publicationTokenOwner func(foundation.I2NPDeliveryStatusMessage) bool

type publicationTokenEntry struct {
	publisher *confirmedPublication
	confirm   publicationTokenOwner
}

type recentPublicationToken struct {
	retiredAt uint64
	token     uint32
}

// PublicationTokenRegistry is the single bounded allocation domain for every
// NetDB publication producer. Tokens keep their high bit clear, leaving the
// high-bit domain available to tunnel health probes.
//
// Lock hierarchy: LeaseSetPublisher.mu -> confirmedPublication.mu ->
// PublicationTokenRegistry.mu. HandleDeliveryStatus releases r.mu before
// invoking the owner callback so confirmedPublication.confirm never inverts
// that order.
type PublicationTokenRegistry struct {
	now    func() uint64
	random func() uint32
	// +checklocks:mu
	active map[uint32]publicationTokenEntry
	// +checklocks:mu
	recent map[uint32]uint64
	// +checklocks:mu
	recentRing []recentPublicationToken
	mu         sync.Mutex
	// +checklocks:mu
	recentHead int
	// +checklocks:mu
	recentLen int
	// +checklocks:mu
	closed bool
}

func NewPublicationTokenRegistry(now func() uint64, random func() uint32) *PublicationTokenRegistry {
	if now == nil {
		now = func() uint64 { return 0 }
	}
	if random ==
		nil {
		random = func() uint32 { return 1 }
	}

	return &PublicationTokenRegistry{now: now, random: random, active: make(map[uint32]publicationTokenEntry), recent: make(map[uint32]uint64)}
}

func (r *PublicationTokenRegistry) allocate(owner func(uint32) publicationTokenOwner) (uint32, error) {
	return r.allocateFor(nil, owner)
}

func (r *PublicationTokenRegistry) allocateFor(publisher *confirmedPublication, owner func(uint32) publicationTokenOwner) (uint32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, ErrPublicationTokenExhausted
	}
	base := (r.random() | 1) & 0x7fff_ffff
	for offset := range uint32(1024) {
		token := (base + offset) & 0x7fff_ffff
		token = cmp.Or(token, 1)
		if _, exists := r.active[token]; exists {
			continue
		}
		if _, exists := r.recent[token]; exists {
			continue
		}
		r.active[token] = publicationTokenEntry{publisher: publisher, confirm: owner(token)}
		return token, nil
	}
	return 0, ErrPublicationTokenExhausted
}
func (r *PublicationTokenRegistry) retire(token uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.active, token)
	if r.closed {
		return
	}
	now := r.now()
	for r.recentLen > 0 {
		front := r.recentRing[r.recentHead]
		if now < front.retiredAt || now-front.retiredAt < publicationRecentLifetime {
			break
		}
		if retiredAt, ok := r.recent[front.token]; ok && retiredAt == front.retiredAt {
			delete(r.recent, front.token)
		}
		r.recentRing[r.recentHead] = recentPublicationToken{}
		r.recentHead = (r.recentHead + 1) % len(r.recentRing)
		r.recentLen--
	}
	r.recent[token] = now
	if r.recentLen == len(r.recentRing) {
		nextCap := max(64, len(r.recentRing)*2)
		grown := make([]recentPublicationToken, nextCap)
		if r.recentLen > 0 {
			first := copy(grown, r.recentRing[r.recentHead:])
			copy(grown[first:], r.recentRing[:r.recentHead])
		}
		r.recentRing = grown
		r.recentHead = 0
	}
	tail := (r.recentHead + r.recentLen) % len(r.recentRing)
	r.recentRing[tail] = recentPublicationToken{retiredAt: now, token: token}
	r.recentLen++
}

func (r *PublicationTokenRegistry) HandleDeliveryStatus(status foundation.I2NPDeliveryStatusMessage) bool {
	return r.handleFor(nil, status)
}

// handleFor claims status only when the token belongs to publisher (or any
// owner when publisher is nil), preventing one publisher registered in a shared
// PublicationTokenRegistry from confirming or retiring another domain's token.
func (r *PublicationTokenRegistry) handleFor(publisher *confirmedPublication, status foundation.I2NPDeliveryStatusMessage) bool {
	if status.MessageID == 0 || status.MessageID&(uint32(1)<<31) != 0 {
		return false
	}
	r.mu.Lock()
	entry, exists := r.active[status.MessageID]
	r.mu.Unlock()
	if !exists || entry.confirm == nil {
		return false
	}
	if publisher != nil && entry.publisher != publisher {
		return false
	}
	if !entry.confirm(status) {
		return false
	}
	r.retire(status.MessageID)
	return true
}
func (r *PublicationTokenRegistry) Close() {
	r.mu.Lock()
	r.closed = true
	clear(r.active)
	clear(r.recent)
	r.recentRing = nil
	r.recentHead = 0
	r.recentLen = 0
	r.mu.Unlock()
}

type publicationAttempt struct {
	token            uint32
	target           RouterRef
	sentAt, deadline uint64
}

// confirmedPublication coordinates K-way floodfill DatabaseStore delivery.
// Lock hierarchy: LeaseSetPublisher.mu -> confirmedPublication.mu ->
// PublicationTokenRegistry.mu. Target snapshotting (which may inspect Table.mu
// or sender eligibility) runs outside confirmedPublication.mu.
type confirmedPublication struct {
	database  *Database
	sender    LeaseSetPublishSender
	route     ReplyPathSource
	registry  *PublicationTokenRegistry
	now       func() uint64
	random    func() uint32
	key       foundation.Hash
	typeID    foundation.I2NPStoreType
	preferred []foundation.Hash
	targetK   int
	// +checklocks:mu
	data []byte
	// +checklocks:mu
	generation uint64
	// +checklocks:mu
	targets []RouterRef
	// +checklocks:mu
	nextTarget int
	// +checklocks:mu
	attempts map[uint32]publicationAttempt
	// +checklocks:mu
	confirmedTargets map[foundation.Hash]struct{}
	// +checklocks:mu
	confirmed     int
	everConfirmed atomic.Bool
	// +checklocks:mu
	nextRetry uint64
	// dispatched counts stores handed to the sender from the current target
	// snapshot. Only a dispatched store may arm the confirmation backoff.
	// +checklocks:mu
	dispatched  int
	logger      *slog.Logger
	onConfirmed func()
	mu          sync.Mutex
}

func newConfirmedPublication(database *Database, sender LeaseSetPublishSender, route ReplyPathSource, registry *PublicationTokenRegistry, now func() uint64, random func() uint32, key foundation.Hash, typeID foundation.I2NPStoreType, preferred []foundation.Hash, targetK int, logger *slog.Logger) *confirmedPublication {
	if registry == nil {
		registry = NewPublicationTokenRegistry(now, random)
	}
	if targetK <= 0 {
		switch typeID {
		case foundation.I2NPStoreRouterInfo:
			targetK = RouterInfoPublicationFloodfillK
		default:
			targetK = LeaseSetPublicationFloodfillK
		}
	}
	return &confirmedPublication{database: database, sender: sender, route: route, registry: registry, now: now, random: random, key: key, typeID: typeID, preferred: append([]foundation.Hash(nil), preferred...), targetK: targetK, attempts: make(map[uint32]publicationAttempt), confirmedTargets: make(map[foundation.Hash]struct{}), logger: logger}
}

func (p *confirmedPublication) replace(data []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for token := range p.attempts {
		p.registry.retire(token)
	}
	clear(p.attempts)
	clear(p.confirmedTargets)
	p.data = bytesClone(data)
	p.generation++
	p.targets = nil
	p.nextTarget = 0
	p.dispatched = 0
	p.confirmed = 0
	p.nextRetry = 0
}

func bytesClone(b []byte) []byte {
	return append([]byte(nil), b...)
}

func (p *confirmedPublication) close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	for token := range p.attempts {
		p.registry.retire(token)
	}
	clear(p.attempts)
	clear(p.confirmedTargets)
	p.data = nil
	p.generation++
	p.targets = nil
	p.mu.Unlock()
}

func (p *confirmedPublication) maintain(ctx context.Context, force bool) (int, error) {

	if ctx == nil {
		ctx = context.
			Background()
	}
	now := p.now()
	p.mu.Lock()
	maintainSelected := len(p.data) == 0
	if !maintainSelected {
		maintainSelected = (!force && p.nextRetry != 0 && now < p.nextRetry)
	}
	if maintainSelected {
		p.mu.Unlock()
		return 0, nil
	}
	for token, attempt := range p.attempts {
		if attempt.deadline <= now {
			delete(p.attempts, token)
			p.registry.retire(token)
			if metrics := p.database.Metrics(); metrics != nil {
				metrics.IncPublicationTimeouts()
			}
			if p.logger != nil {
				p.logger.Warn("netdb publication confirmation timeout", "store_type", uint8(p.typeID), "target", foundation.EncodeI2PBase64(attempt.target.Hash[:]), "generation", p.generation, "elapsed_ms", now-attempt.sentAt)
			}
		}
	}
	retryDue := force || p.nextRetry <= now
	if len(p.attempts) == 0 && p.confirmed < p.targetK && p.nextTarget >= len(p.targets) && retryDue {
		p.targets = nil
		p.nextTarget = 0
		p.dispatched = 0
	}
	var (
		needSnapshot  bool
		snapshotGen   uint64
		confirmedCopy map[foundation.Hash]struct{}
	)
	if p.targets == nil {
		needSnapshot = true
		snapshotGen = p.generation
		if len(p.confirmedTargets) > 0 {
			confirmedCopy = make(map[foundation.Hash]struct{}, len(p.confirmedTargets))
			for hash := range p.confirmedTargets {
				confirmedCopy[hash] = struct{}{}
			}
		}
	}
	p.mu.Unlock()
	if needSnapshot {
		p.installSnapshotTargets(snapshotGen, confirmedCopy)
	}

	type publicationSend struct {
		token      uint32
		target     RouterRef
		message    foundation.I2NPMessage
		generation uint64
	}
	sent := 0
	var first error
	stop := false
	for !stop {
		now = p.now()
		batch := make([]publicationSend, 0, p.targetK)
		for len(batch) < p.targetK {
			if err := ctx.Err(); err != nil {
				if first == nil {
					first = err
				}

				stop = true
				break
			}
			p.mu.Lock()
			if len(p.data) == 0 || p.confirmed+len(p.attempts) >= p.targetK || p.nextTarget >= len(p.targets) {
				// A snapshot that dispatched nothing (no eligible floodfill
				// yet, or no reply path) has nothing awaiting confirmation;
				// leave the next pass free to re-snapshot. When every send in
				// the pass failed synchronously (for example a crossed-dial
				// reset), use a short send-retry backoff rather than locking
				// out publication for the full confirmation timeout.
				p.armBackoffLocked(p.now())
				p.mu.Unlock()
				break
			}
			target := p.targets[p.nextTarget]
			p.nextTarget++
			generation := p.generation
			data := p.data
			p.mu.Unlock()

			gateway, tunnelID, ok := p.replyPath()
			if !ok {
				if first == nil {
					first = ErrInvalidReplyRoute
				}
				p.restoreUnattemptedTarget(generation, target.Hash)
				stop = true
				break
			}
			token, err := p.registry.allocateFor(p, func(token uint32) publicationTokenOwner {
				return func(foundation.I2NPDeliveryStatusMessage) bool {
					return p.confirm(token, generation)
				}
			})
			if err != nil {
				if first == nil {
					first = err
				}
				p.restoreUnattemptedTarget(generation, target.Hash)
				stop = true
				break
			}
			payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(p.key, p.typeID, data, token, gateway, tunnelID)
			if err != nil {
				p.registry.retire(token)
				if first == nil {
					first = err
				}

				continue
			}
			sendNow := p.now()
			message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: p.messageID(), Expiration: saturatingAdd(sendNow, leaseSetPublicationEnvelopeLifetime)}, Payload: payload}
			p.mu.Lock()
			if p.generation != generation {
				p.mu.Unlock()
				p.registry.retire(token)
				continue
			}
			p.attempts[token] = publicationAttempt{token: token, target: target, sentAt: sendNow, deadline: saturatingAdd(sendNow, PublicationConfirmTimeout)}
			p.dispatched++
			p.mu.Unlock()
			if metrics := p.database.Metrics(); metrics != nil {
				metrics.IncPublicationAttempts()
			}
			if p.logger != nil {
				p.logger.Info("netdb publication attempt", "store_type", uint8(p.typeID), "target", foundation.EncodeI2PBase64(target.Hash[:]), "generation", generation, "reply_via_tunnel", tunnelID != 0)
			}
			batch = append(batch, publicationSend{token: token, target: target, message: message, generation: generation})
		}
		if len(batch) == 0 {
			break
		}
		results := make([]error, len(batch))
		var group sync.WaitGroup
		group.Add(len(batch))
		for index := range batch {
			go func() {
				defer group.Done()
				results[index] = p.sender.Send(ctx, batch[index].target, batch[index].message)
			}()
		}
		group.Wait()
		for index, err := range results {
			work := batch[index]
			if err == nil {
				sent++
				continue
			}
			p.mu.Lock()
			delete(p.attempts, work.token)
			p.mu.Unlock()
			p.registry.retire(work.token)
			if first == nil {
				first = err
			}

			if metrics := p.database.Metrics(); metrics != nil {
				metrics.IncPublicationSendFailures()
			}
			if p.logger != nil {
				p.logger.Warn("netdb publication send failed", "store_type", uint8(p.typeID), "target", foundation.EncodeI2PBase64(work.target.Hash[:]), "generation", work.generation, "error", err)
			}
		}
	}
	return sent, first
}

// +checklocks:p.mu
func (p *confirmedPublication) armBackoffLocked(now uint64) {
	if p.dispatched == 0 {
		return
	}
	retryDelay := PublicationConfirmTimeout
	if len(p.attempts) == 0 && p.confirmed == 0 {
		retryDelay = PublicationSendRetryDelay
	}
	p.nextRetry = saturatingAdd(now, retryDelay)
}

func (p *confirmedPublication) restoreUnattemptedTarget(generation uint64, target foundation.Hash) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.generation != generation {
		return
	}
	if p.dispatched == 0 && len(p.attempts) == 0 {
		p.targets = nil
		p.nextTarget = 0
		return
	}
	if p.nextTarget > 0 && p.nextTarget <= len(p.targets) && p.targets[p.nextTarget-1].Hash == target {
		p.nextTarget--
	}
}

func (p *confirmedPublication) installSnapshotTargets(snapshotGen uint64, confirmedCopy map[foundation.Hash]struct{}) {
	targets := p.snapshotTargets(confirmedCopy)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.generation != snapshotGen || p.targets != nil {
		return
	}
	if len(p.confirmedTargets) > len(confirmedCopy) {
		targets = filterUnconfirmedTargets(targets, p.confirmedTargets)
	}
	p.targets = targets
}

func filterUnconfirmedTargets(targets []RouterRef, confirmed map[foundation.Hash]struct{}) []RouterRef {
	filtered := targets[:0]
	for _, target := range targets {
		if _, ok := confirmed[target.Hash]; !ok {
			filtered = append(filtered, target)
		}
	}
	clear(targets[len(filtered):])
	return filtered
}

func (p *confirmedPublication) snapshotTargets(confirmed map[foundation.Hash]struct{}) []RouterRef {
	targets := make([]RouterRef, 0, publicationTargetSnapshot+len(p.preferred))
	for _, hash := range p.preferred {
		if _, ok := confirmed[hash]; ok {
			continue
		}
		ref, ok := p.database.Routers().Get(hash)
		if !ok || !ref.Floodfill || !targetEligible(p.sender, ref) {
			continue
		}
		targets = append(targets, ref)
	}
	for _, candidate := range p.database.eligibleFloodTargets(make([]RouterRef, publicationTargetSnapshot), p.key, p.now(), p.sender) {
		if _, ok := confirmed[candidate.Hash]; ok {
			continue
		}
		duplicate := false
		for _, existing := range targets {
			if existing.Hash == candidate.Hash {
				duplicate = true
				break
			}
		}
		if !duplicate {
			targets = append(targets, candidate)
		}
	}
	return targets
}

func targetEligible(sender LeaseSetPublishSender, target RouterRef) bool {
	eligibility, ok := sender.(targetEligibility)
	return !ok || eligibility.Eligible(target)
}

func (p *confirmedPublication) confirm(token uint32, generation uint64) bool {
	p.mu.Lock()
	attempt, ok := p.attempts[uint32(token)]
	// Floodfills set the DSM timestamp from their own clock; Java I2P also
	// randomizes it backwards by up to three seconds. Expire on local receipt.
	now := p.now()
	if !ok || p.generation != generation || now >= attempt.deadline {
		p.mu.Unlock()
		return false
	}
	delete(p.attempts, uint32(token))
	if _, alreadyConfirmed := p.confirmedTargets[attempt.target.Hash]; !alreadyConfirmed {
		p.confirmedTargets[attempt.target.Hash] = struct{}{}
		p.confirmed++
		p.everConfirmed.Store(true)
	}
	onConfirmed := p.onConfirmed
	p.mu.Unlock()
	if metrics := p.database.Metrics(); metrics != nil {
		switch p.typeID {
		case foundation.I2NPStoreRouterInfo:
			metrics.IncPublicationRouterInfoSuccesses()
		case foundation.I2NPStoreLeaseSet2, foundation.I2NPStoreEncryptedLeaseSet:
			metrics.IncPublicationLeaseSet2Successes()
		}
	}
	if p.logger != nil {
		latency := uint64(0)
		if now > attempt.sentAt {
			latency = now - attempt.sentAt
		}
		p.logger.Info("netdb publication confirmed", "store_type", uint8(p.typeID), "target", foundation.EncodeI2PBase64(attempt.target.Hash[:]), "generation", generation, "latency_ms", latency)
	}
	if onConfirmed != nil {
		onConfirmed()
	}
	return true
}
func (p *confirmedPublication) replyPath() (foundation.Hash, uint32, bool) {
	if p.route == nil {
		return foundation.Hash{}, 0, false
	}
	return p.route.NetDBReplyPath()
}
func (p *confirmedPublication) messageID() uint32 {
	if id := p.random(); id != 0 {
		return id
	}
	return 1
}
func (p *confirmedPublication) handle(status foundation.I2NPDeliveryStatusMessage) bool {
	if p == nil {
		return false
	}
	return p.registry.handleFor(p, status)
}

func (p *confirmedPublication) confirmationCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.confirmed
}

func (p *confirmedPublication) wasEverConfirmed() bool {
	if p == nil {
		return false
	}
	return p.everConfirmed.Load()
}

func (p *confirmedPublication) setEverConfirmed(v bool) {
	if p == nil || !v {
		return
	}
	p.everConfirmed.Store(true)
}

func (p *confirmedPublication) invalidateConfirmation() {
	if p == nil {
		return
	}
	p.mu.Lock()
	for token := range p.attempts {
		p.registry.retire(token)
	}
	clear(p.attempts)
	clear(p.confirmedTargets)
	p.generation++
	p.data = nil
	p.confirmed = 0
	p.targets = nil
	p.nextTarget = 0
	p.dispatched = 0
	p.nextRetry = 0
	p.everConfirmed.Store(false)
	p.mu.Unlock()
}
