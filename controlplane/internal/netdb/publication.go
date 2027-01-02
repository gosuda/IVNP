package netdb

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/wire"
)

var ErrLeaseSetPublisherConfig = errors.New("netdb: invalid LeaseSet publisher configuration")

const (
	leaseSetPublicationEnvelopeLifetime = 60_000
	leaseSetPublicationRetryDelay       = 1_000
	// leaseSetMaxPublishAdvanceSeconds bounds monotonic same-second Published
	// increments to a quarter of LeaseSetClockFudgeMillis (15s) so rapid tunnel
	// churn leaves 45s of peer clock-skew headroom inside Java I2P and i2pd
	// bounds (60s).
	leaseSetMaxPublishAdvanceSeconds = (LeaseSetClockFudgeMillis / 1000) / 4
)

// InboundLeaseSource supplies the currently usable inbound leases. It is kept
// deliberately independent of tunnel implementations so publication can be
// driven by any circuit owner. Returned leases are copied before retention.
type InboundLeaseSource interface {
	CurrentInboundLeases(nowMillis uint64) []foundation.NetworkDatabaseLease
}

// InboundLeaseSourceFunc adapts a function to an InboundLeaseSource.
type InboundLeaseSourceFunc func(nowMillis uint64) []foundation.NetworkDatabaseLease

func (f InboundLeaseSourceFunc) CurrentInboundLeases(nowMillis uint64) []foundation.NetworkDatabaseLease {
	return f(nowMillis)
}

// LeaseSetPublishSender sends a DatabaseStore to a floodfill peer. Distinct
// targets may be sent concurrently. The message payload is borrowed and is
// valid only until Send returns; a sender which queues work must retain a copy.
type LeaseSetPublishSender interface {
	Send(context.Context, RouterRef, foundation.I2NPMessage) error
}

// LeaseSetPublishSenderFunc adapts a function to a LeaseSetPublishSender.
type LeaseSetPublishSenderFunc func(context.Context, RouterRef, foundation.I2NPMessage) error

func (f LeaseSetPublishSenderFunc) Send(ctx context.Context, peer RouterRef, message foundation.I2NPMessage) error {
	return f(ctx, peer, message)
}

type targetEligibility interface {
	Eligible(RouterRef) bool
}

// LeaseSetPublisherConfig supplies one local LeaseSet producer and the narrow
// interfaces needed to publish it. Exactly one of Local and Local2 must be
// supplied. Local is retained only for a remote legacy interoperability
// identity; newly-created local Destinations use Local2.
type LeaseSetPublisherConfig struct {
	Local         *LocalLeaseSet
	Local2        *LocalLeaseSet2
	Encrypted     *LocalEncryptedLeaseSet
	Database      *Database
	InboundLeases InboundLeaseSource
	Sender        LeaseSetPublishSender
	// Discovery uses a forced LeaseSet lookup so referrals contain floodfills
	// near the daily routing key. Publication still proceeds while it runs.
	Discovery        *RequestManager
	EncryptionKey    []byte
	SigningKey       []byte
	Sign             func([]byte) ([]byte, error)
	Now              func() uint64
	Random           func() uint32
	FloodfillLimit   int
	RepublishBefore  uint64
	PreferredTargets []foundation.Hash
	// Registry and ReplyPath enable DeliveryStatus-confirmed publication. They
	// are supplied once by the daemon and shared with RouterInfo publication.
	Registry         *PublicationTokenRegistry
	ReplyPath        ReplyPathSource
	BeforeLocalReady func()
	OnLocalStored    func()
	OnConfirmed      func()
	// LocalOnly signs and stores the LeaseSet strictly in the isolated
	// localLeases SubDB (via Database.AdmitLocalLeaseSet) without sending remote
	// floodfill DatabaseStore messages.
	LocalOnly bool
	// PublishToLocalFloodfill mirrors non-LocalOnly signed LeaseSets into the
	// local publishedLeases SubDB in addition to localLeases. Enable only on
	// private small-mesh or direct-hub floodfills (never on public I2P / netId=2
	// or multi-node anonymous overlays) so peers in 2-node or star-hub meshes
	// can resolve local destinations via DatabaseLookup without weakening Client
	// SubDB reverse isolation.
	PublishToLocalFloodfill bool
	Logger                  *slog.Logger
}

// LeaseSetPublisher refreshes local inbound leases and publishes their signed
// LeaseSet (LS1, LS2, or EncryptedLeaseSet) into the isolated localLeases SubDB
// and to the closest floodfills. It performs no background work; callers invoke
// Maintain from their maintenance loop.
//
// Lock hierarchy: opGate (channel) -> LeaseSetPublisher.mu ->
// confirmedPublication.mu -> PublicationTokenRegistry.mu.
type LeaseSetPublisher struct {
	local         *LocalLeaseSet
	local2        *LocalLeaseSet2
	encrypted     *LocalEncryptedLeaseSet
	database      *Database
	inboundLeases InboundLeaseSource
	sender        LeaseSetPublishSender
	discovery     *RequestManager
	encryptionKey []byte
	signingKey    []byte
	sign          func([]byte) ([]byte, error)
	now           func() uint64
	random        func() uint32
	// +checklocks:mu
	confirmed        *confirmedPublication
	confirmedAtomic  atomic.Pointer[confirmedPublication]
	beforeLocalReady func()
	onLocalStored    func()
	onConfirmed      func()
	// opGate drains sends before mutation or Close; mu keeps ACK/readiness
	// access independent of network I/O and protects confirmed replacement and
	// closed. opGate is a channel rather than a mutex so that queuing behind a
	// publisher blocked on network I/O stays durably blocked under
	// testing/synctest instead of freezing the bubble clock.
	opGate           chan struct{}
	leases           []foundation.NetworkDatabaseLease
	storePayload     []byte // immutable signed LeaseSet bytes, not a Store envelope
	discoveryResult  <-chan LookupResult
	discoveryTargets []foundation.Hash

	mu                      sync.Mutex
	floodfillLimit          int
	republishBefore         uint64
	expiresAt               uint64
	expiresAtAtomic         atomic.Uint64
	nextPublication         uint64
	lastPublishedSec        uint64
	discoveryDay            uint64
	discoveryRetryAt        uint64
	hash                    foundation.Hash
	discoveryHash           foundation.Hash
	storeType               foundation.I2NPStoreType
	hasLastPublished        bool
	localOnly               bool
	publishToLocalFloodfill bool
	// +checklocks:mu
	localStored       bool
	localStoredAtomic atomic.Bool
	// +checklocks:mu
	localInvalidated       bool
	localInvalidatedAtomic atomic.Bool
	// +checklocks:mu
	invalidationGen uint64
	// +checklocks:mu
	awaitingFreshLease bool
	// +checklocks:mu
	closed       bool
	closedAtomic atomic.Bool
}

type freshInboundLeaseChecker interface {
	HasFreshInboundLease(now uint64) bool
}

// NewLeaseSetPublisher validates and owns the publication configuration. Its
// key slices are copied; the signing callback remains owned by its caller.
func NewLeaseSetPublisher(config LeaseSetPublisherConfig) (*LeaseSetPublisher, error) {
	newLeaseSetPublisherRejected := ((config.Local != nil) == (config.Local2 != nil) && config.Encrypted == nil) || (config.Encrypted != nil && (config.Local != nil || config.Local2 != nil)) || config.Database == nil || config.InboundLeases == nil || (!config.LocalOnly && config.Sender == nil) || (config.Encrypted == nil && config.Sign == nil) || config.Now == nil || config.Random == nil
	if !newLeaseSetPublisherRejected && !config.LocalOnly {
		newLeaseSetPublisherRejected = config.FloodfillLimit < 1
	}
	if newLeaseSetPublisherRejected {
		return nil, ErrLeaseSetPublisherConfig
	}
	storeType := foundation.I2NPStoreLeaseSet
	var hash foundation.Hash
	if config.Local != nil {
		if len(config.EncryptionKey) != 256 {
			return nil, foundation.NetworkDatabaseErrInvalidKeyLength
		}
		identitySnapshot, ok := config.Local.Snapshot(0)
		if !ok {
			return nil, ErrLeaseSetPublisherConfig
		}
		signingLen, ok := identitySnapshot.Identity.SigningKeyType().PublicKeyLen()
		if !ok || len(config.SigningKey) != signingLen {
			return nil, foundation.NetworkDatabaseErrInvalidKeyLength
		}
		hash = config.Local.Hash()
	} else if config.Local2 != nil {
		storeType = foundation.I2NPStoreLeaseSet2
		hash = config.Local2.Hash()
	} else {
		storeType = foundation.I2NPStoreEncryptedLeaseSet
		var err error
		hash, err = config.Encrypted.Hash(time.UnixMilli(int64(config.Now())))
		if err != nil {
			return nil, err
		}
	}
	if config.LocalOnly && config.Local2 != nil {
		// Defense-in-depth: ensure any LocalOnly LS2 publisher sets Proposal 123
		// FLAG_UNPUBLISHED (0x0002) even if the caller did not call SetUnpublished.
		config.Local2.SetUnpublished(true)
	}
	publisher := &LeaseSetPublisher{
		opGate:                  make(chan struct{}, 1),
		local:                   config.Local,
		local2:                  config.Local2,
		encrypted:               config.Encrypted,
		database:                config.Database,
		inboundLeases:           config.InboundLeases,
		sender:                  config.Sender,
		discovery:               config.Discovery,
		encryptionKey:           append([]byte(nil), config.EncryptionKey...),
		signingKey:              append([]byte(nil), config.SigningKey...),
		sign:                    config.Sign,
		now:                     config.Now,
		random:                  config.Random,
		floodfillLimit:          config.FloodfillLimit,
		republishBefore:         config.RepublishBefore,
		localOnly:               config.LocalOnly,
		publishToLocalFloodfill: config.PublishToLocalFloodfill && !config.LocalOnly,
		beforeLocalReady:        config.BeforeLocalReady,
		onLocalStored:           config.OnLocalStored,
		onConfirmed:             config.OnConfirmed,
		storeType:               storeType,
		hash:                    hash,
	}
	if !config.LocalOnly && config.ReplyPath != nil {
		confirmed := newConfirmedPublication(config.Database, config.Sender, config.ReplyPath, config.Registry, config.Now, config.Random, hash, storeType, config.PreferredTargets, config.FloodfillLimit, config.Logger)
		confirmed.onConfirmed = config.OnConfirmed
		publisher.confirmed = confirmed
		publisher.confirmedAtomic.Store(confirmed)
	}
	return publisher, nil
}

// Maintain refreshes leases from the configured source, removes stale leases,
// and republishes when a changed snapshot, retry deadline, or renewal deadline
// requires it.
func (p *LeaseSetPublisher) Maintain(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	var notifyLocal bool
	defer func() {
		if notifyLocal && p.onConfirmed != nil {
			p.onConfirmed()
		}
	}()
	select {
	case p.opGate <- struct{}{}:
		defer func() { <-p.opGate }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return 0, nil
	}
	sent, localConfirmed, err := p.publish(ctx, false)
	notifyLocal = localConfirmed
	return sent, err
}

// Publish refreshes leases and sends the current snapshot immediately. An
// unchanged snapshot reuses its signed canonical DatabaseStore payload.
func (p *LeaseSetPublisher) Publish(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	var notifyLocal bool
	defer func() {
		if notifyLocal && p.onConfirmed != nil {
			p.onConfirmed()
		}
	}()
	select {
	case p.opGate <- struct{}{}:
		defer func() { <-p.opGate }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return 0, nil
	}
	sent, localConfirmed, err := p.publish(ctx, true)
	notifyLocal = localConfirmed
	return sent, err
}

// Confirmed reports whether at least one floodfill acknowledged the current
// unexpired LeaseSet generation (or the local LeaseSet is stored and unexpired
// under LocalOnly).
func (p *LeaseSetPublisher) Confirmed() bool {
	if p == nil {
		return false
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.expiresAtAtomic.Load() <= now {
		return false
	}
	if p.localOnly {
		return p.localStored && !p.localInvalidated
	}
	return p.confirmed != nil && p.confirmed.confirmationCount() > 0
}

// InvalidateConfirmation clears floodfill confirmation state (such as after
// network-change forced tunnel replacement) so readiness waits for fresh
// leases to be published and initial-confirmation debounce bypass re-arms.
func (p *LeaseSetPublisher) InvalidateConfirmation() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.invalidationGen++
	p.awaitingFreshLease = true
	if p.localOnly {
		p.setLocalInvalidatedLocked(true)
	}
	if p.confirmed != nil {
		p.confirmed.invalidateConfirmation()
	}
	p.mu.Unlock()
}

// LocalOnly reports whether this publisher stores its LeaseSet locally only.
func (p *LeaseSetPublisher) LocalOnly() bool {
	return p != nil && p.localOnly
}

// HasLocalLeaseSet reports whether a current, unexpired LeaseSet for this
// destination has been signed and stored in the local NetDB, allowing outbound
// handshakes to bundle it even before remote floodfill confirmation arrives.
func (p *LeaseSetPublisher) HasLocalLeaseSet() bool {
	if p == nil {
		return false
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.closed && p.localStored && p.expiresAtAtomic.Load() > now
}

// NeedsInitialConfirmation reports whether confirmed publication is configured
// and has not yet received its first floodfill acknowledgment since creation.
// It is lock-free so tunnel build callbacks may query it without nesting
// LeaseSetPublisher.mu under PairedPoolMaintainer.lifecycleMu.
func (p *LeaseSetPublisher) NeedsInitialConfirmation() bool {
	if p == nil || p.closedAtomic.Load() {
		return false
	}
	if p.localOnly {
		return (!p.localStoredAtomic.Load() || p.localInvalidatedAtomic.Load()) && !p.closedAtomic.Load()
	}
	confirmed := p.confirmedAtomic.Load()
	return confirmed != nil && !confirmed.wasEverConfirmed() && !p.closedAtomic.Load()
}

// +checklocks:p.mu
func (p *LeaseSetPublisher) setLocalStoredLocked(v bool) {
	p.localStored = v
	p.localStoredAtomic.Store(v)
}

// +checklocks:p.mu
func (p *LeaseSetPublisher) setLocalInvalidatedLocked(v bool) {
	p.localInvalidated = v
	p.localInvalidatedAtomic.Store(v)
}

// Close retires outstanding publication tokens and releases all copied
// signing/encryption material and any owned encrypted LeaseSet policy.
func (p *LeaseSetPublisher) Close() {
	if p == nil {
		return
	}
	p.opGate <- struct{}{}
	defer func() { <-p.opGate }()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.closedAtomic.Store(true)
	p.setLocalStoredLocked(false)
	p.setLocalInvalidatedLocked(false)
	p.awaitingFreshLease = false
	clear(p.leases[:cap(p.leases)])
	clear(p.storePayload)
	clear(p.encryptionKey)
	clear(p.signingKey)
	p.leases, p.storePayload = nil, nil
	p.encryptionKey, p.signingKey = nil, nil
	p.sign = nil
	p.local, p.local2 = nil, nil
	encrypted := p.encrypted
	p.encrypted = nil
	p.nextPublication = 0
	p.setExpiresAt(0)
	p.lastPublishedSec = 0
	p.hasLastPublished = false
	p.discovery = nil
	p.discoveryResult = nil
	p.discoveryTargets = nil
	confirmed := p.confirmed
	p.confirmed = nil
	p.confirmedAtomic.Store(nil)
	database, hash := p.database, p.hash
	p.mu.Unlock()
	if database != nil {
		database.RemoveLocalLeaseSet(hash)
	}
	confirmed.close()
	encrypted.ReleaseSensitive()
}

// ReleaseSensitive is the sensitive-owner spelling of Close.
func (p *LeaseSetPublisher) ReleaseSensitive() { p.Close() }

func (p *LeaseSetPublisher) publish(ctx context.Context, force bool) (int, bool, error) {
	now := p.now()
	p.mu.Lock()
	invGen := p.invalidationGen
	awaitingFresh := p.awaitingFreshLease
	p.mu.Unlock()
	// Sample freshness before CurrentInboundLeases so hasFreshLease == true
	// guarantees CurrentInboundLeases observes the fresh inbound tunnel.
	hasFreshChecker := false
	hasFreshLease := true
	if awaitingFresh {
		if checker, ok := p.inboundLeases.(freshInboundLeaseChecker); ok {
			hasFreshChecker = true
			hasFreshLease = checker.HasFreshInboundLease(now)
		}
	}
	inbound := p.inboundLeases.CurrentInboundLeases(now)
	var (
		leases    []foundation.NetworkDatabaseLease
		expiresAt uint64
		local2    *LocalLeaseSet2
	)
	isLS2Family := p.local2 != nil || p.encrypted != nil
	if isLS2Family {
		local2 = p.local2
		if p.encrypted != nil {
			local2 = p.encrypted.innerLeaseSet()
			hash, err := p.encrypted.Hash(time.UnixMilli(int64(now)))
			if err != nil {
				return 0, false, err
			}
			if hash != p.hash {
				oldHash := p.hash
				p.hash = hash
				p.storePayload = nil
				p.leases = nil
				p.setExpiresAt(0)
				p.nextPublication = 0
				p.lastPublishedSec = 0
				p.hasLastPublished = false
				p.mu.Lock()
				p.setLocalStoredLocked(false)
				if p.confirmed != nil {
					previous := p.confirmed
					previous.close()
					next := newConfirmedPublication(p.database, p.sender, previous.route, previous.registry, p.now, p.random, hash, p.storeType, previous.preferred, p.floodfillLimit, previous.logger)
					next.onConfirmed = p.onConfirmed
					next.setEverConfirmed(previous.wasEverConfirmed())
					p.confirmed = next
					p.confirmedAtomic.Store(next)
				}
				p.mu.Unlock()
				p.database.RemoveLocalLeaseSet(oldHash)
			}
		}
		// LeaseSet2 wire leases encode EndDate in whole Unix seconds and require
		// EndDate > Published. Filter against max(now/1000, lastPublishedSec) so
		// sub-second expiring leases and leases already pruned by a prior
		// monotonic bump never trigger ErrLocalLeaseSet2 or spurious re-signs.
		filterSec := now / 1000
		if p.hasLastPublished && p.lastPublishedSec > filterSec {
			filterSec = p.lastPublishedSec
		}
		leases = filterLiveLeaseSet2LeasesAtSec(inbound, filterSec)
		expiresAt = leaseSet2ExpiresAt(leases, local2)
	} else {
		if err := p.local.ReplaceInboundLeases(inbound); err != nil {
			return 0, false, err
		}
		p.local.Expire(now)
		snapshot, ok := p.local.Snapshot(now)
		if !ok {
			return 0, false, ErrLeaseSetPublisherConfig
		}
		leases, expiresAt = snapshot.Leases, snapshot.ExpiresAt
	}
	p.mu.Lock()
	confirmed := p.confirmed
	p.mu.Unlock()
	if len(leases) == 0 || expiresAt <= now {
		if isLS2Family {
			_ = local2.ReplaceInboundLeases(nil)
		}
		p.database.RemoveLocalLeaseSet(p.hash)
		p.leases = nil
		p.storePayload = nil
		p.setExpiresAt(0)
		p.nextPublication = 0
		p.mu.Lock()
		p.setLocalStoredLocked(false)
		p.mu.Unlock()
		if confirmed != nil {
			confirmed.replace(nil)
		}
		return 0, false, nil
	}
	if awaitingFresh && hasFreshChecker && !hasFreshLease {
		return 0, false, nil
	}

	matchesDB := p.matchesCurrentDB(p.storePayload, now)
	changed := !sameLeases(p.leases, leases)
	restoreFailed := false
	if !changed && len(p.storePayload) > 0 && !matchesDB {
		// Re-admit an expired/cleared local entry using the already-signed
		// immutable payload without bumping Published or pushing to floodfills.
		// Only re-sign if restoration fails.
		if p.restoreLocalStore(now) {
			matchesDB = true
			if p.beforeLocalReady != nil {
				p.beforeLocalReady()
			}
			p.mu.Lock()
			p.setLocalStoredLocked(true)
			p.mu.Unlock()
			if p.onLocalStored != nil {
				p.onLocalStored()
			}
		} else {
			restoreFailed = true
			changed = true
		}
	}
	notifyLocal := false
	if changed {
		stored, err := p.storeUpdatedLeaseSet(now, invGen, leases, expiresAt, local2, confirmed, matchesDB, restoreFailed)
		if err != nil {
			if len(p.storePayload) > 0 && now >= p.expiresAt {
				p.database.RemoveLocalLeaseSet(p.hash)
				if confirmed != nil {
					confirmed.replace(nil)
				}
			}
			reconciled := matchesDB || p.matchesCurrentDB(p.storePayload, now)
			if !reconciled && !restoreFailed {
				reconciled = p.restoreLocalStore(now)
			}
			p.mu.Lock()
			p.setLocalStoredLocked(reconciled)
			p.mu.Unlock()
			return 0, false, err
		}
		if !stored {
			reconciled := matchesDB || p.matchesCurrentDB(p.storePayload, now)
			if !reconciled && !restoreFailed {
				reconciled = p.restoreLocalStore(now)
			}
			p.mu.Lock()
			p.setLocalStoredLocked(reconciled)
			p.mu.Unlock()
		}
		changed = stored
		notifyLocal = stored && p.localOnly
	} else if matchesDB {
		changed, notifyLocal = p.reconcileUnchangedLeaseSet(invGen, awaitingFresh && hasFreshChecker, confirmed)
	}
	if p.localOnly {
		return 0, notifyLocal, nil
	}
	discoveryChanged := p.maintainDiscovery(ctx, now)
	if confirmed != nil {
		sent, err := confirmed.maintain(ctx, force || discoveryChanged || changed)
		return sent, false, err
	}
	publishRejected := !force && !discoveryChanged && !changed
	if publishRejected {
		publishRejected = (p.nextPublication == 0 || now < p.nextPublication)
	}
	if publishRejected || len(p.storePayload) == 0 || now >= p.expiresAt {
		return 0, false, nil
	}

	messageID := p.random()

	messageID = cmp.Or(messageID, 1)

	message := foundation.I2NPMessage{
		Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: messageID, Expiration: saturatingAdd(now, leaseSetPublicationEnvelopeLifetime)},
	}
	payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(p.hash, p.storeType, p.storePayload, 0, foundation.Hash{}, 0)
	if err != nil {
		return 0, false, err
	}
	message.Payload = payload
	targets := p.database.FloodTargetsAt(make([]RouterRef, p.floodfillLimit), p.hash, now)
	results := make([]error, len(targets))
	jobs := make(chan int)
	workers := parallelism.Workers(len(targets))
	var group sync.WaitGroup
	group.Add(workers)
	for range workers {
		go func() {
			defer group.Done()
			for index := range jobs {
				if err := ctx.Err(); err != nil {
					results[index] = err
					continue
				}
				results[index] = p.sender.Send(ctx, targets[index], message)
			}
		}()
	}
	for index := range targets {
		jobs <- index
	}
	close(jobs)
	group.Wait()
	sent := 0
	var firstErr error
	for _, err := range results {
		if err == nil {
			sent++
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if sent == 0 {
		p.nextPublication = retryAt(now, p.expiresAt)
	} else {
		p.nextPublication = republishAt(now, p.expiresAt, p.republishBefore)
	}
	return sent, false, firstErr
}
func (p *LeaseSetPublisher) maintainDiscovery(ctx context.Context, now uint64) bool {
	if p.discovery == nil {
		return false
	}
	day := now/uint64((24*time.Hour)/time.Millisecond) + 1
	if p.discoveryHash != p.hash {
		p.discoveryHash = p.hash
		p.discoveryDay = 0
		p.discoveryResult = nil
		p.discoveryTargets = nil
		p.discoveryRetryAt = 0
	}
	if p.discoveryResult != nil {
		select {
		case result := <-p.discoveryResult:
			p.discoveryResult = nil
			if result.Err != nil {
				p.discoveryRetryAt = saturatingAdd(now, databaseLookupAttemptTimeout)
				return false
			}
			current := p.discoveryTargetHashes(now)
			changed := !sameHashes(p.discoveryTargets, current)
			p.discoveryTargets = nil
			p.discoveryDay = day
			p.discoveryRetryAt = 0
			return changed
		default:
			current := p.discoveryTargetHashes(now)
			if sameHashes(p.discoveryTargets, current) {
				return false
			}
			p.discoveryTargets = current
			return true
		}
	}
	if p.discoveryDay == day || now < p.discoveryRetryAt {
		return false
	}
	result, err := p.discovery.lookup(ctx, LeaseSetLookup, p.hash, true)
	if err != nil {
		p.discoveryRetryAt = saturatingAdd(now, databaseLookupAttemptTimeout)
		return false
	}
	p.discoveryTargets = p.discoveryTargetHashes(now)
	p.discoveryResult = result
	return false
}

func (p *LeaseSetPublisher) discoveryTargetHashes(now uint64) []foundation.Hash {
	targets := p.database.FloodTargetsAt(make([]RouterRef, p.floodfillLimit), p.hash, now)
	hashes := make([]foundation.Hash, len(targets))
	for index := range targets {
		hashes[index] = targets[index].Hash
	}
	return hashes
}

func (p *LeaseSetPublisher) reconcileUnchangedLeaseSet(invGen uint64, rearmFresh bool, confirmed *confirmedPublication) (changed, notifyLocal bool) {
	if rearmFresh && len(p.storePayload) > 0 {
		if !p.localStoredAtomic.Load() && p.beforeLocalReady != nil {
			p.beforeLocalReady()
		}
		rearmed := false
		p.mu.Lock()
		if p.invalidationGen == invGen {
			if !p.localOnly && confirmed != nil {
				confirmed.replace(p.storePayload)
			}
			p.setLocalStoredLocked(true)
			p.setLocalInvalidatedLocked(false)
			p.awaitingFreshLease = false
			rearmed = true
		}
		p.mu.Unlock()
		if rearmed {
			if p.onLocalStored != nil {
				p.onLocalStored()
			}
			return true, p.localOnly
		}
		return false, false
	}
	if !p.localStoredAtomic.Load() {
		if p.beforeLocalReady != nil {
			p.beforeLocalReady()
		}
		p.mu.Lock()
		p.setLocalStoredLocked(true)
		p.mu.Unlock()
		if p.onLocalStored != nil {
			p.onLocalStored()
		}
	}
	return false, false
}

func (p *LeaseSetPublisher) storeUpdatedLeaseSet(now, invGen uint64, leases []foundation.NetworkDatabaseLease, expiresAt uint64, local2 *LocalLeaseSet2, confirmed *confirmedPublication, matchesDB, restoreFailed bool) (bool, error) {
	publishMillis := now
	publishLeases := leases
	publishExpiresAt := expiresAt
	var publishSec uint64
	if local2 != nil {
		var ok bool
		publishMillis, publishSec, publishLeases, publishExpiresAt, ok = p.prepareLeaseSet2Publish(now, leases, expiresAt, local2, matchesDB, restoreFailed)
		if !ok {
			return false, nil
		}
		if err := local2.ReplaceInboundLeases(publishLeases); err != nil {
			return false, err
		}
	}
	store, err := p.marshalLeaseSet(publishMillis)
	if err != nil {
		return false, err
	}
	if err = p.admitLocalStore(store, now); err != nil {
		return false, err
	}
	if p.beforeLocalReady != nil {
		p.beforeLocalReady()
	}
	p.mu.Lock()
	if p.invalidationGen != invGen {
		p.mu.Unlock()
		return false, nil
	}
	if !p.localOnly && confirmed != nil {
		// Replace the confirmed generation under p.mu before advancing
		// expiresAtAtomic so Confirmed() never combines the new expiration with
		// stale ACKs and InvalidateConfirmation() cannot race with replace().
		confirmed.replace(store)
	}
	p.setExpiresAt(publishExpiresAt)
	p.setLocalStoredLocked(true)
	p.setLocalInvalidatedLocked(false)
	p.awaitingFreshLease = false
	p.mu.Unlock()
	p.leases = append(p.leases[:0], publishLeases...)
	p.storePayload = store
	if local2 != nil {
		p.lastPublishedSec = publishSec
		p.hasLastPublished = true
	}
	p.nextPublication = 0
	if p.onLocalStored != nil {
		p.onLocalStored()
	}
	return true, nil
}

func (p *LeaseSetPublisher) matchesCurrentDB(store []byte, now uint64) bool {
	if len(store) == 0 || now >= p.expiresAt {
		return false
	}
	msg := foundation.I2NPDatabaseStoreMessage{
		Key:  p.hash,
		Type: p.storeType,
		Data: store,
	}
	if !p.database.LocalLeaseSetMatches(msg) {
		return false
	}
	if p.publishToLocalFloodfill && !p.localOnly && !p.database.PublishedLeaseSetCurrent(msg, now) {
		return false
	}
	return true
}

func (p *LeaseSetPublisher) restoreLocalStore(now uint64) bool {
	if len(p.storePayload) == 0 || now >= p.expiresAt {
		return false
	}
	if p.admitLocalStore(p.storePayload, now) != nil {
		return false
	}
	return p.matchesCurrentDB(p.storePayload, now)
}

func (p *LeaseSetPublisher) admitLocalStore(store []byte, now uint64) error {
	localStore, err := foundation.NetworkDatabaseMarshalDatabaseStore(p.hash, p.storeType, store, 0, foundation.Hash{}, 0)
	if err != nil {
		return err
	}
	parsedStore, err := foundation.I2NPParseDatabaseStore(localStore)
	if err != nil {
		return err
	}
	// Admit into the isolated local destination SubDB so remote 4096-entry
	// floodfill/private evictions, stale-store replays, and DatabaseLookup
	// responders can neither expose nor evict locally owned destinations.
	if p.publishToLocalFloodfill && !p.localOnly {
		// Validate once and mirror into publishedLeases only when explicitly
		// enabled for private single-floodfill topologies.
		return p.database.admitLocalAndPublishedLeaseSet(parsedStore, now)
	}
	return p.database.AdmitLocalLeaseSet(parsedStore, now)
}

func (p *LeaseSetPublisher) prepareLeaseSet2Publish(now uint64, leases []foundation.NetworkDatabaseLease, expiresAt uint64, local2 *LocalLeaseSet2, matchesDB, restoreFailed bool) (uint64, uint64, []foundation.NetworkDatabaseLease, uint64, bool) {
	publishSec := p.nextLeaseSet2PublishSec(now)
	nowSec := now / 1000
	if publishSec <= nowSec {
		return publishSec * 1000, publishSec, leases, expiresAt, true
	}
	if !p.canAdvanceLeaseSet2PublishSec(nowSec, publishSec, local2) {
		return 0, 0, nil, 0, false
	}
	publishLeases := filterLiveLeaseSet2LeasesAtSec(leases, publishSec)
	publishExpiresAt := leaseSet2ExpiresAt(publishLeases, local2)
	if len(publishLeases) == 0 || publishExpiresAt <= now {
		return 0, 0, nil, 0, false
	}
	if sameLeases(p.leases, publishLeases) && len(p.storePayload) > 0 && !restoreFailed {
		if matchesDB || p.restoreLocalStore(now) {
			return 0, 0, nil, 0, false
		}
	}
	return publishSec * 1000, publishSec, publishLeases, publishExpiresAt, true
}

func (p *LeaseSetPublisher) nextLeaseSet2PublishSec(now uint64) uint64 {
	publishSec := now / 1000
	if p.hasLastPublished && publishSec <= p.lastPublishedSec {
		publishSec = saturatingAdd(p.lastPublishedSec, 1)
	}
	if existingSec, ok := p.database.localLeaseSetPublishedSec(p.hash, p.storeType); ok && publishSec <= existingSec {
		publishSec = saturatingAdd(existingSec, 1)
	}
	return publishSec
}

func (p *LeaseSetPublisher) canAdvanceLeaseSet2PublishSec(nowSec, publishSec uint64, local2 *LocalLeaseSet2) bool {
	if publishSec >= uint64(^uint32(0)) {
		return false
	}
	if publishSec-nowSec > leaseSetMaxPublishAdvanceSeconds {
		return false
	}
	if p.encrypted != nil && publishSec/86_400 != nowSec/86_400 {
		return false
	}
	if exp, ok := local2.OfflineExpires(); ok && publishSec >= uint64(exp) {
		return false
	}
	return true
}

func leaseSet2ExpiresAt(leases []foundation.NetworkDatabaseLease, local2 *LocalLeaseSet2) uint64 {
	var expiresAt uint64
	for _, lease := range leases {
		wireEnd := (lease.EndDate / 1000) * 1000
		if wireEnd > expiresAt {
			expiresAt = wireEnd
		}
	}
	if exp, ok := local2.OfflineExpires(); ok {
		offlineLimit := uint64(exp) * 1000
		if expiresAt > offlineLimit {
			expiresAt = offlineLimit
		}
	}
	return expiresAt
}

func filterLiveLeaseSet2LeasesAtSec(inbound []foundation.NetworkDatabaseLease, publishedSec uint64) []foundation.NetworkDatabaseLease {
	live := 0
	for _, lease := range inbound {
		if lease.EndDate/1000 > publishedSec {
			live++
		}
	}
	if live == len(inbound) {
		return inbound
	}
	if live == 0 {
		return nil
	}
	filtered := make([]foundation.NetworkDatabaseLease, 0, live)
	for _, lease := range inbound {
		if lease.EndDate/1000 > publishedSec {
			filtered = append(filtered, lease)
		}
	}
	return filtered
}

func sameHashes(left, right []foundation.Hash) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (p *LeaseSetPublisher) marshalLeaseSet(now uint64) ([]byte, error) {
	var stack [4096]byte
	n, err := p.marshalLeaseSetTo(stack[:], now)
	if err == nil {
		return append([]byte(nil), stack[:n]...), nil
	}
	if !errors.Is(err, foundation.ErrDestinationSmall) && !errors.Is(err, wire.ErrShortBuffer) {
		return nil, err
	}
	heap := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err = p.marshalLeaseSetTo(heap, now)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), heap[:n]...), nil
}

func (p *LeaseSetPublisher) marshalLeaseSetTo(dst []byte, now uint64) (int, error) {
	if p.encrypted != nil {
		return p.encrypted.MarshalTo(dst, now)
	}
	if p.local2 != nil {
		return p.local2.MarshalTo(dst, now, p.sign)
	}
	snapshot, ok := p.local.Snapshot(now)
	if !ok {
		return 0, ErrLeaseSetPublisherConfig
	}
	return snapshot.MarshalLegacy(dst, p.encryptionKey, p.signingKey, p.sign)
}

// HandleDeliveryStatus accepts only a current, timely acknowledgement for a
// LeaseSet publication attempt.
func (p *LeaseSetPublisher) HandleDeliveryStatus(status foundation.I2NPDeliveryStatusMessage) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	if p.closed || p.confirmed == nil {
		p.mu.Unlock()
		return false
	}
	confirmed := p.confirmed
	p.mu.Unlock()
	return confirmed.handle(status)
}

func (p *LeaseSetPublisher) setExpiresAt(expiresAt uint64) {
	p.expiresAt = expiresAt
	p.expiresAtAtomic.Store(expiresAt)
}

func saturatingAdd(value, increment uint64) uint64 {
	if ^uint64(0)-value < increment {
		return ^uint64(0)
	}
	return value + increment
}

func retryAt(now, expiresAt uint64) uint64 {
	retry := saturatingAdd(now, leaseSetPublicationRetryDelay)
	if retry > expiresAt {
		return expiresAt
	}
	return retry
}
func republishAt(now, expiresAt, before uint64) uint64 {
	if expiresAt <= now || expiresAt <= before || expiresAt-before <= now {
		return 0
	}
	return expiresAt - before
}

func sameLeases(left, right []foundation.NetworkDatabaseLease) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
