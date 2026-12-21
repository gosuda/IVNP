package netdb

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

const (
	RouterInfoMaxAgeMillis       = uint64((90 * time.Minute) / time.Millisecond)
	ReseedRouterInfoMaxAgeMillis = uint64((24 * time.Hour) / time.Millisecond)
	RouterInfoMaxFutureMillis    = uint64((2 * time.Minute) / time.Millisecond)
	LeaseSetMaxPastMillis        = uint64((10 * time.Minute) / time.Millisecond)
	LeaseSetClockFudgeMillis     = uint64(time.Minute / time.Millisecond)
	LeaseSetMaxFutureMillis      = uint64((15 * time.Minute) / time.Millisecond)
	MetaLeaseSetMaxFutureMillis  = uint64((65_535 * time.Second) / time.Millisecond)
)

var (
	ErrStoreKeyMismatch          = errors.New("netdb: database store key does not match payload identity")
	ErrStoreUnsupported          = errors.New("netdb: database store type is not supported")
	ErrRouterInfoTooLarge        = errors.New("netdb: decompressed RouterInfo exceeds Java I2P 4 KiB limit")
	ErrRouterInfoStale           = errors.New("netdb: RouterInfo publication is stale")
	ErrRouterInfoFuture          = errors.New("netdb: RouterInfo publication is too far in the future")
	ErrLeaseSetExpired           = errors.New("netdb: LeaseSet is expired or too old")
	ErrLeaseSetFuture            = errors.New("netdb: LeaseSet expires too far in the future")
	ErrLeaseSetUnpublished       = errors.New("netdb: unpublished LeaseSet cannot be admitted to floodfill database")
	ErrPrivateSubDBInactive      = errors.New("netdb: private SubDB owner is inactive")
	ErrRouterInfoNetworkMismatch = errors.New("netdb: RouterInfo netId does not match the database network")
)

const (
	invalidLeaseSlot int32 = -1

	leaseFlagHasOffline     uint8  = 1 << 0
	leaseSetUnpublishedFlag uint16 = 1 << 1
	leaseSetBlindedFlag     uint16 = 1 << 2

	defaultPrivateSubDBMaxEntries = 256
	defaultPrivateSubDBMaxBytes   = 1 << 20
)

type leaseEntry struct {
	raw            []byte
	version        uint64
	earliest       uint64
	latest         uint64
	expires        uint64
	offlineExpires uint32
	typeID         foundation.I2NPStoreType
	hasOffline     bool
	unpublished    bool
}

type localLeaseEntry struct {
	raw            []byte
	revision       uint64
	version        uint64
	earliest       uint64
	latest         uint64
	expires        uint64
	offlineExpires uint32
	typeID         foundation.I2NPStoreType
	hasOffline     bool
	unpublished    bool
}

type leaseSlot struct {
	key            foundation.Hash
	revision       uint64
	version        uint64
	earliest       uint64
	latest         uint64
	expires        uint64
	offlineExpires uint32
	prev           int32
	next           int32
	heapIdx        int32
	typeID         foundation.I2NPStoreType
	flags          uint8
}

type leaseExpiry struct {
	expires uint64
	slot    uint32
}

// leaseTable is a bounded FIFO/LRU + min-heap expiry store for one isolated
// LeaseSet SubDB (either public floodfill records or private client lookups).
// Access must be synchronized by the owning Database.leasesMu.
type leaseTable struct {
	leases        map[foundation.Hash]uint32
	leaseSlots    []leaseSlot
	leaseWires    [][]byte
	leaseFree     []uint32
	leaseExpiries []leaseExpiry
	// leaseHead and leaseTail form an intrusive doubly-linked list ordered from
	// least to most recently stored. A full cache evicts leaseHead, so an
	// attacker-chosen expiry cannot make an entry outlive honest ones.
	leaseHead  int32
	leaseTail  int32
	maxLeases  int
	maxBytes   int
	totalBytes int
}

func newLeaseTable(maxLeases int) leaseTable {
	return leaseTable{
		leaseHead: invalidLeaseSlot,
		leaseTail: invalidLeaseSlot,
		maxLeases: maxLeases,
	}
}

func newBoundedLeaseTable(maxLeases, maxBytes int) leaseTable {
	return leaseTable{
		leaseHead: invalidLeaseSlot,
		leaseTail: invalidLeaseSlot,
		maxLeases: maxLeases,
		maxBytes:  maxBytes,
	}
}

// Database stores verified RouterInfos and LeaseSets with memory bounds,
// TTL expiration, and SubDB isolation separating public floodfill stores,
// private lookup/Garlic stores, and locally owned destination LeaseSets.
//
// Lock hierarchy: routers.mu (Table.mu) and leasesMu are disjoint leaf locks;
// neither lock may be held while acquiring the other.
type Database struct {
	routers  *Table
	leasesMu sync.RWMutex
	// Public floodfill SubDB (published = true stores only; served by
	// StoredPublishedLeaseSet / LookupResponder and matched by StoreFlooder).
	// +checklocks:leasesMu
	publishedLeases leaseTable
	// Private client SubDB (published = false stores for default/unscoped owner).
	// +checklocks:leasesMu
	privateLeases leaseTable
	// Per-destination isolated private client SubDBs (keyed by owning local
	// destination hash) so co-located destinations cannot cross-contaminate or
	// evict each other's resolved or Garlic-bundled LeaseSets.
	// +checklocks:leasesMu
	privateSubDBs map[foundation.Hash]*leaseTable
	// Active destination SubDB generations populated by RegisterPrivateSubDB.
	// Once registration is enabled, concurrent or late ControlQueue writes for
	// removed or recreated owners cannot resurrect a torn-down SubDB.
	// +checklocks:leasesMu
	privateSubDBOwners map[foundation.Hash]uint64
	// +checklocks:leasesMu
	enforcePrivateSubDBOwners bool
	// +checklocks:leasesMu
	nextSubDBGen uint64
	// Local destination SubDB (owned by LeaseSetPublisher via AdmitLocalLeaseSet;
	// never evictable by remote stores and never served on floodfill lookups).
	// +checklocks:leasesMu
	localLeases map[foundation.Hash]localLeaseEntry
	// Monotonic Published high-water seconds per locally owned key, preserved
	// across Close/RemoveLocalLeaseSet so same-second destination restarts still
	// advance Published without retaining expired or closed localLeases entries.
	// +checklocks:leasesMu
	localLastPublished map[foundation.Hash]uint64
	// +checklocks:leasesMu
	nextLeaseRev            uint64
	networkID               uint32
	isolateCrossLocalLeases atomic.Bool
	gzipPool                sync.Pool
	metrics                 atomic.Pointer[observability.Registry]
}

func NewDatabase(local foundation.Hash, bucketCapacity int) *Database {
	return NewDatabaseForNetwork(local, bucketCapacity, 0)
}

// NewDatabaseForNetwork scopes the database to one netId: admitted RouterInfos
// must declare that netId (absent netId means the public I2P value 2). A zero
// networkID disables the check for tests and single-network callers.
func NewDatabaseForNetwork(local foundation.Hash, bucketCapacity int, networkID uint32) *Database {
	return &Database{
		routers:         NewTable(local, bucketCapacity),
		publishedLeases: newLeaseTable(4096),
		privateLeases:   newLeaseTable(4096),
		networkID:       networkID,
	}
}

// SetIsolateCrossLocalLeases disables localLeases cross-destination lookup
// short-circuiting so co-located destinations resolve each other through the
// network rather than bypassing lookups locally.
func (d *Database) SetIsolateCrossLocalLeases(isolate bool) {
	if d != nil {
		d.isolateCrossLocalLeases.Store(isolate)
	}
}

// SetMetrics sets the observability registry for recording NetDB metrics.
func (d *Database) SetMetrics(metrics *observability.Registry) {
	if d != nil {
		d.metrics.Store(metrics)
	}
}

// Metrics returns the observability registry for recording NetDB metrics, if configured.
func (d *Database) Metrics() *observability.Registry {
	if d == nil {
		return nil
	}
	return d.metrics.Load()
}

// RoutingKey computes the daily DHT routing key SHA256(hash || YYYYMMDD) in UTC.
func RoutingKey(key foundation.Hash, nowMillis uint64) foundation.Hash {
	date := time.UnixMilli(int64(nowMillis)).UTC()
	year, month, day := date.Date()
	var input [40]byte
	copy(input[:32], key[:])
	input[32] = byte('0' + year/1000%10)
	input[33] = byte('0' + year/100%10)
	input[34] = byte('0' + year/10%10)
	input[35] = byte('0' + year%10)
	input[36] = byte('0' + int(month)/10)
	input[37] = byte('0' + int(month)%10)
	input[38] = byte('0' + day/10)
	input[39] = byte('0' + day%10)
	return foundation.Sum(input[:])
}

// FloodTargetsAt finds floodfill routers closest to the routing key at nowMillis.
func (d *Database) FloodTargetsAt(dst []RouterRef, key foundation.Hash, nowMillis uint64) []RouterRef {
	return d.routers.ClosestFloodfillsInto(dst, RoutingKey(key, nowMillis))
}

func (d *Database) eligibleFloodTargets(dst []RouterRef, key foundation.Hash, nowMillis uint64, sender LeaseSetPublishSender) []RouterRef {
	eligibility, ok := sender.(targetEligibility)
	if !ok {
		return d.FloodTargetsAt(dst, key, nowMillis)
	}
	return d.routers.closestInto(dst, RoutingKey(key, nowMillis), true, nil, nil, eligibility.Eligible)
}

// FloodTargets finds the current UTC day's closest floodfill routers.
func (d *Database) FloodTargets(dst []RouterRef, key foundation.Hash) []RouterRef {
	return d.FloodTargetsAt(dst, key, uint64(time.Now().UnixMilli()))
}

func (d *Database) Routers() *Table { return d.routers }

// RouterInfoFresh checks whether a RouterInfo is fresh enough to accept at nowMillis.
func RouterInfoFresh(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) error {
	return routerInfoFresh(info, nowMillis, RouterInfoMaxAgeMillis)
}

// ReseedRouterInfoFresh checks whether a reseed RouterInfo is within the 24-hour window.
func ReseedRouterInfoFresh(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) error {
	return routerInfoFresh(info, nowMillis, ReseedRouterInfoMaxAgeMillis)
}

func routerInfoFresh(info foundation.NetworkDatabaseRouterInfo, nowMillis, maxAgeMillis uint64) error {
	if info.Published > nowMillis {
		if info.Published-nowMillis > RouterInfoMaxFutureMillis {
			return ErrRouterInfoFuture
		}
		return nil
	}
	if nowMillis-info.Published > maxAgeMillis {
		return ErrRouterInfoStale
	}
	return nil
}

// AdmitRouterInfo verifies and stores a RouterInfo that this router obtained
// itself (bootstrap, import, snapshot, or its own lookup), retaining it as
// trusted.
func (d *Database) AdmitRouterInfo(info foundation.NetworkDatabaseRouterInfo, _ bool, seenAt uint64) error {
	return d.admitRouterInfo(info, seenAt, RouterInfoMaxAgeMillis, true, routerTrusted)
}

// AdmitUnsolicitedRouterInfo verifies and stores a RouterInfo pushed by a
// peer, such as one carried in a transport handshake. It is retained as
// untrusted: evicted before trusted records and never persisted.
func (d *Database) AdmitUnsolicitedRouterInfo(info foundation.NetworkDatabaseRouterInfo, seenAt uint64) error {
	return d.admitRouterInfo(info, seenAt, RouterInfoMaxAgeMillis, true, routerUntrusted)
}

// AdmitReseedRouterInfo verifies and stores a reseed RouterInfo.
func (d *Database) AdmitReseedRouterInfo(info foundation.NetworkDatabaseRouterInfo, seenAt uint64) error {
	return d.admitRouterInfo(info, seenAt, ReseedRouterInfoMaxAgeMillis, true, routerTrusted)
}

// AdmitVerifiedReseedRouterInfo stores a reseed RouterInfo whose signature was
// already verified by the ingestion pipeline. Network and freshness checks
// still apply.
func (d *Database) AdmitVerifiedReseedRouterInfo(info foundation.NetworkDatabaseRouterInfo, seenAt uint64) error {
	return d.admitRouterInfo(info, seenAt, ReseedRouterInfoMaxAgeMillis, false, routerTrusted)
}

// +checklocksexclude:d.leasesMu
func (d *Database) admitRouterInfo(info foundation.NetworkDatabaseRouterInfo, seenAt, maxAgeMillis uint64, verify bool, trust routerTrust) error {
	if d.networkID != 0 {
		id, err := foundation.NetworkDatabaseNetID(info)
		if err != nil {
			return err
		}
		if id != d.networkID {
			return ErrRouterInfoNetworkMismatch
		}
	}
	floodfill := foundation.NetworkDatabaseIsReachableFloodfill(info)
	if verify {
		valid, err := info.Verify()
		if err != nil {
			return err
		}
		if !valid {
			return ErrInvalidSignature
		}
	}
	if err := routerInfoFresh(info, seenAt, maxAgeMillis); err != nil {
		return err
	}
	inspected := inspectRouterInfo(info)
	raw := info.Bytes()
	owned := make([]byte, len(raw))
	copy(owned, raw)
	d.routers.storeInspected(owned, false, info.Hash(), info.Published, inspected, floodfill, seenAt, trust)
	if metrics := d.Metrics(); metrics != nil {
		metrics.SetNetDBRouters(uint64(d.routers.Len()))
	}
	return nil
}

// HandleDatabaseStore verifies and stores a received DatabaseStore message.
func (d *Database) HandleDatabaseStore(store foundation.I2NPDatabaseStoreMessage, floodfill bool, seenAt uint64) error {
	return d.HandleDatabaseStoreAsPublished(store, floodfill, seenAt, true)
}

// HandleDatabaseStoreAsPublished stores a DatabaseStore message with the given
// published state into the default (unscoped) private SubDB when unpublished.
func (d *Database) HandleDatabaseStoreAsPublished(store foundation.I2NPDatabaseStoreMessage, floodfill bool, seenAt uint64, published bool) error {
	return d.HandleDatabaseStoreForOwner(foundation.Hash{}, store, floodfill, seenAt, published)
}

// HandleDatabaseStoreForOwner stores a DatabaseStore message with the given
// published state. An unpublished (private) store answers owner's own lookup or
// carries a sender-bound Garlic LeaseSet for owner, so RouterInfos are retained
// as trusted and LeaseSets enter owner's isolated private SubDB; a published
// store was pushed by a peer and its RouterInfo is retained as untrusted while
// LeaseSets enter the public floodfill SubDB.
func (d *Database) HandleDatabaseStoreForOwner(owner foundation.Hash, store foundation.I2NPDatabaseStoreMessage, floodfill bool, seenAt uint64, published bool) error {
	return d.HandleDatabaseStoreForOwnerGeneration(owner, 0, store, floodfill, seenAt, published)
}

// HandleDatabaseStoreForOwnerGeneration behaves like HandleDatabaseStoreForOwner
// while additionally pinning private destination-scoped admissions to ownerGen
// (captured at receive/enqueue time) so queued replies cannot survive a
// destination restart under the same identity.
func (d *Database) HandleDatabaseStoreForOwnerGeneration(owner foundation.Hash, ownerGen uint64, store foundation.I2NPDatabaseStoreMessage, _ bool, seenAt uint64, published bool) error {
	var err error
	switch store.Type {
	case foundation.I2NPStoreRouterInfo:
		if !published && owner != (foundation.Hash{}) && !d.PrivateSubDBMatchesGeneration(owner, ownerGen) {
			err = ErrPrivateSubDBInactive
		} else {
			err = d.storeRouterInfo(store, seenAt, routerTrust(!published))
		}
	case foundation.I2NPStoreLeaseSet, foundation.I2NPStoreLeaseSet2, foundation.I2NPStoreMetaLeaseSet, foundation.I2NPStoreEncryptedLeaseSet:
		err = d.storeLeaseInSubDB(owner, ownerGen, store, seenAt, published)
	default:
		err = ErrStoreUnsupported
	}
	return d.recordStoreOutcome(err)
}

func (d *Database) recordStoreOutcome(err error) error {
	if errors.Is(err, ErrPrivateSubDBInactive) {
		return err
	}
	if metrics := d.Metrics(); metrics != nil {
		if err == nil {
			metrics.IncNetDBStores()
		} else {
			metrics.IncNetDBStoreFailures()
		}
	}
	return err
}

// AdmitPrivateLeaseSet verifies and stores a private LeaseSet strictly inside
// owner's isolated client SubDB (never entering publishedLeases or other
// co-located destinations' SubDBs).
func (d *Database) AdmitPrivateLeaseSet(owner foundation.Hash, store foundation.I2NPDatabaseStoreMessage, seenAt uint64) error {
	switch store.Type {
	case foundation.I2NPStoreLeaseSet, foundation.I2NPStoreLeaseSet2, foundation.I2NPStoreMetaLeaseSet, foundation.I2NPStoreEncryptedLeaseSet:
		return d.recordStoreOutcome(d.storeLeaseInSubDB(owner, 0, store, seenAt, false))
	default:
		return d.recordStoreOutcome(ErrStoreUnsupported)
	}
}

// RegisterPrivateSubDB activates an isolated per-destination private SubDB for
// owner with a fresh monotonic generation, clears any stale entries for owner,
// and returns the assigned generation. Once called on a Database, only
// currently registered owners may admit into privateSubDBs, preventing shutdown
// resurrection and restart-overlap races.
func (d *Database) RegisterPrivateSubDB(owner foundation.Hash) uint64 {
	if d == nil || owner == (foundation.Hash{}) {
		return 0
	}
	d.leasesMu.Lock()
	d.enforcePrivateSubDBOwners = true
	if d.privateSubDBOwners == nil {
		d.privateSubDBOwners = make(map[foundation.Hash]uint64)
	}
	d.nextSubDBGen++
	gen := d.nextSubDBGen
	d.privateSubDBOwners[owner] = gen
	if _, ok := d.privateSubDBs[owner]; ok {
		delete(d.privateSubDBs, owner)
		d.nextLeaseRev++
	}
	d.leasesMu.Unlock()
	return gen
}

// PrivateSubDBGeneration returns owner's active private SubDB generation,
// whether owner registration enforcement is enabled on d, and whether owner is
// currently registered.
func (d *Database) PrivateSubDBGeneration(owner foundation.Hash) (gen uint64, enforced, active bool) {
	if d == nil || owner == (foundation.Hash{}) {
		return 0, false, false
	}
	d.leasesMu.RLock()
	enforced = d.enforcePrivateSubDBOwners
	gen, active = d.privateSubDBOwners[owner]
	d.leasesMu.RUnlock()
	return gen, enforced, active
}

// PrivateSubDBMatchesGeneration reports whether owner is active and matches
// expectedGen (or whether owner registration enforcement is disabled and
// expectedGen is zero).
func (d *Database) PrivateSubDBMatchesGeneration(owner foundation.Hash, expectedGen uint64) bool {
	if d == nil || owner == (foundation.Hash{}) {
		return true
	}
	d.leasesMu.RLock()
	defer d.leasesMu.RUnlock()
	if !d.enforcePrivateSubDBOwners {
		return expectedGen == 0
	}
	curGen, active := d.privateSubDBOwners[owner]
	return active && (expectedGen == 0 || curGen == expectedGen)
}

// RemovePrivateSubDB deletes all private cached LeaseSets belonging to owner
// and invalidates owner's SubDB registration when a local destination shuts down.
func (d *Database) RemovePrivateSubDB(owner foundation.Hash) {
	if d == nil || owner == (foundation.Hash{}) {
		return
	}
	d.leasesMu.Lock()
	delete(d.privateSubDBOwners, owner)
	if _, ok := d.privateSubDBs[owner]; ok {
		delete(d.privateSubDBs, owner)
		d.nextLeaseRev++
	}
	d.leasesMu.Unlock()
}

// AdmitLocalLeaseSet verifies and stores a locally owned destination LeaseSet
// in the isolated local SubDB. Local records are immune to remote 4096-entry
// cache eviction and stale-store replay and are never served on floodfill
// DatabaseLookup queries.
func (d *Database) AdmitLocalLeaseSet(store foundation.I2NPDatabaseStoreMessage, seenAt uint64) error {
	if store.Type == foundation.I2NPStoreRouterInfo {
		return ErrStoreUnsupported
	}
	d.leasesMu.RLock()
	if existing, ok := d.localLeases[store.Key]; ok && isIdenticalActiveLocalLease(existing, store, seenAt) {
		d.leasesMu.RUnlock()
		return nil
	}
	d.leasesMu.RUnlock()

	entry, err := validateLeaseStore(store, seenAt, false)
	if err != nil {
		return err
	}
	owned := append([]byte(nil), store.Data...)
	d.leasesMu.Lock()
	d.storeLocalLeaseLocked(store.Key, entry, owned)
	d.leasesMu.Unlock()
	return nil
}

// admitLocalAndPublishedLeaseSet verifies store once and admits it to the
// isolated localLeases SubDB while mirroring it into publishedLeases (unless
// flagged unpublished or stale) for private single-floodfill topologies.
func (d *Database) admitLocalAndPublishedLeaseSet(store foundation.I2NPDatabaseStoreMessage, seenAt uint64) error {
	if store.Type == foundation.I2NPStoreRouterInfo {
		return ErrStoreUnsupported
	}
	d.leasesMu.RLock()
	localEntry, hasLocal := d.localLeases[store.Key]
	localMatch := hasLocal && isIdenticalActiveLocalLease(localEntry, store, seenAt)
	pubSlot, pubWire, hasPub := d.publishedLeases.getLocked(store.Key)
	pubMatch := hasPub && isIdenticalActiveLeaseSlot(pubSlot, pubWire, store, seenAt)
	d.leasesMu.RUnlock()
	if localMatch && (localEntry.unpublished || pubMatch) {
		return nil
	}

	entry, err := validateLeaseStore(store, seenAt, false)
	if err != nil {
		return err
	}
	owned := append([]byte(nil), store.Data...)
	d.leasesMu.Lock()
	d.storeLocalLeaseLocked(store.Key, entry, owned)
	if !entry.unpublished {
		if existing, exists := d.publishedLeases.slotLocked(store.Key); !exists || !isStaleLeaseVersion(*existing, store.Type, entry.version, entry.earliest) {
			pubEntry := entry
			pubEntry.raw = append([]byte(nil), owned...)
			d.nextLeaseRev++
			d.publishedLeases.storeLocked(store.Key, pubEntry, d.nextLeaseRev)
		}
	}
	d.leasesMu.Unlock()
	return nil
}

// +checklocks:d.leasesMu
func (d *Database) storeLocalLeaseLocked(key foundation.Hash, entry leaseEntry, owned []byte) {
	if d.localLeases == nil {
		d.localLeases = make(map[foundation.Hash]localLeaseEntry)
	}
	d.nextLeaseRev++
	d.localLeases[key] = localLeaseEntry{
		raw:            owned,
		revision:       d.nextLeaseRev,
		version:        entry.version,
		earliest:       entry.earliest,
		latest:         entry.latest,
		expires:        entry.expires,
		offlineExpires: entry.offlineExpires,
		typeID:         entry.typeID,
		hasOffline:     entry.hasOffline,
		unpublished:    entry.unpublished,
	}
	if entry.typeID != foundation.I2NPStoreLeaseSet {
		if d.localLastPublished == nil {
			d.localLastPublished = make(map[foundation.Hash]uint64)
		}
		sec := entry.version / 1000
		if prev, ok := d.localLastPublished[key]; !ok || sec > prev {
			d.localLastPublished[key] = sec
		}
	}
}

// RemoveLocalLeaseSet removes a locally owned destination LeaseSet from the
// isolated local SubDB without affecting remote floodfill or private caches.
func (d *Database) RemoveLocalLeaseSet(key foundation.Hash) {
	d.leasesMu.Lock()
	if _, ok := d.localLeases[key]; ok {
		delete(d.localLeases, key)
		d.nextLeaseRev++
	}
	d.leasesMu.Unlock()
}

// LocalLeaseSetMatches reports whether the isolated local SubDB currently holds
// the exact LeaseSet store type and wire bytes for store.Key.
func (d *Database) LocalLeaseSetMatches(store foundation.I2NPDatabaseStoreMessage) bool {
	if d == nil || len(store.Data) == 0 {
		return false
	}
	d.leasesMu.RLock()
	entry, ok := d.localLeases[store.Key]
	match := ok && entry.typeID == store.Type && bytes.Equal(entry.raw, store.Data)
	d.leasesMu.RUnlock()
	return match
}

// PublishedLeaseSetCurrent reports whether publishedLeases currently holds an
// unexpired entry for store.Key that is at least as current as store (exact
// wire match or a newer multi-homed version than the local entry).
func (d *Database) PublishedLeaseSetCurrent(store foundation.I2NPDatabaseStoreMessage, now uint64) bool {
	if d == nil || len(store.Data) == 0 {
		return false
	}
	d.leasesMu.RLock()
	localEntry, hasLocal := d.localLeases[store.Key]
	sameLocal := hasLocal && localEntry.typeID == store.Type && bytes.Equal(localEntry.raw, store.Data)
	if sameLocal && localEntry.unpublished {
		// Unpublished entries are never mirrored into publishedLeases.
		active := localEntry.expires > now
		d.leasesMu.RUnlock()
		return active
	}
	pubSlot, pubWire, hasPub := d.publishedLeases.getLocked(store.Key)
	if !hasPub || len(pubWire) == 0 || pubSlot.expires <= now {
		d.leasesMu.RUnlock()
		return false
	}
	if pubSlot.typeID == store.Type && bytes.Equal(pubWire, store.Data) {
		d.leasesMu.RUnlock()
		return true
	}
	current := sameLocal && isStaleLeaseVersion(*pubSlot, localEntry.typeID, localEntry.version, localEntry.earliest)
	d.leasesMu.RUnlock()
	return current
}

// localLeaseSetPublishedSec returns the highest whole-second Published timestamp
// admitted into the isolated local destination SubDB for key. Untrusted remote
// SubDBs (publishedLeases, privateLeases) are never consulted so remote stores
// cannot steer local destination signing timestamps or trigger deferrals.
func (d *Database) localLeaseSetPublishedSec(key foundation.Hash, wantType foundation.I2NPStoreType) (uint64, bool) {
	d.leasesMu.RLock()
	var (
		sec   uint64
		found bool
	)
	if entry, ok := d.localLeases[key]; ok && entry.typeID == wantType {
		sec, found = entry.version/1000, true
	}
	if wantType != foundation.I2NPStoreLeaseSet {
		if highWater, ok := d.localLastPublished[key]; ok && (!found || highWater > sec) {
			sec, found = highWater, true
		}
	}
	d.leasesMu.RUnlock()
	return sec, found
}

// StoreMatchesCurrent reports whether store matches the newest version already
// in the public floodfill database (for RouterInfo and published LeaseSets).
func (d *Database) StoreMatchesCurrent(store foundation.I2NPDatabaseStoreMessage) bool {
	if store.Type == foundation.I2NPStoreRouterInfo {
		inflated, lease, err := d.inflateRouterInfo(store.Data)
		if err != nil {
			return false
		}
		defer lease.Release()
		incoming, err := foundation.NetworkDatabaseParseRouterInfo(inflated)
		if err != nil {
			return false
		}
		return d.routers.matchesWire(store.Key, incoming.Published, incoming.Bytes())
	}
	d.leasesMu.RLock()
	slot, wire, ok := d.publishedLeases.getLocked(store.Key)
	match := ok && slot.typeID == store.Type && bytes.Equal(wire, store.Data)
	d.leasesMu.RUnlock()
	return match
}

func (d *Database) storeRouterInfo(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, trust routerTrust) error {
	inflated, lease, err := d.inflateRouterInfo(store.Data)
	if err != nil {
		return err
	}
	defer lease.Release()
	parsed, err := foundation.NetworkDatabaseParseRouterInfo(inflated)
	if err != nil {
		return err
	}
	if parsed.Hash() != store.Key {
		return ErrStoreKeyMismatch
	}
	return d.admitRouterInfo(parsed, seenAt, RouterInfoMaxAgeMillis, true, trust)
}

func leaseSetMaxFutureMillis(typeID foundation.I2NPStoreType) uint64 {
	if typeID == foundation.I2NPStoreMetaLeaseSet || typeID == foundation.I2NPStoreEncryptedLeaseSet {
		return MetaLeaseSetMaxFutureMillis
	}
	return LeaseSetMaxFutureMillis
}

func isIdenticalActiveLeaseSlot(s *leaseSlot, wire []byte, store foundation.I2NPDatabaseStoreMessage, seenAt uint64) bool {
	if s.typeID != store.Type || s.expires <= seenAt {
		return false
	}
	if s.flags&leaseFlagHasOffline != 0 && uint64(s.offlineExpires)*1000 <= seenAt {
		return false
	}
	if s.typeID != foundation.I2NPStoreLeaseSet && s.version > saturatingAdd(seenAt, LeaseSetClockFudgeMillis) {
		return false
	}
	if validateLeaseSetRange(s.earliest, s.latest, seenAt, leaseSetMaxFutureMillis(s.typeID)) != nil {
		return false
	}
	return bytes.Equal(wire, store.Data)
}

func isIdenticalActiveLocalLease(e localLeaseEntry, store foundation.I2NPDatabaseStoreMessage, seenAt uint64) bool {
	if e.typeID != store.Type || e.expires <= seenAt {
		return false
	}
	if e.hasOffline && uint64(e.offlineExpires)*1000 <= seenAt {
		return false
	}
	if e.typeID != foundation.I2NPStoreLeaseSet && e.version > saturatingAdd(seenAt, LeaseSetClockFudgeMillis) {
		return false
	}
	if validateLeaseSetRange(e.earliest, e.latest, seenAt, leaseSetMaxFutureMillis(e.typeID)) != nil {
		return false
	}
	return bytes.Equal(e.raw, store.Data)
}

func (d *Database) storeLeaseInSubDB(owner foundation.Hash, expectedGen uint64, store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) error {
	var ownerGen uint64
	scopedPrivate := !published && owner != (foundation.Hash{})
	d.leasesMu.RLock()
	if scopedPrivate && d.enforcePrivateSubDBOwners {
		var active bool
		ownerGen, active = d.privateSubDBOwners[owner]
		if !active || (expectedGen != 0 && ownerGen != expectedGen) {
			d.leasesMu.RUnlock()
			return ErrPrivateSubDBInactive
		}
	} else if scopedPrivate && expectedGen != 0 {
		d.leasesMu.RUnlock()
		return ErrPrivateSubDBInactive
	}
	var existingTable *leaseTable
	if published {
		existingTable = &d.publishedLeases
	} else if owner == (foundation.Hash{}) {
		existingTable = &d.privateLeases
	} else {
		existingTable = d.privateSubDBs[owner]
	}
	identical := false
	if existingTable != nil {
		slot, wire, exists := existingTable.getLocked(store.Key)
		identical = exists && isIdenticalActiveLeaseSlot(slot, wire, store, seenAt)
	}
	d.leasesMu.RUnlock()
	if identical {
		return nil
	}
	entry, err := validateLeaseStore(store, seenAt, published)
	if err != nil {
		return err
	}
	d.leasesMu.Lock()
	defer d.leasesMu.Unlock()
	var table *leaseTable
	if published {
		table = &d.publishedLeases
	} else if owner == (foundation.Hash{}) {
		table = &d.privateLeases
	} else {
		if d.enforcePrivateSubDBOwners {
			if curGen, active := d.privateSubDBOwners[owner]; !active || curGen != ownerGen {
				return ErrPrivateSubDBInactive
			}
		}
		if d.privateSubDBs == nil {
			d.privateSubDBs = make(map[foundation.Hash]*leaseTable)
		}
		table = d.privateSubDBs[owner]
		if table == nil {
			created := newBoundedLeaseTable(defaultPrivateSubDBMaxEntries, defaultPrivateSubDBMaxBytes)
			table = &created
			d.privateSubDBs[owner] = table
		}
	}
	if existing, exists := table.slotLocked(store.Key); exists && isStaleLeaseVersion(*existing, store.Type, entry.version, entry.earliest) {
		return nil
	}
	entry.raw = append([]byte(nil), store.Data...)
	d.nextLeaseRev++
	table.storeLocked(store.Key, entry, d.nextLeaseRev)
	return nil
}

func validateLeaseStore(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) (leaseEntry, error) {
	switch store.Type {
	case foundation.I2NPStoreLeaseSet:
		return validateLegacyLeaseSetStore(store, seenAt)
	case foundation.I2NPStoreLeaseSet2:
		return validateLeaseSet2Store(store, seenAt, published)
	case foundation.I2NPStoreMetaLeaseSet:
		return validateMetaLeaseSetStore(store, seenAt, published)
	case foundation.I2NPStoreEncryptedLeaseSet:
		return validateEncryptedLeaseSetStore(store, seenAt, published)
	default:
		return leaseEntry{}, ErrStoreUnsupported
	}
}

func validateLegacyLeaseSetStore(store foundation.I2NPDatabaseStoreMessage, seenAt uint64) (leaseEntry, error) {
	parsed, err := foundation.NetworkDatabaseParseLeaseSet(store.Data)
	if err != nil {
		return leaseEntry{}, err
	}
	if parsed.Hash() != store.Key {
		return leaseEntry{}, ErrStoreKeyMismatch
	}
	valid, err := parsed.Verify()
	if err != nil {
		return leaseEntry{}, err
	}
	if !valid {
		return leaseEntry{}, ErrInvalidSignature
	}
	earliest, latest, err := legacyLeaseRange(parsed)
	if err != nil {
		return leaseEntry{}, err
	}
	if err = validateLeaseSetRange(earliest, latest, seenAt, LeaseSetMaxFutureMillis); err != nil {
		return leaseEntry{}, err
	}
	return leaseEntry{version: earliest, earliest: earliest, latest: latest, expires: latest, typeID: store.Type}, nil
}

func validateLeaseSet2Store(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) (leaseEntry, error) {
	parsed, err := foundation.NetworkDatabaseParseLeaseSet2(store.Data)
	if err != nil {
		return leaseEntry{}, err
	}
	if parsed.Hash() != store.Key {
		return leaseEntry{}, ErrStoreKeyMismatch
	}
	unpublished := parsed.Header.Flags&(leaseSetUnpublishedFlag|leaseSetBlindedFlag) != 0
	if published && unpublished {
		return leaseEntry{}, ErrLeaseSetUnpublished
	}
	hasOffline := parsed.Header.Offline.Present()
	offlineExpires := parsed.Header.Offline.Expires
	if hasOffline && uint64(offlineExpires)*1000 <= seenAt {
		return leaseEntry{}, ErrLeaseSetExpired
	}
	if parsed.Header.Expires == 0 {
		return leaseEntry{}, ErrLeaseSetExpired
	}
	publishedMillis := uint64(parsed.Header.Published) * 1000
	if publishedMillis > saturatingAdd(seenAt, LeaseSetClockFudgeMillis) {
		return leaseEntry{}, ErrLeaseSetFuture
	}
	earliest, latest, err := leaseSet2Range(parsed)
	if err != nil {
		return leaseEntry{}, err
	}
	if publishedMillis >= latest {
		return leaseEntry{}, ErrLeaseSetExpired
	}
	if err = validateLeaseSetRange(earliest, latest, seenAt, LeaseSetMaxFutureMillis); err != nil {
		return leaseEntry{}, err
	}
	headerExpires := (uint64(parsed.Header.Published) + uint64(parsed.Header.Expires)) * 1000
	if hasOffline {
		offlineExpiry := uint64(offlineExpires) * 1000
		if headerExpires > offlineExpiry {
			headerExpires = offlineExpiry
		}
	}
	expires := min(latest, headerExpires)
	if expires < latest {
		if err = validateLeaseSetRange(earliest, expires, seenAt, LeaseSetMaxFutureMillis); err != nil {
			return leaseEntry{}, err
		}
	}
	valid, err := parsed.Verify()
	if err != nil {
		return leaseEntry{}, err
	}
	if !valid {
		return leaseEntry{}, ErrInvalidSignature
	}
	return leaseEntry{version: publishedMillis, earliest: earliest, latest: latest, expires: expires, offlineExpires: offlineExpires, hasOffline: hasOffline, unpublished: unpublished, typeID: store.Type}, nil
}

func validateMetaLeaseSetStore(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) (leaseEntry, error) {
	parsed, err := foundation.NetworkDatabaseParseMetaLeaseSet(store.Data)
	if err != nil {
		return leaseEntry{}, err
	}
	if parsed.Hash() != store.Key {
		return leaseEntry{}, ErrStoreKeyMismatch
	}
	unpublished := parsed.Header.Flags&(leaseSetUnpublishedFlag|leaseSetBlindedFlag) != 0
	if published && unpublished {
		return leaseEntry{}, ErrLeaseSetUnpublished
	}
	hasOffline := parsed.Header.Offline.Present()
	offlineExpires := parsed.Header.Offline.Expires
	if hasOffline && uint64(offlineExpires)*1000 <= seenAt {
		return leaseEntry{}, ErrLeaseSetExpired
	}
	if parsed.Header.Expires == 0 {
		return leaseEntry{}, ErrLeaseSetExpired
	}
	publishedMillis := uint64(parsed.Header.Published) * 1000
	if publishedMillis > saturatingAdd(seenAt, LeaseSetClockFudgeMillis) {
		return leaseEntry{}, ErrLeaseSetFuture
	}
	earliest, latest, err := metaLeaseSetRange(parsed)
	if err != nil {
		return leaseEntry{}, err
	}
	if publishedMillis >= latest {
		return leaseEntry{}, ErrLeaseSetExpired
	}
	if err = validateLeaseSetRange(earliest, latest, seenAt, MetaLeaseSetMaxFutureMillis); err != nil {
		return leaseEntry{}, err
	}
	headerExpires := (uint64(parsed.Header.Published) + uint64(parsed.Header.Expires)) * 1000
	if hasOffline {
		offlineExpiry := uint64(offlineExpires) * 1000
		if headerExpires > offlineExpiry {
			headerExpires = offlineExpiry
		}
	}
	expires := min(latest, headerExpires)
	if expires < latest {
		if err = validateLeaseSetRange(earliest, expires, seenAt, MetaLeaseSetMaxFutureMillis); err != nil {
			return leaseEntry{}, err
		}
	}
	valid, err := parsed.Verify()
	if err != nil {
		return leaseEntry{}, err
	}
	if !valid {
		return leaseEntry{}, ErrInvalidSignature
	}
	return leaseEntry{version: publishedMillis, earliest: earliest, latest: latest, expires: expires, offlineExpires: offlineExpires, hasOffline: hasOffline, unpublished: unpublished, typeID: store.Type}, nil
}

func validateEncryptedLeaseSetStore(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) (leaseEntry, error) {
	parsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(store.Data)
	if err != nil {
		return leaseEntry{}, err
	}
	if parsed.Hash() != store.Key {
		return leaseEntry{}, ErrStoreKeyMismatch
	}
	// EncryptedLeaseSet is strictly a DHT-published outer wrapper and
	// DecryptEncryptedLeaseSet rejects non-offline outer flags unconditionally;
	// reject FLAG_UNPUBLISHED and FLAG_BLINDED across all SubDBs so an invalid
	// outer ELS2 cannot poison privateLeases.
	if parsed.Flags&(leaseSetUnpublishedFlag|leaseSetBlindedFlag) != 0 {
		return leaseEntry{}, ErrLeaseSetUnpublished
	}
	hasOffline := parsed.Offline.Present()
	offlineExpires := parsed.Offline.Expires
	if hasOffline && uint64(offlineExpires)*1000 <= seenAt {
		return leaseEntry{}, ErrLeaseSetExpired
	}
	if parsed.Expires == 0 {
		return leaseEntry{}, ErrLeaseSetExpired
	}
	publishedMillis := uint64(parsed.Published) * 1000
	if publishedMillis > saturatingAdd(seenAt, LeaseSetClockFudgeMillis) {
		return leaseEntry{}, ErrLeaseSetFuture
	}
	latest := (uint64(parsed.Published) + uint64(parsed.Expires)) * 1000
	if err = validateLeaseSetRange(latest, latest, seenAt, MetaLeaseSetMaxFutureMillis); err != nil {
		return leaseEntry{}, err
	}
	expires := latest
	if hasOffline {
		offlineLimit := uint64(offlineExpires) * 1000
		if expires > offlineLimit {
			expires = offlineLimit
		}
		if publishedMillis >= expires {
			return leaseEntry{}, ErrLeaseSetExpired
		}
		if expires < latest {
			if err = validateLeaseSetRange(expires, expires, seenAt, MetaLeaseSetMaxFutureMillis); err != nil {
				return leaseEntry{}, err
			}
		}
	}
	valid, err := parsed.Verify()
	if err != nil {
		return leaseEntry{}, err
	}
	if !valid {
		return leaseEntry{}, ErrInvalidSignature
	}
	return leaseEntry{version: publishedMillis, earliest: latest, latest: latest, expires: expires, offlineExpires: offlineExpires, hasOffline: hasOffline, typeID: store.Type}, nil
}

// isStaleLeaseVersion compares an incoming LeaseSet against an existing slot.
// Legacy LeaseSet (type 1) stores its earliest lease expiration (ms) as version,
// whereas LS2/Meta/Encrypted LeaseSets store their Published timestamp (ms) and
// truncate lease expirations to whole seconds on the wire.
// Cross-family replacements therefore compare earliest lease expirations at
// whole-second precision, preferring LS2-family entries on equal second-precision
// expirations so a replayed LS1 with nonzero milliseconds cannot downgrade LS2.
func isStaleLeaseVersion(existing leaseSlot, incomingType foundation.I2NPStoreType, version, earliest uint64) bool {
	existingLegacy := existing.typeID == foundation.I2NPStoreLeaseSet
	incomingLegacy := incomingType == foundation.I2NPStoreLeaseSet
	if existingLegacy == incomingLegacy {
		return existing.version >= version
	}
	existingSec := existing.earliest / 1000
	incomingSec := earliest / 1000
	if existingLegacy {
		return existingSec > incomingSec
	}
	return existingSec >= incomingSec
}

func legacyLeaseRange(set foundation.NetworkDatabaseLeaseSet) (uint64, uint64, error) {
	leases := set.Leases()
	earliest, latest := ^uint64(0), uint64(0)
	for {
		lease, ok, err := leases.Next()
		if err != nil {
			return 0, 0, err
		}
		if !ok {
			break
		}
		earliest = min(earliest, lease.EndDate)
		latest = max(latest, lease.EndDate)
	}
	if latest == 0 {
		return 0, 0, ErrLeaseSetExpired
	}
	return earliest, latest, nil
}

func leaseSet2Range(set foundation.NetworkDatabaseLeaseSet2) (uint64, uint64, error) {
	leases := set.Leases()
	earliest, latest := ^uint64(0), uint64(0)
	for {
		lease, ok, err := leases.Next()
		if err != nil {
			return 0, 0, err
		}
		if !ok {
			break
		}
		if set.Header.Offline.Present() && lease.EndDate > set.Header.Offline.Expires {
			return 0, 0, foundation.NetworkDatabaseErrMalformed
		}
		end := uint64(lease.EndDate) * 1000
		earliest = min(earliest, end)
		latest = max(latest, end)
	}
	if latest == 0 {
		return 0, 0, ErrLeaseSetExpired
	}
	return earliest, latest, nil
}

func metaLeaseSetRange(set foundation.NetworkDatabaseMetaLeaseSet) (uint64, uint64, error) {
	leases := set.Leases()
	earliest, latest := ^uint64(0), uint64(0)
	for {
		lease, ok, err := leases.Next()
		if err != nil {
			return 0, 0, err
		}
		if !ok {
			break
		}
		if set.Header.Offline.Present() && lease.EndDate > set.Header.Offline.Expires {
			return 0, 0, foundation.NetworkDatabaseErrMalformed
		}
		end := uint64(lease.EndDate) * 1000
		earliest = min(earliest, end)
		latest = max(latest, end)
	}
	if latest == 0 {
		return 0, 0, ErrLeaseSetExpired
	}
	return earliest, latest, nil
}

func validateLeaseSetRange(earliest, latest, now, maxFuture uint64) error {
	oldestAllowed := uint64(0)
	if now > LeaseSetMaxPastMillis {
		oldestAllowed = now - LeaseSetMaxPastMillis
	}
	currentCutoff := uint64(0)
	if now > LeaseSetClockFudgeMillis {
		currentCutoff = now - LeaseSetClockFudgeMillis
	}
	if earliest <= oldestAllowed || latest <= currentCutoff {
		return ErrLeaseSetExpired
	}
	if latest > saturatingAdd(now, LeaseSetClockFudgeMillis+maxFuture) {
		return ErrLeaseSetFuture
	}
	return nil
}

// resolveLeaseForLocked resolves client-visible LeaseSets strictly from
// localLeases and owner's isolated private SubDB. Untrusted floodfill records
// in publishedLeases and other destinations' private SubDBs are never consulted,
// preventing both floodfill-to-client and cross-destination canary LeaseSet
// tagging attacks.
//
// +checklocksread:d.leasesMu
func (d *Database) resolveLeaseForLocked(owner, key foundation.Hash) (typeID foundation.I2NPStoreType, wire []byte, expires uint64, revision uint64, ok bool) {
	if entry, exists := d.localLeases[key]; exists {
		sameOrRouter := owner == key || owner == (foundation.Hash{})
		allowCrossLocal := !entry.unpublished && d.networkID != 2 && !d.isolateCrossLocalLeases.Load()
		if sameOrRouter || allowCrossLocal {
			return entry.typeID, entry.raw, entry.expires, entry.revision, true
		}
	}
	table := &d.privateLeases
	if owner != (foundation.Hash{}) {
		table = d.privateSubDBs[owner]
	}
	if table != nil {
		if privSlot, privWire, hasPriv := table.getLocked(key); hasPriv {
			return privSlot.typeID, privWire, privSlot.expires, privSlot.revision, true
		}
	}
	return 0, nil, 0, 0, false
}

func (d *Database) leaseWireFor(owner, key foundation.Hash, wantType foundation.I2NPStoreType) ([]byte, bool) {
	d.leasesMu.RLock()
	typeID, wire, _, _, ok := d.resolveLeaseForLocked(owner, key)
	d.leasesMu.RUnlock()
	if !ok || typeID != wantType {
		return nil, false
	}
	return wire, len(wire) != 0
}

func (d *Database) hasUnexpiredLeaseFor(owner, key foundation.Hash, now uint64) bool {
	d.leasesMu.RLock()
	_, _, expires, _, ok := d.resolveLeaseForLocked(owner, key)
	d.leasesMu.RUnlock()
	return ok && expires > now
}

func (d *Database) hasUnexpiredLease(key foundation.Hash, now uint64) bool {
	return d.hasUnexpiredLeaseFor(foundation.Hash{}, key, now)
}

// LeaseSet returns the newest legacy LeaseSet for key in the default SubDB.
func (d *Database) LeaseSet(key foundation.Hash) (foundation.NetworkDatabaseLeaseSet, bool) {
	return d.LeaseSetFor(foundation.Hash{}, key)
}

// LeaseSetFor returns the newest legacy LeaseSet visible to owner.
func (d *Database) LeaseSetFor(owner, key foundation.Hash) (foundation.NetworkDatabaseLeaseSet, bool) {
	wire, ok := d.leaseWireFor(owner, key, foundation.I2NPStoreLeaseSet)
	if !ok {
		return foundation.NetworkDatabaseLeaseSet{}, false
	}
	parsed, err := foundation.NetworkDatabaseParseLeaseSet(wire)
	return parsed, err == nil
}

// LeaseSet2 returns the newest LS2 for key in the default SubDB.
func (d *Database) LeaseSet2(key foundation.Hash) (foundation.NetworkDatabaseLeaseSet2, bool) {
	return d.LeaseSet2For(foundation.Hash{}, key)
}

// LeaseSet2For returns the newest LS2 visible to owner.
func (d *Database) LeaseSet2For(owner, key foundation.Hash) (foundation.NetworkDatabaseLeaseSet2, bool) {
	wire, ok := d.leaseWireFor(owner, key, foundation.I2NPStoreLeaseSet2)
	if !ok {
		return foundation.NetworkDatabaseLeaseSet2{}, false
	}
	parsed, err := foundation.NetworkDatabaseParseLeaseSet2(wire)
	return parsed, err == nil
}

// MetaLeaseSet returns the newest meta LeaseSet for key in the default SubDB.
func (d *Database) MetaLeaseSet(key foundation.Hash) (foundation.NetworkDatabaseMetaLeaseSet, bool) {
	return d.MetaLeaseSetFor(foundation.Hash{}, key)
}

// MetaLeaseSetFor returns the newest meta LeaseSet visible to owner.
func (d *Database) MetaLeaseSetFor(owner, key foundation.Hash) (foundation.NetworkDatabaseMetaLeaseSet, bool) {
	wire, ok := d.leaseWireFor(owner, key, foundation.I2NPStoreMetaLeaseSet)
	if !ok {
		return foundation.NetworkDatabaseMetaLeaseSet{}, false
	}
	parsed, err := foundation.NetworkDatabaseParseMetaLeaseSet(wire)
	return parsed, err == nil
}

// EncryptedLeaseSet returns the newest encrypted LeaseSet for key in the default SubDB.
func (d *Database) EncryptedLeaseSet(key foundation.Hash) (foundation.NetworkDatabaseEncryptedLeaseSet, bool) {
	return d.EncryptedLeaseSetFor(foundation.Hash{}, key)
}

// EncryptedLeaseSetFor returns the newest encrypted LeaseSet visible to owner.
func (d *Database) EncryptedLeaseSetFor(owner, key foundation.Hash) (foundation.NetworkDatabaseEncryptedLeaseSet, bool) {
	wire, ok := d.leaseWireFor(owner, key, foundation.I2NPStoreEncryptedLeaseSet)
	if !ok {
		return foundation.NetworkDatabaseEncryptedLeaseSet{}, false
	}
	parsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(wire)
	return parsed, err == nil
}

func (t *leaseTable) slotLocked(key foundation.Hash) (*leaseSlot, bool) {
	slot, ok := t.leases[key]
	if !ok {
		return nil, false
	}
	return &t.leaseSlots[slot], true
}

func (t *leaseTable) getLocked(key foundation.Hash) (*leaseSlot, []byte, bool) {
	slot, ok := t.leases[key]
	if !ok {
		return nil, nil, false
	}
	return &t.leaseSlots[slot], t.leaseWires[slot], true
}

func (t *leaseTable) unlinkOrderLocked(slot int32) {
	s := &t.leaseSlots[slot]
	if s.prev != invalidLeaseSlot {
		t.leaseSlots[s.prev].next = s.next
	} else {
		t.leaseHead = s.next
	}
	if s.next != invalidLeaseSlot {
		t.leaseSlots[s.next].prev = s.prev
	} else {
		t.leaseTail = s.prev
	}
	s.prev = invalidLeaseSlot
	s.next = invalidLeaseSlot
}

func (t *leaseTable) pushBackOrderLocked(slot int32) {
	s := &t.leaseSlots[slot]
	s.prev = t.leaseTail
	s.next = invalidLeaseSlot
	if t.leaseTail != invalidLeaseSlot {
		t.leaseSlots[t.leaseTail].next = slot
	} else {
		t.leaseHead = slot
	}
	t.leaseTail = slot
}

func (t *leaseTable) moveToBackOrderLocked(slot int32) {
	if t.leaseTail == slot {
		return
	}
	t.unlinkOrderLocked(slot)
	t.pushBackOrderLocked(slot)
}

func (t *leaseTable) storeLocked(key foundation.Hash, entry leaseEntry, rev uint64) {
	var flags uint8
	if entry.hasOffline {
		flags |= leaseFlagHasOffline
	}
	if slot, exists := t.leases[key]; exists {
		s := &t.leaseSlots[slot]
		t.totalBytes += len(entry.raw) - len(t.leaseWires[slot])
		s.revision = rev
		s.version = entry.version
		s.earliest = entry.earliest
		s.latest = entry.latest
		s.expires = entry.expires
		s.offlineExpires = entry.offlineExpires
		s.typeID = entry.typeID
		s.flags = flags
		t.leaseWires[slot] = entry.raw
		t.moveToBackOrderLocked(int32(slot))
		t.upsertExpiryLocked(slot, entry.expires)
		for t.maxBytes > 0 && t.totalBytes > t.maxBytes && t.leaseHead != invalidLeaseSlot && t.leaseHead != int32(slot) {
			t.removeSlotLocked(uint32(t.leaseHead))
		}
		return
	}
	for t.leaseHead != invalidLeaseSlot && t.needsEvictionLocked(len(entry.raw)) {
		t.removeSlotLocked(uint32(t.leaseHead))
	}
	if t.leases == nil {
		t.leases = make(map[foundation.Hash]uint32)
	}
	var slot uint32
	if n := len(t.leaseFree); n > 0 {
		slot = t.leaseFree[n-1]
		t.leaseFree = t.leaseFree[:n-1]
		t.leaseSlots[slot] = leaseSlot{
			key:            key,
			revision:       rev,
			version:        entry.version,
			earliest:       entry.earliest,
			latest:         entry.latest,
			expires:        entry.expires,
			offlineExpires: entry.offlineExpires,
			prev:           invalidLeaseSlot,
			next:           invalidLeaseSlot,
			heapIdx:        invalidLeaseSlot,
			typeID:         entry.typeID,
			flags:          flags,
		}
		t.leaseWires[slot] = entry.raw
	} else {
		slot = uint32(len(t.leaseSlots))
		t.leaseSlots = append(t.leaseSlots, leaseSlot{
			key:            key,
			revision:       rev,
			version:        entry.version,
			earliest:       entry.earliest,
			latest:         entry.latest,
			expires:        entry.expires,
			offlineExpires: entry.offlineExpires,
			prev:           invalidLeaseSlot,
			next:           invalidLeaseSlot,
			heapIdx:        invalidLeaseSlot,
			typeID:         entry.typeID,
			flags:          flags,
		})
		t.leaseWires = append(t.leaseWires, entry.raw)
	}
	t.totalBytes += len(entry.raw)
	t.leases[key] = slot
	t.pushBackOrderLocked(int32(slot))
	t.upsertExpiryLocked(slot, entry.expires)
}

func (t *leaseTable) needsEvictionLocked(incomingBytes int) bool {
	if len(t.leases) >= t.maxLeases {
		return true
	}
	return t.maxBytes > 0 && t.totalBytes+incomingBytes > t.maxBytes
}

// LeaseSetRevision returns the DB-wide monotonic revision assigned when key's
// current LeaseSet entry in the default SubDB was stored, or 0 if uncached.
//
// +checklocksexclude:d.leasesMu
func (d *Database) LeaseSetRevision(key foundation.Hash) uint64 {
	return d.LeaseSetRevisionFor(foundation.Hash{}, key)
}

// LeaseSetRevisionFor returns the DB-wide monotonic revision assigned when
// key's current LeaseSet entry visible to owner was stored, or 0 if uncached.
//
// +checklocksexclude:d.leasesMu
func (d *Database) LeaseSetRevisionFor(owner, key foundation.Hash) uint64 {
	if d == nil {
		return 0
	}
	d.leasesMu.RLock()
	_, _, _, rev, ok := d.resolveLeaseForLocked(owner, key)
	d.leasesMu.RUnlock()
	if !ok {
		return 0
	}
	return rev
}

func (t *leaseTable) removeSlotLocked(slot uint32) {
	s := &t.leaseSlots[slot]
	delete(t.leases, s.key)
	t.unlinkOrderLocked(int32(slot))
	if s.heapIdx != invalidLeaseSlot {
		t.removeExpiryLocked(int(s.heapIdx))
	}
	t.totalBytes -= len(t.leaseWires[slot])
	t.leaseWires[slot] = nil
	t.leaseSlots[slot] = leaseSlot{
		prev:    invalidLeaseSlot,
		next:    invalidLeaseSlot,
		heapIdx: invalidLeaseSlot,
	}
	t.leaseFree = append(t.leaseFree, slot)
}

func (t *leaseTable) upsertExpiryLocked(slot uint32, expires uint64) {
	if index := t.leaseSlots[slot].heapIdx; index != invalidLeaseSlot {
		t.leaseExpiries[index].expires = expires
		t.fixExpiryLocked(int(index))
		return
	}
	index := len(t.leaseExpiries)
	t.leaseExpiries = append(t.leaseExpiries, leaseExpiry{expires: expires, slot: slot})
	t.leaseSlots[slot].heapIdx = int32(index)
	for index > 0 {
		parent := (index - 1) / 2
		if !t.lessExpiryLocked(index, parent) {
			break
		}
		t.swapExpiryLocked(index, parent)
		index = parent
	}
}

func (t *leaseTable) removeExpiryLocked(index int) {
	removedSlot := t.leaseExpiries[index].slot
	t.leaseSlots[removedSlot].heapIdx = invalidLeaseSlot
	last := len(t.leaseExpiries) - 1
	if index != last {
		moved := t.leaseExpiries[last]
		t.leaseExpiries[index] = moved
		t.leaseSlots[moved.slot].heapIdx = int32(index)
	}
	t.leaseExpiries[last] = leaseExpiry{}
	t.leaseExpiries = t.leaseExpiries[:last]
	if index < len(t.leaseExpiries) {
		t.fixExpiryLocked(index)
	}
}

func (t *leaseTable) fixExpiryLocked(index int) {
	for index > 0 {
		parent := (index - 1) / 2
		if !t.lessExpiryLocked(index, parent) {
			break
		}
		t.swapExpiryLocked(index, parent)
		index = parent
	}
	for {
		left := 2*index + 1
		if left >= len(t.leaseExpiries) {
			return
		}
		child := left
		if right := left + 1; right < len(t.leaseExpiries) && t.lessExpiryLocked(right, left) {
			child = right
		}
		if !t.lessExpiryLocked(child, index) {
			return
		}
		t.swapExpiryLocked(index, child)
		index = child
	}
}

func (t *leaseTable) lessExpiryLocked(left, right int) bool {
	leftExpiry := t.leaseExpiries[left].expires
	rightExpiry := t.leaseExpiries[right].expires
	if leftExpiry == 0 {
		return false
	}
	if rightExpiry == 0 {
		return true
	}
	if leftExpiry == rightExpiry {
		return bytes.Compare(t.leaseSlots[t.leaseExpiries[left].slot].key[:], t.leaseSlots[t.leaseExpiries[right].slot].key[:]) < 0
	}
	return leftExpiry < rightExpiry
}

func (t *leaseTable) swapExpiryLocked(left, right int) {
	t.leaseExpiries[left], t.leaseExpiries[right] = t.leaseExpiries[right], t.leaseExpiries[left]
	t.leaseSlots[t.leaseExpiries[left].slot].heapIdx = int32(left)
	t.leaseSlots[t.leaseExpiries[right].slot].heapIdx = int32(right)
}

func (t *leaseTable) expireLocked(nowMillis uint64) int {
	removed := 0
	for len(t.leaseExpiries) != 0 {
		oldest := t.leaseExpiries[0]
		if oldest.expires == 0 || oldest.expires >= nowMillis {
			break
		}
		t.removeSlotLocked(oldest.slot)
		removed++
	}
	return removed
}

// ExpireLeases removes stored lease entries that have passed their expiration
// time and prunes inactive localLastPublished high-water marks once safely
// older than the clock-fudge window.
func (d *Database) ExpireLeases(nowMillis uint64) int {
	d.leasesMu.Lock()
	defer d.leasesMu.Unlock()
	removed := d.publishedLeases.expireLocked(nowMillis)
	removed += d.privateLeases.expireLocked(nowMillis)
	for owner, sub := range d.privateSubDBs {
		removed += sub.expireLocked(nowMillis)
		if len(sub.leases) == 0 {
			delete(d.privateSubDBs, owner)
		}
	}
	for key, entry := range d.localLeases {
		if entry.expires != 0 && entry.expires < nowMillis {
			delete(d.localLeases, key)
			removed++
		}
	}
	nowSec := nowMillis / 1000
	fudgeSec := LeaseSetClockFudgeMillis / 1000
	for key, sec := range d.localLastPublished {
		if _, active := d.localLeases[key]; !active && nowSec > sec && nowSec-sec > fudgeSec {
			delete(d.localLastPublished, key)
		}
	}
	return removed
}

func (d *Database) inflateRouterInfo(compressed []byte) ([]byte, *pool.Lease, error) {
	input := bytes.NewReader(compressed)
	value := d.gzipPool.Get()
	var reader *gzip.Reader
	var err error
	if value == nil {
		reader, err = gzip.NewReader(input)
	} else {
		reader = value.(*gzip.Reader)
		err = reader.Reset(input)
	}
	if err != nil {
		return nil, nil, err
	}
	reader.Multistream(false)
	// Read one sentinel byte beyond Java I2P's protocol maximum. This accepts
	// an exact 4 KiB RouterInfo while rejecting a gzip bomb before it can
	// allocate or retain a larger object.
	lease, ok := pool.AcquireLease(foundation.NetworkDatabaseMaxRouterInfoBytes + 1)
	if !ok {
		return nil, nil, ErrRouterInfoTooLarge
	}
	output, _ := lease.Bytes(foundation.NetworkDatabaseMaxRouterInfoBytes + 1)
	used := 0
	for {
		n, readErr := reader.Read(output[used:])
		used += n
		if used > foundation.NetworkDatabaseMaxRouterInfoBytes {
			reader.Close()
			d.gzipPool.Put(reader)
			lease.Release()
			return nil, nil, ErrRouterInfoTooLarge
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			reader.Close()
			d.gzipPool.Put(reader)
			lease.Release()
			return nil, nil, readErr
		}
		if n == 0 {
			reader.Close()
			d.gzipPool.Put(reader)
			lease.Release()
			return nil, nil, io.ErrNoProgress
		}
	}
	if err = reader.Close(); err != nil {
		d.gzipPool.Put(reader)
		lease.Release()
		return nil, nil, err
	}
	d.gzipPool.Put(reader)
	return output[:used], lease, nil
}
