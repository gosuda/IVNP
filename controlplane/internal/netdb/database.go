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
	ErrRouterInfoNetworkMismatch = errors.New("netdb: RouterInfo netId does not match the database network")
)

const (
	invalidLeaseSlot int32 = -1

	leaseFlagPublished  uint8 = 1 << 0
	leaseFlagHasOffline uint8 = 1 << 1
)

type leaseEntry struct {
	raw            []byte
	version        uint64
	earliest       uint64
	latest         uint64
	expires        uint64
	offlineExpires uint32
	typeID         foundation.I2NPStoreType
	published      bool
	hasOffline     bool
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

// Database stores verified RouterInfos and LeaseSets with memory bounds and TTL expiration.
//
// Lock hierarchy: routers.mu (Table.mu) and leasesMu are disjoint leaf locks;
// neither lock may be held while acquiring the other.
type Database struct {
	routers  *Table
	leasesMu sync.RWMutex
	// +checklocks:leasesMu
	leases map[foundation.Hash]uint32
	// +checklocks:leasesMu
	leaseSlots []leaseSlot
	// +checklocks:leasesMu
	leaseWires [][]byte
	// +checklocks:leasesMu
	leaseFree []uint32
	// +checklocks:leasesMu
	leaseExpiries []leaseExpiry
	// leaseHead and leaseTail form an intrusive doubly-linked list ordered from
	// least to most recently stored. A full cache evicts leaseHead, so an
	// attacker-chosen expiry cannot make an entry outlive honest ones.
	//
	// +checklocks:leasesMu
	leaseHead int32
	// +checklocks:leasesMu
	leaseTail int32
	// +checklocks:leasesMu
	maxLeases int
	// +checklocks:leasesMu
	nextLeaseRev uint64
	networkID    uint32
	gzipPool     sync.Pool
	metrics      atomic.Pointer[observability.Registry]
}

func NewDatabase(local foundation.Hash, bucketCapacity int) *Database {
	return NewDatabaseForNetwork(local, bucketCapacity, 0)
}

// NewDatabaseForNetwork scopes the database to one netId: admitted RouterInfos
// must declare that netId (absent netId means the public I2P value 2). A zero
// networkID disables the check for tests and single-network callers.
func NewDatabaseForNetwork(local foundation.Hash, bucketCapacity int, networkID uint32) *Database {
	return &Database{
		routers:   NewTable(local, bucketCapacity),
		leaseHead: invalidLeaseSlot,
		leaseTail: invalidLeaseSlot,
		maxLeases: 4096,
		networkID: networkID,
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
// published state. An unpublished (private) store answers this router's own
// lookup, so a RouterInfo in it is retained as trusted; a published store was
// pushed by a peer and its RouterInfo is retained as untrusted.
func (d *Database) HandleDatabaseStoreAsPublished(store foundation.I2NPDatabaseStoreMessage, _ bool, seenAt uint64, published bool) error {
	var err error
	switch store.Type {
	case foundation.I2NPStoreRouterInfo:
		err = d.storeRouterInfo(store, seenAt, routerTrust(!published))
	case foundation.I2NPStoreLeaseSet:
		err = d.storeLeaseSet(store, seenAt, published)
	case foundation.I2NPStoreLeaseSet2:
		err = d.storeLeaseSet2(store, seenAt, published)
	case foundation.I2NPStoreMetaLeaseSet:
		err = d.storeMetaLeaseSet(store, seenAt, published)
	case foundation.I2NPStoreEncryptedLeaseSet:
		err = d.storeEncryptedLeaseSet(store, seenAt, published)
	default:
		err = ErrStoreUnsupported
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

// StoreMatchesCurrent reports whether the store matches the newest version already in the database.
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
	slot, ok := d.leases[store.Key]
	if !ok || d.leaseSlots[slot].typeID != store.Type {
		d.leasesMu.RUnlock()
		return false
	}
	wire := d.leaseWires[slot]
	d.leasesMu.RUnlock()
	return bytes.Equal(wire, store.Data)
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
	if typeID == foundation.I2NPStoreMetaLeaseSet {
		return MetaLeaseSetMaxFutureMillis
	}
	return LeaseSetMaxFutureMillis
}

func isIdenticalActiveLeaseSlot(s *leaseSlot, wire []byte, store foundation.I2NPDatabaseStoreMessage, seenAt uint64) bool {
	if s.typeID != store.Type || s.expires <= seenAt {
		return false
	}
	if s.flags&leaseFlagHasOffline != 0 && uint64(s.offlineExpires)*1000 < seenAt {
		return false
	}
	if validateLeaseSetRange(s.earliest, s.latest, seenAt, leaseSetMaxFutureMillis(s.typeID)) != nil {
		return false
	}
	return bytes.Equal(wire, store.Data)
}

// hasIdenticalActiveLease reports whether d already holds a non-expired,
// previously verified LeaseSet with the exact same key, store type, and wire
// bytes. Byte equality against an admitted entry avoids redundant Ed25519
// verification on repeated datagram/garlic LeaseSet deliveries while preserving
// expiry and type checks.
func (d *Database) hasIdenticalActiveLease(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) bool {
	d.leasesMu.RLock()
	slot, exists := d.leases[store.Key]
	if !exists {
		d.leasesMu.RUnlock()
		return false
	}
	s := &d.leaseSlots[slot]
	match := isIdenticalActiveLeaseSlot(s, d.leaseWires[slot], store, seenAt)
	needsPublishFlag := match && published && s.flags&leaseFlagPublished == 0
	d.leasesMu.RUnlock()
	if !match {
		return false
	}
	if !needsPublishFlag {
		return true
	}
	d.leasesMu.Lock()
	defer d.leasesMu.Unlock()
	slot, exists = d.leases[store.Key]
	if !exists {
		return false
	}
	s = &d.leaseSlots[slot]
	if !isIdenticalActiveLeaseSlot(s, d.leaseWires[slot], store, seenAt) {
		return false
	}
	s.flags |= leaseFlagPublished
	return true
}

func (d *Database) storeLeaseSet(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) error {
	if d.hasIdenticalActiveLease(store, seenAt, published) {
		return nil
	}
	parsed, err := foundation.NetworkDatabaseParseLeaseSet(store.Data)
	if err != nil {
		return err
	}
	if parsed.Hash() != store.Key {
		return ErrStoreKeyMismatch
	}
	valid, err := parsed.Verify()
	if err != nil {
		return err
	}
	if !valid {
		return ErrInvalidSignature
	}
	earliest, latest, err := legacyLeaseRange(parsed)
	if err != nil {
		return err
	}
	if err = validateLeaseSetRange(earliest, latest, seenAt, LeaseSetMaxFutureMillis); err != nil {
		return err
	}
	d.leasesMu.Lock()
	defer d.leasesMu.Unlock()
	if slot, exists := d.leases[store.Key]; exists && isStaleLeaseVersion(d.leaseSlots[slot], store.Type, earliest, earliest) {
		if published {
			d.leaseSlots[slot].flags |= leaseFlagPublished
		}
		return nil
	}
	owned := append([]byte(nil), store.Data...)
	d.storeLeaseEntry(store.Key, leaseEntry{raw: owned, version: earliest, earliest: earliest, latest: latest, expires: latest, published: published, typeID: store.Type})
	return nil
}

func (d *Database) storeLeaseSet2(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) error {
	if d.hasIdenticalActiveLease(store, seenAt, published) {
		return nil
	}
	parsed, err := foundation.NetworkDatabaseParseLeaseSet2(store.Data)
	if err != nil {
		return err
	}
	if parsed.Hash() != store.Key {
		return ErrStoreKeyMismatch
	}
	hasOffline := parsed.Header.Offline.Present()
	offlineExpires := parsed.Header.Offline.Expires
	if hasOffline && uint64(offlineExpires)*1000 < seenAt {
		return ErrLeaseSetExpired
	}
	valid, err := parsed.Verify()
	if err != nil {
		return err
	}
	if !valid {
		return ErrInvalidSignature
	}
	earliest, latest, err := leaseSet2Range(parsed)
	if err != nil {
		return err
	}
	if err = validateLeaseSetRange(earliest, latest, seenAt, LeaseSetMaxFutureMillis); err != nil {
		return err
	}
	version := uint64(parsed.Header.Published) * 1000
	expires := min((uint64(parsed.Header.Published)+uint64(parsed.Header.Expires))*1000, latest)
	if hasOffline {
		offlineExpiry := uint64(offlineExpires) * 1000
		if expires > offlineExpiry {
			expires = offlineExpiry
		}
	}
	d.leasesMu.Lock()
	defer d.leasesMu.Unlock()
	if slot, exists := d.leases[store.Key]; exists && isStaleLeaseVersion(d.leaseSlots[slot], store.Type, version, earliest) {
		if published {
			d.leaseSlots[slot].flags |= leaseFlagPublished
		}
		return nil
	}
	owned := append([]byte(nil), store.Data...)
	d.storeLeaseEntry(store.Key, leaseEntry{raw: owned, version: version, earliest: earliest, latest: latest, expires: expires, offlineExpires: offlineExpires, hasOffline: hasOffline, published: published, typeID: store.Type})
	return nil
}

func (d *Database) storeMetaLeaseSet(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) error {
	if d.hasIdenticalActiveLease(store, seenAt, published) {
		return nil
	}
	parsed, err := foundation.NetworkDatabaseParseMetaLeaseSet(store.Data)
	if err != nil {
		return err
	}
	if parsed.Hash() != store.Key {
		return ErrStoreKeyMismatch
	}
	hasOffline := parsed.Header.Offline.Present()
	offlineExpires := parsed.Header.Offline.Expires
	if hasOffline && uint64(offlineExpires)*1000 < seenAt {
		return ErrLeaseSetExpired
	}
	valid, err := parsed.Verify()
	if err != nil {
		return err
	}
	if !valid {
		return ErrInvalidSignature
	}
	earliest, latest, err := metaLeaseSetRange(parsed)
	if err != nil {
		return err
	}
	headerExpires := (uint64(parsed.Header.Published) + uint64(parsed.Header.Expires)) * 1000
	if hasOffline {
		offlineExpiry := uint64(offlineExpires) * 1000
		if headerExpires > offlineExpiry {
			headerExpires = offlineExpiry
		}
	}
	if headerExpires < latest {
		latest = headerExpires
	}
	if err = validateLeaseSetRange(earliest, latest, seenAt, MetaLeaseSetMaxFutureMillis); err != nil {
		return err
	}
	version := uint64(parsed.Header.Published) * 1000
	d.leasesMu.Lock()
	defer d.leasesMu.Unlock()
	if slot, exists := d.leases[store.Key]; exists && isStaleLeaseVersion(d.leaseSlots[slot], store.Type, version, earliest) {
		if published {
			d.leaseSlots[slot].flags |= leaseFlagPublished
		}
		return nil
	}
	owned := append([]byte(nil), store.Data...)
	d.storeLeaseEntry(store.Key, leaseEntry{raw: owned, version: version, earliest: earliest, latest: latest, expires: headerExpires, offlineExpires: offlineExpires, hasOffline: hasOffline, published: published, typeID: store.Type})
	return nil
}

func (d *Database) storeEncryptedLeaseSet(store foundation.I2NPDatabaseStoreMessage, seenAt uint64, published bool) error {
	if d.hasIdenticalActiveLease(store, seenAt, published) {
		return nil
	}
	parsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(store.Data)
	if err != nil {
		return err
	}
	hasOffline := parsed.Offline.Present()
	offlineExpires := parsed.Offline.Expires
	if hasOffline && uint64(offlineExpires)*1000 < seenAt {
		return ErrLeaseSetExpired
	}
	earliest := uint64(parsed.Published) * 1000
	latest := (uint64(parsed.Published) + uint64(parsed.Expires)) * 1000
	if hasOffline {
		offlineLimit := uint64(offlineExpires) * 1000
		if latest > offlineLimit {
			latest = offlineLimit
		}
	}
	if err = validateLeaseSetRange(earliest, latest, seenAt, LeaseSetMaxFutureMillis); err != nil {
		return err
	}
	if parsed.Hash() != store.Key {
		return ErrStoreKeyMismatch
	}
	valid, err := parsed.Verify()
	if err != nil {
		return err
	}
	if !valid {
		return ErrInvalidSignature
	}
	version := uint64(parsed.Published) * 1000
	d.leasesMu.Lock()
	defer d.leasesMu.Unlock()
	if slot, exists := d.leases[store.Key]; exists && isStaleLeaseVersion(d.leaseSlots[slot], store.Type, version, earliest) {
		if published {
			d.leaseSlots[slot].flags |= leaseFlagPublished
		}
		return nil
	}
	owned := append([]byte(nil), store.Data...)
	d.storeLeaseEntry(store.Key, leaseEntry{raw: owned, version: version, earliest: earliest, latest: latest, expires: latest, offlineExpires: offlineExpires, hasOffline: hasOffline, published: published, typeID: store.Type})
	return nil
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

func (d *Database) leaseWire(key foundation.Hash, wantType foundation.I2NPStoreType) ([]byte, bool) {
	d.leasesMu.RLock()
	slot, ok := d.leases[key]
	if !ok || d.leaseSlots[slot].typeID != wantType {
		d.leasesMu.RUnlock()
		return nil, false
	}
	wire := d.leaseWires[slot]
	d.leasesMu.RUnlock()
	return wire, len(wire) != 0
}

func (d *Database) hasUnexpiredLease(key foundation.Hash, now uint64) bool {
	d.leasesMu.RLock()
	slot, ok := d.leases[key]
	unexpired := ok && d.leaseSlots[slot].expires > now
	d.leasesMu.RUnlock()
	return unexpired
}

// LeaseSet returns the newest legacy LeaseSet for key, when one is stored.
func (d *Database) LeaseSet(key foundation.Hash) (foundation.NetworkDatabaseLeaseSet, bool) {
	wire, ok := d.leaseWire(key, foundation.I2NPStoreLeaseSet)
	if !ok {
		return foundation.NetworkDatabaseLeaseSet{}, false
	}
	parsed, err := foundation.NetworkDatabaseParseLeaseSet(wire)
	return parsed, err == nil
}

// LeaseSet2 returns the newest LS2 for key, when one is stored.
func (d *Database) LeaseSet2(key foundation.Hash) (foundation.NetworkDatabaseLeaseSet2, bool) {
	wire, ok := d.leaseWire(key, foundation.I2NPStoreLeaseSet2)
	if !ok {
		return foundation.NetworkDatabaseLeaseSet2{}, false
	}
	parsed, err := foundation.NetworkDatabaseParseLeaseSet2(wire)
	return parsed, err == nil
}

// MetaLeaseSet returns the newest meta LeaseSet for key, when one is stored.
func (d *Database) MetaLeaseSet(key foundation.Hash) (foundation.NetworkDatabaseMetaLeaseSet, bool) {
	wire, ok := d.leaseWire(key, foundation.I2NPStoreMetaLeaseSet)
	if !ok {
		return foundation.NetworkDatabaseMetaLeaseSet{}, false
	}
	parsed, err := foundation.NetworkDatabaseParseMetaLeaseSet(wire)
	return parsed, err == nil
}

// EncryptedLeaseSet returns the newest encrypted LeaseSet for key.
func (d *Database) EncryptedLeaseSet(key foundation.Hash) (foundation.NetworkDatabaseEncryptedLeaseSet, bool) {
	wire, ok := d.leaseWire(key, foundation.I2NPStoreEncryptedLeaseSet)
	if !ok {
		return foundation.NetworkDatabaseEncryptedLeaseSet{}, false
	}
	parsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(wire)
	return parsed, err == nil
}

// +checklocks:d.leasesMu
func (d *Database) unlinkLeaseOrderLocked(slot int32) {
	s := &d.leaseSlots[slot]
	if s.prev != invalidLeaseSlot {
		d.leaseSlots[s.prev].next = s.next
	} else {
		d.leaseHead = s.next
	}
	if s.next != invalidLeaseSlot {
		d.leaseSlots[s.next].prev = s.prev
	} else {
		d.leaseTail = s.prev
	}
	s.prev = invalidLeaseSlot
	s.next = invalidLeaseSlot
}

// +checklocks:d.leasesMu
func (d *Database) pushBackLeaseOrderLocked(slot int32) {
	s := &d.leaseSlots[slot]
	s.prev = d.leaseTail
	s.next = invalidLeaseSlot
	if d.leaseTail != invalidLeaseSlot {
		d.leaseSlots[d.leaseTail].next = slot
	} else {
		d.leaseHead = slot
	}
	d.leaseTail = slot
}

// +checklocks:d.leasesMu
func (d *Database) moveToBackLeaseOrderLocked(slot int32) {
	if d.leaseTail == slot {
		return
	}
	d.unlinkLeaseOrderLocked(slot)
	d.pushBackLeaseOrderLocked(slot)
}

// +checklocks:d.leasesMu
// +checklocksexclude:d.routers.mu
func (d *Database) storeLeaseEntry(key foundation.Hash, entry leaseEntry) {
	var flags uint8
	if entry.published {
		flags |= leaseFlagPublished
	}
	if entry.hasOffline {
		flags |= leaseFlagHasOffline
	}
	if slot, exists := d.leases[key]; exists {
		d.nextLeaseRev++
		s := &d.leaseSlots[slot]
		s.revision = d.nextLeaseRev
		s.version = entry.version
		s.earliest = entry.earliest
		s.latest = entry.latest
		s.expires = entry.expires
		s.offlineExpires = entry.offlineExpires
		s.typeID = entry.typeID
		s.flags = flags
		d.leaseWires[slot] = entry.raw
		d.moveToBackLeaseOrderLocked(int32(slot))
		d.upsertLeaseExpiryLocked(slot, entry.expires)
		return
	}
	if len(d.leases) >= d.maxLeases && d.leaseHead != invalidLeaseSlot {
		d.removeLeaseSlotLocked(uint32(d.leaseHead))
	}
	if d.leases == nil {
		d.leases = make(map[foundation.Hash]uint32)
	}
	d.nextLeaseRev++
	rev := d.nextLeaseRev
	var slot uint32
	if n := len(d.leaseFree); n > 0 {
		slot = d.leaseFree[n-1]
		d.leaseFree = d.leaseFree[:n-1]
		d.leaseSlots[slot] = leaseSlot{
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
		d.leaseWires[slot] = entry.raw
	} else {
		slot = uint32(len(d.leaseSlots))
		d.leaseSlots = append(d.leaseSlots, leaseSlot{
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
		d.leaseWires = append(d.leaseWires, entry.raw)
	}
	d.leases[key] = slot
	d.pushBackLeaseOrderLocked(int32(slot))
	d.upsertLeaseExpiryLocked(slot, entry.expires)
}

// LeaseSetRevision returns the DB-wide monotonic revision assigned when key's
// current LeaseSet entry (LS1, LS2, MetaLS, or ELS2) was stored, or 0 if no
// entry is currently cached for key.
//
// +checklocksexclude:d.leasesMu
func (d *Database) LeaseSetRevision(key foundation.Hash) uint64 {
	if d == nil {
		return 0
	}
	d.leasesMu.RLock()
	defer d.leasesMu.RUnlock()
	slot, exists := d.leases[key]
	if !exists {
		return 0
	}
	return d.leaseSlots[slot].revision
}

// +checklocks:d.leasesMu
func (d *Database) removeLeaseSlotLocked(slot uint32) {
	s := &d.leaseSlots[slot]
	delete(d.leases, s.key)
	d.unlinkLeaseOrderLocked(int32(slot))
	if s.heapIdx != invalidLeaseSlot {
		d.removeLeaseExpiryLocked(int(s.heapIdx))
	}
	d.leaseWires[slot] = nil
	d.leaseSlots[slot] = leaseSlot{
		prev:    invalidLeaseSlot,
		next:    invalidLeaseSlot,
		heapIdx: invalidLeaseSlot,
	}
	d.leaseFree = append(d.leaseFree, slot)
}

// +checklocks:d.leasesMu
func (d *Database) upsertLeaseExpiryLocked(slot uint32, expires uint64) {
	if index := d.leaseSlots[slot].heapIdx; index != invalidLeaseSlot {
		d.leaseExpiries[index].expires = expires
		d.fixLeaseExpiryLocked(int(index))
		return
	}
	index := len(d.leaseExpiries)
	d.leaseExpiries = append(d.leaseExpiries, leaseExpiry{expires: expires, slot: slot})
	d.leaseSlots[slot].heapIdx = int32(index)
	for index > 0 {
		parent := (index - 1) / 2
		if !d.lessLeaseExpiryLocked(index, parent) {
			break
		}
		d.swapLeaseExpiryLocked(index, parent)
		index = parent
	}
}

// +checklocks:d.leasesMu
func (d *Database) removeLeaseExpiryLocked(index int) {
	removedSlot := d.leaseExpiries[index].slot
	d.leaseSlots[removedSlot].heapIdx = invalidLeaseSlot
	last := len(d.leaseExpiries) - 1
	if index != last {
		moved := d.leaseExpiries[last]
		d.leaseExpiries[index] = moved
		d.leaseSlots[moved.slot].heapIdx = int32(index)
	}
	d.leaseExpiries[last] = leaseExpiry{}
	d.leaseExpiries = d.leaseExpiries[:last]
	if index < len(d.leaseExpiries) {
		d.fixLeaseExpiryLocked(index)
	}
}

// +checklocks:d.leasesMu
func (d *Database) fixLeaseExpiryLocked(index int) {
	for index > 0 {
		parent := (index - 1) / 2
		if !d.lessLeaseExpiryLocked(index, parent) {
			break
		}
		d.swapLeaseExpiryLocked(index, parent)
		index = parent
	}
	for {
		left := 2*index + 1
		if left >= len(d.leaseExpiries) {
			return
		}
		child := left
		if right := left + 1; right < len(d.leaseExpiries) && d.lessLeaseExpiryLocked(right, left) {
			child = right
		}
		if !d.lessLeaseExpiryLocked(child, index) {
			return
		}
		d.swapLeaseExpiryLocked(index, child)
		index = child
	}
}

// +checklocksread:d.leasesMu
func (d *Database) lessLeaseExpiryLocked(left, right int) bool {
	leftExpiry := d.leaseExpiries[left].expires
	rightExpiry := d.leaseExpiries[right].expires
	if leftExpiry == 0 {
		return false
	}
	if rightExpiry == 0 {
		return true
	}
	if leftExpiry == rightExpiry {
		return bytes.Compare(d.leaseSlots[d.leaseExpiries[left].slot].key[:], d.leaseSlots[d.leaseExpiries[right].slot].key[:]) < 0
	}
	return leftExpiry < rightExpiry
}

// +checklocks:d.leasesMu
func (d *Database) swapLeaseExpiryLocked(left, right int) {
	d.leaseExpiries[left], d.leaseExpiries[right] = d.leaseExpiries[right], d.leaseExpiries[left]
	d.leaseSlots[d.leaseExpiries[left].slot].heapIdx = int32(left)
	d.leaseSlots[d.leaseExpiries[right].slot].heapIdx = int32(right)
}

// ExpireLeases removes stored lease entries that have passed their expiration time.
func (d *Database) ExpireLeases(nowMillis uint64) int {
	d.leasesMu.Lock()
	defer d.leasesMu.Unlock()
	removed := 0
	for len(d.leaseExpiries) != 0 {
		oldest := d.leaseExpiries[0]
		if oldest.expires == 0 || oldest.expires >= nowMillis {
			break
		}
		d.removeLeaseSlotLocked(oldest.slot)
		removed++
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
