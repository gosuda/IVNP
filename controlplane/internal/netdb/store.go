package netdb

import (
	"gosuda.org/ivnp/foundation"
)

// StoredLeaseSet returns an immutable copy of the currently retained lease
// object in the default SubDB so callers never retain mutable database storage.
func (d *Database) StoredLeaseSet(key foundation.Hash) (foundation.I2NPStoreType, []byte, bool) {
	return d.StoredLeaseSetFor(foundation.Hash{}, key)
}

// StoredLeaseSetFor returns an immutable copy of the currently retained lease
// object visible to owner (localLeases first, then owner's private SubDB).
func (d *Database) StoredLeaseSetFor(owner, key foundation.Hash) (foundation.I2NPStoreType, []byte, bool) {
	d.leasesMu.RLock()
	typeID, wire, _, _, ok := d.resolveLeaseForLocked(owner, key)
	if !ok || len(wire) == 0 {
		d.leasesMu.RUnlock()
		return 0, nil, false
	}
	owned := append([]byte(nil), wire...)
	d.leasesMu.RUnlock()
	return typeID, owned, true
}

// StoredLocalLeaseSet returns an immutable copy of the locally owned
// destination LeaseSet from the isolated local SubDB. It never falls through
// to publishedLeases or privateLeases, preventing unsolicited remote stores
// from triggering outbound Garlic bundling or surviving local withdrawal.
func (d *Database) StoredLocalLeaseSet(key foundation.Hash) (foundation.I2NPStoreType, []byte, bool) {
	d.leasesMu.RLock()
	entry, ok := d.localLeases[key]
	if !ok || len(entry.raw) == 0 {
		d.leasesMu.RUnlock()
		return 0, nil, false
	}
	owned := append([]byte(nil), entry.raw...)
	typeID := entry.typeID
	d.leasesMu.RUnlock()
	return typeID, owned, true
}

// StoredPublishedLeaseSet returns only an unsolicited or flooded LeaseSet from
// the public floodfill SubDB that remains current at now. Local destination
// records and lookup-derived private entries stay isolated from third-party
// floodfill lookups.
func (d *Database) StoredPublishedLeaseSet(key foundation.Hash, now uint64) (foundation.I2NPStoreType, []byte, bool) {
	d.leasesMu.RLock()
	slot, wire, ok := d.publishedLeases.getLocked(key)
	if !ok || len(wire) == 0 || leaseSlotExpired(*slot, now) {
		d.leasesMu.RUnlock()
		return 0, nil, false
	}
	typeID := slot.typeID
	owned := append([]byte(nil), wire...)
	d.leasesMu.RUnlock()
	return typeID, owned, true
}

func leaseSlotExpired(slot leaseSlot, now uint64) bool {
	// Lease clock skew tolerance must not extend signing-key authorization.
	if slot.flags&leaseFlagHasOffline != 0 && uint64(slot.offlineExpires)*1000 <= now {
		return true
	}
	cutoff := uint64(0)
	if now > LeaseSetClockFudgeMillis {
		cutoff = now - LeaseSetClockFudgeMillis
	}
	return slot.expires != 0 && slot.expires <= cutoff
}
