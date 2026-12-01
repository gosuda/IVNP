package netdb

import (
	"gosuda.org/ivnp/foundation"
)

// StoredLeaseSet returns an immutable copy of the currently retained lease
// object so responders never retain or expose mutable database storage.
func (d *Database) StoredLeaseSet(key foundation.Hash) (foundation.I2NPStoreType, []byte, bool) {
	return d.storedLeaseSet(key, 0, false)
}

// StoredPublishedLeaseSet returns only an unsolicited or flooded LeaseSet that
// remains current at now. Lookup-derived entries stay private to local routing.
func (d *Database) StoredPublishedLeaseSet(key foundation.Hash, now uint64) (foundation.I2NPStoreType, []byte, bool) {
	return d.storedLeaseSet(key, now, true)
}

func (d *Database) storedLeaseSet(key foundation.Hash, now uint64, publishedOnly bool) (foundation.I2NPStoreType, []byte, bool) {
	d.leasesMu.RLock()
	slotIdx, ok := d.leases[key]
	if !ok {
		d.leasesMu.RUnlock()
		return 0, nil, false
	}
	slot := d.leaseSlots[slotIdx]
	if publishedOnly && (slot.flags&leaseFlagPublished == 0 || leaseSlotExpired(slot, now)) {
		d.leasesMu.RUnlock()
		return 0, nil, false
	}
	wire := d.leaseWires[slotIdx]
	typeID := slot.typeID
	d.leasesMu.RUnlock()
	if len(wire) == 0 {
		return 0, nil, false
	}
	owned := append([]byte(nil), wire...)
	return typeID, owned, true
}

func leaseSlotExpired(slot leaseSlot, now uint64) bool {
	// Lease clock skew tolerance must not extend signing-key authorization.
	if slot.flags&leaseFlagHasOffline != 0 && uint64(slot.offlineExpires)*1000 < now {
		return true
	}
	cutoff := uint64(0)
	if now > LeaseSetClockFudgeMillis {
		cutoff = now - LeaseSetClockFudgeMillis
	}
	return slot.expires != 0 && slot.expires <= cutoff
}
