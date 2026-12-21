package netdb

import (
	"encoding/binary"
	"testing"

	"gosuda.org/ivnp/foundation"
)

// +checklocksignore
func TestLeaseRetentionEvictsAndExpires(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	database.publishedLeases.maxLeases = 1
	var first, second foundation.Hash
	first[0], second[0] = 1, 2
	database.leasesMu.Lock()
	database.publishedLeases.storeLocked(first, leaseEntry{expires: 10}, 1)
	database.publishedLeases.storeLocked(second, leaseEntry{expires: 20}, 2)
	database.leasesMu.Unlock()
	if len(database.publishedLeases.leases) != 1 {
		t.Fatalf("lease cap len=%d", len(database.publishedLeases.leases))
	}
	if removed := database.ExpireLeases(21); removed != 1 || len(database.publishedLeases.leases) != 0 {
		t.Fatalf("expiry removed=%d len=%d", removed, len(database.publishedLeases.leases))
	}
}

// +checklocksignore
func TestLeaseRetentionUpdateAtCapacityDoesNotEvictSibling(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	database.publishedLeases.maxLeases = 2
	first, second := foundation.Hash{1}, foundation.Hash{2}
	database.leasesMu.Lock()
	database.publishedLeases.storeLocked(first, leaseEntry{expires: 10, version: 1}, 1)
	database.publishedLeases.storeLocked(second, leaseEntry{expires: 20, version: 1}, 2)
	database.publishedLeases.storeLocked(second, leaseEntry{expires: 30, version: 2}, 3)
	database.leasesMu.Unlock()

	if len(database.publishedLeases.leases) != 2 {
		t.Fatalf("lease count after update = %d, want 2", len(database.publishedLeases.leases))
	}
	if _, ok := database.publishedLeases.leases[first]; !ok {
		t.Fatal("updating an existing key evicted its sibling")
	}
	slot := database.publishedLeases.leases[second]
	if got := database.publishedLeases.leaseSlots[slot]; got.version != 2 || got.expires != 30 {
		t.Fatalf("updated lease = %+v", got)
	}
}

// +checklocksignore
func TestLeaseExpiryIndexTracksUpdatesAndEarliestEviction(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	database.publishedLeases.maxLeases = 2
	first, second, third := foundation.Hash{1}, foundation.Hash{2}, foundation.Hash{3}
	database.leasesMu.Lock()
	database.publishedLeases.storeLocked(first, leaseEntry{expires: 10}, 1)
	database.publishedLeases.storeLocked(second, leaseEntry{expires: 20}, 2)
	database.publishedLeases.storeLocked(first, leaseEntry{expires: 30}, 3)
	database.publishedLeases.storeLocked(third, leaseEntry{expires: 40}, 4)
	database.leasesMu.Unlock()

	if _, ok := database.publishedLeases.leases[second]; ok {
		t.Fatal("full store retained the earliest-expiring key")
	}
	if _, ok := database.publishedLeases.leases[first]; !ok {
		t.Fatal("updated later expiry was evicted using stale index state")
	}
	if removed := database.ExpireLeases(31); removed != 1 {
		t.Fatalf("indexed expiry removed %d leases, want 1", removed)
	}
	if _, ok := database.publishedLeases.leases[first]; ok {
		t.Fatal("indexed expiry retained elapsed updated key")
	}
	if _, ok := database.publishedLeases.leases[third]; !ok {
		t.Fatal("indexed expiry removed unexpired key")
	}
}

func TestExpiredLeaseSet2TriggersLookupBeforeMaintenance(t *testing.T) {
	now := uint64(1_750_000_000_000)
	leaseExpiry := now + 60000
	destination, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destination.ReleaseSensitive)
	local, err := NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: leaseExpiry}}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, now, destination.Sign)
	if err != nil {
		t.Fatal(err)
	}
	// A signed LS2 header may outlive every advertised tunnel.
	binary.BigEndian.PutUint16(raw[len(local.identity.Bytes())+4:], 120)
	signatureLen, _ := local.identity.SigningKeyType().SignatureLen()
	unsigned := append([]byte{byte(foundation.I2NPStoreLeaseSet2)}, raw[:n-signatureLen]...)
	signature, err := destination.Sign(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	copy(raw[n-signatureLen:n], signature)
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	store := foundation.I2NPDatabaseStoreMessage{Key: destination.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
	if err := database.HandleDatabaseStoreAsPublished(store, false, now, false); err != nil {
		t.Fatal(err)
	}
	addRequestTestFloodfill(database, foundation.Hash{2})
	sender := new(requestTestSender)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: foundation.Hash{3}, tunnel: 4, viaTunnel: true}, RequestManagerConfig{Capacity: 1, TimeoutMillis: 60000, Now: func() uint64 { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Error(err)
		}
	})
	now = leaseExpiry
	result, err := manager.LookupLeaseSet(t.Context(), destination.Hash())
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	if len(sender.snapshot()) != 1 {
		t.Fatal("expired tunnels were accepted from cache instead of issuing a lookup")
	}
	select {
	case outcome := <-result:
		t.Fatalf("lookup completed from expired cache before receiving a reply: %+v", outcome)
	default:
	}
}

// TestLeaseRetentionLongLivedFloodDoesNotPinCache covers M10: a full cache of
// attacker entries with distant expiries must not leave room for only one
// honest LeaseSet at a time.
//
// +checklocksignore
func TestLeaseRetentionLongLivedFloodDoesNotPinCache(t *testing.T) {
	const now = uint64(1_750_000_000_000)
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	database.publishedLeases.maxLeases = 4
	database.leasesMu.Lock()
	var rev uint64
	for index := range byte(4) {
		rev++
		database.publishedLeases.storeLocked(foundation.Hash{0xaa, index}, leaseEntry{expires: now + MetaLeaseSetMaxFutureMillis, version: 1}, rev)
	}
	honest := []foundation.Hash{{0x01}, {0x02}, {0x03}}
	for _, key := range honest {
		rev++
		database.publishedLeases.storeLocked(key, leaseEntry{expires: now + 10*60_000, version: 1}, rev)
	}
	database.leasesMu.Unlock()
	for _, key := range honest {
		if _, ok := database.publishedLeases.leases[key]; !ok {
			t.Fatalf("honest LeaseSet %x evicted while attacker entries remain", key[:1])
		}
	}
}

// +checklocksignore
func TestLeaseRetentionEvictsLeastRecentlyStored(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	database.publishedLeases.maxLeases = 2
	first, second, third := foundation.Hash{1}, foundation.Hash{2}, foundation.Hash{3}
	database.leasesMu.Lock()
	database.publishedLeases.storeLocked(first, leaseEntry{expires: 100, version: 1}, 1)
	database.publishedLeases.storeLocked(second, leaseEntry{expires: 10, version: 1}, 2)
	database.publishedLeases.storeLocked(third, leaseEntry{expires: 50, version: 1}, 3)
	database.leasesMu.Unlock()
	if _, ok := database.publishedLeases.leases[first]; ok {
		t.Fatal("full store kept the least recently stored entry")
	}
	if _, ok := database.publishedLeases.leases[second]; !ok {
		t.Fatal("full store evicted by expiry instead of store order")
	}
	if removed := database.ExpireLeases(11); removed != 1 {
		t.Fatalf("expiry after store-order eviction removed %d leases, want 1", removed)
	}
	if removed := database.ExpireLeases(101); removed != 1 || len(database.publishedLeases.leases) != 0 {
		t.Fatalf("expiry index kept an evicted entry: removed=%d len=%d", removed, len(database.publishedLeases.leases))
	}
}
