package netdb

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func gzipBytes(t *testing.T, input []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(input); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func TestRoutingKeyMatchesI2PDUTCDateTransform(t *testing.T) {
	want, err := hex.DecodeString("8d5e0050a16b50f39a72cd045710ad628d343d596dd1068945d237d6413a987e")
	if err != nil {
		t.Fatal(err)
	}
	got := RoutingKey(foundation.Hash{}, 1_787_529_600_000)
	if !bytes.Equal(got[:], want) {
		t.Fatalf("routing key = %x, want %x", got, want)
	}
}

func TestLeaseSetRangeMatchesJavaFloodfillBounds(t *testing.T) {
	now := uint64(1_700_000_000_000)
	for _, test := range []struct {
		name             string
		earliest, latest uint64
		want             error
	}{
		{"current", now + 1, now + 10*60_000, nil},
		{"old earliest lease", now - LeaseSetMaxPastMillis, now + 1, ErrLeaseSetExpired},
		{"expired latest lease", now + 1, now - LeaseSetClockFudgeMillis, ErrLeaseSetExpired},
		{"future latest lease", now + LeaseSetClockFudgeMillis + LeaseSetMaxFutureMillis + 1, now + LeaseSetClockFudgeMillis + LeaseSetMaxFutureMillis + 1, ErrLeaseSetFuture},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateLeaseSetRange(test.earliest, test.latest, now, LeaseSetMaxFutureMillis); !errors.Is(err, test.want) {
				t.Fatalf("validateLeaseSetRange() error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestInflateRouterInfoExactBoundary(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	exact := make([]byte, foundation.NetworkDatabaseMaxRouterInfoBytes)
	inflated, lease, err := database.inflateRouterInfo(gzipBytes(t, exact))
	if err != nil || len(inflated) != foundation.NetworkDatabaseMaxRouterInfoBytes {
		t.Fatalf("exact boundary = %d bytes, %v", len(inflated), err)
	}
	defer lease.Release()
	if _, _, err := database.inflateRouterInfo(gzipBytes(t, make([]byte, foundation.NetworkDatabaseMaxRouterInfoBytes+1))); !errors.Is(err, ErrRouterInfoTooLarge) {
		t.Fatalf("oversize gzip error = %v, want ErrRouterInfoTooLarge", err)
	}
}

func TestRouterInfoFreshUsesSharedTransportBounds(t *testing.T) {
	now := uint64(1_000_000_000)
	for _, test := range []struct {
		name      string
		published uint64
		want      error
	}{
		{"fresh", now - RouterInfoMaxAgeMillis, nil},
		{"stale", now - RouterInfoMaxAgeMillis - 1, ErrRouterInfoStale},
		{"near future", now + RouterInfoMaxFutureMillis, nil},
		{"future", now + RouterInfoMaxFutureMillis + 1, ErrRouterInfoFuture},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := RouterInfoFresh(foundation.NetworkDatabaseRouterInfo{Published: test.published}, now)
			if !errors.Is(err, test.want) {
				t.Fatalf("RouterInfoFresh() = %v, want %v", err, test.want)
			}
		})
	}
}

func TestReseedRouterInfoFreshUsesBoundedStandardWindow(t *testing.T) {
	now := uint64(100_000_000)
	if err := ReseedRouterInfoFresh(foundation.NetworkDatabaseRouterInfo{Published: now - ReseedRouterInfoMaxAgeMillis}, now); err != nil {
		t.Fatalf("fresh reseed RouterInfo error = %v", err)
	}
	if err := ReseedRouterInfoFresh(foundation.NetworkDatabaseRouterInfo{Published: now - ReseedRouterInfoMaxAgeMillis - 1}, now); !errors.Is(err, ErrRouterInfoStale) {
		t.Fatalf("stale reseed RouterInfo error = %v, want ErrRouterInfoStale", err)
	}
	if err := RouterInfoFresh(foundation.NetworkDatabaseRouterInfo{Published: now - RouterInfoMaxAgeMillis - 1}, now); !errors.Is(err, ErrRouterInfoStale) {
		t.Fatalf("transport freshness was weakened: %v", err)
	}
}

func TestLeaseSlotsReuseFreedSlotsAndReparseZeroAlloc(t *testing.T) {
	const now = uint64(1_750_000_000_000)
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	database.leasesMu.Lock()
	database.maxLeases = 4
	database.leasesMu.Unlock()

	var lastKey foundation.Hash
	for i := range 12 {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(dest.ReleaseSensitive)
		local, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{byte(i + 1)}, TunnelID: uint32(i + 10), EndDate: now + 60_000}}); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n, err := local.MarshalTo(raw, now, dest.Sign)
		if err != nil {
			t.Fatal(err)
		}
		store := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
		if err := database.HandleDatabaseStore(store, false, now); err != nil {
			t.Fatal(err)
		}
		lastKey = dest.Hash()
	}

	database.leasesMu.RLock()
	slotLen := len(database.leaseSlots)
	leaseLen := len(database.leases)
	database.leasesMu.RUnlock()
	if leaseLen != 4 || slotLen != 4 {
		t.Fatalf("leaseLen=%d slotLen=%d, want 4/4 via slot free list", leaseLen, slotLen)
	}
	if ls2, ok := database.LeaseSet2(lastKey); !ok || ls2.Hash() != lastKey {
		t.Fatalf("LeaseSet2(%x) = (%v, %t)", lastKey[:4], ls2.Hash(), ok)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		if _, ok := database.LeaseSet2(lastKey); !ok {
			t.Fatal("missing LeaseSet2")
		}
	}); allocs != 0 {
		t.Fatalf("LeaseSet2() allocs = %v, want 0", allocs)
	}
}

func TestDatabaseRejectsFirewalledFloodfillPeers(t *testing.T) {
	const now = uint64(1_750_000_000_000)
	signedWithCaps := func(caps string) foundation.NetworkDatabaseRouterInfo {
		t.Helper()
		local, err := foundation.GenerateLocalRouterAddress()
		if err != nil {
			t.Fatal(err)
		}
		ri, err := NewLocalRouterInfo(LocalRouterInfoConfig{
			Local: local,
			Contacts: RouterInfoContacts{
				Options: []foundation.MappingEntry{{Key: []byte("caps"), Value: []byte(caps)}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ri.ReleaseSensitive)
		info, err := ri.Publish(now)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}

	db := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	firewalledFF := signedWithCaps("PfU")
	if err := db.AdmitRouterInfo(firewalledFF, true, now); err != nil {
		t.Fatalf("AdmitRouterInfo(PfU): %v", err)
	}
	routers, floodfills := db.Routers().Counts()
	if routers != 1 || floodfills != 0 {
		t.Fatalf("after PfU admission: routers=%d floodfills=%d, want 1/0", routers, floodfills)
	}
	if got := db.Routers().ClosestFloodfillsInto(make([]RouterRef, 4), firewalledFF.Hash()); len(got) != 0 {
		t.Fatalf("ClosestFloodfillsInto after PfU = %d, want 0", len(got))
	}
	if desc := ComputePeerDescriptor(firewalledFF); desc.Floodfill {
		t.Fatal("ComputePeerDescriptor(PfU).Floodfill = true, want false")
	}

	reachableFF := signedWithCaps("PfR")
	if err := db.AdmitRouterInfo(reachableFF, true, now); err != nil {
		t.Fatalf("AdmitRouterInfo(PfR): %v", err)
	}
	routers, floodfills = db.Routers().Counts()
	if routers != 2 || floodfills != 1 {
		t.Fatalf("after PfR admission: routers=%d floodfills=%d, want 2/1", routers, floodfills)
	}
	if got := db.Routers().ClosestFloodfillsInto(make([]RouterRef, 4), reachableFF.Hash()); len(got) != 1 || got[0].Hash != reachableFF.Hash() {
		t.Fatalf("ClosestFloodfillsInto after PfR = %#v, want only reachable floodfill", got)
	}
	if desc := ComputePeerDescriptor(reachableFF); !desc.Floodfill {
		t.Fatal("ComputePeerDescriptor(PfR).Floodfill = false, want true")
	}
}

func BenchmarkDatabaseGetLeaseSet2(b *testing.B) {
	const now = uint64(1_750_000_000_000)
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local, err := NewLocalLeaseSet2(dest)
	if err != nil {
		b.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{1}, TunnelID: 10, EndDate: now + 60_000}}); err != nil {
		b.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, now, dest.Sign)
	if err != nil {
		b.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
	if err := database.HandleDatabaseStore(store, false, now); err != nil {
		b.Fatal(err)
	}
	key := dest.Hash()
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := database.LeaseSet2(key); !ok {
			b.Fatal("missing LeaseSet2")
		}
	}
}

func TestDatabaseStoreLeaseSet2IdenticalFastPathAndExpiry(t *testing.T) {
	const now = uint64(1_750_000_000_000)
	db := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dest.ReleaseSensitive)
	local, err := NewLocalLeaseSet2(dest)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 10, EndDate: now + 60_000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, now, dest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	wire := append([]byte(nil), raw[:n]...)
	store := foundation.I2NPDatabaseStoreMessage{
		Key:  dest.Hash(),
		Type: foundation.I2NPStoreLeaseSet2,
		Data: wire,
	}

	// 1. Initial store (explicitly unpublished).
	if err := db.HandleDatabaseStoreAsPublished(store, false, now, false); err != nil {
		t.Fatalf("initial store: %v", err)
	}
	// 2. Identical active re-store (unpublished) hits fast path without setting published flag.
	if err := db.HandleDatabaseStoreAsPublished(store, false, now+1_000, false); err != nil {
		t.Fatalf("identical unpublished re-store: %v", err)
	}
	db.leasesMu.RLock()
	slot, ok := db.leases[store.Key]
	pubFlagBefore := ok && db.leaseSlots[slot].flags&leaseFlagPublished != 0
	db.leasesMu.RUnlock()
	if pubFlagBefore {
		t.Fatal("unpublished fast path unexpectedly set leaseFlagPublished")
	}
	// 3. Identical active re-store with published=true promotes leaseFlagPublished.
	if err := db.HandleDatabaseStoreAsPublished(store, false, now+2_000, true); err != nil {
		t.Fatalf("identical published re-store: %v", err)
	}
	db.leasesMu.RLock()
	slot, ok = db.leases[store.Key]
	pubFlag := ok && db.leaseSlots[slot].flags&leaseFlagPublished != 0
	db.leasesMu.RUnlock()
	if !pubFlag {
		t.Fatal("identical fast path failed to promote leaseFlagPublished")
	}

	// 4. Corrupted signature byte must miss fast path and fail verification.
	corrupt := append([]byte(nil), wire...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
		Key:  dest.Hash(),
		Type: foundation.I2NPStoreLeaseSet2,
		Data: corrupt,
	}, false, now+3_000); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("corrupted LeaseSet2 err = %v, want ErrInvalidSignature", err)
	}

	// 5. Expired identical LeaseSet2 must NOT bypass expiry validation.
	if err := db.HandleDatabaseStore(store, false, now+120_000); !errors.Is(err, ErrLeaseSetExpired) {
		t.Fatalf("expired identical LeaseSet2 err = %v, want ErrLeaseSetExpired", err)
	}

	// 6. Mixed-lifetime leases: earliest <= seenAt - LeaseSetMaxPastMillis must reject
	// even while s.expires > seenAt, and clock step-back must reject with ErrLeaseSetFuture.
	destMix, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destMix.ReleaseSensitive)
	localMix, err := NewLocalLeaseSet2(destMix)
	if err != nil {
		t.Fatal(err)
	}
	if err := localMix.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{2}, TunnelID: 21, EndDate: now + 10_000},
		{Gateway: foundation.Hash{3}, TunnelID: 22, EndDate: now + 12*60_000},
	}); err != nil {
		t.Fatal(err)
	}
	nMix, err := localMix.MarshalTo(raw, now, destMix.Sign)
	if err != nil {
		t.Fatal(err)
	}
	mixStore := foundation.I2NPDatabaseStoreMessage{
		Key:  destMix.Hash(),
		Type: foundation.I2NPStoreLeaseSet2,
		Data: append([]byte(nil), raw[:nMix]...),
	}
	if err := db.HandleDatabaseStoreAsPublished(mixStore, false, now, false); err != nil {
		t.Fatalf("initial mixed LS2 store: %v", err)
	}
	// At now + 10m20s: s.expires (now+12m) > seenAt, but earliest (now+10s) <= seenAt-10m.
	if err := db.HandleDatabaseStoreAsPublished(mixStore, false, now+10*60_000+20_000, false); !errors.Is(err, ErrLeaseSetExpired) {
		t.Fatalf("mixed-lease earliest-expired identical LS2 err = %v, want ErrLeaseSetExpired", err)
	}
	// Clock step-back: latest (now+12m) > seenAt (now-5m) + 16m = now+11m -> ErrLeaseSetFuture.
	if err := db.HandleDatabaseStoreAsPublished(mixStore, false, now-5*60_000, false); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("clock step-back identical LS2 err = %v, want ErrLeaseSetFuture", err)
	}

	// 7. MetaLeaseSet with headerExpires >> meta-lease end date must not bypass latest expiry.
	destMeta, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destMeta.ReleaseSensitive)
	metaID, err := destMeta.Identity()
	if err != nil {
		t.Fatal(err)
	}
	metaRaw := metaID.Bytes()
	metaBody := make([]byte, 0, len(metaRaw)+8+2+1+40+1+64)
	metaBody = append(metaBody, metaRaw...)
	metaBody = binary.BigEndian.AppendUint32(metaBody, uint32(now/1000)) // Published
	metaBody = binary.BigEndian.AppendUint16(metaBody, 3600)             // Expires (1h >> meta-lease)
	metaBody = binary.BigEndian.AppendUint16(metaBody, 0)                // Flags
	metaBody = binary.BigEndian.AppendUint16(metaBody, 0)                // Options (empty mapping)
	metaBody = append(metaBody, 1)                                       // 1 MetaLease
	var leaseHash foundation.Hash
	leaseHash[0] = 9
	metaBody = append(metaBody, leaseHash[:]...)
	metaBody = append(metaBody, 0, 0, 3, 1)                                       // Flags (type=3 LS2), Cost=1
	metaBody = binary.BigEndian.AppendUint32(metaBody, uint32((now+60_000)/1000)) // EndDate = now + 60s
	metaBody = append(metaBody, 0)                                                // 0 Revocations
	prefixed := append([]byte{byte(foundation.I2NPStoreMetaLeaseSet)}, metaBody...)
	sig, err := destMeta.Sign(prefixed)
	if err != nil {
		t.Fatalf("sign MetaLeaseSet: %v", err)
	}
	metaWire := append(metaBody, sig...)
	metaStore := foundation.I2NPDatabaseStoreMessage{
		Key:  destMeta.Hash(),
		Type: foundation.I2NPStoreMetaLeaseSet,
		Data: metaWire,
	}
	if err := db.HandleDatabaseStoreAsPublished(metaStore, false, now, false); err != nil {
		t.Fatalf("initial MetaLeaseSet store: %v", err)
	}
	// At now + 3m: headerExpires (now+1h) > seenAt, but latest (now+60s) <= seenAt - 1m.
	if err := db.HandleDatabaseStoreAsPublished(metaStore, false, now+3*60_000, false); !errors.Is(err, ErrLeaseSetExpired) {
		t.Fatalf("expired identical MetaLeaseSet err = %v, want ErrLeaseSetExpired", err)
	}
}

func BenchmarkDatabaseStoreIdenticalLeaseSet2(b *testing.B) {
	const now = uint64(1_750_000_000_000)
	db := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local, err := NewLocalLeaseSet2(dest)
	if err != nil {
		b.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 10, EndDate: now + 60_000},
	}); err != nil {
		b.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, now, dest.Sign)
	if err != nil {
		b.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{
		Key:  dest.Hash(),
		Type: foundation.I2NPStoreLeaseSet2,
		Data: append([]byte(nil), raw[:n]...),
	}
	if err := db.HandleDatabaseStoreAsPublished(store, false, now, true); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := db.HandleDatabaseStoreAsPublished(store, false, now+1_000, true); err != nil {
			b.Fatal(err)
		}
	}
}
