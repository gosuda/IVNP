package netdb

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"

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
	database.privateLeases.maxLeases = 4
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
		if err := database.HandleDatabaseStoreAsPublished(store, false, now, false); err != nil {
			t.Fatal(err)
		}
		lastKey = dest.Hash()
	}

	database.leasesMu.RLock()
	slotLen := len(database.privateLeases.leaseSlots)
	leaseLen := len(database.privateLeases.leases)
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
	if err := database.HandleDatabaseStoreAsPublished(store, false, now, false); err != nil {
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

	// 1. Initial store (explicitly unpublished -> private SubDB only).
	if err := db.HandleDatabaseStoreAsPublished(store, false, now, false); err != nil {
		t.Fatalf("initial store: %v", err)
	}
	// 2. Identical active re-store (unpublished) hits fast path without leaking into public SubDB.
	if err := db.HandleDatabaseStoreAsPublished(store, false, now+1_000, false); err != nil {
		t.Fatalf("identical unpublished re-store: %v", err)
	}
	if _, _, leaked := db.StoredPublishedLeaseSet(store.Key, now+1_000); leaked {
		t.Fatal("unpublished fast path unexpectedly leaked into published SubDB")
	}
	if _, _, ok := db.StoredLeaseSet(store.Key); !ok {
		t.Fatal("unpublished store missing from StoredLeaseSet")
	}
	// 3. Published store admits into the public floodfill SubDB.
	if err := db.HandleDatabaseStoreAsPublished(store, false, now+2_000, true); err != nil {
		t.Fatalf("published store: %v", err)
	}
	if _, _, ok := db.StoredPublishedLeaseSet(store.Key, now+2_000); !ok {
		t.Fatal("published store missing from StoredPublishedLeaseSet")
	}
	// 3b. Identical active re-store (published) hits fast path cleanly.
	if err := db.HandleDatabaseStoreAsPublished(store, false, now+2_500, true); err != nil {
		t.Fatalf("identical published re-store: %v", err)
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

func TestDatabaseSubDBIsolationBlocksStalePromotionVanishingAndEvictionOracles(t *testing.T) {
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
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 10, EndDate: now + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	n1, err := local.MarshalTo(raw, now, dest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	gen1Wire := append([]byte(nil), raw[:n1]...)
	gen1Store := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: gen1Wire}

	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{2}, TunnelID: 20, EndDate: now + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	n2, err := local.MarshalTo(raw, now+5_000, dest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	gen2Wire := append([]byte(nil), raw[:n2]...)
	gen2Store := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: gen2Wire}

	// 1. Stale-store promotion oracle (local SubDB):
	// Local destination admits gen2 into localLeases; attacker pushes older gen1 as published=true.
	// Floodfill StoredPublishedLeaseSet must serve ONLY gen1 (never promoting gen2),
	// while local routing StoredLeaseSet continues returning authoritative gen2.
	if err := db.AdmitLocalLeaseSet(gen2Store, now+5_000); err != nil {
		t.Fatalf("AdmitLocalLeaseSet(gen2): %v", err)
	}
	if err := db.HandleDatabaseStoreAsPublished(gen1Store, true, now+5_000, true); err != nil {
		t.Fatalf("HandleDatabaseStore(gen1): %v", err)
	}
	if _, pubWire, ok := db.StoredPublishedLeaseSet(dest.Hash(), now+5_000); !ok || !bytes.Equal(pubWire, gen1Wire) {
		t.Fatal("stale published store promoted local gen2 or failed to store gen1 in public SubDB")
	}
	if _, localWire, ok := db.StoredLeaseSet(dest.Hash()); !ok || !bytes.Equal(localWire, gen2Wire) {
		t.Fatal("remote published store clobbered local SubDB gen2")
	}

	// 2. Published-to-unpublished vanishing oracle:
	// Local destination rotates to gen3 via AdmitLocalLeaseSet while public SubDB holds gen1.
	// Public SubDB must keep serving gen1 (no vanishing side channel).
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{3}, TunnelID: 30, EndDate: now + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	n3, err := local.MarshalTo(raw, now+10_000, dest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	gen3Wire := append([]byte(nil), raw[:n3]...)
	gen3Store := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: gen3Wire}
	if err := db.AdmitLocalLeaseSet(gen3Store, now+10_000); err != nil {
		t.Fatalf("AdmitLocalLeaseSet(gen3): %v", err)
	}
	if _, pubWire, ok := db.StoredPublishedLeaseSet(dest.Hash(), now+10_000); !ok || !bytes.Equal(pubWire, gen1Wire) {
		t.Fatal("local rotation caused public SubDB gen1 to vanish")
	}
	if _, localWire, ok := db.StoredLeaseSet(dest.Hash()); !ok || !bytes.Equal(localWire, gen3Wire) {
		t.Fatal("StoredLeaseSet did not return updated local gen3")
	}

	// 3. Stale-store promotion oracle (private lookup SubDB):
	// Private lookup resolves remote target's gen2; attacker pushes gen1 as published=true.
	// Public SubDB must serve ONLY gen1 (never promoting private gen2).
	remoteDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remoteDest.ReleaseSensitive)
	remoteLocal, err := NewLocalLeaseSet2(remoteDest)
	if err != nil {
		t.Fatal(err)
	}
	if err := remoteLocal.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{4}, TunnelID: 40, EndDate: now + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	rn1, err := remoteLocal.MarshalTo(raw, now, remoteDest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	rGen1 := append([]byte(nil), raw[:rn1]...)
	rn2, err := remoteLocal.MarshalTo(raw, now+5_000, remoteDest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	rGen2 := append([]byte(nil), raw[:rn2]...)
	if err := db.HandleDatabaseStoreAsPublished(foundation.I2NPDatabaseStoreMessage{
		Key: remoteDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: rGen2,
	}, false, now+5_000, false); err != nil {
		t.Fatalf("private store rGen2: %v", err)
	}
	if err := db.HandleDatabaseStoreAsPublished(foundation.I2NPDatabaseStoreMessage{
		Key: remoteDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: rGen1,
	}, true, now+5_000, true); err != nil {
		t.Fatalf("public store rGen1: %v", err)
	}
	if _, pubWire, ok := db.StoredPublishedLeaseSet(remoteDest.Hash(), now+5_000); !ok || !bytes.Equal(pubWire, rGen1) {
		t.Fatal("stale public store promoted private lookup rGen2")
	}
	if _, bestWire, ok := db.StoredLeaseSet(remoteDest.Hash()); !ok || !bytes.Equal(bestWire, rGen2) {
		t.Fatal("StoredLeaseSet did not prefer newer private rGen2 over older public rGen1")
	}

	// 4. Remote cache eviction isolation:
	// Flooding both public and private caches beyond capacity must never evict localSubDB gen3.
	db.leasesMu.Lock()
	db.publishedLeases.maxLeases = 2
	db.privateLeases.maxLeases = 2
	db.leasesMu.Unlock()
	for i := range 5 {
		dummyDest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(dummyDest.ReleaseSensitive)
		dummyLS, err := NewLocalLeaseSet2(dummyDest)
		if err != nil {
			t.Fatal(err)
		}
		if err := dummyLS.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
			{Gateway: foundation.Hash{byte(i + 50)}, TunnelID: uint32(i + 50), EndDate: now + 600_000},
		}); err != nil {
			t.Fatal(err)
		}
		dn, err := dummyLS.MarshalTo(raw, now+10_000, dummyDest.Sign)
		if err != nil {
			t.Fatal(err)
		}
		dStore := foundation.I2NPDatabaseStoreMessage{Key: dummyDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: append([]byte(nil), raw[:dn]...)}
		if err := db.HandleDatabaseStoreAsPublished(dStore, true, now+10_000, true); err != nil {
			t.Fatal(err)
		}
		if err := db.HandleDatabaseStoreAsPublished(dStore, false, now+10_000, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, localWire, ok := db.StoredLeaseSet(dest.Hash()); !ok || !bytes.Equal(localWire, gen3Wire) {
		t.Fatal("remote public/private cache flood evicted local destination LeaseSet")
	}

	// 5. Header-expired LS2 (Expires=0, Published=now-2m) must be rejected even with a live lease.
	id, err := dest.Identity()
	if err != nil {
		t.Fatal(err)
	}
	signModifiedLS2 := func(base []byte, published uint32, expires uint16) []byte {
		mod := append([]byte(nil), base...)
		pubOff := len(id.Bytes())
		binary.BigEndian.PutUint32(mod[pubOff:pubOff+4], published)
		binary.BigEndian.PutUint16(mod[pubOff+4:pubOff+6], expires)
		sigLen, _ := id.SigningKeyType().SignatureLen()
		prefixed := append([]byte{byte(foundation.I2NPStoreLeaseSet2)}, mod[:len(mod)-sigLen]...)
		sig, signErr := dest.Sign(prefixed)
		if signErr != nil {
			t.Fatal(signErr)
		}
		copy(mod[len(mod)-sigLen:], sig)
		return mod
	}
	expiredWire := signModifiedLS2(gen1Wire, uint32((now-120_000)/1000), 0)
	if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
		Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: expiredWire,
	}, true, now); !errors.Is(err, ErrLeaseSetExpired) {
		t.Fatalf("header-expired LS2 err = %v, want ErrLeaseSetExpired", err)
	}
	// 5b. Zero-lifetime Expires=0 at Published==now must reject immediately (not live 60s).
	zeroExpWire := signModifiedLS2(gen1Wire, uint32(now/1000), 0)
	if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
		Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: zeroExpWire,
	}, true, now); !errors.Is(err, ErrLeaseSetExpired) {
		t.Fatalf("zero-Expires LS2 at now err = %v, want ErrLeaseSetExpired", err)
	}
	// 5c. Far-future Published (0xffffffff) with normal live leases must reject with ErrLeaseSetFuture.
	futurePubWire := signModifiedLS2(gen1Wire, ^uint32(0), 60)
	if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
		Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: futurePubWire,
	}, true, now); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("far-future Published LS2 err = %v, want ErrLeaseSetFuture", err)
	}
	// 5d. Short Header.Expires=60 cannot mask a far-future lease EndDate (> now+16m) from ErrLeaseSetFuture.
	farFutureLocal, err := NewLocalLeaseSet2(dest)
	if err != nil {
		t.Fatal(err)
	}
	if err := farFutureLocal.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{9}, TunnelID: 99, EndDate: now + 3_600_000}, // +60m > +16m
	}); err != nil {
		t.Fatal(err)
	}
	fn, err := farFutureLocal.MarshalTo(raw, now, dest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	maskedFutureWire := signModifiedLS2(raw[:fn], uint32(now/1000), 60)
	if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
		Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: maskedFutureWire,
	}, true, now); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("short-header-masked far-future LS2 err = %v, want ErrLeaseSetFuture", err)
	}

	// 6. MetaLeaseSet with headerExpires > meta-lease EndDate expires at meta-lease latest
	// (no zombie floodfill serving past meta-lease expiry), and far-future Published rejects.
	buildMeta := func(published uint32, expires uint16, leaseEnd uint32) []byte {
		metaRaw := id.Bytes()
		body := make([]byte, 0, len(metaRaw)+8+2+1+40+1+64)
		body = append(body, metaRaw...)
		body = binary.BigEndian.AppendUint32(body, published)
		body = binary.BigEndian.AppendUint16(body, expires)
		body = binary.BigEndian.AppendUint16(body, 0)
		body = binary.BigEndian.AppendUint16(body, 0)
		body = append(body, 1)
		var lh foundation.Hash
		lh[0] = 7
		body = append(body, lh[:]...)
		body = append(body, 0, 0, 3, 1)
		body = binary.BigEndian.AppendUint32(body, leaseEnd)
		body = append(body, 0)
		prefixed := append([]byte{byte(foundation.I2NPStoreMetaLeaseSet)}, body...)
		sig, signErr := dest.Sign(prefixed)
		if signErr != nil {
			t.Fatal(signErr)
		}
		return append(body, sig...)
	}
	metaDB := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	zombieMeta := buildMeta(^uint32(0), 65535, uint32((now+600_000)/1000))
	if err := metaDB.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
		Key: dest.Hash(), Type: foundation.I2NPStoreMetaLeaseSet, Data: zombieMeta,
	}, true, now); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("year-2106 MetaLeaseSet err = %v, want ErrLeaseSetFuture", err)
	}
	shortMeta := buildMeta(uint32(now/1000), 3600, uint32((now+60_000)/1000))
	if err := metaDB.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
		Key: dest.Hash(), Type: foundation.I2NPStoreMetaLeaseSet, Data: shortMeta,
	}, true, now); err != nil {
		t.Fatalf("valid MetaLeaseSet store: %v", err)
	}
	// At now+3m (> meta-lease EndDate + 60s fudge): StoredPublishedLeaseSet must NOT serve it,
	// and ExpireLeases must remove it even though header Expires was 3600s.
	if _, _, served := metaDB.StoredPublishedLeaseSet(dest.Hash(), now+3*60_000); served {
		t.Fatal("expired MetaLeaseSet remained served past its meta-lease EndDate")
	}
	if removed := metaDB.ExpireLeases(now + 3*60_000); removed != 1 {
		t.Fatalf("ExpireLeases(MetaLeaseSet past meta-lease EndDate) removed %d, want 1", removed)
	}

	// 7. Canary LeaseSet reverse-isolation: client resolution (StoredLeaseSet, LeaseSet2,
	// hasUnexpiredLease, LeaseSetRevision) reads strictly localLeases + privateLeases and
	// NEVER consults publishedLeases, even when publishedLeases holds a newer Published.
	tieDB := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	tieDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tieDest.ReleaseSensitive)
	tieLocal, err := NewLocalLeaseSet2(tieDest)
	if err != nil {
		t.Fatal(err)
	}
	if err := tieLocal.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 101, EndDate: now + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	tn1, err := tieLocal.MarshalTo(raw, now+30_000, tieDest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	canaryPub := append([]byte(nil), raw[:tn1]...)
	if err := tieDB.HandleDatabaseStoreAsPublished(foundation.I2NPDatabaseStoreMessage{
		Key: tieDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: canaryPub,
	}, true, now, true); err != nil {
		t.Fatal(err)
	}
	// Client resolution must NOT see the unsolicited canary in publishedLeases.
	if _, _, ok := tieDB.StoredLeaseSet(tieDest.Hash()); ok {
		t.Fatal("StoredLeaseSet leaked canary LeaseSet2 from publishedLeases")
	}
	if _, ok := tieDB.LeaseSet2(tieDest.Hash()); ok {
		t.Fatal("LeaseSet2 leaked canary from publishedLeases")
	}
	if tieDB.hasUnexpiredLease(tieDest.Hash(), now) || tieDB.LeaseSetRevision(tieDest.Hash()) != 0 {
		t.Fatal("hasUnexpiredLease or LeaseSetRevision consulted publishedLeases")
	}
	// Genuine older private lookup reply in privateLeases must NOT be overridden by
	// the newer canary in publishedLeases.
	if err := tieLocal.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{2}, TunnelID: 202, EndDate: now + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	tn2, err := tieLocal.MarshalTo(raw, now, tieDest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	privHonest := append([]byte(nil), raw[:tn2]...)
	if err := tieDB.HandleDatabaseStoreAsPublished(foundation.I2NPDatabaseStoreMessage{
		Key: tieDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: privHonest,
	}, false, now, false); err != nil {
		t.Fatal(err)
	}
	if _, gotWire, ok := tieDB.StoredLeaseSet(tieDest.Hash()); !ok || !bytes.Equal(gotWire, privHonest) {
		t.Fatal("newer publishedLeases canary overrode privateLeases")
	}
	if err := tieDB.AdmitLocalLeaseSet(foundation.I2NPDatabaseStoreMessage{
		Key: tieDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: privHonest,
	}, now); err != nil {
		t.Fatal(err)
	}
	// ExpireLeases sweeps all 3 SubDBs (publishedLeases, privateLeases, localLeases).
	if removed := tieDB.ExpireLeases(now + 700_000); removed != 3 {
		t.Fatalf("ExpireLeases across all 3 SubDBs removed %d, want 3", removed)
	}

	// 8. Identical fast paths (both HandleDatabaseStoreAsPublished and AdmitLocalLeaseSet)
	// enforce Published <= seenAt + 60s on a 2-minute clock step-back for LS2, MetaLS, and ELS2.
	stepBackDB := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	ls2Store := foundation.I2NPDatabaseStoreMessage{Key: tieDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: privHonest}
	if err := stepBackDB.HandleDatabaseStoreAsPublished(ls2Store, true, now, true); err != nil {
		t.Fatal(err)
	}
	if err := stepBackDB.AdmitLocalLeaseSet(ls2Store, now); err != nil {
		t.Fatal(err)
	}
	// 10-minute lease re-admitted at now - 2m passes validateLeaseSetRange (+12m <= +16m)
	// but MUST fail Published <= seenAt + 60s on both fast paths.
	if err := stepBackDB.HandleDatabaseStoreAsPublished(ls2Store, true, now-120_000, true); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("identical LS2 fast path at now-2m = %v, want ErrLeaseSetFuture", err)
	}
	if err := stepBackDB.AdmitLocalLeaseSet(ls2Store, now-120_000); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("identical local LS2 fast path at now-2m = %v, want ErrLeaseSetFuture", err)
	}
	metaStore := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreMetaLeaseSet, Data: shortMeta}
	if err := stepBackDB.HandleDatabaseStoreAsPublished(metaStore, true, now, true); err != nil {
		t.Fatal(err)
	}
	if err := stepBackDB.HandleDatabaseStoreAsPublished(metaStore, true, now-120_000, true); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("identical MetaLS fast path at now-2m = %v, want ErrLeaseSetFuture", err)
	}
	elsDest, _, elsLocal, elsBase := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer elsDest.ReleaseSensitive()
	elsBuf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	// Use 10m lease so ELS2 passes validateLeaseSetRange (+10m <= +16m) at elsBase.
	if err := elsLocal.innerLeaseSet().ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: elsBase + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	elsN, err := elsLocal.MarshalTo(elsBuf, elsBase)
	if err != nil {
		t.Fatal(err)
	}
	elsParsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(elsBuf[:elsN])
	if err != nil {
		t.Fatal(err)
	}
	elsStore := foundation.I2NPDatabaseStoreMessage{Key: elsParsed.Hash(), Type: foundation.I2NPStoreEncryptedLeaseSet, Data: elsBuf[:elsN]}
	if err := stepBackDB.HandleDatabaseStoreAsPublished(elsStore, true, elsBase, true); err != nil {
		t.Fatal(err)
	}
	if err := stepBackDB.AdmitLocalLeaseSet(elsStore, elsBase); err != nil {
		t.Fatal(err)
	}
	if err := stepBackDB.HandleDatabaseStoreAsPublished(elsStore, true, elsBase-120_000, true); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("identical ELS2 fast path at now-2m = %v, want ErrLeaseSetFuture", err)
	}
	if err := stepBackDB.AdmitLocalLeaseSet(elsStore, elsBase-120_000); !errors.Is(err, ErrLeaseSetFuture) {
		t.Fatalf("identical local ELS2 fast path at now-2m = %v, want ErrLeaseSetFuture", err)
	}
}

func TestDatabaseExpireLeasesPrunesLocalLastPublished(t *testing.T) {
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local2, err := NewLocalLeaseSet2(dest)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(1_750_000_000_000)
	if err := local2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 300_000},
	}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local2.MarshalTo(buf, now, dest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	db := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	store := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: buf[:n]}
	if err := db.AdmitLocalLeaseSet(store, now); err != nil {
		t.Fatal(err)
	}

	// While active in localLeases, ExpireLeases retains localLastPublished.
	db.ExpireLeases(now + 120_000)
	if sec, ok := db.localLeaseSetPublishedSec(dest.Hash(), foundation.I2NPStoreLeaseSet2); !ok || sec != now/1000 {
		t.Fatalf("active localLastPublished = (%d, %t), want (%d, true)", sec, ok, now/1000)
	}

	// After removal, localLastPublished survives within the 60s clock-fudge window.
	db.RemoveLocalLeaseSet(dest.Hash())
	db.ExpireLeases(now + LeaseSetClockFudgeMillis)
	if sec, ok := db.localLeaseSetPublishedSec(dest.Hash(), foundation.I2NPStoreLeaseSet2); !ok || sec != now/1000 {
		t.Fatalf("within-fudge localLastPublished = (%d, %t), want (%d, true)", sec, ok, now/1000)
	}

	// Once past the 60s fudge window and inactive, ExpireLeases prunes the entry.
	db.ExpireLeases(now + LeaseSetClockFudgeMillis + 1_000)
	if sec, ok := db.localLeaseSetPublishedSec(dest.Hash(), foundation.I2NPStoreLeaseSet2); ok {
		t.Fatalf("stale inactive localLastPublished survived ExpireLeases: sec=%d", sec)
	}
}

func TestDatabaseRejectsUnpublishedFlagOnFloodfillAdmission(t *testing.T) {
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	now := uint64(1_750_000_000_000)
	pubSec := uint32(now / 1000)

	// Build a valid signed LeaseSet2 carrying Proposal 123 FLAG_UNPUBLISHED (0x0002).
	id, err := dest.Identity()
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	body = append(body, id.Bytes()...)
	body = binary.BigEndian.AppendUint32(body, pubSec)
	body = binary.BigEndian.AppendUint16(body, 600)
	body = binary.BigEndian.AppendUint16(body, leaseSetUnpublishedFlag)
	body = binary.BigEndian.AppendUint16(body, 0) // empty options mapping
	body = append(body, 1)                        // 1 encryption key (X25519)
	body = binary.BigEndian.AppendUint16(body, uint16(foundation.CryptoX25519))
	body = binary.BigEndian.AppendUint16(body, 32)
	body = append(body, make([]byte, 32)...)
	body = append(body, 1) // 1 lease
	gw := foundation.Hash{7}
	body = append(body, gw[:]...)
	body = binary.BigEndian.AppendUint32(body, 42)
	body = binary.BigEndian.AppendUint32(body, pubSec+600)
	signed := append([]byte{byte(foundation.I2NPStoreLeaseSet2)}, body...)
	sig, err := dest.Sign(signed)
	if err != nil {
		t.Fatal(err)
	}
	wireLS2 := append(body, sig...)
	store := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: wireLS2}

	db := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := db.HandleDatabaseStoreAsPublished(store, true, now, true); !errors.Is(err, ErrLeaseSetUnpublished) {
		t.Fatalf("published admission of FLAG_UNPUBLISHED LS2 = %v, want ErrLeaseSetUnpublished", err)
	}
	if _, _, ok := db.StoredPublishedLeaseSet(dest.Hash(), now); ok {
		t.Fatal("FLAG_UNPUBLISHED LS2 entered publishedLeases")
	}
	// Private/Garlic admission (published == false) MUST still accept FLAG_UNPUBLISHED.
	if err := db.HandleDatabaseStoreAsPublished(store, false, now, false); err != nil {
		t.Fatalf("private admission of FLAG_UNPUBLISHED LS2 = %v, want nil", err)
	}
	if _, ok := db.LeaseSet2(dest.Hash()); !ok {
		t.Fatal("FLAG_UNPUBLISHED LS2 missing from privateLeases")
	}
	// admitLocalAndPublishedLeaseSet admits locally without mirroring FLAG_UNPUBLISHED into publishedLeases.
	localDB := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := localDB.admitLocalAndPublishedLeaseSet(store, now); err != nil {
		t.Fatalf("admitLocalAndPublishedLeaseSet(FLAG_UNPUBLISHED) = %v, want nil", err)
	}
	if _, _, ok := localDB.StoredLocalLeaseSet(dest.Hash()); !ok {
		t.Fatal("FLAG_UNPUBLISHED LS2 missing from localLeases")
	}
	if _, _, ok := localDB.StoredPublishedLeaseSet(dest.Hash(), now); ok {
		t.Fatal("FLAG_UNPUBLISHED LS2 mirrored into publishedLeases")
	}

	// MetaLeaseSet FLAG_UNPUBLISHED: rejected on published admission, accepted on private.
	var metaBody []byte
	metaBody = append(metaBody, id.Bytes()...)
	metaBody = binary.BigEndian.AppendUint32(metaBody, pubSec)
	metaBody = binary.BigEndian.AppendUint16(metaBody, 600)
	metaBody = binary.BigEndian.AppendUint16(metaBody, leaseSetUnpublishedFlag)
	metaBody = binary.BigEndian.AppendUint16(metaBody, 0) // empty options
	metaBody = append(metaBody, 1)                        // 1 meta entry
	metaBody = append(metaBody, gw[:]...)
	metaBody = append(metaBody, 0, 0, 3, 1) // type=3 LS2, cost=1
	metaBody = binary.BigEndian.AppendUint32(metaBody, pubSec+600)
	metaBody = append(metaBody, 0) // 0 revocations
	metaSigned := append([]byte{byte(foundation.I2NPStoreMetaLeaseSet)}, metaBody...)
	metaSig, err := dest.Sign(metaSigned)
	if err != nil {
		t.Fatal(err)
	}
	metaStore := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreMetaLeaseSet, Data: append(metaBody, metaSig...)}
	metaDB := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := metaDB.HandleDatabaseStoreAsPublished(metaStore, true, now, true); !errors.Is(err, ErrLeaseSetUnpublished) {
		t.Fatalf("published admission of FLAG_UNPUBLISHED MetaLS = %v, want ErrLeaseSetUnpublished", err)
	}
	if err := metaDB.HandleDatabaseStoreAsPublished(metaStore, false, now, false); err != nil {
		t.Fatalf("private admission of FLAG_UNPUBLISHED MetaLS = %v, want nil", err)
	}

	// EncryptedLeaseSet FLAG_UNPUBLISHED: rejected unconditionally on both published and private.
	elsDest, _, elsLocal, elsBase := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer elsDest.ReleaseSensitive()
	if err := elsLocal.innerLeaseSet().ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: elsBase + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	elsBuf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	elsN, err := elsLocal.MarshalTo(elsBuf, elsBase)
	if err != nil {
		t.Fatal(err)
	}
	elsParsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(elsBuf[:elsN])
	if err != nil {
		t.Fatal(err)
	}
	elsPriv, elsBlinded, err := elsDest.EncryptedLeaseSetBlinding(time.Unix(int64(elsParsed.Published), 0).UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(elsPriv[:])
	var unpubELS []byte
	unpubELS = binary.BigEndian.AppendUint16(unpubELS, uint16(foundation.SigningRedDSASHA512Ed25519))
	unpubELS = append(unpubELS, elsBlinded[:]...)
	unpubELS = binary.BigEndian.AppendUint32(unpubELS, elsParsed.Published)
	unpubELS = binary.BigEndian.AppendUint16(unpubELS, elsParsed.Expires)
	unpubELS = binary.BigEndian.AppendUint16(unpubELS, leaseSetUnpublishedFlag)
	unpubELS = binary.BigEndian.AppendUint16(unpubELS, uint16(len(elsParsed.EncryptedData)))
	unpubELS = append(unpubELS, elsParsed.EncryptedData...)
	unpubELSSig, err := foundation.Red25519Sign(elsPriv, append([]byte{byte(foundation.I2NPStoreEncryptedLeaseSet)}, unpubELS...))
	if err != nil {
		t.Fatal(err)
	}
	unpubELSWire := append(unpubELS, unpubELSSig...)
	unpubELSParsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(unpubELSWire)
	if err != nil {
		t.Fatal(err)
	}
	unpubELSStore := foundation.I2NPDatabaseStoreMessage{Key: unpubELSParsed.Hash(), Type: foundation.I2NPStoreEncryptedLeaseSet, Data: unpubELSWire}
	elsDB := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := elsDB.HandleDatabaseStoreAsPublished(unpubELSStore, true, elsBase, true); !errors.Is(err, ErrLeaseSetUnpublished) {
		t.Fatalf("published admission of FLAG_UNPUBLISHED ELS2 = %v, want ErrLeaseSetUnpublished", err)
	}
	if err := elsDB.HandleDatabaseStoreAsPublished(unpubELSStore, false, elsBase, false); !errors.Is(err, ErrLeaseSetUnpublished) {
		t.Fatalf("private admission of FLAG_UNPUBLISHED ELS2 = %v, want ErrLeaseSetUnpublished", err)
	}
}

func TestDatabasePerDestinationPrivateSubDBIsolation(t *testing.T) {
	now := uint64(1_750_000_000_000)
	target, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer target.ReleaseSensitive()
	ls2, err := NewLocalLeaseSet2(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := ls2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 300_000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := ls2.MarshalTo(raw, now, target.Sign)
	if err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: target.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}

	destA := foundation.Hash{0x11}
	destB := foundation.Hash{0x22}
	db := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := db.AdmitPrivateLeaseSet(destA, store, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.LeaseSet2For(destA, target.Hash()); !ok {
		t.Fatal("target missing from destA private SubDB")
	}
	if _, ok := db.LeaseSet2For(destB, target.Hash()); ok {
		t.Fatal("destA private SubDB leaked into destB private SubDB")
	}
	if _, ok := db.LeaseSet2(target.Hash()); ok {
		t.Fatal("destA private SubDB leaked into default private SubDB")
	}
	if _, _, ok := db.StoredPublishedLeaseSet(target.Hash(), now); ok {
		t.Fatal("destA private SubDB leaked into publishedLeases")
	}

	// Admit into destB as well; RemovePrivateSubDB(destA) must only clear destA.
	if err := db.AdmitPrivateLeaseSet(destB, store, now); err != nil {
		t.Fatal(err)
	}
	db.RemovePrivateSubDB(destA)
	if _, ok := db.LeaseSet2For(destA, target.Hash()); ok {
		t.Fatal("destA private SubDB survived RemovePrivateSubDB")
	}
	if _, ok := db.LeaseSet2For(destB, target.Hash()); !ok {
		t.Fatal("RemovePrivateSubDB(destA) disturbed destB private SubDB")
	}

	// ExpireLeases sweeps expired per-destination entries and deletes empty maps.
	if removed := db.ExpireLeases(now + 400_000); removed != 1 {
		t.Fatalf("ExpireLeases removed = %d, want 1", removed)
	}
	db.leasesMu.RLock()
	remainingMaps := len(db.privateSubDBs)
	db.leasesMu.RUnlock()
	if remainingMaps != 0 {
		t.Fatalf("empty privateSubDBs map retained after ExpireLeases: len=%d", remainingMaps)
	}
}

func TestDatabasePrivateSubDBBoundsAndRegistrationLifecycle(t *testing.T) {
	now := uint64(1_750_000_000_000)
	destA := foundation.Hash{0x11}
	destB := foundation.Hash{0x22}

	makeSignedLS2 := func(t *testing.T, unpublished bool) (foundation.Hash, foundation.I2NPDatabaseStoreMessage) {
		t.Helper()
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		ls2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		ls2.SetUnpublished(unpublished)
		if err := ls2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
			{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 300_000},
		}); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n, err := ls2.MarshalTo(raw, now, dest.Sign)
		if err != nil {
			t.Fatal(err)
		}
		return dest.Hash(), foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
	}

	// 1. LocalLeaseSet2.SetUnpublished(true) emits FLAG_UNPUBLISHED (0x0002),
	// is rejected on floodfill admission, accepted in local/private SubDBs, and
	// hidden from co-located destinations.
	unpubHash, unpubStore := makeSignedLS2(t, true)
	pubDB := NewDatabaseForNetwork(foundation.Hash{9}, DefaultBucketCapacity, 2)
	if err := pubDB.HandleDatabaseStore(unpubStore, true, now); !errors.Is(err, ErrLeaseSetUnpublished) {
		t.Fatalf("floodfill HandleDatabaseStore(SetUnpublished LS2) = %v, want ErrLeaseSetUnpublished", err)
	}
	if err := pubDB.AdmitLocalLeaseSet(unpubStore, now); err != nil {
		t.Fatalf("AdmitLocalLeaseSet(SetUnpublished LS2) = %v", err)
	}
	if _, ok := pubDB.LeaseSet2For(unpubHash, unpubHash); !ok {
		t.Fatal("unpublished local LS2 missing for its own owner")
	}
	if _, ok := pubDB.LeaseSet2For(destA, unpubHash); ok {
		t.Fatal("unpublished local LS2 leaked to different co-located owner")
	}

	// 2. On public netId=2 or whenever SetIsolateCrossLocalLeases(true) is
	// enabled, published localLeases do not short-circuit cross-destination
	// lookups (preventing local co-location timing bypass).
	pubLocalHash, pubLocalStore := makeSignedLS2(t, false)
	if err := pubDB.AdmitLocalLeaseSet(pubLocalStore, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := pubDB.LeaseSet2For(pubLocalHash, pubLocalHash); !ok {
		t.Fatal("public local LS2 missing for own owner")
	}
	if _, ok := pubDB.LeaseSet2For(destA, pubLocalHash); ok {
		t.Fatal("public netId=2 localLeases short-circuited cross-destination lookup")
	}
	isoDB := NewDatabaseForNetwork(foundation.Hash{9}, DefaultBucketCapacity, 42)
	isoDB.SetIsolateCrossLocalLeases(true)
	if err := isoDB.AdmitLocalLeaseSet(pubLocalStore, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := isoDB.LeaseSet2For(pubLocalHash, pubLocalHash); !ok {
		t.Fatal("isolated local LS2 missing for own owner")
	}
	if _, ok := isoDB.LeaseSet2For(destA, pubLocalHash); ok {
		t.Fatal("SetIsolateCrossLocalLeases(true) leaked localLeases to different co-located owner")
	}

	// 3. RegisterPrivateSubDB / RemovePrivateSubDB prevents shutdown resurrection
	// by unregistered or removed owners and pins generation across restarts.
	regDB := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	genA1 := regDB.RegisterPrivateSubDB(destA)
	genB1 := regDB.RegisterPrivateSubDB(destB)
	if genA1 == 0 || genB1 <= genA1 {
		t.Fatalf("RegisterPrivateSubDB generations = (%d, %d), want strictly increasing non-zero", genA1, genB1)
	}
	targetHash, targetStore := makeSignedLS2(t, false)
	if err := regDB.AdmitPrivateLeaseSet(destA, targetStore, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := regDB.LeaseSet2For(destA, targetHash); !ok {
		t.Fatal("registered destA SubDB missing admitted target")
	}
	regDB.RemovePrivateSubDB(destA)
	// Late store for removed destA must fail with ErrPrivateSubDBInactive and must NOT resurrect privateSubDBs[destA].
	if err := regDB.AdmitPrivateLeaseSet(destA, targetStore, now+1_000); !errors.Is(err, ErrPrivateSubDBInactive) {
		t.Fatalf("late AdmitPrivateLeaseSet(removed destA) = %v, want ErrPrivateSubDBInactive", err)
	}
	regDB.leasesMu.RLock()
	_, resurrected := regDB.privateSubDBs[destA]
	regDB.leasesMu.RUnlock()
	if resurrected {
		t.Fatal("late store resurrected removed privateSubDBs[destA]")
	}
	// Unregistered owner cannot allocate a SubDB once registration is active.
	if err := regDB.AdmitPrivateLeaseSet(foundation.Hash{0x99}, targetStore, now+1_000); !errors.Is(err, ErrPrivateSubDBInactive) {
		t.Fatalf("unregistered owner store = %v, want ErrPrivateSubDBInactive", err)
	}
	regDB.leasesMu.RLock()
	_, unregCreated := regDB.privateSubDBs[foundation.Hash{0x99}]
	regDB.leasesMu.RUnlock()
	if unregCreated {
		t.Fatal("unregistered owner allocated a privateSubDB")
	}
	// Re-registering destA creates a fresh clean SubDB with a higher generation;
	// stale generation replies must be rejected while the new generation succeeds.
	if err := regDB.AdmitPrivateLeaseSet(destB, targetStore, now); err != nil {
		t.Fatal(err)
	}
	genA2 := regDB.RegisterPrivateSubDB(destA)
	if genA2 <= genB1 {
		t.Fatalf("re-registered destA generation = %d, want > %d", genA2, genB1)
	}
	if _, ok := regDB.LeaseSet2For(destA, targetHash); ok {
		t.Fatal("re-registered destA retained stale entry")
	}
	if err := regDB.HandleDatabaseStoreForOwnerGeneration(destA, genA1, targetStore, false, now, false); !errors.Is(err, ErrPrivateSubDBInactive) {
		t.Fatalf("stale generation LS2 store = %v, want ErrPrivateSubDBInactive", err)
	}
	if _, ok := regDB.LeaseSet2For(destA, targetHash); ok {
		t.Fatal("stale generation LS2 store entered restarted destA SubDB")
	}
	staleRI := foundation.I2NPDatabaseStoreMessage{Key: foundation.Hash{0x55}, Type: foundation.I2NPStoreRouterInfo, Data: []byte("invalid-gzip")}
	if err := regDB.HandleDatabaseStoreForOwnerGeneration(destA, genA1, staleRI, false, now, false); !errors.Is(err, ErrPrivateSubDBInactive) {
		t.Fatalf("stale generation private RouterInfo store = %v, want ErrPrivateSubDBInactive", err)
	}
	if err := regDB.HandleDatabaseStoreForOwnerGeneration(destA, genA2, targetStore, false, now, false); err != nil {
		t.Fatalf("current generation LS2 store = %v, want nil", err)
	}
	if _, ok := regDB.LeaseSet2For(destA, targetHash); !ok {
		t.Fatal("current generation LS2 store missing from restarted destA SubDB")
	}
	if _, ok := regDB.LeaseSet2For(destB, targetHash); !ok {
		t.Fatal("destB SubDB disturbed by destA lifecycle")
	}

	// 4. Per-destination privateSubDBs byte and entry caps bound memory without
	// evicting another co-located destination.
	bounded := newBoundedLeaseTable(defaultPrivateSubDBMaxEntries, 1024)
	for i := range 10 {
		k := foundation.Hash{byte(i + 1)}
		bounded.storeLocked(k, leaseEntry{raw: make([]byte, 300), version: now + uint64(i)*1000, earliest: now, latest: now + 60_000, expires: now + 60_000, typeID: foundation.I2NPStoreLeaseSet2}, uint64(i+1))
	}
	if bounded.totalBytes > 1024 || len(bounded.leases) > 3 {
		t.Fatalf("bounded leaseTable exceeded 1024B cap: bytes=%d entries=%d", bounded.totalBytes, len(bounded.leases))
	}
	// Replacing an entry with a larger wire payload also enforces maxBytes.
	bounded.storeLocked(foundation.Hash{10}, leaseEntry{raw: make([]byte, 900), version: now + 20_000, earliest: now, latest: now + 60_000, expires: now + 60_000, typeID: foundation.I2NPStoreLeaseSet2}, 20)
	if bounded.totalBytes != 900 || len(bounded.leases) != 1 {
		t.Fatalf("in-place growth did not enforce maxBytes: bytes=%d entries=%d", bounded.totalBytes, len(bounded.leases))
	}

	// 5. Proposal 123 FLAG_BLINDED (0x0004) without FLAG_UNPUBLISHED is rejected
	// on floodfill LS2 admission while permitted privately.
	blindedDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer blindedDest.ReleaseSensitive()
	blindedID, err := blindedDest.Identity()
	if err != nil {
		t.Fatal(err)
	}
	x25519Pub, err := blindedDest.CryptoPublic(foundation.CryptoX25519)
	if err != nil {
		t.Fatal(err)
	}
	pubSec := uint32(now / 1000)
	var body []byte
	body = append(body, blindedID.Bytes()...)
	body = binary.BigEndian.AppendUint32(body, pubSec)
	body = binary.BigEndian.AppendUint16(body, 600)
	body = binary.BigEndian.AppendUint16(body, leaseSetBlindedFlag)
	body = binary.BigEndian.AppendUint16(body, 0)
	body = append(body, 1)
	body = binary.BigEndian.AppendUint16(body, uint16(foundation.CryptoX25519))
	body = binary.BigEndian.AppendUint16(body, uint16(len(x25519Pub)))
	body = append(body, x25519Pub[:]...)
	body = append(body, 1)
	gw := foundation.Hash{1}
	body = append(body, gw[:]...)
	body = binary.BigEndian.AppendUint32(body, 7)
	body = binary.BigEndian.AppendUint32(body, pubSec+600)
	sig, err := blindedDest.Sign(append([]byte{byte(foundation.I2NPStoreLeaseSet2)}, body...))
	if err != nil {
		t.Fatal(err)
	}
	blindedStore := foundation.I2NPDatabaseStoreMessage{Key: blindedDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: append(body, sig...)}
	blindedDB := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := blindedDB.HandleDatabaseStoreAsPublished(blindedStore, true, now, true); !errors.Is(err, ErrLeaseSetUnpublished) {
		t.Fatalf("floodfill admission of FLAG_BLINDED LS2 = %v, want ErrLeaseSetUnpublished", err)
	}
	if err := blindedDB.HandleDatabaseStoreAsPublished(blindedStore, false, now, false); err != nil {
		t.Fatalf("private admission of FLAG_BLINDED LS2 = %v, want nil", err)
	}
}

func TestDatabaseEncryptedLeaseSetFutureAndClockFudgeAdmission(t *testing.T) {
	var nilDB *Database
	if nilDB.LocalLeaseSetMatches(foundation.I2NPDatabaseStoreMessage{Data: []byte{1}}) {
		t.Fatal("nil Database.LocalLeaseSetMatches returned true")
	}

	// 1. MetaLS-in-ELS2 with 1-hour lifetime (>15m LS2 cap) must be admitted at
	// Published, halfway through (past 10m), and within the 60s expiry fudge.
	dest, _, localELS, base := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer dest.ReleaseSensitive()
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := localELS.MarshalTo(raw, base)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(raw[:n])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Expires != 3600 {
		t.Fatalf("encryptedTestSet Expires = %d, want 3600", parsed.Expires)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: parsed.Hash(), Type: foundation.I2NPStoreEncryptedLeaseSet, Data: raw[:n]}
	db := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := db.HandleDatabaseStore(store, true, base); err != nil {
		t.Fatalf("admit 1h ELS2 at Published: %v", err)
	}
	dbMid := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := dbMid.HandleDatabaseStore(store, true, base+20*60_000); err != nil {
		t.Fatalf("admit 1h ELS2 at Published+20m: %v", err)
	}
	dbFudge := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := dbFudge.HandleDatabaseStore(store, true, base+3600_000); err != nil {
		t.Fatalf("admit 1h ELS2 at Published+Expires (within 60s clock fudge): %v", err)
	}

	// 2. Standard 10m ELS2 must honor the 60s post-expiry clock fudge window and
	// reject strictly once past Expires + 60s.
	dest10, _, localELS10, base10 := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer dest10.ReleaseSensitive()
	if err := localELS10.innerLeaseSet().ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: base10 + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	n10, err := localELS10.MarshalTo(raw, base10)
	if err != nil {
		t.Fatal(err)
	}
	parsed10, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(raw[:n10])
	if err != nil {
		t.Fatal(err)
	}
	store10 := foundation.I2NPDatabaseStoreMessage{Key: parsed10.Hash(), Type: foundation.I2NPStoreEncryptedLeaseSet, Data: raw[:n10]}
	db10 := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := db10.HandleDatabaseStore(store10, true, base10+600_000); err != nil {
		t.Fatalf("admit 10m ELS2 at Published+600s (within 60s clock fudge): %v", err)
	}
	db10Expired := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := db10Expired.HandleDatabaseStore(store10, true, base10+600_000+LeaseSetClockFudgeMillis); !errors.Is(err, ErrLeaseSetExpired) {
		t.Fatalf("admit 10m ELS2 past 60s clock fudge = %v, want ErrLeaseSetExpired", err)
	}

	// 3. Exact Offline.Expires * 1000 == seenAt boundary must reject on
	// HandleDatabaseStore, AdmitLocalLeaseSet, and StoredPublishedLeaseSet.
	const offSec = uint32(4_000_000_000)
	const offNow = (uint64(offSec) - 60) * 1000
	offDest := offlineTestDestination(t, offSec)
	defer offDest.ReleaseSensitive()
	offLS2, err := NewLocalLeaseSet2(offDest)
	if err != nil {
		t.Fatal(err)
	}
	if err := offLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: uint64(offSec) * 1000},
	}); err != nil {
		t.Fatal(err)
	}
	offN, err := offLS2.MarshalTo(raw, offNow, offDest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	offStore := foundation.I2NPDatabaseStoreMessage{Key: offDest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:offN]}
	offDB := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := offDB.HandleDatabaseStore(offStore, true, offNow); err != nil {
		t.Fatalf("admit live offline LS2: %v", err)
	}
	exactExpiry := uint64(offSec) * 1000
	if _, _, ok := offDB.StoredPublishedLeaseSet(offStore.Key, exactExpiry); ok {
		t.Fatal("StoredPublishedLeaseSet served offline LS2 at exact Offline.Expires boundary")
	}
	if err := offDB.HandleDatabaseStore(offStore, true, exactExpiry); !errors.Is(err, ErrLeaseSetExpired) {
		t.Fatalf("HandleDatabaseStore at exact Offline.Expires = %v, want ErrLeaseSetExpired", err)
	}
	if err := offDB.AdmitLocalLeaseSet(offStore, exactExpiry); !errors.Is(err, ErrLeaseSetExpired) {
		t.Fatalf("AdmitLocalLeaseSet at exact Offline.Expires = %v, want ErrLeaseSetExpired", err)
	}
}
