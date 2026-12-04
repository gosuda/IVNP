package netdb

import (
	"bytes"
	"compress/gzip"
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
