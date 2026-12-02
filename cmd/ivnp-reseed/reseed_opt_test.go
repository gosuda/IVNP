package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
)

func TestPeerStoreFailedProbeDoesNotIncrementEvictions(t *testing.T) {
	t.Parallel()
	store := NewPeerStore()
	info, raw := createTestRouterInfoWithEndpoint(t, bytes.Repeat([]byte{11}, 32), "LR", "198.51.100.11", "9000", "", 1000)
	if _, added := store.AddOrUpdate(info, raw); !added {
		t.Fatal("expected peer to be added")
	}

	before := store.Evictions()
	store.RecordProbeResult(info.Hash(), false, 0)
	store.RecordProbeResult(info.Hash(), false, 0)
	store.RecordProbeResult(info.Hash(), false, 0)
	if after := store.Evictions(); after != before {
		t.Fatalf("failed probes incremented evictions from %d to %d", before, after)
	}

	// Real eviction (displacement by stronger same-/16 peer) must still increment evictions.
	info2, raw2 := createTestRouterInfoWithEndpoint(t, bytes.Repeat([]byte{12}, 32), "f", "198.51.100.12", "9000", "", 1000)
	if _, added := store.AddOrUpdate(info2, raw2); !added {
		t.Fatal("expected stronger peer to displace failed incumbent")
	}
	if after := store.Evictions(); after != before+1 {
		t.Fatalf("evictions after real displacement = %d, want %d", after, before+1)
	}
}

func TestPeerStoreGetAndVisit(t *testing.T) {
	t.Parallel()
	store := NewPeerStore()
	hashes := make([]foundation.Hash, 0, 5)
	for i := range 5 {
		info, raw := createTestRouterInfoWithEndpoint(
			t,
			bytes.Repeat([]byte{byte(20 + i)}, 32),
			"LR",
			netip.AddrFrom4([4]byte{198, byte(51 + i), 10, 1}).String(),
			"9000",
			"",
			1000,
		)
		if _, added := store.AddOrUpdate(info, raw); !added {
			t.Fatalf("add peer %d failed", i)
		}
		hashes = append(hashes, info.Hash())
	}

	rec, ok := store.Get(hashes[2])
	if !ok || rec.Hash != hashes[2] {
		t.Fatalf("Get(hashes[2]) = (%x, %v)", rec.Hash[:4], ok)
	}
	if _, ok := store.Get(foundation.Hash{0xff}); ok {
		t.Fatal("Get(missing) unexpectedly succeeded")
	}

	visited := 0
	store.Visit(func(*PeerRecord) bool {
		visited++
		return true
	})
	if visited != 5 {
		t.Fatalf("full Visit count = %d, want 5", visited)
	}

	early := 0
	store.Visit(func(*PeerRecord) bool {
		early++
		return early < 2
	})
	if early != 2 {
		t.Fatalf("early-stop Visit count = %d, want 2", early)
	}
}

func TestSubnetBucketOperations(t *testing.T) {
	t.Parallel()
	var b subnetBucket
	h1 := foundation.Hash{1}
	h2 := foundation.Hash{2}
	h3 := foundation.Hash{3}

	// Duplicate adds are idempotent and do not spill into extra.
	b.add(h1)
	b.add(h1)
	if !b.hasPrimary || b.primary != h1 || len(b.extra) != 0 {
		t.Fatalf("after duplicate add(h1): hasPrimary=%v primary=%x extra=%d", b.hasPrimary, b.primary[:1], len(b.extra))
	}

	// Multiple distinct members spill cleanly and deduplicate.
	b.add(h2)
	b.add(h2)
	b.add(h3)
	if len(b.extra) != 2 {
		t.Fatalf("extra len = %d, want 2", len(b.extra))
	}

	// Removing primary promotes from extra.
	if empty := b.remove(h1); empty {
		t.Fatal("bucket should not be empty after removing h1")
	}
	if !b.hasPrimary || len(b.extra) != 1 {
		t.Fatalf("after remove(h1): hasPrimary=%v extra=%d", b.hasPrimary, len(b.extra))
	}

	// Removing remaining members empties bucket.
	if empty := b.remove(h2); empty {
		t.Fatal("bucket should not be empty with 1 member left")
	}
	if empty := b.remove(h3); !empty || b.hasPrimary || len(b.extra) != 0 {
		t.Fatalf("after removing all members: empty=%v hasPrimary=%v extra=%d", empty, b.hasPrimary, len(b.extra))
	}
}

func referenceLeadingZerosXOR(a, b foundation.Hash) int {
	for i := range a {
		if d := a[i] ^ b[i]; d != 0 {
			return i*8 + bits.LeadingZeros8(d)
		}
	}
	return foundation.HashLength * 8
}

func referenceCoverageGapLZ(peers []PeerRecord) int {
	if len(peers) < 2 {
		return foundation.HashLength * 8
	}
	gap := foundation.HashLength * 8
	for i := range peers {
		nearest := 0
		for j := range peers {
			if i == j {
				continue
			}
			if lz := referenceLeadingZerosXOR(peers[i].Hash, peers[j].Hash); lz > nearest {
				nearest = lz
			}
		}
		if nearest < gap {
			gap = nearest
		}
	}
	return gap
}

func TestLeadingZerosXORAllBitPositions(t *testing.T) {
	t.Parallel()
	var base foundation.Hash
	for i := range base {
		base[i] = byte(i*13 + 7)
	}
	if got := leadingZerosXOR(base, base); got != 256 {
		t.Fatalf("identical hashes = %d, want 256", got)
	}
	for bit := range 256 {
		other := base
		other[bit/8] ^= 0x80 >> uint(bit%8)
		got := leadingZerosXOR(base, other)
		want := referenceLeadingZerosXOR(base, other)
		if got != bit || got != want {
			t.Fatalf("bit %d: leadingZerosXOR = %d, want %d", bit, got, want)
		}
	}
}

func TestCoverageGapLZMatchesAllPairs(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 1, 2, 3, 17, 100, 256} {
		peers := makeBenchPeers(n)
		got := coverageGapLZ(peers)
		want := referenceCoverageGapLZ(peers)
		if got != want {
			t.Fatalf("n=%d: coverageGapLZ = %d, want %d", n, got, want)
		}
	}

	// Verify duplicate hashes and clustered prefixes match all-pairs.
	clustered := makeBenchPeers(20)
	clustered[5].Hash = clustered[0].Hash
	for i := 10; i < 15; i++ {
		clustered[i].Hash[0] = 0xAA
		clustered[i].Hash[1] = 0xBB
	}
	if got, want := coverageGapLZ(clustered), referenceCoverageGapLZ(clustered); got != want {
		t.Fatalf("clustered coverageGapLZ = %d, want %d", got, want)
	}
}

func TestTokenBucketRateLimiterReservationAndCancel(t *testing.T) {
	t.Parallel()
	// High rate (200/s => 5ms interval) with burst 4: first 4 must return immediately.
	tb := NewTokenBucketRateLimiter(200, 4)
	ctx := context.Background()
	start := time.Now()
	for range 4 {
		if err := tb.Wait(ctx); err != nil {
			t.Fatalf("burst Wait failed: %v", err)
		}
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("burst of 4 took %v, expected immediate return", elapsed)
	}

	// Concurrent callers beyond burst reserve disjoint slots cleanly.
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for range 6 {
		wg.Go(func() {
			errs <- tb.Wait(ctx)
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Wait failed: %v", err)
		}
	}

	// Canceled context returns immediately without blocking.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tb.Wait(canceledCtx); err == nil {
		t.Fatal("expected error for canceled context")
	}

	// Tight deadline shorter than next slot returns DeadlineExceeded.
	slow := NewTokenBucketRateLimiter(1, 1)
	if err := slow.Wait(ctx); err != nil {
		t.Fatalf("first slow Wait failed: %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer shortCancel()
	if err := slow.Wait(shortCtx); err == nil {
		t.Fatal("expected deadline exceeded error")
	}
}

func TestTokenBucketRateLimiterShortDeadlineRejectsImmediatelyWithoutAdvancing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tb := NewTokenBucketRateLimiter(1, 1)
		if err := tb.Wait(t.Context()); err != nil {
			t.Fatalf("initial burst Wait failed: %v", err)
		}

		tb.mu.Lock()
		slotBefore := tb.nextSlot
		tb.mu.Unlock()

		shortCtx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := tb.Wait(shortCtx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("short-deadline Wait err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed != 0 {
			t.Fatalf("short-deadline Wait blocked for %v, want immediate rejection", elapsed)
		}

		tb.mu.Lock()
		slotAfter := tb.nextSlot
		tb.mu.Unlock()
		if !slotAfter.Equal(slotBefore) {
			t.Fatalf("nextSlot advanced on rejected short-deadline Wait: before=%v after=%v", slotBefore, slotAfter)
		}
	})
}

func TestTokenBucketRateLimiterCanceledWaitersRollBackReservedSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tb := NewTokenBucketRateLimiter(1, 1)
		if err := tb.Wait(t.Context()); err != nil {
			t.Fatalf("initial burst Wait failed: %v", err)
		}

		tb.mu.Lock()
		slotAfterBurst := tb.nextSlot
		tb.mu.Unlock()

		const waiters = 5
		waitCtx, cancel := context.WithCancel(t.Context())
		errs := make(chan error, waiters)
		for range waiters {
			go func() {
				errs <- tb.Wait(waitCtx)
			}()
		}
		synctest.Wait()

		tb.mu.Lock()
		reservedSlot := tb.nextSlot
		tb.mu.Unlock()
		if got, want := reservedSlot.Sub(slotAfterBurst), waiters*time.Second; got != want {
			t.Fatalf("reserved advance = %v, want %v", got, want)
		}

		cancel()
		for range waiters {
			if err := <-errs; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled waiter err = %v, want context.Canceled", err)
			}
		}

		tb.mu.Lock()
		rolledSlot := tb.nextSlot
		tb.mu.Unlock()
		if !rolledSlot.Equal(slotAfterBurst) {
			t.Fatalf("nextSlot after rolling back %d waiters = %v, want %v", waiters, rolledSlot, slotAfterBurst)
		}

		// Subsequent caller must wait only one interval (1s), not 6s.
		start := time.Now()
		if err := tb.Wait(t.Context()); err != nil {
			t.Fatalf("post-cancel Wait failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Fatalf("post-cancel Wait elapsed = %v, want 1s", elapsed)
		}

		// Verify rollback clamps nextSlot to now - burstWindow so extra burst cannot accrue.
		clampCtx, clampCancel := context.WithCancel(t.Context())
		clampErr := make(chan error, 1)
		go func() {
			clampErr <- tb.Wait(clampCtx)
		}()
		synctest.Wait()
		<-time.After(500 * time.Millisecond)
		tb.mu.Lock()
		tb.nextSlot = time.Now().Add(-tb.burstWindow)
		tb.mu.Unlock()
		clampCancel()
		if err := <-clampErr; !errors.Is(err, context.Canceled) {
			t.Fatalf("clamp waiter err = %v, want context.Canceled", err)
		}
		tb.mu.Lock()
		clamped := tb.nextSlot
		floor := time.Now().Add(-tb.burstWindow)
		tb.mu.Unlock()
		if clamped.Before(floor) {
			t.Fatalf("rolled-back nextSlot %v moved earlier than burst floor %v", clamped, floor)
		}
	})
}

func TestReseedServerStatsCacheInvalidation(t *testing.T) {
	t.Parallel()
	store := NewPeerStore()
	srv := NewReseedServer(ServerConfig{
		NetworkID:     2,
		CacheDuration: time.Minute,
		SignerID:      "cache-test@ivnp.test",
	}, store)

	// Initial stats call populates cache.
	s0 := srv.calculateStats()
	if s0.TotalIndexed != 0 || s0.CertificatePEM != "" {
		t.Fatalf("initial stats = indexed:%d cert:%q", s0.TotalIndexed, s0.CertificatePEM)
	}

	// Adding a peer invalidates cache immediately via PeerStore generation.
	info, raw := createTestRouterInfoWithEndpoint(t, bytes.Repeat([]byte{33}, 32), "f", "198.51.100.33", "9000", "", 1000)
	store.AddOrUpdate(info, raw)
	s1 := srv.calculateStats()
	if s1.TotalIndexed != 1 || s1.FloodfillPeers != 1 {
		t.Fatalf("after AddOrUpdate: indexed=%d floodfill=%d", s1.TotalIndexed, s1.FloodfillPeers)
	}

	// Recording a probe result invalidates cache immediately.
	store.RecordProbeResult(info.Hash(), true, 40*time.Millisecond)
	s2 := srv.calculateStats()
	if s2.ReachablePeers != 1 {
		t.Fatalf("after RecordProbeResult: reachable=%d, want 1", s2.ReachablePeers)
	}

	// Updating package invalidates cache immediately.
	srv.UpdatePackage(ReseedPackage{
		GeneratedAt:    time.Now(),
		PeerCount:      1,
		FloodfillCount: 1,
		SU3Data:        []byte("su3"),
		ETag:           `"e1"`,
	})
	s3 := srv.calculateStats()
	if s3.PublishedPeers != 1 || s3.Package.ETag != `"e1"` {
		t.Fatalf("after UpdatePackage: published=%d etag=%q", s3.PublishedPeers, s3.Package.ETag)
	}

	// Setting signing material invalidates cache and serves precomputed strings.
	cert := []byte("CERT-PEM")
	pub := []byte("PUB-PEM")
	srv.SetSigningMaterial(cert, pub)
	s4 := srv.calculateStats()
	if s4.CertificatePEM != "CERT-PEM" || s4.PublicKeyPEM != "PUB-PEM" {
		t.Fatalf("after SetSigningMaterial: cert=%q pub=%q", s4.CertificatePEM, s4.PublicKeyPEM)
	}

	// Registering a dedicated package invalidates cache immediately and stays sorted.
	if err := srv.RegisterDedicatedPackage(106, ReseedPackage{PeerCount: 1, SU3Data: []byte("su3-106"), ETag: `"d106"`}); err != nil {
		t.Fatalf("RegisterDedicatedPackage(106): %v", err)
	}
	if err := srv.RegisterDedicatedPackage(105, ReseedPackage{PeerCount: 2, SU3Data: []byte("su3-105"), ETag: `"d105"`}); err != nil {
		t.Fatalf("RegisterDedicatedPackage(105): %v", err)
	}
	s5 := srv.calculateStats()
	if len(s5.DedicatedNetworks) != 2 || s5.DedicatedNetworks[0].NetworkID != 105 || s5.DedicatedNetworks[1].NetworkID != 106 {
		t.Fatalf("dedicated_networks = %+v, want sorted [105, 106]", s5.DedicatedNetworks)
	}
}

func TestStatsStructLayouts(t *testing.T) {
	t.Parallel()
	pkgType := reflect.TypeOf(PackageStats{})
	if pkgType.Size() > 2048 {
		t.Fatalf("PackageStats size = %d, want <= 2048", pkgType.Size())
	}
	if f, ok := pkgType.FieldByName("BucketDistribution"); !ok || f.Type != reflect.TypeOf([256]uint16{}) {
		t.Fatalf("PackageStats.BucketDistribution type = %v, want [256]uint16", f.Type)
	}
	respType := reflect.TypeOf(DetailedStatsResponse{})
	pkgField, _ := respType.FieldByName("Package")
	kbField, _ := respType.FieldByName("KBuckets")
	if pkgField.Offset >= kbField.Offset {
		t.Fatalf("DetailedStatsResponse.Package offset %d should precede KBuckets offset %d", pkgField.Offset, kbField.Offset)
	}
	if respType.Size() > 3700 {
		t.Fatalf("DetailedStatsResponse size = %d, want <= 3700", respType.Size())
	}
}

func TestDedicatedShouldVerifyPeerSkipsUnchangedPublishedAt(t *testing.T) {
	t.Parallel()
	runner, err := NewDedicatedNetworkRunner(DedicatedRunnerConfig{NetID: 105})
	if err != nil {
		t.Fatal(err)
	}
	var h foundation.Hash
	binary.BigEndian.PutUint64(h[0:8], 0xdeadbeef)

	if !runner.shouldVerifyPeer(h, 5000) {
		t.Fatal("unknown peer should be verified")
	}

	runner.mu.Lock()
	runner.peers[h] = PeerRecord{
		Hash:        h,
		PublishedAt: time.UnixMilli(5000),
	}
	runner.mu.Unlock()

	if runner.shouldVerifyPeer(h, 5000) {
		t.Fatal("unchanged PublishedAt should skip verification")
	}
	if runner.shouldVerifyPeer(h, 4000) {
		t.Fatal("older PublishedAt should skip verification")
	}
	if !runner.shouldVerifyPeer(h, 6000) {
		t.Fatal("newer PublishedAt should trigger verification")
	}
}
