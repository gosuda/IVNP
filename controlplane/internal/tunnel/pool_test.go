package tunnel

import (
	"testing"
)

func TestPoolSelectAndExpire(t *testing.T) {
	p := NewPool(2)
	if err := p.Add(Entry{ID: 1, Direction: Inbound, Expires: 10}, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.Add(Entry{ID: 2, Direction: Outbound, Expires: 20}, 0); err != nil {
		t.Fatal(err)
	}
	e, ok := p.Select(Outbound, 5)
	if !ok || e.ID != 2 {
		t.Fatalf("select=%#v %t", e, ok)
	}
	if n := p.Expire(11); n != 1 {
		t.Fatalf("expire=%d", n)
	}
	if _, ok := p.Get(1, 5); ok {
		t.Fatal("expired tunnel retained")
	}
}

func TestPoolRejectsCapacityWithoutEviction(t *testing.T) {
	p := NewPool(1)
	if err := p.Add(Entry{ID: 1, Direction: Outbound, Expires: 20}, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.Add(Entry{ID: 2, Direction: Outbound, Expires: 10}, 0); err != ErrPoolFull {
		t.Fatalf("capacity error = %v, want %v", err, ErrPoolFull)
	}
	if entry, ok := p.Get(1, 0); !ok || entry.ID != 1 {
		t.Fatalf("existing entry = %#v, %t", entry, ok)
	}
	if _, ok := p.Get(2, 0); ok {
		t.Fatal("rejected entry was retained")
	}
}

func TestPoolPurgesExpiredEntriesBeforeCapacityCheck(t *testing.T) {
	p := NewPool(1)
	if err := p.Add(Entry{ID: 1, Direction: Outbound, Expires: 10}, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.Add(Entry{ID: 2, Direction: Outbound, Expires: 20}, 10); err != nil {
		t.Fatalf("add after expiry = %v", err)
	}
	if _, ok := p.Get(1, 0); ok {
		t.Fatal("expired entry retained")
	}
	if entry, ok := p.Get(2, 10); !ok || entry.ID != 2 {
		t.Fatalf("replacement entry = %#v, %t", entry, ok)
	}
}

func TestPoolReplaceRetiresOnlyNamedEntryAndCanRollback(t *testing.T) {
	p := NewPool(2)
	old := Entry{ID: 1, Direction: Outbound, Expires: 10}
	healthy := Entry{ID: 2, Direction: Outbound, Expires: 20}
	if err := p.Add(old, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.Add(healthy, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Replace(Entry{ID: 3, Direction: Outbound, Expires: 30}, 99, 0); err != ErrPoolFull {
		t.Fatalf("unnamed replacement error = %v, want %v", err, ErrPoolFull)
	}
	replacement := Entry{ID: 3, Direction: Outbound, Expires: 30}
	retired, replaced, err := p.Replace(replacement, old.ID, 0)
	if err != nil || !replaced || retired != old {
		t.Fatalf("replace retired=%#v replaced=%t err=%v", retired, replaced, err)
	}
	if _, ok := p.Get(healthy.ID, 0); !ok {
		t.Fatal("replacement evicted unrelated healthy entry")
	}
	p.RollbackReplace(replacement, retired, replaced, 0)
	if entry, ok := p.Get(old.ID, 0); !ok || entry != old {
		t.Fatalf("rollback entry = %#v, %t", entry, ok)
	}
	if _, ok := p.Get(replacement.ID, 0); ok {
		t.Fatal("rollback retained replacement")
	}
}

func TestOutboundReservePromotesAtRenewalWithoutRetiringAdmittedEntry(t *testing.T) {
	maintainer, pool, _, manager, _ := newPairedMaintainer(t, 0, 1, 10, new(pairedInboundSource), new(pairedOutboundSource))
	defer maintainer.Close()
	defer manager.ReleaseSensitive()
	active := Entry{ID: 1, Direction: Outbound, Expires: 100}
	if err := pool.Add(active, 0); err != nil {
		t.Fatal(err)
	}
	if selected, ok := pool.Select(Outbound, 0); !ok || selected.ID != active.ID {
		t.Fatalf("initial selection = %v, %v", selected.ID, ok)
	}
	backup := Entry{ID: 2, Direction: Outbound, Expires: 200}
	if err := pool.Add(backup, 0); err != nil {
		t.Fatal(err)
	}
	if entries := pool.SelectableOutbound(89); len(entries) != 1 || entries[0].ID != active.ID {
		t.Fatalf("reserve entered normal selection: %v", entries)
	}
	if entries := pool.SelectableOutbound(90); len(entries) != 1 || entries[0].ID != backup.ID {
		t.Fatalf("reserve not promoted at renewal: %v", entries)
	}
	if retained, ok := pool.Get(active.ID, 90); !ok || retained.Expires != 100 {
		t.Fatal("promotion invalidated admitted entry before its expiration")
	}
	if !pool.Remove(backup) {
		t.Fatal("failed active removal")
	}
	if selected, ok := pool.Select(Outbound, 90); !ok || selected.ID != active.ID {
		t.Fatalf("live draining fallback = %v, %v", selected.ID, ok)
	}
}

func TestInboundPublicationBoundsOverlapWithoutDroppingLiveEntries(t *testing.T) {
	pool := NewPool(32)
	for id := uint32(1); id <= 32; id++ {
		if err := pool.Add(Entry{ID: id, Direction: Inbound, Expires: uint64(100 + id)}, 0); err != nil {
			t.Fatal(err)
		}
	}
	published := pool.PublishableInbound(0)
	if len(published) != 16 {
		t.Fatalf("published %d leases, want 16", len(published))
	}
	for _, entry := range published {
		if entry.ID <= 16 {
			t.Fatalf("draining entry %d displaced a newer lease", entry.ID)
		}
	}
	if pool.Count(Inbound, 0) != 32 {
		t.Fatal("publication cap removed live entries")
	}
}

func TestPoolClearResetsActiveOutboundCache(t *testing.T) {
	pool := NewPool(4)
	if err := pool.Add(Entry{ID: 1, Direction: Outbound, Expires: 100}, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := pool.Select(Outbound, 0); !ok {
		t.Fatal("Select did not populate activeOutbound")
	}
	pool.Clear()
	pool.mu.RLock()
	remainingActive := len(pool.activeOutbound)
	pool.mu.RUnlock()
	if remainingActive != 0 {
		t.Fatalf("activeOutbound retained %d entries after Clear(), want 0", remainingActive)
	}
}

func TestPoolRenewalWindowWithoutStandbyStaysLockFreeFastPath(t *testing.T) {
	p := NewPool(4)
	p.configureOutboundPromotion(1, 10)

	active := Entry{ID: 1, Direction: Outbound, Expires: 100}
	if err := p.Add(active, 0); err != nil {
		t.Fatal(err)
	}
	if got, ok := p.Select(Outbound, 0); !ok || got.ID != active.ID {
		t.Fatalf("initial Select = (%v, %t), want ID %d", got.ID, ok, active.ID)
	}
	viewBefore := p.view.Load()
	if viewBefore == nil {
		t.Fatal("poolView not initialized")
	}

	// Inside the renewal window (90..99) with no standby, lookups must stay on
	// the lock-free poolView fast path without rebuilding or allocating.
	for _, now := range []uint64{90, 95, 99} {
		if !viewBefore.outboundValid(now) {
			t.Fatalf("outboundValid(%d) = false with no standby, want true", now)
		}
		if got, ok := p.Select(Outbound, now); !ok || got.ID != active.ID {
			t.Fatalf("Select(%d) = (%d, %t), want ID %d", now, got.ID, ok, active.ID)
		}
		if got, ok := p.SelectLowestLatency(Outbound, now); !ok || got.ID != active.ID {
			t.Fatalf("SelectLowestLatency(%d) = (%d, %t), want ID %d", now, got.ID, ok, active.ID)
		}
		if entries := p.SelectableOutbound(now); len(entries) != 1 || entries[0].ID != active.ID {
			t.Fatalf("SelectableOutbound(%d) = %v, want [ID %d]", now, entries, active.ID)
		}
		if p.view.Load() != viewBefore {
			t.Fatalf("poolView rebuilt unnecessarily at now=%d with no standby", now)
		}
	}
	allocs := testing.AllocsPerRun(100, func() {
		_ = p.SelectableOutbound(95)
		_, _ = p.Select(Outbound, 95)
		_, _ = p.SelectLowestLatency(Outbound, 95)
	})
	if allocs != 0 {
		t.Fatalf("renewal window lookups allocated %.1f allocs/run, want 0", allocs)
	}
	p.mu.Lock()
	changed := p.promoteOutboundLocked(95)
	p.mu.Unlock()
	if changed {
		t.Fatal("promoteOutboundLocked(95) reported change when active set did not change")
	}

	// Adding a fresher standby during the renewal window must promote immediately.
	backup := Entry{ID: 2, Direction: Outbound, Expires: 200}
	if err := p.Add(backup, 95); err != nil {
		t.Fatal(err)
	}
	if entries := p.SelectableOutbound(95); len(entries) != 1 || entries[0].ID != backup.ID {
		t.Fatalf("SelectableOutbound(95) after backup add = %v, want [ID %d]", entries, backup.ID)
	}
	viewAfterBackup := p.view.Load()
	if viewAfterBackup == viewBefore {
		t.Fatal("poolView was not rebuilt after promoting backup")
	}

	// When backup enters its own renewal window (190..199), the older expired
	// active entry still in p.tunnels must not trigger view thrashing.
	if entries := p.SelectableOutbound(195); len(entries) != 1 || entries[0].ID != backup.ID {
		t.Fatalf("SelectableOutbound(195) = %v, want [ID %d]", entries, backup.ID)
	}
	if p.view.Load() != viewAfterBackup {
		t.Fatal("poolView rebuilt during backup renewal window with only older draining entry")
	}

	// True expiry at now=200 must retire backup.
	if entries := p.SelectableOutbound(200); len(entries) != 0 {
		t.Fatalf("SelectableOutbound(200) = %v, want empty after true expiry", entries)
	}
	if _, ok := p.Select(Outbound, 200); ok {
		t.Fatal("Select(200) returned expired outbound tunnel")
	}
	viewAfterExpiry := p.view.Load()
	if entries := p.SelectableOutbound(200); len(entries) != 0 || p.view.Load() != viewAfterExpiry {
		t.Fatal("post-expiry lookups rebuilt poolView unexpectedly")
	}
}
