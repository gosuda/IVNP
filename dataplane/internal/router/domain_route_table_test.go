package router

import (
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestDomainRouteTableSlotSliceAndActiveCache(t *testing.T) {
	table := NewDomainRouteTable(DomainRouteTableConfig{MaxRemotes: 2})
	defer table.RetireAll()

	r1 := foundation.Hash{1}
	r2 := foundation.Hash{2}
	r3 := foundation.Hash{3}
	execA1 := &PreparedRouteSender{}
	execA2 := &PreparedRouteSender{}
	execB := &PreparedRouteSender{}
	execC := &PreparedRouteSender{}

	if !table.InstallSlot(r1, "zeta", execA1, true) {
		t.Fatal("InstallSlot(r1, zeta) failed")
	}
	if !table.InstallSlot(r1, "alpha", execB, false) {
		t.Fatal("InstallSlot(r1, alpha) failed")
	}
	if !table.InstallSlot(r1, "mid", execC, false) {
		t.Fatal("InstallSlot(r1, mid) failed")
	}
	if active, ok := table.ActiveNetwork(r1); !ok || active != "zeta" {
		t.Fatalf("ActiveNetwork(r1) = (%q, %t), want (zeta, true)", active, ok)
	}

	// Replacing the active slot with makeActive=false must keep that network
	// active and update the cached active slot pointer to the new replacement.
	if !table.InstallSlot(r1, "zeta", execA2, false) {
		t.Fatal("replace InstallSlot(r1, zeta) failed")
	}
	slot := table.acquireActiveSlot(r1, "")
	if slot == nil || slot.exec != execA2 || slot.network != "zeta" {
		t.Fatalf("acquireActiveSlot(r1) = %+v, want execA2/zeta", slot)
	}
	slot.active.Done()

	// Excluding active picks lexicographically smallest remaining ("alpha") with 0 allocs.
	standby := table.acquireActiveSlot(r1, "zeta")
	if standby == nil || standby.network != "alpha" || standby.exec != execB {
		t.Fatalf("standby = %+v, want alpha/execB", standby)
	}
	standby.active.Done()

	// Retiring the active slot falls back to lexicographically smallest ("alpha").
	table.RetireRemoteSlot(r1, "zeta")
	if active, ok := table.ActiveNetwork(r1); !ok || active != "alpha" {
		t.Fatalf("ActiveNetwork(r1) after retiring zeta = (%q, %t), want (alpha, true)", active, ok)
	}
	if table.HasSlot(r1, "zeta") || !table.HasSlot(r1, "alpha") || !table.HasSlot(r1, "mid") {
		t.Fatal("unexpected HasSlot state after RetireRemoteSlot")
	}

	// SetActiveNetwork promotes standby.
	if !table.SetActiveNetwork(r1, "mid") {
		t.Fatal("SetActiveNetwork(r1, mid) failed")
	}
	if active, ok := table.ActiveNetwork(r1); !ok || active != "mid" {
		t.Fatalf("ActiveNetwork(r1) = (%q, %t), want (mid, true)", active, ok)
	}

	// LRU eviction when inserting r3 beyond MaxRemotes=2.
	if !table.InstallSlot(r2, "alpha", execB, true) {
		t.Fatal("InstallSlot(r2, alpha) failed")
	}
	// Touch r1 so r2 is the oldest.
	s := table.acquireActiveSlot(r1, "")
	s.active.Done()
	if !table.InstallSlot(r3, "alpha", execC, true) {
		t.Fatal("InstallSlot(r3, alpha) failed")
	}
	if table.HasSlot(r2, "alpha") {
		t.Fatal("LRU eviction did not evict r2")
	}
	if !table.HasSlot(r1, "mid") || !table.HasSlot(r3, "alpha") {
		t.Fatal("LRU eviction evicted wrong remote")
	}

	// Verify 0 allocs on hot acquireActiveSlot and fallback scan.
	allocs := testing.AllocsPerRun(100, func() {
		a := table.acquireActiveSlot(r1, "")
		a.active.Done()
		fb := table.acquireActiveSlot(r1, "mid")
		fb.active.Done()
	})
	if allocs != 0 {
		t.Fatalf("acquireActiveSlot allocs/run = %.2f, want 0", allocs)
	}
}

func BenchmarkDomainRouteTableAcquireActiveSlot(b *testing.B) {
	table := NewDomainRouteTable(DomainRouteTableConfig{MaxRemotes: 64})
	defer table.RetireAll()
	remote := foundation.Hash{9}
	exec1 := &PreparedRouteSender{}
	exec2 := &PreparedRouteSender{}
	table.InstallSlot(remote, "public", exec1, true)
	table.InstallSlot(remote, "dedicated", exec2, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		slot := table.acquireActiveSlot(remote, "")
		slot.active.Done()
	}
}
