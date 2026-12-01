package tunnel

import (
	"testing"
)

func TestBuildManagerDrainStopsNewParticipatingAndPrunesExpired(t *testing.T) {
	t.Parallel()
	m := &BuildManager{
		participating:    make(map[uint32]uint64),
		maxParticipating: 8,
	}

	if !m.reserveParticipating(100, 10_000) || !m.reserveParticipating(101, 20_000) {
		t.Fatal("reserveParticipating rejected valid participating tunnel before drain")
	}
	if got := m.ActiveParticipatingCount(5_000); got != 2 {
		t.Fatalf("ActiveParticipatingCount(5000) = %d, want 2", got)
	}

	m.SetDraining(true)
	if !m.Draining() {
		t.Fatal("Draining() = false after SetDraining(true)")
	}
	if m.reserveParticipating(102, 30_000) {
		t.Fatal("reserveParticipating admitted new participating tunnel while draining")
	}
	if got := m.ActiveParticipatingCount(10_000); got != 1 {
		t.Fatalf("ActiveParticipatingCount(10000) = %d, want 1", got)
	}
	if got := m.ActiveParticipatingCount(20_000); got != 0 {
		t.Fatalf("ActiveParticipatingCount(20000) = %d, want 0", got)
	}
}
