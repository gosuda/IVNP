package tunnel

import (
	"slices"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

func TestPoolSortPublishableInboundStrictWeakOrdering(t *testing.T) {
	t.Parallel()

	entryGen := homun.Custom(func(s *homun.Source) Entry {
		hasLatency := s.Draw(gen.Bool())
		var lat uint64
		if hasLatency {
			lat = s.Draw(gen.UintRange[uint64](1, 500))
		}
		return Entry{
			ID:            s.Draw(gen.UintRange[uint32](1, 50)),
			Direction:     Inbound,
			Expires:       s.Draw(gen.UintRange[uint64](1000, 5000)),
			LatencyMicros: lat,
			forceRenew:    s.Draw(gen.Bool()),
		}
	})

	homun.Check(t, func(t *homun.T) {
		entries := t.Draw("entries", gen.UniqueSliceBy(entryGen, 3, 8, func(e Entry) uint32 { return e.ID }))
		perm := t.Draw("perm", gen.Permutation(entries))

		a := slices.Clone(entries)
		b := slices.Clone(perm)
		sortPublishableInbound(a)
		sortPublishableInbound(b)

		for i := range a {
			if a[i].ID != b[i].ID {
				t.FailureID("pool:sort_publishable_inbound_nontransitive")
				t.Fatalf("sortPublishableInbound order depends on input permutation (non-transitive comparator):\n  sorted(entries)=%v\n  sorted(perm)   =%v", a, b)
			}
		}
	}, homun.WithChecks(200), homun.WithSwarm(), homun.WithPropID("pool_sort_publishable_inbound_order"))
}

func TestPeerProfilesSameMillisecondTransportCooldown(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		now := t.Draw("now", gen.UintRange[uint64](1_000, 1_000_000))
		profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 16, Window: 16})
		peer := foundation.Hash{1, 2, 3}
		profiles.RecordTransportSuccess(peer, now)
		profiles.RecordTransportFailure(peer, now)

		if profiles.EligibleAt(peer, now) {
			t.FailureID("profile:same_ms_transport_cooldown_bypass")
			t.Fatalf("EligibleAt(now=%d) returned true immediately after RecordTransportFailure at same ms as prior success", now)
		}
	}, homun.WithChecks(40), homun.WithPropID("peer_profiles_same_ms_cooldown"))
}
