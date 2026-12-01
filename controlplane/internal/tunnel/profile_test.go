package tunnel

import (
	"testing"

	"gosuda.org/ivnp/foundation"
)

type profileReferenceSummary struct {
	profile       PeerProfile
	buildSucc     int
	buildFail     int
	lastBuildFail uint64
}

func summarizeReferenceWindow(ref []Observation) profileReferenceSummary {
	var summary profileReferenceSummary
	summary.profile.Samples = len(ref)
	var latSum uint64
	for _, s := range ref {
		if s.Success {
			summary.profile.Successes++
			latSum += s.LatencyMillis
			if s.Kind == BuildObservation {
				summary.buildSucc++
			}
			continue
		}
		summary.profile.Failures++
		if s.Kind == BuildObservation {
			summary.buildFail++
			summary.lastBuildFail = max(summary.lastBuildFail, s.AtMillis)
		}
	}
	if summary.profile.Successes > 0 {
		summary.profile.MeanLatency = latSum / uint64(summary.profile.Successes)
	}
	return summary
}

func (s profileReferenceSummary) eligibleAt(now uint64) bool {
	if s.buildSucc+s.buildFail < profileBuildMinimumSamples || s.buildFail <= s.buildSucc {
		return true
	}
	return now >= s.lastBuildFail && now-s.lastBuildFail >= profileBuildCooldown
}

func generateDeterministicObservation(state *uint64) Observation {
	next := func() uint64 {
		*state ^= *state << 13
		*state ^= *state >> 7
		*state ^= *state << 17
		return *state
	}
	kind := DeliveryObservation
	if next()&1 == 0 {
		kind = BuildObservation
	}
	return Observation{
		Kind:          kind,
		Success:       next()%3 != 0,
		LatencyMillis: next() % 5_000,
		AtMillis:      uint64(10_000) + (next() % 500),
	}
}

func assertProfileMatchesReference(t *testing.T, step int, profiles *PeerProfiles, peer foundation.Hash, ref []Observation) {
	t.Helper()
	want := summarizeReferenceWindow(ref)
	got, ok := profiles.Snapshot(peer)
	if !ok || got != want.profile {
		t.Fatalf("step %d: Snapshot = %+v (%t), want %+v", step, got, ok, want.profile)
	}
	for _, checkNow := range []uint64{want.lastBuildFail, want.lastBuildFail + profileBuildCooldown - 1, want.lastBuildFail + profileBuildCooldown} {
		if gotElig, wantElig := profiles.BuildEligibleAt(peer, checkNow), want.eligibleAt(checkNow); gotElig != wantElig {
			t.Fatalf("step %d now=%d: BuildEligibleAt = %t, want %t (buildSucc=%d buildFail=%d lastFail=%d)", step, checkNow, gotElig, wantElig, want.buildSucc, want.buildFail, want.lastBuildFail)
		}
	}
}

func TestPeerProfilesRollingWindowMatchesReferenceAcrossWrapAndOutOfOrder(t *testing.T) {
	const window = 6
	profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 4, Window: window})
	peer := foundation.Hash{0x42}

	var ref []Observation
	state := uint64(0x9e3779b97f4a7c15)
	for step := range 200 {
		obs := generateDeterministicObservation(&state)
		profiles.Record(peer, obs)
		if len(ref) == window {
			ref = append(ref[1:], obs)
		} else {
			ref = append(ref, obs)
		}
		assertProfileMatchesReference(t, step, profiles, peer, ref)
	}
}

func TestPeerProfilesRingSlotReuseBoundsSlabUnderEviction(t *testing.T) {
	const (
		maxPeers = 8
		window   = 16
	)
	profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: maxPeers, Window: window})
	for i := range 200 {
		var peer foundation.Hash
		peer[0] = byte(i)
		peer[1] = byte(i >> 8)
		if peer == (foundation.Hash{}) {
			peer[2] = 1
		}
		profiles.Record(peer, Observation{Kind: BuildObservation, Success: i%2 == 0, LatencyMillis: uint64(10 + i%100), AtMillis: uint64(1_000 + i)})
	}
	profiles.mu.RLock()
	peerCount := len(profiles.peers)
	slabLen := len(profiles.ringSamples)
	freeCount := len(profiles.freeRings)
	profiles.mu.RUnlock()

	if peerCount != maxPeers {
		t.Fatalf("peer count = %d, want %d", peerCount, maxPeers)
	}
	if slabLen != maxPeers*window {
		t.Fatalf("ringSamples len = %d, want bounded %d", slabLen, maxPeers*window)
	}
	if freeCount != 0 {
		t.Fatalf("freeRings len = %d, want 0 when at capacity", freeCount)
	}
}

func TestPeerProfilesMeanRTTMicrosUsesTransportEWMAAndProfileFallback(t *testing.T) {
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 8})
	peer := foundation.Hash{7}
	if rtt, ok := profiles.MeanRTTMicros(peer); ok || rtt != 0 {
		t.Fatalf("empty MeanRTTMicros = (%d, %t), want (0, false)", rtt, ok)
	}
	profiles.RecordSuccess(peer, 40)
	profiles.RecordSuccess(peer, 60)
	if rtt, ok := profiles.MeanRTTMicros(peer); !ok || rtt != 50_000 {
		t.Fatalf("profile fallback MeanRTTMicros = (%d, %t), want (50000, true)", rtt, ok)
	}
	profiles.RecordTransportRTT(peer, 12_000)
	if rtt, ok := profiles.MeanRTTMicros(peer); !ok || rtt != 12_000 {
		t.Fatalf("transport EWMA MeanRTTMicros = (%d, %t), want (12000, true)", rtt, ok)
	}
}

func BenchmarkPeerProfilesEligibleAt(b *testing.B) {
	profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 512, Window: 32})
	peers := make([]foundation.Hash, 256)
	for i := range peers {
		peers[i][0] = byte(i + 1)
		peers[i][1] = byte(i ^ 0x5a)
		for s := range 32 {
			profiles.Record(peers[i], Observation{
				Kind:          BuildObservation,
				Success:       s%4 != 0,
				LatencyMillis: uint64(20 + s),
				AtMillis:      uint64(10_000 + s),
			})
		}
	}
	b.ReportAllocs()
	var sink bool
	i := 0
	for b.Loop() {
		sink = profiles.EligibleAt(peers[i&255], 50_000)
		i++
	}
	_ = sink
}

func BenchmarkPeerProfilesSnapshot(b *testing.B) {
	profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 512, Window: 32})
	peer := foundation.Hash{1}
	for s := range 32 {
		profiles.RecordSuccess(peer, uint64(15+s))
	}
	b.ReportAllocs()
	var sink PeerProfile
	for b.Loop() {
		sink, _ = profiles.Snapshot(peer)
	}
	_ = sink
}

func BenchmarkPeerProfilesRecord(b *testing.B) {
	profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 512, Window: 32})
	peer := foundation.Hash{1}
	obs := Observation{Kind: BuildObservation, Success: true, LatencyMillis: 42, AtMillis: 100_000}
	b.ReportAllocs()
	for b.Loop() {
		obs.AtMillis++
		profiles.Record(peer, obs)
	}
}
