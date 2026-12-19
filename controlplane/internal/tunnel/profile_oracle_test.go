package tunnel

import (
	"math"
	"math/rand/v2"
	"reflect"
	"testing"

	"gosuda.org/ivnp/foundation"
)

type oracleProfileSample struct {
	kind    ObservationKind
	success bool
	latency uint32
	at      uint64
}

type oracleTransportState struct {
	lastFailure   uint64
	lastSuccess   uint64
	rttMicrosEWMA uint64
	rttSamples    uint64
	failures      uint8
}

type peerProfilesOracle struct {
	rng       *rand.Rand
	profiles  *PeerProfiles
	maxPeers  int
	window    int
	peers     []foundation.Hash
	samples   map[foundation.Hash][]oracleProfileSample
	transport map[foundation.Hash]oracleTransportState
	now       uint64
}

func newPeerProfilesOracle() *peerProfilesOracle {
	const (
		maxPeers = 12
		window   = 8
		poolSize = 20
	)
	peers := make([]foundation.Hash, poolSize)
	for i := range peers {
		peers[i][0] = byte(i + 1)
		peers[i][15] = byte(0x80 ^ i)
		peers[i][31] = byte(poolSize - i)
	}
	return &peerProfilesOracle{
		rng:       rand.New(rand.NewPCG(0x90f11e1, 0x09ac1e2)),
		profiles:  NewPeerProfiles(PeerProfilesConfig{MaxPeers: maxPeers, Window: window}),
		maxPeers:  maxPeers,
		window:    window,
		peers:     peers,
		samples:   make(map[foundation.Hash][]oracleProfileSample),
		transport: make(map[foundation.Hash]oracleTransportState),
		now:       1_000_000,
	}
}

func (o *peerProfilesOracle) oracleProfile(peer foundation.Hash) (PeerProfile, bool) {
	list, ok := o.samples[peer]
	if !ok {
		return PeerProfile{}, false
	}
	var p PeerProfile
	var latSum uint64
	p.Samples = len(list)
	for _, s := range list {
		if s.success {
			p.Successes++
			latSum += uint64(s.latency)
		} else {
			p.Failures++
		}
	}
	if p.Successes != 0 {
		p.MeanLatency = latSum / uint64(p.Successes)
	}
	return p, true
}

func (o *peerProfilesOracle) evictOraclePeer() {
	var victim foundation.Hash
	var victimScore int64
	first := true
	for peer := range o.samples {
		prof, _ := o.oracleProfile(peer)
		sc := scoreProfile(prof)
		lowerScore := first || sc < victimScore
		tiedEarlier := sc == victimScore && hashLess(victim, peer)
		if lowerScore || tiedEarlier {
			victim, victimScore, first = peer, sc, false
		}
	}
	if !first {
		delete(o.samples, victim)
	}
}

func (o *peerProfilesOracle) evictOracleTransport() {
	var victim foundation.Hash
	var oldest uint64
	first := true
	for peer, st := range o.transport {
		recent := max(st.lastFailure, st.lastSuccess)
		older := first || recent < oldest
		tiedEarlier := recent == oldest && hashLess(victim, peer)
		if older || tiedEarlier {
			victim, oldest, first = peer, recent, false
		}
	}
	if !first {
		delete(o.transport, victim)
	}
}

func (o *peerProfilesOracle) oracleEligible(peer foundation.Hash, now uint64, ignoreTransport bool) bool {
	if !ignoreTransport {
		if st, ok := o.transport[peer]; ok && st.failures > 0 && st.lastFailure >= st.lastSuccess {
			delay := min(profileTransportBaseDelay<<min(st.failures-1, 5), profileTransportMaxDelay)
			if now < st.lastFailure || now-st.lastFailure < delay {
				return false
			}
		}
	}
	list, ok := o.samples[peer]
	if !ok {
		return true
	}
	buildSucc, buildFail := 0, 0
	var maxBuildFailAt uint64
	for _, s := range list {
		if s.kind != BuildObservation {
			continue
		}
		if s.success {
			buildSucc++
			continue
		}
		buildFail++
		if s.at > maxBuildFailAt {
			maxBuildFailAt = s.at
		}
	}
	if buildSucc+buildFail < profileBuildMinimumSamples || buildFail <= buildSucc {
		return true
	}
	return now >= maxBuildFailAt && now-maxBuildFailAt >= profileBuildCooldown
}

func (o *peerProfilesOracle) oracleMeanRTT(peer foundation.Hash) (uint64, bool) {
	if st, ok := o.transport[peer]; ok && st.rttSamples > 0 && st.rttMicrosEWMA > 0 {
		return st.rttMicrosEWMA, true
	}
	prof, ok := o.oracleProfile(peer)
	if !ok || prof.Successes == 0 || prof.MeanLatency == 0 {
		return 0, false
	}
	return prof.MeanLatency * 1000, true
}

func (o *peerProfilesOracle) stepRecord() {
	peer := o.peers[o.rng.IntN(len(o.peers))]
	kind := BuildObservation
	if o.rng.IntN(2) == 0 {
		kind = DeliveryObservation
	}
	success := o.rng.IntN(2) == 0
	latency := uint64(o.rng.IntN(15_000))
	if o.rng.IntN(25) == 0 {
		latency = uint64(math.MaxUint32) + 999
	}
	at := o.now
	if o.rng.IntN(5) == 0 && at > 50_000 {
		// Out-of-order historical timestamp tests maxBuildFailureInRing recomputation.
		at -= uint64(o.rng.IntN(40_000))
	}
	o.profiles.Record(peer, Observation{
		Kind:          kind,
		Success:       success,
		LatencyMillis: latency,
		AtMillis:      at,
	})
	if _, exists := o.samples[peer]; !exists && len(o.samples) >= o.maxPeers {
		o.evictOraclePeer()
	}
	list := o.samples[peer]
	if len(list) == o.window {
		list = append(list[:0], list[1:]...)
	}
	list = append(list, oracleProfileSample{
		kind:    kind,
		success: success,
		latency: uint32(min(latency, math.MaxUint32)),
		at:      at,
	})
	o.samples[peer] = list
}

func (o *peerProfilesOracle) stepTransport() {
	peer := o.peers[o.rng.IntN(len(o.peers))]
	switch o.rng.IntN(3) {
	case 0:
		o.profiles.RecordTransportFailure(peer, o.now)
		if _, exists := o.transport[peer]; !exists && len(o.transport) >= o.maxPeers {
			o.evictOracleTransport()
		}
		st := o.transport[peer]
		if st.failures < 6 {
			st.failures++
		}
		st.lastFailure = o.now
		o.transport[peer] = st
	case 1:
		o.profiles.RecordTransportSuccess(peer, o.now)
		if _, exists := o.transport[peer]; !exists && len(o.transport) >= o.maxPeers {
			o.evictOracleTransport()
		}
		st := o.transport[peer]
		st.failures = 0
		st.lastSuccess = max(st.lastSuccess, o.now)
		o.transport[peer] = st
	default:
		rtt := uint64(500 + o.rng.IntN(200_000))
		o.profiles.RecordTransportRTT(peer, rtt)
		if _, exists := o.transport[peer]; !exists && len(o.transport) >= o.maxPeers {
			o.evictOracleTransport()
		}
		st := o.transport[peer]
		if st.rttSamples == 0 || st.rttMicrosEWMA == 0 {
			st.rttMicrosEWMA = rtt
		} else {
			st.rttMicrosEWMA = (st.rttMicrosEWMA*7 + rtt) / 8
		}
		st.rttSamples++
		o.transport[peer] = st
	}
}

func (o *peerProfilesOracle) verifyPeer(t testing.TB, step int, peer foundation.Hash) {
	t.Helper()
	gotProf, gotOK := o.profiles.Snapshot(peer)
	wantProf, wantOK := o.oracleProfile(peer)
	if gotOK != wantOK || gotProf != wantProf {
		t.Fatalf("step %d peer %x: Snapshot=(%+v,%t), want (%+v,%t)", step, peer[:4], gotProf, gotOK, wantProf, wantOK)
	}
	wantScore := int64(0)
	if wantOK {
		wantScore = scoreProfile(wantProf)
	}
	if gotScore := o.profiles.Score(peer); gotScore != wantScore {
		t.Fatalf("step %d peer %x: Score=%d, want %d", step, peer[:4], gotScore, wantScore)
	}
	for _, probeNow := range []uint64{o.now, o.now + profileBuildCooldown, o.now + profileTransportMaxDelay} {
		if got, want := o.profiles.EligibleAt(peer, probeNow), o.oracleEligible(peer, probeNow, false); got != want {
			t.Fatalf("step %d peer %x now=%d: EligibleAt=%t, want %t", step, peer[:4], probeNow, got, want)
		}
		if got, want := o.profiles.BuildEligibleAt(peer, probeNow), o.oracleEligible(peer, probeNow, true); got != want {
			t.Fatalf("step %d peer %x now=%d: BuildEligibleAt=%t, want %t", step, peer[:4], probeNow, got, want)
		}
	}
	gotRTT, gotRTTOK := o.profiles.MeanRTTMicros(peer)
	wantRTT, wantRTTOK := o.oracleMeanRTT(peer)
	if gotRTTOK != wantRTTOK || gotRTT != wantRTT {
		t.Fatalf("step %d peer %x: MeanRTTMicros=(%d,%t), want (%d,%t)", step, peer[:4], gotRTT, gotRTTOK, wantRTT, wantRTTOK)
	}
}

func (o *peerProfilesOracle) verifyAll(t testing.TB, step int) {
	t.Helper()
	for _, peer := range o.peers {
		o.verifyPeer(t, step, peer)
	}
}

func (o *peerProfilesOracle) runStep(t testing.TB, step int) {
	t.Helper()
	if o.rng.IntN(4) == 0 {
		o.now += uint64(5_000 + o.rng.IntN(90_000))
	}
	if o.rng.IntN(100) < 65 {
		o.stepRecord()
	} else {
		o.stepTransport()
	}
	if step%25 == 0 {
		o.verifyAll(t, step)
	}
}

func TestPeerProfilesDifferentialOracle(t *testing.T) {
	t.Parallel()

	if sz := reflect.TypeFor[peerProfileHot]().Size(); sz != 32 {
		t.Fatalf("peerProfileHot size = %dB, want 32B", sz)
	}

	o := newPeerProfilesOracle()
	const totalSteps = 5_000
	for step := range totalSteps {
		o.runStep(t, step)
	}
	o.verifyAll(t, totalSteps)
}
