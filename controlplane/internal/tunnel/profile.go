package tunnel

import (
	"math"
	"sync"

	"gosuda.org/ivnp/foundation"
)

const (
	defaultProfilePeers        = 512
	defaultProfileWindow       = 32
	maxProfileWindow           = 64
	profileSuccessWeight       = 10_000
	profileFailurePenalty      = 20_000
	profileLatencyCap          = 10_000
	profileBuildMinimumSamples = 3
	profileBuildCooldown       = uint64(2 * 60 * 1000)
	profileTransportBaseDelay  = uint64(10 * 1000)
	profileTransportMaxDelay   = uint64(5 * 60 * 1000)
	profileFastLatency         = uint64(1000)
)

// ObservationKind identifies the authenticated tunnel outcome being scored.
type ObservationKind uint8

const (
	BuildObservation ObservationKind = iota + 1
	DeliveryObservation
)

// Observation is the only production profile input. AtMillis is retained for
// callers that need an audit timestamp; rolling score arithmetic uses only the
// authenticated terminal outcome and measured latency.
type Observation struct {
	Kind          ObservationKind
	Success       bool
	LatencyMillis uint64
	AtMillis      uint64
}

// PeerProfilesConfig bounds the retained outcome history for tunnel peers.
// A window contains the most recent success, failure, and latency observations
// for one peer; no unbounded aggregate is retained.
type PeerProfilesConfig struct {
	MaxPeers int
	Window   int
}

// PeerProfile is a stable snapshot of a peer's recent tunnel-test outcomes.
type PeerProfile struct {
	Successes   int
	Failures    int
	MeanLatency uint64
	Samples     int
}

const (
	sampleFlagSuccess uint8 = 1 << 0
	sampleFlagBuild   uint8 = 1 << 1
)

type profileSample struct {
	kind    ObservationKind
	success bool
	latency uint64
	at      uint64
}

// compactSample is stored in the pointer-free rolling slab and touched only
// during record() to subtract evicted samples and add new observations.
type compactSample struct {
	at      uint64
	latency uint32
	flags   uint8
	_       [3]byte
}

// peerProfileHot stores all O(1) read aggregates inline in the peers map
// (32 bytes, 0 GC pointers, noscan).
type peerProfileHot struct {
	latencySum       uint64
	lastBuildFailure uint64
	ringSlot         uint32
	successes        uint16
	failures         uint16
	buildSuccesses   uint16
	buildFailures    uint16
	next             uint8
	count            uint8
}

type transportProfileState struct {
	lastFailure   uint64
	lastSuccess   uint64
	rttMicrosEWMA uint64
	rttSamples    uint64
	failures      uint8
}

// PeerProfiles retains a bounded rolling outcome history per peer. Its score
// is intentionally integral and deterministic: successful probes improve a
// score, failures cost twice as much, and lower mean latency wins ties.
type PeerProfiles struct {
	mu sync.RWMutex
	// +checklocks:mu
	maxPeers int
	// +checklocks:mu
	window int
	// +checklocks:mu
	peers map[foundation.Hash]peerProfileHot
	// +checklocks:mu
	ringSamples []compactSample
	// +checklocks:mu
	freeRings []uint32
	// +checklocks:mu
	transport map[foundation.Hash]transportProfileState
}

func NewPeerProfiles(config PeerProfilesConfig) *PeerProfiles {
	if config.MaxPeers <= 0 {
		config.MaxPeers = defaultProfilePeers
	}
	if config.Window <= 0 {
		config.Window = defaultProfileWindow
	}
	if config.Window > maxProfileWindow {
		config.Window = maxProfileWindow
	}
	return &PeerProfiles{
		maxPeers:  config.MaxPeers,
		window:    config.Window,
		peers:     make(map[foundation.Hash]peerProfileHot),
		transport: make(map[foundation.Hash]transportProfileState),
	}
}

// Record stores one terminal authenticated build or delivery observation.
func (p *PeerProfiles) Record(peer foundation.Hash, observation Observation) {
	recordRejected := p == nil || peer == (foundation.Hash{})
	if !recordRejected {
		recordRejected = (observation.Kind != BuildObservation && observation.Kind != DeliveryObservation)
	}
	if recordRejected {
		return
	}
	p.record(peer, profileSample{kind: observation.Kind, success: observation.Success, latency: observation.LatencyMillis, at: observation.AtMillis})
}

// RecordSuccess preserves the pre-observation API for callers outside the
// tunnel control plane.
func (p *PeerProfiles) RecordSuccess(peer foundation.Hash, latency uint64) {
	p.Record(peer, Observation{Kind: DeliveryObservation, Success: true, LatencyMillis: latency})
}

// RecordFailure preserves the pre-observation API for callers outside the
// tunnel control plane.
func (p *PeerProfiles) RecordFailure(peer foundation.Hash) {
	p.Record(peer, Observation{Kind: DeliveryObservation})
}

func (p *PeerProfiles) RecordTransportFailure(peer foundation.Hash, now uint64) {
	if p == nil || peer == (foundation.Hash{}) {
		return
	}
	p.mu.Lock()
	if _, exists := p.transport[peer]; !exists && len(p.transport) >= p.maxPeers {
		p.evictTransportLocked()
	}
	state := p.transport[peer]
	if state.failures < 6 {
		state.failures++
	}
	state.lastFailure = now
	p.transport[peer] = state
	p.mu.Unlock()
}

func (p *PeerProfiles) RecordTransportSuccess(peer foundation.Hash, now uint64) {
	if p == nil || peer == (foundation.Hash{}) {
		return
	}
	p.mu.Lock()
	if _, exists := p.transport[peer]; !exists && len(p.transport) >= p.maxPeers {
		p.evictTransportLocked()
	}
	state := p.transport[peer]
	state.failures = 0
	state.lastSuccess = max(state.lastSuccess, now)
	p.transport[peer] = state
	p.mu.Unlock()
}

// RecordTransportRTT updates the bounded EWMA transport RTT (in microseconds)
// observed for peer.
func (p *PeerProfiles) RecordTransportRTT(peer foundation.Hash, rttMicros uint64) {
	if p == nil || peer == (foundation.Hash{}) || rttMicros == 0 {
		return
	}
	p.mu.Lock()
	if _, exists := p.transport[peer]; !exists && len(p.transport) >= p.maxPeers {
		p.evictTransportLocked()
	}
	state := p.transport[peer]
	if state.rttSamples == 0 || state.rttMicrosEWMA == 0 {
		state.rttMicrosEWMA = rttMicros
	} else {
		state.rttMicrosEWMA = (state.rttMicrosEWMA*7 + rttMicros) / 8
	}
	state.rttSamples++
	p.transport[peer] = state
	p.mu.Unlock()
}

// MeanRTTMicros returns the peer's transport SRTT EWMA in microseconds when
// observed, falling back to tunnel delivery/build mean latency in microseconds.
func (p *PeerProfiles) MeanRTTMicros(peer foundation.Hash) (uint64, bool) {
	if p == nil || peer == (foundation.Hash{}) {
		return 0, false
	}
	p.mu.RLock()
	if transport, ok := p.transport[peer]; ok && transport.rttSamples > 0 && transport.rttMicrosEWMA > 0 {
		rtt := transport.rttMicrosEWMA
		p.mu.RUnlock()
		return rtt, true
	}
	hot, ok := p.peers[peer]
	p.mu.RUnlock()
	if !ok || hot.successes == 0 {
		return 0, false
	}
	meanLatency := hot.latencySum / uint64(hot.successes)
	if meanLatency == 0 {
		return 0, false
	}
	return meanLatency * 1000, true
}

// +checklocks:p.mu
func (p *PeerProfiles) allocRingSlotLocked() uint32 {
	if n := len(p.freeRings); n > 0 {
		slot := p.freeRings[n-1]
		p.freeRings = p.freeRings[:n-1]
		return slot
	}
	oldLen := len(p.ringSamples)
	slot := uint32(oldLen / p.window)
	newLen := oldLen + p.window
	if newLen > cap(p.ringSamples) {
		targetCap := max(newLen, cap(p.ringSamples)*2, 16*p.window)
		maxCap := p.maxPeers * p.window
		if targetCap > maxCap {
			targetCap = maxCap
		}
		if targetCap < newLen {
			targetCap = newLen
		}
		grown := make([]compactSample, newLen, targetCap)
		copy(grown, p.ringSamples)
		p.ringSamples = grown
	} else {
		p.ringSamples = p.ringSamples[:newLen]
	}
	return slot
}

func subtractEvictedSample(hot *peerProfileHot, old compactSample) bool {
	if old.flags&sampleFlagSuccess != 0 {
		hot.successes--
		hot.latencySum -= uint64(old.latency)
		if old.flags&sampleFlagBuild != 0 {
			hot.buildSuccesses--
		}
		return false
	}
	hot.failures--
	if old.flags&sampleFlagBuild == 0 {
		return false
	}
	hot.buildFailures--
	if hot.buildFailures == 0 {
		hot.lastBuildFailure = 0
		return false
	}
	return old.at == hot.lastBuildFailure
}

func addSampleToHot(hot *peerProfileHot, sample profileSample, lat uint32) (flags uint8, overridesMaxBuildFailure bool) {
	if sample.success {
		flags = sampleFlagSuccess
		hot.successes++
		hot.latencySum += uint64(lat)
		if sample.kind == BuildObservation {
			flags |= sampleFlagBuild
			hot.buildSuccesses++
		}
		return flags, false
	}
	hot.failures++
	if sample.kind != BuildObservation {
		return 0, false
	}
	flags = sampleFlagBuild
	hot.buildFailures++
	if sample.at >= hot.lastBuildFailure {
		hot.lastBuildFailure = sample.at
		return flags, true
	}
	return flags, false
}

func maxBuildFailureInRing(ring []compactSample, count int) uint64 {
	var maxAt uint64
	for i := range count {
		s := ring[i]
		if s.flags&sampleFlagBuild != 0 && s.flags&sampleFlagSuccess == 0 && s.at > maxAt {
			maxAt = s.at
		}
	}
	return maxAt
}

func (p *PeerProfiles) record(peer foundation.Hash, sample profileSample) {
	p.mu.Lock()
	hot, exists := p.peers[peer]
	if !exists {
		if len(p.peers) >= p.maxPeers {
			p.evictLocked()
		}
		hot.ringSlot = p.allocRingSlotLocked()
	}
	base := int(hot.ringSlot) * p.window
	ring := p.ringSamples[base : base+p.window]
	idx := int(hot.next)

	evictedMaxBuildFailure := false
	if int(hot.count) == p.window {
		evictedMaxBuildFailure = subtractEvictedSample(&hot, ring[idx])
	} else {
		hot.count++
	}

	lat := uint32(min(sample.latency, math.MaxUint32))
	flags, overridesMax := addSampleToHot(&hot, sample, lat)
	if overridesMax {
		evictedMaxBuildFailure = false
	}
	ring[idx] = compactSample{at: sample.at, latency: lat, flags: flags}
	hot.next++
	if int(hot.next) == p.window {
		hot.next = 0
	}
	if evictedMaxBuildFailure {
		hot.lastBuildFailure = maxBuildFailureInRing(ring, int(hot.count))
	}
	p.peers[peer] = hot
	p.mu.Unlock()
}

// Snapshot returns the recent outcome summary for peer.
func (p *PeerProfiles) Snapshot(peer foundation.Hash) (PeerProfile, bool) {
	if p == nil {
		return PeerProfile{}, false
	}
	p.mu.RLock()
	hot, ok := p.peers[peer]
	p.mu.RUnlock()
	if !ok {
		return PeerProfile{}, false
	}
	return profileFromHot(hot), true
}

// EligibleAt reports whether authenticated build history and the independent
// transport cooldown allow selecting peer at now. Java I2P keeps send failures
// separate from tunnel history and does not quarantine after one build result.
func (p *PeerProfiles) EligibleAt(peer foundation.Hash, now uint64) bool {
	return p.eligibleAt(peer, now, false)
}

// BuildEligibleAt reports whether authenticated build history allows selecting
// peer at now when a live transport session already proves reachability.
func (p *PeerProfiles) BuildEligibleAt(peer foundation.Hash, now uint64) bool {
	return p.eligibleAt(peer, now, true)
}

func (p *PeerProfiles) eligibleAt(peer foundation.Hash, now uint64, ignoreTransport bool) bool {
	if p == nil {
		return true
	}
	p.mu.RLock()
	if !ignoreTransport {
		if transport, hasTransport := p.transport[peer]; hasTransport && transport.failures > 0 && transport.lastFailure >= transport.lastSuccess {
			delay := profileTransportBaseDelay << min(transport.failures-1, 5)
			delay = min(delay, profileTransportMaxDelay)
			if now < transport.lastFailure || now-transport.lastFailure < delay {
				p.mu.RUnlock()
				return false
			}
		}
	}
	hot, ok := p.peers[peer]
	p.mu.RUnlock()
	if !ok {
		return true
	}
	if int(hot.buildSuccesses)+int(hot.buildFailures) < profileBuildMinimumSamples || hot.buildFailures <= hot.buildSuccesses {
		return true
	}
	return now >= hot.lastBuildFailure && now-hot.lastBuildFailure >= profileBuildCooldown
}

// Score returns the deterministic profile value used to retain stronger peers
// when the bounded profile store evicts an entry.
func (p *PeerProfiles) Score(peer foundation.Hash) int64 {
	profile, ok := p.Snapshot(peer)
	if !ok {
		return 0
	}
	return scoreProfile(profile)
}

func (p *PeerProfiles) selectionTier(peer foundation.Hash, advertisedHighCapacity, exploratory bool) uint8 {
	profile, observed := p.Snapshot(peer)
	highCapacity := advertisedHighCapacity
	fast := false
	if observed && profile.Samples >= profileBuildMinimumSamples {
		highCapacity = profile.Successes >= profile.Failures
		fast = highCapacity && profile.MeanLatency <= profileFastLatency
	}
	if exploratory {
		if highCapacity {
			return 0
		}
		return 2
	}
	if fast {
		return 0
	}
	if highCapacity {
		return 1
	}
	return 2
}

// +checklocks:p.mu
func (p *PeerProfiles) evictLocked() {
	var victim foundation.Hash
	var victimHot peerProfileHot
	var victimScore int64
	first := true
	for peer, hot := range p.peers {
		score := scoreProfile(profileFromHot(hot))
		selected := first || score < victimScore
		if !selected {
			selected = score == victimScore && hashLess(victim, peer)
		}
		if selected {
			victim, victimHot, victimScore, first = peer, hot, score, false
		}
	}
	if !first {
		delete(p.peers, victim)
		base := int(victimHot.ringSlot) * p.window
		clear(p.ringSamples[base : base+p.window])
		p.freeRings = append(p.freeRings, victimHot.ringSlot)
	}
}

// +checklocks:p.mu
func (p *PeerProfiles) evictTransportLocked() {
	var victim foundation.Hash
	var oldest uint64
	first := true
	for peer, state := range p.transport {
		recent := max(state.lastFailure, state.lastSuccess)
		selected := first || recent < oldest
		if !selected {
			selected = recent == oldest && hashLess(victim, peer)
		}
		if selected {
			victim, oldest, first = peer, recent, false
		}
	}
	delete(p.transport, victim)
}

func profileFromHot(hot peerProfileHot) PeerProfile {
	profile := PeerProfile{
		Successes: int(hot.successes),
		Failures:  int(hot.failures),
		Samples:   int(hot.count),
	}
	if hot.successes != 0 {
		profile.MeanLatency = hot.latencySum / uint64(hot.successes)
	}
	return profile
}

func scoreProfile(profile PeerProfile) int64 {
	latency := min(profile.MeanLatency, profileLatencyCap)
	return int64(profile.Successes*profileSuccessWeight-profile.Failures*profileFailurePenalty) - int64(latency)
}

func hashLess(left, right foundation.Hash) bool {
	for index := range left {
		if left[index] != right[index] {
			return left[index] < right[index]
		}
	}
	return false
}
