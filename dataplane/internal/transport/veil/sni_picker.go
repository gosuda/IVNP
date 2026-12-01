package veil

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultSNIPickerMaxEntries = 512
	defaultSNISessionTTL       = 40 * time.Minute
	defaultSNICooldown         = 10 * time.Minute
	defaultCertChainBytes      = 2600
)

// SNIPickerConfig configures a stateful session-affinity, timing-aware SNI picker.
type SNIPickerConfig struct {
	Database        []SNIProfile
	LocalSeed       [32]byte
	AllowedClasses  SNIClassMask
	DeniedProviders SNIProviderMask
	AllowMITMBypass bool
	Location        *time.Location
	MaxEntries      int
}

// SNIPickRequest specifies peer, transport, time, and peer-advertised SNI policy
// (compact versioned bitset and/or explicit custom SNI allowlist).
type SNIPickRequest struct {
	Peer             [32]byte
	Transport        TransportKind
	PeerDBVersion    uint16
	PeerClasses      SNIClassMask
	PeerSlots        SNISlotBitset
	AllowedSNIs      []string
	Now              time.Time
	Rotate           bool
	PreferMITMBypass bool
}

type affinityKey struct {
	peer      [32]byte
	transport TransportKind
}

type affinityEntry struct {
	profile   SNIProfile
	expiresAt time.Time
	lastUsed  time.Time
}

// SNIPicker maintains deterministic per-peer session affinity, domain cooldowns,
// and optional one-shot MITM bypass promotion while weighting candidates by
// diurnal timing and coherent service cohorts.
type SNIPicker struct {
	database        []SNIProfile
	localSeed       [32]byte
	allowedClasses  SNIClassMask
	deniedProviders SNIProviderMask
	allowMITMBypass bool
	location        *time.Location
	maxEntries      int

	mu sync.Mutex
	// +checklocks:mu
	affinity map[affinityKey]affinityEntry
	// +checklocks:mu
	cooldowns map[string]time.Time
	// +checklocks:mu
	mitmBypassArmed map[affinityKey]bool
	// +checklocks:mu
	rotations uint64
}

// NewSNIPicker creates a bounded session-affinity, timing-aware SNI picker.
func NewSNIPicker(cfg SNIPickerConfig) *SNIPicker {
	db := cfg.Database
	if len(db) == 0 {
		db = DefaultSNIDatabase()
	} else {
		copied := make([]SNIProfile, len(db))
		for i, p := range db {
			p.ALPN = slices.Clone(p.ALPN)
			copied[i] = p
		}
		db = copied
	}
	allowedClasses := cmp.Or(cfg.AllowedClasses, ClassAllDefault)
	loc := cfg.Location
	if loc == nil {
		loc = time.UTC
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultSNIPickerMaxEntries
	}
	return &SNIPicker{
		database:        db,
		localSeed:       cfg.LocalSeed,
		allowedClasses:  allowedClasses,
		deniedProviders: cfg.DeniedProviders,
		allowMITMBypass: cfg.AllowMITMBypass,
		location:        loc,
		maxEntries:      maxEntries,
		affinity:        make(map[affinityKey]affinityEntry),
		cooldowns:       make(map[string]time.Time),
		mitmBypassArmed: make(map[affinityKey]bool),
	}
}

// PickSNI selects a camouflage SNI statelessly using deterministic peer-session
// affinity buckets, versioned bitset intersection, and diurnal timing weights.
func PickSNI(req SNIPickRequest, seed [32]byte, deniedProviders SNIProviderMask) (SNIProfile, bool) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	candidates := filterSNICandidates(defaultSNIDatabase, req, ClassAllDefault, deniedProviders, req.PreferMITMBypass)
	if len(candidates) == 0 {
		return SNIProfile{}, false
	}
	// Derive a deterministic 45-minute affinity bucket per (seed, peer, transport)
	// so stateless callers still hold coherent session affinity across reconnects.
	bucket := uint64(now.Unix() / int64((45 * time.Minute).Seconds()))
	if req.Rotate {
		bucket++
	}
	return weightedSNIChoice(candidates, seed, req.Peer, req.Transport, bucket, now.UTC().Hour(), ""), true
}

// Pick returns a sticky SNI profile for (req.Peer, req.Transport) when an active
// unexpired affinity exists; otherwise it negotiates a version-compatible
// candidate intersecting peer bitset constraints, cooldowns, and cohort continuity.
func (p *SNIPicker) Pick(req SNIPickRequest) (SNIProfile, bool) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	key := affinityKey{peer: req.Peer, transport: req.Transport}
	p.mu.Lock()
	defer p.mu.Unlock()

	oneShotMITM := req.PreferMITMBypass
	if p.allowMITMBypass && p.mitmBypassArmed[key] {
		oneShotMITM = true
		delete(p.mitmBypassArmed, key)
	}

	candidates := filterSNICandidates(p.database, req, p.allowedClasses, p.deniedProviders, oneShotMITM)
	if len(candidates) == 0 {
		return SNIProfile{}, false
	}

	p.expireCooldownsLocked(now)
	prevCohort := ""
	if existing, ok := p.affinity[key]; ok {
		prevCohort = existing.profile.Cohort
		stickyValid := !req.Rotate && !oneShotMITM && now.Before(existing.expiresAt) &&
			!p.isCooledDownLocked(existing.profile.Host, now) &&
			containsSNIHost(candidates, existing.profile.Host)
		if stickyValid {
			existing.lastUsed = now
			p.affinity[key] = existing
			return cloneSNIProfile(existing.profile), true
		}
		p.markCooldownLocked(existing.profile.Host, existing.profile.Cooldown, now)
	}

	eligible := p.excludeCooledDownLocked(candidates, now)
	if len(eligible) == 0 {
		eligible = candidates
	}
	p.rotations++
	hour := now.In(p.location).Hour()
	chosen := weightedSNIChoice(eligible, p.localSeed, req.Peer, req.Transport, p.rotations, hour, prevCohort)
	ttl := jitteredSessionTTL(chosen.SessionTTL, p.localSeed, req.Peer, p.rotations)
	p.storeAffinityLocked(key, affinityEntry{
		profile:   chosen,
		expiresAt: now.Add(ttl),
		lastUsed:  now,
	})
	return cloneSNIProfile(chosen), true
}

// ReportFailure places host on cooldown and evicts any sticky affinity binding
// for (peer, transport) so the next dial rotates cleanly.
func (p *SNIPicker) ReportFailure(peer [32]byte, transport TransportKind, host string, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	normalized := strings.ToLower(strings.TrimSpace(host))
	key := affinityKey{peer: peer, transport: transport}
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.affinity[key]; ok && existing.profile.Host == normalized {
		delete(p.affinity, key)
	}
	cooldown := defaultSNICooldown
	if profile, ok := LookupSNIProfile(normalized); ok && profile.Cooldown > 0 {
		cooldown = profile.Cooldown
	}
	p.markCooldownLocked(normalized, cooldown, now)
}

// ReportMITMSuspected cools down host and, when AllowMITMBypass is enabled,
// arms a single one-shot promotion to LikelyBypassMITM candidates for the next
// dial to (peer, transport). It never retries MITM bypass indefinitely.
func (p *SNIPicker) ReportMITMSuspected(peer [32]byte, transport TransportKind, host string, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	normalized := strings.ToLower(strings.TrimSpace(host))
	key := affinityKey{peer: peer, transport: transport}
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.affinity[key]; ok && existing.profile.Host == normalized {
		delete(p.affinity, key)
	}
	cooldown := defaultSNICooldown
	if profile, ok := LookupSNIProfile(normalized); ok && profile.Cooldown > 0 {
		cooldown = profile.Cooldown
	}
	p.markCooldownLocked(normalized, cooldown, now)
	if p.allowMITMBypass && len(p.mitmBypassArmed) < p.maxEntries {
		p.mitmBypassArmed[key] = true
	}
}

// +checklocks:p.mu
func (p *SNIPicker) expireCooldownsLocked(now time.Time) {
	for host, until := range p.cooldowns {
		if !now.Before(until) {
			delete(p.cooldowns, host)
		}
	}
}

// +checklocks:p.mu
func (p *SNIPicker) isCooledDownLocked(host string, now time.Time) bool {
	until, ok := p.cooldowns[host]
	return ok && now.Before(until)
}

// +checklocks:p.mu
func (p *SNIPicker) markCooldownLocked(host string, cooldown time.Duration, now time.Time) {
	if host == "" {
		return
	}
	if cooldown <= 0 {
		cooldown = defaultSNICooldown
	}
	p.expireCooldownsLocked(now)
	if _, exists := p.cooldowns[host]; !exists && len(p.cooldowns) >= p.maxEntries {
		p.evictSoonestCooldownLocked()
	}
	p.cooldowns[host] = now.Add(cooldown)
}

// +checklocks:p.mu
func (p *SNIPicker) evictSoonestCooldownLocked() {
	var soonestHost string
	var soonestUntil time.Time
	first := true
	for host, until := range p.cooldowns {
		if first || until.Before(soonestUntil) {
			soonestHost = host
			soonestUntil = until
			first = false
		}
	}
	if !first {
		delete(p.cooldowns, soonestHost)
	}
}

// +checklocks:p.mu
func (p *SNIPicker) excludeCooledDownLocked(candidates []SNIProfile, now time.Time) []SNIProfile {
	out := make([]SNIProfile, 0, len(candidates))
	for _, candidate := range candidates {
		if !p.isCooledDownLocked(candidate.Host, now) {
			out = append(out, candidate)
		}
	}
	return out
}

// +checklocks:p.mu
func (p *SNIPicker) storeAffinityLocked(key affinityKey, entry affinityEntry) {
	if _, exists := p.affinity[key]; !exists && len(p.affinity) >= p.maxEntries {
		p.evictOldestAffinityLocked()
	}
	p.affinity[key] = entry
}

// +checklocks:p.mu
func (p *SNIPicker) evictOldestAffinityLocked() {
	var oldestKey affinityKey
	var oldestTime time.Time
	first := true
	for k, entry := range p.affinity {
		if first || entry.lastUsed.Before(oldestTime) {
			oldestKey = k
			oldestTime = entry.lastUsed
			first = false
		}
	}
	if !first {
		delete(p.affinity, oldestKey)
	}
}

func filterSNICandidates(database []SNIProfile, req SNIPickRequest, localClasses SNIClassMask, deniedProviders SNIProviderMask, preferMITMBypass bool) []SNIProfile {
	allowedSet := normalizedSNISet(req.AllowedSNIs)
	hasBitsetPolicy := req.PeerClasses != 0 || !req.PeerSlots.IsZero()
	maxVersion := SNIDBVersion
	if req.PeerDBVersion > 0 && req.PeerDBVersion < maxVersion {
		maxVersion = req.PeerDBVersion
	}

	effectiveClasses := localClasses
	if preferMITMBypass {
		effectiveClasses |= ClassPinnedEnterprise
	}

	out := make([]SNIProfile, 0, min(len(database), 16))
	mitmOut := make([]SNIProfile, 0, 8)
	matchedAllowed := make(map[string]struct{}, len(allowedSet))

	for _, profile := range database {
		if !profile.MatchesTransport(req.Transport) || !profile.ActiveInVersion(maxVersion) {
			continue
		}
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[profile.Host]; ok {
				matchedAllowed[profile.Host] = struct{}{}
				out = append(out, profile)
				if preferMITMBypass && profile.LikelyBypassMITM() {
					mitmOut = append(mitmOut, profile)
				}
				continue
			}
			// If peer specified explicit AllowedSNIs without bitset constraints,
			// strictly respect the explicit host list.
			if !hasBitsetPolicy {
				continue
			}
		}
		if hasBitsetPolicy {
			if req.PeerClasses != 0 && profile.Class&req.PeerClasses == 0 {
				continue
			}
			if !req.PeerSlots.IsZero() && !req.PeerSlots.Has(profile.SlotID) {
				continue
			}
		} else {
			if profile.Class&effectiveClasses == 0 {
				continue
			}
			if deniedProviders != 0 && profile.Provider&deniedProviders != 0 {
				continue
			}
		}
		out = append(out, profile)
		if preferMITMBypass && profile.LikelyBypassMITM() {
			mitmOut = append(mitmOut, profile)
		}
	}

	// Preserve custom operator-owned SNI hostnames advertised by a peer even
	// when they are not in the built-in versioned catalog.
	for _, raw := range req.AllowedSNIs {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host == "" {
			continue
		}
		if _, already := matchedAllowed[host]; already {
			continue
		}
		matchedAllowed[host] = struct{}{}
		out = append(out, customSNIProfile(host, req.Transport))
	}

	if preferMITMBypass && len(mitmOut) > 0 {
		return mitmOut
	}
	return out
}

func customSNIProfile(host string, transport TransportKind) SNIProfile {
	alpn := []string{"h2", "http/1.1"}
	flags := FlagTCP
	if transport == TransportVQUIC {
		alpn = []string{"h3"}
		flags = FlagQUIC
	}
	return SNIProfile{
		Host:           host,
		FallbackAddr:   host + ":443",
		Class:          ClassStandardsNet,
		Provider:       ProviderOSS,
		Flags:          flags,
		Cohort:         "operator-custom",
		ALPN:           alpn,
		Weight:         16,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     defaultSNISessionTTL,
		Cooldown:       defaultSNICooldown,
		CertChainBytes: defaultCertChainBytes,
	}
}

func normalizedSNISet(list []string) map[string]struct{} {
	if len(list) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(list))
	for _, item := range list {
		if host := strings.ToLower(strings.TrimSpace(item)); host != "" {
			set[host] = struct{}{}
		}
	}
	return set
}

func containsSNIHost(candidates []SNIProfile, host string) bool {
	for _, candidate := range candidates {
		if candidate.Host == host {
			return true
		}
	}
	return false
}

func weightedSNIChoice(candidates []SNIProfile, seed, peer [32]byte, transport TransportKind, salt uint64, hour int, preferCohort string) SNIProfile {
	total := 0
	var stackWeights [64]int
	weights := stackWeights[:0]
	if len(candidates) > len(stackWeights) {
		weights = make([]int, 0, len(candidates))
	}
	for _, candidate := range candidates {
		w := max(candidate.Weight, 1)
		if candidate.InPeakWindow(hour) {
			w *= 3
		}
		if preferCohort != "" && candidate.Cohort == preferCohort {
			w *= 2
		}
		weights = append(weights, w)
		total += w
	}
	var input [32 + 32 + 1 + 8]byte
	copy(input[:32], seed[:])
	copy(input[32:64], peer[:])
	input[64] = byte(transport)
	binary.BigEndian.PutUint64(input[65:], salt)
	digest := sha256.Sum256(input[:])
	pick := int(binary.BigEndian.Uint64(digest[:8]) % uint64(total))
	acc := 0
	for i, w := range weights {
		acc += w
		if pick < acc {
			return candidates[i]
		}
	}
	return candidates[len(candidates)-1]
}

func jitteredSessionTTL(base time.Duration, seed, peer [32]byte, salt uint64) time.Duration {
	if base <= 0 {
		base = defaultSNISessionTTL
	}
	var input [32 + 32 + 8]byte
	copy(input[:32], seed[:])
	copy(input[32:64], peer[:])
	binary.BigEndian.PutUint64(input[64:], salt^0x5a5a5a5a5a5a5a5a)
	digest := sha256.Sum256(input[:])
	// Deterministic jitter in [75%, 125%] of base SessionTTL.
	pct := 75 + int(binary.BigEndian.Uint16(digest[:2])%51)
	return (base * time.Duration(pct)) / 100
}

func cloneSNIProfile(profile SNIProfile) SNIProfile {
	profile.ALPN = slices.Clone(profile.ALPN)
	return profile
}
