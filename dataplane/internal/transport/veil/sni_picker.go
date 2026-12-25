package veil

import (
	"bytes"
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
	recentVQUICFallbackTTL     = 30 * time.Second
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

type cooldownKey struct {
	host      string
	transport TransportKind
}

type recentVQUICHint struct {
	host          string
	expiresAtNano int64
}

type affinityEntry struct {
	customHost    string // non-empty only when slotIdx < 0 (custom operator SNI)
	expiresAtNano int64
	lastUsedNano  int64
	slotIdx       int32 // index into SNIPicker.database, or -1 for customHost
}

// SNIPicker maintains deterministic per-peer session affinity, domain cooldowns,
// and optional one-shot MITM bypass promotion while weighting candidates by
// diurnal timing and coherent service cohorts.
type SNIPicker struct {
	database []SNIProfile
	location *time.Location

	// +checklocks:mu
	affinity map[affinityKey]affinityEntry
	// +checklocks:mu
	cooldowns map[cooldownKey]int64
	// +checklocks:mu
	recentVQUICFallback map[[32]byte]recentVQUICHint
	// +checklocks:mu
	mitmBypassArmed map[affinityKey]bool

	mu sync.Mutex
	// +checklocks:mu
	rotations       uint64
	maxEntries      int
	localSeed       [32]byte
	allowedClasses  SNIClassMask
	deniedProviders SNIProviderMask
	allowMITMBypass bool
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
		database:            db,
		localSeed:           cfg.LocalSeed,
		allowedClasses:      allowedClasses,
		deniedProviders:     cfg.DeniedProviders,
		allowMITMBypass:     cfg.AllowMITMBypass,
		location:            loc,
		maxEntries:          maxEntries,
		affinity:            make(map[affinityKey]affinityEntry),
		cooldowns:           make(map[cooldownKey]int64),
		recentVQUICFallback: make(map[[32]byte]recentVQUICHint),
		mitmBypassArmed:     make(map[affinityKey]bool),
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
	nowNano := now.UnixNano()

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

	p.expireCooldownsLocked(nowNano)
	prevCohort := ""
	if existing, ok := p.affinity[key]; ok {
		existingProfile := p.resolveAffinityProfile(existing, req.Transport)
		prevCohort = existingProfile.Cohort
		stickyValid := !req.Rotate && !oneShotMITM && nowNano < existing.expiresAtNano &&
			!p.isCooledDownLocked(existingProfile.Host, req.Transport, nowNano) &&
			containsSNIHost(candidates, existingProfile.Host)
		if stickyValid {
			existing.lastUsedNano = nowNano
			p.affinity[key] = existing
			return cloneSNIProfile(existingProfile), true
		}
		if !p.isCooledDownLocked(existingProfile.Host, req.Transport, nowNano) {
			p.markCooldownLocked(existingProfile.Host, req.Transport, existingProfile.Cooldown, nowNano)
		}
	}

	// Cross-transport VQUIC -> VTLS SNI continuity for the same peer: when a
	// shared SNIPicker falls back from VQUIC to VTLS, match the peer's active
	// VQUIC affinity or bounded 30s fallback hint strictly inside the already-
	// filtered VTLS candidates (guaranteeing FlagTCP and TCP ALPNs, never h3).
	if req.Transport == TransportVTLS && !req.Rotate && !oneShotMITM {
		var (
			hintHost   string
			hintExpiry int64
		)
		if vquicEntry, ok := p.affinity[affinityKey{peer: req.Peer, transport: TransportVQUIC}]; ok && nowNano < vquicEntry.expiresAtNano {
			hintHost = p.affinityHost(vquicEntry)
			hintExpiry = vquicEntry.expiresAtNano
		} else if hint, ok := p.recentVQUICFallback[req.Peer]; ok {
			if nowNano >= hint.expiresAtNano {
				delete(p.recentVQUICFallback, req.Peer)
			} else {
				hintHost = hint.host
			}
		}
		if hintHost != "" && !p.isCooledDownLocked(hintHost, TransportVTLS, nowNano) {
			if matched, found := findSNIHost(candidates, hintHost); found {
				expiresAtNano := hintExpiry
				if expiresAtNano <= nowNano {
					p.rotations++
					ttl := jitteredSessionTTL(matched.SessionTTL, p.localSeed, req.Peer, p.rotations)
					expiresAtNano = now.Add(ttl).UnixNano()
				}
				entry := affinityEntry{
					expiresAtNano: expiresAtNano,
					lastUsedNano:  nowNano,
					slotIdx:       p.findDatabaseIndex(matched),
				}
				if entry.slotIdx < 0 {
					entry.customHost = matched.Host
				}
				p.storeAffinityLocked(key, entry)
				return cloneSNIProfile(matched), true
			}
		}
	}

	eligible := p.excludeCooledDownLocked(candidates, req.Transport, nowNano)
	if len(eligible) == 0 {
		eligible = candidates
	}
	p.rotations++
	hour := now.In(p.location).Hour()
	chosen := weightedSNIChoice(eligible, p.localSeed, req.Peer, req.Transport, p.rotations, hour, prevCohort)
	ttl := jitteredSessionTTL(chosen.SessionTTL, p.localSeed, req.Peer, p.rotations)
	entry := affinityEntry{
		expiresAtNano: now.Add(ttl).UnixNano(),
		lastUsedNano:  nowNano,
		slotIdx:       p.findDatabaseIndex(chosen),
	}
	if entry.slotIdx < 0 {
		entry.customHost = chosen.Host
	}
	p.storeAffinityLocked(key, entry)
	return cloneSNIProfile(chosen), true
}

func (p *SNIPicker) findDatabaseIndex(profile SNIProfile) int32 {
	if idx := int(profile.SlotID); idx < len(p.database) && p.database[idx].Host == profile.Host && p.database[idx].Flags == profile.Flags {
		return int32(idx)
	}
	for i := range p.database {
		if p.database[i].Host == profile.Host && p.database[i].Flags == profile.Flags {
			return int32(i)
		}
	}
	return -1
}

func (p *SNIPicker) resolveAffinityProfile(entry affinityEntry, transport TransportKind) SNIProfile {
	if entry.slotIdx >= 0 && int(entry.slotIdx) < len(p.database) {
		return p.database[entry.slotIdx]
	}
	return customSNIProfile(entry.customHost, transport)
}

func (p *SNIPicker) affinityHost(entry affinityEntry) string {
	if entry.slotIdx >= 0 && int(entry.slotIdx) < len(p.database) {
		return p.database[entry.slotIdx].Host
	}
	return entry.customHost
}

// ExpireAffinity removes any sticky SNI binding for (peer, transport) without
// penalizing the host with a failure cooldown so the next demand dial after an
// idle session close selects a fresh cohort member cleanly.
func (p *SNIPicker) ExpireAffinity(peer [32]byte, transport TransportKind) {
	if p == nil {
		return
	}
	key := affinityKey{peer: peer, transport: transport}
	p.mu.Lock()
	delete(p.affinity, key)
	p.mu.Unlock()
}

// ReportFailure places host on cooldown and evicts any sticky affinity binding
// for (peer, transport) so the next dial rotates cleanly.
func (p *SNIPicker) ReportFailure(peer [32]byte, transport TransportKind, host string, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()
	normalized := strings.ToLower(strings.TrimSpace(host))
	key := affinityKey{peer: peer, transport: transport}
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.affinity[key]; ok && p.affinityHost(existing) == normalized {
		delete(p.affinity, key)
	}
	cooldown := defaultSNICooldown
	if profile, ok := LookupSNIProfile(normalized); ok && profile.Cooldown > 0 {
		cooldown = profile.Cooldown
	}
	p.markCooldownLocked(normalized, transport, cooldown, nowNano)
	if transport == TransportVQUIC && normalized != "" {
		p.recordRecentVQUICFallbackLocked(peer, normalized, nowNano)
	}
}

// ReportMITMSuspected cools down host and, when AllowMITMBypass is enabled,
// arms a single one-shot promotion to LikelyBypassMITM candidates for the next
// dial to (peer, transport). It never retries MITM bypass indefinitely.
func (p *SNIPicker) ReportMITMSuspected(peer [32]byte, transport TransportKind, host string, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()
	normalized := strings.ToLower(strings.TrimSpace(host))
	key := affinityKey{peer: peer, transport: transport}
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.affinity[key]; ok && p.affinityHost(existing) == normalized {
		delete(p.affinity, key)
	}
	delete(p.recentVQUICFallback, peer)
	cooldown := defaultSNICooldown
	if profile, ok := LookupSNIProfile(normalized); ok && profile.Cooldown > 0 {
		cooldown = profile.Cooldown
	}
	// SSL-inspection MITM is SNI-scoped across both transports.
	p.markCooldownLocked(normalized, TransportVTLS, cooldown, nowNano)
	p.markCooldownLocked(normalized, TransportVQUIC, cooldown, nowNano)
	if p.allowMITMBypass && len(p.mitmBypassArmed) < p.maxEntries {
		p.mitmBypassArmed[key] = true
	}
}

// +checklocks:p.mu
func (p *SNIPicker) recordRecentVQUICFallbackLocked(peer [32]byte, host string, nowNano int64) {
	if host == "" {
		return
	}
	if len(p.recentVQUICFallback) >= p.maxEntries {
		for k, h := range p.recentVQUICFallback {
			if nowNano >= h.expiresAtNano {
				delete(p.recentVQUICFallback, k)
			}
		}
	}
	if _, exists := p.recentVQUICFallback[peer]; !exists && len(p.recentVQUICFallback) >= p.maxEntries {
		var soonestPeer [32]byte
		var soonestUntil int64
		first := true
		for k, h := range p.recentVQUICFallback {
			earlier := h.expiresAtNano < soonestUntil
			tieBreak := h.expiresAtNano == soonestUntil && bytes.Compare(k[:], soonestPeer[:]) < 0
			if first || earlier || tieBreak {
				soonestPeer = k
				soonestUntil = h.expiresAtNano
				first = false
			}
		}
		if !first {
			delete(p.recentVQUICFallback, soonestPeer)
		}
	}
	p.recentVQUICFallback[peer] = recentVQUICHint{
		host:          host,
		expiresAtNano: nowNano + int64(recentVQUICFallbackTTL),
	}
}

// +checklocks:p.mu
func (p *SNIPicker) expireCooldownsLocked(nowNano int64) {
	for k, untilNano := range p.cooldowns {
		if nowNano >= untilNano {
			delete(p.cooldowns, k)
		}
	}
}

// +checklocks:p.mu
func (p *SNIPicker) isCooledDownLocked(host string, transport TransportKind, nowNano int64) bool {
	untilNano, ok := p.cooldowns[cooldownKey{host: host, transport: transport}]
	return ok && nowNano < untilNano
}

// +checklocks:p.mu
func (p *SNIPicker) markCooldownLocked(host string, transport TransportKind, cooldown time.Duration, nowNano int64) {
	if host == "" {
		return
	}
	if cooldown <= 0 {
		cooldown = defaultSNICooldown
	}
	p.expireCooldownsLocked(nowNano)
	ck := cooldownKey{host: host, transport: transport}
	if _, exists := p.cooldowns[ck]; !exists && len(p.cooldowns) >= p.maxEntries {
		p.evictSoonestCooldownLocked()
	}
	p.cooldowns[ck] = nowNano + int64(cooldown)
}

// +checklocks:p.mu
func (p *SNIPicker) evictSoonestCooldownLocked() {
	var soonestKey cooldownKey
	var soonestUntil int64
	first := true
	for k, until := range p.cooldowns {
		earlier := until < soonestUntil
		tieBreak := until == soonestUntil && cooldownKeyLess(k, soonestKey)
		if first || earlier || tieBreak {
			soonestKey = k
			soonestUntil = until
			first = false
		}
	}
	if !first {
		delete(p.cooldowns, soonestKey)
	}
}

func cooldownKeyLess(a, b cooldownKey) bool {
	if a.host != b.host {
		return a.host < b.host
	}
	return a.transport < b.transport
}

// +checklocks:p.mu
func (p *SNIPicker) excludeCooledDownLocked(candidates []SNIProfile, transport TransportKind, nowNano int64) []SNIProfile {
	out := make([]SNIProfile, 0, len(candidates))
	for _, candidate := range candidates {
		if !p.isCooledDownLocked(candidate.Host, transport, nowNano) {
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
	var oldestTime int64
	first := true
	for k, entry := range p.affinity {
		earlier := entry.lastUsedNano < oldestTime
		tieBreak := entry.lastUsedNano == oldestTime && affinityKeyLess(k, oldestKey)
		if first || earlier || tieBreak {
			oldestKey = k
			oldestTime = entry.lastUsedNano
			first = false
		}
	}
	if !first {
		delete(p.affinity, oldestKey)
	}
}

func affinityKeyLess(a, b affinityKey) bool {
	if cmpPeer := bytes.Compare(a.peer[:], b.peer[:]); cmpPeer != 0 {
		return cmpPeer < 0
	}
	return a.transport < b.transport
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

	// Pass 1: exclude slots retired in the current catalog version even when
	// dialing an older PeerDBVersion so clients avoid broken hosts whenever
	// healthy slots exist.
	out, mitmOut, matchedAllowed := collectFilteredSNICandidates(
		database, req, allowedSet, hasBitsetPolicy, effectiveClasses, deniedProviders, preferMITMBypass, maxVersion, false,
	)

	// Preserve truly custom operator-owned SNI hostnames advertised by a peer
	// outside the built-in catalog, while never re-injecting catalog hosts that
	// were filtered out for deprecation or transport mismatch.
	if len(req.AllowedSNIs) > 0 {
		for _, raw := range req.AllowedSNIs {
			host := strings.ToLower(strings.TrimSpace(raw))
			if host == "" {
				continue
			}
			if _, already := matchedAllowed[host]; already {
				continue
			}
			if databaseContainsHost(database, host) {
				continue
			}
			matchedAllowed[host] = struct{}{}
			out = append(out, customSNIProfile(host, req.Transport))
		}
	}

	// Pass 2: emergency legacy fallback when an older peer advertises ONLY
	// slots that were active in its PeerDBVersion but retired or demoted to
	// TCP-only in SNIDBVersion (e.g., a v1 relay pinned exclusively to slot 30
	// or a v2 relay pinned exclusively to slot 13/15/33/35/37/46 over VQUIC).
	if len(out) == 0 && maxVersion < SNIDBVersion {
		out, mitmOut, _ = collectFilteredSNICandidates(
			database, req, allowedSet, hasBitsetPolicy, effectiveClasses, deniedProviders, preferMITMBypass, maxVersion, true,
		)
	}

	if preferMITMBypass && len(mitmOut) > 0 {
		return mitmOut
	}
	return out
}

func collectFilteredSNICandidates(
	database []SNIProfile,
	req SNIPickRequest,
	allowedSet map[string]struct{},
	hasBitsetPolicy bool,
	effectiveClasses SNIClassMask,
	deniedProviders SNIProviderMask,
	preferMITMBypass bool,
	maxVersion uint16,
	allowLegacyDeprecated bool,
) ([]SNIProfile, []SNIProfile, map[string]struct{}) {
	out := make([]SNIProfile, 0, min(len(database), 16))
	mitmOut := make([]SNIProfile, 0, 8)
	matchedAllowed := make(map[string]struct{}, len(allowedSet))

	for _, profile := range database {
		_, explicitlyAllowed := allowedSet[profile.Host]
		peerPinned := (!req.PeerSlots.IsZero() && req.PeerSlots.Has(profile.SlotID)) || explicitlyAllowed
		legacyVQUICFallback := allowLegacyDeprecated && req.Transport == TransportVQUIC && profile.SupportsTCP() && peerPinned
		if !profile.MatchesTransport(req.Transport) && !legacyVQUICFallback {
			continue
		}
		if allowLegacyDeprecated {
			if !profile.ActiveInVersion(maxVersion) {
				continue
			}
		} else {
			if !profile.ActiveInVersion(SNIDBVersion) || profile.AddedInVersion > maxVersion {
				continue
			}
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
	return out, mitmOut, matchedAllowed
}

func databaseContainsHost(database []SNIProfile, host string) bool {
	if len(database) == len(defaultSNIDatabase) && len(database) > 0 && &database[0] == &defaultSNIDatabase[0] {
		_, ok := sniIndexByHost[host]
		return ok
	}
	for _, profile := range database {
		if profile.Host == host {
			return true
		}
	}
	return false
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
	_, ok := findSNIHost(candidates, host)
	return ok
}

func findSNIHost(candidates []SNIProfile, host string) (SNIProfile, bool) {
	for _, candidate := range candidates {
		if candidate.Host == host {
			return candidate, true
		}
	}
	return SNIProfile{}, false
}

func weightedSNIChoice(candidates []SNIProfile, seed, peer [32]byte, transport TransportKind, salt uint64, hour int, preferCohort string) SNIProfile {
	total := 0
	var stackWeights [MaxSNISlots]int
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
