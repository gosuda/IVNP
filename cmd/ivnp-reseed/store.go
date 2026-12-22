package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/netaddr"
)

// subnetBucket stores members of an IPv4 /16 contention group without
// allocating an inner map for the common 1-member case.
type subnetBucket struct {
	extra      []foundation.Hash
	primary    foundation.Hash
	hasPrimary bool
}

func (b *subnetBucket) add(h foundation.Hash) {
	if !b.hasPrimary {
		b.primary = h
		b.hasPrimary = true
		return
	}
	if b.primary == h || slices.Contains(b.extra, h) {
		return
	}
	b.extra = append(b.extra, h)
}

func (b *subnetBucket) remove(h foundation.Hash) (empty bool) {
	if !b.hasPrimary {
		return true
	}
	if b.primary == h {
		if n := len(b.extra); n > 0 {
			b.primary = b.extra[n-1]
			b.extra[n-1] = foundation.Hash{}
			b.extra = b.extra[:n-1]
			return false
		}
		b.primary = foundation.Hash{}
		b.hasPrimary = false
		return true
	}
	for i, eh := range b.extra {
		if eh == h {
			last := len(b.extra) - 1
			b.extra[i] = b.extra[last]
			b.extra[last] = foundation.Hash{}
			b.extra = b.extra[:last]
			break
		}
	}
	return false
}

// PeerStore provides thread-safe, memory-bounded peer indexing and snapshot persistence.
type PeerStore struct {
	// +checklocks:mu
	peers map[foundation.Hash]*PeerRecord
	// +checklocks:mu
	bySubnet16 map[[2]byte]subnetBucket

	mu sync.RWMutex
	// +checklocks:mu
	maxPeers int
	// +checklocks:mu
	localHash foundation.Hash
	// +checklocks:mu
	evictions  uint64
	generation atomic.Uint64
	networkID  uint8
}

func NewPeerStore() *PeerStore {
	return NewPeerStoreForNetwork(0)
}

// NewPeerStoreForNetwork constructs a peer store that enforces strict netId
// matching (and rejects VTLS/VQUIC addresses whenever networkID == 2).
func NewPeerStoreForNetwork(networkID uint8) *PeerStore {
	return &PeerStore{
		peers:      make(map[foundation.Hash]*PeerRecord),
		bySubnet16: make(map[[2]byte]subnetBucket),
		maxPeers:   MaxStorePeers,
		networkID:  networkID,
	}
}

func (s *PeerStore) Evictions() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.evictions
}

// Generation returns a monotonic counter incremented on PeerStore mutations.
func (s *PeerStore) Generation() uint64 {
	return s.generation.Load()
}

// Get returns a shallow copy of the PeerRecord for hash, if present.
func (s *PeerStore) Get(hash foundation.Hash) (PeerRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.peers[hash]
	if !ok {
		return PeerRecord{}, false
	}
	return *rec, true
}

// Visit invokes fn for each retained PeerRecord while holding a read lock,
// stopping early when fn returns false. Callers must not mutate the record or
// acquire write locks on PeerStore inside fn.
func (s *PeerStore) Visit(fn func(*PeerRecord) bool) {
	if fn == nil {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rec := range s.peers {
		if !fn(rec) {
			return
		}
	}
}

func (s *PeerStore) SetLocalHash(h foundation.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localHash = h
	s.deletePeerLocked(h)
}

func (s *PeerStore) LocalHash() foundation.Hash {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.localHash
}

func (s *PeerStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.peers)
}

func (s *PeerStore) AddOrUpdate(info foundation.NetworkDatabaseRouterInfo, raw []byte) (*PeerRecord, bool) {
	return s.AddOrUpdateWithSeen(info, raw, 0)
}

func (s *PeerStore) AddOrUpdateWithSeen(info foundation.NetworkDatabaseRouterInfo, raw []byte, seenAt uint64) (*PeerRecord, bool) {
	if s.networkID != 0 {
		netID, ok := routerInfoNetID(info)
		if !ok || netID != s.networkID {
			return nil, false
		}
		if s.networkID == 2 && routerInfoHasVeilAddress(info) {
			return nil, false
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	hash := info.Hash()
	if hash == s.localHash && s.localHash != (foundation.Hash{}) {
		return nil, false
	}

	now := time.Now()
	lastSeen := now
	if seenAt > 0 {
		seenTime := time.UnixMilli(int64(seenAt))
		if !seenTime.After(now) {
			lastSeen = seenTime
		}
	}

	existing, found := s.peers[hash]
	if !found {
		contact := extractRouterAddresses(info)
		rec := &PeerRecord{
			Hash:        hash,
			Raw:         raw,
			PublishedAt: time.UnixMilli(int64(info.Published)),
			Family:      contact.family,
			IsFloodfill: foundation.NetworkDatabaseIsReachableFloodfill(info),
			IPv4:        contact.ipv4,
			IPv6:        contact.ipv6,
			Ports:       contact.ports,
			TCPPorts:    contact.tcpPorts,
			UDPPorts:    contact.udpPorts,
			HasNTCP2:    contact.ntcp2,
			HasSSU2:     contact.ssu2,
			HasVTLS:     contact.vtls,
			HasVQUIC:    contact.vquic,
			Stats: PeerStats{
				FirstSeen: lastSeen,
				LastSeen:  lastSeen,
			},
		}
		// A sighting is not a reachability check: the peer stays unchecked
		// until the prober completes a connection to an advertised address.
		rec.Score = calculateScore(rec)

		// Reject peers that lose every /16 subnet contest they enter:
		// a strictly better retained peer claims the group, so they can never be selected.
		if hasGroup, tops := s.topsAnyContentionLocked(rec); hasGroup && !tops {
			return nil, false
		}
		rec.Raw = bytes.Clone(raw)

		// Enforce bounded memory: evict a batch of lowest-utility unchecked peers
		// when reaching capacity so newly discovered DHT peers keep turning over.
		// A newcomer is itself unchecked, so it never displaces a verified peer.
		if len(s.peers) >= s.maxPeers {
			batch := min(25, max(2, s.maxPeers/100))
			s.evictBatchLocked(batch)
			if len(s.peers) >= s.maxPeers {
				return nil, false
			}
		}

		s.peers[hash] = rec
		s.indexPeerLocked(rec)
		s.evictDominatedLocked(rec)
		s.generation.Add(1)
		return rec, true
	}

	if lastSeen.After(existing.Stats.LastSeen) {
		existing.Stats.LastSeen = lastSeen
	}

	// Update existing record if newer published date
	if published := time.UnixMilli(int64(info.Published)); published.After(existing.PublishedAt) {
		existing.PublishedAt = published
		existing.Raw = bytes.Clone(raw)
		s.deindexPeerLocked(existing)
		contact := extractRouterAddresses(info)
		if !sameEndpoints(existing, contact) {
			// Reachability was verified against the previous addresses;
			// the new ones must be probed before the peer counts again.
			existing.Stats.IsReachable = false
			existing.Stats.LastProbed = time.Time{}
		}
		existing.Family = contact.family
		existing.IPv4 = contact.ipv4
		existing.IPv6 = contact.ipv6
		existing.Ports = contact.ports
		existing.TCPPorts = contact.tcpPorts
		existing.UDPPorts = contact.udpPorts
		existing.HasNTCP2 = contact.ntcp2
		existing.HasSSU2 = contact.ssu2
		existing.HasVTLS = contact.vtls
		existing.HasVQUIC = contact.vquic
		existing.IsFloodfill = foundation.NetworkDatabaseIsReachableFloodfill(info)
		existing.Score = calculateScore(existing)
		s.indexPeerLocked(existing)
		if hasGroup, tops := s.topsAnyContentionLocked(existing); hasGroup && !tops {
			s.deletePeerLocked(existing.Hash)
			return nil, false
		}
		s.evictDominatedLocked(existing)
	}
	existing.Score = calculateScore(existing)
	s.generation.Add(1)
	return existing, false
}

func (s *PeerStore) BucketDistribution() [256]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var dist [256]int
	for _, rec := range s.peers {
		dist[rec.Hash[0]]++
	}
	return dist
}

func (s *PeerStore) ReachableCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := 0
	for _, rec := range s.peers {
		if rec.Stats.IsReachable && rec.Stats.ConsecutiveFails < 2 {
			count++
		}
	}
	return count
}

func (s *PeerStore) ReachableBucketDistribution() [256]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var dist [256]int
	for _, rec := range s.peers {
		if rec.Stats.IsReachable && rec.Stats.ConsecutiveFails < 2 {
			dist[rec.Hash[0]]++
		}
	}
	return dist
}

func (s *PeerStore) RecordTunnelBuildResult(hash foundation.Hash, accepted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, found := s.peers[hash]
	if !found {
		return
	}
	rec.Stats.TunnelBuildAccepted = accepted
	if accepted {
		rec.Stats.LastTunnelAccepted = time.Now()
	}
	rec.Score = calculateScore(rec)
	s.generation.Add(1)
}

// +checklocks:s.mu
func (s *PeerStore) evictWorstLocked() {
	s.evictBatchLocked(1)
}

// evictBatchLocked evicts up to count lowest-utility peers to free up capacity for newly discovered nodes.
// Candidates in sparse buckets (<= 4 peers) are protected to preserve K-Bucket diversity, and
// probe-verified peers are never candidates: capacity pressure from unchecked newcomers must not
// displace a peer whose reachability was confirmed.
//
// +checklocks:s.mu
func (s *PeerStore) evictBatchLocked(count int) int {
	if count <= 0 || len(s.peers) == 0 {
		return 0
	}

	var bucketCounts [256]int
	for _, p := range s.peers {
		bucketCounts[p.Hash[0]]++
	}

	now := time.Now()
	evicted := 0

	type scoredPeer struct {
		hash  foundation.Hash
		score float64
	}

	evictCandidates := func(minBucketCount int, filter func(p *PeerRecord) bool) {
		if evicted >= count {
			return
		}
		var candidates []scoredPeer
		for h, p := range s.peers {
			if probeVerified(p) {
				continue
			}
			if bucketCounts[p.Hash[0]] > minBucketCount && (filter == nil || filter(p)) {
				candidates = append(candidates, scoredPeer{hash: h, score: p.Score})
			}
		}
		slices.SortFunc(candidates, func(a, b scoredPeer) int {
			return cmp.Compare(a.score, b.score)
		})
		for _, sp := range candidates {
			if evicted >= count {
				break
			}
			if bucketCounts[sp.hash[0]] <= minBucketCount {
				continue
			}
			if _, exists := s.peers[sp.hash]; exists {
				s.deletePeerLocked(sp.hash)
				bucketCounts[sp.hash[0]]--
				evicted++
			}
		}
	}

	// 1. Dead peers (consecutive failures >= 2 and not reachable) in non-sparse buckets (> 2 peers)
	evictCandidates(2, func(p *PeerRecord) bool {
		return !p.Stats.IsReachable && p.Stats.ConsecutiveFails >= 2
	})

	// 2. Long-stale peers (> 12h unseen) in crowded buckets (> 4 peers)
	evictCandidates(4, func(p *PeerRecord) bool {
		return !p.Stats.LastSeen.IsZero() && now.Sub(p.Stats.LastSeen) > 12*time.Hour
	})

	// 3. Lowest score peers in crowded buckets (> 4 peers)
	evictCandidates(4, nil)

	// 4. Fallback: lowest score peers overall if still needed
	evictCandidates(0, nil)

	return evicted
}

// PruneStale actively removes stale or repeatedly failed peers from non-sparse buckets.
func (s *PeerStore) PruneStale(maxAge time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneStaleLocked(maxAge)
}

// +checklocks:s.mu
func (s *PeerStore) pruneStaleLocked(maxAge time.Duration) int {
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	now := time.Now()
	var bucketCounts [256]int
	for _, p := range s.peers {
		bucketCounts[p.Hash[0]]++
	}

	pruned := 0
	for h, p := range s.peers {
		// Preserve sparse buckets to protect DHT keyspace diversity
		if bucketCounts[p.Hash[0]] <= 4 {
			continue
		}
		isDead := (!p.Stats.IsReachable && p.Stats.ConsecutiveFails >= 3)
		isStale := (!p.Stats.LastSeen.IsZero() && now.Sub(p.Stats.LastSeen) > maxAge && !p.Stats.IsReachable)
		if isDead || isStale {
			s.deletePeerLocked(h)
			bucketCounts[h[0]]--
			pruned++
		}
	}
	return pruned
}

// PruneRedundant removes peers that can never win selection: every contention
// group they join (each shared IPv4 /16 subnet) already retains a strictly
// better member. Admission-time rejection keeps redundant peers out; this
// sweep corrects ranking drift as probe and tunnel results change member
// scores.
func (s *PeerStore) PruneRedundant() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.bySubnet16) == 0 {
		for _, rec := range s.peers {
			s.indexPeerLocked(rec)
		}
	}

	var evict []foundation.Hash
	for h, rec := range s.peers {
		if hasGroup, tops := s.topsAnyContentionLocked(rec); hasGroup && !tops {
			evict = append(evict, h)
		}
	}
	for _, h := range evict {
		s.deletePeerLocked(h)
	}
	return len(evict)
}

// +checklocks:s.mu
func (s *PeerStore) indexPeerLocked(rec *PeerRecord) {
	for _, ip := range rec.IPv4 {
		if !ip.Is4() {
			continue
		}
		subnet := IPv4Subnet16(ip)
		bucket := s.bySubnet16[subnet]
		bucket.add(rec.Hash)
		s.bySubnet16[subnet] = bucket
	}
}

// +checklocks:s.mu
func (s *PeerStore) deindexPeerLocked(rec *PeerRecord) {
	for _, ip := range rec.IPv4 {
		if !ip.Is4() {
			continue
		}
		subnet := IPv4Subnet16(ip)
		bucket, ok := s.bySubnet16[subnet]
		if !ok {
			continue
		}
		if bucket.remove(rec.Hash) {
			delete(s.bySubnet16, subnet)
		} else {
			s.bySubnet16[subnet] = bucket
		}
	}
}

// +checklocks:s.mu
func (s *PeerStore) deletePeerLocked(hash foundation.Hash) {
	rec, found := s.peers[hash]
	if !found {
		return
	}
	s.deindexPeerLocked(rec)
	delete(s.peers, hash)
	s.evictions++
	s.generation.Add(1)
}

// topsAnyContentionLocked reports whether rec belongs to at least one
// contention group and whether it outranks every other member in at least one
// of them. A peer that tops no group loses every claim during selection.
//
// +checklocks:s.mu
func (s *PeerStore) topsAnyContentionLocked(rec *PeerRecord) (hasGroup, tops bool) {
	for _, ip := range rec.IPv4 {
		if !ip.Is4() {
			continue
		}
		hasGroup = true
		if tops {
			continue
		}
		bucket := s.bySubnet16[IPv4Subnet16(ip)]
		if !bucket.hasPrimary {
			tops = true
			continue
		}
		top := true
		if bucket.primary != rec.Hash {
			if other, ok := s.peers[bucket.primary]; ok && compareRetention(other, rec) < 0 {
				top = false
			}
		}
		if top {
			for _, h := range bucket.extra {
				if h == rec.Hash {
					continue
				}
				if other, ok := s.peers[h]; ok && compareRetention(other, rec) < 0 {
					top = false
					break
				}
			}
		}
		if top {
			tops = true
		}
	}
	return hasGroup, tops
}

// evictDominatedLocked drops co-members of rec's contention groups that no
// longer top any of their own groups after rec took their claim.
//
// +checklocks:s.mu
func (s *PeerStore) evictDominatedLocked(rec *PeerRecord) {
	var (
		firstSubnet    [2]byte
		hasFirstSubnet bool
		multiSubnet    bool
		seen           map[foundation.Hash]struct{}
		evict          []foundation.Hash
	)
	for _, ip := range rec.IPv4 {
		if !ip.Is4() {
			continue
		}
		subnet := IPv4Subnet16(ip)
		switch {
		case !hasFirstSubnet:
			firstSubnet = subnet
			hasFirstSubnet = true
		case subnet == firstSubnet:
			continue
		default:
			multiSubnet = true
		}
		bucket := s.bySubnet16[subnet]
		if !bucket.hasPrimary {
			continue
		}
		if h := bucket.primary; h != rec.Hash {
			evict, seen = s.checkDominatedMemberLocked(h, multiSubnet, evict, seen)
		}
		for _, h := range bucket.extra {
			if h == rec.Hash {
				continue
			}
			evict, seen = s.checkDominatedMemberLocked(h, multiSubnet, evict, seen)
		}
	}
	for _, h := range evict {
		s.deletePeerLocked(h)
	}
}

// +checklocks:s.mu
func (s *PeerStore) checkDominatedMemberLocked(h foundation.Hash, multiSubnet bool, evict []foundation.Hash, seen map[foundation.Hash]struct{}) ([]foundation.Hash, map[foundation.Hash]struct{}) {
	if multiSubnet {
		if seen == nil {
			seen = make(map[foundation.Hash]struct{}, 4)
			for _, eh := range evict {
				seen[eh] = struct{}{}
			}
		}
		if _, dup := seen[h]; dup {
			return evict, seen
		}
		seen[h] = struct{}{}
	}
	other, ok := s.peers[h]
	if !ok {
		return evict, seen
	}
	if hasGroup, tops := s.topsAnyContentionLocked(other); hasGroup && !tops {
		evict = append(evict, h)
	}
	return evict, seen
}

// probeVerified reports whether a real probe to one of rec's advertised
// addresses succeeded and has not since failed twice in a row.
func probeVerified(rec *PeerRecord) bool {
	return rec.Stats.IsReachable && rec.Stats.ConsecutiveFails < 2
}

// retentionTier ranks the evidence behind a peer's reachability: 0 for a
// successful probe, 1 for an unchecked peer the prober can still verify, 2 for
// a UDP-only peer it cannot verify, and 3 for a peer whose probes keep failing.
func retentionTier(rec *PeerRecord) int {
	switch {
	case probeVerified(rec):
		return 0
	case rec.Stats.ConsecutiveFails >= 2:
		return 3
	case isUDPOnly(rec):
		return 2
	default:
		return 1
	}
}

// compareRetention orders peers by retention priority within a contention
// group, mirroring SelectDiversePeers: unconditionally selectable peers
// (stored descriptor and IPv4 presence) outrank unselectable ones, then
// retentionTier puts probe-verified peers ahead of unchecked, unverifiable,
// and failing ones, so no amount of self-declared metadata lets an unchecked
// peer displace a verified one. Floodfill status, confirmed tunnel builds,
// composite score, latency, and hash break ties.
func compareRetention(a, b *PeerRecord) int {
	aViable := len(a.Raw) > 0 && len(a.IPv4) > 0
	bViable := len(b.Raw) > 0 && len(b.IPv4) > 0
	if aViable != bViable {
		if aViable {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(retentionTier(a), retentionTier(b)); c != 0 {
		return c
	}
	if a.IsFloodfill != b.IsFloodfill {
		if a.IsFloodfill {
			return -1
		}
		return 1
	}
	if a.Stats.TunnelBuildAccepted != b.Stats.TunnelBuildAccepted {
		if a.Stats.TunnelBuildAccepted {
			return -1
		}
		return 1
	}
	if a.Score != b.Score {
		return cmp.Compare(b.Score, a.Score)
	}
	if a.Stats.EWMARTT != b.Stats.EWMARTT {
		return cmp.Compare(a.Stats.EWMARTT, b.Stats.EWMARTT)
	}
	return bytes.Compare(a.Hash[:], b.Hash[:])
}

// RecordProbeResult records the outcome of a real connection attempt to one of
// the peer's advertised addresses. A success is the only way a peer becomes
// reachable.
func (s *PeerStore) RecordProbeResult(hash foundation.Hash, success bool, rtt time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, found := s.peers[hash]
	if !found {
		return
	}

	now := time.Now()
	rec.Stats.TotalProbes++
	rec.Stats.LastProbed = now
	if now.Sub(rec.Stats.WinStart) > ProbeStatsWindow {
		rec.Stats.WinStart, rec.Stats.WinProbes, rec.Stats.WinSuccess = now, 0, 0
	}
	rec.Stats.WinProbes++

	if success {
		rec.Stats.SuccessProbes++
		rec.Stats.WinSuccess++
		rec.Stats.ConsecutiveFails = 0
		rec.Stats.IsReachable = true
		rec.Stats.LastSeen = now
		rec.Stats.LastRTT = rtt
		if rec.Stats.EWMARTT == 0 {
			rec.Stats.EWMARTT = rtt
		} else {
			// EWMA: 20% current, 80% history
			rec.Stats.EWMARTT = time.Duration(0.2*float64(rtt) + 0.8*float64(rec.Stats.EWMARTT))
		}
	} else {
		rec.Stats.ConsecutiveFails++
		if rec.Stats.ConsecutiveFails >= 2 {
			rec.Stats.IsReachable = false
		}
	}

	rec.Score = calculateScore(rec)
	s.generation.Add(1)
}

func (s *PeerStore) Snapshot() []PeerRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]PeerRecord, 0, len(s.peers))
	for _, rec := range s.peers {
		result = append(result, *rec)
	}
	return result
}

func (s *PeerStore) SaveToFile(filePath string) error {
	records := s.Snapshot()
	data, err := json.Marshal(records)
	if err != nil {
		return err
	}
	return writeFileAtomic(filePath, data, 0600)
}

func (s *PeerStore) LoadFromFile(filePath string) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	var loaded []*PeerRecord
	if err := json.Unmarshal(data, &loaded); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	loadedAny := false
	for _, rec := range loaded {
		if !s.acceptLoadedRecord(rec) {
			continue
		}
		loadedAny = true
		if rec.Stats.FirstSeen.IsZero() {
			rec.Stats.FirstSeen = rec.Stats.LastSeen
		}
		dropUnverifiedReachability(rec)
		if prev, found := s.peers[rec.Hash]; found {
			s.deindexPeerLocked(prev)
		}
		s.peers[rec.Hash] = rec
		s.indexPeerLocked(rec)
	}
	if loadedAny {
		s.generation.Add(1)
	}
	return nil
}

func (s *PeerStore) acceptLoadedRecord(rec *PeerRecord) bool {
	if rec == nil {
		return false
	}
	if len(rec.Raw) == 0 {
		return s.networkID == 0
	}
	info, parseErr := foundation.NetworkDatabaseParseRouterInfo(rec.Raw)
	if parseErr != nil {
		return s.networkID == 0
	}
	if s.networkID != 0 {
		netID, ok := routerInfoNetID(info)
		if !ok || netID != s.networkID {
			return false
		}
		if s.networkID == 2 && routerInfoHasVeilAddress(info) {
			return false
		}
	}
	if !rec.HasNTCP2 && !rec.HasSSU2 && !rec.HasVTLS && !rec.HasVQUIC {
		contact := extractRouterAddresses(info)
		rec.HasNTCP2 = contact.ntcp2
		rec.HasSSU2 = contact.ssu2
		rec.HasVTLS = contact.vtls
		rec.HasVQUIC = contact.vquic
	}
	rec.IsFloodfill = foundation.NetworkDatabaseIsReachableFloodfill(info)
	return true
}

// dropUnverifiedReachability clears reachability that earlier versions granted
// without a successful probe: UDP-only peers were credited passive probe
// successes, and fresh sightings were marked reachable on admission.
func dropUnverifiedReachability(rec *PeerRecord) {
	if isUDPOnly(rec) {
		rec.Stats.TotalProbes, rec.Stats.SuccessProbes = 0, 0
		rec.Stats.WinProbes, rec.Stats.WinSuccess = 0, 0
		rec.Stats.ConsecutiveFails = 0
		rec.Stats.EWMARTT, rec.Stats.LastRTT = 0, 0
		rec.Stats.LastProbed = time.Time{}
		rec.Stats.IsReachable = false
	}
	if rec.Stats.SuccessProbes == 0 {
		rec.Stats.IsReachable = false
	}
	rec.Score = calculateScore(rec)
}

// sameEndpoints reports whether contact advertises exactly the addresses and
// ports already recorded for rec.
func sameEndpoints(rec *PeerRecord, contact routerContactInfo) bool {
	return slices.Equal(rec.IPv4, contact.ipv4) &&
		slices.Equal(rec.IPv6, contact.ipv6) &&
		slices.Equal(rec.Ports, contact.ports) &&
		slices.Equal(rec.TCPPorts, contact.tcpPorts) &&
		slices.Equal(rec.UDPPorts, contact.udpPorts)
}

func calculateScore(rec *PeerRecord) float64 {
	// 1. Bayesian / Laplace smoothed uptime score (0 ~ 40 points)
	// Prevents single-probe cold-start 100% bias.
	smoothedRatio := float64(rec.Stats.SuccessProbes+1) / float64(rec.Stats.TotalProbes+2)
	score := smoothedRatio * 40.0

	// 2. Non-linear RTT decay score (0 ~ 25 points)
	// Hyperbolic decay maintains discrimination across high-latency cross-continental peers (>300ms).
	if rec.Stats.IsReachable && rec.Stats.EWMARTT > 0 {
		rttMs := float64(rec.Stats.EWMARTT.Milliseconds())
		latencyPts := 25.0 / (1.0 + (rttMs / 200.0))
		score += latencyPts
	}

	// 3. Accessible Floodfill priority bonus (+25 points)
	if rec.IsFloodfill {
		score += 25.0
	}

	// 4. RouterInfo Recency / Freshness bonus (0 ~ 10 points)
	// Prefers routers whose descriptors were published within the last 24 hours.
	if !rec.PublishedAt.IsZero() {
		hoursOld := time.Since(rec.PublishedAt).Hours()
		if hoursOld >= 0 && hoursOld < 24.0 {
			score += (1.0 - (hoursOld / 24.0)) * 10.0
		}
	}

	// 5. Dual-stack (IPv4 + IPv6) reachability bonus (+5 points)
	if len(rec.IPv4) > 0 && len(rec.IPv6) > 0 {
		score += 5.0
	}

	// 6. Confirmed Tunnel Build Acceptance bonus (+15 points)
	if rec.Stats.TunnelBuildAccepted {
		score += 15.0
	}

	// 7. Severe penalty for consecutive failures
	if rec.Stats.ConsecutiveFails > 0 {
		score -= float64(rec.Stats.ConsecutiveFails) * 15.0
	}

	if score < 0 {
		score = 0
	}
	return score
}

type routerContactInfo struct {
	family   string
	ipv4     []netip.Addr
	ipv6     []netip.Addr
	ports    []uint16
	tcpPorts []uint16
	udpPorts []uint16
	ntcp2    bool
	ssu2     bool
	vtls     bool
	vquic    bool
}

func extractRouterAddresses(info foundation.NetworkDatabaseRouterInfo) routerContactInfo {
	contact := routerContactInfo{family: extractFamily(info)}

	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			break
		}
		rawIP, port := parseAddressEndpoint(address)
		ip, ok := netaddr.Normalize(rawIP)
		if !ok || !netaddr.IsDialableUnicast(ip) || ip.IsLoopback() {
			continue
		}
		if ip.Is4() {
			contact.ipv4 = append(contact.ipv4, ip)
		} else if ip.Is6() {
			contact.ipv6 = append(contact.ipv6, ip)
		}
		style := strings.ToUpper(string(address.TransportStyle))
		if port > 0 {
			contact.ports = append(contact.ports, port)
			switch {
			case strings.HasPrefix(style, "NTCP") || style == "VTLS":
				contact.tcpPorts = append(contact.tcpPorts, port)
			case strings.HasPrefix(style, "SSU") || style == "VQUIC":
				contact.udpPorts = append(contact.udpPorts, port)
			}
		}
		// V2/Veil transport gate flags require a dialable host:port on the exact style
		// (and valid pk + v=2 for Veil v2 transports).
		switch {
		case port > 0 && style == "NTCP2":
			contact.ntcp2 = true
		case port > 0 && style == "SSU2":
			contact.ssu2 = true
		case port > 0 && style == "VTLS":
			if addressHasVeilV2(address) {
				contact.vtls = true
			}
		case port > 0 && style == "VQUIC":
			if addressHasVeilV2(address) {
				contact.vquic = true
			}
		}
	}
	return contact
}

func addressHasVeilV2(address foundation.NetworkDatabaseRouterAddress) bool {
	var pk, version []byte
	opts := address.Options.Iterator()
	for {
		k, v, ok, err := opts.Next()
		if err != nil || !ok {
			break
		}
		switch string(k) {
		case "pk":
			pk = v
		case "v":
			version = v
		}
	}
	if len(pk) == 0 || len(version) == 0 {
		return false
	}
	decoded, err := foundation.DecodeI2PBase64(pk)
	if err != nil || len(decoded) != 32 {
		return false
	}
	for part := range strings.SplitSeq(string(version), ",") {
		if strings.TrimSpace(part) == "2" {
			return true
		}
	}
	return false
}

func routerInfoNetID(info foundation.NetworkDatabaseRouterInfo) (uint8, bool) {
	options := info.Options.Iterator()
	for {
		key, value, ok, err := options.Next()
		if err != nil || !ok {
			return 0, false
		}
		if bytes.Equal(key, []byte("netId")) {
			parsed, parseErr := strconv.ParseUint(string(value), 10, 8)
			if parseErr != nil {
				return 0, false
			}
			return uint8(parsed), true
		}
	}
}

func routerInfoHasVeilAddress(info foundation.NetworkDatabaseRouterInfo) bool {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		style := strings.ToUpper(string(address.TransportStyle))
		if style == "VTLS" || style == "VQUIC" {
			return true
		}
	}
}

func extractFamily(info foundation.NetworkDatabaseRouterInfo) string {
	options := info.Options.Iterator()
	for {
		key, value, ok, err := options.Next()
		if err != nil || !ok {
			return ""
		}
		if bytes.Equal(key, []byte("family")) {
			return string(value)
		}
	}
}

func parseAddressEndpoint(address foundation.NetworkDatabaseRouterAddress) (netip.Addr, uint16) {
	var host string
	var port uint64
	opts := address.Options.Iterator()
	for {
		k, v, ok, err := opts.Next()
		if err != nil || !ok {
			break
		}
		switch string(k) {
		case "host":
			host = string(v)
		case "port":
			port, _ = strconv.ParseUint(string(v), 10, 16)
		}
	}
	if host == "" {
		return netip.Addr{}, 0
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0
	}
	return ip, uint16(port)
}
