package main

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"time"

	"gosuda.org/ivnp/foundation"
)

type SelectorConfig struct {
	TargetCount          int
	MaxPerSubnet         int     // per IPv4 /16 or IPv6 /48 prefix
	PreferFloodfillRatio float64 // target ratio for floodfills, e.g. 0.5 (50%)
	ExcludeIPv6Only      bool
	MinBundlePeers       int
	MinProbeSamples      int64
	MinUptime            time.Duration
	MinProbeSuccessRate  float64
	// MaxInfoAge rejects RouterInfos whose Published timestamp is older than
	// the client-side reseed freshness window; MaxInfoFuture tolerates small
	// clock skew for future timestamps.
	MaxInfoAge    time.Duration
	MaxInfoFuture time.Duration
}

func DefaultSelectorConfig() SelectorConfig {
	return SelectorConfig{
		TargetCount:          1024,
		MaxPerSubnet:         1,
		PreferFloodfillRatio: 0.5,
		ExcludeIPv6Only:      true,
		MinBundlePeers:       10,
		MinProbeSamples:      2,
		MinUptime:            24 * time.Hour,
		MinProbeSuccessRate:  0.85,
		MaxInfoAge:           24 * time.Hour,
		MaxInfoFuture:        2 * time.Minute,
	}
}

// gateLevel is the deterministic relaxation ladder applied when the strict
// qualification gate yields fewer candidates than TargetCount, so a freshly
// deployed reseed can still serve a bundle while observations accumulate.
type gateLevel int

const (
	gateStrict         gateLevel = iota // v2 transport, windowed success >= MinProbeSuccessRate (85%), uptime >=24h
	gateNoUptime                        // drop the uptime requirement
	gateCumulativeRate                  // drop the windowed rate; cumulative success >= MinProbeSuccessRate
	gateReachable                       // reachability + at least one v2 transport only
)

// SelectionStats reports which pipeline level and coverage bounds a selection
// pass produced, for package stats and operator dashboards.
type SelectionStats struct {
	GateLevel     gateLevel
	Qualified     int
	DiversePool   int
	CoverageGapLZ int // min over selected peers of the longest shared prefix to any other selected peer; smaller = larger coverage gap
}

func (g gateLevel) String() string {
	switch g {
	case gateStrict:
		return "strict"
	case gateNoUptime:
		return "standard"
	case gateCumulativeRate:
		return "cumulative-rate"
	case gateReachable:
		return "reachable"
	}
	return "unknown"
}

// SelectDiversePeers performs the four-stage reseed pipeline:
//  1. Hard qualification gate (v2 transports, probe success, uptime, reachable)
//  2. Subnet diversity gate (one representative per IPv4 /16 and IPv6 /48)
//  3. Max-Min XOR farthest-point sampling for uniform 256-bit keyspace coverage
//  4. First-byte bucket interleave so partial readers still see all regions
func SelectDiversePeers(peers []PeerRecord, cfg SelectorConfig) []PeerRecord {
	selected, _ := SelectDiversePeersWithStats(peers, cfg)
	return selected
}

func SelectDiversePeersWithStats(peers []PeerRecord, cfg SelectorConfig) ([]PeerRecord, SelectionStats) {
	if cfg.TargetCount <= 0 {
		cfg.TargetCount = 1024
	}
	if cfg.MaxPerSubnet <= 0 {
		cfg.MaxPerSubnet = 1
	}
	if cfg.PreferFloodfillRatio <= 0 {
		cfg.PreferFloodfillRatio = 0.5
	}
	if cfg.MinProbeSamples <= 0 {
		cfg.MinProbeSamples = 2
	}
	if cfg.MinUptime <= 0 {
		cfg.MinUptime = 24 * time.Hour
	}
	if cfg.MinProbeSuccessRate <= 0 {
		cfg.MinProbeSuccessRate = 0.85
	}
	if cfg.MaxInfoAge <= 0 {
		cfg.MaxInfoAge = 24 * time.Hour
	}
	if cfg.MaxInfoFuture <= 0 {
		cfg.MaxInfoFuture = 2 * time.Minute
	}

	now := time.Now()

	// Stage 1: hard qualification with a deterministic relaxation ladder.
	var qualifiedIdx []int
	var lvl gateLevel
	for lvl = gateStrict; ; lvl++ {
		qualifiedIdx = qualifiedIdx[:0]
		for i := range peers {
			if qualify(&peers[i], lvl, now, &cfg) {
				qualifiedIdx = append(qualifiedIdx, i)
			}
		}
		if len(qualifiedIdx) >= cfg.TargetCount || lvl == gateReachable {
			break
		}
	}
	if len(qualifiedIdx) == 0 {
		return nil, SelectionStats{GateLevel: lvl}
	}

	// Stage 2: subnet diversity gate. Highest-quality candidate per IPv4 /16
	// or IPv6 /48 claims the prefix. The RouterInfo "family" option is
	// self-declared and unverified, so it neither groups nor excludes peers.
	type scoredCandidate struct {
		idx   int
		score float64
	}
	candidates := make([]scoredCandidate, len(qualifiedIdx))
	for i, idx := range qualifiedIdx {
		candidates[i] = scoredCandidate{
			idx:   idx,
			score: qualityScore(&peers[idx], now),
		}
	}
	slices.SortFunc(candidates, func(a, b scoredCandidate) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return bytes.Compare(peers[a.idx].Hash[:], peers[b.idx].Hash[:])
	})

	seenSubnets := make(map[subnetKey]struct{}, min(len(candidates), cfg.TargetCount*2))
	poolCap := min(len(candidates), cfg.TargetCount*2)
	poolIdx := make([]int, 0, poolCap)
	poolScores := make([]float64, 0, poolCap)
	for _, c := range candidates {
		p := &peers[c.idx]
		if peerBlockedBySubnet(p, seenSubnets) {
			continue
		}
		recordPeerSubnets(p, seenSubnets)
		poolIdx = append(poolIdx, c.idx)
		poolScores = append(poolScores, c.score)
	}
	if len(poolIdx) == 0 {
		return nil, SelectionStats{GateLevel: lvl, Qualified: len(qualifiedIdx)}
	}
	stats := SelectionStats{GateLevel: lvl, Qualified: len(qualifiedIdx), DiversePool: len(poolIdx)}
	if len(poolIdx) <= cfg.TargetCount {
		pool := make([]PeerRecord, len(poolIdx))
		hashes := make([]foundation.Hash, len(poolIdx))
		for i, idx := range poolIdx {
			pool[i] = peers[idx]
			hashes[i] = peers[idx].Hash
		}
		stats.CoverageGapLZ = coverageGapLZHashes(hashes)
		return StratifyByBucketDiversity(pool), stats
	}

	// Stage 3: Max-Min XOR farthest-point sampling.
	selected, selectedHashes := farthestPointSample(peers, poolIdx, poolScores, cfg)
	stats.CoverageGapLZ = coverageGapLZHashes(selectedHashes)

	// Stage 4: interleave across first-byte buckets for partial readers.
	return StratifyByBucketDiversity(selected), stats
}

// coverageGapLZ is the worst-case coverage proxy over a peer set: for each
// peer, the longest shared prefix with any sibling (its nearest neighbor in
// XOR space); the minimum over peers bounds the largest uncovered gap.
func coverageGapLZ(peers []PeerRecord) int {
	if len(peers) < 2 {
		return foundation.HashLength * 8
	}
	hashes := make([]foundation.Hash, len(peers))
	for i := range peers {
		hashes[i] = peers[i].Hash
	}
	return coverageGapLZHashes(hashes)
}

// coverageGapLZHashes sorts hashes in place and scans adjacent pairs. In a
// big-endian binary trie, a key's maximum shared prefix with any other key is
// achieved by one of its immediate neighbors in lexicographic order, reducing
// the computation from O(K^2) to O(K log K) with identical output.
func coverageGapLZHashes(hashes []foundation.Hash) int {
	n := len(hashes)
	if n < 2 {
		return foundation.HashLength * 8
	}
	slices.SortFunc(hashes, func(a, b foundation.Hash) int {
		return bytes.Compare(a[:], b[:])
	})
	prev := leadingZerosXORPtr(&hashes[0], &hashes[1])
	gap := prev
	for i := 1; i < n-1; i++ {
		next := leadingZerosXORPtr(&hashes[i], &hashes[i+1])
		nearest := max(prev, next)
		if nearest < gap {
			gap = nearest
		}
		prev = next
	}
	if prev < gap {
		gap = prev
	}
	return gap
}

// qualify reports whether a peer passes the hard gate at the given relaxation
// level. A dialable v2 transport (NTCP2 or SSU2 with host:port) is required at
// every level, and stale RouterInfos are rejected outright since clients drop
// them anyway; probe success and uptime requirements relax down the ladder.
func qualify(p *PeerRecord, lvl gateLevel, now time.Time, cfg *SelectorConfig) bool {
	hasModernTransport := p.HasNTCP2 || p.HasSSU2 || p.HasVTLS || p.HasVQUIC
	if len(p.Raw) == 0 || !hasModernTransport {
		return false
	}
	if !p.PublishedAt.IsZero() {
		if age := now.Sub(p.PublishedAt); age > cfg.MaxInfoAge || age < -cfg.MaxInfoFuture {
			return false
		}
	}
	if cfg.ExcludeIPv6Only && len(p.IPv4) == 0 {
		return false
	}
	if lvl == gateReachable {
		return p.Stats.IsReachable && p.Stats.ConsecutiveFails < 2
	}
	if lvl < gateNoUptime && now.Sub(p.Stats.FirstSeen) < cfg.MinUptime {
		return false
	}
	if lvl < gateCumulativeRate && p.Stats.WinProbes >= cfg.MinProbeSamples &&
		float64(p.Stats.WinSuccess)/float64(p.Stats.WinProbes) < cfg.MinProbeSuccessRate {
		return false
	}
	if p.Stats.TotalProbes > 0 &&
		float64(p.Stats.SuccessProbes)/float64(p.Stats.TotalProbes) < cfg.MinProbeSuccessRate {
		return false
	}
	return p.Stats.IsReachable && p.Stats.ConsecutiveFails < 2
}

// qualityScore orders candidates for the subnet gate and the FPS anchor:
// Score = (SuccessRate / max(RTT_ms, 1)) * ln(1 + Uptime_hours).
func qualityScore(p *PeerRecord, now time.Time) float64 {
	probes, successes := p.Stats.WinProbes, p.Stats.WinSuccess
	if probes < 2 {
		probes, successes = p.Stats.TotalProbes, p.Stats.SuccessProbes
	}
	rate := float64(successes+1) / float64(probes+2)
	rtt := math.Max(float64(p.Stats.EWMARTT.Milliseconds()), 1.0)
	uptime := math.Max(now.Sub(p.Stats.FirstSeen).Hours(), 0)
	return (rate / rtt) * math.Log1p(uptime)
}

// subnetKey discriminates IPv4 /16 and IPv6 /48 prefixes in one map.
type subnetKey [9]byte // [0] = '4'|'6', [1:] = prefix bytes

func peerBlockedBySubnet(p *PeerRecord, seen map[subnetKey]struct{}) bool {
	for _, ip := range p.IPv4 {
		if !ip.Is4() {
			continue
		}
		b := ip.As4()
		if _, ok := seen[subnetKey{'4', b[0], b[1]}]; ok {
			return true
		}
	}
	for _, ip := range p.IPv6 {
		if !ip.Is6() {
			continue
		}
		b := ip.As16()
		if _, ok := seen[subnetKey{'6', b[0], b[1], b[2], b[3], b[4], b[5]}]; ok {
			return true
		}
	}
	return false
}

func recordPeerSubnets(p *PeerRecord, seen map[subnetKey]struct{}) {
	for _, ip := range p.IPv4 {
		if !ip.Is4() {
			continue
		}
		b := ip.As4()
		seen[subnetKey{'4', b[0], b[1]}] = struct{}{}
	}
	for _, ip := range p.IPv6 {
		if !ip.Is6() {
			continue
		}
		b := ip.As16()
		seen[subnetKey{'6', b[0], b[1], b[2], b[3], b[4], b[5]}] = struct{}{}
	}
}

// leadingZerosXOR returns the shared prefix length of two 256-bit hashes; the
// inverse of XOR distance. Equal hashes return 256.
func leadingZerosXOR(a, b foundation.Hash) int {
	return leadingZerosXORPtr(&a, &b)
}

func leadingZerosXORPtr(a, b *foundation.Hash) int {
	for i := 0; i < foundation.HashLength; i += 8 {
		if d := binary.BigEndian.Uint64(a[i:]) ^ binary.BigEndian.Uint64(b[i:]); d != 0 {
			return i*8 + bits.LeadingZeros64(d)
		}
	}
	return foundation.HashLength * 8
}

// farthestPointSample greedily picks K peers maximizing the minimum XOR
// distance to the already-selected set using contiguous SoA arrays for cache
// density. Floodfills are prioritized: the anchor is the top-quality floodfill
// and the floodfill quota is filled first, then remaining slots draw from the
// whole pool so the worst-case covering radius stays minimal.
func farthestPointSample(peers []PeerRecord, poolIdx []int, scores []float64, cfg SelectorConfig) ([]PeerRecord, []foundation.Hash) {
	n := len(poolIdx)
	k := min(cfg.TargetCount, n)

	hashes := make([]foundation.Hash, n)
	rtts := make([]time.Duration, n)
	isFF := make([]bool, n)
	hasFloodfill := false
	for i, idx := range poolIdx {
		p := &peers[idx]
		hashes[i] = p.Hash
		rtts[i] = p.Stats.EWMARTT
		if p.IsFloodfill {
			isFF[i] = true
			hasFloodfill = true
		}
	}

	used := make([]bool, n)
	maxLZ := make([]int16, n)
	for i := range maxLZ {
		maxLZ[i] = -1
	}

	selected := make([]int, 0, k)
	commit := func(i int) {
		selected = append(selected, i)
		used[i] = true
		pickedHash := hashes[i]
		for j := range n {
			if used[j] {
				continue
			}
			if lz := int16(leadingZerosXORPtr(&hashes[j], &pickedHash)); lz > maxLZ[j] {
				maxLZ[j] = lz
			}
		}
	}
	// Candidate order: smaller max shared prefix (farther), floodfills at
	// equal distance, then lower RTT, then higher quality, then hash.
	better := func(a, b int) bool {
		if maxLZ[a] != maxLZ[b] {
			return maxLZ[a] < maxLZ[b]
		}
		if isFF[a] != isFF[b] {
			return isFF[a]
		}
		if rtts[a] != rtts[b] {
			return rtts[a] < rtts[b]
		}
		if scores[a] != scores[b] {
			return scores[a] > scores[b]
		}
		return bytes.Compare(hashes[a][:], hashes[b][:]) < 0
	}
	pick := func(floodfillOnly bool) int {
		best := -1
		for i := range n {
			if used[i] || (floodfillOnly && !isFF[i]) {
				continue
			}
			if best == -1 || better(i, best) {
				best = i
			}
		}
		return best
	}

	// Anchor: highest-quality floodfill when any exist, else highest quality.
	anchor := -1
	for i := range n {
		if hasFloodfill && !isFF[i] {
			continue
		}
		if anchor == -1 || scores[i] > scores[anchor] {
			anchor = i
		}
	}
	commit(anchor)
	floodfills := 0
	if isFF[anchor] {
		floodfills = 1
	}

	// Fill the floodfill quota first.
	ffTarget := int(math.Round(float64(k) * cfg.PreferFloodfillRatio))
	for floodfills < ffTarget && len(selected) < k {
		i := pick(true)
		if i < 0 {
			break
		}
		commit(i)
		if isFF[i] {
			floodfills++
		}
	}
	// Fill remaining slots from the full pool (floodfills may exceed their
	// quota when non-floodfills are exhausted).
	for len(selected) < k {
		i := pick(false)
		if i < 0 {
			break
		}
		commit(i)
	}

	out := make([]PeerRecord, len(selected))
	outHashes := make([]foundation.Hash, len(selected))
	for pos, i := range selected {
		out[pos] = peers[poolIdx[i]]
		outHashes[pos] = hashes[i]
	}
	return out, outHashes
}

// StratifyByBucketDiversity organizes peers so that the first up to 256 entries
// each belong to a distinct DHT key-space bucket (Hash[0]), prioritizing
// accessible Floodfill routers with top scores.
// This is critical for Java I2P clients that only parse the first ~200 router
// infos from a reseed archive, ensuring they receive a uniform DHT keyspace distribution.
func StratifyByBucketDiversity(peers []PeerRecord) []PeerRecord {
	if len(peers) <= 1 {
		return peers
	}
	const numBuckets = 256
	buckets := make([][]PeerRecord, numBuckets)
	for _, p := range peers {
		bucket := int(p.Hash[0])
		buckets[bucket] = append(buckets[bucket], p)
	}

	for i := range numBuckets {
		slices.SortFunc(buckets[i], func(a, b PeerRecord) int {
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
			return cmp.Compare(a.Stats.EWMARTT, b.Stats.EWMARTT)
		})
	}

	result := make([]PeerRecord, 0, len(peers))
	pointers := make([]int, numBuckets)

	// Round-robin across all 256 buckets
	for len(result) < len(peers) {
		added := false
		for b := 0; b < numBuckets; b++ {
			if pointers[b] < len(buckets[b]) {
				result = append(result, buckets[b][pointers[b]])
				pointers[b]++
				added = true
			}
		}
		if !added {
			break
		}
	}

	return result
}

func IPv4Subnet16(addr netip.Addr) [2]byte {
	b := addr.As4()
	return [2]byte{b[0], b[1]}
}

func IPv4Subnet24(addr netip.Addr) [3]byte {
	b := addr.As4()
	return [3]byte{b[0], b[1], b[2]}
}
