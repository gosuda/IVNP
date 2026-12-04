package netdb

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	"net/netip"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/foundation"
)

const (
	BucketCount              = foundation.HashLength * 8
	DefaultBucketSubnetQuota = 2
)

// Transport capability bits for RouterInfos with non-expiring (Expiration == 0)
// direct transport addresses. Used by incremental Table counters to answer
// HasUsableTransportPeers in O(1) without scanning RouterInfo wire bytes.
const (
	TransportCapNTCP2 uint8 = 1 << iota
	TransportCapSSU2
	TransportCapVTLS
	TransportCapVQUIC
)

// PeerDescriptor tunnel capability flags precomputed during admission so tunnel
// hop selection avoids re-parsing RouterInfo wire bytes.
const (
	PeerFlagTunnelValid uint8 = 1 << iota
	PeerFlagReachable
	PeerFlagHighCapacity
	PeerFlagCongested
	PeerFlagCapsFloodfill
	PeerFlagUnreachable
	PeerFlagHasX25519
)

// Tunnel transport compatibility bits precomputed during admission.
const (
	TunnelTransportNTCP2V4 uint8 = 1 << iota
	TunnelTransportNTCP2V6
	TunnelTransportSSU2V4
	TunnelTransportSSU2V6
	TunnelTransportVTLSV4
	TunnelTransportVTLSV6
	TunnelTransportVQUICV4
	TunnelTransportVQUICV6
)

const (
	routerFlagActive       uint16 = 1 << 0
	routerFlagFloodfill    uint16 = 1 << 1
	routerFlagTrusted      uint16 = 1 << 2
	routerFlagInRouting    uint16 = 1 << 3
	routerFlagIdentityOnly uint16 = 1 << 4
)

var ErrInvalidSignature = errors.New("netdb: signature verification failed")

var (
	i2pBase64Std = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")
	i2pBase64Raw = i2pBase64Std.WithPadding(base64.NoPadding)
)

type routingSubnet [8]byte

type bandSubnetKey struct {
	band   uint8
	subnet routingSubnet
}

type endpointIndexEntry struct {
	peers [2]foundation.Hash
	count uint16
}

// PeerDescriptor is a compact, pointer-free (noscan) summary of a retained
// RouterInfo precomputed during admission for zero-allocation peer selection.
type PeerDescriptor struct {
	Hash             foundation.Hash
	Published        uint64
	LastSeen         uint64
	FamilyHash       uint64
	IPv4             [2][4]byte
	IPv6             [2][8]byte
	Ports            [4]uint16
	IPv4Count        uint8
	IPv6Count        uint8
	PortCount        uint8
	TunnelTransports uint8
	TunnelFlags      uint8
	TransportCaps    uint8
	Floodfill        bool
	Trusted          bool
}

// HasX25519Key reports whether the router identity carries a valid 32-byte
// X25519 static encryption key.
func (d PeerDescriptor) HasX25519Key() bool {
	return d.TunnelFlags&PeerFlagHasX25519 != 0
}

// TunnelCapabilitiesAllowed evaluates Java-compatible tunnel participation rules
// against precomputed descriptor flags without touching RouterInfo wire bytes.
func (d PeerDescriptor) TunnelCapabilitiesAllowed(exploratory, allowCongested, allowFloodfill, allowUnreachable bool) (reachable, highCapacity, allowed bool) {
	if d.TunnelFlags&PeerFlagTunnelValid == 0 {
		return false, false, false
	}
	if d.TunnelFlags&PeerFlagCongested != 0 && !allowCongested {
		return false, false, false
	}
	if exploratory && d.TunnelFlags&PeerFlagCapsFloodfill != 0 && !allowFloodfill {
		return false, false, false
	}
	if d.TunnelFlags&PeerFlagUnreachable != 0 && (!exploratory || !allowUnreachable) {
		return false, false, false
	}
	return d.TunnelFlags&PeerFlagReachable != 0, d.TunnelFlags&PeerFlagHighCapacity != 0, true
}

// RouterInfoPublishedFresh checks whether a RouterInfo publication timestamp is
// within the standard 90-minute transport window at nowMillis.
func RouterInfoPublishedFresh(published, nowMillis uint64) error {
	return routerPublishedFresh(published, nowMillis, RouterInfoMaxAgeMillis)
}

// ReseedRouterInfoPublishedFresh checks whether a RouterInfo publication
// timestamp is within the 24-hour reseed window at nowMillis.
func ReseedRouterInfoPublishedFresh(published, nowMillis uint64) error {
	return routerPublishedFresh(published, nowMillis, ReseedRouterInfoMaxAgeMillis)
}

func routerPublishedFresh(published, nowMillis, maxAgeMillis uint64) error {
	if published > nowMillis {
		if published-nowMillis > RouterInfoMaxFutureMillis {
			return ErrRouterInfoFuture
		}
		return nil
	}
	if nowMillis-published > maxAgeMillis {
		return ErrRouterInfoStale
	}
	return nil
}

// ComputePeerDescriptor extracts a PeerDescriptor directly from a parsed RouterInfo.
func ComputePeerDescriptor(info foundation.NetworkDatabaseRouterInfo) PeerDescriptor {
	inspected := inspectRouterInfo(info)
	return PeerDescriptor{
		Hash:             info.Hash(),
		Published:        info.Published,
		FamilyHash:       inspected.familyHash,
		IPv4:             inspected.v4,
		IPv6:             inspected.v6,
		Ports:            inspected.ports,
		IPv4Count:        inspected.v4Count,
		IPv6Count:        inspected.v6Count,
		PortCount:        inspected.portCount,
		TunnelTransports: inspected.tunnelTransports,
		TunnelFlags:      inspected.tunnelFlags,
		TransportCaps:    inspected.transportCaps,
		Floodfill:        inspected.tunnelFlags&PeerFlagCapsFloodfill != 0 && inspected.tunnelFlags&PeerFlagUnreachable == 0,
	}
}

// routerMeta holds all per-router metadata in a dense, pointer-free (noscan)
// Structure-of-Arrays slab indexed by Table.routers[hash].
type routerMeta struct {
	hash             foundation.Hash
	published        uint64
	lastSeen         uint64
	familyHash       uint64
	subnets          [4]routingSubnet
	v6               [2][8]byte
	ssu2Addr         [16]byte
	v4               [2][4]byte
	ports            [4]uint16
	ffIdx            int32
	ssu2Port         uint16
	flags            uint16
	kRange           uint16
	transportCaps    uint8
	tunnelTransports uint8
	tunnelFlags      uint8
	subnetCount      uint8
	v4Count          uint8
	v6Count          uint8
	portCount        uint8
	ssu2AddrKind     uint8
	band             uint8
}

func (m *routerMeta) descriptor() PeerDescriptor {
	return PeerDescriptor{
		Hash:             m.hash,
		Published:        m.published,
		LastSeen:         m.lastSeen,
		FamilyHash:       m.familyHash,
		IPv4:             m.v4,
		IPv6:             m.v6,
		Ports:            m.ports,
		IPv4Count:        m.v4Count,
		IPv6Count:        m.v6Count,
		PortCount:        m.portCount,
		TunnelTransports: m.tunnelTransports,
		TunnelFlags:      m.tunnelFlags,
		TransportCaps:    m.transportCaps,
		Floodfill:        m.flags&routerFlagFloodfill != 0,
		Trusted:          m.flags&routerFlagTrusted != 0,
	}
}

func (m *routerMeta) ssu2Endpoint() netip.AddrPort {
	switch m.ssu2AddrKind {
	case 4:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(m.ssu2Addr[:4])), m.ssu2Port)
	case 6:
		return netip.AddrPortFrom(netip.AddrFrom16(m.ssu2Addr), m.ssu2Port)
	default:
		return netip.AddrPort{}
	}
}

func (m *routerMeta) setSSU2Endpoint(ep netip.AddrPort) {
	if !ep.IsValid() {
		m.ssu2Addr = [16]byte{}
		m.ssu2Port = 0
		m.ssu2AddrKind = 0
		return
	}
	addr := ep.Addr().Unmap()
	m.ssu2Port = ep.Port()
	if addr.Is4() {
		a4 := addr.As4()
		m.ssu2Addr = [16]byte{}
		copy(m.ssu2Addr[:4], a4[:])
		m.ssu2AddrKind = 4
	} else {
		m.ssu2Addr = addr.As16()
		m.ssu2AddrKind = 6
	}
}

func routerTier(flags uint16) int {
	tier := 0
	if flags&routerFlagTrusted != 0 {
		tier |= 2
	}
	if flags&routerFlagFloodfill != 0 {
		tier |= 1
	}
	return tier
}

// RouterRef is a borrowed snapshot. Its RouterInfo aliases the bytes supplied
// when the entry was admitted, so callers must not mutate those bytes.
type RouterRef struct {
	Hash      foundation.Hash
	Info      foundation.NetworkDatabaseRouterInfo
	Floodfill bool
	Trusted   bool
	LastSeen  uint64
}

type routerRawRef struct {
	wire      []byte
	hash      foundation.Hash
	published uint64
	lastSeen  uint64
	flags     uint16
}

func (r routerRawRef) toRouterRef() RouterRef {
	return RouterRef{
		Hash:      r.hash,
		Info:      routerInfoFromWire(r.wire, r.published, r.flags),
		Floodfill: r.flags&routerFlagFloodfill != 0,
		Trusted:   r.flags&routerFlagTrusted != 0,
		LastSeen:  r.lastSeen,
	}
}

func routerInfoFromWire(wire []byte, published uint64, flags uint16) foundation.NetworkDatabaseRouterInfo {
	if flags&routerFlagIdentityOnly != 0 {
		if len(wire) == 0 {
			return foundation.NetworkDatabaseRouterInfo{Published: published}
		}
		identity, _, err := foundation.ParseIdentity(wire)
		if err != nil {
			return foundation.NetworkDatabaseRouterInfo{Published: published}
		}
		return foundation.NetworkDatabaseRouterInfo{Identity: identity, Published: published}
	}
	info, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{Published: published}
	}
	info.Published = published
	return info
}

type routerSelectionBuffer struct {
	raw   []routerRawRef
	peers []RouterRef
}

var routerSelectionPool = sync.Pool{
	New: func() any {
		return new(routerSelectionBuffer)
	},
}

type peerDescriptorBuffer struct {
	items []PeerDescriptor
}

var peerDescriptorPool = sync.Pool{
	New: func() any {
		return new(peerDescriptorBuffer)
	},
}

type trustedWireSnapshot struct {
	wire     []byte
	lastSeen uint64
}

type closestSlotCandidate struct {
	hash foundation.Hash
	slot uint32
}

// Table mirrors Java I2P's split NetDB model: routers/meta/wires own every
// verified RouterInfo in a dense SoA layout, while routing is the bounded
// KBucketSet used by DHT traversal.
type Table struct {
	// +checklocks:mu
	routers map[foundation.Hash]uint32
	// +checklocks:mu
	meta []routerMeta
	// +checklocks:mu
	wires [][]byte
	// +checklocks:mu
	freeSlots []uint32
	// +checklocks:mu
	floodfillSlots []uint32
	// bandSubnets tracks per-distance-band subnet counts for members present in
	// routing so routingAllowsSubnetsLocked runs in O(1) instead of scanning all
	// buckets on every admission.
	// +checklocks:mu
	bandSubnets map[bandSubnetKey]uint16
	// endpointIndex maps normalized direct SSU2 endpoints to their owning peer
	// hashes for O(1) PeerAtEndpoint lookup.
	// +checklocks:mu
	endpointIndex map[netip.AddrPort]endpointIndexEntry
	// +checklocks:mu
	routing kBucketSet

	mu    sync.RWMutex
	local foundation.Hash
	// minLastSeen stores a conservative lower bound on entry.lastSeen across
	// routers (or ^uint64(0) when empty) so Expire returns in O(1) without
	// locking when no entry can be expired.
	minLastSeen atomic.Uint64
	// +checklocks:mu
	generation uint64
	// +checklocks:mu
	minPublished uint64
	// +checklocks:mu
	maxPublished uint64
	// +checklocks:mu
	routerLimit int
	// +checklocks:mu
	subnetQuota int
	// +checklocks:mu
	capMaskCounts [16]uint32
	// +checklocks:mu
	tierCounts [4]uint32
	// +checklocks:mu
	minTierSlot [4]int32
}

func NewTable(local foundation.Hash, bucketCapacity int) *Table {
	if bucketCapacity <= 0 {
		bucketCapacity = DefaultBucketCapacity
	}
	routing := newKBucketSet(bucketCapacity)
	table := &Table{
		local:        local,
		routers:      make(map[foundation.Hash]uint32),
		routing:      routing,
		minPublished: ^uint64(0),
		routerLimit:  BucketCount * routing.capacity,
		subnetQuota:  DefaultBucketSubnetQuota,
		minTierSlot:  [4]int32{-1, -1, -1, -1},
	}
	table.minLastSeen.Store(^uint64(0))
	return table
}

// reserve pre-grows SoA slices and the index map ahead of bulk loads.
func (t *Table) reserve(additional int) {
	if additional <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	need := min(len(t.routers)+additional, t.routerLimit)
	if cap(t.meta) < need {
		grown := make([]routerMeta, len(t.meta), need)
		copy(grown, t.meta)
		t.meta = grown
	}
	if cap(t.wires) < need {
		grown := make([][]byte, len(t.wires), need)
		copy(grown, t.wires)
		t.wires = grown
	}
	if len(t.routers) == 0 && need > 8 {
		t.routers = make(map[foundation.Hash]uint32, need)
	}
}

// SetBucketSubnetQuota bounds how many routers sharing an IPv4 /16 or IPv6 /48
// prefix may occupy the same local XOR distance bucket in the routing index. A
// nonpositive quota disables per-subnet filtering.
func (t *Table) SetBucketSubnetQuota(quota int) {
	t.mu.Lock()
	t.subnetQuota = quota
	t.mu.Unlock()
}

// SetRouterLimit bounds retained RouterInfos independently of the routing index.
// A nonpositive limit restores the default BucketCount * BucketCapacity bound;
// retention is never unbounded because any peer can push RouterInfos.
func (t *Table) SetRouterLimit(limit int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if limit <= 0 {
		limit = t.defaultRouterLimitLocked()
	}
	t.routerLimit = limit
	for len(t.routers) > limit {
		t.evictLeastUsefulLocked()
	}
}

// defaultRouterLimitLocked matches the KBucketSet's full capacity and the
// durable snapshot bound.
//
// +checklocksread:t.mu
func (t *Table) defaultRouterLimitLocked() int {
	return BucketCount * t.routing.capacity
}

// routerTrust says whether a RouterInfo reached this router through a path it
// initiated or vouches for, rather than being pushed by a peer.
type routerTrust bool

const (
	routerUntrusted routerTrust = false
	routerTrusted   routerTrust = true
)

// +checklocksread:t.mu
func (t *Table) isWorseVictimLocked(candSlot, currSlot uint32) bool {
	cand := &t.meta[candSlot]
	curr := &t.meta[currSlot]
	if cand.lastSeen != curr.lastSeen {
		return cand.lastSeen < curr.lastSeen
	}
	return distanceLess(t.local, curr.hash, cand.hash)
}

// +checklocks:t.mu
func (t *Table) noteTierAddLocked(slot uint32, tier int) {
	t.tierCounts[tier]++
	if t.tierCounts[tier] == 1 {
		t.minTierSlot[tier] = int32(slot)
		return
	}
	if cur := t.minTierSlot[tier]; cur >= 0 && t.isWorseVictimLocked(slot, uint32(cur)) {
		t.minTierSlot[tier] = int32(slot)
	}
}

// +checklocks:t.mu
func (t *Table) noteTierRemoveLocked(slot uint32, tier int) {
	if t.tierCounts[tier] > 0 {
		t.tierCounts[tier]--
	}
	if t.tierCounts[tier] == 0 || t.minTierSlot[tier] == int32(slot) {
		t.minTierSlot[tier] = -1
	}
}

// +checklocks:t.mu
func (t *Table) addFloodfillSlotLocked(slot uint32) {
	if t.meta[slot].ffIdx >= 0 {
		return
	}
	t.meta[slot].ffIdx = int32(len(t.floodfillSlots))
	t.floodfillSlots = append(t.floodfillSlots, slot)
}

// +checklocks:t.mu
func (t *Table) removeFloodfillSlotLocked(slot uint32) {
	idx := t.meta[slot].ffIdx
	if idx < 0 {
		return
	}
	last := len(t.floodfillSlots) - 1
	if int(idx) != last {
		moved := t.floodfillSlots[last]
		t.floodfillSlots[idx] = moved
		t.meta[moved].ffIdx = idx
	}
	t.floodfillSlots = t.floodfillSlots[:last]
	t.meta[slot].ffIdx = -1
}

// +checklocks:t.mu
func (t *Table) removeSlotLocked(slot uint32) {
	m := &t.meta[slot]
	if m.flags&routerFlagActive == 0 {
		return
	}
	hash := m.hash
	if m.flags&routerFlagInRouting != 0 {
		if t.routing.remove(slot, int(m.kRange)) {
			t.adjustBandSubnetsLocked(m.band, m.subnets[:m.subnetCount], -1)
		}
	}
	delete(t.routers, hash)
	t.removeFloodfillSlotLocked(slot)
	t.noteTierRemoveLocked(slot, routerTier(m.flags))
	if t.capMaskCounts[m.transportCaps] > 0 {
		t.capMaskCounts[m.transportCaps]--
	}
	ep := m.ssu2Endpoint()
	t.wires[slot] = nil
	*m = routerMeta{ffIdx: -1}
	t.freeSlots = append(t.freeSlots, slot)
	if ep.IsValid() {
		t.removeEndpointLocked(ep, hash)
	}
	if len(t.routers) == 0 {
		t.minLastSeen.Store(^uint64(0))
		t.minPublished = ^uint64(0)
		t.maxPublished = 0
	}
}

// +checklocks:t.mu
func (t *Table) addEndpointLocked(endpoint netip.AddrPort, hash foundation.Hash) {
	if !endpoint.IsValid() {
		return
	}
	if t.endpointIndex == nil {
		t.endpointIndex = make(map[netip.AddrPort]endpointIndexEntry, 16)
	}
	entry := t.endpointIndex[endpoint]
	switch entry.count {
	case 0:
		entry.peers[0] = hash
		entry.count = 1
	case 1:
		if entry.peers[0] == hash {
			return
		}
		entry.peers[1] = hash
		entry.count = 2
	default:
		if entry.peers[0] == hash || entry.peers[1] == hash {
			return
		}
		if entry.peers[0] == (foundation.Hash{}) {
			entry.peers[0] = hash
		} else if entry.peers[1] == (foundation.Hash{}) {
			entry.peers[1] = hash
		}
		if entry.count < math.MaxUint16 {
			entry.count++
		}
	}
	t.endpointIndex[endpoint] = entry
}

// +checklocks:t.mu
func (t *Table) removeEndpointLocked(endpoint netip.AddrPort, hash foundation.Hash) {
	if !endpoint.IsValid() || len(t.endpointIndex) == 0 {
		return
	}
	entry, ok := t.endpointIndex[endpoint]
	if !ok || entry.count == 0 {
		return
	}
	if entry.count <= 1 {
		delete(t.endpointIndex, endpoint)
		return
	}
	entry.count--
	if entry.peers[0] == hash {
		entry.peers[0] = entry.peers[1]
		entry.peers[1] = foundation.Hash{}
	} else if entry.peers[1] == hash {
		entry.peers[1] = foundation.Hash{}
	}
	if entry.count == 1 && entry.peers[0] == (foundation.Hash{}) {
		// Rare recovery after a 3+-way NAT collision collapses to a single peer.
		for i := range t.meta {
			m := &t.meta[i]
			if m.flags&routerFlagActive != 0 && m.hash != hash && m.ssu2Endpoint() == endpoint {
				entry.peers[0] = m.hash
				break
			}
		}
		if entry.peers[0] == (foundation.Hash{}) {
			delete(t.endpointIndex, endpoint)
			return
		}
	}
	t.endpointIndex[endpoint] = entry
}

// evictLeastUsefulLocked removes the lowest-ranked RouterInfo, breaking rank
// ties by the farthest XOR distance from the local hash. Because untrusted
// records rank lowest, a flood of unsolicited RouterInfos can only displace
// other untrusted records while any remain.
//
// +checklocks:t.mu
func (t *Table) evictLeastUsefulLocked() {
	targetTier := -1
	for tier := range 4 {
		if t.tierCounts[tier] > 0 {
			targetTier = tier
			break
		}
	}
	if targetTier < 0 {
		return
	}
	victimSlot := t.minTierSlot[targetTier]
	if victimSlot < 0 {
		for idx := range t.meta {
			m := &t.meta[idx]
			if m.flags&routerFlagActive == 0 || routerTier(m.flags) != targetTier {
				continue
			}
			if victimSlot < 0 || t.isWorseVictimLocked(uint32(idx), uint32(victimSlot)) {
				victimSlot = int32(idx)
			}
		}
	}
	if victimSlot >= 0 {
		t.removeSlotLocked(uint32(victimSlot))
		t.generation++
	}
}

// markTrusted records that hash answered one of this router's lookups.
func (t *Table) markTrusted(hash foundation.Hash) {
	t.mu.Lock()
	defer t.mu.Unlock()
	slot, ok := t.routers[hash]
	if !ok {
		return
	}
	m := &t.meta[slot]
	if m.flags&routerFlagTrusted != 0 {
		return
	}
	oldTier := routerTier(m.flags)
	m.flags |= routerFlagTrusted
	newTier := routerTier(m.flags)
	t.noteTierRemoveLocked(slot, oldTier)
	t.noteTierAddLocked(slot, newTier)
	t.generation++
}

func (t *Table) Len() int {
	t.mu.RLock()
	n := len(t.routers)
	t.mu.RUnlock()
	return n
}

// Counts returns the current total and floodfill router counts without allocating.
func (t *Table) Counts() (routers, floodfills int) {
	t.mu.RLock()
	routers = len(t.routers)
	floodfills = len(t.floodfillSlots)
	t.mu.RUnlock()
	return routers, floodfills
}

// PeerAtEndpoint returns the unique peer advertising source as its primary SSU2
// endpoint in O(1). Ambiguous endpoints shared by multiple peers return false.
func (t *Table) PeerAtEndpoint(source netip.AddrPort) (foundation.Hash, bool) {
	if t == nil || !source.IsValid() {
		return foundation.Hash{}, false
	}
	normalized := netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	t.mu.RLock()
	entry, ok := t.endpointIndex[normalized]
	t.mu.RUnlock()
	if !ok || entry.count != 1 {
		return foundation.Hash{}, false
	}
	return entry.peers[0], true
}

// HasUsableTransportPeers reports whether at least minCount retained peers are
// reseed-fresh at nowMillis and advertise a guaranteed non-expiring address for
// any transport bit in transportMask. Runs in O(1) without scanning RouterInfos
// when the table's publication range is fresh.
func (t *Table) HasUsableTransportPeers(nowMillis uint64, minCount int, transportMask uint8) bool {
	if minCount <= 0 {
		return true
	}
	if t == nil || transportMask == 0 {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.routers) < minCount {
		return false
	}
	oldestOK := nowMillis <= saturatingAdd(t.minPublished, ReseedRouterInfoMaxAgeMillis)
	newestOK := t.maxPublished <= saturatingAdd(nowMillis, RouterInfoMaxFutureMillis)
	if oldestOK && newestOK {
		sum := 0
		for mask := uint8(1); mask < uint8(len(t.capMaskCounts)); mask++ {
			if mask&transportMask != 0 {
				sum += int(t.capMaskCounts[mask])
			}
		}
		return sum >= minCount
	}
	count := 0
	for slot := range t.meta {
		m := &t.meta[slot]
		if m.flags&routerFlagActive == 0 {
			continue
		}
		if routerPublishedFresh(m.published, nowMillis, ReseedRouterInfoMaxAgeMillis) != nil {
			continue
		}
		if m.transportCaps&transportMask != 0 {
			count++
			if count >= minCount {
				return true
			}
		}
	}
	return false
}

// CountUsableTransportPeers counts reseed-fresh peers matching transportMask
// (using cached transport capability bitmasks first and invoking fallback only
// for peers not already matched by non-expiring capabilities). Stops early once
// limit is reached when limit > 0. fallback must be fast and must not acquire
// Table locks.
func (t *Table) CountUsableTransportPeers(nowMillis uint64, limit int, transportMask uint8, fallback func(foundation.NetworkDatabaseRouterInfo) bool) int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.routers) == 0 {
		return 0
	}
	if limit > 0 && transportMask != 0 && len(t.routers) >= limit {
		oldestOK := nowMillis <= saturatingAdd(t.minPublished, ReseedRouterInfoMaxAgeMillis)
		newestOK := t.maxPublished <= saturatingAdd(nowMillis, RouterInfoMaxFutureMillis)
		if oldestOK && newestOK {
			sum := 0
			for mask := uint8(1); mask < uint8(len(t.capMaskCounts)); mask++ {
				if mask&transportMask != 0 {
					sum += int(t.capMaskCounts[mask])
				}
			}
			if sum >= limit {
				return limit
			}
		}
	}
	count := 0
	for slot := range t.meta {
		m := &t.meta[slot]
		if m.flags&routerFlagActive == 0 {
			continue
		}
		if routerPublishedFresh(m.published, nowMillis, ReseedRouterInfoMaxAgeMillis) != nil {
			continue
		}
		if m.transportCaps&transportMask != 0 {
			count++
			if limit > 0 && count >= limit {
				return count
			}
			continue
		}
		if fallback != nil {
			info := routerInfoFromWire(t.wires[slot], m.published, m.flags)
			if fallback(info) {
				count++
				if limit > 0 && count >= limit {
					return count
				}
			}
		}
	}
	return count
}

// Local returns the routing table's local identity hash.
func (t *Table) Local() foundation.Hash {
	t.mu.RLock()
	local := t.local
	t.mu.RUnlock()
	return local
}

// Generation increases after every retained-table mutation. It lets durable
// snapshots avoid rewriting unchanged NetDB state.
func (t *Table) Generation() uint64 {
	t.mu.RLock()
	generation := t.generation
	t.mu.RUnlock()
	return generation
}

// BucketCapacity returns K for the Java-compatible KBucketSet.
func (t *Table) BucketCapacity() int {
	t.mu.RLock()
	capacity := t.routing.capacity
	t.mu.RUnlock()
	return capacity
}

func (t *Table) borrowSelection(routing bool) *routerSelectionBuffer {
	buffer := routerSelectionPool.Get().(*routerSelectionBuffer)
	buffer.raw = buffer.raw[:0]
	buffer.peers = buffer.peers[:0]
	t.mu.RLock()
	if routing {
		for i := range t.routing.buckets {
			b := &t.routing.buckets[i]
			for j := range b.count {
				slot := b.inline[j].slot
				if int(slot) < len(t.meta) && t.meta[slot].flags&routerFlagActive != 0 {
					m := &t.meta[slot]
					buffer.raw = append(buffer.raw, routerRawRef{wire: t.wires[slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags})
				}
			}
			for j := range b.overflow {
				slot := b.overflow[j].slot
				if int(slot) < len(t.meta) && t.meta[slot].flags&routerFlagActive != 0 {
					m := &t.meta[slot]
					buffer.raw = append(buffer.raw, routerRawRef{wire: t.wires[slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags})
				}
			}
		}
	} else {
		if cap(buffer.raw) < len(t.routers) {
			buffer.raw = make([]routerRawRef, 0, len(t.routers))
		}
		for slot := range t.meta {
			m := &t.meta[slot]
			if m.flags&routerFlagActive != 0 {
				buffer.raw = append(buffer.raw, routerRawRef{wire: t.wires[slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags})
			}
		}
	}
	t.mu.RUnlock()
	if cap(buffer.peers) < len(buffer.raw) {
		buffer.peers = make([]RouterRef, 0, len(buffer.raw))
	}
	for _, raw := range buffer.raw {
		buffer.peers = append(buffer.peers, raw.toRouterRef())
	}
	return buffer
}

func (t *Table) borrowSelectionFloodfills() *routerSelectionBuffer {
	buffer := routerSelectionPool.Get().(*routerSelectionBuffer)
	buffer.raw = buffer.raw[:0]
	buffer.peers = buffer.peers[:0]
	t.mu.RLock()
	if cap(buffer.raw) < len(t.floodfillSlots) {
		buffer.raw = make([]routerRawRef, 0, len(t.floodfillSlots))
	}
	for _, slot := range t.floodfillSlots {
		m := &t.meta[slot]
		if m.flags&routerFlagActive != 0 && m.flags&routerFlagFloodfill != 0 {
			buffer.raw = append(buffer.raw, routerRawRef{wire: t.wires[slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags})
		}
	}
	t.mu.RUnlock()
	if cap(buffer.peers) < len(buffer.raw) {
		buffer.peers = make([]RouterRef, 0, len(buffer.raw))
	}
	for _, raw := range buffer.raw {
		buffer.peers = append(buffer.peers, raw.toRouterRef())
	}
	return buffer
}

func (t *Table) releaseSelection(buffer *routerSelectionBuffer) {
	clear(buffer.raw)
	buffer.raw = buffer.raw[:0]
	clear(buffer.peers)
	buffer.peers = buffer.peers[:0]
	routerSelectionPool.Put(buffer)
}

// Visit iterates over a borrowed snapshot of all retained RouterInfos using
// a pooled selection buffer, stopping early when fn returns false.
func (t *Table) Visit(fn func(RouterRef) bool) {
	if t == nil || fn == nil {
		return
	}
	buffer := t.borrowSelection(false)
	defer t.releaseSelection(buffer)
	for _, peer := range buffer.peers {
		if !fn(peer) {
			return
		}
	}
}

// VisitPeerDescriptors visits a pointer-free snapshot of all retained peers
// without parsing RouterInfo wire bytes, stopping early when fn returns false.
func (t *Table) VisitPeerDescriptors(fn func(PeerDescriptor) bool) {
	if t == nil || fn == nil {
		return
	}
	buf := peerDescriptorPool.Get().(*peerDescriptorBuffer)
	buf.items = buf.items[:0]
	t.mu.RLock()
	if cap(buf.items) < len(t.routers) {
		buf.items = make([]PeerDescriptor, 0, len(t.routers))
	}
	for i := range t.meta {
		m := &t.meta[i]
		if m.flags&routerFlagActive != 0 {
			buf.items = append(buf.items, m.descriptor())
		}
	}
	t.mu.RUnlock()
	for _, desc := range buf.items {
		if !fn(desc) {
			break
		}
	}
	buf.items = buf.items[:0]
	peerDescriptorPool.Put(buf)
}

// PeerDescriptor returns the precomputed descriptor for hash in O(1) without
// parsing RouterInfo wire bytes.
func (t *Table) PeerDescriptor(hash foundation.Hash) (PeerDescriptor, bool) {
	if t == nil {
		return PeerDescriptor{}, false
	}
	t.mu.RLock()
	slot, ok := t.routers[hash]
	if !ok {
		t.mu.RUnlock()
		return PeerDescriptor{}, false
	}
	desc := t.meta[slot].descriptor()
	t.mu.RUnlock()
	return desc, true
}

// GetWire returns the borrowed immutable wire RouterInfo bytes for hash when
// retained as a full wire RouterInfo.
func (t *Table) GetWire(hash foundation.Hash) ([]byte, bool) {
	if t == nil {
		return nil, false
	}
	t.mu.RLock()
	slot, ok := t.routers[hash]
	if !ok || t.meta[slot].flags&routerFlagIdentityOnly != 0 {
		t.mu.RUnlock()
		return nil, false
	}
	wire := t.wires[slot]
	t.mu.RUnlock()
	return wire, len(wire) != 0
}

func (t *Table) getWirePublished(hash foundation.Hash) ([]byte, uint64, bool) {
	if t == nil {
		return nil, 0, false
	}
	t.mu.RLock()
	slot, ok := t.routers[hash]
	if !ok || t.meta[slot].flags&routerFlagIdentityOnly != 0 {
		t.mu.RUnlock()
		return nil, 0, false
	}
	wire := t.wires[slot]
	published := t.meta[slot].published
	t.mu.RUnlock()
	return wire, published, len(wire) != 0
}

func (t *Table) matchesWire(hash foundation.Hash, published uint64, wire []byte) bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	slot, ok := t.routers[hash]
	if !ok || t.meta[slot].published != published || t.meta[slot].flags&routerFlagIdentityOnly != 0 {
		t.mu.RUnlock()
		return false
	}
	stored := t.wires[slot]
	t.mu.RUnlock()
	return bytes.Equal(stored, wire)
}

// GetRouterInfo parses and returns the retained RouterInfo for hash.
func (t *Table) GetRouterInfo(hash foundation.Hash) (foundation.NetworkDatabaseRouterInfo, bool) {
	ref, ok := t.Get(hash)
	return ref.Info, ok
}

// Snapshot copies every RouterInfo in the independent NetDB data store.
// RouterInfo bytes remain borrowed from the table and must not be mutated.
func (t *Table) Snapshot() (uint64, []RouterRef) {
	t.mu.RLock()
	raws := make([]routerRawRef, 0, len(t.routers))
	for slot := range t.meta {
		m := &t.meta[slot]
		if m.flags&routerFlagActive != 0 {
			raws = append(raws, routerRawRef{wire: t.wires[slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags})
		}
	}
	generation := t.generation
	t.mu.RUnlock()
	peers := make([]RouterRef, len(raws))
	for i, raw := range raws {
		peers[i] = raw.toRouterRef()
	}
	return generation, peers
}

func (t *Table) snapshotTrustedWires() (uint64, []trustedWireSnapshot) {
	t.mu.RLock()
	peers := make([]trustedWireSnapshot, 0, len(t.routers))
	for slot := range t.meta {
		m := &t.meta[slot]
		if m.flags&routerFlagActive != 0 && m.flags&routerFlagTrusted != 0 {
			var wire []byte
			if m.flags&routerFlagIdentityOnly == 0 {
				wire = t.wires[slot]
			}
			peers = append(peers, trustedWireSnapshot{wire: wire, lastSeen: m.lastSeen})
		}
	}
	generation := t.generation
	t.mu.RUnlock()
	return generation, peers
}

// BucketOccupancy aggregates Java-compatible KBucket members by leading XOR
// bit for the existing exploration scheduler's fixed-size telemetry.
func (t *Table) BucketOccupancy(dst *[BucketCount]uint16) {
	if dst == nil {
		return
	}
	clear(dst[:])
	t.mu.RLock()
	for i := range t.routing.buckets {
		b := &t.routing.buckets[i]
		for j := range b.count {
			slot := b.inline[j].slot
			if int(slot) < len(t.meta) && t.meta[slot].flags&routerFlagActive != 0 {
				dst[t.meta[slot].band]++
			}
		}
		for j := range b.overflow {
			slot := b.overflow[j].slot
			if int(slot) < len(t.meta) && t.meta[slot].flags&routerFlagActive != 0 {
				dst[t.meta[slot].band]++
			}
		}
	}
	t.mu.RUnlock()
}

func (t *Table) ClosestNonFloodfillsInto(dst []RouterRef, target foundation.Hash) []RouterRef {
	dst = dst[:0]
	if cap(dst) == 0 {
		return dst
	}
	limit := cap(dst)
	var stackSlots [32]closestSlotCandidate
	var winners []closestSlotCandidate
	if limit <= len(stackSlots) {
		winners = stackSlots[:0]
	} else {
		winners = make([]closestSlotCandidate, 0, limit)
	}
	var stackRaw [32]routerRawRef
	var raws []routerRawRef
	if limit <= len(stackRaw) {
		raws = stackRaw[:0]
	} else {
		raws = make([]routerRawRef, 0, limit)
	}
	t.mu.RLock()
	for slot := range t.meta {
		m := &t.meta[slot]
		if m.flags&routerFlagActive == 0 || m.flags&routerFlagFloodfill != 0 {
			continue
		}
		winners = insertClosestSlot(winners, limit, target, m.hash, uint32(slot))
	}
	for _, w := range winners {
		m := &t.meta[w.slot]
		raws = append(raws, routerRawRef{wire: t.wires[w.slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags})
	}
	t.mu.RUnlock()
	for _, raw := range raws {
		dst = append(dst, raw.toRouterRef())
	}
	return dst
}

// Get returns an exact borrowed RouterInfo snapshot for hash. Its wire bytes
// remain owned by the table and must not be modified by the caller.
func (t *Table) Get(hash foundation.Hash) (RouterRef, bool) {
	t.mu.RLock()
	slot, ok := t.routers[hash]
	if !ok {
		t.mu.RUnlock()
		return RouterRef{}, false
	}
	m := &t.meta[slot]
	raw := routerRawRef{wire: t.wires[slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags}
	t.mu.RUnlock()
	return raw.toRouterRef(), true
}

// Store verifies then inserts or refreshes an entry. Verification occurs
// outside the lock; invalid network data never enters the routing table.
func (t *Table) Store(info foundation.NetworkDatabaseRouterInfo, floodfill bool, seenAt uint64) error {
	valid, err := info.Verify()
	if err != nil {
		return err
	}
	if !valid {
		return ErrInvalidSignature
	}
	t.StoreVerified(info, floodfill, seenAt)
	return nil
}

// StoreVerified admits a previously verified RouterInfo as trusted. As in Java
// I2P, the DataStore retains it independently even when the RejectTrimmer or
// per-bucket subnet quota declines to add its hash to the KBucketSet routing
// index.
func (t *Table) StoreVerified(info foundation.NetworkDatabaseRouterInfo, floodfill bool, seenAt uint64) {
	t.storeVerified(info, floodfill, seenAt, routerTrusted)
}

// storeVerified admits a signature-verified RouterInfo. At the retention bound
// it evicts the least useful entry, so an untrusted admission displaces a
// trusted entry only when no untrusted entry remains.
func (t *Table) storeVerified(info foundation.NetworkDatabaseRouterInfo, floodfill bool, seenAt uint64, trust routerTrust) {
	hash := info.Hash()
	if subtle.ConstantTimeCompare(hash[:], t.local[:]) == 1 {
		return
	}
	inspected := inspectRouterInfo(info)
	wire := info.Bytes()
	identityOnly := false
	if len(wire) == 0 {
		identityOnly = true
		wire = info.Identity.Bytes()
	}
	t.storeInspected(wire, identityOnly, hash, info.Published, inspected, floodfill, seenAt, trust)
}

func (t *Table) storeInspected(wire []byte, identityOnly bool, hash foundation.Hash, published uint64, inspected routerInspectResult, floodfill bool, seenAt uint64, trust routerTrust) {
	trusted := bool(trust)
	if subtle.ConstantTimeCompare(hash[:], t.local[:]) == 1 {
		return
	}
	band := uint8(distanceBucket(t.local, hash))
	kRange := kademliaRange(t.local, hash)
	var kRangeU16 uint16
	if kRange >= 0 {
		kRangeU16 = uint16(kRange)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if slot, exists := t.routers[hash]; exists {
		m := &t.meta[slot]
		// RouterInfo publication time is its version. An older or equal
		// advertisement must neither replace a newer static transport key nor
		// refresh its liveness.
		if m.published >= published {
			if trusted && m.flags&routerFlagTrusted == 0 {
				oldTier := routerTier(m.flags)
				m.flags |= routerFlagTrusted
				t.noteTierRemoveLocked(slot, oldTier)
				t.noteTierAddLocked(slot, routerTier(m.flags))
				t.generation++
			}
			return
		}
		oldTier := routerTier(m.flags)
		oldSubnets, oldSubnetCount := m.subnets, m.subnetCount
		oldEndpoint := m.ssu2Endpoint()
		if m.transportCaps != inspected.transportCaps {
			if t.capMaskCounts[m.transportCaps] > 0 {
				t.capMaskCounts[m.transportCaps]--
			}
			t.capMaskCounts[inspected.transportCaps]++
		}
		m.setSSU2Endpoint(inspected.ssu2Endpoint)
		if oldEndpoint != inspected.ssu2Endpoint {
			if oldEndpoint.IsValid() {
				t.removeEndpointLocked(oldEndpoint, hash)
			}
			if inspected.ssu2Endpoint.IsValid() {
				t.addEndpointLocked(inspected.ssu2Endpoint, hash)
			}
		}
		m.published = published
		m.familyHash = inspected.familyHash
		m.subnets, m.subnetCount = inspected.subnets, inspected.subnetCount
		m.v4, m.v4Count = inspected.v4, inspected.v4Count
		m.v6, m.v6Count = inspected.v6, inspected.v6Count
		m.ports, m.portCount = inspected.ports, inspected.portCount
		m.transportCaps = inspected.transportCaps
		m.tunnelTransports = inspected.tunnelTransports
		m.tunnelFlags = inspected.tunnelFlags
		if floodfill {
			m.flags |= routerFlagFloodfill
			t.addFloodfillSlotLocked(slot)
		} else {
			m.flags &^= routerFlagFloodfill
			t.removeFloodfillSlotLocked(slot)
		}
		if trusted {
			m.flags |= routerFlagTrusted
		}
		if identityOnly {
			m.flags |= routerFlagIdentityOnly
		} else {
			m.flags &^= routerFlagIdentityOnly
		}
		lastSeenChanged := false
		if seenAt > m.lastSeen {
			m.lastSeen = seenAt
			lastSeenChanged = true
		}
		t.wires[slot] = wire
		newTier := routerTier(m.flags)
		if newTier != oldTier {
			t.noteTierRemoveLocked(slot, oldTier)
			t.noteTierAddLocked(slot, newTier)
		} else if lastSeenChanged && t.minTierSlot[oldTier] == int32(slot) {
			t.minTierSlot[oldTier] = -1
		}
		if published > t.maxPublished {
			t.maxPublished = published
		}
		if m.flags&routerFlagInRouting != 0 {
			t.adjustBandSubnetsLocked(m.band, oldSubnets[:oldSubnetCount], -1)
			if !t.routingAllowsSubnetsLocked(m.band, inspected.subnets[:inspected.subnetCount]) {
				t.routing.remove(slot, int(m.kRange))
				m.flags &^= routerFlagInRouting
			} else {
				t.adjustBandSubnetsLocked(m.band, inspected.subnets[:inspected.subnetCount], 1)
			}
		}
		t.generation++
		return
	}

	if len(t.routers) >= t.routerLimit {
		t.evictLeastUsefulLocked()
	}
	wasEmpty := len(t.routers) == 0

	var flags uint16 = routerFlagActive
	if floodfill {
		flags |= routerFlagFloodfill
	}
	if trusted {
		flags |= routerFlagTrusted
	}
	if identityOnly {
		flags |= routerFlagIdentityOnly
	}
	var slot uint32
	if n := len(t.freeSlots); n > 0 {
		slot = t.freeSlots[n-1]
		t.freeSlots = t.freeSlots[:n-1]
	} else {
		slot = uint32(len(t.meta))
		t.meta = append(t.meta, routerMeta{})
		t.wires = append(t.wires, nil)
	}
	m := &t.meta[slot]
	*m = routerMeta{
		hash:             hash,
		published:        published,
		lastSeen:         seenAt,
		familyHash:       inspected.familyHash,
		subnets:          inspected.subnets,
		v6:               inspected.v6,
		v4:               inspected.v4,
		ports:            inspected.ports,
		ffIdx:            -1,
		flags:            flags,
		kRange:           kRangeU16,
		transportCaps:    inspected.transportCaps,
		tunnelTransports: inspected.tunnelTransports,
		tunnelFlags:      inspected.tunnelFlags,
		subnetCount:      inspected.subnetCount,
		v4Count:          inspected.v4Count,
		v6Count:          inspected.v6Count,
		portCount:        inspected.portCount,
		band:             band,
	}
	m.setSSU2Endpoint(inspected.ssu2Endpoint)
	t.wires[slot] = wire
	t.routers[hash] = slot
	t.noteTierAddLocked(slot, routerTier(flags))
	t.capMaskCounts[inspected.transportCaps]++
	if inspected.ssu2Endpoint.IsValid() {
		t.addEndpointLocked(inspected.ssu2Endpoint, hash)
	}
	if wasEmpty || seenAt < t.minLastSeen.Load() {
		t.minLastSeen.Store(seenAt)
	}
	if wasEmpty || published < t.minPublished {
		t.minPublished = published
	}
	if wasEmpty || published > t.maxPublished {
		t.maxPublished = published
	}
	if floodfill {
		t.addFloodfillSlotLocked(slot)
	}
	if kRange >= 0 && t.routingAllowsSubnetsLocked(band, inspected.subnets[:inspected.subnetCount]) {
		var droppedBuf [4]uint32
		added, dropped := t.routing.addCollectingDrops(slot, kRange, seenAt, droppedBuf[:0])
		if added {
			selfDropped := false
			for _, evictedSlot := range dropped {
				if evictedSlot == slot {
					selfDropped = true
					continue
				}
				em := &t.meta[evictedSlot]
				em.flags &^= routerFlagInRouting
				t.adjustBandSubnetsLocked(em.band, em.subnets[:em.subnetCount], -1)
			}
			if !selfDropped {
				t.meta[slot].flags |= routerFlagInRouting
				t.adjustBandSubnetsLocked(band, inspected.subnets[:inspected.subnetCount], 1)
			}
		}
	}
	t.generation++
}

// putSyntheticForTest inserts or updates a synthetic router entry directly
// without requiring wire bytes, used by unit tests.
func (t *Table) putSyntheticForTest(hash foundation.Hash, published uint64, floodfill bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if slot, exists := t.routers[hash]; exists {
		m := &t.meta[slot]
		oldTier := routerTier(m.flags)
		m.published = published
		if floodfill {
			m.flags |= routerFlagFloodfill
			t.addFloodfillSlotLocked(slot)
		} else {
			m.flags &^= routerFlagFloodfill
			t.removeFloodfillSlotLocked(slot)
		}
		if newTier := routerTier(m.flags); newTier != oldTier {
			t.noteTierRemoveLocked(slot, oldTier)
			t.noteTierAddLocked(slot, newTier)
		}
		return
	}
	var slot uint32
	if n := len(t.freeSlots); n > 0 {
		slot = t.freeSlots[n-1]
		t.freeSlots = t.freeSlots[:n-1]
	} else {
		slot = uint32(len(t.meta))
		t.meta = append(t.meta, routerMeta{})
		t.wires = append(t.wires, nil)
	}
	flags := routerFlagActive | routerFlagIdentityOnly
	if floodfill {
		flags |= routerFlagFloodfill
	}
	kRange := kademliaRange(t.local, hash)
	var kRangeU16 uint16
	if kRange >= 0 {
		kRangeU16 = uint16(kRange)
	}
	t.meta[slot] = routerMeta{
		hash:      hash,
		published: published,
		ffIdx:     -1,
		flags:     flags,
		kRange:    kRangeU16,
		band:      uint8(distanceBucket(t.local, hash)),
	}
	t.wires[slot] = nil
	t.routers[hash] = slot
	t.noteTierAddLocked(slot, routerTier(flags))
	t.capMaskCounts[0]++
	if floodfill {
		t.addFloodfillSlotLocked(slot)
	}
}

// +checklocks:t.mu
func (t *Table) adjustBandSubnetsLocked(band uint8, subnets []routingSubnet, delta int) {
	if len(subnets) == 0 || delta == 0 {
		return
	}
	if delta > 0 {
		if t.bandSubnets == nil {
			t.bandSubnets = make(map[bandSubnetKey]uint16, 32)
		}
		for _, subnet := range subnets {
			key := bandSubnetKey{band: band, subnet: subnet}
			next := int(t.bandSubnets[key]) + delta
			if next > math.MaxUint16 {
				t.bandSubnets[key] = math.MaxUint16
			} else {
				t.bandSubnets[key] = uint16(next)
			}
		}
		return
	}
	if len(t.bandSubnets) == 0 {
		return
	}
	for _, subnet := range subnets {
		key := bandSubnetKey{band: band, subnet: subnet}
		next := int(t.bandSubnets[key]) + delta
		if next <= 0 {
			delete(t.bandSubnets, key)
		} else {
			t.bandSubnets[key] = uint16(next)
		}
	}
}

// +checklocksread:t.mu
func (t *Table) routingAllowsSubnetsLocked(band uint8, subnets []routingSubnet) bool {
	if t.subnetQuota <= 0 || len(subnets) == 0 || len(t.bandSubnets) == 0 {
		return true
	}
	for _, subnet := range subnets {
		if int(t.bandSubnets[bandSubnetKey{band: band, subnet: subnet}]) >= t.subnetQuota {
			return false
		}
	}
	return true
}

type routerInspectResult struct {
	subnets          [4]routingSubnet
	v6               [2][8]byte
	ssu2Endpoint     netip.AddrPort
	familyHash       uint64
	v4               [2][4]byte
	ports            [4]uint16
	subnetCount      uint8
	v4Count          uint8
	v6Count          uint8
	portCount        uint8
	transportCaps    uint8
	tunnelTransports uint8
	tunnelFlags      uint8
}

type parsedAddressOptions struct {
	host         []byte
	port         []byte
	caps         []byte
	staticKey    []byte
	introOrIV    []byte
	pk           []byte
	version      []byte
	hasVeilExtra bool
}

func isVeilExtraOption(key []byte) bool {
	if len(key) == 2 {
		isDV := key[0] == 'd' && key[1] == 'v'
		isSC := key[0] == 's' && key[1] == 'c'
		isSB := key[0] == 's' && key[1] == 'b'
		return isDV || isSC || isSB
	}
	return len(key) == 3 && key[0] == 's' && key[1] == 'i' && key[2] == 'd'
}

func parseAddressOptions(mapping foundation.Mapping) parsedAddressOptions {
	var parsed parsedAddressOptions
	options := mapping.Iterator()
	for {
		key, value, optOK, optErr := options.Next()
		if optErr != nil || !optOK {
			return parsed
		}
		applyAddressOption(&parsed, key, value)
	}
}

func applyAddressOption(parsed *parsedAddressOptions, key, value []byte) {
	if len(key) == 1 {
		switch key[0] {
		case 's':
			parsed.staticKey = value
		case 'i':
			parsed.introOrIV = value
		case 'v':
			parsed.version = value
		}
		return
	}
	if len(key) == 4 {
		if key[0] == 'h' && key[1] == 'o' && key[2] == 's' && key[3] == 't' {
			parsed.host = value
		} else if key[0] == 'p' && key[1] == 'o' && key[2] == 'r' && key[3] == 't' {
			parsed.port = value
		} else if key[0] == 'c' && key[1] == 'a' && key[2] == 'p' && key[3] == 's' {
			parsed.caps = value
		}
		return
	}
	if len(key) == 2 && key[0] == 'p' && key[1] == 'k' {
		parsed.pk = value
		return
	}
	if len(value) != 0 && isVeilExtraOption(key) {
		parsed.hasVeilExtra = true
	}
}

func (meta *routerInspectResult) recordRoutingSubnet(ip netip.Addr) {
	if meta.subnetCount >= uint8(len(meta.subnets)) || ip.IsLoopback() {
		return
	}
	var subnet routingSubnet
	if ip.Is4() {
		octets := ip.As4()
		if octets[0] == 192 && octets[1] == 0 && octets[2] == 2 {
			return
		}
		subnet = routingSubnet{1, octets[0], octets[1]}
	} else if ip.Is6() {
		octets := ip.As16()
		subnet = routingSubnet{2, octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]}
	} else {
		return
	}
	for i := range meta.subnetCount {
		if meta.subnets[i] == subnet {
			return
		}
	}
	meta.subnets[meta.subnetCount] = subnet
	meta.subnetCount++
}

func (meta *routerInspectResult) recordTunnelAddr(ip netip.Addr) {
	if ip.Is4() {
		if meta.v4Count >= uint8(len(meta.v4)) {
			return
		}
		a4 := ip.As4()
		for i := range meta.v4Count {
			if meta.v4[i] == a4 {
				return
			}
		}
		meta.v4[meta.v4Count] = a4
		meta.v4Count++
		return
	}
	if ip.Is6() {
		if meta.v6Count >= uint8(len(meta.v6)) {
			return
		}
		a16 := ip.As16()
		var p64 [8]byte
		copy(p64[:], a16[:8])
		for i := range meta.v6Count {
			if meta.v6[i] == p64 {
				return
			}
		}
		meta.v6[meta.v6Count] = p64
		meta.v6Count++
	}
}

func (meta *routerInspectResult) recordTunnelPort(port uint16) {
	if port == 0 || meta.portCount >= uint8(len(meta.ports)) {
		return
	}
	for i := range meta.portCount {
		if meta.ports[i] == port {
			return
		}
	}
	meta.ports[meta.portCount] = port
	meta.portCount++
}

func hashFamilyBytes(family []byte) uint64 {
	if len(family) == 0 {
		return 0
	}
	const (
		fnvOffset64 = 14695981039346656037
		fnvPrime64  = 1099511628211
	)
	h := uint64(fnvOffset64)
	for _, b := range family {
		h ^= uint64(b)
		h *= fnvPrime64
	}
	if h == 0 {
		return 1
	}
	return h
}

func i2pVersionAtLeast(version []byte, major, minor, patch uint64) bool {
	minimum := [...]uint64{major, minor, patch}
	offset := 0
	for component, required := range minimum {
		if offset >= len(version) || version[offset] < '0' || version[offset] > '9' {
			return false
		}
		var current uint64
		for offset < len(version) && version[offset] >= '0' && version[offset] <= '9' {
			current = current*10 + uint64(version[offset]-'0')
			offset++
		}
		if current != required {
			return current > required
		}
		if component < len(minimum)-1 {
			if offset >= len(version) || version[offset] != '.' {
				return false
			}
			offset++
		}
	}
	return true
}

func tunnelAddressFamilies(host, caps []byte) (v4, v6 bool) {
	if len(host) != 0 {
		if bytes.IndexByte(host, ':') >= 0 {
			return false, true
		}
		return true, false
	}
	return bytes.IndexByte(caps, '4') >= 0, bytes.IndexByte(caps, '6') >= 0
}

// inspectRouterInfo extracts routing subnets, SSU2 endpoint, non-expiring
// transport capabilities, and precomputed PeerDescriptor fields in one
// zero-allocation pass over info.Options and info.Addresses().
func inspectRouterInfo(info foundation.NetworkDatabaseRouterInfo) routerInspectResult {
	var meta routerInspectResult

	var (
		routerCaps    []byte
		routerVersion []byte
		family        []byte
		seenFamily    bool
		seenNetID     bool
		isPublicNet   bool
		optionsErr    bool
	)
	optIter := info.Options.Iterator()
	for {
		key, value, ok, err := optIter.Next()
		if err != nil {
			optionsErr = true
			break
		}
		if !ok {
			break
		}
		switch len(key) {
		case 4:
			if bytes.Equal(key, []byte("caps")) {
				routerCaps = value
			}
		case 5:
			if !seenNetID && bytes.Equal(key, []byte("netId")) {
				seenNetID = true
				isPublicNet = bytes.Equal(value, []byte("2"))
			}
		case 6:
			if !seenFamily && bytes.Equal(key, []byte("family")) {
				seenFamily = true
				family = value
			}
		case 14:
			if bytes.Equal(key, []byte("router.version")) {
				routerVersion = value
			}
		}
	}

	meta.familyHash = hashFamilyBytes(family)

	if info.Identity.CryptoKeyType() == foundation.CryptoX25519 {
		first, rest := info.Identity.CryptoKeyParts()
		if len(first) == 32 && len(rest) == 0 {
			meta.tunnelFlags |= PeerFlagHasX25519
		}
	}
	var hasCapacity, hasKOrG, capsFloodfill, unreachable bool
	for _, c := range routerCaps {
		switch c {
		case 'K', 'G':
			hasKOrG = true
		case 'E':
			meta.tunnelFlags |= PeerFlagCongested
			hasCapacity = true
		case 'f':
			capsFloodfill = true
			meta.tunnelFlags |= PeerFlagCapsFloodfill
		case 'R':
			meta.tunnelFlags |= PeerFlagReachable
		case 'U':
			unreachable = true
			meta.tunnelFlags |= PeerFlagUnreachable
		case 'O', 'P', 'X':
			meta.tunnelFlags |= PeerFlagHighCapacity
			hasCapacity = true
		default:
			hasCapacity = true
		}
	}
	capsValid := hasCapacity && !hasKOrG && !(capsFloodfill && unreachable)
	signingOK := info.Identity.SigningKeyType() != foundation.SigningDSASHA1
	if !optionsErr && signingOK && capsValid && i2pVersionAtLeast(routerVersion, 0, 9, 62) {
		meta.tunnelFlags |= PeerFlagTunnelValid
	}

	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return meta
		}
		style := address.TransportStyle
		isNTCP2 := bytes.Equal(style, []byte("NTCP2"))
		isNTCP := isNTCP2 || bytes.Equal(style, []byte("NTCP"))
		isSSU := bytes.Equal(style, []byte("SSU2")) || bytes.Equal(style, []byte("SSU"))
		isVTLS := bytes.Equal(style, []byte("VTLS"))
		isVQUIC := bytes.Equal(style, []byte("VQUIC"))
		wantTransport := isNTCP || isSSU || isVTLS || isVQUIC

		opts := parseAddressOptions(address.Options)

		v4Fam, v6Fam := tunnelAddressFamilies(opts.host, opts.caps)
		switch {
		case isNTCP2:
			if v4Fam {
				meta.tunnelTransports |= TunnelTransportNTCP2V4
			}
			if v6Fam {
				meta.tunnelTransports |= TunnelTransportNTCP2V6
			}
		case isSSU && hasVersionToken(opts.version, '2'):
			if v4Fam {
				meta.tunnelTransports |= TunnelTransportSSU2V4
			}
			if v6Fam {
				meta.tunnelTransports |= TunnelTransportSSU2V6
			}
		case !isPublicNet && isVTLS && hasVersionToken(opts.version, '1'):
			if v4Fam {
				meta.tunnelTransports |= TunnelTransportVTLSV4
			}
			if v6Fam {
				meta.tunnelTransports |= TunnelTransportVTLSV6
			}
		case !isPublicNet && isVQUIC && hasVersionToken(opts.version, '1'):
			if v4Fam {
				meta.tunnelTransports |= TunnelTransportVQUICV4
			}
			if v6Fam {
				meta.tunnelTransports |= TunnelTransportVQUICV6
			}
		}

		portNum, portOK := parsePortBytes(opts.port)
		if portOK {
			meta.recordTunnelPort(portNum)
		}
		if len(opts.host) == 0 {
			continue
		}
		ip, ipOK := ParseIPBytes(opts.host)
		if !ipOK {
			continue
		}
		meta.recordRoutingSubnet(ip)
		meta.recordTunnelAddr(ip)
		if !wantTransport || !portOK {
			continue
		}
		meta.recordTransportCap(address.Expiration, ip, portNum, isSSU, isNTCP, isVQUIC, opts, isPublicNet)
	}
}

func (meta *routerInspectResult) recordTransportCap(
	expiration uint64,
	ip netip.Addr,
	portNum uint16,
	isSSU, isNTCP, isVQUIC bool,
	opts parsedAddressOptions,
	isPublicNet bool,
) {
	if isSSU {
		if !hasVersionToken(opts.version, '2') || !validI2PBase64Len(opts.staticKey, 32) || !validI2PBase64Len(opts.introOrIV, 32) {
			return
		}
		if !meta.ssu2Endpoint.IsValid() {
			meta.ssu2Endpoint = netip.AddrPortFrom(ip.Unmap(), portNum)
		}
		if expiration == 0 {
			meta.transportCaps |= TransportCapSSU2
		}
		return
	}
	if isNTCP {
		if expiration != 0 || meta.transportCaps&TransportCapNTCP2 != 0 {
			return
		}
		if hasVersionToken(opts.version, '2') && validI2PBase64Len(opts.staticKey, 32) && validI2PBase64Len(opts.introOrIV, 16) {
			meta.transportCaps |= TransportCapNTCP2
		}
		return
	}
	capBit := TransportCapVTLS
	if isVQUIC {
		capBit = TransportCapVQUIC
	}
	if expiration != 0 || meta.transportCaps&capBit != 0 || opts.hasVeilExtra {
		return
	}
	if !isPublicNet && hasVersionToken(opts.version, '1') && validI2PBase64Len(opts.pk, 32) {
		meta.transportCaps |= capBit
	}
}

func parsePortBytes(b []byte) (uint16, bool) {
	if len(b) == 0 || len(b) > 5 {
		return 0, false
	}
	var val uint32
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		val = val*10 + uint32(c-'0')
		if val > 65535 {
			return 0, false
		}
	}
	if val == 0 {
		return 0, false
	}
	return uint16(val), true
}

func hasVersionToken(version []byte, want byte) bool {
	for len(version) != 0 {
		token := version
		if comma := bytes.IndexByte(version, ','); comma >= 0 {
			token = version[:comma]
			version = version[comma+1:]
		} else {
			version = nil
		}
		if len(token) == 1 && token[0] == want {
			return true
		}
	}
	return false
}

func validI2PBase64Len(encoded []byte, wantLen int) bool {
	if len(encoded) == 0 {
		return false
	}
	if i2pBase64Std.DecodedLen(len(encoded)) <= 64 {
		var buf [64]byte
		if n, err := i2pBase64Std.Decode(buf[:], encoded); err == nil {
			return n == wantLen
		}
		n, err := i2pBase64Raw.Decode(buf[:], encoded)
		return err == nil && n == wantLen
	}
	raw, err := foundation.DecodeI2PBase64(encoded)
	return err == nil && len(raw) == wantLen
}

func (t *Table) Remove(hash foundation.Hash) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	slot, exists := t.routers[hash]
	if !exists {
		return false
	}
	t.removeSlotLocked(slot)
	t.generation++
	return true
}

// Expire removes stale RouterInfos from both the independent data store and
// the KBucketSet index.
func (t *Table) Expire(cutoff uint64) int {
	if cutoff <= t.minLastSeen.Load() {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.routers) == 0 {
		t.minLastSeen.Store(^uint64(0))
		t.minPublished = ^uint64(0)
		t.maxPublished = 0
		return 0
	}
	if cutoff <= t.minLastSeen.Load() {
		return 0
	}
	removed := 0
	nextMinLastSeen := ^uint64(0)
	nextMinPublished := ^uint64(0)
	nextMaxPublished := uint64(0)
	for slot := range t.meta {
		m := &t.meta[slot]
		if m.flags&routerFlagActive == 0 {
			continue
		}
		if m.lastSeen < cutoff {
			t.removeSlotLocked(uint32(slot))
			removed++
			continue
		}
		if m.lastSeen < nextMinLastSeen {
			nextMinLastSeen = m.lastSeen
		}
		if m.published < nextMinPublished {
			nextMinPublished = m.published
		}
		if m.published > nextMaxPublished {
			nextMaxPublished = m.published
		}
	}
	t.minLastSeen.Store(nextMinLastSeen)
	t.minPublished = nextMinPublished
	t.maxPublished = nextMaxPublished
	if removed != 0 {
		t.generation++
	}
	return removed
}

// ClosestInto writes up to len(dst) closest peers by XOR metric and returns
// the populated prefix. A zero-length dst is valid and never allocates.
func (t *Table) ClosestInto(dst []RouterRef, target foundation.Hash) []RouterRef {
	return t.closestInto(dst, target, false, nil, nil, nil)
}

// ClosestRoutingInto searches only hashes admitted by the Java-compatible
// KBucketSet and orders the result by strict XOR distance.
func (t *Table) ClosestRoutingInto(dst []RouterRef, target foundation.Hash) []RouterRef {
	return t.closestRoutingInto(dst, target, false, nil, nil)
}

// ClosestRoutingNonFloodfillsInto implements Java's EXPL response: strict XOR
// order over KBucketSet members after excluding every floodfill.
func (t *Table) ClosestRoutingNonFloodfillsInto(dst []RouterRef, target foundation.Hash) []RouterRef {
	return t.closestRoutingInto(dst, target, true, nil, nil)
}

// ClosestRoutingNonFloodfillsExcludingInto applies Java's peersToIgnore set
// while scanning, before the result limit is enforced.
func (t *Table) ClosestRoutingNonFloodfillsExcludingInto(dst []RouterRef, target foundation.Hash, excluded map[foundation.Hash]struct{}) []RouterRef {
	return t.closestRoutingInto(dst, target, true, nil, excluded)
}

func excludedBytesContains(excluded []byte, hash foundation.Hash) bool {
	for off := 0; off+foundation.HashLength <= len(excluded); off += foundation.HashLength {
		if foundation.Hash(excluded[off:off+foundation.HashLength]) == hash {
			return true
		}
	}
	return false
}

func insertClosestSlot(dst []closestSlotCandidate, limit int, target, hash foundation.Hash, slot uint32) []closestSlotCandidate {
	index := len(dst)
	for index > 0 && distanceLess(target, hash, dst[index-1].hash) {
		index--
	}
	if index == limit {
		return dst
	}
	if len(dst) < limit {
		dst = append(dst, closestSlotCandidate{})
	}
	copy(dst[index+1:], dst[index:len(dst)-1])
	dst[index] = closestSlotCandidate{hash: hash, slot: slot}
	return dst
}

// +checklocksread:t.mu
func (t *Table) scanRoutingSlotLocked(dst []closestSlotCandidate, wBit *int, limit int, target foundation.Hash, slot uint32, excludeFloodfills bool, excludedBytes []byte, excluded map[foundation.Hash]struct{}) []closestSlotCandidate {
	if int(slot) >= len(t.meta) {
		return dst
	}
	m := &t.meta[slot]
	if m.flags&routerFlagActive == 0 {
		return dst
	}
	if excludeFloodfills && m.flags&routerFlagFloodfill != 0 {
		return dst
	}
	if peerExcluded(m.hash, excludedBytes, excluded) {
		return dst
	}
	index := len(dst)
	for index > 0 && distanceLess(target, m.hash, dst[index-1].hash) {
		index--
	}
	if index == limit {
		return dst
	}
	if len(dst) < limit {
		dst = append(dst, closestSlotCandidate{})
	}
	copy(dst[index+1:], dst[index:len(dst)-1])
	dst[index] = closestSlotCandidate{hash: m.hash, slot: slot}
	if len(dst) == limit {
		*wBit = xorHighBit(target, dst[limit-1].hash)
	}
	return dst
}

// +checklocksread:t.mu
func (t *Table) scanRoutingBucketLocked(dst []closestSlotCandidate, wBit *int, limit int, target foundation.Hash, b *kBucket, excludeFloodfills bool, excludedBytes []byte, excluded map[foundation.Hash]struct{}) []closestSlotCandidate {
	for i := range b.count {
		dst = t.scanRoutingSlotLocked(dst, wBit, limit, target, b.inline[i].slot, excludeFloodfills, excludedBytes, excluded)
	}
	for i := range b.overflow {
		dst = t.scanRoutingSlotLocked(dst, wBit, limit, target, b.overflow[i].slot, excludeFloodfills, excludedBytes, excluded)
	}
	return dst
}

// +checklocksread:t.mu
func (t *Table) stepRoutingRightLocked(dst []closestSlotCandidate, wBit *int, limit, targetRange, tBit int, target foundation.Hash, right int, excludeFloodfills bool, excludedBytes []byte, excluded map[foundation.Hash]struct{}) ([]closestSlotCandidate, int, bool) {
	b := &t.routing.buckets[right]
	bMinBit := int(b.begin) >> 3
	bMaxBit := int(b.end) >> 3
	if len(dst) == limit {
		if bMinBit > tBit && *wBit < bMinBit {
			return dst, right, true
		}
		if bMinBit == tBit && bMaxBit == tBit && tBit >= 3 && canSkipSameBitBucket(targetRange, *wBit, b) {
			right++
			return dst, right, right >= len(t.routing.buckets)
		}
	}
	dst = t.scanRoutingBucketLocked(dst, wBit, limit, target, b, excludeFloodfills, excludedBytes, excluded)
	right++
	return dst, right, right >= len(t.routing.buckets)
}

// +checklocksread:t.mu
func (t *Table) stepRoutingLeftLocked(dst []closestSlotCandidate, wBit *int, limit, targetRange, tBit int, target foundation.Hash, left int, excludeFloodfills bool, excludedBytes []byte, excluded map[foundation.Hash]struct{}) ([]closestSlotCandidate, int, bool) {
	b := &t.routing.buckets[left]
	bMinBit := int(b.begin) >> 3
	bMaxBit := int(b.end) >> 3
	if len(dst) == limit {
		if bMaxBit < tBit {
			strictlyCloser := *wBit < tBit
			upperBeats := *wBit == tBit && xorUpperGreater(t.local, target, dst[limit-1].hash, bMaxBit)
			if strictlyCloser || upperBeats {
				return dst, left, true
			}
		}
		if bMinBit == tBit && bMaxBit == tBit && tBit >= 3 && canSkipSameBitBucket(targetRange, *wBit, b) {
			left--
			return dst, left, left < 0
		}
	}
	dst = t.scanRoutingBucketLocked(dst, wBit, limit, target, b, excludeFloodfills, excludedBytes, excluded)
	left--
	return dst, left, left < 0
}

// closestRoutingSlotsLocked performs bucket-local Kademlia traversal starting
// from target's bucket and expanding outward in XOR distance, pruning any
// bucket whose mathematical XOR lower bound exceeds the current limit-th peer.
//
// +checklocksread:t.mu
func (t *Table) closestRoutingSlotsLocked(dst []closestSlotCandidate, limit int, target foundation.Hash, excludeFloodfills bool, excludedBytes []byte, excluded map[foundation.Hash]struct{}) []closestSlotCandidate {
	dst = dst[:0]
	if limit == 0 || len(t.routing.buckets) == 0 {
		return dst
	}
	wBit := 256
	targetRange := kademliaRange(t.local, target)
	if targetRange < 0 {
		for i := range t.routing.buckets {
			b := &t.routing.buckets[i]
			if len(dst) == limit && kademliaRange(t.local, dst[limit-1].hash) < int(b.begin) {
				break
			}
			dst = t.scanRoutingBucketLocked(dst, &wBit, limit, target, b, excludeFloodfills, excludedBytes, excluded)
		}
		return dst
	}

	tBit := targetRange >> 3
	center := t.routing.bucketIndex(targetRange)
	dst = t.scanRoutingBucketLocked(dst, &wBit, limit, target, &t.routing.buckets[center], excludeFloodfills, excludedBytes, excluded)

	left := center - 1
	right := center + 1
	leftDone := left < 0
	rightDone := right >= len(t.routing.buckets)
	for !leftDone || !rightDone {
		if !rightDone {
			dst, right, rightDone = t.stepRoutingRightLocked(dst, &wBit, limit, targetRange, tBit, target, right, excludeFloodfills, excludedBytes, excluded)
		}
		if !leftDone {
			dst, left, leftDone = t.stepRoutingLeftLocked(dst, &wBit, limit, targetRange, tBit, target, left, excludeFloodfills, excludedBytes, excluded)
		}
	}
	return dst
}

func (t *Table) closestRoutingHashesInto(dst []foundation.Hash, target foundation.Hash, excludeFloodfills bool, excludedBytes []byte, excluded map[foundation.Hash]struct{}) []foundation.Hash {
	dst = dst[:0]
	if cap(dst) == 0 {
		return dst
	}
	limit := cap(dst)
	var stackSlots [32]closestSlotCandidate
	var winners []closestSlotCandidate
	if limit <= len(stackSlots) {
		winners = stackSlots[:0]
	} else {
		winners = make([]closestSlotCandidate, 0, limit)
	}
	t.mu.RLock()
	winners = t.closestRoutingSlotsLocked(winners, limit, target, excludeFloodfills, excludedBytes, excluded)
	t.mu.RUnlock()
	for _, w := range winners {
		dst = append(dst, w.hash)
	}
	return dst
}

func (t *Table) closestFloodfillHashesInto(dst []foundation.Hash, target foundation.Hash, excludedBytes []byte, excluded map[foundation.Hash]struct{}) []foundation.Hash {
	dst = dst[:0]
	if cap(dst) == 0 {
		return dst
	}
	limit := cap(dst)
	var stackSlots [32]closestSlotCandidate
	var winners []closestSlotCandidate
	if limit <= len(stackSlots) {
		winners = stackSlots[:0]
	} else {
		winners = make([]closestSlotCandidate, 0, limit)
	}
	t.mu.RLock()
	winners = t.closestFloodfillSlotsLocked(winners, limit, target, excludedBytes, excluded)
	t.mu.RUnlock()
	for _, w := range winners {
		dst = append(dst, w.hash)
	}
	return dst
}

func (t *Table) closestRoutingInto(dst []RouterRef, target foundation.Hash, excludeFloodfills bool, excludedBytes []byte, excluded map[foundation.Hash]struct{}) []RouterRef {
	dst = dst[:0]
	if cap(dst) == 0 {
		return dst
	}
	limit := cap(dst)
	var stackSlots [32]closestSlotCandidate
	var winners []closestSlotCandidate
	if limit <= len(stackSlots) {
		winners = stackSlots[:0]
	} else {
		winners = make([]closestSlotCandidate, 0, limit)
	}
	var stackRaw [32]routerRawRef
	var raws []routerRawRef
	if limit <= len(stackRaw) {
		raws = stackRaw[:0]
	} else {
		raws = make([]routerRawRef, 0, limit)
	}
	t.mu.RLock()
	winners = t.closestRoutingSlotsLocked(winners, limit, target, excludeFloodfills, excludedBytes, excluded)
	for _, w := range winners {
		m := &t.meta[w.slot]
		raws = append(raws, routerRawRef{wire: t.wires[w.slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags})
	}
	t.mu.RUnlock()
	for _, raw := range raws {
		dst = append(dst, raw.toRouterRef())
	}
	return dst
}

// ClosestFloodfillsInto is ClosestInto restricted to floodfill routers.
func (t *Table) ClosestFloodfillsInto(dst []RouterRef, target foundation.Hash) []RouterRef {
	return t.closestInto(dst, target, true, nil, nil, nil)
}

// ClosestFloodfillsExcludingInto applies exclusions before limiting results.
func (t *Table) ClosestFloodfillsExcludingInto(dst []RouterRef, target foundation.Hash, excluded map[foundation.Hash]struct{}) []RouterRef {
	return t.closestInto(dst, target, true, nil, excluded, nil)
}

func peerExcluded(hash foundation.Hash, excludedBytes []byte, excluded map[foundation.Hash]struct{}) bool {
	if len(excludedBytes) != 0 && excludedBytesContains(excludedBytes, hash) {
		return true
	}
	if len(excluded) != 0 {
		_, skip := excluded[hash]
		return skip
	}
	return false
}

func insertClosestRef(dst []RouterRef, limit int, target foundation.Hash, ref RouterRef) []RouterRef {
	index := len(dst)
	for index > 0 && distanceLess(target, ref.Hash, dst[index-1].Hash) {
		index--
	}
	if index == limit {
		return dst
	}
	if len(dst) < limit {
		dst = append(dst, RouterRef{})
	}
	copy(dst[index+1:], dst[index:len(dst)-1])
	dst[index] = ref
	return dst
}

// +checklocksread:t.mu
func (t *Table) closestFloodfillSlotsLocked(dst []closestSlotCandidate, limit int, target foundation.Hash, excludedBytes []byte, excluded map[foundation.Hash]struct{}) []closestSlotCandidate {
	for _, slot := range t.floodfillSlots {
		m := &t.meta[slot]
		if m.flags&routerFlagActive == 0 || m.flags&routerFlagFloodfill == 0 {
			continue
		}
		if peerExcluded(m.hash, excludedBytes, excluded) {
			continue
		}
		dst = insertClosestSlot(dst, limit, target, m.hash, slot)
	}
	return dst
}

func (t *Table) closestInto(dst []RouterRef, target foundation.Hash, floodfillOnly bool, excludedBytes []byte, excluded map[foundation.Hash]struct{}, eligible func(RouterRef) bool) []RouterRef {
	dst = dst[:0]
	if cap(dst) == 0 {
		return dst
	}
	limit := cap(dst)
	if eligible == nil {
		var stackSlots [32]closestSlotCandidate
		var winners []closestSlotCandidate
		if limit <= len(stackSlots) {
			winners = stackSlots[:0]
		} else {
			winners = make([]closestSlotCandidate, 0, limit)
		}
		var stackRaw [32]routerRawRef
		var raws []routerRawRef
		if limit <= len(stackRaw) {
			raws = stackRaw[:0]
		} else {
			raws = make([]routerRawRef, 0, limit)
		}
		t.mu.RLock()
		if floodfillOnly {
			winners = t.closestFloodfillSlotsLocked(winners, limit, target, excludedBytes, excluded)
		} else {
			for slot := range t.meta {
				m := &t.meta[slot]
				if m.flags&routerFlagActive == 0 || peerExcluded(m.hash, excludedBytes, excluded) {
					continue
				}
				winners = insertClosestSlot(winners, limit, target, m.hash, uint32(slot))
			}
		}
		for _, w := range winners {
			m := &t.meta[w.slot]
			raws = append(raws, routerRawRef{wire: t.wires[w.slot], hash: m.hash, published: m.published, lastSeen: m.lastSeen, flags: m.flags})
		}
		t.mu.RUnlock()
		for _, raw := range raws {
			dst = append(dst, raw.toRouterRef())
		}
		return dst
	}
	var buffer *routerSelectionBuffer
	if floodfillOnly {
		buffer = t.borrowSelectionFloodfills()
	} else {
		buffer = t.borrowSelection(false)
	}
	defer t.releaseSelection(buffer)
	for _, candidate := range buffer.peers {
		if peerExcluded(candidate.Hash, excludedBytes, excluded) {
			continue
		}
		if floodfillOnly && !candidate.Floodfill {
			continue
		}
		if !eligible(candidate) {
			continue
		}
		dst = insertClosestRef(dst, limit, target, candidate)
	}
	return dst
}

// distanceBucket returns the first differing bit from the most-significant
// end. Equal hashes do not have a DHT bucket and map to the final bucket only
// for defensive callers; Store excludes them before this function is used.
func distanceBucket(local, remote foundation.Hash) int {
	if d := binary.BigEndian.Uint64(local[0:8]) ^ binary.BigEndian.Uint64(remote[0:8]); d != 0 {
		return bits.LeadingZeros64(d)
	}
	if d := binary.BigEndian.Uint64(local[8:16]) ^ binary.BigEndian.Uint64(remote[8:16]); d != 0 {
		return 64 + bits.LeadingZeros64(d)
	}
	if d := binary.BigEndian.Uint64(local[16:24]) ^ binary.BigEndian.Uint64(remote[16:24]); d != 0 {
		return 128 + bits.LeadingZeros64(d)
	}
	if d := binary.BigEndian.Uint64(local[24:32]) ^ binary.BigEndian.Uint64(remote[24:32]); d != 0 {
		return 192 + bits.LeadingZeros64(d)
	}
	return BucketCount - 1
}

// distanceLess compares XOR(target, left) and XOR(target, right) without
// allocating a temporary distance array.
func distanceLess(target, left, right foundation.Hash) bool {
	for off := 0; off < foundation.HashLength; off += 8 {
		t := binary.BigEndian.Uint64(target[off : off+8])
		l := t ^ binary.BigEndian.Uint64(left[off:off+8])
		r := t ^ binary.BigEndian.Uint64(right[off:off+8])
		if l != r {
			return l < r
		}
	}
	return false
}
