package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/foundation"
)

var (
	ErrNetDBBuildSourceConfig = errors.New("tunnel: invalid netdb build source configuration")
	ErrNoEligiblePeers        = errors.New("tunnel: insufficient eligible netdb peers")
)

// NetDBOutboundBuildSourceConfig supplies deterministic control-plane inputs
// for selecting an outbound build path from already verified netdb entries.
type NetDBOutboundBuildSourceConfig struct {
	Table          *controlplanenetdb.Table
	Profiles       *PeerProfiles
	LocalRouter    foundation.Hash
	ReplyRouter    foundation.Hash
	ReplyTunnelID  uint32
	Hops           int
	ZeroHop        bool
	CandidateLimit int
	Lifetime       uint64
	CircuitID      func() uint32
	TunnelID       func() uint32
	Target         func(nowMillis uint64) foundation.Hash
	// SelectionKey overrides the pool-persistent Java random key. Zero generates
	// one when the source is constructed.
	SelectionKey           foundation.Hash
	Eligible               func(foundation.Hash) bool
	Connected              func(foundation.Hash) bool
	IPRestriction          *uint8
	Exploratory            bool
	AllowUnknownTransports bool
}

// NetDBOutboundBuildSource selects distinct ECIES-X25519 routers that were
// verified during netdb admission. It deliberately has no network I/O and is
// invoked only by Rotator maintenance.
type NetDBOutboundBuildSource struct {
	table                  *controlplanenetdb.Table
	profiles               *PeerProfiles
	local                  foundation.Hash
	replyRouter            foundation.Hash
	replyTunnelID          uint32
	hops                   int
	zeroHop                bool
	candidateLimit         int
	lifetime               uint64
	circuitID              func() uint32
	tunnelID               func() uint32
	target                 func(uint64) foundation.Hash
	selectionKey           foundation.Hash
	targetSeq              atomic.Uint64
	eligible               func(foundation.Hash) bool
	connected              func(foundation.Hash) bool
	ipRestriction          uint8
	exploratory            bool
	allowUnknownTransports bool
}

func NewNetDBOutboundBuildSource(config NetDBOutboundBuildSourceConfig) (*NetDBOutboundBuildSource, error) {
	invalidHops := config.Hops < 0 || config.Hops > foundation.I2NPMaxVariableBuildRecords || (config.ZeroHop && config.Hops != 0) || (!config.ZeroHop && config.Hops < 1)
	newNetDBOutboundBuildSourceRejected := config.Table == nil || config.Profiles == nil || (config.ReplyRouter == (foundation.Hash{})) != (config.ReplyTunnelID == 0) || invalidHops || config.Lifetime == 0 || config.CircuitID == nil
	if !newNetDBOutboundBuildSourceRejected {
		newNetDBOutboundBuildSourceRejected = config.TunnelID == nil
	}
	if newNetDBOutboundBuildSourceRejected {
		return nil, ErrNetDBBuildSourceConfig
	}
	ipRestriction := uint8(2)
	if config.IPRestriction != nil {
		if *config.IPRestriction > 4 {
			return nil, ErrNetDBBuildSourceConfig
		}
		ipRestriction = *config.IPRestriction
	}
	if config.CandidateLimit != 0 && config.CandidateLimit < config.Hops {
		return nil, ErrNetDBBuildSourceConfig
	}
	selectionKey, err := newPoolSelectionKey(config.SelectionKey, config.LocalRouter, true)
	if err != nil {
		return nil, err
	}
	return &NetDBOutboundBuildSource{
		table: config.Table, profiles: config.Profiles, local: config.LocalRouter,
		replyRouter: config.ReplyRouter, replyTunnelID: config.ReplyTunnelID,
		hops: config.Hops, zeroHop: config.ZeroHop, candidateLimit: config.CandidateLimit, lifetime: config.Lifetime,
		circuitID: config.CircuitID, tunnelID: config.TunnelID, target: config.Target, selectionKey: selectionKey,
		eligible: config.Eligible, connected: config.Connected, ipRestriction: ipRestriction,
		exploratory: config.Exploratory, allowUnknownTransports: config.AllowUnknownTransports,
	}, nil
}

// NextOutbound returns a fresh path whose routers and receive tunnel IDs are
// distinct. Candidates with an unsupported static key or a recent profile
// failure majority are excluded before Java-compatible keyed ordering.
func (s *NetDBOutboundBuildSource) NextOutbound(ctx context.Context, nowMillis uint64) (OutboundBuild, error) {
	return s.NextOutboundForReply(ctx, nowMillis, ReplyRoute{Gateway: s.replyRouter, TunnelID: s.replyTunnelID})
}

// NextOutboundForReply selects a path using the supplied live inbound reply
// route. It is used by paired maintenance; callers cannot build an outbound
// tunnel without a concrete inbound route for its encrypted reply.
func (s *NetDBOutboundBuildSource) NextOutboundForReply(ctx context.Context, nowMillis uint64, route ReplyRoute) (OutboundBuild, error) {
	if !s.zeroHop && (route.Gateway == (foundation.Hash{}) || route.TunnelID == 0) {
		return OutboundBuild{}, ErrNetDBBuildSourceConfig
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return OutboundBuild{}, err
	}
	if s.zeroHop {
		circuitID := s.circuitID()
		if circuitID == 0 {
			return OutboundBuild{}, ErrNetDBBuildSourceConfig
		}
		expiresAt := nowMillis + s.lifetime
		if expiresAt < nowMillis {
			expiresAt = ^uint64(0)
		}
		return OutboundBuild{
			CircuitID: circuitID, ZeroHop: true, ReplyRouter: route.Gateway,
			ReplyTunnelID: route.TunnelID, ExpiresAt: expiresAt,
		}, nil
	}
	target, err := s.selectionTarget(nowMillis)
	if err != nil {
		return OutboundBuild{}, err
	}
	_, candidates := s.table.Snapshot()
	sortCandidatesCanonical(candidates)
	random := newSelectionRandom(target)
	var endpointMask tunnelTransportMask
	if reply, ok := s.table.Get(route.Gateway); ok {
		endpointMask = tunnelPeerTransportMask(reply.Info)
	}
	policy := peerSelectionPolicy{
		direction: Outbound, exploratory: s.exploratory, directFirst: true,
		eligible: s.eligible, connected: s.connected, endpointMask: endpointMask,
		random: random, selectionKey: s.selectionKey, candidateLimit: s.candidateLimit, ipRestriction: s.ipRestriction,
		allowUnknownTransports: s.allowUnknownTransports,
	}
	hops := selectDiverseHops(candidates, s.profiles, s.local, route.Gateway, s.hops, nowMillis, policy)
	if len(hops) < s.hops {
		return OutboundBuild{}, ErrNoEligiblePeers
	}
	for index := range hops {
		id := s.tunnelID()
		if id == 0 {
			return OutboundBuild{}, ErrNetDBBuildSourceConfig
		}
		for previous := range hops[:index] {
			if hops[previous].ReceiveTunnelID == id {
				return OutboundBuild{}, ErrNetDBBuildSourceConfig
			}
		}
		hops[index].ReceiveTunnelID = id
	}
	circuitID := s.circuitID()
	if circuitID == 0 {
		return OutboundBuild{}, ErrNetDBBuildSourceConfig
	}
	expiresAt := nowMillis + s.lifetime
	if expiresAt < nowMillis {
		expiresAt = ^uint64(0)
	}
	build := OutboundBuild{
		CircuitID: circuitID, Hops: hops, ReplyRouter: route.Gateway,
		ReplyTunnelID: route.TunnelID, ExpiresAt: expiresAt,
		AllowCoalescedReply: hops[len(hops)-1].Router == route.Gateway,
	}
	return build, nil
}

func (s *NetDBOutboundBuildSource) selectionTarget(nowMillis uint64) (foundation.Hash, error) {
	if s.target != nil {
		return s.target(nowMillis), nil
	}
	return nextSelectionTarget(s.selectionKey, &s.targetSeq), nil
}

// nextSelectionTarget derives the per-build selection target from the pool
// key and a monotonic counter: one pool key yields one deterministic target
// sequence, and production pool keys are crypto-random per boot, so builds
// keep the same entropy as fresh draws without consuming crypto/rand here.
func nextSelectionTarget(key foundation.Hash, seq *atomic.Uint64) foundation.Hash {
	var input [40]byte
	copy(input[:32], key[:])
	binary.BigEndian.PutUint64(input[32:40], seq.Add(1))
	return sha256.Sum256(input[:])
}

func newPoolSelectionKey(configured, local foundation.Hash, outbound bool) (foundation.Hash, error) {
	if configured != (foundation.Hash{}) {
		return configured, nil
	}
	if seed := deterministicSelectionSeed(); seed != nil {
		var input [65]byte
		copy(input[:32], seed[:])
		copy(input[32:64], local[:])
		if outbound {
			input[64] = 1
		}
		return sha256.Sum256(input[:]), nil
	}
	var key foundation.Hash
	_, err := rand.Read(key[:])
	return key, err
}

type selectionRandom struct {
	seed    foundation.Hash
	counter uint64
	block   [sha256.Size]byte
	offset  int
}

func newSelectionRandom(seed foundation.Hash) *selectionRandom {
	return &selectionRandom{seed: seed, offset: sha256.Size}
}

func (r *selectionRandom) nextUint64() uint64 {
	if r.offset+8 > len(r.block) {
		var input [len(foundation.Hash{}) + 8]byte
		copy(input[:], r.seed[:])
		binary.BigEndian.PutUint64(input[len(r.seed):], r.counter)
		r.block = sha256.Sum256(input[:])
		r.counter++
		r.offset = 0
	}
	value := binary.BigEndian.Uint64(r.block[r.offset : r.offset+8])
	r.offset += 8
	return value
}

func (r *selectionRandom) oneIn(divisor uint64) bool {
	return r != nil && divisor != 0 && r.nextUint64()%divisor == 0
}

func sortCandidatesCanonical(candidates []controlplanenetdb.RouterRef) {
	slices.SortFunc(candidates, func(left, right controlplanenetdb.RouterRef) int {
		return bytes.Compare(left.Hash[:], right.Hash[:])
	})
}

type javaPeerSelectionKeys struct {
	subTierK0 uint64
	subTierK1 uint64
	orderK0   uint64
	orderK1   uint64
}

func newJavaPeerSelectionKeys(key foundation.Hash) javaPeerSelectionKeys {
	return javaPeerSelectionKeys{
		subTierK0: binary.BigEndian.Uint64(key[0:8]),
		subTierK1: binary.BigEndian.Uint64(key[8:16]),
		orderK0:   binary.BigEndian.Uint64(key[16:24]),
		orderK1:   binary.BigEndian.Uint64(key[24:32]),
	}
}

func (k javaPeerSelectionKeys) subTier(peer foundation.Hash) uint8 {
	return uint8(sipHash24(k.subTierK0, k.subTierK1, peer[:]) & 0x03)
}

func (k javaPeerSelectionKeys) order(peer foundation.Hash) uint64 {
	return sipHash24(k.orderK0, k.orderK1, peer[:])
}

func sipHash24(k0, k1 uint64, data []byte) uint64 {
	v0 := uint64(0x736f6d6570736575) ^ k0
	v1 := uint64(0x646f72616e646f6d) ^ k1
	v2 := uint64(0x6c7967656e657261) ^ k0
	v3 := uint64(0x7465646279746573) ^ k1
	offset := 0
	for ; offset+8 <= len(data); offset += 8 {
		message := binary.LittleEndian.Uint64(data[offset : offset+8])
		v3 ^= message
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0 ^= message
	}
	last := uint64(len(data)) << 56
	for index, value := range data[offset:] {
		last |= uint64(value) << (8 * index)
	}
	v3 ^= last
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0 ^= last
	v2 ^= 0xff
	for range 4 {
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	}
	return v0 ^ v1 ^ v2 ^ v3
}

func sipRound(v0, v1, v2, v3 uint64) (uint64, uint64, uint64, uint64) {
	v0 += v1
	v1 = bits.RotateLeft64(v1, 13)
	v1 ^= v0
	v0 = bits.RotateLeft64(v0, 32)
	v2 += v3
	v3 = bits.RotateLeft64(v3, 16)
	v3 ^= v2
	v0 += v3
	v3 = bits.RotateLeft64(v3, 21)
	v3 ^= v0
	v2 += v1
	v1 = bits.RotateLeft64(v1, 17)
	v1 ^= v2
	v2 = bits.RotateLeft64(v2, 32)
	return v0, v1, v2, v3
}

// InboundBuildSource selects one inbound path and binds it to the outbound
// tunnel that carries its build request. An outbound tunnel ID of zero is the
// explicit startup-only fake zero-hop route.
type InboundBuildSource interface {
	NextInbound(context.Context, uint64, uint32) (InboundBuild, error)
}

// NetDBInboundBuildSourceConfig supplies deterministic control-plane inputs
// for selecting a new inbound path from verified netdb entries.
type NetDBInboundBuildSourceConfig struct {
	Table          *controlplanenetdb.Table
	Profiles       *PeerProfiles
	LocalRouter    foundation.Hash
	Hops           int
	ZeroHop        bool
	CandidateLimit int
	Lifetime       uint64
	CircuitID      func() uint32
	TunnelID       func() uint32
	Target         func(nowMillis uint64) foundation.Hash
	// SelectionKey overrides the pool-persistent Java random key. Zero generates
	// one when the source is constructed.
	SelectionKey           foundation.Hash
	Eligible               func(foundation.Hash) bool
	Connected              func(foundation.Hash) bool
	IPRestriction          *uint8
	Exploratory            bool
	AllowUnknownTransports bool
}

// NetDBInboundBuildSource selects distinct ECIES-X25519 routers for an
// inbound path. Selection is synchronous and has no transport side effects.
type NetDBInboundBuildSource struct {
	table                  *controlplanenetdb.Table
	profiles               *PeerProfiles
	local                  foundation.Hash
	hops                   int
	zeroHop                bool
	candidateLimit         int
	lifetime               uint64
	circuitID              func() uint32
	tunnelID               func() uint32
	target                 func(uint64) foundation.Hash
	selectionKey           foundation.Hash
	targetSeq              atomic.Uint64
	eligible               func(foundation.Hash) bool
	connected              func(foundation.Hash) bool
	ipRestriction          uint8
	exploratory            bool
	allowUnknownTransports bool
}

func NewNetDBInboundBuildSource(config NetDBInboundBuildSourceConfig) (*NetDBInboundBuildSource, error) {
	invalidHops := config.Hops < 0 || config.Hops >= foundation.I2NPMaxVariableBuildRecords || (config.ZeroHop && config.Hops != 0) || (!config.ZeroHop && config.Hops < 1)
	newNetDBInboundBuildSourceRejected := config.Table == nil || config.Profiles == nil || config.LocalRouter == (foundation.Hash{}) || invalidHops || config.Lifetime == 0 || config.CircuitID == nil
	if !newNetDBInboundBuildSourceRejected {
		newNetDBInboundBuildSourceRejected = config.TunnelID == nil
	}
	if newNetDBInboundBuildSourceRejected {
		return nil, ErrNetDBBuildSourceConfig
	}
	ipRestriction := uint8(2)
	if config.IPRestriction != nil {
		if *config.IPRestriction > 4 {
			return nil, ErrNetDBBuildSourceConfig
		}
		ipRestriction = *config.IPRestriction
	}
	if config.CandidateLimit != 0 && config.CandidateLimit < config.Hops {
		return nil, ErrNetDBBuildSourceConfig
	}
	selectionKey, err := newPoolSelectionKey(config.SelectionKey, config.LocalRouter, false)
	if err != nil {
		return nil, err
	}
	return &NetDBInboundBuildSource{
		table: config.Table, profiles: config.Profiles, local: config.LocalRouter,
		hops: config.Hops, zeroHop: config.ZeroHop, candidateLimit: config.CandidateLimit, lifetime: config.Lifetime,
		circuitID: config.CircuitID, tunnelID: config.TunnelID, target: config.Target, selectionKey: selectionKey,
		eligible: config.Eligible, connected: config.Connected, ipRestriction: ipRestriction,
		exploratory: config.Exploratory, allowUnknownTransports: config.AllowUnknownTransports,
	}, nil
}

func (s *NetDBInboundBuildSource) NextInbound(ctx context.Context, nowMillis uint64, outboundTunnelID uint32) (InboundBuild, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return InboundBuild{}, err
	}
	if s.zeroHop {
		circuitID := s.circuitID()
		if circuitID == 0 {
			return InboundBuild{}, ErrNetDBBuildSourceConfig
		}
		expiresAt := nowMillis + s.lifetime
		if expiresAt < nowMillis {
			expiresAt = ^uint64(0)
		}
		return InboundBuild{CircuitID: circuitID, ZeroHop: true, ExpiresAt: expiresAt}, nil
	}
	target, err := s.selectionTarget(nowMillis)
	if err != nil {
		return InboundBuild{}, err
	}
	_, candidates := s.table.Snapshot()
	sortCandidatesCanonical(candidates)
	random := newSelectionRandom(target)
	policy := peerSelectionPolicy{
		direction: Inbound, exploratory: s.exploratory, directFirst: outboundTunnelID == 0,
		eligible: s.eligible, connected: s.connected, random: random, selectionKey: s.selectionKey,
		candidateLimit: s.candidateLimit, ipRestriction: s.ipRestriction,
		allowUnknownTransports: s.allowUnknownTransports,
	}
	hops := selectDiverseHops(candidates, s.profiles, s.local, foundation.Hash{}, s.hops, nowMillis, policy)
	if len(hops) < s.hops {
		return InboundBuild{}, ErrNoEligiblePeers
	}
	for index := range hops {
		id := s.tunnelID()
		if id == 0 {
			return InboundBuild{}, ErrNetDBBuildSourceConfig
		}
		for previous := range hops[:index] {
			if hops[previous].ReceiveTunnelID == id {
				return InboundBuild{}, ErrNetDBBuildSourceConfig
			}
		}
		hops[index].ReceiveTunnelID = id
	}
	circuitID := s.circuitID()
	if circuitID == 0 {
		return InboundBuild{}, ErrNetDBBuildSourceConfig
	}
	expiresAt := nowMillis + s.lifetime
	if expiresAt < nowMillis {
		expiresAt = ^uint64(0)
	}
	build := InboundBuild{
		CircuitID: circuitID, OutboundTunnelID: outboundTunnelID, Hops: hops, ExpiresAt: expiresAt,
	}
	return build, nil
}

func (s *NetDBInboundBuildSource) selectionTarget(nowMillis uint64) (foundation.Hash, error) {
	if s.target != nil {
		return s.target(nowMillis), nil
	}
	return nextSelectionTarget(s.selectionKey, &s.targetSeq), nil
}

// NewNetDBBuildStaticKeyLookup binds BuildManager validation to retained,
// signature-verified RouterInfo identity encryption keys.
func NewNetDBBuildStaticKeyLookup(table *controlplanenetdb.Table) BuildStaticKeyLookup {
	if table == nil {
		return nil
	}
	return func(peer foundation.Hash) ([32]byte, bool) {
		ref, ok := table.Get(peer)
		if !ok {
			return [32]byte{}, false
		}
		return x25519StaticKey(ref.Info)
	}
}

func x25519StaticKey(info foundation.NetworkDatabaseRouterInfo) ([32]byte, bool) {
	if info.Identity.CryptoKeyType() != foundation.CryptoX25519 {
		return [32]byte{}, false
	}
	first, rest := info.Identity.CryptoKeyParts()
	if len(first) != 32 || len(rest) != 0 {
		return [32]byte{}, false
	}
	var key [32]byte
	copy(key[:], first)
	return key, true
}

type tunnelTransportMask uint8

const (
	tunnelNTCP2V4 tunnelTransportMask = 1 << iota
	tunnelNTCP2V6
	tunnelSSU2V4
	tunnelSSU2V6
	tunnelVTLSV4
	tunnelVTLSV6
	tunnelVQUICV4
	tunnelVQUICV6
)

const allPeerTiers = ^uint8(0)

type hopCandidate struct {
	hop            ShortBuildHop
	info           foundation.NetworkDatabaseRouterInfo
	family         string
	v4             [][4]byte
	v6             [][16]byte
	ports          []uint16
	transports     tunnelTransportMask
	membership     uint64
	order          uint64
	tier           uint8
	subTier        uint8
	reachable      bool
	highCapacity   bool
	connected      bool
	directEligible bool
	flagsCached    bool
}

func sortHopCandidates(candidates []hopCandidate) {
	slices.SortFunc(candidates, func(left, right hopCandidate) int {
		leftOrder, rightOrder := int64(left.order), int64(right.order)
		if leftOrder < rightOrder {
			return -1
		}
		if leftOrder > rightOrder {
			return 1
		}
		return bytes.Compare(left.hop.Router[:], right.hop.Router[:])
	})
}

func sortMembershipCandidates(candidates []hopCandidate) {
	slices.SortFunc(candidates, func(left, right hopCandidate) int {
		if left.membership < right.membership {
			return -1
		}
		if left.membership > right.membership {
			return 1
		}
		return bytes.Compare(left.hop.Router[:], right.hop.Router[:])
	})
}

type peerSelectionPolicy struct {
	direction              Direction
	exploratory            bool
	directFirst            bool
	allowUnknownTransports bool
	relaxSubTier           bool
	eligible               func(foundation.Hash) bool
	connected              func(foundation.Hash) bool
	endpointMask           tunnelTransportMask
	random                 *selectionRandom
	selectionKey           foundation.Hash
	candidateLimit         int
	ipRestriction          uint8
}

// selectDiverseHops applies Java's keyed subtiers and ordering while keeping
// strict correlation avoidance. It relaxes address-prefix conflicts first,
// then signed router-family conflicts, then client subtier partitioning and
// outbound reply-gateway exclusion when a small mesh cannot otherwise fill the
// requested path.
func selectDiverseHops(refs []controlplanenetdb.RouterRef, profiles *PeerProfiles, local, excluded foundation.Hash, wanted int, nowMillis uint64, policy peerSelectionPolicy) []ShortBuildHop {
	if hops := selectDiverseHopsWithExcluded(refs, profiles, local, excluded, wanted, nowMillis, policy); len(hops) == wanted || excluded == (foundation.Hash{}) {
		return hops
	}
	return selectDiverseHopsWithExcluded(refs, profiles, local, foundation.Hash{}, wanted, nowMillis, policy)
}

func selectDiverseHopsWithExcluded(refs []controlplanenetdb.RouterRef, profiles *PeerProfiles, local, excluded foundation.Hash, wanted int, nowMillis uint64, policy peerSelectionPolicy) []ShortBuildHop {
	selectionKeys := newJavaPeerSelectionKeys(policy.selectionKey)
	type candidateCollectionSpec struct {
		allowFloodfill   bool
		allowReseedFresh bool
		ignoreCooldown   bool
	}
	collectCandidates := func(spec candidateCollectionSpec) []hopCandidate {
		candidates := make([]hopCandidate, 0, len(refs))
		for _, ref := range refs {
			caps, allowed := tunnelPeerCapabilitiesAllowedWithDecisions(
				ref.Info,
				policy.exploratory,
				policy.random.oneIn(4),
				spec.allowFloodfill || policy.random.oneIn(4),
				policy.random.oneIn(4),
			)
			if ref.Hash == local || ref.Hash == excluded || !allowed {
				continue
			}
			// A live authenticated session is fresher reachability evidence than
			// recorded transport failure history, while repeated tunnel-build
			// rejections still quarantine the peer until cooldown recovery.
			connected := policy.connected != nil && policy.connected(ref.Hash)
			if !spec.ignoreCooldown {
				if connected {
					if !profiles.BuildEligibleAt(ref.Hash, nowMillis) {
						continue
					}
				} else if !profiles.EligibleAt(ref.Hash, nowMillis) {
					continue
				}
			}
			if err := controlplanenetdb.RouterInfoFresh(ref.Info, nowMillis); err != nil {
				if !spec.allowReseedFresh || controlplanenetdb.ReseedRouterInfoFresh(ref.Info, nowMillis) != nil {
					continue
				}
			}
			key, ok := x25519StaticKey(ref.Info)
			if !ok {
				continue
			}
			transports := tunnelPeerTransportMask(ref.Info)
			if transports == 0 && !policy.allowUnknownTransports {
				continue
			}
			candidates = append(candidates, hopCandidate{
				hop:          ShortBuildHop{Router: ref.Hash, StaticKey: key},
				info:         ref.Info,
				transports:   transports,
				membership:   policy.random.nextUint64(),
				reachable:    caps.reachable,
				highCapacity: caps.highCapacity,
				connected:    connected,
			})
		}
		return candidates
	}
	selectFromSpec := func(spec candidateCollectionSpec) ([]hopCandidate, peerSelectionPolicy) {
		candidates := collectCandidates(spec)
		if len(candidates) < wanted {
			return nil, policy
		}
		sortMembershipCandidates(candidates)
		if policy.candidateLimit != 0 && len(candidates) > policy.candidateLimit {
			candidates = candidates[:policy.candidateLimit]
		}
		for index := range candidates {
			candidate := &candidates[index]
			candidate.family, candidate.v4, candidate.v6, candidate.ports = routerMetadata(candidate.info)
			candidate.order = selectionKeys.order(candidate.hop.Router)
			candidate.tier = profiles.selectionTier(candidate.hop.Router, candidate.highCapacity, policy.exploratory)
			candidate.subTier = selectionKeys.subTier(candidate.hop.Router)
			candidate.directEligible = policy.eligible == nil || candidate.connected || policy.eligible(candidate.hop.Router)
			candidate.flagsCached = true
			candidate.info = foundation.NetworkDatabaseRouterInfo{}
		}
		runSelection := func(activePolicy peerSelectionPolicy) []hopCandidate {
			selected := make([]hopCandidate, 0, wanted)
			for relaxation := range 3 {
				for len(selected) < wanted {
					choice := selectDiverseHop(candidates, selected, wanted, relaxation, activePolicy)
					if choice == -1 {
						break
					}
					selected = append(selected, candidates[choice])
				}
				if len(selected) == wanted {
					break
				}
			}
			return selected
		}
		activePolicy := policy
		selected := runSelection(activePolicy)
		if len(selected) < wanted && !policy.exploratory && wanted > 1 {
			activePolicy.relaxSubTier = true
			selected = runSelection(activePolicy)
		}
		return selected, activePolicy
	}
	fallbackSpecs := [4]candidateCollectionSpec{
		{},
		{allowFloodfill: true},
		{allowFloodfill: true, allowReseedFresh: policy.exploratory},
		{allowFloodfill: true, allowReseedFresh: policy.exploratory, ignoreCooldown: true},
	}
	var (
		selected     []hopCandidate
		activePolicy peerSelectionPolicy
	)
	for index, spec := range fallbackSpecs {
		if index == 2 && !policy.exploratory {
			continue
		}
		selected, activePolicy = selectFromSpec(spec)
		if len(selected) == wanted {
			break
		}
	}
	if len(selected) < wanted {
		return nil
	}
	if policy.exploratory {
		reordered := slices.Clone(selected)
		sortHopCandidates(reordered)
		slices.Reverse(reordered)
		compatible := true
		for index, candidate := range reordered {
			if !peerAllowedAtPosition(candidate, index, wanted, activePolicy) || index != 0 && !tunnelPathCompatible(reordered[:index], candidate) {
				compatible = false
				break
			}
		}
		if compatible {
			selected = reordered
		}
	} else if len(selected) > 3 {
		reordered := slices.Clone(selected)
		middle := reordered[1 : len(reordered)-1]
		sortHopCandidates(middle)
		slices.Reverse(middle)
		compatible := true
		for index, candidate := range reordered {
			if !peerAllowedAtPosition(candidate, index, wanted, activePolicy) || index != 0 && !tunnelPathCompatible(reordered[:index], candidate) {
				compatible = false
				break
			}
		}
		if compatible {
			selected = reordered
		}
	}
	hops := make([]ShortBuildHop, len(selected))
	for index := range selected {
		hops[index] = selected[index].hop
	}
	return hops
}
func selectDiverseHop(candidates, selected []hopCandidate, wanted, relaxation int, policy peerSelectionPolicy) int {
	if policy.exploratory {
		highCapacityTarget := max(0, wanted-2)
		highCapacitySelected := 0
		for _, candidate := range selected {
			if candidate.tier == 0 {
				highCapacitySelected++
			}
		}
		if highCapacitySelected < highCapacityTarget {
			choice := selectHopFromTier(candidates, selected, wanted, relaxation, 0, policy)
			if choice != -1 {
				return choice
			}
		}
		return selectHopFromTier(candidates, selected, wanted, relaxation, allPeerTiers, policy)
	}
	for peerTier := uint8(0); peerTier < 3; peerTier++ {
		choice := selectHopFromTier(candidates, selected, wanted, relaxation, peerTier, policy)
		if choice != -1 {
			return choice
		}
	}
	return -1
}

func selectHopFromTier(candidates, selected []hopCandidate, wanted, relaxation int, peerTier uint8, policy peerSelectionPolicy) int {
	var nextByMask [256]int
	nextPos := len(selected) + 1
	needsFuture := nextPos < wanted
	if needsFuture {
		for _, next := range candidates {
			if selectedContains(selected, next.hop.Router) || !peerAllowedAtPosition(next, nextPos, wanted, policy) {
				continue
			}
			nextByMask[next.transports]++
		}
	}
	choice := -1
	for index, candidate := range candidates {
		if !hopCandidateAllowed(candidate, selected, wanted, relaxation, peerTier, policy) {
			continue
		}
		if needsFuture && hopFutureOptionsFromMasks(&nextByMask, selected, candidate, wanted, policy) == 0 {
			continue
		}
		if choice == -1 {
			choice = index
			if policy.exploratory || len(selected) == 0 || len(selected)+1 >= wanted {
				return choice
			}
			continue
		}
		if !policy.exploratory && len(selected) > 0 && len(selected)+1 < wanted &&
			candidate.membership == candidates[choice].membership &&
			int64(candidate.order) > int64(candidates[choice].order) {
			choice = index
		}
	}
	return choice
}

func hopFutureOptionsFromMasks(nextByMask *[256]int, selected []hopCandidate, candidate hopCandidate, wanted int, policy peerSelectionPolicy) int {
	options := 0
	candMask := candidate.transports
	for mask, count := range nextByMask {
		if count == 0 {
			continue
		}
		if candMask == 0 || mask == 0 || candMask&tunnelTransportMask(mask) != 0 {
			options += count
		}
	}
	if !selectedContains(selected, candidate.hop.Router) && peerAllowedAtPosition(candidate, len(selected)+1, wanted, policy) {
		options--
	}
	return options
}

func hopCandidateAllowed(candidate hopCandidate, selected []hopCandidate, wanted, relaxation int, peerTier uint8, policy peerSelectionPolicy) bool {
	if (peerTier != allPeerTiers && candidate.tier != peerTier) || selectedContains(selected, candidate.hop.Router) {
		return false
	}
	if !peerAllowedAtPosition(candidate, len(selected), wanted, policy) {
		return false
	}
	if !tunnelPathCompatible(selected, candidate) {
		return false
	}
	if relaxation < 2 && familyConflict(selected, candidate) {
		return false
	}
	return relaxation != 0 || !prefixConflict(selected, candidate, policy.ipRestriction)
}

func peerAllowedAtPosition(candidate hopCandidate, selected, wanted int, policy peerSelectionPolicy) bool {
	if !policy.exploratory && !policy.relaxSubTier && !clientSubTierAllowed(candidate.subTier, selected, wanted) {
		return false
	}
	connected := candidate.connected
	directEligible := candidate.directEligible
	if !candidate.flagsCached {
		connected = policy.connected != nil && policy.connected(candidate.hop.Router)
		directEligible = policy.eligible == nil || connected || policy.eligible(candidate.hop.Router)
	}
	if selected == 0 {
		if policy.direction == Inbound && !candidate.reachable && !connected {
			return false
		}
		if policy.directFirst && !connected && !directEligible {
			return false
		}
	}
	bootstrapReply := policy.direction == Inbound && policy.directFirst && selected+1 == wanted
	if bootstrapReply && !connected && !directEligible {
		return false
	}
	if selected+1 == wanted && policy.direction == Outbound &&
		!connected && policy.endpointMask != 0 && candidate.transports&policy.endpointMask == 0 {
		return false
	}
	return true
}

func clientSubTierAllowed(subTier uint8, position, wanted int) bool {
	if wanted <= 1 {
		return true
	}
	if wanted == 2 {
		if position == 0 {
			return subTier >= 2
		}
		return subTier < 2
	}
	switch position {
	case 0:
		return subTier == 1
	case wanted - 1:
		return subTier == 0
	default:
		return subTier >= 2
	}
}

func tunnelPathCompatible(selected []hopCandidate, candidate hopCandidate) bool {
	if len(selected) == 0 || selected[len(selected)-1].transports == 0 || candidate.transports == 0 {
		return true
	}
	return selected[len(selected)-1].transports&candidate.transports != 0
}

type tunnelPeerCapabilities struct {
	reachable    bool
	highCapacity bool
}

func tunnelPeerCapabilitiesAllowed(info foundation.NetworkDatabaseRouterInfo, exploratory, allowRestricted bool) (tunnelPeerCapabilities, bool) {
	return tunnelPeerCapabilitiesAllowedWithDecisions(info, exploratory, allowRestricted, allowRestricted, allowRestricted)
}

func tunnelPeerCapabilitiesAllowedWithDecisions(info foundation.NetworkDatabaseRouterInfo, exploratory, allowCongested, allowFloodfill, allowUnreachable bool) (tunnelPeerCapabilities, bool) {
	if info.Identity.SigningKeyType() == foundation.SigningDSASHA1 {
		return tunnelPeerCapabilities{}, false
	}
	version, caps, ok := tunnelPeerMetadata(info)
	if !ok {
		return tunnelPeerCapabilities{}, false
	}
	result, hasCapacity, floodfill, unreachable, allowed := parseTunnelPeerCapabilities(caps, allowCongested)
	invalidCapacity := !allowed || !hasCapacity
	conflictingReachability := floodfill && unreachable
	if invalidCapacity || conflictingReachability {
		return tunnelPeerCapabilities{}, false
	}
	if exploratory && floodfill && !allowFloodfill {
		return tunnelPeerCapabilities{}, false
	}
	if unreachable && (!exploratory || !allowUnreachable) {
		return tunnelPeerCapabilities{}, false
	}
	return result, i2pVersionAtLeast(version, 0, 9, 62)
}

func tunnelPeerMetadata(info foundation.NetworkDatabaseRouterInfo) (version, caps []byte, ok bool) {
	options := info.Options.Iterator()
	for {
		key, value, next, err := options.Next()
		if err != nil {
			return nil, nil, false
		}
		if !next {
			return version, caps, true
		}
		if bytes.Equal(key, []byte("router.version")) {
			version = value
		}
		if bytes.Equal(key, []byte("caps")) {
			caps = value
		}
	}
}

func parseTunnelPeerCapabilities(caps []byte, allowRestricted bool) (result tunnelPeerCapabilities, hasCapacity, floodfill, unreachable, allowed bool) {
	for _, capability := range caps {
		if capability == 'K' || capability == 'G' {
			return tunnelPeerCapabilities{}, false, false, false, false
		}
		if capability == 'E' && !allowRestricted {
			return tunnelPeerCapabilities{}, false, false, false, false
		}
		switch capability {
		case 'f':
			floodfill = true
		case 'R':
			result.reachable = true
		case 'U':
			unreachable = true
		case 'O', 'P', 'X':
			result.highCapacity = true
		}
		if capability != 'f' && capability != 'R' && capability != 'U' {
			hasCapacity = true
		}
	}
	return result, hasCapacity, floodfill, unreachable, true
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

func tunnelPeerTransportMask(info foundation.NetworkDatabaseRouterInfo) tunnelTransportMask {
	var mask tunnelTransportMask
	isPublicNet := routerInfoIsPublicNetwork(info)
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return mask
		}
		var host, caps, version []byte
		options := address.Options.Iterator()
		for {
			key, value, optionOK, optionErr := options.Next()
			if optionErr != nil || !optionOK {
				break
			}
			switch {
			case bytes.Equal(key, []byte("host")):
				host = value
			case bytes.Equal(key, []byte("caps")):
				caps = value
			case bytes.Equal(key, []byte("v")):
				version = value
			}
		}
		v4, v6 := tunnelAddressFamilies(host, caps)
		switch {
		case bytes.Equal(address.TransportStyle, []byte("NTCP2")):
			if v4 {
				mask |= tunnelNTCP2V4
			}
			if v6 {
				mask |= tunnelNTCP2V6
			}
		case (bytes.Equal(address.TransportStyle, []byte("SSU2")) || bytes.Equal(address.TransportStyle, []byte("SSU"))) &&
			supportsVersionByte(version, '2'):
			if v4 {
				mask |= tunnelSSU2V4
			}
			if v6 {
				mask |= tunnelSSU2V6
			}
		case !isPublicNet && bytes.Equal(address.TransportStyle, []byte("VTLS")) && supportsVersionByte(version, '1'):
			if v4 {
				mask |= tunnelVTLSV4
			}
			if v6 {
				mask |= tunnelVTLSV6
			}
		case !isPublicNet && bytes.Equal(address.TransportStyle, []byte("VQUIC")) && supportsVersionByte(version, '1'):
			if v4 {
				mask |= tunnelVQUICV4
			}
			if v6 {
				mask |= tunnelVQUICV6
			}
		}
	}
}

func routerInfoIsPublicNetwork(info foundation.NetworkDatabaseRouterInfo) bool {
	options := info.Options.Iterator()
	for {
		key, value, ok, err := options.Next()
		if err != nil || !ok {
			return false
		}
		if bytes.Equal(key, []byte("netId")) {
			return bytes.Equal(value, []byte("2"))
		}
	}
}

func supportsVersionByte(version []byte, want byte) bool {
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

func tunnelAddressFamilies(host, caps []byte) (v4, v6 bool) {
	if len(host) != 0 {
		if bytes.IndexByte(host, ':') >= 0 {
			return false, true
		}
		return true, false
	}
	return bytes.IndexByte(caps, '4') >= 0, bytes.IndexByte(caps, '6') >= 0
}

func selectedContains(selected []hopCandidate, hash foundation.Hash) bool {
	for _, candidate := range selected {
		if candidate.hop.Router == hash {
			return true
		}
	}
	return false
}

func familyConflict(selected []hopCandidate, candidate hopCandidate) bool {
	if candidate.family == "" {
		return false
	}
	for _, current := range selected {
		if current.family == candidate.family {
			return true
		}
	}
	return false
}

func prefixConflict(selected []hopCandidate, candidate hopCandidate, restriction uint8) bool {
	if restriction == 0 {
		return false
	}
	v4Bytes := int(restriction)
	v6Bytes := int(restriction) * 2
	for _, current := range selected {
		for _, port := range candidate.ports {
			if slices.Contains(current.ports, port) {
				return true
			}
		}
		for _, address := range candidate.v4 {
			for _, selectedAddress := range current.v4 {
				if bytes.Equal(address[:v4Bytes], selectedAddress[:v4Bytes]) {
					return true
				}
			}
		}
		for _, address := range candidate.v6 {
			for _, selectedAddress := range current.v6 {
				if bytes.Equal(address[:v6Bytes], selectedAddress[:v6Bytes]) {
					return true
				}
			}
		}
	}
	return false
}

func routerMetadata(info foundation.NetworkDatabaseRouterInfo) (string, [][4]byte, [][16]byte, []uint16) {
	var family string
	options := info.Options.Iterator()
	for {
		key, value, ok, err := options.Next()
		if err != nil || !ok {
			break
		}
		if bytes.Equal(key, []byte("family")) {
			family = string(value)
			break
		}
	}
	var v4 [][4]byte
	var v6 [][16]byte
	var ports []uint16
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			break
		}
		var host string
		var port uint64
		options := address.Options.Iterator()
		for {
			key, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			switch {
			case bytes.Equal(key, []byte("host")):
				host = string(value)
			case bytes.Equal(key, []byte("port")):
				port, _ = strconv.ParseUint(string(value), 10, 16)
			}
		}
		ip, err := netip.ParseAddr(host)
		if err == nil && ip.Is4() {
			v4 = append(v4, ip.As4())
		} else if err == nil && ip.Is6() {
			v6 = append(v6, ip.As16())
		}
		if port != 0 {
			ports = append(ports, uint16(port))
		}
	}
	return family, v4, v6, ports
}
