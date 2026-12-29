package garlic

import (
	"cmp"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"

	dataplanegarlicecies "gosuda.org/ivnp/dataplane/internal/garlic/ecies"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
)

type RatchetConfig = dataplanegarlicecies.RatchetConfig
type RatchetOptions = dataplanegarlicecies.RatchetOptions
type RatchetResult = dataplanegarlicecies.RatchetResult
type RatchetACK = dataplanegarlicecies.ACK
type RatchetStats = dataplanegarlicecies.RatchetStats
type NewSessionCandidate = dataplanegarlicecies.NewSessionCandidate
type NewSessionCommit = dataplanegarlicecies.NewSessionCommit

const (
	NewSessionInstalled = dataplanegarlicecies.NewSessionInstalled
	NewSessionRetained  = dataplanegarlicecies.NewSessionRetained
	NewSessionReplaced  = dataplanegarlicecies.NewSessionReplaced
)

var (
	ErrRatchet                 = dataplanegarlicecies.ErrRatchet
	ErrRatchetClosed           = dataplanegarlicecies.ErrRatchetClosed
	ErrRatchetReplay           = dataplanegarlicecies.ErrRatchetReplay
	ErrRatchetReplayFull       = dataplanegarlicecies.ErrRatchetReplayFull
	ErrRatchetExpired          = dataplanegarlicecies.ErrRatchetExpired
	ErrRatchetNoSession        = dataplanegarlicecies.ErrRatchetNoSession
	RatchetEncryptBufferSizes  = dataplanegarlicecies.RatchetEncryptBufferSizes
	RatchetExistingBufferSizes = dataplanegarlicecies.RatchetExistingBufferSizes
)

const ratchetTagShardCount = 64

type ratchetTagShard struct {
	// The lowest live owner routes each tag; collisions retain the other owners.
	// +checklocks:mu
	routes map[dataplanegarlicecies.SessionTag]int
	// +checklocks:mu
	collisions map[dataplanegarlicecies.SessionTag]map[int]struct{}
	mu         sync.RWMutex
	_          parallelism.CacheLinePad
}

// RatchetManager coordinates sharded ECIES ratchet sessions across worker routines.
//
// Lock hierarchy: routeMu -> shards[i].mu -> tagShards[j].mu.
// tagShards[j].mu is never held while acquiring routeMu or any shard mutex.
type RatchetManager struct {
	shards []*dataplanegarlicecies.RatchetManager
	closed atomic.Bool
	once   sync.Once

	_       parallelism.CacheLinePad
	routeMu sync.RWMutex
	_       parallelism.CacheLinePad

	tagShards [ratchetTagShardCount]ratchetTagShard
}

type ratchetTagObserver struct {
	manager *RatchetManager
	shard   int
}

func (o ratchetTagObserver) TagAdded(tag dataplanegarlicecies.SessionTag) {
	bucket := &o.manager.tagShards[tag[0]&(ratchetTagShardCount-1)]
	bucket.mu.Lock()
	defer bucket.mu.Unlock()
	if bucket.routes == nil {
		bucket.routes = make(map[dataplanegarlicecies.SessionTag]int, 16)
	}
	owner, exists := bucket.routes[tag]
	if !exists {
		bucket.routes[tag] = o.shard
		return
	}
	if owner == o.shard {
		return
	}
	owners := bucket.collisions[tag]
	if owners == nil {
		if bucket.collisions == nil {
			bucket.collisions = make(map[dataplanegarlicecies.SessionTag]map[int]struct{})
		}
		owners = map[int]struct{}{owner: {}}
		bucket.collisions[tag] = owners
	}
	owners[o.shard] = struct{}{}
	bucket.routes[tag] = min(owner, o.shard)
}

func (o ratchetTagObserver) TagRemoved(tag dataplanegarlicecies.SessionTag) {
	m := o.manager
	bucket := &m.tagShards[tag[0]&(ratchetTagShardCount-1)]
	bucket.mu.Lock()
	defer bucket.mu.Unlock()
	owner, exists := bucket.routes[tag]
	if !exists {
		return
	}
	owners := bucket.collisions[tag]
	if owners == nil {
		if owner == o.shard {
			delete(bucket.routes, tag)
		}
		return
	}
	delete(owners, o.shard)
	if owner == o.shard {
		owner = len(m.shards)
		for remaining := range owners {
			owner = min(owner, remaining)
		}
		bucket.routes[tag] = owner
	}
	if len(owners) == 1 {
		delete(bucket.collisions, tag)
	}
}

// NewRatchetManager creates a sharded RatchetManager for a local destination.
func NewRatchetManager(local *foundation.LocalDestination, config RatchetConfig) (*RatchetManager, error) {
	maxSessions := config.MaxSessions
	if maxSessions <= 0 {
		maxSessions = 256
	}
	maxReplays := config.MaxReplays
	if maxReplays <= 0 {
		maxReplays = 16384
	}
	lookahead := config.TagLookahead
	if lookahead <= 0 {
		lookahead = dataplanegarlicecies.DefaultTagLookahead
	}
	initialWindow := config.InitialTagWindow
	if initialWindow <= 0 {
		initialWindow = min(dataplanegarlicecies.DefaultInitialTagWindow, lookahead)
	}
	if lookahead > 65536 || initialWindow > lookahead {
		return nil, ErrRatchet
	}
	if config.MaxPreviousInboundSets < 0 || config.MaxPreviousInboundSets > 16 {
		return nil, ErrRatchet
	}
	maxPrevInbound := cmp.Or(config.MaxPreviousInboundSets, 2)
	maxTags := config.MaxInboundTags
	if maxTags <= 0 {
		// Every shard can then hold its share of MaxSessions at the initial window.
		budget, err := dataplanegarlicecies.InboundTagBudgetWithHistory(maxSessions, lookahead, initialWindow, maxPrevInbound)
		if err != nil {
			return nil, err
		}
		maxTags = budget
	}
	if lookahead > maxTags {
		return nil, ErrRatchet
	}
	config.TagLookahead, config.InitialTagWindow = lookahead, initialWindow
	// Reserve future and history windows for an active set, its DH replacement,
	// and all retained previous inbound sets.
	shardReserve := (maxPrevInbound + 2) * lookahead
	shardCount := min(parallelism.Workers(maxSessions), max(1, maxTags/shardReserve))
	manager := &RatchetManager{
		shards: make([]*dataplanegarlicecies.RatchetManager, 0, shardCount),
	}
	for index := range shardCount {
		config.MaxSessions = maxSessions / shardCount
		if index < maxSessions%shardCount {
			config.MaxSessions++
		}
		config.MaxInboundTags = maxTags / shardCount
		if index < maxTags%shardCount {
			config.MaxInboundTags++
		}
		// New Sessions route by decoded ephemeral key, so each shard holds an
		// even share of the replay cache, and at least one reservation.
		config.MaxReplays = maxReplays / shardCount
		if index < maxReplays%shardCount {
			config.MaxReplays++
		}
		config.MaxReplays = max(1, config.MaxReplays)
		observer := ratchetTagObserver{manager: manager, shard: index}
		shard, err := dataplanegarlicecies.NewRatchetManagerWithTagObserver(local, config, observer)
		if err != nil {
			manager.ReleaseSensitive()
			return nil, err
		}
		manager.shards = append(manager.shards, shard)
	}
	return manager, nil
}

func (m *RatchetManager) naturalShardIndex(peer foundation.Hash) int {
	return int(binary.LittleEndian.Uint64(peer[:8]) % uint64(len(m.shards)))
}

// +checklocksread:m.routeMu
func (m *RatchetManager) locatePeerLocked(peer foundation.Hash) (int, bool) {
	primary := m.naturalShardIndex(peer)
	if m.shards[primary].HasPeer(peer) {
		return primary, true
	}
	for index, shard := range m.shards {
		if index != primary && shard.HasPeer(peer) {
			return index, true
		}
	}
	return 0, false
}

// +checklocksread:m.routeMu
func (m *RatchetManager) locateOtherPeerLocked(peer foundation.Hash, skip int) (*dataplanegarlicecies.RatchetManager, bool) {
	for index, shard := range m.shards {
		if index != skip && shard.HasPeer(peer) {
			return shard, true
		}
	}
	return nil, false
}

// +checklocksread:m.routeMu
func (m *RatchetManager) peerShardLocked(peer foundation.Hash) (int, *dataplanegarlicecies.RatchetManager) {
	if index, ok := m.locatePeerLocked(peer); ok {
		return index, m.shards[index]
	}
	index := m.naturalShardIndex(peer)
	return index, m.shards[index]
}

// HasTag reports whether the leading 8-byte session tag of packet is currently
// indexed by any shard of this RatchetManager.
func (m *RatchetManager) HasTag(packet []byte) bool {
	_, ok := m.LookupTaggedShard(packet)
	return ok
}

// LookupTaggedShard looks up the owning shard index for packet's leading 8-byte
// session tag, releasing tagShards[j].mu before returning to preserve the
// routeMu -> shards[i].mu -> tagShards[j].mu lock hierarchy.
func (m *RatchetManager) LookupTaggedShard(packet []byte) (int, bool) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 || len(packet) < 8 {
		return 0, false
	}
	var tag dataplanegarlicecies.SessionTag
	copy(tag[:], packet[:8])
	bucket := &m.tagShards[tag[0]&(ratchetTagShardCount-1)]
	bucket.mu.RLock()
	owner, indexed := bucket.routes[tag]
	bucket.mu.RUnlock()
	if !indexed || owner < 0 || owner >= len(m.shards) {
		return 0, false
	}
	return owner, true
}

// TryReceiveTaggedOnShard authenticates packet strictly as a tagged message
// (ExistingSession or NSR reply) on shardIdx without falling through to
// NewSession decryption.
func (m *RatchetManager) TryReceiveTaggedOnShard(shardIdx int, dst, packet []byte, now uint64) (RatchetResult, bool, error) {
	if m == nil || m.closed.Load() || shardIdx < 0 || shardIdx >= len(m.shards) {
		return RatchetResult{}, false, ErrRatchetClosed
	}
	return m.shards[shardIdx].TryReceiveTagged(dst, packet, now)
}

// HasActiveSession reports whether peer currently has a live, non-terminated
// ratchet session on any shard.
func (m *RatchetManager) HasActiveSession(peer foundation.Hash, now uint64) bool {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return false
	}
	primary := m.naturalShardIndex(peer)
	if m.shards[primary].HasActiveSession(peer, now) {
		return true
	}
	if len(m.shards) == 1 {
		return false
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	if m.closed.Load() {
		return false
	}
	for index, shard := range m.shards {
		if index != primary && shard.HasActiveSession(peer, now) {
			return true
		}
	}
	return false
}

// +checklocksexclude:m.routeMu
func (m *RatchetManager) packetShard(packet []byte) (int, *dataplanegarlicecies.RatchetManager) {
	if len(packet) >= 8 {
		var tag dataplanegarlicecies.SessionTag
		copy(tag[:], packet[:8])
		bucket := &m.tagShards[tag[0]&(ratchetTagShardCount-1)]
		bucket.mu.RLock()
		owner, indexed := bucket.routes[tag]
		bucket.mu.RUnlock()
		if indexed {
			return owner, m.shards[owner]
		}
	}
	// Unindexed packets are New Sessions or noise. Every encoding of one New
	// Session ephemeral key reaches the same shard and its replay cache.
	index := uint64(0)
	if key, ok := dataplanegarlicecies.NewSessionKey(packet); ok {
		index = binary.LittleEndian.Uint64(key[:8])
	} else if len(packet) >= 8 {
		index = binary.LittleEndian.Uint64(packet[:8])
	}
	shardIndex := int(index % uint64(len(m.shards)))
	return shardIndex, m.shards[shardIndex]
}

// CommitNew admits an authenticated bound New Session only after its
// Destination has been verified. Admission and shard selection are serialized
// so retained duplicates cannot consume session or tag capacity.
func (m *RatchetManager) CommitNew(candidate *NewSessionCandidate, peer foundation.Hash, now uint64) (NewSessionCommit, error) {
	if m == nil || candidate == nil || peer == (foundation.Hash{}) {
		return 0, ErrRatchet
	}
	m.routeMu.Lock()
	defer m.routeMu.Unlock()
	_, shard := m.peerShardLocked(peer)
	return shard.CommitNewSession(candidate, peer, now)
}

// RetainNew consumes a duplicate candidate if its verified peer has a recent
// session. Otherwise the caller retains the candidate for reply admission.
func (m *RatchetManager) RetainNew(candidate *NewSessionCandidate, peer foundation.Hash, now uint64) (bool, error) {
	if m == nil || candidate == nil || peer == (foundation.Hash{}) {
		return false, ErrRatchet
	}
	m.routeMu.Lock()
	defer m.routeMu.Unlock()
	_, shard := m.peerShardLocked(peer)
	return shard.RetainNewSession(candidate, peer, now)
}

func (m *RatchetManager) Stats() RatchetStats {
	var stats RatchetStats
	if m == nil {
		return stats
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	for _, shard := range m.shards {
		current := shard.Stats()
		stats.Sessions += current.Sessions
		stats.Pending += current.Pending
		stats.InboundTags += current.InboundTags
		stats.NewSessions += current.NewSessions
		stats.NewSessionReplies += current.NewSessionReplies
		stats.ExistingSessions += current.ExistingSessions
	}
	return stats
}

func (m *RatchetManager) Encrypt(dst []byte, peer foundation.Hash, remotePublic []byte, cryptoType uint16, payload []byte, now uint64) ([]byte, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return nil, ErrRatchetClosed
	}
	primary := m.naturalShardIndex(peer)
	if len(m.shards) == 1 {
		return m.shards[0].Encrypt(dst, peer, remotePublic, cryptoType, payload, now)
	}
	if packet, err := m.shards[primary].TryEncryptExisting(dst, nil, peer, payload, now); !errors.Is(err, ErrRatchetNoSession) {
		return packet, err
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	if m.closed.Load() {
		return nil, ErrRatchetClosed
	}
	_, shard := m.peerShardLocked(peer)
	return shard.Encrypt(dst, peer, remotePublic, cryptoType, payload, now)
}

func (m *RatchetManager) EncryptWithScratch(dst, plain []byte, peer foundation.Hash, remotePublic []byte, cryptoType uint16, payload []byte, now uint64) ([]byte, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return nil, ErrRatchetClosed
	}
	primary := m.naturalShardIndex(peer)
	if len(m.shards) == 1 {
		return m.shards[0].EncryptWithScratch(dst, plain, peer, remotePublic, cryptoType, payload, now)
	}
	if packet, err := m.shards[primary].TryEncryptExisting(dst, plain, peer, payload, now); !errors.Is(err, ErrRatchetNoSession) {
		return packet, err
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	if m.closed.Load() {
		return nil, ErrRatchetClosed
	}
	_, shard := m.peerShardLocked(peer)
	return shard.EncryptWithScratch(dst, plain, peer, remotePublic, cryptoType, payload, now)
}

func (m *RatchetManager) EncryptWithNewSessionPrefix(dst, plain []byte, peer foundation.Hash, remotePublic []byte, cryptoType uint16, newSessionPrefix, payload []byte, now uint64) ([]byte, bool, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return nil, false, ErrRatchetClosed
	}
	primary := m.naturalShardIndex(peer)
	if len(m.shards) == 1 {
		return m.shards[0].EncryptWithNewSessionPrefix(dst, plain, peer, remotePublic, cryptoType, newSessionPrefix, payload, now)
	}
	if packet, err := m.shards[primary].TryEncryptExisting(dst, plain, peer, payload, now); !errors.Is(err, ErrRatchetNoSession) {
		return packet, false, err
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	if m.closed.Load() {
		return nil, false, ErrRatchetClosed
	}
	_, shard := m.peerShardLocked(peer)
	return shard.EncryptWithNewSessionPrefix(dst, plain, peer, remotePublic, cryptoType, newSessionPrefix, payload, now)
}

func (m *RatchetManager) EncryptUnbound(dst []byte, remotePublic []byte, cryptoType uint16, payload []byte, now uint64) ([]byte, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return nil, ErrRatchetClosed
	}
	index := uint64(0)
	if len(remotePublic) >= 8 {
		index = binary.LittleEndian.Uint64(remotePublic[:8])
	}
	return m.shards[index%uint64(len(m.shards))].EncryptUnbound(dst, remotePublic, cryptoType, payload, now)
}

func (m *RatchetManager) EncryptUnboundWithScratch(dst, plain, remoteStatic []byte, cryptoType uint16, payload []byte, now uint64) ([]byte, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return nil, ErrRatchetClosed
	}
	index := uint64(0)
	if len(remoteStatic) >= 8 {
		index = binary.LittleEndian.Uint64(remoteStatic[:8])
	}
	return m.shards[index%uint64(len(m.shards))].EncryptUnboundWithScratch(dst, plain, remoteStatic, cryptoType, payload, now)
}

type tryEncryptExistingMode uint8

const (
	tryEncryptExistingStandard tryEncryptExistingMode = iota
	tryEncryptExistingDisjoint
	tryEncryptExistingDisjointNoNextKey
)

func (m *RatchetManager) TryEncryptExisting(dst, plain []byte, peer foundation.Hash, payload []byte, now uint64) ([]byte, error) {
	out, _, err := m.tryEncryptExisting(dst, plain, peer, payload, now, tryEncryptExistingStandard)
	return out, err
}

func (m *RatchetManager) TryEncryptExistingDisjoint(dst, plain []byte, peer foundation.Hash, payload []byte, now uint64) ([]byte, error) {
	out, _, err := m.tryEncryptExisting(dst, plain, peer, payload, now, tryEncryptExistingDisjoint)
	return out, err
}

func (m *RatchetManager) TryEncryptExistingDisjointNoNextKey(dst, plain []byte, peer foundation.Hash, payload []byte, now uint64) ([]byte, uint64, error) {
	return m.tryEncryptExisting(dst, plain, peer, payload, now, tryEncryptExistingDisjointNoNextKey)
}

func (m *RatchetManager) tryEncryptExisting(dst, plain []byte, peer foundation.Hash, payload []byte, now uint64, mode tryEncryptExistingMode) ([]byte, uint64, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return nil, 0, ErrRatchetClosed
	}
	encrypt := func(shard *dataplanegarlicecies.RatchetManager) ([]byte, uint64, error) {
		switch mode {
		case tryEncryptExistingDisjointNoNextKey:
			return shard.TryEncryptExistingDisjointNoNextKey(dst, plain, peer, payload, now)
		case tryEncryptExistingDisjoint:
			out, err := shard.TryEncryptExistingDisjoint(dst, plain, peer, payload, now)
			return out, 0, err
		default:
			out, err := shard.TryEncryptExisting(dst, plain, peer, payload, now)
			return out, 0, err
		}
	}
	primary := m.naturalShardIndex(peer)
	packet, dhSyncGen, err := encrypt(m.shards[primary])
	if !errors.Is(err, ErrRatchetNoSession) || len(m.shards) == 1 {
		return packet, dhSyncGen, err
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	if m.closed.Load() {
		return nil, 0, ErrRatchetClosed
	}
	if index, ok := m.locatePeerLocked(peer); ok {
		return encrypt(m.shards[index])
	}
	return nil, 0, err
}

func (m *RatchetManager) EncryptExisting(dst []byte, peer foundation.Hash, payload []byte, options RatchetOptions, now uint64) ([]byte, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return nil, ErrRatchetClosed
	}
	primary := m.naturalShardIndex(peer)
	packet, err := m.shards[primary].EncryptExisting(dst, peer, payload, options, now)
	if !errors.Is(err, ErrRatchetNoSession) || len(m.shards) == 1 {
		return packet, err
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	if m.closed.Load() {
		return nil, ErrRatchetClosed
	}
	if shard, ok := m.locateOtherPeerLocked(peer, primary); ok {
		return shard.EncryptExisting(dst, peer, payload, options, now)
	}
	return nil, err
}

func (m *RatchetManager) EncryptExistingWithScratch(dst, plain []byte, peer foundation.Hash, payload []byte, options RatchetOptions, now uint64) ([]byte, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return nil, ErrRatchetClosed
	}
	primary := m.naturalShardIndex(peer)
	packet, err := m.shards[primary].EncryptExistingWithScratch(dst, plain, peer, payload, options, now)
	if !errors.Is(err, ErrRatchetNoSession) || len(m.shards) == 1 {
		return packet, err
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	if m.closed.Load() {
		return nil, ErrRatchetClosed
	}
	if shard, ok := m.locateOtherPeerLocked(peer, primary); ok {
		return shard.EncryptExistingWithScratch(dst, plain, peer, payload, options, now)
	}
	return nil, err
}

func (m *RatchetManager) Receive(dst, replyDst, packet []byte, now uint64) (RatchetResult, error) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return RatchetResult{}, ErrRatchetClosed
	}
	_, shard := m.packetShard(packet)
	return shard.Receive(dst, replyDst, packet, now)
}

func (m *RatchetManager) ReceiveInto(out *RatchetResult, dst, replyDst, packet []byte, now uint64) error {
	if out != nil {
		*out = RatchetResult{}
	}
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return ErrRatchetClosed
	}
	_, shard := m.packetShard(packet)
	return shard.ReceiveInto(out, dst, replyDst, packet, now)
}

func (m *RatchetManager) ReleaseSensitive() {
	if m == nil {
		return
	}
	m.once.Do(func() {
		m.closed.Store(true)
		m.routeMu.Lock()
		defer m.routeMu.Unlock()
		for _, shard := range m.shards {
			shard.ReleaseSensitive()
		}
		for index := range m.tagShards {
			bucket := &m.tagShards[index]
			bucket.mu.Lock()
			clear(bucket.routes)
			clear(bucket.collisions)
			bucket.mu.Unlock()
		}
	})
}

// RefreshOutbound requests a new handshake on the shard that owns peer.
func (m *RatchetManager) RefreshOutbound(peer foundation.Hash) {
	if m == nil || m.closed.Load() || len(m.shards) == 0 {
		return
	}
	m.routeMu.RLock()
	defer m.routeMu.RUnlock()
	if index, ok := m.locatePeerLocked(peer); ok {
		m.shards[index].RefreshOutbound(peer)
	}
}

func (m *RatchetManager) RetirePeer(peer foundation.Hash) {
	if m == nil {
		return
	}
	m.routeMu.Lock()
	defer m.routeMu.Unlock()
	for _, shard := range m.shards {
		shard.RetirePeer(peer)
	}
}

func (m *RatchetManager) Close() error {
	m.ReleaseSensitive()
	return nil
}
