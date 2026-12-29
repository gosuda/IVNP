package garlicecies

import (
	"bytes"
	"cmp"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

const (
	ratchetTagLen                 = 8
	ratchetBlockHeader            = 3
	ratchetDateTime               = 0
	ratchetTermination            = 4
	ratchetPrevious               = 6
	ratchetNextKey                = 7
	ratchetACK                    = 8
	ratchetACKRequest             = 9
	ratchetGarlicClove            = 11
	ratchetPadding                = 254
	DefaultTagLookahead           = 512
	DefaultInitialTagWindow       = 64
	defaultMaxSessions            = 256
	defaultSessionLife            = 10 * 60 * 1000
	defaultReplayLife             = 5 * 60 * 1000
	previousSetLife               = 3 * 60 * 1000
	glareInboundDrainLife         = 10 * 1000
	maxPreviousInboundSets        = 2
	maxReceiveTagPool             = 16
	automaticDHRatchetMessages    = 4096
	newSessionRestartAge          = 2 * 60 * 1000
	unconfirmedNewSessionBurstAge = 1 * 1000
)

var (
	ErrRatchet             = errors.New("garlic/ecies: invalid ratchet packet")
	ErrRatchetClosed       = errors.New("garlic/ecies: ratchet manager is closed")
	ErrRatchetReplay       = errors.New("garlic/ecies: replayed new session")
	ErrRatchetReplayFull   = errors.New("garlic/ecies: new session replay cache full")
	ErrRatchetExpired      = errors.New("garlic/ecies: ratchet session expired")
	ErrRatchetNoSession    = errors.New("garlic/ecies: no ratchet session")
	ErrRatchetTagExhausted = errors.New("garlic/ecies: ratchet tag set exhausted")
)

// RatchetConfig limits destination-local ratchet state. SessionLifetime is an
// idle timeout. Times are Unix milliseconds; durations are milliseconds.
// CryptoTypes orders the accepted New Session formats. An empty set enables
// ML-KEM-768/X25519, ML-KEM-1024/X25519, then X25519.
type RatchetConfig struct {
	CryptoTypes []uint16
	MaxSessions int
	// MaxInboundTags bounds registered receive tags, including retained history.
	// Nonpositive selects InboundTagBudget for MaxSessions.
	MaxInboundTags int
	// TagLookahead is the largest forward window; nonpositive selects
	// DefaultTagLookahead. Up to the same number of earlier indices are retained
	// when the tag budget allows.
	TagLookahead int
	// InitialTagWindow is the forward window of a new receive tag set. It grows
	// with the indices the peer uses, up to TagLookahead. Nonpositive selects
	// DefaultInitialTagWindow, limited to TagLookahead.
	InitialTagWindow int
	// DHRatchetMessages sets the base message count before triggering an
	// automatic outbound DH ratchet (sampled uniformly within +/-25% per
	// outbound tag set). Nonpositive selects automaticDHRatchetMessages (4096).
	DHRatchetMessages int
	// MaxPreviousInboundSets bounds how many superseded inbound DH tag sets are
	// retained simultaneously for late/reordered packets. Nonpositive selects
	// maxPreviousInboundSets (2).
	MaxPreviousInboundSets int
	SessionLifetime        uint64
	// ReplayLifetime is the minimum time a received New Session ephemeral key
	// stays reserved. A reservation also lasts until the message's DateTime
	// block stops passing validation (up to 421 s after receipt).
	ReplayLifetime uint64
	// MaxReplays bounds the New Session ephemeral keys held in the replay
	// cache. When it is full, further New Sessions are refused with
	// ErrRatchetReplayFull until reservations expire; nonpositive selects
	// 16384.
	MaxReplays int
	Metrics    *observability.Registry
}

// InboundTagBudget derives the receive tag budget for maxSessions sessions:
// each holds an initial window and an equal reordering history, and one
// session can grow to a full lookahead window while a DH replacement is live.
func InboundTagBudget(maxSessions, lookahead, initialWindow int) (int, error) {
	return InboundTagBudgetWithHistory(maxSessions, lookahead, initialWindow, maxPreviousInboundSets)
}

// InboundTagBudgetWithHistory derives the receive tag budget for maxSessions
// sessions with up to maxPrevInbound retained previous inbound DH tag sets.
func InboundTagBudgetWithHistory(maxSessions, lookahead, initialWindow, maxPrevInbound int) (int, error) {
	if maxPrevInbound <= 0 {
		maxPrevInbound = maxPreviousInboundSets
	}
	badSessions := maxSessions <= 0 || maxPrevInbound > 16
	badLookahead := lookahead <= 0 || lookahead > 65536
	badInitial := initialWindow <= 0 || initialWindow > lookahead
	if badSessions || badLookahead || badInitial {
		return 0, ErrRatchet
	}
	reserve, perSession := (maxPrevInbound+2)*lookahead, 2*initialWindow
	if maxSessions > (int(^uint(0)>>1)-reserve)/perSession {
		return 0, ErrRatchet
	}
	return maxSessions*perSession + reserve, nil
}

// ACK identifies an Existing Session message acknowledged in-band.
type ACK struct{ TagSet, Message uint16 }

// RatchetOptions controls protocol blocks on an Existing Session message.
type RatchetOptions struct {
	ACKs       []ACK
	ACKRequest bool
	Terminate  bool
	RequestDH  bool
}

// RatchetResult aliases caller buffers. A non-nil Candidate owns an
// authenticated bound New Session until CommitNewSession or Discard consumes
// it. Callers must consume every candidate before releasing the aliased buffers.
type RatchetResult struct {
	Payload        []byte
	Reply          []byte
	ACKs           []ACK
	ACKRequests    []ACK
	Candidate      *NewSessionCandidate
	Peer           foundation.Hash
	inlineACKs     [4]ACK
	inlineACKReqs  [4]ACK
	NewSession     bool
	Terminated     bool
	ReplyRequested bool
	DHStep         bool
	TagMatched     bool
}

// SessionTag is the non-secret routing prefix of an ECIES ratchet packet.
type SessionTag [ratchetTagLen]byte

// TagObserver mirrors live one-time receive tags into the destination-level
// shard index. Callbacks run while the owning RatchetManager is locked.
type TagObserver interface {
	TagAdded(SessionTag)
	TagRemoved(SessionTag)
}

// NewSessionCommit reports the final admission decision for an authenticated
// bound New Session.
type NewSessionCommit uint8

const (
	newSessionCommitInvalid NewSessionCommit = iota
	NewSessionInstalled
	NewSessionRetained
	NewSessionReplaced
)

// NewSessionCandidate owns derived ratchet state outside the session and tag
// maps. Discard is idempotent and is a no-op after commit or retention.
type NewSessionCandidate struct {
	mu sync.Mutex
	// +checklocks:mu
	owner foundation.Hash
	// +checklocks:mu
	session *session
}

// Discard clears an uncommitted New Session candidate.
func (c *NewSessionCandidate) Discard() {
	if c == nil {
		return
	}
	c.mu.Lock()
	session := c.session
	c.session = nil
	c.owner = foundation.Hash{}
	c.mu.Unlock()
	releaseSession(session)
}

func (c *NewSessionCandidate) take(owner foundation.Hash) (*session, error) {
	if c == nil || owner == (foundation.Hash{}) {
		return nil, ErrRatchet
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil || c.owner != owner {
		return nil, ErrRatchet
	}
	session := c.session
	c.session = nil
	c.owner = foundation.Hash{}
	return session, nil
}

// tagEntry is pointer-free (noscan) so staging scratch slices stay off the GC
// mark graph.
type tagEntry struct {
	tag [ratchetTagLen]byte
	key [32]byte
	n   uint16
}

type tagSet struct {
	receiveTags        []receiveTag
	previous           *tagSet
	owner              *session
	expires            uint64
	oldUntil           uint64
	next               uint32
	dhRatchetThreshold uint32
	receivedHighWater  uint32
	receiveFloor       uint32
	window             uint32
	handleID           uint32
	handleGen          uint32
	id                 uint16
	glareDrain         bool
	root               [32]byte
	nextRoot           [32]byte
	tagChain           [32]byte
	tagConst           [32]byte
	keyChain           [32]byte
}

type tagSetSlot struct {
	set *tagSet
	gen uint32
}

// sessionDH holds cold DH ratchet state, allocated lazily when the first DH
// rotation starts or arrives (once every 4,096 messages).
type sessionDH struct {
	forward dhRatchet
	reverse dhRatchet
	syncGen uint64
}

type session struct {
	outbound         *tagSet
	inbound          *tagSet
	dh               *sessionDH
	expires          uint64
	created          uint64
	seq              uint64
	refreshAfter     uint64
	refreshAttempted bool
	initiator        bool
	confirmed        bool
	terminated       bool
	peer             foundation.Hash
}

func (s *session) ensureDH() *sessionDH {
	if s.dh == nil {
		s.dh = &sessionDH{
			forward: dhRatchet{localKeyID: -1, remoteKeyID: -1},
			reverse: dhRatchet{localKeyID: -1, remoteKeyID: -1},
		}
	}
	return s.dh
}

func (s *session) forwardDHSending() bool {
	return s.dh != nil && s.dh.forward.send
}

func (s *session) reverseDHSending() bool {
	return s.dh != nil && s.dh.reverse.send
}

// Each traffic direction has its own key pair and NextKey exchange.
type dhRatchet struct {
	localKey    *cryptography.X25519PrivateKey
	remoteKey   *ecdh.PublicKey
	localKeyID  int
	remoteKeyID int
	received    nextKey
	pending     nextKey
	send        bool
}

type nextKey struct {
	flags byte
	id    uint16
	key   [32]byte
}

func (k nextKey) size() int {
	if k.flags&1 != 0 {
		return ratchetNextKeyBlockLen
	}
	return 6
}

func (k nextKey) appendTo(dst []byte) int {
	size := k.size()
	dst[0] = ratchetNextKey
	binary.BigEndian.PutUint16(dst[1:3], uint16(size-3))
	dst[3] = k.flags
	binary.BigEndian.PutUint16(dst[4:6], k.id)
	if k.flags&1 != 0 {
		copy(dst[6:38], k.key[:])
	}
	return size
}

type pendingInitiator struct {
	handshake *Initiator
	peer      foundation.Hash
	seq       uint64
	expires   uint64
	recovery  bool
}

// existingDelivery captures the recovery cutoff when the packet arrives,
// before authentication releases the lock and another write can start.
type existingDelivery struct {
	setID, gen   uint32
	setWireID, n uint16
	refreshAfter uint64
}

func (d existingDelivery) completeRefresh(s *session) {
	if d.refreshAfter != 0 && d.refreshAfter == s.refreshAfter {
		s.refreshAfter = 0
		s.refreshAttempted = false
	}
}

type existingEncryptPlan struct {
	tag        [ratchetTagLen]byte
	key        [32]byte
	n          uint16
	blocksLen  int
	forwardNK  nextKey
	reverseNK  nextKey
	hasForward bool
	hasReverse bool
	sentDH     bool
}

type receiveDispatch uint8

const (
	receiveDispatchNone receiveDispatch = iota
	receiveDispatchExisting
	receiveDispatchReply
	receiveDispatchNew
)

type parsedExisting struct {
	acks               []ACK
	ackRequests        []ACK
	inlineNextKeys     [2]nextKey
	extraNextKeys      []nextKey
	inlineNextKeyCount int
	terminated         bool
	replyRequested     bool
}

type parsedNewSession struct {
	application []byte
	reply       []byte
	session     *session
	peer        foundation.Hash
	acceptUntil uint64
	cryptoType  uint16
	bound       bool
}

// RatchetStats is a consistent, non-sensitive snapshot of one destination's
// ECIES session state and authenticated receive transitions.
type RatchetStats struct {
	Sessions          int
	Pending           int
	InboundTags       int
	NewSessions       uint64
	NewSessionReplies uint64
	ExistingSessions  uint64
}

// RatchetManager owns all ECIES state for exactly one LocalDestination. It is
// safe for concurrent send/receive calls; packet buffers always remain owned by
// the caller. Session tags are removed before AEAD verification, so a replay or
// forgery can never be retried as either an Existing or New Session.
//
// Lock hierarchy: RatchetManager.mu -> NewSessionCandidate.mu (in RetainNewSession)
// and RatchetManager.mu -> TagObserver callbacks.
type RatchetManager struct {
	// +checklocks:mu
	sessions map[foundation.Hash]*session
	// +checklocks:mu
	inbound inboundTagTable
	// +checklocks:mu
	tagSets []tagSetSlot
	// +checklocks:mu
	freeTagSets []uint32
	// +checklocks:mu
	freeReceiveTags [][]receiveTag
	// +checklocks:mu
	pending map[[ratchetTagLen]byte]pendingInitiator
	// +checklocks:mu
	tagObserver TagObserver
	// +checklocks:mu
	windowScratch []tagEntry
	// +checklocks:mu
	windowTags map[[ratchetTagLen]byte]struct{}
	// +checklocks:mu
	replays replayFilter
	// +checklocks:mu
	config RatchetConfig

	// +checklocks:mu
	newSessions uint64
	// +checklocks:mu
	newSessionReplies uint64
	// +checklocks:mu
	existingSessions uint64
	// +checklocks:mu
	sessionSeq uint64
	// +checklocks:mu
	dhSyncSeq uint64
	// +checklocks:mu
	nextExpiry uint64
	// +checklocks:mu
	cryptoCount int
	// flightState packs in-flight unlocked crypto count in bits 0..61 and
	// flightClosingBit in bit 62.
	flightState atomic.Int64
	// +checklocks:mu
	drained chan struct{}

	metrics *observability.Registry
	mu      sync.Mutex
	owner   foundation.Hash
	// +checklocks:mu
	private [32]byte
	// +checklocks:mu
	staticPub [32]byte
	// +checklocks:mu
	cryptoTypes [3]uint16
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	hasTerminated bool
}

// NewRatchetManager creates destination-scoped ECIES state. The local private
// key is copied from LocalDestination and never retained by reference.
func NewRatchetManager(local *foundation.LocalDestination, config RatchetConfig) (*RatchetManager, error) {
	return newRatchetManager(local, config, nil)
}

// NewRatchetManagerWithTagObserver creates a manager whose live receive tags
// are mirrored into a caller-owned routing index.
func NewRatchetManagerWithTagObserver(local *foundation.LocalDestination, config RatchetConfig, observer TagObserver) (*RatchetManager, error) {
	if observer == nil {
		return nil, ErrRatchet
	}
	return newRatchetManager(local, config, observer)
}

func newRatchetManager(local *foundation.LocalDestination, config RatchetConfig, observer TagObserver) (*RatchetManager, error) {
	if local == nil {
		return nil, ErrRatchet
	}
	if len(config.CryptoTypes) == 0 {
		config.CryptoTypes = []uint16{6, 7, 4}
	}
	if len(config.CryptoTypes) > 3 {
		return nil, ErrRatchet
	}
	var cryptoTypes [3]uint16
	for i, cryptoType := range config.CryptoTypes {
		if cryptoType != 4 && cryptoType != 6 && cryptoType != 7 {
			return nil, ErrRatchet
		}
		for j := range i {
			if cryptoTypes[j] == cryptoType {
				return nil, ErrRatchet
			}
		}
		cryptoTypes[i] = cryptoType
	}
	if config.MaxSessions <= 0 {
		config.MaxSessions = defaultMaxSessions
	}
	if config.TagLookahead <= 0 {
		config.TagLookahead = DefaultTagLookahead
	}
	if config.InitialTagWindow <= 0 {
		config.InitialTagWindow = min(DefaultInitialTagWindow, config.TagLookahead)
	}
	if config.MaxPreviousInboundSets < 0 || config.MaxPreviousInboundSets > 16 {
		return nil, ErrRatchet
	}
	if config.MaxPreviousInboundSets == 0 {
		config.MaxPreviousInboundSets = maxPreviousInboundSets
	}
	if config.DHRatchetMessages < 0 || config.DHRatchetMessages > 32768 {
		return nil, ErrRatchet
	}
	if config.DHRatchetMessages == 0 {
		config.DHRatchetMessages = automaticDHRatchetMessages
	}
	if config.MaxInboundTags <= 0 {
		budget, err := InboundTagBudgetWithHistory(config.MaxSessions, config.TagLookahead, config.InitialTagWindow, config.MaxPreviousInboundSets)
		if err != nil {
			return nil, err
		}
		config.MaxInboundTags = budget
	}
	if config.TagLookahead > config.MaxInboundTags || config.TagLookahead > 65536 || config.InitialTagWindow > config.TagLookahead {
		return nil, ErrRatchet
	}
	if config.SessionLifetime == 0 {
		config.SessionLifetime = defaultSessionLife
	}
	if config.ReplayLifetime == 0 {
		config.ReplayLifetime = defaultReplayLife
	}
	if config.MaxReplays <= 0 {
		config.MaxReplays = defaultMaxReplays
	}
	var private [32]byte
	if err := local.CopyCryptoPrivate(foundation.CryptoX25519, private[:]); err != nil {
		return nil, err
	}
	staticPub, err := local.CryptoPublic(foundation.CryptoX25519)
	if err != nil {
		clear(private[:])
		return nil, err
	}
	cryptoCount := len(config.CryptoTypes)
	config.CryptoTypes = nil
	return &RatchetManager{
		owner:       local.Hash(),
		private:     private,
		staticPub:   staticPub,
		cryptoTypes: cryptoTypes,
		cryptoCount: cryptoCount,
		config:      config,
		metrics:     config.Metrics,
		tagObserver: observer,
		sessions:    make(map[foundation.Hash]*session),
		pending:     make(map[[ratchetTagLen]byte]pendingInitiator),
		replays:     newReplayFilter(config.ReplayLifetime, config.MaxReplays),
		nextExpiry:  ^uint64(0),
	}, nil
}

// +checklocks:m.mu
func (m *RatchetManager) noteExpiryLocked(expires uint64) {
	if expires < m.nextExpiry {
		m.nextExpiry = expires
	}
}

const flightClosingBit int64 = 1 << 62

// +checklocks:m.mu
func (m *RatchetManager) releaseInFlightLocked() {
	after := m.flightState.Add(-1)
	if after == flightClosingBit && m.drained != nil {
		close(m.drained)
		m.drained = nil
	}
}

// +checklocksexclude:m.mu
func (m *RatchetManager) releaseInFlight() bool {
	after := m.flightState.Add(-1)
	if after == flightClosingBit {
		m.mu.Lock()
		if m.flightState.Load() == flightClosingBit && m.drained != nil {
			close(m.drained)
			m.drained = nil
		}
		m.mu.Unlock()
	}
	return after&flightClosingBit != 0
}

// +checklocks:m.mu
func (m *RatchetManager) registerInboundTagSetLocked(set *tagSet) {
	if set == nil || set.handleGen != 0 {
		return
	}
	var id uint32
	if n := len(m.freeTagSets); n > 0 {
		id = m.freeTagSets[n-1]
		m.freeTagSets = m.freeTagSets[:n-1]
	} else {
		id = uint32(len(m.tagSets))
		m.tagSets = append(m.tagSets, tagSetSlot{})
	}
	gen := cmp.Or((m.tagSets[id].gen+1)&tagMetaGenMask, uint32(1))
	m.tagSets[id] = tagSetSlot{set: set, gen: gen}
	set.handleID = id
	set.handleGen = gen
}

// +checklocks:m.mu
func (m *RatchetManager) unregisterInboundTagSetLocked(set *tagSet) {
	if set == nil || set.handleGen == 0 {
		return
	}
	id := set.handleID
	if int(id) < len(m.tagSets) && m.tagSets[id].set == set && m.tagSets[id].gen == set.handleGen {
		m.tagSets[id].set = nil
		m.tagSets[id].gen = cmp.Or((m.tagSets[id].gen+1)&tagMetaGenMask, uint32(1))
		m.freeTagSets = append(m.freeTagSets, id)
	}
	set.handleID = 0
	set.handleGen = 0
}

// +checklocks:m.mu
func (m *RatchetManager) tagSetByHandleLocked(id, gen uint32) *tagSet {
	if gen == 0 || int(id) >= len(m.tagSets) {
		return nil
	}
	slot := m.tagSets[id]
	if slot.gen != gen {
		return nil
	}
	return slot.set
}

// +checklocks:m.mu
func (m *RatchetManager) addInboundTagLocked(set *tagSet, entry tagEntry) {
	if set != nil && set.handleGen == 0 {
		m.registerInboundTagSetLocked(set)
	}
	var setID, gen uint32
	if set != nil {
		setID, gen = set.handleID, set.handleGen
	}
	m.inbound.put(tagToUint64(entry.tag), entry.key, packTagMeta(setID, gen, entry.n))
	if set != nil {
		m.recordInboundLocked(set, entry.tag, entry.n)
	}
	if m.tagObserver != nil {
		m.tagObserver.TagAdded(SessionTag(entry.tag))
	}
}

// +checklocks:m.mu
func (m *RatchetManager) removeInboundTagLocked(tag [ratchetTagLen]byte) {
	meta, exists := m.inbound.delete(tagToUint64(tag))
	if !exists {
		return
	}
	setID, gen, n := unpackTagMeta(meta)
	if set := m.tagSetByHandleLocked(setID, gen); set != nil {
		set.forgetInbound(tag, n)
	}
	if m.tagObserver != nil {
		m.tagObserver.TagRemoved(SessionTag(tag))
	}
}

// +checklocks:m.mu
func (m *RatchetManager) clearAllInboundLocked() {
	if m.tagObserver != nil && m.inbound.len() > 0 {
		for wordIdx, word := range m.inbound.occ {
			base := uint64(wordIdx) << 6
			for word != 0 {
				bit := uint64(bits.TrailingZeros64(word))
				m.tagObserver.TagRemoved(SessionTag(uint64ToTag(m.inbound.tags[base+bit])))
				word &= word - 1
			}
		}
	}
	m.inbound.releaseSensitive()
	for index := range m.tagSets {
		if m.tagSets[index].set != nil {
			releaseTagSet(m.tagSets[index].set)
		}
	}
	clear(m.tagSets)
	m.tagSets = nil
	clear(m.freeTagSets)
	m.freeTagSets = nil
}

// Keep up to half the pending slots (rounded up) for delayed replies to
// this peer. At capacity only this peer's own recovery can be replaced.
//
// +checklocks:m.mu
func (m *RatchetManager) recoveryReplacementLocked(next pendingInitiator) (oldest [ratchetTagLen]byte, replace bool) {
	if !next.recovery {
		return oldest, false
	}
	var count int
	var oldestSeq uint64
	for tag, p := range m.pending {
		if !p.recovery || p.peer != next.peer {
			continue
		}
		if count == 0 || p.seq < oldestSeq {
			oldest, oldestSeq = tag, p.seq
		}
		count++
	}
	capacity := m.config.MaxSessions
	limit := capacity - capacity/2
	return oldest, count >= limit || (count > 0 && len(m.pending) >= capacity)
}

// +checklocks:m.mu
func (m *RatchetManager) existingDeliveryLocked(set *tagSet, setID, gen uint32, n uint16) existingDelivery {
	d := existingDelivery{setID: setID, gen: gen, setWireID: set.id, n: n}
	if s := set.owner; s != nil && s.refreshAttempted {
		d.refreshAfter = s.refreshAfter
	}
	return d
}

// +checklocks:m.mu
func (m *RatchetManager) addPendingTagLocked(tag [ratchetTagLen]byte, pending pendingInitiator) {
	m.pending[tag] = pending
	m.noteExpiryLocked(pending.expires)
	if m.tagObserver != nil {
		m.tagObserver.TagAdded(SessionTag(tag))
	}
}

// +checklocks:m.mu
func (m *RatchetManager) removePendingTagLocked(tag [ratchetTagLen]byte) {
	if _, exists := m.pending[tag]; !exists {
		return
	}
	delete(m.pending, tag)
	if m.tagObserver != nil {
		m.tagObserver.TagRemoved(SessionTag(tag))
	}
}

// CommitNewSession atomically retains a recent session or installs the
// authenticated candidate under peer. The candidate is consumed on every
// decision made for a matching local destination.
func (m *RatchetManager) CommitNewSession(candidate *NewSessionCandidate, peer foundation.Hash, now uint64) (NewSessionCommit, error) {
	if m == nil || candidate == nil || peer == (foundation.Hash{}) {
		return newSessionCommitInvalid, ErrRatchet
	}
	session, err := candidate.take(m.owner)
	if err != nil {
		return newSessionCommitInvalid, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.checkLocked(now); err != nil {
		releaseSession(session)
		return newSessionCommitInvalid, err
	}
	old := m.sessions[peer]
	if recentSession(old, now) {
		releaseSession(session)
		return NewSessionRetained, nil
	}
	session.peer = peer
	m.sessionSeq++
	session.seq = m.sessionSeq
	if err = m.installSessionLocked(session, now); err != nil {
		releaseSession(session)
		return newSessionCommitInvalid, err
	}
	if old != nil {
		return NewSessionReplaced, nil
	}
	return NewSessionInstalled, nil
}

// RetainNewSession consumes the candidate only when a recent peer session can
// be kept without installing keys or sending another New Session Reply.
func (m *RatchetManager) RetainNewSession(candidate *NewSessionCandidate, peer foundation.Hash, now uint64) (bool, error) {
	if m == nil || candidate == nil || peer == (foundation.Hash{}) {
		return false, ErrRatchet
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkLocked(now); err != nil {
		return false, err
	}
	if !recentSession(m.sessions[peer], now) {
		return false, nil
	}
	session, err := candidate.take(m.owner)
	if err != nil {
		return false, err
	}
	releaseSession(session)
	return true, nil
}

func sessionLive(current *session, now uint64) bool {
	if current == nil || current.terminated || current.expires < now {
		return false
	}
	if current.inbound == nil || current.outbound == nil {
		return false
	}
	return current.inbound.expires >= now && current.outbound.expires >= now
}

func recentSession(current *session, now uint64) bool {
	if !sessionLive(current, now) || now < current.created {
		return false
	}
	maxAge := uint64(unconfirmedNewSessionBurstAge)
	if current.confirmed {
		maxAge = newSessionRestartAge
	}
	return now-current.created <= maxAge
}

// OwnsTag reports whether tag currently addresses an inbound or pending
// session. It enables destination-level lock sharding without exposing keys.
func (m *RatchetManager) OwnsTag(tag []byte) bool {
	if m == nil || len(tag) < ratchetTagLen {
		return false
	}
	var key [ratchetTagLen]byte
	copy(key[:], tag[:ratchetTagLen])
	tagU64 := tagToUint64(key)
	m.mu.Lock()
	inbound := m.inbound.contains(tagU64)
	_, pending := m.pending[key]
	owned := !m.closed && (inbound || pending)
	m.mu.Unlock()
	return owned
}

// HasPeer reports whether this shard owns an established peer session.
func (m *RatchetManager) HasPeer(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	session := m.sessions[peer]
	owned := !m.closed && session != nil && !session.terminated
	m.mu.Unlock()
	return owned
}

// Stats returns bounded state counts without exposing ratchet keys or tags.
func (m *RatchetManager) Stats() RatchetStats {
	if m == nil {
		return RatchetStats{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return RatchetStats{
		Sessions:          len(m.sessions),
		Pending:           len(m.pending),
		InboundTags:       m.inbound.len(),
		NewSessions:       m.newSessions,
		NewSessionReplies: m.newSessionReplies,
		ExistingSessions:  m.existingSessions,
	}
}

// Encrypt starts a bound New Session when peer has no usable outbound session
// or needs a refresh. Otherwise it emits an Existing Session. remotePublic is the selected LS2
// encryption key and cryptoType must be 4, 6, or 7.
func (m *RatchetManager) Encrypt(dst []byte, peer foundation.Hash, remotePublic []byte, cryptoType uint16, payload []byte, now uint64) ([]byte, error) {
	packet, _, err := m.encrypt(dst, nil, peer, remotePublic, cryptoType, nil, payload, now)
	return packet, err
}

// EncryptWithScratch is Encrypt with caller-owned steady-state plaintext
// storage. New Session handshakes may still use their handshake workspace;
// established sessions do not allocate a per-message block buffer.
func (m *RatchetManager) EncryptWithScratch(dst, plain []byte, peer foundation.Hash, remotePublic []byte, cryptoType uint16, payload []byte, now uint64) ([]byte, error) {
	packet, _, err := m.encrypt(dst, plain, peer, remotePublic, cryptoType, nil, payload, now)
	return packet, err
}

// EncryptWithNewSessionPrefix encrypts payload for peer, atomically prepending
// newSessionPrefix before payload whenever this call emits a New Session
// (whether for a new peer, an expired session, or an exhausted ratchet).
// Established sessions encrypt payload alone with zero prefix overhead.
func (m *RatchetManager) EncryptWithNewSessionPrefix(dst, plain []byte, peer foundation.Hash, remotePublic []byte, cryptoType uint16, newSessionPrefix, payload []byte, now uint64) ([]byte, bool, error) {
	return m.encrypt(dst, plain, peer, remotePublic, cryptoType, newSessionPrefix, payload, now)
}

// RatchetEncryptBufferSizes bounds EncryptWithScratch output and plaintext
// workspace across new sessions and automatic DH rotation. Unbound encryption
// needs only the output buffer. Bounds include partial-error writes.
func RatchetEncryptBufferSizes(payloadLen int, cryptoType uint16) (packet, plain int, err error) {
	if payloadLen < 0 || payloadLen > foundation.I2NPI2PDMaxPayload {
		return 0, 0, ErrRatchet
	}
	hybridLen := 0
	if cryptoType != 4 {
		params, known := cryptography.Parameters(cryptoType)
		if !known || (cryptoType != 6 && cryptoType != 7) {
			return 0, 0, ErrRatchet
		}
		hybridLen = params.PublicKeySize + cryptography.ChaChaTagSize
	}
	plain = payloadLen + 2*ratchetNextKeyBlockLen
	newSessionLen := newSessionEphemeralLen + hybridLen + staticSectionLen + minNewSessionPayload + payloadLen + cryptography.ChaChaTagSize
	return max(newSessionLen, ratchetTagLen+plain+cryptography.ChaChaTagSize), plain, nil
}

const (
	ratchetNextKeyBlockLen     = 3 + 35
	maxGarlicCiphertextPayload = foundation.I2NPI2PDMaxPayload - 4
)

// RatchetExistingBufferSizes bounds TryEncryptExisting output and plaintext
// scratch sizes for an already-established ExistingSession, including 76-byte
// headroom for automatic DH NextKey rotation while clamping to the maximum
// I2NP garlic ciphertext payload.
func RatchetExistingBufferSizes(payloadLen int) (dstLen, plainLen int, err error) {
	const maxExistingPlain = maxGarlicCiphertextPayload - ratchetTagLen - cryptography.ChaChaTagSize
	if payloadLen < 0 || payloadLen > maxExistingPlain {
		return 0, 0, ErrRatchet
	}
	plainLen = min(payloadLen+2*ratchetNextKeyBlockLen, maxExistingPlain)
	dstLen = min(ratchetTagLen+payloadLen+2*ratchetNextKeyBlockLen+cryptography.ChaChaTagSize, maxGarlicCiphertextPayload)
	return dstLen, plainLen, nil
}

// HasActiveSession reports whether peer currently has a live, non-terminated
// ratchet session on this manager at timestamp now.
//
// +checklocksexclude:m.mu
func (m *RatchetManager) HasActiveSession(peer foundation.Hash, now uint64) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	active := !m.closed && sessionLive(m.sessions[peer], now)
	m.mu.Unlock()
	return active
}

type tryEncryptMode uint8

const (
	tryEncryptStandard tryEncryptMode = iota
	tryEncryptDisjoint
	tryEncryptDisjointNoNextKey
)

// TryEncryptExisting encrypts payload on an established session for peer using
// the automatic DH rotation and expiry-discard policy of Encrypt and
// EncryptWithScratch. If no usable established session exists on this manager,
// it returns ErrRatchetNoSession without starting a New Session.
func (m *RatchetManager) TryEncryptExisting(dst, plain []byte, peer foundation.Hash, payload []byte, now uint64) ([]byte, error) {
	out, _, err := m.tryEncryptExisting(dst, plain, peer, payload, now, tryEncryptStandard)
	return out, err
}

// TryEncryptExistingDisjoint is TryEncryptExisting for callers that guarantee
// dst and payload reside in disjoint buffers, allowing direct AEAD sealing of
// payload without an intermediate plaintext copy when no extra blocks are
// appended.
func (m *RatchetManager) TryEncryptExistingDisjoint(dst, plain []byte, peer foundation.Hash, payload []byte, now uint64) ([]byte, error) {
	out, _, err := m.tryEncryptExisting(dst, plain, peer, payload, now, tryEncryptDisjoint)
	return out, err
}

// +checklocks:m.mu
func (m *RatchetManager) maxPreviousInboundSetsLocked() int {
	if m.config.MaxPreviousInboundSets > 0 {
		return m.config.MaxPreviousInboundSets
	}
	return maxPreviousInboundSets
}

// +checklocks:m.mu
func (m *RatchetManager) outboundDHThresholdLocked(out *tagSet) (uint32, error) {
	if out.dhRatchetThreshold != 0 {
		return out.dhRatchetThreshold, nil
	}
	base := m.config.DHRatchetMessages
	if base <= 0 {
		base = automaticDHRatchetMessages
	}
	jitter := base / 4
	minThr := max(base-jitter, 1)
	maxThr := min(base+jitter, 65000)
	span := uint32(maxThr - minThr + 1)
	var raw [4]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return 0, err
	}
	thr := uint32(minThr) + (binary.LittleEndian.Uint32(raw[:]) % span)
	out.dhRatchetThreshold = thr
	return thr, nil
}

// TryEncryptExistingDisjointNoNextKey is TryEncryptExistingDisjoint for large
// unreliable datagrams that must stay below a strict wire-MTU ceiling. It
// still triggers automatic forward DH rotation when due, but omits both
// forward and reverse NextKey blocks from the returned packet and reports a
// non-zero monotonic dhSyncGen whenever either direction has a pending NextKey
// block that the caller should flush via a separate small reliable packet.
func (m *RatchetManager) TryEncryptExistingDisjointNoNextKey(dst, plain []byte, peer foundation.Hash, payload []byte, now uint64) ([]byte, uint64, error) {
	return m.tryEncryptExisting(dst, plain, peer, payload, now, tryEncryptDisjointNoNextKey)
}

// +checklocks:m.mu
func (m *RatchetManager) outboundSessionLocked(peer foundation.Hash) *session {
	s := m.sessions[peer]
	if s == nil || s.terminated || s.refreshAfter != 0 {
		return nil
	}
	return s
}

func (m *RatchetManager) tryEncryptExisting(dst, plain []byte, peer foundation.Hash, payload []byte, now uint64, mode tryEncryptMode) ([]byte, uint64, error) {
	if m == nil {
		return nil, 0, ErrRatchetClosed
	}
	disjoint := mode != tryEncryptStandard
	omitNextKey := mode == tryEncryptDisjointNoNextKey
	m.mu.Lock()
	if err := m.checkLocked(now); err != nil {
		m.mu.Unlock()
		return nil, 0, err
	}
	established := m.outboundSessionLocked(peer)
	if established == nil || established.expires < now {
		m.mu.Unlock()
		return nil, 0, ErrRatchetNoSession
	}
	options := RatchetOptions{}
	if established.outbound != nil && !established.forwardDHSending() {
		threshold, thrErr := m.outboundDHThresholdLocked(established.outbound)
		if thrErr != nil {
			m.mu.Unlock()
			return nil, 0, thrErr
		}
		if established.outbound.next >= threshold {
			options.RequestDH = true
		}
	}
	plan, err := m.prepareExistingEncryptLocked(len(dst), established, len(payload), options, now, omitNextKey)
	if err == nil {
		var dhSyncGen uint64
		if omitNextKey && (established.forwardDHSending() || established.reverseDHSending()) {
			dhSyncGen = established.dh.syncGen
		}
		m.flightState.Add(1)
		m.mu.Unlock()
		out, sealErr := m.sealExistingEncrypt(dst, plain, payload, options, &plan, disjoint)
		return out, dhSyncGen, sealErr
	}
	if errors.Is(err, ErrRatchetTagExhausted) || errors.Is(err, ErrRatchetExpired) {
		m.discardSessionLocked(peer, established)
		m.mu.Unlock()
		return nil, 0, ErrRatchetNoSession
	}
	m.mu.Unlock()
	return nil, 0, err
}

func validNewSessionParams(remotePublic []byte, cryptoType uint16) bool {
	if len(remotePublic) != 32 {
		return false
	}
	return cryptoType == 4 || cryptoType == 6 || cryptoType == 7
}

func tagSetExpired(set *tagSet, now uint64) bool {
	if set == nil || set.expires < now {
		return true
	}
	return set.oldUntil != 0 && set.oldUntil < now
}

func (m *RatchetManager) encrypt(dst, scratch []byte, peer foundation.Hash, remotePublic []byte, cryptoType uint16, newSessionPrefix, payload []byte, now uint64) ([]byte, bool, error) {
	if m == nil {
		return nil, false, ErrRatchetClosed
	}
	var priv [32]byte
	m.mu.Lock()
	if err := m.checkLocked(now); err != nil {
		m.mu.Unlock()
		return nil, false, err
	}
	if established := m.outboundSessionLocked(peer); established != nil && established.expires >= now {
		options := RatchetOptions{}
		if established.outbound != nil && !established.forwardDHSending() {
			threshold, thrErr := m.outboundDHThresholdLocked(established.outbound)
			if thrErr != nil {
				m.mu.Unlock()
				return nil, false, thrErr
			}
			if established.outbound.next >= threshold {
				options.RequestDH = true
			}
		}
		plan, err := m.prepareExistingEncryptLocked(len(dst), established, len(payload), options, now, false)
		if err == nil {
			m.flightState.Add(1)
			m.mu.Unlock()
			packet, sealErr := m.sealExistingEncrypt(dst, scratch, payload, options, &plan, false)
			return packet, false, sealErr
		}
		if !errors.Is(err, ErrRatchetTagExhausted) && !errors.Is(err, ErrRatchetExpired) {
			m.mu.Unlock()
			return nil, false, err
		}
		// Expired directions and an exhausted unacknowledged DH step require a
		// fresh handshake with the current LeaseSet key.
		m.discardSessionLocked(peer, established)
	}
	if !validNewSessionParams(remotePublic, cryptoType) {
		m.mu.Unlock()
		return nil, false, ErrRatchet
	}
	s := m.sessions[peer]
	pending := pendingInitiator{
		peer:     peer,
		expires:  now + m.config.ReplayLifetime,
		recovery: s != nil && s.refreshAfter != 0,
	}
	if len(m.pending) >= m.config.MaxSessions {
		if _, replace := m.recoveryReplacementLocked(pending); !replace {
			m.mu.Unlock()
			return nil, false, ErrRatchet
		}
	}
	m.sessionSeq++
	pending.seq = m.sessionSeq
	priv = m.private
	m.flightState.Add(1)
	m.mu.Unlock()

	packet, err := m.finishEncryptNew(dst, scratch, pending, &priv, remotePublic, cryptoType, newSessionPrefix, payload, now)
	clear(priv[:])
	return packet, err == nil, err
}

func (m *RatchetManager) finishEncryptNew(dst, scratch []byte, pending pendingInitiator, priv *[32]byte, remotePublic []byte, cryptoType uint16, newSessionPrefix, payload []byte, now uint64) ([]byte, error) {
	initiator, err := NewInitiator(priv[:], remotePublic, cryptoType, true)
	clear(priv[:])
	if err != nil {
		_ = m.releaseInFlight()
		return nil, err
	}
	needPlain := minNewSessionPayload + len(newSessionPrefix) + len(payload)
	var plain []byte
	if cap(scratch) >= needPlain {
		plain = scratch[:needPlain]
	} else {
		plain = make([]byte, needPlain)
	}
	plain[0] = ratchetDateTime
	binary.BigEndian.PutUint16(plain[1:3], 4)
	binary.BigEndian.PutUint32(plain[3:7], uint32(now/1000))
	copy(plain[7:], newSessionPrefix)
	copy(plain[7+len(newSessionPrefix):], payload)
	n, err := initiator.CreateNewSession(dst, plain)
	clear(plain)
	if err != nil {
		initiator.ReleaseSensitive()
		_ = m.releaseInFlight()
		return nil, err
	}
	tag, err := initiator.ReplyTag()
	if err != nil {
		initiator.ReleaseSensitive()
		clear(dst[:n])
		_ = m.releaseInFlight()
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseInFlightLocked()
	if m.closed {
		initiator.ReleaseSensitive()
		clear(dst[:n])
		return nil, ErrRatchetClosed
	}
	if _, exists := m.pending[tag]; exists {
		initiator.ReleaseSensitive()
		clear(dst[:n])
		return nil, ErrRatchet
	}
	if m.inbound.contains(tagToUint64(tag)) {
		initiator.ReleaseSensitive()
		clear(dst[:n])
		return nil, ErrRatchet
	}
	// Recheck after unlocked preparation. Do not displace a usable reply
	// until the new packet and its tag are both ready.
	if oldest, replace := m.recoveryReplacementLocked(pending); replace {
		m.pending[oldest].handshake.ReleaseSensitive()
		m.removePendingTagLocked(oldest)
	} else if len(m.pending) >= m.config.MaxSessions {
		initiator.ReleaseSensitive()
		clear(dst[:n])
		return nil, ErrRatchet
	}
	pending.handshake = initiator
	m.addPendingTagLocked(tag, pending)
	// A retained-session response can outlive the pending reply tag.
	if s := m.sessions[pending.peer]; s != nil && s.refreshAfter != 0 && pending.seq > s.refreshAfter {
		s.refreshAttempted = true
	}
	if m.metrics != nil {
		m.metrics.IncGarlicECIESNewSessionSent()
		m.metrics.IncGarlicECIESNewSessionSentByType(cryptoType)
	}
	return dst[:n], nil
}

// EncryptUnbound emits a one-way New Session for payloads such as raw
// datagrams which neither identify the sender nor require a reply session.
func (m *RatchetManager) EncryptUnbound(dst []byte, remotePublic []byte, cryptoType uint16, payload []byte, now uint64) ([]byte, error) {
	return m.EncryptUnboundWithScratch(dst, nil, remotePublic, cryptoType, payload, now)
}

// EncryptUnboundWithScratch is EncryptUnbound using caller-owned plaintext
// scratch storage when cap(plain) suffices. payload may alias
// plain[7:7+len(payload)] for zero-copy framing. The used portion of plain is
// cleared before return.
func (m *RatchetManager) EncryptUnboundWithScratch(dst, plain, remoteStatic []byte, cryptoType uint16, payload []byte, now uint64) ([]byte, error) {
	if m == nil {
		return nil, ErrRatchetClosed
	}
	m.mu.Lock()
	if err := m.checkLocked(now); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if !validNewSessionParams(remoteStatic, cryptoType) {
		m.mu.Unlock()
		return nil, ErrRatchet
	}
	m.flightState.Add(1)
	m.mu.Unlock()

	needPlain := minNewSessionPayload + len(payload)
	var plainBuf []byte
	if cap(plain) >= needPlain {
		plainBuf = plain[:needPlain]
	} else {
		plainBuf = make([]byte, needPlain)
	}
	plainBuf[0] = ratchetDateTime
	binary.BigEndian.PutUint16(plainBuf[1:3], 4)
	binary.BigEndian.PutUint32(plainBuf[3:7], uint32(now/1000))
	copy(plainBuf[7:], payload)
	n, err := createUnboundNewSessionTo(dst, remoteStatic, cryptoType, plainBuf, nil)
	clear(plainBuf)

	closed := m.releaseInFlight()
	if err != nil {
		return nil, err
	}
	if closed {
		clear(dst[:n])
		return nil, ErrRatchetClosed
	}
	if m.metrics != nil {
		m.metrics.IncGarlicECIESNewSessionSent()
		m.metrics.IncGarlicECIESNewSessionSentByType(cryptoType)
	}
	return dst[:n], nil
}

// EncryptExisting emits a one-time-tag Existing Session message. A peer is the
// exact identifier used to create the session (for a responder, RatchetResult's
// Peer); no state is ever shared between destination managers.
func (m *RatchetManager) EncryptExisting(dst []byte, peer foundation.Hash, payload []byte, options RatchetOptions, now uint64) ([]byte, error) {
	return m.EncryptExistingWithScratch(dst, nil, peer, payload, options, now)
}

// EncryptExistingWithScratch is the allocation-free steady-state send path.
// plain must have capacity for the authenticated ratchet blocks and remains
// caller-owned. Its used portion is cleared before return.
func (m *RatchetManager) EncryptExistingWithScratch(dst, plain []byte, peer foundation.Hash, payload []byte, options RatchetOptions, now uint64) ([]byte, error) {
	if m == nil {
		return nil, ErrRatchetClosed
	}
	m.mu.Lock()
	if err := m.checkLocked(now); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	s := m.outboundSessionLocked(peer)
	if s == nil {
		m.mu.Unlock()
		return nil, ErrRatchetNoSession
	}
	plan, err := m.prepareExistingEncryptLocked(len(dst), s, len(payload), options, now, false)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.flightState.Add(1)
	m.mu.Unlock()
	return m.sealExistingEncrypt(dst, plain, payload, options, &plan, false)
}

// +checklocks:m.mu
func (m *RatchetManager) prepareExistingEncryptLocked(dstLen int, s *session, payloadLen int, options RatchetOptions, now uint64, omitNextKey bool) (existingEncryptPlan, error) {
	if s.expires < now || s.outbound == nil || s.outbound.expires < now || s.inbound == nil || s.inbound.expires < now {
		return existingEncryptPlan{}, ErrRatchetExpired
	}
	willBeginForward := options.RequestDH && !s.forwardDHSending()
	hasForward := !omitNextKey && (s.forwardDHSending() || willBeginForward)
	hasReverse := !omitNextKey && s.reverseDHSending()
	blocksLen := payloadLen
	if len(options.ACKs) != 0 {
		blocksLen += 3 + 4*len(options.ACKs)
	}
	if options.ACKRequest {
		blocksLen += 4
	}
	if options.Terminate {
		blocksLen += 4
	}
	if hasForward {
		if s.forwardDHSending() {
			blocksLen += s.dh.forward.pending.size()
		} else if willBeginForward {
			if s.outbound.id == 0 || s.outbound.id&1 != 0 {
				blocksLen += ratchetNextKeyBlockLen
			} else {
				blocksLen += 6
			}
		}
	}
	if hasReverse {
		blocksLen += s.dh.reverse.pending.size()
	}
	if blocksLen > 65519 {
		return existingEncryptPlan{}, ErrRatchet
	}
	if dstLen < ratchetTagLen+blocksLen+cryptography.ChaChaTagSize {
		return existingEncryptPlan{}, cryptography.ErrDestination
	}
	if willBeginForward {
		if err := s.beginForwardDH(); err != nil {
			if s.terminated {
				m.hasTerminated = true
			}
			return existingEncryptPlan{}, err
		}
		m.dhSyncSeq++
		s.dh.syncGen = m.dhSyncSeq
	}
	entry, err := s.outbound.deriveEntry()
	if err != nil {
		return existingEncryptPlan{}, err
	}
	plan := existingEncryptPlan{
		tag:        entry.tag,
		key:        entry.key,
		n:          entry.n,
		blocksLen:  blocksLen,
		hasForward: hasForward,
		hasReverse: hasReverse,
		sentDH:     hasForward || hasReverse,
	}
	clear(entry.key[:])
	if hasForward {
		plan.forwardNK = s.dh.forward.pending
	}
	if hasReverse {
		plan.reverseNK = s.dh.reverse.pending
	}
	if options.Terminate {
		s.terminated = true
		m.hasTerminated = true
	}
	s.outbound.expires = max(s.outbound.expires, now+m.config.SessionLifetime)
	s.expires = max(s.expires, s.outbound.expires)
	return plan, nil
}

func (m *RatchetManager) sealExistingEncrypt(dst, scratch, payload []byte, options RatchetOptions, plan *existingEncryptPlan, disjoint bool) ([]byte, error) {
	defer clear(plan.key[:])
	var (
		plain    []byte
		ownPlain bool
	)
	if disjoint && plan.blocksLen == len(payload) {
		plain = payload
	} else {
		if len(scratch) >= plan.blocksLen {
			plain = scratch[:plan.blocksLen]
		} else {
			plain = make([]byte, plan.blocksLen)
		}
		ownPlain = true
		defer clear(plain)
		off := copy(plain, payload)
		if len(options.ACKs) != 0 {
			plain[off] = ratchetACK
			binary.BigEndian.PutUint16(plain[off+1:off+3], uint16(4*len(options.ACKs)))
			off += 3
			for _, ack := range options.ACKs {
				binary.BigEndian.PutUint16(plain[off:off+2], ack.TagSet)
				binary.BigEndian.PutUint16(plain[off+2:off+4], ack.Message)
				off += 4
			}
		}
		if options.ACKRequest {
			plain[off] = ratchetACKRequest
			binary.BigEndian.PutUint16(plain[off+1:off+3], 1)
			off += 3
			plain[off] = 0
			off++
		}
		if plan.hasForward {
			off += plan.forwardNK.appendTo(plain[off:])
		}
		if plan.hasReverse {
			off += plan.reverseNK.appendTo(plain[off:])
		}
		if options.Terminate {
			plain[off] = ratchetTermination
			binary.BigEndian.PutUint16(plain[off+1:off+3], 1)
			plain[off+3] = 0
			off += 4
		}
	}
	copy(dst[:ratchetTagLen], plan.tag[:])
	var nonce [cryptography.ChaChaNonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], uint64(plan.n))
	_, err := cryptography.SealChaCha20Poly1305To(dst[ratchetTagLen:], plan.key[:], nonce[:], plain, dst[:ratchetTagLen])
	clear(nonce[:])
	clear(plan.key[:])
	if ownPlain {
		clear(plain)
	}
	outLen := ratchetTagLen + plan.blocksLen + cryptography.ChaChaTagSize
	closed := m.releaseInFlight()
	if err != nil {
		clear(dst[:outLen])
		return nil, err
	}
	if closed {
		clear(dst[:outLen])
		return nil, ErrRatchetClosed
	}
	if m.metrics != nil {
		m.metrics.IncGarlicECIESExistingSessionSent()
		if plan.sentDH {
			m.metrics.IncGarlicECIESDHStepsSent()
		}
	}
	return dst[:outLen], nil
}

// TryReceiveTagged authenticates packet ONLY if its leading 8-byte session tag
// matches an inbound ExistingSession tag or pending NSR reply tag on this
// manager. If neither matches, it returns (RatchetResult{}, false, nil) without
// falling through to NewSession parsing.
func (m *RatchetManager) TryReceiveTagged(dst, packet []byte, now uint64) (RatchetResult, bool, error) {
	if m == nil {
		return RatchetResult{}, false, ErrRatchetClosed
	}
	var (
		dispatch        receiveDispatch
		existingKey     [32]byte
		delivery        existingDelivery
		pending         pendingInitiator
		sessionLifetime uint64
		initialWindow   int
	)
	m.mu.Lock()
	if err := m.checkLocked(now); err != nil {
		m.mu.Unlock()
		return RatchetResult{}, false, err
	}
	if len(packet) < ratchetTagLen+cryptography.ChaChaTagSize {
		m.mu.Unlock()
		return RatchetResult{}, false, nil
	}
	var tag [ratchetTagLen]byte
	copy(tag[:], packet[:ratchetTagLen])
	tagU64 := tagToUint64(tag)

	if idx, ok := m.inbound.find(tagU64); ok {
		existingKey = m.inbound.keys[idx]
		meta := m.inbound.meta[idx]
		m.inbound.deleteAt(idx)
		setID, gen, n := unpackTagMeta(meta)
		set := m.tagSetByHandleLocked(setID, gen)
		if set != nil {
			set.forgetInbound(tag, n)
		}
		if m.tagObserver != nil {
			m.tagObserver.TagRemoved(SessionTag(tag))
		}
		if tagSetExpired(set, now) {
			clear(existingKey[:])
			m.mu.Unlock()
			return RatchetResult{TagMatched: true}, true, ErrRatchetExpired
		}
		if len(dst) < len(packet)-ratchetTagLen-cryptography.ChaChaTagSize {
			clear(existingKey[:])
			m.mu.Unlock()
			return RatchetResult{TagMatched: true}, true, ErrRatchet
		}
		m.flightState.Add(1)
		dispatch = receiveDispatchExisting
		delivery = m.existingDeliveryLocked(set, setID, gen, n)
		m.mu.Unlock()
	} else if p, ok := m.pending[tag]; ok {
		m.removePendingTagLocked(tag)
		m.flightState.Add(1)
		dispatch = receiveDispatchReply
		pending = p
		sessionLifetime = m.config.SessionLifetime
		initialWindow = m.config.InitialTagWindow
		m.mu.Unlock()
	} else {
		m.mu.Unlock()
		return RatchetResult{}, false, nil
	}

	switch dispatch {
	case receiveDispatchExisting:
		res, err := m.finishReceiveExisting(dst, packet, &existingKey, delivery, nil, nil, now)
		return res, true, err
	case receiveDispatchReply:
		res, err := m.finishReceiveReply(dst, packet, pending, sessionLifetime, initialWindow, now)
		return res, true, err
	default:
		return RatchetResult{}, false, nil
	}
}

// Receive authenticates New Session, New Session Reply, or Existing Session.
// dst receives plaintext and replyDst receives a required NSR reply. Bound New
// Sessions return an uninstalled Candidate which the caller must commit or
// discard; Receive never evicts live session capacity for that candidate.
func (m *RatchetManager) Receive(dst, replyDst, packet []byte, now uint64) (RatchetResult, error) {
	return m.receive(dst, replyDst, packet, nil, nil, now)
}

// ReceiveInto authenticates packet into caller-owned out, reusing out's inline
// ACK storage when up to four ACKs or ACK requests are present.
func (m *RatchetManager) ReceiveInto(out *RatchetResult, dst, replyDst, packet []byte, now uint64) error {
	if out == nil {
		return ErrRatchet
	}
	*out = RatchetResult{}
	result, err := m.receive(dst, replyDst, packet, out.inlineACKs[:0], out.inlineACKReqs[:0], now)
	out.TagMatched = result.TagMatched
	if err != nil {
		return err
	}
	out.Payload = result.Payload
	out.Reply = result.Reply
	out.ACKs = result.ACKs
	out.ACKRequests = result.ACKRequests
	out.Candidate = result.Candidate
	out.Peer = result.Peer
	out.NewSession = result.NewSession
	out.Terminated = result.Terminated
	out.ReplyRequested = result.ReplyRequested
	out.DHStep = result.DHStep
	return nil
}

func (m *RatchetManager) receive(dst, replyDst, packet []byte, acksBuf, ackReqBuf []ACK, now uint64) (RatchetResult, error) {
	if m == nil {
		return RatchetResult{}, ErrRatchetClosed
	}
	var (
		dispatch        receiveDispatch
		existingKey     [32]byte
		delivery        existingDelivery
		pending         pendingInitiator
		priv            [32]byte
		staticPub       [32]byte
		cryptoTypes     [3]uint16
		cryptoCount     int
		sessionLifetime uint64
		replayLifetime  uint64
		initialWindow   int
	)

	m.mu.Lock()
	if err := m.checkLocked(now); err != nil {
		m.mu.Unlock()
		return RatchetResult{}, err
	}
	if len(packet) < ratchetTagLen+cryptography.ChaChaTagSize {
		m.mu.Unlock()
		return RatchetResult{}, ErrRatchet
	}
	var tag [ratchetTagLen]byte
	copy(tag[:], packet[:ratchetTagLen])
	tagU64 := tagToUint64(tag)

	if idx, ok := m.inbound.find(tagU64); ok {
		// One-time removal and key wipe happen before authentication. A
		// malformed packet cannot fall through to New Session or retry this tag.
		existingKey = m.inbound.keys[idx]
		meta := m.inbound.meta[idx]
		m.inbound.deleteAt(idx)
		setID, gen, n := unpackTagMeta(meta)
		set := m.tagSetByHandleLocked(setID, gen)
		if set != nil {
			set.forgetInbound(tag, n)
		}
		if m.tagObserver != nil {
			m.tagObserver.TagRemoved(SessionTag(tag))
		}
		if tagSetExpired(set, now) {
			clear(existingKey[:])
			m.mu.Unlock()
			return RatchetResult{TagMatched: true}, ErrRatchetExpired
		}
		if len(dst) < len(packet)-ratchetTagLen-cryptography.ChaChaTagSize {
			clear(existingKey[:])
			m.mu.Unlock()
			return RatchetResult{TagMatched: true}, ErrRatchet
		}
		m.flightState.Add(1)
		dispatch = receiveDispatchExisting
		delivery = m.existingDeliveryLocked(set, setID, gen, n)
		m.mu.Unlock()
	} else if p, ok := m.pending[tag]; ok {
		m.removePendingTagLocked(tag)
		m.flightState.Add(1)
		dispatch = receiveDispatchReply
		pending = p
		sessionLifetime = m.config.SessionLifetime
		initialWindow = m.config.InitialTagWindow
		m.mu.Unlock()
	} else {
		if len(packet) < newSessionEphemeralLen {
			m.mu.Unlock()
			return RatchetResult{}, ErrRatchet
		}
		priv = m.private
		staticPub = m.staticPub
		cryptoTypes = m.cryptoTypes
		cryptoCount = m.cryptoCount
		sessionLifetime = m.config.SessionLifetime
		replayLifetime = m.config.ReplayLifetime
		initialWindow = m.config.InitialTagWindow
		m.flightState.Add(1)
		dispatch = receiveDispatchNew
		m.mu.Unlock()
	}

	switch dispatch {
	case receiveDispatchExisting:
		return m.finishReceiveExisting(dst, packet, &existingKey, delivery, acksBuf, ackReqBuf, now)
	case receiveDispatchReply:
		return m.finishReceiveReply(dst, packet, pending, sessionLifetime, initialWindow, now)
	case receiveDispatchNew:
		return m.finishReceiveNew(dst, replyDst, packet, &priv, &staticPub, cryptoTypes[:cryptoCount], sessionLifetime, replayLifetime, initialWindow, now)
	default:
		return RatchetResult{}, ErrRatchet
	}
}

func (m *RatchetManager) finishReceiveReply(dst, packet []byte, pending pendingInitiator, sessionLifetime uint64, initialWindow int, now uint64) (RatchetResult, error) {
	payload, s, err := parseReplyAndBuildSession(dst, packet, pending, sessionLifetime, initialWindow, now)

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.releaseInFlightLocked()
		if m.closed {
			return RatchetResult{TagMatched: true}, ErrRatchetClosed
		}
		return RatchetResult{TagMatched: true}, err
	}
	if m.closed {
		clear(payload)
		releaseSession(s)
		m.releaseInFlightLocked()
		return RatchetResult{TagMatched: true}, ErrRatchetClosed
	}
	m.releaseInFlightLocked()
	// Simultaneous New Session glare & out-of-order NSR protection:
	// - If a newer initiator session (old.initiator && old.seq > pending.seq) is already
	//   installed, keep it so a delayed stale NSR never downgrades an active initiator session.
	// - If a responder session for pending.peer was committed after we sent this New Session,
	//   keep an already-confirmed responder session or deterministically let the
	//   lexicographically smaller local destination hash win with its initiator session.
	if old := m.sessions[pending.peer]; sessionLive(old, now) && old.seq > pending.seq {
		if old.initiator || old.confirmed || bytes.Compare(m.owner[:], pending.peer[:]) > 0 {
			m.adoptGlareInboundLocked(old, s, now)
			releaseSession(s)
			m.newSessionReplies++
			if m.metrics != nil {
				m.metrics.IncGarlicECIESNewSessionReceived()
			}
			return RatchetResult{Payload: payload, Peer: pending.peer, NewSession: true, TagMatched: true}, nil
		}
	}
	// A reply to a handshake started before the latest refresh can still
	// install in sequence order, but cannot satisfy that refresh.
	if old := m.sessions[pending.peer]; old != nil && pending.seq <= old.refreshAfter {
		s.refreshAfter = old.refreshAfter
		s.refreshAttempted = old.refreshAttempted
	}
	s.seq = pending.seq
	if err = m.installSessionLocked(s, now); err != nil {
		clear(payload)
		releaseSession(s)
		return RatchetResult{TagMatched: true}, err
	}
	m.newSessionReplies++
	if m.metrics != nil {
		m.metrics.IncGarlicECIESNewSessionReceived()
	}
	return RatchetResult{Payload: payload, Peer: pending.peer, NewSession: true, ReplyRequested: true, TagMatched: true}, nil
}

func parseReplyAndBuildSession(dst, packet []byte, pending pendingInitiator, sessionLifetime uint64, initialWindow int, now uint64) ([]byte, *session, error) {
	defer pending.handshake.ReleaseSensitive()
	payload, err := pending.handshake.ParseReply(packet, dst)
	if err != nil {
		return nil, nil, err
	}
	root, send, recv, err := pending.handshake.SplitWithRoot()
	if err != nil {
		clear(payload)
		return nil, nil, err
	}
	defer clear(root[:])
	s, err := sessionFromCiphers(pending.peer, root, send, recv, now, sessionLifetime, initialWindow)
	if err != nil {
		clear(payload)
		return nil, nil, err
	}
	s.confirmed = true
	s.initiator = true
	return payload, s, nil
}

// NewSessionKey returns the decoded X25519 ephemeral key of a New Session
// packet. All eight Elligator2 encodings of one key (two representatives,
// each with four values of the unused high bits) yield the same result, so it
// identifies a New Session for replay detection and shard routing.
func NewSessionKey(packet []byte) ([32]byte, bool) {
	var key [32]byte
	if len(packet) < newSessionEphemeralLen || cryptography.DecodeElligator2(key[:], packet[:newSessionEphemeralLen]) != nil {
		return [32]byte{}, false
	}
	return key, true
}

func (m *RatchetManager) finishReceiveNew(dst, replyDst, packet []byte, priv, staticPub *[32]byte, cryptoTypes []uint16, sessionLifetime, replayLifetime uint64, initialWindow int, now uint64) (RatchetResult, error) {
	ephemeral, ok := NewSessionKey(packet)
	if !ok {
		clear(priv[:])
		_ = m.releaseInFlight()
		return RatchetResult{}, ErrRatchet
	}

	// Refuse replays and full replay cache before expensive X25519/ML-KEM work.
	m.mu.Lock()
	if m.closed {
		m.releaseInFlightLocked()
		m.mu.Unlock()
		clear(priv[:])
		return RatchetResult{}, ErrRatchetClosed
	}
	m.replays.expire(now)
	if m.replays.contains(ephemeral, now) {
		m.releaseInFlightLocked()
		m.mu.Unlock()
		clear(priv[:])
		return RatchetResult{}, ErrRatchetReplay
	}
	if m.replays.full() {
		m.releaseInFlightLocked()
		m.mu.Unlock()
		clear(priv[:])
		return RatchetResult{}, ErrRatchetReplayFull
	}
	m.mu.Unlock()

	parsed, parseErr := parseAndReplyNewSession(priv, staticPub, cryptoTypes, dst, replyDst, packet, now, sessionLifetime, initialWindow)
	clear(priv[:])

	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseInFlightLocked()
	if parseErr != nil {
		if m.closed {
			return RatchetResult{}, ErrRatchetClosed
		}
		return RatchetResult{}, parseErr
	}
	if m.closed {
		clear(parsed.application)
		clear(parsed.reply)
		releaseSession(parsed.session)
		return RatchetResult{}, ErrRatchetClosed
	}
	m.replays.expire(now)
	if m.replays.contains(ephemeral, now) {
		clear(parsed.application)
		clear(parsed.reply)
		releaseSession(parsed.session)
		return RatchetResult{}, ErrRatchetReplay
	}
	if m.replays.full() {
		clear(parsed.application)
		clear(parsed.reply)
		releaseSession(parsed.session)
		return RatchetResult{}, ErrRatchetReplayFull
	}
	// The reservation outlives every instant at which the DateTime block can
	// still pass validation, whatever ReplayLifetime is configured.
	replayExpiry := max(now+replayLifetime, parsed.acceptUntil)
	m.replays.add(ephemeral, replayExpiry)
	m.newSessions++
	if m.metrics != nil {
		m.metrics.IncGarlicECIESNewSessionReceived()
		m.metrics.IncGarlicECIESNewSessionReceivedByType(parsed.cryptoType)
	}
	if !parsed.bound {
		return RatchetResult{Payload: parsed.application, NewSession: true}, nil
	}
	candidate := &NewSessionCandidate{owner: m.owner, session: parsed.session}
	return RatchetResult{
		Payload:    parsed.application,
		Reply:      parsed.reply,
		Peer:       parsed.peer,
		Candidate:  candidate,
		NewSession: true,
	}, nil
}

func parseAndReplyNewSession(priv, staticPub *[32]byte, cryptoTypes []uint16, dst, replyDst, packet []byte, now, sessionLifetime uint64, initialWindow int) (parsedNewSession, error) {
	var responder *Responder
	var payload []byte
	var matchedType uint16
	var parseErr error
	for _, cryptoType := range cryptoTypes {
		minLen, ok := minNewSessionLen(cryptoType)
		if !ok || len(packet) < minLen {
			parseErr = ErrHandshake
			continue
		}
		candidate, err := newResponderWithStaticPub(priv[:], staticPub[:], cryptoType)
		if err != nil {
			return parsedNewSession{}, err
		}
		payload, err = candidate.ParseNewSession(packet, dst)
		if err == nil {
			responder = candidate
			matchedType = cryptoType
			break
		}
		candidate.ReleaseSensitive()
		parseErr = err
	}
	if responder == nil {
		if parseErr == nil {
			parseErr = ErrRatchet
		}
		return parsedNewSession{}, parseErr
	}
	defer responder.ReleaseSensitive()

	application, acceptUntil, err := validateNewPayload(payload, now)
	if err != nil {
		clear(payload)
		return parsedNewSession{}, err
	}
	if !responder.bound {
		return parsedNewSession{
			application: application,
			acceptUntil: acceptUntil,
			cryptoType:  matchedType,
			bound:       false,
		}, nil
	}
	tag, err := responder.ReplyTag()
	if err != nil {
		clear(payload)
		return parsedNewSession{}, err
	}
	peer := foundation.Sum(responderPeerID(responder))
	n, err := responder.CreateReply(replyDst, tag, nil)
	if err != nil {
		clear(payload)
		return parsedNewSession{}, err
	}
	root, send, recv, err := responder.SplitWithRoot()
	if err != nil {
		clear(payload)
		clear(replyDst[:n])
		return parsedNewSession{}, err
	}
	defer clear(root[:])
	s, err := sessionFromCiphers(peer, root, send, recv, now, sessionLifetime, initialWindow)
	if err != nil {
		clear(payload)
		clear(replyDst[:n])
		return parsedNewSession{}, err
	}
	return parsedNewSession{
		application: application,
		reply:       replyDst[:n],
		session:     s,
		peer:        peer,
		acceptUntil: acceptUntil,
		cryptoType:  matchedType,
		bound:       true,
	}, nil
}

func (m *RatchetManager) finishReceiveExisting(dst, packet []byte, key *[32]byte, delivery existingDelivery, acksBuf, ackReqBuf []ACK, now uint64) (RatchetResult, error) {
	setID, gen, setWireID, n := delivery.setID, delivery.gen, delivery.setWireID, delivery.n
	var nonce [cryptography.ChaChaNonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], uint64(n))
	plain, err := cryptography.OpenChaCha20Poly1305To(dst, key[:], nonce[:], packet[ratchetTagLen:], packet[:ratchetTagLen])
	clear(nonce[:])
	clear(key[:])
	if err != nil {
		closed := m.releaseInFlight()
		if closed {
			return RatchetResult{TagMatched: true}, ErrRatchetClosed
		}
		return RatchetResult{TagMatched: true}, ErrRatchet
	}
	parsed, err := parseExistingBlocks(setWireID, n, plain, acksBuf, ackReqBuf)
	if err != nil {
		clear(plain)
		closed := m.releaseInFlight()
		if closed {
			return RatchetResult{TagMatched: true}, ErrRatchetClosed
		}
		return RatchetResult{TagMatched: true}, err
	}

	out := RatchetResult{
		Payload:        plain,
		ACKs:           parsed.acks,
		ACKRequests:    parsed.ackRequests,
		Terminated:     parsed.terminated,
		ReplyRequested: parsed.replyRequested,
		TagMatched:     true,
	}

	hasNextKeys := parsed.inlineNextKeyCount > 0 || len(parsed.extraNextKeys) > 0
	if !hasNextKeys {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.closed {
			clear(plain)
			m.releaseInFlightLocked()
			return RatchetResult{TagMatched: true}, ErrRatchetClosed
		}
		m.releaseInFlightLocked()
		set := m.tagSetByHandleLocked(setID, gen)
		if tagSetExpired(set, now) {
			clear(plain)
			return RatchetResult{TagMatched: true}, ErrRatchetExpired
		}
		if err := m.advanceInboundWindowLocked(set, uint32(n)); err != nil {
			clear(plain)
			return RatchetResult{TagMatched: true}, err
		}
		if set.glareDrain {
			out.ACKs = nil
			out.ACKRequests = nil
			out.ReplyRequested = false
			out.Terminated = false
			if set.owner != nil {
				out.Peer = set.owner.peer
			}
		} else {
			if out.Terminated && set.owner != nil {
				set.owner.terminated = true
				m.hasTerminated = true
			}
			// Only authenticated traffic renews receive keys; old DH sets still obey oldUntil.
			set.expires = max(set.expires, now+m.config.SessionLifetime)
			if set.owner != nil {
				set.owner.expires = max(set.owner.expires, set.expires)
				set.owner.confirmed = true
				delivery.completeRefresh(set.owner)
				if set == set.owner.inbound && set.owner.dh != nil {
					set.owner.dh.reverse.send = false
				}
				out.Peer = set.owner.peer
			}
		}
		m.existingSessions++
		if m.metrics != nil {
			m.metrics.IncGarlicECIESExistingSessionReceived()
		}
		return out, nil
	}

	// NextKey path: hold m.flightState across unlocked forward-DH HKDF tag
	// derivation so ReleaseSensitive() waits until all local key material and
	// decrypted plaintext are wiped on every exit path.
	defer m.releaseInFlight()
	glareHandled, err := m.beginNextKeyReceive(setID, gen, n, now, &out)
	if err != nil {
		clear(plain)
		return RatchetResult{TagMatched: true}, err
	}
	if glareHandled {
		return out, nil
	}
	supersededSkipExpires := false
	processNK := func(nk nextKey) error {
		replyReq, superseded, peer, nkErr := m.applyNextKey(setID, gen, nk, now)
		if nkErr != nil {
			return nkErr
		}
		out.DHStep = true
		if peer != (foundation.Hash{}) {
			out.Peer = peer
		}
		if replyReq {
			out.ReplyRequested = true
		}
		if superseded {
			supersededSkipExpires = true
		}
		return nil
	}
	for i := range parsed.inlineNextKeyCount {
		if err := processNK(parsed.inlineNextKeys[i]); err != nil {
			clear(plain)
			return RatchetResult{TagMatched: true}, err
		}
	}
	for _, nk := range parsed.extraNextKeys {
		if err := processNK(nk); err != nil {
			clear(plain)
			return RatchetResult{TagMatched: true}, err
		}
	}
	if err := m.finalizeNextKeyReceive(delivery, now, supersededSkipExpires, &out); err != nil {
		clear(plain)
		return RatchetResult{TagMatched: true}, err
	}
	return out, nil
}

func (m *RatchetManager) beginNextKeyReceive(setID, gen uint32, n uint16, now uint64, out *RatchetResult) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false, ErrRatchetClosed
	}
	set := m.tagSetByHandleLocked(setID, gen)
	if tagSetExpired(set, now) {
		return false, ErrRatchetExpired
	}
	if err := m.advanceInboundWindowLocked(set, uint32(n)); err != nil {
		return false, err
	}
	if !set.glareDrain {
		return false, nil
	}
	out.ACKs = nil
	out.ACKRequests = nil
	out.ReplyRequested = false
	out.Terminated = false
	if set.owner != nil {
		out.Peer = set.owner.peer
	}
	m.existingSessions++
	if m.metrics != nil {
		m.metrics.IncGarlicECIESExistingSessionReceived()
	}
	return true, nil
}

func (m *RatchetManager) finalizeNextKeyReceive(delivery existingDelivery, now uint64, skipExpires bool, out *RatchetResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrRatchetClosed
	}
	set := m.tagSetByHandleLocked(delivery.setID, delivery.gen)
	var s *session
	if set != nil {
		s = set.owner
	}
	if s == nil && out.Peer != (foundation.Hash{}) {
		s = m.sessions[out.Peer]
	}
	if s == nil || s.terminated || m.sessions[s.peer] != s {
		return ErrRatchetExpired
	}
	out.Peer = s.peer
	s.confirmed = true
	if set != nil && set.owner == s {
		delivery.completeRefresh(s)
	}
	if out.Terminated {
		s.terminated = true
		m.hasTerminated = true
	}
	if !skipExpires && set != nil && !tagSetExpired(set, now) {
		set.expires = max(set.expires, now+m.config.SessionLifetime)
		s.expires = max(s.expires, set.expires)
		if set == s.inbound && s.dh != nil {
			s.dh.reverse.send = false
		}
	}
	m.existingSessions++
	if m.metrics != nil {
		m.metrics.IncGarlicECIESExistingSessionReceived()
		if out.DHStep {
			m.metrics.IncGarlicECIESDHStepsReceived()
		}
	}
	return nil
}

type forwardDHSnapshot struct {
	oldID          uint16
	oldNextRoot    [32]byte
	shared         [32]byte
	targetWindow   int
	expires        uint64
	remote         *ecdh.PublicKey
	newLocal       *cryptography.X25519PrivateKey
	localID        int
	reply          nextKey
	skip           bool
	replyRequested bool
	peer           foundation.Hash
}

func (m *RatchetManager) applyNextKey(setID, gen uint32, key nextKey, now uint64) (replyRequested, superseded bool, peer foundation.Hash, err error) {
	if key.flags&2 != 0 {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.closed {
			return false, false, foundation.Hash{}, ErrRatchetClosed
		}
		set := m.tagSetByHandleLocked(setID, gen)
		if set == nil || tagSetExpired(set, now) || set.owner == nil || set.owner.terminated || m.sessions[set.owner.peer] != set.owner {
			return false, false, foundation.Hash{}, ErrRatchetExpired
		}
		return false, false, set.owner.peer, m.receiveReverseKeyLocked(set.owner, key, now)
	}

	snap, err := m.prepareForwardDHSnapshot(setID, gen, key, now)
	defer clear(snap.shared[:])
	defer clear(snap.oldNextRoot[:])
	if err != nil {
		if snap.newLocal != nil {
			snap.newLocal.ReleaseSensitive()
		}
		return false, false, foundation.Hash{}, err
	}
	if snap.skip {
		return snap.replyRequested, false, snap.peer, nil
	}

	// Derive the inbound replacement tagSet and lookahead tags completely
	// outside m.mu using only stack-copied value snapshots.
	next, entries, deriveErr := deriveInboundTagSet(snap.oldID+1, snap.oldNextRoot, snap.shared[:], snap.targetWindow, snap.expires)
	defer clear(entries)
	if deriveErr != nil {
		if snap.newLocal != nil {
			snap.newLocal.ReleaseSensitive()
		}
		return false, false, foundation.Hash{}, deriveErr
	}

	return m.commitForwardDHSnapshot(setID, gen, key, now, &snap, next, entries)
}

func deriveInboundTagSet(nextID uint16, oldNextRoot [32]byte, shared []byte, window int, expires uint64) (*tagSet, []tagEntry, error) {
	prk := hmacSHA256(shared, nil, nil, 0, false)
	material := hmacSHA256(prk[:], nil, nil, 1, true, "XDHRatchetTagSet")
	clear(prk[:])
	defer clear(material[:])
	next, err := newTagSet(nextID, oldNextRoot, material[:], expires)
	if err != nil {
		return nil, nil, err
	}
	next.window = uint32(window)
	entries := make([]tagEntry, 0, window)
	for range window {
		entry, entryErr := next.deriveEntry()
		if entryErr != nil {
			clear(entries)
			releaseTagSet(next)
			return nil, nil, entryErr
		}
		entries = append(entries, entry)
	}
	return next, entries, nil
}

func (m *RatchetManager) prepareForwardDHSnapshot(setID, gen uint32, key nextKey, now uint64) (forwardDHSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return forwardDHSnapshot{}, ErrRatchetClosed
	}
	current := m.tagSetByHandleLocked(setID, gen)
	if current == nil || tagSetExpired(current, now) || current.owner == nil || current.owner.terminated || m.sessions[current.owner.peer] != current.owner {
		return forwardDHSnapshot{}, ErrRatchetExpired
	}
	s := current.owner
	dh := &s.ensureDH().reverse
	// Old-tagset packets may arrive after the exchange has completed.
	if key == dh.received || current != s.inbound {
		return forwardDHSnapshot{skip: true, replyRequested: s.reverseDHSending(), peer: s.peer}, nil
	}
	if current.id == 65535 {
		s.terminated = true
		m.hasTerminated = true
		return forwardDHSnapshot{}, ErrRatchetTagExhausted
	}
	remote, err := dh.resolveRemote(key)
	if err != nil {
		return forwardDHSnapshot{}, err
	}
	local, localID := dh.localKey, dh.localKeyID
	var newLocal *cryptography.X25519PrivateKey
	reply := nextKey{flags: 2}
	if current.id&1 == 0 {
		if localID == 32767 {
			return forwardDHSnapshot{}, ErrRatchetTagExhausted
		}
		newLocal, err = cryptography.GenerateX25519PrivateKey(rand.Reader)
		if err != nil {
			return forwardDHSnapshot{}, err
		}
		local = newLocal
		localID++
		reply.flags |= 1
		if err := newLocal.PublicKey(&reply.key); err != nil {
			newLocal.ReleaseSensitive()
			return forwardDHSnapshot{}, err
		}
	}
	if local == nil || 1+localID+int(key.id) != int(current.id)+1 {
		if newLocal != nil {
			newLocal.ReleaseSensitive()
		}
		return forwardDHSnapshot{}, ErrRatchet
	}
	var shared [32]byte
	if err := local.ECDH(&shared, remote.Bytes()); err != nil {
		clear(shared[:])
		if newLocal != nil {
			newLocal.ReleaseSensitive()
		}
		return forwardDHSnapshot{}, ErrRatchet
	}
	reply.id = uint16(localID)
	targetWindow := max(int(current.window), m.config.InitialTagWindow)
	targetWindow = min(targetWindow, m.config.TagLookahead)
	return forwardDHSnapshot{
		oldID:        current.id,
		oldNextRoot:  current.nextRoot,
		shared:       shared,
		targetWindow: targetWindow,
		expires:      now + m.config.SessionLifetime,
		remote:       remote,
		newLocal:     newLocal,
		localID:      localID,
		reply:        reply,
		peer:         s.peer,
	}, nil
}

func (m *RatchetManager) commitForwardDHSnapshot(
	setID, gen uint32,
	key nextKey,
	now uint64,
	snap *forwardDHSnapshot,
	next *tagSet,
	entries []tagEntry,
) (replyRequested, superseded bool, peer foundation.Hash, err error) {
	abort := func() {
		releaseTagSet(next)
		if snap.newLocal != nil {
			snap.newLocal.ReleaseSensitive()
			snap.newLocal = nil
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		abort()
		return false, false, foundation.Hash{}, ErrRatchetClosed
	}
	set := m.tagSetByHandleLocked(setID, gen)
	if set == nil || tagSetExpired(set, now) || set.owner == nil || set.owner.terminated || m.sessions[set.owner.peer] != set.owner {
		abort()
		return false, false, foundation.Hash{}, ErrRatchetExpired
	}
	s := set.owner
	if set != s.inbound || set.id != snap.oldID || s.dh == nil || key == s.dh.reverse.received {
		abort()
		return s.reverseDHSending(), true, s.peer, nil
	}

	maxPrev := m.maxPreviousInboundSetsLocked()
	m.trimPreviousInboundSetsLocked(s, maxPrev-1)
	for m.config.MaxInboundTags-m.inbound.len() < int(set.window) {
		if !m.reclaimOldestPreviousTagSetLocked(s) {
			break
		}
	}
	actualWindow := min(int(set.window), max(m.config.InitialTagWindow, m.config.MaxInboundTags-m.inbound.len()))
	if !m.reserveInboundTagsLocked(min(actualWindow, len(entries)), s) {
		abort()
		s.terminated = true
		m.hasTerminated = true
		return false, false, foundation.Hash{}, ErrRatchetTagExhausted
	}
	commitEntries := entries
	if actualWindow < len(entries) {
		// Never slice pre-derived entries partially: rebuild next from stack
		// values so forward-only KDF state stays exact (next.next == actualWindow).
		releaseTagSet(next)
		var rebuildErr error
		next, commitEntries, rebuildErr = deriveInboundTagSet(snap.oldID+1, snap.oldNextRoot, snap.shared[:], actualWindow, snap.expires)
		if rebuildErr != nil {
			if snap.newLocal != nil {
				snap.newLocal.ReleaseSensitive()
				snap.newLocal = nil
			}
			s.terminated = true
			m.hasTerminated = true
			return false, false, foundation.Hash{}, rebuildErr
		}
		defer clear(commitEntries)
	} else if actualWindow > len(entries) {
		next.window = uint32(len(entries))
	}
	for _, entry := range commitEntries {
		if m.inbound.contains(tagToUint64(entry.tag)) {
			abort()
			s.terminated = true
			m.hasTerminated = true
			return false, false, foundation.Hash{}, ErrRatchet
		}
		if _, exists := m.pending[entry.tag]; exists {
			abort()
			s.terminated = true
			m.hasTerminated = true
			return false, false, foundation.Hash{}, ErrRatchet
		}
	}
	next.owner = s
	m.commitRatchetDirectionLocked(s, false, next, commitEntries, now)
	dh := &s.dh.reverse
	if snap.newLocal != nil {
		dh.localKey.ReleaseSensitive()
		dh.localKey = snap.newLocal
		snap.newLocal = nil
	}
	dh.localKeyID = snap.localID
	dh.remoteKey, dh.remoteKeyID, dh.received = snap.remote, int(key.id), key
	dh.pending, dh.send = snap.reply, true
	m.dhSyncSeq++
	s.dh.syncGen = m.dhSyncSeq
	return s.reverseDHSending(), false, s.peer, nil
}

func parseExistingBlocks(setWireID, n uint16, plain []byte, acksBuf, ackReqBuf []ACK) (parsedExisting, error) {
	var out parsedExisting
	seenPadding := false
	for off := 0; off < len(plain); {
		if seenPadding {
			return parsedExisting{}, ErrRatchet
		}
		if len(plain)-off < ratchetBlockHeader {
			return parsedExisting{}, ErrRatchet
		}
		kind := plain[off]
		size := int(binary.BigEndian.Uint16(plain[off+1 : off+3]))
		off += ratchetBlockHeader
		if size > len(plain)-off {
			return parsedExisting{}, ErrRatchet
		}
		data := plain[off : off+size]
		off += size
		switch kind {
		case ratchetACK:
			if size == 0 || size%4 != 0 {
				return parsedExisting{}, ErrRatchet
			}
			if out.acks == nil {
				if count := size / 4; cap(acksBuf) >= count {
					out.acks = acksBuf[:0]
				} else {
					out.acks = make([]ACK, 0, count)
				}
			}
			for len(data) != 0 {
				out.acks = append(out.acks, ACK{binary.BigEndian.Uint16(data[:2]), binary.BigEndian.Uint16(data[2:4])})
				data = data[4:]
			}
		case ratchetACKRequest:
			if size != 1 {
				return parsedExisting{}, ErrRatchet
			}
			if len(out.ackRequests) == 0 {
				if cap(ackReqBuf) >= 1 {
					out.ackRequests = append(ackReqBuf[:0], ACK{setWireID, n})
				} else {
					out.ackRequests = []ACK{{setWireID, n}}
				}
			}
			out.replyRequested = true
		case ratchetTermination:
			if size < 1 || off != len(plain) && plain[off] != ratchetPadding {
				return parsedExisting{}, ErrRatchet
			}
			out.terminated = true
		case ratchetNextKey:
			nk, err := parseNextKeyBlock(data)
			if err != nil {
				return parsedExisting{}, err
			}
			if out.inlineNextKeyCount < len(out.inlineNextKeys) {
				out.inlineNextKeys[out.inlineNextKeyCount] = nk
				out.inlineNextKeyCount++
			} else {
				out.extraNextKeys = append(out.extraNextKeys, nk)
			}
		case ratchetPadding:
			// Padding MUST be the final block in an Existing Session payload.
			seenPadding = true
		case ratchetDateTime, ratchetPrevious, ratchetGarlicClove:
			// The payload is delivered intact to the garlic router. DateTime and
			// PN are retained for callers that need their protocol semantics.
		default:
			// Forward-compatible unknown blocks are authenticated and ignored.
		}
	}
	return out, nil
}

func parseNextKeyBlock(data []byte) (nextKey, error) {
	if len(data) != 3 && len(data) != 35 {
		return nextKey{}, ErrRatchet
	}
	key := nextKey{flags: data[0], id: binary.BigEndian.Uint16(data[1:3])}
	if key.flags&^byte(7) != 0 || key.flags&6 == 6 || key.id > 32767 || (key.flags&1 != 0) != (len(data) == 35) {
		return nextKey{}, ErrRatchet
	}
	copy(key.key[:], data[3:])
	return key, nil
}

func (s *session) beginForwardDH() error {
	if s.outbound.id == 65535 {
		s.terminated = true
		return ErrRatchetTagExhausted
	}
	dh := &s.ensureDH().forward
	key := nextKey{flags: 4}
	if s.outbound.id == 0 || s.outbound.id&1 != 0 {
		if dh.localKeyID == 32767 {
			s.terminated = true
			return ErrRatchetTagExhausted
		}
		private, err := cryptography.GenerateX25519PrivateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := private.PublicKey(&key.key); err != nil {
			private.ReleaseSensitive()
			return err
		}
		dh.localKey.ReleaseSensitive()
		dh.localKey, dh.localKeyID = private, dh.localKeyID+1
		key.flags = 1
		if s.outbound.id == 0 {
			key.flags |= 4
		}
	}
	key.id = uint16(dh.localKeyID)
	dh.pending, dh.send = key, true
	return nil
}

func (dh *dhRatchet) resolveRemote(key nextKey) (*ecdh.PublicKey, error) {
	if key.flags&1 != 0 && int(key.id) == dh.remoteKeyID+1 {
		return ecdh.X25519().NewPublicKey(key.key[:])
	}
	if key.flags&1 == 0 && int(key.id) == dh.remoteKeyID && dh.remoteKey != nil {
		return dh.remoteKey, nil
	}
	return nil, ErrRatchet
}

// +checklocks:m.mu
func (m *RatchetManager) receiveReverseKeyLocked(s *session, key nextKey, now uint64) error {
	if s.dh == nil {
		return nil
	}
	dh := &s.dh.forward
	// Reverse keys may be repeated until the peer sees the new tagset.
	if key == dh.received || !dh.send {
		return nil
	}
	if int(key.id) < dh.remoteKeyID || int(key.id) == dh.remoteKeyID && key.flags&1 != 0 {
		return nil
	}
	remote, err := dh.resolveRemote(key)
	if err != nil || dh.localKey == nil || 1+dh.localKeyID+int(key.id) != int(s.outbound.id)+1 {
		return ErrRatchet
	}
	var shared [32]byte
	err = dh.localKey.ECDH(&shared, remote.Bytes())
	if err != nil {
		return ErrRatchet
	}
	defer clear(shared[:])
	next, err := m.prepareOutboundRatchetLocked(s, shared[:], now)
	if err != nil {
		s.terminated = true
		m.hasTerminated = true
		return err
	}
	m.commitRatchetDirectionLocked(s, true, next, nil, now)
	dh.remoteKey, dh.remoteKeyID, dh.received, dh.send = remote, int(key.id), key, false
	return nil
}

// +checklocks:m.mu
func (m *RatchetManager) prepareOutboundRatchetLocked(s *session, shared []byte, now uint64) (*tagSet, error) {
	old := s.outbound
	if old == nil || old.id == 65535 {
		return nil, ErrRatchetTagExhausted
	}
	prk := hmacSHA256(shared, nil, nil, 0, false)
	material := hmacSHA256(prk[:], nil, nil, 1, true, "XDHRatchetTagSet")
	clear(prk[:])
	defer clear(material[:])
	next, err := newTagSet(old.id+1, old.nextRoot, material[:], now+m.config.SessionLifetime)
	if err != nil {
		return nil, err
	}
	next.owner = s
	return next, nil
}

// +checklocks:m.mu
func (m *RatchetManager) scratchEntriesLocked(needed int) ([]tagEntry, error) {
	if needed > m.config.TagLookahead {
		return nil, ErrRatchetTagExhausted
	}
	if cap(m.windowScratch) < needed {
		size := min(m.config.TagLookahead, max(needed, cap(m.windowScratch)*2))
		m.windowScratch = make([]tagEntry, size)
	}
	return m.windowScratch[:0], nil
}

// +checklocks:m.mu
func (m *RatchetManager) commitRatchetDirectionLocked(s *session, outbound bool, next *tagSet, entries []tagEntry, now uint64) {
	if outbound {
		old := s.outbound
		s.outbound = next
		releaseTagSet(old)
		return
	}
	if s.inbound != nil {
		s.inbound.oldUntil = now + previousSetLife
		m.noteExpiryLocked(s.inbound.oldUntil)
	}
	next.previous = s.inbound
	s.inbound = next
	m.trimPreviousInboundSetsLocked(s, m.maxPreviousInboundSetsLocked())
	m.registerInboundTagSetLocked(next)
	m.noteExpiryLocked(next.expires)
	m.inbound.ensureAdditional(len(entries))
	for _, entry := range entries {
		m.addInboundTagLocked(next, entry)
	}
}

func sessionFromCiphers(peer foundation.Hash, root [32]byte, send, recv *cryptography.ChaCha20Poly1305, now, sessionLifetime uint64, initialWindow int) (*session, error) {
	if send == nil || recv == nil {
		return nil, ErrRatchet
	}
	defer send.ReleaseSensitive()
	defer recv.ReleaseSensitive()
	var sendKey, recvKey [32]byte
	if err := send.CopyKey(sendKey[:]); err != nil {
		return nil, err
	}
	if err := recv.CopyKey(recvKey[:]); err != nil {
		return nil, err
	}
	defer clear(sendKey[:])
	defer clear(recvKey[:])
	out, err := newTagSet(0, root, sendKey[:], now+sessionLifetime)
	if err != nil {
		return nil, err
	}
	in, err := newTagSet(0, root, recvKey[:], now+sessionLifetime)
	if err != nil {
		releaseTagSet(out)
		return nil, err
	}
	s := &session{
		peer:     peer,
		outbound: out,
		inbound:  in,
		created:  now,
		expires:  now + sessionLifetime,
	}
	out.owner, in.owner = s, s
	in.window = uint32(initialWindow)
	return s, nil
}

// adoptGlareInboundLocked retains a glare-discarded initiator session's inbound
// tagset on old.inbound.previous for glareInboundDrainLife so in-flight peer
// replies (e.g. a streaming SYN-ACK encrypted under the peer's temporary
// responder session before it saw our NSR) still decrypt without tripping an
// application RTO stall. Best-effort: never evicts live sessions and never
// fails NSR processing on tag-budget pressure.
//
// +checklocks:m.mu
func (m *RatchetManager) adoptGlareInboundLocked(old, discarded *session, now uint64) {
	if old == nil || old.inbound == nil || discarded == nil || discarded.inbound == nil {
		return
	}
	// Never evict live DH-ratchet previous tagsets on an already-confirmed
	// session just to drain a late glare NSR.
	if old.confirmed {
		nonGlarePrev := 0
		for cur := old.inbound.previous; cur != nil; cur = cur.previous {
			if !cur.glareDrain {
				nonGlarePrev++
			}
		}
		if nonGlarePrev >= m.maxPreviousInboundSetsLocked() {
			return
		}
	}
	needed := int(discarded.inbound.window)
	if needed <= 0 || m.inbound.len()+needed > m.config.MaxInboundTags {
		return
	}
	entries, err := m.scratchEntriesLocked(needed)
	if err != nil {
		return
	}
	defer func() {
		clear(entries)
	}()
	drainSet := discarded.inbound
	for range needed {
		entry, deriveErr := drainSet.deriveEntry()
		if deriveErr != nil {
			return
		}
		if m.inbound.contains(tagToUint64(entry.tag)) {
			clear(entry.key[:])
			return
		}
		if _, exists := m.pending[entry.tag]; exists {
			clear(entry.key[:])
			return
		}
		entries = append(entries, entry)
	}
	m.trimPreviousInboundSetsLocked(old, m.maxPreviousInboundSetsLocked()-1)
	discarded.inbound = nil
	drainSet.owner = old
	drainSet.glareDrain = true
	drainSet.oldUntil = now + glareInboundDrainLife
	if drainSet.expires > drainSet.oldUntil {
		drainSet.expires = drainSet.oldUntil
	}
	// Append at the tail of old.inbound.previous so reclaimOldestPreviousTagSetLocked
	// always evicts dying glare-drain sets ahead of legitimate DH-ratchet sets.
	drainSet.previous = nil
	tail := old.inbound
	for tail.previous != nil {
		tail = tail.previous
	}
	tail.previous = drainSet
	m.registerInboundTagSetLocked(drainSet)
	m.noteExpiryLocked(drainSet.expires)
	m.inbound.ensureAdditional(len(entries))
	for i := range entries {
		m.addInboundTagLocked(drainSet, entries[i])
	}
}

// Installing never fails for lack of capacity: the session limit and the tag
// budget evict other sessions, unconfirmed and least recently used first.
//
// +checklocks:m.mu
func (m *RatchetManager) installSessionLocked(s *session, now uint64) error {
	if s == nil || s.inbound == nil {
		return ErrRatchet
	}
	old := m.sessions[s.peer]
	needed := int(s.inbound.window)
	entries, err := m.scratchEntriesLocked(needed)
	if err != nil {
		return err
	}
	defer func() {
		clear(entries)
	}()
	for range needed {
		entry, deriveErr := s.inbound.deriveEntry()
		if deriveErr != nil {
			return deriveErr
		}
		if idx, exists := m.inbound.find(tagToUint64(entry.tag)); exists {
			setID, gen, _ := unpackTagMeta(m.inbound.meta[idx])
			currentSet := m.tagSetByHandleLocked(setID, gen)
			if old == nil || currentSet == nil || currentSet.owner != old {
				clear(entry.key[:])
				return ErrRatchet
			}
		}
		if _, exists := m.pending[entry.tag]; exists {
			clear(entry.key[:])
			return ErrRatchet
		}
		entries = append(entries, entry)
	}
	if old != nil {
		m.discardSessionLocked(s.peer, old)
	}
	for len(m.sessions) >= m.config.MaxSessions {
		victim := m.sessionVictimLocked(nil)
		if victim == nil {
			return ErrRatchet
		}
		m.discardSessionLocked(victim.peer, victim)
	}
	if !m.reserveInboundTagsLocked(needed, nil) {
		return ErrRatchetTagExhausted
	}
	m.sessions[s.peer] = s
	m.registerInboundTagSetLocked(s.inbound)
	m.noteExpiryLocked(s.expires)
	m.noteExpiryLocked(s.inbound.expires)
	m.inbound.ensureAdditional(len(entries))
	for _, entry := range entries {
		m.addInboundTagLocked(s.inbound, entry)
	}
	return nil
}

// reserveInboundTagsLocked reclaims superseded previous tagsets on keep first,
// then evicts other sessions until needed more receive tags fit the budget.
//
// +checklocks:m.mu
func (m *RatchetManager) reserveInboundTagsLocked(needed int, keep *session) bool {
	for m.inbound.len()+needed > m.config.MaxInboundTags {
		if keep != nil && m.reclaimOldestPreviousTagSetLocked(keep) {
			continue
		}
		victim := m.sessionVictimLocked(keep)
		if victim == nil {
			return false
		}
		m.discardSessionLocked(victim.peer, victim)
	}
	return true
}

// reclaimOldestPreviousTagSetLocked unlinks and releases the oldest retained
// previous inbound tagSet on s, leaving s.inbound intact.
//
// +checklocks:m.mu
func (m *RatchetManager) reclaimOldestPreviousTagSetLocked(s *session) bool {
	if s == nil || s.inbound == nil || s.inbound.previous == nil {
		return false
	}
	prev := s.inbound
	for prev.previous.previous != nil {
		prev = prev.previous
	}
	tail := prev.previous
	prev.previous = nil
	m.removeTagSetTagsLocked(tail)
	m.unregisterInboundTagSetLocked(tail)
	m.releaseTagSetLocked(tail)
	return true
}

// trimPreviousInboundSetsLocked enforces maxDepth retained entries on
// s.inbound.previous by immediately releasing older tail tagSets.
//
// +checklocks:m.mu
func (m *RatchetManager) trimPreviousInboundSetsLocked(s *session, maxDepth int) {
	if s == nil || s.inbound == nil {
		return
	}
	if maxDepth < 0 {
		maxDepth = 0
	}
	prev := s.inbound
	for range maxDepth {
		if prev.previous == nil {
			return
		}
		prev = prev.previous
	}
	for tail := prev.previous; tail != nil; {
		next := tail.previous
		tail.previous = nil
		m.removeTagSetTagsLocked(tail)
		m.unregisterInboundTagSetLocked(tail)
		m.releaseTagSetLocked(tail)
		tail = next
	}
	prev.previous = nil
}

// +checklocks:m.mu
func (m *RatchetManager) checkLocked(now uint64) error {
	if m.closed {
		return ErrRatchetClosed
	}
	if !m.hasTerminated && now <= m.nextExpiry {
		return nil
	}
	nextExpiry := ^uint64(0)
	for tag, pending := range m.pending {
		if pending.expires < now {
			pending.handshake.ReleaseSensitive()
			m.removePendingTagLocked(tag)
			continue
		}
		if pending.expires < nextExpiry {
			nextExpiry = pending.expires
		}
	}
	for peer, s := range m.sessions {
		if s.expires < now || s.terminated {
			m.discardSessionLocked(peer, s)
			continue
		}
		if s.expires < nextExpiry {
			nextExpiry = s.expires
		}
		if minTagExpiry := m.expireOldTagsLocked(s, now); minTagExpiry < nextExpiry {
			nextExpiry = minTagExpiry
		}
	}
	m.nextExpiry = nextExpiry
	m.hasTerminated = false
	return nil
}

// +checklocks:m.mu
func (m *RatchetManager) expireOldTagsLocked(s *session, now uint64) uint64 {
	nextExpiry := ^uint64(0)
	if s.inbound == nil {
		return nextExpiry
	}
	if s.inbound.expires < now {
		m.removeTagSetTagsLocked(s.inbound)
	} else if len(s.inbound.receiveTags) != 0 && s.inbound.expires < nextExpiry {
		nextExpiry = s.inbound.expires
	}
	previous := s.inbound
	for set := previous.previous; set != nil; set = previous.previous {
		if set.expires >= now && (set.oldUntil == 0 || set.oldUntil >= now) {
			if set.expires < nextExpiry {
				nextExpiry = set.expires
			}
			if set.oldUntil != 0 && set.oldUntil < nextExpiry {
				nextExpiry = set.oldUntil
			}
			previous = set
			continue
		}
		previous.previous = set.previous
		m.removeTagSetTagsLocked(set)
		m.unregisterInboundTagSetLocked(set)
		m.releaseTagSetLocked(set)
	}
	return nextExpiry
}

// +checklocks:m.mu
func (m *RatchetManager) removeSessionTagsLocked(s *session) {
	if s == nil {
		return
	}
	for set := s.inbound; set != nil; set = set.previous {
		m.removeTagSetTagsLocked(set)
		m.unregisterInboundTagSetLocked(set)
	}
}

// sessionVictimLocked selects the session to evict: terminated first, then
// unconfirmed, then the least recently used. Expiry tracks the last
// authenticated send or receive.
//
// +checklocks:m.mu
func (m *RatchetManager) sessionVictimLocked(keep *session) *session {
	var victim *session
	for _, s := range m.sessions {
		if s != keep && (victim == nil || evictsBefore(s, victim)) {
			victim = s
		}
	}
	return victim
}

func evictsBefore(a, b *session) bool {
	if a.terminated != b.terminated {
		return a.terminated
	}
	if a.confirmed != b.confirmed {
		return !a.confirmed
	}
	if a.expires != b.expires {
		return a.expires < b.expires
	}
	return bytes.Compare(a.peer[:], b.peer[:]) < 0
}

// +checklocks:m.mu
func (m *RatchetManager) discardSessionLocked(peer foundation.Hash, s *session) {
	if s == nil {
		return
	}
	m.removeSessionTagsLocked(s)
	delete(m.sessions, peer)
	m.releaseSessionLocked(s)
}

// RefreshOutbound keeps receive tags live but blocks existing-session sends
// until an existing delivery follows a recovery write or a fresh
// session takes over.
// The sequence cutoff includes handshakes still being prepared.
func (m *RatchetManager) RefreshOutbound(peer foundation.Hash) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sessions[peer]; s != nil && !s.terminated {
		s.refreshAfter = m.sessionSeq
		s.refreshAttempted = false
	}
}

// RetirePeer removes an established session and its inbound tags. A subsequent
// send must establish a new session instead of reusing a failed reply exchange.
func (m *RatchetManager) RetirePeer(peer foundation.Hash) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.discardSessionLocked(peer, m.sessions[peer])
}

// ReleaseSensitive clears all local key material and releases unfinished
// handshakes. It waits for in-flight unlocked handshakes to finish before
// wiping static keys. It is idempotent and all later operations return
// ErrRatchetClosed.
func (m *RatchetManager) ReleaseSensitive() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		for {
			cur := m.flightState.Load()
			if cur&flightClosingBit != 0 {
				break
			}
			if m.flightState.CompareAndSwap(cur, cur|flightClosingBit) {
				break
			}
		}
		for tag, p := range m.pending {
			p.handshake.ReleaseSensitive()
			m.removePendingTagLocked(tag)
		}
		for peer, s := range m.sessions {
			m.discardSessionLocked(peer, s)
		}
		m.clearAllInboundLocked()
		for i := range m.freeReceiveTags {
			clear(m.freeReceiveTags[i][:cap(m.freeReceiveTags[i])])
			m.freeReceiveTags[i] = nil
		}
		m.freeReceiveTags = nil
		clear(m.windowScratch)
		clear(m.windowTags)
		m.replays.reset()
	}
	if m.flightState.Load() != flightClosingBit {
		if m.drained == nil {
			m.drained = make(chan struct{})
		}
		wait := m.drained
		m.mu.Unlock()
		<-wait
		m.mu.Lock()
	}
	clear(m.private[:])
	clear(m.staticPub[:])
	m.mu.Unlock()
}

func (m *RatchetManager) Close() error { m.ReleaseSensitive(); return nil }

// +checklocks:m.mu
func (m *RatchetManager) releaseSessionLocked(s *session) {
	if s == nil {
		return
	}
	releaseTagSet(s.outbound)
	for set := s.inbound; set != nil; {
		previous := set.previous
		m.releaseTagSetLocked(set)
		set = previous
	}
	if s.dh != nil {
		s.dh.forward.localKey.ReleaseSensitive()
		s.dh.reverse.localKey.ReleaseSensitive()
		clear(s.dh.forward.received.key[:])
		clear(s.dh.forward.pending.key[:])
		clear(s.dh.reverse.received.key[:])
		clear(s.dh.reverse.pending.key[:])
		*s.dh = sessionDH{}
		s.dh = nil
	}
	s.terminated = true
}

// +checklocks:m.mu
func (m *RatchetManager) releaseTagSetLocked(s *tagSet) {
	if s == nil {
		return
	}
	tags := s.receiveTags
	s.receiveTags = nil
	m.recycleReceiveTagsLocked(tags)
	releaseTagSet(s)
}

func releaseSession(s *session) {
	if s == nil {
		return
	}
	releaseTagSet(s.outbound)
	for set := s.inbound; set != nil; {
		previous := set.previous
		releaseTagSet(set)
		set = previous
	}
	if s.dh != nil {
		s.dh.forward.localKey.ReleaseSensitive()
		s.dh.reverse.localKey.ReleaseSensitive()
		clear(s.dh.forward.received.key[:])
		clear(s.dh.forward.pending.key[:])
		clear(s.dh.reverse.received.key[:])
		clear(s.dh.reverse.pending.key[:])
		*s.dh = sessionDH{}
		s.dh = nil
	}
	s.terminated = true
}

func releaseTagSet(s *tagSet) {
	if s == nil {
		return
	}
	clear(s.root[:])
	clear(s.nextRoot[:])
	clear(s.tagChain[:])
	clear(s.tagConst[:])
	clear(s.keyChain[:])
	clear(s.receiveTags)
	s.receiveTags = nil
	s.previous = nil
}

// validateNewPayload checks the leading DateTime block. acceptUntil is the
// last Unix millisecond at which the same block still passes this check.
func validateNewPayload(payload []byte, now uint64) (application []byte, acceptUntil uint64, err error) {
	if len(payload) < 7 || payload[0] != ratchetDateTime || binary.BigEndian.Uint16(payload[1:3]) != 4 {
		return nil, 0, ErrRatchet
	}
	timestamp := uint64(binary.BigEndian.Uint32(payload[3:7]))
	seconds := now / 1000
	if timestamp+300 < seconds || timestamp > seconds+120 {
		return nil, 0, ErrRatchetExpired
	}
	return payload[7:], (timestamp+300)*1000 + 999, nil
}

func newTagSet(id uint16, root [32]byte, input []byte, expires uint64) (*tagSet, error) {
	step := hkdf64(root[:], input, "KDFDHRatchetStep")
	chains := hkdf64(step[32:], nil, "TagAndKeyGenKeys")
	init := hkdf64(chains[:32], nil, "STInitialization")
	defer clear(step[:])
	defer clear(chains[:])
	defer clear(init[:])
	set := &tagSet{id: id, root: root, expires: expires}
	copy(set.nextRoot[:], step[:32])
	copy(set.tagChain[:], init[:32])
	copy(set.tagConst[:], init[32:])
	copy(set.keyChain[:], chains[32:])
	return set, nil
}

func (s *tagSet) nextEntry() (tagEntry, error) {
	return s.deriveEntry()
}

func (s *tagSet) deriveEntry() (tagEntry, error) {
	if s == nil || s.next > 65535 {
		return tagEntry{}, ErrRatchetTagExhausted
	}
	tagData := hkdf64(s.tagChain[:], s.tagConst[:], "SessionTagKeyGen")
	keyData := hkdf64(s.keyChain[:], nil, "SymmetricRatchet")
	defer clear(tagData[:])
	defer clear(keyData[:])
	var entry tagEntry
	entry.n = uint16(s.next)
	copy(entry.key[:], keyData[32:])
	copy(entry.tag[:], tagData[32:40])
	copy(s.tagChain[:], tagData[:32])
	copy(s.keyChain[:], keyData[:32])
	s.next++
	return entry, nil
}

func hkdf64(salt, input []byte, info string) [64]byte {
	prk := hmacSHA256(salt, input, nil, 0, false)
	first := hmacSHA256(prk[:], nil, nil, 1, true, info)
	second := hmacSHA256(prk[:], first[:], nil, 2, true, info)
	var result [64]byte
	copy(result[:32], first[:])
	copy(result[32:], second[:])
	clear(prk[:])
	clear(first[:])
	clear(second[:])
	return result
}

// hmacSHA256 is the fixed-size, allocation-free HMAC primitive used by the
// ratchet KDF. Ratchet keys are at most one SHA-256 block and its HKDF info
// strings are bounded constants.
func hmacSHA256(key, prefix, suffix []byte, counter byte, includeCounter bool, info ...string) [32]byte {
	var keyBlock [64]byte
	if len(key) > len(keyBlock) {
		digest := sha256.Sum256(key)
		copy(keyBlock[:], digest[:])
		clear(digest[:])
	} else {
		copy(keyBlock[:], key)
	}
	var inner [256]byte
	for index := range keyBlock {
		inner[index] = keyBlock[index] ^ 0x36
	}
	off := len(keyBlock)
	off += copy(inner[off:], prefix)
	off += copy(inner[off:], suffix)
	for _, value := range info {
		off += copy(inner[off:], value)
	}
	if includeCounter {
		inner[off] = counter
		off++
	}
	innerDigest := sha256.Sum256(inner[:off])
	var outer [96]byte
	for index := range keyBlock {
		outer[index] = keyBlock[index] ^ 0x5c
	}
	copy(outer[64:], innerDigest[:])
	result := sha256.Sum256(outer[:])
	clear(keyBlock[:])
	clear(inner[:off])
	clear(innerDigest[:])
	clear(outer[:])
	return result
}

func deriveReplyTag(chain [32]byte) [replyTagLen]byte {
	material := hkdf64(chain[:], nil, "SessionReplyTags")
	defer clear(material[:])
	step := hkdf64(chain[:], material[:32], "KDFDHRatchetStep")
	defer clear(step[:])
	chains := hkdf64(step[32:], nil, "TagAndKeyGenKeys")
	defer clear(chains[:])
	state := hkdf64(chains[:32], nil, "STInitialization")
	defer clear(state[:])
	entry := hkdf64(state[:32], state[32:], "SessionTagKeyGen")
	defer clear(entry[:])
	var tag [replyTagLen]byte
	copy(tag[:], entry[32:40])
	return tag
}

func responderPeerID(h *Responder) []byte {
	if h == nil || !h.hasAliceStatic {
		return nil
	}
	return h.aliceStatic[:]
}

func sessionForSet(set *tagSet, _ map[foundation.Hash]*session) *session {
	if set == nil {
		return nil
	}
	return set.owner
}

func sessionPeer(set *tagSet, sessions map[foundation.Hash]*session) foundation.Hash {
	if s := sessionForSet(set, sessions); s != nil {
		return s.peer
	}
	return foundation.Hash{}
}
