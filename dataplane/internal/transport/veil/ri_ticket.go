package veil

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	riTicketAADLabel = "ivnp-veil-ri-ticket-v1"

	RICacheTicketKeyIDSize     = 4
	RICacheTicketNonceSize     = chacha20poly1305.NonceSize // 12 B: keyID[4] || counter[8 BE]
	RICacheTicketPlaintextSize = 122
	RICacheTicketTagSize       = chacha20poly1305.Overhead // 16 B
	RICacheTicketSize          = RICacheTicketKeyIDSize + RICacheTicketNonceSize + RICacheTicketPlaintextSize + RICacheTicketTagSize
	RICacheFramePayloadSize    = 32 + RICacheTicketSize // expectedServerRIHash[32] || ticketBytes[154] = 186 B
	RICacheTicketAADSize       = len(riTicketAADLabel) + 1 + 1 + 32 + 32 + ShortIDSize + 32

	RICacheKeyRotateInterval = 45 * time.Minute
	RICacheTicketMaxAge      = 90 * time.Minute
	RICacheRefreshMargin     = 75 * time.Minute
	RICacheMaxFutureSkew     = 2 * time.Minute

	RICacheServerMaxEntries = 2048
	RICacheClientMaxEntries = 512
)

// Compile-time wire size invariants for RICacheTicket.
var (
	_ [RICacheTicketSize - 154]byte
	_ [154 - RICacheTicketSize]byte
	_ [RICacheFramePayloadSize - 186]byte
	_ [186 - RICacheFramePayloadSize]byte
	_ [RICacheTicketAADSize - 128]byte
	_ [128 - RICacheTicketAADSize]byte
)

var (
	ErrRICacheTicketKeyUnknown = errors.New("veil: router info cache ticket key unknown")
	ErrRICacheTicketInvalid    = errors.New("veil: invalid router info cache ticket")
)

// RICacheTicketAADParams binds an RICacheTicket to one server identity,
// network partition, short ID, and transport.
type RICacheTicketAADParams struct {
	ServerRouterHash   [32]byte
	ServerStaticPublic [32]byte
	AuthDomain         [32]byte
	ShortID            [ShortIDSize]byte
	NetworkID          uint8
	Transport          TransportKind
	HasAuthDomain      bool
}

// BuildRICacheTicketAAD constructs the exact 128-byte AEAD AAD for an RICacheTicket.
func BuildRICacheTicketAAD(p RICacheTicketAADParams) [RICacheTicketAADSize]byte {
	var aad [RICacheTicketAADSize]byte
	off := copy(aad[:], riTicketAADLabel)
	aad[off] = p.NetworkID
	off++
	aad[off] = byte(p.Transport)
	off++
	off += copy(aad[off:], p.ServerRouterHash[:])
	off += copy(aad[off:], p.ServerStaticPublic[:])
	off += copy(aad[off:], p.ShortID[:])
	if p.HasAuthDomain {
		digest := sha256.Sum256(p.AuthDomain[:])
		copy(aad[off:], digest[:])
		clear(digest[:])
	}
	return aad
}

// RICacheTicketClaims holds the 122-byte authenticated payload of an RICacheTicket.
type RICacheTicketClaims struct {
	ClientRouterHash    [32]byte
	ClientRISHA256      [32]byte
	ClientSigningPubKey [32]byte
	SigningKeyType      uint16
	OrigFullRIAuthUnix  int64
	IssuedAtUnix        int64
	AdmissionGen        uint64
}

// Wipe zeroes sensitive fields in claims.
func (c *RICacheTicketClaims) Wipe() {
	clear(c.ClientRouterHash[:])
	clear(c.ClientRISHA256[:])
	clear(c.ClientSigningPubKey[:])
	c.SigningKeyType = 0
	c.OrigFullRIAuthUnix = 0
	c.IssuedAtUnix = 0
	c.AdmissionGen = 0
}

// RICacheTicketIssuer seals and opens RAM-only AEAD RouterInfo cache tickets
// with lazy 45-minute key rotation and monotonic counter nonces.
type RICacheTicketIssuer struct {
	mu sync.Mutex
	// +checklocks:mu
	curKey [32]byte
	// +checklocks:mu
	curKeyID [RICacheTicketKeyIDSize]byte
	// +checklocks:mu
	curRotatedAt time.Time
	// +checklocks:mu
	curCounter uint64
	// +checklocks:mu
	hasCur bool
	// +checklocks:mu
	prevKey [32]byte
	// +checklocks:mu
	prevKeyID [RICacheTicketKeyIDSize]byte
	// +checklocks:mu
	hasPrev bool
}

// NewRICacheTicketIssuer constructs a lazy-rotating RAM-only ticket issuer.
func NewRICacheTicketIssuer() *RICacheTicketIssuer {
	return &RICacheTicketIssuer{}
}

// +checklocks:r.mu
func (r *RICacheTicketIssuer) rotateLocked(now time.Time) error {
	if r.hasCur {
		if now.Sub(r.curRotatedAt) < RICacheKeyRotateInterval {
			return nil
		}
		// Only drop old curKey without demoting to prevKey once the latest ticket
		// that could have been issued under curKey (curRotatedAt + 45m) is past
		// its 90m lifetime (curRotatedAt + 135m).
		if now.Sub(r.curRotatedAt) >= RICacheKeyRotateInterval+RICacheTicketMaxAge {
			clear(r.prevKey[:])
			clear(r.prevKeyID[:])
			r.hasPrev = false
		} else {
			r.prevKey = r.curKey
			r.prevKeyID = r.curKeyID
			r.hasPrev = true
		}
	}
	var newKey [32]byte
	if _, err := rand.Read(newKey[:]); err != nil {
		return err
	}
	var newID [RICacheTicketKeyIDSize]byte
	for {
		if _, err := rand.Read(newID[:]); err != nil {
			clear(newKey[:])
			return err
		}
		dupPrev := r.hasPrev && newID == r.prevKeyID
		dupCur := r.hasCur && newID == r.curKeyID
		if !dupPrev && !dupCur {
			break
		}
	}
	r.curKey = newKey
	r.curKeyID = newID
	r.curRotatedAt = now
	r.curCounter = 0
	r.hasCur = true
	clear(newKey[:])
	return nil
}

// Issue seals claims under the current RAM-only ticket key using aad.
func (r *RICacheTicketIssuer) Issue(claims RICacheTicketClaims, aad [RICacheTicketAADSize]byte, now time.Time) ([RICacheTicketSize]byte, error) {
	var out [RICacheTicketSize]byte
	if r == nil {
		return out, ErrRICacheTicketInvalid
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	r.mu.Lock()
	if err := r.rotateLocked(now); err != nil {
		r.mu.Unlock()
		return out, err
	}
	key := r.curKey
	keyID := r.curKeyID
	counter := r.curCounter
	r.curCounter++
	r.mu.Unlock()
	defer clear(key[:])

	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return out, err
	}
	var nonce [RICacheTicketNonceSize]byte
	copy(nonce[:RICacheTicketKeyIDSize], keyID[:])
	binary.BigEndian.PutUint64(nonce[RICacheTicketKeyIDSize:], counter)

	var plain [RICacheTicketPlaintextSize]byte
	defer clear(plain[:])
	off := 0
	off += copy(plain[off:], claims.ClientRouterHash[:])
	off += copy(plain[off:], claims.ClientRISHA256[:])
	off += copy(plain[off:], claims.ClientSigningPubKey[:])
	binary.BigEndian.PutUint16(plain[off:off+2], claims.SigningKeyType)
	off += 2
	binary.BigEndian.PutUint64(plain[off:off+8], uint64(claims.OrigFullRIAuthUnix))
	off += 8
	binary.BigEndian.PutUint64(plain[off:off+8], uint64(claims.IssuedAtUnix))
	off += 8
	binary.BigEndian.PutUint64(plain[off:off+8], claims.AdmissionGen)

	copy(out[:RICacheTicketKeyIDSize], keyID[:])
	copy(out[RICacheTicketKeyIDSize:RICacheTicketKeyIDSize+RICacheTicketNonceSize], nonce[:])
	sealed := aead.Seal(out[RICacheTicketKeyIDSize+RICacheTicketNonceSize:RICacheTicketKeyIDSize+RICacheTicketNonceSize], nonce[:], plain[:], aad[:])
	if len(sealed) != RICacheTicketPlaintextSize+RICacheTicketTagSize {
		clear(out[:])
		return [RICacheTicketSize]byte{}, ErrRICacheTicketInvalid
	}
	return out, nil
}

// Open authenticates and decrypts ticketBytes using aad. Unknown keyIDs (such
// as after a server restart or key expiry) return ErrRICacheTicketKeyUnknown;
// tampered ciphertexts or mismatched AAD return ErrRICacheTicketInvalid.
// Callers MUST verify client Proof-of-Possession before checking ticket
// freshness, admissionGen, or server RI cache membership.
func (r *RICacheTicketIssuer) Open(ticketBytes []byte, aad [RICacheTicketAADSize]byte, now time.Time) (claims RICacheTicketClaims, usedPrevKey bool, err error) {
	if r == nil || len(ticketBytes) != RICacheTicketSize {
		return claims, false, ErrRICacheTicketInvalid
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var keyID [RICacheTicketKeyIDSize]byte
	copy(keyID[:], ticketBytes[:RICacheTicketKeyIDSize])

	var key [32]byte
	found := false
	r.mu.Lock()
	if r.hasCur && now.Sub(r.curRotatedAt) >= RICacheKeyRotateInterval {
		_ = r.rotateLocked(now)
	}
	switch {
	case r.hasCur && keyID == r.curKeyID:
		key = r.curKey
		found = true
	case r.hasPrev && keyID == r.prevKeyID:
		key = r.prevKey
		usedPrevKey = true
		found = true
	}
	r.mu.Unlock()
	if !found {
		return claims, false, ErrRICacheTicketKeyUnknown
	}
	defer clear(key[:])

	nonce := ticketBytes[RICacheTicketKeyIDSize : RICacheTicketKeyIDSize+RICacheTicketNonceSize]
	ciphertext := ticketBytes[RICacheTicketKeyIDSize+RICacheTicketNonceSize:]
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return claims, false, ErrRICacheTicketInvalid
	}
	var plainBuf [RICacheTicketPlaintextSize]byte
	defer clear(plainBuf[:])
	plain, err := aead.Open(plainBuf[:0], nonce, ciphertext, aad[:])
	if err != nil || len(plain) != RICacheTicketPlaintextSize {
		return claims, false, ErrRICacheTicketInvalid
	}

	off := 0
	off += copy(claims.ClientRouterHash[:], plain[off:off+32])
	off += copy(claims.ClientRISHA256[:], plain[off:off+32])
	off += copy(claims.ClientSigningPubKey[:], plain[off:off+32])
	claims.SigningKeyType = binary.BigEndian.Uint16(plain[off : off+2])
	off += 2
	claims.OrigFullRIAuthUnix = int64(binary.BigEndian.Uint64(plain[off : off+8]))
	off += 8
	claims.IssuedAtUnix = int64(binary.BigEndian.Uint64(plain[off : off+8]))
	off += 8
	claims.AdmissionGen = binary.BigEndian.Uint64(plain[off : off+8])
	return claims, usedPrevKey, nil
}

// Wipe zeroes all in-memory ticket keys.
func (r *RICacheTicketIssuer) Wipe() {
	if r == nil {
		return
	}
	r.mu.Lock()
	clear(r.curKey[:])
	clear(r.curKeyID[:])
	clear(r.prevKey[:])
	clear(r.prevKeyID[:])
	r.curCounter = 0
	r.curRotatedAt = time.Time{}
	r.hasCur = false
	r.hasPrev = false
	r.mu.Unlock()
}

// ClientRICacheEntry stores one server-issued RICacheTicket bound to the exact
// local RouterInfo snapshot and server static key negotiated when issued.
// All fields are pointer-free scalars so ClientRICache maps remain GC noscan.
type ClientRICacheEntry struct {
	Ticket                 [RICacheTicketSize]byte
	ClientRISHA256         [32]byte
	ClientRIIdentityDigest [32]byte
	ServerStaticPublic     [32]byte
	ClientRIPublishedUnix  int64
	StoredAtUnixNano       int64
	lastUsedAtUnixNano     int64
}

// ClientRICache is a bounded RAM-only LRU cache of server-issued RICacheTickets.
type ClientRICache struct {
	mu sync.Mutex
	// +checklocks:mu
	entries map[[32]byte]ClientRICacheEntry
	// +checklocks:mu
	maxEntries int
}

// NewClientRICache constructs a bounded client ticket cache.
func NewClientRICache(maxEntries int) *ClientRICache {
	if maxEntries <= 0 {
		maxEntries = RICacheClientMaxEntries
	}
	return &ClientRICache{
		entries:    make(map[[32]byte]ClientRICacheEntry),
		maxEntries: maxEntries,
	}
}

// Get returns a usable cached ticket for peer matching serverStaticPub and
// curIdentityDigest (surviving routine 30-minute timestamp-only RI refreshes
// until RICacheRefreshMargin), or false if missing/expired/stale.
func (c *ClientRICache) Get(peer, serverStaticPub, curIdentityDigest [32]byte, now time.Time) (ClientRICacheEntry, bool) {
	if c == nil {
		return ClientRICacheEntry{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[peer]
	if !ok {
		return ClientRICacheEntry{}, false
	}
	if entry.ServerStaticPublic != serverStaticPub || entry.ClientRIIdentityDigest != curIdentityDigest {
		clear(entry.Ticket[:])
		delete(c.entries, peer)
		return ClientRICacheEntry{}, false
	}
	if riCacheEntryExpired(nowNano, entry.StoredAtUnixNano, true) {
		clear(entry.Ticket[:])
		delete(c.entries, peer)
		return ClientRICacheEntry{}, false
	}
	if entry.ClientRIPublishedUnix != 0 && riCachePublishedExpired(now.Unix(), entry.ClientRIPublishedUnix) {
		clear(entry.Ticket[:])
		delete(c.entries, peer)
		return ClientRICacheEntry{}, false
	}
	entry.lastUsedAtUnixNano = nowNano
	c.entries[peer] = entry
	return entry, true
}

// Put stores entry for peer, evicting the least-recently-used entry when full.
func (c *ClientRICache) Put(peer [32]byte, entry ClientRICacheEntry, now time.Time) {
	if c == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()
	if entry.StoredAtUnixNano == 0 {
		entry.StoredAtUnixNano = nowNano
	}
	entry.lastUsedAtUnixNano = nowNano
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[peer]; !exists && len(c.entries) >= c.maxEntries {
		c.evictOldestLocked()
	}
	c.entries[peer] = entry
}

// Delete removes and wipes any cached ticket for peer.
func (c *ClientRICache) Delete(peer [32]byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if entry, ok := c.entries[peer]; ok {
		clear(entry.Ticket[:])
		delete(c.entries, peer)
	}
	c.mu.Unlock()
}

// Clear wipes and removes all cached tickets.
func (c *ClientRICache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	for k, entry := range c.entries {
		clear(entry.Ticket[:])
		delete(c.entries, k)
	}
	c.mu.Unlock()
}

// +checklocks:c.mu
func (c *ClientRICache) evictOldestLocked() {
	var oldestKey [32]byte
	var oldestNano int64
	first := true
	for k, entry := range c.entries {
		earlier := entry.lastUsedAtUnixNano < oldestNano
		tieBreak := entry.lastUsedAtUnixNano == oldestNano && bytes.Compare(k[:], oldestKey[:]) < 0
		if first || earlier || tieBreak {
			oldestKey = k
			oldestNano = entry.lastUsedAtUnixNano
			first = false
		}
	}
	if !first {
		if entry, ok := c.entries[oldestKey]; ok {
			clear(entry.Ticket[:])
		}
		delete(c.entries, oldestKey)
	}
}

// ServerRICacheKey uniquely identifies one verified client RouterInfo snapshot.
type ServerRICacheKey struct {
	Peer     [32]byte
	RISHA256 [32]byte
}

type serverRICacheEntry struct {
	rawRI              []byte
	publishedUnix      int64
	storedAtUnixNano   int64
	lastUsedAtUnixNano int64
}

// ServerRICache is a bounded RAM-only cache of verified client RouterInfo blobs
// used unconditionally after ticket AEAD and PoP verification so PeerAdmission
// and NAT keepalive classification always inspect a full verified RouterInfo.
type ServerRICache struct {
	mu sync.Mutex
	// +checklocks:mu
	entries map[ServerRICacheKey]serverRICacheEntry
	// +checklocks:mu
	maxEntries int
}

// NewServerRICache constructs a bounded RAM-only server RouterInfo cache.
func NewServerRICache(maxEntries int) *ServerRICache {
	if maxEntries <= 0 {
		maxEntries = RICacheServerMaxEntries
	}
	return &ServerRICache{
		entries:    make(map[ServerRICacheKey]serverRICacheEntry),
		maxEntries: maxEntries,
	}
}

// Put stores an owned copy of rawRI under (peer, riSHA256).
func (s *ServerRICache) Put(peer, riSHA256 [32]byte, rawRI []byte, publishedUnix int64, now time.Time) {
	if s == nil || len(rawRI) == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()
	key := ServerRICacheKey{Peer: peer, RISHA256: riSHA256}
	owned := append([]byte(nil), rawRI...)
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, exists := s.entries[key]; exists {
		clear(prev.rawRI)
	} else if len(s.entries) >= s.maxEntries {
		s.evictExpiredOrOldestLocked(nowNano)
	}
	s.entries[key] = serverRICacheEntry{
		rawRI:              owned,
		publishedUnix:      publishedUnix,
		storedAtUnixNano:   nowNano,
		lastUsedAtUnixNano: nowNano,
	}
}

// Get looks up (peer, riSHA256) and returns an owned copy of rawRI and its
// publishedUnix timestamp when unexpired.
func (s *ServerRICache) Get(peer, riSHA256 [32]byte, now time.Time) ([]byte, int64, bool) {
	if s == nil {
		return nil, 0, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()
	key := ServerRICacheKey{Peer: peer, RISHA256: riSHA256}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok {
		return nil, 0, false
	}
	if riCacheEntryExpired(nowNano, entry.storedAtUnixNano, false) {
		clear(entry.rawRI)
		delete(s.entries, key)
		return nil, 0, false
	}
	entry.lastUsedAtUnixNano = nowNano
	s.entries[key] = entry
	return append([]byte(nil), entry.rawRI...), entry.publishedUnix, true
}

// DeletePeer wipes and removes all cached RouterInfo entries belonging to peer.
func (s *ServerRICache) DeletePeer(peer [32]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	for k, entry := range s.entries {
		if k.Peer == peer {
			clear(entry.rawRI)
			delete(s.entries, k)
		}
	}
	s.mu.Unlock()
}

// Clear wipes and removes all cached RouterInfo entries.
func (s *ServerRICache) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	for k, entry := range s.entries {
		clear(entry.rawRI)
		delete(s.entries, k)
	}
	s.mu.Unlock()
}

// +checklocks:s.mu
func (s *ServerRICache) evictExpiredOrOldestLocked(nowNano int64) {
	var oldestKey ServerRICacheKey
	var oldestNano int64
	hasOldest := false
	for k, entry := range s.entries {
		if riCacheEntryExpired(nowNano, entry.storedAtUnixNano, false) {
			clear(entry.rawRI)
			delete(s.entries, k)
			continue
		}
		earlier := entry.lastUsedAtUnixNano < oldestNano
		tieBreak := entry.lastUsedAtUnixNano == oldestNano && serverRICacheKeyLess(k, oldestKey)
		if !hasOldest || earlier || tieBreak {
			oldestKey = k
			oldestNano = entry.lastUsedAtUnixNano
			hasOldest = true
		}
	}
	if len(s.entries) < s.maxEntries || !hasOldest {
		return
	}
	if entry, ok := s.entries[oldestKey]; ok {
		clear(entry.rawRI)
	}
	delete(s.entries, oldestKey)
}

func riCachePublishedExpired(nowSec, publishedSec int64) bool {
	if publishedSec > nowSec {
		return uint64(publishedSec)-uint64(nowSec) > uint64(RICacheMaxFutureSkew/time.Second)
	}
	return uint64(nowSec)-uint64(publishedSec) >= uint64(RICacheRefreshMargin/time.Second)
}

func riCacheEntryExpired(nowNano, storedNano int64, inclusive bool) bool {
	if storedNano > nowNano {
		return uint64(storedNano)-uint64(nowNano) > uint64(RICacheMaxFutureSkew)
	}
	age := uint64(nowNano) - uint64(storedNano)
	if inclusive {
		return age >= uint64(RICacheTicketMaxAge)
	}
	return age > uint64(RICacheTicketMaxAge)
}

func serverRICacheKeyLess(a, b ServerRICacheKey) bool {
	if cmpPeer := bytes.Compare(a.Peer[:], b.Peer[:]); cmpPeer != 0 {
		return cmpPeer < 0
	}
	return bytes.Compare(a.RISHA256[:], b.RISHA256[:]) < 0
}
