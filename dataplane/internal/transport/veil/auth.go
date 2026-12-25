package veil

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	ProtocolVersion   = uint8(2)
	AuthTokenSize     = 32
	AuthPlaintextSize = 16
	ShortIDSize       = 8
	MaxClockSkew      = 60 * time.Second
	ReplayWindowTTL   = 2 * MaxClockSkew
	ReplayRingSize    = 4096

	LabelVTLSAuth           = "ivnp-vtls-auth-v1"
	LabelVQUICAuth          = "ivnp-vquic-auth-v1"
	LabelServerBind         = "ivnp-veil-server-bind-v1"
	LabelClientAuthExporter = "EXPORTER-ivnp-veil-auth-v2"
	LabelClientAuthContext  = "IVNP Veil v2 Client Auth\x00"
)

const (
	AuthFlagFastPath            uint8 = 1 << 0
	AuthFlagHybridMLKEM768      uint8 = 1 << 1
	AuthFlagVQUICNAT            uint8 = 1 << 2
	AuthFlagVQUICPeerTestHelper uint8 = 1 << 3
	AuthFlagPreferChaCha20      uint8 = 1 << 4
	AuthFlagVQUICDatagram       uint8 = 1 << 5
	AuthFlagRouterInfoCache     uint8 = 1 << 6
)

const (
	partitionAuthDomainLabel    = "ivnp-veil-partition-auth-v1"
	partitionShortIDDomainLabel = "ivnp-veil-partition-shortid-v1"
	partitionSaltMixLabel       = "ivnp-veil-partition-salt-v1"
)

// DerivePartitionCredentials derives domain-separated authentication material
// and a default ShortID from a network ID and 32-byte partition key. Distinct
// hash prefixes ensure publishing defaultShortID in RouterInfo reveals zero
// bits of authDomain.
func DerivePartitionCredentials(netID uint8, partitionKey [32]byte) (authDomain [32]byte, defaultShortID [ShortIDSize]byte) {
	h := sha256.New()
	_, _ = h.Write([]byte(partitionAuthDomainLabel))
	_, _ = h.Write([]byte{netID})
	_, _ = h.Write(partitionKey[:])
	var sum [32]byte
	h.Sum(sum[:0])
	authDomain = sum
	clear(sum[:])

	h.Reset()
	_, _ = h.Write([]byte(partitionShortIDDomainLabel))
	_, _ = h.Write([]byte{netID})
	_, _ = h.Write(partitionKey[:])
	h.Sum(sum[:0])
	copy(defaultShortID[:], sum[:ShortIDSize])
	clear(sum[:])
	return authDomain, defaultShortID
}

// MixPartitionSalt mixes a 32-byte partition authDomain into a caller-owned
// mutable salt buffer so SealAuthToken and OpenAuthToken bind handshakes to
// the partition without placing secret bytes into immutable Go strings.
func MixPartitionSalt(dst *[32]byte, salt []byte, authDomain [32]byte) {
	h := sha256.New()
	_, _ = h.Write([]byte(partitionSaltMixLabel))
	_, _ = h.Write(salt)
	_, _ = h.Write(authDomain[:])
	h.Sum(dst[:0])
}

var (
	ErrAuthFailed      = errors.New("veil: client authentication failed")
	ErrClientAuth      = errors.New("veil: client proof-of-possession failed")
	ErrClockSkew       = errors.New("veil: authentication timestamp outside skew window")
	ErrReplayDetected  = errors.New("veil: replayed authentication token")
	ErrInvalidShortID  = errors.New("veil: invalid short ID")
	ErrInvalidKey      = errors.New("veil: invalid X25519 key")
	ErrMalformedTLS    = errors.New("veil: malformed TLS 1.3 message")
	ErrServerBind      = errors.New("veil: server certificate binding mismatch")
	ErrUnsupportedPeer = errors.New("veil: unsupported TLS 1.3 parameters")
)

// AuthClaims carries the 16-byte plaintext authenticated inside a 32-byte
// VTLS legacy_session_id or VQUIC ClientHello.random token.
type AuthClaims struct {
	Version   uint8
	Flags     uint8
	NetworkID uint8
	Mode      uint8
	Timestamp uint32
	ShortID   [ShortIDSize]byte
}

// ParseShortID decodes a hex short ID (empty string yields all-zero 8 bytes).
func ParseShortID(raw string) ([ShortIDSize]byte, error) {
	var out [ShortIDSize]byte
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out, nil
	}
	if len(trimmed)%2 != 0 || len(trimmed) > ShortIDSize*2 {
		return out, ErrInvalidShortID
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return out, ErrInvalidShortID
	}
	copy(out[:], decoded)
	return out, nil
}

// FormatShortID encodes a short ID as lowercase hex, trimming trailing zero bytes
// while returning at least 2 hex digits when non-zero (or "" when all-zero).
func FormatShortID(id [ShortIDSize]byte) string {
	end := ShortIDSize
	for end > 0 && id[end-1] == 0 {
		end--
	}
	if end == 0 {
		return ""
	}
	return hex.EncodeToString(id[:end])
}

// SealAuthToken encrypts claims into a 32-byte uniform-random token and returns
// the derived 32-byte authKey used for server certificate binding.
func SealAuthToken(ephemeralPriv *ecdh.PrivateKey, serverPub *ecdh.PublicKey, salt, aad []byte, label string, claims AuthClaims) ([AuthTokenSize]byte, [32]byte, error) {
	var token [AuthTokenSize]byte
	var authKey [32]byte
	if ephemeralPriv == nil || serverPub == nil {
		return token, authKey, ErrInvalidKey
	}
	shared, err := ephemeralPriv.ECDH(serverPub)
	if err != nil {
		return token, authKey, err
	}
	defer clear(shared)

	keyBytes, err := hkdf.Key(sha256.New, shared, salt, label, 32)
	if err != nil {
		return token, authKey, err
	}
	copy(authKey[:], keyBytes)
	clear(keyBytes)

	aead, err := chacha20poly1305.New(authKey[:])
	if err != nil {
		clear(authKey[:])
		return token, authKey, err
	}
	var plaintext [AuthPlaintextSize]byte
	plaintext[0] = claims.Version
	plaintext[1] = claims.Flags
	plaintext[2] = claims.NetworkID
	plaintext[3] = claims.Mode
	binary.BigEndian.PutUint32(plaintext[4:8], claims.Timestamp)
	copy(plaintext[8:16], claims.ShortID[:])

	var nonce [chacha20poly1305.NonceSize]byte
	sealed := aead.Seal(token[:0], nonce[:], plaintext[:], aad)
	if len(sealed) != AuthTokenSize {
		clear(authKey[:])
		return [AuthTokenSize]byte{}, [32]byte{}, ErrAuthFailed
	}
	return token, authKey, nil
}

// OpenAuthToken decrypts and authenticates a 32-byte ClientHello token.
func OpenAuthToken(serverPriv *ecdh.PrivateKey, clientPubBytes []byte, salt, aad []byte, label string, token [AuthTokenSize]byte) (AuthClaims, [32]byte, error) {
	var claims AuthClaims
	var authKey [32]byte
	if serverPriv == nil || len(clientPubBytes) != 32 {
		return claims, authKey, ErrInvalidKey
	}
	clientPub, err := ecdh.X25519().NewPublicKey(clientPubBytes)
	if err != nil {
		return claims, authKey, ErrAuthFailed
	}
	shared, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return claims, authKey, ErrAuthFailed
	}
	defer clear(shared)

	keyBytes, err := hkdf.Key(sha256.New, shared, salt, label, 32)
	if err != nil {
		return claims, authKey, ErrAuthFailed
	}
	copy(authKey[:], keyBytes)
	clear(keyBytes)

	aead, err := chacha20poly1305.New(authKey[:])
	if err != nil {
		clear(authKey[:])
		return claims, authKey, ErrAuthFailed
	}
	var nonce [chacha20poly1305.NonceSize]byte
	var plainBuf [AuthPlaintextSize]byte
	opened, err := aead.Open(plainBuf[:0], nonce[:], token[:], aad)
	if err != nil || len(opened) != AuthPlaintextSize {
		clear(authKey[:])
		return claims, [32]byte{}, ErrAuthFailed
	}
	claims.Version = opened[0]
	claims.Flags = opened[1]
	claims.NetworkID = opened[2]
	claims.Mode = opened[3]
	claims.Timestamp = binary.BigEndian.Uint32(opened[4:8])
	copy(claims.ShortID[:], opened[8:16])
	return claims, authKey, nil
}

// ValidateAuthClaims verifies version, network ID, short ID, and clock skew.
func ValidateAuthClaims(claims AuthClaims, expectedNetID uint8, expectedShortID [ShortIDSize]byte, now time.Time) error {
	if claims.Version != ProtocolVersion || claims.NetworkID != expectedNetID {
		return ErrAuthFailed
	}
	if subtle.ConstantTimeCompare(claims.ShortID[:], expectedShortID[:]) != 1 {
		return ErrAuthFailed
	}
	maxSkewSec := uint64(MaxClockSkew / time.Second)
	ts := int64(claims.Timestamp)
	nowUnix := now.Unix()
	var diff uint64
	if ts >= nowUnix {
		diff = uint64(ts) - uint64(nowUnix)
	} else {
		diff = uint64(nowUnix) - uint64(ts)
	}
	if diff > maxSkewSec {
		return ErrClockSkew
	}
	return nil
}

// ReplayDigest computes the replay key for an authenticated ClientHello.
func ReplayDigest(clientPub []byte, token [AuthTokenSize]byte) [32]byte {
	if len(clientPub) == 32 {
		var buf [32 + AuthTokenSize]byte
		copy(buf[:32], clientPub)
		copy(buf[32:], token[:])
		return sha256.Sum256(buf[:])
	}
	h := sha256.New()
	_, _ = h.Write(clientPub)
	_, _ = h.Write(token[:])
	var digest [32]byte
	h.Sum(digest[:0])
	return digest
}

const (
	replayTableSize = ReplayRingSize * 2
	replayTableMask = replayTableSize - 1
)

type replayEntry struct {
	digest          [32]byte
	expiresUnixNano int64
}

// ReplayRing bounds memory for anti-replay tracking across VTLS and VQUIC servers.
// All fields are pointer-free (noscan).
type ReplayRing struct {
	mu sync.Mutex
	// +checklocks:mu
	ring [ReplayRingSize]replayEntry
	// +checklocks:mu
	used [ReplayRingSize / 64]uint64
	// +checklocks:mu
	table [replayTableSize]uint16
	// +checklocks:mu
	cursor uint16
}

// NewReplayRing creates a bounded anti-replay ring.
func NewReplayRing() *ReplayRing {
	return &ReplayRing{}
}

// CheckAndRecord returns false if digest was already seen within ReplayWindowTTL.
func (r *ReplayRing) CheckAndRecord(digest [32]byte, now time.Time) bool {
	nowNano := now.UnixNano()
	expiresNano := now.Add(ReplayWindowTTL).UnixNano()

	r.mu.Lock()
	defer r.mu.Unlock()

	if tableIdx, existingSlot, found := r.findLocked(digest); found {
		if r.isUsedLocked(existingSlot) && nowNano < r.ring[existingSlot].expiresUnixNano {
			return false
		}
		r.deleteTableAtLocked(tableIdx)
	}

	slot := int(r.cursor)
	if r.isUsedLocked(slot) {
		oldDigest := r.ring[slot].digest
		if oldTableIdx, oldSlot, found := r.findLocked(oldDigest); found && oldSlot == slot {
			r.deleteTableAtLocked(oldTableIdx)
		}
	}

	r.ring[slot] = replayEntry{
		digest:          digest,
		expiresUnixNano: expiresNano,
	}
	r.setUsedLocked(slot)
	r.insertLocked(digest, slot)
	r.cursor = uint16((slot + 1) & (ReplayRingSize - 1))
	return true
}

// Wipe clears all recorded replay entries and resets the ring.
func (r *ReplayRing) Wipe() {
	if r == nil {
		return
	}
	r.mu.Lock()
	clear(r.ring[:])
	clear(r.used[:])
	clear(r.table[:])
	r.cursor = 0
	r.mu.Unlock()
}

// +checklocks:r.mu
func (r *ReplayRing) isUsedLocked(slot int) bool {
	return (r.used[slot>>6] & (uint64(1) << (uint(slot) & 63))) != 0
}

// +checklocks:r.mu
func (r *ReplayRing) setUsedLocked(slot int) {
	r.used[slot>>6] |= uint64(1) << (uint(slot) & 63)
}

// +checklocks:r.mu
func (r *ReplayRing) findLocked(digest [32]byte) (int, int, bool) {
	idx := int(binary.LittleEndian.Uint16(digest[:2])) & replayTableMask
	for {
		entry := r.table[idx]
		if entry == 0 {
			return idx, -1, false
		}
		slot := int(entry - 1)
		if r.ring[slot].digest == digest {
			return idx, slot, true
		}
		idx = (idx + 1) & replayTableMask
	}
}

// +checklocks:r.mu
func (r *ReplayRing) insertLocked(digest [32]byte, slot int) {
	idx := int(binary.LittleEndian.Uint16(digest[:2])) & replayTableMask
	for r.table[idx] != 0 {
		idx = (idx + 1) & replayTableMask
	}
	r.table[idx] = uint16(slot + 1)
}

// +checklocks:r.mu
func (r *ReplayRing) deleteTableAtLocked(hole int) {
	idx := (hole + 1) & replayTableMask
	for {
		entry := r.table[idx]
		if entry == 0 {
			r.table[hole] = 0
			return
		}
		home := int(binary.LittleEndian.Uint16(r.ring[entry-1].digest[:2])) & replayTableMask
		if (uint(hole-home) & replayTableMask) < (uint(idx-home) & replayTableMask) {
			r.table[hole] = entry
			hole = idx
		}
		idx = (idx + 1) & replayTableMask
	}
}
