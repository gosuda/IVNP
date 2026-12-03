package datagram

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/internal/wire"
)

const (
	flagVersionMask uint16 = 0x000f
	flagOptions     uint16 = 0x0010
	flagOffline     uint16 = 0x0020
	v2AllowedFlags         = flagVersionMask | flagOptions | flagOffline
	v3AllowedFlags         = flagVersionMask | flagOptions

	offlineSigCacheBuckets = 32
	offlineSigCacheWays    = 4
)

type offlineSigCacheBucket struct {
	mu sync.RWMutex
	// +checklocks:mu
	entries [offlineSigCacheWays][sha256.Size]byte
	// +checklocks:mu
	occupied uint8
	// +checklocks:mu
	next uint8
}

type offlineSigCache struct {
	buckets [offlineSigCacheBuckets]offlineSigCacheBucket
}

// verifiedOfflineSigs memoizes valid mathematical offline-key authorizations
// (identity + signed offline header + authorization signature). Invalid
// signatures are never cached, and expiry is always checked independently.
var verifiedOfflineSigs offlineSigCache

func offlineSigCacheDigest(fromBytes, offlineSigned, offlineSig []byte) [sha256.Size]byte {
	const prefixBytes = 12
	total := prefixBytes + len(fromBytes) + len(offlineSigned) + len(offlineSig)
	var stack [1024]byte
	if total <= len(stack) {
		off := 0
		binary.BigEndian.PutUint32(stack[off:off+4], uint32(len(fromBytes)))
		off += 4
		off += copy(stack[off:], fromBytes)
		binary.BigEndian.PutUint32(stack[off:off+4], uint32(len(offlineSigned)))
		off += 4
		off += copy(stack[off:], offlineSigned)
		binary.BigEndian.PutUint32(stack[off:off+4], uint32(len(offlineSig)))
		off += 4
		off += copy(stack[off:], offlineSig)
		return sha256.Sum256(stack[:off])
	}
	h := sha256.New()
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(fromBytes)))
	h.Write(lenBuf[:])
	h.Write(fromBytes)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(offlineSigned)))
	h.Write(lenBuf[:])
	h.Write(offlineSigned)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(offlineSig)))
	h.Write(lenBuf[:])
	h.Write(offlineSig)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func (c *offlineSigCache) contains(digest [sha256.Size]byte) bool {
	bucket := &c.buckets[digest[0]&(offlineSigCacheBuckets-1)]
	bucket.mu.RLock()
	occupied := bucket.occupied
	for i := range offlineSigCacheWays {
		if occupied&(uint8(1)<<i) != 0 && bucket.entries[i] == digest {
			bucket.mu.RUnlock()
			return true
		}
	}
	bucket.mu.RUnlock()
	return false
}

func (c *offlineSigCache) add(digest [sha256.Size]byte) {
	bucket := &c.buckets[digest[0]&(offlineSigCacheBuckets-1)]
	bucket.mu.Lock()
	occupied := bucket.occupied
	for i := range offlineSigCacheWays {
		if occupied&(uint8(1)<<i) != 0 && bucket.entries[i] == digest {
			bucket.mu.Unlock()
			return
		}
	}
	slot := bucket.next & (offlineSigCacheWays - 1)
	bucket.entries[slot] = digest
	bucket.occupied |= uint8(1) << slot
	bucket.next = (slot + 1) & (offlineSigCacheWays - 1)
	bucket.mu.Unlock()
}

func verifyOfflineAuthorization(from foundation.Identity, offlineSigned, offlineSig []byte) (bool, error) {
	digest := offlineSigCacheDigest(from.Bytes(), offlineSigned, offlineSig)
	if verifiedOfflineSigs.contains(digest) {
		return true, nil
	}
	valid, err := from.Verify(offlineSigned, offlineSig)
	if err != nil || !valid {
		return valid, err
	}
	verifiedOfflineSigs.add(digest)
	return true, nil
}

// FlagOffline marks a Datagram2 packet carrying an offline signature section.
const FlagOffline = flagOffline

// OfflineSignature is the canonical foundation offline signature: a transient
// signing key plus its authorizing signature.
type OfflineSignature = foundation.OfflineSignature

type V2 struct {
	From               foundation.Identity
	Flags              [2]byte
	Options            foundation.Mapping
	Offline            OfflineSignature
	Payload, Signature []byte
	signedRest         []byte
	offlineSigned      []byte
}

// ParseV2 parses a protocol-19 Datagram2 packet.
func ParseV2(src []byte) (out V2, err error) {
	err = ParseV2Into(&out, src)
	return out, err
}

// ParseV2Into parses a protocol-19 Datagram2 packet directly into dst.
func ParseV2Into(dst *V2, src []byte) error {
	if dst == nil {
		return ErrDatagram
	}
	if len(src) > MaxWireSize {
		*dst = V2{}
		return ErrDatagram
	}
	identity, n, err := foundation.ParseIdentity(src)
	if err != nil {
		*dst = V2{}
		return err
	}
	if len(src)-n < 2 {
		*dst = V2{}
		return wire.ErrShortBuffer
	}
	flags := [2]byte{src[n], src[n+1]}
	word := binary.BigEndian.Uint16(flags[:])
	if word&flagVersionMask != 2 || word&^v2AllowedFlags != 0 {
		*dst = V2{}
		return ErrDatagram
	}
	off := n + 2
	var options foundation.Mapping
	if word&flagOptions != 0 {
		mapping, used, err := foundation.ParseMapping(src[off:])
		if err != nil {
			*dst = V2{}
			return err
		}
		if err = mapping.ValidateCanonical(); err != nil {
			*dst = V2{}
			return err
		}
		options, off = mapping, off+used
	}

	signingType := identity.SigningKeyType()
	var offline OfflineSignature
	var offlineSigned []byte
	if word&flagOffline != 0 {
		if len(src)-off < 6 {
			*dst = V2{}
			return wire.ErrShortBuffer
		}
		offlineStart := off
		expires := binary.BigEndian.Uint32(src[off : off+4])
		offlineType := foundation.SigningKeyType(binary.BigEndian.Uint16(src[off+4 : off+6]))
		offlineKeyLen, ok := offlineType.PublicKeyLen()
		if !ok {
			*dst = V2{}
			return foundation.ErrUnknownKeyType
		}
		originSignatureLen, ok := signingType.SignatureLen()
		if !ok {
			*dst = V2{}
			return foundation.ErrUnknownKeyType
		}
		off += 6
		if len(src)-off < offlineKeyLen+originSignatureLen {
			*dst = V2{}
			return wire.ErrShortBuffer
		}
		publicKey := src[off : off+offlineKeyLen]
		off += offlineKeyLen
		offlineSignature := src[off : off+originSignatureLen]
		off += originSignatureLen
		offline = OfflineSignature{
			Expires: expires, Type: offlineType, PublicKey: publicKey,
			Signature: offlineSignature,
		}
		offlineSigned = src[offlineStart : off-originSignatureLen]
		signingType = offlineType
	}
	signatureLen, ok := signingType.SignatureLen()
	if !ok {
		*dst = V2{}
		return foundation.ErrUnknownKeyType
	}
	if len(src)-off < signatureLen {
		*dst = V2{}
		return wire.ErrShortBuffer
	}
	end := len(src) - signatureLen
	dst.From = identity
	dst.Flags = flags
	dst.Options = options
	dst.Offline = offline
	dst.Payload = src[off:end]
	dst.Signature = src[end:]
	dst.signedRest = src[n:end]
	dst.offlineSigned = offlineSigned
	return nil
}

// VerifyTarget verifies the Datagram2 target hash and offline signature against the current time.
func (d V2) VerifyTarget(target foundation.Hash) (bool, error) {
	return d.VerifyTargetAt(target, uint32(time.Now().Unix()))
}

// VerifyTargetAt verifies the Datagram2 target hash and offline signature against a specific Unix timestamp.
func (d V2) VerifyTargetAt(target foundation.Hash, now uint32) (bool, error) {
	if d.Offline.Present() {
		if now > d.Offline.Expires {
			return false, ErrDatagram
		}
		valid, err := verifyOfflineAuthorization(d.From, d.offlineSigned, d.Offline.Signature)
		if err != nil || !valid {
			return valid, err
		}
	}
	lease, ok := pool.AcquireLease(len(target) + len(d.signedRest))
	if !ok {
		return false, ErrDatagram
	}
	signed, _ := lease.Bytes(len(target) + len(d.signedRest))
	copy(signed[:len(target)], target[:])
	copy(signed[len(target):], d.signedRest)
	defer lease.ReleaseSensitive()
	if d.Offline.Present() {
		return foundation.VerifySignature(d.Offline.Type, d.Offline.PublicKey, nil, signed, d.Signature)
	}
	return d.From.Verify(signed, d.Signature)
}

// MarshalV2To encodes and signs a Datagram2 packet, validating any offline
// signature authorization (with memoization for previously verified certificates).
func MarshalV2To(dst []byte, target foundation.Hash, from foundation.Identity, flags uint16, options foundation.Mapping, offline OfflineSignature, payload []byte, signer Signer) (int, error) {
	if signer == nil {
		return 0, ErrDatagram
	}
	return marshalV2To(dst, target, from, flags, options, offline, payload, signer, nil, true)
}

// MarshalV2SignTo encodes and signs a Datagram2 packet using a zero-allocation
// SignerTo callback, validating any offline signature authorization.
func MarshalV2SignTo(dst []byte, target foundation.Hash, from foundation.Identity, flags uint16, options foundation.Mapping, offline OfflineSignature, payload []byte, signer SignerTo) (int, error) {
	if signer == nil {
		return 0, ErrDatagram
	}
	return marshalV2To(dst, target, from, flags, options, offline, payload, nil, signer, true)
}

// MarshalV2TrustedTo encodes and signs a Datagram2 packet assuming the caller
// has already verified the offline signature authorization (for example, a
// validated LocalDestination). Structural and length bounds are still enforced.
func MarshalV2TrustedTo(dst []byte, target foundation.Hash, from foundation.Identity, flags uint16, options foundation.Mapping, offline OfflineSignature, payload []byte, signer Signer) (int, error) {
	if signer == nil {
		return 0, ErrDatagram
	}
	return marshalV2To(dst, target, from, flags, options, offline, payload, signer, nil, false)
}

// MarshalV2TrustedSignTo encodes and signs a Datagram2 packet using a
// zero-allocation SignerTo callback, skipping re-verification of a
// caller-verified offline signature authorization.
func MarshalV2TrustedSignTo(dst []byte, target foundation.Hash, from foundation.Identity, flags uint16, options foundation.Mapping, offline OfflineSignature, payload []byte, signer SignerTo) (int, error) {
	if signer == nil {
		return 0, ErrDatagram
	}
	return marshalV2To(dst, target, from, flags, options, offline, payload, nil, signer, false)
}

func marshalV2To(dst []byte, target foundation.Hash, from foundation.Identity, flags uint16, options foundation.Mapping, offline OfflineSignature, payload []byte, signer Signer, signerTo SignerTo, verifyOffline bool) (int, error) {
	if len(payload) > MaxSize || flags&flagVersionMask != 2 || flags&^v2AllowedFlags != 0 {
		return 0, ErrDatagram
	}
	optionsPresent := flags&flagOptions != 0
	if optionsPresent != (options.EncodedLen() != 0) {
		return 0, ErrDatagram
	}
	if optionsPresent {
		if err := options.ValidateCanonical(); err != nil {
			return 0, err
		}
	}
	signingType := from.SigningKeyType()
	offlineLen := 0
	if flags&flagOffline != 0 {
		if !offline.Present() {
			return 0, ErrDatagram
		}
		keyLen, ok := offline.Type.PublicKeyLen()
		if !ok || len(offline.PublicKey) != keyLen {
			return 0, ErrDatagram
		}
		authorizationLen, ok := signingType.SignatureLen()
		if !ok || len(offline.Signature) != authorizationLen {
			return 0, ErrDatagram
		}
		offlineLen = 6 + keyLen + authorizationLen
		signingType = offline.Type
	} else if offline.Present() {
		return 0, ErrDatagram
	}
	signatureLen, ok := signingType.SignatureLen()
	if !ok {
		return 0, foundation.ErrUnknownKeyType
	}
	fromLen := from.EncodedLen()
	total := fromLen + 2 + options.EncodedLen() + offlineLen + len(payload) + signatureLen
	if total > MaxSize {
		return 0, ErrDatagram
	}
	if len(dst) < total {
		return 0, wire.ErrShortBuffer
	}
	off, err := from.MarshalTo(dst)
	if err != nil {
		return 0, err
	}
	binary.BigEndian.PutUint16(dst[off:off+2], flags)
	off += 2
	off += copy(dst[off:], options.Bytes())
	if flags&flagOffline != 0 {
		offlineStart := off
		binary.BigEndian.PutUint32(dst[off:off+4], offline.Expires)
		binary.BigEndian.PutUint16(dst[off+4:off+6], uint16(offline.Type))
		off += 6
		off += copy(dst[off:], offline.PublicKey)
		if verifyOffline {
			if valid, err := verifyOfflineAuthorization(from, dst[offlineStart:off], offline.Signature); err != nil || !valid {
				return 0, ErrDatagram
			}
		}
		off += copy(dst[off:], offline.Signature)
	}
	off += copy(dst[off:], payload)
	lease, ok := pool.AcquireLease(len(target) + off - fromLen)
	if !ok {
		return 0, ErrDatagram
	}
	signed, _ := lease.Bytes(len(target) + off - fromLen)
	copy(signed[:len(target)], target[:])
	copy(signed[len(target):], dst[fromLen:off])
	if signerTo != nil {
		written, signErr := signerTo(dst[off:off+signatureLen], signed)
		lease.ReleaseSensitive()
		if signErr != nil {
			return 0, signErr
		}
		if written != signatureLen {
			return 0, ErrDatagram
		}
		return total, nil
	}
	signature, err := signer(signed)
	lease.ReleaseSensitive()
	if err != nil {
		return 0, err
	}
	if len(signature) != signatureLen {
		return 0, ErrDatagram
	}
	copy(dst[off:off+signatureLen], signature)
	return total, nil
}

// MarshalV3To encodes an unsigned Datagram3 packet.
func MarshalV3To(dst []byte, from foundation.Hash, flags uint16, options foundation.Mapping, payload []byte) (int, error) {
	if len(payload) > MaxSize || flags&flagVersionMask != 3 || flags&^v3AllowedFlags != 0 {
		return 0, ErrDatagram
	}
	optionsPresent := flags&flagOptions != 0
	if optionsPresent != (options.EncodedLen() != 0) {
		return 0, ErrDatagram
	}
	if optionsPresent {
		if err := options.ValidateCanonical(); err != nil {
			return 0, err
		}
	}
	total := len(from) + 2 + options.EncodedLen() + len(payload)
	if total > MaxSize {
		return 0, ErrDatagram
	}
	if len(dst) < total {
		return 0, wire.ErrShortBuffer
	}
	copy(dst, from[:])
	binary.BigEndian.PutUint16(dst[len(from):len(from)+2], flags)
	off := len(from) + 2
	off += copy(dst[off:], options.Bytes())
	copy(dst[off:], payload)
	return total, nil
}

type V3 struct {
	From    foundation.Hash
	Flags   [2]byte
	Options foundation.Mapping
	Payload []byte
}

// ParseV3 parses a protocol-20 Datagram3 packet.
func ParseV3(src []byte) (out V3, err error) {
	err = ParseV3Into(&out, src)
	return out, err
}

// ParseV3Into parses a protocol-20 Datagram3 packet directly into dst.
func ParseV3Into(dst *V3, src []byte) error {
	if dst == nil {
		return ErrDatagram
	}
	if len(src) > MaxWireSize {
		*dst = V3{}
		return ErrDatagram
	}
	if len(src) < 34 {
		*dst = V3{}
		return wire.ErrShortBuffer
	}
	flags := [2]byte{src[32], src[33]}
	word := binary.BigEndian.Uint16(flags[:])
	if word&flagVersionMask != 3 || word&^v3AllowedFlags != 0 {
		*dst = V3{}
		return ErrDatagram
	}
	off := 34
	var options foundation.Mapping
	if word&flagOptions != 0 {
		mapping, used, err := foundation.ParseMapping(src[off:])
		if err != nil {
			*dst = V3{}
			return err
		}
		if err = mapping.ValidateCanonical(); err != nil {
			*dst = V3{}
			return err
		}
		options, off = mapping, off+used
	}
	copy(dst.From[:], src[:32])
	dst.Flags = flags
	dst.Options = options
	dst.Payload = src[off:]
	return nil
}

// ParseRaw returns the raw datagram payload as a slice.
func ParseRaw(src []byte) ([]byte, error) {
	if len(src) > MaxWireSize {
		return nil, ErrDatagram
	}
	return src, nil
}
