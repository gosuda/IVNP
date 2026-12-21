package netdb

import (
	"encoding/binary"
	"errors"
	"sync"

	"gosuda.org/ivnp/foundation"
)

var ErrLocalLeaseSet2 = errors.New("netdb: invalid local LeaseSet2")

// LocalLeaseSet2 owns the public identity and current inbound leases for one
// ECIES local Destination. It deliberately has no transport or tunnel-global
// state: its caller supplies only that Destination's inbound lease source.
type LocalLeaseSet2 struct {
	identity foundation.Identity
	hash     foundation.Hash
	// +checklocks:mu
	public [32]byte
	// +checklocks:mu
	types   []foundation.CryptoKeyType
	offline *foundation.OfflineSignature
	mu      sync.RWMutex
	// +checklocks:mu
	leases []foundation.NetworkDatabaseLease2
	// +checklocks:mu
	unpublished bool
	// +checklocks:mu
	blinded bool
}

func NewLocalLeaseSet2(destination *foundation.LocalDestination) (*LocalLeaseSet2, error) {
	return NewLocalLeaseSet2WithTypes(destination, nil)
}

// NewLocalLeaseSet2WithTypes publishes exactly the requested ordered subset of
// the destination's locally-supported encryption types.
func NewLocalLeaseSet2WithTypes(destination *foundation.LocalDestination, requested []foundation.CryptoKeyType) (*LocalLeaseSet2, error) {
	if destination == nil {
		return nil, ErrLocalLeaseSet2
	}
	identity, err := destination.Identity()
	signingType := identity.SigningKeyType()
	supportedSigning := signingType == foundation.SigningEdDSASHA512Ed25519 ||
		signingType == foundation.SigningRedDSASHA512Ed25519 ||
		signingType == foundation.SigningECDSASHA384P384
	newLocalLeaseSet2WithTypesRejected := err != nil ||
		(identity.CryptoKeyType() != foundation.CryptoX25519 && identity.CryptoKeyType() != foundation.CryptoElGamal) ||
		!supportedSigning
	if newLocalLeaseSet2WithTypesRejected {
		return nil, ErrLocalLeaseSet2
	}
	raw := append([]byte(nil), identity.Bytes()...)
	owned, n, err := foundation.ParseIdentity(raw)
	if err != nil || n != len(raw) {
		return nil, ErrLocalLeaseSet2
	}
	public, err := destination.CryptoPublic(foundation.CryptoX25519)
	if err != nil {
		return nil, ErrLocalLeaseSet2
	}
	supported := destination.CryptoTypes()
	if supported != [3]foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519, foundation.CryptoX25519} {
		return nil, ErrLocalLeaseSet2
	}
	types := append([]foundation.CryptoKeyType(nil), requested...)
	if len(types) == 0 {
		// Proposal 169 default: advertise ML-KEM-768 hybrid alongside X25519 so
		// post-quantum peers upgrade automatically while legacy peers retain
		// full X25519 interoperability and anonymity-set parity.
		types = append(types, foundation.CryptoMLKEM768X25519, foundation.CryptoX25519)
	}
	if len(types) > len(supported) {
		return nil, ErrLocalLeaseSet2
	}
	seen := make(map[foundation.CryptoKeyType]bool, len(types))
	for _, cryptoType := range types {
		valid := cryptoType == supported[0] || cryptoType == supported[1] || cryptoType == supported[2]
		if !valid || seen[cryptoType] {
			return nil, ErrLocalLeaseSet2
		}
		seen[cryptoType] = true
	}
	var offline *foundation.OfflineSignature
	if meta, ok := destination.OfflineSignature(); ok {
		meta := meta
		if _, ok = meta.Type.SignatureLen(); !ok {
			return nil, ErrLocalLeaseSet2
		}
		offline = &meta
	}
	return &LocalLeaseSet2{identity: owned, hash: owned.Hash(), public: public, types: types, offline: offline}, nil
}

func (s *LocalLeaseSet2) Hash() foundation.Hash { return s.hash }

// SetUnpublished controls Proposal 123 FLAG_UNPUBLISHED (0x0002) on emitted
// LS2 wire headers. Client-only (DialOnly/LocalOnly) destinations enable this
// so contacted peers cannot republish their Garlic-bundled LS2 to floodfills.
func (s *LocalLeaseSet2) SetUnpublished(unpublished bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.unpublished = unpublished
	s.mu.Unlock()
}

// SetBlinded controls Proposal 123 FLAG_BLINDED (0x0004) alongside
// FLAG_UNPUBLISHED (0x0002) on emitted inner LS2 wire headers inside an
// EncryptedLeaseSet, preventing authorized clients from republishing the
// unblinded inner LS2 to floodfills.
func (s *LocalLeaseSet2) SetBlinded(blinded bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.blinded = blinded
	s.mu.Unlock()
}

func (s *LocalLeaseSet2) ReplaceInboundLeases(leases []foundation.NetworkDatabaseLease) error {
	if s == nil || len(leases) > foundation.NetworkDatabaseMaxLeases {
		return ErrLocalLeaseSet2
	}
	converted := make([]foundation.NetworkDatabaseLease2, 0, len(leases))
	for _, lease := range leases {
		if lease.TunnelID == 0 || lease.EndDate/1000 > uint64(^uint32(0)) {
			return ErrLocalLeaseSet2
		}
		converted = append(converted, foundation.NetworkDatabaseLease2{Gateway: lease.Gateway, TunnelID: lease.TunnelID, EndDate: uint32(lease.EndDate / 1000)})
	}
	s.mu.Lock()
	s.leases = converted
	s.mu.Unlock()
	return nil
}

func (s *LocalLeaseSet2) OfflineExpires() (uint32, bool) {
	if s == nil || s.offline == nil {
		return 0, false
	}
	return s.offline.Expires, true
}

// MarshalTo emits a canonical signed LS2 payload. The supplied clock is Unix
// milliseconds and is reduced to protocol seconds only at this wire boundary.
func (s *LocalLeaseSet2) MarshalTo(dst []byte, nowMillis uint64, sign func([]byte) ([]byte, error)) (int, error) {
	if s == nil || sign == nil {
		return 0, ErrLocalLeaseSet2
	}
	s.mu.RLock()
	identity := s.identity
	public := s.public
	types := append([]foundation.CryptoKeyType(nil), s.types...)
	leases := append([]foundation.NetworkDatabaseLease2(nil), s.leases...)
	offline := s.offline
	unpublished := s.unpublished
	blinded := s.blinded
	s.mu.RUnlock()
	if len(leases) == 0 || len(leases) > foundation.NetworkDatabaseMaxLeases {
		return 0, ErrLocalLeaseSet2
	}
	published := nowMillis / 1000
	if published > uint64(^uint32(0)) {
		return 0, ErrLocalLeaseSet2
	}
	flags := uint16(0)
	if unpublished || blinded {
		flags |= leaseSetUnpublishedFlag
	}
	if blinded {
		flags |= leaseSetBlindedFlag
	}
	offlineLen := 0
	signingType := identity.SigningKeyType()
	if offline != nil {
		// Peers verify the LS2 signature with the transient key authorized by
		// this offline signature; publishing at or past its expiry leaves no
		// valid lease window (EndDate <= offline.Expires).
		if published >= uint64(offline.Expires) {
			return 0, ErrLocalLeaseSet2
		}
		keyLen, ok := offline.Type.PublicKeyLen()
		if !ok || len(offline.PublicKey) != keyLen {
			return 0, ErrLocalLeaseSet2
		}
		authorizationLen, ok := signingType.SignatureLen()
		if !ok || len(offline.Signature) != authorizationLen {
			return 0, ErrLocalLeaseSet2
		}
		flags |= foundation.NetworkDatabaseLeaseSetOfflineFlag
		offlineLen = 6 + keyLen + authorizationLen
		signingType = offline.Type
	}
	var latest uint32
	for i := range leases {
		if offline != nil && leases[i].EndDate > offline.Expires {
			// Remote verifiers stop trusting the transient key at the offline
			// authorization expiry, so no lease may outlive it.
			leases[i].EndDate = offline.Expires
		}
		if leases[i].TunnelID == 0 || leases[i].EndDate <= uint32(published) {
			return 0, ErrLocalLeaseSet2
		}
		if leases[i].EndDate > latest {
			latest = leases[i].EndDate
		}
	}
	expires := uint64(latest) - published
	if expires == 0 || expires > uint64(^uint16(0)) {
		return 0, ErrLocalLeaseSet2
	}
	identityBytes := identity.Bytes()
	// Types 7, 6, and 4 share this Destination's persisted static X25519
	// public key. Hybrid New Sessions add their one-use ML-KEM section to the
	// authenticated transcript; the LeaseSet key remains the 32-byte static.
	keyCount := len(types)
	if keyCount == 0 || keyCount > 255 {
		return 0, ErrLocalLeaseSet2
	}
	unsignedLen := len(identityBytes) + 8 + offlineLen + 2 + 1 + keyCount*(4+32) + 1 + len(leases)*40
	signatureLen, ok := signingType.SignatureLen()
	if !ok || len(dst) < unsignedLen+signatureLen {
		return 0, foundation.ErrDestinationSmall
	}
	off := copy(dst, identityBytes)
	binary.BigEndian.PutUint32(dst[off:off+4], uint32(published))
	off += 4
	binary.BigEndian.PutUint16(dst[off:off+2], uint16(expires))
	off += 2
	binary.BigEndian.PutUint16(dst[off:off+2], flags)
	off += 2
	if offline != nil {
		binary.BigEndian.PutUint32(dst[off:off+4], offline.Expires)
		binary.BigEndian.PutUint16(dst[off+4:off+6], uint16(offline.Type))
		off += 6
		off += copy(dst[off:], offline.PublicKey)
		off += copy(dst[off:], offline.Signature)
	}
	// Canonical empty mapping and every locally accepted encryption format in
	// local preference order, independent of a resolver's parser order.
	dst[off], dst[off+1] = 0, 0
	off += 2
	dst[off] = byte(keyCount)
	off++
	for _, cryptoType := range types {
		binary.BigEndian.PutUint16(dst[off:off+2], uint16(cryptoType))
		binary.BigEndian.PutUint16(dst[off+2:off+4], 32)
		copy(dst[off+4:off+36], public[:])
		off += 36
	}
	dst[off] = byte(len(leases))
	off++
	for _, lease := range leases {
		copy(dst[off:off+32], lease.Gateway[:])
		binary.BigEndian.PutUint32(dst[off+32:off+36], lease.TunnelID)
		binary.BigEndian.PutUint32(dst[off+36:off+40], lease.EndDate)
		off += 40
	}
	signed := make([]byte, off+1)
	signed[0] = byte(foundation.I2NPStoreLeaseSet2)
	copy(signed[1:], dst[:off])
	signature, err := sign(signed)
	clear(signed)
	if err != nil || len(signature) != signatureLen {
		return 0, ErrLocalLeaseSet2
	}
	copy(dst[off:], signature)
	return off + signatureLen, nil
}
