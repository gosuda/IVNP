package netdb

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"sync"

	"gosuda.org/ivnp/foundation"
)

var (
	ErrLocalRouterIdentity = errors.New("netdb: local RouterInfo identity does not match signing key")
	ErrLocalRouterReleased = errors.New("netdb: local RouterInfo has been released")
	ErrLocalRouterStale    = errors.New("netdb: staged RouterInfo is stale or invalid")
)

// LocalRouterAddress describes one locally-advertised router transport address.
// Options must be in canonical ascending key order.
type LocalRouterAddress struct {
	Cost           uint8
	Expiration     uint64
	TransportStyle []byte
	Options        []foundation.MappingEntry
}

// RouterInfoContacts is the mutable contact data of a locally-owned
// RouterInfo. The router identity and its signing key are intentionally not
// replaceable after construction.
type RouterInfoContacts struct {
	Addresses []LocalRouterAddress
	Peers     []foundation.Hash
	Options   []foundation.MappingEntry
}

// LocalRouterInfoConfig creates a local RouterInfo owner. Local supplies a
// locally-owned RouterIdentity or legacy Destination and its Ed25519 private
// signing key. Contacts may be replaced atomically before the next publication.
type LocalRouterInfoConfig struct {
	Local    foundation.LocalIdentityOwner
	Contacts RouterInfoContacts
}

// LocalRouterInfo owns a RouterIdentity, its signing key, and the current
// local contact data. Publish creates and retains an exact signed RouterInfo;
// Snapshot always returns an independent wire copy, so callers cannot mutate
// the retained advertisement.
type LocalRouterInfo struct {
	mu sync.RWMutex
	// +checklocks:mu
	identity []byte
	// +checklocks:mu
	private ed25519.PrivateKey
	hash    foundation.Hash
	// +checklocks:mu
	contacts RouterInfoContacts
	// +checklocks:mu
	raw []byte
	// +checklocks:mu
	published uint64
	// +checklocks:mu
	version uint64
	// +checklocks:mu
	released bool
}

// NewLocalRouterInfo validates and copies a locally-owned Ed25519 identity.
// It performs no network I/O or database insertion.
func NewLocalRouterInfo(config LocalRouterInfoConfig) (*LocalRouterInfo, error) {
	if config.Local == nil {
		return nil, ErrLocalRouterIdentity
	}
	identity, err := config.Local.Identity()
	if err != nil {
		return nil, ErrLocalRouterIdentity
	}
	signingPublic, signingPrivate := config.Local.SigningKeyPair()
	if len(signingPublic) != ed25519.PublicKeySize ||
		len(signingPrivate) != ed25519.PrivateKeySize {
		return nil, ErrLocalRouterIdentity
	}
	first, rest := identity.SigningKeyParts()
	privateProof := ed25519.Sign(signingPrivate, identity.Bytes())
	privateMatchesPublic := ed25519.Verify(first, identity.Bytes(), privateProof)
	clear(privateProof)
	newLocalRouterInfoRejected := identity.SigningKeyType() != foundation.SigningEdDSASHA512Ed25519 ||
		len(rest) != 0 ||
		identity.Hash() != config.Local.IdentityHash() ||
		!bytes.Equal(first, signingPublic) ||
		!bytes.Equal(signingPrivate.Public().(ed25519.PublicKey), signingPublic)
	if !newLocalRouterInfoRejected {
		newLocalRouterInfoRejected = !privateMatchesPublic
	}
	if newLocalRouterInfoRejected {
		return nil, ErrLocalRouterIdentity
	}
	contacts, err := cloneRouterInfoContacts(config.Contacts)
	if err != nil {
		return nil, err
	}
	return &LocalRouterInfo{
		identity: append([]byte(nil), identity.Bytes()...),
		private:  append(ed25519.PrivateKey(nil), signingPrivate...),
		hash:     identity.Hash(),
		contacts: contacts,
	}, nil
}

// Hash returns the immutable RouterIdentity hash.
func (r *LocalRouterInfo) Hash() foundation.Hash { return r.hash }

// ReleaseSensitive wipes the signing key after all publication work has joined.
func (r *LocalRouterInfo) ReleaseSensitive() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if !r.released {
		r.released = true
		clear(r.private)
		r.private = nil
	}
	r.mu.Unlock()
}

// Sign returns an Ed25519 signature made by this local RouterInfo's immutable
// router signing key. It is intended for authenticated router transport
// control messages such as SSU2 introductions. Returns nil after ReleaseSensitive.
func (r *LocalRouterInfo) Sign(message []byte) []byte {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	if r.released || len(r.private) != ed25519.PrivateKeySize {
		r.mu.RUnlock()
		return nil
	}
	signature := ed25519.Sign(r.private, message)
	r.mu.RUnlock()
	return signature
}

// Published returns the timestamp of the currently retained publication, or
// zero when Publish has not succeeded since construction or contact replacement.
func (r *LocalRouterInfo) Published() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.published
}

// Version increases after each successful contact replacement and publication.
func (r *LocalRouterInfo) Version() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.version
}

// ReplaceContacts atomically replaces contact data and invalidates the prior
// RouterInfo. The old signed advertisement remains owned by any recipient that
// already received it; Snapshot returns no value until the next Publish.
func (r *LocalRouterInfo) ReplaceContacts(contacts RouterInfoContacts) error {
	owned, err := cloneRouterInfoContacts(contacts)
	if err != nil {
		return err
	}
	r.mu.Lock()
	if r.released {
		r.mu.Unlock()
		return ErrLocalRouterReleased
	}
	r.contacts = owned
	r.raw = nil
	r.published = 0
	r.version++
	r.mu.Unlock()
	return nil
}

// StagedRouterInfo holds a signed candidate RouterInfo and optional cloned
// contacts produced by StageContactsAndSign or StagePublish without mutating
// the owning LocalRouterInfo until CommitStaged runs.
type StagedRouterInfo struct {
	owner       *LocalRouterInfo
	baseVersion uint64
	contacts    RouterInfoContacts
	raw         []byte
	published   uint64
	info        foundation.NetworkDatabaseRouterInfo
	hasContacts bool
}

// Info returns the parsed candidate RouterInfo for NetDB admission.
func (s StagedRouterInfo) Info() foundation.NetworkDatabaseRouterInfo { return s.info }

// StageContactsAndSign validates, clones, and signs contacts under r.mu.RLock
// without mutating r.contacts, r.raw, r.published, or r.version.
func (r *LocalRouterInfo) StageContactsAndSign(contacts RouterInfoContacts, published uint64) (StagedRouterInfo, error) {
	owned, err := cloneRouterInfoContacts(contacts)
	if err != nil {
		return StagedRouterInfo{}, err
	}
	r.mu.RLock()
	if r.released || len(r.private) != ed25519.PrivateKeySize {
		r.mu.RUnlock()
		return StagedRouterInfo{}, ErrLocalRouterReleased
	}
	baseVersion := r.version
	raw, err := marshalLocalRouterInfo(r.identity, r.private, published, owned)
	r.mu.RUnlock()
	if err != nil {
		return StagedRouterInfo{}, err
	}
	info, err := parseOwnedRouterInfo(raw)
	if err != nil {
		return StagedRouterInfo{}, err
	}
	return StagedRouterInfo{
		owner:       r,
		baseVersion: baseVersion,
		contacts:    owned,
		raw:         raw,
		published:   published,
		info:        info,
		hasContacts: true,
	}, nil
}

// StagePublish signs the current contact set under r.mu.RLock without mutating
// r.raw, r.published, or r.version.
func (r *LocalRouterInfo) StagePublish(published uint64) (StagedRouterInfo, error) {
	r.mu.RLock()
	if r.released || len(r.private) != ed25519.PrivateKeySize {
		r.mu.RUnlock()
		return StagedRouterInfo{}, ErrLocalRouterReleased
	}
	baseVersion := r.version
	raw, err := marshalLocalRouterInfo(r.identity, r.private, published, r.contacts)
	r.mu.RUnlock()
	if err != nil {
		return StagedRouterInfo{}, err
	}
	info, err := parseOwnedRouterInfo(raw)
	if err != nil {
		return StagedRouterInfo{}, err
	}
	return StagedRouterInfo{
		owner:       r,
		baseVersion: baseVersion,
		raw:         raw,
		published:   published,
		info:        info,
	}, nil
}

// CommitStaged atomically installs a staged snapshot previously signed from r.
func (r *LocalRouterInfo) CommitStaged(staged StagedRouterInfo) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released || len(r.private) != ed25519.PrivateKeySize {
		return ErrLocalRouterReleased
	}
	if staged.owner != r || len(staged.raw) == 0 || r.version != staged.baseVersion {
		return ErrLocalRouterStale
	}
	if staged.hasContacts {
		r.contacts = staged.contacts
	}
	r.raw = staged.raw
	r.published = staged.published
	r.version++
	return nil
}

// ReplaceContactsAndPublish atomically validates, signs, and swaps both the
// contact set and signed RouterInfo snapshot under a single r.mu hold so
// concurrent Snapshot callers never observe an empty intermediate state.
func (r *LocalRouterInfo) ReplaceContactsAndPublish(contacts RouterInfoContacts, published uint64) (foundation.NetworkDatabaseRouterInfo, error) {
	owned, err := cloneRouterInfoContacts(contacts)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released || len(r.private) != ed25519.PrivateKeySize {
		return foundation.NetworkDatabaseRouterInfo{}, ErrLocalRouterReleased
	}
	raw, err := marshalLocalRouterInfo(r.identity, r.private, published, owned)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, err
	}
	r.contacts = owned
	r.raw = raw
	r.published = published
	r.version++
	return parseOwnedRouterInfo(raw)
}

// Publish signs and retains a RouterInfo with published expressed as Unix
// milliseconds. It does not transmit or insert the advertisement into netdb.
func (r *LocalRouterInfo) Publish(published uint64) (foundation.NetworkDatabaseRouterInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released || len(r.private) != ed25519.PrivateKeySize {
		return foundation.NetworkDatabaseRouterInfo{}, ErrLocalRouterReleased
	}

	raw, err := marshalLocalRouterInfo(r.identity, r.private, published, r.contacts)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, err
	}
	r.raw = raw
	r.published = published
	r.version++
	return parseOwnedRouterInfo(raw)
}

// Snapshot returns a copy of the most recently published RouterInfo. It is
// false until Publish succeeds or after ReplaceContacts invalidates it.
func (r *LocalRouterInfo) Snapshot() (foundation.NetworkDatabaseRouterInfo, bool) {
	r.mu.RLock()
	if len(r.raw) == 0 {
		r.mu.RUnlock()
		return foundation.NetworkDatabaseRouterInfo{}, false
	}
	raw := append([]byte(nil), r.raw...)
	r.mu.RUnlock()
	info, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, false
	}
	return info, true
}

func cloneRouterInfoContacts(contacts RouterInfoContacts) (RouterInfoContacts, error) {
	if len(contacts.Addresses) > foundation.NetworkDatabaseMaxRouterAddresses || len(contacts.Peers) > foundation.NetworkDatabaseMaxRouterPeers {
		return RouterInfoContacts{}, foundation.NetworkDatabaseErrTooManyItems
	}
	if _, err := foundation.MappingEncodedLen(contacts.Options); err != nil {
		return RouterInfoContacts{}, err
	}
	owned := RouterInfoContacts{
		Addresses: make([]LocalRouterAddress, len(contacts.Addresses)),
		Peers:     append([]foundation.Hash(nil), contacts.Peers...),
		Options:   cloneMappingEntries(contacts.Options),
	}
	for index, address := range contacts.Addresses {
		if len(address.TransportStyle) == 0 || len(address.TransportStyle) > 255 {
			return RouterInfoContacts{}, foundation.NetworkDatabaseErrMalformed
		}
		if _, err := foundation.MappingEncodedLen(address.Options); err != nil {
			return RouterInfoContacts{}, err
		}
		owned.Addresses[index] = LocalRouterAddress{
			Cost:           address.Cost,
			Expiration:     address.Expiration,
			TransportStyle: append([]byte(nil), address.TransportStyle...),
			Options:        cloneMappingEntries(address.Options),
		}
	}
	return owned, nil
}

func cloneMappingEntries(entries []foundation.MappingEntry) []foundation.MappingEntry {
	owned := make([]foundation.MappingEntry, len(entries))
	for index, entry := range entries {
		owned[index] = foundation.MappingEntry{
			Key:   append([]byte(nil), entry.Key...),
			Value: append([]byte(nil), entry.Value...),
		}
	}
	return owned
}

func marshalLocalRouterInfo(identity []byte, private ed25519.PrivateKey, published uint64, contacts RouterInfoContacts) ([]byte, error) {
	parsedIdentity, consumed, err := foundation.ParseIdentity(identity)
	if err != nil || consumed != len(identity) {
		return nil, ErrLocalRouterIdentity
	}
	signatureLen, ok := parsedIdentity.SigningKeyType().SignatureLen()
	if !ok {
		return nil, foundation.ErrUnknownKeyType
	}

	n := len(identity) + 8 + 1 + 1 + len(contacts.Peers)*foundation.HashLength + signatureLen
	optionsLen, err := foundation.MappingEncodedLen(contacts.Options)
	if err != nil {
		return nil, err
	}
	n += optionsLen
	for _, address := range contacts.Addresses {
		optionsLen, err = foundation.MappingEncodedLen(address.Options)
		if err != nil {
			return nil, err
		}
		n += 1 + 8 + 1 + len(address.TransportStyle) + optionsLen
	}
	if n > foundation.NetworkDatabaseMaxRouterInfoBytes {
		return nil, foundation.NetworkDatabaseErrStructureTooLarge
	}

	raw := make([]byte, n)
	offset := copy(raw, identity)
	binary.BigEndian.PutUint64(raw[offset:offset+8], published)
	offset += 8
	raw[offset] = byte(len(contacts.Addresses))
	offset++
	for _, address := range contacts.Addresses {
		raw[offset] = address.Cost
		offset++
		binary.BigEndian.PutUint64(raw[offset:offset+8], address.Expiration)
		offset += 8
		raw[offset] = byte(len(address.TransportStyle))
		offset++
		offset += copy(raw[offset:], address.TransportStyle)
		written, err := foundation.MarshalMappingTo(raw[offset:], address.Options)
		if err != nil {
			return nil, err
		}
		offset += written
	}
	raw[offset] = byte(len(contacts.Peers))
	offset++
	for _, peer := range contacts.Peers {
		offset += copy(raw[offset:], peer[:])
	}
	written, err := foundation.MarshalMappingTo(raw[offset:], contacts.Options)
	if err != nil {
		return nil, err
	}
	offset += written
	copy(raw[offset:], ed25519.Sign(private, raw[:offset]))

	if offset+signatureLen != len(raw) {
		return nil, foundation.NetworkDatabaseErrMalformed
	}
	return raw, nil
}

func parseOwnedRouterInfo(raw []byte) (foundation.NetworkDatabaseRouterInfo, error) {
	copyRaw := append([]byte(nil), raw...)
	info, err := foundation.NetworkDatabaseParseRouterInfo(copyRaw)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, err
	}
	return info, nil
}
