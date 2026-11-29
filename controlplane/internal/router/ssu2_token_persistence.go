package router

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sync"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/state"
)

const (
	ssu2TokenSnapshotVersion     = uint16(1)
	ssu2TokenSnapshotHeaderLen   = 8 + 2 + 4 + foundation.HashLength + 4
	ssu2TokenSnapshotFixedRecord = foundation.HashLength + 8 + 8 + 8 + 2
	ssu2TokenMaxEndpointBytes    = 64
	ssu2TokenMaxRecords          = 1024
	ssu2TokenSnapshotMaxBytes    = ssu2TokenSnapshotHeaderLen + ssu2TokenMaxRecords*(ssu2TokenSnapshotFixedRecord+ssu2TokenMaxEndpointBytes) + sha256.Size
)

var (
	ssu2TokenSnapshotMagic     = [8]byte{'I', 'V', 'N', 'P', 'T', 'O', 'K', 0}
	ErrSSU2TokenSnapshotConfig = errors.New("router: invalid SSU2 token snapshot configuration")
	ErrSSU2TokenSnapshot       = errors.New("router: invalid SSU2 token snapshot")
)

// SSU2TokenCache exposes deterministic export/import of peer-issued SSU2
// NewToken leases without leaking filesystem persistence into dataplane.
type SSU2TokenCache interface {
	ExportTokens(time.Time) []dataplane.RouterSSU2TokenSnapshot
	ImportTokens([]dataplane.RouterSSU2TokenSnapshot, time.Time) int
}

// SSU2TokenStoreConfig configures atomic SSU2 NewToken persistence bound to one
// local router identity and network ID.
type SSU2TokenStoreConfig struct {
	Path      string
	Cache     SSU2TokenCache
	Local     foundation.Hash
	NetworkID uint32
	Now       func() time.Time
}

// SSU2TokenStore persists unexpired peer-issued SSU2 NewToken leases to enable
// 1-RTT SessionRequest warm reconnects across restarts.
type SSU2TokenStore struct {
	mu        sync.Mutex
	path      string
	cache     SSU2TokenCache
	local     foundation.Hash
	networkID uint32
	now       func() time.Time
	// +checklocks:mu
	savedDigest [sha256.Size]byte
}

// NewSSU2TokenStore constructs an SSU2 token snapshot store without touching disk.
func NewSSU2TokenStore(config SSU2TokenStoreConfig) (*SSU2TokenStore, error) {
	if config.Path == "" || config.Cache == nil || config.Local == (foundation.Hash{}) {
		return nil, ErrSSU2TokenSnapshotConfig
	}
	nowFn := config.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &SSU2TokenStore{
		path:      config.Path,
		cache:     config.Cache,
		local:     config.Local,
		networkID: config.NetworkID,
		now:       nowFn,
	}, nil
}

// Path returns the filesystem path of the token snapshot file.
func (s *SSU2TokenStore) Path() string {
	return s.path
}

// Load validates the snapshot framing, router/network binding, and whole-file
// SHA-256 checksum before importing unexpired tokens into the SSU2 cache.
// Returns the deduplicated peers whose tokens were admitted.
func (s *SSU2TokenStore) Load() (peers []foundation.Hash, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, _, err := state.FilesystemStoreOpenRegular(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	data, err := state.FilesystemStoreReadBoundedFile(file, int64(ssu2TokenSnapshotMaxBytes))
	if err != nil {
		return nil, err
	}
	if len(data) < ssu2TokenSnapshotHeaderLen+sha256.Size {
		return nil, ErrSSU2TokenSnapshot
	}
	validHeader := bytes.Equal(data[:8], ssu2TokenSnapshotMagic[:]) &&
		binary.BigEndian.Uint16(data[8:10]) == ssu2TokenSnapshotVersion &&
		binary.BigEndian.Uint32(data[10:14]) == s.networkID &&
		bytes.Equal(data[14:14+foundation.HashLength], s.local[:])
	if !validHeader {
		return nil, ErrSSU2TokenSnapshot
	}
	count := binary.BigEndian.Uint32(data[14+foundation.HashLength : ssu2TokenSnapshotHeaderLen])
	if count > ssu2TokenMaxRecords {
		return nil, ErrSSU2TokenSnapshot
	}
	payload := data[:len(data)-sha256.Size]
	digest := sha256.Sum256(payload)
	if !bytes.Equal(digest[:], data[len(payload):]) {
		return nil, ErrSSU2TokenSnapshot
	}

	now := s.now()
	snapshots := make([]dataplane.RouterSSU2TokenSnapshot, 0, int(count))
	cursor := ssu2TokenSnapshotHeaderLen
	for range count {
		if cursor+ssu2TokenSnapshotFixedRecord > len(payload) {
			return nil, ErrSSU2TokenSnapshot
		}
		var snap dataplane.RouterSSU2TokenSnapshot
		copy(snap.Peer[:], payload[cursor:cursor+foundation.HashLength])
		cursor += foundation.HashLength
		snap.DestinationID = binary.BigEndian.Uint64(payload[cursor : cursor+8])
		cursor += 8
		snap.Token = binary.BigEndian.Uint64(payload[cursor : cursor+8])
		cursor += 8
		snap.ExpiresAt = int64(binary.BigEndian.Uint64(payload[cursor : cursor+8]))
		cursor += 8
		endpointLen := int(binary.BigEndian.Uint16(payload[cursor : cursor+2]))
		cursor += 2
		if endpointLen == 0 || endpointLen > ssu2TokenMaxEndpointBytes || cursor+endpointLen > len(payload) {
			return nil, ErrSSU2TokenSnapshot
		}
		snap.Endpoint = string(payload[cursor : cursor+endpointLen])
		cursor += endpointLen
		if snap.Peer == (foundation.Hash{}) || snap.DestinationID == 0 || snap.Token == 0 {
			return nil, ErrSSU2TokenSnapshot
		}
		addr, parseErr := netip.ParseAddrPort(snap.Endpoint)
		if parseErr != nil || !addr.IsValid() || addr.Port() == 0 {
			return nil, ErrSSU2TokenSnapshot
		}
		if time.Unix(snap.ExpiresAt, 0).After(now) {
			snapshots = append(snapshots, snap)
		}
	}
	if cursor != len(payload) {
		return nil, ErrSSU2TokenSnapshot
	}
	s.cache.ImportTokens(snapshots, now)
	seen := make(map[foundation.Hash]struct{}, len(snapshots))
	for _, snap := range snapshots {
		if _, exists := seen[snap.Peer]; !exists {
			seen[snap.Peer] = struct{}{}
			peers = append(peers, snap.Peer)
		}
	}
	s.savedDigest = digest
	return peers, nil
}

// Save exports unexpired tokens from the SSU2 cache and writes them atomically
// with 0600 permissions whenever the serialized payload digest has changed.
func (s *SSU2TokenStore) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	snapshots := s.cache.ExportTokens(now)
	if len(snapshots) > ssu2TokenMaxRecords {
		snapshots = snapshots[:ssu2TokenMaxRecords]
	}
	data := make([]byte, ssu2TokenSnapshotHeaderLen, ssu2TokenSnapshotHeaderLen+len(snapshots)*(ssu2TokenSnapshotFixedRecord+32)+sha256.Size)
	copy(data[:8], ssu2TokenSnapshotMagic[:])
	binary.BigEndian.PutUint16(data[8:10], ssu2TokenSnapshotVersion)
	binary.BigEndian.PutUint32(data[10:14], s.networkID)
	copy(data[14:14+foundation.HashLength], s.local[:])
	written := uint32(0)
	for _, snap := range snapshots {
		if snap.Peer == (foundation.Hash{}) || snap.DestinationID == 0 || snap.Token == 0 {
			continue
		}
		if len(snap.Endpoint) == 0 || len(snap.Endpoint) > ssu2TokenMaxEndpointBytes {
			continue
		}
		if !time.Unix(snap.ExpiresAt, 0).After(now) {
			continue
		}
		data = append(data, snap.Peer[:]...)
		data = binary.BigEndian.AppendUint64(data, snap.DestinationID)
		data = binary.BigEndian.AppendUint64(data, snap.Token)
		data = binary.BigEndian.AppendUint64(data, uint64(snap.ExpiresAt))
		data = binary.BigEndian.AppendUint16(data, uint16(len(snap.Endpoint)))
		data = append(data, snap.Endpoint...)
		written++
	}
	binary.BigEndian.PutUint32(data[14+foundation.HashLength:ssu2TokenSnapshotHeaderLen], written)
	digest := sha256.Sum256(data)
	if digest == s.savedDigest {
		return nil
	}
	data = append(data, digest[:]...)
	if err := state.FilesystemStoreWriteAtomic(s.path, data, 0o600, ssu2TokenSnapshotMaxBytes); err != nil {
		return err
	}
	s.savedDigest = digest
	return nil
}
