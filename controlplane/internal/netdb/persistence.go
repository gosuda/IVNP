package netdb

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/state"
)

const (
	routerSnapshotVersion = uint16(1)
	routerSnapshotHeader  = 8 + 2 + 4 + foundation.HashLength + 4
	routerSnapshotDigest  = sha256.Size
)

var (
	ErrRouterSnapshotConfig   = errors.New("netdb: invalid router snapshot configuration")
	ErrRouterSnapshotHeader   = errors.New("netdb: invalid router snapshot header")
	ErrRouterSnapshotRecord   = errors.New("netdb: invalid router snapshot record")
	ErrRouterSnapshotOverflow = errors.New("netdb: router snapshot exceeds configured bounds")
)

var routerSnapshotMagic = [8]byte{'I', 'V', 'N', 'P', 'N', 'D', 'B', 0}

// RouterInfoStore persists only verified remote RouterInfos. Its complete file
// replacement format is intentionally independent of private router state.
//
// Lock hierarchy: RouterInfoStore.mu -> Table.mu (database.routers.mu).
type RouterInfoStore struct {
	path      string
	database  *Database
	networkID uint32
	local     foundation.Hash
	max       int

	mu sync.Mutex
	// +checklocks:mu
	savedGeneration uint64
}

// RouterInfoStoreConfig supplies the durable snapshot identity and its bounded
// location. Path should normally be StateDir/netdb.routers.
type RouterInfoStoreConfig struct {
	Path      string
	Database  *Database
	NetworkID uint32
}

// RouterInfoLoadResult reports records restored and safely rejected. A bad
// record never prevents already-delimited later records from being considered.
type RouterInfoLoadResult struct {
	Loaded   int
	Rejected int
}

func NewRouterInfoStore(config RouterInfoStoreConfig) (*RouterInfoStore, error) {
	if config.Path == "" || config.Database == nil {
		return nil, ErrRouterSnapshotConfig
	}
	capacity := config.Database.Routers().BucketCapacity()
	if capacity <= 0 || capacity > int(^uint16(0)) {
		return nil, ErrRouterSnapshotConfig
	}
	return &RouterInfoStore{
		path: config.Path, database: config.Database, networkID: config.NetworkID,
		local: config.Database.Routers().Local(), max: BucketCount * capacity,
	}, nil
}

func (s *RouterInfoStore) Path() string { return s.path }

// MaxBytes is the largest accepted complete snapshot for this table capacity.
func (s *RouterInfoStore) MaxBytes() int {
	return routerSnapshotHeader + s.max*(8+2+foundation.NetworkDatabaseMaxRouterInfoBytes+routerSnapshotDigest)
}

// Dirty reports whether table state has changed since the last complete save.
func (s *RouterInfoStore) Dirty() bool {
	s.mu.Lock()
	dirty := s.database.Routers().Generation() != s.savedGeneration
	s.mu.Unlock()
	return dirty
}

// Load restores valid, fresh, signature-verified records before network work
// begins. A missing snapshot is empty state. Header identity mismatches are
// ignored as foreign state; malformed records are rejected individually when
// their framing permits recovery.
func (s *RouterInfoStore) Load(nowMillis uint64) (RouterInfoLoadResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	file, _, err := state.FilesystemStoreOpenRegular(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.savedGeneration = s.database.Routers().Generation()
		return RouterInfoLoadResult{}, nil
	}
	if err != nil {
		return RouterInfoLoadResult{}, err
	}
	defer file.Close()
	data, err := state.FilesystemStoreReadBoundedFile(file, int64(s.MaxBytes()))
	if err != nil {
		return RouterInfoLoadResult{}, err
	}
	result, err := s.loadLocked(data, nowMillis)
	// The durable file, even if it contains rejected records, is the baseline;
	// a future network admission makes the table dirty again.
	s.savedGeneration = s.database.Routers().Generation()
	return result, err
}

type snapshotRecordFrame struct {
	start      int
	wireOffset int
	wireLen    int
	seenAt     uint64
}

type verifiedSnapshotRecord struct {
	info      foundation.NetworkDatabaseRouterInfo
	floodfill bool
	seenAt    uint64
	valid     bool
}

// +checklocks:s.mu
func (s *RouterInfoStore) loadLocked(data []byte, nowMillis uint64) (RouterInfoLoadResult, error) {
	if len(data) < routerSnapshotHeader || !bytes.Equal(data[:8], routerSnapshotMagic[:]) || binary.BigEndian.Uint16(data[8:10]) != routerSnapshotVersion || binary.BigEndian.Uint32(data[10:14]) != s.networkID || !bytes.Equal(data[14:14+foundation.HashLength], s.local[:]) {
		return RouterInfoLoadResult{}, ErrRouterSnapshotHeader
	}
	count := int(binary.BigEndian.Uint32(data[14+foundation.HashLength : routerSnapshotHeader]))
	if count > s.max {
		return RouterInfoLoadResult{}, ErrRouterSnapshotOverflow
	}
	frames := make([]snapshotRecordFrame, 0, count)
	cursor := routerSnapshotHeader
	var frameErr error
	for range count {
		if len(data)-cursor < 10 {
			frameErr = ErrRouterSnapshotRecord
			break
		}
		recordStart := cursor
		seenAt := binary.BigEndian.Uint64(data[cursor : cursor+8])
		wireLen := int(binary.BigEndian.Uint16(data[cursor+8 : cursor+10]))
		cursor += 10
		if wireLen == 0 || wireLen > foundation.NetworkDatabaseMaxRouterInfoBytes || len(data)-cursor < wireLen+routerSnapshotDigest {
			frameErr = ErrRouterSnapshotRecord
			break
		}
		frames = append(frames, snapshotRecordFrame{
			start:      recordStart,
			wireOffset: cursor,
			wireLen:    wireLen,
			seenAt:     seenAt,
		})
		cursor += wireLen + routerSnapshotDigest
	}
	if frameErr == nil && cursor != len(data) {
		frameErr = ErrRouterSnapshotRecord
	}
	if len(frames) == 0 {
		return RouterInfoLoadResult{}, frameErr
	}

	verified := make([]verifiedSnapshotRecord, len(frames))
	networkID := s.database.networkID
	var expireCutoff uint64
	if nowMillis > ReseedRouterInfoMaxAgeMillis {
		expireCutoff = nowMillis - ReseedRouterInfoMaxAgeMillis
	}
	verifyFrame := func(frame snapshotRecordFrame) verifiedSnapshotRecord {
		wireEnd := frame.wireOffset + frame.wireLen
		digest := sha256.Sum256(data[frame.start:wireEnd])
		if !bytes.Equal(digest[:], data[wireEnd:wireEnd+routerSnapshotDigest]) {
			return verifiedSnapshotRecord{}
		}
		seenAt := min(frame.seenAt, nowMillis)
		if expireCutoff != 0 && seenAt < expireCutoff {
			return verifiedSnapshotRecord{}
		}
		owned := make([]byte, frame.wireLen)
		copy(owned, data[frame.wireOffset:wireEnd])
		info, parseErr := foundation.NetworkDatabaseParseRouterInfo(owned)
		if parseErr != nil {
			return verifiedSnapshotRecord{}
		}
		if networkID != 0 {
			id, idErr := foundation.NetworkDatabaseNetID(info)
			if idErr != nil || id != networkID {
				return verifiedSnapshotRecord{}
			}
		}
		if routerInfoFresh(info, nowMillis, ReseedRouterInfoMaxAgeMillis) != nil || routerInfoFresh(info, seenAt, ReseedRouterInfoMaxAgeMillis) != nil {
			return verifiedSnapshotRecord{}
		}
		valid, verifyErr := info.Verify()
		if verifyErr != nil || !valid {
			return verifiedSnapshotRecord{}
		}
		return verifiedSnapshotRecord{
			info:      info,
			floodfill: foundation.NetworkDatabaseIsFloodfill(info),
			seenAt:    seenAt,
			valid:     true,
		}
	}

	workers := parallelism.Workers(len(frames))
	if workers <= 1 {
		for index, frame := range frames {
			verified[index] = verifyFrame(frame)
		}
	} else {
		var next atomic.Uint64
		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				for {
					index := int(next.Add(1) - 1)
					if index >= len(frames) {
						return
					}
					verified[index] = verifyFrame(frames[index])
				}
			}()
		}
		wg.Wait()
	}

	var result RouterInfoLoadResult
	for _, record := range verified {
		if !record.valid {
			result.Rejected++
			continue
		}
		s.database.routers.storeVerified(record.info, record.floodfill, record.seenAt, routerTrusted)
		result.Loaded++
	}
	if result.Loaded > 0 {
		if metrics := s.database.Metrics(); metrics != nil {
			metrics.SetNetDBRouters(uint64(s.database.routers.Len()))
		}
	}
	return result, frameErr
}

// Save writes one atomic, mode-0600 snapshot if the table changed. A mutation
// racing encoding remains dirty and is saved by the next maintenance pass.
func (s *RouterInfoStore) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.database.Routers().Generation() == s.savedGeneration {
		return nil
	}
	generation, peers := s.database.Routers().Snapshot()
	if generation == s.savedGeneration {
		return nil
	}
	// Untrusted RouterInfos were pushed by peers; persisting them would let a
	// flood survive a restart as trusted records.
	peers = slices.DeleteFunc(peers, func(peer RouterRef) bool { return !peer.Trusted })
	if len(peers) > s.max {
		return ErrRouterSnapshotOverflow
	}
	data, err := s.encode(peers)
	if err != nil {
		return err
	}
	if err := state.FilesystemStoreWriteAtomic(s.path, data, 0o600, s.MaxBytes()); err != nil {
		return err
	}
	if s.database.Routers().Generation() == generation {
		s.savedGeneration = generation
	}
	return nil
}

func (s *RouterInfoStore) encode(peers []RouterRef) ([]byte, error) {
	n := routerSnapshotHeader
	for _, peer := range peers {
		wire := peer.Info.Bytes()
		if len(wire) == 0 || len(wire) > foundation.NetworkDatabaseMaxRouterInfoBytes || len(wire) > int(^uint16(0)) {
			return nil, ErrRouterSnapshotRecord
		}
		n += 8 + 2 + len(wire) + routerSnapshotDigest
		if n > s.MaxBytes() {
			return nil, ErrRouterSnapshotOverflow
		}
	}
	data := make([]byte, n)
	copy(data[:8], routerSnapshotMagic[:])
	binary.BigEndian.PutUint16(data[8:10], routerSnapshotVersion)
	binary.BigEndian.PutUint32(data[10:14], s.networkID)
	copy(data[14:14+foundation.HashLength], s.local[:])
	binary.BigEndian.PutUint32(data[14+foundation.HashLength:routerSnapshotHeader], uint32(len(peers)))
	cursor := routerSnapshotHeader
	for _, peer := range peers {
		wire := peer.Info.Bytes()
		binary.BigEndian.PutUint64(data[cursor:cursor+8], peer.LastSeen)
		binary.BigEndian.PutUint16(data[cursor+8:cursor+10], uint16(len(wire)))
		copy(data[cursor+10:cursor+10+len(wire)], wire)
		digest := sha256.Sum256(data[cursor : cursor+10+len(wire)])
		copy(data[cursor+10+len(wire):cursor+10+len(wire)+routerSnapshotDigest], digest[:])
		cursor += 10 + len(wire) + routerSnapshotDigest
	}
	return data, nil
}
