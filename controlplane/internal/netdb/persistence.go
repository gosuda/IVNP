package netdb

import (
	"bufio"
	"bytes"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/state"
)

const (
	routerSnapshotVersion   = uint16(1)
	routerSnapshotHeader    = 8 + 2 + 4 + foundation.HashLength + 4
	routerSnapshotDigest    = sha256.Size
	routerSnapshotWriterBuf = 64 << 10
	routerSnapshotSlabChunk = 128 << 10
)

var (
	ErrRouterSnapshotConfig   = errors.New("netdb: invalid router snapshot configuration")
	ErrRouterSnapshotHeader   = errors.New("netdb: invalid router snapshot header")
	ErrRouterSnapshotRecord   = errors.New("netdb: invalid router snapshot record")
	ErrRouterSnapshotOverflow = errors.New("netdb: router snapshot exceeds configured bounds")
)

var routerSnapshotMagic = [8]byte{'I', 'V', 'N', 'P', 'N', 'D', 'B', 0}

var routerSnapshotWriterPool = sync.Pool{
	New: func() any {
		return bufio.NewWriterSize(nil, routerSnapshotWriterBuf)
	},
}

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
	hash      foundation.Hash
	published uint64
	seenAt    uint64
	inspected routerInspectResult
	floodfill bool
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
		// Validate directly against the read buffer so rejected records never allocate.
		info, parseErr := foundation.NetworkDatabaseParseRouterInfo(data[frame.wireOffset:wireEnd])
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
			hash:      info.Hash(),
			published: info.Published,
			seenAt:    seenAt,
			inspected: inspectRouterInfo(info),
			floodfill: foundation.NetworkDatabaseIsReachableFloodfill(info),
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

	totalValidBytes := 0
	validCount := 0
	for index := range verified {
		if verified[index].valid {
			totalValidBytes += frames[index].wireLen
			validCount++
		}
	}
	if validCount > 0 {
		s.database.routers.reserve(validCount)
	}

	var result RouterInfoLoadResult
	var slab []byte
	slabOff := 0
	remainingBytes := totalValidBytes
	for index := range verified {
		record := &verified[index]
		if !record.valid {
			result.Rejected++
			continue
		}
		frame := frames[index]
		if len(slab)-slabOff < frame.wireLen {
			chunkSize := min(remainingBytes, routerSnapshotSlabChunk)
			if chunkSize < frame.wireLen {
				chunkSize = frame.wireLen
			}
			slab = make([]byte, chunkSize)
			slabOff = 0
		}
		owned := slab[slabOff : slabOff+frame.wireLen]
		slabOff += frame.wireLen
		remainingBytes -= frame.wireLen
		copy(owned, data[frame.wireOffset:frame.wireOffset+frame.wireLen])
		s.database.routers.storeInspected(owned, false, record.hash, record.published, record.inspected, record.floodfill, record.seenAt, routerTrusted)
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
	// Untrusted RouterInfos were pushed by peers; persisting them would let a
	// flood survive a restart as trusted records.
	generation, peers := s.database.Routers().snapshotTrustedWires()
	if generation == s.savedGeneration {
		return nil
	}
	if len(peers) > s.max {
		return ErrRouterSnapshotOverflow
	}
	if err := s.validatePeers(peers); err != nil {
		return err
	}
	if err := s.writeAtomicStream(peers); err != nil {
		return err
	}
	if s.database.Routers().Generation() == generation {
		s.savedGeneration = generation
	}
	return nil
}

func (s *RouterInfoStore) validatePeers(peers []trustedWireSnapshot) error {
	n := routerSnapshotHeader
	maxBytes := s.MaxBytes()
	for _, peer := range peers {
		wire := peer.wire
		if len(wire) == 0 || len(wire) > foundation.NetworkDatabaseMaxRouterInfoBytes || len(wire) > int(^uint16(0)) {
			return ErrRouterSnapshotRecord
		}
		n += 8 + 2 + len(wire) + routerSnapshotDigest
		if n > maxBytes {
			return ErrRouterSnapshotOverflow
		}
	}
	return nil
}

func (s *RouterInfoStore) writeAtomicStream(peers []trustedWireSnapshot) error {
	dir := filepath.Dir(s.path)
	file, err := createPrivateTempFile(dir)
	if err != nil {
		return err
	}
	temporary := file.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temporary)
		}
	}()

	bw := routerSnapshotWriterPool.Get().(*bufio.Writer)
	bw.Reset(file)
	err = file.Chmod(0o600)
	if err == nil {
		err = s.encodeTo(bw, peers)
	}
	if err == nil {
		err = bw.Flush()
	}
	bw.Reset(nil)
	routerSnapshotWriterPool.Put(bw)

	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(temporary, s.path); err != nil {
		return err
	}
	cleanup = false
	syncDirBestEffort(dir)
	return nil
}

func (s *RouterInfoStore) encodeTo(w io.Writer, peers []trustedWireSnapshot) error {
	var header [routerSnapshotHeader]byte
	copy(header[:8], routerSnapshotMagic[:])
	binary.BigEndian.PutUint16(header[8:10], routerSnapshotVersion)
	binary.BigEndian.PutUint32(header[10:14], s.networkID)
	copy(header[14:14+foundation.HashLength], s.local[:])
	binary.BigEndian.PutUint32(header[14+foundation.HashLength:routerSnapshotHeader], uint32(len(peers)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}

	hasher := sha256.New()
	var recordHeader [10]byte
	var digest [routerSnapshotDigest]byte
	for _, peer := range peers {
		wire := peer.wire
		binary.BigEndian.PutUint64(recordHeader[:8], peer.lastSeen)
		binary.BigEndian.PutUint16(recordHeader[8:10], uint16(len(wire)))
		hasher.Reset()
		_, _ = hasher.Write(recordHeader[:])
		_, _ = hasher.Write(wire)
		hasher.Sum(digest[:0])
		if _, err := w.Write(recordHeader[:]); err != nil {
			return err
		}
		if _, err := w.Write(wire); err != nil {
			return err
		}
		if _, err := w.Write(digest[:]); err != nil {
			return err
		}
	}
	return nil
}

func createPrivateTempFile(dir string) (*os.File, error) {
	for range 100 {
		var random [16]byte
		if _, err := cryptorand.Read(random[:]); err != nil {
			return nil, err
		}
		name := filepath.Join(dir, ".ivnp-netdb-"+hex.EncodeToString(random[:]))
		file, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return file, err
	}
	return nil, os.ErrExist
}

func syncDirBestEffort(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
