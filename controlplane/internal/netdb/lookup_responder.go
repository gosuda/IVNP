package netdb

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
)

var (
	ErrLookupResponderConfig            = errors.New("netdb: invalid lookup responder configuration")
	ErrLookupResponderFull              = errors.New("netdb: lookup responder queue is full")
	ErrLookupResponderClosed            = errors.New("netdb: lookup responder is closed")
	ErrLookupReplyEncryptionUnsupported = errors.New("netdb: encrypted lookup reply is unsupported")
)

const (
	lookupResponderQueue                  = 64
	lookupResponderRouterInfoMaxAgeMillis = uint64(time.Hour / time.Millisecond)
	lookupResponderCompressedCacheSize    = 256
	lookupResponderLinearExcludeMaxHashes = 32
)

// ReplySender owns the selected direct or tunnel route for a NetDB reply.
type ReplySender interface {
	SendNetDBReply(context.Context, foundation.Hash, uint32, foundation.I2NPMessage) error
}

// ReplyPathSource supplies the current local direct or inbound-tunnel return
// path for confirmed publication. A zero tunnel ID means direct delivery.
type ReplyPathSource interface {
	NetDBReplyPath() (gateway foundation.Hash, tunnelID uint32, ok bool)
}

// LookupReplyWrapper is the explicit encrypted-reply boundary. Validation runs
// synchronously at ingress so impossible encrypted work is never queued.
// Implementors must return an owned Garlic message; callers never downgrade to
// plaintext.
type LookupReplyWrapper interface {
	ValidateDatabaseLookupReply(foundation.I2NPDatabaseLookupMessage) error
	WrapDatabaseLookupReply(foundation.I2NPDatabaseLookupMessage, foundation.I2NPMessage) (foundation.I2NPMessage, error)
}

type LookupResponderConfig struct {
	Database *Database
	Sender   ReplySender
	Local    foundation.Hash
	Now      func() uint64
	Random   func() uint32
	Wrapper  LookupReplyWrapper
	Logger   *slog.Logger
}

type lookupJob struct {
	lookup foundation.I2NPDatabaseLookupMessage
}

type compressedRouterInfoKey struct {
	hash      foundation.Hash
	published uint64
	wireLen   uint16
}

type compressedRouterInfoEntry struct {
	payload []byte
	used    uint64
}

// LookupResponder is a lifecycle-owned bounded control-plane responder. It
// copies parser views at ingress and never performs table selection or send I/O
// on an authenticated transport worker.
//
// Lock hierarchy: mu and cacheMu are disjoint leaf locks.
type LookupResponder struct {
	database *Database
	sender   ReplySender
	local    foundation.Hash
	now      func() uint64
	random   func() uint32
	wrapper  LookupReplyWrapper
	logger   *slog.Logger

	jobs chan lookupJob
	done chan struct{}
	mu   sync.Mutex
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	remaining atomic.Int32
	doneOnce  sync.Once
	// +checklocks:mu
	err error

	cacheMu sync.Mutex
	// +checklocks:cacheMu
	cache map[compressedRouterInfoKey]compressedRouterInfoEntry
	// +checklocks:cacheMu
	cacheSeq uint64
}

func NewLookupResponder(config LookupResponderConfig) (*LookupResponder, error) {
	if config.Database == nil || config.Sender == nil || config.Local == (foundation.Hash{}) || config.Now == nil || config.Random == nil {
		return nil, ErrLookupResponderConfig
	}
	return &LookupResponder{database: config.Database, sender: config.Sender, local: config.Local, now: config.Now, random: config.Random, wrapper: config.Wrapper, logger: config.Logger, jobs: make(chan lookupJob, lookupResponderQueue), done: make(chan struct{})}, nil
}

// Start launches a CPU-scaled worker set bounded by the responder queue. It is
// safe to enqueue before Start so daemon wiring can accept ingress immediately.
func (r *LookupResponder) Start(parent context.Context) error {
	if parent ==
		nil {
		parent = context.Background()
	}

	r.mu.Lock()
	if r.closed || r.started {
		r.mu.Unlock()
		return ErrLookupResponderClosed
	}
	ctx, cancel := context.WithCancel(parent)
	r.started, r.cancel = true, cancel
	workers := parallelism.Workers(cap(r.jobs))
	r.remaining.Store(int32(workers))
	r.wg.Add(workers)
	for range workers {
		go r.worker(ctx)
	}
	r.mu.Unlock()
	return nil
}

func (r *LookupResponder) Enqueue(lookup foundation.I2NPDatabaseLookupMessage) error {
	if lookup.Key == (foundation.Hash{}) {
		return nil
	}
	if lookup.ReplyEncrypted() && !lookup.ReplyUsesECIESPublicKey() {
		if r.wrapper == nil {
			return ErrLookupReplyEncryptionUnsupported
		}
		if err := r.wrapper.ValidateDatabaseLookupReply(lookup); err != nil {
			return err
		}
	}
	totalBytes := len(lookup.Excluded) + len(lookup.ReplyKey) + len(lookup.ReplyTags) + len(lookup.ReplyPublicKey)
	var backing []byte
	if totalBytes != 0 {
		backing = make([]byte, totalBytes)
	}
	offset := 0
	copySlice := func(src []byte) []byte {
		if len(src) == 0 {
			return nil
		}
		dst := backing[offset : offset+len(src)]
		copy(dst, src)
		offset += len(src)
		return dst
	}
	job := lookupJob{lookup: foundation.I2NPDatabaseLookupMessage{
		Key: lookup.Key, From: lookup.From, Flags: lookup.Flags, ReplyTunnelID: lookup.ReplyTunnelID,
		Excluded:       copySlice(lookup.Excluded),
		ReplyKey:       copySlice(lookup.ReplyKey),
		ReplyTags:      copySlice(lookup.ReplyTags),
		ReplyTagLen:    lookup.ReplyTagLen,
		ReplyPublicKey: copySlice(lookup.ReplyPublicKey),
	}}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		clearLookupJob(&job)
		return ErrLookupResponderClosed
	}
	select {
	case r.jobs <- job:
		r.mu.Unlock()
		return nil
	default:
		r.mu.Unlock()
		clearLookupJob(&job)
		if r.logger != nil {
			r.logger.Debug("netdb lookup dropped", "reason", "queue_full", "key", foundation.EncodeI2PBase64(lookup.Key[:]))
		}
		return ErrLookupResponderFull
	}
}

func (r *LookupResponder) worker(ctx context.Context) {
	defer r.wg.Done()
	defer func() {
		if r.remaining.Add(-1) == 0 {
			r.drain()
			r.doneOnce.Do(func() { close(r.done) })
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-r.jobs:
			err := r.respond(ctx, job.lookup)
			clearLookupJob(&job)
			if err != nil && !errors.Is(err, context.Canceled) {
				r.mu.Lock()
				if r.err == nil {
					r.err = err
				}
				r.mu.Unlock()
			}
		}
	}
}
func clearLookupJob(job *lookupJob) {
	if job == nil {
		return
	}
	clear(job.lookup.Excluded)
	clear(job.lookup.ReplyKey)
	clear(job.lookup.ReplyTags)
	clear(job.lookup.ReplyPublicKey)
	job.lookup.Excluded = nil
	job.lookup.ReplyKey = nil
	job.lookup.ReplyTags = nil
	job.lookup.ReplyPublicKey = nil
}

// +checklocksexclude:r.mu
func (r *LookupResponder) routerInfoStorePayload(key foundation.Hash, published uint64, wire []byte) ([]byte, error) {
	cacheKey := compressedRouterInfoKey{hash: key, published: published, wireLen: uint16(len(wire))}
	r.cacheMu.Lock()
	if entry, ok := r.cache[cacheKey]; ok {
		r.cacheSeq++
		entry.used = r.cacheSeq
		r.cache[cacheKey] = entry
		r.cacheMu.Unlock()
		return entry.payload, nil
	}
	r.cacheMu.Unlock()

	compressed, err := foundation.NetworkDatabaseCompressRouterInfo(wire)
	if err != nil {
		return nil, err
	}
	payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(key, foundation.I2NPStoreRouterInfo, compressed, 0, foundation.Hash{}, 0)
	if err != nil {
		return nil, err
	}

	r.cacheMu.Lock()
	if r.cache == nil {
		r.cache = make(map[compressedRouterInfoKey]compressedRouterInfoEntry, 32)
	}
	if _, exists := r.cache[cacheKey]; !exists && len(r.cache) >= lookupResponderCompressedCacheSize {
		var oldestKey compressedRouterInfoKey
		oldestUsed := ^uint64(0)
		for k, v := range r.cache {
			if v.used < oldestUsed {
				oldestKey, oldestUsed = k, v.used
			}
		}
		delete(r.cache, oldestKey)
	}
	r.cacheSeq++
	r.cache[cacheKey] = compressedRouterInfoEntry{payload: payload, used: r.cacheSeq}
	r.cacheMu.Unlock()
	return payload, nil
}

func (r *LookupResponder) respond(ctx context.Context, lookup foundation.I2NPDatabaseLookupMessage) error {
	var payload []byte
	switch LookupType(lookup.LookupType()) {
	case RouterInfoLookup:
		wire, published, ok := r.database.Routers().getWirePublished(lookup.Key)
		if ok && routerInfoPublishedCurrentForLookup(published, r.now()) {
			var err error
			payload, err = r.routerInfoStorePayload(lookup.Key, published, wire)
			if err != nil {
				return err
			}
		}
	case LeaseSetLookup:
		typeID, data, ok := r.database.StoredPublishedLeaseSet(lookup.Key, r.now())
		if ok {
			var err error
			payload, err = foundation.NetworkDatabaseMarshalDatabaseStore(lookup.Key, typeID, data, 0, foundation.Hash{}, 0)
			if err != nil {
				return err
			}
		}
	case 0: // legacy Any: prefer RouterInfo then a retained LeaseSet.
		if wire, published, ok := r.database.Routers().getWirePublished(lookup.Key); ok && routerInfoPublishedCurrentForLookup(published, r.now()) {
			var err error
			payload, err = r.routerInfoStorePayload(lookup.Key, published, wire)
			if err != nil {
				return err
			}
		} else if typeID, data, ok := r.database.StoredPublishedLeaseSet(lookup.Key, r.now()); ok {
			var err error
			payload, err = foundation.NetworkDatabaseMarshalDatabaseStore(lookup.Key, typeID, data, 0, foundation.Hash{}, 0)
			if err != nil {
				return err
			}
		}
	case ExplorationLookup:
	default:
		return foundation.NetworkDatabaseErrInvalidDatabaseStore
	}
	var message foundation.I2NPMessage
	var searchBuf [576]byte
	if len(payload) != 0 {
		message = foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: r.messageID(), Expiration: saturatingAdd(r.now(), databaseLookupEnvelopeLifetime)}, Payload: payload}
	} else {
		message = foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: r.messageID(), Expiration: saturatingAdd(r.now(), databaseLookupEnvelopeLifetime)}, Payload: r.searchReplyInto(searchBuf[:], lookup)}
	}
	if lookup.ReplyEncrypted() && !lookup.ReplyUsesECIESPublicKey() {
		if r.wrapper == nil {
			return ErrLookupReplyEncryptionUnsupported
		}
		wrapped, err := r.wrapper.WrapDatabaseLookupReply(lookup, message)
		if err != nil {
			return err
		}
		message = wrapped
	}
	tunnelID := uint32(0)
	if lookup.ReplyThroughTunnel() {
		tunnelID = lookup.ReplyTunnelID
	}
	err := r.sender.SendNetDBReply(ctx, lookup.From, tunnelID, message)
	if r.logger != nil {
		r.logger.Debug("netdb lookup respond", "key", foundation.EncodeI2PBase64(lookup.Key[:]), "store", len(payload) != 0, "tunnel", tunnelID, "to", foundation.EncodeI2PBase64(lookup.From[:]), "err", err)
	}
	return err
}

func routerInfoCurrentForLookup(info foundation.NetworkDatabaseRouterInfo, now uint64) bool {
	return routerInfoPublishedCurrentForLookup(info.Published, now)
}

func routerInfoPublishedCurrentForLookup(published, now uint64) bool {
	return published <= now && now-published <= lookupResponderRouterInfoMaxAgeMillis
}

var searchReplyExcludedPool = sync.Pool{
	New: func() any {
		return make(map[foundation.Hash]struct{}, 16)
	},
}

func (r *LookupResponder) searchReplyInto(dst []byte, lookup foundation.I2NPDatabaseLookupMessage) []byte {
	var excludedBytes []byte
	var excluded map[foundation.Hash]struct{}
	if len(lookup.Excluded) != 0 {
		if len(lookup.Excluded) <= lookupResponderLinearExcludeMaxHashes*foundation.HashLength {
			excludedBytes = lookup.Excluded
		} else {
			excluded = searchReplyExcludedPool.Get().(map[foundation.Hash]struct{})
			defer func() {
				clear(excluded)
				searchReplyExcludedPool.Put(excluded)
			}()
			for off := 0; off < len(lookup.Excluded); off += foundation.HashLength {
				var hash foundation.Hash
				copy(hash[:], lookup.Excluded[off:off+foundation.HashLength])
				excluded[hash] = struct{}{}
			}
		}
	}
	var hashBuf [3]foundation.Hash
	var hashes []foundation.Hash
	routingKey := RoutingKey(lookup.Key, r.now())
	if LookupType(lookup.LookupType()) == ExplorationLookup {
		hashes = r.database.Routers().closestRoutingHashesInto(hashBuf[:0], routingKey, true, excludedBytes, excluded)
	} else {
		hashes = r.database.Routers().closestFloodfillHashesInto(hashBuf[:0], routingKey, excludedBytes, excluded)
	}
	needed := 32 + 1 + len(hashes)*foundation.HashLength + 32
	var payload []byte
	if len(dst) >= needed {
		payload = dst[:needed]
	} else {
		payload = make([]byte, needed)
	}
	copy(payload[:32], lookup.Key[:])
	payload[32] = byte(len(hashes))
	off := 33
	for _, hash := range hashes {
		copy(payload[off:off+foundation.HashLength], hash[:])
		off += foundation.HashLength
	}
	copy(payload[off:], r.local[:])
	return payload
}

func (r *LookupResponder) messageID() uint32 {
	if id := r.random(); id != 0 {
		return id
	}
	return 1
}

func (r *LookupResponder) drain() {
	for {
		select {
		case job := <-r.jobs:
			clearLookupJob(&job)
		default:
			return
		}
	}
}

func (r *LookupResponder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	alreadyClosed := r.closed
	r.closed = true
	cancel := r.cancel
	started := r.started
	r.mu.Unlock()
	if !alreadyClosed && cancel != nil {
		cancel()
	}
	if started {
		r.wg.Wait()
	}
	r.drain()
	r.cacheMu.Lock()
	clear(r.cache)
	r.cache = nil
	r.cacheMu.Unlock()
	r.doneOnce.Do(func() { close(r.done) })
	<-r.done
	return nil
}

func (r *LookupResponder) Wait() error {
	if r == nil {
		return ErrLookupResponderClosed
	}
	<-r.done
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}
