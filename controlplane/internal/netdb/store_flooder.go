package netdb

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"log/slog"
	"sync"
	"time"

	"gosuda.org/ivnp/foundation"
)

var (
	ErrStoreFlooderConfig = errors.New("netdb: invalid store flooder configuration")
	ErrStoreFlooderFull   = errors.New("netdb: store flooder queue is full")
	ErrStoreFlooderClosed = errors.New("netdb: store flooder is closed")
)

const (
	storeFlooderQueue            = 64
	storeFlooderTargets          = 3
	storeFlooderTargetSnapshot   = 8
	storeFlooderRecentCapacity   = 4_096
	storeFlooderRecentLifetime   = uint64((10 * time.Minute) / time.Millisecond)
	storeFlooderThrottleWindow   = uint64((90 * time.Second) / time.Millisecond)
	storeFlooderMaxFloodsPerKey  = 3
	storeFlooderEnvelopeLifetime = uint64(time.Minute / time.Millisecond)
	storeFlooderSendTimeout      = 15 * time.Second
	storeFlooderNextLeaseWindow  = uint64((10 * time.Minute) / time.Millisecond)
	storeFlooderNextRouterWindow = uint64((45 * time.Minute) / time.Millisecond)
	storeFlooderNextTargets      = 2
)

// StoreFloodSender sends one owned DatabaseStore message to a verified
// floodfill. Implementations may retain the message until Send returns.
type StoreFloodSender interface {
	Send(context.Context, RouterRef, foundation.I2NPMessage) error
}

type storeFloodEligibility interface {
	Eligible(RouterRef) bool
}

type StoreFlooderConfig struct {
	Database *Database
	Sender   StoreFloodSender
	Local    foundation.Hash
	Now      func() uint64
	Random   func() uint32
	Logger   *slog.Logger
}

type storeFloodJob struct {
	source foundation.Hash
	store  foundation.I2NPDatabaseStoreMessage
}

type storeFloodCount struct {
	until uint64
	count uint8
}

type storeFloodRecentEntry struct {
	fingerprint [32]byte
	until       uint64
}

type storeFloodKeyEntry struct {
	key   foundation.Hash
	until uint64
}

// StoreFlooder propagates newly admitted, reply-requesting stores to the three
// closest known floodfills. One worker owns duplicate suppression; network
// sends fan out only across the bounded target set.
type StoreFlooder struct {
	database *Database
	sender   StoreFloodSender
	now      func() uint64
	random   func() uint32
	logger   *slog.Logger

	jobs chan storeFloodJob
	done chan struct{}
	// +checklocks:mu
	cancel context.CancelFunc
	// Worker-owned duplicate suppression and scratch buffers.
	hasher        hash.Hash
	candidateBuf  []RouterRef
	recent        map[[32]byte]uint64
	recentRing    []storeFloodRecentEntry
	keyFloods     map[foundation.Hash]storeFloodCount
	keyFloodsRing []storeFloodKeyEntry

	mu          sync.Mutex
	wg          sync.WaitGroup
	cleanupOnce sync.Once
	local       foundation.Hash
	hashScratch [33]byte
	// +checklocks:mu
	start bool
	// +checklocks:mu
	closed        bool
	recentHead    int
	recentLen     int
	keyFloodsHead int
	keyFloodsLen  int
}

func NewStoreFlooder(config StoreFlooderConfig) (*StoreFlooder, error) {
	if config.Database == nil || config.Sender == nil || config.Local == (foundation.Hash{}) || config.Now == nil || config.Random == nil {
		return nil, ErrStoreFlooderConfig
	}
	return &StoreFlooder{
		database:      config.Database,
		sender:        config.Sender,
		local:         config.Local,
		now:           config.Now,
		random:        config.Random,
		logger:        config.Logger,
		jobs:          make(chan storeFloodJob, storeFlooderQueue),
		done:          make(chan struct{}),
		hasher:        sha256.New(),
		candidateBuf:  make([]RouterRef, storeFlooderTargetSnapshot+storeFlooderNextTargets),
		recent:        make(map[[32]byte]uint64, storeFlooderRecentCapacity),
		recentRing:    make([]storeFloodRecentEntry, storeFlooderRecentCapacity),
		keyFloods:     make(map[foundation.Hash]storeFloodCount, storeFlooderRecentCapacity),
		keyFloodsRing: make([]storeFloodKeyEntry, storeFlooderRecentCapacity),
	}, nil
}

func (f *StoreFlooder) Start(parent context.Context) error {
	if parent == nil {
		parent = context.Background()
	}
	f.mu.Lock()
	if f.closed || f.start {
		f.mu.Unlock()
		return ErrStoreFlooderClosed
	}
	ctx, cancel := context.WithCancel(parent)
	f.start, f.cancel = true, cancel
	f.wg.Add(1)
	go f.worker(ctx)
	f.mu.Unlock()
	return nil
}

// Enqueue copies one admitted store. Stores without a reply token are already
// flood propagation traffic and are never flooded again.
func (f *StoreFlooder) Enqueue(source foundation.Hash, store foundation.I2NPDatabaseStoreMessage) error {
	if store.ReplyToken == 0 || store.Key == (foundation.Hash{}) {
		return nil
	}
	if !f.database.StoreMatchesCurrent(store) {
		return nil
	}
	job := storeFloodJob{source: source, store: store}
	job.store.Data = append([]byte(nil), store.Data...)
	job.store.ReplyGateway = foundation.Hash{}
	job.store.ReplyTunnelID = 0
	job.store.ReplyToken = 0
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		clear(job.store.Data)
		return ErrStoreFlooderClosed
	}
	select {
	case f.jobs <- job:
		f.mu.Unlock()
		return nil
	default:
		f.mu.Unlock()
		clear(job.store.Data)
		return ErrStoreFlooderFull
	}
}

func (f *StoreFlooder) worker(ctx context.Context) {
	defer f.wg.Done()
	defer close(f.done)
	for {
		select {
		case <-ctx.Done():
			f.drain()
			return
		case job := <-f.jobs:
			f.flood(ctx, &job)
			clear(job.store.Data)
		}
	}
}

func (f *StoreFlooder) flood(ctx context.Context, job *storeFloodJob) {
	now := f.now()
	if !f.markNew(job.store, now) {
		return
	}
	payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(job.store.Key, job.store.Type, job.store.Data, 0, foundation.Hash{}, 0)
	if err != nil {
		f.logFailure(job.store.Key, foundation.Hash{}, err)
		return
	}
	messageID := cmp.Or(f.random(), uint32(1))
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: messageID, Expiration: saturatingAdd(now, storeFlooderEnvelopeLifetime)},
		Payload: payload,
	}
	candidates := f.floodCandidates(job.store, now)
	var targetBuf [storeFlooderTargets]RouterRef
	targets := targetBuf[:0]
	for _, candidate := range candidates {
		if candidate.Hash == f.local || candidate.Hash == job.source || !f.targetEligible(candidate) {
			continue
		}
		targets = append(targets, candidate)
		if len(targets) == storeFlooderTargets {
			break
		}
	}
	clear(candidates)
	var errBuf [storeFlooderTargets]error
	errs := errBuf[:len(targets)]
	var sends sync.WaitGroup
	for index, target := range targets {
		sends.Go(func() {
			sendCtx, cancel := context.WithTimeout(ctx, storeFlooderSendTimeout)
			errs[index] = f.sender.Send(sendCtx, target, message)
			cancel()
		})
	}
	sends.Wait()
	for index, err := range errs {
		if err != nil && !errors.Is(err, context.Canceled) {
			f.logFailure(job.store.Key, targets[index].Hash, err)
		}
	}
}

func (f *StoreFlooder) targetEligible(target RouterRef) bool {
	eligibility, ok := f.sender.(storeFloodEligibility)
	return !ok || eligibility.Eligible(target)
}

func (f *StoreFlooder) markNew(store foundation.I2NPDatabaseStoreMessage, now uint64) bool {
	if f.hasher == nil {
		f.hasher = sha256.New()
	}
	if len(f.recentRing) == 0 {
		f.recentRing = make([]storeFloodRecentEntry, storeFlooderRecentCapacity)
	}
	if len(f.keyFloodsRing) == 0 {
		f.keyFloodsRing = make([]storeFloodKeyEntry, storeFlooderRecentCapacity)
	}
	f.hasher.Reset()
	f.hashScratch[0] = byte(store.Type)
	_, _ = f.hasher.Write(store.Key[:])
	_, _ = f.hasher.Write(f.hashScratch[:1])
	_, _ = f.hasher.Write(store.Data)
	f.hasher.Sum(f.hashScratch[1:1])
	fingerprint := [32]byte(f.hashScratch[1:33])
	if until := f.recent[fingerprint]; until > now {
		return false
	}
	for f.recentLen > 0 {
		front := f.recentRing[f.recentHead]
		if front.until > now {
			break
		}
		if cur, ok := f.recent[front.fingerprint]; ok && cur == front.until {
			delete(f.recent, front.fingerprint)
		}
		f.recentHead = (f.recentHead + 1) % len(f.recentRing)
		f.recentLen--
	}
	for len(f.recent) >= storeFlooderRecentCapacity && f.recentLen > 0 {
		front := f.recentRing[f.recentHead]
		f.recentHead = (f.recentHead + 1) % len(f.recentRing)
		f.recentLen--
		if cur, ok := f.recent[front.fingerprint]; ok && cur == front.until {
			delete(f.recent, front.fingerprint)
		}
	}
	if f.recentLen == len(f.recentRing) {
		f.recentHead = (f.recentHead + 1) % len(f.recentRing)
		f.recentLen--
	}
	recentUntil := saturatingAdd(now, storeFlooderRecentLifetime)
	f.recent[fingerprint] = recentUntil
	tail := (f.recentHead + f.recentLen) % len(f.recentRing)
	f.recentRing[tail] = storeFloodRecentEntry{fingerprint: fingerprint, until: recentUntil}
	f.recentLen++

	count := f.keyFloods[store.Key]
	newWindow := count.until <= now
	if newWindow {
		count = storeFloodCount{until: saturatingAdd(now, storeFlooderThrottleWindow)}
	}
	if count.count < ^uint8(0) {
		count.count++
	}
	f.keyFloods[store.Key] = count
	if newWindow {
		for f.keyFloodsLen > 0 {
			front := f.keyFloodsRing[f.keyFloodsHead]
			if front.until > now {
				break
			}
			if cur, ok := f.keyFloods[front.key]; ok && cur.until == front.until {
				delete(f.keyFloods, front.key)
			}
			f.keyFloodsHead = (f.keyFloodsHead + 1) % len(f.keyFloodsRing)
			f.keyFloodsLen--
		}
		for len(f.keyFloods) > storeFlooderRecentCapacity && f.keyFloodsLen > 0 {
			front := f.keyFloodsRing[f.keyFloodsHead]
			f.keyFloodsHead = (f.keyFloodsHead + 1) % len(f.keyFloodsRing)
			f.keyFloodsLen--
			if cur, ok := f.keyFloods[front.key]; ok && cur.until == front.until {
				delete(f.keyFloods, front.key)
			}
		}
		if f.keyFloodsLen == len(f.keyFloodsRing) {
			f.keyFloodsHead = (f.keyFloodsHead + 1) % len(f.keyFloodsRing)
			f.keyFloodsLen--
		}
		kTail := (f.keyFloodsHead + f.keyFloodsLen) % len(f.keyFloodsRing)
		f.keyFloodsRing[kTail] = storeFloodKeyEntry{key: store.Key, until: count.until}
		f.keyFloodsLen++
	}
	return count.count <= storeFlooderMaxFloodsPerKey
}

func (f *StoreFlooder) floodCandidates(store foundation.I2NPDatabaseStoreMessage, now uint64) []RouterRef {
	if cap(f.candidateBuf) < storeFlooderTargetSnapshot+storeFlooderNextTargets {
		f.candidateBuf = make([]RouterRef, storeFlooderTargetSnapshot+storeFlooderNextTargets)
	}
	clear(f.candidateBuf[:cap(f.candidateBuf)])
	current := f.database.FloodTargetsAt(f.candidateBuf[:0:storeFlooderTargetSnapshot], store.Key, now)
	candidates := f.candidateBuf[:len(current)]
	if !storeNeedsNextRoutingKey(store, now) {
		return candidates
	}
	until := timeUntilUTCMidnight(now)
	var nextBuf [storeFlooderNextTargets]RouterRef
	next := f.database.FloodTargetsAt(nextBuf[:0], store.Key, saturatingAdd(now, until+1))
	for _, candidate := range next {
		duplicate := false
		for _, cur := range candidates {
			if cur.Hash == candidate.Hash {
				duplicate = true
				break
			}
		}
		if !duplicate {
			candidates = append(candidates, candidate)
		}
	}
	return candidates
}

func storeNeedsNextRoutingKey(store foundation.I2NPDatabaseStoreMessage, now uint64) bool {
	until := timeUntilUTCMidnight(now)
	if store.Type == foundation.I2NPStoreRouterInfo {
		return until < storeFlooderNextRouterWindow
	}
	if until >= storeFlooderNextLeaseWindow {
		return false
	}
	var latest uint64
	var err error
	switch store.Type {
	case foundation.I2NPStoreLeaseSet:
		var set foundation.NetworkDatabaseLeaseSet
		set, err = foundation.NetworkDatabaseParseLeaseSet(store.Data)
		if err == nil {
			_, latest, err = legacyLeaseRange(set)
		}
	case foundation.I2NPStoreLeaseSet2:
		var set foundation.NetworkDatabaseLeaseSet2
		set, err = foundation.NetworkDatabaseParseLeaseSet2(store.Data)
		if err == nil {
			_, latest, err = leaseSet2Range(set)
		}
	case foundation.I2NPStoreMetaLeaseSet:
		var set foundation.NetworkDatabaseMetaLeaseSet
		set, err = foundation.NetworkDatabaseParseMetaLeaseSet(store.Data)
		if err == nil {
			_, latest, err = metaLeaseSetRange(set)
		}
	case foundation.I2NPStoreEncryptedLeaseSet:
		var set foundation.NetworkDatabaseEncryptedLeaseSet
		set, err = foundation.NetworkDatabaseParseEncryptedLeaseSet(store.Data)
		if err == nil {
			latest = (uint64(set.Published) + uint64(set.Expires)) * 1000
		}
	default:
		return false
	}
	return err == nil && latest > saturatingAdd(now, until)
}

func timeUntilUTCMidnight(now uint64) uint64 {
	current := time.UnixMilli(int64(now)).UTC()
	year, month, day := current.Date()
	next := time.Date(year, month, day+1, 0, 0, 0, 0, time.UTC)
	nextMillis := uint64(next.UnixMilli())
	if nextMillis <= now {
		return 0
	}
	return nextMillis - now
}

func (f *StoreFlooder) logFailure(key, target foundation.Hash, err error) {
	if f.logger != nil {
		f.logger.Debug("floodfill store propagation failed", "key", foundation.EncodeI2PBase64(key[:]), "target", foundation.EncodeI2PBase64(target[:]), "error", err)
	}
}

func (f *StoreFlooder) drain() {
	for {
		select {
		case job := <-f.jobs:
			clear(job.store.Data)
		default:
			return
		}
	}
}

func (f *StoreFlooder) Close() error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	alreadyClosed := f.closed
	f.closed = true
	cancel := f.cancel
	started := f.start
	f.mu.Unlock()
	if !alreadyClosed && cancel != nil {
		cancel()
	}
	if started {
		f.wg.Wait()
	}
	f.cleanupOnce.Do(func() {
		f.drain()
		clear(f.recent)
		clear(f.keyFloods)
		clear(f.recentRing)
		clear(f.keyFloodsRing)
		clear(f.candidateBuf)
		f.recentHead, f.recentLen = 0, 0
		f.keyFloodsHead, f.keyFloodsLen = 0, 0
		if !started {
			close(f.done)
		}
	})
	<-f.done
	return nil
}

func (f *StoreFlooder) Wait() error {
	if f == nil {
		return ErrStoreFlooderClosed
	}
	<-f.done
	return nil
}
