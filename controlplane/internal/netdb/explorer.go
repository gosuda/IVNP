package netdb

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"io"
	"time"
)

const (
	explorerSteadyMaxInflight      = 4
	explorerBootstrapMaxInflight   = 8
	explorerSteadyMinimum          = 8
	explorerBootstrapMinimum       = 12
	explorerBackoffBase            = uint64(30 * 1000)
	explorerBackoffCap             = uint64(60 * 60 * 1000)
	explorerBootstrapBackoffBase   = uint64(10 * 1000)
	explorerBootstrapBackoffCap    = uint64(time.Minute / time.Millisecond)
	explorerDefaultIdleCheckMillis = uint64(10 * time.Minute / time.Millisecond)
	explorerQuiesceDryCompletions  = 8
)

var ErrExplorerConfig = errors.New("netdb: invalid explorer configuration")

// ExplorerConfig binds sparse-bucket exploration to the existing bounded
// RequestManager. It owns no goroutines: maintenance drives both launch and
// completion processing.
type ExplorerConfig struct {
	Table      *Table
	Requests   *RequestManager
	Now        func() uint64
	Rand       io.Reader
	Aggressive func() bool
	// IdleRouterTarget enables quiescence once the routing table holds at least
	// this many routers and consecutive exploration completions discover no new
	// peers. Zero disables quiescence.
	IdleRouterTarget int
	// IdleCheckInterval is the quiescence duration in milliseconds between idle
	// sweeps when IdleRouterTarget is set. Zero defaults to 10 minutes.
	IdleCheckInterval uint64
	// MinFloodfillTarget triggers alternating RouterInfoLookup probes for random
	// keys while the local routing table knows fewer floodfills than this target,
	// because ExplorationLookup (type 3) replies intentionally exclude floodfills.
	MinFloodfillTarget int
}

// Explorer starts enough type-3 lookups per Maintain call to fill its bounded
// four-request window. Each target belongs to exactly one XOR bucket.
type Explorer struct {
	pendingDone        [explorerBootstrapMaxInflight]<-chan LookupResult
	table              *Table
	requests           *RequestManager
	now                func() uint64
	rand               io.Reader
	aggressive         func() bool
	nextAt             [BucketCount]uint64
	idleCheckInterval  uint64
	quiescentUntil     uint64
	idleRouterTarget   int
	minFloodfillTarget int
	cursor             int
	lastTableLen       int
	lastFloodfillCount int
	dryCompletions     int
	minimum            uint16
	failures           [BucketCount]uint8
	pendingBucket      [explorerBootstrapMaxInflight]uint8
	inflight           uint8
	probeFloodfill     bool
	closed             bool
}

func NewExplorer(config ExplorerConfig) (*Explorer, error) {
	if config.Table == nil || config.Requests == nil || config.Now == nil {
		return nil, ErrExplorerConfig
	}
	if config.Rand == nil {
		config.Rand = cryptorand.Reader
		if seed := deterministicExplorerSeed(); seed != nil {
			config.Rand = newChainedReader(*seed, config.Table.Local())
		}
	}
	minimum := min(explorerSteadyMinimum, config.Table.BucketCapacity())
	if minimum <= 0 {
		return nil, ErrExplorerConfig
	}
	idleInterval := config.IdleCheckInterval
	if config.IdleRouterTarget > 0 && idleInterval == 0 {
		idleInterval = explorerDefaultIdleCheckMillis
	}
	initialRouters, initialFloodfills := config.Table.Counts()
	return &Explorer{
		table: config.Table, requests: config.Requests, now: config.Now, rand: config.Rand,
		minimum: uint16(minimum), aggressive: config.Aggressive,
		idleRouterTarget: config.IdleRouterTarget, idleCheckInterval: idleInterval,
		minFloodfillTarget: config.MinFloodfillTarget,
		lastTableLen:       initialRouters, lastFloodfillCount: initialFloodfills,
	}, nil
}

// Maintain drains completed lookups and fills the bounded exploration window
// from eligible sparse buckets. Saturated request capacity is treated as a
// short failed attempt, avoiding a retry storm while the shared owner is full.
func (e *Explorer) Maintain(ctx context.Context) error {
	if e.closed {
		return context.Canceled
	}
	if ctx ==
		nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	now := e.now()
	var occupancy [BucketCount]uint16
	e.table.BucketOccupancy(&occupancy)
	e.drain(now, &occupancy)
	tableLen, floodfillCount := e.table.Counts()
	if tableLen == 0 {
		return nil
	}
	aggressive := e.aggressive != nil && e.aggressive()
	if e.idleRouterTarget > 0 {
		if tableLen > e.lastTableLen || floodfillCount > e.lastFloodfillCount {
			e.lastTableLen = tableLen
			e.lastFloodfillCount = floodfillCount
			e.dryCompletions = 0
			e.quiescentUntil = 0
		} else {
			if tableLen < e.lastTableLen {
				e.lastTableLen = tableLen
			}
			if floodfillCount < e.lastFloodfillCount {
				e.lastFloodfillCount = floodfillCount
			}
		}
		if aggressive || tableLen < e.idleRouterTarget {
			e.lastTableLen = tableLen
			e.lastFloodfillCount = floodfillCount
			e.dryCompletions = 0
			e.quiescentUntil = 0
		} else if e.quiescentUntil > now {
			return nil
		}
	}
	needFloodfills := e.minFloodfillTarget > 0 && floodfillCount < e.minFloodfillTarget
	maxInflight := explorerSteadyMaxInflight
	minimum := e.minimum
	if aggressive {
		maxInflight = explorerBootstrapMaxInflight
		minimum = uint16(min(explorerBootstrapMinimum, e.table.BucketCapacity()))
	}
	for scanned := 0; scanned < BucketCount && int(e.inflight) < maxInflight; scanned++ {
		bucket := e.cursor
		e.cursor = (e.cursor + 1) % BucketCount
		if occupancy[bucket] >= minimum || e.hasPending(bucket) || e.nextAt[bucket] > now {
			continue
		}
		target, err := explorationTarget(e.table.Local(), bucket, e.rand)
		if err != nil {
			e.deferBucket(bucket, now)
			return err
		}
		var done <-chan LookupResult
		if needFloodfills {
			e.probeFloodfill = !e.probeFloodfill
		} else {
			e.probeFloodfill = false
		}
		if e.probeFloodfill {
			done, err = e.requests.LookupRouterInfo(ctx, target)
		} else {
			done, err = e.requests.Explore(ctx, target)
		}
		if err != nil {
			if errors.Is(err, ErrNoFloodfill) {
				e.cursor = bucket
				return nil
			}
			e.deferBucket(bucket, now)
			if errors.Is(err, ErrRequestManagerFull) {
				return nil
			}
			return err
		}
		select {
		case res := <-done:
			if errors.Is(res.Err, ErrNoFloodfill) {
				e.cursor = bucket
				return nil
			}
			e.deferBucket(bucket, now)
			e.recordCompletion(now)
			if e.idleRouterTarget > 0 && e.quiescentUntil > now {
				return nil
			}
			continue
		default:
		}
		e.pendingDone[e.inflight] = done
		e.pendingBucket[e.inflight] = uint8(bucket)
		e.inflight++
	}
	return nil
}

func (e *Explorer) hasPending(bucket int) bool {
	for i := range e.inflight {
		if int(e.pendingBucket[i]) == bucket {
			return true
		}
	}
	return false
}

func (e *Explorer) drain(now uint64, occupancy *[BucketCount]uint16) {
	i := uint8(0)
	for i < e.inflight {
		done := e.pendingDone[i]
		bucket := int(e.pendingBucket[i])
		select {
		case res := <-done:
			last := e.inflight - 1
			copy(e.pendingDone[i:last], e.pendingDone[i+1:e.inflight])
			copy(e.pendingBucket[i:last], e.pendingBucket[i+1:e.inflight])
			e.pendingDone[last] = nil
			e.pendingBucket[last] = 0
			e.inflight = last
			if errors.Is(res.Err, ErrNoFloodfill) || occupancy[bucket] >= e.currentMinimum() {
				e.failures[bucket] = 0
				e.nextAt[bucket] = now
			} else {
				e.deferBucket(bucket, now)
			}
			if !errors.Is(res.Err, ErrNoFloodfill) {
				e.recordCompletion(now)
			}
		default:
			i++
		}
	}
}

func (e *Explorer) recordCompletion(now uint64) {
	if e.idleRouterTarget <= 0 {
		return
	}
	tableLen, floodfillCount := e.table.Counts()
	if tableLen > e.lastTableLen || floodfillCount > e.lastFloodfillCount {
		e.lastTableLen = tableLen
		e.lastFloodfillCount = floodfillCount
		e.dryCompletions = 0
		e.quiescentUntil = 0
		return
	}
	if tableLen < e.lastTableLen {
		e.lastTableLen = tableLen
	}
	if floodfillCount < e.lastFloodfillCount {
		e.lastFloodfillCount = floodfillCount
	}
	if tableLen < e.idleRouterTarget || (e.aggressive != nil && e.aggressive()) {
		e.lastTableLen = tableLen
		e.lastFloodfillCount = floodfillCount
		e.dryCompletions = 0
		e.quiescentUntil = 0
		return
	}
	e.dryCompletions++
	if e.dryCompletions < explorerQuiesceDryCompletions {
		return
	}
	e.dryCompletions = 0
	if ^uint64(0)-now < e.idleCheckInterval {
		e.quiescentUntil = ^uint64(0)
	} else {
		e.quiescentUntil = now + e.idleCheckInterval
	}
}

func (e *Explorer) currentMinimum() uint16 {
	if e.aggressive != nil && e.aggressive() {
		return uint16(min(explorerBootstrapMinimum, e.table.BucketCapacity()))
	}
	return e.minimum
}

func (e *Explorer) deferBucket(bucket int, now uint64) {
	if e.failures[bucket] < 8 {
		e.failures[bucket]++
	}
	backoffBase, backoffCap := explorerBackoffBase, explorerBackoffCap
	if e.aggressive != nil && e.aggressive() {
		backoffBase, backoffCap = explorerBootstrapBackoffBase, explorerBootstrapBackoffCap
	}
	shift := e.failures[bucket] - 1
	backoff := backoffBase
	for shift > 0 && backoff < backoffCap {
		backoff *= 2
		shift--
	}
	if backoff > backoffCap {
		backoff = backoffCap
	}
	if ^uint64(0)-now < backoff {
		e.nextAt[bucket] = ^uint64(0)
	} else {
		e.nextAt[bucket] = now + backoff
	}
}

// Close prevents new work and releases completion channels. RequestManager
// owns the shared requests and remains responsible for their bounded expiry.
func (e *Explorer) Close() {
	if e == nil {
		return
	}
	e.closed = true
	clear(e.pendingDone[:e.inflight])
	clear(e.pendingBucket[:e.inflight])
	e.inflight = 0
}

// Inflight reports the bounded number of explorer-owned lookup results.
func (e *Explorer) Inflight() int {
	if e == nil {
		return 0
	}
	return int(e.inflight)
}

func explorationTarget(local [32]byte, bucket int, random io.Reader) ([32]byte, error) {
	var noise [32]byte
	if _, err := io.ReadFull(random, noise[:]); err != nil {
		return [32]byte{}, err
	}
	target := local
	for bit := bucket; bit < BucketCount; bit++ {
		byteIndex := bit / 8
		mask := byte(1 << (7 - bit%8))
		if bit == bucket {
			target[byteIndex] ^= mask
			continue
		}
		if noise[byteIndex]&mask != 0 {
			target[byteIndex] |= mask
		} else {
			target[byteIndex] &^= mask
		}
	}
	return target, nil
}
