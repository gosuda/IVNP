package router

import (
	"context"
	"encoding/binary"
	"errors"
	"math/bits"
	"sync"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
)

const maxControlShards = 8

var (
	ErrControlOverloaded         = errors.New("router: control ingress overloaded")
	ErrControlStopped            = errors.New("router: control ingress stopped")
	ErrControlStarted            = errors.New("router: control ingress already started")
	errMissingControlHandler     = errors.New("router: missing control handler")
	errInvalidControlQueueLimits = errors.New("router: invalid control queue limits")
)

// ControlMessage retains authenticated provenance across the asynchronous handoff.
// Message.Payload belongs to the caller until Enqueue returns; handlers receive a copy.
type ControlMessage struct {
	Source    I2NPSource
	Message   foundation.I2NPMessage
	NowMillis uint64
	// OwnerGeneration pins a destination-scoped control message to the owning
	// destination's private SubDB registration generation at receive/enqueue
	// time so queued replies cannot survive a destination restart under the
	// same identity. Zero indicates an unscoped or unenforced caller.
	OwnerGeneration uint64
	FromFloodfill   bool
	// PrivateStore is a control-plane admission decision, never a wire flag.
	PrivateStore bool
	// AuthenticatedLookupReply marks DatabaseStore/DatabaseSearchReply frames
	// decrypted from a registered one-time Proposal 154 ECIES lookup reply key.
	AuthenticatedLookupReply bool
}

// ControlIngress never waits for control execution or queue capacity.
type ControlIngress interface {
	Accepts(foundation.I2NPMessage) bool
	Enqueue(ControlMessage) error
}

// ControlHandler must stop blocking work when its lifecycle context is canceled.
type ControlHandler interface {
	Accepts(foundation.I2NPMessage) bool
	HandleControl(context.Context, ControlMessage) error
}

// ControlQueueLimits count both queued and executing messages. Admission
// budgets are isolated per direct peer, per local destination InboundOwner,
// for participating Transit, and for router Exploratory inbound traffic.
type ControlQueueLimits struct {
	Items       int
	Bytes       int
	SourceItems int
	SourceBytes int
	// Workers sets opt-in parallel sharded worker count (0 or 1 = single worker).
	Workers int
}

func DefaultControlQueueLimits() ControlQueueLimits {
	return ControlQueueLimits{Items: 256, Bytes: 4 << 20, SourceItems: 32, SourceBytes: 512 << 10}
}

type controlUsage struct {
	items int
	bytes int
}

type queuedControlMessage struct {
	message ControlMessage
	lease   *pool.Lease
}

type controlShardRing struct {
	buf    []queuedControlMessage
	head   int
	count  int
	notify chan struct{}
}

func (r *controlShardRing) push(item queuedControlMessage, maxCap int) {
	if r.count == len(r.buf) {
		newCap := max(8, len(r.buf)*2)
		if maxCap > 0 && newCap > maxCap {
			newCap = nextPow2(maxCap)
		}
		grown := make([]queuedControlMessage, newCap)
		if r.count > 0 {
			first := min(r.count, len(r.buf)-r.head)
			copy(grown, r.buf[r.head:r.head+first])
			if first < r.count {
				copy(grown[first:], r.buf[:r.count-first])
			}
			clear(r.buf)
		}
		r.buf = grown
		r.head = 0
	}
	mask := len(r.buf) - 1
	r.buf[(r.head+r.count)&mask] = item
	r.count++
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

func (r *controlShardRing) pop() (queuedControlMessage, bool) {
	if r.count == 0 {
		return queuedControlMessage{}, false
	}
	mask := len(r.buf) - 1
	item := r.buf[r.head]
	r.buf[r.head] = queuedControlMessage{}
	r.head = (r.head + 1) & mask
	r.count--
	return item, true
}

func (r *controlShardRing) drainAll() []queuedControlMessage {
	if r.count == 0 {
		return nil
	}
	out := make([]queuedControlMessage, 0, r.count)
	for {
		item, ok := r.pop()
		if !ok {
			return out
		}
		out = append(out, item)
	}
}

func nextPow2(n int) int {
	const maxPow2 = 1 << (bits.UintSize - 2)
	if n >= maxPow2 {
		return maxPow2
	}
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

type ControlQueue struct {
	handler ControlHandler
	// +checklocks:mu
	shards [maxControlShards]controlShardRing
	// +checklocks:mu
	sources map[I2NPSource]controlUsage
	ctx     context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	done   chan struct{}
	// +checklocks:mu
	idle chan struct{}
	// +checklocks:mu
	err error
	// +checklocks:mu
	progress chan struct{}

	limits  ControlQueueLimits
	workers int
	// +checklocks:mu
	usage controlUsage
	// +checklocks:mu
	submitted [maxControlShards]uint64
	// +checklocks:mu
	completed [maxControlShards]uint64
	wg        sync.WaitGroup
	mu        sync.Mutex
	// +checklocks:mu
	started bool
	// +checklocks:mu
	stopped bool
}

func NewControlQueue(handler ControlHandler, limits ControlQueueLimits) (*ControlQueue, error) {
	if handler == nil {
		return nil, errMissingControlHandler
	}
	positiveLimits := limits.Items > 0 && limits.Bytes > 0 && limits.SourceItems > 0 && limits.SourceBytes > 0
	withinGlobalLimits := limits.SourceItems <= limits.Items && limits.SourceBytes <= limits.Bytes
	if !positiveLimits || !withinGlobalLimits || limits.Workers < 0 {
		return nil, errInvalidControlQueueLimits
	}
	workers := 1
	if limits.Workers > 1 {
		workers = min(limits.Workers, maxControlShards)
	}
	q := &ControlQueue{
		handler: handler,
		limits:  limits,
		workers: workers,
		sources: make(map[I2NPSource]controlUsage),
		done:    make(chan struct{}),
	}
	for i := range workers {
		q.shards[i].notify = make(chan struct{}, 1)
	}
	return q, nil
}

func (q *ControlQueue) Accepts(message foundation.I2NPMessage) bool {
	return q.handler.Accepts(message)
}

func (q *ControlQueue) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return ErrControlStopped
	}
	if q.started {
		return ErrControlStarted
	}
	q.ctx, q.cancel = context.WithCancel(ctx)
	q.started = true
	q.wg.Add(q.workers)
	for i := range q.workers {
		go q.runWorker(i)
	}
	go func() {
		q.wg.Wait()
		close(q.done)
	}()
	return nil
}

func controlAdmissionSource(source I2NPSource) I2NPSource {
	switch {
	case source.Direct:
		return I2NPSource{Peer: source.Peer, Direct: true}
	case source.InboundOwner != (foundation.Hash{}):
		return I2NPSource{InboundOwner: source.InboundOwner}
	case source.Transit:
		return I2NPSource{Transit: true}
	case source.Exploratory:
		return I2NPSource{Exploratory: true}
	default:
		return I2NPSource{}
	}
}

func (q *ControlQueue) shardForSource(source I2NPSource) int {
	if q.workers <= 1 {
		return 0
	}
	if source.Direct {
		return 1 + int(binary.LittleEndian.Uint32(source.Peer[:4])%uint32(q.workers-1))
	}
	if source.InboundOwner != (foundation.Hash{}) {
		return 1 + int(binary.LittleEndian.Uint32(source.InboundOwner[:4])%uint32(q.workers-1))
	}
	if source.Exploratory {
		return 1
	}
	return 0
}

func (q *ControlQueue) Enqueue(message ControlMessage) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.started || q.stopped || q.ctx.Err() != nil {
		return ErrControlStopped
	}
	if !q.Accepts(message.Message) {
		return ErrUnhandledI2NP
	}
	source := controlAdmissionSource(message.Source)
	usage := q.sources[source]
	size := len(message.Message.Payload)
	if q.usage.items >= q.limits.Items || size > q.limits.Bytes-q.usage.bytes || usage.items >= q.limits.SourceItems || size > q.limits.SourceBytes-usage.bytes {
		return ErrControlOverloaded
	}
	var lease *pool.Lease
	if size > 0 {
		var ok bool
		lease, ok = pool.AcquireLease(size)
		if !ok {
			return ErrControlOverloaded
		}
		dst, ok := lease.Bytes(size)
		if !ok {
			lease.Release()
			return ErrControlOverloaded
		}
		copy(dst, message.Message.Payload)
		message.Message.Payload = dst
	} else {
		message.Message.Payload = nil
	}
	shardIdx := q.shardForSource(source)
	q.usage.items++
	q.usage.bytes += size
	usage.items++
	usage.bytes += size
	q.sources[source] = usage
	q.submitted[shardIdx]++
	q.shards[shardIdx].push(queuedControlMessage{message: message, lease: lease}, q.limits.Items)
	return nil
}

func (q *ControlQueue) complete(shardIdx int, item queuedControlMessage, err error) {
	size := len(item.message.Message.Payload)
	if item.lease != nil {
		clear(item.message.Message.Payload)
		item.lease.Release()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if err != nil && !errors.Is(err, context.Canceled) && q.err == nil {
		q.err = err
	}
	q.completed[shardIdx]++
	if q.progress != nil {
		close(q.progress)
		q.progress = nil
	}
	source := controlAdmissionSource(item.message.Source)
	usage := q.sources[source]
	usage.items--
	usage.bytes -= size
	if usage.items == 0 {
		delete(q.sources, source)
	} else {
		q.sources[source] = usage
	}
	q.usage.items--
	q.usage.bytes -= size
	if q.usage.items == 0 && q.idle != nil {
		close(q.idle)
		q.idle = nil
	}
}

func (q *ControlQueue) runWorker(shardIdx int) {
	defer q.wg.Done()
	for {
		q.mu.Lock()
		if q.stopped || q.ctx.Err() != nil {
			q.stopped = true
			drained := q.shards[shardIdx].drainAll()
			q.mu.Unlock()
			for _, item := range drained {
				q.complete(shardIdx, item, nil)
			}
			return
		}
		item, ok := q.shards[shardIdx].pop()
		notify := q.shards[shardIdx].notify
		q.mu.Unlock()
		if ok {
			if q.ctx.Err() != nil {
				q.complete(shardIdx, item, nil)
				continue
			}
			q.complete(shardIdx, item, q.handler.HandleControl(q.ctx, item.message))
			continue
		}
		select {
		case <-q.ctx.Done():
			q.mu.Lock()
			q.stopped = true
			drained := q.shards[shardIdx].drainAll()
			q.mu.Unlock()
			for _, item := range drained {
				q.complete(shardIdx, item, nil)
			}
			return
		case <-notify:
		}
	}
}

// WaitIdle waits for all admitted work, returning the first execution error.
// New admissions may extend the wait. It does not shut down the queue.
func (q *ControlQueue) WaitIdle(ctx context.Context) error {
	for {
		q.mu.Lock()
		if q.usage.items == 0 {
			err := q.err
			q.mu.Unlock()
			return err
		}
		if q.idle == nil {
			q.idle = make(chan struct{})
		}
		idle := q.idle
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-idle:
		}
	}
}

// Barrier waits only for work admitted before this call across every shard.
// Handler rejection is still completion: callers inspect the resulting state,
// not unrelated handler errors. Cancellation or stopped ingress prevents a
// successful barrier.
func (q *ControlQueue) Barrier(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	q.mu.Lock()
	watermark := q.submitted
	for {
		if err := ctx.Err(); err != nil {
			q.mu.Unlock()
			return err
		}
		if !q.started || q.stopped || q.ctx.Err() != nil {
			q.mu.Unlock()
			return ErrControlStopped
		}
		allDone := true
		for i := range q.workers {
			if q.completed[i] < watermark[i] {
				allDone = false
				break
			}
		}
		if allDone {
			q.mu.Unlock()
			return nil
		}
		if q.progress == nil {
			q.progress = make(chan struct{})
		}
		progress, stopped := q.progress, q.ctx.Done()
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stopped:
			if err := ctx.Err(); err != nil {
				return err
			}
			return ErrControlStopped
		case <-progress:
		}
		q.mu.Lock()
	}
}

// Close cancels active handlers, discards queued messages, and joins all workers.
func (q *ControlQueue) Close() error {
	q.mu.Lock()
	if !q.stopped {
		q.stopped = true
		if q.started {
			q.cancel()
		} else {
			close(q.done)
		}
	}
	q.mu.Unlock()
	<-q.done
	return nil
}
