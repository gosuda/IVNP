package router

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

const (
	transitConnectorWorkers            = 8
	transitConnectorMaxPendingPeers    = 64
	transitConnectorMaxMsgsPerPeer     = 8
	transitConnectorMaxTotalQueued     = 256
	transitConnectorMaxCooldownEntries = 1024
	transitConnectorDialTimeout        = 4 * time.Second
	transitConnectorSendTimeout        = 2 * time.Second
	transitConnectorUnknownCooldownMS  = 5_000
	transitConnectorDialFailCooldownMS = 8_000
)

type transitQueuedMessage struct {
	message foundation.I2NPMessage
}

type transitPeerQueue struct {
	messages []transitQueuedMessage
}

// TransitSessionConnector asynchronously establishes transport sessions for
// participating transit hops (OBEP deliveries, participating IBGW forwards, and
// intermediate tunnel hops) when the data-plane EstablishedSender reports
// RouterErrSessionUnavailable.
//
// It never performs implicit NetDB lookups: only peers whose fresh, signed,
// address-policy-compliant RouterInfo is already present in local NetDB and
// transport-compatible with this router are dialed.
type TransitSessionConnector struct {
	mux     *TransportMux
	now     func() uint64
	metrics *observability.Registry
	logger  *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	jobs   chan foundation.Hash
	wg     sync.WaitGroup

	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	totalQueued int
	// +checklocks:mu
	pending map[foundation.Hash]*transitPeerQueue
	// +checklocks:mu
	failedUntil map[foundation.Hash]uint64
}

// NewTransitSessionConnector creates and starts a bounded control-plane
// session connector for participating transit forwarding.
func NewTransitSessionConnector(mux *TransportMux, now func() uint64, metrics *observability.Registry, logger *slog.Logger) *TransitSessionConnector {
	if mux == nil {
		return nil
	}
	if now == nil {
		now = func() uint64 { return uint64(time.Now().UnixMilli()) }
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &TransitSessionConnector{
		mux:         mux,
		now:         now,
		metrics:     metrics,
		logger:      logger,
		ctx:         ctx,
		cancel:      cancel,
		jobs:        make(chan foundation.Hash, transitConnectorMaxPendingPeers),
		pending:     make(map[foundation.Hash]*transitPeerQueue, 16),
		failedUntil: make(map[foundation.Hash]uint64, 32),
	}
	c.wg.Add(transitConnectorWorkers)
	for range transitConnectorWorkers {
		go c.worker()
	}
	return c
}

// Enqueue accepts a dropped participating transit message when sendErr is
// RouterErrSessionUnavailable. It never blocks on network I/O or NetDB locks.
func (c *TransitSessionConnector) Enqueue(target foundation.Hash, message foundation.I2NPMessage, sendErr error) bool {
	if c == nil || target == (foundation.Hash{}) || !errors.Is(sendErr, dataplane.RouterErrSessionUnavailable) {
		return false
	}
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return false
	}
	now := c.now()
	if message.Header.Expiration != 0 && message.Header.Expiration <= now {
		return false
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	if until, ok := c.failedUntil[target]; ok {
		if until > now {
			c.mu.Unlock()
			return false
		}
		delete(c.failedUntil, target)
	}
	if c.totalQueued >= transitConnectorMaxTotalQueued {
		c.mu.Unlock()
		return false
	}
	queue, exists := c.pending[target]
	if exists {
		if len(queue.messages) >= transitConnectorMaxMsgsPerPeer {
			c.mu.Unlock()
			return false
		}
		cloned := message
		cloned.Payload = bytes.Clone(message.Payload)
		queue.messages = append(queue.messages, transitQueuedMessage{message: cloned})
		c.totalQueued++
		c.mu.Unlock()
		return true
	}
	if len(c.pending) >= transitConnectorMaxPendingPeers {
		c.mu.Unlock()
		return false
	}
	cloned := message
	cloned.Payload = bytes.Clone(message.Payload)
	queue = &transitPeerQueue{
		messages: append(make([]transitQueuedMessage, 0, 2), transitQueuedMessage{message: cloned}),
	}
	select {
	case c.jobs <- target:
		c.pending[target] = queue
		c.totalQueued++
		c.mu.Unlock()
		return true
	default:
		clear(cloned.Payload)
		c.mu.Unlock()
		return false
	}
}

// Close cancels all in-flight dials, stops workers, and wipes queued payloads.
func (c *TransitSessionConnector) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.cancel()
	close(c.jobs)
	for target, queue := range c.pending {
		wipeTransitQueue(queue)
		delete(c.pending, target)
	}
	c.totalQueued = 0
	clear(c.failedUntil)
	c.mu.Unlock()
	c.wg.Wait()
	return nil
}

func (c *TransitSessionConnector) worker() {
	defer c.wg.Done()
	for target := range c.jobs {
		if c.ctx.Err() != nil {
			c.dropTarget(target, 0)
			continue
		}
		c.connectAndFlush(target)
	}
}

func (c *TransitSessionConnector) connectAndFlush(target foundation.Hash) {
	if !c.mux.CanBuildTunnel(target) {
		c.dropTarget(target, transitConnectorUnknownCooldownMS)
		return
	}
	dialCtx, cancel := context.WithTimeout(c.ctx, transitConnectorDialTimeout)
	sender, err := c.mux.PrepareSession(dialCtx, target)
	cancel()
	if err != nil {
		if c.ctx.Err() == nil && c.logger != nil {
			c.logger.Debug("transit on-demand session failed", "peer", foundation.EncodeI2PBase64(target[:]), "error", err)
		}
		c.dropTarget(target, transitConnectorDialFailCooldownMS)
		return
	}
	for {
		batch := c.popBatch(target)
		if len(batch) == 0 {
			return
		}
		now := c.now()
		for i := range batch {
			msg := batch[i].message
			if c.ctx.Err() != nil || (msg.Header.Expiration != 0 && msg.Header.Expiration <= now) {
				clear(msg.Payload)
				continue
			}
			nextSender, sendErr, abortBatch := c.sendTransitMessage(target, sender, msg)
			sender = nextSender
			clear(msg.Payload)
			if abortBatch {
				for j := i + 1; j < len(batch); j++ {
					clear(batch[j].message.Payload)
				}
				c.dropTarget(target, transitConnectorDialFailCooldownMS)
				return
			}
			if sendErr == nil && c.metrics != nil {
				c.metrics.IncTunnelParticipatingForwarded()
			}
		}
	}
}

func (c *TransitSessionConnector) sendTransitMessage(
	target foundation.Hash,
	sender dataplane.RouterSessionSender,
	msg foundation.I2NPMessage,
) (dataplane.RouterSessionSender, error, bool) {
	sendCtx, sendCancel := context.WithTimeout(c.ctx, transitConnectorSendTimeout)
	defer sendCancel()
	sendErr := sender.Send(sendCtx, msg)
	if !errors.Is(sendErr, dataplane.RouterErrSessionUnavailable) || c.ctx.Err() != nil || sendCtx.Err() != nil {
		return sender, sendErr, false
	}
	replacement, ok := c.mux.borrowReplacementSession(target, sender)
	if !ok {
		return sender, sendErr, true
	}
	sendErr = replacement.Send(sendCtx, msg)
	if errors.Is(sendErr, dataplane.RouterErrSessionUnavailable) {
		return replacement, sendErr, true
	}
	return replacement, sendErr, false
}

func (c *TransitSessionConnector) popBatch(target foundation.Hash) []transitQueuedMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	queue := c.pending[target]
	if queue == nil {
		return nil
	}
	if len(queue.messages) == 0 {
		delete(c.pending, target)
		return nil
	}
	batch := queue.messages
	c.totalQueued -= len(batch)
	queue.messages = nil
	delete(c.pending, target)
	return batch
}

func (c *TransitSessionConnector) dropTarget(target foundation.Hash, cooldownMillis uint64) {
	now := c.now()
	c.mu.Lock()
	if queue := c.pending[target]; queue != nil {
		c.totalQueued -= len(queue.messages)
		wipeTransitQueue(queue)
		delete(c.pending, target)
	}
	if !c.closed && cooldownMillis > 0 {
		if len(c.failedUntil) >= transitConnectorMaxCooldownEntries {
			for peer, until := range c.failedUntil {
				if until <= now {
					delete(c.failedUntil, peer)
				}
			}
			if len(c.failedUntil) >= transitConnectorMaxCooldownEntries {
				clear(c.failedUntil)
			}
		}
		c.failedUntil[target] = now + cooldownMillis
	}
	c.mu.Unlock()
}

func wipeTransitQueue(queue *transitPeerQueue) {
	if queue == nil {
		return
	}
	for i := range queue.messages {
		clear(queue.messages[i].message.Payload)
		queue.messages[i].message.Payload = nil
	}
	queue.messages = nil
}
