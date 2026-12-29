package router

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/observability"
)

const (
	directPunchWireVersion uint8 = 1

	directPunchMsgOffer  uint8 = 1
	directPunchMsgAccept uint8 = 2

	directPunchFlagSenderReachable uint8 = 1 << 0

	directPunchMaxRouterInfoLen = 3072
	directPunchMaxWireLen       = 3584
	directPunchMinWireLen       = 1 + 1 + 1 + 1 + 4 + 2 + 2

	directPunchTimeout             = 2500 * time.Millisecond
	directPunchReverseTimeout      = 4 * time.Second
	directPunchResponderTTL        = 5 * time.Second
	directPunchCooldown            = 2 * time.Minute
	directPunchLookupTimeout       = 1500 * time.Millisecond
	directPunchFreshnessWindow     = 25 * time.Second
	directPunchMaxActiveOffers     = 8
	directPunchMaxResponderSlots   = 8
	directPunchMaxResponderPerPeer = 2
	directPunchResponderRateLimit  = 24
	directPunchResponderRateWindow = time.Minute
	directPunchMaxCooldowns        = 256
	directPunchSubQueueCap         = 32
	directPunchSessionEventCap     = 64
)

const (
	punchStateOfferSent uint8 = 1
	punchStateDialing   uint8 = 2
)

// DirectPunchCoordinatorConfig configures the router-wide coordinated 1:1
// VQUIC hole-punching and Public-to-NAT reverse-connect coordinator for
// PathDirectFirst destinations.
type DirectPunchCoordinatorConfig struct {
	LocalRouter   foundation.Hash
	NetworkID     uint8
	LocalInfo     *LocalRouterInfo
	Database      *controlplanenetdb.Database
	VQUIC         *dataplane.RouterVQUICManager
	EnsureSession func(context.Context, foundation.Hash) error
	HasSession    func(foundation.Hash) bool
	Clock         func() time.Time
	Metrics       *observability.Registry
	Logger        *slog.Logger
}

type directPunchPairKey struct {
	localDest  foundation.Hash
	remoteDest foundation.Hash
}

type directPunchDestEntry struct {
	localDest foundation.Hash
	sender    *StreamingTunnelSender
	session   *dataplane.RouterDestinationSession
	sub       destination.MessageSubscription
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

type directPunchOfferState struct {
	state           uint8
	remoteGateway   foundation.Hash
	startedAt       time.Time
	startCancelSeq  uint64
	senderReachable bool
	sentOffer       bool
	ctx             context.Context
	cancel          context.CancelFunc
	done            chan struct{}
	closeDoneOnce   sync.Once
}

type directPunchPromoteOp struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

func (o *directPunchOfferState) finish() {
	if o == nil {
		return
	}
	o.closeDoneOnce.Do(func() {
		if o.cancel != nil {
			o.cancel()
		}
		close(o.done)
	})
}

type directPunchResponderEntry struct {
	peerRouter     foundation.Hash
	localDest      foundation.Hash
	remoteDest     foundation.Hash
	offerKey       directPunchPairKey
	startedAt      time.Time
	expiresAt      time.Time
	startCancelSeq uint64
	countSuccess   bool
}

type directPunchWireMessage struct {
	msgType    uint8
	flags      uint8
	family     uint8
	extAddr    netip.AddrPort
	routerInfo []byte
}

// DirectPunchCoordinator manages coordinated 1:1 VQUIC hole punching and
// Public-to-NAT reverse-connect upgrades across PathDirectFirst destinations
// on a single router.
type DirectPunchCoordinator struct {
	localRouter   foundation.Hash
	networkID     uint8
	localInfo     *LocalRouterInfo
	database      *controlplanenetdb.Database
	vquic         *dataplane.RouterVQUICManager
	ensureSession func(context.Context, foundation.Hash) error
	hasSession    func(foundation.Hash) bool
	clock         func() time.Time
	metrics       *observability.Registry
	logger        *slog.Logger

	coordCtx    context.Context
	coordCancel context.CancelFunc
	closeOnce   sync.Once

	sessionEvents         chan foundation.Hash
	responderSem          chan struct{}
	pendingResponderCount atomic.Int32

	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	sessionLoopStarted bool
	// +checklocks:mu
	destinations map[foundation.Hash]*directPunchDestEntry
	// +checklocks:mu
	activeOffers map[directPunchPairKey]*directPunchOfferState
	// +checklocks:mu
	pendingResponder []*directPunchResponderEntry
	// +checklocks:mu
	cooldowns map[directPunchPairKey]time.Time
	// +checklocks:mu
	responderCooldowns map[directPunchPairKey]time.Time
	// +checklocks:mu
	directPromoteCooldowns map[directPunchPairKey]time.Time
	// +checklocks:mu
	cancelSeq uint64
	// +checklocks:mu
	prunedCancelSeq uint64
	// +checklocks:mu
	peerCancelSeq map[foundation.Hash]uint64
	// +checklocks:mu
	inFlightPromotes map[foundation.Hash][]*directPunchPromoteOp
	// +checklocks:mu
	responderRateRing [directPunchResponderRateLimit]time.Time
	// +checklocks:mu
	responderRateHead int

	wg sync.WaitGroup
}

// NewDirectPunchCoordinator constructs a router-wide DirectPunchCoordinator.
func NewDirectPunchCoordinator(cfg DirectPunchCoordinatorConfig) *DirectPunchCoordinator {
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &DirectPunchCoordinator{
		localRouter:            cfg.LocalRouter,
		networkID:              cfg.NetworkID,
		localInfo:              cfg.LocalInfo,
		database:               cfg.Database,
		vquic:                  cfg.VQUIC,
		ensureSession:          cfg.EnsureSession,
		hasSession:             cfg.HasSession,
		clock:                  clock,
		metrics:                cfg.Metrics,
		logger:                 cfg.Logger,
		coordCtx:               ctx,
		coordCancel:            cancel,
		sessionEvents:          make(chan foundation.Hash, directPunchSessionEventCap),
		responderSem:           make(chan struct{}, directPunchMaxResponderSlots),
		destinations:           make(map[foundation.Hash]*directPunchDestEntry),
		activeOffers:           make(map[directPunchPairKey]*directPunchOfferState),
		cooldowns:              make(map[directPunchPairKey]time.Time),
		responderCooldowns:     make(map[directPunchPairKey]time.Time),
		directPromoteCooldowns: make(map[directPunchPairKey]time.Time),
	}
}

func (c *DirectPunchCoordinator) now() time.Time {
	if c != nil && c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

// RegisterDestination subscribes a PathDirectFirst destination to
// ProtocolDirectControl (240) and enables coordinated hole-punching upgrades
// for relayed streams owned by that destination.
//
// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) RegisterDestination(localDest foundation.Hash, sender *StreamingTunnelSender, session *dataplane.RouterDestinationSession) error {
	if c == nil || localDest == (foundation.Hash{}) || sender == nil || session == nil {
		return nil
	}
	sub, err := session.SubscribeDirectControl(directPunchSubQueueCap)
	if err != nil {
		return err
	}
	destCtx, destCancel := context.WithCancel(c.coordCtx)
	entry := &directPunchDestEntry{
		localDest: localDest,
		sender:    sender,
		session:   session,
		sub:       sub,
		ctx:       destCtx,
		cancel:    destCancel,
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		destCancel()
		_ = sub.Close()
		return nil
	}
	if existing := c.destinations[localDest]; existing != nil {
		c.mu.Unlock()
		destCancel()
		_ = sub.Close()
		return nil
	}
	c.destinations[localDest] = entry
	startSessionLoop := !c.sessionLoopStarted
	if startSessionLoop {
		c.sessionLoopStarted = true
		c.wg.Add(1)
	}
	entry.wg.Add(1)
	c.wg.Add(1)
	c.mu.Unlock()

	if startSessionLoop {
		go c.sessionEventLoop()
	}
	go c.readDestinationLoop(entry)
	return nil
}

// UnregisterDestination detaches a PathDirectFirst destination and waits for
// its control subscription loop and all per-destination punch goroutines to stop.
//
// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) UnregisterDestination(localDest foundation.Hash) {
	if c == nil || localDest == (foundation.Hash{}) {
		return
	}
	c.mu.Lock()
	entry := c.destinations[localDest]
	delete(c.destinations, localDest)
	for key, offer := range c.activeOffers {
		if key.localDest == localDest {
			offer.finish()
			delete(c.activeOffers, key)
		}
	}
	c.removeResponderForLocalLocked(localDest)
	c.mu.Unlock()

	if entry != nil {
		entry.cancel()
		_ = entry.sub.Close()
		entry.wg.Wait()
	}
}

// CancelPeer cancels any active hole-punch offers, clears pending responder
// state, and cancels/waits for any in-flight route promotions targeting peer so
// a revoked peer cannot be punched or promoted after DisconnectPeer returns.
//
// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) CancelPeer(peer foundation.Hash) {
	if c == nil || peer == (foundation.Hash{}) {
		return
	}
	var offers []*directPunchOfferState
	var promotes []*directPunchPromoteOp
	c.mu.Lock()
	c.cancelSeq++
	if c.peerCancelSeq == nil {
		c.peerCancelSeq = make(map[foundation.Hash]uint64)
	}
	c.peerCancelSeq[peer] = c.cancelSeq
	if len(c.peerCancelSeq) > 1024 {
		c.prunePeerCancelSeqLocked()
	}
	for key, offer := range c.activeOffers {
		if offer != nil && offer.remoteGateway == peer {
			delete(c.activeOffers, key)
			offers = append(offers, offer)
		}
	}
	kept := c.pendingResponder[:0]
	for _, e := range c.pendingResponder {
		if e.peerRouter != peer {
			kept = append(kept, e)
		}
	}
	clear(c.pendingResponder[len(kept):])
	c.pendingResponder = kept
	c.pendingResponderCount.Store(int32(len(c.pendingResponder)))
	if ops := c.inFlightPromotes[peer]; len(ops) > 0 {
		promotes = append(promotes, ops...)
		for _, op := range ops {
			op.cancel()
		}
	}
	c.mu.Unlock()
	for _, offer := range offers {
		offer.finish()
	}
	for _, op := range promotes {
		<-op.done
	}
}

// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) currentCancelSeq() uint64 {
	c.mu.Lock()
	seq := c.cancelSeq
	c.mu.Unlock()
	return seq
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) isPeerCanceledLocked(peer foundation.Hash, sinceSeq uint64) bool {
	return c.peerCancelSeq[peer] > sinceSeq || c.prunedCancelSeq > sinceSeq
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) prunePeerCancelSeqLocked() {
	if c.cancelSeq <= 512 {
		return
	}
	cutoff := c.cancelSeq - 512
	for p, seq := range c.peerCancelSeq {
		if seq <= cutoff {
			c.prunedCancelSeq = max(c.prunedCancelSeq, seq)
			delete(c.peerCancelSeq, p)
		}
	}
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) beginPromoteOpLocked(parentCtx context.Context, peer foundation.Hash, sinceSeq uint64) *directPunchPromoteOp {
	if c.closed || parentCtx.Err() != nil || c.isPeerCanceledLocked(peer, sinceSeq) {
		return nil
	}
	if c.inFlightPromotes == nil {
		c.inFlightPromotes = make(map[foundation.Hash][]*directPunchPromoteOp)
	}
	ctx, cancel := context.WithCancel(parentCtx)
	op := &directPunchPromoteOp{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	c.inFlightPromotes[peer] = append(c.inFlightPromotes[peer], op)
	return op
}

// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) finishPromoteOp(peer foundation.Hash, op *directPunchPromoteOp) {
	if op == nil {
		return
	}
	op.cancel()
	c.mu.Lock()
	ops := c.inFlightPromotes[peer]
	for i, cur := range ops {
		if cur == op {
			last := len(ops) - 1
			ops[i] = ops[last]
			ops[last] = nil
			ops = ops[:last]
			break
		}
	}
	if len(ops) == 0 {
		delete(c.inFlightPromotes, peer)
	} else {
		c.inFlightPromotes[peer] = ops
	}
	c.mu.Unlock()
	close(op.done)
}

// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) promoteDirectRoute(parentCtx context.Context, sender *StreamingTunnelSender, remoteDest, peer foundation.Hash, sinceSeq uint64) error {
	c.mu.Lock()
	op := c.beginPromoteOpLocked(parentCtx, peer, sinceSeq)
	c.mu.Unlock()
	if op == nil {
		return context.Canceled
	}
	defer c.finishPromoteOp(peer, op)
	promoteCtx, promoteCancel := context.WithTimeout(op.ctx, directPunchTimeout)
	defer promoteCancel()
	return sender.PromoteDirectRoute(promoteCtx, remoteDest, peer)
}

// ResetCooldowns clears all per-destination punch and responder cooldowns
// (called on network topology changes such as Controller.NotifyNetworkChange).
//
// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) ResetCooldowns() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.cooldowns)
	clear(c.responderCooldowns)
	clear(c.directPromoteCooldowns)
	clear(c.responderRateRing[:])
	c.responderRateHead = 0
	c.mu.Unlock()
}

// Close cancels all pending hole-punch operations and closes every registered
// protocol-240 subscription. Call Wait() to join all worker goroutines before
// tearing down destinations and native transports.
//
// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		entries := make([]*directPunchDestEntry, 0, len(c.destinations))
		for _, entry := range c.destinations {
			entries = append(entries, entry)
		}
		clear(c.destinations)
		for _, offer := range c.activeOffers {
			offer.finish()
		}
		clear(c.activeOffers)
		clear(c.pendingResponder)
		c.pendingResponder = nil
		c.pendingResponderCount.Store(0)
		clear(c.cooldowns)
		clear(c.responderCooldowns)
		clear(c.directPromoteCooldowns)
		clear(c.peerCancelSeq)
		c.mu.Unlock()

		c.coordCancel()
		for _, entry := range entries {
			entry.cancel()
			_ = entry.sub.Close()
		}
	})
}

// Wait blocks until all DirectPunchCoordinator goroutines have exited.
func (c *DirectPunchCoordinator) Wait() {
	if c == nil {
		return
	}
	c.wg.Wait()
}

// NotifySessionEstablished is invoked outside transport locks whenever an
// authenticated VQUIC (or VTLS) session is installed. Inbound completions are
// forwarded via a non-blocking channel send so the transport thread never
// blocks or re-enters control-plane locks.
func (c *DirectPunchCoordinator) NotifySessionEstablished(peer foundation.Hash, inbound bool) {
	if c == nil || !inbound || peer == (foundation.Hash{}) || c.pendingResponderCount.Load() == 0 {
		return
	}
	select {
	case c.sessionEvents <- peer:
	default:
	}
}

// MaybeStartPunch triggers an asynchronous coordinated hole-punch or
// Public-to-NAT reverse-connect attempt for a newly established relayed
// PathDirectFirst stream.
//
// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) MaybeStartPunch(localDest, remoteDest foundation.Hash) {
	if c == nil || localDest == (foundation.Hash{}) || remoteDest == (foundation.Hash{}) || localDest == remoteDest {
		return
	}
	if c.vquic == nil {
		return
	}

	now := c.now()
	key := directPunchPairKey{localDest: localDest, remoteDest: remoteDest}

	// Fast pre-check under c.mu before calling localReachableVQUIC /
	// localEIMSnapshot so per-packet Protocol 241 triggers during cooldown or
	// active offers stay allocation-free and avoid vquic.mu contention.
	c.mu.Lock()
	if c.closed || c.destinations[localDest] == nil || c.activeOffers[key] != nil || len(c.activeOffers) >= directPunchMaxActiveOffers {
		c.mu.Unlock()
		return
	}
	if until, ok := c.cooldowns[key]; ok && now.Before(until) {
		c.mu.Unlock()
		return
	}
	if until, ok := c.responderCooldowns[key]; ok && now.Before(until) {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	pubAddr, pubRI, isReachable := c.localReachableVQUIC(0)
	var eimAddr netip.AddrPort
	hasEIM := false
	if !isReachable {
		if snap, ok := c.localEIMSnapshot(0); ok {
			eimAddr = snap.External
			hasEIM = true
		}
	}

	if !isReachable && !hasEIM {
		// Even when local NAT cannot initiate a punch (Incompatible/Unknown/
		// OutboundOnly/UDPBlocked), if a fresh direct transport session to
		// remote's Lease[0] gateway already exists (for instance opened by the
		// primary Happy Eyeballs leg), promote this destination directly.
		// Perform all sender/transport calls outside c.mu to keep lock order acyclic.
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		entry := c.destinations[localDest]
		if entry == nil || c.activeOffers[key] != nil || len(c.activeOffers) >= directPunchMaxActiveOffers {
			c.mu.Unlock()
			return
		}
		if until, ok := c.directPromoteCooldowns[key]; ok && now.Before(until) {
			c.mu.Unlock()
			return
		}
		startSeq := c.cancelSeq
		entry.wg.Add(1)
		c.wg.Add(1)
		c.mu.Unlock()

		gw, ok := entry.sender.CachedLease0Gateway(remoteDest)
		if !ok || gw == c.localRouter || !c.hasFreshDirectSession(gw) {
			c.mu.Lock()
			if !c.closed {
				c.setCooldownLocked(c.directPromoteCooldowns, key, now.Add(15*time.Second), now)
			}
			c.mu.Unlock()
			entry.wg.Done()
			c.wg.Done()
			return
		}

		c.mu.Lock()
		if c.closed || c.destinations[localDest] != entry || c.activeOffers[key] != nil || len(c.activeOffers) >= directPunchMaxActiveOffers || c.isPeerCanceledLocked(gw, startSeq) {
			c.mu.Unlock()
			entry.wg.Done()
			c.wg.Done()
			return
		}
		offerCtx, offerCancel := context.WithCancel(entry.ctx)
		offer := &directPunchOfferState{
			state:          punchStateDialing,
			remoteGateway:  gw,
			startedAt:      now,
			startCancelSeq: startSeq,
			ctx:            offerCtx,
			cancel:         offerCancel,
			done:           make(chan struct{}),
		}
		c.activeOffers[key] = offer
		c.mu.Unlock()

		go func() {
			defer entry.wg.Done()
			defer c.wg.Done()
			if c.vquic != nil {
				c.vquic.EnableNATKeepalive(gw)
			}
			promoteErr := c.promoteDirectRoute(offer.ctx, entry.sender, remoteDest, gw, offer.startCancelSeq)
			c.clearOfferIfMatch(key, offer, promoteErr != nil)
		}()
		return
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	entry := c.destinations[localDest]
	if entry == nil {
		c.mu.Unlock()
		return
	}
	if until, ok := c.cooldowns[key]; ok && now.Before(until) {
		c.mu.Unlock()
		return
	}
	if until, ok := c.responderCooldowns[key]; ok && now.Before(until) {
		c.mu.Unlock()
		return
	}
	if c.activeOffers[key] != nil || len(c.activeOffers) >= directPunchMaxActiveOffers {
		c.mu.Unlock()
		return
	}
	offerCtx, offerCancel := context.WithCancel(entry.ctx)
	offer := &directPunchOfferState{
		state:           punchStateOfferSent,
		startedAt:       now,
		startCancelSeq:  c.cancelSeq,
		senderReachable: isReachable,
		ctx:             offerCtx,
		cancel:          offerCancel,
		done:            make(chan struct{}),
	}
	c.activeOffers[key] = offer
	entry.wg.Add(1)
	c.wg.Add(1)
	c.mu.Unlock()

	extAddr := eimAddr
	var riBytes []byte
	if isReachable {
		extAddr = pubAddr
		riBytes = pubRI
	}
	go c.runOffer(entry, remoteDest, key, offer, isReachable, extAddr, riBytes)
}

func (c *DirectPunchCoordinator) runOffer(
	entry *directPunchDestEntry,
	remoteDest foundation.Hash,
	key directPunchPairKey,
	offer *directPunchOfferState,
	isReachable bool,
	extAddr netip.AddrPort,
	riBytes []byte,
) {
	defer entry.wg.Done()
	defer c.wg.Done()

	ctx := offer.ctx
	if ctx == nil {
		ctx = entry.ctx
	}
	if ctx.Err() != nil {
		c.clearOfferIfMatch(key, offer, false)
		return
	}
	resolveCtx, resolveCancel := context.WithTimeout(ctx, directPunchLookupTimeout)
	remoteGateway, err := entry.sender.ResolveLease0Gateway(resolveCtx, remoteDest)
	resolveCancel()
	if err != nil || remoteGateway == (foundation.Hash{}) || remoteGateway == c.localRouter {
		c.clearOfferIfMatch(key, offer, false)
		return
	}

	// If a fresh direct transport session to remoteGateway is already alive
	// (e.g. established concurrently by a Happy Eyeballs leg or another
	// destination), promote our side immediately. When local is Reachable,
	// also send a single SenderReachable offer over a relayed tunnel so a
	// firewalled/Incompatible peer whose relayed leg won also promotes.
	if c.hasFreshDirectSession(remoteGateway) {
		c.mu.Lock()
		canceled := c.isPeerCanceledLocked(remoteGateway, offer.startCancelSeq)
		stillActive := !c.closed && c.activeOffers[key] == offer && offer.state == punchStateOfferSent && !canceled
		if stillActive {
			offer.remoteGateway = remoteGateway
		} else if c.activeOffers[key] == offer {
			delete(c.activeOffers, key)
			offer.finish()
		}
		c.mu.Unlock()
		if !stillActive {
			return
		}
		if c.vquic != nil {
			c.vquic.EnableNATKeepalive(remoteGateway)
		}
		promoteErr := c.promoteDirectRoute(ctx, entry.sender, remoteDest, remoteGateway, offer.startCancelSeq)
		if isReachable && promoteErr == nil && ctx.Err() == nil {
			if wire, ok := marshalDirectPunchMessage(directPunchWireMessage{
				msgType:    directPunchMsgOffer,
				flags:      directPunchFlagSenderReachable,
				extAddr:    extAddr,
				routerInfo: riBytes,
			}); ok {
				sendCtx, sendCancel := context.WithTimeout(ctx, directPunchTimeout)
				_ = entry.sender.SendRelayed(sendCtx, dataplane.StreamingTunnelDelivery{
					From:     entry.localDest,
					To:       remoteDest,
					Protocol: dataplane.StreamingTunnelProtocolDirectControl,
					Payload:  wire,
				})
				sendCancel()
			}
		}
		c.clearOfferIfMatch(key, offer, false)
		if promoteErr == nil && c.logger != nil {
			c.logger.Debug("promoted existing direct session without punch", "peer", foundation.EncodeI2PBase64(remoteGateway[:]))
		}
		return
	}

	now := c.now()
	var respEntry *directPunchResponderEntry
	c.mu.Lock()
	if c.closed || c.activeOffers[key] != offer || offer.state != punchStateOfferSent || c.isPeerCanceledLocked(remoteGateway, offer.startCancelSeq) {
		if c.activeOffers[key] == offer {
			delete(c.activeOffers, key)
			offer.finish()
		}
		c.mu.Unlock()
		return
	}
	offer.remoteGateway = remoteGateway
	offer.sentOffer = true
	if isReachable {
		respEntry = &directPunchResponderEntry{
			peerRouter:     remoteGateway,
			localDest:      entry.localDest,
			remoteDest:     remoteDest,
			offerKey:       key,
			startedAt:      offer.startedAt,
			expiresAt:      now.Add(directPunchResponderTTL),
			startCancelSeq: offer.startCancelSeq,
			countSuccess:   true,
		}
		c.addPendingResponderLocked(respEntry, now)
	}
	c.mu.Unlock()

	var flags uint8
	if isReachable {
		flags |= directPunchFlagSenderReachable
	}
	wire, ok := marshalDirectPunchMessage(directPunchWireMessage{
		msgType:    directPunchMsgOffer,
		flags:      flags,
		extAddr:    extAddr,
		routerInfo: riBytes,
	})
	if !ok {
		c.cleanupOfferWithResponder(key, offer, respEntry, false)
		return
	}

	if c.metrics != nil {
		c.metrics.IncTransportVQUICDirectPunchAttempts()
	}

	sendCtx, sendCancel := context.WithTimeout(ctx, directPunchTimeout)
	sendErr := entry.sender.SendRelayed(sendCtx, dataplane.StreamingTunnelDelivery{
		From:     entry.localDest,
		To:       remoteDest,
		Protocol: dataplane.StreamingTunnelProtocolDirectControl,
		Payload:  wire,
	})
	sendCancel()
	if sendErr != nil {
		c.cleanupOfferWithResponder(key, offer, respEntry, true)
		if c.metrics != nil {
			c.metrics.IncTransportVQUICDirectPunchFailures()
		}
		return
	}

	waitDur := directPunchTimeout
	if isReachable {
		waitDur = directPunchReverseTimeout
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-offer.done:
		return
	case <-ctx.Done():
		c.cleanupOfferWithResponder(key, offer, respEntry, false)
		return
	case <-timer.C:
		timedOut := c.expireOfferIfStillSent(key, offer, respEntry)
		if timedOut {
			if c.metrics != nil {
				c.metrics.IncTransportVQUICDirectPunchFailures()
			}
			if c.logger != nil {
				c.logger.Debug("direct punch offer timed out", "peer", foundation.EncodeI2PBase64(remoteGateway[:]), "reachable", isReachable)
			}
		}
	}
}

func (c *DirectPunchCoordinator) readDestinationLoop(entry *directPunchDestEntry) {
	defer entry.wg.Done()
	defer c.wg.Done()
	for {
		msg, err := entry.sub.Receive(entry.ctx)
		if err != nil {
			return
		}
		c.handleInboundControl(entry, msg)
		msg.Release()
	}
}

func (c *DirectPunchCoordinator) handleInboundControl(entry *directPunchDestEntry, msg *destination.ReceivedMessage) {
	if msg == nil || msg.Delivery.From == (foundation.Hash{}) || msg.Delivery.From == entry.localDest || c.vquic == nil {
		return
	}
	wireMsg, ok := parseDirectPunchMessage(msg.Delivery.Payload)
	if !ok {
		return
	}
	if !c.vquic.AllowsPeerAddrPort(wireMsg.extAddr) {
		return
	}
	switch wireMsg.msgType {
	case directPunchMsgOffer:
		// Dispatch Offer handling off readDestinationLoop onto a bounded worker
		// slot so slow LeaseSet2 lookups or relayed sends never HoL-block Accept
		// messages or other peers' Offers on the same destination.
		ownedMsg := wireMsg
		if len(wireMsg.routerInfo) > 0 {
			ownedMsg.routerInfo = bytes.Clone(wireMsg.routerInfo)
		}
		select {
		case c.responderSem <- struct{}{}:
		default:
			return
		}
		c.mu.Lock()
		if c.closed || c.destinations[entry.localDest] != entry {
			c.mu.Unlock()
			<-c.responderSem
			return
		}
		entry.wg.Add(1)
		c.wg.Add(1)
		c.mu.Unlock()
		remoteDest := msg.Delivery.From
		go func() {
			defer entry.wg.Done()
			defer c.wg.Done()
			defer func() { <-c.responderSem }()
			c.handleOffer(entry, remoteDest, ownedMsg)
		}()
	case directPunchMsgAccept:
		c.handleAccept(entry, msg.Delivery.From, wireMsg)
	}
}

func (c *DirectPunchCoordinator) handleOffer(entry *directPunchDestEntry, remoteDest foundation.Hash, offerMsg directPunchWireMessage) {
	ctx := entry.ctx
	if ctx.Err() != nil {
		return
	}
	startSeq := c.currentCancelSeq()
	lookupCtx, lookupCancel := context.WithTimeout(ctx, directPunchLookupTimeout)
	remoteGateway, err := entry.sender.ResolveLease0Gateway(lookupCtx, remoteDest)
	lookupCancel()
	if err != nil || remoteGateway == (foundation.Hash{}) || remoteGateway == c.localRouter {
		return
	}

	key := directPunchPairKey{localDest: entry.localDest, remoteDest: remoteDest}
	senderReachable := offerMsg.flags&directPunchFlagSenderReachable != 0

	if senderReachable {
		c.handleReverseConnectOffer(entry, remoteDest, remoteGateway, key, offerMsg, startSeq)
		return
	}

	// Non-reachable offer: ignore late glare offers when a direct VQUIC
	// session from the peer's exact endpoint was just established.
	if c.vquic.HasFreshSessionFrom(remoteGateway, offerMsg.extAddr, 2*time.Second) {
		return
	}

	// Non-reachable offer: check if local router is publicly reachable on the
	// matching IP family (NAT-to-Public), otherwise require matching EIM NAT.
	now := c.now()
	if pubAddr, pubRI, isReachable := c.localReachableVQUIC(offerMsg.family); isReachable {
		c.handleNATToPublicOffer(entry, remoteDest, remoteGateway, key, pubAddr, pubRI, now, startSeq)
		return
	}

	snap, hasEIM := c.localEIMSnapshot(offerMsg.family)
	if !hasEIM {
		return
	}

	c.mu.Lock()
	if c.closed || c.destinations[entry.localDest] != entry || c.isPeerCanceledLocked(remoteGateway, startSeq) {
		c.mu.Unlock()
		return
	}
	if existing := c.activeOffers[key]; existing != nil {
		if existing.state == punchStateDialing {
			c.mu.Unlock()
			return
		}
		// Glare Precedence 2 (both firewalled): lower router hash remains
		// Initiator and ignores the higher hash's offer only if it has
		// actually committed to sending an Offer (not still resolving or
		// fast-promoting a stale pre-handover session).
		if existing.sentOffer && bytes.Compare(c.localRouter[:], remoteGateway[:]) < 0 {
			c.mu.Unlock()
			return
		}
		existing.finish()
		delete(c.activeOffers, key)
	}
	if until, ok := c.responderCooldowns[key]; ok && now.Before(until) {
		c.mu.Unlock()
		return
	}
	c.pruneExpiredRespondersLocked(now)
	if len(c.pendingResponder) >= directPunchMaxResponderSlots || c.countPendingResponderForPeerLocked(remoteGateway) >= directPunchMaxResponderPerPeer {
		c.mu.Unlock()
		return
	}
	if !c.allowResponderRateLocked(now) {
		c.mu.Unlock()
		return
	}
	op := c.beginPromoteOpLocked(entry.ctx, remoteGateway, startSeq)
	if op == nil {
		c.mu.Unlock()
		return
	}
	respEntry := &directPunchResponderEntry{
		peerRouter:     remoteGateway,
		localDest:      entry.localDest,
		remoteDest:     remoteDest,
		startedAt:      now,
		expiresAt:      now.Add(directPunchResponderTTL),
		startCancelSeq: startSeq,
	}
	c.addPendingResponderLocked(respEntry, now)
	c.setCooldownLocked(c.responderCooldowns, key, now.Add(directPunchCooldown), now)
	c.mu.Unlock()
	defer c.finishPromoteOp(remoteGateway, op)

	rollback := func() {
		c.rollbackResponder(respEntry, key)
	}

	if op.ctx.Err() != nil {
		rollback()
		return
	}
	if err := c.vquic.SendPinholeForPeer(remoteGateway, offerMsg.extAddr); err != nil {
		rollback()
		return
	}
	if c.localInfo == nil {
		rollback()
		return
	}
	localRI := c.localInfo.Snapshot().Bytes()
	if len(localRI) == 0 || len(localRI) > directPunchMaxRouterInfoLen {
		rollback()
		return
	}
	acceptWire, ok := marshalDirectPunchMessage(directPunchWireMessage{
		msgType:    directPunchMsgAccept,
		flags:      0,
		extAddr:    snap.External,
		routerInfo: localRI,
	})
	if !ok {
		rollback()
		return
	}
	sendCtx, sendCancel := context.WithTimeout(op.ctx, directPunchTimeout)
	sendErr := entry.sender.SendRelayed(sendCtx, dataplane.StreamingTunnelDelivery{
		From:     entry.localDest,
		To:       remoteDest,
		Protocol: dataplane.StreamingTunnelProtocolDirectControl,
		Payload:  acceptWire,
	})
	sendCancel()
	if sendErr != nil {
		rollback()
	}
}

func (c *DirectPunchCoordinator) handleNATToPublicOffer(
	entry *directPunchDestEntry,
	remoteDest foundation.Hash,
	remoteGateway foundation.Hash,
	key directPunchPairKey,
	pubAddr netip.AddrPort,
	pubRI []byte,
	now time.Time,
	startSeq uint64,
) {
	c.mu.Lock()
	if c.closed || c.destinations[entry.localDest] != entry || c.isPeerCanceledLocked(remoteGateway, startSeq) {
		c.mu.Unlock()
		return
	}
	if existing := c.activeOffers[key]; existing != nil {
		if existing.state == punchStateDialing {
			c.mu.Unlock()
			return
		}
		// Glare Precedence 1: we already sent Offer(SenderReachable) with our
		// public address and RouterInfo, and registered pendingResponder; let
		// the firewalled peer reverse-connect rather than racing.
		if existing.senderReachable && existing.sentOffer {
			c.mu.Unlock()
			return
		}
		if existing.state == punchStateOfferSent {
			existing.finish()
			delete(c.activeOffers, key)
		}
	}
	if until, ok := c.responderCooldowns[key]; ok && now.Before(until) {
		c.mu.Unlock()
		return
	}
	c.pruneExpiredRespondersLocked(now)
	if len(c.pendingResponder) >= directPunchMaxResponderSlots || c.countPendingResponderForPeerLocked(remoteGateway) >= directPunchMaxResponderPerPeer {
		c.mu.Unlock()
		return
	}
	// If we already have a pendingResponder from our own Reverse-Connect offer,
	// reuse it rather than duplicating; otherwise install one now.
	var respEntry *directPunchResponderEntry
	hasExisting := false
	for _, e := range c.pendingResponder {
		if e.peerRouter == remoteGateway && e.localDest == entry.localDest && e.remoteDest == remoteDest {
			e.expiresAt = now.Add(directPunchResponderTTL)
			hasExisting = true
			break
		}
	}
	op := c.beginPromoteOpLocked(entry.ctx, remoteGateway, startSeq)
	if op == nil {
		c.mu.Unlock()
		return
	}
	if !hasExisting {
		respEntry = &directPunchResponderEntry{
			peerRouter:     remoteGateway,
			localDest:      entry.localDest,
			remoteDest:     remoteDest,
			startedAt:      now,
			expiresAt:      now.Add(directPunchResponderTTL),
			startCancelSeq: startSeq,
		}
		c.addPendingResponderLocked(respEntry, now)
	}
	c.setCooldownLocked(c.responderCooldowns, key, now.Add(directPunchCooldown), now)
	c.mu.Unlock()
	defer c.finishPromoteOp(remoteGateway, op)

	acceptWire, ok := marshalDirectPunchMessage(directPunchWireMessage{
		msgType:    directPunchMsgAccept,
		flags:      directPunchFlagSenderReachable,
		extAddr:    pubAddr,
		routerInfo: pubRI,
	})
	if !ok {
		c.rollbackResponder(respEntry, key)
		return
	}
	sendCtx, sendCancel := context.WithTimeout(op.ctx, directPunchTimeout)
	sendErr := entry.sender.SendRelayed(sendCtx, dataplane.StreamingTunnelDelivery{
		From:     entry.localDest,
		To:       remoteDest,
		Protocol: dataplane.StreamingTunnelProtocolDirectControl,
		Payload:  acceptWire,
	})
	sendCancel()
	if sendErr != nil {
		c.rollbackResponder(respEntry, key)
	}
}

func (c *DirectPunchCoordinator) handleReverseConnectOffer(
	entry *directPunchDestEntry,
	remoteDest foundation.Hash,
	remoteGateway foundation.Hash,
	key directPunchPairKey,
	offerMsg directPunchWireMessage,
	startSeq uint64,
) {
	if c.ensureSession == nil || len(offerMsg.routerInfo) == 0 {
		return
	}
	ri, ok := c.verifyPeerRouterInfo(offerMsg.routerInfo, remoteGateway)
	if !ok {
		return
	}
	advertisesExt := routerInfoAdvertisesVQUICAddr(ri, offerMsg.extAddr)

	now := c.now()
	c.mu.Lock()
	if c.closed || c.destinations[entry.localDest] != entry || c.isPeerCanceledLocked(remoteGateway, startSeq) {
		c.mu.Unlock()
		return
	}
	if existing := c.activeOffers[key]; existing != nil {
		if existing.state == punchStateDialing {
			c.mu.Unlock()
			return
		}
		// Glare Precedence 1: if local is also Reachable, tie-break by hash;
		// if local is Firewalled, always yield to the Reachable Offerer.
		if existing.senderReachable && existing.sentOffer && bytes.Compare(c.localRouter[:], remoteGateway[:]) < 0 {
			c.mu.Unlock()
			return
		}
		existing.finish()
		delete(c.activeOffers, key)
		c.removeResponderForOfferKeyLocked(key)
	} else {
		if until, ok := c.cooldowns[key]; ok && now.Before(until) {
			c.mu.Unlock()
			return
		}
		if len(c.activeOffers) >= directPunchMaxActiveOffers {
			c.mu.Unlock()
			return
		}
	}
	dialCtxBase, dialCancelBase := context.WithCancel(entry.ctx)
	dialState := &directPunchOfferState{
		state:          punchStateDialing,
		remoteGateway:  remoteGateway,
		startedAt:      now,
		startCancelSeq: startSeq,
		ctx:            dialCtxBase,
		cancel:         dialCancelBase,
		done:           make(chan struct{}),
	}
	c.activeOffers[key] = dialState
	entry.wg.Add(1)
	c.wg.Add(1)
	c.mu.Unlock()

	if c.database != nil {
		_ = c.database.AdmitRouterInfo(ri, false, uint64(now.UnixMilli()))
	}

	go func() {
		defer entry.wg.Done()
		defer c.wg.Done()
		if c.metrics != nil {
			c.metrics.IncTransportVQUICDirectPunchAttempts()
		}
		dialCtx, dialCancel := context.WithTimeout(dialState.ctx, directPunchReverseTimeout)
		var dialErr error
		if c.vquic != nil && c.vquic.HasSession(remoteGateway) {
			if !c.vquic.HasFreshSession(remoteGateway, directPunchFreshnessWindow) {
				// Existing VQUIC session is stale past the 25s NAT freshness window;
				// re-establish a fresh authenticated session before promoting so we
				// never blackhole traffic onto an expired NAT mapping.
				if advertisesExt {
					dialErr = c.vquic.DialPunched(dialCtx, dataplane.RouterVQUICPunchDialRequest{
						Peer:       remoteGateway,
						RouterInfo: ri,
						RemoteAddr: offerMsg.extAddr,
					})
				} else {
					dialErr = c.ensureSession(dialCtx, remoteGateway)
				}
			}
		} else {
			dialErr = c.ensureSession(dialCtx, remoteGateway)
		}
		dialCancel()
		if dialErr != nil {
			canceled := dialState.ctx.Err() != nil
			c.clearOfferIfMatch(key, dialState, !canceled)
			if !canceled && c.metrics != nil {
				c.metrics.IncTransportVQUICDirectPunchFailures()
			}
			return
		}
		if c.vquic != nil {
			c.vquic.EnableNATKeepalive(remoteGateway)
		}
		promoteErr := c.promoteDirectRoute(dialState.ctx, entry.sender, remoteDest, remoteGateway, dialState.startCancelSeq)
		canceled := dialState.ctx.Err() != nil
		c.clearOfferIfMatch(key, dialState, promoteErr != nil && !canceled)
		if promoteErr != nil {
			if !canceled && c.metrics != nil {
				c.metrics.IncTransportVQUICDirectPunchFailures()
			}
			return
		}
		if c.metrics != nil {
			dur := max(c.now().Sub(dialState.startedAt).Microseconds(), 1)
			c.metrics.IncTransportVQUICDirectPunchSuccess(uint64(dur))
		}
	}()
}

func (c *DirectPunchCoordinator) handleAccept(entry *directPunchDestEntry, remoteDest foundation.Hash, acceptMsg directPunchWireMessage) {
	if len(acceptMsg.routerInfo) == 0 {
		return
	}
	key := directPunchPairKey{localDest: entry.localDest, remoteDest: remoteDest}

	c.mu.Lock()
	if c.closed || c.destinations[entry.localDest] != entry {
		c.mu.Unlock()
		return
	}
	offer := c.activeOffers[key]
	if offer == nil || offer.state != punchStateOfferSent || offer.remoteGateway == (foundation.Hash{}) {
		c.mu.Unlock()
		return
	}
	remoteGateway := offer.remoteGateway
	startedAt := offer.startedAt
	startSeq := offer.startCancelSeq
	if c.isPeerCanceledLocked(remoteGateway, startSeq) {
		delete(c.activeOffers, key)
		offer.finish()
		c.mu.Unlock()
		return
	}
	// Create a fresh dial context parented to entry.ctx before calling
	// offer.finish() (which cancels the offer-wait phase).
	dialCtxBase, dialCancelBase := context.WithCancel(entry.ctx)
	dialOffer := &directPunchOfferState{
		state:          punchStateDialing,
		remoteGateway:  remoteGateway,
		startedAt:      startedAt,
		startCancelSeq: startSeq,
		ctx:            dialCtxBase,
		cancel:         dialCancelBase,
		done:           make(chan struct{}),
	}
	c.activeOffers[key] = dialOffer
	offer.finish()
	entry.wg.Add(1)
	c.wg.Add(1)
	c.mu.Unlock()

	ri, ok := c.verifyPeerRouterInfo(acceptMsg.routerInfo, remoteGateway)
	if !ok {
		c.clearOfferIfMatch(key, dialOffer, true)
		if c.metrics != nil {
			c.metrics.IncTransportVQUICDirectPunchFailures()
		}
		entry.wg.Done()
		c.wg.Done()
		return
	}
	if acceptMsg.flags&directPunchFlagSenderReachable != 0 {
		// For NAT-to-Public Accepts claiming reachability, require the claimed
		// target address to match an advertised VQUIC endpoint in the signed RI.
		if !routerInfoAdvertisesVQUICAddr(ri, acceptMsg.extAddr) {
			c.clearOfferIfMatch(key, dialOffer, true)
			if c.metrics != nil {
				c.metrics.IncTransportVQUICDirectPunchFailures()
			}
			entry.wg.Done()
			c.wg.Done()
			return
		}
		if c.database != nil {
			_ = c.database.AdmitRouterInfo(ri, false, uint64(c.now().UnixMilli()))
		}
	}

	go func() {
		defer entry.wg.Done()
		defer c.wg.Done()
		dialCtx, dialCancel := context.WithTimeout(dialOffer.ctx, directPunchTimeout)
		dialErr := c.vquic.DialPunched(dialCtx, dataplane.RouterVQUICPunchDialRequest{
			Peer:       remoteGateway,
			RouterInfo: ri,
			RemoteAddr: acceptMsg.extAddr,
		})
		dialCancel()
		if dialErr != nil {
			canceled := dialOffer.ctx.Err() != nil
			c.clearOfferIfMatch(key, dialOffer, !canceled)
			if !canceled && c.metrics != nil {
				c.metrics.IncTransportVQUICDirectPunchFailures()
			}
			return
		}
		promoteErr := c.promoteDirectRoute(dialOffer.ctx, entry.sender, remoteDest, remoteGateway, dialOffer.startCancelSeq)
		canceled := dialOffer.ctx.Err() != nil
		c.clearOfferIfMatch(key, dialOffer, promoteErr != nil && !canceled)
		if promoteErr != nil {
			if !canceled && c.metrics != nil {
				c.metrics.IncTransportVQUICDirectPunchFailures()
			}
			return
		}
		if c.metrics != nil {
			dur := max(c.now().Sub(startedAt).Microseconds(), 1)
			c.metrics.IncTransportVQUICDirectPunchSuccess(uint64(dur))
		}
	}()
}

func (c *DirectPunchCoordinator) sessionEventLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.coordCtx.Done():
			return
		case peer := <-c.sessionEvents:
			c.handleEstablishedInboundPeer(peer)
		}
	}
}

func (c *DirectPunchCoordinator) handleEstablishedInboundPeer(peer foundation.Hash) {
	type promotionJob struct {
		entry        *directPunchDestEntry
		op           *directPunchPromoteOp
		remoteDest   foundation.Hash
		startedAt    time.Time
		countSuccess bool
	}
	now := c.now()
	var jobs []promotionJob

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.pruneExpiredRespondersLocked(now)
	kept := c.pendingResponder[:0]
	for _, resp := range c.pendingResponder {
		if resp.peerRouter != peer {
			kept = append(kept, resp)
			continue
		}
		if resp.offerKey != (directPunchPairKey{}) {
			if offer := c.activeOffers[resp.offerKey]; offer != nil {
				offer.finish()
				delete(c.activeOffers, resp.offerKey)
			}
		}
		delete(c.responderCooldowns, directPunchPairKey{localDest: resp.localDest, remoteDest: resp.remoteDest})
		entry := c.destinations[resp.localDest]
		if entry == nil {
			continue
		}
		op := c.beginPromoteOpLocked(entry.ctx, peer, resp.startCancelSeq)
		if op == nil {
			continue
		}
		entry.wg.Add(1)
		c.wg.Add(1)
		jobs = append(jobs, promotionJob{
			entry:        entry,
			op:           op,
			remoteDest:   resp.remoteDest,
			startedAt:    resp.startedAt,
			countSuccess: resp.countSuccess,
		})
	}
	clear(c.pendingResponder[len(kept):])
	c.pendingResponder = kept
	c.pendingResponderCount.Store(int32(len(c.pendingResponder)))
	c.mu.Unlock()

	if len(jobs) == 0 {
		return
	}
	if c.vquic != nil {
		c.vquic.EnableNATKeepalive(peer)
	}
	for _, job := range jobs {
		promoteCtx, promoteCancel := context.WithTimeout(job.op.ctx, directPunchTimeout)
		promoteErr := job.entry.sender.PromoteDirectRoute(promoteCtx, job.remoteDest, peer)
		promoteCancel()
		canceled := job.op.ctx.Err() != nil
		c.finishPromoteOp(peer, job.op)
		if job.countSuccess && c.metrics != nil {
			if promoteErr == nil {
				dur := max(c.now().Sub(job.startedAt).Microseconds(), 1)
				c.metrics.IncTransportVQUICDirectPunchSuccess(uint64(dur))
			} else if !canceled {
				c.metrics.IncTransportVQUICDirectPunchFailures()
			}
		}
		job.entry.wg.Done()
		c.wg.Done()
	}
}

func (c *DirectPunchCoordinator) hasFreshDirectSession(peer foundation.Hash) bool {
	if c.vquic != nil && c.vquic.HasSession(peer) {
		return c.vquic.HasFreshSession(peer, directPunchFreshnessWindow)
	}
	return c.hasSession != nil && c.hasSession(peer)
}

func (c *DirectPunchCoordinator) localEIMSnapshot(wantFamily uint8) (dataplane.RouterVQUICNATSnapshot, bool) {
	if c.vquic == nil {
		return dataplane.RouterVQUICNATSnapshot{}, false
	}
	checkFamily := func(ipv6 bool) (dataplane.RouterVQUICNATSnapshot, bool) {
		snap := c.vquic.NATSnapshotForFamily(ipv6)
		if snap.Kind == dataplane.RouterVQUICNATMappingEIM &&
			snap.External.IsValid() &&
			snap.External.Port() != 0 &&
			c.vquic.AllowsPeerAddress(snap.External.Addr()) {
			return snap, true
		}
		return dataplane.RouterVQUICNATSnapshot{}, false
	}
	switch wantFamily {
	case 4:
		return checkFamily(false)
	case 6:
		return checkFamily(true)
	default:
		if snap, ok := checkFamily(false); ok {
			return snap, true
		}
		return checkFamily(true)
	}
}

func (c *DirectPunchCoordinator) localReachableVQUIC(wantFamily uint8) (netip.AddrPort, []byte, bool) {
	if c.localInfo == nil || c.vquic == nil {
		return netip.AddrPort{}, nil, false
	}
	if c.localInfo.Reachability() == ReachabilityFirewalled {
		return netip.AddrPort{}, nil, false
	}
	info := c.localInfo.Snapshot()
	raw := info.Bytes()
	if len(raw) == 0 || len(raw) > directPunchMaxRouterInfoLen {
		return netip.AddrPort{}, nil, false
	}
	var fallback netip.AddrPort
	addresses := info.Addresses()
	for {
		addr, ok, err := addresses.Next()
		if err != nil || !ok {
			break
		}
		if !bytes.Equal(addr.TransportStyle, []byte("VQUIC")) {
			continue
		}
		ap, valid := parsePublishedVQUICAddrPort(addr.Options)
		if !valid || !c.vquic.AllowsPeerAddress(ap.Addr()) {
			continue
		}
		is6 := ap.Addr().Is6()
		switch wantFamily {
		case 4:
			if !is6 {
				return ap, raw, true
			}
		case 6:
			if is6 {
				return ap, raw, true
			}
		default:
			if !is6 {
				return ap, raw, true
			}
			if !fallback.IsValid() {
				fallback = ap
			}
		}
	}
	if wantFamily == 0 && fallback.IsValid() {
		return fallback, raw, true
	}
	return netip.AddrPort{}, nil, false
}

func routerInfoAdvertisesVQUICAddr(info foundation.NetworkDatabaseRouterInfo, target netip.AddrPort) bool {
	if !target.IsValid() || target.Port() == 0 {
		return false
	}
	normTarget := netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	addresses := info.Addresses()
	for {
		addr, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		if !bytes.Equal(addr.TransportStyle, []byte("VQUIC")) {
			continue
		}
		ap, valid := parsePublishedVQUICAddrPort(addr.Options)
		if valid && ap == normTarget {
			return true
		}
	}
}

func parsePublishedVQUICAddrPort(mapping foundation.Mapping) (netip.AddrPort, bool) {
	var host, port string
	var pk, version []byte
	it := mapping.Iterator()
	for {
		k, v, ok, err := it.Next()
		if err != nil || !ok {
			break
		}
		switch string(k) {
		case "host":
			host = string(v)
		case "port":
			port = string(v)
		case "pk":
			pk = v
		case "v":
			version = v
		}
	}
	if host == "" || port == "" || len(pk) == 0 || !veilVersionHasV2(version) {
		return netip.AddrPort{}, false
	}
	if decoded, err := foundation.DecodeI2PBase64(pk); err != nil || len(decoded) != 32 {
		return netip.AddrPort{}, false
	}
	ip, ipErr := netip.ParseAddr(host)
	portNum, portErr := strconv.ParseUint(port, 10, 16)
	if ipErr != nil || portErr != nil || !ip.IsValid() || portNum == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(portNum)), true
}

func veilVersionHasV2(raw []byte) bool {
	for len(raw) > 0 {
		token := raw
		if comma := bytes.IndexByte(raw, ','); comma >= 0 {
			token = raw[:comma]
			raw = raw[comma+1:]
		} else {
			raw = nil
		}
		if bytes.Equal(bytes.TrimSpace(token), []byte("2")) {
			return true
		}
	}
	return false
}

func (c *DirectPunchCoordinator) verifyPeerRouterInfo(raw []byte, expectedGateway foundation.Hash) (foundation.NetworkDatabaseRouterInfo, bool) {
	// Clone raw before parsing because RouterInfo is a zero-copy view and
	// callers release/wipe the ReceivedMessage payload buffer once
	// handleInboundControl returns while async dials retain RouterInfo.
	owned := bytes.Clone(raw)
	ri, err := foundation.NetworkDatabaseParseRouterInfo(owned)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, false
	}
	valid, err := ri.Verify()
	if err != nil || !valid {
		return foundation.NetworkDatabaseRouterInfo{}, false
	}
	if ri.Hash() != expectedGateway || !directPunchRouterInfoMatchesNetwork(ri, c.networkID) {
		return foundation.NetworkDatabaseRouterInfo{}, false
	}
	return ri, true
}

func directPunchRouterInfoMatchesNetwork(info foundation.NetworkDatabaseRouterInfo, networkID uint8) bool {
	iterator := info.Options.Iterator()
	for {
		key, value, ok, err := iterator.Next()
		if err != nil || !ok {
			return false
		}
		if string(key) == "netId" {
			id, err := strconv.ParseUint(string(value), 10, 8)
			return err == nil && uint8(id) == networkID
		}
	}
}

// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) clearOfferIfMatch(key directPunchPairKey, offer *directPunchOfferState, recordCooldown bool) {
	now := c.now()
	c.mu.Lock()
	if c.activeOffers[key] == offer {
		delete(c.activeOffers, key)
	}
	if recordCooldown && !c.closed {
		c.setCooldownLocked(c.cooldowns, key, now.Add(directPunchCooldown), now)
	}
	c.mu.Unlock()
	offer.finish()
}

// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) cleanupOfferWithResponder(key directPunchPairKey, offer *directPunchOfferState, resp *directPunchResponderEntry, recordCooldown bool) {
	now := c.now()
	c.mu.Lock()
	if c.activeOffers[key] == offer {
		delete(c.activeOffers, key)
	}
	if resp != nil {
		c.removePendingResponderLocked(resp)
	}
	if recordCooldown && !c.closed {
		c.setCooldownLocked(c.cooldowns, key, now.Add(directPunchCooldown), now)
	}
	c.mu.Unlock()
	offer.finish()
}

// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) expireOfferIfStillSent(key directPunchPairKey, offer *directPunchOfferState, resp *directPunchResponderEntry) bool {
	now := c.now()
	c.mu.Lock()
	if c.closed || c.activeOffers[key] != offer || offer.state != punchStateOfferSent {
		c.mu.Unlock()
		return false
	}
	delete(c.activeOffers, key)
	if resp != nil {
		c.removePendingResponderLocked(resp)
	}
	c.setCooldownLocked(c.cooldowns, key, now.Add(directPunchCooldown), now)
	c.mu.Unlock()
	offer.finish()
	return true
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) countPendingResponderForPeerLocked(peer foundation.Hash) int {
	n := 0
	for _, e := range c.pendingResponder {
		if e.peerRouter == peer {
			n++
		}
	}
	return n
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) allowResponderRateLocked(now time.Time) bool {
	oldest := c.responderRateRing[c.responderRateHead]
	if !oldest.IsZero() && now.Sub(oldest) < directPunchResponderRateWindow {
		return false
	}
	c.responderRateRing[c.responderRateHead] = now
	c.responderRateHead = (c.responderRateHead + 1) % directPunchResponderRateLimit
	return true
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) addPendingResponderLocked(entry *directPunchResponderEntry, now time.Time) {
	c.pruneExpiredRespondersLocked(now)
	if len(c.pendingResponder) >= directPunchMaxResponderSlots {
		c.pendingResponder[0] = nil
		c.pendingResponder = c.pendingResponder[1:]
	}
	c.pendingResponder = append(c.pendingResponder, entry)
	c.pendingResponderCount.Store(int32(len(c.pendingResponder)))
}

// +checklocksexclude:c.mu
func (c *DirectPunchCoordinator) rollbackResponder(target *directPunchResponderEntry, key directPunchPairKey) {
	c.mu.Lock()
	if target != nil {
		c.removePendingResponderLocked(target)
	}
	delete(c.responderCooldowns, key)
	c.mu.Unlock()
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) removePendingResponderLocked(target *directPunchResponderEntry) {
	if idx := slices.Index(c.pendingResponder, target); idx >= 0 {
		c.pendingResponder = slices.Delete(c.pendingResponder, idx, idx+1)
		c.pendingResponderCount.Store(int32(len(c.pendingResponder)))
	}
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) removeResponderForLocalLocked(localDest foundation.Hash) {
	kept := c.pendingResponder[:0]
	for _, e := range c.pendingResponder {
		if e.localDest != localDest {
			kept = append(kept, e)
		}
	}
	clear(c.pendingResponder[len(kept):])
	c.pendingResponder = kept
	c.pendingResponderCount.Store(int32(len(c.pendingResponder)))
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) removeResponderForOfferKeyLocked(key directPunchPairKey) {
	kept := c.pendingResponder[:0]
	for _, e := range c.pendingResponder {
		if e.offerKey != key {
			kept = append(kept, e)
		}
	}
	clear(c.pendingResponder[len(kept):])
	c.pendingResponder = kept
	c.pendingResponderCount.Store(int32(len(c.pendingResponder)))
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) pruneExpiredRespondersLocked(now time.Time) {
	kept := c.pendingResponder[:0]
	for _, e := range c.pendingResponder {
		if !now.After(e.expiresAt) {
			kept = append(kept, e)
		}
	}
	clear(c.pendingResponder[len(kept):])
	c.pendingResponder = kept
	c.pendingResponderCount.Store(int32(len(c.pendingResponder)))
}

// +checklocks:c.mu
func (c *DirectPunchCoordinator) setCooldownLocked(table map[directPunchPairKey]time.Time, key directPunchPairKey, until, now time.Time) {
	if len(table) >= directPunchMaxCooldowns {
		var oldestKey directPunchPairKey
		var oldestTime time.Time
		for k, exp := range table {
			if !now.Before(exp) {
				delete(table, k)
				continue
			}
			if oldestTime.IsZero() || exp.Before(oldestTime) {
				oldestKey, oldestTime = k, exp
			}
		}
		if len(table) >= directPunchMaxCooldowns && !oldestTime.IsZero() {
			delete(table, oldestKey)
		}
	}
	table[key] = until
}

func marshalDirectPunchMessage(msg directPunchWireMessage) ([]byte, bool) {
	if msg.msgType != directPunchMsgOffer && msg.msgType != directPunchMsgAccept {
		return nil, false
	}
	if !msg.extAddr.IsValid() || msg.extAddr.Port() == 0 {
		return nil, false
	}
	ip := msg.extAddr.Addr()
	if !ip.IsValid() || ip.Zone() != "" {
		return nil, false
	}
	ip = ip.Unmap()
	if len(msg.routerInfo) > directPunchMaxRouterInfoLen {
		return nil, false
	}
	var family uint8
	var ipLen int
	if ip.Is4() {
		family = 4
		ipLen = 4
	} else {
		family = 6
		ipLen = 16
	}
	totalLen := 4 + ipLen + 2 + 2 + len(msg.routerInfo)
	if totalLen > directPunchMaxWireLen {
		return nil, false
	}
	out := make([]byte, totalLen)
	out[0] = directPunchWireVersion
	out[1] = msg.msgType
	out[2] = msg.flags
	out[3] = family
	if family == 4 {
		a4 := ip.As4()
		copy(out[4:8], a4[:])
	} else {
		a16 := ip.As16()
		copy(out[4:20], a16[:])
	}
	binary.BigEndian.PutUint16(out[4+ipLen:6+ipLen], msg.extAddr.Port())
	binary.BigEndian.PutUint16(out[6+ipLen:8+ipLen], uint16(len(msg.routerInfo)))
	copy(out[8+ipLen:], msg.routerInfo)
	return out, true
}

func parseDirectPunchMessage(raw []byte) (directPunchWireMessage, bool) {
	if len(raw) < directPunchMinWireLen || len(raw) > directPunchMaxWireLen {
		return directPunchWireMessage{}, false
	}
	if raw[0] != directPunchWireVersion {
		return directPunchWireMessage{}, false
	}
	msgType := raw[1]
	if msgType != directPunchMsgOffer && msgType != directPunchMsgAccept {
		return directPunchWireMessage{}, false
	}
	flags := raw[2]
	family := raw[3]
	var ipLen int
	var ip netip.Addr
	switch family {
	case 4:
		ipLen = 4
		ip = netip.AddrFrom4([4]byte(raw[4:8]))
	case 6:
		ipLen = 16
		if len(raw) < 4+16+4 {
			return directPunchWireMessage{}, false
		}
		ip = netip.AddrFrom16([16]byte(raw[4:20]))
		if ip.Is4In6() {
			return directPunchWireMessage{}, false
		}
	default:
		return directPunchWireMessage{}, false
	}
	port := binary.BigEndian.Uint16(raw[4+ipLen : 6+ipLen])
	if port == 0 {
		return directPunchWireMessage{}, false
	}
	riLen := int(binary.BigEndian.Uint16(raw[6+ipLen : 8+ipLen]))
	if riLen > directPunchMaxRouterInfoLen || 8+ipLen+riLen != len(raw) {
		return directPunchWireMessage{}, false
	}
	var ri []byte
	if riLen > 0 {
		ri = raw[8+ipLen:]
	}
	return directPunchWireMessage{
		msgType:    msgType,
		flags:      flags,
		family:     family,
		extAddr:    netip.AddrPortFrom(ip, port),
		routerInfo: ri,
	}, true
}
