package router

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

var errNegativeControlHandlerTimeout = errors.New("router: negative control handler timeout")

type ControlSinks struct {
	DatabaseLookup         func(foundation.I2NPDatabaseLookupMessage) error
	DatabaseSearchReply    func(context.Context, foundation.I2NPDatabaseSearchReplyMessage) error
	DatabaseSearchReplyFor func(context.Context, foundation.Hash, foundation.I2NPDatabaseSearchReplyMessage) error
	// Expected lookup replies must be classified before admission and completion.
	DatabaseStoreExpected       func(foundation.I2NPDatabaseStoreMessage) bool
	DatabaseStoreExpectedFor    func(foundation.Hash, foundation.I2NPDatabaseStoreMessage) bool
	DatabaseStoreCompleted      func(context.Context, foundation.I2NPDatabaseStoreMessage)
	DatabaseStoreCompletedFor   func(context.Context, foundation.Hash, foundation.I2NPDatabaseStoreMessage)
	DatabaseStoreFlood          func(dataplane.RouterI2NPSource, foundation.I2NPDatabaseStoreMessage) error
	DatabaseStoreReply          func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error
	DeliveryStatus              func(foundation.I2NPDeliveryStatusMessage) error
	DeliveryStatusFrom          func(dataplane.RouterI2NPSource, foundation.I2NPDeliveryStatusMessage) error
	TunnelBuild                 func(context.Context, dataplane.RouterI2NPSource, foundation.I2NPBuildRecords, foundation.I2NPMessage) error
	OutboundTunnelBuildReply    func(foundation.I2NPMessage) error
	OutboundTunnelBuildReplyFor func(foundation.Hash, foundation.I2NPMessage) error
	TunnelTest                  func(foundation.I2NPDeliveryStatusMessage) error
	TunnelTestFrom              func(dataplane.RouterI2NPSource, foundation.I2NPDeliveryStatusMessage) error
}

type ControlDispatcherConfig struct {
	QueueLimits dataplane.RouterControlQueueLimits
	// HandlerTimeout bounds each execution; zero selects 30 seconds.
	HandlerTimeout time.Duration
}

type ControlDispatcher struct {
	database       *controlplanenetdb.Database
	sinks          ControlSinks
	queue          *dataplane.RouterControlQueue
	handlerTimeout time.Duration
}

func NewControlDispatcher(database *controlplanenetdb.Database, sinks ControlSinks, config ControlDispatcherConfig) (*ControlDispatcher, error) {
	if config.HandlerTimeout < 0 {
		return nil, errNegativeControlHandlerTimeout
	}
	if config.HandlerTimeout == 0 {
		config.HandlerTimeout = 30 * time.Second
	}
	dispatcher := &ControlDispatcher{database: database, sinks: sinks, handlerTimeout: config.HandlerTimeout}
	queue, err := dataplane.RouterNewControlQueue(dispatcher, config.QueueLimits)
	if err != nil {
		return nil, err
	}
	dispatcher.queue = queue
	return dispatcher, nil
}

func canClassifyPrivateStore(store foundation.I2NPDatabaseStoreMessage, source dataplane.RouterI2NPSource) bool {
	// Lookup replies always carry ReplyToken == 0. Participating OBEP transit
	// tunnels are untrusted remote ingress and never carry local lookup replies.
	// Direct peer transport may only answer router-level (unscoped) RouterInfo
	// lookups during bootstrap; client LeaseSet and client RouterInfo replies
	// must arrive on the owning destination's inbound tunnel.
	if store.ReplyToken != 0 || source.Transit {
		return false
	}
	if source.Direct {
		return store.Type == foundation.I2NPStoreRouterInfo && source.InboundOwner == (foundation.Hash{})
	}
	return true
}

func isInboundTunnelControlSource(source dataplane.RouterI2NPSource) bool {
	return source.InboundOwner != (foundation.Hash{}) || source.Exploratory
}

func (d *ControlDispatcher) expectsDatabaseStore(owner foundation.Hash, store foundation.I2NPDatabaseStoreMessage) bool {
	if d.sinks.DatabaseStoreExpectedFor != nil {
		return d.sinks.DatabaseStoreExpectedFor(owner, store)
	}
	return d.sinks.DatabaseStoreExpected != nil && d.sinks.DatabaseStoreExpected(store)
}

func (d *ControlDispatcher) completePrivateDatabaseStore(ctx context.Context, owner foundation.Hash, store foundation.I2NPDatabaseStoreMessage) {
	if d.sinks.DatabaseStoreCompletedFor != nil {
		d.sinks.DatabaseStoreCompletedFor(ctx, owner, store)
		return
	}
	if d.sinks.DatabaseStoreCompleted != nil {
		d.sinks.DatabaseStoreCompleted(ctx, store)
	}
}

func (d *ControlDispatcher) hasDatabaseStoreExpecter() bool {
	return d.sinks.DatabaseStoreExpectedFor != nil || d.sinks.DatabaseStoreExpected != nil
}

func (d *ControlDispatcher) captureOrVerifyOwnerGeneration(owner foundation.Hash, existing uint64) (uint64, bool) {
	if d.database == nil || owner == (foundation.Hash{}) {
		return existing, true
	}
	if existing != 0 {
		return existing, d.database.PrivateSubDBMatchesGeneration(owner, existing)
	}
	gen, enforced, active := d.database.PrivateSubDBGeneration(owner)
	if !enforced {
		return 0, true
	}
	if !active {
		return 0, false
	}
	return gen, true
}

func (d *ControlDispatcher) Enqueue(incoming dataplane.RouterControlMessage) error {
	owner := incoming.Source.InboundOwner
	switch incoming.Message.Header.Type {
	case foundation.I2NPDatabaseStore:
		// Client inbound tunnel DatabaseStores must arrive through an
		// authenticated Garlic clove (sender-bound bundled LeaseSet or
		// Proposal 154 ECIES lookup reply), never as unencrypted outer frames.
		if !incoming.PrivateStore && owner == (foundation.Hash{}) && d.hasDatabaseStoreExpecter() {
			// Classify expected replies from the 37-byte (Key, Type, ReplyToken)
			// header prefix so HandleControl performs full I2NPParseDatabaseStore
			// validation only once.
			if payload := incoming.Message.Payload; len(payload) >= 37 {
				var header foundation.I2NPDatabaseStoreMessage
				copy(header.Key[:], payload[:32])
				header.RawType = payload[32]
				header.Type = foundation.I2NPStoreType(header.RawType & 0x0f)
				header.ReplyToken = binary.BigEndian.Uint32(payload[33:37])
				if header.Key != (foundation.Hash{}) && canClassifyPrivateStore(header, incoming.Source) {
					// A queued reply may outlive the request that made its contents private.
					incoming.PrivateStore = d.expectsDatabaseStore(owner, header)
				}
			}
		}
		// Drop unexpected or reply-requesting DatabaseStores arriving on client
		// or exploratory inbound tunnels synchronously before copying into
		// ControlQueue slabs, preventing per-source queue quota starvation.
		if isInboundTunnelControlSource(incoming.Source) && !incoming.PrivateStore {
			return nil
		}
		if owner != (foundation.Hash{}) {
			gen, ok := d.captureOrVerifyOwnerGeneration(owner, incoming.OwnerGeneration)
			if !ok {
				return nil
			}
			incoming.OwnerGeneration = gen
		}
	case foundation.I2NPDatabaseSearchReply:
		if owner != (foundation.Hash{}) && !incoming.AuthenticatedLookupReply {
			return nil
		}
		if owner != (foundation.Hash{}) {
			gen, ok := d.captureOrVerifyOwnerGeneration(owner, incoming.OwnerGeneration)
			if !ok {
				return nil
			}
			incoming.OwnerGeneration = gen
		}
	}
	return d.queue.Enqueue(incoming)
}

func (d *ControlDispatcher) Start(ctx context.Context) error    { return d.queue.Start(ctx) }
func (d *ControlDispatcher) Close() error                       { return d.queue.Close() }
func (d *ControlDispatcher) WaitIdle(ctx context.Context) error { return d.queue.WaitIdle(ctx) }
func (d *ControlDispatcher) Barrier(ctx context.Context) error  { return d.queue.Barrier(ctx) }

func (d *ControlDispatcher) Accepts(message foundation.I2NPMessage) bool {
	switch message.Header.Type {
	case foundation.I2NPDatabaseStore:
		return d.database != nil && len(message.Payload) >= 37 && (binary.BigEndian.Uint32(message.Payload[33:37]) == 0 || d.sinks.DatabaseStoreReply != nil)
	case foundation.I2NPDatabaseLookup:
		return d.sinks.DatabaseLookup != nil
	case foundation.I2NPDatabaseSearchReply:
		return d.sinks.DatabaseSearchReplyFor != nil || d.sinks.DatabaseSearchReply != nil
	case foundation.I2NPDeliveryStatus:
		return d.sinks.DeliveryStatusFrom != nil || d.sinks.DeliveryStatus != nil
	case foundation.I2NPOutboundTunnelBuildReply:
		return d.sinks.OutboundTunnelBuildReplyFor != nil || d.sinks.OutboundTunnelBuildReply != nil
	case foundation.I2NPTunnelBuild, foundation.I2NPTunnelBuildReply, foundation.I2NPVariableTunnelBuild, foundation.I2NPVariableTunnelBuildReply, foundation.I2NPShortTunnelBuild:
		return d.sinks.TunnelBuild != nil
	case foundation.I2NPTunnelTest:
		return d.sinks.TunnelTestFrom != nil || d.sinks.TunnelTest != nil
	default:
		return false
	}
}

func (d *ControlDispatcher) HandleControl(ctx context.Context, incoming dataplane.RouterControlMessage) error {
	ctx, cancel := context.WithTimeout(ctx, d.handlerTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	message := incoming.Message
	if !d.Accepts(message) {
		return dataplane.RouterErrUnhandledI2NP
	}
	switch message.Header.Type {
	case foundation.I2NPDatabaseStore:
		store, err := foundation.I2NPParseDatabaseStore(message.Payload)
		if err != nil {
			return err
		}
		owner := incoming.Source.InboundOwner
		expectedPrivate := owner == (foundation.Hash{}) && canClassifyPrivateStore(store, incoming.Source) && d.expectsDatabaseStore(owner, store)
		private := store.ReplyToken == 0 && (incoming.PrivateStore || expectedPrivate)
		// Local client and exploratory inbound tunnels are never public
		// floodfill ingress: drop unexpected or reply-requesting DatabaseStores
		// so attackers cannot probe floodfill status, trigger StoreFlooder or
		// DatabaseStoreReply ACKs, or populate publishedLeases over inbound tunnels.
		if isInboundTunnelControlSource(incoming.Source) && !private {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := d.database.HandleDatabaseStoreForOwnerGeneration(owner, incoming.OwnerGeneration, store, incoming.FromFloodfill, incoming.NowMillis, !private); err != nil {
			if errors.Is(err, controlplanenetdb.ErrPrivateSubDBInactive) {
				return nil
			}
			return err
		}
		// Only expected private lookup replies wake the owning RequestManager
		// domain (preventing unsolicited direct/transit RouterInfo or LeaseSet
		// pushes from acting as cross-domain lookup wakeup oracles).
		if private {
			if owner != (foundation.Hash{}) && !d.database.PrivateSubDBMatchesGeneration(owner, incoming.OwnerGeneration) {
				return nil
			}
			d.completePrivateDatabaseStore(ctx, owner, store)
		}
		if store.ReplyToken == 0 || private {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var floodErr error
		if d.sinks.DatabaseStoreFlood != nil {
			floodErr = d.sinks.DatabaseStoreFlood(incoming.Source, store)
		}
		replyErr := d.sinks.DatabaseStoreReply(ctx, store.ReplyGateway, store.ReplyTunnelID, foundation.I2NPDeliveryStatusMessage{MessageID: store.ReplyToken, Timestamp: incoming.NowMillis})
		return errors.Join(floodErr, replyErr)
	case foundation.I2NPDatabaseLookup:
		// Client and exploratory inbound tunnels never expose floodfill lookup
		// authority (which would leak the hosting router's hash via SearchReply.From).
		if isInboundTunnelControlSource(incoming.Source) {
			return nil
		}
		lookup, err := foundation.I2NPParseDatabaseLookup(message.Payload)
		if err != nil {
			return err
		}
		return d.sinks.DatabaseLookup(lookup)
	case foundation.I2NPDatabaseSearchReply:
		if incoming.Source.Transit {
			return nil
		}
		owner := incoming.Source.InboundOwner
		if owner != (foundation.Hash{}) && !incoming.AuthenticatedLookupReply {
			return nil
		}
		if owner != (foundation.Hash{}) && d.database != nil && !d.database.PrivateSubDBMatchesGeneration(owner, incoming.OwnerGeneration) {
			return nil
		}
		reply, err := foundation.I2NPParseDatabaseSearchReply(message.Payload)
		if err != nil {
			return err
		}
		if incoming.Source.Direct && incoming.Source.Peer != (foundation.Hash{}) && reply.From != incoming.Source.Peer {
			return nil
		}
		if d.sinks.DatabaseSearchReplyFor != nil {
			if incoming.Source.Direct && incoming.Source.InboundOwner != (foundation.Hash{}) {
				return nil
			}
			return d.sinks.DatabaseSearchReplyFor(ctx, incoming.Source.InboundOwner, reply)
		}
		return d.sinks.DatabaseSearchReply(ctx, reply)
	case foundation.I2NPDeliveryStatus:
		if incoming.Source.Transit {
			return nil
		}
		status, err := foundation.I2NPParseDeliveryStatus(message.Payload)
		if err != nil {
			return err
		}
		if d.sinks.DeliveryStatusFrom != nil {
			return d.sinks.DeliveryStatusFrom(incoming.Source, status)
		}
		return d.sinks.DeliveryStatus(status)
	case foundation.I2NPOutboundTunnelBuildReply:
		if incoming.Source.Direct || incoming.Source.Transit {
			return nil
		}
		if _, err := foundation.I2NPParseBuildRecords(message.Header.Type, message.Payload); err != nil {
			return err
		}
		if d.sinks.OutboundTunnelBuildReplyFor != nil {
			return d.sinks.OutboundTunnelBuildReplyFor(incoming.Source.InboundOwner, message)
		}
		return d.sinks.OutboundTunnelBuildReply(message)
	case foundation.I2NPTunnelBuild, foundation.I2NPTunnelBuildReply, foundation.I2NPVariableTunnelBuild, foundation.I2NPVariableTunnelBuildReply, foundation.I2NPShortTunnelBuild:
		// Inbound tunnels never process transit tunnel-build requests; only
		// legacy VariableTunnelBuildReply may arrive on an inbound tunnel.
		if isInboundTunnelControlSource(incoming.Source) && message.Header.Type != foundation.I2NPVariableTunnelBuildReply {
			return nil
		}
		records, err := foundation.I2NPParseBuildRecords(message.Header.Type, message.Payload)
		if err != nil {
			return err
		}
		return d.sinks.TunnelBuild(ctx, incoming.Source, records, message)
	case foundation.I2NPTunnelTest:
		if incoming.Source.Direct || incoming.Source.Transit || incoming.Source.InboundOwner != (foundation.Hash{}) {
			return nil
		}
		status, err := foundation.I2NPParseTunnelTest(message.Payload)
		if err != nil {
			return err
		}
		if d.sinks.TunnelTestFrom != nil {
			return d.sinks.TunnelTestFrom(incoming.Source, status)
		}
		return d.sinks.TunnelTest(status)
	}
	return dataplane.RouterErrUnhandledI2NP
}
