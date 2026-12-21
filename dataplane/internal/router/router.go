// Package router coordinates I2NP message dispatch, transport managers, and router lifecycle.
package router

import (
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"math/bits"
	"sync"

	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
)

var (
	ErrExpired          = errors.New("router: expired I2NP message")
	ErrFutureExpiration = errors.New("router: I2NP message expiration is too far in the future")
	ErrDuplicate        = errors.New("router: duplicate I2NP message")
	ErrUnhandledI2NP    = errors.New("router: unhandled I2NP message")

	errDestinationClove        = errors.New("router: clove not permitted in Destination garlic")
	errDestinationCloveDropped = errors.New("router: Destination garlic clove has no Destination consumer")
)

const (
	i2npMessageClockSkewMillis  uint64 = 60_000
	i2npMessageMaxFutureMillis         = 3 * i2npMessageClockSkewMillis
	replayBucketDurationMillis         = i2npMessageClockSkewMillis
	replayBucketCount                  = 5
	replaySetWays                      = 8
	replayDefaultControlEntries        = 65_536
	replayDefaultBulkEntries           = 65_536
	replayTagBits                      = 48
	replayTagMask               uint64 = (uint64(1) << replayTagBits) - 1
)

// ServiceConfig configures optional replay-filter sizing for Service.
// Zero values use safe public defaults.
type ServiceConfig struct {
	ControlReplayEntries       int
	BulkReplayEntries          int
	ReplayWindowBuckets        int
	ReplayBucketDurationMillis uint64
}

type replaySet struct {
	entries [replaySetWays]uint64
}

type replayShard struct {
	// +checklocks:mu
	sets []replaySet
	// +checklocks:mu
	maxEpoch uint64
	mu       sync.Mutex
	// +checklocks:mu
	evictCursor uint8
	// +checklocks:mu
	started bool
	_       [parallelism.CacheLineSize - 42]byte
}

type replayFilter struct {
	once                 sync.Once
	entries              int
	bucketDurationMillis uint64
	windowBuckets        uint64
	shards               []replayShard
	shardMask            uint64
	shardShift           uint
	setMask              uint64
}

// I2NPSource tracks the origin peer and ingress provenance for a received message.
type I2NPSource struct {
	Peer         foundation.Hash
	InboundOwner foundation.Hash
	Direct       bool
	Transit      bool
	Exploratory  bool
	garlicDepth  uint8
}

type Sinks struct {
	Router        func(foundation.Hash, foundation.I2NPMessage) error
	Destination   func(foundation.Hash, foundation.Hash, foundation.I2NPMessage) error
	Tunnel        func(foundation.Hash, uint32, foundation.I2NPMessage) error
	Garlic        func(I2NPSource, foundation.I2NPMessage) error
	TunnelData    func(foundation.I2NPMessage) error
	TunnelGateway func(uint32, foundation.I2NPMessage) error
	Control       ControlIngress
}

// Service provides I2NP message admission, replay filtering, and dispatch.
type Service struct {
	sinks       Sinks
	replay      replayFilter
	bulkReplay  replayFilter
	replaySalt0 uint64
	replaySalt1 uint64
}

type replayScope uint64

const (
	replayI2NP replayScope = iota
	replayGarlicSet
	replayGarlicClove
	replayTunnelData
)

const (
	replayDomainRouterDirect      uint64 = 0x1111_2222_3333_4444
	replayDomainTransit           uint64 = 0x2222_3333_4444_5555
	replayDomainExploratory       uint64 = 0x3333_4444_5555_6666
	replayDomainClientInbound     uint64 = 0x4444_5555_6666_7777
	replayDomainRouterGarlic      uint64 = 0x5555_6666_7777_8888
	replayDomainDestinationGarlic uint64 = 0x6666_7777_8888_9999
	replayDomainOneTimeReply      uint64 = 0x7777_8888_9999_aaaa
)

type preparedI2NP struct {
	gateway foundation.I2NPTunnelGatewayMessage
}

func NewService(sinks Sinks) *Service {
	return NewServiceWithConfig(sinks, ServiceConfig{})
}

// NewServiceWithConfig creates an I2NP dispatch Service with explicit replay
// cache capacities (isolated control vs bulk data-plane replay caches).
func NewServiceWithConfig(sinks Sinks, cfg ServiceConfig) *Service {
	controlEntries := cfg.ControlReplayEntries
	if controlEntries <= 0 {
		controlEntries = replayDefaultControlEntries
	}
	bulkEntries := cfg.BulkReplayEntries
	if bulkEntries <= 0 {
		bulkEntries = replayDefaultBulkEntries
	}
	windowBuckets := cfg.ReplayWindowBuckets
	if windowBuckets <= 0 {
		windowBuckets = replayBucketCount
	}
	bucketMillis := cmp.Or(cfg.ReplayBucketDurationMillis, replayBucketDurationMillis)
	var salt [16]byte
	_, _ = cryptorand.Read(salt[:])
	return &Service{
		sinks: sinks,
		replay: replayFilter{
			entries:              controlEntries,
			bucketDurationMillis: bucketMillis,
			windowBuckets:        uint64(windowBuckets),
		},
		bulkReplay: replayFilter{
			entries:              bulkEntries,
			bucketDurationMillis: bucketMillis,
			windowBuckets:        uint64(windowBuckets),
		},
		replaySalt0: binary.LittleEndian.Uint64(salt[0:8]),
		replaySalt1: binary.LittleEndian.Uint64(salt[8:16]),
	}
}

// SetControlIngress installs the nonblocking control handoff before ingress starts.
func (s *Service) SetControlIngress(control ControlIngress) {
	s.sinks.Control = control
}

// SetTunnelDataSink installs the authenticated TunnelData hand-off before
// transports start. Router.New uses it to wire an embedded tunnel Runtime
// without making the Service depend on a concrete circuit implementation.
func (s *Service) SetTunnelDataSink(sink func(foundation.I2NPMessage) error) {
	s.sinks.TunnelData = sink
}

// SetTunnelGatewaySink installs the pre-transport tunnel-gateway injection
// hand-off before transports start.
func (s *Service) SetTunnelGatewaySink(sink func(uint32, foundation.I2NPMessage) error) {
	s.sinks.TunnelGateway = sink
}

// SetRouterSink installs router-directed Garlic clove forwarding.
func (s *Service) SetRouterSink(sink func(foundation.Hash, foundation.I2NPMessage) error) {
	s.sinks.Router = sink
}

// SetTunnelSink installs tunnel-directed Garlic clove forwarding.
func (s *Service) SetTunnelSink(sink func(foundation.Hash, uint32, foundation.I2NPMessage) error) {
	s.sinks.Tunnel = sink
}

// SetGarlicSink installs authenticated Garlic ciphertext processing.
func (s *Service) SetGarlicSink(sink func(I2NPSource, foundation.I2NPMessage) error) {
	s.sinks.Garlic = sink
}

// SetDestinationSink installs parsed Garlic destination-clove delivery.
func (s *Service) SetDestinationSink(sink func(foundation.Hash, foundation.Hash, foundation.I2NPMessage) error) {
	s.sinks.Destination = sink
}

// HandleI2NP validates and dispatches an authenticated I2NP frame.
func (s *Service) HandleI2NP(message foundation.I2NPMessage, nowMillis uint64, fromFloodfill bool) error {
	return s.handleI2NP(message, nowMillis, fromFloodfill, I2NPSource{})
}

// HandleTransitI2NP validates and dispatches an I2NP frame delivered by a
// participating transit OBEP circuit. Transit messages represent untrusted
// remote tunnel traffic and must never be classified as private client lookup
// replies.
func (s *Service) HandleTransitI2NP(message foundation.I2NPMessage, nowMillis uint64, fromFloodfill bool) error {
	return s.handleI2NP(message, nowMillis, fromFloodfill, I2NPSource{Transit: true})
}

// HandleExploratoryInboundI2NP validates and dispatches an I2NP frame received
// on a locally owned router exploratory inbound tunnel.
func (s *Service) HandleExploratoryInboundI2NP(message foundation.I2NPMessage, nowMillis uint64, fromFloodfill bool) error {
	return s.handleI2NP(message, nowMillis, fromFloodfill, I2NPSource{Exploratory: true})
}

// HandleDestinationInboundI2NP validates and dispatches an I2NP frame received
// on a locally owned client destination's inbound tunnel, preserving owner
// provenance for per-destination NetDB SubDB isolation.
func (s *Service) HandleDestinationInboundI2NP(owner foundation.Hash, message foundation.I2NPMessage, nowMillis uint64, fromFloodfill bool) error {
	return s.handleI2NP(message, nowMillis, fromFloodfill, I2NPSource{InboundOwner: owner})
}

// HandleI2NPFrom validates and dispatches an I2NP frame from an identified peer with rate-limiting.
func (s *Service) HandleI2NPFrom(peer foundation.Hash, message foundation.I2NPMessage, nowMillis uint64, fromFloodfill bool) error {
	return s.handleI2NP(message, nowMillis, fromFloodfill, I2NPSource{Peer: peer, Direct: true})
}

// HandleI2NPFromContext validates and dispatches an I2NP frame respecting context cancellation.
func (s *Service) HandleI2NPFromContext(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage, nowMillis uint64, fromFloodfill bool) error {
	if ctx == nil {
		return context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err := s.handleI2NP(message, nowMillis, fromFloodfill, I2NPSource{Peer: peer, Direct: true})
	if err != nil {
		return err
	}
	return ctx.Err()
}

func (s *Service) handleI2NP(message foundation.I2NPMessage, nowMillis uint64, fromFloodfill bool, source I2NPSource) error {
	if isLocalInboundTunnelSource(source) && !isAllowedInboundTunnelMessage(source, message.Header.Type) {
		return nil
	}
	prepared, err := s.prepareI2NP(message, nowMillis, true)
	if err != nil {
		return err
	}
	if s.seenI2NP(source, message, nowMillis) {
		return ErrDuplicate
	}
	return s.dispatchPreparedI2NP(source, message, prepared, nowMillis, fromFloodfill)
}

func isLocalInboundTunnelSource(source I2NPSource) bool {
	return source.InboundOwner != (foundation.Hash{}) || source.Exploratory
}

// isAllowedInboundTunnelMessage enforces the Java I2P 2.4.0+ InboundMessageDistributor
// boundary: client and exploratory inbound tunnels never expose router-authority
// primitives (DatabaseLookup, transit TunnelBuild requests, TunnelData, or
// TunnelGateway). Client inbound tunnels additionally require encrypted Proposal
// 154 ECIES replies for lookup responses, dropping unencrypted outer
// DatabaseStore and DatabaseSearchReply frames at ingress.
func isAllowedInboundTunnelMessage(source I2NPSource, msgType foundation.I2NPMessageType) bool {
	switch msgType {
	case foundation.I2NPGarlic,
		foundation.I2NPDeliveryStatus,
		foundation.I2NPOutboundTunnelBuildReply,
		foundation.I2NPVariableTunnelBuildReply:
		return true
	case foundation.I2NPDatabaseStore,
		foundation.I2NPDatabaseSearchReply,
		foundation.I2NPTunnelTest:
		return source.Exploratory && source.InboundOwner == (foundation.Hash{})
	default:
		return false
	}
}

func (s *Service) seenI2NP(source I2NPSource, message foundation.I2NPMessage, nowMillis uint64) bool {
	domain := s.replaySourceDomain(source)
	switch message.Header.Type {
	case foundation.I2NPTunnelData:
		first, second := s.replayTunnelDataHashes(domain, message.Header.ID, message.Header.Expiration, message.Payload)
		return s.bulkReplay.seen(first, second, nowMillis)
	case foundation.I2NPTunnelGateway, foundation.I2NPGarlic:
		first, second := s.replayHashes(replayI2NP, domain, message.Header.Type, message.Header.ID, message.Header.Expiration)
		return s.bulkReplay.seen(first, second, nowMillis)
	default:
		return s.seen(replayI2NP, domain, message.Header.Type, message.Header.ID, message.Header.Expiration, nowMillis)
	}
}

func (s *Service) prepareI2NP(message foundation.I2NPMessage, nowMillis uint64, requireSink bool) (preparedI2NP, error) {
	if err := validateI2NPExpiration(message.Header.Expiration, nowMillis); err != nil {
		return preparedI2NP{}, err
	}

	switch message.Header.Type {
	case foundation.I2NPDatabaseStore, foundation.I2NPDatabaseLookup, foundation.I2NPDatabaseSearchReply, foundation.I2NPDeliveryStatus:
		if err := foundation.I2NPValidatePayload(message.Header.Type, message.Payload); err != nil {
			return preparedI2NP{}, err
		}
		if requireSink && !s.acceptsControl(message) {
			return preparedI2NP{}, ErrUnhandledI2NP
		}
		return preparedI2NP{}, nil
	case foundation.I2NPGarlic:
		if _, err := foundation.I2NPParseGarlic(message.Payload); err != nil {
			return preparedI2NP{}, err
		}
		if requireSink && s.sinks.Garlic == nil {
			return preparedI2NP{}, ErrUnhandledI2NP
		}
		return preparedI2NP{}, nil
	case foundation.I2NPData:
		if _, err := foundation.I2NPParseData(message.Payload); err != nil {
			return preparedI2NP{}, err
		}
		// Data is meaningful only under an authenticated Garlic destination
		// delivery instruction; it has no direct-router dispatch route.
		if requireSink {
			return preparedI2NP{}, ErrUnhandledI2NP
		}
		return preparedI2NP{}, nil
	case foundation.I2NPTunnelData:
		if _, err := foundation.I2NPParseTunnelData(message.Payload); err != nil {
			return preparedI2NP{}, err
		}
		if requireSink && s.sinks.TunnelData == nil {
			return preparedI2NP{}, ErrUnhandledI2NP
		}
		return preparedI2NP{}, nil
	case foundation.I2NPTunnelGateway:
		gateway, err := foundation.I2NPParseTunnelGateway(message.Payload)
		if err != nil {
			return preparedI2NP{}, err
		}
		if requireSink && s.sinks.TunnelGateway == nil {
			return preparedI2NP{}, ErrUnhandledI2NP
		}
		return preparedI2NP{gateway: gateway}, nil
	case foundation.I2NPOutboundTunnelBuildReply:
		if _, err := foundation.I2NPParseBuildRecords(message.Header.Type, message.Payload); err != nil {
			return preparedI2NP{}, err
		}
		if requireSink {
			return preparedI2NP{}, ErrUnhandledI2NP
		}
		return preparedI2NP{}, nil
	case foundation.I2NPTunnelBuild, foundation.I2NPTunnelBuildReply, foundation.I2NPVariableTunnelBuild, foundation.I2NPVariableTunnelBuildReply, foundation.I2NPShortTunnelBuild:
		if _, err := foundation.I2NPParseBuildRecords(message.Header.Type, message.Payload); err != nil {
			return preparedI2NP{}, err
		}
		if requireSink && !s.acceptsControl(message) {
			return preparedI2NP{}, ErrUnhandledI2NP
		}
		return preparedI2NP{}, nil
	case foundation.I2NPTunnelTest:
		if _, err := foundation.I2NPParseTunnelTest(message.Payload); err != nil {
			return preparedI2NP{}, err
		}
		if requireSink && !s.acceptsControl(message) {
			return preparedI2NP{}, ErrUnhandledI2NP
		}
		return preparedI2NP{}, nil
	default:
		return preparedI2NP{}, ErrUnhandledI2NP
	}
}

func (s *Service) dispatchPreparedI2NP(source I2NPSource, message foundation.I2NPMessage, prepared preparedI2NP, nowMillis uint64, fromFloodfill bool) error {
	if isLocalInboundTunnelSource(source) && !isAllowedInboundTunnelMessage(source, message.Header.Type) {
		return nil
	}
	switch message.Header.Type {
	case foundation.I2NPGarlic:
		return s.sinks.Garlic(source, message)
	case foundation.I2NPTunnelData:
		return s.sinks.TunnelData(message)
	case foundation.I2NPTunnelGateway:
		return s.sinks.TunnelGateway(prepared.gateway.TunnelID, prepared.gateway.Embedded)
	default:
		if s.acceptsControl(message) {
			return s.sinks.Control.Enqueue(ControlMessage{Source: source, Message: message, NowMillis: nowMillis, FromFloodfill: fromFloodfill})
		}
	}
	return ErrUnhandledI2NP
}

func (s *Service) acceptsControl(message foundation.I2NPMessage) bool {
	return s.sinks.Control != nil && s.sinks.Control.Accepts(message)
}

// HandleGarlicCloveSet dispatches decrypted garlic cloves through I2NP replay filters and sinks.
func (s *Service) HandleGarlicCloveSet(set dataplanegarlic.CloveSet, nowMillis uint64, fromFloodfill bool) error {
	return s.handleGarlicCloveSet(foundation.Hash{}, 0, set, nowMillis, fromFloodfill)
}

func (s *Service) handleDestinationGarlicCloveSet(destination foundation.Hash, set dataplanegarlic.CloveSet, nowMillis uint64, fromFloodfill bool) error {
	return s.handleGarlicCloveSet(destination, 0, set, nowMillis, fromFloodfill)
}

func (s *Service) handleDestinationGarlicCloveSetForGen(destination foundation.Hash, ownerGen uint64, set dataplanegarlic.CloveSet, nowMillis uint64, fromFloodfill bool) error {
	return s.handleGarlicCloveSet(destination, ownerGen, set, nowMillis, fromFloodfill)
}

func (s *Service) handleGarlicCloveSet(destination foundation.Hash, ownerGen uint64, set dataplanegarlic.CloveSet, nowMillis uint64, fromFloodfill bool) error {
	if err := validateI2NPExpiration(set.Expiration, nowMillis); err != nil {
		return err
	}
	domain := replayDomainRouterGarlic
	if destination != (foundation.Hash{}) {
		domain = s.replayDestinationDomain(replayDomainDestinationGarlic, destination)
	}
	if s.seen(replayGarlicSet, domain, 0, set.MessageID, set.Expiration, nowMillis) {
		return ErrDuplicate
	}

	var result error
	iterator := set.Cloves()
	for {
		clove, ok, err := iterator.Next()
		if err != nil {
			return appendError(result, err)
		}
		if !ok {
			return result
		}
		if err = validateI2NPExpiration(clove.Expiration, nowMillis); err != nil {
			result = appendError(result, err)
			continue
		}
		delivery := clove.Delivery
		if destination != (foundation.Hash{}) {
			if delivery, err = destinationCloveDelivery(destination, foundation.Hash{}, delivery, clove.Message); err != nil {
				if !errors.Is(err, errDestinationCloveDropped) {
					result = appendError(result, err)
				}
				continue
			}
		}
		prepared, err := s.prepareClove(delivery, clove.Message, nowMillis)
		if err != nil {
			result = appendError(result, err)
			continue
		}
		if s.seen(replayGarlicClove, domain, clove.Message.Header.Type, clove.ID, clove.Expiration, nowMillis) {
			result = appendError(result, ErrDuplicate)
			continue
		}
		if s.seen(replayI2NP, domain, clove.Message.Header.Type, clove.Message.Header.ID, clove.Message.Header.Expiration, nowMillis) {
			result = appendError(result, ErrDuplicate)
			continue
		}
		if destination != (foundation.Hash{}) {
			err = s.dispatchPreparedDestinationClove(destination, ownerGen, foundation.Hash{}, delivery, clove.Message, nowMillis)
		} else {
			err = s.dispatchPreparedClove(foundation.Hash{}, delivery, clove.Message, prepared, nowMillis, fromFloodfill)
		}
		if err != nil {
			result = appendError(result, err)
		}
	}
}

// destinationCloveDelivery confines a clove of Garlic decrypted with local
// Destination destination's keys to that Destination. Any remote peer that
// knows the Destination's public encryption key can produce such Garlic, so
// it must never act with the hosting router's authority: Router and Tunnel
// forwarding, delivery to another local Destination, and every router-scoped
// Local message are rejected. Only Data for this Destination and a sender-bound,
// reply-free LeaseSet/LeaseSet2 store matching the authenticated Garlic sender
// remain; a Local DeliveryStatus is dropped because no Destination consumer
// exists and the router-wide status tokens are not the sender's to satisfy.
func destinationCloveDelivery(destination, source foundation.Hash, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage) (dataplanegarlic.Delivery, error) {
	switch delivery.Type {
	case dataplanegarlic.DeliveryDestination:
		if delivery.To == destination {
			return delivery, nil
		}
	case dataplanegarlic.DeliveryLocal:
		switch message.Header.Type {
		case foundation.I2NPData:
			return dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryDestination, To: destination}, nil
		case foundation.I2NPDeliveryStatus:
			return delivery, errDestinationCloveDropped
		case foundation.I2NPDatabaseStore:
			if bundledLeaseSetStore(source, message.Payload) {
				return delivery, nil
			}
		}
	}
	return delivery, errDestinationClove
}

// bundledLeaseSetStore accepts only a reply-free LeaseSet or LeaseSet2 whose
// key matches the cryptographically authenticated Garlic sender. Unbound
// NewSession, legacy unauthenticated Garlic (source == Hash{}), third-party
// store keys, MetaLeaseSet/EncryptedLeaseSet, and reply-requesting stores are
// rejected to block arbitrary canary LeaseSet injection.
func bundledLeaseSetStore(source foundation.Hash, payload []byte) bool {
	if source == (foundation.Hash{}) {
		return false
	}
	store, err := foundation.I2NPParseDatabaseStore(payload)
	if err != nil || store.ReplyToken != 0 || store.Key != source {
		return false
	}
	return store.Type == foundation.I2NPStoreLeaseSet || store.Type == foundation.I2NPStoreLeaseSet2
}

// dispatchDestinationClove confines, admits and dispatches one clove of Garlic
// decrypted with local Destination destination's keys.
func (s *Service) dispatchDestinationClove(destination, source foundation.Hash, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage, nowMillis uint64) error {
	return s.dispatchDestinationCloveInternal(destination, 0, source, delivery, message, nowMillis, false)
}

// dispatchAuthenticatedDestinationClove dispatches a clove unwrapped from an
// ECIES ExistingSession packet whose single-use SessionTag was already consumed
// atomically by RatchetManager, skipping redundant global I2NP replay tracking
// for I2NPData payloads.
func (s *Service) dispatchAuthenticatedDestinationClove(destination, source foundation.Hash, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage, nowMillis uint64) error {
	return s.dispatchDestinationCloveInternal(destination, 0, source, delivery, message, nowMillis, true)
}

func (s *Service) dispatchDestinationCloveInternal(destination foundation.Hash, ownerGen uint64, source foundation.Hash, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage, nowMillis uint64, authenticatedUnique bool) error {
	delivery, err := destinationCloveDelivery(destination, source, delivery, message)
	if err != nil {
		if errors.Is(err, errDestinationCloveDropped) {
			return nil
		}
		return err
	}
	if _, err = s.prepareClove(delivery, message, nowMillis); err != nil {
		return err
	}
	if !authenticatedUnique || message.Header.Type != foundation.I2NPData {
		domain := s.replayDestinationDomain(replayDomainDestinationGarlic, destination)
		if s.seen(replayI2NP, domain, message.Header.Type, message.Header.ID, message.Header.Expiration, nowMillis) {
			return ErrDuplicate
		}
	}
	return s.dispatchPreparedDestinationClove(destination, ownerGen, source, delivery, message, nowMillis)
}

// dispatchPreparedDestinationClove hands a confined clove to its Destination,
// or a sender-bound bundled LeaseSet to control as a private store confined to
// destination's own SubDB (never published, flooded, acknowledged, or shared
// with co-located destinations).
func (s *Service) dispatchPreparedDestinationClove(destination foundation.Hash, ownerGen uint64, source foundation.Hash, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage, nowMillis uint64) error {
	switch delivery.Type {
	case dataplanegarlic.DeliveryDestination:
		return s.sinks.Destination(source, delivery.To, message)
	case dataplanegarlic.DeliveryLocal:
		return s.sinks.Control.Enqueue(ControlMessage{
			Source:          I2NPSource{InboundOwner: destination},
			OwnerGeneration: ownerGen,
			Message:         message,
			NowMillis:       nowMillis,
			PrivateStore:    true,
		})
	}
	return errDestinationClove
}

func (s *Service) dispatchOneTimeReply(source I2NPSource, key dataplanegarlic.GarlicReplyKey, message foundation.I2NPMessage, nowMillis uint64) error {
	delivery := dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}
	switch key.Kind {
	case dataplanegarlic.ReplyKeyTunnelBuild:
		if message.Header.Type != foundation.I2NPOutboundTunnelBuildReply {
			return ErrUnhandledI2NP
		}
		prepared, err := s.prepareClove(delivery, message, nowMillis)
		if err != nil {
			return err
		}
		replySource := I2NPSource{InboundOwner: key.Owner, Exploratory: source.Exploratory}
		if s.seen(replayI2NP, s.replayOneTimeReplyDomain(replySource), message.Header.Type, message.Header.ID, message.Header.Expiration, nowMillis) {
			return ErrDuplicate
		}
		return s.dispatchPreparedI2NP(replySource, message, prepared, nowMillis, false)
	case dataplanegarlic.ReplyKeyLeaseSetLookup, dataplanegarlic.ReplyKeyRouterInfoLookup:
		return s.dispatchOneTimeLookupReply(source, key, delivery, message, nowMillis)
	default:
		// Legacy unspecified reply keys fail closed: preserve full ingress
		// provenance and never force PrivateStore escalation.
		prepared, err := s.prepareClove(delivery, message, nowMillis)
		if err != nil {
			return err
		}
		if s.seen(replayI2NP, s.replayOneTimeReplyDomain(source), message.Header.Type, message.Header.ID, message.Header.Expiration, nowMillis) {
			return ErrDuplicate
		}
		return s.dispatchPreparedI2NP(source, message, prepared, nowMillis, false)
	}
}

func (s *Service) dispatchOneTimeLookupReply(source I2NPSource, key dataplanegarlic.GarlicReplyKey, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage, nowMillis uint64) error {
	replySource := I2NPSource{InboundOwner: key.Owner, Exploratory: source.Exploratory}
	domain := s.replayOneTimeReplyDomain(replySource)
	switch message.Header.Type {
	case foundation.I2NPDatabaseStore:
		store, err := foundation.I2NPParseDatabaseStore(message.Payload)
		if err != nil {
			return err
		}
		if store.ReplyToken != 0 || store.Key != key.LookupKey {
			return ErrUnhandledI2NP
		}
		if key.Kind == dataplanegarlic.ReplyKeyLeaseSetLookup && store.Type == foundation.I2NPStoreRouterInfo {
			return ErrUnhandledI2NP
		}
		if key.Kind == dataplanegarlic.ReplyKeyRouterInfoLookup && store.Type != foundation.I2NPStoreRouterInfo {
			return ErrUnhandledI2NP
		}
		if _, err = s.prepareClove(delivery, message, nowMillis); err != nil {
			return err
		}
		if !s.acceptsControl(message) {
			return ErrUnhandledI2NP
		}
		if s.seen(replayI2NP, domain, message.Header.Type, message.Header.ID, message.Header.Expiration, nowMillis) {
			return ErrDuplicate
		}
		return s.sinks.Control.Enqueue(ControlMessage{
			Source:                   replySource,
			OwnerGeneration:          key.OwnerGeneration,
			Message:                  message,
			NowMillis:                nowMillis,
			PrivateStore:             true,
			AuthenticatedLookupReply: true,
		})
	case foundation.I2NPDatabaseSearchReply:
		reply, err := foundation.I2NPParseDatabaseSearchReply(message.Payload)
		if err != nil {
			return err
		}
		if reply.Key != key.LookupKey {
			return ErrUnhandledI2NP
		}
		if _, err = s.prepareClove(delivery, message, nowMillis); err != nil {
			return err
		}
		if !s.acceptsControl(message) {
			return ErrUnhandledI2NP
		}
		if s.seen(replayI2NP, domain, message.Header.Type, message.Header.ID, message.Header.Expiration, nowMillis) {
			return ErrDuplicate
		}
		return s.sinks.Control.Enqueue(ControlMessage{
			Source:                   replySource,
			OwnerGeneration:          key.OwnerGeneration,
			Message:                  message,
			NowMillis:                nowMillis,
			AuthenticatedLookupReply: true,
		})
	default:
		return ErrUnhandledI2NP
	}
}

func (s *Service) dispatchClove(source foundation.Hash, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage, nowMillis uint64, fromFloodfill bool) error {
	prepared, err := s.prepareClove(delivery, message, nowMillis)
	if err != nil {
		return err
	}
	if s.seen(replayI2NP, replayDomainRouterGarlic, message.Header.Type, message.Header.ID, message.Header.Expiration, nowMillis) {
		return ErrDuplicate
	}
	return s.dispatchPreparedClove(source, delivery, message, prepared, nowMillis, fromFloodfill)
}

func (s *Service) prepareClove(delivery dataplanegarlic.Delivery, message foundation.I2NPMessage, nowMillis uint64) (preparedI2NP, error) {
	requireSink := delivery.Type == dataplanegarlic.DeliveryLocal
	if requireSink && message.Header.Type == foundation.I2NPOutboundTunnelBuildReply && s.acceptsControl(message) {
		requireSink = false
	}
	prepared, err := s.prepareI2NP(message, nowMillis, requireSink)
	if err != nil {
		return preparedI2NP{}, err
	}
	switch delivery.Type {
	case dataplanegarlic.DeliveryLocal:
		return prepared, nil
	case dataplanegarlic.DeliveryRouter:
		if s.sinks.Router != nil {
			return prepared, nil
		}
	case dataplanegarlic.DeliveryDestination:
		if s.sinks.Destination != nil {
			return prepared, nil
		}
	case dataplanegarlic.DeliveryTunnel:
		if s.sinks.Tunnel != nil {
			return prepared, nil
		}
	}
	return preparedI2NP{}, ErrUnhandledI2NP
}

func (s *Service) dispatchPreparedClove(source foundation.Hash, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage, prepared preparedI2NP, nowMillis uint64, fromFloodfill bool) error {
	switch delivery.Type {
	case dataplanegarlic.DeliveryLocal:
		return s.dispatchPreparedI2NP(I2NPSource{Peer: source}, message, prepared, nowMillis, fromFloodfill)
	case dataplanegarlic.DeliveryRouter:
		return s.sinks.Router(delivery.To, message)
	case dataplanegarlic.DeliveryDestination:
		return s.sinks.Destination(source, delivery.To, message)
	case dataplanegarlic.DeliveryTunnel:
		return s.sinks.Tunnel(delivery.To, delivery.TunnelID, message)
	}
	return ErrUnhandledI2NP
}

func validateI2NPExpiration(expiration, nowMillis uint64) error {
	if expiredI2NP(expiration, nowMillis) {
		return ErrExpired
	}
	if futureI2NP(expiration, nowMillis) {
		return ErrFutureExpiration
	}
	return nil
}

func appendError(previous, next error) error {
	if previous == nil {
		return next
	}
	return errors.Join(previous, next)
}

// The ordered subtractions keep the inclusive i2pd skew boundaries without
// constructing a potentially overflowing expiration ± skew timestamp.
func expiredI2NP(expiration, nowMillis uint64) bool {
	return expiration < nowMillis && nowMillis-expiration > i2npMessageClockSkewMillis
}

func futureI2NP(expiration, nowMillis uint64) bool {
	return expiration > nowMillis && expiration-nowMillis > i2npMessageMaxFutureMillis
}

func (s *Service) seen(scope replayScope, domain uint64, msgType foundation.I2NPMessageType, id uint32, expiration, nowMillis uint64) bool {
	first, second := s.replayHashes(scope, domain, msgType, id, expiration)
	return s.replay.seen(first, second, nowMillis)
}

func (filter *replayFilter) seen(first, second, nowMillis uint64) bool {
	filter.once.Do(filter.initialize)
	shard := &filter.shards[first&filter.shardMask]
	setIdx := (first >> filter.shardShift) & filter.setMask
	tag := cmp.Or(second&replayTagMask, uint64(1))

	shard.mu.Lock()
	defer shard.mu.Unlock()

	curEpoch := nowMillis / filter.bucketDurationMillis
	if !shard.started {
		shard.maxEpoch = curEpoch
		shard.started = true
	} else if curEpoch > shard.maxEpoch {
		if curEpoch-shard.maxEpoch >= filter.windowBuckets {
			clear(shard.sets)
		}
		shard.maxEpoch = curEpoch
	}

	effectiveEpoch16 := uint16(shard.maxEpoch)
	window := uint16(filter.windowBuckets)
	set := &shard.sets[setIdx]
	emptyIdx := -1
	oldestIdx := 0
	oldestAge := uint16(0)
	for i := range replaySetWays {
		entry := set.entries[i]
		if entry == 0 {
			if emptyIdx < 0 {
				emptyIdx = i
			}
			continue
		}
		age := effectiveEpoch16 - uint16(entry>>replayTagBits)
		if age >= window {
			set.entries[i] = 0
			if emptyIdx < 0 {
				emptyIdx = i
			}
			continue
		}
		if entry&replayTagMask == tag {
			return true
		}
		if age > oldestAge {
			oldestAge = age
			oldestIdx = i
		}
	}

	packed := (uint64(effectiveEpoch16) << replayTagBits) | tag
	switch {
	case emptyIdx >= 0:
		set.entries[emptyIdx] = packed
	case oldestAge > 0:
		set.entries[oldestIdx] = packed
	default:
		set.entries[shard.evictCursor&(replaySetWays-1)] = packed
		shard.evictCursor++
	}
	return false
}

// +checklocksignore
func (filter *replayFilter) initialize() {
	if filter.entries <= 0 {
		filter.entries = replayDefaultControlEntries
	}
	if filter.bucketDurationMillis == 0 {
		filter.bucketDurationMillis = replayBucketDurationMillis
	}
	if filter.windowBuckets == 0 {
		filter.windowBuckets = replayBucketCount
	}
	totalSets := nextPowerOfTwo(max(filter.entries/replaySetWays, 1))
	shardCount := nextPowerOfTwo(max(parallelism.Workers(totalSets), 1))
	if shardCount > totalSets {
		shardCount = totalSets
	}
	setsPerShard := nextPowerOfTwo(max(totalSets/shardCount, 1))
	filter.shards = make([]replayShard, shardCount)
	backing := make([]replaySet, shardCount*setsPerShard)
	for i := range filter.shards {
		start := i * setsPerShard
		filter.shards[i].sets = backing[start : start+setsPerShard : start+setsPerShard]
	}
	filter.shardMask = uint64(shardCount - 1)
	filter.shardShift = uint(bits.TrailingZeros64(uint64(shardCount)))
	filter.setMask = uint64(setsPerShard - 1)
}

func nextPowerOfTwo(v int) int {
	if v <= 1 {
		return 1
	}
	return 1 << bits.Len(uint(v-1))
}

func (s *Service) replayDestinationDomain(tag uint64, hash foundation.Hash) uint64 {
	v0, v1, v2, v3 := sipInit128(s.replaySalt0, s.replaySalt1)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, tag)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, binary.LittleEndian.Uint64(hash[0:8]))
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, binary.LittleEndian.Uint64(hash[8:16]))
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, binary.LittleEndian.Uint64(hash[16:24]))
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, binary.LittleEndian.Uint64(hash[24:32]))
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, uint64(40)<<56)
	first, _ := sipFinalize128(v0, v1, v2, v3)
	return first
}

func (s *Service) replaySourceDomain(source I2NPSource) uint64 {
	if source.InboundOwner != (foundation.Hash{}) {
		return s.replayDestinationDomain(replayDomainClientInbound, source.InboundOwner)
	}
	if source.Exploratory {
		return replayDomainExploratory
	}
	if source.Transit {
		return replayDomainTransit
	}
	return replayDomainRouterDirect
}

func (s *Service) replayOneTimeReplyDomain(source I2NPSource) uint64 {
	v0, v1, v2, v3 := sipInit128(s.replaySalt0, s.replaySalt1)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, replayDomainOneTimeReply)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, s.replaySourceDomain(source))
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, uint64(16)<<56)
	first, _ := sipFinalize128(v0, v1, v2, v3)
	return first
}

func (s *Service) replayHashes(scope replayScope, domain uint64, msgType foundation.I2NPMessageType, id uint32, expiration uint64) (uint64, uint64) {
	v0, v1, v2, v3 := sipInit128(s.replaySalt0, s.replaySalt1)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, domain)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, (uint64(scope)<<40)|(uint64(msgType)<<32)|uint64(id))
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, expiration)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, uint64(24)<<56)
	return sipFinalize128(v0, v1, v2, v3)
}

func (s *Service) replayTunnelDataHashes(domain uint64, id uint32, expiration uint64, payload []byte) (uint64, uint64) {
	v0, v1, v2, v3 := sipInit128(s.replaySalt0, s.replaySalt1)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, domain)
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, (uint64(replayTunnelData)<<40)|(uint64(foundation.I2NPTunnelData)<<32)|uint64(id))
	v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, expiration)
	if len(payload) >= 20 {
		v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, uint64(binary.BigEndian.Uint32(payload[0:4])))
		v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, binary.BigEndian.Uint64(payload[4:12]))
		v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, binary.BigEndian.Uint64(payload[12:20]))
		v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, uint64(48)<<56)
	} else {
		v0, v1, v2, v3 = sipAbsorb(v0, v1, v2, v3, uint64(24)<<56)
	}
	return sipFinalize128(v0, v1, v2, v3)
}

func sipInit128(k0, k1 uint64) (uint64, uint64, uint64, uint64) {
	return k0 ^ 0x736f6d6570736575,
		k1 ^ 0x646f72616e646f6d ^ 0xee,
		k0 ^ 0x6c7967656e657261,
		k1 ^ 0x7465646279746573
}

func sipAbsorb(v0, v1, v2, v3, m uint64) (uint64, uint64, uint64, uint64) {
	v3 ^= m
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0 ^= m
	return v0, v1, v2, v3
}

func sipFinalize128(v0, v1, v2, v3 uint64) (uint64, uint64) {
	v2 ^= 0xee
	for range 4 {
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	}
	first := v0 ^ v1 ^ v2 ^ v3
	v1 ^= 0xdd
	for range 4 {
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	}
	second := v0 ^ v1 ^ v2 ^ v3
	return first, second
}

func sipRound(v0, v1, v2, v3 uint64) (uint64, uint64, uint64, uint64) {
	v0 += v1
	v1 = bits.RotateLeft64(v1, 13) ^ v0
	v0 = bits.RotateLeft64(v0, 32)
	v2 += v3
	v3 = bits.RotateLeft64(v3, 16) ^ v2
	v0 += v3
	v3 = bits.RotateLeft64(v3, 21) ^ v0
	v2 += v1
	v1 = bits.RotateLeft64(v1, 17) ^ v2
	v2 = bits.RotateLeft64(v2, 32)
	return v0, v1, v2, v3
}
