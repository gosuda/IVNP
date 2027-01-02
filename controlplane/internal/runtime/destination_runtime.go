package noderuntime

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/observability"
	"gosuda.org/ivnp/state"
)

var (
	ErrDestinationExists   = errors.New("daemon: destination name already exists")
	ErrDestinationPolicy   = errors.New("daemon: invalid destination policy")
	ErrDestinationName     = errors.New("daemon: invalid destination name")
	ErrDestinationCreation = errors.New("daemon: destination creation unavailable")
)

// DestinationPolicyKind selects the publication format (public LeaseSet2 or encrypted ELS2).
type DestinationPolicyKind uint8

const (
	DestinationPublicLS2 DestinationPolicyKind = iota
	DestinationEncryptedNone
	DestinationEncryptedDH
	DestinationEncryptedPSK
)

// DestinationPolicy configures access control and publication settings for a local destination.
type DestinationPolicy struct {
	Kind        DestinationPolicyKind
	Secret      []byte
	DHClients   [][32]byte
	PSKClients  [][32]byte
	CryptoTypes []foundation.CryptoKeyType
}

// DestinationAttachment attaches a destination runtime to an externally owned
// L4 TunnelNetwork and DomainRouteTable for cross-network MigrationDomain
// coordination while keeping L3 DestinationSpec free of dataplane imports.
type DestinationAttachment struct {
	NetworkName     string
	SharedStreaming *dataplane.StreamingTunnelTunnelNetwork
	SharedSender    dataplane.StreamingTunnelTunnelSender
	BeforeRelease   func()
	OnPreparedRoute func(remote foundation.Hash, exec *dataplane.RouterPreparedRouteSender)
}

// AttachedDestination extends DestinationEndpoint with control-plane hooks used
// by L7 MigrationCoordinator to coordinate cross-network roaming.
type AttachedDestination interface {
	destination.DestinationEndpoint
	destination.ReadyDestinationEndpoint
	destination.PreparingDestinationEndpoint
	PrepareHandshake(ctx context.Context, target foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error)
	Execution() *dataplane.RouterPreparedRouteSender
	PoolReadyCounts() (inbound, outbound int)
	TunnelPolicy() destination.TunnelPoolConfig
	RetireFailedRemote(remote foundation.Hash, cause error)
	ClearFailurePenalties()
	ObserveRouteRTT(remote foundation.Hash, rtt time.Duration)
	ObserveRoutePacketOutcome(remote foundation.Hash, sent, retransmitted uint64)
}

// Validate checks whether the destination policy settings are valid.
func (p DestinationPolicy) Validate() error {
	if len(p.Secret) > 0xffff || len(p.DHClients) > 0xffff || len(p.PSKClients) > 0xffff {
		return ErrDestinationPolicy
	}
	clients := len(p.DHClients) + len(p.PSKClients)
	if clients > 0xffff || 1+32+2+40*clients+33 >= foundation.NetworkDatabaseMaxLeaseSetBytes {
		return ErrDestinationPolicy
	}
	if len(p.CryptoTypes) > 3 {
		return ErrDestinationPolicy
	}
	if len(p.CryptoTypes) > 0 {
		var seen [8]bool
		for _, ct := range p.CryptoTypes {
			if ct != foundation.CryptoX25519 && ct != foundation.CryptoMLKEM768X25519 && ct != foundation.CryptoMLKEM1024X25519 {
				return ErrDestinationPolicy
			}
			if seen[ct] {
				return ErrDestinationPolicy
			}
			seen[ct] = true
		}
	}
	switch p.Kind {
	case DestinationPublicLS2:
		if len(p.Secret) != 0 || clients != 0 {
			return ErrDestinationPolicy
		}
	case DestinationEncryptedNone:
		if clients != 0 {
			return ErrDestinationPolicy
		}
	case DestinationEncryptedDH:
		if len(p.DHClients) == 0 || len(p.PSKClients) != 0 {
			return ErrDestinationPolicy
		}
	case DestinationEncryptedPSK:
		if len(p.PSKClients) == 0 || len(p.DHClients) != 0 {
			return ErrDestinationPolicy
		}
	default:
		return ErrDestinationPolicy
	}
	return nil
}

func (p DestinationPolicy) durable() *state.SecureStateEncryptedLeaseSetPolicy {
	if p.Kind == DestinationPublicLS2 {
		return nil
	}
	return &state.SecureStateEncryptedLeaseSetPolicy{
		Secret:     append([]byte(nil), p.Secret...),
		DHClients:  append([][32]byte(nil), p.DHClients...),
		PSKClients: append([][32]byte(nil), p.PSKClients...),
	}
}

type destinationBuildReplyRegistry struct {
	mu sync.RWMutex
	// +checklocks:mu
	next uint64
	// +checklocks:mu
	handlers []destinationBuildReplyRegistration
}

type destinationBuildReplyRegistration struct {
	id      uint64
	owner   foundation.Hash
	handler *tunnel.BuildManager
}

func (r *destinationBuildReplyRegistry) register(handler *tunnel.BuildManager) func() {
	return r.registerFor(foundation.Hash{}, handler)
}

func (r *destinationBuildReplyRegistry) registerFor(owner foundation.Hash, handler *tunnel.BuildManager) func() {
	if r == nil || handler == nil {
		return func() {}
	}
	r.mu.Lock()
	r.next++
	id := r.next
	r.handlers = append(r.handlers, destinationBuildReplyRegistration{id: id, owner: owner, handler: handler})
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			for index := range r.handlers {
				if r.handlers[index].id == id {
					copy(r.handlers[index:], r.handlers[index+1:])
					r.handlers[len(r.handlers)-1] = destinationBuildReplyRegistration{}
					r.handlers = r.handlers[:len(r.handlers)-1]
					break
				}
			}
			r.mu.Unlock()
		})
	}
}

func (r *destinationBuildReplyRegistry) HandleInboundReply(message foundation.I2NPMessage) error {
	if r == nil {
		return tunnel.ErrBuildPending
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		err := registration.handler.HandleInboundReply(message)
		if !errors.Is(err, tunnel.ErrBuildPending) {
			return err
		}
	}
	return tunnel.ErrBuildPending
}

func (r *destinationBuildReplyRegistry) HandleReply(message foundation.I2NPMessage) error {
	if r == nil {
		return tunnel.ErrBuildPending
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		err := registration.handler.HandleReply(message)
		if !errors.Is(err, tunnel.ErrBuildPending) {
			return err
		}
	}
	return tunnel.ErrBuildPending
}

func (r *destinationBuildReplyRegistry) HandleReplyFor(owner foundation.Hash, message foundation.I2NPMessage) error {
	if r == nil {
		return tunnel.ErrBuildPending
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		if registration.owner != owner {
			continue
		}
		err := registration.handler.HandleReply(message)
		if !errors.Is(err, tunnel.ErrBuildPending) {
			return err
		}
	}
	return tunnel.ErrBuildPending
}

type destinationRequestRegistry struct {
	mu sync.RWMutex
	// +checklocks:mu
	next uint64
	// +checklocks:mu
	handlers []destinationRequestRegistration
}

type destinationRequestRegistration struct {
	id      uint64
	owner   foundation.Hash
	handler *netdb.RequestManager
}

func (r *destinationRequestRegistry) register(handler *netdb.RequestManager) func() {
	return r.registerFor(foundation.Hash{}, handler)
}

func (r *destinationRequestRegistry) registerFor(owner foundation.Hash, handler *netdb.RequestManager) func() {
	if r == nil || handler == nil {
		return func() {}
	}
	r.mu.Lock()
	r.next++
	id := r.next
	r.handlers = append(r.handlers, destinationRequestRegistration{id: id, owner: owner, handler: handler})
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			for index := range r.handlers {
				if r.handlers[index].id == id {
					copy(r.handlers[index:], r.handlers[index+1:])
					r.handlers[len(r.handlers)-1] = destinationRequestRegistration{}
					r.handlers = r.handlers[:len(r.handlers)-1]
					break
				}
			}
			r.mu.Unlock()
		})
	}
}

func (r *destinationRequestRegistry) HandleDatabaseSearchReply(ctx context.Context, reply foundation.I2NPDatabaseSearchReplyMessage) {
	if r == nil {
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		registration.handler.HandleDatabaseSearchReply(ctx, reply)
	}
}

func (r *destinationRequestRegistry) HandleDatabaseSearchReplyFor(ctx context.Context, owner foundation.Hash, reply foundation.I2NPDatabaseSearchReplyMessage) {
	if r == nil {
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		if registration.owner == owner {
			registration.handler.HandleDatabaseSearchReply(ctx, reply)
		}
	}
}

func (r *destinationRequestRegistry) ExpectsDatabaseStore(store foundation.I2NPDatabaseStoreMessage) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		if registration.handler.ExpectsDatabaseStore(store) {
			return true
		}
	}
	return false
}

func (r *destinationRequestRegistry) ExpectsDatabaseStoreFor(owner foundation.Hash, store foundation.I2NPDatabaseStoreMessage) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		if registration.owner == owner && registration.handler.ExpectsDatabaseStore(store) {
			return true
		}
	}
	return false
}

func (r *destinationRequestRegistry) HandleDatabaseStore(ctx context.Context, store foundation.I2NPDatabaseStoreMessage) {
	if r == nil {
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		registration.handler.HandleDatabaseStore(ctx, store)
	}
}

func (r *destinationRequestRegistry) HandleDatabaseStoreFor(ctx context.Context, owner foundation.Hash, store foundation.I2NPDatabaseStoreMessage) {
	if r == nil {
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, registration := range r.handlers {
		if registration.owner == owner {
			registration.handler.HandleDatabaseStore(ctx, store)
		}
	}
}

func (r *destinationRequestRegistry) Close() error {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	handlers := append([]destinationRequestRegistration(nil), r.handlers...)
	r.mu.RUnlock()
	var result error
	for _, registration := range handlers {
		result = errors.Join(result, registration.handler.Close())
	}
	return result
}

type destinationPublisherRegistry struct {
	mu sync.RWMutex
	// +checklocks:mu
	next uint64
	// +checklocks:mu
	publishers []destinationPublisherRegistration
}

type destinationPublisherRegistration struct {
	id        uint64
	publisher netdb.ConfirmedPublisher
}

func (r *destinationPublisherRegistry) register(publisher netdb.ConfirmedPublisher) func() {
	if r == nil || publisher == nil {
		return func() {}
	}
	r.mu.Lock()
	r.next++
	id := r.next
	r.publishers = append(r.publishers, destinationPublisherRegistration{id: id, publisher: publisher})
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			for index := range r.publishers {
				if r.publishers[index].id == id {
					copy(r.publishers[index:], r.publishers[index+1:])
					r.publishers[len(r.publishers)-1] = destinationPublisherRegistration{}
					r.publishers = r.publishers[:len(r.publishers)-1]
					break
				}
			}
			r.mu.Unlock()
		})
	}
}

func (r *destinationPublisherRegistry) Maintain(ctx context.Context) (int, error) {
	if r == nil {
		return 0, nil
	}
	var inline [2]netdb.ConfirmedPublisher
	var publishers []netdb.ConfirmedPublisher
	r.mu.RLock()
	n := len(r.publishers)
	if n == 0 {
		r.mu.RUnlock()
		return 0, nil
	}
	if n <= len(inline) {
		for i, registration := range r.publishers {
			inline[i] = registration.publisher
		}
		publishers = inline[:n]
	} else {
		publishers = make([]netdb.ConfirmedPublisher, n)
		for i, registration := range r.publishers {
			publishers[i] = registration.publisher
		}
	}
	r.mu.RUnlock()
	if len(publishers) <= len(inline) {
		var sent int
		var result error
		for _, publisher := range publishers {
			count, err := publisher.Maintain(ctx)
			sent += count
			result = errors.Join(result, err)
		}
		return sent, result
	}
	workers := parallelism.Workers(len(publishers))
	jobs := make(chan netdb.ConfirmedPublisher)
	results := make(chan struct {
		sent int
		err  error
	}, len(publishers))
	var group sync.WaitGroup
	group.Add(workers)
	for range workers {
		go func() {
			defer group.Done()
			for publisher := range jobs {
				count, err := publisher.Maintain(ctx)
				results <- struct {
					sent int
					err  error
				}{sent: count, err: err}
			}
		}()
	}
	for _, publisher := range publishers {
		jobs <- publisher
	}
	close(jobs)
	group.Wait()
	close(results)
	var sent int
	var result error
	for outcome := range results {
		sent += outcome.sent
		result = errors.Join(result, outcome.err)
	}
	return sent, result
}

type destinationRuntimeFactory struct {
	cfg                      *state.ConfigurationOperating
	database                 *netdb.Database
	service                  *dataplane.RouterService
	tunnels                  *dataplane.TunnelRuntime
	destinations             *dataplane.RouterDestinationManager
	replyKeys                *dataplane.GarlicReplyKeyRegistry
	creatorBudget            *tunnel.CreatorBudget
	replySender              *router.BuildReplySender
	transport                dataplane.TunnelSender
	staticPrivate            []byte
	preferredPeers           []foundation.Hash
	profiles                 *tunnel.PeerProfiles
	eligible                 func(foundation.Hash) bool
	connected                func(foundation.Hash) bool
	canDialDirect            func(foundation.Hash) bool
	punchCoord               *router.DirectPunchCoordinator
	responders               *netdb.ResponderProfiles
	now                      func() uint64
	clockNow                 func() time.Time
	garlicReceiver           *dataplane.RouterGarlicReceiver
	status                   *router.DeliveryStatusMux
	buildReplies             *destinationBuildReplyRegistry
	requests                 *destinationRequestRegistry
	publishers               *destinationPublisherRegistry
	publicationTokens        *netdb.PublicationTokenRegistry
	metrics                  *observability.Registry
	logger                   *slog.Logger
	onNetDBDeadlineChange    func()
	requestTunnelMaintenance func(*destinationRuntime)
	prepareTunnel            func(context.Context, foundation.Hash) error
	seedRouterInfo           tunnel.RouterInfoSeeder
	awaitControl             func(context.Context) error
	stats                    *tunnel.BuildStatistics
	localRouter              foundation.Hash
	allowUnknownTransports   bool
}

func shouldPublishToLocalFloodfill(cfg *state.ConfigurationOperating, dialOnly bool) bool {
	if cfg == nil || dialOnly || !cfg.Router.Floodfill {
		return false
	}
	// Never mirror locally owned destinations into the public floodfill SubDB
	// on public I2P (netId=2 or NetworkProfilePublic) so remote floodfill
	// probes cannot identify the hosting router.
	if cfg.Network.ID == 2 || cfg.Network.Profile == "" || cfg.Network.Profile == state.ConfigurationNetworkProfilePublic {
		return false
	}
	// Mirror only on private single-floodfill topologies (MinRouters == 1 &&
	// LeaseSetFloodfillK == 1, including default NetworkProfileDirect meshes
	// and 2-node/star-hub private overlays) where no second remote floodfill is
	// guaranteed to answer peer DatabaseLookups under strict Client SubDB
	// reverse isolation.
	return cfg.NetDB.MinRouters == 1 && cfg.NetDB.LeaseSetFloodfillK == 1
}

type destinationRequestPath struct {
	pool       *tunnel.Pool
	tunnels    *dataplane.TunnelRuntime
	maintainer *tunnel.PairedPoolMaintainer
	now        func() uint64
}

func (p destinationRequestPath) validEntry(now uint64) func(tunnel.Entry) bool {
	return func(entry tunnel.Entry) bool {
		if p.pool == nil || p.tunnels == nil {
			return false
		}
		live, found := p.pool.Get(entry.ID, now)
		circuit, installed := p.tunnels.InspectCircuit(entry.ID)
		return found && installed && live.Owner == p.pool.Owner() && circuit.Owner == live.Owner && circuit.Token == live.Circuit
	}
}

func (p destinationRequestPath) Pair(now uint64) (tunnel.CircuitPair, bool) {
	if p.maintainer == nil || p.pool == nil || p.tunnels == nil {
		return tunnel.CircuitPair{}, false
	}
	return p.maintainer.PairMatching(now, p.validEntry(now))
}

func (p destinationRequestPath) PeekPair(now uint64) (tunnel.CircuitPair, bool) {
	if p.maintainer == nil || p.pool == nil || p.tunnels == nil {
		return tunnel.CircuitPair{}, false
	}
	return p.maintainer.PeekPairMatching(now, p.validEntry(now))
}

func (p destinationRequestPath) ReplyPair(now uint64) (tunnel.CircuitPair, bool) {
	if p.maintainer == nil || p.pool == nil || p.tunnels == nil {
		return tunnel.CircuitPair{}, false
	}
	return p.maintainer.ReplyPairMatching(now, p.validEntry(now))
}

func (p destinationRequestPath) SendBlock(ctx context.Context, id uint32, block dataplane.TunnelBlock) error {
	entry, found := p.pool.Get(id, p.now())
	if !found || entry.Direction != tunnel.Outbound || entry.Owner != p.pool.Owner() {
		return dataplane.TunnelErrCircuitNotFound
	}
	return p.tunnels.SendBlockPrepared(ctx, entry.Circuit, block)
}

const unlimitedAdvertisedBandwidthBPS = 100 << 20 // 100 MiB/s ('X' router bandwidth tier)

func effectiveAdvertisedBandwidth(cfg state.ConfigurationTunnel) int {
	if cfg.DisableBandwidthLimit {
		return unlimitedAdvertisedBandwidthBPS
	}
	return cmp.Or(cfg.BandwidthRateBytesPerSecond, 1<<20)
}

func deriveOutboundCryptoTypes(configured []foundation.CryptoKeyType) []foundation.CryptoKeyType {
	if len(configured) == 0 {
		return nil
	}
	hasX25519 := slices.Contains(configured, foundation.CryptoX25519)
	if !hasX25519 {
		// PQ-only configuration explicitly excludes classical X25519: enforce the
		// configured PQ suite order fail-closed on outbound negotiations as well.
		return append([]foundation.CryptoKeyType(nil), configured...)
	}
	idx7 := slices.Index(configured, foundation.CryptoMLKEM1024X25519)
	idx6 := slices.Index(configured, foundation.CryptoMLKEM768X25519)
	if idx7 >= 0 && (idx6 < 0 || idx7 < idx6) {
		return []foundation.CryptoKeyType{
			foundation.CryptoMLKEM1024X25519,
			foundation.CryptoMLKEM768X25519,
			foundation.CryptoX25519,
		}
	}
	return []foundation.CryptoKeyType{
		foundation.CryptoMLKEM768X25519,
		foundation.CryptoMLKEM1024X25519,
		foundation.CryptoX25519,
	}
}

func (f *destinationRuntimeFactory) create(name string, local *foundation.LocalDestination, policy *state.SecureStateEncryptedLeaseSetPolicy, remotePolicies []state.SecureStateRemoteELSAuthorization, requestedCrypto []uint16, requestedTunnels *destination.TunnelPoolConfig, requestedBandwidth *destination.BandwidthLimit, dialOnly bool, routePolicy destination.RoutePolicy, onPeerRouteChanged func(destination.PeerRouteSnapshot), attach *DestinationAttachment, onRelease func(*destinationRuntime)) (*destinationRuntime, error) {
	createSelected := f == nil || f.cfg == nil || local == nil || f.database == nil || f.service == nil || f.tunnels == nil || f.destinations == nil || f.replyKeys == nil || f.replySender == nil || f.transport == nil || f.profiles == nil || f.now == nil || f.clockNow == nil || f.garlicReceiver == nil || f.status == nil || f.buildReplies == nil || f.requests == nil
	if !createSelected {
		createSelected = f.publishers == nil
	}
	if createSelected {
		if local != nil {
			local.ReleaseSensitive()
		}
		return nil, ErrDestinationCreation
	}
	releaseDestination := true
	defer func() {
		if releaseDestination {
			local.ReleaseSensitive()
		}
	}()
	outboundHops := f.cfg.Tunnel.Hops
	outboundZeroHop := f.cfg.Tunnel.ZeroHop || f.cfg.Tunnel.OutboundZeroHop
	if outboundZeroHop {
		outboundHops = 0
	}
	tunnelPolicy := destination.TunnelPoolConfig{
		Inbound:     destination.TunnelDirectionConfig{Hops: f.cfg.Tunnel.Hops, ZeroHop: f.cfg.Tunnel.ZeroHop, Count: f.cfg.Tunnel.ClientInboundTarget},
		Outbound:    destination.TunnelDirectionConfig{Hops: outboundHops, ZeroHop: outboundZeroHop, Count: f.cfg.Tunnel.ClientOutboundTarget},
		RenewBefore: f.cfg.Tunnel.RenewBefore,
	}
	capacity := f.cfg.Tunnel.ClientPoolCapacity
	lifetime := f.cfg.Tunnel.Lifetime
	buildPending := f.cfg.Tunnel.BuildPendingCapacity
	if requestedTunnels != nil {
		tunnelPolicy = *requestedTunnels
		if err := validateDestinationTunnels(tunnelPolicy); err != nil {
			return nil, err
		}
		if tunnelPolicy.BuildPendingCapacity > 0 {
			buildPending = tunnelPolicy.BuildPendingCapacity
		}
		capacity = 2 * (tunnelPolicy.Inbound.Count + tunnelPolicy.Inbound.Backup + tunnelPolicy.Outbound.Count + tunnelPolicy.Outbound.Backup)
		lifetime = 10 * time.Minute
	}

	var effectiveCrypto []uint16
	if len(requestedCrypto) > 0 {
		effectiveCrypto = append([]uint16(nil), requestedCrypto...)
	} else if len(f.cfg.Router.LeaseSetEncTypes) > 0 {
		effectiveCrypto = append([]uint16(nil), f.cfg.Router.LeaseSetEncTypes...)
	}
	ratchetCfg := dataplane.GarlicRatchetConfig{Metrics: f.metrics}
	if len(effectiveCrypto) > 0 {
		ratchetCfg.CryptoTypes = append([]uint16(nil), effectiveCrypto...)
	}
	if useDedicatedThroughputProfile(f.cfg.Network) {
		// DedicatedStreamingProfile starts at cwnd=16 and grows to 512; size
		// the initial and maximum receive tag windows so burst loss + RTO
		// waves cannot overrun a 64-tag initial window before highWater grows.
		ratchetCfg.InitialTagWindow = 256
		ratchetCfg.TagLookahead = 1024
		if f.cfg.Network.Profile != state.ConfigurationNetworkProfileClient && f.cfg.VQUIC.HighThroughput {
			ratchetCfg.TagLookahead = 2048
			ratchetCfg.DHRatchetMessages = 16384
			ratchetCfg.MaxPreviousInboundSets = 4
		}
	}
	ratchet, err := dataplane.GarlicNewRatchetManager(local, ratchetCfg)
	if err != nil {
		return nil, err
	}
	releaseRatchet := true
	defer func() {
		if releaseRatchet {
			ratchet.ReleaseSensitive()
		}
	}()

	owner := local.Hash()
	preferredPeers := append([]foundation.Hash(nil), f.preferredPeers...)
	if len(preferredPeers) > 1 {
		// Spread destination LeaseSet publication across the verified bootstrap
		// responders instead of making every destination target the same
		// floodfill first.
		offset := 1 + int(owner[0])%(len(preferredPeers)-1)
		preferredPeers = append(preferredPeers[offset:], preferredPeers[:offset]...)
	}
	pool := tunnel.NewOwnedPool(owner, capacity)
	var runtime *destinationRuntime
	profiles := f.profiles
	build, err := tunnel.NewBuildManager(tunnel.BuildManagerConfig{
		Runtime: f.tunnels, Pool: pool, Sender: f.transport, ReplyKeys: f.replyKeys, ReplySender: f.replySender,
		LocalRouter: f.localRouter, StaticPrivate: f.staticPrivate,
		StaticKeyLookup: tunnel.NewNetDBBuildStaticKeyLookup(f.database.Routers()),
		Bandwidth: func(tunnel.ShortBuildRequest) uint32 {
			return uint32(effectiveAdvertisedBandwidth(f.cfg.Tunnel) / 1024)
		},
		LocalDelivery: func(message foundation.I2NPMessage) error {
			return f.service.HandleDestinationInboundI2NP(owner, message, f.now(), false)
		},
		Now: f.now, MaxPending: buildPending, Profiles: profiles, Logger: f.logger, Metrics: f.metrics,
		CreatorBudget: f.creatorBudget, Stats: f.stats,
		OnBuildEvent: func() {
			if runtime != nil {
				runtime.notifyChanged()
				if f.requestTunnelMaintenance != nil {
					f.requestTunnelMaintenance(runtime)
				}
			}
		},
	})
	if err != nil {
		return nil, err
	}
	releaseBuild := true
	defer func() {
		if releaseBuild {
			build.ReleaseSensitive()
		}
	}()
	ipRestriction := tunnelIPRestriction(*f.cfg)
	inboundSource, err := tunnel.NewNetDBInboundBuildSource(tunnel.NetDBInboundBuildSourceConfig{
		Table: f.database.Routers(), Profiles: profiles, LocalRouter: f.localRouter,
		Hops: tunnelPolicy.Inbound.Hops, ZeroHop: tunnelPolicy.Inbound.ZeroHop,
		Lifetime: uint64(lifetime.Milliseconds()), CircuitID: randomNonZeroID, TunnelID: randomNonZeroID,
		Eligible: f.eligible, Connected: f.connected, CandidateLimit: daemonTunnelBuildCandidates,
		IPRestriction: ipRestriction, AllowUnknownTransports: f.allowUnknownTransports,
	})
	if err != nil {
		return nil, fmt.Errorf("create destination inbound build source: %w", err)
	}
	outboundSource, err := tunnel.NewNetDBOutboundBuildSource(tunnel.NetDBOutboundBuildSourceConfig{
		Table: f.database.Routers(), Profiles: profiles, LocalRouter: f.localRouter,
		Hops: tunnelPolicy.Outbound.Hops, ZeroHop: tunnelPolicy.Outbound.ZeroHop,
		Lifetime: uint64(lifetime.Milliseconds()), CircuitID: randomNonZeroID, TunnelID: randomNonZeroID,
		Eligible: f.eligible, Connected: f.connected, CandidateLimit: daemonTunnelBuildCandidates,
		IPRestriction: ipRestriction, AllowUnknownTransports: f.allowUnknownTransports,
	})
	if err != nil {
		return nil, fmt.Errorf("create destination outbound build source: %w", err)
	}
	raceOverprovision := 0
	fastProfile := f.cfg.Network.Profile == state.ConfigurationNetworkProfileDedicated ||
		f.cfg.Network.Profile == state.ConfigurationNetworkProfileClient
	if fastProfile && !tunnelPolicy.Inbound.ZeroHop && tunnelPolicy.Inbound.Hops == 1 {
		raceOverprovision = 2
	}
	maintainer, err := tunnel.NewPairedPoolMaintainer(tunnel.PairedPoolMaintainerConfig{
		Pool: pool, Runtime: f.tunnels, Builder: build, InboundSource: inboundSource, OutboundSource: outboundSource,
		Now: f.now, InboundTarget: tunnelPolicy.Inbound.Count, OutboundTarget: tunnelPolicy.Outbound.Count,
		InboundBackup: tunnelPolicy.Inbound.Backup, OutboundBackup: tunnelPolicy.Outbound.Backup,
		RenewBefore:            uint64(tunnelPolicy.RenewBefore.Milliseconds()),
		BootstrapParallelLimit: build.ParallelLimit(tunnel.Inbound, min(2, tunnelPolicy.Inbound.Count)),
		RaceOverprovision:      raceOverprovision,
		OnInboundBackupPromoted: func() {
			if runtime != nil {
				runtime.notifyChanged()
				if f.requestTunnelMaintenance != nil {
					f.requestTunnelMaintenance(runtime)
				}
			}
		},
	})
	if err != nil {
		return nil, err
	}
	releaseMaintainer := true
	defer func() {
		if releaseMaintainer {
			_ = maintainer.Close()
		}
	}()
	health, err := tunnel.NewHealth(tunnel.HealthConfig{
		Runtime: f.tunnels, Pool: pool, Maintainer: maintainer, Profiles: profiles, Metrics: f.metrics, Now: f.now,
		Timeout: healthProbeTimeout(*f.cfg), MinProbeInterval: healthProbeMinInterval(*f.cfg),
		MaxPending: buildPending, FailureThreshold: healthProbeFailureThreshold(*f.cfg),
		ProbeBeforeActivity: f.cfg.Router.Transit || useDedicatedThroughputProfile(f.cfg.Network),
	})
	if err != nil {
		return nil, err
	}
	releaseHealth := true
	defer func() {
		if releaseHealth {
			_ = health.Close()
		}
	}()
	ownerGen := f.database.RegisterPrivateSubDB(owner)
	releaseSubDB := true
	defer func() {
		if releaseSubDB {
			f.database.RemovePrivateSubDB(owner)
		}
	}()
	requestPath := destinationRequestPath{pool: pool, tunnels: f.tunnels, maintainer: maintainer, now: f.now}
	replyRoute := daemonReplyRoute{maintainer: requestPath, now: f.now}
	requests, err := netdb.NewRequestManager(f.database, muxRequestSender{
		owner: owner, ownerGen: ownerGen,
		sender: f.transport, tunnels: requestPath, pairs: requestPath, now: f.now, replyKeys: f.replyKeys,
		private:             true,
		staticKeyLookup:     tunnel.NewNetDBBuildStaticKeyLookup(f.database.Routers()),
		seedReplyRouterInfo: f.seedRouterInfo,
	}, replyRoute, netdb.RequestManagerConfig{
		Owner:    owner,
		Capacity: f.cfg.NetDB.LookupCapacity, MaxCandidates: daemonNetDBLookupCandidates, MaxWaiters: 64,
		TimeoutMillis: daemonDestinationNetDBLookupTimeoutMillis, HedgeTimeoutMillis: netdbHedgeTimeoutMillis(f.cfg.Network, tunnelPolicy),
		Now: f.now, OnDeadlineChange: f.onNetDBDeadlineChange, Metrics: f.metrics, Responders: f.responders, Logger: f.logger,
	})
	if err != nil {
		return nil, err
	}
	releaseRequests := true
	defer func() {
		if releaseRequests {
			_ = requests.Close()
		}
	}()
	remoteELS, err := remoteELSContexts(remotePolicies)
	if err != nil {
		return nil, err
	}
	defer releaseRemoteELSContexts(remoteELS)
	var txBandwidth, rxBandwidth *dataplane.RouterDestinationBandwidthLimiter
	unlimited := f.cfg.Tunnel.DisableBandwidthLimit
	rate := uint64(max(f.cfg.Tunnel.BandwidthRateBytesPerSecond, 0))
	burst := uint64(max(f.cfg.Tunnel.BandwidthBurstBytes, 0))
	if requestedBandwidth != nil {
		if requestedBandwidth.Unlimited {
			unlimited = true
		} else if requestedBandwidth.RateBytesPerSecond > 0 {
			unlimited = false
			rate = requestedBandwidth.RateBytesPerSecond
			burst = requestedBandwidth.BurstBytes
		}
	}
	if !unlimited {
		rate = cmp.Or(rate, uint64(1<<20))
		burst = cmp.Or(burst, min(max(rate*2, uint64(1<<10)), uint64(1<<30)))
		txBandwidth, err = dataplane.RouterNewDestinationBandwidthLimiter(dataplane.RouterDestinationBandwidthConfig{
			RateBytesPerSecond: rate, BurstBytes: burst, Now: f.clockNow,
		})
		if err != nil {
			return nil, err
		}
		rxBandwidth, err = dataplane.RouterNewDestinationBandwidthLimiter(dataplane.RouterDestinationBandwidthConfig{
			RateBytesPerSecond: rate, BurstBytes: burst, Now: f.clockNow,
		})
		if err != nil {
			return nil, err
		}
	}
	localDelivery := func(message foundation.I2NPMessage) error {
		return f.service.HandleDestinationInboundI2NP(owner, message, f.now(), false)
	}
	directPair := newDirectCircuitPair(
		tunnelPolicy.Path.Mode,
		owner,
		f.localRouter,
		f.tunnels,
		localDelivery,
		uint64(lifetime.Milliseconds()),
		uint64(tunnelPolicy.RenewBefore.Milliseconds()),
	)
	if directPair != nil {
		if ensureErr := directPair.Ensure(f.now()); ensureErr != nil {
			directPair.Close()
			return nil, ensureErr
		}
	}
	releaseDirect := directPair != nil
	defer func() {
		if releaseDirect && directPair != nil {
			directPair.Close()
		}
	}()
	var directOutbound func(uint64) (tunnel.Entry, bool)
	if directPair != nil {
		directOutbound = directPair.OutboundEntry
	}
	var attachNetworkName string
	var attachOnPrepared func(foundation.Hash, *dataplane.RouterPreparedRouteSender)
	var attachBeforeRelease func()
	var attachSharedStreaming *dataplane.StreamingTunnelTunnelNetwork
	var attachSharedSender dataplane.StreamingTunnelTunnelSender
	if attach != nil {
		attachNetworkName = attach.NetworkName
		attachOnPrepared = attach.OnPreparedRoute
		attachBeforeRelease = attach.BeforeRelease
		attachSharedStreaming = attach.SharedStreaming
		attachSharedSender = attach.SharedSender
	}
	var onRelayedEstablished func(foundation.Hash)
	if tunnelPolicy.Path.Mode == destination.PathDirectFirst && f.punchCoord != nil {
		onRelayedEstablished = func(remote foundation.Hash) {
			f.punchCoord.MaybeStartPunch(owner, remote)
		}
	}
	cryptoTypes := make([]foundation.CryptoKeyType, len(effectiveCrypto))
	for index, cryptoType := range effectiveCrypto {
		cryptoTypes[index] = foundation.CryptoKeyType(cryptoType)
	}
	outboundCryptoTypes := deriveOutboundCryptoTypes(cryptoTypes)
	var inspectPeerSession func(foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool)
	if inspector, ok := f.transport.(dataplane.RouterPeerSessionInspector); ok {
		inspectPeerSession = inspector.InspectPeerSession
	}
	sender, err := router.NewStreamingTunnelSender(router.StreamingTunnelSenderConfig{
		Owner: owner, LocalRouter: f.localRouter, PrepareTunnel: f.prepareTunnel, AwaitControl: f.awaitControl,
		Database: f.database, Requests: requests, Ratchet: ratchet, RemoteELS: remoteELS,
		Tunnels: f.tunnels, Pool: pool, Profiles: profiles, SeedRouterInfo: f.seedRouterInfo,
		Now: f.now, NextID: randomMessageID, Limiter: txBandwidth, Metrics: f.metrics, Logger: f.logger,
		PathPolicy: tunnelPolicy.Path, DirectOutbound: directOutbound, HasSession: f.connected, InspectPeerSession: inspectPeerSession, CanDialDirect: f.canDialDirect,
		OnRelayedEstablished: onRelayedEstablished,
		OnPeerRouteChanged:   onPeerRouteChanged,
		DirectByDefault:      tunnelPolicy.Inbound.ZeroHop && tunnelPolicy.Outbound.ZeroHop,
		RoutePolicy:          routePolicy,
		OutboundCryptoTypes:  outboundCryptoTypes,
		NetworkName:          attachNetworkName,
		OnPreparedRoute:      attachOnPrepared,
		OnOutboundUnreachable: func(entry tunnel.Entry, firstHop foundation.Hash) {
			if profiles != nil && firstHop != (foundation.Hash{}) {
				profiles.Record(firstHop, tunnel.Observation{
					Kind:     tunnel.DeliveryObservation,
					Success:  false,
					AtMillis: f.now(),
				})
			}
			if pool.Remove(entry) {
				f.tunnels.RemoveCircuit(entry.Circuit)
			}
			if runtime != nil {
				runtime.notifyChanged()
				if f.requestTunnelMaintenance != nil {
					f.requestTunnelMaintenance(runtime)
				}
			}
		},
	})
	if err != nil {
		return nil, err
	}
	releaseSender := true
	defer func() {
		if releaseSender {
			sender.ReleaseSensitive()
		}
	}()
	localLeaseSet, err := netdb.NewLocalLeaseSet2WithTypes(local, cryptoTypes)
	if err != nil {
		return nil, err
	}
	if dialOnly {
		// Proposal 123: mark client-only (DialOnly/LocalOnly) destinations with
		// FLAG_UNPUBLISHED (0x0002) so remote peers receiving the Garlic-bundled
		// LS2 cannot republish it to public floodfills.
		localLeaseSet.SetUnpublished(true)
	}
	publisherConfig := netdb.LeaseSetPublisherConfig{
		Local2: localLeaseSet, Database: f.database, InboundLeases: inboundLeaseSource{pool: pool, direct: directPair}, Sender: muxLeaseSetSender{
			sender: f.transport, tunnels: requestPath, pairs: requestPath, now: f.now,
			private:             true,
			staticKeyLookup:     tunnel.NewNetDBBuildStaticKeyLookup(f.database.Routers()),
			seedReplyRouterInfo: f.seedRouterInfo,
		},
		Discovery: requests, Sign: local.Sign, Now: f.now, Random: randomNonZeroID,
		FloodfillLimit:  cmp.Or(f.cfg.NetDB.LeaseSetFloodfillK, netdb.LeaseSetPublicationFloodfillK),
		RepublishBefore: uint64(tunnelPolicy.RenewBefore.Milliseconds()), Registry: f.publicationTokens,
		ReplyPath: daemonReplyRoute{maintainer: requestPath, now: f.now}, PreferredTargets: preferredPeers, LocalOnly: dialOnly, PublishToLocalFloodfill: shouldPublishToLocalFloodfill(f.cfg, dialOnly), Logger: f.logger,
		BeforeLocalReady: func() {
			_ = sender.RefreshLocalLeaseSet()
		},
		OnLocalStored: func() {
			if runtime != nil {
				runtime.notifyChanged()
			}
		},
		OnConfirmed: func() {
			if runtime != nil {
				runtime.notifyChanged()
			}
		},
	}
	var encrypted *netdb.LocalEncryptedLeaseSet
	if policy != nil {
		var encryptedErr error
		encrypted, encryptedErr = netdb.NewLocalEncryptedLeaseSet(local, localLeaseSet, netdb.EncryptedLeaseSetAuthorization{DHClients: policy.DHClients, PSKClients: policy.PSKClients}, policy.Secret)
		if encryptedErr != nil {
			return nil, encryptedErr
		}
		publisherConfig.Local2, publisherConfig.Encrypted = nil, encrypted
	}
	publisher, err := netdb.NewLeaseSetPublisher(publisherConfig)
	if err != nil {
		encrypted.ReleaseSensitive()
		return nil, err
	}
	runtimeCtx, runtimeCancel := context.WithCancel(context.Background())
	pubCtx, pubCancel := context.WithCancel(runtimeCtx)
	published := &destinationPublisher{
		publisher: publisher,
		sender:    sender,
		ctx:       pubCtx,
		cancel:    pubCancel,
		onLocalStored: func() {
			if runtime != nil {
				runtime.notifyChanged()
			}
		},
	}

	runtime = &destinationRuntime{name: name, local: local, tunnelPolicy: tunnelPolicy, ctx: runtimeCtx, cancel: runtimeCancel, ratchet: ratchet, pool: pool, direct: directPair, profiles: profiles, build: build, maintainer: maintainer, health: health, requests: requests, publisher: published, database: f.database, replyKeys: f.replyKeys, tunnels: f.tunnels, sender: sender, bandwidth: txBandwidth, rxBandwidth: rxBandwidth, onRelease: onRelease, now: f.now, hasPeerRouteWatcher: onPeerRouteChanged != nil}
	runtime.requestPath = requestPath
	runtime.maintenanceMu.Lock()
	runtime.unregister = append(runtime.unregister,
		f.buildReplies.registerFor(owner, build),
		f.requests.registerFor(owner, requests),
		f.status.RegisterScoped(router.DeliveryStatusScopeClient, owner, health),
		f.status.RegisterScoped(router.DeliveryStatusScopeClient, owner, published),
		f.publishers.register(published),
	)
	runtime.maintenanceMu.Unlock()
	removeGarlic, registerErr := f.garlicReceiver.RegisterDestination(owner, dataplane.RouterGarlicDestination{Ratchet: ratchet, ReserveRatchetReply: sender.ReserveRatchetReply, Limiter: rxBandwidth, OwnerGeneration: ownerGen})
	if registerErr != nil {
		runtime.release()
		releaseDestination, releaseRatchet, releaseSubDB = false, false, false
		releaseBuild, releaseSender, releaseDirect = false, false, false
		releaseMaintainer, releaseHealth, releaseRequests = false, false, false
		return nil, registerErr
	}
	runtime.maintenanceMu.Lock()
	runtime.unregister = append(runtime.unregister, removeGarlic)
	runtime.maintenanceMu.Unlock()
	streamSender := dataplane.StreamingTunnelTunnelSender(sender)
	if attachSharedSender != nil {
		streamSender = attachSharedSender
	}
	streamingCfg := dataplane.StreamingTunnelTunnelNetworkConfig{
		Destination:       local,
		Sender:            streamSender,
		HandshakeObserver: sender,
		TelemetryObserver: sender,
		Metrics:           f.metrics,
		NetworkName:       attachNetworkName,
	}
	if useDedicatedThroughputProfile(f.cfg.Network) {
		streamingCfg.Profile = dataplane.StreamingTunnelDedicatedProfile()
	}
	session, createErr := f.destinations.Create(dataplane.RouterDestinationSessionConfig{
		Streaming:         streamingCfg,
		ExternalStreaming: attachSharedStreaming,
		NetworkName:       attachNetworkName,
		Default:           name == "default",
		BeforeRelease:     attachBeforeRelease,
		Release:           runtime.release,
	})
	if createErr != nil {
		runtime.release()
		releaseDestination, releaseRatchet, releaseSubDB = false, false, false
		releaseBuild, releaseSender, releaseDirect = false, false, false
		releaseMaintainer, releaseHealth, releaseRequests = false, false, false
		return nil, createErr
	}
	runtime.session = session
	if tunnelPolicy.Path.Mode == destination.PathDirectFirst && attachSharedStreaming == nil {
		sender.SetOnPathMigrated(func(remote foundation.Hash, path destination.ConnectionPath) {
			session.NotifyPathMigrated(remote, "", path)
		})
		if f.punchCoord != nil {
			if regErr := f.punchCoord.RegisterDestination(owner, sender, session); regErr != nil {
				_ = f.destinations.Destroy(owner)
				releaseDestination, releaseRatchet, releaseSubDB = false, false, false
				releaseBuild, releaseSender, releaseDirect = false, false, false
				releaseMaintainer, releaseHealth, releaseRequests = false, false, false
				return nil, regErr
			}
			runtime.maintenanceMu.Lock()
			runtime.unregister = append(runtime.unregister, func() {
				f.punchCoord.UnregisterDestination(owner)
			})
			runtime.maintenanceMu.Unlock()
		}
	}
	releaseDestination, releaseRatchet, releaseSubDB = false, false, false
	releaseBuild, releaseSender, releaseDirect = false, false, false
	releaseMaintainer, releaseHealth, releaseRequests = false, false, false
	return runtime, nil
}

func validateDestinationTunnels(policy destination.TunnelPoolConfig) error {
	if policy.BuildPendingCapacity < 0 || policy.BuildPendingCapacity > 256 {
		return tunnel.ErrPairedMaintenanceConfig
	}
	for _, direction := range [...]destination.TunnelDirectionConfig{policy.Inbound, policy.Outbound} {
		invalidHops := direction.Hops < 0 || direction.Hops > 7 || (direction.ZeroHop && direction.Hops != 0) || (!direction.ZeroHop && direction.Hops < 1)
		if invalidHops {
			return tunnel.ErrPairedMaintenanceConfig
		}
		if direction.Count < 1 || direction.Count > 16 {
			return tunnel.ErrPairedMaintenanceConfig
		}
		validBackup := direction.Backup >= 0 && direction.Backup <= 15
		if !validBackup || direction.Count+direction.Backup > 16 {
			return tunnel.ErrPairedMaintenanceConfig
		}
	}
	switch policy.Path.Mode {
	case destination.PathRelayed:
		if policy.Path.FallbackDelay != 0 || policy.Path.FailureTTL != 0 {
			return tunnel.ErrPairedMaintenanceConfig
		}
	case destination.PathDirectFirst, destination.PathDirectOutbound:
		invalidPathTiming := policy.Inbound.ZeroHop ||
			policy.Path.FallbackDelay < 0 || policy.Path.FallbackDelay > 30*time.Second ||
			policy.Path.FailureTTL < 0 || policy.Path.FailureTTL > time.Hour
		if invalidPathTiming {
			return tunnel.ErrPairedMaintenanceConfig
		}
	default:
		return tunnel.ErrPairedMaintenanceConfig
	}
	if policy.RenewBefore < time.Second || policy.RenewBefore >= 10*time.Minute {
		return tunnel.ErrPairedMaintenanceConfig
	}
	return nil
}

// CreateDestination creates and starts a new local destination with the given name and policy.
func (d *Controller) CreateDestination(ctx context.Context, name string, policy DestinationPolicy) (DestinationSummary, error) {
	if d == nil {
		return DestinationSummary{}, net.ErrClosed
	}
	if err := policy.Validate(); err != nil {
		return DestinationSummary{}, err
	}
	if len(policy.CryptoTypes) != 0 {
		// Durable router.state does not store per-destination crypto-type overrides;
		// persisted daemon destinations inherit [router] lease_set_enc_types.
		return DestinationSummary{}, ErrDestinationPolicy
	}
	if name == "" || !utf8.ValidString(name) || len(name) > d.config.State.MaxNameBytes {
		return DestinationSummary{}, ErrDestinationName
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return DestinationSummary{}, err
	}

	d.destinationMu.Lock()
	defer d.destinationMu.Unlock()
	if d.destinationFactory == nil {
		return DestinationSummary{}, ErrDestinationCreation
	}
	if err := d.checkCreateDestinationAllowed(name); err != nil {
		return DestinationSummary{}, err
	}

	var destination *foundation.LocalDestination
	var err error
	if policy.Kind == DestinationPublicLS2 {
		destination, err = foundation.GenerateLegacyLocalDestination()
	} else {
		destination, err = foundation.GenerateEncryptedLocalDestination()
	}
	if err != nil {
		return DestinationSummary{}, err
	}
	encoded, err := destinationPrivate(destination)
	if err != nil {
		destination.ReleaseSensitive()
		return DestinationSummary{}, err
	}
	durable := policy.durable()
	defer releaseEncryptedLeaseSetPolicy(durable)

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		destination.ReleaseSensitive()
		clear(encoded)
		return DestinationSummary{}, net.ErrClosed
	}
	d.stateMu.Lock()
	if d.store == nil {
		d.stateMu.Unlock()
		d.mu.Unlock()
		destination.ReleaseSensitive()
		clear(encoded)
		return DestinationSummary{}, net.ErrClosed
	}
	previous := d.bundle
	next := d.bundle
	next.DestinationPrivate = cloneDestinationPrivate(d.bundle.DestinationPrivate)
	next.EncryptedLeaseSetPolicies = cloneEncryptedLeaseSetPolicies(d.bundle.EncryptedLeaseSetPolicies)
	next.DestinationPrivate[name] = append([]byte(nil), encoded...)
	if durable == nil {
		delete(next.EncryptedLeaseSetPolicies, name)
	} else {
		next.EncryptedLeaseSetPolicies[name] = cloneEncryptedLeaseSetPolicy(*durable)
	}
	if err = d.store.Save(next); err != nil {
		d.stateMu.Unlock()
		d.mu.Unlock()
		releaseDestinationPrivate(next.DestinationPrivate)
		releaseEncryptedLeaseSetPolicies(next.EncryptedLeaseSetPolicies)
		destination.ReleaseSensitive()
		clear(encoded)
		return DestinationSummary{}, err
	}
	d.bundle = next
	d.stateMu.Unlock()
	d.mu.Unlock()
	clear(encoded)

	runtime, err := d.destinationFactory.create(name, destination, durable, nil, nil, nil, nil, false, nil, nil, nil, d.removeClientRuntime)
	if err != nil {
		d.mu.Lock()
		d.stateMu.Lock()
		var rollbackErr error
		if d.store == nil {
			rollbackErr = net.ErrClosed
		} else {
			rollbackErr = d.store.Save(previous)
			if rollbackErr == nil {
				d.bundle = previous
			}
		}
		d.stateMu.Unlock()
		d.mu.Unlock()
		if rollbackErr == nil {
			releaseDestinationPrivate(next.DestinationPrivate)
			releaseEncryptedLeaseSetPolicies(next.EncryptedLeaseSetPolicies)
		} else {
			releaseDestinationPrivate(previous.DestinationPrivate)
			releaseEncryptedLeaseSetPolicies(previous.EncryptedLeaseSetPolicies)
		}
		return DestinationSummary{}, errors.Join(err, rollbackErr)
	}
	d.clientRuntimesMu.Lock()
	if runtime.active() {
		d.clientRuntimes = append(d.clientRuntimes, runtime)
	}
	d.clientRuntimesMu.Unlock()
	d.requestDestinationMaintenance(runtime)
	releaseDestinationPrivate(previous.DestinationPrivate)
	releaseEncryptedLeaseSetPolicies(previous.EncryptedLeaseSetPolicies)
	return DestinationSummary{Name: name, Address: runtime.local.B32(), Default: name == "default"}, nil
}

// +checklocksexclude:d.mu
func (d *Controller) checkCreateDestinationAllowed(name string) error {
	d.mu.Lock()
	closed := d.closed
	exists := d.bundle.DestinationPrivate[name] != nil || d.bundle.Destinations[name].Destination != nil
	tooMany := len(d.bundle.DestinationPrivate)+len(d.bundle.Destinations) >= d.config.State.MaxDestinations
	d.mu.Unlock()
	if closed {
		return ErrDestinationCreation
	}
	if exists {
		return ErrDestinationExists
	}
	if tooMany || d.clientRuntimeCount() >= d.config.State.MaxDestinations {
		return ErrTooManyDestinations
	}
	return nil
}

// DestroyDestination removes a named destination from persistent storage and stops its runtime.
func (d *Controller) DestroyDestination(ctx context.Context, name string) error {
	if d == nil {
		return net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	d.destinationMu.Lock()
	defer d.destinationMu.Unlock()
	var runtime *destinationRuntime
	for _, candidate := range d.clientRuntimeSnapshot() {
		if candidate.name == name && candidate.active() {
			runtime = candidate
			break
		}
	}
	if runtime == nil {
		return dataplane.RouterErrDestinationNotFound
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return net.ErrClosed
	}
	d.stateMu.Lock()
	if d.store == nil {
		d.stateMu.Unlock()
		d.mu.Unlock()
		return net.ErrClosed
	}
	previous := d.bundle
	next := d.bundle
	next.DestinationPrivate = cloneDestinationPrivate(d.bundle.DestinationPrivate)
	next.EncryptedLeaseSetPolicies = cloneEncryptedLeaseSetPolicies(d.bundle.EncryptedLeaseSetPolicies)
	next.DestinationAddressPolicies = cloneDestinationAddressPolicies(d.bundle.DestinationAddressPolicies)
	clear(next.DestinationPrivate[name])
	delete(next.DestinationPrivate, name)
	if policy, exists := next.EncryptedLeaseSetPolicies[name]; exists {
		releaseEncryptedLeaseSetPolicy(&policy)
		delete(next.EncryptedLeaseSetPolicies, name)
	}
	releaseRemoteELSAuthorizations(next.DestinationAddressPolicies[name])
	delete(next.DestinationAddressPolicies, name)
	if err := d.store.Save(next); err != nil {
		d.stateMu.Unlock()
		d.mu.Unlock()
		releaseDestinationPrivate(next.DestinationPrivate)
		releaseEncryptedLeaseSetPolicies(next.EncryptedLeaseSetPolicies)
		releaseDestinationAddressPolicies(next.DestinationAddressPolicies)
		return err
	}
	d.bundle = next
	d.stateMu.Unlock()
	d.mu.Unlock()
	if err := d.destinations.Destroy(runtime.local.Hash()); err != nil {
		d.mu.Lock()
		d.stateMu.Lock()
		var rollbackErr error
		if d.store == nil {
			rollbackErr = net.ErrClosed
		} else {
			rollbackErr = d.store.Save(previous)
			if rollbackErr == nil {
				d.bundle = previous
			}
		}
		d.stateMu.Unlock()
		d.mu.Unlock()
		if rollbackErr == nil {
			releaseDestinationPrivate(next.DestinationPrivate)
			releaseEncryptedLeaseSetPolicies(next.EncryptedLeaseSetPolicies)
			releaseDestinationAddressPolicies(next.DestinationAddressPolicies)
		} else {
			releaseDestinationPrivate(previous.DestinationPrivate)
			releaseEncryptedLeaseSetPolicies(previous.EncryptedLeaseSetPolicies)
			releaseDestinationAddressPolicies(previous.DestinationAddressPolicies)
		}
		return errors.Join(err, rollbackErr)
	}
	releaseDestinationPrivate(previous.DestinationPrivate)
	releaseEncryptedLeaseSetPolicies(previous.EncryptedLeaseSetPolicies)
	releaseDestinationAddressPolicies(previous.DestinationAddressPolicies)
	return nil
}

func cloneDestinationPrivate(source map[string][]byte) map[string][]byte {
	cloned := make(map[string][]byte, len(source)+1)
	for name, private := range source {
		cloned[name] = append([]byte(nil), private...)
	}
	return cloned
}

func cloneEncryptedLeaseSetPolicies(source map[string]state.SecureStateEncryptedLeaseSetPolicy) map[string]state.SecureStateEncryptedLeaseSetPolicy {
	cloned := make(map[string]state.SecureStateEncryptedLeaseSetPolicy, len(source)+1)
	for name, policy := range source {
		cloned[name] = cloneEncryptedLeaseSetPolicy(policy)
	}
	return cloned
}

func cloneEncryptedLeaseSetPolicy(policy state.SecureStateEncryptedLeaseSetPolicy) state.SecureStateEncryptedLeaseSetPolicy {
	return state.SecureStateEncryptedLeaseSetPolicy{
		Secret:     append([]byte(nil), policy.Secret...),
		DHClients:  append([][32]byte(nil), policy.DHClients...),
		PSKClients: append([][32]byte(nil), policy.PSKClients...),
	}
}

func releaseDestinationPrivate(destinations map[string][]byte) {
	for name, private := range destinations {
		clear(private)
		delete(destinations, name)
	}
}

func releaseEncryptedLeaseSetPolicy(policy *state.SecureStateEncryptedLeaseSetPolicy) {
	if policy == nil {
		return
	}
	clear(policy.Secret)
	for index := range policy.DHClients {
		clear(policy.DHClients[index][:])
	}
	for index := range policy.PSKClients {
		clear(policy.PSKClients[index][:])
	}
	clear(policy.DHClients)
	clear(policy.PSKClients)
	*policy = state.SecureStateEncryptedLeaseSetPolicy{}
}

func releaseEncryptedLeaseSetPolicies(policies map[string]state.SecureStateEncryptedLeaseSetPolicy) {
	for name, policy := range policies {
		releaseEncryptedLeaseSetPolicy(&policy)
		delete(policies, name)
	}
}

var (
	_ router.TunnelBuildReplyHandler       = (*destinationBuildReplyRegistry)(nil)
	_ router.ScopedTunnelBuildReplyHandler = (*destinationBuildReplyRegistry)(nil)
	_ router.NetDBRequestHandler           = (*destinationRequestRegistry)(nil)
	_ router.ScopedNetDBRequestHandler     = (*destinationRequestRegistry)(nil)
)
