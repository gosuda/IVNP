// Package ivnp embeds an in-memory-by-default I2P router and destination-owned
// stream and datagram sockets. Router construction never creates a service
// identity. RouterConfig.Networks runs one independent I2P protocol context
// per entry (the official netId=2 network and any dedicated networks), and a
// Destination bound to several networks is reachable under one address on all
// of them.
package ivnp

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/observability"
	"gosuda.org/ivnp/state"
)

type (
	Hash              = foundation.Hash
	Identity          = foundation.LocalDestination
	SigningKeyType    = foundation.SigningKeyType
	CryptoKeyType     = foundation.CryptoKeyType
	DestinationPolicy = controlplane.DestinationPolicy
	DestinationKind   = controlplane.DestinationPolicyKind
	MetricsSnapshot   = observability.Snapshot
)

const (
	// Signing key types supported for local destination identities.
	SigningECDSASHA384P384     SigningKeyType = foundation.SigningECDSASHA384P384
	SigningEdDSASHA512Ed25519  SigningKeyType = foundation.SigningEdDSASHA512Ed25519
	SigningRedDSASHA512Ed25519 SigningKeyType = foundation.SigningRedDSASHA512Ed25519

	// LeaseSet2 E2E encryption key types supported by IVNP destinations.
	CryptoX25519          CryptoKeyType = foundation.CryptoX25519
	CryptoMLKEM768X25519  CryptoKeyType = foundation.CryptoMLKEM768X25519
	CryptoMLKEM1024X25519 CryptoKeyType = foundation.CryptoMLKEM1024X25519
)

// GenerateIdentity creates a new Ed25519 + X25519 destination identity suitable
// for public LeaseSet2 services on both public I2P and dedicated networks.
func GenerateIdentity() (*Identity, error) {
	return foundation.GenerateLegacyLocalDestination()
}

// GenerateEncryptedIdentity creates a new Red25519 + X25519 destination
// identity suitable for EncryptedLeaseSet2 services.
func GenerateEncryptedIdentity() (*Identity, error) {
	return foundation.GenerateEncryptedLocalDestination()
}

// GenerateP384Identity creates a new ECDSA P-384 (SigType 2) + X25519/ML-KEM
// destination identity suitable for public LeaseSet2 services.
func GenerateP384Identity() (*Identity, error) {
	return foundation.GenerateP384LocalDestination()
}

// GenerateIdentityWithSigningType creates a new destination identity using the
// specified signing algorithm (SigningEdDSASHA512Ed25519,
// SigningRedDSASHA512Ed25519, or SigningECDSASHA384P384).
func GenerateIdentityWithSigningType(sigType SigningKeyType) (*Identity, error) {
	switch sigType {
	case SigningEdDSASHA512Ed25519:
		return GenerateIdentity()
	case SigningRedDSASHA512Ed25519:
		return GenerateEncryptedIdentity()
	case SigningECDSASHA384P384:
		return GenerateP384Identity()
	default:
		return nil, ErrUnsupportedIdentity
	}
}

// ImportIdentity validates and reconstructs an Identity from serialized private
// key bytes previously produced by ExportIdentity.
func ImportIdentity(raw []byte) (*Identity, error) {
	return foundation.ImportLocalDestination(raw)
}

// ExportIdentity serializes an Identity into private key bytes suitable for
// durable storage and later restoration with ImportIdentity.
func ExportIdentity(id *Identity) ([]byte, error) {
	if id == nil {
		return nil, ErrUnsupportedIdentity
	}
	buf := make([]byte, id.PrivateEncodedLen())
	n, err := id.MarshalPrivateTo(buf)
	if err != nil {
		clear(buf)
		return nil, err
	}
	return buf[:n], nil
}

const (
	DestinationPublicLS2     = controlplane.DestinationPublicLS2
	DestinationEncryptedNone = controlplane.DestinationEncryptedNone
	DestinationEncryptedDH   = controlplane.DestinationEncryptedDH
	DestinationEncryptedPSK  = controlplane.DestinationEncryptedPSK
)

// Router owns infrastructure, not an implicit application destination.
// Close joins its children and workers; callers must not copy a Router.
type Router struct {
	core             *node.EmbeddedRouter
	resolver         NameResolver
	defaultNetwork   string
	networkNames     map[string]struct{}
	networkProfiles  map[string]NetworkProfile
	networkConfigs   map[string]state.ConfigurationOperating
	zeroHopAllowed   map[string]bool
	packetBudget     destination.ByteBudget
	packetWrites     chan struct{}
	packetQueueLimit int64
	ctx              context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// mu guards cancel, closed, and children. Never held across child Destination.Close calls.
	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	children  map[*Destination]struct{}
	creating  sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// NewRouter starts local infrastructure. It does not wait for tunnel readiness.
// The context bounds construction only. Nil Persistence keeps owned state in
// memory. Optional RouterOption modifiers are applied to a copy of cfg.
func NewRouter(ctx context.Context, cfg RouterConfig, opts ...RouterOption) (*Router, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(opts) > 0 {
		cfg = cfg.With(opts...)
	}
	specs, def, err := networkSpecs(cfg)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range specs {
			clear(specs[i].Operating.Network.PartitionKey[:])
		}
	}()
	return newRouter(ctx, cfg, specs, def)
}

// newRouter keeps host transport injection at the composition boundary for
// deterministic embedding scenarios without exporting daemon options.
func newRouter(ctx context.Context, cfg RouterConfig, specs []node.NetworkSpec, def string) (*Router, error) {
	core, err := node.NewEmbeddedRouterNetworks(ctx, specs, def)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, errors.Join(err, core.Close())
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &Router{
		core: core, resolver: cfg.Resolver,
		defaultNetwork:   def,
		networkNames:     contextNames(specs),
		networkProfiles:  contextProfiles(specs),
		networkConfigs:   contextOperatingConfigs(specs),
		zeroHopAllowed:   contextZeroHopAllowed(specs),
		packetBudget:     newPacketBudget(cfg.Limits.PacketQueueBytes),
		packetWrites:     make(chan struct{}, cfg.Limits.MaxPendingPacketWrites),
		packetQueueLimit: cfg.Limits.PacketQueueBytes,
		ctx:              lifetime, cancel: cancel, children: make(map[*Destination]struct{}),
	}, nil
}

func contextNames(specs []node.NetworkSpec) map[string]struct{} {
	names := make(map[string]struct{}, len(specs))
	for _, spec := range specs {
		names[spec.Name] = struct{}{}
	}
	return names
}

func contextProfiles(specs []node.NetworkSpec) map[string]NetworkProfile {
	profiles := make(map[string]NetworkProfile, len(specs))
	for _, spec := range specs {
		profiles[spec.Name] = spec.Operating.Network.Profile
	}
	return profiles
}

func contextZeroHopAllowed(specs []node.NetworkSpec) map[string]bool {
	allowed := make(map[string]bool, len(specs))
	for _, spec := range specs {
		allowed[spec.Name] = spec.Operating.Tunnel.ZeroHopAllowed(spec.Operating.Network)
	}
	return allowed
}

func contextOperatingConfigs(specs []node.NetworkSpec) map[string]state.ConfigurationOperating {
	cfgs := make(map[string]state.ConfigurationOperating, len(specs))
	for _, spec := range specs {
		op := spec.Operating
		clear(op.Network.PartitionKey[:])
		cfgs[spec.Name] = op
	}
	return cfgs
}

func (r *Router) Hash() Hash {
	if r == nil {
		return Hash{}
	}
	return r.core.Hash()
}

// DefaultNetwork returns the network name serving unqualified single-network
// operations: the configured DefaultNetwork, or Networks[0] when unset.
func (r *Router) DefaultNetwork() string {
	if r == nil {
		return ""
	}
	return r.defaultNetwork
}

// Networks returns the router's network names in configuration order.
func (r *Router) Networks() []string {
	if r == nil {
		return nil
	}
	return r.core.Networks()
}

func (r *Router) defaultDestinationNetworks() []string {
	ordered := r.core.Networks()
	if len(ordered) <= 1 || r.defaultNetwork == "" || ordered[0] == r.defaultNetwork {
		return ordered
	}
	nets := make([]string, 0, len(ordered))
	nets = append(nets, r.defaultNetwork)
	for _, name := range ordered {
		if name != r.defaultNetwork {
			nets = append(nets, name)
		}
	}
	return nets
}

// ListenAddrs returns the resolved bound transport endpoints for active
// non-OutboundOnly transports on the named network context. An empty network
// selects the default network. Returns an empty slice and nil when all
// transports on that network are OutboundOnly.
func (r *Router) ListenAddrs(network string) ([]TransportAddr, error) {
	if r == nil {
		return nil, net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	addrs, err := r.core.ListenAddrs(network)
	if errors.Is(err, node.ErrUnknownNetwork) {
		return nil, errors.Join(ErrUnsupportedNetwork, err)
	}
	return addrs, err
}

// UpdateAdvertisedAddrs atomically validates all supplied transport endpoints
// against the network's bound listeners, updates and signs the local
// RouterInfo, pins any overrides against background NAT refreshes, and triggers
// floodfill publication when enabled. An empty network selects the default
// network.
func (r *Router) UpdateAdvertisedAddrs(ctx context.Context, network string, addrs []TransportAddr) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	err := r.core.UpdateAdvertisedAddrs(ctx, network, addrs)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, node.ErrUnknownNetwork):
		return errors.Join(ErrUnsupportedNetwork, err)
	case errors.Is(err, controlplane.ErrInvalidAdvertisedAddr):
		return &ConfigError{Field: "UpdateAdvertisedAddrs", Err: errors.Join(ErrInvalidConfig, err)}
	default:
		return err
	}
}

// NotifyNetworkChange delivers an OS-level network transition event (such as
// Android ConnectivityManager.NetworkCallback or macOS NWPathMonitor) to
// affected network controllers and active MigrationDomain coordinators.
func (r *Router) NotifyNetworkChange(ctx context.Context, event NetworkChangeEvent) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	if event.Kind > NetworkChangeUp {
		return invalidConfig("NetworkChangeEvent.Kind")
	}
	if event.Kind == NetworkChangeDown && len(event.Networks) == 0 {
		return invalidConfig("NetworkChangeEvent.Networks")
	}
	if len(event.Networks) > 0 {
		seen := make(map[string]struct{}, len(event.Networks))
		for i, name := range event.Networks {
			if name == "" {
				return invalidConfig("NetworkChangeEvent.Networks[" + strconv.Itoa(i) + "]")
			}
			if _, dup := seen[name]; dup {
				return invalidConfig("NetworkChangeEvent.Networks[" + strconv.Itoa(i) + "]")
			}
			seen[name] = struct{}{}
			if _, known := r.networkNames[name]; !known {
				return ErrUnsupportedNetwork
			}
		}
	}
	err := r.core.NotifyNetworkChange(ctx, event.Kind, event.Networks, event.ResetConnections)
	if errors.Is(err, node.ErrUnknownNetwork) {
		return errors.Join(ErrUnsupportedNetwork, err)
	}
	return err
}

// Metrics returns a point-in-time observability snapshot for the named network
// context. An empty name selects the default network.
func (r *Router) Metrics(network string) (MetricsSnapshot, error) {
	if r == nil {
		return MetricsSnapshot{}, net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return MetricsSnapshot{}, net.ErrClosed
	}
	snap, err := r.core.MetricsSnapshot(network)
	if errors.Is(err, node.ErrUnknownNetwork) {
		return MetricsSnapshot{}, errors.Join(ErrUnsupportedNetwork, err)
	}
	return snap, err
}

// ExportLocalRouterInfo returns a copy of this router's signed RouterInfo wire
// bytes on the named network context. An empty name selects the default network.
func (r *Router) ExportLocalRouterInfo(network string) ([]byte, error) {
	if r == nil {
		return nil, net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	raw, err := r.core.ExportLocalRouterInfo(network)
	if errors.Is(err, node.ErrUnknownNetwork) {
		return nil, errors.Join(ErrUnsupportedNetwork, err)
	}
	return raw, err
}

// UpdatePeerAdmission replaces the peer admission callback enforced on the
// named network context (empty selects the default network). Existing sessions
// are unaffected until DisconnectPeer is called. When revoking a peer, call
// UpdatePeerAdmission before DisconnectPeer so concurrent handshakes fail the
// admission generation check before active sessions tear down.
func (r *Router) UpdatePeerAdmission(network string, fn PeerAdmissionFunc) error {
	if r == nil {
		return net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	err := r.core.UpdatePeerAdmission(network, fn)
	if errors.Is(err, node.ErrUnknownNetwork) {
		return errors.Join(ErrUnsupportedNetwork, err)
	}
	return err
}

// DisconnectPeer immediately cancels direct hole-punch attempts, terminates
// active and pending transport sessions, and evicts cached routes whose gateway
// matches peer on the named network context (empty selects the default
// network). Call UpdatePeerAdmission first so revoked peers cannot immediately
// reconnect; RouterInfo entries remain in NetDB until expiry.
func (r *Router) DisconnectPeer(network string, peer Hash) error {
	if r == nil {
		return net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	err := r.core.DisconnectPeer(network, peer)
	if errors.Is(err, node.ErrUnknownNetwork) {
		return errors.Join(ErrUnsupportedNetwork, err)
	}
	return err
}

// ImportRouterInfo validates, verifies, and installs one signed RouterInfo wire
// record into the named network context's NetDB. An empty name selects the
// default network.
func (r *Router) ImportRouterInfo(ctx context.Context, network string, wire []byte) (Hash, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Hash{}, err
	}
	if r == nil {
		return Hash{}, net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return Hash{}, net.ErrClosed
	}
	hash, err := r.core.ImportRouterInfo(ctx, network, wire)
	if errors.Is(err, node.ErrUnknownNetwork) {
		return Hash{}, errors.Join(ErrUnsupportedNetwork, err)
	}
	return hash, err
}

// Drain initiates graceful transit tunnel draining across every configured
// network context, rejecting new participating tunnel builds while allowing
// existing participating tunnels to expire naturally, until none remain or ctx
// expires. Call Close after Drain returns to release router resources.
func (r *Router) Drain(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	return r.core.Drain(ctx)
}

// WaitReady blocks until the default network's router-owned exploratory tunnel
// pair is ready (which also waits for enough NetDB peers to build exploratory
// tunnels). It does not wait for client Destination tunnels or LeaseSet
// publication. Callers expecting remote peers to resolve a listening
// destination on an unconverged network (under ReadyAsync, or on a background
// sibling network under ReadyAnyNetwork) should call Destination.WaitReady or
// Destination.WaitReadyNetwork.
func (r *Router) WaitReady(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed || r.ctx.Err() != nil {
		return net.ErrClosed
	}
	waitCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.ctx, cancel)
	defer func() { stop(); cancel() }()
	err := r.core.WaitReady(waitCtx)
	if r.ctx.Err() != nil {
		if err == nil || errors.Is(err, net.ErrClosed) {
			return cmp.Or(err, net.ErrClosed)
		}
		return errors.Join(net.ErrClosed, err)
	}
	if err != nil {
		return err
	}
	return ctx.Err()
}

// WaitReadyNetwork blocks until the named network's router-owned exploratory
// tunnel pair is ready. An empty name selects the default network. It does not
// wait for client Destination tunnels or LeaseSet publication; see
// Destination.WaitReadyNetwork.
func (r *Router) WaitReadyNetwork(ctx context.Context, network string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed || r.ctx.Err() != nil {
		return net.ErrClosed
	}
	waitCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.ctx, cancel)
	defer func() { stop(); cancel() }()
	err := r.core.WaitReadyNetwork(waitCtx, network)
	if errors.Is(err, node.ErrUnknownNetwork) {
		return errors.Join(ErrUnsupportedNetwork, err)
	}
	if r.ctx.Err() != nil {
		if err == nil || errors.Is(err, net.ErrClosed) {
			return cmp.Or(err, net.ErrClosed)
		}
		return errors.Join(net.ErrClosed, err)
	}
	if err != nil {
		return err
	}
	return ctx.Err()
}

// WaitReadyAll blocks until every configured network's router-owned exploratory
// tunnel pair is ready. It does not wait for client Destination tunnels or
// LeaseSet publication; see Destination.WaitReady.
func (r *Router) WaitReadyAll(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return net.ErrClosed
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed || r.ctx.Err() != nil {
		return net.ErrClosed
	}
	waitCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.ctx, cancel)
	defer func() { stop(); cancel() }()
	err := r.core.WaitReadyAll(waitCtx)
	if r.ctx.Err() != nil {
		if err == nil || errors.Is(err, net.ErrClosed) {
			return cmp.Or(err, net.ErrClosed)
		}
		return errors.Join(net.ErrClosed, err)
	}
	if err != nil {
		return err
	}
	return ctx.Err()
}

// NewDestination owns its cloned keys until Close. Readiness waiting follows
// cfg.ReadyMode: ReadyAnyNetwork (default) returns once any bound network has
// an active inbound/outbound client tunnel pair and at least one floodfill
// LeaseSet confirmation (while background waves replicate up to
// LeaseSetFloodfillK, or on local LeaseSet2 storage when cfg.DialOnly is set),
// with remaining networks converging in the background; ReadyBlocking waits for
// every bound network; and ReadyAsync returns immediately after registering
// endpoints without waiting for tunnels or LeaseSet publication. Whenever an
// outbound dial or packet send runs on a bound network whose local readiness
// has not converged yet (under ReadyAsync, or on a background sibling network
// under ReadyAnyNetwork), it waits within its call context or deadline for this
// destination's own client tunnel pair and local LeaseSet2 (without waiting for
// floodfill confirmation). Listeners (ListenStream, ListenPacket) return
// immediately regardless of readiness; call Destination.WaitReady or
// Destination.WaitReadyNetwork before expecting remote peers on an unconverged
// network to resolve the listener. Optional DestinationOption modifiers are
// applied to a copy of cfg.
func (r *Router) NewDestination(ctx context.Context, cfg DestinationConfig, opts ...DestinationOption) (*Destination, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, net.ErrClosed
	}
	if len(opts) > 0 {
		cfg = cfg.With(opts...)
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, net.ErrClosed
	}
	r.creating.Add(1)
	r.mu.Unlock()
	defer r.creating.Done()

	nets := cfg.Networks
	if len(nets) == 0 {
		nets = r.defaultDestinationNetworks()
	}
	seen := make(map[string]struct{}, len(nets))
	for i, name := range nets {
		if _, dup := seen[name]; dup {
			return nil, &ConfigError{Field: "Networks[" + strconv.Itoa(i) + "]", Err: ErrInvalidConfig}
		}
		seen[name] = struct{}{}
		if _, known := r.networkNames[name]; !known {
			return nil, &ConfigError{Field: "Networks[" + strconv.Itoa(i) + "]", Err: ErrInvalidConfig}
		}
	}
	for name := range cfg.NetworkTunnels {
		if _, bound := seen[name]; !bound {
			return nil, &ConfigError{Field: "NetworkTunnels[" + name + "]", Err: ErrInvalidConfig}
		}
	}
	perNetPools := make(map[string]TunnelPoolConfig, len(nets))
	for _, name := range nets {
		base := defaultDestinationTunnelsForProfile(r.networkProfiles[name])
		pool := base
		field := "Tunnels"
		if cfg.Tunnels != (TunnelPoolConfig{}) {
			pool = resolveTunnelPool(base, cfg.Tunnels, false)
		}
		if override, ok := cfg.NetworkTunnels[name]; ok {
			pool = resolveTunnelPool(pool, override, true)
			field = "NetworkTunnels[" + name + "]"
		}
		if err := validateTunnelPool(field, pool); err != nil {
			return nil, err
		}
		usesZeroHop := pool.Inbound.ZeroHop || pool.Outbound.ZeroHop || pool.Path.Mode != PathRelayed
		if !r.zeroHopAllowed[name] && usesZeroHop {
			return nil, invalidConfig(field)
		}
		perNetPools[name] = pool
	}
	if err := validateDialPolicy("DialPolicy", cfg.DialPolicy, seen); err != nil {
		return nil, err
	}
	if err := r.validateMigrationDomains(cfg.MigrationDomains, seen, perNetPools); err != nil {
		return nil, err
	}
	spec, err := destinationSpec(cfg)
	if err != nil {
		return nil, err
	}
	if spec.RoutePolicy == nil {
		spec.RoutePolicy = BalancedRoutePolicy(DefaultBalancedRoutePolicyConfig())
	}
	defer wipeDestinationSpec(&spec)
	if spec.Local == nil {
		// One identity must be shared by every bound network; letting each
		// context generate its own would give the destination a different
		// address per network.
		var generated *foundation.LocalDestination
		if spec.Policy.Encrypted {
			generated, err = foundation.GenerateEncryptedLocalDestination()
		} else {
			generated, err = foundation.GenerateLegacyLocalDestination()
		}
		if err != nil {
			return nil, err
		}
		defer generated.ReleaseSensitive()
		spec.Local = generated
	}
	packetQueue := cfg.PacketQueue
	if packetQueue == (PacketQueueConfig{}) {
		packetQueue = PacketQueueConfig{MaxPackets: 64, MaxBytes: 1 << 20}
	}
	if packetQueue.MaxBytes > r.packetQueueLimit {
		return nil, &ConfigError{Field: "PacketQueue.MaxBytes", Err: ErrInvalidConfig}
	}
	setup, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.ctx, cancel)
	defer func() { stop(); cancel() }()
	endpoints := make(map[string]destination.DestinationEndpoint, len(nets))
	domains := make([]*node.DomainEndpoint, 0, len(cfg.MigrationDomains))
	netDomain := make(map[string]*node.DomainEndpoint)
	pathNotifier := newPeerPathNotifier(cfg.OnPeerPathChanged)
	makeRouteCallback := func(netName string, domSlot *atomic.Pointer[node.DomainEndpoint]) func(destination.PeerRouteSnapshot) {
		if pathNotifier == nil {
			return nil
		}
		if domSlot == nil {
			return func(snap destination.PeerRouteSnapshot) {
				pathNotifier.enqueue(peerRouteInfoFromSnapshot(netName, snap), snap.Sequence)
			}
		}
		return func(snap destination.PeerRouteSnapshot) {
			dom := domSlot.Load()
			if dom == nil {
				return
			}
			if activeNet, ok := dom.ActiveNetwork(snap.Remote); ok && activeNet != netName {
				return
			}
			pathNotifier.enqueue(peerRouteInfoFromSnapshot(netName, snap), snap.Sequence)
		}
	}
	cleanupCreated := func(err error) error {
		pathNotifier.stop()
		for _, domEp := range domains {
			err = errors.Join(err, domEp.Close())
		}
		for name, created := range endpoints {
			if netDomain[name] != nil {
				continue
			}
			err = errors.Join(err, created.Close())
		}
		pathNotifier.close()
		return err
	}
	normalizeBindErr := func(bindErr error) error {
		if r.ctx.Err() != nil {
			if errors.Is(bindErr, net.ErrClosed) {
				return bindErr
			}
			return errors.Join(net.ErrClosed, bindErr)
		}
		switch {
		case errors.Is(bindErr, node.ErrUnknownNetwork):
			return errors.Join(ErrUnsupportedNetwork, bindErr)
		case errors.Is(bindErr, controlplane.ErrTooManyDestinations):
			return errors.Join(ErrResourceLimit, bindErr)
		case errors.Is(bindErr, dataplane.RouterErrDestinationExists), errors.Is(bindErr, controlplane.ErrDuplicateDestination):
			return errors.Join(ErrIdentityInUse, bindErr)
		default:
			return bindErr
		}
	}
	for _, dom := range cfg.MigrationDomains {
		perNetSpecs := make(map[string]destination.DestinationSpec, len(dom.Networks))
		var domSlot *atomic.Pointer[node.DomainEndpoint]
		if pathNotifier != nil {
			domSlot = new(atomic.Pointer[node.DomainEndpoint])
		}
		for _, netName := range dom.Networks {
			netSpec := spec
			pool := perNetPools[netName]
			netSpec.Tunnels = &pool
			netSpec.OnPeerRouteChanged = makeRouteCallback(netName, domSlot)
			perNetSpecs[netName] = netSpec
		}
		domPolicy := dom.Policy
		if domPolicy == nil {
			domPolicy = BalancedRoutePolicy(DefaultBalancedRoutePolicyConfig())
		}
		domEp, bindErr := r.core.NewDestinationDomainAsync(setup, dom.Name, dom.Networks, perNetSpecs, spec.Local, domPolicy)
		if bindErr == nil {
			bindErr = setup.Err()
		}
		if bindErr != nil {
			if domEp != nil {
				bindErr = errors.Join(bindErr, domEp.Close())
			}
			return nil, normalizeBindErr(cleanupCreated(bindErr))
		}
		if domSlot != nil {
			domSlot.Store(domEp)
		}
		domains = append(domains, domEp)
		for _, netName := range dom.Networks {
			netDomain[netName] = domEp
			endpoints[netName] = domEp.Member(netName)
		}
		if pathNotifier != nil {
			domRef := domEp
			domRef.SetOnActiveNetworkChanged(func(remote Hash, targetNet string) {
				ep := domRef.Member(targetNet)
				if insp, ok := ep.(destination.PeerRouteInspectableEndpoint); ok {
					if snap, found := insp.PeerRouteSnapshot(remote); found {
						pathNotifier.enqueue(peerRouteInfoFromSnapshot(targetNet, snap), 0)
					}
				}
			})
		}
	}
	if len(domains) > 1 {
		orderedDomains := make([]*node.DomainEndpoint, 0, len(domains))
		seenDom := make(map[*node.DomainEndpoint]struct{}, len(domains))
		for _, name := range nets {
			if dom := netDomain[name]; dom != nil {
				if _, seen := seenDom[dom]; !seen {
					seenDom[dom] = struct{}{}
					orderedDomains = append(orderedDomains, dom)
				}
			}
		}
		domains = orderedDomains
	}
	for _, name := range nets {
		if netDomain[name] != nil {
			continue
		}
		netSpec := spec
		pool := perNetPools[name]
		netSpec.Tunnels = &pool
		netSpec.OnPeerRouteChanged = makeRouteCallback(name, nil)
		endpoint, bindErr := r.core.NewDestinationAsyncOn(setup, name, netSpec)
		if bindErr == nil {
			bindErr = setup.Err()
		}
		if bindErr != nil {
			if endpoint != nil {
				bindErr = errors.Join(bindErr, endpoint.Close())
			}
			return nil, normalizeBindErr(cleanupCreated(bindErr))
		}
		endpoints[name] = endpoint
	}
	if waitErr := r.waitDestinationReadiness(setup, nets, endpoints, cfg.ReadyMode); waitErr != nil {
		waitErr = cleanupCreated(waitErr)
		if r.ctx.Err() != nil {
			if errors.Is(waitErr, net.ErrClosed) {
				return nil, waitErr
			}
			return nil, errors.Join(net.ErrClosed, waitErr)
		}
		return nil, waitErr
	}
	first := endpoints[nets[0]]
	lifetime, release := context.WithCancel(r.ctx)
	clonedDialPolicy := cfg.DialPolicy
	clonedDialPolicy.Networks = append([]string(nil), cfg.DialPolicy.Networks...)
	clonedDialPolicy.Legs = append([]DialLeg(nil), cfg.DialPolicy.Legs...)
	d := &Destination{
		endpoints: endpoints, nets: append([]string(nil), nets...), owner: r,
		domains:      domains,
		netDomain:    netDomain,
		pathNotifier: pathNotifier,
		ctx:          lifetime, cancel: release,
		hash: first.Hash(), b32: first.B32(), public: first.Destination(),
		dialPolicy:  clonedDialPolicy,
		packetQueue: packetQueue, resources: make(map[io.Closer]struct{}),
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errors.Join(net.ErrClosed, d.Close())
	}
	r.children[d] = struct{}{}
	r.mu.Unlock()
	pathNotifier.activate()
	return d, nil
}

func (r *Router) validateMigrationDomains(domains []MigrationDomain, bound map[string]struct{}, perNetPools map[string]TunnelPoolConfig) error {
	if len(domains) == 0 {
		return nil
	}
	seenNames := make(map[string]struct{}, len(domains))
	claimedNets := make(map[string]struct{})
	for i, dom := range domains {
		field := "MigrationDomains[" + strconv.Itoa(i) + "]"
		if dom.Name == "" {
			return invalidConfig(field + ".Name")
		}
		if _, dup := seenNames[dom.Name]; dup {
			return invalidConfig(field + ".Name")
		}
		seenNames[dom.Name] = struct{}{}
		if len(dom.Networks) < 2 {
			return invalidConfig(field + ".Networks")
		}
		if dom.MinInboundHops < 0 || dom.MinInboundHops > 7 {
			return invalidConfig(field + ".MinInboundHops")
		}
		if dom.MinOutboundHops < 0 || dom.MinOutboundHops > 7 {
			return invalidConfig(field + ".MinOutboundHops")
		}
		if err := validateRoutePolicy(field+".Policy", dom.Policy); err != nil {
			return err
		}
		for j, netName := range dom.Networks {
			netField := field + ".Networks[" + strconv.Itoa(j) + "]"
			if _, ok := bound[netName]; !ok {
				return invalidConfig(netField)
			}
			if _, claimed := claimedNets[netName]; claimed {
				return invalidConfig(netField)
			}
			claimedNets[netName] = struct{}{}

			pool := perNetPools[netName]
			op := r.networkConfigs[netName]
			if dom.RequireRelayed {
				if pool.Path.Mode != PathRelayed || pool.Inbound.ZeroHop || pool.Outbound.ZeroHop {
					return invalidConfig(netField)
				}
				if op.Tunnel.ZeroHop || op.Tunnel.OutboundZeroHop || op.Network.Profile == NetworkProfileDirect || op.Tunnel.DisableIPRestriction {
					return invalidConfig(netField)
				}
			}
			if dom.MinInboundHops > 0 || dom.MinOutboundHops > 0 {
				if pool.Path.Mode == PathDirectFirst || pool.Path.Mode == PathDirectOutbound {
					return invalidConfig(netField)
				}
				inHops := pool.Inbound.Hops
				if pool.Inbound.ZeroHop {
					inHops = 0
				}
				outHops := pool.Outbound.Hops
				if pool.Outbound.ZeroHop {
					outHops = 0
				}
				if inHops < dom.MinInboundHops || outHops < dom.MinOutboundHops {
					return invalidConfig(netField)
				}
			}
		}
	}
	return nil
}

func (r *Router) waitDestinationReadiness(ctx context.Context, nets []string, endpoints map[string]destination.DestinationEndpoint, mode DestinationReadyMode) error {
	if mode == ReadyAsync {
		return nil
	}
	if len(nets) == 1 {
		ready, ok := endpoints[nets[0]].(destination.ReadyDestinationEndpoint)
		if !ok {
			return ErrUnsupportedIdentity
		}
		if err := ready.WaitReady(ctx); err != nil {
			return err
		}
		return ctx.Err()
	}
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make([]error, len(nets))
	var (
		anyOnce sync.Once
		anyOK   bool
		wg      sync.WaitGroup
	)
	wg.Add(len(nets))
	for index, name := range nets {
		go func(idx int, network string) {
			defer wg.Done()
			ready, ok := endpoints[network].(destination.ReadyDestinationEndpoint)
			if !ok {
				errs[idx] = ErrUnsupportedIdentity
				if mode == ReadyBlocking {
					cancel()
				}
				return
			}
			err := ready.WaitReady(waitCtx)
			if err == nil {
				err = ctx.Err()
			}
			errs[idx] = err
			if err == nil && mode == ReadyAnyNetwork {
				anyOnce.Do(func() {
					anyOK = true
					cancel()
				})
				return
			}
			if err != nil && mode == ReadyBlocking {
				cancel()
			}
		}(index, name)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	if mode == ReadyAnyNetwork && anyOK {
		return nil
	}
	var combined error
	var canceledOnly error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if mode == ReadyBlocking && errors.Is(err, context.Canceled) {
			if canceledOnly == nil {
				canceledOnly = err
			}
			continue
		}
		combined = errors.Join(combined, err)
	}
	if combined != nil {
		return combined
	}
	return canceledOnly
}

func (r *Router) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.cancel()
		children := make([]*Destination, 0, len(r.children))
		for child := range r.children {
			children = append(children, child)
		}
		r.mu.Unlock()
		for _, child := range children {
			r.closeErr = errors.Join(r.closeErr, child.Close())
		}
		r.creating.Wait()
		r.closeErr = errors.Join(r.closeErr, r.core.Close())
	})
	return r.closeErr
}

// Destination identifies one application and owns all its network resources:
// one endpoint per bound network, all carrying the same identity. Public
// identity snapshots remain available after Close. Do not copy a Destination.
type Destination struct {
	endpoints    map[string]destination.DestinationEndpoint
	nets         []string
	domains      []*node.DomainEndpoint
	netDomain    map[string]*node.DomainEndpoint
	pathNotifier *peerPathNotifier
	owner        *Router
	ctx          context.Context
	// +checklocks:mu
	cancel      context.CancelFunc
	hash        Hash
	b32         string
	public      []byte
	dialPolicy  DialPolicy
	packetQueue PacketQueueConfig
	// mu guards cancel, closed, and resources. Never held while acquiring owner.mu or calling resource.Close.
	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	resources  map[io.Closer]struct{}
	operations sync.WaitGroup
	closeOnce  sync.Once
	closeErr   error
}

func (d *Destination) Hash() Hash {
	if d == nil {
		return Hash{}
	}
	return d.hash
}

// B32 is the service hostname without a port, URL scheme, or path. The same
// address reaches this destination on every bound network.
func (d *Destination) B32() string {
	if d == nil {
		return ""
	}
	return d.b32
}

// Destination returns an independent copy of the I2P-base64 public identity.
func (d *Destination) Destination() []byte {
	if d == nil {
		return nil
	}
	return append([]byte(nil), d.public...)
}

// Networks returns the destination's bound network names in preference order
// (the order in which unqualified dials race them).
func (d *Destination) Networks() []string {
	if d == nil {
		return nil
	}
	return append([]string(nil), d.nets...)
}

// primaryEndpoint returns the endpoint serving unqualified single-network
// operations: the router default when bound, else the first bound network.
func (d *Destination) primaryEndpoint() destination.DestinationEndpoint {
	if ep := d.endpoints[d.owner.defaultNetwork]; ep != nil {
		return ep
	}
	return d.endpoints[d.nets[0]]
}

// +checklocksexclude:d.owner.mu
func (d *Destination) checkOpen() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ctx.Err() != nil {
		return net.ErrClosed
	}
	return nil
}

// +checklocksexclude:d.owner.mu
func (d *Destination) beginOperation() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ctx.Err() != nil {
		return net.ErrClosed
	}
	d.operations.Add(1)
	return nil
}

func (d *Destination) endOperation() { d.operations.Done() }

// +checklocksexclude:d.owner.mu
func (d *Destination) registerResource(resource io.Closer) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ctx.Err() != nil {
		return net.ErrClosed
	}
	d.resources[resource] = struct{}{}
	return nil
}

// +checklocksexclude:d.owner.mu
func (d *Destination) unregisterResource(resource io.Closer) {
	d.mu.Lock()
	delete(d.resources, resource)
	d.mu.Unlock()
}

// WaitReady blocks until every bound network has an active inbound/outbound
// client tunnel pair and at least one floodfill LeaseSet confirmation (while
// background waves replicate up to LeaseSetFloodfillK, or local LeaseSet2
// storage when DestinationConfig.DialOnly is set). Unlike Router.WaitReady
// (which checks only the default network's exploratory pair), WaitReady waits
// on all bound networks concurrently. To wait on a single specific network in a
// multi-network destination (such as "ivnp_net" without waiting on "i2p"), call
// WaitReadyNetwork.
func (d *Destination) WaitReady(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d == nil {
		return ErrDestinationRequired
	}
	if err := d.beginOperation(); err != nil {
		return err
	}
	defer d.endOperation()
	if len(d.nets) == 0 {
		return ErrUnsupportedNetwork
	}
	waitCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer func() { stop(); cancel() }()
	if len(d.nets) == 1 {
		return d.waitReadyEndpoint(ctx, waitCtx, d.endpoints[d.nets[0]])
	}
	errs := make([]error, len(d.nets))
	var wg sync.WaitGroup
	wg.Add(len(d.nets))
	for index, name := range d.nets {
		ep := d.endpoints[name]
		go func(idx int, endpoint destination.DestinationEndpoint) {
			defer wg.Done()
			err := d.waitReadyEndpoint(ctx, waitCtx, endpoint)
			errs[idx] = err
			if err != nil {
				cancel()
			}
		}(index, ep)
	}
	wg.Wait()
	if d.ctx.Err() != nil {
		for _, err := range errs {
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return err
				}
				return errors.Join(net.ErrClosed, err)
			}
		}
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var canceledOnly error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if errors.Is(err, context.Canceled) {
			if canceledOnly == nil {
				canceledOnly = err
			}
			continue
		}
		return err
	}
	return canceledOnly
}

// WaitReadyNetwork blocks until the named bound network has an active
// inbound/outbound client tunnel pair and at least one floodfill LeaseSet
// confirmation (while background waves replicate up to LeaseSetFloodfillK, or
// local LeaseSet2 storage when DestinationConfig.DialOnly is set). An empty
// network name selects the destination's primary bound network: the router's
// DefaultNetwork if bound by this destination, otherwise the first entry in
// Networks(). Returning nil does not depend on sibling bound networks
// converging.
func (d *Destination) WaitReadyNetwork(ctx context.Context, network string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d == nil {
		return ErrDestinationRequired
	}
	if err := d.beginOperation(); err != nil {
		return err
	}
	defer d.endOperation()
	var ep destination.DestinationEndpoint
	if network == "" {
		if len(d.nets) > 0 {
			ep = d.primaryEndpoint()
		}
	} else {
		ep = d.endpoints[network]
	}
	if ep == nil {
		return ErrUnsupportedNetwork
	}
	waitCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer func() { stop(); cancel() }()
	return d.waitReadyEndpoint(ctx, waitCtx, ep)
}

func (d *Destination) waitReadyEndpoint(callerCtx, waitCtx context.Context, ep destination.DestinationEndpoint) error {
	if ep == nil {
		return ErrUnsupportedNetwork
	}
	ready, ok := ep.(destination.ReadyDestinationEndpoint)
	if !ok {
		return ErrUnsupportedIdentity
	}
	if err := ready.WaitReady(waitCtx); err != nil {
		if d.ctx.Err() != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			return errors.Join(net.ErrClosed, err)
		}
		return err
	}
	if d.ctx.Err() != nil {
		return net.ErrClosed
	}
	return callerCtx.Err()
}

func (d *Destination) ResolveAddr(ctx context.Context, address string) (Addr, error) {
	if err := ctx.Err(); err != nil {
		return Addr{}, err
	}
	if d == nil {
		return Addr{}, ErrDestinationRequired
	}
	if err := d.beginOperation(); err != nil {
		return Addr{}, err
	}
	defer d.endOperation()
	lookup, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer func() { stop(); cancel() }()
	addr, err := resolveAddr(lookup, d.owner.resolver, address)
	if d.ctx.Err() != nil {
		return Addr{}, errors.Join(net.ErrClosed, err)
	}
	return addr, err
}

// +checklocksexclude:d.owner.mu
func (d *Destination) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.cancel()
		resources := make([]io.Closer, 0, len(d.resources))
		for resource := range d.resources {
			resources = append(resources, resource)
		}
		d.mu.Unlock()
		d.pathNotifier.stop()
		for _, resource := range resources {
			d.closeErr = errors.Join(d.closeErr, resource.Close())
		}
		for _, domEp := range d.domains {
			d.closeErr = errors.Join(d.closeErr, domEp.Close())
		}
		for _, name := range d.nets {
			if d.netDomain[name] != nil {
				continue
			}
			d.closeErr = errors.Join(d.closeErr, d.endpoints[name].Close())
		}
		d.pathNotifier.close()
		d.operations.Wait()
		d.owner.mu.Lock()
		delete(d.owner.children, d)
		d.owner.mu.Unlock()
	})
	return d.closeErr
}
