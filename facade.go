// Package ivnp embeds an in-memory-by-default I2P router and destination-owned
// stream and datagram sockets. Router construction never creates a service
// identity. RouterConfig.Networks runs one independent I2P protocol context
// per entry (the official netId=2 network and any dedicated networks), and a
// Destination bound to several networks is reachable under one address on all
// of them.
package ivnp

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/observability"
)

type (
	Hash              = foundation.Hash
	Identity          = foundation.LocalDestination
	DestinationPolicy = controlplane.DestinationPolicy
	DestinationKind   = controlplane.DestinationPolicyKind
	MetricsSnapshot   = observability.Snapshot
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

func (r *Router) Hash() Hash { return r.core.Hash() }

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
	return r.core.MetricsSnapshot(network)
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
	return r.core.ExportLocalRouterInfo(network)
}

// ImportRouterInfo validates, verifies, and installs one signed RouterInfo wire
// record into the named network context's NetDB. An empty name selects the
// default network.
func (r *Router) ImportRouterInfo(ctx context.Context, network string, wire []byte) (Hash, error) {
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
	return r.core.ImportRouterInfo(ctx, network, wire)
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

func (r *Router) WaitReady(ctx context.Context) error {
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
	return r.core.WaitReady(ctx)
}

// WaitReadyNetwork blocks until the named network context is ready. An empty
// name selects the default network.
func (r *Router) WaitReadyNetwork(ctx context.Context, network string) error {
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
	return r.core.WaitReadyNetwork(ctx, network)
}

// WaitReadyAll blocks until every configured network context is ready.
func (r *Router) WaitReadyAll(ctx context.Context) error {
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
	return r.core.WaitReadyAll(ctx)
}

// NewDestination owns its cloned keys until Close. Readiness waiting follows
// cfg.ReadyMode: ReadyAnyNetwork (default) returns once any bound network has a
// usable tunnel pair and confirmed publication (or local LeaseSet2 under
// DialOnly), ReadyBlocking waits for every bound network, and ReadyAsync
// returns immediately while tunnels converge in the background. Optional
// DestinationOption modifiers are applied to a copy of cfg.
func (r *Router) NewDestination(ctx context.Context, cfg DestinationConfig, opts ...DestinationOption) (*Destination, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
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
	spec, err := destinationSpec(cfg)
	if err != nil {
		return nil, err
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
	for _, name := range nets {
		netSpec := spec
		pool := perNetPools[name]
		netSpec.Tunnels = &pool
		endpoint, bindErr := r.core.NewDestinationAsyncOn(setup, name, netSpec)
		if bindErr == nil {
			bindErr = setup.Err()
		}
		if bindErr != nil {
			for _, created := range endpoints {
				bindErr = errors.Join(bindErr, created.Close())
			}
			if endpoint != nil {
				bindErr = errors.Join(bindErr, endpoint.Close())
			}
			if r.ctx.Err() != nil {
				return nil, errors.Join(net.ErrClosed, bindErr)
			}
			switch {
			case errors.Is(bindErr, controlplane.ErrTooManyDestinations):
				bindErr = errors.Join(ErrResourceLimit, bindErr)
			case errors.Is(bindErr, dataplane.RouterErrDestinationExists), errors.Is(bindErr, controlplane.ErrDuplicateDestination):
				bindErr = errors.Join(ErrIdentityInUse, bindErr)
			}
			return nil, bindErr
		}
		endpoints[name] = endpoint
	}
	if waitErr := r.waitDestinationReadiness(setup, nets, endpoints, cfg.ReadyMode); waitErr != nil {
		for _, created := range endpoints {
			waitErr = errors.Join(waitErr, created.Close())
		}
		if r.ctx.Err() != nil {
			return nil, errors.Join(net.ErrClosed, waitErr)
		}
		return nil, waitErr
	}
	first := endpoints[nets[0]]
	lifetime, release := context.WithCancel(r.ctx)
	d := &Destination{
		endpoints: endpoints, nets: append([]string(nil), nets...), owner: r,
		ctx: lifetime, cancel: release,
		hash: first.Hash(), b32: first.B32(), public: first.Destination(),
		dialPolicy:  cfg.DialPolicy,
		packetQueue: packetQueue, resources: make(map[io.Closer]struct{}),
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errors.Join(net.ErrClosed, d.Close())
	}
	r.children[d] = struct{}{}
	r.mu.Unlock()
	return d, nil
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
	endpoints map[string]destination.DestinationEndpoint
	nets      []string
	owner     *Router
	ctx       context.Context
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

func (d *Destination) Hash() Hash { return d.hash }

// B32 is the service hostname without a port, URL scheme, or path. The same
// address reaches this destination on every bound network.
func (d *Destination) B32() string { return d.b32 }

// Destination returns an independent copy of the I2P-base64 public identity.
func (d *Destination) Destination() []byte { return append([]byte(nil), d.public...) }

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

func (d *Destination) WaitReady(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.beginOperation(); err != nil {
		return err
	}
	defer d.endOperation()
	waitCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer func() { stop(); cancel() }()
	for _, name := range d.nets {
		ready, ok := d.endpoints[name].(destination.ReadyDestinationEndpoint)
		if !ok {
			return ErrUnsupportedIdentity
		}
		if err := ready.WaitReady(waitCtx); err != nil {
			if d.ctx.Err() != nil {
				return errors.Join(net.ErrClosed, err)
			}
			return err
		}
	}
	return nil
}

func (d *Destination) ResolveAddr(ctx context.Context, address string) (Addr, error) {
	if err := ctx.Err(); err != nil {
		return Addr{}, err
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
		for _, resource := range resources {
			d.closeErr = errors.Join(d.closeErr, resource.Close())
		}
		for _, name := range d.nets {
			d.closeErr = errors.Join(d.closeErr, d.endpoints[name].Close())
		}
		d.operations.Wait()
		d.owner.mu.Lock()
		delete(d.owner.children, d)
		d.owner.mu.Unlock()
	})
	return d.closeErr
}
