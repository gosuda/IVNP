package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"sync"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	noderuntime "gosuda.org/ivnp/node/internal/runtime"
	"gosuda.org/ivnp/observability"
	"gosuda.org/ivnp/state"
)

var (
	// ErrUnknownNetwork indicates that a requested network context name does not
	// exist on this EmbeddedRouter.
	ErrUnknownNetwork                 = errors.New("node: unknown network")
	errDestinationReadinessCapability = errors.New("node: destination has no readiness capability")
	errNetworkSpecRequired            = errors.New("node: at least one network spec is required")
)

// NetworkSpec describes one I2P protocol context the router runs: an operating
// configuration scoped to a netId plus that context's controller options. Every
// context is an independent I2P network (public or dedicated) with its own
// transports, NetDB, and tunnel pools.
type NetworkSpec struct {
	Name      string
	Operating state.ConfigurationOperating
	Options   controlplane.ControllerOptions
}

// EmbeddedRouter owns transports and control-plane workers without daemon
// services. It runs one control-plane context per network spec; each context
// has an isolated NetDB scoped to its netId. Close cancels all children and
// joins every owned worker.
type EmbeddedRouter struct {
	contexts map[string]*controlplane.Controller
	order    []string
	def      string
	cancel   context.CancelFunc
	coordMu  sync.Mutex
	// +checklocks:coordMu
	closed bool
	// +checklocks:coordMu
	coordinators map[*noderuntime.MigrationCoordinator]struct{}
	// +checklocks:coordMu
	domainEps map[*noderuntime.DomainEndpoint]struct{}
	creating  sync.WaitGroup
	once      sync.Once
	closeErr  error
}

// NewEmbeddedRouter uses ctx only during construction. Persistent state is opt-in
// through StatePath and KeyPath; an empty pair selects memory-only storage.
func NewEmbeddedRouter(ctx context.Context, cfg state.ConfigurationOperating, options controlplane.ControllerOptions) (*EmbeddedRouter, error) {
	return NewEmbeddedRouterNetworks(ctx, []NetworkSpec{{Name: "i2p", Operating: cfg, Options: options}}, "i2p")
}

// NewEmbeddedRouterNetworks composes one control-plane context per spec. Every
// context is a complete I2P protocol instance; the public network is simply a
// context with netId 2 and the standard transports and reseeders. def names
// the spec serving unqualified operations; it must match one of the specs.
func NewEmbeddedRouterNetworks(ctx context.Context, specs []NetworkSpec, def string) (*EmbeddedRouter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return nil, errNetworkSpecRequired
	}
	lifetime, cancel := context.WithCancel(context.Background())
	router := &EmbeddedRouter{
		contexts:     make(map[string]*controlplane.Controller, len(specs)),
		order:        make([]string, 0, len(specs)),
		def:          def,
		cancel:       cancel,
		coordinators: make(map[*noderuntime.MigrationCoordinator]struct{}),
		domainEps:    make(map[*noderuntime.DomainEndpoint]struct{}),
	}
	stop := context.AfterFunc(ctx, cancel)
	seen := make(map[string]struct{}, len(specs))
	for i := range specs {
		name := specs[i].Name
		if name == "" {
			stop()
			return nil, errors.Join(errors.New("node: network spec name is required"), router.Close())
		}
		if _, dup := seen[name]; dup {
			stop()
			return nil, errors.Join(fmt.Errorf("node: duplicate network name %q", name), router.Close())
		}
		seen[name] = struct{}{}
	}
	if _, ok := seen[def]; !ok {
		stop()
		return nil, errors.Join(fmt.Errorf("node: default network %q is not a configured network", def), router.Close())
	}
	effectiveSpecs := prepareSharedPortSpecs(specs)
	defer func() {
		for i := range effectiveSpecs {
			clear(effectiveSpecs[i].Operating.Network.PartitionKey[:])
		}
	}()
	controllers := make([]*controlplane.Controller, len(effectiveSpecs))
	errs := make([]error, len(effectiveSpecs))
	if seedErr := seedSharedVeilControllers(effectiveSpecs, controllers, errs); seedErr != nil {
		for index := range specs {
			if controllers[index] != nil {
				router.contexts[specs[index].Name] = controllers[index]
				router.order = append(router.order, specs[index].Name)
			}
		}
		stop()
		return nil, errors.Join(seedErr, router.Close())
	}
	startSpec := func(index int, spec *NetworkSpec) {
		controller := controllers[index]
		if controller == nil {
			options := spec.Options
			options.Embedded = true
			var err error
			controller, err = controlplane.NewController(spec.Operating, options)
			if err != nil {
				errs[index] = fmt.Errorf("node: network %q: %w", spec.Name, err)
				return
			}
			controllers[index] = controller
		}
		if err := controller.Start(lifetime); err != nil {
			errs[index] = fmt.Errorf("node: network %q: %w", spec.Name, err)
		}
	}
	var (
		rootErrOnce sync.Once
		firstErr    error
	)
	if len(effectiveSpecs) == 1 {
		startSpec(0, &effectiveSpecs[0])
		firstErr = errs[0]
	} else {
		var wg sync.WaitGroup
		wg.Add(len(effectiveSpecs))
		for index := range effectiveSpecs {
			go func(idx int, s *NetworkSpec) {
				defer wg.Done()
				startSpec(idx, s)
				if errs[idx] != nil {
					rootErrOnce.Do(func() { firstErr = errs[idx] })
					cancel()
				}
			}(index, &effectiveSpecs[index])
		}
		wg.Wait()
	}
	for index := range specs {
		name := specs[index].Name
		if controllers[index] != nil {
			router.contexts[name] = controllers[index]
			router.order = append(router.order, name)
		}
		if errs[index] != nil && firstErr == nil {
			firstErr = errs[index]
		}
	}
	if firstErr != nil {
		stop()
		return nil, errors.Join(firstErr, router.Close())
	}
	stopped := stop()
	if err := ctx.Err(); err != nil || !stopped {
		if err == nil {
			err = context.Canceled
		}
		return nil, errors.Join(err, router.Close())
	}
	return router, nil
}

func prepareSharedPortSpecs(specs []NetworkSpec) []NetworkSpec {
	out := make([]NetworkSpec, len(specs))
	copy(out, specs)
	if len(out) <= 1 {
		return out
	}
	if !specsNeedSharedPortMux(out) {
		return out
	}
	type baseMuxPair struct {
		base dataplane.RouterSocketRuntime
		mux  *dataplane.RouterSharedPortMux
	}
	var nilMux *dataplane.RouterSharedPortMux
	var pairs []baseMuxPair
	getMux := func(base dataplane.RouterSocketRuntime) *dataplane.RouterSharedPortMux {
		if base == nil {
			if nilMux == nil {
				nilMux = dataplane.RouterNewSharedPortMux(nil)
			}
			return nilMux
		}
		baseType := reflect.TypeOf(base)
		if baseType.Comparable() {
			for _, pair := range pairs {
				if reflect.TypeOf(pair.base) == baseType && sameInterfaceValue(pair.base, base) {
					return pair.mux
				}
			}
		}
		mux := dataplane.RouterNewSharedPortMux(base)
		if baseType.Comparable() {
			pairs = append(pairs, baseMuxPair{base: base, mux: mux})
		}
		return mux
	}
	for i := range out {
		if _, alreadyShared := out[i].Options.SocketRuntime.(dataplane.RouterSharedPortSocketRuntime); !alreadyShared {
			out[i].Options.SocketRuntime = getMux(out[i].Options.SocketRuntime)
		}
	}
	return out
}

func sameInterfaceValue(a, b any) (equal bool) {
	defer func() {
		if recover() != nil {
			equal = false
		}
	}()
	return a == b
}

func specListensVeil(spec *NetworkSpec) bool {
	if !spec.Operating.Network.VeilAllowed() {
		return false
	}
	vtlsListening := spec.Operating.VTLS.Enabled && !spec.Operating.VTLS.OutboundOnly
	vquicListening := spec.Operating.VQUIC.Enabled && !spec.Operating.VQUIC.OutboundOnly
	return vtlsListening || vquicListening
}

func specListensVQUIC(spec *NetworkSpec) bool {
	return spec.Operating.Network.VeilAllowed() && spec.Operating.VQUIC.Enabled && !spec.Operating.VQUIC.OutboundOnly
}

type sharedVeilMuxGroup struct {
	rt      dataplane.RouterSharedPortSocketRuntime
	indices []int
}

func collectSharedVeilMuxGroups(specs []NetworkSpec) []sharedVeilMuxGroup {
	var groups []sharedVeilMuxGroup
	for i := range specs {
		if !specListensVeil(&specs[i]) {
			continue
		}
		rt, ok := specs[i].Options.SocketRuntime.(dataplane.RouterSharedPortSocketRuntime)
		if !ok || rt == nil {
			continue
		}
		rtType := reflect.TypeOf(rt)
		matched := false
		if rtType.Comparable() {
			for g := range groups {
				if reflect.TypeOf(groups[g].rt) == rtType && sameInterfaceValue(groups[g].rt, rt) {
					groups[g].indices = append(groups[g].indices, i)
					matched = true
					break
				}
			}
		}
		if !matched {
			groups = append(groups, sharedVeilMuxGroup{rt: rt, indices: []int{i}})
		}
	}
	return groups
}

// seedSharedVeilControllers ensures that multiple listening Veil networks
// sharing one SharedPortSocketRuntime derive a single per-node cryptographic
// VeilNodeSeed (from the canonical primary context's persistent router identity)
// and share dual-stack cohort selection when any sibling listens on VQUIC.
func seedSharedVeilControllers(specs []NetworkSpec, controllers []*controlplane.Controller, errs []error) error {
	for _, g := range collectSharedVeilMuxGroups(specs) {
		if len(g.indices) < 2 {
			continue
		}
		anyVQUIC := false
		var explicitSeed [32]byte
		primaryIdx := g.indices[0]
		for _, idx := range g.indices {
			if specListensVQUIC(&specs[idx]) {
				anyVQUIC = true
			}
			if explicitSeed == ([32]byte{}) && specs[idx].Options.VeilNodeSeed != ([32]byte{}) {
				explicitSeed = specs[idx].Options.VeilNodeSeed
			}
			if specs[idx].Name < specs[primaryIdx].Name {
				primaryIdx = idx
			}
		}
		if anyVQUIC {
			for _, idx := range g.indices {
				specs[idx].Options.VeilPreferDualStack = true
			}
		}
		sharedSeed := explicitSeed
		if sharedSeed == ([32]byte{}) {
			opts := specs[primaryIdx].Options
			opts.Embedded = true
			primaryCtrl, err := controlplane.NewController(specs[primaryIdx].Operating, opts)
			if err != nil {
				errs[primaryIdx] = fmt.Errorf("node: network %q: %w", specs[primaryIdx].Name, err)
				return errs[primaryIdx]
			}
			controllers[primaryIdx] = primaryCtrl
			sharedSeed = primaryCtrl.VeilNodeSeed()
		}
		for _, idx := range g.indices {
			if specs[idx].Options.VeilNodeSeed == ([32]byte{}) {
				specs[idx].Options.VeilNodeSeed = sharedSeed
			}
		}
	}
	return nil
}

func normalizedBindShareKey(ep state.ConfigurationEndpoint) string {
	host := ep.Host
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "*"
	}
	return host + ":" + strconv.Itoa(int(ep.Port))
}

func specsNeedSharedPortMux(specs []NetworkSpec) bool {
	tcpPorts := make(map[string]struct{})
	udpPorts := make(map[string]struct{})
	for i := range specs {
		op := &specs[i].Operating
		for _, t := range [2]*state.ConfigurationTransport{&op.NTCP2, &op.VTLS} {
			if !t.Enabled || t.OutboundOnly {
				continue
			}
			if t.SharePort || t.ShareGroup != "" {
				return true
			}
			if t.Bind.Port != 0 {
				key := normalizedBindShareKey(t.Bind)
				if _, dup := tcpPorts[key]; dup {
					return true
				}
				tcpPorts[key] = struct{}{}
			}
		}
		for _, t := range [2]*state.ConfigurationTransport{&op.SSU2, &op.VQUIC} {
			if !t.Enabled || t.OutboundOnly {
				continue
			}
			if t.SharePort || t.ShareGroup != "" {
				return true
			}
			if t.Bind.Port != 0 {
				key := normalizedBindShareKey(t.Bind)
				if _, dup := udpPorts[key]; dup {
					return true
				}
				udpPorts[key] = struct{}{}
			}
		}
	}
	return false
}

// Context returns the control-plane controller serving the named network, or
// nil when the router has no such context.
func (r *EmbeddedRouter) Context(name string) *controlplane.Controller {
	if r == nil {
		return nil
	}
	return r.contexts[name]
}

// Default returns the control-plane controller for the default network
// (the unqualified-dial target).
func (r *EmbeddedRouter) Default() *controlplane.Controller {
	if r == nil {
		return nil
	}
	return r.contexts[r.def]
}

// Networks returns the configured network names in spec order.
func (r *EmbeddedRouter) Networks() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

func (r *EmbeddedRouter) Hash() foundation.Hash {
	if r == nil {
		return foundation.Hash{}
	}
	return r.Default().Hash()
}

// ExportLocalRouterInfo returns a snapshot copy of this router's signed RouterInfo
// wire bytes on the named network context. Empty selects the default network.
func (r *EmbeddedRouter) ExportLocalRouterInfo(network string) ([]byte, error) {
	if r == nil {
		return nil, net.ErrClosed
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return c.ExportLocalRouterInfo()
}

// ExportPeerRouterInfo returns a copy of the named peer's signed RouterInfo wire
// bytes from the specified network's NetDB, if known.
func (r *EmbeddedRouter) ExportPeerRouterInfo(network string, peer foundation.Hash) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return nil, false
	}
	return c.ExportPeerRouterInfo(peer)
}

// UpdatePeerAdmission replaces the peer admission callback on the named
// network context (empty selects the default network).
func (r *EmbeddedRouter) UpdatePeerAdmission(network string, fn dataplane.RouterPeerAdmissionFunc) error {
	if r == nil {
		return net.ErrClosed
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return c.UpdatePeerAdmission(fn)
}

// DisconnectPeer tears down active and pending sessions, cancels direct
// hole-punch attempts, and evicts cached routes for peer on the named network
// context (empty selects the default network).
func (r *EmbeddedRouter) DisconnectPeer(network string, peer foundation.Hash) error {
	if r == nil {
		return net.ErrClosed
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return c.DisconnectPeer(peer)
}

// ImportRouterInfo validates, verifies, and installs one signed RouterInfo wire
// record into the named network context's NetDB.
func (r *EmbeddedRouter) ImportRouterInfo(ctx context.Context, network string, wire []byte) (foundation.Hash, error) {
	if r == nil {
		return foundation.Hash{}, net.ErrClosed
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return foundation.Hash{}, fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return c.ImportRouterInfo(ctx, wire)
}

// Drain stops admitting new participating transit tunnels across every
// configured network context and blocks until all active participating tunnels
// expire or ctx expires.
func (r *EmbeddedRouter) Drain(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		drainErr error
	)
	for _, name := range r.order {
		c := r.contexts[name]
		if c == nil {
			continue
		}
		wg.Go(func() {
			if err := c.Drain(ctx); err != nil {
				errMu.Lock()
				drainErr = errors.Join(drainErr, err)
				errMu.Unlock()
			}
		})
	}
	wg.Wait()
	return drainErr
}

// MetricsSnapshot returns a point-in-time observability snapshot for the named
// network context. An empty name selects the default network.
func (r *EmbeddedRouter) MetricsSnapshot(network string) (observability.Snapshot, error) {
	if r == nil {
		return observability.Snapshot{}, net.ErrClosed
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return observability.Snapshot{}, fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return c.RegistrySnapshot(), nil
}

func (r *EmbeddedRouter) WaitReady(ctx context.Context) error {
	if r == nil {
		return net.ErrClosed
	}
	return r.Default().WaitReady(ctx)
}

// WaitReadyNetwork blocks until the named network context is ready. An empty
// name selects the default network.
func (r *EmbeddedRouter) WaitReadyNetwork(ctx context.Context, network string) error {
	if r == nil {
		return net.ErrClosed
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return c.WaitReady(ctx)
}

// WaitReadyAll blocks until every configured network context is ready.
func (r *EmbeddedRouter) WaitReadyAll(ctx context.Context) error {
	if r == nil {
		return net.ErrClosed
	}
	for _, name := range r.order {
		if err := r.contexts[name].WaitReady(ctx); err != nil {
			return err
		}
	}
	return nil
}

// NewDestination creates a destination on the default network. See
// NewDestinationOn.
func (r *EmbeddedRouter) NewDestination(ctx context.Context, spec destination.DestinationSpec) (destination.DestinationEndpoint, error) {
	return r.NewDestinationOn(ctx, "", spec)
}

// NewDestinationAsyncOn creates a destination on the named network and returns
// immediately without waiting for tunnel builds or LeaseSet publication.
func (r *EmbeddedRouter) NewDestinationAsyncOn(ctx context.Context, network string, spec destination.DestinationSpec) (destination.DestinationEndpoint, error) {
	if r == nil {
		return nil, net.ErrClosed
	}
	controller := r.Default()
	if network != "" {
		controller = r.contexts[network]
	}
	if controller == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return controller.DestinationController().CreateDestination(ctx, spec)
}

// NewDestinationOn creates a destination on the named network; an empty name
// selects the default. It returns only after the destination's tunnels and
// confirmed publication are ready on that network. Cancellation closes the
// partial destination before returning.
func (r *EmbeddedRouter) NewDestinationOn(ctx context.Context, network string, spec destination.DestinationSpec) (destination.DestinationEndpoint, error) {
	endpoint, err := r.NewDestinationAsyncOn(ctx, network, spec)
	if err != nil {
		return nil, err
	}
	ready, ok := endpoint.(destination.ReadyDestinationEndpoint)
	if !ok {
		return nil, errors.Join(errDestinationReadinessCapability, endpoint.Close())
	}
	if err = ready.WaitReady(ctx); err != nil {
		return nil, errors.Join(err, endpoint.Close())
	}
	if err = ctx.Err(); err != nil {
		return nil, errors.Join(err, endpoint.Close())
	}
	return endpoint, nil
}

// ListenAddrs returns the resolved bound listener endpoints for active
// non-OutboundOnly transports on the named network context (empty selects
// default).
func (r *EmbeddedRouter) ListenAddrs(network string) ([]dataplane.RouterTransportAddr, error) {
	if r == nil {
		return nil, net.ErrClosed
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return c.ListenAddrs()
}

// UpdateAdvertisedAddrs atomically validates and updates advertised transport
// endpoints for the named network context (empty selects default).
func (r *EmbeddedRouter) UpdateAdvertisedAddrs(ctx context.Context, network string, addrs []dataplane.RouterTransportAddr) error {
	if r == nil {
		return net.ErrClosed
	}
	c := r.Default()
	if network != "" {
		c = r.contexts[network]
	}
	if c == nil {
		return fmt.Errorf("%w: %q", ErrUnknownNetwork, network)
	}
	return c.UpdateAdvertisedAddrs(ctx, addrs)
}

// NotifyNetworkChange fans out an OS network-change event to registered
// MigrationCoordinators (non-blockingly) and to affected network controllers.
func (r *EmbeddedRouter) NotifyNetworkChange(ctx context.Context, kind NetworkChangeKind, networks []string, resetConnections bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return net.ErrClosed
	}
	targetNames := networks
	if len(targetNames) == 0 {
		targetNames = r.order
	}
	controllers := make([]*controlplane.Controller, 0, len(targetNames))
	for _, name := range targetNames {
		c := r.contexts[name]
		if c == nil {
			return fmt.Errorf("%w: %q", ErrUnknownNetwork, name)
		}
		controllers = append(controllers, c)
	}

	r.coordMu.Lock()
	coords := make([]*noderuntime.MigrationCoordinator, 0, len(r.coordinators))
	for coord := range r.coordinators {
		coords = append(coords, coord)
	}
	r.coordMu.Unlock()

	sig := NetworkChangeSignal{Kind: kind, Networks: targetNames}
	for _, coord := range coords {
		coord.NotifyNetworkChange(sig)
	}

	var result error
	for _, c := range controllers {
		if err := c.NotifyNetworkChange(ctx, resetConnections); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

// NewDestinationDomainAsync creates one logical DomainEndpoint spanning the
// member networks of a MigrationDomain, registering its coordinator with the
// router for OS network-change fan-out and strict drain-before-wipe shutdown.
func (r *EmbeddedRouter) NewDestinationDomainAsync(
	ctx context.Context,
	name string,
	networks []string,
	perNetSpecs map[string]destination.DestinationSpec,
	local *foundation.LocalDestination,
	policy destination.RoutePolicy,
) (*DomainEndpoint, error) {
	if r == nil {
		return nil, net.ErrClosed
	}
	controllers := make(map[string]*controlplane.Controller, len(networks))
	for _, netName := range networks {
		c := r.contexts[netName]
		if c == nil {
			return nil, fmt.Errorf("%w: %q", ErrUnknownNetwork, netName)
		}
		controllers[netName] = c
	}
	r.coordMu.Lock()
	if r.closed {
		r.coordMu.Unlock()
		return nil, net.ErrClosed
	}
	r.creating.Add(1)
	r.coordMu.Unlock()
	defer r.creating.Done()

	var ep *noderuntime.DomainEndpoint
	var err error
	ep, err = noderuntime.NewDomainEndpoint(ctx, noderuntime.MigrationDomainSpec{
		Name:        name,
		Networks:    networks,
		Controllers: controllers,
		PerNetSpecs: perNetSpecs,
		Local:       local,
		Policy:      policy,
		OnClose: func() {
			r.unregisterDomainEndpoint(ep)
		},
	})
	if err != nil {
		return nil, err
	}
	r.coordMu.Lock()
	if r.closed {
		r.coordMu.Unlock()
		return nil, errors.Join(net.ErrClosed, ep.Close())
	}
	r.domainEps[ep] = struct{}{}
	if coord := ep.Coordinator(); coord != nil {
		r.coordinators[coord] = struct{}{}
	}
	r.coordMu.Unlock()
	return ep, nil
}

// +checklocksexclude:r.coordMu
func (r *EmbeddedRouter) unregisterDomainEndpoint(ep *noderuntime.DomainEndpoint) {
	if r == nil || ep == nil {
		return
	}
	r.coordMu.Lock()
	delete(r.domainEps, ep)
	if coord := ep.Coordinator(); coord != nil {
		delete(r.coordinators, coord)
	}
	r.coordMu.Unlock()
}

func (r *EmbeddedRouter) Close() error {
	if r == nil {
		return nil
	}
	r.once.Do(func() {
		r.cancel()
		r.coordMu.Lock()
		r.closed = true
		eps := make([]*noderuntime.DomainEndpoint, 0, len(r.domainEps))
		for ep := range r.domainEps {
			eps = append(eps, ep)
		}
		clear(r.domainEps)
		clear(r.coordinators)
		r.coordMu.Unlock()
		for _, ep := range eps {
			r.closeErr = errors.Join(r.closeErr, ep.Close())
		}
		r.creating.Wait()
		for _, name := range r.order {
			controller := r.contexts[name]
			r.closeErr = errors.Join(r.closeErr, controller.Close(), controller.Wait())
		}
	})
	return r.closeErr
}
