package noderuntime

import (
	"cmp"
	"context"
	"errors"
	"math"
	"net"
	"sync"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/observability"
)

const (
	defaultDomainMaxRemotes     = 256
	defaultDownHoldoff          = 30 * time.Second
	defaultReturnSilenceWindow  = 100 * time.Millisecond
	defaultUpgradeCooldown      = 2 * time.Second
	defaultStandbyWarmInterval  = 5 * time.Second
	defaultCoordinatorTick      = time.Second
	coordinatorMaxAsyncPrepares = 16
	coordinatorTelemetryCap     = 256
	coordinatorFailureCap       = 64
	coordinatorPreparedCap      = 64
	coordinatorNetChangeCap     = 16
	coordinatorEstablishedCap   = 64
	rttEWMAAlpha                = 0.25
	packetDecayThreshold        = 200
)

// NetworkChangeKind classifies an OS-level network interface or routing event.
type NetworkChangeKind uint8

const (
	NetworkChangeTopology NetworkChangeKind = iota
	NetworkChangeDown
	NetworkChangeUp
)

// NetworkChangeSignal notifies a MigrationCoordinator of an OS network event.
type NetworkChangeSignal struct {
	Kind     NetworkChangeKind
	Networks []string
}

// DomainDialLeg schedules one member network leg inside a single-tunnelConn
// multi-leg dial race.
type DomainDialLeg struct {
	Network string
	After   time.Duration
}

// DomainDialSchedule controls how a MigrationDomain dials its member networks.
type DomainDialSchedule struct {
	Legs            []DomainDialLeg
	FastFailAdvance bool
	Sequential      bool
}

type domainDialScheduleCtxKey struct{}

// WithDomainDialSchedule attaches a per-call DomainDialSchedule to ctx for a
// MigrationDomain dial.
func WithDomainDialSchedule(ctx context.Context, schedule DomainDialSchedule) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, domainDialScheduleCtxKey{}, schedule)
}

func domainDialScheduleFromContext(ctx context.Context) (DomainDialSchedule, bool) {
	if ctx == nil {
		return DomainDialSchedule{}, false
	}
	schedule, ok := ctx.Value(domainDialScheduleCtxKey{}).(DomainDialSchedule)
	return schedule, ok
}

// MigrationDomainSpec configures one L7 MigrationDomain runtime spanning two or
// more validated member network controllers.
type MigrationDomainSpec struct {
	Name        string
	Networks    []string
	Controllers map[string]*controlplane.Controller
	PerNetSpecs map[string]destination.DestinationSpec
	Local       *foundation.LocalDestination
	Policy      destination.RoutePolicy
	MaxRemotes  int
	OnClose     func()
}

// DomainEndpoint is the single logical streaming endpoint for a MigrationDomain.
// It owns one shared L4 TunnelNetwork, one L4 DomainRouteTable, one L7
// MigrationCoordinator, and the attached L5 member destinations.
type DomainEndpoint struct {
	name        string
	networks    []string
	local       *foundation.LocalDestination
	members     map[string]controlplane.AttachedDestination
	stream      *dataplane.StreamingTunnelTunnelNetwork
	routeTable  *dataplane.RouterDomainRouteTable
	coordinator *MigrationCoordinator
	onClose     func()
	closeOnce   sync.Once
	closeErr    error
}

// NewDomainEndpoint creates a single logical streaming endpoint for spec,
// attaching each member network controller to one shared L4 TunnelNetwork and
// L4 DomainRouteTable managed by an L7 MigrationCoordinator.
func NewDomainEndpoint(ctx context.Context, spec MigrationDomainSpec) (*DomainEndpoint, error) {
	if len(spec.Networks) < 2 || spec.Local == nil {
		return nil, controlplane.ErrDestinationCreation
	}
	domainLocal, err := spec.Local.Clone()
	if err != nil {
		return nil, err
	}
	networks := append([]string(nil), spec.Networks...)
	policy := spec.Policy
	if policy == nil {
		policy = defaultBalancedRoutePolicy{}
	}
	maxRemotes := spec.MaxRemotes
	if maxRemotes <= 0 {
		maxRemotes = defaultDomainMaxRemotes
	}

	registries := make(map[string]*observability.Registry, len(networks))
	useDedicated := false
	for _, netName := range networks {
		ctrl := spec.Controllers[netName]
		if ctrl == nil {
			domainLocal.ReleaseSensitive()
			return nil, controlplane.ErrDestinationCreation
		}
		registries[netName] = ctrl.Registry()
		if ctrl.UseDedicatedStreamingProfile() {
			useDedicated = true
		}
	}

	coord := newMigrationCoordinator(spec.Name, networks, registries, policy, maxRemotes)
	routeTable := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{
		MaxRemotes:    maxRemotes,
		OnSendFailure: coord.onSendFailure,
	})
	coord.routeTable = routeTable

	streamCfg := dataplane.StreamingTunnelTunnelNetworkConfig{
		Destination:       domainLocal,
		Sender:            routeTable,
		HandshakeObserver: coord,
		TelemetryObserver: coord,
		Metrics:           registries[networks[0]],
		NetworkName:       networks[0],
	}
	if useDedicated {
		streamCfg.Profile = dataplane.StreamingTunnelDedicatedProfile()
	}
	sharedStream, err := dataplane.StreamingTunnelNewTunnelNetwork(streamCfg)
	if err != nil {
		domainLocal.ReleaseSensitive()
		return nil, err
	}
	coord.stream = sharedStream

	members := make(map[string]controlplane.AttachedDestination, len(networks))
	cleanupPartial := func() {
		coord.Stop()
		_ = sharedStream.Close()
		routeTable.RetireAll()
		for _, netName := range networks {
			if m := members[netName]; m != nil {
				_ = m.Close()
			}
		}
		domainLocal.ReleaseSensitive()
	}

	for _, netName := range networks {
		ctrl := spec.Controllers[netName]
		netSpec := spec.PerNetSpecs[netName]
		netSpec.Local = domainLocal
		memberName := netName
		attach := controlplane.DestinationAttachment{
			NetworkName:     memberName,
			SharedStreaming: sharedStream,
			SharedSender:    routeTable,
			BeforeRelease: func() {
				coord.removeMember(memberName)
				routeTable.RetireSlot(memberName)
			},
			OnPreparedRoute: func(remote foundation.Hash, exec *dataplane.RouterPreparedRouteSender) {
				coord.onPreparedRoute(memberName, remote, exec)
			},
		}
		attached, attachErr := ctrl.NewDestinationAsyncAttached(ctx, netSpec, attach)
		if attachErr != nil {
			cleanupPartial()
			return nil, attachErr
		}
		members[memberName] = attached
	}

	coord.setMembers(members)
	coord.Start()

	return &DomainEndpoint{
		name:        spec.Name,
		networks:    networks,
		local:       domainLocal,
		members:     members,
		stream:      sharedStream,
		routeTable:  routeTable,
		coordinator: coord,
		onClose:     spec.OnClose,
	}, nil
}

// Name returns the MigrationDomain's name.
func (d *DomainEndpoint) Name() string {
	if d == nil {
		return ""
	}
	return d.name
}

// Networks returns a copy of the ordered member network names.
func (d *DomainEndpoint) Networks() []string {
	if d == nil {
		return nil
	}
	return append([]string(nil), d.networks...)
}

// Member returns the L5 attached destination for one member network.
func (d *DomainEndpoint) Member(network string) controlplane.AttachedDestination {
	if d == nil {
		return nil
	}
	return d.members[network]
}

// Coordinator returns the MigrationCoordinator owning this domain's routing policy.
func (d *DomainEndpoint) Coordinator() *MigrationCoordinator {
	if d == nil {
		return nil
	}
	return d.coordinator
}

func (d *DomainEndpoint) Hash() foundation.Hash {
	if d == nil || d.local == nil {
		return foundation.Hash{}
	}
	return d.local.Hash()
}

func (d *DomainEndpoint) B32() string {
	if d == nil || d.local == nil {
		return ""
	}
	return d.local.B32()
}

func (d *DomainEndpoint) Destination() []byte {
	if d == nil || d.local == nil {
		return nil
	}
	return d.local.Destination()
}

// DialStream dials address across the domain's member networks using the
// DomainDialSchedule attached to ctx (or default parallel domain member order).
func (d *DomainEndpoint) DialStream(ctx context.Context, address string, localPort uint16) (net.Conn, error) {
	if d == nil || d.stream == nil {
		return nil, net.ErrClosed
	}
	if sched, ok := domainDialScheduleFromContext(ctx); ok && sched.Sequential && len(sched.Legs) > 1 {
		return d.dialSequential(ctx, address, localPort, sched.Legs)
	}
	return d.stream.DialStream(ctx, address, localPort)
}

func (d *DomainEndpoint) dialSequential(ctx context.Context, address string, localPort uint16, legs []DomainDialLeg) (net.Conn, error) {
	var errs []error
	for _, leg := range legs {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		legCtx := WithDomainDialSchedule(ctx, DomainDialSchedule{
			Legs: []DomainDialLeg{{Network: leg.Network, After: leg.After}},
		})
		conn, err := d.stream.DialStream(legCtx, address, localPort)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// DialPinnedStream dials address strictly over pinnedNetwork without allowing
// the resulting connection to migrate onto sibling domain networks.
func (d *DomainEndpoint) DialPinnedStream(ctx context.Context, address string, localPort uint16, pinnedNetwork string) (net.Conn, error) {
	if d == nil || d.stream == nil {
		return nil, net.ErrClosed
	}
	if d.members[pinnedNetwork] == nil {
		return nil, controlplane.ErrDestinationCreation
	}
	return d.stream.DialPinned(ctx, address, localPort, pinnedNetwork, true)
}

// ListenStream opens one shared listener serving every member network in this
// MigrationDomain.
func (d *DomainEndpoint) ListenStream(ctx context.Context, address string) (net.Listener, error) {
	if d == nil || d.stream == nil {
		return nil, net.ErrClosed
	}
	return d.stream.ListenStream(ctx, address)
}

// WaitReady waits until at least one member network is ready.
func (d *DomainEndpoint) WaitReady(ctx context.Context) error {
	if d == nil || len(d.networks) == 0 {
		return net.ErrClosed
	}
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make([]error, len(d.networks))
	var anyOK bool
	var anyOnce sync.Once
	var wg sync.WaitGroup
	wg.Add(len(d.networks))
	for i, netName := range d.networks {
		go func(idx int, name string) {
			defer wg.Done()
			err := d.members[name].WaitReady(waitCtx)
			errs[idx] = err
			if err == nil {
				anyOnce.Do(func() {
					anyOK = true
					cancel()
				})
			}
		}(i, netName)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	if anyOK {
		return nil
	}
	return errors.Join(errs...)
}

// Close tears down the MigrationDomain in strict drain-before-wipe order:
// stop coordinator -> close shared TunnelNetwork -> DomainRouteTable.RetireAll()
// -> close member destinations -> wipe cloned local destination keys.
func (d *DomainEndpoint) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		if d.onClose != nil {
			d.onClose()
		}
		if d.coordinator != nil {
			d.coordinator.Stop()
		}
		if d.stream != nil {
			d.closeErr = errors.Join(d.closeErr, d.stream.Close())
		}
		if d.routeTable != nil {
			d.routeTable.RetireAll()
		}
		for _, netName := range d.networks {
			if member := d.members[netName]; member != nil {
				d.closeErr = errors.Join(d.closeErr, member.Close())
			}
		}
		if d.local != nil {
			d.local.ReleaseSensitive()
		}
	})
	return d.closeErr
}

// MigrationCoordinator is the L7 control-plane orchestrator for one
// MigrationDomain. All L4 callbacks enter via non-blocking bounded channels;
// all per-remote routing state is owned exclusively by the worker goroutine.
type MigrationCoordinator struct {
	name       string
	networks   []string
	networkSet map[string]int
	registries map[string]*observability.Registry
	policy     destination.RoutePolicy
	maxRemotes int

	routeTable *dataplane.RouterDomainRouteTable
	stream     *dataplane.StreamingTunnelTunnelNetwork

	membersMu sync.RWMutex
	// +checklocks:membersMu
	members map[string]controlplane.AttachedDestination

	telemetryCh   chan coordTelemetryEvent
	failureCh     chan coordFailureEvent
	preparedCh    chan coordPreparedEvent
	establishedCh chan coordEstablishedEvent
	netChangeCh   chan NetworkChangeSignal

	prepareSem chan struct{}
	prepMu     sync.Mutex
	// +checklocks:prepMu
	inFlight map[prepareKey]struct{}

	stateMu sync.Mutex
	// +checklocks:stateMu
	started bool
	// +checklocks:stateMu
	stopped bool
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	// Worker-owned state (never accessed outside runWorker).
	remotes   map[foundation.Hash]*remoteTrack
	downUntil map[string]time.Time
}

type prepareKey struct {
	remote  foundation.Hash
	network string
}

type telemetryKind uint8

const (
	telemetryRTT telemetryKind = iota
	telemetryPacket
	telemetryInbound
)

type coordTelemetryEvent struct {
	kind          telemetryKind
	remote        foundation.Hash
	network       string
	rtt           time.Duration
	sent          uint64
	retransmitted uint64
	current       bool
}

type coordFailureEvent struct {
	remote  foundation.Hash
	network string // empty indicates ReportRouteSilent on active network
	err     error
}

type coordPreparedEvent struct {
	remote  foundation.Hash
	network string
}

type coordEstablishedEvent struct {
	remote  foundation.Hash
	network string
}

type remoteTrack struct {
	activeNet         string
	pendingReturnNet  string
	pendingTargetNet  string
	pendingIsFailover bool
	lastUsed          time.Time
	lastMigration     time.Time
	perNet            map[string]*netTrack
}

type netTrack struct {
	ewmaMicros        float64
	samples           uint64
	sent              uint64
	retransmitted     uint64
	unhealthy         bool
	lastInbound       time.Time
	inboundOtherCount int
	inboundOtherSince time.Time
	lastWarmAttempt   time.Time
}

func newMigrationCoordinator(
	name string,
	networks []string,
	registries map[string]*observability.Registry,
	policy destination.RoutePolicy,
	maxRemotes int,
) *MigrationCoordinator {
	ctx, cancel := context.WithCancel(context.Background())
	netSet := make(map[string]int, len(networks))
	for i, n := range networks {
		netSet[n] = i
	}
	return &MigrationCoordinator{
		name:          name,
		networks:      append([]string(nil), networks...),
		networkSet:    netSet,
		registries:    registries,
		policy:        policy,
		maxRemotes:    maxRemotes,
		telemetryCh:   make(chan coordTelemetryEvent, coordinatorTelemetryCap),
		failureCh:     make(chan coordFailureEvent, coordinatorFailureCap),
		preparedCh:    make(chan coordPreparedEvent, coordinatorPreparedCap),
		establishedCh: make(chan coordEstablishedEvent, coordinatorEstablishedCap),
		netChangeCh:   make(chan NetworkChangeSignal, coordinatorNetChangeCap),
		prepareSem:    make(chan struct{}, coordinatorMaxAsyncPrepares),
		inFlight:      make(map[prepareKey]struct{}),
		ctx:           ctx,
		cancel:        cancel,
		remotes:       make(map[foundation.Hash]*remoteTrack),
		downUntil:     make(map[string]time.Time),
	}
}

func (c *MigrationCoordinator) setMembers(members map[string]controlplane.AttachedDestination) {
	copied := make(map[string]controlplane.AttachedDestination, len(members))
	for k, v := range members {
		copied[k] = v
	}
	c.membersMu.Lock()
	c.members = copied
	c.membersMu.Unlock()
}

func (c *MigrationCoordinator) removeMember(network string) {
	c.membersMu.Lock()
	delete(c.members, network)
	c.membersMu.Unlock()
}

func (c *MigrationCoordinator) member(network string) controlplane.AttachedDestination {
	c.membersMu.RLock()
	m := c.members[network]
	c.membersMu.RUnlock()
	return m
}

// Start launches the coordinator's background control loop.
func (c *MigrationCoordinator) Start() {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	if c.started || c.stopped {
		c.stateMu.Unlock()
		return
	}
	c.started = true
	c.wg.Add(1)
	c.stateMu.Unlock()
	go c.runWorker()
}

// Stop cancels the coordinator and waits for its worker and all async route
// preparations to exit.
func (c *MigrationCoordinator) Stop() {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	alreadyStopped := c.stopped
	c.stopped = true
	started := c.started
	c.stateMu.Unlock()
	if !alreadyStopped {
		c.cancel()
	}
	if started {
		c.wg.Wait()
	}
}

// NotifyNetworkChange delivers an OS network-change signal without blocking.
// Rapid updates coalesce onto the bounded channel.
func (c *MigrationCoordinator) NotifyNetworkChange(signal NetworkChangeSignal) {
	if c == nil || c.ctx.Err() != nil {
		return
	}
	owned := NetworkChangeSignal{
		Kind:     signal.Kind,
		Networks: append([]string(nil), signal.Networks...),
	}
	select {
	case c.netChangeCh <- owned:
	default:
		// Coalesce by dropping the oldest queued signal when full.
		select {
		case <-c.netChangeCh:
		default:
		}
		select {
		case c.netChangeCh <- owned:
		default:
		}
	}
}

// ObserveRouteRTT implements dataplane.StreamingTunnelRouteTelemetryObserver.
// Strictly non-blocking.
func (c *MigrationCoordinator) ObserveRouteRTT(remote foundation.Hash, network string, rtt time.Duration) {
	if c == nil || remote == (foundation.Hash{}) || rtt <= 0 {
		return
	}
	select {
	case c.telemetryCh <- coordTelemetryEvent{kind: telemetryRTT, remote: remote, network: network, rtt: rtt}:
	default:
	}
}

// ObserveRoutePacketOutcome implements dataplane.StreamingTunnelRouteTelemetryObserver.
// Strictly non-blocking.
func (c *MigrationCoordinator) ObserveRoutePacketOutcome(remote foundation.Hash, network string, sent, retransmitted uint64) {
	noCounts := sent == 0 && retransmitted == 0
	if c == nil || remote == (foundation.Hash{}) || noCounts {
		return
	}
	select {
	case c.telemetryCh <- coordTelemetryEvent{kind: telemetryPacket, remote: remote, network: network, sent: sent, retransmitted: retransmitted}:
	default:
	}
}

// ObserveInboundNetwork implements dataplane.StreamingTunnelRouteTelemetryObserver.
// Strictly non-blocking.
func (c *MigrationCoordinator) ObserveInboundNetwork(remote foundation.Hash, inboundNetwork string, current bool) {
	if c == nil || remote == (foundation.Hash{}) || inboundNetwork == "" {
		return
	}
	if _, ok := c.networkSet[inboundNetwork]; !ok {
		return
	}
	select {
	case c.telemetryCh <- coordTelemetryEvent{kind: telemetryInbound, remote: remote, network: inboundNetwork, current: current}:
	default:
	}
}

// ReportRouteSilent implements dataplane.StreamingTunnelRouteFailureObserver.
// Strictly non-blocking.
func (c *MigrationCoordinator) ReportRouteSilent(remote foundation.Hash) {
	if c == nil || remote == (foundation.Hash{}) {
		return
	}
	select {
	case c.failureCh <- coordFailureEvent{remote: remote}:
	default:
	}
}

func (c *MigrationCoordinator) onSendFailure(failure dataplane.RouterDomainRouteFailure) {
	if c == nil || failure.Remote == (foundation.Hash{}) {
		return
	}
	select {
	case c.failureCh <- coordFailureEvent{remote: failure.Remote, network: failure.Network, err: failure.Err}:
	default:
	}
}

func (c *MigrationCoordinator) onPreparedRoute(network string, remote foundation.Hash, exec *dataplane.RouterPreparedRouteSender) {
	if c == nil || remote == (foundation.Hash{}) || exec == nil {
		return
	}
	if c.routeTable != nil {
		c.routeTable.InstallSlot(remote, network, exec, false)
	}
	select {
	case c.preparedCh <- coordPreparedEvent{remote: remote, network: network}:
	default:
	}
}

func (c *MigrationCoordinator) notifyEstablished(remote foundation.Hash, network string) {
	if c == nil || remote == (foundation.Hash{}) || network == "" {
		return
	}
	select {
	case c.establishedCh <- coordEstablishedEvent{remote: remote, network: network}:
	default:
	}
}

// PrepareHandshake implements dataplane.StreamingTunnelHandshakeObserver.
func (c *MigrationCoordinator) PrepareHandshake(ctx context.Context, remote foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error) {
	if len(c.networks) == 0 {
		return nil, dataplane.StreamingTunnelErrTunnelSender
	}
	return c.PrepareInboundHandshake(ctx, remote, c.networks[0])
}

// PrepareInboundHandshake implements dataplane.StreamingTunnelInboundHandshakeObserver.
// When an inbound SYN arrives on inboundNetwork, Bob immediately prepares the
// reply route on that exact network so SYN-ACK returns on the working link.
func (c *MigrationCoordinator) PrepareInboundHandshake(ctx context.Context, remote foundation.Hash, inboundNetwork string) (dataplane.StreamingTunnelHandshakeFeedback, error) {
	if _, ok := c.networkSet[inboundNetwork]; !ok {
		if len(c.networks) == 0 {
			return nil, dataplane.StreamingTunnelErrTunnelSender
		}
		inboundNetwork = c.networks[0]
	}
	m := c.member(inboundNetwork)
	if m == nil {
		return nil, net.ErrClosed
	}
	fb, err := m.PrepareHandshake(ctx, remote)
	if err != nil {
		return nil, err
	}
	if exec := m.Execution(); exec != nil && c.routeTable != nil {
		c.routeTable.InstallSlot(remote, inboundNetwork, exec, false)
	}
	c.notifyEstablished(remote, inboundNetwork)
	return &domainInboundFeedback{
		coord:   c,
		remote:  remote,
		network: inboundNetwork,
		member:  m,
		inner:   fb,
	}, nil
}

// PrepareMultiLeg implements dataplane.StreamingTunnelMultiLegDialer, returning
// a lazy multi-leg plan running on one shared tunnelConn (one localID).
func (c *MigrationCoordinator) PrepareMultiLeg(ctx context.Context, remote foundation.Hash, pinnedNetwork string) (dataplane.StreamingTunnelMultiLegPlan, error) {
	if pinnedNetwork != "" {
		if _, ok := c.networkSet[pinnedNetwork]; !ok {
			return dataplane.StreamingTunnelMultiLegPlan{}, dataplane.StreamingTunnelErrTunnelSender
		}
		return dataplane.StreamingTunnelMultiLegPlan{
			Legs: []dataplane.StreamingTunnelMultiLegDial{
				{
					Network:  pinnedNetwork,
					Feedback: newDomainLegFeedback(c, remote, pinnedNetwork, true),
					After:    0,
				},
			},
		}, nil
	}

	if sched, ok := domainDialScheduleFromContext(ctx); ok && len(sched.Legs) > 0 {
		legs := make([]dataplane.StreamingTunnelMultiLegDial, 0, len(sched.Legs))
		for _, leg := range sched.Legs {
			if _, valid := c.networkSet[leg.Network]; !valid {
				continue
			}
			legs = append(legs, dataplane.StreamingTunnelMultiLegDial{
				Network:  leg.Network,
				Feedback: newDomainLegFeedback(c, remote, leg.Network, false),
				After:    leg.After,
			})
		}
		if len(legs) > 0 {
			return dataplane.StreamingTunnelMultiLegPlan{
				Legs:            legs,
				FastFailAdvance: sched.FastFailAdvance,
			}, nil
		}
	}

	legs := make([]dataplane.StreamingTunnelMultiLegDial, 0, len(c.networks))
	for _, netName := range c.networks {
		legs = append(legs, dataplane.StreamingTunnelMultiLegDial{
			Network:  netName,
			Feedback: newDomainLegFeedback(c, remote, netName, false),
			After:    0,
		})
	}
	return dataplane.StreamingTunnelMultiLegPlan{
		Legs:            legs,
		FastFailAdvance: true,
	}, nil
}

type domainInboundFeedback struct {
	coord   *MigrationCoordinator
	remote  foundation.Hash
	network string
	member  controlplane.AttachedDestination
	inner   dataplane.StreamingTunnelHandshakeFeedback
}

func (f *domainInboundFeedback) SendTunnel(ctx context.Context, delivery dataplane.StreamingTunnelDelivery) error {
	return f.inner.SendTunnel(ctx, delivery)
}

func (f *domainInboundFeedback) ConnectionPath() destination.ConnectionPath {
	if provider, ok := f.inner.(dataplane.StreamingTunnelHandshakePathProvider); ok {
		return provider.ConnectionPath()
	}
	return memberDefaultConnectionPath(f.member)
}

func (f *domainInboundFeedback) Established() {
	f.inner.Established()
	if exec := f.member.Execution(); exec != nil && f.coord.routeTable != nil {
		f.coord.routeTable.InstallSlot(f.remote, f.network, exec, false)
	}
	f.coord.notifyEstablished(f.remote, f.network)
}

func (f *domainInboundFeedback) NoResponse() {
	f.inner.NoResponse()
}

func (f *domainInboundFeedback) Cancel() {
	cancelHandshakeFeedback(f.inner)
}

// domainLegFeedback prepares one member network lazily on the first SYN send
// inside its own dialMultiLeg goroutine so slow networks never stall fast legs.
type domainLegFeedback struct {
	coord   *MigrationCoordinator
	remote  foundation.Hash
	network string
	pinned  bool

	mu sync.Mutex
	// +checklocks:mu
	inner dataplane.StreamingTunnelHandshakeFeedback
	// +checklocks:mu
	canceled bool
}

func newDomainLegFeedback(coord *MigrationCoordinator, remote foundation.Hash, network string, pinned bool) *domainLegFeedback {
	return &domainLegFeedback{
		coord:   coord,
		remote:  remote,
		network: network,
		pinned:  pinned,
	}
}

func cancelHandshakeFeedback(fb dataplane.StreamingTunnelHandshakeFeedback) {
	if fb == nil {
		return
	}
	if cancelable, ok := fb.(dataplane.StreamingTunnelCancelableHandshakeFeedback); ok {
		cancelable.Cancel()
	}
}

func (f *domainLegFeedback) SendTunnel(ctx context.Context, delivery dataplane.StreamingTunnelDelivery) error {
	f.mu.Lock()
	if f.canceled {
		f.mu.Unlock()
		return context.Canceled
	}
	inner := f.inner
	f.mu.Unlock()

	member := f.coord.member(f.network)
	if member == nil {
		return net.ErrClosed
	}

	if inner == nil {
		prepared, err := member.PrepareHandshake(ctx, f.remote)
		if err != nil {
			return err
		}
		var duplicate dataplane.StreamingTunnelHandshakeFeedback
		installedNew := false
		f.mu.Lock()
		if f.canceled {
			f.mu.Unlock()
			cancelHandshakeFeedback(prepared)
			return context.Canceled
		}
		if f.inner == nil {
			f.inner = prepared
			inner = prepared
			installedNew = true
		} else {
			inner = f.inner
			duplicate = prepared
		}
		f.mu.Unlock()
		if duplicate != nil {
			cancelHandshakeFeedback(duplicate)
		}
		if installedNew {
			f.mu.Lock()
			canceled := f.canceled
			f.mu.Unlock()
			if canceled {
				return context.Canceled
			}
			if exec := member.Execution(); exec != nil && f.coord.routeTable != nil {
				f.coord.routeTable.InstallSlot(f.remote, f.network, exec, false)
			}
		}
	}
	f.mu.Lock()
	canceled := f.canceled
	f.mu.Unlock()
	if canceled {
		return context.Canceled
	}
	return inner.SendTunnel(ctx, delivery)
}

func (f *domainLegFeedback) ConnectionPath() destination.ConnectionPath {
	f.mu.Lock()
	inner := f.inner
	f.mu.Unlock()
	if inner != nil {
		if provider, ok := inner.(dataplane.StreamingTunnelHandshakePathProvider); ok {
			return provider.ConnectionPath()
		}
	}
	return memberDefaultConnectionPath(f.coord.member(f.network))
}

func (f *domainLegFeedback) Established() {
	f.mu.Lock()
	inner := f.inner
	f.mu.Unlock()
	if inner != nil {
		inner.Established()
	}
	if member := f.coord.member(f.network); member != nil {
		if exec := member.Execution(); exec != nil && f.coord.routeTable != nil {
			f.coord.routeTable.InstallSlot(f.remote, f.network, exec, false)
		}
	}
	if !f.pinned && f.coord.routeTable != nil {
		f.coord.notifyEstablished(f.remote, f.network)
	}
}

func (f *domainLegFeedback) NoResponse() {
	f.mu.Lock()
	inner := f.inner
	f.mu.Unlock()
	if inner != nil {
		inner.NoResponse()
	}
}

func (f *domainLegFeedback) Cancel() {
	f.mu.Lock()
	f.canceled = true
	inner := f.inner
	f.inner = nil
	f.mu.Unlock()
	cancelHandshakeFeedback(inner)
}

func memberDefaultConnectionPath(m controlplane.AttachedDestination) destination.ConnectionPath {
	if m == nil {
		return destination.ConnectionPathUnknown
	}
	p := m.TunnelPolicy()
	if p.Inbound.ZeroHop && p.Outbound.ZeroHop {
		return destination.ConnectionPathDirect
	}
	return destination.ConnectionPathRelayed
}

func (c *MigrationCoordinator) runWorker() {
	defer c.wg.Done()
	ticker := time.NewTicker(defaultCoordinatorTick)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case sig := <-c.netChangeCh:
			c.handleNetworkChange(sig, time.Now())
		case fail := <-c.failureCh:
			c.handleFailure(fail, time.Now())
		case est := <-c.establishedCh:
			c.handleEstablished(est, time.Now())
		case prep := <-c.preparedCh:
			c.handlePrepared(prep, time.Now())
		case tel := <-c.telemetryCh:
			c.handleTelemetry(tel, time.Now())
		case now := <-ticker.C:
			c.handleTick(now)
		}
	}
}

func (c *MigrationCoordinator) getOrCreateRemote(remote foundation.Hash, now time.Time) *remoteTrack {
	rt, ok := c.remotes[remote]
	if ok {
		rt.lastUsed = now
		return rt
	}
	if len(c.remotes) >= c.maxRemotes {
		var oldestKey foundation.Hash
		var oldestTime time.Time
		first := true
		for k, v := range c.remotes {
			if first || v.lastUsed.Before(oldestTime) {
				oldestKey, oldestTime, first = k, v.lastUsed, false
			}
		}
		if !first {
			delete(c.remotes, oldestKey)
		}
	}
	perNet := make(map[string]*netTrack, len(c.networks))
	for _, netName := range c.networks {
		perNet[netName] = &netTrack{}
	}
	rt = &remoteTrack{
		lastUsed: now,
		perNet:   perNet,
	}
	c.remotes[remote] = rt
	return rt
}

func (c *MigrationCoordinator) handleEstablished(ev coordEstablishedEvent, now time.Time) {
	if _, ok := c.networkSet[ev.network]; !ok {
		return
	}
	if now.Before(c.downUntil[ev.network]) {
		return
	}
	rt := c.getOrCreateRemote(ev.remote, now)
	if rt.activeNet == "" {
		rt.activeNet = ev.network
		if c.routeTable != nil && c.routeTable.HasSlot(ev.remote, ev.network) {
			c.routeTable.SetActiveNetwork(ev.remote, ev.network)
		}
	}
	if nt := rt.perNet[ev.network]; nt != nil {
		nt.unhealthy = false
		nt.lastInbound = now
	}
	c.warmStandbys(rt, ev.remote, now, false)
}

func (c *MigrationCoordinator) handleTelemetry(ev coordTelemetryEvent, now time.Time) {
	switch ev.kind {
	case telemetryRTT:
		rt := c.getOrCreateRemote(ev.remote, now)
		netName := ev.network
		if _, ok := c.networkSet[netName]; !ok {
			activeNet, _ := c.routeTable.ActiveNetwork(ev.remote)
			netName = cmp.Or(rt.activeNet, activeNet)
		}
		nt := rt.perNet[netName]
		if nt == nil {
			return
		}
		micros := float64(ev.rtt.Microseconds())
		if micros <= 0 {
			micros = 1
		}
		if nt.samples == 0 {
			nt.ewmaMicros = micros
		} else {
			nt.ewmaMicros = (1-rttEWMAAlpha)*nt.ewmaMicros + rttEWMAAlpha*micros
		}
		nt.samples++
		nt.unhealthy = false
		if m := c.member(netName); m != nil {
			m.ObserveRouteRTT(ev.remote, ev.rtt)
		}
		c.evaluatePolicy(rt, ev.remote, now, false)

	case telemetryPacket:
		rt := c.getOrCreateRemote(ev.remote, now)
		netName := ev.network
		if _, ok := c.networkSet[netName]; !ok {
			activeNet, _ := c.routeTable.ActiveNetwork(ev.remote)
			netName = cmp.Or(rt.activeNet, activeNet)
		}
		nt := rt.perNet[netName]
		if nt == nil {
			return
		}
		nt.sent += ev.sent
		nt.retransmitted += ev.retransmitted
		if nt.sent > packetDecayThreshold {
			nt.sent /= 2
			nt.retransmitted /= 2
		}
		if m := c.member(netName); m != nil {
			m.ObserveRoutePacketOutcome(ev.remote, ev.sent, ev.retransmitted)
		}
		if ev.retransmitted > 0 {
			c.evaluatePolicy(rt, ev.remote, now, false)
		}

	case telemetryInbound:
		c.handleInbound(ev.remote, ev.network, ev.current, now)
	}
}

func (c *MigrationCoordinator) handleInbound(remote foundation.Hash, inboundNet string, current bool, now time.Time) {
	if _, ok := c.networkSet[inboundNet]; !ok {
		return
	}
	rt := c.getOrCreateRemote(remote, now)
	nt := rt.perNet[inboundNet]
	if nt == nil {
		return
	}
	if current {
		delete(c.downUntil, inboundNet)
		nt.unhealthy = false
		nt.lastInbound = now
	} else if now.Before(c.downUntil[inboundNet]) {
		return
	}
	if rt.activeNet == "" {
		rt.activeNet = inboundNet
		if c.routeTable.HasSlot(remote, inboundNet) {
			c.routeTable.SetActiveNetwork(remote, inboundNet)
		} else {
			rt.pendingReturnNet = inboundNet
			c.asyncPrepare(remote, inboundNet)
		}
		c.warmStandbys(rt, remote, now, false)
		return
	}
	if inboundNet == rt.activeNet {
		if current {
			for name, other := range rt.perNet {
				if name != inboundNet {
					other.inboundOtherCount = 0
					other.inboundOtherSince = time.Time{}
				}
			}
		}
		return
	}

	// Ignore trailing replies arriving on a previous network while the peer
	// settles onto our newly promoted active network, preventing ping-pong.
	if !rt.lastMigration.IsZero() && now.Sub(rt.lastMigration) < 500*time.Millisecond {
		return
	}

	// Inbound packet arrived on a sibling network different from active outbound.
	if !c.routeTable.HasSlot(remote, inboundNet) {
		c.asyncPrepare(remote, inboundNet)
	}
	nt.inboundOtherCount++
	if nt.inboundOtherSince.IsZero() {
		nt.inboundOtherSince = now
	}
	activeTrack := rt.perNet[rt.activeNet]
	activeQuiet := activeTrack == nil || activeTrack.lastInbound.IsZero() || now.Sub(activeTrack.lastInbound) >= defaultReturnSilenceWindow
	if nt.inboundOtherCount < 2 && !activeQuiet {
		return
	}
	// Threshold satisfied: switch responder return path onto inboundNet.
	if c.routeTable.HasSlot(remote, inboundNet) {
		c.switchRemote(rt, remote, inboundNet, true, now)
		return
	}
	rt.pendingReturnNet = inboundNet
	c.asyncPrepare(remote, inboundNet)
}

func (c *MigrationCoordinator) handleFailure(ev coordFailureEvent, now time.Time) {
	rt := c.getOrCreateRemote(ev.remote, now)
	failedNet := ev.network
	if failedNet == "" {
		activeNet, _ := c.routeTable.ActiveNetwork(ev.remote)
		failedNet = cmp.Or(rt.activeNet, activeNet)
	}
	if failedNet != "" {
		if nt := rt.perNet[failedNet]; nt != nil {
			nt.unhealthy = true
		}
		if m := c.member(failedNet); m != nil {
			m.RetireFailedRemote(ev.remote, ev.err)
		}
		c.asyncPrepare(ev.remote, failedNet)
	}
	c.warmStandbys(rt, ev.remote, now, true)
	c.evaluatePolicy(rt, ev.remote, now, true)
}

func (c *MigrationCoordinator) handlePrepared(ev coordPreparedEvent, now time.Time) {
	if now.Before(c.downUntil[ev.network]) {
		return
	}
	rt, ok := c.remotes[ev.remote]
	if !ok {
		return
	}
	if nt := rt.perNet[ev.network]; nt != nil {
		nt.unhealthy = false
	}
	if rt.pendingReturnNet == ev.network && c.routeTable.HasSlot(ev.remote, ev.network) {
		c.switchRemote(rt, ev.remote, ev.network, true, now)
		return
	}
	if rt.pendingTargetNet == ev.network && c.routeTable.HasSlot(ev.remote, ev.network) {
		isFailover := rt.pendingIsFailover
		rt.pendingTargetNet = ""
		rt.pendingIsFailover = false
		c.switchRemote(rt, ev.remote, ev.network, isFailover, now)
		return
	}
	c.evaluatePolicy(rt, ev.remote, now, false)
}

func (c *MigrationCoordinator) handleNetworkChange(sig NetworkChangeSignal, now time.Time) {
	targets := sig.Networks
	if len(targets) == 0 {
		targets = c.networks
	}
	switch sig.Kind {
	case NetworkChangeDown:
		affected := make(map[string]bool, len(targets))
		for _, netName := range targets {
			if _, ok := c.networkSet[netName]; !ok {
				continue
			}
			affected[netName] = true
			c.downUntil[netName] = now.Add(defaultDownHoldoff)
		}
		if len(affected) == 0 {
			return
		}
		for remote, rt := range c.remotes {
			for netName := range affected {
				if nt := rt.perNet[netName]; nt != nil {
					nt.unhealthy = true
				}
			}
			if affected[rt.pendingTargetNet] {
				rt.pendingTargetNet = ""
				rt.pendingIsFailover = false
			}
			if affected[rt.pendingReturnNet] {
				rt.pendingReturnNet = ""
			}
			if affected[rt.activeNet] {
				c.warmStandbys(rt, remote, now, true)
				c.evaluatePolicy(rt, remote, now, true)
			}
		}

	case NetworkChangeUp:
		for _, netName := range targets {
			if _, ok := c.networkSet[netName]; !ok {
				continue
			}
			delete(c.downUntil, netName)
			for remote, rt := range c.remotes {
				if nt := rt.perNet[netName]; nt != nil {
					nt.unhealthy = false
				}
				c.asyncPrepare(remote, netName)
				c.evaluatePolicy(rt, remote, now, false)
			}
		}

	case NetworkChangeTopology:
		for _, netName := range targets {
			if _, ok := c.networkSet[netName]; !ok {
				continue
			}
			if now.Before(c.downUntil[netName]) {
				continue
			}
			for remote, rt := range c.remotes {
				if nt := rt.perNet[netName]; nt != nil {
					nt.unhealthy = false
				}
				c.asyncPrepare(remote, netName)
				c.evaluatePolicy(rt, remote, now, false)
			}
		}
	}
}

func (c *MigrationCoordinator) handleTick(now time.Time) {
	for netName, until := range c.downUntil {
		if !now.Before(until) {
			delete(c.downUntil, netName)
			for remote, rt := range c.remotes {
				if nt := rt.perNet[netName]; nt != nil {
					nt.unhealthy = false
				}
				c.asyncPrepare(remote, netName)
			}
		}
	}
	for remote, rt := range c.remotes {
		c.warmStandbys(rt, remote, now, false)
		c.evaluatePolicy(rt, remote, now, false)
	}
}

func (c *MigrationCoordinator) warmStandbys(rt *remoteTrack, remote foundation.Hash, now time.Time, force bool) {
	for _, netName := range c.networks {
		if netName == rt.activeNet {
			continue
		}
		if now.Before(c.downUntil[netName]) {
			continue
		}
		if c.routeTable.HasSlot(remote, netName) {
			continue
		}
		nt := rt.perNet[netName]
		if nt == nil {
			continue
		}
		if !force && !nt.lastWarmAttempt.IsZero() && now.Sub(nt.lastWarmAttempt) < defaultStandbyWarmInterval {
			continue
		}
		nt.lastWarmAttempt = now
		c.asyncPrepare(remote, netName)
	}
}

func (c *MigrationCoordinator) asyncPrepare(remote foundation.Hash, network string) {
	if c.ctx.Err() != nil {
		return
	}
	m := c.member(network)
	if m == nil {
		return
	}
	key := prepareKey{remote: remote, network: network}
	c.prepMu.Lock()
	if _, active := c.inFlight[key]; active {
		c.prepMu.Unlock()
		return
	}
	select {
	case c.prepareSem <- struct{}{}:
	default:
		c.prepMu.Unlock()
		return
	}
	c.inFlight[key] = struct{}{}
	c.wg.Add(1)
	c.prepMu.Unlock()

	go func() {
		defer c.wg.Done()
		defer func() {
			c.prepMu.Lock()
			delete(c.inFlight, key)
			c.prepMu.Unlock()
			<-c.prepareSem
		}()
		prepCtx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
		defer cancel()
		if err := m.PrepareDestination(prepCtx, remote); err == nil {
			if exec := m.Execution(); exec != nil {
				c.onPreparedRoute(network, remote, exec)
			}
		}
	}()
}

func (c *MigrationCoordinator) evaluatePolicy(rt *remoteTrack, remote foundation.Hash, now time.Time, urgentFailover bool) {
	if rt == nil || rt.activeNet == "" || c.policy == nil {
		return
	}
	candidates := c.buildCandidates(rt, remote, now, false)
	currentIdx := -1
	for i := range candidates {
		if candidates[i].Current {
			currentIdx = i
			break
		}
	}
	if currentIdx < 0 {
		return
	}
	current := candidates[currentIdx]

	// Emergency fallback: if current is unhealthy and every non-suppressed
	// alternative is unready/unhealthy, temporarily lift soft-suppression so a
	// missed NetworkChangeUp can never leave streams permanently stranded.
	if !current.Healthy {
		hasViable := false
		for i := range candidates {
			if i != currentIdx && candidates[i].Ready && candidates[i].Healthy {
				hasViable = true
				break
			}
		}
		if !hasViable {
			candidates = c.buildCandidates(rt, remote, now, true)
			current = candidates[currentIdx]
		}
	}

	decision := safeSelectRoute(c.policy, current, candidates)
	targetIdx, ok := decision.TargetIndex()
	if !ok || targetIdx < 0 || targetIdx >= len(candidates) {
		return
	}
	target := candidates[targetIdx]
	if target.Network == "" || target.Network == rt.activeNet {
		return
	}
	isFailover := urgentFailover || !current.Healthy || current.LossRate > 0.10
	if !isFailover && !rt.lastMigration.IsZero() && now.Sub(rt.lastMigration) < defaultUpgradeCooldown {
		return
	}
	if c.routeTable.HasSlot(remote, target.Network) {
		c.switchRemote(rt, remote, target.Network, isFailover, now)
		return
	}
	rt.pendingTargetNet = target.Network
	rt.pendingIsFailover = isFailover
	c.asyncPrepare(remote, target.Network)
}

func (c *MigrationCoordinator) buildCandidates(rt *remoteTrack, remote foundation.Hash, now time.Time, allowSuppressed bool) []destination.PathCandidateSnapshot {
	out := make([]destination.PathCandidateSnapshot, 0, len(c.networks))
	for idx, netName := range c.networks {
		m := c.member(netName)
		var inReady, outReady int
		var inHops, outHops int
		path := destination.ConnectionPathUnknown
		if m != nil {
			inReady, outReady = m.PoolReadyCounts()
			tp := m.TunnelPolicy()
			inHops, outHops = tp.Inbound.Hops, tp.Outbound.Hops
			path = memberDefaultConnectionPath(m)
		}
		nt := rt.perNet[netName]
		var ewma time.Duration
		var loss float64
		var samples uint64
		unhealthy := false
		if nt != nil {
			if nt.samples > 0 && nt.ewmaMicros > 0 {
				ewma = time.Duration(nt.ewmaMicros) * time.Microsecond
			}
			if nt.sent > 0 {
				loss = min(1.0, float64(nt.retransmitted)/float64(nt.sent))
			}
			samples = nt.samples
			unhealthy = nt.unhealthy
		}
		hasSlot := c.routeTable != nil && c.routeTable.HasSlot(remote, netName)
		suppressed := !allowSuppressed && now.Before(c.downUntil[netName])
		ready := hasSlot || (inReady > 0 && outReady > 0)
		healthy := !unhealthy && !suppressed && ready
		out = append(out, destination.PathCandidateSnapshot{
			Network:       netName,
			Path:          path,
			Current:       netName == rt.activeNet,
			Healthy:       healthy,
			Ready:         ready,
			InboundReady:  inReady,
			OutboundReady: outReady,
			EWMARTT:       ewma,
			LossRate:      loss,
			Samples:       samples,
			InboundHops:   inHops,
			OutboundHops:  outHops,
			PreferenceIdx: idx,
		})
	}
	return out
}

func (c *MigrationCoordinator) switchRemote(rt *remoteTrack, remote foundation.Hash, targetNet string, isFailover bool, now time.Time) bool {
	if c.routeTable == nil || !c.routeTable.SetActiveNetwork(remote, targetNet) {
		return false
	}
	rt.activeNet = targetNet
	rt.lastMigration = now
	rt.pendingReturnNet = ""
	rt.pendingTargetNet = ""
	rt.pendingIsFailover = false
	for _, nt := range rt.perNet {
		nt.inboundOtherCount = 0
		nt.inboundOtherSince = time.Time{}
	}
	if nt := rt.perNet[targetNet]; nt != nil {
		nt.unhealthy = false
		nt.lastInbound = now
	}
	path := memberDefaultConnectionPath(c.member(targetNet))
	if c.stream != nil {
		c.stream.NotifyPathMigrated(remote, targetNet, path)
	}
	// Single-owner accounting: increment strictly on target network's registry.
	if reg := c.registries[targetNet]; reg != nil {
		if isFailover {
			reg.IncRouteMigrationFailover()
		} else {
			reg.IncRouteMigrationUpgrade()
		}
	}
	return true
}

func safeSelectRoute(policy destination.RoutePolicy, current destination.PathCandidateSnapshot, candidates []destination.PathCandidateSnapshot) (decision destination.RouteDecision) {
	defer func() {
		if recover() != nil {
			decision = destination.KeepCurrentRoute()
		}
	}()
	return policy.SelectRoute(current, candidates)
}

type defaultBalancedRoutePolicy struct{}

func (defaultBalancedRoutePolicy) SelectRoute(current destination.PathCandidateSnapshot, candidates []destination.PathCandidateSnapshot) destination.RouteDecision {
	const (
		hysteresis       = 25 * time.Millisecond
		minImproveRatio  = 0.25
		maxLossRate      = 0.05
		failoverLossRate = 0.10
	)
	needFailover := !current.Healthy || current.LossRate > failoverLossRate
	if needFailover {
		bestIdx := -1
		bestScore := math.Inf(1)
		for i, cand := range candidates {
			if cand.Current || !cand.Ready || !cand.Healthy {
				continue
			}
			score := balancedCandidateScore(cand)
			if bestIdx < 0 || score < bestScore {
				bestIdx, bestScore = i, score
			}
		}
		if bestIdx >= 0 {
			return destination.MigrateTo(bestIdx)
		}
		for i, cand := range candidates {
			if cand.Current || !cand.Ready {
				continue
			}
			score := balancedCandidateScore(cand)
			if bestIdx < 0 || score < bestScore {
				bestIdx, bestScore = i, score
			}
		}
		if bestIdx >= 0 {
			return destination.MigrateTo(bestIdx)
		}
		return destination.KeepCurrentRoute()
	}
	if current.Samples == 0 || current.EWMARTT <= 0 {
		return destination.KeepCurrentRoute()
	}
	curScore := balancedCandidateScore(current)
	bestIdx := -1
	bestScore := curScore
	for i, cand := range candidates {
		if cand.Current || !cand.Ready || !cand.Healthy || cand.Samples == 0 || cand.EWMARTT <= 0 {
			continue
		}
		if cand.LossRate > maxLossRate {
			continue
		}
		score := balancedCandidateScore(cand)
		diff := curScore - score
		if diff >= float64(hysteresis) && diff/curScore >= minImproveRatio && score < bestScore {
			bestIdx, bestScore = i, score
		}
	}
	if bestIdx >= 0 {
		return destination.MigrateTo(bestIdx)
	}
	return destination.KeepCurrentRoute()
}

func balancedCandidateScore(c destination.PathCandidateSnapshot) float64 {
	if c.Samples == 0 || c.EWMARTT <= 0 {
		return float64(time.Second) + float64(c.PreferenceIdx)*float64(time.Millisecond)
	}
	return float64(c.EWMARTT) * (1 + 8*c.LossRate)
}

var (
	_ dataplane.StreamingTunnelHandshakeObserver        = (*MigrationCoordinator)(nil)
	_ dataplane.StreamingTunnelInboundHandshakeObserver = (*MigrationCoordinator)(nil)
	_ dataplane.StreamingTunnelMultiLegDialer           = (*MigrationCoordinator)(nil)
	_ dataplane.StreamingTunnelRouteFailureObserver     = (*MigrationCoordinator)(nil)
	_ dataplane.StreamingTunnelRouteTelemetryObserver   = (*MigrationCoordinator)(nil)
	_ destination.StreamDestinationEndpoint             = (*DomainEndpoint)(nil)
	_ destination.ReadyDestinationEndpoint              = (*DomainEndpoint)(nil)
)
