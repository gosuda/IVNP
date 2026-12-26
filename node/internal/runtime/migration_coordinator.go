package noderuntime

import (
	"context"
	"errors"
	"math"
	"math/bits"
	"net"
	"sync"
	"sync/atomic"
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
	maxInlineDomainNets         = 8
	noNet                       = uint8(0xFF)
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
				coord.onSlotRetired(memberName)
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

// ActiveNetwork returns the domain's currently active member network for remote.
func (d *DomainEndpoint) ActiveNetwork(remote foundation.Hash) (string, bool) {
	if d == nil || d.routeTable == nil {
		return "", false
	}
	return d.routeTable.ActiveNetwork(remote)
}

// SetOnActiveNetworkChanged registers a callback fired whenever the domain's
// coordinator switches remote to a different active member network.
func (d *DomainEndpoint) SetOnActiveNetworkChanged(fn func(remote foundation.Hash, network string)) {
	if d == nil || d.coordinator == nil {
		return
	}
	d.coordinator.SetOnActiveNetworkChanged(fn)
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
	name        string
	netNames    []string
	netIndex    map[string]uint8
	registries  []*observability.Registry
	policy      destination.RoutePolicy
	maxRemotes  int
	allNetsMask uint64
	nowFn       func() time.Time

	routeTable *dataplane.RouterDomainRouteTable
	stream     *dataplane.StreamingTunnelTunnelNetwork

	membersMu sync.RWMutex
	// +checklocks:membersMu
	members []controlplane.AttachedDestination

	retiredSlotMask atomic.Uint64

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
	epoch                  time.Time
	remotes                []remoteTrack
	extraNetTracks         []netTrack
	remoteIdx              map[foundation.Hash]uint32
	downUntilNano          [maxInlineDomainNets]int64
	extraDownUntilNano     []int64
	candidateScratch       []destination.PathCandidateSnapshot
	memberSnapScratch      []netMemberSnapshot
	lastRouteEvictionGen   uint64
	onActiveNetworkChanged atomic.Pointer[func(foundation.Hash, string)]
}

// SetOnActiveNetworkChanged registers a callback fired whenever switchRemote
// moves remote onto a different active member network.
func (c *MigrationCoordinator) SetOnActiveNetworkChanged(fn func(remote foundation.Hash, network string)) {
	if c == nil {
		return
	}
	if fn == nil {
		c.onActiveNetworkChanged.Store(nil)
		return
	}
	c.onActiveNetworkChanged.Store(&fn)
}

type prepareKey struct {
	remote foundation.Hash
	netIdx uint8
}

type telemetryKind uint8

const (
	telemetryRTT telemetryKind = iota
	telemetryPacket
	telemetryInbound
)

type coordTelemetryEvent struct {
	remote        foundation.Hash
	rtt           time.Duration
	sent          uint64
	retransmitted uint64
	kind          telemetryKind
	netIdx        uint8
	current       bool
}

type coordFailureEvent struct {
	remote foundation.Hash
	err    error
	netIdx uint8 // noNet indicates ReportRouteSilent on active network
}

type coordPreparedEvent struct {
	remote foundation.Hash
	netIdx uint8
}

type coordEstablishedEvent struct {
	remote foundation.Hash
	netIdx uint8
}

type remoteTrack struct {
	perNet            [maxInlineDomainNets]netTrack
	lastUsedNano      int64
	lastMigrationNano int64
	slotMask          uint64
	hash              foundation.Hash
	activeNet         uint8
	pendingReturnNet  uint8
	pendingTargetNet  uint8
	pendingIsFailover bool
	dirty             bool
}

type netTrack struct {
	ewmaMicros            float64
	samples               uint64
	sent                  uint64
	retransmitted         uint64
	lastInboundNano       int64
	inboundOtherSinceNano int64
	lastWarmAttemptNano   int64
	inboundOtherCount     uint32
	unhealthy             bool
	_                     [3]byte
}

type netMemberSnapshot struct {
	inReady  int
	outReady int
	inHops   int
	outHops  int
	path     destination.ConnectionPath
	down     bool
}

func newMigrationCoordinator(
	name string,
	networks []string,
	registries map[string]*observability.Registry,
	policy destination.RoutePolicy,
	maxRemotes int,
) *MigrationCoordinator {
	ctx, cancel := context.WithCancel(context.Background())
	if maxRemotes <= 0 {
		maxRemotes = defaultDomainMaxRemotes
	}
	if len(networks) > int(noNet) {
		networks = networks[:noNet]
	}
	netNames := append([]string(nil), networks...)
	netIndex := make(map[string]uint8, len(netNames))
	regs := make([]*observability.Registry, len(netNames))
	for i, n := range netNames {
		netIndex[n] = uint8(i)
		if registries != nil {
			regs[i] = registries[n]
		}
	}
	var allNetsMask uint64
	if len(netNames) > 0 && len(netNames) < 64 {
		allNetsMask = (uint64(1) << uint(len(netNames))) - 1
	} else if len(netNames) == 64 {
		allNetsMask = ^uint64(0)
	}
	initCap := min(maxRemotes, 16)
	var extraDownUntil []int64
	var memberSnapScratch []netMemberSnapshot
	if len(netNames) > maxInlineDomainNets {
		extraDownUntil = make([]int64, len(netNames))
		memberSnapScratch = make([]netMemberSnapshot, len(netNames))
	}
	return &MigrationCoordinator{
		name:               name,
		netNames:           netNames,
		netIndex:           netIndex,
		registries:         regs,
		policy:             policy,
		maxRemotes:         maxRemotes,
		allNetsMask:        allNetsMask,
		members:            make([]controlplane.AttachedDestination, len(netNames)),
		telemetryCh:        make(chan coordTelemetryEvent, coordinatorTelemetryCap),
		failureCh:          make(chan coordFailureEvent, coordinatorFailureCap),
		preparedCh:         make(chan coordPreparedEvent, coordinatorPreparedCap),
		establishedCh:      make(chan coordEstablishedEvent, coordinatorEstablishedCap),
		netChangeCh:        make(chan NetworkChangeSignal, coordinatorNetChangeCap),
		prepareSem:         make(chan struct{}, coordinatorMaxAsyncPrepares),
		inFlight:           make(map[prepareKey]struct{}),
		ctx:                ctx,
		cancel:             cancel,
		remotes:            make([]remoteTrack, 0, initCap),
		remoteIdx:          make(map[foundation.Hash]uint32, initCap),
		extraDownUntilNano: extraDownUntil,
		candidateScratch:   make([]destination.PathCandidateSnapshot, len(netNames)),
		memberSnapScratch:  memberSnapScratch,
	}
}

func (c *MigrationCoordinator) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// monoNano maps t to an epoch-relative monotonic nanosecond timestamp where 0
// denotes unset.
func (c *MigrationCoordinator) monoNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	if c.epoch.IsZero() {
		c.epoch = t
	}
	n := int64(t.Sub(c.epoch)) + 1
	if n == 0 {
		return -1
	}
	return n
}

func (c *MigrationCoordinator) validNetIdx(netIdx uint8) bool {
	return int(netIdx) < len(c.netNames)
}

func (c *MigrationCoordinator) lookupNetIdx(network string) uint8 {
	if network == "" {
		return noNet
	}
	if idx, ok := c.netIndex[network]; ok {
		return idx
	}
	return noNet
}

func (c *MigrationCoordinator) useExtraNetTracks() bool {
	return len(c.netNames) > maxInlineDomainNets
}

func (c *MigrationCoordinator) netTrackAt(slot uint32, netIdx uint8) *netTrack {
	if !c.useExtraNetTracks() {
		return &c.remotes[slot].perNet[netIdx]
	}
	return &c.extraNetTracks[int(slot)*len(c.netNames)+int(netIdx)]
}

func (c *MigrationCoordinator) downUntilAt(netIdx uint8) int64 {
	if !c.validNetIdx(netIdx) {
		return 0
	}
	if c.extraDownUntilNano != nil {
		return c.extraDownUntilNano[netIdx]
	}
	return c.downUntilNano[netIdx]
}

func (c *MigrationCoordinator) setDownUntil(netIdx uint8, untilNano int64) {
	if !c.validNetIdx(netIdx) {
		return
	}
	if c.extraDownUntilNano != nil {
		c.extraDownUntilNano[netIdx] = untilNano
		return
	}
	c.downUntilNano[netIdx] = untilNano
}

func (c *MigrationCoordinator) isDown(netIdx uint8, nowNano int64) bool {
	until := c.downUntilAt(netIdx)
	return until != 0 && nowNano < until
}

func (c *MigrationCoordinator) setMembers(members map[string]controlplane.AttachedDestination) {
	copied := make([]controlplane.AttachedDestination, len(c.netNames))
	for k, v := range members {
		if idx, ok := c.netIndex[k]; ok {
			copied[idx] = v
		}
	}
	c.membersMu.Lock()
	c.members = copied
	c.membersMu.Unlock()
}

func (c *MigrationCoordinator) removeMember(network string) {
	idx, ok := c.netIndex[network]
	if !ok {
		return
	}
	c.membersMu.Lock()
	if int(idx) < len(c.members) {
		c.members[idx] = nil
	}
	c.membersMu.Unlock()
}

func (c *MigrationCoordinator) onSlotRetired(network string) {
	if idx, ok := c.netIndex[network]; ok && idx < 64 {
		c.retiredSlotMask.Or(uint64(1) << idx)
	}
}

func (c *MigrationCoordinator) member(network string) controlplane.AttachedDestination {
	idx, ok := c.netIndex[network]
	if !ok {
		return nil
	}
	return c.memberByIdx(idx)
}

func (c *MigrationCoordinator) memberByIdx(netIdx uint8) controlplane.AttachedDestination {
	c.membersMu.RLock()
	var m controlplane.AttachedDestination
	if int(netIdx) < len(c.members) {
		m = c.members[netIdx]
	}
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
	case c.telemetryCh <- coordTelemetryEvent{kind: telemetryRTT, remote: remote, netIdx: c.lookupNetIdx(network), rtt: rtt}:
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
	case c.telemetryCh <- coordTelemetryEvent{kind: telemetryPacket, remote: remote, netIdx: c.lookupNetIdx(network), sent: sent, retransmitted: retransmitted}:
	default:
	}
}

// ObserveInboundNetwork implements dataplane.StreamingTunnelRouteTelemetryObserver.
// Strictly non-blocking.
func (c *MigrationCoordinator) ObserveInboundNetwork(remote foundation.Hash, inboundNetwork string, current bool) {
	if c == nil || remote == (foundation.Hash{}) || inboundNetwork == "" {
		return
	}
	netIdx, ok := c.netIndex[inboundNetwork]
	if !ok {
		return
	}
	select {
	case c.telemetryCh <- coordTelemetryEvent{kind: telemetryInbound, remote: remote, netIdx: netIdx, current: current}:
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
	case c.failureCh <- coordFailureEvent{remote: remote, netIdx: noNet}:
	default:
	}
}

func (c *MigrationCoordinator) onSendFailure(failure dataplane.RouterDomainRouteFailure) {
	if c == nil || failure.Remote == (foundation.Hash{}) {
		return
	}
	netIdx := noNet
	if failure.Network != "" {
		idx, ok := c.netIndex[failure.Network]
		if !ok {
			return
		}
		netIdx = idx
	}
	select {
	case c.failureCh <- coordFailureEvent{remote: failure.Remote, netIdx: netIdx, err: failure.Err}:
	default:
	}
}

func (c *MigrationCoordinator) onPreparedRoute(network string, remote foundation.Hash, exec *dataplane.RouterPreparedRouteSender) {
	if c == nil || remote == (foundation.Hash{}) || exec == nil {
		return
	}
	netIdx, ok := c.netIndex[network]
	if !ok {
		return
	}
	if c.routeTable != nil {
		if !c.routeTable.InstallSlot(remote, network, exec, false) {
			return
		}
	}
	select {
	case c.preparedCh <- coordPreparedEvent{remote: remote, netIdx: netIdx}:
	default:
	}
}

func (c *MigrationCoordinator) notifyEstablished(remote foundation.Hash, network string) {
	if c == nil || remote == (foundation.Hash{}) || network == "" {
		return
	}
	netIdx, ok := c.netIndex[network]
	if !ok {
		return
	}
	select {
	case c.establishedCh <- coordEstablishedEvent{remote: remote, netIdx: netIdx}:
	default:
	}
}

// PrepareHandshake implements dataplane.StreamingTunnelHandshakeObserver.
func (c *MigrationCoordinator) PrepareHandshake(ctx context.Context, remote foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error) {
	if len(c.netNames) == 0 {
		return nil, dataplane.StreamingTunnelErrTunnelSender
	}
	return c.PrepareInboundHandshake(ctx, remote, c.netNames[0])
}

// PrepareInboundHandshake implements dataplane.StreamingTunnelInboundHandshakeObserver.
// When an inbound SYN arrives on inboundNetwork, Bob immediately prepares the
// reply route on that exact network so SYN-ACK returns on the working link.
func (c *MigrationCoordinator) PrepareInboundHandshake(ctx context.Context, remote foundation.Hash, inboundNetwork string) (dataplane.StreamingTunnelHandshakeFeedback, error) {
	netIdx, ok := c.netIndex[inboundNetwork]
	if !ok {
		if len(c.netNames) == 0 {
			return nil, dataplane.StreamingTunnelErrTunnelSender
		}
		netIdx = 0
		inboundNetwork = c.netNames[0]
	}
	m := c.memberByIdx(netIdx)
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
		if _, ok := c.netIndex[pinnedNetwork]; !ok {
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
			if _, valid := c.netIndex[leg.Network]; !valid {
				continue
			}
			legs = append(legs, dataplane.StreamingTunnelMultiLegDial{
				Network:  leg.Network,
				Feedback: newDomainLegFeedback(c, remote, leg.Network, false),
				After:    leg.After,
			})
		}
		if len(legs) == 0 {
			return dataplane.StreamingTunnelMultiLegPlan{}, dataplane.StreamingTunnelErrTunnelSender
		}
		return dataplane.StreamingTunnelMultiLegPlan{
			Legs:            legs,
			FastFailAdvance: sched.FastFailAdvance,
		}, nil
	}

	legs := make([]dataplane.StreamingTunnelMultiLegDial, 0, len(c.netNames))
	for _, netName := range c.netNames {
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

func connectionPathFromPolicy(p destination.TunnelPoolConfig) destination.ConnectionPath {
	if p.Inbound.ZeroHop && p.Outbound.ZeroHop {
		return destination.ConnectionPathDirect
	}
	return destination.ConnectionPathRelayed
}

func memberDefaultConnectionPath(m controlplane.AttachedDestination) destination.ConnectionPath {
	if m == nil {
		return destination.ConnectionPathUnknown
	}
	return connectionPathFromPolicy(m.TunnelPolicy())
}

func (c *MigrationCoordinator) runWorker() {
	defer c.wg.Done()
	if c.epoch.IsZero() {
		c.epoch = c.now()
	}
	ticker := time.NewTicker(defaultCoordinatorTick)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case sig := <-c.netChangeCh:
			c.handleNetworkChange(sig, c.now())
		case fail := <-c.failureCh:
			c.handleFailure(fail, c.now())
		case est := <-c.establishedCh:
			c.handleEstablished(est, c.now())
		case prep := <-c.preparedCh:
			c.handlePrepared(prep, c.now())
		case tel := <-c.telemetryCh:
			c.handleTelemetry(tel, c.now())
		case now := <-ticker.C:
			if c.nowFn != nil {
				now = c.nowFn()
			}
			c.handleTick(now)
		}
	}
}

func (c *MigrationCoordinator) getOrCreateRemote(remote foundation.Hash, nowNano int64) uint32 {
	if slot, ok := c.remoteIdx[remote]; ok {
		c.remotes[slot].lastUsedNano = nowNano
		return slot
	}
	if len(c.remotes) >= c.maxRemotes {
		oldestSlot := uint32(0)
		oldestNano := c.remotes[0].lastUsedNano
		for i := 1; i < len(c.remotes); i++ {
			if c.remotes[i].lastUsedNano < oldestNano {
				oldestNano = c.remotes[i].lastUsedNano
				oldestSlot = uint32(i)
			}
		}
		c.evictRemote(oldestSlot)
	}
	slot := uint32(len(c.remotes))
	c.remotes = append(c.remotes, remoteTrack{
		hash:             remote,
		lastUsedNano:     nowNano,
		activeNet:        noNet,
		pendingReturnNet: noNet,
		pendingTargetNet: noNet,
		dirty:            true,
	})
	if c.useExtraNetTracks() {
		n := len(c.netNames)
		start := len(c.extraNetTracks)
		need := start + n
		if cap(c.extraNetTracks) < need {
			grown := make([]netTrack, need, max(need, cap(c.extraNetTracks)*2))
			copy(grown, c.extraNetTracks)
			c.extraNetTracks = grown
		} else {
			c.extraNetTracks = c.extraNetTracks[:need]
			clear(c.extraNetTracks[start:need])
		}
	}
	c.remoteIdx[remote] = slot
	if c.routeTable != nil {
		c.syncRemoteSlots(slot)
	}
	return slot
}

func (c *MigrationCoordinator) evictRemote(slot uint32) {
	last := uint32(len(c.remotes) - 1)
	delete(c.remoteIdx, c.remotes[slot].hash)
	if slot != last {
		c.remotes[slot] = c.remotes[last]
		c.remoteIdx[c.remotes[slot].hash] = slot
		if c.useExtraNetTracks() {
			n := len(c.netNames)
			copy(
				c.extraNetTracks[int(slot)*n:int(slot+1)*n],
				c.extraNetTracks[int(last)*n:int(last+1)*n],
			)
		}
	}
	c.remotes[last] = remoteTrack{}
	c.remotes = c.remotes[:last]
	if c.useExtraNetTracks() {
		n := len(c.netNames)
		clear(c.extraNetTracks[int(last)*n : int(last+1)*n])
		c.extraNetTracks = c.extraNetTracks[:int(last)*n]
	}
}

func (c *MigrationCoordinator) hasSlotBit(rt *remoteTrack, netIdx uint8) bool {
	if netIdx < 64 {
		return rt.slotMask&(uint64(1)<<netIdx) != 0
	}
	return c.routeTable != nil && c.routeTable.HasSlot(rt.hash, c.netNames[netIdx])
}

func (c *MigrationCoordinator) setSlotBit(rt *remoteTrack, netIdx uint8) {
	if netIdx < 64 {
		rt.slotMask |= uint64(1) << netIdx
	}
}

func (c *MigrationCoordinator) clearSlotBit(rt *remoteTrack, netIdx uint8) {
	if netIdx < 64 {
		rt.slotMask &^= uint64(1) << netIdx
	}
}

func (c *MigrationCoordinator) syncEvictionGen() {
	if c.routeTable == nil {
		return
	}
	gen := c.routeTable.EvictionGen()
	if gen == c.lastRouteEvictionGen {
		return
	}
	c.lastRouteEvictionGen = gen
	for i := range c.remotes {
		c.remotes[i].dirty = true
	}
}

func (c *MigrationCoordinator) syncRemoteSlots(slot uint32) {
	rt := &c.remotes[slot]
	if c.routeTable == nil {
		rt.slotMask = 0
		rt.dirty = true
		return
	}
	retired := c.retiredSlotMask.Load()
	var mask uint64
	limit := min(len(c.netNames), 64)
	for i := range limit {
		bit := uint64(1) << uint(i)
		if retired&bit != 0 {
			continue
		}
		if c.routeTable.HasSlot(rt.hash, c.netNames[i]) {
			mask |= bit
		}
	}
	rt.slotMask = mask
	rt.dirty = false
}

func (c *MigrationCoordinator) syncSlot(slot uint32, netIdx uint8) bool {
	rt := &c.remotes[slot]
	if c.routeTable == nil || !c.validNetIdx(netIdx) {
		return false
	}
	if netIdx < 64 && c.retiredSlotMask.Load()&(uint64(1)<<netIdx) != 0 {
		rt.slotMask &^= uint64(1) << netIdx
		return false
	}
	has := c.routeTable.HasSlot(rt.hash, c.netNames[netIdx])
	if has {
		c.setSlotBit(rt, netIdx)
	} else {
		c.clearSlotBit(rt, netIdx)
	}
	return has
}

func (c *MigrationCoordinator) resolveNetIdx(slot uint32, netIdx uint8) uint8 {
	if c.validNetIdx(netIdx) {
		return netIdx
	}
	if active := c.remotes[slot].activeNet; c.validNetIdx(active) {
		return active
	}
	if c.routeTable != nil {
		if activeNet, ok := c.routeTable.ActiveNetwork(c.remotes[slot].hash); ok {
			return c.lookupNetIdx(activeNet)
		}
	}
	return noNet
}

func (c *MigrationCoordinator) snapshotMembers(buf []netMemberSnapshot, nowNano int64) []netMemberSnapshot {
	n := len(c.netNames)
	var snaps []netMemberSnapshot
	if n <= len(buf) {
		snaps = buf[:n]
	} else {
		snaps = c.memberSnapScratch[:n]
	}

	var attachedBuf [maxInlineDomainNets]controlplane.AttachedDestination
	var attached []controlplane.AttachedDestination
	if n <= len(attachedBuf) {
		attached = attachedBuf[:n]
	} else {
		attached = make([]controlplane.AttachedDestination, n)
	}

	c.membersMu.RLock()
	copy(attached, c.members)
	c.membersMu.RUnlock()

	for i := range n {
		m := attached[i]
		snap := netMemberSnapshot{
			path: destination.ConnectionPathUnknown,
			down: c.isDown(uint8(i), nowNano),
		}
		if m != nil {
			snap.inReady, snap.outReady = m.PoolReadyCounts()
			tp := m.TunnelPolicy()
			snap.inHops, snap.outHops = tp.Inbound.Hops, tp.Outbound.Hops
			snap.path = connectionPathFromPolicy(tp)
		}
		snaps[i] = snap
	}
	return snaps
}

func (c *MigrationCoordinator) handleEstablished(ev coordEstablishedEvent, now time.Time) {
	if !c.validNetIdx(ev.netIdx) {
		return
	}
	nowNano := c.monoNano(now)
	if c.isDown(ev.netIdx, nowNano) {
		return
	}
	slot := c.getOrCreateRemote(ev.remote, nowNano)
	rt := &c.remotes[slot]
	hasSlot := c.syncSlot(slot, ev.netIdx)
	if rt.activeNet == noNet {
		rt.activeNet = ev.netIdx
		if c.routeTable != nil && hasSlot {
			c.routeTable.SetActiveNetwork(ev.remote, c.netNames[ev.netIdx])
		}
	}
	nt := c.netTrackAt(slot, ev.netIdx)
	nt.unhealthy = false
	nt.lastInboundNano = nowNano
	c.warmStandbys(slot, nowNano, false, c.retiredSlotMask.Load())
}

func (c *MigrationCoordinator) handleTelemetry(ev coordTelemetryEvent, now time.Time) {
	switch ev.kind {
	case telemetryRTT:
		nowNano := c.monoNano(now)
		slot := c.getOrCreateRemote(ev.remote, nowNano)
		netIdx := c.resolveNetIdx(slot, ev.netIdx)
		if !c.validNetIdx(netIdx) {
			return
		}
		nt := c.netTrackAt(slot, netIdx)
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
		if m := c.memberByIdx(netIdx); m != nil {
			m.ObserveRouteRTT(ev.remote, ev.rtt)
		}
		c.evaluatePolicy(slot, nowNano, false)

	case telemetryPacket:
		nowNano := c.monoNano(now)
		slot := c.getOrCreateRemote(ev.remote, nowNano)
		netIdx := c.resolveNetIdx(slot, ev.netIdx)
		if !c.validNetIdx(netIdx) {
			return
		}
		nt := c.netTrackAt(slot, netIdx)
		nt.sent += ev.sent
		nt.retransmitted += ev.retransmitted
		if nt.sent > packetDecayThreshold {
			nt.sent /= 2
			nt.retransmitted /= 2
		}
		if m := c.memberByIdx(netIdx); m != nil {
			m.ObserveRoutePacketOutcome(ev.remote, ev.sent, ev.retransmitted)
		}
		if ev.retransmitted > 0 {
			c.evaluatePolicy(slot, nowNano, false)
		}

	case telemetryInbound:
		c.handleInbound(ev.remote, ev.netIdx, ev.current, now)
	}
}

func (c *MigrationCoordinator) handleInbound(remote foundation.Hash, inboundIdx uint8, current bool, now time.Time) {
	if !c.validNetIdx(inboundIdx) {
		return
	}
	nowNano := c.monoNano(now)
	slot := c.getOrCreateRemote(remote, nowNano)
	rt := &c.remotes[slot]
	nt := c.netTrackAt(slot, inboundIdx)
	if current {
		c.setDownUntil(inboundIdx, 0)
		nt.unhealthy = false
		nt.lastInboundNano = nowNano
	} else if c.isDown(inboundIdx, nowNano) {
		return
	}
	if rt.activeNet == noNet {
		rt.activeNet = inboundIdx
		if c.hasSlotBit(rt, inboundIdx) || c.syncSlot(slot, inboundIdx) {
			if !c.routeTable.SetActiveNetwork(remote, c.netNames[inboundIdx]) {
				c.clearSlotBit(rt, inboundIdx)
				rt.pendingReturnNet = inboundIdx
				c.asyncPrepare(remote, inboundIdx)
			}
		} else {
			rt.pendingReturnNet = inboundIdx
			c.asyncPrepare(remote, inboundIdx)
		}
		c.warmStandbys(slot, nowNano, false, c.retiredSlotMask.Load())
		return
	}
	if inboundIdx == rt.activeNet {
		if current {
			for i := range c.netNames {
				idx := uint8(i)
				if idx != inboundIdx {
					other := c.netTrackAt(slot, idx)
					other.inboundOtherCount = 0
					other.inboundOtherSinceNano = 0
				}
			}
		}
		return
	}

	// Ignore trailing replies arriving on a previous network while the peer
	// settles onto our newly promoted active network, preventing ping-pong.
	if rt.lastMigrationNano != 0 && nowNano-rt.lastMigrationNano < int64(500*time.Millisecond) {
		return
	}

	// Inbound packet arrived on a sibling network different from active outbound.
	hasSlot := c.hasSlotBit(rt, inboundIdx) || c.syncSlot(slot, inboundIdx)
	if !hasSlot {
		c.asyncPrepare(remote, inboundIdx)
	}
	if nt.inboundOtherCount < math.MaxUint32 {
		nt.inboundOtherCount++
	}
	if nt.inboundOtherSinceNano == 0 {
		nt.inboundOtherSinceNano = nowNano
	}
	activeTrack := c.netTrackAt(slot, rt.activeNet)
	activeQuiet := activeTrack.lastInboundNano == 0 || nowNano-activeTrack.lastInboundNano >= int64(defaultReturnSilenceWindow)
	if nt.inboundOtherCount < 2 && !activeQuiet {
		return
	}
	// Threshold satisfied: switch responder return path onto inboundIdx.
	if hasSlot && c.switchRemote(slot, inboundIdx, true, nowNano) {
		return
	}
	rt.pendingReturnNet = inboundIdx
	c.asyncPrepare(remote, inboundIdx)
}

func (c *MigrationCoordinator) handleFailure(ev coordFailureEvent, now time.Time) {
	nowNano := c.monoNano(now)
	slot := c.getOrCreateRemote(ev.remote, nowNano)
	rt := &c.remotes[slot]
	rt.dirty = true
	failedIdx := c.resolveNetIdx(slot, ev.netIdx)
	if c.validNetIdx(failedIdx) {
		c.netTrackAt(slot, failedIdx).unhealthy = true
		if m := c.memberByIdx(failedIdx); m != nil {
			m.RetireFailedRemote(ev.remote, ev.err)
		}
		c.asyncPrepare(ev.remote, failedIdx)
	}
	if c.routeTable != nil {
		c.syncRemoteSlots(slot)
	}
	c.warmStandbys(slot, nowNano, true, c.retiredSlotMask.Load())
	c.evaluatePolicy(slot, nowNano, true)
}

func (c *MigrationCoordinator) handlePrepared(ev coordPreparedEvent, now time.Time) {
	if !c.validNetIdx(ev.netIdx) {
		return
	}
	nowNano := c.monoNano(now)
	if c.isDown(ev.netIdx, nowNano) {
		return
	}
	slot, ok := c.remoteIdx[ev.remote]
	if !ok {
		return
	}
	rt := &c.remotes[slot]
	c.netTrackAt(slot, ev.netIdx).unhealthy = false
	hasSlot := c.syncSlot(slot, ev.netIdx)
	if rt.pendingReturnNet == ev.netIdx && hasSlot {
		c.switchRemote(slot, ev.netIdx, true, nowNano)
		return
	}
	if rt.pendingTargetNet == ev.netIdx && hasSlot {
		isFailover := rt.pendingIsFailover
		rt.pendingTargetNet = noNet
		rt.pendingIsFailover = false
		c.switchRemote(slot, ev.netIdx, isFailover, nowNano)
		return
	}
	c.evaluatePolicy(slot, nowNano, false)
}

func maskHasNet(mask uint64, extra []bool, idx uint8) bool {
	if idx == noNet {
		return false
	}
	if idx < 64 {
		return mask&(uint64(1)<<idx) != 0
	}
	return int(idx) < len(extra) && extra[idx]
}

func (c *MigrationCoordinator) handleNetworkChange(sig NetworkChangeSignal, now time.Time) {
	targets := sig.Networks
	if len(targets) == 0 {
		targets = c.netNames
	}
	nowNano := c.monoNano(now)
	switch sig.Kind {
	case NetworkChangeDown:
		var affectedMask uint64
		var affectedExtra []bool
		if len(c.netNames) > 64 {
			affectedExtra = make([]bool, len(c.netNames))
		}
		hasAffected := false
		untilNano := nowNano + int64(defaultDownHoldoff)
		for _, netName := range targets {
			netIdx, ok := c.netIndex[netName]
			if !ok {
				continue
			}
			hasAffected = true
			if netIdx < 64 {
				affectedMask |= uint64(1) << netIdx
			} else {
				affectedExtra[netIdx] = true
			}
			c.setDownUntil(netIdx, untilNano)
		}
		if !hasAffected || len(c.remotes) == 0 {
			return
		}
		retiredMask := c.retiredSlotMask.Load()
		var snapBuf [maxInlineDomainNets]netMemberSnapshot
		snaps := c.snapshotMembers(snapBuf[:], nowNano)
		for slot := range c.remotes {
			rt := &c.remotes[slot]
			for m := affectedMask; m != 0; m &= m - 1 {
				idx := uint8(bits.TrailingZeros64(m))
				c.netTrackAt(uint32(slot), idx).unhealthy = true
			}
			for i := 64; i < len(affectedExtra); i++ {
				if affectedExtra[i] {
					c.netTrackAt(uint32(slot), uint8(i)).unhealthy = true
				}
			}
			if maskHasNet(affectedMask, affectedExtra, rt.pendingTargetNet) {
				rt.pendingTargetNet = noNet
				rt.pendingIsFailover = false
			}
			if maskHasNet(affectedMask, affectedExtra, rt.pendingReturnNet) {
				rt.pendingReturnNet = noNet
			}
			if maskHasNet(affectedMask, affectedExtra, rt.activeNet) {
				c.warmStandbys(uint32(slot), nowNano, true, retiredMask)
				c.evaluatePolicyWithSnapshots(uint32(slot), nowNano, true, snaps, retiredMask)
			}
		}

	case NetworkChangeUp:
		c.applyNetworkRecovery(targets, nowNano, true)

	case NetworkChangeTopology:
		c.applyNetworkRecovery(targets, nowNano, false)
	}
}

func (c *MigrationCoordinator) applyNetworkRecovery(targets []string, nowNano int64, clearDown bool) {
	var affectedMask uint64
	var affectedExtra []bool
	if len(c.netNames) > 64 {
		affectedExtra = make([]bool, len(c.netNames))
	}
	hasAffected := false
	for _, netName := range targets {
		netIdx, ok := c.netIndex[netName]
		if !ok {
			continue
		}
		if clearDown {
			c.setDownUntil(netIdx, 0)
		} else if c.isDown(netIdx, nowNano) {
			continue
		}
		hasAffected = true
		if netIdx < 64 {
			affectedMask |= uint64(1) << netIdx
		} else {
			affectedExtra[netIdx] = true
		}
	}
	if !hasAffected || len(c.remotes) == 0 {
		return
	}
	retiredMask := c.retiredSlotMask.Load()
	var snapBuf [maxInlineDomainNets]netMemberSnapshot
	snaps := c.snapshotMembers(snapBuf[:], nowNano)
	for slot := range c.remotes {
		remote := c.remotes[slot].hash
		for m := affectedMask; m != 0; m &= m - 1 {
			idx := uint8(bits.TrailingZeros64(m))
			c.netTrackAt(uint32(slot), idx).unhealthy = false
			c.asyncPrepare(remote, idx)
		}
		for i := 64; i < len(affectedExtra); i++ {
			if affectedExtra[i] {
				idx := uint8(i)
				c.netTrackAt(uint32(slot), idx).unhealthy = false
				c.asyncPrepare(remote, idx)
			}
		}
		c.evaluatePolicyWithSnapshots(uint32(slot), nowNano, false, snaps, retiredMask)
	}
}

func (c *MigrationCoordinator) handleTick(now time.Time) {
	nowNano := c.monoNano(now)
	c.syncEvictionGen()
	for i := range c.netNames {
		netIdx := uint8(i)
		until := c.downUntilAt(netIdx)
		if until != 0 && nowNano >= until {
			c.setDownUntil(netIdx, 0)
			for slot := range c.remotes {
				c.netTrackAt(uint32(slot), netIdx).unhealthy = false
				c.asyncPrepare(c.remotes[slot].hash, netIdx)
			}
		}
	}
	if len(c.remotes) == 0 {
		return
	}
	retiredMask := c.retiredSlotMask.Load()
	var snapBuf [maxInlineDomainNets]netMemberSnapshot
	snaps := c.snapshotMembers(snapBuf[:], nowNano)
	for slot := range c.remotes {
		c.warmStandbys(uint32(slot), nowNano, false, retiredMask)
		c.evaluatePolicyWithSnapshots(uint32(slot), nowNano, false, snaps, retiredMask)
	}
}

func (c *MigrationCoordinator) warmStandbys(slot uint32, nowNano int64, force bool, retiredMask uint64) {
	c.syncEvictionGen()
	rt := &c.remotes[slot]
	if rt.dirty && c.routeTable != nil {
		c.syncRemoteSlots(slot)
	}
	if retiredMask != 0 {
		rt.slotMask &^= retiredMask
	}
	if c.allNetsMask != 0 && (rt.slotMask&c.allNetsMask) == c.allNetsMask {
		return
	}
	for i := range c.netNames {
		netIdx := uint8(i)
		if netIdx == rt.activeNet {
			continue
		}
		if c.isDown(netIdx, nowNano) {
			continue
		}
		if c.hasSlotBit(rt, netIdx) {
			continue
		}
		nt := c.netTrackAt(slot, netIdx)
		if !force && nt.lastWarmAttemptNano != 0 && nowNano-nt.lastWarmAttemptNano < int64(defaultStandbyWarmInterval) {
			continue
		}
		if c.syncSlot(slot, netIdx) {
			continue
		}
		nt.lastWarmAttemptNano = nowNano
		c.asyncPrepare(rt.hash, netIdx)
	}
}

func (c *MigrationCoordinator) asyncPrepare(remote foundation.Hash, netIdx uint8) {
	if c.ctx.Err() != nil || !c.validNetIdx(netIdx) {
		return
	}
	m := c.memberByIdx(netIdx)
	if m == nil {
		return
	}
	key := prepareKey{remote: remote, netIdx: netIdx}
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

	netName := c.netNames[netIdx]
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
				c.onPreparedRoute(netName, remote, exec)
			}
		}
	}()
}

func (c *MigrationCoordinator) evaluatePolicy(slot uint32, nowNano int64, urgentFailover bool) {
	if !c.validNetIdx(c.remotes[slot].activeNet) || c.policy == nil {
		return
	}
	var snapBuf [maxInlineDomainNets]netMemberSnapshot
	snaps := c.snapshotMembers(snapBuf[:], nowNano)
	c.evaluatePolicyWithSnapshots(slot, nowNano, urgentFailover, snaps, c.retiredSlotMask.Load())
}

func (c *MigrationCoordinator) evaluatePolicyWithSnapshots(
	slot uint32,
	nowNano int64,
	urgentFailover bool,
	snaps []netMemberSnapshot,
	retiredMask uint64,
) {
	rt := &c.remotes[slot]
	if !c.validNetIdx(rt.activeNet) || c.policy == nil {
		return
	}
	candidates := c.buildCandidatesWithSnapshots(slot, false, snaps, retiredMask)
	currentIdx := int(rt.activeNet)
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
			candidates = c.buildCandidatesWithSnapshots(slot, true, snaps, retiredMask)
			current = candidates[currentIdx]
		}
	}

	decision := safeSelectRoute(c.policy, current, candidates)
	targetIdx, ok := decision.TargetIndex()
	if !ok || targetIdx < 0 || targetIdx >= len(candidates) {
		return
	}
	targetNetIdx := uint8(targetIdx)
	if c.netNames[targetNetIdx] == "" || targetNetIdx == rt.activeNet {
		return
	}
	isFailover := urgentFailover || !current.Healthy || current.LossRate > 0.10
	if !isFailover && rt.lastMigrationNano != 0 && nowNano-rt.lastMigrationNano < int64(defaultUpgradeCooldown) {
		return
	}
	if (c.hasSlotBit(rt, targetNetIdx) || c.syncSlot(slot, targetNetIdx)) && c.switchRemote(slot, targetNetIdx, isFailover, nowNano) {
		return
	}
	rt.pendingTargetNet = targetNetIdx
	rt.pendingIsFailover = isFailover
	c.asyncPrepare(rt.hash, targetNetIdx)
}

func (c *MigrationCoordinator) buildCandidatesWithSnapshots(
	slot uint32,
	allowSuppressed bool,
	snaps []netMemberSnapshot,
	retiredMask uint64,
) []destination.PathCandidateSnapshot {
	c.syncEvictionGen()
	rt := &c.remotes[slot]
	if rt.dirty && c.routeTable != nil {
		c.syncRemoteSlots(slot)
	}
	if retiredMask != 0 {
		rt.slotMask &^= retiredMask
	}
	out := c.candidateScratch[:len(c.netNames)]
	for idx, netName := range c.netNames {
		netIdx := uint8(idx)
		snap := snaps[idx]
		nt := c.netTrackAt(slot, netIdx)
		var ewma time.Duration
		var loss float64
		if nt.samples > 0 && nt.ewmaMicros > 0 {
			ewma = time.Duration(nt.ewmaMicros) * time.Microsecond
		}
		if nt.sent > 0 {
			loss = min(1.0, float64(nt.retransmitted)/float64(nt.sent))
		}
		hasSlot := c.hasSlotBit(rt, netIdx)
		suppressed := !allowSuppressed && snap.down
		ready := hasSlot || (snap.inReady > 0 && snap.outReady > 0)
		healthy := !nt.unhealthy && !suppressed && ready
		out[idx] = destination.PathCandidateSnapshot{
			Network:       netName,
			Path:          snap.path,
			Current:       netIdx == rt.activeNet,
			Healthy:       healthy,
			Ready:         ready,
			InboundReady:  snap.inReady,
			OutboundReady: snap.outReady,
			EWMARTT:       ewma,
			LossRate:      loss,
			Samples:       nt.samples,
			InboundHops:   snap.inHops,
			OutboundHops:  snap.outHops,
			PreferenceIdx: idx,
		}
	}
	return out[:len(c.netNames):len(c.netNames)]
}

func (c *MigrationCoordinator) switchRemote(slot uint32, targetIdx uint8, isFailover bool, nowNano int64) bool {
	if !c.validNetIdx(targetIdx) {
		return false
	}
	rt := &c.remotes[slot]
	targetNet := c.netNames[targetIdx]
	if c.routeTable == nil || !c.routeTable.SetActiveNetwork(rt.hash, targetNet) {
		c.clearSlotBit(rt, targetIdx)
		return false
	}
	c.setSlotBit(rt, targetIdx)
	rt.activeNet = targetIdx
	rt.lastMigrationNano = nowNano
	rt.pendingReturnNet = noNet
	rt.pendingTargetNet = noNet
	rt.pendingIsFailover = false
	for i := range c.netNames {
		nt := c.netTrackAt(slot, uint8(i))
		nt.inboundOtherCount = 0
		nt.inboundOtherSinceNano = 0
	}
	targetTrack := c.netTrackAt(slot, targetIdx)
	targetTrack.unhealthy = false
	targetTrack.sent = 0
	targetTrack.retransmitted = 0
	targetTrack.lastInboundNano = nowNano
	path := memberDefaultConnectionPath(c.memberByIdx(targetIdx))
	if c.stream != nil {
		c.stream.NotifyPathMigrated(rt.hash, targetNet, path)
	}
	if cb := c.onActiveNetworkChanged.Load(); cb != nil && *cb != nil {
		(*cb)(rt.hash, targetNet)
	}
	// Single-owner accounting: increment strictly on target network's registry.
	if int(targetIdx) < len(c.registries) && c.registries[targetIdx] != nil {
		if isFailover {
			c.registries[targetIdx].IncRouteMigrationFailover()
		} else {
			c.registries[targetIdx].IncRouteMigrationUpgrade()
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
