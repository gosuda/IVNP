package router

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	controlplanereseed "gosuda.org/ivnp/controlplane/internal/reseed"
	controlplanetunnel "gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
)

var (
	ErrStreamUnavailable             = errors.New("router: stream backend unavailable")
	ErrTransportStopped              = errors.New("router: transport stopped unexpectedly")
	errMissingDatabase               = errors.New("router: missing database")
	errMissingLocalInfo              = errors.New("router: missing local info")
	errMissingTransport              = errors.New("router: missing transport manager")
	errMissingSockets                = errors.New("router: missing socket runtime")
	errMissingAddressPublisher       = errors.New("router: missing address publisher")
	errMissingClock                  = errors.New("router: missing clock")
	errGarlicReceiverServiceMismatch = errors.New("router: Garlic receiver uses a different service")
	errIncompleteEndpoint            = errors.New("router: endpoint requires network and address")
)

const (
	reseedBootstrapMinimum    = 150
	reseedMaxJitterPrime      = 313 * time.Second // prime jitter ceiling (~5m13s)
	transitBuildQueueCapacity = 64
	transitBuildMinWorkers    = 8
)

type transitBuildJob struct {
	source  controlplanetunnel.BuildSource
	message foundation.I2NPMessage
}

// Prime-second cooldown steps used after a successful reseed when the routing
// table still has fewer than reseedBootstrapMinimum usable peers (for example
// on a small dedicated overlay such as netId=105). Prime durations paired with
// a deterministic per-router hash offset prevent fleet-wide resonance.
var reseedLowPeerCooldowns = [...]time.Duration{
	67 * time.Second,
	137 * time.Second,
	277 * time.Second,
	557 * time.Second,
	1117 * time.Second,
	1801 * time.Second,
}

// Prime-second backoff steps used after failed reseed attempts.
var reseedFailureBackoffs = [...]time.Duration{
	61 * time.Second,
	127 * time.Second,
	257 * time.Second,
	521 * time.Second,
	1031 * time.Second,
	1801 * time.Second,
	3593 * time.Second,
}

// State is the lifecycle state of an embedded Router.
type State uint8

const (
	StateNew State = iota
	StateStarting
	StateRunning
	StateStopping
	StateStopped
	StateFailed
)

// Reachability is published by LocalInfo. A successful socket bind alone must
// not be treated as proof of reachability.
type Reachability uint8

const (
	ReachabilityUnknown Reachability = iota
	ReachabilityFirewalled
	ReachabilityReachable
)

// MappingOption is one opaque RouterInfo address option.
type MappingOption struct {
	Key   string
	Value string
}

// PublishedAddress is an address ready for inclusion in a local RouterInfo.
type PublishedAddress struct {
	Transport string
	Cost      uint8
	Options   []MappingOption
}

// AddressPublisher derives signed RouterInfo address material independently of
// socket binding. It may use mapping or peer-observation information, but a
// listener bind by itself is not a reachability claim.
type AddressPublisher interface {
	Addresses(context.Context) ([]PublishedAddress, error)
}

// SocketAddressPublisher may derive addresses from the sockets that Router
// actually bound. It is used when a zero bind port delegates port selection to
// the kernel or when a NAT mapper must publish the mapped external endpoint.
type SocketAddressPublisher interface {
	AddressesForSockets(context.Context, net.Listener, net.PacketConn) ([]PublishedAddress, error)
}

// ExtendedSocketAddressPublisher derives addresses across all bound transport
// sockets (NTCP2, VTLS, SSU2, VQUIC).
type ExtendedSocketAddressPublisher interface {
	AddressesForAllSockets(ctx context.Context, ntcp2, vtls net.Listener, ssu2, vquic net.PacketConn) ([]PublishedAddress, error)
}

// AddressPublisherCloser releases mappings and waits for publisher workers.
type AddressPublisherCloser interface {
	Close() error
}

// LocalInfo owns immutable local RouterInfo snapshots and their publication.
type LocalInfo interface {
	Hash() foundation.Hash
	Snapshot() foundation.NetworkDatabaseRouterInfo
	ReplaceAddresses([]PublishedAddress) error
	SetReachability(Reachability)
	Publish(context.Context) error
}

// StreamBackend provides optional tunnel-backed I2P stream operations.
// Router delegates to this backend; it does not implement streams itself.
type StreamBackend interface {
	DialI2P(context.Context, string) (net.Conn, error)
	ListenI2P(context.Context, string) (net.Listener, error)
}

// ReseedRunner is reserved for router-owned bootstrap work. It intentionally
// mirrors reseed.Client without adding a second admission path to netdb.
type ReseedRunner interface {
	FetchAny(context.Context, []string, *controlplanenetdb.Database, uint64) (controlplanereseed.ReseedResult, error)
}

// Config defines optional native transport bindings and bootstrap reseed
// settings. An empty Endpoint leaves that transport unbound; a partially
// specified endpoint is invalid.
type Config struct {
	NTCP2                   dataplane.RouterEndpoint
	SSU2                    dataplane.RouterEndpoint
	VTLS                    dataplane.RouterEndpoint
	VQUIC                   dataplane.RouterEndpoint
	PriorityReseedEndpoints []string
	ReseedEndpoints         []string
	NTCP2Route              *dataplane.RouterStreamPortRoute
	SSU2Route               *dataplane.RouterUDPPortRoute
	VTLSRoute               *dataplane.RouterStreamPortRoute
	VQUICRoute              *dataplane.RouterUDPPortRoute
	ControlQueue            dataplane.RouterControlQueueLimits
	SSU2MaxSessions         int
	SSU2IdleTimeout         time.Duration
	VQUICMaxSessions        int
	VQUICIdleTimeout        time.Duration
	PriorityReseedTimeout   time.Duration
	ControlHandlerTimeout   time.Duration
	SSU2OutboundOnly        bool
	SSU2IPv6                bool
	VQUICOutboundOnly       bool
	VQUICIPv6               bool
	RequireReseed           bool
}

// TunnelBuildReplyHandler claims destination-scoped creator replies. Short
// inbound replies retain their ShortTunnelBuild type and are distinguished by
// their pending message ID before transit processing.
type TunnelBuildReplyHandler interface {
	HandleInboundReply(foundation.I2NPMessage) error
	HandleReply(foundation.I2NPMessage) error
}

// ScopedTunnelBuildReplyHandler optionally scopes outbound and legacy variable
// build replies to the owning local destination's inbound tunnel.
type ScopedTunnelBuildReplyHandler interface {
	HandleReplyFor(foundation.Hash, foundation.I2NPMessage) error
}

// NetDBRequestHandler advances all request domains which may own an admitted
// lookup result.
type NetDBRequestHandler interface {
	HandleDatabaseSearchReply(context.Context, foundation.I2NPDatabaseSearchReplyMessage)
	ExpectsDatabaseStore(foundation.I2NPDatabaseStoreMessage) bool
	HandleDatabaseStore(context.Context, foundation.I2NPDatabaseStoreMessage)
	Close() error
}

// ScopedNetDBRequestHandler optionally scopes DatabaseStore classification,
// completion, and DatabaseSearchReply delivery to the owning local destination
// (zero owner for router exploratory lookups).
type ScopedNetDBRequestHandler interface {
	HandleDatabaseSearchReplyFor(context.Context, foundation.Hash, foundation.I2NPDatabaseSearchReplyMessage)
	ExpectsDatabaseStoreFor(foundation.Hash, foundation.I2NPDatabaseStoreMessage) bool
	HandleDatabaseStoreFor(context.Context, foundation.Hash, foundation.I2NPDatabaseStoreMessage)
}

type Dependencies struct {
	Database     *controlplanenetdb.Database
	Service      *dataplane.RouterService
	ControlSinks ControlSinks
	LocalInfo    LocalInfo
	Transport    dataplane.RouterTransportManager
	Sockets      dataplane.RouterSocketRuntime
	Addresses    AddressPublisher
	Reseed       ReseedRunner
	// ReseedOutcome observes each completed reseed attempt.
	ReseedOutcome func(error)
	Clock         dataplane.RouterClock
	StreamBackend StreamBackend
	Destinations  *dataplane.RouterDestinationManager
	Tunnels       *dataplane.TunnelRuntime
	BuildManager  *controlplanetunnel.BuildManager
	// ClientBuildReplies dynamically dispatches replies to destination-scoped
	// creator pools; inbound/transit build requests stay with BuildManager.
	ClientBuildReplies TunnelBuildReplyHandler

	// RequestHandler completes coalesced NetDB lookups after store admission
	// and advances every destination-local request domain.
	RequestHandler NetDBRequestHandler
	// LookupResponder owns bounded DatabaseLookup reply work.
	LookupResponder *controlplanenetdb.LookupResponder
	// StoreFlooder owns bounded DatabaseStore propagation for floodfill nodes.
	StoreFlooder *controlplanenetdb.StoreFlooder
	// DeliveryStatusMux correlates confirmed publication and health tokens.
	DeliveryStatusMux *DeliveryStatusMux
	// TunnelTest handles live tunnel health probes.
	TunnelTest DeliveryStatusHandler
	// RouterDelivery and TunnelDelivery forward authenticated non-local Garlic
	// cloves to their selected production route.
	RouterDelivery func(foundation.Hash, foundation.I2NPMessage) error
	TunnelDelivery func(foundation.Hash, uint32, foundation.I2NPMessage) error
	// GarlicReceiver authenticates legacy ElGamal/AES Garlic, one-time ECIES
	// build and DatabaseLookup replies, and destination ratchet Garlic cloves.
	GarlicReceiver *dataplane.RouterGarlicReceiver
	// DatabaseStoreReply delivers successful store acknowledgements over the
	// caller's selected direct or tunnel reply path.
	DatabaseStoreReply func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error
}

// Status is a consistent lifecycle snapshot. Error is the first recorded
// non-context lifecycle error and remains available after shutdown.
type Status struct {
	State     State
	Error     error
	Transport dataplane.RouterTransportStatus
}

// Router owns an embedded transport runtime. Native transport sockets are not
// exposed as I2P streams; an optional StreamBackend provides that surface.
//
// Lock order: startMu -> {mu, reseedMu}.
type Router struct {
	cfg                 Config
	deps                Dependencies
	control             *ControlDispatcher
	transitBuilds       chan transitBuildJob
	transitBuildTimeout time.Duration
	// +checklocks:mu
	ctx context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// +checklocks:mu
	// +checklocks:startMu
	// +checklocksreadany
	done chan struct{}
	// +checklocks:mu
	err error
	// +checklocks:mu
	listeners []net.Listener
	// +checklocks:mu
	ntcp2Listener net.Listener
	// +checklocks:mu
	vtlsListener net.Listener
	// +checklocks:mu
	ssu2Socket dataplane.RouterUDPSocket
	// +checklocks:mu
	vquicSocket dataplane.RouterUDPSocket
	// +checklocks:mu
	listenAddrs []dataplane.RouterTransportAddr
	// +checklocks:reseedMu
	reseedDone chan struct{}
	// +checklocks:reseedMu
	reseedErr error
	// +checklocks:reseedMu
	reseedNext time.Time

	startMu    sync.Mutex
	mu         sync.Mutex
	reseedMu   sync.Mutex
	closeOnce  sync.Once
	finishOnce sync.Once
	wg         sync.WaitGroup
	// +checklocks:reseedMu
	reseedBackoff time.Duration
	// +checklocks:reseedMu
	reseedFailStep int
	// +checklocks:reseedMu
	reseedLowPeerStep int
	// +checklocks:reseedMu
	reseedAttempt uint64
	// +checklocks:mu
	state State
	// +checklocks:startMu
	// +checklocks:mu
	started bool
	// +checklocks:mu
	fatal bool
	// +checklocks:mu
	transportStarted bool
	// +checklocks:reseedMu
	reseedRunning bool
}

// New validates and wires an embedded Router. It performs no network I/O.
func New(cfg Config, deps Dependencies) (*Router, error) {
	if deps.Database == nil {
		return nil, errMissingDatabase
	}
	if deps.LocalInfo == nil {
		return nil, errMissingLocalInfo
	}
	if deps.Transport == nil {
		return nil, errMissingTransport
	}
	if deps.Sockets == nil {
		return nil, errMissingSockets
	}
	if deps.Addresses == nil {
		return nil, errMissingAddressPublisher
	}
	if deps.Clock == nil {
		return nil, errMissingClock
	}
	if err := validateEndpoint(cfg.NTCP2); err != nil {
		return nil, err
	}
	if err := validateEndpoint(cfg.SSU2); err != nil {
		return nil, err
	}
	if err := validateEndpoint(cfg.VTLS); err != nil {
		return nil, err
	}
	if err := validateEndpoint(cfg.VQUIC); err != nil {
		return nil, err
	}
	if deps.Service == nil {
		deps.Service = dataplane.RouterNewService(dataplane.RouterSinks{})
	}
	controlSinks := deps.ControlSinks
	if deps.Destinations != nil && deps.StreamBackend == nil {
		deps.StreamBackend = deps.Destinations
	}
	if deps.Tunnels != nil {
		deps.Service.SetTunnelDataSink(deps.Tunnels.Handle)
		deps.Service.SetTunnelGatewaySink(deps.Tunnels.HandleGateway)
	}
	r := &Router{cfg: cfg, deps: deps, state: StateNew, done: make(chan struct{})}
	if deps.BuildManager != nil {
		r.transitBuilds = make(chan transitBuildJob, transitBuildQueueCapacity)
		handleReply := func(message foundation.I2NPMessage) error {
			err := deps.BuildManager.HandleReply(message)
			if !errors.Is(err, controlplanetunnel.ErrBuildPending) {
				return err
			}
			if deps.ClientBuildReplies != nil {
				return deps.ClientBuildReplies.HandleReply(message)
			}
			return controlplanetunnel.ErrBuildPending
		}
		scopedClientReplies, hasScopedClientReplies := deps.ClientBuildReplies.(ScopedTunnelBuildReplyHandler)
		handleReplyFor := func(owner foundation.Hash, message foundation.I2NPMessage) error {
			if owner == (foundation.Hash{}) {
				err := deps.BuildManager.HandleReply(message)
				if !errors.Is(err, controlplanetunnel.ErrBuildPending) || hasScopedClientReplies {
					return err
				}
				if deps.ClientBuildReplies != nil {
					return deps.ClientBuildReplies.HandleReply(message)
				}
				return controlplanetunnel.ErrBuildPending
			}
			if hasScopedClientReplies {
				return scopedClientReplies.HandleReplyFor(owner, message)
			}
			return handleReply(message)
		}
		controlSinks.TunnelBuild = func(_ context.Context, source dataplane.RouterI2NPSource, _ foundation.I2NPBuildRecords, message foundation.I2NPMessage) error {
			if message.Header.Type == foundation.I2NPVariableTunnelBuildReply {
				if source.Direct || source.Transit {
					return nil
				}
				return handleReplyFor(source.InboundOwner, message)
			}
			if message.Header.Type == foundation.I2NPShortTunnelBuild && !source.Transit && !source.Exploratory && source.InboundOwner == (foundation.Hash{}) {
				if deps.ClientBuildReplies != nil {
					err := deps.ClientBuildReplies.HandleInboundReply(message)
					if !errors.Is(err, controlplanetunnel.ErrBuildPending) {
						return err
					}
				}
				err := deps.BuildManager.HandleInboundReply(message)
				if !errors.Is(err, controlplanetunnel.ErrBuildPending) {
					return err
				}
			}
			return r.enqueueTransitBuild(controlplanetunnel.BuildSource{Router: source.Peer, Direct: source.Direct}, message)
		}
		controlSinks.OutboundTunnelBuildReply = handleReply
		controlSinks.OutboundTunnelBuildReplyFor = handleReplyFor
	}
	if deps.RequestHandler != nil {
		controlSinks.DatabaseSearchReply = func(ctx context.Context, reply foundation.I2NPDatabaseSearchReplyMessage) error {
			deps.RequestHandler.HandleDatabaseSearchReply(ctx, reply)
			return nil
		}
		controlSinks.DatabaseStoreCompleted = deps.RequestHandler.HandleDatabaseStore
		controlSinks.DatabaseStoreExpected = deps.RequestHandler.ExpectsDatabaseStore
		if scoped, ok := deps.RequestHandler.(ScopedNetDBRequestHandler); ok {
			controlSinks.DatabaseSearchReplyFor = func(ctx context.Context, owner foundation.Hash, reply foundation.I2NPDatabaseSearchReplyMessage) error {
				scoped.HandleDatabaseSearchReplyFor(ctx, owner, reply)
				return nil
			}
			controlSinks.DatabaseStoreExpectedFor = scoped.ExpectsDatabaseStoreFor
			controlSinks.DatabaseStoreCompletedFor = scoped.HandleDatabaseStoreFor
		}
	}
	if deps.LookupResponder != nil {
		controlSinks.DatabaseLookup = deps.LookupResponder.Enqueue
	}
	if deps.StoreFlooder != nil {
		controlSinks.DatabaseStoreFlood = func(source dataplane.RouterI2NPSource, store foundation.I2NPDatabaseStoreMessage) error {
			return deps.StoreFlooder.Enqueue(source.Peer, store)
		}
	}
	if deps.DatabaseStoreReply != nil {
		controlSinks.DatabaseStoreReply = deps.DatabaseStoreReply
	}
	if deps.DeliveryStatusMux != nil {
		controlSinks.DeliveryStatus = deps.DeliveryStatusMux.Sink
		controlSinks.DeliveryStatusFrom = deps.DeliveryStatusMux.SinkFrom
	}
	if deps.TunnelTest != nil {
		controlSinks.TunnelTest = func(status foundation.I2NPDeliveryStatusMessage) error {
			deps.TunnelTest.HandleDeliveryStatus(status)
			return nil
		}
		controlSinks.TunnelTestFrom = func(source dataplane.RouterI2NPSource, status foundation.I2NPDeliveryStatusMessage) error {
			if source.Direct || source.Transit || source.InboundOwner != (foundation.Hash{}) {
				return nil
			}
			deps.TunnelTest.HandleDeliveryStatus(status)
			return nil
		}
	}
	if deps.RouterDelivery != nil {
		deps.Service.SetRouterSink(deps.RouterDelivery)
	}
	if deps.TunnelDelivery != nil {
		deps.Service.SetTunnelSink(deps.TunnelDelivery)
	}
	if deps.GarlicReceiver != nil {
		if !deps.GarlicReceiver.MatchesService(deps.Service) {
			return nil, errGarlicReceiverServiceMismatch
		}
		deps.Service.SetGarlicSink(deps.GarlicReceiver.HandleGarlicFrom)
		if deps.Destinations != nil {
			deps.Service.SetDestinationSink(func(from, to foundation.Hash, message foundation.I2NPMessage) error {
				return deps.GarlicReceiver.HandleDestinationData(from, to, message, deps.Destinations)
			})
		}
	}
	limits := cfg.ControlQueue
	defaults := dataplane.RouterDefaultControlQueueLimits()
	if limits.Items == 0 {
		limits.Items = defaults.Items
	}
	if limits.Bytes == 0 {
		limits.Bytes = defaults.Bytes
	}
	if limits.SourceItems == 0 {
		limits.SourceItems = defaults.SourceItems
	}
	if limits.SourceBytes == 0 {
		limits.SourceBytes = defaults.SourceBytes
	}
	control, err := NewControlDispatcher(deps.Database, controlSinks, ControlDispatcherConfig{QueueLimits: limits, HandlerTimeout: cfg.ControlHandlerTimeout})
	if err != nil {
		return nil, err
	}
	r.control = control
	r.transitBuildTimeout = control.handlerTimeout
	deps.Service.SetControlIngress(control)
	return r, nil
}

func (r *Router) wipeRouteCredentials() {
	if r.cfg.NTCP2Route != nil {
		clear(r.cfg.NTCP2Route.StaticPrivate)
		clear(r.cfg.NTCP2Route.RouterHash)
		clear(r.cfg.NTCP2Route.StaticIV)
	}
	if r.cfg.VTLSRoute != nil {
		clear(r.cfg.VTLSRoute.StaticPrivate)
		clear(r.cfg.VTLSRoute.ShortID[:])
		clear(r.cfg.VTLSRoute.AuthDomain[:])
	}
	if r.cfg.VQUICRoute != nil {
		clear(r.cfg.VQUICRoute.StaticPrivate)
		clear(r.cfg.VQUICRoute.ShortID[:])
		clear(r.cfg.VQUICRoute.AuthDomain[:])
	}
}

func validateEndpoint(endpoint dataplane.RouterEndpoint) error {
	if (endpoint.Network == "") != (endpoint.Address == "") {
		return errIncompleteEndpoint
	}
	return nil
}

// Start opens configured sockets, publishes the current local address snapshot,
// and starts the transport manager. A Router is single-start only.
func (r *Router) Start(parent context.Context) error {
	if parent ==
		nil {
		parent = context.Background()
	}

	r.startMu.Lock()
	defer r.startMu.Unlock()

	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return dataplane.RouterErrStarted
	}
	if r.state != StateNew {
		r.mu.Unlock()
		return net.ErrClosed
	}
	r.started = true
	r.state = StateStarting
	r.ctx, r.cancel = context.WithCancel(parent)
	ctx := r.ctx
	r.mu.Unlock()

	if err := ctx.Err(); err != nil {
		r.wipeRouteCredentials()
		r.stop(err, false)
		<-r.done
		return err
	}
	defer r.wipeRouteCredentials()
	sharedSockets, hasSharedSockets := r.deps.Sockets.(dataplane.RouterSharedPortSocketRuntime)

	var ntcpListener net.Listener
	var vtlsListener net.Listener
	var ssuSocket dataplane.RouterUDPSocket
	var vquicSocket dataplane.RouterUDPSocket
	var err error
	if r.cfg.NTCP2.Network != "" {
		if hasSharedSockets && r.cfg.NTCP2Route != nil {
			ntcpListener, err = sharedSockets.ListenStreamRoute(ctx, *r.cfg.NTCP2Route)
		} else {
			ntcpListener, err = r.deps.Sockets.ListenStream(ctx, r.cfg.NTCP2)
		}
		if err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
		r.mu.Lock()
		r.ntcp2Listener = ntcpListener
		r.listeners = append(r.listeners, ntcpListener)
		r.mu.Unlock()
	}
	if r.cfg.VTLS.Network != "" {
		if hasSharedSockets && r.cfg.VTLSRoute != nil {
			vtlsListener, err = sharedSockets.ListenStreamRoute(ctx, *r.cfg.VTLSRoute)
		} else {
			vtlsListener, err = r.deps.Sockets.ListenStream(ctx, r.cfg.VTLS)
		}
		if err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
		r.mu.Lock()
		r.vtlsListener = vtlsListener
		r.listeners = append(r.listeners, vtlsListener)
		r.mu.Unlock()
	}
	if r.cfg.SSU2OutboundOnly {
		if outbound, ok := r.deps.Sockets.(dataplane.RouterOutboundUDPSocketRuntime); ok {
			maxPeers := max(r.cfg.SSU2MaxSessions*2, 32)
			ssuSocket, err = outbound.OpenOutboundUDP(ctx, dataplane.RouterConnectedUDPSocketConfig{
				MaxPeers:    maxPeers,
				IdleTimeout: r.cfg.SSU2IdleTimeout,
				IPv6:        r.cfg.SSU2IPv6,
			})
		} else if r.cfg.SSU2.Network != "" {
			ssuSocket, err = r.deps.Sockets.ListenUDP(ctx, r.cfg.SSU2)
		}
		if err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
		if ssuSocket != nil {
			r.mu.Lock()
			r.ssu2Socket = ssuSocket
			r.mu.Unlock()
		}
	} else if r.cfg.SSU2.Network != "" {
		if hasSharedSockets && r.cfg.SSU2Route != nil {
			ssuSocket, err = sharedSockets.ListenUDPRoute(ctx, *r.cfg.SSU2Route)
		} else {
			ssuSocket, err = r.deps.Sockets.ListenUDP(ctx, r.cfg.SSU2)
		}
		if err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
		r.mu.Lock()
		r.ssu2Socket = ssuSocket
		r.mu.Unlock()
	}
	if r.cfg.VQUICOutboundOnly {
		if outbound, ok := r.deps.Sockets.(dataplane.RouterOutboundUDPSocketRuntime); ok {
			maxPeers := max(r.cfg.VQUICMaxSessions*2, 32)
			vquicSocket, err = outbound.OpenOutboundUDP(ctx, dataplane.RouterConnectedUDPSocketConfig{
				MaxPeers:    maxPeers,
				IdleTimeout: r.cfg.VQUICIdleTimeout,
				IPv6:        r.cfg.VQUICIPv6,
			})
		} else if r.cfg.VQUIC.Network != "" {
			vquicSocket, err = r.deps.Sockets.ListenUDP(ctx, r.cfg.VQUIC)
		}
		if err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
		if vquicSocket != nil {
			r.mu.Lock()
			r.vquicSocket = vquicSocket
			r.mu.Unlock()
		}
	} else if r.cfg.VQUIC.Network != "" {
		if hasSharedSockets && r.cfg.VQUICRoute != nil {
			vquicSocket, err = sharedSockets.ListenUDPRoute(ctx, *r.cfg.VQUICRoute)
		} else {
			vquicSocket, err = r.deps.Sockets.ListenUDP(ctx, r.cfg.VQUIC)
		}
		if err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
		r.mu.Lock()
		r.vquicSocket = vquicSocket
		r.mu.Unlock()
	}
	var addresses []PublishedAddress
	if publisher, ok := r.deps.Addresses.(ExtendedSocketAddressPublisher); ok {
		addresses, err = publisher.AddressesForAllSockets(ctx, ntcpListener, vtlsListener, ssuSocket, vquicSocket)
	} else if publisher, ok := r.deps.Addresses.(SocketAddressPublisher); ok {
		addresses, err = publisher.AddressesForSockets(ctx, ntcpListener, ssuSocket)
	} else {
		addresses, err = r.deps.Addresses.Addresses(ctx)
	}
	if err != nil {
		r.stop(err, false)
		<-r.done
		return err
	}
	if err := r.deps.LocalInfo.ReplaceAddresses(addresses); err != nil {
		r.stop(err, false)
		<-r.done
		return err
	}
	if err := r.deps.LocalInfo.Publish(ctx); err != nil {
		r.stop(err, false)
		<-r.done
		return err
	}

	bindings := dataplane.RouterTransportBindings{
		DialStream:        r.deps.Sockets.DialStream,
		ListenUDP:         r.deps.Sockets.ListenUDP,
		LocalInfo:         r.deps.LocalInfo,
		HandleI2NP:        r.deps.Service.HandleI2NP,
		HandleI2NPFrom:    r.deps.Service.HandleI2NPFrom,
		HandleI2NPContext: r.deps.Service.HandleI2NPFromContext,
		Clock:             r.deps.Clock,
	}
	r.mu.Lock()
	bindings.NTCP2 = r.ntcp2Listener
	bindings.VTLS = r.vtlsListener
	bindings.SSU2 = r.ssu2Socket
	bindings.VQUIC = r.vquicSocket
	r.mu.Unlock()
	if r.deps.LookupResponder != nil {
		if err := r.deps.LookupResponder.Start(ctx); err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
	}
	if r.deps.StoreFlooder != nil {
		if err := r.deps.StoreFlooder.Start(ctx); err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
	}

	if r.transitBuilds != nil {
		workers := max(parallelism.Workers(transitBuildQueueCapacity), transitBuildMinWorkers)
		r.mu.Lock()
		if r.state != StateStarting {
			r.mu.Unlock()
			r.stop(net.ErrClosed, false)
			<-r.done
			return net.ErrClosed
		}
		r.wg.Add(workers)
		r.mu.Unlock()
		for range workers {
			go r.transitBuildWorker(ctx)
		}
	}

	if err := r.control.Start(ctx); err != nil {
		r.stop(err, false)
		<-r.done
		return err
	}

	if err := r.deps.Transport.Start(ctx, bindings); err != nil {
		r.stop(err, false)
		<-r.done
		return err
	}
	// A successful Start transfers SSU2 ownership to the transport.  Keep this
	// flag false while Router still owns the bound socket so rollback cannot
	// close an unstarted transport.
	r.mu.Lock()
	r.transportStarted = true
	r.mu.Unlock()
	// SSU2Manager and VQUICManager now exclusively own their UDP bindings.
	// Snapshot resolved listening endpoints before releasing UDP handles so
	// ListenAddrs and UpdateAdvertisedAddrs (Port == 0) remain accurate.
	snapshot := collectBoundTransportAddrs(bindings.NTCP2, bindings.SSU2, bindings.VTLS, bindings.VQUIC)
	r.mu.Lock()
	r.listenAddrs = snapshot
	r.ssu2Socket = nil
	r.vquicSocket = nil
	r.mu.Unlock()
	reseedDone := r.startReseed(ctx)
	if r.cfg.RequireReseed && reseedDone != nil {
		<-reseedDone
		if err := r.reseedResult(); err != nil {
			r.stop(err, false)
			<-r.done
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		r.stop(err, false)
		<-r.done
		return err
	}

	r.mu.Lock()
	if r.state != StateStarting {
		r.mu.Unlock()
		r.stop(net.ErrClosed, false)
		<-r.done
		return net.ErrClosed
	}
	r.state = StateRunning
	r.wg.Add(2)
	r.mu.Unlock()
	go r.watchTransport(ctx)
	go r.watchContext(ctx)
	return nil
}

// ListenAddrs returns a copy of resolved bound local listening addresses
// captured at router startup in deterministic order (NTCP2, SSU2, VTLS, VQUIC),
// excluding outbound-only and zero-port bindings.
func (r *Router) ListenAddrs() []dataplane.RouterTransportAddr {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	out := append([]dataplane.RouterTransportAddr(nil), r.listenAddrs...)
	r.mu.Unlock()
	return out
}

func collectBoundTransportAddrs(ntcp2 net.Listener, ssu2 dataplane.RouterUDPSocket, vtls net.Listener, vquic dataplane.RouterUDPSocket) []dataplane.RouterTransportAddr {
	var out []dataplane.RouterTransportAddr
	appendAddr := func(kind dataplane.RouterTransportKind, addr net.Addr) {
		if addr == nil {
			return
		}
		var ap netip.AddrPort
		switch typed := addr.(type) {
		case *net.TCPAddr:
			ap = typed.AddrPort()
		case *net.UDPAddr:
			ap = typed.AddrPort()
		default:
			parsed, err := netip.ParseAddrPort(addr.String())
			if err != nil {
				return
			}
			ap = parsed
		}
		if !ap.IsValid() || ap.Port() == 0 {
			return
		}
		out = append(out, dataplane.RouterTransportAddr{
			Transport: kind,
			Addr:      netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()),
		})
	}
	if ntcp2 != nil {
		appendAddr(dataplane.RouterTransportNTCP2, ntcp2.Addr())
	}
	if ssu2 != nil {
		appendAddr(dataplane.RouterTransportSSU2, ssu2.LocalAddr())
	}
	if vtls != nil {
		appendAddr(dataplane.RouterTransportVTLS, vtls.Addr())
	}
	if vquic != nil {
		appendAddr(dataplane.RouterTransportVQUIC, vquic.LocalAddr())
	}
	return out
}

// MaintainReseed starts a bounded asynchronous bootstrap attempt when the
// routing table is below the minimum useful peer population. Concurrent startup
// and maintenance calls share one attempt and failed attempts are backed off.
func (r *Router) MaintainReseed(ctx context.Context) <-chan struct{} {
	return r.startReseed(ctx)
}

type usableReseedPeerCounter interface {
	UsableRemoteRouterInfos(time.Time) int
}

type usableReseedPeerThreshold interface {
	HasUsableRemoteRouterInfos(time.Time, int) bool
}

func (r *Router) hasUsableReseedPeers(now time.Time, minimum int) bool {
	if threshold, ok := r.deps.Transport.(usableReseedPeerThreshold); ok {
		return threshold.HasUsableRemoteRouterInfos(now, minimum)
	}
	if counter, ok := r.deps.Transport.(usableReseedPeerCounter); ok {
		return counter.UsableRemoteRouterInfos(now) >= minimum
	}
	// A custom transport that does not expose verified address capability is
	// conservatively counted as zero. Retained-table size is never a substitute
	// for proof that a remote peer is transport-usable.
	return false
}

// +checklocksexclude:r.reseedMu
func (r *Router) startReseed(ctx context.Context) <-chan struct{} {
	if (len(r.cfg.PriorityReseedEndpoints) == 0 && len(r.cfg.ReseedEndpoints) == 0) || r.deps.Reseed == nil {
		return nil
	}
	now := r.deps.Clock.Now()
	r.reseedMu.Lock()
	if r.reseedRunning {
		done := r.reseedDone
		r.reseedMu.Unlock()
		return done
	}
	if now.Before(r.reseedNext) {
		r.reseedMu.Unlock()
		return nil
	}
	r.reseedMu.Unlock()
	if r.hasUsableReseedPeers(now, reseedBootstrapMinimum) {
		return nil
	}
	r.reseedMu.Lock()
	if r.reseedRunning {
		done := r.reseedDone
		r.reseedMu.Unlock()
		return done
	}
	if now.Before(r.reseedNext) {
		r.reseedMu.Unlock()
		return nil
	}
	done := make(chan struct{})
	r.reseedRunning = true
	r.reseedDone = done
	r.reseedErr = nil
	r.reseedMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	routersBefore := r.deps.Database.Routers().Len()
	r.mu.Lock()
	if r.state >= StateStopping {
		r.mu.Unlock()
		r.reseedMu.Lock()
		r.reseedRunning = false
		close(done)
		r.reseedMu.Unlock()
		return nil
	}
	routerCtx := r.ctx
	r.wg.Add(1)
	r.mu.Unlock()
	go func() {
		defer r.wg.Done()
		fetchCtx, stopFetch := linkShutdownContext(ctx, routerCtx)
		defer stopFetch()
		var result controlplanereseed.ReseedResult
		var err error
		if len(r.cfg.PriorityReseedEndpoints) > 0 {
			timeout := r.cfg.PriorityReseedTimeout
			if timeout <= 0 {
				timeout = 2 * time.Second
			}
			priorityCtx, cancel := context.WithTimeout(fetchCtx, timeout)
			result, err = r.deps.Reseed.FetchAny(priorityCtx, r.cfg.PriorityReseedEndpoints, r.deps.Database, uint64(now.UnixMilli()))
			cancel()
			if err == nil && result.Admitted > 0 {
				if r.deps.ReseedOutcome != nil {
					r.deps.ReseedOutcome(nil)
				}
				anchors := result.Anchors
				r.wg.Go(func() {
					anchorCtx, stopAnchor := linkShutdownContext(ctx, routerCtx)
					defer stopAnchor()
					r.verifyReseedAnchors(anchorCtx, anchors)
				})
				r.finishReseed(done, routersBefore, nil)
				return
			}
		}

		if len(r.cfg.ReseedEndpoints) > 0 {
			result, err = r.deps.Reseed.FetchAny(fetchCtx, r.cfg.ReseedEndpoints, r.deps.Database, uint64(now.UnixMilli()))
		}
		if err == nil && result.Admitted > 0 {
			anchors := result.Anchors
			r.wg.Go(func() {
				anchorCtx, stopAnchor := linkShutdownContext(ctx, routerCtx)
				defer stopAnchor()
				r.verifyReseedAnchors(anchorCtx, anchors)
			})
		}
		if r.deps.ReseedOutcome != nil {
			r.deps.ReseedOutcome(err)
		}
		r.finishReseed(done, routersBefore, err)
	}()
	return done
}

func linkShutdownContext(parent, shutdown context.Context) (context.Context, func()) {
	if shutdown == nil || shutdown == parent {
		return parent, func() {}
	}
	derived, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(shutdown, cancel)
	return derived, func() {
		stop()
		cancel()
	}
}

// finishReseed records reseed completion and schedules the next allowed
// attempt using prime-second intervals plus a deterministic per-router hash
// phase offset. Successful fetches on small overlays (< reseedBootstrapMinimum
// usable peers) back off along reseedLowPeerCooldowns instead of hammering the
// reseed endpoint on every maintenance tick.
//
// +checklocksexclude:r.reseedMu
func (r *Router) finishReseed(done chan struct{}, routersBefore int, err error) {
	afterNow := r.deps.Clock.Now()
	routersAfter := r.deps.Database.Routers().Len()
	hasEnough := err == nil && r.hasUsableReseedPeers(afterNow, reseedBootstrapMinimum)

	r.reseedMu.Lock()
	r.reseedErr = err
	r.reseedRunning = false
	r.reseedAttempt++
	attempt := r.reseedAttempt

	var base time.Duration
	switch {
	case err != nil:
		step := min(r.reseedFailStep, len(reseedFailureBackoffs)-1)
		base = reseedFailureBackoffs[step]
		if r.reseedFailStep < len(reseedFailureBackoffs)-1 {
			r.reseedFailStep++
		}
	case hasEnough:
		r.reseedFailStep = 0
		r.reseedLowPeerStep = 0
		base = reseedLowPeerCooldowns[0]
	default:
		r.reseedFailStep = 0
		if routersAfter > routersBefore {
			// New peers arrived; wait one short prime interval to catch
			// concurrent joins, then escalate if the population stops growing.
			base = reseedLowPeerCooldowns[0]
			r.reseedLowPeerStep = 1
		} else {
			step := min(r.reseedLowPeerStep, len(reseedLowPeerCooldowns)-1)
			base = reseedLowPeerCooldowns[step]
			if r.reseedLowPeerStep < len(reseedLowPeerCooldowns)-1 {
				r.reseedLowPeerStep++
			}
		}
	}

	delay := base + r.reseedPhaseJitter(base, attempt)
	r.reseedBackoff = delay
	r.reseedNext = afterNow.Add(delay)
	close(done)
	r.reseedMu.Unlock()
}

// reseedPhaseJitter returns a deterministic offset in [0, min(base/4, reseedMaxJitterPrime))
// derived from the local router hash and attempt counter to desynchronize peers
// across a fleet while remaining deterministic in simulation tests.
func (r *Router) reseedPhaseJitter(base time.Duration, attempt uint64) time.Duration {
	spanSec := min(int64(base/time.Second)/4, int64(reseedMaxJitterPrime/time.Second))
	if spanSec <= 1 {
		return 0
	}
	var local foundation.Hash
	if r.deps.Database != nil {
		local = r.deps.Database.Routers().Local()
	}
	h := uint64(0x9e3779b97f4a7c15) ^ attempt
	for i := 0; i+8 <= len(local); i += 8 {
		h ^= binary.LittleEndian.Uint64(local[i : i+8])
		h *= 0xbf58476d1ce4e5b9
		h ^= h >> 30
	}
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return time.Duration(h%uint64(spanSec)) * time.Second
}

// verifyReseedAnchors asynchronously probes reseed anchors selected closest to
// the local hash. Sessions are established with bounded concurrency and a
// per-anchor timeout; failures are not punished because the verified transport and
// session state decide future routing quality on their own.
func (r *Router) verifyReseedAnchors(ctx context.Context, anchors []foundation.Hash) {
	if len(anchors) == 0 {
		return
	}
	ensurer, ok := r.deps.Transport.(interface {
		EnsureSession(context.Context, foundation.Hash) error
	})
	if !ok {
		return
	}
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, anchor := range anchors {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func(peer foundation.Hash) {
			defer wg.Done()
			defer func() { <-slots }()
			anchorCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			_ = ensurer.EnsureSession(anchorCtx, peer)
		}(anchor)
	}
	wg.Wait()
}

// +checklocksexclude:r.reseedMu
func (r *Router) reseedResult() error {
	r.reseedMu.Lock()
	defer r.reseedMu.Unlock()
	return r.reseedErr
}

// Close begins shutdown exactly once. Socket resources close before the
// transport manager, cancellation, and worker wait so native blocking calls
// are unblocked deterministically.
func (r *Router) Close() error {
	r.mu.Lock()
	if r.state == StateNew {
		r.state = StateStopping
	}
	cancel := r.cancel
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	r.startMu.Lock()
	r.stop(nil, false)
	r.wipeRouteCredentials()
	r.startMu.Unlock()
	return r.Wait()
}

// Wait blocks until all router-owned work has stopped and returns the first
// terminal non-context error.
func (r *Router) Wait() error {
	r.mu.Lock()
	if r.state == StateNew {
		r.mu.Unlock()
		return nil
	}
	done := r.done
	r.mu.Unlock()
	<-done
	r.mu.Lock()
	err := r.err
	r.mu.Unlock()
	return err
}

func (r *Router) enqueueTransitBuild(source controlplanetunnel.BuildSource, message foundation.I2NPMessage) error {
	if !source.Direct || source.Router == (foundation.Hash{}) {
		return controlplanetunnel.ErrBuildRejected
	}
	if message.Header.Type != foundation.I2NPShortTunnelBuild && message.Header.Type != foundation.I2NPVariableTunnelBuild {
		return controlplanetunnel.ErrBuildConfig
	}
	owned := bytes.Clone(message.Payload)
	message.Payload = owned
	select {
	case r.transitBuilds <- transitBuildJob{source: source, message: message}:
		return nil
	default:
		clear(owned)
		return dataplane.RouterErrControlOverloaded
	}
}

func (r *Router) transitBuildWorker(ctx context.Context) {
	defer r.wg.Done()
	for {
		select {
		case <-ctx.Done():
			r.drainTransitBuilds()
			return
		case job := <-r.transitBuilds:
			if ctx.Err() != nil {
				clear(job.message.Payload)
				r.drainTransitBuilds()
				return
			}
			jobCtx, cancel := context.WithTimeout(ctx, r.transitBuildTimeout)
			_ = r.deps.BuildManager.HandleBuildContext(jobCtx, job.source, job.message)
			cancel()
			clear(job.message.Payload)
		}
	}
}

func (r *Router) drainTransitBuilds() {
	for {
		select {
		case job := <-r.transitBuilds:
			clear(job.message.Payload)
		default:
			return
		}
	}
}

// WaitControl orders route preparation after already-admitted control work.
func (r *Router) WaitControl(ctx context.Context) error {
	return r.control.Barrier(ctx)
}

// Context returns the lifecycle context, or Background before Start.
func (r *Router) Context() context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx == nil {
		return context.Background()
	}
	return r.ctx
}

func (r *Router) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state == StateRunning
}

func (r *Router) Status() Status {
	r.mu.Lock()
	status := Status{State: r.state, Error: r.err}
	r.mu.Unlock()
	status.Transport = r.deps.Transport.Status()
	return status
}

// DialI2P dials through the configured stream backend while the Router runs.
func (r *Router) DialI2P(ctx context.Context, address string) (net.Conn, error) {
	r.mu.Lock()
	backend := r.deps.StreamBackend
	running := r.state == StateRunning
	r.mu.Unlock()
	if !running || backend == nil {
		return nil, ErrStreamUnavailable
	}
	return backend.DialI2P(ctx, address)
}

// ListenI2P listens through the configured stream backend while the Router runs.
func (r *Router) ListenI2P(ctx context.Context, address string) (net.Listener, error) {
	r.mu.Lock()
	backend := r.deps.StreamBackend
	running := r.state == StateRunning
	r.mu.Unlock()
	if !running || backend == nil {
		return nil, ErrStreamUnavailable
	}
	return backend.ListenI2P(ctx, address)
}

func (r *Router) watchContext(ctx context.Context) {
	defer r.wg.Done()
	<-ctx.Done()
	r.stop(ctx.Err(), false)
}

func (r *Router) watchTransport(ctx context.Context) {
	defer r.wg.Done()
	err := r.deps.Transport.Wait()
	if ctx.Err() != nil {
		return
	}

	if err == nil {
		err = ErrTransportStopped

	}
	r.stop(err, true)
}

// +checklocksexclude:r.mu
func (r *Router) stop(cause error, fatal bool) {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		if r.state != StateFailed {
			r.state = StateStopping
		}
		if fatal {
			r.fatal = true
		}
		r.recordErrorLocked(cause)
		listeners := r.listeners
		ssu2Socket := r.ssu2Socket
		vquicSocket := r.vquicSocket
		transportStarted := r.transportStarted
		destinations := r.deps.Destinations
		cancel := r.cancel
		r.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if canceler, ok := r.deps.Transport.(interface{ CancelSetups() }); ok {
			canceler.CancelSetups()
		}
		if r.deps.RequestHandler != nil {
			r.recordCloseError(r.deps.RequestHandler.Close())
		}
		r.recordCloseError(r.control.Close())
		if r.deps.LookupResponder != nil {
			r.recordCloseError(r.deps.LookupResponder.Close())
		}
		if r.deps.StoreFlooder != nil {
			r.recordCloseError(r.deps.StoreFlooder.Close())
		}
		if destinations != nil {
			r.recordCloseError(destinations.Close())
		}
		for _, listener := range listeners {
			r.recordCloseError(listener.Close())
		}
		// Before Transport.Start succeeds Router owns the UDP socket; afterward
		// SSU2Manager closes it while draining its vector I/O workers.
		if ssu2Socket != nil {
			r.recordCloseError(ssu2Socket.Close())
		}
		if vquicSocket != nil {
			r.recordCloseError(vquicSocket.Close())
		}
		if transportStarted {
			r.recordCloseError(r.deps.Transport.Close())
		}
		if publisher, ok := r.deps.Addresses.(AddressPublisherCloser); ok {
			r.recordCloseError(publisher.Close())
		}
		r.finishOnce.Do(func() { go r.finish() })
	})
}

// +checklocksexclude:r.mu
func (r *Router) finish() {
	r.wg.Wait()
	r.mu.Lock()
	if r.fatal {
		r.state = StateFailed
	} else {
		r.state = StateStopped
	}
	close(r.done)
	r.mu.Unlock()
}

// +checklocksexclude:r.mu
func (r *Router) recordCloseError(err error) {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return
	}
	r.mu.Lock()
	r.recordErrorLocked(err)
	r.mu.Unlock()
}

// +checklocks:r.mu
func (r *Router) recordErrorLocked(err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || r.err != nil {
		return
	}
	r.err = err
}
