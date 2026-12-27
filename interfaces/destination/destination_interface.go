package destination

import (
	"context"
	"net"
	"sync"
	"time"

	"gosuda.org/ivnp/foundation"
)

// DestinationResolver resolves human-readable I2P hostnames (like example.i2p) or parses full Base64 destinations.
type DestinationResolver interface {
	ResolveDestination(context.Context, string) (string, error)
}

// LeaseSetPolicy defines publication and encryption options for local destinations.
type LeaseSetPolicy struct {
	Encrypted bool
	// DialOnly keeps the signed LeaseSet2 strictly in the local database (never
	// publishing to remote floodfills); outbound ECIES NewSession/SYN cloves
	// still bundle the local LeaseSet2 so peers can reply.
	DialOnly   bool
	Secret     []byte
	DHClients  [][32]byte
	PSKClients [][32]byte
	// CryptoTypes specifies preferred encryption key types in order of priority.
	CryptoTypes []uint16
}

// BandwidthLimit configures optional per-destination TX and RX byte rate
// shaping. Zero-valued BandwidthLimit inherits the network context default;
// Unlimited explicitly disables per-destination rate limiting.
type BandwidthLimit struct {
	RateBytesPerSecond uint64
	BurstBytes         uint64
	Unlimited          bool
}

// DestinationSpec holds configuration and keys for creating a local destination.
// The destination controller creates an internal copy of the key material.
type DestinationSpec struct {
	// Name labels the created destination runtime; empty derives an anonymous
	// SAM-style name. The name "default" claims the router's default streaming
	// session used by dials that do not address a specific destination.
	Name               string
	Local              *foundation.LocalDestination
	Policy             LeaseSetPolicy
	Tunnels            *TunnelPoolConfig
	Bandwidth          *BandwidthLimit
	RemoteAccess       []RemoteLeaseSetAccess
	RoutePolicy        RoutePolicy
	OnPeerRouteChanged func(PeerRouteSnapshot)
}

// PathMode selects how a destination combines direct (0-hop) and relayed
// tunnel paths. The zero value (PathRelayed) uses only the configured
// Inbound and Outbound tunnel hops.
type PathMode uint8

const (
	// PathRelayed routes exclusively over the configured Inbound and Outbound
	// tunnel pools (zero value).
	PathRelayed PathMode = iota

	// PathDirectFirst publishes a 0-hop direct inbound lease ahead of relayed
	// backup leases in the same standard LeaseSet2 (Lease[0] = local router
	// hash, Lease[1..] = relayed gateways) and dials 0-hop direct first with
	// Happy Eyeballs fallback to the configured relayed path after FallbackDelay.
	PathDirectFirst

	// PathDirectOutbound publishes only relayed inbound leases in the local
	// LeaseSet2 (never advertising the local router hash), while attempting a
	// 0-hop direct outbound path first with Happy Eyeballs fallback when the
	// remote peer publishes a reachable direct lease.
	PathDirectOutbound
)

func (m PathMode) String() string {
	switch m {
	case PathRelayed:
		return "relayed"
	case PathDirectFirst:
		return "direct_first"
	case PathDirectOutbound:
		return "direct_outbound"
	default:
		return "unknown"
	}
}

// PathPolicy configures opt-in 0-hop direct-first dialing with automatic
// Happy Eyeballs fallback to the destination's configured relayed path.
type PathPolicy struct {
	Mode PathMode
	// FallbackDelay staggers the relayed fallback SYN after the direct 0-hop
	// SYN attempt. Zero selects the default Happy Eyeballs delay (250ms).
	FallbackDelay time.Duration
	// FailureTTL caches unreachable direct 0-hop peers so subsequent dials
	// skip straight to the relayed path without incurring another FallbackDelay.
	// Zero selects the default cooldown (2m).
	FailureTTL time.Duration
}

// ConnectionPath reports whether a stream connection was established directly
// (0-hop) or via a relayed tunnel path.
type ConnectionPath uint8

const (
	ConnectionPathUnknown ConnectionPath = iota
	ConnectionPathDirect
	ConnectionPathRelayed
)

func (p ConnectionPath) String() string {
	switch p {
	case ConnectionPathDirect:
		return "direct"
	case ConnectionPathRelayed:
		return "relayed"
	default:
		return "unknown"
	}
}

type TunnelDirectionConfig struct {
	Hops    int
	ZeroHop bool
	Count   int
	Backup  int
}

type TunnelPoolConfig struct {
	Inbound              TunnelDirectionConfig
	Outbound             TunnelDirectionConfig
	Path                 PathPolicy
	RenewBefore          time.Duration
	BuildPendingCapacity int
}

type RemoteAuthKind uint8

const (
	RemoteAuthNone RemoteAuthKind = iota
	RemoteAuthDH
	RemoteAuthPSK
)

type RemoteLeaseSetAccess struct {
	Identity  []byte
	Secret    []byte
	Kind      RemoteAuthKind
	DHPrivate [32]byte
	DHPublic  [32]byte
	PSK       [32]byte
}

// DestinationRoute matches an I2CP protocol and local port. Port 0 acts as a wildcard.
type DestinationRoute struct {
	Protocol uint8
	ToPort   uint16
}

// Delivery represents an authenticated incoming I2CP message payload.
type Delivery struct {
	Payload          []byte
	InboundNetwork   string
	PinnedNetwork    string
	From, To         foundation.Hash
	FromPort, ToPort uint16
	Protocol         uint8
}

// PathCandidateSnapshot describes an immutable point-in-time snapshot of a
// prepared route candidate for RoutePolicy evaluation.
type PathCandidateSnapshot struct {
	Network       string
	Gateway       foundation.Hash
	TunnelID      uint32
	Path          ConnectionPath
	Current       bool
	Healthy       bool
	Ready         bool
	InboundReady  int
	OutboundReady int
	EWMARTT       time.Duration
	LossRate      float64
	Samples       uint64
	InboundHops   int
	OutboundHops  int
	PreferenceIdx int
}

// RouteDecision is an opaque route selection result. Its zero value safely
// preserves the current route without migrating.
type RouteDecision struct {
	targetPlusOne int
}

// KeepCurrentRoute returns a RouteDecision that keeps the active route.
func KeepCurrentRoute() RouteDecision { return RouteDecision{} }

// MigrateTo selects candidates[index] for migration. Negative indices return
// KeepCurrentRoute.
func MigrateTo(index int) RouteDecision {
	if index < 0 {
		return RouteDecision{}
	}
	return RouteDecision{targetPlusOne: index + 1}
}

// ShouldMigrate reports whether d requests switching to a candidate route.
func (d RouteDecision) ShouldMigrate() bool { return d.targetPlusOne > 0 }

// TargetIndex returns the chosen candidate index when ShouldMigrate is true.
func (d RouteDecision) TargetIndex() (int, bool) {
	if d.targetPlusOne <= 0 {
		return -1, false
	}
	return d.targetPlusOne - 1, true
}

// RoutePolicy selects whether an active stream or destination route should
// stay on current or migrate to one of candidates.
type RoutePolicy interface {
	SelectRoute(current PathCandidateSnapshot, candidates []PathCandidateSnapshot) RouteDecision
}

// RoutePolicyFunc adapts an ordinary function to RoutePolicy.
type RoutePolicyFunc func(current PathCandidateSnapshot, candidates []PathCandidateSnapshot) RouteDecision

// SelectRoute invokes fn(current, candidates).
func (fn RoutePolicyFunc) SelectRoute(current PathCandidateSnapshot, candidates []PathCandidateSnapshot) RouteDecision {
	if fn == nil {
		return KeepCurrentRoute()
	}
	return fn(current, candidates)
}

// MigrationDomainConfig declares a Fail-Closed cross-network roaming trust
// boundary passed across subsystem boundaries.
type MigrationDomainConfig struct {
	Name            string
	Networks        []string
	RequireRelayed  bool
	MinInboundHops  int
	MinOutboundHops int
	Policy          RoutePolicy
}

// ConnectionState exposes live per-connection active network, path mode, and
// migration count.
type ConnectionState interface {
	ConnectionState() (network string, path ConnectionPath, migrations uint64)
}

type ReceivedMessage struct {
	release  func(int)
	Delivery Delivery
	size     int
	once     sync.Once
}

func (m *ReceivedMessage) Release() {
	if m == nil {
		return
	}
	m.once.Do(func() {
		clear(m.Delivery.Payload)
		m.Delivery.Payload = nil
		if m.release != nil {
			m.release(m.size)
		}
	})
}

// NewReceivedMessage creates a message with a cleanup hook invoked on release.
func NewReceivedMessage(delivery Delivery, release func(int)) *ReceivedMessage {
	return &ReceivedMessage{Delivery: delivery, release: release, size: len(delivery.Payload)}
}

// ByteBudget tracks memory or bandwidth consumption without blocking.
type ByteBudget interface {
	TryReserve(int) bool
	Release(int)
}

// MessageSubscription is a stream of incoming messages matching a route.
type MessageSubscription interface {
	Receive(context.Context) (*ReceivedMessage, error)
	Close() error
}

// DestinationEndpoint provides network operations (dial, listen, send, subscribe) for a local destination.
type DestinationEndpoint interface {
	Hash() foundation.Hash
	B32() string
	Destination() []byte
	DialI2P(context.Context, string) (net.Conn, error)
	ListenI2P(context.Context, string) (net.Listener, error)
	// SendMessage transmits one delivery synchronously. Implementations MUST
	// consume or copy delivery.Payload before returning and MUST NOT retain
	// references to delivery.Payload after SendMessage returns.
	SendMessage(context.Context, Delivery) error
	MarshalDatagramV1To([]byte, []byte) (int, error)
	Subscribe(DestinationRoute, int) (MessageSubscription, error)
	Close() error
}

// ModernDatagramEndpoint is an optional interface for endpoints that can serialize repliable Datagram2 (protocol 19, authenticated) and Datagram3 (protocol 20, unauthenticated) packets.
type ModernDatagramEndpoint interface {
	MarshalDatagramV2To(dst []byte, target foundation.Hash, payload []byte) (int, error)
	MarshalDatagramV3To(dst []byte, payload []byte) (int, error)
}

// DatagramPayloadEndpoint reports the local application-byte limit for a
// protocol using the endpoint's current signing identity.
type DatagramPayloadEndpoint interface {
	DatagramMaxPayload(protocol uint8) (int, error)
}

// SourcePortDestinationEndpoint is an optional interface for endpoints that allow selecting the local virtual port.
type SourcePortDestinationEndpoint interface {
	DialI2PFromPort(context.Context, string, uint16) (net.Conn, error)
}

// StreamDestinationEndpoint binds exact virtual ports and detaches successful
// listeners from the setup context. DialStream reserves its source port.
type StreamDestinationEndpoint interface {
	DialStream(context.Context, string, uint16) (net.Conn, error)
	ListenStream(context.Context, string) (net.Listener, error)
}

// BoundedDestinationEndpoint supports subscriptions bounded by both per-route queue limits and a shared byte budget.
type BoundedDestinationEndpoint interface {
	SubscribeBounded(DestinationRoute, int, int64, ByteBudget) (MessageSubscription, error)
}

// ReadyDestinationEndpoint blocks until the destination has active tunnels and published LeaseSets.
type ReadyDestinationEndpoint interface {
	WaitReady(context.Context) error
}

// PeerRouteSnapshot describes a point-in-time read-only snapshot of an active
// prepared route to a remote destination on one network context.
type PeerRouteSnapshot struct {
	Network             string
	Remote              foundation.Hash
	Path                ConnectionPath
	Transport           string
	UnreliableDatagrams bool
	OutboundHops        int
	RecommendedPayload  int
	SRTT                time.Duration
	LastActivity        time.Time
	DirectCooldownUntil time.Time
	RouteGeneration     uint64
	// Sequence is an internal monotonic per-sender emission sequence used to
	// prevent out-of-order overwrites in asynchronous notification dispatchers.
	Sequence uint64
}

// PeerRouteInspectableEndpoint reports point-in-time snapshots of active
// prepared routes for remote destinations on this endpoint.
type PeerRouteInspectableEndpoint interface {
	PeerRouteSnapshot(foundation.Hash) (PeerRouteSnapshot, bool)
	PeerRouteSnapshots() []PeerRouteSnapshot
}

// PreparingDestinationEndpoint resolves a remote LeaseSet through this endpoint's
// owner-bound tunnels without waiting for local publication or opening a stream.
// Callers must bound ctx; successful preparation remains subject to route expiry.
type PreparingDestinationEndpoint interface {
	PrepareDestination(context.Context, foundation.Hash) error
}

// DestinationController manages the lifecycle of local destinations for client protocols like SAM.
type DestinationController interface {
	CreateDestination(context.Context, DestinationSpec) (DestinationEndpoint, error)
	DestroyDestination(context.Context, DestinationEndpoint) error
}
