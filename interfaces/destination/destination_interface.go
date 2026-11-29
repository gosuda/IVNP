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
	Name         string
	Local        *foundation.LocalDestination
	Policy       LeaseSetPolicy
	Tunnels      *TunnelPoolConfig
	Bandwidth    *BandwidthLimit
	RemoteAccess []RemoteLeaseSetAccess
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
	From, To         foundation.Hash
	FromPort, ToPort uint16
	Protocol         uint8
	Payload          []byte
}

type ReceivedMessage struct {
	Delivery Delivery
	release  func(int)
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
