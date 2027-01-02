package ivnp

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/state"
	"gosuda.org/ivnp/veil"
)

type RouterConfig struct {
	Persistence *PersistenceConfig
	Limits      RouterLimits
	Resolver    NameResolver
	Logger      *slog.Logger
	// DefaultNetwork names the Networks entry serving unqualified single-network
	// operations. Empty selects the first entry (Networks[0]).
	DefaultNetwork string
	// SharedPorts shares one OS TCP port across VTLS/NTCP2 and one OS UDP port
	// across VQUIC/SSU2 across every configured network context (including
	// ephemeral ":0" binds).
	SharedPorts bool
	// Networks lists the I2P protocol contexts this router serves: one
	// independent network (own transports, own NetDB) per entry, each scoped
	// to its netId.
	Networks []NetworkConfig
}

// PersistenceLockMode controls how NewRouter handles state directory lock contention.
type PersistenceLockMode uint8

const (
	// PersistenceTaintedCopy acquires the master lock when available and falls
	// back to an isolated temporary copy when another process holds the lock,
	// promoting to master in place once the lock becomes free. This is the default.
	PersistenceTaintedCopy PersistenceLockMode = iota
	// PersistenceExclusive requires exclusive ownership of the state directory
	// and fails NewRouter with ErrStateConflict when another process holds the lock.
	PersistenceExclusive
	// PersistenceAlwaysTainted always clones the state directory into an isolated
	// temporary copy at startup without contending for the master lock first.
	PersistenceAlwaysTainted
)

type PersistenceConfig struct {
	Directory              string
	TempDir                string
	LockMode               PersistenceLockMode
	DisableMasterPromotion bool
	LockRetryInterval      time.Duration
}

// DefaultPersistenceConfig returns persistence configuration with temporary
// tainted-copy fallback and master lock escalation enabled.
func DefaultPersistenceConfig(directory string) *PersistenceConfig {
	return &PersistenceConfig{
		Directory:         directory,
		LockMode:          PersistenceTaintedCopy,
		LockRetryInterval: 15 * time.Second,
	}
}

type TransportConfig struct {
	Enabled      bool
	OutboundOnly bool
	Bind         netip.AddrPort
	Advertised   netip.AddrPort
	MaxSessions  int
	IdleTimeout  time.Duration
	Keepalive    time.Duration
}

// VeilTransportConfig configures dedicated-network VTLS (TCP) or VQUIC (UDP)
// XTLS's REALITY-inspired transports. Only permitted on non-public networks
// (NetworkID != 2).
type VeilTransportConfig struct {
	TransportConfig
	// SNIs optionally specifies explicit/custom SNI hostnames accepted on
	// inbound handshakes and advertised in RouterInfo. When SNIs, SNIClasses,
	// and SNISlots are all empty and DisableAutoPin is false, the relay
	// deterministically auto-pins one coherent class and 2..4 domains from
	// its public static key.
	SNIs []string
	// SNIClasses optionally restricts accepted/advertised SNIs by class bitmask.
	SNIClasses veil.SNIClassMask
	// SNISlots optionally restricts accepted/advertised SNIs by immutable SlotID bitset.
	SNISlots veil.SNISlotBitset
	// DeniedProviders neutrally excludes specific hosting providers from
	// auto-pinning and outbound SNI selection without privileging any vendor.
	DeniedProviders veil.SNIProviderMask
	// AllowMITMBypass enables a single one-shot promotion to LikelyBypassMITM
	// domains when TLS server-binding verification indicates MITM interception.
	AllowMITMBypass bool
	// DisableAutoPin disables deterministic per-relay class auto-pinning when
	// no explicit SNIs, SNIClasses, or SNISlots are configured.
	DisableAutoPin bool
	// FallbackAddr pins the active-probe fallback host:port target. Empty uses
	// the deterministic fallback host selected from the pinned SNI cohort.
	FallbackAddr string
	// ShortID is an optional 1..8 byte hex cluster short ID. Empty uses the
	// router's persisted per-node short ID.
	ShortID string
	// PadSmallRecords explicitly enables bounded random padding on VTLS records
	// and VQUIC packets. Non-public Veil networks enable traffic shaping by
	// default unless DisableRecordPadding is true; setting both PadSmallRecords
	// and DisableRecordPadding is rejected as invalid configuration.
	PadSmallRecords bool
	// DisableRecordPadding disables default-on VTLS/VQUIC traffic shaping on
	// non-public Veil networks.
	DisableRecordPadding bool
	// HighThroughput enables desktop/server VQUIC queue, CWND, in-flight, and
	// ECIES ratchet throughput limits on non-public dedicated/direct networks.
	// Only valid on enabled VQUIC transports where NetworkID != 2.
	HighThroughput bool
}

type BootstrapConfig struct {
	RouterInfos           [][]byte
	PriorityReseedURLs    []string
	PriorityReseedTimeout time.Duration
	ReseedURLs            []string
	ReseedTimeout         time.Duration
	TrustedCerts          [][]byte
}

type TunnelPoolConfig = destination.TunnelPoolConfig
type TunnelDirectionConfig = destination.TunnelDirectionConfig
type PathMode = destination.PathMode
type PathPolicy = destination.PathPolicy
type ConnectionPath = destination.ConnectionPath
type BandwidthLimit = destination.BandwidthLimit
type RemoteAuthKind = destination.RemoteAuthKind
type RemoteLeaseSetAccess = destination.RemoteLeaseSetAccess

const (
	PathRelayed        = destination.PathRelayed
	PathDirectFirst    = destination.PathDirectFirst
	PathDirectOutbound = destination.PathDirectOutbound

	ConnectionPathUnknown = destination.ConnectionPathUnknown
	ConnectionPathDirect  = destination.ConnectionPathDirect
	ConnectionPathRelayed = destination.ConnectionPathRelayed

	RemoteAuthNone = destination.RemoteAuthNone
	RemoteAuthDH   = destination.RemoteAuthDH
	RemoteAuthPSK  = destination.RemoteAuthPSK
)

type RouterLimits struct {
	MaxDestinations        int
	PacketQueueBytes       int64
	MaxPendingPacketWrites int
}

// DestinationReadyMode controls how Router.NewDestination waits for bound
// network endpoints to reach readiness (an active inbound/outbound client
// tunnel pair plus at least one floodfill LeaseSet confirmation while
// background waves replicate up to LeaseSetFloodfillK, or local LeaseSet2
// storage when DestinationConfig.DialOnly is set).
type DestinationReadyMode uint8

const (
	// ReadyAnyNetwork waits until at least one bound network reaches readiness
	// before returning (matching blocking semantics for single-network
	// destinations while letting multi-network hybrids return on the fastest
	// network and converge remaining networks in the background). On background
	// sibling networks that have not converged yet, outbound dials and packet
	// sends wait locally for a client tunnel pair and local LeaseSet2, while
	// listeners return immediately; call Destination.WaitReady or
	// Destination.WaitReadyNetwork before expecting peers on those networks to
	// resolve a listener. This is the zero value.
	ReadyAnyNetwork DestinationReadyMode = iota
	// ReadyBlocking waits until every bound network reaches readiness before
	// returning.
	ReadyBlocking
	// ReadyAsync returns immediately after registering endpoints without
	// waiting for client tunnels or LeaseSet publication. Outbound dials and
	// packet sends wait for this destination's own local tunnel pair and local
	// LeaseSet2 (without waiting for floodfill confirmation) within their call
	// context or deadline; listeners return immediately, so call
	// Destination.WaitReady or Destination.WaitReadyNetwork before expecting
	// remote peers to resolve a listening destination.
	ReadyAsync
)

type DestinationConfig struct {
	Identity *Identity
	Policy   DestinationPolicy
	// DialOnly (valid only with DestinationPublicLS2, not encrypted LeaseSets)
	// signs and stores the LeaseSet2 strictly in the local database without
	// publishing to remote floodfills. Local storage satisfies ReadyAnyNetwork,
	// ReadyBlocking, Destination.WaitReady, and Destination.WaitReadyNetwork
	// once the client tunnel pair is active. Outbound ECIES NewSession/SYN
	// cloves still bundle the local LeaseSet2 so peers can reply.
	DialOnly  bool
	ReadyMode DestinationReadyMode
	// Tunnels overrides the destination's tunnel pool on all bound networks.
	// When zero-valued, each bound network inherits defaults from its Profile.
	Tunnels TunnelPoolConfig
	// NetworkTunnels overrides Tunnels for specific bound network names.
	NetworkTunnels map[string]TunnelPoolConfig
	// Bandwidth overrides per-destination TX/RX shaping. Nil inherits each
	// bound network's Bandwidth policy.
	Bandwidth    *BandwidthLimit
	PacketQueue  PacketQueueConfig
	RemoteAccess []RemoteLeaseSetAccess
	// Networks names the RouterConfig.Networks entries this destination binds;
	// each bound network gets its own endpoint over the same identity, so one
	// destination address is reachable on every bound network. Empty binds
	// every network configured on the Router (default network first).
	// Unqualified dials race every bound network by default.
	Networks []string
	// DialPolicy configures how unqualified dials ("tcp", "stream", "ivnp")
	// explore the bound networks. If omitted, DialHappyEyeballs is used across all
	// bound networks.
	DialPolicy DialPolicy
	// RoutePolicy customizes intra-network lease/route migration evaluation.
	// Nil defaults to BalancedRoutePolicy(DefaultBalancedRoutePolicyConfig()).
	RoutePolicy RoutePolicy
	// MigrationDomains declares Fail-Closed cross-network roaming trust
	// boundaries over disjoint subsets of Networks.
	MigrationDomains []MigrationDomain
	// OnPeerPathChanged optionally registers a callback invoked asynchronously
	// on a single destination-owned goroutine on route installation, promotion,
	// failover re-preparation, Veil transport-session establishment for an
	// active next hop, or MigrationDomain active-network switches when the
	// observed path, next-hop transport, unreliable datagram capability, or
	// recommended payload changes. Silent route expiry does not emit
	// notifications. Callbacks must not call Destination.Close or Router.Close
	// synchronously.
	OnPeerPathChanged func(PeerRouteInfo)
}

type PacketQueueConfig struct {
	MaxPackets int
	MaxBytes   int64
}

func defaultPublicTransport() TransportConfig {
	return TransportConfig{
		Enabled:     true,
		Bind:        netip.AddrPortFrom(netip.IPv4Unspecified(), 0),
		MaxSessions: 256,
		IdleTimeout: 10 * time.Minute,
	}
}

func defaultRouterLimits() RouterLimits {
	return RouterLimits{MaxDestinations: 64, PacketQueueBytes: 64 << 20, MaxPendingPacketWrites: 64}
}

// RouterOption configures a RouterConfig.
type RouterOption func(*RouterConfig)

func applyRouterOptions(cfg RouterConfig, opts []RouterOption) RouterConfig {
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

func cloneByteSlices(src [][]byte) [][]byte {
	if src == nil {
		return nil
	}
	dst := make([][]byte, len(src))
	for i, b := range src {
		if b != nil {
			dst[i] = append([]byte(nil), b...)
		}
	}
	return dst
}

func cloneNetworkConfig(nc NetworkConfig) NetworkConfig {
	if nc.VTLS.SNIs != nil {
		nc.VTLS.SNIs = append([]string(nil), nc.VTLS.SNIs...)
	}
	if nc.VQUIC.SNIs != nil {
		nc.VQUIC.SNIs = append([]string(nil), nc.VQUIC.SNIs...)
	}
	if nc.Bootstrap.RouterInfos != nil {
		nc.Bootstrap.RouterInfos = cloneByteSlices(nc.Bootstrap.RouterInfos)
	}
	if nc.Bootstrap.PriorityReseedURLs != nil {
		nc.Bootstrap.PriorityReseedURLs = append([]string(nil), nc.Bootstrap.PriorityReseedURLs...)
	}
	if nc.Bootstrap.ReseedURLs != nil {
		nc.Bootstrap.ReseedURLs = append([]string(nil), nc.Bootstrap.ReseedURLs...)
	}
	if nc.Bootstrap.TrustedCerts != nil {
		nc.Bootstrap.TrustedCerts = cloneByteSlices(nc.Bootstrap.TrustedCerts)
	}
	if nc.LeaseSetEncTypes != nil {
		nc.LeaseSetEncTypes = append([]CryptoKeyType(nil), nc.LeaseSetEncTypes...)
	}
	return nc
}

// With returns a copy of c with opts applied in order.
func (c RouterConfig) With(opts ...RouterOption) RouterConfig {
	if c.Networks != nil {
		networks := make([]NetworkConfig, len(c.Networks))
		for i, nc := range c.Networks {
			networks[i] = cloneNetworkConfig(nc)
		}
		c.Networks = networks
	}
	if c.Persistence != nil {
		copied := *c.Persistence
		c.Persistence = &copied
	}
	return applyRouterOptions(c, opts)
}

// WithPersistence enables durable encrypted router state in dir using
// DefaultPersistenceConfig (tainted-copy fallback and master lock promotion).
func WithPersistence(dir string) RouterOption {
	return func(c *RouterConfig) {
		c.Persistence = DefaultPersistenceConfig(dir)
	}
}

// WithPersistenceConfig sets an explicit PersistenceConfig on the router.
func WithPersistenceConfig(cfg PersistenceConfig) RouterOption {
	return func(c *RouterConfig) {
		copied := cfg
		c.Persistence = &copied
	}
}

// WithLogger sets the structured logger used by the router and its network contexts.
func WithLogger(logger *slog.Logger) RouterOption {
	return func(c *RouterConfig) {
		c.Logger = logger
	}
}

// WithLimits sets router-wide destination and packet queue resource limits.
func WithLimits(limits RouterLimits) RouterOption {
	return func(c *RouterConfig) {
		c.Limits = limits
	}
}

// WithResolver sets the hostname resolver used for .i2p destination names.
func WithResolver(resolver NameResolver) RouterOption {
	return func(c *RouterConfig) {
		c.Resolver = resolver
	}
}

// WithDefaultNetwork selects which entry in Networks handles unqualified
// single-network operations. When unset, Networks[0] is selected.
func WithDefaultNetwork(name string) RouterOption {
	return func(c *RouterConfig) {
		c.DefaultNetwork = name
	}
}

// WithSharedPorts shares one OS TCP port across VTLS/NTCP2 and one OS UDP port
// across VQUIC/SSU2 across every configured network context.
func WithSharedPorts() RouterOption {
	return func(c *RouterConfig) {
		c.SharedPorts = true
	}
}

// WithAllNetworks applies opts in order to every network entry in
// RouterConfig.Networks.
func WithAllNetworks(opts ...NetworkOption) RouterOption {
	return func(c *RouterConfig) {
		for i := range c.Networks {
			for _, opt := range opts {
				if opt != nil {
					opt(&c.Networks[i])
				}
			}
		}
	}
}

// WithNetwork applies opts in order to the network entry in
// RouterConfig.Networks whose Name matches name.
func WithNetwork(name string, opts ...NetworkOption) RouterOption {
	return func(c *RouterConfig) {
		for i := range c.Networks {
			if c.Networks[i].Name != name {
				continue
			}
			for _, opt := range opts {
				if opt != nil {
					opt(&c.Networks[i])
				}
			}
		}
	}
}

// DestinationOption configures a DestinationConfig.
type DestinationOption func(*DestinationConfig)

func applyDestinationOptions(cfg DestinationConfig, opts []DestinationOption) DestinationConfig {
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// With returns a copy of c with opts applied in order.
func (c DestinationConfig) With(opts ...DestinationOption) DestinationConfig {
	if c.Networks != nil {
		c.Networks = append([]string(nil), c.Networks...)
	}
	if c.DialPolicy.Networks != nil {
		c.DialPolicy.Networks = append([]string(nil), c.DialPolicy.Networks...)
	}
	if c.DialPolicy.Legs != nil {
		c.DialPolicy.Legs = append([]DialLeg(nil), c.DialPolicy.Legs...)
	}
	if c.MigrationDomains != nil {
		domains := make([]MigrationDomain, len(c.MigrationDomains))
		for i, dom := range c.MigrationDomains {
			dom.Networks = append([]string(nil), dom.Networks...)
			domains[i] = dom
		}
		c.MigrationDomains = domains
	}
	if c.NetworkTunnels != nil {
		cloned := make(map[string]TunnelPoolConfig, len(c.NetworkTunnels))
		for k, v := range c.NetworkTunnels {
			cloned[k] = v
		}
		c.NetworkTunnels = cloned
	}
	if c.Policy.CryptoTypes != nil {
		c.Policy.CryptoTypes = append([]foundation.CryptoKeyType(nil), c.Policy.CryptoTypes...)
	}
	if c.Policy.Secret != nil {
		c.Policy.Secret = append([]byte(nil), c.Policy.Secret...)
	}
	if c.Policy.DHClients != nil {
		c.Policy.DHClients = append([][32]byte(nil), c.Policy.DHClients...)
	}
	if c.Policy.PSKClients != nil {
		c.Policy.PSKClients = append([][32]byte(nil), c.Policy.PSKClients...)
	}
	return applyDestinationOptions(c, opts)
}

func applyDirectionHops(dir *TunnelDirectionConfig, hops int) {
	if hops == 0 {
		dir.Hops = 0
		dir.ZeroHop = true
		return
	}
	dir.Hops = hops
	dir.ZeroHop = false
}

func ensureNetworkTunnels(c *DestinationConfig) {
	if c.NetworkTunnels == nil {
		c.NetworkTunnels = make(map[string]TunnelPoolConfig)
	}
}

func pathPolicyWithDelay(mode PathMode, delay []time.Duration) PathPolicy {
	policy := PathPolicy{Mode: mode}
	if len(delay) > 0 {
		policy.FallbackDelay = delay[0]
	}
	return policy
}

// WithIdentity configures the destination's persistent identity. When nil or
// omitted, NewDestination generates a fresh ephemeral identity.
func WithIdentity(id *Identity) DestinationOption {
	return func(c *DestinationConfig) {
		c.Identity = id
	}
}

// WithReadyMode configures how Router.NewDestination waits for bound network
// endpoints to reach tunnel and LeaseSet readiness.
func WithReadyMode(mode DestinationReadyMode) DestinationOption {
	return func(c *DestinationConfig) {
		c.ReadyMode = mode
	}
}

// WithHops sets the inbound and outbound tunnel hop counts on Tunnels.
// A hop count of 0 selects a 0-hop tunnel; values 1..7 select relayed hops.
// Unspecified pool counts and renewal timing inherit profile defaults.
func WithHops(inbound, outbound int) DestinationOption {
	return func(c *DestinationConfig) {
		applyDirectionHops(&c.Tunnels.Inbound, inbound)
		applyDirectionHops(&c.Tunnels.Outbound, outbound)
	}
}

// WithHopsOn overrides inbound and outbound hop counts for a single bound
// network without affecting other networks on the same destination.
func WithHopsOn(network string, inbound, outbound int) DestinationOption {
	return func(c *DestinationConfig) {
		ensureNetworkTunnels(c)
		pool := c.NetworkTunnels[network]
		applyDirectionHops(&pool.Inbound, inbound)
		applyDirectionHops(&pool.Outbound, outbound)
		c.NetworkTunnels[network] = pool
	}
}

// WithPathPolicy configures the path policy on Tunnels across bound networks.
func WithPathPolicy(policy PathPolicy) DestinationOption {
	return func(c *DestinationConfig) {
		c.Tunnels.Path = policy
	}
}

// WithPathPolicyOn configures the path policy for a single bound network.
func WithPathPolicyOn(network string, policy PathPolicy) DestinationOption {
	return func(c *DestinationConfig) {
		ensureNetworkTunnels(c)
		pool := c.NetworkTunnels[network]
		pool.Path = policy
		c.NetworkTunnels[network] = pool
	}
}

// WithDirectFirst enables PathDirectFirst: the destination publishes a 0-hop
// direct lease ahead of its relayed leases and dials 0-hop direct first with
// Happy Eyeballs fallback to its relayed path.
func WithDirectFirst(delay ...time.Duration) DestinationOption {
	return WithPathPolicy(pathPolicyWithDelay(PathDirectFirst, delay))
}

// WithDirectFirstOn enables PathDirectFirst on a single bound network.
func WithDirectFirstOn(network string, delay ...time.Duration) DestinationOption {
	return WithPathPolicyOn(network, pathPolicyWithDelay(PathDirectFirst, delay))
}

// WithDirectOutbound enables PathDirectOutbound: the destination publishes
// only relayed inbound leases while dialing 0-hop direct first with Happy
// Eyeballs fallback when the remote peer publishes a reachable direct lease.
func WithDirectOutbound(delay ...time.Duration) DestinationOption {
	return WithPathPolicy(pathPolicyWithDelay(PathDirectOutbound, delay))
}

// WithDirectOutboundOn enables PathDirectOutbound on a single bound network.
func WithDirectOutboundOn(network string, delay ...time.Duration) DestinationOption {
	return WithPathPolicyOn(network, pathPolicyWithDelay(PathDirectOutbound, delay))
}

// WithNetworks binds the destination to the listed network names in preference
// order.
func WithNetworks(names ...string) DestinationOption {
	return func(c *DestinationConfig) {
		c.Networks = append([]string(nil), names...)
	}
}

// WithTunnels replaces the destination's Tunnels configuration.
func WithTunnels(pool TunnelPoolConfig) DestinationOption {
	return func(c *DestinationConfig) {
		c.Tunnels = pool
	}
}

// WithTunnelsOn merges non-zero fields of pool onto the per-network tunnel
// override for network so WithHopsOn, WithDirectFirstOn, WithDirectOutboundOn,
// and WithTunnelsOn compose cleanly in any order.
func WithTunnelsOn(network string, pool TunnelPoolConfig) DestinationOption {
	return func(c *DestinationConfig) {
		ensureNetworkTunnels(c)
		c.NetworkTunnels[network] = mergePartialTunnelPool(c.NetworkTunnels[network], pool)
	}
}

// WithBandwidthLimit sets a per-destination TX/RX byte shaping limit.
func WithBandwidthLimit(limit BandwidthLimit) DestinationOption {
	return func(c *DestinationConfig) {
		copied := limit
		c.Bandwidth = &copied
	}
}

// WithDialPolicy configures multi-network dial orchestration.
func WithDialPolicy(policy DialPolicy) DestinationOption {
	if policy.Networks != nil {
		policy.Networks = append([]string(nil), policy.Networks...)
	}
	if policy.Legs != nil {
		policy.Legs = append([]DialLeg(nil), policy.Legs...)
	}
	return func(c *DestinationConfig) {
		copied := policy
		if copied.Networks != nil {
			copied.Networks = append([]string(nil), copied.Networks...)
		}
		if copied.Legs != nil {
			copied.Legs = append([]DialLeg(nil), copied.Legs...)
		}
		c.DialPolicy = copied
	}
}

// WithDialSchedule replaces DialPolicy with an explicit per-network start
// schedule, zeroing Strategy, FallbackDelay, and Networks so it composes
// cleanly over DefaultDestinationConfig.
func WithDialSchedule(advance DialAdvanceMode, legs ...DialLeg) DestinationOption {
	cloned := append([]DialLeg(nil), legs...)
	return func(c *DestinationConfig) {
		c.DialPolicy = DialPolicy{
			Legs:    append([]DialLeg(nil), cloned...),
			Advance: advance,
		}
	}
}

// WithMigrationDomain appends a Fail-Closed cross-network MigrationDomain to
// the destination configuration.
func WithMigrationDomain(domain MigrationDomain) DestinationOption {
	domain.Networks = append([]string(nil), domain.Networks...)
	return func(c *DestinationConfig) {
		copied := domain
		copied.Networks = append([]string(nil), domain.Networks...)
		c.MigrationDomains = append(c.MigrationDomains, copied)
	}
}

// WithRoutePolicy configures the intra-network route migration policy for
// destinations. Nil selects BalancedRoutePolicy(DefaultBalancedRoutePolicyConfig()).
func WithRoutePolicy(policy RoutePolicy) DestinationOption {
	return func(c *DestinationConfig) {
		c.RoutePolicy = policy
	}
}

// WithOnPeerPathChanged registers an asynchronous callback fired on route
// installation, promotion, failover re-preparation, Veil transport-session
// establishment for an active next hop, or MigrationDomain active-network
// switches when the observed path, next-hop transport, unreliable datagram
// capability, or recommended payload changes. Silent route expiry does not emit
// notifications. Callbacks run sequentially on one destination-owned goroutine
// with panic containment and bounded lossy coalescing; callbacks must not call
// Destination.Close or Router.Close synchronously.
func WithOnPeerPathChanged(fn func(PeerRouteInfo)) DestinationOption {
	return func(c *DestinationConfig) {
		c.OnPeerPathChanged = fn
	}
}

// WithDialOnly keeps the signed LeaseSet2 strictly local without publishing it
// to remote floodfills (valid only with DestinationPublicLS2). See
// DestinationConfig.DialOnly for readiness and inline reply-bundling semantics.
func WithDialOnly() DestinationOption {
	return func(c *DestinationConfig) {
		c.DialOnly = true
	}
}

// WithCryptoTypes configures the ordered LeaseSet2 E2E encryption key types for
// both inbound advertisement/decryption and outbound peer key negotiation
// (CryptoMLKEM1024X25519, CryptoMLKEM768X25519, CryptoX25519).
func WithCryptoTypes(types ...CryptoKeyType) DestinationOption {
	cloned := append([]CryptoKeyType(nil), types...)
	return func(c *DestinationConfig) {
		c.Policy.CryptoTypes = append([]CryptoKeyType(nil), cloned...)
	}
}

// WithEncryptedLeaseSetDH configures EncryptedLeaseSet2 publication authorized
// by the listed client X25519 public keys.
func WithEncryptedLeaseSetDH(clientPubKeys ...[32]byte) DestinationOption {
	return func(c *DestinationConfig) {
		c.Policy.Kind = DestinationEncryptedDH
		c.Policy.DHClients = append([][32]byte(nil), clientPubKeys...)
		c.Policy.PSKClients = nil
	}
}

// WithEncryptedLeaseSetPSK configures EncryptedLeaseSet2 publication authorized
// by the listed client pre-shared keys.
func WithEncryptedLeaseSetPSK(clientPSKs ...[32]byte) DestinationOption {
	return func(c *DestinationConfig) {
		c.Policy.Kind = DestinationEncryptedPSK
		c.Policy.PSKClients = append([][32]byte(nil), clientPSKs...)
		c.Policy.DHClients = nil
	}
}

// DefaultDestinationConfig returns neutral destination defaults that inherit
// bound networks and per-network tunnel pools directly from the Router:
//   - Networks: empty inherits every network configured on the Router (ordered
//     with DefaultNetwork first); pass WithNetworks(...) to bind a subset.
//   - Tunnels: zero value inherits each bound network's NetworkProfile defaults
//     (3-hop on public, 1-hop on dedicated, 0-hop on direct, 1-in/0-out on client).
//   - ReadyMode: ReadyAnyNetwork (returns as soon as the fastest bound network converges).
//   - DialPolicy: DialHappyEyeballs (250ms stagger across bound networks).
func DefaultDestinationConfig(opts ...DestinationOption) DestinationConfig {
	return applyDestinationOptions(DestinationConfig{
		Policy:      DestinationPolicy{Kind: DestinationPublicLS2},
		ReadyMode:   ReadyAnyNetwork,
		DialPolicy:  DialPolicy{Strategy: DialHappyEyeballs, FallbackDelay: DefaultHappyEyeballsDelay},
		PacketQueue: PacketQueueConfig{MaxPackets: 64, MaxBytes: 1 << 20},
	}, opts)
}

// DedicatedDestinationConfig returns destination defaults with explicit 1-hop
// client tunnels (2 active tunnels per direction) regardless of network profile.
func DedicatedDestinationConfig(opts ...DestinationOption) DestinationConfig {
	direction := TunnelDirectionConfig{Hops: 1, Count: 2}
	return applyDestinationOptions(DestinationConfig{
		Policy:      DestinationPolicy{Kind: DestinationPublicLS2},
		Tunnels:     TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second},
		PacketQueue: PacketQueueConfig{MaxPackets: 64, MaxBytes: 1 << 20},
	}, opts)
}

// DirectDestinationConfig returns destination defaults tuned for low-latency
// direct meshes (0-hop client tunnels, 1 active and 1 backup tunnel per direction).
func DirectDestinationConfig(opts ...DestinationOption) DestinationConfig {
	direction := TunnelDirectionConfig{ZeroHop: true, Count: 1, Backup: 1}
	return applyDestinationOptions(DestinationConfig{
		Policy:      DestinationPolicy{Kind: DestinationPublicLS2},
		Tunnels:     TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second},
		PacketQueue: PacketQueueConfig{MaxPackets: 64, MaxBytes: 1 << 20},
	}, opts)
}

// ClientDestinationConfig returns destination defaults tuned for client-only
// end-user applications (asymmetric 0-hop outbound / 1-hop inbound tunnels,
// 1 active and 1 backup tunnel per direction).
func ClientDestinationConfig(opts ...DestinationOption) DestinationConfig {
	return applyDestinationOptions(DestinationConfig{
		Policy: DestinationPolicy{Kind: DestinationPublicLS2},
		Tunnels: TunnelPoolConfig{
			Inbound:     TunnelDirectionConfig{Hops: 1, Count: 1, Backup: 1},
			Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1, Backup: 1},
			RenewBefore: 180 * time.Second,
		},
		PacketQueue: PacketQueueConfig{MaxPackets: 64, MaxBytes: 1 << 20},
	}, opts)
}

func defaultDestinationTunnelsForProfile(profile NetworkProfile) TunnelPoolConfig {
	switch profile {
	case NetworkProfileClient:
		return ClientDestinationConfig().Tunnels
	case NetworkProfileDirect:
		return DirectDestinationConfig().Tunnels
	case NetworkProfileDedicated:
		return DedicatedDestinationConfig().Tunnels
	default:
		return defaultTunnelPool(2)
	}
}

func defaultExploratoryTunnelPool(count int) TunnelPoolConfig {
	direction := TunnelDirectionConfig{Hops: 2, Count: count}
	return TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 210 * time.Second}
}

func defaultTunnelPool(count int) TunnelPoolConfig {
	direction := TunnelDirectionConfig{Hops: 3, Count: count}
	return TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 210 * time.Second}
}

const (
	maxPathFallbackDelay = 30 * time.Second
	maxPathFailureTTL    = time.Hour
)

func isCompleteTunnelPool(pool TunnelPoolConfig) bool {
	return pool.Inbound.Count != 0 &&
		pool.Outbound.Count != 0 &&
		pool.RenewBefore != 0
}

func mergeDirectionOverride(base, override TunnelDirectionConfig) TunnelDirectionConfig {
	if override == (TunnelDirectionConfig{}) {
		return base
	}
	merged := base
	switch {
	case override.ZeroHop && override.Hops != 0:
		// Preserve conflicting flags so validateTunnelPool fails closed.
		merged.ZeroHop = true
		merged.Hops = override.Hops
	case override.ZeroHop:
		merged.ZeroHop = true
		merged.Hops = 0
	case override.Hops != 0:
		merged.ZeroHop = false
		merged.Hops = override.Hops
	}
	if override.Count != 0 {
		merged.Count = override.Count
	}
	if override.Backup != 0 {
		merged.Backup = override.Backup
	}
	return merged
}

func mergePartialTunnelPool(base, override TunnelPoolConfig) TunnelPoolConfig {
	if override == (TunnelPoolConfig{}) {
		return base
	}
	merged := base
	merged.Inbound = mergeDirectionOverride(base.Inbound, override.Inbound)
	merged.Outbound = mergeDirectionOverride(base.Outbound, override.Outbound)
	if override.RenewBefore != 0 {
		merged.RenewBefore = override.RenewBefore
	}
	if override.BuildPendingCapacity != 0 {
		merged.BuildPendingCapacity = override.BuildPendingCapacity
	}
	if override.Path != (PathPolicy{}) {
		merged.Path = override.Path
	}
	return merged
}

func resolveTunnelPool(base, override TunnelPoolConfig, explicitMapEntry bool) TunnelPoolConfig {
	if override == (TunnelPoolConfig{}) {
		if explicitMapEntry {
			merged := base
			merged.Path = PathPolicy{}
			return merged
		}
		return base
	}
	if isCompleteTunnelPool(override) {
		return override
	}
	return mergePartialTunnelPool(base, override)
}

func validatePathPolicy(field string, pool TunnelPoolConfig) error {
	policy := pool.Path
	switch policy.Mode {
	case PathRelayed:
		if policy.FallbackDelay != 0 {
			return invalidConfig(field + ".Path.FallbackDelay")
		}
		if policy.FailureTTL != 0 {
			return invalidConfig(field + ".Path.FailureTTL")
		}
		return nil
	case PathDirectFirst, PathDirectOutbound:
		if pool.Inbound.ZeroHop {
			return invalidConfig(field + ".Path.Mode")
		}
		if policy.FallbackDelay < 0 || policy.FallbackDelay > maxPathFallbackDelay {
			return invalidConfig(field + ".Path.FallbackDelay")
		}
		if policy.FailureTTL < 0 || policy.FailureTTL > maxPathFailureTTL {
			return invalidConfig(field + ".Path.FailureTTL")
		}
		return nil
	default:
		return invalidConfig(field + ".Path.Mode")
	}
}

func validateTunnelPool(field string, pool TunnelPoolConfig) error {
	for _, direction := range []struct {
		name   string
		config TunnelDirectionConfig
	}{{"Inbound", pool.Inbound}, {"Outbound", pool.Outbound}} {
		prefix := field + "." + direction.name
		invalidHops := direction.config.Hops < 0 || direction.config.Hops > 7 ||
			(direction.config.ZeroHop && direction.config.Hops != 0) ||
			(!direction.config.ZeroHop && direction.config.Hops < 1)
		if invalidHops {
			return invalidConfig(prefix + ".Hops")
		}
		if direction.config.Count < 1 || direction.config.Count > 16 {
			return invalidConfig(prefix + ".Count")
		}
		if direction.config.Backup < 0 || direction.config.Backup > 15 || direction.config.Backup > 16-direction.config.Count {
			return invalidConfig(prefix + ".Backup")
		}
	}
	if err := validatePathPolicy(field, pool); err != nil {
		return err
	}
	if pool.RenewBefore < time.Second || pool.RenewBefore >= 10*time.Minute {
		return invalidConfig(field + ".RenewBefore")
	}
	if pool.BuildPendingCapacity < 0 || pool.BuildPendingCapacity > 256 {
		return invalidConfig(field + ".BuildPendingCapacity")
	}
	return nil
}

func validateTransport(field string, transport TransportConfig, allowPrivate bool) error {
	if !transport.Enabled {
		if transport != (TransportConfig{}) {
			return invalidConfig(field)
		}
		return nil
	}
	if transport.OutboundOnly {
		if transport.Bind != (netip.AddrPort{}) {
			return invalidConfig(field + ".Bind")
		}
		if transport.Advertised != (netip.AddrPort{}) {
			return invalidConfig(field + ".Advertised")
		}
	} else {
		bind := transport.Bind.Addr()
		if !transport.Bind.IsValid() || bind.Is4In6() || bind.IsMulticast() || bind.Zone() != "" {
			return invalidConfig(field + ".Bind")
		}
		if transport.Advertised != (netip.AddrPort{}) {
			advertised := transport.Advertised.Addr()
			validEndpoint := transport.Advertised.IsValid() && (transport.Advertised.Port() != 0 || transport.Bind.Port() == 0)
			validAddress := !advertised.Is4In6() && advertised.Zone() == "" &&
				((advertised.IsGlobalUnicast() && (allowPrivate || !advertised.IsPrivate())) ||
					(allowPrivate && advertised.IsLoopback()))
			if !validEndpoint || !validAddress || advertised.Is4() != bind.Is4() {
				return invalidConfig(field + ".Advertised")
			}
		}
	}
	if transport.MaxSessions <= 0 {
		return invalidConfig(field + ".MaxSessions")
	}
	if transport.IdleTimeout <= 0 {
		return invalidConfig(field + ".IdleTimeout")
	}
	if transport.Keepalive < 0 {
		return invalidConfig(field + ".Keepalive")
	}
	return nil
}

func validateVeilTransport(field string, transport VeilTransportConfig, allowPrivate, veilAllowed, isVQUIC bool, netID uint32) error {
	if !transport.Enabled {
		hasFields := transport.TransportConfig != (TransportConfig{}) || len(transport.SNIs) != 0 ||
			transport.SNIClasses != 0 || !transport.SNISlots.IsZero() || transport.DeniedProviders != 0 ||
			transport.AllowMITMBypass || transport.DisableAutoPin ||
			transport.FallbackAddr != "" || transport.ShortID != "" || transport.PadSmallRecords ||
			transport.DisableRecordPadding || transport.HighThroughput
		if hasFields {
			return invalidConfig(field)
		}
		return nil
	}
	if !veilAllowed {
		return invalidConfig(field + ".Enabled")
	}
	if transport.HighThroughput && (!isVQUIC || netID == 2) {
		return invalidConfig(field + ".HighThroughput")
	}
	if transport.PadSmallRecords && transport.DisableRecordPadding {
		return invalidConfig(field + ".DisableRecordPadding")
	}
	if err := validateTransport(field, transport.TransportConfig, allowPrivate); err != nil {
		return err
	}
	if len(transport.SNIs) > 32 {
		return invalidConfig(field + ".SNIs")
	}
	for _, sni := range transport.SNIs {
		host := strings.ToLower(strings.TrimSpace(sni))
		if host == "" || len(host) > 253 || strings.ContainsAny(host, " /:@\r\n\t") {
			return invalidConfig(field + ".SNIs")
		}
	}
	if trimmed := strings.TrimSpace(transport.FallbackAddr); trimmed != "" {
		host, port, err := net.SplitHostPort(trimmed)
		portNum, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || host == "" || portNum == 0 {
			return invalidConfig(field + ".FallbackAddr")
		}
	}
	if trimmed := strings.TrimSpace(transport.ShortID); trimmed != "" {
		raw, err := hex.DecodeString(trimmed)
		if err != nil || len(raw) > 8 {
			return invalidConfig(field + ".ShortID")
		}
	}
	return nil
}

func runtimeVeilTransport(cfg VeilTransportConfig, defaultPad bool) state.ConfigurationTransport {
	if !cfg.Enabled {
		return state.ConfigurationTransport{}
	}
	transport := runtimeTransport(cfg.TransportConfig)
	if len(cfg.SNIs) > 0 {
		transport.SNIs = make([]string, len(cfg.SNIs))
		for i, sni := range cfg.SNIs {
			transport.SNIs[i] = strings.ToLower(strings.TrimSpace(sni))
		}
	}
	transport.SNIClasses = uint16(cfg.SNIClasses)
	transport.SNISlots = cfg.SNISlots.FormatHex()
	transport.DeniedProviders = uint16(cfg.DeniedProviders)
	transport.AllowMITMBypass = cfg.AllowMITMBypass
	transport.DisableAutoPin = cfg.DisableAutoPin
	transport.FallbackAddr = strings.TrimSpace(cfg.FallbackAddr)
	transport.ShortID = strings.ToLower(strings.TrimSpace(cfg.ShortID))
	if defaultPad {
		transport.PadSmallRecords = !cfg.DisableRecordPadding
	} else {
		transport.PadSmallRecords = cfg.PadSmallRecords
	}
	transport.HighThroughput = cfg.HighThroughput
	return transport
}

func routerSettings(cfg RouterConfig) (state.ConfigurationOperating, controlplane.ControllerOptions, error) {
	specs, _, err := networkSpecs(cfg)
	if err != nil {
		return state.ConfigurationOperating{}, controlplane.ControllerOptions{}, err
	}
	return specs[0].Operating, specs[0].Options, nil
}

func runtimeTransport(cfg TransportConfig) state.ConfigurationTransport {
	if !cfg.Enabled {
		return state.ConfigurationTransport{}
	}
	transport := state.ConfigurationTransport{
		Enabled:      true,
		OutboundOnly: cfg.OutboundOnly,
		MaxSessions:  cfg.MaxSessions,
		IdleTimeout:  cfg.IdleTimeout,
		Keepalive:    cfg.Keepalive,
	}
	if cfg.Bind.IsValid() {
		transport.Bind = state.ConfigurationEndpoint{Host: cfg.Bind.Addr().String(), Port: cfg.Bind.Port()}
	}
	if cfg.Advertised.IsValid() {
		transport.Advertised = state.ConfigurationEndpoint{Host: cfg.Advertised.Addr().String(), Port: cfg.Advertised.Port()}
	}
	return transport
}

func destinationSpec(cfg DestinationConfig) (destination.DestinationSpec, error) {
	if cfg.ReadyMode > ReadyAsync {
		return destination.DestinationSpec{}, invalidConfig("ReadyMode")
	}
	if err := validateRoutePolicy("RoutePolicy", cfg.RoutePolicy); err != nil {
		return destination.DestinationSpec{}, err
	}
	if cfg.Tunnels != (TunnelPoolConfig{}) {
		resolved := resolveTunnelPool(defaultTunnelPool(2), cfg.Tunnels, false)
		if err := validateTunnelPool("Tunnels", resolved); err != nil {
			return destination.DestinationSpec{}, err
		}
	}
	if cfg.Bandwidth != nil {
		if err := validateBandwidthLimit("Bandwidth", *cfg.Bandwidth); err != nil {
			return destination.DestinationSpec{}, err
		}
	}
	pq := cfg.PacketQueue
	if pq == (PacketQueueConfig{}) {
		pq = PacketQueueConfig{MaxPackets: 64, MaxBytes: 1 << 20}
	}
	if pq.MaxPackets <= 0 {
		return destination.DestinationSpec{}, invalidConfig("PacketQueue.MaxPackets")
	}
	if pq.MaxBytes < MaxReceiveDatagramSize {
		return destination.DestinationSpec{}, invalidConfig("PacketQueue.MaxBytes")
	}
	if err := cfg.Policy.Validate(); err != nil {
		return destination.DestinationSpec{}, &ConfigError{Field: "Policy", Err: err}
	}
	if cfg.DialOnly && cfg.Policy.Kind != DestinationPublicLS2 {
		return destination.DestinationSpec{}, invalidConfig("DialOnly")
	}
	if cfg.Identity != nil {
		identity, err := cfg.Identity.Identity()
		if err != nil {
			return destination.DestinationSpec{}, &ConfigError{Field: "Identity", Err: err}
		}
		supportedCrypto := identity.CryptoKeyType() == foundation.CryptoX25519 || identity.CryptoKeyType() == foundation.CryptoElGamal
		signingType := identity.SigningKeyType()
		supportedSigning := signingType == foundation.SigningEdDSASHA512Ed25519 ||
			signingType == foundation.SigningRedDSASHA512Ed25519 ||
			signingType == foundation.SigningECDSASHA384P384
		if !supportedCrypto || !supportedSigning {
			return destination.DestinationSpec{}, &ConfigError{Field: "Identity", Err: ErrUnsupportedIdentity}
		}
		// I2P Proposal 123 EncryptedLeaseSet2 blinding is defined only for Ed25519/Red25519.
		if signingType == foundation.SigningECDSASHA384P384 && cfg.Policy.Kind != DestinationPublicLS2 {
			return destination.DestinationSpec{}, &ConfigError{Field: "Identity", Err: ErrUnsupportedIdentity}
		}
		if _, offline := cfg.Identity.OfflineSignature(); offline && cfg.Policy.Kind != DestinationPublicLS2 {
			return destination.DestinationSpec{}, &ConfigError{Field: "Identity", Err: ErrUnsupportedIdentity}
		}
	}
	seen := make(map[Hash]struct{}, len(cfg.RemoteAccess))
	for i, access := range cfg.RemoteAccess {
		field := "RemoteAccess[" + strconv.Itoa(i) + "]"
		identity, n, err := foundation.ParseIdentity(access.Identity)
		if err != nil || n != len(access.Identity) || identity.Hash() == (Hash{}) {
			return destination.DestinationSpec{}, invalidConfig(field + ".Identity")
		}
		// RemoteAccess configures EncryptedLeaseSet2 blinding, which requires Ed25519/Red25519.
		if identity.SigningKeyType() != foundation.SigningEdDSASHA512Ed25519 && identity.SigningKeyType() != foundation.SigningRedDSASHA512Ed25519 {
			return destination.DestinationSpec{}, &ConfigError{Field: field + ".Identity", Err: ErrUnsupportedIdentity}
		}
		if _, exists := seen[identity.Hash()]; exists {
			return destination.DestinationSpec{}, invalidConfig(field + ".Identity")
		}
		seen[identity.Hash()] = struct{}{}
		if len(access.Secret) > 0xffff {
			return destination.DestinationSpec{}, invalidConfig(field + ".Secret")
		}
		switch access.Kind {
		case RemoteAuthNone:
			if access.DHPrivate != ([32]byte{}) || access.DHPublic != ([32]byte{}) || access.PSK != ([32]byte{}) {
				return destination.DestinationSpec{}, invalidConfig(field)
			}
		case RemoteAuthDH:
			private, err := ecdh.X25519().NewPrivateKey(access.DHPrivate[:])
			if err != nil || !bytes.Equal(private.PublicKey().Bytes(), access.DHPublic[:]) || access.PSK != ([32]byte{}) {
				return destination.DestinationSpec{}, invalidConfig(field)
			}
		case RemoteAuthPSK:
			if access.DHPrivate != ([32]byte{}) || access.DHPublic != ([32]byte{}) {
				return destination.DestinationSpec{}, invalidConfig(field)
			}
		default:
			return destination.DestinationSpec{}, invalidConfig(field + ".Kind")
		}
	}
	pool := cfg.Tunnels
	var bandwidth *destination.BandwidthLimit
	if cfg.Bandwidth != nil {
		copied := *cfg.Bandwidth
		bandwidth = &copied
	}
	var cryptoTypes []uint16
	if len(cfg.Policy.CryptoTypes) > 0 {
		cryptoTypes = make([]uint16, len(cfg.Policy.CryptoTypes))
		for i, ct := range cfg.Policy.CryptoTypes {
			cryptoTypes[i] = uint16(ct)
		}
	}
	spec := destination.DestinationSpec{Local: cfg.Identity, Tunnels: &pool, Bandwidth: bandwidth, RoutePolicy: cfg.RoutePolicy, Policy: destination.LeaseSetPolicy{Encrypted: cfg.Policy.Kind != DestinationPublicLS2, DialOnly: cfg.DialOnly, CryptoTypes: cryptoTypes, Secret: append([]byte(nil), cfg.Policy.Secret...), DHClients: append([][32]byte(nil), cfg.Policy.DHClients...), PSKClients: append([][32]byte(nil), cfg.Policy.PSKClients...)}, RemoteAccess: make([]RemoteLeaseSetAccess, len(cfg.RemoteAccess))}
	for i, access := range cfg.RemoteAccess {
		spec.RemoteAccess[i] = access
		spec.RemoteAccess[i].Identity = append([]byte(nil), access.Identity...)
		spec.RemoteAccess[i].Secret = append([]byte(nil), access.Secret...)
	}
	return spec, nil
}

const maxDialLegAfter = 5 * time.Minute

func validateDialPolicy(field string, policy DialPolicy, bound map[string]struct{}) error {
	var isBound func(string) bool
	if bound != nil {
		isBound = func(name string) bool {
			_, ok := bound[name]
			return ok
		}
	}
	return validateDialPolicyWithBound(field, policy, isBound)
}

func wipeDestinationSpec(spec *destination.DestinationSpec) {
	clear(spec.Policy.Secret)
	clear(spec.Policy.DHClients)
	clear(spec.Policy.PSKClients)
	for i := range spec.RemoteAccess {
		clear(spec.RemoteAccess[i].Identity)
		clear(spec.RemoteAccess[i].Secret)
		spec.RemoteAccess[i] = RemoteLeaseSetAccess{}
	}
}
