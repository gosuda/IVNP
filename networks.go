package ivnp

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

// Official IVNP and I2P network identifiers and canonical context names.
const (
	// NetworkIDPublicI2P is the netId of the official public I2P network.
	NetworkIDPublicI2P uint32 = 2
	// NetworkIDIVNP is the netId of the official IVNP dedicated overlay network (ASCII 'i').
	NetworkIDIVNP uint32 = 105
	// NetworkIDIVNPTestnet is the netId reserved for the official IVNP test network.
	NetworkIDIVNPTestnet uint32 = 106

	// NetworkNamePublicI2P is the canonical context handle for public I2P (netId 2).
	NetworkNamePublicI2P = "i2p"
	// NetworkNameIVNP is the explicit context handle for the IVNP dedicated network
	// (netId 105). Generic dials with network "ivnp" race all bound networks with
	// Happy Eyeballs (preferring ivnp_net and hedging public i2p).
	NetworkNameIVNP = "ivnp_net"

	// OfficialIVNPReseedURL is the default SU3 reseed endpoint for the official
	// IVNP dedicated overlay network (netId 105).
	OfficialIVNPReseedURL = "https://hotseed.gosuda.org/i2pseeds.su3?netid=105"
)

// networkNativeName is the canonical handle of the netId=2 entry.
const networkNativeName = NetworkNamePublicI2P

// PeerAdmission presents one authenticated transport peer for approval by a
// network's admission callback. RouterInfo is the signature-verified,
// netId-matched peer record; it is a view and must not be retained after the
// callback returns. Copy any fields (or Hash) needed later.
type (
	PeerAdmission     = dataplane.RouterPeerAdmission
	PeerAdmissionFunc = dataplane.RouterPeerAdmissionFunc
	PeerTransport     = dataplane.RouterPeerTransport
)

const (
	PeerTransportNTCP2 = dataplane.RouterPeerTransportNTCP2
	PeerTransportSSU2  = dataplane.RouterPeerTransportSSU2
	PeerTransportVTLS  = dataplane.RouterPeerTransportVTLS
	PeerTransportVQUIC = dataplane.RouterPeerTransportVQUIC
)

type (
	VeilTransportKind = dataplane.VeilTransportKind
	SNIClassMask      = dataplane.VeilSNIClassMask
	SNIProviderMask   = dataplane.VeilSNIProviderMask
	SNISlotBitset     = dataplane.VeilSNISlotBitset
	SNIFlags          = dataplane.VeilSNIFlags
	SNIProfile        = dataplane.VeilSNIProfile
	SNIServerPolicy   = dataplane.VeilSNIServerPolicy
	SNIPickRequest    = dataplane.VeilSNIPickRequest
	SNIPickerConfig   = dataplane.VeilSNIPickerConfig
	SNIPicker         = dataplane.VeilSNIPicker
	FallbackPolicy    = dataplane.VeilFallbackPolicy
)

const (
	VeilTransportVTLS           = dataplane.VeilTransportVTLS
	VeilTransportVQUIC          = dataplane.VeilTransportVQUIC
	SNIDBVersion                = dataplane.VeilSNIDBVersion
	SNIClassUpdateApple         = dataplane.VeilSNIClassUpdateApple
	SNIClassUpdateMS            = dataplane.VeilSNIClassUpdateMS
	SNIClassUpdateOSS           = dataplane.VeilSNIClassUpdateOSS
	SNIClassAppMedia            = dataplane.VeilSNIClassAppMedia
	SNIClassWebAssets           = dataplane.VeilSNIClassWebAssets
	SNIClassDevRegistry         = dataplane.VeilSNIClassDevRegistry
	SNIClassVendorBuckets       = dataplane.VeilSNIClassVendorBuckets
	SNIClassStandardsNet        = dataplane.VeilSNIClassStandardsNet
	SNIClassPinnedEnterprise    = dataplane.VeilSNIClassPinnedEnterprise
	SNIClassAllDefault          = dataplane.VeilSNIClassAllDefault
	SNIClassAll                 = dataplane.VeilSNIClassAll
	SNIProviderApple            = dataplane.VeilSNIProviderApple
	SNIProviderMicrosoft        = dataplane.VeilSNIProviderMicrosoft
	SNIProviderGoogle           = dataplane.VeilSNIProviderGoogle
	SNIProviderCloudflare       = dataplane.VeilSNIProviderCloudflare
	SNIProviderFastly           = dataplane.VeilSNIProviderFastly
	SNIProviderAWSVendor        = dataplane.VeilSNIProviderAWSVendor
	SNIProviderOSS              = dataplane.VeilSNIProviderOSS
	SNIFlagTCP                  = dataplane.VeilSNIFlagTCP
	SNIFlagQUIC                 = dataplane.VeilSNIFlagQUIC
	SNIFlagLikelyBypassMITM     = dataplane.VeilSNIFlagLikelyBypassMITM
	SNIFlagHighVolumeNatural    = dataplane.VeilSNIFlagHighVolumeNatural
	SNIFlagVendorReadOnlyBucket = dataplane.VeilSNIFlagVendorReadOnlyBucket
	SNIFlagDeprecated           = dataplane.VeilSNIFlagDeprecated
)

var (
	DefaultSNIDatabase       = dataplane.VeilDefaultSNIDatabase
	LookupSNIProfile         = dataplane.VeilLookupSNIProfile
	LookupSNISlot            = dataplane.VeilLookupSNISlot
	AutoPinServerPolicy      = dataplane.VeilAutoPinServerPolicy
	PinClassPolicy           = dataplane.VeilPinClassPolicy
	ParseSNIClassMask        = dataplane.VeilParseSNIClassMask
	ParseSNIClassNames       = dataplane.VeilParseSNIClassNames
	ParseSNISlotBitset       = dataplane.VeilParseSNISlotBitset
	PickSNI                  = dataplane.VeilPickSNI
	NewSNIPicker             = dataplane.VeilNewSNIPicker
	DefaultFallbackPolicy    = dataplane.VeilDefaultFallbackPolicy
	DefaultUDPFallbackPolicy = dataplane.VeilDefaultUDPFallbackPolicy
)

// ErrPeerDenied is the sentinel marking admission denials: every transport
// denial (callback error or contained panic) satisfies
// errors.Is(err, ErrPeerDenied), and helpers wrap it so denials compose.
var ErrPeerDenied = dataplane.RouterErrPeerDenied

// AdmitPeers returns a PeerAdmissionFunc allowing only the listed router
// hashes, forming a static allowlist for a closed network membership policy.
func AdmitPeers(allow ...Hash) PeerAdmissionFunc {
	allowed := make(map[Hash]struct{}, len(allow))
	for _, hash := range allow {
		allowed[hash] = struct{}{}
	}
	return func(_ context.Context, peer PeerAdmission) error {
		if _, ok := allowed[peer.Peer]; !ok {
			return fmt.Errorf("%w: %s not in allowlist", ErrPeerDenied, foundation.EncodeI2PBase64(peer.Peer[:]))
		}
		return nil
	}
}

// RejectPeers returns a PeerAdmissionFunc denying the listed router hashes,
// acting as an egress or ingress denylist over otherwise admitted peers.
func RejectPeers(deny ...Hash) PeerAdmissionFunc {
	denied := make(map[Hash]struct{}, len(deny))
	for _, hash := range deny {
		denied[hash] = struct{}{}
	}
	return func(_ context.Context, peer PeerAdmission) error {
		if _, ok := denied[peer.Peer]; ok {
			return fmt.Errorf("%w: %s is denylisted", ErrPeerDenied, foundation.EncodeI2PBase64(peer.Peer[:]))
		}
		return nil
	}
}

// ChainAdmission returns a PeerAdmissionFunc requiring every check to admit
// the peer; the first denial is returned.
func ChainAdmission(checks ...PeerAdmissionFunc) PeerAdmissionFunc {
	return func(ctx context.Context, peer PeerAdmission) error {
		for _, check := range checks {
			if check == nil {
				continue
			}
			if err := check(ctx, peer); err != nil {
				return err
			}
		}
		return nil
	}
}

// PublicParticipation selects how much a network context contributes to peers.
type PublicParticipation uint8

const (
	// ParticipationOnDemand runs client-only: the RouterInfo is published but
	// carries the 'H' (hidden) and forced 'K' bandwidth capabilities so peers
	// do not select the router for tunnel hops, and transit build requests are
	// rejected.
	ParticipationOnDemand PublicParticipation = iota + 1
	// ParticipationWarm additionally accepts transit tunnels.
	ParticipationWarm
	// ParticipationContributor additionally serves as a floodfill NetDB
	// participant.
	ParticipationContributor
	// ParticipationClient runs strictly client-only without publishing its
	// RouterInfo to floodfills, accepting transit tunnels, or serving NetDB.
	ParticipationClient
	// ParticipationLight contributes bounded transit tunnels (default 8 tunnels
	// and 128 KiB/s) without floodfill storage.
	ParticipationLight
)

// DialStrategy defines how multiple bound networks are explored during an
// unqualified dial ("tcp", "stream", "ivnp").
type DialStrategy uint8

const (
	// DialHappyEyeballs staggers dials across networks by FallbackDelay (RFC 8305 style).
	// Subsequent legs are delayed, allowing preferred networks to connect first.
	// This is the default zero-value strategy.
	DialHappyEyeballs DialStrategy = iota

	// DialParallel dials all candidate networks simultaneously with zero delay.
	// The first successful handshake wins and cancels all other attempts.
	DialParallel

	// DialSequential dials candidate networks one by one in preference order,
	// falling back to the next network only when the previous one fails or times out.
	DialSequential
)

// DefaultHappyEyeballsDelay is the default stagger delay when DialHappyEyeballs is selected.
const DefaultHappyEyeballsDelay = 250 * time.Millisecond

// DialPolicy configures multi-network dial orchestration.
type DialPolicy struct {
	// Strategy selects how candidate networks are explored (DialParallel, DialHappyEyeballs, DialSequential).
	Strategy DialStrategy
	// FallbackDelay staggers subsequent network attempts when Strategy == DialHappyEyeballs.
	// If zero, DefaultHappyEyeballsDelay is used.
	FallbackDelay time.Duration
	// Networks restricts the dial to a subset of the destination's bound networks.
	// If empty, all bound networks are candidates.
	Networks []string
}

// ConnectionNetwork returns the bound network name that established this connection
// (e.g. "i2p" or a dedicated network name). If the connection does not carry a
// recognized network context, an empty string is returned.
func ConnectionNetwork(conn net.Conn) string {
	if na, ok := conn.(interface{ NetworkContext() string }); ok {
		return na.NetworkContext()
	}
	return ""
}

// NetworkProfile selects the baseline operating preset for a network context.
type NetworkProfile = state.ConfigurationNetworkProfile

const (
	// NetworkProfilePublic selects the official I2P public network defaults.
	NetworkProfilePublic NetworkProfile = state.ConfigurationNetworkProfilePublic
	// NetworkProfileDedicated tunes NetDB, tunnel hop diversity, and probe
	// intervals for dedicated overlay networks (2 to 20+ nodes).
	NetworkProfileDedicated NetworkProfile = state.ConfigurationNetworkProfileDedicated
	// NetworkProfileDirect tunes NetDB, subnet admission, tunnel hop
	// diversity, and fast probe intervals for low-latency direct meshes.
	NetworkProfileDirect NetworkProfile = state.ConfigurationNetworkProfileDirect
	// NetworkProfileClient configures an outbound-only end-user client node
	// with zero listening sockets, ParticipationClient, asymmetric 0-hop out /
	// 1-hop in tunnels, and transport keepalives.
	NetworkProfileClient NetworkProfile = state.ConfigurationNetworkProfileClient
)

// TransitLimits bounds transit participation when transit routing is enabled
// (for example under ParticipationLight). Zero values select mode defaults.
type TransitLimits struct {
	MaxTunnels         int
	MaxBandwidthBytesS int64
}

// NetDBConfig overrides NetDB routing and admission parameters for a network
// context. Zero values preserve the defaults selected by NetworkConfig.Profile.
type NetDBConfig struct {
	BucketSubnetQuota         int
	DisableBucketSubnetQuota  bool
	MinRouters                int
	RouterInfoFloodfillK      int
	LeaseSetFloodfillK        int
	ExplorationBootstrapDelay time.Duration
	ExplorationSteadyDelay    time.Duration
}

// TunnelPolicyConfig overrides tunnel hop diversity and health probe timing
// for a network context. Zero values preserve the defaults selected by
// NetworkConfig.Profile.
type TunnelPolicyConfig struct {
	IPRestriction         int
	DisableIPRestriction  bool
	AllowZeroHopOnPublic  bool
	MaintenanceInterval   time.Duration
	ProbeTimeout          time.Duration
	ProbeFailureThreshold int
}

// NetworkConfig describes one I2P protocol context: the transports, bootstrap,
// and tunnel policy serving one netId. Every entry has the same shape: the
// official I2P network is simply the netId=2 configuration produced by
// DefaultI2PNetwork, and a dedicated network differs only in field values
// (its own netId, its own listeners, and its own seed set), which yields an
// isolated NetDB rather than a different protocol.
type NetworkConfig struct {
	// Name is the local handle used in Dial/Listen network strings and
	// DestinationConfig.Networks. Names match [a-zA-Z0-9_]+ so the
	// "-stream"/"-datagram2" suffix grammar stays unambiguous.
	Name      string
	NetworkID uint32
	// Profile selects the baseline operating preset ("public", "dedicated",
	// or "direct"). Empty defaults to NetworkProfilePublic.
	Profile NetworkProfile
	NTCP2   TransportConfig
	SSU2    TransportConfig
	VTLS    VeilTransportConfig
	VQUIC   VeilTransportConfig
	// SharePort multiplexes enabled TCP transports (VTLS + NTCP2) onto one OS
	// TCP port and enabled UDP transports (VQUIC + SSU2) onto one OS UDP port.
	SharePort bool
	// Bootstrap seeds this context's NetDB via reseed URLs or literal
	// RouterInfos for the dedicated network.
	Bootstrap   BootstrapConfig
	Exploratory TunnelPoolConfig
	// NetDB overrides NetDB admission, readiness, publication, and exploration
	// parameters on top of Profile.
	NetDB NetDBConfig
	// TunnelPolicy overrides tunnel hop IP diversity and health probe timing
	// on top of Profile.
	TunnelPolicy TunnelPolicyConfig
	// Participation selects this context's contribution; zero selects
	// ParticipationClient on NetworkProfileClient and ParticipationWarm otherwise.
	Participation PublicParticipation
	// TransitLimits bounds concurrent transit tunnels and aggregate transit
	// bandwidth when transit routing is enabled.
	TransitLimits TransitLimits
	// Bandwidth overrides per-destination TX/RX byte shaping for destinations
	// created on this network context. Zero value inherits Profile defaults
	// (1 MiB/s on public netId 2; unlimited on dedicated, direct, and client).
	Bandwidth BandwidthLimit
	// AdmitPeer gates transport sessions for this context. When non-nil it
	// runs after the peer RouterInfo is cryptographically verified and
	// netId-matched, before the session is installed: inbound denial closes
	// the connection, and outbound denial skips the dial. The callback runs
	// synchronously on transport setup paths and must be fast and bounded;
	// a panic is contained and treated as denial. Nil admits every
	// authenticated peer. For closed networks pair this with
	// AdmitPeers or a custom policy.
	AdmitPeer PeerAdmissionFunc
}

// NetworkOption configures a NetworkConfig component.
type NetworkOption func(*NetworkConfig)

// WithNetworkProfile sets the baseline network preset profile and applies its
// default exploratory tunnel pool and participation mode.
func WithNetworkProfile(profile NetworkProfile) NetworkOption {
	return func(c *NetworkConfig) {
		c.Profile = profile
		switch profile {
		case NetworkProfileDedicated:
			direction := TunnelDirectionConfig{Hops: 1, Count: 2}
			c.Exploratory = TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second}
			c.Participation = ParticipationContributor
		case NetworkProfileDirect:
			direction := TunnelDirectionConfig{ZeroHop: true, Count: 2}
			c.Exploratory = TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second}
			c.Participation = ParticipationContributor
		case NetworkProfileClient:
			c.Exploratory = TunnelPoolConfig{
				Inbound:     TunnelDirectionConfig{Hops: 1, Count: 1},
				Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
				RenewBefore: 180 * time.Second,
			}
			c.Participation = ParticipationClient
			c.NTCP2 = TransportConfig{Enabled: true, OutboundOnly: true, MaxSessions: 16, IdleTimeout: 10 * time.Minute, Keepalive: 45 * time.Second}
			c.SSU2 = TransportConfig{Enabled: true, OutboundOnly: true, MaxSessions: 16, IdleTimeout: 10 * time.Minute, Keepalive: 22 * time.Second}
		}
	}
}

// WithPublicParticipation sets the explicit participation level.
func WithPublicParticipation(p PublicParticipation) NetworkOption {
	return func(c *NetworkConfig) { c.Participation = p }
}

// WithTransitLimits configures concurrent transit tunnel and bandwidth caps.
func WithTransitLimits(limits TransitLimits) NetworkOption {
	return func(c *NetworkConfig) { c.TransitLimits = limits }
}

// WithDestinationBandwidth sets explicit per-destination TX/RX rate and burst
// shaping (bytes/sec and burst bytes) for destinations bound to this network.
// Setting burstBytes to 0 defaults to 2x rateBytesPerSec (clamped to [1 KiB, 1 GiB]).
func WithDestinationBandwidth(rateBytesPerSec, burstBytes uint64) NetworkOption {
	return func(c *NetworkConfig) {
		c.Bandwidth = BandwidthLimit{
			RateBytesPerSecond: rateBytesPerSec,
			BurstBytes:         burstBytes,
		}
	}
}

// WithUnlimitedDestinationBandwidth disables per-destination rate shaping on
// this network context.
func WithUnlimitedDestinationBandwidth() NetworkOption {
	return func(c *NetworkConfig) {
		c.Bandwidth = BandwidthLimit{Unlimited: true}
	}
}

// WithOutboundOnly disables inbound listening sockets on enabled transports,
// switching NTCP2 to dial-only and SSU2 to per-peer connected UDP sockets with
// keepalives enabled.
func WithOutboundOnly() NetworkOption {
	return func(c *NetworkConfig) {
		if c.NTCP2.Enabled {
			c.NTCP2.OutboundOnly = true
			c.NTCP2.Bind = netip.AddrPort{}
			c.NTCP2.Advertised = netip.AddrPort{}
			c.NTCP2.Keepalive = cmp.Or(c.NTCP2.Keepalive, 45*time.Second)
		}
		if c.SSU2.Enabled {
			c.SSU2.OutboundOnly = true
			c.SSU2.Bind = netip.AddrPort{}
			c.SSU2.Advertised = netip.AddrPort{}
			c.SSU2.Keepalive = cmp.Or(c.SSU2.Keepalive, 22*time.Second)
		}
		if c.VTLS.Enabled {
			c.VTLS.OutboundOnly = true
			c.VTLS.Bind = netip.AddrPort{}
			c.VTLS.Advertised = netip.AddrPort{}
			c.VTLS.Keepalive = cmp.Or(c.VTLS.Keepalive, 45*time.Second)
		}
		if c.VQUIC.Enabled {
			c.VQUIC.OutboundOnly = true
			c.VQUIC.Bind = netip.AddrPort{}
			c.VQUIC.Advertised = netip.AddrPort{}
			c.VQUIC.Keepalive = cmp.Or(c.VQUIC.Keepalive, 22*time.Second)
		}
	}
}

// WithPeerAdmission sets the transport peer admission policy callback.
func WithPeerAdmission(fn PeerAdmissionFunc) NetworkOption {
	return func(c *NetworkConfig) { c.AdmitPeer = fn }
}

// WithListenAddress sets the TCP (NTCP2, and VTLS when enabled on a shared
// port) and UDP (SSU2, and VQUIC when enabled on a shared port) bind addresses
// and clears OutboundOnly on transports that receive a valid listen address.
func WithListenAddress(ntcp2Bind, ssu2Bind netip.AddrPort) NetworkOption {
	return func(c *NetworkConfig) {
		if ntcp2Bind.IsValid() {
			c.NTCP2.Enabled = true
			c.NTCP2.OutboundOnly = false
			c.NTCP2.Bind = ntcp2Bind
			c.NTCP2.MaxSessions = cmp.Or(c.NTCP2.MaxSessions, 256)
			c.NTCP2.IdleTimeout = cmp.Or(c.NTCP2.IdleTimeout, 10*time.Minute)
			if c.SharePort && c.VTLS.Enabled {
				c.VTLS.OutboundOnly = false
				c.VTLS.Bind = ntcp2Bind
				c.VTLS.MaxSessions = cmp.Or(c.VTLS.MaxSessions, 256)
				c.VTLS.IdleTimeout = cmp.Or(c.VTLS.IdleTimeout, 10*time.Minute)
			}
		}
		if ssu2Bind.IsValid() {
			c.SSU2.Enabled = true
			c.SSU2.OutboundOnly = false
			c.SSU2.Bind = ssu2Bind
			c.SSU2.MaxSessions = cmp.Or(c.SSU2.MaxSessions, 256)
			c.SSU2.IdleTimeout = cmp.Or(c.SSU2.IdleTimeout, 10*time.Minute)
			if c.SharePort && c.VQUIC.Enabled {
				c.VQUIC.OutboundOnly = false
				c.VQUIC.Bind = ssu2Bind
				c.VQUIC.MaxSessions = cmp.Or(c.VQUIC.MaxSessions, 256)
				c.VQUIC.IdleTimeout = cmp.Or(c.VQUIC.IdleTimeout, 10*time.Minute)
			}
		}
	}
}

// WithAdvertisedAddress sets the TCP (NTCP2, and VTLS when enabled on a shared
// port) and UDP (SSU2, and VQUIC when enabled on a shared port) advertised
// addresses for this network.
func WithAdvertisedAddress(ntcp2Advertised, ssu2Advertised netip.AddrPort) NetworkOption {
	return func(c *NetworkConfig) {
		if ntcp2Advertised.IsValid() {
			c.NTCP2.Advertised = ntcp2Advertised
			if c.SharePort && c.VTLS.Enabled {
				c.VTLS.Advertised = ntcp2Advertised
			}
		}
		if ssu2Advertised.IsValid() {
			c.SSU2.Advertised = ssu2Advertised
			if c.SharePort && c.VQUIC.Enabled {
				c.VQUIC.Advertised = ssu2Advertised
			}
		}
	}
}

// WithSharedPort enables single-port transport multiplexing (VTLS + NTCP2 on
// one TCP port, VQUIC + SSU2 on one UDP port) for this network context.
func WithSharedPort() NetworkOption {
	return func(c *NetworkConfig) { c.SharePort = true }
}

// WithReseedURLs configures the standard reseed URLs. Passing nil or an empty
// slice clears both standard and priority reseed URLs for offline or statically
// seeded networks.
func WithReseedURLs(urls []string) NetworkOption {
	return func(c *NetworkConfig) {
		if len(urls) == 0 {
			c.Bootstrap.ReseedURLs = nil
			c.Bootstrap.PriorityReseedURLs = nil
			return
		}
		c.Bootstrap.ReseedURLs = append([]string(nil), urls...)
	}
}

// WithDisableReseed disables HTTP SU3 reseeding on this network context,
// clearing both standard and priority reseed endpoints while preserving any
// literal RouterInfo seeds configured via WithBootstrapRouterInfos.
func WithDisableReseed() NetworkOption {
	return func(c *NetworkConfig) {
		c.Bootstrap.PriorityReseedURLs = nil
		c.Bootstrap.PriorityReseedTimeout = 0
		c.Bootstrap.ReseedURLs = nil
		c.Bootstrap.ReseedTimeout = 0
	}
}

// WithPriorityReseedURLs configures high-priority reseed URLs.
func WithPriorityReseedURLs(urls []string) NetworkOption {
	return func(c *NetworkConfig) { c.Bootstrap.PriorityReseedURLs = append([]string(nil), urls...) }
}

// WithTrustedReseedCerts appends PEM or DER X.509 certificates trusted for SU3
// reseed verification in this network context.
func WithTrustedReseedCerts(certs ...[]byte) NetworkOption {
	return func(c *NetworkConfig) {
		for _, cert := range certs {
			c.Bootstrap.TrustedCerts = append(c.Bootstrap.TrustedCerts, append([]byte(nil), cert...))
		}
	}
}

// WithBootstrap sets the complete bootstrap configuration.
func WithBootstrap(b BootstrapConfig) NetworkOption {
	return func(c *NetworkConfig) { c.Bootstrap = b }
}

// WithBootstrapRouterInfos seeds the context's NetDB with literal signed
// RouterInfos representing the static membership of a dedicated network.
func WithBootstrapRouterInfos(infos ...[]byte) NetworkOption {
	return func(c *NetworkConfig) {
		for _, info := range infos {
			c.Bootstrap.RouterInfos = append(c.Bootstrap.RouterInfos, append([]byte(nil), info...))
		}
	}
}

// WithPeerSeeds is a convenience alias for WithBootstrapRouterInfos.
func WithPeerSeeds(infos ...[]byte) NetworkOption {
	return WithBootstrapRouterInfos(infos...)
}

// WithExploratoryPool configures the exploratory tunnel pool for NetDB routing.
func WithExploratoryPool(pool TunnelPoolConfig) NetworkOption {
	return func(c *NetworkConfig) { c.Exploratory = pool }
}

// WithNetDBConfig overrides NetDB routing and admission parameters.
func WithNetDBConfig(cfg NetDBConfig) NetworkOption {
	return func(c *NetworkConfig) { c.NetDB = cfg }
}

// WithBucketSubnetQuota sets the per-subnet NetDB bucket admission cap. Zero
// disables subnet quota enforcement (mirroring WithIPRestriction(0)).
func WithBucketSubnetQuota(quota int) NetworkOption {
	return func(c *NetworkConfig) {
		if quota == 0 {
			c.NetDB.BucketSubnetQuota = 0
			c.NetDB.DisableBucketSubnetQuota = true
			return
		}
		c.NetDB.BucketSubnetQuota = quota
		c.NetDB.DisableBucketSubnetQuota = false
	}
}

// WithTunnelTiming overrides tunnel maintenance and health probe intervals.
func WithTunnelTiming(maintenanceInterval, probeTimeout time.Duration, failureThreshold int) NetworkOption {
	return func(c *NetworkConfig) {
		c.TunnelPolicy.MaintenanceInterval = maintenanceInterval
		c.TunnelPolicy.ProbeTimeout = probeTimeout
		c.TunnelPolicy.ProbeFailureThreshold = failureThreshold
	}
}

// WithIPRestriction configures tunnel hop IP diversity (0 disables restriction,
// 1..4 enforces distinct IPv4 /8../32 and IPv6 /16../64 prefixes).
func WithIPRestriction(mode int) NetworkOption {
	return func(c *NetworkConfig) {
		if mode == 0 {
			c.TunnelPolicy.IPRestriction = 0
			c.TunnelPolicy.DisableIPRestriction = true
			return
		}
		c.TunnelPolicy.IPRestriction = mode
		c.TunnelPolicy.DisableIPRestriction = false
	}
}

// WithAllowZeroHopOnPublic explicitly permits zero-hop tunnels on the public
// I2P profile (netId=2), overriding the default safety guard.
func WithAllowZeroHopOnPublic() NetworkOption {
	return func(c *NetworkConfig) { c.TunnelPolicy.AllowZeroHopOnPublic = true }
}

// WithTransportNTCP2 configures the NTCP2 transport.
func WithTransportNTCP2(cfg TransportConfig) NetworkOption {
	return func(c *NetworkConfig) { c.NTCP2 = cfg }
}

// WithTransportSSU2 configures the SSU2 transport.
func WithTransportSSU2(cfg TransportConfig) NetworkOption {
	return func(c *NetworkConfig) { c.SSU2 = cfg }
}

// WithDisableNTCP2 disables NTCP2 on this network context (for example when
// running a dedicated network strictly over VTLS or VQUIC).
func WithDisableNTCP2() NetworkOption {
	return func(c *NetworkConfig) { c.NTCP2 = TransportConfig{} }
}

// WithDisableSSU2 disables SSU2 on this network context.
func WithDisableSSU2() NetworkOption {
	return func(c *NetworkConfig) { c.SSU2 = TransportConfig{} }
}

// WithVTLS configures the dedicated-network VTLS (TCP TLS 1.3) transport.
// Zero MaxSessions/IdleTimeout/Bind fields receive sensible defaults when Enabled.
func WithVTLS(cfg VeilTransportConfig) NetworkOption {
	return func(c *NetworkConfig) {
		if cfg.Enabled {
			cfg.MaxSessions = cmp.Or(cfg.MaxSessions, 256)
			cfg.IdleTimeout = cmp.Or(cfg.IdleTimeout, 10*time.Minute)
			if !cfg.OutboundOnly && !cfg.Bind.IsValid() {
				cfg.Bind = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
			}
		}
		c.VTLS = cfg
	}
}

// WithVQUIC configures the dedicated-network VQUIC (UDP QUIC v1) transport.
// Zero MaxSessions/IdleTimeout/Bind fields receive sensible defaults when Enabled.
func WithVQUIC(cfg VeilTransportConfig) NetworkOption {
	return func(c *NetworkConfig) {
		if cfg.Enabled {
			cfg.MaxSessions = cmp.Or(cfg.MaxSessions, 256)
			cfg.IdleTimeout = cmp.Or(cfg.IdleTimeout, 10*time.Minute)
			if !cfg.OutboundOnly && !cfg.Bind.IsValid() {
				cfg.Bind = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
			}
		}
		c.VQUIC = cfg
	}
}

// DefaultI2PNetwork returns the official I2P network entry: netId 2, NTCP2 and
// SSU2 enabled, standard reseed endpoints, a warm exploratory pool, and
// ParticipationWarm.
func DefaultI2PNetwork() NetworkConfig {
	defaults := DefaultRouterConfig()
	return NetworkConfig{
		Name:          networkNativeName,
		NetworkID:     NetworkIDPublicI2P,
		Profile:       NetworkProfilePublic,
		NTCP2:         defaults.NTCP2,
		SSU2:          defaults.SSU2,
		Bootstrap:     defaults.Bootstrap,
		Exploratory:   defaults.Exploratory,
		Participation: ParticipationWarm,
	}
}

// DefaultIVNPNetwork returns the official IVNP dedicated overlay network entry:
// netId 105 (NetworkIDIVNP), handle "ivnp_net", Profile NetworkProfileDedicated,
// VQUIC + VTLS + NTCP2 + SSU2 all enabled with deterministic SNI class auto-pinning
// and single-port transport multiplexing enabled by default.
func DefaultIVNPNetwork(opts ...NetworkOption) NetworkConfig {
	defaults := DefaultRouterConfig()
	direction := TunnelDirectionConfig{Hops: 1, Count: 2}
	veilBase := VeilTransportConfig{TransportConfig: defaults.NTCP2}
	cfg := NetworkConfig{
		Name:      NetworkNameIVNP,
		NetworkID: NetworkIDIVNP,
		Profile:   NetworkProfileDedicated,
		NTCP2:     defaults.NTCP2,
		SSU2:      defaults.SSU2,
		VTLS:      veilBase,
		VQUIC:     veilBase,
		SharePort: true,
		Bootstrap: BootstrapConfig{
			PriorityReseedURLs:    []string{OfficialIVNPReseedURL},
			PriorityReseedTimeout: 2 * time.Second,
			ReseedURLs:            []string{OfficialIVNPReseedURL},
			ReseedTimeout:         defaults.Bootstrap.ReseedTimeout,
		},
		Exploratory:   TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second},
		Participation: ParticipationContributor,
		Bandwidth:     BandwidthLimit{Unlimited: true},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// DefaultIVNPRouterConfig returns the official dual-homed IVNP router preset:
// it runs both ivnp_net (netId 105 with VQUIC + VTLS + NTCP2 + SSU2) and public
// i2p (netId 2 with NTCP2 + SSU2 only, zero VTLS/VQUIC metadata leakage) over
// ONE shared TCP port and ONE shared UDP port (SharedPorts: true). Pair with
// IVNPDestinationConfig() to bind a single .b32.i2p address across both networks
// and dial with Happy Eyeballs via dest.DialContext(ctx, "ivnp", addr).
func DefaultIVNPRouterConfig(opts ...NetworkOption) RouterConfig {
	ivnpNet := DefaultIVNPNetwork(opts...)
	i2pNet := DefaultI2PNetwork()
	i2pNet.SharePort = ivnpNet.SharePort

	if ivnpNet.NTCP2.OutboundOnly && (!ivnpNet.VTLS.Enabled || ivnpNet.VTLS.OutboundOnly) {
		i2pNet.NTCP2.OutboundOnly = true
		i2pNet.NTCP2.Bind = netip.AddrPort{}
		i2pNet.NTCP2.Advertised = netip.AddrPort{}
		i2pNet.NTCP2.Keepalive = cmp.Or(i2pNet.NTCP2.Keepalive, 45*time.Second)
	} else {
		tcpBind := ivnpNet.NTCP2.Bind
		if !tcpBind.IsValid() && ivnpNet.VTLS.Enabled {
			tcpBind = ivnpNet.VTLS.Bind
		}
		if tcpBind.IsValid() {
			i2pNet.NTCP2.Bind = tcpBind
		}
		tcpAdv := ivnpNet.NTCP2.Advertised
		if !tcpAdv.IsValid() && ivnpNet.VTLS.Enabled {
			tcpAdv = ivnpNet.VTLS.Advertised
		}
		if tcpAdv.IsValid() && tcpAdv.Addr().IsGlobalUnicast() {
			i2pNet.NTCP2.Advertised = tcpAdv
		}
	}

	if ivnpNet.SSU2.OutboundOnly && (!ivnpNet.VQUIC.Enabled || ivnpNet.VQUIC.OutboundOnly) {
		i2pNet.SSU2.OutboundOnly = true
		i2pNet.SSU2.Bind = netip.AddrPort{}
		i2pNet.SSU2.Advertised = netip.AddrPort{}
		i2pNet.SSU2.Keepalive = cmp.Or(i2pNet.SSU2.Keepalive, 22*time.Second)
	} else {
		udpBind := ivnpNet.SSU2.Bind
		if !udpBind.IsValid() && ivnpNet.VQUIC.Enabled {
			udpBind = ivnpNet.VQUIC.Bind
		}
		if udpBind.IsValid() {
			i2pNet.SSU2.Bind = udpBind
		}
		udpAdv := ivnpNet.SSU2.Advertised
		if !udpAdv.IsValid() && ivnpNet.VQUIC.Enabled {
			udpAdv = ivnpNet.VQUIC.Advertised
		}
		if udpAdv.IsValid() && udpAdv.Addr().IsGlobalUnicast() {
			i2pNet.SSU2.Advertised = udpAdv
		}
	}

	return RouterConfig{
		DefaultNetwork: NetworkNameIVNP,
		SharedPorts:    true,
		Networks:       []NetworkConfig{ivnpNet, i2pNet},
		Limits:         RouterLimits{MaxDestinations: 64, PacketQueueBytes: 64 << 20, MaxPendingPacketWrites: 64},
	}
}

// NewNetwork builds a dedicated-network entry: the same I2P context shape with
// a different netId. NTCP2 and SSU2 come enabled by default; the caller
// supplies bootstrap seeds (WithBootstrapRouterInfos or WithReseedURLs) unless
// the network is expected to learn peers exclusively through other means.
func NewNetwork(name string, netID uint32, opts ...NetworkOption) NetworkConfig {
	defaults := DefaultRouterConfig()
	cfg := NetworkConfig{
		Name:          name,
		NetworkID:     netID,
		Profile:       NetworkProfilePublic,
		NTCP2:         defaults.NTCP2,
		SSU2:          defaults.SSU2,
		Exploratory:   defaults.Exploratory,
		Participation: ParticipationWarm,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// NewDedicatedNetwork builds a dedicated-network entry tuned for dedicated
// overlay networks (2 to 20+ nodes): 1-hop exploratory tunnels, floodfill and
// transit participation enabled, relaxed NetDB readiness, and faster probe
// recovery.
func NewDedicatedNetwork(name string, netID uint32, opts ...NetworkOption) NetworkConfig {
	defaults := DefaultRouterConfig()
	direction := TunnelDirectionConfig{Hops: 1, Count: 2}
	cfg := NetworkConfig{
		Name:          name,
		NetworkID:     netID,
		Profile:       NetworkProfileDedicated,
		NTCP2:         defaults.NTCP2,
		SSU2:          defaults.SSU2,
		Exploratory:   TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second},
		Participation: ParticipationContributor,
		Bandwidth:     BandwidthLimit{Unlimited: true},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// NewDirectNetwork builds a dedicated-network entry tuned for low-latency
// direct meshes: subnet bucket quotas and hop IP restrictions disabled, 0-hop
// exploratory tunnels, floodfill and transit participation enabled, and fast
// maintenance and health probes.
func NewDirectNetwork(name string, netID uint32, opts ...NetworkOption) NetworkConfig {
	defaults := DefaultRouterConfig()
	direction := TunnelDirectionConfig{ZeroHop: true, Count: 2}
	cfg := NetworkConfig{
		Name:          name,
		NetworkID:     netID,
		Profile:       NetworkProfileDirect,
		NTCP2:         defaults.NTCP2,
		SSU2:          defaults.SSU2,
		Exploratory:   TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second},
		Participation: ParticipationContributor,
		Bandwidth:     BandwidthLimit{Unlimited: true},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// NewClientNetwork builds an outbound-only end-user client network entry:
// zero listening TCP/UDP ports (NTCP2 dial-only + connected-UDP SSU2),
// ParticipationClient (no transit, no floodfill, no RouterInfo floodfill
// publication), asymmetric 0-hop outbound / 1-hop inbound exploratory tunnels,
// and NAT-preserving transport keepalives.
func NewClientNetwork(name string, netID uint32, opts ...NetworkOption) NetworkConfig {
	cfg := NetworkConfig{
		Name:      name,
		NetworkID: netID,
		Profile:   NetworkProfileClient,
		NTCP2: TransportConfig{
			Enabled:      true,
			OutboundOnly: true,
			MaxSessions:  16,
			IdleTimeout:  10 * time.Minute,
			Keepalive:    45 * time.Second,
		},
		SSU2: TransportConfig{
			Enabled:      true,
			OutboundOnly: true,
			MaxSessions:  16,
			IdleTimeout:  10 * time.Minute,
			Keepalive:    22 * time.Second,
		},
		Exploratory: TunnelPoolConfig{
			Inbound:     TunnelDirectionConfig{Hops: 1, Count: 1},
			Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
			RenewBefore: 180 * time.Second,
		},
		Participation: ParticipationClient,
		Bandwidth:     BandwidthLimit{Unlimited: true},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// NewRouterConfig constructs a RouterConfig backed by the supplied network
// contexts without populating legacy single-network fields. Calling
// NewRouterConfig with no entries defaults to DefaultI2PNetwork().
func NewRouterConfig(entries ...NetworkConfig) RouterConfig {
	if len(entries) == 0 {
		entries = []NetworkConfig{DefaultI2PNetwork()}
	}
	return RouterConfig{
		Networks: append([]NetworkConfig(nil), entries...),
		Limits:   RouterLimits{MaxDestinations: 64, PacketQueueBytes: 64 << 20, MaxPendingPacketWrites: 64},
	}
}

// SetNetworks selects the multi-network form, clearing the legacy
// single-network fields so they cannot conflict with Networks.
func (c *RouterConfig) SetNetworks(entries ...NetworkConfig) {
	c.NetworkID = 0
	c.NTCP2 = TransportConfig{}
	c.SSU2 = TransportConfig{}
	c.Bootstrap = BootstrapConfig{}
	c.Exploratory = TunnelPoolConfig{}
	c.Networks = append([]NetworkConfig(nil), entries...)
}

// networkPlan validates the configured networks and resolves which entry
// serves unqualified dials. Networks empty is the legacy path: the top-level
// fields are the single "i2p" entry.
func networkPlan(cfg RouterConfig) ([]NetworkConfig, string, error) {
	networks := cfg.Networks
	if len(networks) == 0 {
		networks = []NetworkConfig{{
			Name: networkNativeName, NetworkID: cfg.NetworkID,
			Profile: NetworkProfilePublic,
			NTCP2:   cfg.NTCP2, SSU2: cfg.SSU2, Bootstrap: cfg.Bootstrap,
			Exploratory: cfg.Exploratory,
		}}
	} else if legacyNetworkSet(cfg) {
		return nil, "", &ConfigError{Field: "Networks", Err: errLegacyNetworkFields}
	}
	names := make(map[string]struct{}, len(networks))
	netIDs := make(map[uint32]struct{}, len(networks))
	for i := range networks {
		field := "Networks[" + strconv.Itoa(i) + "]"
		if !validNetworkName(networks[i].Name) {
			return nil, "", invalidConfig(field + ".Name")
		}
		if _, dup := names[networks[i].Name]; dup {
			return nil, "", invalidConfig(field + ".Name")
		}
		names[networks[i].Name] = struct{}{}
		if networks[i].NetworkID == 0 || networks[i].NetworkID > 255 {
			return nil, "", invalidConfig(field + ".NetworkID")
		}
		if _, dup := netIDs[networks[i].NetworkID]; dup {
			return nil, "", invalidConfig(field + ".NetworkID")
		}
		netIDs[networks[i].NetworkID] = struct{}{}
		switch networks[i].Profile {
		case "", NetworkProfilePublic, NetworkProfileDedicated, NetworkProfileDirect, NetworkProfileClient:
		default:
			return nil, "", invalidConfig(field + ".Profile")
		}
		if !networks[i].NTCP2.Enabled && !networks[i].SSU2.Enabled && !networks[i].VTLS.Enabled && !networks[i].VQUIC.Enabled {
			return nil, "", invalidConfig(field + ".NTCP2.Enabled")
		}
		resolvedProfile := cmp.Or(networks[i].Profile, NetworkProfilePublic)
		isPublic := resolvedProfile == NetworkProfilePublic || networks[i].NetworkID == NetworkIDPublicI2P
		if err := validateTransport(field+".NTCP2", networks[i].NTCP2, networks[i].Profile); err != nil {
			return nil, "", err
		}
		if err := validateTransport(field+".SSU2", networks[i].SSU2, networks[i].Profile); err != nil {
			return nil, "", err
		}
		if err := validateVeilTransport(field+".VTLS", networks[i].VTLS, networks[i].Profile, isPublic); err != nil {
			return nil, "", err
		}
		if err := validateVeilTransport(field+".VQUIC", networks[i].VQUIC, networks[i].Profile, isPublic); err != nil {
			return nil, "", err
		}
		if networks[i].Exploratory.Path != (PathPolicy{}) {
			return nil, "", invalidConfig(field + ".Exploratory.Path")
		}
		if err := validateTunnelPool(field+".Exploratory", networks[i].Exploratory); err != nil {
			return nil, "", err
		}
		usesZeroHop := networks[i].Exploratory.Inbound.ZeroHop || networks[i].Exploratory.Outbound.ZeroHop
		if isPublic && !networks[i].TunnelPolicy.AllowZeroHopOnPublic && usesZeroHop {
			return nil, "", invalidConfig(field + ".Exploratory")
		}
		if err := validateNetDBConfig(field+".NetDB", networks[i].NetDB); err != nil {
			return nil, "", err
		}
		if err := validateTunnelPolicyConfig(field+".TunnelPolicy", networks[i].TunnelPolicy); err != nil {
			return nil, "", err
		}
		if networks[i].Participation > ParticipationLight {
			return nil, "", invalidConfig(field + ".Participation")
		}
		if networks[i].TransitLimits.MaxTunnels < 0 || networks[i].TransitLimits.MaxTunnels > 65_536 {
			return nil, "", invalidConfig(field + ".TransitLimits.MaxTunnels")
		}
		if networks[i].TransitLimits.MaxBandwidthBytesS < 0 || networks[i].TransitLimits.MaxBandwidthBytesS > 1<<30 {
			return nil, "", invalidConfig(field + ".TransitLimits.MaxBandwidthBytesS")
		}
		if err := validateBandwidthLimit(field+".Bandwidth", networks[i].Bandwidth); err != nil {
			return nil, "", err
		}
		if err := validateBootstrap(field+".Bootstrap", networks[i].Bootstrap, networks[i].NetworkID); err != nil {
			return nil, "", err
		}
	}
	def, err := resolveDefaultNetwork(cfg, networks)
	if err != nil {
		return nil, "", err
	}
	return networks, def, nil
}

func durationOutOfRange(value, minValue, maxValue time.Duration) bool {
	if value == 0 {
		return false
	}
	return value < minValue || value > maxValue
}

func validateNetDBConfig(field string, cfg NetDBConfig) error {
	if cfg.BucketSubnetQuota < 0 || cfg.BucketSubnetQuota > 64 {
		return invalidConfig(field + ".BucketSubnetQuota")
	}
	if cfg.DisableBucketSubnetQuota && cfg.BucketSubnetQuota != 0 {
		return invalidConfig(field + ".BucketSubnetQuota")
	}
	if cfg.MinRouters < 0 || cfg.MinRouters > 1000 {
		return invalidConfig(field + ".MinRouters")
	}
	if cfg.RouterInfoFloodfillK < 0 || cfg.RouterInfoFloodfillK > 16 {
		return invalidConfig(field + ".RouterInfoFloodfillK")
	}
	if cfg.LeaseSetFloodfillK < 0 || cfg.LeaseSetFloodfillK > 16 {
		return invalidConfig(field + ".LeaseSetFloodfillK")
	}
	if durationOutOfRange(cfg.ExplorationBootstrapDelay, 100*time.Millisecond, 10*time.Minute) {
		return invalidConfig(field + ".ExplorationBootstrapDelay")
	}
	if durationOutOfRange(cfg.ExplorationSteadyDelay, time.Second, time.Hour) {
		return invalidConfig(field + ".ExplorationSteadyDelay")
	}
	return nil
}

func validateTunnelPolicyConfig(field string, cfg TunnelPolicyConfig) error {
	if cfg.IPRestriction < 0 || cfg.IPRestriction > 4 {
		return invalidConfig(field + ".IPRestriction")
	}
	if cfg.DisableIPRestriction && cfg.IPRestriction != 0 {
		return invalidConfig(field + ".IPRestriction")
	}
	if durationOutOfRange(cfg.MaintenanceInterval, 100*time.Millisecond, 10*time.Minute) {
		return invalidConfig(field + ".MaintenanceInterval")
	}
	if durationOutOfRange(cfg.ProbeTimeout, 500*time.Millisecond, 2*time.Minute) {
		return invalidConfig(field + ".ProbeTimeout")
	}
	if cfg.ProbeFailureThreshold < 0 || cfg.ProbeFailureThreshold > 16 {
		return invalidConfig(field + ".ProbeFailureThreshold")
	}
	return nil
}

func validateBandwidthLimit(field string, limit BandwidthLimit) error {
	if limit.Unlimited {
		if limit.RateBytesPerSecond != 0 || limit.BurstBytes != 0 {
			return invalidConfig(field)
		}
		return nil
	}
	if limit.RateBytesPerSecond == 0 && limit.BurstBytes == 0 {
		return nil
	}
	if limit.RateBytesPerSecond < 1<<10 || limit.RateBytesPerSecond > 1<<30 {
		return invalidConfig(field + ".RateBytesPerSecond")
	}
	if limit.BurstBytes != 0 && (limit.BurstBytes < 1<<10 || limit.BurstBytes > 1<<30) {
		return invalidConfig(field + ".BurstBytes")
	}
	return nil
}

// validNetworkName accepts ASCII alphanumerics and underscore so a name never
// collides with the "-stream"/"-datagramN" protocol suffix grammar.
func validNetworkName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		alpha := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		digit := r >= '0' && r <= '9'
		if !alpha && !digit && r != '_' {
			return false
		}
	}
	return true
}

// legacyNetworkSet reports whether any legacy single-network field carries a
// value; combined with Networks it is always an error rather than a merge.
func legacyNetworkSet(cfg RouterConfig) bool {
	return cfg.NetworkID != 0 || cfg.NTCP2 != (TransportConfig{}) || cfg.SSU2 != (TransportConfig{}) ||
		!bootstrapEmpty(cfg.Bootstrap) || cfg.Exploratory != (TunnelPoolConfig{})
}

// bootstrapEmpty reports whether a bootstrap section carries no values;
// RouterInfos makes the struct incomparable so the check is explicit.
func bootstrapEmpty(b BootstrapConfig) bool {
	return len(b.ReseedURLs) == 0 && len(b.PriorityReseedURLs) == 0 && len(b.RouterInfos) == 0 &&
		len(b.TrustedCerts) == 0 && b.ReseedTimeout == 0 && b.PriorityReseedTimeout == 0
}

// resolveDefaultNetwork determines which network handles generic "tcp", "udp",
// and unqualified operations: the configured DefaultNetwork when set, the
// netId=2 entry when present, and the first entry otherwise.
func resolveDefaultNetwork(cfg RouterConfig, networks []NetworkConfig) (string, error) {
	if cfg.DefaultNetwork != "" {
		for _, nc := range networks {
			if nc.Name == cfg.DefaultNetwork {
				return nc.Name, nil
			}
		}
		return "", &ConfigError{Field: "DefaultNetwork", Err: ErrInvalidConfig}
	}
	for _, nc := range networks {
		if nc.NetworkID == NetworkIDPublicI2P {
			return nc.Name, nil
		}
	}
	return networks[0].Name, nil
}

// validateBootstrap checks one context's reseed configuration; reseed URLs
// must carry the context's netId so a dedicated network cannot be seeded from
// an incompatible directory.
func validateBootstrap(field string, b BootstrapConfig, netID uint32) error {
	if b.ReseedTimeout < 0 || (len(b.ReseedURLs) > 0 && b.ReseedTimeout == 0) {
		return invalidConfig(field + ".ReseedTimeout")
	}
	if b.PriorityReseedTimeout < 0 || (len(b.PriorityReseedURLs) > 0 && b.PriorityReseedTimeout == 0) {
		return invalidConfig(field + ".PriorityReseedTimeout")
	}
	if len(b.ReseedURLs) > 32 {
		return invalidConfig(field + ".ReseedURLs")
	}
	if len(b.PriorityReseedURLs) > 32 {
		return invalidConfig(field + ".PriorityReseedURLs")
	}
	if len(b.TrustedCerts) > 16 {
		return invalidConfig(field + ".TrustedCerts")
	}
	now := time.Now()
	for i, cert := range b.TrustedCerts {
		if _, _, err := controlplane.ReseedParseSU3SignerCertificate(cert, now); err != nil {
			return invalidConfig(field + ".TrustedCerts[" + strconv.Itoa(i) + "]")
		}
	}
	requiredQuery := "netid=" + strconv.FormatUint(uint64(netID), 10)
	if err := validateReseedURLs(field+".ReseedURLs", b.ReseedURLs, requiredQuery); err != nil {
		return err
	}
	return validateReseedURLs(field+".PriorityReseedURLs", b.PriorityReseedURLs, requiredQuery)
}

// validateReseedURLs checks one reseed URL slice, reporting failures against
// the slice's own field name and index.
func validateReseedURLs(field string, urls []string, requiredQuery string) error {
	for i, text := range urls {
		u, err := url.Parse(text)
		if err != nil {
			return invalidConfig(field + "[" + strconv.Itoa(i) + "]")
		}
		validEndpoint := len(text) <= 512 && u.Scheme == "https" && u.Hostname() != ""
		forbiddenParts := u.User != nil || u.Fragment != "" || u.ForceQuery
		if !validEndpoint || forbiddenParts || u.RawQuery != requiredQuery {
			return invalidConfig(field + "[" + strconv.Itoa(i) + "]")
		}
	}
	return nil
}

// networkSpecs lowers the validated network entries to per-context specs. Each
// context gets its own operating configuration (including an isolated state
// directory under the persistence root named after the network) and its own
// controller options so tests can inject transports per context.
func networkSpecs(cfg RouterConfig) ([]node.NetworkSpec, string, error) {
	networks, def, err := networkPlan(cfg)
	if err != nil {
		return nil, "", err
	}
	if cfg.Limits.MaxDestinations < 1 {
		return nil, "", invalidConfig("Limits.MaxDestinations")
	}
	if cfg.Limits.PacketQueueBytes <= 0 {
		return nil, "", invalidConfig("Limits.PacketQueueBytes")
	}
	if cfg.Limits.MaxPendingPacketWrites <= 0 {
		return nil, "", invalidConfig("Limits.MaxPendingPacketWrites")
	}
	var baseDir string
	if cfg.Persistence != nil {
		if cfg.Persistence.Directory == "" || strings.IndexByte(cfg.Persistence.Directory, 0) >= 0 {
			return nil, "", invalidConfig("Persistence.Directory")
		}
		baseDir, err = filepath.Abs(cfg.Persistence.Directory)
		if err != nil {
			return nil, "", &ConfigError{Field: "Persistence.Directory", Err: err}
		}
	}
	multi := len(cfg.Networks) != 0
	specs := make([]node.NetworkSpec, 0, len(networks))
	for i := range networks {
		nc := networks[i]
		profile := cmp.Or(nc.Profile, NetworkProfilePublic)
		operating := state.ConfigurationDefaultOperatingForProfile(profile)
		operating.DataDir, operating.StateDir, operating.StatePath, operating.KeyPath = "", "", "", ""
		var options controlplane.ControllerOptions
		if cfg.Persistence != nil {
			directory := baseDir
			if multi {
				directory = filepath.Join(baseDir, nc.Name)
			}
			operating.DataDir, operating.StateDir = directory, directory
			operating.StatePath, operating.KeyPath = filepath.Join(directory, "router.state"), filepath.Join(directory, "router.keys")
			if cfg.Persistence.TempDir != "" {
				if strings.IndexByte(cfg.Persistence.TempDir, 0) >= 0 {
					return nil, "", invalidConfig("Persistence.TempDir")
				}
				tempDir, err := filepath.Abs(cfg.Persistence.TempDir)
				if err != nil {
					return nil, "", &ConfigError{Field: "Persistence.TempDir", Err: err}
				}
				operating.TempDir = tempDir
			}
			taintedCopy := !cfg.Persistence.DisableTaintedCopy || cfg.Persistence.TaintedCopy
			operating.State.TaintedCopy = taintedCopy
			options.TaintedCopy = cfg.Persistence.TaintedCopy
			promoteToMaster := true
			if cfg.Persistence.PromoteToMaster != nil {
				promoteToMaster = *cfg.Persistence.PromoteToMaster
			}
			operating.State.PromoteToMaster = promoteToMaster
			options.PromoteToMaster = &promoteToMaster
			lockRetry := cfg.Persistence.LockRetryInterval
			if lockRetry <= 0 {
				lockRetry = 15 * time.Second
			}
			operating.State.LockRetryInterval = lockRetry
			options.LockRetryInterval = lockRetry
		}
		operating.Network = state.ConfigurationNetwork{ID: nc.NetworkID, Profile: profile}
		for _, transport := range []TransportConfig{nc.NTCP2, nc.SSU2, nc.VTLS.TransportConfig, nc.VQUIC.TransportConfig} {
			if transport.Enabled && transport.Bind.IsValid() {
				operating.Network.IPv4 = operating.Network.IPv4 || transport.Bind.Addr().Is4()
				operating.Network.IPv6 = operating.Network.IPv6 || transport.Bind.Addr().Is6()
			}
		}
		if !operating.Network.IPv4 && !operating.Network.IPv6 {
			operating.Network.IPv4 = true
		}
		operating.NTCP2, operating.SSU2 = runtimeTransport(nc.NTCP2), runtimeTransport(nc.SSU2)
		operating.VTLS, operating.VQUIC = runtimeVeilTransport(nc.VTLS), runtimeVeilTransport(nc.VQUIC)
		if cfg.SharedPorts || nc.SharePort {
			tcpGroup := "tcp-shared"
			udpGroup := "udp-shared"
			if !cfg.SharedPorts {
				tcpGroup = nc.Name + ":tcp-shared"
				udpGroup = nc.Name + ":udp-shared"
			}
			for _, t := range []*state.ConfigurationTransport{&operating.NTCP2, &operating.VTLS} {
				if t.Enabled && !t.OutboundOnly {
					t.SharePort = true
					t.ShareGroup = tcpGroup
				}
			}
			for _, t := range []*state.ConfigurationTransport{&operating.SSU2, &operating.VQUIC} {
				if t.Enabled && !t.OutboundOnly {
					t.SharePort = true
					t.ShareGroup = udpGroup
				}
			}
		}
		operating.Reseed.Enabled = len(nc.Bootstrap.ReseedURLs) != 0 || len(nc.Bootstrap.PriorityReseedURLs) != 0
		operating.Reseed.PriorityEndpoints = append([]string(nil), nc.Bootstrap.PriorityReseedURLs...)
		operating.Reseed.PriorityTimeout = nc.Bootstrap.PriorityReseedTimeout
		operating.Reseed.Endpoints = append([]string(nil), nc.Bootstrap.ReseedURLs...)
		operating.Reseed.Timeout = nc.Bootstrap.ReseedTimeout
		operating.NetDB.BootstrapRouterInfoPaths = nil
		applyNetworkConfigOverrides(&operating, nc)
		operating.Control, operating.SOCKS5, operating.Metrics, operating.SAM = state.ConfigurationListener{}, state.ConfigurationListener{}, state.ConfigurationListener{}, state.ConfigurationListener{}
		operating.HTTPProxy = state.ConfigurationHTTPProxy{}
		operating.AddressBook = state.ConfigurationAddressBook{}
		operating.NAT.NATPMPEndpoint, operating.NAT.UPnPEndpoint = netip.AddrPort{}, ""
		operating.State.MaxDestinations = cfg.Limits.MaxDestinations
		defaultParticipation := ParticipationWarm
		if profile == NetworkProfileClient {
			defaultParticipation = ParticipationClient
		}
		participation := cmp.Or(nc.Participation, defaultParticipation)
		applyParticipationConfig(&operating.Router, participation, nc.TransitLimits)
		pool := nc.Exploratory
		operating.Tunnel.Hops = pool.Inbound.Hops
		operating.Tunnel.ZeroHop = pool.Inbound.ZeroHop
		operating.Tunnel.OutboundZeroHop = pool.Outbound.ZeroHop
		operating.Tunnel.AllowZeroHopOnPublic = nc.TunnelPolicy.AllowZeroHopOnPublic
		operating.Tunnel.ExploratoryInboundTarget = pool.Inbound.Count
		operating.Tunnel.ExploratoryOutboundTarget = pool.Outbound.Count
		operating.Tunnel.RenewBefore = pool.RenewBefore
		options.Embedded, options.Exploratory, options.Logger = true, &pool, cfg.Logger
		options.PeerAdmission = nc.AdmitPeer
		options.BootstrapRouterInfos = make([][]byte, len(nc.Bootstrap.RouterInfos))
		for j, raw := range nc.Bootstrap.RouterInfos {
			options.BootstrapRouterInfos[j] = append([]byte(nil), raw...)
		}
		if len(nc.Bootstrap.TrustedCerts) > 0 {
			options.ReseedTrustedCerts = make([][]byte, len(nc.Bootstrap.TrustedCerts))
			for j, raw := range nc.Bootstrap.TrustedCerts {
				options.ReseedTrustedCerts[j] = append([]byte(nil), raw...)
			}
		}
		specs = append(specs, node.NetworkSpec{Name: nc.Name, Operating: operating, Options: options})
	}
	return specs, def, nil
}

const (
	defaultLightMaxTransitTunnels         = 8
	defaultLightMaxTransitBandwidthBytesS = 128 << 10
)

func applyParticipationConfig(router *state.ConfigurationRouter, participation PublicParticipation, limits TransitLimits) {
	switch participation {
	case ParticipationClient:
		router.Transit = false
		router.Floodfill = false
		router.DisableRouterInfoPublish = true
		router.MaxTransitTunnels = 0
		router.MaxTransitBandwidthBytesPerSecond = 0
	case ParticipationOnDemand:
		router.Transit = false
		router.Floodfill = false
		router.DisableRouterInfoPublish = false
		router.MaxTransitTunnels = 0
		router.MaxTransitBandwidthBytesPerSecond = 0
	case ParticipationLight:
		router.Transit = true
		router.Floodfill = false
		router.DisableRouterInfoPublish = false
		router.MaxTransitTunnels = cmp.Or(limits.MaxTunnels, defaultLightMaxTransitTunnels)
		router.MaxTransitBandwidthBytesPerSecond = cmp.Or(limits.MaxBandwidthBytesS, defaultLightMaxTransitBandwidthBytesS)
	case ParticipationWarm:
		router.Transit = true
		router.Floodfill = false
		router.DisableRouterInfoPublish = false
		router.MaxTransitTunnels = limits.MaxTunnels
		router.MaxTransitBandwidthBytesPerSecond = limits.MaxBandwidthBytesS
	case ParticipationContributor:
		router.Transit = true
		router.Floodfill = true
		router.DisableRouterInfoPublish = false
		router.MaxTransitTunnels = limits.MaxTunnels
		router.MaxTransitBandwidthBytesPerSecond = limits.MaxBandwidthBytesS
	}
}

func applyNetworkConfigOverrides(operating *state.ConfigurationOperating, nc NetworkConfig) {
	if nc.NetDB.DisableBucketSubnetQuota {
		operating.NetDB.BucketSubnetQuota = 0
		operating.NetDB.DisableBucketSubnetQuota = true
		operating.Reseed.DisableBucketSubnetQuota = true
	} else if nc.NetDB.BucketSubnetQuota > 0 {
		operating.NetDB.BucketSubnetQuota = nc.NetDB.BucketSubnetQuota
		operating.NetDB.DisableBucketSubnetQuota = false
		operating.Reseed.DisableBucketSubnetQuota = false
	}
	if nc.NetDB.MinRouters > 0 {
		operating.NetDB.MinRouters = nc.NetDB.MinRouters
	}
	if nc.NetDB.RouterInfoFloodfillK > 0 {
		operating.NetDB.RouterInfoFloodfillK = nc.NetDB.RouterInfoFloodfillK
	}
	if nc.NetDB.LeaseSetFloodfillK > 0 {
		operating.NetDB.LeaseSetFloodfillK = nc.NetDB.LeaseSetFloodfillK
	}
	if nc.NetDB.ExplorationBootstrapDelay > 0 {
		operating.NetDB.ExplorationBootstrapDelay = nc.NetDB.ExplorationBootstrapDelay
	}
	if nc.NetDB.ExplorationSteadyDelay > 0 {
		operating.NetDB.ExplorationSteadyDelay = nc.NetDB.ExplorationSteadyDelay
	}
	if nc.TunnelPolicy.DisableIPRestriction {
		operating.Tunnel.IPRestriction = 0
		operating.Tunnel.DisableIPRestriction = true
	} else if nc.TunnelPolicy.IPRestriction > 0 {
		operating.Tunnel.IPRestriction = nc.TunnelPolicy.IPRestriction
		operating.Tunnel.DisableIPRestriction = false
	}
	if nc.TunnelPolicy.MaintenanceInterval > 0 {
		operating.Tunnel.MaintenanceInterval = nc.TunnelPolicy.MaintenanceInterval
	}
	if nc.TunnelPolicy.ProbeTimeout > 0 {
		operating.Tunnel.ProbeTimeout = nc.TunnelPolicy.ProbeTimeout
	}
	if nc.TunnelPolicy.ProbeFailureThreshold > 0 {
		operating.Tunnel.ProbeFailureThreshold = nc.TunnelPolicy.ProbeFailureThreshold
	}
	if nc.Bandwidth.Unlimited {
		operating.Tunnel.DisableBandwidthLimit = true
		operating.Tunnel.BandwidthRateBytesPerSecond = 0
		operating.Tunnel.BandwidthBurstBytes = 0
	} else if nc.Bandwidth.RateBytesPerSecond > 0 {
		operating.Tunnel.DisableBandwidthLimit = false
		operating.Tunnel.BandwidthRateBytesPerSecond = int(nc.Bandwidth.RateBytesPerSecond)
		burst := cmp.Or(nc.Bandwidth.BurstBytes, min(max(nc.Bandwidth.RateBytesPerSecond*2, uint64(1<<10)), uint64(1<<30)))
		operating.Tunnel.BandwidthBurstBytes = int(burst)
	}
}
