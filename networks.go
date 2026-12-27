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
	"syscall"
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

	// OfficialIVNPReseedURL is the primary default SU3 reseed endpoint for the
	// official IVNP dedicated overlay network (netId 105).
	OfficialIVNPReseedURL = "https://hotseed.gosuda.org/i2pseeds.su3?netid=105"
)

// OfficialIVNPReseedURLs returns a copy of the built-in SU3 reseed endpoints
// for ivnp_net (netId 105). Community reseed operators add verified endpoints
// in state/internal/configuration alongside their X.509 certificate under
// controlplane/internal/reseed/certs/.
func OfficialIVNPReseedURLs() []string {
	return state.ConfigurationDefaultIVNPReseedEndpoints()
}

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

// Participation selects how much a network context contributes to peers.
type Participation uint8

const (
	// ParticipationOnDemand runs client-only: the RouterInfo is published but
	// carries the 'H' (hidden) and forced 'K' bandwidth capabilities so peers
	// do not select the router for tunnel hops, and transit build requests are
	// rejected.
	ParticipationOnDemand Participation = iota + 1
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

// DialAdvanceMode controls when scheduled dial offset groups advance.
type DialAdvanceMode uint8

const (
	// DialAdvanceTimer waits each group's full After offset before launching it.
	DialAdvanceTimer DialAdvanceMode = iota
	// DialAdvanceFastFail wakes the next offset group immediately when all
	// earlier groups fail before the timer expires.
	DialAdvanceFastFail
)

// DialLeg schedules one bound network to start dialing after After elapses.
type DialLeg struct {
	Network string
	After   time.Duration
}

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
	// Legs specifies an explicit per-network start schedule. When non-empty,
	// Strategy must be zero (DialHappyEyeballs), FallbackDelay must be 0, and
	// Networks must be empty.
	Legs []DialLeg
	// Advance controls how offset groups in Legs advance. Only valid when Legs
	// is non-empty.
	Advance DialAdvanceMode
}

// SocketControlFunc matches net.Dialer.Control and net.ListenConfig.Control.
// Typical uses include Android android.net.Network.bindSocket(fd) and Linux
// SO_BINDTODEVICE. Applies to router transport sockets (listeners, peer dials,
// outbound-only UDP, and reseed HTTP dials); intentionally excludes loopback
// VTLS/VQUIC fallback dials (127.0.0.1) so mobile interface binding does not
// break local probes.
type SocketControlFunc func(network, address string, c syscall.RawConn) error

type socketControlToken struct {
	fn SocketControlFunc
}

// TransportKind identifies a local IVNP router transport listener protocol.
type TransportKind = dataplane.RouterTransportKind

const (
	TransportNTCP2 TransportKind = dataplane.RouterTransportNTCP2
	TransportSSU2  TransportKind = dataplane.RouterTransportSSU2
	TransportVTLS  TransportKind = dataplane.RouterTransportVTLS
	TransportVQUIC TransportKind = dataplane.RouterTransportVQUIC
)

// TransportAddr pairs a local TransportKind with its resolved or advertised endpoint.
type TransportAddr = dataplane.RouterTransportAddr

// NetworkChangeKind classifies an OS-level network topology or link event.
type NetworkChangeKind = node.NetworkChangeKind

const (
	// NetworkChangeTopology indicates an OS interface, IP, or route change;
	// prompts route re-evaluation and tunnel health refresh.
	NetworkChangeTopology NetworkChangeKind = node.NetworkChangeTopology
	// NetworkChangeDown indicates the specified Networks lost connectivity;
	// triggers immediate failover with bounded soft-suppression holdoff.
	NetworkChangeDown NetworkChangeKind = node.NetworkChangeDown
	// NetworkChangeUp indicates the specified Networks regained connectivity;
	// clears down suppression, warms standby slots, and re-evaluates policy.
	NetworkChangeUp NetworkChangeKind = node.NetworkChangeUp
)

// NetworkChangeEvent describes an OS network transition reported to a Router.
type NetworkChangeEvent struct {
	Kind NetworkChangeKind
	// Networks lists affected network names. Empty applies to all router
	// networks (rejected for NetworkChangeDown).
	Networks []string
	// ResetConnections closes stale transport sessions and connected UDP
	// sockets on affected networks while preserving active listeners.
	ResetConnections bool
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

// PeerAddressPolicy controls which peer IP ranges transports may dial or
// advertise for a network context.
type PeerAddressPolicy = state.ConfigurationPeerAddressPolicy

const (
	// PeerAddressPolicyDefault defers to the network profile (global unicast
	// only on NetworkProfilePublic or netId 2; LAN, VPC, and loopback permitted
	// on dedicated, direct, and client networks).
	PeerAddressPolicyDefault PeerAddressPolicy = state.ConfigurationPeerAddressPolicyDefault
	// PeerAddressPolicyPublicOnly restricts peer dials and advertised addresses
	// to global unicast IPs, defending against SSRF on internet-facing overlays.
	PeerAddressPolicyPublicOnly PeerAddressPolicy = state.ConfigurationPeerAddressPolicyPublicOnly
	// PeerAddressPolicyAny allows private, LAN, VPC, and loopback peer
	// addresses in addition to global unicast IPs.
	PeerAddressPolicyAny PeerAddressPolicy = state.ConfigurationPeerAddressPolicyAny
)

// PolicyOverride explicitly allows or denies a profile-defaulted network or
// tunnel capability. The zero value defers to the network profile's default.
type PolicyOverride = state.ConfigurationPolicyOverride

const (
	PolicyDefault PolicyOverride = state.ConfigurationPolicyDefault
	PolicyAllow   PolicyOverride = state.ConfigurationPolicyAllow
	PolicyDeny    PolicyOverride = state.ConfigurationPolicyDeny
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

// TunnelPolicyConfig overrides tunnel hop diversity, zero-hop policy, and
// health probe timing for a network context. Zero values preserve the defaults
// selected by NetworkConfig.Profile.
type TunnelPolicyConfig struct {
	IPRestriction         int
	DisableIPRestriction  bool
	ZeroHop               PolicyOverride
	MaintenanceInterval   time.Duration
	ProbeTimeout          time.Duration
	ProbeFailureThreshold int
}

// NetworkConfig describes one I2P protocol context: the transports, bootstrap,
// and tunnel policy serving one netId. Every entry has the same shape: the
// official I2P network is simply the netId=2 configuration produced by
// I2PNetwork, and a dedicated network differs only in field values (its own
// netId, its own listeners, and its own seed set), which yields an isolated
// NetDB rather than a different protocol.
type NetworkConfig struct {
	// Name is the local handle used in Dial/Listen network strings and
	// DestinationConfig.Networks. Names match [a-zA-Z0-9_]+ so the
	// "-stream"/"-datagram2" suffix grammar stays unambiguous.
	Name      string
	NetworkID uint32
	// Profile selects the baseline operating preset ("public", "dedicated",
	// "direct", or "client"). Empty defaults to NetworkProfilePublic.
	Profile NetworkProfile
	// PeerAddressPolicy overrides which peer IP ranges transports may dial and
	// advertise. Zero value defers to Profile/NetworkID defaults.
	PeerAddressPolicy PeerAddressPolicy
	// VeilPolicy overrides whether VTLS and VQUIC transports are permitted on
	// this context. Zero value forbids Veil on public/netId=2 and allows it on
	// dedicated, direct, and client networks.
	VeilPolicy PolicyOverride
	NTCP2      TransportConfig
	SSU2       TransportConfig
	VTLS       VeilTransportConfig
	VQUIC      VeilTransportConfig
	// SharePort multiplexes enabled TCP transports (VTLS + NTCP2) onto one OS
	// TCP port and enabled UDP transports (VQUIC + SSU2) onto one OS UDP port.
	SharePort bool
	// PortGroup shares one OS TCP port and one OS UDP port across all networks
	// carrying the same non-empty group name (mutually exclusive with
	// RouterConfig.SharedPorts).
	PortGroup string
	// AutoNAT enables automatic NAT-PMP and UPnP IGD port mapping and external
	// IP discovery for listening transports that do not specify an explicit
	// Advertised port. Disabled by default for embedded routers.
	AutoNAT bool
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
	Participation Participation
	// TransitLimits bounds concurrent transit tunnels and aggregate transit
	// bandwidth when transit routing is enabled.
	TransitLimits TransitLimits
	// Bandwidth overrides per-destination TX/RX byte shaping for destinations
	// created on this network context. Zero value inherits Profile defaults
	// (1 MiB/s on public netId 2; unlimited on dedicated, direct, and client).
	Bandwidth BandwidthLimit
	// LeaseSetEncTypes overrides the ordered LeaseSet2 E2E encryption key types
	// advertised and negotiated by destinations on this network context
	// (CryptoMLKEM1024X25519, CryptoMLKEM768X25519, CryptoX25519). Empty defers
	// to Profile defaults ([7, 6] on dedicated, direct, and client; [6, 4] on
	// public).
	LeaseSetEncTypes []CryptoKeyType
	// AdmitPeer gates transport sessions for this context. When non-nil it
	// runs after the peer RouterInfo is cryptographically verified and
	// netId-matched, before the session is installed: inbound denial closes
	// the connection, and outbound denial skips the dial. The callback runs
	// synchronously on transport setup paths and must be fast and bounded;
	// a panic is contained and treated as denial. Nil admits every
	// authenticated peer. For closed networks pair this with
	// AdmitPeers or a custom policy.
	AdmitPeer PeerAdmissionFunc
	// PartitionKey optionally binds a non-public Veil-only network context to a
	// cryptographically isolated 32-byte partition key. Non-matching peers fail
	// Veil handshake authentication and are spliced to the fallback origin.
	PartitionKey [32]byte

	socketControl            *socketControlToken
	leaseSetEncTypesExplicit bool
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
			if !c.leaseSetEncTypesExplicit {
				c.LeaseSetEncTypes = defaultDedicatedLeaseSetEncTypes()
			}
		case NetworkProfileDirect:
			direction := TunnelDirectionConfig{ZeroHop: true, Count: 2}
			c.Exploratory = TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second}
			c.Participation = ParticipationContributor
			if !c.leaseSetEncTypesExplicit {
				c.LeaseSetEncTypes = defaultDedicatedLeaseSetEncTypes()
			}
		case NetworkProfileClient:
			c.Exploratory = TunnelPoolConfig{
				Inbound:     TunnelDirectionConfig{Hops: 1, Count: 1},
				Outbound:    TunnelDirectionConfig{ZeroHop: true, Count: 1},
				RenewBefore: 180 * time.Second,
			}
			c.Participation = ParticipationClient
			c.NTCP2 = TransportConfig{Enabled: true, OutboundOnly: true, MaxSessions: 16, IdleTimeout: 10 * time.Minute, Keepalive: 45 * time.Second}
			c.SSU2 = TransportConfig{Enabled: true, OutboundOnly: true, MaxSessions: 16, IdleTimeout: 10 * time.Minute, Keepalive: 22 * time.Second}
			if c.VTLS.Enabled {
				c.VTLS.OutboundOnly = true
				c.VTLS.Bind = netip.AddrPort{}
				c.VTLS.Advertised = netip.AddrPort{}
				c.VTLS.MaxSessions = 16
				c.VTLS.IdleTimeout = 10 * time.Minute
				c.VTLS.Keepalive = cmp.Or(c.VTLS.Keepalive, 45*time.Second)
			}
			if c.VQUIC.Enabled {
				c.VQUIC.OutboundOnly = true
				c.VQUIC.Bind = netip.AddrPort{}
				c.VQUIC.Advertised = netip.AddrPort{}
				c.VQUIC.MaxSessions = 16
				c.VQUIC.IdleTimeout = 10 * time.Minute
				c.VQUIC.Keepalive = cmp.Or(c.VQUIC.Keepalive, 22*time.Second)
			}
			if !c.leaseSetEncTypesExplicit {
				c.LeaseSetEncTypes = defaultDedicatedLeaseSetEncTypes()
			}
		case NetworkProfilePublic, "":
			if !c.leaseSetEncTypesExplicit {
				c.LeaseSetEncTypes = nil
			}
		}
	}
}

// WithParticipation sets the explicit transit and NetDB participation level.
func WithParticipation(p Participation) NetworkOption {
	return func(c *NetworkConfig) { c.Participation = p }
}

// WithAutoNAT enables automatic NAT-PMP and UPnP IGD port mapping and public
// IP discovery for listening transports without an explicit Advertised port.
func WithAutoNAT() NetworkOption {
	return func(c *NetworkConfig) { c.AutoNAT = true }
}

// WithTransitLimits configures concurrent transit tunnel and bandwidth caps.
func WithTransitLimits(limits TransitLimits) NetworkOption {
	return func(c *NetworkConfig) { c.TransitLimits = limits }
}

// WithDefaultBandwidth sets the default per-destination TX/RX byte shaping
// limit for destinations bound to this network. Pass
// BandwidthLimit{Unlimited: true} to disable rate shaping.
func WithDefaultBandwidth(limit BandwidthLimit) NetworkOption {
	return func(c *NetworkConfig) {
		c.Bandwidth = limit
	}
}

// WithLeaseSetEncTypes overrides the ordered LeaseSet2 E2E encryption key
// types for destinations on this network context. Passing no arguments clears
// the override and defers to Profile defaults.
func WithLeaseSetEncTypes(types ...CryptoKeyType) NetworkOption {
	var cloned []CryptoKeyType
	if len(types) > 0 {
		cloned = append([]CryptoKeyType(nil), types...)
	}
	return func(c *NetworkConfig) {
		if len(cloned) == 0 {
			c.LeaseSetEncTypes = nil
			c.leaseSetEncTypesExplicit = false
			return
		}
		c.LeaseSetEncTypes = append([]CryptoKeyType(nil), cloned...)
		c.leaseSetEncTypesExplicit = true
	}
}

func defaultDedicatedLeaseSetEncTypes() []CryptoKeyType {
	return []CryptoKeyType{CryptoMLKEM1024X25519, CryptoMLKEM768X25519}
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

// WithPartitionKey cryptographically isolates a non-public Veil-only network
// context using a 32-byte partition key. Combining a non-zero PartitionKey with
// public I2P (netId 2), NTCP2, or SSU2 is rejected during router validation.
func WithPartitionKey(key [32]byte) NetworkOption {
	return func(c *NetworkConfig) { c.PartitionKey = key }
}

func applyListenTransport(t *TransportConfig, bind netip.AddrPort) {
	t.Enabled = true
	t.OutboundOnly = false
	t.Bind = bind
	t.MaxSessions = cmp.Or(t.MaxSessions, 256)
	t.IdleTimeout = cmp.Or(t.IdleTimeout, 10*time.Minute)
}

// WithListenTCP sets the TCP listening bind address on enabled TCP transports
// (NTCP2 and VTLS), clearing OutboundOnly. If neither TCP transport is enabled,
// NTCP2 is enabled on bind.
func WithListenTCP(bind netip.AddrPort) NetworkOption {
	return func(c *NetworkConfig) {
		if c.NTCP2.Enabled || !c.VTLS.Enabled {
			applyListenTransport(&c.NTCP2, bind)
		}
		if c.VTLS.Enabled {
			applyListenTransport(&c.VTLS.TransportConfig, bind)
		}
	}
}

// WithListenUDP sets the UDP listening bind address on enabled UDP transports
// (SSU2 and VQUIC), clearing OutboundOnly. If neither UDP transport is enabled,
// SSU2 is enabled on bind.
func WithListenUDP(bind netip.AddrPort) NetworkOption {
	return func(c *NetworkConfig) {
		if c.SSU2.Enabled || !c.VQUIC.Enabled {
			applyListenTransport(&c.SSU2, bind)
		}
		if c.VQUIC.Enabled {
			applyListenTransport(&c.VQUIC.TransportConfig, bind)
		}
	}
}

// WithListen sets both TCP and UDP listening bind addresses on enabled
// transports (clearing OutboundOnly). If no transport is enabled yet, both
// NTCP2 and SSU2 are enabled on bind.
func WithListen(bind netip.AddrPort) NetworkOption {
	return func(c *NetworkConfig) {
		tcpActive := c.NTCP2.Enabled || c.VTLS.Enabled
		udpActive := c.SSU2.Enabled || c.VQUIC.Enabled
		if tcpActive || !udpActive {
			WithListenTCP(bind)(c)
		}
		if udpActive || !tcpActive {
			WithListenUDP(bind)(c)
		}
	}
}

// WithAdvertiseTCP sets the advertised TCP address on enabled TCP transports
// (NTCP2 and VTLS).
func WithAdvertiseTCP(addr netip.AddrPort) NetworkOption {
	return func(c *NetworkConfig) {
		if c.NTCP2.Enabled {
			c.NTCP2.Advertised = addr
		}
		if c.VTLS.Enabled {
			c.VTLS.Advertised = addr
		}
	}
}

// WithAdvertiseUDP sets the advertised UDP address on enabled UDP transports
// (SSU2 and VQUIC).
func WithAdvertiseUDP(addr netip.AddrPort) NetworkOption {
	return func(c *NetworkConfig) {
		if c.SSU2.Enabled {
			c.SSU2.Advertised = addr
		}
		if c.VQUIC.Enabled {
			c.VQUIC.Advertised = addr
		}
	}
}

// WithAdvertise sets both TCP and UDP advertised addresses on enabled
// transports.
func WithAdvertise(addr netip.AddrPort) NetworkOption {
	return func(c *NetworkConfig) {
		WithAdvertiseTCP(addr)(c)
		WithAdvertiseUDP(addr)(c)
	}
}

// WithSharedPort enables single-port transport multiplexing (VTLS + NTCP2 on
// one TCP port, VQUIC + SSU2 on one UDP port) for this network context,
// clearing any PortGroup setting.
func WithSharedPort() NetworkOption {
	return func(c *NetworkConfig) {
		c.SharePort = true
		c.PortGroup = ""
	}
}

// WithPortGroup shares one OS TCP port and one OS UDP port across all network
// contexts carrying the same non-empty group name. Passing "" clears the group.
// Setting a non-empty PortGroup clears per-network SharePort.
func WithPortGroup(group string) NetworkOption {
	return func(c *NetworkConfig) {
		c.PortGroup = group
		if group != "" {
			c.SharePort = false
		}
	}
}

// WithSocketControl installs a socket control hook for sockets opened on a
// network. Calling WithSocketControl(nil) clears any previously configured
// hook. To share ports across networks with the same control hook, reuse one
// option variable (opt := WithSocketControl(fn)) or pass
// WithAllNetworks(WithSocketControl(fn)).
func WithSocketControl(fn SocketControlFunc) NetworkOption {
	if fn == nil {
		return func(c *NetworkConfig) {
			c.socketControl = nil
		}
	}
	tok := &socketControlToken{fn: fn}
	return func(c *NetworkConfig) {
		c.socketControl = tok
	}
}

// WithReseedURLs configures the standard reseed URLs. Passing zero URLs clears
// both standard and priority reseed URLs for offline or statically seeded
// networks. When non-empty URLs are configured and ReseedTimeout is unset, a
// sensible default timeout is populated automatically.
func WithReseedURLs(urls ...string) NetworkOption {
	return func(c *NetworkConfig) {
		if len(urls) == 0 {
			c.Bootstrap.ReseedURLs = nil
			c.Bootstrap.PriorityReseedURLs = nil
			return
		}
		c.Bootstrap.ReseedURLs = append([]string(nil), urls...)
		c.Bootstrap.ReseedTimeout = cmp.Or(c.Bootstrap.ReseedTimeout, state.ConfigurationDefaultOperating().Reseed.Timeout)
	}
}

// WithDisableReseed disables HTTP SU3 reseeding on this network context,
// clearing both standard and priority reseed endpoints while preserving any
// literal RouterInfo seeds configured via WithPeerSeeds.
func WithDisableReseed() NetworkOption {
	return func(c *NetworkConfig) {
		c.Bootstrap.PriorityReseedURLs = nil
		c.Bootstrap.PriorityReseedTimeout = 0
		c.Bootstrap.ReseedURLs = nil
		c.Bootstrap.ReseedTimeout = 0
	}
}

// WithPriorityReseedURLs configures high-priority reseed URLs. When non-empty
// URLs are configured and PriorityReseedTimeout is unset, a 2s default timeout
// is populated automatically.
func WithPriorityReseedURLs(urls ...string) NetworkOption {
	return func(c *NetworkConfig) {
		if len(urls) == 0 {
			c.Bootstrap.PriorityReseedURLs = nil
			return
		}
		c.Bootstrap.PriorityReseedURLs = append([]string(nil), urls...)
		c.Bootstrap.PriorityReseedTimeout = cmp.Or(c.Bootstrap.PriorityReseedTimeout, 2*time.Second)
	}
}

// WithTrustedReseedCerts appends PEM-encoded X.509 certificates trusted for
// SU3 reseed verification in this network context.
func WithTrustedReseedCerts(certs ...[]byte) NetworkOption {
	return func(c *NetworkConfig) {
		c.Bootstrap.TrustedCerts = c.Bootstrap.TrustedCerts[:len(c.Bootstrap.TrustedCerts):len(c.Bootstrap.TrustedCerts)]
		for _, cert := range certs {
			c.Bootstrap.TrustedCerts = append(c.Bootstrap.TrustedCerts, append([]byte(nil), cert...))
		}
	}
}

// WithBootstrap sets the complete bootstrap configuration.
func WithBootstrap(b BootstrapConfig) NetworkOption {
	return func(c *NetworkConfig) { c.Bootstrap = b }
}

// WithPeerSeeds seeds the context's NetDB with literal signed RouterInfos
// representing static peer membership on a network.
func WithPeerSeeds(infos ...[]byte) NetworkOption {
	return func(c *NetworkConfig) {
		c.Bootstrap.RouterInfos = c.Bootstrap.RouterInfos[:len(c.Bootstrap.RouterInfos):len(c.Bootstrap.RouterInfos)]
		for _, info := range infos {
			c.Bootstrap.RouterInfos = append(c.Bootstrap.RouterInfos, append([]byte(nil), info...))
		}
	}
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

// WithPeerAddressPolicy sets whether transports restrict outbound peer dials
// and advertised addresses to global unicast space (PeerAddressPolicyPublicOnly)
// or also permit private, LAN, VPC, and loopback addresses (PeerAddressPolicyAny).
func WithPeerAddressPolicy(policy PeerAddressPolicy) NetworkOption {
	return func(c *NetworkConfig) { c.PeerAddressPolicy = policy }
}

// WithAllowVeil explicitly permits VTLS and VQUIC transports on this network
// context even when its profile or netId otherwise disallows them by default.
func WithAllowVeil() NetworkOption {
	return func(c *NetworkConfig) { c.VeilPolicy = PolicyAllow }
}

// WithDisallowVeil explicitly forbids VTLS and VQUIC transports on this network
// context even when its profile otherwise permits them.
func WithDisallowVeil() NetworkOption {
	return func(c *NetworkConfig) { c.VeilPolicy = PolicyDeny }
}

// WithAllowZeroHop explicitly permits zero-hop tunnels and direct path policies
// on this network context even when its profile or netId otherwise requires
// relayed hops by default.
func WithAllowZeroHop() NetworkOption {
	return func(c *NetworkConfig) { c.TunnelPolicy.ZeroHop = PolicyAllow }
}

// WithDisallowZeroHop explicitly forbids zero-hop tunnels and direct path
// policies on this network context even when its profile otherwise permits them.
func WithDisallowZeroHop() NetworkOption {
	return func(c *NetworkConfig) { c.TunnelPolicy.ZeroHop = PolicyDeny }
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

// WithDisableVTLS disables VTLS on this network context.
func WithDisableVTLS() NetworkOption {
	return func(c *NetworkConfig) { c.VTLS = VeilTransportConfig{} }
}

// WithDisableVQUIC disables VQUIC on this network context.
func WithDisableVQUIC() NetworkOption {
	return func(c *NetworkConfig) { c.VQUIC = VeilTransportConfig{} }
}

// WithVTLS configures the dedicated-network VTLS (TCP TLS 1.3) transport.
// Zero MaxSessions/IdleTimeout/Bind fields receive sensible defaults when Enabled.
func WithVTLS(cfg VeilTransportConfig) NetworkOption {
	return func(c *NetworkConfig) {
		local := cfg
		if local.Enabled {
			local.MaxSessions = cmp.Or(local.MaxSessions, 256)
			local.IdleTimeout = cmp.Or(local.IdleTimeout, 10*time.Minute)
			if local.Keepalive == 0 && c.Profile == NetworkProfileClient {
				local.Keepalive = 45 * time.Second
			}
			if !local.OutboundOnly && !local.Bind.IsValid() {
				if c.SharePort && c.NTCP2.Enabled && !c.NTCP2.OutboundOnly && c.NTCP2.Bind.IsValid() {
					local.Bind = c.NTCP2.Bind
					if !local.Advertised.IsValid() {
						local.Advertised = c.NTCP2.Advertised
					}
				} else {
					local.Bind = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
				}
			}
		}
		c.VTLS = local
	}
}

// WithVQUIC configures the dedicated-network VQUIC (UDP QUIC v1) transport.
// Zero MaxSessions/IdleTimeout/Bind fields receive sensible defaults when Enabled.
func WithVQUIC(cfg VeilTransportConfig) NetworkOption {
	return func(c *NetworkConfig) {
		local := cfg
		if local.Enabled {
			local.MaxSessions = cmp.Or(local.MaxSessions, 256)
			local.IdleTimeout = cmp.Or(local.IdleTimeout, 10*time.Minute)
			if local.Keepalive == 0 && c.Profile == NetworkProfileClient {
				local.Keepalive = 22 * time.Second
			}
			if !local.OutboundOnly && !local.Bind.IsValid() {
				if c.SharePort && c.SSU2.Enabled && !c.SSU2.OutboundOnly && c.SSU2.Bind.IsValid() {
					local.Bind = c.SSU2.Bind
					if !local.Advertised.IsValid() {
						local.Advertised = c.SSU2.Advertised
					}
				} else {
					local.Bind = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
				}
			}
		}
		c.VQUIC = local
	}
}

// I2PNetwork returns the official public I2P network preset: netId 2 ("i2p"),
// NTCP2 and SSU2 enabled, standard reseed endpoints, a warm exploratory pool,
// and ParticipationWarm.
func I2PNetwork(opts ...NetworkOption) NetworkConfig {
	defaults := state.ConfigurationDefaultOperating()
	transport := defaultPublicTransport()
	cfg := NetworkConfig{
		Name:      networkNativeName,
		NetworkID: NetworkIDPublicI2P,
		Profile:   NetworkProfilePublic,
		NTCP2:     transport,
		SSU2:      transport,
		Bootstrap: BootstrapConfig{
			PriorityReseedURLs:    append([]string(nil), defaults.Reseed.PriorityEndpoints...),
			PriorityReseedTimeout: defaults.Reseed.PriorityTimeout,
			ReseedURLs:            append([]string(nil), defaults.Reseed.Endpoints...),
			ReseedTimeout:         defaults.Reseed.Timeout,
		},
		Exploratory:   defaultExploratoryTunnelPool(4),
		Participation: ParticipationWarm,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// IVNPNetwork returns the official IVNP dedicated overlay network preset:
// netId 105 (NetworkIDIVNP), handle "ivnp_net", Profile NetworkProfileDedicated,
// PeerAddressPolicyPublicOnly (overrideable via WithPeerAddressPolicy for
// loopback or private testbeds), VQUIC + VTLS + NTCP2 + SSU2 enabled with
// deterministic SNI class auto-pinning, single-port transport multiplexing, and
// client-safe ParticipationOnDemand by default. Dedicated relays and floodfills
// opt in with WithParticipation(ParticipationContributor).
func IVNPNetwork(opts ...NetworkOption) NetworkConfig {
	defaults := state.ConfigurationDefaultOperating()
	transport := defaultPublicTransport()
	direction := TunnelDirectionConfig{Hops: 1, Count: 2}
	veilBase := VeilTransportConfig{TransportConfig: transport}
	cfg := NetworkConfig{
		Name:              NetworkNameIVNP,
		NetworkID:         NetworkIDIVNP,
		Profile:           NetworkProfileDedicated,
		PeerAddressPolicy: PeerAddressPolicyPublicOnly,
		NTCP2:             transport,
		SSU2:              transport,
		VTLS:              veilBase,
		VQUIC:             veilBase,
		SharePort:         true,
		Bootstrap: BootstrapConfig{
			PriorityReseedURLs:    []string{OfficialIVNPReseedURL},
			PriorityReseedTimeout: 2 * time.Second,
			ReseedURLs:            OfficialIVNPReseedURLs(),
			ReseedTimeout:         defaults.Reseed.Timeout,
		},
		Exploratory:      TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second},
		Participation:    ParticipationOnDemand,
		Bandwidth:        BandwidthLimit{Unlimited: true},
		LeaseSetEncTypes: defaultDedicatedLeaseSetEncTypes(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// I2PRouterConfig returns a RouterConfig backed by the official public I2P
// network (I2PNetwork) with opts applied.
func I2PRouterConfig(opts ...RouterOption) RouterConfig {
	return NewRouterConfig(I2PNetwork()).With(opts...)
}

// IVNPRouterConfig returns the official dual-homed IVNP + I2P router preset:
// ivnp_net (netId 105, VQUIC + VTLS + NTCP2 + SSU2) and public i2p (netId 2,
// NTCP2 + SSU2 only) sharing one TCP port and one UDP port (SharedPorts: true)
// with client-safe ParticipationOnDemand on both contexts. Pair with
// DefaultDestinationConfig() to inherit both networks and their respective
// tunnel profiles automatically.
func IVNPRouterConfig(opts ...RouterOption) RouterConfig {
	return NewRouterConfig(
		IVNPNetwork(),
		I2PNetwork(WithParticipation(ParticipationOnDemand)),
	).With(WithSharedPorts()).With(opts...)
}

// NewNetwork builds a dedicated-network entry: the same I2P context shape with
// a different netId. NTCP2 and SSU2 come enabled by default; the caller
// supplies bootstrap seeds (WithPeerSeeds or WithReseedURLs) unless the network
// is expected to learn peers exclusively through other means.
func NewNetwork(name string, netID uint32, opts ...NetworkOption) NetworkConfig {
	transport := defaultPublicTransport()
	cfg := NetworkConfig{
		Name:          name,
		NetworkID:     netID,
		Profile:       NetworkProfilePublic,
		NTCP2:         transport,
		SSU2:          transport,
		Exploratory:   defaultExploratoryTunnelPool(4),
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
	transport := defaultPublicTransport()
	direction := TunnelDirectionConfig{Hops: 1, Count: 2}
	cfg := NetworkConfig{
		Name:             name,
		NetworkID:        netID,
		Profile:          NetworkProfileDedicated,
		NTCP2:            transport,
		SSU2:             transport,
		Exploratory:      TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second},
		Participation:    ParticipationContributor,
		Bandwidth:        BandwidthLimit{Unlimited: true},
		LeaseSetEncTypes: defaultDedicatedLeaseSetEncTypes(),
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
	transport := defaultPublicTransport()
	direction := TunnelDirectionConfig{ZeroHop: true, Count: 2}
	cfg := NetworkConfig{
		Name:             name,
		NetworkID:        netID,
		Profile:          NetworkProfileDirect,
		NTCP2:            transport,
		SSU2:             transport,
		Exploratory:      TunnelPoolConfig{Inbound: direction, Outbound: direction, RenewBefore: 180 * time.Second},
		Participation:    ParticipationContributor,
		Bandwidth:        BandwidthLimit{Unlimited: true},
		LeaseSetEncTypes: defaultDedicatedLeaseSetEncTypes(),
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
		Participation:    ParticipationClient,
		Bandwidth:        BandwidthLimit{Unlimited: true},
		LeaseSetEncTypes: defaultDedicatedLeaseSetEncTypes(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// NewRouterConfig constructs a RouterConfig backed by primary and any
// additional network contexts. Unqualified single-network operations default
// to primary unless WithDefaultNetwork overrides DefaultNetwork.
func NewRouterConfig(primary NetworkConfig, extra ...NetworkConfig) RouterConfig {
	networks := make([]NetworkConfig, 0, 1+len(extra))
	networks = append(networks, primary)
	networks = append(networks, extra...)
	return RouterConfig{
		Networks: networks,
		Limits:   defaultRouterLimits(),
	}
}

func normalizeSharedPair(a, b *TransportConfig) {
	if !a.Enabled || !b.Enabled || a.OutboundOnly || b.OutboundOnly {
		return
	}
	ephemeralV4 := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	aDefault := !a.Bind.IsValid() || a.Bind == ephemeralV4
	bDefault := !b.Bind.IsValid() || b.Bind == ephemeralV4
	switch {
	case !aDefault && bDefault:
		b.Bind = a.Bind
	case aDefault && !bDefault:
		a.Bind = b.Bind
	}
	switch {
	case a.Advertised.IsValid() && !b.Advertised.IsValid():
		b.Advertised = a.Advertised
	case !a.Advertised.IsValid() && b.Advertised.IsValid():
		a.Advertised = b.Advertised
	}
}

// networkPlan validates the configured networks and resolves which entry
// serves unqualified single-network operations.
func networkPlan(cfg RouterConfig) ([]NetworkConfig, string, error) {
	if len(cfg.Networks) == 0 {
		return nil, "", invalidConfig("Networks")
	}
	networks := append([]NetworkConfig(nil), cfg.Networks...)
	planOK := false
	defer func() {
		if !planOK {
			for i := range networks {
				clear(networks[i].PartitionKey[:])
			}
		}
	}()
	names := make(map[string]struct{}, len(networks))
	netIDs := make(map[uint32]struct{}, len(networks))
	for i := range networks {
		if cfg.SharedPorts || networks[i].SharePort || networks[i].PortGroup != "" {
			normalizeSharedPair(&networks[i].NTCP2, &networks[i].VTLS.TransportConfig)
			normalizeSharedPair(&networks[i].SSU2, &networks[i].VQUIC.TransportConfig)
		}
		field := "Networks[" + strconv.Itoa(i) + "]"
		if networks[i].PortGroup != "" {
			if cfg.SharedPorts || !validPortGroup(networks[i].PortGroup) {
				return nil, "", invalidConfig(field + ".PortGroup")
			}
		}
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
		switch networks[i].PeerAddressPolicy {
		case PeerAddressPolicyDefault, PeerAddressPolicyPublicOnly, PeerAddressPolicyAny:
		default:
			return nil, "", invalidConfig(field + ".PeerAddressPolicy")
		}
		switch networks[i].VeilPolicy {
		case PolicyDefault, PolicyAllow, PolicyDeny:
		default:
			return nil, "", invalidConfig(field + ".VeilPolicy")
		}
		if !networks[i].NTCP2.Enabled && !networks[i].SSU2.Enabled && !networks[i].VTLS.Enabled && !networks[i].VQUIC.Enabled {
			return nil, "", invalidConfig(field + ".NTCP2.Enabled")
		}
		resolvedProfile := cmp.Or(networks[i].Profile, NetworkProfilePublic)
		netPolicy := state.ConfigurationNetwork{
			ID:                networks[i].NetworkID,
			Profile:           resolvedProfile,
			PeerAddressPolicy: networks[i].PeerAddressPolicy,
			VeilPolicy:        networks[i].VeilPolicy,
		}
		allowPrivate := !netPolicy.RequirePublicPeerAddresses()
		veilAllowed := netPolicy.VeilAllowed()
		if err := validateTransport(field+".NTCP2", networks[i].NTCP2, allowPrivate); err != nil {
			return nil, "", err
		}
		if err := validateTransport(field+".SSU2", networks[i].SSU2, allowPrivate); err != nil {
			return nil, "", err
		}
		if err := validateVeilTransport(field+".VTLS", networks[i].VTLS, allowPrivate, veilAllowed, false, networks[i].NetworkID); err != nil {
			return nil, "", err
		}
		if err := validateVeilTransport(field+".VQUIC", networks[i].VQUIC, allowPrivate, veilAllowed, true, networks[i].NetworkID); err != nil {
			return nil, "", err
		}
		if networks[i].PartitionKey != ([32]byte{}) {
			partitionAllowed := !netPolicy.IsPublicDefault() && veilAllowed
			veilOnly := !networks[i].NTCP2.Enabled && !networks[i].SSU2.Enabled && (networks[i].VTLS.Enabled || networks[i].VQUIC.Enabled)
			if !partitionAllowed || !veilOnly {
				return nil, "", invalidConfig(field + ".PartitionKey")
			}
		}
		if networks[i].Exploratory.Path != (PathPolicy{}) {
			return nil, "", invalidConfig(field + ".Exploratory.Path")
		}
		if err := validateTunnelPool(field+".Exploratory", networks[i].Exploratory); err != nil {
			return nil, "", err
		}
		if err := validateTunnelPolicyConfig(field+".TunnelPolicy", networks[i].TunnelPolicy); err != nil {
			return nil, "", err
		}
		tunnelPolicy := state.ConfigurationTunnel{ZeroHopPolicy: networks[i].TunnelPolicy.ZeroHop}
		usesZeroHop := networks[i].Exploratory.Inbound.ZeroHop || networks[i].Exploratory.Outbound.ZeroHop
		if !tunnelPolicy.ZeroHopAllowed(netPolicy) && usesZeroHop {
			return nil, "", invalidConfig(field + ".Exploratory")
		}
		if err := validateNetDBConfig(field+".NetDB", networks[i].NetDB); err != nil {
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
		if err := validateLeaseSetEncTypes(field+".LeaseSetEncTypes", networks[i].LeaseSetEncTypes); err != nil {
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
	planOK = true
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
	switch cfg.ZeroHop {
	case PolicyDefault, PolicyAllow, PolicyDeny:
	default:
		return invalidConfig(field + ".ZeroHop")
	}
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

func validateLeaseSetEncTypes(field string, types []CryptoKeyType) error {
	if len(types) > 3 {
		return invalidConfig(field)
	}
	var seen [8]bool
	for _, ct := range types {
		if ct != CryptoX25519 && ct != CryptoMLKEM768X25519 && ct != CryptoMLKEM1024X25519 {
			return invalidConfig(field)
		}
		if seen[ct] {
			return invalidConfig(field)
		}
		seen[ct] = true
	}
	return nil
}

func validPortGroup(group string) bool {
	if strings.TrimSpace(group) == "" {
		return false
	}
	for _, r := range group {
		if r < 0x20 || r == 0x7f || r == ':' || r == '|' {
			return false
		}
	}
	return true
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

// resolveDefaultNetwork determines which network handles unqualified
// single-network operations: the configured DefaultNetwork when set, otherwise
// the first configured entry (Networks[0]).
func resolveDefaultNetwork(cfg RouterConfig, networks []NetworkConfig) (string, error) {
	if cfg.DefaultNetwork != "" {
		for _, nc := range networks {
			if nc.Name == cfg.DefaultNetwork {
				return nc.Name, nil
			}
		}
		return "", &ConfigError{Field: "DefaultNetwork", Err: ErrInvalidConfig}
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
// the slice's own field name and index. Entries may join up to 4 alternative
// addresses for one logical source with "|" for Happy Eyeballs fallback.
func validateReseedURLs(field string, urls []string, requiredQuery string) error {
	for i, text := range urls {
		alternatives := strings.Split(text, "|")
		if len(alternatives) == 0 || len(alternatives) > 4 {
			return invalidConfig(field + "[" + strconv.Itoa(i) + "]")
		}
		seen := make([]string, 0, len(alternatives))
		for _, member := range alternatives {
			if member == "" || strings.TrimSpace(member) != member {
				return invalidConfig(field + "[" + strconv.Itoa(i) + "]")
			}
			u, err := url.Parse(member)
			if err != nil {
				return invalidConfig(field + "[" + strconv.Itoa(i) + "]")
			}
			validEndpoint := len(member) <= 512 && u.Scheme == "https" && u.Hostname() != ""
			forbiddenParts := u.User != nil || u.Fragment != "" || u.ForceQuery
			if !validEndpoint || forbiddenParts || u.RawQuery != requiredQuery {
				return invalidConfig(field + "[" + strconv.Itoa(i) + "]")
			}
			for _, prev := range seen {
				if prev == member {
					return invalidConfig(field + "[" + strconv.Itoa(i) + "]")
				}
			}
			seen = append(seen, member)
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
	defer func() {
		for i := range networks {
			clear(networks[i].PartitionKey[:])
		}
	}()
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
		if cfg.Persistence.LockMode > PersistenceAlwaysTainted {
			return nil, "", invalidConfig("Persistence.LockMode")
		}
		if cfg.Persistence.LockRetryInterval < 0 {
			return nil, "", invalidConfig("Persistence.LockRetryInterval")
		}
		baseDir, err = filepath.Abs(cfg.Persistence.Directory)
		if err != nil {
			return nil, "", &ConfigError{Field: "Persistence.Directory", Err: err}
		}
	}
	specs := make([]node.NetworkSpec, 0, len(networks))
	specsBuilt := false
	defer func() {
		if !specsBuilt {
			for i := range specs {
				clear(specs[i].Operating.Network.PartitionKey[:])
			}
		}
	}()
	tcpShareCtrl := make(map[string]*socketControlToken)
	udpShareCtrl := make(map[string]*socketControlToken)
	tcpBindCtrl := make(map[string]*socketControlToken)
	udpBindCtrl := make(map[string]*socketControlToken)
	runtimesByToken := make(map[*socketControlToken]*dataplane.RouterNativeSocketRuntime)
	for i := range networks {
		nc := &networks[i]
		field := "Networks[" + strconv.Itoa(i) + "]"
		profile := cmp.Or(nc.Profile, NetworkProfilePublic)
		operating := state.ConfigurationDefaultOperatingForProfile(profile)
		operating.DataDir, operating.StateDir, operating.StatePath, operating.KeyPath = "", "", "", ""
		var options controlplane.ControllerOptions
		if cfg.Persistence != nil {
			directory := filepath.Join(baseDir, nc.Name)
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
			switch cfg.Persistence.LockMode {
			case PersistenceTaintedCopy:
				operating.State.TaintedCopy = true
				options.TaintedCopy = false
			case PersistenceExclusive:
				operating.State.TaintedCopy = false
				options.TaintedCopy = false
			case PersistenceAlwaysTainted:
				operating.State.TaintedCopy = true
				options.TaintedCopy = true
			}
			promoteToMaster := !cfg.Persistence.DisableMasterPromotion
			operating.State.PromoteToMaster = promoteToMaster
			options.PromoteToMaster = &promoteToMaster
			lockRetry := cmp.Or(cfg.Persistence.LockRetryInterval, 15*time.Second)
			operating.State.LockRetryInterval = lockRetry
			options.LockRetryInterval = lockRetry
		}
		operating.Network = state.ConfigurationNetwork{
			ID:                nc.NetworkID,
			Profile:           profile,
			PeerAddressPolicy: nc.PeerAddressPolicy,
			VeilPolicy:        nc.VeilPolicy,
		}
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
		defaultPad := !operating.Network.IsPublicDefault()
		operating.VTLS, operating.VQUIC = runtimeVeilTransport(nc.VTLS, defaultPad), runtimeVeilTransport(nc.VQUIC, defaultPad)
		if cfg.SharedPorts || nc.PortGroup != "" || nc.SharePort {
			var tcpGroup, udpGroup string
			switch {
			case cfg.SharedPorts:
				tcpGroup = "tcp-shared"
				udpGroup = "udp-shared"
			case nc.PortGroup != "":
				tcpGroup = "portgroup:" + nc.PortGroup + ":tcp"
				udpGroup = "portgroup:" + nc.PortGroup + ":udp"
			default:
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
		for _, t := range []state.ConfigurationTransport{operating.NTCP2, operating.VTLS} {
			if !t.Enabled || t.OutboundOnly {
				continue
			}
			if t.ShareGroup != "" {
				if prev, seen := tcpShareCtrl[t.ShareGroup]; seen && prev != nc.socketControl {
					return nil, "", invalidConfig(field + ".SocketControl")
				}
				tcpShareCtrl[t.ShareGroup] = nc.socketControl
			}
			if t.Bind.Port != 0 {
				bindKey := t.Bind.String()
				if prev, seen := tcpBindCtrl[bindKey]; seen && prev != nc.socketControl {
					return nil, "", invalidConfig(field + ".SocketControl")
				}
				tcpBindCtrl[bindKey] = nc.socketControl
			}
		}
		for _, t := range []state.ConfigurationTransport{operating.SSU2, operating.VQUIC} {
			if !t.Enabled || t.OutboundOnly {
				continue
			}
			if t.ShareGroup != "" {
				if prev, seen := udpShareCtrl[t.ShareGroup]; seen && prev != nc.socketControl {
					return nil, "", invalidConfig(field + ".SocketControl")
				}
				udpShareCtrl[t.ShareGroup] = nc.socketControl
			}
			if t.Bind.Port != 0 {
				bindKey := t.Bind.String()
				if prev, seen := udpBindCtrl[bindKey]; seen && prev != nc.socketControl {
					return nil, "", invalidConfig(field + ".SocketControl")
				}
				udpBindCtrl[bindKey] = nc.socketControl
			}
		}
		if nc.socketControl != nil {
			rt := runtimesByToken[nc.socketControl]
			if rt == nil {
				rt = &dataplane.RouterNativeSocketRuntime{
					Dialer:       net.Dialer{Control: nc.socketControl.fn},
					ListenConfig: net.ListenConfig{Control: nc.socketControl.fn},
				}
				runtimesByToken[nc.socketControl] = rt
			}
			options.SocketRuntime = rt
			options.SocketControl = nc.socketControl.fn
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
		operating.Tunnel.ZeroHopPolicy = nc.TunnelPolicy.ZeroHop
		operating.Tunnel.AllowZeroHopOnPublic = nc.TunnelPolicy.ZeroHop == PolicyAllow
		operating.Tunnel.ExploratoryInboundTarget = pool.Inbound.Count
		operating.Tunnel.ExploratoryOutboundTarget = pool.Outbound.Count
		operating.Tunnel.RenewBefore = pool.RenewBefore
		options.Embedded, options.AutoNAT, options.Exploratory, options.Logger = true, nc.AutoNAT, &pool, cfg.Logger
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
		operating.Network.PartitionKey = nc.PartitionKey
		specs = append(specs, node.NetworkSpec{Name: nc.Name, Operating: operating, Options: options})
	}
	specsBuilt = true
	return specs, def, nil
}

const (
	defaultLightMaxTransitTunnels         = 8
	defaultLightMaxTransitBandwidthBytesS = 128 << 10
)

func applyParticipationConfig(router *state.ConfigurationRouter, participation Participation, limits TransitLimits) {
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

func applyNetworkConfigOverrides(operating *state.ConfigurationOperating, nc *NetworkConfig) {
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
	if len(nc.LeaseSetEncTypes) > 0 {
		encTypes := make([]uint16, len(nc.LeaseSetEncTypes))
		for i, ct := range nc.LeaseSetEncTypes {
			encTypes[i] = uint16(ct)
		}
		operating.Router.LeaseSetEncTypes = encTypes
	}
}
