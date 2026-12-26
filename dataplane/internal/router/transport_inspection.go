package router

import (
	"bytes"
	"net/netip"
	"strconv"
	"time"

	"gosuda.org/ivnp/foundation"
)

type SSU2Introducer struct {
	Peer       foundation.Hash
	RelayTag   uint32
	Expiration time.Time
}

type SSU2PeerCapabilities struct {
	Direct     bool
	IPv6       bool
	Introducer bool
	Introduced bool
}

// NTCP2PeerInspector evaluates whether a verified RouterInfo has a reachable
// NTCP2 address for the local manager's network configuration.
type NTCP2PeerInspector interface {
	PeerReachable(foundation.NetworkDatabaseRouterInfo) bool
}

// SSU2PeerInspector evaluates SSU2 address capabilities and local introducer
// requirements for a verified RouterInfo.
type SSU2PeerInspector interface {
	InspectPeer(foundation.NetworkDatabaseRouterInfo, uint64) SSU2PeerCapabilities
	IntroducerStatus(bool) (required bool, count int)
}

// SessionLivenessRegistry reports both session existence and send viability.
type SessionLivenessRegistry interface {
	HasSession(foundation.Hash) bool
	SessionViable(foundation.Hash) bool
	DropSession(foundation.Hash) bool
}

// SessionResetter tears down established transport sessions and in-flight
// outbound dials without closing listening sockets (used on OS network changes).
type SessionResetter interface {
	ResetSessions() int
}

// SessionRoamingResetter tears down established transport sessions and
// in-flight dials after an OS network transition while preserving client
// RouterInfo-cache tickets whose local RouterInfo identity digest still matches.
type SessionRoamingResetter interface {
	ResetSessionsForNetworkChange() int
}

const (
	// ShapedVQUICRecommendedPayload is the largest ProtocolSessionDatagram (241)
	// application payload that fits inside one <= 1250 B shaped VQUIC UDP packet
	// alongside ECIES/I2NP framing (131 B), FrameDatagramLen framing (3 B), and a
	// piggybacked single-range ACK frame (<= 13 B) in both directions.
	ShapedVQUICRecommendedPayload = vquicShapedTargetPayload - 3 - 131 - 13
	// StandardVPNRecommendedPayload is the IPv6 minimum MTU (1280 B), which fits
	// inside a single unshaped RFC 9221 VQUIC FrameDatagram (1411 B I2NP,
	// <= 1452 B UDP) and streams cleanly over VTLS, NTCP2, SSU2, and tunnels.
	StandardVPNRecommendedPayload = 1280
)

// PeerSessionSnapshot summarizes an active direct transport session to a peer
// router without exposing mutable session state.
type PeerSessionSnapshot struct {
	Transport       TransportKind
	DatagramCapable bool
	PadSmallPackets bool
	SRTT            time.Duration
	LastActivity    time.Time
}

// PeerSessionInspector reports read-only transport session telemetry for one
// peer router. Implementations must be safe for concurrent calls and must not
// perform network I/O.
type PeerSessionInspector interface {
	InspectPeerSession(foundation.Hash) (PeerSessionSnapshot, bool)
}

// PeerAdmissionUpdater atomically updates a transport's peer admission policy.
type PeerAdmissionUpdater interface {
	SetPeerAdmission(PeerAdmissionFunc)
}

// PeerDisconnector immediately tears down active and pending sessions for a
// specific peer without affecting other peers or listening sockets.
type PeerDisconnector interface {
	DisconnectPeer(foundation.Hash) int
}

// TransportKind identifies a local router transport protocol.
type TransportKind string

const (
	TransportNTCP2 TransportKind = "ntcp2"
	TransportSSU2  TransportKind = "ssu2"
	TransportVTLS  TransportKind = "vtls"
	TransportVQUIC TransportKind = "vquic"
)

// Valid reports whether k is one of the four supported router transports.
func (k TransportKind) Valid() bool {
	switch k {
	case TransportNTCP2, TransportSSU2, TransportVTLS, TransportVQUIC:
		return true
	default:
		return false
	}
}

// RouterStyle returns the uppercase I2P RouterAddress transport style for k.
func (k TransportKind) RouterStyle() string {
	switch k {
	case TransportNTCP2:
		return "NTCP2"
	case TransportSSU2:
		return "SSU2"
	case TransportVTLS:
		return "VTLS"
	case TransportVQUIC:
		return "VQUIC"
	default:
		return ""
	}
}

// TransportAddr pairs a local transport protocol with a resolved IP:port address.
type TransportAddr struct {
	Transport TransportKind
	Addr      netip.AddrPort
}

func InspectSSU2Peer(info foundation.NetworkDatabaseRouterInfo, now uint64) SSU2PeerCapabilities {
	return inspectSSU2Peer(info, now, true, dialAnyAddress)
}

func (m *SSU2Manager) InspectPeer(info foundation.NetworkDatabaseRouterInfo, now uint64) SSU2PeerCapabilities {
	if !routerInfoMatchesNetwork(info, m.networkID) {
		return SSU2PeerCapabilities{}
	}
	return inspectSSU2Peer(info, now, m.ipv6Available.Load(), m.addressPolicy)
}

func inspectSSU2Peer(info foundation.NetworkDatabaseRouterInfo, now uint64, allowIPv6 bool, policy dialAddressPolicy) SSU2PeerCapabilities {
	if _, err := selectSSU2Keys(info); err != nil {
		return SSU2PeerCapabilities{}
	}
	result := SSU2PeerCapabilities{Introduced: len(selectSSU2Introducers(info, now)) != 0}
	if address, err := selectSSU2AddressForNetwork(info, allowIPv6, policy); err == nil {
		result.Direct = hasCurrentTransportAddress(info, now*1000, []byte("SSU"), []byte("SSU2"))
		ip, _ := netip.ParseAddr(address.host)
		result.IPv6 = ip.Is6()
		result.Introducer = address.introducer
	}
	return result
}

func (m *NTCP2Manager) PeerReachable(info foundation.NetworkDatabaseRouterInfo) bool {
	if !routerInfoMatchesNetwork(info, m.networkID) {
		return false
	}
	_, err := selectNTCP2AddressForNetwork(info, ntcp2AddressSelection(m.currentBindings().NTCP2), m.addressPolicy)
	return err == nil
}

func (m *SSU2Manager) IntroducerStatus(ipv6 bool) (required bool, count int) {
	return m.introducersRequired(ipv6), m.introducerCount(ipv6)
}

func SSU2PeerEndpointMatches(info foundation.NetworkDatabaseRouterInfo, endpoint netip.AddrPort) bool {
	return peerTestInfoEndpointApproved(info, endpoint)
}

func routerHashDiagnostic(hash foundation.Hash) string {
	return foundation.EncodeI2PBase64(hash[:])
}
func NTCP2PeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	if _, err := selectNTCP2Address(info); err != nil {
		return false
	}
	return hasCurrentTransportAddress(info, nowMillis, []byte("NTCP"), []byte("NTCP2"))
}

func SSU2DirectPeerCapable(info foundation.NetworkDatabaseRouterInfo, now uint64) bool {
	if _, err := selectSSU2Keys(info); err != nil {
		return false
	}
	_, err := selectSSU2Address(info)
	return err == nil && hasCurrentTransportAddress(info, now*1000, []byte("SSU"), []byte("SSU2"))
}

func SSU2PeerCapable(info foundation.NetworkDatabaseRouterInfo, now uint64) bool {
	if SSU2DirectPeerCapable(info, now) {
		return true
	}
	if _, err := selectSSU2Keys(info); err != nil {
		return false
	}
	return len(selectSSU2Introducers(info, now)) != 0
}

func hasCurrentTransportAddress(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64, first, second []byte) bool {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		if !bytes.Equal(address.TransportStyle, first) && !bytes.Equal(address.TransportStyle, second) {
			continue
		}
		if address.Expiration == 0 || address.Expiration > nowMillis {
			return true
		}
	}
}

func routerInfoMatchesNetwork(info foundation.NetworkDatabaseRouterInfo, networkID uint8) bool {
	iterator := info.Options.Iterator()
	for {
		key, value, ok, err := iterator.Next()
		if err != nil || !ok {
			return false
		}
		if string(key) == "netId" {
			id, err := strconv.ParseUint(string(value), 10, 8)
			return err == nil && uint8(id) == networkID
		}
	}
}
