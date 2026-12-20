package router

import (
	"net/netip"

	"gosuda.org/ivnp/internal/netaddr"
)

// dialAddressPolicy selects which peer-supplied transport addresses may be
// dialed. The zero value permits any unicast IP literal.
type dialAddressPolicy uint8

const (
	// dialAnyAddress admits private and loopback hosts for dedicated and
	// direct networks that run on LANs, VPCs, or a single host.
	dialAnyAddress dialAddressPolicy = iota
	// dialPublicAddresses admits only globally routable unicast hosts, so a
	// RouterInfo cannot point the router at internal services.
	dialPublicAddresses
)

func dialAddressPolicyFor(requirePublic bool) dialAddressPolicy {
	if requirePublic {
		return dialPublicAddresses
	}
	return dialAnyAddress
}

// allows reports whether ip, parsed from an IP literal, may be dialed.
// Even dialAnyAddress enforces netaddr.IsDialableUnicast as an unconditional
// SSRF floor against link-local/IMDS, unspecified, multicast, broadcast,
// 0.0.0.0/8, and IPv4-embedding IPv6 aliases.
func (p dialAddressPolicy) allows(ip netip.Addr) bool {
	norm, ok := netaddr.Normalize(ip)
	if !ok || !netaddr.IsDialableUnicast(norm) {
		return false
	}
	return p != dialPublicAddresses || netaddr.IsPublicUnicast(norm)
}

// publicDialAddress rejects unspecified, loopback, link-local, multicast,
// broadcast, private (RFC 1918 and fc00::/7), CGNAT (100.64.0.0/10), and
// special-use non-public addresses, including their IPv4-mapped forms.
func publicDialAddress(ip netip.Addr) bool {
	return netaddr.IsPublicUnicast(ip)
}
