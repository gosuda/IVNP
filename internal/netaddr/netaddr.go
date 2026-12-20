// Package netaddr centralizes IP literal normalization, public-unicast policy,
// unconditional SSRF floors, and loopback checks across IVNP layers.
package netaddr

import (
	"net"
	"net/netip"
)

// nonPublicPrefixes lists globally unicast-looking ranges that are not
// reachable public Internet hosts.
//
// RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
// 203.0.113.0/24) and RFC 3849 (2001:db8::/32) are intentionally excluded
// because existing repository test fixtures and golden vectors use them as
// synthetic public addresses.
var nonPublicPrefixes = [16]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT shared space
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.88.99.0/24"), // deprecated 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking, often internal
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved
	netip.MustParsePrefix("::/96"),          // deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("100::/64"),       // discard-only prefix (RFC 6666)
	netip.MustParsePrefix("2001::/32"),      // Teredo transition prefix
	netip.MustParsePrefix("2001:2::/48"),    // benchmarking IPv6 (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),   // ORCHID (RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),   // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2002::/16"),      // 6to4 transition prefix
	netip.MustParsePrefix("fec0::/10"),      // deprecated site-local
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use prefix
}

// nonDialableAliasPrefixes lists IPv6 prefixes that can embed arbitrary IPv4
// addresses (such as 169.254.169.254 or 127.0.0.1) and bypass the floor.
var nonDialableAliasPrefixes = [3]netip.Prefix{
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

// Normalize rejects invalid and zoned IP addresses, then unmaps IPv4-mapped
// IPv6 forms so callers evaluate one canonical address representation.
func Normalize(ip netip.Addr) (netip.Addr, bool) {
	if !ip.IsValid() || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// NormalizeAddrPort rejects invalid and zoned endpoints, then unmaps
// IPv4-mapped IPv6 addresses while preserving the port.
func NormalizeAddrPort(ap netip.AddrPort) (netip.AddrPort, bool) {
	if !ap.IsValid() {
		return netip.AddrPort{}, false
	}
	addr, ok := Normalize(ap.Addr())
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, ap.Port()), true
}

// Parse parses an IP literal with netip.ParseAddr and normalizes it, rejecting
// zoned literals and unmapping IPv4-mapped IPv6 forms.
func Parse(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return Normalize(ip)
}

// IsIPLiteral reports whether host parses as an IP literal (including zoned
// literals). Hostname validators use this to reject literal IP inputs.
func IsIPLiteral(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// IsPublicUnicast reports whether ip is a public global unicast address.
// Zoned, invalid, private, loopback, link-local, multicast, unspecified, and
// non-public special-use ranges (including their IPv4-mapped IPv6 forms)
// return false.
func IsPublicUnicast(ip netip.Addr) bool {
	norm, ok := Normalize(ip)
	if !ok {
		return false
	}
	if !norm.IsGlobalUnicast() || norm.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(norm) {
			return false
		}
	}
	return true
}

// IsPublicIPv4 reports whether ip normalizes to a public global unicast IPv4
// address.
func IsPublicIPv4(ip netip.Addr) bool {
	norm, ok := Normalize(ip)
	if !ok || !norm.Is4() {
		return false
	}
	return IsPublicUnicast(norm)
}

// IsDialableUnicast enforces the unconditional SSRF floor applied even when
// a network permits private and loopback peers. It rejects invalid, zoned,
// unspecified, multicast, link-local (169.254.0.0/16 and fe80::/10),
// 0.0.0.0/8, 255.255.255.255, NAT64 (64:ff9b::/96, 64:ff9b:1::/48), and
// deprecated IPv4-compatible IPv6 (::/96) addresses, including IPv4-mapped
// IPv6 forms. RFC 1918, ULA, and loopback addresses are permitted; callers
// enforcing loopback locality rules layer those checks on top.
func IsDialableUnicast(ip netip.Addr) bool {
	norm, ok := Normalize(ip)
	if !ok {
		return false
	}
	if norm.IsUnspecified() || norm.IsMulticast() {
		return false
	}
	if norm.IsLinkLocalUnicast() || norm.IsLinkLocalMulticast() || norm.IsInterfaceLocalMulticast() {
		return false
	}
	if norm.Is4() {
		octets := norm.As4()
		if octets[0] == 0 || octets == [4]byte{255, 255, 255, 255} {
			return false
		}
		return true
	}
	if norm.IsLoopback() {
		return true
	}
	for _, prefix := range nonDialableAliasPrefixes {
		if prefix.Contains(norm) {
			return false
		}
	}
	return true
}

// IsLoopback reports whether ip normalizes to a loopback address without a
// zone identifier.
func IsLoopback(ip netip.Addr) bool {
	norm, ok := Normalize(ip)
	return ok && norm.IsLoopback()
}

// IsLoopbackHost reports whether host is a literal loopback IP address
// without a zone identifier. Hostnames such as "localhost" return false.
func IsLoopbackHost(host string) bool {
	ip, ok := Parse(host)
	return ok && ip.IsLoopback()
}

// IsLoopbackRemote reports whether remoteAddr is a valid "host:port" string
// whose host is a literal loopback IP address without a zone identifier.
// Empty, bare, or malformed addresses return false.
func IsLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	return IsLoopbackHost(host)
}
