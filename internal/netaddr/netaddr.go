// Package netaddr centralizes IP literal normalization, public-unicast policy,
// unconditional SSRF floors, and loopback checks across IVNP layers.
package netaddr

import (
	"net"
	"net/netip"
	"strings"
)

// globalUnicastV6 is the IANA IPv6 Global Unicast allocation (2000::/3).
// Addresses outside this prefix (such as SIIT ::ffff:0:0:0/96, SRv6
// 5f00::/16, NAT64 64:ff9b::/96, discard 100::/64, deprecated site-local
// fec0::/10, and unallocated space) are never public Internet unicast hosts.
var globalUnicastV6 = netip.MustParsePrefix("2000::/3")

// nonPublicPrefixes lists IPv4 ranges and IPv6 sub-allocations within 2000::/3
// that look globally unicast to netip.Addr.IsGlobalUnicast() but are not
// reachable public Internet hosts.
//
// RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
// 203.0.113.0/24) and RFC 3849 (2001:db8::/32) are intentionally excluded
// because existing repository test fixtures and golden vectors use them as
// synthetic public addresses.
var nonPublicPrefixes = [12]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT shared space
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.88.99.0/24"), // deprecated 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking, often internal
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved
	netip.MustParsePrefix("2001::/32"),      // Teredo transition prefix
	netip.MustParsePrefix("2001:2::/48"),    // benchmarking IPv6 (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),   // ORCHID (RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),   // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2002::/16"),      // 6to4 transition prefix
	netip.MustParsePrefix("3fff::/20"),      // documentation IPv6 (RFC 9637)
}

// nonDialableAliasPrefixes lists IPv6 prefixes that can embed arbitrary IPv4
// addresses (such as 169.254.169.254 or 127.0.0.1) and bypass the SSRF floor.
var nonDialableAliasPrefixes = [6]netip.Prefix{
	netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("::ffff:0:0:0/96"), // SIIT IPv4-translated (RFC 2765)
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix
	netip.MustParsePrefix("2001::/32"),       // Teredo IPv4-embedding prefix
	netip.MustParsePrefix("2002::/16"),       // 6to4 IPv4-embedding prefix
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
	if norm.Is6() && !globalUnicastV6.Contains(norm) {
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
// 0.0.0.0/8, 255.255.255.255, and IPv4-embedding IPv6 translation prefixes
// (::/96, ::ffff:0:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 2001::/32,
// 2002::/16), including IPv4-mapped IPv6 forms. RFC 1918, ULA, and loopback
// addresses are permitted; callers enforcing loopback locality rules layer
// those checks on top.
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
// with a numeric TCP/UDP port (0..65535) whose host is a literal loopback IP
// address without a zone identifier. Empty, bare, or malformed addresses
// return false.
func IsLoopbackRemote(remoteAddr string) bool {
	host, port, err := net.SplitHostPort(remoteAddr)
	if err != nil || !validDecimalPort(port) {
		return false
	}
	return IsLoopbackHost(host)
}

// IsLocalhostName reports whether host (ignoring trailing DNS root dots) is
// "localhost" or a subdomain of ".localhost" using strict ASCII case folding.
func IsLocalhostName(host string) bool {
	for len(host) > 0 && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}
	const suffix = ".localhost"
	if len(host) == len("localhost") {
		return asciiEqualFold(host, "localhost")
	}
	if len(host) > len(suffix) {
		return asciiEqualFold(host[len(host)-len(suffix):], suffix)
	}
	return false
}

// ParseHostPort validates an ASCII-trimmed "host:port" target with a strict
// canonical decimal TCP/UDP port in 1..65535 (rejecting leading zeros and signs).
func ParseHostPort(addr string) (target, host, cleanHost string, port uint16, ok bool) {
	target = trimASCIISpace(addr)
	var portStr string
	var err error
	host, portStr, err = net.SplitHostPort(target)
	if err != nil {
		return "", "", "", 0, false
	}
	port, ok = parseStrictNonZeroPort(portStr)
	if !ok {
		return "", "", "", 0, false
	}
	cleanHost = strings.TrimRight(host, ".")
	if cleanHost == "" {
		return "", "", "", 0, false
	}
	return target, host, cleanHost, port, true
}

func trimASCIISpace(s string) string {
	start := 0
	for start < len(s) && isASCIISpace(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isASCIISpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// ParsePublicHostPort validates a "host:port" target (strict decimal port
// 1..65535) suitable for public-Internet dialing, rejecting localhost names,
// trailing-dot IP literals, zoned IPs, and non-public IP literals.
func ParsePublicHostPort(addr string) (target, cleanHost string, port uint16, ok bool) {
	var host string
	target, host, cleanHost, port, ok = ParseHostPort(addr)
	if !ok || IsLocalhostName(cleanHost) {
		return "", "", 0, false
	}
	if IsIPLiteral(host) || IsIPLiteral(cleanHost) {
		if cleanHost != host {
			return "", "", 0, false
		}
		ip, valid := Parse(host)
		if !valid || !IsPublicUnicast(ip) {
			return "", "", 0, false
		}
	}
	return target, cleanHost, port, true
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca := a[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		cb := b[i]
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func parseStrictNonZeroPort(port string) (uint16, bool) {
	if len(port) == 0 || len(port) > 5 || port[0] == '0' {
		return 0, false
	}
	var value uint32
	for i := range len(port) {
		c := port[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		value = value*10 + uint32(c-'0')
	}
	if value == 0 || value > 65535 {
		return 0, false
	}
	return uint16(value), true
}

func validDecimalPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	var value uint32
	for i := range len(port) {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		value = value*10 + uint32(c-'0')
	}
	return value <= 65535
}
