package main

import (
	"net"
	"net/netip"
	"slices"
	"strconv"

	"gosuda.org/ivnp/internal/netaddr"
)

// maxProbeDialsPerPeer bounds the TCP dials one probe may spend on a single
// RouterInfo, which an untrusted publisher can fill with many addresses.
const maxProbeDialsPerPeer = 4

// isProbeableAddr reports whether ip is a public global unicast address. RouterInfo
// addresses are attacker-controlled, so private, loopback, link-local, CGNAT,
// ULA, multicast, reserved, transition, discard, NAT64, zoned, and IPv4-mapped
// IPv6 forms of them are rejected.
func isProbeableAddr(ip netip.Addr) bool {
	return netaddr.IsPublicUnicast(ip)
}

// probeTargets returns up to maxProbeDialsPerPeer distinct "ip:port" TCP
// targets built from the public addresses in ips and the given ports.
func probeTargets(ips []netip.Addr, ports []uint16) []string {
	var targets []string
	for _, rawIP := range ips {
		ip, ok := netaddr.Normalize(rawIP)
		if !ok || !netaddr.IsPublicUnicast(ip) {
			continue
		}
		for _, port := range ports {
			if port == 0 {
				continue
			}
			target := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
			if slices.Contains(targets, target) {
				continue
			}
			targets = append(targets, target)
			if len(targets) == maxProbeDialsPerPeer {
				return targets
			}
		}
	}
	return targets
}
