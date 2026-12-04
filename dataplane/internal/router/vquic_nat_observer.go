package router

import (
	"encoding/binary"
	"net"
	"net/netip"
	"time"
)

const (
	vquicNATMaxSamples = 16
	vquicNATSampleTTL  = 90 * time.Second
)

// VQUICNATMappingKind classifies the local UDP NAT mapping behavior observed
// passively across established VQUIC sessions on a single shared UDP socket.
type VQUICNATMappingKind uint8

const (
	// VQUICNATMappingUnknown indicates fewer than two distinct remote prefixes
	// have reported an observed external address within the freshness window, or
	// passive NAT observation is disabled (e.g., OutboundOnly mode).
	VQUICNATMappingUnknown VQUICNATMappingKind = iota
	// VQUICNATMappingEIM indicates Endpoint-Independent Mapping (Cone NAT or
	// direct public IP): a strict majority (>= 2 distinct prefixes) agrees on
	// one external IP:Port.
	VQUICNATMappingEIM
	// VQUICNATMappingIncompatible indicates Endpoint-Dependent Mapping
	// (Symmetric NAT) or multi-WAN load balancing: >= 2 distinct prefixes
	// disagree with no single IP:Port holding a strict majority.
	VQUICNATMappingIncompatible
)

func (k VQUICNATMappingKind) String() string {
	switch k {
	case VQUICNATMappingEIM:
		return "eim"
	case VQUICNATMappingIncompatible:
		return "incompatible"
	default:
		return "unknown"
	}
}

// VQUICNATSnapshot reports the current passive NAT classification for one
// address family.
type VQUICNATSnapshot struct {
	Kind        VQUICNATMappingKind
	External    netip.AddrPort
	PrefixCount int
	UpdatedAt   time.Time
}

type vquicNATPrefixKey [19]byte

type vquicNATSample struct {
	prefix        vquicNATPrefixKey
	observed      netip.AddrPort
	updatedAtNano int64
	updatedAt     time.Time
	used          bool
}

type vquicNATFamilyTable struct {
	entries [vquicNATMaxSamples]vquicNATSample
}

// vquicNATObserver maintains independent per-family (IPv4/IPv6) bounded
// observation tables for Sybil-resistant strict-majority NAT classification.
// Callers synchronize access under VQUICManager.mu.
type vquicNATObserver struct {
	v4 vquicNATFamilyTable
	v6 vquicNATFamilyTable
}

func (o *vquicNATObserver) reset() {
	clear(o.v4.entries[:])
	clear(o.v6.entries[:])
}

func vquicNATReporterKey(reporter netip.AddrPort, publicOnly bool) (vquicNATPrefixKey, bool) {
	var key vquicNATPrefixKey
	if !reporter.IsValid() || reporter.Port() == 0 {
		return key, false
	}
	rawIP := reporter.Addr()
	if !rawIP.IsValid() || rawIP.Zone() != "" {
		return key, false
	}
	ip := rawIP.Unmap()
	if !publicOnly && ip.IsLoopback() {
		// On local loopback testbeds where multiple relays share 127.0.0.1 with
		// distinct ports, distinguish reporters by full AddrPort.
		key[0] = 0xff
		a16 := ip.As16()
		copy(key[1:17], a16[:])
		binary.BigEndian.PutUint16(key[17:19], reporter.Port())
		return key, true
	}
	if ip.Is4() {
		a4 := ip.As4()
		key[0] = 4
		key[1] = a4[0]
		key[2] = a4[1]
		return key, true
	}
	a16 := ip.As16()
	key[0] = 6
	copy(key[1:5], a16[:4])
	return key, true
}

func (t *vquicNATFamilyTable) record(prefix vquicNATPrefixKey, observed netip.AddrPort, nowNano int64, now time.Time) {
	freeIdx := -1
	oldestIdx := -1
	oldestNano := int64(0)
	for i := range t.entries {
		e := &t.entries[i]
		if e.used && e.prefix == prefix {
			e.observed = observed
			e.updatedAtNano = nowNano
			e.updatedAt = now
			return
		}
		if !e.used {
			if freeIdx < 0 {
				freeIdx = i
			}
			continue
		}
		if oldestIdx < 0 || e.updatedAtNano < oldestNano {
			oldestNano = e.updatedAtNano
			oldestIdx = i
		}
	}
	slot := freeIdx
	if slot < 0 {
		slot = max(oldestIdx, 0)
	}
	t.entries[slot] = vquicNATSample{
		prefix:        prefix,
		observed:      observed,
		updatedAtNano: nowNano,
		updatedAt:     now,
		used:          true,
	}
}

func (t *vquicNATFamilyTable) snapshot(nowNano int64) VQUICNATSnapshot {
	ttlNano := int64(vquicNATSampleTTL)
	var live [vquicNATMaxSamples]int
	total := 0
	var latest time.Time
	for i := range t.entries {
		e := &t.entries[i]
		if !e.used {
			continue
		}
		if nowNano-e.updatedAtNano > ttlNano {
			*e = vquicNATSample{}
			continue
		}
		live[total] = i
		total++
		if e.updatedAt.After(latest) {
			latest = e.updatedAt
		}
	}
	if total < 2 {
		return VQUICNATSnapshot{
			Kind:        VQUICNATMappingUnknown,
			PrefixCount: total,
			UpdatedAt:   latest,
		}
	}

	var bestAddr netip.AddrPort
	bestCount := 0
	var bestUpdated time.Time
	for i := range total {
		cand := t.entries[live[i]].observed
		count := 0
		var candLatest time.Time
		for j := range total {
			ej := &t.entries[live[j]]
			if ej.observed == cand {
				count++
				if ej.updatedAt.After(candLatest) {
					candLatest = ej.updatedAt
				}
			}
		}
		if count > bestCount {
			bestCount = count
			bestAddr = cand
			bestUpdated = candLatest
		}
	}
	if bestCount >= 2 && bestCount*2 > total {
		return VQUICNATSnapshot{
			Kind:        VQUICNATMappingEIM,
			External:    bestAddr,
			PrefixCount: bestCount,
			UpdatedAt:   bestUpdated,
		}
	}
	return VQUICNATSnapshot{
		Kind:        VQUICNATMappingIncompatible,
		PrefixCount: total,
		UpdatedAt:   latest,
	}
}

func (o *vquicNATObserver) record(reporter, observed netip.AddrPort, publicOnly bool, nowNano int64, now time.Time) (prevKind VQUICNATMappingKind, next VQUICNATSnapshot, isIPv6, recorded bool) {
	if !observed.IsValid() || observed.Port() == 0 || !reporter.IsValid() || reporter.Port() == 0 {
		return VQUICNATMappingUnknown, VQUICNATSnapshot{}, false, false
	}
	rawObs := observed.Addr()
	rawRep := reporter.Addr()
	if !rawObs.IsValid() || rawObs.Zone() != "" || !rawRep.IsValid() || rawRep.Zone() != "" {
		return VQUICNATMappingUnknown, VQUICNATSnapshot{}, false, false
	}
	obsIP := rawObs.Unmap()
	repIP := rawRep.Unmap()
	// Prevent cross-family spoofing (e.g. an IPv6 relay poisoning the IPv4
	// /16 bucket with /32 keys, or an IPv4 relay forging an IPv6 observation).
	if repIP.Is6() != obsIP.Is6() {
		return VQUICNATMappingUnknown, VQUICNATSnapshot{}, false, false
	}
	normObs := netip.AddrPortFrom(obsIP, observed.Port())
	prefix, ok := vquicNATReporterKey(reporter, publicOnly)
	if !ok {
		return VQUICNATMappingUnknown, VQUICNATSnapshot{}, false, false
	}
	table := &o.v4
	if obsIP.Is6() {
		table = &o.v6
	}
	prev := table.snapshot(nowNano)
	table.record(prefix, normObs, nowNano, now)
	next = table.snapshot(nowNano)
	return prev.Kind, next, obsIP.Is6(), true
}

func (o *vquicNATObserver) snapshot(ipv6 bool, nowNano int64) VQUICNATSnapshot {
	if ipv6 {
		return o.v6.snapshot(nowNano)
	}
	return o.v4.snapshot(nowNano)
}

// safeVQUICExternalAddr enforces the unconditional SSRF floor applied to
// peer-reported external addresses (ObservedAddr, PeerTest, and DirectPunch)
// even on Dedicated/Direct networks whose PeerAddressPolicy allows RFC 1918.
// It rejects unspecified, multicast, broadcast, link-local (169.254.0.0/16 and
// fe80::/10), 0.0.0.0/8, and loopback unless localBound itself is loopback.
func safeVQUICExternalAddr(ip, localBound netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip.Is4() {
		octets := ip.As4()
		if octets[0] == 0 || octets == [4]byte{255, 255, 255, 255} {
			return false
		}
	}
	if ip.IsLoopback() {
		if !localBound.IsValid() || localBound.Zone() != "" {
			return false
		}
		lb := localBound.Unmap()
		return lb.IsLoopback() && ip.Is4() == lb.Is4()
	}
	return true
}

func (m *VQUICManager) localBoundAddrPort() netip.AddrPort {
	if m == nil {
		return netip.AddrPort{}
	}
	conn := m.currentConn()
	if conn == nil {
		return netip.AddrPort{}
	}
	if udpAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok && udpAddr != nil {
		ap := udpAddr.AddrPort()
		if ap.IsValid() {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
	}
	return netip.AddrPort{}
}

// AllowsPeerAddress reports whether ip passes both the unconditional SSRF floor
// and this VQUICManager's configured dialAddressPolicy.
func (m *VQUICManager) AllowsPeerAddress(ip netip.Addr) bool {
	if m == nil {
		return false
	}
	local := m.localBoundAddrPort().Addr()
	return safeVQUICExternalAddr(ip, local) && m.addressPolicy.allows(ip)
}

// AllowsPeerAddrPort reports whether ap passes SSRF checks, dialAddressPolicy,
// has a non-zero port, and does not point at this VQUICManager's own socket or
// observed external EIM endpoint.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) AllowsPeerAddrPort(ap netip.AddrPort) bool {
	if m == nil || !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	rawIP := ap.Addr()
	if !rawIP.IsValid() || rawIP.Zone() != "" {
		return false
	}
	norm := netip.AddrPortFrom(rawIP.Unmap(), ap.Port())
	local := m.localBoundAddrPort()
	if local.IsValid() {
		if norm == local {
			return false
		}
		if local.Addr().IsUnspecified() && norm.Port() == local.Port() && norm.Addr().IsLoopback() {
			return false
		}
	}
	if !m.outboundOnly {
		nowNano := m.nowNano()
		m.mu.Lock()
		var selfSnap VQUICNATSnapshot
		if norm.Addr().Is6() {
			selfSnap = m.natObserver.v6.snapshot(nowNano)
		} else {
			selfSnap = m.natObserver.v4.snapshot(nowNano)
		}
		m.mu.Unlock()
		if selfSnap.Kind == VQUICNATMappingEIM && selfSnap.External == norm {
			return false
		}
	}
	return safeVQUICExternalAddr(norm.Addr(), local.Addr()) && m.addressPolicy.allows(norm.Addr())
}

// NATSnapshot returns the current passive NAT mapping snapshot (preferring IPv4
// when available, falling back to IPv6). Always returns Unknown when OutboundOnly.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) NATSnapshot() VQUICNATSnapshot {
	if m == nil || m.outboundOnly {
		return VQUICNATSnapshot{Kind: VQUICNATMappingUnknown}
	}
	nowNano := m.nowNano()
	m.mu.Lock()
	v4 := m.natObserver.snapshot(false, nowNano)
	v6 := m.natObserver.snapshot(true, nowNano)
	m.mu.Unlock()
	if v4.Kind != VQUICNATMappingUnknown {
		return v4
	}
	if v6.Kind != VQUICNATMappingUnknown {
		return v6
	}
	if v4.PrefixCount >= v6.PrefixCount {
		return v4
	}
	return v6
}

// NATSnapshotForFamily returns the passive NAT mapping snapshot strictly for
// IPv6 (when ipv6 is true) or IPv4 (when ipv6 is false).
//
// +checklocksexclude:m.mu
func (m *VQUICManager) NATSnapshotForFamily(ipv6 bool) VQUICNATSnapshot {
	if m == nil || m.outboundOnly {
		return VQUICNATSnapshot{Kind: VQUICNATMappingUnknown}
	}
	nowNano := m.nowNano()
	m.mu.Lock()
	snap := m.natObserver.snapshot(ipv6, nowNano)
	m.mu.Unlock()
	return snap
}

// +checklocks:m.mu
func (m *VQUICManager) resetNATStateLocked() {
	m.natObserver.reset()
	m.natResetGen++
	if m.metrics != nil {
		m.metrics.SetTransportVQUICNATMappingKind(uint64(VQUICNATMappingUnknown))
	}
}

// ResetNATState clears passive NAT observations and in-flight Peer Test state
// (e.g., on network handover).
//
// +checklocksexclude:m.mu
func (m *VQUICManager) ResetNATState() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.resetNATStateLocked()
	probes := m.resetPeerTestStateLocked()
	m.mu.Unlock()
	m.wipeAndUnregisterProbes(probes)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) recordObservedAddr(reporter, observed netip.AddrPort, now time.Time, dialResetGen uint64) {
	if m == nil || m.outboundOnly || !observed.IsValid() || observed.Port() == 0 {
		return
	}
	if !m.AllowsPeerAddress(observed.Addr()) {
		return
	}
	nowNano := m.monoNano(now)
	publicOnly := m.addressPolicy == dialPublicAddresses
	m.mu.Lock()
	if m.closed || m.natResetGen != dialResetGen {
		m.mu.Unlock()
		return
	}
	prevKind, nextSnap, isIPv6, recorded := m.natObserver.record(reporter, observed, publicOnly, nowNano, now)
	if recorded && m.metrics != nil {
		v4 := m.natObserver.snapshot(false, nowNano)
		v6 := m.natObserver.snapshot(true, nowNano)
		primaryKind := v4.Kind
		if primaryKind == VQUICNATMappingUnknown {
			primaryKind = v6.Kind
		}
		m.metrics.IncTransportVQUICObservedAddrRecorded()
		m.metrics.SetTransportVQUICNATMappingKind(uint64(primaryKind))
	}
	m.mu.Unlock()
	if !recorded {
		return
	}
	if prevKind != nextSnap.Kind && m.logger != nil {
		family := "ipv4"
		if isIPv6 {
			family = "ipv6"
		}
		m.logger.Info("vquic passive NAT mapping updated",
			"family", family,
			"previous", prevKind.String(),
			"current", nextSnap.Kind.String(),
			"external", nextSnap.External.String(),
		)
	}
}
