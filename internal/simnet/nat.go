package simnet

import (
	"cmp"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// NATMappingBehavior selects how a virtual NAT assigns external endpoints for
// outbound UDP flows (RFC 4787 Section 4.1).
type NATMappingBehavior uint8

const (
	// NATMappingNone performs no address or port translation (direct WAN).
	NATMappingNone NATMappingBehavior = iota
	// NATMappingEIMPreserve implements Endpoint-Independent Mapping that
	// preserves the internal UDP port when available (e.g., standard home routers).
	NATMappingEIMPreserve
	// NATMappingEIMRandom implements Endpoint-Independent Mapping that assigns a
	// fresh randomized external port per internal endpoint.
	NATMappingEIMRandom
	// NATMappingEDMSequential implements Endpoint-Dependent (Symmetric) Mapping
	// that allocates sequential external ports per distinct remote AddrPort.
	NATMappingEDMSequential
	// NATMappingEDMRandom implements Endpoint-Dependent (Symmetric) Mapping that
	// allocates randomized external ports per distinct remote AddrPort.
	NATMappingEDMRandom
	// NATMappingMultiWAN models a multi-homed / carrier load-balanced NAT that
	// rotates external WAN IP addresses across distinct remote endpoints.
	NATMappingMultiWAN
)

// NATFilteringBehavior selects which inbound UDP packets a virtual NAT permits
// through an active mapping (RFC 4787 Section 5).
type NATFilteringBehavior uint8

const (
	// NATFilterEndpointIndependent (Full Cone) permits inbound packets from any
	// external IP and port once the mapping is open.
	NATFilterEndpointIndependent NATFilteringBehavior = iota
	// NATFilterAddressDependent (Address-Restricted Cone) permits inbound
	// packets only from external IPs the internal host previously sent to.
	NATFilterAddressDependent
	// NATFilterAddressAndPortDependent (Port-Restricted Cone) permits inbound
	// packets only from exact external (IP, Port) pairs previously sent to.
	NATFilterAddressAndPortDependent
)

// NATRefreshMode controls whether inbound packets refresh a mapping's idle TTL.
type NATRefreshMode uint8

const (
	NATRefreshOutboundOnly NATRefreshMode = iota
	NATRefreshBidirectional
)

const (
	defaultNATMappingTTL     = 30 * time.Second
	defaultNATConntrackLimit = 256
	natMinExternalPort       = 10000
	natMaxExternalPort       = 60000
)

// NATConfig parameterizes one virtual NAT gateway or standalone NATTable.
type NATConfig struct {
	WANAddr           netip.Addr
	ExtraWANAddrs     []netip.Addr
	LANPrefix         netip.Prefix
	Mapping           NATMappingBehavior
	Filtering         NATFilteringBehavior
	MappingTTL        time.Duration
	Refresh           NATRefreshMode
	Hairpinning       bool
	ConntrackLimit    int
	StaticUDPForwards map[uint16]netip.AddrPort
	StaticTCPForwards map[uint16]netip.AddrPort
	UDPBlocked        bool
	Seed              uint64
	// Parent optionally chains this NAT behind an upstream gateway (Double-NAT / CGNAT).
	Parent *NATGateway
}

// FullConeNATConfig returns an EIM Port-Preserving Full Cone NAT profile.
func FullConeNATConfig(wan netip.Addr, lan netip.Prefix) NATConfig {
	return NATConfig{
		WANAddr:     wan,
		LANPrefix:   lan,
		Mapping:     NATMappingEIMPreserve,
		Filtering:   NATFilterEndpointIndependent,
		MappingTTL:  defaultNATMappingTTL,
		Refresh:     NATRefreshBidirectional,
		Hairpinning: true,
	}
}

// AddressRestrictedNATConfig returns an EIM Random-Port Address-Restricted Cone profile.
func AddressRestrictedNATConfig(wan netip.Addr, lan netip.Prefix, seed uint64) NATConfig {
	return NATConfig{
		WANAddr:     wan,
		LANPrefix:   lan,
		Mapping:     NATMappingEIMRandom,
		Filtering:   NATFilterAddressDependent,
		MappingTTL:  defaultNATMappingTTL,
		Refresh:     NATRefreshOutboundOnly,
		Hairpinning: true,
		Seed:        seed,
	}
}

// PortRestrictedNATConfig returns an EIM Port-Preserving Port-Restricted Cone profile.
func PortRestrictedNATConfig(wan netip.Addr, lan netip.Prefix) NATConfig {
	return NATConfig{
		WANAddr:     wan,
		LANPrefix:   lan,
		Mapping:     NATMappingEIMPreserve,
		Filtering:   NATFilterAddressAndPortDependent,
		MappingTTL:  defaultNATMappingTTL,
		Refresh:     NATRefreshOutboundOnly,
		Hairpinning: false,
	}
}

// SymmetricNATConfig returns an EDM Random-Port Port-Restricted Symmetric NAT profile.
func SymmetricNATConfig(wan netip.Addr, lan netip.Prefix, seed uint64) NATConfig {
	return NATConfig{
		WANAddr:     wan,
		LANPrefix:   lan,
		Mapping:     NATMappingEDMRandom,
		Filtering:   NATFilterAddressAndPortDependent,
		MappingTTL:  defaultNATMappingTTL,
		Refresh:     NATRefreshOutboundOnly,
		Hairpinning: false,
		Seed:        seed,
	}
}

// MultiWANNATConfig returns a multi-WAN carrier load-balanced NAT profile.
func MultiWANNATConfig(wan1, wan2 netip.Addr, lan netip.Prefix, seed uint64) NATConfig {
	return NATConfig{
		WANAddr:       wan1,
		ExtraWANAddrs: []netip.Addr{wan2},
		LANPrefix:     lan,
		Mapping:       NATMappingMultiWAN,
		Filtering:     NATFilterAddressAndPortDependent,
		MappingTTL:    defaultNATMappingTTL,
		Refresh:       NATRefreshOutboundOnly,
		Hairpinning:   false,
		Seed:          seed,
	}
}

// UDPBlockedNATConfig returns a firewall profile that drops all UDP traffic.
func UDPBlockedNATConfig(wan netip.Addr, lan netip.Prefix) NATConfig {
	return NATConfig{
		WANAddr:    wan,
		LANPrefix:  lan,
		Mapping:    NATMappingEIMPreserve,
		Filtering:  NATFilterAddressAndPortDependent,
		MappingTTL: defaultNATMappingTTL,
		UDPBlocked: true,
	}
}

// NATStats reports deterministic counters for a virtual NAT table.
type NATStats struct {
	ActiveMappings int
	PeakMappings   int
	OutboundMapped uint64
	InboundAllowed uint64
	InboundDropped uint64
	Expired        uint64
	Evicted        uint64
}

type natFlowKey struct {
	internal netip.AddrPort
	// remote is zero for EIM modes and set to the destination AddrPort for EDM/MultiWAN.
	remote netip.AddrPort
}

type natMapping struct {
	key            natFlowKey
	external       netip.AddrPort
	expiresAt      time.Time
	lastUsed       time.Time
	allowedAddrs   map[netip.Addr]struct{}
	allowedTargets map[netip.AddrPort]struct{}
}

type natStaticReply struct {
	external  netip.AddrPort
	expiresAt time.Time
}

// NATTable implements a pure-Go RFC 4787 UDP/TCP NAT state machine shared by
// both simnet.NATGateway and userspace loopback NAT proxies in tests/e2e.
// Not goroutine-safe on its own; callers synchronize externally (or use SafeNATTable).
type NATTable struct {
	wanAddrs       []netip.Addr
	mapping        NATMappingBehavior
	filtering      NATFilteringBehavior
	ttl            time.Duration
	refresh        NATRefreshMode
	hairpinning    bool
	conntrackLimit int
	udpBlocked     bool

	staticUDP     map[uint16]netip.AddrPort
	staticTCP     map[uint16]netip.AddrPort
	staticReplies map[natFlowKey]natStaticReply

	byFlow map[natFlowKey]*natMapping
	byExt  map[netip.AddrPort]*natMapping

	rng          *rand.Rand
	nextSeqPort  uint16
	nextWANIndex int
	stats        NATStats
}

// NewNATTable constructs a standalone RFC 4787 NAT state machine from cfg.
func NewNATTable(cfg NATConfig) *NATTable {
	ttl := cfg.MappingTTL
	if ttl <= 0 {
		ttl = defaultNATMappingTTL
	}
	limit := cfg.ConntrackLimit
	if limit <= 0 {
		limit = defaultNATConntrackLimit
	}
	wans := make([]netip.Addr, 0, 1+len(cfg.ExtraWANAddrs))
	if cfg.WANAddr.IsValid() {
		wans = append(wans, cfg.WANAddr.Unmap())
	}
	for _, extra := range cfg.ExtraWANAddrs {
		if extra.IsValid() {
			u := extra.Unmap()
			if !slices.Contains(wans, u) {
				wans = append(wans, u)
			}
		}
	}
	staticUDP := make(map[uint16]netip.AddrPort, len(cfg.StaticUDPForwards))
	for port, target := range cfg.StaticUDPForwards {
		if target.IsValid() {
			staticUDP[port] = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
		}
	}
	staticTCP := make(map[uint16]netip.AddrPort, len(cfg.StaticTCPForwards))
	for port, target := range cfg.StaticTCPForwards {
		if target.IsValid() {
			staticTCP[port] = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
		}
	}
	seed := cmp.Or(cfg.Seed, uint64(1))
	return &NATTable{
		wanAddrs:       wans,
		mapping:        cfg.Mapping,
		filtering:      cfg.Filtering,
		ttl:            ttl,
		refresh:        cfg.Refresh,
		hairpinning:    cfg.Hairpinning,
		conntrackLimit: limit,
		udpBlocked:     cfg.UDPBlocked,
		staticUDP:      staticUDP,
		staticTCP:      staticTCP,
		staticReplies:  make(map[natFlowKey]natStaticReply),
		byFlow:         make(map[natFlowKey]*natMapping),
		byExt:          make(map[netip.AddrPort]*natMapping),
		rng:            rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
		nextSeqPort:    natMinExternalPort,
	}
}

// PrimaryWAN returns the gateway's primary WAN IP address.
func (t *NATTable) PrimaryWAN() netip.Addr {
	if len(t.wanAddrs) == 0 {
		return netip.Addr{}
	}
	return t.wanAddrs[0]
}

// OwnsWAN reports whether ip is one of this NAT's external WAN addresses.
func (t *NATTable) OwnsWAN(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return slices.Contains(t.wanAddrs, ip.Unmap())
}

// Hairpinning reports whether LAN-to-WAN-to-LAN loopback is permitted.
func (t *NATTable) Hairpinning() bool { return t.hairpinning }

// SetUDPBlocked toggles total UDP blocking (corporate firewall simulation).
func (t *NATTable) SetUDPBlocked(blocked bool) { t.udpBlocked = blocked }

// SetStaticUDPForward adds or removes (when !target.IsValid()) a static/UPnP UDP port forward.
func (t *NATTable) SetStaticUDPForward(extPort uint16, target netip.AddrPort) {
	if !target.IsValid() {
		delete(t.staticUDP, extPort)
		return
	}
	t.staticUDP[extPort] = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
}

// SetStaticTCPForward adds or removes (when !target.IsValid()) a static/UPnP TCP port forward.
func (t *NATTable) SetStaticTCPForward(extPort uint16, target netip.AddrPort) {
	if !target.IsValid() {
		delete(t.staticTCP, extPort)
		return
	}
	t.staticTCP[extPort] = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
}

// ForceRebind flushes all dynamic conntrack mappings and advances the port
// allocation cursor so subsequent outbound flows receive distinct external ports.
func (t *NATTable) ForceRebind() {
	t.stats.Expired += uint64(len(t.byFlow))
	clear(t.byFlow)
	clear(t.byExt)
	clear(t.staticReplies)
	t.stats.ActiveMappings = 0
	t.nextSeqPort += 137
	if t.nextSeqPort > natMaxExternalPort || t.nextSeqPort < natMinExternalPort {
		t.nextSeqPort = natMinExternalPort + 137
	}
}

// ChangeWANIP replaces the primary WAN IP address and flushes dynamic mappings.
func (t *NATTable) ChangeWANIP(newWAN netip.Addr) {
	if !newWAN.IsValid() {
		return
	}
	u := newWAN.Unmap()
	if len(t.wanAddrs) == 0 {
		t.wanAddrs = []netip.Addr{u}
	} else {
		t.wanAddrs[0] = u
	}
	t.ForceRebind()
}

// Stats returns a snapshot of NAT table counters.
func (t *NATTable) Stats() NATStats {
	s := t.stats
	s.ActiveMappings = len(t.byFlow) + len(t.staticReplies)
	return s
}

func (t *NATTable) expire(now time.Time) int {
	expired := 0
	for k, m := range t.byFlow {
		if !now.Before(m.expiresAt) {
			delete(t.byFlow, k)
			delete(t.byExt, m.external)
			expired++
		}
	}
	for k, r := range t.staticReplies {
		if !now.Before(r.expiresAt) {
			delete(t.staticReplies, k)
			expired++
		}
	}
	if expired > 0 {
		t.stats.Expired += uint64(expired)
		t.stats.ActiveMappings = len(t.byFlow) + len(t.staticReplies)
	}
	return expired
}

func (t *NATTable) evictOldestIfFull() {
	for len(t.byFlow)+len(t.staticReplies) >= t.conntrackLimit {
		var oldestKey natFlowKey
		var oldest *natMapping
		for k, m := range t.byFlow {
			older := oldest == nil || m.lastUsed.Before(oldest.lastUsed)
			tieOlder := oldest != nil && m.lastUsed.Equal(oldest.lastUsed) && m.external.Compare(oldest.external) < 0
			if older || tieOlder {
				oldest = m
				oldestKey = k
			}
		}
		if oldest == nil {
			// Fall back to evicting the earliest-expiring static reply entry.
			var oldestReplyKey natFlowKey
			var oldestReply natStaticReply
			hasReply := false
			for k, r := range t.staticReplies {
				if !hasReply || r.expiresAt.Before(oldestReply.expiresAt) {
					oldestReplyKey = k
					oldestReply = r
					hasReply = true
				}
			}
			if !hasReply {
				return
			}
			delete(t.staticReplies, oldestReplyKey)
			t.stats.Evicted++
			continue
		}
		delete(t.byFlow, oldestKey)
		delete(t.byExt, oldest.external)
		t.stats.Evicted++
	}
}

func (t *NATTable) flowKey(internal, remote netip.AddrPort) natFlowKey {
	switch t.mapping {
	case NATMappingEDMSequential, NATMappingEDMRandom, NATMappingMultiWAN:
		return natFlowKey{internal: internal, remote: remote}
	default:
		return natFlowKey{internal: internal}
	}
}

func (t *NATTable) allocExternal(internal netip.AddrPort) (netip.AddrPort, bool) {
	if len(t.wanAddrs) == 0 {
		return netip.AddrPort{}, false
	}
	wanIP := t.wanAddrs[0]
	if t.mapping == NATMappingMultiWAN && len(t.wanAddrs) > 1 {
		wanIP = t.wanAddrs[t.nextWANIndex%len(t.wanAddrs)]
		t.nextWANIndex++
	}

	isFree := func(ext netip.AddrPort) bool {
		if _, used := t.byExt[ext]; used {
			return false
		}
		if fwd, ok := t.staticUDP[ext.Port()]; ok && fwd != internal {
			return false
		}
		return true
	}

	if t.mapping == NATMappingEIMPreserve && internal.Port() != 0 {
		cand := netip.AddrPortFrom(wanIP, internal.Port())
		if isFree(cand) {
			return cand, true
		}
	}

	span := uint16(natMaxExternalPort - natMinExternalPort)
	switch t.mapping {
	case NATMappingEIMRandom, NATMappingEDMRandom:
		for range 512 {
			port := natMinExternalPort + uint16(t.rng.IntN(int(span)))
			if port == internal.Port() && t.mapping == NATMappingEIMRandom {
				// Guarantee EIMRandom actually alters the port so tests verify
				// code never assumes extPort == localPort.
				port++
			}
			cand := netip.AddrPortFrom(wanIP, port)
			if isFree(cand) {
				return cand, true
			}
		}
	}

	for range span {
		port := t.nextSeqPort
		t.nextSeqPort++
		if t.nextSeqPort >= natMaxExternalPort {
			t.nextSeqPort = natMinExternalPort
		}
		cand := netip.AddrPortFrom(wanIP, port)
		if isFree(cand) {
			return cand, true
		}
	}
	return netip.AddrPort{}, false
}

// TranslateOutbound translates an outbound UDP packet from internal -> remote,
// creating or refreshing conntrack state according to RFC 4787 mapping rules.
func (t *NATTable) TranslateOutbound(internal, remote netip.AddrPort, now time.Time) (netip.AddrPort, bool) {
	if t.udpBlocked {
		return netip.AddrPort{}, false
	}
	if t.mapping == NATMappingNone {
		return internal, true
	}
	t.expire(now)
	normInt := netip.AddrPortFrom(internal.Addr().Unmap(), internal.Port())
	normRem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	replyKey := natFlowKey{internal: normInt, remote: normRem}
	if reply, ok := t.staticReplies[replyKey]; ok {
		reply.expiresAt = now.Add(t.ttl)
		t.staticReplies[replyKey] = reply
		return reply.external, true
	}
	key := t.flowKey(normInt, normRem)

	m, ok := t.byFlow[key]
	if !ok {
		t.evictOldestIfFull()
		ext, allocOK := t.allocExternal(normInt)
		if !allocOK {
			return netip.AddrPort{}, false
		}
		m = &natMapping{
			key:            key,
			external:       ext,
			allowedAddrs:   make(map[netip.Addr]struct{}, 4),
			allowedTargets: make(map[netip.AddrPort]struct{}, 4),
		}
		t.byFlow[key] = m
		t.byExt[ext] = m
		t.stats.OutboundMapped++
		t.stats.ActiveMappings = len(t.byFlow) + len(t.staticReplies)
		if t.stats.ActiveMappings > t.stats.PeakMappings {
			t.stats.PeakMappings = t.stats.ActiveMappings
		}
	}
	m.lastUsed = now
	m.expiresAt = now.Add(t.ttl)
	m.allowedAddrs[normRem.Addr()] = struct{}{}
	m.allowedTargets[normRem] = struct{}{}
	return m.external, true
}

// TranslateInbound translates an inbound UDP packet from remote -> external,
// enforcing static forwards and RFC 4787 filtering rules.
func (t *NATTable) TranslateInbound(remote, external netip.AddrPort, now time.Time) (netip.AddrPort, bool) {
	if t.udpBlocked {
		t.stats.InboundDropped++
		return netip.AddrPort{}, false
	}
	if t.mapping == NATMappingNone {
		t.stats.InboundAllowed++
		return external, true
	}
	t.expire(now)
	normRem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	normExt := netip.AddrPortFrom(external.Addr().Unmap(), external.Port())

	if target, ok := t.staticUDP[normExt.Port()]; ok && t.OwnsWAN(normExt.Addr()) {
		replyKey := natFlowKey{internal: target, remote: normRem}
		if _, exists := t.staticReplies[replyKey]; !exists && len(t.byFlow)+len(t.staticReplies) >= t.conntrackLimit {
			t.evictOldestIfFull()
		}
		if len(t.byFlow)+len(t.staticReplies) < t.conntrackLimit || t.staticReplies[replyKey].external.IsValid() {
			t.staticReplies[replyKey] = natStaticReply{
				external:  normExt,
				expiresAt: now.Add(t.ttl),
			}
			t.stats.ActiveMappings = len(t.byFlow) + len(t.staticReplies)
			if t.stats.ActiveMappings > t.stats.PeakMappings {
				t.stats.PeakMappings = t.stats.ActiveMappings
			}
		}
		t.stats.InboundAllowed++
		return target, true
	}

	m, ok := t.byExt[normExt]
	if !ok {
		t.stats.InboundDropped++
		return netip.AddrPort{}, false
	}
	switch t.filtering {
	case NATFilterEndpointIndependent:
		// Any external sender permitted.
	case NATFilterAddressDependent:
		if _, seen := m.allowedAddrs[normRem.Addr()]; !seen {
			t.stats.InboundDropped++
			return netip.AddrPort{}, false
		}
	case NATFilterAddressAndPortDependent:
		if _, seen := m.allowedTargets[normRem]; !seen {
			t.stats.InboundDropped++
			return netip.AddrPort{}, false
		}
	}
	if t.refresh == NATRefreshBidirectional {
		m.lastUsed = now
		m.expiresAt = now.Add(t.ttl)
	}
	t.stats.InboundAllowed++
	return m.key.internal, true
}

// TranslateInboundTCP resolves an inbound TCP destination through static TCP
// port forwards. Dynamic inbound TCP without a forward is refused.
func (t *NATTable) TranslateInboundTCP(external netip.AddrPort) (netip.AddrPort, bool) {
	if t.mapping == NATMappingNone {
		return external, true
	}
	normExt := netip.AddrPortFrom(external.Addr().Unmap(), external.Port())
	if target, ok := t.staticTCP[normExt.Port()]; ok && t.OwnsWAN(normExt.Addr()) {
		return target, true
	}
	return netip.AddrPort{}, false
}

// SafeNATTable wraps NATTable with a mutex for concurrent userspace NAT proxies
// (such as tests/e2e/nat_test.go over real OS loopback UDP sockets).
type SafeNATTable struct {
	mu sync.Mutex
	// +checklocks:mu
	table *NATTable
}

// NewSafeNATTable constructs a concurrency-safe NATTable.
func NewSafeNATTable(cfg NATConfig) *SafeNATTable {
	return &SafeNATTable{table: NewNATTable(cfg)}
}

func (s *SafeNATTable) TranslateOutbound(internal, remote netip.AddrPort, now time.Time) (netip.AddrPort, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.table.TranslateOutbound(internal, remote, now)
}

func (s *SafeNATTable) TranslateInbound(remote, external netip.AddrPort, now time.Time) (netip.AddrPort, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.table.TranslateInbound(remote, external, now)
}

func (s *SafeNATTable) ForceRebind() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.table.ForceRebind()
}

func (s *SafeNATTable) Stats() NATStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.table.Stats()
}

// NATGateway attaches a virtual NATTable to a simnet.Network, giving LAN hosts
// private addresses behind one or more WAN addresses (with optional chaining
// onto a parent gateway for Double-NAT / CGNAT topologies).
type NATGateway struct {
	net       *Network
	parent    *NATGateway
	lanPrefix netip.Prefix
	nextLAN   uint32    // guarded by net.mu
	table     *NATTable // guarded by net.mu
}

// AddNAT registers a virtual NAT gateway on n. If cfg.Parent is non-nil and
// cfg.WANAddr is invalid, the gateway allocates its outer IP from cfg.Parent's
// LAN prefix automatically (modeling Home NAT behind ISP CGNAT).
func (n *Network) AddNAT(cfg NATConfig) *NATGateway {
	n.mu.Lock()
	defer n.mu.Unlock()
	if cfg.Parent != nil && !cfg.WANAddr.IsValid() {
		addr, ok := n.allocFromPrefixLocked(cfg.Parent.lanPrefix, &cfg.Parent.nextLAN)
		if !ok {
			return nil
		}
		cfg.WANAddr = addr
	}
	if !cfg.WANAddr.IsValid() {
		addr, ok := n.allocAddrLocked()
		if !ok {
			return nil
		}
		cfg.WANAddr = addr
	}
	if !cfg.LANPrefix.IsValid() {
		cfg.LANPrefix = netip.MustParsePrefix("192.168.1.0/24")
	}
	if cfg.Seed == 0 {
		cfg.Seed = n.seed ^ uint64(len(n.nats)+1)*0x9e3779b97f4a7c15
	}
	table := NewNATTable(cfg)
	for _, wan := range table.wanAddrs {
		if _, used := n.hosts[wan]; used {
			return nil
		}
		if _, used := n.nats[wan]; used {
			return nil
		}
	}
	gw := &NATGateway{
		net:       n,
		parent:    cfg.Parent,
		lanPrefix: cfg.LANPrefix,
		nextLAN:   2, // reserve .1 for gateway
		table:     table,
	}
	for _, wan := range table.wanAddrs {
		n.nats[wan] = gw
		if cfg.Parent != nil {
			n.hostNAT[wan] = cfg.Parent
		}
	}
	return gw
}

// WANAddr returns the gateway's primary external WAN address.
func (g *NATGateway) WANAddr() netip.Addr {
	g.net.mu.Lock()
	defer g.net.mu.Unlock()
	return g.table.PrimaryWAN()
}

// OutermostWANAddr walks any parent NAT chain (Double-NAT / CGNAT) and returns
// the public WAN address visible to external internet peers.
func (g *NATGateway) OutermostWANAddr() netip.Addr {
	g.net.mu.Lock()
	defer g.net.mu.Unlock()
	cur := g
	for cur.parent != nil {
		cur = cur.parent
	}
	return cur.table.PrimaryWAN()
}

// Host allocates a new LAN host behind g using the next address in g's LANPrefix.
func (g *NATGateway) Host(name string) *Host {
	n := g.net
	n.mu.Lock()
	defer n.mu.Unlock()
	addr, ok := n.allocFromPrefixLocked(g.lanPrefix, &g.nextLAN)
	if !ok {
		return nil
	}
	h := &Host{net: n, name: name, addr: addr, nextPort: 32768, nextDial: 61000}
	n.hosts[addr] = h
	n.hostNAT[addr] = g
	return h
}

// HostAt registers a LAN host at a specific address behind g.
func (g *NATGateway) HostAt(name string, addr netip.Addr) *Host {
	n := g.net
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, used := n.hosts[addr]; used {
		return nil
	}
	if _, used := n.nats[addr]; used {
		return nil
	}
	h := &Host{net: n, name: name, addr: addr, nextPort: 32768, nextDial: 61000}
	n.hosts[addr] = h
	n.hostNAT[addr] = g
	return h
}

// ForceRebind flushes all dynamic mappings on g and shifts its port cursor.
func (g *NATGateway) ForceRebind() {
	g.net.mu.Lock()
	defer g.net.mu.Unlock()
	g.table.ForceRebind()
}

// ChangeWANIP switches g's primary WAN IP and updates the network routing table.
func (g *NATGateway) ChangeWANIP(newWAN netip.Addr) {
	if !newWAN.IsValid() {
		return
	}
	n := g.net
	n.mu.Lock()
	defer n.mu.Unlock()
	oldWAN := g.table.PrimaryWAN()
	if oldWAN.IsValid() && n.nats[oldWAN] == g {
		delete(n.nats, oldWAN)
	}
	g.table.ChangeWANIP(newWAN)
	u := newWAN.Unmap()
	n.nats[u] = g
	if g.parent != nil {
		delete(n.hostNAT, oldWAN)
		n.hostNAT[u] = g.parent
	}
}

// SetUDPBlocked toggles total UDP blocking on g.
func (g *NATGateway) SetUDPBlocked(blocked bool) {
	g.net.mu.Lock()
	defer g.net.mu.Unlock()
	g.table.SetUDPBlocked(blocked)
}

// SetStaticUDPForward adds or removes a static/UPnP UDP port forward on g.
func (g *NATGateway) SetStaticUDPForward(extPort uint16, target netip.AddrPort) {
	g.net.mu.Lock()
	defer g.net.mu.Unlock()
	g.table.SetStaticUDPForward(extPort, target)
}

// SetStaticTCPForward adds or removes a static/UPnP TCP port forward on g.
func (g *NATGateway) SetStaticTCPForward(extPort uint16, target netip.AddrPort) {
	g.net.mu.Lock()
	defer g.net.mu.Unlock()
	g.table.SetStaticTCPForward(extPort, target)
}

// Stats returns a snapshot of g's NAT counters.
func (g *NATGateway) Stats() NATStats {
	g.net.mu.Lock()
	defer g.net.mu.Unlock()
	return g.table.Stats()
}

// +checklocks:n.mu
func (n *Network) allocFromPrefixLocked(prefix netip.Prefix, cursor *uint32) (netip.Addr, bool) {
	base := prefix.Masked().Addr()
	for range 65534 {
		addr := addAddr(base, *cursor)
		*cursor++
		if !prefix.Contains(addr) {
			return netip.Addr{}, false
		}
		if _, used := n.hosts[addr]; !used {
			if _, natUsed := n.nats[addr]; !natUsed {
				return addr, true
			}
		}
	}
	return netip.Addr{}, false
}

// wanAddrLocked resolves the outermost WAN IP for a host address (returns addr
// unchanged if addr is not behind a NATGateway).
//
// +checklocks:n.mu
func (n *Network) wanAddrLocked(addr netip.Addr) netip.Addr {
	if len(n.hostNAT) == 0 {
		return addr
	}
	cur := addr.Unmap()
	for range 8 {
		gw, ok := n.hostNAT[cur]
		if !ok || gw == nil {
			return cur
		}
		wan := gw.table.PrimaryWAN()
		if !wan.IsValid() || wan == cur {
			return cur
		}
		cur = wan
	}
	return cur
}

// translateOutboundUDPLocked walks any NAT chain from internal src toward dst.
// Returns (translatedSrc, deliveredDst, sameLAN, hairpinGW, ok).
// When hairpinGW is non-nil, inbound NAT translation runs at delivery time
// (after link loss/partition sampling).
//
// +checklocks:n.mu
func (n *Network) translateOutboundUDPLocked(src, dst netip.AddrPort, now time.Time) (netip.AddrPort, netip.AddrPort, bool, *NATGateway, bool) {
	if len(n.hostNAT) == 0 {
		return src, dst, false, nil, true
	}
	curSrc := src
	dstAddr := dst.Addr().Unmap()
	for range 8 {
		gw := n.hostNAT[curSrc.Addr().Unmap()]
		if gw == nil {
			return curSrc, dst, false, nil, true
		}
		// Same-LAN direct delivery bypasses NAT translation only when both
		// endpoints belong to the exact same NAT gateway.
		if n.hostNAT[dstAddr] == gw {
			return curSrc, dst, true, nil, true
		}
		// Hairpinning check: destination targets this gateway's own WAN IP.
		if gw.table.OwnsWAN(dstAddr) {
			if !gw.table.Hairpinning() {
				n.emitLocked(EventNATDrop, ProtoUDP, curSrc, dst, 0)
				return netip.AddrPort{}, netip.AddrPort{}, false, nil, false
			}
			extSrc, ok := gw.table.TranslateOutbound(curSrc, dst, now)
			if !ok {
				n.emitLocked(EventNATDrop, ProtoUDP, curSrc, dst, 0)
				return netip.AddrPort{}, netip.AddrPort{}, false, nil, false
			}
			if extSrc != curSrc {
				n.emitLocked(EventNATMap, ProtoUDP, curSrc, extSrc, 0)
			}
			return extSrc, dst, false, gw, true
		}
		extSrc, ok := gw.table.TranslateOutbound(curSrc, dst, now)
		if !ok {
			n.emitLocked(EventNATDrop, ProtoUDP, curSrc, dst, 0)
			return netip.AddrPort{}, netip.AddrPort{}, false, nil, false
		}
		if extSrc == curSrc {
			return curSrc, dst, false, nil, true
		}
		n.emitLocked(EventNATMap, ProtoUDP, curSrc, extSrc, 0)
		curSrc = extSrc
	}
	return curSrc, dst, false, nil, true
}

// translateInboundUDPLocked walks any NAT chain inward from WAN dst toward a
// LAN socket, enforcing that private hosts behind a NAT are never reachable
// directly without traversing their owning NAT gateway chain.
//
// +checklocks:n.mu
func (n *Network) translateInboundUDPLocked(src, dst netip.AddrPort, sameLAN bool, now time.Time) (netip.AddrPort, bool) {
	if len(n.nats) == 0 && len(n.hostNAT) == 0 {
		return dst, true
	}
	if sameLAN {
		return dst, true
	}
	curDst := dst
	var lastGW *NATGateway
	for range 8 {
		dstAddr := curDst.Addr().Unmap()
		if owner := n.hostNAT[dstAddr]; owner != lastGW {
			n.emitLocked(EventNATDrop, ProtoUDP, src, curDst, 0)
			return netip.AddrPort{}, false
		}
		gw := n.nats[dstAddr]
		if gw == nil {
			return curDst, true
		}
		nextDst, ok := gw.table.TranslateInbound(src, curDst, now)
		if !ok {
			n.emitLocked(EventNATDrop, ProtoUDP, src, curDst, 0)
			return netip.AddrPort{}, false
		}
		lastGW = gw
		if nextDst == curDst {
			return curDst, true
		}
		curDst = nextDst
	}
	return curDst, true
}

// resolveInboundTCPLocked walks any NAT chain inward for static TCP forwards
// while blocking direct external connections to private LAN addresses behind a NAT.
//
// +checklocks:n.mu
func (n *Network) resolveInboundTCPLocked(srcHostAddr netip.Addr, dst netip.AddrPort) (netip.AddrPort, bool) {
	if len(n.nats) == 0 && len(n.hostNAT) == 0 {
		return dst, true
	}
	srcOwner := n.hostNAT[srcHostAddr.Unmap()]
	dstAddr := dst.Addr().Unmap()
	if srcOwner != nil && n.hostNAT[dstAddr] == srcOwner {
		return dst, true
	}
	// Hairpin TCP dial to our own gateway's WAN IP.
	if srcOwner != nil && srcOwner.table.OwnsWAN(dstAddr) && !srcOwner.table.Hairpinning() {
		return netip.AddrPort{}, false
	}
	curDst := dst
	var lastGW *NATGateway
	for range 8 {
		curAddr := curDst.Addr().Unmap()
		if owner := n.hostNAT[curAddr]; owner != lastGW {
			return netip.AddrPort{}, false
		}
		gw := n.nats[curAddr]
		if gw == nil {
			return curDst, true
		}
		nextDst, ok := gw.table.TranslateInboundTCP(curDst)
		if !ok {
			return netip.AddrPort{}, false
		}
		lastGW = gw
		if nextDst == curDst {
			return curDst, true
		}
		curDst = nextDst
	}
	return curDst, true
}
