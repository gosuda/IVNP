package router

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"

	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/netaddr"
	"gosuda.org/ivnp/internal/pool"
)

const (
	vquicPeerTestTranscriptPrefix = "ivnp-vquic-peertest-v1"
	vquicPeerTestHKDFInfo         = "ivnp-vquic-peertest-probe-v1"

	vquicPeerTestProbeTTL           = 5 * time.Second
	vquicPeerTestFailedBobTTL       = 5 * time.Minute
	vquicPeerTestRolloutFallback    = 30 * time.Second
	vquicPeerTestDedupTTL           = 15 * time.Second
	vquicPeerTestDedupCap           = 64
	vquicPeerTestMaxPendingProbes   = 12
	vquicPeerTestMaxFailedBobs      = 16
	vquicPeerTestRateWindowDuration = time.Minute
	vquicPeerTestBobPerAliceLimit   = 4
	vquicPeerTestBobGlobalLimit     = 16
	vquicPeerTestCharliePerBobCap   = 8
	vquicPeerTestCharlieSub24Cap    = 4
	vquicPeerTestCharlieGlobalCap   = 16
	vquicPeerTestRateTableCap       = 128
	vquicPeerTestCIDRetryAttempts   = 4
	vquicPeerTestPlainMinLen        = 80
	vquicPeerTestPlainSpan          = 49 // 80..128 bytes plaintext -> 107..155B UDP
	vquicPeerTestRequestLen         = 8 + 32 + 2
	vquicPeerTestRelayV4Len         = 8 + 32 + 1 + 4 + 2
	vquicPeerTestRelayV6Len         = 8 + 32 + 1 + 16 + 2
	vquicPeerTestAckRejectLen       = 8 + 1
	vquicPeerTestAckAcceptLen       = 8 + 1 + 32
	vquicPeerTestMaxCharlieRIBytes  = vquicTargetPayload - 64
)

// vquicPendingProbe tracks one outstanding out-of-session 3-party Peer Test
// probe expected from Charlie. Its mutex is strictly independent of
// VQUICManager.mu: callers look up *vquicPendingProbe under m.mu.RLock(),
// release m.mu, and only then acquire probe.mu.
type vquicPendingProbe struct {
	probeCID                 [dataplanevquic.ConnIDLen]byte
	bobPeer                  foundation.Hash
	bobRemote                netip.AddrPort
	bobPrefix                vquicNATPrefixKey
	expectedTarget           netip.AddrPort
	hasDistinctPublishedPort bool
	createdAtNano            int64
	expiresAtNano            int64

	mu sync.Mutex
	// +checklocks:mu
	cipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	charlieHash foundation.Hash
	// +checklocks:mu
	hasAck bool
	// +checklocks:mu
	accepted bool
	// +checklocks:mu
	consumed bool
	// +checklocks:mu
	hasDeferred bool
	// +checklocks:mu
	deferredSig [dataplanevquic.PeerTestMaxBodyLen]byte
	// +checklocks:mu
	deferredSigLen uint8
	// +checklocks:mu
	deferredFrom netip.AddrPort
}

type vquicPeerTestDedupKey struct {
	peer     foundation.Hash
	probeCID [dataplanevquic.ConnIDLen]byte
}

type vquicPeerTestDedupEntry struct {
	key       vquicPeerTestDedupKey
	expiresAt int64
	occupied  bool
}

type vquicPeerTestDedupRing struct {
	entries [vquicPeerTestDedupCap]vquicPeerTestDedupEntry
	next    int
}

func (r *vquicPeerTestDedupRing) seenOrRecord(key vquicPeerTestDedupKey, nowNano int64) bool {
	freeIdx := -1
	for i := range r.entries {
		e := &r.entries[i]
		if !e.occupied {
			if freeIdx < 0 {
				freeIdx = i
			}
			continue
		}
		if nowNano >= e.expiresAt {
			*e = vquicPeerTestDedupEntry{}
			if freeIdx < 0 {
				freeIdx = i
			}
			continue
		}
		if e.key == key {
			return true
		}
	}
	slot := freeIdx
	if slot < 0 {
		slot = r.next
		r.next = (r.next + 1) % vquicPeerTestDedupCap
	}
	r.entries[slot] = vquicPeerTestDedupEntry{
		key:       key,
		expiresAt: nowNano + int64(vquicPeerTestDedupTTL),
		occupied:  true,
	}
	return false
}

func (r *vquicPeerTestDedupRing) reset() {
	clear(r.entries[:])
	r.next = 0
}

type vquicPeerTestRateWindow struct {
	timestamps []int64
	head       int
}

func newVQUICPeerTestRateWindow(limit int) vquicPeerTestRateWindow {
	return vquicPeerTestRateWindow{timestamps: make([]int64, limit)}
}

func (w *vquicPeerTestRateWindow) canAllow(nowNano int64) bool {
	if len(w.timestamps) == 0 {
		return false
	}
	oldest := w.timestamps[w.head]
	return oldest == 0 || nowNano-oldest >= int64(vquicPeerTestRateWindowDuration)
}

func (w *vquicPeerTestRateWindow) record(nowNano int64) {
	if len(w.timestamps) == 0 {
		return
	}
	w.timestamps[w.head] = nowNano
	w.head = (w.head + 1) % len(w.timestamps)
}

func (w *vquicPeerTestRateWindow) lastUsedNano() int64 {
	if len(w.timestamps) == 0 {
		return 0
	}
	lastIdx := (w.head + len(w.timestamps) - 1) % len(w.timestamps)
	return w.timestamps[lastIdx]
}

func (w *vquicPeerTestRateWindow) reset() {
	clear(w.timestamps)
	w.head = 0
}

type vquicPeerTestSubnetKey [7]byte // [0]=4 + /24 (3B) or [0]=6 + /48 (6B)

func vquicPeerTestTargetSubnet(ip netip.Addr) vquicPeerTestSubnetKey {
	var k vquicPeerTestSubnetKey
	u := ip.Unmap()
	if u.Is4() {
		a4 := u.As4()
		k[0] = 4
		copy(k[1:4], a4[:3])
		return k
	}
	a16 := u.As16()
	k[0] = 6
	copy(k[1:7], a16[:6])
	return k
}

type vquicPeerTestState struct {
	pendingProbes map[[dataplanevquic.ConnIDLen]byte]*vquicPendingProbe

	armedAtNano        int64
	completedOutbounds int
	helperObserved     bool
	unavailableFired   bool
	rolloutEvaluated   bool
	failedBobs         map[vquicNATPrefixKey]int64
	rejectedBobs       map[vquicNATPrefixKey]int64

	bobDedup     vquicPeerTestDedupRing
	charlieDedup vquicPeerTestDedupRing

	bobPerAlice   map[foundation.Hash]*vquicPeerTestRateWindow
	bobGlobal     vquicPeerTestRateWindow
	charliePerBob map[foundation.Hash]*vquicPeerTestRateWindow
	charlieSub24  map[vquicPeerTestSubnetKey]*vquicPeerTestRateWindow
	charlieGlobal vquicPeerTestRateWindow
}

func newVQUICPeerTestState() vquicPeerTestState {
	return vquicPeerTestState{
		pendingProbes: make(map[[dataplanevquic.ConnIDLen]byte]*vquicPendingProbe),
		failedBobs:    make(map[vquicNATPrefixKey]int64),
		rejectedBobs:  make(map[vquicNATPrefixKey]int64),
		bobPerAlice:   make(map[foundation.Hash]*vquicPeerTestRateWindow),
		bobGlobal:     newVQUICPeerTestRateWindow(vquicPeerTestBobGlobalLimit),
		charliePerBob: make(map[foundation.Hash]*vquicPeerTestRateWindow),
		charlieSub24:  make(map[vquicPeerTestSubnetKey]*vquicPeerTestRateWindow),
		charlieGlobal: newVQUICPeerTestRateWindow(vquicPeerTestCharlieGlobalCap),
	}
}

func canAllowKeyedRate[K comparable](table map[K]*vquicPeerTestRateWindow, key K, nowNano int64) bool {
	win := table[key]
	if win == nil {
		return true
	}
	return win.canAllow(nowNano)
}

func recordKeyedRate[K comparable](table map[K]*vquicPeerTestRateWindow, key K, limit int, nowNano int64) {
	win := table[key]
	if win == nil {
		if len(table) >= vquicPeerTestRateTableCap {
			var oldestKey K
			var oldestUsed int64
			hasOldest := false
			for k, w := range table {
				lastUsed := w.lastUsedNano()
				if lastUsed == 0 || nowNano-lastUsed >= int64(vquicPeerTestRateWindowDuration) {
					delete(table, k)
					continue
				}
				if !hasOldest || lastUsed < oldestUsed {
					oldestKey, oldestUsed, hasOldest = k, lastUsed, true
				}
			}
			if len(table) >= vquicPeerTestRateTableCap && hasOldest {
				delete(table, oldestKey)
			}
		}
		w := newVQUICPeerTestRateWindow(limit)
		win = &w
		table[key] = win
	}
	win.record(nowNano)
}

func (m *VQUICManager) registerCID(cid [dataplanevquic.ConnIDLen]byte) bool {
	if r, ok := m.currentConn().(vquicCIDRegistrar); ok {
		return r.RegisterVQUICCID(cid)
	}
	return true
}

func buildPeerTestTranscript(
	dst []byte,
	networkID uint8,
	probeCID [dataplanevquic.ConnIDLen]byte,
	bobHash foundation.Hash,
	charlieHash foundation.Hash,
	target netip.AddrPort,
) ([]byte, bool) {
	if !target.IsValid() || target.Port() == 0 {
		return nil, false
	}
	ip, ok := netaddr.Normalize(target.Addr())
	if !ok {
		return nil, false
	}
	out := append(dst[:0], vquicPeerTestTranscriptPrefix...)
	out = append(out, networkID)
	out = append(out, probeCID[:]...)
	out = append(out, bobHash[:]...)
	out = append(out, charlieHash[:]...)
	if ip.Is4() {
		a4 := ip.As4()
		out = append(out, 4)
		out = append(out, a4[:]...)
	} else {
		a16 := ip.As16()
		out = append(out, 6)
		out = append(out, a16[:]...)
	}
	out = binary.BigEndian.AppendUint16(out, target.Port())
	return out, true
}

func derivePeerTestProbeCipher(probeKey [32]byte, probeCID [dataplanevquic.ConnIDLen]byte) (*dataplanevquic.PacketCipher, error) {
	secret, err := hkdf.Key(sha256.New, probeKey[:], probeCID[:], vquicPeerTestHKDFInfo, 32)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	var key [32]byte
	copy(key[:], secret)
	defer clear(key[:])
	return dataplanevquic.NewChaChaPacketCipher(key, false)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) currentContext() context.Context {
	if rt := m.runtimeState.Load(); rt != nil {
		return rt.ctx
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	return ctx
}

// TriggerPeerTest arms the authenticated 3-party VQUIC Peer Test flow and
// immediately initiates a probe against an eligible connected helper if one is
// available. Returns true if an immediate probe was started or Peer Test is now
// armed awaiting helper sessions.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) TriggerPeerTest() bool {
	if m == nil || m.outboundOnly || m.contextErr() != nil {
		return false
	}
	nowNano := m.nowNano()
	m.mu.Lock()
	if m.closed || !m.started {
		m.mu.Unlock()
		return false
	}
	m.peerTestPending.Store(true)
	m.peerTest.armedAtNano = nowNano
	m.peerTest.unavailableFired = false
	m.peerTest.rolloutEvaluated = false
	clear(m.peerTest.failedBobs)
	clear(m.peerTest.rejectedBobs)
	m.recomputeNextProbeWorkLocked()
	m.mu.Unlock()

	m.tryStartPeerTestOnExistingHelpers()
	return true
}

// DisarmPeerTest cancels any armed Peer Test cycle and wipes/unregisters all
// pending probe slots (for example, when AutoNAT clears its active VQUIC port
// mapping).
//
// +checklocksexclude:m.mu
func (m *VQUICManager) DisarmPeerTest() {
	if m == nil {
		return
	}
	m.mu.Lock()
	probes := m.drainPendingProbesLocked()
	m.peerTestPending.Store(false)
	m.peerTest.armedAtNano = 0
	m.peerTest.unavailableFired = false
	m.peerTest.rolloutEvaluated = false
	clear(m.peerTest.failedBobs)
	clear(m.peerTest.rejectedBobs)
	m.recomputeNextProbeWorkLocked()
	m.mu.Unlock()

	m.wipeAndUnregisterProbes(probes)
}

// +checklocks:m.mu
func (m *VQUICManager) resetPeerTestStateLocked() []*vquicPendingProbe {
	probes := m.drainPendingProbesLocked()
	m.peerTestPending.Store(false)
	m.peerTest.armedAtNano = 0
	m.peerTest.completedOutbounds = 0
	m.peerTest.helperObserved = false
	m.peerTest.unavailableFired = false
	m.peerTest.rolloutEvaluated = false
	clear(m.peerTest.failedBobs)
	clear(m.peerTest.rejectedBobs)
	m.peerTest.bobDedup.reset()
	m.peerTest.charlieDedup.reset()
	m.recomputeNextProbeWorkLocked()
	return probes
}

// +checklocks:m.mu
func (m *VQUICManager) drainPendingProbesLocked() []*vquicPendingProbe {
	if len(m.peerTest.pendingProbes) == 0 {
		return nil
	}
	out := make([]*vquicPendingProbe, 0, len(m.peerTest.pendingProbes))
	for _, p := range m.peerTest.pendingProbes {
		out = append(out, p)
	}
	clear(m.peerTest.pendingProbes)
	m.syncPendingProbeCountLocked()
	return out
}

func (m *VQUICManager) wipeAndUnregisterProbes(probes []*vquicPendingProbe) {
	for _, p := range probes {
		if p == nil {
			continue
		}
		p.mu.Lock()
		p.consumed = true
		if p.cipher != nil {
			p.cipher.Wipe()
			p.cipher = nil
		}
		clear(p.deferredSig[:])
		p.mu.Unlock()
		m.unregisterCID(p.probeCID)
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) recordPeerTestOutboundCompleted(peer foundation.Hash, supportsHelper bool) {
	if m == nil || m.outboundOnly {
		return
	}
	m.mu.Lock()
	if !m.closed && m.started {
		m.peerTest.completedOutbounds++
		if supportsHelper {
			m.peerTest.helperObserved = true
		}
		m.peerTest.rolloutEvaluated = false
		m.recomputeNextProbeWorkLocked()
	}
	m.mu.Unlock()
	if supportsHelper && m.peerTestPending.Load() {
		m.maybeStartPeerTest(peer)
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) tryStartPeerTestOnExistingHelpers() {
	if m == nil || m.outboundOnly || !m.peerTestPending.Load() {
		return
	}
	var candidates []foundation.Hash
	m.mu.RLock()
	if !m.closed && m.started {
		for peer, sess := range m.sessionsByPeer {
			if sess != nil && sess.peerSupportsPeerTestHelper {
				candidates = append(candidates, peer)
			}
		}
	}
	m.mu.RUnlock()
	for _, peer := range candidates {
		if !m.peerTestPending.Load() {
			return
		}
		if m.maybeStartPeerTest(peer) {
			return
		}
	}
}

// StartPeerTest explicitly initiates one authenticated 3-party VQUIC Peer Test
// via an already-connected helper bobPeer using reqPort (0 lets Bob choose the
// observed UDP source port).
//
// +checklocksexclude:m.mu
func (m *VQUICManager) StartPeerTest(bobPeer foundation.Hash, reqPort uint16) bool {
	if m == nil || m.outboundOnly || bobPeer == (foundation.Hash{}) || m.contextErr() != nil {
		return false
	}
	return m.startPeerTestWithBob(bobPeer, reqPort, true)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) maybeStartPeerTest(bobPeer foundation.Hash) bool {
	if m == nil || m.outboundOnly || !m.peerTestPending.Load() || bobPeer == (foundation.Hash{}) {
		return false
	}
	return m.startPeerTestWithBob(bobPeer, 0, false)
}

// +checklocks:m.mu
func (m *VQUICManager) canStartPeerTestWithBobLocked(bobPeer foundation.Hash, bobPrefix vquicNATPrefixKey, nowNano int64, force bool) bool {
	if m.closed || !m.started || len(m.peerTest.pendingProbes) >= vquicPeerTestMaxPendingProbes {
		return false
	}
	if force {
		return true
	}
	if !m.peerTestPending.Load() {
		return false
	}
	if exp, failed := m.peerTest.failedBobs[bobPrefix]; failed && nowNano < exp {
		return false
	}
	if exp, rej := m.peerTest.rejectedBobs[bobPrefix]; rej && nowNano < exp {
		return false
	}
	for _, p := range m.peerTest.pendingProbes {
		if p.bobPeer == bobPeer || p.bobPrefix == bobPrefix {
			return false
		}
	}
	return true
}

// +checklocksexclude:m.mu
func (m *VQUICManager) startPeerTestWithBob(bobPeer foundation.Hash, explicitPort uint16, force bool) bool {
	sess := m.session(bobPeer)
	if sess == nil || !sess.peerSupportsPeerTestHelper {
		return false
	}
	sess.mu.Lock()
	closed := sess.closed
	bobRemote := normalizeVQUICRemote(sess.remote)
	sess.mu.Unlock()
	if closed || !bobRemote.IsValid() || bobRemote.Port() == 0 {
		return false
	}
	publicOnly := m.addressPolicy == dialPublicAddresses
	bobPrefix, ok := vquicNATReporterKey(bobRemote, publicOnly)
	if !ok {
		return false
	}

	reqPort, expectedTarget, distinctPublishedPort := m.resolvePeerTestTarget(bobRemote, explicitPort)
	if !expectedTarget.IsValid() || expectedTarget.Port() == 0 {
		return false
	}

	nowNano := m.nowNano()

	m.mu.Lock()
	canStart := m.canStartPeerTestWithBobLocked(bobPeer, bobPrefix, nowNano, force)
	m.mu.Unlock()
	if !canStart {
		return false
	}

	// Generate a collision-free 8-byte probeCID and register it on SharedPortMux.
	var probeCID [dataplanevquic.ConnIDLen]byte
	registered := false
	for range vquicPeerTestCIDRetryAttempts {
		if _, err := rand.Read(probeCID[:]); err != nil {
			return false
		}
		m.mu.RLock()
		localCollision := m.sessionsByCID[probeCID] != nil ||
			m.outboundBySCID[probeCID] != nil ||
			m.inboundBySCID[probeCID] != nil ||
			m.peerTest.pendingProbes[probeCID] != nil
		m.mu.RUnlock()
		if localCollision {
			continue
		}
		if m.registerCID(probeCID) {
			registered = true
			break
		}
	}
	if !registered {
		return false
	}

	var probeKey [32]byte
	if _, err := rand.Read(probeKey[:]); err != nil {
		m.unregisterCID(probeCID)
		return false
	}
	defer clear(probeKey[:])

	probeCipher, err := derivePeerTestProbeCipher(probeKey, probeCID)
	if err != nil {
		m.unregisterCID(probeCID)
		return false
	}

	probe := &vquicPendingProbe{
		probeCID:                 probeCID,
		bobPeer:                  bobPeer,
		bobRemote:                bobRemote,
		bobPrefix:                bobPrefix,
		expectedTarget:           expectedTarget,
		hasDistinctPublishedPort: distinctPublishedPort,
		createdAtNano:            nowNano,
		expiresAtNano:            nowNano + int64(vquicPeerTestProbeTTL),
		cipher:                   probeCipher,
	}

	// Re-check all eligibility invariants under m.mu to prevent TOCTOU duplicate probes.
	m.mu.Lock()
	if !m.canStartPeerTestWithBobLocked(bobPeer, bobPrefix, nowNano, force) || m.peerTest.pendingProbes[probeCID] != nil {
		m.mu.Unlock()
		probeCipher.Wipe()
		m.unregisterCID(probeCID)
		return false
	}
	m.peerTest.pendingProbes[probeCID] = probe
	m.syncPendingProbeCountLocked()
	m.recomputeNextProbeWorkLocked()
	m.mu.Unlock()

	var body [vquicPeerTestRequestLen]byte
	copy(body[0:8], probeCID[:])
	copy(body[8:40], probeKey[:])
	binary.BigEndian.PutUint16(body[40:42], reqPort)
	sendErr := m.sendPeerTestFrame(sess, dataplanevquic.PeerTestMsgRequest, body[:])
	clear(body[:])
	if sendErr != nil {
		m.removeAndWipePendingProbe(probeCID, probe)
		return false
	}
	return true
}

func (m *VQUICManager) resolvePeerTestTarget(bobRemote netip.AddrPort, explicitPort uint16) (reqPort uint16, expected netip.AddrPort, distinctPublishedPort bool) {
	is6 := bobRemote.Addr().Is6()
	publicOnly := m.addressPolicy == dialPublicAddresses
	bobPrefix, hasPrefix := vquicNATReporterKey(bobRemote, publicOnly)
	nowNano := m.nowNano()

	// Look up the observed address reported by Bob (or NAT observer) for this family.
	m.mu.Lock()
	var observed netip.AddrPort
	table := &m.natObserver.v4
	if is6 {
		table = &m.natObserver.v6
	}
	if hasPrefix {
		for i := range table.entries {
			e := &table.entries[i]
			if e.used && e.prefix == bobPrefix && nowNano-e.updatedAtNano <= int64(vquicNATSampleTTL) {
				observed = e.observed
				break
			}
		}
	}
	if !observed.IsValid() {
		snap := table.snapshot(nowNano)
		if snap.External.IsValid() {
			observed = snap.External
		}
	}
	m.mu.Unlock()

	bindings := m.currentBindings()
	if bindings.LocalInfo != nil {
		info := bindings.LocalInfo.Snapshot()
		if pub, ok := findPublishedVQUICAddrForFamily(info, is6); ok {
			if explicitPort != 0 {
				distinct := observed.IsValid() && observed.Port() != explicitPort
				return explicitPort, netip.AddrPortFrom(pub.Addr(), explicitPort), distinct
			}
			distinct := observed.IsValid() && observed.Port() != pub.Port()
			return pub.Port(), pub, distinct
		}
		// Avoid testing an unpublished opposite-family NAT port when LocalInfo
		// explicitly publishes VQUIC only on the other IP family.
		if explicitPort == 0 {
			if _, hasOtherFamily := findPublishedVQUICAddrForFamily(info, !is6); hasOtherFamily {
				return 0, netip.AddrPort{}, false
			}
		}
	}

	if !observed.IsValid() || observed.Port() == 0 {
		return 0, netip.AddrPort{}, false
	}
	if explicitPort != 0 {
		return explicitPort, netip.AddrPortFrom(observed.Addr(), explicitPort), observed.Port() != explicitPort
	}
	return 0, observed, false
}

func findPublishedVQUICAddrForFamily(info foundation.NetworkDatabaseRouterInfo, wantIPv6 bool) (netip.AddrPort, bool) {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return netip.AddrPort{}, false
		}
		if string(address.TransportStyle) != "VQUIC" {
			continue
		}
		_, host, port, valid := parseVeilCryptoOptions(address.Options)
		if !valid || host == "" || port == "" {
			continue
		}
		ip, ipErr := netip.ParseAddr(host)
		if ipErr != nil || !ip.IsValid() {
			continue
		}
		u := ip.Unmap()
		if u.Is6() != wantIPv6 {
			continue
		}
		var portNum uint16
		for i := range len(port) {
			c := port[i]
			if c < '0' || c > '9' {
				portNum = 0
				break
			}
			next := uint32(portNum)*10 + uint32(c-'0')
			if next > 65535 {
				portNum = 0
				break
			}
			portNum = uint16(next)
		}
		if portNum == 0 {
			continue
		}
		return netip.AddrPortFrom(u, portNum), true
	}
}

func charlieRIAdvertisesVQUICIP(info foundation.NetworkDatabaseRouterInfo, ip netip.Addr) bool {
	want := ip.Unmap()
	if !want.IsValid() {
		return false
	}
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		if string(address.TransportStyle) != "VQUIC" {
			continue
		}
		_, host, _, valid := parseVeilCryptoOptions(address.Options)
		if !valid || host == "" {
			continue
		}
		parsed, parseErr := netip.ParseAddr(host)
		if parseErr == nil && parsed.Unmap() == want {
			return true
		}
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) removeAndWipePendingProbe(cid [dataplanevquic.ConnIDLen]byte, expected *vquicPendingProbe) {
	m.mu.Lock()
	if cur := m.peerTest.pendingProbes[cid]; cur == expected {
		delete(m.peerTest.pendingProbes, cid)
		m.syncPendingProbeCountLocked()
		m.recomputeNextProbeWorkLocked()
	}
	m.mu.Unlock()

	if expected != nil {
		expected.mu.Lock()
		expected.consumed = true
		if expected.cipher != nil {
			expected.cipher.Wipe()
			expected.cipher = nil
		}
		clear(expected.deferredSig[:])
		expected.mu.Unlock()
	}
	m.unregisterCID(cid)
}

func (m *VQUICManager) sendPeerTestFrame(sess *vquicSession, subType uint8, body []byte) error {
	return m.sendPeerTestFrameWithOptionalRI(sess, subType, body, nil)
}

func (m *VQUICManager) sendPeerTestFrameWithOptionalRI(sess *vquicSession, subType uint8, body, charlieRIBytes []byte) error {
	if sess == nil {
		return ErrVQUICSession
	}
	frameLen := dataplanevquic.PeerTestFrameLen(len(body))
	if frameLen == 0 {
		return dataplanevquic.ErrMalformedPacket
	}
	lease, ok := pool.AcquireLease(frameLen)
	if !ok {
		return ErrVQUICSession
	}
	dst, ok := lease.Bytes(frameLen)
	if !ok {
		lease.ReleaseSensitive()
		return ErrVQUICSession
	}
	encoded := dataplanevquic.AppendPeerTestFrame(dst[:0], subType, body)
	if len(encoded) != frameLen {
		lease.ReleaseSensitive()
		return dataplanevquic.ErrMalformedPacket
	}

	var riLease *pool.Lease
	riFrameLen := 0
	if len(charlieRIBytes) > 0 && 3+len(charlieRIBytes) <= vquicPeerTestMaxCharlieRIBytes {
		riFrameLen = 3 + len(charlieRIBytes)
		if l, ok := pool.AcquireLease(riFrameLen); ok {
			if riDst, ok := l.Bytes(riFrameLen); ok {
				riEncoded := dataplanevquic.AppendRouterInfoFrame(riDst[:0], charlieRIBytes)
				if len(riEncoded) == riFrameLen {
					riLease = l
				} else {
					l.Release()
				}
			} else {
				l.Release()
			}
		}
	}

	nowNano := m.nowNano()

	addFrames := 1
	addBytes := frameLen
	if riLease != nil {
		addFrames++
		addBytes += riFrameLen
	}

	sess.mu.Lock()
	queued := len(sess.priorityFrames) - sess.priorityHead
	if sess.closed || sess.sendCipher == nil || queued+addFrames > vquicMaxPriorityFrames || sess.priorityBytes+addBytes > vquicMaxPriorityBytes {
		sess.mu.Unlock()
		lease.ReleaseSensitive()
		if riLease != nil {
			riLease.Release()
		}
		return ErrVQUICSession
	}
	sess.priorityFrames = append(sess.priorityFrames, vquicPendingFrame{lease: lease, n: frameLen, singleton: true})
	sess.priorityBytes += frameLen
	if riLease != nil {
		sess.priorityFrames = append(sess.priorityFrames, vquicPendingFrame{lease: riLease, n: riFrameLen})
		sess.priorityBytes += riFrameLen
	}
	scheduleTX := false
	if !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()

	if scheduleTX {
		m.scheduleSessionTX(sess)
	}
	return nil
}

// handlePeerTestFrame dispatches one authenticated 1-RTT FramePeerTest payload
// outside session locks and wipes body before returning.
func (m *VQUICManager) handlePeerTestFrame(peer foundation.Hash, peerRemote netip.AddrPort, subType uint8, body []byte, coalescedRIs [][]byte) {
	defer clear(body)
	switch subType {
	case dataplanevquic.PeerTestMsgRequest:
		m.handlePeerTestRequest(peer, peerRemote, body)
	case dataplanevquic.PeerTestMsgRelay:
		m.handlePeerTestRelay(peer, peerRemote, body)
	case dataplanevquic.PeerTestMsgAck:
		m.handlePeerTestAck(peer, body, coalescedRIs)
	}
}

// Bob role: validate Alice's request, lock Alice's IP from aliceSess.remote,
// select a distinct-/16 Charlie helper, forward Relay, and send Ack + Charlie RI.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) handlePeerTestRequest(alicePeer foundation.Hash, aliceRemote netip.AddrPort, body []byte) {
	if len(body) != vquicPeerTestRequestLen {
		return
	}
	if m.disablePeerTestHelper || m.outboundOnly {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	var probeCID [dataplanevquic.ConnIDLen]byte
	copy(probeCID[:], body[0:8])
	var probeKey [32]byte
	copy(probeKey[:], body[8:40])
	defer clear(probeKey[:])
	reqPort := binary.BigEndian.Uint16(body[40:42])

	aliceSess := m.session(alicePeer)
	if aliceSess == nil {
		return
	}
	sendReject := func() {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		var ack [vquicPeerTestAckRejectLen]byte
		copy(ack[0:8], probeCID[:])
		ack[8] = 0
		_ = m.sendPeerTestFrame(aliceSess, dataplanevquic.PeerTestMsgAck, ack[:])
	}

	normAlice := normalizeVQUICRemote(aliceRemote)
	if !normAlice.IsValid() || normAlice.Port() == 0 {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	targetPort := normAlice.Port()
	if reqPort != 0 {
		targetPort = reqPort
	}
	target := netip.AddrPortFrom(normAlice.Addr(), targetPort)
	if !m.AllowsPeerAddrPort(target) {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}

	nowNano := m.nowNano()
	publicOnly := m.addressPolicy == dialPublicAddresses
	alicePrefix, hasAlicePrefix := vquicNATReporterKey(normAlice, publicOnly)
	bindings := m.currentBindings()
	var localHash foundation.Hash
	var bobSelfAddr netip.AddrPort
	if bindings.LocalInfo != nil {
		snap := bindings.LocalInfo.Snapshot()
		localHash = bindings.LocalInfo.Hash()
		if pub, ok := findPublishedVQUICAddrForFamily(snap, normAlice.Addr().Is6()); ok {
			bobSelfAddr = pub
		}
	}
	if !bobSelfAddr.IsValid() || bobSelfAddr.Addr().IsUnspecified() {
		localBound := m.localBoundAddrPort()
		if localBound.IsValid() && !localBound.Addr().IsUnspecified() {
			bobSelfAddr = localBound
		}
	}

	m.mu.Lock()
	if m.closed || !m.started {
		m.mu.Unlock()
		return
	}
	if !bobSelfAddr.IsValid() || bobSelfAddr.Addr().IsUnspecified() {
		snap := m.natObserver.snapshot(normAlice.Addr().Is6(), nowNano)
		if snap.External.IsValid() {
			bobSelfAddr = snap.External
		}
	}
	if m.peerTest.bobDedup.seenOrRecord(vquicPeerTestDedupKey{peer: alicePeer, probeCID: probeCID}, nowNano) {
		m.mu.Unlock()
		return
	}
	// Check narrowest (per-Alice) BEFORE broadest (global) without mutating until both pass.
	if !canAllowKeyedRate(m.peerTest.bobPerAlice, alicePeer, nowNano) {
		m.mu.Unlock()
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	if !m.peerTest.bobGlobal.canAllow(nowNano) {
		m.mu.Unlock()
		sendReject()
		return
	}
	recordKeyedRate(m.peerTest.bobPerAlice, alicePeer, vquicPeerTestBobPerAliceLimit, nowNano)
	m.peerTest.bobGlobal.record(nowNano)

	type charlieCandidate struct {
		peer foundation.Hash
		sess *vquicSession
	}
	candidates := make([]charlieCandidate, 0, 8)
	for p, s := range m.sessionsByPeer {
		if p == alicePeer || s == nil || !s.peerSupportsPeerTestHelper {
			continue
		}
		candidates = append(candidates, charlieCandidate{peer: p, sess: s})
	}
	m.mu.Unlock()

	bobSelfPrefix, hasBobSelf := vquicNATReporterKey(bobSelfAddr, publicOnly)

	// Prefer published non-floodfill transit relays (rank 3, least likely to
	// have an existing NAT pinhole on Alice) ahead of published floodfills
	// (rank 2) and other verified helpers (rank 1).
	var chosenPeer foundation.Hash
	var chosenSess *vquicSession
	var chosenRIBytes []byte
	chosenRank := 0
	wantIPv6 := target.Addr().Is6()
	for _, cand := range candidates {
		if cand.peer == localHash {
			continue
		}
		cand.sess.mu.Lock()
		cClosed := cand.sess.closed
		cRemote := normalizeVQUICRemote(cand.sess.remote)
		cand.sess.mu.Unlock()
		if cClosed || !cRemote.IsValid() || cRemote.Port() == 0 || cRemote.Addr().Is6() != wantIPv6 {
			continue
		}
		cPrefix, ok := vquicNATReporterKey(cRemote, publicOnly)
		if !ok {
			continue
		}
		if hasAlicePrefix && cPrefix == alicePrefix {
			continue
		}
		if hasBobSelf && cPrefix == bobSelfPrefix {
			continue
		}
		if m.peers == nil {
			continue
		}
		ri, found := m.peers.RouterInfo(cand.peer)
		if !found {
			continue
		}
		rank := 1
		if HasPublishedVQUICAddress(ri) {
			if foundation.NetworkDatabaseIsFloodfill(ri) {
				rank = 2
			} else {
				rank = 3
			}
		}
		if rank > chosenRank {
			chosenPeer = cand.peer
			chosenSess = cand.sess
			chosenRIBytes = ri.Bytes()
			chosenRank = rank
			if chosenRank == 3 {
				break
			}
		}
	}
	if chosenSess == nil {
		sendReject()
		return
	}

	// Build PeerTestMsgRelay for Charlie using strictly Bob-observed Alice IP.
	var relayBuf [vquicPeerTestRelayV6Len]byte
	relayLen := vquicPeerTestRelayV4Len
	copy(relayBuf[0:8], probeCID[:])
	copy(relayBuf[8:40], probeKey[:])
	if target.Addr().Is4() {
		a4 := target.Addr().As4()
		relayBuf[40] = 4
		copy(relayBuf[41:45], a4[:])
		binary.BigEndian.PutUint16(relayBuf[45:47], target.Port())
	} else {
		relayLen = vquicPeerTestRelayV6Len
		a16 := target.Addr().As16()
		relayBuf[40] = 6
		copy(relayBuf[41:57], a16[:])
		binary.BigEndian.PutUint16(relayBuf[57:59], target.Port())
	}
	relayErr := m.sendPeerTestFrame(chosenSess, dataplanevquic.PeerTestMsgRelay, relayBuf[:relayLen])
	clear(relayBuf[:])
	if relayErr != nil {
		sendReject()
		return
	}

	var ack [vquicPeerTestAckAcceptLen]byte
	copy(ack[0:8], probeCID[:])
	ack[8] = 1
	copy(ack[9:41], chosenPeer[:])
	_ = m.sendPeerTestFrameWithOptionalRI(aliceSess, dataplanevquic.PeerTestMsgAck, ack[:], chosenRIBytes)
}

// Charlie role: validate Bob's Relay, enforce per-Bob / per-/24 / global rate
// limits and SSRF policy, sign the authenticated Ed25519 transcript, and send
// one randomized out-of-session QUIC 1-RTT Short Header probe directly to Alice.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) handlePeerTestRelay(bobPeer foundation.Hash, bobRemote netip.AddrPort, body []byte) {
	if len(body) != vquicPeerTestRelayV4Len && len(body) != vquicPeerTestRelayV6Len {
		return
	}
	bindings := m.currentBindings()
	signFn, hasSigner := resolveRouterControlSigner(m.signControl, bindings.LocalInfo)
	if m.disablePeerTestHelper || m.outboundOnly || !hasSigner || bindings.LocalInfo == nil {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	var probeCID [dataplanevquic.ConnIDLen]byte
	copy(probeCID[:], body[0:8])
	var probeKey [32]byte
	copy(probeKey[:], body[8:40])
	defer clear(probeKey[:])

	var targetIP netip.Addr
	var targetPort uint16
	switch body[40] {
	case 4:
		if len(body) != vquicPeerTestRelayV4Len {
			return
		}
		targetIP = netip.AddrFrom4([4]byte(body[41:45]))
		targetPort = binary.BigEndian.Uint16(body[45:47])
	case 6:
		if len(body) != vquicPeerTestRelayV6Len || !m.ipv6Available.Load() {
			if m.metrics != nil {
				m.metrics.IncTransportVQUICPeerTestRejected()
			}
			return
		}
		targetIP = netip.AddrFrom16([16]byte(body[41:57]))
		if targetIP.Is4In6() {
			return
		}
		targetPort = binary.BigEndian.Uint16(body[57:59])
	default:
		return
	}
	target := netip.AddrPortFrom(targetIP, targetPort)
	if !m.AllowsPeerAddrPort(target) {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	normBob := normalizeVQUICRemote(bobRemote)
	if !normBob.IsValid() || target == normBob || target.Addr().Is6() != normBob.Addr().Is6() {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}

	nowNano := m.nowNano()
	subnetKey := vquicPeerTestTargetSubnet(targetIP)

	m.mu.Lock()
	if m.closed || !m.started {
		m.mu.Unlock()
		return
	}
	if m.peerTest.charlieDedup.seenOrRecord(vquicPeerTestDedupKey{peer: bobPeer, probeCID: probeCID}, nowNano) {
		m.mu.Unlock()
		return
	}
	// Evaluate narrowest-to-broadest without mutating any bucket until all pass.
	allowed := canAllowKeyedRate(m.peerTest.charliePerBob, bobPeer, nowNano) &&
		canAllowKeyedRate(m.peerTest.charlieSub24, subnetKey, nowNano) &&
		m.peerTest.charlieGlobal.canAllow(nowNano)
	if allowed {
		recordKeyedRate(m.peerTest.charliePerBob, bobPeer, vquicPeerTestCharliePerBobCap, nowNano)
		recordKeyedRate(m.peerTest.charlieSub24, subnetKey, vquicPeerTestCharlieSub24Cap, nowNano)
		m.peerTest.charlieGlobal.record(nowNano)
	}
	m.mu.Unlock()
	if !allowed {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}

	charlieHash := bindings.LocalInfo.Hash()
	var transcriptBuf [128]byte
	transcript, ok := buildPeerTestTranscript(transcriptBuf[:0], m.networkID, probeCID, bobPeer, charlieHash, target)
	if !ok {
		return
	}
	sig, err := signFn(transcript)
	if err != nil || len(sig) == 0 || len(sig) > dataplanevquic.PeerTestMaxBodyLen {
		return
	}

	probeCipher, err := derivePeerTestProbeCipher(probeKey, probeCID)
	if err != nil {
		return
	}
	defer probeCipher.Wipe()

	var randBytes [2]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return
	}
	spin := randBytes[0]&1 != 0
	plainLen := vquicPeerTestPlainMinLen + int(randBytes[1])%vquicPeerTestPlainSpan

	var plainBuf [max(vquicPeerTestPlainMinLen+vquicPeerTestPlainSpan, 4+dataplanevquic.PeerTestMaxBodyLen)]byte
	plain := dataplanevquic.AppendPeerTestFrame(plainBuf[:0], dataplanevquic.PeerTestMsgProbe, sig)
	if len(plain) < plainLen {
		clear(plainBuf[len(plain):plainLen])
		plain = plainBuf[:plainLen]
	}
	defer clear(plainBuf[:len(plain)])

	var pktBuf [256]byte
	pkt, err := dataplanevquic.BuildShortHeaderPacketTo(pktBuf[:0], probeCID, 0, 2, spin, plain, probeCipher)
	if err != nil {
		return
	}
	m.sendPeerTestProbePacket(target, pkt)
}

func (m *VQUICManager) sendPeerTestProbePacket(target netip.AddrPort, pkt []byte) {
	bindings := m.currentBindings()
	if bindings.ListenUDP != nil {
		ctx := m.currentContext()
		if ctx == nil || ctx.Err() != nil {
			return
		}
		network := "udp4"
		bindAddr := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		if target.Addr().Is6() {
			network = "udp6"
			bindAddr = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
		}
		local := m.localBoundAddrPort()
		if local.IsValid() && local.Addr().Is6() == target.Addr().Is6() && !local.Addr().IsUnspecified() {
			bindAddr = netip.AddrPortFrom(local.Addr(), 0)
		}
		if sendPeerTestProbeOnSocket(ctx, bindings.ListenUDP, Endpoint{Network: network, Address: bindAddr.String()}, target, pkt) {
			return
		}
	}
	_ = m.writeUDP(target, pkt)
}

func sendPeerTestProbeOnSocket(
	ctx context.Context,
	listen func(context.Context, Endpoint) (UDPSocket, error),
	ep Endpoint,
	target netip.AddrPort,
	pkt []byte,
) bool {
	probeSock, err := listen(ctx, ep)
	if err != nil || probeSock == nil {
		return false
	}
	defer func() { _ = probeSock.Close() }()
	_, _ = probeSock.WriteTo(pkt, net.UDPAddrFromAddrPort(target))
	return true
}

// isExpectedPeerTestCharlie reports whether bobPeer has an active accepted
// pending Peer Test probe naming charlieHash so handleVQUICRouterInfo can
// safely admit Bob-delivered Charlie RouterInfos without opening NetDB spam.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) isExpectedPeerTestCharlie(bobPeer, charlieHash foundation.Hash) bool {
	if charlieHash == (foundation.Hash{}) {
		return false
	}
	var probes []*vquicPendingProbe
	m.mu.RLock()
	for _, p := range m.peerTest.pendingProbes {
		if p != nil && p.bobPeer == bobPeer {
			probes = append(probes, p)
		}
	}
	m.mu.RUnlock()
	for _, p := range probes {
		p.mu.Lock()
		match := !p.consumed && p.hasAck && p.accepted && p.charlieHash == charlieHash
		p.mu.Unlock()
		if match {
			return true
		}
	}
	return false
}

// retryDeferredPeerTestProbeForCharlie completes a deferred probe once Bob's
// FrameRouterInfo delivers Charlie's RouterInfo into m.peers.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) retryDeferredPeerTestProbeForCharlie(bobPeer, charlieHash foundation.Hash) {
	var probes []*vquicPendingProbe
	m.mu.RLock()
	for _, p := range m.peerTest.pendingProbes {
		if p != nil && p.bobPeer == bobPeer {
			probes = append(probes, p)
		}
	}
	m.mu.RUnlock()
	for _, p := range probes {
		var sig [dataplanevquic.PeerTestMaxBodyLen]byte
		var sigLen uint8
		var from netip.AddrPort
		ready := false
		p.mu.Lock()
		ackMatches := !p.consumed && p.hasAck && p.accepted && p.charlieHash == charlieHash
		if ackMatches && p.hasDeferred && p.deferredSigLen > 0 {
			sig = p.deferredSig
			sigLen = p.deferredSigLen
			from = p.deferredFrom
			ready = true
		}
		p.mu.Unlock()
		if ready {
			m.verifyAndCompletePeerTestProbe(p, sig[:sigLen], from, charlieHash)
		}
	}
}

func (m *VQUICManager) admitCoalescedCharlieRI(charlieHash foundation.Hash, coalescedRIs [][]byte) {
	if m.peers == nil || len(coalescedRIs) == 0 || charlieHash == (foundation.Hash{}) {
		return
	}
	for _, raw := range coalescedRIs {
		ri, err := foundation.NetworkDatabaseParseRouterInfo(raw)
		if err != nil || ri.Hash() != charlieHash || !routerInfoMatchesNetwork(ri, m.networkID) {
			continue
		}
		if valid, verifyErr := ri.Verify(); verifyErr == nil && valid {
			_ = m.peers.AdmitRouterInfo(ri, uint64(m.now().UnixMilli()))
			return
		}
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) rejectProbeAsInconclusive(probe *vquicPendingProbe, countMetric bool) {
	probe.mu.Lock()
	if probe.consumed {
		probe.mu.Unlock()
		return
	}
	probe.consumed = true
	if probe.cipher != nil {
		probe.cipher.Wipe()
		probe.cipher = nil
	}
	clear(probe.deferredSig[:])
	probe.deferredSigLen = 0
	probe.mu.Unlock()

	nowNano := m.nowNano()
	m.mu.Lock()
	if m.peerTest.pendingProbes[probe.probeCID] == probe {
		delete(m.peerTest.pendingProbes, probe.probeCID)
		m.syncPendingProbeCountLocked()
	}
	if !m.closed && len(m.peerTest.rejectedBobs) < vquicPeerTestMaxFailedBobs {
		m.peerTest.rejectedBobs[probe.bobPrefix] = nowNano + int64(vquicPeerTestFailedBobTTL)
	}
	m.peerTest.rolloutEvaluated = false
	m.recomputeNextProbeWorkLocked()
	m.mu.Unlock()
	m.unregisterCID(probe.probeCID)

	if countMetric && m.metrics != nil {
		m.metrics.IncTransportVQUICPeerTestRejected()
	}
	m.tryStartPeerTestOnExistingHelpers()
}

// Alice role: process Bob's 1-RTT Ack (accepted=0 or accepted=1 + charlieHash).
//
// +checklocksexclude:m.mu
func (m *VQUICManager) handlePeerTestAck(bobPeer foundation.Hash, body []byte, coalescedRIs [][]byte) {
	if len(body) != vquicPeerTestAckRejectLen && len(body) != vquicPeerTestAckAcceptLen {
		return
	}
	var probeCID [dataplanevquic.ConnIDLen]byte
	copy(probeCID[:], body[0:8])
	accepted := body[8]
	validReject := accepted == 0 && len(body) == vquicPeerTestAckRejectLen
	validAccept := accepted == 1 && len(body) == vquicPeerTestAckAcceptLen
	if !validReject && !validAccept {
		return
	}
	var charlieHash foundation.Hash
	if accepted == 1 {
		copy(charlieHash[:], body[9:41])
	}

	m.mu.RLock()
	probe := m.peerTest.pendingProbes[probeCID]
	m.mu.RUnlock()
	if probe == nil || probe.bobPeer != bobPeer {
		return
	}

	if accepted == 1 {
		bindings := m.currentBindings()
		var localHash foundation.Hash
		if bindings.LocalInfo != nil {
			localHash = bindings.LocalInfo.Hash()
		}
		if charlieHash == (foundation.Hash{}) || charlieHash == bobPeer || charlieHash == localHash {
			m.rejectProbeAsInconclusive(probe, true)
			return
		}
		m.admitCoalescedCharlieRI(charlieHash, coalescedRIs)
	}

	var deferredSig [dataplanevquic.PeerTestMaxBodyLen]byte
	var deferredSigLen uint8
	var deferredFrom netip.AddrPort
	hasDeferred := false

	probe.mu.Lock()
	if probe.consumed || probe.hasAck {
		probe.mu.Unlock()
		return
	}
	probe.hasAck = true
	probe.accepted = accepted == 1
	if accepted == 1 {
		probe.charlieHash = charlieHash
		if probe.hasDeferred && probe.deferredSigLen > 0 {
			deferredSig = probe.deferredSig
			deferredSigLen = probe.deferredSigLen
			deferredFrom = probe.deferredFrom
			hasDeferred = true
		}
		probe.mu.Unlock()
		if hasDeferred {
			m.verifyAndCompletePeerTestProbe(probe, deferredSig[:deferredSigLen], deferredFrom, charlieHash)
		}
		return
	}
	probe.mu.Unlock()

	// accepted == 0: Bob declined (e.g., no distinct-/16 Charlie or rate limit).
	m.rejectProbeAsInconclusive(probe, false)
}

// Alice role: decrypt and validate an out-of-session QUIC 1-RTT Short Header
// probe addressed to a registered pendingProbe CID. Never forwards to fallback.
func (m *VQUICManager) handleInboundPeerTestProbe(probe *vquicPendingProbe, pkt []byte, remote netip.AddrPort) {
	if probe == nil {
		return
	}
	normRemote := normalizeVQUICRemote(remote)
	if !normRemote.IsValid() || normRemote.Port() == 0 {
		return
	}

	var sig [dataplanevquic.PeerTestMaxBodyLen]byte
	var sigLen uint8
	var charlieHash foundation.Hash
	hasAck := false
	accepted := false

	probe.mu.Lock()
	if probe.consumed || probe.cipher == nil {
		probe.mu.Unlock()
		return
	}
	cipher := probe.cipher
	selectCipher := func(kp bool) *dataplanevquic.PacketCipher {
		if kp {
			return nil
		}
		return cipher
	}
	pn, _, plain, err := dataplanevquic.OpenShortHeaderPacketInPlaceWithDCIDLen(pkt, dataplanevquic.ConnIDLen, cipher, selectCipher, 0)
	if err != nil || pn != 0 {
		probe.mu.Unlock()
		return
	}
	var parsed dataplanevquic.ParsedFrames
	parseErr := dataplanevquic.ParseFramesInto(plain, &parsed, false)
	validFrame := parseErr == nil &&
		len(parsed.ClientAuthSig) == 0 &&
		parsed.HasPeerTest &&
		parsed.PeerTestSubType == dataplanevquic.PeerTestMsgProbe &&
		len(parsed.PeerTestBody) > 0 &&
		len(parsed.PeerTestBody) <= dataplanevquic.PeerTestMaxBodyLen
	if validFrame {
		sigLen = uint8(len(parsed.PeerTestBody))
		copy(sig[:sigLen], parsed.PeerTestBody)
	}
	clear(plain)
	if !validFrame {
		probe.mu.Unlock()
		return
	}
	hasAck = probe.hasAck
	accepted = probe.accepted
	charlieHash = probe.charlieHash
	if !hasAck {
		// Charlie's direct UDP probe raced ahead of Bob's 1-RTT Ack; retain
		// the AEAD-authenticated signature until handlePeerTestAck arrives.
		if !probe.hasDeferred {
			probe.hasDeferred = true
			probe.deferredSig = sig
			probe.deferredSigLen = sigLen
			probe.deferredFrom = normRemote
		}
		probe.mu.Unlock()
		return
	}
	probe.mu.Unlock()

	if !accepted {
		return
	}
	m.verifyAndCompletePeerTestProbe(probe, sig[:sigLen], normRemote, charlieHash)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) activeSessionMatchesRemote(remote netip.AddrPort) (sameEndpoint, sameIP bool) {
	norm := normalizeVQUICRemote(remote)
	if !norm.IsValid() {
		return false, false
	}
	m.mu.RLock()
	sessions := make([]*vquicSession, 0, len(m.sessionsByPeer))
	for _, s := range m.sessionsByPeer {
		if s != nil {
			sessions = append(sessions, s)
		}
	}
	m.mu.RUnlock()

	for _, s := range sessions {
		s.mu.Lock()
		closed := s.closed
		sRemote := normalizeVQUICRemote(s.remote)
		s.mu.Unlock()
		if closed || !sRemote.IsValid() {
			continue
		}
		if sRemote == norm {
			return true, true
		}
		if sRemote.Addr() == norm.Addr() {
			sameIP = true
		}
	}
	return false, sameIP
}

// +checklocksexclude:m.mu
func (m *VQUICManager) verifyAndCompletePeerTestProbe(
	probe *vquicPendingProbe,
	sig []byte,
	remote netip.AddrPort,
	charlieHash foundation.Hash,
) {
	bindings := m.currentBindings()
	var localHash foundation.Hash
	if bindings.LocalInfo != nil {
		localHash = bindings.LocalInfo.Hash()
	}
	if charlieHash == (foundation.Hash{}) || charlieHash == probe.bobPeer || charlieHash == localHash {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	publicOnly := m.addressPolicy == dialPublicAddresses
	charliePrefix, ok := vquicNATReporterKey(remote, publicOnly)
	if !ok || charliePrefix == probe.bobPrefix {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	// Reject probes arriving from an exact (IP, port) tuple matching ANY active
	// VQUIC session on Alice (closes Port-Restricted Cone pinhole false positives
	// and secondary-identity Sybil pinhole reuse).
	sameEndpoint, sameIP := m.activeSessionMatchesRemote(remote)
	if sameEndpoint {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	// On public networks, reject probes whose source IP already has an active
	// VQUIC session on Alice when testing the NAT-mapped port (closes
	// Address-Restricted Cone pinhole false positives). Mark Bob inconclusive so
	// Alice retries another Bob rather than falsely recording Firewalled.
	if publicOnly && sameIP && !probe.hasDistinctPublishedPort {
		m.rejectProbeAsInconclusive(probe, true)
		return
	}
	if m.peers == nil {
		return
	}
	charlieRI, found := m.peers.RouterInfo(charlieHash)
	if !found {
		// Retain the AEAD-authenticated probe in case Bob's FrameRouterInfo
		// arrives in the immediately following 1-RTT packet; if it never arrives,
		// expiry treats hasDeferred as inconclusive (rejectedBobs, never failedBobs).
		probe.mu.Lock()
		if !probe.consumed && !probe.hasDeferred && len(sig) > 0 && len(sig) <= len(probe.deferredSig) {
			probe.hasDeferred = true
			copy(probe.deferredSig[:], sig)
			probe.deferredSigLen = uint8(len(sig))
			probe.deferredFrom = remote
		}
		probe.mu.Unlock()
		return
	}
	if publicOnly && !charlieRIAdvertisesVQUICIP(charlieRI, remote.Addr()) {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}
	var transcriptBuf [128]byte
	transcript, ok := buildPeerTestTranscript(transcriptBuf[:0], m.networkID, probe.probeCID, probe.bobPeer, charlieHash, probe.expectedTarget)
	if !ok {
		return
	}
	valid, verifyErr := charlieRI.Identity.Verify(transcript, sig)
	if verifyErr != nil || !valid {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestRejected()
		}
		return
	}

	// Authenticated PeerTestOK: consume probe, drain/wipe ALL remaining probes
	// so no stale pending probe can later trigger PeerTestFirewalled, clear
	// quorum state, unregister CIDs, and publish result outside all locks.
	probe.mu.Lock()
	if probe.consumed {
		probe.mu.Unlock()
		return
	}
	probe.consumed = true
	if probe.cipher != nil {
		probe.cipher.Wipe()
		probe.cipher = nil
	}
	clear(probe.deferredSig[:])
	probe.deferredSigLen = 0
	probe.mu.Unlock()

	m.mu.Lock()
	remaining := m.drainPendingProbesLocked()
	m.peerTestPending.Store(false)
	m.peerTest.armedAtNano = 0
	m.peerTest.unavailableFired = false
	m.peerTest.rolloutEvaluated = false
	clear(m.peerTest.failedBobs)
	clear(m.peerTest.rejectedBobs)
	m.recomputeNextProbeWorkLocked()
	m.mu.Unlock()

	m.unregisterCID(probe.probeCID)
	for _, other := range remaining {
		if other != nil && other != probe {
			m.wipeAndUnregisterProbes([]*vquicPendingProbe{other})
		}
	}
	if m.metrics != nil {
		m.metrics.IncTransportVQUICPeerTestOK()
	}
	m.completePeerTestResult(PeerTestResult{
		Nonce:      binary.BigEndian.Uint32(probe.probeCID[:4]),
		Outcome:    PeerTestOK,
		Diagnostic: "vquic peer test ok",
	})
}

func (m *VQUICManager) completePeerTestResult(result PeerTestResult) {
	ctx := m.currentContext()
	if ctx == nil || ctx.Err() != nil {
		return
	}
	if m.publishPeerTestResult != nil {
		m.publishPeerTestResult(ctx, result)
	}
	if m.onPeerTestResult != nil {
		m.onPeerTestResult(result)
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) hasUntriedPeerTestHelper(nowNano int64) bool {
	publicOnly := m.addressPolicy == dialPublicAddresses
	type helperSess struct {
		peer foundation.Hash
		sess *vquicSession
	}
	m.mu.RLock()
	helpers := make([]helperSess, 0, 8)
	for p, s := range m.sessionsByPeer {
		if s != nil && s.peerSupportsPeerTestHelper {
			helpers = append(helpers, helperSess{peer: p, sess: s})
		}
	}
	m.mu.RUnlock()

	for _, h := range helpers {
		h.sess.mu.Lock()
		closed := h.sess.closed
		remote := normalizeVQUICRemote(h.sess.remote)
		h.sess.mu.Unlock()
		if closed || !remote.IsValid() || remote.Port() == 0 {
			continue
		}
		prefix, ok := vquicNATReporterKey(remote, publicOnly)
		if !ok {
			continue
		}
		m.mu.RLock()
		_, failed := m.peerTest.failedBobs[prefix]
		_, rejected := m.peerTest.rejectedBobs[prefix]
		if failed && nowNano >= m.peerTest.failedBobs[prefix] {
			failed = false
		}
		if rejected && nowNano >= m.peerTest.rejectedBobs[prefix] {
			rejected = false
		}
		m.mu.RUnlock()
		if !failed && !rejected {
			return true
		}
	}
	return false
}

// +checklocksexclude:m.mu
func (m *VQUICManager) processPendingPeerTestWork(nowNano int64) {
	var expired []*vquicPendingProbe
	fireUnavailable := false
	checkUntriedForUnavailable := false

	m.mu.Lock()
	if !m.closed {
		for cid, probe := range m.peerTest.pendingProbes {
			if probe == nil || nowNano >= probe.expiresAtNano {
				delete(m.peerTest.pendingProbes, cid)
				if probe != nil {
					expired = append(expired, probe)
				}
			}
		}
		m.syncPendingProbeCountLocked()
		for k, exp := range m.peerTest.failedBobs {
			if nowNano >= exp {
				delete(m.peerTest.failedBobs, k)
			}
		}
		for k, exp := range m.peerTest.rejectedBobs {
			if nowNano >= exp {
				delete(m.peerTest.rejectedBobs, k)
			}
		}
		rolloutTimedOut := m.peerTestPending.Load() &&
			!m.peerTest.unavailableFired &&
			!m.peerTest.rolloutEvaluated &&
			m.peerTest.armedAtNano > 0 &&
			nowNano-m.peerTest.armedAtNano >= int64(vquicPeerTestRolloutFallback)
		if rolloutTimedOut {
			eligible := m.peerTest.completedOutbounds >= 2 &&
				len(m.peerTest.pendingProbes) == 0 &&
				len(m.peerTest.failedBobs) == 0
			if eligible && !m.peerTest.helperObserved {
				m.peerTest.unavailableFired = true
				m.peerTestPending.Store(false)
				fireUnavailable = true
			} else if eligible && len(m.peerTest.rejectedBobs) >= 1 {
				checkUntriedForUnavailable = true
			} else {
				// Avoid spinning recomputeNextProbeWorkLocked every 2ms tick until
				// outbound sessions or probes change state.
				m.peerTest.rolloutEvaluated = true
			}
		}
		m.recomputeNextProbeWorkLocked()
	}
	m.mu.Unlock()

	if checkUntriedForUnavailable {
		untried := m.hasUntriedPeerTestHelper(nowNano)
		m.mu.Lock()
		if !m.closed && m.peerTestPending.Load() && !m.peerTest.unavailableFired {
			if !untried && len(m.peerTest.pendingProbes) == 0 && len(m.peerTest.failedBobs) == 0 {
				m.peerTest.unavailableFired = true
				m.peerTestPending.Store(false)
				fireUnavailable = true
			} else {
				m.peerTest.rolloutEvaluated = true
			}
			m.recomputeNextProbeWorkLocked()
		}
		m.mu.Unlock()
	}

	var timedOutAccepted []*vquicPendingProbe
	var timedOutInconclusive []*vquicPendingProbe
	for _, probe := range expired {
		probe.mu.Lock()
		// If an AEAD-verified probe arrived (hasDeferred) but Charlie's RouterInfo
		// never became available, treat as inconclusive rather than Firewalled.
		wasInconclusive := !probe.consumed && (!probe.hasAck || probe.hasDeferred)
		wasAccepted := probe.accepted && !probe.consumed && !probe.hasDeferred
		probe.consumed = true
		if probe.cipher != nil {
			probe.cipher.Wipe()
			probe.cipher = nil
		}
		clear(probe.deferredSig[:])
		probe.mu.Unlock()

		m.unregisterCID(probe.probeCID)
		if wasAccepted {
			timedOutAccepted = append(timedOutAccepted, probe)
		} else if wasInconclusive {
			timedOutInconclusive = append(timedOutInconclusive, probe)
		}
	}

	fireFirewalled := false
	retryAnotherBob := false
	var lastNonce uint32
	var remainingOnFirewalled []*vquicPendingProbe
	if len(timedOutAccepted) > 0 || len(timedOutInconclusive) > 0 {
		m.mu.Lock()
		if !m.closed && m.peerTestPending.Load() {
			for _, probe := range timedOutInconclusive {
				if len(m.peerTest.rejectedBobs) < vquicPeerTestMaxFailedBobs {
					m.peerTest.rejectedBobs[probe.bobPrefix] = nowNano + int64(vquicPeerTestFailedBobTTL)
				}
			}
			for _, probe := range timedOutAccepted {
				if len(m.peerTest.failedBobs) < vquicPeerTestMaxFailedBobs {
					m.peerTest.failedBobs[probe.bobPrefix] = nowNano + int64(vquicPeerTestFailedBobTTL)
				}
				lastNonce = binary.BigEndian.Uint32(probe.probeCID[:4])
			}
			m.peerTest.rolloutEvaluated = false
			if len(m.peerTest.failedBobs) >= 2 {
				remainingOnFirewalled = m.drainPendingProbesLocked()
				m.peerTestPending.Store(false)
				m.peerTest.armedAtNano = 0
				clear(m.peerTest.failedBobs)
				clear(m.peerTest.rejectedBobs)
				fireFirewalled = true
			} else {
				retryAnotherBob = true
			}
			m.recomputeNextProbeWorkLocked()
		}
		m.mu.Unlock()
	}

	if len(remainingOnFirewalled) > 0 {
		m.wipeAndUnregisterProbes(remainingOnFirewalled)
	}

	if fireFirewalled {
		if m.metrics != nil {
			m.metrics.IncTransportVQUICPeerTestFirewalled()
		}
		m.completePeerTestResult(PeerTestResult{
			Nonce:      lastNonce,
			Outcome:    PeerTestFirewalled,
			Diagnostic: "vquic peer test firewalled (2-bob quorum)",
		})
	} else if retryAnotherBob {
		m.tryStartPeerTestOnExistingHelpers()
	}

	if fireUnavailable && m.onPeerTestUnavailable != nil {
		if ctx := m.currentContext(); ctx != nil && ctx.Err() == nil {
			m.onPeerTestUnavailable(ctx)
		}
	}
}
