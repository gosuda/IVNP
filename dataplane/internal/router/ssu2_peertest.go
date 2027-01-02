package router

import (
	"bytes"
	"cmp"
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
)

// PeerTestOutcome is the protocol result for one address family. Symmetric
// NAT is published as firewalled because it still requires introducers.
type PeerTestOutcome uint8

const (
	PeerTestUnknown PeerTestOutcome = iota
	PeerTestOK
	PeerTestFirewalled
	PeerTestSymmetricNAT
)

// PeerTestResult records a completed, authenticated Peer Test evaluation.
type PeerTestResult struct {
	Nonce      uint32
	Outcome    PeerTestOutcome
	Diagnostic string
}

const (
	ssu2PeerTestRoleAlice uint8 = iota + 1
	ssu2PeerTestRoleBob
	ssu2PeerTestRoleCharlie
)

// ssu2PeerTestState records only authenticated observations, bounded by m.maxPending.
type ssu2PeerTestState struct {
	message4         *dataplanessu2.PeerTestBlock
	message5         *dataplanessu2.PeerTestBlock
	message7         *dataplanessu2.PeerTestBlock
	timer            *time.Timer
	sixTimer         *time.Timer
	diagnostic       string
	endpoint         netip.AddrPort
	message5Source   netip.AddrPort
	message7Source   netip.AddrPort
	expiresNano      int64
	nonce            uint32
	role             uint8
	message6Received bool
	message6Sent     bool
	message5Verified bool
	bob              foundation.Hash
	alice            foundation.Hash
	charlie          foundation.Hash
	message5Peer     foundation.Hash
}

func (s *ssu2PeerTestState) effectiveRole(local foundation.Hash) uint8 {
	if s.role != 0 {
		return s.role
	}
	if s.alice == local && s.bob != local && s.charlie != local {
		return ssu2PeerTestRoleAlice
	}
	if s.bob == local && s.alice != local && s.charlie != local {
		return ssu2PeerTestRoleBob
	}
	if s.charlie == local && s.alice != local && s.bob != local {
		return ssu2PeerTestRoleCharlie
	}
	return 0
}

type ssu2PeerTestEvidence struct {
	endpoint netip.AddrPort
	observed netip.AddrPort
	count    uint8
}

// SendPeerTest sends an authenticated out-of-session phase-5, -6, or -7 Peer
// Test packet to a verified SSU2 RouterInfo. Signature generation remains with
// the caller because its signing key is outside transport ownership.
func (m *SSU2Manager) SendPeerTest(ctx context.Context, peer foundation.Hash, test dataplanessu2.PeerTestBlock) error {

	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if test.Message < 5 || test.Message > 7 || m.peers == nil {
		return ErrSSU2Peer
	}
	m.mu.RLock()
	running := m.runningLocked()
	m.mu.RUnlock()
	if !running {
		return ErrSSU2Session
	}
	info, ok := m.peers.RouterInfo(peer)
	if !ok {
		return ErrSSU2Peer
	}
	address, err := m.selectSSU2Address(info)
	if err != nil {
		return err
	}
	remote, err := net.ResolveUDPAddr("udp", net.JoinHostPort(address.host, strconv.Itoa(int(address.port))))
	if err != nil {
		return ErrSSU2Peer
	}
	introKey := address.intro[:]
	if len(introKey) != 32 {
		return ErrSSU2Peer
	}
	return m.sendPeerTestPacketTo(ctx, remote, introKey, test)
}

func (m *SSU2Manager) sendPeerTestPacketTo(ctx context.Context, remote *net.UDPAddr, introKey []byte, test dataplanessu2.PeerTestBlock) error {
	if len(introKey) != 32 || remote == nil {
		return ErrSSU2Peer
	}
	var payloadStorage [dataplanessu2.MaxIPv4PacketLen]byte
	payload, err := ssu2DateTimeBlockTo(payloadStorage[:0], m.now())
	if err != nil {
		return err
	}
	payload, err = dataplanessu2.MarshalPeerTestBlock(payload, test)
	if err != nil {
		return err
	}
	destinationID, sourceID := dataplanessu2.PeerTestConnectionIDs(test.Nonce)
	if test.Message == 6 {
		destinationID, sourceID = sourceID, destinationID
	}
	packetNumber, err := randomPacketNumber()
	if err != nil {
		return err
	}

	var packetStorage [dataplanessu2.MaxIPv4PacketLen]byte
	packet, err := dataplanessu2.BuildPeerTest(packetStorage[:], introKey, destinationID, sourceID, packetNumber, payload, m.networkID)
	if err != nil {
		return err
	}
	return m.writeRelayToContext(ctx, packet, remote, uint64(test.Nonce))
}

func (m *SSU2Manager) sendPeerTestToEndpoint(ctx context.Context, peer foundation.Hash, test dataplanessu2.PeerTestBlock, target netip.AddrPort) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if test.Message < 5 || test.Message > 7 || m.peers == nil || !target.IsValid() || target.Port() == 0 {
		return ErrSSU2Peer
	}
	m.mu.RLock()
	running := m.runningLocked()
	m.mu.RUnlock()
	if !running {
		return ErrSSU2Session
	}
	info, ok := m.peers.RouterInfo(peer)
	if !ok {
		return ErrSSU2Peer
	}
	introKey, err := selectSSU2IntroKey(info, target.Addr().Is6())
	if err != nil {
		return err
	}
	return m.sendPeerTestPacketTo(ctx, udpAddressFromAddrPort(target), introKey[:], test)
}

func selectSSU2IntroKey(info foundation.NetworkDatabaseRouterInfo, wantIPv6 bool) ([32]byte, error) {
	var fallback [32]byte
	haveFallback := false
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil {
			return [32]byte{}, err
		}
		if !ok {
			if haveFallback {
				return fallback, nil
			}
			return [32]byte{}, ErrSSU2Peer
		}
		if !bytes.Equal(address.TransportStyle, []byte("SSU")) && !bytes.Equal(address.TransportStyle, []byte("SSU2")) {
			continue
		}
		var host, intro, version string
		options := address.Options.Iterator()
		for {
			name, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			switch string(name) {
			case "host":
				host = string(value)
			case "i":
				intro = string(value)
			case "v":
				version = string(value)
			}
		}
		if !supportsSSU2Version(version) {
			continue
		}
		introKey, introErr := foundation.DecodeI2PBase64([]byte(intro))
		if introErr != nil || len(introKey) != 32 {
			continue
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil && ip.Unmap().Is6() == wantIPv6 {
			var matched [32]byte
			copy(matched[:], introKey)
			return matched, nil
		}
		if !haveFallback {
			copy(fallback[:], introKey)
			haveFallback = true
		}
	}
}

// maybeStartPeerTest activates peer testing for newly established outbound
// sessions while retaining one bounded in-flight test per Bob.
func (m *SSU2Manager) maybeStartPeerTest(bob foundation.Hash) {
	if m.outboundOnly {
		return
	}
	m.mu.RLock()
	running := m.runningLocked()
	for _, state := range m.peerTests {
		if state.bob == bob {
			running = false
			break
		}
	}
	ctx := m.ctx
	if running {
		m.wg.Add(1)
	}
	m.mu.RUnlock()
	if running {
		go func() {
			defer m.wg.Done()
			_ = m.StartPeerTest(ctx, bob)
		}()
	}
}

// TriggerPeerTest starts a bounded Alice-side SSU2 Peer Test over an existing
// active session (if any) that does not already have a Peer Test in flight.
// Callers invoke this after publishing a newly mapped or rotated SSU2 endpoint
// so reachability is re-verified without waiting for brand-new outbound dials.
func (m *SSU2Manager) TriggerPeerTest() bool {
	if m == nil || m.outboundOnly {
		return false
	}
	var bob foundation.Hash
	var found bool
	m.mu.RLock()
	if m.runningLocked() {
		for peer, session := range m.sessionsByPeer {
			if !m.sessionActiveLocked(session) {
				continue
			}
			inFlight := false
			for _, state := range m.peerTests {
				if state.bob == peer {
					inFlight = true
					break
				}
			}
			if !inFlight {
				bob = peer
				found = true
				break
			}
		}
	}
	m.mu.RUnlock()
	if !found {
		return false
	}
	m.maybeStartPeerTest(bob)
	return true
}

// StartPeerTest begins the Alice side of the SSU2 Peer Test process over an
// existing authenticated session with Bob.
func (m *SSU2Manager) StartPeerTest(ctx context.Context, bob foundation.Hash) error {

	if ctx == nil {
		ctx = context.
			Background()
	}
	session, err := m.establish(ctx, bob)
	if err != nil {
		return err
	}
	endpoint, err := m.localSSU2Endpoint()
	if err != nil {
		return err
	}
	nonce, err := randomPacketNumber()
	if err != nil || nonce == 0 {
		return ErrSSU2Session
	}
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return ErrSSU2Session
	}
	test := dataplanessu2.PeerTestBlock{Message: 1, Nonce: nonce, Timestamp: uint32(m.now().Unix()), Address: endpoint}
	input, err := dataplanessu2.PeerTestSignatureInput(nil, bob[:], nil, test)
	if err != nil {
		return err
	}
	test.Signature, err = m.signSSU2Control(input)
	clear(input)
	if err != nil || len(test.Signature) == 0 {
		return ErrSSU2Session
	}
	var payloadStorage [dataplanessu2.MaxIPv4PacketLen]byte
	payload, err := dataplanessu2.MarshalPeerTestBlock(payloadStorage[:0], test)
	if err != nil {
		return err
	}
	state := &ssu2PeerTestState{
		nonce: nonce, role: ssu2PeerTestRoleAlice, bob: bob, alice: bindings.LocalInfo.Hash(), endpoint: endpoint,
		expiresNano: ssu2TimeNano(m.now().Add(m.timeout)),
	}
	m.mu.Lock()
	if !m.runningLocked() || len(m.peerTests) >= m.maxPending || m.peerTests[nonce] != nil {
		m.mu.Unlock()
		return ErrSSU2Session
	}
	m.peerTests[nonce] = state
	state.timer = time.AfterFunc(m.timeout, func() { m.expirePeerTest(nonce, state) })
	m.mu.Unlock()
	if err = m.sendSessionData(session, payload, true); err != nil {
		m.expirePeerTest(nonce, state)
		return err
	}
	return nil
}

func (m *SSU2Manager) handlePeerTest(header dataplanessu2.LongHeader, payload []byte, remote net.Addr) {
	if header.Token != 0 {
		return
	}
	iterator := dataplanessu2.NewBlockIterator(payload)
	for {
		block, ok, err := iterator.Next()
		if err != nil || !ok {
			return
		}
		if block.Type != dataplanessu2.BlockPeerTest {
			continue
		}
		test, err := dataplanessu2.ParsePeerTestBlock(block.Data)
		if err != nil || test.Message < 5 || test.Message > 7 || !m.relayTimestampValid(test.Timestamp) {
			return
		}
		destinationID, sourceID := dataplanessu2.PeerTestConnectionIDs(test.Nonce)
		if test.Message == 6 {
			destinationID, sourceID = sourceID, destinationID
		}
		if header.DestinationID != destinationID || header.SourceID != sourceID {
			return
		}
		if m.handleOutOfSessionPeerTest(test, remote) {
			m.mu.RLock()
			handler := m.onPeerTest
			m.mu.RUnlock()
			if handler != nil {
				handler(test, remote)
			}
		}
		return
	}
}

func (m *SSU2Manager) handleSessionPeerTest(session *ssu2TransportSession, test dataplanessu2.PeerTestBlock) {
	if test.Message < 1 || test.Message > 4 || !m.relayTimestampValid(test.Timestamp) {
		return
	}
	switch test.Message {
	case 1:
		m.handlePeerTestOne(session, test)
	case 2:
		m.handlePeerTestTwo(session, test)
	case 3:
		m.handlePeerTestThree(session, test)
	case 4:
		m.handlePeerTestFour(session, test)
	}
}

func (m *SSU2Manager) handlePeerTestOne(alice *ssu2TransportSession, test dataplanessu2.PeerTestBlock) {
	if m.disablePeerTestHelper {
		m.sendPeerTestReject(alice, test, 1)
		return
	}
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil || !peerTestEndpointMatches(alice.remoteAddr(), test.Address) ||
		!m.verifyPeerTest(alice.peer, bindings.LocalInfo.Hash(), foundation.Hash{}, test) {
		m.sendPeerTestReject(alice, test, 5)
		return
	}
	charlie := m.peerTestCharlie(alice, test.Address.Addr().Is4())
	if charlie == nil {
		m.sendPeerTestReject(alice, test, 2)
		return
	}
	state := &ssu2PeerTestState{
		nonce: test.Nonce, role: ssu2PeerTestRoleBob, bob: bindings.LocalInfo.Hash(), alice: alice.peer,
		charlie: charlie.peer, endpoint: test.Address, expiresNano: ssu2TimeNano(m.now().Add(m.timeout)),
	}
	m.mu.Lock()
	if !m.runningLocked() || len(m.peerTests) >= m.maxPending || m.peerTests[test.Nonce] != nil {
		m.mu.Unlock()
		m.sendPeerTestReject(alice, test, 3)
		return
	}
	m.peerTests[test.Nonce] = state
	state.timer = time.AfterFunc(m.timeout, func() { m.expirePeerTest(test.Nonce, state) })
	m.mu.Unlock()
	forward := test
	forward.Message, forward.HasHash, forward.Hash = 2, true, alice.peer
	if err := m.sendPeerTestBlock(charlie, forward); err != nil {
		m.expirePeerTest(test.Nonce, state)
		m.sendPeerTestReject(alice, test, 2)
	}
}

func (m *SSU2Manager) handlePeerTestTwo(bob *ssu2TransportSession, test dataplanessu2.PeerTestBlock) {
	if m.disablePeerTestHelper {
		return
	}
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return
	}
	localHash := bindings.LocalInfo.Hash()
	if !test.HasHash || test.Hash == localHash || test.Hash == bob.peer ||
		!m.verifyPeerTest(test.Hash, bob.peer, foundation.Hash{}, test) {
		return
	}
	response := dataplanessu2.PeerTestBlock{Message: 3, Nonce: test.Nonce, Timestamp: uint32(m.now().Unix()), Address: test.Address}
	input, err := dataplanessu2.PeerTestSignatureInput(nil, bob.peer[:], test.Hash[:], response)
	if err != nil {
		return
	}
	response.Signature, err = m.signSSU2Control(input)
	clear(input)
	if err != nil || len(response.Signature) == 0 {
		return
	}
	state := &ssu2PeerTestState{
		nonce: test.Nonce, role: ssu2PeerTestRoleCharlie, bob: bob.peer, alice: test.Hash, charlie: localHash,
		endpoint: test.Address, expiresNano: ssu2TimeNano(m.now().Add(m.timeout)),
	}
	m.mu.Lock()
	if !m.runningLocked() || len(m.peerTests) >= m.maxPending || m.peerTests[test.Nonce] != nil {
		m.mu.Unlock()
		return
	}
	ctx := m.ctx
	m.peerTests[test.Nonce] = state
	state.timer = time.AfterFunc(m.timeout, func() { m.expirePeerTest(test.Nonce, state) })
	m.mu.Unlock()
	if m.sendPeerTestBlock(bob, response) != nil {
		m.expirePeerTest(test.Nonce, state)
		return
	}
	// Message 5 is out-of-session and may arrive before Bob forwards message 4.
	phase5 := response
	phase5.Message = 5
	if validSSU2Endpoint(test.Address) && m.addressPolicy.allows(test.Address.Addr()) {
		_ = m.sendPeerTestToEndpoint(ctx, test.Hash, phase5, test.Address)
	} else {
		_ = m.SendPeerTest(ctx, test.Hash, phase5)
	}
}

func (m *SSU2Manager) handlePeerTestThree(charlie *ssu2TransportSession, test dataplanessu2.PeerTestBlock) {
	m.mu.RLock()
	state := m.peerTests[test.Nonce]
	bindings := m.bindings
	if state == nil || bindings.LocalInfo == nil {
		m.mu.RUnlock()
		return
	}
	localHash := bindings.LocalInfo.Hash()
	roleOK := state.effectiveRole(localHash) == ssu2PeerTestRoleBob && state.charlie == charlie.peer
	aliceHash := state.alice
	m.mu.RUnlock()
	if !roleOK || !m.verifyPeerTest(charlie.peer, localHash, aliceHash, test) {
		return
	}
	m.mu.RLock()
	alice := m.sessionsByPeer[aliceHash]
	m.mu.RUnlock()
	if alice == nil {
		return
	}
	forward := test
	forward.Message, forward.HasHash, forward.Hash = 4, true, charlie.peer
	if m.sendPeerTestBlock(alice, forward) == nil {
		m.expirePeerTest(test.Nonce, state)
	}
}

func (m *SSU2Manager) handlePeerTestFour(bob *ssu2TransportSession, test dataplanessu2.PeerTestBlock) {
	m.mu.RLock()
	state := m.peerTests[test.Nonce]
	bindings := m.bindings
	if state == nil || bindings.LocalInfo == nil || state.bob != bob.peer || !test.HasHash || state.message4 != nil {
		m.mu.RUnlock()
		return
	}
	localHash := bindings.LocalInfo.Hash()
	if state.effectiveRole(localHash) != ssu2PeerTestRoleAlice {
		m.mu.RUnlock()
		return
	}
	alice := state.alice
	m.mu.RUnlock()
	var verifier foundation.Hash
	if test.Code != 0 && test.Code < 64 {
		// Bob-originated rejection codes (1..63) must carry a zero Charlie hash
		// and be signed by Bob; a non-zero hash here cannot spoof Charlie.
		if test.Hash != (foundation.Hash{}) {
			return
		}
		verifier = state.bob
	} else {
		if test.Hash == localHash || test.Hash == bob.peer || test.Hash == (foundation.Hash{}) {
			return
		}
		verifier = test.Hash
	}
	if !m.verifyPeerTest(verifier, state.bob, alice, test) {
		return
	}
	if test.Code != 0 {
		outcome := PeerTestFirewalled
		if test.Code < 64 {
			outcome = PeerTestUnknown
		}
		m.completePeerTestIfUnconfirmed(state, PeerTestResult{Nonce: test.Nonce, Outcome: outcome, Diagnostic: "peer test rejected"})
		return
	}
	test.Signature = nil
	copy := test
	m.mu.Lock()
	if m.peerTests[test.Nonce] != state || state.message4 != nil {
		m.mu.Unlock()
		return
	}
	state.charlie = test.Hash
	state.message4 = &copy
	if state.message5 != nil && state.message5Peer != test.Hash {
		state.message5 = nil
		state.message5Source = netip.AddrPort{}
		state.message5Peer = foundation.Hash{}
		state.message5Verified = false
	}
	result, done := m.peerTestResultLocked(state, false)
	m.mu.Unlock()
	if done {
		m.completePeerTest(state, result)
		return
	}
	m.schedulePeerTestSix(state)
}

func (m *SSU2Manager) handleOutOfSessionPeerTest(test dataplanessu2.PeerTestBlock, remote net.Addr) bool {
	source, sourceOK := peerTestSource(remote)
	if !sourceOK {
		return false
	}
	m.mu.RLock()
	state := m.peerTests[test.Nonce]
	if state == nil || state.expiresNano <= ssu2TimeNano(m.nowLocked()) || m.bindings.LocalInfo == nil {
		m.mu.RUnlock()
		return false
	}
	local := m.bindings.LocalInfo.Hash()
	role := state.effectiveRole(local)
	stateAlice := state.alice
	stateBob := state.bob
	var expected foundation.Hash
	var expectedEndpoint netip.AddrPort
	switch test.Message {
	case 5:
		if role != ssu2PeerTestRoleAlice {
			m.mu.RUnlock()
			return false
		}
		expected = state.charlie
	case 7:
		if role != ssu2PeerTestRoleAlice || state.charlie == (foundation.Hash{}) {
			m.mu.RUnlock()
			return false
		}
		expected = state.charlie
	case 6:
		if role != ssu2PeerTestRoleCharlie || state.alice == (foundation.Hash{}) {
			m.mu.RUnlock()
			return false
		}
		expected = state.alice
		expectedEndpoint = state.endpoint
	default:
		m.mu.RUnlock()
		return false
	}
	m.mu.RUnlock()
	if test.Message == 6 {
		if expectedEndpoint.IsValid() {
			if !source.IsValid() || source.Port() == 0 || source.Addr().Unmap() != expectedEndpoint.Addr().Unmap() || !m.addressPolicy.allows(source.Addr()) {
				return false
			}
		} else if !m.peerTestEndpointApproved(expected, source) {
			return false
		}
	} else if expected == (foundation.Hash{}) {
		var found bool
		expected, found = m.peerTestPeerAtEndpoint(source)
		if !found {
			return false
		}
	} else if !m.peerTestEndpointApproved(expected, source) {
		return false
	}

	// Verify out-of-session Message 5 / signed Message 7 signatures outside m.mu
	// so invalid/forged packets cannot poison state.message5 or hold m.mu during
	// NetDB lookup and public-key verification.
	message5Verified := false
	switch test.Message {
	case 5:
		if len(test.Signature) == 0 {
			return false
		}
		phase3 := test
		phase3.Message = 3
		if !m.verifyPeerTest(expected, stateBob, stateAlice, phase3) {
			return false
		}
		message5Verified = true
	case 7:
		if len(test.Signature) != 0 {
			phase4 := test
			phase4.Message, phase4.HasHash, phase4.Hash = 4, true, expected
			if !m.verifyPeerTest(expected, stateBob, stateAlice, phase4) {
				return false
			}
		}
	}

	test.Signature = bytes.Clone(test.Signature)
	copy := test
	m.mu.Lock()
	if m.peerTests[test.Nonce] != state || state.expiresNano <= ssu2TimeNano(m.nowLocked()) {
		m.mu.Unlock()
		return false
	}
	switch test.Message {
	case 5:
		if state.message5 != nil || (state.charlie != (foundation.Hash{}) && state.charlie != expected) {
			m.mu.Unlock()
			return false
		}
		state.message5, state.message5Source, state.message5Peer, state.message5Verified = &copy, source, expected, message5Verified
	case 6:
		if state.message6Received {
			m.mu.Unlock()
			return false
		}
		state.message6Received = true
		alice := state.alice
		ctx := m.ctx
		m.mu.Unlock()
		response := test
		response.Message = 7
		response.Signature = nil
		response.Address = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		_ = m.sendPeerTestToEndpoint(ctx, alice, response, response.Address)
		return true
	case 7:
		if state.message7 != nil {
			m.mu.Unlock()
			return false
		}
		state.message7, state.message7Source = &copy, source
	}
	result, done := m.peerTestResultLocked(state, false)
	m.mu.Unlock()
	if done {
		m.completePeerTest(state, result)
	}
	return true
}

func (m *SSU2Manager) sendPeerTestBlock(session *ssu2TransportSession, test dataplanessu2.PeerTestBlock) error {
	var storage [dataplanessu2.MaxIPv4PacketLen]byte
	payload, err := dataplanessu2.MarshalPeerTestBlock(storage[:0], test)
	if err != nil {
		return err
	}
	return m.sendSessionDataNonBlocking(session, payload, true)
}

func (m *SSU2Manager) sendPeerTestReject(alice *ssu2TransportSession, request dataplanessu2.PeerTestBlock, code uint8) {
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return
	}
	reject := dataplanessu2.PeerTestBlock{Message: 4, Code: code, Nonce: request.Nonce, Timestamp: uint32(m.now().Unix()), Address: request.Address, HasHash: true}
	bobHash := bindings.LocalInfo.Hash()
	input, err := dataplanessu2.PeerTestSignatureInput(nil, bobHash[:], alice.peer[:], reject)
	if err != nil {
		return
	}
	reject.Signature, err = m.signSSU2Control(input)
	clear(input)
	if err == nil {
		_ = m.sendPeerTestBlock(alice, reject)
	}
}

func (m *SSU2Manager) verifyPeerTest(peer, bob, alice foundation.Hash, test dataplanessu2.PeerTestBlock) bool {
	info, known := m.routerInfo(peer)
	if !known {
		return false
	}
	input, err := dataplanessu2.PeerTestSignatureInput(nil, bob[:], alice[:], test)
	if err != nil {
		return false
	}
	valid, verifyErr := info.Identity.Verify(input, test.Signature)
	clear(input)
	return verifyErr == nil && valid
}

func (m *SSU2Manager) peerTestEndpointApproved(peer foundation.Hash, source netip.AddrPort) bool {
	info, ok := m.routerInfo(peer)
	return ok && peerTestInfoEndpointApproved(info, source)
}

func peerTestInfoEndpointApproved(info foundation.NetworkDatabaseRouterInfo, source netip.AddrPort) bool {
	if !source.IsValid() {
		return false
	}
	address, err := selectSSU2Address(info)
	if err != nil {
		return false
	}
	host, err := netip.ParseAddr(address.host)
	if err != nil {
		return false
	}
	expected := netip.AddrPortFrom(host.Unmap(), address.port)
	return expected == netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
}

func (m *SSU2Manager) peerTestPeerAtEndpoint(source netip.AddrPort) (foundation.Hash, bool) {
	if m.peers == nil {
		return foundation.Hash{}, false
	}
	return m.peers.PeerAtEndpoint(source)
}

// +checklocksexclude:m.mu
func (m *SSU2Manager) peerTestCharlie(alice *ssu2TransportSession, ipv4 bool) *ssu2TransportSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, session := range m.sessionsByPeer {
		if session == alice || !m.sessionActiveLocked(session) {
			continue
		}
		remote, ok := session.remoteAddr().(*net.UDPAddr)
		if ok && remote.IP.To4() != nil == ipv4 {
			return session
		}
	}
	return nil
}

func peerTestEndpointMatches(remote net.Addr, endpoint netip.AddrPort) bool {
	source, ok := remote.(interface{ AddrPort() netip.AddrPort })
	if !ok || endpoint.Port() < 1024 {
		return false
	}
	address := source.AddrPort().Addr()
	if !address.IsValid() || address.Is4In6() || address.Is4() != endpoint.Addr().Is4() {
		return false
	}
	if address.Is4() {
		return address == endpoint.Addr()
	}
	address16, endpoint16 := address.As16(), endpoint.Addr().As16()
	return bytes.Equal(address16[:8], endpoint16[:8])
}

// peerTestSourceMatches accepts out-of-session phases only from the Charlie
// endpoint currently authenticated in RouterInfo; the PeerTest address is
// Alice's observed endpoint and is not a substitute for the UDP source.
func peerTestSource(remote net.Addr) (netip.AddrPort, bool) {
	source, ok := remote.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		return netip.AddrPort{}, false
	}
	endpoint := source.AddrPort()
	return endpoint, endpoint.IsValid()
}

func (m *SSU2Manager) schedulePeerTestSix(state *ssu2PeerTestState) {
	delay := min(max(m.timeout/4, 500*time.Millisecond), 3*time.Second)
	m.mu.Lock()
	if m.peerTests[state.nonce] != state || state.message6Sent || state.sixTimer != nil {
		m.mu.Unlock()
		return
	}
	state.sixTimer = time.AfterFunc(delay, func() {
		m.mu.Lock()
		if m.peerTests[state.nonce] != state || state.message6Sent || state.message4 == nil {
			m.mu.Unlock()
			return
		}
		state.message6Sent = true
		charlie, phase4, ctx := state.charlie, *state.message4, m.ctx
		m.mu.Unlock()
		phase4.Message, phase4.HasHash, phase4.Signature = 6, false, nil
		_ = m.SendPeerTest(ctx, charlie, phase4)
	})
	m.mu.Unlock()
}

func (m *SSU2Manager) expirePeerTest(nonce uint32, state *ssu2PeerTestState) {
	m.mu.Lock()
	if m.peerTests[nonce] != state {
		m.mu.Unlock()
		return
	}
	isAlice := m.bindings.LocalInfo != nil && state.effectiveRole(m.bindings.LocalInfo.Hash()) == ssu2PeerTestRoleAlice
	if !isAlice {
		delete(m.peerTests, nonce)
		if state.timer != nil {
			state.timer.Stop()
		}
		if state.sixTimer != nil {
			state.sixTimer.Stop()
		}
		m.mu.Unlock()
		return
	}
	result, done := m.peerTestResultLocked(state, true)
	if !done {
		result, done = PeerTestResult{Nonce: nonce, Outcome: PeerTestUnknown, Diagnostic: "peer test timed out"}, true
	}
	m.mu.Unlock()
	if done {
		m.completePeerTest(state, result)
	}
}

// +checklocks:m.mu
func (m *SSU2Manager) peerTestResultLocked(state *ssu2PeerTestState, final bool) (PeerTestResult, bool) {
	if state.message4 == nil {
		if final {
			return PeerTestResult{Nonce: state.nonce, Outcome: PeerTestUnknown, Diagnostic: "missing message 4"}, true
		}
		return PeerTestResult{}, false
	}
	if state.message4.Code != 0 {
		return PeerTestResult{Nonce: state.nonce, Outcome: PeerTestFirewalled, Diagnostic: "peer test rejected"}, true
	}
	if state.message5 != nil && (!state.message5Verified || len(state.message5.Signature) == 0) {
		state.diagnostic = "invalid message 5 signature"
		state.message5 = nil
	}
	if state.message5 != nil && state.message7 != nil {
		diagnostic := ""
		if state.message4.Address != state.message7.Address {
			diagnostic = "Charlie observed a different endpoint"
		}
		return PeerTestResult{Nonce: state.nonce, Outcome: PeerTestOK, Diagnostic: diagnostic}, true
	}
	if state.message5 == nil && state.message7 != nil {
		expected, observed := state.message4.Address, state.message7.Address
		if expected == observed {
			return PeerTestResult{Nonce: state.nonce, Outcome: PeerTestFirewalled, Diagnostic: cmp.Or(state.diagnostic, "messages 4 and 7 match; message 5 absent")}, true
		}
		if expected.Addr() == observed.Addr() {
			key := expected.Addr().String()
			evidence := m.symmetricEvidence[key]
			if evidence.endpoint == expected && evidence.observed == observed {
				evidence.count++
			} else {
				evidence = ssu2PeerTestEvidence{endpoint: expected, observed: observed, count: 1}
			}
			m.symmetricEvidence[key] = evidence
			if evidence.count >= 2 {
				return PeerTestResult{Nonce: state.nonce, Outcome: PeerTestSymmetricNAT, Diagnostic: "confirmed symmetric NAT endpoint translation"}, true
			}
			return PeerTestResult{Nonce: state.nonce, Outcome: PeerTestFirewalled, Diagnostic: "possible symmetric NAT; confirmation required"}, true
		}
		return PeerTestResult{Nonce: state.nonce, Outcome: PeerTestFirewalled, Diagnostic: "message 7 IP differs from message 4"}, true
	}
	if final {
		return PeerTestResult{Nonce: state.nonce, Outcome: PeerTestUnknown, Diagnostic: "peer test timed out before message 7"}, true
	}
	return PeerTestResult{}, false
}

func (m *SSU2Manager) completePeerTest(state *ssu2PeerTestState, result PeerTestResult) {
	m.completePeerTestWithCheck(state, result, false)
}

func (m *SSU2Manager) completePeerTestIfUnconfirmed(state *ssu2PeerTestState, result PeerTestResult) {
	m.completePeerTestWithCheck(state, result, true)
}

func (m *SSU2Manager) completePeerTestWithCheck(state *ssu2PeerTestState, result PeerTestResult, requireNoMessage4 bool) {
	m.mu.Lock()
	if m.closed || m.peerTests[state.nonce] != state {
		m.mu.Unlock()
		return
	}
	if requireNoMessage4 && state.message4 != nil {
		m.mu.Unlock()
		return
	}
	delete(m.peerTests, state.nonce)
	if state.timer != nil {
		state.timer.Stop()
	}
	if state.sixTimer != nil {
		state.sixTimer.Stop()
	}
	publish, handler, ctx := m.publishPeerTestResult, m.onPeerTestResult, m.ctx
	m.mu.Unlock()
	if publish != nil {
		publish(ctx, result)
	}
	if result.Outcome == PeerTestFirewalled || result.Outcome == PeerTestSymmetricNAT {
		m.maintainIntroducers()
	}
	if handler != nil {
		handler(result)
	}
}
