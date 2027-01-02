package router

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/netaddr"
)

const (
	ssu2RelayRejectTagNotFound    = 5
	ssu2RelayRejectLimit          = 3
	ssu2RelayRejectSignature      = 67
	ssu2RelayRejectUnsupported    = 65
	ssu2RelayRejectCharlieLimit   = 66
	ssu2RelayRejectAliceUnknown   = 70
	ssu2RelayRejectGeneralFailure = 64
)

// ssu2MaxRelayForwardsPerSource caps the relay forwards one IPv4 address or
// IPv6 /64 may hold as Alice. Each forward makes this router send Alice's
// RouterInfo and a RelayIntro to Charlie, so the cap keeps one source from
// using the whole MaxPending table to amplify traffic toward introducees.
const ssu2MaxRelayForwardsPerSource = 4

// +checklocks:m.mu
func (m *SSU2Manager) finishRelayRequestLocked(nonce uint32, relay *ssu2RelayRequest, err error) {
	if relay == nil || relay.completed || m.relayRequests[nonce] != relay {
		return
	}
	relay.completed = true
	relay.err = err
	if relay.timer != nil {
		relay.timer.Stop()
	}
	delete(m.relayRequests, nonce)
	close(relay.ready)
}

func (m *SSU2Manager) expireIntroductions(now time.Time) {
	nowNano := ssu2TimeNano(now)
	m.mu.Lock()
	for nonce, relay := range m.relayRequests {
		if nowNano >= relay.expiresNano {
			m.finishRelayRequestLocked(nonce, relay, ErrSSU2Introduction)
		}
	}
	for nonce, forward := range m.relayForwards {
		if nowNano >= forward.expiresNano {
			delete(m.relayForwards, nonce)
		}
	}
	for nonce, deferred := range m.deferredRelayIntros {
		if nowNano >= deferred.expiresNano {
			if deferred.timer != nil {
				deferred.timer.Stop()
			}
			delete(m.deferredRelayIntros, nonce)
		}
	}
	retention := m.relayIntroRetention()
	for nonce, claim := range m.relayIntros {
		if time.Duration(nowNano-claim.seenNano) >= retention {
			delete(m.relayIntros, nonce)
		}
	}
	m.mu.Unlock()
}

// relayIntroRetention covers the whole interval in which relayTimestampValid
// accepts one RelayIntro, so a replay always finds its claim.
func (m *SSU2Manager) relayIntroRetention() time.Duration {
	return 2 * m.maxClockSkew
}

// grantedRelayTag reports whether this router, as Charlie, holds an unexpired
// relay tag from bob equal to tag. Only an introducer this router asked for a
// tag may forward RelayIntro blocks to it.
func (m *SSU2Manager) grantedRelayTag(bob foundation.Hash, tag uint32) bool {
	m.mu.RLock()
	lease, granted := m.advertisedRelays[bob]
	nowNano := ssu2TimeNano(m.nowLocked())
	m.mu.RUnlock()
	return granted && tag != 0 && lease.tag == tag && lease.expiresNano > nowNano
}

// claimRelayIntro records nonce for bob. It reports duplicate for a nonce
// already acted on, and limited when bob has used its budget of maxPending
// introductions within one handshake timeout.
func (m *SSU2Manager) claimRelayIntro(bob foundation.Hash, nonce uint32) (duplicate, limited bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	nowNano := ssu2TimeNano(m.nowLocked())
	if _, exists := m.relayIntros[nonce]; exists {
		return true, false
	}
	recent := 0
	retention := m.relayIntroRetention()
	for claimed, claim := range m.relayIntros {
		age := time.Duration(nowNano - claim.seenNano)
		if age >= retention {
			delete(m.relayIntros, claimed)
			continue
		}
		if claim.bob == bob && age < m.timeout {
			recent++
		}
	}
	if recent >= m.maxPending {
		return false, true
	}
	m.relayIntros[nonce] = ssu2RelayIntroClaim{bob: bob, seenNano: nowNano}
	return false, false
}

func (m *SSU2Manager) ssu2KeysForPeer(peer foundation.Hash) (ssu2PeerAddress, error) {
	info, ok := m.routerInfo(peer)
	if !ok {
		return ssu2PeerAddress{}, ErrSSU2Peer
	}
	return selectSSU2Keys(info)
}

func (m *SSU2Manager) routerInfo(peer foundation.Hash) (foundation.NetworkDatabaseRouterInfo, bool) {
	if m.peers == nil {
		return foundation.NetworkDatabaseRouterInfo{}, false
	}
	return m.peers.RouterInfo(peer)
}

func (m *SSU2Manager) signSSU2Control(message []byte) ([]byte, error) {
	m.mu.RLock()
	sign := m.signControl
	local := m.bindings.LocalInfo
	m.mu.RUnlock()
	signFn, ok := resolveRouterControlSigner(sign, local)
	if !ok {
		return nil, ErrSSU2Introduction
	}
	return signFn(message)
}

func (m *SSU2Manager) localSSU2Endpoint() (netip.AddrPort, error) {
	m.mu.RLock()
	source := m.introductionEndpoint
	m.mu.RUnlock()
	if source != nil {
		endpoint, err := source()
		if err != nil || !validSSU2Endpoint(endpoint) {
			return netip.AddrPort{}, ErrSSU2Introduction
		}
		return endpoint, nil
	}
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return netip.AddrPort{}, ErrSSU2Introduction
	}
	address, err := selectSSU2Address(bindings.LocalInfo.Snapshot())
	if err != nil {
		return netip.AddrPort{}, ErrSSU2Introduction
	}
	ip, err := netip.ParseAddr(address.host)
	if err != nil || !ip.IsValid() {
		return netip.AddrPort{}, ErrSSU2Introduction
	}
	endpoint := netip.AddrPortFrom(ip, address.port)
	if !validSSU2Endpoint(endpoint) {
		return netip.AddrPort{}, ErrSSU2Introduction
	}
	return endpoint, nil
}

func (m *SSU2Manager) relayTimestampValid(timestamp uint32) bool {
	delta := m.now().Unix() - int64(timestamp)
	if delta < 0 {
		delta = -delta
	}
	return time.Duration(delta)*time.Second <= m.maxClockSkew
}

func (m *SSU2Manager) handleRelayRequest(alice *ssu2TransportSession, request dataplanessu2.RelayRequest) {
	m.mu.RLock()
	charliePeer, found := m.introducers[request.RelayTag]
	charlie := m.sessionsByPeer[charliePeer]
	bindings := m.bindings
	m.mu.RUnlock()
	if bindings.LocalInfo == nil {
		return
	}
	localHash := bindings.LocalInfo.Hash()
	if !found || charlie == nil || !m.sessionActive(charlie) {
		m.sendRelayResponse(alice, localHash, dataplanessu2.RelayResponse{Code: ssu2RelayRejectTagNotFound, Nonce: request.Nonce, Timestamp: uint32(m.now().Unix())})
		return
	}
	aliceInfo, known := m.routerInfo(alice.peer)
	input, err := dataplanessu2.RelayRequestSignatureInput(nil, localHash[:], charliePeer[:], request)
	if err != nil || !known || !m.relayTimestampValid(request.Timestamp) {
		m.sendRelayResponse(alice, localHash, dataplanessu2.RelayResponse{Code: ssu2RelayRejectSignature, Nonce: request.Nonce, Timestamp: uint32(m.now().Unix())})
		return
	}
	valid, verifyErr := aliceInfo.Identity.Verify(input, request.Signature)
	clear(input)
	if verifyErr != nil || !valid {
		m.sendRelayResponse(alice, localHash, dataplanessu2.RelayResponse{Code: ssu2RelayRejectSignature, Nonce: request.Nonce, Timestamp: uint32(m.now().Unix())})
		return
	}
	source, _ := ssu2InboundSourceKey(alice.remoteAddr())
	m.mu.Lock()
	if _, exists := m.relayForwards[request.Nonce]; exists {
		m.mu.Unlock()
		return
	}
	if len(m.relayForwards) >= m.maxPending || m.relayForwardsFromLocked(source) >= ssu2MaxRelayForwardsPerSource {
		m.mu.Unlock()
		m.sendRelayResponse(alice, localHash, dataplanessu2.RelayResponse{Code: ssu2RelayRejectLimit, Nonce: request.Nonce, Timestamp: uint32(m.now().Unix())})
		return
	}
	jobs, ctx := m.relayStoreJobs, m.ctx
	if jobs == nil || ctx == nil || !m.runningLocked() {
		m.mu.Unlock()
		m.sendRelayResponse(alice, localHash, dataplanessu2.RelayResponse{Code: ssu2RelayRejectGeneralFailure, Nonce: request.Nonce, Timestamp: uint32(m.now().Unix())})
		return
	}
	m.relayForwards[request.Nonce] = ssu2RelayForward{alice: alice, charlie: charlie, source: source, expiresNano: ssu2TimeNano(m.nowLocked().Add(m.timeout))}
	m.mu.Unlock()

	request.Signature = bytes.Clone(request.Signature)
	job := ssu2RelayStoreJob{nonce: request.Nonce, request: request, alice: alice, charlie: charlie, aliceInfo: aliceInfo, localHash: localHash}
	select {
	case jobs <- job:
	case <-ctx.Done():
		m.failRelayForward(job)
	default:
		m.failRelayForward(job)
	}
}

// relayForwardsFromLocked counts the pending relay forwards whose Alice
// arrived from source.
//
// +checklocks:m.mu
func (m *SSU2Manager) relayForwardsFromLocked(source netip.Prefix) int {
	count := 0
	for _, forward := range m.relayForwards {
		if forward.source == source {
			count++
		}
	}
	return count
}

// relayStoreLoop drains bounded relay jobs. Multiple workers may compress
// independent RouterInfos concurrently; the shared cache is separately locked.
func (m *SSU2Manager) relayStoreLoop() {
	defer m.wg.Done()
	m.mu.RLock()
	ctx, jobs := m.ctx, m.relayStoreJobs
	m.mu.RUnlock()
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-jobs:
			m.forwardRelayStore(job)
		}
	}
}

func (m *SSU2Manager) forwardRelayStore(job ssu2RelayStoreJob) {
	m.mu.RLock()
	forward, active := m.relayForwards[job.nonce]
	m.mu.RUnlock()
	if !active || forward.alice != job.alice || forward.charlie != job.charlie {
		return
	}
	store, err := m.cachedSSU2RouterInfoStore(job.aliceInfo, m.now())
	if err == nil {
		// Local scratch keeps congestion-capacity waits inside sendData off
		// charlie's frameMu, which serializes path probing and teardown.
		var frame [dataplanessu2.MaxIPv4PacketLen]byte
		err = forEachSSU2I2NPFragment(frame[:], store, ssu2SessionPacketSize(job.charlie), func(fragment []byte, last bool) error {
			return m.sendSessionDataContext(context.Background(), job.charlie, fragment, ssu2SessionDataOptions{
				reliable:             true,
				congestionControlled: true,
				waitEgress:           last,
			})
		})
	}
	if err == nil {
		var intro []byte
		intro, err = dataplanessu2.MarshalRelayIntroBlock(nil, dataplanessu2.RelayIntro{AliceHash: [32]byte(job.alice.peer), Request: job.request})
		if err == nil {
			err = m.sendSessionData(job.charlie, intro, true)
		}

	}
	if err != nil {
		m.failRelayForward(job)
	}
}

func (m *SSU2Manager) failRelayForward(job ssu2RelayStoreJob) {
	m.mu.Lock()
	forward, active := m.relayForwards[job.nonce]
	active = active && forward.alice == job.alice && forward.charlie == job.charlie
	if active {
		delete(m.relayForwards, job.nonce)
	}
	m.mu.Unlock()
	if active {
		m.sendRelayResponse(job.alice, job.localHash, dataplanessu2.RelayResponse{Code: ssu2RelayRejectGeneralFailure, Nonce: job.request.Nonce, Timestamp: uint32(m.now().Unix())})
	}
}

func (m *SSU2Manager) handleRelayIntro(bob *ssu2TransportSession, intro dataplanessu2.RelayIntro) {
	m.handleRelayIntroAttempt(bob, intro, 0)
}

func (m *SSU2Manager) handleRelayIntroAttempt(bob *ssu2TransportSession, intro dataplanessu2.RelayIntro, attempt uint8) {
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return
	}
	localHash := bindings.LocalInfo.Hash()
	if !m.grantedRelayTag(bob.peer, intro.Request.RelayTag) {
		m.sendRelayResponse(bob, bob.peer, dataplanessu2.RelayResponse{Code: ssu2RelayRejectGeneralFailure, Nonce: intro.Request.Nonce, Timestamp: uint32(m.now().Unix())})
		return
	}
	response := dataplanessu2.RelayResponse{Code: ssu2RelayRejectAliceUnknown, Nonce: intro.Request.Nonce, Timestamp: uint32(m.now().Unix())}
	alice := foundation.Hash(intro.AliceHash)
	aliceInfo, known := m.routerInfo(alice)
	if !known && attempt < 3 && m.deferRelayIntro(bob, intro, attempt) {
		return
	}
	if known && m.relayTimestampValid(intro.Request.Timestamp) {
		response, delivered := m.processRelayIntro(bob, intro, localHash, aliceInfo)
		if delivered {
			return
		}
		m.sendRelayResponse(bob, bob.peer, response)
		return
	}
	m.sendRelayResponse(bob, bob.peer, response)
}

func (m *SSU2Manager) processRelayIntro(bob *ssu2TransportSession, intro dataplanessu2.RelayIntro, localHash foundation.Hash, aliceInfo foundation.NetworkDatabaseRouterInfo) (dataplanessu2.RelayResponse, bool) {
	response := dataplanessu2.RelayResponse{Code: ssu2RelayRejectSignature, Nonce: intro.Request.Nonce, Timestamp: uint32(m.now().Unix())}
	input, err := dataplanessu2.RelayRequestSignatureInput(nil, bob.peer[:], localHash[:], intro.Request)
	if err != nil {
		return response, false
	}
	valid, verifyErr := aliceInfo.Identity.Verify(input, intro.Request.Signature)
	clear(input)
	if verifyErr != nil || !valid {
		return response, false
	}
	if !validSSU2Endpoint(intro.Request.Endpoint) || !m.addressPolicy.allows(intro.Request.Endpoint.Addr()) {
		response.Code = ssu2RelayRejectUnsupported
		return response, false
	}
	duplicate, limited := m.claimRelayIntro(bob.peer, intro.Request.Nonce)
	if duplicate {
		return response, true
	}
	if limited {
		response.Code = ssu2RelayRejectCharlieLimit
		return response, false
	}
	endpoint, err := m.localSSU2Endpoint()
	if err != nil {
		response.Code = ssu2RelayRejectUnsupported
		return response, false
	}
	aliceAddress, err := selectSSU2Keys(aliceInfo)
	if err != nil {
		response.Code = ssu2RelayRejectAliceUnknown
		return response, false
	}
	destinationID, sourceID := dataplanessu2.RelayConnectionIDs(intro.Request.Nonce)
	remote := udpAddressFromAddrPort(intro.Request.Endpoint)
	m.mu.Lock()
	token, err := m.newTokenLocked(remote, destinationID, sourceID)
	m.mu.Unlock()
	if err != nil {
		response.Code = ssu2RelayRejectGeneralFailure
		return response, false
	}
	response = dataplanessu2.RelayResponse{
		Nonce:     intro.Request.Nonce,
		Timestamp: uint32(m.now().Unix()),
		Endpoint:  endpoint,
		Token:     token,
		HasToken:  true,
	}
	if !m.signRelayResponse(bob.peer, &response) {
		return response, true
	}
	block, err := dataplanessu2.MarshalRelayResponseBlock(nil, response)
	if err != nil || m.sendSessionDataNonBlocking(bob, block, true) != nil {
		return response, true
	}
	m.sendHolePunch(aliceAddress, intro.Request.Endpoint, response)
	return response, true
}

func (m *SSU2Manager) deferRelayIntro(bob *ssu2TransportSession, intro dataplanessu2.RelayIntro, attempt uint8) bool {
	m.mu.Lock()
	if !m.runningLocked() || len(m.deferredRelayIntros) >= m.maxPending {
		m.mu.Unlock()
		return false
	}
	nonce := intro.Request.Nonce
	if _, exists := m.deferredRelayIntros[nonce]; exists {
		m.mu.Unlock()
		return true
	}
	timer := time.AfterFunc(20*time.Millisecond, func() {
		m.mu.Lock()
		deferred, exists := m.deferredRelayIntros[nonce]
		if exists {
			delete(m.deferredRelayIntros, nonce)
		}
		run := exists && m.runningLocked()
		if run {
			m.wg.Add(1)
		}
		m.mu.Unlock()
		if run {
			defer m.wg.Done()
			m.handleRelayIntroAttempt(deferred.bob, deferred.intro, deferred.attempt+1)
		}
	})
	intro.Request.Signature = bytes.Clone(intro.Request.Signature)
	m.deferredRelayIntros[nonce] = ssu2DeferredRelayIntro{
		bob:         bob,
		intro:       intro,
		attempt:     attempt,
		expiresNano: ssu2TimeNano(m.nowLocked().Add(m.timeout)),
		timer:       timer,
	}
	m.mu.Unlock()
	return true
}

func (m *SSU2Manager) handleRelayResponse(from *ssu2TransportSession, response dataplanessu2.RelayResponse) {
	m.mu.RLock()
	relay := m.relayRequests[response.Nonce]
	m.mu.RUnlock()
	if relay == nil || from == nil || from.peer != relay.introducer {
		return
	}
	m.acceptRelayResponse(response, relay, true)
}

func (m *SSU2Manager) forwardRelayResponse(from *ssu2TransportSession, response dataplanessu2.RelayResponse, data []byte) {
	m.mu.Lock()
	forward, ok := m.relayForwards[response.Nonce]
	if ok && forward.charlie == from {
		delete(m.relayForwards, response.Nonce)
	} else {
		ok = false
	}
	m.mu.Unlock()
	if !ok {
		return
	}
	payload, err := dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockRelayResponse, data)
	if err == nil {
		_ = m.sendSessionDataNonBlocking(forward.alice, payload, true)
	}
}

func (m *SSU2Manager) acceptRelayResponse(response dataplanessu2.RelayResponse, relay *ssu2RelayRequest, authenticatedTransport bool) {
	if response.Code != 0 {
		if !authenticatedTransport {
			return
		}
		m.mu.Lock()
		m.finishRelayRequestLocked(response.Nonce, relay, ErrSSU2Introduction)
		m.mu.Unlock()
		return
	}
	if !m.relayTimestampValid(response.Timestamp) {
		if !authenticatedTransport {
			return
		}
		m.mu.Lock()
		m.finishRelayRequestLocked(response.Nonce, relay, ErrSSU2Introduction)
		m.mu.Unlock()
		return
	}
	targetInfo, known := m.routerInfo(relay.target)
	input, err := dataplanessu2.RelayResponseSignatureInput(nil, relay.introducer[:], response)
	valid, verifyErr := false, err
	if err == nil && known {
		valid, verifyErr = targetInfo.Identity.Verify(input, response.Signature)
		clear(input)
	}
	if verifyErr != nil || !valid {
		if !authenticatedTransport {
			return
		}
		m.mu.Lock()
		m.finishRelayRequestLocked(response.Nonce, relay, ErrSSU2Introduction)
		m.mu.Unlock()
		return
	}
	admitGen := m.admissionGen.Load()
	if admitFn := m.currentPeerAdmission(); admitFn != nil {
		request := PeerAdmission{Peer: relay.target, RouterInfo: targetInfo, Transport: PeerTransportSSU2, RemoteAddr: udpAddressFromAddrPort(response.Endpoint)}
		if admitErr := runPeerAdmission(m.currentContext(), admitFn, m.reporter, ingress.BoundarySSU2Packet, request); admitErr != nil {
			m.mu.Lock()
			m.finishRelayRequestLocked(response.Nonce, relay, admitErr)
			m.mu.Unlock()
			return
		}
	}
	m.startIntroducedOutbound(response, relay, admitGen)
}

func (m *SSU2Manager) startIntroducedOutbound(response dataplanessu2.RelayResponse, relay *ssu2RelayRequest, admitGen uint64) {
	destinationID, sourceID := dataplanessu2.RelayConnectionIDs(response.Nonce)
	m.mu.Lock()
	if relay.completed || m.relayRequests[response.Nonce] != relay {
		m.mu.Unlock()
		return
	}
	if session := m.sessionsByPeer[relay.target]; session != nil && !session.idle(m.nowLocked(), m.idleTimeout) {
		m.finishRelayRequestLocked(response.Nonce, relay, nil)
		m.mu.Unlock()
		return
	}
	pending, err := m.newIntroducedOutboundWithGenLocked(relay.target, relay.address, response.Endpoint, destinationID, sourceID, admitGen)
	if err != nil {
		finishErr := ErrSSU2Introduction
		if err == ErrPeerDenied {
			finishErr = ErrPeerDenied
		}
		m.finishRelayRequestLocked(response.Nonce, relay, finishErr)
		m.mu.Unlock()
		return
	}
	pending.tokenSent = true
	pending.introduced = true
	relay.started = true
	m.finishRelayRequestLocked(response.Nonce, relay, nil)
	m.mu.Unlock()
	m.sendSessionRequest(pending, response.Token)
}

func (m *SSU2Manager) sendRelayResponse(session *ssu2TransportSession, bobHash foundation.Hash, response dataplanessu2.RelayResponse) {
	if !m.signRelayResponse(bobHash, &response) {
		return
	}
	payload, err := dataplanessu2.MarshalRelayResponseBlock(nil, response)
	if err == nil {
		_ = m.sendSessionDataNonBlocking(session, payload, true)
	}
}

func (m *SSU2Manager) signRelayResponse(bobHash foundation.Hash, response *dataplanessu2.RelayResponse) bool {
	input, err := dataplanessu2.RelayResponseSignatureInput(nil, bobHash[:], *response)
	if err != nil {
		return false
	}
	response.Signature, err = m.signSSU2Control(input)
	clear(input)
	return err == nil && len(response.Signature) != 0
}

func (m *SSU2Manager) sendHolePunch(aliceAddress ssu2PeerAddress, remote netip.AddrPort, response dataplanessu2.RelayResponse) {
	if !validSSU2Endpoint(remote) || !m.addressPolicy.allows(remote.Addr()) {
		return
	}
	payload, err := m.holePunchPayload(response)
	if err != nil {
		return
	}
	destinationID, sourceID := dataplanessu2.RelayConnectionIDs(response.Nonce)
	packetNumber, err := randomPacketNumber()
	if err != nil {
		return
	}
	packet, err := dataplanessu2.BuildHolePunch(make([]byte, dataplanessu2.MaxIPv4PacketLen), aliceAddress.intro[:], destinationID, sourceID, 0, packetNumber, payload, m.networkID)
	if err == nil {
		_ = m.writeRelayTo(packet, udpAddressFromAddrPort(remote), uint64(response.Nonce))
	}
}

func (m *SSU2Manager) holePunchPayload(response dataplanessu2.RelayResponse) ([]byte, error) {
	payload, err := ssu2DateTimeBlock(m.now())
	if err != nil {
		return nil, err
	}
	endpoint := response.Endpoint
	data, err := ssu2EndpointData(endpoint)
	if err != nil {
		return nil, err
	}
	payload, err = dataplanessu2.MarshalBlock(payload, dataplanessu2.BlockAddress, data)
	if err != nil {
		return nil, err
	}
	return dataplanessu2.MarshalRelayResponseBlock(payload, response)
}

func (m *SSU2Manager) handleHolePunch(header dataplanessu2.LongHeader, payload []byte, _ net.Addr) {
	iterator := dataplanessu2.NewBlockIterator(payload)
	var response dataplanessu2.RelayResponse
	for {
		block, ok, err := iterator.Next()
		if err != nil || !ok {
			return
		}
		if block.Type != dataplanessu2.BlockRelayResponse {
			continue
		}
		response, err = dataplanessu2.ParseRelayResponseBlock(block.Data)
		if err != nil {
			return
		}
		break
	}
	destinationID, sourceID := dataplanessu2.RelayConnectionIDs(response.Nonce)
	if header.DestinationID != destinationID || header.SourceID != sourceID {
		return
	}
	m.mu.RLock()
	relay := m.relayRequests[response.Nonce]
	m.mu.RUnlock()
	if relay != nil {
		m.acceptRelayResponse(response, relay, false)
	}
}

// ssu2RouterInfoStore constructs a one-off deterministic store. Relay
// forwarding uses cachedSSU2RouterInfoStore from its control-plane worker.
func ssu2RouterInfoStore(info foundation.NetworkDatabaseRouterInfo, now time.Time) (foundation.I2NPMessage, error) {
	snapshot, err := newSSU2RouterInfoStoreSnapshot(info)
	if err != nil {
		return foundation.I2NPMessage{}, err
	}
	return snapshot.message(now)
}

// cachedSSU2RouterInfoStore refreshes an entry when the immutable RouterInfo
// bytes change. Compression runs outside the cache lock.
func (m *SSU2Manager) cachedSSU2RouterInfoStore(info foundation.NetworkDatabaseRouterInfo, now time.Time) (foundation.I2NPMessage, error) {
	hash := info.Hash()
	raw := info.Bytes()
	m.routerInfoStoresMu.RLock()
	cached, ok := m.routerInfoStores[hash]
	m.routerInfoStoresMu.RUnlock()
	if ok && bytes.Equal(cached.raw, raw) {
		return cached.message(now)
	}
	snapshot, err := newSSU2RouterInfoStoreSnapshot(info)
	if err != nil {
		return foundation.I2NPMessage{}, err
	}
	snapshot.storedNano = ssu2TimeNano(now)
	m.routerInfoStoresMu.Lock()
	if m.routerInfoStores == nil {
		m.routerInfoStores = make(map[foundation.Hash]ssu2RouterInfoStoreSnapshot)
	}
	current, exists := m.routerInfoStores[hash]
	switch {
	case exists && bytes.Equal(current.raw, raw):
		snapshot = current
	case exists:
		m.routerInfoStores[hash] = snapshot
	default:
		m.evictSSU2RouterInfoStoresLocked()
		m.routerInfoStores[hash] = snapshot
	}
	m.routerInfoStoresMu.Unlock()
	return snapshot.message(now)
}

// evictSSU2RouterInfoStoresLocked makes room for one new entry by dropping
// the oldest stored snapshots. A relay only forwards stores for established
// sessions, so the cache never needs more entries than the session limit.
//
// +checklocks:m.routerInfoStoresMu
func (m *SSU2Manager) evictSSU2RouterInfoStoresLocked() {
	limit := m.maxSessions
	if limit <= 0 {
		limit = defaultSSU2MaxSessions
	}
	for len(m.routerInfoStores) >= limit {
		var oldest foundation.Hash
		var oldestStored int64
		first := true
		for hash, cached := range m.routerInfoStores {
			if first || cached.storedNano < oldestStored {
				oldest, oldestStored, first = hash, cached.storedNano, false
			}
		}
		delete(m.routerInfoStores, oldest)
	}
}

func newSSU2RouterInfoStoreSnapshot(info foundation.NetworkDatabaseRouterInfo) (ssu2RouterInfoStoreSnapshot, error) {
	raw := info.Bytes()
	if len(raw) == 0 || len(raw) > foundation.NetworkDatabaseMaxRouterInfoBytes {
		return ssu2RouterInfoStoreSnapshot{}, ErrSSU2Peer
	}
	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	if err != nil {
		return ssu2RouterInfoStoreSnapshot{}, err
	}
	writer.Header.ModTime = time.Unix(0, 0)
	writer.Header.OS = 255
	if _, err = writer.Write(raw); err == nil {
		err = writer.Close()
	}
	if err != nil {
		return ssu2RouterInfoStoreSnapshot{}, err
	}
	if compressed.Len() == 0 || compressed.Len() > foundation.NetworkDatabaseMaxRouterInfoBytes || compressed.Len() > 0xffff {
		return ssu2RouterInfoStoreSnapshot{}, ErrSSU2Peer
	}
	return ssu2RouterInfoStoreSnapshot{
		raw:        append([]byte(nil), raw...),
		compressed: append([]byte(nil), compressed.Bytes()...),
		hash:       info.Hash(),
	}, nil
}

func (snapshot ssu2RouterInfoStoreSnapshot) message(now time.Time) (foundation.I2NPMessage, error) {
	payload := make([]byte, 39+len(snapshot.compressed))
	copy(payload[:32], snapshot.hash[:])
	payload[32] = byte(foundation.I2NPStoreRouterInfo)
	binary.BigEndian.PutUint16(payload[37:39], uint16(len(snapshot.compressed)))
	copy(payload[39:], snapshot.compressed)
	if _, err := foundation.I2NPParseDatabaseStore(payload); err != nil {
		return foundation.I2NPMessage{}, err
	}
	id, err := randomPacketNumber()
	if err != nil {
		return foundation.I2NPMessage{}, err
	}
	return foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: id, Expiration: uint64(now.Add(time.Minute).UnixMilli())}, Payload: payload}, nil
}

func selectSSU2Keys(info foundation.NetworkDatabaseRouterInfo) (ssu2PeerAddress, error) {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil {
			return ssu2PeerAddress{}, err
		}
		if !ok {
			return ssu2PeerAddress{}, ErrSSU2Peer
		}
		if !bytes.Equal(address.TransportStyle, []byte("SSU")) && !bytes.Equal(address.TransportStyle, []byte("SSU2")) {
			continue
		}
		var static, intro, version string
		options := address.Options.Iterator()
		for {
			name, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			switch string(name) {
			case "s":
				static = string(value)
			case "i":
				intro = string(value)
			case "v":
				version = string(value)
			}
		}
		staticKey, staticErr := foundation.DecodeI2PBase64([]byte(static))
		introKey, introErr := foundation.DecodeI2PBase64([]byte(intro))
		if staticErr != nil || introErr != nil || len(staticKey) != 32 || len(introKey) != 32 || !supportsSSU2Version(version) {
			continue
		}
		var selected ssu2PeerAddress
		copy(selected.static[:], staticKey)
		copy(selected.intro[:], introKey)
		return selected, nil
	}
}

type ssu2IntroducerCandidate struct {
	peer     foundation.Hash
	relayTag uint32
}

func (m *SSU2Manager) introduceFromRouterInfo(ctx context.Context, target foundation.Hash) error {
	endpoint, err := m.localSSU2Endpoint()
	if err != nil {
		return err
	}
	info, known := m.routerInfo(target)
	if !known {
		return ErrSSU2Peer
	}
	candidates := selectSSU2Introducers(info, uint64(m.now().Unix()))
	if len(candidates) == 0 {
		return ErrSSU2Peer
	}
	lastErr := ErrSSU2Introduction
	for _, candidate := range candidates {
		if err = m.Introduce(ctx, candidate.peer, target, candidate.relayTag, endpoint); err == nil {
			return nil
		}
		lastErr = err
	}
	return lastErr
}

func selectSSU2Introducers(info foundation.NetworkDatabaseRouterInfo, now uint64) []ssu2IntroducerCandidate {
	addresses := info.Addresses()
	var candidates []ssu2IntroducerCandidate
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return candidates
		}
		if !bytes.Equal(address.TransportStyle, []byte("SSU")) && !bytes.Equal(address.TransportStyle, []byte("SSU2")) {
			continue
		}
		candidates = appendSSU2AddressIntroducers(candidates, address, now)
	}
}

func appendSSU2AddressIntroducers(candidates []ssu2IntroducerCandidate, address foundation.NetworkDatabaseRouterAddress, now uint64) []ssu2IntroducerCandidate {
	var peers [3]foundation.Hash
	var tags, expirations [3]uint32
	var hasPeer, hasTag [3]bool
	var version string
	options := address.Options.Iterator()
	for {
		name, value, ok, err := options.Next()
		if err != nil || !ok {
			break
		}
		switch {
		case bytes.Equal(name, []byte("v")):
			version = string(value)
		case len(name) == 3 && bytes.Equal(name[:2], []byte("ih")) && name[2] >= '0' && name[2] <= '2':
			index := int(name[2] - '0')
			if decoded, decodeErr := foundation.DecodeI2PBase64(value); decodeErr == nil && len(decoded) == len(peers[index]) {
				copy(peers[index][:], decoded)
				hasPeer[index] = true
			}
		case len(name) == 5 && bytes.Equal(name[:4], []byte("itag")) && name[4] >= '0' && name[4] <= '2':
			index := int(name[4] - '0')
			if tag, parseErr := strconv.ParseUint(string(value), 10, 32); parseErr == nil && tag != 0 {
				tags[index] = uint32(tag)
				hasTag[index] = true
			}
		case len(name) == 5 && bytes.Equal(name[:4], []byte("iexp")) && name[4] >= '0' && name[4] <= '2':
			index := int(name[4] - '0')
			if expiration, parseErr := strconv.ParseUint(string(value), 10, 32); parseErr == nil {
				expirations[index] = uint32(expiration)
			}
		}
	}
	if !supportsSSU2Version(version) {
		return candidates
	}
	for index := range peers {
		unexpired := expirations[index] == 0 || uint64(expirations[index]) >= now
		if hasPeer[index] && hasTag[index] && unexpired {
			candidates = append(candidates, ssu2IntroducerCandidate{peer: peers[index], relayTag: tags[index]})
		}
	}
	return candidates
}

// validSSU2Endpoint accepts dialable unicast IPv4 and IPv6 endpoints,
// enforcing the unconditional SSRF floor (rejecting zoned, link-local,
// unspecified, multicast, 0.0.0.0/8, broadcast, IPv4-mapped IPv6, and
// IPv4-embedding IPv6 alias addresses) under every network profile.
func validSSU2Endpoint(endpoint netip.AddrPort) bool {
	address := endpoint.Addr()
	return endpoint.IsValid() && endpoint.Port() != 0 && !address.Is4In6() && netaddr.IsDialableUnicast(address)
}

func udpAddressFromAddrPort(endpoint netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: endpoint.Addr().AsSlice(), Port: int(endpoint.Port())}
}

func ssu2EndpointData(endpoint netip.AddrPort) ([]byte, error) {
	if !validSSU2Endpoint(endpoint) {
		return nil, ErrSSU2Introduction
	}
	data := make([]byte, 2)
	binary.BigEndian.PutUint16(data, endpoint.Port())
	if endpoint.Addr().Is4() {
		v4 := endpoint.Addr().As4()
		return append(data, v4[:]...), nil
	}
	v6 := endpoint.Addr().As16()
	return append(data, v6[:]...), nil
}

func randomRelayNonce() (uint32, error) {
	for {
		nonce, err := randomPacketNumber()
		if err != nil {
			return 0, err
		}
		if nonce != 0 {
			return nonce, nil
		}
	}
}

type ssu2RelayRequest struct {
	ready       chan struct{}
	err         error
	timer       *time.Timer
	endpoint    netip.AddrPort
	address     ssu2PeerAddress
	expiresNano int64
	target      foundation.Hash
	introducer  foundation.Hash
	started     bool
	completed   bool
}

type ssu2RelayForward struct {
	alice   *ssu2TransportSession
	charlie *ssu2TransportSession
	// source is Alice's ssu2InboundSourceKey when the request arrived.
	source      netip.Prefix
	expiresNano int64
}

type ssu2RelayTagLease struct {
	expiresNano int64
	peer        foundation.Hash
	tag         uint32
	renewing    bool
}

// ssu2RelayIntroClaim records a RelayIntro nonce this router acted on as
// Charlie, for replay suppression and the per-introducer rate limit.
type ssu2RelayIntroClaim struct {
	seenNano int64
	bob      foundation.Hash
}

type ssu2DeferredRelayIntro struct {
	bob         *ssu2TransportSession
	timer       *time.Timer
	intro       dataplanessu2.RelayIntro
	expiresNano int64
	attempt     uint8
}

// ssu2RelayStoreJob transfers a validated relay forward to the bounded
// control-plane queue. Dynamically sized workers keep RouterInfo compression
// out of the UDP receive loop.
type ssu2RelayStoreJob struct {
	nonce     uint32
	request   dataplanessu2.RelayRequest
	alice     *ssu2TransportSession
	charlie   *ssu2TransportSession
	aliceInfo foundation.NetworkDatabaseRouterInfo
	localHash foundation.Hash
}

// ssu2RouterInfoStoreSnapshot holds immutable RouterInfo-store bytes shared
// through SSU2Manager.routerInfoStores. storedNano orders eviction once the cache
// reaches the session limit.
type ssu2RouterInfoStoreSnapshot struct {
	raw        []byte
	compressed []byte
	storedNano int64
	hash       foundation.Hash
}

func (m *SSU2Manager) introducersRequired(_ bool) bool {
	if m.disableIntroducers {
		return false
	}
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return false
	}
	options := bindings.LocalInfo.Snapshot().Options.Iterator()
	for {
		name, value, ok, err := options.Next()
		if err != nil || !ok {
			return true
		}
		if bytes.Equal(name, []byte("caps")) {
			return !bytes.ContainsRune(value, 'R')
		}
	}
}

func (m *SSU2Manager) introducerCount(ipv6 bool) int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	count := 0
	for peer := range m.advertisedRelays {
		session := m.sessionsByPeer[peer]
		if session == nil {
			continue
		}
		endpoint, ok := addrPortKey(session.remoteAddr())
		if ok && endpoint.Addr().Is6() == ipv6 {
			count++
		}
	}
	m.mu.RUnlock()
	return count
}

// RegisterIntroducer registers this manager as Bob for relayTag. The selected
// Charlie must have a live native SSU2 session when a Relay Request arrives.
func (m *SSU2Manager) RegisterIntroducer(relayTag uint32, charlie foundation.Hash) error {
	if relayTag == 0 {
		return ErrSSU2Introduction
	}
	m.mu.Lock()
	m.introducers[relayTag] = charlie
	m.mu.Unlock()
	return nil
}

func (m *SSU2Manager) handleRelayTagRequest(session *ssu2TransportSession) {
	if m.disableRelayGrants {
		return
	}
	now := m.now()
	nowNano := ssu2TimeNano(now)
	m.mu.Lock()
	lease, exists := m.relayGrants[session.peer]
	if exists && lease.expiresNano <= nowNano {
		delete(m.relayGrants, session.peer)
		if m.introducers[lease.tag] == session.peer {
			delete(m.introducers, lease.tag)
		}
		exists = false
	}
	if !exists && len(m.relayGrants) >= m.maxPending {
		m.mu.Unlock()
		return
	}
	if !exists {
		for lease.tag == 0 {
			tag, err := randomPacketNumber()
			if err != nil {
				m.mu.Unlock()
				return
			}
			if _, collision := m.introducers[tag]; !collision {
				lease.tag = tag
			}
		}
	}
	lease.peer = session.peer
	expiresAt := now.Add(m.tokenLifetime)
	lease.expiresNano = ssu2TimeNano(expiresAt)
	m.relayGrants[session.peer] = lease
	m.introducers[lease.tag] = session.peer
	m.mu.Unlock()

	var storage [32]byte
	block, err := dataplanessu2.MarshalRelayTagBlock(storage[:0], dataplanessu2.RelayTag{Tag: lease.tag, Expiration: uint32(expiresAt.Unix())})
	if err == nil {
		_ = m.sendSessionDataNonBlocking(session, block, true)
	}
}

func (m *SSU2Manager) handleRelayTag(session *ssu2TransportSession, tag dataplanessu2.RelayTag) {
	expires := time.Unix(int64(tag.Expiration), 0)
	now := m.now()
	if tag.Tag == 0 || !expires.After(now) || expires.Sub(now) > m.tokenLifetime {
		return
	}
	nowNano := ssu2TimeNano(now)
	expiresNano := ssu2TimeNano(expires)
	changed := false
	m.mu.Lock()
	existing, exists := m.advertisedRelays[session.peer]
	pendingUntil, requested := m.relayTagPending[session.peer]
	handleRelayTagSelected := m.runningLocked() && requested && pendingUntil > nowNano
	if handleRelayTagSelected {
		handleRelayTagSelected = (exists || len(m.advertisedRelays) < ssu2RelayTarget)
	}
	if handleRelayTagSelected {
		delete(m.relayTagPending, session.peer)
		m.advertisedRelays[session.peer] = ssu2RelayTagLease{peer: session.peer, tag: tag.Tag, expiresNano: expiresNano}
		changed = !exists || existing.tag != tag.Tag || existing.expiresNano != expiresNano
		if changed {
			m.relayRevision++
		}
	}
	m.mu.Unlock()
	if changed {
		m.syncRelayTagPublication()
	}
	m.maintainIntroducers()
}

// RequestRelayTag negotiates a renewable relay lease on a live SSU2 session.
func (m *SSU2Manager) RequestRelayTag(ctx context.Context, peer foundation.Hash) error {
	if ctx ==
		nil {
		ctx = context.Background()
	}

	session, err := m.establish(ctx, peer)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if !m.runningLocked() {
		m.mu.Unlock()
		return ErrSSU2Session
	}
	m.relayTagPending[peer] = ssu2TimeNano(m.nowLocked().Add(m.timeout))
	m.mu.Unlock()
	if err = m.requestRelayTagOnSession(session); err != nil {
		m.mu.Lock()
		delete(m.relayTagPending, peer)
		m.mu.Unlock()
	}
	return err
}

func (m *SSU2Manager) requestRelayTagOnSession(session *ssu2TransportSession) error {
	var storage [8]byte
	block, err := dataplanessu2.MarshalRelayTagRequestBlock(storage[:0], dataplanessu2.RelayTagRequest{})
	if err != nil {
		return err
	}
	return m.sendSessionData(session, block, true)
}

func (m *SSU2Manager) requestRelayTagNonBlockingOnSession(session *ssu2TransportSession) error {
	var storage [8]byte
	block, err := dataplanessu2.MarshalRelayTagRequestBlock(storage[:0], dataplanessu2.RelayTagRequest{})
	if err != nil {
		return err
	}
	return m.sendSessionDataNonBlocking(session, block, true)
}

// RemoveIntroducer stops accepting new Relay Requests for relayTag.
func (m *SSU2Manager) RemoveIntroducer(relayTag uint32) {
	m.mu.Lock()
	peer, found := m.introducers[relayTag]
	delete(m.introducers, relayTag)
	if found {
		if lease, ok := m.relayGrants[peer]; ok && lease.tag == relayTag {
			delete(m.relayGrants, peer)
		}
	}
	m.mu.Unlock()
}

// ssu2IntroducerPublisher is implemented by the sole local RouterInfo owner.
type ssu2IntroducerPublisher interface {
	UpdateSSU2Introducers(context.Context, []SSU2Introducer) error
}

func (m *SSU2Manager) syncRelayTagPublication() {
	m.mu.RLock()
	queue := m.relayPublish
	m.mu.RUnlock()
	if queue == nil {
		return
	}
	select {
	case queue <- struct{}{}:
	default:
	}
}

func (m *SSU2Manager) relayPublicationSnapshot() (ssu2IntroducerPublisher, uint64, []SSU2Introducer) {
	m.mu.RLock()
	publisher, _ := m.bindings.LocalInfo.(ssu2IntroducerPublisher)
	revision := m.relayRevision
	if publisher == nil {
		m.mu.RUnlock()
		return nil, revision, nil
	}
	nowNano := ssu2TimeNano(m.nowLocked())
	leases := make([]SSU2Introducer, 0, ssu2RelayTarget)
	for _, lease := range m.advertisedRelays {
		if lease.expiresNano > nowNano {
			leases = append(leases, SSU2Introducer{Peer: lease.peer, RelayTag: lease.tag, Expiration: time.Unix(0, lease.expiresNano)})
		}
	}
	m.mu.RUnlock()
	sort.Slice(leases, func(i, j int) bool {
		if leases[i].Expiration.Equal(leases[j].Expiration) {
			return leases[i].RelayTag < leases[j].RelayTag
		}
		return leases[i].Expiration.Before(leases[j].Expiration)
	})
	if len(leases) > ssu2RelayTarget {
		leases = leases[:ssu2RelayTarget]
	}
	return publisher, revision, leases
}

// +checklocksexclude:m.relayPublishMu
// +checklocksexclude:m.mu
func (m *SSU2Manager) publishRelaySnapshot(ctx context.Context) (bool, error) {
	m.relayPublishMu.Lock()
	defer m.relayPublishMu.Unlock()
	publisher, revision, leases := m.relayPublicationSnapshot()
	if publisher == nil {
		return true, nil
	}
	if err := publisher.UpdateSSU2Introducers(ctx, leases); err != nil {
		return false, err
	}
	m.mu.Lock()
	m.publishedRevision = revision
	current := m.relayRevision
	m.mu.Unlock()
	return current == revision, nil
}

func (m *SSU2Manager) relayPublicationLoop() {
	defer m.wg.Done()
	ctx := m.currentContext()
	if ctx == nil {
		return
	}
	backoff := ssu2RelayPublishMin
	for {
		select {
		case <-m.contextDone():
			return
		case <-m.relayPublish:
		}
		for {
			attemptTimeout := min(m.timeout, 5*time.Second)
			if attemptTimeout <= 0 {
				attemptTimeout = 5 * time.Second
			}
			attemptCtx, cancelAttempt := context.WithTimeout(ctx, attemptTimeout)
			converged, err := m.publishRelaySnapshot(attemptCtx)
			cancelAttempt()
			if err == nil {
				backoff = ssu2RelayPublishMin
				if converged {
					break
				}
				continue
			}
			if m.logger != nil && !errors.Is(err, context.Canceled) {
				m.logger.Warn("SSU2 introducer publication retry", "error", err, "backoff", backoff)
			}
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-m.contextDone():
				if !timer.Stop() {
					<-timer.C
				}
				return
			}
			backoff = min(backoff*2, ssu2RelayPublishMax)
		}
	}
}

func (m *SSU2Manager) maintainIntroducers() {
	now := m.now()
	solicit := !m.disableIntroducers && m.introducersRequired(false)
	type candidate struct {
		peer    foundation.Hash
		session *ssu2TransportSession
	}
	var candidates []candidate
	changed := false
	nowNano := ssu2TimeNano(now)
	m.mu.Lock()
	for peer, lease := range m.advertisedRelays {
		if m.disableIntroducers || lease.expiresNano <= nowNano {
			delete(m.advertisedRelays, peer)
			changed = true
		}
	}
	for peer, until := range m.relayTagPending {
		if m.disableIntroducers || until <= nowNano {
			delete(m.relayTagPending, peer)
			if lease, ok := m.advertisedRelays[peer]; ok && lease.renewing {
				lease.renewing = false
				m.advertisedRelays[peer] = lease
			}
		}
	}
	if changed {
		m.relayRevision++
	}
	pendingNew := 0
	for peer := range m.relayTagPending {
		if _, advertised := m.advertisedRelays[peer]; !advertised {
			pendingNew++
		}
	}
	needed := 0
	if solicit {
		needed = ssu2RelayTarget - len(m.advertisedRelays) - pendingNew
	}
	if needed > 0 {
		for peer, session := range m.sessionsByPeer {
			if _, exists := m.advertisedRelays[peer]; exists {
				continue
			}
			if _, pending := m.relayTagPending[peer]; pending {
				continue
			}
			candidates = append(candidates, candidate{peer: peer, session: session})
		}
		sort.Slice(candidates, func(i, j int) bool {
			return bytes.Compare(candidates[i].peer[:], candidates[j].peer[:]) < 0
		})
		if len(candidates) > needed {
			candidates = candidates[:needed]
		}
		pendingUntilNano := ssu2TimeNano(now.Add(m.timeout))
		for _, selected := range candidates {
			m.relayTagPending[selected.peer] = pendingUntilNano
		}
	}
	m.mu.Unlock()
	if changed {
		m.syncRelayTagPublication()
	}
	for _, selected := range candidates {
		if err := m.requestRelayTagNonBlockingOnSession(selected.session); err != nil {
			m.mu.Lock()
			delete(m.relayTagPending, selected.peer)
			m.mu.Unlock()
		}
	}
}

// Introduce establishes target through an existing or newly-created session
// with introducer. endpoint is Alice's reachable UDP endpoint advertised in
// the signed Relay Request. relayTag is the tag target delegated to introducer
// in target's RouterInfo.
func (m *SSU2Manager) Introduce(ctx context.Context, introducer, target foundation.Hash, relayTag uint32, endpoint netip.AddrPort) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if relayTag == 0 || !validSSU2Endpoint(endpoint) || m.peers == nil {
		return ErrSSU2Introduction
	}
	address, err := m.ssu2KeysForPeer(target)
	if err != nil {
		return err
	}
	introducerSession, err := m.establish(ctx, introducer)
	if err != nil {
		return err
	}
	nonce, err := randomRelayNonce()
	if err != nil {
		return err
	}
	request := dataplanessu2.RelayRequest{
		Nonce:     nonce,
		RelayTag:  relayTag,
		Timestamp: uint32(m.now().Unix()),
		Endpoint:  endpoint,
	}
	unsigned, err := dataplanessu2.RelayRequestSignatureInput(nil, introducer[:], target[:], request)
	if err != nil {
		return err
	}
	request.Signature, err = m.signSSU2Control(unsigned)
	clear(unsigned)
	if err != nil || len(request.Signature) == 0 {
		return ErrSSU2Introduction
	}
	payload, err := dataplanessu2.MarshalRelayRequestBlock(nil, request)
	if err != nil {
		return err
	}
	responseTimeout := min(m.timeout, ssu2RelayResponseTimeout)
	relay := &ssu2RelayRequest{
		target:      target,
		introducer:  introducer,
		address:     address,
		endpoint:    endpoint,
		ready:       make(chan struct{}),
		expiresNano: ssu2TimeNano(m.now().Add(responseTimeout)),
	}
	m.mu.Lock()
	if !m.runningLocked() || len(m.relayRequests) >= m.maxPending {
		m.mu.Unlock()
		return ErrSSU2Introduction
	}
	if m.relayRequests[nonce] != nil {
		m.mu.Unlock()
		return ErrSSU2Introduction
	}
	m.relayRequests[nonce] = relay
	relay.timer = time.AfterFunc(responseTimeout, func() {
		m.mu.Lock()
		m.finishRelayRequestLocked(nonce, relay, ErrSSU2Introduction)
		m.mu.Unlock()
	})
	m.mu.Unlock()
	if err = m.sendSessionData(introducerSession, payload, false); err != nil {
		m.mu.Lock()
		m.finishRelayRequestLocked(nonce, relay, err)
		m.mu.Unlock()
		return err
	}
	retryDelay := ssu2EstablishRetransmitDelay
	retry := time.NewTimer(retryDelay)
	defer retry.Stop()
	for {
		select {
		case <-relay.ready:
			if relay.err != nil {
				return relay.err
			}
			_, returnErr := m.establishWithClaim(ctx, target, true)
			return returnErr
		case <-retry.C:
			if err = m.sendSessionData(introducerSession, payload, false); err != nil {
				m.mu.Lock()
				m.finishRelayRequestLocked(nonce, relay, err)
				m.mu.Unlock()
				return err
			}
			retryDelay = min(2*retryDelay, responseTimeout)
			retry.Reset(retryDelay)
		case <-ctx.Done():
			m.mu.Lock()
			m.finishRelayRequestLocked(nonce, relay, ctx.Err())
			m.mu.Unlock()
			return ctx.Err()
		case <-m.contextDone():
			return ErrSSU2Session
		}
	}
}

// +checklocks:m.mu
func (m *SSU2Manager) clearPeerRelayStateLocked(peer foundation.Hash) {
	if lease, ok := m.relayGrants[peer]; ok {
		delete(m.relayGrants, peer)
		if m.introducers[lease.tag] == peer {
			delete(m.introducers, lease.tag)
		}
	}
	if _, ok := m.advertisedRelays[peer]; ok {
		delete(m.advertisedRelays, peer)
		m.relayRevision++
		if m.relayPublish != nil {
			select {
			case m.relayPublish <- struct{}{}:
			default:
			}
		}
	}
	delete(m.relayTagPending, peer)
}
