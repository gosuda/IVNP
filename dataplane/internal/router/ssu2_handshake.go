package router

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/bounds"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/pool"
)

type ssu2OutboundPending struct {
	remote *net.UDPAddr
	// +checklocks:parseMu
	initiator       *dataplanessu2.Initiator
	phase           string
	ready           chan struct{}
	err             error
	timer           *time.Timer
	retransmitTimer *time.Timer
	address         ssu2PeerAddress

	destinationID uint64
	sourceID      uint64
	retransmitGen uint64
	admissionGen  uint64
	waiters       int
	parseMu       sync.Mutex
	releaseOnce   sync.Once
	releaseOnExit atomic.Bool
	tokenSent     bool
	retryAccepted bool
	introduced    bool
	confirming    bool
	peer          foundation.Hash
	// +checklocks:parseMu
	packet [dataplanessu2.MaxIPv4PacketLen]byte
}

const ssu2MaxStagedEarlyPackets = 8

type ssu2StagedPacket struct {
	lease  *pool.Lease
	remote netip.AddrPort
	length uint16
}

type ssu2InboundPending struct {
	remote net.Addr
	source netip.Prefix
	// +checklocks:reassemblyMu
	responder *dataplanessu2.Responder
	// +checklocks:reassemblyMu
	reassembly *dataplanessu2.ConfirmedReassembler
	// +checklocks:reassemblyMu
	createdLease *pool.Lease
	timer        *time.Timer
	// +checklocks:reassemblyMu
	staged []ssu2StagedPacket

	sendID uint64
	// sequence orders entries by admission for oldest-first eviction.
	sequence      uint64
	requestDigest [8]byte
	reassemblyMu  sync.Mutex
	// +checklocks:reassemblyMu
	createdLen         uint16
	createdRetransmits uint8
}

// +checklocks:p.reassemblyMu
func (p *ssu2InboundPending) releaseSensitiveHeld() {
	if p.responder != nil {
		p.responder.ReleaseSensitive()
		p.responder = nil
	}
	if p.reassembly != nil {
		p.reassembly.ReleaseSensitive()
		p.reassembly = nil
	}
	if p.createdLease != nil {
		p.createdLease.ReleaseSensitive()
		p.createdLease = nil
		p.createdLen = 0
	}
	for i := range p.staged {
		p.staged[i].lease.ReleaseSensitive()
		p.staged[i] = ssu2StagedPacket{}
	}
	p.staged = nil
}

// +checklocksexclude:p.reassemblyMu
func (p *ssu2InboundPending) releaseSensitive() {
	p.reassemblyMu.Lock()
	defer p.reassemblyMu.Unlock()
	p.releaseSensitiveHeld()
}

type ssu2NewTokenLease struct {
	endpoint    string
	destination uint64
	token       uint64
	expiresNano int64
	peer        foundation.Hash
}

// SSU2TokenSnapshot is a serializable view of one peer-issued SSU2 NewToken
// lease used to skip TokenRequest/Retry on warm restart.
type SSU2TokenSnapshot struct {
	Peer          foundation.Hash
	Endpoint      string
	DestinationID uint64
	Token         uint64
	ExpiresAt     int64
}

type ssu2PeerAddress struct {
	host       string
	mtu        int
	port       uint16
	introducer bool
	static     [32]byte
	intro      [32]byte
}

func (m *SSU2Manager) establish(ctx context.Context, peer foundation.Hash) (*ssu2TransportSession, error) {
	return m.establishWithClaim(ctx, peer, false)
}

func (m *SSU2Manager) establishWithClaim(ctx context.Context, peer foundation.Hash, claimIntroduced bool) (*ssu2TransportSession, error) {
	var stale *ssu2TransportSession
	m.mu.Lock()
	if !m.runningLocked() {
		m.mu.Unlock()
		return nil, ErrSSU2Session
	}
	existing := m.sessionsByPeer[peer]
	m.mu.Unlock()
	if existing != nil && !existing.idle(m.now(), m.idleTimeout) {
		existing.sendMu.Lock()
		viable := !existing.closing && existing.send != nil && (existing.degradedUntilNano == 0 || ssu2TimeNano(m.now()) >= existing.degradedUntilNano)
		existing.sendMu.Unlock()
		if viable {
			return existing, nil
		}
		// A degraded session cannot accept new sends. Detach it from the
		// canonical slot with a bounded drain deadline so it cannot persist
		// as an immortal keepalive zombie while this establishment supersedes it.
		m.mu.Lock()
		if m.sessionsByPeer[peer] == existing {
			existing.drainUntilNano.Store(ssu2MonoNano(m.nowLocked().Add(ssu2CrossedDrainTTL)))
			delete(m.sessionsByPeer, peer)
			m.publishSessionMapsLocked()
			m.activeSessions.Store(int32(len(m.sessionsByPeer)))
			m.clearPeerRelayStateLocked(peer)
			if m.metrics != nil {
				m.metrics.IncTransportDisconnections()
				m.metrics.SetTransportSSU2Sessions(uint64(len(m.sessionsByPeer)))
			}
		}
		m.mu.Unlock()
	}
	m.mu.Lock()
	if session := m.sessionsByPeer[peer]; session != nil {
		if !session.idle(m.nowLocked(), m.idleTimeout) {
			m.mu.Unlock()
			return session, nil
		}
		m.removeSessionLocked(session)
		stale = session
	}
	pending := m.outbound[peer]
	if pending == nil {
		m.mu.Unlock()
		if stale != nil {
			staleRemote, hasStaleRemote := addrPortKey(stale.remoteAddr())
			stale.ReleaseSensitive()
			stale = nil
			if hasStaleRemote {
				m.dropPeerSocketIfUnused(staleRemote)
			}
		}
		address, remote, admitGen, err := m.resolveOutboundWithGen(peer)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		if !m.runningLocked() {
			m.mu.Unlock()
			return nil, ErrSSU2Session
		}
		if session := m.sessionsByPeer[peer]; session != nil {
			m.mu.Unlock()
			return session, nil
		}
		pending = m.outbound[peer]
		if pending == nil {
			pending, err = m.newOutboundWithGenLocked(peer, address, remote, admitGen)
		}
		if err != nil {
			m.mu.Unlock()
			if stale != nil {
				stale.ReleaseSensitive()
			}
			return nil, err
		}
	}
	cachedToken := m.cachedNewTokenLocked(peer, pending.remote, pending.destinationID)
	sendToken := !pending.tokenSent
	if sendToken {
		pending.tokenSent = true
	}
	if claimIntroduced && pending.introduced {
		pending.introduced = false
	}
	pending.waiters++
	ready := pending.ready
	m.mu.Unlock()
	if stale != nil {
		staleRemote, hasStaleRemote := addrPortKey(stale.remoteAddr())
		stale.ReleaseSensitive()
		if hasStaleRemote {
			m.dropPeerSocketIfUnused(staleRemote)
		}
	}

	if sendToken {
		if cachedToken != 0 {
			m.sendSessionRequest(pending, cachedToken)
		} else if err := m.sendTokenRequest(pending); err != nil {
			m.failOutbound(pending, err)
		}
	}
	select {
	case <-ready:
		m.mu.RLock()
		err := pending.err
		session := m.sessionsByPeer[peer]
		m.mu.RUnlock()
		if err != nil {
			return nil, err
		}
		if session == nil {
			return nil, ErrSSU2Session
		}
		return session, nil
	case <-ctx.Done():
		var canceled *ssu2OutboundPending
		m.mu.Lock()
		pending.waiters--
		session := m.sessionsByPeer[peer]
		if pending.waiters == 0 && !pending.introduced && m.outbound[peer] == pending && !pending.confirming {
			if m.finishOutboundLocked(pending, ctx.Err()) {
				canceled = pending
			}
		}
		m.mu.Unlock()
		if canceled != nil {
			canceled.releaseSensitive()
			if remote, ok := addrPortKey(canceled.remote); ok {
				m.dropPeerSocketIfUnused(remote)
			}
		}
		if session != nil && !session.idle(m.now(), m.idleTimeout) {
			return session, nil
		}
		return nil, ctx.Err()
	case <-m.contextDone():
		return nil, ErrSSU2Session
	}
}

func (m *SSU2Manager) resolveOutbound(peer foundation.Hash) (ssu2PeerAddress, *net.UDPAddr, error) {
	address, remote, _, err := m.resolveOutboundWithGen(peer)
	return address, remote, err
}

func (m *SSU2Manager) resolveOutboundWithGen(peer foundation.Hash) (ssu2PeerAddress, *net.UDPAddr, uint64, error) {
	if m.peers == nil {
		return ssu2PeerAddress{}, nil, 0, ErrSSU2Session
	}
	info, err := m.peers.DialRouterInfo(peer, uint64(m.now().UnixMilli()))
	if err != nil {
		return ssu2PeerAddress{}, nil, 0, wrapTransportError(ErrSSU2Peer, err)
	}
	if !routerInfoMatchesNetwork(info, m.networkID) {
		return ssu2PeerAddress{}, nil, 0, ErrSSU2Peer
	}
	address, err := m.selectSSU2Address(info)
	if err != nil {
		return ssu2PeerAddress{}, nil, 0, err
	}
	remote, err := net.ResolveUDPAddr("udp", net.JoinHostPort(address.host, strconv.Itoa(int(address.port))))
	if err != nil {
		return ssu2PeerAddress{}, nil, 0, ErrSSU2Peer
	}
	// A denial must not carry ErrSSU2Peer: EnsureSession would otherwise retry
	// the rejected peer through relay introduction.
	admitGen := m.admissionGen.Load()
	request := PeerAdmission{Peer: peer, RouterInfo: info, Transport: PeerTransportSSU2, RemoteAddr: remote}
	if admitErr := runPeerAdmission(m.currentContext(), m.currentPeerAdmission(), m.reporter, ingress.BoundarySSU2Packet, request); admitErr != nil {
		return ssu2PeerAddress{}, nil, admitGen, admitErr
	}
	return address, remote, admitGen, nil
}

// +checklocks:m.mu
func (m *SSU2Manager) newOutboundLocked(peer foundation.Hash, address ssu2PeerAddress, remote *net.UDPAddr) (*ssu2OutboundPending, error) {
	return m.newOutboundWithGenLocked(peer, address, remote, m.admissionGen.Load())
}

// +checklocks:m.mu
func (m *SSU2Manager) newOutboundWithGenLocked(peer foundation.Hash, address ssu2PeerAddress, remote *net.UDPAddr, admitGen uint64) (*ssu2OutboundPending, error) {
	if m.admissionGen.Load() != admitGen {
		return nil, ErrPeerDenied
	}
	destinationID := m.cachedNewTokenDestinationLocked(peer, remote)
	var err error
	if destinationID == 0 {
		destinationID, _, err = randomConnectionIDs()
		if err != nil {
			return nil, err
		}
	}
	_, sourceID, err := randomConnectionIDs()
	if err != nil {
		return nil, err
	}
	return m.newOutboundToLocked(peer, address, remote, destinationID, sourceID, admitGen)
}

// +checklocks:m.mu
func (m *SSU2Manager) newIntroducedOutboundLocked(peer foundation.Hash, address ssu2PeerAddress, endpoint netip.AddrPort, destinationID, sourceID uint64) (*ssu2OutboundPending, error) {
	return m.newIntroducedOutboundWithGenLocked(peer, address, endpoint, destinationID, sourceID, m.admissionGen.Load())
}

// +checklocks:m.mu
func (m *SSU2Manager) newIntroducedOutboundWithGenLocked(peer foundation.Hash, address ssu2PeerAddress, endpoint netip.AddrPort, destinationID, sourceID, admitGen uint64) (*ssu2OutboundPending, error) {
	if m.admissionGen.Load() != admitGen {
		return nil, ErrPeerDenied
	}
	if !validSSU2Endpoint(endpoint) || !m.addressPolicy.allows(endpoint.Addr()) {
		return nil, ErrSSU2Introduction
	}
	remote := &net.UDPAddr{IP: endpoint.Addr().AsSlice(), Port: int(endpoint.Port())}
	return m.newOutboundToLocked(peer, address, remote, destinationID, sourceID, admitGen)
}

// +checklocks:m.mu
func (m *SSU2Manager) newOutboundToLocked(peer foundation.Hash, address ssu2PeerAddress, remote *net.UDPAddr, destinationID, sourceID, admitGen uint64) (*ssu2OutboundPending, error) {
	// Outbound setup has its own budget so remote half-open handshakes can
	// never block a handshake this router initiates.
	if len(m.outbound) >= m.maxPending || m.outbound[peer] != nil || remote == nil || remote.Port <= 0 {
		return nil, ErrSSU2Session
	}
	pending := &ssu2OutboundPending{
		peer:          peer,
		remote:        remote,
		address:       address,
		destinationID: destinationID,
		sourceID:      sourceID,
		admissionGen:  admitGen,
		ready:         make(chan struct{}),
		phase:         "token_request",
	}
	pending.timer = time.AfterFunc(m.timeout, func() {
		m.mu.Lock()
		finished := false
		if m.outbound[peer] == pending {
			finished = m.finishOutboundLocked(pending, ssu2HandshakeError{phase: pending.phase})
		}
		m.mu.Unlock()
		if finished {
			pending.releaseSensitive()
			if remote, ok := addrPortKey(pending.remote); ok {
				m.dropPeerSocketIfUnused(remote)
			}
		}
	})
	m.outbound[peer] = pending
	endpoint, _ := addrPortKey(pending.remote)
	m.outboundAddr[endpoint] = pending
	m.syncOutboundPendingCountLocked()
	return pending, nil
}

func (m *SSU2Manager) sendTokenRequest(pending *ssu2OutboundPending) error {
	packetNumber, err := randomPacketNumber()
	if err != nil {
		return err
	}
	payload, err := ssu2DateTimePayload(m.now())
	if err != nil {
		return err
	}
	packet, err := dataplanessu2.BuildTokenRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), pending.address.intro[:], pending.destinationID, pending.sourceID, packetNumber, payload, m.networkID)
	if err != nil {
		return err
	}
	if err = m.writeTo(packet, pending.remote); err != nil {
		return err
	}
	m.scheduleOutboundRetransmit(pending, packet, "token_request")
	if m.logger != nil {
		m.logger.Debug("public transport handshake phase", "transport", "SSU2", "peer", routerHashDiagnostic(pending.peer), "endpoint", pending.remote.String(), "phase", "token_request_sent")
	}
	return nil
}

func (m *SSU2Manager) scheduleOutboundRetransmit(pending *ssu2OutboundPending, packet []byte, expectedPhase string) {
	if len(packet) == 0 {
		return
	}
	wire := append([]byte(nil), packet...)
	delays := [...]time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
	m.mu.Lock()
	if m.outbound[pending.peer] != pending || pending.confirming || !m.runningLocked() || pending.phase != expectedPhase {
		m.mu.Unlock()
		clear(wire)
		return
	}
	pending.retransmitGen++
	gen := pending.retransmitGen
	if pending.retransmitTimer != nil {
		pending.retransmitTimer.Stop()
		pending.retransmitTimer = nil
	}
	var armLocked func(attempt int)
	armLocked = func(attempt int) {
		if attempt >= len(delays) || delays[attempt] >= m.timeout {
			clear(wire)
			return
		}
		pending.retransmitTimer = time.AfterFunc(delays[attempt], func() {
			m.mu.RLock()
			active := m.outbound[pending.peer] == pending && !pending.confirming && pending.phase == expectedPhase && pending.retransmitGen == gen && m.runningLocked()
			m.mu.RUnlock()
			if !active {
				clear(wire)
				return
			}
			if m.writeToQueued(wire, pending.remote) != nil {
				clear(wire)
				return
			}
			m.mu.Lock()
			if m.outbound[pending.peer] == pending && !pending.confirming && pending.phase == expectedPhase && pending.retransmitGen == gen && m.runningLocked() {
				armLocked(attempt + 1)
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()
			clear(wire)
		})
	}
	armLocked(0)
	m.mu.Unlock()
}

// +checklocksexclude:pending.parseMu
// +checklocksexclude:m.mu
func (m *SSU2Manager) handleOutbound(packet []byte, pending *ssu2OutboundPending) bool {
	if len(packet) > dataplanessu2.MaxIPv4PacketLen {
		return true
	}
	pending.parseMu.Lock()
	defer func() {
		pending.parseMu.Unlock()
		if pending.releaseOnExit.Load() {
			pending.releaseSensitive()
		}
	}()
	scratch := pending.packet[:len(packet)]
	copy(scratch, packet)
	if header, payload, err := dataplanessu2.ParseRetry(scratch, pending.address.intro[:], m.networkID); err == nil {
		if header.DestinationID != pending.sourceID || header.SourceID != pending.destinationID || header.Token == 0 || !m.timestampValid(payload) {
			return true
		}
		m.mu.Lock()
		if m.outbound[pending.peer] != pending || pending.confirming || pending.retryAccepted {
			m.mu.Unlock()
			return true
		}
		pending.retryAccepted = true
		pending.phase = "session_request"
		pending.retransmitGen++
		if pending.retransmitTimer != nil {
			pending.retransmitTimer.Stop()
			pending.retransmitTimer = nil
		}
		m.mu.Unlock()
		m.sendSessionRequestLocked(pending, header.Token)
		if m.logger != nil {
			m.logger.Debug("public transport handshake phase", "transport", "SSU2", "peer", routerHashDiagnostic(pending.peer), "endpoint", pending.remote.String(), "phase", "retry_authenticated")
		}
		return true
	}
	if pending.initiator == nil {
		return false
	}
	copy(scratch, packet)
	if header, payload, err := pending.initiator.ParseSessionCreated(scratch); err == nil {
		if header.DestinationID != pending.sourceID || header.SourceID != pending.destinationID || !m.timestampValid(payload) {
			m.markOutboundFailed(pending, ErrSSU2Session)
			return true
		}
		m.mu.Lock()
		if m.outbound[pending.peer] != pending || pending.confirming {
			m.mu.Unlock()
			return true
		}
		pending.confirming = true
		pending.phase = "session_confirmed"
		pending.retransmitGen++
		if pending.retransmitTimer != nil {
			pending.retransmitTimer.Stop()
			pending.retransmitTimer = nil
		}
		m.mu.Unlock()
		m.sendSessionConfirmed(pending)
		if m.logger != nil {
			m.logger.Debug("public transport handshake phase", "transport", "SSU2", "peer", routerHashDiagnostic(pending.peer), "endpoint", pending.remote.String(), "phase", "session_created_authenticated")
		}
		return true
	}
	return false
}

// +checklocksexclude:pending.parseMu
// +checklocksexclude:m.mu
func (m *SSU2Manager) sendSessionRequest(pending *ssu2OutboundPending, token uint64) {
	pending.parseMu.Lock()
	m.sendSessionRequestLocked(pending, token)
	pending.parseMu.Unlock()
	if pending.releaseOnExit.Load() {
		pending.releaseSensitive()
	}
}

// +checklocks:pending.parseMu
// +checklocksexclude:m.mu
func (m *SSU2Manager) sendSessionRequestLocked(pending *ssu2OutboundPending, token uint64) {
	m.mu.RLock()
	active := m.outbound[pending.peer] == pending && !pending.confirming
	m.mu.RUnlock()
	if !active {
		return
	}
	// A Retry supplies a fresh token that must go out in a new request, and
	// BuildSessionRequest consumes handshake state, so every send builds its
	// own initiator; the latest one owns ParseSessionCreated and DataCiphers.
	initiator, err := dataplanessu2.NewInitiator(pending.address.static[:], pending.address.intro[:], pending.destinationID, pending.sourceID, m.networkID)
	if err != nil {
		m.markOutboundFailed(pending, err)
		return
	}
	previous := pending.initiator
	m.mu.Lock()
	if m.outbound[pending.peer] != pending || pending.confirming {
		m.mu.Unlock()
		initiator.ReleaseSensitive()
		m.markOutboundFailed(pending, ErrSSU2Session)
		return
	}
	pending.initiator = initiator
	pending.phase = "session_request"
	pending.retransmitGen++
	if pending.retransmitTimer != nil {
		pending.retransmitTimer.Stop()
		pending.retransmitTimer = nil
	}
	m.mu.Unlock()
	if previous != nil {
		previous.ReleaseSensitive()
	}
	packetNumber, err := randomPacketNumber()
	if err == nil {
		var payload []byte
		payload, err = ssu2DateTimePayload(m.now())
		if err == nil {
			var packetBuffer [dataplanessu2.MaxIPv4PacketLen]byte
			packet, buildErr := initiator.BuildSessionRequest(packetBuffer[:], payload, packetNumber, token)
			if buildErr != nil {
				err = buildErr
			} else {
				err = m.writeTo(packet, pending.remote)
				if err == nil {
					m.scheduleOutboundRetransmit(pending, packet, "session_request")
				}
			}
			if err == nil && m.logger != nil {
				m.logger.Debug("public transport handshake phase", "transport", "SSU2", "peer", routerHashDiagnostic(pending.peer), "endpoint", pending.remote.String(), "phase", "session_request_sent")
			}
		}
	}
	if err != nil {
		m.markOutboundFailed(pending, err)
	}
}

// +checklocks:pending.parseMu
// +checklocksexclude:m.mu
func (m *SSU2Manager) sendSessionConfirmed(pending *ssu2OutboundPending) {
	maxPacket := ssu2RemotePacketSizeForMTU(pending.remote, pending.address.mtu)
	payload, err := m.localConfirmedPayload(maxPacket)
	if err != nil {
		m.markOutboundFailed(pending, err)
		return
	}
	packets, err := buildSSU2SessionConfirmedFragments(pending, m.staticPrivate, payload)
	if err != nil {
		m.markOutboundFailed(pending, err)
		return
	}
	pnHashSalt, err := randomSSU2HashSalt()
	if err != nil {
		m.markOutboundFailed(pending, err)
		return
	}
	send, receive, err := pending.initiator.DataCiphers(m.introKey)
	if err != nil {
		m.markOutboundFailed(pending, err)
		return
	}
	session := &ssu2TransportSession{
		peer:           pending.peer,
		sendID:         pending.destinationID,
		receiveID:      pending.sourceID,
		remote:         pending.remote,
		send:           send,
		receive:        receive,
		nextPacket:     1,
		pnHashSalt:     pnHashSalt,
		fragments:      make(map[uint32]*ssu2FragmentAssembly),
		fragmentPool:   &m.fragmentBytes,
		retransmitPool: &m.retransmitBytes,
	}
	session.touch(m.now())
	session.initReliabilityProfile(m.ssu2LargeMTU(pending.remote, pending.address.mtu), m.networkID != 0 && m.networkID != 2)
	installed := false
	defer func() {
		if !installed {
			session.ReleaseSensitive()
		}
	}()
	if m.admissionGen.Load() != pending.admissionGen {
		m.markOutboundFailed(pending, ErrPeerDenied)
		return
	}
	for _, packet := range packets {
		if err = m.writeTo(packet, pending.remote); err != nil {
			m.markOutboundFailed(pending, err)
			return
		}
	}
	m.mu.Lock()
	var displaced *ssu2TransportSession
	if m.admissionGen.Load() != pending.admissionGen {
		m.mu.Unlock()
		m.markOutboundFailed(pending, ErrPeerDenied)
		return
	}
	ok := m.outbound[pending.peer] == pending
	if ok {
		displaced, ok = m.installSessionLocked(session)
	}
	if !ok {
		m.mu.Unlock()
		m.markOutboundFailed(pending, ErrSSU2Session)
		return
	}
	m.finishOutboundLocked(pending, nil)
	sessionCount := len(m.sessionsByPeer)
	canonical := m.sessionsByPeer[session.peer] == session
	m.mu.Unlock()
	if displaced != nil {
		displacedRemote, hasDisplacedRemote := addrPortKey(displaced.remoteAddr())
		displaced.ReleaseSensitive()
		if hasDisplacedRemote {
			m.dropPeerSocketIfUnused(displacedRemote)
		}
	}
	installed = true
	if m.logger != nil && !canonical {
		m.logger.Debug("ssu2 outbound session non-canonical", "peer", routerHashDiagnostic(session.peer), "receive_id", session.receiveID)
	}
	if m.metrics != nil {
		m.metrics.IncTransportConnections()
		m.metrics.SetTransportSSU2Sessions(uint64(sessionCount))
	}
	if m.logger != nil {
		m.logger.Info("authenticated public transport session established", "transport", "SSU2", "peer", routerHashDiagnostic(pending.peer), "endpoint", pending.remote.String())
	}
	_ = m.sendNewToken(session)
	m.maybeStartPeerTest(session.peer)
}

func (m *SSU2Manager) handleTokenRequest(header dataplanessu2.LongHeader, remote net.Addr) {
	if dataplanessu2.SameConnectionID(header.DestinationID, header.SourceID) {
		return
	}
	m.mu.Lock()
	if !m.runningLocked() || !m.allowRetryLocked(remote) {
		m.mu.Unlock()
		return
	}
	token, err := m.newTokenLocked(remote, header.DestinationID, header.SourceID)
	m.mu.Unlock()
	if err != nil {
		return
	}
	m.sendRetry(remote, header, token)
}

func (m *SSU2Manager) handleSessionRequest(packet []byte, remote net.Addr, header dataplanessu2.LongHeader) {
	m.mu.Lock()
	if !m.runningLocked() {
		m.mu.Unlock()
		return
	}
	if pending := m.inbound[header.DestinationID]; pending != nil && pending.sendID == header.SourceID {
		canRetransmit := sameUDPAddress(pending.remote, remote) && pending.createdRetransmits < 3
		expectedDigest := pending.requestDigest
		m.mu.Unlock()
		if canRetransmit {
			m.retransmitPendingSessionCreated(packet, remote, header, pending, expectedDigest)
		}
		return
	}
	if existing := m.sessionsByID[header.DestinationID]; existing != nil && existing.sendID == header.SourceID {
		m.mu.Unlock()
		return
	}
	if !m.consumeTokenLocked(header.Token, remote, header.DestinationID, header.SourceID) &&
		!m.consumeNewTokenLocked(header.Token, remote) {
		if !m.allowRetryLocked(remote) {
			m.mu.Unlock()
			return
		}
		token, err := m.newTokenLocked(remote, header.DestinationID, header.SourceID)
		m.mu.Unlock()
		if err == nil {
			m.sendRetry(remote, header, token)
		}
		return
	}
	// Reject over-quota sources before the X25519 work. The decision is
	// repeated under the second lock, where it is authoritative.
	source, _ := ssu2InboundSourceKey(remote)
	if _, ok := m.admitInboundLocked(header.DestinationID, source); !ok {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	reqSum := sha256.Sum256(packet)
	responder, requestHeader, payload, err := dataplanessu2.ParseSessionRequest(packet, m.staticPrivate, m.introKey, m.networkID)
	if err != nil || requestHeader != header || !m.timestampValid(payload) {
		return
	}
	retained := false
	defer func() {
		if !retained {
			responder.ReleaseSensitive()
		}
	}()
	createdPayload, err := ssu2SessionCreatedPayload(remote, m.now())
	if err != nil {
		return
	}
	packetNumber, err := randomPacketNumber()
	if err != nil {
		return
	}
	created, err := responder.BuildSessionCreated(make([]byte, dataplanessu2.MaxIPv4PacketLen), createdPayload, packetNumber)
	if err != nil {
		return
	}
	defer clear(created)
	createdLease, createdLen := cloneCreatedToLease(created)
	pending := &ssu2InboundPending{
		remote:        cloneUDPAddress(remote),
		source:        source,
		sendID:        header.SourceID,
		responder:     responder,
		reassembly:    dataplanessu2.NewConfirmedReassembler(responder),
		createdLease:  createdLease,
		createdLen:    createdLen,
		requestDigest: [8]byte(reqSum[:8]),
	}
	var stale, displaced *ssu2InboundPending
	defer func() {
		for _, old := range [...]*ssu2InboundPending{stale, displaced} {
			if old != nil {
				if old.timer != nil {
					old.timer.Stop()
				}
				old.releaseSensitive()
			}
		}
	}()
	m.mu.Lock()
	if !m.runningLocked() {
		m.mu.Unlock()
		pending.releaseSensitive()
		return
	}
	current := m.inbound[header.DestinationID]
	if current != nil && current.sendID == header.SourceID {
		m.mu.Unlock()
		pending.releaseSensitive()
		return
	}
	// A cached NewToken lets an initiator reuse the destination ID of its
	// superseded session, so an established occupant stays in place until
	// SessionConfirmed authenticates the same peer. The retransmission that
	// built the occupying session carries the same SourceID.
	if occupant := m.sessionsByID[header.DestinationID]; occupant != nil && occupant.sendID == header.SourceID {
		m.mu.Unlock()
		pending.releaseSensitive()
		return
	}
	victimID, ok := m.admitInboundLocked(header.DestinationID, source)
	if !ok {
		m.mu.Unlock()
		pending.releaseSensitive()
		return
	}
	if victim := m.inbound[victimID]; victimID != 0 && victim != nil {
		delete(m.inbound, victimID)
		displaced = victim
	}
	if current != nil {
		// A new SourceID for a pending DestinationID supersedes that entry.
		delete(m.inbound, header.DestinationID)
		stale = current
	}
	m.inboundSequence++
	pending.sequence = m.inboundSequence
	m.inbound[header.DestinationID] = pending
	pending.timer = time.AfterFunc(min(m.timeout, ssu2InboundHalfOpenTimeout), func() {
		m.mu.Lock()
		if m.inbound[header.DestinationID] != pending {
			m.mu.Unlock()
			return
		}
		delete(m.inbound, header.DestinationID)
		m.syncInboundPendingCountLocked()
		m.mu.Unlock()
		pending.releaseSensitive()
	})
	m.syncInboundPendingCountLocked()
	retained = true
	m.mu.Unlock()
	if err = m.writeTo(created, remote); err != nil {
		m.removeInbound(header.DestinationID, pending)
	}
}

func cloneCreatedToLease(created []byte) (*pool.Lease, uint16) {
	if len(created) == 0 || len(created) > dataplanessu2.MaxIPv4PacketLen {
		return nil, 0
	}
	lease, ok := pool.AcquireLease(len(created))
	if !ok {
		return nil, 0
	}
	dst, ok := lease.Bytes(len(created))
	if !ok {
		lease.Release()
		return nil, 0
	}
	copy(dst, created)
	return lease, uint16(len(created))
}

func (m *SSU2Manager) retransmitPendingSessionCreated(packet []byte, remote net.Addr, header dataplanessu2.LongHeader, pending *ssu2InboundPending, expectedDigest [8]byte) {
	reqSum := sha256.Sum256(packet)
	if [8]byte(reqSum[:8]) != expectedDigest {
		return
	}
	var retransmitPending *ssu2InboundPending
	m.mu.Lock()
	current := m.inbound[header.DestinationID]
	sameEntry := current == pending && current.sendID == header.SourceID && sameUDPAddress(current.remote, remote)
	if sameEntry && current.createdRetransmits < 3 {
		current.createdRetransmits++
		retransmitPending = current
	}
	m.mu.Unlock()
	if retransmitPending == nil {
		return
	}
	var copyBuf [dataplanessu2.MaxIPv4PacketLen]byte
	var n int
	retransmitPending.reassemblyMu.Lock()
	if retransmitPending.createdLease != nil && retransmitPending.createdLen > 0 {
		if src, ok := retransmitPending.createdLease.Bytes(int(retransmitPending.createdLen)); ok {
			n = copy(copyBuf[:], src)
		}
	}
	retransmitPending.reassemblyMu.Unlock()
	if n > 0 {
		_ = m.writeTo(copyBuf[:n], remote)
		clear(copyBuf[:n])
	}
}

// admitInboundLocked decides whether an inbound half-open handshake from
// source may occupy destinationID. Entries from one source, other than the
// one the request would supersede, are capped at
// ssu2MaxInboundPendingPerSource, so reusing another endpoint's pending
// DestinationID cannot exceed the cap. When the table is full and nothing is
// superseded, it names the oldest entry to evict, so pressure delays honest
// handshakes by at most one table turnover instead of refusing all of them.
// A zero victim means no eviction is needed.
//
// +checklocks:m.mu
func (m *SSU2Manager) admitInboundLocked(destinationID uint64, source netip.Prefix) (victim uint64, ok bool) {
	replaced := m.inbound[destinationID]
	fromSource := 0
	var oldest *ssu2InboundPending
	for id, pending := range m.inbound {
		if pending == replaced {
			continue
		}
		if pending.source == source {
			fromSource++
		}
		if oldest == nil || pending.sequence < oldest.sequence {
			oldest, victim = pending, id
		}
	}
	if fromSource >= ssu2MaxInboundPendingPerSource {
		return 0, false
	}
	if replaced != nil || len(m.inbound) < m.maxPending {
		return 0, true
	}
	return victim, true
}

// ssu2InboundSourceKey groups inbound handshakes by IPv4 address or IPv6 /64,
// the smallest IPv6 allocation one host normally controls.
func ssu2InboundSourceKey(remote net.Addr) (netip.Prefix, bool) {
	endpoint, ok := addrPortKey(remote)
	if !ok {
		return netip.Prefix{}, false
	}
	bits := 32
	if endpoint.Addr().Is6() {
		bits = 64
	}
	prefix, err := endpoint.Addr().Prefix(bits)
	return prefix, err == nil
}

type ssu2ConfirmedPostInstall struct {
	session          *ssu2TransportSession
	superseded       *ssu2TransportSession
	displaced        *ssu2TransportSession
	canceledOutbound *ssu2OutboundPending
	staged           []ssu2StagedPacket
}

func (p *ssu2ConfirmedPostInstall) finish(m *SSU2Manager) {
	if p.canceledOutbound != nil {
		p.canceledOutbound.releaseSensitive()
		if remote, ok := addrPortKey(p.canceledOutbound.remote); ok {
			m.dropPeerSocketIfUnused(remote)
		}
	}
	for _, old := range [...]*ssu2TransportSession{p.superseded, p.displaced} {
		if old != nil {
			oldRemote, hasOldRemote := addrPortKey(old.remoteAddr())
			old.ReleaseSensitive()
			if hasOldRemote {
				m.dropPeerSocketIfUnused(oldRemote)
			}
		}
	}
	if p.session == nil {
		return
	}
	m.queueACK(p.session)
	_ = m.sendNewToken(p.session)
	for i := range p.staged {
		staged := &p.staged[i]
		if data, ok := staged.lease.Bytes(int(staged.length)); ok {
			m.handleDataFrom(p.session, data, staged.remote)
		}
		staged.lease.ReleaseSensitive()
		*staged = ssu2StagedPacket{}
	}
}

// +checklocksexclude:m.mu
// +checklocksexclude:pending.reassemblyMu
func (m *SSU2Manager) handleInboundPacket(packet []byte, pending *ssu2InboundPending, destinationID uint64, remote netip.AddrPort) {
	pending.reassemblyMu.Lock()
	if !sameUDPAddress(pending.remote, ssu2PacketAddr{value: remote}) {
		pending.reassemblyMu.Unlock()
		return
	}
	m.mu.RLock()
	active := m.inbound[destinationID] == pending
	session := m.sessionsByID[destinationID]
	m.mu.RUnlock()
	if !active {
		pending.reassemblyMu.Unlock()
		if session != nil {
			m.handleDataFrom(session, packet, remote)
		}
		return
	}
	if !pending.reassembly.PeekSessionConfirmed(packet) {
		if len(pending.staged) < ssu2MaxStagedEarlyPackets && len(packet) <= dataplanessu2.MaxIPv4PacketLen {
			if lease, ok := pool.AcquireLease(len(packet)); ok {
				if dst, ok := lease.Bytes(len(packet)); ok {
					copy(dst, packet)
					pending.staged = append(pending.staged, ssu2StagedPacket{
						lease:  lease,
						remote: remote,
						length: uint16(len(packet)),
					})
				} else {
					lease.Release()
				}
			}
		}
		pending.reassemblyMu.Unlock()
		return
	}
	post := m.processSessionConfirmedLocked(packet, pending, destinationID, remote)
	pending.reassemblyMu.Unlock()
	post.finish(m)
}

// +checklocks:pending.reassemblyMu
// +checklocksexclude:m.mu
func (m *SSU2Manager) processSessionConfirmedLocked(packet []byte, pending *ssu2InboundPending, destinationID uint64, remote netip.AddrPort) ssu2ConfirmedPostInstall {
	remoteAddr := ssu2PacketAddr{value: remote}
	static, payload, complete, err := pending.reassembly.Add(packet)
	if err != nil || !complete {
		return ssu2ConfirmedPostInstall{}
	}
	peer, peerIntro, err := validateSSU2ConfirmedPayload(payload, static)
	if err != nil || peer.Hash() == m.currentBindings().LocalInfo.Hash() {
		m.removeInboundHeld(destinationID, pending)
		return ssu2ConfirmedPostInstall{}
	}
	admitGen, admitted := m.admitSSU2PeerWithGen(peer, static, m.now(), remoteAddr)
	if !admitted {
		m.removeInboundHeld(destinationID, pending)
		return ssu2ConfirmedPostInstall{}
	}
	pnHashSalt, err := randomSSU2HashSalt()
	if err != nil {
		m.removeInboundHeld(destinationID, pending)
		return ssu2ConfirmedPostInstall{}
	}
	send, receive, err := pending.responder.DataCiphers(peerIntro)
	if err != nil {
		m.removeInboundHeld(destinationID, pending)
		return ssu2ConfirmedPostInstall{}
	}
	session := &ssu2TransportSession{
		peer:           peer.Hash(),
		sendID:         pending.sendID,
		receiveID:      destinationID,
		inbound:        true,
		remote:         cloneUDPAddress(remoteAddr),
		send:           send,
		receive:        receive,
		nextPacket:     1,
		pnHashSalt:     pnHashSalt,
		fragments:      make(map[uint32]*ssu2FragmentAssembly),
		fragmentPool:   &m.fragmentBytes,
		retransmitPool: &m.retransmitBytes,
	}
	session.touch(m.now())
	session.initReliabilityProfile(m.ssu2LargeMTU(remoteAddr, ssu2AdvertisedMTU(peer, remoteAddr)), m.networkID != 0 && m.networkID != 2)
	session.receiveMu.Lock()
	session.received.ObserveNewUnlocked(0)
	session.receiveMu.Unlock()
	m.mu.Lock()
	var displaced, superseded *ssu2TransportSession
	ok := m.runningLocked() && m.inbound[destinationID] == pending && m.admissionGen.Load() == admitGen
	var occupant *ssu2TransportSession
	if ok {
		occupant = m.sessionsByID[destinationID]
		if occupant != nil && occupant.peer != session.peer {
			// Only the authenticated owner of a connection ID may reclaim it.
			ok = false
		}
	}
	if ok {
		if occupant != nil {
			m.removeSessionLocked(occupant)
			superseded = occupant
		}
		displaced, ok = m.installSessionLocked(session)
	}
	if !ok {
		m.mu.Unlock()
		m.removeInboundHeld(destinationID, pending)
		session.ReleaseSensitive()
		if m.logger != nil {
			m.logger.Debug("ssu2 inbound session install failed", "peer", routerHashDiagnostic(peer.Hash()), "dest", destinationID)
		}
		return ssu2ConfirmedPostInstall{superseded: superseded, displaced: displaced}
	}
	delete(m.inbound, destinationID)
	m.syncInboundPendingCountLocked()
	canonical := m.sessionsByPeer[session.peer] == session
	sessionCount := len(m.sessionsByPeer)
	var canceledOutbound *ssu2OutboundPending
	if canonical && preferInboundSession(m.bindings.LocalInfo, session.peer) {
		if out := m.outbound[session.peer]; out != nil && !out.confirming && m.finishOutboundLocked(out, nil) {
			canceledOutbound = out
		}
	}
	m.mu.Unlock()
	if m.metrics != nil {
		m.metrics.IncTransportConnections()
		m.metrics.SetTransportSSU2Sessions(uint64(sessionCount))
	}
	if m.logger != nil {
		m.logger.Debug("ssu2 inbound session installed", "peer", routerHashDiagnostic(session.peer), "receive_id", session.receiveID, "canonical", canonical)
	}
	if pending.timer != nil {
		pending.timer.Stop()
	}
	staged := pending.staged
	pending.staged = nil
	pending.releaseSensitiveHeld()
	return ssu2ConfirmedPostInstall{
		session:          session,
		superseded:       superseded,
		displaced:        displaced,
		canceledOutbound: canceledOutbound,
		staged:           staged,
	}
}

func (m *SSU2Manager) sendRetry(remote net.Addr, request dataplanessu2.LongHeader, token uint64) {
	packetNumber, err := randomPacketNumber()
	if err != nil {
		return
	}
	payload, err := ssu2SessionCreatedPayload(remote, m.now())
	if err != nil {
		return
	}
	packet, err := dataplanessu2.BuildRetry(make([]byte, dataplanessu2.MaxIPv4PacketLen), m.introKey, request.SourceID, request.DestinationID, token, packetNumber, payload, m.networkID)
	if err == nil {
		_ = m.writeTo(packet, remote)
	}
}

func (m *SSU2Manager) localConfirmedPayload(maxPacket int) ([]byte, error) {
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return nil, ErrSSU2ManagerConfig
	}
	info := bindings.LocalInfo.Snapshot()
	valid, err := info.Verify()
	if err != nil || !valid {
		return nil, ErrSSU2ManagerConfig
	}
	staticPublic, err := ecdhPublic(m.staticPrivate)
	if err != nil || !hasSSU2Keys(info, staticPublic, m.introKey) {
		return nil, ErrSSU2ManagerConfig
	}
	raw := info.Bytes()
	selected := raw
	flags := byte(0)
	rawPayloadSize := 3 + 2 + len(raw)
	if len(raw) > 1000 || dataplanessu2.ShortHeaderLen+48+rawPayloadSize+dataplanessu2.PacketTagLen > maxPacket {
		snapshot, compressErr := newSSU2RouterInfoStoreSnapshot(info)
		if compressErr != nil {
			return nil, compressErr
		}
		if len(snapshot.compressed) < len(raw) {
			selected = snapshot.compressed
			flags = 2
		}
	}
	data := make([]byte, 2+len(selected))
	data[0], data[1] = flags, 1
	copy(data[2:], selected)
	return dataplanessu2.MarshalBlock(nil, dataplanessu2.BlockRouterInfo, data)
}

func (m *SSU2Manager) admitSSU2Peer(peer foundation.NetworkDatabaseRouterInfo, static []byte, now time.Time, remote net.Addr) bool {
	_, ok := m.admitSSU2PeerWithGen(peer, static, now, remote)
	return ok
}

func (m *SSU2Manager) admitSSU2PeerWithGen(peer foundation.NetworkDatabaseRouterInfo, static []byte, now time.Time, remote net.Addr) (uint64, bool) {
	if m.peers == nil || !routerInfoMatchesNetwork(peer, m.networkID) {
		return 0, false
	}
	if current, ok := m.peers.RouterInfo(peer.Hash()); ok && current.Published > peer.Published {
		if !routerInfoMatchesNetwork(current, m.networkID) || !hasSSU2Static(current, static) {
			return 0, false
		}
	}
	// Policy denial precedes NetDB admission so a rejected peer's RouterInfo
	// is never stored by this context.
	admitGen := m.admissionGen.Load()
	request := PeerAdmission{Peer: peer.Hash(), RouterInfo: peer, Transport: PeerTransportSSU2, Inbound: true, RemoteAddr: remote}
	if admitErr := runPeerAdmission(m.currentContext(), m.currentPeerAdmission(), m.reporter, ingress.BoundarySSU2Packet, request); admitErr != nil {
		if m.logger != nil {
			m.logger.Warn("transport session denied", "transport", "SSU2", "peer", routerHashDiagnostic(peer.Hash()), "direction", "inbound", "error", admitErr)
		}
		return admitGen, false
	}
	return admitGen, m.peers.AdmitRouterInfo(peer, uint64(now.UnixMilli())) == nil
}

// +checklocksread:m.mu
func (m *SSU2Manager) newTokenLocked(remote net.Addr, destinationID, sourceID uint64) (uint64, error) {
	return m.retryToken(remote, destinationID, sourceID, m.tokenBucket(m.nowLocked()))
}

func newTokenCacheKey(peer foundation.Hash, remote net.Addr, destination uint64) string {
	if remote == nil || destination == 0 {
		return ""
	}
	return string(peer[:]) + "|" + remote.String() + "|" + strconv.FormatUint(destination, 10)
}

// +checklocksread:m.mu
func (m *SSU2Manager) newNewTokenLocked(remote net.Addr) (dataplanessu2.NewToken, error) {
	token, err := m.retryToken(remote, 0, 0, m.tokenBucket(m.nowLocked()))
	if err != nil {
		return dataplanessu2.NewToken{}, err
	}
	return dataplanessu2.NewToken{Token: token, Expiration: uint32(m.nowLocked().Add(m.tokenLifetime).Unix())}, nil
}

// +checklocksread:m.mu
func (m *SSU2Manager) consumeNewTokenLocked(token uint64, remote net.Addr) bool {
	if token == 0 {
		return false
	}
	bucket := m.tokenBucket(m.nowLocked())
	expected, err := m.retryToken(remote, 0, 0, bucket)
	if err == nil && hmac.Equal(u64Bytes(token), u64Bytes(expected)) {
		return true
	}
	if bucket == 0 {
		return false
	}
	expected, err = m.retryToken(remote, 0, 0, bucket-1)
	return err == nil && hmac.Equal(u64Bytes(token), u64Bytes(expected))
}

func u64Bytes(value uint64) []byte {
	var bytes [8]byte
	binary.BigEndian.PutUint64(bytes[:], value)
	return bytes[:]
}

func (m *SSU2Manager) sendNewToken(session *ssu2TransportSession) error {
	m.mu.Lock()
	if !m.runningLocked() {
		m.mu.Unlock()
		return ErrSSU2Session
	}
	token, err := m.newNewTokenLocked(session.remoteAddr())
	m.mu.Unlock()
	if err != nil {
		return err
	}
	var storage [32]byte
	payload, err := dataplanessu2.MarshalNewTokenBlock(storage[:0], token)
	if err != nil {
		return err
	}
	return m.sendSessionDataNonBlocking(session, payload, false)
}

func (m *SSU2Manager) storeNewToken(session *ssu2TransportSession, token dataplanessu2.NewToken) {
	expires := time.Unix(int64(token.Expiration), 0)
	now := m.now()
	if !expires.After(now) || expires.Sub(now) > m.tokenLifetime {
		return
	}
	nowNano := ssu2TimeNano(now)
	expiresNano := ssu2TimeNano(expires)
	remote := session.remoteAddr()
	key := newTokenCacheKey(session.peer, remote, session.sendID)
	if key == "" {
		return
	}
	m.mu.Lock()
	if m.runningLocked() {
		endpoint := remote.String()
		for existingKey, lease := range m.newTokens {
			if lease.expiresNano <= nowNano || (lease.peer == session.peer && lease.endpoint == endpoint) {
				delete(m.newTokens, existingKey)
			}
		}
		if len(m.newTokens) >= ssu2MaxNewTokens {
			evictKey := ""
			var evictExpiry int64
			for existingKey, lease := range m.newTokens {
				storeNewTokenSelected := evictKey == "" || lease.expiresNano < evictExpiry
				if !storeNewTokenSelected {
					storeNewTokenSelected = (lease.expiresNano == evictExpiry && existingKey < evictKey)
				}
				if storeNewTokenSelected {
					evictKey, evictExpiry = existingKey, lease.expiresNano
				}
			}
			delete(m.newTokens, evictKey)
		}
		m.newTokens[key] = ssu2NewTokenLease{peer: session.peer, endpoint: endpoint, destination: session.sendID, token: token.Token, expiresNano: expiresNano}
	}
	m.mu.Unlock()
}

// ExportTokens returns unexpired peer-issued SSU2 NewToken leases in a
// deterministic order for control-plane persistence.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) ExportTokens(now time.Time) []SSU2TokenSnapshot {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	if now.IsZero() {
		if m.bindings.Clock != nil {
			now = m.nowLocked()
		} else {
			now = time.Now()
		}
	}
	nowNano := ssu2TimeNano(now)
	snapshots := make([]SSU2TokenSnapshot, 0, len(m.newTokens))
	for _, lease := range m.newTokens {
		if lease.expiresNano <= nowNano || lease.token == 0 || lease.destination == 0 || lease.endpoint == "" {
			continue
		}
		snapshots = append(snapshots, SSU2TokenSnapshot{
			Peer:          lease.peer,
			Endpoint:      lease.endpoint,
			DestinationID: lease.destination,
			Token:         lease.token,
			ExpiresAt:     time.Unix(0, lease.expiresNano).Unix(),
		})
	}
	m.mu.RUnlock()
	sort.Slice(snapshots, func(i, j int) bool {
		if cmpPeer := bytes.Compare(snapshots[i].Peer[:], snapshots[j].Peer[:]); cmpPeer != 0 {
			return cmpPeer < 0
		}
		if snapshots[i].Endpoint != snapshots[j].Endpoint {
			return snapshots[i].Endpoint < snapshots[j].Endpoint
		}
		return snapshots[i].DestinationID < snapshots[j].DestinationID
	})
	return snapshots
}

// ImportTokens installs unexpired peer-issued SSU2 NewToken leases restored
// from persistent storage, returning the count admitted.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) ImportTokens(tokens []SSU2TokenSnapshot, now time.Time) int {
	if m == nil || len(tokens) == 0 {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		if m.bindings.Clock != nil {
			now = m.nowLocked()
		} else {
			now = time.Now()
		}
	}
	nowNano := ssu2TimeNano(now)
	for existingKey, lease := range m.newTokens {
		if lease.expiresNano <= nowNano {
			delete(m.newTokens, existingKey)
		}
	}
	admitted := 0
	for _, snap := range tokens {
		if snap.Peer == (foundation.Hash{}) || snap.DestinationID == 0 || snap.Token == 0 {
			continue
		}
		expires := time.Unix(snap.ExpiresAt, 0)
		if !expires.After(now) || expires.Sub(now) > m.tokenLifetime {
			continue
		}
		expiresNano := ssu2TimeNano(expires)
		endpoint, err := netip.ParseAddrPort(snap.Endpoint)
		if err != nil || !endpoint.IsValid() || endpoint.Port() == 0 {
			continue
		}
		canonical := netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
		udpAddr := net.UDPAddrFromAddrPort(canonical)
		key := newTokenCacheKey(snap.Peer, udpAddr, snap.DestinationID)
		if key == "" {
			continue
		}
		endpointStr := udpAddr.String()
		if existing, ok := m.newTokens[key]; ok {
			if expiresNano > existing.expiresNano {
				m.newTokens[key] = ssu2NewTokenLease{
					peer:        snap.Peer,
					endpoint:    endpointStr,
					destination: snap.DestinationID,
					token:       snap.Token,
					expiresNano: expiresNano,
				}
			}
			continue
		}
		replacedSamePeer := false
		for existingKey, lease := range m.newTokens {
			if lease.peer != snap.Peer || lease.endpoint != endpointStr {
				continue
			}
			if expiresNano <= lease.expiresNano {
				replacedSamePeer = true
				break
			}
			delete(m.newTokens, existingKey)
		}
		if replacedSamePeer {
			continue
		}
		if len(m.newTokens) >= ssu2MaxNewTokens {
			break
		}
		m.newTokens[key] = ssu2NewTokenLease{
			peer:        snap.Peer,
			endpoint:    endpointStr,
			destination: snap.DestinationID,
			token:       snap.Token,
			expiresNano: expiresNano,
		}
		admitted++
	}
	return admitted
}

// +checklocks:m.mu
func (m *SSU2Manager) cachedNewTokenLocked(peer foundation.Hash, remote net.Addr, destination uint64) uint64 {
	key := newTokenCacheKey(peer, remote, destination)
	lease, ok := m.newTokens[key]
	if !ok || lease.destination != destination || lease.expiresNano <= ssu2TimeNano(m.nowLocked()) {
		if ok {
			delete(m.newTokens, key)
		}
		return 0
	}
	return lease.token
}

// +checklocksread:m.mu
func (m *SSU2Manager) cachedNewTokenDestinationLocked(peer foundation.Hash, remote net.Addr) uint64 {
	endpoint := remote.String()
	nowNano := ssu2TimeNano(m.nowLocked())
	best := uint64(0)
	var bestExpiry int64
	for _, lease := range m.newTokens {
		if lease.peer != peer || lease.endpoint != endpoint || lease.destination == 0 || lease.expiresNano <= nowNano {
			continue
		}
		fresher := lease.expiresNano > bestExpiry
		tieBreak := lease.expiresNano == bestExpiry && lease.destination < best
		if best == 0 || fresher || tieBreak {
			best, bestExpiry = lease.destination, lease.expiresNano
		}
	}
	return best
}

// +checklocksread:m.mu
func (m *SSU2Manager) consumeTokenLocked(token uint64, remote net.Addr, destinationID, sourceID uint64) bool {
	var got, want [8]byte
	binary.BigEndian.PutUint64(got[:], token)
	bucket := m.tokenBucket(m.nowLocked())
	expected, err := m.retryToken(remote, destinationID, sourceID, bucket)
	if err == nil {
		binary.BigEndian.PutUint64(want[:], expected)
		if hmac.Equal(got[:], want[:]) {
			return true
		}
	}
	if bucket == 0 {
		return false
	}
	expected, err = m.retryToken(remote, destinationID, sourceID, bucket-1)
	if err != nil {
		return false
	}
	binary.BigEndian.PutUint64(want[:], expected)
	return hmac.Equal(got[:], want[:])
}

func (m *SSU2Manager) tokenBucket(now time.Time) uint64 {
	seconds := uint64(m.tokenLifetime / time.Second)

	seconds = cmp.Or(seconds, 1)

	return uint64(now.Unix()) / seconds
}

func (m *SSU2Manager) retryToken(remote net.Addr, destinationID, sourceID, bucket uint64) (uint64, error) {
	endpoint, ok := remote.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		return 0, ErrSSU2Session
	}
	addr := endpoint.AddrPort()
	if !addr.IsValid() || addr.Port() == 0 {
		return 0, ErrSSU2Session
	}
	ipAddr := addr.Addr().Unmap()
	var ip [16]byte
	ipLength := 16
	if ipAddr.Is4() {
		ip4 := ipAddr.As4()
		copy(ip[:4], ip4[:])
		ipLength = 4
	} else {
		ip = ipAddr.As16()
	}
	var fields [26]byte
	binary.BigEndian.PutUint16(fields[:2], addr.Port())
	binary.BigEndian.PutUint64(fields[2:10], destinationID)
	binary.BigEndian.PutUint64(fields[10:18], sourceID)
	binary.BigEndian.PutUint64(fields[18:26], bucket)
	mac := hmac.New(sha256.New, m.tokenSecret[:])
	_, _ = mac.Write([]byte{byte(ipLength)})
	_, _ = mac.Write(ip[:ipLength])
	_, _ = mac.Write(fields[:])
	sum := mac.Sum(nil)
	token := binary.BigEndian.Uint64(sum[:8]) | 1
	clear(sum)
	return token, nil
}

const ssu2CrossedDrainTTL = 3 * time.Second

// installSessionLocked installs a freshly authenticated session. Crossed
// handshakes produce one session per direction; both peers must converge on
// the same canonical winner or each keeps the session the other dropped. The
// session initiated by the lower identity hash wins the sessionsByPeer slot,
// while a non-preferred newcomer stays live for inbound traffic so its peer
// can drain its congestion window before discarding it. A displaced session
// is removed from sessionsByID and returned so callers can release it after
// dropping m.mu.
//
// +checklocks:m.mu
func (m *SSU2Manager) installSessionLocked(session *ssu2TransportSession) (displaced *ssu2TransportSession, ok bool) {
	if !m.runningLocked() || m.sessionsByID[session.receiveID] != nil {
		return nil, false
	}
	now := m.nowLocked()
	nowNano := ssu2MonoNano(now)
	if session.createdAtNano == 0 {
		session.createdAtNano = nowNano
	}
	previous := m.sessionsByPeer[session.peer]
	if previous == nil {
		var evicted *ssu2TransportSession
		if len(m.sessionsByID) >= m.maxSessions {
			evicted = m.findNonCanonicalSessionLocked(session.peer, nil)
			if evicted == nil {
				evicted = m.findAnyNonCanonicalSessionLocked(nil)
			}
			if evicted == nil {
				return nil, false
			}
			delete(m.sessionsByID, evicted.receiveID)
		}
		m.sessionsByID[session.receiveID] = session
		m.sessionsByPeer[session.peer] = session
		m.publishSessionMapsLocked()
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
		return evicted, true
	}
	drainDeadline := ssu2MonoNano(now.Add(ssu2CrossedDrainTTL))
	freshOpposite := previous.inbound != session.inbound && previous.createdAtNano > 0 && nowNano-previous.createdAtNano < int64(ssu2CrossedDrainTTL)
	if freshOpposite && sameSSU2RemoteEndpoint(previous.remoteAddr(), session.remoteAddr()) && previous.inbound == preferInboundSession(m.bindings.LocalInfo, session.peer) {
		priorNonCanonical := m.findNonCanonicalSessionLocked(session.peer, previous)
		if priorNonCanonical == nil && len(m.sessionsByID) >= m.maxSessions {
			return nil, false
		}
		if priorNonCanonical != nil {
			delete(m.sessionsByID, priorNonCanonical.receiveID)
		}
		session.drainUntilNano.Store(drainDeadline)
		m.sessionsByID[session.receiveID] = session
		m.publishSessionMapsLocked()
		return priorNonCanonical, true
	}
	if freshOpposite {
		priorNonCanonical := m.findNonCanonicalSessionLocked(session.peer, previous)
		if priorNonCanonical != nil || len(m.sessionsByID) < m.maxSessions {
			if priorNonCanonical != nil {
				delete(m.sessionsByID, priorNonCanonical.receiveID)
			}
			// Retain the freshly displaced opposite-direction session in
			// sessionsByID with a bounded 3s drain deadline and keepalive
			// suppression so in-flight packets and ACKs drain cleanly without
			// creating immortal keepalive zombie sessions.
			previous.drainUntilNano.Store(drainDeadline)
			m.sessionsByID[session.receiveID] = session
			m.sessionsByPeer[session.peer] = session
			m.publishSessionMapsLocked()
			m.activeSessions.Store(int32(len(m.sessionsByPeer)))
			return priorNonCanonical, true
		}
	}
	delete(m.sessionsByID, previous.receiveID)
	m.sessionsByID[session.receiveID] = session
	m.sessionsByPeer[session.peer] = session
	m.publishSessionMapsLocked()
	m.activeSessions.Store(int32(len(m.sessionsByPeer)))
	return previous, true
}

// +checklocks:m.mu
func (m *SSU2Manager) findNonCanonicalSessionLocked(peer foundation.Hash, exclude *ssu2TransportSession) *ssu2TransportSession {
	for _, candidate := range m.sessionsByID {
		if candidate.peer == peer && candidate != exclude {
			return candidate
		}
	}
	return nil
}

func olderDrainingCandidate(candidate, oldest *ssu2TransportSession, drain, oldestDrain int64) bool {
	if oldest == nil {
		return true
	}
	if drain != oldestDrain {
		return drain != 0 && (oldestDrain == 0 || drain < oldestDrain)
	}
	return candidate.createdAtNano < oldest.createdAtNano
}

// +checklocks:m.mu
func (m *SSU2Manager) findAnyNonCanonicalSessionLocked(exclude *ssu2TransportSession) *ssu2TransportSession {
	var oldest *ssu2TransportSession
	var oldestDrain int64
	for _, candidate := range m.sessionsByID {
		if candidate == exclude || m.sessionsByPeer[candidate.peer] == candidate {
			continue
		}
		drain := candidate.drainUntilNano.Load()
		if olderDrainingCandidate(candidate, oldest, drain, oldestDrain) {
			oldest = candidate
			oldestDrain = drain
		}
	}
	return oldest
}

func sameSSU2RemoteEndpoint(a, b net.Addr) bool {
	if a == nil && b == nil {
		return true
	}
	return sameUDPAddress(a, b)
}

// preferInboundSession reports whether the canonical session to peer should
// be the inbound one: the connection initiated by the lower identity hash
// wins deterministically on both ends. Nil LocalInfo prefers outbound.
func preferInboundSession(info TransportLocalInfo, peer foundation.Hash) bool {
	if info == nil {
		return false
	}
	local := info.Hash()
	return bytes.Compare(local[:], peer[:]) > 0
}

// +checklocks:m.mu
func (m *SSU2Manager) finishOutboundLocked(pending *ssu2OutboundPending, err error) bool {
	if m.outbound[pending.peer] != pending {
		return false
	}
	if pending.timer != nil {
		pending.timer.Stop()
	}
	if pending.retransmitTimer != nil {
		pending.retransmitTimer.Stop()
		pending.retransmitTimer = nil
	}
	pending.retransmitGen++
	delete(m.outbound, pending.peer)
	endpoint, _ := addrPortKey(pending.remote)
	if m.outboundAddr[endpoint] == pending {
		delete(m.outboundAddr, endpoint)
	}
	m.syncOutboundPendingCountLocked()
	pending.err = err
	pending.releaseOnExit.Store(true)
	close(pending.ready)
	return true
}

func (p *ssu2OutboundPending) releaseSensitive() {
	p.releaseOnce.Do(func() {
		p.parseMu.Lock()
		if p.initiator != nil {
			p.initiator.ReleaseSensitive()
			p.initiator = nil
		}
		clear(p.packet[:])
		p.parseMu.Unlock()
	})
}

func (m *SSU2Manager) markOutboundFailed(pending *ssu2OutboundPending, err error) {
	m.mu.Lock()
	finished := m.finishOutboundLocked(pending, err)
	m.mu.Unlock()
	if finished {
		if remote, ok := addrPortKey(pending.remote); ok {
			m.dropPeerSocketIfUnused(remote)
		}
	}
}

func (m *SSU2Manager) failOutbound(pending *ssu2OutboundPending, err error) {
	m.markOutboundFailed(pending, err)
	pending.releaseSensitive()
}

type ssu2HandshakeError struct{ phase string }

func (e ssu2HandshakeError) Error() string {
	return fmt.Sprintf("router: SSU2 %s timeout", e.phase)
}

func (e ssu2HandshakeError) Unwrap() error { return ErrSSU2Session }

func (m *SSU2Manager) recordOutboundFailure(peer foundation.Hash, err error) {
	if m.metrics != nil {
		m.metrics.IncTransportHandshakeFailures()
	}
	if m.logger != nil {
		phase := ssu2FailurePhase(err)
		m.logger.Warn("public transport handshake failed", "transport", "SSU2", "peer", routerHashDiagnostic(peer), "phase", phase, "error", err)
	}
}

func ssu2FailurePhase(err error) string {
	if handshake, ok := errors.AsType[ssu2HandshakeError](err); ok {
		return handshake.phase + "_timeout"
	}
	switch {
	case errors.Is(err, ErrPeerDenied):
		return "admission_denied"
	case errors.Is(err, ErrSSU2Session):
		return "session_install"
	case errors.Is(err, ErrSSU2Peer):
		return "router_info_or_endpoint"
	case errors.Is(err, ErrSSU2Introduction):
		return "introduction"
	default:
		return "handshake"
	}
}

// +checklocksexclude:m.mu
// +checklocksexclude:pending.reassemblyMu
func (m *SSU2Manager) removeInbound(destinationID uint64, pending *ssu2InboundPending) {
	m.mu.Lock()
	if m.inbound[destinationID] == pending {
		delete(m.inbound, destinationID)
		m.syncInboundPendingCountLocked()
	}
	m.mu.Unlock()
	pending.reassemblyMu.Lock()
	defer pending.reassemblyMu.Unlock()
	m.removeInboundHeld(destinationID, pending)
}

// removeInboundHeld is called with pending.reassemblyMu held.
//
// +checklocks:pending.reassemblyMu
// +checklocksexclude:m.mu
func (m *SSU2Manager) removeInboundHeld(destinationID uint64, pending *ssu2InboundPending) {
	m.mu.Lock()
	if m.inbound[destinationID] == pending {
		delete(m.inbound, destinationID)
		m.syncInboundPendingCountLocked()
	}
	m.mu.Unlock()
	if pending.timer != nil {
		pending.timer.Stop()
	}
	pending.releaseSensitiveHeld()
}

func (m *SSU2Manager) timestampValid(payload []byte) bool {
	iterator := dataplanessu2.NewBlockIterator(payload)
	for {
		block, ok, err := iterator.Next()
		if err != nil || !ok {
			return false
		}
		if block.Type != dataplanessu2.BlockDateTime {
			continue
		}
		timestamp := binary.BigEndian.Uint32(block.Data)
		delta := m.now().Unix() - int64(timestamp)
		if delta < 0 {
			delta = -delta
		}
		return time.Duration(delta)*time.Second <= m.maxClockSkew
	}
}

func ssu2DateTimeBlockTo(dst []byte, now time.Time) ([]byte, error) {
	var timestamp [4]byte
	binary.BigEndian.PutUint32(timestamp[:], uint32(now.Unix()))
	return dataplanessu2.MarshalBlock(dst, dataplanessu2.BlockDateTime, timestamp[:])
}

func ssu2DateTimeBlock(now time.Time) ([]byte, error) {
	return ssu2DateTimeBlockTo(nil, now)
}

func ssu2DateTimePayload(now time.Time) ([]byte, error) {
	payload, err := ssu2DateTimeBlock(now)
	if err != nil {
		return nil, err
	}
	return dataplanessu2.MarshalBlock(payload, dataplanessu2.BlockPadding, nil)
}

func ssu2SessionCreatedPayload(remote net.Addr, now time.Time) ([]byte, error) {
	payload, err := ssu2DateTimeBlock(now)
	if err != nil {
		return nil, err
	}
	endpoint, ok := remote.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		return nil, ErrSSU2Session
	}
	address := endpoint.AddrPort()
	if !address.IsValid() || address.Port() == 0 {
		return nil, ErrSSU2Session
	}
	ipAddr := address.Addr().Unmap()
	var data [18]byte
	binary.BigEndian.PutUint16(data[:2], address.Port())
	if ipAddr.Is4() {
		ip := ipAddr.As4()
		copy(data[2:6], ip[:])
		return dataplanessu2.MarshalBlock(payload, dataplanessu2.BlockAddress, data[:6])
	}
	ip := ipAddr.As16()
	copy(data[2:], ip[:])
	return dataplanessu2.MarshalBlock(payload, dataplanessu2.BlockAddress, data[:])
}

// +checklocks:pending.parseMu
func buildSSU2SessionConfirmedFragments(pending *ssu2OutboundPending, staticPrivate, payload []byte) ([][]byte, error) {
	return pending.initiator.BuildSessionConfirmedFragments(staticPrivate, payload, ssu2RemotePacketSizeForMTU(pending.remote, pending.address.mtu))
}

func validateSSU2ConfirmedPayload(payload, static []byte) (foundation.NetworkDatabaseRouterInfo, []byte, error) {
	iterator := dataplanessu2.NewBlockIterator(payload)
	first, ok, err := iterator.Next()
	validateSSU2ConfirmedPayloadRejected := err != nil || !ok || first.Type != dataplanessu2.BlockRouterInfo || len(first.Data) < 2 || first.Data[0]&^byte(3) != 0
	if !validateSSU2ConfirmedPayloadRejected {
		validateSSU2ConfirmedPayloadRejected = first.Data[1] != 1
	}
	if validateSSU2ConfirmedPayloadRejected {
		return foundation.NetworkDatabaseRouterInfo{}, nil, ErrSSU2Peer
	}
	raw := first.Data[2:]
	if first.Data[0]&2 != 0 {
		raw, err = inflateSSU2RouterInfo(raw)
		if err != nil {
			return foundation.NetworkDatabaseRouterInfo{}, nil, ErrSSU2Peer
		}
	}
	info, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, nil, ErrSSU2Peer
	}
	valid, err := info.Verify()
	intro, found := ssu2IntroForStatic(info, static)
	if err != nil || !valid || !found {
		return foundation.NetworkDatabaseRouterInfo{}, nil, ErrSSU2Peer
	}
	for {
		block, ok, err := iterator.Next()
		if err != nil {
			return foundation.NetworkDatabaseRouterInfo{}, nil, ErrSSU2Peer
		}
		if !ok {
			return info, intro, nil
		}
		if block.Type != dataplanessu2.BlockOptions && block.Type != dataplanessu2.BlockPadding && block.Type != dataplanessu2.BlockI2NP {
			return foundation.NetworkDatabaseRouterInfo{}, nil, ErrSSU2Peer
		}
	}
}

func inflateSSU2RouterInfo(compressed []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	reader.Multistream(false)
	defer reader.Close()
	raw, err := bounds.ReadAll(reader, int64(foundation.NetworkDatabaseMaxRouterInfoBytes), 0)
	if errors.Is(err, bounds.ErrLimitExceeded) {
		return nil, fmt.Errorf("%w: decompressed RouterInfo exceeds maximum wire size", ErrSSU2Peer)
	}
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func hasSSU2Keys(info foundation.NetworkDatabaseRouterInfo, static, intro []byte) bool {
	candidate, ok := ssu2IntroForStatic(info, static)
	return ok && bytes.Equal(candidate, intro)
}

func hasSSU2Static(info foundation.NetworkDatabaseRouterInfo, static []byte) bool {
	_, ok := ssu2IntroForStatic(info, static)
	return ok
}

func ssu2IntroForStatic(info foundation.NetworkDatabaseRouterInfo, static []byte) ([]byte, bool) {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return nil, false
		}
		if !bytes.Equal(address.TransportStyle, []byte("SSU")) && !bytes.Equal(address.TransportStyle, []byte("SSU2")) {
			continue
		}
		var advertisedStatic, intro, version []byte
		options := address.Options.Iterator()
		for {
			name, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			switch string(name) {
			case "s":
				advertisedStatic = append(advertisedStatic[:0], value...)
			case "i":
				intro = append(intro[:0], value...)
			case "v":
				version = append(version[:0], value...)
			}
		}
		decodedStatic, staticErr := foundation.DecodeI2PBase64(advertisedStatic)
		decodedIntro, introErr := foundation.DecodeI2PBase64(intro)
		valid := staticErr == nil && introErr == nil && len(decodedStatic) == 32 && len(decodedIntro) == 32 && supportsSSU2Version(string(version))
		if valid && bytes.Equal(decodedStatic, static) {
			return decodedIntro, true
		}
	}
}
