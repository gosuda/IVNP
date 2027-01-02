package router

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
)

const (
	vquicMaxPendingPinholes   = 8
	vquicMaxPunchPending      = 8
	vquicBackupPinholeDelay   = 550 * time.Millisecond
	vquicPunchDialTimeout     = 2500 * time.Millisecond
	vquicNATKeepaliveInterval = 20 * time.Second
	vquicPunchFreshnessWindow = 25 * time.Second
	vquicPinholeMinLen        = 43
	vquicPinholeLenSpan       = 106 // 43..148 bytes inclusive
)

var vquicPunchRetrySchedule = [...]time.Duration{
	350 * time.Millisecond,
	550 * time.Millisecond,
}

// VQUICPunchDialRequest specifies a coordinated 1:1 VQUIC hole-punch dial to a
// peer's observed external UDP endpoint using the cryptographic options carried
// in its verified RouterInfo.
type VQUICPunchDialRequest struct {
	Peer       foundation.Hash
	RouterInfo foundation.NetworkDatabaseRouterInfo
	RemoteAddr netip.AddrPort
}

type vquicPendingPinhole struct {
	pkt        []byte
	peer       foundation.Hash
	sendAtNano int64
}

type vquicDuePinhole struct {
	remote netip.AddrPort
	pkt    []byte
}

// SetOnSessionEstablished registers a callback invoked outside locks whenever
// an authenticated VQUIC session is installed (after replyPkt transmission on
// inbound handshakes).
func (m *VQUICManager) SetOnSessionEstablished(fn func(peer foundation.Hash, inbound bool)) {
	if m == nil {
		return
	}
	if fn == nil {
		m.onSessionEstablished.Store(nil)
		return
	}
	m.onSessionEstablished.Store(&fn)
}

func (m *VQUICManager) notifySessionEstablished(peer foundation.Hash, inbound bool) {
	if cb := m.onSessionEstablished.Load(); cb != nil && *cb != nil {
		(*cb)(peer, inbound)
	}
}

// HasPublishedVQUICAddress reports whether info advertises at least one VQUIC
// address with a syntactically valid host IP and non-zero port.
func HasPublishedVQUICAddress(info foundation.NetworkDatabaseRouterInfo) bool {
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		if !bytes.Equal(address.TransportStyle, []byte("VQUIC")) {
			continue
		}
		_, host, port, valid := parseVeilCryptoOptions(address.Options)
		if !valid || host == "" || port == "" {
			continue
		}
		ip, ipErr := netip.ParseAddr(host)
		portNum, portErr := strconv.ParseUint(port, 10, 16)
		if ipErr == nil && portErr == nil && ip.IsValid() && portNum > 0 {
			return true
		}
	}
}

func buildRandomQUICPinhole() ([]byte, error) {
	var lenByte [1]byte
	if _, err := rand.Read(lenByte[:]); err != nil {
		return nil, err
	}
	size := vquicPinholeMinLen + int(lenByte[0])%vquicPinholeLenSpan
	pkt := make([]byte, size)
	if _, err := rand.Read(pkt); err != nil {
		clear(pkt)
		return nil, err
	}
	// RFC 9000 QUIC 1-RTT Short Header: Header Form = 0, Fixed Bit = 1,
	// randomized spin and protected bits.
	pkt[0] = 0x40 | (pkt[0] & 0x3f)
	return pkt, nil
}

// SendPinhole transmits one randomized RFC 9000 QUIC 1-RTT Short Header
// datagram to remote to open the local NAT mapping and schedules one backup
// pinhole after a jittered 550ms base delay inside tickMaintenance. The backup
// is cancelled automatically if remote's ClientInitial arrives first.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) SendPinhole(remote netip.AddrPort) error {
	return m.SendPinholeForPeer(foundation.Hash{}, remote)
}

// SendPinholeForPeer transmits a pinhole and tags the pending backup pinhole
// with peer so DisconnectPeer can evict it immediately upon revocation.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) SendPinholeForPeer(peer foundation.Hash, remote netip.AddrPort) error {
	if m == nil || m.outboundOnly || m.contextErr() != nil {
		return ErrVQUICSession
	}
	if !m.AllowsPeerAddrPort(remote) {
		return ErrVQUICPeer
	}
	normRemote := normalizeVQUICRemote(remote)
	pkt1, err := buildRandomQUICPinhole()
	if err != nil {
		return err
	}
	pkt2, err := buildRandomQUICPinhole()
	if err != nil {
		clear(pkt1)
		return err
	}
	if err := m.writeUDP(normRemote, pkt1); err != nil {
		clear(pkt1)
		clear(pkt2)
		return err
	}
	clear(pkt1)

	nowNano := m.nowNano()
	sendAtNano := nowNano + int64(jitteredNormalDuration(vquicBackupPinholeDelay))
	m.mu.Lock()
	if m.closed || !m.started {
		m.mu.Unlock()
		clear(pkt2)
		return ErrVQUICSession
	}
	if m.pendingPinholes == nil {
		m.pendingPinholes = make(map[netip.AddrPort]*vquicPendingPinhole, vquicMaxPendingPinholes)
	}
	if existing := m.pendingPinholes[normRemote]; existing != nil {
		clear(existing.pkt)
		existing.pkt = pkt2
		existing.peer = peer
		existing.sendAtNano = sendAtNano
	} else {
		if len(m.pendingPinholes) >= vquicMaxPendingPinholes {
			var oldestKey netip.AddrPort
			oldestNano := int64(0)
			for key, entry := range m.pendingPinholes {
				if oldestNano == 0 || entry.sendAtNano < oldestNano {
					oldestKey = key
					oldestNano = entry.sendAtNano
				}
			}
			if oldest := m.pendingPinholes[oldestKey]; oldest != nil {
				clear(oldest.pkt)
				delete(m.pendingPinholes, oldestKey)
			}
		}
		m.pendingPinholes[normRemote] = &vquicPendingPinhole{
			pkt:        pkt2,
			peer:       peer,
			sendAtNano: sendAtNano,
		}
	}
	m.recomputeNextProbeWorkLocked()
	m.mu.Unlock()
	return nil
}

// +checklocks:m.mu
func (m *VQUICManager) cancelPendingPinholeLocked(normRemote netip.AddrPort) {
	if entry := m.pendingPinholes[normRemote]; entry != nil {
		clear(entry.pkt)
		delete(m.pendingPinholes, normRemote)
		m.recomputeNextProbeWorkLocked()
	}
}

// +checklocks:m.mu
func (m *VQUICManager) clearPendingPinholesLocked() {
	for _, entry := range m.pendingPinholes {
		if entry != nil {
			clear(entry.pkt)
		}
	}
	clear(m.pendingPinholes)
	m.recomputeNextProbeWorkLocked()
}

// +checklocks:m.mu
func (m *VQUICManager) recomputeNextProbeWorkLocked() {
	var next int64
	for _, entry := range m.pendingPinholes {
		if entry == nil {
			continue
		}
		if next == 0 || entry.sendAtNano < next {
			next = entry.sendAtNano
		}
	}
	for _, probe := range m.peerTest.pendingProbes {
		if probe == nil {
			continue
		}
		if next == 0 || probe.expiresAtNano < next {
			next = probe.expiresAtNano
		}
	}
	if m.peerTestPending.Load() && !m.peerTest.unavailableFired && !m.peerTest.rolloutEvaluated && m.peerTest.armedAtNano > 0 {
		fallbackAt := m.peerTest.armedAtNano + int64(vquicPeerTestRolloutFallback)
		if next == 0 || fallbackAt < next {
			next = fallbackAt
		}
	}
	m.nextProbeWorkNano.Store(next)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) processPendingProbeWork(nowNano int64) {
	var dueBuf [vquicMaxPendingPinholes]vquicDuePinhole
	due := dueBuf[:0]

	m.mu.Lock()
	if !m.closed {
		for remote, entry := range m.pendingPinholes {
			if entry == nil {
				delete(m.pendingPinholes, remote)
				continue
			}
			if nowNano >= entry.sendAtNano {
				due = append(due, vquicDuePinhole{remote: remote, pkt: entry.pkt})
				delete(m.pendingPinholes, remote)
			}
		}
		m.recomputeNextProbeWorkLocked()
	}
	m.mu.Unlock()

	for i := range due {
		_ = m.writeUDP(due[i].remote, due[i].pkt)
		clear(due[i].pkt)
	}
	m.processPendingPeerTestWork(nowNano)
}

// HasFreshSession reports whether an active, non-closed VQUIC session to peer
// has observed activity within maxAge.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) HasFreshSession(peer foundation.Hash, maxAge time.Duration) bool {
	if m == nil || m.contextErr() != nil {
		return false
	}
	sess := m.session(peer)
	if sess == nil {
		return false
	}
	nowNano := m.nowNano()
	sess.mu.Lock()
	fresh := !sess.closed && (maxAge <= 0 || nowNano-sess.lastActivityNano < int64(maxAge))
	sess.mu.Unlock()
	return fresh
}

// HasFreshSessionFrom reports whether an active, non-closed VQUIC session to
// peer is currently bound to remote and has observed activity within maxAge.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) HasFreshSessionFrom(peer foundation.Hash, remote netip.AddrPort, maxAge time.Duration) bool {
	if m == nil || m.contextErr() != nil || !remote.IsValid() {
		return false
	}
	sess := m.session(peer)
	if sess == nil {
		return false
	}
	norm := normalizeVQUICRemote(remote)
	nowNano := m.nowNano()
	sess.mu.Lock()
	fresh := !sess.closed &&
		sess.remote == norm &&
		(maxAge <= 0 || nowNano-sess.lastActivityNano < int64(maxAge))
	sess.mu.Unlock()
	return fresh
}

// EnableNATKeepalive activates the 20s NAT keepalive interval on an established
// VQUIC session to peer so consumer NAT UDP conntrack mappings survive idle
// gaps below the default 10-minute session idle timeout.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) EnableNATKeepalive(peer foundation.Hash) {
	if m == nil || m.outboundOnly || m.contextErr() != nil {
		return
	}
	sess := m.session(peer)
	if sess == nil {
		return
	}
	nowNano := m.nowNano()
	sess.mu.Lock()
	if !sess.closed {
		sess.natKeepalive = vquicNATKeepaliveInterval
		eff := sess.effectiveKeepaliveLocked(m.keepalive)
		target := nowNano + int64(sess.keepaliveJitter.Next(eff))
		if sess.nextKeepaliveNano == 0 || sess.nextKeepaliveNano > target {
			sess.nextKeepaliveNano = target
		}
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, eff)
	}
	sess.mu.Unlock()
}

// DialPunched establishes an authenticated VQUIC session directly to req.RemoteAddr
// using Veil cryptographic options from req.RouterInfo, bypassing published
// host/port requirements for coordinated 1:1 hole punching.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) DialPunched(ctx context.Context, req VQUICPunchDialRequest) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m == nil || m.outboundOnly || m.contextErr() != nil {
		return ErrVQUICSession
	}
	if req.Peer == (foundation.Hash{}) || !m.AllowsPeerAddrPort(req.RemoteAddr) {
		return ErrVQUICPeer
	}
	if !routerInfoMatchesNetwork(req.RouterInfo, m.networkID) || req.RouterInfo.Hash() != req.Peer {
		return ErrVQUICPeer
	}
	remoteInfo, err := selectVeilCryptoOptions(req.RouterInfo, []byte("VQUIC"), ErrVQUICPeer)
	if err != nil {
		return err
	}

	staleExisting := m.session(req.Peer)
	if staleExisting != nil {
		nowNano := m.nowNano()
		staleExisting.mu.Lock()
		fresh := !staleExisting.closed && nowNano-staleExisting.lastActivityNano < int64(vquicPunchFreshnessWindow)
		if fresh {
			staleExisting.natKeepalive = vquicNATKeepaliveInterval
			eff := staleExisting.effectiveKeepaliveLocked(m.keepalive)
			target := nowNano + int64(staleExisting.keepaliveJitter.Next(eff))
			if staleExisting.nextKeepaliveNano == 0 || staleExisting.nextKeepaliveNano > target {
				staleExisting.nextKeepaliveNano = target
			}
			staleExisting.recomputeNextWorkNanoLocked(m.idleTimeout, eff)
		}
		staleExisting.mu.Unlock()
		if fresh {
			return nil
		}
	}

	m.mu.Lock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	if cur := m.sessionsByPeer[req.Peer]; cur != nil && cur != staleExisting {
		m.mu.Unlock()
		m.EnableNATKeepalive(req.Peer)
		return nil
	}
	if pending := m.dialing[req.Peer]; pending != nil {
		pending.waiters++
		done := pending.done
		m.mu.Unlock()
		err := m.waitForDialAttempt(ctx, req.Peer, pending, done, staleExisting)
		if err == nil {
			m.EnableNATKeepalive(req.Peer)
		}
		return err
	}
	if m.sessionsByPeer[req.Peer] == nil && len(m.sessionsByPeer)+len(m.dialing) >= m.maxSessions {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	select {
	case m.punchPending <- struct{}{}:
	default:
		m.mu.Unlock()
		return ErrVQUICSession
	}
	dialCtx, cancel := context.WithCancelCause(m.ctx)
	pending := &vquicDialAttempt{done: make(chan struct{}), waiters: 1, cancel: cancel}
	m.dialing[req.Peer] = pending
	done := pending.done
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer func() { <-m.punchPending }()
		defer cancel(nil)
		dialTimeoutCtx, stopTimeout := context.WithTimeout(dialCtx, vquicPunchDialTimeout)
		defer stopTimeout()
		dialErr := m.openPunchedOutbound(dialTimeoutCtx, req, remoteInfo, pending)
		if errors.Is(context.Cause(dialCtx), ErrPeerDenied) || errors.Is(dialErr, ErrPeerDenied) {
			dialErr = ErrPeerDenied
		} else if cur := m.session(req.Peer); cur != nil && cur != staleExisting {
			m.EnableNATKeepalive(req.Peer)
			dialErr = nil
		}
		result := dialErr
		if shouldWrapOutboundTransportError(dialErr, ErrVQUICPeer, ErrVQUICSession, ErrVQUICManagerConfig) {
			result = wrapTransportError(ErrVQUICPeer, dialErr)
		}
		m.mu.Lock()
		pending.err = result
		if m.dialing[req.Peer] == pending {
			delete(m.dialing, req.Peer)
		}
		close(pending.done)
		m.mu.Unlock()
	}()

	return m.waitForDialAttempt(ctx, req.Peer, pending, done, staleExisting)
}

func (m *VQUICManager) openPunchedOutbound(ctx context.Context, req VQUICPunchDialRequest, remoteInfo veilAddress, pending *vquicDialAttempt) error {
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil || bindings.Clock == nil {
		return ErrVQUICSession
	}
	m.mu.RLock()
	dialResetGen := m.natResetGen
	m.mu.RUnlock()
	expectedResetGen := m.resetGen.Load()

	now := bindings.Clock.Now()
	remoteAddr := normalizeVQUICRemote(req.RemoteAddr)
	admitGen := m.admissionGen.Load()
	if admitFn := m.currentPeerAdmission(); admitFn != nil {
		udpAddr := net.UDPAddrFromAddrPort(remoteAddr)
		request := PeerAdmission{Peer: req.Peer, RouterInfo: req.RouterInfo, Transport: PeerTransportVQUIC, RemoteAddr: udpAddr}
		if admitErr := runPeerAdmission(ctx, admitFn, m.reporter, ingress.BoundaryVQUICPacket, request); admitErr != nil {
			return admitErr
		}
	}
	localInfo, localRI, _, clientSigner, err := snapshotLocalVeilInfo(bindings.LocalInfo, m.signControl, m.networkID, ErrVQUICManagerConfig)
	if err != nil {
		return err
	}
	localRISHA256 := sha256.Sum256(localRI)
	localIDDigest := localRIIdentityDigest(localInfo)
	localRIPubUnix := int64(localInfo.Published / 1000)
	picked, _ := m.sniPicker.Pick(veil.SNIPickRequest{
		Peer:          req.Peer,
		Transport:     veil.TransportVQUIC,
		PeerDBVersion: remoteInfo.dbVersion,
		PeerClasses:   remoteInfo.classes,
		PeerSlots:     remoteInfo.slots,
		AllowedSNIs:   remoteInfo.snis,
		Now:           now,
	})

	claimedZeroCIDRemote := m.reserveZeroCIDRemote(remoteAddr)
	useNonZeroSCID := !claimedZeroCIDRemote

	clientHS, initDatagrams, err := dataplanevquic.BuildClientInitial(dataplanevquic.ClientConfig{
		ServerStaticPublic:  remoteInfo.static[:],
		ServerRouterHash:    req.Peer,
		NetworkID:           m.networkID,
		ShortID:             remoteInfo.shortID,
		AuthDomain:          m.authDomain,
		HasAuthDomain:       m.hasAuthDomain,
		PreferChaCha20:      m.preferChaCha20,
		SNI:                 picked.Host,
		LocalRouterInfo:     localRI,
		SignClientAuth:      clientSigner,
		Clock:               bindings.Clock.Now,
		UseNonZeroSCID:      useNonZeroSCID,
		RequestObservedAddr: !m.outboundOnly,
		OfferPeerTestHelper: !m.outboundOnly && !m.disablePeerTestHelper,
		RequestDatagram:     m.networkID != vquicPublicNetworkID,
		PadSmallPackets:     m.padSmallPackets,
		SupportRICache:      true,
	})
	if err != nil {
		if claimedZeroCIDRemote {
			m.releaseZeroCIDReservation(remoteAddr)
		}
		return err
	}
	defer clientHS.Wipe()

	localSCID := clientHS.LocalSCID()
	zeroSCID := clientHS.LocalSCIDLen() == 0
	zeroKey := vquicZeroCIDKey{remote: remoteAddr}
	tracker := &vquicOutboundHandshake{
		scid:           localSCID,
		remote:         remoteAddr,
		zeroSCID:       zeroSCID,
		serverFlightCh: make(chan []byte, 8),
		replyCh:        make(chan []byte, 16),
	}
	m.mu.Lock()
	if zeroSCID {
		m.outboundByRemote[zeroKey] = tracker
		delete(m.zeroCIDReserved, zeroKey)
	} else {
		m.outboundBySCID[localSCID] = tracker
	}
	m.syncOutboundPendingCountLocked()
	m.mu.Unlock()
	if claimedZeroCIDRemote && !zeroSCID {
		m.releaseZeroCIDReservation(remoteAddr)
		claimedZeroCIDRemote = false
	}
	installed := false
	defer func() {
		if !installed {
			m.detachOutboundTracker(tracker, zeroSCID, localSCID, remoteAddr)
			if claimedZeroCIDRemote {
				m.releaseZeroCIDIfUnused(remoteAddr)
			} else if !zeroSCID {
				m.unregisterCID(localSCID)
			}
		}
	}()

	clientFin, client1RTT, server1RTT, peerDCID, hsRTT, err := m.awaitServerFlightWithSchedule(ctx, remoteAddr, initDatagrams, tracker.serverFlightCh, clientHS, vquicPunchRetrySchedule[:])
	if err != nil {
		if ctx.Err() == nil {
			if errors.Is(err, veil.ErrServerBind) {
				m.sniPicker.ReportMITMSuspected(req.Peer, veil.TransportVQUIC, picked.Host, bindings.Clock.Now())
			} else {
				m.sniPicker.ReportFailure(req.Peer, veil.TransportVQUIC, picked.Host, bindings.Clock.Now())
			}
		}
		return err
	}
	keepCiphers := false
	defer func() {
		if !keepCiphers {
			client1RTT.Wipe()
			server1RTT.Wipe()
		}
	}()

	if err := m.confirmDial(ctx, req.Peer, pending, admitGen, expectedResetGen); err != nil {
		return err
	}
	reply, err := m.awaitServerReply(ctx, remoteAddr, clientFin, tracker.replyCh, clientHS.LocalSCIDLen(), server1RTT)
	if err != nil {
		return err
	}
	serverRI, err := foundation.NetworkDatabaseParseRouterInfo(reply.routerInfo)
	if err != nil {
		return wrapTransportError(ErrVQUICPeer, err)
	}
	valid, err := serverRI.Verify()
	invalidPeerRI := err != nil || !valid || serverRI.Hash() != req.Peer
	if !invalidPeerRI {
		invalidPeerRI = !routerInfoMatchesNetwork(serverRI, m.networkID) || !hasVQUICStatic(serverRI, remoteInfo.static[:])
	}
	if invalidPeerRI {
		return ErrVQUICPeer
	}
	if m.peers != nil {
		_ = m.peers.AdmitRouterInfo(serverRI, uint64(bindings.Clock.Now().UnixMilli()))
	}
	negotiatedGroup := clientHS.NegotiatedGroup()
	sessNow := bindings.Clock.Now()
	sess := m.newSessionWithKeepalive(req.Peer, false, localSCID, peerDCID, remoteAddr, client1RTT, server1RTT, 1, reply.pn, sessNow, vquicNATKeepaliveInterval)
	sess.negotiatedGroup = negotiatedGroup
	sess.peerSupportsNATControl = !m.outboundOnly && reply.hasObserved
	sess.peerSupportsPeerTestHelper = !m.outboundOnly && reply.hasObserved && reply.observedFlags&dataplanevquic.ObservedAddrFlagPeerTestHelper != 0
	sess.datagramCapable = m.networkID != vquicPublicNetworkID && reply.hasObserved && reply.observedFlags&dataplanevquic.ObservedAddrFlagDatagram != 0
	sess.admitGen = admitGen
	sess.resetGen = expectedResetGen
	sess.sentClientRISHA256 = localRISHA256
	sess.sentClientRIIdentityDigest = localIDDigest
	sess.sentClientRIPublishedUnix = localRIPubUnix
	sess.serverStaticPub = remoteInfo.static
	sess.configureZeroCID(zeroSCID, false, remoteAddr)
	sess.seedHandshakeRTT(hsRTT)
	keepCiphers = true
	okInstall, replaced := m.installOutboundSession(ctx, sess, tracker, zeroSCID, localSCID, remoteAddr, reply.earlyPackets, admitGen, expectedResetGen)
	if !okInstall {
		sess.close()
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.admissionGen.Load() != admitGen {
			return ErrPeerDenied
		}
		return ErrVQUICSession
	}
	installed = true
	if reply.hasObserved && !m.outboundOnly {
		m.recordObservedAddr(remoteAddr, reply.observedAddr, sessNow, dialResetGen)
	}
	m.recordPeerTestOutboundCompleted(req.Peer, sess.peerSupportsPeerTestHelper)
	if !replaced {
		m.notifySessionEstablished(req.Peer, false)
	}
	if m.logger != nil {
		m.logger.Info("authenticated punched vquic session established", "transport", "VQUIC", "peer", routerHashDiagnostic(req.Peer), "remote", remoteAddr.String(), "sni", picked.Host, "group", veil.KeyShareGroupName(negotiatedGroup))
	}
	return nil
}
