package router

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
)

type vquicDialAttempt struct {
	done       chan struct{}
	err        error
	cancel     context.CancelCauseFunc
	waiters    int
	background bool
	// confirming is set once ClientFinished is about to be sent. The dial then
	// runs to its end even if every waiter leaves; see confirmDial.
	confirming bool
}

type vquicOutboundHandshake struct {
	serverFlightCh chan []byte
	replyCh        chan []byte
	remote         netip.AddrPort
	socketGen      uint64
	mu             sync.Mutex
	scid           [dataplanevquic.ConnIDLen]byte
	zeroSCID       bool
	// +checklocks:mu
	detached bool
}

type vquicInboundPending struct {
	state                  *dataplanevquic.ServerHandshakeState
	completedReply         []byte
	serverFlight           [][]byte
	remote                 netip.AddrPort
	peer                   foundation.Hash
	clientHelloHash        [32]byte
	completedClientFinHash [32]byte
	createdAtNano          int64
	expiresAtNano          int64
	retransmitCount        uint8
	sessionInstalled       bool
}

// EnsureSession establishes an authenticated VQUIC session to peer without
// emitting an I2NP message.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) EnsureSession(ctx context.Context, peer foundation.Hash) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.contextErr() != nil {
		return ErrVQUICSession
	}
	if m.session(peer) != nil {
		return nil
	}
	m.mu.Lock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	if m.sessionsByPeer[peer] != nil {
		m.mu.Unlock()
		return nil
	}
	pending := m.dialing[peer]
	if pending != nil {
		pending.waiters++
		done := pending.done
		m.mu.Unlock()
		return m.waitForDialAttempt(ctx, peer, pending, done, nil)
	}
	if len(m.sessionsByPeer)+len(m.dialing) >= m.maxSessions {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	select {
	case m.pending <- struct{}{}:
	default:
		m.mu.Unlock()
		return ErrVQUICSession
	}
	dialCtx, cancel := context.WithCancelCause(m.ctx)
	pending = &vquicDialAttempt{done: make(chan struct{}), waiters: 1, cancel: cancel}
	m.dialing[peer] = pending
	done := pending.done
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer func() { <-m.pending }()
		defer cancel(nil)
		dialTimeoutCtx, stopTimeout := context.WithTimeout(dialCtx, m.timeout)
		defer stopTimeout()
		err := m.openOutbound(dialTimeoutCtx, peer, pending)
		cause := context.Cause(dialCtx)
		if errors.Is(cause, ErrPeerDenied) || errors.Is(err, ErrPeerDenied) {
			err = ErrPeerDenied
		} else if m.session(peer) != nil {
			err = nil
		}
		result := err
		if shouldWrapOutboundTransportError(err, ErrVQUICPeer, ErrVQUICSession, ErrVQUICManagerConfig) {
			result = wrapTransportError(ErrVQUICPeer, err)
		}
		canceled := errors.Is(cause, context.Canceled) || errors.Is(cause, ErrPeerDenied) || (dialCtx.Err() == nil && errors.Is(err, context.Canceled))
		if err != nil && !canceled {
			if m.metrics != nil {
				m.metrics.IncTransportHandshakeFailures()
			}
			if m.logger != nil {
				m.logger.Warn("vquic transport handshake failed", "transport", "VQUIC", "peer", routerHashDiagnostic(peer), "error", err)
			}
		}
		m.mu.Lock()
		pending.err = result
		if m.dialing[peer] == pending {
			delete(m.dialing, peer)
		}
		close(pending.done)
		m.mu.Unlock()
	}()

	return m.waitForDialAttempt(ctx, peer, pending, done, nil)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) waitForDialAttempt(ctx context.Context, peer foundation.Hash, pending *vquicDialAttempt, done <-chan struct{}, previous *vquicSession) error {
	select {
	case <-done:
		m.mu.Lock()
		pending.waiters--
		m.mu.Unlock()
		if !errors.Is(pending.err, ErrPeerDenied) {
			if cur := m.session(peer); cur != nil && cur != previous {
				return nil
			}
		}
		return pending.err
	case <-ctx.Done():
		m.mu.Lock()
		pending.waiters--
		cur := m.sessionsByPeer[peer]
		installed := cur != nil && cur != previous
		abandonable := pending.waiters == 0 && !pending.background && !pending.confirming
		var cancelDial context.CancelCauseFunc
		if !installed && abandonable && m.dialing[peer] == pending && pending.cancel != nil {
			delete(m.dialing, peer)
			cancelDial = pending.cancel
		}
		m.mu.Unlock()
		if cancelDial != nil {
			cancelDial(ctx.Err())
		}
		if installed {
			return nil
		}
		return ctx.Err()
	}
}

// startRotationDial launches an asynchronous make-before-break outbound dial
// on a fresh connected-UDP socket generation to replace oldSess with zero loss.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) startRotationDial(peer foundation.Hash, oldSess *vquicSession) {
	if _, ok := m.currentConn().(connectedUDPGenSocket); !ok {
		return
	}
	m.mu.Lock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.Unlock()
		return
	}
	if m.sessionsByPeer[peer] != oldSess || m.dialing[peer] != nil {
		m.mu.Unlock()
		return
	}
	select {
	case m.pending <- struct{}{}:
	default:
		m.mu.Unlock()
		retryAt := m.nowNano() + int64(time.Second)
		oldSess.mu.Lock()
		if !oldSess.closed {
			oldSess.nextRotateRetryNano = retryAt
			oldSess.recomputeNextWorkNanoLocked(m.idleTimeout, oldSess.effectiveKeepaliveLocked(m.keepalive))
		}
		oldSess.mu.Unlock()
		return
	}
	dialCtx, cancel := context.WithCancelCause(m.ctx)
	pending := &vquicDialAttempt{done: make(chan struct{}), waiters: 1, cancel: cancel, background: true}
	m.dialing[peer] = pending
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer func() { <-m.pending }()
		defer cancel(nil)
		dialTimeoutCtx, stopTimeout := context.WithTimeout(dialCtx, m.timeout)
		defer stopTimeout()
		err := m.openOutboundWithMode(dialTimeoutCtx, peer, true, pending)
		cause := context.Cause(dialCtx)
		if errors.Is(cause, ErrPeerDenied) || errors.Is(err, ErrPeerDenied) {
			err = ErrPeerDenied
		} else if cur := m.session(peer); cur != nil && cur != oldSess {
			err = nil
		}
		result := err
		if shouldWrapOutboundTransportError(err, ErrVQUICPeer, ErrVQUICSession, ErrVQUICManagerConfig) {
			result = wrapTransportError(ErrVQUICPeer, err)
		}
		if err != nil {
			retryAt := m.nowNano() + int64(veilRotateRetryBackoff)
			oldSess.mu.Lock()
			if !oldSess.closed {
				oldSess.nextRotateRetryNano = retryAt
				oldSess.recomputeNextWorkNanoLocked(m.idleTimeout, oldSess.effectiveKeepaliveLocked(m.keepalive))
			}
			oldSess.mu.Unlock()
		}
		m.mu.Lock()
		pending.err = result
		if m.dialing[peer] == pending {
			delete(m.dialing, peer)
		}
		close(pending.done)
		m.mu.Unlock()
	}()
}

func (m *VQUICManager) openOutbound(ctx context.Context, peer foundation.Hash, pending *vquicDialAttempt) error {
	return m.openOutboundWithMode(ctx, peer, false, pending)
}

func (m *VQUICManager) openOutboundWithMode(ctx context.Context, peer foundation.Hash, isRotation bool, pending *vquicDialAttempt) error {
	m.mu.RLock()
	if !m.started || m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.RUnlock()
		return ErrVQUICSession
	}
	bindings := m.bindings
	dialResetGen := m.natResetGen
	m.mu.RUnlock()
	if m.peers == nil {
		return ErrVQUICSession
	}
	expectedResetGen := m.resetGen.Load()
	now := bindings.Clock.Now()
	info, err := m.peers.DialRouterInfo(peer, uint64(now.UnixMilli()))
	if err != nil {
		return wrapTransportError(ErrVQUICPeer, err)
	}
	if !routerInfoMatchesNetwork(info, m.networkID) {
		return ErrVQUICPeer
	}
	mode := ntcp2AddressRequireIPv4
	if m.ipv6Available.Load() {
		mode = ntcp2AddressPreferIPv4
	}
	remoteInfo, err := selectVQUICAddressForNetwork(info, mode, m.addressPolicy)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(remoteInfo.host)
	if err != nil {
		return ErrVQUICPeer
	}
	remoteAddr := netip.AddrPortFrom(ip.Unmap(), remoteInfo.port)
	admitGen := m.admissionGen.Load()
	if admitFn := m.currentPeerAdmission(); admitFn != nil {
		udpAddr := net.UDPAddrFromAddrPort(remoteAddr)
		request := PeerAdmission{Peer: peer, RouterInfo: info, Transport: PeerTransportVQUIC, RemoteAddr: udpAddr}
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
	expectedServerRIHash := sha256.Sum256(info.Bytes())

	var socketGen uint64
	var hasDialingGen bool
	normRemote := normalizeVQUICRemote(remoteAddr)
	if genSock, ok := m.currentConn().(connectedUDPGenSocket); ok {
		if isRotation {
			socketGen, err = genSock.OpenRotationPeer(remoteAddr)
			if err != nil {
				return err
			}
			m.mu.Lock()
			m.dialingGen[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]++
			hasDialingGen = true
			m.mu.Unlock()
		} else {
			socketGen, err = genSock.AcquirePeerGen(remoteAddr)
			if err != nil {
				return err
			}
			m.mu.Lock()
			genBusy := m.socketGenInUseLocked(normRemote, socketGen)
			if !genBusy {
				m.dialingGen[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]++
				hasDialingGen = true
			}
			m.mu.Unlock()
			if genBusy {
				rotGen, rotErr := genSock.OpenRotationPeer(remoteAddr)
				if rotErr != nil {
					return rotErr
				}
				socketGen = rotGen
				m.mu.Lock()
				m.dialingGen[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]++
				hasDialingGen = true
				m.mu.Unlock()
			}
		}
	}
	defer func() {
		if hasDialingGen && socketGen != 0 {
			key := vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}
			m.mu.Lock()
			if n := m.dialingGen[key]; n <= 1 {
				delete(m.dialingGen, key)
			} else {
				m.dialingGen[key] = n - 1
			}
			// Always check prepareRetireGenLocked after releasing dialingGen:
			// if the session is still installed/draining, socketGenInUseLocked
			// returns true and retirement is skipped; if the session was already
			// removed while dialingGen was held, this retires the orphaned gen.
			retire := m.prepareRetireGenLocked(normRemote, socketGen)
			m.mu.Unlock()
			if retire {
				m.finishRetireSessionGen(normRemote, socketGen)
			}
		}
	}()

	picked, _ := m.sniPicker.Pick(veil.SNIPickRequest{
		Peer:          peer,
		Transport:     veil.TransportVQUIC,
		PeerDBVersion: remoteInfo.dbVersion,
		PeerClasses:   remoteInfo.classes,
		PeerSlots:     remoteInfo.slots,
		AllowedSNIs:   remoteInfo.snis,
		Now:           now,
	})

	cachedTicket, hasTicket := m.clientTicketCache.Get(peer, remoteInfo.static, localIDDigest, now)
	for attempt := range 2 {
		useTicket := attempt == 0 && hasTicket
		var ticketSent bool
		ticketSent, err = m.openOutboundAttempt(
			ctx, bindings, peer, pending, info, remoteInfo, remoteAddr, socketGen,
			localRI, localRISHA256, localIDDigest, localRIPubUnix, expectedServerRIHash,
			clientSigner, picked, admitGen, dialResetGen, expectedResetGen,
			useTicket, cachedTicket,
		)
		if err == nil {
			return nil
		}
		retryable := useTicket && ticketSent && (isTicketRetryableError(err, ctx.Err()) || (ctx.Err() == nil && errors.Is(err, ErrVQUICPeer)))
		if retryable {
			m.clientTicketCache.Delete(peer)
			hasTicket = false
			if abandonErr := m.unconfirmDialForRetry(ctx, peer, pending, admitGen, expectedResetGen); abandonErr != nil {
				return abandonErr
			}
			continue
		}
		return err
	}
	return err
}

func (m *VQUICManager) openOutboundAttempt(
	ctx context.Context,
	bindings TransportBindings,
	peer foundation.Hash,
	pending *vquicDialAttempt,
	info foundation.NetworkDatabaseRouterInfo,
	remoteInfo veilAddress,
	remoteAddr netip.AddrPort,
	socketGen uint64,
	localRI []byte,
	localRISHA256 [32]byte,
	localIDDigest [32]byte,
	localRIPubUnix int64,
	expectedServerRIHash [32]byte,
	clientSigner veil.ClientAuthSigner,
	picked veil.SNIProfile,
	admitGen uint64,
	dialResetGen uint64,
	expectedResetGen uint64,
	useTicket bool,
	cachedTicket veil.ClientRICacheEntry,
) (bool, error) {
	zeroKey := vquicZeroCIDKey{remote: remoteAddr, socketGen: socketGen}
	claimedZeroCIDRemote := m.reserveZeroCIDRemoteGen(zeroKey)
	useNonZeroSCID := !claimedZeroCIDRemote

	cliCfg := dataplanevquic.ClientConfig{
		ServerStaticPublic:  remoteInfo.static[:],
		ServerRouterHash:    peer,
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
	}
	if useTicket {
		cliCfg.RICacheTicket = cachedTicket.Ticket[:]
		cliCfg.TicketClientRISHA256 = cachedTicket.ClientRISHA256
		cliCfg.ExpectedServerRIHash = expectedServerRIHash
	}
	clientHS, initDatagrams, err := dataplanevquic.BuildClientInitial(cliCfg)
	if err != nil {
		if claimedZeroCIDRemote {
			m.releaseZeroCIDReservationGen(zeroKey)
		}
		return false, err
	}
	defer clientHS.Wipe()

	localSCID := clientHS.LocalSCID()
	zeroSCID := clientHS.LocalSCIDLen() == 0
	tracker := &vquicOutboundHandshake{
		scid:           localSCID,
		remote:         remoteAddr,
		socketGen:      socketGen,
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
		m.releaseZeroCIDReservationGen(zeroKey)
		claimedZeroCIDRemote = false
	}
	installed := false
	defer func() {
		if !installed {
			m.detachOutboundTracker(tracker, zeroSCID, localSCID, remoteAddr)
			if claimedZeroCIDRemote {
				m.releaseZeroCIDIfUnusedGen(zeroKey)
			} else if !zeroSCID {
				m.unregisterCID(localSCID)
			}
		}
	}()

	clientFin, client1RTT, server1RTT, peerDCID, hsRTT, err := m.awaitServerFlightWithScheduleGen(ctx, remoteAddr, socketGen, initDatagrams, tracker.serverFlightCh, clientHS, nil)
	if err != nil {
		if ctx.Err() == nil {
			if errors.Is(err, veil.ErrServerBind) {
				m.sniPicker.ReportMITMSuspected(peer, veil.TransportVQUIC, picked.Host, bindings.Clock.Now())
			} else {
				m.sniPicker.ReportFailure(peer, veil.TransportVQUIC, picked.Host, bindings.Clock.Now())
			}
		}
		return false, err
	}
	keepCiphers := false
	defer func() {
		if !keepCiphers {
			client1RTT.Wipe()
			server1RTT.Wipe()
		}
	}()

	if err := m.confirmDial(ctx, peer, pending, admitGen, expectedResetGen); err != nil {
		return false, err
	}
	reply, finSent, err := m.awaitServerReplyGen(ctx, remoteAddr, socketGen, clientFin, tracker.replyCh, clientHS.LocalSCIDLen(), server1RTT, useTicket)
	if err != nil {
		return useTicket && finSent, err
	}
	replyPN, serverRIBytes, observedAddr, observedFlags, hasObserved := reply.pn, reply.routerInfo, reply.observedAddr, reply.observedFlags, reply.hasObserved
	if len(serverRIBytes) > 0 {
		serverRI, parseErr := foundation.NetworkDatabaseParseRouterInfo(serverRIBytes)
		if parseErr != nil {
			return false, wrapTransportError(ErrVQUICPeer, parseErr)
		}
		valid, verifyErr := serverRI.Verify()
		if verifyErr != nil || !valid || serverRI.Hash() != peer || !routerInfoMatchesNetwork(serverRI, m.networkID) || !hasVQUICStatic(serverRI, remoteInfo.static[:]) {
			return false, ErrVQUICPeer
		}
		if m.peers != nil {
			_ = m.peers.AdmitRouterInfo(serverRI, uint64(bindings.Clock.Now().UnixMilli()))
		}
	} else if useTicket && reply.hasRouterInfoAck {
		valid, verifyErr := info.Verify()
		if verifyErr != nil || !valid || info.Hash() != peer || !routerInfoMatchesNetwork(info, m.networkID) || !hasVQUICStatic(info, remoteInfo.static[:]) {
			return false, ErrVQUICPeer
		}
	} else {
		return false, ErrVQUICPeer
	}
	negotiatedGroup := clientHS.NegotiatedGroup()
	sessNow := bindings.Clock.Now()
	sess := m.newSession(peer, false, localSCID, peerDCID, remoteAddr, client1RTT, server1RTT, 1, replyPN, sessNow)
	sess.negotiatedGroup = negotiatedGroup
	sess.peerSupportsNATControl = !m.outboundOnly && hasObserved
	sess.peerSupportsPeerTestHelper = !m.outboundOnly && hasObserved && observedFlags&dataplanevquic.ObservedAddrFlagPeerTestHelper != 0
	sess.datagramCapable = m.networkID != vquicPublicNetworkID && hasObserved && observedFlags&dataplanevquic.ObservedAddrFlagDatagram != 0
	sess.socketGen = socketGen
	sess.admitGen = admitGen
	sess.resetGen = expectedResetGen
	if socketGen != 0 {
		sess.socketRemote = normalizeVQUICRemote(remoteAddr)
	}
	sess.serverStaticPub = remoteInfo.static
	if useTicket {
		sess.sentClientRISHA256 = cachedTicket.ClientRISHA256
		sess.sentClientRIIdentityDigest = cachedTicket.ClientRIIdentityDigest
		sess.sentClientRIPublishedUnix = cachedTicket.ClientRIPublishedUnix
	} else {
		sess.sentClientRISHA256 = localRISHA256
		sess.sentClientRIIdentityDigest = localIDDigest
		sess.sentClientRIPublishedUnix = localRIPubUnix
	}
	sess.configureZeroCID(zeroSCID, false, remoteAddr)
	sess.seedHandshakeRTT(hsRTT)
	sess.mu.Lock()
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
	keepCiphers = true
	okInstall, replaced := m.installOutboundSession(ctx, sess, tracker, zeroSCID, localSCID, remoteAddr, reply.earlyPackets, admitGen, expectedResetGen)
	if !okInstall {
		sess.close()
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if m.admissionGen.Load() != admitGen {
			return false, ErrPeerDenied
		}
		return false, ErrVQUICSession
	}
	installed = true
	if useTicket && localRISHA256 != cachedTicket.ClientRISHA256 {
		riFrame := dataplanevquic.AppendRouterInfoFrame(nil, localRI)
		m.enqueuePriorityFrame(sess, riFrame)
		clear(riFrame)
	}
	if hasObserved && !m.outboundOnly {
		m.recordObservedAddr(remoteAddr, observedAddr, sessNow, dialResetGen)
	}
	m.recordPeerTestOutboundCompleted(peer, sess.peerSupportsPeerTestHelper)
	if !replaced {
		m.notifySessionEstablished(peer, false)
	}
	if m.logger != nil {
		m.logger.Info("authenticated vquic session established", "transport", "VQUIC", "peer", routerHashDiagnostic(peer), "direction", "outbound", "sni", picked.Host, "group", veil.KeyShareGroupName(negotiatedGroup))
	}
	return false, nil
}

func (m *VQUICManager) awaitServerFlight(
	ctx context.Context,
	remote netip.AddrPort,
	initDatagrams [][]byte,
	ch <-chan []byte,
	clientHS *dataplanevquic.ClientHandshakeState,
) (clientFin []byte, client1RTT, server1RTT *dataplanevquic.PacketCipher, peerDCID [dataplanevquic.ConnIDLen]byte, hsRTT time.Duration, err error) {
	return m.awaitServerFlightWithScheduleGen(ctx, remote, 0, initDatagrams, ch, clientHS, nil)
}

func (m *VQUICManager) awaitServerFlightWithSchedule(
	ctx context.Context,
	remote netip.AddrPort,
	initDatagrams [][]byte,
	ch <-chan []byte,
	clientHS *dataplanevquic.ClientHandshakeState,
	retrySchedule []time.Duration,
) (clientFin []byte, client1RTT, server1RTT *dataplanevquic.PacketCipher, peerDCID [dataplanevquic.ConnIDLen]byte, hsRTT time.Duration, err error) {
	return m.awaitServerFlightWithScheduleGen(ctx, remote, 0, initDatagrams, ch, clientHS, retrySchedule)
}

func (m *VQUICManager) awaitServerFlightWithScheduleGen(
	ctx context.Context,
	remote netip.AddrPort,
	socketGen uint64,
	initDatagrams [][]byte,
	ch <-chan []byte,
	clientHS *dataplanevquic.ClientHandshakeState,
	retrySchedule []time.Duration,
) (clientFin []byte, client1RTT, server1RTT *dataplanevquic.PacketCipher, peerDCID [dataplanevquic.ConnIDLen]byte, hsRTT time.Duration, err error) {
	sendAll := func() error {
		for _, dg := range initDatagrams {
			if sendErr := m.writeUDPGen(remote, socketGen, dg); sendErr != nil {
				return sendErr
			}
		}
		return nil
	}
	hsStartNano := m.nowNano()
	if err := sendAll(); err != nil {
		return nil, nil, nil, peerDCID, 0, err
	}
	firstDelay := jitteredNormalDuration(vquicHandshakeRetransmit)
	if len(retrySchedule) > 0 {
		firstDelay = jitteredNormalDuration(retrySchedule[0])
	}
	timer := time.NewTimer(firstDelay)
	defer timer.Stop()
	retryCh := timer.C
	retransmits := 0
	recvEvents := 0
	for recvEvents < vquicMaxOutboundRecvEvents {
		select {
		case resp := <-ch:
			recvEvents++
			complete, fin, c1, s1, pDCID, consumeErr := clientHS.ConsumeServerFlightDatagram(resp)
			if consumeErr != nil {
				return nil, nil, nil, peerDCID, 0, consumeErr
			}
			if complete {
				// Karn's rule: only seed handshake RTT when no Initial retransmission occurred.
				var rtt time.Duration
				if retransmits == 0 {
					rtt = time.Duration(m.nowNano() - hsStartNano)
				}
				return fin, c1, s1, pDCID, rtt, nil
			}
		case <-ctx.Done():
			return nil, nil, nil, peerDCID, 0, ctx.Err()
		case <-retryCh:
			retransmits++
			if len(retrySchedule) > 0 {
				if err := sendAll(); err != nil {
					return nil, nil, nil, peerDCID, 0, err
				}
				if retransmits < len(retrySchedule) {
					timer.Reset(jitteredNormalDuration(retrySchedule[retransmits]))
				} else {
					retryCh = nil
				}
				continue
			}
			if retransmits >= vquicMaxServerFlightRetransmits {
				return nil, nil, nil, peerDCID, 0, ErrVQUICPeer
			}
			if err := sendAll(); err != nil {
				return nil, nil, nil, peerDCID, 0, err
			}
			timer.Reset(jitteredNormalDuration(vquicHandshakeRetransmit))
		}
	}
	return nil, nil, nil, peerDCID, 0, ErrVQUICPeer
}

func (m *VQUICManager) recordHandshakeGroup(group uint16) {
	if m.metrics == nil {
		return
	}
	switch group {
	case veil.GroupX25519MLKEM768:
		m.metrics.IncTransportVQUICHandshakeX25519MLKEM768()
	case veil.GroupX25519:
		m.metrics.IncTransportVQUICHandshakeX25519()
	}
}

type vquicServerReply struct {
	pn               uint64
	routerInfo       []byte
	earlyPackets     [][]byte
	observedAddr     netip.AddrPort
	observedFlags    uint8
	hasObserved      bool
	hasRouterInfoAck bool
}

// confirmDial marks pending as past the point where its waiters may abandon
// it, or returns an error if the manager is closed, ctx is canceled, admission
// or reset epochs advanced, or pending was already displaced or disconnected.
// The server installs its session when ClientFinished arrives and prefers VQUIC
// from then on, so abandoning the dial after sending it would leave the server
// sending into a session this side never installed. The dial timeout,
// DisconnectPeer, ResetSessions, crossed-dial displacement, and Close still end
// it.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) confirmDial(ctx context.Context, peer foundation.Hash, pending *vquicDialAttempt, expectedAdmitGen, expectedResetGen uint64) error {
	// waitForDialAttempt, DisconnectPeer, ResetSessions, Close, and
	// takePreferredInboundDialCancelLocked remove m.dialing[peer] under m.mu
	// before invoking pending.cancel outside m.mu. Checking manager state,
	// epochs, ctx.Err, and map identity under m.mu prevents a displaced,
	// disconnected, or closing dial from sending ClientFinished or marking a
	// replacement dial as confirming.
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrVQUICSession
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.admissionGen.Load() != expectedAdmitGen {
		return ErrPeerDenied
	}
	if m.resetGen.Load() != expectedResetGen {
		return ErrVQUICSession
	}
	if pending != nil {
		if m.dialing[peer] != pending {
			return context.Canceled
		}
		pending.confirming = true
	}
	return nil
}

// unconfirmDialForRetry clears confirming before launching a full-RouterInfo
// retry after a failed ticket-based handshake attempt. When every waiter has
// already left a foreground dial, it abandons the dial instead of starting a
// second full handshake with zero waiters.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) unconfirmDialForRetry(ctx context.Context, peer foundation.Hash, pending *vquicDialAttempt, expectedAdmitGen, expectedResetGen uint64) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return err
	}
	if m.admissionGen.Load() != expectedAdmitGen {
		m.mu.Unlock()
		return ErrPeerDenied
	}
	if m.resetGen.Load() != expectedResetGen {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	if pending == nil {
		m.mu.Unlock()
		return nil
	}
	if m.dialing[peer] != pending {
		m.mu.Unlock()
		return context.Canceled
	}
	pending.confirming = false
	if !pending.background && pending.waiters == 0 {
		cancelDial := pending.cancel
		delete(m.dialing, peer)
		m.mu.Unlock()
		if cancelDial != nil {
			cancelDial(context.Canceled)
		}
		return context.Canceled
	}
	m.mu.Unlock()
	return nil
}

func (m *VQUICManager) awaitServerReply(
	ctx context.Context,
	remote netip.AddrPort,
	clientFin []byte,
	ch <-chan []byte,
	dcidLen int,
	server1RTT *dataplanevquic.PacketCipher,
) (vquicServerReply, error) {
	reply, _, err := m.awaitServerReplyGen(ctx, remote, 0, clientFin, ch, dcidLen, server1RTT, false)
	return reply, err
}

func (m *VQUICManager) awaitServerReplyGen(
	ctx context.Context,
	remote netip.AddrPort,
	socketGen uint64,
	clientFin []byte,
	ch <-chan []byte,
	dcidLen int,
	server1RTT *dataplanevquic.PacketCipher,
	allowAck bool,
) (vquicServerReply, bool, error) {
	// Discard any Short Header packets queued before ClientFinished is sent
	// (such as stale zero-CID 1-RTT retransmits from a previous session),
	// bounded to cap(ch) so a continuous packet stream cannot starve send.
drain:
	for range cap(ch) {
		select {
		case <-ch:
		default:
			break drain
		}
	}
	if err := m.writeUDPGen(remote, socketGen, clientFin); err != nil {
		return vquicServerReply{}, false, err
	}
	timer := time.NewTimer(jitteredNormalDuration(vquicHandshakeRetransmit))
	defer timer.Stop()
	selectCipher := func(bool) *dataplanevquic.PacketCipher { return server1RTT }
	retransmits := 0
	recvEvents := 0
	var decryptScratch [4096]byte
	defer clear(decryptScratch[:])
	var frames dataplanevquic.ParsedFrames
	var earlyPackets [][]byte
	for retransmits < vquicMaxServerFlightRetransmits && recvEvents < vquicMaxServerReplyRecvEvents {
		select {
		case resp := <-ch:
			recvEvents++
			var work []byte
			heapWork := false
			if len(resp) <= len(decryptScratch) {
				work = decryptScratch[:len(resp)]
				copy(work, resp)
			} else {
				work = bytes.Clone(resp)
				heapWork = true
			}
			pn, _, plain, openErr := dataplanevquic.OpenShortHeaderPacketInPlaceWithDCIDLen(work, dcidLen, server1RTT, selectCipher, 0)
			if openErr != nil {
				if heapWork {
					clear(work)
				}
				// Ignore undecryptable or malformed 1-RTT packets from the peer
				// address (stale zero-CID retransmits or spoofed UDP datagrams)
				// and keep waiting for the authenticated server reply.
				continue
			}
			// Parse zero-copy against work/decryptScratch so decrypted early
			// I2NP/garlic payloads are never copied onto the heap unwiped.
			parseErr := dataplanevquic.ParseFramesInto(plain, &frames, false)
			invalidHSReply := len(frames.ClientAuthSig) > 0 || frames.HasRouterInfoTicket ||
				(frames.HasRouterInfoAck && (!allowAck || len(frames.RouterInfos) > 0))
			if parseErr != nil || invalidHSReply {
				if heapWork {
					clear(work)
				}
				continue
			}
			if frames.HasClose {
				if heapWork {
					clear(work)
				}
				if allowAck {
					return vquicServerReply{}, true, errVQUICTicketClosed
				}
				return vquicServerReply{}, true, ErrVQUICSession
			}
			if len(frames.RouterInfos) == 0 && !(allowAck && frames.HasRouterInfoAck) {
				if heapWork {
					clear(work)
				}
				// Buffer authenticated 1-RTT data packets (e.g. migrated frames
				// reordered ahead of ServerRouterInfo) so openOutbound replays
				// them strictly before live traffic once the session installs.
				if len(earlyPackets) < vquicMaxEarlyServerPackets {
					earlyPackets = append(earlyPackets, resp)
				}
				continue
			}
			var riCopy []byte
			if len(frames.RouterInfos) > 0 {
				riCopy = bytes.Clone(frames.RouterInfos[0])
			}
			if heapWork {
				clear(work)
			}
			return vquicServerReply{
				pn:               pn,
				routerInfo:       riCopy,
				earlyPackets:     earlyPackets,
				observedAddr:     frames.ObservedAddr,
				observedFlags:    frames.ObservedAddrFlags,
				hasObserved:      frames.HasObservedAddr,
				hasRouterInfoAck: frames.HasRouterInfoAck,
			}, true, nil
		case <-ctx.Done():
			return vquicServerReply{}, true, ctx.Err()
		case <-timer.C:
			retransmits++
			if retransmits >= vquicMaxServerFlightRetransmits {
				return vquicServerReply{}, true, ErrVQUICPeer
			}
			if err := m.writeUDPGen(remote, socketGen, clientFin); err != nil {
				return vquicServerReply{}, true, err
			}
			timer.Reset(jitteredNormalDuration(vquicHandshakeRetransmit))
		}
	}
	return vquicServerReply{}, true, ErrVQUICPeer
}

func (s *vquicSession) seedHandshakeRTT(sample time.Duration) {
	if sample <= 0 || sample >= 10*time.Second {
		return
	}
	s.mu.Lock()
	s.updateRTTLocked(sample, 0)
	s.mu.Unlock()
}

func (s *vquicSession) configureZeroCID(zeroLocalCID, zeroPeerCID bool, remote netip.AddrPort) {
	s.zeroLocalCID = zeroLocalCID
	s.zeroPeerCID = zeroPeerCID
	if zeroLocalCID && remote.IsValid() {
		s.zeroCIDRemote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	}
}

func (m *VQUICManager) newSession(peer foundation.Hash, inbound bool, localCID, peerCID [dataplanevquic.ConnIDLen]byte, remote netip.AddrPort, sendCipher, recvCipher *dataplanevquic.PacketCipher, nextSendPN, initialRecvPN uint64, now time.Time) *vquicSession {
	return m.newSessionWithKeepalive(peer, inbound, localCID, peerCID, remote, sendCipher, recvCipher, nextSendPN, initialRecvPN, now, 0)
}

func (m *VQUICManager) sessionRotationThresholds() veilRotationThresholds {
	if ov := m.rotationOverride.Load(); ov != nil {
		return *ov
	}
	return defaultVeilRotationThresholds()
}

func (m *VQUICManager) newSessionWithKeepalive(peer foundation.Hash, inbound bool, localCID, peerCID [dataplanevquic.ConnIDLen]byte, remote netip.AddrPort, sendCipher, recvCipher *dataplanevquic.PacketCipher, nextSendPN, initialRecvPN uint64, now time.Time, natKeepalive time.Duration) *vquicSession {
	nowNano := m.monoNano(now)
	normRemote := remote
	if remote.IsValid() {
		normRemote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	}
	maxUnreliableBytes := vquicMaxUnreliableBytes
	maxUnreliableFrames := vquicMaxUnreliableFrames
	maxCWND := vquicMaxCWND
	maxInFlight := vquicInFlightMaxCap
	if m.highThroughput {
		maxUnreliableBytes = vquicHighThroughputMaxUnreliableBytes
		maxUnreliableFrames = vquicHighThroughputMaxUnreliableFrames
		maxCWND = vquicHighThroughputMaxCWND
		maxInFlight = vquicHighThroughputInFlightCap
	}
	sess := &vquicSession{
		peer:                   peer,
		inbound:                inbound,
		localCID:               localCID,
		peerCID:                peerCID,
		remote:                 normRemote,
		sendCipher:             sendCipher,
		recvCipher:             recvCipher,
		nextSendPN:             nextSendPN,
		keyPhaseTarget:         nextVQUICKeyPhaseTarget(),
		largestRecvPN:          initialRecvPN,
		largestRecvAtNano:      nowNano,
		lastRxNano:             nowNano,
		hasRecvPN:              true,
		ackRanges:              []dataplanevquic.ACKRange{{Start: initialRecvPN, End: initialRecvPN}},
		lastActivityNano:       nowNano,
		lastAppActivityNano:    nowNano,
		createdAtNano:          nowNano,
		thresholds:             m.sessionRotationThresholds(),
		natKeepalive:           natKeepalive,
		cwnd:                   vquicInitialCWND,
		ssthresh:               maxCWND,
		padSmallPackets:        m.padSmallPackets,
		maxUnreliableBytesVal:  maxUnreliableBytes,
		maxUnreliableFramesVal: maxUnreliableFrames,
		maxCWNDVal:             maxCWND,
		maxInFlightVal:         maxInFlight,
		shaper:                 veil.NewTrafficShaper(veil.TransportVQUIC, inbound),
		inFlight:               make([]vquicInFlightEntry, vquicInFlightInitialCap),
		reassembly:             make(map[uint32]*vquicReassemblyEntry),
	}
	sess.mu.Lock()
	effKeepalive := sess.effectiveKeepaliveLocked(m.keepalive)
	if effKeepalive > 0 {
		sess.nextKeepaliveNano = nowNano + int64(sess.keepaliveJitter.Next(effKeepalive))
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, effKeepalive)
	sess.mu.Unlock()
	return sess
}

// +checklocksexclude:m.mu
func (m *VQUICManager) installSession(ctx context.Context, sess *vquicSession) bool {
	installed, scheduleTX, _ := m.installSessionDeferredTX(ctx, sess, m.admissionGen.Load(), m.resetGen.Load())
	if installed && scheduleTX {
		m.scheduleSessionTX(sess)
	}
	return installed
}

// installOutboundSession atomically installs an outbound session, detaches its
// handshake tracker, transfers early 1-RTT packets from awaitServerReply and
// tracker.replyCh into sess.earlyInbound ahead of live traffic, and wakes the
// endpoint auth worker when early packets are present.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) installOutboundSession(
	ctx context.Context,
	sess *vquicSession,
	tracker *vquicOutboundHandshake,
	zeroSCID bool,
	localSCID [dataplanevquic.ConnIDLen]byte,
	remoteAddr netip.AddrPort,
	earlyPackets [][]byte,
	expectedAdmissionGen uint64,
	expectedResetGen uint64,
) (installed bool, replaced bool) {
	if len(earlyPackets) > 0 {
		sess.mu.Lock()
		sess.earlyInbound = append(sess.earlyInbound, earlyPackets...)
		sess.hasEarlyInbound.Store(true)
		sess.nextWorkNano.Store(0)
		sess.mu.Unlock()
	}
	var scheduleTX bool
	installed, scheduleTX, replaced = m.installSessionCore(ctx, sess, tracker, zeroSCID, localSCID, remoteAddr, expectedAdmissionGen, expectedResetGen)
	if !installed {
		return false, false
	}
	if scheduleTX {
		m.scheduleSessionTX(sess)
	}
	if sess.hasEarlyInbound.Load() {
		m.enqueueEarlyInboundWake(sess, remoteAddr)
	}
	return true, replaced
}

// installSessionDeferredTX installs sess and returns whether migrated TX frames
// must be scheduled on egressLoop by the caller (allowing inbound handshake
// completion to emit replyPkt before flushing migrated 1-RTT data).
//
// +checklocksexclude:m.mu
func (m *VQUICManager) installSessionDeferredTX(ctx context.Context, sess *vquicSession, expectedAdmissionGen, expectedResetGen uint64) (installed bool, scheduleTX bool, replaced bool) {
	return m.installSessionCore(ctx, sess, nil, false, [dataplanevquic.ConnIDLen]byte{}, netip.AddrPort{}, expectedAdmissionGen, expectedResetGen)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) installSessionCore(
	ctx context.Context,
	sess *vquicSession,
	tracker *vquicOutboundHandshake,
	zeroSCID bool,
	localSCID [dataplanevquic.ConnIDLen]byte,
	remoteAddr netip.AddrPort,
	expectedAdmissionGen uint64,
	expectedResetGen uint64,
) (bool, bool, bool) {
	sess.mu.Lock()
	sessRemote := sess.remote
	sess.mu.Unlock()

	m.mu.Lock()
	inactive := m.closed || m.ctx == nil || m.ctx.Err() != nil || ctx.Err() != nil
	staleGen := m.admissionGen.Load() != expectedAdmissionGen || m.resetGen.Load() != expectedResetGen
	if inactive || staleGen {
		m.mu.Unlock()
		return false, false, false
	}
	registerRoute := func(s *vquicSession) {
		if s.zeroLocalCID {
			m.sessionsByRemote[s.zeroCIDKey()] = s
		} else {
			m.sessionsByCID[s.localCID] = s
		}
	}
	displaced := m.sessionsByPeer[sess.peer]
	if displaced == nil {
		if len(m.sessionsByPeer) >= m.maxSessions {
			m.mu.Unlock()
			return false, false, false
		}
		m.sessionsByPeer[sess.peer] = sess
		registerRoute(sess)
		// Publish sessionMaps BEFORE decrementing outboundPendingCount so
		// lock-free handleShortHeader readers loading count-before-snap never
		// miss a freshly installed session.
		m.publishSessionMapsLocked()
		m.detachAndDrainOutboundTrackerLocked(sess, tracker, zeroSCID, localSCID, remoteAddr)
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
		if m.metrics != nil {
			m.metrics.SetTransportVQUICSessions(uint64(len(m.sessionsByPeer)))
			m.metrics.IncTransportConnections()
			m.recordHandshakeGroup(sess.negotiatedGroup)
		}
		cancelDial := m.takePreferredInboundDialCancelLocked(sess.peer, sess.inbound)
		m.mu.Unlock()
		if cancelDial != nil {
			cancelDial(context.Canceled)
		}
		return true, false, false
	}
	const crossedDialGrace = int64(3 * time.Second)
	nowNano := m.nowNanoLocked()
	var prioScratch [8]vquicPendingFrame
	var bulkScratch [16]vquicPendingFrame
	var migratedPrio, migratedBulk []vquicPendingFrame
	var migratedNextMsgID uint32

	sameZeroRoute := displaced.zeroLocalCID && sess.zeroLocalCID && displaced.zeroCIDKey() == sess.zeroCIDKey()
	sameCIDRoute := !displaced.zeroLocalCID && !sess.zeroLocalCID && displaced.localCID == sess.localCID

	displaced.mu.Lock()
	// Enforce the simultaneous crossed-dial tie-breaker only for freshly
	// established sessions on the same remote endpoint so NAT WAN rebinds
	// within crossedDialGrace still supersede dead 5-tuples immediately.
	// When replacement proceeds for a fresh opposite-direction session,
	// migrate un-ACKed/queued I2NP frames even across NAT port translation.
	freshOpposite := displaced.inbound != sess.inbound && !displaced.closed && nowNano-displaced.createdAtNano < crossedDialGrace
	tieBreakReject := freshOpposite && displaced.remote == sessRemote && displaced.inbound == preferInboundSession(m.bindings.LocalInfo, sess.peer)
	if tieBreakReject {
		displaced.mu.Unlock()
		m.mu.Unlock()
		return false, false, false
	}
	drainDisplaced := !freshOpposite && !displaced.closed &&
		displaced.sendCipher != nil && displaced.recvCipher != nil &&
		nowNano-displaced.lastActivityNano < int64(30*time.Second) &&
		!sameZeroRoute && !sameCIDRoute
	if freshOpposite {
		migratedPrio, migratedBulk, migratedNextMsgID = extractCrossedDialI2NPFramesLocked(displaced, prioScratch[:0], bulkScratch[:0])
	}
	if drainDisplaced {
		overlap := veilRandDurationRange(&m.drainRNG, vquicDrainOverlapMin, vquicDrainOverlapMax)
		displaced.draining = true
		displaced.minDrainNano = nowNano + int64(time.Second)
		displaced.drainDeadlineNano = nowNano + int64(overlap)
		displaced.notifySpaceLocked()
		displaced.recomputeNextWorkNanoLocked(m.idleTimeout, displaced.effectiveKeepaliveLocked(m.keepalive))
	} else {
		// Close displaced atomically inside the same displaced.mu critical section
		// right after extraction so racing sendI2NP callers observe closed == true
		// and return ErrSessionUnavailable instead of silently enqueueing into a
		// doomed session, and egressLoop cannot transmit extracted frames twice.
		displaced.closeLocked()
	}
	displaced.mu.Unlock()

	scheduleTX := false
	if len(migratedPrio) > 0 || len(migratedBulk) > 0 {
		sess.mu.Lock()
		scheduleTX = m.installMigratedFramesLocked(sess, migratedPrio, migratedBulk, migratedNextMsgID, nowNano)
		sess.mu.Unlock()
	}
	var priorDraining *vquicSession
	if drainDisplaced {
		if prev := m.drainingByPeer[sess.peer]; prev != nil && prev != displaced {
			priorDraining = prev
			delete(m.drainingByPeer, sess.peer)
			if prev.zeroLocalCID {
				if m.sessionsByRemote[prev.zeroCIDKey()] == prev {
					delete(m.sessionsByRemote, prev.zeroCIDKey())
				}
			} else {
				if m.sessionsByCID[prev.localCID] == prev {
					delete(m.sessionsByCID, prev.localCID)
				}
			}
		}
		m.drainingByPeer[sess.peer] = displaced
		m.drainingCount.Store(int32(len(m.drainingByPeer)))
	} else {
		if displaced.zeroLocalCID {
			if m.sessionsByRemote[displaced.zeroCIDKey()] == displaced {
				delete(m.sessionsByRemote, displaced.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[displaced.localCID] == displaced {
				delete(m.sessionsByCID, displaced.localCID)
			}
		}
	}
	m.sessionsByPeer[sess.peer] = sess
	registerRoute(sess)
	m.publishSessionMapsLocked()
	m.detachAndDrainOutboundTrackerLocked(sess, tracker, zeroSCID, localSCID, remoteAddr)
	m.activeSessions.Store(int32(len(m.sessionsByPeer)))
	if m.metrics != nil {
		m.metrics.SetTransportVQUICSessions(uint64(len(m.sessionsByPeer)))
		m.recordHandshakeGroup(sess.negotiatedGroup)
	}
	cancelDial := m.takePreferredInboundDialCancelLocked(sess.peer, sess.inbound)
	retirePriorGen := false
	if priorDraining != nil {
		retirePriorGen = m.prepareRetireSessionGenLocked(priorDraining)
	}
	retireDisplacedGen := false
	if !drainDisplaced && !sameZeroRoute && !sameCIDRoute {
		retireDisplacedGen = m.prepareRetireSessionGenLocked(displaced)
	}
	m.mu.Unlock()
	if cancelDial != nil {
		cancelDial(context.Canceled)
	}
	if priorDraining != nil {
		priorDraining.close()
		m.releaseSessionRoute(priorDraining, retirePriorGen)
	}
	if !drainDisplaced && !sameZeroRoute && !sameCIDRoute {
		m.releaseSessionRoute(displaced, retireDisplacedGen)
	}
	return true, scheduleTX, true
}

// +checklocks:m.mu
func (m *VQUICManager) takePreferredInboundDialCancelLocked(peer foundation.Hash, inbound bool) context.CancelCauseFunc {
	if !inbound || !preferInboundSession(m.bindings.LocalInfo, peer) {
		return nil
	}
	pending := m.dialing[peer]
	if pending == nil {
		return nil
	}
	delete(m.dialing, peer)
	return pending.cancel
}

func (m *VQUICManager) lookupOutboundHandshake(hasDCID bool, dcidArr [dataplanevquic.ConnIDLen]byte, dcidLen int, remote netip.AddrPort, socketGen uint64) *vquicOutboundHandshake {
	if hasDCID {
		m.mu.RLock()
		outbound := m.outboundBySCID[dcidArr]
		m.mu.RUnlock()
		return outbound
	}
	if dcidLen == 0 && remote.IsValid() {
		normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		key := vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}
		m.mu.RLock()
		outbound := m.outboundByRemote[key]
		m.mu.RUnlock()
		return outbound
	}
	return nil
}

func (m *VQUICManager) handleInboundInitial(pkt []byte, remote netip.AddrPort) {
	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		return
	}
	_, localRI, err := m.localRouterInfoBytes(bindings.LocalInfo)
	if err != nil {
		return
	}
	now := bindings.Clock.Now()
	asmRes := m.initialAssembler.Push(remote, pkt, now)
	switch asmRes.Status {
	case dataplanevquic.InitialAssemblyPending:
		return
	case dataplanevquic.InitialAssemblyFallback:
		for _, raw := range asmRes.RawPackets {
			m.forwardFallback(remote, asmRes.Parsed.SNI, raw)
		}
		return
	}
	normRemote := normalizeVQUICRemote(remote)
	chHash := sha256.Sum256(asmRes.ClientHello)
	m.mu.RLock()
	activeTotal, _, hostActive := m.inboundPendingCountsLocked(normRemote.Addr())
	atPendingLimit := activeTotal >= m.maxPending || hostActive >= defaultMaxInboundPendingPerHost
	m.mu.RUnlock()
	if atPendingLimit {
		// Shed excess new handshakes before touching ReplayRing so legitimate retries
		// are not poisoned into ErrReplayDetected -> fallback leak; still service
		// retransmits matching an already-admitted pending/completed (remote, chHash).
		m.tryHandleMatchedPendingReplay(remote, normRemote, chHash)
		return
	}
	state, serverFlight, sni, err := dataplanevquic.AcceptClientInitialClientHello(
		asmRes.DCID[:],
		asmRes.SCID[:asmRes.SCIDLen],
		asmRes.ClientHello,
		asmRes.Parsed,
		dataplanevquic.ServerConfig{
			StaticPrivate:   m.staticPrivate[:],
			NetworkID:       m.networkID,
			ShortID:         m.shortID,
			AuthDomain:      m.authDomain,
			HasAuthDomain:   m.hasAuthDomain,
			PreferChaCha20:  m.preferChaCha20,
			SNIPolicy:       m.sniPolicy,
			LocalRouterInfo: localRI,
			LocalRouterHash: bindings.LocalInfo.Hash(),
			Replay:          m.replay,
			OriginProfile:   m.originProfile.Load().rawCache(),
			Clock:           bindings.Clock.Now,
			PadSmallPackets: m.padSmallPackets,
		},
	)
	if err != nil {
		if errors.Is(err, veil.ErrReplayDetected) {
			m.handleInboundInitialReplay(remote, normRemote, sni, chHash, asmRes)
			return
		}
		if errors.Is(err, dataplanevquic.ErrFallbackProbe) {
			for _, raw := range asmRes.RawPackets {
				m.forwardFallback(remote, sni, raw)
			}
		}
		return
	}
	nowNano := m.monoNano(bindings.Clock.Now())
	m.mu.Lock()
	activeTotal, _, hostActive = m.inboundPendingCountsLocked(normRemote.Addr())
	if m.closed || activeTotal >= m.maxPending || hostActive >= defaultMaxInboundPendingPerHost {
		m.mu.Unlock()
		state.Wipe()
		state.Client1RTT.Wipe()
		state.Server1RTT.Wipe()
		return
	}
	m.inboundBySCID[state.ServerSCID] = &vquicInboundPending{
		state:           state,
		serverFlight:    serverFlight,
		remote:          normRemote,
		clientHelloHash: chHash,
		createdAtNano:   nowNano,
		expiresAtNano:   nowNano + int64(vquicPendingInboundTTL),
	}
	m.inboundPendingCount.Store(int32(len(m.inboundBySCID)))
	m.cancelPendingPinholeLocked(normRemote)
	m.mu.Unlock()
	for _, dg := range serverFlight {
		_ = m.writeUDP(remote, dg)
	}
}

func (m *VQUICManager) tryHandleMatchedPendingReplay(remote, normRemote netip.AddrPort, chHash [32]byte) bool {
	nowNano := m.nowNano()
	var retransmitFlight [][]byte
	matched := false
	m.mu.Lock()
	for _, pending := range m.inboundBySCID {
		if pending.remote != normRemote || pending.clientHelloHash != chHash || nowNano > pending.expiresAtNano {
			continue
		}
		matched = true
		if len(pending.completedReply) == 0 && pending.retransmitCount < vquicMaxServerFlightRetransmits && len(pending.serverFlight) > 0 {
			pending.retransmitCount++
			retransmitFlight = pending.serverFlight
		}
		break
	}
	m.mu.Unlock()
	for _, dg := range retransmitFlight {
		_ = m.writeUDP(remote, dg)
	}
	return matched
}

func (m *VQUICManager) handleInboundInitialReplay(remote, normRemote netip.AddrPort, sni string, chHash [32]byte, asmRes dataplanevquic.InitialAssemblyResult) {
	if m.tryHandleMatchedPendingReplay(remote, normRemote, chHash) {
		return
	}
	// Unmatched replay (different source IP or expired handshake): preserve active-probing indistinguishability.
	for _, raw := range asmRes.RawPackets {
		m.forwardFallback(remote, sni, raw)
	}
}

func (m *VQUICManager) handleInboundFinished(serverSCID [dataplanevquic.ConnIDLen]byte, pkt []byte, remote netip.AddrPort) bool {
	normRemote := normalizeVQUICRemote(remote)
	nowNano := m.nowNano()
	m.mu.Lock()
	pending := m.inboundBySCID[serverSCID]
	if pending == nil {
		m.mu.Unlock()
		return false
	}
	if len(pending.completedReply) != 0 {
		var reply []byte
		if pending.remote == normRemote &&
			nowNano <= pending.expiresAtNano &&
			pending.retransmitCount < vquicMaxServerFlightRetransmits &&
			sha256.Sum256(pkt) == pending.completedClientFinHash {
			pending.retransmitCount++
			reply = pending.completedReply
		}
		m.mu.Unlock()
		if len(reply) != 0 {
			_ = m.writeUDP(remote, reply)
		}
		return true
	}
	state := pending.state
	pendingCreatedAtNano := pending.createdAtNano
	pendingRemote := pending.remote
	pendingCHHash := pending.clientHelloHash
	delete(m.inboundBySCID, serverSCID)
	m.inboundPendingCount.Store(int32(len(m.inboundBySCID)))
	m.mu.Unlock()

	bindings := m.currentBindings()
	if bindings.LocalInfo == nil {
		state.Wipe()
		state.Client1RTT.Wipe()
		state.Server1RTT.Wipe()
		m.unregisterCID(serverSCID)
		return true
	}
	expectedResetGen := m.resetGen.Load()
	localInfo, localRI, riErr := m.localRouterInfoBytes(bindings.LocalInfo)
	if riErr == nil {
		m.localRIHashes.Observe(localInfo)
	}
	localHash := bindings.LocalInfo.Hash()
	if riErr == nil {
		localHash = localInfo.Hash()
	}
	ticketAAD := veil.BuildRICacheTicketAAD(veil.RICacheTicketAADParams{
		ServerRouterHash:   localHash,
		ServerStaticPublic: m.staticPublic,
		AuthDomain:         m.authDomain,
		ShortID:            m.shortID,
		NetworkID:          m.networkID,
		Transport:          veil.TransportVQUIC,
		HasAuthDomain:      m.hasAuthDomain,
	})
	var (
		verifiedPeer foundation.NetworkDatabaseRouterInfo
		rawClientRI  []byte
		usedTicket   bool
		ticketRes    veilTicketVerifyResult
	)
	verifyClientAuth := func(riBytes, preimage, sig []byte) error {
		peerInfo, verifyErr := verifyVeilClientAuth(riBytes, preimage, sig, localHash, m.networkID)
		if verifyErr != nil {
			return verifyErr
		}
		verifiedPeer = peerInfo
		rawClientRI = append([]byte(nil), riBytes...)
		return nil
	}
	verifyClientTicket := func(
		expectedServerRIHash [32]byte,
		ticketBytes, clientSig []byte,
		buildPreimage func(clientRISHA256 [32]byte) ([veil.ClientAuthPreimageSize]byte, error),
	) (bool, error) {
		var admitCtx context.Context
		if rt := m.runtimeState.Load(); rt != nil {
			admitCtx = rt.ctx
		} else {
			m.mu.RLock()
			admitCtx = m.ctx
			m.mu.RUnlock()
		}
		res, vErr := verifyVeilClientTicket(
			admitCtx,
			m.ticketIssuer,
			m.serverRICache,
			&m.localRIHashes,
			ticketAAD,
			expectedServerRIHash,
			ticketBytes,
			clientSig,
			buildPreimage,
			localHash,
			m.networkID,
			m.admissionGen.Load(),
			m.currentPeerAdmission(),
			m.reporter,
			ingress.BoundaryVQUICPacket,
			PeerTransportVQUIC,
			net.UDPAddrFromAddrPort(remote),
			bindings.Clock.Now(),
		)
		if vErr != nil {
			return false, vErr
		}
		usedTicket = true
		ticketRes = res
		verifiedPeer = res.peerInfo
		return res.sendAck, nil
	}

	replyPkt, _, err := state.ProcessClientFinishedWithRemote(pkt, normRemote, !m.outboundOnly && !m.disablePeerTestHelper, verifyClientAuth, verifyClientTicket)
	defer clear(rawClientRI)
	if err != nil {
		if errors.Is(err, errRICacheMiss) {
			var closeBuf [2]byte
			closePayload := dataplanevquic.AppendCloseFrame(closeBuf[:0])
			closePkt, closeErr := dataplanevquic.BuildShortHeaderPacketSliceTo(nil, state.ClientSCID[:state.ClientSCIDLen], 0, 2, false, closePayload, state.Server1RTT)
			state.Wipe()
			state.Client1RTT.Wipe()
			state.Server1RTT.Wipe()
			if closeErr != nil {
				m.unregisterCID(serverSCID)
				return true
			}
			var evictedSCID [dataplanevquic.ConnIDLen]byte
			var needUnregister bool
			m.mu.Lock()
			if !m.closed {
				_, completedTotal, _ := m.inboundPendingCountsLocked(netip.Addr{})
				if completedTotal >= m.maxPending {
					evictedSCID, needUnregister = m.evictOldestCompletedInboundLocked()
				}
				m.inboundBySCID[serverSCID] = &vquicInboundPending{
					state:                  &dataplanevquic.ServerHandshakeState{},
					remote:                 pendingRemote,
					clientHelloHash:        pendingCHHash,
					completedClientFinHash: sha256.Sum256(pkt),
					expiresAtNano:          m.nowNanoLocked() + int64(5*time.Second),
					completedReply:         closePkt,
					sessionInstalled:       false,
				}
				m.inboundPendingCount.Store(int32(len(m.inboundBySCID)))
			} else {
				needUnregister = true
				evictedSCID = serverSCID
			}
			m.mu.Unlock()
			if needUnregister {
				m.unregisterCID(evictedSCID)
			}
			_ = m.writeUDP(remote, closePkt)
			return true
		}
		if errors.Is(err, ErrPeerDenied) {
			if m.logger != nil {
				m.logger.Warn("transport session denied", "transport", "VQUIC", "remote", remote, "direction", "inbound", "error", err)
			}
			state.Wipe()
			state.Client1RTT.Wipe()
			state.Server1RTT.Wipe()
			m.unregisterCID(serverSCID)
			return true
		}
		if errors.Is(err, veil.ErrClientAuth) {
			if m.metrics != nil {
				m.metrics.IncTransportHandshakeFailures()
			}
			if m.logger != nil {
				m.logger.Warn("vquic inbound client proof-of-possession failed", "remote", remote, "error", err)
			}
			state.Wipe()
			state.Client1RTT.Wipe()
			state.Server1RTT.Wipe()
			m.unregisterCID(serverSCID)
			return true
		}
		// Unauthenticated or corrupted Handshake packet carrying cleartext ServerSCID:
		// restore pending handshake + cached serverFlight if still valid so an off-path
		// or on-path spoofed packet cannot kill the handshake or force fallback leakage.
		retryNowNano := m.nowNano()
		m.mu.Lock()
		activeTotal, _, _ := m.inboundPendingCountsLocked(netip.Addr{})
		canRestore := !m.closed && retryNowNano <= pending.expiresAtNano && activeTotal < m.maxPending
		restored := canRestore && m.inboundBySCID[serverSCID] == nil
		if restored {
			m.inboundBySCID[serverSCID] = pending
			m.inboundPendingCount.Store(int32(len(m.inboundBySCID)))
		}
		m.mu.Unlock()
		if !restored {
			state.Wipe()
			state.Client1RTT.Wipe()
			state.Server1RTT.Wipe()
			m.unregisterCID(serverSCID)
		}
		return true
	}
	negotiatedGroup := state.NegotiatedGroup
	clientSupportsNAT := state.ClientSupportsNATControl
	clientSupportsHelper := state.ClientSupportsPeerTestHelper
	clientSupportsDatagram := state.DatagramNegotiated
	clientSupportsRICache := state.ClientSupportsRICache
	state.Wipe()

	peerInfo := verifiedPeer
	now := bindings.Clock.Now()
	var admitGen uint64
	if usedTicket {
		admitGen = ticketRes.claims.AdmissionGen
		if m.peers == nil || m.peers.AdmitRouterInfo(peerInfo, uint64(now.UnixMilli())) != nil {
			state.Client1RTT.Wipe()
			state.Server1RTT.Wipe()
			m.unregisterCID(serverSCID)
			return true
		}
	} else {
		var admitted bool
		admitGen, admitted = m.admitInboundPeer(peerInfo, uint64(now.UnixMilli()), net.UDPAddrFromAddrPort(remote))
		if !admitted {
			state.Client1RTT.Wipe()
			state.Server1RTT.Wipe()
			m.unregisterCID(serverSCID)
			return true
		}
	}

	var natKeepalive time.Duration
	if !HasPublishedVQUICAddress(peerInfo) {
		natKeepalive = vquicNATKeepaliveInterval
	}
	sess := m.newSessionWithKeepalive(peerInfo.Hash(), true, state.ServerSCID, state.ClientSCID, remote, state.Server1RTT, state.Client1RTT, 1, 0, now, natKeepalive)
	sess.negotiatedGroup = negotiatedGroup
	sess.admitGen = admitGen
	sess.resetGen = expectedResetGen
	sess.peerSupportsNATControl = clientSupportsNAT
	sess.peerSupportsPeerTestHelper = clientSupportsHelper
	sess.datagramCapable = clientSupportsDatagram
	sess.configureZeroCID(false, state.ClientSCIDLen == 0, remote)
	if pendingCreatedAtNano > 0 {
		sess.seedHandshakeRTT(time.Duration(m.monoNano(now) - pendingCreatedAtNano))
	}
	installed, scheduleTX, replaced := m.installSessionDeferredTX(context.Background(), sess, admitGen, expectedResetGen)
	if !installed {
		sess.close()
		m.unregisterCID(serverSCID)
		return true
	}
	var evictedSCID [dataplanevquic.ConnIDLen]byte
	var needUnregister bool
	m.mu.Lock()
	inPeer := m.sessionsByPeer[peerInfo.Hash()] == sess
	inDrain := m.drainingByPeer[peerInfo.Hash()] == sess
	stillPresent := inPeer || inDrain
	staleSession := m.closed || m.admissionGen.Load() != admitGen || m.resetGen.Load() != expectedResetGen || !stillPresent
	if staleSession {
		m.mu.Unlock()
		if stillPresent {
			m.removeSession(sess)
		}
		return true
	}
	if !usedTicket && m.serverRICache != nil && len(rawClientRI) > 0 {
		m.serverRICache.Put(peerInfo.Hash(), sha256.Sum256(rawClientRI), rawClientRI, int64(peerInfo.Published/1000), now)
	}
	_, completedTotal, _ := m.inboundPendingCountsLocked(netip.Addr{})
	if completedTotal >= m.maxPending {
		evictedSCID, needUnregister = m.evictOldestCompletedInboundLocked()
	}
	m.inboundBySCID[serverSCID] = &vquicInboundPending{
		state:                  &dataplanevquic.ServerHandshakeState{},
		remote:                 pendingRemote,
		peer:                   peerInfo.Hash(),
		clientHelloHash:        pendingCHHash,
		completedClientFinHash: sha256.Sum256(pkt),
		expiresAtNano:          m.monoNano(now) + int64(5*time.Second),
		completedReply:         replyPkt,
		sessionInstalled:       true,
	}
	m.inboundPendingCount.Store(int32(len(m.inboundBySCID)))
	m.mu.Unlock()
	if needUnregister {
		m.unregisterCID(evictedSCID)
	}
	_ = m.writeUDP(remote, replyPkt)
	if usedTicket && ticketRes.matchedPrevSrvRI && len(localRI) > 0 {
		riFrame := dataplanevquic.AppendRouterInfoFrame(nil, localRI)
		m.enqueuePriorityFrame(sess, riFrame)
		clear(riFrame)
	}
	m.maybeIssueVQUICNewTicket(sess, clientSupportsRICache, peerInfo, rawClientRI, usedTicket, ticketRes, ticketAAD, admitGen, now)
	if scheduleTX {
		m.scheduleSessionTX(sess)
	}
	if !replaced {
		m.notifySessionEstablished(peerInfo.Hash(), true)
	}
	if m.logger != nil {
		m.logger.Info("authenticated vquic session established", "transport", "VQUIC", "peer", routerHashDiagnostic(peerInfo.Hash()), "direction", "inbound", "group", veil.KeyShareGroupName(negotiatedGroup))
	}
	return true
}

func (m *VQUICManager) maybeIssueVQUICNewTicket(
	sess *vquicSession,
	clientSupportsRICache bool,
	peerInfo foundation.NetworkDatabaseRouterInfo,
	rawClientRI []byte,
	usedTicket bool,
	ticketRes veilTicketVerifyResult,
	aad [veil.RICacheTicketAADSize]byte,
	admitGen uint64,
	now time.Time,
) {
	ticket, ok := issueVeilNewRICacheTicket(
		m.ticketIssuer,
		clientSupportsRICache,
		peerInfo,
		rawClientRI,
		usedTicket,
		ticketRes,
		aad,
		admitGen,
		now,
	)
	if !ok {
		return
	}
	frame := dataplanevquic.AppendNewRICacheTicketFrame(nil, ticket[:])
	clear(ticket[:])
	m.enqueuePriorityFrame(sess, frame)
	clear(frame)
}

func (m *VQUICManager) storeReceivedRICacheTicket(sess *vquicSession, rawTicket []byte) {
	defer clear(rawTicket)
	if m.clientTicketCache == nil || len(rawTicket) != veil.RICacheTicketSize || sess.sentClientRISHA256 == ([32]byte{}) {
		return
	}
	var ticket [veil.RICacheTicketSize]byte
	copy(ticket[:], rawTicket)
	defer clear(ticket[:])
	now := m.now()
	m.mu.RLock()
	valid := !m.closed &&
		m.sessionsByPeer[sess.peer] == sess &&
		m.admissionGen.Load() == sess.admitGen &&
		m.resetGen.Load() == sess.resetGen
	if valid {
		m.clientTicketCache.Put(sess.peer, veil.ClientRICacheEntry{
			Ticket:                 ticket,
			ClientRISHA256:         sess.sentClientRISHA256,
			ClientRIIdentityDigest: sess.sentClientRIIdentityDigest,
			ClientRIPublishedUnix:  sess.sentClientRIPublishedUnix,
			ServerStaticPublic:     sess.serverStaticPub,
		}, now)
	}
	m.mu.RUnlock()
}

func (m *VQUICManager) sweepExpiredInbound(nowNano int64) {
	if m.inboundPendingCount.Load() == 0 {
		return
	}
	var expiredCIDs [][dataplanevquic.ConnIDLen]byte
	m.mu.Lock()
	for scid, pending := range m.inboundBySCID {
		if pending == nil {
			delete(m.inboundBySCID, scid)
			continue
		}
		if nowNano <= pending.expiresAtNano {
			continue
		}
		if pending.state != nil {
			pending.state.Wipe()
		}
		if len(pending.completedReply) == 0 || !pending.sessionInstalled {
			if len(pending.completedReply) == 0 {
				wipePendingHandshakeKeys(pending.state)
			}
			expiredCIDs = append(expiredCIDs, scid)
		}
		delete(m.inboundBySCID, scid)
	}
	m.inboundPendingCount.Store(int32(len(m.inboundBySCID)))
	m.mu.Unlock()
	for _, scid := range expiredCIDs {
		m.unregisterCID(scid)
	}
}

func wipePendingHandshakeKeys(state *dataplanevquic.ServerHandshakeState) {
	if state == nil {
		return
	}
	if state.Client1RTT != nil {
		state.Client1RTT.Wipe()
	}
	if state.Server1RTT != nil {
		state.Server1RTT.Wipe()
	}
}

// +checklocksread:m.mu
func (m *VQUICManager) inboundPendingCountsLocked(addr netip.Addr) (activeTotal, completedTotal, hostActive int) {
	key, limited := inboundHostPrefixFromAddr(addr)
	for _, pending := range m.inboundBySCID {
		if pending == nil {
			continue
		}
		if len(pending.completedReply) != 0 {
			completedTotal++
			continue
		}
		activeTotal++
		if limited {
			if pKey, ok := inboundHostPrefixFromAddr(pending.remote.Addr()); ok && pKey == key {
				hostActive++
			}
		}
	}
	return activeTotal, completedTotal, hostActive
}

// +checklocks:m.mu
func (m *VQUICManager) evictOldestCompletedInboundLocked() (evictedSCID [dataplanevquic.ConnIDLen]byte, needUnregister bool) {
	var oldestExpires int64
	found := false
	for scid, pending := range m.inboundBySCID {
		if pending == nil || len(pending.completedReply) == 0 {
			continue
		}
		earlier := !found || pending.expiresAtNano < oldestExpires
		tieBreak := found && pending.expiresAtNano == oldestExpires && bytes.Compare(scid[:], evictedSCID[:]) < 0
		if earlier || tieBreak {
			evictedSCID = scid
			oldestExpires = pending.expiresAtNano
			needUnregister = !pending.sessionInstalled
			found = true
		}
	}
	if found {
		delete(m.inboundBySCID, evictedSCID)
	}
	return evictedSCID, found && needUnregister
}

func (m *VQUICManager) admitInboundPeer(peer foundation.NetworkDatabaseRouterInfo, nowMillis uint64, remote net.Addr) (uint64, bool) {
	admitGen := m.admissionGen.Load()
	if m.peers == nil || !routerInfoMatchesNetwork(peer, m.networkID) {
		return admitGen, false
	}
	var ctx context.Context
	if rt := m.runtimeState.Load(); rt != nil {
		ctx = rt.ctx
	} else {
		m.mu.RLock()
		ctx = m.ctx
		m.mu.RUnlock()
	}
	request := PeerAdmission{Peer: peer.Hash(), RouterInfo: peer, Transport: PeerTransportVQUIC, Inbound: true, RemoteAddr: remote}
	if admitErr := runPeerAdmission(ctx, m.currentPeerAdmission(), m.reporter, ingress.BoundaryVQUICPacket, request); admitErr != nil {
		if m.logger != nil {
			m.logger.Warn("transport session denied", "transport", "VQUIC", "peer", routerHashDiagnostic(peer.Hash()), "direction", "inbound", "error", admitErr)
		}
		return admitGen, false
	}
	return admitGen, m.peers.AdmitRouterInfo(peer, nowMillis) == nil
}

func (m *VQUICManager) localRouterInfoBytes(local TransportLocalInfo) (foundation.NetworkDatabaseRouterInfo, []byte, error) {
	if local == nil {
		return foundation.NetworkDatabaseRouterInfo{}, nil, ErrVQUICManagerConfig
	}
	info := local.Snapshot()
	if len(info.Bytes()) == 0 || !routerInfoMatchesNetwork(info, m.networkID) {
		return foundation.NetworkDatabaseRouterInfo{}, nil, ErrVQUICManagerConfig
	}
	valid, err := info.Verify()
	if err != nil || !valid {
		return foundation.NetworkDatabaseRouterInfo{}, nil, ErrVQUICManagerConfig
	}
	return info, append([]byte(nil), info.Bytes()...), nil
}
