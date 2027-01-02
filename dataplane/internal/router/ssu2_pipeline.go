package router

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/pool"
)

type ssu2ReceiveBatch struct {
	batch     *dataplanessu2.Batch
	remaining atomic.Int32
	addresses [ssu2ReceiveBatchSize]netip.AddrPort
}

type ssu2PacketAddr struct{ value netip.AddrPort }

func (a ssu2PacketAddr) Network() string { return "udp" }

func (a ssu2PacketAddr) String() string { return a.value.String() }

func (a ssu2PacketAddr) AddrPort() netip.AddrPort { return a.value }

type ssu2ReceiveJob struct {
	batch   *ssu2ReceiveBatch
	lease   *pool.Lease
	session *ssu2TransportSession
	remote  netip.AddrPort
	destID  uint64
	length  uint16
	index   uint8
}

const (
	ssu2DispatchInlineEntries = 16
	ssu2DispatchMaxEntries    = ssu2ReceiveBatchSize * 8
)

// ssu2DispatchEntry is a 24-byte pointer-free descriptor for one I2NP message
// inside an ssu2DispatchBatch. When ownedIdx < 0, the payload is
// batch.arena[off : off+length]; otherwise it is batch.owned[ownedIdx].
type ssu2DispatchEntry struct {
	header   foundation.I2NPHeader
	off      uint16
	length   uint16
	ownedIdx int16
}

// ssu2DispatchBatch is leased to one authenticated receive packet (always one
// peer). Borrowed I2NP payload views are copied into arena at append time so
// the batch is self-owned and receive workers never wait on delivery.
type ssu2DispatchBatch struct {
	done      chan error
	overflow  []ssu2DispatchEntry
	owned     [][]byte
	peer      foundation.Hash
	inline    [ssu2DispatchInlineEntries]ssu2DispatchEntry
	arena     [dataplanessu2.MaxIPv4PacketLen]byte
	arenaUsed uint16
	count     uint16
}

func (batch *ssu2DispatchBatch) messageAt(index int) foundation.I2NPMessage {
	var entry ssu2DispatchEntry
	if index < len(batch.inline) {
		entry = batch.inline[index]
	} else {
		entry = batch.overflow[index-len(batch.inline)]
	}
	var payload []byte
	if entry.ownedIdx >= 0 {
		payload = batch.owned[entry.ownedIdx]
	} else if entry.length > 0 {
		payload = batch.arena[entry.off : entry.off+entry.length]
	}
	return foundation.I2NPMessage{
		Header:  entry.header,
		Payload: payload,
	}
}

var directDispatchBatchPool = sync.Pool{
	New: func() any {
		return &ssu2DispatchBatch{done: make(chan error, 1)}
	},
}

// reportDone records the dispatch result for synchronous test seams. The
// receive path no longer waits on done, so the send must never park the
// dispatch worker on a recycled batch whose buffer still holds a prior result.
func (batch *ssu2DispatchBatch) reportDone(err error) {
	select {
	case batch.done <- err:
	default:
	}
}

// drainDone discards a stale result so a pooled batch starts with an empty
// completion buffer.
func (batch *ssu2DispatchBatch) drainDone() {
	select {
	case <-batch.done:
	default:
	}
}

func (batch *ssu2DispatchBatch) wipe() {
	if batch == nil {
		return
	}
	if batch.arenaUsed > 0 {
		clear(batch.arena[:min(int(batch.arenaUsed), len(batch.arena))])
		batch.arenaUsed = 0
	}
	for i, payload := range batch.owned {
		clear(payload)
		batch.owned[i] = nil
	}
	batch.owned = batch.owned[:0]
	if len(batch.overflow) > 0 {
		clear(batch.overflow)
		batch.overflow = batch.overflow[:0]
	}
	if batch.count > 0 {
		clear(batch.inline[:min(int(batch.count), len(batch.inline))])
		batch.count = 0
	}
	batch.peer = foundation.Hash{}
}

type ssu2EgressSlot struct {
	done   chan error
	addr   netip.AddrPort
	flow   uint64
	length int
	zone   uint32
	relay  bool
	wait   bool
	bulk   bool
	data   [dataplanessu2.MaxIPv4PacketLen]byte
}

type ssu2EgressOptions struct {
	relay       bool
	wait        bool
	nonBlocking bool
	bulkHeld    bool
	flow        uint64
}

func (m *SSU2Manager) readLoop() {
	defer m.wg.Done()
	var batchConn ssu2BatchConnection
	if rt := m.runtime.Load(); rt != nil {
		batchConn = rt.batchConn
	} else {
		m.mu.RLock()
		batchConn = m.batchConn
		m.mu.RUnlock()
	}
	if batchConn == nil {
		return
	}
	for {
		select {
		case received := <-m.receiveFree:
			if m.readBatch(batchConn, received) {
				return
			}
		case <-m.contextDone():
			return
		}
	}
}

func (m *SSU2Manager) readBatch(batchConn ssu2BatchConnection, received *ssu2ReceiveBatch) bool {
	n, err := batchConn.ReadBatch(received.batch)
	if n > 0 {
		m.processReceivedBatch(batchConn, received, n)
	} else {
		select {
		case m.receiveFree <- received:
		case <-m.contextDone():
			return true
		}
	}
	if err == nil {
		return false
	}
	if errors.Is(err, dataplanessu2.ErrDatagramTruncated) {
		m.ioStats.dropped.Add(1)
		return false
	}
	if m.contextErr() == nil && !errors.Is(err, net.ErrClosed) {
		m.recordSSU2Error(err)
		_ = m.Close()
	}
	return true
}

func (m *SSU2Manager) processReceivedBatch(batchConn ssu2BatchConnection, received *ssu2ReceiveBatch, count int) {
	packets := received.batch.Packets()
	var totalBytes uint64
	for index := range count {
		totalBytes += uint64(packets[index].Len)
	}
	m.ioStats.datagramsReceived.Add(uint64(count))
	m.ioStats.bytesReceived.Add(totalBytes)
	m.recordReceivedBatchMetrics(batchConn, count, totalBytes)
	received.remaining.Store(int32(count))
	for index := range count {
		m.enqueueReceivedPacket(received, index, packets[index])
	}
}

func (m *SSU2Manager) recordReceivedBatchMetrics(batchConn ssu2BatchConnection, count int, totalBytes uint64) {
	if m.metrics == nil {
		return
	}
	m.metrics.AddSSU2ReceivedDatagrams(uint64(count))
	if totalBytes > 0 {
		m.metrics.AddTransportReceivedBytes(totalBytes)
	}
	if count > 1 {
		m.metrics.IncSSU2ReceiveMultiBatches()
	}
	kernelDrops := batchConn.KernelDrops()
	previousDrops := m.kernelDrops.Swap(kernelDrops)
	if kernelDrops > previousDrops {
		m.metrics.AddSSU2KernelDrops(kernelDrops - previousDrops)
	}
}

func (m *SSU2Manager) enqueueReceivedPacket(received *ssu2ReceiveBatch, index int, packet dataplanessu2.Datagram) {
	if packet.Len < dataplanessu2.MinPacketLen || packet.Len > len(packet.Data) || !packet.Addr.IsValid() {
		m.ioStats.dropped.Add(1)
		if m.metrics != nil {
			m.metrics.AddSSU2EnqueuedDatagrams(1)
			m.metrics.AddSSU2ProcessedDatagrams(1)
		}
		m.receiveComplete(received)
		return
	}
	session, destID := m.resolveEstablishedSession(packet.Data[:packet.Len], packet.Addr)
	if session == nil {
		m.enqueueSetupPacket(packet)
		m.receiveComplete(received)
		return
	}
	received.addresses[index] = packet.Addr
	authShard := m.authQueues[int(destID%uint64(len(m.authQueues)))]
	select {
	case authShard <- ssu2ReceiveJob{batch: received, session: session, destID: destID, index: uint8(index)}:
		if m.metrics != nil {
			m.metrics.AddSSU2EnqueuedDatagrams(1)
			m.metrics.IncSSU2IngressQueueDepth()
		}
	default:
		m.ioStats.dropped.Add(1)
		if m.metrics != nil {
			m.metrics.AddSSU2ReceiveQueueDrops(1)
		}
		if m.logger != nil {
			m.logger.Debug("ssu2 receive queue full, dropping datagram", "remote", packet.Addr)
		}
		m.receiveComplete(received)
	}
}

func (m *SSU2Manager) enqueueInboundLease(lease *pool.Lease, n int, remote netip.AddrPort) {
	if lease == nil {
		return
	}
	if m.closing.Load() {
		lease.Release()
		return
	}
	m.directMu.RLock()
	if m.directDrained || len(m.authQueues) == 0 {
		m.directMu.RUnlock()
		lease.Release()
		return
	}
	m.ioStats.datagramsReceived.Add(1)
	if m.metrics != nil {
		m.metrics.AddSSU2ReceivedDatagrams(1)
	}
	if n > 0 {
		m.ioStats.bytesReceived.Add(uint64(n))
		if m.metrics != nil {
			m.metrics.AddTransportReceivedBytes(uint64(n))
		}
	}
	data, ok := lease.Bytes(n)
	if remote.IsValid() {
		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	}
	if !ok || n < dataplanessu2.MinPacketLen || n > dataplanessu2.MaxIPv4PacketLen || !remote.IsValid() {
		m.ioStats.dropped.Add(1)
		if m.metrics != nil {
			m.metrics.AddSSU2EnqueuedDatagrams(1)
			m.metrics.AddSSU2ProcessedDatagrams(1)
		}
		m.directMu.RUnlock()
		lease.Release()
		return
	}
	session, destID := m.resolveEstablishedSession(data, remote)
	if session == nil {
		m.enqueueSetupPacket(dataplanessu2.Datagram{Data: data, Len: n, Addr: remote})
		m.directMu.RUnlock()
		lease.Release()
		return
	}
	authShard := m.authQueues[int(destID%uint64(len(m.authQueues)))]
	select {
	case authShard <- ssu2ReceiveJob{lease: lease, session: session, destID: destID, remote: remote, length: uint16(n)}:
		m.directMu.RUnlock()
		if m.metrics != nil {
			m.metrics.AddSSU2EnqueuedDatagrams(1)
			m.metrics.IncSSU2IngressQueueDepth()
		}
	default:
		m.directMu.RUnlock()
		m.ioStats.dropped.Add(1)
		if m.metrics != nil {
			m.metrics.AddSSU2ReceiveQueueDrops(1)
		}
		if m.logger != nil {
			m.logger.Debug("ssu2 receive queue full, dropping datagram", "remote", remote)
		}
		lease.Release()
	}
}

func (m *SSU2Manager) authLoop(in <-chan ssu2ReceiveJob) {
	defer m.wg.Done()
	// One worker-owned plaintext scratch keeps the raw packet immutable if
	// fast-path AEAD fails and must fall back to SessionRequest/handshake checks.
	plainBuf := make([]byte, dataplanessu2.MaxIPv4PacketLen)
	defer clear(plainBuf)
	for {
		select {
		case job := <-in:
			m.handleAuthJob(job, plainBuf)
		case <-m.contextDone():
			return
		}
	}
}

func (m *SSU2Manager) handleAuthJob(job ssu2ReceiveJob, plainBuf []byte) {
	if job.lease != nil {
		sensitive := false
		if data, ok := job.lease.Bytes(int(job.length)); ok {
			var err error
			if job.session != nil {
				sensitive, err = m.handleEstablishedPacketRecovered(job.session, job.destID, data, job.remote, plainBuf)
			} else {
				sensitive = true
				err = m.handlePacketRecovered(data, job.remote)
			}
			if err != nil && m.logger != nil {
				m.logger.Warn("dropped SSU2 datagram after recovered panic", "remote", job.remote, "error", err)
			}
		}
		if sensitive {
			job.lease.ReleaseSensitive()
		} else {
			job.lease.Release()
		}
		if m.metrics != nil {
			m.metrics.AddSSU2ProcessedDatagrams(1)
			m.metrics.DecSSU2IngressQueueDepth()
		}
		return
	}
	packet := job.batch.batch.Packets()[job.index]
	remote := job.batch.addresses[job.index]
	sensitive := false
	var err error
	if job.session != nil {
		sensitive, err = m.handleEstablishedPacketRecovered(job.session, job.destID, packet.Data[:packet.Len], remote, plainBuf)
	} else {
		sensitive = true
		err = m.handlePacketRecovered(packet.Data[:packet.Len], remote)
	}
	if sensitive {
		clear(packet.Data[:packet.Len])
	}
	if err != nil && m.logger != nil {
		// ingress.Report already records the recovered panic. The
		// authenticated worker must drop only this datagram; closing the
		// manager here would turn one hostile packet into router-wide
		// loss of every SSU2 session.
		m.logger.Warn("dropped SSU2 datagram after recovered panic", "remote", remote, "error", err)
	}
	if m.metrics != nil {
		m.metrics.AddSSU2ProcessedDatagrams(1)
		m.metrics.DecSSU2IngressQueueDepth()
	}
	m.receiveComplete(job.batch)
}

func (m *SSU2Manager) handleEstablishedPacketRecovered(session *ssu2TransportSession, destID uint64, packet []byte, remote netip.AddrPort, plainBuf []byte) (usedFallback bool, err error) {
	defer recoverSSU2Packet(&err, m, remote)
	if m.handleDataFromFast(session, destID, packet, remote, plainBuf) {
		return false, nil
	}
	usedFallback = true
	m.handleEstablishedFallback(session, destID, packet, remote)
	return true, nil
}

// handleEstablishedFallback preserves session-takeover and reconnect semantics
// when a datagram routed by DestinationID fails fast-path data authentication
// (for example a SessionRequest reusing a cached NewToken destination ID, a
// superseded session, or a rare outbound Retry/SessionCreated collision).
func (m *SSU2Manager) handleEstablishedFallback(failedSession *ssu2TransportSession, destID uint64, packet []byte, remote netip.AddrPort) {
	endpoint := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	m.mu.RLock()
	var outbound *ssu2OutboundPending
	if len(m.outboundAddr) > 0 {
		outbound = m.outboundAddr[endpoint]
	}
	m.mu.RUnlock()
	if outbound != nil && m.handleOutbound(packet, outbound) {
		return
	}
	if !m.outboundOnly {
		if header, err := dataplanessu2.PeekSessionRequest(packet, m.introKey, m.networkID); err == nil {
			m.handleSessionRequest(packet, ssu2PacketAddr{value: remote}, header)
			return
		}
	}
	m.mu.RLock()
	pending := m.inbound[destID]
	current := m.sessionsByID[destID]
	m.mu.RUnlock()
	acceptInboundPending := !m.outboundOnly && pending != nil
	if acceptInboundPending && current != nil {
		acceptInboundPending = sameUDPAddress(pending.remote, ssu2PacketAddr{value: remote})
	}
	if acceptInboundPending {
		m.handleInboundPacket(packet, pending, destID, remote)
		return
	}
	if current != nil && current != failedSession {
		m.handleDataFrom(current, packet, remote)
		return
	}
	if m.outboundOnly {
		return
	}
	header, payload, err := dataplanessu2.ParseOutOfSession(packet, m.introKey, m.networkID)
	if err != nil || !m.timestampValid(payload) {
		return
	}
	remoteAddr := ssu2PacketAddr{value: remote}
	switch header.Type {
	case dataplanessu2.TokenRequest:
		m.handleTokenRequest(header, remoteAddr)
	case dataplanessu2.PeerTest:
		m.handlePeerTest(header, payload, remoteAddr)
	case dataplanessu2.HolePunch:
		m.handleHolePunch(header, payload, remoteAddr)
	}
}

func (m *SSU2Manager) receiveComplete(received *ssu2ReceiveBatch) {
	if received.remaining.Add(-1) != 0 {
		return
	}
	select {
	case m.receiveFree <- received:
	case <-m.contextDone():
	}
}

func (m *SSU2Manager) handlePacketRecovered(packet []byte, remote netip.AddrPort) (err error) {
	defer recoverSSU2Packet(&err, m, remote)
	m.handlePacket(packet, remote)
	return nil
}

func recoverSSU2Packet(errp *error, manager *SSU2Manager, remote netip.AddrPort) {
	recovered := recover()
	if recovered == nil {
		return
	}
	*errp = ingress.Report(recovered, manager.reporter, ingress.BoundarySSU2Packet, ssu2PacketAddr{value: remote})
}

// MatchInboundPacket reports whether packet received from remote belongs to
// this SSU2Manager (outbound Retry/SessionCreated, established or half-open
// session, inbound SessionRequest, or out-of-session TokenRequest/PeerTest/HolePunch).
// It never mutates packet and is safe for concurrent use by a shared-port UDP muxer.
//
// +checklocksexclude:m.mu
func (m *SSU2Manager) MatchInboundPacket(packet []byte, remote netip.AddrPort) bool {
	if m == nil || len(packet) < dataplanessu2.MinPacketLen || len(packet) > dataplanessu2.MaxIPv4PacketLen {
		return false
	}
	endpoint := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	hasOutboundPending := m.outboundPendingCount.Load() > 0
	if hasOutboundPending {
		m.mu.RLock()
		outbound := m.outboundAddr[endpoint]
		var outboundIntro [32]byte
		var outboundSourceID uint64
		hasOutbound := outbound != nil
		if hasOutbound {
			outboundIntro = outbound.address.intro
			outboundSourceID = outbound.sourceID
		}
		m.mu.RUnlock()
		if hasOutbound {
			if destID, err := dataplanessu2.PeekDestinationID(packet, outboundIntro[:]); err == nil && destID == outboundSourceID {
				return true
			}
		}
	}
	// Load inboundPendingCount BEFORE sessionMaps snapshot (publish-before-decrement)
	// and AFTER any outbound handshake check so newly installed outbound sessions
	// are always visible.
	hasInboundPending := !m.outboundOnly && m.inboundPendingCount.Load() > 0
	snap := m.sessionMaps.Load()
	// Check established Data/SessionConfirmed sessions first (99.9%+ of traffic)
	// before falling back to handshake SessionRequest/OutOfSession probes.
	if destinationID, err := dataplanessu2.PeekDestinationID(packet, m.introKey); err == nil {
		if snap != nil && snap.byID[destinationID] != nil {
			return true
		}
		if hasInboundPending || snap == nil {
			m.mu.RLock()
			matched := m.sessionsByID[destinationID] != nil || (!m.outboundOnly && m.inbound[destinationID] != nil)
			m.mu.RUnlock()
			if matched {
				return true
			}
		}
	}
	if !m.outboundOnly {
		if _, err := dataplanessu2.PeekSessionRequest(packet, m.introKey, m.networkID); err == nil {
			return true
		}
		return dataplanessu2.PeekOutOfSession(packet, m.introKey, m.networkID)
	}
	return false
}

func (m *SSU2Manager) handlePacket(packet []byte, remote netip.AddrPort) {
	// A retry or SessionCreated is address-bound to a single local pending
	// connection and is the only inbound class whose first header key is remote.
	endpoint := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	hasOutboundPending := m.outboundPendingCount.Load() > 0
	if hasOutboundPending {
		m.mu.RLock()
		outbound := m.outboundAddr[endpoint]
		m.mu.RUnlock()
		if outbound != nil {
			if m.handleOutbound(packet, outbound) {
				return
			}
		}
	}

	if !m.outboundOnly {
		if header, err := dataplanessu2.PeekSessionRequest(packet, m.introKey, m.networkID); err == nil {
			m.handleSessionRequest(packet, ssu2PacketAddr{value: remote}, header)
			return
		}
	}
	// Load inboundPendingCount BEFORE sessionMaps snapshot and AFTER handleOutbound,
	// because handleOutbound may wait on pending.parseMu while sendSessionConfirmed
	// installs and publishes the new session.
	hasInboundPending := !m.outboundOnly && m.inboundPendingCount.Load() > 0
	snap := m.sessionMaps.Load()
	if destinationID, err := dataplanessu2.PeekDestinationID(packet, m.introKey); err == nil {
		var (
			pending *ssu2InboundPending
			session *ssu2TransportSession
		)
		if !hasInboundPending && snap != nil {
			session = snap.byID[destinationID]
		} else {
			m.mu.RLock()
			pending = m.inbound[destinationID]
			session = m.sessionsByID[destinationID]
			m.mu.RUnlock()
		}
		// A pending handshake on an established session's connection ID only
		// receives packets from its own endpoint; the session keeps the rest.
		acceptInboundPending := !m.outboundOnly && pending != nil
		if acceptInboundPending && session != nil {
			acceptInboundPending = sameUDPAddress(pending.remote, ssu2PacketAddr{value: remote})
		}
		if acceptInboundPending {
			m.handleInboundPacket(packet, pending, destinationID, remote)
			return
		}
		if session != nil {
			m.handleDataFrom(session, packet, remote)
			return
		}
		if m.logger != nil {
			m.logger.Debug("ssu2 drop unknown destination", "dest", destinationID, "remote", remote.String())
		}
	}
	if m.outboundOnly {
		return
	}
	header, payload, err := dataplanessu2.ParseOutOfSession(packet, m.introKey, m.networkID)
	if err != nil || !m.timestampValid(payload) {
		return
	}
	remoteAddr := ssu2PacketAddr{value: remote}
	switch header.Type {
	case dataplanessu2.TokenRequest:
		m.handleTokenRequest(header, remoteAddr)
	case dataplanessu2.PeerTest:
		m.handlePeerTest(header, payload, remoteAddr)
	case dataplanessu2.HolePunch:
		m.handleHolePunch(header, payload, remoteAddr)
	}
}

func (m *SSU2Manager) handleData(session *ssu2TransportSession, packet []byte) {
	remote, _ := addrPortKey(session.remoteAddr())
	m.handleDataFrom(session, packet, remote)
}

type ssu2DeferredControl struct {
	kind          uint8
	peerTest      dataplanessu2.PeerTestBlock
	relayTag      dataplanessu2.RelayTag
	newToken      dataplanessu2.NewToken
	relayRequest  dataplanessu2.RelayRequest
	relayIntro    dataplanessu2.RelayIntro
	relayResponse dataplanessu2.RelayResponse
	rawData       []byte
	pathChallenge [8]byte
}

type ssu2ReceiveOutcome struct {
	duplicateACK          bool
	ackEliciting          bool
	immediateACKRequested bool
	wakeRetransmit        bool
	terminated            bool
	migrated              bool
	migratedOldRemote     netip.AddrPort
	candidateRemote       *net.UDPAddr
	candidateSendProbe    bool
	candidateProbe        [8]byte
	candidateSendResp     bool
	candidateResp         [8]byte
	dispatch              *ssu2DispatchBatch
	controls              []ssu2DeferredControl
}

// +checklocksexclude:session.lifetimeMu
// +checklocksexclude:session.receiveMu
func (m *SSU2Manager) handleDataFrom(session *ssu2TransportSession, packet []byte, remote netip.AddrPort) {
	_ = m.handleDataFromFast(session, 0, packet, remote, nil)
}

// +checklocksexclude:session.lifetimeMu
// +checklocksexclude:session.receiveMu
func (m *SSU2Manager) handleDataFromFast(session *ssu2TransportSession, destID uint64, packet []byte, remote netip.AddrPort, plainBuf []byte) bool {
	outcome, opened := m.receiveDataFrame(session, destID, packet, remote, plainBuf)
	if !opened {
		return false
	}
	if outcome.duplicateACK {
		m.queueACK(session)
		return true
	}
	if outcome.candidateRemote != nil {
		var buf [16]byte
		defer clear(buf[:])
		if outcome.candidateSendProbe {
			if probe, err := dataplanessu2.MarshalPathChallengeBlock(buf[:0], dataplanessu2.PathChallenge{Data: outcome.candidateProbe}); err == nil {
				if err = m.sendSessionDataTo(session, outcome.candidateRemote, probe); err != nil {
					return true
				}
			}
		}
		if outcome.candidateSendResp {
			if resp, err := dataplanessu2.MarshalPathResponseBlock(buf[:0], dataplanessu2.PathResponse{Data: outcome.candidateResp}); err == nil {
				_ = m.sendSessionDataTo(session, outcome.candidateRemote, resp)
			}
		}
		if outcome.migrated {
			if outcome.migratedOldRemote.IsValid() {
				m.dropPeerSocketIfUnused(outcome.migratedOldRemote)
			}
			m.queueACK(session)
		}
		return true
	}
	if outcome.wakeRetransmit {
		m.wakeRetransmit()
	}
	for i := range outcome.controls {
		ctrl := &outcome.controls[i]
		switch ctrl.kind {
		case dataplanessu2.BlockPeerTest:
			m.handleSessionPeerTest(session, ctrl.peerTest)
		case dataplanessu2.BlockRelayTagRequest:
			m.handleRelayTagRequest(session)
		case dataplanessu2.BlockRelayTag:
			m.handleRelayTag(session, ctrl.relayTag)
		case dataplanessu2.BlockNewToken:
			m.storeNewToken(session, ctrl.newToken)
		case dataplanessu2.BlockRelayRequest:
			m.handleRelayRequest(session, ctrl.relayRequest)
		case dataplanessu2.BlockRelayIntro:
			m.handleRelayIntro(session, ctrl.relayIntro)
		case dataplanessu2.BlockRelayResponse:
			m.handleRelayResponse(session, ctrl.relayResponse)
			m.forwardRelayResponse(session, ctrl.relayResponse, ctrl.rawData)
		case dataplanessu2.BlockPathChallenge:
			var buf [16]byte
			if response, err := dataplanessu2.MarshalPathResponseBlock(buf[:0], dataplanessu2.PathResponse{Data: ctrl.pathChallenge}); err == nil {
				_ = m.sendSessionDataNonBlocking(session, response, false)
			}
			clear(buf[:])
		}
	}
	if outcome.ackEliciting {
		if outcome.immediateACKRequested || session.unackedACKCount.Add(1) >= ssu2ImmediateACKPacketThreshold {
			if err := m.sendACKNonBlocking(session); errors.Is(err, ErrSSU2SendStalled) {
				m.queueACK(session)
			}
		} else {
			m.queueACK(session)
		}
	}
	if outcome.terminated {
		m.removeSession(session)
	}
	if outcome.dispatch != nil {
		_ = m.dispatchI2NPBatch(outcome.dispatch)
	}
	return true
}

// +checklocksexclude:session.lifetimeMu
// +checklocksexclude:session.receiveMu
func (m *SSU2Manager) receiveDataFrame(session *ssu2TransportSession, destID uint64, packet []byte, remote netip.AddrPort, plainBuf []byte) (ssu2ReceiveOutcome, bool) {
	session.lifetimeMu.RLock()
	defer session.lifetimeMu.RUnlock()

	session.receiveMu.Lock()
	if session.receive == nil || len(packet) < dataplanessu2.MinPacketLen {
		session.receiveMu.Unlock()
		return ssu2ReceiveOutcome{}, false
	}
	plainLen := len(packet) - dataplanessu2.ShortHeaderLen - dataplanessu2.PacketTagLen
	var plaintext []byte
	if len(plainBuf) >= plainLen {
		plaintext = plainBuf[:plainLen]
	} else {
		// Direct callers own packet until handleDataFrom returns. Open in place
		// so authenticated payloads do not require a second datagram-sized buffer.
		plaintext = packet[dataplanessu2.ShortHeaderLen : len(packet)-dataplanessu2.PacketTagLen]
	}
	var (
		header  dataplanessu2.ShortHeader
		payload []byte
		err     error
	)
	if destID != 0 {
		header, payload, err = session.receive.OpenDataToWithDestinationUnlocked(plaintext, packet, destID)
	} else {
		header, payload, err = session.receive.OpenDataToUnlocked(plaintext, packet)
	}
	if err != nil || header.Type != dataplanessu2.Data || header.DestinationID != session.receiveID {
		session.receiveMu.Unlock()
		return ssu2ReceiveOutcome{}, false
	}
	if !session.received.ObserveNewUnlocked(header.PacketNumber) {
		session.receiveMu.Unlock()
		// A retransmitted number still earns an ACK: the first ACK may have
		// been lost, and the cumulative range already covers it.
		return ssu2ReceiveOutcome{duplicateACK: true}, true
	}
	session.receiveMu.Unlock()

	if remote.IsValid() {
		expected, expectedOK := addrPortKey(session.remoteAddr())
		canonicalRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		if !expectedOK || expected != canonicalRemote {
			if m.logger != nil {
				m.logger.Debug("ssu2 session packet from unexpected remote", "peer", routerHashDiagnostic(session.peer), "expected", expected, "got", canonicalRemote)
			}
			return m.handleCandidatePathLocked(session, payload, net.UDPAddrFromAddrPort(canonicalRemote)), true
		}
	}
	now := m.now()
	session.touch(now)
	immediateACKRequested := header.Fragment&0x01 != 0
	outcome := ssu2ReceiveOutcome{
		ackEliciting:          immediateACKRequested,
		immediateACKRequested: immediateACKRequested,
	}
	var dispatch *ssu2DispatchBatch
	ackBlocksProcessed := 0
	iterator := dataplanessu2.NewBlockIterator(payload)
	for {
		block, ok, err := iterator.Next()
		if err != nil {
			m.releaseDispatchBatch(dispatch)
			return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
		}
		if !ok {
			break
		}
		switch block.Type {
		case dataplanessu2.BlockACK:
			var ranges [dataplanessu2.MaxACKRanges]dataplanessu2.ACKRange
			acked, err := dataplanessu2.ParseACKRanges(block.Data, ranges[:0])
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			if ackBlocksProcessed < ssu2MaxACKBlocksPerPacket {
				ackBlocksProcessed++
				if session.acknowledge(acked, now) {
					outcome.wakeRetransmit = true
				}
			}
		case dataplanessu2.BlockI2NP:
			outcome.ackEliciting = true
			message, err := decodeSSU2I2NP(block.Data)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			dispatch, err = m.appendDispatchI2NP(dispatch, session.peer, message, true)
			if err != nil && !errors.Is(err, ErrSSU2DispatchSaturated) {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
		case dataplanessu2.BlockPeerTest:
			outcome.ackEliciting = true
			test, err := dataplanessu2.ParsePeerTestBlock(block.Data)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			outcome.controls = append(outcome.controls, ssu2DeferredControl{kind: dataplanessu2.BlockPeerTest, peerTest: test})
		case dataplanessu2.BlockFirstFragment, dataplanessu2.BlockFollowOnFragment:
			outcome.ackEliciting = true
			message, complete, err := session.addFragment(block.Type, block.Data, now)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			if !complete {
				continue
			}
			dispatch, err = m.appendDispatchI2NP(dispatch, session.peer, message, false)
			if err != nil {
				clear(message.Payload)
				if !errors.Is(err, ErrSSU2DispatchSaturated) {
					m.releaseDispatchBatch(dispatch)
					return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
				}
			}
		case dataplanessu2.BlockRelayTagRequest:
			outcome.ackEliciting = true
			outcome.controls = append(outcome.controls, ssu2DeferredControl{kind: dataplanessu2.BlockRelayTagRequest})
		case dataplanessu2.BlockRelayTag:
			outcome.ackEliciting = true
			tag, err := dataplanessu2.ParseRelayTagBlock(block.Data)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			outcome.controls = append(outcome.controls, ssu2DeferredControl{kind: dataplanessu2.BlockRelayTag, relayTag: tag})
		case dataplanessu2.BlockNewToken:
			outcome.ackEliciting = true
			token, err := dataplanessu2.ParseNewTokenBlock(block.Data)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			outcome.controls = append(outcome.controls, ssu2DeferredControl{kind: dataplanessu2.BlockNewToken, newToken: token})
		case dataplanessu2.BlockRelayRequest:
			outcome.ackEliciting = true
			request, err := dataplanessu2.ParseRelayRequestBlock(block.Data)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			outcome.controls = append(outcome.controls, ssu2DeferredControl{kind: dataplanessu2.BlockRelayRequest, relayRequest: request})
		case dataplanessu2.BlockRelayIntro:
			outcome.ackEliciting = true
			intro, err := dataplanessu2.ParseRelayIntroBlock(block.Data)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			outcome.controls = append(outcome.controls, ssu2DeferredControl{kind: dataplanessu2.BlockRelayIntro, relayIntro: intro})
		case dataplanessu2.BlockRelayResponse:
			outcome.ackEliciting = true
			response, err := dataplanessu2.ParseRelayResponseBlock(block.Data)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			outcome.controls = append(outcome.controls, ssu2DeferredControl{kind: dataplanessu2.BlockRelayResponse, relayResponse: response, rawData: block.Data})
		case dataplanessu2.BlockPathChallenge:
			outcome.ackEliciting = true
			challenge, err := dataplanessu2.ParsePathChallengeBlock(block.Data)
			if err != nil {
				m.releaseDispatchBatch(dispatch)
				return ssu2ReceiveOutcome{wakeRetransmit: outcome.wakeRetransmit}, true
			}
			outcome.controls = append(outcome.controls, ssu2DeferredControl{kind: dataplanessu2.BlockPathChallenge, pathChallenge: challenge.Data})
		case dataplanessu2.BlockPathResponse:
			outcome.ackEliciting = true
		case dataplanessu2.BlockAddress, dataplanessu2.BlockDateTime, dataplanessu2.BlockPadding:
		case dataplanessu2.BlockTermination:
			outcome.terminated = true
			outcome.ackEliciting = true
		default:
			outcome.ackEliciting = true
		}
	}
	outcome.dispatch = dispatch
	return outcome, true
}

// +checklocksread:session.lifetimeMu
// +checklocksexclude:session.pathMu
func (m *SSU2Manager) handleCandidatePathLocked(session *ssu2TransportSession, payload []byte, remote net.Addr) ssu2ReceiveOutcome {
	candidate, ok := cloneUDPAddress(remote).(*net.UDPAddr)
	if !ok || candidate == nil {
		return ssu2ReceiveOutcome{}
	}
	endpoint, endpointOK := addrPortKey(candidate)
	if !endpointOK || !validSSU2Endpoint(endpoint) || !m.addressPolicy.allows(endpoint.Addr()) {
		return ssu2ReceiveOutcome{}
	}
	now := m.now()
	nowNano := ssu2MonoNano(now)
	session.pathMu.Lock()
	current := session.candidate
	if current != nil && current.expiresNano <= nowNano {
		clear(current.challenge[:])
		session.candidate = nil
		current = nil
	}
	if current == nil {
		var challenge [8]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			session.pathMu.Unlock()
			return ssu2ReceiveOutcome{}
		}
		current = &ssu2PathCandidate{remote: candidate, challenge: challenge, expiresNano: nowNano + int64(m.timeout)}
		session.candidate = current
	} else if !sameUDPAddress(current.remote, candidate) {
		session.pathMu.Unlock()
		return ssu2ReceiveOutcome{}
	}
	challenge := current.challenge
	session.pathMu.Unlock()

	outcome := ssu2ReceiveOutcome{
		candidateRemote:    candidate,
		candidateSendProbe: true,
		candidateProbe:     challenge,
	}
	iterator := dataplanessu2.NewBlockIterator(payload)
	for {
		block, ok, err := iterator.Next()
		if err != nil || !ok {
			return outcome
		}
		switch block.Type {
		case dataplanessu2.BlockPathChallenge:
			request, err := dataplanessu2.ParsePathChallengeBlock(block.Data)
			if err != nil {
				return outcome
			}
			outcome.candidateSendResp = true
			outcome.candidateResp = request.Data
		case dataplanessu2.BlockPathResponse:
			response, err := dataplanessu2.ParsePathResponseBlock(block.Data)
			if err != nil {
				return outcome
			}
			session.pathMu.Lock()
			live := session.candidate
			valid := live != nil && live.expiresNano > nowNano &&
				sameUDPAddress(live.remote, candidate) && hmac.Equal(live.challenge[:], response.Data[:])
			if valid {
				// The source, challenge and bounded lifetime have all been
				// authenticated; update the endpoint under the remote lock.
				if oldAddr, hasOld := addrPortKey(session.remoteAddr()); hasOld && oldAddr != endpoint {
					outcome.migratedOldRemote = oldAddr
				}
				session.setRemote(candidate)
				clear(live.challenge[:])
				session.candidate = nil
				outcome.candidateSendProbe = false
				outcome.migrated = true
			}
			session.pathMu.Unlock()
			if valid {
				session.touch(now)
			}
		}
	}
}

// +checklocksexclude:session.packetMu
// +checklocksexclude:session.sendMu
// +checklocksexclude:m.mu
func (m *SSU2Manager) sendSessionDataTo(session *ssu2TransportSession, remote net.Addr, payload []byte) error {
	if !session.packetMu.TryLock() {
		return ErrSSU2SendStalled
	}
	session.sendMu.Lock()
	if session.closing || !m.sessionLive(session) || session.nextPacket == 0 || session.send == nil {
		session.sendMu.Unlock()
		session.packetMu.Unlock()
		return ErrSSU2Session
	}
	packetNumber := session.nextPacket
	packet, err := session.send.SealDataToUnlocked(session.sendPacket[:], dataplanessu2.ShortHeader{
		DestinationID: session.sendID,
		PacketNumber:  packetNumber,
		Type:          dataplanessu2.Data,
	}, payload)
	if err != nil {
		session.sendMu.Unlock()
		session.packetMu.Unlock()
		return err
	}
	session.nextPacket++
	session.sendMu.Unlock()
	_, _, err = m.submitEgress(context.Background(), packet, remote, ssu2EgressOptions{nonBlocking: true})
	session.packetMu.Unlock()
	return err
}

func (m *SSU2Manager) sendData(session *ssu2TransportSession, payload []byte) error {
	return m.sendSessionDataContext(context.Background(), session, payload, ssu2SessionDataOptions{
		reliable:             true,
		congestionControlled: true,
		waitEgress:           false,
	})
}

func (m *SSU2Manager) sendDataContext(ctx context.Context, session *ssu2TransportSession, payload []byte) error {
	return m.sendSessionDataContext(ctx, session, payload, ssu2SessionDataOptions{
		reliable:             true,
		congestionControlled: true,
		waitEgress:           false,
	})
}

func (m *SSU2Manager) queueACK(session *ssu2TransportSession) {
	if session == nil {
		return
	}
	session.ackNeeded.Store(true)
	if !session.ackQueued.CompareAndSwap(ssu2ACKIdle, ssu2ACKPending) {
		return
	}
	var queue chan *ssu2TransportSession
	if rt := m.runtime.Load(); rt != nil {
		queue = rt.ackQueue
	} else {
		m.mu.RLock()
		queue = m.ackQueue
		m.mu.RUnlock()
	}
	if queue == nil {
		session.ackQueued.Store(ssu2ACKIdle)
		_ = m.sendACK(session)
		return
	}
	select {
	case queue <- session:
	case <-m.contextDone():
		session.ackQueued.Store(ssu2ACKIdle)
	}
}

func (m *SSU2Manager) ackLoop() {
	defer m.wg.Done()
	timer := time.NewTimer(ssu2ACKDelay)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()
	pending := make([]*ssu2TransportSession, 0, m.maxSessions)
	for {
		select {
		case session := <-m.ackQueue:
			pending = append(pending, session)
		case <-m.contextDone():
			return
		}
		timer.Reset(ssu2ACKDelay)
	collect:
		for {
			select {
			case session := <-m.ackQueue:
				pending = append(pending, session)
			case <-timer.C:
				break collect
			case <-m.contextDone():
				for _, session := range pending {
					session.ackQueued.Store(ssu2ACKIdle)
				}
				return
			}
		}
		for _, session := range pending {
			session.ackQueued.Store(ssu2ACKIdle)
			if !session.ackNeeded.Load() {
				continue
			}
			if err := m.sendACK(session); err != nil && m.logger != nil {
				m.logger.Debug("ssu2 ack send failed", "peer", routerHashDiagnostic(session.peer), "error", err)
			}
		}
		clear(pending)
		pending = pending[:0]
	}
}

func (m *SSU2Manager) sendACK(session *ssu2TransportSession) error {
	session.ackMu.Lock()
	defer session.ackMu.Unlock()
	return m.sendACKWithBuf(session, session.ackPayload[:], false)
}

func (m *SSU2Manager) sendACKNonBlocking(session *ssu2TransportSession) error {
	if !session.ackMu.TryLock() {
		session.ackNeeded.Store(true)
		return ErrSSU2SendStalled
	}
	defer session.ackMu.Unlock()
	return m.sendACKWithBuf(session, session.ackPayload[:], true)
}

func (m *SSU2Manager) sendACKWithBuf(session *ssu2TransportSession, payload []byte, nonBlocking bool) error {
	var ranges [dataplanessu2.MaxACKRanges]dataplanessu2.ACKRange
	session.ackNeeded.Store(false)
	session.unackedACKCount.Store(0)
	session.receiveMu.Lock()
	if session.receive == nil {
		session.receiveMu.Unlock()
		return ErrSSU2Session
	}
	ackData, err := dataplanessu2.MarshalACKRanges(payload[3:3], session.received.RangesIntoUnlocked(ranges[:0]))
	session.receiveMu.Unlock()
	if err != nil {
		return err
	}
	payload[0] = dataplanessu2.BlockACK
	binary.BigEndian.PutUint16(payload[1:3], uint16(len(ackData)))
	err = m.sendSessionDataContext(context.Background(), session, payload[:3+len(ackData)], ssu2SessionDataOptions{
		nonBlocking: nonBlocking,
	})
	if errors.Is(err, ErrSSU2SendStalled) {
		session.ackNeeded.Store(true)
	}
	return err
}

type ssu2SessionDataOptions struct {
	reliable             bool
	congestionControlled bool
	requestImmediateACK  bool
	waitEgress           bool
	interruptible        bool
	nonBlocking          bool
}

func (m *SSU2Manager) sendSessionData(session *ssu2TransportSession, payload []byte, reliable bool) error {
	return m.sendSessionDataContext(context.Background(), session, payload, ssu2SessionDataOptions{
		reliable:   reliable,
		waitEgress: true,
	})
}

func (m *SSU2Manager) sendSessionDataQueued(session *ssu2TransportSession, payload []byte, reliable bool) error {
	return m.sendSessionDataContext(context.Background(), session, payload, ssu2SessionDataOptions{
		reliable: reliable,
	})
}

func (m *SSU2Manager) sendSessionDataNonBlocking(session *ssu2TransportSession, payload []byte, reliable bool) error {
	return m.sendSessionDataContext(context.Background(), session, payload, ssu2SessionDataOptions{
		reliable:    reliable,
		nonBlocking: true,
	})
}

func (m *SSU2Manager) sendSessionDataContext(ctx context.Context, session *ssu2TransportSession, payload []byte, options ssu2SessionDataOptions) error {
	if len(payload) < 8 {
		paddingLength := max(8-len(payload)-3, 0)
		var minimumPayload [10]byte
		padded := minimumPayload[:len(payload)+3+paddingLength]
		copy(padded, payload)
		padded[len(payload)] = dataplanessu2.BlockPadding
		binary.BigEndian.PutUint16(padded[len(payload)+1:], uint16(paddingLength))
		payload = padded
	}

	var (
		packetSize    int
		remote        net.Addr
		retainedIdx   = -1
		retainedGen   uint64
		windowBytes   int
		stallDeadline time.Time
		stallTimer    *time.Timer
	)
	defer func() {
		if stallTimer != nil {
			stallTimer.Stop()
		}
	}()
	for {
		session.sendMu.Lock()
		live := m.sessionLive(session)
		if session.closing || !live || session.send == nil {
			if m.logger != nil {
				m.logger.Debug("ssu2 send rejected", "peer", routerHashDiagnostic(session.peer), "closing", session.closing, "live", live, "send_nil", session.send == nil)
			}
			session.sendMu.Unlock()
			return ErrSSU2Session
		}
		remote = session.remoteAddr()
		packetSize = ssu2NetworkPacketSize(remote, len(payload)+dataplanessu2.ShortHeaderLen+dataplanessu2.PacketTagLen)
		capacityAvailable := !options.congestionControlled || session.sendWindowRemaining >= packetSize
		if capacityAvailable && options.reliable {
			retainedIdx = session.retainPayload(payload, m.now())
			if retainedIdx >= 0 {
				retainedGen = session.sentSlots[retainedIdx].gen
				capacityAvailable = true
			} else {
				retainedGen = 0
				capacityAvailable = false
			}
		}
		if capacityAvailable {
			if options.congestionControlled {
				windowBytes = packetSize
				session.sendWindowRemaining -= windowBytes
			}
			session.degradedUntilNano = 0
			session.sendMu.Unlock()
			break
		}
		if options.nonBlocking {
			session.sendMu.Unlock()
			return ErrSSU2SendStalled
		}
		available := session.sendCapacityAvailable
		if available == nil {
			available = make(chan struct{})
			session.sendCapacityAvailable = available
		}
		remaining, tracked, window := session.sendWindowRemaining, session.sentCountLocked(), session.sendWindowBytes
		sessionRTO := session.rto
		session.sendMu.Unlock()
		if m.logger != nil {
			m.logger.Debug("ssu2 send waits for capacity", "peer", session.peer, "remaining", remaining, "packet", packetSize, "tracked", tracked, "window", window)
		}
		nowWait := m.now()
		if stallDeadline.IsZero() {
			stallDuration := max(ssu2SendStall, sessionRTO+50*time.Millisecond)
			if stallDuration > ssu2DispatchStall {
				stallDuration = ssu2DispatchStall
			}
			stallDeadline = nowWait.Add(stallDuration)
			stallTimer = time.NewTimer(stallDuration)
		} else if !nowWait.Before(stallDeadline) {
			session.sendMu.Lock()
			session.degradedUntilNano = ssu2TimeNano(nowWait.Add(ssu2SessionDegradedCooldown))
			session.sendMu.Unlock()
			return ErrSSU2SendStalled
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-m.contextDone():
			return ErrSSU2Session
		case <-available:
		case <-stallTimer.C:
			session.sendMu.Lock()
			session.degradedUntilNano = ssu2TimeNano(m.now().Add(ssu2SessionDegradedCooldown))
			session.sendMu.Unlock()
			return ErrSSU2SendStalled
		}
	}

	bulk := options.congestionControlled && !options.waitEgress
	var bulkPermits chan struct{}
	acquiredBulk := false
	if bulk {
		if rt := m.runtime.Load(); rt != nil {
			bulkPermits = rt.bulkEgressPermits
		} else {
			m.mu.RLock()
			bulkPermits = m.bulkEgressPermits
			m.mu.RUnlock()
		}
		if bulkPermits != nil {
			if options.nonBlocking {
				select {
				case bulkPermits <- struct{}{}:
					acquiredBulk = true
				default:
					session.sendMu.Lock()
					session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
					session.sendMu.Unlock()
					return ErrSSU2SendStalled
				}
			} else {
				select {
				case bulkPermits <- struct{}{}:
					acquiredBulk = true
				case <-ctx.Done():
					session.sendMu.Lock()
					session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
					session.sendMu.Unlock()
					return ctx.Err()
				case <-m.contextDone():
					session.sendMu.Lock()
					session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
					session.sendMu.Unlock()
					return ErrSSU2Session
				}
			}
		}
	}
	releaseBulkPermit := func() {
		if acquiredBulk {
			select {
			case <-bulkPermits:
			default:
			}
			acquiredBulk = false
		}
	}

	if options.nonBlocking {
		if !session.packetMu.TryLock() {
			releaseBulkPermit()
			session.sendMu.Lock()
			session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
			session.sendMu.Unlock()
			return ErrSSU2SendStalled
		}
	} else if options.interruptible {
		if err := session.packetMu.LockContext(ctx); err != nil {
			releaseBulkPermit()
			session.sendMu.Lock()
			session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
			session.sendMu.Unlock()
			return err
		}
	} else {
		session.packetMu.Lock()
	}
	session.sendMu.Lock()
	if err := ctx.Err(); err != nil {
		session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
		session.sendMu.Unlock()
		session.packetMu.Unlock()
		releaseBulkPermit()
		return err
	}
	if session.closing || !m.sessionLive(session) || session.send == nil {
		session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
		session.sendMu.Unlock()
		session.packetMu.Unlock()
		releaseBulkPermit()
		return ErrSSU2Session
	}
	packetNumber := session.nextPacket
	if packetNumber == 0 {
		session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
		session.sendMu.Unlock()
		session.packetMu.Unlock()
		releaseBulkPermit()
		return ErrSSU2Session
	}
	requestImmediateACK := options.requestImmediateACK
	if options.congestionControlled {
		requestImmediateACK = session.shouldRequestImmediateACKLocked()
	}
	packet, err := session.send.SealDataToUnlocked(session.sendPacket[:], ssu2DataHeader(session.sendID, packetNumber, requestImmediateACK), payload)
	if err != nil {
		session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
		session.sendMu.Unlock()
		session.packetMu.Unlock()
		releaseBulkPermit()
		return err
	}
	session.nextPacket++
	now := m.now()
	wakeRetx := false
	if options.reliable && retainedIdx >= 0 {
		nowNano := ssu2MonoNano(now)
		retained := &session.sentSlots[retainedIdx]
		retained.sentAtNano = nowNano
		retained.firstSentAtNano = nowNano
		retained.rtoMillis = encodeSlotRTOMillis(session.rto)
		retained.windowBytes = uint16(windowBytes)
		retained.packetSize = uint16(packetSize)
		if requestImmediateACK {
			retained.flags |= ssu2SentFlagRequestImmediateACK
		}
		session.recordSentPacketNumberLocked(retainedIdx, packetNumber)
		newDueNano := nowNano + int64(session.rto)
		wakeRetx = session.dedicatedFast && (session.earliestDueNano == 0 || newDueNano < session.earliestDueNano)
		if wakeRetx {
			session.earliestDueNano = newDueNano
		}
	}
	session.sendMu.Unlock()
	if wakeRetx {
		m.wakeRetransmit()
	}

	var (
		slot     *ssu2EgressSlot
		enqueued bool
	)
	switch {
	case options.waitEgress:
		slot, enqueued, err = m.submitEgress(ctx, packet, remote, ssu2EgressOptions{wait: true})
	case options.nonBlocking:
		slot, enqueued, err = m.submitEgress(context.Background(), packet, remote, ssu2EgressOptions{nonBlocking: true, bulkHeld: acquiredBulk})
	default:
		slot, enqueued, err = m.submitEgress(ctx, packet, remote, ssu2EgressOptions{bulkHeld: acquiredBulk})
	}
	// Release packetMu as soon as packet has been copied into the egress slot so
	// concurrent senders and multi-fragment bursts batch into a single sendmmsg.
	session.packetMu.Unlock()

	if err == nil && slot != nil && options.waitEgress {
		enqueued, err = m.awaitEgressSlot(ctx, slot)
	}
	if err != nil {
		if !enqueued {
			session.sendMu.Lock()
			session.releaseSendReservationLocked(retainedIdx, retainedGen, windowBytes)
			session.sendMu.Unlock()
		}
		return err
	}
	if options.congestionControlled {
		session.packetsTransmitted.Add(1)
	}
	session.touch(now)
	return nil
}

func ssu2DataHeader(destinationID uint64, packetNumber uint32, requestImmediateACK bool) dataplanessu2.ShortHeader {
	var immediateACK uint8
	if requestImmediateACK {
		immediateACK = 1
	}
	return dataplanessu2.ShortHeader{
		DestinationID: destinationID,
		PacketNumber:  packetNumber,
		Type:          dataplanessu2.Data,
		Fragment:      immediateACK,
	}
}

// dispatchI2NP remains the narrow single-message entry point used by direct
// callers; the live receive path always calls dispatchI2NPBatch once per UDP
// packet. The caller's payload is treated as borrowed and copied, because
// dispatch completes asynchronously after the caller's buffer may be reused.
func (m *SSU2Manager) dispatchI2NP(peer foundation.Hash, message foundation.I2NPMessage) error {
	batch, err := m.appendDispatchI2NP(nil, peer, message, true)
	if err != nil {
		return err
	}
	return m.dispatchI2NPBatch(batch)
}

func (m *SSU2Manager) borrowDispatchBatch() (*ssu2DispatchBatch, error) {
	var (
		free    chan *ssu2DispatchBatch
		running bool
	)
	if rt := m.runtime.Load(); rt != nil {
		free = rt.dispatchFree
		running = m.runtimeRunning(rt)
	} else {
		m.mu.RLock()
		free, running = m.dispatchFree, m.runningLocked()
		m.mu.RUnlock()
	}
	if free == nil {
		batch := directDispatchBatchPool.Get().(*ssu2DispatchBatch)
		batch.count = 0
		batch.arenaUsed = 0
		batch.drainDone()
		return batch, nil
	}
	if !running {
		return nil, ErrSSU2Session
	}
	select {
	case batch := <-free:
		batch.drainDone()
		return batch, nil
	default:
	}
	// The pre-existing budget still bounds total batches in circulation at
	// ssu2DispatchQueueSize; only the timing of their allocation moved from
	// Start() to first use under concurrent dispatch load.
	if m.dispatchFreeBudget.Add(-1) >= 0 {
		return &ssu2DispatchBatch{done: make(chan error, 1)}, nil
	}
	m.dispatchFreeBudget.Add(1)
	// Never block an authLoop worker waiting for dispatchLoop to drain: a
	// blocked dispatchLoop forwarding to a congested outbound SSU2 peer needs
	// this authLoop worker alive to process the outbound peer's inbound ACKs.
	if m.metrics != nil {
		m.metrics.AddSSU2DispatchDrops(1)
	}
	return nil, ErrSSU2DispatchSaturated
}

func (m *SSU2Manager) releaseDispatchBatch(batch *ssu2DispatchBatch) {
	if batch == nil {
		return
	}
	batch.wipe()
	var free chan *ssu2DispatchBatch
	if rt := m.runtime.Load(); rt != nil {
		free = rt.dispatchFree
	} else {
		m.mu.RLock()
		free = m.dispatchFree
		m.mu.RUnlock()
	}
	if free == nil {
		directDispatchBatchPool.Put(batch)
		return
	}
	// A full free channel means the batch budget already covers every live
	// borrow; only a double-release can reach this state, so the batch must be
	// spilled rather than parked, because parking an authLoop worker would
	// starve the receive path of ACKs.
	select {
	case free <- batch:
	default:
		directDispatchBatchPool.Put(batch)
	}
}

func (m *SSU2Manager) appendDispatchI2NP(batch *ssu2DispatchBatch, peer foundation.Hash, message foundation.I2NPMessage, borrowed bool) (*ssu2DispatchBatch, error) {
	if batch == nil {
		var err error
		batch, err = m.borrowDispatchBatch()
		if err != nil || batch == nil {
			return batch, err
		}
	}
	if int(batch.count) >= ssu2DispatchMaxEntries {
		return batch, ErrSSU2Session
	}
	if batch.count == 0 {
		batch.peer = peer
	}
	entry := ssu2DispatchEntry{
		header:   message.Header,
		ownedIdx: -1,
	}
	// Borrowed payload views point into a receive buffer that is recycled as
	// soon as the worker returns; copy them into the batch arena so dispatch
	// can run asynchronously. The borrowed views from one packet always fit:
	// their sum is bounded by MaxIPv4PacketLen. Owned payloads (fragment
	// reassembly) already outlive the packet and are stored in batch.owned.
	if len(message.Payload) != 0 {
		if borrowed && len(batch.arena)-int(batch.arenaUsed) >= len(message.Payload) {
			off := int(batch.arenaUsed)
			copy(batch.arena[off:off+len(message.Payload)], message.Payload)
			entry.off = uint16(off)
			entry.length = uint16(len(message.Payload))
			batch.arenaUsed += uint16(len(message.Payload))
		} else {
			payload := message.Payload
			if borrowed {
				payload = append([]byte(nil), payload...)
			}
			entry.ownedIdx = int16(len(batch.owned))
			batch.owned = append(batch.owned, payload)
		}
	}
	if int(batch.count) < len(batch.inline) {
		batch.inline[batch.count] = entry
	} else {
		batch.overflow = append(batch.overflow, entry)
	}
	batch.count++
	return batch, nil
}

// dispatchI2NPBatch hands a complete set of self-owned message views to the
// bounded dispatch stage. The receive worker must not wait on delivery:
// parking here blocks inbound ACK processing behind downstream congestion and
// wedges the peer's send window. A saturated queue drops the batch (datagram
// admission remains lossy) rather than reviving that convoy.
func (m *SSU2Manager) dispatchI2NPBatch(batch *ssu2DispatchBatch) error {
	if batch == nil || batch.count == 0 {
		m.releaseDispatchBatch(batch)
		return nil
	}
	var (
		queues  []chan *ssu2DispatchBatch
		running bool
	)
	if rt := m.runtime.Load(); rt != nil {
		queues = rt.dispatchQueues
		running = m.runtimeRunning(rt)
	} else {
		m.mu.RLock()
		queues = m.dispatchQueues
		running = m.runningLocked()
		m.mu.RUnlock()
	}
	if len(queues) == 0 {
		for index := range int(batch.count) {
			if err := m.deliverI2NPRecovered(batch.peer, batch.messageAt(index)); err != nil {
				m.releaseDispatchBatch(batch)
				return err
			}
		}
		m.releaseDispatchBatch(batch)
		return nil
	}
	queue := queues[int(batch.peer[0])%len(queues)]
	if !running {
		m.releaseDispatchBatch(batch)
		return ErrSSU2Session
	}
	select {
	case queue <- batch:
		return nil
	default:
	}
	// A full shard applies bounded backpressure rather than instant loss:
	// the packet is already in the cumulative ACK set, so a dropped batch is
	// an acknowledged-but-undelivered message. Waiting keeps bursts reliable;
	// the stall bound keeps a wedged dispatch stage from starving ACK handling.
	timer := time.NewTimer(ssu2DispatchStall)
	defer timer.Stop()
	select {
	case queue <- batch:
		return nil
	case <-timer.C:
		if m.logger != nil {
			m.logger.Debug("ssu2 dispatch queue saturated, dropping batch", "peer", routerHashDiagnostic(batch.peer), "items", batch.count)
		}
		if m.metrics != nil {
			m.metrics.AddSSU2DispatchDrops(uint64(batch.count))
		}
		m.releaseDispatchBatch(batch)
		return ErrSSU2DispatchSaturated
	case <-m.contextDone():
		m.releaseDispatchBatch(batch)
		return ErrSSU2Session
	}
}

func (m *SSU2Manager) dispatchLoop(queue chan *ssu2DispatchBatch) {
	defer m.wg.Done()
	for {
		select {
		case batch := <-queue:
			batch.reportDone(m.deliverDispatchBatch(batch))
			m.releaseDispatchBatch(batch)
		case <-m.contextDone():
			m.failQueuedDispatches(queue)
			return
		}
	}
}

func (m *SSU2Manager) deliverDispatchBatch(batch *ssu2DispatchBatch) error {
	for index := range int(batch.count) {
		msg := batch.messageAt(index)
		if err := m.deliverI2NPRecovered(batch.peer, msg); err != nil {
			if m.logger != nil {
				m.logger.Warn("ssu2 i2np delivery failed", "type", msg.Header.Type, "peer", routerHashDiagnostic(batch.peer), "error", err)
			}
			return err
		}
	}
	return nil
}

func (m *SSU2Manager) failQueuedDispatches(queue chan *ssu2DispatchBatch) {
	for {
		select {
		case batch := <-queue:
			batch.reportDone(ErrSSU2Session)
			m.releaseDispatchBatch(batch)
		default:
			return
		}
	}
}

func (m *SSU2Manager) deliverI2NPRecovered(peer foundation.Hash, message foundation.I2NPMessage) (err error) {
	defer ingress.Recover(&err, m.reporter, ingress.BoundarySSU2Packet, nil)
	return m.deliverI2NP(peer, message)
}

func (m *SSU2Manager) deliverI2NP(peer foundation.Hash, message foundation.I2NPMessage) error {
	var (
		bindings TransportBindings
		ctx      context.Context
	)
	if rt := m.runtime.Load(); rt != nil {
		bindings = rt.bindings
		ctx = rt.ctx
	} else {
		m.mu.RLock()
		bindings = m.bindings
		ctx = m.ctx
		m.mu.RUnlock()
	}
	if bindings.HandleI2NPContext == nil {
		return ErrSSU2ManagerConfig
	}
	nowMillis := uint64(bindings.Clock.Now().UnixMilli())
	return bindings.HandleI2NPContext(ctx, peer, message, nowMillis, false)
}

func (m *SSU2Manager) writeTo(packet []byte, remote net.Addr) error {
	return m.writeToContext(context.Background(), packet, remote)
}

func (m *SSU2Manager) writeToContext(ctx context.Context, packet []byte, remote net.Addr) error {
	return m.writeToClass(ctx, packet, remote, ssu2EgressOptions{wait: true})
}

func (m *SSU2Manager) writeToQueued(packet []byte, remote net.Addr) error {
	return m.writeToClass(context.Background(), packet, remote, ssu2EgressOptions{})
}

func (m *SSU2Manager) writeToNonBlocking(packet []byte, remote net.Addr) error {
	return m.writeToClass(context.Background(), packet, remote, ssu2EgressOptions{nonBlocking: true})
}

func (m *SSU2Manager) writeRelayTo(packet []byte, remote net.Addr, flow uint64) error {
	return m.writeRelayToContext(context.Background(), packet, remote, flow)
}

func (m *SSU2Manager) writeRelayToContext(ctx context.Context, packet []byte, remote net.Addr, flow uint64) error {
	return m.writeToClass(ctx, packet, remote, ssu2EgressOptions{relay: true, wait: true, flow: flow})
}

func (m *SSU2Manager) writeToClass(ctx context.Context, packet []byte, remote net.Addr, options ssu2EgressOptions) error {
	_, err := m.writeToClassOutcome(ctx, packet, remote, options)
	return err
}

func (m *SSU2Manager) writeToClassOutcome(ctx context.Context, packet []byte, remote net.Addr, options ssu2EgressOptions) (bool, error) {
	slot, enqueued, err := m.submitEgress(ctx, packet, remote, options)
	if err != nil || slot == nil || !options.wait {
		return enqueued, err
	}
	return m.awaitEgressSlot(ctx, slot)
}

func (m *SSU2Manager) releaseBulkPermit(bulkPermits chan struct{}, held bool) {
	if held && bulkPermits != nil {
		select {
		case <-bulkPermits:
		default:
		}
	}
}

func (m *SSU2Manager) submitEgress(ctx context.Context, packet []byte, remote net.Addr, options ssu2EgressOptions) (*ssu2EgressSlot, bool, error) {
	var (
		free        chan *ssu2EgressSlot
		queue       chan *ssu2EgressSlot
		bulkPermits chan struct{}
		running     bool
		conn        UDPSocket
	)
	if rt := m.runtime.Load(); rt != nil {
		free = rt.egressFree
		queue = rt.egressQueue
		bulkPermits = rt.bulkEgressPermits
		running = m.runtimeRunning(rt)
		conn = rt.conn
	} else {
		m.mu.RLock()
		free = m.egressFree
		queue = m.egressQueue
		bulkPermits = m.bulkEgressPermits
		running = m.runningLocked()
		conn = m.conn
		m.mu.RUnlock()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		m.releaseBulkPermit(bulkPermits, options.bulkHeld)
		return nil, false, err
	}
	if len(packet) == 0 || len(packet) > dataplanessu2.MaxIPv4PacketLen {
		m.releaseBulkPermit(bulkPermits, options.bulkHeld)
		return nil, false, ErrSSU2Session
	}
	endpoint, ok := remote.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		m.releaseBulkPermit(bulkPermits, options.bulkHeld)
		return nil, false, ErrSSU2Session
	}
	addrPort := endpoint.AddrPort()
	if !addrPort.IsValid() {
		m.releaseBulkPermit(bulkPermits, options.bulkHeld)
		return nil, false, ErrSSU2Session
	}
	if !running {
		m.releaseBulkPermit(bulkPermits, options.bulkHeld)
		return nil, false, ErrSSU2Session
	}
	if free == nil || queue == nil {
		m.releaseBulkPermit(bulkPermits, options.bulkHeld)
		if conn != nil {
			if m.metrics != nil {
				m.metrics.AddSSU2SendEnqueuedDatagrams(1)
			}
			n, err := conn.WriteToUDP(packet, net.UDPAddrFromAddrPort(addrPort))
			if err == nil && n == len(packet) {
				if m.metrics != nil {
					m.metrics.AddSSU2SentDatagrams(1)
					m.metrics.AddTransportSentBytes(uint64(n))
				}
				return nil, true, nil
			}
			if m.metrics != nil {
				m.metrics.AddSSU2SendFailedDatagrams(1)
			}
			if err == nil {
				return nil, false, ErrSSU2Session
			}
			return nil, false, err
		}
		return nil, false, ErrSSU2Session
	}

	m.egressMu.RLock()
	slot, err := m.enqueueEgress(ctx, packet, addrPort, options, free, queue, bulkPermits)
	m.egressMu.RUnlock()
	if err != nil {
		return nil, false, err
	}
	return slot, true, nil
}

func (m *SSU2Manager) awaitEgressSlot(ctx context.Context, slot *ssu2EgressSlot) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case err := <-slot.done:
		m.recycleEgressSlot(slot)
		return err == nil, err
	case <-ctx.Done():
		// The egress loop still owns the slot: it must finish the write and
		// report done before the slot can return to the bounded pool.
		go func() {
			<-slot.done
			m.recycleEgressSlot(slot)
		}()
		return true, ctx.Err()
	case <-m.contextDone():
		go func() {
			<-slot.done
			m.recycleEgressSlot(slot)
		}()
		return true, ErrSSU2Session
	}
}

// +checklocksread:m.egressMu
func (m *SSU2Manager) enqueueEgress(ctx context.Context, packet []byte, addr netip.AddrPort, options ssu2EgressOptions, free, queue chan *ssu2EgressSlot, bulkPermits chan struct{}) (*ssu2EgressSlot, error) {
	if err := ctx.Err(); err != nil {
		m.releaseBulkPermit(bulkPermits, options.bulkHeld)
		return nil, err
	}
	var slot *ssu2EgressSlot
	if options.nonBlocking {
		select {
		case slot = <-free:
		default:
			m.releaseBulkPermit(bulkPermits, options.bulkHeld)
			return nil, ErrSSU2SendStalled
		}
	} else {
		select {
		case slot = <-free:
		case <-ctx.Done():
			m.releaseBulkPermit(bulkPermits, options.bulkHeld)
			return nil, ctx.Err()
		case <-m.contextDone():
			m.releaseBulkPermit(bulkPermits, options.bulkHeld)
			return nil, ErrSSU2Session
		}
	}
	copy(slot.data[:], packet)
	slot.length = len(packet)
	slot.addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	slot.zone = 0
	slot.relay = options.relay
	slot.wait = options.wait
	slot.bulk = options.bulkHeld
	slot.flow = options.flow
	if m.egressDrained {
		m.recycleEgressSlot(slot)
		return nil, ErrSSU2Session
	}
	if options.nonBlocking {
		select {
		case queue <- slot:
			if m.metrics != nil {
				m.metrics.AddSSU2SendEnqueuedDatagrams(1)
				m.metrics.IncSSU2EgressQueueDepth()
			}
			return slot, nil
		default:
			m.recycleEgressSlot(slot)
			return nil, ErrSSU2SendStalled
		}
	}
	select {
	case queue <- slot:
		if m.metrics != nil {
			m.metrics.AddSSU2SendEnqueuedDatagrams(1)
			m.metrics.IncSSU2EgressQueueDepth()
		}
		return slot, nil
	case <-ctx.Done():
		m.recycleEgressSlot(slot)
		return nil, ctx.Err()
	case <-m.contextDone():
		m.recycleEgressSlot(slot)
		return nil, ErrSSU2Session
	}
}

func (m *SSU2Manager) recycleEgressSlot(slot *ssu2EgressSlot) {
	if slot == nil {
		return
	}
	wasBulk := slot.bulk
	slot.bulk = false
	clear(slot.data[:slot.length])
	slot.length = 0
	slot.relay = false
	slot.wait = false
	slot.flow = 0
	free := m.egressFree
	bulkPermits := m.bulkEgressPermits
	if rt := m.runtime.Load(); rt != nil {
		free = rt.egressFree
		bulkPermits = rt.bulkEgressPermits
	}
	select {
	case free <- slot:
	case <-m.contextDone():
	}
	if wasBulk && bulkPermits != nil {
		select {
		case <-bulkPermits:
		default:
		}
	}
}

func (m *SSU2Manager) egressLoop() {
	defer m.wg.Done()
	defer m.failQueuedEgress()
	var batchConn ssu2BatchConnection
	if rt := m.runtime.Load(); rt != nil {
		batchConn = rt.batchConn
	} else {
		m.mu.RLock()
		batchConn = m.batchConn
		m.mu.RUnlock()
	}
	if batchConn == nil {
		return
	}
	batch, err := dataplanessu2.NewBatch(ssu2EgressBatchSize, 1)
	if err != nil {
		m.recordSSU2Error(err)
		_ = m.Close()
		return
	}
	packets := batch.Packets()
	var slots [ssu2EgressBatchSize]*ssu2EgressSlot
	for {
		count, ok := m.collectEgressBatch(&slots)
		if !ok {
			return
		}
		remaining := slots[:count]
		shuffleRelaySlots(remaining)
		if !m.flushEgressBatch(batchConn, batch, packets, remaining) {
			return
		}
	}
}

func (m *SSU2Manager) flushEgressBatch(batchConn ssu2BatchConnection, batch *dataplanessu2.Batch, packets []dataplanessu2.Datagram, remaining []*ssu2EgressSlot) bool {
	for len(remaining) > 0 {
		for index, slot := range remaining {
			packets[index] = dataplanessu2.Datagram{Data: slot.data[:], Len: slot.length, Addr: slot.addr, Zone: slot.zone}
		}
		written, writeErr := batchConn.WriteBatchPrefix(batch, len(remaining))
		for index := range len(remaining) {
			packets[index].Data = nil
		}
		written = min(max(written, 0), len(remaining))
		if writeErr == nil && written == len(remaining) {
			m.recordEgressWrite(remaining, written)
			m.completeEgressSlots(remaining, written, nil)
			return true
		}
		if errors.Is(writeErr, net.ErrClosed) {
			m.recordEgressWrite(remaining, written)
			m.completeEgressSlots(remaining, written, writeErr)
			if m.contextErr() == nil {
				m.recordSSU2Error(writeErr)
				_ = m.Close()
			}
			return false
		}
		if written == len(remaining) {
			m.recordEgressWrite(remaining, written)
			m.completeEgressSlots(remaining, written, writeErr)
			return true
		}
		if m.logger != nil {
			m.logger.Debug("ssu2 egress batch write error", "written", written, "count", len(remaining), "error", writeErr)
		}
		handled := remaining[:written+1]
		m.recordEgressWrite(handled, written)
		m.completeEgressSlots(handled, written, writeErr)
		remaining = remaining[written+1:]
	}
	return true
}

func (m *SSU2Manager) collectEgressBatch(slots *[ssu2EgressBatchSize]*ssu2EgressSlot) (int, bool) {
	select {
	case slots[0] = <-m.egressQueue:
	case <-m.contextDone():
		return 0, false
	}
	count := 1
	for count < len(slots) {
		select {
		case slots[count] = <-m.egressQueue:
			count++
		default:
			return count, true
		}
	}
	return count, true
}

func shuffleRelaySlots(slots []*ssu2EgressSlot) {
	if len(slots) < 2 || len(slots) > ssu2EgressBatchSize {
		return
	}
	var relaySlots [ssu2EgressBatchSize]*ssu2EgressSlot
	var relayIndices [ssu2EgressBatchSize]int
	relayCount := 0
	for i, slot := range slots {
		if slot.relay && slot.flow != 0 {
			relaySlots[relayCount] = slot
			relayIndices[relayCount] = i
			relayCount++
		}
	}
	if relayCount < 2 {
		return
	}
	shuffleIndependentRelayRun(relaySlots[:relayCount])
	for i := range relayCount {
		slots[relayIndices[i]] = relaySlots[i]
	}
}

func (m *SSU2Manager) recordEgressWrite(slots []*ssu2EgressSlot, written int) {
	var totalBytes uint64
	for _, slot := range slots[:written] {
		totalBytes += uint64(slot.length)
	}
	if written > 0 {
		m.ioStats.datagramsSent.Add(uint64(written))
		m.ioStats.bytesSent.Add(totalBytes)
	}
	if m.metrics == nil {
		return
	}
	m.metrics.AddSSU2SentDatagrams(uint64(written))
	if written > 1 {
		m.metrics.IncSSU2SendMultiBatches()
	}
	if totalBytes > 0 {
		m.metrics.AddTransportSentBytes(totalBytes)
	}
	if written < len(slots) {
		m.metrics.AddSSU2SendFailedDatagrams(uint64(len(slots) - written))
	}
}

func (m *SSU2Manager) completeEgressSlots(slots []*ssu2EgressSlot, written int, writeErr error) {
	for index, slot := range slots {
		if m.metrics != nil {
			m.metrics.DecSSU2EgressQueueDepth()
		}
		var err error
		switch {
		case index < written:
		case writeErr != nil:
			err = writeErr
		default:
			err = ErrSSU2Session
		}
		if slot.wait {
			slot.done <- err
		} else {
			m.recycleEgressSlot(slot)
		}
		slots[index] = nil
	}
}

func shuffleIndependentRelayRun(slots []*ssu2EgressSlot) {
	if len(slots) < 2 || len(slots) > ssu2EgressBatchSize {
		return
	}
	var flows [ssu2EgressBatchSize]uint64
	flowCount := 0
	for _, slot := range slots {
		known := false
		for index := range flowCount {
			if flows[index] == slot.flow {
				known = true
				break
			}
		}
		if !known {
			flows[flowCount] = slot.flow
			flowCount++
		}
	}
	if flowCount < 2 {
		return
	}
	for index := flowCount - 1; index > 0; index-- {
		limit := ^uint64(0) - (^uint64(0) % uint64(index+1))
		var random uint64
		var err error
		for {
			random, err = randomUint64()
			if err != nil {
				return
			}
			if random < limit {
				break
			}
		}
		swap := int(random % uint64(index+1))
		flows[index], flows[swap] = flows[swap], flows[index]
	}
	var shuffled [ssu2EgressBatchSize]*ssu2EgressSlot
	output := 0
	for flowIndex := range flowCount {
		for _, slot := range slots {
			if slot.flow == flows[flowIndex] {
				shuffled[output] = slot
				output++
			}
		}
	}
	copy(slots, shuffled[:len(slots)])
}

func (m *SSU2Manager) failQueuedEgress() {
	m.egressMu.Lock()
	defer m.egressMu.Unlock()
	m.egressDrained = true
	for {
		select {
		case slot := <-m.egressQueue:
			if slot != nil {
				if m.metrics != nil {
					m.metrics.DecSSU2EgressQueueDepth()
				}
				if slot.wait {
					slot.done <- ErrSSU2Session
				} else {
					m.recycleEgressSlot(slot)
				}
				if m.metrics != nil {
					m.metrics.AddSSU2SendFailedDatagrams(1)
				}
			}
		default:
			return
		}
	}
}
