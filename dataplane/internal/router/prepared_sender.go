package router

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/cryptography"
	dataplanedatagram "gosuda.org/ivnp/dataplane/internal/datagram"
	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/internal/wire"
	"gosuda.org/ivnp/observability"
)

type MessageIDSource func() (uint32, error)

type PreparedTunnelWriter interface {
	SendBlockPrepared(context.Context, dataplanetunnel.CircuitToken, dataplanetunnel.Block) error
}

type PreparedRouteSenderConfig struct {
	Owner         foundation.Hash
	Garlic        *dataplanegarlic.SessionManager
	Ratchet       *dataplanegarlic.RatchetManager
	Tunnels       PreparedTunnelWriter
	Now           func() uint64
	NextID        MessageIDSource
	Limiter       *DestinationBandwidthLimiter
	Metrics       *observability.Registry
	Logger        *slog.Logger
	RouteCapacity int
}

type PreparedRouteSender struct {
	garlic   *dataplanegarlic.SessionManager
	ratchet  *dataplanegarlic.RatchetManager
	tunnels  PreparedTunnelWriter
	now      func() uint64
	nextID   MessageIDSource
	closedCh chan struct{}
	sendGate chan struct{}
	limiter  *DestinationBandwidthLimiter
	metrics  *observability.Registry
	logger   *slog.Logger
	// +checklocks:routesMu
	routes map[foundation.Hash]*preparedRouteEntry
	// +checklocks:routesMu
	probes map[uint64]*preparedRouteEntry
	// +checklocks:routesMu
	retiring map[*preparedRouteEntry]struct{}
	localLS  atomic.Pointer[localLeaseSetSnapshot]
	// +checklocks:replyBarrierMu
	replyBarriers map[foundation.Hash]*RatchetReplyBarrier

	// +checklocks:routesMu
	generation        uint64
	routeCapacity     int
	lifecycleMu       sync.RWMutex
	routesMu          sync.RWMutex
	replyBarrierMu    sync.Mutex
	closeOnce         sync.Once
	replyBarrierCount atomic.Int32
	owner             foundation.Hash
	// +checklocks:lifecycleMu
	released bool

	_            parallelism.CacheLinePad
	routeClock   atomic.Uint64
	lastClockSec atomic.Uint64
}

func NewPreparedRouteSender(config PreparedRouteSenderConfig) (*PreparedRouteSender, error) {
	missingIdentityOrClock := config.Owner == (foundation.Hash{}) || config.Now == nil
	missingExecution := config.Tunnels == nil || (config.Garlic == nil && config.Ratchet == nil)
	if missingIdentityOrClock || missingExecution || config.RouteCapacity < 0 {
		return nil, ErrDataPlaneConfig
	}
	if config.NextID == nil {
		config.NextID = RandomMessageID
	}
	if config.RouteCapacity == 0 {
		config.RouteCapacity = 64
	}
	s := &PreparedRouteSender{
		owner: config.Owner, garlic: config.Garlic, ratchet: config.Ratchet, tunnels: config.Tunnels,
		now: config.Now, nextID: config.NextID, limiter: config.Limiter, metrics: config.Metrics, logger: config.Logger,
		closedCh: make(chan struct{}),
		sendGate: make(chan struct{}, parallelism.CPUs()),
		routes:   make(map[foundation.Hash]*preparedRouteEntry, config.RouteCapacity), probes: make(map[uint64]*preparedRouteEntry, config.RouteCapacity), routeCapacity: config.RouteCapacity, generation: 1,
		retiring:      make(map[*preparedRouteEntry]struct{}, config.RouteCapacity),
		replyBarriers: make(map[foundation.Hash]*RatchetReplyBarrier, config.RouteCapacity),
	}
	return s, nil
}

// BeginRelease signals closedCh and aborts active ratchet reply barriers
// without taking lifecycleMu, unblocking in-flight sends before callers join
// preparation workers and invoke ReleaseSensitive.
func (s *PreparedRouteSender) BeginRelease() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.closedCh != nil {
			close(s.closedCh)
		}
	})
	s.replyBarrierMu.Lock()
	barriers := s.replyBarriers
	s.replyBarriers = nil
	s.replyBarrierCount.Store(0)
	s.replyBarrierMu.Unlock()
	for _, b := range barriers {
		b.Complete(ErrDataPlaneConfig)
	}
}

// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) ReleaseSensitive() {
	if s == nil {
		return
	}
	// Close closedCh before acquiring lifecycleMu.Lock so any waiter blocked
	// inside waitRatchetReply or acquireSendPermit unblocks immediately without
	// deadlocking teardown.
	s.BeginRelease()
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.released {
		return
	}
	s.released = true
	if snap := s.localLS.Swap(nil); snap != nil {
		clear(snap.raw)
	}
	s.routesMu.Lock()
	routes := s.routes
	s.routes = nil
	probes := s.probes
	s.probes = nil
	retiring := s.retiring
	s.retiring = nil
	s.routesMu.Unlock()
	for _, route := range routes {
		route.retire()
	}
	for _, probe := range probes {
		probe.retire()
	}
	for route := range retiring {
		route.retire()
	}
}

// MaintainScratch is retained for control-plane maintenance compatibility;
// send scratch buffers are leased from the global slab pool rather than held
// per sender.
func (s *PreparedRouteSender) MaintainScratch() {}

// RetireSilentRoute requests a fresh outbound handshake only if this receipt
// retired the installation. Silence does not invalidate the peer's replies.
//
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.routesMu
func (s *PreparedRouteSender) RetireSilentRoute(receipt PreparedRouteReceipt) bool {
	if !s.RetireUnresponsiveRoute(receipt) {
		return false
	}
	if s.ratchet == nil || receipt.Legacy {
		return true
	}
	// A replacement may have been installed since the detach. Do not change
	// its peer state, and exclude installation while scheduling the refresh.
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	if !s.released && s.generation == receipt.Generation && s.routes[receipt.Remote] == nil {
		s.ratchet.RefreshOutbound(receipt.Remote)
	}
	return true
}

func (s *PreparedRouteSender) RetireRatchetPeer(peer foundation.Hash) {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if !s.released && s.ratchet != nil {
		s.ratchet.RetirePeer(peer)
	}
}

func (s *PreparedRouteSender) BandwidthSnapshot() DestinationBandwidthSnapshot {
	if s == nil || s.limiter == nil {
		return DestinationBandwidthSnapshot{}
	}
	return s.limiter.Snapshot()
}
func (s *PreparedRouteSender) SendTunnel(ctx context.Context, delivery dataplanestreamingtunnel.Delivery) error {
	_, err := s.sendTunnel(ctx, delivery, nil)
	return err
}

// SendTunnelWithReceipt resolves the active route, snapshots its receipt under
// routesMu.RLock, and transmits delivery in a single L4 lock acquisition. When
// sending fails after route acquisition, the acquired receipt is still returned
// so control-plane callers can retire the failed installation.
func (s *PreparedRouteSender) SendTunnelWithReceipt(ctx context.Context, delivery dataplanestreamingtunnel.Delivery) (PreparedRouteReceipt, error) {
	return s.sendTunnel(ctx, delivery, nil)
}

// SendTunnelOnRoute rejects replacement rather than sending a handshake on an
// installation different from the one its feedback can retire.
func (s *PreparedRouteSender) SendTunnelOnRoute(ctx context.Context, delivery dataplanestreamingtunnel.Delivery, receipt PreparedRouteReceipt) error {
	_, err := s.sendTunnel(ctx, delivery, &receipt)
	return err
}

func (s *PreparedRouteSender) sendTunnel(ctx context.Context, delivery dataplanestreamingtunnel.Delivery, receipt *PreparedRouteReceipt) (PreparedRouteReceipt, error) {
	if s == nil || delivery.Protocol == 0 {
		return PreparedRouteReceipt{}, dataplanestreamingtunnel.ErrTunnelProtocol
	}
	// Wait for any pending ECIES NewSessionReply before acquiring lifecycleMu.RLock
	// so ReleaseSensitive can never deadlock behind a stalled reply goroutine.
	if err := s.waitRatchetReply(ctx, delivery.To); err != nil {
		return PreparedRouteReceipt{}, err
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return PreparedRouteReceipt{}, ErrDataPlaneConfig
	}
	if delivery.From != s.owner {
		return PreparedRouteReceipt{}, ErrGarlicDestination
	}

	if len(delivery.Payload) > foundation.I2NPI2PDMaxPayload-4-destinationDataHeaderLen {
		return PreparedRouteReceipt{}, foundation.I2NPErrPayloadTooLarge
	}
	var (
		entry    *preparedRouteEntry
		acquired PreparedRouteReceipt
		err      error
	)
	if receipt != nil && receipt.probe {
		if receipt.Remote != delivery.To {
			return PreparedRouteReceipt{}, ErrPreparedRouteMissing
		}
		entry, err = s.acquireProbeRoute(*receipt)
		acquired = *receipt
	} else {
		entry, acquired, err = s.acquireRoute(delivery.To)
	}
	if err != nil {
		return PreparedRouteReceipt{}, err
	}
	defer entry.release()
	if receipt != nil && (!receipt.matches(s.owner, entry) || receipt.Remote != delivery.To) {
		return PreparedRouteReceipt{}, ErrPreparedRouteMissing
	}
	route := &entry.route
	if s.limiter != nil {
		if err := s.limiter.waitWithCancel(ctx, s.closedCh, uint64(len(delivery.Payload))); err != nil {
			return acquired, err
		}
	}
	now := s.now()
	routeExpires := s.effectiveExpires(entry)
	expires := min(saturatingAdd(now, dataPlaneEnvelopeLifetime), routeExpires)
	lsRaw, lsIsLS2, lsGen := s.activeLocalLeaseSet(route)
	permitHeld, err := s.acquireSendPermit(ctx)
	if err != nil {
		return acquired, err
	}
	defer s.releaseSendPermit(&permitHeld)
	var (
		encoded        []byte
		frameLease     *pool.Lease
		sentLSGen      uint64
		usedNewSession bool
		dhSyncGen      uint64
	)
	if !route.Legacy {
		encoded, frameLease, sentLSGen, usedNewSession, dhSyncGen, err = s.encryptAndFrameRatchetDelivery(entry, route, delivery, lsRaw, lsIsLS2, lsGen, now, expires)
	} else {
		if delivery.Protocol == dataplanedatagram.ProtocolSessionDatagram {
			s.releaseSendPermit(&permitHeld)
			return acquired, ErrUnsupportedEncryption
		}
		encoded, frameLease, err = s.encryptAndFrameLegacyDelivery(route, delivery, lsRaw, now, expires)
	}
	s.releaseSendPermit(&permitHeld)
	if err != nil {
		return acquired, err
	}
	defer frameLease.Release()
	unreliable := !route.Legacy && !usedNewSession && sentLSGen == 0 &&
		(delivery.Protocol == dataplanedatagram.ProtocolSessionDatagram || delivery.Protocol == dataplanedatagram.ProtocolDatagram3)
	err = s.sendFramedTo(ctx, route, routeExpires, encoded, unreliable)
	if err == nil {
		if sentLSGen > 0 {
			advanceAtomicUint64(&entry.lastSentLS2Gen, sentLSGen)
			advanceAtomicUint64(&entry.lastSentLS2At, now)
		}
		if dhSyncGen > 0 {
			s.maybeSendRatchetDHSync(ctx, entry, route, delivery.To, dhSyncGen, now, expires, routeExpires)
		}
		if s.metrics != nil {
			s.metrics.IncGarlicTunnelClovesForwarded()
		}
	}
	if err != nil && s.logger != nil {
		s.logger.Debug("streaming Garlic send failed", "target", foundation.EncodeI2PBase64(delivery.To[:]), "error", err)
	}
	return acquired, err
}

const (
	// datagramLS2RefreshInterval periodically re-bundles the active LeaseSet2 on
	// unreliable repliable datagrams (Datagram1/2/3, DirectControl) so single
	// packet loss during LeaseSet rotation never starves LocalOnly peers.
	datagramLS2RefreshInterval = 30_000

	// datagramOmitNextKeyPayloadThreshold decouples ECIES DH-ratchet NextKey
	// blocks (+38/+76 B) from large unreliable Protocol 241 datagrams so bulk
	// VPN payloads stay under the 1250 B shaped VQUIC ceiling.
	datagramOmitNextKeyPayloadThreshold = 900

	// datagramDHSyncIntervalMs rate-limits retries for the same DH-ratchet
	// generation when NextKey blocks are deferred from bulk datagrams.
	datagramDHSyncIntervalMs = 100

	// datagramDHSyncMinFloorMs enforces a global per-peer floor (<= 100/s)
	// even across distinct DH-ratchet generations to prevent adversarial
	// reverse-DH sync floods.
	datagramDHSyncMinFloorMs = 10
)

func (s *PreparedRouteSender) maybeSendRatchetDHSync(
	ctx context.Context,
	entry *preparedRouteEntry,
	route *PreparedRoute,
	peer foundation.Hash,
	dhSyncGen, now, expires, routeExpires uint64,
) {
	if s == nil || s.ratchet == nil || dhSyncGen == 0 {
		return
	}
	for {
		prevAt := entry.lastDHSyncAt.Load()
		prevGen := entry.lastDHSyncGen.Load()
		minGap := uint64(datagramDHSyncIntervalMs)
		if dhSyncGen > prevGen {
			minGap = datagramDHSyncMinFloorMs
		}
		if prevAt > 0 && now < prevAt+minGap {
			return
		}
		if entry.lastDHSyncAt.CompareAndSwap(prevAt, now) {
			advanceAtomicUint64(&entry.lastDHSyncGen, dhSyncGen)
			break
		}
	}
	const headroom = foundation.I2NPStandardHeaderLen + 4
	var plain [2 * 38]byte
	syncLease, syncBuf, ok := acquirePlainLease(headroom + 256)
	if !ok {
		return
	}
	defer syncLease.ReleaseSensitive()
	encrypted, err := s.ratchet.EncryptExistingWithScratch(
		syncBuf[headroom:], plain[:], peer, nil, dataplanegarlic.RatchetOptions{}, now,
	)
	clear(plain[:])
	if err != nil {
		return
	}
	syncEncoded, err := s.finalizeFramedGarlic(syncBuf, len(encrypted), expires)
	if err != nil {
		return
	}
	_ = s.sendFramedTo(ctx, route, routeExpires, syncEncoded, false)
}

func (s *PreparedRouteSender) encryptAndFrameRatchetDelivery(
	entry *preparedRouteEntry,
	route *PreparedRoute,
	delivery dataplanestreamingtunnel.Delivery,
	lsRaw []byte,
	lsIsLS2 bool,
	lsGen, now, expires uint64,
) ([]byte, *pool.Lease, uint64, bool, uint64, error) {
	if s.ratchet == nil {
		return nil, nil, 0, false, 0, ErrUnsupportedEncryption
	}
	repliable := destinationProtocolRepliable(delivery.Protocol)
	hasLS2 := lsIsLS2 && len(lsRaw) != 0
	basePayloadLen := 3 + 1 + foundation.HashLength + 9 + 4 + destinationDataHeaderLen + len(delivery.Payload)
	lsCloveLen := 3 + 1 + 9 + len(lsRaw)
	lastLS2Gen := entry.lastSentLS2Gen.Load()
	lastLS2At := entry.lastSentLS2At.Load()
	periodicDatagramRefresh := repliable && delivery.Protocol != dataplanestreamingtunnel.ProtocolStreaming &&
		lastLS2At > 0 && now >= lastLS2At+datagramLS2RefreshInterval
	needsLSRefresh := lsGen > 0 && (lastLS2Gen < lsGen || periodicDatagramRefresh)
	bundleInPayload, bundleInPrefix := decideLS2Bundling(
		hasLS2,
		shouldForceBundleRatchetLeaseSet(delivery),
		needsLSRefresh,
		repliable,
		basePayloadLen, lsCloveLen, uint16(route.KeyType),
	)

	payloadLen := basePayloadLen
	var bundleRaw []byte
	if bundleInPayload {
		payloadLen += lsCloveLen
		bundleRaw = lsRaw
	}
	prefixLen := 0
	if bundleInPrefix {
		prefixLen = lsCloveLen
	}
	const (
		headroom            = foundation.I2NPStandardHeaderLen + 4
		maxGarlicCiphertext = foundation.I2NPI2PDMaxPayload - 4
	)
	if !repliable {
		if payloadLen > foundation.I2NPI2PDMaxPayload {
			return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
		}
		unboundKeyType := route.KeyType
		unboundKeyData := route.KeyData
		if route.HasUnboundX25519 {
			unboundKeyType = foundation.CryptoX25519
			unboundKeyData = route.UnboundKeyData[:]
		}
		packetLen, _, err := dataplanegarlic.RatchetEncryptBufferSizes(payloadLen, uint16(unboundKeyType))
		if err != nil {
			return nil, nil, 0, false, 0, err
		}
		if packetLen > maxGarlicCiphertext {
			return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
		}
		const dateTimeLen = 7
		plainLease, plainBuf, ok := acquirePlainLease(dateTimeLen + payloadLen)
		if !ok {
			return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
		}
		defer plainLease.ReleaseSensitiveBytes(len(plainBuf))

		ratchetPayload, writeErr := s.writeRatchetPayloadTo(plainBuf[dateTimeLen:], delivery, expires, bundleRaw)
		if writeErr != nil {
			return nil, nil, 0, false, 0, writeErr
		}
		frameLease, frameBuf, ok := acquirePlainLease(headroom + packetLen)
		if !ok {
			return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
		}
		encrypted, encErr := s.ratchet.EncryptUnboundWithScratch(
			frameBuf[headroom:headroom+packetLen], plainBuf,
			unboundKeyData, uint16(unboundKeyType), ratchetPayload, now,
		)
		if encErr != nil {
			frameLease.ReleaseSensitive()
			return nil, nil, 0, false, 0, encErr
		}
		encoded, frameErr := s.finalizeFramedGarlic(frameBuf, len(encrypted), expires)
		if frameErr != nil {
			frameLease.ReleaseSensitive()
			return nil, nil, 0, false, 0, frameErr
		}
		return encoded, frameLease, 0, true, 0, nil
	}

	// Any repliable payload whose plaintext alone cannot fit even an
	// ExistingSession (8B tag + 16B AEAD overhead) can never fit I2NPI2PDMaxPayload-4.
	if payloadLen > maxGarlicCiphertext-24 {
		return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
	}
	// When a repliable delivery (including forceBundle SYN) cannot fit
	// a NewSession with its mandatory LS2 clove under maxGarlicCiphertext,
	// require an established session so cold peers fail before mutating ratchet
	// state or emitting an LS2-less NewSession.
	newSessionTooLarge := prefixLen+payloadLen > foundation.I2NPI2PDMaxPayload
	if !newSessionTooLarge {
		nsPacketLen, _, szErr := dataplanegarlic.RatchetEncryptBufferSizes(prefixLen+payloadLen, uint16(route.KeyType))
		newSessionTooLarge = szErr != nil || nsPacketLen > maxGarlicCiphertext
	}
	requireExistingSession := (hasLS2 && !bundleInPayload && !bundleInPrefix) || newSessionTooLarge
	packetLen, plainLen, err := dataplanegarlic.RatchetExistingBufferSizes(payloadLen)
	if err != nil {
		return nil, nil, 0, false, 0, err
	}
	dstLen := min(packetLen, maxGarlicCiphertext)

	ratchetLease, ratchetBuf, ok := acquirePlainLease(payloadLen)
	if !ok {
		return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
	}
	defer ratchetLease.ReleaseSensitiveBytes(len(ratchetBuf))

	ratchetPayload, err := s.writeRatchetPayloadTo(ratchetBuf, delivery, expires, bundleRaw)
	if err != nil {
		return nil, nil, 0, false, 0, err
	}

	omitNextKey := delivery.Protocol == dataplanedatagram.ProtocolSessionDatagram &&
		len(delivery.Payload) > datagramOmitNextKeyPayloadThreshold && !bundleInPayload
	var (
		plainLease *pool.Lease
		plainBuf   []byte
	)
	if !omitNextKey {
		plainLease, plainBuf, ok = acquirePlainLease(plainLen)
		if !ok {
			return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
		}
	}
	defer func() {
		if plainLease != nil {
			plainLease.ReleaseSensitiveBytes(len(plainBuf))
		}
	}()

	frameLease, frameBuf, ok := acquirePlainLease(headroom + dstLen)
	if !ok {
		return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
	}
	tryEncryptExisting := func() ([]byte, uint64, error) {
		if omitNextKey {
			return s.ratchet.TryEncryptExistingDisjointNoNextKey(
				frameBuf[headroom:headroom+dstLen], nil,
				delivery.To, ratchetPayload, now,
			)
		}
		out, encErr := s.ratchet.TryEncryptExistingDisjoint(
			frameBuf[headroom:headroom+dstLen], plainBuf,
			delivery.To, ratchetPayload, now,
		)
		return out, 0, encErr
	}
	var encrypted []byte
	var usedNewSession bool
	var dhSyncGen uint64
	if requireExistingSession {
		encrypted, dhSyncGen, err = tryEncryptExisting()
		if errors.Is(err, dataplanegarlic.ErrRatchetNoSession) {
			frameLease.ReleaseSensitive()
			return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
		}
	} else {
		// Try ExistingSession first so steady-state packets take only a single
		// RatchetManager shard lock and skip RandomMessageID + prefix lease work.
		encrypted, dhSyncGen, err = tryEncryptExisting()
		if errors.Is(err, dataplanegarlic.ErrRatchetNoSession) {
			plainLease, plainBuf, frameLease, frameBuf, dstLen, err = ensureRatchetNewSessionLeases(
				plainLease, plainBuf, frameLease,
				headroom, maxGarlicCiphertext, prefixLen+payloadLen, uint16(route.KeyType),
			)
			if err != nil {
				return nil, nil, 0, false, 0, err
			}
			var newSessionPrefix []byte
			if bundleInPrefix {
				storeID, idErr := s.id()
				if idErr != nil {
					frameLease.ReleaseSensitive()
					return nil, nil, 0, false, 0, idErr
				}
				lsPrefixLease, lsPrefixBuf, ok := acquirePlainLease(lsCloveLen)
				if !ok {
					frameLease.ReleaseSensitive()
					return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
				}
				defer lsPrefixLease.ReleaseSensitiveBytes(len(lsPrefixBuf))
				newSessionPrefix, err = appendRatchetGarlicClove(lsPrefixBuf, dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, foundation.I2NPMessage{
					Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: storeID, Expiration: expires},
					Payload: lsRaw,
				})
				if err != nil {
					frameLease.ReleaseSensitive()
					return nil, nil, 0, false, 0, err
				}
			}
			encrypted, usedNewSession, err = s.ratchet.EncryptWithNewSessionPrefix(
				frameBuf[headroom:headroom+dstLen], plainBuf,
				delivery.To, route.KeyData, uint16(route.KeyType), newSessionPrefix, ratchetPayload, now,
			)
		}
	}
	if err != nil {
		frameLease.ReleaseSensitive()
		if errors.Is(err, wire.ErrShortBuffer) || errors.Is(err, cryptography.ErrDestination) {
			return nil, nil, 0, false, 0, foundation.I2NPErrPayloadTooLarge
		}
		return nil, nil, 0, false, 0, err
	}
	encoded, err := s.finalizeFramedGarlic(frameBuf, len(encrypted), expires)
	if err != nil {
		frameLease.ReleaseSensitive()
		return nil, nil, 0, false, 0, err
	}
	bundledLS2 := bundleInPayload || (bundleInPrefix && usedNewSession)
	if lsGen > 0 && bundledLS2 {
		return encoded, frameLease, lsGen, usedNewSession, dhSyncGen, nil
	}
	return encoded, frameLease, 0, usedNewSession, dhSyncGen, nil
}

func ensureRatchetNewSessionLeases(
	plainLease *pool.Lease,
	plainBuf []byte,
	frameLease *pool.Lease,
	headroom, maxGarlicCiphertext, totalPlainLen int,
	keyType uint16,
) (*pool.Lease, []byte, *pool.Lease, []byte, int, error) {
	// No active ExistingSession was present: release tight ExistingSession
	// leases and re-acquire full NewSession-sized leases.
	if plainLease != nil {
		plainLease.ReleaseSensitiveBytes(len(plainBuf))
	}
	if frameLease != nil {
		frameLease.ReleaseSensitive()
	}
	nsPacketLen, nsPlainLen, szErr := dataplanegarlic.RatchetEncryptBufferSizes(totalPlainLen, keyType)
	if szErr != nil {
		return nil, nil, nil, nil, 0, szErr
	}
	dstLen := min(nsPacketLen, maxGarlicCiphertext)
	var ok bool
	plainLease, plainBuf, ok = acquirePlainLease(nsPlainLen)
	if !ok {
		return nil, nil, nil, nil, 0, foundation.I2NPErrPayloadTooLarge
	}
	var frameBuf []byte
	frameLease, frameBuf, ok = acquirePlainLease(headroom + dstLen)
	if !ok {
		plainLease.ReleaseSensitiveBytes(len(plainBuf))
		return nil, nil, nil, nil, 0, foundation.I2NPErrPayloadTooLarge
	}
	return plainLease, plainBuf, frameLease, frameBuf, dstLen, nil
}

func decideLS2Bundling(hasLS2, forceBundle, needsLSRefresh, repliable bool, basePayloadLen, lsCloveLen int, keyType uint16) (bundleInPayload, bundleInPrefix bool) {
	if !hasLS2 {
		return false, false
	}
	if forceBundle {
		return true, false
	}
	if !repliable {
		return false, false
	}
	pktWithLS, _, szErr := dataplanegarlic.RatchetEncryptBufferSizes(basePayloadLen+lsCloveLen, keyType)
	if szErr != nil || pktWithLS > foundation.I2NPI2PDMaxPayload-4 {
		return false, false
	}
	if needsLSRefresh {
		return true, false
	}
	return false, true
}

func (s *PreparedRouteSender) encryptAndFrameLegacyDelivery(
	route *PreparedRoute,
	delivery dataplanestreamingtunnel.Delivery,
	lsRaw []byte,
	now, expires uint64,
) ([]byte, *pool.Lease, error) {
	if s.garlic == nil {
		return nil, nil, ErrUnsupportedEncryption
	}
	cloves := [2]dataplanegarlic.Clove{{Delivery: dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryDestination}, Message: foundation.I2NPMessage{Payload: delivery.Payload}}}
	cloveCount := 1
	var legacyLS []byte
	if shouldBundleLeaseSet(delivery) && len(lsRaw) != 0 {
		legacyLS = lsRaw
		cloves[1] = dataplanegarlic.Clove{Delivery: dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, Message: foundation.I2NPMessage{Payload: legacyLS}}
		cloveCount++
	}
	cloveLen, err := dataplanegarlic.CloveSetEncodedLen(cloves[:cloveCount])
	if err != nil {
		return nil, nil, err
	}
	dataLease, dataBuf, ok := acquirePlainLease(4 + destinationDataHeaderLen + len(delivery.Payload))
	if !ok {
		return nil, nil, foundation.I2NPErrPayloadTooLarge
	}
	defer dataLease.ReleaseSensitive()

	cloveLease, cloveBuf, ok := acquirePlainLease(cloveLen + 4 + destinationDataHeaderLen)
	if !ok {
		return nil, nil, foundation.I2NPErrPayloadTooLarge
	}
	defer cloveLease.ReleaseSensitive()

	cloveSet, err := s.destinationCloveSetWithLeaseSetTo(cloveBuf, dataBuf, delivery, expires, legacyLS)
	if err != nil {
		return nil, nil, err
	}
	packetLen, err := s.garlic.EncryptBufferSize(len(cloveSet))
	if err != nil {
		return nil, nil, err
	}
	const headroom = foundation.I2NPStandardHeaderLen + 4
	frameLease, frameBuf, ok := acquirePlainLease(headroom + packetLen)
	if !ok {
		return nil, nil, foundation.I2NPErrPayloadTooLarge
	}
	encrypted, err := s.garlic.Encrypt(frameBuf[headroom:headroom+packetLen], delivery.To, route.LegacyKey, cloveSet, now)
	if err != nil {
		frameLease.ReleaseSensitive()
		return nil, nil, err
	}
	encoded, err := s.finalizeFramedGarlic(frameBuf, len(encrypted), expires)
	if err != nil {
		frameLease.ReleaseSensitive()
		return nil, nil, err
	}
	return encoded, frameLease, nil
}

func (s *PreparedRouteSender) activeLocalLeaseSet(route *PreparedRoute) ([]byte, bool, uint64) {
	if snap := s.localLS.Load(); snap != nil && len(snap.raw) != 0 {
		return snap.raw, snap.leaseSet2, snap.generation
	}
	if route == nil || len(route.LocalLeaseSet) == 0 {
		return nil, false, 0
	}
	return route.LocalLeaseSet, route.LocalLeaseSet2, route.Generation
}
func (s *PreparedRouteSender) SendRatchetReply(ctx context.Context, target foundation.Hash, packet []byte) error {
	return s.sendRatchetReply(ctx, target, packet, nil)
}

// SendRatchetReplyOnRoute admits only the installation identified by receipt.
func (s *PreparedRouteSender) SendRatchetReplyOnRoute(ctx context.Context, target foundation.Hash, packet []byte, receipt PreparedRouteReceipt) error {
	return s.sendRatchetReply(ctx, target, packet, &receipt)
}

func (s *PreparedRouteSender) sendRatchetReply(ctx context.Context, target foundation.Hash, packet []byte, receipt *PreparedRouteReceipt) error {
	if s == nil || len(packet) == 0 {
		return ErrGarlicPacket
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return ErrDataPlaneConfig
	}
	entry, _, err := s.acquireRoute(target)
	if err != nil {
		return err
	}
	defer entry.release()
	if receipt != nil && (!receipt.matches(s.owner, entry) || receipt.Remote != target) {
		return ErrPreparedRouteMissing
	}
	route := &entry.route
	if route.Legacy {
		return ErrUnsupportedEncryption
	}
	if s.limiter != nil {
		if err := s.limiter.waitWithCancel(ctx, s.closedCh, uint64(len(packet))); err != nil {
			return err
		}
	}
	permitHeld, err := s.acquireSendPermit(ctx)
	if err != nil {
		return err
	}
	defer s.releaseSendPermit(&permitHeld)
	routeExpires := s.effectiveExpires(entry)
	encoded, frameLease, err := s.frameEncrypted(packet, min(saturatingAdd(s.now(), dataPlaneEnvelopeLifetime), routeExpires))
	s.releaseSendPermit(&permitHeld)
	if err != nil {
		return err
	}
	defer frameLease.Release()
	return s.sendFramedTo(ctx, route, routeExpires, encoded, false)
}

// +checklocksread:s.lifecycleMu
func (s *PreparedRouteSender) acquireSendPermit(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if s.closedCh != nil {
		select {
		case <-s.closedCh:
			return false, ErrDataPlaneConfig
		default:
		}
	}
	if s.sendGate == nil {
		return false, nil
	}
	select {
	case s.sendGate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-s.sendGate
			return false, err
		}
		if s.closedCh != nil {
			select {
			case <-s.closedCh:
				<-s.sendGate
				return false, ErrDataPlaneConfig
			default:
			}
		}
		return true, nil
	case <-s.closedCh:
		return false, ErrDataPlaneConfig
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func (s *PreparedRouteSender) releaseSendPermit(held *bool) {
	if held != nil && *held {
		*held = false
		<-s.sendGate
	}
}

func (s *PreparedRouteSender) finalizeFramedGarlic(frameBuf []byte, encryptedLen int, expires uint64) ([]byte, error) {
	if encryptedLen > foundation.I2NPI2PDMaxPayload-4 {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	garlicPayloadLen := 4 + encryptedLen
	encodedLen := foundation.I2NPStandardHeaderLen + garlicPayloadLen
	if len(frameBuf) < encodedLen {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	encoded := frameBuf[:encodedLen]
	garlicPayload := encoded[foundation.I2NPStandardHeaderLen:]
	binary.BigEndian.PutUint32(garlicPayload, uint32(encryptedLen))
	garlicID, err := s.id()
	if err != nil {
		return nil, err
	}
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: garlicID, Expiration: expires}, Payload: garlicPayload}
	if _, err = message.MarshalTo(encoded); err != nil {
		return nil, err
	}
	return encoded, nil
}

func (s *PreparedRouteSender) frameEncrypted(encrypted []byte, expires uint64) ([]byte, *pool.Lease, error) {
	if len(encrypted) > foundation.I2NPI2PDMaxPayload-4 {
		return nil, nil, foundation.I2NPErrPayloadTooLarge
	}
	garlicPayloadLen := 4 + len(encrypted)
	encodedLen := foundation.I2NPStandardHeaderLen + garlicPayloadLen
	frameLease, ok := pool.AcquireLease(encodedLen)
	if !ok {
		return nil, nil, foundation.I2NPErrPayloadTooLarge
	}
	encoded, ok := frameLease.Bytes(encodedLen)
	if !ok {
		frameLease.Release()
		return nil, nil, foundation.I2NPErrPayloadTooLarge
	}
	copy(encoded[foundation.I2NPStandardHeaderLen+4:], encrypted)
	framed, err := s.finalizeFramedGarlic(encoded, len(encrypted), expires)
	if err != nil {
		frameLease.ReleaseSensitive()
		return nil, nil, err
	}
	return framed, frameLease, nil
}
func (s *PreparedRouteSender) sendFramedTo(ctx context.Context, route *PreparedRoute, routeExpires uint64, encoded []byte, unreliable bool) error {
	if routeExpires <= s.now() {
		return ErrPreparedRouteMissing
	}
	return s.tunnels.SendBlockPrepared(ctx, route.Circuit, dataplanetunnel.Block{Delivery: dataplanetunnel.DeliveryTunnel, Gateway: route.Gateway, TunnelID: route.TunnelID, Data: encoded, Unreliable: unreliable})
}
func (s *PreparedRouteSender) destinationCloveSetTo(set, dataPayload []byte, delivery dataplanestreamingtunnel.Delivery, expires uint64, route *PreparedRoute) ([]byte, error) {
	var localLS []byte
	if shouldBundleLeaseSet(delivery) && route != nil {
		localLS = route.LocalLeaseSet
	}
	return s.destinationCloveSetWithLeaseSetTo(set, dataPayload, delivery, expires, localLS)
}

func (s *PreparedRouteSender) destinationCloveSetWithLeaseSetTo(set, dataPayload []byte, delivery dataplanestreamingtunnel.Delivery, expires uint64, localLeaseSet []byte) ([]byte, error) {
	dataPayload, err := marshalDestinationDataTo(dataPayload, delivery)
	if err != nil {
		return nil, err
	}
	dataID, err := s.id()
	if err != nil {
		return nil, err
	}
	cloveID, err := s.id()
	if err != nil {
		return nil, err
	}
	cloves := [2]dataplanegarlic.Clove{}
	cloveCount := 0
	if len(localLeaseSet) != 0 {
		storePayload := localLeaseSet
		storeID, idErr := s.id()
		if idErr != nil {
			return nil, idErr
		}
		storeCloveID, idErr := s.id()
		if idErr != nil {
			return nil, idErr
		}
		cloves[cloveCount] = dataplanegarlic.Clove{
			Delivery:   dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal},
			Message:    foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: storeID, Expiration: expires}, Payload: storePayload},
			ID:         storeCloveID,
			Expiration: expires,
		}
		cloveCount++
	}
	cloves[cloveCount] = dataplanegarlic.Clove{
		Delivery:   dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryDestination, To: delivery.To},
		Message:    foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPData, ID: dataID, Expiration: expires}, Payload: dataPayload},
		ID:         cloveID,
		Expiration: expires,
	}
	cloveCount++
	length, err := dataplanegarlic.CloveSetEncodedLen(cloves[:cloveCount])
	if err != nil || len(set) < length {
		if err ==
			nil {
			err = foundation.I2NPErrPayloadTooLarge
		}

		return nil, err
	}
	setID, err := s.id()
	if err != nil {
		return nil, err
	}
	if _, err = dataplanegarlic.MarshalCloveSetTo(set[:length], cloves[:cloveCount], setID, expires); err != nil {
		return nil, err
	}
	return set[:length], nil
}

func (s *PreparedRouteSender) writeRatchetPayloadTo(dst []byte, delivery dataplanestreamingtunnel.Delivery, expires uint64, localLeaseSet []byte) ([]byte, error) {
	if len(delivery.Payload) > int(^uint16(0)) {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	used := 0
	if len(localLeaseSet) != 0 {
		storeID, idErr := s.id()
		if idErr != nil {
			return nil, idErr
		}
		block, blockErr := appendRatchetGarlicClove(dst[used:], dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: storeID, Expiration: expires},
			Payload: localLeaseSet,
		})
		if blockErr != nil {
			return nil, blockErr
		}
		used += len(block)
	}
	dataID, err := s.id()
	if err != nil {
		return nil, err
	}
	block, err := appendDestinationDataRatchetClove(dst[used:], delivery, dataID, expires)
	if err != nil {
		return nil, err
	}
	used += len(block)
	return dst[:used], nil
}

func appendDestinationDataRatchetClove(dst []byte, delivery dataplanestreamingtunnel.Delivery, dataID uint32, expires uint64) ([]byte, error) {
	dataLen := 4 + destinationDataHeaderLen + len(delivery.Payload)
	const deliveryLen = 1 + foundation.HashLength
	bodyLen := deliveryLen + 9 + dataLen
	if bodyLen > int(^uint16(0)) || len(dst) < 3+bodyLen {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	expiration, ok := foundation.I2NPEncodeTransportExpiration(expires)
	if !ok {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	dst[0] = 11
	binary.BigEndian.PutUint16(dst[1:3], uint16(bodyLen))
	off := 3
	dst[off] = byte(dataplanegarlic.DeliveryDestination << 5)
	copy(dst[off+1:off+1+foundation.HashLength], delivery.To[:])
	off += deliveryLen
	dst[off] = byte(foundation.I2NPData)
	binary.BigEndian.PutUint32(dst[off+1:off+5], dataID)
	binary.BigEndian.PutUint32(dst[off+5:off+9], expiration)
	if _, err := marshalDestinationDataTo(dst[off+9:off+9+dataLen], delivery); err != nil {
		return nil, err
	}
	return dst[:3+bodyLen], nil
}

func (s *PreparedRouteSender) destinationRatchetPayloadTo(dst, dataPayload []byte, delivery dataplanestreamingtunnel.Delivery, expires uint64, localLeaseSet []byte) ([]byte, error) {
	dataPayload, err := marshalDestinationDataTo(dataPayload, delivery)
	if err != nil {
		return nil, err
	}

	used := 0
	if len(localLeaseSet) != 0 {
		storePayload := localLeaseSet
		storeID, idErr := s.id()
		if idErr != nil {
			return nil, idErr
		}
		block, blockErr := appendRatchetGarlicClove(dst[used:], dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: storeID, Expiration: expires},
			Payload: storePayload,
		})
		if blockErr != nil {
			return nil, blockErr
		}
		used += len(block)
	}
	dataID, err := s.id()
	if err != nil {
		return nil, err
	}
	block, err := appendRatchetGarlicClove(dst[used:], dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryDestination, To: delivery.To}, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: dataID, Expiration: expires},
		Payload: dataPayload,
	})
	if err != nil {
		return nil, err
	}
	used += len(block)
	return dst[:used], nil
}
func destinationProtocolRepliable(protocol uint8) bool {
	switch protocol {
	case dataplanestreamingtunnel.ProtocolStreaming, dataplanestreamingtunnel.ProtocolDirectControl, dataplanedatagram.ProtocolDatagram1, dataplanedatagram.ProtocolDatagram2, dataplanedatagram.ProtocolDatagram3, dataplanedatagram.ProtocolSessionDatagram:
		return true
	default:
		return false
	}
}

// shouldForceBundleRatchetLeaseSet forces an in-payload LeaseSet2 clove only on
// Streaming SYN frames. Repliable datagrams (Datagram1/2/3) and DirectControl
// rely on NewSession prefix bundling and generation-triggered LeaseSet refresh
// once an ExistingSession is established.
func shouldForceBundleRatchetLeaseSet(delivery dataplanestreamingtunnel.Delivery) bool {
	if delivery.Protocol != dataplanestreamingtunnel.ProtocolStreaming {
		return false
	}
	return isStreamingSYN(delivery.Payload)
}

func shouldBundleLeaseSet(delivery dataplanestreamingtunnel.Delivery) bool {
	if delivery.Protocol != dataplanestreamingtunnel.ProtocolStreaming {
		return destinationProtocolRepliable(delivery.Protocol)
	}
	return isStreamingSYN(delivery.Payload)
}

func isStreamingSYN(payload []byte) bool {
	// Fast-reject non-SYN packets: I2P streaming SendStreamID occupies bytes [0:4]
	// and is always non-zero after the initial SYN.
	if len(payload) < 4 || binary.BigEndian.Uint32(payload[:4]) != 0 {
		return false
	}
	packet, err := dataplanestreaming.ParseWithLimit(payload, dataplanestreaming.MaxExtendedPacketSize)
	return err == nil && packet.SendStreamID == 0 && packet.Flags&dataplanestreamingtunnel.FlagSynchronize != 0
}

func appendRatchetGarlicClove(dst []byte, delivery dataplanegarlic.Delivery, message foundation.I2NPMessage) ([]byte, error) {
	deliveryLen := 1
	if delivery.Type == dataplanegarlic.DeliveryDestination {
		deliveryLen += foundation.HashLength
	} else if delivery.Type != dataplanegarlic.DeliveryLocal {
		return nil, dataplanegarlic.ErrDelivery
	}
	bodyLen := deliveryLen + 9 + len(message.Payload)
	if bodyLen > int(^uint16(0)) || len(dst) < 3+bodyLen {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	expiration, ok := foundation.I2NPEncodeTransportExpiration(message.Header.Expiration)
	if !ok {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	dst[0] = 11
	binary.BigEndian.PutUint16(dst[1:3], uint16(bodyLen))
	off := 3
	if delivery.Type == dataplanegarlic.DeliveryDestination {
		dst[off] = byte(dataplanegarlic.DeliveryDestination << 5)
		copy(dst[off+1:off+1+foundation.HashLength], delivery.To[:])
		off += 1 + foundation.HashLength
	} else {
		dst[off] = 0
		off++
	}
	dst[off] = byte(message.Header.Type)
	binary.BigEndian.PutUint32(dst[off+1:off+5], message.Header.ID)
	binary.BigEndian.PutUint32(dst[off+5:off+9], expiration)
	copy(dst[off+9:], message.Payload)
	return dst[:3+bodyLen], nil
}
func (s *PreparedRouteSender) id() (uint32, error) {
	id, err := s.nextID()
	if err != nil {
		return 0, err
	}
	if id == 0 {
		return 0, ErrDataPlaneConfig
	}
	return id, nil
}
