package router

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

const (
	defaultVQUICHandshakeTimeout = 30 * time.Second
	defaultVQUICMaxSessions      = 256
	defaultVQUICMaxPending       = 64
	defaultVQUICMaxClockSkew     = 2 * time.Minute
	defaultVQUICIdleTimeout      = 10 * time.Minute

	vquicTargetPayload               = 1320 // 1-RTT plaintext target (1320 + 11 hdr + 16 tag = 1347 B UDP)
	vquicMaxFragPayload              = 1280 // Max chunk data per FrameI2NPFrag
	vquicShapedTargetPayload         = 1221 // Shaped 1-RTT plaintext ceiling (1221 + 29 B worst-case C->S hdr+tag = 1250 B UDP)
	vquicShapedZeroPeerTargetPayload = 1229 // Shaped 1-RTT plaintext ceiling when peer DCID is 0 B (1229 + 21 B worst-case S->C hdr+tag = 1250 B UDP)
	vquicShapedMaxFragPayload        = 1190 // Shaped max chunk data per FrameI2NPFrag (11 + 1190 = 1201 B <= 1221 B)
	// vquicMaxUnreliableDatagram accommodates a full 1280 B IPv6 VPN packet plus
	// zero-hop Protocol 241 ECIES/I2NP framing (1411 B) inside a single 1-RTT
	// FrameDatagramLen packet (<= 1452 B UDP payload with up to 4 B PN, within
	// the 1452 B IPv6 UDP MTU).
	vquicMaxUnreliableDatagram             = 1420
	vquicMaxUnreliableBytes                = 256 << 10
	vquicMaxUnreliableFrames               = 256
	vquicHighThroughputMaxUnreliableBytes  = 512 << 10
	vquicHighThroughputMaxUnreliableFrames = 1024
	vquicPadPlainCeiling                   = 1200
	vquicPadWireCeiling                    = 1229
	vquicShapedBulkWireTarget              = dataplanevquic.ChromeInitialBytes
	vquicShapedMaxBurstPackets             = 16
	vquicPacingMinBurstAllowance           = 500 * time.Microsecond
	vquicPacingMaxBurstAllowance           = time.Millisecond
	vquicShapedPacingMinRTT                = 2 * time.Millisecond
	vquicUnshapedPacingMinRTT              = 15 * time.Millisecond
	vquicMaxParkedPacedSessions            = 64
	vquicMinPaceTimerWait                  = 50 * time.Microsecond
	vquicPadSteadyMax                      = 160
	vquicHandshakeRetransmit               = 400 * time.Millisecond
	vquicMaxServerFlightRetransmits        = 6
	vquicMaxOutboundRecvEvents             = 24
	vquicMaxServerReplyRecvEvents          = 256
	vquicDataInitialRTO                    = 333 * time.Millisecond // RFC 9002 §6.2.2 initial RTT
	vquicDataMinPTO                        = 8 * time.Millisecond
	vquicMaxAckDelay                       = 4 * time.Millisecond // vquicDelayedACKTimeout (1ms) + scheduler slack
	vquicDataMaxRTO                        = 2 * time.Second
	vquicDataMaxRetries                    = 8
	vquicFastRetransmitGap                 = 4
	vquicInitialCWND                       = 256 << 10 // 256 KiB
	vquicMinCWND                           = 64 << 10  // 64 KiB
	vquicMaxCWND                           = 8 << 20   // 8 MiB
	vquicHighThroughputMaxCWND             = 32 << 20  // 32 MiB
	vquicMaxPendingBytes                   = 4 << 20   // 4 MiB hard cap per-session bulk send queue
	vquicMaxPendingFrames                  = 1024
	vquicMaxPriorityBytes                  = 512 << 10 // 512 KiB dedicated control/probe queue headroom
	vquicMaxPriorityFrames                 = 256
	vquicDelayedACKThreshold               = 8
	vquicDelayedACKTimeout                 = 1 * time.Millisecond
	vquicMaintenanceTick                   = 2 * time.Millisecond
	vquicHeavySweepInterval                = 50 // 50 * 2ms = 100ms
	vquicPathValidationTTL                 = 10 * time.Second
	vquicPathChallengePace                 = 100 * time.Millisecond
	vquicPathChallengeMaxRetries           = 3
	vquicPathChallengeWireOverhead         = 64
	vquicMaxACKRanges                      = 32
	vquicMaxReassemblyMessages             = 512
	vquicMaxReassemblyBytes                = 4 << 20 // 4 MiB matching vquicMaxPendingBytes
	vquicReassemblyTTL                     = 10 * time.Second
	vquicPendingInboundTTL                 = 10 * time.Second
	vquicKeyPhaseMinBytes                  = 128 << 20
	vquicKeyPhaseMaxBytes                  = 512 << 20
	vquicFallbackMaxFlows                  = 128
	vquicFallbackIdleTTL                   = 15 * time.Second
	vquicPublicNetworkID                   = 2
	vquicBatchSize                         = 32
	vquicAuthQueuePerWorker                = 2048
	vquicDispatchQueuePerWorker            = 2048
	vquicEgressQueueSize                   = 1024
	vquicMaxWireDatagram                   = 4096
	vquicInFlightInitialCap                = 64
	vquicInFlightMaxCap                    = 8192
	vquicHighThroughputInFlightCap         = 32768
)

var (
	ErrVQUICManagerConfig = errors.New("router: invalid VQUIC manager configuration")
	ErrVQUICPeer          = errors.New("router: invalid VQUIC peer RouterInfo")
	ErrVQUICSession       = errors.New("router: VQUIC session unavailable")
)

// VQUICManagerConfig configures the VQUIC UDP transport manager.
// NetworkID == 2 (public I2P) is rejected by default unless AllowPublicNetwork is true.
type VQUICManagerConfig struct {
	Peers                      TransportPeerSource
	StaticPrivate              []byte
	AllowedSNIs                []string
	FallbackAddr               string
	FallbackDial               func(context.Context, string) (net.Conn, error)
	SNIPicker                  *veil.SNIPicker
	PanicReporter              ingress.Reporter
	Metrics                    *observability.Registry
	Logger                     *slog.Logger
	AdmitPeer                  PeerAdmissionFunc
	OnSessionEstablished       func(peer foundation.Hash, inbound bool)
	SignControl                func([]byte) ([]byte, error)
	PublishPeerTestResult      func(context.Context, PeerTestResult)
	OnPeerTestResult           func(PeerTestResult)
	OnPeerTestUnavailable      func(context.Context)
	SNIPolicy                  veil.SNIServerPolicy
	FallbackPolicy             veil.FallbackPolicy
	SNISlots                   veil.SNISlotBitset
	HandshakeTimeout           time.Duration
	IdleTimeout                time.Duration
	Keepalive                  time.Duration
	MaxClockSkew               time.Duration
	MaxSessions                int
	MaxPending                 int
	SNIClasses                 veil.SNIClassMask
	DeniedProviders            veil.SNIProviderMask
	ShortID                    [veil.ShortIDSize]byte
	AuthDomain                 [32]byte
	NetworkID                  uint8
	HasAuthDomain              bool
	PreferChaCha20             bool
	PadSmallPackets            bool
	HighThroughput             bool
	AllowPublicNetwork         bool
	AllowMITMBypass            bool
	DisableAutoPin             bool
	OutboundOnly               bool
	DisablePeerTestHelper      bool
	EnableStartupPeerTest      bool
	RequirePublicPeerAddresses bool
}

type vquicZeroCIDKey struct {
	remote    netip.AddrPort
	socketGen uint64
}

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

type vquicTrackMode uint8

var (
	_ PeerAdmissionUpdater = (*VQUICManager)(nil)
	_ PeerDisconnector     = (*VQUICManager)(nil)
)

const (
	vquicTrackNone vquicTrackMode = iota
	vquicTrackReliable
	vquicTrackReliableProbe
	vquicTrackUnreliable
)

// vquicInFlightEntry is a 40-byte value-stored entry (ptrSpan = 8B) held in
// vquicSession's sorted circular inFlight deque. RTO is derived on demand from
// nextSendNano - sentAtNano.
type vquicInFlightEntry struct {
	payloadLease *pool.Lease
	pn           uint64
	sentAtNano   int64
	nextSendNano int64
	payloadLen   uint16
	wireLen      uint16
	retransmits  uint8
	acked        bool
	unreliable   bool
}

func (e *vquicInFlightEntry) release() {
	if e != nil && e.payloadLease != nil {
		e.payloadLease.ReleaseSensitive()
		e.payloadLease = nil
	}
}

type vquicPendingFrame struct {
	lease     *pool.Lease
	n         int
	singleton bool
}

func (f *vquicPendingFrame) release() {
	if f.lease != nil {
		f.lease.ReleaseSensitive()
		f.lease = nil
	}
}

type vquicInboundJob struct {
	lease     *pool.Lease
	earlySess *vquicSession
	remote    netip.AddrPort
	socketGen uint64
	n         int
}

type vquicDispatchItem struct {
	lease *pool.Lease
	n     int
	peer  foundation.Hash
}

type vquicEgressPacket struct {
	lease     *pool.Lease
	remote    netip.AddrPort
	socketGen uint64
	n         int
}

type vquicChunkRange struct {
	start int
	end   int
}

type vquicReassemblyEntry struct {
	lease         *pool.Lease
	buf           []byte
	ranges        []vquicChunkRange
	rangesBuf     [4]vquicChunkRange
	createdAtNano int64
	totalLen      int
	received      int
}

func (e *vquicReassemblyEntry) release() {
	if e == nil {
		return
	}
	if e.lease != nil {
		e.lease.ReleaseSensitive()
		e.lease = nil
	}
	e.buf = nil
}

type vquicEgressRing struct {
	mu sync.Mutex
	// +checklocks:mu
	buf []vquicEgressPacket
	// +checklocks:mu
	head int
	// +checklocks:mu
	count int
	// +checklocks:mu
	txBuf []*vquicSession
	// +checklocks:mu
	txHead int
	// +checklocks:mu
	txCount int
	// +checklocks:mu
	closed bool
	notify chan struct{}
}

func newVQUICEgressRing(pktCap, txCap int) *vquicEgressRing {
	return &vquicEgressRing{
		buf:    make([]vquicEgressPacket, nextPowerOfTwo(max(pktCap, 1))),
		txBuf:  make([]*vquicSession, nextPowerOfTwo(max(txCap, 1))),
		notify: make(chan struct{}, 1),
	}
}

func (r *vquicEgressRing) pushBatch(pkts []vquicEgressPacket, overflow []vquicEgressPacket) ([]vquicEgressPacket, bool) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return overflow, true
	}
	wasIdle := r.count == 0 && r.txCount == 0
	mask := len(r.buf) - 1
	for _, pkt := range pkts {
		if pkt.lease == nil {
			continue
		}
		if r.count == len(r.buf) {
			overflow = append(overflow, pkt)
			continue
		}
		tail := (r.head + r.count) & mask
		r.buf[tail] = pkt
		r.count++
	}
	shouldNotify := wasIdle && r.count > 0
	r.mu.Unlock()
	if shouldNotify {
		select {
		case r.notify <- struct{}{}:
		default:
		}
	}
	return overflow, false
}

func (r *vquicEgressRing) pushTXSession(sess *vquicSession) (queued, closed bool) {
	if sess == nil {
		return false, false
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false, true
	}
	if r.txCount == len(r.txBuf) {
		r.mu.Unlock()
		return false, false
	}
	wasIdle := r.count == 0 && r.txCount == 0
	mask := len(r.txBuf) - 1
	tail := (r.txHead + r.txCount) & mask
	r.txBuf[tail] = sess
	r.txCount++
	r.mu.Unlock()
	if wasIdle {
		select {
		case r.notify <- struct{}{}:
		default:
		}
	}
	return true, false
}

func (r *vquicEgressRing) requeueTXSessions(sessions []*vquicSession, overflow []*vquicSession) ([]*vquicSession, bool) {
	if len(sessions) == 0 {
		return overflow, false
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return overflow, true
	}
	mask := len(r.txBuf) - 1
	for _, sess := range sessions {
		if sess == nil {
			continue
		}
		if r.txCount == len(r.txBuf) {
			overflow = append(overflow, sess)
			continue
		}
		tail := (r.txHead + r.txCount) & mask
		r.txBuf[tail] = sess
		r.txCount++
	}
	r.mu.Unlock()
	return overflow, false
}

func (r *vquicEgressRing) popBatch(dst []vquicEgressPacket) int {
	n, _ := r.popWork(dst, nil)
	return n
}

func (r *vquicEgressRing) popWork(pktDst []vquicEgressPacket, txDst []*vquicSession) (nPkts, nTX int) {
	r.mu.Lock()
	nPkts = min(len(pktDst), r.count)
	if nPkts > 0 {
		mask := len(r.buf) - 1
		for i := range nPkts {
			idx := (r.head + i) & mask
			pktDst[i] = r.buf[idx]
			r.buf[idx] = vquicEgressPacket{}
		}
		r.head = (r.head + nPkts) & mask
		r.count -= nPkts
	}
	// Skip popping dirty sessions when pre-sealed packets already fill the batch
	// so queued sessions do not churn unnecessarily through requeueTXSessions.
	if len(pktDst) == 0 || nPkts < len(pktDst) {
		nTX = min(len(txDst), r.txCount)
		if nTX > 0 {
			mask := len(r.txBuf) - 1
			for i := range nTX {
				idx := (r.txHead + i) & mask
				txDst[i] = r.txBuf[idx]
				r.txBuf[idx] = nil
			}
			r.txHead = (r.txHead + nTX) & mask
			r.txCount -= nTX
		}
	}
	r.mu.Unlock()
	return nPkts, nTX
}

func (r *vquicEgressRing) closeAndDrain() {
	r.mu.Lock()
	r.closed = true
	mask := len(r.buf) - 1
	for i := range r.count {
		idx := (r.head + i) & mask
		if r.buf[idx].lease != nil {
			r.buf[idx].lease.Release()
		}
		r.buf[idx] = vquicEgressPacket{}
	}
	r.head = 0
	r.count = 0
	txMask := len(r.txBuf) - 1
	for i := range r.txCount {
		idx := (r.txHead + i) & txMask
		r.txBuf[idx] = nil
	}
	r.txHead = 0
	r.txCount = 0
	r.mu.Unlock()
}

type vquicRuntimeState struct {
	bindings       TransportBindings
	ctx            context.Context
	conn           UDPSocket
	authQueues     []chan vquicInboundJob
	dispatchQueues []chan vquicDispatchItem
	egressRings    []*vquicEgressRing
}

type vquicSessionMaps struct {
	byPeer   map[foundation.Hash]*vquicSession
	byCID    map[[dataplanevquic.ConnIDLen]byte]*vquicSession
	byRemote map[vquicZeroCIDKey]*vquicSession
}

func vquicEgressWorkerCount() int {
	if parallelism.Deterministic() {
		return 1
	}
	return min(4, max(1, parallelism.CPUs()/2))
}

type vquicSession struct {
	// +checklocks:mu
	sendCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	recvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	prevRecvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	nextRecvCipher *dataplanevquic.PacketCipher
	// +checklocks:mu
	ackRanges []dataplanevquic.ACKRange
	// Value-stored sorted circular deque (power-of-two capacity) ordered strictly by pn.
	// +checklocks:mu
	inFlight []vquicInFlightEntry
	// Multi-frame coalescing send queues (priority control/probe ahead of bulk,
	// with best-effort unreliable datagrams strictly separated into own packets).
	// +checklocks:mu
	priorityFrames []vquicPendingFrame
	// +checklocks:mu
	pendingFrames []vquicPendingFrame
	// +checklocks:mu
	unreliableFrames []vquicPendingFrame
	// +checklocks:mu
	earlyInbound [][]byte
	// +checklocks:mu
	spaceWait chan struct{}
	// +checklocks:mu
	reassembly map[uint32]*vquicReassemblyEntry
	// +checklocks:mu
	freeReassembly []*vquicReassemblyEntry
	// +checklocks:mu
	remote netip.AddrPort
	// +checklocks:mu
	candidateRemote netip.AddrPort
	zeroCIDRemote   netip.AddrPort // immutable remote key when zeroLocalCID is true
	socketRemote    netip.AddrPort // immutable normalized remote when socketGen != 0
	// +checklocks:mu
	candidateToken [8]byte
	// +checklocks:mu
	candidateExpiresNano int64
	// +checklocks:mu
	candidateNextChallengeNano int64
	// +checklocks:mu
	candidateRecvBytes uint64
	// +checklocks:mu
	candidateSentBytes uint64
	// +checklocks:mu
	candidateRetries uint8

	// nextWorkNano is a lock-free lower bound on the next maintenance timestamp
	// (min of delayed ACK, earliest PTO, reassembly expiry, keepalive, idle).
	nextWorkNano atomic.Int64

	// +checklocks:mu
	largestRecvAtNano int64
	// +checklocks:mu
	lastRxNano int64
	// +checklocks:mu
	ackPendingSinceNano int64
	// +checklocks:mu
	lastActivityNano int64
	// +checklocks:mu
	lastAppActivityNano int64
	createdAtNano       int64
	thresholds          veilRotationThresholds
	// +checklocks:mu
	nextRotateRetryNano int64
	// +checklocks:mu
	totalBytes uint64
	// +checklocks:mu
	draining bool
	// +checklocks:mu
	minDrainNano int64
	// +checklocks:mu
	drainDeadlineNano int64
	// +checklocks:mu
	nextKeepaliveNano int64
	// +checklocks:mu
	natKeepalive    time.Duration
	keepaliveJitter keepaliveJitterState
	// +checklocks:mu
	lastLossReductionNano int64
	// +checklocks:mu
	earliestPTONano int64
	// +checklocks:mu
	nextPaceNano int64

	// +checklocks:mu
	nextSendPN uint64
	// +checklocks:mu
	sendBytesPhase uint64
	// +checklocks:mu
	keyPhaseFirstPN uint64
	// +checklocks:mu
	replayFloorPN uint64
	// +checklocks:mu
	keyPhaseTarget uint64
	// +checklocks:mu
	largestRecvPN uint64
	// +checklocks:mu
	largestAckedPN uint64
	// +checklocks:mu
	srtt time.Duration
	// +checklocks:mu
	rttvar time.Duration
	// +checklocks:mu
	minRTT time.Duration
	// +checklocks:mu
	inFlightHead int
	// +checklocks:mu
	inFlightLen int
	// +checklocks:mu
	inFlightActive int
	// +checklocks:mu
	unackedRecvWireBytes uint64
	// +checklocks:mu
	unackedRecvCount int
	// Congestion control & loss recovery.
	// +checklocks:mu
	cwnd int
	// +checklocks:mu
	ssthresh int
	// +checklocks:mu
	bytesInFlight int
	// +checklocks:mu
	cubic vquicCubicState
	// +checklocks:mu
	priorityHead int
	// +checklocks:mu
	priorityBytes int
	// +checklocks:mu
	pendingHead int
	// +checklocks:mu
	pendingBytes int
	// +checklocks:mu
	unreliableHead int
	// +checklocks:mu
	unreliableBytes int
	// +checklocks:mu
	unreliableUnackedPTOs uint8
	// +checklocks:mu
	livenessProbeActive bool
	// +checklocks:mu
	shaper veil.TrafficShaper
	// +checklocks:mu
	reassemblyBytes int
	mu              sync.Mutex
	// +checklocks:mu
	nextMsgID                  uint32
	peer                       foundation.Hash
	localCID                   [dataplanevquic.ConnIDLen]byte
	peerCID                    [dataplanevquic.ConnIDLen]byte
	socketGen                  uint64 // immutable connected-UDP socket epoch (0 for listening sockets)
	admitGen                   uint64
	resetGen                   uint64
	sentClientRISHA256         [32]byte
	sentClientRIIdentityDigest [32]byte
	sentClientRIPublishedUnix  int64
	serverStaticPub            [32]byte
	negotiatedGroup            uint16
	inbound                    bool
	zeroLocalCID               bool
	zeroPeerCID                bool
	peerSupportsNATControl     bool
	peerSupportsPeerTestHelper bool
	datagramCapable            bool
	padSmallPackets            bool
	maxUnreliableBytesVal      int
	maxUnreliableFramesVal     int
	maxCWNDVal                 int
	maxInFlightVal             int
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	hasRecvPN bool
	// +checklocks:mu
	ackPending bool
	// +checklocks:mu
	hasAckedPN      bool
	hasEarlyInbound atomic.Bool
	paceWakeNow     atomic.Bool
	// +checklocks:mu
	hasRTT bool
	// +checklocks:mu
	txQueued bool
	// +checklocks:mu
	txPlainBuf [vquicMaxUnreliableDatagram + 64]byte
}

func (s *vquicSession) zeroCIDKey() vquicZeroCIDKey {
	return vquicZeroCIDKey{remote: s.zeroCIDRemote, socketGen: s.socketGen}
}

func (s *vquicSession) localCIDLen() int {
	if s.zeroLocalCID {
		return 0
	}
	return dataplanevquic.ConnIDLen
}

func (s *vquicSession) peerCIDSlice() []byte {
	if s.zeroPeerCID {
		return nil
	}
	return s.peerCID[:]
}

func (s *vquicSession) maxUnreliableBytes() int {
	if s.maxUnreliableBytesVal > 0 {
		return s.maxUnreliableBytesVal
	}
	return vquicMaxUnreliableBytes
}

func (s *vquicSession) maxUnreliableFrames() int {
	if s.maxUnreliableFramesVal > 0 {
		return s.maxUnreliableFramesVal
	}
	return vquicMaxUnreliableFrames
}

func (s *vquicSession) maxCWNDLimit() int {
	if s.maxCWNDVal > 0 {
		return s.maxCWNDVal
	}
	return vquicMaxCWND
}

func (s *vquicSession) maxInFlightCap() int {
	if s.maxInFlightVal > 0 {
		return s.maxInFlightVal
	}
	return vquicInFlightMaxCap
}

func (s *vquicSession) wanPacingMinRTT() time.Duration {
	if s.padSmallPackets {
		return vquicShapedPacingMinRTT
	}
	return vquicUnshapedPacingMinRTT
}

func (s *vquicSession) effectiveWireMSS() int {
	if s.padSmallPackets {
		return vquicShapedBulkWireTarget
	}
	return vquicTargetPayload + 1 + len(s.peerCIDSlice()) + 2 + dataplanevquic.AEADTagLen
}

// +checklocks:s.mu
func (s *vquicSession) isWANPacingActiveLocked() bool {
	return s.hasRTT && s.srtt >= s.wanPacingMinRTT() && s.cwnd > 0
}

// +checklocks:s.mu
func (s *vquicSession) wanPaceDeltaNanoLocked(wireLen int) int64 {
	// RFC 9002 §7.7 pacing gain: 2x in slow start, 1.25x in congestion avoidance.
	effectiveCWND := max(s.cwnd, vquicMinCWND)
	if s.cwnd < s.ssthresh {
		effectiveCWND *= 2
	} else {
		effectiveCWND = (effectiveCWND * 5) / 4
	}
	paceDelta := (int64(wireLen) * int64(s.srtt)) / int64(max(effectiveCWND, 1))
	return max(paceDelta, 1)
}

// +checklocks:s.mu
func (s *vquicSession) wanBurstAllowanceNanoLocked() int64 {
	mtuPaceDelta := s.wanPaceDeltaNanoLocked(s.effectiveWireMSS())
	return min(max(vquicShapedMaxBurstPackets*mtuPaceDelta, int64(vquicPacingMinBurstAllowance)), int64(vquicPacingMaxBurstAllowance))
}

// +checklocks:s.mu
func (s *vquicSession) isWANPacingStalledLocked(nowNano int64) (bool, int64) {
	if !s.isWANPacingActiveLocked() {
		return false, 0
	}
	burst := s.wanBurstAllowanceNanoLocked()
	if burst > 0 && s.nextPaceNano >= nowNano+burst {
		return true, burst
	}
	return false, burst
}

func nextVQUICKeyPhaseTarget() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	span := uint64(vquicKeyPhaseMaxBytes - vquicKeyPhaseMinBytes)
	return vquicKeyPhaseMinBytes + (binary.LittleEndian.Uint64(b[:]) % span)
}

// +checklocks:s.mu
func (s *vquicSession) notifySpaceLocked() {
	if s.spaceWait != nil {
		close(s.spaceWait)
		s.spaceWait = nil
	}
}

// +checklocks:s.mu
func (s *vquicSession) spaceWaitChLocked() <-chan struct{} {
	if s.spaceWait == nil {
		s.spaceWait = make(chan struct{})
	}
	return s.spaceWait
}

// +checklocks:s.mu
func (s *vquicSession) oldestUnackedPNLocked() uint64 {
	if s.inFlightLen == 0 {
		return s.nextSendPN
	}
	return s.inFlight[s.inFlightHead].pn
}

// +checklocks:s.mu
func (s *vquicSession) advanceInFlightHeadLocked() {
	if s.inFlightLen == 0 {
		return
	}
	mask := len(s.inFlight) - 1
	for s.inFlightLen > 0 {
		e := &s.inFlight[s.inFlightHead]
		if !e.acked {
			return
		}
		if e.payloadLease != nil {
			e.payloadLease.ReleaseSensitive()
		}
		*e = vquicInFlightEntry{}
		s.inFlightHead = (s.inFlightHead + 1) & mask
		s.inFlightLen--
	}
	s.inFlightHead = 0
}

// +checklocks:s.mu
func (s *vquicSession) compactInFlightLocked() {
	if s.inFlightLen == 0 || s.inFlightActive == s.inFlightLen {
		return
	}
	mask := len(s.inFlight) - 1
	writeIdx := s.inFlightHead
	for k := range s.inFlightLen {
		r := (s.inFlightHead + k) & mask
		e := &s.inFlight[r]
		if !e.acked {
			if writeIdx != r {
				s.inFlight[writeIdx] = *e
				*e = vquicInFlightEntry{}
			}
			writeIdx = (writeIdx + 1) & mask
		} else {
			if e.payloadLease != nil {
				e.payloadLease.ReleaseSensitive()
			}
			*e = vquicInFlightEntry{}
		}
	}
	s.inFlightLen = s.inFlightActive
	if s.inFlightLen == 0 {
		s.inFlightHead = 0
	}
}

// +checklocks:s.mu
func (s *vquicSession) pushInFlightLocked(entry vquicInFlightEntry) bool {
	s.advanceInFlightHeadLocked()
	if len(s.inFlight) == 0 {
		s.inFlight = make([]vquicInFlightEntry, vquicInFlightInitialCap)
		s.inFlightHead = 0
		s.inFlightLen = 0
		s.inFlightActive = 0
	}
	if s.inFlightLen == len(s.inFlight) {
		if s.inFlightActive < s.inFlightLen {
			s.compactInFlightLocked()
		}
		if s.inFlightLen == len(s.inFlight) {
			maxCap := s.maxInFlightCap()
			if len(s.inFlight) >= maxCap {
				return false
			}
			newCap := min(len(s.inFlight)*2, maxCap)
			next := make([]vquicInFlightEntry, newCap)
			mask := len(s.inFlight) - 1
			w := 0
			for k := range s.inFlightLen {
				e := s.inFlight[(s.inFlightHead+k)&mask]
				if !e.acked {
					next[w] = e
					w++
				}
			}
			clear(s.inFlight)
			s.inFlight = next
			s.inFlightHead = 0
			s.inFlightLen = w
			s.inFlightActive = w
		}
	}
	mask := len(s.inFlight) - 1
	tail := (s.inFlightHead + s.inFlightLen) & mask
	s.inFlight[tail] = entry
	s.inFlightLen++
	s.inFlightActive++
	if s.earliestPTONano == 0 || entry.nextSendNano < s.earliestPTONano {
		s.earliestPTONano = entry.nextSendNano
	}
	return true
}

// +checklocks:s.mu
func (s *vquicSession) inFlightLowerBoundLocked(targetPN uint64) int {
	if s.inFlightLen == 0 || targetPN <= s.inFlight[s.inFlightHead].pn {
		return 0
	}
	lo, hi := 0, s.inFlightLen
	mask := len(s.inFlight) - 1
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if s.inFlight[(s.inFlightHead+mid)&mask].pn < targetPN {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// +checklocks:s.mu
func (s *vquicSession) hasPendingTXLocked() bool {
	return s.priorityHead < len(s.priorityFrames) ||
		s.pendingHead < len(s.pendingFrames) ||
		s.unreliableHead < len(s.unreliableFrames)
}

// +checklocks:s.mu
func (s *vquicSession) clearACKPendingLocked() {
	s.ackPending = false
	s.unackedRecvCount = 0
	s.unackedRecvWireBytes = 0
}

// +checklocks:s.mu
func (s *vquicSession) canFlushTXNowLocked(nowNano int64) bool {
	if s.closed || s.sendCipher == nil || !s.hasPendingTXLocked() {
		return false
	}
	if s.inFlightActive >= s.maxInFlightCap() {
		return false
	}
	if s.bytesInFlight >= s.cwnd && s.bytesInFlight > 0 {
		return false
	}
	if s.priorityHead < len(s.priorityFrames) {
		return true
	}
	if stalled, _ := s.isWANPacingStalledLocked(nowNano); stalled {
		return false
	}
	return true
}

// +checklocks:s.mu
func (s *vquicSession) popSingleFrameForDirectSealLocked(isPriority, allowBulk bool, targetPayload int) (*pool.Lease, int, bool) {
	canCoalesce := func(first, next *vquicPendingFrame) bool {
		return !(first.singleton && next.singleton) && first.n+next.n <= targetPayload
	}
	if isPriority {
		f := &s.priorityFrames[s.priorityHead]
		if f.lease == nil || f.n <= 0 {
			return nil, 0, false
		}
		if s.priorityHead+1 < len(s.priorityFrames) {
			if canCoalesce(f, &s.priorityFrames[s.priorityHead+1]) {
				return nil, 0, false
			}
		} else if allowBulk && s.pendingHead < len(s.pendingFrames) {
			if canCoalesce(f, &s.pendingFrames[s.pendingHead]) {
				return nil, 0, false
			}
		}
		lease, n := f.lease, f.n
		s.priorityBytes -= n
		s.priorityFrames[s.priorityHead] = vquicPendingFrame{}
		s.priorityHead++
		return lease, n, true
	}
	f := &s.pendingFrames[s.pendingHead]
	if f.lease == nil || f.n <= 0 {
		return nil, 0, false
	}
	if s.pendingHead+1 < len(s.pendingFrames) {
		if canCoalesce(f, &s.pendingFrames[s.pendingHead+1]) {
			return nil, 0, false
		}
	}
	lease, n := f.lease, f.n
	s.pendingBytes -= n
	s.pendingFrames[s.pendingHead] = vquicPendingFrame{}
	s.pendingHead++
	return lease, n, true
}

// +checklocks:s.mu
func (s *vquicSession) popSingleUnreliableForDirectSealLocked(targetPayload int) (*pool.Lease, int, bool) {
	if s.unreliableHead >= len(s.unreliableFrames) {
		return nil, 0, false
	}
	f := &s.unreliableFrames[s.unreliableHead]
	if f.lease == nil || f.n <= 0 {
		return nil, 0, false
	}
	if s.unreliableHead+1 < len(s.unreliableFrames) {
		if f.n+s.unreliableFrames[s.unreliableHead+1].n <= targetPayload {
			return nil, 0, false
		}
	}
	lease, n := f.lease, f.n
	s.unreliableBytes -= n
	s.unreliableFrames[s.unreliableHead] = vquicPendingFrame{}
	s.unreliableHead++
	return lease, n, true
}

// +checklocks:s.mu
func (s *vquicSession) nextPendingFrameLenLocked(isPriority, isUnreliable bool) int {
	if isPriority {
		return s.priorityFrames[s.priorityHead].n
	}
	if isUnreliable {
		return s.unreliableFrames[s.unreliableHead].n
	}
	return s.pendingFrames[s.pendingHead].n
}

// +checklocks:s.mu
func (s *vquicSession) bulkQueueLimitsLocked() (maxBytes, maxFrames int) {
	maxBytes = min(max(s.cwnd*2, 128<<10), 2<<20)
	maxBytes = min(maxBytes, vquicMaxPendingBytes)
	maxFrames = min(max(maxBytes/vquicTargetPayload, 64), 512)
	maxFrames = min(maxFrames, vquicMaxPendingFrames)
	return maxBytes, maxFrames
}

// +checklocks:s.mu
func (s *vquicSession) effectiveKeepaliveLocked(defaultKeepalive time.Duration) time.Duration {
	if s.natKeepalive > 0 && (defaultKeepalive == 0 || s.natKeepalive < defaultKeepalive) {
		return s.natKeepalive
	}
	return defaultKeepalive
}

// +checklocks:s.mu
func (s *vquicSession) recomputeNextWorkNanoLocked(idleTimeout, keepalive time.Duration) {
	if s.closed {
		s.nextWorkNano.Store(math.MaxInt64)
		return
	}
	next := int64(math.MaxInt64)
	if s.ackPending && len(s.ackRanges) > 0 {
		due := s.ackPendingSinceNano + int64(vquicDelayedACKTimeout)
		next = min(next, due)
	}
	if s.inFlightActive > 0 && s.earliestPTONano > 0 {
		next = min(next, s.earliestPTONano)
	}
	cwndOpen := s.bytesInFlight < s.cwnd || s.bytesInFlight == 0
	maxInFlight := s.maxInFlightCap()
	if !s.txQueued {
		hasBulkOrUnreliable := s.pendingHead < len(s.pendingFrames) || s.unreliableHead < len(s.unreliableFrames)
		if s.priorityHead < len(s.priorityFrames) && s.inFlightActive < maxInFlight && cwndOpen {
			next = 0
		} else if hasBulkOrUnreliable && s.inFlightActive < maxInFlight && cwndOpen {
			if s.nextPaceNano > 0 {
				next = min(next, s.nextPaceNano)
			} else {
				next = 0
			}
		}
	}
	if len(s.earlyInbound) > 0 {
		next = 0
	}
	if len(s.reassembly) > 0 {
		for _, entry := range s.reassembly {
			due := entry.createdAtNano + int64(vquicReassemblyTTL)
			next = min(next, due)
		}
	}
	if keepalive > 0 && s.nextKeepaliveNano > 0 {
		next = min(next, s.nextKeepaliveNano)
	}
	if s.candidateRemote.IsValid() {
		if s.candidateNextChallengeNano > 0 {
			next = min(next, s.candidateNextChallengeNano)
		} else if s.candidateExpiresNano > 0 {
			next = min(next, s.candidateExpiresNano)
		}
	}
	next = min(next, s.nextRotationOrDrainWorkNanoLocked())
	if idleTimeout > 0 && s.lastActivityNano > 0 {
		due := s.lastActivityNano + int64(idleTimeout)
		next = min(next, due)
	}
	s.nextWorkNano.Store(next)
}

// +checklocks:s.mu
func (s *vquicSession) nextRotationOrDrainWorkNanoLocked() int64 {
	next := int64(math.MaxInt64)
	if s.draining {
		if s.drainDeadlineNano > 0 {
			next = min(next, s.drainDeadlineNano)
		}
		if s.inFlightActive == 0 && !s.hasPendingTXLocked() && len(s.reassembly) == 0 && s.minDrainNano > 0 {
			quietDue := max(s.minDrainNano, s.lastRxNano+int64(vquicDrainRxQuietWindow))
			next = min(next, quietDue)
		}
		return next
	}
	if s.thresholds.idleRotateAfter > 0 && s.lastAppActivityNano > 0 {
		idleDue := max(
			s.lastAppActivityNano+int64(s.thresholds.idleRotateAfter),
			s.createdAtNano+int64(s.thresholds.minIdleAge),
		)
		next = min(next, idleDue)
	}
	hasActiveThreshold := s.thresholds.activeMaxAge > 0 || s.thresholds.activeMaxBytes > 0
	if s.inbound || s.socketGen == 0 || !hasActiveThreshold {
		return next
	}
	if s.thresholds.activeMaxBytes > 0 && s.totalBytes >= s.thresholds.activeMaxBytes {
		if s.nextRotateRetryNano > 0 {
			return min(next, s.nextRotateRetryNano)
		}
		return 0
	}
	if s.thresholds.activeMaxAge > 0 {
		ageDue := max(s.createdAtNano+int64(s.thresholds.activeMaxAge), s.nextRotateRetryNano)
		next = min(next, ageDue)
	}
	return next
}

// +checklocks:s.mu
func (s *vquicSession) currentPTOLocked() time.Duration {
	if !s.hasRTT {
		return vquicDataInitialRTO
	}
	pto := s.srtt + max(4*s.rttvar, vquicMaintenanceTick) + vquicMaxAckDelay
	return min(max(pto, vquicDataMinPTO), vquicDataMaxRTO)
}

// +checklocks:s.mu
func (s *vquicSession) updateRTTLocked(sample time.Duration, ackDelay time.Duration) {
	if sample <= 0 {
		sample = time.Millisecond
	}
	if ackDelay < 0 {
		ackDelay = 0
	} else if ackDelay > vquicMaxAckDelay {
		ackDelay = vquicMaxAckDelay
	}
	if !s.hasRTT {
		s.minRTT = sample
		s.srtt = sample
		s.rttvar = sample / 2
		s.hasRTT = true
		return
	}
	if sample < s.minRTT {
		s.minRTT = sample
	}
	adjusted := sample
	if sample > s.minRTT && sample-s.minRTT > ackDelay {
		adjusted = sample - ackDelay
	}
	diff := s.srtt - adjusted
	if diff < 0 {
		diff = -diff
	}
	s.rttvar = (3*s.rttvar + diff) / 4
	s.srtt = (7*s.srtt + adjusted) / 8
}

// +checklocks:s.mu
func (s *vquicSession) recordRecvPNLocked(pn uint64, nowNano int64) (duplicate bool, isNewLargest bool, outOfOrder bool) {
	if !s.hasRecvPN {
		s.hasRecvPN = true
		s.largestRecvPN = pn
		s.largestRecvAtNano = nowNano
		s.ackRanges = append(s.ackRanges[:0], dataplanevquic.ACKRange{Start: pn, End: pn})
		return false, true, false
	}
	if pn < s.replayFloorPN {
		return true, false, false
	}

	// Insert pn into descending, non-overlapping, non-adjacent ackRanges.
	ranges := s.ackRanges
	pos := 0
	for pos < len(ranges) && pn+1 < ranges[pos].Start {
		pos++
	}
	if pos < len(ranges) && pn >= ranges[pos].Start && pn <= ranges[pos].End {
		// Duplicate PN already recorded.
		return true, false, false
	}
	if pos < len(ranges) && pn == ranges[pos].End+1 {
		ranges[pos].End = pn
		if pos > 0 && ranges[pos-1].Start == ranges[pos].End+1 {
			ranges[pos-1].Start = ranges[pos].Start
			ranges = slices.Delete(ranges, pos, pos+1)
		}
	} else if pos < len(ranges) && pn+1 == ranges[pos].Start {
		ranges[pos].Start = pn
		if pos+1 < len(ranges) && ranges[pos].Start == ranges[pos+1].End+1 {
			ranges[pos].Start = ranges[pos+1].Start
			ranges = slices.Delete(ranges, pos+1, pos+2)
		}
	} else {
		if pos >= vquicMaxACKRanges {
			return true, false, false
		}
		ranges = slices.Insert(ranges, pos, dataplanevquic.ACKRange{Start: pn, End: pn})
	}
	if len(ranges) > vquicMaxACKRanges {
		evicted := ranges[vquicMaxACKRanges]
		if evicted.End < ^uint64(0) && evicted.End+1 > s.replayFloorPN {
			s.replayFloorPN = evicted.End + 1
		}
		ranges = ranges[:vquicMaxACKRanges]
	}
	s.ackRanges = ranges

	if pn > s.largestRecvPN {
		isNewLargest = true
		if pn > s.largestRecvPN+1 {
			outOfOrder = true
		}
		s.largestRecvPN = pn
		s.largestRecvAtNano = nowNano
	} else if pn < s.largestRecvPN {
		outOfOrder = true
	}
	return false, isNewLargest, outOfOrder
}

// +checklocksexclude:s.mu
func (s *vquicSession) close() {
	s.mu.Lock()
	s.closeLocked()
	s.mu.Unlock()
}

// +checklocks:s.mu
func (s *vquicSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.nextWorkNano.Store(math.MaxInt64)
	if s.sendCipher != nil {
		s.sendCipher.Wipe()
		s.sendCipher = nil
	}
	if s.recvCipher != nil {
		s.recvCipher.Wipe()
		s.recvCipher = nil
	}
	if s.prevRecvCipher != nil {
		s.prevRecvCipher.Wipe()
		s.prevRecvCipher = nil
	}
	if s.nextRecvCipher != nil {
		s.nextRecvCipher.Wipe()
		s.nextRecvCipher = nil
	}
	if s.inFlightLen > 0 {
		mask := len(s.inFlight) - 1
		for k := range s.inFlightLen {
			e := &s.inFlight[(s.inFlightHead+k)&mask]
			e.release()
			*e = vquicInFlightEntry{}
		}
	}
	s.inFlight = nil
	s.inFlightHead = 0
	s.inFlightLen = 0
	s.inFlightActive = 0
	s.earliestPTONano = 0
	s.bytesInFlight = 0
	for i := s.priorityHead; i < len(s.priorityFrames); i++ {
		s.priorityFrames[i].release()
	}
	s.priorityFrames = nil
	s.priorityHead = 0
	s.priorityBytes = 0
	for i := s.pendingHead; i < len(s.pendingFrames); i++ {
		s.pendingFrames[i].release()
	}
	s.pendingFrames = nil
	s.pendingHead = 0
	s.pendingBytes = 0
	for i := s.unreliableHead; i < len(s.unreliableFrames); i++ {
		s.unreliableFrames[i].release()
	}
	s.unreliableFrames = nil
	s.unreliableHead = 0
	s.unreliableBytes = 0
	for _, entry := range s.reassembly {
		entry.release()
	}
	clear(s.reassembly)
	s.freeReassembly = nil
	s.reassemblyBytes = 0
	for i := range s.earlyInbound {
		clear(s.earlyInbound[i])
	}
	s.earlyInbound = nil
	s.hasEarlyInbound.Store(false)
	clear(s.txPlainBuf[:])
	s.notifySpaceLocked()
}

// VQUICManager is the dedicated-network QUIC v1 UDP transport manager.
// It performs REALITY-inspired active-probing-resistant handshakes, supports
// seamless UDP connection migration and non-ratcheting Key Phase updates, and
// runs a 4-stage batched zero-alloc datagram pipeline.
type VQUICManager struct {
	peers     TransportPeerSource
	sniPolicy veil.SNIServerPolicy
	sniPicker *veil.SNIPicker
	// +checklocks:mu
	conn UDPSocket
	// +checklocks:mu
	batchConn ssu2BatchCapabilities
	// +checklocks:mu
	directSocket directDeliverUDPSocket
	// +checklocks:mu
	bindings TransportBindings
	// +checklocks:mu
	ctx context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// +checklocks:mu
	err          error
	done         chan struct{}
	pending      chan struct{}
	punchPending chan struct{}
	// runtimeState publishes immutable post-Start bindings, context, socket,
	// and pipeline channels for lock-free hot-path access.
	runtimeState atomic.Pointer[vquicRuntimeState]
	// sessionMaps publishes immutable COW session-lookup maps for lock-free RX/TX.
	sessionMaps atomic.Pointer[vquicSessionMaps]
	// +checklocks:mu
	sessionsByPeer map[foundation.Hash]*vquicSession
	// +checklocks:mu
	drainingByPeer map[foundation.Hash]*vquicSession
	// +checklocks:mu
	sessionsByCID map[[dataplanevquic.ConnIDLen]byte]*vquicSession
	// +checklocks:mu
	sessionsByRemote map[vquicZeroCIDKey]*vquicSession
	// +checklocks:mu
	dialing map[foundation.Hash]*vquicDialAttempt
	// +checklocks:mu
	outboundBySCID map[[dataplanevquic.ConnIDLen]byte]*vquicOutboundHandshake
	// +checklocks:mu
	outboundByRemote map[vquicZeroCIDKey]*vquicOutboundHandshake
	// +checklocks:mu
	zeroCIDReserved map[vquicZeroCIDKey]struct{}
	// +checklocks:mu
	retiringGen map[vquicZeroCIDKey]int
	// +checklocks:mu
	drainRNG veil.SmallPadRNG
	// +checklocks:mu
	inboundBySCID map[[dataplanevquic.ConnIDLen]byte]*vquicInboundPending
	// +checklocks:mu
	pendingPinholes       map[netip.AddrPort]*vquicPendingPinhole
	nextProbeWorkNano     atomic.Int64
	initialAssembler      *dataplanevquic.InitialAssembler
	replay                *veil.ReplayRing
	ticketIssuer          *veil.RICacheTicketIssuer
	serverRICache         *veil.ServerRICache
	clientTicketCache     *veil.ClientRICache
	localRIHashes         veilLocalRIHashTracker
	originProfile         atomic.Pointer[OriginProfile]
	fallback              *dataplanevquic.UDPFallbackProxy
	reporter              ingress.Reporter
	metrics               *observability.Registry
	logger                *slog.Logger
	admitPeer             atomic.Pointer[PeerAdmissionFunc]
	admissionGen          atomic.Uint64
	resetGen              atomic.Uint64
	rotationOverride      atomic.Pointer[veilRotationThresholds]
	onSessionEstablished  atomic.Pointer[func(foundation.Hash, bool)]
	signControl           func([]byte) ([]byte, error)
	publishPeerTestResult func(context.Context, PeerTestResult)
	onPeerTestResult      func(PeerTestResult)
	onPeerTestUnavailable func(context.Context)
	peerTestPending       atomic.Bool
	// +checklocks:mu
	peerTest vquicPeerTestState

	timeout               time.Duration
	idleTimeout           time.Duration
	keepalive             time.Duration
	maxClockSkew          time.Duration
	maxSessions           int
	maxPending            int
	wg                    sync.WaitGroup
	mu                    sync.RWMutex
	close                 sync.Once
	releaseOnce           sync.Once
	epochOnce             sync.Once
	epoch                 time.Time
	activeSessions        atomic.Int32
	drainingCount         atomic.Int32
	inboundPendingCount   atomic.Int32
	outboundPendingCount  atomic.Int32
	pendingProbeCount     atomic.Int32
	staticPrivate         [32]byte
	staticPublic          [32]byte
	shortID               [veil.ShortIDSize]byte
	authDomain            [32]byte
	closing               atomic.Bool
	ipv6Available         atomic.Bool
	networkID             uint8
	hasAuthDomain         bool
	preferChaCha20        bool
	padSmallPackets       bool
	highThroughput        bool
	allowPublicNetwork    bool
	outboundOnly          bool
	disablePeerTestHelper bool
	enableStartupPeerTest bool
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	natObserver vquicNATObserver
	// +checklocks:mu
	natResetGen   uint64
	addressPolicy dialAddressPolicy
}

var _ TransportManager = (*VQUICManager)(nil)
var _ SessionProvider = (*VQUICManager)(nil)
var _ SessionLivenessRegistry = (*VQUICManager)(nil)
var _ PeerSessionInspector = (*VQUICManager)(nil)
var _ SessionRoamingResetter = (*VQUICManager)(nil)
var _ NTCP2PeerInspector = (*VQUICManager)(nil)

// NewVQUICManager constructs a VQUIC transport manager without opening sockets.
// It rejects NetworkID == 2 unless config.AllowPublicNetwork is true.
func NewVQUICManager(config VQUICManagerConfig) (*VQUICManager, error) {
	if (config.NetworkID == vquicPublicNetworkID && !config.AllowPublicNetwork) || len(config.StaticPrivate) != 32 {
		return nil, ErrVQUICManagerConfig
	}
	pubSeed, err := veilPublicSeed(config.StaticPrivate)
	if err != nil {
		return nil, ErrVQUICManagerConfig
	}
	staticPubBytes, err := ecdhPublic(config.StaticPrivate)
	if err != nil {
		return nil, ErrVQUICManagerConfig
	}
	if config.HandshakeTimeout < 0 || config.MaxClockSkew < 0 || config.IdleTimeout < 0 || config.Keepalive < 0 {
		return nil, ErrVQUICManagerConfig
	}
	if config.MaxSessions < 0 || config.MaxPending < 0 {
		return nil, ErrVQUICManagerConfig
	}
	policy := resolveManagerSNIPolicy(
		pubSeed,
		veil.TransportVQUIC,
		config.SNIPolicy,
		config.SNIClasses,
		config.SNISlots,
		config.AllowedSNIs,
		config.FallbackAddr,
		config.DeniedProviders,
		config.DisableAutoPin,
	)
	picker := config.SNIPicker
	if picker == nil {
		picker = veil.NewSNIPicker(veil.SNIPickerConfig{
			LocalSeed:       pubSeed,
			DeniedProviders: config.DeniedProviders,
			AllowMITMBypass: config.AllowMITMBypass,
		})
	}
	timeout := cmp.Or(config.HandshakeTimeout, defaultVQUICHandshakeTimeout)
	maxSessions := cmp.Or(config.MaxSessions, defaultVQUICMaxSessions)
	maxPending := cmp.Or(config.MaxPending, defaultVQUICMaxPending)
	maxClockSkew := cmp.Or(config.MaxClockSkew, defaultVQUICMaxClockSkew)
	idleTimeout := cmp.Or(config.IdleTimeout, defaultVQUICIdleTimeout)
	fbPolicy := config.FallbackPolicy
	if fbPolicy == (veil.FallbackPolicy{}) {
		if veil.IsLoopbackFallbackAddr(policy.FallbackAddr) {
			fbPolicy = veil.DefaultLocalFallbackPolicy()
		} else {
			fbPolicy = veil.DefaultUDPFallbackPolicy()
		}
	}
	fbLimiter := veil.NewFallbackLimiter(fbPolicy, nil)
	m := &VQUICManager{
		peers:                 config.Peers,
		shortID:               config.ShortID,
		networkID:             config.NetworkID,
		allowPublicNetwork:    config.AllowPublicNetwork,
		sniPolicy:             policy,
		sniPicker:             picker,
		timeout:               timeout,
		idleTimeout:           idleTimeout,
		keepalive:             config.Keepalive,
		maxClockSkew:          maxClockSkew,
		maxSessions:           maxSessions,
		maxPending:            maxPending,
		outboundOnly:          config.OutboundOnly,
		disablePeerTestHelper: config.DisablePeerTestHelper || config.OutboundOnly,
		enableStartupPeerTest: config.EnableStartupPeerTest,
		done:                  make(chan struct{}),
		pending:               make(chan struct{}, maxPending),
		punchPending:          make(chan struct{}, vquicMaxPunchPending),
		sessionsByPeer:        make(map[foundation.Hash]*vquicSession),
		drainingByPeer:        make(map[foundation.Hash]*vquicSession),
		sessionsByCID:         make(map[[dataplanevquic.ConnIDLen]byte]*vquicSession),
		sessionsByRemote:      make(map[vquicZeroCIDKey]*vquicSession),
		dialing:               make(map[foundation.Hash]*vquicDialAttempt),
		outboundBySCID:        make(map[[dataplanevquic.ConnIDLen]byte]*vquicOutboundHandshake),
		outboundByRemote:      make(map[vquicZeroCIDKey]*vquicOutboundHandshake),
		zeroCIDReserved:       make(map[vquicZeroCIDKey]struct{}),
		retiringGen:           make(map[vquicZeroCIDKey]int),
		drainRNG:              veil.NewSmallPadRNG(),
		inboundBySCID:         make(map[[dataplanevquic.ConnIDLen]byte]*vquicInboundPending),
		pendingPinholes:       make(map[netip.AddrPort]*vquicPendingPinhole),
		peerTest:              newVQUICPeerTestState(),
		initialAssembler:      dataplanevquic.NewInitialAssembler(),
		replay:                veil.NewReplayRing(),
		ticketIssuer:          veil.NewRICacheTicketIssuer(),
		serverRICache:         veil.NewServerRICache(veil.RICacheServerMaxEntries),
		clientTicketCache:     veil.NewClientRICache(veil.RICacheClientMaxEntries),
		fallback:              dataplanevquic.NewUDPFallbackProxyWithLimiter(vquicFallbackMaxFlows, vquicFallbackIdleTTL, config.FallbackDial, fbLimiter),
		reporter:              config.PanicReporter,
		metrics:               config.Metrics,
		logger:                config.Logger,
		authDomain:            config.AuthDomain,
		hasAuthDomain:         config.HasAuthDomain,
		preferChaCha20:        config.PreferChaCha20,
		padSmallPackets:       config.PadSmallPackets,
		highThroughput:        config.HighThroughput,
		signControl:           config.SignControl,
		publishPeerTestResult: config.PublishPeerTestResult,
		onPeerTestResult:      config.OnPeerTestResult,
		onPeerTestUnavailable: config.OnPeerTestUnavailable,
		addressPolicy:         dialAddressPolicyFor(config.RequirePublicPeerAddresses),
	}
	copy(m.staticPrivate[:], config.StaticPrivate)
	copy(m.staticPublic[:], staticPubBytes)
	if config.AdmitPeer != nil {
		fn := config.AdmitPeer
		m.admitPeer.Store(&fn)
	}
	if config.OnSessionEstablished != nil {
		fn := config.OnSessionEstablished
		m.onSessionEstablished.Store(&fn)
	}
	m.sessionMaps.Store(&vquicSessionMaps{})
	return m, nil
}

// +checklocks:m.mu
func (m *VQUICManager) publishSessionMapsLocked() {
	if m.closed {
		m.sessionMaps.Store(&vquicSessionMaps{})
		return
	}
	m.sessionMaps.Store(&vquicSessionMaps{
		byPeer:   maps.Clone(m.sessionsByPeer),
		byCID:    maps.Clone(m.sessionsByCID),
		byRemote: maps.Clone(m.sessionsByRemote),
	})
}

// +checklocks:m.mu
func (m *VQUICManager) syncOutboundPendingCountLocked() {
	m.outboundPendingCount.Store(int32(len(m.outboundBySCID) + len(m.outboundByRemote)))
}

// +checklocks:m.mu
func (m *VQUICManager) syncPendingProbeCountLocked() {
	m.pendingProbeCount.Store(int32(len(m.peerTest.pendingProbes)))
}

func (m *VQUICManager) egressRingForSession(rt *vquicRuntimeState, sess *vquicSession) *vquicEgressRing {
	if rt == nil || len(rt.egressRings) == 0 {
		return nil
	}
	if sess == nil {
		return rt.egressRings[0]
	}
	return rt.egressRings[int(sess.peer[0])%len(rt.egressRings)]
}

// SetOriginProfile installs the lock-free origin server fingerprint cache
// consulted by inbound VQUIC handshakes.
func (m *VQUICManager) SetOriginProfile(profile *OriginProfile) {
	if m == nil {
		return
	}
	m.originProfile.Store(profile)
}

// EffectiveSNIPolicy returns the resolved server SNI bitset policy (including
// any deterministic per-node auto-pinning) for RouterInfo publication.
func (m *VQUICManager) EffectiveSNIPolicy() veil.SNIServerPolicy {
	if m == nil {
		return veil.SNIServerPolicy{}
	}
	policy := m.sniPolicy
	policy.CustomSNIs = slices.Clone(policy.CustomSNIs)
	return policy
}

// Start binds the UDP socket and starts the 4-stage VQUIC datagram pipeline.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Start(parent context.Context, bindings TransportBindings) error {
	if bindings.VQUIC == nil || bindings.LocalInfo == nil || bindings.HandleI2NP == nil || bindings.Clock == nil {
		return ErrVQUICManagerConfig
	}
	if _, _, _, _, err := snapshotLocalVeilInfo(bindings.LocalInfo, m.signControl, m.networkID, ErrVQUICManagerConfig); err != nil {
		return err
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return ErrVQUICSession
	}
	var staticPrivate [32]byte
	copy(staticPrivate[:], m.staticPrivate[:])
	m.mu.RUnlock()
	defer clear(staticPrivate[:])
	staticPublic, err := ecdhPublic(staticPrivate[:])
	if err != nil {
		return ErrVQUICManagerConfig
	}
	if !m.outboundOnly && !hasVQUICLocalAddress(bindings.LocalInfo.Snapshot(), staticPublic) {
		return ErrVQUICManagerConfig
	}
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return err
	}

	var batchConn ssu2BatchCapabilities
	if existing, ok := bindings.VQUIC.(ssu2BatchCapabilities); ok {
		batchConn = existing
	} else {
		var batchErr error
		batchConn, batchErr = dataplanessu2.NewUDPBatchConnWithOptions(bindings.VQUIC, dataplanessu2.BatchOptions{EnableGRO: true})
		if batchErr != nil {
			return batchErr
		}
	}

	workers := parallelism.Workers(vquicAuthQueuePerWorker)
	authQueues := make([]chan vquicInboundJob, workers)
	dispatchQueues := make([]chan vquicDispatchItem, workers)
	for i := range workers {
		authQueues[i] = make(chan vquicInboundJob, vquicAuthQueuePerWorker)
		dispatchQueues[i] = make(chan vquicDispatchItem, vquicDispatchQueuePerWorker)
	}
	egressWorkers := vquicEgressWorkerCount()
	egressRings := make([]*vquicEgressRing, egressWorkers)
	ringCap := max(vquicEgressQueueSize, 512)
	txCap := max(m.maxSessions*2, 512)
	for i := range egressWorkers {
		egressRings[i] = newVQUICEgressRing(ringCap, txCap)
	}

	directSock, useDirect := bindings.VQUIC.(directDeliverUDPSocket)

	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return ErrStarted
	}
	if m.closed {
		m.mu.Unlock()
		return ErrVQUICSession
	}
	m.started = true
	m.conn = bindings.VQUIC
	m.batchConn = batchConn
	if useDirect {
		m.directSocket = directSock
	}
	m.bindings = bindings
	m.ctx, m.cancel = context.WithCancel(parent)
	ctx := m.ctx
	startNano := m.monoNano(bindings.Clock.Now())
	m.resetNATStateLocked()
	if m.enableStartupPeerTest && !m.outboundOnly && HasPublishedVQUICAddress(bindings.LocalInfo.Snapshot()) {
		m.peerTestPending.Store(true)
		m.peerTest.armedAtNano = startNano
		m.peerTest.unavailableFired = false
		m.recomputeNextProbeWorkLocked()
	}
	m.ipv6Available.Store(udpSocketSupportsIPv6(bindings.VQUIC))
	m.runtimeState.Store(&vquicRuntimeState{
		bindings:       bindings,
		ctx:            ctx,
		conn:           bindings.VQUIC,
		authQueues:     authQueues,
		dispatchQueues: dispatchQueues,
		egressRings:    egressRings,
	})
	m.mu.Unlock()

	if useDirect {
		directSock.setDirectDeliver(m.enqueueInboundLease)
	}
	if fallbackReg, ok := bindings.VQUIC.(vquicFallbackFlowRegistrar); ok && !m.outboundOnly {
		fallbackReg.setFallbackFlowChecker(m.HasActiveFallbackFlow)
	}

	m.wg.Go(func() {
		<-ctx.Done()
		_ = m.Close()
	})
	extraLoops := 1 + egressWorkers // egressLoops + maintenanceLoop
	if !useDirect {
		extraLoops++ // readLoop
	}
	m.wg.Add(extraLoops + 2*workers)
	if !useDirect {
		go m.readLoop(batchConn)
	}
	for i := range workers {
		go m.authLoop(ctx, authQueues[i], dispatchQueues[i])
		go m.dispatchLoop(ctx, dispatchQueues[i])
	}
	for _, ring := range egressRings {
		go m.egressLoop(ctx, batchConn, ring)
	}
	go m.maintenanceLoop(ctx)
	go func() {
		m.wg.Wait()
		m.drainPipelineQueues()
		close(m.done)
	}()
	return nil
}

func drainVQUICAuthQueue(q chan vquicInboundJob) {
	for {
		select {
		case job := <-q:
			if job.lease != nil {
				job.lease.Release()
			}
		default:
			return
		}
	}
}

func (m *VQUICManager) drainPipelineQueues() {
	rt := m.runtimeState.Load()
	if rt == nil {
		return
	}
	for _, q := range rt.authQueues {
		drainVQUICAuthQueue(q)
	}
	for _, q := range rt.dispatchQueues {
		for {
			select {
			case item := <-q:
				item.lease.ReleaseSensitive()
			default:
				goto nextDisp
			}
		}
	nextDisp:
	}
	for _, ring := range rt.egressRings {
		if ring != nil {
			ring.closeAndDrain()
		}
	}
}

func udpSocketSupportsIPv6(sock UDPSocket) bool {
	if sock == nil {
		return false
	}
	addr, ok := sock.LocalAddr().(*net.UDPAddr)
	if !ok || addr == nil || addr.IP == nil {
		return true
	}
	return addr.IP.To4() == nil
}

// Close closes the VQUIC socket, fallback proxy, and all active sessions.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Close() error {
	var closeErr error
	m.close.Do(func() {
		m.closing.Store(true)
		m.resetGen.Add(1)
		m.mu.Lock()
		m.closed = true
		conn := m.conn
		batchConn := m.batchConn
		directSock := m.directSocket
		cancel := m.cancel
		sessions := make([]*vquicSession, 0, len(m.sessionsByPeer)+len(m.drainingByPeer))
		for _, sess := range m.sessionsByPeer {
			sessions = append(sessions, sess)
		}
		for _, sess := range m.drainingByPeer {
			sessions = append(sessions, sess)
		}
		clear(m.sessionsByPeer)
		clear(m.drainingByPeer)
		clear(m.sessionsByCID)
		clear(m.sessionsByRemote)
		clear(m.zeroCIDReserved)
		var dialCancels []context.CancelCauseFunc
		if len(m.dialing) > 0 {
			dialCancels = make([]context.CancelCauseFunc, 0, len(m.dialing))
			for peer, pending := range m.dialing {
				if pending.cancel != nil {
					dialCancels = append(dialCancels, pending.cancel)
				}
				delete(m.dialing, peer)
			}
		}
		m.publishSessionMapsLocked()
		m.activeSessions.Store(0)
		m.drainingCount.Store(0)
		if m.metrics != nil {
			m.metrics.SetTransportVQUICSessions(0)
		}
		for _, pending := range m.inboundBySCID {
			pending.state.Wipe()
			if pending.state.Client1RTT != nil {
				pending.state.Client1RTT.Wipe()
			}
			if pending.state.Server1RTT != nil {
				pending.state.Server1RTT.Wipe()
			}
		}
		clear(m.inboundBySCID)
		m.inboundPendingCount.Store(0)
		m.clearPendingPinholesLocked()
		pendingProbes := m.drainPendingProbesLocked()
		m.peerTestPending.Store(false)
		m.peerTest.armedAtNano = 0
		m.peerTest.unavailableFired = false
		clear(m.peerTest.failedBobs)
		clear(m.peerTest.rejectedBobs)
		m.recomputeNextProbeWorkLocked()
		m.resetNATStateLocked()
		if m.serverRICache != nil {
			m.serverRICache.Clear()
		}
		if m.clientTicketCache != nil {
			m.clientTicketCache.Clear()
		}
		m.mu.Unlock()

		for _, cancelDial := range dialCancels {
			cancelDial(context.Canceled)
		}
		m.wipeAndUnregisterProbes(pendingProbes)

		if directSock != nil {
			directSock.setDirectDeliver(nil)
		}
		if fallbackReg, ok := conn.(vquicFallbackFlowRegistrar); ok {
			fallbackReg.setFallbackFlowChecker(nil)
		}
		if cancel != nil {
			cancel()
		}
		if rt := m.runtimeState.Load(); rt != nil {
			for _, ring := range rt.egressRings {
				if ring != nil {
					ring.closeAndDrain()
				}
			}
		}
		if m.fallback != nil {
			m.fallback.Close()
		}
		for _, sess := range sessions {
			m.releaseSessionRoute(sess, false)
		}
		if batchConn != nil {
			closeErr = batchConn.Close()
		} else if conn != nil {
			closeErr = conn.Close()
		}
		for _, sess := range sessions {
			sess.close()
		}
	})
	return closeErr
}

// Wait blocks until all workers stop and wipes static keys.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Wait() error {
	m.mu.Lock()
	started := m.started
	done := m.done
	if !started {
		m.closed = true
		m.closing.Store(true)
		m.releaseSensitive()
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	<-done
	m.releaseSensitive()
	m.mu.RLock()
	err := m.err
	m.mu.RUnlock()
	return err
}

// Status reports manager liveness and terminal socket error.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) Status() TransportStatus {
	m.mu.RLock()
	status := TransportStatus{Running: m.started && m.ctx != nil && m.ctx.Err() == nil, Error: m.err}
	m.mu.RUnlock()
	return status
}

// ActiveSessionCount returns the number of established VQUIC sessions.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) ActiveSessionCount() int {
	return int(m.activeSessions.Load())
}

func (m *VQUICManager) HasAnySession() bool {
	return m != nil && m.activeSessions.Load() > 0
}

func (m *VQUICManager) HasSession(peer foundation.Hash) bool {
	return m != nil && m.contextErr() == nil && m.session(peer) != nil
}

func (m *VQUICManager) SessionViable(peer foundation.Hash) bool {
	return m.HasSession(peer)
}

// InspectPeerSession returns a read-only snapshot of the active VQUIC session
// for peer without exposing mutable session state.
func (m *VQUICManager) InspectPeerSession(peer foundation.Hash) (PeerSessionSnapshot, bool) {
	if m == nil || m.contextErr() != nil {
		return PeerSessionSnapshot{}, false
	}
	sess := m.session(peer)
	if sess == nil {
		return PeerSessionSnapshot{}, false
	}
	sess.mu.Lock()
	if sess.closed || sess.draining {
		sess.mu.Unlock()
		return PeerSessionSnapshot{}, false
	}
	datagramCapable := sess.datagramCapable
	var srtt time.Duration
	if sess.hasRTT {
		srtt = sess.srtt
	}
	lastNano := max(sess.lastActivityNano, sess.lastAppActivityNano)
	sess.mu.Unlock()
	var lastActivity time.Time
	if lastNano != 0 {
		now := m.now()
		nowNano := m.monoNano(now)
		elapsed := max(nowNano-lastNano, 0)
		lastActivity = now.Add(-time.Duration(elapsed))
	}
	return PeerSessionSnapshot{
		Transport:       TransportVQUIC,
		DatagramCapable: datagramCapable,
		PadSmallPackets: m.padSmallPackets,
		SRTT:            srtt,
		LastActivity:    lastActivity,
	}, true
}

func (m *VQUICManager) PreparedViableSession(peer foundation.Hash) (SessionSender, bool, bool) {
	if m == nil || m.contextErr() != nil {
		return nil, false, false
	}
	sess := m.session(peer)
	if sess == nil {
		return nil, false, false
	}
	return vquicSessionSender{manager: m, peer: peer, session: sess}, true, true
}

// PeerReachable reports whether info carries a dialable VQUIC address matching
// this manager's network ID and address policy.
func (m *VQUICManager) PeerReachable(info foundation.NetworkDatabaseRouterInfo) bool {
	if m == nil || !routerInfoMatchesNetwork(info, m.networkID) {
		return false
	}
	mode := ntcp2AddressRequireIPv4
	if m.ipv6Available.Load() {
		mode = ntcp2AddressPreferIPv4
	}
	_, err := selectVQUICAddressForNetwork(info, mode, m.addressPolicy)
	return err == nil
}

// SetPeerAdmission atomically replaces the peer admission callback and advances
// admissionGen under m.mu so concurrent handshakes cannot install stale peers.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) SetPeerAdmission(fn PeerAdmissionFunc) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if fn == nil {
		m.admitPeer.Store(nil)
	} else {
		cb := fn
		m.admitPeer.Store(&cb)
	}
	m.admissionGen.Add(1)
	if m.serverRICache != nil {
		m.serverRICache.Clear()
	}
	if m.clientTicketCache != nil {
		m.clientTicketCache.Clear()
	}
	m.mu.Unlock()
}

func (m *VQUICManager) currentPeerAdmission() PeerAdmissionFunc {
	if m == nil {
		return nil
	}
	if p := m.admitPeer.Load(); p != nil {
		return *p
	}
	return nil
}

// DisconnectPeer tears down any established session, cancels active outbound
// dials, and evicts pending inbound replies and pinholes for peer.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) DisconnectPeer(peer foundation.Hash) int {
	if m == nil {
		return 0
	}
	dropped := 0
	if m.DropSession(peer) {
		dropped++
	}
	var evictedDial bool
	var dialDone <-chan struct{}
	var cancelDial context.CancelCauseFunc
	var evictedSCIDs [][dataplanevquic.ConnIDLen]byte
	var draining *vquicSession
	var retireDrainingGen bool
	m.mu.Lock()
	if pending := m.dialing[peer]; pending != nil {
		delete(m.dialing, peer)
		evictedDial = true
		dialDone = pending.done
		cancelDial = pending.cancel
	}
	if d := m.drainingByPeer[peer]; d != nil {
		draining = d
		delete(m.drainingByPeer, peer)
		if d.zeroLocalCID {
			if m.sessionsByRemote[d.zeroCIDKey()] == d {
				delete(m.sessionsByRemote, d.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[d.localCID] == d {
				delete(m.sessionsByCID, d.localCID)
			}
		}
		m.publishSessionMapsLocked()
		m.drainingCount.Store(int32(len(m.drainingByPeer)))
		retireDrainingGen = m.prepareRetireSessionGenLocked(d)
	}
	for scid, pend := range m.inboundBySCID {
		if pend != nil && pend.peer == peer {
			if pend.state != nil {
				pend.state.Wipe()
			}
			delete(m.inboundBySCID, scid)
			evictedSCIDs = append(evictedSCIDs, scid)
		}
	}
	if len(evictedSCIDs) > 0 {
		m.inboundPendingCount.Store(int32(len(m.inboundBySCID)))
	}
	pinholeEvicted := false
	for addr, ph := range m.pendingPinholes {
		if ph != nil && ph.peer == peer {
			clear(ph.pkt)
			delete(m.pendingPinholes, addr)
			pinholeEvicted = true
		}
	}
	if pinholeEvicted {
		m.recomputeNextProbeWorkLocked()
	}
	if m.serverRICache != nil {
		m.serverRICache.DeletePeer(peer)
	}
	if m.clientTicketCache != nil {
		m.clientTicketCache.Delete(peer)
	}
	m.mu.Unlock()
	if cancelDial != nil {
		cancelDial(ErrPeerDenied)
	}
	if evictedDial {
		if dialDone != nil {
			<-dialDone
		}
		if m.DropSession(peer) {
			dropped++
		}
		m.mu.Lock()
		if m.serverRICache != nil {
			m.serverRICache.DeletePeer(peer)
		}
		if m.clientTicketCache != nil {
			m.clientTicketCache.Delete(peer)
		}
		m.mu.Unlock()
	}
	if draining != nil {
		m.sendCloseFrame(draining)
		draining.close()
		m.releaseSessionRoute(draining, retireDrainingGen)
		dropped++
	}
	for _, scid := range evictedSCIDs {
		m.unregisterCID(scid)
	}
	return dropped
}

// DropSession terminates any established VQUIC session to peer.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) DropSession(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	sess := m.sessionsByPeer[peer]
	retireGen := false
	if sess != nil {
		delete(m.sessionsByPeer, peer)
		if sess.zeroLocalCID {
			if m.sessionsByRemote[sess.zeroCIDKey()] == sess {
				delete(m.sessionsByRemote, sess.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[sess.localCID] == sess {
				delete(m.sessionsByCID, sess.localCID)
			}
		}
		m.publishSessionMapsLocked()
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
		if m.metrics != nil {
			m.metrics.SetTransportVQUICSessions(uint64(len(m.sessionsByPeer)))
			m.metrics.IncTransportDisconnections()
		}
		retireGen = m.prepareRetireSessionGenLocked(sess)
	}
	m.mu.Unlock()
	if sess == nil {
		return false
	}
	m.sendCloseFrame(sess)
	sess.close()
	m.releaseSessionRoute(sess, retireGen)
	return true
}

// ResetSessions drops established VQUIC sessions, cancels in-flight dials, and
// clears outbound-only connected UDP peers and RI caches without closing the
// listening socket.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) ResetSessions() int {
	return m.resetSessions(true)
}

// ResetSessionsForNetworkChange tears down established VQUIC sessions, cancels
// in-flight dials, clears server RI cache entries, and resets NAT state after
// an OS network change. On dedicated non-public networks it preserves client
// RI-cache tickets whose local RouterInfo identity digest still matches; on
// public anonymity networks (netId=2) it clears client tickets as well.
//
// +checklocksexclude:m.mu
func (m *VQUICManager) ResetSessionsForNetworkChange() int {
	if m == nil {
		return 0
	}
	return m.resetSessions(m.networkID == vquicPublicNetworkID)
}

// +checklocksexclude:m.mu
func (m *VQUICManager) resetSessions(clearClientTickets bool) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	m.resetGen.Add(1)
	sessions := make([]*vquicSession, 0, len(m.sessionsByPeer)+len(m.drainingByPeer))
	for peer, sess := range m.sessionsByPeer {
		sessions = append(sessions, sess)
		delete(m.sessionsByPeer, peer)
	}
	for peer, sess := range m.drainingByPeer {
		sessions = append(sessions, sess)
		delete(m.drainingByPeer, peer)
	}
	clear(m.sessionsByCID)
	clear(m.sessionsByRemote)
	m.publishSessionMapsLocked()
	if m.serverRICache != nil {
		m.serverRICache.Clear()
	}
	if clearClientTickets && m.clientTicketCache != nil {
		m.clientTicketCache.Clear()
	}
	var dialCancels []context.CancelCauseFunc
	if len(m.dialing) > 0 {
		dialCancels = make([]context.CancelCauseFunc, 0, len(m.dialing))
		for peer, pending := range m.dialing {
			if pending.cancel != nil {
				dialCancels = append(dialCancels, pending.cancel)
			}
			delete(m.dialing, peer)
		}
	}
	conn := m.conn
	m.activeSessions.Store(0)
	m.drainingCount.Store(0)
	if m.metrics != nil {
		m.metrics.SetTransportVQUICSessions(0)
		for range len(sessions) {
			m.metrics.IncTransportDisconnections()
		}
	}
	var expiredInboundCIDs [][dataplanevquic.ConnIDLen]byte
	for scid, pending := range m.inboundBySCID {
		pending.state.Wipe()
		if len(pending.completedReply) == 0 || !pending.sessionInstalled {
			if len(pending.completedReply) == 0 {
				wipePendingHandshakeKeys(pending.state)
			}
			expiredInboundCIDs = append(expiredInboundCIDs, scid)
		}
		delete(m.inboundBySCID, scid)
	}
	m.inboundPendingCount.Store(0)
	m.clearPendingPinholesLocked()
	resetProbes := m.resetPeerTestStateLocked()
	m.resetNATStateLocked()
	retireFlags := make([]bool, len(sessions))
	for i, sess := range sessions {
		retireFlags[i] = m.prepareRetireSessionGenLocked(sess)
	}
	m.mu.Unlock()
	for _, scid := range expiredInboundCIDs {
		m.unregisterCID(scid)
	}
	for _, cancelDial := range dialCancels {
		cancelDial(context.Canceled)
	}
	m.wipeAndUnregisterProbes(resetProbes)
	for i, sess := range sessions {
		sess.close()
		m.releaseSessionRoute(sess, retireFlags[i])
	}
	if dropper, ok := conn.(interface{ DropAllPeers() }); ok {
		dropper.DropAllPeers()
	}
	return len(sessions)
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

type vquicSessionSender struct {
	manager *VQUICManager
	peer    foundation.Hash
	session *vquicSession
}

func (m *VQUICManager) PreparedSession(peer foundation.Hash) (SessionSender, error) {
	sess := m.session(peer)
	if sess == nil || m.contextErr() != nil {
		return nil, ErrSessionUnavailable
	}
	return vquicSessionSender{manager: m, peer: peer, session: sess}, nil
}

func (s vquicSessionSender) Send(ctx context.Context, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.manager.contextErr() != nil || s.manager.session(s.peer) != s.session {
		return ErrSessionUnavailable
	}
	return s.manager.sendI2NP(ctx, s.session, message)
}

func (s vquicSessionSender) SendUnreliable(ctx context.Context, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.manager.contextErr() != nil || s.manager.session(s.peer) != s.session {
		return ErrSessionUnavailable
	}
	return s.manager.sendI2NPUnreliable(ctx, s.session, message)
}

func (m *VQUICManager) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return sendPreparedSession(ctx, m, peer, message)
}

// SendUnreliable sends message using RFC 9221 FrameDatagram (0x31) when the
// established VQUIC session negotiated datagram support and the encoded message
// fits in a single datagram; otherwise it falls back to reliable Send.
func (m *VQUICManager) SendUnreliable(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sess := m.session(peer)
	if sess == nil || m.contextErr() != nil {
		return ErrSessionUnavailable
	}
	return m.sendI2NPUnreliable(ctx, sess, message)
}

func (m *VQUICManager) sendI2NPUnreliable(ctx context.Context, sess *vquicSession, message foundation.I2NPMessage) error {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	totalLen := foundation.I2NPTransportHeaderLen + len(message.Payload)
	if !sess.datagramCapable || totalLen > vquicMaxUnreliableDatagram {
		return m.sendI2NP(ctx, sess, message)
	}
	frameLen := 1 + dataplanevquic.VarIntLen(uint64(totalLen)) + totalLen
	nowNano := m.nowNano()

	sess.mu.Lock()
	if sess.closed || sess.draining || sess.sendCipher == nil {
		sess.mu.Unlock()
		return ErrSessionUnavailable
	}
	queuedCount := len(sess.unreliableFrames) - sess.unreliableHead
	effBytes := min(sess.maxUnreliableBytes(), max(vquicMaxUnreliableBytes, sess.cwnd/4))
	effFrames := min(sess.maxUnreliableFrames(), max(vquicMaxUnreliableFrames, effBytes/vquicShapedTargetPayload))
	if sess.unreliableBytes+frameLen > effBytes || queuedCount >= effFrames {
		sess.mu.Unlock()
		if m.metrics != nil {
			m.metrics.IncTransportVQUICUnreliableDrops()
		}
		return nil
	}
	lease, ok := pool.AcquireLease(frameLen)
	if !ok {
		sess.mu.Unlock()
		if m.metrics != nil {
			m.metrics.IncTransportVQUICUnreliableDrops()
		}
		return nil
	}
	buf, ok := lease.Bytes(frameLen)
	if !ok {
		lease.Release()
		sess.mu.Unlock()
		if m.metrics != nil {
			m.metrics.IncTransportVQUICUnreliableDrops()
		}
		return nil
	}
	var i2npHdr [foundation.I2NPTransportHeaderLen]byte
	i2npHdr[0] = uint8(message.Header.Type)
	binary.BigEndian.PutUint32(i2npHdr[1:5], message.Header.ID)
	binary.BigEndian.PutUint32(i2npHdr[5:9], uint32(message.Header.Expiration/1000))
	dst := buf[:0]
	dst = append(dst, dataplanevquic.FrameDatagramLen)
	dst = dataplanevquic.AppendVarInt(dst, uint64(totalLen))
	dst = append(dst, i2npHdr[:]...)
	dst = append(dst, message.Payload...)
	sess.unreliableFrames = append(sess.unreliableFrames, vquicPendingFrame{lease: lease, n: len(dst)})
	sess.unreliableBytes += len(dst)

	sess.lastAppActivityNano = nowNano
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
	if m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(totalLen))
	}
	return nil
}

func isVQUICPriorityType(msgType foundation.I2NPMessageType) bool {
	switch msgType {
	case foundation.I2NPTunnelData, foundation.I2NPGarlic, foundation.I2NPTunnelGateway:
		// Route all TunnelGateway payloads through the FIFO bulk queue regardless
		// of size so small ExistingSession replies cannot overtake a preceding
		// multi-fragment NewSessionReply on the same tunnel.
		return false
	default:
		return true
	}
}

func isVQUICPriorityMessage(message foundation.I2NPMessage) bool {
	return isVQUICPriorityType(message.Header.Type)
}

func (m *VQUICManager) targetPayload() int {
	if m.padSmallPackets {
		return vquicShapedTargetPayload
	}
	return vquicTargetPayload
}

func (m *VQUICManager) targetPayloadForSession(sess *vquicSession) int {
	if !m.padSmallPackets {
		return vquicTargetPayload
	}
	if sess != nil && sess.zeroPeerCID {
		return vquicShapedZeroPeerTargetPayload
	}
	return vquicShapedTargetPayload
}

func (m *VQUICManager) maxFragPayload() int {
	if m.padSmallPackets {
		return vquicShapedMaxFragPayload
	}
	return vquicMaxFragPayload
}

func (m *VQUICManager) sendI2NP(ctx context.Context, sess *vquicSession, message foundation.I2NPMessage) error {
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	totalLen := foundation.I2NPTransportHeaderLen + len(message.Payload)
	if totalLen > 0xffff {
		return foundation.I2NPErrPayloadTooLarge
	}

	var i2npHdr [foundation.I2NPTransportHeaderLen]byte
	i2npHdr[0] = uint8(message.Header.Type)
	binary.BigEndian.PutUint32(i2npHdr[1:5], message.Header.ID)
	binary.BigEndian.PutUint32(i2npHdr[5:9], uint32(message.Header.Expiration/1000))
	priority := isVQUICPriorityMessage(message)

	// Wait for BDP-bounded queue budget honoring ctx.Done() so standing queue
	// delay stays bounded instead of inflating Streaming/probe RTTs.
	var nowNano int64
	for {
		nowNano = m.nowNano()
		sess.mu.Lock()
		if sess.closed || sess.draining || sess.sendCipher == nil {
			sess.mu.Unlock()
			return ErrSessionUnavailable
		}
		if priority {
			queuedCount := len(sess.priorityFrames) - sess.priorityHead
			if sess.priorityBytes+totalLen <= vquicMaxPriorityBytes && queuedCount < vquicMaxPriorityFrames {
				break
			}
		} else {
			maxBytes, maxFrames := sess.bulkQueueLimitsLocked()
			queuedCount := len(sess.pendingFrames) - sess.pendingHead
			queueEmpty := sess.pendingBytes == 0 && queuedCount == 0
			withinBudget := sess.pendingBytes+totalLen <= maxBytes && queuedCount < maxFrames
			if queueEmpty || withinBudget {
				break
			}
		}
		waitCh := sess.spaceWaitChLocked()
		sess.mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// Encode compact FrameI2NPSingle (2-3B overhead) if it fits in one MTU,
	// otherwise slice into FrameI2NPFrag chunks directly inside pooled slabs.
	maxSingle := m.targetPayload() - 32 // leave headroom for piggybacked ACK
	maxFrag := m.maxFragPayload()
	appendFrame := func(frame vquicPendingFrame) {
		if priority {
			sess.priorityFrames = append(sess.priorityFrames, frame)
			sess.priorityBytes += frame.n
			return
		}
		sess.pendingFrames = append(sess.pendingFrames, frame)
		sess.pendingBytes += frame.n
	}
	if totalLen <= maxSingle {
		frameLen := 1 + dataplanevquic.VarIntLen(uint64(totalLen)) + totalLen
		lease, ok := pool.AcquireLease(frameLen)
		if !ok {
			sess.mu.Unlock()
			return ErrVQUICSession
		}
		buf, ok := lease.Bytes(frameLen)
		if !ok {
			lease.Release()
			sess.mu.Unlock()
			return ErrVQUICSession
		}
		dst := buf[:0]
		dst = append(dst, dataplanevquic.FrameI2NPSingle)
		dst = dataplanevquic.AppendVarInt(dst, uint64(totalLen))
		dst = append(dst, i2npHdr[:]...)
		dst = append(dst, message.Payload...)
		appendFrame(vquicPendingFrame{lease: lease, n: len(dst)})
	} else {
		sess.nextMsgID++
		msgID := sess.nextMsgID
		for offset := 0; offset < totalLen; offset += maxFrag {
			chunkLen := min(maxFrag, totalLen-offset)
			frameLen := 1 + 10 + chunkLen
			lease, ok := pool.AcquireLease(frameLen)
			if !ok {
				sess.mu.Unlock()
				return ErrVQUICSession
			}
			buf, ok := lease.Bytes(frameLen)
			if !ok {
				lease.Release()
				sess.mu.Unlock()
				return ErrVQUICSession
			}
			buf[0] = dataplanevquic.FrameI2NPFrag
			binary.BigEndian.PutUint32(buf[1:5], msgID)
			binary.BigEndian.PutUint16(buf[5:7], uint16(totalLen))
			binary.BigEndian.PutUint16(buf[7:9], uint16(offset))
			binary.BigEndian.PutUint16(buf[9:11], uint16(chunkLen))
			writeVQUICSlice(buf[11:11+chunkLen], i2npHdr[:], message.Payload, offset)
			appendFrame(vquicPendingFrame{lease: lease, n: frameLen})
		}
	}

	sess.lastAppActivityNano = nowNano
	scheduleTX := false
	wakePaced := false
	if !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	} else if priority && sess.txQueued {
		sess.paceWakeNow.Store(true)
		wakePaced = true
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()

	if scheduleTX {
		m.scheduleSessionTX(sess)
	} else if wakePaced {
		m.wakeEgressRing(sess)
	}
	if m.metrics != nil {
		m.metrics.AddTransportSentBytes(uint64(totalLen))
	}
	return nil
}

func writeVQUICSlice(dst, hdr, body []byte, offset int) {
	if offset < len(hdr) {
		n := copy(dst, hdr[offset:])
		copy(dst[n:], body)
		return
	}
	copy(dst, body[offset-len(hdr):])
}

// +checklocks:sess.mu
func (m *VQUICManager) sealStandaloneACKLocked(sess *vquicSession, ackPayload []byte, nowNano int64) (vquicEgressPacket, error) {
	defer func() {
		clear(ackPayload)
	}()
	origLen := len(ackPayload)
	padLen := 0
	if m.padSmallPackets {
		pnLen := dataplanevquic.ChoosePNLen(sess.nextSendPN, sess.oldestUnackedPNLocked())
		minPlain := max(4-pnLen+dataplanevquic.HeaderSampleBytes-dataplanevquic.AEADTagLen, 1)
		hdrOverhead := 1 + len(sess.peerCIDSlice()) + pnLen + dataplanevquic.AEADTagLen
		ackWireLen := hdrOverhead + max(origLen, minPlain)
		maxAmpWire := min(uint64(vquicPadWireCeiling), sess.unackedRecvWireBytes*2)
		if maxAmpWire > uint64(ackWireLen) {
			maxPad := min(int(maxAmpWire-uint64(ackWireLen)), vquicPadPlainCeiling-origLen)
			if maxPad > 0 {
				padLen = sess.shaper.NextACKPadLen(maxPad)
			}
		}
	}
	ackPkt, ackErr := m.sealShortHeaderWithModePaddedToLocked(sess, ackPayload, padLen, nil, vquicTrackNone, sess.remote, nowNano)
	if ackErr != nil {
		return vquicEgressPacket{}, ackErr
	}
	sess.clearACKPendingLocked()
	return ackPkt, nil
}

// +checklocks:sess.mu
func (m *VQUICManager) prepareTXACKLocked(
	sess *vquicSession,
	plainBuf []byte,
	firstFrameLen int,
	maxTargetPlain int,
	nowNano int64,
	dst []vquicEgressPacket,
	maxPlain *int,
) (plain []byte, nextDst []vquicEgressPacket, piggybacked bool, stop bool) {
	plain = plainBuf[:0]
	if !sess.ackPending || len(sess.ackRanges) == 0 {
		return plain, dst, false, false
	}
	ackDelayUs := uint64(max((nowNano-sess.largestRecvAtNano)/1000, 0))
	plain = dataplanevquic.AppendACKRanges(plain, ackDelayUs, sess.ackRanges)
	if len(plain) == 0 {
		return plain, dst, false, false
	}
	if len(plain)+firstFrameLen <= maxTargetPlain {
		return plain, dst, true, false
	}
	ackPkt, ackErr := m.sealStandaloneACKLocked(sess, plain, nowNano)
	*maxPlain = max(*maxPlain, min(len(plain), len(plainBuf)))
	if ackErr != nil {
		return plainBuf[:0], dst, false, true
	}
	dst = append(dst, ackPkt)
	return plainBuf[:0], dst, false, len(dst) >= vquicBatchSize
}

func packVQUICFrameQueue(plain []byte, frames []vquicPendingFrame, head *int, totalBytes *int, packed *int, hasSingleton *bool, targetPayload int) []byte {
	for *head < len(frames) {
		f := &frames[*head]
		if f.singleton && *hasSingleton {
			break
		}
		if *packed > 0 && len(plain)+f.n > targetPayload {
			break
		}
		if data, ok := f.lease.Bytes(f.n); ok {
			plain = append(plain, data...)
			*packed++
			if f.singleton {
				*hasSingleton = true
			}
		}
		*totalBytes -= f.n
		f.release()
		frames[*head] = vquicPendingFrame{}
		*head++
	}
	return plain
}

// +checklocks:sess.mu
func (m *VQUICManager) nextTXPadLenLocked(sess *vquicSession, plainLen int, nowNano int64) int {
	if !m.padSmallPackets {
		return 0
	}
	if plainLen < vquicPadPlainCeiling {
		return sess.shaper.NextPadLen(nowNano, plainLen, vquicPadPlainCeiling-plainLen, vquicPadPlainCeiling, vquicPadSteadyMax, vquicPadPlainCeiling)
	}
	sess.shaper.RecordTX(nowNano)
	pnLen := dataplanevquic.ChoosePNLen(sess.nextSendPN, sess.oldestUnackedPNLocked())
	hdrOverhead := 1 + len(sess.peerCIDSlice()) + pnLen + dataplanevquic.AEADTagLen
	unpaddedWire := hdrOverhead + plainLen
	if unpaddedWire < vquicShapedBulkWireTarget {
		return vquicShapedBulkWireTarget - unpaddedWire
	}
	return 0
}

// +checklocks:sess.mu
func (m *VQUICManager) flushUnreliablePacketLocked(
	sess *vquicSession,
	plain, plainBuf []byte,
	targetPayload int,
	hasPiggybackedACK, wanPacing bool,
	nowNano int64,
	maxPlain *int,
	dst []vquicEgressPacket,
) ([]vquicEgressPacket, bool) {
	if !hasPiggybackedACK {
		if lease, frameLen, direct := sess.popSingleUnreliableForDirectSealLocked(targetPayload); direct {
			payload, bytesOK := lease.Bytes(frameLen)
			if !bytesOK {
				lease.ReleaseSensitive()
				return dst, true
			}
			padLen := m.nextTXPadLenLocked(sess, frameLen, nowNano)
			pkt, err := m.sealShortHeaderWithModePaddedToLocked(sess, payload, padLen, nil, vquicTrackUnreliable, sess.remote, nowNano)
			lease.ReleaseSensitive()
			if err != nil {
				return dst, false
			}
			dst = append(dst, pkt)
			if wanPacing {
				sess.advanceWANPacingLocked(pkt.n)
			}
			return dst, true
		}
	}
	packed := 0
	hasSingleton := false
	plain = packVQUICFrameQueue(plain, sess.unreliableFrames, &sess.unreliableHead, &sess.unreliableBytes, &packed, &hasSingleton, targetPayload)
	if packed == 0 {
		*maxPlain = max(*maxPlain, min(len(plain), len(plainBuf)))
		if cap(plain) > len(plainBuf) {
			clear(plain)
		}
		return dst, true
	}
	padLen := m.nextTXPadLenLocked(sess, len(plain), nowNano)
	*maxPlain = max(*maxPlain, min(len(plain), len(plainBuf)))
	pkt, err := m.sealShortHeaderWithModePaddedToLocked(sess, plain, padLen, nil, vquicTrackUnreliable, sess.remote, nowNano)
	if cap(plain) > len(plainBuf) {
		clear(plain)
	}
	if err != nil {
		return dst, false
	}
	if hasPiggybackedACK {
		sess.clearACKPendingLocked()
	}
	dst = append(dst, pkt)
	if wanPacing {
		sess.advanceWANPacingLocked(pkt.n)
	}
	return dst, true
}

// +checklocks:sess.mu
func (m *VQUICManager) flushSessionTXLocked(sess *vquicSession, nowNano int64, dst []vquicEgressPacket) []vquicEgressPacket {
	if sess.closed || sess.sendCipher == nil {
		return dst
	}
	plainBuf := sess.txPlainBuf[:]
	maxPlain := 0
	startLen := len(dst)
	sameRemoteTail := 0
	if m.padSmallPackets {
		for i := len(dst) - 1; i >= 0; i-- {
			if dst[i].remote != sess.remote || dst[i].socketGen != sess.socketGen {
				break
			}
			sameRemoteTail++
		}
	}
	wanPacing := sess.isWANPacingActiveLocked()
	burstAllowanceNano := int64(0)
	if wanPacing {
		burstAllowanceNano = sess.wanBurstAllowanceNanoLocked()
		if sess.nextPaceNano < nowNano {
			sess.nextPaceNano = nowNano
		}
	}
	maxInFlight := sess.maxInFlightCap()
	targetPayload := m.targetPayloadForSession(sess)
	for sess.hasPendingTXLocked() && len(dst) < vquicBatchSize {
		if m.padSmallPackets && sameRemoteTail+(len(dst)-startLen) >= vquicShapedMaxBurstPackets {
			break
		}
		if sess.inFlightActive >= maxInFlight {
			break
		}
		if sess.bytesInFlight >= sess.cwnd && sess.bytesInFlight > 0 {
			break
		}
		isPriority := sess.priorityHead < len(sess.priorityFrames)
		hasReliableBulk := sess.pendingHead < len(sess.pendingFrames)
		isUnreliable := !isPriority && !hasReliableBulk && sess.unreliableHead < len(sess.unreliableFrames)
		if !isPriority && wanPacing && burstAllowanceNano > 0 && sess.nextPaceNano >= nowNano+burstAllowanceNano {
			break
		}
		firstFrameLen := sess.nextPendingFrameLenLocked(isPriority, isUnreliable)
		var plain []byte
		var hasPiggybackedACK, stop bool
		plain, dst, hasPiggybackedACK, stop = m.prepareTXACKLocked(sess, plainBuf, firstFrameLen, targetPayload, nowNano, dst, &maxPlain)
		if stop || (m.padSmallPackets && sameRemoteTail+(len(dst)-startLen) >= vquicShapedMaxBurstPackets) {
			break
		}
		allowBulk := !wanPacing || burstAllowanceNano <= 0 || sess.nextPaceNano < nowNano+burstAllowanceNano
		var pkt vquicEgressPacket
		var err error
		if isUnreliable {
			var ok bool
			dst, ok = m.flushUnreliablePacketLocked(sess, plain, plainBuf, targetPayload, hasPiggybackedACK, wanPacing, nowNano, &maxPlain, dst)
			if !ok {
				break
			}
			continue
		}
		if !hasPiggybackedACK {
			if lease, frameLen, direct := sess.popSingleFrameForDirectSealLocked(isPriority, allowBulk, targetPayload); direct {
				payload, bytesOK := lease.Bytes(frameLen)
				if !bytesOK {
					lease.ReleaseSensitive()
					continue
				}
				padLen := m.nextTXPadLenLocked(sess, frameLen, nowNano)
				pkt, err = m.sealShortHeaderWithModePaddedToLocked(sess, payload, padLen, lease, vquicTrackReliable, sess.remote, nowNano)
				if err != nil {
					break
				}
				dst = append(dst, pkt)
				if wanPacing && !isPriority {
					sess.advanceWANPacingLocked(pkt.n)
				}
				continue
			}
		}
		packed := 0
		hasSingleton := false
		plain = packVQUICFrameQueue(plain, sess.priorityFrames, &sess.priorityHead, &sess.priorityBytes, &packed, &hasSingleton, targetPayload)
		if allowBulk {
			plain = packVQUICFrameQueue(plain, sess.pendingFrames, &sess.pendingHead, &sess.pendingBytes, &packed, &hasSingleton, targetPayload)
		}
		if packed == 0 {
			maxPlain = max(maxPlain, min(len(plain), len(plainBuf)))
			if cap(plain) > len(plainBuf) {
				clear(plain)
			}
			continue
		}
		padLen := m.nextTXPadLenLocked(sess, len(plain), nowNano)
		maxPlain = max(maxPlain, min(len(plain), len(plainBuf)))
		pkt, err = m.sealShortHeaderPaddedLocked(sess, plain, padLen, true, nowNano)
		if cap(plain) > len(plainBuf) {
			clear(plain)
		}
		if err != nil {
			break
		}
		if hasPiggybackedACK {
			sess.clearACKPendingLocked()
		}
		dst = append(dst, pkt)
		if wanPacing && !isPriority {
			sess.advanceWANPacingLocked(pkt.n)
		}
	}
	if maxPlain > 0 {
		clear(plainBuf[:min(maxPlain, len(plainBuf))])
	}
	if sess.priorityHead > 0 && (sess.priorityHead == len(sess.priorityFrames) || sess.priorityHead >= 64) {
		remaining := copy(sess.priorityFrames, sess.priorityFrames[sess.priorityHead:])
		clear(sess.priorityFrames[remaining:])
		sess.priorityFrames = sess.priorityFrames[:remaining]
		sess.priorityHead = 0
	}
	if sess.pendingHead > 0 && (sess.pendingHead == len(sess.pendingFrames) || sess.pendingHead >= 128) {
		remaining := copy(sess.pendingFrames, sess.pendingFrames[sess.pendingHead:])
		clear(sess.pendingFrames[remaining:])
		sess.pendingFrames = sess.pendingFrames[:remaining]
		sess.pendingHead = 0
	}
	if sess.unreliableHead > 0 && (sess.unreliableHead == len(sess.unreliableFrames) || sess.unreliableHead >= 128) {
		remaining := copy(sess.unreliableFrames, sess.unreliableFrames[sess.unreliableHead:])
		clear(sess.unreliableFrames[remaining:])
		sess.unreliableFrames = sess.unreliableFrames[:remaining]
		sess.unreliableHead = 0
	}
	maxBulkBytes, maxBulkFrames := sess.bulkQueueLimitsLocked()
	bulkSpace := sess.pendingBytes < maxBulkBytes && (len(sess.pendingFrames)-sess.pendingHead) < maxBulkFrames
	prioSpace := sess.priorityBytes < vquicMaxPriorityBytes && (len(sess.priorityFrames)-sess.priorityHead) < vquicMaxPriorityFrames
	if bulkSpace || prioSpace {
		sess.notifySpaceLocked()
	}
	return dst
}

// +checklocks:s.mu
func (s *vquicSession) advanceWANPacingLocked(wireLen int) {
	s.nextPaceNano += s.wanPaceDeltaNanoLocked(wireLen)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderLocked(sess *vquicSession, payload []byte, trackReliable bool, nowNano int64) (vquicEgressPacket, error) {
	return m.sealShortHeaderPaddedLocked(sess, payload, 0, trackReliable, nowNano)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderPaddedLocked(sess *vquicSession, payload []byte, padLen int, trackReliable bool, nowNano int64) (vquicEgressPacket, error) {
	if sess.closed || sess.sendCipher == nil {
		return vquicEgressPacket{}, ErrSessionUnavailable
	}
	if !trackReliable {
		return m.sealShortHeaderWithModePaddedToLocked(sess, payload, padLen, nil, vquicTrackNone, sess.remote, nowNano)
	}
	if sess.inFlightActive >= sess.maxInFlightCap() {
		return vquicEgressPacket{}, ErrVQUICSession
	}
	retxLease, ok := pool.AcquireLease(len(payload))
	if !ok {
		return vquicEgressPacket{}, ErrVQUICSession
	}
	retxBuf, ok := retxLease.Bytes(len(payload))
	if !ok {
		retxLease.Release()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	copy(retxBuf, payload)
	return m.sealShortHeaderWithModePaddedToLocked(sess, retxBuf, padLen, retxLease, vquicTrackReliable, sess.remote, nowNano)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderWithRetxToLocked(sess *vquicSession, payload []byte, retxLease *pool.Lease, dstRemote netip.AddrPort, nowNano int64) (vquicEgressPacket, error) {
	mode := vquicTrackNone
	if retxLease != nil {
		mode = vquicTrackReliable
	}
	return m.sealShortHeaderWithModePaddedToLocked(sess, payload, 0, retxLease, mode, dstRemote, nowNano)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderWithModeToLocked(sess *vquicSession, payload []byte, retxLease *pool.Lease, mode vquicTrackMode, dstRemote netip.AddrPort, nowNano int64) (vquicEgressPacket, error) {
	return m.sealShortHeaderWithModePaddedToLocked(sess, payload, 0, retxLease, mode, dstRemote, nowNano)
}

// +checklocks:sess.mu
func (m *VQUICManager) sealShortHeaderWithModePaddedToLocked(sess *vquicSession, payload []byte, padLen int, retxLease *pool.Lease, mode vquicTrackMode, dstRemote netip.AddrPort, nowNano int64) (vquicEgressPacket, error) {
	releaseRetx := func() {
		if retxLease != nil {
			retxLease.ReleaseSensitive()
		}
	}
	if sess.closed || sess.sendCipher == nil {
		releaseRetx()
		return vquicEgressPacket{}, ErrSessionUnavailable
	}
	if padLen < 0 {
		padLen = 0
	}
	if len(payload) > math.MaxUint16 || padLen > math.MaxUint16-len(payload) {
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	peerCID := sess.peerCIDSlice()
	pnLen := dataplanevquic.ChoosePNLen(sess.nextSendPN, sess.oldestUnackedPNLocked())
	hdrOverhead := 1 + len(peerCID) + pnLen + dataplanevquic.AEADTagLen
	paddedPlain := len(payload) + padLen
	wireCap := hdrOverhead + max(paddedPlain, 16)
	if wireCap > math.MaxUint16 {
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	if mode != vquicTrackNone && sess.inFlightActive >= sess.maxInFlightCap() {
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	if sess.sendBytesPhase >= sess.keyPhaseTarget {
		next, err := sess.sendCipher.NextKeyPhase()
		if err != nil {
			releaseRetx()
			return vquicEgressPacket{}, err
		}
		sess.sendCipher.Wipe()
		sess.sendCipher = next
		sess.sendBytesPhase = 0
		sess.keyPhaseTarget = nextVQUICKeyPhaseTarget()
	}
	pn := sess.nextSendPN
	sess.nextSendPN++

	wireLease, ok := pool.AcquireLease(wireCap)
	if !ok {
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	wireBuf, ok := wireLease.Bytes(wireCap)
	if !ok {
		wireLease.Release()
		releaseRetx()
		return vquicEgressPacket{}, ErrVQUICSession
	}
	wire, err := dataplanevquic.BuildShortHeaderPacketSlicePaddedTo(wireBuf[:0], peerCID, pn, pnLen, sess.sendCipher.KeyPhase(), payload, padLen, sess.sendCipher)
	if err != nil {
		wireLease.Release()
		releaseRetx()
		return vquicEgressPacket{}, err
	}
	if len(wire) > hdrOverhead {
		sess.sendBytesPhase += uint64(len(wire) - hdrOverhead)
	}
	sess.totalBytes += uint64(len(wire))
	if mode != vquicTrackNone {
		if mode == vquicTrackReliable {
			sess.lastActivityNano = nowNano
		}
		pto := sess.currentPTOLocked()
		entry := vquicInFlightEntry{
			payloadLease: retxLease,
			pn:           pn,
			sentAtNano:   nowNano,
			nextSendNano: nowNano + int64(pto),
			payloadLen:   uint16(len(payload)),
			wireLen:      uint16(len(wire)),
			unreliable:   mode == vquicTrackUnreliable,
		}
		if !sess.pushInFlightLocked(entry) {
			releaseRetx()
			wireLease.Release()
			return vquicEgressPacket{}, ErrVQUICSession
		}
		sess.bytesInFlight += len(wire)
	}
	return vquicEgressPacket{lease: wireLease, n: len(wire), remote: dstRemote, socketGen: sess.socketGen}, nil
}

func (m *VQUICManager) wakeEgressRing(sess *vquicSession) {
	if m.closing.Load() {
		return
	}
	rt := m.runtimeState.Load()
	ring := m.egressRingForSession(rt, sess)
	if ring == nil {
		return
	}
	select {
	case ring.notify <- struct{}{}:
	default:
	}
}

func (m *VQUICManager) scheduleSessionTX(sess *vquicSession) {
	rt := m.runtimeState.Load()
	if m.closing.Load() {
		return
	}
	ring := m.egressRingForSession(rt, sess)
	if ring == nil {
		sess.mu.Lock()
		sess.txQueued = false
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
		sess.mu.Unlock()
		return
	}
	queued, closed := ring.pushTXSession(sess)
	if closed || m.closing.Load() {
		if m.closing.Load() {
			ring.closeAndDrain()
		}
		return
	}
	if queued {
		return
	}
	// Never seal pending TX frames inline outside egressLoop: concurrent sealing
	// across goroutines can emit higher packet numbers onto the wire ahead of
	// earlier sealed packets still waiting to be enqueued. Clear txQueued so
	// maintenanceLoop re-schedules the session onto egressLoop once ring space
	// frees up.
	sess.mu.Lock()
	sess.txQueued = false
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
}

func releaseVQUICEgressPackets(pkts []vquicEgressPacket) {
	for _, pkt := range pkts {
		if pkt.lease != nil {
			pkt.lease.Release()
		}
	}
}

func (m *VQUICManager) enqueueEgressBatch(sess *vquicSession, pkts []vquicEgressPacket) {
	if len(pkts) == 0 {
		return
	}
	rt := m.runtimeState.Load()
	ring := m.egressRingForSession(rt, sess)
	if m.closing.Load() || ring == nil {
		releaseVQUICEgressPackets(pkts)
		return
	}
	var overflowScratch [vquicBatchSize]vquicEgressPacket
	overflow, closed := ring.pushBatch(pkts, overflowScratch[:0])
	if closed {
		releaseVQUICEgressPackets(pkts)
		return
	}
	if m.closing.Load() {
		releaseVQUICEgressPackets(overflow)
		ring.closeAndDrain()
		return
	}
	// Fallback to direct write if egress ring momentarily saturated so
	// control/retransmit packets are never silently dropped.
	for _, pkt := range overflow {
		if data, ok := pkt.lease.Bytes(pkt.n); ok {
			_ = m.writeUDPGen(pkt.remote, pkt.socketGen, data)
		}
		pkt.lease.Release()
	}
}

func (m *VQUICManager) sendCloseFrame(sess *vquicSession) {
	nowNano := m.nowNano()
	var buf [2]byte
	payload := dataplanevquic.AppendCloseFrame(buf[:0])
	sess.mu.Lock()
	pkt, err := m.sealShortHeaderLocked(sess, payload, false, nowNano)
	sess.mu.Unlock()
	if err == nil && pkt.lease != nil {
		if data, ok := pkt.lease.Bytes(pkt.n); ok {
			_ = m.writeUDPGen(pkt.remote, pkt.socketGen, data)
		}
		pkt.lease.Release()
	}
}

func (m *VQUICManager) enqueuePriorityFrame(sess *vquicSession, frame []byte) {
	if sess == nil || len(frame) == 0 {
		return
	}
	lease, ok := pool.AcquireLease(len(frame))
	if !ok {
		return
	}
	dst, ok := lease.Bytes(len(frame))
	if !ok {
		lease.Release()
		return
	}
	copy(dst, frame)
	nowNano := m.nowNano()
	scheduleTX := false
	wakePaced := false
	sess.mu.Lock()
	if sess.closed || sess.sendCipher == nil {
		sess.mu.Unlock()
		lease.ReleaseSensitive()
		return
	}
	sess.priorityFrames = append(sess.priorityFrames, vquicPendingFrame{lease: lease, n: len(frame)})
	sess.priorityBytes += len(frame)
	if !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	} else if sess.txQueued {
		sess.paceWakeNow.Store(true)
		wakePaced = true
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
	if scheduleTX {
		m.scheduleSessionTX(sess)
	} else if wakePaced {
		m.wakeEgressRing(sess)
	}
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
	if genSock, ok := m.currentConn().(connectedUDPGenSocket); ok {
		if isRotation {
			socketGen, err = genSock.OpenRotationPeer(remoteAddr)
			if err != nil {
				return err
			}
		} else {
			socketGen, err = genSock.AcquirePeerGen(remoteAddr)
			if err != nil {
				return err
			}
			m.mu.RLock()
			genBusy := m.socketGenInUseLocked(remoteAddr, socketGen)
			m.mu.RUnlock()
			if genBusy {
				rotGen, rotErr := genSock.OpenRotationPeer(remoteAddr)
				if rotErr != nil {
					return rotErr
				}
				socketGen = rotGen
			}
		}
	}
	installed := false
	defer func() {
		if !installed && socketGen != 0 {
			normRemote := normalizeVQUICRemote(remoteAddr)
			m.mu.Lock()
			retire := !m.socketGenInUseLocked(normRemote, socketGen)
			if retire {
				key := vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}
				m.retiringGen[key]++
			}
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
			installed = true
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

func vquicRemoteWorkerIdx(remote netip.AddrPort, workers int) int {
	if workers <= 1 || !remote.IsValid() {
		return 0
	}
	h := uint32(remote.Port()) * 0x9e3779b1
	if addr := remote.Addr().Unmap(); addr.Is4() {
		a4 := addr.As4()
		h ^= binary.LittleEndian.Uint32(a4[:])
	} else if addr.Is6() {
		a16 := addr.As16()
		h ^= binary.LittleEndian.Uint32(a16[12:16]) ^ binary.LittleEndian.Uint32(a16[8:12])
	}
	h ^= h >> 16
	return int(h % uint32(workers))
}

func (m *VQUICManager) enqueueInboundLease(lease *pool.Lease, n int, remote netip.AddrPort) {
	m.enqueueInboundLeaseGen(lease, n, remote, 0)
}

func (m *VQUICManager) enqueueInboundLeaseGen(lease *pool.Lease, n int, remote netip.AddrPort, socketGen uint64) {
	if lease == nil {
		return
	}
	rt := m.runtimeState.Load()
	if rt == nil || n < 16 || m.closing.Load() || len(rt.authQueues) == 0 {
		lease.Release()
		return
	}
	data, ok := lease.Bytes(n)
	if !ok {
		lease.Release()
		return
	}
	// Shard Short Header packets deterministically by remote endpoint so both
	// 8-byte DCID and Chrome-aligned 0-byte DCID sessions stay strictly ordered
	// on one auth worker with zero lock contention. Long Headers stay on worker 0
	// so multi-packet Chrome Initial fragments arrive sequentially.
	workerIdx := 0
	if data[0]&0x80 == 0 {
		workerIdx = vquicRemoteWorkerIdx(remote, len(rt.authQueues))
	}
	q := rt.authQueues[workerIdx]
	select {
	case q <- vquicInboundJob{lease: lease, n: n, remote: remote, socketGen: socketGen}:
		if m.closing.Load() {
			drainVQUICAuthQueue(q)
		}
	default:
		lease.Release()
	}
}

func (m *VQUICManager) readLoop(batchConn ssu2BatchCapabilities) {
	defer m.wg.Done()
	batch, err := dataplanessu2.NewBatch(vquicBatchSize, vquicMaxWireDatagram)
	if err != nil {
		m.recordError(err)
		_ = m.Close()
		return
	}
	pkts := batch.Packets()
	genSock, hasGen := batchConn.(connectedUDPGenSocket)
	var gens [vquicBatchSize]uint64
	for {
		var n int
		var readErr error
		if hasGen {
			n, readErr = genSock.ReadBatchGen(batch, gens[:])
		} else {
			n, readErr = batchConn.ReadBatch(batch)
		}
		for i := range n {
			p := &pkts[i]
			if p.Len < 16 {
				continue
			}
			lease, ok := pool.AcquireLease(p.Len)
			if !ok {
				continue
			}
			dst, ok := lease.Bytes(p.Len)
			if !ok {
				lease.Release()
				continue
			}
			copy(dst, p.Data[:p.Len])
			var gen uint64
			if hasGen {
				gen = gens[i]
			}
			m.enqueueInboundLeaseGen(lease, p.Len, p.Addr, gen)
		}
		if readErr != nil && !errors.Is(readErr, dataplanessu2.ErrDatagramTruncated) {
			if m.contextErr() == nil && !errors.Is(readErr, net.ErrClosed) {
				m.recordError(readErr)
				_ = m.Close()
			}
			return
		}
	}
}

func (m *VQUICManager) authLoop(ctx context.Context, in <-chan vquicInboundJob, dispatch chan<- vquicDispatchItem) {
	defer m.wg.Done()
	var parsed dataplanevquic.ParsedFrames
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-in:
			if job.earlySess != nil {
				m.drainEarlyInboundRecovered(job.earlySess, job.remote, &parsed, dispatch)
				continue
			}
			data, ok := job.lease.Bytes(job.n)
			if ok {
				m.handleDatagramGen(data, job.remote, job.socketGen, &parsed, dispatch)
			}
			job.lease.ReleaseSensitive()
		}
	}
}

func (m *VQUICManager) dispatchLoop(ctx context.Context, in <-chan vquicDispatchItem) {
	defer m.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-in:
			if data, ok := item.lease.Bytes(item.n); ok {
				m.handleVQUICI2NP(item.peer, data)
			}
			item.lease.ReleaseSensitive()
		}
	}
}

// +checklocks:sess.mu
func (m *VQUICManager) appendStandaloneACKLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if sess.closed || !sess.ackPending || len(sess.ackRanges) == 0 {
		return toSend
	}
	ackDelayUs := uint64(max((nowNano-sess.largestRecvAtNano)/1000, 0))
	ackPayload := dataplanevquic.AppendACKRanges(sess.txPlainBuf[:0], ackDelayUs, sess.ackRanges)
	if len(ackPayload) == 0 {
		return toSend
	}
	ackPkt, ackErr := m.sealStandaloneACKLocked(sess, ackPayload, nowNano)
	if ackErr != nil {
		return toSend
	}
	return append(toSend, ackPkt)
}

type vquicPacedEntry struct {
	sess    *vquicSession
	dueNano int64
}

// +checklocks:s.mu
func (s *vquicSession) canParkForPacingLocked() bool {
	if s.closed || s.sendCipher == nil || !s.hasPendingTXLocked() {
		return false
	}
	if s.priorityHead != len(s.priorityFrames) || s.inFlightActive >= s.maxInFlightCap() {
		return false
	}
	return s.bytesInFlight < s.cwnd || s.bytesInFlight == 0
}

func (m *VQUICManager) flushDirtySessionForEgress(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket, allowPacePark bool) ([]vquicEgressPacket, bool, int64) {
	before := len(toSend)
	sess.mu.Lock()
	sess.txQueued = false
	sess.paceWakeNow.Store(false)
	toSend = m.flushSessionTXLocked(sess, nowNano, toSend)
	// If CWND, in-flight cap, or pacing kept flushSessionTXLocked from emitting,
	// emit any threshold-due ACK that deferred piggybacking to egressLoop.
	if len(toSend) == before && len(toSend) < vquicBatchSize && sess.unackedRecvCount >= vquicDelayedACKThreshold {
		sameRemoteTail := 0
		if m.padSmallPackets {
			for i := len(toSend) - 1; i >= 0; i-- {
				if toSend[i].remote != sess.remote || toSend[i].socketGen != sess.socketGen {
					break
				}
				sameRemoteTail++
			}
		}
		if !m.padSmallPackets || sameRemoteTail < vquicShapedMaxBurstPackets {
			toSend = m.appendStandaloneACKLocked(sess, nowNano, toSend)
		}
	}
	needsRequeue := sess.canFlushTXNowLocked(nowNano)
	paceWakeNano := int64(0)
	if needsRequeue {
		sess.txQueued = true
	} else if allowPacePark && sess.canParkForPacingLocked() {
		if stalled, burst := sess.isWANPacingStalledLocked(nowNano); stalled {
			due := sess.nextPaceNano - burst/2
			if due <= nowNano {
				due = nowNano + int64(vquicMinPaceTimerWait)
			}
			if due-nowNano < int64(vquicMaintenanceTick) {
				sess.txQueued = true
				paceWakeNano = due
			}
		}
	}
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
	return toSend, needsRequeue, paceWakeNano
}

func (m *VQUICManager) clearOverflowedTXSessions(overflow []*vquicSession) {
	for _, sess := range overflow {
		sess.mu.Lock()
		sess.txQueued = false
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
		sess.mu.Unlock()
	}
}

func drainDuePacedSessions(paced []vquicPacedEntry, nowNano int64, dst []*vquicSession) ([]vquicPacedEntry, int) {
	nDue := 0
	keep := 0
	for i := range paced {
		entry := paced[i]
		if nDue < len(dst) && (entry.dueNano <= nowNano || entry.sess.paceWakeNow.Swap(false)) {
			dst[nDue] = entry.sess
			nDue++
			continue
		}
		paced[keep] = entry
		keep++
	}
	clear(paced[keep:])
	return paced[:keep], nDue
}

func earliestPacedDueNano(paced []vquicPacedEntry) int64 {
	earliest := paced[0].dueNano
	for i := 1; i < len(paced); i++ {
		if paced[i].dueNano < earliest {
			earliest = paced[i].dueNano
		}
	}
	return earliest
}

func resetPaceTimer(timer **time.Timer, wait time.Duration) {
	if *timer == nil {
		*timer = time.NewTimer(wait)
		return
	}
	if !(*timer).Stop() {
		select {
		case <-(*timer).C:
		default:
		}
	}
	(*timer).Reset(wait)
}

func (m *VQUICManager) resolveEgressNowNano(cached int64) int64 {
	if cached != 0 {
		return cached
	}
	return m.nowNano()
}

func (m *VQUICManager) waitEgressWork(ctx context.Context, ring *vquicEgressRing, pacedSessions []vquicPacedEntry, loopNowNano int64, paceTimer **time.Timer) bool {
	if len(pacedSessions) == 0 {
		select {
		case <-ctx.Done():
			return false
		case <-ring.notify:
			return true
		}
	}
	nowNano := m.resolveEgressNowNano(loopNowNano)
	waitNano := max(earliestPacedDueNano(pacedSessions)-nowNano, int64(vquicMinPaceTimerWait))
	resetPaceTimer(paceTimer, time.Duration(waitNano))
	select {
	case <-ctx.Done():
		return false
	case <-ring.notify:
		return true
	case <-(*paceTimer).C:
		return true
	}
}

func (m *VQUICManager) flushEgressDirtySessions(
	nowNano int64,
	dirtySess []*vquicSession,
	toSend []vquicEgressPacket,
	requeue []*vquicSession,
	pacedSessions []vquicPacedEntry,
) ([]vquicEgressPacket, []*vquicSession, []vquicPacedEntry) {
	for i := range dirtySess {
		sess := dirtySess[i]
		dirtySess[i] = nil
		if sess == nil {
			continue
		}
		if len(toSend) >= vquicBatchSize {
			requeue = append(requeue, sess)
			continue
		}
		allowPark := len(pacedSessions) < vquicMaxParkedPacedSessions
		var needsRequeue bool
		var paceWakeNano int64
		toSend, needsRequeue, paceWakeNano = m.flushDirtySessionForEgress(sess, nowNano, toSend, allowPark)
		if needsRequeue {
			requeue = append(requeue, sess)
		} else if paceWakeNano > 0 {
			pacedSessions = append(pacedSessions, vquicPacedEntry{sess: sess, dueNano: paceWakeNano})
		}
	}
	return toSend, requeue, pacedSessions
}

func (m *VQUICManager) egressLoop(ctx context.Context, batchConn ssu2BatchCapabilities, ring *vquicEgressRing) {
	defer m.wg.Done()
	batch, err := dataplanessu2.NewBatch(vquicBatchSize, 1)
	if err != nil {
		return
	}
	pkts := batch.Packets()
	var popped [vquicBatchSize]vquicEgressPacket
	var dirtySess [8]*vquicSession
	var requeueScratch [8]*vquicSession
	var overflowScratch [8]*vquicSession
	var leases [vquicBatchSize]*pool.Lease
	var gens [vquicBatchSize]uint64
	pacedSessions := make([]vquicPacedEntry, 0, vquicMaxParkedPacedSessions)
	var paceTimer *time.Timer
	defer func() {
		if paceTimer != nil {
			paceTimer.Stop()
		}
		clear(pacedSessions)
	}()
	genSock, hasGen := batchConn.(connectedUDPGenSocket)
	for {
		nPaced := 0
		var loopNowNano int64
		if len(pacedSessions) > 0 {
			loopNowNano = m.nowNano()
			pacedSessions, nPaced = drainDuePacedSessions(pacedSessions, loopNowNano, dirtySess[:])
		}
		nPkts, nRingTX := ring.popWork(popped[:], dirtySess[nPaced:])
		nTX := nPaced + nRingTX
		if nPkts == 0 && nTX == 0 {
			if !m.waitEgressWork(ctx, ring, pacedSessions, loopNowNano, &paceTimer) {
				return
			}
			continue
		}
		toSend := popped[:nPkts]
		requeue := requeueScratch[:0]
		if nTX > 0 {
			nowNano := m.resolveEgressNowNano(loopNowNano)
			toSend, requeue, pacedSessions = m.flushEgressDirtySessions(nowNano, dirtySess[:nTX], toSend, requeue, pacedSessions)
		}
		count := 0
		for i := range toSend {
			pkt := toSend[i]
			popped[i] = vquicEgressPacket{}
			if pkt.lease == nil {
				continue
			}
			data, ok := pkt.lease.Bytes(pkt.n)
			if !ok || len(data) > vquicMaxWireDatagram {
				pkt.lease.Release()
				continue
			}
			pkts[count] = dataplanessu2.Datagram{
				Data: data,
				Len:  len(data),
				Addr: pkt.remote,
			}
			gens[count] = pkt.socketGen
			leases[count] = pkt.lease
			count++
		}
		if count > 0 {
			var written int
			var writeErr error
			if hasGen {
				written, writeErr = genSock.WriteBatchPrefixGen(batch, gens[:count], count)
			} else {
				written, writeErr = batchConn.WriteBatchPrefix(batch, count)
			}
			if writeErr != nil && !errors.Is(writeErr, net.ErrClosed) && m.logger != nil {
				m.logger.Debug("vquic egress batch write error", "written", written, "count", count, "error", writeErr)
			}
			for i := range count {
				pkts[i].Data = nil
				gens[i] = 0
				leases[i].Release()
				leases[i] = nil
			}
		}
		if len(requeue) > 0 {
			overflow, closed := ring.requeueTXSessions(requeue, overflowScratch[:0])
			if !closed && len(overflow) > 0 {
				m.clearOverflowedTXSessions(overflow)
			}
			clear(overflow)
			clear(requeue)
		}
	}
}

func (m *VQUICManager) handleDatagram(pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	m.handleDatagramGen(pkt, remote, 0, parsed, dispatch)
}

func (m *VQUICManager) handleDatagramGen(pkt []byte, remote netip.AddrPort, socketGen uint64, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryVQUICPacket, net.UDPAddrFromAddrPort(remote))
		}
	}()
	if pkt[0]&0x80 != 0 {
		// Copy Long Header handshake/fallback packets since callers may retain them asynchronously.
		owned := append([]byte(nil), pkt...)
		m.handleLongHeaderGen(owned, remote, socketGen)
		return
	}
	m.handleShortHeaderGen(pkt, remote, socketGen, parsed, dispatch)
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

func (m *VQUICManager) handleLongHeader(pkt []byte, remote netip.AddrPort) {
	m.handleLongHeaderGen(pkt, remote, 0)
}

func (m *VQUICManager) handleLongHeaderGen(pkt []byte, remote netip.AddrPort, socketGen uint64) {
	pktType, version, dcid, _, ok := dataplanevquic.PeekLongHeader(pkt)
	if !ok || version != dataplanevquic.QUICVersion1 {
		if !m.outboundOnly {
			m.forwardFallback(remote, "", pkt)
		}
		return
	}
	var dcidArr [dataplanevquic.ConnIDLen]byte
	hasDCID := len(dcid) == dataplanevquic.ConnIDLen
	if hasDCID {
		copy(dcidArr[:], dcid)
	}
	switch pktType {
	case dataplanevquic.PacketTypeInitial:
		if outbound := m.lookupOutboundHandshake(hasDCID, dcidArr, len(dcid), remote, socketGen); outbound != nil {
			select {
			case outbound.serverFlightCh <- pkt:
			default:
			}
			return
		}
		if !m.outboundOnly {
			m.handleInboundInitial(pkt, remote)
		}
	case dataplanevquic.PacketTypeHandshake:
		if outbound := m.lookupOutboundHandshake(hasDCID, dcidArr, len(dcid), remote, socketGen); outbound != nil {
			select {
			case outbound.serverFlightCh <- pkt:
			default:
			}
			return
		}
		if !m.outboundOnly {
			if hasDCID && m.handleInboundFinished(dcidArr, pkt, remote) {
				return
			}
			m.forwardExistingFallback(remote, pkt)
		}
	default:
		if !m.outboundOnly {
			m.forwardExistingFallback(remote, pkt)
		}
	}
}

func normalizeVQUICRemote(remote netip.AddrPort) netip.AddrPort {
	if !remote.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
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

func (m *VQUICManager) handleShortHeader(pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	m.handleShortHeaderGen(pkt, remote, 0, parsed, dispatch)
}

func (m *VQUICManager) handleShortHeaderGen(pkt []byte, remote netip.AddrPort, socketGen uint64, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	if len(pkt) < 1+4+dataplanevquic.HeaderSampleBytes {
		if !m.outboundOnly {
			m.forwardExistingFallback(remote, pkt)
		}
		return
	}
	var sess *vquicSession
	var outbound *vquicOutboundHandshake
	var pendingProbe *vquicPendingProbe

	// Linearized lock-free fast path: load pending counts BEFORE sessionMaps
	// snapshot (matching writer's publishSessionMapsLocked-before-decrement).
	noPending := m.outboundPendingCount.Load() == 0 && m.pendingProbeCount.Load() == 0
	snap := m.sessionMaps.Load()
	if snap != nil {
		if len(pkt) >= 1+dataplanevquic.ConnIDLen+4+dataplanevquic.HeaderSampleBytes {
			var dcid [dataplanevquic.ConnIDLen]byte
			copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
			sess = snap.byCID[dcid]
		}
		if sess == nil && noPending && remote.IsValid() {
			normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			sess = snap.byRemote[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]
		}
	}
	if sess == nil && (!noPending || snap == nil) {
		m.mu.RLock()
		if len(pkt) >= 1+dataplanevquic.ConnIDLen+4+dataplanevquic.HeaderSampleBytes {
			var dcid [dataplanevquic.ConnIDLen]byte
			copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
			sess = m.sessionsByCID[dcid]
			if sess == nil {
				outbound = m.outboundBySCID[dcid]
			}
			if sess == nil && outbound == nil {
				pendingProbe = m.peerTest.pendingProbes[dcid]
			}
		}
		if sess == nil && outbound == nil && pendingProbe == nil && remote.IsValid() {
			normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			key := vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}
			sess = m.sessionsByRemote[key]
			if sess == nil {
				outbound = m.outboundByRemote[key]
			}
		}
		m.mu.RUnlock()
	}

	if pendingProbe != nil {
		m.handleInboundPeerTestProbe(pendingProbe, pkt, remote)
		return
	}

	if sess == nil {
		if outbound != nil {
			outbound.mu.Lock()
			if !outbound.detached {
				owned := append([]byte(nil), pkt...)
				select {
				case outbound.replyCh <- owned:
				default:
				}
				outbound.mu.Unlock()
				return
			}
			outbound.mu.Unlock()
			// Tracker was detached atomically as the outbound session installed;
			// re-resolve the newly installed session so this packet is never dropped.
			sess = m.lookupShortHeaderSessionGen(pkt, remote, socketGen)
			if sess == nil {
				return
			}
		} else {
			if !m.outboundOnly {
				m.forwardExistingFallback(remote, pkt)
			}
			return
		}
	}
	m.processShortHeaderForSession(sess, pkt, remote, parsed, dispatch)
}

func (m *VQUICManager) lookupShortHeaderSession(pkt []byte, remote netip.AddrPort) *vquicSession {
	return m.lookupShortHeaderSessionGen(pkt, remote, 0)
}

func (m *VQUICManager) lookupShortHeaderSessionGen(pkt []byte, remote netip.AddrPort, socketGen uint64) *vquicSession {
	if snap := m.sessionMaps.Load(); snap != nil {
		if len(pkt) >= 1+dataplanevquic.ConnIDLen+4+dataplanevquic.HeaderSampleBytes {
			var dcid [dataplanevquic.ConnIDLen]byte
			copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
			if sess := snap.byCID[dcid]; sess != nil {
				return sess
			}
		}
		if remote.IsValid() {
			normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			return snap.byRemote[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]
		}
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(pkt) >= 1+dataplanevquic.ConnIDLen+4+dataplanevquic.HeaderSampleBytes {
		var dcid [dataplanevquic.ConnIDLen]byte
		copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
		if sess := m.sessionsByCID[dcid]; sess != nil {
			return sess
		}
	}
	if remote.IsValid() {
		normRemote := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		return m.sessionsByRemote[vquicZeroCIDKey{remote: normRemote, socketGen: socketGen}]
	}
	return nil
}

func (m *VQUICManager) drainEarlyInboundRecovered(sess *vquicSession, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, m.reporter, ingress.BoundaryVQUICPacket, net.UDPAddrFromAddrPort(remote))
		}
	}()
	m.drainEarlyInboundForSession(sess, remote, parsed, dispatch)
}

func (m *VQUICManager) drainEarlyInboundForSession(sess *vquicSession, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	sess.mu.Lock()
	if sess.closed || len(sess.earlyInbound) == 0 {
		sess.hasEarlyInbound.Store(false)
		sess.mu.Unlock()
		return
	}
	early := sess.earlyInbound
	sess.earlyInbound = nil
	sess.hasEarlyInbound.Store(false)
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()
	defer func() {
		for _, ep := range early {
			clear(ep)
		}
	}()
	for _, ep := range early {
		m.processShortHeaderPacketForSession(sess, ep, remote, parsed, dispatch)
	}
}

func (m *VQUICManager) processShortHeaderForSession(sess *vquicSession, pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	if sess.hasEarlyInbound.Load() {
		m.drainEarlyInboundForSession(sess, remote, parsed, dispatch)
	}
	m.processShortHeaderPacketForSession(sess, pkt, remote, parsed, dispatch)
}

func (m *VQUICManager) processShortHeaderPacketForSession(sess *vquicSession, pkt []byte, remote netip.AddrPort, parsed *dataplanevquic.ParsedFrames, dispatch chan<- vquicDispatchItem) {
	nowNano := m.nowNano()
	var egressScratch [vquicBatchSize]vquicEgressPacket
	toSend := egressScratch[:0]
	var dispatchScratch [8]vquicDispatchItem
	toDispatch := dispatchScratch[:0]
	var riScratch [2][]byte
	toRI := riScratch[:0]

	normRemote := normalizeVQUICRemote(remote)
	sess.mu.Lock()
	if sess.closed || sess.recvCipher == nil {
		sess.mu.Unlock()
		return
	}
	remoteAllowed := normRemote == sess.remote
	if !remoteAllowed && normRemote.IsValid() && normRemote.Port() != 0 && !sess.zeroLocalCID {
		sess.mu.Unlock()
		remoteAllowed = m.AllowsPeerAddrPort(normRemote)
		sess.mu.Lock()
		if sess.closed || sess.recvCipher == nil {
			sess.mu.Unlock()
			return
		}
		if normRemote == sess.remote {
			remoteAllowed = true
		}
	}
	largestPN := sess.largestRecvPN
	curRecv := sess.recvCipher
	prevRecv := sess.prevRecvCipher
	nextRecv := sess.nextRecvCipher
	keyPhaseFirstPN := sess.keyPhaseFirstPN
	createdNext := false
	usedNext := false
	selectCipher := func(pn uint64, kp bool) *dataplanevquic.PacketCipher {
		if kp == curRecv.KeyPhase() {
			return curRecv
		}
		if prevRecv != nil && kp == prevRecv.KeyPhase() && pn < keyPhaseFirstPN {
			return prevRecv
		}
		if nextRecv == nil {
			if next, nextErr := curRecv.NextKeyPhase(); nextErr == nil {
				nextRecv = next
				createdNext = true
			}
		}
		usedNext = nextRecv != nil
		return nextRecv
	}
	wireLen := len(pkt)
	pn, kp, plain, err := dataplanevquic.OpenShortHeaderPacketInPlaceWithDCIDLenForPN(pkt, sess.localCIDLen(), curRecv, selectCipher, largestPN)
	if err != nil {
		if createdNext && nextRecv != nil {
			nextRecv.Wipe()
		}
		sess.mu.Unlock()
		return
	}
	hasRecvBefore := sess.hasRecvPN
	duplicate, isNewLargest, outOfOrder := sess.recordRecvPNLocked(pn, nowNano)
	if duplicate {
		if createdNext && nextRecv != nil {
			nextRecv.Wipe()
		}
		sess.mu.Unlock()
		return
	}
	if createdNext {
		sess.nextRecvCipher = nextRecv
	}
	if usedNext && sess.nextRecvCipher != nil && kp == sess.nextRecvCipher.KeyPhase() {
		if sess.prevRecvCipher != nil {
			sess.prevRecvCipher.Wipe()
		}
		sess.prevRecvCipher = sess.recvCipher
		sess.recvCipher = sess.nextRecvCipher
		sess.nextRecvCipher = nil
		sess.keyPhaseFirstPN = pn
	} else if !hasRecvBefore || (kp == sess.recvCipher.KeyPhase() && pn < sess.keyPhaseFirstPN) {
		sess.keyPhaseFirstPN = pn
	}
	sess.lastActivityNano = nowNano
	sess.lastRxNano = nowNano
	sess.totalBytes += uint64(wireLen)
	sess.unreliableUnackedPTOs = 0
	sess.livenessProbeActive = false

	parseErr := dataplanevquic.ParseFramesInto(plain, parsed, false)
	disallowedHSFrame := len(parsed.ClientAuthSig) > 0 || parsed.HasRouterInfoTicket || parsed.HasRouterInfoAck
	badTicketFrame := parsed.HasNewRICacheTicket && (sess.inbound || len(parsed.NewRICacheTicket) != veil.RICacheTicketSize)
	if parseErr != nil || disallowedHSFrame || badTicketFrame {
		clear(plain)
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
		sess.mu.Unlock()
		return
	}
	plainLen := len(plain)
	hasAppData := len(parsed.I2NPOrder) > 0 || (sess.datagramCapable && len(parsed.Datagrams) > 0)
	if hasAppData {
		sess.lastAppActivityNano = nowNano
	}
	var receivedTicket []byte
	hasNewTicket := false
	if parsed.HasNewRICacheTicket && !sess.inbound && len(parsed.NewRICacheTicket) == veil.RICacheTicketSize {
		receivedTicket = bytes.Clone(parsed.NewRICacheTicket)
		hasNewTicket = true
	}

	// RFC 9000 Section 8.2 / 9.3 path validation before updating sess.remote.
	toSend = m.handlePathMigrationLocked(sess, normRemote, remoteAllowed, isNewLargest, wireLen, parsed, nowNano, toSend)

	// 1. Process RFC 9000 Range ACK: update RTT, CWND, and trigger 3-packet-gap Fast Retransmit.
	if parsed.HasACK {
		toSend = m.processACKLocked(sess, parsed, nowNano, toSend)
	}

	// 2. Dispatch single-frame and reassembled I2NP messages in wire order so
	// coalesced trailing frames never overtake a completing fragment.
	for _, ref := range parsed.I2NPOrder {
		if ref.Chunk {
			if lease, n := reassembleVQUICChunkLocked(sess, parsed.I2NPChunks[ref.Index], nowNano); lease != nil {
				toDispatch = append(toDispatch, vquicDispatchItem{peer: sess.peer, lease: lease, n: n})
			}
			continue
		}
		single := parsed.I2NPSingles[ref.Index]
		if lease, ok := pool.AcquireLease(len(single)); ok {
			if dst, ok := lease.Bytes(len(single)); ok {
				copy(dst, single)
				toDispatch = append(toDispatch, vquicDispatchItem{peer: sess.peer, lease: lease, n: len(single)})
			} else {
				lease.Release()
			}
		}
	}
	if sess.datagramCapable {
		for _, dgram := range parsed.Datagrams {
			if lease, ok := pool.AcquireLease(len(dgram)); ok {
				if dst, ok := lease.Bytes(len(dgram)); ok {
					copy(dst, dgram)
					toDispatch = append(toDispatch, vquicDispatchItem{peer: sess.peer, lease: lease, n: len(dgram)})
				} else {
					lease.Release()
				}
			}
		}
	}
	for _, ri := range parsed.RouterInfos {
		toRI = append(toRI, append([]byte(nil), ri...))
	}
	// Accept FramePeerTest only from the return-routability-validated peer path.
	hasPeerTest := parsed.HasPeerTest && normRemote == sess.remote
	var ptSubType uint8
	var ptBody []byte
	var ptRemote netip.AddrPort
	if hasPeerTest {
		ptSubType = parsed.PeerTestSubType
		ptBody = slices.Clone(parsed.PeerTestBody)
		ptRemote = sess.remote
		clear(plain)
	}

	// 3. Delayed & piggybacked ACK logic (no 1:1 synchronous ACK storm!).
	ackEliciting := parsed.HasPing || parsed.HasObservedAddr || hasPeerTest || hasNewTicket || len(parsed.I2NPOrder) > 0 || (sess.datagramCapable && len(parsed.Datagrams) > 0) || len(parsed.RouterInfos) > 0
	if ackEliciting && !parsed.HasClose {
		if !sess.ackPending {
			sess.ackPending = true
			sess.ackPendingSinceNano = nowNano
		}
		sess.unackedRecvCount++
		if normRemote == sess.remote {
			sess.unackedRecvWireBytes = min(sess.unackedRecvWireBytes+uint64(wireLen), uint64(vquicPadWireCeiling))
		}
	}

	// 4. Schedule pending outbound TX frames on egressLoop (offloading AES-GCM sealing
	// from the RX auth worker). Piggyback ACK onto TX only when egressLoop can flush now.
	canFlushTX := !parsed.HasClose && sess.canFlushTXNowLocked(nowNano)
	scheduleTX := false
	if canFlushTX && !sess.txQueued {
		sess.txQueued = true
		scheduleTX = true
	}

	// 5. Emit standalone ACK immediately on threshold, OOO/gap, Ping, RouterInfo, NewRICacheTicket, or PeerTest
	// whenever no immediate TX flush is ready to piggyback it.
	immediateACK := sess.ackPending && !parsed.HasClose && !canFlushTX && (sess.unackedRecvCount >= vquicDelayedACKThreshold || outOfOrder || parsed.HasPing || hasPeerTest || hasNewTicket || len(parsed.RouterInfos) > 0)
	if immediateACK && len(sess.ackRanges) > 0 {
		ackDelayUs := uint64(max((nowNano-sess.largestRecvAtNano)/1000, 0))
		ackPayload := dataplanevquic.AppendACKRanges(sess.txPlainBuf[:0], ackDelayUs, sess.ackRanges)
		if len(ackPayload) > 0 {
			if ackPkt, ackErr := m.sealStandaloneACKLocked(sess, ackPayload, nowNano); ackErr == nil {
				toSend = append(toSend, ackPkt)
			}
		}
	}

	closedByPeer := parsed.HasClose
	peer := sess.peer
	sess.recomputeNextWorkNanoLocked(m.idleTimeout, sess.effectiveKeepaliveLocked(m.keepalive))
	sess.mu.Unlock()

	m.enqueueEgressBatch(sess, toSend)
	if scheduleTX {
		m.scheduleSessionTX(sess)
	}
	if m.metrics != nil {
		m.metrics.AddTransportReceivedBytes(uint64(plainLen))
	}
	if hasNewTicket {
		m.storeReceivedRICacheTicket(sess, receivedTicket)
	}
	for _, item := range toDispatch {
		select {
		case dispatch <- item:
		default:
			// Never invoke handleVQUICI2NP inline on the auth worker: downstream
			// transit forwarding can wait on a session TX queue whose ACK
			// processing is owned by this same auth worker, deadlocking both.
			item.lease.ReleaseSensitive()
		}
	}
	if hasPeerTest {
		m.handlePeerTestFrame(peer, ptRemote, ptSubType, ptBody, toRI)
	}
	for _, rawRI := range toRI {
		m.handleVQUICRouterInfo(peer, rawRI)
	}
	if closedByPeer {
		m.removeSession(sess)
	}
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

// +checklocks:sess.mu
func ackVQUICInFlightRangesLocked(sess *vquicSession, ranges []dataplanevquic.ACKRange) (ackedBytes int, largestPN uint64, largestSentAtNano int64, hasNewlyAcked bool) {
	if sess.inFlightLen == 0 {
		return 0, 0, 0, false
	}
	mask := len(sess.inFlight) - 1
	for _, r := range ranges {
		if sess.inFlightLen == 0 {
			break
		}
		for k := sess.inFlightLowerBoundLocked(r.Start); k < sess.inFlightLen; k++ {
			e := &sess.inFlight[(sess.inFlightHead+k)&mask]
			if e.pn > r.End {
				break
			}
			if e.acked {
				continue
			}
			wireBytes := int(e.wireLen)
			ackedBytes += wireBytes
			sess.bytesInFlight = max(sess.bytesInFlight-wireBytes, 0)
			if !hasNewlyAcked || e.pn > largestPN {
				hasNewlyAcked = true
				largestPN = e.pn
				largestSentAtNano = e.sentAtNano
			}
			e.release()
			e.acked = true
			sess.inFlightActive--
		}
		sess.advanceInFlightHeadLocked()
	}
	if sess.inFlightActive == 0 {
		sess.earliestPTONano = 0
	}
	return ackedBytes, largestPN, largestSentAtNano, hasNewlyAcked
}

// +checklocks:sess.mu
func (m *VQUICManager) fastRetransmitLostLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if !sess.hasAckedPN || sess.largestAckedPN < vquicFastRetransmitGap || sess.inFlightLen == 0 {
		return toSend
	}
	lossThreshold := sess.largestAckedPN - vquicFastRetransmitGap
	minReorderAge := int64(0)
	if sess.hasRTT && sess.srtt >= 8*time.Millisecond {
		minReorderAge = int64(min(sess.srtt/4, 15*time.Millisecond))
	}
	var lostBuf [8]vquicInFlightEntry
	lost := lostBuf[:0]
	unreliableLost := false
	mask := len(sess.inFlight) - 1
	for k := range sess.inFlightLen {
		e := &sess.inFlight[(sess.inFlightHead+k)&mask]
		if e.pn > lossThreshold {
			break
		}
		if e.acked || (!e.unreliable && e.retransmits >= vquicDataMaxRetries) {
			continue
		}
		if minReorderAge > 0 && nowNano-e.sentAtNano < minReorderAge {
			continue
		}
		if e.unreliable {
			e.acked = true
			sess.inFlightActive--
			sess.bytesInFlight = max(sess.bytesInFlight-int(e.wireLen), 0)
			unreliableLost = true
			continue
		}
		lost = append(lost, *e)
		e.payloadLease = nil
		e.acked = true
		sess.inFlightActive--
		sess.bytesInFlight = max(sess.bytesInFlight-int(e.wireLen), 0)
		if len(lost) == cap(lostBuf) {
			break
		}
	}
	if len(lost) == 0 && !unreliableLost {
		return toSend
	}
	sess.advanceInFlightHeadLocked()
	if sess.inFlightActive == 0 {
		sess.earliestPTONano = 0
	}
	minInterval := max(sess.srtt, 10*time.Millisecond)
	if sess.lastLossReductionNano == 0 || nowNano-sess.lastLossReductionNano >= int64(minInterval) {
		sess.cwnd, sess.ssthresh = sess.cubic.onLoss(sess.cwnd, vquicMinCWND, sess.effectiveWireMSS(), nowNano)
		sess.lastLossReductionNano = nowNano
	}
	if unreliableLost {
		sess.notifySpaceLocked()
	}
	for i := range lost {
		entry := &lost[i]
		payload, ok := entry.payloadLease.Bytes(int(entry.payloadLen))
		if !ok {
			entry.release()
			continue
		}
		padLen := m.nextTXPadLenLocked(sess, len(payload), nowNano)
		rebuilt, err := m.sealShortHeaderPaddedLocked(sess, payload, padLen, false, nowNano)
		if err != nil {
			entry.release()
			continue
		}
		pto := sess.currentPTOLocked()
		entry.pn = sess.nextSendPN - 1
		entry.wireLen = uint16(rebuilt.n)
		entry.sentAtNano = nowNano
		entry.nextSendNano = nowNano + int64(pto)
		entry.retransmits++
		entry.acked = false
		if sess.pushInFlightLocked(*entry) {
			sess.bytesInFlight += rebuilt.n
		} else {
			entry.release()
		}
		toSend = append(toSend, rebuilt)
	}
	return toSend
}

// +checklocks:sess.mu
func (m *VQUICManager) processACKLocked(sess *vquicSession, parsed *dataplanevquic.ParsedFrames, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if !sess.hasAckedPN || parsed.ACKLargest > sess.largestAckedPN {
		sess.largestAckedPN = parsed.ACKLargest
		sess.hasAckedPN = true
	}

	ackedBytes, largestNewlyAckedPN, largestNewlyAckedSentAtNano, hasNewlyAcked := ackVQUICInFlightRangesLocked(sess, parsed.ACKRanges)
	if hasNewlyAcked && largestNewlyAckedPN == parsed.ACKLargest {
		sample := time.Duration(nowNano - largestNewlyAckedSentAtNano)
		maxDelayMicros := uint64(vquicMaxAckDelay / time.Microsecond)
		ackDelay := time.Duration(min(parsed.ACKDelayMicros, maxDelayMicros)) * time.Microsecond
		sess.updateRTTLocked(sample, ackDelay)
	}
	if ackedBytes > 0 {
		sess.cwnd = sess.cubic.onACK(
			sess.cwnd,
			sess.ssthresh,
			vquicMinCWND,
			sess.maxCWNDLimit(),
			ackedBytes,
			sess.bytesInFlight,
			sess.effectiveWireMSS(),
			sess.srtt,
			nowNano,
		)
		sess.notifySpaceLocked()
	}

	// RFC 9002 3-Packet Threshold Fast Retransmit.
	return m.fastRetransmitLostLocked(sess, nowNano, toSend)
}

const vquicMaxFreeReassemblyEntries = 64

// +checklocks:sess.mu
func recycleReassemblyEntryLocked(sess *vquicSession, entry *vquicReassemblyEntry) {
	if entry == nil {
		return
	}
	entry.release()
	*entry = vquicReassemblyEntry{}
	if len(sess.freeReassembly) < vquicMaxFreeReassemblyEntries {
		sess.freeReassembly = append(sess.freeReassembly, entry)
	}
}

// +checklocks:sess.mu
func acquireReassemblyEntryLocked(sess *vquicSession) *vquicReassemblyEntry {
	if n := len(sess.freeReassembly); n > 0 {
		entry := sess.freeReassembly[n-1]
		sess.freeReassembly[n-1] = nil
		sess.freeReassembly = sess.freeReassembly[:n-1]
		return entry
	}
	return &vquicReassemblyEntry{}
}

// +checklocks:sess.mu
func reassembleVQUICChunkLocked(sess *vquicSession, chunk dataplanevquic.I2NPChunk, nowNano int64) (*pool.Lease, int) {
	total := int(chunk.TotalLen)
	offset := int(chunk.Offset)
	chunkLen := len(chunk.Data)
	invalidTotal := total == 0 || total > foundation.I2NPTransportHeaderLen+foundation.I2NPI2PDMaxPayload
	invalidRange := chunkLen == 0 || offset < 0 || chunkLen > total || offset > total-chunkLen
	if invalidTotal || invalidRange {
		return nil, 0
	}
	if offset == 0 && chunkLen == total {
		lease, ok := pool.AcquireLease(total)
		if !ok {
			return nil, 0
		}
		dst, ok := lease.Bytes(total)
		if !ok {
			lease.Release()
			return nil, 0
		}
		copy(dst, chunk.Data)
		return lease, total
	}
	entry := sess.reassembly[chunk.MsgID]
	if entry == nil {
		for len(sess.reassembly) > 0 && (len(sess.reassembly) >= vquicMaxReassemblyMessages || sess.reassemblyBytes+total > vquicMaxReassemblyBytes) {
			var oldestID uint32
			var oldestAt int64
			hasOldest := false
			for id, candidate := range sess.reassembly {
				if !hasOldest || candidate.createdAtNano < oldestAt {
					oldestID, oldestAt, hasOldest = id, candidate.createdAtNano, true
				}
			}
			if !hasOldest {
				break
			}
			evicted := sess.reassembly[oldestID]
			sess.reassemblyBytes -= evicted.totalLen
			delete(sess.reassembly, oldestID)
			recycleReassemblyEntryLocked(sess, evicted)
		}
		if len(sess.reassembly) >= vquicMaxReassemblyMessages || sess.reassemblyBytes+total > vquicMaxReassemblyBytes {
			return nil, 0
		}
		lease, ok := pool.AcquireLease(total)
		if !ok {
			return nil, 0
		}
		buf, ok := lease.Bytes(total)
		if !ok {
			lease.Release()
			return nil, 0
		}
		entry = acquireReassemblyEntryLocked(sess)
		entry.lease = lease
		entry.buf = buf
		entry.ranges = entry.rangesBuf[:0]
		entry.totalLen = total
		entry.received = 0
		entry.createdAtNano = nowNano
		sess.reassembly[chunk.MsgID] = entry
		sess.reassemblyBytes += total
	}
	if entry.totalLen != total {
		return nil, 0
	}
	end := offset + chunkLen
	pos, _ := slices.BinarySearchFunc(entry.ranges, offset, func(r vquicChunkRange, target int) int {
		return cmp.Compare(r.start, target)
	})
	if pos > 0 && entry.ranges[pos-1].end > offset {
		return nil, 0
	}
	if pos < len(entry.ranges) && end > entry.ranges[pos].start {
		return nil, 0
	}
	copy(entry.buf[offset:], chunk.Data)
	entry.received += chunkLen
	mergePrev := pos > 0 && entry.ranges[pos-1].end == offset
	mergeNext := pos < len(entry.ranges) && end == entry.ranges[pos].start
	switch {
	case mergePrev && mergeNext:
		entry.ranges[pos-1].end = entry.ranges[pos].end
		entry.ranges = slices.Delete(entry.ranges, pos, pos+1)
	case mergePrev:
		entry.ranges[pos-1].end = end
	case mergeNext:
		entry.ranges[pos].start = offset
	default:
		entry.ranges = slices.Insert(entry.ranges, pos, vquicChunkRange{start: offset, end: end})
	}
	if entry.received < entry.totalLen {
		return nil, 0
	}
	delete(sess.reassembly, chunk.MsgID)
	sess.reassemblyBytes -= entry.totalLen
	lease := entry.lease
	completedLen := entry.totalLen
	entry.lease = nil
	entry.buf = nil
	recycleReassemblyEntryLocked(sess, entry)
	return lease, completedLen
}

func (m *VQUICManager) handleVQUICI2NP(peer foundation.Hash, data []byte) {
	rt := m.runtimeState.Load()
	var bindings TransportBindings
	var ctx context.Context
	if rt != nil {
		bindings = rt.bindings
		ctx = rt.ctx
	} else {
		bindings = m.currentBindings()
	}
	if bindings.Clock == nil {
		return
	}
	nowMillis := uint64(bindings.Clock.Now().UnixMilli())
	switch {
	case bindings.HandleI2NPFrom != nil:
		message, err := decodeNTCP2I2NPView(data)
		if err != nil {
			return
		}
		_ = bindings.HandleI2NPFrom(peer, message, nowMillis, false)
	case bindings.HandleI2NP == nil && bindings.HandleI2NPContext != nil:
		message, err := decodeNTCP2I2NPView(data)
		if err != nil {
			return
		}
		_ = bindings.HandleI2NPContext(ctx, peer, message, nowMillis, false)
	case bindings.HandleI2NP != nil:
		message, err := decodeNTCP2I2NP(data)
		if err != nil {
			return
		}
		_ = bindings.HandleI2NP(message, nowMillis, false)
	}
}

func (m *VQUICManager) handleVQUICRouterInfo(peer foundation.Hash, data []byte) {
	info, err := foundation.NetworkDatabaseParseRouterInfo(data)
	if err != nil || !routerInfoMatchesNetwork(info, m.networkID) {
		return
	}
	infoHash := info.Hash()
	isSelf := infoHash == peer
	isExpectedCharlie := !isSelf && m.isExpectedPeerTestCharlie(peer, infoHash)
	if !isSelf && !isExpectedCharlie {
		return
	}
	valid, err := info.Verify()
	if err != nil || !valid || m.peers == nil {
		return
	}
	_ = m.peers.AdmitRouterInfo(info, uint64(m.now().UnixMilli()))
	if isExpectedCharlie {
		m.retryDeferredPeerTestProbeForCharlie(peer, infoHash)
	}
}

func (m *VQUICManager) maintenanceLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(vquicMaintenanceTick)
	defer ticker.Stop()
	tickCount := 0
	var sessions []*vquicSession
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCount++
			sessions = m.tickMaintenance(tickCount%vquicHeavySweepInterval == 0, sessions)
		}
	}
}

func (m *VQUICManager) sweepExpiredInbound(nowNano int64) {
	if m.inboundPendingCount.Load() == 0 {
		return
	}
	var expiredCIDs [][dataplanevquic.ConnIDLen]byte
	m.mu.Lock()
	for scid, pending := range m.inboundBySCID {
		if nowNano <= pending.expiresAtNano {
			continue
		}
		pending.state.Wipe()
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
	if state.Client1RTT != nil {
		state.Client1RTT.Wipe()
	}
	if state.Server1RTT != nil {
		state.Server1RTT.Wipe()
	}
}

func (m *VQUICManager) tickMaintenance(heavySweep bool, sessions []*vquicSession) []*vquicSession {
	nowNano := m.nowNano()
	if heavySweep {
		m.sweepExpiredInbound(nowNano)
	}
	if next := m.nextProbeWorkNano.Load(); next != 0 && nowNano >= next {
		m.processPendingProbeWork(nowNano)
	}
	if m.activeSessions.Load() == 0 && m.drainingCount.Load() == 0 {
		return sessions[:0]
	}
	sessions = sessions[:0]
	m.mu.RLock()
	for _, sess := range m.sessionsByPeer {
		sessions = append(sessions, sess)
	}
	if len(m.drainingByPeer) > 0 {
		for _, sess := range m.drainingByPeer {
			sessions = append(sessions, sess)
		}
	}
	m.mu.RUnlock()

	for _, sess := range sessions {
		if nowNano < sess.nextWorkNano.Load() {
			continue
		}
		m.maintainSession(sess, nowNano)
	}
	clear(sessions)
	return sessions[:0]
}

// +checklocks:sess.mu
func sweepSessionReassemblyLocked(sess *vquicSession, nowNano int64) {
	for msgID, entry := range sess.reassembly {
		if nowNano-entry.createdAtNano >= int64(vquicReassemblyTTL) {
			sess.reassemblyBytes -= entry.totalLen
			delete(sess.reassembly, msgID)
			recycleReassemblyEntryLocked(sess, entry)
		}
	}
}

// +checklocks:sess.mu
func (m *VQUICManager) processPTORetransmitsLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) ([]vquicEgressPacket, bool) {
	if sess.inFlightLen == 0 || sess.inFlightActive == 0 {
		sess.earliestPTONano = 0
		return toSend, false
	}
	if sess.earliestPTONano > 0 && nowNano < sess.earliestPTONano {
		return toSend, false
	}
	var retxBuf [16]vquicInFlightEntry
	retx := retxBuf[:0]
	unreliableLostCount := 0
	mask := len(sess.inFlight) - 1
	earliestRemaining := int64(0)
	for k := range sess.inFlightLen {
		e := &sess.inFlight[(sess.inFlightHead+k)&mask]
		if e.acked {
			continue
		}
		if nowNano < e.nextSendNano {
			if earliestRemaining == 0 || e.nextSendNano < earliestRemaining {
				earliestRemaining = e.nextSendNano
			}
			continue
		}
		if e.unreliable {
			e.acked = true
			sess.inFlightActive--
			sess.bytesInFlight = max(sess.bytesInFlight-int(e.wireLen), 0)
			unreliableLostCount++
			continue
		}
		if len(retx) >= cap(retxBuf) {
			if earliestRemaining == 0 || e.nextSendNano < earliestRemaining {
				earliestRemaining = e.nextSendNano
			}
			continue
		}
		if e.retransmits >= vquicDataMaxRetries {
			for i := range retx {
				retx[i].release()
			}
			return toSend, true
		}
		retx = append(retx, *e)
		e.payloadLease = nil
		e.acked = true
		sess.inFlightActive--
		sess.bytesInFlight = max(sess.bytesInFlight-int(e.wireLen), 0)
	}
	sess.earliestPTONano = earliestRemaining
	if len(retx) == 0 && unreliableLostCount == 0 {
		return toSend, false
	}
	sess.advanceInFlightHeadLocked()
	// RFC 9002 §6.2.4: a single tail-loss PTO probes without collapsing CWND;
	// only apply congestion reduction on repeated/multi-packet loss, bounded by
	// at least one RTT (or initial RTO before RTT is known).
	persistentLoss := len(retx)+unreliableLostCount >= 4
	if !persistentLoss {
		for i := range retx {
			if retx[i].retransmits >= 1 {
				persistentLoss = true
				break
			}
		}
	}
	if persistentLoss {
		minInterval := max(sess.srtt, vquicDataInitialRTO)
		if sess.hasRTT {
			minInterval = max(sess.srtt, 10*time.Millisecond)
		}
		if sess.lastLossReductionNano == 0 || nowNano-sess.lastLossReductionNano >= int64(minInterval) {
			sess.cwnd, sess.ssthresh = sess.cubic.onLoss(sess.cwnd, vquicMinCWND, sess.effectiveWireMSS(), nowNano)
			sess.lastLossReductionNano = nowNano
		}
	}
	if unreliableLostCount > 0 {
		sess.notifySpaceLocked()
		if len(retx) == 0 {
			toSend = m.maybeEmitUnreliableLivenessProbeLocked(sess, nowNano, toSend)
		}
	}
	for i := range retx {
		entry := &retx[i]
		payload, ok := entry.payloadLease.Bytes(int(entry.payloadLen))
		if !ok {
			entry.release()
			continue
		}
		padLen := m.nextTXPadLenLocked(sess, len(payload), nowNano)
		rebuilt, err := m.sealShortHeaderPaddedLocked(sess, payload, padLen, false, nowNano)
		if err != nil {
			for j := i; j < len(retx); j++ {
				retx[j].release()
			}
			return toSend, true
		}
		prevRTO := time.Duration(entry.nextSendNano - entry.sentAtNano)
		nextRTO := min(max(prevRTO*2, vquicDataMinPTO), vquicDataMaxRTO)
		entry.pn = sess.nextSendPN - 1
		entry.wireLen = uint16(rebuilt.n)
		entry.sentAtNano = nowNano
		entry.nextSendNano = nowNano + int64(nextRTO)
		entry.retransmits++
		entry.acked = false
		if sess.pushInFlightLocked(*entry) {
			sess.bytesInFlight += rebuilt.n
		} else {
			entry.release()
		}
		toSend = append(toSend, rebuilt)
	}
	return toSend, false
}

// +checklocks:sess.mu
func (m *VQUICManager) maybeEmitUnreliableLivenessProbeLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if sess.livenessProbeActive {
		return toSend
	}
	sess.unreliableUnackedPTOs++
	if sess.unreliableUnackedPTOs < 2 {
		return toSend
	}
	sess.unreliableUnackedPTOs = 0
	pingLease, ok := pool.AcquireLease(1)
	if !ok {
		return toSend
	}
	dst, ok := pingLease.Bytes(1)
	if !ok {
		pingLease.Release()
		return toSend
	}
	dst[0] = dataplanevquic.FramePing
	pkt, err := m.sealShortHeaderWithModeToLocked(sess, dst, pingLease, vquicTrackReliableProbe, sess.remote, nowNano)
	if err != nil {
		return toSend
	}
	sess.livenessProbeActive = true
	return append(toSend, pkt)
}

func (m *VQUICManager) maintainSession(sess *vquicSession, nowNano int64) {
	var egressScratch [vquicBatchSize]vquicEgressPacket
	toSend := egressScratch[:0]

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if sess.draining {
		localDrained := sess.inFlightActive == 0 && !sess.hasPendingTXLocked() && len(sess.reassembly) == 0
		rxQuiet := sess.minDrainNano > 0 && nowNano >= sess.minDrainNano && nowNano-sess.lastRxNano >= int64(vquicDrainRxQuietWindow)
		drainDone := (sess.drainDeadlineNano > 0 && nowNano >= sess.drainDeadlineNano) || (localDrained && rxQuiet)
		if drainDone {
			sess.mu.Unlock()
			m.sendCloseFrame(sess)
			m.removeSession(sess)
			return
		}
	} else {
		if m.idleTimeout > 0 && sess.lastActivityNano > 0 && nowNano-sess.lastActivityNano >= int64(m.idleTimeout) {
			sess.mu.Unlock()
			m.removeSession(sess)
			return
		}
		if sess.thresholds.idleRotateAfter > 0 &&
			nowNano-sess.createdAtNano >= int64(sess.thresholds.minIdleAge) &&
			nowNano-sess.lastAppActivityNano >= int64(sess.thresholds.idleRotateAfter) {
			peer := sess.peer
			sess.mu.Unlock()
			m.sendCloseFrame(sess)
			m.removeSession(sess)
			if m.sniPicker != nil {
				m.sniPicker.ExpireAffinity(peer, veil.TransportVQUIC)
			}
			return
		}
	}
	startRotate := false
	hasActiveThreshold := sess.thresholds.activeMaxAge > 0 || sess.thresholds.activeMaxBytes > 0
	if !sess.draining && !sess.inbound && sess.socketGen != 0 && hasActiveThreshold && nowNano >= sess.nextRotateRetryNano {
		ageExceeded := sess.thresholds.activeMaxAge > 0 && nowNano-sess.createdAtNano >= int64(sess.thresholds.activeMaxAge)
		bytesExceeded := sess.thresholds.activeMaxBytes > 0 && sess.totalBytes >= sess.thresholds.activeMaxBytes
		if ageExceeded || bytesExceeded {
			startRotate = true
			sess.nextRotateRetryNano = nowNano + int64(m.timeout)
		}
	}
	if len(sess.reassembly) > 0 {
		sweepSessionReassemblyLocked(sess, nowNano)
	}
	if sess.ackPending && len(sess.ackRanges) > 0 && nowNano-sess.ackPendingSinceNano >= int64(vquicDelayedACKTimeout) {
		ackDelayUs := uint64(max((nowNano-sess.largestRecvAtNano)/1000, 0))
		ackPayload := dataplanevquic.AppendACKRanges(sess.txPlainBuf[:0], ackDelayUs, sess.ackRanges)
		if len(ackPayload) > 0 {
			if ackPkt, err := m.sealStandaloneACKLocked(sess, ackPayload, nowNano); err == nil {
				toSend = append(toSend, ackPkt)
			}
		}
	}
	toSend, expired := m.processPTORetransmitsLocked(sess, nowNano, toSend)
	if !expired {
		toSend = m.maintainCandidatePathLocked(sess, nowNano, toSend)
	}
	scheduleTX := false
	if !expired && !sess.txQueued && sess.canFlushTXNowLocked(nowNano) {
		sess.txQueued = true
		scheduleTX = true
	}
	effKeepalive := sess.effectiveKeepaliveLocked(m.keepalive)
	if !expired && !sess.draining && effKeepalive > 0 && sess.nextKeepaliveNano > 0 && nowNano >= sess.nextKeepaliveNano {
		minIdle := int64(keepaliveMinIdle(effKeepalive))
		if sess.lastActivityNano > 0 && nowNano-sess.lastActivityNano < minIdle {
			sess.nextKeepaliveNano = sess.lastActivityNano + int64(sess.keepaliveJitter.Next(effKeepalive))
		} else {
			sess.nextKeepaliveNano = nowNano + int64(sess.keepaliveJitter.Next(effKeepalive))
			padLen := keepalivePaddingLen(vquicKeepalivePadMean, vquicKeepalivePadStd, 0, vquicKeepaliveMaxPad)
			pingBuf := sess.txPlainBuf[:1+padLen]
			clear(pingBuf)
			pingBuf[0] = dataplanevquic.FramePing
			if pingPkt, err := m.sealShortHeaderLocked(sess, pingBuf, false, nowNano); err == nil {
				toSend = append(toSend, pingPkt)
			}
		}
	}
	if !expired {
		sess.recomputeNextWorkNanoLocked(m.idleTimeout, effKeepalive)
	}
	var earlyWakeRemote netip.AddrPort
	if !expired && sess.hasEarlyInbound.Load() {
		earlyWakeRemote = sess.remote
	}
	sess.mu.Unlock()

	if expired {
		releaseVQUICEgressPackets(toSend)
		m.removeSession(sess)
		return
	}
	m.enqueueEgressBatch(sess, toSend)
	if scheduleTX {
		m.scheduleSessionTX(sess)
	}
	if earlyWakeRemote.IsValid() {
		m.enqueueEarlyInboundWake(sess, earlyWakeRemote)
	}
	if startRotate {
		m.startRotationDial(sess.peer, sess)
	}
}

// +checklocksexclude:m.mu
func (m *VQUICManager) removeSession(sess *vquicSession) {
	removed := false
	retireGen := false
	m.mu.Lock()
	if m.sessionsByPeer[sess.peer] == sess {
		delete(m.sessionsByPeer, sess.peer)
		if sess.zeroLocalCID {
			if m.sessionsByRemote[sess.zeroCIDKey()] == sess {
				delete(m.sessionsByRemote, sess.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[sess.localCID] == sess {
				delete(m.sessionsByCID, sess.localCID)
			}
		}
		m.publishSessionMapsLocked()
		m.activeSessions.Store(int32(len(m.sessionsByPeer)))
		if m.metrics != nil {
			m.metrics.SetTransportVQUICSessions(uint64(len(m.sessionsByPeer)))
			m.metrics.IncTransportDisconnections()
		}
		removed = true
		retireGen = m.prepareRetireSessionGenLocked(sess)
	} else if m.drainingByPeer[sess.peer] == sess {
		delete(m.drainingByPeer, sess.peer)
		if sess.zeroLocalCID {
			if m.sessionsByRemote[sess.zeroCIDKey()] == sess {
				delete(m.sessionsByRemote, sess.zeroCIDKey())
			}
		} else {
			if m.sessionsByCID[sess.localCID] == sess {
				delete(m.sessionsByCID, sess.localCID)
			}
		}
		m.publishSessionMapsLocked()
		m.drainingCount.Store(int32(len(m.drainingByPeer)))
		removed = true
		retireGen = m.prepareRetireSessionGenLocked(sess)
	}
	m.mu.Unlock()
	sess.close()
	if removed {
		m.releaseSessionRoute(sess, retireGen)
	}
}

// +checklocksread:m.mu
func (m *VQUICManager) socketGenInUseLocked(remote netip.AddrPort, gen uint64) bool {
	if gen == 0 || !remote.IsValid() {
		return false
	}
	norm := normalizeVQUICRemote(remote)
	key := vquicZeroCIDKey{remote: norm, socketGen: gen}
	if m.retiringGen[key] > 0 {
		return true
	}
	if m.outboundByRemote[key] != nil {
		return true
	}
	for _, ob := range m.outboundBySCID {
		if ob != nil && ob.socketGen == gen && normalizeVQUICRemote(ob.remote) == norm {
			return true
		}
	}
	for _, s := range m.sessionsByPeer {
		if s != nil && s.socketGen == gen && s.socketRemote == norm {
			return true
		}
	}
	for _, s := range m.drainingByPeer {
		if s != nil && s.socketGen == gen && s.socketRemote == norm {
			return true
		}
	}
	return false
}

// +checklocks:m.mu
func (m *VQUICManager) prepareRetireSessionGenLocked(sess *vquicSession) bool {
	if sess == nil || sess.socketGen == 0 || !sess.socketRemote.IsValid() {
		return false
	}
	if m.socketGenInUseLocked(sess.socketRemote, sess.socketGen) {
		return false
	}
	key := vquicZeroCIDKey{remote: sess.socketRemote, socketGen: sess.socketGen}
	m.retiringGen[key]++
	return true
}

func (m *VQUICManager) finishRetireSessionGen(remote netip.AddrPort, gen uint64) {
	if genSock, ok := m.currentConn().(connectedUDPGenSocket); ok {
		genSock.RetirePeerGen(remote, gen)
	}
	key := vquicZeroCIDKey{remote: remote, socketGen: gen}
	m.mu.Lock()
	if n := m.retiringGen[key]; n <= 1 {
		delete(m.retiringGen, key)
	} else {
		m.retiringGen[key] = n - 1
	}
	m.mu.Unlock()
}

func (m *VQUICManager) releaseSessionRoute(sess *vquicSession, retireGen bool) {
	if sess == nil {
		return
	}
	if retireGen && sess.socketGen != 0 && sess.socketRemote.IsValid() {
		m.finishRetireSessionGen(sess.socketRemote, sess.socketGen)
	}
	if sess.zeroLocalCID {
		m.releaseZeroCIDIfUnusedGen(sess.zeroCIDKey())
		return
	}
	m.unregisterCID(sess.localCID)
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

// +checklocks:sess.mu
func clearCandidatePathLocked(sess *vquicSession) {
	sess.candidateRemote = netip.AddrPort{}
	clear(sess.candidateToken[:])
	sess.candidateExpiresNano = 0
	sess.candidateNextChallengeNano = 0
	sess.candidateRecvBytes = 0
	sess.candidateSentBytes = 0
	sess.candidateRetries = 0
}

// +checklocks:sess.mu
func (m *VQUICManager) maintainCandidatePathLocked(sess *vquicSession, nowNano int64, toSend []vquicEgressPacket) []vquicEgressPacket {
	if !sess.candidateRemote.IsValid() {
		return toSend
	}
	if nowNano >= sess.candidateExpiresNano {
		clearCandidatePathLocked(sess)
		return toSend
	}
	if sess.candidateRetries >= vquicPathChallengeMaxRetries {
		sess.candidateNextChallengeNano = 0
		return toSend
	}
	if sess.candidateNextChallengeNano == 0 || nowNano < sess.candidateNextChallengeNano {
		return toSend
	}
	if sess.candidateSentBytes+vquicPathChallengeWireOverhead > 3*sess.candidateRecvBytes {
		sess.candidateNextChallengeNano = 0
		return toSend
	}
	chPayload := dataplanevquic.AppendPathChallengeFrame(sess.txPlainBuf[:0], sess.candidateToken)
	if chPkt, chErr := m.sealShortHeaderWithRetxToLocked(sess, chPayload, nil, sess.candidateRemote, nowNano); chErr == nil {
		sess.candidateSentBytes += uint64(chPkt.n)
		sess.candidateRetries++
		if sess.candidateRetries < vquicPathChallengeMaxRetries {
			pto := max(sess.currentPTOLocked(), vquicPathChallengePace)
			sess.candidateNextChallengeNano = nowNano + int64(pto)
		} else {
			sess.candidateNextChallengeNano = 0
		}
		toSend = append(toSend, chPkt)
	}
	return toSend
}

// +checklocks:sess.mu
func (m *VQUICManager) handlePathMigrationLocked(
	sess *vquicSession,
	normRemote netip.AddrPort,
	remoteAllowed bool,
	isNewLargest bool,
	wireLen int,
	parsed *dataplanevquic.ParsedFrames,
	nowNano int64,
	toSend []vquicEgressPacket,
) []vquicEgressPacket {
	if parsed.HasClose || !normRemote.IsValid() || normRemote.Port() == 0 {
		return toSend
	}
	if normRemote == sess.remote {
		if parsed.HasPathChallenge {
			respPayload := dataplanevquic.AppendPathResponseFrame(sess.txPlainBuf[:0], parsed.PathChallenge)
			if respPkt, respErr := m.sealShortHeaderWithRetxToLocked(sess, respPayload, nil, normRemote, nowNano); respErr == nil {
				toSend = append(toSend, respPkt)
			}
		}
		return toSend
	}
	if sess.zeroLocalCID || !remoteAllowed {
		return toSend
	}
	if parsed.HasPathResponse &&
		normRemote == sess.candidateRemote &&
		nowNano < sess.candidateExpiresNano &&
		subtle.ConstantTimeCompare(parsed.PathResponse[:], sess.candidateToken[:]) == 1 {
		sess.remote = normRemote
		clearCandidatePathLocked(sess)
		if parsed.HasPathChallenge {
			respPayload := dataplanevquic.AppendPathResponseFrame(sess.txPlainBuf[:0], parsed.PathChallenge)
			if respPkt, respErr := m.sealShortHeaderWithRetxToLocked(sess, respPayload, nil, normRemote, nowNano); respErr == nil {
				toSend = append(toSend, respPkt)
			}
		}
		return toSend
	}
	if sess.candidateRemote != normRemote || nowNano >= sess.candidateExpiresNano {
		if !isNewLargest && !parsed.HasPathChallenge {
			return toSend
		}
		sess.candidateRemote = normRemote
		_, _ = rand.Read(sess.candidateToken[:])
		sess.candidateExpiresNano = nowNano + int64(vquicPathValidationTTL)
		sess.candidateNextChallengeNano = 0
		sess.candidateRecvBytes = 0
		sess.candidateSentBytes = 0
		sess.candidateRetries = 0
	}
	sess.candidateRecvBytes += uint64(wireLen)
	if parsed.HasPathChallenge && sess.candidateSentBytes+vquicPathChallengeWireOverhead <= 3*sess.candidateRecvBytes {
		respPayload := dataplanevquic.AppendPathResponseFrame(sess.txPlainBuf[:0], parsed.PathChallenge)
		if respPkt, respErr := m.sealShortHeaderWithRetxToLocked(sess, respPayload, nil, normRemote, nowNano); respErr == nil {
			sess.candidateSentBytes += uint64(respPkt.n)
			toSend = append(toSend, respPkt)
		}
	}
	if !isNewLargest {
		return toSend
	}
	if sess.candidateRetries >= vquicPathChallengeMaxRetries {
		return toSend
	}
	if sess.candidateNextChallengeNano > 0 && nowNano < sess.candidateNextChallengeNano {
		return toSend
	}
	if sess.candidateSentBytes+vquicPathChallengeWireOverhead > 3*sess.candidateRecvBytes {
		return toSend
	}
	chPayload := dataplanevquic.AppendPathChallengeFrame(sess.txPlainBuf[:0], sess.candidateToken)
	if chPkt, chErr := m.sealShortHeaderWithRetxToLocked(sess, chPayload, nil, normRemote, nowNano); chErr == nil {
		sess.candidateSentBytes += uint64(chPkt.n)
		if sess.candidateNextChallengeNano > 0 {
			sess.candidateRetries++
		}
		if sess.candidateRetries < vquicPathChallengeMaxRetries {
			pto := max(sess.currentPTOLocked(), vquicPathChallengePace)
			sess.candidateNextChallengeNano = nowNano + int64(pto)
		} else {
			sess.candidateNextChallengeNano = 0
		}
		toSend = append(toSend, chPkt)
	}
	return toSend
}

// +checklocksexclude:m.mu
func (m *VQUICManager) reserveZeroCIDRemote(remote netip.AddrPort) bool {
	return m.reserveZeroCIDRemoteGen(vquicZeroCIDKey{remote: remote})
}

// +checklocksexclude:m.mu
func (m *VQUICManager) reserveZeroCIDRemoteGen(key vquicZeroCIDKey) bool {
	m.mu.Lock()
	if m.closed || m.outboundByRemote[key] != nil || m.sessionsByRemote[key] != nil {
		m.mu.Unlock()
		return false
	}
	if _, exists := m.zeroCIDReserved[key]; exists {
		m.mu.Unlock()
		return false
	}
	m.zeroCIDReserved[key] = struct{}{}
	m.mu.Unlock()
	if key.socketGen == 0 && !m.claimZeroCIDRemote(key.remote) {
		m.mu.Lock()
		delete(m.zeroCIDReserved, key)
		m.mu.Unlock()
		return false
	}
	return true
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseZeroCIDReservation(remote netip.AddrPort) {
	m.releaseZeroCIDReservationGen(vquicZeroCIDKey{remote: remote})
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseZeroCIDReservationGen(key vquicZeroCIDKey) {
	m.mu.Lock()
	unused := m.outboundByRemote[key] == nil && m.sessionsByRemote[key] == nil
	if !unused || key.socketGen != 0 {
		delete(m.zeroCIDReserved, key)
		m.mu.Unlock()
		return
	}
	// Keep remote reserved across releaseZeroCIDRemote so a concurrent dial
	// cannot claim the same SharedPortMux entry and have this release delete it.
	m.zeroCIDReserved[key] = struct{}{}
	m.mu.Unlock()
	m.releaseZeroCIDRemote(key.remote)
	m.mu.Lock()
	delete(m.zeroCIDReserved, key)
	m.mu.Unlock()
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseZeroCIDIfUnused(remote netip.AddrPort) {
	m.releaseZeroCIDIfUnusedGen(vquicZeroCIDKey{remote: remote})
}

// +checklocksexclude:m.mu
func (m *VQUICManager) releaseZeroCIDIfUnusedGen(key vquicZeroCIDKey) {
	if key.socketGen != 0 {
		return
	}
	m.mu.Lock()
	_, reserved := m.zeroCIDReserved[key]
	if reserved || m.outboundByRemote[key] != nil || m.sessionsByRemote[key] != nil {
		m.mu.Unlock()
		return
	}
	m.zeroCIDReserved[key] = struct{}{}
	m.mu.Unlock()
	m.releaseZeroCIDRemote(key.remote)
	m.mu.Lock()
	delete(m.zeroCIDReserved, key)
	m.mu.Unlock()
}

func (m *VQUICManager) currentConn() UDPSocket {
	if rt := m.runtimeState.Load(); rt != nil {
		return rt.conn
	}
	m.mu.RLock()
	conn := m.conn
	m.mu.RUnlock()
	return conn
}

func (m *VQUICManager) claimZeroCIDRemote(remote netip.AddrPort) bool {
	if c, ok := m.currentConn().(vquicZeroCIDRemoteClaimer); ok {
		return c.ClaimVQUICZeroCIDRemote(remote)
	}
	return true
}

func (m *VQUICManager) releaseZeroCIDRemote(remote netip.AddrPort) {
	if c, ok := m.currentConn().(vquicZeroCIDRemoteClaimer); ok {
		c.ReleaseVQUICZeroCIDRemote(remote)
	}
}

func (m *VQUICManager) unregisterCID(cid [dataplanevquic.ConnIDLen]byte) {
	if u, ok := m.currentConn().(vquicCIDUnregisterer); ok {
		u.UnregisterVQUICCID(cid)
	}
}

// HasActiveFallbackFlow reports whether remote currently has an active
// HTTP/3 fallback relay slot on this VQUICManager.
func (m *VQUICManager) HasActiveFallbackFlow(remote netip.AddrPort) bool {
	if m == nil || m.outboundOnly || m.fallback == nil {
		return false
	}
	return m.fallback.HasFlow(remote)
}

// forwardExistingFallback relays follow-up QUIC packets (Handshake, 0-RTT,
// 1-RTT Short Header) strictly through an already-open fallback slot. Passing
// an empty target guarantees UDPFallbackProxy.Forward never opens a fresh
// upstream socket or budget if the slot closed concurrently.
func (m *VQUICManager) forwardExistingFallback(remote netip.AddrPort, pkt []byte) {
	if m.fallback == nil || !m.fallback.HasFlow(remote) {
		return
	}
	var ctx context.Context
	if rt := m.runtimeState.Load(); rt != nil {
		ctx = rt.ctx
	} else {
		m.mu.RLock()
		ctx = m.ctx
		m.mu.RUnlock()
	}
	if ctx == nil {
		return
	}
	_ = m.fallback.Forward(ctx, remote, "", pkt, func(to netip.AddrPort, resp []byte) {
		_ = m.writeUDP(to, resp)
	})
}

func (m *VQUICManager) forwardFallback(remote netip.AddrPort, sni string, pkt []byte) {
	if m.fallback == nil {
		return
	}
	target := m.resolveFallbackTarget(sni)
	if target == "" && !m.fallback.HasFlow(remote) {
		return
	}
	var ctx context.Context
	if rt := m.runtimeState.Load(); rt != nil {
		ctx = rt.ctx
	} else {
		m.mu.RLock()
		ctx = m.ctx
		m.mu.RUnlock()
	}
	if ctx == nil {
		return
	}
	_ = m.fallback.Forward(ctx, remote, target, pkt, func(to netip.AddrPort, resp []byte) {
		_ = m.writeUDP(to, resp)
	})
}

func (m *VQUICManager) resolveFallbackTarget(sni string) string {
	return m.sniPolicy.ResolveFallbackAddr(sni, veil.TransportVQUIC)
}

func (m *VQUICManager) writeUDP(remote netip.AddrPort, data []byte) error {
	return m.writeUDPGen(remote, 0, data)
}

func (m *VQUICManager) writeUDPGen(remote netip.AddrPort, socketGen uint64, data []byte) error {
	var conn UDPSocket
	if rt := m.runtimeState.Load(); rt != nil {
		conn = rt.conn
	} else {
		m.mu.RLock()
		conn = m.conn
		m.mu.RUnlock()
	}
	if conn == nil {
		return ErrVQUICSession
	}
	if socketGen != 0 {
		if genSock, ok := conn.(connectedUDPGenSocket); ok {
			_, err := genSock.WriteToUDPAddrPortGen(data, remote, socketGen)
			return err
		}
	}
	_, err := conn.WriteToUDPAddrPort(data, remote)
	return err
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

// +checklocksexclude:m.mu
func (m *VQUICManager) session(peer foundation.Hash) *vquicSession {
	if snap := m.sessionMaps.Load(); snap != nil {
		return snap.byPeer[peer]
	}
	m.mu.RLock()
	sess := m.sessionsByPeer[peer]
	m.mu.RUnlock()
	return sess
}

// +checklocksexclude:m.mu
func (m *VQUICManager) currentBindings() TransportBindings {
	if rt := m.runtimeState.Load(); rt != nil {
		return rt.bindings
	}
	m.mu.RLock()
	bindings := m.bindings
	m.mu.RUnlock()
	return bindings
}

// +checklocksexclude:m.mu
func (m *VQUICManager) contextErr() error {
	if rt := m.runtimeState.Load(); rt != nil {
		if m.closing.Load() {
			if err := rt.ctx.Err(); err != nil {
				return err
			}
			return ErrVQUICSession
		}
		return rt.ctx.Err()
	}
	m.mu.RLock()
	ctx := m.ctx
	m.mu.RUnlock()
	if ctx == nil {
		return ErrVQUICSession
	}
	return ctx.Err()
}

func (m *VQUICManager) now() time.Time {
	if rt := m.runtimeState.Load(); rt != nil {
		if rt.bindings.Clock != nil {
			return rt.bindings.Clock.Now()
		}
		return time.Now()
	}
	bindings := m.currentBindings()
	if bindings.Clock != nil {
		return bindings.Clock.Now()
	}
	return time.Now()
}

func (m *VQUICManager) monoNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	m.epochOnce.Do(func() {
		m.epoch = t
	})
	return monoTimeNano(t, m.epoch)
}

func (m *VQUICManager) nowNano() int64 {
	return m.monoNano(m.now())
}

// +checklocksread:m.mu
func (m *VQUICManager) nowNanoLocked() int64 {
	if m.bindings.Clock != nil {
		return m.monoNano(m.bindings.Clock.Now())
	}
	return m.monoNano(time.Now())
}

// +checklocksexclude:m.mu
func (m *VQUICManager) recordError(err error) {
	m.mu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.mu.Unlock()
}

func (m *VQUICManager) releaseSensitive() {
	m.releaseOnce.Do(func() {
		clear(m.staticPrivate[:])
		clear(m.staticPublic[:])
		clear(m.shortID[:])
		clear(m.authDomain[:])
		if m.replay != nil {
			m.replay.Wipe()
		}
		if m.ticketIssuer != nil {
			m.ticketIssuer.Wipe()
		}
		if m.serverRICache != nil {
			m.serverRICache.Clear()
		}
		if m.clientTicketCache != nil {
			m.clientTicketCache.Clear()
		}
	})
}

func selectVQUICAddress(info foundation.NetworkDatabaseRouterInfo) (veilAddress, error) {
	return selectVeilAddressForNetwork(info, []byte("VQUIC"), ntcp2AddressAny, dialAnyAddress, ErrVQUICPeer)
}

func selectVQUICAddressForNetwork(info foundation.NetworkDatabaseRouterInfo, mode ntcp2AddressMode, policy dialAddressPolicy) (veilAddress, error) {
	return selectVeilAddressForNetwork(info, []byte("VQUIC"), mode, policy, ErrVQUICPeer)
}

func hasVQUICStatic(info foundation.NetworkDatabaseRouterInfo, static []byte) bool {
	return hasVeilStatic(info, []byte("VQUIC"), static)
}

func hasVQUICLocalAddress(info foundation.NetworkDatabaseRouterInfo, static []byte) bool {
	return hasVeilLocalAddress(info, []byte("VQUIC"), static)
}

// PeerCapable reports whether info advertises a valid, non-expired VQUIC v2
// address allowed by this manager's network policy.
func (m *VQUICManager) PeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	return VQUICPeerCapableWithPolicy(info, nowMillis, m != nil && m.allowPublicNetwork)
}

// VQUICPeerCapable reports whether info advertises a valid, non-expired VQUIC v2
// address on a non-public network (netId != 2).
func VQUICPeerCapable(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64) bool {
	return VQUICPeerCapableWithPolicy(info, nowMillis, false)
}

// VQUICPeerCapableWithPolicy reports whether info advertises a valid,
// non-expired VQUIC v2 address, optionally permitting netId == 2 when
// allowPublic is true.
func VQUICPeerCapableWithPolicy(info foundation.NetworkDatabaseRouterInfo, nowMillis uint64, allowPublic bool) bool {
	if !allowPublic && routerInfoMatchesNetwork(info, vquicPublicNetworkID) {
		return false
	}
	if _, err := selectVQUICAddress(info); err != nil {
		return false
	}
	return hasCurrentTransportAddress(info, nowMillis, []byte("VQUIC"), []byte("VQUIC"))
}
