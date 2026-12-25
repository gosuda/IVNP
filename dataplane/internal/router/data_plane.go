package router

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/cryptography"
	dataplanedatagram "gosuda.org/ivnp/dataplane/internal/datagram"
	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanegarlicecies "gosuda.org/ivnp/dataplane/internal/garlic/ecies"
	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

var (
	ErrDataPlaneConfig       = errors.New("router: invalid data-plane configuration")
	ErrLeaseSetUnavailable   = errors.New("router: legacy LeaseSet unavailable")
	ErrLeaseSetExpired       = errors.New("router: LeaseSet has no unexpired lease")
	ErrGarlicDestination     = errors.New("router: Garlic destination is not configured")
	ErrGarlicPacket          = errors.New("router: malformed Garlic packet")
	ErrUnsupportedEncryption = errors.New("router: unsupported Garlic encryption")
)

const (
	dataPlaneEnvelopeLifetime uint64 = 60_000
	destinationDataHeaderLen         = 23
	maxGarlicDestinations            = 256
	// maxGarlicNSRWireLen is the largest possible ECIES New Session Reply
	// produced by RatchetManager.Receive: 8B reply tag + 32B Elligator2
	// ephemeral + (1568B ML-KEM-1024 ciphertext + 16B tag) + 16B key section
	// + 16B payload tag = 1656 bytes.
	maxGarlicNSRWireLen  = 8 + 32 + (1568 + 16) + 16 + 16
	maxGarlicNSRReplyLen = 2048
)

var _ [maxGarlicNSRReplyLen - maxGarlicNSRWireLen]byte

// GarlicDestination identifies one local Garlic endpoint. ECIES state is
// destination-scoped; legacy session state is optional remote compatibility.
type GarlicDestination struct {
	Sessions            *dataplanegarlic.SessionManager
	Ratchet             *dataplanegarlic.RatchetManager
	ReserveRatchetReply func(foundation.Hash) (RatchetReplyReservation, error)
	Limiter             *DestinationBandwidthLimiter
	OwnerGeneration     uint64
	Private             cryptography.ElGamalPrivateKey
}

// Activate pins commit admission against shutdown; callers must then immediately
// commit their candidate and Send or Release. Release is idempotent.
type RatchetReplyReservation interface {
	Activate() error
	Send(context.Context, []byte) error
	// SendEstablished transfers an unactivated ACK/rekey response without
	// making application sends depend on its delivery.
	SendEstablished(context.Context, []byte) error
	Release()
}

// GarlicReceiverConfig configures the bounded authenticated Garlic adapter.
// Destinations map local hashes to their matching ECIES and optional legacy
// session state. ReplyKeys are reserved for short-build endpoint replies.
type GarlicReceiverConfig struct {
	Service       *Service
	Destinations  map[foundation.Hash]GarlicDestination
	ReplyKeys     *dataplanegarlic.ReplyKeyRegistry
	Now           func() uint64
	Metrics       *observability.Registry
	Logger        *slog.Logger
	StaticPrivate []byte
}

// GarlicReceiver authenticates ECIES or explicitly compatible legacy Garlic
// before dispatching parsed cloves to the existing Service sinks.
// Lock hierarchy: lifecycleMu -> destinationsMu.
type GarlicReceiver struct {
	service  *Service
	destSnap atomic.Pointer[[]*garlicDestinationState]
	// +checklocks:destinationsMu
	destinations map[foundation.Hash]*garlicDestinationState
	replyKeys    *dataplanegarlic.ReplyKeyRegistry
	now          func() uint64
	metrics      *observability.Registry
	logger       *slog.Logger
	// +checklocks:lifecycleMu
	staticKey *ecdh.PrivateKey

	lifecycleMu    sync.RWMutex
	destinationsMu sync.RWMutex
	// +checklocks:lifecycleMu
	staticPublic [32]byte
	// +checklocks:lifecycleMu
	released bool
	// +checklocks:lifecycleMu
	hasStatic bool
}

// +checklocks:r.destinationsMu
func (r *GarlicReceiver) publishDestinationsLocked() {
	snap := make([]*garlicDestinationState, 0, len(r.destinations))
	for _, state := range r.destinations {
		snap = append(snap, state)
	}
	r.destSnap.Store(&snap)
}

func (r *GarlicReceiver) MatchesService(service *Service) bool {
	return r.service == service
}

func acquirePlainLease(size int) (*pool.Lease, []byte, bool) {
	if size == 0 {
		return nil, nil, true
	}
	lease, ok := pool.AcquireLease(size)
	if !ok {
		return nil, nil, false
	}
	buf, ok := lease.Bytes(size)
	if !ok {
		lease.Release()
		return nil, nil, false
	}
	return lease, buf[:size:size], true
}

const garlicDestRetiredBit int64 = 1 << 62

type garlicDestinationState struct {
	// drained is lazily allocated only when retirement must wait for in-flight
	// users and closed once the last user drops out. A channel (not sync.Cond)
	// keeps the wait durable under testing/synctest.
	//
	// +checklocks:retiredMu
	drained chan struct{}
	GarlicDestination
	hash      foundation.Hash
	refState  atomic.Int64 // low 62 bits = in-flight count; bit 62 = retired
	retiredMu sync.Mutex   // only locked during retireAndWait() or final done() after retirement
}

func (s *garlicDestinationState) acquire() bool {
	for {
		cur := s.refState.Load()
		if cur&garlicDestRetiredBit != 0 {
			return false
		}
		if s.refState.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *garlicDestinationState) done() {
	if s.refState.Add(-1) == garlicDestRetiredBit {
		s.retiredMu.Lock()
		if s.drained != nil {
			close(s.drained)
			s.drained = nil
		}
		s.retiredMu.Unlock()
	}
}

func (s *garlicDestinationState) retireAndWait() {
	s.retiredMu.Lock()
	for {
		cur := s.refState.Load()
		if cur&garlicDestRetiredBit != 0 {
			drained := s.drained
			s.retiredMu.Unlock()
			if drained != nil {
				<-drained
			}
			return
		}
		if s.refState.CompareAndSwap(cur, cur|garlicDestRetiredBit) {
			break
		}
	}
	var drained chan struct{}
	if s.refState.Load() != garlicDestRetiredBit {
		drained = make(chan struct{})
		s.drained = drained
	}
	s.retiredMu.Unlock()
	if drained != nil {
		<-drained
	}
}

func NewGarlicReceiver(config GarlicReceiverConfig) (*GarlicReceiver, error) {
	newGarlicReceiverRejected := config.Service == nil || config.ReplyKeys == nil || config.Now == nil || len(config.Destinations) > maxGarlicDestinations
	if !newGarlicReceiverRejected {
		newGarlicReceiverRejected = len(config.StaticPrivate) != 0 && len(config.StaticPrivate) != 32
	}
	if newGarlicReceiverRejected {
		return nil, ErrDataPlaneConfig
	}
	receiver := &GarlicReceiver{
		service: config.Service, destinations: make(map[foundation.Hash]*garlicDestinationState, len(config.Destinations)),
		replyKeys: config.ReplyKeys, now: config.Now, metrics: config.Metrics, logger: config.Logger, hasStatic: len(config.StaticPrivate) == 32,
	}
	emptySnap := make([]*garlicDestinationState, 0)
	receiver.destSnap.Store(&emptySnap)
	if receiver.hasStatic {
		key, keyErr := ecdh.X25519().NewPrivateKey(config.StaticPrivate)
		if keyErr != nil {
			return nil, ErrDataPlaneConfig
		}
		receiver.staticKey = key
		copy(receiver.staticPublic[:], key.PublicKey().Bytes())
	}
	for hash, destination := range config.Destinations {
		if _, err := receiver.RegisterDestination(hash, destination); err != nil {
			receiver.ReleaseSensitive()
			return nil, err
		}
	}
	return receiver, nil
}

// RegisterDestination adds one destination-local authenticated Garlic state.
// It returns an idempotent removal function which waits for in-flight receive
// work before releasing the destination's sensitive state.
//
// +checklocksexclude:r.destinationsMu
func (r *GarlicReceiver) RegisterDestination(hash foundation.Hash, destination GarlicDestination) (func(), error) {
	registerDestinationRejected := r == nil || hash == (foundation.Hash{})
	if !registerDestinationRejected {
		registerDestinationRejected = (destination.Sessions == nil && destination.Ratchet == nil)
	}
	if registerDestinationRejected {
		return nil, ErrDataPlaneConfig
	}
	r.lifecycleMu.RLock()
	defer r.lifecycleMu.RUnlock()
	r.destinationsMu.Lock()
	if r.released || len(r.destinations) >= maxGarlicDestinations {
		r.destinationsMu.Unlock()
		return nil, ErrDataPlaneConfig
	}
	if _, exists := r.destinations[hash]; exists {
		r.destinationsMu.Unlock()
		return nil, ErrDataPlaneConfig
	}
	state := &garlicDestinationState{GarlicDestination: destination, hash: hash}
	r.destinations[hash] = state
	r.publishDestinationsLocked()
	r.destinationsMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.destinationsMu.Lock()
			if r.destinations[hash] == state {
				delete(r.destinations, hash)
				r.publishDestinationsLocked()
			}
			r.destinationsMu.Unlock()
			state.retireAndWait()
		})
	}, nil
}

// ReleaseSensitive prevents new receive work, waits for current handlers and
// destination removals, and clears the copied router static private key.
//
// +checklocksexclude:r.destinationsMu
func (r *GarlicReceiver) ReleaseSensitive() {
	if r == nil {
		return
	}
	r.lifecycleMu.Lock()
	r.destinationsMu.Lock()
	if r.released {
		r.destinationsMu.Unlock()
		r.lifecycleMu.Unlock()
		return
	}
	r.released = true
	states := make([]*garlicDestinationState, 0, len(r.destinations))
	for hash, state := range r.destinations {
		states = append(states, state)
		delete(r.destinations, hash)
	}
	r.publishDestinationsLocked()
	r.destinationsMu.Unlock()
	clear(r.staticPublic[:])
	r.staticKey = nil
	r.hasStatic = false
	r.lifecycleMu.Unlock()

	for _, state := range states {
		state.retireAndWait()
	}
}

// BandwidthSnapshot returns one configured local destination's non-sensitive
// pacing state.
func (r *GarlicReceiver) BandwidthSnapshot(destination foundation.Hash) (DestinationBandwidthSnapshot, bool) {
	if r == nil {
		return DestinationBandwidthSnapshot{}, false
	}
	r.destinationsMu.RLock()
	state, ok := r.destinations[destination]
	if !ok || state.Limiter == nil {
		r.destinationsMu.RUnlock()
		return DestinationBandwidthSnapshot{}, ok
	}
	snapshot := state.Limiter.Snapshot()
	r.destinationsMu.RUnlock()
	return snapshot, true
}

// HandleGarlic authenticates ECIES or legacy Garlic and dispatches its cloves.
// A one-time build or DatabaseLookup reply tag is consumed before any
// destination session lookup.
func (r *GarlicReceiver) HandleGarlic(message foundation.I2NPMessage) error {
	return r.HandleGarlicFrom(I2NPSource{}, message)
}

// HandleGarlicFrom preserves the authenticated outer transport predecessor for
// anonymous router Noise-N cloves.
func (r *GarlicReceiver) HandleGarlicFrom(source I2NPSource, message foundation.I2NPMessage) error {
	if r == nil || r.service == nil || r.replyKeys == nil || r.now == nil {
		return ErrDataPlaneConfig
	}
	if message.Header.Type != foundation.I2NPGarlic {
		return ErrGarlicPacket
	}
	outer, err := foundation.I2NPParseGarlic(message.Payload)
	if err != nil {
		return err
	}
	r.lifecycleMu.RLock()
	var unlocked bool
	unlock := func() { // +checklocksignore
		if !unlocked {
			unlocked = true
			r.lifecycleMu.RUnlock() // +checklocksignore
		}
	}
	defer unlock()
	if r.released {
		return ErrDataPlaneConfig
	}
	now := r.now()
	if len(outer.Encrypted) >= 8 {
		var tag [8]byte
		copy(tag[:], outer.Encrypted[:8])
		if key, found := r.replyKeys.ConsumeGarlicReplyKeyMatching(tag, now, func(candidate dataplanegarlic.GarlicReplyKey) bool {
			return matchReplyKeySource(candidate, source)
		}); found {
			defer clear(key.Key[:])
			r.logOneTimeReplyStage(key.Kind, "creator_key_matched", message.Header.ID, 0, nil)
			if len(outer.Encrypted) < 8+16 {
				return dataplanegarlicecies.ErrOneTimeReplyExistingSession
			}
			plainLen := len(outer.Encrypted) - 8 - 16
			if plainLen > foundation.I2NPI2PDMaxPayload {
				return foundation.I2NPErrPayloadTooLarge
			}
			plainLease, plainBuf, ok := acquirePlainLease(plainLen)
			if !ok {
				return foundation.I2NPErrPayloadTooLarge
			}
			reply, unwrapErr := dataplanegarlicecies.OpenOneTimeReplyExistingSession(plainBuf, key.Key, key.Tag, outer.Encrypted)
			unlock()
			if unwrapErr == nil {
				r.logOneTimeReplyStage(key.Kind, "creator_decrypted", message.Header.ID, reply.Header.ID, nil)
				unwrapErr = r.service.dispatchOneTimeReply(source, key, reply, now)
			} else {
				r.logOneTimeReplyStage(key.Kind, "creator_decrypt_failed", message.Header.ID, 0, unwrapErr)
			}

			clear(plainBuf)
			plainLease.Release()
			return unwrapErr
		}
	}
	destinations := r.destinationsForSource(source)
	plainCap := min(len(outer.Encrypted), foundation.I2NPI2PDMaxPayload)
	var tagMatched *garlicDestinationState
	if len(outer.Encrypted) >= 8 && len(outer.Encrypted) <= foundation.I2NPI2PDMaxPayload {
		for _, destination := range destinations {
			if destination.Ratchet == nil {
				continue
			}
			shardIdx, indexed := destination.Ratchet.LookupTaggedShard(outer.Encrypted)
			if !indexed {
				continue
			}
			if !destination.acquire() {
				continue
			}
			plainLease, plainBuf, ok := acquirePlainLease(plainCap)
			if !ok {
				destination.done()
				return foundation.I2NPErrPayloadTooLarge
			}
			// Existing-session and NSR-reply tag hits never produce a New Session Reply
			// and never fall through to NewSession parsing on shardIdx.
			result, matched, receiveErr := destination.Ratchet.TryReceiveTaggedOnShard(shardIdx, plainBuf, outer.Encrypted, now)
			if !matched {
				clear(plainBuf)
				plainLease.Release()
				destination.done()
				continue
			}
			if receiveErr != nil {
				clear(plainBuf)
				plainLease.Release()
				destination.done()
				if result.TagMatched {
					tagMatched = destination
				}
				break
			}
			defer destination.done()
			if result.Candidate != nil {
				defer result.Candidate.Discard()
			}
			if destination.Limiter != nil && !exemptInboundRatchetControl(len(outer.Encrypted), result) && !destination.Limiter.TryAcquire(uint64(len(outer.Encrypted))) {
				clear(plainBuf)
				plainLease.Release()
				return ErrDestinationBandwidth
			}
			unlock()
			receiveErr = r.handleRatchetResult(destination, result, now)
			clear(plainBuf)
			plainLease.Release()
			return receiveErr
		}
	}
	if r.hasStatic && source.InboundOwner == (foundation.Hash{}) && !source.Exploratory && source.garlicDepth == 0 {
		plainLen := len(outer.Encrypted) - 32 - 16
		if plainLen > 0 && plainLen <= foundation.I2NPI2PDMaxPayload {
			plainLease, plainBuf, ok := acquirePlainLease(plainLen)
			if !ok {
				return foundation.I2NPErrPayloadTooLarge
			}
			inner, openErr := dataplanegarlicecies.OpenRouterMessageWithKey(plainBuf, r.staticKey, r.staticPublic[:], outer.Encrypted, now)
			if openErr == nil {
				unlock()
				innerSource := source
				innerSource.garlicDepth = 1
				openErr = r.service.
					handleI2NP(inner, now, false, innerSource)
				clear(plainBuf)
				plainLease.Release()
				return openErr
			}

			clear(plainBuf)
			plainLease.Release()
		}
	}
	for _, destination := range destinations {
		if destination == tagMatched || destination.Ratchet == nil || len(outer.Encrypted) > foundation.I2NPI2PDMaxPayload {
			continue
		}
		if !destination.acquire() {
			continue
		}
		plainLease, plainBuf, ok := acquirePlainLease(plainCap)
		if !ok {
			destination.done()
			return foundation.I2NPErrPayloadTooLarge
		}
		replyLease, replyBuf, ok := acquirePlainLease(maxGarlicNSRReplyLen)
		if !ok {
			plainLease.Release()
			destination.done()
			return foundation.I2NPErrPayloadTooLarge
		}
		result, receiveErr := destination.Ratchet.Receive(plainBuf, replyBuf, outer.Encrypted, now)
		if receiveErr != nil {
			clear(plainBuf)
			clear(replyBuf)
			replyLease.Release()
			plainLease.Release()
			destination.done()
			continue
		}
		defer destination.done()
		if result.Candidate != nil {
			defer result.Candidate.Discard()
		}
		if destination.Limiter != nil && !exemptInboundRatchetControl(len(outer.Encrypted), result) && !destination.Limiter.TryAcquire(uint64(len(outer.Encrypted))) {
			clear(plainBuf)
			if len(result.Reply) > 0 {
				clear(replyBuf[:len(result.Reply)])
			}
			replyLease.Release()
			plainLease.Release()
			return ErrDestinationBandwidth
		}
		unlock()
		receiveErr = r.handleRatchetResult(destination, result, now)
		clear(plainBuf)
		if len(result.Reply) > 0 {
			clear(replyBuf[:len(result.Reply)])
		}
		replyLease.Release()
		plainLease.Release()
		return receiveErr
	}
	for _, destination := range destinations {
		if destination.Sessions == nil || len(outer.Encrypted) > foundation.I2NPI2PDMaxPayload {
			continue
		}
		if !destination.acquire() {
			continue
		}
		plainLease, plainBuf, ok := acquirePlainLease(plainCap)
		if !ok {
			destination.done()
			return foundation.I2NPErrPayloadTooLarge
		}
		payload, _, _, receiveErr := destination.Sessions.Receive(plainBuf, outer.Encrypted, destination.Private, now)
		if receiveErr != nil {
			clear(plainBuf)
			plainLease.Release()
			destination.done()
			continue
		}
		defer destination.done()
		if destination.Limiter != nil && len(outer.Encrypted) > inboundBandwidthControlExemptBytes && !destination.Limiter.TryAcquire(uint64(len(outer.Encrypted))) {
			clear(plainBuf)
			plainLease.Release()
			return ErrDestinationBandwidth
		}
		set, parseErr := dataplanegarlic.ParseCloveSet(payload)
		unlock()
		if parseErr ==
			nil {
			parseErr = r.service.handleDestinationGarlicCloveSetForGen(destination.hash, destination.OwnerGeneration, set, now, false)
		}

		clear(plainBuf)
		plainLease.Release()
		return parseErr
	}
	return ErrGarlicDestination
}

const inboundBandwidthControlExemptBytes = 192

func matchReplyKeySource(key dataplanegarlic.GarlicReplyKey, source I2NPSource) bool {
	if key.Kind == dataplanegarlic.ReplyKeyUnspecified {
		return true
	}
	if source.Direct || source.Transit {
		return false
	}
	return source.InboundOwner == key.Owner
}

// destinationsForSource confines destination Garlic decryption strictly to the
// inbound tunnel's owning destination. Direct peer transport, participating
// OBEP transit, and router exploratory inbound tunnels never attempt local
// destination decryption (preventing direct-router and co-location oracles).
func (r *GarlicReceiver) logOneTimeReplyStage(kind dataplanegarlic.ReplyKeyKind, stage string, garlicID, replyID uint32, err error) {
	if r.logger == nil {
		return
	}
	if kind == dataplanegarlic.ReplyKeyLeaseSetLookup || kind == dataplanegarlic.ReplyKeyRouterInfoLookup {
		if err != nil {
			r.logger.Debug("netdb encrypted lookup reply stage", "stage", stage, "garlic_id", garlicID, "error", err)
			return
		}
		if replyID != 0 {
			r.logger.Debug("netdb encrypted lookup reply stage", "stage", stage, "garlic_id", garlicID, "reply_id", replyID)
			return
		}
		r.logger.Debug("netdb encrypted lookup reply stage", "stage", stage, "garlic_id", garlicID)
		return
	}
	if err != nil {
		r.logger.Warn("tunnel build reply stage", "stage", stage, "garlic_id", garlicID, "error", err)
		return
	}
	if replyID != 0 {
		r.logger.Info("tunnel build reply stage", "stage", stage, "garlic_id", garlicID, "reply_id", replyID)
		return
	}
	r.logger.Info("tunnel build reply stage", "stage", stage, "garlic_id", garlicID)
}

func (r *GarlicReceiver) destinationsForSource(source I2NPSource) []*garlicDestinationState {
	if source.Direct || source.Transit || source.Exploratory || source.garlicDepth > 0 {
		return nil
	}
	snap := r.destSnap.Load()
	if snap == nil {
		return nil
	}
	all := *snap
	if source.InboundOwner == (foundation.Hash{}) {
		return all
	}
	for i, destination := range all {
		if destination.hash == source.InboundOwner {
			return all[i : i+1]
		}
	}
	return nil
}

func exemptInboundRatchetControl(encryptedLen int, result dataplanegarlic.RatchetResult) bool {
	if encryptedLen <= inboundBandwidthControlExemptBytes {
		return true
	}
	return result.ReplyRequested && len(result.Payload) <= 128
}

func (r *GarlicReceiver) handleRatchetResult(destination *garlicDestinationState, result dataplanegarlic.RatchetResult, now uint64) error {
	if len(result.Payload) == 0 && len(result.Reply) == 0 && !result.ReplyRequested {
		return nil
	}
	var cloveStorage [4]dataplanegarlic.Clove
	cloves, err := parseRatchetGarlicClovesTo(cloveStorage[:0], result.Payload)
	if err != nil {
		return err
	}
	if result.Candidate == nil {
		var dispatchErr error
		for _, clove := range cloves {
			dispatchErr = appendError(dispatchErr, r.service.dispatchDestinationCloveInternal(destination.hash, destination.OwnerGeneration, result.Peer, clove.Delivery, clove.Message, now, true))
		}
		if result.ReplyRequested && !result.Terminated {
			dispatchErr = appendError(dispatchErr, sendRatchetResponse(destination, result, now))
		}
		return dispatchErr
	}
	target, targetErr := ratchetReplyTarget(cloves, result.Peer)
	if targetErr != nil {
		return targetErr
	}
	retained, err := destination.Ratchet.RetainNew(result.Candidate, target, now)
	if err != nil {
		return err
	}
	var reservation RatchetReplyReservation
	if !retained {
		if destination.ReserveRatchetReply == nil {
			return ErrGarlicDestination
		}
		reservation, err = destination.ReserveRatchetReply(target)
		if err != nil {
			return err
		}
		defer reservation.Release()
		if err := reservation.Activate(); err != nil {
			return err
		}
		commit, err := destination.Ratchet.CommitNew(result.Candidate, target, now)
		if err != nil {
			return err
		}
		if commit == dataplanegarlic.NewSessionRetained {
			reservation.Release()
			reservation = nil
		}
	}
	result.Peer = target
	remaining := cloves[:0]
	var dispatchErr error
	for _, clove := range cloves {
		if clove.Delivery.Type == dataplanegarlic.DeliveryLocal && clove.Message.Header.Type == foundation.I2NPDatabaseStore {
			dispatchErr = appendError(dispatchErr, r.service.dispatchDestinationCloveInternal(destination.hash, destination.OwnerGeneration, result.Peer, clove.Delivery, clove.Message, now, false))
			continue
		}
		remaining = append(remaining, clove)
	}
	if reservation != nil {
		sendCtx, sendCancel := context.WithTimeout(context.Background(), deliveryForwardSendTimeout)
		err := reservation.Send(sendCtx, result.Reply)
		sendCancel()
		if err != nil {
			return appendError(dispatchErr, err)
		}
		if r.metrics != nil {
			r.metrics.IncGarlicECIESNewSessionSent()
		}
	}
	for _, clove := range remaining {
		dispatchErr = appendError(dispatchErr, r.service.dispatchDestinationCloveInternal(destination.hash, destination.OwnerGeneration, result.Peer, clove.Delivery, clove.Message, now, false))
	}
	return dispatchErr
}

func sendRatchetResponse(destination *garlicDestinationState, result dataplanegarlic.RatchetResult, now uint64) error {
	if destination.ReserveRatchetReply == nil || result.Peer == (foundation.Hash{}) {
		return ErrGarlicDestination
	}
	reservation, err := destination.ReserveRatchetReply(result.Peer)
	if err != nil {
		return err
	}
	defer reservation.Release()
	// At most one ACK per packet and one NextKey per direction.
	var plain [7 + 2*38]byte
	replyLease, replyBuf, ok := acquirePlainLease(256)
	if !ok {
		return foundation.I2NPErrPayloadTooLarge
	}
	defer func() {
		clear(replyBuf)
		replyLease.Release()
	}()
	packet, err := destination.Ratchet.EncryptExistingWithScratch(replyBuf, plain[:], result.Peer, nil, dataplanegarlic.RatchetOptions{ACKs: result.ACKRequests}, now)
	if err != nil {
		return err
	}
	sendCtx, sendCancel := context.WithTimeout(context.Background(), deliveryForwardSendTimeout)
	defer sendCancel()
	return reservation.SendEstablished(sendCtx, packet)
}

func parseRatchetGarlicCloves(payload []byte) ([]dataplanegarlic.Clove, error) {
	return parseRatchetGarlicClovesTo(nil, payload)
}

func parseRatchetGarlicClovesTo(dst []dataplanegarlic.Clove, payload []byte) ([]dataplanegarlic.Clove, error) {
	cloves := dst[:0]
	for len(payload) != 0 {
		if len(payload) < 3 {
			return nil, ErrGarlicPacket
		}
		kind, size := payload[0], int(binary.BigEndian.Uint16(payload[1:3]))
		payload = payload[3:]
		if size > len(payload) {
			return nil, ErrGarlicPacket
		}
		if kind == 11 {
			clove, err := parseRatchetGarlicClove(payload[:size])
			if err != nil {
				return nil, err
			}
			cloves = append(cloves, clove)
		}
		payload = payload[size:]
	}
	if len(cloves) == 0 {
		return nil, nil
	}
	return cloves, nil
}

func parseRatchetGarlicClove(body []byte) (dataplanegarlic.Clove, error) {
	delivery, used, err := dataplanegarlic.ParseDelivery(body)
	if err != nil || len(body)-used < 9 {
		return dataplanegarlic.Clove{}, ErrGarlicPacket
	}
	header := body[used : used+9]
	expiration := uint64(binary.BigEndian.Uint32(header[5:9])) * 1000
	message := foundation.I2NPMessage{
		Header: foundation.I2NPHeader{
			Type:       foundation.I2NPMessageType(header[0]),
			ID:         binary.BigEndian.Uint32(header[1:5]),
			Expiration: expiration,
		},
		Payload: body[used+9:],
	}
	return dataplanegarlic.Clove{Delivery: delivery, Message: message, Expiration: expiration}, nil
}

// HandleDestinationData is the concrete Service destination sink. It accepts
// only Data cloves addressed to a configured local Destination and forwards the
// protocol, ports, and borrowed payload to its DestinationManager.
func marshalDestinationDataTo(dst []byte, delivery dataplanestreamingtunnel.Delivery) ([]byte, error) {
	if len(delivery.Payload) > int(^uint16(0)) {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	dataLen := 4 + destinationDataHeaderLen + len(delivery.Payload)
	if len(dst) < dataLen {
		return nil, foundation.I2NPErrPayloadTooLarge
	}
	dst = dst[:dataLen]
	gzip := dst[4:]
	copy(gzip[:11], []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0x01})
	binary.BigEndian.PutUint16(gzip[4:6], delivery.FromPort)
	binary.BigEndian.PutUint16(gzip[6:8], delivery.ToPort)
	gzip[9] = delivery.Protocol
	binary.LittleEndian.PutUint16(gzip[11:13], uint16(len(delivery.Payload)))
	binary.LittleEndian.PutUint16(gzip[13:15], ^uint16(len(delivery.Payload)))
	copy(gzip[15:], delivery.Payload)
	binary.LittleEndian.PutUint32(gzip[15+len(delivery.Payload):], crc32.ChecksumIEEE(delivery.Payload))
	binary.LittleEndian.PutUint32(gzip[19+len(delivery.Payload):], uint32(len(delivery.Payload)))
	binary.BigEndian.PutUint32(dst[:4], uint32(len(gzip)))
	return dst, nil
}

func parseDestinationData(payload []byte) (protocol uint8, fromPort, toPort uint16, decoded []byte, lease *pool.Lease, err error) {
	data, err := foundation.I2NPParseData(payload)
	if err != nil {
		return 0, 0, 0, nil, nil, err
	}
	gzip := data.Data
	if len(gzip) < 18 || gzip[0] != 0x1f || gzip[1] != 0x8b || gzip[2] != 8 || gzip[3] != 0 {
		return 0, 0, 0, nil, nil, ErrGarlicPacket
	}
	size := int(binary.LittleEndian.Uint32(gzip[len(gzip)-4:]))
	if size > foundation.I2NPI2PDMaxPayload {
		return 0, 0, 0, nil, nil, foundation.I2NPErrPayloadTooLarge
	}
	expectedCRC := binary.LittleEndian.Uint32(gzip[len(gzip)-8 : len(gzip)-4])
	deflate := gzip[10 : len(gzip)-8]
	if size <= int(^uint16(0)) && len(deflate) == 5+size && deflate[0] == 0x01 &&
		int(binary.LittleEndian.Uint16(deflate[1:3])) == size &&
		binary.LittleEndian.Uint16(deflate[3:5]) == ^uint16(size) {
		decoded = deflate[5 : 5+size]
		if crc32.ChecksumIEEE(decoded) != expectedCRC {
			return 0, 0, 0, nil, nil, ErrGarlicPacket
		}
		return gzip[9], binary.BigEndian.Uint16(gzip[4:6]), binary.BigEndian.Uint16(gzip[6:8]), decoded, nil, nil
	}
	// Allocate a fresh flate reader on the rare compressed fallback path so
	// flate's 32 KiB sliding-window history cannot leak across destinations.
	inflater := flate.NewReader(bytes.NewReader(deflate))
	if size > 0 {
		var ok bool
		lease, decoded, ok = acquirePlainLease(size)
		if !ok {
			_ = inflater.Close()
			return 0, 0, 0, nil, nil, foundation.I2NPErrPayloadTooLarge
		}
		if _, err = io.ReadFull(inflater, decoded); err != nil {
			_ = inflater.Close()
			clear(decoded)
			lease.Release()
			return 0, 0, 0, nil, nil, ErrGarlicPacket
		}
	}
	var extra [1]byte
	if n, readErr := inflater.Read(extra[:]); n != 0 || readErr != io.EOF {
		_ = inflater.Close()
		clear(decoded)
		lease.Release()
		return 0, 0, 0, nil, nil, ErrGarlicPacket
	}
	if err = inflater.Close(); err != nil || crc32.ChecksumIEEE(decoded) != expectedCRC {
		clear(decoded)
		lease.Release()
		return 0, 0, 0, nil, nil, ErrGarlicPacket
	}
	return gzip[9], binary.BigEndian.Uint16(gzip[4:6]), binary.BigEndian.Uint16(gzip[6:8]), decoded, lease, nil
}

func (r *GarlicReceiver) HandleDestinationData(from, to foundation.Hash, message foundation.I2NPMessage, destinations *DestinationManager) error {
	if r == nil || destinations == nil || message.Header.Type != foundation.I2NPData {
		return ErrGarlicPacket
	}
	r.destinationsMu.RLock()
	_, registered := r.destinations[to]
	r.destinationsMu.RUnlock()
	if !registered {
		return ErrGarlicDestination
	}
	protocol, fromPort, toPort, payload, lease, err := parseDestinationData(message.Payload)
	if err != nil {
		return err
	}
	if lease != nil {
		defer func() {
			clear(payload)
			lease.Release()
		}()
	}
	if protocol == dataplanestreamingtunnel.ProtocolStreaming {
		packet, parseErr := dataplanestreaming.ParseWithLimit(payload, dataplanestreaming.MaxExtendedPacketSize)
		if parseErr != nil {
			return parseErr
		}
		if packet.Flags&dataplanestreamingtunnel.FlagFromIncluded != 0 {
			options := packet.Options
			if packet.Flags&dataplanestreamingtunnel.FlagDelayRequested != 0 {
				if len(options) < 2 {
					return dataplanestreamingtunnel.ErrTunnelPacket
				}
				options = options[2:]
			}
			identity, _, identityErr := foundation.ParseIdentity(options)
			if identityErr != nil {
				return identityErr
			}
			claimed := identity.Hash()
			if from != (foundation.Hash{}) && claimed != from {
				return dataplanestreamingtunnel.ErrTunnelDestination
			}
			from = claimed
		}
	}
	requiresBoundSource := protocol == dataplanestreamingtunnel.ProtocolStreaming ||
		protocol == dataplanestreamingtunnel.ProtocolDirectControl ||
		protocol == dataplanedatagram.ProtocolSessionDatagram
	if from == (foundation.Hash{}) && requiresBoundSource {
		return ErrGarlicDestination
	}
	return destinations.HandleStreaming(context.Background(), dataplanestreamingtunnel.Delivery{
		From: from, To: to, Protocol: protocol, FromPort: fromPort, ToPort: toPort, Payload: payload,
	})
}

func ratchetReplyTarget(cloves []dataplanegarlic.Clove, observed foundation.Hash) (foundation.Hash, error) {
	for _, clove := range cloves {
		if clove.Delivery.Type != dataplanegarlic.DeliveryLocal || clove.Message.Header.Type != foundation.I2NPDatabaseStore {
			continue
		}
		store, err := foundation.I2NPParseDatabaseStore(clove.Message.Payload)
		if err != nil || store.Type != foundation.I2NPStoreLeaseSet2 {
			continue
		}
		set, err := foundation.NetworkDatabaseParseLeaseSet2(store.Data)
		if err != nil || set.Hash() != store.Key {
			continue
		}
		matched := false
		keys := set.Keys()
		for {
			key, ok, keyErr := keys.Next()
			if keyErr != nil || !ok {
				break
			}
			if key.Type != foundation.CryptoX25519 && key.Type != foundation.CryptoMLKEM768X25519 && key.Type != foundation.CryptoMLKEM1024X25519 {
				continue
			}
			if foundation.Sum(key.Data) == observed {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		valid, verifyErr := set.Verify()
		if verifyErr != nil || !valid {
			continue
		}
		return store.Key, nil
	}
	return foundation.Hash{}, ErrGarlicPacket
}

func saturatingAdd(value, increment uint64) uint64 {
	if ^uint64(0)-value < increment {
		return ^uint64(0)
	}
	return value + increment
}
