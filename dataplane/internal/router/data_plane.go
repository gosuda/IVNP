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

	"gosuda.org/ivnp/cryptography"
	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanegarlicecies "gosuda.org/ivnp/dataplane/internal/garlic/ecies"
	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	"gosuda.org/ivnp/foundation"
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
)

// GarlicDestination identifies one local Garlic endpoint. ECIES state is
// destination-scoped; legacy session state is optional remote compatibility.
type GarlicDestination struct {
	Private             cryptography.ElGamalPrivateKey
	Sessions            *dataplanegarlic.SessionManager
	Ratchet             *dataplanegarlic.RatchetManager
	ReserveRatchetReply func(foundation.Hash) (RatchetReplyReservation, error)
	Limiter             *DestinationBandwidthLimiter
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
// Lock hierarchy: lifecycleMu -> destinationsMu -> garlicDestinationState.inFlightMu.
type GarlicReceiver struct {
	service *Service
	// +checklocks:destinationsMu
	destinations map[foundation.Hash]*garlicDestinationState
	lifecycleMu  sync.RWMutex
	// +checklocks:lifecycleMu
	released       bool
	destinationsMu sync.RWMutex
	replyKeys      *dataplanegarlic.ReplyKeyRegistry
	now            func() uint64
	metrics        *observability.Registry
	logger         *slog.Logger
	// +checklocks:lifecycleMu
	staticKey *ecdh.PrivateKey
	// +checklocks:lifecycleMu
	staticPublic [32]byte
	// +checklocks:lifecycleMu
	hasStatic bool
	// +checklocks:lifecycleMu
	replyScratch *sync.Pool
}

func (r *GarlicReceiver) MatchesService(service *Service) bool {
	return r.service == service
}

// getReplyScratch borrows a reply-decrypt buffer plus the pool it came from.
// The caller holds the lifecycle read lock, so the field read is synchronized;
// returning the captured pointer lets Put run after unlocking without racing
// ReleaseSensitive replacing the field.
//
// +checklocksread:r.lifecycleMu
func (r *GarlicReceiver) getReplyScratch() (*[foundation.I2NPI2PDMaxPayload]byte, *sync.Pool) {
	pool := r.replyScratch
	if v, ok := pool.Get().(*[foundation.I2NPI2PDMaxPayload]byte); ok {
		return v, pool
	}
	return new([foundation.I2NPI2PDMaxPayload]byte), pool
}

type garlicReceiveScratch struct {
	plaintext [foundation.I2NPI2PDMaxPayload]byte
	reply     [foundation.I2NPI2PDMaxPayload]byte
}

type garlicDestinationState struct {
	GarlicDestination
	hash       foundation.Hash
	scratch    sync.Pool
	inFlightMu sync.Mutex
	// +checklocks:inFlightMu
	inFlight int
	// +checklocks:inFlightMu
	retired bool
	// drained is created when retirement must wait and closed once the last
	// in-flight user drops out. A channel (not sync.Cond) keeps the wait
	// durable under testing/synctest.
	//
	// +checklocks:inFlightMu
	drained   chan struct{}
	clearOnce sync.Once
}

// getScratch borrows a receive-decrypt buffer pair from the pool, allocating
// one lazily on a cold pool so idle destinations hold no scratch memory.
func (s *garlicDestinationState) getScratch() *garlicReceiveScratch {
	if v, ok := s.scratch.Get().(*garlicReceiveScratch); ok {
		return v
	}
	return new(garlicReceiveScratch)
}

func (s *garlicDestinationState) acquire() bool {
	s.inFlightMu.Lock()
	if s.retired {
		s.inFlightMu.Unlock()
		return false
	}
	s.inFlight++
	s.inFlightMu.Unlock()
	return true
}

func (s *garlicDestinationState) done() {
	s.inFlightMu.Lock()
	s.inFlight--
	if s.inFlight == 0 && s.drained != nil {
		close(s.drained)
	}
	s.inFlightMu.Unlock()
}

func (s *garlicDestinationState) retireAndWait() {
	s.inFlightMu.Lock()
	s.retired = true
	if s.inFlight != 0 && s.drained == nil {
		s.drained = make(chan struct{})
	}
	drained := s.drained
	s.inFlightMu.Unlock()
	if drained != nil {
		<-drained
	}
	s.clearOnce.Do(func() {
		// Buffers must be wiped before pooling because a GC may discard them.
		s.scratch = sync.Pool{}
	})
}

func releaseGarlicSnapshot(destinations []*garlicDestinationState) {
	for _, destination := range destinations {
		destination.done()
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
		replyScratch: new(sync.Pool),
	}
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
	r.destinationsMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.destinationsMu.Lock()
			if r.destinations[hash] == state {
				delete(r.destinations, hash)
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
	r.destinationsMu.Unlock()
	clear(r.staticPublic[:])
	r.staticKey = nil
	// Every acquire path below clears its reply buffer before returning it to
	// the pool, even on error, so dropping the pool here is safe; handlers
	// capture the pool pointer under the read lock, so replacing the field
	// cannot race their Put, and the GC reclaims the retired pool.
	r.replyScratch = nil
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
	r.destinationsMu.RLock()
	var destinationStorage [maxGarlicDestinations]*garlicDestinationState
	destinations := destinationStorage[:0]
	for _, destination := range r.destinations {
		if destination.acquire() {
			destinations = append(destinations, destination)
		}
	}
	r.destinationsMu.RUnlock()
	defer releaseGarlicSnapshot(destinations)
	now := r.now()
	if len(outer.Encrypted) >= 8 {
		var tag [8]byte
		copy(tag[:], outer.Encrypted[:8])
		if key, found := r.replyKeys.ConsumeGarlicReplyKey(tag, now); found {
			if r.logger != nil {
				r.logger.Info("tunnel build reply stage", "stage", "creator_key_matched", "garlic_id", message.Header.ID)
			}
			if len(outer.Encrypted) < 8+16 {
				return dataplanegarlicecies.ErrOneTimeReplyExistingSession
			}
			plainLen := len(outer.Encrypted) - 8 - 16
			if plainLen > foundation.I2NPI2PDMaxPayload {
				return foundation.I2NPErrPayloadTooLarge
			}
			scratch, scratchPool := r.getReplyScratch()
			reply, unwrapErr := dataplanegarlicecies.OpenOneTimeReplyExistingSession(scratch[:plainLen], key.Key, key.Tag, outer.Encrypted)
			unlock()
			if unwrapErr == nil {
				if r.logger != nil {
					r.logger.Info("tunnel build reply stage", "stage", "creator_decrypted", "garlic_id", message.Header.ID, "reply_id", reply.Header.ID)
				}
				unwrapErr = r.service.
					dispatchClove(foundation.
						Hash{}, dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, reply, now, false)
			} else if r.logger != nil {
				r.logger.Warn("tunnel build reply stage", "stage", "creator_decrypt_failed", "garlic_id", message.Header.ID, "error", unwrapErr)
			}

			clear(scratch[:plainLen])
			scratchPool.Put(scratch)
			return unwrapErr
		}
	}
	plainCap := min(len(outer.Encrypted), foundation.I2NPI2PDMaxPayload)
	var tagMatched *garlicDestinationState
	if len(outer.Encrypted) >= 8 && len(outer.Encrypted) <= foundation.I2NPI2PDMaxPayload {
		for _, destination := range destinations {
			if destination.Ratchet == nil || !destination.Ratchet.HasTag(outer.Encrypted) {
				continue
			}
			tagMatched = destination
			scratch := destination.getScratch()
			result, receiveErr := destination.Ratchet.Receive(scratch.plaintext[:plainCap], scratch.reply[:], outer.Encrypted, now)
			if receiveErr != nil {
				clear(scratch.plaintext[:plainCap])
				clear(scratch.reply[:])
				destination.scratch.Put(scratch)
				break
			}
			if result.Candidate != nil {
				defer result.Candidate.Discard()
			}
			if destination.Limiter != nil && !exemptInboundRatchetControl(len(outer.Encrypted), result) && !destination.Limiter.TryAcquire(uint64(len(outer.Encrypted))) {
				clear(scratch.plaintext[:plainCap])
				if len(result.Reply) > 0 {
					clear(scratch.reply[:len(result.Reply)])
				}
				destination.scratch.Put(scratch)
				return ErrDestinationBandwidth
			}
			unlock()
			receiveErr = r.handleRatchetResult(destination, result, now)
			clear(scratch.plaintext[:plainCap])
			if len(result.Reply) > 0 {
				clear(scratch.reply[:len(result.Reply)])
			}
			destination.scratch.Put(scratch)
			return receiveErr
		}
	}
	if r.hasStatic {
		plainLen := len(outer.Encrypted) - 32 - 16
		if plainLen > 0 && plainLen <= foundation.I2NPI2PDMaxPayload {
			scratch, scratchPool := r.getReplyScratch()
			inner, openErr := dataplanegarlicecies.OpenRouterMessageWithKey(scratch[:plainLen], r.staticKey, r.staticPublic[:], outer.Encrypted, now)
			if openErr == nil {
				unlock()
				openErr = r.service.
					handleI2NP(inner, now, false, source)
				clear(scratch[:plainLen])
				scratchPool.Put(scratch)
				return openErr
			}

			clear(scratch[:plainLen])
			scratchPool.Put(scratch)
		}
	}
	for _, destination := range destinations {
		if destination == tagMatched || destination.Ratchet == nil || len(outer.Encrypted) > foundation.I2NPI2PDMaxPayload {
			continue
		}
		scratch := destination.getScratch()
		result, receiveErr := destination.Ratchet.Receive(scratch.plaintext[:plainCap], scratch.reply[:], outer.Encrypted, now)
		if receiveErr != nil {
			clear(scratch.plaintext[:plainCap])
			clear(scratch.reply[:])
			destination.scratch.Put(scratch)
			continue
		}
		if result.Candidate != nil {
			defer result.Candidate.Discard()
		}
		if destination.Limiter != nil && !exemptInboundRatchetControl(len(outer.Encrypted), result) && !destination.Limiter.TryAcquire(uint64(len(outer.Encrypted))) {
			clear(scratch.plaintext[:plainCap])
			if len(result.Reply) > 0 {
				clear(scratch.reply[:len(result.Reply)])
			}
			destination.scratch.Put(scratch)
			return ErrDestinationBandwidth
		}
		unlock()
		receiveErr = r.handleRatchetResult(destination, result, now)
		clear(scratch.plaintext[:plainCap])
		if len(result.Reply) > 0 {
			clear(scratch.reply[:len(result.Reply)])
		}
		destination.scratch.Put(scratch)
		return receiveErr
	}
	for _, destination := range destinations {
		if destination.Sessions == nil || len(outer.Encrypted) > foundation.I2NPI2PDMaxPayload {
			continue
		}
		scratch := destination.getScratch()
		payload, _, _, receiveErr := destination.Sessions.Receive(scratch.plaintext[:plainCap], outer.Encrypted, destination.Private, now)
		if receiveErr != nil {
			clear(scratch.plaintext[:plainCap])
			destination.scratch.Put(scratch)
			continue
		}
		if destination.Limiter != nil && len(outer.Encrypted) > inboundBandwidthControlExemptBytes && !destination.Limiter.TryAcquire(uint64(len(outer.Encrypted))) {
			clear(scratch.plaintext[:plainCap])
			destination.scratch.Put(scratch)
			return ErrDestinationBandwidth
		}
		set, parseErr := dataplanegarlic.ParseCloveSet(payload)
		unlock()
		if parseErr ==
			nil {
			parseErr = r.service.handleDestinationGarlicCloveSet(destination.hash, set, now, false)
		}

		clear(scratch.plaintext[:plainCap])
		destination.scratch.Put(scratch)
		return parseErr
	}
	return ErrGarlicDestination
}

const inboundBandwidthControlExemptBytes = 192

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
			dispatchErr = appendError(dispatchErr, r.service.dispatchAuthenticatedDestinationClove(destination.hash, result.Peer, clove.Delivery, clove.Message, now))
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
			dispatchErr = appendError(dispatchErr, r.service.dispatchDestinationClove(destination.hash, foundation.Hash{}, clove.Delivery, clove.Message, now))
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
		dispatchErr = appendError(dispatchErr, r.service.dispatchDestinationClove(destination.hash, result.Peer, clove.Delivery, clove.Message, now))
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
	var replyBuf [256]byte
	defer clear(replyBuf[:])
	packet, err := destination.Ratchet.EncryptExistingWithScratch(replyBuf[:], plain[:], result.Peer, nil, dataplanegarlic.RatchetOptions{ACKs: result.ACKRequests}, now)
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

type pooledFlateReader struct {
	source bytes.Reader
	reader io.ReadCloser
}

var destinationDataFlatePool = sync.Pool{
	New: func() any {
		entry := new(pooledFlateReader)
		entry.reader = flate.NewReader(&entry.source)
		return entry
	},
}

func parseDestinationData(payload []byte) (protocol uint8, fromPort, toPort uint16, decoded []byte, err error) {
	data, err := foundation.I2NPParseData(payload)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	gzip := data.Data
	if len(gzip) < 18 || gzip[0] != 0x1f || gzip[1] != 0x8b || gzip[2] != 8 || gzip[3] != 0 {
		return 0, 0, 0, nil, ErrGarlicPacket
	}
	size := int(binary.LittleEndian.Uint32(gzip[len(gzip)-4:]))
	if size > foundation.I2NPI2PDMaxPayload {
		return 0, 0, 0, nil, foundation.I2NPErrPayloadTooLarge
	}
	expectedCRC := binary.LittleEndian.Uint32(gzip[len(gzip)-8 : len(gzip)-4])
	deflate := gzip[10 : len(gzip)-8]
	if size <= int(^uint16(0)) && len(deflate) == 5+size && deflate[0] == 0x01 &&
		int(binary.LittleEndian.Uint16(deflate[1:3])) == size &&
		binary.LittleEndian.Uint16(deflate[3:5]) == ^uint16(size) {
		decoded = deflate[5 : 5+size]
		if crc32.ChecksumIEEE(decoded) != expectedCRC {
			return 0, 0, 0, nil, ErrGarlicPacket
		}
		return gzip[9], binary.BigEndian.Uint16(gzip[4:6]), binary.BigEndian.Uint16(gzip[6:8]), decoded, nil
	}
	pooled := destinationDataFlatePool.Get().(*pooledFlateReader)
	defer func() {
		pooled.source.Reset(nil)
		destinationDataFlatePool.Put(pooled)
	}()
	pooled.source.Reset(deflate)
	if resetErr := pooled.reader.(flate.Resetter).Reset(&pooled.source, nil); resetErr != nil {
		return 0, 0, 0, nil, ErrGarlicPacket
	}
	inflater := pooled.reader
	decoded = make([]byte, size)
	if _, err = io.ReadFull(inflater, decoded); err != nil {
		_ = inflater.Close()
		return 0, 0, 0, nil, ErrGarlicPacket
	}
	var extra [1]byte
	if n, readErr := inflater.Read(extra[:]); n != 0 || readErr != io.EOF {
		_ = inflater.Close()
		return 0, 0, 0, nil, ErrGarlicPacket
	}
	if err = inflater.Close(); err != nil || crc32.ChecksumIEEE(decoded) != expectedCRC {
		return 0, 0, 0, nil, ErrGarlicPacket
	}
	return gzip[9], binary.BigEndian.Uint16(gzip[4:6]), binary.BigEndian.Uint16(gzip[6:8]), decoded, nil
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
	protocol, fromPort, toPort, payload, err := parseDestinationData(message.Payload)
	if err != nil {
		return err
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
	if from == (foundation.Hash{}) && protocol == dataplanestreamingtunnel.ProtocolStreaming {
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
		valid, verifyErr := set.Verify()
		if verifyErr != nil || !valid {
			continue
		}
		keys := set.Keys()
		for {
			key, ok, keyErr := keys.Next()
			if keyErr != nil {
				break
			}
			if !ok {
				return foundation.Hash{}, ErrGarlicPacket
			}
			ratchetReplyTargetRejected := (key.Type == foundation.CryptoX25519 || key.Type == foundation.CryptoMLKEM768X25519 || key.Type == foundation.CryptoMLKEM1024X25519)
			if ratchetReplyTargetRejected {
				ratchetReplyTargetRejected = foundation.Sum(key.Data) == observed
			}
			if ratchetReplyTargetRejected {
				return store.Key, nil
			}
		}
	}
	return foundation.Hash{}, ErrGarlicPacket
}

func saturatingAdd(value, increment uint64) uint64 {
	if ^uint64(0)-value < increment {
		return ^uint64(0)
	}
	return value + increment
}
