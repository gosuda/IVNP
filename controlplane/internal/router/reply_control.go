package router

import (
	"context"
	"errors"
	"sync"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

type ratchetReplyGate struct {
	done             chan struct{}
	barrier          *dataplane.RouterRatchetReplyBarrier
	err              error
	completed        bool
	policyGeneration uint64
	reservation      *ratchetReplyReservation
}

// A reservation pins reply admission before the receiver commits a session.
// Release rolls back an unsent reservation; Send transfers ownership to a worker.
//
// Lock order: mu -> sender.remoteMu.
type ratchetReplyReservation struct {
	mu     sync.Mutex
	sender *StreamingTunnelSender
	target foundation.Hash
	gate   *ratchetReplyGate
	// +checklocks:mu
	previous *ratchetReplyGate
	// +checklocks:mu
	transferred bool
	// +checklocks:mu
	activated bool
	// +checklocks:mu
	established bool
	// +checklocks:mu
	released bool
}

func (s *StreamingTunnelSender) ReserveRatchetReply(target foundation.Hash) (dataplane.RouterRatchetReplyReservation, error) {
	if s == nil || target == (foundation.Hash{}) {
		return nil, dataplane.RouterErrGarlicDestination
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released || s.preparationCtx.Err() != nil {
		return nil, dataplane.RouterErrDataPlaneConfig
	}
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	previous := s.replyGates[target]
	if previous != nil && !previous.completed {
		return nil, dataplane.RouterErrRoutePreparationBusy
	}
	if previous == nil && len(s.replyGates) >= s.replyGateCapacity {
		for peer, failed := range s.replyGates {
			if !failed.completed {
				continue
			}
			s.execution.RetireRatchetPeer(peer)
			s.execution.ClearRatchetReplyBarrier(peer, failed.barrier)
			delete(s.replyGates, peer)
			break
		}
		if len(s.replyGates) >= s.replyGateCapacity {
			return nil, dataplane.RouterErrRoutePreparationBusy
		}
	}
	select {
	case s.replySlots <- struct{}{}:
	default:
		return nil, dataplane.RouterErrRoutePreparationBusy
	}
	gate := &ratchetReplyGate{
		done:             make(chan struct{}),
		barrier:          dataplane.RouterNewRatchetReplyBarrier(),
		policyGeneration: s.policyGeneration,
	}
	s.replyGates[target] = gate
	s.execution.SetRatchetReplyBarrier(target, gate.barrier)
	s.replies.Add(1)
	reservation := &ratchetReplyReservation{sender: s, target: target, gate: gate, previous: previous}
	gate.reservation = reservation
	return reservation, nil
}

func (r *ratchetReplyReservation) Activate() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released || r.transferred {
		return dataplane.RouterErrDataPlaneConfig
	}
	if err := r.sender.preparationCtx.Err(); err != nil {
		return err
	}
	r.activated = true
	return nil
}

func (r *ratchetReplyReservation) Release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.releaseLocked()
}

func (r *ratchetReplyReservation) releaseUnactivated() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.activated {
		r.releaseLocked()
	}
}

// +checklocks:r.mu
// +checklocksexclude:r.sender.remoteMu
func (r *ratchetReplyReservation) releaseLocked() {
	if r.released || r.transferred {
		return
	}
	r.released = true
	r.restorePreviousGate()
	<-r.sender.replySlots
	r.sender.replies.Done()
}

// +checklocks:r.mu
// +checklocksexclude:r.sender.remoteMu
func (r *ratchetReplyReservation) restorePreviousGate() {
	s := r.sender
	s.remoteMu.Lock()
	var prevBarrier *dataplane.RouterRatchetReplyBarrier
	var prevErr error
	if r.previous != nil {
		s.replyGates[r.target] = r.previous
		r.gate.err = r.previous.err
		prevBarrier = r.previous.barrier
		prevErr = r.previous.err
	} else {
		delete(s.replyGates, r.target)
	}
	r.gate.completed = true
	r.gate.reservation = nil
	close(r.gate.done)
	s.remoteMu.Unlock()
	if prevBarrier != nil {
		s.execution.SetRatchetReplyBarrier(r.target, prevBarrier)
	} else {
		s.execution.ClearRatchetReplyBarrier(r.target, r.gate.barrier)
	}
	r.gate.barrier.Complete(prevErr)
}

func (r *ratchetReplyReservation) Send(ctx context.Context, packet []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released || r.transferred || !r.activated {
		return dataplane.RouterErrDataPlaneConfig
	}
	return r.sendLocked(ctx, packet)
}

func (r *ratchetReplyReservation) SendEstablished(ctx context.Context, packet []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released || r.transferred || r.activated {
		return dataplane.RouterErrDataPlaneConfig
	}
	r.established = true
	r.restorePreviousGate()
	return r.sendLocked(ctx, packet)
}

// +checklocks:r.mu
// +checklocksexclude:r.sender.remoteMu
func (r *ratchetReplyReservation) sendLocked(ctx context.Context, packet []byte) error {
	r.transferred = true
	var err error
	switch {
	case len(packet) == 0:
		err = dataplane.RouterErrGarlicPacket
	case len(packet) > foundation.I2NPI2PDMaxPayload-4:
		err = foundation.I2NPErrPayloadTooLarge
	case ctx.Err() != nil:
		err = ctx.Err()
	case r.sender.preparationCtx.Err() != nil:
		err = r.sender.preparationCtx.Err()
	}
	if err != nil {
		r.complete(err)
		return err
	}
	owned := append([]byte(nil), packet...)
	go r.sendOwned(owned)
	return nil
}

func (r *ratchetReplyReservation) sendOwned(packet []byte) {
	s := r.sender
	ctx, cancel := context.WithTimeout(s.preparationCtx, s.preparationTimeout)
	var err error
	var receipt dataplane.RouterPreparedRouteReceipt
	for {
		if err = ctx.Err(); err != nil {
			break
		}
		receipt, _ = s.execution.RouteReceipt(r.target)
		err = r.sendPrepared(ctx, packet, receipt)
		if !errors.Is(err, dataplane.RouterErrPreparedRouteMissing) {
			break
		}
		if s.awaitControl != nil {
			if err = s.awaitControl(ctx); err != nil {
				break
			}
		}
		if err = s.prepare(ctx, r.target); err != nil && !errors.Is(err, dataplane.RouterErrRouteGeneration) {
			break
		}
	}
	// Publication renewal may install a replacement while a send blocks; only
	// the pinned installation this send actually used may be retired for it.
	err = s.retireFailedRoute(receipt, err)
	if err != nil && s.logger != nil {
		s.logger.Debug("ratchet reply delivery failed", "error", err)
	}
	cancel()
	clear(packet)
	r.complete(err)
}

// +checklocksexclude:r.sender.replyPolicyMu
// +checklocksexclude:r.sender.remoteMu
func (r *ratchetReplyReservation) sendPrepared(ctx context.Context, packet []byte, receipt dataplane.RouterPreparedRouteReceipt) error {
	s := r.sender
	// Authorization changes wait for admitted replies, but publication renewal
	// remains independent of the handoff and may replace an unsent route.
	s.replyPolicyMu.RLock()
	defer s.replyPolicyMu.RUnlock()
	s.remoteMu.RLock()
	current := s.policyGeneration
	s.remoteMu.RUnlock()
	if current != r.gate.policyGeneration {
		return dataplane.RouterErrRouteGeneration
	}
	return s.execution.SendRatchetReplyOnRoute(ctx, r.target, packet, receipt)
}

// +checklocksexclude:r.sender.remoteMu
func (r *ratchetReplyReservation) complete(err error) {
	s := r.sender
	s.remoteMu.Lock()
	completedNow := false
	if !r.gate.completed {
		r.gate.err = err
		r.gate.completed = true
		r.gate.reservation = nil
		if err == nil {
			delete(s.replyGates, r.target)
		}
		close(r.gate.done)
		completedNow = true
	}
	s.remoteMu.Unlock()
	if completedNow {
		if err == nil {
			s.execution.ClearRatchetReplyBarrier(r.target, r.gate.barrier)
		}
		r.gate.barrier.Complete(err)
	}
	<-s.replySlots
	s.replies.Done()
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) waitForRatchetReply(ctx context.Context, target foundation.Hash) error {
	for {
		s.remoteMu.Lock()
		gate := s.replyGates[target]
		if gate == nil {
			s.remoteMu.Unlock()
			return nil
		}
		if gate.completed {
			err := gate.err
			s.remoteMu.Unlock()
			return err
		}
		if s.waiters >= s.waiterCapacity {
			s.remoteMu.Unlock()
			return dataplane.RouterErrRoutePreparationBusy
		}
		s.waiters++
		s.remoteMu.Unlock()
		var err error
		select {
		case <-gate.done:
			err = gate.err
		case <-ctx.Done():
			err = ctx.Err()
		case <-s.preparationCtx.Done():
			err = s.preparationCtx.Err()
		}
		s.remoteMu.Lock()
		s.waiters--
		s.remoteMu.Unlock()
		if err != nil {
			return err
		}
	}
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) releaseReplyReservations() {
	s.remoteMu.Lock()
	reservations := make([]*ratchetReplyReservation, 0, len(s.replyGates))
	for _, gate := range s.replyGates {
		if gate.reservation != nil {
			reservations = append(reservations, gate.reservation)
		}
	}
	s.remoteMu.Unlock()
	for _, reservation := range reservations {
		reservation.releaseUnactivated()
	}
}
