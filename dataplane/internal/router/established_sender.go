package router

import (
	"context"
	"errors"
	"fmt"

	"gosuda.org/ivnp/foundation"
)

type EstablishedSessionRegistry interface {
	HasSession(foundation.Hash) bool
	Send(context.Context, foundation.Hash, foundation.I2NPMessage) error
}

type sessionReceiveTracker interface {
	LastReceivedNano(foundation.Hash) int64
}

// EstablishedSender borrows manager-owned registries, not setup capabilities.
// When multiple transports hold authenticated sessions to the same peer, it
// prefers the transport that most recently received authenticated traffic from
// that peer and falls back to remaining established transports on pre-delivery
// errors.
type EstablishedSender struct {
	registries []EstablishedSessionRegistry
}

func NewEstablishedSender(registries ...EstablishedSessionRegistry) *EstablishedSender {
	return &EstablishedSender{registries: append([]EstablishedSessionRegistry(nil), registries...)}
}

func (s *EstablishedSender) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var stackOrder [4]EstablishedSessionRegistry
	order := s.orderedRegistries(peer, stackOrder[:0])
	var lastErr error
	for _, registry := range order {
		if !registry.HasSession(peer) {
			continue
		}
		err := registry.Send(ctx, peer, message)
		if err == nil {
			return nil
		}
		// A failed write may have delivered part of the message, so only
		// pre-delivery failures fall through to the next session: a missing
		// session or a congestion-stalled send both guarantee zero bytes left.
		if !errors.Is(err, ErrSessionUnavailable) && !errors.Is(err, ErrSSU2Session) && !errors.Is(err, ErrSSU2SendStalled) {
			return err
		}
		lastErr = err
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("%w: %s", ErrSessionUnavailable, foundation.EncodeI2PBase64(peer[:]))
}

func (s *EstablishedSender) orderedRegistries(peer foundation.Hash, scratch []EstablishedSessionRegistry) []EstablishedSessionRegistry {
	if len(s.registries) <= 1 {
		return s.registries
	}
	if len(s.registries) == 2 {
		r0, r1 := s.registries[0], s.registries[1]
		if lastReceivedNano(r1, peer) > lastReceivedNano(r0, peer) {
			return append(scratch, r1, r0)
		}
		return s.registries
	}
	order := append(scratch, s.registries...)
	for i := 1; i < len(order); i++ {
		cur := order[i]
		curTS := lastReceivedNano(cur, peer)
		j := i - 1
		for j >= 0 && lastReceivedNano(order[j], peer) < curTS {
			order[j+1] = order[j]
			j--
		}
		order[j+1] = cur
	}
	return order
}

func lastReceivedNano(registry EstablishedSessionRegistry, peer foundation.Hash) int64 {
	tracker, ok := registry.(sessionReceiveTracker)
	if !ok {
		return 0
	}
	return tracker.LastReceivedNano(peer)
}
