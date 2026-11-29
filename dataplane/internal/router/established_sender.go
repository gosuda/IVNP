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

// EstablishedSender borrows manager-owned registries, not setup capabilities.
// It preserves fixed transport preference order among viable sessions and only
// falls back to degraded sessions when no viable session succeeds.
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
	var degradedScratch [4]EstablishedSessionRegistry
	degraded := degradedScratch[:0]
	var lastErr error
	for _, registry := range s.registries {
		if !registry.HasSession(peer) {
			continue
		}
		if !establishedSessionViable(registry, peer) {
			degraded = append(degraded, registry)
			continue
		}
		err := registry.Send(ctx, peer, message)
		if err == nil {
			return nil
		}
		// A failed write may have delivered part of the message, so only
		// pre-delivery failures fall through to the next session: a missing
		// session or a congestion-stalled send both guarantee zero bytes left.
		if !isPreDeliverySessionError(err) {
			return err
		}
		lastErr = err
	}
	for _, registry := range degraded {
		err := registry.Send(ctx, peer, message)
		if err == nil {
			return nil
		}
		if !isPreDeliverySessionError(err) {
			return err
		}
		lastErr = err
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("%w: %s", ErrSessionUnavailable, foundation.EncodeI2PBase64(peer[:]))
}

type sessionViabilityChecker interface {
	SessionViable(foundation.Hash) bool
}

func establishedSessionViable(registry EstablishedSessionRegistry, peer foundation.Hash) bool {
	if liveness, ok := registry.(sessionViabilityChecker); ok {
		return liveness.SessionViable(peer)
	}
	return true
}

func isPreDeliverySessionError(err error) bool {
	return errors.Is(err, ErrSessionUnavailable) ||
		errors.Is(err, ErrSSU2Session) ||
		errors.Is(err, ErrSSU2SendStalled) ||
		errors.Is(err, ErrVTLSSession) ||
		errors.Is(err, ErrVQUICSession)
}
