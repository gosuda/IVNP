package router

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/parallelism"
)

const (
	establishedCacheShards      = 16
	establishedCacheMaxPerShard = 256
)

type EstablishedSessionRegistry interface {
	HasSession(foundation.Hash) bool
	Send(context.Context, foundation.Hash, foundation.I2NPMessage) error
}

type sessionCountChecker interface {
	HasAnySession() bool
}

type preparedViableSessionProvider interface {
	PreparedViableSession(foundation.Hash) (sender SessionSender, exists bool, viable bool)
}

type cachedSenderViabilityChecker interface {
	isViable() bool
}

type establishedCacheEntry struct {
	sender SessionSender
	gen    uint64
	regIdx uint8
}

type establishedCacheShard struct {
	// +checklocks:mu
	entries map[foundation.Hash]establishedCacheEntry
	mu      sync.RWMutex
	_       [parallelism.CacheLineSize - 32]byte
}

// EstablishedSender borrows manager-owned registries, not setup capabilities.
// It preserves fixed transport preference order among viable sessions and only
// falls back to degraded sessions when no viable session succeeds.
type EstablishedSender struct {
	registries []EstablishedSessionRegistry
	_          parallelism.CacheLinePad
	cacheGen   atomic.Uint64
	_          parallelism.CacheLinePad
	cache      [establishedCacheShards]establishedCacheShard
}

func NewEstablishedSender(registries ...EstablishedSessionRegistry) *EstablishedSender {
	s := &EstablishedSender{registries: append([]EstablishedSessionRegistry(nil), registries...)}
	for i := range s.cache {
		s.cache[i].entries = make(map[foundation.Hash]establishedCacheEntry, 16)
	}
	return s
}

func (s *EstablishedSender) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Fast path: 16-shard cached viable SessionSender avoids redundant per-packet
	// manager locks and map lookups while strictly preserving transport priority.
	if cached, ok := s.lookupCache(peer); ok {
		if int(cached.regIdx) < len(s.registries) && !s.hasHigherPrioritySession(peer, int(cached.regIdx)) && cachedSenderViable(cached.sender) {
			err := cached.sender.Send(ctx, message)
			if err == nil {
				return nil
			}
			if !isPreDeliverySessionError(err) {
				return err
			}
		}
		s.evictCache(peer, cached)
	}

	var degradedScratch [4]EstablishedSessionRegistry
	var degradedSenders [4]SessionSender
	degraded := degradedScratch[:0]
	degradedSent := degradedSenders[:0]
	var lastErr error
	for idx, registry := range s.registries {
		if counter, ok := registry.(sessionCountChecker); ok && !counter.HasAnySession() {
			continue
		}
		if provider, ok := registry.(preparedViableSessionProvider); ok {
			sender, exists, viable := provider.PreparedViableSession(peer)
			if !exists {
				continue
			}
			if !viable {
				degraded = append(degraded, registry)
				degradedSent = append(degradedSent, sender)
				continue
			}
			degradedReplacement, err := s.sendPreparedViable(ctx, idx, provider, sender, peer, message)
			if err == nil {
				return nil
			}
			if degradedReplacement != nil {
				degraded = append(degraded, registry)
				degradedSent = append(degradedSent, degradedReplacement)
				continue
			}
			if !isPreDeliverySessionError(err) {
				return err
			}
			lastErr = err
			continue
		}
		if !registry.HasSession(peer) {
			continue
		}
		if !establishedSessionViable(registry, peer) {
			degraded = append(degraded, registry)
			degradedSent = append(degradedSent, nil)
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
	for i, registry := range degraded {
		err := sendDegradedRegistry(ctx, registry, degradedSent[i], peer, message)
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

func (s *EstablishedSender) sendPreparedViable(
	ctx context.Context,
	idx int,
	provider preparedViableSessionProvider,
	sender SessionSender,
	peer foundation.Hash,
	message foundation.I2NPMessage,
) (SessionSender, error) {
	err := sender.Send(ctx, message)
	if err == nil {
		if idx <= 255 {
			s.storeCache(peer, establishedCacheEntry{sender: sender, regIdx: uint8(idx)})
		}
		return nil, nil
	}
	if !errors.Is(err, ErrSessionUnavailable) || ctx.Err() != nil {
		return nil, err
	}
	replacement, repExists, repViable := provider.PreparedViableSession(peer)
	if !repExists || replacement == nil || sameBorrowedSession(sender, replacement) {
		return nil, err
	}
	if !repViable {
		return replacement, err
	}
	repErr := replacement.Send(ctx, message)
	if repErr == nil {
		if idx <= 255 {
			s.storeCache(peer, establishedCacheEntry{sender: replacement, regIdx: uint8(idx)})
		}
		return nil, nil
	}
	return nil, repErr
}

func sendDegradedRegistry(
	ctx context.Context,
	registry EstablishedSessionRegistry,
	borrowed SessionSender,
	peer foundation.Hash,
	message foundation.I2NPMessage,
) error {
	if borrowed == nil {
		return registry.Send(ctx, peer, message)
	}
	err := borrowed.Send(ctx, message)
	if err == nil || !errors.Is(err, ErrSessionUnavailable) || ctx.Err() != nil {
		return err
	}
	provider, ok := registry.(preparedViableSessionProvider)
	if !ok {
		return err
	}
	replacement, repExists, _ := provider.PreparedViableSession(peer)
	if !repExists || replacement == nil || sameBorrowedSession(borrowed, replacement) {
		return err
	}
	return replacement.Send(ctx, message)
}

func (s *EstablishedSender) hasHigherPrioritySession(peer foundation.Hash, regIdx int) bool {
	for i := range regIdx {
		reg := s.registries[i]
		if counter, ok := reg.(sessionCountChecker); ok && !counter.HasAnySession() {
			continue
		}
		if reg.HasSession(peer) {
			return true
		}
	}
	return false
}

func (s *EstablishedSender) lookupCache(peer foundation.Hash) (establishedCacheEntry, bool) {
	shard := &s.cache[peer[0]&(establishedCacheShards-1)]
	shard.mu.RLock()
	entry, ok := shard.entries[peer]
	shard.mu.RUnlock()
	return entry, ok
}

func (s *EstablishedSender) storeCache(peer foundation.Hash, entry establishedCacheEntry) {
	entry.gen = s.cacheGen.Add(1)
	shard := &s.cache[peer[0]&(establishedCacheShards-1)]
	shard.mu.Lock()
	if len(shard.entries) >= establishedCacheMaxPerShard {
		clear(shard.entries)
	}
	shard.entries[peer] = entry
	shard.mu.Unlock()
}

func (s *EstablishedSender) evictCache(peer foundation.Hash, expected establishedCacheEntry) {
	shard := &s.cache[peer[0]&(establishedCacheShards-1)]
	shard.mu.Lock()
	if current, ok := shard.entries[peer]; ok && current.gen == expected.gen {
		delete(shard.entries, peer)
	}
	shard.mu.Unlock()
}

func cachedSenderViable(sender SessionSender) bool {
	if checker, ok := sender.(cachedSenderViabilityChecker); ok {
		return checker.isViable()
	}
	return true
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
