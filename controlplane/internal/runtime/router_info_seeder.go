package noderuntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

const (
	replyRouterInfoPayloadCapacity = 128
	replyRouterInfoSeedCapacity    = 1024
	replyRouterInfoSeedLifetime    = uint64(5 * time.Minute / time.Millisecond)
)

type replyRouterInfoPayloadKey struct {
	router    foundation.Hash
	published uint64
	wireLen   uint32
}

type replyRouterInfoPayload struct {
	wire []byte
	raw  []byte
	id   uint64
	used uint64
}

type replyRouterInfoSeedKey struct {
	session    dataplane.RouterSessionSender
	endpoint   foundation.Hash
	snapshotID uint64
}

type replyRouterInfoSeed struct {
	done chan struct{}
	sent uint64
}

type localRouterInfoSnapshotter interface {
	Hash() foundation.Hash
	Snapshot() foundation.NetworkDatabaseRouterInfo
}

type replyRouterInfoSeeds struct {
	local localRouterInfoSnapshotter
	// +checklocks:mu
	payloads map[replyRouterInfoPayloadKey]replyRouterInfoPayload
	// +checklocks:mu
	seeds map[replyRouterInfoSeedKey]replyRouterInfoSeed

	mu sync.Mutex
	// +checklocks:mu
	sequence uint64
	// +checklocks:mu
	nextPayloadID uint64
	// +checklocks:mu
	nextSweep  uint64
	closedFlag atomic.Bool
	// +checklocks:mu
	closed bool
}

type replyRouterInfoSessionPreparer interface {
	PrepareSession(context.Context, foundation.Hash) (dataplane.RouterSessionSender, error)
}

type replyRouterInfoSessionBorrower interface {
	BorrowExistingSession(foundation.Hash) (dataplane.RouterSessionSender, bool)
}

func acquireReplyRouterInfoSession(
	ctx context.Context,
	sender dataplane.TunnelSender,
	endpoint foundation.Hash,
	displacedRetries int,
	displacedSession dataplane.RouterSessionSender,
) (dataplane.RouterSessionSender, error) {
	if displacedRetries > 0 {
		if borrower, ok := sender.(replyRouterInfoSessionBorrower); ok {
			replacement, exists := borrower.BorrowExistingSession(endpoint)
			if !exists || replacement == nil || sameRouterInfoSession(displacedSession, replacement) {
				return nil, dataplane.RouterErrSessionUnavailable
			}
			return replacement, nil
		}
	}
	if preparer, ok := sender.(replyRouterInfoSessionPreparer); ok {
		session, err := preparer.PrepareSession(ctx, endpoint)
		if err != nil {
			return nil, err
		}
		if displacedRetries > 0 && sameRouterInfoSession(displacedSession, session) {
			return nil, dataplane.RouterErrSessionUnavailable
		}
		return session, nil
	}
	return nil, nil
}

func sameRouterInfoSession(a, b dataplane.RouterSessionSender) (same bool) {
	if a == nil || b == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

func sameRouterInfoBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	return &a[0] == &b[0] || bytes.Equal(a, b)
}

// close releases cached handles and wakes waiters. Transport owners drain active
// sends separately; their borrowed payloads must remain intact until completion.
func (s *replyRouterInfoSeeds) close() {
	s.closedFlag.Store(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, entry := range s.seeds {
		if entry.done != nil {
			close(entry.done)
		}
	}
	s.seeds = nil
	s.payloads = nil
}

// +checklocks:s.mu
func (s *replyRouterInfoSeeds) expireLocked(now uint64) {
	if now < s.nextSweep {
		return
	}
	for key, entry := range s.seeds {
		if entry.done == nil && (now < entry.sent || now-entry.sent >= replyRouterInfoSeedLifetime) {
			delete(s.seeds, key)
		}
	}
	s.nextSweep = now + 60_000
}

// +checklocks:s.mu
func (s *replyRouterInfoSeeds) payloadLookupLocked(router foundation.Hash, info foundation.NetworkDatabaseRouterInfo) (uint64, []byte, bool) {
	raw := info.Bytes()
	key := replyRouterInfoPayloadKey{router: router, published: info.Published, wireLen: uint32(len(raw))}
	entry, ok := s.payloads[key]
	if !ok || !sameRouterInfoBytes(entry.raw, raw) {
		return 0, nil, false
	}
	if entry.used != s.sequence {
		s.sequence++
		entry.used = s.sequence
		s.payloads[key] = entry
	}
	return entry.id, entry.wire, true
}

// +checklocks:s.mu
func (s *replyRouterInfoSeeds) storePayloadLocked(router foundation.Hash, info foundation.NetworkDatabaseRouterInfo, wire []byte) (uint64, []byte) {
	if id, existing, ok := s.payloadLookupLocked(router, info); ok {
		return id, existing
	}
	raw := info.Bytes()
	key := replyRouterInfoPayloadKey{router: router, published: info.Published, wireLen: uint32(len(raw))}
	if s.payloads == nil {
		s.payloads = make(map[replyRouterInfoPayloadKey]replyRouterInfoPayload)
	}
	if _, exists := s.payloads[key]; !exists && len(s.payloads) >= replyRouterInfoPayloadCapacity {
		var oldest replyRouterInfoPayloadKey
		used := s.sequence + 1
		for candidate, value := range s.payloads {
			if value.used < used {
				oldest, used = candidate, value.used
			}
		}
		delete(s.payloads, oldest)
	}
	s.sequence++
	s.nextPayloadID++
	id := s.nextPayloadID
	s.payloads[key] = replyRouterInfoPayload{wire: wire, raw: raw, id: id, used: s.sequence}
	return id, wire
}

func encodeReplyRouterInfo(router foundation.Hash, info foundation.NetworkDatabaseRouterInfo) ([]byte, error) {
	// Table admission verifies signatures; the cache only owns the encoding.
	compressed, err := foundation.NetworkDatabaseCompressRouterInfo(info.Bytes())
	if err != nil {
		return nil, err
	}
	return foundation.NetworkDatabaseMarshalDatabaseStore(router, foundation.I2NPStoreRouterInfo, compressed, 0, foundation.Hash{}, 0)
}

func (s *replyRouterInfoSeeds) seed(ctx context.Context, database *netdb.Database, sender dataplane.TunnelSender, now func() uint64, endpoint, replyRouter foundation.Hash) error {
	displacedRetries := 0
	var displacedSession dataplane.RouterSessionSender
	shouldRetryDisplaced := func(session dataplane.RouterSessionSender, err error) bool {
		if session == nil || !errors.Is(err, dataplane.RouterErrSessionUnavailable) {
			return false
		}
		if displacedRetries >= 1 || ctx.Err() != nil || s.closedFlag.Load() {
			return false
		}
		displacedRetries++
		displacedSession = session
		return true
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.closedFlag.Load() {
			return net.ErrClosed
		}
		current := now()
		session, err := acquireReplyRouterInfoSession(ctx, sender, endpoint, displacedRetries, displacedSession)
		if err != nil {
			return err
		}
		var info foundation.NetworkDatabaseRouterInfo
		if s.local != nil && replyRouter == s.local.Hash() {
			info = s.local.Snapshot()
			if len(info.Bytes()) == 0 {
				return fmt.Errorf("daemon: reply-gateway RouterInfo unavailable")
			}
		} else {
			ref, ok := database.Routers().Get(replyRouter)
			if !ok {
				return fmt.Errorf("daemon: reply-gateway RouterInfo unavailable")
			}
			info = ref.Info
		}
		if err := netdb.RouterInfoFresh(info, current); err != nil {
			return err
		}
		// Native handles contain the exact manager and session pointers. Unknown
		// handle representations cannot safely promise session-scoped suppression.
		comparable := sameRouterInfoSession(session, session)

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return net.ErrClosed
		}
		s.expireLocked(current)
		snapshotID, payload, hit := s.payloadLookupLocked(replyRouter, info)
		if !hit {
			s.mu.Unlock()
			encoded, err := encodeReplyRouterInfo(replyRouter, info)
			if err != nil {
				return err
			}
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return net.ErrClosed
			}
			snapshotID, payload = s.storePayloadLocked(replyRouter, info, encoded)
		}
		if !comparable {
			s.mu.Unlock()
			err = sendReplyRouterInfo(ctx, sender, session, endpoint, payload, now)
			if shouldRetryDisplaced(session, err) {
				continue
			}
			return err
		}
		key := replyRouterInfoSeedKey{session: session, endpoint: endpoint, snapshotID: snapshotID}
		entry, exists := s.seeds[key]
		if exists && entry.done != nil {
			done := entry.done
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-done:
				continue // Reacquire the current snapshot and transport session.
			}
		}
		if exists && current >= entry.sent && current-entry.sent < replyRouterInfoSeedLifetime {
			s.mu.Unlock()
			return ctx.Err()
		}
		if s.seeds == nil {
			s.seeds = make(map[replyRouterInfoSeedKey]replyRouterInfoSeed)
		}
		if !exists && len(s.seeds) >= replyRouterInfoSeedCapacity {
			var oldestKey replyRouterInfoSeedKey
			var oldestSent uint64
			hasOldest := false
			for candidate, value := range s.seeds {
				if value.done == nil && (!hasOldest || value.sent < oldestSent) {
					oldestKey, oldestSent, hasOldest = candidate, value.sent, true
				}
			}
			if !hasOldest {
				s.mu.Unlock()
				err = sendReplyRouterInfo(ctx, sender, session, endpoint, payload, now)
				if shouldRetryDisplaced(session, err) {
					continue
				}
				return err
			}
			delete(s.seeds, oldestKey)
		}
		done := make(chan struct{})
		s.seeds[key] = replyRouterInfoSeed{done: done}
		s.mu.Unlock()

		err = sendReplyRouterInfo(ctx, sender, session, endpoint, payload, now)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return err
		}
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			delete(s.seeds, key)
		} else {
			s.seeds[key] = replyRouterInfoSeed{sent: now()}
		}
		close(done)
		s.mu.Unlock()
		if shouldRetryDisplaced(session, err) {
			continue
		}
		return err
	}
}

func (s *replyRouterInfoSeeds) payload(info foundation.NetworkDatabaseRouterInfo) (uint64, []byte, error) {
	routerHash := info.Hash()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, nil, net.ErrClosed
	}
	if id, wire, ok := s.payloadLookupLocked(routerHash, info); ok {
		s.mu.Unlock()
		return id, wire, nil
	}
	s.mu.Unlock()

	encoded, err := encodeReplyRouterInfo(routerHash, info)
	if err != nil {
		return 0, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, nil, net.ErrClosed
	}
	id, wire := s.storePayloadLocked(routerHash, info, encoded)
	return id, wire, nil
}

func sendReplyRouterInfo(ctx context.Context, sender dataplane.TunnelSender, session dataplane.RouterSessionSender, endpoint foundation.Hash, payload []byte, now func() uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	messageID, err := randomMessageID()
	if err != nil {
		return err
	}
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: messageID, Expiration: now() + 60_000},
		Payload: payload,
	}
	if session != nil {
		err = session.Send(ctx, message)
	} else {
		// Only prepared sessions guarantee synchronous consumption of borrowed payloads.
		message.Payload = bytes.Clone(payload)
		err = sender.Send(ctx, endpoint, message)
	}
	if err == nil {
		err = ctx.Err()
	}
	return err
}
