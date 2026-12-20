package router

import (
	"context"
	"errors"
	"io"
	"net/netip"

	dataplanentcp2 "gosuda.org/ivnp/dataplane/internal/transport/ntcp2"
	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/wire"
)

var ErrSessionUnavailable = errors.New("router: authenticated session unavailable")

// SessionSender borrows one authenticated session and consumes Payload before
// returning. Send honors cancellation while waiting for serialization or I/O;
// it never retries, resolves, or dials. The manager retains session ownership.
type SessionSender interface {
	Send(context.Context, foundation.I2NPMessage) error
}

type SessionProvider interface {
	PreparedSession(foundation.Hash) (SessionSender, error)
}

// sameBorrowedSession identifies whether two borrowed SessionSender values pin
// the same underlying session without panicking on incomparable interface
// values (such as func-typed test doubles or structs holding them).
func sameBorrowedSession(a, b SessionSender) (same bool) {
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

// sendPreparedSession borrows peer's established session and retries once if a
// pre-delivery ErrSessionUnavailable indicates crossed-dial displacement onto a
// distinct replacement session.
func sendPreparedSession(ctx context.Context, provider SessionProvider, peer foundation.Hash, message foundation.I2NPMessage) error {
	sender, err := provider.PreparedSession(peer)
	if err != nil {
		return err
	}
	err = sender.Send(ctx, message)
	if err == nil || !errors.Is(err, ErrSessionUnavailable) || ctx.Err() != nil {
		return err
	}
	replacement, repErr := provider.PreparedSession(peer)
	if repErr != nil || replacement == nil || sameBorrowedSession(sender, replacement) {
		return err
	}
	return replacement.Send(ctx, message)
}

// TransportPeerSource supplies verified setup inputs and owns admission policy.
// Implementations must not retain packet payloads or execute bulk delivery.
type TransportPeerSource interface {
	RouterInfo(foundation.Hash) (foundation.NetworkDatabaseRouterInfo, bool)
	DialRouterInfo(foundation.Hash, uint64) (foundation.NetworkDatabaseRouterInfo, error)
	AdmitRouterInfo(foundation.NetworkDatabaseRouterInfo, uint64) error
	PeerAtEndpoint(netip.AddrPort) (foundation.Hash, bool)
}

type ntcp2SessionSender struct {
	manager *NTCP2Manager
	peer    foundation.Hash
	session *dataplanentcp2.Session
}

func (m *NTCP2Manager) PreparedSession(peer foundation.Hash) (SessionSender, error) {
	session := m.session(peer)
	if session == nil || m.contextErr() != nil {
		return nil, ErrSessionUnavailable
	}
	return ntcp2SessionSender{manager: m, peer: peer, session: session}, nil
}

func (s ntcp2SessionSender) Send(ctx context.Context, message foundation.I2NPMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.manager.contextErr() != nil || s.manager.session(s.peer) != s.session {
		return ErrSessionUnavailable
	}
	err := s.manager.writeI2NPContext(ctx, s.session, message)
	if err != nil {
		if errors.Is(err, dataplanentcp2.ErrWriteClosed) && s.manager.contextErr() == nil && s.manager.session(s.peer) != s.session {
			return ErrSessionUnavailable
		}
		if s.session.Closed() || shouldRetireNTCP2WriteError(err) {
			s.manager.retireSession(s.peer, s.session, err)
		}
	}
	return err
}

func shouldRetireNTCP2WriteError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, dataplanentcp2.ErrWriteClosed) {
		return false
	}
	if errors.Is(err, dataplanentcp2.ErrFrameTooLarge) || errors.Is(err, foundation.I2NPErrPayloadTooLarge) {
		return false
	}
	if errors.Is(err, io.ErrShortBuffer) || errors.Is(err, wire.ErrShortBuffer) {
		return false
	}
	return true
}

type ssu2SessionSender struct {
	manager *SSU2Manager
	session *ssu2TransportSession
}

func (m *SSU2Manager) PreparedSession(peer foundation.Hash) (SessionSender, error) {
	session := m.sessionForSend(peer)
	if session == nil {
		return nil, ErrSessionUnavailable
	}
	return ssu2SessionSender{manager: m, session: session}, nil
}

func (m *SSU2Manager) sessionForSend(peer foundation.Hash) *ssu2TransportSession {
	if rt := m.runtime.Load(); rt != nil {
		if !m.runtimeRunning(rt) {
			return nil
		}
		if snap := m.sessionMaps.Load(); snap != nil {
			session := snap.byPeer[peer]
			if session == nil || session.idle(m.now(), m.idleTimeout) {
				return nil
			}
			return session
		}
	}
	m.mu.RLock()
	session := m.sessionsByPeer[peer]
	active := m.runningLocked() && session != nil && !session.idle(m.nowLocked(), m.idleTimeout)
	m.mu.RUnlock()
	if !active {
		return nil
	}
	return session
}

func (s ssu2SessionSender) Send(ctx context.Context, message foundation.I2NPMessage) error {
	return s.send(ctx, message, true)
}

func (s ssu2SessionSender) isViable() bool {
	if s.manager == nil || s.session == nil || s.manager.contextErr() != nil {
		return false
	}
	now := s.manager.now()
	if s.session.idle(now, s.manager.idleTimeout) {
		return false
	}
	s.session.sendMu.Lock()
	viable := !s.session.closing && s.session.send != nil && (s.session.degradedUntilNano == 0 || ssu2TimeNano(now) >= s.session.degradedUntilNano)
	s.session.sendMu.Unlock()
	return viable
}

func (s ssu2SessionSender) send(ctx context.Context, message foundation.I2NPMessage, interruptible bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(message.Payload) > foundation.I2NPI2PDMaxPayload {
		return foundation.I2NPErrPayloadTooLarge
	}
	if s.manager.sessionForSend(s.session.peer) != s.session || !s.manager.sessionLive(s.session) {
		return ErrSessionUnavailable
	}
	// Per-call fragment scratch keeps the send path off session.frame: a
	// congestion-capacity wait inside sendSessionDataContext must never pin
	// frameMu, which serializes path probes and teardown behind stalled bulk.
	// sendSessionDataContext revalidates liveness after every wait and copies
	// each fragment before returning, so the view never outlives the call.
	var frame [dataplanessu2.MaxIPv4PacketLen]byte
	defer clear(frame[:])
	fragIdx := 0
	return forEachSSU2I2NPFragment(frame[:], message, ssu2SessionPacketSize(s.session), func(payload []byte, _ bool) error {
		err := s.manager.sendSessionDataContext(ctx, s.session, payload, ssu2SessionDataOptions{
			reliable: true, congestionControlled: true, waitEgress: false, interruptible: interruptible,
		})
		firstFragSessionErr := err != nil && fragIdx == 0 && errors.Is(err, ErrSSU2Session)
		if firstFragSessionErr && s.manager.contextErr() == nil {
			if replacement := s.manager.sessionForSend(s.session.peer); replacement != nil && replacement != s.session {
				return ErrSessionUnavailable
			}
		}
		fragIdx++
		return err
	})
}
