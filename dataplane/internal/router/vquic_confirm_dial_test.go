package router

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	"gosuda.org/ivnp/foundation"
)

// heldReplyUDPSocket drops the 1-RTT packets of a server while held, and signals
// the first: the server answers ClientFinished with it, having received it.
type heldReplyUDPSocket struct {
	UDPSocket
	held    atomic.Bool
	replied chan struct{}
}

func (s *heldReplyUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if len(b) > 0 && b[0]&0x80 == 0 && s.held.Load() {
		select {
		case s.replied <- struct{}{}:
		default:
		}
		return len(b), nil
	}
	return s.UDPSocket.WriteToUDPAddrPort(b, addr)
}

type confirmDialNode struct {
	mgr      *VQUICManager
	local    *veilTestLocal
	addr     netip.AddrPort
	received chan uint32
}

// newConfirmDialPair starts two managers over loopback. The second one holds its
// 1-RTT replies until told otherwise.
func newConfirmDialPair(t *testing.T) (client, server confirmDialNode, held *heldReplyUDPSocket) {
	t.Helper()
	const netID uint8 = 77
	now := time.Now().UTC()
	var nodes [2]confirmDialNode
	var socks [2]UDPSocket
	var peers [2]*transportTestPeers
	for i := range nodes {
		key, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sock.Close() })
		addr := sock.LocalAddr().(*net.UDPAddr).AddrPort()
		peers[i], socks[i] = newTransportTestPeers(), sock
		mgr, err := NewVQUICManager(VQUICManagerConfig{
			Peers:         peers[i],
			StaticPrivate: key.Bytes(),
			NetworkID:     netID,
			AllowedSNIs:   []string{"fonts.gstatic.com"},
		})
		if err != nil {
			t.Fatal(err)
		}
		nodes[i] = confirmDialNode{mgr: mgr, addr: addr, received: make(chan uint32, 1), local: newVeilTestLocal(t, netID, []transportTestAddress{{
			Transport: "VQUIC",
			Cost:      3,
			Options: []transportTestOption{
				{Key: "host", Value: "127.0.0.1"},
				{Key: "port", Value: strconv.Itoa(int(addr.Port()))},
				{Key: "pk", Value: foundation.EncodeI2PBase64(key.PublicKey().Bytes())},
				{Key: "sni", Value: "fonts.gstatic.com"},
				{Key: "v", Value: "2"},
			},
		}}, now)}
	}
	held = &heldReplyUDPSocket{UDPSocket: socks[1], replied: make(chan struct{}, 1)}
	held.held.Store(true)
	socks[1] = held
	for i, node := range nodes {
		if err := peers[i].AdmitRouterInfo(nodes[1-i].local.Snapshot(), uint64(now.UnixMilli())); err != nil {
			t.Fatal(err)
		}
		if err := node.mgr.Start(t.Context(), TransportBindings{
			VQUIC:     socks[i],
			LocalInfo: node.local,
			Clock:     WallClock{},
			HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
				select {
				case node.received <- msg.Header.ID:
				default: // a retransmission of a message already noted
				}
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.mgr.Close(); _ = node.mgr.Wait() })
	}
	return nodes[0], nodes[1], held
}

// TestVQUICDialAbandonedAfterClientFinished covers a dial whose last waiter
// leaves between ClientFinished and the reply, as when Happy Eyeballs settles on
// VTLS. The server has its session by then, so the client must install its own
// or everything the server sends is lost.
func TestVQUICDialAbandonedAfterClientFinished(t *testing.T) {
	for _, tc := range []struct {
		name string
		dial func(context.Context, confirmDialNode, confirmDialNode) error
	}{
		{"EnsureSession", func(ctx context.Context, client, server confirmDialNode) error {
			return client.mgr.EnsureSession(ctx, server.local.Hash())
		}},
		{"DialPunched", func(ctx context.Context, client, server confirmDialNode) error {
			return client.mgr.DialPunched(ctx, VQUICPunchDialRequest{
				Peer:       server.local.Hash(),
				RouterInfo: server.local.Snapshot(),
				RemoteAddr: server.addr,
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server, held := newConfirmDialPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dialCtx, abandon := context.WithCancel(ctx)
			defer abandon()
			dialed := make(chan error, 1)
			go func() { dialed <- tc.dial(dialCtx, client, server) }()
			select {
			case <-held.replied:
			case err := <-dialed:
				t.Fatalf("dial ended before the server replied: %v", err)
			}

			abandon()
			if err := <-dialed; !errors.Is(err, context.Canceled) {
				t.Fatalf("abandoned dial = %v, want context.Canceled", err)
			}
			held.held.Store(false)

			const id = 4242
			if err := server.mgr.Send(ctx, client.local.Hash(), foundation.I2NPMessage{
				Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: id, Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
				Payload: []byte{0, 0, 0, 1, 0x7a},
			}); err != nil {
				t.Fatalf("server send: %v", err)
			}
			select {
			case got := <-client.received:
				if got != id {
					t.Fatalf("received message %d, want %d", got, id)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("what the server sent on its session was lost")
			}
			if client.mgr.session(server.local.Hash()) == nil {
				t.Fatal("client has no session")
			}
		})
	}
}

// TestVQUICDialEndedAfterClientFinished checks that a dial every waiter left
// still ends, and installs nothing, when the peer is disconnected, sessions
// are reset, or the manager stops.
func TestVQUICDialEndedAfterClientFinished(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*VQUICManager, foundation.Hash)
	}{
		{"DisconnectPeer", func(m *VQUICManager, peer foundation.Hash) { m.DisconnectPeer(peer) }},
		{"ResetSessions", func(m *VQUICManager, _ foundation.Hash) { m.ResetSessions() }},
		{"Close", func(m *VQUICManager, _ foundation.Hash) { _ = m.Close(); _ = m.Wait() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server, held := newConfirmDialPair(t)
			peer := server.local.Hash()
			dialCtx, abandon := context.WithCancel(t.Context())
			defer abandon()
			dialed := make(chan error, 1)
			go func() { dialed <- client.mgr.EnsureSession(dialCtx, peer) }()
			select {
			case <-held.replied:
			case err := <-dialed:
				t.Fatalf("dial ended before the server replied: %v", err)
			}
			abandon()
			<-dialed
			client.mgr.mu.Lock()
			pending := client.mgr.dialing[peer]
			client.mgr.mu.Unlock()
			if pending == nil {
				t.Fatal("the dial ended with its waiter")
			}

			tc.end(client.mgr, peer)
			select {
			case <-pending.done:
			case <-time.After(time.Second):
				t.Fatal("the dial went on")
			}
			if client.mgr.session(peer) != nil {
				t.Fatal("client installed a session")
			}
		})
	}
}

// TestVQUICConfirmDialRejectsDisplacedAttempt verifies that confirmDial checks
// map identity under m.mu so a dial evicted by DisconnectPeer, ResetSessions,
// or crossed-dial displacement cannot proceed or mark a replacement dial
// confirming before its cancel callback runs.
func TestVQUICConfirmDialRejectsDisplacedAttempt(t *testing.T) {
	key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         newTransportTestPeers(),
		StaticPrivate: key.Bytes(),
		NetworkID:     77,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{0x42}
	ctx := t.Context()

	oldAttempt := &vquicDialAttempt{done: make(chan struct{}), waiters: 1}
	newAttempt := &vquicDialAttempt{done: make(chan struct{}), waiters: 1}

	// Case 1: oldAttempt was evicted from m.dialing[peer] and not replaced yet.
	if err := mgr.confirmDial(ctx, peer, oldAttempt, 0, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("confirmDial(evicted) = %v, want context.Canceled", err)
	}

	// Case 2: oldAttempt was replaced by newAttempt before oldAttempt's cancel ran.
	mgr.mu.Lock()
	mgr.dialing[peer] = newAttempt
	mgr.mu.Unlock()
	if err := mgr.confirmDial(ctx, peer, oldAttempt, 0, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("confirmDial(replaced) = %v, want context.Canceled", err)
	}
	mgr.mu.Lock()
	leakedConfirming := newAttempt.confirming
	mgr.mu.Unlock()
	if leakedConfirming {
		t.Fatal("displaced confirmDial marked replacement dial as confirming")
	}

	// Case 3: admission or reset epoch mismatch rejects confirmation.
	mgr.admissionGen.Store(2)
	if err := mgr.confirmDial(ctx, peer, newAttempt, 1, 0); !errors.Is(err, ErrPeerDenied) {
		t.Fatalf("confirmDial(stale admitGen) = %v, want ErrPeerDenied", err)
	}
	mgr.resetGen.Store(3)
	if err := mgr.confirmDial(ctx, peer, newAttempt, 2, 1); !errors.Is(err, ErrVQUICSession) {
		t.Fatalf("confirmDial(stale resetGen) = %v, want ErrVQUICSession", err)
	}

	// Case 4: closed manager rejects confirmation even before ctx cancellation.
	mgr.mu.Lock()
	mgr.closed = true
	mgr.mu.Unlock()
	if err := mgr.confirmDial(ctx, peer, newAttempt, 2, 3); !errors.Is(err, ErrVQUICSession) {
		t.Fatalf("confirmDial(closed) = %v, want ErrVQUICSession", err)
	}
	mgr.mu.Lock()
	mgr.closed = false
	mgr.mu.Unlock()

	// Case 5: matching current attempt and epochs is marked confirming cleanly.
	if err := mgr.confirmDial(ctx, peer, newAttempt, 2, 3); err != nil {
		t.Fatalf("confirmDial(current) = %v, want nil", err)
	}
	mgr.mu.Lock()
	confirmed := newAttempt.confirming
	mgr.mu.Unlock()
	if !confirmed {
		t.Fatal("confirmDial did not mark current attempt confirming")
	}
}

// TestVQUICUnconfirmDialForRetryAbandonsWaiterlessForeground checks that after
// a failed ticket-based handshake, a foreground dial with zero remaining
// waiters is abandoned instead of starting a second handshake, while dials
// with waiters or background rotations clear confirming and retry.
func TestVQUICUnconfirmDialForRetryAbandonsWaiterlessForeground(t *testing.T) {
	key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         newTransportTestPeers(),
		StaticPrivate: key.Bytes(),
		NetworkID:     77,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{0x43}

	t.Run("foreground_no_waiters_abandons", func(t *testing.T) {
		dialCtx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		attempt := &vquicDialAttempt{done: make(chan struct{}), waiters: 0, confirming: true, cancel: cancel}
		mgr.mu.Lock()
		mgr.dialing[peer] = attempt
		mgr.mu.Unlock()

		if err := mgr.unconfirmDialForRetry(dialCtx, peer, attempt, 0, 0); !errors.Is(err, context.Canceled) {
			t.Fatalf("unconfirmDialForRetry = %v, want context.Canceled", err)
		}
		if !errors.Is(context.Cause(dialCtx), context.Canceled) {
			t.Fatalf("dialCtx cause = %v, want context.Canceled", context.Cause(dialCtx))
		}
		mgr.mu.Lock()
		remaining := mgr.dialing[peer]
		mgr.mu.Unlock()
		if remaining != nil {
			t.Fatal("abandoned dial remained in m.dialing")
		}
	})

	t.Run("foreground_with_waiter_clears_confirming", func(t *testing.T) {
		dialCtx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		attempt := &vquicDialAttempt{done: make(chan struct{}), waiters: 1, confirming: true, cancel: cancel}
		mgr.mu.Lock()
		mgr.dialing[peer] = attempt
		mgr.mu.Unlock()
		defer func() {
			mgr.mu.Lock()
			delete(mgr.dialing, peer)
			mgr.mu.Unlock()
		}()

		if err := mgr.unconfirmDialForRetry(dialCtx, peer, attempt, 0, 0); err != nil {
			t.Fatalf("unconfirmDialForRetry = %v, want nil", err)
		}
		mgr.mu.Lock()
		stillConfirming := attempt.confirming
		stillPresent := mgr.dialing[peer] == attempt
		mgr.mu.Unlock()
		if stillConfirming || !stillPresent {
			t.Fatalf("state after retry unconfirm = (confirming=%t, present=%t), want (false, true)", stillConfirming, stillPresent)
		}
	})

	t.Run("background_rotation_clears_confirming", func(t *testing.T) {
		dialCtx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		attempt := &vquicDialAttempt{done: make(chan struct{}), waiters: 0, background: true, confirming: true, cancel: cancel}
		mgr.mu.Lock()
		mgr.dialing[peer] = attempt
		mgr.mu.Unlock()
		defer func() {
			mgr.mu.Lock()
			delete(mgr.dialing, peer)
			mgr.mu.Unlock()
		}()

		if err := mgr.unconfirmDialForRetry(dialCtx, peer, attempt, 0, 0); err != nil {
			t.Fatalf("unconfirmDialForRetry(background) = %v, want nil", err)
		}
		mgr.mu.Lock()
		stillConfirming := attempt.confirming
		mgr.mu.Unlock()
		if stillConfirming {
			t.Fatal("background rotation attempt remained confirming after retry unconfirm")
		}
	})
}

// TestVQUICWaitForDialAttemptIgnoresStalePreviousSession verifies that
// waitForDialAttempt (used by DialPunched when replacing an idle staleExisting
// session) does not treat previous as a newly installed session on either dial
// failure or caller cancellation, and never masks ErrPeerDenied.
func TestVQUICWaitForDialAttemptIgnoresStalePreviousSession(t *testing.T) {
	key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         newTransportTestPeers(),
		StaticPrivate: key.Bytes(),
		NetworkID:     77,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{0x44}
	stale := &vquicSession{peer: peer}
	fresh := &vquicSession{peer: peer}

	mgr.mu.Lock()
	mgr.sessionsByPeer[peer] = stale
	mgr.publishSessionMapsLocked()
	mgr.mu.Unlock()

	t.Run("failed_replacement_returns_error", func(t *testing.T) {
		done := make(chan struct{})
		close(done)
		pending := &vquicDialAttempt{done: done, waiters: 1, err: ErrVQUICPeer}
		if err := mgr.waitForDialAttempt(t.Context(), peer, pending, done, stale); !errors.Is(err, ErrVQUICPeer) {
			t.Fatalf("waitForDialAttempt(stale, failed) = %v, want ErrVQUICPeer", err)
		}
	})

	t.Run("canceled_before_confirm_cancels_dial_despite_stale_session", func(t *testing.T) {
		dialCtx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		done := make(chan struct{})
		pending := &vquicDialAttempt{done: done, waiters: 1, cancel: cancel}
		mgr.mu.Lock()
		mgr.dialing[peer] = pending
		mgr.mu.Unlock()

		waitCtx, waitCancel := context.WithCancel(t.Context())
		waitCancel()
		if err := mgr.waitForDialAttempt(waitCtx, peer, pending, done, stale); !errors.Is(err, context.Canceled) {
			t.Fatalf("waitForDialAttempt(stale, canceled) = %v, want context.Canceled", err)
		}
		if !errors.Is(context.Cause(dialCtx), context.Canceled) {
			t.Fatalf("pending dial was not canceled when staleExisting present: cause=%v", context.Cause(dialCtx))
		}
		mgr.mu.Lock()
		remaining := mgr.dialing[peer]
		mgr.mu.Unlock()
		if remaining != nil {
			t.Fatal("canceled DialPunched attempt remained in m.dialing")
		}
	})

	t.Run("peer_denied_not_masked_by_fresh_session", func(t *testing.T) {
		mgr.mu.Lock()
		mgr.sessionsByPeer[peer] = fresh
		mgr.publishSessionMapsLocked()
		mgr.mu.Unlock()

		done := make(chan struct{})
		close(done)
		pending := &vquicDialAttempt{done: done, waiters: 1, err: ErrPeerDenied}
		if err := mgr.waitForDialAttempt(t.Context(), peer, pending, done, stale); !errors.Is(err, ErrPeerDenied) {
			t.Fatalf("waitForDialAttempt(ErrPeerDenied) = %v, want ErrPeerDenied", err)
		}
	})
}

// TestVQUICAbandonedStaleTicketHandshakeDoesNotLaunchSecondHandshake exercises
// openOutboundWithMode end-to-end when the client holds a stale RICacheTicket
// that the server rejects with FrameClose after the last foreground waiter
// abandoned: the dial must stop cleanly without sending a second ClientInitial.
func TestVQUICAbandonedStaleTicketHandshakeDoesNotLaunchSecondHandshake(t *testing.T) {
	client, server, held := newConfirmDialPair(t)
	peer := server.local.Hash()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// 1. Seed a real RICacheTicket on client via an initial successful handshake.
	held.held.Store(false)
	if err := client.mgr.EnsureSession(ctx, peer); err != nil {
		t.Fatalf("initial EnsureSession: %v", err)
	}
	// Wait until the server's ticket arrives in clientTicketCache.
	localDigest := localRIIdentityDigest(client.local.Snapshot())
	var serverStatic [32]byte
	copy(serverStatic[:], server.mgr.staticPublic[:])
	ticketTicker := time.NewTicker(5 * time.Millisecond)
	defer ticketTicker.Stop()
	ticketTimer := time.NewTimer(3 * time.Second)
	defer ticketTimer.Stop()
	for {
		if client.mgr.clientTicketCache != nil {
			if _, ok := client.mgr.clientTicketCache.Get(peer, serverStatic, localDigest, time.Now()); ok {
				break
			}
		}
		select {
		case <-ticketTicker.C:
		case <-ticketTimer.C:
			t.Fatal("client never received RICacheTicket on initial session")
		}
	}

	// 2. Drop sessions and clear the server's RI cache so the client's cached
	// ticket will be rejected with FrameClose (errVQUICTicketClosed).
	client.mgr.DropSession(peer)
	server.mgr.DropSession(client.local.Hash())
	if server.mgr.serverRICache != nil {
		server.mgr.serverRICache.Clear()
	}

	// Hold the server's 1-RTT Close reply long enough to abandon the foreground
	// waiter right after ClientFinished reaches the server.
	held.held.Store(true)
	select {
	case <-held.replied:
	default:
	}

	dialCtx, abandon := context.WithCancel(ctx)
	defer abandon()
	dialed := make(chan error, 1)
	go func() { dialed <- client.mgr.EnsureSession(dialCtx, peer) }()

	select {
	case <-held.replied:
	case err := <-dialed:
		t.Fatalf("ticket dial ended before server processed ClientFinished: %v", err)
	}

	abandon()
	if err := <-dialed; !errors.Is(err, context.Canceled) {
		t.Fatalf("abandoned ticket dial = %v, want context.Canceled", err)
	}
	client.mgr.mu.Lock()
	pending := client.mgr.dialing[peer]
	client.mgr.mu.Unlock()
	if pending == nil {
		t.Fatal("confirmed ticket dial ended before server reply")
	}

	// Release server's 1-RTT FrameClose (client retransmits ClientFinished,
	// receives FrameClose -> errVQUICTicketClosed -> unconfirmDialForRetry
	// abandons instead of launching a second full handshake).
	held.held.Store(false)
	select {
	case <-pending.done:
	case <-time.After(5 * time.Second):
		t.Fatal("abandoned stale-ticket dial did not finish")
	}
	if client.mgr.session(peer) != nil {
		t.Fatal("abandoned stale-ticket dial unexpectedly installed a session via second handshake")
	}
	if server.mgr.session(client.local.Hash()) != nil {
		t.Fatal("abandoned stale-ticket dial unexpectedly established a server-side session")
	}
}
