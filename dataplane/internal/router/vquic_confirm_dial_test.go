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
// still ends, and installs nothing, when the peer is disconnected or the manager
// stops.
func TestVQUICDialEndedAfterClientFinished(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*VQUICManager, foundation.Hash)
	}{
		{"DisconnectPeer", func(m *VQUICManager, peer foundation.Hash) { m.DisconnectPeer(peer) }},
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
