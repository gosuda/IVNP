package router

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

func startLoopbackUDPEchoServer(t *testing.T) (netip.AddrPort, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, addr, readErr := conn.ReadFromUDPAddrPort(buf)
			if readErr != nil {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort(), func() {
		_ = conn.Close()
		<-done
	}
}

func TestConnectedUDPSocketLazyDialBoundsAndCleanup(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var currentNow atomic.Int64
	currentNow.Store(now.UnixNano())

	sock, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{
		MaxPeers:    2,
		IdleTimeout: 5 * time.Second,
		Now:         func() time.Time { return time.Unix(0, currentNow.Load()) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()

	if sock.PeerCount() != 0 {
		t.Fatalf("PeerCount before any write = %d, want 0", sock.PeerCount())
	}

	echo1, stop1 := startLoopbackUDPEchoServer(t)
	defer stop1()
	echo2, stop2 := startLoopbackUDPEchoServer(t)
	defer stop2()
	echo3, stop3 := startLoopbackUDPEchoServer(t)
	defer stop3()

	msg := []byte("hello-connected-udp")
	if _, err := sock.WriteToUDPAddrPort(msg, echo1); err != nil {
		t.Fatalf("WriteTo echo1: %v", err)
	}
	if sock.PeerCount() != 1 {
		t.Fatalf("PeerCount after 1st peer = %d, want 1", sock.PeerCount())
	}

	if err := sock.SetReadDeadline(time.Unix(0, currentNow.Load()).Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	n, _, flags, from, err := sock.ReadMsgUDPAddrPort(buf, nil)
	if err != nil {
		t.Fatalf("ReadMsgUDPAddrPort: %v", err)
	}
	if flags != 0 || from != echo1 || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("received (%q, %v, flags=%d), want (%q, %v, 0)", buf[:n], from, flags, msg, echo1)
	}

	// Intentional negative deadline test with zero traffic on loopback.
	if err := sock.SetReadDeadline(time.Unix(0, currentNow.Load()).Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := sock.ReadMsgUDPAddrPort(buf, nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read past deadline error = %v, want os.ErrDeadlineExceeded", err)
	}
	if err := sock.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	// Second peer succeeds; third peer hits MaxPeers=2.
	if _, err := sock.WriteToUDPAddrPort([]byte("p2"), echo2); err != nil {
		t.Fatalf("WriteTo echo2: %v", err)
	}
	if _, err := sock.WriteToUDPAddrPort([]byte("p3"), echo3); !errors.Is(err, ErrConnectedUDPPeerLimit) {
		t.Fatalf("3rd peer error = %v, want ErrConnectedUDPPeerLimit", err)
	}

	// DropPeer frees a slot immediately.
	sock.DropPeer(echo1)
	if sock.PeerCount() != 1 {
		t.Fatalf("PeerCount after DropPeer = %d, want 1", sock.PeerCount())
	}
	if _, err := sock.WriteToUDPAddrPort([]byte("p3"), echo3); err != nil {
		t.Fatalf("WriteTo echo3 after DropPeer: %v", err)
	}

	// Drain echoed replies from echo2 and echo3 before advancing the fake clock
	// so neither readPeerLoop can stamp lastUsed with the advanced timestamp.
	if err := sock.SetReadDeadline(time.Unix(0, currentNow.Load()).Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	seen := make(map[netip.AddrPort]bool, 2)
	for range 2 {
		_, _, _, from, readErr := sock.ReadMsgUDPAddrPort(buf, nil)
		if readErr != nil {
			t.Fatalf("drain echo reply: %v", readErr)
		}
		seen[from] = true
	}
	if !seen[echo2] || !seen[echo3] {
		t.Fatalf("drained replies from %v, want both %v and %v", seen, echo2, echo3)
	}
	if err := sock.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	// Advancing clock past IdleTimeout allows evicting idle peers on next dial.
	currentNow.Store(now.Add(10 * time.Second).UnixNano())
	if _, err := sock.WriteToUDPAddrPort([]byte("p1-again"), echo1); err != nil {
		t.Fatalf("WriteTo echo1 after idle sweep: %v", err)
	}
	if sock.PeerCount() != 1 {
		t.Fatalf("PeerCount after idle sweep = %d, want 1", sock.PeerCount())
	}

	if err := sock.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if sock.PeerCount() != 0 {
		t.Fatalf("PeerCount after Close = %d, want 0", sock.PeerCount())
	}
}

func TestSSU2OutboundOnlyConnectedUDPHandshakeKeepaliveAndDropInbound(t *testing.T) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	serverLocal, serverStatic, serverIntro := newSSU2TestLocal(t, serverConn.LocalAddr().String())
	serverPeers := newTransportTestPeers()
	serverMetrics := observability.NewRegistry()
	serverMgr, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:        2,
		Peers:            serverPeers,
		StaticPrivate:    serverStatic,
		IntroKey:         serverIntro,
		HandshakeTimeout: 5 * time.Second,
		IdleTimeout:      30 * time.Second,
		Metrics:          serverMetrics,
	})
	if err != nil {
		_ = serverConn.Close()
		t.Fatal(err)
	}

	clientSock, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{MaxPeers: 8, IdleTimeout: 30 * time.Second})
	if err != nil {
		_ = serverConn.Close()
		t.Fatal(err)
	}
	clientLocal, clientStatic, clientIntro := newSSU2TestLocal(t, "127.0.0.1:1")
	clientPeers := newTransportTestPeers()
	if err := clientPeers.AdmitRouterInfo(serverLocal.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
		_ = serverConn.Close()
		_ = clientSock.Close()
		t.Fatal(err)
	}
	clientMetrics := observability.NewRegistry()
	clientMgr, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:        2,
		Peers:            clientPeers,
		StaticPrivate:    clientStatic,
		IntroKey:         clientIntro,
		HandshakeTimeout: 5 * time.Second,
		IdleTimeout:      30 * time.Second,
		Keepalive:        60 * time.Millisecond,
		OutboundOnly:     true,
		Metrics:          clientMetrics,
	})
	if err != nil {
		_ = serverConn.Close()
		_ = clientSock.Close()
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	delivered := make(chan foundation.I2NPMessage, 4)
	if err := serverMgr.Start(ctx, TransportBindings{
		SSU2:      serverConn,
		LocalInfo: serverLocal,
		Clock:     WallClock{},
		HandleI2NPContext: func(_ context.Context, _ foundation.Hash, msg foundation.I2NPMessage, _ uint64, _ bool) error {
			delivered <- msg
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = serverMgr.Close()
		_ = serverMgr.Wait()
	})

	if err := clientMgr.Start(ctx, TransportBindings{
		SSU2:      clientSock,
		LocalInfo: clientLocal,
		Clock:     WallClock{},
		HandleI2NPContext: func(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage, _ uint64, _ bool) error {
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = clientMgr.Close()
		_ = clientMgr.Wait()
	})

	if clientSock.PeerCount() != 0 {
		t.Fatalf("client connected UDP peer count before dial = %d, want 0", clientSock.PeerCount())
	}

	// Outbound handshake over ConnectedUDPSocket (0 listening sockets on client).
	if err := clientMgr.EnsureSession(ctx, serverLocal.Hash()); err != nil {
		t.Fatalf("outbound-only SSU2 EnsureSession: %v", err)
	}
	if clientSock.PeerCount() != 1 {
		t.Fatalf("client connected UDP peer count after dial = %d, want 1", clientSock.PeerCount())
	}

	// Send I2NP message over the connected-UDP SSU2 session.
	sent := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 42, Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
		Payload: make([]byte, 12),
	}
	if err := clientMgr.Send(ctx, serverLocal.Hash(), sent); err != nil {
		t.Fatalf("client SSU2 Send: %v", err)
	}
	select {
	case got := <-delivered:
		if got.Header.ID != 42 {
			t.Fatalf("delivered message ID = %d, want 42", got.Header.ID)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for SSU2 message over connected UDP")
	}

	// Outbound-only manager must ignore unsolicited TokenRequest packets.
	var tokenPacket [dataplanessu2.MaxIPv4PacketLen]byte
	req, err := dataplanessu2.BuildTokenRequest(tokenPacket[:], clientIntro,
		0x1122334455667788, 0x8877665544332211, 1,
		[]byte{dataplanessu2.BlockDateTime, 0, 4, 0, 0, 0, 1, dataplanessu2.BlockPadding, 0, 0}, 2)
	if err != nil {
		t.Fatal(err)
	}
	clientMgr.handlePacket(req, netip.MustParseAddrPort("127.0.0.1:49999"))
	if clientSock.PeerCount() != 1 {
		t.Fatalf("unsolicited TokenRequest opened a peer socket: PeerCount = %d, want 1", clientSock.PeerCount())
	}

	// Verify idle keepalive emits ACK-eliciting BlockPadding and receives ACKs.
	beforeBytes := serverMetrics.Snapshot().Transport.ReceivedBytes
	waitForCondition(t, 5*time.Second, func() bool {
		return serverMetrics.Snapshot().Transport.ReceivedBytes > beforeBytes
	}, "SSU2 keepalive did not transmit during idle window")

	// Dropping the session must send BlockTermination to the server and reclaim
	// the connected UDP socket.
	clientMgr.DropSession(serverLocal.Hash())
	if clientSock.PeerCount() != 0 {
		t.Fatalf("PeerCount after DropSession = %d, want 0", clientSock.PeerCount())
	}
	waitForCondition(t, 5*time.Second, func() bool {
		return !serverMgr.HasSession(clientLocal.Hash())
	}, "server retained zombie SSU2 session after client DropSession")
}

type stubViableRegistry struct {
	peer       foundation.Hash
	hasSession bool
	viable     bool
	sends      int
}

func (r *stubViableRegistry) HasSession(peer foundation.Hash) bool {
	return r.hasSession && peer == r.peer
}

func (r *stubViableRegistry) SessionViable(peer foundation.Hash) bool {
	return r.hasSession && r.viable && peer == r.peer
}

func (r *stubViableRegistry) Send(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage) error {
	r.sends++
	return nil
}

func TestEstablishedSenderPrefersViableSessionOverDegraded(t *testing.T) {
	peer := foundation.Hash{0x42}
	first := &stubViableRegistry{peer: peer, hasSession: true, viable: false}
	second := &stubViableRegistry{peer: peer, hasSession: true, viable: true}
	sender := NewEstablishedSender(first, second)

	if err := sender.Send(t.Context(), peer, foundation.I2NPMessage{}); err != nil {
		t.Fatalf("Send with degraded primary and viable secondary: %v", err)
	}
	if first.sends != 0 || second.sends != 1 {
		t.Fatalf("sends = (first=%d, second=%d), want (0, 1)", first.sends, second.sends)
	}

	// Once both transports are viable, fixed registry order (first before second) applies.
	first.viable = true
	if err := sender.Send(t.Context(), peer, foundation.I2NPMessage{}); err != nil {
		t.Fatalf("Send with both viable: %v", err)
	}
	if first.sends != 1 || second.sends != 1 {
		t.Fatalf("sends = (first=%d, second=%d), want (1, 1)", first.sends, second.sends)
	}

	// If only a degraded session exists, it is still attempted as a fallback.
	second.hasSession = false
	first.viable = false
	if err := sender.Send(t.Context(), peer, foundation.I2NPMessage{}); err != nil {
		t.Fatalf("Send with only degraded session: %v", err)
	}
	if first.sends != 2 || second.sends != 1 {
		t.Fatalf("sends = (first=%d, second=%d), want (2, 1)", first.sends, second.sends)
	}
}

func TestNTCP2KeepaliveSendsPaddingOnIdle(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverLocal, serverStatic, serverIV := newNTCP2TestLocal(t, ln.Addr().String())
	serverPeers := newTransportTestPeers()
	serverMetrics := observability.NewRegistry()
	serverMgr, err := NewNTCP2Manager(NTCP2ManagerConfig{
		NetworkID:        2,
		Peers:            serverPeers,
		StaticPrivate:    serverStatic,
		StaticIV:         serverIV,
		HandshakeTimeout: 5 * time.Second,
		IdleTimeout:      30 * time.Second,
		Metrics:          serverMetrics,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}

	clientLocal, clientStatic, clientIV := newNTCP2TestLocal(t, "127.0.0.1:1")
	clientPeers := newTransportTestPeers()
	if err := clientPeers.AdmitRouterInfo(serverLocal.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	clientMetrics := observability.NewRegistry()
	clientMgr, err := NewNTCP2Manager(NTCP2ManagerConfig{
		NetworkID:        2,
		Peers:            clientPeers,
		StaticPrivate:    clientStatic,
		StaticIV:         clientIV,
		HandshakeTimeout: 5 * time.Second,
		IdleTimeout:      30 * time.Second,
		Keepalive:        60 * time.Millisecond,
		Metrics:          clientMetrics,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	if err := serverMgr.Start(ctx, TransportBindings{
		NTCP2:      ln,
		LocalInfo:  serverLocal,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = serverMgr.Close()
		_ = serverMgr.Wait()
	})

	// Outbound-only NTCP2: nil listener.
	if err := clientMgr.Start(ctx, TransportBindings{
		NTCP2:      nil,
		LocalInfo:  clientLocal,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = clientMgr.Close()
		_ = clientMgr.Wait()
	})

	if err := clientMgr.EnsureSession(ctx, serverLocal.Hash()); err != nil {
		t.Fatalf("outbound-only NTCP2 EnsureSession: %v", err)
	}

	beforeSent := clientMetrics.Snapshot().Transport.SentBytes
	beforeRecv := serverMetrics.Snapshot().Transport.ReceivedBytes
	waitForCondition(t, 5*time.Second, func() bool {
		return clientMetrics.Snapshot().Transport.SentBytes > beforeSent &&
			serverMetrics.Snapshot().Transport.ReceivedBytes > beforeRecv
	}, "NTCP2 keepalive did not exchange padding")
	if !clientMgr.HasSession(serverLocal.Hash()) {
		t.Fatal("NTCP2 session dropped unexpectedly after keepalive")
	}
}

func TestConnectedUDPSocketDropPeerNeverLeaksNetErrClosed(t *testing.T) {
	sock, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{MaxPeers: 8, IdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()

	echo1, stop1 := startLoopbackUDPEchoServer(t)
	defer stop1()
	echo2, stop2 := startLoopbackUDPEchoServer(t)
	defer stop2()

	if _, err := sock.WriteToUDPAddrPort([]byte("seed"), echo2); err != nil {
		t.Fatalf("seed echo2: %v", err)
	}

	var leakedClosed atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			_, writeErr := sock.WriteToUDPAddrPort([]byte("race"), echo1)
			if errors.Is(writeErr, net.ErrClosed) {
				leakedClosed.Store(true)
			}
		}
	})
	wg.Go(func() {
		for range 200 {
			sock.DropPeer(echo1)
		}
	})
	wg.Wait()

	if leakedClosed.Load() {
		t.Fatal("per-peer WriteToUDPAddrPort leaked net.ErrClosed while ConnectedUDPSocket remained open")
	}
	// Unrelated peer socket must stay usable.
	if _, err := sock.WriteToUDPAddrPort([]byte("still-alive"), echo2); err != nil {
		t.Fatalf("echo2 write after echo1 drops: %v", err)
	}
}

func TestSSU2KeepaliveRetransmitPreservesImmediateACK(t *testing.T) {
	keyA := [32]byte{1, 2, 3, 4}
	keyB := [32]byte{5, 6, 7, 8}
	keyC := [32]byte{9, 10, 11, 12}
	sender, err := dataplanessu2.NewDataCipher(keyA[:], keyB[:], keyC[:])
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := dataplanessu2.NewDataCipher(keyA[:], keyB[:], keyC[:])
	if err != nil {
		t.Fatal(err)
	}
	captureConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer captureConn.Close()
	txConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer txConn.Close()

	now := time.Now()
	mgr := &SSU2Manager{
		conn:    txConn,
		started: true,
		ctx:     t.Context(),
	}
	session := &ssu2TransportSession{
		sendID:     0x1122334455667788,
		receiveID:  0x8877665544332211,
		send:       sender,
		nextPacket: 2,
	}
	session.initReliability(ssu2MaximumNetworkMTU)
	session.sendMu.Lock()
	session.rto = 100 * time.Millisecond
	slotIdx := session.retainPayload([]byte{dataplanessu2.BlockPadding, 0, 5, 0, 0, 0, 0, 0}, now.Add(-time.Second))
	session.sentSlots[slotIdx].attempts = 1
	session.sentSlots[slotIdx].flags = ssu2SentFlagRequestImmediateACK
	session.recordSentPacketNumberLocked(slotIdx, 1)
	session.sendMu.Unlock()
	session.setRemote(captureConn.LocalAddr().(*net.UDPAddr))

	expired, _ := mgr.retransmitAndNextDue(session, now)
	if expired {
		t.Fatal("retransmitAndNextDue unexpectedly expired keepalive on first retransmit")
	}

	_ = captureConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, dataplanessu2.MaxIPv4PacketLen)
	n, _, err := captureConn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("read retransmitted keepalive: %v", err)
	}
	plain := make([]byte, dataplanessu2.MaxIPv4PacketLen)
	header, _, err := receiver.OpenDataTo(plain, buf[:n])
	if err != nil {
		t.Fatalf("OpenDataTo retransmitted keepalive: %v", err)
	}
	if header.Fragment&0x01 == 0 {
		t.Fatalf("retransmitted keepalive lost ImmediateACK flag: Fragment=%#x", header.Fragment)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, condition func() bool, msg string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		if condition() {
			return
		}
		select {
		case <-timer.C:
			t.Fatal(msg)
		case <-ticker.C:
		}
	}
}

type noopConnectedUDPConn struct{}

func (noopConnectedUDPConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (noopConnectedUDPConn) Write(p []byte) (int, error)      { return len(p), nil }
func (noopConnectedUDPConn) Close() error                     { return nil }
func (noopConnectedUDPConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (noopConnectedUDPConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (noopConnectedUDPConn) SetDeadline(time.Time) error      { return nil }
func (noopConnectedUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (noopConnectedUDPConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkConnectedUDPSocketWriteAndRead(b *testing.B) {
	now := time.Unix(1_750_000_000, 0)
	sock, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{
		MaxPeers: 16,
		Now:      func() time.Time { return now },
		DialUDP: func(netip.AddrPort) (net.Conn, error) {
			return noopConnectedUDPConn{}, nil
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer sock.Close()

	remote := netip.MustParseAddrPort("198.51.100.2:4433")
	payload := make([]byte, 1200)
	// Seed peer in snapshot (uses real peer that stays open; noop Read exits loop cleanly so inject directly).
	peer := &connectedUDPPeer{remote: remote, gen: 1, conn: noopConnectedUDPConn{}}
	sock.mu.Lock()
	sock.peers[remote] = connectedUDPPeerSlots{active: peer}
	sock.publishPeersLocked()
	sock.mu.Unlock()

	b.Run("WriteToUDPAddrPort", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := sock.WriteToUDPAddrPort(payload, remote); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("ReadMsgUDPAddrPortWithDeadline", func(b *testing.B) {
		if err := sock.SetReadDeadline(now.Add(time.Minute)); err != nil {
			b.Fatal(err)
		}
		dst := make([]byte, 1500)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			lease, ok := pool.AcquireLease(len(payload))
			if !ok {
				b.Fatal("AcquireLease failed")
			}
			sock.ingress <- connectedUDPPacket{lease: lease, remote: remote, n: len(payload)}
			n, _, _, _, readErr := sock.ReadMsgUDPAddrPort(dst, nil)
			if readErr != nil || n != len(payload) {
				b.Fatalf("ReadMsgUDPAddrPort = (%d, %v)", n, readErr)
			}
		}
	})
}

func TestConnectedUDPSocketBatchReadAndWrite(t *testing.T) {
	recvA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer recvA.Close()
	recvB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer recvB.Close()

	sock, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{MaxPeers: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()

	addrA := recvA.LocalAddr().(*net.UDPAddr).AddrPort()
	addrB := recvB.LocalAddr().(*net.UDPAddr).AddrPort()
	// Also use an IPv4-mapped IPv6 address to verify Unmap() canonicalization.
	mappedA := netip.AddrPortFrom(netip.AddrFrom16(addrA.Addr().As16()), addrA.Port())

	out, err := dataplanessu2.NewBatch(4, 1500)
	if err != nil {
		t.Fatal(err)
	}
	payloads := []string{"pkt-a-1", "pkt-a-2", "pkt-b-1", "pkt-a-3"}
	addrs := []netip.AddrPort{addrA, mappedA, addrB, addrA}
	for i, p := range payloads {
		copy(out.Packets()[i].Data, p)
		out.Packets()[i].Len = len(p)
		out.Packets()[i].Addr = addrs[i]
	}

	written, err := sock.WriteBatchPrefix(out, 4)
	if err != nil || written != 4 {
		t.Fatalf("WriteBatchPrefix = (%d, %v), want (4, nil)", written, err)
	}
	if got := sock.PeerCount(); got != 2 {
		t.Fatalf("PeerCount = %d, want 2 (mappedA canonicalized to addrA)", got)
	}

	// Echo packets back from both receivers and read them in a single ReadBatch.
	echoFrom := func(conn *net.UDPConn, count int) {
		buf := make([]byte, 256)
		for range count {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, from, rErr := conn.ReadFromUDPAddrPort(buf)
			if rErr != nil {
				t.Errorf("receiver read: %v", rErr)
				return
			}
			if _, wErr := conn.WriteToUDPAddrPort(buf[:n], from); wErr != nil {
				t.Errorf("receiver echo: %v", wErr)
				return
			}
		}
	}
	echoFrom(recvA, 3)
	echoFrom(recvB, 1)

	in, err := dataplanessu2.NewBatch(8, 64)
	if err != nil {
		t.Fatal(err)
	}
	_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	received := 0
	for received < 4 {
		n, rErr := sock.ReadBatch(in)
		if rErr != nil {
			t.Fatalf("ReadBatch = (%d, %v)", n, rErr)
		}
		received += n
	}

	// Verify ReadBatch returns ErrDatagramTruncated when a slot buffer is smaller than payload.
	smallBatch, err := dataplanessu2.NewBatch(2, 4)
	if err != nil {
		t.Fatal(err)
	}
	lease, ok := pool.AcquireLease(10)
	if !ok {
		t.Fatal("AcquireLease failed")
	}
	dst, _ := lease.Bytes(10)
	copy(dst, []byte("0123456789"))
	sock.ingress <- connectedUDPPacket{lease: lease, remote: addrA, n: 10}
	n, rErr := sock.ReadBatch(smallBatch)
	if n != 1 || !errors.Is(rErr, dataplanessu2.ErrDatagramTruncated) {
		t.Fatalf("truncated ReadBatch = (%d, %v), want (1, ErrDatagramTruncated)", n, rErr)
	}
	if smallBatch.Packets()[0].Len != 4 || string(smallBatch.Packets()[0].Data[:4]) != "0123" {
		t.Fatalf("truncated slot = %q (len %d)", smallBatch.Packets()[0].Data[:smallBatch.Packets()[0].Len], smallBatch.Packets()[0].Len)
	}
}
