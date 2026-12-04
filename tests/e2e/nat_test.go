//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/simnet"
	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

const e2eNATNetworkName = "ivnp_net"

type natProxyMode uint8

const (
	natProxyCone natProxyMode = iota + 1
	natProxySymmetricEDM
)

type natProxyDatagram struct {
	from netip.AddrPort
	data []byte
}

// loopbackNATSocket implements dataplane.RouterUDPSocket over real OS
// *net.UDPConn sockets while enforcing RFC 4787 mapping and Address-and-Port-
// Dependent Filtering through simnet.SafeNATTable.
type loopbackNATSocket struct {
	mode        natProxyMode
	nat         *simnet.SafeNATTable
	internalKey netip.AddrPort
	localAddr   *net.UDPAddr

	// Cone mode: single real OS WAN UDP socket.
	wanConn *net.UDPConn

	// Symmetric EDM mode: one real OS WAN UDP socket per distinct remote.
	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	edmSockets map[netip.AddrPort]*edmRemoteSocket
	// +checklocks:mu
	readDeadline time.Time
	// +checklocks:mu
	deadlineCh chan struct{}
	// +checklocks:mu
	sentByRemote map[netip.AddrPort]int
	// +checklocks:mu
	handshakeSent map[netip.AddrPort]bool
	// +checklocks:mu
	inboundSeen map[netip.AddrPort]bool

	rxCh     chan natProxyDatagram
	closedCh chan struct{}
	wg       sync.WaitGroup

	unsolicitedDropped atomic.Int64
	directPinholes     atomic.Int64
}

type edmRemoteSocket struct {
	conn   *net.UDPConn
	synExt netip.AddrPort
}

func newLoopbackNATSocket(mode natProxyMode, requestedBind string, seed uint64) (*loopbackNATSocket, error) {
	loopIP := netip.MustParseAddr("127.0.0.1")
	lanPrefix := netip.MustParsePrefix("127.0.0.0/8")
	cfg := simnet.NATConfig{
		WANAddr:        loopIP,
		LANPrefix:      lanPrefix,
		Filtering:      simnet.NATFilterAddressAndPortDependent,
		MappingTTL:     30 * time.Second,
		Refresh:        simnet.NATRefreshOutboundOnly,
		ConntrackLimit: 64,
		Seed:           seed,
	}
	if mode == natProxyCone {
		cfg.Mapping = simnet.NATMappingEIMPreserve
	} else {
		cfg.Mapping = simnet.NATMappingEDMRandom
	}

	s := &loopbackNATSocket{
		mode:          mode,
		nat:           simnet.NewSafeNATTable(cfg),
		deadlineCh:    make(chan struct{}),
		sentByRemote:  make(map[netip.AddrPort]int),
		handshakeSent: make(map[netip.AddrPort]bool),
		inboundSeen:   make(map[netip.AddrPort]bool),
		closedCh:      make(chan struct{}),
	}

	if mode == natProxyCone {
		wanConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			return nil, err
		}
		_ = wanConn.SetReadBuffer(2 << 20)
		_ = wanConn.SetWriteBuffer(2 << 20)
		wanAP := wanConn.LocalAddr().(*net.UDPAddr).AddrPort()
		s.wanConn = wanConn
		s.internalKey = wanAP
		s.localAddr = net.UDPAddrFromAddrPort(wanAP)
		if requestedBind != "" {
			if ap, parseErr := netip.ParseAddrPort(requestedBind); parseErr == nil && ap.Port() != 0 {
				s.localAddr = net.UDPAddrFromAddrPort(ap)
			}
		}
		return s, nil
	}

	// Symmetric EDM: allocate a synthetic local address if port == 0.
	s.edmSockets = make(map[netip.AddrPort]*edmRemoteSocket)
	s.rxCh = make(chan natProxyDatagram, 256)
	dummyConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	lanAP := dummyConn.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = dummyConn.Close()
	if requestedBind != "" {
		if ap, parseErr := netip.ParseAddrPort(requestedBind); parseErr == nil && ap.Port() != 0 {
			lanAP = ap
		}
	}
	s.internalKey = lanAP
	s.localAddr = net.UDPAddrFromAddrPort(lanAP)
	return s, nil
}

func (s *loopbackNATSocket) wanAddrPort() netip.AddrPort {
	if s.wanConn != nil {
		return s.wanConn.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	return netip.AddrPort{}
}

func (s *loopbackNATSocket) sentCount(remote netip.AddrPort) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sentByRemote[remote]
}

func (s *loopbackNATSocket) LocalAddr() net.Addr { return s.localAddr }

func (s *loopbackNATSocket) SetDeadline(t time.Time) error {
	return errors.Join(s.SetReadDeadline(t), s.SetWriteDeadline(t))
}

func (s *loopbackNATSocket) SetWriteDeadline(t time.Time) error {
	if s.mode == natProxyCone {
		return s.wanConn.SetWriteDeadline(t)
	}
	return nil
}

func (s *loopbackNATSocket) SetReadDeadline(t time.Time) error {
	if s.mode == natProxyCone {
		return s.wanConn.SetReadDeadline(t)
	}
	s.mu.Lock()
	s.readDeadline = t
	close(s.deadlineCh)
	s.deadlineCh = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *loopbackNATSocket) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.closedCh)
	var conns []*net.UDPConn
	for _, entry := range s.edmSockets {
		conns = append(conns, entry.conn)
	}
	clear(s.edmSockets)
	s.mu.Unlock()

	var closeErr error
	if s.wanConn != nil {
		closeErr = s.wanConn.Close()
	}
	for _, conn := range conns {
		closeErr = errors.Join(closeErr, conn.Close())
	}
	s.wg.Wait()
	return closeErr
}

func (s *loopbackNATSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	norm := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	now := time.Now()
	synExt, ok := s.nat.TranslateOutbound(s.internalKey, norm, now)
	if !ok {
		return 0, errors.New("nat proxy: conntrack table full")
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	prevSent := s.sentByRemote[norm]
	s.sentByRemote[norm] = prevSent + 1
	if len(b) >= 1200 && b[0]&0xc0 == 0xc0 {
		s.handshakeSent[norm] = true
	}
	// Track every RFC 9000 1-RTT Short Header pinhole datagram (initial and
	// +550ms backup) sent to a peer before any Long Header handshake or
	// inbound session activity with that remote.
	if !s.handshakeSent[norm] && !s.inboundSeen[norm] && len(b) >= 43 && len(b) <= 148 && b[0]&0xc0 == 0x40 {
		s.directPinholes.Add(1)
	}
	if s.mode == natProxyCone {
		s.mu.Unlock()
		return s.wanConn.WriteToUDPAddrPort(b, norm)
	}
	entry := s.edmSockets[norm]
	if entry == nil {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			s.mu.Unlock()
			return 0, err
		}
		_ = conn.SetReadBuffer(1 << 20)
		_ = conn.SetWriteBuffer(1 << 20)
		entry = &edmRemoteSocket{conn: conn, synExt: synExt}
		s.edmSockets[norm] = entry
		s.wg.Add(1)
		go s.pumpEDMRemote(norm, entry)
	}
	conn := entry.conn
	s.mu.Unlock()
	return conn.WriteToUDPAddrPort(b, norm)
}

func (s *loopbackNATSocket) pumpEDMRemote(expectedRemote netip.AddrPort, entry *edmRemoteSocket) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := entry.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		normFrom := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if normFrom != expectedRemote {
			s.unsolicitedDropped.Add(1)
			continue
		}
		if _, allowed := s.nat.TranslateInbound(normFrom, entry.synExt, time.Now()); !allowed {
			s.unsolicitedDropped.Add(1)
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case s.rxCh <- natProxyDatagram{from: normFrom, data: pkt}:
		case <-s.closedCh:
			return
		default:
		}
	}
}

func (s *loopbackNATSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	if s.mode == natProxyCone {
		for {
			n, from, err := s.wanConn.ReadFromUDPAddrPort(b)
			if err != nil {
				return 0, netip.AddrPort{}, err
			}
			normFrom := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			if _, allowed := s.nat.TranslateInbound(normFrom, s.internalKey, time.Now()); !allowed {
				s.unsolicitedDropped.Add(1)
				continue
			}
			s.mu.Lock()
			s.inboundSeen[normFrom] = true
			s.mu.Unlock()
			return n, normFrom, nil
		}
	}

	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return 0, netip.AddrPort{}, net.ErrClosed
		}
		deadline := s.readDeadline
		deadlineCh := s.deadlineCh
		s.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, netip.AddrPort{}, osTimeoutErr{}
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case pkt := <-s.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(b, pkt.data)
			return n, pkt.from, nil
		case <-s.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-deadlineCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
			return 0, netip.AddrPort{}, osTimeoutErr{}
		}
	}
}

func (s *loopbackNATSocket) ReadMsgUDPAddrPort(b, _ []byte) (int, int, int, netip.AddrPort, error) {
	n, addr, err := s.ReadFromUDPAddrPort(b)
	return n, 0, 0, addr, err
}

func (s *loopbackNATSocket) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, addr, err := s.ReadFromUDPAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(addr), nil
}

func (s *loopbackNATSocket) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if addr == nil {
		return 0, errors.New("nat proxy: nil UDP address")
	}
	return s.WriteToUDPAddrPort(b, addr.AddrPort())
}

func (s *loopbackNATSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	return s.ReadFromUDP(b)
}

func (s *loopbackNATSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("nat proxy: unsupported address type")
	}
	return s.WriteToUDP(b, udpAddr)
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

var _ dataplane.RouterUDPSocket = (*loopbackNATSocket)(nil)

type natProxySocketRuntime struct {
	base dataplane.RouterNativeSocketRuntime
	mode natProxyMode
	seed uint64

	mu sync.Mutex
	// +checklocks:mu
	udpSock *loopbackNATSocket
}

func (r *natProxySocketRuntime) ListenStream(ctx context.Context, ep dataplane.RouterEndpoint) (net.Listener, error) {
	return r.base.ListenStream(ctx, ep)
}

func (r *natProxySocketRuntime) DialStream(ctx context.Context, ep dataplane.RouterEndpoint) (net.Conn, error) {
	return r.base.DialStream(ctx, ep)
}

func (r *natProxySocketRuntime) ListenUDP(_ context.Context, ep dataplane.RouterEndpoint) (dataplane.RouterUDPSocket, error) {
	sock, err := newLoopbackNATSocket(r.mode, ep.Address, r.seed)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.udpSock = sock
	r.mu.Unlock()
	return sock, nil
}

func (r *natProxySocketRuntime) socket() *loopbackNATSocket {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.udpSock
}

var _ dataplane.RouterSocketRuntime = (*natProxySocketRuntime)(nil)

type e2eNATNode struct {
	name     string
	router   *node.EmbeddedRouter
	rt       *natProxySocketRuntime
	endpoint destination.DestinationEndpoint
	listener net.Listener
	acceptCh chan e2eAcceptedTokenConn
	stopCh   chan struct{}
	acceptWG sync.WaitGroup
}

type e2eAcceptedTokenConn struct {
	token uint64
	conn  net.Conn
}

var e2eNATDialSeq atomic.Uint64

func buildE2ENATOperating(public, floodfill bool) state.ConfigurationOperating {
	cfg := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDedicated)
	cfg.DataDir = ""
	cfg.StateDir = ""
	cfg.StatePath = ""
	cfg.KeyPath = ""
	cfg.TempDir = ""
	cfg.Network.ID = 105
	cfg.Network.IPv4 = true
	cfg.Network.IPv6 = false
	cfg.Network.PeerAddressPolicy = state.ConfigurationPeerAddressPolicyAny
	cfg.Network.VeilPolicy = state.ConfigurationPolicyAllow

	cfg.Router.Floodfill = floodfill
	cfg.Router.Transit = floodfill

	cfg.NetDB.DisableBucketSubnetQuota = true
	cfg.NetDB.RouterInfoFloodfillK = 3
	cfg.NetDB.LeaseSetFloodfillK = 3
	cfg.Reseed.Enabled = false

	cfg.Tunnel.Enabled = true
	cfg.Tunnel.Hops = 1
	cfg.Tunnel.ZeroHop = false
	cfg.Tunnel.OutboundZeroHop = false
	cfg.Tunnel.ZeroHopPolicy = state.ConfigurationPolicyAllow
	cfg.Tunnel.ExploratoryInboundTarget = 1
	cfg.Tunnel.ExploratoryOutboundTarget = 1
	cfg.Tunnel.ClientInboundTarget = 1
	cfg.Tunnel.ClientOutboundTarget = 1
	cfg.Tunnel.DisableIPRestriction = true
	cfg.Tunnel.MaintenanceInterval = 500 * time.Millisecond

	bind := state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
	adv := state.ConfigurationEndpoint{}
	if public {
		adv = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
	}

	tr := state.ConfigurationTransport{
		Enabled:     true,
		Bind:        bind,
		Advertised:  adv,
		MaxSessions: 64,
		IdleTimeout: 5 * time.Minute,
		SharePort:   true,
	}
	cfg.VQUIC = tr
	cfg.VTLS = tr
	cfg.SSU2 = tr
	cfg.NTCP2 = tr
	return cfg
}

func startE2ENATNode(t *testing.T, ctx context.Context, name string, public, floodfill bool, mode natProxyMode, seed uint64) *e2eNATNode {
	return startE2ENATNodeWithFallback(t, ctx, name, public, floodfill, mode, seed, "")
}

func startE2ENATNodeWithFallback(t *testing.T, ctx context.Context, name string, public, floodfill bool, mode natProxyMode, seed uint64, fallbackAddr string) *e2eNATNode {
	t.Helper()
	cfg := buildE2ENATOperating(public, floodfill)
	if fallbackAddr != "" {
		cfg.VQUIC.FallbackAddr = fallbackAddr
	}
	opts := controlplane.ControllerOptions{
		Logger: slog.New(slog.DiscardHandler),
	}
	var rt *natProxySocketRuntime
	if !public {
		rt = &natProxySocketRuntime{mode: mode, seed: seed}
		opts.SocketRuntime = rt
	}
	r, err := node.NewEmbeddedRouterNetworks(ctx, []node.NetworkSpec{{
		Name:      e2eNATNetworkName,
		Operating: cfg,
		Options:   opts,
	}}, e2eNATNetworkName)
	if err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	n := &e2eNATNode{
		name:   name,
		router: r,
		rt:     rt,
	}
	t.Cleanup(func() {
		if n.stopCh != nil {
			close(n.stopCh)
		}
		if n.listener != nil {
			_ = n.listener.Close()
		}
		n.acceptWG.Wait()
		if n.endpoint != nil {
			_ = n.endpoint.Close()
		}
		_ = n.router.Close()
	})
	return n
}

func attachE2EDirectFirstDestination(t *testing.T, ctx context.Context, n *e2eNATNode, listen bool) {
	t.Helper()
	spec := destination.DestinationSpec{
		Name: n.name + "-dest",
		Tunnels: &destination.TunnelPoolConfig{
			Inbound:     destination.TunnelDirectionConfig{Hops: 1, Count: 1},
			Outbound:    destination.TunnelDirectionConfig{Hops: 1, Count: 1},
			RenewBefore: 15 * time.Second,
			Path: destination.PathPolicy{
				Mode:          destination.PathDirectFirst,
				FallbackDelay: 250 * time.Millisecond,
			},
		},
	}
	ep, err := n.router.NewDestinationOn(ctx, e2eNATNetworkName, spec)
	if err != nil {
		t.Fatalf("%s NewDestinationOn: %v", n.name, err)
	}
	n.endpoint = ep
	if !listen {
		return
	}
	ln, err := ep.ListenI2P(ctx, ":8080")
	if err != nil {
		t.Fatalf("%s ListenI2P: %v", n.name, err)
	}
	n.listener = ln
	n.acceptCh = make(chan e2eAcceptedTokenConn, 16)
	n.stopCh = make(chan struct{})
	n.acceptWG.Add(1)
	go func() {
		defer n.acceptWG.Done()
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			n.acceptWG.Add(1)
			go func(conn net.Conn) {
				defer n.acceptWG.Done()
				var tokBuf [8]byte
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, readErr := io.ReadFull(conn, tokBuf[:]); readErr != nil {
					_ = conn.Close()
					return
				}
				_ = conn.SetReadDeadline(time.Time{})
				tok := binary.LittleEndian.Uint64(tokBuf[:])
				select {
				case n.acceptCh <- e2eAcceptedTokenConn{token: tok, conn: conn}:
				case <-n.stopCh:
					_ = conn.Close()
				}
			}(c)
		}
	}()
}

func e2eConnPath(conn net.Conn) destination.ConnectionPath {
	if p, ok := conn.(interface {
		ConnectionPath() destination.ConnectionPath
	}); ok {
		return p.ConnectionPath()
	}
	return destination.ConnectionPathUnknown
}

func waitE2EConnPath(conn net.Conn, want destination.ConnectionPath, timeout time.Duration) (destination.ConnectionPath, bool) {
	deadline := time.Now().Add(timeout)
	for {
		got := e2eConnPath(conn)
		if got == want {
			return got, true
		}
		if time.Now().After(deadline) {
			return got, false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func waitE2ENATKind(t *testing.T, n *e2eNATNode, want dataplane.RouterVQUICNATMappingKind, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		snap, err := n.router.MetricsSnapshot(e2eNATNetworkName)
		if err != nil {
			t.Fatalf("%s MetricsSnapshot: %v", n.name, err)
		}
		if dataplane.RouterVQUICNATMappingKind(snap.Transport.VQUICNATMappingKind) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s NAT kind = %v (observed=%d), want %v",
				n.name,
				dataplane.RouterVQUICNATMappingKind(snap.Transport.VQUICNATMappingKind),
				snap.Transport.VQUICObservedAddrRecorded,
				want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func dialAndAcceptE2ENAT(ctx context.Context, dialer, listener *e2eNATNode) (net.Conn, net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	outConn, err := dialer.endpoint.DialI2P(dialCtx, listener.endpoint.B32()+":8080")
	if err != nil {
		return nil, nil, fmt.Errorf("dial %s->%s: %w", dialer.name, listener.name, err)
	}
	tok := e2eNATDialSeq.Add(1)
	var tokBuf [8]byte
	binary.LittleEndian.PutUint64(tokBuf[:], tok)
	_ = outConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := outConn.Write(tokBuf[:]); err != nil {
		_ = outConn.Close()
		return nil, nil, fmt.Errorf("write dial token %s->%s: %w", dialer.name, listener.name, err)
	}
	_ = outConn.SetWriteDeadline(time.Time{})

	acceptDeadline := time.NewTimer(15 * time.Second)
	defer acceptDeadline.Stop()
	for {
		select {
		case got := <-listener.acceptCh:
			if got.token == tok {
				return outConn, got.conn, nil
			}
			_ = got.conn.Close()
		case <-acceptDeadline.C:
			_ = outConn.Close()
			return nil, nil, fmt.Errorf("accept timeout %s->%s", dialer.name, listener.name)
		case <-ctx.Done():
			_ = outConn.Close()
			return nil, nil, ctx.Err()
		}
	}
}

func e2eStreamBidirectionalSHA256(a, b net.Conn, totalBytes, chunkSize int, seed uint64, chunkPause time.Duration) error {
	rng := rand.New(rand.NewPCG(seed, seed^0x517cc1b727220a95))
	payloadA := make([]byte, totalBytes)
	payloadB := make([]byte, totalBytes)
	for i := range payloadA {
		payloadA[i] = byte(rng.Uint64())
		payloadB[i] = byte(rng.Uint64())
	}
	wantA := sha256.Sum256(payloadA)
	wantB := sha256.Sum256(payloadB)

	errCh := make(chan error, 4)
	sendAll := func(c net.Conn, data []byte, label string) {
		for off := 0; off < len(data); off += chunkSize {
			end := min(off+chunkSize, len(data))
			_ = c.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if _, err := c.Write(data[off:end]); err != nil {
				errCh <- fmt.Errorf("%s write@%d: %w", label, off, err)
				return
			}
			if chunkPause > 0 && end < len(data) {
				time.Sleep(chunkPause)
			}
		}
		_ = c.SetWriteDeadline(time.Time{})
		errCh <- nil
	}
	recvAll := func(c net.Conn, want [32]byte, label string) {
		got := make([]byte, totalBytes)
		_ = c.SetReadDeadline(time.Now().Add(25 * time.Second))
		if _, err := io.ReadFull(c, got); err != nil {
			errCh <- fmt.Errorf("%s read: %w", label, err)
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		sum := sha256.Sum256(got)
		if !bytes.Equal(sum[:], want[:]) {
			errCh <- fmt.Errorf("%s SHA-256 mismatch", label)
			return
		}
		errCh <- nil
	}

	go sendAll(a, payloadA, "a->b")
	go sendAll(b, payloadB, "b->a")
	go recvAll(b, wantA, "b-recv")
	go recvAll(a, wantB, "a-recv")

	var firstErr error
	for range 4 {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// TestE2ENATTraversal exercises coordinated 1:1 VQUIC hole punching and
// Public-to-NAT Reverse-Connect over real OS kernel *net.UDPConn sockets,
// SharedPortMux, real wall clock, and RFC 4787 SafeNATTable filtering.
func TestE2ENATTraversal(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()
	// Register goroutine drain audit BEFORE starting nodes so t.Cleanup LIFO
	// runs it AFTER every node's router and NAT socket have fully closed.
	t.Cleanup(func() {
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if runtime.NumGoroutine() <= baseGoroutines+12 {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Errorf("goroutine leak after TestE2ENATTraversal cleanup: %d (baseline %d)", runtime.NumGoroutine(), baseGoroutines)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	// Mock HTTP/3 UDP fallback server attached to pub to verify 0 probe leakage.
	mockH3Conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("mock H3 UDP listener: %v", err)
	}
	var mockH3Hits atomic.Int32
	mockH3Done := make(chan struct{})
	go func() {
		defer close(mockH3Done)
		buf := make([]byte, 2048)
		for {
			if _, _, readErr := mockH3Conn.ReadFromUDP(buf); readErr != nil {
				return
			}
			mockH3Hits.Add(1)
		}
	}()
	t.Cleanup(func() {
		_ = mockH3Conn.Close()
		<-mockH3Done
	})

	// Start 3 public floodfills and 1 public non-floodfill peer on real OS loopback sockets.
	ff1 := startE2ENATNode(t, ctx, "ff1", true, true, 0, 0)
	ff2 := startE2ENATNode(t, ctx, "ff2", true, true, 0, 0)
	ff3 := startE2ENATNode(t, ctx, "ff3", true, true, 0, 0)
	pub := startE2ENATNodeWithFallback(t, ctx, "pub", true, false, 0, 0, mockH3Conn.LocalAddr().String())

	// Start NATted peers behind rootless real-OS loopback NAT proxies.
	coneA := startE2ENATNode(t, ctx, "coneA", false, false, natProxyCone, 101)
	coneB := startE2ENATNode(t, ctx, "coneB", false, false, natProxyCone, 202)
	symA := startE2ENATNode(t, ctx, "symA", false, false, natProxySymmetricEDM, 303)
	symB := startE2ENATNode(t, ctx, "symB", false, false, natProxySymmetricEDM, 404)

	floods := []*e2eNATNode{ff1, ff2, ff3}
	allNodes := []*e2eNATNode{ff1, ff2, ff3, pub, coneA, coneB, symA, symB}

	// Bootstrap every node solely from the 3 floodfill RouterInfos (never cross-seeding
	// NATted peers directly so real NetDB LeaseSet2 resolution and in-band RI delivery run).
	ffWires := make([][]byte, len(floods))
	for i, ff := range floods {
		wire, err := ff.router.ExportLocalRouterInfo(e2eNATNetworkName)
		if err != nil {
			t.Fatalf("export %s RI: %v", ff.name, err)
		}
		ffWires[i] = wire
	}
	for _, n := range allNodes {
		for i, ff := range floods {
			if n == ff {
				continue
			}
			if _, err := n.router.ImportRouterInfo(ctx, e2eNATNetworkName, ffWires[i]); err != nil {
				t.Fatalf("import %s into %s: %v", ff.name, n.name, err)
			}
		}
	}

	readyCtx, readyCancel := context.WithTimeout(ctx, 45*time.Second)
	defer readyCancel()
	for _, n := range allNodes {
		if err := n.router.WaitReady(readyCtx); err != nil {
			t.Fatalf("%s WaitReady: %v", n.name, err)
		}
	}

	attachE2EDirectFirstDestination(t, ctx, pub, false)
	attachE2EDirectFirstDestination(t, ctx, coneA, false)
	attachE2EDirectFirstDestination(t, ctx, coneB, true)
	attachE2EDirectFirstDestination(t, ctx, symA, true)
	attachE2EDirectFirstDestination(t, ctx, symB, true)

	// Wait for passive VQUIC Observed-Addr NAT classification across real OS UDP sockets.
	waitE2ENATKind(t, coneA, dataplane.RouterVQUICNATMappingEIM, 20*time.Second)
	waitE2ENATKind(t, coneB, dataplane.RouterVQUICNATMappingEIM, 20*time.Second)
	waitE2ENATKind(t, symA, dataplane.RouterVQUICNATMappingIncompatible, 20*time.Second)
	waitE2ENATKind(t, symB, dataplane.RouterVQUICNATMappingIncompatible, 20*time.Second)

	t.Run("ConeToConeMidStreamHolePunch", func(t *testing.T) {
		// Prove coneA's SafeNATTable genuinely enforces Port-Restricted Cone filtering
		// before punching: an unsolicited UDP probe from an external socket is dropped.
		coneASock := coneA.rt.socket()
		if coneASock == nil || !coneASock.wanAddrPort().IsValid() {
			t.Fatal("coneA WAN socket not initialized")
		}
		probeConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("probe udp: %v", err)
		}
		defer probeConn.Close()
		beforeDrops := coneASock.unsolicitedDropped.Load()
		_, _ = probeConn.WriteToUDPAddrPort([]byte("unsolicited-nat-probe-packet-0123456789abcdef"), coneASock.wanAddrPort())
		dropDeadline := time.Now().Add(2 * time.Second)
		for coneASock.unsolicitedDropped.Load() == beforeDrops && time.Now().Before(dropDeadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if coneASock.unsolicitedDropped.Load() <= beforeDrops {
			t.Fatal("expected coneA SafeNATTable to drop unsolicited inbound UDP datagram")
		}

		coneBSock := coneB.rt.socket()
		pinBeforeA := coneASock.directPinholes.Load()
		pinBeforeB := coneBSock.directPinholes.Load()

		outConn, inConn, err := dialAndAcceptE2ENAT(ctx, coneA, coneB)
		if err != nil {
			t.Fatal(err)
		}
		defer outConn.Close()
		defer inConn.Close()

		// Stream 64 KiB bidirectionally with SHA-256 verification across live mid-stream upgrade.
		if err := e2eStreamBidirectionalSHA256(outConn, inConn, 64<<10, 4<<10, 1101, 20*time.Millisecond); err != nil {
			t.Fatalf("64KiB stream: %v", err)
		}
		if got, ok := waitE2EConnPath(outConn, destination.ConnectionPathDirect, 8*time.Second); !ok {
			sA, _ := coneA.router.MetricsSnapshot(e2eNATNetworkName)
			sB, _ := coneB.router.MetricsSnapshot(e2eNATNetworkName)
			t.Fatalf("coneA->coneB dialer path = %v, want direct (coneA: att=%d ok=%d fail=%d vquic=%d wan=%s | coneB: att=%d ok=%d fail=%d vquic=%d wan=%s)",
				got,
				sA.Transport.VQUICDirectPunchAttempts, sA.Transport.VQUICDirectPunchSuccess, sA.Transport.VQUICDirectPunchFailures, sA.Transport.VQUICSessions, coneASock.wanAddrPort(),
				sB.Transport.VQUICDirectPunchAttempts, sB.Transport.VQUICDirectPunchSuccess, sB.Transport.VQUICDirectPunchFailures, sB.Transport.VQUICSessions, coneBSock.wanAddrPort())
		}
		if got, ok := waitE2EConnPath(inConn, destination.ConnectionPathDirect, 8*time.Second); !ok {
			t.Fatalf("coneA->coneB listener path = %v, want direct", got)
		}
		if pinA, pinB := coneASock.directPinholes.Load()-pinBeforeA, coneBSock.directPinholes.Load()-pinBeforeB; pinA > 2 || pinB > 2 {
			t.Fatalf("Cone<->Cone pinhole budget exceeded: coneA=%d coneB=%d (max 2 each)", pinA, pinB)
		}

		snapA, _ := coneA.router.MetricsSnapshot(e2eNATNetworkName)
		snapB, _ := coneB.router.MetricsSnapshot(e2eNATNetworkName)
		if snapA.Transport.VQUICDirectPunchSuccess+snapB.Transport.VQUICDirectPunchSuccess == 0 {
			t.Fatalf("expected >= 1 recorded punch success, got coneA=%d coneB=%d",
				snapA.Transport.VQUICDirectPunchSuccess, snapB.Transport.VQUICDirectPunchSuccess)
		}

		// Second stream immediately reuses confirmed direct route with zero extra punch attempts.
		attA := snapA.Transport.VQUICDirectPunchAttempts
		attB := snapB.Transport.VQUICDirectPunchAttempts
		out2, in2, err := dialAndAcceptE2ENAT(ctx, coneA, coneB)
		if err != nil {
			t.Fatalf("2nd stream dial: %v", err)
		}
		defer out2.Close()
		defer in2.Close()
		if err := e2eStreamBidirectionalSHA256(out2, in2, 8<<10, 4<<10, 1102, 0); err != nil {
			t.Fatalf("2nd stream io: %v", err)
		}
		if got := e2eConnPath(out2); got != destination.ConnectionPathDirect {
			t.Fatalf("2nd stream path = %v, want direct", got)
		}
		snapA2, _ := coneA.router.MetricsSnapshot(e2eNATNetworkName)
		snapB2, _ := coneB.router.MetricsSnapshot(e2eNATNetworkName)
		if snapA2.Transport.VQUICDirectPunchAttempts != attA || snapB2.Transport.VQUICDirectPunchAttempts != attB {
			t.Fatalf("unexpected punch attempt on 2nd stream: coneA %d->%d coneB %d->%d",
				attA, snapA2.Transport.VQUICDirectPunchAttempts, attB, snapB2.Transport.VQUICDirectPunchAttempts)
		}
		t.Logf("Cone<->Cone real-OS UDP hole punch upgraded mid-stream to direct (coneA->coneB WAN %s <-> %s)",
			coneASock.wanAddrPort(), coneB.rt.socket().wanAddrPort())
	})

	t.Run("PublicToSymmetricReverseConnect", func(t *testing.T) {
		symASock := symA.rt.socket()
		pinholesBefore := symASock.directPinholes.Load()

		outConn, inConn, err := dialAndAcceptE2ENAT(ctx, pub, symA)
		if err != nil {
			t.Fatal(err)
		}
		defer outConn.Close()
		defer inConn.Close()

		if err := e2eStreamBidirectionalSHA256(outConn, inConn, 64<<10, 4<<10, 2201, 20*time.Millisecond); err != nil {
			t.Fatalf("64KiB stream: %v", err)
		}
		if got, ok := waitE2EConnPath(outConn, destination.ConnectionPathDirect, 8*time.Second); !ok {
			t.Fatalf("pub->symA dialer path = %v, want direct", got)
		}
		if got, ok := waitE2EConnPath(inConn, destination.ConnectionPathDirect, 8*time.Second); !ok {
			t.Fatalf("pub->symA listener path = %v, want direct", got)
		}
		if got := symASock.directPinholes.Load() - pinholesBefore; got != 0 {
			t.Fatalf("SymmetricEDM sent %d pinholes during Public->Symmetric reverse-connect, want 0", got)
		}
		t.Logf("Public->SymmetricEDM reverse-connect upgraded mid-stream to direct with 0 pinholes")
	})

	t.Run("SymmetricToSymmetricRelayedOnly", func(t *testing.T) {
		snapBeforeA, _ := symA.router.MetricsSnapshot(e2eNATNetworkName)
		snapBeforeB, _ := symB.router.MetricsSnapshot(e2eNATNetworkName)
		pinBeforeA := symA.rt.socket().directPinholes.Load()
		pinBeforeB := symB.rt.socket().directPinholes.Load()

		outConn, inConn, err := dialAndAcceptE2ENAT(ctx, symA, symB)
		if err != nil {
			t.Fatal(err)
		}
		defer outConn.Close()
		defer inConn.Close()

		if err := e2eStreamBidirectionalSHA256(outConn, inConn, 32<<10, 4<<10, 3301, 15*time.Millisecond); err != nil {
			t.Fatalf("32KiB stream: %v", err)
		}
		time.Sleep(2600 * time.Millisecond)

		if got := e2eConnPath(outConn); got != destination.ConnectionPathRelayed {
			t.Fatalf("symA->symB dialer path = %v, want relayed", got)
		}
		if got := e2eConnPath(inConn); got != destination.ConnectionPathRelayed {
			t.Fatalf("symA->symB listener path = %v, want relayed", got)
		}
		out2, in2, err := dialAndAcceptE2ENAT(ctx, symA, symB)
		if err != nil {
			t.Fatalf("2nd sym->sym stream: %v", err)
		}
		defer out2.Close()
		defer in2.Close()
		if got := e2eConnPath(out2); got != destination.ConnectionPathRelayed {
			t.Fatalf("2nd symA->symB stream path = %v, want relayed", got)
		}
		snapAfterA, _ := symA.router.MetricsSnapshot(e2eNATNetworkName)
		snapAfterB, _ := symB.router.MetricsSnapshot(e2eNATNetworkName)
		if snapAfterA.Transport.VQUICDirectPunchAttempts != snapBeforeA.Transport.VQUICDirectPunchAttempts ||
			snapAfterB.Transport.VQUICDirectPunchAttempts != snapBeforeB.Transport.VQUICDirectPunchAttempts {
			t.Fatalf("Symmetric<->Symmetric triggered unexpected punch attempts: symA %d->%d symB %d->%d",
				snapBeforeA.Transport.VQUICDirectPunchAttempts, snapAfterA.Transport.VQUICDirectPunchAttempts,
				snapBeforeB.Transport.VQUICDirectPunchAttempts, snapAfterB.Transport.VQUICDirectPunchAttempts)
		}
		if symA.rt.socket().directPinholes.Load() != pinBeforeA || symB.rt.socket().directPinholes.Load() != pinBeforeB {
			t.Fatalf("Symmetric<->Symmetric sent unexpected pinhole datagrams")
		}
		t.Logf("SymmetricEDM<->SymmetricEDM stayed relayed cleanly across 2 streams with 0 punch attempts and 0 pinholes")
	})

	t.Run("VQUICPeerTestOverSharedPortMuxAndNAT", func(t *testing.T) {
		// 1. Public node on SharedPortMux (VQUIC + SSU2 sharing a single OS UDP port)
		// must verify reachability via 3-party VQUIC Peer Test with zero fallback leakage.
		hitsBefore := mockH3Hits.Load()
		if !pub.router.Default().TriggerVQUICPeerTest() {
			t.Fatal("pub TriggerVQUICPeerTest returned false")
		}
		okDeadline := time.Now().Add(10 * time.Second)
		for {
			snap, err := pub.router.MetricsSnapshot(e2eNATNetworkName)
			if err != nil {
				t.Fatalf("pub MetricsSnapshot: %v", err)
			}
			if snap.Transport.VQUICPeerTestOK > 0 {
				break
			}
			if time.Now().After(okDeadline) {
				t.Fatalf("pub VQUIC PeerTest timed out: ok=%d firewalled=%d rejected=%d",
					snap.Transport.VQUICPeerTestOK, snap.Transport.VQUICPeerTestFirewalled, snap.Transport.VQUICPeerTestRejected)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if hits := mockH3Hits.Load() - hitsBefore; hits != 0 {
			t.Fatalf("pub VQUIC PeerTest probe leaked %d datagram(s) to HTTP/3 UDP fallback proxy", hits)
		}

		// 2. Port-Restricted Cone node behind real-OS SafeNATTable must reach 2-Bob
		// quorum -> PeerTestFirewalled and publish 'U' in its RouterInfo.
		if !coneA.router.Default().TriggerVQUICPeerTest() {
			t.Fatal("coneA TriggerVQUICPeerTest returned false")
		}
		fwDeadline := time.Now().Add(20 * time.Second)
		for {
			snap, err := coneA.router.MetricsSnapshot(e2eNATNetworkName)
			if err != nil {
				t.Fatalf("coneA MetricsSnapshot: %v", err)
			}
			if snap.Transport.VQUICPeerTestFirewalled > 0 {
				if snap.Transport.VQUICPeerTestOK != 0 {
					t.Fatalf("coneA unexpected VQUICPeerTestOK = %d", snap.Transport.VQUICPeerTestOK)
				}
				break
			}
			if time.Now().After(fwDeadline) {
				t.Fatalf("coneA VQUIC PeerTestFirewalled timed out: ok=%d firewalled=%d rejected=%d",
					snap.Transport.VQUICPeerTestOK, snap.Transport.VQUICPeerTestFirewalled, snap.Transport.VQUICPeerTestRejected)
			}
			time.Sleep(100 * time.Millisecond)
		}
		wire, err := coneA.router.ExportLocalRouterInfo(e2eNATNetworkName)
		if err != nil {
			t.Fatalf("coneA ExportLocalRouterInfo: %v", err)
		}
		ri, err := foundation.NetworkDatabaseParseRouterInfo(wire)
		if err != nil {
			t.Fatalf("coneA ParseRouterInfo: %v", err)
		}
		caps, _, _ := ri.Options.LookupCanonical([]byte("caps"))
		if foundation.NetworkDatabaseIsFloodfill(ri) || !bytes.Contains(caps, []byte{'U'}) {
			t.Fatalf("coneA RouterInfo after PeerTestFirewalled: caps=%q floodfill=%t, want 'U' and non-floodfill", string(caps), foundation.NetworkDatabaseIsFloodfill(ri))
		}
		t.Logf("Real-OS VQUIC PeerTest verified: pub=PeerTestOK (0 H3 fallback hits), coneA=PeerTestFirewalled (caps=%q)", string(caps))
	})
}
