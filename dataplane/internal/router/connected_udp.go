package router

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultConnectedUDPMaxPeers    = 16
	defaultConnectedUDPIdleTimeout = 10 * time.Minute
	defaultConnectedUDPIngressCap  = 256
	connectedUDPReadBufferBytes    = 4096
	connectedUDPSocketBufferBytes  = 1 << 20
	connectedUDPTruncatedFlag      = 0x20
)

var (
	// ErrConnectedUDPPeerLimit reports that ConnectedUDPSocket reached its
	// configured concurrent connected-peer socket bound.
	ErrConnectedUDPPeerLimit  = errors.New("router: outbound UDP peer limit reached")
	errConnectedUDPAddress    = errors.New("router: invalid outbound UDP peer address")
	errConnectedUDPPeerClosed = errors.New("router: outbound UDP peer socket closed")
)

// ConnectedUDPSocketConfig configures an outbound-only per-peer UDP socket pool.
type ConnectedUDPSocketConfig struct {
	MaxPeers           int
	IdleTimeout        time.Duration
	IPv6               bool
	IngressCap         int
	DialUDP            func(netip.AddrPort) (net.Conn, error)
	DialUDPWithContext func(context.Context, netip.AddrPort) (net.Conn, error)
	Now                func() time.Time
}

type connectedUDPPeer struct {
	remote    netip.AddrPort
	conn      net.Conn
	lastUsed  atomic.Int64
	closeOnce sync.Once
}

func (p *connectedUDPPeer) close() {
	p.closeOnce.Do(func() {
		_ = p.conn.Close()
	})
}

type connectedUDPPacket struct {
	data      []byte
	remote    netip.AddrPort
	truncated bool
}

// ConnectedUDPSocket implements UDPSocket without binding any wildcard
// listening UDP port. Each remote peer is dialed lazily with a connected UDP
// socket (net.DialUDP) bounded by MaxPeers, eliminating OS inbound firewall
// prompts for client-only routers.
type ConnectedUDPSocket struct {
	maxPeers    int
	idleTimeout time.Duration
	localAddr   *net.UDPAddr
	dialUDP     func(netip.AddrPort) (net.Conn, error)
	dialCancel  context.CancelFunc
	now         func() time.Time

	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	peers map[netip.AddrPort]*connectedUDPPeer
	// +checklocks:mu
	readDeadline time.Time
	// +checklocks:mu
	readDeadlineCh chan struct{}

	ingress   chan connectedUDPPacket
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

var _ UDPSocket = (*ConnectedUDPSocket)(nil)

// NewConnectedUDPSocket creates an outbound-only connected-UDP socket pool
// without opening any OS sockets until the first WriteTo call.
func NewConnectedUDPSocket(config ConnectedUDPSocketConfig) (*ConnectedUDPSocket, error) {
	if config.MaxPeers < 0 || config.IdleTimeout < 0 || config.IngressCap < 0 {
		return nil, ErrSSU2ManagerConfig
	}
	maxPeers := cmp.Or(config.MaxPeers, defaultConnectedUDPMaxPeers)
	idleTimeout := cmp.Or(config.IdleTimeout, defaultConnectedUDPIdleTimeout)
	ingressCap := cmp.Or(config.IngressCap, defaultConnectedUDPIngressCap)
	dialCtx, dialCancel := context.WithCancel(context.Background())
	dialFn := config.DialUDP
	if dialFn == nil && config.DialUDPWithContext != nil {
		dialWithCtx := config.DialUDPWithContext
		dialFn = func(remote netip.AddrPort) (net.Conn, error) {
			return dialWithCtx(dialCtx, remote)
		}
	}
	if dialFn == nil {
		dialFn = dialNativeConnectedUDP
	}
	nowFn := config.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	localIP := net.IPv4zero
	if config.IPv6 {
		localIP = net.IPv6unspecified
	}
	return &ConnectedUDPSocket{
		maxPeers:       maxPeers,
		idleTimeout:    idleTimeout,
		localAddr:      &net.UDPAddr{IP: localIP, Port: 0},
		dialUDP:        dialFn,
		dialCancel:     dialCancel,
		now:            nowFn,
		peers:          make(map[netip.AddrPort]*connectedUDPPeer, min(maxPeers, 32)),
		readDeadlineCh: make(chan struct{}),
		ingress:        make(chan connectedUDPPacket, ingressCap),
		done:           make(chan struct{}),
	}, nil
}

func dialNativeConnectedUDP(remote netip.AddrPort) (net.Conn, error) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(remote))
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(connectedUDPSocketBufferBytes)
	_ = conn.SetWriteBuffer(connectedUDPSocketBufferBytes)
	return conn, nil
}

// LocalAddr reports an unspecified zero-port UDP address matching the
// configured IP family because no wildcard listener is bound.
func (s *ConnectedUDPSocket) LocalAddr() net.Addr {
	return s.localAddr
}

// PeerCount returns the number of currently open per-peer connected sockets.
func (s *ConnectedUDPSocket) PeerCount() int {
	s.mu.Lock()
	count := len(s.peers)
	s.mu.Unlock()
	return count
}

// DropPeer closes and removes the connected socket for remote if present.
func (s *ConnectedUDPSocket) DropPeer(remote netip.AddrPort) {
	if !remote.IsValid() {
		return
	}
	canonical := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	s.mu.Lock()
	peer := s.peers[canonical]
	if peer != nil {
		delete(s.peers, canonical)
	}
	s.mu.Unlock()
	if peer != nil {
		peer.close()
	}
}

func (s *ConnectedUDPSocket) dropPeerEntry(remote netip.AddrPort, target *connectedUDPPeer) {
	s.mu.Lock()
	if s.peers[remote] == target {
		delete(s.peers, remote)
	}
	s.mu.Unlock()
	target.close()
}

// DropAllPeers closes and removes every open per-peer connected UDP socket
// without closing the ConnectedUDPSocket itself so future writes lazily redial
// over the updated OS interface.
func (s *ConnectedUDPSocket) DropAllPeers() {
	if s == nil {
		return
	}
	s.mu.Lock()
	peers := make([]*connectedUDPPeer, 0, len(s.peers))
	for remote, peer := range s.peers {
		peers = append(peers, peer)
		delete(s.peers, remote)
	}
	s.mu.Unlock()
	for _, peer := range peers {
		peer.close()
	}
}

// Close closes every connected peer socket and waits for all reader goroutines
// to exit.
func (s *ConnectedUDPSocket) Close() error {
	s.closeOnce.Do(func() {
		if s.dialCancel != nil {
			s.dialCancel()
		}
		s.mu.Lock()
		s.closed = true
		close(s.done)
		peers := make([]*connectedUDPPeer, 0, len(s.peers))
		for remote, peer := range s.peers {
			peers = append(peers, peer)
			delete(s.peers, remote)
		}
		if s.readDeadlineCh != nil {
			close(s.readDeadlineCh)
			s.readDeadlineCh = nil
		}
		s.mu.Unlock()
		for _, peer := range peers {
			peer.close()
		}
		s.wg.Wait()
	})
	return nil
}

func (s *ConnectedUDPSocket) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}

func (s *ConnectedUDPSocket) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.readDeadline = t
	if s.readDeadlineCh != nil {
		close(s.readDeadlineCh)
	}
	s.readDeadlineCh = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *ConnectedUDPSocket) SetWriteDeadline(time.Time) error {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	return nil
}

func (s *ConnectedUDPSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, _, addr, err := s.ReadMsgUDPAddrPort(p, nil)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(addr), nil
}

func (s *ConnectedUDPSocket) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, _, _, addr, err := s.ReadMsgUDPAddrPort(b, nil)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(addr), nil
}

func (s *ConnectedUDPSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, _, _, addr, err := s.ReadMsgUDPAddrPort(b, nil)
	return n, addr, err
}

func (s *ConnectedUDPSocket) ReadMsgUDPAddrPort(b, _ []byte) (int, int, int, netip.AddrPort, error) {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
		}
		deadline := s.readDeadline
		deadlineCh := s.readDeadlineCh
		s.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !deadline.IsZero() {
			remaining := deadline.Sub(s.now())
			if remaining <= 0 {
				return 0, 0, 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(remaining)
			timerC = timer.C
		}

		select {
		case pkt := <-s.ingress:
			if timer != nil {
				timer.Stop()
			}
			n := copy(b, pkt.data)
			flags := 0
			if pkt.truncated || len(pkt.data) > len(b) {
				flags = connectedUDPTruncatedFlag
			}
			return n, 0, flags, pkt.remote, nil
		case <-s.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
		case <-timerC:
			return 0, 0, 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		case <-deadlineCh:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (s *ConnectedUDPSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	remote, ok := addrPortKey(addr)
	if !ok {
		return 0, errConnectedUDPAddress
	}
	return s.WriteToUDPAddrPort(p, remote)
}

func (s *ConnectedUDPSocket) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if addr == nil {
		return 0, errConnectedUDPAddress
	}
	return s.WriteTo(b, addr)
}

func (s *ConnectedUDPSocket) isClosed() bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	return closed
}

func (s *ConnectedUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if !addr.IsValid() || addr.Port() == 0 {
		return 0, errConnectedUDPAddress
	}
	remote := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	peer, err := s.ensurePeer(remote)
	if err != nil {
		return 0, err
	}
	n, writeErr := peer.conn.Write(b)
	if writeErr != nil {
		s.dropPeerEntry(remote, peer)
		if s.isClosed() {
			return 0, net.ErrClosed
		}
		// Never leak a single per-peer socket's net.ErrClosed as a fatal
		// pool-wide closure (SSU2Manager.egressLoop treats net.ErrClosed as
		// terminal for the whole UDP transport).
		if errors.Is(writeErr, net.ErrClosed) {
			return 0, errConnectedUDPPeerClosed
		}
		return 0, writeErr
	}
	peer.lastUsed.Store(s.now().UnixNano())
	return n, nil
}

func (s *ConnectedUDPSocket) ensurePeer(remote netip.AddrPort) (*connectedUDPPeer, error) {
	now := s.now()
	nowNano := now.UnixNano()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if existing := s.peers[remote]; existing != nil {
		existing.lastUsed.Store(nowNano)
		s.mu.Unlock()
		return existing, nil
	}
	expired := s.collectIdleLocked(now)
	full := len(s.peers) >= s.maxPeers
	s.mu.Unlock()

	for _, stale := range expired {
		stale.close()
	}
	if full {
		return nil, ErrConnectedUDPPeerLimit
	}

	conn, err := s.dialUDP(remote)
	if err != nil {
		return nil, err
	}

	peer := &connectedUDPPeer{remote: remote, conn: conn}
	peer.lastUsed.Store(s.now().UnixNano())

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		peer.close()
		return nil, net.ErrClosed
	}
	if existing := s.peers[remote]; existing != nil {
		existing.lastUsed.Store(s.now().UnixNano())
		s.mu.Unlock()
		peer.close()
		return existing, nil
	}
	expired = s.collectIdleLocked(s.now())
	if len(s.peers) >= s.maxPeers {
		s.mu.Unlock()
		for _, stale := range expired {
			stale.close()
		}
		peer.close()
		return nil, ErrConnectedUDPPeerLimit
	}
	s.peers[remote] = peer
	s.wg.Add(1)
	s.mu.Unlock()

	for _, stale := range expired {
		stale.close()
	}
	go s.readPeerLoop(peer)
	return peer, nil
}

// +checklocks:s.mu
func (s *ConnectedUDPSocket) collectIdleLocked(now time.Time) []*connectedUDPPeer {
	if s.idleTimeout <= 0 {
		return nil
	}
	var expired []*connectedUDPPeer
	for remote, peer := range s.peers {
		last := time.Unix(0, peer.lastUsed.Load())
		if now.Sub(last) >= s.idleTimeout {
			delete(s.peers, remote)
			expired = append(expired, peer)
		}
	}
	return expired
}

func (s *ConnectedUDPSocket) readPeerLoop(peer *connectedUDPPeer) {
	defer s.wg.Done()
	defer s.dropPeerEntry(peer.remote, peer)

	buf := make([]byte, connectedUDPReadBufferBytes)
	udpConn, isUDP := peer.conn.(*net.UDPConn)
	for {
		var (
			n         int
			truncated bool
			err       error
		)
		if isUDP {
			var flags int
			n, _, flags, _, err = udpConn.ReadMsgUDPAddrPort(buf, nil)
			truncated = flags&(0x20|0x10|0x8000) != 0
		} else {
			n, err = peer.conn.Read(buf)
		}
		if err != nil {
			return
		}
		peer.lastUsed.Store(s.now().UnixNano())
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case s.ingress <- connectedUDPPacket{data: pkt, remote: peer.remote, truncated: truncated}:
		case <-s.done:
			return
		default:
			// UDP delivery is lossy; drop on ingress saturation instead of
			// stalling peer socket cleanup or Close.
		}
	}
}
