package router

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/internal/pool"
)

const (
	defaultConnectedUDPMaxPeers    = 16
	defaultConnectedUDPIdleTimeout = 10 * time.Minute
	defaultConnectedUDPIngressCap  = 256
	maxConnectedUDPRotationPeers   = 4
	connectedUDPReadBufferBytes    = 4096
	connectedUDPSocketBufferBytes  = 1 << 20
	connectedUDPTruncatedFlag      = 0x20
)

// connectedUDPGenSocket extends UDPSocket for outbound-only connected UDP pools
// that support per-peer socket epochs during zero-loss VQUIC session rotation.
type connectedUDPGenSocket interface {
	AcquirePeerGen(remote netip.AddrPort) (uint64, error)
	OpenRotationPeer(remote netip.AddrPort) (uint64, error)
	RetirePeerGen(remote netip.AddrPort, gen uint64)
	ReadBatchGen(b *dataplanessu2.Batch, gens []uint64) (int, error)
	WriteBatchPrefixGen(b *dataplanessu2.Batch, gens []uint64, count int) (int, error)
	WriteToUDPAddrPortGen(b []byte, addr netip.AddrPort, gen uint64) (int, error)
}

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
	remote      netip.AddrPort
	gen         uint64
	conn        net.Conn
	batchWriter *dataplanessu2.ConnectedBatchWriter
	lastUsed    atomic.Int64
	closeOnce   sync.Once
}

func (p *connectedUDPPeer) close() {
	p.closeOnce.Do(func() {
		_ = p.conn.Close()
	})
}

type connectedUDPPeerSlots struct {
	active   *connectedUDPPeer
	rotation *connectedUDPPeer
}

type connectedUDPPacket struct {
	lease     *pool.Lease
	remote    netip.AddrPort
	gen       uint64
	n         int
	truncated bool
}

// ConnectedUDPSocket implements UDPSocket without binding any wildcard
// listening UDP port. Each remote peer is dialed lazily with a connected UDP
// socket (net.DialUDP) bounded by MaxPeers, eliminating OS inbound firewall
// prompts for client-only routers.
type ConnectedUDPSocket struct {
	localAddr    *net.UDPAddr
	dialUDP      func(netip.AddrPort) (net.Conn, error)
	dialCancel   context.CancelFunc
	now          func() time.Time
	peersSnap    atomic.Pointer[map[netip.AddrPort]connectedUDPPeerSlots]
	readTimer    atomic.Pointer[time.Timer]
	ingress      chan connectedUDPPacket
	deadlineWake chan struct{}
	done         chan struct{}

	// +checklocks:mu
	peers map[netip.AddrPort]connectedUDPPeerSlots
	// +checklocks:mu
	rotationCount int

	maxPeers         int
	idleTimeout      time.Duration
	readDeadlineNano atomic.Int64
	nextGen          atomic.Uint64
	mu               sync.Mutex
	closeOnce        sync.Once
	wg               sync.WaitGroup
	closedFlag       atomic.Bool
	nativeDialer     bool
	// +checklocks:mu
	closed bool
}

var (
	_ UDPSocket             = (*ConnectedUDPSocket)(nil)
	_ ssu2BatchCapabilities = (*ConnectedUDPSocket)(nil)
	_ connectedUDPGenSocket = (*ConnectedUDPSocket)(nil)
)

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
	nativeDialer := false
	if dialFn == nil && config.DialUDPWithContext != nil {
		dialWithCtx := config.DialUDPWithContext
		dialFn = func(remote netip.AddrPort) (net.Conn, error) {
			return dialWithCtx(dialCtx, remote)
		}
	}
	if dialFn == nil {
		dialFn = dialNativeConnectedUDP
		nativeDialer = true
	}
	nowFn := config.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	localIP := net.IPv4zero
	if config.IPv6 {
		localIP = net.IPv6unspecified
	}
	s := &ConnectedUDPSocket{
		maxPeers:     maxPeers,
		idleTimeout:  idleTimeout,
		localAddr:    &net.UDPAddr{IP: localIP, Port: 0},
		dialUDP:      dialFn,
		dialCancel:   dialCancel,
		now:          nowFn,
		peers:        make(map[netip.AddrPort]connectedUDPPeerSlots, min(maxPeers, 32)),
		ingress:      make(chan connectedUDPPacket, ingressCap),
		deadlineWake: make(chan struct{}, 1),
		done:         make(chan struct{}),
		nativeDialer: nativeDialer,
	}
	empty := make(map[netip.AddrPort]connectedUDPPeerSlots)
	s.peersSnap.Store(&empty)
	return s, nil
}

// +checklocks:s.mu
func (s *ConnectedUDPSocket) publishPeersLocked() {
	snap := maps.Clone(s.peers)
	s.peersSnap.Store(&snap)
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
	if snap := s.peersSnap.Load(); snap != nil {
		count := 0
		for _, slot := range *snap {
			if slot.active != nil {
				count++
			}
			if slot.rotation != nil {
				count++
			}
		}
		return count
	}
	return 0
}

// AcquirePeerGen ensures an active connected socket exists for remote and
// returns its monotonic socket generation (>= 1).
func (s *ConnectedUDPSocket) AcquirePeerGen(remote netip.AddrPort) (uint64, error) {
	if !remote.IsValid() || remote.Port() == 0 {
		return 0, errConnectedUDPAddress
	}
	canonical := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	peer, err := s.ensurePeer(canonical)
	if err != nil {
		return 0, err
	}
	return peer.gen, nil
}

// OpenRotationPeer opens a second connected UDP socket (fresh ephemeral local
// port) attached to remote for make-before-break VQUIC rotation without
// disturbing the existing active slot. Capped at 2 slots per remote and
// maxConnectedUDPRotationPeers globally.
func (s *ConnectedUDPSocket) OpenRotationPeer(remote netip.AddrPort) (uint64, error) {
	if s.closedFlag.Load() {
		return 0, net.ErrClosed
	}
	if !remote.IsValid() || remote.Port() == 0 {
		return 0, errConnectedUDPAddress
	}
	canonical := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	now := s.now()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	expired := s.collectIdleLocked(now)
	if len(expired) > 0 {
		s.publishPeersLocked()
	}
	slot := s.peers[canonical]
	if slot.active != nil && (slot.rotation != nil || s.rotationCount >= maxConnectedUDPRotationPeers) {
		s.mu.Unlock()
		for _, stale := range expired {
			stale.close()
		}
		return 0, ErrConnectedUDPPeerLimit
	}
	if slot.active == nil && len(s.peers) >= s.maxPeers {
		s.mu.Unlock()
		for _, stale := range expired {
			stale.close()
		}
		return 0, ErrConnectedUDPPeerLimit
	}
	s.mu.Unlock()
	for _, stale := range expired {
		stale.close()
	}

	conn, err := s.dialUDP(canonical)
	if err != nil {
		return 0, err
	}
	peer := &connectedUDPPeer{
		remote:      canonical,
		gen:         s.nextGen.Add(1),
		conn:        conn,
		batchWriter: dataplanessu2.NewConnectedBatchWriter(conn),
	}
	peer.lastUsed.Store(s.now().UnixNano())

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		peer.close()
		return 0, net.ErrClosed
	}
	expired = s.collectIdleLocked(s.now())
	slot = s.peers[canonical]
	switch {
	case slot.active == nil:
		if len(s.peers) >= s.maxPeers {
			if len(expired) > 0 {
				s.publishPeersLocked()
			}
			s.mu.Unlock()
			for _, stale := range expired {
				stale.close()
			}
			peer.close()
			return 0, ErrConnectedUDPPeerLimit
		}
		slot.active = peer
		s.peers[canonical] = slot
	case slot.rotation == nil && s.rotationCount < maxConnectedUDPRotationPeers:
		slot.rotation = peer
		s.peers[canonical] = slot
		s.rotationCount++
	default:
		if len(expired) > 0 {
			s.publishPeersLocked()
		}
		s.mu.Unlock()
		for _, stale := range expired {
			stale.close()
		}
		peer.close()
		return 0, ErrConnectedUDPPeerLimit
	}
	s.publishPeersLocked()
	s.wg.Add(1)
	s.mu.Unlock()

	for _, stale := range expired {
		stale.close()
	}
	go s.readPeerLoop(peer)
	return peer.gen, nil
}

// RetirePeerGen closes strictly the socket matching (remote, gen). If the
// active slot is retired while a rotation slot exists, the rotation slot is
// promoted to active and the global rotation budget is released.
func (s *ConnectedUDPSocket) RetirePeerGen(remote netip.AddrPort, gen uint64) {
	if s == nil || !remote.IsValid() || gen == 0 {
		return
	}
	canonical := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	var target *connectedUDPPeer
	s.mu.Lock()
	slot, ok := s.peers[canonical]
	if ok {
		switch {
		case slot.rotation != nil && slot.rotation.gen == gen:
			target = slot.rotation
			slot.rotation = nil
			s.rotationCount = max(s.rotationCount-1, 0)
			s.peers[canonical] = slot
			s.publishPeersLocked()
		case slot.active != nil && slot.active.gen == gen:
			target = slot.active
			if slot.rotation != nil {
				slot.active = slot.rotation
				slot.rotation = nil
				s.rotationCount = max(s.rotationCount-1, 0)
				s.peers[canonical] = slot
			} else {
				delete(s.peers, canonical)
			}
			s.publishPeersLocked()
		}
	}
	s.mu.Unlock()
	if target != nil {
		target.close()
	}
}

// DropPeer closes and removes all connected sockets (active and rotation) for remote if present.
func (s *ConnectedUDPSocket) DropPeer(remote netip.AddrPort) {
	if !remote.IsValid() {
		return
	}
	canonical := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	var active, rotation *connectedUDPPeer
	s.mu.Lock()
	if slot, ok := s.peers[canonical]; ok {
		active = slot.active
		rotation = slot.rotation
		if rotation != nil {
			s.rotationCount = max(s.rotationCount-1, 0)
		}
		delete(s.peers, canonical)
		s.publishPeersLocked()
	}
	s.mu.Unlock()
	if active != nil {
		active.close()
	}
	if rotation != nil {
		rotation.close()
	}
}

func (s *ConnectedUDPSocket) dropPeerEntry(remote netip.AddrPort, target *connectedUDPPeer) {
	s.mu.Lock()
	if slot, ok := s.peers[remote]; ok {
		switch {
		case slot.rotation == target:
			slot.rotation = nil
			s.rotationCount = max(s.rotationCount-1, 0)
			s.peers[remote] = slot
			s.publishPeersLocked()
		case slot.active == target:
			if slot.rotation != nil {
				slot.active = slot.rotation
				slot.rotation = nil
				s.rotationCount = max(s.rotationCount-1, 0)
				s.peers[remote] = slot
			} else {
				delete(s.peers, remote)
			}
			s.publishPeersLocked()
		}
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
	peers := make([]*connectedUDPPeer, 0, len(s.peers)+s.rotationCount)
	for remote, slot := range s.peers {
		if slot.active != nil {
			peers = append(peers, slot.active)
		}
		if slot.rotation != nil {
			peers = append(peers, slot.rotation)
		}
		delete(s.peers, remote)
	}
	s.rotationCount = 0
	if len(peers) > 0 {
		s.publishPeersLocked()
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
		s.closedFlag.Store(true)
		if s.dialCancel != nil {
			s.dialCancel()
		}
		s.mu.Lock()
		s.closed = true
		close(s.done)
		peers := make([]*connectedUDPPeer, 0, len(s.peers)+s.rotationCount)
		for remote, slot := range s.peers {
			if slot.active != nil {
				peers = append(peers, slot.active)
			}
			if slot.rotation != nil {
				peers = append(peers, slot.rotation)
			}
			delete(s.peers, remote)
		}
		s.rotationCount = 0
		s.publishPeersLocked()
		s.mu.Unlock()
		for _, peer := range peers {
			peer.close()
		}
		s.wg.Wait()
		for {
			select {
			case pkt := <-s.ingress:
				pkt.lease.Release()
			default:
				if t := s.readTimer.Swap(nil); t != nil {
					t.Stop()
				}
				return
			}
		}
	})
	return nil
}

func (s *ConnectedUDPSocket) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}

func (s *ConnectedUDPSocket) SetReadDeadline(t time.Time) error {
	if s.closedFlag.Load() {
		return net.ErrClosed
	}
	if t.IsZero() {
		s.readDeadlineNano.Store(0)
	} else {
		s.readDeadlineNano.Store(cmp.Or(t.UnixNano(), int64(1)))
	}
	select {
	case s.deadlineWake <- struct{}{}:
	default:
	}
	return nil
}

func (s *ConnectedUDPSocket) SetWriteDeadline(time.Time) error {
	if s.closedFlag.Load() {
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

func deliverConnectedUDPPacket(b []byte, pkt connectedUDPPacket) (int, int, int, netip.AddrPort, error) {
	var n int
	flags := 0
	if pkt.lease != nil {
		if data, ok := pkt.lease.Bytes(pkt.n); ok {
			n = copy(b, data)
			if pkt.truncated || len(data) > len(b) {
				flags = connectedUDPTruncatedFlag
			}
		}
		pkt.lease.Release()
	} else if pkt.truncated {
		flags = connectedUDPTruncatedFlag
	}
	return n, 0, flags, pkt.remote, nil
}

func (s *ConnectedUDPSocket) acquireReadTimer(d time.Duration) *time.Timer {
	if t := s.readTimer.Swap(nil); t != nil {
		t.Reset(d)
		return t
	}
	return time.NewTimer(d)
}

func (s *ConnectedUDPSocket) releaseReadTimer(t *time.Timer) {
	if t == nil {
		return
	}
	t.Stop()
	s.readTimer.CompareAndSwap(nil, t)
}

func (s *ConnectedUDPSocket) ReadMsgUDPAddrPort(b, _ []byte) (int, int, int, netip.AddrPort, error) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			s.releaseReadTimer(timer)
		}
	}()

	for {
		if s.closedFlag.Load() {
			return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
		}
		dlNano := s.readDeadlineNano.Load()
		var remaining time.Duration
		if dlNano != 0 {
			remaining = time.Duration(dlNano - s.now().UnixNano())
			if remaining <= 0 {
				return 0, 0, 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
		}

		// Non-blocking fast path when an inbound datagram is already queued.
		select {
		case pkt := <-s.ingress:
			return deliverConnectedUDPPacket(b, pkt)
		case <-s.done:
			return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
		default:
		}

		var timerC <-chan time.Time
		if dlNano != 0 {
			if timer == nil {
				timer = s.acquireReadTimer(remaining)
			} else {
				timer.Reset(remaining)
			}
			timerC = timer.C
		} else if timer != nil {
			timer.Stop()
		}

		select {
		case pkt := <-s.ingress:
			return deliverConnectedUDPPacket(b, pkt)
		case <-s.done:
			return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
		case <-timerC:
			return 0, 0, 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		case <-s.deadlineWake:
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

func (s *ConnectedUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return s.WriteToUDPAddrPortGen(b, addr, 0)
}

// WriteToUDPAddrPortGen writes b to the connected socket for (addr, gen). When
// gen == 0 it lazily dials/uses the active slot; when gen != 0 it fails closed
// with errConnectedUDPPeerClosed if that generation has been retired.
func (s *ConnectedUDPSocket) WriteToUDPAddrPortGen(b []byte, addr netip.AddrPort, gen uint64) (int, error) {
	if !addr.IsValid() || addr.Port() == 0 {
		return 0, errConnectedUDPAddress
	}
	remote := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	peer, err := s.resolvePeerForWrite(remote, gen)
	if err != nil {
		return 0, err
	}
	n, writeErr := peer.conn.Write(b)
	if writeErr != nil {
		s.dropPeerEntry(remote, peer)
		if s.closedFlag.Load() {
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

func (s *ConnectedUDPSocket) resolvePeerForWrite(remote netip.AddrPort, gen uint64) (*connectedUDPPeer, error) {
	if gen == 0 {
		return s.ensurePeer(remote)
	}
	if s.closedFlag.Load() {
		return nil, net.ErrClosed
	}
	if snap := s.peersSnap.Load(); snap != nil {
		slot := (*snap)[remote]
		if slot.active != nil && slot.active.gen == gen {
			return slot.active, nil
		}
		if slot.rotation != nil && slot.rotation.gen == gen {
			return slot.rotation, nil
		}
	}
	return nil, errConnectedUDPPeerClosed
}

// KernelDrops reports kernel receive-queue drop accounting (not tracked on
// per-peer connected sockets).
func (s *ConnectedUDPSocket) KernelDrops() uint64 { return 0 }

// KernelDropAccounting reports whether kernel drop accounting is enabled.
func (s *ConnectedUDPSocket) KernelDropAccounting() bool { return false }

// VectorIOEnabled reports whether per-peer connected sockets use Linux
// sendmmsg/GSO batch I/O.
func (s *ConnectedUDPSocket) VectorIOEnabled() bool {
	return s != nil && s.nativeDialer && dataplanessu2.KernelVectorSupported()
}

func deliverConnectedUDPBatchSlot(slot *dataplanessu2.Datagram, pkt connectedUDPPacket) bool {
	truncated := pkt.truncated
	slot.Len = 0
	slot.Addr = pkt.remote
	slot.Zone = 0
	if pkt.lease != nil {
		if data, ok := pkt.lease.Bytes(pkt.n); ok {
			slot.Len = copy(slot.Data, data)
			if len(data) > len(slot.Data) {
				truncated = true
			}
		}
		pkt.lease.Release()
	}
	return truncated
}

// ReadBatch receives one or more queued inbound datagrams across connected
// peer sockets into b without per-datagram syscall overhead.
func (s *ConnectedUDPSocket) ReadBatch(b *dataplanessu2.Batch) (int, error) {
	return s.ReadBatchGen(b, nil)
}

// ReadBatchGen receives one or more queued inbound datagrams across connected
// peer sockets into b and records each packet's originating socket generation
// in gens when len(gens) > i.
func (s *ConnectedUDPSocket) ReadBatchGen(b *dataplanessu2.Batch, gens []uint64) (int, error) {
	if s == nil || b == nil {
		return 0, dataplanessu2.ErrInvalidBatch
	}
	packets := b.Packets()
	if len(packets) == 0 {
		return 0, dataplanessu2.ErrInvalidBatch
	}
	for i := range packets {
		if len(packets[i].Data) == 0 || len(packets[i].Data) > dataplanessu2.MaxDatagramSize {
			return 0, dataplanessu2.ErrInvalidDatagram
		}
		packets[i].Len = 0
		if i < len(gens) {
			gens[i] = 0
		}
	}

	var timer *time.Timer
	defer func() {
		if timer != nil {
			s.releaseReadTimer(timer)
		}
	}()

	var first connectedUDPPacket
	for {
		if s.closedFlag.Load() {
			return 0, net.ErrClosed
		}
		dlNano := s.readDeadlineNano.Load()
		var remaining time.Duration
		if dlNano != 0 {
			remaining = time.Duration(dlNano - s.now().UnixNano())
			if remaining <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
		}

		select {
		case first = <-s.ingress:
			goto drain
		case <-s.done:
			return 0, net.ErrClosed
		default:
		}

		var timerC <-chan time.Time
		if dlNano != 0 {
			if timer == nil {
				timer = s.acquireReadTimer(remaining)
			} else {
				timer.Reset(remaining)
			}
			timerC = timer.C
		} else if timer != nil {
			timer.Stop()
		}

		select {
		case first = <-s.ingress:
			goto drain
		case <-s.done:
			return 0, net.ErrClosed
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		case <-s.deadlineWake:
		}
	}

drain:
	truncated := deliverConnectedUDPBatchSlot(&packets[0], first)
	if len(gens) > 0 {
		gens[0] = first.gen
	}
	count := 1
	for count < len(packets) {
		select {
		case pkt := <-s.ingress:
			if deliverConnectedUDPBatchSlot(&packets[count], pkt) {
				truncated = true
			}
			if count < len(gens) {
				gens[count] = pkt.gen
			}
			count++
		default:
			if truncated {
				return count, dataplanessu2.ErrDatagramTruncated
			}
			return count, nil
		}
	}
	if truncated {
		return count, dataplanessu2.ErrDatagramTruncated
	}
	return count, nil
}

// WriteBatchPrefix transmits the first count datagrams in b by grouping
// consecutive same-peer runs over each peer's ConnectedBatchWriter.
func (s *ConnectedUDPSocket) WriteBatchPrefix(b *dataplanessu2.Batch, count int) (int, error) {
	return s.WriteBatchPrefixGen(b, nil, count)
}

// WriteBatchPrefixGen transmits the first count datagrams in b by grouping
// consecutive runs sharing both remote and socket generation so active and
// draining rotation sockets never mix packets.
func (s *ConnectedUDPSocket) WriteBatchPrefixGen(b *dataplanessu2.Batch, gens []uint64, count int) (int, error) {
	if s == nil || b == nil {
		return 0, dataplanessu2.ErrInvalidBatch
	}
	packets := b.Packets()
	if count < 1 || count > len(packets) {
		return 0, dataplanessu2.ErrInvalidBatch
	}
	var remotes [dataplanessu2.MaxBatch]netip.AddrPort
	for i := range count {
		pkt := &packets[i]
		if pkt.Len < 0 || pkt.Len > len(pkt.Data) || pkt.Len > dataplanessu2.MaxDatagramSize {
			return 0, dataplanessu2.ErrInvalidDatagram
		}
		if !pkt.Addr.IsValid() || pkt.Addr.Port() == 0 {
			return 0, errConnectedUDPAddress
		}
		remotes[i] = netip.AddrPortFrom(pkt.Addr.Addr().Unmap(), pkt.Addr.Port())
	}
	genAt := func(i int) uint64 {
		if i < len(gens) {
			return gens[i]
		}
		return 0
	}

	written := 0
	for runStart := 0; runStart < count; {
		remote := remotes[runStart]
		gen := genAt(runStart)
		runEnd := runStart + 1
		for runEnd < count && remotes[runEnd] == remote && genAt(runEnd) == gen {
			runEnd++
		}
		peer, err := s.resolvePeerForWrite(remote, gen)
		if err != nil {
			if gen != 0 && errors.Is(err, errConnectedUDPPeerClosed) {
				// Retired rotation slot: drop this run without aborting
				// subsequent packets for healthy sessions in the same batch.
				runStart = runEnd
				continue
			}
			return written, err
		}
		n, writeErr := peer.batchWriter.WriteBatchRange(b, runStart, runEnd)
		written += n
		if n > 0 {
			peer.lastUsed.Store(s.now().UnixNano())
		}
		if writeErr != nil {
			s.dropPeerEntry(remote, peer)
			if s.closedFlag.Load() {
				return written, net.ErrClosed
			}
			if errors.Is(writeErr, net.ErrClosed) {
				if gen != 0 {
					runStart = runEnd
					continue
				}
				return written, errConnectedUDPPeerClosed
			}
			return written, writeErr
		}
		runStart = runEnd
	}
	return written, nil
}

func (s *ConnectedUDPSocket) ensurePeer(remote netip.AddrPort) (*connectedUDPPeer, error) {
	if s.closedFlag.Load() {
		return nil, net.ErrClosed
	}
	if snap := s.peersSnap.Load(); snap != nil {
		if existing := (*snap)[remote].active; existing != nil {
			return existing, nil
		}
	}

	now := s.now()
	nowNano := now.UnixNano()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if existing := s.peers[remote].active; existing != nil {
		existing.lastUsed.Store(nowNano)
		s.mu.Unlock()
		return existing, nil
	}
	expired := s.collectIdleLocked(now)
	if len(expired) > 0 {
		s.publishPeersLocked()
	}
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

	peer := &connectedUDPPeer{
		remote:      remote,
		gen:         s.nextGen.Add(1),
		conn:        conn,
		batchWriter: dataplanessu2.NewConnectedBatchWriter(conn),
	}
	peer.lastUsed.Store(s.now().UnixNano())

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		peer.close()
		return nil, net.ErrClosed
	}
	if existing := s.peers[remote].active; existing != nil {
		existing.lastUsed.Store(s.now().UnixNano())
		s.mu.Unlock()
		peer.close()
		return existing, nil
	}
	expired = s.collectIdleLocked(s.now())
	if len(s.peers) >= s.maxPeers {
		if len(expired) > 0 {
			s.publishPeersLocked()
		}
		s.mu.Unlock()
		for _, stale := range expired {
			stale.close()
		}
		peer.close()
		return nil, ErrConnectedUDPPeerLimit
	}
	slot := s.peers[remote]
	slot.active = peer
	s.peers[remote] = slot
	s.publishPeersLocked()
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
	for remote, slot := range s.peers {
		activeExpired := slot.active != nil && now.Sub(time.Unix(0, slot.active.lastUsed.Load())) >= s.idleTimeout
		rotExpired := slot.rotation != nil && now.Sub(time.Unix(0, slot.rotation.lastUsed.Load())) >= s.idleTimeout
		if !activeExpired && !rotExpired {
			continue
		}
		if rotExpired {
			expired = append(expired, slot.rotation)
			slot.rotation = nil
			s.rotationCount = max(s.rotationCount-1, 0)
		}
		if activeExpired {
			expired = append(expired, slot.active)
			if slot.rotation != nil {
				slot.active = slot.rotation
				slot.rotation = nil
				s.rotationCount = max(s.rotationCount-1, 0)
			} else {
				slot.active = nil
			}
		}
		if slot.active == nil && slot.rotation == nil {
			delete(s.peers, remote)
		} else {
			s.peers[remote] = slot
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
		var lease *pool.Lease
		if n > 0 {
			var ok bool
			lease, ok = pool.AcquireLease(n)
			if !ok {
				continue
			}
			dst, ok := lease.Bytes(n)
			if !ok {
				lease.Release()
				continue
			}
			copy(dst, buf[:n])
		}
		select {
		case s.ingress <- connectedUDPPacket{lease: lease, remote: peer.remote, gen: peer.gen, n: n, truncated: truncated}:
		case <-s.done:
			lease.Release()
			return
		default:
			// UDP delivery is lossy; drop on ingress saturation instead of
			// stalling peer socket cleanup or Close.
			lease.Release()
		}
	}
}
