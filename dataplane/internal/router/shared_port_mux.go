package router

import (
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/ntcp2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
)

const (
	sharedTCPPeekTimeout        = 5 * time.Second
	sharedTCPMaxClassifyWorkers = 128
	sharedTCPAcceptQueue        = 128
	sharedTCPMaxClientHelloRec  = 16384
	sharedUDPRouteQueue         = 2048
	sharedUDPMaxVQUICCIDs       = 8192
	sharedUDPVQUICCIDTTL        = 15 * time.Minute
	sharedUDPMaxPacketBytes     = 4096
)

var (
	errSharedStreamProtocol = errors.New("router: invalid shared stream protocol")
	errSharedStreamKey      = errors.New("router: shared stream route requires 32-byte static key")
	errSharedNTCP2Identity  = errors.New("router: shared NTCP2 route requires router hash and IV")
	errSharedUDPProtocol    = errors.New("router: invalid shared UDP protocol")
	errSharedVQUICKey       = errors.New("router: shared VQUIC route requires 32-byte static key")
	errSharedSSU2Matcher    = errors.New("router: shared SSU2 route requires packet matcher")
	errSharedNilUDPAddr     = errors.New("router: nil UDP address")
)

// StreamProtocolKind identifies a TCP transport sharing a single stream listener.
type StreamProtocolKind uint8

const (
	StreamProtocolNTCP2 StreamProtocolKind = iota + 1
	StreamProtocolVTLS
)

// UDPProtocolKind identifies a UDP transport sharing a single datagram socket.
type UDPProtocolKind uint8

const (
	UDPProtocolSSU2 UDPProtocolKind = iota + 1
	UDPProtocolVQUIC
)

// StreamPortRoute registers one TCP transport context (VTLS or NTCP2) on a
// potentially shared TCP port across multiple network IDs.
type StreamPortRoute struct {
	Endpoint      Endpoint
	ShareGroup    string
	Protocol      StreamProtocolKind
	NetworkID     uint8
	StaticPrivate []byte
	RouterHash    []byte
	StaticIV      []byte
	ShortID       [veil.ShortIDSize]byte
	Fallback      bool
}

// UDPPortRoute registers one UDP transport context (VQUIC or SSU2) on a
// potentially shared UDP port across multiple network IDs.
type UDPPortRoute struct {
	Endpoint      Endpoint
	ShareGroup    string
	Protocol      UDPProtocolKind
	NetworkID     uint8
	StaticPrivate []byte
	ShortID       [veil.ShortIDSize]byte
	MatchPacket   func(packet []byte, remote netip.AddrPort) bool
	Fallback      bool
}

// SharedPortSocketRuntime is an optional SocketRuntime extension allowing
// multiple transports (VTLS + NTCP2 on TCP, VQUIC + SSU2 on UDP) and multiple
// network IDs to share one OS TCP port and one OS UDP port.
type SharedPortSocketRuntime interface {
	SocketRuntime
	ListenStreamRoute(context.Context, StreamPortRoute) (net.Listener, error)
	ListenUDPRoute(context.Context, UDPPortRoute) (UDPSocket, error)
}

// SharedPortMux multiplexes multiple IVNP network contexts and transport
// protocols over shared TCP and UDP OS sockets.
type SharedPortMux struct {
	base SocketRuntime

	mu sync.Mutex
	// +checklocks:mu
	streams map[string]*sharedStreamBinding
	// +checklocks:mu
	udps map[string]*sharedUDPBinding
}

var _ SocketRuntime = (*SharedPortMux)(nil)
var _ OutboundUDPSocketRuntime = (*SharedPortMux)(nil)
var _ SharedPortSocketRuntime = (*SharedPortMux)(nil)

// NewSharedPortMux wraps base (defaulting to NativeSocketRuntime) with
// single-port multi-transport and multi-networkID demultiplexing.
func NewSharedPortMux(base SocketRuntime) *SharedPortMux {
	if base == nil {
		base = &NativeSocketRuntime{}
	}
	return &SharedPortMux{
		base:    base,
		streams: make(map[string]*sharedStreamBinding),
		udps:    make(map[string]*sharedUDPBinding),
	}
}

func (m *SharedPortMux) ListenStream(ctx context.Context, endpoint Endpoint) (net.Listener, error) {
	return m.base.ListenStream(ctx, endpoint)
}

func (m *SharedPortMux) DialStream(ctx context.Context, endpoint Endpoint) (net.Conn, error) {
	return m.base.DialStream(ctx, endpoint)
}

func (m *SharedPortMux) ListenUDP(ctx context.Context, endpoint Endpoint) (UDPSocket, error) {
	return m.base.ListenUDP(ctx, endpoint)
}

func (m *SharedPortMux) OpenOutboundUDP(ctx context.Context, cfg ConnectedUDPSocketConfig) (UDPSocket, error) {
	if outbound, ok := m.base.(OutboundUDPSocketRuntime); ok {
		return outbound.OpenOutboundUDP(ctx, cfg)
	}
	return NewConnectedUDPSocket(cfg)
}

// ListenStreamRoute binds or attaches to a shared TCP listener for route.
// Routes targeting the same explicit port, or sharing the same non-empty
// ShareGroup (including ephemeral ":0" binds), share one OS listener.
func (m *SharedPortMux) ListenStreamRoute(ctx context.Context, route StreamPortRoute) (net.Listener, error) {
	key, shareable := sharedBindKey("tcp", route.Endpoint, route.ShareGroup)
	if !shareable {
		return m.base.ListenStream(ctx, route.Endpoint)
	}
	virtual, err := newSharedStreamListener(route)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	binding := m.streams[key]
	if binding != nil {
		if binding.addRoute(virtual) {
			m.mu.Unlock()
			return virtual, nil
		}
		delete(m.streams, key)
	}
	m.mu.Unlock()

	rawLn, err := m.base.ListenStream(ctx, route.Endpoint)
	if err != nil {
		virtual.wipeSensitive()
		return nil, err
	}

	m.mu.Lock()
	if existing := m.streams[key]; existing != nil && existing.addRoute(virtual) {
		m.mu.Unlock()
		_ = rawLn.Close()
		return virtual, nil
	}
	binding = newSharedStreamBinding(m, key, rawLn)
	binding.addRoute(virtual)
	m.streams[key] = binding
	m.mu.Unlock()

	go binding.acceptLoop()
	return virtual, nil
}

// ListenUDPRoute binds or attaches to a shared UDP socket for route.
// Routes targeting the same explicit port, or sharing the same non-empty
// ShareGroup (including ephemeral ":0" binds), share one OS UDP socket.
func (m *SharedPortMux) ListenUDPRoute(ctx context.Context, route UDPPortRoute) (UDPSocket, error) {
	key, shareable := sharedBindKey("udp", route.Endpoint, route.ShareGroup)
	if !shareable {
		return m.base.ListenUDP(ctx, route.Endpoint)
	}
	virtual, err := newSharedUDPSocket(route)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	binding := m.udps[key]
	if binding != nil {
		if binding.addRoute(virtual) {
			m.mu.Unlock()
			return virtual, nil
		}
		delete(m.udps, key)
	}
	m.mu.Unlock()

	rawSock, err := m.base.ListenUDP(ctx, route.Endpoint)
	if err != nil {
		virtual.wipeSensitive()
		return nil, err
	}

	m.mu.Lock()
	if existing := m.udps[key]; existing != nil && existing.addRoute(virtual) {
		m.mu.Unlock()
		_ = rawSock.Close()
		return virtual, nil
	}
	binding = newSharedUDPBinding(m, key, rawSock)
	binding.addRoute(virtual)
	m.udps[key] = binding
	m.mu.Unlock()

	go binding.readLoop()
	return virtual, nil
}

func (m *SharedPortMux) detachStreamBinding(key string, binding *sharedStreamBinding) {
	m.mu.Lock()
	if m.streams[key] == binding {
		delete(m.streams, key)
	}
	m.mu.Unlock()
}

func (m *SharedPortMux) detachUDPBinding(key string, binding *sharedUDPBinding) {
	m.mu.Lock()
	if m.udps[key] == binding {
		delete(m.udps, key)
	}
	m.mu.Unlock()
}

func sharedBindKey(family string, endpoint Endpoint, shareGroup string) (string, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint.Address))
	if err != nil {
		return "", false
	}
	normHost := canonicalBindHost(host)
	netScope := family
	if normHost == "" && endpoint.Network != "" {
		netScope = strings.ToLower(strings.TrimSpace(endpoint.Network))
	}
	if portStr == "" || portStr == "0" {
		group := strings.TrimSpace(shareGroup)
		if group == "" {
			return "", false
		}
		return "group:" + group + "|" + netScope + "|" + normHost, true
	}
	return "addr:" + netScope + "|" + normHost + ":" + portStr, true
}

func canonicalBindHost(host string) string {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(trimmed)
}

// --- Shared TCP Stream Multiplexer ---

type sharedStreamBinding struct {
	mux   *SharedPortMux
	key   string
	raw   net.Listener
	slots chan struct{}

	mu sync.RWMutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	routes []*sharedStreamListener
}

func newSharedStreamBinding(mux *SharedPortMux, key string, raw net.Listener) *sharedStreamBinding {
	return &sharedStreamBinding{
		mux:   mux,
		key:   key,
		raw:   raw,
		slots: make(chan struct{}, sharedTCPMaxClassifyWorkers),
	}
}

func (b *sharedStreamBinding) addRoute(route *sharedStreamListener) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	route.binding = b
	route.addr = b.raw.Addr()
	b.routes = append(b.routes, route)
	return true
}

func (b *sharedStreamBinding) removeRoute(route *sharedStreamListener) {
	b.mu.Lock()
	idx := slices.Index(b.routes, route)
	if idx >= 0 {
		b.routes = slices.Delete(b.routes, idx, idx+1)
	}
	shouldClose := !b.closed && len(b.routes) == 0
	if shouldClose {
		b.closed = true
	}
	b.mu.Unlock()

	if shouldClose {
		b.mux.detachStreamBinding(b.key, b)
		_ = b.raw.Close()
	}
}

func (b *sharedStreamBinding) acceptLoop() {
	for {
		conn, err := b.raw.Accept()
		if err != nil {
			b.failAllRoutes(err)
			return
		}
		select {
		case b.slots <- struct{}{}:
			go func() {
				defer func() { <-b.slots }()
				b.classifyAndDispatch(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (b *sharedStreamBinding) failAllRoutes(err error) {
	b.mu.Lock()
	b.closed = true
	routes := slices.Clone(b.routes)
	b.routes = nil
	b.mu.Unlock()

	b.mux.detachStreamBinding(b.key, b)
	for _, route := range routes {
		route.failAccept(err)
	}
}

func (b *sharedStreamBinding) classifyAndDispatch(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(sharedTCPPeekTimeout))
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return
	}

	isTLSRecord := hdr[0] == veil.TLSRecordHandshake &&
		hdr[1] == 0x03 &&
		(hdr[2] == 0x01 || hdr[2] == 0x03)

	if isTLSRecord {
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 0 && recLen <= sharedTCPMaxClientHelloRec {
			full := make([]byte, 5+recLen)
			copy(full[:5], hdr[:])
			if _, err := io.ReadFull(conn, full[5:]); err != nil {
				_ = conn.Close()
				return
			}
			_ = conn.SetReadDeadline(time.Time{})
			if target := b.matchTLSClientHello(full[5:], full); target != nil {
				target.enqueue(&prefixedConn{Conn: conn, prefix: full})
				return
			}
			_ = conn.Close()
			return
		}
	}

	var buf [ntcp2.SessionRequestCiphertextLen]byte
	copy(buf[:5], hdr[:])
	if _, err := io.ReadFull(conn, buf[5:]); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if target := b.matchNTCP2OrFallback(buf[:]); target != nil {
		target.enqueue(&prefixedConn{Conn: conn, prefix: append([]byte(nil), buf[:]...)})
		return
	}
	_ = conn.Close()
}

func (b *sharedStreamBinding) matchTLSClientHello(payload, fullRecord []byte) *sharedStreamListener {
	parsedCH, parseErr := veil.ParseClientHello(payload)
	canAuthVTLS := parseErr == nil &&
		parsedCH.SupportsTLS13 &&
		parsedCH.HasKeyShareX25519 &&
		len(parsedCH.LegacySessionID) == veil.AuthTokenSize

	var token [veil.AuthTokenSize]byte
	if canAuthVTLS {
		copy(token[:], parsedCH.LegacySessionID)
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	var fallbackRoute *sharedStreamListener
	if canAuthVTLS {
		for _, route := range b.routes {
			if route.protocol != StreamProtocolVTLS {
				continue
			}
			if fallbackRoute == nil || (route.fallback && !fallbackRoute.fallback) {
				fallbackRoute = route
			}
			if route.staticKey == nil {
				continue
			}
			claims, authKey, err := veil.OpenAuthToken(
				route.staticKey,
				parsedCH.KeyShareX25519[:],
				parsedCH.Random[:],
				[]byte(parsedCH.SNI),
				veil.LabelVTLSAuth,
				token,
			)
			clear(authKey[:])
			if err == nil && claims.Version == veil.ProtocolVersion && claims.NetworkID == route.networkID && claims.ShortID == route.shortID {
				return route
			}
		}
	} else {
		for _, route := range b.routes {
			if route.protocol != StreamProtocolVTLS {
				continue
			}
			preferFallback := fallbackRoute == nil || (route.fallback && !fallbackRoute.fallback)
			if preferFallback {
				fallbackRoute = route
			}
		}
	}

	// Guard against the ~1e-7 case where random NTCP2 AES-CBC ciphertext begins with 0x16 0x03 (0x01|0x03).
	if len(fullRecord) >= ntcp2.SessionRequestCiphertextLen {
		hdr64 := fullRecord[:ntcp2.SessionRequestCiphertextLen]
		for _, route := range b.routes {
			if route.protocol != StreamProtocolNTCP2 {
				continue
			}
			if ntcp2.ProbeSessionRequestHeader(hdr64, route.staticPrivate, route.routerHash, route.staticIV, route.networkID) {
				return route
			}
		}
	}
	return fallbackRoute
}

func (b *sharedStreamBinding) matchNTCP2OrFallback(hdr64 []byte) *sharedStreamListener {
	b.mu.RLock()
	defer b.mu.RUnlock()

	var fallbackRoute *sharedStreamListener
	for _, route := range b.routes {
		switch route.protocol {
		case StreamProtocolNTCP2:
			if ntcp2.ProbeSessionRequestHeader(hdr64, route.staticPrivate, route.routerHash, route.staticIV, route.networkID) {
				return route
			}
		case StreamProtocolVTLS:
			if fallbackRoute == nil || (route.fallback && !fallbackRoute.fallback) {
				fallbackRoute = route
			}
		}
	}
	return fallbackRoute
}

type sharedStreamListener struct {
	protocol      StreamProtocolKind
	networkID     uint8
	staticPrivate []byte
	staticKey     *ecdh.PrivateKey
	routerHash    []byte
	staticIV      []byte
	shortID       [veil.ShortIDSize]byte
	fallback      bool

	binding *sharedStreamBinding
	addr    net.Addr

	acceptCh chan net.Conn
	closeCh  chan struct{}
	close    sync.Once

	errMu sync.Mutex
	// +checklocks:errMu
	acceptErr error
}

func newSharedStreamListener(route StreamPortRoute) (*sharedStreamListener, error) {
	if route.Protocol != StreamProtocolNTCP2 && route.Protocol != StreamProtocolVTLS {
		return nil, errSharedStreamProtocol
	}
	if len(route.StaticPrivate) != 32 {
		return nil, errSharedStreamKey
	}
	privCopy := append([]byte(nil), route.StaticPrivate...)
	var staticKey *ecdh.PrivateKey
	if route.Protocol == StreamProtocolVTLS {
		var err error
		staticKey, err = ecdh.X25519().NewPrivateKey(privCopy)
		if err != nil {
			clear(privCopy)
			return nil, err
		}
	}
	if route.Protocol == StreamProtocolNTCP2 && (len(route.RouterHash) != 32 || len(route.StaticIV) != 16) {
		clear(privCopy)
		return nil, errSharedNTCP2Identity
	}
	return &sharedStreamListener{
		protocol:      route.Protocol,
		networkID:     route.NetworkID,
		staticPrivate: privCopy,
		staticKey:     staticKey,
		routerHash:    append([]byte(nil), route.RouterHash...),
		staticIV:      append([]byte(nil), route.StaticIV...),
		shortID:       route.ShortID,
		fallback:      route.Fallback,
		acceptCh:      make(chan net.Conn, sharedTCPAcceptQueue),
		closeCh:       make(chan struct{}),
	}, nil
}

func (l *sharedStreamListener) enqueue(conn net.Conn) {
	select {
	case <-l.closeCh:
		_ = conn.Close()
	case l.acceptCh <- conn:
	default:
		_ = conn.Close()
	}
}

func (l *sharedStreamListener) failAccept(err error) {
	l.errMu.Lock()
	if l.acceptErr == nil {
		l.acceptErr = err
	}
	l.errMu.Unlock()
	l.close.Do(func() {
		close(l.closeCh)
		l.drainQueue()
		l.wipeSensitive()
	})
}

func (l *sharedStreamListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.acceptCh:
		return conn, nil
	case <-l.closeCh:
		l.errMu.Lock()
		err := l.acceptErr
		l.errMu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
}

func (l *sharedStreamListener) Close() error {
	l.close.Do(func() {
		if l.binding != nil {
			l.binding.removeRoute(l)
		}
		close(l.closeCh)
		l.drainQueue()
		l.wipeSensitive()
	})
	return nil
}

func (l *sharedStreamListener) Addr() net.Addr { return l.addr }

func (l *sharedStreamListener) drainQueue() {
	for {
		select {
		case conn := <-l.acceptCh:
			_ = conn.Close()
		default:
			return
		}
	}
}

func (l *sharedStreamListener) wipeSensitive() {
	clear(l.staticPrivate)
	l.staticKey = nil
	clear(l.routerHash)
	clear(l.staticIV)
	clear(l.shortID[:])
}

type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// --- Shared UDP Datagram Multiplexer ---

type sharedUDPPacket struct {
	data   []byte
	remote netip.AddrPort
}

type vquicCIDEntry struct {
	route    *sharedUDPSocket
	lastUsed int64 // UnixNano
}

type sharedUDPBinding struct {
	mux *SharedPortMux
	key string
	raw UDPSocket

	mu sync.RWMutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	vquicRoutes []*sharedUDPSocket
	// +checklocks:mu
	ssu2Routes []*sharedUDPSocket
	// +checklocks:mu
	vquicByCID map[[dataplanevquic.ConnIDLen]byte]vquicCIDEntry
}

func newSharedUDPBinding(mux *SharedPortMux, key string, raw UDPSocket) *sharedUDPBinding {
	return &sharedUDPBinding{
		mux:        mux,
		key:        key,
		raw:        raw,
		vquicByCID: make(map[[dataplanevquic.ConnIDLen]byte]vquicCIDEntry),
	}
}

func (b *sharedUDPBinding) addRoute(route *sharedUDPSocket) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	route.binding = b
	route.addr = b.raw.LocalAddr()
	switch route.protocol {
	case UDPProtocolVQUIC:
		b.vquicRoutes = append(b.vquicRoutes, route)
	case UDPProtocolSSU2:
		b.ssu2Routes = append(b.ssu2Routes, route)
	}
	return true
}

func (b *sharedUDPBinding) removeRoute(route *sharedUDPSocket) {
	b.mu.Lock()
	switch route.protocol {
	case UDPProtocolVQUIC:
		if idx := slices.Index(b.vquicRoutes, route); idx >= 0 {
			b.vquicRoutes = slices.Delete(b.vquicRoutes, idx, idx+1)
		}
		for cid, entry := range b.vquicByCID {
			if entry.route == route {
				delete(b.vquicByCID, cid)
			}
		}
	case UDPProtocolSSU2:
		if idx := slices.Index(b.ssu2Routes, route); idx >= 0 {
			b.ssu2Routes = slices.Delete(b.ssu2Routes, idx, idx+1)
		}
	}
	shouldClose := !b.closed && len(b.vquicRoutes) == 0 && len(b.ssu2Routes) == 0
	if shouldClose {
		b.closed = true
	}
	b.mu.Unlock()

	if shouldClose {
		b.mux.detachUDPBinding(b.key, b)
		_ = b.raw.Close()
	}
}

func (b *sharedUDPBinding) registerVQUICCID(cid [dataplanevquic.ConnIDLen]byte, route *sharedUDPSocket) {
	nowNano := time.Now().UnixNano()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if _, exists := b.vquicByCID[cid]; !exists && len(b.vquicByCID) >= sharedUDPMaxVQUICCIDs {
		cutoff := nowNano - sharedUDPVQUICCIDTTL.Nanoseconds()
		for k, entry := range b.vquicByCID {
			if entry.lastUsed < cutoff {
				delete(b.vquicByCID, k)
			}
		}
		if len(b.vquicByCID) >= sharedUDPMaxVQUICCIDs {
			var oldestKey [dataplanevquic.ConnIDLen]byte
			var oldestTime int64
			first := true
			for k, entry := range b.vquicByCID {
				if first || entry.lastUsed < oldestTime {
					oldestKey = k
					oldestTime = entry.lastUsed
					first = false
				}
			}
			if !first {
				delete(b.vquicByCID, oldestKey)
			}
		}
	}
	b.vquicByCID[cid] = vquicCIDEntry{route: route, lastUsed: nowNano}
}

func (b *sharedUDPBinding) readLoop() {
	buf := make([]byte, sharedUDPMaxPacketBytes)
	for {
		n, remote, err := b.raw.ReadFromUDPAddrPort(buf)
		if err != nil {
			b.failAllRoutes(err)
			return
		}
		if n < 16 {
			continue
		}
		pkt := buf[:n]
		if target := b.dispatchDatagram(pkt, remote); target != nil {
			target.enqueue(sharedUDPPacket{
				data:   append([]byte(nil), pkt...),
				remote: remote,
			})
		}
	}
}

func (b *sharedUDPBinding) failAllRoutes(err error) {
	b.mu.Lock()
	b.closed = true
	routes := make([]*sharedUDPSocket, 0, len(b.vquicRoutes)+len(b.ssu2Routes))
	routes = append(routes, b.vquicRoutes...)
	routes = append(routes, b.ssu2Routes...)
	b.vquicRoutes = nil
	b.ssu2Routes = nil
	clear(b.vquicByCID)
	b.mu.Unlock()

	b.mux.detachUDPBinding(b.key, b)
	for _, route := range routes {
		route.failRead(err)
	}
}

func (b *sharedUDPBinding) dispatchDatagram(pkt []byte, remote netip.AddrPort) *sharedUDPSocket {
	// 1. O(1) VQUIC 1-RTT Short Header dispatch by 8-byte DCID.
	if len(pkt) >= 1+dataplanevquic.ConnIDLen+1+16 && pkt[0]&0xc0 == 0x40 {
		var dcid [dataplanevquic.ConnIDLen]byte
		copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
		b.mu.RLock()
		entry, ok := b.vquicByCID[dcid]
		b.mu.RUnlock()
		if ok && entry.route != nil {
			return entry.route
		}
	}

	// 2. VQUIC Long Header (Initial / Handshake).
	if len(pkt) >= 24 && pkt[0]&0xc0 == 0xc0 {
		if pktType, version, dcid, _, ok := dataplanevquic.PeekLongHeader(pkt); ok && version == dataplanevquic.QUICVersion1 {
			if len(dcid) == dataplanevquic.ConnIDLen {
				var dcidArr [dataplanevquic.ConnIDLen]byte
				copy(dcidArr[:], dcid)
				b.mu.RLock()
				entry, hit := b.vquicByCID[dcidArr]
				b.mu.RUnlock()
				if hit && entry.route != nil {
					return entry.route
				}
			}
			if pktType == dataplanevquic.PacketTypeInitial && len(pkt) >= dataplanevquic.MinInitialBytes {
				if target := b.matchVQUICInitial(pkt); target != nil {
					return target
				}
			}
		}
	}

	// 3. SSU2 routes (holding RLock keeps route alive against concurrent Close/releaseSensitive).
	b.mu.RLock()
	for _, route := range b.ssu2Routes {
		if route.matchPacket != nil && route.matchPacket(pkt, remote) {
			b.mu.RUnlock()
			return route
		}
	}
	b.mu.RUnlock()
	return nil
}

func (b *sharedUDPBinding) matchVQUICInitial(pkt []byte) *sharedUDPSocket {
	dcidArr, _, parsedCH, probed := dataplanevquic.ProbeClientInitial(pkt)

	b.mu.RLock()
	defer b.mu.RUnlock()

	var fallbackRoute *sharedUDPSocket
	for _, route := range b.vquicRoutes {
		if fallbackRoute == nil || (route.fallback && !fallbackRoute.fallback) {
			fallbackRoute = route
		}
	}
	if !probed || len(b.vquicRoutes) == 0 {
		return fallbackRoute
	}

	var stackAAD [dataplanevquic.ConnIDLen + 255]byte
	var aad []byte
	if len(parsedCH.SNI) <= 255 {
		aad = stackAAD[:dataplanevquic.ConnIDLen+len(parsedCH.SNI)]
	} else {
		aad = make([]byte, dataplanevquic.ConnIDLen+len(parsedCH.SNI))
	}
	copy(aad, dcidArr[:])
	copy(aad[dataplanevquic.ConnIDLen:], parsedCH.SNI)

	for _, route := range b.vquicRoutes {
		if route.staticKey == nil {
			continue
		}
		claims, authKey, err := veil.OpenAuthToken(
			route.staticKey,
			parsedCH.KeyShareX25519[:],
			dcidArr[:],
			aad,
			veil.LabelVQUICAuth,
			parsedCH.Random,
		)
		clear(authKey[:])
		if err == nil && claims.Version == veil.ProtocolVersion && claims.NetworkID == route.networkID && claims.ShortID == route.shortID {
			return route
		}
	}
	return fallbackRoute
}

type sharedUDPSocket struct {
	protocol      UDPProtocolKind
	networkID     uint8
	staticPrivate []byte
	staticKey     *ecdh.PrivateKey
	shortID       [veil.ShortIDSize]byte
	matchPacket   func(packet []byte, remote netip.AddrPort) bool
	fallback      bool

	binding *sharedUDPBinding
	addr    net.Addr

	rx      chan sharedUDPPacket
	closeCh chan struct{}
	close   sync.Once

	readDeadlineNano atomic.Int64
	deadlineWake     chan struct{}

	errMu sync.Mutex
	// +checklocks:errMu
	readErr error
}

var _ UDPSocket = (*sharedUDPSocket)(nil)

func newSharedUDPSocket(route UDPPortRoute) (*sharedUDPSocket, error) {
	if route.Protocol != UDPProtocolSSU2 && route.Protocol != UDPProtocolVQUIC {
		return nil, errSharedUDPProtocol
	}
	var privCopy []byte
	var staticKey *ecdh.PrivateKey
	if route.Protocol == UDPProtocolVQUIC {
		if len(route.StaticPrivate) != 32 {
			return nil, errSharedVQUICKey
		}
		privCopy = append([]byte(nil), route.StaticPrivate...)
		var err error
		staticKey, err = ecdh.X25519().NewPrivateKey(privCopy)
		if err != nil {
			clear(privCopy)
			return nil, err
		}
	} else if route.MatchPacket == nil {
		return nil, errSharedSSU2Matcher
	}
	return &sharedUDPSocket{
		protocol:      route.Protocol,
		networkID:     route.NetworkID,
		staticPrivate: privCopy,
		staticKey:     staticKey,
		shortID:       route.ShortID,
		matchPacket:   route.MatchPacket,
		fallback:      route.Fallback,
		rx:            make(chan sharedUDPPacket, sharedUDPRouteQueue),
		closeCh:       make(chan struct{}),
		deadlineWake:  make(chan struct{}, 1),
	}, nil
}

func (s *sharedUDPSocket) enqueue(pkt sharedUDPPacket) {
	select {
	case <-s.closeCh:
	case s.rx <- pkt:
	default:
	}
}

func (s *sharedUDPSocket) failRead(err error) {
	s.errMu.Lock()
	if s.readErr == nil {
		s.readErr = err
	}
	s.errMu.Unlock()
	s.close.Do(func() {
		close(s.closeCh)
		s.wipeSensitive()
	})
}

func (s *sharedUDPSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		select {
		case <-s.closeCh:
			return 0, netip.AddrPort{}, s.closedErr()
		case pkt := <-s.rx:
			n := copy(b, pkt.data)
			return n, pkt.remote, nil
		default:
		}

		dlNano := s.readDeadlineNano.Load()
		var timer *time.Timer
		var timerC <-chan time.Time
		if dlNano > 0 {
			wait := time.Until(time.Unix(0, dlNano))
			if wait <= 0 {
				return 0, netip.AddrPort{}, timeoutError{}
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case <-s.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, netip.AddrPort{}, s.closedErr()
		case pkt := <-s.rx:
			if timer != nil {
				timer.Stop()
			}
			n := copy(b, pkt.data)
			return n, pkt.remote, nil
		case <-timerC:
			return 0, netip.AddrPort{}, timeoutError{}
		case <-s.deadlineWake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (s *sharedUDPSocket) ReadMsgUDPAddrPort(b, _ []byte) (n, oobn, flags int, addr netip.AddrPort, err error) {
	n, addr, err = s.ReadFromUDPAddrPort(b)
	return n, 0, 0, addr, err
}

func (s *sharedUDPSocket) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, ap, err := s.ReadFromUDPAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (s *sharedUDPSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, ap, err := s.ReadFromUDPAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (s *sharedUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	select {
	case <-s.closeCh:
		return 0, net.ErrClosed
	default:
	}
	// Snoop outbound VQUIC Long Headers to register the local 8-byte SCID in O(1)
	// before peer replies arrive, requiring zero coupling with VQUICManager.
	if s.protocol == UDPProtocolVQUIC && len(b) >= 24 && b[0]&0x80 != 0 {
		if _, ver, _, scid, ok := dataplanevquic.PeekLongHeader(b); ok && ver == dataplanevquic.QUICVersion1 && len(scid) == dataplanevquic.ConnIDLen {
			var scidArr [dataplanevquic.ConnIDLen]byte
			copy(scidArr[:], scid)
			s.binding.registerVQUICCID(scidArr, s)
		}
	}
	return s.binding.raw.WriteToUDPAddrPort(b, addr)
}

func (s *sharedUDPSocket) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if addr == nil {
		return 0, errSharedNilUDPAddr
	}
	return s.WriteToUDPAddrPort(b, addr.AddrPort())
}

func (s *sharedUDPSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return 0, err
		}
		return s.WriteToUDPAddrPort(b, ap)
	}
	return s.WriteToUDPAddrPort(b, udpAddr.AddrPort())
}

func (s *sharedUDPSocket) LocalAddr() net.Addr { return s.addr }

func (s *sharedUDPSocket) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}

func (s *sharedUDPSocket) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		s.readDeadlineNano.Store(0)
	} else {
		s.readDeadlineNano.Store(t.UnixNano())
	}
	select {
	case s.deadlineWake <- struct{}{}:
	default:
	}
	return nil
}

func (s *sharedUDPSocket) SetWriteDeadline(_ time.Time) error { return nil }

func (s *sharedUDPSocket) Close() error {
	s.close.Do(func() {
		if s.binding != nil {
			s.binding.removeRoute(s)
		}
		close(s.closeCh)
		s.wipeSensitive()
	})
	return nil
}

func (s *sharedUDPSocket) closedErr() error {
	s.errMu.Lock()
	err := s.readErr
	s.errMu.Unlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (s *sharedUDPSocket) wipeSensitive() {
	clear(s.staticPrivate)
	s.staticKey = nil
	clear(s.shortID[:])
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
