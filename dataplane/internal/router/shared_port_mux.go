package router

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/ntcp2"
	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
)

const (
	sharedTCPPeekTimeout             = 5 * time.Second
	sharedTCPMaxClassifyWorkers      = 128
	sharedTCPAcceptQueue             = 128
	sharedTCPMaxClientHelloRec       = 16384
	sharedUDPRouteQueue              = 2048
	sharedUDPVQUICInitQueue          = 256
	sharedUDPMaxVQUICCIDs            = 8192
	sharedUDPCIDShards               = 16
	sharedUDPMaxCIDPerShard          = sharedUDPMaxVQUICCIDs / sharedUDPCIDShards
	sharedUDPBatchSize               = 32
	sharedUDPSSU2Hints               = 256
	sharedUDPVQUICCIDTTL             = 15 * time.Minute
	sharedUDPVQUICCIDRefreshInterval = 30 * time.Second
	sharedUDPMaxPacketBytes          = 4096

	// routerMonoOffset (~146 years in ns) keeps epoch-relative monotonic
	// timestamps strictly positive so 0 remains a safe "unset" sentinel across
	// real, synctest, and post-1970 synthetic test clocks.
	routerMonoOffset = int64(1 << 62)
)

var routerMonoEpoch = time.Now()

func monoTimeNano(t, epoch time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	if epoch.IsZero() {
		epoch = routerMonoEpoch
	}
	return int64(t.Sub(epoch)) + routerMonoOffset
}

func timeFromMonoNano(ns int64, epoch time.Time) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	if epoch.IsZero() {
		epoch = routerMonoEpoch
	}
	return epoch.Add(time.Duration(ns - routerMonoOffset))
}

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
	Endpoint         Endpoint
	ShareGroup       string
	Protocol         StreamProtocolKind
	NetworkID        uint8
	StaticPrivate    []byte
	RouterHash       []byte
	StaticIV         []byte
	ShortID          [veil.ShortIDSize]byte
	AuthDomain       [32]byte
	HasAuthDomain    bool
	Fallback         bool
	FallbackPriority int
}

// UDPPortRoute registers one UDP transport context (VQUIC or SSU2) on a
// potentially shared UDP port across multiple network IDs.
type UDPPortRoute struct {
	Endpoint         Endpoint
	ShareGroup       string
	Protocol         UDPProtocolKind
	NetworkID        uint8
	StaticPrivate    []byte
	ShortID          [veil.ShortIDSize]byte
	AuthDomain       [32]byte
	HasAuthDomain    bool
	MatchPacket      func(packet []byte, remote netip.AddrPort) bool
	Fallback         bool
	FallbackPriority int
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

// UnregisterVQUICCID removes cid from all shared UDP bindings on m.
func (m *SharedPortMux) UnregisterVQUICCID(cid [dataplanevquic.ConnIDLen]byte) {
	if m == nil {
		return
	}
	m.mu.Lock()
	bindings := make([]*sharedUDPBinding, 0, len(m.udps))
	for _, b := range m.udps {
		bindings = append(bindings, b)
	}
	m.mu.Unlock()
	for _, b := range bindings {
		b.unregisterVQUICCID(cid, nil)
	}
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
	_ = b.raw.Close()
	for _, route := range routes {
		route.failAccept(err)
	}
}

func isASCIIPrefix(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	for _, b := range data {
		isWhitespace := b == '\r' || b == '\n' || b == '\t'
		isPrintable := b >= 0x20 && b <= 0x7e
		if !isWhitespace && !isPrintable {
			return false
		}
	}
	return true
}

func (b *sharedStreamBinding) classifyAndDispatch(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(sharedTCPPeekTimeout))
	var buf [ntcp2.SessionRequestCiphertextLen]byte
	n, readErr := conn.Read(buf[:])
	if n == 0 {
		_ = conn.Close()
		return
	}

	if buf[0] == veil.TLSRecordHandshake {
		var handled bool
		n, readErr, handled = b.dispatchTLSOrFallback(conn, buf[:], n, readErr)
		if handled {
			return
		}
	}

	hasNTCP2, fallbackRoute := b.streamRouteCapabilities()
	if !hasNTCP2 {
		if fallbackRoute != nil {
			_ = conn.SetReadDeadline(time.Time{})
			fallbackRoute.enqueue(&prefixedConn{Conn: conn, prefix: append([]byte(nil), buf[:n]...)})
			return
		}
		_ = conn.Close()
		return
	}

	if n < len(buf) && readErr == nil {
		if fallbackRoute != nil && isASCIIPrefix(buf[:n]) {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		}
		extra, moreErr := io.ReadFull(conn, buf[n:])
		n += extra
		if moreErr != nil {
			if fallbackRoute != nil {
				_ = conn.SetReadDeadline(time.Time{})
				fallbackRoute.enqueue(&prefixedConn{Conn: conn, prefix: append([]byte(nil), buf[:n]...)})
				return
			}
			_ = conn.Close()
			return
		}
	}
	if n < len(buf) {
		if fallbackRoute != nil {
			_ = conn.SetReadDeadline(time.Time{})
			fallbackRoute.enqueue(&prefixedConn{Conn: conn, prefix: append([]byte(nil), buf[:n]...)})
			return
		}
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

func (b *sharedStreamBinding) dispatchTLSOrFallback(conn net.Conn, buf []byte, n int, readErr error) (int, error, bool) {
	if n < 5 && readErr == nil {
		extra, hdrErr := io.ReadFull(conn, buf[n:5])
		n += extra
		readErr = hdrErr
	}
	if n < 5 {
		if _, fallback := b.streamRouteCapabilities(); fallback != nil {
			_ = conn.SetReadDeadline(time.Time{})
			fallback.enqueue(&prefixedConn{Conn: conn, prefix: append([]byte(nil), buf[:n]...)})
			return n, readErr, true
		}
		return n, readErr, false
	}
	isTLS13Compat := buf[1] == 0x03 && (buf[2] == 0x01 || buf[2] == 0x03)
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if !isTLS13Compat || recLen == 0 || recLen > sharedTCPMaxClientHelloRec {
		return n, readErr, false
	}
	total := 5 + recLen
	full := make([]byte, total)
	copied := min(n, total)
	copy(full[:copied], buf[:copied])
	if copied < total {
		if readErr == nil {
			extra, bodyErr := io.ReadFull(conn, full[copied:])
			copied += extra
			readErr = bodyErr
		}
		if copied < total {
			if _, fallback := b.streamRouteCapabilities(); fallback != nil {
				_ = conn.SetReadDeadline(time.Time{})
				fallback.enqueue(&prefixedConn{Conn: conn, prefix: append([]byte(nil), full[:copied]...)})
				return n, readErr, true
			}
			_ = conn.Close()
			return n, readErr, true
		}
	}
	if n > total {
		full = append(full, buf[total:n]...)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if target := b.matchTLSClientHello(full[5:total], full); target != nil {
		target.enqueue(&prefixedConn{Conn: conn, prefix: full})
		return n, readErr, true
	}
	_ = conn.Close()
	return n, readErr, true
}

func (b *sharedStreamBinding) streamRouteCapabilities() (hasNTCP2 bool, fallbackRoute *sharedStreamListener) {
	var stackRoutes [16]*sharedStreamListener
	routes := b.snapshotRoutes(stackRoutes[:0])
	for _, route := range routes {
		switch route.protocol {
		case StreamProtocolNTCP2:
			hasNTCP2 = true
		case StreamProtocolVTLS:
			if fallbackRoute == nil || preferFallback(route.fallback, route.fallbackPriority, route.networkID, fallbackRoute.fallback, fallbackRoute.fallbackPriority, fallbackRoute.networkID) {
				fallbackRoute = route
			}
		}
	}
	return hasNTCP2, fallbackRoute
}

func preferFallback(candFallback bool, candPriority int, candNetID uint8, curFallback bool, curPriority int, curNetID uint8) bool {
	if candFallback != curFallback {
		return candFallback
	}
	if candPriority != curPriority {
		return candPriority > curPriority
	}
	return candNetID < curNetID
}

func (b *sharedStreamBinding) snapshotRoutes(buf []*sharedStreamListener) []*sharedStreamListener {
	b.mu.RLock()
	routes := append(buf[:0], b.routes...)
	b.mu.RUnlock()
	return routes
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

	var stackRoutes [16]*sharedStreamListener
	routes := b.snapshotRoutes(stackRoutes[:0])

	var fallbackRoute *sharedStreamListener
	if canAuthVTLS {
		for _, route := range routes {
			if route.protocol != StreamProtocolVTLS {
				continue
			}
			if fallbackRoute == nil || preferFallback(route.fallback, route.fallbackPriority, route.networkID, fallbackRoute.fallback, fallbackRoute.fallbackPriority, fallbackRoute.networkID) {
				fallbackRoute = route
			}
			if route.openVTLSAuthToken(parsedCH.KeyShareX25519[:], parsedCH.Random[:], []byte(parsedCH.SNI), token) {
				return route
			}
		}
	} else {
		for _, route := range routes {
			if route.protocol != StreamProtocolVTLS {
				continue
			}
			if fallbackRoute == nil || preferFallback(route.fallback, route.fallbackPriority, route.networkID, fallbackRoute.fallback, fallbackRoute.fallbackPriority, fallbackRoute.networkID) {
				fallbackRoute = route
			}
		}
	}

	// Guard against the ~1e-7 case where random NTCP2 AES-CBC ciphertext begins with 0x16 0x03 (0x01|0x03).
	if len(fullRecord) >= ntcp2.SessionRequestCiphertextLen {
		hdr64 := fullRecord[:ntcp2.SessionRequestCiphertextLen]
		for _, route := range routes {
			if route.protocol != StreamProtocolNTCP2 {
				continue
			}
			if route.probeNTCP2Header(hdr64) {
				return route
			}
		}
	}
	return fallbackRoute
}

func (b *sharedStreamBinding) matchNTCP2OrFallback(hdr64 []byte) *sharedStreamListener {
	var stackRoutes [16]*sharedStreamListener
	routes := b.snapshotRoutes(stackRoutes[:0])

	var fallbackRoute *sharedStreamListener
	for _, route := range routes {
		switch route.protocol {
		case StreamProtocolNTCP2:
			if route.probeNTCP2Header(hdr64) {
				return route
			}
		case StreamProtocolVTLS:
			if fallbackRoute == nil || preferFallback(route.fallback, route.fallbackPriority, route.networkID, fallbackRoute.fallback, fallbackRoute.fallbackPriority, fallbackRoute.networkID) {
				fallbackRoute = route
			}
		}
	}
	return fallbackRoute
}

type sharedStreamListener struct {
	protocol         StreamProtocolKind
	networkID        uint8
	fallback         bool
	fallbackPriority int

	keyMu sync.RWMutex
	// +checklocks:keyMu
	staticPrivate []byte
	// +checklocks:keyMu
	staticKey *ecdh.PrivateKey
	// +checklocks:keyMu
	aesBlock cipher.Block
	// +checklocks:keyMu
	routerHash []byte
	// +checklocks:keyMu
	staticIV []byte
	// +checklocks:keyMu
	shortID [veil.ShortIDSize]byte
	// +checklocks:keyMu
	authDomain [32]byte
	// +checklocks:keyMu
	hasAuthDomain bool

	binding *sharedStreamBinding
	addr    net.Addr

	acceptCh chan net.Conn
	closeCh  chan struct{}
	close    sync.Once

	queueMu sync.Mutex
	// +checklocks:queueMu
	closed bool

	errMu sync.Mutex
	// +checklocks:errMu
	acceptErr error
}

func (l *sharedStreamListener) openVTLSAuthToken(ephemeralPub, random, sni []byte, token [veil.AuthTokenSize]byte) bool {
	l.keyMu.RLock()
	defer l.keyMu.RUnlock()
	if l.staticKey == nil {
		return false
	}
	authSalt := random
	var mixedSalt [32]byte
	if l.hasAuthDomain {
		veil.MixPartitionSalt(&mixedSalt, random, l.authDomain)
		defer clear(mixedSalt[:])
		authSalt = mixedSalt[:]
	}
	claims, authKey, err := veil.OpenAuthToken(
		l.staticKey,
		ephemeralPub,
		authSalt,
		sni,
		veil.LabelVTLSAuth,
		token,
	)
	clear(authKey[:])
	return err == nil && claims.Version == veil.ProtocolVersion && claims.NetworkID == l.networkID && claims.ShortID == l.shortID
}

func (l *sharedStreamListener) probeNTCP2Header(hdr64 []byte) bool {
	l.keyMu.RLock()
	defer l.keyMu.RUnlock()
	if l.staticKey == nil || l.aesBlock == nil {
		return false
	}
	return ntcp2.ProbeSessionRequestHeaderWithKey(hdr64, l.staticKey, l.aesBlock, l.staticIV, l.networkID)
}

func newSharedStreamListener(route StreamPortRoute) (*sharedStreamListener, error) {
	if route.Protocol != StreamProtocolNTCP2 && route.Protocol != StreamProtocolVTLS {
		return nil, errSharedStreamProtocol
	}
	if len(route.StaticPrivate) != 32 {
		return nil, errSharedStreamKey
	}
	privCopy := append([]byte(nil), route.StaticPrivate...)
	staticKey, err := ecdh.X25519().NewPrivateKey(privCopy)
	if err != nil {
		clear(privCopy)
		return nil, err
	}
	var aesBlock cipher.Block
	if route.Protocol == StreamProtocolNTCP2 {
		if len(route.RouterHash) != 32 || len(route.StaticIV) != 16 {
			clear(privCopy)
			return nil, errSharedNTCP2Identity
		}
		aesBlock, err = aes.NewCipher(route.RouterHash)
		if err != nil {
			clear(privCopy)
			return nil, err
		}
	}
	return &sharedStreamListener{
		protocol:         route.Protocol,
		networkID:        route.NetworkID,
		staticPrivate:    privCopy,
		staticKey:        staticKey,
		aesBlock:         aesBlock,
		routerHash:       append([]byte(nil), route.RouterHash...),
		staticIV:         append([]byte(nil), route.StaticIV...),
		shortID:          route.ShortID,
		authDomain:       route.AuthDomain,
		hasAuthDomain:    route.HasAuthDomain,
		fallback:         route.Fallback,
		fallbackPriority: route.FallbackPriority,
		acceptCh:         make(chan net.Conn, sharedTCPAcceptQueue),
		closeCh:          make(chan struct{}),
	}, nil
}

func (l *sharedStreamListener) enqueue(conn net.Conn) {
	l.queueMu.Lock()
	if l.closed {
		l.queueMu.Unlock()
		_ = conn.Close()
		return
	}
	select {
	case l.acceptCh <- conn:
		l.queueMu.Unlock()
	default:
		l.queueMu.Unlock()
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
		l.closeAndDrainQueue()
		l.wipeSensitive()
	})
}

func (l *sharedStreamListener) closedErr() error {
	l.errMu.Lock()
	err := l.acceptErr
	l.errMu.Unlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (l *sharedStreamListener) Accept() (net.Conn, error) {
	select {
	case <-l.closeCh:
		return nil, l.closedErr()
	default:
	}
	select {
	case <-l.closeCh:
		return nil, l.closedErr()
	case conn := <-l.acceptCh:
		select {
		case <-l.closeCh:
			_ = conn.Close()
			return nil, l.closedErr()
		default:
			return conn, nil
		}
	}
}

func (l *sharedStreamListener) Close() error {
	l.close.Do(func() {
		if l.binding != nil {
			l.binding.removeRoute(l)
		}
		close(l.closeCh)
		l.closeAndDrainQueue()
		l.wipeSensitive()
	})
	return nil
}

func (l *sharedStreamListener) Addr() net.Addr { return l.addr }

func (l *sharedStreamListener) closeAndDrainQueue() {
	l.queueMu.Lock()
	l.closed = true
	var drained []net.Conn
	for {
		select {
		case conn := <-l.acceptCh:
			drained = append(drained, conn)
		default:
			goto done
		}
	}
done:
	l.queueMu.Unlock()
	for _, conn := range drained {
		_ = conn.Close()
	}
}

func (l *sharedStreamListener) wipeSensitive() {
	l.keyMu.Lock()
	clear(l.staticPrivate)
	l.staticKey = nil
	l.aesBlock = nil
	clear(l.routerHash)
	clear(l.staticIV)
	clear(l.shortID[:])
	clear(l.authDomain[:])
	l.hasAuthDomain = false
	l.keyMu.Unlock()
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

// UnwrapIfDrained returns the underlying raw net.Conn once the peeked prefix
// bytes have been consumed, removing prefixedConn from steady-state I/O.
func (c *prefixedConn) UnwrapIfDrained() net.Conn {
	if len(c.prefix) == 0 {
		return c.Conn
	}
	return c
}

type drainedConnUnwrapper interface {
	UnwrapIfDrained() net.Conn
}

func unwrapDrainedConn(conn net.Conn) net.Conn {
	if u, ok := conn.(drainedConnUnwrapper); ok {
		return u.UnwrapIfDrained()
	}
	return conn
}

// --- Shared UDP Datagram Multiplexer ---

type sharedUDPPacket struct {
	lease  *pool.Lease
	n      int
	remote netip.AddrPort
}

type vquicCIDEntry struct {
	route    *sharedUDPSocket
	lastUsed atomic.Int64 // monotonic nanos relative to binding.epoch
}

type vquicCIDShard struct {
	// +checklocks:mu
	entries map[[dataplanevquic.ConnIDLen]byte]*vquicCIDEntry
	mu      sync.RWMutex
	_       [parallelism.CacheLineSize - 32]byte
}

type sharedUDPRouteSnapshot struct {
	vquic []*sharedUDPSocket
	ssu2  []*sharedUDPSocket
}

// ssu2RouteHint is pointer-free (noscan) and maps a remote endpoint to an
// index into sharedUDPRouteSnapshot.ssu2.
type ssu2RouteHint struct {
	addr     [16]byte
	port     uint16
	routeIdx uint16
	family   uint8 // 0=empty, 4=IPv4, 6=IPv6
}

type ssu2HintTable [sharedUDPSSU2Hints]ssu2RouteHint

func makeSSU2RouteHint(remote netip.AddrPort, routeIdx uint16) ssu2RouteHint {
	if !remote.IsValid() {
		return ssu2RouteHint{}
	}
	addr := remote.Addr()
	hint := ssu2RouteHint{
		port:     remote.Port(),
		routeIdx: routeIdx,
	}
	if addr.Is4() {
		a4 := addr.As4()
		copy(hint.addr[:4], a4[:])
		hint.family = 4
		return hint
	}
	hint.addr = addr.As16()
	hint.family = 6
	return hint
}

func (h ssu2RouteHint) matches(remote netip.AddrPort) bool {
	if h.family == 0 || h.port != remote.Port() || !remote.IsValid() {
		return false
	}
	addr := remote.Addr()
	if h.family == 4 {
		return addr.Is4() && [4]byte(h.addr[:4]) == addr.As4()
	}
	return h.family == 6 && addr.Is6() && h.addr == addr.As16()
}

type sharedUDPBinding struct {
	mux        *SharedPortMux
	key        string
	raw        UDPSocket
	batchConn  *dataplanessu2.UDPBatchConn
	epoch      time.Time
	now        func() time.Time // optional clock seam for tests; nil uses time.Now
	routesSnap atomic.Pointer[sharedUDPRouteSnapshot]
	// +checklocks:mu
	vquicRoutes []*sharedUDPSocket
	// +checklocks:mu
	ssu2Routes []*sharedUDPSocket
	// ssu2Hints is owned exclusively by the single readLoop goroutine and
	// lazily allocated only when len(snap.ssu2) > 1.
	ssu2Hints *ssu2HintTable

	vquicInitMu sync.RWMutex
	// +checklocks:vquicInitMu
	vquicInitCh chan sharedUDPPacket
	// +checklocks:vquicInitMu
	vquicInitClosed bool
	vquicInitWG     sync.WaitGroup

	mu         sync.RWMutex
	closedFlag atomic.Bool
	// +checklocks:mu
	closed bool

	vquicRemotesMu sync.RWMutex
	// +checklocks:vquicRemotesMu
	vquicRemotes      map[netip.AddrPort]*sharedUDPSocket
	vquicZeroCIDCount atomic.Int32

	vquicShards [sharedUDPCIDShards]vquicCIDShard
}

func newSharedUDPBinding(mux *SharedPortMux, key string, raw UDPSocket) *sharedUDPBinding {
	batchConn, _ := dataplanessu2.NewUDPBatchConnWithOptions(raw, dataplanessu2.BatchOptions{EnableGRO: true})
	b := &sharedUDPBinding{
		mux:          mux,
		key:          key,
		raw:          raw,
		batchConn:    batchConn,
		epoch:        time.Now(),
		vquicRemotes: make(map[netip.AddrPort]*sharedUDPSocket),
	}
	for i := range b.vquicShards {
		b.vquicShards[i].entries = make(map[[dataplanevquic.ConnIDLen]byte]*vquicCIDEntry)
	}
	b.routesSnap.Store(&sharedUDPRouteSnapshot{})
	return b
}

func (b *sharedUDPBinding) nowMonoNano() int64 {
	var now time.Time
	if b.now != nil {
		now = b.now()
	} else {
		now = time.Now()
	}
	return monoTimeNano(now, b.epoch)
}

// +checklocks:b.mu
func (b *sharedUDPBinding) publishRoutesLocked() {
	b.routesSnap.Store(&sharedUDPRouteSnapshot{
		vquic: slices.Clone(b.vquicRoutes),
		ssu2:  slices.Clone(b.ssu2Routes),
	})
}

func (b *sharedUDPBinding) ensureVQUICInitWorkers() {
	b.vquicInitMu.Lock()
	if b.vquicInitClosed || b.vquicInitCh != nil {
		b.vquicInitMu.Unlock()
		return
	}
	ch := make(chan sharedUDPPacket, sharedUDPVQUICInitQueue)
	b.vquicInitCh = ch
	asm := dataplanevquic.NewInitialAssembler()
	workers := min(4, max(1, runtime.GOMAXPROCS(0)))
	b.vquicInitWG.Add(workers)
	for range workers {
		go b.vquicInitWorker(ch, asm)
	}
	b.vquicInitMu.Unlock()
}

func (b *sharedUDPBinding) closeVQUICInitWorkers() {
	b.vquicInitMu.Lock()
	if b.vquicInitClosed {
		b.vquicInitMu.Unlock()
		return
	}
	b.vquicInitClosed = true
	ch := b.vquicInitCh
	if ch != nil {
		close(ch)
	}
	b.vquicInitMu.Unlock()
	if ch != nil {
		b.vquicInitWG.Wait()
	}
}

func deliverRawToUDPRoute(target *sharedUDPSocket, raw []byte, remote netip.AddrPort) {
	if target == nil || target.closedFlag.Load() || len(raw) == 0 {
		return
	}
	lease, ok := pool.AcquireLease(len(raw))
	if !ok {
		return
	}
	dst, ok := lease.Bytes(len(raw))
	if !ok {
		lease.Release()
		return
	}
	copy(dst, raw)
	target.deliverLease(lease, len(raw), remote)
}

func (b *sharedUDPBinding) vquicInitWorker(ch <-chan sharedUDPPacket, asm *dataplanevquic.InitialAssembler) {
	defer b.vquicInitWG.Done()
	for pkt := range ch {
		if b.closedFlag.Load() {
			pkt.lease.Release()
			continue
		}
		data, ok := pkt.lease.Bytes(pkt.n)
		if !ok {
			pkt.lease.Release()
			continue
		}
		res := asm.Push(pkt.remote, data, time.Now())
		if res.Status == dataplanevquic.InitialAssemblyPending {
			pkt.lease.Release()
			continue
		}
		var target *sharedUDPSocket
		if res.Status == dataplanevquic.InitialAssemblyComplete {
			target = b.matchVQUICInitialParsed(res.DCID, res.Parsed)
		} else {
			target = b.selectVQUICFallbackRoute()
		}
		if target == nil || target.closedFlag.Load() {
			pkt.lease.Release()
			continue
		}
		if len(res.RawPackets) == 1 && len(res.RawPackets[0]) == pkt.n && pkt.n > 0 && &res.RawPackets[0][0] == &data[0] {
			target.deliverLease(pkt.lease, pkt.n, pkt.remote)
			continue
		}
		rawPackets := res.RawPackets
		pkt.lease.Release()
		for _, raw := range rawPackets {
			deliverRawToUDPRoute(target, raw, pkt.remote)
		}
	}
}

func (b *sharedUDPBinding) enqueueVQUICInitial(pkt []byte, remote netip.AddrPort) {
	if b.closedFlag.Load() {
		return
	}
	lease, ok := pool.AcquireLease(len(pkt))
	if !ok {
		return
	}
	dst, ok := lease.Bytes(len(pkt))
	if !ok {
		lease.Release()
		return
	}
	copy(dst, pkt)

	b.vquicInitMu.RLock()
	if b.vquicInitClosed || b.vquicInitCh == nil {
		b.vquicInitMu.RUnlock()
		lease.Release()
		return
	}
	select {
	case b.vquicInitCh <- sharedUDPPacket{lease: lease, n: len(pkt), remote: remote}:
		b.vquicInitMu.RUnlock()
	default:
		b.vquicInitMu.RUnlock()
		lease.Release()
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
		if len(b.vquicRoutes) > 1 {
			b.ensureVQUICInitWorkers()
		}
	case UDPProtocolSSU2:
		b.ssu2Routes = append(b.ssu2Routes, route)
	}
	b.publishRoutesLocked()
	return true
}

func (b *sharedUDPBinding) removeRoute(route *sharedUDPSocket) {
	b.mu.Lock()
	switch route.protocol {
	case UDPProtocolVQUIC:
		if idx := slices.Index(b.vquicRoutes, route); idx >= 0 {
			b.vquicRoutes = slices.Delete(b.vquicRoutes, idx, idx+1)
		}
		for i := range b.vquicShards {
			shard := &b.vquicShards[i]
			shard.mu.Lock()
			for cid, entry := range shard.entries {
				if entry.route == route {
					delete(shard.entries, cid)
				}
			}
			shard.mu.Unlock()
		}
		b.vquicRemotesMu.Lock()
		for remote, owner := range b.vquicRemotes {
			if owner == route {
				delete(b.vquicRemotes, remote)
			}
		}
		b.vquicZeroCIDCount.Store(int32(len(b.vquicRemotes)))
		b.vquicRemotesMu.Unlock()
	case UDPProtocolSSU2:
		if idx := slices.Index(b.ssu2Routes, route); idx >= 0 {
			b.ssu2Routes = slices.Delete(b.ssu2Routes, idx, idx+1)
		}
	}
	shouldClose := !b.closed && len(b.vquicRoutes) == 0 && len(b.ssu2Routes) == 0
	if shouldClose {
		b.closed = true
		b.closedFlag.Store(true)
	}
	b.publishRoutesLocked()
	b.mu.Unlock()

	if shouldClose {
		b.mux.detachUDPBinding(b.key, b)
		if b.batchConn != nil {
			_ = b.batchConn.Close()
		} else {
			_ = b.raw.Close()
		}
		b.closeVQUICInitWorkers()
	}
}

// +checklocks:shard.mu
func (shard *vquicCIDShard) evictForInsertLocked(nowNano int64) {
	cutoff := nowNano - sharedUDPVQUICCIDTTL.Nanoseconds()
	for k, entry := range shard.entries {
		if entry.lastUsed.Load() < cutoff {
			delete(shard.entries, k)
		}
	}
	if len(shard.entries) < sharedUDPMaxCIDPerShard {
		return
	}
	var oldestKey [dataplanevquic.ConnIDLen]byte
	var oldestTime int64
	first := true
	for k, entry := range shard.entries {
		used := entry.lastUsed.Load()
		if first || used < oldestTime {
			oldestKey = k
			oldestTime = used
			first = false
		}
	}
	if !first {
		delete(shard.entries, oldestKey)
	}
}

func (b *sharedUDPBinding) registerVQUICCID(cid [dataplanevquic.ConnIDLen]byte, route *sharedUDPSocket) {
	if route == nil || b.closedFlag.Load() || route.closedFlag.Load() {
		return
	}
	nowNano := b.nowMonoNano()
	shard := &b.vquicShards[cid[0]&(sharedUDPCIDShards-1)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if b.closedFlag.Load() || route.closedFlag.Load() {
		return
	}
	if existing, exists := shard.entries[cid]; exists {
		if existing.route == route {
			existing.lastUsed.Store(nowNano)
			return
		}
	} else if len(shard.entries) >= sharedUDPMaxCIDPerShard {
		shard.evictForInsertLocked(nowNano)
	}
	entry := &vquicCIDEntry{route: route}
	entry.lastUsed.Store(nowNano)
	shard.entries[cid] = entry
}

func (b *sharedUDPBinding) registerVQUICCIDUnique(cid [dataplanevquic.ConnIDLen]byte, route *sharedUDPSocket) bool {
	if b == nil || route == nil || b.closedFlag.Load() || route.closedFlag.Load() {
		return false
	}
	nowNano := b.nowMonoNano()
	shard := &b.vquicShards[cid[0]&(sharedUDPCIDShards-1)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if b.closedFlag.Load() || route.closedFlag.Load() {
		return false
	}
	if _, exists := shard.entries[cid]; exists {
		return false
	}
	if len(shard.entries) >= sharedUDPMaxCIDPerShard {
		shard.evictForInsertLocked(nowNano)
	}
	entry := &vquicCIDEntry{route: route}
	entry.lastUsed.Store(nowNano)
	shard.entries[cid] = entry
	return true
}

func (b *sharedUDPBinding) unregisterVQUICCID(cid [dataplanevquic.ConnIDLen]byte, route *sharedUDPSocket) {
	if b == nil {
		return
	}
	shard := &b.vquicShards[cid[0]&(sharedUDPCIDShards-1)]
	shard.mu.Lock()
	if entry, ok := shard.entries[cid]; ok && (route == nil || entry.route == route) {
		delete(shard.entries, cid)
	}
	shard.mu.Unlock()
}

func (b *sharedUDPBinding) lookupVQUICCID(cid [dataplanevquic.ConnIDLen]byte) *sharedUDPSocket {
	shard := &b.vquicShards[cid[0]&(sharedUDPCIDShards-1)]
	shard.mu.RLock()
	entry, ok := shard.entries[cid]
	shard.mu.RUnlock()
	if !ok {
		return nil
	}
	return entry.route
}

func (b *sharedUDPBinding) claimVQUICZeroCIDRemote(remote netip.AddrPort, route *sharedUDPSocket) bool {
	if b == nil || route == nil || !remote.IsValid() || b.closedFlag.Load() || route.closedFlag.Load() {
		return false
	}
	norm := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	b.vquicRemotesMu.Lock()
	defer b.vquicRemotesMu.Unlock()
	if b.closedFlag.Load() || route.closedFlag.Load() {
		return false
	}
	if b.vquicRemotes == nil {
		b.vquicRemotes = make(map[netip.AddrPort]*sharedUDPSocket)
	}
	if existing, ok := b.vquicRemotes[norm]; ok && existing != route {
		return false
	}
	b.vquicRemotes[norm] = route
	b.vquicZeroCIDCount.Store(int32(len(b.vquicRemotes)))
	return true
}

func (b *sharedUDPBinding) releaseVQUICZeroCIDRemote(remote netip.AddrPort, route *sharedUDPSocket) {
	if b == nil || !remote.IsValid() {
		return
	}
	norm := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	b.vquicRemotesMu.Lock()
	if existing, ok := b.vquicRemotes[norm]; ok && (route == nil || existing == route) {
		delete(b.vquicRemotes, norm)
		b.vquicZeroCIDCount.Store(int32(len(b.vquicRemotes)))
	}
	b.vquicRemotesMu.Unlock()
}

func (b *sharedUDPBinding) lookupVQUICZeroCIDRemote(remote netip.AddrPort) *sharedUDPSocket {
	if b == nil || b.vquicZeroCIDCount.Load() == 0 || !remote.IsValid() {
		return nil
	}
	norm := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	b.vquicRemotesMu.RLock()
	route := b.vquicRemotes[norm]
	b.vquicRemotesMu.RUnlock()
	return route
}

func (b *sharedUDPBinding) lookupVQUICCIDRefresh(cid [dataplanevquic.ConnIDLen]byte) *sharedUDPSocket {
	shard := &b.vquicShards[cid[0]&(sharedUDPCIDShards-1)]
	shard.mu.RLock()
	entry, ok := shard.entries[cid]
	shard.mu.RUnlock()
	if !ok {
		return nil
	}
	nowNano := b.nowMonoNano()
	if prev := entry.lastUsed.Load(); nowNano-prev >= int64(sharedUDPVQUICCIDRefreshInterval) {
		entry.lastUsed.CompareAndSwap(prev, nowNano)
	}
	return entry.route
}

func (b *sharedUDPBinding) readLoop() {
	if b.batchConn != nil {
		if batch, err := dataplanessu2.NewBatch(sharedUDPBatchSize, sharedUDPMaxPacketBytes); err == nil {
			b.readBatchLoop(batch)
			return
		}
	}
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
		b.deliverDatagram(buf[:n], remote)
	}
}

func (b *sharedUDPBinding) readBatchLoop(batch *dataplanessu2.Batch) {
	pkts := batch.Packets()
	for {
		n, readErr := b.batchConn.ReadBatch(batch)
		for i := range n {
			p := &pkts[i]
			if p.Len < 16 {
				continue
			}
			b.deliverDatagram(p.Data[:p.Len], p.Addr)
		}
		if readErr != nil && !errors.Is(readErr, dataplanessu2.ErrDatagramTruncated) {
			b.failAllRoutes(readErr)
			return
		}
	}
}

func (b *sharedUDPBinding) deliverDatagram(pkt []byte, remote netip.AddrPort) {
	target, asyncVQUICInit := b.dispatchDatagram(pkt, remote)
	if asyncVQUICInit {
		b.enqueueVQUICInitial(pkt, remote)
		return
	}
	if target == nil || target.closedFlag.Load() {
		return
	}
	lease, ok := pool.AcquireLease(len(pkt))
	if !ok {
		return
	}
	dst, ok := lease.Bytes(len(pkt))
	if !ok {
		lease.Release()
		return
	}
	copy(dst, pkt)
	target.deliverLease(lease, len(pkt), remote)
}

func (b *sharedUDPBinding) failAllRoutes(err error) {
	b.mu.Lock()
	b.closed = true
	b.closedFlag.Store(true)
	routes := make([]*sharedUDPSocket, 0, len(b.vquicRoutes)+len(b.ssu2Routes))
	routes = append(routes, b.vquicRoutes...)
	routes = append(routes, b.ssu2Routes...)
	b.vquicRoutes = nil
	b.ssu2Routes = nil
	b.publishRoutesLocked()
	for i := range b.vquicShards {
		shard := &b.vquicShards[i]
		shard.mu.Lock()
		clear(shard.entries)
		shard.mu.Unlock()
	}
	b.vquicRemotesMu.Lock()
	clear(b.vquicRemotes)
	b.vquicZeroCIDCount.Store(0)
	b.vquicRemotesMu.Unlock()
	b.mu.Unlock()

	b.mux.detachUDPBinding(b.key, b)
	if b.batchConn != nil {
		_ = b.batchConn.Close()
	} else {
		_ = b.raw.Close()
	}
	b.closeVQUICInitWorkers()
	for _, route := range routes {
		route.failRead(err)
	}
}

func ssu2HintIndex(remote netip.AddrPort) int {
	h := uint32(remote.Port()) * 0x9e3779b1
	if addr := remote.Addr(); addr.Is4() {
		a4 := addr.As4()
		h ^= binary.LittleEndian.Uint32(a4[:])
	} else if addr.Is6() {
		a16 := addr.As16()
		h ^= binary.LittleEndian.Uint32(a16[12:16]) ^ binary.LittleEndian.Uint32(a16[8:12])
	}
	h ^= h >> 16
	return int(h & (sharedUDPSSU2Hints - 1))
}

func (b *sharedUDPBinding) dispatchDatagram(pkt []byte, remote netip.AddrPort) (target *sharedUDPSocket, asyncVQUICInit bool) {
	snap := b.routesSnap.Load()
	if snap == nil {
		return nil, false
	}

	if len(snap.vquic) > 0 {
		if route, asyncInit := b.dispatchVQUICDatagram(snap.vquic, pkt, remote); route != nil || asyncInit {
			return route, asyncInit
		}
		// Chrome-aligned 0-byte DCID 1-RTT Short Header packets from a claimed VQUIC remote:
		// when SSU2 coexists on the same port, verify SSU2's exact 64-bit DestinationID matcher
		// first so SSU2 packets whose random leading bits match 0x40 are never misrouted.
		if len(pkt) >= 1+4+dataplanevquic.HeaderSampleBytes && pkt[0]&0xc0 == 0x40 && b.vquicZeroCIDCount.Load() > 0 {
			if zeroRoute := b.lookupVQUICZeroCIDRemote(remote); zeroRoute != nil {
				if ssu2Route := b.matchSSU2Routes(snap.ssu2, pkt, remote); ssu2Route != nil {
					return ssu2Route, false
				}
				return zeroRoute, false
			}
		}
		// Active-probe HTTP/3 fallback follow-up packets (Handshake, 0-RTT, small Initial,
		// or 1-RTT Short Header with arbitrary upstream CDN SCID lengths): check SSU2's
		// exact matcher first when SSU2 shares the port, then deliver to the VQUIC route
		// holding the active fallback flow for remote.
		if fallbackRoute := b.matchVQUICFallbackFlow(snap.vquic, remote); fallbackRoute != nil {
			if ssu2Route := b.matchSSU2Routes(snap.ssu2, pkt, remote); ssu2Route != nil {
				return ssu2Route, false
			}
			return fallbackRoute, false
		}
		// Non-v1 QUIC Long Headers (RFC 9369 QUIC v2, GREASE version probes) must reach
		// the VQUIC fallback route so the HTTP/3 origin emits RFC 9000 Version Negotiation.
		if len(pkt) >= 24 && pkt[0]&0xc0 == 0xc0 {
			if _, version, _, _, ok := dataplanevquic.PeekLongHeader(pkt); ok && version != dataplanevquic.QUICVersion1 {
				if ssu2Route := b.matchSSU2Routes(snap.ssu2, pkt, remote); ssu2Route != nil {
					return ssu2Route, false
				}
				if fallbackRoute := b.selectVQUICFallbackRoute(); fallbackRoute != nil {
					return fallbackRoute, false
				}
			}
		}
	}

	// 3. SSU2 routes (lock-free atomic route snapshot).
	if len(snap.ssu2) == 0 {
		return nil, false
	}
	if len(snap.ssu2) == 1 {
		// Single SSU2 route on this port: skip redundant pre-unmasking on the
		// single readLoop goroutine; SSU2Manager.authLoop authenticates/drops
		// packets in parallel.
		return snap.ssu2[0], false
	}
	return b.dispatchSSU2MultiRoute(snap.ssu2, pkt, remote), false
}

func (b *sharedUDPBinding) matchSSU2Routes(ssu2Routes []*sharedUDPSocket, pkt []byte, remote netip.AddrPort) *sharedUDPSocket {
	if len(ssu2Routes) == 0 {
		return nil
	}
	if len(ssu2Routes) == 1 {
		if ssu2Routes[0].matchPacket != nil && ssu2Routes[0].matchPacket(pkt, remote) {
			return ssu2Routes[0]
		}
		return nil
	}
	return b.dispatchSSU2MultiRoute(ssu2Routes, pkt, remote)
}

func (b *sharedUDPBinding) dispatchVQUICDatagram(vquicRoutes []*sharedUDPSocket, pkt []byte, remote netip.AddrPort) (target *sharedUDPSocket, asyncVQUICInit bool) {
	// 1. O(1) VQUIC 1-RTT Short Header dispatch by 8-byte DCID.
	if len(pkt) >= 1+dataplanevquic.ConnIDLen+1+16 && pkt[0]&0xc0 == 0x40 {
		var dcid [dataplanevquic.ConnIDLen]byte
		copy(dcid[:], pkt[1:1+dataplanevquic.ConnIDLen])
		if route := b.lookupVQUICCIDRefresh(dcid); route != nil {
			return route, false
		}
	}

	// 2. VQUIC Long Header (Initial / Handshake).
	if len(pkt) < 24 || pkt[0]&0xc0 != 0xc0 {
		return nil, false
	}
	pktType, version, dcid, _, ok := dataplanevquic.PeekLongHeader(pkt)
	if !ok || version != dataplanevquic.QUICVersion1 {
		return nil, false
	}
	if len(dcid) == dataplanevquic.ConnIDLen {
		var dcidArr [dataplanevquic.ConnIDLen]byte
		copy(dcidArr[:], dcid)
		if route := b.lookupVQUICCID(dcidArr); route != nil {
			return route, false
		}
	} else if len(dcid) == 0 && b.vquicZeroCIDCount.Load() > 0 {
		if route := b.lookupVQUICZeroCIDRemote(remote); route != nil {
			return route, false
		}
	}
	if pktType != dataplanevquic.PacketTypeInitial || len(pkt) < dataplanevquic.MinInitialBytes {
		return nil, false
	}
	if len(vquicRoutes) == 1 {
		// Single VQUIC route on this port: skip synchronous ProbeClientInitial
		// and X25519 ECDH on readLoop; VQUICManager.authLoop authenticates in parallel.
		return vquicRoutes[0], false
	}
	// Multiple VQUIC routes: offload Initial ECDH matching to bounded async workers.
	return nil, true
}

func (b *sharedUDPBinding) dispatchSSU2MultiRoute(ssu2Routes []*sharedUDPSocket, pkt []byte, remote netip.AddrPort) *sharedUDPSocket {
	if b.ssu2Hints == nil {
		b.ssu2Hints = new(ssu2HintTable)
	}
	hintIdx := ssu2HintIndex(remote)
	if hint := b.ssu2Hints[hintIdx]; hint.matches(remote) && int(hint.routeIdx) < len(ssu2Routes) {
		route := ssu2Routes[hint.routeIdx]
		if route.matchPacket != nil && route.matchPacket(pkt, remote) {
			return route
		}
	}
	for idx, route := range ssu2Routes {
		if route.matchPacket != nil && route.matchPacket(pkt, remote) {
			b.ssu2Hints[hintIdx] = makeSSU2RouteHint(remote, uint16(idx))
			return route
		}
	}
	return nil
}

func (b *sharedUDPBinding) matchVQUICFallbackFlow(vquicRoutes []*sharedUDPSocket, remote netip.AddrPort) *sharedUDPSocket {
	for _, route := range vquicRoutes {
		if fn := route.fallbackFlowChecker.Load(); fn != nil && (*fn)(remote) {
			return route
		}
	}
	return nil
}

func (b *sharedUDPBinding) selectVQUICFallbackRoute() *sharedUDPSocket {
	snap := b.routesSnap.Load()
	if snap == nil || len(snap.vquic) == 0 {
		return nil
	}
	var fallbackRoute *sharedUDPSocket
	for _, route := range snap.vquic {
		if fallbackRoute == nil || preferFallback(route.fallback, route.fallbackPriority, route.networkID, fallbackRoute.fallback, fallbackRoute.fallbackPriority, fallbackRoute.networkID) {
			fallbackRoute = route
		}
	}
	return fallbackRoute
}

func (b *sharedUDPBinding) matchVQUICInitialParsed(dcidArr [dataplanevquic.ConnIDLen]byte, parsedCH veil.ParsedClientHello) *sharedUDPSocket {
	snap := b.routesSnap.Load()
	if snap == nil || len(snap.vquic) == 0 {
		return nil
	}

	var fallbackRoute *sharedUDPSocket
	for _, route := range snap.vquic {
		if fallbackRoute == nil || preferFallback(route.fallback, route.fallbackPriority, route.networkID, fallbackRoute.fallback, fallbackRoute.fallbackPriority, fallbackRoute.networkID) {
			fallbackRoute = route
		}
	}
	if len(parsedCH.LegacySessionID) != 0 || !parsedCH.SupportsTLS13 || !parsedCH.HasKeyShareX25519 {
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

	for _, route := range snap.vquic {
		if route.openVQUICAuthToken(parsedCH.KeyShareX25519[:], dcidArr[:], aad, parsedCH.Random) {
			return route
		}
	}
	return fallbackRoute
}

type sharedUDPSocket struct {
	protocol         UDPProtocolKind
	networkID        uint8
	matchPacket      func(packet []byte, remote netip.AddrPort) bool
	fallback         bool
	fallbackPriority int

	keyMu sync.RWMutex
	// +checklocks:keyMu
	staticPrivate []byte
	// +checklocks:keyMu
	staticKey *ecdh.PrivateKey
	// +checklocks:keyMu
	shortID [veil.ShortIDSize]byte
	// +checklocks:keyMu
	authDomain [32]byte
	// +checklocks:keyMu
	hasAuthDomain bool

	binding *sharedUDPBinding
	addr    net.Addr

	rx                  chan sharedUDPPacket
	directDeliver       atomic.Pointer[func(*pool.Lease, int, netip.AddrPort)]
	fallbackFlowChecker atomic.Pointer[func(netip.AddrPort) bool]
	closedFlag          atomic.Bool
	closeCh             chan struct{}
	close               sync.Once

	rxMu sync.Mutex
	// +checklocks:rxMu
	rxClosed bool

	readDeadline atomic.Pointer[time.Time]
	deadlineWake chan struct{}

	errMu sync.Mutex
	// +checklocks:errMu
	readErr error
}

func (s *sharedUDPSocket) openVQUICAuthToken(ephemeralPub, dcid, aad []byte, random [veil.AuthTokenSize]byte) bool {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	if s.staticKey == nil {
		return false
	}
	authSalt := dcid
	var mixedSalt [32]byte
	if s.hasAuthDomain {
		veil.MixPartitionSalt(&mixedSalt, dcid, s.authDomain)
		defer clear(mixedSalt[:])
		authSalt = mixedSalt[:]
	}
	claims, authKey, err := veil.OpenAuthToken(
		s.staticKey,
		ephemeralPub,
		authSalt,
		aad,
		veil.LabelVQUICAuth,
		random,
	)
	clear(authKey[:])
	return err == nil && claims.Version == veil.ProtocolVersion && claims.NetworkID == s.networkID && claims.ShortID == s.shortID
}

func (s *sharedUDPSocket) deliverLease(lease *pool.Lease, n int, remote netip.AddrPort) {
	if s == nil || s.closedFlag.Load() {
		lease.Release()
		return
	}
	if fn := s.directDeliver.Load(); fn != nil {
		(*fn)(lease, n, remote)
		return
	}
	s.enqueue(sharedUDPPacket{
		lease:  lease,
		n:      n,
		remote: remote,
	})
}

type directDeliverUDPSocket interface {
	setDirectDeliver(fn func(lease *pool.Lease, n int, remote netip.AddrPort))
}

type vquicFallbackFlowRegistrar interface {
	setFallbackFlowChecker(fn func(remote netip.AddrPort) bool)
}

type vquicCIDRegistrar interface {
	RegisterVQUICCID(cid [dataplanevquic.ConnIDLen]byte) bool
}

type vquicCIDUnregisterer interface {
	UnregisterVQUICCID(cid [dataplanevquic.ConnIDLen]byte)
}

type vquicZeroCIDRemoteClaimer interface {
	ClaimVQUICZeroCIDRemote(remote netip.AddrPort) bool
	ReleaseVQUICZeroCIDRemote(remote netip.AddrPort)
}

func (s *sharedUDPSocket) setDirectDeliver(fn func(lease *pool.Lease, n int, remote netip.AddrPort)) {
	if fn == nil {
		s.directDeliver.Store(nil)
		return
	}
	if s.closedFlag.Load() {
		return
	}
	s.directDeliver.Store(&fn)
	s.rxMu.Lock()
	if s.rxClosed {
		s.directDeliver.Store(nil)
		s.rxMu.Unlock()
		return
	}
	var drained []sharedUDPPacket
	for {
		select {
		case pkt := <-s.rx:
			drained = append(drained, pkt)
		default:
			goto done
		}
	}
done:
	s.rxMu.Unlock()
	for _, pkt := range drained {
		if s.closedFlag.Load() {
			pkt.lease.Release()
			continue
		}
		fn(pkt.lease, pkt.n, pkt.remote)
	}
}

func (s *sharedUDPSocket) setFallbackFlowChecker(fn func(remote netip.AddrPort) bool) {
	if fn == nil || s.closedFlag.Load() {
		s.fallbackFlowChecker.Store(nil)
		return
	}
	s.fallbackFlowChecker.Store(&fn)
	if s.closedFlag.Load() {
		s.fallbackFlowChecker.Store(nil)
	}
}

// RegisterVQUICCID claims an 8-byte VQUIC Destination Connection ID on this
// shared UDP binding without overwriting an existing claimed CID.
func (s *sharedUDPSocket) RegisterVQUICCID(cid [dataplanevquic.ConnIDLen]byte) bool {
	if s == nil || s.binding == nil {
		return false
	}
	return s.binding.registerVQUICCIDUnique(cid, s)
}

var _ vquicCIDRegistrar = (*sharedUDPSocket)(nil)

// UnregisterVQUICCID removes cid from this socket's shared UDP binding.
func (s *sharedUDPSocket) UnregisterVQUICCID(cid [dataplanevquic.ConnIDLen]byte) {
	if s == nil || s.binding == nil {
		return
	}
	s.binding.unregisterVQUICCID(cid, s)
}

// ClaimVQUICZeroCIDRemote claims exclusive 0-byte-DCID routing for remote on
// this shared UDP binding so Chrome-aligned VQUIC clients can use SCID=0
// without colliding with overlapping VQUIC routes on the same 4-tuple.
func (s *sharedUDPSocket) ClaimVQUICZeroCIDRemote(remote netip.AddrPort) bool {
	if s == nil || s.binding == nil {
		return false
	}
	return s.binding.claimVQUICZeroCIDRemote(remote, s)
}

// ReleaseVQUICZeroCIDRemote releases a previously claimed 0-byte-DCID remote.
func (s *sharedUDPSocket) ReleaseVQUICZeroCIDRemote(remote netip.AddrPort) {
	if s == nil || s.binding == nil {
		return
	}
	s.binding.releaseVQUICZeroCIDRemote(remote, s)
}

var _ UDPSocket = (*sharedUDPSocket)(nil)
var _ ssu2BatchCapabilities = (*sharedUDPSocket)(nil)
var _ vquicCIDUnregisterer = (*sharedUDPSocket)(nil)
var _ vquicZeroCIDRemoteClaimer = (*sharedUDPSocket)(nil)
var _ vquicFallbackFlowRegistrar = (*sharedUDPSocket)(nil)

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
		protocol:         route.Protocol,
		networkID:        route.NetworkID,
		staticPrivate:    privCopy,
		staticKey:        staticKey,
		shortID:          route.ShortID,
		authDomain:       route.AuthDomain,
		hasAuthDomain:    route.HasAuthDomain,
		matchPacket:      route.MatchPacket,
		fallback:         route.Fallback,
		fallbackPriority: route.FallbackPriority,
		rx:               make(chan sharedUDPPacket, sharedUDPRouteQueue),
		closeCh:          make(chan struct{}),
		deadlineWake:     make(chan struct{}, 1),
	}, nil
}

func (s *sharedUDPSocket) enqueue(pkt sharedUDPPacket) {
	if pkt.lease == nil {
		return
	}
	if s.closedFlag.Load() {
		pkt.lease.Release()
		return
	}
	s.rxMu.Lock()
	if s.rxClosed {
		s.rxMu.Unlock()
		pkt.lease.Release()
		return
	}
	if fn := s.directDeliver.Load(); fn != nil {
		s.rxMu.Unlock()
		(*fn)(pkt.lease, pkt.n, pkt.remote)
		return
	}
	select {
	case s.rx <- pkt:
		s.rxMu.Unlock()
	default:
		s.rxMu.Unlock()
		pkt.lease.Release()
	}
}

func (s *sharedUDPSocket) closeAndDrainRx() {
	s.rxMu.Lock()
	s.rxClosed = true
	for {
		select {
		case pkt := <-s.rx:
			pkt.lease.Release()
		default:
			s.rxMu.Unlock()
			return
		}
	}
}

func (s *sharedUDPSocket) failRead(err error) {
	s.errMu.Lock()
	if s.readErr == nil {
		s.readErr = err
	}
	s.errMu.Unlock()
	s.close.Do(func() {
		s.closedFlag.Store(true)
		s.directDeliver.Store(nil)
		s.fallbackFlowChecker.Store(nil)
		close(s.closeCh)
		s.closeAndDrainRx()
		s.wipeSensitive()
	})
}

func (s *sharedUDPSocket) recvOne() (sharedUDPPacket, error) {
	for {
		if s.closedFlag.Load() {
			return sharedUDPPacket{}, s.closedErr()
		}
		select {
		case <-s.closeCh:
			return sharedUDPPacket{}, s.closedErr()
		case pkt := <-s.rx:
			return pkt, nil
		default:
		}

		dl := s.readDeadline.Load()
		var timer *time.Timer
		var timerC <-chan time.Time
		if dl != nil {
			wait := time.Until(*dl)
			if wait <= 0 {
				return sharedUDPPacket{}, timeoutError{}
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case <-s.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return sharedUDPPacket{}, s.closedErr()
		case pkt := <-s.rx:
			if timer != nil {
				timer.Stop()
			}
			return pkt, nil
		case <-timerC:
			return sharedUDPPacket{}, timeoutError{}
		case <-s.deadlineWake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (s *sharedUDPSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	pkt, err := s.recvOne()
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	src, ok := pkt.lease.Bytes(pkt.n)
	n := 0
	if ok {
		n = copy(b, src)
	}
	pkt.lease.Release()
	return n, pkt.remote, nil
}

func (s *sharedUDPSocket) ReadBatch(b *dataplanessu2.Batch) (int, error) {
	if b == nil {
		return 0, dataplanessu2.ErrInvalidBatch
	}
	pkts := b.Packets()
	if len(pkts) == 0 {
		return 0, dataplanessu2.ErrInvalidBatch
	}
	first, err := s.recvOne()
	if err != nil {
		return 0, err
	}
	copyInto := func(dst *dataplanessu2.Datagram, pkt sharedUDPPacket) {
		src, ok := pkt.lease.Bytes(pkt.n)
		if ok {
			dst.Len = copy(dst.Data, src)
		} else {
			dst.Len = 0
		}
		dst.Addr = netip.AddrPortFrom(pkt.remote.Addr().Unmap(), pkt.remote.Port())
		dst.Zone = 0
		pkt.lease.Release()
	}
	copyInto(&pkts[0], first)
	count := 1
	for count < len(pkts) {
		select {
		case pkt := <-s.rx:
			copyInto(&pkts[count], pkt)
			count++
		default:
			return count, nil
		}
	}
	return count, nil
}

func (s *sharedUDPSocket) WriteBatchPrefix(b *dataplanessu2.Batch, count int) (int, error) {
	if s.closedFlag.Load() {
		return 0, net.ErrClosed
	}
	if b == nil {
		return 0, dataplanessu2.ErrInvalidBatch
	}
	pkts := b.Packets()
	if count < 1 || count > len(pkts) {
		return 0, dataplanessu2.ErrInvalidBatch
	}
	if s.protocol == UDPProtocolVQUIC {
		for i := range count {
			p := &pkts[i]
			if p.Len >= 24 && p.Data[0]&0x80 != 0 {
				if _, ver, _, scid, ok := dataplanevquic.PeekLongHeader(p.Data[:p.Len]); ok && ver == dataplanevquic.QUICVersion1 && len(scid) == dataplanevquic.ConnIDLen {
					var scidArr [dataplanevquic.ConnIDLen]byte
					copy(scidArr[:], scid)
					s.binding.registerVQUICCID(scidArr, s)
				}
			}
		}
	}
	if s.binding.batchConn != nil {
		return s.binding.batchConn.WriteBatchPrefix(b, count)
	}
	for i := range count {
		p := &pkts[i]
		n, err := s.binding.raw.WriteToUDPAddrPort(p.Data[:p.Len], p.Addr)
		if err != nil {
			return i, err
		}
		if n != p.Len {
			return i, io.ErrShortWrite
		}
	}
	return count, nil
}

func (s *sharedUDPSocket) VectorIOEnabled() bool {
	return s.binding != nil && s.binding.batchConn != nil && s.binding.batchConn.VectorIOEnabled()
}

func (s *sharedUDPSocket) KernelDropAccounting() bool {
	return s.binding != nil && s.binding.batchConn != nil && s.binding.batchConn.KernelDropAccounting()
}

func (s *sharedUDPSocket) KernelDrops() uint64 {
	if s.binding != nil && s.binding.batchConn != nil {
		return s.binding.batchConn.KernelDrops()
	}
	return 0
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
	if s.closedFlag.Load() {
		return 0, net.ErrClosed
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
		s.readDeadline.Store(nil)
	} else {
		dl := t
		s.readDeadline.Store(&dl)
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
		s.closedFlag.Store(true)
		s.directDeliver.Store(nil)
		s.fallbackFlowChecker.Store(nil)
		if s.binding != nil {
			s.binding.removeRoute(s)
		}
		close(s.closeCh)
		s.closeAndDrainRx()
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
	s.keyMu.Lock()
	clear(s.staticPrivate)
	s.staticKey = nil
	clear(s.shortID[:])
	clear(s.authDomain[:])
	s.hasAuthDomain = false
	s.keyMu.Unlock()
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
