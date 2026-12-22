package router

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

// Endpoint identifies a socket endpoint. SocketRuntime implementations define
// how Network and Address are interpreted; NativeSocketRuntime passes both
// directly to the Go networking stack.
type Endpoint struct {
	Network string
	Address string
}

// UDPSocket is the bound-UDP-socket surface transports consume. It is the
// ssu2 package contract so the batch I/O wrapper stays usable without a
// kernel socket.
type UDPSocket = ssu2.UDPSocket

// SocketRuntime supplies the IP-facing sockets used by transport managers.
// I2P streaming sessions are provided by the streaming/tunnel package.
// Implementations may return virtual sockets: ListenUDP only requires the
// UDPSocket surface, and transport dials use DialStream.
type SocketRuntime interface {
	ListenStream(context.Context, Endpoint) (net.Listener, error)
	DialStream(context.Context, Endpoint) (net.Conn, error)
	ListenUDP(context.Context, Endpoint) (UDPSocket, error)
}

// OutboundUDPSocketRuntime is an optional SocketRuntime extension for opening
// per-peer outbound-only UDP sockets without binding a wildcard listener.
type OutboundUDPSocketRuntime interface {
	OpenOutboundUDP(context.Context, ConnectedUDPSocketConfig) (UDPSocket, error)
}

// NativeSocketRuntime maps Endpoints to the standard library networking APIs
// with hardened TCP defaults: Multipath TCP is disabled on listeners and
// dialers (matching standard nginx/CDN SYN-ACK options on Linux), and Go's
// default 15s kernel TCP KeepAlive is disabled when the caller leaves KeepAlive
// unset (explicit KeepAlive > 0 or KeepAliveConfig.Enable == true is preserved).
type NativeSocketRuntime struct {
	Dialer       net.Dialer
	ListenConfig net.ListenConfig
}

func hardenTCPListenConfig(lc net.ListenConfig) net.ListenConfig {
	lc.SetMultipathTCP(false)
	if !lc.KeepAliveConfig.Enable && lc.KeepAlive == 0 {
		lc.KeepAlive = -1
	}
	return lc
}

func hardenTCPDialer(d net.Dialer) net.Dialer {
	d.SetMultipathTCP(false)
	if !d.KeepAliveConfig.Enable && d.KeepAlive == 0 {
		d.KeepAlive = -1
	}
	return d
}

func newHardenedTCPDialer() net.Dialer {
	return hardenTCPDialer(net.Dialer{})
}

// IsNativeSocketRuntime reports whether rt is backed by the host OS network
// stack (nil, *NativeSocketRuntime, or a *SharedPortMux wrapping a native
// runtime) rather than a virtual or deterministic simulation runtime.
func IsNativeSocketRuntime(rt SocketRuntime) bool {
	if rt == nil {
		return true
	}
	switch v := rt.(type) {
	case *NativeSocketRuntime:
		return v != nil
	case *SharedPortMux:
		return v != nil && IsNativeSocketRuntime(v.base)
	default:
		return false
	}
}

// NativeSocketControl returns the Dialer.Control hook from a
// *NativeSocketRuntime (unwrapping *SharedPortMux recursively), or nil when
// none is configured.
func NativeSocketControl(rt SocketRuntime) func(string, string, syscall.RawConn) error {
	switch v := rt.(type) {
	case *NativeSocketRuntime:
		if v == nil {
			return nil
		}
		return v.Dialer.Control
	case *SharedPortMux:
		if v == nil {
			return nil
		}
		return NativeSocketControl(v.base)
	default:
		return nil
	}
}

// OriginProfile holds an opaque, lock-free calibrated Veil origin server
// fingerprint shared between control-plane calibration and inbound VTLS/VQUIC
// handshakes without exposing internal veil profile types across layers.
type OriginProfile struct {
	cache veil.OriginProfileCache
}

// Refresh probes fallbackAddr for sni (enforcing public-unicast SSRF guards)
// and atomically updates the cached profile only on success.
func (p *OriginProfile) Refresh(
	ctx context.Context,
	fallbackAddr, sni string,
	socketControl func(string, string, syscall.RawConn) error,
) error {
	if p == nil {
		return veil.ErrOriginProbeRejected
	}
	return p.cache.Refresh(ctx, fallbackAddr, sni, socketControl)
}

// Calibrated reports whether at least one origin probe succeeded.
func (p *OriginProfile) Calibrated() bool {
	if p == nil {
		return false
	}
	_, ok := p.cache.Load()
	return ok
}

func (p *OriginProfile) rawCache() *veil.OriginProfileCache {
	if p == nil {
		return nil
	}
	return &p.cache
}

func (n *NativeSocketRuntime) ListenStream(ctx context.Context, endpoint Endpoint) (net.Listener, error) {
	lc := hardenTCPListenConfig(n.ListenConfig)
	return lc.Listen(ctx, endpoint.Network, endpoint.Address)
}

func (n *NativeSocketRuntime) DialStream(ctx context.Context, endpoint Endpoint) (net.Conn, error) {
	d := hardenTCPDialer(n.Dialer)
	return d.DialContext(ctx, endpoint.Network, endpoint.Address)
}

func (n *NativeSocketRuntime) ListenUDP(ctx context.Context, endpoint Endpoint) (UDPSocket, error) {
	packet, err := n.ListenConfig.ListenPacket(ctx, endpoint.Network, endpoint.Address)
	if err != nil {
		return nil, err
	}
	udp, ok := packet.(*net.UDPConn)
	if !ok {
		_ = packet.Close()
		return nil, net.ErrClosed
	}
	const udpSocketBufferBytes = 4 << 20
	_ = udp.SetReadBuffer(udpSocketBufferBytes)
	_ = udp.SetWriteBuffer(udpSocketBufferBytes)
	return udp, nil
}

func (n *NativeSocketRuntime) OpenOutboundUDP(_ context.Context, cfg ConnectedUDPSocketConfig) (UDPSocket, error) {
	if cfg.DialUDP == nil && n.Dialer.Control != nil {
		dialer := n.Dialer
		cfg.DialUDPWithContext = func(dialCtx context.Context, remote netip.AddrPort) (net.Conn, error) {
			network := "udp6"
			if remote.Addr().Is4() {
				network = "udp4"
			}
			conn, err := dialer.DialContext(dialCtx, network, remote.String())
			if err != nil {
				return nil, err
			}
			if udp, ok := conn.(*net.UDPConn); ok {
				_ = udp.SetReadBuffer(connectedUDPSocketBufferBytes)
				_ = udp.SetWriteBuffer(connectedUDPSocketBufferBytes)
			}
			return conn, nil
		}
	}
	return NewConnectedUDPSocket(cfg)
}

var _ SocketRuntime = (*NativeSocketRuntime)(nil)
var _ OutboundUDPSocketRuntime = (*NativeSocketRuntime)(nil)
