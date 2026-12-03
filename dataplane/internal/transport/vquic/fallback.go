package vquic

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const (
	defaultMaxFallbackProxies = 64
	defaultFallbackIdleTTL    = 10 * time.Second
	maxFallbackUDPBytes       = 2048
)

type fallbackSlot struct {
	conn      net.Conn
	flow      *veil.FallbackFlow
	release   func()
	stopCh    chan struct{}
	closeOnce sync.Once
	// lastUsedNano is guarded by the owning UDPFallbackProxy.mu.
	lastUsedNano int64
}

func (s *fallbackSlot) close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		close(s.stopCh)
		_ = s.conn.Close()
		if s.release != nil {
			s.release()
		}
	})
}

// UDPFallbackProxy transparently relays unauthenticated QUIC/UDP probes to a
// genuine external HTTP/3 target over bounded per-source connected UDP sockets
// with two-gear anti-open-proxy rate limiting and 3x anti-amplification bounds.
type UDPFallbackProxy struct {
	maxProxies int
	idleTTL    time.Duration
	dial       func(context.Context, string) (net.Conn, error)
	limiter    *veil.FallbackLimiter
	closeCh    chan struct{}
	epoch      time.Time

	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	slots       map[netip.AddrPort]*fallbackSlot
	activeCount atomic.Int32
	wg          sync.WaitGroup
}

// NewUDPFallbackProxy creates a bounded UDP active-probe relay with default
// hardened anti-open-proxy and anti-amplification limits.
func NewUDPFallbackProxy(maxProxies int, idleTTL time.Duration, dial func(context.Context, string) (net.Conn, error)) *UDPFallbackProxy {
	return NewUDPFallbackProxyWithLimiter(maxProxies, idleTTL, dial, nil)
}

// NewUDPFallbackProxyWithLimiter creates a bounded UDP active-probe relay
// backed by limiter (defaults to DefaultUDPFallbackPolicy when nil).
func NewUDPFallbackProxyWithLimiter(maxProxies int, idleTTL time.Duration, dial func(context.Context, string) (net.Conn, error), limiter *veil.FallbackLimiter) *UDPFallbackProxy {
	if maxProxies <= 0 {
		maxProxies = defaultMaxFallbackProxies
	}
	if idleTTL <= 0 {
		idleTTL = defaultFallbackIdleTTL
	}
	if dial == nil {
		var d net.Dialer
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "udp", addr)
		}
	}
	if limiter == nil {
		limiter = veil.NewFallbackLimiter(veil.DefaultUDPFallbackPolicy(), nil)
	}
	return &UDPFallbackProxy{
		maxProxies: maxProxies,
		idleTTL:    idleTTL,
		dial:       dial,
		limiter:    limiter,
		closeCh:    make(chan struct{}),
		epoch:      time.Now(),
		slots:      make(map[netip.AddrPort]*fallbackSlot),
	}
}

func (p *UDPFallbackProxy) nowNano() int64 {
	if p.epoch.IsZero() {
		return time.Now().UnixNano()
	}
	return int64(time.Since(p.epoch))
}

func normalizeFallbackSource(source netip.AddrPort) netip.AddrPort {
	if !source.IsValid() {
		return source
	}
	return netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
}

// HasFlow reports whether source currently owns an active fallback UDP relay
// slot, allowing follow-up QUIC Handshake/0-RTT/1-RTT packets (with arbitrary
// upstream CDN SCID lengths) to be relayed without opening new sockets.
func (p *UDPFallbackProxy) HasFlow(source netip.AddrPort) bool {
	if p == nil || !source.IsValid() || p.activeCount.Load() == 0 {
		return false
	}
	norm := normalizeFallbackSource(source)
	p.mu.Lock()
	_, ok := p.slots[norm]
	p.mu.Unlock()
	return ok
}

// Forward relays rawDatagram from source to target and delivers upstream UDP
// replies back via reply(source, datagram), enforcing per-subnet concurrency,
// anti-amplification, byte/packet caps, and Gear-2 slow-rate pacing. When
// target is empty, Forward reuses an existing active slot for source if present
// and never opens a new upstream socket.
func (p *UDPFallbackProxy) Forward(ctx context.Context, source netip.AddrPort, target string, rawDatagram []byte, reply func(netip.AddrPort, []byte)) error {
	if !source.IsValid() || len(rawDatagram) == 0 {
		return nil
	}
	if target == "" && p.activeCount.Load() == 0 {
		return nil
	}
	normSource := normalizeFallbackSource(source)
	slot, err := p.getOrOpenSlot(ctx, normSource, source, target, reply)
	if err != nil || slot == nil {
		return err
	}
	if !slot.flow.RecordUDPInbound(int64(len(rawDatagram))) {
		p.removeSlot(normSource, slot)
		return veil.ErrFallbackBudgetEnd
	}
	_ = slot.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = slot.conn.Write(rawDatagram)
	return err
}

func (p *UDPFallbackProxy) getOrOpenSlot(ctx context.Context, normSource, replySource netip.AddrPort, target string, reply func(netip.AddrPort, []byte)) (*fallbackSlot, error) {
	nowNano := p.nowNano()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrClosed
	}
	if existing := p.slots[normSource]; existing != nil {
		existing.lastUsedNano = nowNano
		p.mu.Unlock()
		return existing, nil
	}
	if target == "" {
		p.mu.Unlock()
		return nil, nil
	}
	p.mu.Unlock()

	release, ok := p.limiter.Acquire(net.UDPAddrFromAddrPort(normSource))
	if !ok {
		return nil, veil.ErrFallbackRejected
	}

	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := p.dial(dialCtx, target)
	if err != nil {
		release()
		return nil, err
	}

	var evicted *fallbackSlot
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		release()
		return nil, ErrClosed
	}
	if existing := p.slots[normSource]; existing != nil {
		existing.lastUsedNano = nowNano
		p.mu.Unlock()
		_ = conn.Close()
		release()
		return existing, nil
	}
	if len(p.slots) >= p.maxProxies {
		evicted = p.evictOldestLocked()
	}
	slot := &fallbackSlot{
		conn:         conn,
		flow:         p.limiter.NewFlow(),
		release:      release,
		stopCh:       make(chan struct{}),
		lastUsedNano: nowNano,
	}
	p.slots[normSource] = slot
	p.activeCount.Store(int32(len(p.slots)))
	p.wg.Add(1)
	p.mu.Unlock()

	if evicted != nil {
		evicted.close()
	}
	go p.readLoop(normSource, replySource, slot, reply)
	return slot, nil
}

// +checklocks:p.mu
func (p *UDPFallbackProxy) evictOldestLocked() *fallbackSlot {
	var oldestKey netip.AddrPort
	var oldestSlot *fallbackSlot
	for key, slot := range p.slots {
		if oldestSlot == nil || slot.lastUsedNano < oldestSlot.lastUsedNano {
			oldestKey = key
			oldestSlot = slot
		}
	}
	if oldestSlot != nil {
		delete(p.slots, oldestKey)
		p.activeCount.Store(int32(len(p.slots)))
	}
	return oldestSlot
}

func (p *UDPFallbackProxy) readLoop(normSource, replySource netip.AddrPort, slot *fallbackSlot, reply func(netip.AddrPort, []byte)) {
	defer p.wg.Done()
	defer p.removeSlot(normSource, slot)
	buf := make([]byte, maxFallbackUDPBytes)
	for {
		rem := slot.flow.Remaining()
		if rem <= 0 {
			return
		}
		deadline := time.Now().Add(min(p.idleTTL, rem))
		_ = slot.conn.SetReadDeadline(deadline)
		n, err := slot.conn.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		waitDur, allowed := slot.flow.AllowUDPOutbound(int64(n))
		if !allowed {
			return
		}
		if waitDur > 0 {
			timer := time.NewTimer(waitDur)
			select {
			case <-timer.C:
			case <-slot.stopCh:
				timer.Stop()
				return
			case <-p.closeCh:
				timer.Stop()
				return
			}
		}
		p.mu.Lock()
		slot.lastUsedNano = p.nowNano()
		p.mu.Unlock()
		if reply != nil {
			reply(replySource, append([]byte(nil), buf[:n]...))
		}
	}
}

func (p *UDPFallbackProxy) removeSlot(normSource netip.AddrPort, slot *fallbackSlot) {
	p.mu.Lock()
	if cur := p.slots[normSource]; cur == slot {
		delete(p.slots, normSource)
		p.activeCount.Store(int32(len(p.slots)))
	}
	p.mu.Unlock()
	slot.close()
}

// Close closes all active fallback UDP sockets and waits for relay goroutines.
func (p *UDPFallbackProxy) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.closeCh)
	}
	slots := make([]*fallbackSlot, 0, len(p.slots))
	for key, slot := range p.slots {
		slots = append(slots, slot)
		delete(p.slots, key)
	}
	p.activeCount.Store(0)
	p.mu.Unlock()
	for _, slot := range slots {
		slot.close()
	}
	p.wg.Wait()
	return nil
}
