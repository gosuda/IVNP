package vquic

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultMaxFallbackProxies = 64
	defaultFallbackIdleTTL    = 10 * time.Second
	maxFallbackUDPBytes       = 2048
)

type fallbackSlot struct {
	conn     net.Conn
	lastUsed time.Time
}

// UDPFallbackProxy transparently relays unauthenticated QUIC/UDP probes to a
// genuine external HTTP/3 target over bounded per-source connected UDP sockets.
type UDPFallbackProxy struct {
	maxProxies int
	idleTTL    time.Duration
	dial       func(context.Context, string) (net.Conn, error)

	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	slots map[netip.AddrPort]*fallbackSlot
	wg    sync.WaitGroup
}

// NewUDPFallbackProxy creates a bounded UDP active-probe relay.
func NewUDPFallbackProxy(maxProxies int, idleTTL time.Duration, dial func(context.Context, string) (net.Conn, error)) *UDPFallbackProxy {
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
	return &UDPFallbackProxy{
		maxProxies: maxProxies,
		idleTTL:    idleTTL,
		dial:       dial,
		slots:      make(map[netip.AddrPort]*fallbackSlot),
	}
}

// Forward relays rawDatagram from source to target and delivers upstream UDP
// replies back via reply(source, datagram).
func (p *UDPFallbackProxy) Forward(ctx context.Context, source netip.AddrPort, target string, rawDatagram []byte, reply func(netip.AddrPort, []byte)) error {
	if target == "" || !source.IsValid() || len(rawDatagram) == 0 {
		return nil
	}
	conn, err := p.getOrOpenSlot(ctx, source, target, reply)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(rawDatagram)
	return err
}

func (p *UDPFallbackProxy) getOrOpenSlot(ctx context.Context, source netip.AddrPort, target string, reply func(netip.AddrPort, []byte)) (net.Conn, error) {
	now := time.Now()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrClosed
	}
	if existing := p.slots[source]; existing != nil {
		existing.lastUsed = now
		conn := existing.conn
		p.mu.Unlock()
		return conn, nil
	}
	p.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := p.dial(dialCtx, target)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return nil, ErrClosed
	}
	if existing := p.slots[source]; existing != nil {
		existing.lastUsed = now
		existingConn := existing.conn
		p.mu.Unlock()
		_ = conn.Close()
		return existingConn, nil
	}
	if len(p.slots) >= p.maxProxies {
		p.evictOldestLocked()
	}
	slot := &fallbackSlot{conn: conn, lastUsed: now}
	p.slots[source] = slot
	p.wg.Add(1)
	p.mu.Unlock()

	go p.readLoop(source, slot, reply)
	return conn, nil
}

// +checklocks:p.mu
func (p *UDPFallbackProxy) evictOldestLocked() {
	var oldestKey netip.AddrPort
	var oldestSlot *fallbackSlot
	for key, slot := range p.slots {
		if oldestSlot == nil || slot.lastUsed.Before(oldestSlot.lastUsed) {
			oldestKey = key
			oldestSlot = slot
		}
	}
	if oldestSlot != nil {
		delete(p.slots, oldestKey)
		_ = oldestSlot.conn.Close()
	}
}

func (p *UDPFallbackProxy) readLoop(source netip.AddrPort, slot *fallbackSlot, reply func(netip.AddrPort, []byte)) {
	defer p.wg.Done()
	defer p.removeSlot(source, slot)
	buf := make([]byte, maxFallbackUDPBytes)
	for {
		_ = slot.conn.SetReadDeadline(time.Now().Add(p.idleTTL))
		n, err := slot.conn.Read(buf)
		if err != nil {
			return
		}
		p.mu.Lock()
		slot.lastUsed = time.Now()
		p.mu.Unlock()
		if reply != nil && n > 0 {
			reply(source, append([]byte(nil), buf[:n]...))
		}
	}
}

func (p *UDPFallbackProxy) removeSlot(source netip.AddrPort, slot *fallbackSlot) {
	p.mu.Lock()
	if cur := p.slots[source]; cur == slot {
		delete(p.slots, source)
	}
	p.mu.Unlock()
	_ = slot.conn.Close()
}

// Close closes all active fallback UDP sockets and waits for relay goroutines.
func (p *UDPFallbackProxy) Close() error {
	p.mu.Lock()
	p.closed = true
	conns := make([]net.Conn, 0, len(p.slots))
	for key, slot := range p.slots {
		conns = append(conns, slot.conn)
		delete(p.slots, key)
	}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	p.wg.Wait()
	return nil
}
