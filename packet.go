package ivnp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/interfaces/destination"
)

const (
	MaxSendDatagramSize    = 32768
	MaxReceiveDatagramSize = 62690
)

type PacketConn struct{ socket *packetSocket }
type UnauthPacketConn struct{ socket *packetSocket }
type UnauthPacket struct {
	ClaimedSource    Hash
	HasClaimedSource bool
	FromPort         uint16
}

var _ net.PacketConn = (*PacketConn)(nil)

const (
	packetSocketActiveMask  int64 = (1 << 60) - 1
	packetSocketClosingBit  int64 = 1 << 60
	packetSocketDrainingBit int64 = 1 << 61
)

const (
	packetDeadlineNone    uint32 = 0
	packetDeadlineExpired uint32 = 1
	packetDeadlineClosed  uint32 = 2
)

type nonBlockingSubscription interface {
	TryReceive() (*destination.ReceivedMessage, bool, error)
}

// socketDeadlineContext is a reusable, socket-owned context.Context for one
// read or write deadline epoch. Boxing a pointer to this struct into
// context.Context incurs zero per-packet heap allocations.
type socketDeadlineContext struct {
	socket *packetSocket
	dir    packetDeadline
	done   chan struct{}
	reason atomic.Uint32
}

func newSocketDeadlineContext(s *packetSocket, dir packetDeadline) *socketDeadlineContext {
	return &socketDeadlineContext{
		socket: s,
		dir:    dir,
		done:   make(chan struct{}),
	}
}

func (c *socketDeadlineContext) Deadline() (time.Time, bool) {
	return c.socket.deadlineFor(c.dir)
}

func (c *socketDeadlineContext) Done() <-chan struct{} {
	return c.done
}

func (c *socketDeadlineContext) Err() error {
	switch c.reason.Load() {
	case packetDeadlineExpired:
		return context.DeadlineExceeded
	case packetDeadlineClosed:
		return context.Canceled
	default:
		return nil
	}
}

func (c *socketDeadlineContext) Value(any) any {
	return nil
}

type packetSocket struct {
	owner        *Destination
	endpoint     destination.DestinationEndpoint
	preparing    destination.PreparingDestinationEndpoint
	modern       destination.ModernDatagramEndpoint
	subscription destination.MessageSubscription
	tryRecv      nonBlockingSubscription
	network      string
	local        Addr
	maxPayload   int
	protocol     uint8
	baseTime     time.Time

	// opState packs active operation count in bits [0:59], closing in bit 60,
	// and draining in bit 61.
	opState           atomic.Int64
	readDeadlineNano  atomic.Int64 // 0 = no deadline; else monotonic nanos relative to baseTime
	writeDeadlineNano atomic.Int64 // 0 = no deadline; else monotonic nanos relative to baseTime
	readCtx           atomic.Pointer[socketDeadlineContext]
	writeCtx          atomic.Pointer[socketDeadlineContext]

	opsDrained     chan struct{}
	closeDone      chan struct{}
	closeErr       error
	stopOwnerWatch func() bool

	// mu guards closed, ownerClosed, deadlines, timers, and deadline epochs.
	// Never held while acquiring owner.mu.
	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	ownerClosed bool
	// +checklocks:mu
	readDeadline time.Time
	// +checklocks:mu
	writeDeadline time.Time
	// +checklocks:mu
	readTimer *time.Timer
	// +checklocks:mu
	writeTimer *time.Timer
	// +checklocks:mu
	readEpoch *socketDeadlineContext
	// +checklocks:mu
	writeEpoch *socketDeadlineContext
	// +checklocks:mu
	readEpochClosed bool
	// +checklocks:mu
	writeEpochClosed bool
}

// packetTarget splits a packet network name into a bound endpoint and a wire
// protocol. Generic names ("udp", "packet", "datagram", "ivnp") select the
// primary endpoint; a configured network name selects that context; the
// "-datagram1"/"-datagram2"/"-datagram3"/"-raw" suffixes pick the datagram
// protocol on any bound network.
func (d *Destination) packetTarget(network string) (destination.DestinationEndpoint, uint8, error) {
	if network != "" {
		if ep := d.endpoints[network]; ep != nil {
			return ep, 19, nil
		}
	}
	name := network
	protocol := uint8(19)
	switch network {
	case "", "udp", "udp4", "udp6", "packet", "datagram", "ivnp":
		name = ""
	case "session", "session-packet":
		name, protocol = "", dataplane.DatagramProtocolSession
	case "meta", "packet3", "datagram3":
		name, protocol = "", 20
	case "raw", "udp-raw":
		name, protocol = "", 18
	default:
		for _, suffix := range []struct {
			s    string
			code uint8
		}{
			{"-datagram1", 17}, {"-datagram3", 20}, {"-raw", 18},
			{"-datagram2", 19}, {"-datagram", 19}, {"-packet", 19},
			{"-session", dataplane.DatagramProtocolSession},
		} {
			if prefix, ok := strings.CutSuffix(network, suffix.s); ok && prefix != "" {
				name, protocol = prefix, suffix.code
				break
			}
		}
	}
	var ep destination.DestinationEndpoint
	if name == "" {
		ep = d.primaryEndpoint()
	} else if bound := d.endpoints[name]; bound != nil {
		ep = bound
	} else if name == "ivnp" {
		ep = d.primaryEndpoint()
	}
	if ep == nil {
		return nil, 0, ErrUnsupportedNetwork
	}
	return ep, protocol, nil
}

func (d *Destination) ListenPacket(network, address string) (*PacketConn, error) {
	return d.ListenPacketContext(context.Background(), network, address)
}

// ListenPacketContext serves the authenticated-source datagram protocols
// (17, datagram1; 19, datagram2; 241, session) only; see listenPacket.
func (d *Destination) ListenPacketContext(ctx context.Context, network, address string) (*PacketConn, error) {
	s, err := d.listenPacket(ctx, network, address, packetAuthSource)
	if err != nil {
		return nil, err
	}
	return &PacketConn{socket: s}, nil
}

func (d *Destination) ListenUnauthPacket(network, address string) (*UnauthPacketConn, error) {
	return d.ListenUnauthPacketContext(context.Background(), network, address)
}

// ListenUnauthPacketContext serves the claimed-source datagram protocols
// (18, raw; 20, datagram3) only; see listenPacket.
//
// For high-rate or low-latency datagrams, prefer datagram3 (protocol 20): it
// reuses an established ECIES-X25519-AEAD-Ratchet ExistingSession without
// per-packet Ed25519 signatures. Raw (protocol 18) intentionally encrypts every
// packet with an unbound X25519 NewSession to preserve sender unlinkability.
func (d *Destination) ListenUnauthPacketContext(ctx context.Context, network, address string) (*UnauthPacketConn, error) {
	s, err := d.listenPacket(ctx, network, address, packetClaimedSource)
	if err != nil {
		return nil, err
	}
	return &UnauthPacketConn{socket: s}, nil
}

// packetSourceClass selects which datagram protocol family a constructor
// accepts, keeping network selection orthogonal to authentication semantics.
type packetSourceClass uint8

const (
	packetAuthSource packetSourceClass = iota
	packetClaimedSource
)

func (c packetSourceClass) allows(protocol uint8) bool {
	if c == packetAuthSource {
		return protocol == 17 || protocol == 19 || protocol == dataplane.DatagramProtocolSession
	}
	return protocol == 18 || protocol == 20
}

func (c packetSourceClass) String() string {
	if c == packetAuthSource {
		return "ListenPacket"
	}
	return "ListenUnauthPacket"
}

func packetOtherClass(c packetSourceClass) string {
	if c == packetAuthSource {
		return "ListenUnauthPacket"
	}
	return "ListenPacket"
}

func (d *Destination) listenPacket(ctx context.Context, network, address string, class packetSourceClass) (_ *packetSocket, err error) {
	if ctx == nil {
		panic("nil context")
	}
	if d == nil {
		if err = ctx.Err(); err != nil {
			return nil, &net.OpError{Op: "listen", Net: network, Err: err}
		}
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	var local Addr
	defer func() {
		if err != nil {
			if d.ctx.Err() != nil {
				err = errors.Join(net.ErrClosed, err)
			}
			err = &net.OpError{Op: "listen", Net: network, Addr: local, Err: err}
		}
	}()
	if err = d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	ep, protocol, err := d.packetTarget(network)
	if err != nil {
		return nil, err
	}
	if !class.allows(protocol) {
		return nil, fmt.Errorf("datagram protocol %d is not served by %s: use the %s constructor", protocol, class, packetOtherClass(class))
	}
	local, err = parseBindAddress(d.hash, address)
	if err != nil {
		return nil, err
	}
	bounded, ok := ep.(destination.BoundedDestinationEndpoint)
	if !ok {
		return nil, ErrUnsupportedIdentity
	}
	maxPayload := MaxSendDatagramSize
	if protocol == 20 {
		maxPayload -= 34
	}
	if protocol == 17 || protocol == 19 {
		sizing, ok := ep.(destination.DatagramPayloadEndpoint)
		if !ok {
			return nil, ErrUnsupportedIdentity
		}
		maxPayload, err = sizing.DatagramMaxPayload(protocol)
		if err != nil {
			return nil, errors.Join(ErrUnsupportedIdentity, err)
		}
		if maxPayload < 0 || maxPayload > MaxSendDatagramSize {
			return nil, ErrUnsupportedIdentity
		}
	}
	if protocol == 19 || protocol == 20 {
		if _, ok := ep.(destination.ModernDatagramEndpoint); !ok {
			return nil, ErrUnsupportedIdentity
		}
	}
	s := &packetSocket{
		owner:      d,
		endpoint:   ep,
		network:    network,
		protocol:   protocol,
		local:      local,
		maxPayload: maxPayload,
		baseTime:   time.Now(),
		opsDrained: make(chan struct{}),
		closeDone:  make(chan struct{}),
	}
	s.preparing, _ = ep.(destination.PreparingDestinationEndpoint)
	s.modern, _ = ep.(destination.ModernDatagramEndpoint)
	s.initDeadlines()
	first, last := int(local.Port), int(local.Port)
	if first == 0 {
		first, last = 49152, 65535
	}
	for port := first; port <= last; port++ {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if err = d.checkOpen(); err != nil {
			return nil, err
		}
		s.subscription, err = bounded.SubscribeBounded(destination.DestinationRoute{Protocol: protocol, ToPort: uint16(port)}, d.packetQueue.MaxPackets, d.packetQueue.MaxBytes, d.owner.packetBudget)
		if err == nil {
			s.local.Port = uint16(port)
			break
		}
		if !errors.Is(err, dataplane.RouterErrDestinationRoute) {
			return nil, err
		}
		if local.Port != 0 {
			return nil, ErrAddressInUse
		}
	}
	if s.subscription == nil {
		return nil, ErrNoPortsAvailable
	}
	s.tryRecv, _ = s.subscription.(nonBlockingSubscription)
	if err = ctx.Err(); err != nil {
		return nil, errors.Join(err, s.subscription.Close())
	}
	s.stopOwnerWatch = context.AfterFunc(d.ctx, s.closeFromOwner)
	if err = d.registerResource(s); err != nil {
		s.stopOwnerWatch()
		return nil, errors.Join(err, s.subscription.Close())
	}
	return s, nil
}

func (c *PacketConn) LocalAddr() net.Addr       { return c.socket.local }
func (c *UnauthPacketConn) LocalAddr() Addr     { return c.socket.local }
func (c *PacketConn) MaxPayloadSize() int       { return c.socket.maxPayload }
func (c *UnauthPacketConn) MaxPayloadSize() int { return c.socket.maxPayload }
func (c *PacketConn) Close() error              { return c.socket.Close() }
func (c *UnauthPacketConn) Close() error        { return c.socket.Close() }
func (c *PacketConn) SetDeadline(t time.Time) error {
	return c.socket.setDeadline(t, packetBothDeadlines)
}
func (c *PacketConn) SetReadDeadline(t time.Time) error {
	return c.socket.setDeadline(t, packetReadDeadline)
}
func (c *PacketConn) SetWriteDeadline(t time.Time) error {
	return c.socket.setDeadline(t, packetWriteDeadline)
}
func (c *UnauthPacketConn) SetDeadline(t time.Time) error {
	return c.socket.setDeadline(t, packetBothDeadlines)
}
func (c *UnauthPacketConn) SetReadDeadline(t time.Time) error {
	return c.socket.setDeadline(t, packetReadDeadline)
}
func (c *UnauthPacketConn) SetWriteDeadline(t time.Time) error {
	return c.socket.setDeadline(t, packetWriteDeadline)
}

// +checklocksexclude:s.owner.mu
func (s *packetSocket) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.closeDone
		return s.closeErr
	}
	s.closed = true
	s.markDraining()
	s.closeContextsLocked()
	s.stopTimersLocked()
	stopWatch := s.stopOwnerWatch
	s.mu.Unlock()
	if stopWatch != nil {
		stopWatch()
	}
	err := s.subscription.Close()
	<-s.opsDrained
	s.owner.unregisterResource(s)
	s.closeErr = err
	close(s.closeDone)
	return err
}

type packetByteBudget struct {
	limit int64
	used  atomic.Int64
}

func newPacketBudget(limit int64) destination.ByteBudget { return &packetByteBudget{limit: limit} }

func (b *packetByteBudget) TryReserve(size int) bool {
	if b == nil || size < 0 {
		return false
	}
	n := int64(size)
	if n > b.limit {
		return false
	}
	if n == 0 {
		return b.used.Load() <= b.limit
	}
	for {
		used := b.used.Load()
		if used > b.limit-n {
			return false
		}
		if b.used.CompareAndSwap(used, used+n) {
			return true
		}
	}
}

func (b *packetByteBudget) Release(size int) {
	if b == nil || size <= 0 {
		return
	}
	n := int64(size)
	for {
		used := b.used.Load()
		if n > used {
			return
		}
		if b.used.CompareAndSwap(used, used-n) {
			return
		}
	}
}
