package ivnp

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

// dialHedgeDelay staggers each subsequent network leg of an unqualified dial.
// The first bound network starts immediately; every further leg starts only
// after the previous one had this much head start, so a fast dedicated network
// wins without delaying a slow public fallback beyond one hedge interval.
const dialHedgeDelay = 250 * time.Millisecond

// namedEndpoint pairs a bound network name with its destination endpoint.
type namedEndpoint struct {
	name string
	ep   destination.DestinationEndpoint
}

// dialResult is one raced leg's outcome; a non-nil conn must be either the
// winner or closed by the caller.
type dialResult struct {
	name string
	conn net.Conn
	err  error
}

type Dialer struct {
	Destination *Destination
	Timeout     time.Duration
	Deadline    time.Time
	LocalPort   uint16
	// Policy optionally overrides the Destination's DialPolicy.
	// If nil, Destination.DialPolicy is inherited.
	Policy *DialPolicy
}

func (d *Dialer) resolvePolicy() DialPolicy {
	if d != nil && d.Policy != nil {
		p := *d.Policy
		if p.Strategy == DialHappyEyeballs && p.FallbackDelay <= 0 {
			p.FallbackDelay = DefaultHappyEyeballsDelay
		}
		return p
	}
	if d != nil && d.Destination != nil {
		p := d.Destination.dialPolicy
		if p.Strategy == DialHappyEyeballs && p.FallbackDelay <= 0 {
			p.FallbackDelay = DefaultHappyEyeballsDelay
		}
		return p
	}
	return DialPolicy{Strategy: DialHappyEyeballs, FallbackDelay: DefaultHappyEyeballsDelay}
}

type ListenConfig struct {
	Destination *Destination
}

// streamEndpoints resolves a stream network name to the bound endpoints it
// addresses according to the dial policy. An exact bound network name (or
// "<name>-stream") selects that network directly. Generic network names ("",
// "tcp", "tcp4", "tcp6", "stream", "ivnp", "ivnp-stream") select every bound
// network allowed by policy.Networks in preference order.
func (d *Destination) streamEndpoints(network string, policy DialPolicy) ([]namedEndpoint, error) {
	if network != "" {
		if ep := d.endpoints[network]; ep != nil {
			return []namedEndpoint{{name: network, ep: ep}}, nil
		}
		if name, ok := strings.CutSuffix(network, "-stream"); ok && name != "" {
			if ep := d.endpoints[name]; ep != nil {
				return []namedEndpoint{{name: name, ep: ep}}, nil
			}
		}
	}
	switch network {
	case "", "tcp", "tcp4", "tcp6", "stream", "ivnp", "ivnp-stream":
		return d.filteredEndpoints(policy)
	default:
		return nil, ErrUnsupportedNetwork
	}
}

func (d *Destination) filteredEndpoints(policy DialPolicy) ([]namedEndpoint, error) {
	if len(policy.Networks) == 0 {
		return d.allEndpoints(), nil
	}
	eps := make([]namedEndpoint, 0, len(policy.Networks))
	for _, name := range policy.Networks {
		if ep := d.endpoints[name]; ep != nil {
			eps = append(eps, namedEndpoint{name: name, ep: ep})
		}
	}
	if len(eps) == 0 {
		return nil, ErrUnsupportedNetwork
	}
	return eps, nil
}

func (d *Destination) allEndpoints() []namedEndpoint {
	eps := make([]namedEndpoint, 0, len(d.nets))
	for _, name := range d.nets {
		eps = append(eps, namedEndpoint{name: name, ep: d.endpoints[name]})
	}
	return eps
}

func (d *Destination) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *Destination) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&Dialer{Destination: d}).DialContext(ctx, network, address)
}

// DialStream opens a stream to address across all bound networks using the
// destination's DialPolicy (Happy Eyeballs by default).
func (d *Destination) DialStream(ctx context.Context, address string) (net.Conn, error) {
	return d.DialContext(ctx, "", address)
}

// DialNetwork opens a stream to address strictly over the named bound network
// (for example, "lan" or "i2p"), bypassing multi-network racing.
func (d *Destination) DialNetwork(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	if d == nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: ErrDestinationRequired}
	}
	if _, ok := d.endpoints[network]; !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: ErrUnsupportedNetwork}
	}
	return (&Dialer{
		Destination: d,
		Policy:      &DialPolicy{Strategy: DialSequential, Networks: []string{network}},
	}).DialContext(ctx, network, address)
}

func (d *Dialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	if d.Destination == nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: ErrDestinationRequired}
	}
	owner := d.Destination
	if err := owner.beginOperation(); err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	defer owner.endOperation()
	if d.Timeout < 0 {
		return nil, &net.OpError{Op: "dial", Net: network, Err: invalidConfig("Dialer.Timeout")}
	}
	policy := d.resolvePolicy()
	eps, err := owner.streamEndpoints(network, policy)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	deadline := d.Deadline
	if d.Timeout > 0 {
		limit := time.Now().Add(d.Timeout)
		if deadline.IsZero() || limit.Before(deadline) {
			deadline = limit
		}
	}
	setup, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(owner.ctx, cancel)
	defer func() { stop(); cancel() }()
	if parent, ok := setup.Deadline(); !deadline.IsZero() && (!ok || deadline.Before(parent)) {
		limited, expire := context.WithDeadlineCause(setup, deadline, os.ErrDeadlineExceeded)
		defer expire()
		setup = limited
	}
	target, err := resolveAddr(setup, owner.owner.resolver, address)
	if err == nil && (target.Hash == (Hash{}) || target.Port == 0) {
		err = ErrAddressInvalid
	}
	if err == nil {
		err = setup.Err()
	}
	var connection net.Conn
	var netName string
	if err == nil {
		connection, netName, err = dialEndpoints(setup, eps, policy, target.String(), d.LocalPort)
	}
	if err == nil {
		err = setup.Err()
	}
	if err != nil {
		if connection != nil {
			err = errors.Join(err, connection.Close())
		}
		if errors.Is(err, context.DeadlineExceeded) && errors.Is(context.Cause(setup), os.ErrDeadlineExceeded) {
			err = os.ErrDeadlineExceeded
		}
		if owner.ctx.Err() != nil {
			err = errors.Join(net.ErrClosed, err)
		}
		return nil, &net.OpError{Op: "dial", Net: network, Addr: target, Err: err}
	}
	wrapped, err := owner.wrapStream(connection, network, netName)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Addr: target, Err: err}
	}
	return wrapped, nil
}

// dialEndpoints dials the target across candidate endpoints according to policy.
// In DialParallel mode, all candidates are dialed simultaneously with zero delay.
// In DialHappyEyeballs mode (default), subsequent legs are staggered by policy.FallbackDelay.
// In DialSequential mode, candidates are attempted one by one in preference order.
func dialEndpoints(setup context.Context, eps []namedEndpoint, policy DialPolicy, target string, localPort uint16) (net.Conn, string, error) {
	if len(eps) == 1 {
		backend, ok := eps[0].ep.(destination.StreamDestinationEndpoint)
		if !ok {
			return nil, "", ErrUnsupportedIdentity
		}
		conn, err := backend.DialStream(setup, target, localPort)
		if err != nil {
			return nil, "", err
		}
		return conn, eps[0].name, nil
	}

	if policy.Strategy == DialSequential {
		var errs []error
		for _, entry := range eps {
			if err := setup.Err(); err != nil {
				errs = append(errs, err)
				break
			}
			backend, ok := entry.ep.(destination.StreamDestinationEndpoint)
			if !ok {
				errs = append(errs, ErrUnsupportedIdentity)
				continue
			}
			conn, err := backend.DialStream(setup, target, localPort)
			if err == nil {
				return conn, entry.name, nil
			}
			errs = append(errs, err)
		}
		return nil, "", errors.Join(errs...)
	}

	results := make(chan dialResult, len(eps))
	race, cancel := context.WithCancel(setup)
	defer cancel()
	var won atomic.Bool

	for i := range eps {
		go func(i int) {
			if policy.Strategy == DialHappyEyeballs && i > 0 {
				delay := policy.FallbackDelay
				if delay <= 0 {
					delay = DefaultHappyEyeballsDelay
				}
				timer := time.NewTimer(delay * time.Duration(i))
				select {
				case <-timer.C:
				case <-race.Done():
					timer.Stop()
					results <- dialResult{name: eps[i].name, err: race.Err()}
					return
				}
			}
			backend, ok := eps[i].ep.(destination.StreamDestinationEndpoint)
			var conn net.Conn
			var err error
			if !ok {
				err = ErrUnsupportedIdentity
			} else {
				conn, err = backend.DialStream(race, target, localPort)
			}
			if err == nil && won.Load() {
				_ = conn.Close()
				conn = nil
			}
			results <- dialResult{name: eps[i].name, conn: conn, err: err}
		}(i)
	}

	pending := len(eps)
	var errs []error
	for pending > 0 {
		r := <-results
		pending--
		if r.err == nil && !won.Swap(true) {
			cancel()
			go drainDialResults(results, pending)
			return r.conn, r.name, nil
		}
		if r.conn != nil {
			_ = r.conn.Close()
		}
		errs = append(errs, r.err)
	}
	return nil, "", errors.Join(errs...)
}

// drainDialResults closes connections produced by legs that lost the race.
func drainDialResults(results <-chan dialResult, n int) {
	for i := 0; i < n; i++ {
		if r := <-results; r.conn != nil {
			_ = r.conn.Close()
		}
	}
}

func (d *Destination) Listen(network, address string) (net.Listener, error) {
	return d.ListenContext(context.Background(), network, address)
}

func (d *Destination) ListenContext(ctx context.Context, network, address string) (net.Listener, error) {
	return (&ListenConfig{Destination: d}).Listen(ctx, network, address)
}

// ListenStream listens for incoming streams on address across all bound
// networks, returning a merged listener when multiple networks are bound.
func (d *Destination) ListenStream(ctx context.Context, address string) (net.Listener, error) {
	return d.ListenContext(ctx, "", address)
}

// ListenNetwork listens for incoming streams strictly on the named bound
// network (for example, "lan" or "i2p").
func (d *Destination) ListenNetwork(ctx context.Context, network, address string) (net.Listener, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if d == nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	if _, ok := d.endpoints[network]; !ok {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrUnsupportedNetwork}
	}
	return d.ListenContext(ctx, network, address)
}

func (lc *ListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if lc.Destination == nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	d := lc.Destination
	if err := d.beginOperation(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	defer d.endOperation()
	eps, err := d.streamEndpoints(network, DialPolicy{})
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	local, err := parseBindAddress(d.hash, address)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	setup, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer func() { stop(); cancel() }()
	subs := make([]*streamListener, 0, len(eps))
	for _, ne := range eps {
		backend, ok := ne.ep.(destination.StreamDestinationEndpoint)
		if !ok {
			err = ErrUnsupportedIdentity
			break
		}
		var listener net.Listener
		listener, err = backend.ListenStream(setup, local.String())
		if err == nil {
			err = setup.Err()
		}
		if err != nil {
			break
		}
		bound, parseErr := ParseAddr(listener.Addr().String())
		if parseErr != nil {
			err = errors.Join(parseErr, listener.Close())
			break
		}
		subs = append(subs, &streamListener{Listener: listener, owner: d, addr: bound, network: ne.name, netName: ne.name})
	}
	if err != nil {
		for _, sub := range subs {
			err = errors.Join(err, sub.Listener.Close())
		}
		if d.ctx.Err() != nil {
			err = errors.Join(net.ErrClosed, err)
		}
		return nil, &net.OpError{Op: "listen", Net: network, Addr: local, Err: err}
	}
	if len(subs) == 1 {
		wrapped := subs[0]
		wrapped.network = network
		if err = d.registerResource(wrapped); err != nil {
			return nil, errors.Join(err, wrapped.Close())
		}
		return wrapped, nil
	}
	merged := newMergedListener(d, subs)
	if err = d.registerResource(merged); err != nil {
		return nil, errors.Join(err, merged.Close())
	}
	return merged, nil
}

func (lc *ListenConfig) ListenPacket(ctx context.Context, network, address string) (*PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if lc.Destination == nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	return lc.Destination.ListenPacketContext(ctx, network, address)
}

func (lc *ListenConfig) ListenUnauthPacket(ctx context.Context, network, address string) (*UnauthPacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if lc.Destination == nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	return lc.Destination.ListenUnauthPacketContext(ctx, network, address)
}

type streamConn struct {
	net.Conn
	owner   *Destination
	local   Addr
	remote  Addr
	network string
	netName string
	once    sync.Once
	err     error
}

// StreamInfo describes an established IVNP stream connection.
type StreamInfo struct {
	// Network is the bound network context name (for example "ivnp_net", "i2p",
	// or a dedicated network name) that established this stream.
	Network string
	// Path reports whether this stream was established directly (0-hop) or
	// through a relayed tunnel path.
	Path ConnectionPath
	// LocalAddr is the local destination hash and virtual I2P port.
	LocalAddr Addr
	// RemoteAddr is the authenticated peer destination hash and virtual I2P port.
	RemoteAddr Addr
	// RemoteDestination is an independent copy of the authenticated peer's
	// I2P-base64 public destination identity, when exposed by the underlying stream.
	RemoteDestination []byte
}

// ParseDestinationPublicKey extracts the Ed25519 signing public key from an
// I2P-base64 encoded public destination identity (such as
// Destination.Destination() or StreamInfo.RemoteDestination).
func ParseDestinationPublicKey(encoded []byte) (ed25519.PublicKey, error) {
	if len(encoded) == 0 {
		return nil, ErrUnsupportedIdentity
	}
	raw, err := foundation.DecodeI2PBase64(encoded)
	if err != nil {
		return nil, errors.Join(ErrUnsupportedIdentity, err)
	}
	id, n, err := foundation.ParseIdentity(raw)
	if err != nil || n != len(raw) {
		return nil, errors.Join(ErrUnsupportedIdentity, err)
	}
	if id.SigningKeyType() != foundation.SigningEdDSASHA512Ed25519 {
		return nil, ErrUnsupportedIdentity
	}
	first, rest := id.SigningKeyParts()
	if len(first)+len(rest) != ed25519.PublicKeySize {
		return nil, ErrUnsupportedIdentity
	}
	key := make(ed25519.PublicKey, 0, ed25519.PublicKeySize)
	key = append(key, first...)
	key = append(key, rest...)
	return key, nil
}

// RemoteSigningKey extracts the authenticated peer's Ed25519 signing public key
// from RemoteDestination.
func (s StreamInfo) RemoteSigningKey() (ed25519.PublicKey, error) {
	return ParseDestinationPublicKey(s.RemoteDestination)
}

// ConnInfo reports IVNP metadata for a stream connection returned by
// Destination.Dial*, Dialer.Dial*, or a Destination listener's Accept.
// Non-IVNP connections return a zero StreamInfo and false.
func ConnInfo(conn net.Conn) (StreamInfo, bool) {
	if provider, ok := conn.(interface{ StreamInfo() StreamInfo }); ok {
		return provider.StreamInfo(), true
	}
	return StreamInfo{}, false
}

func connectionPathOf(conn net.Conn) ConnectionPath {
	if p, ok := conn.(interface{ ConnectionPath() ConnectionPath }); ok {
		return p.ConnectionPath()
	}
	return ConnectionPathUnknown
}

func remoteDestinationOf(conn net.Conn) []byte {
	if p, ok := conn.(interface{ RemoteDestination() []byte }); ok {
		if raw := p.RemoteDestination(); len(raw) > 0 {
			return append([]byte(nil), raw...)
		}
	}
	return nil
}

func (c *streamConn) StreamInfo() StreamInfo {
	if c == nil {
		return StreamInfo{}
	}
	return StreamInfo{
		Network:           c.netName,
		Path:              connectionPathOf(c.Conn),
		LocalAddr:         c.local,
		RemoteAddr:        c.remote,
		RemoteDestination: remoteDestinationOf(c.Conn),
	}
}

func (c *streamConn) CloseWrite() error {
	if c == nil || c.Conn == nil {
		return net.ErrClosed
	}
	cw, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.ErrUnsupported
	}
	if err := cw.CloseWrite(); err != nil {
		return &net.OpError{Op: "close", Net: c.network, Source: c.local, Addr: c.remote, Err: err}
	}
	return nil
}

func (d *Destination) wrapStream(connection net.Conn, network, netName string) (net.Conn, error) {
	local, err := ParseAddr(connection.LocalAddr().String())
	if err != nil {
		return nil, errors.Join(err, connection.Close())
	}
	remote, err := ParseAddr(connection.RemoteAddr().String())
	if err != nil {
		return nil, errors.Join(err, connection.Close())
	}
	wrapped := &streamConn{Conn: connection, owner: d, local: local, remote: remote, network: network, netName: netName}
	if err = d.registerResource(wrapped); err != nil {
		return nil, errors.Join(err, wrapped.Close())
	}
	return wrapped, nil
}

func (c *streamConn) LocalAddr() net.Addr  { return c.local }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }

func (c *streamConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && err != io.EOF {
		return n, &net.OpError{Op: "read", Net: c.network, Source: c.local, Addr: c.remote, Err: err}
	}
	return n, err
}

func (c *streamConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		return n, &net.OpError{Op: "write", Net: c.network, Source: c.local, Addr: c.remote, Err: err}
	}
	return n, nil
}

func (c *streamConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.owner.unregisterResource(c)
	})
	return c.err
}

type streamListener struct {
	net.Listener
	owner   *Destination
	addr    Addr
	network string
	netName string
	once    sync.Once
	err     error
}

func (l *streamListener) Addr() net.Addr { return l.addr }

func (l *streamListener) Accept() (net.Conn, error) {
	connection, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.owner.wrapStream(connection, l.network, l.netName)
}

func (l *streamListener) Close() error {
	l.once.Do(func() {
		l.err = l.Listener.Close()
		l.owner.unregisterResource(l)
	})
	return l.err
}

// mergedListener multiplexes Accept across one listener per bound network so
// an unqualified Listen serves every network the destination is bound to. A
// failed sub-listener retires independently: healthy networks keep serving,
// and a terminal error surfaces only once no sub-listener remains active.
type mergedListener struct {
	owner *Destination
	subs  []*streamListener
	addr  Addr
	ch    chan acceptResult
	done  chan struct{}
	alive atomic.Int32
	once  sync.Once
}

type acceptResult struct {
	conn net.Conn
	err  error
}

func newMergedListener(owner *Destination, subs []*streamListener) *mergedListener {
	l := &mergedListener{
		owner: owner, subs: subs, addr: subs[0].addr,
		ch:   make(chan acceptResult, len(subs)),
		done: make(chan struct{}),
	}
	l.alive.Store(int32(len(subs)))
	for _, sub := range subs {
		go l.feed(sub)
	}
	return l
}

// feed forwards accepted connections until the sub-listener fails. The error
// is buffered for Accept only when this is the last active sub-listener;
// otherwise the failure is contained to its own network.
func (l *mergedListener) feed(sub *streamListener) {
	var err error
	for {
		var conn net.Conn
		conn, err = sub.Accept()
		if err != nil {
			break
		}
		select {
		case l.ch <- acceptResult{conn: conn}:
		case <-l.done:
			_ = conn.Close()
			return
		}
	}
	defer func() {
		if l.alive.Add(-1) == 0 {
			// err is nil when this feed exited because Close drained it;
			// only a genuine accept failure is a terminal error.
			if err != nil {
				select {
				case l.ch <- acceptResult{err: err}:
				case <-l.done:
				}
			}
			close(l.ch)
		}
	}()
}

func (l *mergedListener) Accept() (net.Conn, error) {
	r, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return r.conn, r.err
}

func (l *mergedListener) Addr() net.Addr { return l.addr }

// Close stops every sub-listener and drains connections already buffered in
// the accept channel; they were accepted from the OS and must not leak. It is
// idempotent and reports the joined sub-listener close errors.
func (l *mergedListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		errs := make([]error, 0, len(l.subs))
		for _, sub := range l.subs {
			errs = append(errs, sub.Listener.Close())
		}
		// Range until the last feed goroutine closes ch: every buffered
		// accepted connection was taken from the OS and must not leak.
		for r := range l.ch {
			if r.conn != nil {
				errs = append(errs, r.conn.Close())
			}
		}
		err = errors.Join(errs...)
		l.owner.unregisterResource(l)
	})
	return err
}
