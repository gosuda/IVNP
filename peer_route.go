package ivnp

import (
	"cmp"
	"sync"
	"time"

	"gosuda.org/ivnp/interfaces/destination"
)

const (
	maxPendingPeerPathEvents = 256
	maxPeerPathSeqWatermark  = maxPendingPeerPathEvents * 4
)

// PeerRouteInfo describes a point-in-time snapshot of the active prepared
// route, underlying next-hop transport, and recommended datagram payload
// ceiling for one remote destination on one bound network.
type PeerRouteInfo struct {
	// Network is the bound RouterConfig.Networks name carrying this route.
	Network string
	// Remote is the remote destination hash.
	Remote Hash
	// Path reports whether the route is 0-hop direct or relayed through tunnels.
	Path ConnectionPath
	// Transport is the local router transport carrying traffic to the route's
	// next hop (the remote peer on direct routes, or the outbound tunnel's
	// first hop on relayed routes). Empty when no active session exists yet.
	Transport TransportKind
	// UnreliableDatagrams reports whether steady-state ECIES
	// ProtocolSessionDatagram (241) packets up to RecommendedPayload traverse
	// the next hop as best-effort unreliable transport frames (RFC 9221 VQUIC
	// FrameDatagram) without head-of-line blocking. Initial NewSession packets
	// and periodic LeaseSet2 refreshes always travel reliably.
	UnreliableDatagrams bool
	// OutboundHops is the number of intermediate relay hops on the active
	// outbound circuit (0 for 0-hop direct or 0-hop outbound circuits).
	OutboundHops int
	// RecommendedPayload is the recommended maximum application payload size
	// in bytes for ProtocolSessionDatagram (241) traffic on this route: 1074
	// on shaped VQUIC unreliable datagrams (fits one <= 1250 B shaped UDP
	// packet with ACK piggybacking, while payloads up to 1280 B remain
	// supported as single unreliable datagrams <= 1452 B for IPv6
	// compatibility), or 1280 (IPv6 minimum MTU) on unshaped VQUIC, stream
	// transports, and relayed tunnels. Datagram3 (20) carries an additional
	// 34-byte header (and ECIES DH NextKey overhead on ratchet steps) inside
	// the delivery payload.
	RecommendedPayload int
	// SRTT is the smoothed round-trip time for this route (direct router
	// transport SRTT when direct, or end-to-end streaming EWMA RTT when
	// available on relayed routes).
	SRTT time.Duration
	// LastActivity is the most recent observed activity timestamp for this
	// peer route (direct router transport activity on direct routes; per-route
	// telemetry activity only on relayed routes so shared relay traffic never
	// contaminates relayed peer activity).
	LastActivity time.Time
	// DirectCooldownUntil is non-zero while a previously failed 0-hop direct
	// attempt is cooling down before the next direct retry.
	DirectCooldownUntil time.Time
	// RouteGeneration is the monotonic destination prepared-route generation
	// bumped on route-table resets and policy invalidations.
	RouteGeneration uint64
}

func peerRouteInfoFromSnapshot(network string, snap destination.PeerRouteSnapshot) PeerRouteInfo {
	return PeerRouteInfo{
		Network:             cmp.Or(network, snap.Network),
		Remote:              snap.Remote,
		Path:                snap.Path,
		Transport:           TransportKind(snap.Transport),
		UnreliableDatagrams: snap.UnreliableDatagrams,
		OutboundHops:        snap.OutboundHops,
		RecommendedPayload:  snap.RecommendedPayload,
		SRTT:                snap.SRTT,
		LastActivity:        snap.LastActivity,
		DirectCooldownUntil: snap.DirectCooldownUntil,
		RouteGeneration:     snap.RouteGeneration,
	}
}

func (d *Destination) inspectBoundNetworkRoute(network string, remote Hash) (PeerRouteInfo, bool) {
	ep := d.endpoints[network]
	if ep == nil {
		return PeerRouteInfo{}, false
	}
	insp, ok := ep.(destination.PeerRouteInspectableEndpoint)
	if !ok {
		return PeerRouteInfo{}, false
	}
	snap, found := insp.PeerRouteSnapshot(remote)
	if !found {
		return PeerRouteInfo{}, false
	}
	return peerRouteInfoFromSnapshot(network, snap), true
}

func (d *Destination) inspectDomainActiveRoute(remote Hash) (PeerRouteInfo, bool) {
	for _, dom := range d.domains {
		activeNet, ok := dom.ActiveNetwork(remote)
		if !ok {
			continue
		}
		if info, found := d.inspectBoundNetworkRoute(activeNet, remote); found {
			return info, true
		}
	}
	return PeerRouteInfo{}, false
}

// PeerRouteInfo returns a point-in-time snapshot of the active prepared route
// to remote on network. When network is empty, bound networks are searched in
// preference order, consulting each MigrationDomain's currently active network
// before falling back to standby members. Returns false when the destination
// is closed, network is not bound, or no active route exists.
func (d *Destination) PeerRouteInfo(network string, remote Hash) (PeerRouteInfo, bool) {
	if d == nil || remote == (Hash{}) {
		return PeerRouteInfo{}, false
	}
	if d.beginOperation() != nil {
		return PeerRouteInfo{}, false
	}
	defer d.endOperation()
	if network != "" {
		return d.inspectBoundNetworkRoute(network, remote)
	}
	if info, found := d.inspectDomainActiveRoute(remote); found {
		return info, true
	}
	for _, name := range d.nets {
		if info, found := d.inspectBoundNetworkRoute(name, remote); found {
			return info, true
		}
	}
	return PeerRouteInfo{}, false
}

// PeerRoutes returns point-in-time snapshots of all active prepared routes on
// network. When network is empty, active routes across every bound network are
// returned in network preference order (sorted by Remote hash within each
// network). Returns nil when the destination is closed or network is not bound.
func (d *Destination) PeerRoutes(network string) []PeerRouteInfo {
	if d == nil {
		return nil
	}
	if d.beginOperation() != nil {
		return nil
	}
	defer d.endOperation()
	if network != "" {
		ep := d.endpoints[network]
		if ep == nil {
			return nil
		}
		insp, ok := ep.(destination.PeerRouteInspectableEndpoint)
		if !ok {
			return nil
		}
		snaps := insp.PeerRouteSnapshots()
		if len(snaps) == 0 {
			return nil
		}
		out := make([]PeerRouteInfo, len(snaps))
		for i, snap := range snaps {
			out[i] = peerRouteInfoFromSnapshot(network, snap)
		}
		return out
	}
	var out []PeerRouteInfo
	for _, name := range d.nets {
		ep := d.endpoints[name]
		insp, ok := ep.(destination.PeerRouteInspectableEndpoint)
		if !ok {
			continue
		}
		for _, snap := range insp.PeerRouteSnapshots() {
			out = append(out, peerRouteInfoFromSnapshot(name, snap))
		}
	}
	return out
}

type peerPathEventKey struct {
	network string
	remote  Hash
}

type peerPathQueuedEvent struct {
	info PeerRouteInfo
	seq  uint64
}

// peerPathNotifier delivers PeerRouteInfo notifications asynchronously on one
// destination-owned goroutine with bounded coalescing so slow or panicking
// user callbacks never stall routing or leak memory/goroutines.
type peerPathNotifier struct {
	fn     func(PeerRouteInfo)
	stopCh chan struct{}
	wakeCh chan struct{}
	wg     sync.WaitGroup

	mu sync.Mutex
	// +checklocks:mu
	active bool
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	order []peerPathEventKey
	// +checklocks:mu
	pending map[peerPathEventKey]peerPathQueuedEvent
	// +checklocks:mu
	maxSeq map[peerPathEventKey]uint64
}

func newPeerPathNotifier(fn func(PeerRouteInfo)) *peerPathNotifier {
	if fn == nil {
		return nil
	}
	n := &peerPathNotifier{
		fn:      fn,
		stopCh:  make(chan struct{}),
		wakeCh:  make(chan struct{}, 1),
		pending: make(map[peerPathEventKey]peerPathQueuedEvent, 16),
		maxSeq:  make(map[peerPathEventKey]uint64, 16),
	}
	n.wg.Add(1)
	go n.run()
	return n
}

func (n *peerPathNotifier) activate() {
	if n == nil {
		return
	}
	n.mu.Lock()
	if !n.closed && !n.active {
		n.active = true
		hasPending := len(n.order) > 0
		n.mu.Unlock()
		if hasPending {
			select {
			case n.wakeCh <- struct{}{}:
			default:
			}
		}
		return
	}
	n.mu.Unlock()
}

func (n *peerPathNotifier) enqueue(info PeerRouteInfo, seq uint64) {
	if n == nil {
		return
	}
	key := peerPathEventKey{network: info.Network, remote: info.Remote}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	if seq != 0 {
		if seq <= n.maxSeq[key] {
			n.mu.Unlock()
			return
		}
		if _, tracked := n.maxSeq[key]; !tracked && len(n.maxSeq) >= maxPeerPathSeqWatermark {
			clear(n.maxSeq)
			for k, ev := range n.pending {
				if ev.seq != 0 {
					n.maxSeq[k] = ev.seq
				}
			}
		}
		n.maxSeq[key] = seq
	}
	existing, exists := n.pending[key]
	if exists {
		if seq == 0 && existing.seq != 0 {
			n.mu.Unlock()
			return
		}
	} else {
		if len(n.pending) >= maxPendingPeerPathEvents && len(n.order) > 0 {
			evict := n.order[0]
			copy(n.order, n.order[1:])
			n.order[len(n.order)-1] = peerPathEventKey{}
			n.order = n.order[:len(n.order)-1]
			delete(n.pending, evict)
		}
		n.order = append(n.order, key)
	}
	storedSeq := cmp.Or(seq, n.maxSeq[key])
	n.pending[key] = peerPathQueuedEvent{info: info, seq: storedSeq}
	active := n.active
	n.mu.Unlock()
	if active {
		select {
		case n.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (n *peerPathNotifier) stop() {
	if n == nil {
		return
	}
	n.mu.Lock()
	if !n.closed {
		n.closed = true
		n.active = false
		clear(n.pending)
		clear(n.maxSeq)
		clear(n.order)
		n.order = nil
		close(n.stopCh)
	}
	n.mu.Unlock()
}

func (n *peerPathNotifier) close() {
	if n == nil {
		return
	}
	n.stop()
	n.wg.Wait()
}

func (n *peerPathNotifier) pop() (PeerRouteInfo, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || !n.active || len(n.order) == 0 {
		return PeerRouteInfo{}, false
	}
	key := n.order[0]
	copy(n.order, n.order[1:])
	n.order[len(n.order)-1] = peerPathEventKey{}
	n.order = n.order[:len(n.order)-1]
	item := n.pending[key]
	delete(n.pending, key)
	return item.info, true
}

func (n *peerPathNotifier) run() {
	defer n.wg.Done()
	for {
		select {
		case <-n.stopCh:
			return
		case <-n.wakeCh:
			for {
				info, ok := n.pop()
				if !ok {
					break
				}
				n.invokeSafe(info)
			}
		}
	}
}

func (n *peerPathNotifier) invokeSafe(info PeerRouteInfo) {
	defer func() {
		_ = recover()
	}()
	n.fn(info)
}
