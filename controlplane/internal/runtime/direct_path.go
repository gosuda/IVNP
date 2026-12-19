package noderuntime

import (
	"errors"
	"sync"

	"gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

const directCircuitRegisterAttempts = 16

// directCircuitPair maintains optional destination-owned 0-hop circuits
// outside the relayed tunnel pool for PathDirectFirst (inbound + outbound)
// and PathDirectOutbound (outbound only). Keeping them separate prevents
// 0-hop circuits from displacing relayed tunnels used for NetDB control,
// health probes, or backup leases.
type directCircuitPair struct {
	mode          destination.PathMode
	owner         foundation.Hash
	localRouter   foundation.Hash
	tunnels       *dataplane.TunnelRuntime
	localDelivery func(foundation.I2NPMessage) error
	lifetime      uint64
	renewBefore   uint64

	mu sync.Mutex
	// +checklocks:mu
	inbound tunnel.Entry
	// +checklocks:mu
	prevInbound dataplane.TunnelCircuitToken
	// +checklocks:mu
	outbound tunnel.Entry
	// +checklocks:mu
	prevOutbound dataplane.TunnelCircuitToken
	// +checklocks:mu
	closed bool
}

func newDirectCircuitPair(
	mode destination.PathMode,
	owner, localRouter foundation.Hash,
	tunnels *dataplane.TunnelRuntime,
	localDelivery func(foundation.I2NPMessage) error,
	lifetimeMillis, renewBeforeMillis uint64,
) *directCircuitPair {
	if mode == destination.PathRelayed {
		return nil
	}
	return &directCircuitPair{
		mode:          mode,
		owner:         owner,
		localRouter:   localRouter,
		tunnels:       tunnels,
		localDelivery: localDelivery,
		lifetime:      lifetimeMillis,
		renewBefore:   renewBeforeMillis,
	}
}

func (p *directCircuitPair) isInstalled(entry tunnel.Entry, now uint64) bool {
	if entry.Circuit == (dataplane.TunnelCircuitToken{}) || entry.Expires <= now {
		return false
	}
	info, ok := p.tunnels.InspectCircuit(entry.ID)
	return ok && info.Token == entry.Circuit && info.Owner == p.owner && (info.ExpiresAt == 0 || info.ExpiresAt > now)
}

func (p *directCircuitPair) needsRenewal(entry tunnel.Entry, now uint64) bool {
	if entry.Circuit == (dataplane.TunnelCircuitToken{}) || entry.Expires <= now+p.renewBefore {
		return true
	}
	return !p.isInstalled(entry, now)
}

func (p *directCircuitPair) registerZeroHopInbound(expiresAt uint64) (tunnel.Entry, error) {
	var lastErr error
	for range directCircuitRegisterAttempts {
		id := randomNonZeroID()
		token, err := p.tunnels.RegisterInbound(dataplane.TunnelInboundCircuit{
			ID:        id,
			Owner:     p.owner,
			ZeroHop:   true,
			Local:     p.localDelivery,
			ExpiresAt: expiresAt,
		})
		if err == nil {
			return tunnel.Entry{
				Circuit:         token,
				ID:              id,
				Direction:       tunnel.Inbound,
				Expires:         expiresAt,
				Owner:           p.owner,
				Gateway:         p.localRouter,
				GatewayTunnelID: id,
				HopCount:        0,
			}, nil
		}
		lastErr = err
		if !errors.Is(err, dataplane.TunnelErrCircuitExists) {
			return tunnel.Entry{}, err
		}
	}
	return tunnel.Entry{}, lastErr
}

func (p *directCircuitPair) registerZeroHopOutbound(expiresAt uint64) (tunnel.Entry, error) {
	var lastErr error
	for range directCircuitRegisterAttempts {
		id := randomNonZeroID()
		token, err := p.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
			ID:        id,
			Owner:     p.owner,
			ZeroHop:   true,
			Local:     p.localDelivery,
			ExpiresAt: expiresAt,
		})
		if err == nil {
			return tunnel.Entry{
				Circuit:   token,
				ID:        id,
				Direction: tunnel.Outbound,
				Expires:   expiresAt,
				Owner:     p.owner,
				HopCount:  0,
			}, nil
		}
		lastErr = err
		if !errors.Is(err, dataplane.TunnelErrCircuitExists) {
			return tunnel.Entry{}, err
		}
	}
	return tunnel.Entry{}, lastErr
}

// Ensure installs or renews the destination's 0-hop direct circuits when
// missing or within RenewBefore of expiry.
func (p *directCircuitPair) Ensure(now uint64) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	return p.ensureLocked(now)
}

// +checklocks:p.mu
func (p *directCircuitPair) ensureLocked(now uint64) error {
	var result error
	expiresAt := now + p.lifetime
	if p.needsRenewal(p.outbound, now) {
		entry, err := p.registerZeroHopOutbound(expiresAt)
		if err != nil {
			result = errors.Join(result, err)
		} else {
			if p.prevOutbound != (dataplane.TunnelCircuitToken{}) {
				p.tunnels.RemoveCircuit(p.prevOutbound)
			}
			p.prevOutbound = p.outbound.Circuit
			p.outbound = entry
		}
	}
	if p.mode == destination.PathDirectFirst && p.needsRenewal(p.inbound, now) {
		entry, err := p.registerZeroHopInbound(expiresAt)
		if err != nil {
			result = errors.Join(result, err)
		} else {
			if p.prevInbound != (dataplane.TunnelCircuitToken{}) {
				p.tunnels.RemoveCircuit(p.prevInbound)
			}
			p.prevInbound = p.inbound.Circuit
			p.inbound = entry
		}
	}
	return result
}

// OutboundEntry returns the live 0-hop outbound circuit entry, lazily
// installing or renewing it if needed.
func (p *directCircuitPair) OutboundEntry(now uint64) (tunnel.Entry, bool) {
	if p == nil {
		return tunnel.Entry{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return tunnel.Entry{}, false
	}
	if p.needsRenewal(p.outbound, now) {
		if err := p.ensureLocked(now); err != nil && !p.isInstalled(p.outbound, now) {
			return tunnel.Entry{}, false
		}
	}
	if !p.isInstalled(p.outbound, now) {
		return tunnel.Entry{}, false
	}
	return p.outbound, true
}

// InboundLease returns the 0-hop direct inbound lease for PathDirectFirst
// destinations. PathDirectOutbound destinations never publish a direct lease.
func (p *directCircuitPair) InboundLease(now uint64) (foundation.NetworkDatabaseLease, bool) {
	if p == nil || p.mode != destination.PathDirectFirst {
		return foundation.NetworkDatabaseLease{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return foundation.NetworkDatabaseLease{}, false
	}
	if p.needsRenewal(p.inbound, now) {
		if err := p.ensureLocked(now); err != nil && !p.isInstalled(p.inbound, now) {
			return foundation.NetworkDatabaseLease{}, false
		}
	}
	if !p.isInstalled(p.inbound, now) {
		return foundation.NetworkDatabaseLease{}, false
	}
	return foundation.NetworkDatabaseLease{
		Gateway:  p.localRouter,
		TunnelID: p.inbound.ID,
		EndDate:  p.inbound.Expires,
	}, true
}

// Close removes every direct circuit owned by this pair.
func (p *directCircuitPair) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	tokens := [...]dataplane.TunnelCircuitToken{p.inbound.Circuit, p.prevInbound, p.outbound.Circuit, p.prevOutbound}
	p.inbound = tunnel.Entry{}
	p.prevInbound = dataplane.TunnelCircuitToken{}
	p.outbound = tunnel.Entry{}
	p.prevOutbound = dataplane.TunnelCircuitToken{}
	p.mu.Unlock()
	for _, token := range tokens {
		if token != (dataplane.TunnelCircuitToken{}) {
			p.tunnels.RemoveCircuit(token)
		}
	}
}
