package router

import (
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

// DeliveryStatusHandler owns one disjoint status-token domain.
type DeliveryStatusHandler interface {
	HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage) bool
}

// DeliveryStatusScope confines a DeliveryStatusMux registration to a specific
// ingress provenance class.
type DeliveryStatusScope uint8

const (
	// DeliveryStatusScopeAny matches router-level (InboundOwner == Hash{})
	// direct, exploratory, or legacy unscoped ingress (never Transit or client
	// inbound tunnels).
	DeliveryStatusScopeAny DeliveryStatusScope = iota
	// DeliveryStatusScopeDirectOnly matches only direct peer transport
	// (Source.Direct && !Source.Exploratory && InboundOwner == Hash{}), used by
	// RouterInfoPublisher whose ReplyPath always uses ReplyTunnelID == 0.
	DeliveryStatusScopeDirectOnly
	// DeliveryStatusScopeExploratory matches only router exploratory inbound
	// tunnels (!Source.Direct && Source.Exploratory && InboundOwner == Hash{}),
	// used by exploratory tunnel health probes.
	DeliveryStatusScopeExploratory
	// DeliveryStatusScopeClient matches only a specific client destination's
	// inbound tunnel (!Source.Direct && !Source.Exploratory && InboundOwner == owner).
	DeliveryStatusScopeClient
)

// DeliveryStatusMux routes a status to the first registered handler matching
// its ingress provenance that claims it. Registration changes publish an
// immutable copy so authenticated ingress never invokes a handler while holding
// the registry lock.
type DeliveryStatusMux struct {
	mu sync.Mutex
	// +checklocks:mu
	next      uint64
	handlers  atomic.Pointer[[]deliveryStatusRegistration]
	unmatched atomic.Uint64
}

type deliveryStatusRegistration struct {
	id      uint64
	owner   foundation.Hash
	scope   DeliveryStatusScope
	handler DeliveryStatusHandler
}

func NewDeliveryStatusMux(handlers ...DeliveryStatusHandler) *DeliveryStatusMux {
	mux := new(DeliveryStatusMux)
	for _, handler := range handlers {
		mux.Register(handler)
	}
	return mux
}

// Register adds one router-level (unscoped owner) status-token owner and
// returns an idempotent unregister function.
func (m *DeliveryStatusMux) Register(handler DeliveryStatusHandler) func() {
	return m.RegisterScoped(DeliveryStatusScopeAny, foundation.Hash{}, handler)
}

// RegisterScoped adds one provenance-scoped status-token owner.
func (m *DeliveryStatusMux) RegisterScoped(scope DeliveryStatusScope, owner foundation.Hash, handler DeliveryStatusHandler) func() {
	if m == nil || handler == nil {
		return func() {}
	}
	m.mu.Lock()
	m.next++
	id := m.next
	current := m.handlers.Load()
	next := make([]deliveryStatusRegistration, 0, registrationsLength(current)+1)
	if current != nil {
		next = append(next, (*current)...)
	}
	next = append(next, deliveryStatusRegistration{id: id, owner: owner, scope: scope, handler: handler})
	m.handlers.Store(&next)
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			current := m.handlers.Load()
			if current != nil {
				next := make([]deliveryStatusRegistration, 0, len(*current))
				for _, registration := range *current {
					if registration.id != id {
						next = append(next, registration)
					}
				}
				m.handlers.Store(&next)
			}
			m.mu.Unlock()
		})
	}
}
func registrationsLength(registrations *[]deliveryStatusRegistration) int {
	if registrations == nil {
		return 0
	}
	return len(*registrations)
}

func (r deliveryStatusRegistration) matchesSource(source dataplane.RouterI2NPSource) bool {
	switch r.scope {
	case DeliveryStatusScopeAny:
		return source.InboundOwner == (foundation.Hash{})
	case DeliveryStatusScopeDirectOnly:
		return source.Direct && !source.Exploratory && source.InboundOwner == (foundation.Hash{})
	case DeliveryStatusScopeExploratory:
		return !source.Direct && source.Exploratory && source.InboundOwner == (foundation.Hash{})
	case DeliveryStatusScopeClient:
		return !source.Direct && !source.Exploratory && source.InboundOwner == r.owner && r.owner != (foundation.Hash{})
	default:
		return false
	}
}

func (m *DeliveryStatusMux) HandleDeliveryStatus(status foundation.I2NPDeliveryStatusMessage) bool {
	return m.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{}, status)
}

// HandleDeliveryStatusFrom dispatches status only to handlers whose registered
// scope and owner match source. Participating OBEP transit ingress is always
// rejected.
func (m *DeliveryStatusMux) HandleDeliveryStatusFrom(source dataplane.RouterI2NPSource, status foundation.I2NPDeliveryStatusMessage) bool {
	if m == nil {
		return false
	}
	if source.Transit {
		m.unmatched.Add(1)
		return false
	}
	registrations := m.handlers.Load()
	if registrations != nil {
		for _, registration := range *registrations {
			if !registration.matchesSource(source) {
				continue
			}
			if registration.handler.HandleDeliveryStatus(status) {
				return true
			}
		}
	}
	m.unmatched.Add(1)
	return false
}

func (m *DeliveryStatusMux) Unmatched() uint64 {
	if m == nil {
		return 0
	}
	return m.unmatched.Load()
}

func (m *DeliveryStatusMux) Sink(status foundation.I2NPDeliveryStatusMessage) error {
	m.HandleDeliveryStatus(status)
	return nil
}

func (m *DeliveryStatusMux) SinkFrom(source dataplane.RouterI2NPSource, status foundation.I2NPDeliveryStatusMessage) error {
	m.HandleDeliveryStatusFrom(source, status)
	return nil
}
