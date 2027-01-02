package noderuntime

import (
	"context"
	"errors"
	"sync/atomic"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

type ownedLeaseSetPublisher interface {
	netdb.ConfirmedPublisher
	Confirmed() bool
	NeedsInitialConfirmation() bool
	InvalidateConfirmation()
	LocalOnly() bool
	HasLocalLeaseSet() bool
	Close()
}

type destinationPublisher struct {
	publisher     ownedLeaseSetPublisher
	sender        *router.StreamingTunnelSender
	onLocalStored func()
	ctx           context.Context
	cancel        context.CancelFunc
	closed        atomic.Bool
}

func (p *destinationPublisher) Maintain(ctx context.Context) (int, error) {
	if p.closed.Load() {
		return 0, nil
	}
	if p.ctx != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		stop := context.AfterFunc(p.ctx, cancel)
		defer func() {
			stop()
			cancel()
		}()
	}
	hadLocal := p.publisher.HasLocalLeaseSet()
	count, err := p.publisher.Maintain(ctx)
	if p.closed.Load() {
		return count, nil
	}
	refreshErr := p.sender.RefreshLocalLeaseSet()
	if p.closed.Load() && errors.Is(refreshErr, dataplane.RouterErrDataPlaneConfig) {
		refreshErr = nil
	}
	if !hadLocal && p.publisher.HasLocalLeaseSet() && p.onLocalStored != nil {
		p.onLocalStored()
	}
	return count, errors.Join(err, refreshErr)
}

func (p *destinationPublisher) HandleDeliveryStatus(status foundation.I2NPDeliveryStatusMessage) bool {
	return p.publisher.HandleDeliveryStatus(status)
}

func (p *destinationPublisher) Close() {
	p.closed.Store(true)
	if p.cancel != nil {
		p.cancel()
	}
	p.publisher.Close()
}

func (p *destinationPublisher) Confirmed() bool { return p.publisher.Confirmed() }
func (p *destinationPublisher) NeedsInitialConfirmation() bool {
	return p != nil && p.publisher.NeedsInitialConfirmation()
}

func (p *destinationPublisher) InvalidateConfirmation() {
	if p != nil && p.publisher != nil {
		p.publisher.InvalidateConfirmation()
	}
}

func (p *destinationPublisher) LocalOnly() bool {
	return p != nil && p.publisher != nil && p.publisher.LocalOnly()
}

func (p *destinationPublisher) HasLocalLeaseSet() bool {
	return p != nil && p.publisher != nil && p.publisher.HasLocalLeaseSet()
}
