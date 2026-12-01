package netdb

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"

	"gosuda.org/ivnp/foundation"
)

var ErrRouterInfoPublisherConfig = errors.New("netdb: invalid RouterInfo publisher configuration")

// RouterInfoSource is intentionally tiny so router.LocalRouterInfo remains the
// only signing and local-admission boundary while NetDB observes immutable
// snapshots for network confirmation.
type RouterInfoSource interface {
	Hash() foundation.Hash
	Snapshot() foundation.NetworkDatabaseRouterInfo
}

type RouterInfoPublisherConfig struct {
	Local            RouterInfoSource
	Database         *Database
	Sender           LeaseSetPublishSender
	ReplyPath        ReplyPathSource
	Registry         *PublicationTokenRegistry
	Now              func() uint64
	Random           func() uint32
	PreferredTargets []foundation.Hash
	FloodfillLimit   int
	Logger           *slog.Logger
}

type RouterInfoPublisher struct {
	local     RouterInfoSource
	confirmed *confirmedPublication
	mu        sync.Mutex
	// +checklocks:mu
	last []byte
}

func NewRouterInfoPublisher(config RouterInfoPublisherConfig) (*RouterInfoPublisher, error) {
	newRouterInfoPublisherRejected := config.Local == nil || config.Database == nil || config.Sender == nil || config.ReplyPath == nil || config.Now == nil
	if !newRouterInfoPublisherRejected {
		newRouterInfoPublisherRejected = config.Random == nil
	}
	if newRouterInfoPublisherRejected {
		return nil, ErrRouterInfoPublisherConfig
	}
	limit := config.FloodfillLimit
	if limit <= 0 {
		limit = RouterInfoPublicationFloodfillK
	}
	return &RouterInfoPublisher{local: config.Local, confirmed: newConfirmedPublication(config.Database, config.Sender, config.ReplyPath, config.Registry, config.Now, config.Random, config.Local.Hash(), foundation.I2NPStoreRouterInfo, config.PreferredTargets, limit, config.Logger)}, nil
}

func (p *RouterInfoPublisher) syncSnapshot() (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	info := p.local.Snapshot()
	raw := info.Bytes()
	if len(raw) == 0 {
		return false, nil
	}
	if !bytes.Equal(p.last, raw) {
		compressed, err := foundation.NetworkDatabaseCompressRouterInfo(raw)
		if err != nil {
			return false, err
		}
		p.last = append(p.last[:0], raw...)
		p.confirmed.replace(compressed)
	}
	return true, nil
}

// Maintain snapshots a pre-signed RouterInfo generation and sends/advances the
// confirmed K-way floodfill publication state.
func (p *RouterInfoPublisher) Maintain(ctx context.Context) (int, error) {
	ready, err := p.syncSnapshot()
	if err != nil || !ready {
		return 0, err
	}
	return p.confirmed.maintain(ctx, false)
}

// Publish forces another confirmed-publication scheduling pass for the current
// immutable signed generation; it never signs or mutates LocalRouterInfo.
func (p *RouterInfoPublisher) Publish(ctx context.Context) (int, error) {
	ready, err := p.syncSnapshot()
	if err != nil || !ready {
		return 0, err
	}
	return p.confirmed.maintain(ctx, true)
}
func (p *RouterInfoPublisher) HandleDeliveryStatus(status foundation.I2NPDeliveryStatusMessage) bool {
	return p.confirmed.handle(status)
}
