package streamingtunnel

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type connDeadline struct {
	// +checklocks:mu
	at time.Time
	// +checklocks:mu
	monoAt time.Time
	parent context.Context
	// +checklocks:mu
	timer *time.Timer
	// +checklocks:mu
	done chan struct{}
	// +checklocks:mu
	active *writeDeadlineCtx
	ctx    atomic.Pointer[writeDeadlineCtx]

	mu          sync.Mutex
	expiredFlag atomic.Bool
	hasDeadline atomic.Bool
	// +checklocks:mu
	expired bool
	// +checklocks:mu
	closed bool
}

func newConnDeadline() connDeadline { return connDeadline{done: make(chan struct{})} }

func newWriteDeadline(parent context.Context) connDeadline {
	return connDeadline{done: make(chan struct{}), parent: parent}
}

func (d *connDeadline) set(at time.Time) {
	var expiredActive *writeDeadlineCtx
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	if at.IsZero() {
		if d.expired {
			d.resetExpiredLocked()
		}
		d.at = time.Time{}
		d.monoAt = time.Time{}
		d.hasDeadline.Store(false)
		d.mu.Unlock()
		return
	}
	now := time.Now()
	if !now.Before(at) {
		d.at = at
		d.monoAt = time.Time{}
		d.hasDeadline.Store(true)
		if !d.expired {
			expiredActive = d.expireLocked()
		}
		d.mu.Unlock()
		if expiredActive != nil {
			expiredActive.cancel(os.ErrDeadlineExceeded)
		}
		return
	}
	if d.expired {
		d.resetExpiredLocked()
	}
	d.at = at
	d.hasDeadline.Store(true)
	delay := at.Sub(now)
	d.monoAt = now.Add(delay)
	if d.timer == nil {
		d.timer = time.AfterFunc(delay, d.onTimer)
	} else {
		d.timer.Reset(delay)
	}
	d.mu.Unlock()
}

// +checklocks:d.mu
func (d *connDeadline) resetExpiredLocked() {
	d.done = make(chan struct{})
	d.expired = false
	d.expiredFlag.Store(false)
	d.active = nil
	d.ctx.Store(nil)
}

func (d *connDeadline) onTimer() {
	var active *writeDeadlineCtx
	d.mu.Lock()
	if !d.closed && !d.expired && !d.monoAt.IsZero() && !time.Now().Before(d.monoAt) {
		active = d.expireLocked()
	}
	d.mu.Unlock()
	if active != nil {
		active.cancel(os.ErrDeadlineExceeded)
	}
}

// +checklocks:d.mu
func (d *connDeadline) expireLocked() *writeDeadlineCtx {
	close(d.done)
	d.expired = true
	d.expiredFlag.Store(true)
	d.monoAt = time.Time{}
	active := d.active
	if active != nil {
		active.exceeded.Store(true)
	}
	return active
}

func (d *connDeadline) close() {
	d.mu.Lock()
	d.closed = true
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.at = time.Time{}
	d.monoAt = time.Time{}
	d.hasDeadline.Store(false)
	active := d.active
	d.active = nil
	d.ctx.Store(nil)
	d.mu.Unlock()
	if active != nil {
		active.cancel(nil)
	}
}

func (d *connDeadline) value() time.Time {
	if !d.hasDeadline.Load() {
		return time.Time{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.at
}

func (d *connDeadline) Done() <-chan struct{} { d.mu.Lock(); defer d.mu.Unlock(); return d.done }

func (d *connDeadline) Err() error {
	if d.expiredFlag.Load() {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (d *connDeadline) writeContext() context.Context {
	if w := d.ctx.Load(); w != nil {
		return w
	}
	return d.writeContextSlow()
}

func (d *connDeadline) writeContextSlow() context.Context {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return closedWriteCtx
	}
	if d.parent != nil && d.parent.Err() != nil {
		return d.parent
	}
	if d.expired {
		if d.active != nil {
			return d.active
		}
		return expiredWriteCtx
	}
	if d.active == nil {
		parent := d.parent
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancelCause(parent)
		d.active = &writeDeadlineCtx{
			Context: ctx,
			cancel:  cancel,
			limit:   d,
			parent:  d.parent,
		}
		d.ctx.Store(d.active)
	}
	return d.active
}

// writeDeadlineCtx derives once from the network context so cancellation from
// both TunnelNetwork.Close and SetWriteDeadline propagates without per-write
// allocations or goroutines.
type writeDeadlineCtx struct {
	context.Context
	cancel   context.CancelCauseFunc
	limit    *connDeadline
	parent   context.Context
	exceeded atomic.Bool
}

func (c *writeDeadlineCtx) Err() error {
	err := c.Context.Err()
	if err == nil {
		return nil
	}
	if c.exceeded.Load() && errors.Is(context.Cause(c.Context), os.ErrDeadlineExceeded) {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (c *writeDeadlineCtx) Deadline() (time.Time, bool) {
	at := c.limit.value()
	return at, !at.IsZero()
}

var (
	closedWriteDone = func() chan struct{} {
		ch := make(chan struct{})
		close(ch)
		return ch
	}()
	expiredWriteCtx context.Context = staticWriteCtx{err: os.ErrDeadlineExceeded}
	closedWriteCtx  context.Context = staticWriteCtx{err: net.ErrClosed}
)

type staticWriteCtx struct {
	err error
}

func (staticWriteCtx) Deadline() (time.Time, bool) { return time.Time{}, false }
func (staticWriteCtx) Done() <-chan struct{}       { return closedWriteDone }
func (c staticWriteCtx) Err() error                { return c.err }
func (staticWriteCtx) Value(any) any               { return nil }
