package router

import (
	"context"
	"sync"
	"sync/atomic"
)

// ssu2SendMutex keeps bulk locking allocation-free. Only a control sender
// waiting behind another writer allocates a cancellation notification.
type ssu2SendMutex struct {
	// +checklocks:waitMu
	released chan struct{}
	mu       sync.Mutex
	waitMu   sync.Mutex
	waiters  atomic.Int32
}

// +checklocksignore
func (m *ssu2SendMutex) Lock() { m.mu.Lock() }

// +checklocksignore
func (m *ssu2SendMutex) TryLock() bool { return m.mu.TryLock() }

func (m *ssu2SendMutex) LockContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.mu.TryLock() {
		return nil
	}
	m.waiters.Add(1)
	defer m.waiters.Add(-1)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		m.waitMu.Lock()
		if m.mu.TryLock() {
			m.waitMu.Unlock()
			return nil
		}
		if m.released == nil {
			m.released = make(chan struct{})
		}
		released := m.released
		m.waitMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-released:
		}
	}
}

// +checklocksignore
func (m *ssu2SendMutex) Unlock() {
	m.mu.Unlock()
	if m.waiters.Load() == 0 {
		return
	}
	m.waitMu.Lock()
	if m.released != nil {
		close(m.released)
		m.released = nil
	}
	m.waitMu.Unlock()
}

// ssu2TryMutex wraps sync.Mutex for non-blocking try-lock paths without heap
// allocations or pointer fields.
type ssu2TryMutex struct {
	mu sync.Mutex
}

// +checklocksignore
func (m *ssu2TryMutex) Lock() { m.mu.Lock() }

// +checklocksignore
func (m *ssu2TryMutex) TryLock() bool { return m.mu.TryLock() }

// +checklocksignore
func (m *ssu2TryMutex) Unlock() { m.mu.Unlock() }
