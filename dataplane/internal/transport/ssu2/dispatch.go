package ssu2

import (
	"context"
	"errors"
	"sync"
)

const (
	MaxDispatchWorkers = 256
	MaxDispatchQueue   = 4096
)

var ErrDispatcherClosed = errors.New("ssu2: packet dispatcher is closed")

// PacketHandler processes a received datagram.
type PacketHandler func(Datagram)

type dispatchSlot struct {
	packet Datagram
	buffer []byte
}

// Dispatcher processes incoming packets using a bounded worker pool and preallocated slots.
type Dispatcher struct {
	closing chan struct{}
	done    chan struct{}
	free    chan *dispatchSlot
	jobs    chan *dispatchSlot
	handler PacketHandler
	mu      sync.RWMutex
	// +checklocks:mu
	closed bool
	once   sync.Once
	wg     sync.WaitGroup
}

// NewDispatcher creates a Dispatcher with worker routines and preallocated slot buffers.
func NewDispatcher(workers, queue, packetSize int, handler PacketHandler) (*Dispatcher, error) {
	newDispatcherRejected := workers < 1 || workers > MaxDispatchWorkers || queue < 0 || queue > MaxDispatchQueue ||
		packetSize < 1 || packetSize > MaxDatagramSize
	if !newDispatcherRejected {
		newDispatcherRejected = handler == nil
	}
	if newDispatcherRejected {
		return nil, ErrInvalidBatch
	}
	d := &Dispatcher{
		closing: make(chan struct{}),
		done:    make(chan struct{}),
		free:    make(chan *dispatchSlot, workers+queue),
		jobs:    make(chan *dispatchSlot, queue),
		handler: handler,
	}
	for range workers + queue {
		d.free <- &dispatchSlot{buffer: make([]byte, packetSize)}
	}
	d.wg.Add(workers)
	for range workers {
		go d.run()
	}
	return d, nil
}

func (d *Dispatcher) run() {
	defer d.wg.Done()
	for {
		select {
		case <-d.done:
			return
		default:
		}
		select {
		case <-d.done:
			return
		case slot := <-d.jobs:
			d.handler(slot.packet)
			slot.packet = Datagram{}
			d.free <- slot
		}
	}
}

// Dispatch enqueues a copy of the packet into an available worker slot.
// +checklocksexclude:d.mu
func (d *Dispatcher) Dispatch(ctx context.Context, packet Datagram) error {
	if d == nil || packet.Len < 0 || packet.Len > len(packet.Data) {
		return ErrInvalidDatagram
	}
	if ctx == nil {
		ctx = context.Background()
	}

	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return ErrDispatcherClosed
	}

	select {
	case <-d.closing:
		return ErrDispatcherClosed
	case <-ctx.Done():
		return ctx.Err()
	case slot := <-d.free:
		select {
		case <-d.closing:
			d.free <- slot
			return ErrDispatcherClosed
		default:
		}
		if packet.Len > len(slot.buffer) {
			d.free <- slot
			return ErrInvalidDatagram
		}
		slot.packet = Datagram{
			Data: slot.buffer[:packet.Len],
			Len:  packet.Len,
			Addr: packet.Addr,
			Zone: packet.Zone,
		}
		copy(slot.packet.Data, packet.Data[:packet.Len])
		select {
		case <-d.closing:
			slot.packet = Datagram{}
			d.free <- slot
			return ErrDispatcherClosed
		default:
		}
		select {
		case <-d.closing:
			slot.packet = Datagram{}
			d.free <- slot
			return ErrDispatcherClosed
		case <-ctx.Done():
			slot.packet = Datagram{}
			d.free <- slot
			return ctx.Err()
		case d.jobs <- slot:
			return nil
		}
	}
}

// Close stops the dispatcher and waits for all active workers to finish.
// +checklocksexclude:d.mu
func (d *Dispatcher) Close() {
	if d == nil {
		return
	}
	d.once.Do(func() {
		close(d.closing)
		d.mu.Lock()
		d.closed = true
		d.mu.Unlock()
		close(d.done)
		d.wg.Wait()
		for {
			select {
			case slot := <-d.jobs:
				slot.packet = Datagram{}
				d.free <- slot
			default:
				return
			}
		}
	})
}
