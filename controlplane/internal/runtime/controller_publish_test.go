package noderuntime

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
)

func TestRequestDestinationPublicationDebounces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Controller{
			ctx:                    t.Context(),
			destinationPublishWake: make(chan *destinationRuntime, 4),
			publishDebounce:        50 * time.Millisecond,
		}
		runtime := &destinationRuntime{}
		d.requestDestinationPublication(runtime)
		synctest.Wait()
		select {
		case queued := <-d.destinationPublishWake:
			queued.publishQueued.Store(destinationMaintenanceIdle)
			if queued != runtime {
				t.Fatalf("leading publish wake = %v, want destination runtime", queued)
			}
		default:
			t.Fatal("leading publish wake was not enqueued immediately")
		}

		d.requestDestinationPublication(runtime)
		d.requestDestinationPublication(runtime)
		<-time.After(d.publishDebounce - time.Millisecond)
		synctest.Wait()
		select {
		case <-d.destinationPublishWake:
			t.Fatal("trailing publish wake fired before debounce window elapsed")
		default:
		}

		<-time.After(time.Millisecond)
		synctest.Wait()
		select {
		case queued := <-d.destinationPublishWake:
			queued.publishQueued.Store(destinationMaintenanceIdle)
			if queued != runtime {
				t.Fatalf("trailing publish wake = %v, want destination runtime", queued)
			}
		default:
			t.Fatal("trailing publish wake did not fire at debounce expiry")
		}

		<-time.After(4 * d.publishDebounce)
		synctest.Wait()
		select {
		case <-d.destinationPublishWake:
			t.Fatal("publication wake storm: uncoalesced event inside debounce window")
		default:
		}
	})
}

type stubLeaseSetPublisher struct {
	confirmed atomic.Bool
}

func (s *stubLeaseSetPublisher) Maintain(context.Context) (int, error) { return 0, nil }
func (s *stubLeaseSetPublisher) HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage) bool {
	return false
}
func (s *stubLeaseSetPublisher) Confirmed() bool                { return s.confirmed.Load() }
func (s *stubLeaseSetPublisher) NeedsInitialConfirmation() bool { return !s.confirmed.Load() }
func (s *stubLeaseSetPublisher) InvalidateConfirmation()        { s.confirmed.Store(false) }
func (s *stubLeaseSetPublisher) LocalOnly() bool                { return false }
func (s *stubLeaseSetPublisher) HasLocalLeaseSet() bool         { return s.confirmed.Load() }
func (s *stubLeaseSetPublisher) Close()                         {}

func TestRequestDestinationPublicationSkipsDebounceBeforeConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Controller{
			ctx:                    t.Context(),
			destinationPublishWake: make(chan *destinationRuntime, 4),
			publishDebounce:        50 * time.Millisecond,
		}
		stub := &stubLeaseSetPublisher{}
		runtime := &destinationRuntime{publisher: &destinationPublisher{publisher: stub}}

		// Before initial confirmation, consecutive wakes must bypass debounce.
		d.requestDestinationPublication(runtime)
		queued := <-d.destinationPublishWake
		queued.publishQueued.Store(destinationMaintenanceIdle)

		d.requestDestinationPublication(runtime)
		select {
		case queued = <-d.destinationPublishWake:
			queued.publishQueued.Store(destinationMaintenanceIdle)
		default:
			t.Fatal("unconfirmed publication wake was debounced during cold start")
		}

		// Once confirmed, normal debounce coalesces rapid wakes.
		stub.confirmed.Store(true)
		d.requestDestinationPublication(runtime)
		queued = <-d.destinationPublishWake
		queued.publishQueued.Store(destinationMaintenanceIdle)

		d.requestDestinationPublication(runtime)
		<-time.After(d.publishDebounce - time.Millisecond)
		synctest.Wait()
		select {
		case <-d.destinationPublishWake:
			t.Fatal("confirmed publication wake fired before debounce window elapsed")
		default:
		}
		<-time.After(time.Millisecond)
		synctest.Wait()
		select {
		case queued = <-d.destinationPublishWake:
			queued.publishQueued.Store(destinationMaintenanceIdle)
		default:
			t.Fatal("confirmed trailing publication wake did not fire at debounce expiry")
		}
	})
}

func TestMaintainDestinationPublicationNilPublisherDoesNotSpin(t *testing.T) {
	d := &Controller{
		ctx:                    t.Context(),
		destinationPublishWake: make(chan *destinationRuntime, 4),
	}
	runtime := &destinationRuntime{}
	runtime.publishDirty.Store(true)
	runtime.publishQueued.Store(destinationMaintenanceQueued)

	d.maintainDestinationPublication(runtime)
	if runtime.publishDirty.Load() {
		t.Fatal("publishDirty remained true after nil-publisher maintenance")
	}
	if runtime.publishQueued.Load() != destinationMaintenanceIdle {
		t.Fatal("publishQueued remained queued after nil-publisher maintenance")
	}
	select {
	case <-d.destinationPublishWake:
		t.Fatal("nil-publisher maintenance re-enqueued itself")
	default:
	}
}

func TestEnqueueDestinationPublicationFullWakeChannelResetsQueued(t *testing.T) {
	d := &Controller{
		ctx:                    t.Context(),
		destinationPublishWake: make(chan *destinationRuntime, 1),
	}
	blocker := &destinationRuntime{}
	d.destinationPublishWake <- blocker

	runtime := &destinationRuntime{}
	d.enqueueDestinationPublication(runtime)
	if got := runtime.publishQueued.Load(); got != destinationMaintenanceIdle {
		t.Fatalf("publishQueued = %t after full channel drop, want %t", got, destinationMaintenanceIdle)
	}
	if len(d.destinationPublishWake) != 1 {
		t.Fatalf("wake channel length = %d, want 1", len(d.destinationPublishWake))
	}
}

func TestRequestDestinationPublicationReleasedRuntimeDoesNotEnqueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Controller{
			ctx:                    t.Context(),
			destinationPublishWake: make(chan *destinationRuntime, 4),
			publishDebounce:        50 * time.Millisecond,
		}
		runtime := &destinationRuntime{}

		// Leading wake arms the debounce window; second wake arms the trailing timer.
		d.requestDestinationPublication(runtime)
		queued := <-d.destinationPublishWake
		queued.publishQueued.Store(destinationMaintenanceIdle)
		d.requestDestinationPublication(runtime)

		// Releasing the runtime before the debounce timer fires must suppress the wake.
		runtime.release()
		<-time.After(2 * d.publishDebounce)
		synctest.Wait()
		select {
		case <-d.destinationPublishWake:
			t.Fatal("released destination enqueued publication after release")
		default:
		}

		// Subsequent requests on a released runtime must not arm a timer or enqueue.
		d.requestDestinationPublication(runtime)
		<-time.After(2 * d.publishDebounce)
		synctest.Wait()
		select {
		case <-d.destinationPublishWake:
			t.Fatal("released destination armed new publication wake")
		default:
		}
		runtime.publishMu.Lock()
		armed := runtime.publishTimer != nil
		runtime.publishMu.Unlock()
		if armed {
			t.Fatal("released destination left publishTimer armed")
		}
	})
}
