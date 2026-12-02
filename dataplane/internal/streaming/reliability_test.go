package streaming

import (
	"testing"
	"time"
)

func TestRTOEstimatorJacobsonKarelsAndBounds(t *testing.T) {
	estimator := NewRTOEstimator(time.Second)
	estimator.Observe(200 * time.Millisecond)
	if got, want := estimator.SRTT(), 200*time.Millisecond; got != want {
		t.Fatalf("first SRTT = %v, want %v", got, want)
	}
	if got, want := estimator.RTTVAR(), 100*time.Millisecond; got != want {
		t.Fatalf("first RTTVAR = %v, want %v", got, want)
	}
	if got, want := estimator.RTO(), 600*time.Millisecond; got != want {
		t.Fatalf("first RTO = %v, want %v", got, want)
	}
	estimator.Observe(300 * time.Millisecond)
	if got, want := estimator.SRTT(), 212500*time.Microsecond; got != want {
		t.Fatalf("second SRTT = %v, want %v", got, want)
	}
	if got, want := estimator.RTTVAR(), 100*time.Millisecond; got != want {
		t.Fatalf("second RTTVAR = %v, want %v", got, want)
	}
	if got, want := estimator.RTO(), 612500*time.Microsecond; got != want {
		t.Fatalf("second RTO = %v, want %v", got, want)
	}
	for range 16 {
		estimator.Backoff()
	}
	if got := estimator.RTO(); got != MaxRTO {
		t.Fatalf("backed off RTO = %v, want %v", got, MaxRTO)
	}
}

func TestCongestionWindowSlowStartAvoidanceAndLoss(t *testing.T) {
	window := NewCongestionWindow(MinWindow)
	window.ssthresh = MinWindow + 2
	window.Acknowledge(2)
	if got, want := window.Window(), uint16(MinWindow+2); got != want {
		t.Fatalf("slow-start window = %d, want %d", got, want)
	}
	window.Acknowledge(window.Window())
	if got, want := window.Window(), uint16(MinWindow+3); got != want {
		t.Fatalf("congestion-avoidance window = %d, want %d", got, want)
	}
	window.Loss()
	if got := window.Window(); got != MinWindow {
		t.Fatalf("loss window = %d, want %d", got, MinWindow)
	}
	if got, want := window.SlowStartThreshold(), uint16((MinWindow+3)/2); got != want {
		t.Fatalf("ssthresh = %d, want %d", got, want)
	}

	fast := NewCongestionWindow(16)
	fast.FastRecovery()
	if got, want := fast.Window(), uint16(8); got != want {
		t.Fatalf("fast recovery window = %d, want %d", got, want)
	}
	if got, want := fast.SlowStartThreshold(), uint16(8); got != want {
		t.Fatalf("fast recovery ssthresh = %d, want %d", got, want)
	}

	gentle := NewCongestionWindowWithConfig(CongestionWindowConfig{
		InitialWindow: 16,
		MaxWindow:     512,
		GentleBackoff: true,
	})
	gentle.Acknowledge(100)
	if got := gentle.Window(); got != 116 {
		t.Fatalf("gentle slow-start window = %d, want 116", got)
	}
	gentle.FastRecovery()
	if got, want := gentle.Window(), uint16((116*7)/10); got != want {
		t.Fatalf("gentle fast recovery window = %d, want %d", got, want)
	}

	steady := NewRTOEstimatorWithMin(time.Second, 50*time.Millisecond)
	for range 64 {
		steady.Observe(50 * time.Millisecond)
	}
	if got, minWant := steady.RTO(), 62*time.Millisecond; got < minWant {
		t.Fatalf("steady-state 50ms RTO = %v, want >= %v to avoid spurious timeouts", got, minWant)
	}

	// Dedicated wide-margin RTO must absorb a single +0.5*SRTT TCP/TLS record stall without spurious RTO.
	dedicated := NewRTOEstimatorWithOptions(time.Second, 50*time.Millisecond, true)
	for range 64 {
		dedicated.Observe(360 * time.Millisecond)
	}
	if got, minWant := dedicated.RTO(), 620*time.Millisecond; got < minWant {
		t.Fatalf("dedicated steady-state 360ms wide-margin RTO = %v, want >= %v", got, minWant)
	}
}
