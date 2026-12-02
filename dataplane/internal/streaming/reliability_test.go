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

func TestRTOEstimatorResetBackoffPreservesKarnAndRestoresBase(t *testing.T) {
	// Before any unambiguous RTT observation, ResetBackoff is a no-op (Karn's rule)
	// and does not fabricate SRTT/RTTVAR.
	unsampled := NewRTOEstimator(1500 * time.Millisecond)
	unsampled.Backoff()
	unsampled.Backoff()
	if got := unsampled.RTO(); got != 6*time.Second {
		t.Fatalf("unsampled backed-off RTO = %v, want 6s", got)
	}
	unsampled.ResetBackoff()
	if got := unsampled.RTO(); got != 6*time.Second {
		t.Fatalf("unsampled ResetBackoff RTO = %v, want preserved 6s", got)
	}
	if unsampled.SRTT() != 0 || unsampled.RTTVAR() != 0 {
		t.Fatalf("unsampled ResetBackoff mutated SRTT=%v RTTVAR=%v, want 0", unsampled.SRTT(), unsampled.RTTVAR())
	}

	// After RTT observation and repeated backoff, ResetBackoff restores the base
	// Jacobson/Karels RTO while leaving SRTT and RTTVAR untouched (Karn's rule).
	sampled := NewRTOEstimatorWithMin(time.Second, 50*time.Millisecond)
	sampled.Observe(200 * time.Millisecond)
	baseSRTT := sampled.SRTT()
	baseRTTVAR := sampled.RTTVAR()
	baseRTO := sampled.RTO()
	for range 6 {
		sampled.Backoff()
	}
	if sampled.RTO() <= baseRTO {
		t.Fatalf("backed-off RTO = %v, want > base %v", sampled.RTO(), baseRTO)
	}
	sampled.ResetBackoff()
	if got := sampled.RTO(); got != baseRTO {
		t.Fatalf("sampled ResetBackoff RTO = %v, want base %v", got, baseRTO)
	}
	if sampled.SRTT() != baseSRTT || sampled.RTTVAR() != baseRTTVAR {
		t.Fatalf("ResetBackoff altered SRTT/RTTVAR: got (%v, %v), want (%v, %v)", sampled.SRTT(), sampled.RTTVAR(), baseSRTT, baseRTTVAR)
	}
}

func TestRTOEstimatorBackoffCappedBoundsGrowth(t *testing.T) {
	estimator := NewRTOEstimator(1500 * time.Millisecond)
	const capRTO = 6 * time.Second
	for range 8 {
		estimator.BackoffCapped(capRTO)
	}
	if got := estimator.RTO(); got != capRTO {
		t.Fatalf("BackoffCapped(6s) RTO = %v, want %v", got, capRTO)
	}

	// A limit below minRTO clamps to minRTO; a limit above MaxRTO clamps to MaxRTO.
	low := NewRTOEstimatorWithMin(time.Second, 50*time.Millisecond)
	low.BackoffCapped(10 * time.Millisecond)
	if got := low.RTO(); got != 50*time.Millisecond {
		t.Fatalf("BackoffCapped(10ms) RTO = %v, want minRTO 50ms", got)
	}
	high := NewRTOEstimator(1500 * time.Millisecond)
	for range 16 {
		high.BackoffCapped(10 * time.Minute)
	}
	if got := high.RTO(); got != MaxRTO {
		t.Fatalf("BackoffCapped(10m) RTO = %v, want MaxRTO %v", got, MaxRTO)
	}
}
