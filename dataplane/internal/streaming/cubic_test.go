package streaming

import (
	"testing"
	"time"
)

func TestCongestionWindowCubicRecoveryAndIdleReset(t *testing.T) {
	cw := NewCongestionWindowWithConfig(CongestionWindowConfig{
		InitialWindow: 32,
		MaxWindow:     512,
		GentleBackoff: true,
	})
	var st CubicState
	st.SetEnabled(true)

	now := int64(time.Second)
	rtt := 40 * time.Millisecond

	// Slow start grows linearly up to maxWindow when ssthresh == maxWindow.
	cw.AcknowledgeCubic(32, now, rtt, &st)
	if got := cw.Window(); got != 64 {
		t.Fatalf("slow start cwnd = %d, want 64", got)
	}

	// Fast recovery sets W_max = 64 and reduces cwnd to 70% (44).
	now += int64(rtt)
	cw.FastRecoveryCubic(now, &st)
	if got := cw.Window(); got != 44 {
		t.Fatalf("post-fast-recovery cwnd = %d, want 44", got)
	}

	// Repeated ACKs in congestion avoidance climb back smoothly toward W_max.
	for range 40 {
		now += int64(rtt)
		cw.AcknowledgeCubic(8, now, rtt, &st)
	}
	if got := cw.Window(); got <= 44 {
		t.Fatalf("CUBIC cwnd did not grow in CA: got %d", got)
	}

	// Idle gap > max(2*rtt, 200ms) resets epoch cleanly without panic or jump.
	beforeIdle := cw.Window()
	now += int64(500 * time.Millisecond)
	cw.AcknowledgeCubic(4, now, rtt, &st)
	if got := cw.Window(); got < beforeIdle || got > 512 {
		t.Fatalf("post-idle cwnd = %d, want in [%d, 512]", got, beforeIdle)
	}

	// RTO loss collapses cwnd to MinWindow.
	now += int64(rtt)
	cw.LossCubic(now, &st)
	if got := cw.Window(); got != MinWindow {
		t.Fatalf("post-loss cwnd = %d, want %d", got, MinWindow)
	}
}

func TestCongestionWindowCubicPostRTOAndLargeMaxWindow(t *testing.T) {
	// 1. Post-RTO slow-start exit must anchor wEst at cwnd (ssthresh = 0.5*wMax),
	//    not 0.7*wMax, avoiding a +40% surge.
	cw := NewCongestionWindowWithConfig(CongestionWindowConfig{
		InitialWindow: 200,
		MaxWindow:     512,
		GentleBackoff: true,
	})
	var st CubicState
	st.SetEnabled(true)
	now := int64(time.Second)
	rtt := 50 * time.Millisecond

	cw.LossCubic(now, &st)
	if got := cw.SlowStartThreshold(); got != 100 {
		t.Fatalf("post-RTO ssthresh = %d, want 100", got)
	}
	// Climb slow start to ssthresh=100, then enter CA with 1 ACK at t=0.
	now += int64(rtt)
	cw.AcknowledgeCubic(99, now, rtt, &st)
	if got := cw.Window(); got != 100 {
		t.Fatalf("cwnd at slow-start exit = %d, want 100", got)
	}
	cw.AcknowledgeCubic(1, now, rtt, &st)
	if st.wEst != 100.0 {
		t.Fatalf("post-RTO epoch-start wEst = %v, want 100.0 (no +40%% surge)", st.wEst)
	}
	if got := cw.Window(); got != 100 {
		t.Fatalf("cwnd after single post-RTO CA ACK = %d, want 100", got)
	}

	// 2. Post-idle epoch reset in CA must keep wEst >= cwnd instead of dropping to 0.7*cwnd.
	cwIdle := NewCongestionWindowWithConfig(CongestionWindowConfig{
		InitialWindow: 250,
		MaxWindow:     512,
		GentleBackoff: true,
	})
	cwIdle.ssthresh = 250
	var stIdle CubicState
	stIdle.SetEnabled(true)
	cwIdle.AcknowledgeCubic(1, now, rtt, &stIdle)
	now += int64(500 * time.Millisecond)
	cwIdle.AcknowledgeCubic(1, now, rtt, &stIdle)
	if stIdle.wEst < 250.0 {
		t.Fatalf("post-idle wEst = %v, want >= 250.0", stIdle.wEst)
	}

	// 3. Large MaxWindow (> 655) in CA must not stall via uint16 credit wraparound.
	cwBig := NewCongestionWindowWithConfig(CongestionWindowConfig{
		InitialWindow: 700,
		MaxWindow:     1024,
		GentleBackoff: true,
	})
	cwBig.ssthresh = 700
	var stBig CubicState
	stBig.SetEnabled(true)
	stBig.wMax = 700
	// Feed enough ACKs at t=0 (cnt clamped at 100*maxWindow = 102,400 > math.MaxUint16)
	// to prove uint32 st.credit advances cwnd cleanly without uint16 wraparound.
	for range 103 {
		cwBig.AcknowledgeCubic(1000, now, rtt, &stBig)
	}
	if got := cwBig.Window(); got <= 700 {
		t.Fatalf("large MaxWindow cwnd = %d after 103,000 ACKs, want > 700 (credit wrapped)", got)
	}
}
