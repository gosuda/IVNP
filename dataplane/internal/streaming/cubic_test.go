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
