package streaming

import (
	"cmp"
	"time"
)

const (
	InitialRTO = 9 * time.Second
	MinRTO     = 100 * time.Millisecond
	MaxRTO     = 60 * time.Second
)

// RTOEstimator implements the Jacobson/Karels RTT estimator. Call Observe only
// for packets that were acknowledged without retransmission (Karn's rule).
type RTOEstimator struct {
	srtt       time.Duration
	rttvar     time.Duration
	rto        time.Duration
	minRTO     time.Duration
	valid      bool
	wideMargin bool
}

func NewRTOEstimator(initial time.Duration) RTOEstimator {
	return NewRTOEstimatorWithMin(initial, MinRTO)
}

func NewRTOEstimatorWithMin(initial, minRTO time.Duration) RTOEstimator {
	return NewRTOEstimatorWithOptions(initial, minRTO, false)
}

// NewRTOEstimatorWithOptions constructs an RTO estimator. When wideMargin is
// true (dedicated IVNP profiles), the minimum margin above SRTT is widened to
// 0.75*SRTT so a single underlying TCP/TLS record retransmit (+0.5*E2E_RTT)
// does not trigger spurious Streaming RTO collapses.
func NewRTOEstimatorWithOptions(initial, minRTO time.Duration, wideMargin bool) RTOEstimator {
	if minRTO <= 0 {
		minRTO = MinRTO
	}
	if minRTO > MaxRTO {
		minRTO = MaxRTO
	}
	if initial <= 0 {
		initial = InitialRTO
	}
	estimator := RTOEstimator{minRTO: minRTO, wideMargin: wideMargin}
	estimator.rto = estimator.clampRTO(initial)
	return estimator
}

func (r *RTOEstimator) Observe(sample time.Duration) {
	if sample <= 0 {
		sample = time.Nanosecond
	} else if sample > MaxRTO {
		sample = MaxRTO
	}
	if !r.valid {
		r.srtt = sample
		r.rttvar = sample / 2
		r.valid = true
	} else {
		delta := r.srtt - sample
		if delta < 0 {
			delta = -delta
		}
		r.rttvar = (3*r.rttvar + delta) / 4
		r.srtt = (7*r.srtt + sample) / 8
	}
	r.rto = r.baseRTO()
}

func (r *RTOEstimator) baseRTO() time.Duration {
	// RFC 6298 §2.4 clock granularity / delayed-ACK margin: keep RTO safely
	// above SRTT even on constant-latency paths where RTTVAR approaches zero.
	var floorMargin time.Duration
	if r.wideMargin {
		floorMargin = max((r.srtt*3)/4, 25*time.Millisecond)
	} else {
		floorMargin = max(r.srtt/4, 10*time.Millisecond)
	}
	margin := max(4*r.rttvar, floorMargin)
	return r.clampRTO(r.srtt + margin)
}

func (r *RTOEstimator) Backoff() { r.rto = r.clampRTO(r.RTO() * 2) }

// BackoffCapped doubles the current RTO without exceeding limit.
func (r *RTOEstimator) BackoffCapped(limit time.Duration) {
	next := r.clampRTO(r.RTO() * 2)
	if limit > 0 && next > limit {
		next = r.clampRTO(limit)
	}
	r.rto = next
}

// ResetBackoff restores the base Jacobson/Karels RTO after new data is
// acknowledged without feeding retransmitted RTT samples into SRTT (Karn's rule).
func (r *RTOEstimator) ResetBackoff() {
	if !r.valid {
		return
	}
	r.rto = r.baseRTO()
}

// SoftenForMigration widens RTTVAR on a mid-stream path switch so RTO adapts
// rapidly to the new path's latency without premature retransmission storms.
func (r *RTOEstimator) SoftenForMigration() {
	if !r.valid {
		return
	}
	doubled := MaxRTO
	if r.rttvar < MaxRTO/2 {
		doubled = r.rttvar * 2
	}
	r.rttvar = min(max(doubled, r.srtt/2), MaxRTO)
	r.rto = r.baseRTO()
}
func (r RTOEstimator) RTO() time.Duration {
	if r.rto <= 0 {
		return InitialRTO
	}
	return r.rto
}
func (r RTOEstimator) SRTT() time.Duration   { return r.srtt }
func (r RTOEstimator) RTTVAR() time.Duration { return r.rttvar }

func (r RTOEstimator) clampRTO(value time.Duration) time.Duration {
	floor := r.minRTO
	if floor <= 0 {
		floor = MinRTO
	}
	if value < floor {
		return floor
	}
	if value > MaxRTO {
		return MaxRTO
	}
	return value
}

// CongestionWindowConfig tunes the packet-count congestion window bounds and
// fast-recovery multiplicative decrease factor.
type CongestionWindowConfig struct {
	InitialWindow uint16
	MaxWindow     uint16
	GentleBackoff bool
}

// CongestionWindow uses slow start followed by additive increase, and reduces
// the window after loss.
type CongestionWindow struct {
	cwnd, ssthresh, credit, maxWindow uint16
	gentleBackoff                     bool
}

func NewCongestionWindow(initial uint16) CongestionWindow {
	return NewCongestionWindowWithConfig(CongestionWindowConfig{
		InitialWindow: initial,
		MaxWindow:     MaxWindow,
	})
}

func NewCongestionWindowWithConfig(config CongestionWindowConfig) CongestionWindow {
	maxWindow := max(cmp.Or(config.MaxWindow, MaxWindow), MinWindow)
	initial := min(max(config.InitialWindow, MinWindow), maxWindow)
	return CongestionWindow{
		cwnd:          initial,
		ssthresh:      maxWindow,
		maxWindow:     maxWindow,
		gentleBackoff: config.GentleBackoff,
	}
}

func (c *CongestionWindow) effectiveMaxWindow() uint16 {
	if c.maxWindow == 0 {
		return MaxWindow
	}
	return c.maxWindow
}

func (c *CongestionWindow) Window() uint16 { return c.cwnd }

func (c *CongestionWindow) Acknowledge(count uint16) {
	maxWindow := c.effectiveMaxWindow()
	for ; count != 0 && c.cwnd < maxWindow; count-- {
		if c.cwnd < c.ssthresh {
			c.cwnd++
			continue
		}
		c.credit++
		if c.credit >= c.cwnd {
			c.credit = 0
			c.cwnd++
		}
	}
}

func (c *CongestionWindow) Loss() {
	threshold := max(c.cwnd/2, MinWindow)
	c.ssthresh = threshold
	c.cwnd = MinWindow
	c.credit = 0
}

func (c *CongestionWindow) FastRecovery() {
	var threshold uint16
	if c.gentleBackoff {
		threshold = max(uint16((uint32(c.cwnd)*7)/10), MinWindow)
	} else {
		threshold = max(c.cwnd/2, MinWindow)
	}
	c.ssthresh = threshold
	c.cwnd = threshold
	c.credit = 0
}

func (c CongestionWindow) SlowStartThreshold() uint16 { return c.ssthresh }
