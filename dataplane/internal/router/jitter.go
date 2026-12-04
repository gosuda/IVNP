package router

import (
	"math"
	"math/rand/v2"
	"sync/atomic"
	"time"
)

const (
	// Two-level (2nd-order) centered Normal keepalive jitter parameters.
	// Hard bounds [0.50*B, 1.20*B] strictly preserve consumer NAT UDP conntrack
	// TTL (~30s) and VQUIC freshness windows (25s) for B = 20s (10s..24s).
	keepaliveMinFrac    = 0.50
	keepaliveMaxFrac    = 1.20
	keepaliveCenterMean = 0.85 // Midpoint of [keepaliveMinFrac, keepaliveMaxFrac]
	keepaliveCenterStd  = 0.10
	keepaliveCenterMin  = 0.68
	keepaliveCenterMax  = 1.02
	keepaliveOUPhi      = 0.85
	// Stationary-variance-preserving AR(1)/OU step std: sigma_1 * sqrt(1 - phi^2).
	keepaliveOUStepStd = 0.05267826876426369
	keepaliveSampleStd = 0.12

	// One-shot retry/pinhole 1st-order centered Normal jitter bounds [75%, 125%].
	retryJitterStd     = 0.10
	retryJitterMinFrac = 0.75
	retryJitterMaxFrac = 1.25

	// Centered discrete Normal padding lengths for keepalive frames across
	// transports (stack-allocated, zero heap allocs, 100% wire-compatible).
	vquicKeepalivePadMean = 40
	vquicKeepalivePadStd  = 18
	vquicKeepaliveMaxPad  = 112

	vtlsKeepalivePadMean = 40
	vtlsKeepalivePadStd  = 18
	vtlsKeepaliveMaxPad  = 112

	ssu2KeepalivePadMean = 32
	ssu2KeepalivePadStd  = 14
	ssu2KeepaliveMinPad  = 5
	ssu2KeepaliveMaxPad  = 96

	ntcp2KeepalivePadMean = 32
	ntcp2KeepalivePadStd  = 14
	ntcp2KeepaliveMaxPad  = 96

	truncNormMaxAttempts = 8
)

// truncNorm samples from N(mean, std^2) truncated strictly to [lo, hi] via
// rejection sampling on Go's Ziggurat NormFloat64 (zero heap allocations, no
// boundary clamp pile-up).
func truncNorm(mean, std, lo, hi float64) float64 {
	if lo >= hi || std <= 0 {
		return min(max(mean, lo), hi)
	}
	for range truncNormMaxAttempts {
		v := mean + std*rand.NormFloat64()
		if v >= lo && v <= hi {
			return v
		}
	}
	// Smooth interior fallback on rare tail exhaustion so samples never pile on lo/hi.
	return lo + rand.Float64()*(hi-lo)
}

// keepaliveJitterState holds 8 bytes of lock-free, scale-invariant per-session
// state for 2nd-order centered keepalive jitter: an Ornstein-Uhlenbeck (AR(1))
// drifting session center (1st level) paired with per-interval truncated Normal
// sampling (2nd level). Zero value is ready to use.
type keepaliveJitterState struct {
	centerRatioBits atomic.Uint64
}

func scaleDuration(base time.Duration, frac float64) time.Duration {
	scaled := float64(base) * frac
	if scaled >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return max(time.Duration(scaled), 1)
}

// Next returns the next keepalive interval for base, strictly within
// [0.50*base, 1.20*base], with bell-shaped centering and smooth per-session
// mean drift.
func (s *keepaliveJitterState) Next(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	var center float64
	if bits := s.centerRatioBits.Load(); bits == 0 {
		center = truncNorm(keepaliveCenterMean, keepaliveCenterStd, keepaliveCenterMin, keepaliveCenterMax)
	} else {
		prev := math.Float64frombits(bits)
		mean := keepaliveCenterMean + keepaliveOUPhi*(prev-keepaliveCenterMean)
		center = truncNorm(mean, keepaliveOUStepStd, keepaliveCenterMin, keepaliveCenterMax)
	}
	s.centerRatioBits.Store(math.Float64bits(center))
	frac := truncNorm(center, keepaliveSampleStd, keepaliveMinFrac, keepaliveMaxFrac)
	return scaleDuration(base, frac)
}

// keepaliveMinIdle returns the idle-suppression threshold aligned with the
// lower truncation bound of keepaliveJitterState.Next so idle sessions never
// self-defer on wakeup.
func keepaliveMinIdle(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	return base / 2
}

// jitteredNormalDuration returns base jittered by a 1st-order truncated Normal
// centered at base within [0.75*base, 1.25*base] for one-shot retry and pinhole
// timers.
func jitteredNormalDuration(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	frac := truncNorm(1.0, retryJitterStd, retryJitterMinFrac, retryJitterMaxFrac)
	return scaleDuration(base, frac)
}

// keepalivePaddingLen draws a bell-shaped discrete padding length strictly
// within [minLen, maxLen] to break fixed-size keepalive packet fingerprints.
func keepalivePaddingLen(mean, std, minLen, maxLen int) int {
	if minLen >= maxLen {
		return minLen
	}
	v := truncNorm(float64(mean), float64(std), float64(minLen), float64(maxLen))
	return min(max(int(math.Round(v)), minLen), maxLen)
}
