package veil

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"math"
	"math/bits"
	"time"

	"gosuda.org/ivnp/internal/parallelism"
)

const (
	smallPadFallbackSeed uint64 = 0x9e3779b97f4a7c15
	shaperWindowNano     int64  = int64(500 * time.Millisecond)
)

// SmallPadRNG is a lightweight, zero-allocation xorshift64 PRNG used to add
// bounded traffic-analysis padding to VTLS records and VQUIC packets. Callers
// own external synchronization.
type SmallPadRNG struct {
	state uint64
}

// NewSmallPadRNG seeds a SmallPadRNG from crypto/rand, or uses a deterministic
// seed under parallelism.Deterministic().
func NewSmallPadRNG() SmallPadRNG {
	if parallelism.Deterministic() {
		return SmallPadRNG{state: smallPadFallbackSeed}
	}
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return SmallPadRNG{state: smallPadFallbackSeed}
	}
	v := cmp.Or(binary.LittleEndian.Uint64(raw[:]), smallPadFallbackSeed)
	return SmallPadRNG{state: v}
}

// NextUint64 advances the xorshift64 state and returns the next 64-bit value.
func (r *SmallPadRNG) NextUint64() uint64 {
	x := cmp.Or(r.state, smallPadFallbackSeed)
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	r.state = x
	return x
}

// Next returns a non-negative integer in [0, maxPad] with a centered
// distribution over [0, 64] (clamped to maxPad).
func (r *SmallPadRNG) Next(maxPad int) int {
	if maxPad <= 0 {
		return 0
	}
	x := r.NextUint64()
	// Sum two 5-bit draws ([0, 31]) plus two 1-bit draws ([0, 1]) -> [0, 64].
	a := int(x & 0x1f)        // [0, 31]
	b := int((x >> 8) & 0x1f) // [0, 31]
	c := int((x >> 16) & 0x3) // [0, 3]
	pad := a + b + (c >> 1) + (c & 1)
	if pad > maxPad {
		return maxPad
	}
	return pad
}

// NextUniform returns a uniformly distributed integer in [minVal, maxVal].
func (r *SmallPadRNG) NextUniform(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	span := uint64(maxVal) - uint64(minVal) + 1
	if span == 0 {
		return int(r.NextUint64())
	}
	return minVal + int(r.NextUint64()%span)
}

// NextSkewed returns an integer in [0, maxPad] drawn from a Beta(1, 2)
// distribution via min(u1, u2), which has bounded density 2(1-z), mean
// maxPad/3, and no logarithmic pole at 0.
func (r *SmallPadRNG) NextSkewed(maxPad int) int {
	if maxPad <= 0 {
		return 0
	}
	x := r.NextUint64()
	u1 := uint32(x)
	u2 := uint32(x >> 32)
	m := uint64(min(u1, u2))
	hi, _ := bits.Mul64(m<<32, uint64(maxPad)+1)
	return int(hi)
}

// TrafficShaper maintains zero-allocation per-session idle-to-active burst
// state and steady-state continuous padding draws for VTLS and VQUIC.
// Callers own external synchronization.
type TrafficShaper struct {
	rng               SmallPadRNG
	idleThresholdNano int64
	lastTXNano        int64
	windowStartNano   int64
	maxBoostPad       uint16
	burstRemaining    uint8
	windowCount       uint8
	hasTX             bool
}

// NewTrafficShaper creates a per-session TrafficShaper with randomized idle
// thresholds, initial burst length, and transport/role-appropriate boost bounds.
func NewTrafficShaper(transport TransportKind, serverSide bool) TrafficShaper {
	rng := NewSmallPadRNG()
	idleMs := rng.NextUniform(1500, 3500)
	burst := uint8(rng.NextUniform(8, 16))
	var maxBoost uint16
	switch {
	case transport == TransportVQUIC:
		maxBoost = uint16(rng.NextUniform(280, 520))
	case serverSide:
		maxBoost = uint16(rng.NextUniform(512, 1024))
	default:
		maxBoost = uint16(rng.NextUniform(384, 640))
	}
	return TrafficShaper{
		rng:               rng,
		idleThresholdNano: int64(idleMs) * int64(time.Millisecond),
		maxBoostPad:       maxBoost,
		burstRemaining:    burst,
	}
}

func (s *TrafficShaper) advanceTX(nowNano int64) {
	if !s.hasTX {
		s.hasTX = true
		s.lastTXNano = nowNano
		s.windowStartNano = nowNano
		s.windowCount = 1
		return
	}
	if nowNano < s.lastTXNano || nowNano < s.windowStartNano {
		s.lastTXNano = nowNano
		s.windowStartNano = nowNano
		s.windowCount = 1
		return
	}
	if s.idleThresholdNano > 0 && nowNano-s.lastTXNano >= s.idleThresholdNano {
		if s.maxBoostPad > 0 {
			s.burstRemaining = uint8(s.rng.NextUniform(5, 12))
		}
		s.lastTXNano = nowNano
		s.windowStartNano = nowNano
		s.windowCount = 1
		return
	}
	if nowNano-s.windowStartNano >= shaperWindowNano {
		if s.windowCount < 4 && s.burstRemaining == 0 && s.maxBoostPad > 0 && s.rng.NextUint64()%5 < 2 {
			s.burstRemaining = uint8(s.rng.NextUniform(2, 5))
		}
		s.windowStartNano = nowNano
		s.windowCount = 1
	} else if s.windowCount < math.MaxUint8 {
		s.windowCount++
	}
	s.lastTXNano = nowNano
}

// InBurst reports whether the shaper is currently in an active burst window.
func (s *TrafficShaper) InBurst() bool {
	return s.burstRemaining > 0 && s.maxBoostPad > 0
}

// RecordTX updates transmission timing state and decays active burst counters
// for bulk or direct-sealed packets without drawing padding, preventing stale
// idle timers and keeping burst decay consistent across bulk transfers.
func (s *TrafficShaper) RecordTX(nowNano int64) {
	s.advanceTX(nowNano)
	if s.burstRemaining > 0 {
		s.burstRemaining--
	}
}

// NextPadLen advances transmission timing state and returns the padding length
// in [0, maxExtra] for a data record or packet of plainLen bytes.
func (s *TrafficShaper) NextPadLen(nowNano int64, plainLen, maxExtra, steadyThreshold, steadyMaxPad, boostCeiling int) int {
	if maxExtra <= 0 {
		s.RecordTX(nowNano)
		return 0
	}
	s.advanceTX(nowNano)
	steadyCap := 0
	if plainLen < steadyThreshold && steadyMaxPad > 0 {
		steadyCap = min(steadyMaxPad, steadyThreshold-plainLen, maxExtra)
	}
	if s.burstRemaining > 0 {
		s.burstRemaining--
		boostCap := 0
		if s.maxBoostPad > 0 && plainLen < boostCeiling {
			boostCap = min(int(s.maxBoostPad), boostCeiling-plainLen, maxExtra)
		}
		if capPad := max(boostCap, steadyCap); capPad > 0 {
			return s.rng.NextSkewed(capPad)
		}
		return 0
	}
	if steadyCap > 0 {
		return s.rng.NextSkewed(steadyCap)
	}
	return 0
}

// NextACKPadLen returns a stateless padding length in [0, maxExtra] for a
// standalone VQUIC ACK without mutating burst counters or TX timestamps.
func (s *TrafficShaper) NextACKPadLen(maxExtra int) int {
	if maxExtra <= 0 {
		return 0
	}
	if s.rng.NextUint64()%10 >= 7 {
		return 0
	}
	limit := 128
	if s.InBurst() {
		limit = 240
	}
	return s.rng.NextSkewed(min(limit, maxExtra))
}
