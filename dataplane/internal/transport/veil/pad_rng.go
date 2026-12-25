package veil

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"

	"gosuda.org/ivnp/internal/parallelism"
)

const smallPadFallbackSeed uint64 = 0x9e3779b97f4a7c15

// SmallPadRNG is a lightweight, zero-allocation xorshift64 PRNG used to add
// bounded traffic-analysis padding to small VTLS records and VQUIC unreliable
// datagrams. Callers own external synchronization.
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

// Next returns a non-negative integer in [0, maxPad] with a centered
// distribution over [0, 64] (clamped to maxPad).
func (r *SmallPadRNG) Next(maxPad int) int {
	if maxPad <= 0 {
		return 0
	}
	x := cmp.Or(r.state, smallPadFallbackSeed)
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	r.state = x
	// Sum two 5-bit draws (0..31) plus one 2-bit draw (0..3) minus bias -> [0, 64].
	a := int(x & 0x1f)        // [0, 31]
	b := int((x >> 8) & 0x1f) // [0, 31]
	c := int((x >> 16) & 0x3) // [0, 3]
	pad := a + b + (c >> 1) + (c & 1)
	if pad > maxPad {
		return maxPad
	}
	return pad
}
