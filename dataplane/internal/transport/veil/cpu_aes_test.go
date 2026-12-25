package veil

import (
	"math"
	"testing"
	"time"
)

func TestSelectCipherSuitePreferenceAndSingleSuiteFallback(t *testing.T) {
	both := ParsedClientHello{SupportsAES128GCM: true, SupportsChaCha20: true}
	if got := SelectCipherSuite(both, false); got != CipherSuiteAES128GCM {
		t.Fatalf("SelectCipherSuite(both, false) = %#04x, want AES128GCM", got)
	}
	if got := SelectCipherSuite(both, true); got != CipherSuiteChaCha20Poly1305 {
		t.Fatalf("SelectCipherSuite(both, true) = %#04x, want ChaCha20", got)
	}
	onlyAES := ParsedClientHello{SupportsAES128GCM: true}
	if got := SelectCipherSuite(onlyAES, true); got != CipherSuiteAES128GCM {
		t.Fatalf("SelectCipherSuite(onlyAES, true) = %#04x, want AES128GCM", got)
	}
	onlyChaCha := ParsedClientHello{SupportsChaCha20: true}
	if got := SelectCipherSuite(onlyChaCha, false); got != CipherSuiteChaCha20Poly1305 {
		t.Fatalf("SelectCipherSuite(onlyChaCha, false) = %#04x, want ChaCha20", got)
	}
	if got := SelectCipherSuite(ParsedClientHello{}, true); got != 0 {
		t.Fatalf("SelectCipherSuite(none, true) = %#04x, want 0", got)
	}
}

func TestDerivePartitionCredentialsDomainSeparationAndMixSalt(t *testing.T) {
	keyA := [32]byte{1, 2, 3, 4}
	keyB := [32]byte{1, 2, 3, 5}
	domA77, sidA77 := DerivePartitionCredentials(77, keyA)
	domA78, sidA78 := DerivePartitionCredentials(78, keyA)
	domB77, sidB77 := DerivePartitionCredentials(77, keyB)

	if domA77 == ([32]byte{}) || sidA77 == ([ShortIDSize]byte{}) {
		t.Fatal("derived partition credentials must be non-zero")
	}
	if domA77 == domA78 || sidA77 == sidA78 {
		t.Fatal("partition credentials must vary with networkID")
	}
	if domA77 == domB77 || sidA77 == sidB77 {
		t.Fatal("partition credentials must vary with key")
	}
	if [ShortIDSize]byte(domA77[:ShortIDSize]) == sidA77 {
		t.Fatal("defaultShortID must be domain-separated from authDomain")
	}

	var mix1, mix2, mix3 [32]byte
	salt := []byte("0123456789abcdef")
	MixPartitionSalt(&mix1, salt, domA77)
	MixPartitionSalt(&mix2, salt, domA77)
	MixPartitionSalt(&mix3, salt, domB77)
	if mix1 != mix2 {
		t.Fatal("MixPartitionSalt must be deterministic")
	}
	if mix1 == mix3 {
		t.Fatal("MixPartitionSalt must depend on authDomain")
	}
}

func TestSmallPadRNGBounds(t *testing.T) {
	seeded := NewSmallPadRNG()
	if seeded.state == 0 {
		t.Fatal("NewSmallPadRNG must produce a non-zero initial state")
	}
	for range 256 {
		if v := seeded.Next(12); v < 0 || v > 12 {
			t.Fatalf("Next(12) = %d out of [0, 12]", v)
		}
	}

	rng := SmallPadRNG{state: smallPadFallbackSeed}
	var seen [65]bool
	for range 100_000 {
		v := rng.Next(64)
		if v < 0 || v > 64 {
			t.Fatalf("Next(64) = %d out of [0, 64]", v)
		}
		seen[v] = true
	}
	if !seen[0] || !seen[64] {
		t.Fatalf("expected endpoints 0 (%t) and 64 (%t) to be reachable", seen[0], seen[64])
	}
	if v := rng.Next(0); v != 0 {
		t.Fatalf("Next(0) = %d, want 0", v)
	}
}

func TestSmallPadRNGUniformAndSkewed(t *testing.T) {
	rng := SmallPadRNG{state: smallPadFallbackSeed}

	// NextUniform edge cases and bounds.
	if got := rng.NextUniform(10, 10); got != 10 {
		t.Fatalf("NextUniform(10, 10) = %d, want 10", got)
	}
	if got := rng.NextUniform(20, 10); got != 20 {
		t.Fatalf("NextUniform(20, 10) = %d, want 20", got)
	}
	// Full signed-int span (span == 0 in uint64) must not divide by zero.
	_ = rng.NextUniform(math.MinInt, math.MaxInt)

	var seenU [9]bool
	for range 2000 {
		v := rng.NextUniform(8, 16)
		if v < 8 || v > 16 {
			t.Fatalf("NextUniform(8, 16) = %d out of [8, 16]", v)
		}
		seenU[v-8] = true
	}
	for i, ok := range seenU {
		if !ok {
			t.Fatalf("NextUniform(8, 16) never hit %d", i+8)
		}
	}

	// NextSkewed edge cases, overflow safety, and Beta(1,2) mean ~ maxPad/3.
	if got := rng.NextSkewed(0); got != 0 {
		t.Fatalf("NextSkewed(0) = %d, want 0", got)
	}
	if got := rng.NextSkewed(-5); got != 0 {
		t.Fatalf("NextSkewed(-5) = %d, want 0", got)
	}
	for _, big := range []int{math.MaxUint32, math.MaxInt} {
		for range 64 {
			if got := rng.NextSkewed(big); got < 0 || got > big {
				t.Fatalf("NextSkewed(%d) = %d out of bounds", big, got)
			}
		}
	}

	const maxPad = 144
	const samples = 40_000
	var sum int64
	var firstBin int
	var hitZero, hitHigh bool
	for range samples {
		v := rng.NextSkewed(maxPad)
		if v < 0 || v > maxPad {
			t.Fatalf("NextSkewed(%d) = %d out of bounds", maxPad, v)
		}
		sum += int64(v)
		if v < 16 {
			firstBin++
		}
		if v == 0 {
			hitZero = true
		}
		if v >= maxPad-2 {
			hitHigh = true
		}
	}
	mean := float64(sum) / float64(samples)
	if mean < 44.0 || mean > 52.0 {
		t.Fatalf("NextSkewed(%d) mean = %.2f, want near 48.0 (Beta(1,2))", maxPad, mean)
	}
	firstBinPct := 100.0 * float64(firstBin) / float64(samples)
	if firstBinPct > 28.0 {
		t.Fatalf("NextSkewed(%d) first 16B bin = %.2f%%, indicates unexpected zero pole", maxPad, firstBinPct)
	}
	if !hitZero || !hitHigh {
		t.Fatalf("NextSkewed(%d) endpoints: hitZero=%t hitHigh=%t", maxPad, hitZero, hitHigh)
	}
}

func TestTrafficShaperStateMachineAndInvariants(t *testing.T) {
	// Zero-value TrafficShaper must be safe and non-panicking.
	var zero TrafficShaper
	if zero.InBurst() {
		t.Fatal("zero-value TrafficShaper must not report InBurst")
	}
	if got := zero.NextPadLen(0, 100, 200, 2176, 144, 1400); got < 0 || got > 144 {
		t.Fatalf("zero-value NextPadLen = %d out of [0, 144]", got)
	}
	if got := zero.NextACKPadLen(128); got < 0 || got > 128 {
		t.Fatalf("zero-value NextACKPadLen = %d out of [0, 128]", got)
	}
	zero.RecordTX(int64(time.Second))

	// Deterministic seeded shaper for state transitions.
	sh := TrafficShaper{
		rng:               SmallPadRNG{state: smallPadFallbackSeed},
		idleThresholdNano: int64(2 * time.Second),
		maxBoostPad:       500,
		burstRemaining:    10,
	}
	if !sh.InBurst() {
		t.Fatal("expected initial InBurst == true")
	}

	// NextACKPadLen must be stateless (never alters burstRemaining or hasTX).
	var ackZero, ackNonZero int
	for range 2000 {
		v := sh.NextACKPadLen(128)
		if v < 0 || v > 128 {
			t.Fatalf("NextACKPadLen(128) = %d out of bounds", v)
		}
		if v == 0 {
			ackZero++
		} else {
			ackNonZero++
		}
	}
	if sh.hasTX || sh.burstRemaining != 10 {
		t.Fatalf("NextACKPadLen mutated state: hasTX=%t burstRemaining=%d", sh.hasTX, sh.burstRemaining)
	}
	if ackZero < 400 || ackNonZero < 1000 {
		t.Fatalf("NextACKPadLen distribution unexpected: zero=%d nonZero=%d", ackZero, ackNonZero)
	}

	// Client burst-to-steady fallthrough when plainLen >= boostCeiling (< steadyThreshold).
	now := int64(time.Second)
	var fallthroughNonZero int
	for range 5 {
		v := sh.NextPadLen(now, 1500, 1000, 2176, 144, 1400)
		if v < 0 || v > 144 {
			t.Fatalf("fallthrough NextPadLen = %d out of [0, 144]", v)
		}
		if v > 0 {
			fallthroughNonZero++
		}
		now += int64(time.Millisecond)
	}
	if fallthroughNonZero == 0 {
		t.Fatal("expected steady-state fallthrough padding when plainLen >= boostCeiling during burst")
	}

	// Exhaust remaining initial burst.
	for sh.InBurst() {
		_ = sh.NextPadLen(now, 100, 600, 2176, 144, 1400)
		now += int64(time.Millisecond)
	}
	if sh.InBurst() {
		t.Fatal("expected InBurst == false after exhausting initial burst")
	}

	// WindowCount uint8 saturation: >300 TX in <500ms must NEVER wrap to <4 and trigger mini-boost.
	base := now + int64(10*time.Millisecond)
	sh.windowStartNano = base
	sh.windowCount = 1
	sh.lastTXNano = base
	for i := range 300 {
		sh.RecordTX(base + int64(i+1)*int64(time.Millisecond))
	}
	if sh.windowCount != math.MaxUint8 {
		t.Fatalf("windowCount = %d, want saturated %d", sh.windowCount, math.MaxUint8)
	}
	// Roll past 500ms boundary: must NOT trigger sparse-trickle mini-boost.
	sh.RecordTX(base + int64(510*time.Millisecond))
	if sh.InBurst() {
		t.Fatal("high-rate window triggered false sparse-trickle mini-boost after uint8 saturation")
	}

	// RecordTX every 100ms for 5s must keep lastTXNano fresh and prevent idle re-arm.
	tBulk := base + int64(520*time.Millisecond)
	for range 50 {
		tBulk += int64(100 * time.Millisecond)
		sh.RecordTX(tBulk)
		if sh.InBurst() {
			t.Fatal("sustained RecordTX bulk traffic falsely re-armed idle burst")
		}
	}

	// Backward clock jump must not panic or falsely re-arm burst.
	sh.RecordTX(tBulk - int64(5*time.Second))
	if sh.InBurst() {
		t.Fatal("backward clock jump falsely re-armed burst")
	}

	// Idle gap >= idleThresholdNano re-arms burst.
	tIdle := tBulk - int64(5*time.Second) + int64(3*time.Second)
	sh.RecordTX(tIdle)
	if !sh.InBurst() {
		t.Fatal("expected idle gap >= idleThresholdNano to re-arm burst")
	}

	// Sparse trickle (<4 packets per 500ms window) probabilistically triggers mini-boost.
	sh.burstRemaining = 0
	var triggered bool
	tSparse := tIdle
	for range 64 {
		tSparse += int64(600 * time.Millisecond)
		sh.RecordTX(tSparse)
		if sh.InBurst() {
			triggered = true
			break
		}
	}
	if !triggered {
		t.Fatal("expected sparse-trickle rollover to trigger mini-boost within 64 windows")
	}

	// Burst continuity across (1256, 1400): burst padding must never undercut
	// steadyCap (144B) as plainLen approaches client boostCeiling (1400).
	shCont := TrafficShaper{
		rng:               SmallPadRNG{state: smallPadFallbackSeed},
		idleThresholdNano: int64(2 * time.Second),
		maxBoostPad:       500,
		burstRemaining:    200,
	}
	var maxSeenNearCeiling int
	tCont := int64(time.Second)
	for range 128 {
		tCont += int64(time.Millisecond)
		v := shCont.NextPadLen(tCont, 1399, 1000, 2176, 144, 1400)
		if v > 144 {
			t.Fatalf("NextPadLen(plainLen=1399) = %d > steadyCap 144", v)
		}
		if v > maxSeenNearCeiling {
			maxSeenNearCeiling = v
		}
	}
	if maxSeenNearCeiling < 64 {
		t.Fatalf("burst padding collapsed near boostCeiling=1400: max pad at plainLen=1399 was %d", maxSeenNearCeiling)
	}

	// RecordTX decays burstRemaining consistently across full-sized bulk writes.
	shBulk := TrafficShaper{
		rng:               SmallPadRNG{state: smallPadFallbackSeed},
		idleThresholdNano: int64(2 * time.Second),
		maxBoostPad:       500,
		burstRemaining:    4,
	}
	tDecay := int64(time.Second)
	for range 4 {
		tDecay += int64(10 * time.Millisecond)
		shBulk.RecordTX(tDecay)
	}
	if shBulk.InBurst() {
		t.Fatal("expected RecordTX to decay burstRemaining to 0 across bulk writes")
	}
}

func TestNewTrafficShaperConstructorBounds(t *testing.T) {
	for range 64 {
		u := NewTrafficShaper(TransportVQUIC, false)
		if u.idleThresholdNano < int64(1500*time.Millisecond) || u.idleThresholdNano > int64(3500*time.Millisecond) {
			t.Fatalf("VQUIC idleThresholdNano = %v out of [1500ms, 3500ms]", time.Duration(u.idleThresholdNano))
		}
		if u.burstRemaining < 8 || u.burstRemaining > 16 {
			t.Fatalf("VQUIC burstRemaining = %d out of [8, 16]", u.burstRemaining)
		}
		if u.maxBoostPad < 280 || u.maxBoostPad > 520 {
			t.Fatalf("VQUIC maxBoostPad = %d out of [280, 520]", u.maxBoostPad)
		}

		tc := NewTrafficShaper(TransportVTLS, false)
		if tc.maxBoostPad < 384 || tc.maxBoostPad > 640 {
			t.Fatalf("VTLS client maxBoostPad = %d out of [384, 640]", tc.maxBoostPad)
		}
		if tc.burstRemaining < 8 || tc.burstRemaining > 16 {
			t.Fatalf("VTLS client burstRemaining = %d out of [8, 16]", tc.burstRemaining)
		}

		ts := NewTrafficShaper(TransportVTLS, true)
		if ts.maxBoostPad < 512 || ts.maxBoostPad > 1024 {
			t.Fatalf("VTLS server maxBoostPad = %d out of [512, 1024]", ts.maxBoostPad)
		}
		if ts.burstRemaining < 8 || ts.burstRemaining > 16 {
			t.Fatalf("VTLS server burstRemaining = %d out of [8, 16]", ts.burstRemaining)
		}
	}
}

func BenchmarkSmallPadRNGNextSkewed(b *testing.B) {
	rng := NewSmallPadRNG()
	b.ReportAllocs()
	var sink int
	for b.Loop() {
		sink += rng.NextSkewed(160)
	}
	if sink < 0 {
		b.Fatal(sink)
	}
}

func BenchmarkTrafficShaperNextPadLen(b *testing.B) {
	sh := NewTrafficShaper(TransportVQUIC, false)
	now := int64(time.Second)
	b.ReportAllocs()
	var sink int
	for b.Loop() {
		now += int64(time.Millisecond)
		sink += sh.NextPadLen(now, 1040, 160, 1200, 160, 1200)
	}
	if sink < 0 {
		b.Fatal(sink)
	}
}
