package veil

import (
	"testing"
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
