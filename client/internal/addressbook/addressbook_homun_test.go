package addressbook

import (
	"encoding/base32"
	"strings"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestAddressbookNameNormalizerAndB32TrailingBits(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		mode := t.Draw("mode", gen.IntRange(0, 1))
		t.Cover("mode_unicode_kelvin_folding", 40, mode == 0)
		t.Cover("mode_b32_nonzero_trailing_bits", 40, mode == 1)

		switch mode {
		case 0:
			// Non-ASCII Unicode characters (such as Kelvin sign U+212A 'K') must NEVER fold
			// into ASCII hostnames via strings.ToLower.
			prefix := t.Draw("prefix", gen.StringAlphaNum(1, 10))
			raw := strings.ToLower(prefix) + "\u212a.i2p"
			if got, err := normalizeName(raw); err == nil {
				t.FailureID("addressbook:unicode_kelvin_folding_accepted")
				t.Fatalf("normalizeName(%q) accepted non-ASCII Kelvin sign as %q", raw, got)
			}
			var buf [maxNameLen]byte
			if n, err := normalizeNameBytesInto([]byte(raw), &buf); err == nil {
				t.FailureID("addressbook:unicode_kelvin_folding_bytes_accepted")
				t.Fatalf("normalizeNameBytesInto(%q) accepted non-ASCII Kelvin sign as %q", raw, string(buf[:n]))
			}

		case 1:
			// A 52-char base32 SHA-256 hash encodes 260 bits; the trailing 4 bits of char[51]
			// MUST be zero so distinct .b32.i2p strings never alias the same 32-byte hash.
			rawHash := t.Draw("hash", gen.Bytes(32, 32))
			canonical := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawHash))
			// Flip one of the 4 unused trailing bits in the last base32 character (alphabet index ^= 1..15).
			const b32Alphabet = "abcdefghijklmnopqrstuvwxyz234567"
			lastIdx := strings.IndexByte(b32Alphabet, canonical[51])
			flip := t.Draw("flip", gen.IntRange(1, 15))
			nonCanonicalChar := b32Alphabet[lastIdx^flip]
			aliased := canonical[:51] + string(nonCanonicalChar) + ".b32.i2p"
			if _, ok := canonicalB32(aliased); ok {
				t.FailureID("addressbook:b32_nonzero_trailing_bits_alias")
				t.Fatalf("canonicalB32 accepted non-canonical trailing bits %q (canonical=%s.b32.i2p)", aliased, canonical)
			}
			var b32Buf [b32HostLen]byte
			if _, ok := canonicalB32Bytes([]byte(aliased), &b32Buf); ok {
				t.FailureID("addressbook:b32_bytes_nonzero_trailing_bits_alias")
				t.Fatalf("canonicalB32Bytes accepted non-canonical trailing bits %q (canonical=%s.b32.i2p)", aliased, canonical)
			}
		}
	}, homun.WithChecks(80), homun.WithSwarm(), homun.WithMaxFailures(2), homun.WithPropID("addressbook_name_and_b32_canonical"))
}
