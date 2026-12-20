//go:build !race

package ascii

import (
	"testing"
)

func TestASCIIZeroAlloc(t *testing.T) {
	sample := "example.b32.i2p"
	upper := "EXAMPLE.B32.I2P"
	raw := []byte(sample)

	assertZero := func(name string, fn func()) {
		t.Helper()
		allocs := testing.AllocsPerRun(100, fn)
		if allocs != 0 {
			t.Fatalf("%s allocated %v allocs/op, want 0", name, allocs)
		}
	}

	assertZero("IsASCII", func() { _ = IsASCII(sample) })
	assertZero("IsASCIIBytes", func() { _ = IsASCIIBytes(raw) })
	assertZero("IsSpace", func() { _ = IsSpace('\t') })
	assertZero("TrimSpace", func() { _ = TrimSpace("  example.i2p\r\n") })
	assertZero("TrimSpaceBytes", func() { _ = TrimSpaceBytes(raw) })
	assertZero("EqualFold", func() { _ = EqualFold(upper, sample) })
	assertZero("HasSuffixFold", func() { _ = HasSuffixFold(upper, ".b32.i2p") })
	assertZero("CutSuffixFold", func() { _, _ = CutSuffixFold(upper, ".b32.i2p") })
	assertZero("LowerStrict(lower)", func() { _, _ = LowerStrict(sample) })
	assertZero("Lower(lower)", func() { _ = Lower(sample) })
}
