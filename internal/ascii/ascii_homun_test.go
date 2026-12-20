package ascii

import (
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestASCIIProperties(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		a := string(t.Draw("a", gen.Bytes(0, 64)))
		b := string(t.Draw("b", gen.Bytes(0, 64)))

		if !EqualFold(a, a) {
			t.Fatalf("EqualFold not reflexive for %q", a)
		}
		if EqualFold(a, b) != EqualFold(b, a) {
			t.Fatalf("EqualFold not symmetric for %q and %q", a, b)
		}
		lower, ok := LowerStrict(a)
		if ok != IsASCII(a) {
			t.Fatalf("LowerStrict ok=%t != IsASCII=%t for %q", ok, IsASCII(a), a)
		}
		if ok {
			lower2, ok2 := LowerStrict(lower)
			if !ok2 || lower2 != lower {
				t.Fatalf("LowerStrict not idempotent for %q", a)
			}
			if !EqualFold(a, lower) {
				t.Fatalf("EqualFold(%q, %q) = false", a, lower)
			}
		}
		if _, cutOK := CutSuffixFold(a, b); cutOK != HasSuffixFold(a, b) {
			t.Fatalf("CutSuffixFold/HasSuffixFold mismatch for %q / %q", a, b)
		}
	})
}
