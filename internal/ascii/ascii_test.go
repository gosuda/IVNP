package ascii

import (
	"testing"
)

func TestASCIIRejectsUnicodeFolding(t *testing.T) {
	t.Parallel()

	kelvin := "\u212a" // Kelvin sign folds to 'k' under Unicode strings.EqualFold/ToLower
	longS := "\u017f"  // Latin small letter long s folds to 's'
	dottedI := "\u0130"
	nbsp := "\u00a0"

	if EqualFold(kelvin, "k") || EqualFold(longS, "s") || EqualFold(dottedI, "i") {
		t.Fatal("EqualFold performed non-ASCII Unicode folding")
	}
	if _, ok := LowerStrict("foo" + kelvin + ".i2p"); ok {
		t.Fatal("LowerStrict accepted Kelvin sign U+212A")
	}
	if IsASCII(kelvin) || IsASCIIBytes([]byte(longS)) {
		t.Fatal("IsASCII accepted non-ASCII bytes")
	}
	if got := TrimSpace(nbsp + " host " + nbsp); got != nbsp+" host "+nbsp {
		t.Fatalf("TrimSpace trimmed NBSP: got %q", got)
	}
	if got := TrimSpaceBytes([]byte(nbsp + " hi " + nbsp)); string(got) != nbsp+" hi "+nbsp {
		t.Fatalf("TrimSpaceBytes trimmed NBSP: got %q", got)
	}
	if got := TrimSpaceBytes([]byte(" \t\r\nhi\f\v ")); string(got) != "hi" {
		t.Fatalf("TrimSpaceBytes = %q, want %q", got, "hi")
	}
	if got := Lower(""); got != "" {
		t.Fatalf("Lower empty = %q", got)
	}
	if got, ok := LowerStrict(""); !ok || got != "" {
		t.Fatalf("LowerStrict empty = (%q, %t)", got, ok)
	}
	if got := Lower("AbC" + kelvin); got != "abc"+kelvin {
		t.Fatalf("Lower altered non-ASCII byte: got %q", got)
	}
	if got, ok := LowerStrict("AbC.B32.I2P"); !ok || got != "abc.b32.i2p" {
		t.Fatalf("LowerStrict(AbC.B32.I2P) = (%q, %t)", got, ok)
	}
	if !EqualFold("Bearer", "bEaReR") {
		t.Fatal("EqualFold failed on ASCII letters")
	}
	if !HasSuffixFold("HOST.B32.I2P", ".b32.i2p") {
		t.Fatal("HasSuffixFold failed on uppercase .B32.I2P")
	}
	if prefix, ok := CutSuffixFold("HOST.B32.I2P", ".b32.i2p"); !ok || prefix != "HOST" {
		t.Fatalf("CutSuffixFold = (%q, %t), want (HOST, true)", prefix, ok)
	}
	if HasSuffixFold("host.i2\u212a", ".i2k") {
		t.Fatal("HasSuffixFold performed Unicode folding")
	}
}
