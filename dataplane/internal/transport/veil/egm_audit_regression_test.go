package veil

import (
	"testing"
)

func TestEGMParseSNIClassNamesRejectsBareHexTypos(t *testing.T) {
	t.Parallel()
	for _, typo := range []string{"bad", "dead", "cafe", "ace", "feed", "beef"} {
		if mask, err := ParseSNIClassNames(typo); err == nil {
			t.Fatalf("ParseSNIClassNames(%q) unexpectedly succeeded with mask %#x", typo, mask)
		}
	}
	if mask, err := ParseSNIClassNames("0x0003"); err != nil || mask != 0x0003 {
		t.Fatalf("ParseSNIClassNames(0x0003) = (%#x, %v), want (0x0003, nil)", mask, err)
	}
}
