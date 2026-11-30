package veil_test

import (
	"testing"

	"gosuda.org/ivnp/veil"
)

func TestVeilSNIDatabaseAndClassParsing(t *testing.T) {
	db := veil.DefaultSNIDatabase()
	if len(db) == 0 {
		t.Fatal("DefaultSNIDatabase returned empty database")
	}
	mask, err := veil.ParseSNIClassNames("update-apple,web-assets")
	if err != nil {
		t.Fatalf("ParseSNIClassNames: %v", err)
	}
	if mask != (veil.SNIClassUpdateApple | veil.SNIClassWebAssets) {
		t.Fatalf("mask = %#x, want %#x", mask, veil.SNIClassUpdateApple|veil.SNIClassWebAssets)
	}
	var pub [32]byte
	pub[0] = 7
	policy := veil.AutoPinServerPolicy(pub, veil.TransportVTLS, 0)
	if !policy.IsRestricted() || policy.Slots.IsZero() {
		t.Fatalf("AutoPinServerPolicy returned unrestricted policy: %+v", policy)
	}
}
