package netdb

import (
	"testing"

	foundation "gosuda.org/ivnp/foundation/internal/identity"
)

func TestFloodfillCapabilityUsesCapsOption(t *testing.T) {
	cases := []struct {
		caps          string
		wantRaw       bool
		wantReachable bool
	}{
		{caps: "XfR", wantRaw: true, wantReachable: true},
		{caps: "f", wantRaw: true, wantReachable: true},
		{caps: "PfR", wantRaw: true, wantReachable: true},
		{caps: "R", wantRaw: false, wantReachable: false},
		{caps: "PfU", wantRaw: true, wantReachable: false},
		{caps: "KfU", wantRaw: true, wantReachable: false},
		{caps: "fU", wantRaw: true, wantReachable: false},
		{caps: "fNU", wantRaw: true, wantReachable: false},
		{caps: "KU", wantRaw: false, wantReachable: false},
	}
	for _, tc := range cases {
		encoded := make([]byte, 32)
		n, err := foundation.MarshalMappingTo(encoded, []foundation.MappingEntry{{Key: []byte("caps"), Value: []byte(tc.caps)}})
		if err != nil {
			t.Fatalf("MarshalMappingTo(%q): %v", tc.caps, err)
		}
		mapping, _, err := foundation.ParseMapping(encoded[:n])
		if err != nil {
			t.Fatalf("ParseMapping(%q): %v", tc.caps, err)
		}
		ri := RouterInfo{Options: mapping}
		if got := IsFloodfill(ri); got != tc.wantRaw {
			t.Fatalf("IsFloodfill(caps=%q) = %t, want %t", tc.caps, got, tc.wantRaw)
		}
		if got := IsReachableFloodfill(ri); got != tc.wantReachable {
			t.Fatalf("IsReachableFloodfill(caps=%q) = %t, want %t", tc.caps, got, tc.wantReachable)
		}
	}
}
