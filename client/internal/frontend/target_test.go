package frontend

import (
	"net/url"
	"strings"
	"testing"
)

func TestTargetAddressAndBytesParity(t *testing.T) {
	t.Parallel()

	lower := strings.Repeat("a", 52) + ".b32.i2p"
	upper := strings.Repeat("A", 52) + ".B32.I2P"
	mixed := "AbCd" + strings.Repeat("2", 48) + ".b32.I2P"
	kelvin := strings.Repeat("a", 51) + "\u212a.b32.i2p"
	longS := strings.Repeat("a", 51) + "\u017f.b32.i2p"
	nbsp := "\u00a0" + lower + "\u00a0"

	for _, tc := range []struct {
		name   string
		host   string
		wantOK bool
	}{
		{"lower", lower, true},
		{"upper", upper, true},
		{"mixed", mixed, true},
		{"kelvin", kelvin, false},
		{"long_s", longS, false},
		{"nbsp", nbsp, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotStr, errStr := targetAddress(tc.host, 80)
			gotBytes, errBytes := targetAddressBytes([]byte(tc.host), 80)
			if (errStr == nil) != tc.wantOK {
				t.Fatalf("targetAddress(%q) err = %v, wantOK=%t", tc.host, errStr, tc.wantOK)
			}
			if (errBytes == nil) != tc.wantOK {
				t.Fatalf("targetAddressBytes(%q) err = %v, wantOK=%t", tc.host, errBytes, tc.wantOK)
			}
			if gotStr != gotBytes {
				t.Fatalf("parity mismatch for %q: %q vs %q", tc.host, gotStr, gotBytes)
			}
		})
	}
}

func TestSameHTTPOriginAndRouterHashRejectUnicodeFolding(t *testing.T) {
	t.Parallel()

	a, err := url.Parse("http://example.k/page")
	if err != nil {
		t.Fatal(err)
	}
	b, err := url.Parse("http://example.\u212a/secret")
	if err != nil {
		t.Fatal(err)
	}
	if sameHTTPOrigin(a, b) {
		t.Fatal("sameHTTPOrigin accepted Kelvin sign U+212A as matching ASCII 'k'")
	}
	if validClearnetHost("example.\u212a") {
		t.Fatal("validClearnetHost accepted Kelvin sign U+212A")
	}
	for _, bad := range []string{"fe80::1%eth0", "::1%foo/bar", "::ffff:127.0.0.1%eth0"} {
		if validClearnetHost(bad) {
			t.Fatalf("validClearnetHost(%q) = true, want false (zoned IPv6)", bad)
		}
	}
	for _, good := range []string{"1.2.3.4", "2001:db8::1", "example.com"} {
		if !validClearnetHost(good) {
			t.Fatalf("validClearnetHost(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{
		strings.Repeat("a", 51) + "\u017f.b32.i2p",
		strings.Repeat("a", 51) + "\u0131.b32.i2p",
		"aaaa.b32.i2p",
	} {
		if _, parseErr := parseRouterHashParam(bad); parseErr == nil {
			t.Fatalf("parseRouterHashParam(%q) succeeded, want error", bad)
		}
	}
}
