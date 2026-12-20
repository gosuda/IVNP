//go:build !race

package netaddr

import (
	"net/netip"
	"testing"
)

func TestNetAddrZeroAlloc(t *testing.T) {
	ip4 := netip.MustParseAddr("8.8.8.8")
	mapped := netip.MustParseAddr("::ffff:100.64.0.1")
	zoned := netip.MustParseAddr("fe80::1%eth0")
	ap := netip.MustParseAddrPort("[::ffff:8.8.8.8]:443")

	assertZero := func(name string, fn func()) {
		t.Helper()
		allocs := testing.AllocsPerRun(100, fn)
		if allocs != 0 {
			t.Fatalf("%s allocated %v allocs/op, want 0", name, allocs)
		}
	}

	assertZero("Normalize", func() {
		_, _ = Normalize(mapped)
		_, _ = Normalize(zoned)
	})
	assertZero("NormalizeAddrPort", func() {
		_, _ = NormalizeAddrPort(ap)
	})
	assertZero("IsPublicUnicast", func() {
		_ = IsPublicUnicast(ip4)
		_ = IsPublicUnicast(mapped)
	})
	assertZero("IsPublicIPv4", func() {
		_ = IsPublicIPv4(mapped)
	})
	assertZero("IsDialableUnicast", func() {
		_ = IsDialableUnicast(ip4)
		_ = IsDialableUnicast(zoned)
	})
	assertZero("IsIPLiteral", func() {
		_ = IsIPLiteral("8.8.8.8")
	})
	assertZero("IsLoopback", func() {
		_ = IsLoopback(mapped)
	})
	assertZero("IsLoopbackHost", func() {
		_ = IsLoopbackHost("::ffff:127.0.0.1")
	})
	assertZero("IsLoopbackRemote", func() {
		_ = IsLoopbackRemote("[::ffff:127.0.0.1]:8080")
	})
	assertZero("Parse", func() {
		_, _ = Parse("::ffff:8.8.8.8")
	})
}
