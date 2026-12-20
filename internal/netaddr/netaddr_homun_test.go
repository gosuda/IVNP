package netaddr

import (
	"net/netip"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestNetAddrProperties(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		raw4 := t.Draw("ipv4", gen.Bytes(4, 4))
		var b4 [4]byte
		copy(b4[:], raw4)
		ip4 := netip.AddrFrom4(b4)
		mapped := netip.AddrFrom16([16]byte{
			10: 0xff, 11: 0xff,
			12: b4[0], 13: b4[1], 14: b4[2], 15: b4[3],
		})

		if IsPublicUnicast(ip4) != IsPublicUnicast(mapped) {
			t.Fatalf("IsPublicUnicast mismatch: %s vs %s", ip4, mapped)
		}
		if IsDialableUnicast(ip4) != IsDialableUnicast(mapped) {
			t.Fatalf("IsDialableUnicast mismatch: %s vs %s", ip4, mapped)
		}
		if IsLoopback(ip4) != IsLoopback(mapped) {
			t.Fatalf("IsLoopback mismatch: %s vs %s", ip4, mapped)
		}
		if IsPublicUnicast(ip4) && !IsDialableUnicast(ip4) {
			t.Fatalf("public address %s rejected by IsDialableUnicast", ip4)
		}
		if IsPublicUnicast(mapped.WithZone("eth0")) {
			t.Fatalf("zoned mapped address %s accepted as public", mapped.WithZone("eth0"))
		}
		if IsDialableUnicast(mapped.WithZone("eth0")) {
			t.Fatalf("zoned mapped address %s accepted as dialable", mapped.WithZone("eth0"))
		}
		if IsLoopback(mapped.WithZone("eth0")) {
			t.Fatalf("zoned mapped address %s accepted as loopback", mapped.WithZone("eth0"))
		}
	})
}
