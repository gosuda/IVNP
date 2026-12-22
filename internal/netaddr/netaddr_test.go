package netaddr

import (
	"net/netip"
	"testing"
)

func TestNormalizeAndParse(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		input  string
		want   string
		wantOK bool
	}{
		{name: "ipv4", input: "8.8.8.8", want: "8.8.8.8", wantOK: true},
		{name: "ipv6", input: "2606:4700:4700::1111", want: "2606:4700:4700::1111", wantOK: true},
		{name: "mapped_ipv4", input: "::ffff:127.0.0.1", want: "127.0.0.1", wantOK: true},
		{name: "mapped_public", input: "::ffff:8.8.8.8", want: "8.8.8.8", wantOK: true},
		{name: "zoned_link_local", input: "fe80::1%eth0", wantOK: false},
		{name: "zoned_loopback", input: "::1%lo0", wantOK: false},
		{name: "zoned_mapped_public", input: "::ffff:8.8.8.8%eth0", wantOK: false},
		{name: "hostname", input: "localhost", wantOK: false},
		{name: "empty", input: "", wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := Parse(tc.input)
			if ok != tc.wantOK {
				t.Fatalf("Parse(%q) ok = %t, want %t (got=%v)", tc.input, ok, tc.wantOK, got)
			}
			if ok && got.String() != tc.want {
				t.Fatalf("Parse(%q) = %s, want %s", tc.input, got, tc.want)
			}
		})
	}
	if _, ok := Normalize(netip.Addr{}); ok {
		t.Fatal("Normalize(zero) = true, want false")
	}
	if _, ok := NormalizeAddrPort(netip.AddrPort{}); ok {
		t.Fatal("NormalizeAddrPort(zero) = true, want false")
	}
	if _, ok := NormalizeAddrPort(netip.MustParseAddrPort("[fe80::1%eth0]:80")); ok {
		t.Fatal("NormalizeAddrPort(zoned) = true, want false")
	}
	ap, ok := NormalizeAddrPort(netip.MustParseAddrPort("[::ffff:8.8.8.8]:443"))
	if !ok || ap.String() != "8.8.8.8:443" {
		t.Fatalf("NormalizeAddrPort(mapped) = (%v, %t), want (8.8.8.8:443, true)", ap, ok)
	}
	if !IsIPLiteral("fe80::1%eth0") {
		t.Fatal("IsIPLiteral(zoned) = false, want true")
	}
	if IsIPLiteral("example.i2p") {
		t.Fatal("IsIPLiteral(hostname) = true, want false")
	}
}

func TestIsPublicUnicastAndDialableUnicast(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		ip         string
		wantPublic bool
		wantIPv4   bool
		wantDial   bool
	}{
		{name: "public_v4", ip: "8.8.8.8", wantPublic: true, wantIPv4: true, wantDial: true},
		{name: "mapped_public_v4", ip: "::ffff:8.8.8.8", wantPublic: true, wantIPv4: true, wantDial: true},
		{name: "public_v6", ip: "2606:4700:4700::1111", wantPublic: true, wantIPv4: false, wantDial: true},
		{name: "testnet_1", ip: "192.0.2.1", wantPublic: true, wantIPv4: true, wantDial: true},
		{name: "testnet_2", ip: "198.51.100.1", wantPublic: true, wantIPv4: true, wantDial: true},
		{name: "testnet_3", ip: "203.0.113.1", wantPublic: true, wantIPv4: true, wantDial: true},
		{name: "doc_v6", ip: "2001:db8::1", wantPublic: true, wantIPv4: false, wantDial: true},
		{name: "private_10", ip: "10.0.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "private_192", ip: "192.168.1.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "ula", ip: "fc00::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "loopback_v4", ip: "127.0.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "loopback_v6", ip: "::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "mapped_loopback", ip: "::ffff:127.0.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "zoned_public", ip: "::ffff:8.8.8.8%eth0", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "unspecified_v4", ip: "0.0.0.0", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "this_network", ip: "0.1.2.3", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "broadcast", ip: "255.255.255.255", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "multicast_v4", ip: "224.0.0.1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "link_local_metadata", ip: "169.254.169.254", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "link_local_v6", ip: "fe80::1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "link_local_v6_zoned", ip: "fe80::1%eth0", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "cgnat", ip: "100.64.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "mapped_cgnat", ip: "::ffff:100.64.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "ietf_protocol", ip: "192.0.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "6to4_relay_anycast", ip: "192.88.99.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "benchmark", ip: "198.18.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "mapped_benchmark", ip: "::ffff:198.18.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "reserved_240", ip: "240.0.0.1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "ipv4_compat_v6", ip: "::8.8.8.8", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "ipv4_compat_loopback", ip: "::127.0.0.1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "ipv4_compat_metadata", ip: "::169.254.169.254", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "siit_metadata", ip: "::ffff:0:169.254.169.254", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "siit_loopback", ip: "::ffff:0:127.0.0.1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "discard_v6", ip: "100::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "teredo", ip: "2001::1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "teredo_metadata", ip: "2001:0000:a9fe:a9fe::1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "benchmark_v6", ip: "2001:2::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "orchid", ip: "2001:10::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "orchid_v2", ip: "2001:20::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "6to4", ip: "2002:0808:0808::1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "6to4_metadata", ip: "2002:a9fe:a9fe::1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "6to4_loopback", ip: "2002:7f00:0001::1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "rfc9637_doc_v6", ip: "3fff::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "unallocated_v6", ip: "4000::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "srv6_internal", ip: "5f00::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "site_local", ip: "fec0::1", wantPublic: false, wantIPv4: false, wantDial: true},
		{name: "nat64_well_known", ip: "64:ff9b::8.8.8.8", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "nat64_metadata", ip: "64:ff9b::169.254.169.254", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "nat64_loopback", ip: "64:ff9b::127.0.0.1", wantPublic: false, wantIPv4: false, wantDial: false},
		{name: "nat64_local", ip: "64:ff9b:1::1", wantPublic: false, wantIPv4: false, wantDial: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := netip.MustParseAddr(tc.ip)
			if got := IsPublicUnicast(ip); got != tc.wantPublic {
				t.Errorf("IsPublicUnicast(%s) = %t, want %t", tc.ip, got, tc.wantPublic)
			}
			if got := IsPublicIPv4(ip); got != tc.wantIPv4 {
				t.Errorf("IsPublicIPv4(%s) = %t, want %t", tc.ip, got, tc.wantIPv4)
			}
			if got := IsDialableUnicast(ip); got != tc.wantDial {
				t.Errorf("IsDialableUnicast(%s) = %t, want %t", tc.ip, got, tc.wantDial)
			}
		})
	}
}

func TestIsLoopbackHelpers(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input string
		want  bool
	}{
		{"127.0.0.1", false},
		{"127.0.0.1:", false},
		{"127.0.0.1:0", true},
		{"127.0.0.1:abc", false},
		{"127.0.0.1:65536", false},
		{"127.0.0.1:8080", true},
		{"::1", false},
		{"[::1]:", false},
		{"[::1]:abc", false},
		{"[::1]:8080", true},
		{"::ffff:127.0.0.1", false},
		{"[::ffff:127.0.0.1]:8080", true},
		{"::1%lo0", false},
		{"[::1%lo0]:8080", false},
		{"localhost:8080", false},
		{"192.168.1.1:8080", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsLoopbackRemote(tc.input); got != tc.want {
			t.Errorf("IsLoopbackRemote(%q) = %t, want %t", tc.input, got, tc.want)
		}
	}
	if IsLoopbackHost("localhost") {
		t.Error("IsLoopbackHost(localhost) = true, want false")
	}
	if !IsLoopbackHost("::ffff:127.0.0.1") {
		t.Error("IsLoopbackHost(::ffff:127.0.0.1) = false, want true")
	}
	if !IsLoopback(netip.MustParseAddr("::ffff:127.0.0.2")) {
		t.Error("IsLoopback(::ffff:127.0.0.2) = false, want true")
	}
	if IsLoopback(netip.MustParseAddr("::1%lo0")) {
		t.Error("IsLoopback(::1%lo0) = true, want false")
	}
}

func TestIsLocalhostNameAndParsePublicHostPort(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"localhost", "LOCALHOST", "localhost.", "sub.localhost", "SUB.LOCALHOST.."} {
		if !IsLocalhostName(name) {
			t.Errorf("IsLocalhostName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "notlocalhost", "localhost.example.com", "127.0.0.1"} {
		if IsLocalhostName(name) {
			t.Errorf("IsLocalhostName(%q) = true, want false", name)
		}
	}

	validPublic := []struct {
		in       string
		wantHost string
		wantPort uint16
	}{
		{"example.com:443", "example.com", 443},
		{"example.com.:8443", "example.com", 8443},
		{"1.1.1.1:443", "1.1.1.1", 443},
		{"[2606:4700:4700::1111]:443", "2606:4700:4700::1111", 443},
	}
	for _, tc := range validPublic {
		_, cleanHost, port, ok := ParsePublicHostPort(tc.in)
		if !ok || cleanHost != tc.wantHost || port != tc.wantPort {
			t.Errorf("ParsePublicHostPort(%q) = (%q, %d, %t), want (%q, %d, true)", tc.in, cleanHost, port, ok, tc.wantHost, tc.wantPort)
		}
	}

	rejected := []string{
		"", "example.com", "example.com:0", "example.com:+443", "example.com:0443", "example.com:65536",
		"localhost:443", "sub.localhost.:443", "127.0.0.1:443", "127.0.0.1.:443", "1.1.1.1.:443",
		"10.0.0.1:443", "169.254.169.254:443", "[::1]:443", "[fe80::1%lo0]:443",
	}
	for _, bad := range rejected {
		if _, _, _, ok := ParsePublicHostPort(bad); ok {
			t.Errorf("ParsePublicHostPort(%q) = ok, want false", bad)
		}
	}
}
