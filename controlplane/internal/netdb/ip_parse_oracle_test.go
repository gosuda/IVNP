package netdb

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

func assertParseIPMatchesNetip(t testing.TB, label string, raw []byte) {
	t.Helper()
	gotAddr, gotOK := ParseIPBytes(raw)
	wantAddr, err := netip.ParseAddr(string(raw))
	wantOK := err == nil
	if gotOK != wantOK {
		t.Fatalf("%s (%q): ParseIPBytes ok=%t (addr=%v), netip.ParseAddr ok=%t (err=%v)", label, string(raw), gotOK, gotAddr, wantOK, err)
	}
	if !gotOK {
		return
	}
	if gotAddr != wantAddr || gotAddr.Is4() != wantAddr.Is4() || gotAddr.Is6() != wantAddr.Is6() {
		t.Fatalf("%s (%q): got %v (v4=%t v6=%t), want %v (v4=%t v6=%t)",
			label, string(raw), gotAddr, gotAddr.Is4(), gotAddr.Is6(), wantAddr, wantAddr.Is4(), wantAddr.Is6())
	}
}

func generateOracleIPInput(rng *rand.Rand) []byte {
	switch rng.IntN(14) {
	case 0, 1:
		// Valid IPv4.
		return fmt.Appendf(nil, "%d.%d.%d.%d", rng.IntN(256), rng.IntN(256), rng.IntN(256), rng.IntN(256))
	case 2:
		// Malformed IPv4 (leading zeros, out-of-range, wrong octet count).
		switch rng.IntN(6) {
		case 0:
			return fmt.Appendf(nil, "0%d.%d.%d.%d", rng.IntN(10), rng.IntN(256), rng.IntN(256), rng.IntN(256))
		case 1:
			return fmt.Appendf(nil, "%d.0%d.%d.%d", rng.IntN(256), rng.IntN(10), rng.IntN(256), rng.IntN(256))
		case 2:
			return fmt.Appendf(nil, "%d.%d.%d.%d", 256+rng.IntN(744), rng.IntN(256), rng.IntN(256), rng.IntN(256))
		case 3:
			return fmt.Appendf(nil, "%d.%d.%d", rng.IntN(256), rng.IntN(256), rng.IntN(256))
		case 4:
			return fmt.Appendf(nil, "%d.%d.%d.%d.%d", rng.IntN(256), rng.IntN(256), rng.IntN(256), rng.IntN(256), rng.IntN(256))
		default:
			return fmt.Appendf(nil, "%d.%d.%d.%d.", rng.IntN(256), rng.IntN(256), rng.IntN(256), rng.IntN(256))
		}
	case 3, 4:
		// Valid full 8-group IPv6 (mixed case, varied digit widths).
		var sb strings.Builder
		for g := range 8 {
			if g > 0 {
				sb.WriteByte(':')
			}
			v := rng.Uint32() & 0xffff
			switch rng.IntN(3) {
			case 0:
				fmt.Fprintf(&sb, "%x", v)
			case 1:
				fmt.Fprintf(&sb, "%04X", v)
			default:
				fmt.Fprintf(&sb, "%X", v)
			}
		}
		return []byte(sb.String())
	case 5, 6:
		// Valid compressed IPv6 with "::" at start, middle, or end.
		left := rng.IntN(8)
		right := rng.IntN(8 - left)
		var sb strings.Builder
		for i := range left {
			if i > 0 {
				sb.WriteByte(':')
			}
			fmt.Fprintf(&sb, "%x", rng.Uint32()&0xffff)
		}
		sb.WriteString("::")
		for i := range right {
			if i > 0 {
				sb.WriteByte(':')
			}
			fmt.Fprintf(&sb, "%x", rng.Uint32()&0xffff)
		}
		return []byte(sb.String())
	case 7, 8:
		// IPv4-mapped / IPv4-embedded IPv6 (both valid and malformed).
		v4 := fmt.Sprintf("%d.%d.%d.%d", rng.IntN(260), rng.IntN(256), rng.IntN(256), rng.IntN(256))
		if rng.IntN(5) == 0 {
			v4 = fmt.Sprintf("0%d.1.2.3", rng.IntN(10))
		}
		switch rng.IntN(6) {
		case 0:
			return []byte("::ffff:" + v4)
		case 1:
			return []byte("::" + v4)
		case 2:
			return fmt.Appendf(nil, "%x:%x::%s", rng.Uint32()&0xffff, rng.Uint32()&0xffff, v4)
		case 3:
			return fmt.Appendf(nil, "1:2:3:4:5:6:%s", v4)
		case 4:
			return fmt.Appendf(nil, "1:2:3:4:5:6:7:%s", v4)
		default:
			return fmt.Appendf(nil, "::ffff:%s:1", v4)
		}
	case 9:
		// Malformed IPv6 (double ::, triple :::, 5 hex digits, trailing/leading colon).
		switch rng.IntN(6) {
		case 0:
			return fmt.Appendf(nil, "%x::%x::%x", rng.Uint32()&0xffff, rng.Uint32()&0xffff, rng.Uint32()&0xffff)
		case 1:
			return fmt.Appendf(nil, "%x:::%x", rng.Uint32()&0xffff, rng.Uint32()&0xffff)
		case 2:
			return fmt.Appendf(nil, "1:2:3:4:5:6:7:8::")
		case 3:
			return fmt.Appendf(nil, ":%x:%x", rng.Uint32()&0xffff, rng.Uint32()&0xffff)
		case 4:
			return fmt.Appendf(nil, "%x%04x::1", 1+rng.IntN(15), rng.Uint32()&0xffff)
		default:
			return fmt.Appendf(nil, "1:2:3:4:5:6:7:8:%x", rng.Uint32()&0xffff)
		}
	case 10:
		// Whitespace / brackets / port suffixes.
		base := fmt.Sprintf("%d.%d.%d.%d", rng.IntN(256), rng.IntN(256), rng.IntN(256), rng.IntN(256))
		if rng.IntN(2) == 0 {
			base = "2001:db8::1"
		}
		switch rng.IntN(5) {
		case 0:
			return []byte(" " + base)
		case 1:
			return []byte(base + " ")
		case 2:
			return []byte("[" + base + "]")
		case 3:
			return []byte(base + "\n")
		default:
			return []byte(base + ":8080")
		}
	case 11:
		// Zoned IPv6 (valid and malformed).
		zones := []string{"eth0", "en0", "1", "", "eth0%extra", "fe80"}
		return fmt.Appendf(nil, "fe80::%x%%%s", rng.Uint32()&0xffff, zones[rng.IntN(len(zones))])
	case 12:
		// Oversized inputs.
		n := 40 + rng.IntN(128)
		buf := make([]byte, n)
		alphabet := "0123456789abcdefABCDEF:.% "
		for i := range buf {
			buf[i] = alphabet[rng.IntN(len(alphabet))]
		}
		return buf
	default:
		// Short/random raw bytes.
		n := rng.IntN(24)
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = byte(rng.IntN(128))
		}
		return buf
	}
}

func TestParseIPBytesDifferentialOracle(t *testing.T) {
	t.Parallel()

	boundaryCases := []string{
		"",
		".",
		":",
		"::",
		":::",
		"::1",
		"1::",
		"::ffff:0.0.0.0",
		"::ffff:255.255.255.255",
		"::ffff:01.02.03.04",
		"0.0.0.0",
		"255.255.255.255",
		"00.0.0.0",
		"0.0.0.00",
		"127.0.0.1",
		"127.0.0.256",
		"127.0.0.-1",
		" 127.0.0.1",
		"127.0.0.1 ",
		"1:2:3:4:5:6:7:8",
		"1:2:3:4:5:6:7::8",
		"1:2:3:4:5:6:7:8::",
		"::1:2:3:4:5:6:7:8",
		"0000:0000:0000:0000:0000:0000:0000:0001",
		"00000::1",
		"fe80::1%eth0",
		"fe80::1%",
		"127.0.0.1%lo0",
		"1:2:3:4:5:6:192.0.2.1",
		"1:2:3:4:5:6::192.0.2.1",
		"1:2:3:4:5::192.0.2.1",
		"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
		"2001:db8::1g",
		"2001:db8::/32",
	}
	for _, s := range boundaryCases {
		assertParseIPMatchesNetip(t, "boundary", []byte(s))
	}

	rng := rand.New(rand.NewPCG(0x19a5e01, 0x09ac1e2))
	const generatedCases = 5_000
	for i := range generatedCases {
		raw := generateOracleIPInput(rng)
		assertParseIPMatchesNetip(t, fmt.Sprintf("gen[%d]", i), raw)
	}
}
