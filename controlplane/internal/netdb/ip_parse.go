package netdb

import (
	"bytes"
	"net/netip"
)

// ParseIPBytes parses an IPv4 or IPv6 literal from a byte slice without heap
// allocations for unzoned addresses, matching netip.ParseAddr semantics.
func ParseIPBytes(host []byte) (netip.Addr, bool) {
	if len(host) == 0 {
		return netip.Addr{}, false
	}
	if bytes.IndexByte(host, ':') < 0 {
		return parseIPv4Bytes(host)
	}
	return parseIPv6Bytes(host)
}

func parseIPv4Bytes(b []byte) (netip.Addr, bool) {
	if len(b) < 7 || len(b) > 15 {
		return netip.Addr{}, false
	}
	var out [4]byte
	i := 0
	for octet := range 4 {
		if i >= len(b) {
			return netip.Addr{}, false
		}
		c := b[i]
		if c < '0' || c > '9' {
			return netip.Addr{}, false
		}
		val := int(c - '0')
		i++
		if c == '0' {
			if i < len(b) && b[i] != '.' {
				return netip.Addr{}, false
			}
		} else {
			for digits := 1; digits < 3 && i < len(b); digits++ {
				d := b[i]
				if d < '0' || d > '9' {
					break
				}
				val = val*10 + int(d-'0')
				i++
			}
			if val > 255 {
				return netip.Addr{}, false
			}
		}
		out[octet] = byte(val)
		if octet < 3 {
			if i >= len(b) || b[i] != '.' {
				return netip.Addr{}, false
			}
			i++
		}
	}
	if i != len(b) {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(out), true
}

func parseIPv6Bytes(b []byte) (netip.Addr, bool) {
	if len(b) < 2 {
		return netip.Addr{}, false
	}
	if bytes.IndexByte(b, '%') >= 0 {
		addr, err := netip.ParseAddr(string(b))
		return addr, err == nil
	}
	var ip [16]byte
	ellipsis := -1
	pos := 0
	if b[0] == ':' {
		if b[1] != ':' {
			return netip.Addr{}, false
		}
		ellipsis = 0
		pos = 2
		if pos == len(b) {
			return netip.AddrFrom16(ip), true
		}
	}
	i := 0
	for i < 16 {
		start := pos
		var acc uint32
		digits := 0
		for pos < len(b) {
			c := b[pos]
			var v uint32
			switch {
			case c >= '0' && c <= '9':
				v = uint32(c - '0')
			case c >= 'a' && c <= 'f':
				v = uint32(c-'a') + 10
			case c >= 'A' && c <= 'F':
				v = uint32(c-'A') + 10
			default:
				goto doneGroup
			}
			digits++
			if digits > 4 {
				return netip.Addr{}, false
			}
			acc = (acc << 4) | v
			pos++
		}
	doneGroup:
		if pos < len(b) && b[pos] == '.' {
			if digits == 0 || i > 12 {
				return netip.Addr{}, false
			}
			v4, ok := parseIPv4Bytes(b[start:])
			if !ok {
				return netip.Addr{}, false
			}
			a4 := v4.As4()
			copy(ip[i:i+4], a4[:])
			i += 4
			pos = len(b)
			break
		}
		if digits == 0 {
			return netip.Addr{}, false
		}
		ip[i] = byte(acc >> 8)
		ip[i+1] = byte(acc)
		i += 2
		if pos == len(b) {
			break
		}
		if b[pos] != ':' {
			return netip.Addr{}, false
		}
		pos++
		if pos == len(b) {
			return netip.Addr{}, false
		}
		if b[pos] == ':' {
			if ellipsis >= 0 {
				return netip.Addr{}, false
			}
			ellipsis = i
			pos++
			if pos == len(b) {
				break
			}
		}
	}
	if pos != len(b) {
		return netip.Addr{}, false
	}
	if i < 16 {
		if ellipsis < 0 {
			return netip.Addr{}, false
		}
		n := 16 - i
		for j := i - 1; j >= ellipsis; j-- {
			ip[j+n] = ip[j]
		}
		for j := ellipsis; j < ellipsis+n; j++ {
			ip[j] = 0
		}
	} else if ellipsis >= 0 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16(ip), true
}
