package ivnp

import (
	"context"
	"encoding/base32"
	"strconv"
	"strings"

	"gosuda.org/ivnp/internal/ascii"
)

var (
	lowerB32NoPad     = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	lowerB32DecodeMap = func() [256]byte {
		var m [256]byte
		for i := range m {
			m[i] = 0xff
		}
		const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
		for i := 0; i < len(alphabet); i++ {
			c := alphabet[i]
			m[c] = byte(i)
			if c >= 'a' && c <= 'z' {
				m[c-('a'-'A')] = byte(i)
			}
		}
		return m
	}()
)

// Addr is a comparable net.Addr identifying a destination by its 32-byte
// identity hash and application port ("<52-char-b32>.b32.i2p:<port>").
// Addr intentionally omits overlay network context so identical destination
// addresses remain comparable as map keys across multi-network routers; use
// ConnInfo(conn).Network to inspect which overlay network carried a stream.
type Addr struct {
	Hash Hash
	Port uint16
}

// Network returns the ".b32.i2p" address scheme name ("i2p"), analogous to
// "tcp" on net.TCPAddr rather than an overlay network context handle.
func (a Addr) Network() string { return "i2p" }

func (a Addr) String() string {
	var buf [66]byte
	n := 0
	if a.Hash != (Hash{}) {
		lowerB32NoPad.Encode(buf[:52], a.Hash[:])
		copy(buf[52:60], ".b32.i2p")
		n = 60
	}
	buf[n] = ':'
	out := strconv.AppendUint(buf[:n+1], uint64(a.Port), 10)
	return string(out)
}

type NameResolver interface {
	LookupDestination(context.Context, string) (Hash, error)
}

func splitRawAddress(address string) (string, uint16, error) {
	if strings.TrimSpace(address) != address || strings.ContainsAny(address, "[]") {
		return "", 0, ErrAddressInvalid
	}
	colon := strings.LastIndexByte(address, ':')
	if colon < 0 {
		return "", 0, ErrAddressInvalid
	}
	host := address[:colon]
	if strings.IndexByte(host, ':') >= 0 {
		return "", 0, ErrAddressInvalid
	}
	text := address[colon+1:]
	if text == "" {
		return "", 0, ErrAddressInvalid
	}
	var port uint32
	for i := 0; i < len(text); i++ {
		digit := text[i]
		if digit < '0' || digit > '9' {
			return "", 0, ErrAddressInvalid
		}
		port = port*10 + uint32(digit-'0')
		if port > 65535 {
			return "", 0, ErrAddressInvalid
		}
	}
	return host, uint16(port), nil
}

func splitAddress(address string) (string, uint16, error) {
	host, port, err := splitRawAddress(address)
	if err != nil {
		return "", 0, err
	}
	lower, ok := ascii.LowerStrict(host)
	if !ok {
		return "", 0, ErrAddressInvalid
	}
	return lower, port, nil
}

func isB32Suffix(s string) bool {
	return len(s) == 8 &&
		s[0] == '.' &&
		(s[1] == 'b' || s[1] == 'B') &&
		s[2] == '3' &&
		s[3] == '2' &&
		s[4] == '.' &&
		(s[5] == 'i' || s[5] == 'I') &&
		s[6] == '2' &&
		(s[7] == 'p' || s[7] == 'P')
}

func decodeCanonicalB32Hash(src string) (Hash, bool) {
	if len(src) != 52 {
		return Hash{}, false
	}
	var dec [32]byte
	for bi := 0; bi < 6; bi++ {
		off := bi * 8
		v0 := lowerB32DecodeMap[src[off]]
		v1 := lowerB32DecodeMap[src[off+1]]
		v2 := lowerB32DecodeMap[src[off+2]]
		v3 := lowerB32DecodeMap[src[off+3]]
		v4 := lowerB32DecodeMap[src[off+4]]
		v5 := lowerB32DecodeMap[src[off+5]]
		v6 := lowerB32DecodeMap[src[off+6]]
		v7 := lowerB32DecodeMap[src[off+7]]
		if (v0|v1|v2|v3|v4|v5|v6|v7)&0x80 != 0 {
			return Hash{}, false
		}
		dst := bi * 5
		dec[dst] = (v0 << 3) | (v1 >> 2)
		dec[dst+1] = (v1 << 6) | (v2 << 1) | (v3 >> 4)
		dec[dst+2] = (v3 << 4) | (v4 >> 1)
		dec[dst+3] = (v4 << 7) | (v5 << 2) | (v6 >> 3)
		dec[dst+4] = (v6 << 5) | v7
	}
	v0 := lowerB32DecodeMap[src[48]]
	v1 := lowerB32DecodeMap[src[49]]
	v2 := lowerB32DecodeMap[src[50]]
	v3 := lowerB32DecodeMap[src[51]]
	if (v0|v1|v2|v3)&0x80 != 0 || v3&0x0f != 0 {
		return Hash{}, false
	}
	dec[30] = (v0 << 3) | (v1 >> 2)
	dec[31] = (v1 << 6) | (v2 << 1) | (v3 >> 4)
	var enc [52]byte
	lowerB32NoPad.Encode(enc[:], dec[:])
	for i := 0; i < 52; i++ {
		c := src[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if enc[i] != c {
			return Hash{}, false
		}
	}
	return Hash(dec), true
}

func ParseAddr(address string) (Addr, error) {
	host, port, err := splitRawAddress(address)
	if err != nil {
		return Addr{}, err
	}
	if host == "" {
		return Addr{Port: port}, nil
	}
	if len(host) != 60 || !isB32Suffix(host[52:]) {
		return Addr{}, ErrAddressInvalid
	}
	hash, ok := decodeCanonicalB32Hash(host[:52])
	if !ok {
		return Addr{}, ErrAddressInvalid
	}
	return Addr{Hash: hash, Port: port}, nil
}

func resolveAddr(ctx context.Context, resolver NameResolver, address string) (Addr, error) {
	if err := ctx.Err(); err != nil {
		return Addr{}, err
	}
	if addr, err := ParseAddr(address); err == nil {
		return addr, nil
	}
	host, port, err := splitAddress(address)
	if err != nil || !validI2PName(host) || strings.HasSuffix(host, ".b32.i2p") {
		return Addr{}, ErrAddressInvalid
	}
	if resolver == nil {
		return Addr{}, ErrNameResolutionUnavailable
	}
	hash, err := resolver.LookupDestination(ctx, host)
	if err != nil {
		return Addr{}, err
	}
	if hash == (Hash{}) {
		return Addr{}, ErrAddressInvalid
	}
	return Addr{Hash: hash, Port: port}, nil
}

func validI2PName(host string) bool {
	if len(host) > 253 || !strings.HasSuffix(host, ".i2p") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			letter := c >= 'a' && c <= 'z'
			digit := c >= '0' && c <= '9'
			if !letter && !digit && c != '-' {
				return false
			}
		}
	}
	return true
}

func parseBindAddress(hash Hash, address string) (Addr, error) {
	addr, err := ParseAddr(address)
	if err != nil {
		return Addr{}, err
	}
	if addr.Hash != (Hash{}) && addr.Hash != hash {
		return Addr{}, ErrAddressUnavailable
	}
	addr.Hash = hash
	return addr, nil
}
