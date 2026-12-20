package frontend

import (
	"bytes"
	"encoding/base64"
	"net"
	"strconv"
	"strings"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/netaddr"
)

const (
	maxDestinationHost = 4096
	i2pBase64Alphabet  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~"
)

var i2pBase64Std = base64.NewEncoding(i2pBase64Alphabet)

func targetAddress(host string, port uint16) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > maxDestinationHost || port == 0 || netaddr.IsIPLiteral(host) {
		return "", ErrI2PTarget
	}
	if before, ok := ascii.CutSuffixFold(host, ".b32.i2p"); ok {
		label := before
		if len(label) != 52 {
			return "", ErrI2PTarget
		}
		for _, char := range label {
			targetAddressRejected := (char < 'a' || char > 'z')
			if targetAddressRejected {
				targetAddressRejected = (char < '2' || char > '7')
			}
			if targetAddressRejected {
				return "", ErrI2PTarget
			}
		}
	} else if _, err := foundation.ParseDestination([]byte(host)); err != nil {
		return "", ErrI2PTarget
	}
	return net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10)), nil
}

func targetAddressBytes(host []byte, port uint16) (string, error) {
	host = bytes.TrimSpace(host)
	if len(host) == 0 || len(host) > maxDestinationHost || port == 0 {
		return "", ErrI2PTarget
	}
	if !validB32HostBytes(host) && !validDestinationBytes(host) {
		return "", ErrI2PTarget
	}
	var out [264]byte
	if len(host)+1+5 <= len(out) {
		n := copy(out[:], host)
		out[n] = ':'
		buf := strconv.AppendUint(out[:n+1], uint64(port), 10)
		return string(buf), nil
	}
	return net.JoinHostPort(string(host), strconv.FormatUint(uint64(port), 10)), nil
}

func isLowerBase32Char(c byte) bool {
	if c >= 'a' && c <= 'z' {
		return true
	}
	return c >= '2' && c <= '7'
}

func validB32HostBytes(host []byte) bool {
	const suffix = ".b32.i2p"
	if len(host) != 52+len(suffix) {
		return false
	}
	tail := host[52:]
	for i := range len(suffix) {
		c := tail[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != suffix[i] {
			return false
		}
	}
	for i := range 52 {
		c := host[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !isLowerBase32Char(c) {
			return false
		}
	}
	return true
}

func validDestinationBytes(encoded []byte) bool {
	var rawBuf [1024]byte
	var raw []byte
	var err error
	if i2pBase64Std.DecodedLen(len(encoded)) <= len(rawBuf) {
		raw, err = foundation.DecodeI2PBase64To(rawBuf[:], encoded)
	} else {
		raw, err = foundation.DecodeI2PBase64(encoded)
	}
	if err != nil {
		return false
	}
	_, consumed, err := foundation.ParseIdentity(raw)
	return err == nil && consumed == len(raw)
}

func splitTarget(value string) (string, uint16, error) {
	host, rawPort, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, ErrI2PTarget
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return "", 0, ErrI2PTarget
	}
	address, err := targetAddress(host, uint16(port))
	if err != nil {
		return "", 0, err
	}
	return address, uint16(port), nil
}
