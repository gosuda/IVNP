package veil

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"gosuda.org/ivnp/internal/wire"
)

// ComputeJA4 computes the canonical FoxIO JA4 and JA4_r fingerprints for a
// TLS 1.3 ClientHello handshake message (leading 4-byte handshake header
// included). proto must be 't' (TCP) or 'q' (QUIC).
func ComputeJA4(proto byte, handshakeMsg []byte) (ja4, ja4r string, err error) {
	if proto != 't' && proto != 'q' {
		return "", "", ErrMalformedTLS
	}
	body, err := openClientHelloBody(handshakeMsg)
	if err != nil {
		return "", "", err
	}
	ciphers, extsBytes, err := parseClientHelloSections(body)
	if err != nil {
		return "", "", err
	}
	meta, err := parseJA4Extensions(extsBytes)
	if err != nil {
		return "", "", err
	}

	slices.Sort(ciphers)
	slices.Sort(meta.sortedExts)

	sniChar := byte('i')
	if meta.hasSNI {
		sniChar = 'd'
	}
	alpnCode := ja4ALPNCode(meta.firstALPN)
	ja4a := fmt.Sprintf("%c%s%c%02d%02d%s",
		proto, meta.maxVersion, sniChar,
		min(len(ciphers), 99), min(meta.extCount, 99), alpnCode)

	cipherStr := strings.Join(ciphers, ",")
	extStr := strings.Join(meta.sortedExts, ",")
	if len(meta.sigAlgs) > 0 {
		extStr += "_" + strings.Join(meta.sigAlgs, ",")
	}

	cipherHash := sha256.Sum256([]byte(cipherStr))
	extHash := sha256.Sum256([]byte(extStr))
	ja4 = fmt.Sprintf("%s_%s_%s", ja4a, hex.EncodeToString(cipherHash[:])[:12], hex.EncodeToString(extHash[:])[:12])
	ja4r = fmt.Sprintf("%s_%s_%s", ja4a, cipherStr, extStr)
	return ja4, ja4r, nil
}

func openClientHelloBody(handshakeMsg []byte) ([]byte, error) {
	cursor := wire.NewCursor(handshakeMsg)
	msgType, err := cursor.ReadU8()
	if err != nil || msgType != TLSHandshakeClientHello {
		return nil, ErrMalformedTLS
	}
	bodyLen, err := readUint24(&cursor)
	if err != nil || cursor.Remaining() != bodyLen {
		return nil, ErrMalformedTLS
	}
	return cursor.ReadBytes(bodyLen)
}

func parseClientHelloSections(bodySlice []byte) (nonGreaseCiphers []string, extsSlice []byte, err error) {
	body := wire.NewCursor(bodySlice)
	if _, err := body.ReadU16(); err != nil {
		return nil, nil, ErrMalformedTLS
	}
	if _, err := body.ReadBytes(32); err != nil {
		return nil, nil, ErrMalformedTLS
	}
	sidLen, err := body.ReadU8()
	if err != nil || sidLen > 32 {
		return nil, nil, ErrMalformedTLS
	}
	if _, err := body.ReadBytes(int(sidLen)); err != nil {
		return nil, nil, ErrMalformedTLS
	}
	cipherLen, err := body.ReadU16()
	if err != nil || cipherLen%2 != 0 || cipherLen == 0 {
		return nil, nil, ErrMalformedTLS
	}
	cipherBytes, err := body.ReadBytes(int(cipherLen))
	if err != nil {
		return nil, nil, ErrMalformedTLS
	}
	for i := 0; i < len(cipherBytes); i += 2 {
		cs := binary.BigEndian.Uint16(cipherBytes[i : i+2])
		if !isValidGREASE(cs) {
			nonGreaseCiphers = append(nonGreaseCiphers, fmt.Sprintf("%04x", cs))
		}
	}
	compLen, err := body.ReadU8()
	if err != nil || compLen == 0 {
		return nil, nil, ErrMalformedTLS
	}
	if _, err := body.ReadBytes(int(compLen)); err != nil {
		return nil, nil, ErrMalformedTLS
	}
	extLen, err := body.ReadU16()
	if err != nil || body.Remaining() < int(extLen) {
		return nil, nil, ErrMalformedTLS
	}
	extsSlice, err = body.ReadBytes(int(extLen))
	if err != nil {
		return nil, nil, ErrMalformedTLS
	}
	return nonGreaseCiphers, extsSlice, nil
}

type ja4ExtMeta struct {
	maxVersion string
	firstALPN  string
	sortedExts []string
	sigAlgs    []string
	extCount   int
	hasSNI     bool
}

func parseJA4Extensions(extsSlice []byte) (ja4ExtMeta, error) {
	meta := ja4ExtMeta{maxVersion: "12"}
	cursor := wire.NewCursor(extsSlice)
	for cursor.Remaining() > 0 {
		extType, err := cursor.ReadU16()
		if err != nil {
			return meta, ErrMalformedTLS
		}
		extLen, err := cursor.ReadU16()
		if err != nil {
			return meta, ErrMalformedTLS
		}
		data, err := cursor.ReadBytes(int(extLen))
		if err != nil {
			return meta, ErrMalformedTLS
		}
		if isValidGREASE(extType) {
			continue
		}
		meta.extCount++
		if extType != ExtServerName && extType != ExtALPN {
			meta.sortedExts = append(meta.sortedExts, fmt.Sprintf("%04x", extType))
		}
		if err := applyJA4Extension(extType, data, &meta); err != nil {
			return meta, err
		}
	}
	return meta, nil
}

func applyJA4Extension(extType uint16, data []byte, meta *ja4ExtMeta) error {
	switch extType {
	case ExtServerName:
		sni, err := parseSNIExtension(data)
		if err != nil {
			return err
		}
		meta.hasSNI = sni != ""
	case ExtALPN:
		alpn, err := parseALPNExtension(data)
		if err != nil {
			return err
		}
		if len(alpn) > 0 && meta.firstALPN == "" {
			meta.firstALPN = alpn[0]
		}
	case ExtSupportedVersions:
		if parseClientSupportedVersions(data) {
			meta.maxVersion = "13"
		}
	case ExtSignatureAlgorithms:
		meta.sigAlgs = parseJA4SignatureAlgorithms(data)
	}
	return nil
}

func parseJA4SignatureAlgorithms(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 || 2+listLen > len(data) {
		return nil
	}
	out := make([]string, 0, listLen/2)
	for i := 2; i < 2+listLen; i += 2 {
		scheme := binary.BigEndian.Uint16(data[i : i+2])
		if !isValidGREASE(scheme) {
			out = append(out, fmt.Sprintf("%04x", scheme))
		}
	}
	return out
}

func ja4ALPNCode(proto string) string {
	if len(proto) == 0 {
		return "00"
	}
	first := proto[0]
	last := proto[len(proto)-1]
	if !isASCIIAlnum(first) || !isASCIIAlnum(last) {
		return fmt.Sprintf("%02x", first)[:1] + fmt.Sprintf("%02x", last)[1:]
	}
	return string([]byte{first, last})
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}
