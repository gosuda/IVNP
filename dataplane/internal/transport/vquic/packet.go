package vquic

import (
	"encoding/binary"
	"math"
)

const (
	FramePadding         uint8 = 0x00
	FramePing            uint8 = 0x01
	FrameACK             uint8 = 0x02
	FrameCrypto          uint8 = 0x06
	FrameI2NP            uint8 = 0x08
	FrameRouterInfo      uint8 = 0x09
	FrameConnectionClose uint8 = 0x1c

	pnLenBytes = 2 // Fixed 2-byte big-endian truncated packet number (flags bits 0..1 = 0x01).
)

// AppendVarInt appends an RFC 9000 Section 16 variable-length integer.
func AppendVarInt(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(dst, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(dst, uint32(v)|0x80000000)
	default:
		return binary.BigEndian.AppendUint64(dst, v|0xc000000000000000)
	}
}

// ReadVarInt decodes an RFC 9000 Section 16 variable-length integer.
func ReadVarInt(src []byte) (value uint64, consumed int, err error) {
	if len(src) == 0 {
		return 0, 0, ErrMalformedPacket
	}
	prefix := src[0] >> 6
	length := 1 << prefix
	if len(src) < length {
		return 0, 0, ErrMalformedPacket
	}
	switch length {
	case 1:
		return uint64(src[0] & 0x3f), 1, nil
	case 2:
		return uint64(binary.BigEndian.Uint16(src[:2]) & 0x3fff), 2, nil
	case 4:
		return uint64(binary.BigEndian.Uint32(src[:4]) & 0x3fffffff), 4, nil
	default:
		return binary.BigEndian.Uint64(src[:8]) & 0x3fffffffffffffff, 8, nil
	}
}

// BuildLongHeaderPacket encodes, encrypts, and header-protects one RFC 9000
// Initial or Handshake Long Header packet.
func BuildLongHeaderPacket(pktType uint8, dcid, scid, token []byte, pn uint64, payload []byte, cipher *PacketCipher, minDatagramLen int) ([]byte, error) {
	if cipher == nil || len(dcid) > 20 || len(scid) > 20 {
		return nil, ErrMalformedPacket
	}
	firstByte := byte(0xc0 | ((pktType & 0x03) << 4) | (pnLenBytes - 1))
	headerPrefix := make([]byte, 0, 7+len(dcid)+len(scid)+len(token)+8)
	headerPrefix = append(headerPrefix, firstByte)
	headerPrefix = binary.BigEndian.AppendUint32(headerPrefix, QUICVersion1)
	headerPrefix = append(headerPrefix, byte(len(dcid)))
	headerPrefix = append(headerPrefix, dcid...)
	headerPrefix = append(headerPrefix, byte(len(scid)))
	headerPrefix = append(headerPrefix, scid...)
	if pktType == PacketTypeInitial {
		headerPrefix = AppendVarInt(headerPrefix, uint64(len(token)))
		headerPrefix = append(headerPrefix, token...)
	}

	paddedPayload := payload
	// Ensure ciphertext has at least 18 bytes so RFC 9001 sample offset (pnOffset + 4) has 16 bytes.
	minPayloadLen := max(4-pnLenBytes+HeaderSampleBytes-AEADTagLen, 1)
	if len(paddedPayload) < minPayloadLen {
		paddedPayload = append(append([]byte(nil), paddedPayload...), make([]byte, minPayloadLen-len(paddedPayload))...)
	}
	if minDatagramLen > 0 {
		// Estimate wire length with 2-byte varint length field and pad with 0x00 PADDING frames.
		estLenField := 2
		estTotal := len(headerPrefix) + estLenField + pnLenBytes + len(paddedPayload) + AEADTagLen
		if estTotal < minDatagramLen {
			extra := minDatagramLen - estTotal
			paddedPayload = append(append([]byte(nil), paddedPayload...), make([]byte, extra)...)
		}
	}

	pktLenField := uint64(pnLenBytes + len(paddedPayload) + AEADTagLen)
	header := AppendVarInt(headerPrefix, pktLenField)
	pnOffset := len(header)
	header = binary.BigEndian.AppendUint16(header, uint16(pn))

	out := make([]byte, len(header), len(header)+len(paddedPayload)+AEADTagLen)
	copy(out, header)
	out = cipher.SealPayload(out, pn, header, paddedPayload)

	sampleOffset := pnOffset + 4
	if sampleOffset+HeaderSampleBytes > len(out) {
		return nil, ErrMalformedPacket
	}
	var sample [HeaderSampleBytes]byte
	copy(sample[:], out[sampleOffset:sampleOffset+HeaderSampleBytes])
	mask, err := cipher.HeaderMask(sample)
	if err != nil {
		return nil, err
	}
	out[0] ^= mask[0] & 0x0f
	out[pnOffset] ^= mask[1]
	out[pnOffset+1] ^= mask[2]
	return out, nil
}

// PeekLongHeader reads the cleartext Long Header prefix of datagram without decrypting.
func PeekLongHeader(datagram []byte) (pktType uint8, version uint32, dcid, scid []byte, ok bool) {
	if len(datagram) < 7 || datagram[0]&0xc0 != 0xc0 {
		return 0, 0, nil, nil, false
	}
	pktType = (datagram[0] >> 4) & 0x03
	version = binary.BigEndian.Uint32(datagram[1:5])
	dcidLen := int(datagram[5])
	if dcidLen > 20 || len(datagram) < 6+dcidLen+1 {
		return 0, 0, nil, nil, false
	}
	dcid = datagram[6 : 6+dcidLen]
	scidLen := int(datagram[6+dcidLen])
	if scidLen > 20 || len(datagram) < 7+dcidLen+scidLen {
		return 0, 0, nil, nil, false
	}
	scid = datagram[7+dcidLen : 7+dcidLen+scidLen]
	return pktType, version, dcid, scid, true
}

// OpenLongHeaderPacket removes header protection, authenticates, and decrypts
// the leading Long Header packet in datagram, returning total bytes consumed
// so coalesced packets can be parsed sequentially.
func OpenLongHeaderPacket(datagram []byte, cipher *PacketCipher) (pktType uint8, dcid, scid []byte, pn uint64, payload []byte, consumed int, err error) {
	if cipher == nil {
		return 0, nil, nil, 0, nil, 0, ErrMalformedPacket
	}
	var version uint32
	var ok bool
	pktType, version, dcid, scid, ok = PeekLongHeader(datagram)
	if !ok || version != QUICVersion1 {
		return 0, nil, nil, 0, nil, 0, ErrMalformedPacket
	}
	offset := 7 + len(dcid) + len(scid)
	if pktType == PacketTypeInitial {
		tokenLen, n, vErr := ReadVarInt(datagram[offset:])
		if vErr != nil || tokenLen > uint64(len(datagram)-offset-n) {
			return 0, nil, nil, 0, nil, 0, ErrMalformedPacket
		}
		// Reject unsolicited non-empty tokens on first-flight Initial packets.
		if tokenLen != 0 {
			return 0, nil, nil, 0, nil, 0, ErrMalformedPacket
		}
		offset += n + int(tokenLen)
	}
	pktLen, n, vErr := ReadVarInt(datagram[offset:])
	if vErr != nil || pktLen < 4+AEADTagLen || offset+n+int(pktLen) > len(datagram) {
		return 0, nil, nil, 0, nil, 0, ErrMalformedPacket
	}
	pnOffset := offset + n
	total := pnOffset + int(pktLen)
	sampleOffset := pnOffset + 4
	if sampleOffset+HeaderSampleBytes > total {
		return 0, nil, nil, 0, nil, 0, ErrMalformedPacket
	}

	var sample [HeaderSampleBytes]byte
	copy(sample[:], datagram[sampleOffset:sampleOffset+HeaderSampleBytes])
	mask, err := cipher.HeaderMask(sample)
	if err != nil {
		return 0, nil, nil, 0, nil, 0, err
	}
	firstByte := datagram[0] ^ (mask[0] & 0x0f)
	actualPNLen := int(firstByte&0x03) + 1
	if pnOffset+actualPNLen+AEADTagLen > total {
		return 0, nil, nil, 0, nil, 0, ErrMalformedPacket
	}

	aad := make([]byte, pnOffset+actualPNLen)
	copy(aad, datagram[:pnOffset])
	aad[0] = firstByte
	for i := range actualPNLen {
		b := datagram[pnOffset+i] ^ mask[1+i]
		aad[pnOffset+i] = b
		pn = (pn << 8) | uint64(b)
	}
	ciphertext := datagram[pnOffset+actualPNLen : total]
	opened, err := cipher.OpenPayload(nil, pn, aad, ciphertext)
	if err != nil {
		return 0, nil, nil, 0, nil, 0, err
	}
	return pktType, dcid, scid, pn, opened, total, nil
}

// BuildShortHeaderPacket encodes, encrypts, and header-protects one RFC 9000
// 1-RTT Short Header packet.
func BuildShortHeaderPacket(dcid [ConnIDLen]byte, pn uint64, spin bool, payload []byte, cipher *PacketCipher) ([]byte, error) {
	if cipher == nil {
		return nil, ErrClosed
	}
	firstByte := byte(0x40 | (pnLenBytes - 1)) // FixedBit = 1
	if spin {
		firstByte |= 0x20
	}
	if cipher.KeyPhase() {
		firstByte |= 0x04
	}
	padded := payload
	minPayloadLen := max(4-pnLenBytes+HeaderSampleBytes-AEADTagLen, 1)
	if len(padded) < minPayloadLen {
		padded = append(append([]byte(nil), padded...), make([]byte, minPayloadLen-len(padded))...)
	}

	var header [1 + ConnIDLen + pnLenBytes]byte
	header[0] = firstByte
	copy(header[1:1+ConnIDLen], dcid[:])
	binary.BigEndian.PutUint16(header[1+ConnIDLen:], uint16(pn))

	out := make([]byte, len(header), len(header)+len(padded)+AEADTagLen)
	copy(out, header[:])
	out = cipher.SealPayload(out, pn, header[:], padded)

	pnOffset := 1 + ConnIDLen
	sampleOffset := pnOffset + 4
	if sampleOffset+HeaderSampleBytes > len(out) {
		return nil, ErrMalformedPacket
	}
	var sample [HeaderSampleBytes]byte
	copy(sample[:], out[sampleOffset:sampleOffset+HeaderSampleBytes])
	mask, err := cipher.HeaderMask(sample)
	if err != nil {
		return nil, err
	}
	out[0] ^= mask[0] & 0x1f
	out[pnOffset] ^= mask[1]
	out[pnOffset+1] ^= mask[2]
	return out, nil
}

// OpenShortHeaderPacket removes header protection, reconstructs the full 64-bit
// packet number, selects the matching key-phase cipher, and authenticates the payload.
func OpenShortHeaderPacket(datagram []byte, hpCipher *PacketCipher, selectCipher func(keyPhase bool) *PacketCipher, largestPN uint64) (dcid [ConnIDLen]byte, pn uint64, keyPhase bool, payload []byte, err error) {
	pnOffset := 1 + ConnIDLen
	if hpCipher == nil || selectCipher == nil || len(datagram) < pnOffset+4+HeaderSampleBytes {
		return dcid, 0, false, nil, ErrMalformedPacket
	}
	if datagram[0]&0x80 != 0 {
		return dcid, 0, false, nil, ErrMalformedPacket
	}
	copy(dcid[:], datagram[1:1+ConnIDLen])

	var sample [HeaderSampleBytes]byte
	copy(sample[:], datagram[pnOffset+4:pnOffset+4+HeaderSampleBytes])
	mask, err := hpCipher.HeaderMask(sample)
	if err != nil {
		return dcid, 0, false, nil, err
	}
	firstByte := datagram[0] ^ (mask[0] & 0x1f)
	if firstByte&0x40 == 0 {
		return dcid, 0, false, nil, ErrMalformedPacket
	}
	keyPhase = firstByte&0x04 != 0
	actualPNLen := int(firstByte&0x03) + 1
	if pnOffset+actualPNLen+AEADTagLen > len(datagram) {
		return dcid, 0, false, nil, ErrMalformedPacket
	}

	aad := make([]byte, pnOffset+actualPNLen)
	copy(aad, datagram[:pnOffset])
	aad[0] = firstByte
	var truncated uint64
	for i := range actualPNLen {
		b := datagram[pnOffset+i] ^ mask[1+i]
		aad[pnOffset+i] = b
		truncated = (truncated << 8) | uint64(b)
	}
	pn = decodePacketNumber(largestPN, truncated, actualPNLen*8)
	pktCipher := selectCipher(keyPhase)
	if pktCipher == nil {
		return dcid, 0, false, nil, ErrDecryptFailed
	}
	opened, err := pktCipher.OpenPayload(nil, pn, aad, datagram[pnOffset+actualPNLen:])
	if err != nil {
		return dcid, 0, false, nil, err
	}
	return dcid, pn, keyPhase, opened, nil
}

// decodePacketNumber implements RFC 9000 Appendix A.3 packet number reconstruction.
func decodePacketNumber(largestPN, truncated uint64, pnBits int) uint64 {
	expected := largestPN + 1
	pnWin := uint64(1) << pnBits
	pnHwin := pnWin / 2
	pnMask := pnWin - 1
	candidate := (expected &^ pnMask) | truncated
	if candidate+pnHwin <= expected && candidate < (math.MaxUint64-pnWin) {
		return candidate + pnWin
	}
	if candidate > expected+pnHwin && candidate >= pnWin {
		return candidate - pnWin
	}
	return candidate
}

// AppendCryptoFrame appends an RFC 9000 Section 19.6 CRYPTO frame.
func AppendCryptoFrame(dst []byte, offset uint64, data []byte) []byte {
	dst = append(dst, FrameCrypto)
	dst = AppendVarInt(dst, offset)
	dst = AppendVarInt(dst, uint64(len(data)))
	return append(dst, data...)
}

// ExtractCryptoData parses all CRYPTO frames from a decrypted Initial/Handshake payload.
func ExtractCryptoData(payload []byte) ([]byte, error) {
	var out []byte
	for len(payload) > 0 {
		ft := payload[0]
		payload = payload[1:]
		switch ft {
		case FramePadding:
			continue
		case FramePing:
			continue
		case FrameACK:
			// Skip minimal ACK frame if coalesced in handshake payload.
			_, _, n, err := parseACKBody(payload)
			if err != nil {
				return nil, err
			}
			payload = payload[n:]
		case FrameCrypto:
			_, n1, err := ReadVarInt(payload)
			if err != nil {
				return nil, err
			}
			payload = payload[n1:]
			length, n2, err := ReadVarInt(payload)
			if err != nil || length > uint64(len(payload)-n2) {
				return nil, ErrMalformedPacket
			}
			payload = payload[n2:]
			out = append(out, payload[:length]...)
			payload = payload[length:]
		default:
			return nil, ErrMalformedPacket
		}
	}
	return out, nil
}

// I2NPChunk represents one complete or fragmented I2NP message inside a 1-RTT packet.
type I2NPChunk struct {
	MsgID    uint32
	TotalLen uint16
	Offset   uint16
	Data     []byte
}

// ParsedFrames holds decoded 1-RTT frames from one decrypted VQUIC packet.
type ParsedFrames struct {
	HasACK      bool
	ACKLargest  uint64
	ACKMask     uint64
	HasPing     bool
	HasClose    bool
	RouterInfos [][]byte
	I2NPChunks  []I2NPChunk
}

// AppendACKFrame appends a compact selective ACK frame (largestPN + 64-bit prior mask).
func AppendACKFrame(dst []byte, largestPN, priorMask uint64) []byte {
	dst = append(dst, FrameACK)
	dst = AppendVarInt(dst, largestPN)
	return binary.BigEndian.AppendUint64(dst, priorMask)
}

func parseACKBody(src []byte) (largest, mask uint64, consumed int, err error) {
	largest, n, err := ReadVarInt(src)
	if err != nil || len(src)-n < 8 {
		return 0, 0, 0, ErrMalformedPacket
	}
	mask = binary.BigEndian.Uint64(src[n : n+8])
	return largest, mask, n + 8, nil
}

// AppendI2NPFrame appends one FrameI2NP chunk to dst.
func AppendI2NPFrame(dst []byte, chunk I2NPChunk) []byte {
	dst = append(dst, FrameI2NP)
	dst = binary.BigEndian.AppendUint32(dst, chunk.MsgID)
	dst = binary.BigEndian.AppendUint16(dst, chunk.TotalLen)
	dst = binary.BigEndian.AppendUint16(dst, chunk.Offset)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(chunk.Data)))
	return append(dst, chunk.Data...)
}

// AppendRouterInfoFrame appends a signed RouterInfo exchange frame.
func AppendRouterInfoFrame(dst, routerInfo []byte) []byte {
	dst = append(dst, FrameRouterInfo)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(routerInfo)))
	return append(dst, routerInfo...)
}

// AppendCloseFrame appends a graceful ConnectionClose frame.
func AppendCloseFrame(dst []byte) []byte {
	return append(dst, FrameConnectionClose, 0x00)
}

// ParseFrames decodes all frames from a decrypted 1-RTT packet payload.
func ParseFrames(payload []byte) (ParsedFrames, error) {
	var parsed ParsedFrames
	for len(payload) > 0 {
		ft := payload[0]
		payload = payload[1:]
		switch ft {
		case FramePadding:
			continue
		case FramePing:
			parsed.HasPing = true
		case FrameACK:
			largest, mask, n, err := parseACKBody(payload)
			if err != nil {
				return parsed, err
			}
			parsed.HasACK = true
			parsed.ACKLargest = largest
			parsed.ACKMask = mask
			payload = payload[n:]
		case FrameI2NP:
			chunk, n, err := parseI2NPBody(payload)
			if err != nil {
				return parsed, err
			}
			parsed.I2NPChunks = append(parsed.I2NPChunks, chunk)
			payload = payload[n:]
		case FrameRouterInfo:
			if len(payload) < 2 {
				return parsed, ErrMalformedPacket
			}
			riLen := int(binary.BigEndian.Uint16(payload[:2]))
			if len(payload) < 2+riLen {
				return parsed, ErrMalformedPacket
			}
			parsed.RouterInfos = append(parsed.RouterInfos, append([]byte(nil), payload[2:2+riLen]...))
			payload = payload[2+riLen:]
		case FrameConnectionClose:
			parsed.HasClose = true
			return parsed, nil
		default:
			return parsed, ErrMalformedPacket
		}
	}
	return parsed, nil
}

func parseI2NPBody(src []byte) (I2NPChunk, int, error) {
	if len(src) < 10 {
		return I2NPChunk{}, 0, ErrMalformedPacket
	}
	msgID := binary.BigEndian.Uint32(src[0:4])
	totalLen := binary.BigEndian.Uint16(src[4:6])
	offset := binary.BigEndian.Uint16(src[6:8])
	chunkLen := int(binary.BigEndian.Uint16(src[8:10]))
	if len(src) < 10+chunkLen || int(offset)+chunkLen > int(totalLen) {
		return I2NPChunk{}, 0, ErrMalformedPacket
	}
	return I2NPChunk{
		MsgID:    msgID,
		TotalLen: totalLen,
		Offset:   offset,
		Data:     append([]byte(nil), src[10:10+chunkLen]...),
	}, 10 + chunkLen, nil
}
