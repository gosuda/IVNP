package vquic

import (
	"encoding/binary"
	"math"
	"net/netip"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const (
	FramePadding          uint8 = 0x00
	FramePing             uint8 = 0x01
	FrameACK              uint8 = 0x02
	FrameCrypto           uint8 = 0x06
	FrameI2NPSingle       uint8 = 0x08 // Compact unfragmented I2NP: 0x08 || Len(varint) || Data
	FrameI2NPFrag         uint8 = 0x09 // Fragmented I2NP: 0x09 || MsgID(4B) || TotalLen(2B) || Offset(2B) || ChunkLen(2B) || Data
	FrameRouterInfo       uint8 = 0x0a // Signed RouterInfo: 0x0a || Len(2B) || Data
	FrameObservedAddr     uint8 = 0x0b // Observed client endpoint: 0x0b || Family(1B:4|6) || Addr(4|16B) || Port(2B) || Flags(1B)
	FramePeerTest         uint8 = 0x0c // 3-party VQUIC Peer Test: 0x0c || SubType(1B) || Len(2B BE <= 128) || Body
	FrameClientAuth       uint8 = 0x0d // Client PoP signature: 0x0d || SigLen(2B BE) || SigBytes
	FrameRouterInfoTicket uint8 = 0x0e // Cached RI ticket: 0x0e || Len(2B BE=186) || ExpectedServerRIHash(32B) || Ticket(154B)
	FrameRouterInfoAck    uint8 = 0x0f // Cached RI ACK: 1B fixed, no length field
	FrameNewRICacheTicket uint8 = 0x10 // Post-install RI ticket: 0x10 || Len(2B BE=154) || Ticket(154B)
	FramePathChallenge    uint8 = 0x1a // RFC 9000 Section 19.17 PATH_CHALLENGE: 0x1a || Data(8B)
	FramePathResponse     uint8 = 0x1b // RFC 9000 Section 19.18 PATH_RESPONSE: 0x1b || Data(8B)
	FrameConnectionClose  uint8 = 0x1c
	FrameDatagramNoLen    uint8 = 0x30 // RFC 9221 DATAGRAM without length: 0x30 || Data (rest of packet)
	FrameDatagramLen      uint8 = 0x31 // RFC 9221 DATAGRAM with length: 0x31 || Len(varint) || Data

	// ObservedAddrFlagPeerTestHelper advertises that the sender is a transit-enabled
	// non-outbound-only router willing to assist with 3-party VQUIC Peer Tests.
	ObservedAddrFlagPeerTestHelper uint8 = 1 << 0
	// ObservedAddrFlagDatagram advertises that the server supports RFC 9221
	// FrameDatagram (0x30/0x31) unreliable delivery on this VQUIC session.
	ObservedAddrFlagDatagram uint8 = 1 << 1

	// minDatagramPayloadBytes matches foundation.I2NPTransportHeaderLen (9 B)
	// so empty or truncated datagrams are rejected during frame parsing.
	minDatagramPayloadBytes = 9
	maxDatagramsPerPacket   = 32

	// FramePeerTest subtypes and bounds.
	PeerTestMaxBodyLen       = 128
	PeerTestMsgRequest uint8 = 1
	PeerTestMsgRelay   uint8 = 2
	PeerTestMsgAck     uint8 = 3
	PeerTestMsgProbe   uint8 = 4

	defaultPNLenBytes = 2
	maxACKRanges      = 32

	// MaxACKFrameLen is the worst-case RFC 9000 Section 19.3 encoded ACK frame
	// size emitted by AppendACKRanges:
	//   FrameACK(1) + Largest(8) + Delay(8) + RangeCount(1) + FirstRange(8)
	//   + (maxACKRanges-1) * (Gap(8) + RangeLen(8)) = 522 bytes.
	MaxACKFrameLen = 1 + 8 + 8 + 1 + 8 + (maxACKRanges-1)*16
)

// ACKRange represents an inclusive contiguous range [Start, End] of received
// packet numbers (Start <= End).
type ACKRange struct {
	Start uint64
	End   uint64
}

// ChoosePNLen selects compact 2-byte packet numbers when the unacknowledged PN
// span is safely within RFC 9000's 16-bit half-window, widening to 4 bytes on
// deep high-BDP pipelines.
func ChoosePNLen(nextPN, oldestUnacked uint64) int {
	if nextPN >= oldestUnacked && nextPN-oldestUnacked < 16_384 {
		return 2
	}
	return 4
}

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

// VarIntLen returns the encoded byte length of an RFC 9000 variable-length integer.
func VarIntLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	default:
		return 8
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
	if cipher == nil || cipher.aead == nil {
		return nil, ErrClosed
	}
	if len(dcid) > 20 || len(scid) > 20 || pn > 0xffffffff {
		return nil, ErrMalformedPacket
	}
	pnLen := defaultPNLenBytes
	if pn > 0xffff {
		pnLen = 4
	}
	firstByte := byte(0xc0 | ((pktType & 0x03) << 4) | byte(pnLen-1))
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
	minPayloadLen := max(4-pnLen+HeaderSampleBytes-AEADTagLen, 1)
	if len(paddedPayload) < minPayloadLen {
		paddedPayload = append(append([]byte(nil), paddedPayload...), make([]byte, minPayloadLen-len(paddedPayload))...)
	}
	if minDatagramLen > 0 {
		for {
			pktLenField := uint64(pnLen + len(paddedPayload) + AEADTagLen)
			actualTotal := len(headerPrefix) + VarIntLen(pktLenField) + int(pktLenField)
			if actualTotal >= minDatagramLen {
				break
			}
			extra := minDatagramLen - actualTotal
			paddedPayload = append(append([]byte(nil), paddedPayload...), make([]byte, extra)...)
		}
	}

	pktLenField := uint64(pnLen + len(paddedPayload) + AEADTagLen)
	header := AppendVarInt(headerPrefix, pktLenField)
	pnOffset := len(header)
	if pnLen == 4 {
		header = binary.BigEndian.AppendUint32(header, uint32(pn))
	} else {
		header = binary.BigEndian.AppendUint16(header, uint16(pn))
	}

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
	for i := range pnLen {
		out[pnOffset+i] ^= mask[1+i]
	}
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
	if cipher == nil || cipher.aead == nil {
		return 0, nil, nil, 0, nil, 0, ErrClosed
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
		if tokenLen != 0 {
			return 0, nil, nil, 0, nil, 0, ErrMalformedPacket
		}
		offset += n + int(tokenLen)
	}
	pktLen, n, vErr := ReadVarInt(datagram[offset:])
	if vErr != nil || pktLen < 4+AEADTagLen || pktLen > uint64(len(datagram)-offset-n) {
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
// 1-RTT Short Header packet, allocating a fresh output slice.
func BuildShortHeaderPacket(dcid [ConnIDLen]byte, pn uint64, spin bool, payload []byte, cipher *PacketCipher) ([]byte, error) {
	return BuildShortHeaderPacketTo(nil, dcid, pn, defaultPNLenBytes, spin, payload, cipher)
}

// BuildShortHeaderPacketTo encodes, encrypts, and header-protects one RFC 9000
// 1-RTT Short Header packet directly into dst (zero heap allocations when dst
// has sufficient capacity). pnLen must be 2 or 4.
func BuildShortHeaderPacketTo(dst []byte, dcid [ConnIDLen]byte, pn uint64, pnLen int, spin bool, payload []byte, cipher *PacketCipher) ([]byte, error) {
	return BuildShortHeaderPacketSliceTo(dst, dcid[:], pn, pnLen, spin, payload, cipher)
}

// BuildShortHeaderPacketSliceTo encodes, encrypts, and header-protects one RFC
// 9000 1-RTT Short Header packet with a variable-length (0..20 byte) DCID
// directly into dst (zero heap allocations when dst has sufficient capacity).
// BuildShortHeaderPacketSliceTo seals a 1-RTT Short Header packet with a
// variable-length DCID (0 for Chrome-aligned clients, ConnIDLen for servers/legacy)
// directly into dst with zero heap allocations when cap(dst) is sufficient.
// dst and payload must not overlap.
func BuildShortHeaderPacketSliceTo(dst, dcid []byte, pn uint64, pnLen int, spin bool, payload []byte, cipher *PacketCipher) ([]byte, error) {
	return BuildShortHeaderPacketSlicePaddedTo(dst, dcid, pn, pnLen, spin, payload, 0, cipher)
}

// BuildShortHeaderPacketSlicePaddedTo seals a 1-RTT Short Header packet into
// dst while appending padLen zero-valued FramePadding bytes inline before AEAD
// encryption, avoiding intermediate copy/clear passes for padded single frames.
// dst and payload must not overlap.
func BuildShortHeaderPacketSlicePaddedTo(dst, dcid []byte, pn uint64, pnLen int, spin bool, payload []byte, padLen int, cipher *PacketCipher) ([]byte, error) {
	if cipher == nil || cipher.aead == nil {
		return nil, ErrClosed
	}
	if len(dcid) > 20 {
		return nil, ErrMalformedPacket
	}
	if pnLen != 2 && pnLen != 4 {
		pnLen = defaultPNLenBytes
	}
	if padLen < 0 {
		padLen = 0
	}
	firstByte := byte(0x40 | (pnLen - 1)) // FixedBit = 1
	if spin {
		firstByte |= 0x20
	}
	if cipher.KeyPhase() {
		firstByte |= 0x04
	}
	minPayloadLen := max(4-pnLen+HeaderSampleBytes-AEADTagLen, 1)
	plainLen := max(len(payload)+padLen, minPayloadLen)
	hdrLen := 1 + len(dcid) + pnLen
	total := hdrLen + plainLen + AEADTagLen

	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}

	dst[0] = firstByte
	if len(dcid) > 0 {
		copy(dst[1:1+len(dcid)], dcid)
	}
	pnOffset := 1 + len(dcid)
	if pnLen == 2 {
		binary.BigEndian.PutUint16(dst[pnOffset:pnOffset+2], uint16(pn))
	} else {
		binary.BigEndian.PutUint32(dst[pnOffset:pnOffset+4], uint32(pn))
	}

	if len(payload) < plainLen {
		// Zero-pad short payloads to satisfy the header-protection sample length.
		plainDst := dst[hdrLen : hdrLen+plainLen]
		copy(plainDst, payload)
		clear(plainDst[len(payload):])
		cipher.SealPayload(plainDst[:0], pn, dst[:hdrLen], plainDst)
	} else {
		// Encrypt directly from payload into dst[hdrLen:] without an extra copy.
		cipher.SealPayload(dst[hdrLen:hdrLen], pn, dst[:hdrLen], payload)
	}

	sampleOffset := pnOffset + 4
	if sampleOffset+HeaderSampleBytes > total {
		return nil, ErrMalformedPacket
	}
	var sample [HeaderSampleBytes]byte
	copy(sample[:], dst[sampleOffset:sampleOffset+HeaderSampleBytes])
	mask, err := cipher.HeaderMask(sample)
	if err != nil {
		return nil, err
	}
	dst[0] ^= mask[0] & 0x1f
	for i := range pnLen {
		dst[pnOffset+i] ^= mask[1+i]
	}
	return dst, nil
}

// OpenShortHeaderPacket removes header protection, reconstructs the full 64-bit
// packet number, selects the matching key-phase cipher, and returns an owned
// decrypted payload slice without mutating datagram.
func OpenShortHeaderPacket(datagram []byte, hpCipher *PacketCipher, selectCipher func(keyPhase bool) *PacketCipher, largestPN uint64) (dcid [ConnIDLen]byte, pn uint64, keyPhase bool, payload []byte, err error) {
	scratch := append([]byte(nil), datagram...)
	return OpenShortHeaderPacketInPlace(scratch, hpCipher, selectCipher, largestPN)
}

// OpenShortHeaderPacketWithDCIDLen removes header protection and decrypts a
// 1-RTT Short Header packet with dcidLen bytes of Destination Connection ID
// (0 for Chrome-aligned clients, ConnIDLen for servers/legacy) without mutating
// datagram.
func OpenShortHeaderPacketWithDCIDLen(datagram []byte, dcidLen int, hpCipher *PacketCipher, selectCipher func(keyPhase bool) *PacketCipher, largestPN uint64) (pn uint64, keyPhase bool, payload []byte, err error) {
	scratch := append([]byte(nil), datagram...)
	return OpenShortHeaderPacketInPlaceWithDCIDLen(scratch, dcidLen, hpCipher, selectCipher, largestPN)
}

// OpenShortHeaderPacketInPlace removes header protection, reconstructs the full
// 64-bit packet number, and decrypts the 1-RTT payload IN PLACE inside datagram
// with zero heap allocations. The returned payload aliases datagram.
func OpenShortHeaderPacketInPlace(datagram []byte, hpCipher *PacketCipher, selectCipher func(keyPhase bool) *PacketCipher, largestPN uint64) (dcid [ConnIDLen]byte, pn uint64, keyPhase bool, payload []byte, err error) {
	if len(datagram) < 1+ConnIDLen+4+HeaderSampleBytes {
		return dcid, 0, false, nil, ErrMalformedPacket
	}
	copy(dcid[:], datagram[1:1+ConnIDLen])
	pn, keyPhase, payload, err = OpenShortHeaderPacketInPlaceWithDCIDLen(datagram, ConnIDLen, hpCipher, selectCipher, largestPN)
	return dcid, pn, keyPhase, payload, err
}

// OpenShortHeaderPacketInPlaceWithDCIDLen removes header protection and
// decrypts a 1-RTT Short Header packet with dcidLen bytes of Destination
// Connection ID IN PLACE inside datagram with zero heap allocations.
func OpenShortHeaderPacketInPlaceWithDCIDLen(datagram []byte, dcidLen int, hpCipher *PacketCipher, selectCipher func(keyPhase bool) *PacketCipher, largestPN uint64) (pn uint64, keyPhase bool, payload []byte, err error) {
	if selectCipher == nil {
		return 0, false, nil, ErrMalformedPacket
	}
	return OpenShortHeaderPacketInPlaceWithDCIDLenForPN(datagram, dcidLen, hpCipher, func(_ uint64, kp bool) *PacketCipher {
		return selectCipher(kp)
	}, largestPN)
}

// OpenShortHeaderPacketInPlaceWithDCIDLenForPN removes header protection and
// decrypts a 1-RTT Short Header packet IN PLACE, passing both the reconstructed
// packet number and key phase bit to selectCipher for RFC 9001 Section 6.3
// key-phase disambiguation.
func OpenShortHeaderPacketInPlaceWithDCIDLenForPN(datagram []byte, dcidLen int, hpCipher *PacketCipher, selectCipher func(pn uint64, keyPhase bool) *PacketCipher, largestPN uint64) (pn uint64, keyPhase bool, payload []byte, err error) {
	if dcidLen < 0 || dcidLen > 20 {
		return 0, false, nil, ErrMalformedPacket
	}
	pnOffset := 1 + dcidLen
	if hpCipher == nil || selectCipher == nil || len(datagram) < pnOffset+4+HeaderSampleBytes {
		return 0, false, nil, ErrMalformedPacket
	}
	if datagram[0]&0x80 != 0 {
		return 0, false, nil, ErrMalformedPacket
	}

	var sample [HeaderSampleBytes]byte
	copy(sample[:], datagram[pnOffset+4:pnOffset+4+HeaderSampleBytes])
	mask, err := hpCipher.HeaderMask(sample)
	if err != nil {
		return 0, false, nil, err
	}
	firstByte := datagram[0] ^ (mask[0] & 0x1f)
	if firstByte&0x40 == 0 {
		return 0, false, nil, ErrMalformedPacket
	}
	keyPhase = firstByte&0x04 != 0
	actualPNLen := int(firstByte&0x03) + 1
	hdrLen := pnOffset + actualPNLen
	if hdrLen+AEADTagLen > len(datagram) {
		return 0, false, nil, ErrMalformedPacket
	}

	// Write unmasked AAD directly into datagram[:hdrLen] (safe because datagram
	// is caller-owned and we avoid a stack-to-heap AAD slice escape).
	datagram[0] = firstByte
	var truncated uint64
	for i := range actualPNLen {
		b := datagram[pnOffset+i] ^ mask[1+i]
		datagram[pnOffset+i] = b
		truncated = (truncated << 8) | uint64(b)
	}
	pn = decodePacketNumber(largestPN, truncated, actualPNLen*8)
	pktCipher := selectCipher(pn, keyPhase)
	if pktCipher == nil {
		return 0, false, nil, ErrDecryptFailed
	}
	ct := datagram[hdrLen:]
	opened, err := pktCipher.OpenPayload(ct[:0], pn, datagram[:hdrLen], ct)
	if err != nil {
		return 0, false, nil, err
	}
	return pn, keyPhase, opened, nil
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

// CryptoFrame represents one RFC 9000 Section 19.6 CRYPTO frame slice.
type CryptoFrame struct {
	Offset uint64
	Data   []byte
}

// AppendCryptoFrame appends an RFC 9000 Section 19.6 CRYPTO frame.
func AppendCryptoFrame(dst []byte, offset uint64, data []byte) []byte {
	dst = append(dst, FrameCrypto)
	dst = AppendVarInt(dst, offset)
	dst = AppendVarInt(dst, uint64(len(data)))
	return append(dst, data...)
}

// ExtractCryptoFrames parses all CRYPTO frames from a decrypted Initial or
// Handshake payload without requiring offsets to start at zero, allowing
// multi-packet Initial ClientHello reassembly.
func ExtractCryptoFrames(payload []byte) ([]CryptoFrame, error) {
	var frames []CryptoFrame
	for len(payload) > 0 {
		ft := payload[0]
		payload = payload[1:]
		switch ft {
		case FramePadding, FramePing:
			continue
		case FrameACK:
			_, _, n, err := parseACKBody(payload, nil)
			if err != nil {
				return nil, err
			}
			payload = payload[n:]
		case FrameCrypto:
			offset, n1, err := ReadVarInt(payload)
			if err != nil {
				return nil, ErrMalformedPacket
			}
			payload = payload[n1:]
			length, n2, err := ReadVarInt(payload)
			if err != nil || length > uint64(len(payload)-n2) {
				return nil, ErrMalformedPacket
			}
			payload = payload[n2:]
			frames = append(frames, CryptoFrame{Offset: offset, Data: payload[:length]})
			payload = payload[length:]
		default:
			return nil, ErrMalformedPacket
		}
	}
	return frames, nil
}

// ExtractCryptoData parses all contiguous offset-0 CRYPTO frames from a
// decrypted Initial/Handshake payload.
func ExtractCryptoData(payload []byte) ([]byte, error) {
	frames, err := ExtractCryptoFrames(payload)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, f := range frames {
		if f.Offset != uint64(len(out)) {
			return nil, ErrMalformedPacket
		}
		out = append(out, f.Data...)
	}
	return out, nil
}

// I2NPChunk represents one fragment of a multi-packet I2NP message.
type I2NPChunk struct {
	MsgID    uint32
	TotalLen uint16
	Offset   uint16
	Data     []byte
}

// I2NPFrameRef records the wire order of one decoded FrameI2NPSingle or
// FrameI2NPFrag entry within ParsedFrames.
type I2NPFrameRef struct {
	Index uint32
	Chunk bool
}

// ParsedFrames holds decoded 1-RTT frames from one decrypted VQUIC packet.
// Inline scratch arrays eliminate heap allocations when reused via ParseFramesInto.
type ParsedFrames struct {
	HasACK              bool
	ACKLargest          uint64
	ACKDelayMicros      uint64
	ACKRanges           []ACKRange // descending [Start, End] inclusive ranges
	HasPing             bool
	HasClose            bool
	HasPathChallenge    bool
	PathChallenge       [8]byte
	HasPathResponse     bool
	PathResponse        [8]byte
	HasObservedAddr     bool
	ObservedAddr        netip.AddrPort
	ObservedAddrFlags   uint8
	HasPeerTest         bool
	PeerTestSubType     uint8
	PeerTestBody        []byte
	ClientAuthSig       []byte
	HasRouterInfoTicket bool
	RouterInfoTicket    []byte
	HasRouterInfoAck    bool
	HasNewRICacheTicket bool
	NewRICacheTicket    []byte
	RouterInfos         [][]byte
	I2NPSingles         [][]byte
	I2NPChunks          []I2NPChunk
	I2NPOrder           []I2NPFrameRef
	Datagrams           [][]byte

	ackRangeBuf [16]ACKRange
	singleBuf   [8][]byte
	chunkBuf    [4]I2NPChunk
	orderBuf    [12]I2NPFrameRef
	riBuf       [2][]byte
	dgramBuf    [8][]byte
}

// Reset clears decoded fields while keeping inline backing arrays attached.
func (p *ParsedFrames) Reset() {
	p.HasACK = false
	p.ACKLargest = 0
	p.ACKDelayMicros = 0
	p.ACKRanges = p.ackRangeBuf[:0]
	p.HasPing = false
	p.HasClose = false
	p.HasPathChallenge = false
	p.PathChallenge = [8]byte{}
	p.HasPathResponse = false
	p.PathResponse = [8]byte{}
	p.HasObservedAddr = false
	p.ObservedAddr = netip.AddrPort{}
	p.ObservedAddrFlags = 0
	p.HasPeerTest = false
	p.PeerTestSubType = 0
	p.PeerTestBody = nil
	p.ClientAuthSig = nil
	p.HasRouterInfoTicket = false
	p.RouterInfoTicket = nil
	p.HasRouterInfoAck = false
	p.HasNewRICacheTicket = false
	p.NewRICacheTicket = nil
	p.RouterInfos = p.riBuf[:0]
	p.I2NPSingles = p.singleBuf[:0]
	p.I2NPChunks = p.chunkBuf[:0]
	p.I2NPOrder = p.orderBuf[:0]
	p.Datagrams = p.dgramBuf[:0]
}

// AppendACKRanges appends an RFC 9000 Section 19.3 range ACK frame.
// ranges must be sorted in strictly descending order of packet number with no
// overlaps or adjacency (ranges[0].End is Largest Acknowledged).
func AppendACKRanges(dst []byte, ackDelayMicros uint64, ranges []ACKRange) []byte {
	if len(ranges) == 0 {
		return dst
	}
	first := ranges[0]
	if first.End < first.Start {
		return dst
	}
	count := min(len(ranges), maxACKRanges)
	usable := 1
	prevSmallest := first.Start
	for i := 1; i < count; i++ {
		r := ranges[i]
		if r.End < r.Start || prevSmallest < 2 || prevSmallest-2 < r.End {
			break
		}
		usable++
		prevSmallest = r.Start
	}
	firstRange := first.End - first.Start
	dst = append(dst, FrameACK)
	dst = AppendVarInt(dst, first.End)
	dst = AppendVarInt(dst, ackDelayMicros>>3) // RFC 9000 default ack_delay_exponent = 3 (8 us units)
	dst = AppendVarInt(dst, uint64(usable-1))
	dst = AppendVarInt(dst, firstRange)
	prevSmallest = first.Start
	for i := 1; i < usable; i++ {
		r := ranges[i]
		gap := prevSmallest - 2 - r.End
		rlen := r.End - r.Start
		dst = AppendVarInt(dst, gap)
		dst = AppendVarInt(dst, rlen)
		prevSmallest = r.Start
	}
	return dst
}

// AppendACKSingle appends a compact 1-packet RFC 9000 ACK frame.
func AppendACKSingle(dst []byte, largestPN, ackDelayMicros uint64) []byte {
	var r [1]ACKRange
	r[0] = ACKRange{Start: largestPN, End: largestPN}
	return AppendACKRanges(dst, ackDelayMicros, r[:])
}

func parseACKBody(src []byte, dstRanges []ACKRange) (largest, delayMicros uint64, consumed int, err error) {
	origLen := len(src)
	largest, n, err := ReadVarInt(src)
	if err != nil {
		return 0, 0, 0, ErrMalformedPacket
	}
	src = src[n:]
	rawDelay, n, err := ReadVarInt(src)
	if err != nil {
		return 0, 0, 0, ErrMalformedPacket
	}
	src = src[n:]
	rangeCount, n, err := ReadVarInt(src)
	if err != nil || rangeCount > 128 {
		return 0, 0, 0, ErrMalformedPacket
	}
	src = src[n:]
	firstRange, n, err := ReadVarInt(src)
	if err != nil || firstRange > largest {
		return 0, 0, 0, ErrMalformedPacket
	}
	src = src[n:]

	smallest := largest - firstRange
	if dstRanges != nil {
		dstRanges = append(dstRanges, ACKRange{Start: smallest, End: largest})
	}
	for range rangeCount {
		gap, n1, err := ReadVarInt(src)
		if err != nil {
			return 0, 0, 0, ErrMalformedPacket
		}
		src = src[n1:]
		rlen, n2, err := ReadVarInt(src)
		if err != nil {
			return 0, 0, 0, ErrMalformedPacket
		}
		src = src[n2:]
		if smallest < gap+2 {
			return 0, 0, 0, ErrMalformedPacket
		}
		end := smallest - gap - 2
		if rlen > end {
			return 0, 0, 0, ErrMalformedPacket
		}
		smallest = end - rlen
		if dstRanges != nil {
			dstRanges = append(dstRanges, ACKRange{Start: smallest, End: end})
		}
	}
	return largest, rawDelay << 3, origLen - len(src), nil
}

// AppendI2NPSingleFrame appends a compact unfragmented FrameI2NPSingle (0x08).
func AppendI2NPSingleFrame(dst, data []byte) []byte {
	dst = append(dst, FrameI2NPSingle)
	dst = AppendVarInt(dst, uint64(len(data)))
	return append(dst, data...)
}

// AppendI2NPFragFrame appends one fragmented FrameI2NPFrag (0x09) chunk.
func AppendI2NPFragFrame(dst []byte, chunk I2NPChunk) []byte {
	dst = append(dst, FrameI2NPFrag)
	dst = binary.BigEndian.AppendUint32(dst, chunk.MsgID)
	dst = binary.BigEndian.AppendUint16(dst, chunk.TotalLen)
	dst = binary.BigEndian.AppendUint16(dst, chunk.Offset)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(chunk.Data)))
	return append(dst, chunk.Data...)
}

// AppendRouterInfoFrame appends a signed RouterInfo exchange frame (0x0a).
func AppendRouterInfoFrame(dst, routerInfo []byte) []byte {
	dst = append(dst, FrameRouterInfo)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(routerInfo)))
	return append(dst, routerInfo...)
}

// AppendClientAuthFrame appends a Veil v2 client Proof-of-Possession signature
// frame (0x0d) when sig length is within [1, veil.ClientAuthMaxSignatureBytes].
func AppendClientAuthFrame(dst, sig []byte) []byte {
	if len(sig) == 0 || len(sig) > veil.ClientAuthMaxSignatureBytes {
		return dst
	}
	dst = append(dst, FrameClientAuth)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(sig)))
	return append(dst, sig...)
}

// AppendRouterInfoTicketFrame appends a FrameRouterInfoTicket (0x0e) frame
// carrying expectedServerRIHash (32 B) and ticket (154 B).
func AppendRouterInfoTicketFrame(dst []byte, expectedServerRIHash [32]byte, ticket []byte) []byte {
	if len(ticket) != veil.RICacheTicketSize {
		return dst
	}
	dst = append(dst, FrameRouterInfoTicket)
	dst = binary.BigEndian.AppendUint16(dst, uint16(veil.RICacheFramePayloadSize))
	dst = append(dst, expectedServerRIHash[:]...)
	return append(dst, ticket...)
}

// AppendRouterInfoAckFrame appends a 1-byte FrameRouterInfoAck (0x0f) frame.
func AppendRouterInfoAckFrame(dst []byte) []byte {
	return append(dst, FrameRouterInfoAck)
}

// AppendNewRICacheTicketFrame appends a FrameNewRICacheTicket (0x10) frame
// carrying a 154-byte server-issued RICacheTicket.
func AppendNewRICacheTicketFrame(dst, ticket []byte) []byte {
	if len(ticket) != veil.RICacheTicketSize {
		return dst
	}
	dst = append(dst, FrameNewRICacheTicket)
	dst = binary.BigEndian.AppendUint16(dst, uint16(veil.RICacheTicketSize))
	return append(dst, ticket...)
}

// ValidObservedAddr reports whether addr can be encoded in FrameObservedAddr.
func ValidObservedAddr(addr netip.AddrPort) bool {
	if !addr.IsValid() || addr.Port() == 0 {
		return false
	}
	rawIP := addr.Addr()
	if !rawIP.IsValid() || rawIP.Zone() != "" {
		return false
	}
	ip := rawIP.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	return ip.Is4() || ip.Is6()
}

// ObservedAddrFrameLen returns the encoded byte length of FrameObservedAddr for
// addr (9 for IPv4, 21 for IPv6, or 0 if addr is not encodable).
func ObservedAddrFrameLen(addr netip.AddrPort) int {
	if !ValidObservedAddr(addr) {
		return 0
	}
	if addr.Addr().Unmap().Is4() {
		return 1 + 1 + 4 + 2 + 1
	}
	return 1 + 1 + 16 + 2 + 1
}

// AppendObservedAddrFrame appends a FrameObservedAddr (0x0b) frame when addr is valid.
func AppendObservedAddrFrame(dst []byte, addr netip.AddrPort, flags uint8) []byte {
	if !ValidObservedAddr(addr) {
		return dst
	}
	ip := addr.Addr().Unmap()
	dst = append(dst, FrameObservedAddr)
	if ip.Is4() {
		a4 := ip.As4()
		dst = append(dst, 4)
		dst = append(dst, a4[:]...)
	} else {
		a16 := ip.As16()
		dst = append(dst, 6)
		dst = append(dst, a16[:]...)
	}
	dst = binary.BigEndian.AppendUint16(dst, addr.Port())
	return append(dst, flags)
}

// PeerTestFrameLen returns the encoded byte length of FramePeerTest (0x0c) for
// a body of length bodyLen, or 0 if bodyLen exceeds PeerTestMaxBodyLen.
func PeerTestFrameLen(bodyLen int) int {
	if bodyLen < 0 || bodyLen > PeerTestMaxBodyLen {
		return 0
	}
	return 1 + 1 + 2 + bodyLen
}

// AppendPeerTestFrame appends one FramePeerTest (0x0c) frame when subType and
// body length are valid.
func AppendPeerTestFrame(dst []byte, subType uint8, body []byte) []byte {
	if subType < PeerTestMsgRequest || subType > PeerTestMsgProbe || len(body) > PeerTestMaxBodyLen {
		return dst
	}
	dst = append(dst, FramePeerTest, subType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(body)))
	return append(dst, body...)
}

// AppendPathChallengeFrame appends an RFC 9000 Section 19.17 PATH_CHALLENGE frame (0x1a).
func AppendPathChallengeFrame(dst []byte, token [8]byte) []byte {
	dst = append(dst, FramePathChallenge)
	return append(dst, token[:]...)
}

// AppendPathResponseFrame appends an RFC 9000 Section 19.18 PATH_RESPONSE frame (0x1b).
func AppendPathResponseFrame(dst []byte, token [8]byte) []byte {
	dst = append(dst, FramePathResponse)
	return append(dst, token[:]...)
}

// AppendCloseFrame appends a graceful ConnectionClose frame.
func AppendCloseFrame(dst []byte) []byte {
	return append(dst, FrameConnectionClose, 0x00)
}

// AppendDatagramFrame appends an RFC 9221 length-prefixed DATAGRAM frame
// (0x31 || Len(varint) || Data) so trailing FramePadding remains unambiguous.
func AppendDatagramFrame(dst, data []byte) []byte {
	dst = append(dst, FrameDatagramLen)
	dst = AppendVarInt(dst, uint64(len(data)))
	return append(dst, data...)
}

// ParseFrames decodes all frames from a decrypted 1-RTT packet payload, copying
// frame slices so the returned ParsedFrames does not alias payload.
func ParseFrames(payload []byte) (ParsedFrames, error) {
	var parsed ParsedFrames
	if err := ParseFramesInto(payload, &parsed, true); err != nil {
		return parsed, err
	}
	return parsed, nil
}

// ParseFramesInto decodes all 1-RTT frames into out with zero heap allocations
// when copyData is false (frame slices alias payload).
func ParseFramesInto(payload []byte, out *ParsedFrames, copyData bool) error {
	out.Reset()
	for len(payload) > 0 {
		ft := payload[0]
		payload = payload[1:]
		switch ft {
		case FramePadding:
			i := 0
			for i+8 <= len(payload) && binary.LittleEndian.Uint64(payload[i:]) == 0 {
				i += 8
			}
			for i < len(payload) && payload[i] == 0 {
				i++
			}
			payload = payload[i:]
			continue
		case FramePing:
			out.HasPing = true
		case FrameACK:
			ranges, largest, delay, n, err := parseACKInto(payload, out.ACKRanges[:0])
			if err != nil {
				return err
			}
			out.HasACK = true
			out.ACKLargest = largest
			out.ACKDelayMicros = delay
			out.ACKRanges = ranges
			payload = payload[n:]
		case FrameI2NPSingle:
			length, n, err := ReadVarInt(payload)
			if err != nil || length > uint64(len(payload)-n) {
				return ErrMalformedPacket
			}
			data := payload[n : n+int(length)]
			if copyData {
				data = append([]byte(nil), data...)
			}
			out.I2NPOrder = append(out.I2NPOrder, I2NPFrameRef{Index: uint32(len(out.I2NPSingles))})
			out.I2NPSingles = append(out.I2NPSingles, data)
			payload = payload[n+int(length):]
		case FrameI2NPFrag:
			chunk, n, err := parseI2NPFragBody(payload, copyData)
			if err != nil {
				return err
			}
			out.I2NPOrder = append(out.I2NPOrder, I2NPFrameRef{Index: uint32(len(out.I2NPChunks)), Chunk: true})
			out.I2NPChunks = append(out.I2NPChunks, chunk)
			payload = payload[n:]
		case FrameRouterInfo:
			if len(payload) < 2 {
				return ErrMalformedPacket
			}
			riLen := int(binary.BigEndian.Uint16(payload[:2]))
			if riLen == 0 || len(payload) < 2+riLen {
				return ErrMalformedPacket
			}
			ri := payload[2 : 2+riLen]
			if copyData {
				ri = append([]byte(nil), ri...)
			}
			out.RouterInfos = append(out.RouterInfos, ri)
			payload = payload[2+riLen:]
		case FrameObservedAddr:
			if out.HasObservedAddr {
				return ErrMalformedPacket
			}
			addr, flags, n, err := parseObservedAddrBody(payload)
			if err != nil {
				return err
			}
			out.HasObservedAddr = true
			out.ObservedAddr = addr
			out.ObservedAddrFlags = flags
			payload = payload[n:]
		case FramePeerTest:
			if out.HasPeerTest || len(payload) < 3 {
				return ErrMalformedPacket
			}
			subType := payload[0]
			bodyLen := int(binary.BigEndian.Uint16(payload[1:3]))
			if subType < PeerTestMsgRequest || subType > PeerTestMsgProbe || bodyLen > PeerTestMaxBodyLen || len(payload) < 3+bodyLen {
				return ErrMalformedPacket
			}
			body := payload[3 : 3+bodyLen]
			if copyData {
				body = append([]byte(nil), body...)
			}
			out.HasPeerTest = true
			out.PeerTestSubType = subType
			out.PeerTestBody = body
			payload = payload[3+bodyLen:]
		case FrameClientAuth:
			if len(out.ClientAuthSig) > 0 || len(payload) < 2 {
				return ErrMalformedPacket
			}
			sigLen := int(binary.BigEndian.Uint16(payload[:2]))
			if sigLen == 0 || sigLen > veil.ClientAuthMaxSignatureBytes || len(payload) < 2+sigLen {
				return ErrMalformedPacket
			}
			sig := payload[2 : 2+sigLen]
			if copyData {
				sig = append([]byte(nil), sig...)
			}
			out.ClientAuthSig = sig
			payload = payload[2+sigLen:]
		case FrameRouterInfoTicket:
			if out.HasRouterInfoTicket || len(payload) < 2 {
				return ErrMalformedPacket
			}
			tLen := int(binary.BigEndian.Uint16(payload[:2]))
			if tLen != veil.RICacheFramePayloadSize || len(payload) < 2+tLen {
				return ErrMalformedPacket
			}
			data := payload[2 : 2+tLen]
			if copyData {
				data = append([]byte(nil), data...)
			}
			out.HasRouterInfoTicket = true
			out.RouterInfoTicket = data
			payload = payload[2+tLen:]
		case FrameRouterInfoAck:
			if out.HasRouterInfoAck {
				return ErrMalformedPacket
			}
			out.HasRouterInfoAck = true
		case FrameNewRICacheTicket:
			if out.HasNewRICacheTicket || len(payload) < 2 {
				return ErrMalformedPacket
			}
			tLen := int(binary.BigEndian.Uint16(payload[:2]))
			if tLen != veil.RICacheTicketSize || len(payload) < 2+tLen {
				return ErrMalformedPacket
			}
			data := payload[2 : 2+tLen]
			if copyData {
				data = append([]byte(nil), data...)
			}
			out.HasNewRICacheTicket = true
			out.NewRICacheTicket = data
			payload = payload[2+tLen:]
		case FramePathChallenge:
			if out.HasPathChallenge || len(payload) < 8 {
				return ErrMalformedPacket
			}
			out.HasPathChallenge = true
			copy(out.PathChallenge[:], payload[:8])
			payload = payload[8:]
		case FramePathResponse:
			if out.HasPathResponse || len(payload) < 8 {
				return ErrMalformedPacket
			}
			out.HasPathResponse = true
			copy(out.PathResponse[:], payload[:8])
			payload = payload[8:]
		case FrameConnectionClose:
			out.HasClose = true
			return nil
		case FrameDatagramNoLen:
			if len(out.Datagrams) >= maxDatagramsPerPacket || len(payload) < minDatagramPayloadBytes {
				return ErrMalformedPacket
			}
			data := payload
			if copyData {
				data = append([]byte(nil), data...)
			}
			out.Datagrams = append(out.Datagrams, data)
			return nil
		case FrameDatagramLen:
			if len(out.Datagrams) >= maxDatagramsPerPacket {
				return ErrMalformedPacket
			}
			length, n, err := ReadVarInt(payload)
			if err != nil || length < minDatagramPayloadBytes || length > uint64(len(payload)-n) {
				return ErrMalformedPacket
			}
			data := payload[n : n+int(length)]
			if copyData {
				data = append([]byte(nil), data...)
			}
			out.Datagrams = append(out.Datagrams, data)
			payload = payload[n+int(length):]
		default:
			return ErrMalformedPacket
		}
	}
	return nil
}

func parseACKInto(src []byte, dst []ACKRange) (ranges []ACKRange, largest, delayMicros uint64, consumed int, err error) {
	origLen := len(src)
	largest, n, err := ReadVarInt(src)
	if err != nil {
		return nil, 0, 0, 0, ErrMalformedPacket
	}
	src = src[n:]
	rawDelay, n, err := ReadVarInt(src)
	if err != nil {
		return nil, 0, 0, 0, ErrMalformedPacket
	}
	src = src[n:]
	rangeCount, n, err := ReadVarInt(src)
	if err != nil || rangeCount > 128 {
		return nil, 0, 0, 0, ErrMalformedPacket
	}
	src = src[n:]
	firstRange, n, err := ReadVarInt(src)
	if err != nil || firstRange > largest {
		return nil, 0, 0, 0, ErrMalformedPacket
	}
	src = src[n:]

	smallest := largest - firstRange
	ranges = append(dst, ACKRange{Start: smallest, End: largest})
	for range rangeCount {
		gap, n1, err := ReadVarInt(src)
		if err != nil {
			return nil, 0, 0, 0, ErrMalformedPacket
		}
		src = src[n1:]
		rlen, n2, err := ReadVarInt(src)
		if err != nil {
			return nil, 0, 0, 0, ErrMalformedPacket
		}
		src = src[n2:]
		if smallest < gap+2 {
			return nil, 0, 0, 0, ErrMalformedPacket
		}
		end := smallest - gap - 2
		if rlen > end {
			return nil, 0, 0, 0, ErrMalformedPacket
		}
		smallest = end - rlen
		ranges = append(ranges, ACKRange{Start: smallest, End: end})
	}
	return ranges, largest, rawDelay << 3, origLen - len(src), nil
}

func parseI2NPFragBody(src []byte, copyData bool) (I2NPChunk, int, error) {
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
	data := src[10 : 10+chunkLen]
	if copyData {
		data = append([]byte(nil), data...)
	}
	return I2NPChunk{
		MsgID:    msgID,
		TotalLen: totalLen,
		Offset:   offset,
		Data:     data,
	}, 10 + chunkLen, nil
}

func parseObservedAddrBody(src []byte) (netip.AddrPort, uint8, int, error) {
	if len(src) < 1 {
		return netip.AddrPort{}, 0, 0, ErrMalformedPacket
	}
	var ip netip.Addr
	var consumed int
	switch src[0] {
	case 4:
		if len(src) < 1+4+2+1 {
			return netip.AddrPort{}, 0, 0, ErrMalformedPacket
		}
		ip = netip.AddrFrom4([4]byte(src[1:5]))
		consumed = 1 + 4 + 2 + 1
	case 6:
		if len(src) < 1+16+2+1 {
			return netip.AddrPort{}, 0, 0, ErrMalformedPacket
		}
		ip = netip.AddrFrom16([16]byte(src[1:17]))
		if ip.Is4In6() {
			return netip.AddrPort{}, 0, 0, ErrMalformedPacket
		}
		consumed = 1 + 16 + 2 + 1
	default:
		return netip.AddrPort{}, 0, 0, ErrMalformedPacket
	}
	port := binary.BigEndian.Uint16(src[consumed-3 : consumed-1])
	flags := src[consumed-1]
	if port == 0 || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.AddrPort{}, 0, 0, ErrMalformedPacket
	}
	return netip.AddrPortFrom(ip, port), flags, consumed, nil
}
