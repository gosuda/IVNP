// Package ssu2 implements strict SSU2 header protection and data-packet AEAD.
package ssu2

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
	"sync"

	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/internal/wire"
)

const (
	Version          = 2
	NetworkID        = 2
	ShortHeaderLen   = 16
	LongHeaderLen    = 32
	MinPacketLen     = 40
	MaxIPv4PacketLen = 1472
	MaxIPv6PacketLen = 1452
	PacketTagLen     = cryptography.ChaChaTagSize
)

var (
	ErrPacketLength     = errors.New("ssu2: invalid packet length")
	ErrPacketType       = errors.New("ssu2: invalid packet type")
	ErrNetwork          = errors.New("ssu2: unsupported network or version")
	ErrHeaderProtection = errors.New("ssu2: header protection input is too short")
)

// PacketType is the SSU2 packet type encoded in header byte 12.
type PacketType uint8

const (
	SessionRequest   PacketType = 0
	SessionCreated   PacketType = 1
	SessionConfirmed PacketType = 2
	Data             PacketType = 6
	PeerTest         PacketType = 7
	Retry            PacketType = 9
	TokenRequest     PacketType = 10
	HolePunch        PacketType = 11
)

// LongHeader is used before a session exists and for out-of-session services.
type LongHeader struct {
	DestinationID uint64
	PacketNumber  uint32
	Type          PacketType
	Version       uint8
	NetworkID     uint8
	Flags         uint8
	SourceID      uint64
	Token         uint64
}

func ParseLongHeader(src []byte, expectedNetwork uint8) (LongHeader, error) {
	if len(src) < LongHeaderLen {
		return LongHeader{}, wire.ErrShortBuffer
	}
	header := LongHeader{
		DestinationID: binary.BigEndian.Uint64(src[:8]),
		PacketNumber:  binary.BigEndian.Uint32(src[8:12]),
		Type:          PacketType(src[12]),
		Version:       src[13],
		NetworkID:     src[14],
		Flags:         src[15],
		SourceID:      binary.BigEndian.Uint64(src[16:24]),
		Token:         binary.BigEndian.Uint64(src[24:32]),
	}
	if header.Version != Version || header.NetworkID != expectedNetwork || header.Flags != 0 {
		return LongHeader{}, ErrNetwork
	}
	switch header.Type {
	case SessionRequest, SessionCreated, PeerTest, Retry, TokenRequest, HolePunch:
		return header, nil
	default:
		return LongHeader{}, ErrPacketType
	}
}

func (h LongHeader) MarshalTo(dst []byte) error {
	if len(dst) < LongHeaderLen {
		return wire.ErrShortBuffer
	}
	if h.Version != Version || h.Flags != 0 {
		return ErrNetwork
	}
	binary.BigEndian.PutUint64(dst[:8], h.DestinationID)
	binary.BigEndian.PutUint32(dst[8:12], h.PacketNumber)
	dst[12], dst[13], dst[14], dst[15] = byte(h.Type), h.Version, h.NetworkID, h.Flags
	binary.BigEndian.PutUint64(dst[16:24], h.SourceID)
	binary.BigEndian.PutUint64(dst[24:32], h.Token)
	return nil
}

// ShortHeader is used by SessionConfirmed and data-phase packets.
type ShortHeader struct {
	DestinationID uint64
	PacketNumber  uint32
	Type          PacketType
	Fragment      uint8  // SessionConfirmed only
	Flags         uint16 // SessionConfirmed or Data flags
}

func ParseShortHeader(src []byte) (ShortHeader, error) {
	if len(src) < ShortHeaderLen {
		return ShortHeader{}, wire.ErrShortBuffer
	}
	header := ShortHeader{DestinationID: binary.BigEndian.Uint64(src[:8]), PacketNumber: binary.BigEndian.Uint32(src[8:12]), Type: PacketType(src[12]), Fragment: src[13], Flags: binary.BigEndian.Uint16(src[14:16])}
	switch header.Type {
	case SessionConfirmed:
		index := header.Fragment >> 4
		total := header.Fragment & 0x0f
		if header.PacketNumber != 0 || index == 15 || total == 0 || index >= total || header.Flags != 0 {
			return ShortHeader{}, ErrPacketType
		}
	case Data:
		if header.Fragment&0xfe != 0 || header.Flags != 0 {
			return ShortHeader{}, ErrPacketType
		}
	default:
		return ShortHeader{}, ErrPacketType
	}
	return header, nil
}

func (h ShortHeader) MarshalTo(dst []byte) error {
	if len(dst) < ShortHeaderLen {
		return wire.ErrShortBuffer
	}
	binary.BigEndian.PutUint64(dst[:8], h.DestinationID)
	binary.BigEndian.PutUint32(dst[8:12], h.PacketNumber)
	dst[12], dst[13] = byte(h.Type), h.Fragment
	binary.BigEndian.PutUint16(dst[14:16], h.Flags)
	return nil
}

// ProtectHeader XORs SSU2 header-protection masks in place. For Session
// Request/Created set extra to 48 (long-header tail plus ephemeral key); for
// other long headers set it to 16; data and SessionConfirmed use zero.
func ProtectHeader(packet, headerKey1, headerKey2 []byte, extra int) error {
	if len(headerKey1) != cryptography.ChaChaKeySize || len(headerKey2) != cryptography.ChaChaKeySize || len(packet) < MinPacketLen || len(packet) > MaxIPv4PacketLen {
		return ErrHeaderProtection
	}
	if extra != 0 && (extra != 16 && extra != 48) {
		return ErrHeaderProtection
	}
	if len(packet) < ShortHeaderLen+extra+24 {
		return ErrHeaderProtection
	}
	if err := xorHeaderMask(packet[:8], headerKey1, packet[len(packet)-24:len(packet)-12]); err != nil {
		return err
	}
	if err := xorHeaderMask(packet[8:16], headerKey2, packet[len(packet)-12:]); err != nil {
		return err
	}
	if extra != 0 {
		var zeroNonce [cryptography.ChaChaNonceSize]byte
		xorHeaderBlock(packet[16:16+extra], headerKey2, zeroNonce[:])
	}
	return nil
}

func xorHeaderMask(dst, key, nonce []byte) error {
	if len(key) != cryptography.ChaChaKeySize || len(nonce) != cryptography.ChaChaNonceSize || len(dst) < 8 {
		return ErrHeaderProtection
	}
	xorHeaderBlock(dst[:8], key, nonce)
	return nil
}

// xorHeaderBlock XORs len(dst) (<= 64) bytes of RFC 8439 ChaCha20 keystream at
// counter=1 into dst using stack state only, avoiding per-packet heap ciphers.
func xorHeaderBlock(dst, key, nonce []byte) {
	if len(dst) > 64 {
		panic("ssu2: header protection slice exceeds one ChaCha20 block")
	}
	const (
		c0 = 0x61707865
		c1 = 0x3320646e
		c2 = 0x79622d32
		c3 = 0x6b206574
	)
	k0 := binary.LittleEndian.Uint32(key[0:4])
	k1 := binary.LittleEndian.Uint32(key[4:8])
	k2 := binary.LittleEndian.Uint32(key[8:12])
	k3 := binary.LittleEndian.Uint32(key[12:16])
	k4 := binary.LittleEndian.Uint32(key[16:20])
	k5 := binary.LittleEndian.Uint32(key[20:24])
	k6 := binary.LittleEndian.Uint32(key[24:28])
	k7 := binary.LittleEndian.Uint32(key[28:32])
	n0 := binary.LittleEndian.Uint32(nonce[0:4])
	n1 := binary.LittleEndian.Uint32(nonce[4:8])
	n2 := binary.LittleEndian.Uint32(nonce[8:12])

	x0, x1, x2, x3 := uint32(c0), uint32(c1), uint32(c2), uint32(c3)
	x4, x5, x6, x7 := k0, k1, k2, k3
	x8, x9, x10, x11 := k4, k5, k6, k7
	x12, x13, x14, x15 := uint32(1), n0, n1, n2

	for range 10 {
		// Column rounds.
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 16)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 12)
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 8)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 7)

		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 16)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 12)
		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 8)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 7)

		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 16)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 12)
		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 8)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 7)

		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 16)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 12)
		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 8)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 7)

		// Diagonal rounds.
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 16)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 12)
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 8)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 7)

		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 16)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 12)
		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 8)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 7)

		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 16)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 12)
		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 8)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 7)

		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 16)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 12)
		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 8)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 7)
	}

	if len(dst) == 8 {
		v0 := binary.LittleEndian.Uint32(dst[0:4]) ^ (x0 + c0)
		v1 := binary.LittleEndian.Uint32(dst[4:8]) ^ (x1 + c1)
		binary.LittleEndian.PutUint32(dst[0:4], v0)
		binary.LittleEndian.PutUint32(dst[4:8], v1)
		return
	}

	var block [64]byte
	binary.LittleEndian.PutUint32(block[0:4], x0+c0)
	binary.LittleEndian.PutUint32(block[4:8], x1+c1)
	binary.LittleEndian.PutUint32(block[8:12], x2+c2)
	binary.LittleEndian.PutUint32(block[12:16], x3+c3)
	binary.LittleEndian.PutUint32(block[16:20], x4+k0)
	binary.LittleEndian.PutUint32(block[20:24], x5+k1)
	binary.LittleEndian.PutUint32(block[24:28], x6+k2)
	binary.LittleEndian.PutUint32(block[28:32], x7+k3)
	binary.LittleEndian.PutUint32(block[32:36], x8+k4)
	binary.LittleEndian.PutUint32(block[36:40], x9+k5)
	binary.LittleEndian.PutUint32(block[40:44], x10+k6)
	binary.LittleEndian.PutUint32(block[44:48], x11+k7)
	binary.LittleEndian.PutUint32(block[48:52], x12+1)
	binary.LittleEndian.PutUint32(block[52:56], x13+n0)
	binary.LittleEndian.PutUint32(block[56:60], x14+n1)
	binary.LittleEndian.PutUint32(block[60:64], x15+n2)
	for i := range dst {
		dst[i] ^= block[i]
	}
	clear(block[:])
}

// DataCipher owns one SSU2 data-direction AEAD and its two header keys. Its
// methods serialize callers so the reusable nonce and AAD buffers never escape
// to the generic AEAD interface.
type DataCipher struct {
	// +checklocks:mu
	aead *cryptography.ChaCha20Poly1305
	// +checklocks:mu
	headerKey1 [cryptography.ChaChaKeySize]byte
	// +checklocks:mu
	headerKey2 [cryptography.ChaChaKeySize]byte
	mu         sync.Mutex
	// +checklocks:mu
	nonce [cryptography.ChaChaNonceSize]byte
	// +checklocks:mu
	aad [ShortHeaderLen]byte
	// +checklocks:mu
	released bool
}

var _ cryptography.Sensitive = (*DataCipher)(nil)

func NewDataCipher(dataKey, headerKey1, headerKey2 []byte) (*DataCipher, error) {
	aead, err := cryptography.NewChaCha20Poly1305(dataKey)
	if err != nil {
		return nil, err
	}
	if len(headerKey1) != cryptography.ChaChaKeySize || len(headerKey2) != cryptography.ChaChaKeySize {
		aead.ReleaseSensitive()
		return nil, cryptography.ErrKeyLength
	}
	var key1, key2 [cryptography.ChaChaKeySize]byte
	copy(key1[:], headerKey1)
	copy(key2[:], headerKey2)
	return &DataCipher{aead: aead, headerKey1: key1, headerKey2: key2}, nil
}

// ReleaseSensitive serializes with data operations then clears all retained
// IVNP-owned data and header key material.
func (c *DataCipher) ReleaseSensitive() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return
	}
	if c.aead != nil {
		c.aead.ReleaseSensitive()
		c.aead = nil
	}
	clear(c.headerKey1[:])
	clear(c.headerKey2[:])
	clear(c.nonce[:])
	clear(c.aad[:])
	c.released = true
}

// SealDataTo writes an authenticated, header-protected SSU2 data packet. The
// caller supplies the packet number; retransmissions must use a new number.
func (c *DataCipher) SealDataTo(dst []byte, header ShortHeader, plaintext []byte) ([]byte, error) {
	if c == nil {
		return nil, cryptography.ErrSensitiveReleased
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sealDataToLocked(dst, header, plaintext)
}

// SealDataToUnlocked writes an authenticated, header-protected SSU2 data packet
// without acquiring c.mu. Callers must guarantee exclusive access to c (for
// example by holding an enclosing directional session mutex) and must not
// invoke ReleaseSensitive concurrently.
//
// +checklocksignore
func (c *DataCipher) SealDataToUnlocked(dst []byte, header ShortHeader, plaintext []byte) ([]byte, error) {
	if c == nil {
		return nil, cryptography.ErrSensitiveReleased
	}
	return c.sealDataToLocked(dst, header, plaintext)
}

// +checklocks:c.mu
func (c *DataCipher) sealDataToLocked(dst []byte, header ShortHeader, plaintext []byte) ([]byte, error) {
	if c.released {
		return nil, cryptography.ErrSensitiveReleased
	}
	if header.Type != Data || header.Fragment&0xfe != 0 || header.Flags != 0 || len(plaintext) < 8 {
		return nil, ErrPacketLength
	}
	total := ShortHeaderLen + len(plaintext) + PacketTagLen
	if total > MaxIPv4PacketLen {
		return nil, ErrPacketLength
	}
	if len(dst) < total {
		return nil, wire.ErrShortBuffer
	}
	if err := header.MarshalTo(dst[:ShortHeaderLen]); err != nil {
		return nil, err
	}
	clear(c.nonce[:])
	binary.LittleEndian.PutUint64(c.nonce[4:], uint64(header.PacketNumber))
	if _, err := c.aead.SealTo(dst[ShortHeaderLen:total], c.nonce[:], plaintext, dst[:ShortHeaderLen]); err != nil {
		return nil, err
	}
	if err := ProtectHeader(dst[:total], c.headerKey1[:], c.headerKey2[:], 0); err != nil {
		return nil, err
	}
	return dst[:total], nil
}

// OpenDataTo removes header protection, validates the short header, and
// authenticates the encrypted data packet into dst without mutating packet's
// header bytes.
func (c *DataCipher) OpenDataTo(dst, packet []byte) (ShortHeader, []byte, error) {
	if c == nil {
		return ShortHeader{}, nil, cryptography.ErrSensitiveReleased
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.openDataToLocked(dst, packet)
}

// OpenDataToUnlocked removes header protection, validates the short header, and
// authenticates the encrypted data packet into dst without acquiring c.mu.
// Callers must guarantee exclusive access to c and must not invoke
// ReleaseSensitive concurrently.
//
// +checklocksignore
func (c *DataCipher) OpenDataToUnlocked(dst, packet []byte) (ShortHeader, []byte, error) {
	if c == nil {
		return ShortHeader{}, nil, cryptography.ErrSensitiveReleased
	}
	return c.openDataToLocked(dst, packet)
}

// OpenDataToWithDestinationUnlocked authenticates and opens an SSU2 data packet
// without acquiring c.mu, reusing a destinationID already unmasked under
// headerKey1 so only headerKey2 requires a ChaCha20 mask block. packet's header
// bytes are never mutated. Callers must guarantee exclusive access to c.
//
// +checklocksignore
func (c *DataCipher) OpenDataToWithDestinationUnlocked(dst, packet []byte, destinationID uint64) (ShortHeader, []byte, error) {
	if c == nil {
		return ShortHeader{}, nil, cryptography.ErrSensitiveReleased
	}
	return c.openDataWithDestLocked(dst, packet, destinationID)
}

// +checklocks:c.mu
func (c *DataCipher) openDataToLocked(dst, packet []byte) (ShortHeader, []byte, error) {
	if c.released {
		return ShortHeader{}, nil, cryptography.ErrSensitiveReleased
	}
	if len(packet) < MinPacketLen || len(packet) > MaxIPv4PacketLen {
		return ShortHeader{}, nil, ErrPacketLength
	}
	copy(c.aad[:], packet[:ShortHeaderLen])
	xorHeaderBlock(c.aad[:8], c.headerKey1[:], packet[len(packet)-24:len(packet)-12])
	xorHeaderBlock(c.aad[8:16], c.headerKey2[:], packet[len(packet)-12:])
	return c.openDataAADLocked(dst, packet)
}

// +checklocks:c.mu
func (c *DataCipher) openDataWithDestLocked(dst, packet []byte, destinationID uint64) (ShortHeader, []byte, error) {
	if c.released {
		return ShortHeader{}, nil, cryptography.ErrSensitiveReleased
	}
	if len(packet) < MinPacketLen || len(packet) > MaxIPv4PacketLen {
		return ShortHeader{}, nil, ErrPacketLength
	}
	binary.BigEndian.PutUint64(c.aad[:8], destinationID)
	copy(c.aad[8:16], packet[8:16])
	xorHeaderBlock(c.aad[8:16], c.headerKey2[:], packet[len(packet)-12:])
	return c.openDataAADLocked(dst, packet)
}

// +checklocks:c.mu
func (c *DataCipher) openDataAADLocked(dst, packet []byte) (ShortHeader, []byte, error) {
	header, err := ParseShortHeader(c.aad[:])
	if err != nil {
		return ShortHeader{}, nil, err
	}
	if header.Type != Data {
		return ShortHeader{}, nil, ErrPacketType
	}
	clear(c.nonce[:])
	binary.LittleEndian.PutUint64(c.nonce[4:], uint64(header.PacketNumber))
	plain, err := c.aead.OpenTo(dst, c.nonce[:], packet[ShortHeaderLen:], c.aad[:])
	if err != nil {
		return ShortHeader{}, nil, err
	}
	return header, plain, nil
}

// SameConnectionID verifies the protocol's required distinct endpoint IDs.
func SameConnectionID(left, right uint64) bool {
	return subtle.ConstantTimeEq(int32(left>>32), int32(right>>32)) == 1 && subtle.ConstantTimeEq(int32(left), int32(right)) == 1
}
