// Package vtls implements IVNP's non-ratcheting, XTLS's REALITY-inspired
// TLS 1.3 transport over TCP for dedicated IVNP networks (netId != 2).
package vtls

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const (
	tlsRecordHeaderLen          = 5
	maxRecordPlaintext          = 16384
	maxAppRecordPayload         = maxRecordPlaintext - 1 // 16383 bytes plaintext + 1 byte inner content type
	maxRecordCiphertext         = maxRecordPlaintext + 256
	aeadTagLen                  = 16
	frameHeaderLen              = 3 // Type(1B) || Len(2B, BE)
	maxAssembledFrame           = 65535
	maxHandshakeRouterInfoBytes = 4096
)

const (
	FrameI2NP             uint8 = 0x01
	FrameRouterInfo       uint8 = 0x02
	FrameKeepalive        uint8 = 0x03
	FrameClose            uint8 = 0x04
	FrameClientAuth       uint8 = 0x05
	FrameRouterInfoTicket uint8 = 0x06
	FrameRouterInfoAck    uint8 = 0x07
	FrameNewRICacheTicket uint8 = 0x08
)

var (
	ErrFallbackSplice = errors.New("vtls: unauthenticated probe spliced to fallback")
	ErrRecord         = errors.New("vtls: invalid TLS 1.3 record")
	ErrFrame          = errors.New("vtls: invalid inner frame")
	ErrClosed         = errors.New("vtls: session closed")
	ErrHandshake      = errors.New("vtls: handshake failed")
)

// TrafficCipher implements RFC 8446 Section 5.2 single-direction TLS 1.3 AEAD
// record protection with non-ratcheting KeyUpdate support.
type TrafficCipher struct {
	suite  uint16
	secret [32]byte
	aead   cipher.AEAD
	iv     [12]byte
	nonce  [12]byte
	seq    uint64
}

func newTrafficCipher(suite uint16, secret [32]byte) (*TrafficCipher, error) {
	c := &TrafficCipher{suite: suite, secret: secret}
	if err := c.installSecret(secret); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *TrafficCipher) installSecret(secret [32]byte) error {
	keyLen := chacha20poly1305.KeySize
	if c.suite == veil.CipherSuiteAES128GCM {
		keyLen = 16
	}
	key, iv, err := veil.DeriveTrafficKeyIV(secret, keyLen, 12)
	if err != nil {
		return err
	}
	defer clear(key)
	defer clear(iv)
	var aead cipher.AEAD
	if c.suite == veil.CipherSuiteAES128GCM {
		block, blockErr := aes.NewCipher(key)
		if blockErr != nil {
			return blockErr
		}
		aead, err = cipher.NewGCM(block)
	} else {
		aead, err = chacha20poly1305.New(key)
	}
	if err != nil {
		return err
	}
	c.secret = secret
	c.aead = aead
	copy(c.iv[:], iv)
	c.seq = 0
	return nil
}

// Rotate advances the traffic secret via RFC 8446 Section 7.2 KeyUpdate.
func (c *TrafficCipher) Rotate() error {
	if c == nil || c.aead == nil {
		return ErrClosed
	}
	next, err := veil.UpdateTrafficSecret(c.secret)
	if err != nil {
		return err
	}
	defer clear(next[:])
	return c.installSecret(next)
}

// Wipe zeroes stored key material.
func (c *TrafficCipher) Wipe() {
	if c == nil {
		return
	}
	clear(c.secret[:])
	clear(c.iv[:])
	clear(c.nonce[:])
	c.aead = nil
	c.seq = 0
}

func (c *TrafficCipher) fillNextNonce() ([]byte, error) {
	if c.seq == math.MaxUint64 {
		return nil, ErrRecord
	}
	copy(c.nonce[:], c.iv[:])
	seq := c.seq
	c.seq++
	c.nonce[4] ^= byte(seq >> 56)
	c.nonce[5] ^= byte(seq >> 48)
	c.nonce[6] ^= byte(seq >> 40)
	c.nonce[7] ^= byte(seq >> 32)
	c.nonce[8] ^= byte(seq >> 24)
	c.nonce[9] ^= byte(seq >> 16)
	c.nonce[10] ^= byte(seq >> 8)
	c.nonce[11] ^= byte(seq)
	return c.nonce[:], nil
}

// SealRecord appends a complete encrypted TLS 1.3 ApplicationData record to dst
// using in-place AEAD encryption with zero heap allocations when dst has capacity.
func (c *TrafficCipher) SealRecord(dst []byte, innerType uint8, plaintext []byte, padLen int) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrClosed
	}
	if c.seq == math.MaxUint64 || innerType == 0 {
		return nil, ErrRecord
	}
	if padLen < 0 || padLen > maxRecordPlaintext-1 || len(plaintext) > maxRecordPlaintext-1-padLen {
		return nil, ErrRecord
	}
	innerLen := len(plaintext) + 1 + padLen
	cipherLen := innerLen + aeadTagLen
	need := tlsRecordHeaderLen + cipherLen
	start := len(dst)
	if cap(dst)-start < need {
		grown := make([]byte, start+need)
		copy(grown, dst)
		dst = grown
	} else {
		dst = dst[:start+need]
	}
	hdr := dst[start : start+tlsRecordHeaderLen]
	hdr[0] = veil.TLSRecordApplicationData
	hdr[1] = 0x03
	hdr[2] = 0x03
	hdr[3] = byte(cipherLen >> 8)
	hdr[4] = byte(cipherLen)

	body := dst[start+tlsRecordHeaderLen : start+tlsRecordHeaderLen+innerLen]
	copy(body, plaintext)
	body[len(plaintext)] = innerType
	if padLen > 0 {
		clear(body[len(plaintext)+1:])
	}
	nonce, err := c.fillNextNonce()
	if err != nil {
		return nil, err
	}
	c.aead.Seal(body[:0], nonce, body, hdr)
	return dst, nil
}

// SealRecordInPlace seals plaintext already placed at buf[tlsRecordHeaderLen : tlsRecordHeaderLen+plainLen]
// directly in place, writing the 5-byte TLS 1.3 record header at buf[0:5] and the
// 1-byte inner content type + 16-byte AEAD tag immediately following the plaintext.
func (c *TrafficCipher) SealRecordInPlace(buf []byte, plainLen int, innerType uint8) ([]byte, error) {
	return c.SealRecordInPlaceWithPadding(buf, plainLen, 0, innerType)
}

// SealRecordInPlaceWithPadding seals plaintext placed at
// buf[tlsRecordHeaderLen : tlsRecordHeaderLen+plainLen] in place with padLen
// bytes of RFC 8446 trailing zero padding after innerType. Padding bytes are
// explicitly cleared before encryption so dirty pooled slab memory never
// corrupts innerType.
func (c *TrafficCipher) SealRecordInPlaceWithPadding(buf []byte, plainLen, padLen int, innerType uint8) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrClosed
	}
	if c.seq == math.MaxUint64 || innerType == 0 {
		return nil, ErrRecord
	}
	if plainLen < 0 || padLen < 0 || padLen > maxRecordPlaintext-1 || plainLen > maxRecordPlaintext-1-padLen {
		return nil, ErrRecord
	}
	innerLen := plainLen + 1 + padLen
	cipherLen := innerLen + aeadTagLen
	total := tlsRecordHeaderLen + cipherLen
	if cap(buf) < total {
		return nil, ErrRecord
	}
	rec := buf[:total]
	hdr := rec[:tlsRecordHeaderLen]
	hdr[0] = veil.TLSRecordApplicationData
	hdr[1] = 0x03
	hdr[2] = 0x03
	hdr[3] = byte(cipherLen >> 8)
	hdr[4] = byte(cipherLen)

	body := rec[tlsRecordHeaderLen : tlsRecordHeaderLen+innerLen]
	body[plainLen] = innerType
	if padLen > 0 {
		clear(body[plainLen+1:])
	}
	nonce, err := c.fillNextNonce()
	if err != nil {
		return nil, err
	}
	c.aead.Seal(body[:0], nonce, body, hdr)
	return rec, nil
}

// OpenRecord decrypts a TLS 1.3 ApplicationData record and strips inner zero padding.
func (c *TrafficCipher) OpenRecord(header [tlsRecordHeaderLen]byte, ciphertext []byte) (innerType uint8, plaintext []byte, err error) {
	if c == nil || c.aead == nil {
		return 0, nil, ErrClosed
	}
	if header[0] != veil.TLSRecordApplicationData || len(ciphertext) < aeadTagLen+1 || len(ciphertext) > maxRecordCiphertext {
		return 0, nil, ErrRecord
	}
	if c.seq == math.MaxUint64 {
		return 0, nil, ErrRecord
	}
	copy(c.nonce[:], c.iv[:])
	seq := c.seq
	c.nonce[4] ^= byte(seq >> 56)
	c.nonce[5] ^= byte(seq >> 48)
	c.nonce[6] ^= byte(seq >> 40)
	c.nonce[7] ^= byte(seq >> 32)
	c.nonce[8] ^= byte(seq >> 24)
	c.nonce[9] ^= byte(seq >> 16)
	c.nonce[10] ^= byte(seq >> 8)
	c.nonce[11] ^= byte(seq)
	opened, err := c.aead.Open(ciphertext[:0], c.nonce[:], ciphertext, header[:])
	if err != nil {
		return 0, nil, ErrRecord
	}
	end := len(opened) - 1
	for end >= 0 && opened[end] == 0 {
		end--
	}
	if end < 0 {
		return 0, nil, ErrRecord
	}
	c.seq++
	return opened[end], opened[:end], nil
}

func writePlainRecord(w io.Writer, recType uint8, legacyVer uint16, payload []byte) error {
	if len(payload) > maxRecordCiphertext {
		return ErrRecord
	}
	rec := make([]byte, tlsRecordHeaderLen+len(payload))
	rec[0] = recType
	binary.BigEndian.PutUint16(rec[1:3], legacyVer)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[tlsRecordHeaderLen:], payload)
	return writeAll(w, rec)
}

func readTLSRecord(r io.Reader, scratch []byte) (header [tlsRecordHeaderLen]byte, payload []byte, err error) {
	if _, err = io.ReadFull(r, header[:]); err != nil {
		return header, nil, err
	}
	length := int(binary.BigEndian.Uint16(header[3:5]))
	if length == 0 || length > maxRecordCiphertext {
		return header, nil, ErrRecord
	}
	if cap(scratch) < length {
		scratch = make([]byte, length)
	}
	payload = scratch[:length]
	if _, err = io.ReadFull(r, payload); err != nil {
		return header, nil, err
	}
	return header, payload, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
