// Package vtls implements IVNP's non-ratcheting, XTLS's REALITY-inspired
// TLS 1.3 transport over TCP for dedicated IVNP networks (netId != 2).
package vtls

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const (
	tlsRecordHeaderLen  = 5
	maxRecordPlaintext  = 16384
	maxRecordCiphertext = maxRecordPlaintext + 256
	aeadTagLen          = 16
	frameHeaderLen      = 4
	maxFrameChunk       = 15872
	maxAssembledFrame   = 65535
)

const (
	FrameI2NP       uint8 = 0x01
	FrameRouterInfo uint8 = 0x02
	FrameKeepalive  uint8 = 0x03
	FrameClose      uint8 = 0x04

	frameFlagMore uint8 = 0x01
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
	clear(iv)
	c.seq = 0
	return nil
}

// Rotate advances the traffic secret via RFC 8446 Section 7.2 KeyUpdate.
func (c *TrafficCipher) Rotate() error {
	next, err := veil.UpdateTrafficSecret(c.secret)
	if err != nil {
		return err
	}
	return c.installSecret(next)
}

// Wipe zeroes stored key material.
func (c *TrafficCipher) Wipe() {
	if c == nil {
		return
	}
	clear(c.secret[:])
	clear(c.iv[:])
	c.seq = 0
}

func (c *TrafficCipher) nextNonce() [12]byte {
	var nonce [12]byte
	copy(nonce[:], c.iv[:])
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], c.seq)
	for i := range 8 {
		nonce[4+i] ^= seqBuf[i]
	}
	c.seq++
	return nonce
}

// SealRecord appends a complete encrypted TLS 1.3 ApplicationData record to dst.
func (c *TrafficCipher) SealRecord(dst []byte, innerType uint8, plaintext []byte, padLen int) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrClosed
	}
	innerLen := len(plaintext) + 1 + padLen
	if padLen < 0 || innerLen > maxRecordPlaintext {
		return nil, ErrRecord
	}
	cipherLen := innerLen + aeadTagLen
	start := len(dst)
	dst = append(dst, veil.TLSRecordApplicationData, 0x03, 0x03, byte(cipherLen>>8), byte(cipherLen))
	var header [tlsRecordHeaderLen]byte
	copy(header[:], dst[start:start+tlsRecordHeaderLen])

	inner := make([]byte, innerLen)
	copy(inner, plaintext)
	inner[len(plaintext)] = innerType
	nonce := c.nextNonce()
	dst = c.aead.Seal(dst, nonce[:], inner, header[:])
	return dst, nil
}

// OpenRecord decrypts a TLS 1.3 ApplicationData record and strips inner zero padding.
func (c *TrafficCipher) OpenRecord(header [tlsRecordHeaderLen]byte, ciphertext []byte) (innerType uint8, plaintext []byte, err error) {
	if c == nil || c.aead == nil {
		return 0, nil, ErrClosed
	}
	if header[0] != veil.TLSRecordApplicationData || len(ciphertext) < aeadTagLen+1 || len(ciphertext) > maxRecordCiphertext {
		return 0, nil, ErrRecord
	}
	nonce := c.nextNonce()
	opened, err := c.aead.Open(ciphertext[:0], nonce[:], ciphertext, header[:])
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
	return opened[end], opened[:end], nil
}

func writePlainRecord(w io.Writer, recType uint8, legacyVer uint16, payload []byte) error {
	if len(payload) > maxRecordCiphertext {
		return ErrRecord
	}
	var header [tlsRecordHeaderLen]byte
	header[0] = recType
	binary.BigEndian.PutUint16(header[1:3], legacyVer)
	binary.BigEndian.PutUint16(header[3:5], uint16(len(payload)))
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, payload)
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
