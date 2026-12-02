// Package vquic implements IVNP's non-ratcheting, XTLS's REALITY-inspired
// QUIC v1 (RFC 9000 / RFC 9001) transport over UDP for dedicated IVNP networks
// (netId != 2) without external QUIC library dependencies.
package vquic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"

	"golang.org/x/crypto/chacha20poly1305"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const (
	QUICVersion1       = uint32(0x00000001)
	ConnIDLen          = 8
	MinInitialBytes    = 1200
	ChromeInitialBytes = 1250
	AEADTagLen         = 16
	HeaderSampleBytes  = 16
)

const (
	PacketTypeInitial   uint8 = 0
	PacketTypeHandshake uint8 = 2
)

var (
	// RFC 9001 Section 5.2 QUIC v1 initial salt.
	initialSaltV1 = [20]byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}

	ErrMalformedPacket = errors.New("vquic: malformed QUIC packet")
	ErrDecryptFailed   = errors.New("vquic: packet authentication failed")
	ErrFallbackProbe   = errors.New("vquic: unauthenticated probe forwarded to fallback")
	ErrHandshake       = errors.New("vquic: handshake failed")
	ErrClosed          = errors.New("vquic: session closed")
)

type hpKind uint8

const (
	hpAESECB hpKind = iota + 1
	hpChaCha20
)

// PacketCipher protects one QUIC packet number space (Initial, Handshake, or 1-RTT)
// using RFC 9001 AEAD packet protection and RFC 9001 Section 5.4 header protection.
// A PacketCipher instance is not safe for concurrent use without external locking.
type PacketCipher struct {
	kind     hpKind
	secret   [32]byte
	aead     cipher.AEAD
	iv       [12]byte
	nonce    [12]byte
	hpBlock  cipher.Block
	hpKey    [32]byte
	hpIn     [16]byte
	hpOut    [16]byte
	keyPhase bool
}

// DeriveInitialCiphers derives the RFC 9001 Section 5.2 client and server Initial
// AES-128-GCM + AES-ECB Header Protection ciphers from dcid.
func DeriveInitialCiphers(dcid []byte) (clientCipher, serverCipher *PacketCipher, err error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, initialSaltV1[:])
	if err != nil {
		return nil, nil, err
	}
	defer clear(initialSecret)

	clientSecret, err := veil.HKDFExpandLabel(initialSecret, "client in", nil, 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(clientSecret)
	serverSecret, err := veil.HKDFExpandLabel(initialSecret, "server in", nil, 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(serverSecret)

	var cSec, sSec [32]byte
	defer clear(cSec[:])
	defer clear(sSec[:])
	copy(cSec[:], clientSecret)
	copy(sSec[:], serverSecret)
	clientCipher, err = NewAESPacketCipher(cSec, false)
	if err != nil {
		return nil, nil, err
	}
	serverCipher, err = NewAESPacketCipher(sSec, false)
	if err != nil {
		clientCipher.Wipe()
		return nil, nil, err
	}
	return clientCipher, serverCipher, nil
}

// NewPacketCipher creates a Handshake or 1-RTT PacketCipher matching suite
// (TLS_AES_128_GCM_SHA256 or TLS_CHACHA20_POLY1305_SHA256).
func NewPacketCipher(suite uint16, secret [32]byte, keyPhase bool) (*PacketCipher, error) {
	if suite == veil.CipherSuiteAES128GCM {
		return NewAESPacketCipher(secret, keyPhase)
	}
	return NewChaChaPacketCipher(secret, keyPhase)
}

// NewAESPacketCipher creates an RFC 9001 AES-128-GCM + AES-128-ECB HP cipher
// for Initial, Handshake, or 1-RTT packet protection.
func NewAESPacketCipher(secret [32]byte, keyPhase bool) (*PacketCipher, error) {
	c := &PacketCipher{kind: hpAESECB, keyPhase: keyPhase}
	hp, err := veil.HKDFExpandLabel(secret[:], "quic hp", nil, 16)
	if err != nil {
		return nil, err
	}
	copy(c.hpKey[:16], hp)
	clear(hp)
	hpBlock, err := aes.NewCipher(c.hpKey[:16])
	if err != nil {
		clear(c.hpKey[:])
		return nil, err
	}
	c.hpBlock = hpBlock
	if err = c.installAESPacketKey(secret); err != nil {
		clear(c.hpKey[:])
		return nil, err
	}
	return c, nil
}

func (c *PacketCipher) installAESPacketKey(secret [32]byte) error {
	key, err := veil.HKDFExpandLabel(secret[:], "quic key", nil, 16)
	if err != nil {
		return err
	}
	defer clear(key)
	iv, err := veil.HKDFExpandLabel(secret[:], "quic iv", nil, 12)
	if err != nil {
		return err
	}
	defer clear(iv)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	c.secret = secret
	c.aead = aead
	copy(c.iv[:], iv)
	return nil
}

// NewChaChaPacketCipher creates an RFC 9001 ChaCha20-Poly1305 + ChaCha20 HP cipher
// for Handshake or 1-RTT packet protection.
func NewChaChaPacketCipher(secret [32]byte, keyPhase bool) (*PacketCipher, error) {
	c := &PacketCipher{kind: hpChaCha20, keyPhase: keyPhase}
	hp, err := veil.HKDFExpandLabel(secret[:], "quic hp", nil, 32)
	if err != nil {
		return nil, err
	}
	copy(c.hpKey[:], hp)
	clear(hp)
	if err = c.installChaChaPacketKey(secret); err != nil {
		clear(c.hpKey[:])
		return nil, err
	}
	return c, nil
}

func (c *PacketCipher) installChaChaPacketKey(secret [32]byte) error {
	key, err := veil.HKDFExpandLabel(secret[:], "quic key", nil, chacha20poly1305.KeySize)
	if err != nil {
		return err
	}
	defer clear(key)
	iv, err := veil.HKDFExpandLabel(secret[:], "quic iv", nil, 12)
	if err != nil {
		return err
	}
	defer clear(iv)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return err
	}
	c.secret = secret
	c.aead = aead
	copy(c.iv[:], iv)
	return nil
}

// NextKeyPhase derives the next RFC 9001 Section 6.1 1-RTT cipher with flipped
// Key Phase bit while keeping the fixed header protection key unchanged.
func (c *PacketCipher) NextKeyPhase() (*PacketCipher, error) {
	if c == nil || c.aead == nil {
		return nil, ErrDecryptFailed
	}
	if c.kind != hpChaCha20 && c.kind != hpAESECB {
		return nil, ErrDecryptFailed
	}
	nextBytes, err := veil.HKDFExpandLabel(c.secret[:], "quic ku", nil, 32)
	if err != nil {
		return nil, err
	}
	defer clear(nextBytes)
	var nextSecret [32]byte
	defer clear(nextSecret[:])
	copy(nextSecret[:], nextBytes)
	next := &PacketCipher{
		kind:     c.kind,
		hpBlock:  c.hpBlock,
		hpKey:    c.hpKey,
		keyPhase: !c.keyPhase,
	}
	if c.kind == hpAESECB {
		if err = next.installAESPacketKey(nextSecret); err != nil {
			clear(next.hpKey[:])
			return nil, err
		}
		return next, nil
	}
	if err = next.installChaChaPacketKey(nextSecret); err != nil {
		clear(next.hpKey[:])
		return nil, err
	}
	return next, nil
}

// KeyPhase reports the current 1-RTT key phase bit.
func (c *PacketCipher) KeyPhase() bool { return c != nil && c.keyPhase }

// HeaderMask computes the 5-byte RFC 9001 Section 5.4 header protection mask.
func (c *PacketCipher) HeaderMask(sample [HeaderSampleBytes]byte) ([5]byte, error) {
	var mask [5]byte
	if c == nil || c.aead == nil {
		return mask, ErrClosed
	}
	if c.kind == hpAESECB {
		if c.hpBlock == nil {
			return mask, ErrClosed
		}
		c.hpIn = sample
		c.hpBlock.Encrypt(c.hpOut[:], c.hpIn[:])
		copy(mask[:], c.hpOut[:5])
		return mask, nil
	}
	return chacha20HeaderMask(c.hpKey, sample), nil
}

// chacha20HeaderMask computes the 5-byte RFC 9001 Section 5.4.4 ChaCha20 header
// protection mask directly on the stack using a single RFC 8439 ChaCha20 block
// with counter = LE32(sample[0:4]) and nonce = sample[4:16].
func chacha20HeaderMask(key [32]byte, sample [HeaderSampleBytes]byte) [5]byte {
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
	counter := binary.LittleEndian.Uint32(sample[0:4])
	n0 := binary.LittleEndian.Uint32(sample[4:8])
	n1 := binary.LittleEndian.Uint32(sample[8:12])
	n2 := binary.LittleEndian.Uint32(sample[12:16])

	x0, x1, x2, x3 := uint32(c0), uint32(c1), uint32(c2), uint32(c3)
	x4, x5, x6, x7 := k0, k1, k2, k3
	x8, x9, x10, x11 := k4, k5, k6, k7
	x12, x13, x14, x15 := counter, n0, n1, n2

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

	var mask [5]byte
	binary.LittleEndian.PutUint32(mask[0:4], x0+c0)
	mask[4] = byte(x1 + c1)
	return mask
}

func (c *PacketCipher) fillPacketNonce(pn uint64) []byte {
	copy(c.nonce[:], c.iv[:])
	c.nonce[4] ^= byte(pn >> 56)
	c.nonce[5] ^= byte(pn >> 48)
	c.nonce[6] ^= byte(pn >> 40)
	c.nonce[7] ^= byte(pn >> 32)
	c.nonce[8] ^= byte(pn >> 24)
	c.nonce[9] ^= byte(pn >> 16)
	c.nonce[10] ^= byte(pn >> 8)
	c.nonce[11] ^= byte(pn)
	return c.nonce[:]
}

// SealPayload seals plaintext into dst under pn with aad as associated data.
func (c *PacketCipher) SealPayload(dst []byte, pn uint64, aad, plaintext []byte) []byte {
	nonce := c.fillPacketNonce(pn)
	return c.aead.Seal(dst, nonce, plaintext, aad)
}

// OpenPayload opens ciphertext into dst under pn with aad as associated data.
func (c *PacketCipher) OpenPayload(dst []byte, pn uint64, aad, ciphertext []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrClosed
	}
	nonce := c.fillPacketNonce(pn)
	opened, err := c.aead.Open(dst, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return opened, nil
}

// Wipe zeroes all secret material held by the cipher.
func (c *PacketCipher) Wipe() {
	if c == nil {
		return
	}
	clear(c.secret[:])
	clear(c.iv[:])
	clear(c.nonce[:])
	clear(c.hpKey[:])
	clear(c.hpIn[:])
	clear(c.hpOut[:])
	c.aead = nil
	c.hpBlock = nil
}
