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

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const (
	QUICVersion1      = uint32(0x00000001)
	ConnIDLen         = 8
	MinInitialBytes   = 1200
	AEADTagLen        = 16
	HeaderSampleBytes = 16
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
type PacketCipher struct {
	kind     hpKind
	secret   [32]byte
	aead     cipher.AEAD
	iv       [12]byte
	hpBlock  cipher.Block
	hpKey    [32]byte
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
	copy(cSec[:], clientSecret)
	copy(sSec[:], serverSecret)
	clientCipher, err = newAESInitialCipher(cSec)
	if err != nil {
		return nil, nil, err
	}
	serverCipher, err = newAESInitialCipher(sSec)
	if err != nil {
		clientCipher.Wipe()
		return nil, nil, err
	}
	return clientCipher, serverCipher, nil
}

func newAESInitialCipher(secret [32]byte) (*PacketCipher, error) {
	key, err := veil.HKDFExpandLabel(secret[:], "quic key", nil, 16)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	iv, err := veil.HKDFExpandLabel(secret[:], "quic iv", nil, 12)
	if err != nil {
		return nil, err
	}
	defer clear(iv)
	hp, err := veil.HKDFExpandLabel(secret[:], "quic hp", nil, 16)
	if err != nil {
		return nil, err
	}
	defer clear(hp)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	c := &PacketCipher{
		kind:    hpAESECB,
		secret:  secret,
		aead:    aead,
		hpBlock: hpBlock,
	}
	copy(c.iv[:], iv)
	return c, nil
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
	if c == nil || c.kind != hpChaCha20 {
		return nil, ErrDecryptFailed
	}
	nextBytes, err := veil.HKDFExpandLabel(c.secret[:], "quic ku", nil, 32)
	if err != nil {
		return nil, err
	}
	defer clear(nextBytes)
	var nextSecret [32]byte
	copy(nextSecret[:], nextBytes)
	next := &PacketCipher{
		kind:     hpChaCha20,
		hpKey:    c.hpKey,
		keyPhase: !c.keyPhase,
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
	if c == nil {
		return mask, ErrClosed
	}
	if c.kind == hpAESECB {
		if c.hpBlock == nil {
			return mask, ErrClosed
		}
		var block [16]byte
		c.hpBlock.Encrypt(block[:], sample[:])
		copy(mask[:], block[:5])
		return mask, nil
	}
	counter := binary.LittleEndian.Uint32(sample[0:4])
	stream, err := chacha20.NewUnauthenticatedCipher(c.hpKey[:], sample[4:16])
	if err != nil {
		return mask, err
	}
	stream.SetCounter(counter)
	stream.XORKeyStream(mask[:], mask[:])
	return mask, nil
}

func (c *PacketCipher) packetNonce(pn uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], c.iv[:])
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], pn)
	for i := range 8 {
		nonce[4+i] ^= pnBuf[i]
	}
	return nonce
}

// SealPayload seals plaintext into dst under pn with aad as associated data.
func (c *PacketCipher) SealPayload(dst []byte, pn uint64, aad, plaintext []byte) []byte {
	nonce := c.packetNonce(pn)
	return c.aead.Seal(dst, nonce[:], plaintext, aad)
}

// OpenPayload opens ciphertext into dst under pn with aad as associated data.
func (c *PacketCipher) OpenPayload(dst []byte, pn uint64, aad, ciphertext []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrClosed
	}
	nonce := c.packetNonce(pn)
	opened, err := c.aead.Open(dst, nonce[:], ciphertext, aad)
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
	clear(c.hpKey[:])
}
