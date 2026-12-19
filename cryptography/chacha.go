// Package cryptography provides ChaCha20-Poly1305 and ChaCha20 stream primitives for I2P transports.
package cryptography

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"
)

var (
	ErrKeyLength      = errors.New("cryptx: invalid ChaCha20 key length")
	ErrNonceLength    = errors.New("cryptx: invalid ChaCha20 nonce length")
	ErrDestination    = errors.New("cryptx: destination buffer is too small")
	ErrAuthentication = errors.New("cryptx: ChaCha20 authentication failed")
)

const (
	ChaChaKeySize   = chacha20poly1305.KeySize
	ChaChaNonceSize = chacha20poly1305.NonceSize
	ChaChaTagSize   = chacha20poly1305.Overhead
)

// ChaCha20Poly1305 wraps an AEAD cipher and retains a local copy of the session key.
// The key copy allows secure zeroing on release, while the underlying AEAD handles
// zero-allocation transport framing.
type ChaCha20Poly1305 struct {
	key      [ChaChaKeySize]byte
	aead     cipher.AEAD
	released bool
}

var _ Sensitive = (*ChaCha20Poly1305)(nil)

func NewChaCha20Poly1305(key []byte) (*ChaCha20Poly1305, error) {
	if len(key) != ChaChaKeySize {
		return nil, ErrKeyLength
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	state := &ChaCha20Poly1305{aead: aead}
	copy(state.key[:], key)
	return state, nil
}

// CopyKey copies the cipher's key into dst. Callers deriving subkeys or
// ratchet states are responsible for clearing dst when finished.
func (c *ChaCha20Poly1305) CopyKey(dst []byte) error {
	if c == nil || c.released {
		return ErrSensitiveReleased
	}
	if len(dst) < ChaChaKeySize {
		return ErrDestination
	}
	copy(dst[:ChaChaKeySize], c.key[:])
	return nil
}

// SealTo encrypts plaintext into dst, appending the 16-byte Poly1305 tag.
// dst must have enough capacity for plaintext plus ChaChaTagSize.
func (c *ChaCha20Poly1305) SealTo(dst, nonce, plaintext, additionalData []byte) ([]byte, error) {
	if c == nil || c.released {
		return nil, ErrSensitiveReleased
	}
	if len(nonce) != ChaChaNonceSize {
		return nil, ErrNonceLength
	}
	if len(dst) < ChaChaTagSize || len(dst)-ChaChaTagSize < len(plaintext) {
		return nil, ErrDestination
	}
	return c.aead.Seal(dst[:0], nonce, plaintext, additionalData), nil
}

// OpenTo authenticates and decrypts ciphertext into dst.
// dst must have capacity for len(ciphertext) - ChaChaTagSize.
func (c *ChaCha20Poly1305) OpenTo(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if c == nil || c.released {
		return nil, ErrSensitiveReleased
	}
	if len(nonce) != ChaChaNonceSize {
		return nil, ErrNonceLength
	}
	if len(ciphertext) < ChaChaTagSize || len(dst) < len(ciphertext)-ChaChaTagSize {
		return nil, ErrDestination
	}
	return c.aead.Open(dst[:0], nonce, ciphertext, additionalData)
}

// SealChaCha20Poly1305To encrypts and authenticates plaintext using one-off key material,
// writing into dst without allocating a persistent cipher object.
func SealChaCha20Poly1305To(dst, key, nonce, plaintext, additionalData []byte) ([]byte, error) {
	if len(key) != ChaChaKeySize {
		return nil, ErrKeyLength
	}
	if len(nonce) != ChaChaNonceSize {
		return nil, ErrNonceLength
	}
	if len(dst) < ChaChaTagSize || len(dst)-ChaChaTagSize < len(plaintext) {
		return nil, ErrDestination
	}
	var polyKey [32]byte
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, err
	}
	stream.XORKeyStream(polyKey[:], polyKey[:])
	stream.SetCounter(1)
	mac := poly1305.New(&polyKey)
	clear(polyKey[:])
	_, _ = mac.Write(additionalData)
	if remainder := len(additionalData) & 15; remainder != 0 {
		var padding [16]byte
		_, _ = mac.Write(padding[:16-remainder])
	}
	ciphertext := dst[:len(plaintext)]
	stream.XORKeyStream(ciphertext, plaintext)
	*stream = chacha20.Cipher{}
	_, _ = mac.Write(ciphertext)
	if remainder := len(ciphertext) & 15; remainder != 0 {
		var padding [16]byte
		_, _ = mac.Write(padding[:16-remainder])
	}
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[:8], uint64(len(additionalData)))
	binary.LittleEndian.PutUint64(lengths[8:], uint64(len(ciphertext)))
	_, _ = mac.Write(lengths[:])
	var tag [16]byte
	mac.Sum(tag[:0])
	*mac = poly1305.MAC{}
	copy(dst[len(plaintext):], tag[:])
	clear(tag[:])
	return dst[:len(plaintext)+ChaChaTagSize], nil
}

// OpenChaCha20Poly1305To authenticates and decrypts ciphertext using one-off key material,
// writing into dst without allocating a persistent cipher object.
func OpenChaCha20Poly1305To(dst, key, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(key) != ChaChaKeySize {
		return nil, ErrKeyLength
	}
	if len(nonce) != ChaChaNonceSize {
		return nil, ErrNonceLength
	}
	if len(ciphertext) < ChaChaTagSize || len(dst) < len(ciphertext)-ChaChaTagSize {
		return nil, ErrDestination
	}
	body := ciphertext[:len(ciphertext)-ChaChaTagSize]
	var polyKey [32]byte
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, err
	}
	stream.XORKeyStream(polyKey[:], polyKey[:])
	expected := poly1305Tag(&polyKey, additionalData, body)
	if subtle.ConstantTimeCompare(expected[:], ciphertext[len(body):]) != 1 {
		*stream = chacha20.Cipher{}
		clear(polyKey[:])
		clear(expected[:])
		return nil, ErrAuthentication
	}
	stream.SetCounter(1)
	plain := dst[:len(body)]
	stream.XORKeyStream(plain, body)
	*stream = chacha20.Cipher{}
	clear(polyKey[:])
	clear(expected[:])
	return plain, nil
}

func poly1305Tag(key *[32]byte, additionalData, ciphertext []byte) [16]byte {
	mac := poly1305.New(key)
	_, _ = mac.Write(additionalData)
	if remainder := len(additionalData) & 15; remainder != 0 {
		var padding [16]byte
		_, _ = mac.Write(padding[:16-remainder])
	}
	_, _ = mac.Write(ciphertext)
	if remainder := len(ciphertext) & 15; remainder != 0 {
		var padding [16]byte
		_, _ = mac.Write(padding[:16-remainder])
	}
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[:8], uint64(len(additionalData)))
	binary.LittleEndian.PutUint64(lengths[8:], uint64(len(ciphertext)))
	_, _ = mac.Write(lengths[:])
	var tag [16]byte
	mac.Sum(tag[:0])
	*mac = poly1305.MAC{}
	return tag
}

// ReleaseSensitive zeros the retained session key and drops the internal cipher reference.
func (c *ChaCha20Poly1305) ReleaseSensitive() {
	if c == nil || c.released {
		return
	}
	clear(c.key[:])
	c.aead = nil
	c.released = true
}

// NewChaCha20Stream returns a ChaCha20 stream cipher initialized at block counter 1.
// I2P uses counter 1 for SSU2 header protection, encrypted LeaseSets, and short build reply records.
func NewChaCha20Stream(key, nonce []byte) (*chacha20.Cipher, error) {
	if len(key) != chacha20.KeySize {
		return nil, ErrKeyLength
	}
	if len(nonce) != chacha20.NonceSize {
		return nil, ErrNonceLength
	}
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err == nil {
		stream.SetCounter(1)
	}
	return stream, err
}

// XORChaCha20Stream XORs src into dst using a ChaCha20 stream initialized at block counter 1
// while keeping the cipher state confined to the stack and zeroing it before return.
func XORChaCha20Stream(dst, src, key, nonce []byte) error {
	if len(key) != chacha20.KeySize {
		return ErrKeyLength
	}
	if len(nonce) != chacha20.NonceSize {
		return ErrNonceLength
	}
	if len(dst) < len(src) {
		return ErrDestination
	}
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return err
	}
	stream.SetCounter(1)
	stream.XORKeyStream(dst[:len(src)], src)
	*stream = chacha20.Cipher{}
	return nil
}
