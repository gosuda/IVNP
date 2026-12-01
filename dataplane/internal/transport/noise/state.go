// Package noise implements symmetric state and key derivation for NTCP2 and SSU2 Noise handshakes.
package noise

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"math"
	"sync"

	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/internal/wire"
)

var ErrNonceExhausted = errors.New("noise: ChaCha nonce exhausted")

// SymmetricState manages chaining keys, running handshake hash, and cipher state during a Noise handshake.
type SymmetricState struct {
	chainingKey [32]byte
	hash        [32]byte
	key         [cryptography.ChaChaKeySize]byte
	hasKey      bool
	nonce       uint64
	released    bool
}

var _ cryptography.Sensitive = (*SymmetricState)(nil)

type pooledSHA256 struct {
	h    hash.Hash
	prev [sha256.Size]byte
	sum  [sha256.Size]byte
	buf  [4096]byte
}

var (
	sha256ZeroBlock [sha256.BlockSize]byte
	sha256Pool      = sync.Pool{
		New: func() any {
			return &pooledSHA256{h: sha256.New()}
		},
	}
)

func Initialize(protocolName string) *SymmetricState {
	state := new(SymmetricState)
	InitSymmetricStateString(state, protocolName)
	return state
}

// InitSymmetricState initializes a caller-owned SymmetricState in place without
// heap allocation.
func InitSymmetricState(s *SymmetricState, protocolName []byte) {
	if s == nil {
		return
	}
	clear(s.chainingKey[:])
	clear(s.hash[:])
	clear(s.key[:])
	s.hasKey = false
	s.nonce = 0
	s.released = false
	if len(protocolName) <= len(s.hash) {
		copy(s.hash[:], protocolName)
	} else {
		s.hash = sha256.Sum256(protocolName)
	}
	s.chainingKey = s.hash
}

// InitSymmetricStateString initializes a caller-owned SymmetricState from a
// protocol name string without heap allocation.
func InitSymmetricStateString(s *SymmetricState, protocolName string) {
	if s == nil {
		return
	}
	clear(s.chainingKey[:])
	clear(s.hash[:])
	clear(s.key[:])
	s.hasKey = false
	s.nonce = 0
	s.released = false
	if len(protocolName) <= len(s.hash) {
		copy(s.hash[:], protocolName)
	} else if len(protocolName) <= 128 {
		var buf [128]byte
		n := copy(buf[:], protocolName)
		s.hash = sha256.Sum256(buf[:n])
	} else {
		s.hash = sha256String(protocolName)
	}
	s.chainingKey = s.hash
}

func (s *SymmetricState) Hash() [32]byte {
	if s == nil || s.released {
		return [32]byte{}
	}
	return s.hash
}

func (s *SymmetricState) ChainingKey() [32]byte {
	if s == nil || s.released {
		return [32]byte{}
	}
	return s.chainingKey
}

// MixHash binds data to the transcript.
func (s *SymmetricState) MixHash(data []byte) error {
	if s == nil || s.released {
		return cryptography.ErrSensitiveReleased
	}
	s.hash = mixHashDigest(s.hash, data)
	return nil
}

// MixKey derives a new chaining key and transport cipher key per Noise HKDF.
func (s *SymmetricState) MixKey(input []byte) error {
	if s == nil || s.released {
		return cryptography.ErrSensitiveReleased
	}
	chain, key := kdf2(s.chainingKey[:], input)
	s.chainingKey = chain
	s.key = key
	s.hasKey = true
	s.nonce = 0
	clear(chain[:])
	clear(key[:])
	return nil
}

// EncryptAndHash writes ciphertext into dst and advances the Noise nonce.
func (s *SymmetricState) EncryptAndHash(dst, plaintext []byte) ([]byte, error) {
	if s == nil || s.released {
		return nil, cryptography.ErrSensitiveReleased
	}
	if !s.hasKey {
		if len(dst) < len(plaintext) {
			return nil, wire.ErrShortBuffer
		}
		n := copy(dst, plaintext)
		if err := s.MixHash(dst[:n]); err != nil {
			return nil, err
		}
		return dst[:n], nil
	}
	if s.nonce >= math.MaxUint64-1 {
		return nil, ErrNonceExhausted
	}
	var nonce [cryptography.ChaChaNonceSize]byte
	putNonce(nonce[:], s.nonce)
	ciphertext, err := cryptography.SealChaCha20Poly1305To(dst, s.key[:], nonce[:], plaintext, s.hash[:])
	clear(nonce[:])
	if err != nil {
		return nil, err
	}
	if err := s.MixHash(ciphertext); err != nil {
		return nil, err
	}
	s.nonce++
	return ciphertext, nil
}

// DecryptAndHash authenticates ciphertext from the current transcript state.
func (s *SymmetricState) DecryptAndHash(dst, ciphertext []byte) ([]byte, error) {
	if s == nil || s.released {
		return nil, cryptography.ErrSensitiveReleased
	}
	if !s.hasKey {
		if len(dst) < len(ciphertext) {
			return nil, wire.ErrShortBuffer
		}
		n := copy(dst, ciphertext)
		if err := s.MixHash(dst[:n]); err != nil {
			return nil, err
		}
		return dst[:n], nil
	}
	if s.nonce >= math.MaxUint64-1 {
		return nil, ErrNonceExhausted
	}
	nextHash := mixHashDigest(s.hash, ciphertext)

	var nonce [cryptography.ChaChaNonceSize]byte
	putNonce(nonce[:], s.nonce)
	plaintext, err := cryptography.OpenChaCha20Poly1305To(dst, s.key[:], nonce[:], ciphertext, s.hash[:])
	clear(nonce[:])
	if err != nil {
		return nil, err
	}
	s.hash = nextHash
	s.nonce++
	return plaintext, nil
}

// Split derives directional Noise data-phase ciphers in initiator order and
// consumes the handshake state on success.
func (s *SymmetricState) Split() (*cryptography.ChaCha20Poly1305, *cryptography.ChaCha20Poly1305, error) {
	if s == nil || s.released {
		return nil, nil, cryptography.ErrSensitiveReleased
	}
	firstKey, secondKey := kdf2(s.chainingKey[:], nil)
	defer clear(firstKey[:])
	defer clear(secondKey[:])
	first, err := cryptography.NewChaCha20Poly1305(firstKey[:])
	if err != nil {
		return nil, nil, err
	}
	second, err := cryptography.NewChaCha20Poly1305(secondKey[:])
	if err != nil {
		first.ReleaseSensitive()
		return nil, nil, err
	}
	s.ReleaseSensitive()
	return first, second, nil
}

// ReleaseSensitive overwrites all retained IVNP-owned Noise state.
func (s *SymmetricState) ReleaseSensitive() {
	if s == nil || s.released {
		return
	}
	clear(s.chainingKey[:])
	clear(s.hash[:])
	clear(s.key[:])
	s.hasKey = false
	s.nonce = 0
	s.released = true
}

func wipePooledSHA256(h hash.Hash) {
	// Reset establishes nx == 0, then 63+1 zero writes force all 64 bytes of
	// sha256.digest.x to be overwritten instead of bypassing x on full blocks.
	h.Reset()
	_, _ = h.Write(sha256ZeroBlock[:63])
	_, _ = h.Write(sha256ZeroBlock[:1])
	h.Reset()
}

func mixHashDigest(prev [32]byte, data []byte) [32]byte {
	if len(data) <= 224 {
		var buf [32 + 224]byte
		copy(buf[:32], prev[:])
		copy(buf[32:], data)
		out := sha256.Sum256(buf[:32+len(data)])
		clear(buf[:32+len(data)])
		return out
	}
	p := sha256Pool.Get().(*pooledSHA256)
	p.h.Reset()
	p.prev = prev
	_, _ = p.h.Write(p.prev[:])
	maxWritten := 0
	for len(data) > 0 {
		n := copy(p.buf[:], data)
		if n > maxWritten {
			maxWritten = n
		}
		_, _ = p.h.Write(p.buf[:n])
		data = data[n:]
	}
	p.h.Sum(p.sum[:0])
	out := p.sum
	clear(p.prev[:])
	clear(p.sum[:])
	clear(p.buf[:maxWritten])
	wipePooledSHA256(p.h)
	sha256Pool.Put(p)
	return out
}

func sha256String(input string) [32]byte {
	p := sha256Pool.Get().(*pooledSHA256)
	p.h.Reset()
	maxWritten := 0
	for len(input) > 0 {
		n := copy(p.buf[:], input)
		if n > maxWritten {
			maxWritten = n
		}
		_, _ = p.h.Write(p.buf[:n])
		input = input[n:]
	}
	p.h.Sum(p.sum[:0])
	out := p.sum
	clear(p.sum[:])
	clear(p.buf[:maxWritten])
	wipePooledSHA256(p.h)
	sha256Pool.Put(p)
	return out
}

func hashChunksSensitive(a, b, c []byte) [32]byte {
	p := sha256Pool.Get().(*pooledSHA256)
	p.h.Reset()
	maxWritten := 0
	for _, chunk := range [3][]byte{a, b, c} {
		for len(chunk) > 0 {
			n := copy(p.buf[:], chunk)
			if n > maxWritten {
				maxWritten = n
			}
			_, _ = p.h.Write(p.buf[:n])
			chunk = chunk[n:]
		}
	}
	p.h.Sum(p.sum[:0])
	out := p.sum
	wipePooledSHA256(p.h)
	clear(p.sum[:])
	clear(p.buf[:maxWritten])
	sha256Pool.Put(p)
	return out
}

func hmacSHA256Two(key, part1, part2 []byte) [32]byte {
	var keyBlock [sha256.BlockSize]byte
	if len(key) > len(keyBlock) {
		digest := sha256.Sum256(key)
		copy(keyBlock[:], digest[:])
		clear(digest[:])
	} else {
		copy(keyBlock[:], key)
	}
	var ipad, opad [sha256.BlockSize]byte
	for i := range keyBlock {
		ipad[i] = keyBlock[i] ^ 0x36
		opad[i] = keyBlock[i] ^ 0x5c
	}
	clear(keyBlock[:])

	var innerDigest [sha256.Size]byte
	if totalInner := len(ipad) + len(part1) + len(part2); totalInner <= 192 {
		var inner [192]byte
		copy(inner[:sha256.BlockSize], ipad[:])
		off := sha256.BlockSize + copy(inner[sha256.BlockSize:], part1)
		off += copy(inner[off:], part2)
		innerDigest = sha256.Sum256(inner[:off])
		clear(inner[:off])
	} else {
		innerDigest = hashChunksSensitive(ipad[:], part1, part2)
	}
	clear(ipad[:])

	var outer [sha256.BlockSize + sha256.Size]byte
	copy(outer[:sha256.BlockSize], opad[:])
	copy(outer[sha256.BlockSize:], innerDigest[:])
	out := sha256.Sum256(outer[:])
	clear(opad[:])
	clear(innerDigest[:])
	clear(outer[:])
	return out
}

func kdf2(key, input []byte) ([32]byte, [32]byte) {
	temporary := hmacSHA256Two(key, input, nil)
	var counter [1]byte
	counter[0] = 1
	first := hmacSHA256Two(temporary[:], counter[:], nil)
	counter[0] = 2
	second := hmacSHA256Two(temporary[:], first[:], counter[:])
	clear(temporary[:])
	return first, second
}

func putNonce(dst []byte, value uint64) {
	clear(dst[:4])
	binary.LittleEndian.PutUint64(dst[4:12], value)
}
