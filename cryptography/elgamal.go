package cryptography

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"math/bits"
	"sync"

	"filippo.io/bigmod"
)

const (
	// ElGamalPublicKeySize is the byte length of an I2P legacy ElGamal public key.
	ElGamalPublicKeySize = 256
	// ElGamalPrivateKeySize is the byte length of an I2P legacy ElGamal private key.
	ElGamalPrivateKeySize = 256
	// ElGamalPlaintextSize is the fixed plaintext size for an I2P legacy ElGamal block.
	ElGamalPlaintextSize = 222
	// ElGamalCiphertextSize is the wire size of an encrypted I2P legacy ElGamal block.
	ElGamalCiphertextSize = 514
)

// ElGamalPublicKey is a 2048-bit ElGamal public key in big-endian byte order.
type ElGamalPublicKey [ElGamalPublicKeySize]byte

// ElGamalPrivateKey is a 2048-bit ElGamal private exponent in big-endian byte order.
type ElGamalPrivateKey [ElGamalPrivateKeySize]byte

var (
	ErrElGamal           = errors.New("cryptx: invalid ElGamal block")
	errElGamalParameters = errors.New("cryptx: invalid static ElGamal parameters")
)

// elGamalPrimeHex represents RFC 3526 MODP group 14, used by legacy I2P ElGamal.
// We keep it encoded as a string literal so package consumers cannot mutate the shared big.Int.
const elGamalPrimeHex = "" +
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
	"020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
	"4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
	"98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
	"9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
	"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
	"3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"

// elGamalModulus returns the shared constant-time modulus for decryption. A
// bigmod.Modulus exposes no mutators, so sharing one instance is safe.
var elGamalModulus = sync.OnceValues(func() (*bigmod.Modulus, error) {
	raw, err := hex.DecodeString(elGamalPrimeHex)
	if err != nil {
		return nil, errElGamalParameters
	}
	m, err := bigmod.NewModulus(raw)
	if err != nil || m.Size() != ElGamalPrivateKeySize {
		return nil, errElGamalParameters
	}
	return m, nil
})

type elGamalGroupParameters struct {
	p         *big.Int
	pMinusTwo *big.Int
	one       *big.Int
	two       *big.Int
	qBytes    [ElGamalPrivateKeySize]byte
}

// elGamalGroup returns immutable RFC 3526 MODP group 14 parameters. Callers
// must treat every returned *big.Int as read-only.
var elGamalGroup = sync.OnceValues(func() (elGamalGroupParameters, error) {
	p, ok := new(big.Int).SetString(elGamalPrimeHex, 16)
	if !ok {
		return elGamalGroupParameters{}, errElGamalParameters
	}
	one := big.NewInt(1)
	two := big.NewInt(2)
	params := elGamalGroupParameters{
		p:         p,
		pMinusTwo: new(big.Int).Sub(p, two),
		one:       one,
		two:       two,
	}
	new(big.Int).Rsh(p, 1).FillBytes(params.qBytes[:])
	return params, nil
})

func elGamalParameters() (p, pMinusTwo *big.Int, err error) {
	params, err := elGamalGroup()
	if err != nil {
		return nil, nil, err
	}
	return params.p, params.pMinusTwo, nil
}

// GenerateElGamalKeyPair generates a random private exponent and corresponding public key.
func GenerateElGamalKeyPair() (public ElGamalPublicKey, private ElGamalPrivateKey, err error) {
	return generateElGamalKeyPair(rand.Reader)
}

// GenerateElGamalKeyPairFrom generates a keypair using the provided random source.
func GenerateElGamalKeyPairFrom(random io.Reader) (public ElGamalPublicKey, private ElGamalPrivateKey, err error) {
	return generateElGamalKeyPair(random)
}

func generateElGamalKeyPair(random io.Reader) (public ElGamalPublicKey, private ElGamalPrivateKey, err error) {
	params, err := elGamalGroup()
	if err != nil {
		return public, private, err
	}
	x, err := rand.Int(random, params.pMinusTwo)
	if err != nil {
		return public, private, err
	}
	x.Add(x, params.one) // 1 <= x <= p - 2
	defer clear(x.Bits()[:cap(x.Bits())])
	x.FillBytes(private[:])
	new(big.Int).Exp(params.two, x, params.p).FillBytes(public[:])
	return public, private, nil
}

// ElGamalPublicFromPrivate derives the public key from an existing private key.
func ElGamalPublicFromPrivate(private ElGamalPrivateKey) (public ElGamalPublicKey, err error) {
	defer clear(private[:])
	params, err := elGamalGroup()
	if err != nil {
		return public, err
	}
	x := new(big.Int).SetBytes(private[:])
	defer clear(x.Bits()[:cap(x.Bits())])
	if x.Sign() <= 0 || x.Cmp(params.pMinusTwo) > 0 {
		return public, ErrElGamal
	}
	new(big.Int).Exp(params.two, x, params.p).FillBytes(public[:])
	return public, nil
}

// EncryptElGamal encrypts 222 bytes of plaintext for public into dst using I2P's legacy format:
// 0x00 || a[256] || 0x00 || b[256], where m = 0xff || SHA256(plaintext) || plaintext.
func EncryptElGamal(dst []byte, public ElGamalPublicKey, plaintext []byte) ([]byte, error) {
	return encryptElGamal(rand.Reader, dst, public, plaintext)
}

func encryptElGamal(random io.Reader, dst []byte, public ElGamalPublicKey, plaintext []byte) ([]byte, error) {
	if len(dst) < ElGamalCiphertextSize || len(plaintext) != ElGamalPlaintextSize {
		return nil, ErrElGamal
	}
	params, err := elGamalGroup()
	if err != nil {
		return nil, err
	}
	y := new(big.Int).SetBytes(public[:])
	if y.Cmp(params.two) < 0 || y.Cmp(params.pMinusTwo) > 0 || big.Jacobi(y, params.p) != 1 {
		return nil, ErrElGamal
	}
	k, err := rand.Int(random, params.pMinusTwo)
	if err != nil {
		return nil, err
	}
	k.Add(k, params.one) // 1 <= k <= p - 2
	defer clear(k.Bits()[:cap(k.Bits())])

	a := new(big.Int).Exp(params.two, k, params.p)
	shared := new(big.Int).Exp(y, k, params.p)
	defer clear(shared.Bits()[:cap(shared.Bits())])
	var m [255]byte
	defer clear(m[:])
	m[0] = 0xff
	hash := sha256.Sum256(plaintext)
	defer clear(hash[:])
	copy(m[1:33], hash[:])
	copy(m[33:], plaintext)
	mInt := new(big.Int).SetBytes(m[:])
	defer clear(mInt.Bits()[:cap(mInt.Bits())])
	b := new(big.Int).Mul(shared, mInt)
	defer clear(b.Bits()[:cap(b.Bits())])
	b.Mod(b, params.p)

	out := dst[:ElGamalCiphertextSize]
	out[0], out[257] = 0, 0
	a.FillBytes(out[1:257])
	b.FillBytes(out[258:])
	return out, nil
}

// DecryptElGamal decrypts and validates an I2P legacy ElGamal ciphertext block.
// It verifies the 0xff prefix and embedded SHA-256 hash before returning the 222-byte plaintext.
// The private exponent is handled only by constant-time filippo.io/bigmod
// arithmetic, so decryption time does not depend on the private key.
func DecryptElGamal(dst []byte, private ElGamalPrivateKey, ciphertext []byte) ([]byte, error) {
	defer clear(private[:])
	if len(dst) < ElGamalPlaintextSize || len(ciphertext) != ElGamalCiphertextSize || ciphertext[0] != 0 || ciphertext[257] != 0 {
		return nil, ErrElGamal
	}
	p, err := elGamalModulus()
	if err != nil {
		return nil, err
	}
	// 1 <= x <= p-2, checked without branching on intermediate secret values.
	x, err := bigmod.NewNat().SetBytes(private[:], p)
	if err != nil {
		return nil, ErrElGamal
	}
	defer clear(x.Bits())
	if x.IsZero()|x.IsMinusOne(p) != 0 {
		return nil, ErrElGamal
	}
	params, err := elGamalGroup()
	if err != nil {
		return nil, err
	}
	// Require 2 <= a <= p-2 and membership in the prime-order q subgroup
	// (a^q == 1 mod p) so cofactor-2 elements (including p-a) cannot leak x mod 2.
	a, err := bigmod.NewNat().SetBytes(ciphertext[1:257], p)
	if err != nil || a.IsZero()|a.IsOne()|a.IsMinusOne(p) != 0 {
		return nil, ErrElGamal
	}
	if bigmod.NewNat().Exp(a, params.qBytes[:], p).IsOne() != 1 {
		return nil, ErrElGamal
	}
	b, err := bigmod.NewNat().SetBytes(ciphertext[258:], p)
	if err != nil || b.IsZero() == 1 {
		return nil, ErrElGamal
	}

	// a^(p-1-x) = a^(-x) mod p. Since 1 <= x <= p-2, (p-1) - x mod p never wraps.
	exponent := p.Nat().SubOne(p)
	defer clear(exponent.Bits())
	exponent.Sub(x, p)
	var exponentBytes [ElGamalPrivateKeySize]byte
	writeNatBytes256(&exponentBytes, exponent.Bits())
	defer clear(exponentBytes[:])
	m := bigmod.NewNat().Exp(a, exponentBytes[:], p)
	defer clear(m.Bits())
	m.Mul(b, p)
	var representative [ElGamalPrivateKeySize]byte
	writeNatBytes256(&representative, m.Bits())
	defer clear(representative[:])
	// The 256-byte representative must be 0x00 || 0xff || SHA256(plaintext) || plaintext.
	// Always hash and combine prefix and digest checks in constant time to avoid
	// leaking prefix validity via timing.
	encoded := representative[1:]
	hash := sha256.Sum256(encoded[33:])
	defer clear(hash[:])
	valid := subtle.ConstantTimeByteEq(representative[0], 0) &
		subtle.ConstantTimeByteEq(representative[1], 0xff) &
		subtle.ConstantTimeCompare(encoded[1:33], hash[:])
	if valid != 1 {
		return nil, ErrElGamal
	}
	copy(dst[:ElGamalPlaintextSize], encoded[33:])
	return dst[:ElGamalPlaintextSize], nil
}

// writeNatBytes256 serializes little-endian bigmod.Nat uint limbs into a
// caller-owned 256-byte big-endian buffer without heap allocation.
func writeNatBytes256(dst *[ElGamalPrivateKeySize]byte, limbs []uint) {
	const wordBytes = bits.UintSize / 8
	i := len(dst)
	for _, limb := range limbs {
		if i < wordBytes {
			break
		}
		i -= wordBytes
		if wordBytes == 8 {
			binary.BigEndian.PutUint64(dst[i:i+8], uint64(limb))
		} else {
			binary.BigEndian.PutUint32(dst[i:i+4], uint32(limb))
		}
	}
}
