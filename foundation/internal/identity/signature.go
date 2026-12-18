package identity

import (
	"bytes"
	"crypto"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"math/big"
	"sync"

	"filippo.io/edwards25519"
	"gosuda.org/ivnp/internal/pool"
)

var ErrUnsupportedSignature = errors.New("i2p: signature type is not supported by the configured crypto backend")

var errMalformedDSAParameter = errors.New("i2p: malformed static DSA parameter")

// VerifySignature verifies a signature against message using the specified signing key type.
// first contains the primary public key bytes, and rest contains extra key data stored in certificates (if any).
func VerifySignature(kind SigningKeyType, first, rest, message, signature []byte) (bool, error) {
	keyLen, ok := kind.PublicKeyLen()
	if !ok || len(first)+len(rest) != keyLen {
		return false, ErrInvalidIdentity
	}
	signatureLen, ok := kind.SignatureLen()
	if !ok || len(signature) != signatureLen {
		return false, ErrMalformedSignature
	}

	switch kind {
	case SigningDSASHA1:
		return verifyDSA(first, message, signature)
	case SigningECDSASHA256P256:
		return verifyECDSA(elliptic.P256(), crypto.SHA256, first, rest, message, signature)
	case SigningECDSASHA384P384:
		return verifyECDSA(elliptic.P384(), crypto.SHA384, first, rest, message, signature)
	case SigningECDSASHA512P521:
		return verifyECDSA(elliptic.P521(), crypto.SHA512, first, rest, message, signature)
	case SigningRSASHA256_2048:
		return verifyRSA(crypto.SHA256, first, rest, message, signature)
	case SigningRSASHA384_3072:
		return verifyRSA(crypto.SHA384, first, rest, message, signature)
	case SigningRSASHA512_4096:
		return verifyRSA(crypto.SHA512, first, rest, message, signature)
	case SigningEdDSASHA512Ed25519:
		if len(rest) == 0 {
			return ed25519.Verify(ed25519.PublicKey(first), message, signature), nil
		}
		var key [ed25519.PublicKeySize]byte
		copy(key[:], first)
		copy(key[len(first):], rest)
		return ed25519.Verify(key[:], message, signature), nil
	case SigningEdDSASHA512Ed25519ph:
		digest := sha512.Sum512(message)
		if len(rest) == 0 {
			err := ed25519.VerifyWithOptions(ed25519.PublicKey(first), digest[:], signature, &ed25519.Options{Hash: crypto.SHA512})
			return err == nil, nil
		}
		var key [ed25519.PublicKeySize]byte
		copy(key[:], first)
		copy(key[len(first):], rest)
		err := ed25519.VerifyWithOptions(key[:], digest[:], signature, &ed25519.Options{Hash: crypto.SHA512})
		return err == nil, nil
	case SigningRedDSASHA512Ed25519:
		// RedDSA uses standard Ed25519 verification rules
		if len(rest) == 0 {
			return ed25519.Verify(ed25519.PublicKey(first), message, signature), nil
		}
		var key [ed25519.PublicKeySize]byte
		copy(key[:], first)
		copy(key[len(first):], rest)
		return ed25519.Verify(key[:], message, signature), nil
	case SigningGOSTR3410_256, SigningGOSTR3410_512:
		// The I2P specification reserves GOST R 34.10 (types 9 and 10) and Java
		// I2P cannot verify them. Every caller verifies untrusted network data,
		// and one GOST verification costs milliseconds of variable-time big.Int
		// arithmetic, so the types are refused before any curve work.
		return false, ErrUnsupportedSignature
	default:
		return false, ErrUnsupportedSignature
	}
}

// VerifySignaturePrefixed verifies a signature over prefix || message using a pooled buffer.
func VerifySignaturePrefixed(prefix byte, kind SigningKeyType, first, rest, message, signature []byte) (bool, error) {
	lease, ok := pool.AcquireLease(len(message) + 1)
	if !ok {
		return false, ErrMalformedSignature
	}
	defer lease.Release()
	joined, _ := lease.Bytes(len(message) + 1)
	joined[0] = prefix
	copy(joined[1:], message)
	return VerifySignature(kind, first, rest, joined, signature)
}

// Verify verifies a signature against message using the identity's signing public key.
func (i Identity) Verify(message, signature []byte) (bool, error) {
	first, rest := i.SigningKeyParts()
	return VerifySignature(i.SigningKeyType(), first, rest, message, signature)
}

// ParseSigningPublicKey extracts a validated Go standard-library signing public
// key (ed25519.PublicKey or *ecdsa.PublicKey) from identity.
func ParseSigningPublicKey(id Identity) (crypto.PublicKey, error) {
	first, rest := id.SigningKeyParts()
	return parseSigningPublicKey(id.SigningKeyType(), first, rest)
}

func parseSigningPublicKey(kind SigningKeyType, first, rest []byte) (crypto.PublicKey, error) {
	keyLen, ok := kind.PublicKeyLen()
	if !ok || len(first)+len(rest) != keyLen {
		return nil, ErrInvalidIdentity
	}
	switch kind {
	case SigningEdDSASHA512Ed25519, SigningEdDSASHA512Ed25519ph, SigningRedDSASHA512Ed25519:
		key := make(ed25519.PublicKey, 0, ed25519.PublicKeySize)
		key = append(key, first...)
		key = append(key, rest...)
		pt, err := new(edwards25519.Point).SetBytes(key)
		if err != nil || !bytes.Equal(pt.Bytes(), key) {
			return nil, ErrInvalidIdentity
		}
		return key, nil
	case SigningECDSASHA256P256:
		return parseECDSAPublicKey(elliptic.P256(), ecdh.P256(), first, rest)
	case SigningECDSASHA384P384:
		return parseECDSAPublicKey(elliptic.P384(), ecdh.P384(), first, rest)
	case SigningECDSASHA512P521:
		return parseECDSAPublicKey(elliptic.P521(), ecdh.P521(), first, rest)
	default:
		return nil, ErrUnsupportedSignature
	}
}

func parseECDSAPublicKey(curve elliptic.Curve, ecdhCurve ecdh.Curve, first, rest []byte) (*ecdsa.PublicKey, error) {
	coordLen := (curve.Params().BitSize + 7) / 8
	keyLen := 2 * coordLen
	if len(first)+len(rest) != keyLen {
		return nil, ErrInvalidIdentity
	}
	var uncompressed [1 + 132]byte
	uncompressed[0] = 0x04
	n := copy(uncompressed[1:], first)
	copy(uncompressed[1+n:], rest)
	if _, err := ecdhCurve.NewPublicKey(uncompressed[:1+keyLen]); err != nil {
		return nil, ErrInvalidIdentity
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(uncompressed[1 : 1+coordLen]),
		Y:     new(big.Int).SetBytes(uncompressed[1+coordLen : 1+keyLen]),
	}, nil
}

var ErrMalformedSignature = errors.New("i2p: malformed signature")

func verifyECDSA(curve elliptic.Curve, hash crypto.Hash, first, rest, message, signature []byte) (bool, error) {
	keyLen := len(first) + len(rest)
	var encoded [132]byte
	copy(encoded[:], first)
	copy(encoded[len(first):], rest)
	coordinateLen := keyLen / 2
	x := new(big.Int).SetBytes(encoded[:coordinateLen])
	y := new(big.Int).SetBytes(encoded[coordinateLen:keyLen])
	if !curve.IsOnCurve(x, y) {
		return false, nil
	}
	digest, err := hashMessage(hash, message)
	if err != nil {
		return false, err
	}
	r := new(big.Int).SetBytes(signature[:len(signature)/2])
	s := new(big.Int).SetBytes(signature[len(signature)/2:])
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, digest, r, s), nil
}

func verifyRSA(hash crypto.Hash, first, rest, message, signature []byte) (bool, error) {
	var encoded [512]byte
	copy(encoded[:], first)
	copy(encoded[len(first):], rest)
	publicKey := rsa.PublicKey{N: new(big.Int).SetBytes(encoded[:len(first)+len(rest)]), E: 65537}
	digest, err := hashMessage(hash, message)
	if err != nil {
		return false, err
	}
	return rsa.VerifyPKCS1v15(&publicKey, hash, digest, signature) == nil, nil
}

func hashMessage(hash crypto.Hash, message []byte) ([]byte, error) {
	switch hash {
	case crypto.SHA256:
		digest := sha256.Sum256(message)
		return digest[:], nil
	case crypto.SHA384:
		digest := sha512.Sum384(message)
		return digest[:], nil
	case crypto.SHA512:
		digest := sha512.Sum512(message)
		return digest[:], nil
	default:
		return nil, ErrUnsupportedSignature
	}
}

var dsaParameters struct {
	once   sync.Once
	params dsa.Parameters
	err    error
}

func verifyDSA(publicKey, message, signature []byte) (bool, error) {
	if len(publicKey) != 128 || len(signature) != 40 {
		return false, nil
	}
	dsaParameters.once.Do(initDSAParameters)
	if dsaParameters.err != nil {
		return false, dsaParameters.err
	}
	digest := sha1.Sum(message)
	public := dsa.PublicKey{Parameters: dsaParameters.params, Y: new(big.Int).SetBytes(publicKey)}
	r := new(big.Int).SetBytes(signature[:20])
	s := new(big.Int).SetBytes(signature[20:])
	return dsa.Verify(&public, digest[:], r, s), nil
}

func initDSAParameters() {
	dsaParameters.params.P, dsaParameters.err = hexInt("9c05b2aa960d9b97b8931963c9cc9e8c3026e9b8ed92fad0a69cc886d5bf8015fcadae31a0ad18fab3f01b00a358de237655c4964afaa2b337e96ad316b9fb1cc564b5aec5b69a9ff6c3e4548707fef8503d91dd8602e867e6d35d2235c1869ce2479c3b9d5401de04e0727fb33d6511285d4cf29538d9e3b6051f5b22cc1c93")
	if dsaParameters.err != nil {
		return
	}
	dsaParameters.params.Q, dsaParameters.err = hexInt("a5dfc28fef4ca1e286744cd8eed9d29d684046b7")
	if dsaParameters.err != nil {
		return
	}
	dsaParameters.params.G, dsaParameters.err = hexInt("0c1f4d27d40093b429e962d7223824e0bbc47e7c832a39236fc683af84889581075ff9082ed32353d4374d7301cda1d23c431f4698599dda02451824ff369752593647cc3ddc197de985e43d136cdcfc6bd5409cd2f450821142a5e6f8eb1c3ab5d0484b8129fcf17bce4f7f33321c3cb3dbb14a905e7b2b3e93be4708cbcc82")
}

func hexInt(encoded string) (*big.Int, error) {
	value, ok := new(big.Int).SetString(encoded, 16)
	if !ok {
		return nil, errMalformedDSAParameter
	}
	return value, nil
}
