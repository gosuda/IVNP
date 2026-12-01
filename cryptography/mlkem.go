package cryptography

import (
	"crypto/mlkem"
	"crypto/rand"
	"errors"
)

const (
	// MLKEM768X25519 and MLKEM1024X25519 are I2P LeaseSet2 crypto type identifiers
	// for hybrid post-quantum key encapsulation.
	MLKEM768X25519  uint16 = 6
	MLKEM1024X25519 uint16 = 7
)

var (
	ErrMLKEM            = errors.New("cryptx: invalid ML-KEM input")
	ErrMLKEMUnsupported = errors.New("cryptx: unsupported ML-KEM parameter set")
)

// MLKEMParameters holds key and ciphertext sizes for hybrid ECIES handshakes.
type MLKEMParameters struct {
	CryptoType      uint16
	PublicKeySize   int
	CiphertextSize  int
	NoiseIdentifier string
}

// Parameters returns handshake parameters for registered ML-KEM types.
func Parameters(cryptoType uint16) (MLKEMParameters, bool) {
	switch cryptoType {
	case MLKEM768X25519:
		return MLKEMParameters{CryptoType: cryptoType, PublicKeySize: mlkem.EncapsulationKeySize768, CiphertextSize: mlkem.CiphertextSize768, NoiseIdentifier: "Noise_IKhfselg2_25519+MLKEM768_ChaChaPoly_SHA256"}, true
	case MLKEM1024X25519:
		return MLKEMParameters{CryptoType: cryptoType, PublicKeySize: mlkem.EncapsulationKeySize1024, CiphertextSize: mlkem.CiphertextSize1024, NoiseIdentifier: "Noise_IKhfselg2_25519+MLKEM1024_ChaChaPoly_SHA256"}, true
	default:
		return MLKEMParameters{}, false
	}
}

// MLKEMPublicKey holds an encoded FIPS-203 public key along with its validated
// encapsulation key handle so Encapsulate avoids re-parsing on each call.
type MLKEMPublicKey struct {
	cryptoType uint16
	bytes      []byte
	ek768      *mlkem.EncapsulationKey768
	ek1024     *mlkem.EncapsulationKey1024
}

func (k MLKEMPublicKey) CryptoType() uint16 { return k.cryptoType }
func (k MLKEMPublicKey) Bytes() []byte      { return append([]byte(nil), k.bytes...) }

// NewMLKEMPublicKey parses and validates an encoded ML-KEM public key.
func NewMLKEMPublicKey(cryptoType uint16, encoded []byte) (MLKEMPublicKey, error) {
	params, known := Parameters(cryptoType)
	if !known {
		return MLKEMPublicKey{}, ErrMLKEMUnsupported
	}
	if len(encoded) != params.PublicKeySize {
		return MLKEMPublicKey{}, ErrMLKEM
	}
	switch cryptoType {
	case MLKEM768X25519:
		ek, err := mlkem.NewEncapsulationKey768(encoded)
		if err != nil {
			return MLKEMPublicKey{}, ErrMLKEM
		}
		return MLKEMPublicKey{
			cryptoType: cryptoType,
			bytes:      append([]byte(nil), encoded...),
			ek768:      ek,
		}, nil
	case MLKEM1024X25519:
		ek, err := mlkem.NewEncapsulationKey1024(encoded)
		if err != nil {
			return MLKEMPublicKey{}, ErrMLKEM
		}
		return MLKEMPublicKey{
			cryptoType: cryptoType,
			bytes:      append([]byte(nil), encoded...),
			ek1024:     ek,
		}, nil
	default:
		return MLKEMPublicKey{}, ErrMLKEMUnsupported
	}
}

// MLKEMPrivateKey stores the seed and pre-expanded decapsulation key handle.
// ReleaseSensitive zeroes the seed and drops the expanded key reference.
type MLKEMPrivateKey struct {
	cryptoType uint16
	seed       [mlkem.SeedSize]byte
	dk768      *mlkem.DecapsulationKey768
	dk1024     *mlkem.DecapsulationKey1024
	released   bool
}

var _ Sensitive = (*MLKEMPrivateKey)(nil)

func (k *MLKEMPrivateKey) CryptoType() uint16 {
	if k == nil {
		return 0
	}
	return k.cryptoType
}

// GenerateMLKEM generates an ephemeral ML-KEM keypair for hybrid handshakes.
func GenerateMLKEM(cryptoType uint16) (MLKEMPublicKey, *MLKEMPrivateKey, error) {
	if _, known := Parameters(cryptoType); !known {
		return MLKEMPublicKey{}, nil, ErrMLKEMUnsupported
	}
	private := new(MLKEMPrivateKey)
	private.cryptoType = cryptoType
	if _, err := rand.Read(private.seed[:]); err != nil {
		private.ReleaseSensitive()
		return MLKEMPublicKey{}, nil, err
	}
	switch cryptoType {
	case MLKEM768X25519:
		dk, err := mlkem.NewDecapsulationKey768(private.seed[:])
		if err != nil {
			private.ReleaseSensitive()
			return MLKEMPublicKey{}, nil, err
		}
		private.dk768 = dk
		// Leave ek768 nil so dk.EncapsulationKey() stays on the stack;
		// keypair generators transmit public.Bytes() and do not encapsulate to themselves.
		return MLKEMPublicKey{
			cryptoType: cryptoType,
			bytes:      dk.EncapsulationKey().Bytes(),
		}, private, nil
	case MLKEM1024X25519:
		dk, err := mlkem.NewDecapsulationKey1024(private.seed[:])
		if err != nil {
			private.ReleaseSensitive()
			return MLKEMPublicKey{}, nil, err
		}
		private.dk1024 = dk
		return MLKEMPublicKey{
			cryptoType: cryptoType,
			bytes:      dk.EncapsulationKey().Bytes(),
		}, private, nil
	default:
		private.ReleaseSensitive()
		return MLKEMPublicKey{}, nil, ErrMLKEMUnsupported
	}
}

// Encapsulate generates a shared secret and ciphertext for the recipient's public key.
func Encapsulate(public MLKEMPublicKey) ([mlkem.SharedKeySize]byte, []byte, error) {
	var shared [mlkem.SharedKeySize]byte
	switch public.cryptoType {
	case MLKEM768X25519:
		key := public.ek768
		if key == nil {
			var err error
			key, err = mlkem.NewEncapsulationKey768(public.bytes)
			if err != nil {
				return shared, nil, ErrMLKEM
			}
		}
		secret, ciphertext := key.Encapsulate()
		copy(shared[:], secret)
		clear(secret)
		return shared, ciphertext, nil
	case MLKEM1024X25519:
		key := public.ek1024
		if key == nil {
			var err error
			key, err = mlkem.NewEncapsulationKey1024(public.bytes)
			if err != nil {
				return shared, nil, ErrMLKEM
			}
		}
		secret, ciphertext := key.Encapsulate()
		copy(shared[:], secret)
		clear(secret)
		return shared, ciphertext, nil
	default:
		return shared, nil, ErrMLKEMUnsupported
	}
}

// Decapsulate decapsulates a ciphertext using the cached decapsulation key to
// derive the shared secret.
func (k *MLKEMPrivateKey) Decapsulate(ciphertext []byte) ([mlkem.SharedKeySize]byte, error) {
	var shared [mlkem.SharedKeySize]byte
	if k == nil || k.released {
		return shared, ErrSensitiveReleased
	}
	params, known := Parameters(k.cryptoType)
	if !known {
		return shared, ErrMLKEMUnsupported
	}
	if len(ciphertext) != params.CiphertextSize {
		return shared, ErrMLKEM
	}
	var secret []byte
	var err error
	switch k.cryptoType {
	case MLKEM768X25519:
		key := k.dk768
		if key == nil {
			var keyErr error
			key, keyErr = mlkem.NewDecapsulationKey768(k.seed[:])
			if keyErr != nil {
				return shared, ErrMLKEM
			}
		}
		secret, err = key.Decapsulate(ciphertext)
	case MLKEM1024X25519:
		key := k.dk1024
		if key == nil {
			var keyErr error
			key, keyErr = mlkem.NewDecapsulationKey1024(k.seed[:])
			if keyErr != nil {
				return shared, ErrMLKEM
			}
		}
		secret, err = key.Decapsulate(ciphertext)
	}
	if err != nil || len(secret) != len(shared) {
		clear(secret)
		return shared, ErrMLKEM
	}
	copy(shared[:], secret)
	clear(secret)
	return shared, nil
}

// ReleaseSensitive zeroes the private seed, drops the cached decapsulation key,
// and marks the key as released.
func (k *MLKEMPrivateKey) ReleaseSensitive() {
	if k == nil || k.released {
		return
	}
	clear(k.seed[:])
	k.dk768 = nil
	k.dk1024 = nil
	k.cryptoType = 0
	k.released = true
}
