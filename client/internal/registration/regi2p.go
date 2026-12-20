// Package registration generates reg.i2p domain authentication strings and signatures.
package registration

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"

	"gosuda.org/ivnp/internal/ascii"
)

var (
	ErrDomain = errors.New("registration: invalid .i2p domain")
	i2pBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")
)

type Signer func([]byte) ([]byte, error)

// Authentication generates a signed reg.i2p authentication string for domain registration.
func Authentication(domain string, destination []byte, sign Signer) (string, error) {
	domain, err := normalizeDomain(domain)
	if err != nil {
		return "", err
	}
	if len(destination) == 0 || sign == nil {
		return "", ErrDomain
	}
	unsigned := domain + "=" + i2pBase64.EncodeToString(destination)
	signature, err := sign([]byte(unsigned))
	if err != nil {
		return "", err
	}
	if len(signature) == 0 {
		return "", ErrDomain
	}
	return unsigned + "#!sig=" + i2pBase64.EncodeToString(signature), nil
}

// Ed25519Signer creates a Signer function from an Ed25519 seed or private key.
func Ed25519Signer(private []byte) (Signer, error) {
	var key ed25519.PrivateKey
	switch len(private) {
	case ed25519.SeedSize:
		key = ed25519.NewKeyFromSeed(private)
	case ed25519.PrivateKeySize:
		derived := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
		if !bytes.Equal(derived[ed25519.SeedSize:], private[ed25519.SeedSize:]) {
			clear(derived)
			return nil, ErrDomain
		}
		key = derived
	default:
		return nil, ErrDomain
	}
	return func(message []byte) ([]byte, error) { return ed25519.Sign(key, message), nil }, nil
}

func normalizeDomain(domain string) (string, error) {
	domain = ascii.TrimSpace(domain)
	if len(domain) <= len(".i2p") || len(domain) > 255 {
		return "", ErrDomain
	}
	lower, ok := ascii.LowerStrict(domain)
	if !ok {
		return "", ErrDomain
	}
	domain = lower
	if !strings.HasSuffix(domain, ".i2p") {
		return "", ErrDomain
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", ErrDomain
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrDomain
		}
		for i := range len(label) {
			if !validDomainLabelByte(label[i]) {
				return "", ErrDomain
			}
		}
	}
	return domain, nil
}

func validDomainLabelByte(character byte) bool {
	return character == '-' ||
		(character >= 'a' && character <= 'z') ||
		(character >= '0' && character <= '9')
}
