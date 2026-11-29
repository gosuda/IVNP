package reseed

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"embed"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"time"

	"gosuda.org/ivnp/foundation"
)

//go:embed certs/*.crt
var certificates embed.FS

var (
	ErrDefaultSigners    = errors.New("reseed: embedded signer set is invalid")
	ErrSignerCertificate = errors.New("reseed: invalid signer certificate")
)

type parsedEmbeddedSU3Signer struct {
	fileName string
	name     string
	signer   SU3Signer
	err      error
}

var embeddedSU3Signers = sync.OnceValues(func() ([]parsedEmbeddedSU3Signer, error) {
	entries, err := fs.ReadDir(certificates, "certs")
	if err != nil {
		return nil, fmt.Errorf("%w: read embedded certificates: %v", ErrDefaultSigners, err)
	}
	parsed := make([]parsedEmbeddedSU3Signer, 0, len(entries))
	for _, entry := range entries {
		contents, readErr := fs.ReadFile(certificates, "certs/"+entry.Name())
		if readErr != nil {
			return nil, fmt.Errorf("%w: read embedded certificate %q: %v", ErrDefaultSigners, entry.Name(), readErr)
		}
		name, signer, parseErr := parseSU3SignerCertificateStructure(contents)
		parsed = append(parsed, parsedEmbeddedSU3Signer{
			fileName: entry.Name(),
			name:     name,
			signer:   signer,
			err:      parseErr,
		})
	}
	return parsed, nil
})

// DefaultSU3Signers returns the embedded set of trusted reseed signer certificates.
func DefaultSU3Signers() (map[string]SU3Signer, error) {
	return DefaultSU3SignersAt(time.Now())
}

// DefaultSU3SignersAt returns the trusted reseed signers valid at the given time.
// Embedded certificates that are invalid or outside their validity window are
// skipped; it fails only when no embedded signer is valid.
func DefaultSU3SignersAt(now time.Time) (map[string]SU3Signer, error) {
	signers, _, err := LoadDefaultSU3Signers(now)
	return signers, err
}

// LoadDefaultSU3Signers is DefaultSU3SignersAt that also reports each skipped
// embedded certificate so callers can log it.
func LoadDefaultSU3Signers(now time.Time) (signers map[string]SU3Signer, skipped []error, err error) {
	parsed, err := embeddedSU3Signers()
	if err != nil {
		return nil, nil, err
	}
	signers = make(map[string]SU3Signer, len(parsed))
	for _, entry := range parsed {
		if entry.err != nil {
			skipped = append(skipped, fmt.Errorf("embedded certificate %q: %w", entry.fileName, entry.err))
			continue
		}
		if now.Before(entry.signer.NotBefore) || now.After(entry.signer.NotAfter) {
			skipped = append(skipped, fmt.Errorf("embedded certificate %q: %w: unsupported or inactive certificate %q", entry.fileName, ErrSignerCertificate, entry.name))
			continue
		}
		if _, exists := signers[entry.name]; exists {
			return nil, nil, fmt.Errorf("%w: duplicate embedded signer %q", ErrDefaultSigners, entry.name)
		}
		signers[entry.name] = SU3Signer{
			SigningType: entry.signer.SigningType,
			PublicKey:   bytes.Clone(entry.signer.PublicKey),
			NotBefore:   entry.signer.NotBefore,
			NotAfter:    entry.signer.NotAfter,
		}
	}
	if len(signers) == 0 {
		return nil, skipped, fmt.Errorf("%w: no embedded certificate is valid: %w", ErrDefaultSigners, errors.Join(skipped...))
	}
	return signers, skipped, nil
}

func parseSU3SignerCertificateStructure(pemBytes []byte) (string, SU3Signer, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || block.Type != "CERTIFICATE" {
		return "", SU3Signer{}, fmt.Errorf("%w: invalid PEM certificate block", ErrSignerCertificate)
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", SU3Signer{}, fmt.Errorf("%w: parse certificate: %v", ErrSignerCertificate, err)
	}
	publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	rejected := !ok || publicKey.E != 65537 || publicKey.N.BitLen() != 4096 ||
		certificate.Subject.CommonName == "" ||
		certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0
	if rejected {
		return "", SU3Signer{}, fmt.Errorf("%w: unsupported or inactive certificate %q", ErrSignerCertificate, certificate.Subject.CommonName)
	}
	return certificate.Subject.CommonName, SU3Signer{
		SigningType: foundation.SigningRSASHA512_4096,
		PublicKey:   publicKey.N.FillBytes(make([]byte, 512)),
		NotBefore:   certificate.NotBefore,
		NotAfter:    certificate.NotAfter,
	}, nil
}

// ParseSU3SignerCertificate parses and validates one PEM-encoded RSA-4096 SU3
// signer certificate at the given reference time.
func ParseSU3SignerCertificate(pemBytes []byte, now time.Time) (string, SU3Signer, error) {
	name, signer, err := parseSU3SignerCertificateStructure(pemBytes)
	if err != nil {
		return "", SU3Signer{}, err
	}
	if now.Before(signer.NotBefore) || now.After(signer.NotAfter) {
		return "", SU3Signer{}, fmt.Errorf("%w: unsupported or inactive certificate %q", ErrSignerCertificate, name)
	}
	return name, signer, nil
}

// MergeSU3Signers returns a copy of base with additional PEM-encoded signer
// certificates merged by Subject CommonName.
func MergeSU3Signers(base map[string]SU3Signer, pemCerts [][]byte, now time.Time) (map[string]SU3Signer, error) {
	merged := make(map[string]SU3Signer, len(base)+len(pemCerts))
	for name, signer := range base {
		merged[name] = signer
	}
	for index, raw := range pemCerts {
		name, signer, err := ParseSU3SignerCertificate(raw, now)
		if err != nil {
			return nil, fmt.Errorf("trusted certificate %d: %w", index, err)
		}
		merged[name] = signer
	}
	return merged, nil
}
