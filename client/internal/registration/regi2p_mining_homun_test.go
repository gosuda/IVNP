package registration

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

func genValidI2PLabel(minLen, maxLen int) homun.Gen[string] {
	const alphaNum = "abcdefghijklmnopqrstuvwxyz0123456789"
	const labelChars = "abcdefghijklmnopqrstuvwxyz0123456789-"
	return homun.Custom(func(s *homun.Source) string {
		n := s.Draw(gen.IntRange(minLen, maxLen))
		if n == 1 {
			return s.Draw(gen.StringFrom(alphaNum, 1, 1))
		}
		first := s.Draw(gen.StringFrom(alphaNum, 1, 1))
		last := s.Draw(gen.StringFrom(alphaNum, 1, 1))
		if n == 2 {
			return first + last
		}
		mid := s.Draw(gen.StringFrom(labelChars, n-2, n-2))
		return first + mid + last
	})
}

func genValidI2PDomain() homun.Gen[string] {
	return homun.Custom(func(s *homun.Source) string {
		labelCount := s.Draw(gen.IntRange(1, 3))
		labels := make([]string, 0, labelCount+1)
		for range labelCount {
			labels = append(labels, s.Draw(genValidI2PLabel(1, 12)))
		}
		labels = append(labels, "i2p")
		return strings.Join(labels, ".")
	})
}

func TestMiningNormalizeDomainRejectsMalformedHostnames(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		var kind string
		var domain string
		t.Choose("malformed_kind",
			homun.Case("empty_label", func(t *homun.T) {
				kind = "empty_label"
				prefix := t.Draw("prefix", genValidI2PLabel(1, 8))
				variant := t.Draw("variant", gen.IntRange(0, 2))
				switch variant {
				case 0:
					domain = "..i2p"
				case 1:
					domain = prefix + "..i2p"
				default:
					domain = "." + prefix + ".i2p"
				}
			}),
			homun.Case("edge_hyphen", func(t *homun.T) {
				kind = "edge_hyphen"
				label := t.Draw("label", genValidI2PLabel(1, 8))
				variant := t.Draw("variant", gen.IntRange(0, 2))
				switch variant {
				case 0:
					domain = "-" + label + ".i2p"
				case 1:
					domain = label + "-.i2p"
				default:
					domain = "-.i2p"
				}
			}),
			homun.Case("label_over_63", func(t *homun.T) {
				kind = "label_over_63"
				n := t.Draw("label_len", gen.IntRange(64, 120))
				domain = strings.Repeat("a", n) + ".i2p"
			}),
			homun.Case("unicode_kelvin_fold", func(t *homun.T) {
				kind = "unicode_kelvin_fold"
				suffix := t.Draw("suffix", genValidI2PLabel(1, 8))
				// U+212A (KELVIN SIGN) lowercases to ASCII 'k' in strings.ToLower.
				domain = "\u212a" + suffix + ".i2p"
			}),
		)
		t.CoverOneOf("kind", 10, kind, "empty_label", "edge_hyphen", "label_over_63", "unicode_kelvin_fold")

		got, err := Authentication(domain, []byte("dest"), func(msg []byte) ([]byte, error) {
			return []byte{1, 2, 3, 4}, nil
		})
		if !errors.Is(err, ErrDomain) {
			t.FailureID("registration:domain:" + kind)
			t.Fatalf("Authentication(%q) succeeded as %q (err=%v), want ErrDomain", domain, got, err)
		}
	}, homun.WithChecks(200), homun.WithMaxFailures(4), homun.WithStrictCoverage())
}

func TestMiningAuthenticationRejectsEmptySignature(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		domain := t.Draw("domain", genValidI2PDomain())
		dest := t.Draw("dest", gen.Bytes(1, 64))
		useNil := t.Draw("use_nil", gen.Bool())
		t.CoverBool("nil_sig", 20, 20, useNil)

		got, err := Authentication(domain, dest, func([]byte) ([]byte, error) {
			if useNil {
				return nil, nil
			}
			return []byte{}, nil
		})
		if err == nil {
			t.FailureID("registration:empty_sig")
			t.Fatalf("Authentication(%q) returned empty signature %q with nil error", domain, got)
		}
	}, homun.WithChecks(100), homun.WithStrictCoverage())
}

func TestMiningEd25519SignerRejectsCorruptedPublicHalf(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := io.ReadFull(t.RandReader(), seed); err != nil {
			t.Fatalf("read seed: %v", err)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		expectedPub := priv.Public().(ed25519.PublicKey)
		tamperIdx := t.Draw("tamper_idx", gen.IntRange(ed25519.SeedSize, ed25519.PrivateKeySize-1))
		priv[tamperIdx] ^= t.Draw("xor_mask", gen.NonZeroByte())

		signer, err := Ed25519Signer(priv)
		if err == nil {
			sig, signErr := signer([]byte("example.i2p=AQID"))
			if signErr != nil {
				t.Fatalf("sign: %v", signErr)
			}
			if !ed25519.Verify(expectedPub, []byte("example.i2p=AQID"), sig) {
				t.FailureID("registration:ed25519_mismatched_pubkey")
				t.Fatalf("Ed25519Signer accepted corrupted 64-byte key (byte %d flipped) and produced unverifiable signature", tamperIdx)
			}
		}
	}, homun.WithChecks(100))
}

func TestMiningEd25519SignerIsolatesCallerPrivateKeyBuffer(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := io.ReadFull(t.RandReader(), seed); err != nil {
			t.Fatalf("read seed: %v", err)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		msg := t.Draw("msg", gen.Bytes(1, 64))

		signer, err := Ed25519Signer(priv)
		if err != nil {
			t.Fatalf("Ed25519Signer: %v", err)
		}
		// Caller wipes sensitive private key material after constructing Signer.
		clear(priv)

		sig, err := signer(msg)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		if !ed25519.Verify(pub, msg, sig) {
			t.FailureID("registration:ed25519_key_alias")
			t.Fatalf("Ed25519Signer aliased caller 64-byte buffer: wiping key corrupted signature")
		}
	}, homun.WithChecks(100))
}

func TestMiningAuthenticationRoundTripAndBase64Diff(t *testing.T) {
	t.Run("RoundTrip", func(t *testing.T) {
		homun.Check(t, func(t *homun.T) {
			seed := make([]byte, ed25519.SeedSize)
			if _, err := io.ReadFull(t.RandReader(), seed); err != nil {
				t.Fatalf("read seed: %v", err)
			}
			priv := ed25519.NewKeyFromSeed(seed)
			pub := priv.Public().(ed25519.PublicKey)

			useSeed := t.Draw("use_seed", gen.Bool())
			uppercase := t.Draw("uppercase", gen.Bool())
			padSpaces := t.Draw("pad_spaces", gen.Bool())
			domain := t.Draw("domain", genValidI2PDomain())
			inputDomain := domain
			if uppercase {
				inputDomain = strings.ToUpper(inputDomain)
			}
			if padSpaces {
				inputDomain = " " + inputDomain + "\t"
			}
			dest := t.Draw("dest", gen.Bytes(1, 387))

			t.CoverBool("use_seed", 25, 25, useSeed)
			t.CoverBool("uppercase", 25, 25, uppercase)
			t.CoverBool("pad_spaces", 25, 25, padSpaces)

			keyBytes := []byte(priv)
			if useSeed {
				keyBytes = seed
			}
			signer, err := Ed25519Signer(keyBytes)
			if err != nil {
				t.Fatalf("Ed25519Signer: %v", err)
			}
			auth, err := Authentication(inputDomain, dest, signer)
			if err != nil {
				t.Fatalf("Authentication(%q): %v", inputDomain, err)
			}
			unsigned, sigB64, ok := strings.Cut(auth, "#!sig=")
			if !ok {
				t.Fatalf("missing #!sig= delimiter in %q", auth)
			}
			gotDomain, destB64, ok := strings.Cut(unsigned, "=")
			if !ok || gotDomain != domain {
				t.Fatalf("domain=%q want=%q auth=%q", gotDomain, domain, auth)
			}
			gotDest, err := i2pBase64.DecodeString(destB64)
			if err != nil || !bytes.Equal(gotDest, dest) {
				t.Fatalf("dest round-trip failed: err=%v len=%d want=%d", err, len(gotDest), len(dest))
			}
			sig, err := i2pBase64.DecodeString(sigB64)
			if err != nil || !ed25519.Verify(pub, []byte(unsigned), sig) {
				t.Fatalf("signature verify failed: err=%v sigLen=%d", err, len(sig))
			}
		}, homun.WithChecks(200), homun.WithStrictCoverage())
	})

	t.Run("Base64Parity", func(t *testing.T) {
		homun.CheckDiff(t, homun.DiffSpec[[]byte, string]{
			Gen:       gen.Bytes(0, 128),
			Reference: func(raw []byte) (string, error) { return foundation.EncodeI2PBase64(raw), nil },
			Candidate: func(raw []byte) (string, error) { return i2pBase64.EncodeToString(raw), nil },
			Equal:     func(a, b string) bool { return a == b },
		}, homun.WithChecks(200))
	})

	t.Run("KeyLengthExhaust", func(t *testing.T) {
		homun.Exhaust(t, func(t *homun.T) {
			keyLen := t.Draw("key_len", gen.OneOf(0, 1, 16, 31, 32, 33, 63, 64, 65, 128))
			raw := make([]byte, keyLen)
			if keyLen == ed25519.PrivateKeySize {
				raw = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
			}
			_, err := Ed25519Signer(raw)
			wantOK := keyLen == ed25519.SeedSize || keyLen == ed25519.PrivateKeySize
			if (err == nil) != wantOK {
				t.Fatalf("Ed25519Signer(len=%d) err=%v wantOK=%t", keyLen, err, wantOK)
			}
		})
	})

	t.Run("RejectsNonI2PDomainsAndInvalidArgs", func(t *testing.T) {
		homun.Exhaust(t, func(t *homun.T) {
			domain := t.Draw("domain", gen.OneOf("", ".i2p", "example.com", "ex_ample.i2p", "a b.i2p", "example.i2p/path", "ex\r\nample.i2p"))
			_, err := Authentication(domain, []byte{1}, func([]byte) ([]byte, error) { return []byte{2}, nil })
			if !errors.Is(err, ErrDomain) {
				t.Fatalf("Authentication(%q) err=%v want ErrDomain", domain, err)
			}
		})
	})
}
