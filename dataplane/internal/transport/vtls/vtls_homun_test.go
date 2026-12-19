package vtls

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

func TestVTLSTrafficCipherBoundsInnerTypeAndFailedOpenNonce(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		suite := t.Draw("suite", gen.OneOf(veil.CipherSuiteAES128GCM, veil.CipherSuiteChaCha20Poly1305))
		secret := t.Draw("secret", gen.Bytes32())
		defer clear(secret[:])

		sendCipher, err := newTrafficCipher(suite, secret)
		if err != nil {
			t.Fatalf("newTrafficCipher(send): %v", err)
		}
		defer sendCipher.Wipe()
		recvCipher, err := newTrafficCipher(suite, secret)
		if err != nil {
			t.Fatalf("newTrafficCipher(recv): %v", err)
		}
		defer recvCipher.Wipe()

		chosen := t.Choose("mode",
			homun.Case("seal_overflow", func(t *homun.T) {
				// Extreme padLen values must return ErrRecord rather than overflowing int and panicking.
				plain := t.Draw("plain", gen.Bytes(0, 32))
				padLen := t.Draw("pad_len", gen.OneOf(
					math.MaxInt,
					math.MaxInt-1,
					math.MaxInt-len(plain),
					-1,
					maxRecordPlaintext,
				))
				t.FailureID("vtls:seal_pad_overflow")
				if _, sealErr := sendCipher.SealRecord(nil, veil.TLSRecordApplicationData, plain, padLen); !errors.Is(sealErr, ErrRecord) {
					t.Fatalf("SealRecord(plainLen=%d, padLen=%d) err = %v, want ErrRecord", len(plain), padLen, sealErr)
				}
			}),
			homun.Case("inplace_overflow", func(t *homun.T) {
				// Extreme plainLen values must return ErrRecord rather than overflowing int and panicking.
				plainLen := t.Draw("plain_len", gen.OneOf(math.MaxInt, math.MaxInt-1, -1, maxRecordPlaintext))
				var buf [64]byte
				t.FailureID("vtls:inplace_plain_overflow")
				if _, sealErr := sendCipher.SealRecordInPlace(buf[:], plainLen, veil.TLSRecordApplicationData); !errors.Is(sealErr, ErrRecord) {
					t.Fatalf("SealRecordInPlace(plainLen=%d) err = %v, want ErrRecord", plainLen, sealErr)
				}
			}),
			homun.Case("inner_type_zero", func(t *homun.T) {
				// RFC 8446 forbids innerType == 0 (zero bytes are trailing padding).
				// Accepting innerType == 0 allows plaintext bytes to spoof the decrypted inner content type.
				plain := t.Draw("plain", gen.Bytes(1, 32))
				inPlace := t.Draw("in_place", gen.Bool())
				t.FailureID("vtls:inner_type_zero_spoof")
				var (
					rec     []byte
					sealErr error
				)
				if inPlace {
					buf := make([]byte, tlsRecordHeaderLen+len(plain)+1+aeadTagLen)
					copy(buf[tlsRecordHeaderLen:], plain)
					rec, sealErr = sendCipher.SealRecordInPlace(buf, len(plain), 0)
				} else {
					rec, sealErr = sendCipher.SealRecord(nil, 0, plain, 0)
				}
				if sealErr == nil {
					var hdr [tlsRecordHeaderLen]byte
					copy(hdr[:], rec[:tlsRecordHeaderLen])
					gotType, gotPlain, openErr := recvCipher.OpenRecord(hdr, append([]byte(nil), rec[tlsRecordHeaderLen:]...))
					t.Fatalf("innerType=0 accepted by seal (inPlace=%t) and decrypted as innerType=%#x plain=%x (openErr=%v)",
						inPlace, gotType, gotPlain, openErr)
				}
			}),
			homun.Case("failed_open_nonce", func(t *homun.T) {
				// Failed OpenRecord on tampered ciphertext must NOT advance receiver seq,
				// so a subsequent authentic record at the same seq still decrypts cleanly.
				plain := t.Draw("plain", gen.Bytes(1, 64))
				rec, sealErr := sendCipher.SealRecord(nil, veil.TLSRecordApplicationData, plain, 0)
				if sealErr != nil {
					t.Fatalf("SealRecord: %v", sealErr)
				}
				var hdr [tlsRecordHeaderLen]byte
				copy(hdr[:], rec[:tlsRecordHeaderLen])
				tampered := t.Draw("tampered", gen.FlipBit(rec[tlsRecordHeaderLen:]))
				if _, _, openErr := recvCipher.OpenRecord(hdr, tampered); !errors.Is(openErr, ErrRecord) {
					t.Fatalf("tampered OpenRecord err = %v, want ErrRecord", openErr)
				}
				t.FailureID("vtls:failed_open_advances_seq")
				gotType, gotPlain, openErr := recvCipher.OpenRecord(hdr, append([]byte(nil), rec[tlsRecordHeaderLen:]...))
				if openErr != nil || gotType != veil.TLSRecordApplicationData || !bytes.Equal(gotPlain, plain) {
					t.Fatalf("valid record after failed OpenRecord failed: type=%#x plain=%x err=%v", gotType, gotPlain, openErr)
				}
			}),
		)
		t.CoverOneOf("mode", 15, chosen, "seal_overflow", "inplace_overflow", "inner_type_zero", "failed_open_nonce")
	}, homun.WithChecks(200), homun.WithSwarm(), homun.WithMaxFailures(4), homun.WithStrictCoverage())
}
