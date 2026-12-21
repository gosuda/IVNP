package simnet

import (
	"bytes"
	"crypto/mlkem"
	cryptorand "crypto/rand"
	"testing"
)

func TestPinSessionEntropyTestPinsDRBGAndCryptoRand(t *testing.T) {
	sample := func(seed uint64) (randBytes, dkBytes, sharedSecret, ciphertext []byte) {
		t.Run("sample", func(t *testing.T) {
			restore := PinSessionEntropyTest(t, seed)
			defer restore()

			randBytes = make([]byte, 32)
			if _, err := cryptorand.Read(randBytes); err != nil {
				t.Fatalf("crypto/rand.Read: %v", err)
			}
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				t.Fatalf("mlkem.GenerateKey768: %v", err)
			}
			dkBytes = dk.Bytes()
			sharedSecret, ciphertext = dk.EncapsulationKey().Encapsulate()
		})
		return randBytes, dkBytes, sharedSecret, ciphertext
	}

	r1, dk1, ss1, ct1 := sample(1010)
	r2, dk2, ss2, ct2 := sample(1010)
	if !bytes.Equal(r1, r2) {
		t.Fatal("crypto/rand.Read diverged for identical seed")
	}
	if !bytes.Equal(dk1, dk2) {
		t.Fatal("mlkem.GenerateKey768 (FIPS DRBG) diverged for identical seed")
	}
	if !bytes.Equal(ss1, ss2) || !bytes.Equal(ct1, ct2) {
		t.Fatal("mlkem.Encapsulate (FIPS DRBG) diverged for identical seed")
	}

	r3, dk3, ss3, ct3 := sample(2020)
	if bytes.Equal(r1, r3) || bytes.Equal(dk1, dk3) || bytes.Equal(ss1, ss3) || bytes.Equal(ct1, ct3) {
		t.Fatal("distinct seeds produced identical entropy outputs")
	}
}
