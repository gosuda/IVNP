//go:build !race

package cryptography

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
)

func TestCryptographyZeroAllocGuard(t *testing.T) {
	t.Run("X25519InitECDHPublicKey", func(t *testing.T) {
		var scalarA, scalarB [32]byte
		for i := range 32 {
			scalarA[i] = byte(i + 1)
			scalarB[i] = byte(0x80 + i)
		}
		var peerKey X25519PrivateKey
		if err := InitX25519PrivateKey(&peerKey, scalarB[:]); err != nil {
			t.Fatal(err)
		}
		var peerPub [32]byte
		if err := peerKey.PublicKey(&peerPub); err != nil {
			t.Fatal(err)
		}
		peerKey.ReleaseSensitive()

		var local X25519PrivateKey
		var pub, shared [32]byte
		allocs := testing.AllocsPerRun(100, func() {
			if err := InitX25519PrivateKey(&local, scalarA[:]); err != nil {
				t.Fatal(err)
			}
			if err := local.PublicKey(&pub); err != nil {
				t.Fatal(err)
			}
			if err := local.ECDH(&shared, peerPub[:]); err != nil {
				t.Fatal(err)
			}
			local.ReleaseSensitive()
		})
		if allocs != 0 {
			t.Fatalf("X25519 Init+PublicKey+ECDH allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("Elligator2EncodeDecodeGenerateRaw", func(t *testing.T) {
		eligiblePub, err := hex.DecodeString("04d44290d13100b2c25290c9343d70c12ed4813487a07ac1176daa5925e7975e")
		if err != nil {
			t.Fatal(err)
		}
		encodedRep, err := hex.DecodeString("66665895c5bc6e44ba8d65fd9307092e3244bf2c18877832bd568cb3a2d38a12")
		if err != nil {
			t.Fatal(err)
		}
		var outRep, outPub [32]byte

		encAllocs := testing.AllocsPerRun(100, func() {
			ok, encErr := EncodeElligator2(outRep[:], eligiblePub, rand.Reader)
			if encErr != nil || !ok {
				t.Fatalf("EncodeElligator2: ok=%t err=%v", ok, encErr)
			}
		})
		if encAllocs != 0 {
			t.Fatalf("EncodeElligator2 allocs/run = %.2f, want 0", encAllocs)
		}

		decAllocs := testing.AllocsPerRun(100, func() {
			if decErr := DecodeElligator2(outPub[:], encodedRep); decErr != nil {
				t.Fatalf("DecodeElligator2: %v", decErr)
			}
		})
		if decAllocs != 0 {
			t.Fatalf("DecodeElligator2 allocs/run = %.2f, want 0", decAllocs)
		}

		genAllocs := testing.AllocsPerRun(50, func() {
			if _, _, _, genErr := GenerateElligator2X25519Raw(rand.Reader); genErr != nil {
				t.Fatalf("GenerateElligator2X25519Raw: %v", genErr)
			}
		})
		if genAllocs != 0 {
			t.Fatalf("GenerateElligator2X25519Raw allocs/run = %.2f, want 0", genAllocs)
		}
	})

	t.Run("ElGamalDecrypt", func(t *testing.T) {
		public, private, err := GenerateElGamalKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		ciphertext, err := EncryptElGamal(make([]byte, ElGamalCiphertextSize), public, make([]byte, ElGamalPlaintextSize))
		if err != nil {
			t.Fatal(err)
		}
		dst := make([]byte, ElGamalPlaintextSize)
		// Warm up sync.OnceValues modulus.
		if _, err := DecryptElGamal(dst, private, ciphertext); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(5, func() {
			if _, decErr := DecryptElGamal(dst, private, ciphertext); decErr != nil {
				t.Fatal(decErr)
			}
		})
		if allocs != 0 {
			t.Fatalf("DecryptElGamal allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("ChaCha20Poly1305AndStream", func(t *testing.T) {
		var key [ChaChaKeySize]byte
		var nonce [ChaChaNonceSize]byte
		for i := range key {
			key[i] = byte(i + 1)
		}
		nonce[4] = 7
		plaintext := make([]byte, 256)
		aad := make([]byte, 16)
		sealedBuf := make([]byte, len(plaintext)+ChaChaTagSize)
		openedBuf := make([]byte, len(plaintext))
		streamOut := make([]byte, len(plaintext))

		aeadAllocs := testing.AllocsPerRun(100, func() {
			sealed, sealErr := SealChaCha20Poly1305To(sealedBuf, key[:], nonce[:], plaintext, aad)
			if sealErr != nil {
				t.Fatal(sealErr)
			}
			if _, openErr := OpenChaCha20Poly1305To(openedBuf, key[:], nonce[:], sealed, aad); openErr != nil {
				t.Fatal(openErr)
			}
		})
		if aeadAllocs != 0 {
			t.Fatalf("SealChaCha20Poly1305To+OpenChaCha20Poly1305To allocs/run = %.2f, want 0", aeadAllocs)
		}

		streamAllocs := testing.AllocsPerRun(100, func() {
			if xorErr := XORChaCha20Stream(streamOut, plaintext, key[:], nonce[:]); xorErr != nil {
				t.Fatal(xorErr)
			}
		})
		if streamAllocs != 0 {
			t.Fatalf("XORChaCha20Stream allocs/run = %.2f, want 0", streamAllocs)
		}
	})
}
