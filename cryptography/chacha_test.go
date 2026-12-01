package cryptography

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestChaCha20Poly1305UsesCallerBuffers(t *testing.T) {
	key := make([]byte, ChaChaKeySize)
	nonce := make([]byte, ChaChaNonceSize)
	for i := range key {
		key[i] = byte(i)
	}
	for i := range nonce {
		nonce[i] = byte(i + 32)
	}
	cipherState, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("i2p transport frame")
	sealedStorage := make([]byte, len(plaintext)+ChaChaTagSize)
	sealed, err := cipherState.SealTo(sealedStorage, nonce, plaintext, []byte("header"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != len(sealedStorage) || &sealed[0] != &sealedStorage[0] {
		t.Fatalf("SealTo did not retain caller storage")
	}
	openedStorage := make([]byte, len(plaintext))
	opened, err := cipherState.OpenTo(openedStorage, nonce, sealed, []byte("header"))
	if err != nil || !bytes.Equal(opened, plaintext) || &opened[0] != &openedStorage[0] {
		t.Fatalf("OpenTo() = %q, %v", opened, err)
	}
	if _, err := cipherState.SealTo(sealedStorage[:len(sealedStorage)-1], nonce, plaintext, nil); !errors.Is(err, ErrDestination) {
		t.Fatalf("short output error = %v", err)
	}
}

func TestDirectChaCha20Poly1305MatchesRetainedCipher(t *testing.T) {
	key := bytes.Repeat([]byte{3}, ChaChaKeySize)
	nonce := bytes.Repeat([]byte{4}, ChaChaNonceSize)
	plaintext := bytes.Repeat([]byte{5}, 37)
	aad := bytes.Repeat([]byte{6}, 19)
	state, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	want, err := state.SealTo(make([]byte, len(plaintext)+ChaChaTagSize), nonce, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := SealChaCha20Poly1305To(make([]byte, len(plaintext)+ChaChaTagSize), key, nonce, plaintext, aad)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("direct seal mismatch: %x / %x, %v", got, want, err)
	}
	opened, err := OpenChaCha20Poly1305To(make([]byte, len(plaintext)), key, nonce, got, aad)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("direct open = %x, %v", opened, err)
	}
	got[len(got)-1] ^= 1
	if _, err = OpenChaCha20Poly1305To(make([]byte, len(plaintext)), key, nonce, got, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered direct open = %v", err)
	}
	sealedBuf := make([]byte, len(plaintext)+ChaChaTagSize)
	openedBuf := make([]byte, len(plaintext))
	if allocs := testing.AllocsPerRun(100, func() {
		sealed, sealErr := SealChaCha20Poly1305To(sealedBuf, key, nonce, plaintext, aad)
		if sealErr != nil {
			t.Fatal(sealErr)
		}
		if _, openErr := OpenChaCha20Poly1305To(openedBuf, key, nonce, sealed, aad); openErr != nil {
			t.Fatal(openErr)
		}
	}); allocs != 0 {
		t.Fatalf("SealChaCha20Poly1305To+OpenChaCha20Poly1305To allocs = %v, want 0", allocs)
	}
}

func TestChaCha20LengthValidation(t *testing.T) {
	if _, err := NewChaCha20Poly1305(nil); !errors.Is(err, ErrKeyLength) {
		t.Fatalf("NewChaCha20Poly1305(nil) = %v", err)
	}
	key := make([]byte, ChaChaKeySize)
	state, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := state.SealTo(make([]byte, ChaChaTagSize), nil, nil, nil); !errors.Is(err, ErrNonceLength) {
		t.Fatalf("bad nonce error = %v", err)
	}
	nonce := make([]byte, ChaChaNonceSize)
	for _, shortDst := range [][]byte{nil, make([]byte, ChaChaTagSize-1)} {
		if _, err := state.SealTo(shortDst, nonce, nil, nil); !errors.Is(err, ErrDestination) {
			t.Fatalf("SealTo(len(dst)=%d) = %v, want ErrDestination", len(shortDst), err)
		}
		if _, err := SealChaCha20Poly1305To(shortDst, key, nonce, nil, nil); !errors.Is(err, ErrDestination) {
			t.Fatalf("SealChaCha20Poly1305To(len(dst)=%d) = %v, want ErrDestination", len(shortDst), err)
		}
	}
	if _, err := state.SealTo(make([]byte, ChaChaTagSize), nonce, []byte{1}, nil); !errors.Is(err, ErrDestination) {
		t.Fatalf("SealTo(dst=tagSize, plain=1) = %v, want ErrDestination", err)
	}
	if _, err := SealChaCha20Poly1305To(make([]byte, ChaChaTagSize), key, nonce, []byte{1}, nil); !errors.Is(err, ErrDestination) {
		t.Fatalf("SealChaCha20Poly1305To(dst=tagSize, plain=1) = %v, want ErrDestination", err)
	}
}

func TestI2PRawChaCha20StartsAtCounterOne(t *testing.T) {
	key := make([]byte, ChaChaKeySize)
	for index := range key {
		key[index] = byte(index)
	}
	nonce, err := hex.DecodeString("000000090000004a00000000")
	if err != nil {
		t.Fatal(err)
	}
	stream, err := NewChaCha20Stream(key, nonce)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 16)
	stream.XORKeyStream(got, got)
	want, err := hex.DecodeString("10f1e7e4d13b5915500fdd1fa32071c4")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("I2P raw ChaCha20 block = %x, want %x", got, want)
	}
}

func TestXORChaCha20StreamMatchesNewChaCha20Stream(t *testing.T) {
	key := make([]byte, ChaChaKeySize)
	for index := range key {
		key[index] = byte(index)
	}
	nonce, err := hex.DecodeString("000000090000004a00000000")
	if err != nil {
		t.Fatal(err)
	}
	src := make([]byte, 218)
	for index := range src {
		src[index] = byte(index*7 + 3)
	}
	stream, err := NewChaCha20Stream(key, nonce)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, len(src))
	stream.XORKeyStream(want, src)

	got := make([]byte, len(src))
	if err = XORChaCha20Stream(got, src, key, nonce); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("XORChaCha20Stream out-of-place = %x, want %x", got, want)
	}

	inPlace := append([]byte(nil), src...)
	if err = XORChaCha20Stream(inPlace, inPlace, key, nonce); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(inPlace, want) {
		t.Fatalf("XORChaCha20Stream in-place = %x, want %x", inPlace, want)
	}
	if err = XORChaCha20Stream(inPlace, inPlace, key, nonce); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(inPlace, src) {
		t.Fatal("XORChaCha20Stream is not reversible")
	}

	if err = XORChaCha20Stream(nil, nil, key, nonce); err != nil {
		t.Fatalf("XORChaCha20Stream empty = %v", err)
	}
	if err = XORChaCha20Stream(got, src, key[:ChaChaKeySize-1], nonce); !errors.Is(err, ErrKeyLength) {
		t.Fatalf("short key error = %v, want %v", err, ErrKeyLength)
	}
	if err = XORChaCha20Stream(got, src, key, nonce[:ChaChaNonceSize-1]); !errors.Is(err, ErrNonceLength) {
		t.Fatalf("short nonce error = %v, want %v", err, ErrNonceLength)
	}
	if err = XORChaCha20Stream(got[:len(src)-1], src, key, nonce); !errors.Is(err, ErrDestination) {
		t.Fatalf("short dst error = %v, want %v", err, ErrDestination)
	}

	if allocs := testing.AllocsPerRun(100, func() {
		if xorErr := XORChaCha20Stream(got, src, key, nonce); xorErr != nil {
			t.Fatal(xorErr)
		}
	}); allocs != 0 {
		t.Fatalf("XORChaCha20Stream allocs = %v, want 0", allocs)
	}
}

func TestChaChaReleaseZeroizesAndRejectsUse(t *testing.T) {
	key := bytes.Repeat([]byte{1}, ChaChaKeySize)
	state, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	state.ReleaseSensitive()
	state.ReleaseSensitive()
	if state.key != [ChaChaKeySize]byte{} || !state.released {
		t.Fatal("released cipher retained key")
	}
	if _, err := state.SealTo(make([]byte, ChaChaTagSize), make([]byte, ChaChaNonceSize), nil, nil); !errors.Is(err, ErrSensitiveReleased) {
		t.Fatalf("SealTo after release = %v", err)
	}
}

func BenchmarkChaChaSealTo(b *testing.B) {
	state, err := NewChaCha20Poly1305(make([]byte, ChaChaKeySize))
	if err != nil {
		b.Fatal(err)
	}
	var nonce [ChaChaNonceSize]byte
	plaintext := make([]byte, 1024)
	dst := make([]byte, len(plaintext)+ChaChaTagSize)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := state.SealTo(dst, nonce[:], plaintext, nil); err != nil {
			b.Fatal(err)
		}
		nonce[len(nonce)-1]++
	}
}

func BenchmarkXORChaCha20Stream(b *testing.B) {
	var key [ChaChaKeySize]byte
	var nonce [ChaChaNonceSize]byte
	var record [218]byte
	b.ReportAllocs()
	for b.Loop() {
		if err := XORChaCha20Stream(record[:], record[:], key[:], nonce[:]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealChaCha20Poly1305To(b *testing.B) {
	var key [ChaChaKeySize]byte
	var nonce [ChaChaNonceSize]byte
	plaintext := make([]byte, 202)
	aad := make([]byte, 32)
	dst := make([]byte, len(plaintext)+ChaChaTagSize)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := SealChaCha20Poly1305To(dst, key[:], nonce[:], plaintext, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpenChaCha20Poly1305To(b *testing.B) {
	var key [ChaChaKeySize]byte
	var nonce [ChaChaNonceSize]byte
	plaintext := make([]byte, 202)
	aad := make([]byte, 32)
	ciphertext := make([]byte, len(plaintext)+ChaChaTagSize)
	if _, err := SealChaCha20Poly1305To(ciphertext, key[:], nonce[:], plaintext, aad); err != nil {
		b.Fatal(err)
	}
	dst := make([]byte, len(plaintext))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := OpenChaCha20Poly1305To(dst, key[:], nonce[:], ciphertext, aad); err != nil {
			b.Fatal(err)
		}
	}
}
