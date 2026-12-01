package vquic

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/chacha20"
)

func TestChaCha20HeaderMaskMatchesRFC9001AndReferenceCipher(t *testing.T) {
	// RFC 9001 Appendix A.5 ChaCha20-Poly1305 Short Header test vector.
	hpHex := "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"
	sampleHex := "5e5cd55c41f69080575d7999c25a5bfb"
	wantHex := "aefefe7d03"

	hpBytes, err := hex.DecodeString(hpHex)
	if err != nil {
		t.Fatal(err)
	}
	sampleBytes, err := hex.DecodeString(sampleHex)
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := hex.DecodeString(wantHex)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	var sample [HeaderSampleBytes]byte
	var want [5]byte
	copy(key[:], hpBytes)
	copy(sample[:], sampleBytes)
	copy(want[:], wantBytes)

	if got := chacha20HeaderMask(key, sample); got != want {
		t.Fatalf("RFC 9001 A.5 mask = %x, want %x", got, want)
	}

	// Differential test across deterministic keys, edge counters (0, 1, max uint32), and samples.
	counters := []uint32{0, 1, 2, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff, 0x12345678}
	for i, counter := range counters {
		var secret [32]byte
		for j := range secret {
			secret[j] = byte(i*37 + j*13 + 5)
		}
		cipher, err := NewChaChaPacketCipher(secret, false)
		if err != nil {
			t.Fatal(err)
		}
		var s [HeaderSampleBytes]byte
		binary.LittleEndian.PutUint32(s[0:4], counter)
		for j := 4; j < HeaderSampleBytes; j++ {
			s[j] = byte(i*19 + j*29 + 3)
		}

		got, err := cipher.HeaderMask(s)
		if err != nil {
			cipher.Wipe()
			t.Fatalf("HeaderMask[%d]: %v", i, err)
		}

		var ref [5]byte
		stream, err := chacha20.NewUnauthenticatedCipher(cipher.hpKey[:], s[4:16])
		if err != nil {
			cipher.Wipe()
			t.Fatal(err)
		}
		stream.SetCounter(counter)
		stream.XORKeyStream(ref[:], ref[:])
		cipher.Wipe()

		if got != ref {
			t.Fatalf("case %d (counter=%#x): got %x, want %x", i, counter, got, ref)
		}
	}
}

func BenchmarkVQUICHeaderMaskChaCha20(b *testing.B) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	cipher, err := NewChaChaPacketCipher(secret, false)
	if err != nil {
		b.Fatal(err)
	}
	defer cipher.Wipe()
	var sample [HeaderSampleBytes]byte
	for i := range sample {
		sample[i] = byte(i*7 + 3)
	}
	var sink [5]byte
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		mask, maskErr := cipher.HeaderMask(sample)
		if maskErr != nil {
			b.Fatal(maskErr)
		}
		sink[0] ^= mask[0]
		sample[0]++
	}
	if sink[0] == 0xff && sample[1] == 0xff {
		b.Log(sink)
	}
}
