//go:build !race

package tunnel

import (
	"testing"
)

func TestTunnelZeroAllocGuard(t *testing.T) {
	var layerKey, ivKey [32]byte
	for i := range 32 {
		layerKey[i] = byte(i + 1)
		ivKey[i] = byte(0x80 + i)
	}
	enc, err := NewLayerEncryptor(layerKey[:], ivKey[:])
	if err != nil {
		t.Fatal(err)
	}
	defer enc.ReleaseSensitive()
	dec, err := NewLayerDecryptor(layerKey[:], ivKey[:])
	if err != nil {
		t.Fatal(err)
	}
	defer dec.ReleaseSensitive()

	var block [LayerPayloadSize]byte
	for i := range block {
		block[i] = byte(i * 17)
	}

	// Warm up inline CBC slots once before enforcing 0 allocs/run.
	if err := enc.Transform(block[:], block[:]); err != nil {
		t.Fatal(err)
	}
	if err := dec.Transform(block[:], block[:]); err != nil {
		t.Fatal(err)
	}

	encAllocs := testing.AllocsPerRun(100, func() {
		if tErr := enc.Transform(block[:], block[:]); tErr != nil {
			t.Fatal(tErr)
		}
	})
	if encAllocs != 0 {
		t.Fatalf("LayerCipher encrypt in-place allocs/run = %.2f, want 0", encAllocs)
	}

	decAllocs := testing.AllocsPerRun(100, func() {
		if tErr := dec.Transform(block[:], block[:]); tErr != nil {
			t.Fatal(tErr)
		}
	})
	if decAllocs != 0 {
		t.Fatalf("LayerCipher decrypt in-place allocs/run = %.2f, want 0", decAllocs)
	}
}
