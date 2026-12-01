package tunnel

import (
	"bytes"
	"errors"
	"reflect"
	"sync"
	"testing"
)

func TestLayerCipherRoundTrip(t *testing.T) {
	layer, iv := make([]byte, 32), make([]byte, 32)
	for i := range layer {
		layer[i] = byte(i)
		iv[i] = byte(i + 32)
	}
	enc, err := NewLayerEncryptor(layer, iv)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewLayerDecryptor(layer, iv)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, LayerPayloadSize)
	for i := range plain {
		plain[i] = byte(i)
	}
	cipher := make([]byte, LayerPayloadSize)
	if err := enc.Transform(cipher, plain); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cipher, plain) {
		t.Fatal("ciphertext unchanged")
	}
	out := make([]byte, LayerPayloadSize)
	if err := dec.Transform(out, cipher); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatal("round trip mismatch")
	}
}

func TestLayerCipherConcurrentRoundTrips(t *testing.T) {
	layer, iv := make([]byte, 32), make([]byte, 32)
	for index := range layer {
		layer[index] = byte(index)
		iv[index] = byte(index + 32)
	}
	encryptor, err := NewLayerEncryptor(layer, iv)
	if err != nil {
		t.Fatal(err)
	}
	decryptor, err := NewLayerDecryptor(layer, iv)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 32
	var group sync.WaitGroup
	failures := make(chan int, workers)
	group.Add(workers)
	for worker := range workers {
		go func() {
			defer group.Done()
			plain := make([]byte, LayerPayloadSize)
			for index := range plain {
				plain[index] = byte(index + worker)
			}
			encrypted := make([]byte, LayerPayloadSize)
			decrypted := make([]byte, LayerPayloadSize)
			if encryptor.Transform(encrypted, plain) != nil || decryptor.Transform(decrypted, encrypted) != nil || !bytes.Equal(decrypted, plain) {
				failures <- worker
			}
		}()
	}
	group.Wait()
	close(failures)
	for worker := range failures {
		t.Errorf("worker %d CBC round trip failed", worker)
	}
}

func TestLayerCipherLazyInitAndReleaseSensitive(t *testing.T) {
	layer, iv := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	enc, err := NewLayerEncryptor(layer, iv)
	if err != nil {
		t.Fatal(err)
	}
	state := enc.state
	if state == nil {
		t.Fatal("expected initialized layerCipherState")
	}
	if state.slots[0].mode != nil || state.slots[1].mode != nil {
		t.Fatal("CBC modes must be lazily allocated on first Transform")
	}
	if size := reflect.TypeFor[LayerCipher]().Size(); size > 32 {
		t.Fatalf("LayerCipher size = %d, want <= 32", size)
	}

	plain := make([]byte, LayerPayloadSize)
	for i := range plain {
		plain[i] = byte(i)
	}
	out := make([]byte, LayerPayloadSize)
	if err := enc.Transform(out, plain); err != nil {
		t.Fatal(err)
	}
	if state.slots[0].mode == nil || state.slots[1].mode != nil {
		t.Fatal("single-goroutine Transform should initialize only slot 0")
	}

	allocs := testing.AllocsPerRun(50, func() {
		if err := enc.Transform(out, plain); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("warm LayerCipher.Transform allocs = %v, want 0", allocs)
	}

	enc.ReleaseSensitive()
	enc.ReleaseSensitive()
	if enc.state != nil {
		t.Fatal("ReleaseSensitive did not clear LayerCipher.state")
	}
	if state.layerBlock != nil || state.ivBlock != nil {
		t.Fatal("ReleaseSensitive did not drop AES block schedules")
	}
	var zeroIV [16]byte
	for i := range state.slots {
		if state.slots[i].mode != nil {
			t.Fatalf("slot %d mode retained after ReleaseSensitive", i)
		}
		if state.slots[i].iv != zeroIV {
			t.Fatalf("slot %d iv not zeroed after ReleaseSensitive", i)
		}
	}
	if err := enc.Transform(out, plain); !errors.Is(err, ErrLayerSize) {
		t.Fatalf("Transform after ReleaseSensitive = %v, want %v", err, ErrLayerSize)
	}
}

func TestLayerCipherFallbackWhenBothSlotsBusy(t *testing.T) {
	layer, iv := bytes.Repeat([]byte{0x33}, 32), bytes.Repeat([]byte{0x44}, 32)
	enc, err := NewLayerEncryptor(layer, iv)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewLayerDecryptor(layer, iv)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, LayerPayloadSize)
	for i := range plain {
		plain[i] = byte(i*3 + 7)
	}
	fastOut := make([]byte, LayerPayloadSize)
	if err := enc.Transform(fastOut, plain); err != nil {
		t.Fatal(err)
	}

	// Pin both inline slots to force the >2 concurrent goroutine fallback path.
	enc.state.slots[0].inUse.Store(cbcSlotBusy)
	enc.state.slots[1].inUse.Store(cbcSlotBusy)
	fallbackOut := make([]byte, LayerPayloadSize)
	err = enc.Transform(fallbackOut, plain)
	enc.state.slots[0].inUse.Store(cbcSlotIdle)
	enc.state.slots[1].inUse.Store(cbcSlotIdle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fallbackOut, fastOut) {
		t.Fatal("fallback ciphertext mismatch")
	}

	dec.state.slots[0].inUse.Store(cbcSlotBusy)
	dec.state.slots[1].inUse.Store(cbcSlotBusy)
	recovered := make([]byte, LayerPayloadSize)
	err = dec.Transform(recovered, fallbackOut)
	dec.state.slots[0].inUse.Store(cbcSlotIdle)
	dec.state.slots[1].inUse.Store(cbcSlotIdle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(recovered, plain) {
		t.Fatal("fallback decrypt mismatch")
	}
}

func BenchmarkLayerCipherTransform(b *testing.B) {
	layer, iv := make([]byte, 32), make([]byte, 32)
	encryptor, err := NewLayerEncryptor(layer, iv)
	if err != nil {
		b.Fatal(err)
	}
	src := make([]byte, LayerPayloadSize)
	dst := make([]byte, LayerPayloadSize)
	b.ReportAllocs()
	for b.Loop() {
		if err = encryptor.Transform(dst, src); err != nil {
			b.Fatal(err)
		}
	}
}
