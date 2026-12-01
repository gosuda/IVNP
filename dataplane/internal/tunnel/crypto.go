package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"sync/atomic"
)

const (
	LayerPayloadSize = 1024

	cbcSlotIdle uint32 = 0
	cbcSlotBusy uint32 = 1
)

var (
	ErrLayerSize = errors.New("tunnel: layer payload must be 1024 bytes")
	// zeroLayerIV is a read-only zero IV used to construct and wipe CBC modes without heap allocations.
	zeroLayerIV [aes.BlockSize]byte
)

// LayerCipher implements an immutable i2pd double-IV tunnel transform. AES
// block schedules are constructed once at circuit installation; CBC scratch
// modes are lazily initialized into inline CAS slots on first use.
type LayerCipher struct {
	state *layerCipherState
}

type reusableCBCMode interface {
	cipher.BlockMode
	SetIV([]byte)
}

type cbcSlot struct {
	mode  reusableCBCMode
	iv    [aes.BlockSize]byte
	inUse atomic.Uint32
}

// layerCipherState places ivBlock, encrypt, and slots[0] within the first 64
// bytes so the uncontended fast path stays in one cache line and slots[1]
// begins on the next cache line.
type layerCipherState struct {
	ivBlock    cipher.Block
	encrypt    bool
	slots      [2]cbcSlot
	layerBlock cipher.Block
}

func newCBCMode(block cipher.Block, encrypt bool) reusableCBCMode {
	if encrypt {
		return cipher.NewCBCEncrypter(block, zeroLayerIV[:]).(reusableCBCMode)
	}
	return cipher.NewCBCDecrypter(block, zeroLayerIV[:]).(reusableCBCMode)
}

func NewLayerEncryptor(layer, ivKey []byte) (LayerCipher, error) { return newLayer(layer, ivKey, true) }
func NewLayerDecryptor(layer, ivKey []byte) (LayerCipher, error) {
	return newLayer(layer, ivKey, false)
}

func newLayer(layer, ivKey []byte, encrypt bool) (LayerCipher, error) {
	if len(layer) != 32 || len(ivKey) != 32 {
		return LayerCipher{}, ErrLayerSize
	}
	// Do not retain a second raw-key copy beside the AES schedules.
	layerBlock, err := aes.NewCipher(layer)
	if err != nil {
		return LayerCipher{}, err
	}
	ivBlock, err := aes.NewCipher(ivKey)
	if err != nil {
		return LayerCipher{}, err
	}
	return LayerCipher{
		state: &layerCipherState{
			ivBlock:    ivBlock,
			encrypt:    encrypt,
			layerBlock: layerBlock,
		},
	}, nil
}

// ReleaseSensitive zeroes retained CBC IV scratch buffers and drops cipher
// schedule references. Callers must ensure no Transform calls are in flight.
func (c *LayerCipher) ReleaseSensitive() {
	if c == nil || c.state == nil {
		return
	}
	state := c.state
	c.state = nil
	for i := range state.slots {
		if state.slots[i].mode != nil {
			state.slots[i].mode.SetIV(zeroLayerIV[:])
			state.slots[i].mode = nil
		}
		clear(state.slots[i].iv[:])
		state.slots[i].inUse.Store(cbcSlotIdle)
	}
	state.layerBlock = nil
	state.ivBlock = nil
}

func (c *LayerCipher) Transform(dst, src []byte) error {
	if len(dst) < LayerPayloadSize || len(src) < LayerPayloadSize {
		return ErrLayerSize
	}
	if c == nil || c.state == nil {
		return ErrLayerSize
	}
	state := c.state
	ivc := state.ivBlock
	if ivc == nil || state.layerBlock == nil {
		return ErrLayerSize
	}
	var slot *cbcSlot
	if state.slots[0].inUse.CompareAndSwap(cbcSlotIdle, cbcSlotBusy) {
		slot = &state.slots[0]
	} else if state.slots[1].inUse.CompareAndSwap(cbcSlotIdle, cbcSlotBusy) {
		slot = &state.slots[1]
	} else {
		transformFallback(state, dst, src)
		return nil
	}
	mode := slot.mode
	if mode == nil {
		mode = newCBCMode(state.layerBlock, state.encrypt)
		slot.mode = mode
	}
	iv := slot.iv[:]
	if state.encrypt {
		ivc.Encrypt(iv, src[:16])
		mode.SetIV(iv)
		mode.CryptBlocks(dst[16:1024], src[16:1024])
		ivc.Encrypt(dst[:16], iv)
	} else {
		ivc.Decrypt(iv, src[:16])
		mode.SetIV(iv)
		mode.CryptBlocks(dst[16:1024], src[16:1024])
		ivc.Decrypt(dst[:16], iv)
	}
	slot.inUse.Store(cbcSlotIdle)
	return nil
}

func transformFallback(state *layerCipherState, dst, src []byte) {
	var iv [aes.BlockSize]byte
	ivc := state.ivBlock
	mode := newCBCMode(state.layerBlock, state.encrypt)
	if state.encrypt {
		ivc.Encrypt(iv[:], src[:16])
		mode.SetIV(iv[:])
		mode.CryptBlocks(dst[16:1024], src[16:1024])
		ivc.Encrypt(dst[:16], iv[:])
	} else {
		ivc.Decrypt(iv[:], src[:16])
		mode.SetIV(iv[:])
		mode.CryptBlocks(dst[16:1024], src[16:1024])
		ivc.Decrypt(dst[:16], iv[:])
	}
	mode.SetIV(zeroLayerIV[:])
	clear(iv[:])
}
