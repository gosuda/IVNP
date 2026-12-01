//go:build !dst && !synctest

package tunnel

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"io"
	mathrand "math/rand/v2"
	"sync"
)

var gatewayEntropyPool sync.Pool

func acquireGatewayRNG() (*mathrand.ChaCha8, error) {
	if pooled := gatewayEntropyPool.Get(); pooled != nil {
		return pooled.(*mathrand.ChaCha8), nil
	}
	var seed [32]byte
	if _, err := io.ReadFull(cryptorand.Reader, seed[:]); err != nil {
		clear(seed[:])
		return nil, err
	}
	rng := mathrand.NewChaCha8(seed)
	clear(seed[:])
	return rng, nil
}

func nonZeroWord(w uint64) uint64 {
	x := w
	x |= (x & 0xf0f0f0f0f0f0f0f0) >> 4
	x |= (x & 0x0c0c0c0c0c0c0c0c) >> 2
	x |= (x & 0x0202020202020202) >> 1
	return w | ((^x) & 0x0101010101010101)
}

func fillGatewayFrame(prefix []byte) error {
	rng, err := acquireGatewayRNG()
	if err != nil {
		return err
	}
	// Fill the 16-byte IV directly; the 4-byte checksum gap is overwritten by Encode.
	binary.LittleEndian.PutUint64(prefix[0:8], rng.Uint64())
	binary.LittleEndian.PutUint64(prefix[8:16], rng.Uint64())
	padding := prefix[tunnelIVLen+tunnelChecksumLen:]
	i := 0
	for ; i+8 <= len(padding); i += 8 {
		binary.LittleEndian.PutUint64(padding[i:i+8], nonZeroWord(rng.Uint64()))
	}
	if i < len(padding) {
		w := nonZeroWord(rng.Uint64())
		for ; i < len(padding); i++ {
			padding[i] = byte(w)
			w >>= 8
		}
	}
	gatewayEntropyPool.Put(rng)
	return nil
}

func fillGatewayMessageID(dst []byte) error {
	rng, err := acquireGatewayRNG()
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(dst, uint32(nonZeroWord(rng.Uint64())))
	gatewayEntropyPool.Put(rng)
	return nil
}
