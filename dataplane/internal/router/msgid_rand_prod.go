//go:build !dst && !synctest

package router

import (
	"crypto/rand"
	randv2 "math/rand/v2"
	"sync"
)

const msgIDReseedInterval = 65536

type msgIDGenerator struct {
	rng       randv2.ChaCha8
	remaining uint32
}

var msgIDPool sync.Pool

func reseedMsgIDGenerator(gen *msgIDGenerator) error {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		clear(seed[:])
		*gen = msgIDGenerator{}
		return err
	}
	*gen = msgIDGenerator{}
	gen.rng = *randv2.NewChaCha8(seed)
	clear(seed[:])
	gen.remaining = msgIDReseedInterval
	return nil
}

// RandomMessageID returns a non-zero public I2NP message ID drawn from a
// per-P pooled ChaCha8 CSPRNG reseeded from crypto/rand every 65536 calls.
// Strictly restricted to public uint32 I2NP message IDs (never secret keys,
// session tags, or nonces).
func RandomMessageID() (uint32, error) {
	var gen *msgIDGenerator
	if pooled := msgIDPool.Get(); pooled != nil {
		gen = pooled.(*msgIDGenerator)
	} else {
		gen = new(msgIDGenerator)
	}
	for {
		if gen.remaining == 0 {
			if err := reseedMsgIDGenerator(gen); err != nil {
				return 0, err
			}
		}
		gen.remaining--
		if id := uint32(gen.rng.Uint64()); id != 0 {
			msgIDPool.Put(gen)
			return id, nil
		}
	}
}
