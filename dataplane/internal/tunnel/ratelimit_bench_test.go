package tunnel

import (
	"sync/atomic"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func BenchmarkTransitRateLimiterParallel(b *testing.B) {
	limiter := newTransitRateLimiter(1 << 30) // 1 GiB/s
	var tick atomic.Uint64
	tick.Store(1_000_000)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			now := tick.Add(1)
			limiter.allow(now, foundation.I2NPTunnelDataMessageLen)
		}
	})
}

func BenchmarkLayerCipherTransformParallel(b *testing.B) {
	var layerKey, ivKey [32]byte
	layerKey[0] = 1
	ivKey[0] = 2
	cipher, err := NewLayerEncryptor(layerKey[:], ivKey[:])
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { cipher.ReleaseSensitive() })
	b.SetBytes(1024)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var buf [1024]byte
		for pb.Next() {
			if err := cipher.Transform(buf[:], buf[:]); err != nil {
				b.Fatal(err)
			}
		}
	})
}
