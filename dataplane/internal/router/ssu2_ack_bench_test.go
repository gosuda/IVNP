package router

import (
	"testing"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
)

func BenchmarkSSU2Acknowledge512(b *testing.B) {
	session := &ssu2TransportSession{}
	now := time.Unix(1_700_000_000, 0)
	payload := make([]byte, 1200)
	var nextPN uint32 = 1

	// Fill 512 tracked slots.
	session.sendMu.Lock()
	for range 512 {
		idx := session.retainPayload(payload, now)
		if idx < 0 {
			session.sendMu.Unlock()
			b.Fatal("retainPayload failed during setup")
		}
		session.recordSentPacketNumberLocked(idx, nextPN)
		nextPN++
	}
	session.sendMu.Unlock()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ackPN := nextPN - 512
		ranges := []dataplanessu2.ACKRange{{Start: ackPN, End: ackPN}}
		session.acknowledge(ranges, now)
		session.sendMu.Lock()
		idx := session.retainPayload(payload, now)
		if idx < 0 {
			session.sendMu.Unlock()
			b.Fatal("retainPayload failed during bench")
		}
		session.recordSentPacketNumberLocked(idx, nextPN)
		session.sendMu.Unlock()
		nextPN++
	}
}
