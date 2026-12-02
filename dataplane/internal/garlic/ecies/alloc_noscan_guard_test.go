//go:build !race

package garlicecies

import (
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestECIESZeroAllocGuard(t *testing.T) {
	aLocal, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	bLocal, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}

	cfg := RatchetConfig{
		CryptoTypes:      []uint16{4},
		MaxSessions:      4,
		TagLookahead:     16,
		InitialTagWindow: 16,
		MaxInboundTags:   512,
	}
	a, err := NewRatchetManager(aLocal, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.ReleaseSensitive()
	b, err := NewRatchetManager(bLocal, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer b.ReleaseSensitive()

	now := uint64(1_800_000_000_000)
	establishRatchet(t, a, b, aLocal.Hash(), bLocal.Hash(), now)

	payload := clove("steady-state-existing-session-payload")
	pktBuf := make([]byte, 512)
	plainBuf := make([]byte, 512)
	recvDst := make([]byte, 512)
	replyDst := make([]byte, 512)

	// Warm up inboundTagTable capacity and receiveTags ring to steady state.
	for range 32 {
		pkt, err := a.EncryptExistingWithScratch(pktBuf, plainBuf, bLocal.Hash(), payload, RatchetOptions{}, now)
		if err != nil {
			t.Fatalf("warmup encrypt: %v", err)
		}
		if _, err := b.Receive(recvDst, replyDst, pkt, now); err != nil {
			t.Fatalf("warmup receive: %v", err)
		}
	}

	var recvOut RatchetResult
	allocs := testing.AllocsPerRun(100, func() {
		pkt, encErr := a.EncryptExistingWithScratch(pktBuf, plainBuf, bLocal.Hash(), payload, RatchetOptions{}, now)
		if encErr != nil {
			t.Fatalf("EncryptExistingWithScratch: %v", encErr)
		}
		if recvErr := b.ReceiveInto(&recvOut, recvDst, replyDst, pkt, now); recvErr != nil {
			t.Fatalf("ReceiveInto: %v", recvErr)
		}
	})
	if allocs != 0 {
		t.Fatalf("EncryptExistingWithScratch+ReceiveInto allocs/run = %.2f, want 0", allocs)
	}

	allocsReceive := testing.AllocsPerRun(100, func() {
		pkt, encErr := a.EncryptExistingWithScratch(pktBuf, plainBuf, bLocal.Hash(), payload, RatchetOptions{}, now)
		if encErr != nil {
			t.Fatalf("EncryptExistingWithScratch: %v", encErr)
		}
		if _, recvErr := b.Receive(recvDst, replyDst, pkt, now); recvErr != nil {
			t.Fatalf("Receive: %v", recvErr)
		}
	})
	if allocsReceive != 0 {
		t.Fatalf("EncryptExistingWithScratch+Receive allocs/run = %.2f, want 0", allocsReceive)
	}
}
