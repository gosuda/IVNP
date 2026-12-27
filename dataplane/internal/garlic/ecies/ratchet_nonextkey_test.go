package garlicecies

import (
	"bytes"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestTryEncryptExistingDisjointNoNextKeyBidirectionalRatchet(t *testing.T) {
	alice, bob, alicePeer, bobPeer, now := ratchetPair(t)
	defer alice.Close()
	defer bob.Close()

	bobToAlicePeer := establishRatchet(t, alice, bob, alicePeer, bobPeer, now)

	dst := make([]byte, 4096)
	plain := make([]byte, 4096)
	rxBuf := make([]byte, 4096)
	replyBuf := make([]byte, 4096)

	// Send > 16,384 large datagrams in both directions using
	// TryEncryptExistingDisjointNoNextKey. Verify:
	// 1. Every bulk datagram has exact len(payload) + 24 (zero NextKey bytes!).
	// 2. Both forward (Alice->Bob) and reverse (Bob->Alice) DH ratchets trigger
	//    needsDHSync and complete cleanly via empty-payload reliable sync packets.
	bulkPayload := make([]byte, 1084)
	bulkPayload[0] = ratchetGarlicClove
	bulkPayload[1] = byte((len(bulkPayload) - 3) >> 8)
	bulkPayload[2] = byte(len(bulkPayload) - 3)
	for i := 3; i < len(bulkPayload); i++ {
		bulkPayload[i] = 0x5c
	}
	wantWireLen := len(bulkPayload) + 24
	aliceSyncCount := 0
	bobSyncCount := 0

	sendSync := func(sender, receiver *RatchetManager, peer foundation.Hash) {
		var syncPlain [2 * 38]byte
		var syncDst [256]byte
		syncPkt, encErr := sender.EncryptExistingWithScratch(syncDst[:], syncPlain[:], peer, nil, RatchetOptions{}, now)
		if encErr != nil {
			t.Fatalf("EncryptExistingWithScratch(sync): %v", encErr)
		}
		if _, rxErr := receiver.Receive(rxBuf, replyBuf, syncPkt, now); rxErr != nil {
			t.Fatalf("Receive(sync): %v", rxErr)
		}
	}

	const totalPackets = 17_000
	for i := range totalPackets {
		outA, syncA, encErr := alice.TryEncryptExistingDisjointNoNextKey(dst, plain, bobPeer, bulkPayload, now)
		if encErr != nil {
			t.Fatalf("alice packet %d: %v", i, encErr)
		}
		if len(outA) != wantWireLen {
			t.Fatalf("alice packet %d wire len = %d, want %d (leaked NextKey into bulk datagram)", i, len(outA), wantWireLen)
		}
		resA, rxErr := bob.Receive(rxBuf, replyBuf, outA, now)
		if rxErr != nil || !bytes.Equal(resA.Payload, bulkPayload) {
			t.Fatalf("bob receive %d: err=%v payloadMatch=%t", i, rxErr, bytes.Equal(resA.Payload, bulkPayload))
		}
		if syncA > 0 {
			sendSync(alice, bob, bobPeer)
			aliceSyncCount++
		}

		outB, syncB, encErr := bob.TryEncryptExistingDisjointNoNextKey(dst, plain, bobToAlicePeer, bulkPayload, now)
		if encErr != nil {
			t.Fatalf("bob packet %d: %v", i, encErr)
		}
		if len(outB) != wantWireLen {
			t.Fatalf("bob packet %d wire len = %d, want %d (leaked NextKey into bulk datagram)", i, len(outB), wantWireLen)
		}
		resB, rxErr := alice.Receive(rxBuf, replyBuf, outB, now)
		if rxErr != nil || !bytes.Equal(resB.Payload, bulkPayload) {
			t.Fatalf("alice receive %d: err=%v payloadMatch=%t", i, rxErr, bytes.Equal(resB.Payload, bulkPayload))
		}
		if syncB > 0 {
			sendSync(bob, alice, bobToAlicePeer)
			bobSyncCount++
		}
	}

	if aliceSyncCount < 3 {
		t.Fatalf("aliceSyncCount = %d, want >= 3 DH ratchets across %d packets", aliceSyncCount, totalPackets)
	}
	if bobSyncCount < 3 {
		t.Fatalf("bobSyncCount = %d, want >= 3 DH ratchets (including reverse NextKey) across %d packets", bobSyncCount, totalPackets)
	}
}
