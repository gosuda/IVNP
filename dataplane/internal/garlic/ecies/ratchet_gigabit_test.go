package garlicecies

import (
	"bytes"
	"math"
	"sync"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestRatchetHighThroughputJitterAnd100kPackets(t *testing.T) {
	t.Parallel()

	aliceDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer aliceDest.ReleaseSensitive()
	bobDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer bobDest.ReleaseSensitive()

	cfg := RatchetConfig{
		InitialTagWindow:       256,
		TagLookahead:           2048,
		DHRatchetMessages:      16384,
		MaxPreviousInboundSets: 4,
	}
	alice, err := NewRatchetManager(aliceDest, cfg)
	if err != nil {
		t.Fatalf("alice NewRatchetManager: %v", err)
	}
	defer alice.Close()
	bob, err := NewRatchetManager(bobDest, cfg)
	if err != nil {
		t.Fatalf("bob NewRatchetManager: %v", err)
	}
	defer bob.Close()

	now := uint64(1_700_000_000_000)
	bobToAlice := establishRatchet(t, alice, bob, aliceDest.Hash(), bobDest.Hash(), now)
	bobPeer := bobDest.Hash()

	dst := make([]byte, 4096)
	plain := make([]byte, 4096)
	rxBuf := make([]byte, 4096)
	replyBuf := make([]byte, 4096)
	payload := make([]byte, 1084)
	payload[0] = ratchetGarlicClove
	payload[1] = byte((len(payload) - 3) >> 8)
	payload[2] = byte(len(payload) - 3)

	sendSync := func(sender, receiver *RatchetManager, peer foundation.Hash) {
		var sp [2 * 38]byte
		var sd [256]byte
		pkt, encErr := sender.EncryptExistingWithScratch(sd[:], sp[:], peer, nil, RatchetOptions{}, now)
		if encErr != nil {
			t.Fatalf("sync encrypt: %v", encErr)
		}
		if _, rxErr := receiver.Receive(rxBuf, replyBuf, pkt, now); rxErr != nil {
			t.Fatalf("sync receive: %v", rxErr)
		}
	}

	const totalPackets = 120_000
	var lastGen uint64
	var lastSyncIdx int
	var intervals []float64
	for i := range totalPackets {
		out, syncGen, encErr := alice.TryEncryptExistingDisjointNoNextKey(dst, plain, bobPeer, payload, now)
		if encErr != nil {
			t.Fatalf("packet %d encrypt: %v", i, encErr)
		}
		res, rxErr := bob.Receive(rxBuf, replyBuf, out, now)
		if rxErr != nil || !bytes.Equal(res.Payload, payload) {
			t.Fatalf("packet %d receive: err=%v", i, rxErr)
		}
		if syncGen > 0 {
			if syncGen <= lastGen {
				t.Fatalf("non-monotonic dhSyncGen: got %d after %d", syncGen, lastGen)
			}
			if lastGen > 0 {
				intervals = append(intervals, float64(i-lastSyncIdx))
			}
			lastGen = syncGen
			lastSyncIdx = i
			sendSync(alice, bob, bobPeer)
			// Complete reverse NextKey from Bob so Alice advances outbound tagSet.
			sendSync(bob, alice, bobToAlice)
		}
	}
	if len(intervals) < 5 {
		t.Fatalf("expected >= 5 DH intervals across %d packets, got %d", totalPackets, len(intervals))
	}
	var sum float64
	for _, iv := range intervals {
		if iv < 12288 || iv > 20480 {
			t.Fatalf("DH interval %.0f outside [12288, 20480]", iv)
		}
		sum += iv
	}
	mean := sum / float64(len(intervals))
	var sq float64
	for _, iv := range intervals {
		d := iv - mean
		sq += d * d
	}
	stddev := math.Sqrt(sq / float64(len(intervals)))
	if stddev == 0 {
		t.Fatalf("zero variance across DH intervals %v (jitter missing)", intervals)
	}
}

func TestRatchetDHJitterDistributionCV(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		base     int
		wantLow  uint32
		wantHigh uint32
	}{
		{name: "default-mobile", base: 4096, wantLow: 3072, wantHigh: 5120},
		{name: "desktop-highthroughput", base: 16384, wantLow: 12288, wantHigh: 20480},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dest, err := foundation.GenerateLocalDestination()
			if err != nil {
				t.Fatal(err)
			}
			defer dest.ReleaseSensitive()
			mgr, err := NewRatchetManager(dest, RatchetConfig{DHRatchetMessages: tc.base})
			if err != nil {
				t.Fatal(err)
			}
			defer mgr.Close()

			const samples = 512
			var vals [samples]float64
			var sum float64
			for i := range samples {
				ts := &tagSet{}
				mgr.mu.Lock()
				got, herr := mgr.outboundDHThresholdLocked(ts)
				mgr.mu.Unlock()
				if herr != nil {
					t.Fatalf("sample %d outboundDHThresholdLocked: %v", i, herr)
				}
				if got < tc.wantLow || got > tc.wantHigh {
					t.Fatalf("sample %d threshold %d outside [%d, %d]", i, got, tc.wantLow, tc.wantHigh)
				}
				vals[i] = float64(got)
				sum += vals[i]
			}
			mean := sum / samples
			var sq float64
			for _, v := range vals {
				d := v - mean
				sq += d * d
			}
			cv := math.Sqrt(sq/samples) / mean
			if cv < 0.12 {
				t.Fatalf("%s DH threshold jitter CV = %.4f < 0.12 (mean=%.1f)", tc.name, cv, mean)
			}
		})
	}
}

func TestRatchetRetransmittedForwardNextKeyAndSupersededTermination(t *testing.T) {
	t.Parallel()

	aliceDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer aliceDest.ReleaseSensitive()
	bobDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer bobDest.ReleaseSensitive()

	cfg := RatchetConfig{
		InitialTagWindow:       64,
		TagLookahead:           256,
		DHRatchetMessages:      16,
		MaxPreviousInboundSets: 4,
	}
	alice, err := NewRatchetManager(aliceDest, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()
	bob, err := NewRatchetManager(bobDest, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()

	now := uint64(1_700_000_000_000)
	bobToAlice := establishRatchet(t, alice, bob, aliceDest.Hash(), bobDest.Hash(), now)
	bobPeer := bobDest.Hash()

	dst := make([]byte, 512)
	rxBuf := make([]byte, 512)
	replyBuf := make([]byte, 512)
	payload := []byte{ratchetGarlicClove, 0, 2, 0xca, 0xfe}

	// Send two Forward NextKey packets without Bob's reverse reply reaching Alice.
	pkt1, err := alice.EncryptExisting(dst, bobPeer, payload, RatchetOptions{RequestDH: true}, now)
	if err != nil {
		t.Fatalf("encrypt pkt1: %v", err)
	}
	pkt1Copy := append([]byte(nil), pkt1...)
	pkt2, err := alice.EncryptExisting(dst, bobPeer, payload, RatchetOptions{RequestDH: true}, now)
	if err != nil {
		t.Fatalf("encrypt pkt2: %v", err)
	}
	pkt2Copy := append([]byte(nil), pkt2...)
	pktTerm, err := alice.EncryptExisting(dst, bobPeer, payload, RatchetOptions{RequestDH: true, Terminate: true}, now)
	if err != nil {
		t.Fatalf("encrypt pktTerm: %v", err)
	}
	pktTermCopy := append([]byte(nil), pktTerm...)

	res1, err := bob.Receive(rxBuf, replyBuf, pkt1Copy, now)
	if err != nil || !res1.ReplyRequested || res1.Peer != bobToAlice {
		t.Fatalf("pkt1 receive: res=%+v err=%v", res1, err)
	}
	// Second retransmitted Forward NextKey arrives while Bob still has pending
	// Reverse NextKey reply: ReplyRequested must stay true.
	res2, err := bob.Receive(rxBuf, replyBuf, pkt2Copy, now)
	if err != nil || !res2.ReplyRequested || res2.Peer != bobToAlice {
		t.Fatalf("retransmitted Forward NextKey lost ReplyRequested or Peer: res=%+v err=%v", res2, err)
	}
	// Authenticated Termination combined with superseded Forward NextKey must
	// still mark Bob's session terminated.
	resTerm, err := bob.Receive(rxBuf, replyBuf, pktTermCopy, now)
	if err != nil || !resTerm.Terminated || resTerm.Peer != bobToAlice {
		t.Fatalf("superseded NextKey+Terminate receive: res=%+v err=%v", resTerm, err)
	}
	bob.mu.Lock()
	sess := bob.sessions[bobToAlice]
	terminated := sess == nil || sess.terminated
	bob.mu.Unlock()
	if !terminated {
		t.Fatal("session was not marked terminated on superseded Forward NextKey + Termination block")
	}
}

func TestRatchetOutOfLockForwardDHConcurrentRetireAndClose(t *testing.T) {
	t.Parallel()

	for round := range 8 {
		aliceDest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		bobDest, err := foundation.GenerateLocalDestination()
		if err != nil {
			aliceDest.ReleaseSensitive()
			t.Fatal(err)
		}
		cfg := RatchetConfig{
			InitialTagWindow:       64,
			TagLookahead:           512,
			DHRatchetMessages:      16,
			MaxPreviousInboundSets: 4,
		}
		alice, err := NewRatchetManager(aliceDest, cfg)
		if err != nil {
			t.Fatal(err)
		}
		bob, err := NewRatchetManager(bobDest, cfg)
		if err != nil {
			t.Fatal(err)
		}
		now := uint64(1_700_000_000_000)
		bobToAlice := establishRatchet(t, alice, bob, aliceDest.Hash(), bobDest.Hash(), now)
		bobPeer := bobDest.Hash()

		// Advance 2 DH rotations so we exercise both even and odd tagSet IDs
		// (where odd IDs reuse s.dh.reverse.localKey).
		dst := make([]byte, 512)
		rxBuf := make([]byte, 512)
		replyBuf := make([]byte, 512)
		payload := []byte{ratchetGarlicClove, 0, 2, 0xaa, 0xbb}
		var pkts [][]byte
		for range 40 {
			pkt, encErr := alice.EncryptExisting(dst, bobPeer, payload, RatchetOptions{RequestDH: true}, now)
			if encErr != nil {
				t.Fatalf("round %d encrypt: %v", round, encErr)
			}
			pkts = append(pkts, append([]byte(nil), pkt...))
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			rBuf := make([]byte, 512)
			rpBuf := make([]byte, 512)
			for _, p := range pkts {
				_, _ = bob.Receive(rBuf, rpBuf, p, now)
			}
		}()
		go func() {
			defer wg.Done()
			if round%2 == 0 {
				bob.RetirePeer(bobToAlice)
			} else {
				bob.ReleaseSensitive()
			}
		}()
		wg.Wait()
		_ = rxBuf
		_ = replyBuf
		alice.ReleaseSensitive()
		bob.ReleaseSensitive()
		aliceDest.ReleaseSensitive()
		bobDest.ReleaseSensitive()
	}
}
