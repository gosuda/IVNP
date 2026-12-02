//go:build !race

package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestTunnelBuildZeroAllocGuard(t *testing.T) {
	t.Run("ShortBuildRequestEncryptDecryptTransform", func(t *testing.T) {
		hopPrivateBytes := bytes.Repeat([]byte{0x2b}, 32)
		hopPrivate, err := ecdh.X25519().NewPrivateKey(hopPrivateBytes)
		if err != nil {
			t.Fatal(err)
		}
		hopStatic := hopPrivate.PublicKey().Bytes()
		local := sha256.Sum256([]byte("zero-alloc-hop"))

		plaintext := make([]byte, ShortBuildRequestPlainSize)
		binary.BigEndian.PutUint32(plaintext[0:4], 11)
		binary.BigEndian.PutUint32(plaintext[4:8], 12)
		binary.BigEndian.PutUint32(plaintext[48:52], shortBuildLifetime)
		binary.BigEndian.PutUint32(plaintext[52:56], 13)

		record := make([]byte, ShortBuildRecordSize)
		creatorKeys, err := EncryptShortBuildRequest(record, local, hopStatic, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		dst := make([]byte, ShortBuildRequestPlainSize)

		encAllocs := testing.AllocsPerRun(50, func() {
			if _, encErr := EncryptShortBuildRequest(record, local, hopStatic, plaintext); encErr != nil {
				t.Fatal(encErr)
			}
		})
		if encAllocs != 0 {
			t.Fatalf("EncryptShortBuildRequest allocs/run = %.2f, want 0", encAllocs)
		}

		decAllocs := testing.AllocsPerRun(50, func() {
			if _, _, decErr := DecryptShortBuildRequest(dst, record, local, hopPrivateBytes); decErr != nil {
				t.Fatal(decErr)
			}
		})
		if decAllocs != 0 {
			t.Fatalf("DecryptShortBuildRequest allocs/run = %.2f, want 0", decAllocs)
		}

		xformAllocs := testing.AllocsPerRun(50, func() {
			if xErr := TransformShortBuildRecord(record, record, creatorKeys.ReplyKey, 2); xErr != nil {
				t.Fatal(xErr)
			}
		})
		if xformAllocs != 0 {
			t.Fatalf("TransformShortBuildRecord allocs/run = %.2f, want 0", xformAllocs)
		}

		parseAllocs := testing.AllocsPerRun(100, func() {
			if _, parseErr := ParseShortBuildRequest(plaintext); parseErr != nil {
				t.Fatal(parseErr)
			}
		})
		if parseAllocs != 0 {
			t.Fatalf("ParseShortBuildRequest allocs/run = %.2f, want 0", parseAllocs)
		}
	})

	t.Run("BuildManagerStartOutboundAndRemove", func(t *testing.T) {
		manager, build := newBuildHotPathManager(t)
		ctx := context.Background()

		// Warm internal pending maps and reply-key map capacity.
		for range 16 {
			replyID, err := manager.StartOutbound(ctx, build)
			if err != nil {
				t.Fatal(err)
			}
			manager.removePending(replyID)
		}

		allocs := testing.AllocsPerRun(50, func() {
			replyID, err := manager.StartOutbound(ctx, build)
			if err != nil {
				t.Fatal(err)
			}
			manager.removePending(replyID)
		})
		if allocs != 0 {
			t.Fatalf("BuildManager.StartOutbound+removePending allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("PeerProfilesHotPath", func(t *testing.T) {
		profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 32, Window: 16})
		peer := foundation.Hash{1, 2, 3, 4}
		obs := Observation{Kind: BuildObservation, Success: true, LatencyMillis: 120, AtMillis: 50_000}
		for range 32 {
			profiles.Record(peer, obs)
		}
		allocs := testing.AllocsPerRun(100, func() {
			profiles.Record(peer, obs)
			_, _ = profiles.Snapshot(peer)
			_ = profiles.EligibleAt(peer, 60_000)
			_ = profiles.Score(peer)
		})
		if allocs != 0 {
			t.Fatalf("PeerProfiles hot path allocs/run = %.2f, want 0", allocs)
		}
	})
}
