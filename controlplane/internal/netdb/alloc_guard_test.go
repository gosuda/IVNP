//go:build !race

package netdb

import (
	"context"
	"testing"

	"gosuda.org/ivnp/foundation"
)

type zeroAllocReplySender struct{}

func (zeroAllocReplySender) SendNetDBReply(context.Context, foundation.Hash, uint32, foundation.I2NPMessage) error {
	return nil
}

func TestNetDBLookupResponderZeroAllocGuard(t *testing.T) {
	local := foundation.Hash{1, 2, 3, 4}
	db := NewDatabase(local, DefaultBucketCapacity)
	const now = uint64(1_700_000_000_000)

	var storedKey foundation.Hash
	for seed := byte(10); seed < 42; seed++ {
		ri := routerWithSeed(seed)
		if seed == 41 {
			storedKey = ri.Hash()
		}
		db.Routers().StoreVerified(ri, seed%2 == 0, now-1000)
	}
	storedPublished := now - 1000
	storedWire := make([]byte, 512)
	for i := range storedWire {
		storedWire[i] = byte(i * 31)
	}

	responder, err := NewLookupResponder(LookupResponderConfig{
		Database: db,
		Sender:   zeroAllocReplySender{},
		Local:    local,
		Now:      func() uint64 { return now },
		Random:   func() uint32 { return 77 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = responder.Close() })

	t.Run("SearchReplyFloodfill", func(t *testing.T) {
		excluded := make([]byte, 8*foundation.HashLength)
		for i := range 8 {
			excluded[i*foundation.HashLength] = byte(100 + i)
		}
		lookup := foundation.I2NPDatabaseLookupMessage{
			Key:      foundation.Hash{0xee, 0xdd},
			From:     foundation.Hash{0xaa},
			Flags:    uint8(RouterInfoLookup) << 2,
			Excluded: excluded,
		}
		var dst [576]byte
		_ = responder.searchReplyInto(dst[:], lookup)
		allocs := testing.AllocsPerRun(100, func() {
			out := responder.searchReplyInto(dst[:], lookup)
			if len(out) < 65 {
				t.Fatalf("short search reply len=%d", len(out))
			}
		})
		if allocs != 0 {
			t.Fatalf("LookupResponder.searchReplyInto (floodfill) allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("SearchReplyExploration", func(t *testing.T) {
		excluded := make([]byte, 4*foundation.HashLength)
		for i := range 4 {
			excluded[i*foundation.HashLength] = byte(200 + i)
		}
		lookup := foundation.I2NPDatabaseLookupMessage{
			Key:      foundation.Hash{0xfe, 0xde},
			From:     foundation.Hash{0xbb},
			Flags:    uint8(ExplorationLookup) << 2,
			Excluded: excluded,
		}
		var dst [576]byte
		_ = responder.searchReplyInto(dst[:], lookup)
		allocs := testing.AllocsPerRun(100, func() {
			out := responder.searchReplyInto(dst[:], lookup)
			if len(out) < 65 {
				t.Fatalf("short exploration reply len=%d", len(out))
			}
		})
		if allocs != 0 {
			t.Fatalf("LookupResponder.searchReplyInto (exploration) allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("CachedRouterInfoStorePayload", func(t *testing.T) {
		// Prime compressed RouterInfo store cache.
		if _, err := responder.routerInfoStorePayload(storedKey, storedPublished, storedWire); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			out, cacheErr := responder.routerInfoStorePayload(storedKey, storedPublished, storedWire)
			if cacheErr != nil || len(out) == 0 {
				t.Fatalf("routerInfoStorePayload: len=%d err=%v", len(out), cacheErr)
			}
		})
		if allocs != 0 {
			t.Fatalf("LookupResponder.routerInfoStorePayload (cached hit) allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("ParseIPBytesUnzoned", func(t *testing.T) {
		v4 := []byte("192.0.2.123")
		v6 := []byte("2001:db8:85a3::8a2e:370:7334")
		allocs := testing.AllocsPerRun(100, func() {
			if _, ok := ParseIPBytes(v4); !ok {
				t.Fatal("ParseIPBytes v4 failed")
			}
			if _, ok := ParseIPBytes(v6); !ok {
				t.Fatal("ParseIPBytes v6 failed")
			}
		})
		if allocs != 0 {
			t.Fatalf("ParseIPBytes allocs/run = %.2f, want 0", allocs)
		}
	})
}
