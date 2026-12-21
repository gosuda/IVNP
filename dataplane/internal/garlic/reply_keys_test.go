package garlic

import (
	"errors"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestReplyKeyRegistryConsumesOnceAndExpires(t *testing.T) {
	registry := NewReplyKeyRegistry(1)
	var tag [8]byte
	tag[0] = 1
	key := GarlicReplyKey{Tag: tag, ExpiresAt: 10}
	key.Key[0] = 2
	if err := registry.RegisterGarlicReplyKey(key); err != nil {
		t.Fatal(err)
	}
	if registry.Len() != 1 {
		t.Fatalf("registered keys = %d, want 1", registry.Len())
	}
	got, ok := registry.ConsumeGarlicReplyKey(tag, 9)
	if !ok || got.Key != key.Key || got.Tag != tag {
		t.Fatalf("consumed reply key = %#v, %t", got, ok)
	}
	if _, ok = registry.ConsumeGarlicReplyKey(tag, 9); ok || registry.Len() != 0 {
		t.Fatalf("reply key reused=%t entries=%d", ok, registry.Len())
	}
	if err := registry.RegisterGarlicReplyKey(key); err != nil {
		t.Fatal(err)
	}
	if _, ok = registry.ConsumeGarlicReplyKey(tag, 10); ok {
		t.Fatal("consumed expired reply key")
	}
}

func TestReplyKeyRegistryIsBoundedAndRemovalWipesEntry(t *testing.T) {
	registry := NewReplyKeyRegistry(1)
	var firstTag, secondTag [8]byte
	firstTag[0], secondTag[0] = 1, 2
	first := GarlicReplyKey{Tag: firstTag, ExpiresAt: 10}
	second := GarlicReplyKey{Tag: secondTag, ExpiresAt: 10}
	if err := registry.RegisterGarlicReplyKey(first); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterGarlicReplyKey(second); !errors.Is(err, ErrReplyKeyRegistryFull) {
		t.Fatalf("full registry error = %v", err)
	}
	registry.RemoveGarlicReplyKey(firstTag)
	if registry.Len() != 0 {
		t.Fatalf("removed entries = %d, want 0", registry.Len())
	}
	if err := registry.RegisterGarlicReplyKey(second); err != nil {
		t.Fatal(err)
	}
	if removed := registry.Expire(10); removed != 1 || registry.Len() != 0 {
		t.Fatalf("expired=%d entries=%d", removed, registry.Len())
	}
}

func TestReplyKeyRegistryRemoveOwnerAndReleaseSensitive(t *testing.T) {
	registry := NewReplyKeyRegistry(8)
	ownerA := foundation.Hash{0xaa}
	ownerB := foundation.Hash{0xbb}
	tagA := [8]byte{1}
	tagB := [8]byte{2}
	tagRouter := [8]byte{3}
	for _, entry := range []GarlicReplyKey{
		{Tag: tagA, Key: [32]byte{1}, Owner: ownerA, ExpiresAt: 100},
		{Tag: tagB, Key: [32]byte{2}, Owner: ownerB, ExpiresAt: 100},
		{Tag: tagRouter, Key: [32]byte{3}, ExpiresAt: 100},
	} {
		if err := registry.RegisterGarlicReplyKey(entry); err != nil {
			t.Fatal(err)
		}
	}
	// RemoveOwner ignores zero hash.
	if removed := registry.RemoveOwner(foundation.Hash{}); removed != 0 || registry.Len() != 3 {
		t.Fatalf("RemoveOwner(zero) = (%d, len=%d), want (0, 3)", removed, registry.Len())
	}
	if removed := registry.RemoveOwner(ownerA); removed != 1 || registry.Len() != 2 {
		t.Fatalf("RemoveOwner(ownerA) = (%d, len=%d), want (1, 2)", removed, registry.Len())
	}
	if _, ok := registry.ConsumeGarlicReplyKey(tagA, 50); ok {
		t.Fatal("ownerA tag survived RemoveOwner")
	}
	registry.ReleaseSensitive()
	if registry.Len() != 0 {
		t.Fatalf("Len after ReleaseSensitive = %d, want 0", registry.Len())
	}
	if _, ok := registry.ConsumeGarlicReplyKey(tagB, 50); ok {
		t.Fatal("ownerB tag survived ReleaseSensitive")
	}
	if _, ok := registry.ConsumeGarlicReplyKey(tagRouter, 50); ok {
		t.Fatal("router tag survived ReleaseSensitive")
	}
}

func TestReplyKeyRegistryQuotasAndOpportunisticExpiry(t *testing.T) {
	ownerA := foundation.Hash{0xaa}
	ownerB := foundation.Hash{0xbb}
	reg := NewReplyKeyRegistryWithQuotas(2, 3, 2)

	// Fill ownerA's per-owner lookup quota (2 keys).
	for i := byte(1); i <= 2; i++ {
		if err := reg.RegisterGarlicReplyKeyAt(GarlicReplyKey{
			Tag: [8]byte{i}, Key: [32]byte{i}, ExpiresAt: 100, Kind: ReplyKeyLeaseSetLookup, Owner: ownerA,
		}, 50); err != nil {
			t.Fatalf("ownerA lookup %d: %v", i, err)
		}
	}
	// Third lookup for ownerA must fail closed without starving ownerB or builds.
	if err := reg.RegisterGarlicReplyKeyAt(GarlicReplyKey{
		Tag: [8]byte{3}, Key: [32]byte{3}, ExpiresAt: 100, Kind: ReplyKeyLeaseSetLookup, Owner: ownerA,
	}, 50); !errors.Is(err, ErrReplyKeyRegistryFull) {
		t.Fatalf("ownerA lookup #3 = %v, want ErrReplyKeyRegistryFull", err)
	}
	if err := reg.RegisterGarlicReplyKeyAt(GarlicReplyKey{
		Tag: [8]byte{4}, Key: [32]byte{4}, ExpiresAt: 100, Kind: ReplyKeyRouterInfoLookup, Owner: ownerB,
	}, 50); err != nil {
		t.Fatalf("ownerB lookup starved by ownerA: %v", err)
	}
	// Global lookupMax (3) is now full; tunnel builds still get their isolated buildMax (2).
	for i := byte(10); i <= 11; i++ {
		if err := reg.RegisterGarlicReplyKeyAt(GarlicReplyKey{
			Tag: [8]byte{i}, Key: [32]byte{i}, ExpiresAt: 200, Kind: ReplyKeyTunnelBuild, Owner: ownerA,
		}, 50); err != nil {
			t.Fatalf("tunnel build %d starved by lookup saturation: %v", i, err)
		}
	}
	// Opportunistic expiry at now=100 reclaims expired lookup keys without
	// waiting for a periodic Expire() sweep.
	if err := reg.RegisterGarlicReplyKeyAt(GarlicReplyKey{
		Tag: [8]byte{5}, Key: [32]byte{5}, ExpiresAt: 300, Kind: ReplyKeyLeaseSetLookup, Owner: ownerA,
	}, 100); err != nil {
		t.Fatalf("opportunistic expiry failed to reclaim expired lookup keys: %v", err)
	}
	if reg.Len() != 3 {
		t.Fatalf("Len after opportunistic sweep = %d, want 3 (2 live builds + 1 new lookup)", reg.Len())
	}
}
