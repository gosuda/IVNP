package garlic

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
)

func tagStoreLen(store *TagStore) int {
	total := 0
	for i := range store.shards {
		shard := &store.shards[i]
		shard.mu.Lock()
		total += len(shard.index)
		shard.mu.Unlock()
	}
	return total
}

func TestTagStoreConsumesAndExpiresTags(t *testing.T) {
	store := NewTagStore(1)
	tag, key := make([]byte, 32), make([]byte, 32)
	tag[0], key[0] = 1, 2
	if !store.Put(tag, key, 10) {
		t.Fatal("Put failed")
	}
	got, ok := store.Take(tag, 9)
	if !ok || got != [32]byte{2} {
		t.Fatalf("Take = %x, %t", got, ok)
	}
	if _, ok := store.Take(tag, 9); ok {
		t.Fatal("tag reused")
	}
	store.Put(tag, key, 10)
	if _, ok := store.Take(tag, 11); ok {
		t.Fatal("expired tag accepted")
	}
}

// +checklocksignore
func TestTagStoreClearReleasesBackingMapAndRemainsUsable(t *testing.T) {
	for _, maxCap := range []int{1, 32} {
		store := NewTagStore(maxCap)
		tag, key := make([]byte, 32), make([]byte, 32)
		tag[0], key[0] = 4, 5
		if !store.Put(tag, key, 10) {
			t.Fatal("Put failed")
		}
		store.Clear()
		for i := range store.shards {
			if store.shards[i].index != nil || store.shards[i].slots != nil {
				t.Fatalf("cap %d shard %d: Clear retained backing storage", maxCap, i)
			}
		}
		if _, ok := store.Take(tag, 1); ok {
			t.Fatal("Clear retained tag")
		}
		if !store.Put(tag, key, 10) {
			t.Fatal("Put after Clear failed")
		}
		if got, ok := store.Take(tag, 1); !ok || got != [32]byte{5} {
			t.Fatalf("Take after Clear = %x, %t", got, ok)
		}
	}
}

func TestTagStoreEvictsAtMaxUint64Expiration(t *testing.T) {
	store := NewTagStore(2)
	key := make([]byte, 32)
	key[0] = 9
	for i := byte(1); i <= 4; i++ {
		tag := make([]byte, 32)
		tag[0] = i
		if !store.Put(tag, key, ^uint64(0)) {
			t.Fatalf("Put %d failed", i)
		}
	}
	if gotLen := tagStoreLen(store); gotLen != 2 {
		t.Fatalf("TagStore size = %d, want 2 cap enforced at ^uint64(0)", gotLen)
	}
}

func TestTagStoreShardedFIFOEvictionAndExpiry(t *testing.T) {
	const totalCap = 32 // 2 tags per shard across 16 shards
	store := NewTagStore(totalCap)
	if store.mask != tagShardCount-1 {
		t.Fatalf("mask = %d, want %d", store.mask, tagShardCount-1)
	}
	key := make([]byte, 32)
	key[0] = 7

	// Insert 3 tags targeting shard 3; the first must be evicted FIFO.
	tags := make([][32]byte, 3)
	for i := range tags {
		tags[i][0] = 3
		tags[i][1] = byte(i + 1)
		if !store.Put(tags[i][:], key, uint64(100+i*10)) {
			t.Fatalf("Put %d failed", i)
		}
	}
	if _, ok := store.Take(tags[0][:], 50); ok {
		t.Fatal("oldest FIFO tag survived shard eviction")
	}
	if got, ok := store.Take(tags[1][:], 50); !ok || got[0] != 7 {
		t.Fatalf("second tag Take = %x, %t", got, ok)
	}
	if got, ok := store.Take(tags[2][:], 50); !ok || got[0] != 7 {
		t.Fatalf("third tag Take = %x, %t", got, ok)
	}

	// Verify out-of-order expiration timestamps are still expired accurately.
	var late, early [32]byte
	late[0], late[1] = 5, 1
	early[0], early[1] = 5, 2
	store.Put(late[:], key, 500)
	store.Put(early[:], key, 100)
	if removed := store.Expire(200); removed != 1 {
		t.Fatalf("Expire(200) removed %d, want 1", removed)
	}
	if _, ok := store.Take(early[:], 50); ok {
		t.Fatal("expired out-of-order tag remained present")
	}
	if got, ok := store.Take(late[:], 200); !ok || got[0] != 7 {
		t.Fatalf("unexpired tag Take = %x, %t", got, ok)
	}

	// Verify monotonic expiry stops cleanly and removes exact count.
	for i := byte(0); i < 16; i++ {
		var t1, t2 [32]byte
		t1[0], t1[1] = i, 1
		t2[0], t2[1] = i, 2
		store.Put(t1[:], key, 1000)
		store.Put(t2[:], key, 2000)
	}
	if gotLen := tagStoreLen(store); gotLen != 32 {
		t.Fatalf("full 16-shard store len = %d, want 32", gotLen)
	}
	if removed := store.Expire(1500); removed != 16 {
		t.Fatalf("Expire(1500) removed %d, want 16", removed)
	}
	if gotLen := tagStoreLen(store); gotLen != 16 {
		t.Fatalf("store len after Expire(1500) = %d, want 16", gotLen)
	}
	if removed := store.Expire(2000); removed != 0 {
		t.Fatalf("Expire(2000) removed %d, want 0 (boundary is expires < now)", removed)
	}
	if removed := store.Expire(2001); removed != 16 {
		t.Fatalf("Expire(2001) removed %d, want 16", removed)
	}
}

func TestTagStoreConcurrentPutTakeExpireClear(t *testing.T) {
	store := NewTagStore(256)
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var tag, key [32]byte
			key[0] = byte(id + 1)
			for i := range 256 {
				tag[0] = byte(id*31 + i)
				binary.LittleEndian.PutUint32(tag[1:5], uint32(id<<16|i))
				store.Put(tag[:], key[:], uint64(100+i))
				if i%4 == 0 {
					store.Take(tag[:], uint64(50+i))
				}
				if i%32 == 0 {
					store.Expire(uint64(100 + i/2))
				}
			}
		}(worker)
	}
	wg.Wait()
	store.Clear()
	if gotLen := tagStoreLen(store); gotLen != 0 {
		t.Fatalf("store len after Clear = %d, want 0", gotLen)
	}
}

func BenchmarkTagStorePutEvict(b *testing.B) {
	const capTags = 4096
	store := NewTagStore(capTags)
	var tag, key [32]byte
	key[0] = 0x5a
	for i := range capTags {
		binary.LittleEndian.PutUint64(tag[:8], uint64(i))
		tag[0] = byte(i)
		store.Put(tag[:], key[:], uint64(i+1))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		seq := uint64(capTags + i)
		binary.LittleEndian.PutUint64(tag[:8], seq)
		tag[0] = byte(seq)
		store.Put(tag[:], key[:], seq+1)
	}
}

func BenchmarkTagStorePutTakeParallel(b *testing.B) {
	store := NewTagStore(4096)
	var counter atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var tag, key [32]byte
		key[0] = 0x3c
		for pb.Next() {
			seq := counter.Add(1)
			binary.LittleEndian.PutUint64(tag[:8], seq)
			tag[0] = byte(seq)
			store.Put(tag[:], key[:], seq+1000)
			if _, ok := store.Take(tag[:], seq); !ok {
				b.Fatal("Take missed just-inserted tag")
			}
		}
	})
}
