package garlicecies

import (
	"reflect"
	"testing"
)

func typeHasPointers(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func, reflect.Interface, reflect.String:
		return true
	case reflect.Array:
		return typeHasPointers(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			if typeHasPointers(t.Field(i).Type) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func TestInboundTagTableNoscanAndMetaRoundtrip(t *testing.T) {
	var table inboundTagTable
	for _, elemType := range []reflect.Type{
		reflect.TypeOf(table.tags).Elem(),
		reflect.TypeOf(table.keys).Elem(),
		reflect.TypeOf(table.meta).Elem(),
		reflect.TypeOf(table.occ).Elem(),
		reflect.TypeOf(tagEntry{}),
		reflect.TypeOf(receiveTag{}),
	} {
		if typeHasPointers(elemType) {
			t.Fatalf("type %v contains Go pointers; expected 100%% noscan", elemType)
		}
	}

	for _, tc := range []struct {
		setID uint32
		gen   uint32
		n     uint16
	}{
		{0, 1, 0},
		{1, 1, 65535},
		{tagMetaSetMask, tagMetaGenMask, 12345},
		{42, 99999, 0xbeef},
	} {
		packed := packTagMeta(tc.setID, tc.gen, tc.n)
		gotSet, gotGen, gotN := unpackTagMeta(packed)
		if gotSet != tc.setID || gotGen != tc.gen || gotN != tc.n {
			t.Fatalf("pack/unpack(%d,%d,%d) = (%d,%d,%d)", tc.setID, tc.gen, tc.n, gotSet, gotGen, gotN)
		}
	}
}

func TestInboundTagTableZeroTag(t *testing.T) {
	var table inboundTagTable
	var key [32]byte
	key[0], key[31] = 0xaa, 0x55
	meta := packTagMeta(7, 3, 9)

	table.put(0, key, meta)
	if table.len() != 1 {
		t.Fatalf("len = %d, want 1", table.len())
	}
	idx, ok := table.find(0)
	if !ok || table.keys[idx] != key || table.meta[idx] != meta {
		t.Fatalf("find(0) = idx=%d ok=%t key=%x meta=%x", idx, ok, table.keys[idx], table.meta[idx])
	}
	gotMeta, deleted := table.delete(0)
	if !deleted || gotMeta != meta || table.len() != 0 {
		t.Fatalf("delete(0) = meta=%x deleted=%t len=%d", gotMeta, deleted, table.len())
	}
	if table.keys[idx] != ([32]byte{}) {
		t.Fatal("deleted zero-tag key was not wiped in place")
	}
	if table.contains(0) {
		t.Fatal("deleted zero tag still found")
	}
}

func TestInboundTagTableBackwardShiftWrapAround(t *testing.T) {
	var table inboundTagTable
	table.init(minInboundTableCap)
	mask := table.mask

	// Find tags hashing directly to slots mask-1, mask, 0, and 1 to force a
	// collision cluster wrapping around the end of the table.
	buckets := []uint64{mask - 1, mask, mask, 0, mask - 1, 1}
	tags := make([]uint64, len(buckets))
	used := make(map[uint64]struct{}, len(buckets))
	var candidate uint64 = 1
	for i, wantBucket := range buckets {
		for {
			if _, dup := used[candidate]; !dup && (hashTagU64(candidate)&mask) == wantBucket {
				tags[i] = candidate
				used[candidate] = struct{}{}
				candidate++
				break
			}
			candidate++
		}
	}

	keys := make([][32]byte, len(tags))
	metas := make([]uint64, len(tags))
	for i, tag := range tags {
		keys[i][0] = byte(i + 1)
		keys[i][31] = byte(0xf0 + i)
		metas[i] = packTagMeta(uint32(i), uint32(i+1), uint16(i))
		table.put(tag, keys[i], metas[i])
	}

	// Delete in varying order and verify every remaining tag stays reachable
	// and every unoccupied slot has zeroed key bytes.
	deleteOrder := []int{0, 2, 1, 4, 3, 5}
	alive := make(map[int]bool, len(tags))
	for i := range tags {
		alive[i] = true
	}
	for _, delIdx := range deleteOrder {
		gotMeta, ok := table.delete(tags[delIdx])
		if !ok || gotMeta != metas[delIdx] {
			t.Fatalf("delete(%d) = %x, %t; want %x, true", delIdx, gotMeta, ok, metas[delIdx])
		}
		delete(alive, delIdx)
		if table.len() != len(alive) {
			t.Fatalf("len = %d, want %d", table.len(), len(alive))
		}
		if table.contains(tags[delIdx]) {
			t.Fatalf("deleted tag %d still found", delIdx)
		}
		for i := range alive {
			idx, found := table.find(tags[i])
			if !found || table.keys[idx] != keys[i] || table.meta[idx] != metas[i] {
				t.Fatalf("surviving tag %d corrupted after deleting %d", i, delIdx)
			}
		}
		for slot := range uint64(len(table.tags)) {
			if !table.isOccupied(slot) && table.keys[slot] != ([32]byte{}) {
				t.Fatalf("unoccupied slot %d retained non-zero key after deleting %d", slot, delIdx)
			}
		}
	}
}

func TestInboundTagTableGrowAndReleaseWipeKeys(t *testing.T) {
	var table inboundTagTable
	table.init(minInboundTableCap)
	firstKeys := table.keys

	const total = 600
	expected := make(map[uint64][32]byte, total)
	for i := range total {
		tag := uint64(i)*0x9e3779b97f4a7c15 + 1
		var key [32]byte
		key[0] = byte(i)
		key[1] = byte(i >> 8)
		key[31] = 0x77
		table.put(tag, key, packTagMeta(uint32(i%17), 1, uint16(i)))
		expected[tag] = key
	}
	// Old backing keys slice must have been wiped on grow.
	for i := range firstKeys {
		if firstKeys[i] != ([32]byte{}) {
			t.Fatalf("old keys slice index %d not wiped after grow", i)
		}
	}
	if table.len() != total {
		t.Fatalf("len = %d, want %d", table.len(), total)
	}
	for tag, wantKey := range expected {
		idx, ok := table.find(tag)
		if !ok || table.keys[idx] != wantKey {
			t.Fatalf("tag %x lookup failed after grow", tag)
		}
	}

	// Verify releaseSensitive wipes the active keys slice.
	activeKeys := table.keys
	table.releaseSensitive()
	for i := range activeKeys {
		if activeKeys[i] != ([32]byte{}) {
			t.Fatalf("active keys index %d not wiped by releaseSensitive", i)
		}
	}
	if table.len() != 0 || table.tags != nil || table.keys != nil {
		t.Fatal("releaseSensitive did not reset table state")
	}
}
