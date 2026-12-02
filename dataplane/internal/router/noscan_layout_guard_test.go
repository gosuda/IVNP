package router

import (
	"reflect"
	"testing"

	"gosuda.org/ivnp/internal/parallelism"
)

func countReflectPointers(t reflect.Type) int {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.Chan, reflect.Map, reflect.Func, reflect.Slice, reflect.String:
		return 1
	case reflect.Interface:
		return 2
	case reflect.Array:
		if t.Len() == 0 {
			return 0
		}
		return t.Len() * countReflectPointers(t.Elem())
	case reflect.Struct:
		total := 0
		for i := range t.NumField() {
			total += countReflectPointers(t.Field(i).Type)
		}
		return total
	default:
		return 0
	}
}

func TestRouterNoScanLayoutGuard(t *testing.T) {
	t.Parallel()

	noscanTypes := []struct {
		name string
		typ  reflect.Type
	}{
		{"ntcp2ReplayRing", reflect.TypeFor[ntcp2ReplayRing]()},
		{"ssu2RetryLimiter", reflect.TypeFor[ssu2RetryLimiter]()},
		{"ssu2RetrySlot", reflect.TypeFor[ssu2RetrySlot]()},
		{"ssu2RetryKey", reflect.TypeFor[ssu2RetryKey]()},
		{"ssu2SentSlot", reflect.TypeFor[ssu2SentSlot]()},
		{"ssu2SetupPacket", reflect.TypeFor[ssu2SetupPacket]()},
		{"ssu2DispatchEntry", reflect.TypeFor[ssu2DispatchEntry]()},
		{"ssu2HintTable", reflect.TypeFor[ssu2HintTable]()},
		{"ssu2RelayTagLease", reflect.TypeFor[ssu2RelayTagLease]()},
		{"ssu2RelayIntroClaim", reflect.TypeFor[ssu2RelayIntroClaim]()},
	}
	for _, tc := range noscanTypes {
		if ptrs := countReflectPointers(tc.typ); ptrs != 0 {
			t.Errorf("%s pointer count = %d, want 0 (noscan)", tc.name, ptrs)
		}
	}

	if sz := reflect.TypeFor[ssu2SentSlot]().Size(); sz != 64 {
		t.Errorf("ssu2SentSlot size = %dB, want 64B (1 cache line)", sz)
	}

	line := uintptr(parallelism.CacheLineSize)
	paddedTypes := []struct {
		name string
		typ  reflect.Type
	}{
		{"replayShard", reflect.TypeFor[replayShard]()},
		{"establishedCacheShard", reflect.TypeFor[establishedCacheShard]()},
		{"vquicCIDShard", reflect.TypeFor[vquicCIDShard]()},
		{"domainRouteSlot", reflect.TypeFor[domainRouteSlot]()},
	}
	for _, tc := range paddedTypes {
		if sz := tc.typ.Size(); sz%line != 0 {
			t.Errorf("%s size = %dB, want multiple of CacheLineSize (%dB)", tc.name, sz, line)
		}
	}
}
