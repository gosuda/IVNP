package veil

import (
	"reflect"
	"testing"
)

func countVeilReflectPointers(t reflect.Type) int {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.Chan, reflect.Map, reflect.Func, reflect.Slice, reflect.String:
		return 1
	case reflect.Interface:
		return 2
	case reflect.Array:
		if t.Len() == 0 {
			return 0
		}
		return t.Len() * countVeilReflectPointers(t.Elem())
	case reflect.Struct:
		total := 0
		for i := range t.NumField() {
			total += countVeilReflectPointers(t.Field(i).Type)
		}
		return total
	default:
		return 0
	}
}

func TestVeilReplayRingNoScanLayoutGuard(t *testing.T) {
	t.Parallel()

	checks := []struct {
		name string
		typ  reflect.Type
	}{
		{"ReplayRing", reflect.TypeFor[ReplayRing]()},
		{"replayEntry", reflect.TypeFor[replayEntry]()},
		{"AuthClaims", reflect.TypeFor[AuthClaims]()},
	}
	for _, tc := range checks {
		if ptrs := countVeilReflectPointers(tc.typ); ptrs != 0 {
			t.Errorf("%s pointer count = %d, want 0 (noscan)", tc.name, ptrs)
		}
	}
}
