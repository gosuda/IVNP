package addressbook

import (
	"reflect"
	"testing"
)

func countAddressbookReflectPointers(t reflect.Type) int {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.Chan, reflect.Map, reflect.Func, reflect.Slice, reflect.String:
		return 1
	case reflect.Interface:
		return 2
	case reflect.Array:
		if t.Len() == 0 {
			return 0
		}
		return t.Len() * countAddressbookReflectPointers(t.Elem())
	case reflect.Struct:
		total := 0
		for i := range t.NumField() {
			total += countAddressbookReflectPointers(t.Field(i).Type)
		}
		return total
	default:
		return 0
	}
}

func TestAddressBookNoScanLayoutGuard(t *testing.T) {
	t.Parallel()

	checks := []struct {
		name string
		typ  reflect.Type
	}{
		{"snapshotSlot", reflect.TypeFor[snapshotSlot]()},
		{"destSpan", reflect.TypeFor[destSpan]()},
		{"destChunkSpan", reflect.TypeFor[destChunkSpan]()},
		{"sourceEntry", reflect.TypeFor[sourceEntry]()},
		{"remoteEntry", reflect.TypeFor[remoteEntry]()},
	}
	for _, tc := range checks {
		if ptrs := countAddressbookReflectPointers(tc.typ); ptrs != 0 {
			t.Errorf("%s pointer count = %d, want 0 (noscan)", tc.name, ptrs)
		}
	}
}
