package tunnel

import (
	"reflect"
	"testing"
)

func countTunnelReflectPointers(t reflect.Type) int {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.Chan, reflect.Map, reflect.Func, reflect.Slice, reflect.String:
		return 1
	case reflect.Interface:
		return 2
	case reflect.Array:
		if t.Len() == 0 {
			return 0
		}
		return t.Len() * countTunnelReflectPointers(t.Elem())
	case reflect.Struct:
		total := 0
		for i := range t.NumField() {
			total += countTunnelReflectPointers(t.Field(i).Type)
		}
		return total
	default:
		return 0
	}
}

func TestTunnelNoScanLayoutGuard(t *testing.T) {
	t.Parallel()

	tokenType := reflect.TypeFor[CircuitToken]()
	if ptrs := countTunnelReflectPointers(tokenType); ptrs != 0 {
		t.Errorf("CircuitToken pointer count = %d, want 0 (noscan)", ptrs)
	}
	if sz := tokenType.Size(); sz != 16 {
		t.Errorf("CircuitToken size = %dB, want 16B", sz)
	}
}
