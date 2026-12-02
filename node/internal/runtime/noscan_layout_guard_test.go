package noderuntime

import (
	"reflect"
	"testing"
)

func countRuntimeReflectPointers(t reflect.Type) int {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.Chan, reflect.Map, reflect.Func, reflect.Slice, reflect.String:
		return 1
	case reflect.Interface:
		return 2
	case reflect.Array:
		if t.Len() == 0 {
			return 0
		}
		return t.Len() * countRuntimeReflectPointers(t.Elem())
	case reflect.Struct:
		total := 0
		for i := range t.NumField() {
			total += countRuntimeReflectPointers(t.Field(i).Type)
		}
		return total
	default:
		return 0
	}
}

func TestMigrationCoordinatorNoScanLayoutGuard(t *testing.T) {
	t.Parallel()

	checks := []struct {
		name string
		typ  reflect.Type
	}{
		{"remoteTrack", reflect.TypeFor[remoteTrack]()},
		{"netTrack", reflect.TypeFor[netTrack]()},
		{"netMemberSnapshot", reflect.TypeFor[netMemberSnapshot]()},
		{"prepareKey", reflect.TypeFor[prepareKey]()},
		{"coordTelemetryEvent", reflect.TypeFor[coordTelemetryEvent]()},
		{"coordPreparedEvent", reflect.TypeFor[coordPreparedEvent]()},
		{"coordEstablishedEvent", reflect.TypeFor[coordEstablishedEvent]()},
	}
	for _, tc := range checks {
		if ptrs := countRuntimeReflectPointers(tc.typ); ptrs != 0 {
			t.Errorf("%s pointer count = %d, want 0 (noscan)", tc.name, ptrs)
		}
	}
}
