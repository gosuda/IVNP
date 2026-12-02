package garlicecies

import (
	"reflect"
	"testing"
)

func TestECIESNoScanLayoutGuard(t *testing.T) {
	t.Parallel()

	var table inboundTagTable
	checks := []struct {
		name string
		typ  reflect.Type
	}{
		{"inboundTagTable.tags elem", reflect.TypeOf(table.tags).Elem()},
		{"inboundTagTable.keys elem", reflect.TypeOf(table.keys).Elem()},
		{"inboundTagTable.meta elem", reflect.TypeOf(table.meta).Elem()},
		{"inboundTagTable.occ elem", reflect.TypeOf(table.occ).Elem()},
		{"tagEntry", reflect.TypeFor[tagEntry]()},
		{"receiveTag", reflect.TypeFor[receiveTag]()},
		{"SessionTag", reflect.TypeFor[SessionTag]()},
		{"ACK", reflect.TypeFor[ACK]()},
		{"nextKey", reflect.TypeFor[nextKey]()},
		{"existingEncryptPlan", reflect.TypeFor[existingEncryptPlan]()},
	}
	for _, tc := range checks {
		if typeHasPointers(tc.typ) {
			t.Errorf("%s (%v) contains Go pointers; expected noscan", tc.name, tc.typ)
		}
	}
}
