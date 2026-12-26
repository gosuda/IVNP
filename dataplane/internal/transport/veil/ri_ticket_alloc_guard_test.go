//go:build !race

package veil

import (
	"reflect"
	"testing"
)

func TestClientRICacheEntryNoScanLayoutGuard(t *testing.T) {
	typ := reflect.TypeFor[ClientRICacheEntry]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if riTicketTypeContainsPointer(f.Type) {
			t.Fatalf("ClientRICacheEntry.%s (%v) contains pointer; breaks GC noscan", f.Name, f.Type)
		}
	}
}

func riTicketTypeContainsPointer(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func, reflect.Interface, reflect.String:
		return true
	case reflect.Array:
		return riTicketTypeContainsPointer(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			if riTicketTypeContainsPointer(t.Field(i).Type) {
				return true
			}
		}
	}
	return false
}
