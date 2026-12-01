package vquic

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestFallbackSlotUsesInt64LastUsedNano(t *testing.T) {
	typ := reflect.TypeFor[fallbackSlot]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Type == reflect.TypeFor[time.Time]() {
			t.Errorf("fallbackSlot field %s still uses time.Time; want int64 nanos", f.Name)
		}
	}
	f, ok := typ.FieldByName("lastUsedNano")
	if !ok || f.Type.Kind() != reflect.Int64 {
		t.Fatalf("fallbackSlot.lastUsedNano missing or wrong kind: ok=%t field=%v", ok, f.Type)
	}
}

func TestUDPFallbackProxyEvictsOldestByLastUsedNano(t *testing.T) {
	p := NewUDPFallbackProxy(2, time.Second, nil)
	defer p.Close()

	s1 := &fallbackSlot{stopCh: make(chan struct{}), lastUsedNano: 100}
	s2 := &fallbackSlot{stopCh: make(chan struct{}), lastUsedNano: 50}
	s3 := &fallbackSlot{stopCh: make(chan struct{}), lastUsedNano: 200}

	p.mu.Lock()
	p.slots[netip.MustParseAddrPort("127.0.0.1:1001")] = s1
	p.slots[netip.MustParseAddrPort("127.0.0.1:1002")] = s2
	p.slots[netip.MustParseAddrPort("127.0.0.1:1003")] = s3
	evicted := p.evictOldestLocked()
	remaining := len(p.slots)
	clear(p.slots)
	p.mu.Unlock()

	if evicted != s2 {
		t.Fatalf("evictOldestLocked() = %p, want oldest slot %p", evicted, s2)
	}
	if remaining != 2 {
		t.Fatalf("remaining slots = %d, want 2", remaining)
	}
}
