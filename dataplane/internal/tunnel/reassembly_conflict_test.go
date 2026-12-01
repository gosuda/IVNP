package tunnel

import (
	"bytes"
	"errors"
	"testing"

	"gosuda.org/ivnp/internal/pool"
)

func TestReassemblerRejectsAmbiguousLastAndDuplicates(t *testing.T) {
	r := NewReassembler(2, 64)
	if _, _, err := r.Add(Fragment{MessageID: 1, Number: 5, Data: []byte("late")}, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(Fragment{MessageID: 1, Number: 0, Last: true, Data: []byte("first")}, 1); !errors.Is(err, ErrFragment) {
		t.Fatalf("late fragment conflict = %v", err)
	}
	if _, _, err := r.Add(Fragment{MessageID: 2, Number: 0, Data: []byte("a")}, 2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(Fragment{MessageID: 2, Number: 0, Data: []byte("b")}, 2); !errors.Is(err, ErrFragment) {
		t.Fatalf("duplicate conflict = %v", err)
	}
	r = NewReassembler(2, 64)
	if _, _, err := r.Add(Fragment{MessageID: 3, Number: 0, Data: []byte("same")}, 3); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(Fragment{MessageID: 3, Number: 0, Last: true, Data: []byte("same")}, 3); !errors.Is(err, ErrFragment) {
		t.Fatalf("duplicate terminal conflict = %v", err)
	}
}

// +checklocksignore
func TestReassemblerEvictsAndExpiresIncompleteEntries(t *testing.T) {
	r := NewReassembler(1, 64)
	_, _, _ = r.Add(Fragment{MessageID: 1, Number: 0, Data: []byte("a")}, 1)
	_, _, _ = r.Add(Fragment{MessageID: 2, Number: 0, Data: []byte("b")}, 2)
	if len(r.entries) != 1 || r.entries[2] == nil {
		t.Fatalf("LRU entries = %#v", r.entries)
	}
	if removed := r.Expire(2); removed != 1 || len(r.entries) != 0 {
		t.Fatalf("Expire = %d, entries=%d", removed, len(r.entries))
	}
}

func TestReassemblerPooledEntryDoesNotRetainEvictedFragments(t *testing.T) {
	reassembler := NewReassembler(1, 64)
	if _, _, err := reassembler.Add(Fragment{MessageID: 1, Number: 0, Data: []byte("old")}, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reassembler.Add(Fragment{MessageID: 2, Number: 0, Data: []byte("new")}, 2); err != nil {
		t.Fatal(err)
	}
	message, done, err := reassembler.Add(Fragment{MessageID: 2, Number: 1, Last: true, Data: []byte(" tail")}, 3)
	if err != nil || !done || string(message) != "new tail" {
		t.Fatalf("reused entry message = %q, %t, %v", message, done, err)
	}
	if message, done, err = reassembler.Add(Fragment{MessageID: 1, Number: 1, Last: true, Data: []byte(" tail")}, 4); err != nil || done || message != nil {
		t.Fatalf("evicted message resumed with pooled data = %q, %t, %v", message, done, err)
	}
}

func BenchmarkReassemblerPooledFragments(b *testing.B) {
	reassembler := NewReassembler(1, 64)
	first := Fragment{Number: 0, Data: []byte("first")}
	last := Fragment{Number: 1, Last: true, Data: []byte("last")}
	b.ReportAllocs()
	for b.Loop() {
		first.MessageID++
		last.MessageID = first.MessageID
		if _, _, err := reassembler.Add(first, uint64(first.MessageID)); err != nil {
			b.Fatal(err)
		}
		if _, done, err := reassembler.Add(last, uint64(last.MessageID)); err != nil || !done {
			b.Fatalf("complete = %t, %v", done, err)
		}
	}
}

func TestReassemblerAddLeasedRoundTrip(t *testing.T) {
	reassembler := NewReassembler(2, 64)
	if data, lease, done, err := reassembler.AddLeased(Fragment{MessageID: 9, Number: 1, Last: true, Data: []byte("world")}, 1); err != nil || done || data != nil || lease != nil {
		t.Fatalf("partial AddLeased = %q, %v, %t, %v", data, lease, done, err)
	}
	data, lease, done, err := reassembler.AddLeased(Fragment{MessageID: 9, Number: 0, Data: []byte("hello ")}, 2)
	if err != nil || !done || lease == nil || string(data) != "hello world" {
		t.Fatalf("complete AddLeased = %q, %v, %t, %v", data, lease, done, err)
	}
	lease.ReleaseSensitive()
}

func TestReassemblerWipesFragmentLeasesOnExpireAndCompletion(t *testing.T) {
	marker := bytes.Repeat([]byte{0xD7}, 128)
	r := NewReassembler(2, 1024)
	if _, _, err := r.Add(Fragment{MessageID: 42, Number: 0, Data: marker}, 10); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	entry := r.entries[42]
	if entry == nil || entry.leases[0] == nil {
		r.mu.Unlock()
		t.Fatal("expected retained fragment lease")
	}
	r.mu.Unlock()

	if removed := r.Expire(10); removed != 1 {
		t.Fatalf("Expire = %d, want 1", removed)
	}

	// Immediately acquiring from the same 256-byte slab class must never reveal
	// unwiped fragment plaintext.
	for range 4 {
		lease, ok := pool.AcquireLease(len(marker))
		if !ok {
			t.Fatal("AcquireLease failed")
		}
		buf, ok := lease.Bytes(len(marker))
		if !ok {
			lease.Release()
			t.Fatal("Bytes failed")
		}
		if bytes.Contains(buf, marker[:16]) {
			lease.ReleaseSensitive()
			t.Fatal("expired fragment slab retained plaintext bytes after release")
		}
		lease.Release()
	}
}

func BenchmarkReassemblerAddLeased(b *testing.B) {
	reassembler := NewReassembler(1, 64)
	first := Fragment{Number: 0, Data: []byte("first")}
	last := Fragment{Number: 1, Last: true, Data: []byte("last")}
	b.ReportAllocs()
	for b.Loop() {
		first.MessageID++
		last.MessageID = first.MessageID
		if _, _, _, err := reassembler.AddLeased(first, uint64(first.MessageID)); err != nil {
			b.Fatal(err)
		}
		_, lease, done, err := reassembler.AddLeased(last, uint64(last.MessageID))
		if err != nil || !done {
			b.Fatalf("complete = %t, %v", done, err)
		}
		lease.Release()
	}
}
