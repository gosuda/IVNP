package ssu2

import (
	"bytes"
	"testing"
)

func TestACKTrackerMergesAndOrdersRanges(t *testing.T) {
	var tracker ACKTracker
	for _, packet := range []uint32{5, 7, 6, 2} {
		tracker.Observe(packet)
	}
	ranges := tracker.RangesInto(make([]ACKRange, 0, 4))
	if len(ranges) != 2 || ranges[0] != (ACKRange{Start: 5, End: 7}) || ranges[1] != (ACKRange{Start: 2, End: 2}) {
		t.Fatalf("ranges = %#v", ranges)
	}
}

func TestACKRangesWireRoundTrip(t *testing.T) {
	ranges := []ACKRange{{Start: 8, End: 10}, {Start: 5, End: 6}, {Start: 0, End: 2}}
	encoded, err := MarshalACKRanges(nil, ranges)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 0, 10, 2, 1, 2, 2, 3}
	if !bytes.Equal(encoded, want) {
		t.Fatalf("encoded ACK = %x, want %x", encoded, want)
	}
	decoded, err := ParseACKRanges(encoded, make([]ACKRange, 0, MaxACKRanges))
	if err != nil || len(decoded) != len(ranges) {
		t.Fatalf("decoded ACK = %#v, %v", decoded, err)
	}
	for index := range ranges {
		if decoded[index] != ranges[index] {
			t.Fatalf("decoded range %d = %#v, want %#v", index, decoded[index], ranges[index])
		}
	}
}

func TestACKRangesEncodeLongRunAndRejectMalformed(t *testing.T) {
	encoded, err := MarshalACKRanges(nil, []ACKRange{{Start: 0, End: 600}})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseACKRanges(encoded, make([]ACKRange, 0, MaxACKRanges))
	if err != nil || len(decoded) != 3 || decoded[0] != (ACKRange{Start: 345, End: 600}) || decoded[1] != (ACKRange{Start: 90, End: 344}) || decoded[2] != (ACKRange{Start: 0, End: 89}) {
		t.Fatalf("long ACK = %#v, %v", decoded, err)
	}
	if _, err = MarshalACKRanges(nil, []ACKRange{{Start: 1, End: 2}, {Start: 2, End: 2}}); err == nil {
		t.Fatal("overlapping ranges were accepted")
	}
	if _, err = ParseACKRanges([]byte{0, 0, 0, 1, 0, 0, 0}, make([]ACKRange, 0, 2)); err == nil {
		t.Fatal("zero ACK range was accepted")
	}
}

func TestACKTrackerRejectsReplayBelowEvictedWindow(t *testing.T) {
	var tracker ACKTracker
	if !tracker.ObserveNew(1) {
		t.Fatal("first delivery of packet 1 was rejected")
	}
	for packet := uint32(3); packet <= 129; packet += 2 {
		if !tracker.ObserveNew(packet) {
			t.Fatalf("first delivery of packet %d was rejected", packet)
		}
	}
	if tracker.ObserveNew(1) {
		t.Fatal("replay of evicted packet 1 was accepted with a full window")
	}
	if !tracker.ObserveNew(4) {
		t.Fatal("first delivery of gap packet 4 was rejected")
	}
	if tracker.ObserveNew(1) {
		t.Fatal("replay of evicted packet 1 was accepted after a merge freed a range")
	}
	if tracker.ObserveNew(0) {
		t.Fatal("packet 0 below the evicted range was accepted")
	}
	if !tracker.ObserveNew(2) || tracker.ObserveNew(2) {
		t.Fatal("never-seen packet 2 above the evicted range was not accepted exactly once")
	}
	if !tracker.ObserveNew(6) {
		t.Fatal("first delivery of in-window gap packet 6 was rejected")
	}
	if tracker.ObserveNew(6) {
		t.Fatal("replay of in-window packet 6 was accepted")
	}
}

func TestACKTrackerUnlockedMatchesLocked(t *testing.T) {
	var locked, unlocked ACKTracker
	for _, pn := range []uint32{5, 7, 6, 2, 5, 10, 9} {
		gotL := locked.ObserveNew(pn)
		gotU := unlocked.ObserveNewUnlocked(pn)
		if gotL != gotU {
			t.Fatalf("ObserveNew(%d): locked=%t unlocked=%t", pn, gotL, gotU)
		}
	}
	rL := locked.RangesInto(make([]ACKRange, 0, MaxACKRanges))
	rU := unlocked.RangesIntoUnlocked(make([]ACKRange, 0, MaxACKRanges))
	if len(rL) != len(rU) {
		t.Fatalf("ranges len: locked=%d unlocked=%d", len(rL), len(rU))
	}
	for i := range rL {
		if rL[i] != rU[i] {
			t.Fatalf("range[%d]: locked=%+v unlocked=%+v", i, rL[i], rU[i])
		}
	}
}

func TestACKRangesRoundTripBeyond16321Packets(t *testing.T) {
	// A contiguous run beyond 256 + 63*255 = 16321 packets previously emitted
	// 1 + 64 = 65 wire ranges, causing ParseACKRanges with cap=MaxACKRanges to
	// fail with ErrACK on every subsequent ACK.
	encoded, err := MarshalACKRanges(nil, []ACKRange{{Start: 0, End: 25000}})
	if err != nil {
		t.Fatalf("MarshalACKRanges(0..25000): %v", err)
	}
	var dst [MaxACKRanges]ACKRange
	decoded, err := ParseACKRanges(encoded, dst[:0])
	if err != nil {
		t.Fatalf("ParseACKRanges(0..25000): %v", err)
	}
	if len(decoded) != MaxACKRanges {
		t.Fatalf("decoded range count = %d, want %d", len(decoded), MaxACKRanges)
	}
	if decoded[0].End != 25000 {
		t.Fatalf("highest acked = %d, want 25000", decoded[0].End)
	}
}
