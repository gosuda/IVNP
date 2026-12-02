package garlicecies

import (
	"encoding/binary"
	"math/bits"
	"math/rand/v2"
	"testing"
)

type oracleTagEntry struct {
	key  [32]byte
	meta uint64
}

type inboundTableOracleHarness struct {
	rng           *rand.Rand
	table         inboundTagTable
	oracle        map[uint64]oracleTagEntry
	liveTags      []uint64
	livePos       map[uint64]int
	collisionTags []uint64
}

func newInboundTableOracleHarness() *inboundTableOracleHarness {
	collisionTags := make([]uint64, 0, 16)
	for cand := uint64(0); len(collisionTags) < 16; cand++ {
		if (hashTagU64(cand) & 63) >= 61 {
			collisionTags = append(collisionTags, cand)
		}
	}
	return &inboundTableOracleHarness{
		rng:           rand.New(rand.NewPCG(0xec1e501, 0x7ab1e02)),
		oracle:        make(map[uint64]oracleTagEntry),
		liveTags:      make([]uint64, 0, 512),
		livePos:       make(map[uint64]int),
		collisionTags: collisionTags,
	}
}

func (h *inboundTableOracleHarness) makeEntry() oracleTagEntry {
	v := h.rng.Uint64()
	var k [32]byte
	binary.LittleEndian.PutUint64(k[0:8], v)
	binary.LittleEndian.PutUint64(k[8:16], v^0x9e3779b97f4a7c15)
	binary.LittleEndian.PutUint64(k[16:24], bits.RotateLeft64(v, 17))
	binary.LittleEndian.PutUint64(k[24:32], ^v)
	return oracleTagEntry{
		key:  k,
		meta: packTagMeta(h.rng.Uint32(), h.rng.Uint32(), uint16(h.rng.Uint32())),
	}
}

func (h *inboundTableOracleHarness) trackInsert(tag uint64, entry oracleTagEntry) {
	if _, exists := h.oracle[tag]; !exists {
		h.livePos[tag] = len(h.liveTags)
		h.liveTags = append(h.liveTags, tag)
	}
	h.oracle[tag] = entry
}

func (h *inboundTableOracleHarness) trackDelete(tag uint64) {
	pos, ok := h.livePos[tag]
	if !ok {
		return
	}
	last := h.liveTags[len(h.liveTags)-1]
	h.liveTags[pos] = last
	h.livePos[last] = pos
	h.liveTags = h.liveTags[:len(h.liveTags)-1]
	delete(h.livePos, tag)
	delete(h.oracle, tag)
}

func (h *inboundTableOracleHarness) pickInsertTag() uint64 {
	switch h.rng.IntN(10) {
	case 0:
		return 0
	case 1, 2:
		return h.collisionTags[h.rng.IntN(len(h.collisionTags))]
	default:
		return h.rng.Uint64()
	}
}

func (h *inboundTableOracleHarness) stepInsert() {
	tag := h.pickInsertTag()
	entry := h.makeEntry()
	h.table.put(tag, entry.key, entry.meta)
	h.trackInsert(tag, entry)
}

func (h *inboundTableOracleHarness) stepOverwrite() {
	if len(h.liveTags) == 0 {
		h.stepInsert()
		return
	}
	tag := h.liveTags[h.rng.IntN(len(h.liveTags))]
	entry := h.makeEntry()
	h.table.put(tag, entry.key, entry.meta)
	h.trackInsert(tag, entry)
}

func (h *inboundTableOracleHarness) stepLookup(t testing.TB, step int) {
	t.Helper()
	tag := h.rng.Uint64()
	if len(h.liveTags) > 0 && h.rng.IntN(2) == 0 {
		tag = h.liveTags[h.rng.IntN(len(h.liveTags))]
	}
	want, wantOK := h.oracle[tag]
	idx, gotOK := h.table.find(tag)
	if gotOK != wantOK {
		t.Fatalf("step %d: find(%x) ok=%t, want %t", step, tag, gotOK, wantOK)
	}
	if h.table.contains(tag) != wantOK {
		t.Fatalf("step %d: contains(%x) mismatch", step, tag)
	}
	if gotOK && (h.table.keys[idx] != want.key || h.table.meta[idx] != want.meta) {
		t.Fatalf("step %d: find(%x) data mismatch", step, tag)
	}
}

func (h *inboundTableOracleHarness) stepDelete(t testing.TB, step int) {
	t.Helper()
	if len(h.liveTags) == 0 || h.rng.IntN(5) == 0 {
		tag := h.rng.Uint64()
		if _, exists := h.oracle[tag]; exists {
			return
		}
		if _, ok := h.table.delete(tag); ok {
			t.Fatalf("step %d: delete absent tag %x succeeded", step, tag)
		}
		return
	}
	tag := h.liveTags[h.rng.IntN(len(h.liveTags))]
	want := h.oracle[tag]
	if h.rng.IntN(2) == 0 {
		gotMeta, ok := h.table.delete(tag)
		if !ok || gotMeta != want.meta {
			t.Fatalf("step %d: delete(%x) = (%x, %t), want (%x, true)", step, tag, gotMeta, ok, want.meta)
		}
	} else {
		idx, ok := h.table.find(tag)
		if !ok || h.table.meta[idx] != want.meta || h.table.keys[idx] != want.key {
			t.Fatalf("step %d: pre-deleteAt find(%x) failed", step, tag)
		}
		h.table.deleteAt(idx)
	}
	h.trackDelete(tag)
	if h.table.contains(tag) {
		t.Fatalf("step %d: deleted tag %x still present", step, tag)
	}
}

func (h *inboundTableOracleHarness) stepChurn(t testing.TB, step int) {
	t.Helper()
	for range 12 {
		if len(h.liveTags) > 0 && h.rng.IntN(2) == 0 {
			tag := h.liveTags[h.rng.IntN(len(h.liveTags))]
			want := h.oracle[tag]
			gotMeta, ok := h.table.delete(tag)
			if !ok || gotMeta != want.meta {
				t.Fatalf("step %d churn: delete(%x) failed", step, tag)
			}
			h.trackDelete(tag)
			continue
		}
		tag := h.collisionTags[h.rng.IntN(len(h.collisionTags))]
		if h.rng.IntN(2) == 0 {
			tag = h.rng.Uint64()
		}
		entry := h.makeEntry()
		h.table.put(tag, entry.key, entry.meta)
		h.trackInsert(tag, entry)
	}
}

func (h *inboundTableOracleHarness) stepRelease(t testing.TB, step int) {
	t.Helper()
	oldKeys := h.table.keys
	h.table.releaseSensitive()
	for i := range oldKeys {
		if oldKeys[i] != ([32]byte{}) {
			t.Fatalf("step %d: releaseSensitive left key[%d] non-zero", step, i)
		}
	}
	clear(h.oracle)
	clear(h.livePos)
	h.liveTags = h.liveTags[:0]
}

func (h *inboundTableOracleHarness) verifyFull(t testing.TB, step int) {
	t.Helper()
	if h.table.len() != len(h.oracle) {
		t.Fatalf("step %d: table.len()=%d, oracle=%d", step, h.table.len(), len(h.oracle))
	}
	occBits := 0
	for _, w := range h.table.occ {
		occBits += bits.OnesCount64(w)
	}
	if occBits != h.table.len() {
		t.Fatalf("step %d: occupied bitcount=%d, table.len()=%d", step, occBits, h.table.len())
	}
	for slot := range uint64(len(h.table.tags)) {
		if h.table.isOccupied(slot) {
			continue
		}
		if h.table.keys[slot] != ([32]byte{}) || h.table.tags[slot] != 0 || h.table.meta[slot] != 0 {
			t.Fatalf("step %d: unoccupied slot %d not wiped (tag=%x meta=%x)", step, slot, h.table.tags[slot], h.table.meta[slot])
		}
	}
	for tag, want := range h.oracle {
		idx, ok := h.table.find(tag)
		if !ok {
			t.Fatalf("step %d: missing tag %x", step, tag)
		}
		if h.table.keys[idx] != want.key || h.table.meta[idx] != want.meta {
			t.Fatalf("step %d: tag %x mismatch: got meta=%x want meta=%x", step, tag, h.table.meta[idx], want.meta)
		}
	}
}

func (h *inboundTableOracleHarness) runStep(t testing.TB, step int) {
	t.Helper()
	op := h.rng.IntN(100)
	switch {
	case op < 35:
		h.stepInsert()
	case op < 50:
		h.stepOverwrite()
	case op < 70:
		h.stepLookup(t, step)
	case op < 90:
		h.stepDelete(t, step)
	case op < 96:
		h.table.ensureAdditional(1 + h.rng.IntN(128))
	case op < 99:
		h.stepChurn(t, step)
	default:
		h.stepRelease(t, step)
	}
	if h.table.len() != len(h.oracle) {
		t.Fatalf("step %d: len mismatch got=%d want=%d", step, h.table.len(), len(h.oracle))
	}
	if step%250 == 0 {
		h.verifyFull(t, step)
	}
}

func TestInboundTagTableDifferentialOracle(t *testing.T) {
	t.Parallel()

	h := newInboundTableOracleHarness()
	const totalSteps = 10_000
	for step := range totalSteps {
		h.runStep(t, step)
	}
	h.verifyFull(t, totalSteps)
	h.table.releaseSensitive()
	if h.table.len() != 0 {
		t.Fatalf("post-release len=%d, want 0", h.table.len())
	}
}
