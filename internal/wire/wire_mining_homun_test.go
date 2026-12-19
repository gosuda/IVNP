package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

type wireOp struct {
	kind  uint8
	val64 uint64
	data  []byte
	skip  int
}

func TestMiningCursorWriterRoundTripAndBounds(t *testing.T) {
	t.Parallel()

	opGen := homun.Custom(func(s *homun.Source) wireOp {
		kind := s.Draw(gen.UintRange[uint8](0, 5))
		switch kind {
		case 0:
			return wireOp{kind: 0, val64: uint64(s.Draw(gen.Uint8()))}
		case 1:
			return wireOp{kind: 1, val64: uint64(s.Draw(gen.Uint16()))}
		case 2:
			return wireOp{kind: 2, val64: uint64(s.Draw(gen.Uint32()))}
		case 3:
			return wireOp{kind: 3, val64: s.Draw(gen.Uint64())}
		case 4:
			return wireOp{kind: 4, data: s.Draw(gen.Bytes(0, 32))}
		default:
			return wireOp{kind: 5, skip: s.Draw(gen.IntRange(0, 16))}
		}
	})

	homun.Check(t, func(t *homun.T) {
		ops := t.Draw("ops", gen.SliceOf(opGen, 0, 24))
		total := 0
		for _, op := range ops {
			switch op.kind {
			case 0:
				total += 1
			case 1:
				total += 2
			case 2:
				total += 4
			case 3:
				total += 8
			case 4:
				total += len(op.data)
			case 5:
				total += op.skip
			}
		}

		buf := make([]byte, total)
		w := NewWriter(buf)
		for i, op := range ops {
			var err error
			switch op.kind {
			case 0:
				err = w.PutU8(uint8(op.val64))
			case 1:
				err = w.PutU16(uint16(op.val64))
			case 2:
				err = w.PutU32(uint32(op.val64))
			case 3:
				err = w.PutU64(op.val64)
			case 4:
				err = w.Put(op.data)
			case 5:
				var slot []byte
				slot, err = w.Reserve(op.skip)
				if err == nil {
					for j := range slot {
						slot[j] = byte(i + j)
					}
				}
			}
			if err != nil {
				t.Fatalf("op %d (kind=%d) failed on exact buffer: %v", i, op.kind, err)
			}
		}
		if w.Available() != 0 || w.Offset() != total || len(w.Bytes()) != total {
			t.Fatalf("writer end state: off=%d avail=%d len=%d want=%d", w.Offset(), w.Available(), len(w.Bytes()), total)
		}

		// Verify big-endian reads match and zero-copy aliasing holds.
		c := NewCursor(w.Bytes())
		for i, op := range ops {
			switch op.kind {
			case 0:
				v, err := c.ReadU8()
				if err != nil || v != uint8(op.val64) {
					t.Fatalf("op %d ReadU8 = (%d, %v), want %d", i, v, err, op.val64)
				}
			case 1:
				v, err := c.ReadU16()
				if err != nil || v != uint16(op.val64) {
					t.Fatalf("op %d ReadU16 = (%d, %v), want %d", i, v, err, op.val64)
				}
			case 2:
				v, err := c.ReadU32()
				if err != nil || v != uint32(op.val64) {
					t.Fatalf("op %d ReadU32 = (%d, %v), want %d", i, v, err, op.val64)
				}
			case 3:
				v, err := c.ReadU64()
				if err != nil || v != op.val64 {
					t.Fatalf("op %d ReadU64 = (%d, %v), want %d", i, v, err, op.val64)
				}
			case 4:
				off := c.Offset()
				got, err := c.ReadBytes(len(op.data))
				if err != nil || !bytes.Equal(got, op.data) {
					t.Fatalf("op %d ReadBytes err=%v mismatch", i, err)
				}
				if len(op.data) > 0 && &got[0] != &buf[off] {
					t.Fatalf("op %d ReadBytes copied instead of borrowing", i)
				}
			case 5:
				if err := c.Skip(op.skip); err != nil {
					t.Fatalf("op %d Skip(%d) failed: %v", i, op.skip, err)
				}
			}
		}
		if !c.Done() || c.Remaining() != 0 {
			t.Fatalf("cursor not done: off=%d rem=%d", c.Offset(), c.Remaining())
		}

		// Short buffer checks on total-1 must fail with ErrShortBuffer without advancing offset.
		if total > 0 {
			shortW := NewWriter(make([]byte, total-1))
			var writeShortErr error
			for _, op := range ops {
				before := shortW.Offset()
				var err error
				switch op.kind {
				case 0:
					err = shortW.PutU8(uint8(op.val64))
				case 1:
					err = shortW.PutU16(uint16(op.val64))
				case 2:
					err = shortW.PutU32(uint32(op.val64))
				case 3:
					err = shortW.PutU64(op.val64)
				case 4:
					err = shortW.Put(op.data)
				case 5:
					_, err = shortW.Reserve(op.skip)
				}
				if err != nil {
					if !errors.Is(err, ErrShortBuffer) {
						t.Fatalf("short writer err=%v, want ErrShortBuffer", err)
					}
					if shortW.Offset() != before {
						t.Fatalf("failed short write changed offset from %d to %d", before, shortW.Offset())
					}
					writeShortErr = err
					break
				}
			}
			if writeShortErr == nil {
				t.Fatalf("replaying %d-byte ops into %d-byte writer unexpectedly succeeded", total, total-1)
			}

			shortC := NewCursor(buf[:total-1])
			var readShortErr error
			for _, op := range ops {
				before := shortC.Offset()
				var err error
				switch op.kind {
				case 0:
					_, err = shortC.ReadU8()
				case 1:
					_, err = shortC.ReadU16()
				case 2:
					_, err = shortC.ReadU32()
				case 3:
					_, err = shortC.ReadU64()
				case 4:
					_, err = shortC.ReadBytes(len(op.data))
				case 5:
					err = shortC.Skip(op.skip)
				}
				if err != nil {
					if !errors.Is(err, ErrShortBuffer) {
						t.Fatalf("short cursor err=%v, want ErrShortBuffer", err)
					}
					if shortC.Offset() != before {
						t.Fatalf("failed short read changed offset from %d to %d", before, shortC.Offset())
					}
					readShortErr = err
					break
				}
			}
			if readShortErr == nil {
				t.Fatalf("replaying %d-byte ops from %d-byte cursor unexpectedly succeeded", total, total-1)
			}

			for _, badLen := range []int{-1, math.MinInt} {
				if _, err := shortC.ReadBytes(badLen); !errors.Is(err, ErrLargeField) {
					t.Fatalf("ReadBytes(%d) = %v, want ErrLargeField", badLen, err)
				}
				if err := shortC.Skip(badLen); !errors.Is(err, ErrLargeField) {
					t.Fatalf("Skip(%d) = %v, want ErrLargeField", badLen, err)
				}
				if _, err := shortW.Reserve(badLen); !errors.Is(err, ErrLargeField) {
					t.Fatalf("Reserve(%d) = %v, want ErrLargeField", badLen, err)
				}
			}
			_ = binary.BigEndian
		}
		// Zero-value Cursor and Writer reject non-empty operations cleanly.
		var zc Cursor
		var zw Writer
		if _, err := zc.ReadU8(); !errors.Is(err, ErrShortBuffer) {
			t.Fatalf("zero Cursor.ReadU8 = %v", err)
		}
		if err := zw.PutU8(1); !errors.Is(err, ErrShortBuffer) {
			t.Fatalf("zero Writer.PutU8 = %v", err)
		}
		if _, err := zc.ReadBytes(0); err != nil {
			t.Fatalf("zero Cursor.ReadBytes(0) = %v", err)
		}
		if _, err := zw.Reserve(0); err != nil {
			t.Fatalf("zero Writer.Reserve(0) = %v", err)
		}
	}, homun.WithChecks(250), homun.WithSwarm())
}
