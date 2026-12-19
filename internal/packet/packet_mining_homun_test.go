package packet

import (
	"bytes"
	"math"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestMiningPacketBufferModelEquivalence(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		reserved := t.Draw("reserved", gen.IntRangeEdges(0, 64, 0, 1, 64))
		payloadCap := t.Draw("payload_cap", gen.IntRangeEdges(0, 128, 0, 1, 128))
		buf, ok := Acquire(reserved, payloadCap)
		if !ok {
			t.Fatalf("Acquire(%d, %d) failed", reserved, payloadCap)
		}
		released := false
		defer func() {
			if !released {
				buf.Release()
			}
		}()

		model := make([]byte, reserved+payloadCap)
		mStart, mEnd := reserved, reserved

		steps := t.Draw("steps", gen.IntRange(1, 32))
		for step := range steps {
			op := t.Draw("op", gen.UintRange[uint8](0, 4))
			n := t.Draw("n", gen.IntRangeEdges(-1, reserved+payloadCap+2, -1, 0, 1))
			applyBufferModelStep(t, buf, model, reserved, payloadCap, &mStart, &mEnd, step, op, n)
			assertBufferMatchesModel(t, buf, model, reserved, payloadCap, mStart, mEnd, step)
		}

		// Release exactly once; never read buf after returning it to bufferPool.
		released = true
		if t.Draw("sensitive_release", gen.Bool()) {
			buf.ReleaseSensitive()
		} else {
			buf.Release()
		}

		// Verify released-state accessors on a private released Buffer that cannot be reused by parallel tests.
		releasedBuf := &Buffer{released: true}
		if _, ok := releasedBuf.Header(); ok {
			t.Fatalf("Header succeeded after release")
		}
		if _, ok := releasedBuf.Payload(); ok {
			t.Fatalf("Payload succeeded after release")
		}
		if _, ok := releasedBuf.Bytes(); ok {
			t.Fatalf("Bytes succeeded after release")
		}
		if releasedBuf.RollbackAppend(0) {
			t.Fatalf("RollbackAppend(0) succeeded after release")
		}
	}, homun.WithChecks(300), homun.WithSwarm())
}

func applyBufferModelStep(t *homun.T, buf *Buffer, model []byte, reserved, payloadCap int, mStart, mEnd *int, step int, op uint8, n int) {
	switch op {
	case 0: // Push
		avail := 0
		if *mStart <= reserved {
			avail = *mStart
		}
		wantOK := n >= 0 && n <= avail
		got, ok := buf.Push(n)
		if ok != wantOK {
			t.Fatalf("step %d Push(%d) ok=%t want=%t (mStart=%d mEnd=%d reserved=%d)", step, n, ok, wantOK, *mStart, *mEnd, reserved)
		}
		if ok {
			*mStart -= n
			for i := range got {
				got[i] = byte(step + i)
				model[*mStart+i] = byte(step + i)
			}
		}
	case 1: // Append
		wantOK := n >= 0 && n <= reserved+payloadCap-*mEnd
		got, ok := buf.Append(n)
		if ok != wantOK {
			t.Fatalf("step %d Append(%d) ok=%t want=%t", step, n, ok, wantOK)
		}
		if ok {
			for i := range got {
				got[i] = byte(step*3 + i)
				model[*mEnd+i] = byte(step*3 + i)
			}
			*mEnd += n
		}
	case 2: // RollbackAppend
		wantOK := n >= 0 && n <= *mEnd-max(*mStart, reserved)
		ok := buf.RollbackAppend(n)
		if ok != wantOK {
			t.Fatalf("step %d RollbackAppend(%d) ok=%t want=%t", step, n, ok, wantOK)
		}
		if ok {
			clear(model[*mEnd-n : *mEnd])
			*mEnd -= n
		}
	case 3: // Consume
		wantOK := n >= 0 && n <= *mEnd-*mStart
		got, ok := buf.Consume(n)
		if ok != wantOK {
			t.Fatalf("step %d Consume(%d) ok=%t want=%t", step, n, ok, wantOK)
		}
		if ok {
			if !bytes.Equal(got, model[*mStart:*mStart+n]) {
				t.Fatalf("step %d Consume(%d) bytes mismatch", step, n)
			}
			*mStart += n
		}
	case 4: // Invalid huge counts
		if buf.RollbackAppend(math.MaxInt32) {
			t.Fatalf("RollbackAppend(MaxInt32) succeeded")
		}
		if _, ok := buf.Push(math.MaxInt32); ok {
			t.Fatalf("Push(MaxInt32) succeeded")
		}
		if _, ok := buf.Append(math.MaxInt32); ok {
			t.Fatalf("Append(MaxInt32) succeeded")
		}
		if _, ok := buf.Consume(math.MaxInt32); ok {
			t.Fatalf("Consume(MaxInt32) succeeded")
		}
	}
}

func assertBufferMatchesModel(t *homun.T, buf *Buffer, model []byte, reserved, payloadCap, mStart, mEnd, step int) {
	hdr, ok := buf.Header()
	if !ok {
		t.Fatalf("Header failed")
	}
	var wantHdr []byte
	if mStart < reserved {
		wantHdr = model[mStart:reserved]
	}
	if !bytes.Equal(hdr, wantHdr) {
		t.Fatalf("step %d Header = %x, want %x", step, hdr, wantHdr)
	}
	pld, ok := buf.Payload()
	if !ok || !bytes.Equal(pld, model[max(mStart, reserved):mEnd]) {
		t.Fatalf("step %d Payload mismatch", step)
	}
	all, ok := buf.Bytes()
	if !ok || !bytes.Equal(all, model[mStart:mEnd]) {
		t.Fatalf("step %d Bytes mismatch", step)
	}
	ah, ok := buf.AvailableHeader()
	wantAH := 0
	if mStart <= reserved {
		wantAH = mStart
	}
	if !ok || ah != wantAH {
		t.Fatalf("step %d AvailableHeader = %d, want %d", step, ah, wantAH)
	}
	ap, ok := buf.AvailablePayload()
	if !ok || ap != reserved+payloadCap-mEnd {
		t.Fatalf("step %d AvailablePayload = %d, want %d", step, ap, reserved+payloadCap-mEnd)
	}
}
