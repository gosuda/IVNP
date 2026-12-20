package bounds

import (
	"bytes"
	"errors"
	"io"
	"math"
	"testing"
)

type failReader struct {
	data []byte
	err  error
	sent bool
}

func (f *failReader) Read(p []byte) (int, error) {
	if f.sent {
		return 0, f.err
	}
	f.sent = true
	n := copy(p, f.data)
	return n, f.err
}

type negativeReader struct{}

func (negativeReader) Read([]byte) (int, error) { return -1, nil }

type overReadReader struct {
	captured []byte
}

func (o *overReadReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'S'
	}
	o.captured = p
	return len(p) + 1, nil
}

type emptyLoopReader struct{}

func (emptyLoopReader) Read([]byte) (int, error) { return 0, nil }

type capturingReader struct {
	chunks   [][]byte
	err      error
	panicAt  int
	scribble byte
	seen     [][]byte
	idx      int
}

func (c *capturingReader) Read(p []byte) (int, error) {
	c.seen = append(c.seen, p[:cap(p)])
	if c.panicAt > 0 && c.idx+1 == c.panicAt {
		for i := range p {
			p[i] = 'P'
		}
		panic("reader boom")
	}
	if c.idx >= len(c.chunks) {
		if c.err != nil {
			return 0, c.err
		}
		return 0, io.EOF
	}
	chunk := c.chunks[c.idx]
	c.idx++
	n := copy(p, chunk)
	if c.scribble != 0 {
		for i := n; i < len(p); i++ {
			p[i] = c.scribble
		}
	}
	if c.idx == len(c.chunks) && c.err != nil {
		return n, c.err
	}
	return n, nil
}

func assertAllZero(t *testing.T, label string, b []byte) {
	t.Helper()
	for i, v := range b {
		if v != 0 {
			t.Fatalf("%s byte[%d] = %#x, want 0 (unwiped secret residue)", label, i, v)
		}
	}
}

func TestReadAllLimitsAndErrors(t *testing.T) {
	t.Parallel()

	if _, err := ReadAll(bytes.NewReader(nil), -1, 0); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("negative limit err = %v, want ErrLimitExceeded", err)
	}
	got, err := ReadAll(bytes.NewReader(nil), 0, 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty with limit 0 = (%q, %v)", got, err)
	}
	if _, err := ReadAll(bytes.NewReader([]byte("x")), 0, 0); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("1 byte with limit 0 err = %v, want ErrLimitExceeded", err)
	}
	exact := bytes.Repeat([]byte("a"), 5000)
	got, err = ReadAll(bytes.NewReader(exact), 5000, 5000)
	if err != nil || !bytes.Equal(got, exact) {
		t.Fatalf("exact limit failed: len=%d err=%v", len(got), err)
	}
	over := bytes.Repeat([]byte("b"), 5001)
	if _, err := ReadAll(bytes.NewReader(over), 5000, 5000); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("over limit err = %v, want ErrLimitExceeded", err)
	}
	got, err = ReadAll(bytes.NewReader([]byte("ok")), math.MaxInt64, math.MaxInt64)
	if err != nil || string(got) != "ok" {
		t.Fatalf("MaxInt64 limit/hint = (%q, %v)", got, err)
	}
	got, err = ReadAll(bytes.NewReader([]byte("ab")), 2, math.MaxInt64)
	if err != nil || string(got) != "ab" {
		t.Fatalf("small max with MaxInt64 hint = (%q, %v)", got, err)
	}
	got, err = ReadAll(&failReader{data: []byte("ab"), err: io.EOF}, 2, 2)
	if err != nil || string(got) != "ab" {
		t.Fatalf("EOF with exact n = (%q, %v)", got, err)
	}
	if _, err := ReadAll(&failReader{data: []byte("abc"), err: io.EOF}, 2, 2); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("EOF with n > maxBytes err = %v, want ErrLimitExceeded", err)
	}
	sentinel := errors.New("boom")
	if _, err := ReadAll(&failReader{data: []byte("ab"), err: sentinel}, 10, 10); !errors.Is(err, sentinel) {
		t.Fatalf("reader error = %v, want %v", err, sentinel)
	}
	if _, err := ReadAll(&failReader{data: []byte("abc"), err: sentinel}, 2, 2); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("oversized with error = %v, want ErrLimitExceeded", err)
	}
	if _, err := ReadAll(negativeReader{}, 10, 10); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("negative read err = %v, want io.ErrShortBuffer", err)
	}
	if _, err := ReadAll(emptyLoopReader{}, 10, 10); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("empty loop err = %v, want io.ErrNoProgress", err)
	}
	got, err = ReadAllClear(bytes.NewReader(exact), 5000, 16)
	if err != nil || !bytes.Equal(got, exact) {
		t.Fatalf("ReadAllClear exact failed: len=%d err=%v", len(got), err)
	}
	if _, err := ReadAllClear(&failReader{data: []byte("secret"), err: sentinel}, 10, 10); !errors.Is(err, sentinel) {
		t.Fatalf("ReadAllClear error = %v, want %v", err, sentinel)
	}
	if _, err := ReadAllClear(bytes.NewReader([]byte("secret-overflow")), 6, 4); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("ReadAllClear overflow = %v, want ErrLimitExceeded", err)
	}
}

func TestReadAllClearZeroesBackingSlices(t *testing.T) {
	t.Parallel()

	// 1. Over-reporting reader rejected and wiped.
	over := &overReadReader{}
	if _, err := ReadAllClear(over, 16, 4); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("over-read err = %v, want io.ErrShortBuffer", err)
	}
	assertAllZero(t, "overReadReader", over.captured)

	// 2. Buffer growth wipes old backing slice and EOF wipes trailing scratch capacity.
	grow := &capturingReader{
		chunks:   [][]byte{[]byte("AAAA"), []byte("BBBB"), []byte("CC")},
		scribble: 'Z',
	}
	got, err := ReadAllClear(grow, 32, 3)
	if err != nil || string(got) != "AAAABBBBCC" {
		t.Fatalf("ReadAllClear growth = (%q, %v)", got, err)
	}
	if len(grow.seen) < 2 {
		t.Fatalf("expected buffer growth across reads, got %d reads", len(grow.seen))
	}
	// First backing slice was replaced on growth and must be completely zeroed.
	assertAllZero(t, "grown-old-slice", grow.seen[0])
	// Trailing capacity past len(got) must be zeroed despite scribble.
	assertAllZero(t, "eof-trailing-cap", got[len(got):cap(got)])

	// 3. Limit exceeded wipes all backing slices.
	limitRec := &capturingReader{chunks: [][]byte{[]byte("1234"), []byte("56789")}}
	if _, err := ReadAllClear(limitRec, 6, 3); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("ReadAllClear limit err = %v, want ErrLimitExceeded", err)
	}
	for i, s := range limitRec.seen {
		assertAllZero(t, "limit-exceeded", s)
		_ = i
	}

	// 4. Reader error wipes all backing slices.
	sentinel := errors.New("read failed")
	errRec := &capturingReader{chunks: [][]byte{[]byte("secret")}, err: sentinel}
	if _, err := ReadAllClear(errRec, 32, 8); !errors.Is(err, sentinel) {
		t.Fatalf("ReadAllClear reader err = %v, want %v", err, sentinel)
	}
	for _, s := range errRec.seen {
		assertAllZero(t, "reader-error", s)
	}

	// 5. Panic inside r.Read still wipes backing slice before re-panicking.
	panicRec := &capturingReader{panicAt: 1}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic from panicReader")
			}
		}()
		_, _ = ReadAllClear(panicRec, 32, 8)
	}()
	for _, s := range panicRec.seen {
		assertAllZero(t, "reader-panic", s)
	}
}

func TestArithmeticHelpers(t *testing.T) {
	t.Parallel()

	if p, ok := MulInt(3, 7); !ok || p != 21 {
		t.Fatalf("MulInt(3, 7) = (%d, %t)", p, ok)
	}
	for _, tc := range [][2]int{{math.MaxInt, 2}, {math.MinInt, 2}, {math.MinInt, -1}, {-1, math.MinInt}} {
		if _, ok := MulInt(tc[0], tc[1]); ok {
			t.Fatalf("MulInt(%d, %d) overflowed silently", tc[0], tc[1])
		}
	}
	for _, tc := range [][2]int{{0, math.MinInt}, {math.MinInt, 0}} {
		if p, ok := MulInt(tc[0], tc[1]); !ok || p != 0 {
			t.Fatalf("MulInt(%d, %d) = (%d, %t), want (0, true)", tc[0], tc[1], p, ok)
		}
	}
	if got := CeilDivInt(math.MaxInt, math.MaxInt); got != 1 {
		t.Fatalf("CeilDivInt(MaxInt, MaxInt) = %d, want 1", got)
	}
	for _, tc := range [][2]int{{0, 10}, {-1, 5}, {5, 0}, {5, -1}} {
		if got := CeilDivInt(tc[0], tc[1]); got != 0 {
			t.Fatalf("CeilDivInt(%d, %d) = %d, want 0", tc[0], tc[1], got)
		}
	}
	if got := CeilDivInt(11, 5); got != 3 {
		t.Fatalf("CeilDivInt(11, 5) = %d, want 3", got)
	}
	if got := ClampInt64ToInt(math.MaxInt64); got != math.MaxInt {
		t.Fatalf("ClampInt64ToInt(MaxInt64) = %d, want %d", got, math.MaxInt)
	}
	if got := ClampInt64ToInt(math.MinInt64); got != math.MinInt {
		t.Fatalf("ClampInt64ToInt(MinInt64) = %d, want %d", got, math.MinInt)
	}
	if got := ScaleUint64Ratio(math.MaxUint64, 2, 4); got != math.MaxUint64/2 {
		t.Fatalf("ScaleUint64Ratio = %d, want %d", got, math.MaxUint64/2)
	}
	if got := ScaleUint64Ratio(math.MaxUint64, 3, 2); got != math.MaxUint64 {
		t.Fatalf("ScaleUint64Ratio saturation = %d, want MaxUint64", got)
	}
	if got := ScaleUint64Ratio(10, 5, 0); got != 0 {
		t.Fatalf("ScaleUint64Ratio div0 = %d, want 0", got)
	}
}
