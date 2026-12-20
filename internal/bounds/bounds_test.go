package bounds

import (
	"bytes"
	"errors"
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
	sentinel := errors.New("boom")
	if _, err := ReadAll(&failReader{data: []byte("ab"), err: sentinel}, 10, 10); !errors.Is(err, sentinel) {
		t.Fatalf("reader error = %v, want %v", err, sentinel)
	}
	if _, err := ReadAll(&failReader{data: []byte("abc"), err: sentinel}, 2, 2); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("oversized with error = %v, want ErrLimitExceeded", err)
	}
}

func TestArithmeticHelpers(t *testing.T) {
	t.Parallel()

	if p, ok := MulInt(3, 7); !ok || p != 21 {
		t.Fatalf("MulInt(3, 7) = (%d, %t)", p, ok)
	}
	if _, ok := MulInt(math.MaxInt, 2); ok {
		t.Fatal("MulInt(MaxInt, 2) overflowed silently")
	}
	if _, ok := MulInt(math.MinInt, -1); ok {
		t.Fatal("MulInt(MinInt, -1) overflowed silently")
	}
	if got := CeilDivInt(math.MaxInt, math.MaxInt); got != 1 {
		t.Fatalf("CeilDivInt(MaxInt, MaxInt) = %d, want 1", got)
	}
	if got := CeilDivInt(0, 10); got != 0 {
		t.Fatalf("CeilDivInt(0, 10) = %d, want 0", got)
	}
	if got := CeilDivInt(11, 5); got != 3 {
		t.Fatalf("CeilDivInt(11, 5) = %d, want 3", got)
	}
	if got := ClampInt64ToInt(math.MaxInt64); got != math.MaxInt {
		t.Fatalf("ClampInt64ToInt(MaxInt64) = %d, want %d", got, math.MaxInt)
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
