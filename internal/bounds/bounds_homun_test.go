package bounds

import (
	"errors"
	"io"
	"math"
	"math/big"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

type chunkedReader struct {
	data  []byte
	chunk int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), len(c.data), c.chunk)
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestBoundsProperties(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		v := t.Draw("v", gen.Uint64())
		num := t.Draw("num", gen.Uint64())
		den := t.Draw("den", gen.Uint64())

		got := ScaleUint64Ratio(v, num, den)
		if den == 0 {
			if got != 0 {
				t.Fatalf("ScaleUint64Ratio(%d, %d, 0) = %d, want 0", v, num, got)
			}
			return
		}
		bv := new(big.Int).SetUint64(v)
		bn := new(big.Int).SetUint64(num)
		bd := new(big.Int).SetUint64(den)
		q := new(big.Int).Quo(new(big.Int).Mul(bv, bn), bd)
		want := uint64(math.MaxUint64)
		if q.IsUint64() {
			want = q.Uint64()
		}
		if got != want {
			t.Fatalf("ScaleUint64Ratio(%d, %d, %d) = %d, want %d", v, num, den, got, want)
		}
	})

	homun.Check(t, func(t *homun.T) {
		data := t.Draw("data", gen.Bytes(0, 128))
		maxBytes := int64(t.Draw("maxBytes", gen.IntRange(0, 140)))
		hint := int64(t.Draw("hint", gen.IntRange(-4, 160)))
		chunk := t.Draw("chunk", gen.IntRange(1, 32))
		got, err := ReadAll(&chunkedReader{data: data, chunk: chunk}, maxBytes, hint)
		if int64(len(data)) > maxBytes {
			if !errors.Is(err, ErrLimitExceeded) {
				t.Fatalf("ReadAll(len=%d, max=%d, chunk=%d) err=%v, want ErrLimitExceeded", len(data), maxBytes, chunk, err)
			}
			return
		}
		if err != nil || string(got) != string(data) {
			t.Fatalf("ReadAll(len=%d, max=%d, chunk=%d) = (%d bytes, %v)", len(data), maxBytes, chunk, len(got), err)
		}
	})
}
