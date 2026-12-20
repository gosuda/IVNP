// Package bounds provides overflow-safe bounded stream reading and integer
// arithmetic primitives.
package bounds

import (
	"errors"
	"io"
	"math"
	"math/bits"
)

// ErrLimitExceeded is returned by ReadAll when an input exceeds maxBytes or
// when maxBytes is negative.
var ErrLimitExceeded = errors.New("bounds: input exceeds maximum byte limit")

const maxReadAllInitCap int64 = 1 << 20

// ReadAll reads r into memory while rejecting inputs strictly larger than
// maxBytes with ErrLimitExceeded. A negative maxBytes is rejected immediately.
// sizeHint optionally pre-sizes the initial buffer, capped at maxBytes+1 and
// 1 MiB. Both maxBytes and sizeHint accept math.MaxInt64 without overflow.
func ReadAll(r io.Reader, maxBytes, sizeHint int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, ErrLimitExceeded
	}
	limit := int64(math.MaxInt64)
	if maxBytes < math.MaxInt64 {
		limit = maxBytes + 1
	}
	initCap := min(int64(4096), limit)
	if sizeHint > 0 {
		hint := int64(math.MaxInt64)
		if sizeHint < math.MaxInt64 {
			hint = sizeHint + 1
		}
		initCap = min(hint, limit, maxReadAllInitCap)
	}
	buf := make([]byte, 0, initCap)
	for {
		if len(buf) == cap(buf) {
			if int64(len(buf)) >= limit {
				return nil, ErrLimitExceeded
			}
			var nextCap int64
			if cap(buf) == 0 {
				nextCap = min(int64(512), limit)
			} else if int64(cap(buf)) > limit/2 {
				nextCap = limit
			} else {
				nextCap = int64(cap(buf)) * 2
			}
			grown := make([]byte, len(buf), nextCap)
			copy(grown, buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if int64(len(buf)) > maxBytes {
			return nil, ErrLimitExceeded
		}
		if err != nil {
			if err == io.EOF {
				return buf, nil
			}
			return nil, err
		}
	}
}

// MulInt multiplies a and b and reports whether the product fits in int.
func MulInt(a, b int) (int, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if a == -1 && b == math.MinInt {
		return 0, false
	}
	if b == -1 && a == math.MinInt {
		return 0, false
	}
	prod := a * b
	if prod/a != b {
		return 0, false
	}
	return prod, true
}

// CeilDivInt returns ceil(num / den) for positive num and den without
// intermediate num+den overflow. Non-positive num or den returns 0.
func CeilDivInt(num, den int) int {
	if num <= 0 || den <= 0 {
		return 0
	}
	return (num-1)/den + 1
}

// ClampInt64ToInt clamps v into [math.MinInt, math.MaxInt].
func ClampInt64ToInt(v int64) int {
	if v > int64(math.MaxInt) {
		return math.MaxInt
	}
	if v < int64(math.MinInt) {
		return math.MinInt
	}
	return int(v)
}

// ScaleUint64Ratio returns floor(v * num / den) without intermediate overflow,
// saturating at math.MaxUint64 when the quotient exceeds uint64. A zero
// denominator returns 0.
func ScaleUint64Ratio(v, num, den uint64) uint64 {
	if den == 0 {
		return 0
	}
	hi, lo := bits.Mul64(v, num)
	if hi >= den {
		return math.MaxUint64
	}
	q, _ := bits.Div64(hi, lo, den)
	return q
}
