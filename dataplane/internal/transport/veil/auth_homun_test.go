package veil

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestVeilValidateAuthClaimsClockSkewNoOverflow(t *testing.T) {
	t.Parallel()

	shortID := [ShortIDSize]byte{0xca, 0xfe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06}
	maxSkewSec := uint64(MaxClockSkew / time.Second)

	homun.Check(t, func(t *homun.T) {
		ts := t.Draw("timestamp", gen.Uint32())
		nowUnix := t.Draw("now_unix", gen.OneOfGen(
			gen.IntRange[int64](int64(ts)-int64(maxSkewSec), int64(ts)+int64(maxSkewSec)),
			gen.IntRange[int64](int64(ts)-int64(maxSkewSec)*2, int64(ts)+int64(maxSkewSec)*2),
			gen.OneOf(int64(0), int64(-62135596800), math.MinInt64/2, math.MaxInt64/2, math.MinInt64, math.MaxInt64),
			gen.Int64(),
		))
		t.Cover("extreme_clock_diff", 30, nowUnix < 0 || nowUnix > math.MaxUint32)
		t.Cover("within_skew", 20, nowUnix >= int64(ts)-int64(maxSkewSec) && nowUnix <= int64(ts)+int64(maxSkewSec))

		claims := AuthClaims{
			Version:   ProtocolVersion,
			NetworkID: 105,
			Timestamp: ts,
			ShortID:   shortID,
		}
		err := ValidateAuthClaims(claims, 105, shortID, time.Unix(nowUnix, 0).UTC())

		var absDiff uint64
		if int64(ts) >= nowUnix {
			absDiff = uint64(int64(ts)) - uint64(nowUnix)
		} else {
			absDiff = uint64(nowUnix) - uint64(int64(ts))
		}
		wantSkewErr := absDiff > maxSkewSec
		if wantSkewErr {
			if !errors.Is(err, ErrClockSkew) {
				t.Fatalf("ValidateAuthClaims(ts=%d, nowUnix=%d, diff=%d) = %v, want ErrClockSkew", ts, nowUnix, absDiff, err)
			}
		} else if err != nil {
			t.Fatalf("ValidateAuthClaims(ts=%d, nowUnix=%d, diff=%d) = %v, want nil", ts, nowUnix, absDiff, err)
		}
	}, homun.WithChecks(400), homun.WithPropID("veil_validate_auth_claims_clock_skew"))
}
