package ntcp2

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/internal/wire"
)

func TestNTCP2OpenToErrorPreservesSipHashState(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		// Calling OpenTo with a truncated frame (len(input)-2 != frameLen) or short dst
		// must NOT advance SipHash IV so the complete valid frame still decrypts cleanly.
		key := t.Draw("key", gen.Bytes(32, 32))
		defer clear(key)
		sipKey := t.Draw("sip_key", gen.Bytes(16, 16))
		defer clear(sipKey)
		sipIV := t.Draw("sip_iv", gen.Bytes(8, 8))
		defer clear(sipIV)
		plain := t.Draw("plain", gen.Bytes(1, 64))

		sender, err := NewDirection(key, sipKey, sipIV)
		if err != nil {
			t.Fatalf("NewDirection(sender): %v", err)
		}
		defer sender.ReleaseSensitive()
		receiver, err := NewDirection(key, sipKey, sipIV)
		if err != nil {
			t.Fatalf("NewDirection(receiver): %v", err)
		}
		defer receiver.ReleaseSensitive()

		frame, err := sender.SealTo(make([]byte, FrameLengthLen+len(plain)+16), plain)
		if err != nil {
			t.Fatalf("SealTo: %v", err)
		}

		// First pass a truncated slice (header present, body short by 1+ bytes).
		truncLen := t.Draw("trunc_len", gen.IntRange(FrameLengthLen, len(frame)-1))
		if _, openErr := receiver.OpenTo(make([]byte, len(plain)+16), frame[:truncLen]); !errors.Is(openErr, wire.ErrShortBuffer) {
			t.Fatalf("OpenTo(truncated len=%d/%d) err = %v, want ErrShortBuffer", truncLen, len(frame), openErr)
		}

		// Now pass the exact valid frame: SipHash must NOT have desynchronized!
		t.FailureID("ntcp2:opento_short_frame_desyncs_siphash")
		got, openErr := receiver.OpenTo(make([]byte, len(plain)+16), frame)
		if openErr != nil || !bytes.Equal(got, plain) {
			t.Fatalf("OpenTo(valid frame) after truncated attempt failed: err=%v got=%x want=%x", openErr, got, plain)
		}
	}, homun.WithChecks(120), homun.WithSwarm(), homun.WithPropID("ntcp2_opento_preserves_siphash"))
}
