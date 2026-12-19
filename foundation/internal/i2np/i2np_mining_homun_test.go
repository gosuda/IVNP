package i2np

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	foundation "gosuda.org/ivnp/foundation/internal/identity"
	"gosuda.org/ivnp/internal/wire"
)

func TestMiningI2NPStandardFrameRoundTripAndOverlap(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		msgType := MessageType(t.Draw("type", gen.Uint8()))
		id := t.Draw("id", gen.Uint32())
		exp := t.Draw("exp", gen.Uint64())
		payloadLen := t.Draw("plen", gen.IntRangeEdges(0, 512, 0, 1, 16, 512))
		payload := t.Draw("payload", gen.BytesN(payloadLen))

		msg := Message{Header: Header{Type: msgType, ID: id, Expiration: exp}, Payload: payload}
		buf := make([]byte, msg.EncodedLen())
		n, err := msg.MarshalTo(buf)
		if err != nil || n != len(buf) {
			t.Fatalf("MarshalTo = (%d, %v), want %d", n, err, len(buf))
		}
		parsed, used, err := Parse(buf)
		if err != nil || used != len(buf) {
			t.Fatalf("Parse = (%d, %v), want %d", used, err, len(buf))
		}
		if parsed.Header != msg.Header || !bytes.Equal(parsed.Payload, payload) {
			t.Fatalf("round-trip mismatch")
		}
		if len(payload) > 0 && &parsed.Payload[0] != &buf[StandardHeaderLen] {
			t.Fatalf("Parse copied payload instead of borrowing caller slice")
		}

		// Standard in-place framing: payload starts at buf[StandardHeaderLen:].
		inPlace := make([]byte, StandardHeaderLen+len(payload))
		copy(inPlace[StandardHeaderLen:], payload)
		inPlaceMsg := Message{Header: msg.Header, Payload: inPlace[StandardHeaderLen:]}
		if _, err := inPlaceMsg.MarshalTo(inPlace); err != nil {
			t.Fatalf("in-place MarshalTo: %v", err)
		}
		if !bytes.Equal(inPlace, buf) {
			t.Fatalf("in-place MarshalTo at offset 16 diverged from out-of-place")
		}

		// ParseUnchecked must ignore corrupted checksum byte.
		badCsum := slices.Clone(buf)
		badCsum[15] ^= 0xff
		if _, _, err := Parse(badCsum); !errors.Is(err, ErrChecksum) {
			t.Fatalf("Parse accepted bad checksum: %v", err)
		}
		if unchecked, used, err := ParseUnchecked(badCsum); err != nil || used != len(buf) || !bytes.Equal(unchecked.Payload, payload) {
			t.Fatalf("ParseUnchecked failed on bad checksum: %d, %v", used, err)
		}

		// Short dst buffer check.
		if _, err := msg.MarshalTo(make([]byte, msg.EncodedLen()-1)); !errors.Is(err, wire.ErrShortBuffer) {
			t.Fatalf("short MarshalTo = %v, want ErrShortBuffer", err)
		}

		// FlipBit mutation safety: Parse must never panic and must enforce the 1-byte SHA-256 checksum.
		mutated := t.Draw("mutated", gen.FlipBit(buf))
		if p, _, err := Parse(mutated); err == nil {
			if got := sha256.Sum256(p.Payload)[0]; got != mutated[15] {
				t.Fatalf("Parse accepted mismatched 1-byte checksum: header=%#x sha256[0]=%#x", mutated[15], got)
			}
		}
	}, homun.WithChecks(250), homun.WithSwarm())
}

func TestMiningI2NPMarshalToOverlapCorruptsChecksum(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		payload := t.Draw("payload", gen.Bytes(1, 64))
		hdr := Header{Type: Data, ID: 7, Expiration: 99}
		want := make([]byte, StandardHeaderLen+len(payload))
		_, err := (Message{Header: hdr, Payload: payload}).MarshalTo(want)
		if err != nil {
			t.Fatalf("ref MarshalTo: %v", err)
		}

		overlap := make([]byte, StandardHeaderLen+len(payload))
		copy(overlap, payload)
		m := Message{Header: hdr, Payload: overlap[:len(payload)]}
		if _, err := m.MarshalTo(overlap); err != nil {
			t.Fatalf("overlap MarshalTo: %v", err)
		}
		if !bytes.Equal(overlap, want) {
			t.Fatalf("MarshalTo with payload overlapping dst[0:16] silently corrupted header checksum/payload (got csum=%#x want=%#x)", overlap[15], want[15])
		}
	}, homun.WithChecks(40))
}

func TestMiningI2NPParseVsParseWireDiff(t *testing.T) {
	t.Parallel()

	type input struct {
		hdr     Header
		payload []byte
		corrupt bool
	}
	inGen := homun.Custom(func(s *homun.Source) input {
		plen := s.Draw(gen.IntRangeEdges(0, I2PDMaxPayload+8, 0, 1, I2PDMaxPayload-1, I2PDMaxPayload, I2PDMaxPayload+1, I2PDMaxPayload+8))
		return input{
			hdr:     Header{Type: MessageType(s.Draw(gen.Uint8())), ID: s.Draw(gen.Uint32()), Expiration: s.Draw(gen.Uint64())},
			payload: s.Draw(gen.BytesN(min(plen, 32))), // small fill + len override below
			corrupt: s.Draw(gen.Bool()),
		}
	})
	_ = inGen

	homun.Check(t, func(t *homun.T) {
		plen := t.Draw("plen", gen.OneOf(0, 1, 100, I2PDMaxPayload-1, I2PDMaxPayload, I2PDMaxPayload+1, MaxWirePayload))
		hdr := Header{Type: Data, ID: t.Draw("id", gen.Uint32()), Expiration: t.Draw("exp", gen.Uint64())}
		frame := make([]byte, StandardHeaderLen+plen)
		frame[0] = byte(hdr.Type)
		binary.BigEndian.PutUint32(frame[1:5], hdr.ID)
		binary.BigEndian.PutUint64(frame[5:13], hdr.Expiration)
		binary.BigEndian.PutUint16(frame[13:15], uint16(plen))
		frame[15] = sha256.Sum256(frame[StandardHeaderLen:])[0]

		m1, n1, err1 := Parse(frame)
		m2, n2, err2 := ParseWire(frame)
		if plen <= I2PDMaxPayload {
			parseErr := err1 != nil || err2 != nil
			metaMismatch := n1 != n2 || m1.Header != m2.Header
			lenMismatch := len(m1.Payload) != plen || len(m2.Payload) != plen
			if parseErr || metaMismatch || lenMismatch {
				t.Fatalf("Parse vs ParseWire mismatch at plen=%d: err1=%v err2=%v", plen, err1, err2)
			}
		} else {
			if !errors.Is(err1, ErrPayloadTooLarge) {
				t.Fatalf("Parse accepted plen=%d (> I2PDMaxPayload): %v", plen, err1)
			}
			if err2 != nil || n2 != len(frame) {
				t.Fatalf("ParseWire rejected valid plen=%d: %v", plen, err2)
			}
		}
	}, homun.WithChecks(60), homun.WithSwarm())
}

func TestMiningI2NPExpirationAndHeaders(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		ms := t.Draw("ms", gen.WithEdges(gen.UintRange[uint64](0, uint64(^uint32(0))*1000+1000), 0, 499, 500, 1499, 1500, uint64(^uint32(0))*1000+499, uint64(^uint32(0))*1000+500))
		sec, ok := EncodeTransportExpiration(ms)
		maxValid := uint64(^uint32(0))*1000 + 499
		if ok != (ms <= maxValid) {
			t.Fatalf("EncodeTransportExpiration(%d) ok=%t, want %t", ms, ok, ms <= maxValid)
		}
		if ok {
			dec := DecodeTransportExpiration(sec)
			// Matches Java I2P asymmetric rounding locked in by i2np_test.go:
			// Encode rounds (+500)/1000 while Decode centers (*1000+500), so dec-ms is in [1, 1000].
			if dec < ms || dec-ms > 1000 {
				t.Fatalf("ms=%d sec=%d dec=%d outside [ms, ms+1000]", ms, sec, dec)
			}
		}
	}, homun.WithPropID("i2np_expiration"), homun.WithChecks(300), homun.WithSwarm())

	homun.Check(t, func(t *homun.T) {
		raw := t.Draw("raw", gen.Bytes(0, 20))
		sh, shErr := ParseLegacyShortHeader(raw)
		if (shErr == nil) != (len(raw) >= LegacyShortHeaderLen) {
			t.Fatalf("ParseLegacyShortHeader len=%d err=%v", len(raw), shErr)
		}
		if shErr == nil && sh.Type != MessageType(raw[0]) {
			t.Fatalf("ShortHeader type mismatch")
		}
		th, thErr := ParseTransportHeader(raw)
		if (thErr == nil) != (len(raw) >= TransportHeaderLen) {
			t.Fatalf("ParseTransportHeader len=%d err=%v", len(raw), thErr)
		}
		if thErr == nil && th.Type != MessageType(raw[0]) {
			t.Fatalf("TransportHeader type mismatch")
		}
	}, homun.WithPropID("i2np_headers"), homun.WithChecks(150), homun.WithSwarm())
}

func TestMiningI2NPValidatePayloadMutationSafety(t *testing.T) {
	t.Parallel()

	allTypes := []MessageType{
		DatabaseStore, DatabaseLookup, DatabaseSearchReply,
		DeliveryStatus, Garlic, TunnelData, TunnelGateway, Data,
		TunnelBuild, TunnelBuildReply, VariableTunnelBuild,
		VariableTunnelBuildReply, ShortTunnelBuild, OutboundTunnelBuildReply,
		TunnelTest, 0, 99, 255,
	}

	homun.Check(t, func(t *homun.T) {
		kind := t.Draw("kind", gen.OneOf(allTypes...))
		payload := t.Draw("payload", gen.Bytes(1, 256))
		_ = ValidatePayload(kind, payload)
		tampered := t.Draw("tampered", gen.TamperBytes(payload))
		_ = ValidatePayload(kind, tampered)
	}, homun.WithChecks(500), homun.WithSwarm())
}

func TestMiningI2NPDatabaseLookupAllFlagCombos(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		flags := t.Draw("flags", gen.Uint8())
		tunnelID := t.Draw("tid", gen.WithEdges(gen.UintRange[uint32](0, 100), 0, 1, 100))
		excluded := t.Draw("excl", gen.IntRangeEdges(0, 4, 0, 1, 4))
		tags := t.Draw("tags", gen.IntRangeEdges(0, 3, 0, 1, 3))

		var buf []byte
		key := t.Draw("key", gen.Bytes32())
		from := t.Draw("from", gen.Bytes32())
		buf = append(buf, key[:]...)
		buf = append(buf, from[:]...)
		buf = append(buf, flags)
		if flags&lookupDelivery != 0 {
			buf = binary.BigEndian.AppendUint32(buf, tunnelID)
		}
		buf = binary.BigEndian.AppendUint16(buf, uint16(excluded))
		for i := range excluded {
			var h foundation.Hash
			h[0] = byte(i + 1)
			buf = append(buf, h[:]...)
		}
		encMode := flags & (lookupEncrypted | lookupECIES)
		switch encMode {
		case lookupEncrypted | lookupECIES:
			pub := t.Draw("pub", gen.Bytes32())
			buf = append(buf, pub[:]...)
		case lookupECIES:
			rk := t.Draw("rk", gen.Bytes32())
			buf = append(buf, rk[:]...)
			buf = append(buf, byte(tags))
			buf = append(buf, make([]byte, tags*8)...)
		case lookupEncrypted:
			rk := t.Draw("rk", gen.Bytes32())
			buf = append(buf, rk[:]...)
			buf = append(buf, byte(tags))
			buf = append(buf, make([]byte, tags*32)...)
		}

		wantOK := true
		if flags&lookupDelivery != 0 && tunnelID == 0 {
			wantOK = false
		}
		if encMode == lookupECIES && tags != 1 {
			wantOK = false
		}
		if encMode == lookupEncrypted && (tags == 0 || tags > MaxDatabaseReplyTags) {
			wantOK = false
		}

		parsed, err := ParseDatabaseLookup(buf)
		if (err == nil) != wantOK {
			t.Fatalf("flags=%#x tid=%d excl=%d tags=%d: err=%v wantOK=%t", flags, tunnelID, excluded, tags, err, wantOK)
		}
		if err == nil {
			if parsed.ReplyEncryptionMode() != encMode {
				t.Fatalf("ReplyEncryptionMode = %#x, want %#x", parsed.ReplyEncryptionMode(), encMode)
			}
			if parsed.ReplyEncrypted() != (encMode != 0) {
				t.Fatalf("ReplyEncrypted mismatch")
			}
			if parsed.ReplyUsesECIES() != (encMode == lookupECIES) {
				t.Fatalf("ReplyUsesECIES mismatch")
			}
			if parsed.ReplyUsesECIESPublicKey() != (encMode == (lookupEncrypted | lookupECIES)) {
				t.Fatalf("ReplyUsesECIESPublicKey mismatch")
			}
			if parsed.ExcludedCount() != excluded {
				t.Fatalf("ExcludedCount = %d, want %d", parsed.ExcludedCount(), excluded)
			}
			// Mutating a byte or truncating must be rejected (except non-structural key/from/flag/tag content bytes).
			if _, err := ParseDatabaseLookup(buf[:len(buf)-1]); err == nil {
				t.Fatalf("truncated DatabaseLookup unexpectedly succeeded")
			}
			if _, err := ParseDatabaseLookup(append(slices.Clone(buf), 0)); err == nil {
				t.Fatalf("DatabaseLookup with trailing byte unexpectedly succeeded")
			}
		}
	}, homun.WithChecks(400), homun.WithSwarm())
}

func TestMiningI2NPDatabaseStoreEdgeCases(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		key := t.Draw("key", gen.Bytes32())
		rawType := t.Draw("raw_type", gen.Uint8())
		token := t.Draw("token", gen.WithEdges(gen.UintRange[uint32](0, 5), 0, 1))
		tunnelID := t.Draw("tid", gen.WithEdges(gen.UintRange[uint32](0, 5), 0, 1))
		gw := t.Draw("gw", gen.Bytes32())
		data := t.Draw("data", gen.Bytes(0, 64))

		var buf []byte
		buf = append(buf, key[:]...)
		buf = append(buf, rawType)
		buf = binary.BigEndian.AppendUint32(buf, token)
		if token != 0 {
			buf = binary.BigEndian.AppendUint32(buf, tunnelID)
			buf = append(buf, gw[:]...)
		}
		st := StoreType(rawType & 0x0f)
		if st == StoreRouterInfo {
			buf = binary.BigEndian.AppendUint16(buf, uint16(len(data)))
		}
		buf = append(buf, data...)

		validType := st == StoreRouterInfo || st == StoreLeaseSet || st == StoreLeaseSet2 || st == StoreEncryptedLeaseSet || st == StoreMetaLeaseSet
		wantOK := key != (foundation.Hash{}) && validType && len(data) > 0
		got, err := ParseDatabaseStore(buf)
		if (err == nil) != wantOK {
			t.Fatalf("ParseDatabaseStore(rawType=%#x token=%d dataLen=%d zeroKey=%t) = %v, wantOK=%t",
				rawType, token, len(data), key == (foundation.Hash{}), err, wantOK)
		}
		if err == nil {
			if got.RawType != rawType || got.Type != st || !bytes.Equal(got.Data, data) {
				t.Fatalf("parsed DatabaseStore mismatch")
			}
			// Zero-copy check.
			if &got.Data[0] != &buf[len(buf)-len(data)] {
				t.Fatalf("DatabaseStore.Data copied instead of borrowing")
			}
		}
	}, homun.WithChecks(300), homun.WithSwarm())
}
