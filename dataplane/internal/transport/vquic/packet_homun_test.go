package vquic

import (
	"bytes"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestVQUICLongHeaderRoundTripAndMinDatagramLen(t *testing.T) {
	t.Parallel()

	homun.CheckWithFixture(t, func(_ testing.TB) (*PacketCipher, func()) {
		var key [32]byte
		for i := range key {
			key[i] = byte(0x21 + i)
		}
		cipher, err := NewPacketCipher(0x1303, key, false)
		if err != nil {
			panic(err)
		}
		return cipher, cipher.Wipe
	}, func(t *homun.T, cipher *PacketCipher) {
		pktType := t.Draw("pkt_type", gen.OneOf(PacketTypeInitial, PacketTypeHandshake))
		dcid := t.Draw("dcid", gen.Bytes(0, 20))
		scid := t.Draw("scid", gen.Bytes(0, 20))
		pn := t.Draw("pn", gen.OneOfGen(
			gen.UintRange[uint64](0, 0xffff),
			gen.UintRange[uint64](0x10000, 0xffffffff),
		))
		payload := t.Draw("payload", gen.Bytes(1, 128))
		minDatagramLen := t.Draw("min_datagram_len", gen.IntRange(0, 160))

		t.CoverOneOf("pkt_type", 30, pktType, PacketTypeInitial, PacketTypeHandshake)
		t.CoverBool("pn_above_uint16", 30, 30, pn > 0xffff)
		t.Cover("min_datagram_small_varint", 10, minDatagramLen > 0 && minDatagramLen < 90)

		wire, buildErr := BuildLongHeaderPacket(pktType, dcid, scid, nil, pn, payload, cipher, minDatagramLen)
		if buildErr != nil {
			t.Fatalf("BuildLongHeaderPacket(pn=%#x, minLen=%d): %v", pn, minDatagramLen, buildErr)
		}
		if minDatagramLen > 0 && len(wire) < minDatagramLen {
			t.Fatalf("wire length = %d < minDatagramLen = %d (pktType=%d dcid=%d scid=%d payload=%d)",
				len(wire), minDatagramLen, pktType, len(dcid), len(scid), len(payload))
		}
		gotType, gotDCID, gotSCID, gotPN, gotPayload, consumed, openErr := OpenLongHeaderPacket(wire, cipher)
		if openErr != nil {
			t.Fatalf("OpenLongHeaderPacket(pn=%#x): %v", pn, openErr)
		}
		if consumed != len(wire) {
			t.Fatalf("consumed = %d, want %d", consumed, len(wire))
		}
		if gotType != pktType || !bytes.Equal(gotDCID, dcid) || !bytes.Equal(gotSCID, scid) {
			t.Fatalf("header mismatch: got=(%d, %x, %x), want=(%d, %x, %x)",
				gotType, gotDCID, gotSCID, pktType, dcid, scid)
		}
		if gotPN != pn {
			t.Fatalf("pn = %#x, want %#x", gotPN, pn)
		}
		if !bytes.HasPrefix(gotPayload, payload) {
			t.Fatalf("opened payload prefix mismatch: len=%d wantPrefixLen=%d", len(gotPayload), len(payload))
		}
	}, homun.WithChecks(300), homun.WithSwarm(), homun.WithStrictCoverage())
}
