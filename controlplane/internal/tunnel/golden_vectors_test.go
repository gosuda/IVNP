package tunnel

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/foundation"
)

type tunnelBuildGoldenFile struct {
	Spec string           `json:"spec"`
	STBM stbmGoldenVector `json:"stbm_218b"`
	VTBM vtbmGoldenVector `json:"vtbm_528b"`
}

type stbmHopVector struct {
	Name            string `json:"name"`
	Slot            uint8  `json:"slot"`
	HopHash         string `json:"hop_hash"`
	HopStaticPriv   string `json:"hop_static_priv"`
	HopStaticPub    string `json:"hop_static_pub"`
	EphemeralSeed   string `json:"ephemeral_seed"`
	RequestPadSeed  string `json:"request_pad_seed"`
	ReplyPadSeed    string `json:"reply_pad_seed"`
	ReceiveTunnelID uint32 `json:"receive_tunnel_id"`
	NextTunnelID    uint32 `json:"next_tunnel_id"`
	NextRouter      string `json:"next_router"`
	Gateway         bool   `json:"gateway"`
	Endpoint        bool   `json:"endpoint"`
	RequestMinutes  uint32 `json:"request_minutes"`
	LifetimeSeconds uint32 `json:"lifetime_seconds"`
	NextMessageID   uint32 `json:"next_message_id"`
	Accept          bool   `json:"accept"`
	RequestPlain    string `json:"request_plain_154b"`
	RequestRecord   string `json:"request_record_218b"`
	ReplyKey        string `json:"reply_key"`
	LayerKey        string `json:"layer_key"`
	IVKey           string `json:"iv_key"`
	Hash            string `json:"hash"`
	HasGarlicKeys   bool   `json:"has_garlic_keys"`
	GarlicKey       string `json:"garlic_key"`
	GarlicTag       string `json:"garlic_tag"`
	ReplyPlain      string `json:"reply_plain_202b"`
}

type stbmGoldenVector struct {
	Spec                 string          `json:"spec"`
	RecordCount          int             `json:"record_count"`
	DecoySlot1           string          `json:"decoy_slot1_218b"`
	DecoySlot3           string          `json:"decoy_slot3_218b"`
	Hops                 []stbmHopVector `json:"hops"`
	PreprocessedWire     string          `json:"preprocessed_wire_872b"`
	AfterHop0Wire        string          `json:"after_hop0_wire_872b"`
	FinalRepliesWire     string          `json:"final_replies_wire_872b"`
	RejectReplyPlain202B string          `json:"reject_reply_plain_202b"`
	RejectReplyWire218B  string          `json:"reject_reply_wire_218b"`
}

type vtbmHopVector struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	Slot            uint8  `json:"slot"`
	HopHash         string `json:"hop_hash"`
	StaticPriv      string `json:"static_priv"`
	StaticPub       string `json:"static_pub"`
	EphemeralSeed   string `json:"ephemeral_seed"`
	ElGamalPriv     string `json:"elgamal_priv"`
	ElGamalPub      string `json:"elgamal_pub"`
	RequestPadSeed  string `json:"request_pad_seed"`
	ReplyPadSeed    string `json:"reply_pad_seed"`
	ReceiveTunnelID uint32 `json:"receive_tunnel_id"`
	NextTunnelID    uint32 `json:"next_tunnel_id"`
	NextRouter      string `json:"next_router"`
	LayerKey        string `json:"layer_key"`
	IVKey           string `json:"iv_key"`
	ReplyKey        string `json:"reply_key"`
	ReplyIV         string `json:"reply_iv"`
	Gateway         bool   `json:"gateway"`
	Endpoint        bool   `json:"endpoint"`
	RequestHours    uint32 `json:"request_hours"`
	RequestMinutes  uint32 `json:"request_minutes"`
	LifetimeSeconds uint32 `json:"lifetime_seconds"`
	NextMessageID   uint32 `json:"next_message_id"`
	RequestPlain    string `json:"request_plain"`
	RequestRecord   string `json:"request_record_528b"`
	ResponseKey     string `json:"response_key"`
	ResponseAD      string `json:"response_ad"`
}

type vtbmGoldenVector struct {
	Spec             string          `json:"spec"`
	RecordCount      int             `json:"record_count"`
	DecoySlot1       string          `json:"decoy_slot1_528b"`
	DecoySlot3       string          `json:"decoy_slot3_528b"`
	Hops             []vtbmHopVector `json:"hops"`
	PreprocessedWire string          `json:"preprocessed_wire_2112b"`
	AfterHop0Wire    string          `json:"after_hop0_wire_2112b"`
	FinalRepliesWire string          `json:"final_replies_wire_2112b"`
}

func decodeBuildHex(t testing.TB, field, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex %s: %v", field, err)
	}
	return raw
}

func mustHash32(t testing.TB, field, encoded string) foundation.Hash {
	t.Helper()
	raw := decodeBuildHex(t, field, encoded)
	if len(raw) != foundation.HashLength {
		t.Fatalf("%s hash len = %d, want 32", field, len(raw))
	}
	var out foundation.Hash
	copy(out[:], raw)
	return out
}

func TestTunnelBuildGoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "tunnel_build_vectors.json"))
	if err != nil {
		t.Fatalf("read tunnel build golden vectors: %v", err)
	}
	var golden tunnelBuildGoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal tunnel build golden vectors: %v", err)
	}

	t.Run("STBM218B", func(t *testing.T) {
		v := golden.STBM
		if v.RecordCount != 4 || len(v.Hops) != 2 {
			t.Fatalf("STBM recordCount=%d hops=%d, want 4/2", v.RecordCount, len(v.Hops))
		}
		records := make([]byte, v.RecordCount*ShortBuildRecordSize)
		copy(records[1*ShortBuildRecordSize:2*ShortBuildRecordSize], decodeBuildHex(t, "decoy1", v.DecoySlot1))
		copy(records[3*ShortBuildRecordSize:4*ShortBuildRecordSize], decodeBuildHex(t, "decoy3", v.DecoySlot3))

		keys := make([]ShortBuildKeys, len(v.Hops))
		positions := make([]uint8, len(v.Hops))
		for i, hop := range v.Hops {
			positions[i] = hop.Slot
			req := ShortBuildRequest{
				ReceiveTunnelID: hop.ReceiveTunnelID,
				NextTunnelID:    hop.NextTunnelID,
				NextRouter:      mustHash32(t, "next_router", hop.NextRouter),
				Gateway:         hop.Gateway,
				Endpoint:        hop.Endpoint,
				RequestMinutes:  hop.RequestMinutes,
				LifetimeSeconds: hop.LifetimeSeconds,
				NextMessageID:   hop.NextMessageID,
			}
			plain := make([]byte, ShortBuildRequestPlainSize)
			padReader := bytes.NewReader(decodeBuildHex(t, "request_pad_seed", hop.RequestPadSeed))
			if err := marshalShortBuildRequest(plain, req, nil, padReader); err != nil {
				t.Fatalf("hop %d marshalShortBuildRequest: %v", i, err)
			}
			wantPlain := decodeBuildHex(t, "request_plain_154b", hop.RequestPlain)
			if !bytes.Equal(plain, wantPlain) {
				t.Fatalf("hop %d request plaintext mismatch", i)
			}

			hopHash := mustHash32(t, "hop_hash", hop.HopHash)
			hopStaticPub := decodeBuildHex(t, "hop_static_pub", hop.HopStaticPub)
			rec := make([]byte, ShortBuildRecordSize)
			ephReader := bytes.NewReader(decodeBuildHex(t, "ephemeral_seed", hop.EphemeralSeed))
			derived, err := encryptShortBuildRequest(rec, hopHash, hopStaticPub, plain, ephReader)
			if err != nil {
				t.Fatalf("hop %d encryptShortBuildRequest: %v", i, err)
			}
			wantRec := decodeBuildHex(t, "request_record_218b", hop.RequestRecord)
			if !bytes.Equal(rec, wantRec) {
				t.Fatalf("hop %d 218B record mismatch:\n got: %x\nwant: %x", i, rec, wantRec)
			}
			if !bytes.Equal(derived.ReplyKey[:], decodeBuildHex(t, "reply_key", hop.ReplyKey)) ||
				!bytes.Equal(derived.LayerKey[:], decodeBuildHex(t, "layer_key", hop.LayerKey)) ||
				!bytes.Equal(derived.IVKey[:], decodeBuildHex(t, "iv_key", hop.IVKey)) ||
				!bytes.Equal(derived.Hash[:], decodeBuildHex(t, "hash", hop.Hash)) {
				t.Fatalf("hop %d derived ShortBuildKeys mismatch", i)
			}
			if derived.HasGarlicKeys != hop.HasGarlicKeys {
				t.Fatalf("hop %d HasGarlicKeys = %t, want %t", i, derived.HasGarlicKeys, hop.HasGarlicKeys)
			}
			if hop.HasGarlicKeys {
				if !bytes.Equal(derived.GarlicKey[:], decodeBuildHex(t, "garlic_key", hop.GarlicKey)) ||
					!bytes.Equal(derived.GarlicTag[:], decodeBuildHex(t, "garlic_tag", hop.GarlicTag)) {
					t.Fatalf("hop %d garlic key/tag mismatch", i)
				}
			}

			keys[i] = derived
			copy(records[int(hop.Slot)*ShortBuildRecordSize:(int(hop.Slot)+1)*ShortBuildRecordSize], rec)
		}

		if err := PreprocessShortBuildRecords(records, keys, positions); err != nil {
			t.Fatalf("PreprocessShortBuildRecords: %v", err)
		}
		wantPre := decodeBuildHex(t, "preprocessed_wire_872b", v.PreprocessedWire)
		if !bytes.Equal(records, wantPre) {
			t.Fatalf("STBM preprocessed 872B wire mismatch")
		}

		// Hop 0 processes slot 2 and ChaCha-transforms other slots.
		hop0 := v.Hops[0]
		parsed0, keys0, slot0, err := ProcessShortBuildRecords(
			records, make([]byte, ShortBuildRequestPlainSize),
			mustHash32(t, "hop0_hash", hop0.HopHash),
			decodeBuildHex(t, "hop0_priv", hop0.HopStaticPriv),
			hop0.Accept,
			bytes.NewReader(decodeBuildHex(t, "hop0_reply_pad", hop0.ReplyPadSeed)),
		)
		if err != nil || slot0 != hop0.Slot || parsed0.ReceiveTunnelID != hop0.ReceiveTunnelID || !parsed0.Gateway || keys0 != keys[0] {
			t.Fatalf("hop0 ProcessShortBuildRecords = req:%+v slot:%d err:%v", parsed0, slot0, err)
		}
		if !bytes.Equal(records, decodeBuildHex(t, "after_hop0_wire_872b", v.AfterHop0Wire)) {
			t.Fatal("STBM wire after hop 0 mismatch")
		}

		// Hop 1 processes slot 0 and ChaCha-transforms other slots.
		hop1 := v.Hops[1]
		parsed1, keys1, slot1, err := ProcessShortBuildRecords(
			records, make([]byte, ShortBuildRequestPlainSize),
			mustHash32(t, "hop1_hash", hop1.HopHash),
			decodeBuildHex(t, "hop1_priv", hop1.HopStaticPriv),
			hop1.Accept,
			bytes.NewReader(decodeBuildHex(t, "hop1_reply_pad", hop1.ReplyPadSeed)),
		)
		if err != nil || slot1 != hop1.Slot || parsed1.ReceiveTunnelID != hop1.ReceiveTunnelID || !parsed1.Endpoint || keys1 != keys[1] {
			t.Fatalf("hop1 ProcessShortBuildRecords = req:%+v slot:%d err:%v", parsed1, slot1, err)
		}
		wantFinal := decodeBuildHex(t, "final_replies_wire_872b", v.FinalRepliesWire)
		if !bytes.Equal(records, wantFinal) {
			t.Fatal("STBM final replies 872B wire mismatch")
		}

		// Creator unwraps and authenticates both hop replies.
		opened := make([]byte, len(keys)*ShortBuildReplyPlainSize)
		if err := OpenShortBuildReplies(wantFinal, keys, positions, opened); err != nil {
			t.Fatalf("OpenShortBuildReplies: %v", err)
		}
		for i, hop := range v.Hops {
			gotReply := opened[i*ShortBuildReplyPlainSize : (i+1)*ShortBuildReplyPlainSize]
			wantReply := decodeBuildHex(t, "reply_plain_202b", hop.ReplyPlain)
			if !bytes.Equal(gotReply, wantReply) || gotReply[ShortBuildReplyPlainSize-1] != 0 {
				t.Fatalf("hop %d reply plaintext mismatch (code=%d)", i, gotReply[ShortBuildReplyPlainSize-1])
			}
		}

		// Verify reject reply (code 30) golden vector.
		rejectPlain := decodeBuildHex(t, "reject_reply_plain_202b", v.RejectReplyPlain202B)
		wantRejectWire := decodeBuildHex(t, "reject_reply_wire_218b", v.RejectReplyWire218B)
		gotRejectWire, err := SealShortBuildReply(make([]byte, ShortBuildRecordSize), rejectPlain, keys[0], hop0.Slot)
		if err != nil || !bytes.Equal(gotRejectWire, wantRejectWire) {
			t.Fatalf("SealShortBuildReply(reject) err=%v", err)
		}
		openedReject, err := OpenShortBuildReply(make([]byte, ShortBuildReplyPlainSize), wantRejectWire, keys[0], hop0.Slot)
		if err != nil || !bytes.Equal(openedReject, rejectPlain) || openedReject[ShortBuildReplyPlainSize-1] != 30 {
			t.Fatalf("OpenShortBuildReply(reject) = code:%d err:%v", openedReject[ShortBuildReplyPlainSize-1], err)
		}

		// Negative tamper checks on STBM request and reply.
		rec0 := decodeBuildHex(t, "hop0_record", hop0.RequestRecord)
		for _, off := range []int{0, 16, ShortBuildRecordSize - 1} {
			bad := bytes.Clone(rec0)
			bad[off] ^= 0x01
			if _, _, err := DecryptShortBuildRequest(make([]byte, ShortBuildRequestPlainSize), bad, mustHash32(t, "hop0", hop0.HopHash), decodeBuildHex(t, "hop0_priv", hop0.HopStaticPriv)); err == nil {
				t.Fatalf("DecryptShortBuildRequest accepted 1-bit flip at offset %d", off)
			}
		}
		badFinal := bytes.Clone(wantFinal)
		badFinal[int(hop1.Slot)*ShortBuildRecordSize+ShortBuildRecordSize-1] ^= 0x01
		if err := OpenShortBuildReplies(badFinal, keys, positions, make([]byte, len(opened))); !errors.Is(err, ErrShortBuildRecord) {
			t.Fatalf("OpenShortBuildReplies(tampered) = %v, want ErrShortBuildRecord", err)
		}
		if _, err := OpenShortBuildReply(make([]byte, ShortBuildReplyPlainSize), wantRejectWire, keys[0], hop0.Slot+1); !errors.Is(err, ErrShortBuildRecord) {
			t.Fatalf("OpenShortBuildReply(wrong slot) = %v, want ErrShortBuildRecord", err)
		}
	})

	t.Run("VTBM528B", func(t *testing.T) {
		v := golden.VTBM
		if v.RecordCount != 4 || len(v.Hops) != 2 {
			t.Fatalf("VTBM recordCount=%d hops=%d, want 4/2", v.RecordCount, len(v.Hops))
		}
		records := make([]byte, v.RecordCount*VariableBuildRecordSize)
		copy(records[1*VariableBuildRecordSize:2*VariableBuildRecordSize], decodeBuildHex(t, "decoy1", v.DecoySlot1))
		copy(records[3*VariableBuildRecordSize:4*VariableBuildRecordSize], decodeBuildHex(t, "decoy3", v.DecoySlot3))

		keys := make([]VariableBuildKeys, len(v.Hops))
		positions := make([]uint8, len(v.Hops))

		for i, hop := range v.Hops {
			positions[i] = hop.Slot
			req := VariableBuildRequest{
				ReceiveTunnelID: hop.ReceiveTunnelID,
				NextTunnelID:    hop.NextTunnelID,
				NextRouter:      mustHash32(t, "next_router", hop.NextRouter),
				Gateway:         hop.Gateway,
				Endpoint:        hop.Endpoint,
				RequestHours:    hop.RequestHours,
				RequestMinutes:  hop.RequestMinutes,
				LifetimeSeconds: hop.LifetimeSeconds,
				NextMessageID:   hop.NextMessageID,
			}
			copy(req.LayerKey[:], decodeBuildHex(t, "layer_key", hop.LayerKey))
			copy(req.IVKey[:], decodeBuildHex(t, "iv_key", hop.IVKey))
			copy(req.ReplyKey[:], decodeBuildHex(t, "reply_key", hop.ReplyKey))
			copy(req.ReplyIV[:], decodeBuildHex(t, "reply_iv", hop.ReplyIV))

			hopHash := mustHash32(t, "hop_hash", hop.HopHash)
			wantPlain := decodeBuildHex(t, "request_plain", hop.RequestPlain)
			wantRec := decodeBuildHex(t, "request_record_528b", hop.RequestRecord)

			switch hop.Kind {
			case "long_ecies":
				plain := make([]byte, LongBuildRequestPlainSize)
				if err := MarshalLongECIESBuildRequest(plain, req); err != nil {
					t.Fatalf("MarshalLongECIESBuildRequest: %v", err)
				}
				if !bytes.Equal(plain, wantPlain) {
					t.Fatal("LongECIES 464B request plaintext mismatch")
				}
				decPlain, decKeys, err := DecryptLongECIESBuildRequest(make([]byte, LongBuildRequestPlainSize), wantRec, hopHash, decodeBuildHex(t, "static_priv", hop.StaticPriv))
				if err != nil || !bytes.Equal(decPlain, wantPlain) {
					t.Fatalf("DecryptLongECIESBuildRequest(golden) err=%v", err)
				}
				if !bytes.Equal(decKeys.ResponseKey[:], decodeBuildHex(t, "response_key", hop.ResponseKey)) ||
					!bytes.Equal(decKeys.ResponseAD[:], decodeBuildHex(t, "response_ad", hop.ResponseAD)) {
					t.Fatal("LongECIES ResponseKey/ResponseAD mismatch")
				}
				// Verify fresh EncryptLongECIESBuildRequest roundtrip alongside golden decryption.
				freshRec := make([]byte, VariableBuildRecordSize)
				freshKeys, err := EncryptLongECIESBuildRequest(freshRec, hopHash, decodeBuildHex(t, "static_pub", hop.StaticPub), plain)
				if err != nil {
					t.Fatalf("EncryptLongECIESBuildRequest: %v", err)
				}
				freshPlain, freshDecKeys, err := DecryptLongECIESBuildRequest(make([]byte, LongBuildRequestPlainSize), freshRec, hopHash, decodeBuildHex(t, "static_priv", hop.StaticPriv))
				if err != nil || !bytes.Equal(freshPlain, plain) || freshDecKeys != freshKeys {
					t.Fatalf("Encrypt/DecryptLongECIESBuildRequest roundtrip err=%v", err)
				}
				// 1-bit flip in Long ECIES request must fail decryption.
				badReq := bytes.Clone(wantRec)
				badReq[VariableBuildRecordSize-1] ^= 0x01
				if _, _, err := DecryptLongECIESBuildRequest(make([]byte, LongBuildRequestPlainSize), badReq, hopHash, decodeBuildHex(t, "static_priv", hop.StaticPriv)); err == nil {
					t.Fatal("DecryptLongECIESBuildRequest accepted tampered 528B record")
				}
				keys[i] = decKeys
				copy(records[int(hop.Slot)*VariableBuildRecordSize:(int(hop.Slot)+1)*VariableBuildRecordSize], wantRec)
			case "elgamal":
				plain := make([]byte, LegacyBuildRequestPlainSize)
				if err := MarshalElGamalBuildRequest(plain, req, hopHash, bytes.NewReader(decodeBuildHex(t, "request_pad_seed", hop.RequestPadSeed))); err != nil {
					t.Fatalf("MarshalElGamalBuildRequest: %v", err)
				}
				if !bytes.Equal(plain, wantPlain) {
					t.Fatal("ElGamal 222B request plaintext mismatch")
				}
				var egPriv cryptography.ElGamalPrivateKey
				copy(egPriv[:], decodeBuildHex(t, "elgamal_priv", hop.ElGamalPriv))
				egPub, err := cryptography.ElGamalPublicFromPrivate(egPriv)
				if err != nil || !bytes.Equal(egPub[:], decodeBuildHex(t, "elgamal_pub", hop.ElGamalPub)) {
					t.Fatalf("ElGamalPublicFromPrivate err=%v", err)
				}
				decPlain, err := DecryptElGamalBuildRequest(make([]byte, LegacyBuildRequestPlainSize), wantRec, hopHash, egPriv)
				if err != nil || !bytes.Equal(decPlain, wantPlain) {
					t.Fatalf("DecryptElGamalBuildRequest err=%v", err)
				}
				keys[i] = VariableBuildKeys{
					Kind:     VariableBuildElGamal,
					LayerKey: req.LayerKey,
					IVKey:    req.IVKey,
					ReplyKey: req.ReplyKey,
					ReplyIV:  req.ReplyIV,
				}
				copy(records[int(hop.Slot)*VariableBuildRecordSize:(int(hop.Slot)+1)*VariableBuildRecordSize], wantRec)
			default:
				t.Fatalf("unknown VTBM hop kind %q", hop.Kind)
			}
		}

		if err := PreprocessVariableBuildRecords(records, keys, positions); err != nil {
			t.Fatalf("PreprocessVariableBuildRecords: %v", err)
		}
		if !bytes.Equal(records, decodeBuildHex(t, "preprocessed_wire_2112b", v.PreprocessedWire)) {
			t.Fatal("VTBM preprocessed 2112B wire mismatch")
		}

		hop0 := v.Hops[0]
		req0, keys0, slot0, err := ProcessVariableBuildRecords(
			records, make([]byte, LongBuildRequestPlainSize),
			mustHash32(t, "hop0_hash", hop0.HopHash),
			VariableBuildLongECIES,
			decodeBuildHex(t, "hop0_priv", hop0.StaticPriv),
			cryptography.ElGamalPrivateKey{},
			true,
			bytes.NewReader(decodeBuildHex(t, "hop0_reply_pad", hop0.ReplyPadSeed)),
		)
		if err != nil || slot0 != hop0.Slot || req0.ReceiveTunnelID != hop0.ReceiveTunnelID || keys0 != keys[0] {
			t.Fatalf("VTBM hop0 ProcessVariableBuildRecords = slot:%d err:%v", slot0, err)
		}
		if !bytes.Equal(records, decodeBuildHex(t, "after_hop0_wire_2112b", v.AfterHop0Wire)) {
			t.Fatal("VTBM wire after hop 0 mismatch")
		}

		hop1 := v.Hops[1]
		var egPriv cryptography.ElGamalPrivateKey
		copy(egPriv[:], decodeBuildHex(t, "hop1_elgamal_priv", hop1.ElGamalPriv))
		req1, keys1, slot1, err := ProcessVariableBuildRecords(
			records, make([]byte, LongBuildRequestPlainSize),
			mustHash32(t, "hop1_hash", hop1.HopHash),
			VariableBuildElGamal,
			nil,
			egPriv,
			true,
			bytes.NewReader(decodeBuildHex(t, "hop1_reply_pad", hop1.ReplyPadSeed)),
		)
		if err != nil || slot1 != hop1.Slot || req1.ReceiveTunnelID != hop1.ReceiveTunnelID || keys1 != keys[1] {
			t.Fatalf("VTBM hop1 ProcessVariableBuildRecords = slot:%d err:%v", slot1, err)
		}
		wantFinal := decodeBuildHex(t, "final_replies_wire_2112b", v.FinalRepliesWire)
		if !bytes.Equal(records, wantFinal) {
			t.Fatal("VTBM final replies 2112B wire mismatch")
		}

		if err := OpenVariableBuildReplies(wantFinal, keys, positions, make([]byte, len(keys)*LongBuildResponsePlainSize)); err != nil {
			t.Fatalf("OpenVariableBuildReplies: %v", err)
		}

		// Negative tamper checks on VTBM Long ECIES and ElGamal replies.
		for _, slot := range positions {
			bad := bytes.Clone(wantFinal)
			bad[int(slot)*VariableBuildRecordSize+VariableBuildRecordSize-1] ^= 0x01
			if err := OpenVariableBuildReplies(bad, keys, positions, make([]byte, len(keys)*LongBuildResponsePlainSize)); !errors.Is(err, ErrLegacyBuildRecord) {
				t.Fatalf("OpenVariableBuildReplies accepted 1-bit flip in slot %d: %v", slot, err)
			}
		}
	})
}
