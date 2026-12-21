package ntcp2

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	dataplanenoise "gosuda.org/ivnp/dataplane/internal/transport/noise"
)

type ntcp2GoldenFile struct {
	Spec              string                 `json:"spec"`
	AESCBCVectors     []ntcp2AESCBCVector    `json:"aes_cbc_vectors"`
	Handshake         ntcp2HandshakeVector   `json:"handshake"`
	SipHashDirections []ntcp2SipHashVector   `json:"siphash_directions"`
	DataFrames        []ntcp2DataFrameVector `json:"data_frames"`
}

type ntcp2AESCBCVector struct {
	Name       string `json:"name"`
	Spec       string `json:"spec"`
	Key        string `json:"key"`
	IV         string `json:"iv"`
	Plaintext  string `json:"plaintext"`
	Ciphertext string `json:"ciphertext"`
}

type ntcp2HandshakeVector struct {
	Spec               string `json:"spec"`
	Protocol           string `json:"protocol"`
	NetworkID          uint8  `json:"network_id"`
	Version            uint8  `json:"version"`
	BobRouterHash      string `json:"bob_router_hash"`
	BobIV              string `json:"bob_iv"`
	AliceStaticPriv    string `json:"alice_static_priv"`
	AliceStaticPub     string `json:"alice_static_pub"`
	BobStaticPriv      string `json:"bob_static_priv"`
	BobStaticPub       string `json:"bob_static_pub"`
	AliceEphemeralPriv string `json:"alice_ephemeral_priv"`
	AliceEphemeralPub  string `json:"alice_ephemeral_pub"`
	BobEphemeralPriv   string `json:"bob_ephemeral_priv"`
	BobEphemeralPub    string `json:"bob_ephemeral_pub"`
	Msg1Timestamp      uint32 `json:"msg1_timestamp"`
	Msg1Padding        string `json:"msg1_padding"`
	Msg1Wire           string `json:"msg1_wire"`
	Msg2Timestamp      uint32 `json:"msg2_timestamp"`
	Msg2Padding        string `json:"msg2_padding"`
	Msg2Wire           string `json:"msg2_wire"`
	Msg3Payload        string `json:"msg3_payload"`
	Msg3Wire           string `json:"msg3_wire"`
	ChainingKey        string `json:"chaining_key"`
	HandshakeHash      string `json:"handshake_hash"`
	KeyAB              string `json:"key_ab"`
	KeyBA              string `json:"key_ba"`
	SipAB              string `json:"sip_ab"`
	SipBA              string `json:"sip_ba"`
}

type ntcp2SipHashVector struct {
	Direction string   `json:"direction"`
	Spec      string   `json:"spec"`
	Key       string   `json:"key"`
	IV        string   `json:"iv"`
	Masks     []uint16 `json:"masks"`
}

type ntcp2BlockSpec struct {
	Type uint8  `json:"type"`
	Data string `json:"data"`
}

type ntcp2DataFrameVector struct {
	Name          string           `json:"name"`
	Spec          string           `json:"spec"`
	Direction     string           `json:"direction"`
	Nonce         uint64           `json:"nonce"`
	Blocks        []ntcp2BlockSpec `json:"blocks"`
	Plaintext     string           `json:"plaintext"`
	ObfuscatedLen uint16           `json:"obfuscated_len"`
	Wire          string           `json:"wire"`
}

func decodeGoldenHex(t testing.TB, field, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex for %s: %v", field, err)
	}
	return raw
}

func newDeterministicInitiator(t testing.TB, remoteStatic, ephemeralPriv []byte) *Initiator {
	t.Helper()
	curve := ecdh.X25519()
	static, err := curve.NewPublicKey(remoteStatic)
	if err != nil {
		t.Fatalf("parse remote static key: %v", err)
	}
	ephemeral, err := curve.NewPrivateKey(ephemeralPriv)
	if err != nil {
		t.Fatalf("parse initiator ephemeral key: %v", err)
	}
	state := dataplanenoise.Initialize(HandshakeProtocol)
	if err := state.MixHash(nil); err != nil {
		state.ReleaseSensitive()
		t.Fatalf("MixHash(nil): %v", err)
	}
	if err := state.MixHash(static.Bytes()); err != nil {
		state.ReleaseSensitive()
		t.Fatalf("MixHash(rs): %v", err)
	}
	if err := state.MixHash(ephemeral.PublicKey().Bytes()); err != nil {
		state.ReleaseSensitive()
		t.Fatalf("MixHash(e): %v", err)
	}
	shared, err := ephemeral.ECDH(static)
	if err != nil {
		state.ReleaseSensitive()
		t.Fatalf("ECDH(e, rs): %v", err)
	}
	defer clear(shared)
	if err := state.MixKey(shared); err != nil {
		state.ReleaseSensitive()
		t.Fatalf("MixKey(es): %v", err)
	}
	return &Initiator{state: state, ephemeral: ephemeral}
}

func buildDeterministicSessionCreated(t testing.TB, r *Responder, dst, remoteHash, bobEphPriv, padding []byte, options SessionCreatedOptions) []byte {
	t.Helper()
	ephemeral, err := ecdh.X25519().NewPrivateKey(bobEphPriv)
	if err != nil {
		t.Fatalf("parse responder ephemeral key: %v", err)
	}
	if err := r.state.MixHash(ephemeral.PublicKey().Bytes()); err != nil {
		t.Fatalf("MixHash(re): %v", err)
	}
	shared, err := ephemeral.ECDH(r.peerEphemeral)
	if err != nil {
		t.Fatalf("ECDH(re, e): %v", err)
	}
	defer clear(shared)
	if err := r.state.MixKey(shared); err != nil {
		t.Fatalf("MixKey(ee): %v", err)
	}
	total := SessionRequestCiphertextLen + len(padding)
	if err := aesCBCEncrypt(dst[:32], ephemeral.PublicKey().Bytes(), remoteHash, r.aesState[:]); err != nil {
		t.Fatalf("obfuscate msg2 ephemeral: %v", err)
	}
	var encoded [16]byte
	options.marshalTo(encoded[:])
	if _, err := r.state.EncryptAndHash(dst[32:64], encoded[:]); err != nil {
		t.Fatalf("encrypt msg2 options: %v", err)
	}
	copy(dst[64:total], padding)
	if len(padding) > 0 {
		if err := r.state.MixHash(padding); err != nil {
			t.Fatalf("MixHash(msg2 padding): %v", err)
		}
	}
	r.ephemeral = ephemeral
	return dst[:total]
}

func appendNTCP2Block(dst []byte, kind uint8, data []byte) []byte {
	dst = append(dst, kind, byte(len(data)>>8), byte(len(data)))
	return append(dst, data...)
}

func TestNTCP2GoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "ntcp2_vectors.json"))
	if err != nil {
		t.Fatalf("read NTCP2 golden vectors: %v", err)
	}
	var golden ntcp2GoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal NTCP2 golden vectors: %v", err)
	}

	t.Run("AESCBCObfuscation", func(t *testing.T) {
		if len(golden.AESCBCVectors) == 0 {
			t.Fatal("expected AES-CBC golden vectors")
		}
		for _, vec := range golden.AESCBCVectors {
			t.Run(vec.Name, func(t *testing.T) {
				key := decodeGoldenHex(t, "key", vec.Key)
				iv := decodeGoldenHex(t, "iv", vec.IV)
				plain := decodeGoldenHex(t, "plaintext", vec.Plaintext)
				wantCipher := decodeGoldenHex(t, "ciphertext", vec.Ciphertext)

				gotCipher := make([]byte, len(plain))
				if err := aesCBCEncrypt(gotCipher, plain, key, iv); err != nil {
					t.Fatalf("aesCBCEncrypt(%s): %v", vec.Name, err)
				}
				if !bytes.Equal(gotCipher, wantCipher) {
					t.Fatalf("aesCBCEncrypt(%s) = %x, want %x", vec.Name, gotCipher, wantCipher)
				}
				gotPlain := make([]byte, len(plain))
				if err := aesCBCDecrypt(gotPlain, wantCipher, key, iv); err != nil {
					t.Fatalf("aesCBCDecrypt(%s): %v", vec.Name, err)
				}
				if !bytes.Equal(gotPlain, plain) {
					t.Fatalf("aesCBCDecrypt(%s) = %x, want %x", vec.Name, gotPlain, plain)
				}
			})
		}
	})

	hs := golden.Handshake
	if hs.Protocol != HandshakeProtocol {
		t.Fatalf("protocol = %q, want %q", hs.Protocol, HandshakeProtocol)
	}

	bobRouterHash := decodeGoldenHex(t, "bob_router_hash", hs.BobRouterHash)
	bobIV := decodeGoldenHex(t, "bob_iv", hs.BobIV)
	aliceStaticPriv := decodeGoldenHex(t, "alice_static_priv", hs.AliceStaticPriv)
	aliceStaticPub := decodeGoldenHex(t, "alice_static_pub", hs.AliceStaticPub)
	bobStaticPriv := decodeGoldenHex(t, "bob_static_priv", hs.BobStaticPriv)
	bobStaticPub := decodeGoldenHex(t, "bob_static_pub", hs.BobStaticPub)
	aliceEphPriv := decodeGoldenHex(t, "alice_ephemeral_priv", hs.AliceEphemeralPriv)
	aliceEphPub := decodeGoldenHex(t, "alice_ephemeral_pub", hs.AliceEphemeralPub)
	bobEphPriv := decodeGoldenHex(t, "bob_ephemeral_priv", hs.BobEphemeralPriv)
	bobEphPub := decodeGoldenHex(t, "bob_ephemeral_pub", hs.BobEphemeralPub)
	msg1Padding := decodeGoldenHex(t, "msg1_padding", hs.Msg1Padding)
	wantMsg1 := decodeGoldenHex(t, "msg1_wire", hs.Msg1Wire)
	msg2Padding := decodeGoldenHex(t, "msg2_padding", hs.Msg2Padding)
	wantMsg2 := decodeGoldenHex(t, "msg2_wire", hs.Msg2Wire)
	msg3Payload := decodeGoldenHex(t, "msg3_payload", hs.Msg3Payload)
	wantMsg3 := decodeGoldenHex(t, "msg3_wire", hs.Msg3Wire)

	t.Run("NoiseXKHandshakeTranscript", func(t *testing.T) {
		// Verify X25519 public key derivations match fixture constants.
		curve := ecdh.X25519()
		for _, pair := range []struct {
			name string
			priv []byte
			pub  []byte
		}{
			{"alice_static", aliceStaticPriv, aliceStaticPub},
			{"bob_static", bobStaticPriv, bobStaticPub},
			{"alice_ephemeral", aliceEphPriv, aliceEphPub},
			{"bob_ephemeral", bobEphPriv, bobEphPub},
		} {
			key, err := curve.NewPrivateKey(pair.priv)
			if err != nil {
				t.Fatalf("parse %s private key: %v", pair.name, err)
			}
			if !bytes.Equal(key.PublicKey().Bytes(), pair.pub) {
				t.Fatalf("%s public key = %x, want %x", pair.name, key.PublicKey().Bytes(), pair.pub)
			}
		}

		alice := newDeterministicInitiator(t, bobStaticPub, aliceEphPriv)
		t.Cleanup(alice.ReleaseSensitive)

		msg1Opts := SessionRequestOptions{
			NetworkID:           hs.NetworkID,
			Version:             hs.Version,
			PaddingLength:       uint16(len(msg1Padding)),
			Message3Part2Length: uint16(len(msg3Payload) + FrameTagLen),
			Timestamp:           hs.Msg1Timestamp,
		}
		gotMsg1, err := alice.BuildSessionRequest(make([]byte, len(wantMsg1)), bobRouterHash, bobIV, msg1Padding, msg1Opts, false)
		if err != nil {
			t.Fatalf("BuildSessionRequest: %v", err)
		}
		if !bytes.Equal(gotMsg1, wantMsg1) {
			t.Fatalf("Msg1 wire mismatch:\n got: %x\nwant: %x", gotMsg1, wantMsg1)
		}
		if !ProbeSessionRequestHeader(wantMsg1[:SessionRequestCiphertextLen], bobStaticPriv, bobRouterHash, bobIV, hs.NetworkID) {
			t.Fatal("ProbeSessionRequestHeader rejected valid golden Msg1")
		}

		bob, parsedMsg1Opts, err := ParseSessionRequest(wantMsg1, bobStaticPriv, bobRouterHash, bobIV, hs.NetworkID, false)
		if err != nil {
			t.Fatalf("ParseSessionRequest: %v", err)
		}
		t.Cleanup(bob.ReleaseSensitive)
		if parsedMsg1Opts != msg1Opts {
			t.Fatalf("parsed Msg1 options = %+v, want %+v", parsedMsg1Opts, msg1Opts)
		}
		if alice.state.Hash() != bob.state.Hash() || alice.state.ChainingKey() != bob.state.ChainingKey() {
			t.Fatal("Alice and Bob Noise states diverged after Msg1")
		}

		msg2Opts := SessionCreatedOptions{
			PaddingLength: uint16(len(msg2Padding)),
			Timestamp:     hs.Msg2Timestamp,
		}
		gotMsg2 := buildDeterministicSessionCreated(t, bob, make([]byte, len(wantMsg2)), bobRouterHash, bobEphPriv, msg2Padding, msg2Opts)
		if !bytes.Equal(gotMsg2, wantMsg2) {
			t.Fatalf("Msg2 wire mismatch:\n got: %x\nwant: %x", gotMsg2, wantMsg2)
		}
		parsedMsg2Opts, err := alice.ParseSessionCreated(wantMsg2, bobRouterHash)
		if err != nil {
			t.Fatalf("ParseSessionCreated: %v", err)
		}
		if parsedMsg2Opts != msg2Opts {
			t.Fatalf("parsed Msg2 options = %+v, want %+v", parsedMsg2Opts, msg2Opts)
		}
		if alice.state.Hash() != bob.state.Hash() || alice.state.ChainingKey() != bob.state.ChainingKey() {
			t.Fatal("Alice and Bob Noise states diverged after Msg2")
		}

		gotMsg3, err := alice.BuildSessionConfirmed(make([]byte, len(wantMsg3)), aliceStaticPriv, msg3Payload)
		if err != nil {
			t.Fatalf("BuildSessionConfirmed: %v", err)
		}
		if !bytes.Equal(gotMsg3, wantMsg3) {
			t.Fatalf("Msg3 wire mismatch:\n got: %x\nwant: %x", gotMsg3, wantMsg3)
		}
		gotStatic, gotPayload, err := bob.ParseSessionConfirmed(wantMsg3)
		if err != nil {
			t.Fatalf("ParseSessionConfirmed: %v", err)
		}
		if !bytes.Equal(gotStatic, aliceStaticPub) {
			t.Fatalf("Msg3 static key = %x, want %x", gotStatic, aliceStaticPub)
		}
		if !bytes.Equal(gotPayload, msg3Payload) {
			t.Fatalf("Msg3 payload = %x, want %x", gotPayload, msg3Payload)
		}
		if err := ValidateBlocks(gotPayload); err != nil {
			t.Fatalf("ValidateBlocks(Msg3 payload): %v", err)
		}

		gotCK := alice.state.ChainingKey()
		gotH := alice.state.Hash()
		if !bytes.Equal(gotCK[:], decodeGoldenHex(t, "chaining_key", hs.ChainingKey)) {
			t.Fatalf("chaining key = %x, want %s", gotCK, hs.ChainingKey)
		}
		if !bytes.Equal(gotH[:], decodeGoldenHex(t, "handshake_hash", hs.HandshakeHash)) {
			t.Fatalf("handshake hash = %x, want %s", gotH, hs.HandshakeHash)
		}

		temp := hmac256(gotCK[:], nil, nil, nil)
		kab := hmac256(temp[:], []byte{1}, nil, nil)
		kba := hmac256(temp[:], kab[:], []byte{2}, nil)
		askMaster := hmac256(temp[:], []byte("ask"), []byte{1}, nil)
		temp2 := hmac256(askMaster[:], gotH[:], []byte("siphash"), nil)
		sipMaster := hmac256(temp2[:], []byte{1}, nil, nil)
		temp3 := hmac256(sipMaster[:], nil, nil, nil)
		sipAB := hmac256(temp3[:], []byte{1}, nil, nil)
		sipBA := hmac256(temp3[:], sipAB[:], []byte{2}, nil)

		if !bytes.Equal(kab[:], decodeGoldenHex(t, "key_ab", hs.KeyAB)) {
			t.Fatalf("kab = %x, want %s", kab, hs.KeyAB)
		}
		if !bytes.Equal(kba[:], decodeGoldenHex(t, "key_ba", hs.KeyBA)) {
			t.Fatalf("kba = %x, want %s", kba, hs.KeyBA)
		}
		if !bytes.Equal(sipAB[:], decodeGoldenHex(t, "sip_ab", hs.SipAB)) {
			t.Fatalf("sipAB = %x, want %s", sipAB, hs.SipAB)
		}
		if !bytes.Equal(sipBA[:], decodeGoldenHex(t, "sip_ba", hs.SipBA)) {
			t.Fatalf("sipBA = %x, want %s", sipBA, hs.SipBA)
		}
	})

	t.Run("SipHashLengthObfuscation", func(t *testing.T) {
		for _, vec := range golden.SipHashDirections {
			t.Run(vec.Direction, func(t *testing.T) {
				sip, err := NewSipState(decodeGoldenHex(t, "key", vec.Key), decodeGoldenHex(t, "iv", vec.IV))
				if err != nil {
					t.Fatalf("NewSipState: %v", err)
				}
				for i, wantMask := range vec.Masks {
					gotMask := sip.nextMask()
					if gotMask != wantMask {
						t.Fatalf("direction %s mask[%d] = 0x%04x, want 0x%04x", vec.Direction, i, gotMask, wantMask)
					}
				}
			})
		}
	})

	t.Run("DataPhaseTLVFrames", func(t *testing.T) {
		kab := decodeGoldenHex(t, "key_ab", hs.KeyAB)
		kba := decodeGoldenHex(t, "key_ba", hs.KeyBA)
		sipAB := decodeGoldenHex(t, "sip_ab", hs.SipAB)
		sipBA := decodeGoldenHex(t, "sip_ba", hs.SipBA)

		sendAB, err := NewDirection(kab, sipAB[:16], sipAB[16:24])
		if err != nil {
			t.Fatalf("NewDirection(ab send): %v", err)
		}
		t.Cleanup(sendAB.ReleaseSensitive)
		recvAB, err := NewDirection(kab, sipAB[:16], sipAB[16:24])
		if err != nil {
			t.Fatalf("NewDirection(ab recv): %v", err)
		}
		t.Cleanup(recvAB.ReleaseSensitive)

		sendBA, err := NewDirection(kba, sipBA[:16], sipBA[16:24])
		if err != nil {
			t.Fatalf("NewDirection(ba send): %v", err)
		}
		t.Cleanup(sendBA.ReleaseSensitive)
		recvBA, err := NewDirection(kba, sipBA[:16], sipBA[16:24])
		if err != nil {
			t.Fatalf("NewDirection(ba recv): %v", err)
		}
		t.Cleanup(recvBA.ReleaseSensitive)

		seenBlockTypes := make(map[uint8]bool)
		for _, frame := range golden.DataFrames {
			t.Run(frame.Name, func(t *testing.T) {
				var built []byte
				for _, blk := range frame.Blocks {
					data := decodeGoldenHex(t, "block_data", blk.Data)
					built = appendNTCP2Block(built, blk.Type, data)
					seenBlockTypes[blk.Type] = true
				}
				wantPlain := decodeGoldenHex(t, "plaintext", frame.Plaintext)
				if !bytes.Equal(built, wantPlain) {
					t.Fatalf("assembled TLV plaintext = %x, want %x", built, wantPlain)
				}
				if err := ValidateBlocks(wantPlain); err != nil {
					t.Fatalf("ValidateBlocks: %v", err)
				}

				sender, receiver := sendAB, recvAB
				if frame.Direction == "ba" {
					sender, receiver = sendBA, recvBA
				}
				if sender.nonce != frame.Nonce {
					t.Fatalf("sender nonce = %d, want %d", sender.nonce, frame.Nonce)
				}
				wantWire := decodeGoldenHex(t, "wire", frame.Wire)
				gotWire, err := sender.SealTo(make([]byte, len(wantWire)), wantPlain)
				if err != nil {
					t.Fatalf("SealTo: %v", err)
				}
				if !bytes.Equal(gotWire, wantWire) {
					t.Fatalf("wire mismatch:\n got: %x\nwant: %x", gotWire, wantWire)
				}
				if gotLen := binary.BigEndian.Uint16(gotWire[:FrameLengthLen]); gotLen != frame.ObfuscatedLen {
					t.Fatalf("obfuscated length prefix = 0x%04x, want 0x%04x", gotLen, frame.ObfuscatedLen)
				}
				opened, err := receiver.OpenTo(make([]byte, len(wantPlain)), wantWire)
				if err != nil {
					t.Fatalf("OpenTo: %v", err)
				}
				if !bytes.Equal(opened, wantPlain) {
					t.Fatalf("opened plaintext = %x, want %x", opened, wantPlain)
				}

				it := NewBlockIterator(opened)
				for idx, wantBlk := range frame.Blocks {
					gotBlk, ok, err := it.Next()
					if err != nil || !ok {
						t.Fatalf("block[%d] Next() = ok:%t err:%v", idx, ok, err)
					}
					wantData := decodeGoldenHex(t, "block_data", wantBlk.Data)
					if gotBlk.Type != wantBlk.Type || !bytes.Equal(gotBlk.Data, wantData) {
						t.Fatalf("block[%d] = type:%d data:%x, want type:%d data:%x", idx, gotBlk.Type, gotBlk.Data, wantBlk.Type, wantData)
					}
				}
				if _, ok, err := it.Next(); err != nil || ok {
					t.Fatalf("trailing block: ok=%t err=%v", ok, err)
				}
			})
		}

		for _, required := range []uint8{BlockDateTime, BlockOptions, BlockRouterInfo, BlockI2NP, BlockTermination, BlockPadding} {
			if !seenBlockTypes[required] {
				t.Errorf("missing required TLV block type %d in NTCP2 data frames", required)
			}
		}
	})

	t.Run("TamperRejection", func(t *testing.T) {
		// 1-bit flip in Msg1 obfuscated ephemeral key.
		badMsg1Key := bytes.Clone(wantMsg1)
		badMsg1Key[0] ^= 0x01
		if _, _, err := ParseSessionRequest(badMsg1Key, bobStaticPriv, bobRouterHash, bobIV, hs.NetworkID, false); err == nil {
			t.Fatal("Msg1 with flipped obfuscated key byte was accepted")
		}
		if ProbeSessionRequestHeader(badMsg1Key[:SessionRequestCiphertextLen], bobStaticPriv, bobRouterHash, bobIV, hs.NetworkID) {
			t.Fatal("ProbeSessionRequestHeader accepted Msg1 with flipped obfuscated key byte")
		}

		// 1-bit flip in Msg1 AEAD tag.
		badMsg1Tag := bytes.Clone(wantMsg1)
		badMsg1Tag[SessionRequestCiphertextLen-1] ^= 0x80
		if _, _, err := ParseSessionRequest(badMsg1Tag, bobStaticPriv, bobRouterHash, bobIV, hs.NetworkID, false); err == nil {
			t.Fatal("Msg1 with flipped AEAD tag bit was accepted")
		}

		// Wrong network ID rejects authentic Msg1 header.
		if _, _, err := ParseSessionRequest(wantMsg1, bobStaticPriv, bobRouterHash, bobIV, hs.NetworkID+1, false); !errors.Is(err, ErrNetwork) {
			t.Fatalf("ParseSessionRequest(wrong network) = %v, want ErrNetwork", err)
		}

		// 1-bit flip in Msg1 cleartext padding breaks transcript binding at Msg2.
		badMsg1Pad := bytes.Clone(wantMsg1)
		badMsg1Pad[SessionRequestCiphertextLen] ^= 0x01
		bobTampered, _, err := ParseSessionRequest(badMsg1Pad, bobStaticPriv, bobRouterHash, bobIV, hs.NetworkID, false)
		if err != nil {
			t.Fatalf("ParseSessionRequest with modified padding failed unexpectedly: %v", err)
		}
		t.Cleanup(bobTampered.ReleaseSensitive)
		aliceTampered := newDeterministicInitiator(t, bobStaticPub, aliceEphPriv)
		t.Cleanup(aliceTampered.ReleaseSensitive)
		msg1Opts := SessionRequestOptions{
			NetworkID:           hs.NetworkID,
			Version:             hs.Version,
			PaddingLength:       uint16(len(msg1Padding)),
			Message3Part2Length: uint16(len(msg3Payload) + FrameTagLen),
			Timestamp:           hs.Msg1Timestamp,
		}
		if _, err := aliceTampered.BuildSessionRequest(make([]byte, len(wantMsg1)), bobRouterHash, bobIV, msg1Padding, msg1Opts, false); err != nil {
			t.Fatalf("BuildSessionRequest: %v", err)
		}
		badMsg2FromPad := buildDeterministicSessionCreated(t, bobTampered, make([]byte, len(wantMsg2)), bobRouterHash, bobEphPriv, msg2Padding, SessionCreatedOptions{
			PaddingLength: uint16(len(msg2Padding)),
			Timestamp:     hs.Msg2Timestamp,
		})
		if _, err := aliceTampered.ParseSessionCreated(badMsg2FromPad, bobRouterHash); err == nil {
			t.Fatal("Msg2 was accepted despite 1-bit flip in Msg1 transcript-bound padding")
		}

		// 1-bit flip in Msg2 ciphertext/tag.
		aliceMsg2Check := newDeterministicInitiator(t, bobStaticPub, aliceEphPriv)
		t.Cleanup(aliceMsg2Check.ReleaseSensitive)
		if _, err := aliceMsg2Check.BuildSessionRequest(make([]byte, len(wantMsg1)), bobRouterHash, bobIV, msg1Padding, msg1Opts, false); err != nil {
			t.Fatalf("BuildSessionRequest: %v", err)
		}
		badMsg2Tag := bytes.Clone(wantMsg2)
		badMsg2Tag[SessionRequestCiphertextLen-1] ^= 0x01
		if _, err := aliceMsg2Check.ParseSessionCreated(badMsg2Tag, bobRouterHash); err == nil {
			t.Fatal("Msg2 with flipped AEAD tag bit was accepted")
		}

		// 1-bit flip in Msg3 part 1 (static key) and part 2 (payload).
		for _, tc := range []struct {
			name   string
			offset int
		}{
			{"msg3_part1_static_tag", 47},
			{"msg3_part2_payload_tag", len(wantMsg3) - 1},
		} {
			bobMsg3Check, _, err := ParseSessionRequest(wantMsg1, bobStaticPriv, bobRouterHash, bobIV, hs.NetworkID, false)
			if err != nil {
				t.Fatalf("ParseSessionRequest(%s): %v", tc.name, err)
			}
			t.Cleanup(bobMsg3Check.ReleaseSensitive)
			_ = buildDeterministicSessionCreated(t, bobMsg3Check, make([]byte, len(wantMsg2)), bobRouterHash, bobEphPriv, msg2Padding, SessionCreatedOptions{
				PaddingLength: uint16(len(msg2Padding)),
				Timestamp:     hs.Msg2Timestamp,
			})
			tamperedMsg3 := bytes.Clone(wantMsg3)
			tamperedMsg3[tc.offset] ^= 0x01
			if _, _, err := bobMsg3Check.ParseSessionConfirmed(tamperedMsg3); err == nil {
				t.Fatalf("ParseSessionConfirmed(%s) accepted tampered ciphertext", tc.name)
			}
		}

		// 1-bit flip in data-phase obfuscated length and AEAD tag.
		kab := decodeGoldenHex(t, "key_ab", hs.KeyAB)
		sipAB := decodeGoldenHex(t, "sip_ab", hs.SipAB)
		frame0Wire := decodeGoldenHex(t, "frame0_wire", golden.DataFrames[0].Wire)

		for _, tc := range []struct {
			name   string
			offset int
		}{
			{"frame_length_prefix", 0},
			{"frame_aead_tag", len(frame0Wire) - 1},
		} {
			dir, err := NewDirection(kab, sipAB[:16], sipAB[16:24])
			if err != nil {
				t.Fatalf("NewDirection(%s): %v", tc.name, err)
			}
			t.Cleanup(dir.ReleaseSensitive)
			tampered := bytes.Clone(frame0Wire)
			tampered[tc.offset] ^= 0x01
			if _, err := dir.OpenTo(make([]byte, len(frame0Wire)), tampered); err == nil {
				t.Fatalf("OpenTo(%s) accepted tampered data frame", tc.name)
			}
		}

		// TLV grammar tamper checks: block after padding, non-padding after termination, wrong DateTime length.
		afterPadding := appendNTCP2Block(nil, BlockPadding, []byte{0x00})
		afterPadding = appendNTCP2Block(afterPadding, BlockDateTime, []byte{0x67, 0x74, 0x85, 0x80})
		if err := ValidateBlocks(afterPadding); !errors.Is(err, ErrBlockOrder) {
			t.Fatalf("ValidateBlocks(block after padding) = %v, want ErrBlockOrder", err)
		}

		afterTerm := appendNTCP2Block(nil, BlockTermination, make([]byte, 9))
		afterTerm = appendNTCP2Block(afterTerm, BlockI2NP, []byte{0x01})
		if err := ValidateBlocks(afterTerm); !errors.Is(err, ErrBlockOrder) {
			t.Fatalf("ValidateBlocks(I2NP after termination) = %v, want ErrBlockOrder", err)
		}

		badDateTime := appendNTCP2Block(nil, BlockDateTime, []byte{0x01, 0x02, 0x03})
		if err := ValidateBlocks(badDateTime); !errors.Is(err, ErrBlockLength) {
			t.Fatalf("ValidateBlocks(3-byte DateTime) = %v, want ErrBlockLength", err)
		}
	})
}
