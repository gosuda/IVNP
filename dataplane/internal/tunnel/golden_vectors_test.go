package tunnel

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
)

type tunnelFramingGoldenFile struct {
	Spec            string                  `json:"spec"`
	LayerCipher     layerCipherGoldenVector `json:"layer_cipher_1024b"`
	MultiBlockFrame multiBlockGoldenVector  `json:"gateway_multiblock_1028b"`
	ThreeFragVector threeFragGoldenVector   `json:"gateway_3frag_reassembly"`
	Boundary64Frags boundary64GoldenVector  `json:"boundary_64_fragments"`
	MaxI2PDPayload  maxPayloadGoldenVector  `json:"max_i2pd_payload_62690b"`
}

type layerCipherGoldenVector struct {
	Spec            string `json:"spec"`
	LayerKey        string `json:"layer_key"`
	IVKey           string `json:"iv_key"`
	Plaintext1024B  string `json:"plaintext_1024b"`
	Ciphertext1024B string `json:"ciphertext_1024b"`
	Hop2LayerKey    string `json:"hop2_layer_key"`
	Hop2IVKey       string `json:"hop2_iv_key"`
	TwoHopCipher    string `json:"two_hop_ciphertext_1024b"`
}

type multiBlockGoldenVector struct {
	Spec           string `json:"spec"`
	TunnelID       uint32 `json:"tunnel_id"`
	PaddingSeed    string `json:"padding_seed"`
	LocalData      string `json:"local_data"`
	RouterHash     string `json:"router_hash"`
	RouterData     string `json:"router_data"`
	TunnelGateway  string `json:"tunnel_gateway"`
	DeliveryTunID  uint32 `json:"delivery_tunnel_id"`
	TunnelData     string `json:"tunnel_data"`
	ExpectedIV     string `json:"expected_iv_16b"`
	ExpectedSum    string `json:"expected_checksum_4b"`
	Wire1028B      string `json:"wire_1028b"`
	Encrypted1028B string `json:"encrypted_wire_1028b"`
}

type threeFragGoldenVector struct {
	Spec           string   `json:"spec"`
	TunnelID       uint32   `json:"tunnel_id"`
	MessageID      uint32   `json:"message_id"`
	DeliveryTunID  uint32   `json:"delivery_tunnel_id"`
	GatewayHash    string   `json:"gateway_hash"`
	PaddingSeed    string   `json:"padding_seed"`
	MessageSHA256  string   `json:"message_sha256"`
	MessageLen     int      `json:"message_len"`
	Fragments1028B []string `json:"fragments_1028b"`
}

type boundary64GoldenVector struct {
	Spec            string `json:"spec"`
	TunnelID        uint32 `json:"tunnel_id"`
	MessageID       uint32 `json:"message_id"`
	DeliveryTunID   uint32 `json:"delivery_tunnel_id"`
	GatewayHash     string `json:"gateway_hash"`
	ChunkLen        int    `json:"chunk_len"`
	FragmentCount   int    `json:"fragment_count"`
	PaddingByte     byte   `json:"padding_byte"`
	Frag0Wire1028B  string `json:"frag0_wire_1028b"`
	Frag1Wire1028B  string `json:"frag1_wire_1028b"`
	Frag63Wire1028B string `json:"frag63_wire_1028b"`
	All64SHA256     string `json:"all_64_frames_sha256"`
	MessageSHA256   string `json:"message_sha256"`
}

type maxPayloadGoldenVector struct {
	Spec            string `json:"spec"`
	TunnelID        uint32 `json:"tunnel_id"`
	MessageID       uint32 `json:"message_id"`
	DeliveryTunID   uint32 `json:"delivery_tunnel_id"`
	GatewayHash     string `json:"gateway_hash"`
	PayloadLen      int    `json:"payload_len"`
	FragmentCount   int    `json:"fragment_count"`
	PaddingByte     byte   `json:"padding_byte"`
	Frag0Wire1028B  string `json:"frag0_wire_1028b"`
	LastWire1028B   string `json:"last_wire_1028b"`
	AllFramesSHA256 string `json:"all_frames_sha256"`
	MessageSHA256   string `json:"message_sha256"`
}

func decodeTunnelHex(t testing.TB, field, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex %s: %v", field, err)
	}
	return raw
}

func deterministicPayload(length int, mult, add byte) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = byte(i)*mult + add
	}
	return out
}

func acquireTunnelBuffers(t testing.TB, count int) []*packet.Buffer {
	t.Helper()
	bufs := make([]*packet.Buffer, count)
	for i := range bufs {
		b, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
		if !ok {
			t.Fatalf("packet.Acquire failed at index %d", i)
		}
		bufs[i] = b
	}
	t.Cleanup(func() {
		for _, b := range bufs {
			b.Release()
		}
	})
	return bufs
}

type repeatingByteReader struct{ value byte }

func (r repeatingByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.value
	}
	return len(p), nil
}

func referenceDoubleIVTransform(t testing.TB, layerKey, ivKey, src []byte) []byte {
	t.Helper()
	ivBlk, err := aes.NewCipher(ivKey)
	if err != nil {
		t.Fatalf("aes.NewCipher(ivKey): %v", err)
	}
	layerBlk, err := aes.NewCipher(layerKey)
	if err != nil {
		t.Fatalf("aes.NewCipher(layerKey): %v", err)
	}
	var iv [aes.BlockSize]byte
	ivBlk.Encrypt(iv[:], src[:16])
	dst := make([]byte, LayerPayloadSize)
	cipher.NewCBCEncrypter(layerBlk, iv[:]).CryptBlocks(dst[16:], src[16:])
	ivBlk.Encrypt(dst[:16], iv[:])
	return dst
}

func TestTunnelFramingGoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "tunnel_framing_vectors.json"))
	if err != nil {
		t.Fatalf("read tunnel framing golden vectors: %v", err)
	}
	var golden tunnelFramingGoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal tunnel framing golden vectors: %v", err)
	}

	t.Run("LayerCipherDoubleIV1024B", func(t *testing.T) {
		v := golden.LayerCipher
		layerKey := decodeTunnelHex(t, "layer_key", v.LayerKey)
		ivKey := decodeTunnelHex(t, "iv_key", v.IVKey)
		plain := decodeTunnelHex(t, "plaintext_1024b", v.Plaintext1024B)
		wantCipher := decodeTunnelHex(t, "ciphertext_1024b", v.Ciphertext1024B)

		// Independent stdlib AES-ECB + AES-CBC double-IV cross-check.
		refCipher := referenceDoubleIVTransform(t, layerKey, ivKey, plain)
		if !bytes.Equal(refCipher, wantCipher) {
			t.Fatal("stdlib double-IV reference disagrees with golden ciphertext")
		}

		enc, err := NewLayerEncryptor(layerKey, ivKey)
		if err != nil {
			t.Fatalf("NewLayerEncryptor: %v", err)
		}
		t.Cleanup(enc.ReleaseSensitive)
		dec, err := NewLayerDecryptor(layerKey, ivKey)
		if err != nil {
			t.Fatalf("NewLayerDecryptor: %v", err)
		}
		t.Cleanup(dec.ReleaseSensitive)

		gotCipher := make([]byte, LayerPayloadSize)
		if err := enc.Transform(gotCipher, plain); err != nil {
			t.Fatalf("enc.Transform: %v", err)
		}
		if !bytes.Equal(gotCipher, wantCipher) {
			t.Fatal("LayerCipher encrypt mismatch against golden 1024B vector")
		}
		gotPlain := make([]byte, LayerPayloadSize)
		if err := dec.Transform(gotPlain, wantCipher); err != nil {
			t.Fatalf("dec.Transform: %v", err)
		}
		if !bytes.Equal(gotPlain, plain) {
			t.Fatal("LayerCipher decrypt did not restore 1024B plaintext")
		}

		// Two-hop onion transform check.
		hop2LayerKey := decodeTunnelHex(t, "hop2_layer_key", v.Hop2LayerKey)
		hop2IVKey := decodeTunnelHex(t, "hop2_iv_key", v.Hop2IVKey)
		wantTwoHop := decodeTunnelHex(t, "two_hop_ciphertext_1024b", v.TwoHopCipher)
		enc2, err := NewLayerEncryptor(hop2LayerKey, hop2IVKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(enc2.ReleaseSensitive)
		dec2, err := NewLayerDecryptor(hop2LayerKey, hop2IVKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(dec2.ReleaseSensitive)

		gotTwoHop := make([]byte, LayerPayloadSize)
		if err := enc2.Transform(gotTwoHop, gotCipher); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotTwoHop, wantTwoHop) {
			t.Fatal("two-hop LayerCipher ciphertext mismatch")
		}
		unwrapped1 := make([]byte, LayerPayloadSize)
		unwrapped0 := make([]byte, LayerPayloadSize)
		if err := dec2.Transform(unwrapped1, wantTwoHop); err != nil {
			t.Fatal(err)
		}
		if err := dec.Transform(unwrapped0, unwrapped1); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(unwrapped0, plain) {
			t.Fatal("two-hop decrypt did not restore original 1024B plaintext")
		}

		// 1-bit flip in ciphertext IV or body alters decrypted plaintext.
		for _, off := range []int{0, 16, LayerPayloadSize - 1} {
			badCipher := bytes.Clone(wantCipher)
			badCipher[off] ^= 0x01
			badPlain := make([]byte, LayerPayloadSize)
			if err := dec.Transform(badPlain, badCipher); err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(badPlain, plain) {
				t.Fatalf("tampered ciphertext at offset %d decrypted to identical plaintext", off)
			}
		}
	})

	t.Run("GatewayMultiBlockAndChecksum1028B", func(t *testing.T) {
		v := golden.MultiBlockFrame
		var routerHash, tunGateway foundation.Hash
		copy(routerHash[:], decodeTunnelHex(t, "router_hash", v.RouterHash))
		copy(tunGateway[:], decodeTunnelHex(t, "tunnel_gateway", v.TunnelGateway))
		blocks := []Block{
			{Delivery: DeliveryLocal, Last: true, Data: decodeTunnelHex(t, "local_data", v.LocalData)},
			{Delivery: DeliveryRouter, Gateway: routerHash, Last: true, Data: decodeTunnelHex(t, "router_data", v.RouterData)},
			{Delivery: DeliveryTunnel, Gateway: tunGateway, TunnelID: v.DeliveryTunID, Last: true, Data: decodeTunnelHex(t, "tunnel_data", v.TunnelData)},
		}

		buf := acquireTunnelBuffers(t, 1)[0]
		gw := NewGateway(bytes.NewReader(decodeTunnelHex(t, "padding_seed", v.PaddingSeed)))
		if err := gw.Encode(v.TunnelID, blocks, buf); err != nil {
			t.Fatalf("Gateway.Encode: %v", err)
		}
		gotWire, ok := buf.Payload()
		if !ok {
			t.Fatal("payload unavailable")
		}
		wantWire := decodeTunnelHex(t, "wire_1028b", v.Wire1028B)
		if !bytes.Equal(gotWire, wantWire) {
			t.Fatal("1028B Gateway multi-block wire mismatch")
		}
		if binary.BigEndian.Uint32(gotWire[:4]) != v.TunnelID {
			t.Fatalf("tunnelID = %d, want %d", binary.BigEndian.Uint32(gotWire[:4]), v.TunnelID)
		}
		if !bytes.Equal(gotWire[4:20], decodeTunnelHex(t, "expected_iv_16b", v.ExpectedIV)) {
			t.Fatalf("IV = %x, want %s", gotWire[4:20], v.ExpectedIV)
		}
		if !bytes.Equal(gotWire[20:24], decodeTunnelHex(t, "expected_checksum_4b", v.ExpectedSum)) {
			t.Fatalf("checksum = %x, want %s", gotWire[20:24], v.ExpectedSum)
		}

		// Verify encrypted 1028B wire (tunnelID || LayerCipher(1024B)).
		enc, err := NewLayerEncryptor(decodeTunnelHex(t, "layer_key", golden.LayerCipher.LayerKey), decodeTunnelHex(t, "iv_key", golden.LayerCipher.IVKey))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(enc.ReleaseSensitive)
		dec, err := NewLayerDecryptor(decodeTunnelHex(t, "layer_key", golden.LayerCipher.LayerKey), decodeTunnelHex(t, "iv_key", golden.LayerCipher.IVKey))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(dec.ReleaseSensitive)

		encWire := bytes.Clone(wantWire)
		if err := enc.Transform(encWire[4:], encWire[4:]); err != nil {
			t.Fatal(err)
		}
		wantEncWire := decodeTunnelHex(t, "encrypted_wire_1028b", v.Encrypted1028B)
		if !bytes.Equal(encWire, wantEncWire) {
			t.Fatal("encrypted 1028B TunnelData wire mismatch")
		}

		// Decrypt and parse at Endpoint.
		decWire := bytes.Clone(wantEncWire)
		if err := dec.Transform(decWire[4:], decWire[4:]); err != nil {
			t.Fatal(err)
		}
		ep := NewEndpoint(8, 4096)
		out := make([]Block, 4)
		n, err := ep.Parse(decWire, out, 1000)
		if err != nil || n != len(blocks) {
			t.Fatalf("Endpoint.Parse = %d, %v; want %d", n, err, len(blocks))
		}
		for i, want := range blocks {
			if out[i].Delivery != want.Delivery || out[i].Gateway != want.Gateway || out[i].TunnelID != want.TunnelID || !bytes.Equal(out[i].Data, want.Data) {
				t.Fatalf("block[%d] = %+v, want %+v", i, out[i], want)
			}
		}

		// 1-bit tamper in IV, checksum, or delivery block body must fail Endpoint SHA-256 verification.
		for _, off := range []int{4, 20, len(wantWire) - 1} {
			bad := bytes.Clone(wantWire)
			bad[off] ^= 0x01
			if _, err := ep.Parse(bad, out, 1000); !errors.Is(err, ErrGatewayPayload) {
				t.Fatalf("Endpoint.Parse(tampered offset %d) = %v, want ErrGatewayPayload", off, err)
			}
		}
	})

	t.Run("ThreeFragmentOutOfOrderReassembly", func(t *testing.T) {
		v := golden.ThreeFragVector
		var gwHash foundation.Hash
		copy(gwHash[:], decodeTunnelHex(t, "gateway_hash", v.GatewayHash))
		msg := deterministicPayload(v.MessageLen, 13, 7)
		sum := sha256.Sum256(msg)
		if hex.EncodeToString(sum[:]) != v.MessageSHA256 {
			t.Fatalf("3-frag message sha256 = %x, want %s", sum, v.MessageSHA256)
		}

		bufs := acquireTunnelBuffers(t, len(v.Fragments1028B))
		gw := NewGateway(bytes.NewReader(decodeTunnelHex(t, "padding_seed", v.PaddingSeed)))
		count, err := gw.Fragment(v.TunnelID, Block{
			Delivery:  DeliveryTunnel,
			Gateway:   gwHash,
			TunnelID:  v.DeliveryTunID,
			MessageID: v.MessageID,
			Data:      msg,
		}, bufs)
		if err != nil || count != len(v.Fragments1028B) {
			t.Fatalf("Gateway.Fragment = %d, %v; want %d", count, err, len(v.Fragments1028B))
		}

		frames := make([][]byte, count)
		for i := range count {
			p, ok := bufs[i].Payload()
			if !ok {
				t.Fatalf("fragment %d payload unavailable", i)
			}
			wantFrag := decodeTunnelHex(t, "fragment", v.Fragments1028B[i])
			if !bytes.Equal(p, wantFrag) {
				t.Fatalf("fragment %d 1028B wire mismatch", i)
			}
			frames[i] = wantFrag
		}

		// Reassemble out of order: frag 2 (last), frag 0 (initial), frag 1 (middle).
		ep := NewEndpoint(8, 8192)
		out := make([]Block, 2)
		for step, idx := range []int{2, 0, 1} {
			n, err := ep.Parse(frames[idx], out, uint64(1000+step))
			if err != nil {
				t.Fatalf("Endpoint.Parse(step %d frag %d): %v", step, idx, err)
			}
			if step < 2 && n != 0 {
				t.Fatalf("premature completion at step %d", step)
			}
			if step == 2 {
				if n != 1 || out[0].Delivery != DeliveryTunnel || out[0].TunnelID != v.DeliveryTunID || out[0].Gateway != gwHash || !bytes.Equal(out[0].Data, msg) {
					t.Fatalf("reassembled delivery mismatch: n=%d delivery=%d len=%d", n, out[0].Delivery, len(out[0].Data))
				}
			}
		}

		// 1-bit flip in fragment 1 checksum fails Endpoint verification.
		badFrag := bytes.Clone(frames[1])
		badFrag[22] ^= 0x01
		if _, err := ep.Parse(badFrag, out, 2000); !errors.Is(err, ErrGatewayPayload) {
			t.Fatalf("Endpoint.Parse(tampered frag 1) = %v, want ErrGatewayPayload", err)
		}
	})

	t.Run("Boundary64FragmentsMaxWireIndex", func(t *testing.T) {
		v := golden.Boundary64Frags
		var gwHash foundation.Hash
		copy(gwHash[:], decodeTunnelHex(t, "gateway_hash", v.GatewayHash))
		if v.FragmentCount != 64 {
			t.Fatalf("fragment count = %d, want 64", v.FragmentCount)
		}

		fullMsg := deterministicPayload(v.FragmentCount*v.ChunkLen, 29, 3)
		msgSum := sha256.Sum256(fullMsg)
		if hex.EncodeToString(msgSum[:]) != v.MessageSHA256 {
			t.Fatalf("64-frag message sha256 = %x, want %s", msgSum, v.MessageSHA256)
		}

		gw := NewGateway(repeatingByteReader{value: v.PaddingByte})
		bufs := acquireTunnelBuffers(t, v.FragmentCount)
		allHash := sha256.New()
		frames := make([][]byte, v.FragmentCount)
		for i := range v.FragmentCount {
			chunk := fullMsg[i*v.ChunkLen : (i+1)*v.ChunkLen]
			var blk Block
			if i == 0 {
				blk = Block{
					Delivery:  DeliveryTunnel,
					Gateway:   gwHash,
					TunnelID:  v.DeliveryTunID,
					MessageID: v.MessageID,
					Last:      false,
					Data:      chunk,
				}
			} else {
				blk = Block{
					FollowOn:  true,
					MessageID: v.MessageID,
					Fragment:  uint8(i),
					Last:      i == v.FragmentCount-1,
					Data:      chunk,
				}
			}
			if err := gw.Encode(v.TunnelID, []Block{blk}, bufs[i]); err != nil {
				t.Fatalf("Encode(frag %d): %v", i, err)
			}
			p, ok := bufs[i].Payload()
			if !ok {
				t.Fatalf("frag %d payload unavailable", i)
			}
			frames[i] = p
			allHash.Write(p)
		}

		if !bytes.Equal(frames[0], decodeTunnelHex(t, "frag0", v.Frag0Wire1028B)) {
			t.Fatal("64-frag fragment 0 wire mismatch")
		}
		if !bytes.Equal(frames[1], decodeTunnelHex(t, "frag1", v.Frag1Wire1028B)) {
			t.Fatal("64-frag fragment 1 wire mismatch")
		}
		if !bytes.Equal(frames[63], decodeTunnelHex(t, "frag63", v.Frag63Wire1028B)) {
			t.Fatal("64-frag fragment 63 (max 6-bit index + last flag 0xff) wire mismatch")
		}
		if gotAll := hex.EncodeToString(allHash.Sum(nil)); gotAll != v.All64SHA256 {
			t.Fatalf("all 64 frames sha256 = %s, want %s", gotAll, v.All64SHA256)
		}

		// Reassemble all 64 fragments through Endpoint.
		ep := NewEndpoint(4, foundation.I2NPI2PDMaxPayload)
		out := make([]Block, 2)
		for i, frame := range frames {
			n, err := ep.Parse(frame, out, uint64(3000+i))
			if err != nil {
				t.Fatalf("Endpoint.Parse(frag %d): %v", i, err)
			}
			if i < 63 && n != 0 {
				t.Fatalf("completed early at frag %d", i)
			}
			if i == 63 {
				if n != 1 || out[0].Delivery != DeliveryTunnel || out[0].TunnelID != v.DeliveryTunID || !bytes.Equal(out[0].Data, fullMsg) {
					t.Fatalf("64-frag reassembly mismatch: n=%d len=%d", n, len(out[0].Data))
				}
			}
		}

		// Fragment number 64 exceeds 6-bit follow-on maximum and must be rejected.
		if err := gw.Encode(v.TunnelID, []Block{{FollowOn: true, MessageID: v.MessageID, Fragment: 64, Last: true, Data: []byte{1}}}, acquireTunnelBuffers(t, 1)[0]); !errors.Is(err, ErrGatewayBlock) {
			t.Fatalf("Encode(frag 64) = %v, want ErrGatewayBlock", err)
		}
	})

	t.Run("MaxI2PDPayloadBoundary62690B", func(t *testing.T) {
		v := golden.MaxI2PDPayload
		if v.PayloadLen != foundation.I2NPI2PDMaxPayload {
			t.Fatalf("payload len = %d, want %d", v.PayloadLen, foundation.I2NPI2PDMaxPayload)
		}
		var gwHash foundation.Hash
		copy(gwHash[:], decodeTunnelHex(t, "gateway_hash", v.GatewayHash))
		msg := deterministicPayload(v.PayloadLen, 31, 17)
		msgSum := sha256.Sum256(msg)
		if hex.EncodeToString(msgSum[:]) != v.MessageSHA256 {
			t.Fatalf("max payload sha256 = %x, want %s", msgSum, v.MessageSHA256)
		}

		gw := NewGateway(repeatingByteReader{value: v.PaddingByte})
		bufs := acquireTunnelBuffers(t, v.FragmentCount)
		count, err := gw.Fragment(v.TunnelID, Block{
			Delivery:  DeliveryTunnel,
			Gateway:   gwHash,
			TunnelID:  v.DeliveryTunID,
			MessageID: v.MessageID,
			Data:      msg,
		}, bufs)
		if err != nil || count != v.FragmentCount {
			t.Fatalf("Gateway.Fragment(62690B) = %d, %v; want %d", count, err, v.FragmentCount)
		}

		allHash := sha256.New()
		ep := NewEndpoint(4, foundation.I2NPI2PDMaxPayload)
		out := make([]Block, 2)
		for i := range count {
			p, ok := bufs[i].Payload()
			if !ok {
				t.Fatalf("max payload frag %d unavailable", i)
			}
			allHash.Write(p)
			if i == 0 && !bytes.Equal(p, decodeTunnelHex(t, "frag0", v.Frag0Wire1028B)) {
				t.Fatal("62690B fragment 0 wire mismatch")
			}
			if i == count-1 && !bytes.Equal(p, decodeTunnelHex(t, "last", v.LastWire1028B)) {
				t.Fatal("62690B last fragment wire mismatch")
			}
			n, err := ep.Parse(p, out, uint64(4000+i))
			if err != nil {
				t.Fatalf("Endpoint.Parse(62690B frag %d): %v", i, err)
			}
			if i == count-1 {
				if n != 1 || !bytes.Equal(out[0].Data, msg) {
					t.Fatalf("62690B reassembly mismatch: n=%d len=%d", n, len(out[0].Data))
				}
			}
		}
		if gotAll := hex.EncodeToString(allHash.Sum(nil)); gotAll != v.AllFramesSHA256 {
			t.Fatalf("62690B all frames sha256 = %s, want %s", gotAll, v.AllFramesSHA256)
		}

		// Payload exceeding I2NPI2PDMaxPayload by 1 byte must be rejected.
		overMsg := make([]byte, foundation.I2NPI2PDMaxPayload+1)
		if _, err := gw.Fragment(v.TunnelID, Block{Delivery: DeliveryLocal, MessageID: v.MessageID + 1, Data: overMsg}, bufs); !errors.Is(err, ErrGatewayBlock) {
			t.Fatalf("Gateway.Fragment(62691B) = %v, want ErrGatewayBlock", err)
		}
	})
}
