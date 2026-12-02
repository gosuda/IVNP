package streaming

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/wire"
)

const (
	streamingFlagSignatureIncluded uint16 = 0x0008
	streamingFlagFromIncluded      uint16 = 0x0020
	streamingFlagDelayRequested    uint16 = 0x0040
	streamingFlagMaxPacketSize     uint16 = 0x0080
	streamingFlagOfflineSignature  uint16 = 0x0800
)

type streamingGoldenFile struct {
	Spec       string                    `json:"spec"`
	Packets    []streamingPacketVector   `json:"packets"`
	OfflineSYN streamingOfflineSYNVector `json:"offline_signed_syn"`
}

type streamingPacketVector struct {
	Name            string `json:"name"`
	Spec            string `json:"spec"`
	SendStreamID    uint32 `json:"send_stream_id"`
	ReceiveStreamID uint32 `json:"receive_stream_id"`
	Sequence        uint32 `json:"sequence"`
	AckThrough      uint32 `json:"ack_through"`
	NACKCount       uint8  `json:"nack_count"`
	NACKs           string `json:"nacks"`
	ResendDelay     uint8  `json:"resend_delay"`
	Flags           uint16 `json:"flags"`
	Options         string `json:"options"`
	Payload         string `json:"payload"`
	SignerPublic    string `json:"signer_ed25519_public"`
	Signed          bool   `json:"signed"`
	Wire            string `json:"wire"`
}

type streamingOfflineSYNVector struct {
	Spec                 string `json:"spec"`
	DestSeed             string `json:"dest_ed25519_seed"`
	TransientSeed        string `json:"transient_ed25519_seed"`
	TargetHash           string `json:"target_hash"`
	ReceiveStreamID      uint32 `json:"receive_stream_id"`
	MaxPacketSize        uint16 `json:"max_packet_size"`
	OfflineExpires       uint32 `json:"offline_expires"`
	Flags                uint16 `json:"flags"`
	Payload              string `json:"payload"`
	OfflineSignedBytes   string `json:"offline_signed_bytes"`
	OfflineAuthSignature string `json:"offline_auth_signature"`
	PacketSignature      string `json:"packet_signature"`
	Wire                 string `json:"wire"`
}

func decodeStreamHex(t testing.TB, field, encoded string) []byte {
	t.Helper()
	if encoded == "" {
		return nil
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex %s: %v", field, err)
	}
	return raw
}

func verifyStreamingPacketSignature(wireBytes []byte, pkt Packet, pub ed25519.PublicKey) bool {
	if pkt.Flags&streamingFlagSignatureIncluded == 0 || len(pkt.Options) < ed25519.SignatureSize {
		return false
	}
	sigOffset := 17 + len(pkt.NACKs) + 5 + len(pkt.Options) - ed25519.SignatureSize
	if sigOffset < 0 || sigOffset+ed25519.SignatureSize > len(wireBytes) {
		return false
	}
	sig := wireBytes[sigOffset : sigOffset+ed25519.SignatureSize]
	preimage := bytes.Clone(wireBytes)
	clear(preimage[sigOffset : sigOffset+ed25519.SignatureSize])
	return ed25519.Verify(pub, preimage, sig)
}

func TestStreamingGoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "streaming_vectors.json"))
	if err != nil {
		t.Fatalf("read streaming golden vectors: %v", err)
	}
	var golden streamingGoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal streaming golden vectors: %v", err)
	}

	t.Run("CorePacketsSYN_ACK_NACK_Reset_Close", func(t *testing.T) {
		if len(golden.Packets) != 5 {
			t.Fatalf("packet count = %d, want 5 (SYN, ACK, NACK, Reset, Close)", len(golden.Packets))
		}
		for _, v := range golden.Packets {
			t.Run(v.Name, func(t *testing.T) {
				pkt := Packet{
					SendStreamID:    v.SendStreamID,
					ReceiveStreamID: v.ReceiveStreamID,
					Sequence:        v.Sequence,
					AckThrough:      v.AckThrough,
					NACKCount:       v.NACKCount,
					ResendDelay:     v.ResendDelay,
					Flags:           v.Flags,
					NACKs:           decodeStreamHex(t, "nacks", v.NACKs),
					Options:         decodeStreamHex(t, "options", v.Options),
					Payload:         decodeStreamHex(t, "payload", v.Payload),
				}
				wantWire := decodeStreamHex(t, "wire", v.Wire)
				if pkt.EncodedLen() != len(wantWire) {
					t.Fatalf("EncodedLen() = %d, want %d", pkt.EncodedLen(), len(wantWire))
				}
				buf := make([]byte, len(wantWire))
				n, err := pkt.MarshalTo(buf)
				if err != nil || n != len(wantWire) {
					t.Fatalf("MarshalTo() = %d, %v", n, err)
				}
				if !bytes.Equal(buf, wantWire) {
					t.Fatalf("wire mismatch:\n got: %x\nwant: %x", buf, wantWire)
				}

				parsed, err := Parse(wantWire)
				if err != nil {
					t.Fatalf("Parse: %v", err)
				}
				if parsed.SendStreamID != pkt.SendStreamID || parsed.ReceiveStreamID != pkt.ReceiveStreamID {
					t.Fatalf("stream IDs = (%d, %d), want (%d, %d)", parsed.SendStreamID, parsed.ReceiveStreamID, pkt.SendStreamID, pkt.ReceiveStreamID)
				}
				if parsed.Sequence != pkt.Sequence || parsed.AckThrough != pkt.AckThrough {
					t.Fatalf("seq/ack = (%d, %d), want (%d, %d)", parsed.Sequence, parsed.AckThrough, pkt.Sequence, pkt.AckThrough)
				}
				if parsed.NACKCount != pkt.NACKCount || parsed.ResendDelay != pkt.ResendDelay || parsed.Flags != pkt.Flags {
					t.Fatalf("header flags/counts = nacks:%d delay:%d flags:0x%04x", parsed.NACKCount, parsed.ResendDelay, parsed.Flags)
				}
				if !bytes.Equal(parsed.NACKs, pkt.NACKs) || !bytes.Equal(parsed.Options, pkt.Options) || !bytes.Equal(parsed.Payload, pkt.Payload) {
					t.Fatalf("variable sections mismatch: nacks=%x opts=%x payload=%x", parsed.NACKs, parsed.Options, parsed.Payload)
				}

				if v.Signed {
					pub := ed25519.PublicKey(decodeStreamHex(t, "signer_ed25519_public", v.SignerPublic))
					if !verifyStreamingPacketSignature(wantWire, parsed, pub) {
						t.Fatalf("%s Ed25519 signature verification failed", v.Name)
					}
					// 1-bit flip in header and signature must fail signature check.
					for _, off := range []int{0, 8, len(wantWire) - 1} {
						tampered := bytes.Clone(wantWire)
						tampered[off] ^= 0x01
						tp, err := Parse(tampered)
						if err == nil && verifyStreamingPacketSignature(tampered, tp, pub) {
							t.Fatalf("%s verified after 1-bit flip at offset %d", v.Name, off)
						}
					}
				}
			})
		}

		// Verify State machine reactions to golden SYN, NACK, Close, and Reset packets.
		parseByName := func(name string) Packet {
			for _, v := range golden.Packets {
				if v.Name == name {
					p, err := Parse(decodeStreamHex(t, name, v.Wire))
					if err != nil {
						t.Fatalf("Parse(%s): %v", name, err)
					}
					return p
				}
			}
			t.Fatalf("missing packet %q", name)
			return Packet{}
		}

		st := NewState(0x11223344, 0x55667788)
		synAct := st.OnPacket(parseByName("syn_with_from_and_signature"))
		if st.Status != Open || !synAct.SendACK {
			t.Fatalf("SYN transition = status:%d act:%+v", st.Status, synAct)
		}
		// Seed inflight 8..12, then feed NACK packet (AckThrough=12, NACKs=[9, 11]).
		st.inflightCount = 0
		for seq := uint32(8); seq <= 12; seq++ {
			st.inflight[st.inflightCount] = seq
			st.inflightCount++
		}
		st.OnPacket(parseByName("nack_with_delay_option"))
		if st.inflightCount != 2 || st.inflight[0] != 9 || st.inflight[1] != 11 {
			t.Fatalf("inflight after NACK = %v (count %d), want [9 11]", st.inflight[:st.inflightCount], st.inflightCount)
		}
		closeAct := st.OnPacket(parseByName("close_signed"))
		if st.Status != Closing || !closeAct.SendClose {
			t.Fatalf("Close transition = status:%d act:%+v", st.Status, closeAct)
		}
		st.OnPacket(parseByName("reset_signed"))
		if st.Status != Reset {
			t.Fatalf("Reset transition = status:%d, want Reset", st.Status)
		}
	})

	t.Run("SYNWithOfflineSignatureBinding", func(t *testing.T) {
		v := golden.OfflineSYN
		wantWire := decodeStreamHex(t, "wire", v.Wire)
		parsed, err := Parse(wantWire)
		if err != nil {
			t.Fatalf("Parse(offline SYN): %v", err)
		}
		if parsed.Flags != v.Flags || parsed.Flags&streamingFlagOfflineSignature == 0 || parsed.Flags&FlagSynchronize == 0 {
			t.Fatalf("offline SYN flags = 0x%04x, want 0x%04x", parsed.Flags, v.Flags)
		}
		if parsed.NACKCount != 8 || !bytes.Equal(parsed.NACKs, decodeStreamHex(t, "target_hash", v.TargetHash)) {
			t.Fatalf("offline SYN NACK target hash mismatch: count=%d", parsed.NACKCount)
		}
		if !bytes.Equal(parsed.Payload, decodeStreamHex(t, "payload", v.Payload)) {
			t.Fatalf("offline SYN payload mismatch")
		}

		// Parse Options in strict I2P Streaming order: From || MaxPacketSize || OfflineSignature || Signature.
		off := 0
		fromID, used, err := foundation.ParseIdentity(parsed.Options[off:])
		if err != nil {
			t.Fatalf("ParseIdentity(From): %v", err)
		}
		off += used
		maxPkt := binary.BigEndian.Uint16(parsed.Options[off : off+2])
		if maxPkt != v.MaxPacketSize {
			t.Fatalf("MaxPacketSize = %d, want %d", maxPkt, v.MaxPacketSize)
		}
		off += 2

		offlineStart := off
		expires := binary.BigEndian.Uint32(parsed.Options[off : off+4])
		transType := foundation.SigningKeyType(binary.BigEndian.Uint16(parsed.Options[off+4 : off+6]))
		if expires != v.OfflineExpires || transType != foundation.SigningEdDSASHA512Ed25519 {
			t.Fatalf("offline header expires=%d type=%d", expires, transType)
		}
		off += 6
		transPub := parsed.Options[off : off+ed25519.PublicKeySize]
		off += ed25519.PublicKeySize
		offlineSigned := parsed.Options[offlineStart:off]
		if !bytes.Equal(offlineSigned, decodeStreamHex(t, "offline_signed_bytes", v.OfflineSignedBytes)) {
			t.Fatal("offline signed preimage mismatch")
		}
		offlineAuthSig := parsed.Options[off : off+ed25519.SignatureSize]
		if !bytes.Equal(offlineAuthSig, decodeStreamHex(t, "offline_auth_signature", v.OfflineAuthSignature)) {
			t.Fatal("offline authorization signature mismatch")
		}
		off += ed25519.SignatureSize
		pktSig := parsed.Options[off : off+ed25519.SignatureSize]
		if !bytes.Equal(pktSig, decodeStreamHex(t, "packet_signature", v.PacketSignature)) {
			t.Fatal("offline SYN packet signature mismatch")
		}
		if off+ed25519.SignatureSize != len(parsed.Options) {
			t.Fatalf("trailing option bytes: %d != %d", off+ed25519.SignatureSize, len(parsed.Options))
		}

		// Verify destination authorization of transient key AND transient signature over packet.
		if ok, err := fromID.Verify(offlineSigned, offlineAuthSig); err != nil || !ok {
			t.Fatalf("destination offline authorization Verify = %t, %v", ok, err)
		}
		if !verifyStreamingPacketSignature(wantWire, parsed, ed25519.PublicKey(transPub)) {
			t.Fatal("transient Ed25519 packet signature verification failed")
		}

		// Marshal back must reproduce exact golden wire.
		remarshaled := make([]byte, parsed.EncodedLen())
		if n, err := parsed.MarshalTo(remarshaled); err != nil || n != len(wantWire) || !bytes.Equal(remarshaled, wantWire) {
			t.Fatalf("offline SYN MarshalTo roundtrip failed: n=%d err=%v", n, err)
		}

		// Negative tamper checks on offline authorization cert and transient packet signature.
		badOffline := bytes.Clone(offlineSigned)
		badOffline[0] ^= 0x01 // flip expiry byte
		if ok, _ := fromID.Verify(badOffline, offlineAuthSig); ok {
			t.Fatal("offline authorization verified with flipped expiry byte")
		}
		badTarget := bytes.Clone(wantWire)
		badTarget[17] ^= 0x01 // flip NACK target hash binding
		tp, err := Parse(badTarget)
		if err != nil {
			t.Fatal(err)
		}
		if verifyStreamingPacketSignature(badTarget, tp, ed25519.PublicKey(transPub)) {
			t.Fatal("offline SYN verified after 1-bit flip in target hash NACK binding")
		}
	})

	t.Run("MalformedHeaderRejection", func(t *testing.T) {
		if _, err := Parse(make([]byte, HeaderLen-1)); !errors.Is(err, wire.ErrShortBuffer) {
			t.Fatalf("Parse(21B) = %v, want wire.ErrShortBuffer", err)
		}
		badNACK := make([]byte, HeaderLen)
		badNACK[16] = 2 // claims 8 bytes of NACKs in a 22-byte buffer
		if _, err := Parse(badNACK); !errors.Is(err, ErrPacket) {
			t.Fatalf("Parse(nack overflow) = %v, want ErrPacket", err)
		}
		badOpt := make([]byte, HeaderLen)
		binary.BigEndian.PutUint16(badOpt[20:22], 1) // claims 1 option byte with 0 remaining
		if _, err := Parse(badOpt); !errors.Is(err, ErrPacket) {
			t.Fatalf("Parse(option overflow) = %v, want ErrPacket", err)
		}
		if _, err := Parse(make([]byte, MaxPacketSize+1)); !errors.Is(err, ErrPacket) {
			t.Fatalf("Parse(MaxPacketSize+1) = %v, want ErrPacket", err)
		}
	})
}
