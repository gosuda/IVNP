package datagram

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
)

type datagramGoldenFile struct {
	Spec       string             `json:"spec"`
	Datagram1  datagramV1Vector   `json:"datagram1_proto17"`
	Raw        datagramRawVector  `json:"raw_proto18"`
	Datagram2s []datagramV2Vector `json:"datagram2_proto19"`
	Datagram3s []datagramV3Vector `json:"datagram3_proto20"`
}

type datagramV1Vector struct {
	Spec       string `json:"spec"`
	Protocol   uint8  `json:"protocol"`
	SenderSeed string `json:"sender_ed25519_seed"`
	FromRaw    string `json:"from_identity"`
	Payload    string `json:"payload"`
	Signature  string `json:"signature"`
	Wire       string `json:"wire"`
}

type datagramRawVector struct {
	Spec     string `json:"spec"`
	Protocol uint8  `json:"protocol"`
	Payload  string `json:"payload"`
	Wire     string `json:"wire"`
}

type datagramV2Vector struct {
	Name            string `json:"name"`
	Spec            string `json:"spec"`
	Protocol        uint8  `json:"protocol"`
	SenderSeed      string `json:"sender_ed25519_seed"`
	TransientSeed   string `json:"transient_ed25519_seed"`
	FromRaw         string `json:"from_identity"`
	TargetHash      string `json:"target_hash"`
	WrongTargetHash string `json:"wrong_target_hash"`
	Flags           uint16 `json:"flags"`
	OptionsWire     string `json:"options_wire"`
	HasOffline      bool   `json:"has_offline"`
	OfflineExpires  uint32 `json:"offline_expires"`
	ValidAtUnix     uint32 `json:"valid_at_unix"`
	OfflineSigned   string `json:"offline_signed"`
	OfflineAuthSig  string `json:"offline_auth_signature"`
	Payload         string `json:"payload"`
	TargetPreimage  string `json:"target_binding_preimage"`
	Signature       string `json:"signature"`
	Wire            string `json:"wire"`
}

type datagramV3Vector struct {
	Name        string `json:"name"`
	Spec        string `json:"spec"`
	Protocol    uint8  `json:"protocol"`
	FromHash    string `json:"from_hash"`
	Flags       uint16 `json:"flags"`
	OptionsWire string `json:"options_wire"`
	Payload     string `json:"payload"`
	Wire        string `json:"wire"`
}

func decodeDGHex(t testing.TB, field, encoded string) []byte {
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

func mustDGHash(t testing.TB, field, encoded string) foundation.Hash {
	t.Helper()
	raw := decodeDGHex(t, field, encoded)
	if len(raw) != foundation.HashLength {
		t.Fatalf("%s hash len = %d, want 32", field, len(raw))
	}
	var out foundation.Hash
	copy(out[:], raw)
	return out
}

func TestDatagramGoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "datagram_vectors.json"))
	if err != nil {
		t.Fatalf("read datagram golden vectors: %v", err)
	}
	var golden datagramGoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal datagram golden vectors: %v", err)
	}

	t.Run("Datagram1Protocol17", func(t *testing.T) {
		v := golden.Datagram1
		if v.Protocol != ProtocolDatagram1 {
			t.Fatalf("protocol = %d, want %d", v.Protocol, ProtocolDatagram1)
		}
		priv := ed25519.NewKeyFromSeed(decodeDGHex(t, "sender_ed25519_seed", v.SenderSeed))
		fromID, used, err := foundation.ParseIdentity(decodeDGHex(t, "from_identity", v.FromRaw))
		if err != nil || used != len(decodeDGHex(t, "from_identity", v.FromRaw)) {
			t.Fatalf("ParseIdentity: %d, %v", used, err)
		}
		payload := decodeDGHex(t, "payload", v.Payload)
		wantWire := decodeDGHex(t, "wire", v.Wire)

		buf := make([]byte, len(wantWire))
		n, err := MarshalV1To(buf, fromID, payload, func(msg []byte) ([]byte, error) {
			return ed25519.Sign(priv, msg), nil
		})
		if err != nil || n != len(wantWire) {
			t.Fatalf("MarshalV1To = %d, %v", n, err)
		}
		if !bytes.Equal(buf, wantWire) {
			t.Fatal("Datagram1 wire mismatch")
		}

		pkt, err := ParsePacket(ProtocolDatagram1, wantWire)
		if err != nil {
			t.Fatalf("ParsePacket(V1): %v", err)
		}
		if !bytes.Equal(pkt.V1.Payload, payload) || !bytes.Equal(pkt.V1.Signature, decodeDGHex(t, "signature", v.Signature)) {
			t.Fatal("Datagram1 parsed fields mismatch")
		}
		if ok, err := pkt.V1.Verify(); err != nil || !ok {
			t.Fatalf("V1.Verify() = %t, %v; want true, nil", ok, err)
		}

		// 1-bit flip in signature and payload must fail Verify().
		for _, off := range []int{fromID.EncodedLen(), len(wantWire) - 1} {
			bad := bytes.Clone(wantWire)
			bad[off] ^= 0x01
			parsed, err := ParseV1(bad)
			if err != nil {
				t.Fatalf("ParseV1(tampered %d): %v", off, err)
			}
			if ok, _ := parsed.Verify(); ok {
				t.Fatalf("V1.Verify() accepted 1-bit flip at offset %d", off)
			}
		}
	})

	t.Run("RawProtocol18", func(t *testing.T) {
		v := golden.Raw
		if v.Protocol != ProtocolRaw {
			t.Fatalf("protocol = %d, want %d", v.Protocol, ProtocolRaw)
		}
		payload := decodeDGHex(t, "payload", v.Payload)
		wantWire := decodeDGHex(t, "wire", v.Wire)

		buf := make([]byte, len(wantWire))
		n, err := MarshalRawTo(buf, payload)
		if err != nil || n != len(wantWire) || !bytes.Equal(buf, wantWire) {
			t.Fatalf("MarshalRawTo = %d, %v", n, err)
		}
		pkt, err := ParsePacket(ProtocolRaw, wantWire)
		if err != nil || !bytes.Equal(pkt.Raw, payload) {
			t.Fatalf("ParsePacket(Raw) = %x, %v", pkt.Raw, err)
		}
		if _, err := ParsePacket(ProtocolRaw, make([]byte, MaxWireSize+1)); !errors.Is(err, ErrDatagram) {
			t.Fatalf("ParsePacket(oversize raw) = %v, want ErrDatagram", err)
		}
	})

	t.Run("Datagram2Protocol19TargetBoundAndOffline", func(t *testing.T) {
		if len(golden.Datagram2s) != 2 {
			t.Fatalf("Datagram2 vector count = %d, want 2", len(golden.Datagram2s))
		}
		for _, v := range golden.Datagram2s {
			t.Run(v.Name, func(t *testing.T) {
				if v.Protocol != ProtocolDatagram2 {
					t.Fatalf("protocol = %d, want %d", v.Protocol, ProtocolDatagram2)
				}
				fromRaw := decodeDGHex(t, "from_identity", v.FromRaw)
				fromID, _, err := foundation.ParseIdentity(fromRaw)
				if err != nil {
					t.Fatalf("ParseIdentity: %v", err)
				}
				target := mustDGHash(t, "target_hash", v.TargetHash)
				wrongTarget := mustDGHash(t, "wrong_target_hash", v.WrongTargetHash)
				payload := decodeDGHex(t, "payload", v.Payload)
				wantPreimage := decodeDGHex(t, "target_binding_preimage", v.TargetPreimage)
				wantSig := decodeDGHex(t, "signature", v.Signature)
				wantWire := decodeDGHex(t, "wire", v.Wire)

				var opts foundation.Mapping
				if v.OptionsWire != "" {
					opts, _, err = foundation.ParseCanonicalMapping(decodeDGHex(t, "options_wire", v.OptionsWire))
					if err != nil {
						t.Fatalf("ParseCanonicalMapping: %v", err)
					}
				}

				signerPriv := ed25519.NewKeyFromSeed(decodeDGHex(t, "sender_ed25519_seed", v.SenderSeed))
				var offline OfflineSignature
				if v.HasOffline {
					transPriv := ed25519.NewKeyFromSeed(decodeDGHex(t, "transient_ed25519_seed", v.TransientSeed))
					offline = OfflineSignature{
						Expires:   v.OfflineExpires,
						Type:      foundation.SigningEdDSASHA512Ed25519,
						PublicKey: transPriv.Public().(ed25519.PublicKey),
						Signature: decodeDGHex(t, "offline_auth_signature", v.OfflineAuthSig),
					}
					signerPriv = transPriv
				}

				var capturedPreimage []byte
				buf := make([]byte, len(wantWire))
				n, err := MarshalV2To(buf, target, fromID, v.Flags, opts, offline, payload, func(msg []byte) ([]byte, error) {
					capturedPreimage = bytes.Clone(msg)
					return ed25519.Sign(signerPriv, msg), nil
				})
				if err != nil || n != len(wantWire) {
					t.Fatalf("MarshalV2To = %d, %v", n, err)
				}
				if !bytes.Equal(capturedPreimage, wantPreimage) {
					t.Fatalf("target-binding preimage mismatch:\n got: %x\nwant: %x", capturedPreimage, wantPreimage)
				}
				if !bytes.HasPrefix(capturedPreimage, target[:]) {
					t.Fatal("Datagram2 signing preimage must begin with 32-byte target destination hash")
				}
				if !bytes.Equal(buf, wantWire) {
					t.Fatal("Datagram2 wire mismatch")
				}

				pkt, err := ParsePacket(ProtocolDatagram2, wantWire)
				if err != nil {
					t.Fatalf("ParsePacket(V2): %v", err)
				}
				if !bytes.Equal(pkt.V2.Payload, payload) || !bytes.Equal(pkt.V2.Signature, wantSig) || pkt.V2.Offline.Present() != v.HasOffline {
					t.Fatal("Datagram2 parsed fields mismatch")
				}
				if v.HasOffline && !bytes.Equal(pkt.V2.offlineSigned, decodeDGHex(t, "offline_signed", v.OfflineSigned)) {
					t.Fatal("Datagram2 offline_signed preimage mismatch")
				}
				if ok, err := pkt.V2.VerifyTargetAt(target, v.ValidAtUnix); err != nil || !ok {
					t.Fatalf("VerifyTargetAt(target) = %t, %v; want true, nil", ok, err)
				}

				// Cross-target replay rejection: verifying against a different target hash MUST fail.
				if ok, err := pkt.V2.VerifyTargetAt(wrongTarget, v.ValidAtUnix); err != nil || ok {
					t.Fatalf("VerifyTargetAt(wrongTarget) = %t, %v; want false, nil", ok, err)
				}

				// Expired offline signature rejection.
				if v.HasOffline {
					if ok, err := pkt.V2.VerifyTargetAt(target, v.OfflineExpires+1); ok || !errors.Is(err, ErrDatagram) {
						t.Fatalf("VerifyTargetAt(expired offline) = %t, %v; want false, ErrDatagram", ok, err)
					}
				}

				// 1-bit flip in flags/options/offline/payload/signature must fail verification.
				for _, off := range []int{len(fromRaw) + 2, len(wantWire) - ed25519.SignatureSize - 1, len(wantWire) - 1} {
					bad := bytes.Clone(wantWire)
					bad[off] ^= 0x01
					parsed, err := ParseV2(bad)
					if err != nil {
						continue
					}
					if ok, _ := parsed.VerifyTargetAt(target, v.ValidAtUnix); ok {
						t.Fatalf("VerifyTargetAt accepted 1-bit flip at offset %d", off)
					}
				}
			})
		}
	})

	t.Run("Datagram3Protocol20", func(t *testing.T) {
		if len(golden.Datagram3s) != 2 {
			t.Fatalf("Datagram3 vector count = %d, want 2", len(golden.Datagram3s))
		}
		for _, v := range golden.Datagram3s {
			t.Run(v.Name, func(t *testing.T) {
				if v.Protocol != ProtocolDatagram3 {
					t.Fatalf("protocol = %d, want %d", v.Protocol, ProtocolDatagram3)
				}
				fromHash := mustDGHash(t, "from_hash", v.FromHash)
				payload := decodeDGHex(t, "payload", v.Payload)
				wantWire := decodeDGHex(t, "wire", v.Wire)

				var opts foundation.Mapping
				var err error
				if v.OptionsWire != "" {
					opts, _, err = foundation.ParseCanonicalMapping(decodeDGHex(t, "options_wire", v.OptionsWire))
					if err != nil {
						t.Fatalf("ParseCanonicalMapping: %v", err)
					}
				}

				buf := make([]byte, len(wantWire))
				n, err := MarshalV3To(buf, fromHash, v.Flags, opts, payload)
				if err != nil || n != len(wantWire) || !bytes.Equal(buf, wantWire) {
					t.Fatalf("MarshalV3To = %d, %v", n, err)
				}
				pkt, err := ParsePacket(ProtocolDatagram3, wantWire)
				if err != nil {
					t.Fatalf("ParsePacket(V3): %v", err)
				}
				if pkt.V3.From != fromHash || binary.BigEndian.Uint16(pkt.V3.Flags[:]) != v.Flags || !bytes.Equal(pkt.V3.Payload, payload) {
					t.Fatalf("Datagram3 parsed mismatch: %+v", pkt.V3)
				}

				// Mutated version nibble or reserved flag bit in V3 must fail ParseV3.
				badVer := bytes.Clone(wantWire)
				badVer[33] ^= 0x01 // version 3 -> 2
				if _, err := ParseV3(badVer); !errors.Is(err, ErrDatagram) {
					t.Fatalf("ParseV3(wrong version) = %v, want ErrDatagram", err)
				}
				badFlag := bytes.Clone(wantWire)
				badFlag[33] |= 0x20 // offline flag is disallowed in V3
				if _, err := ParseV3(badFlag); !errors.Is(err, ErrDatagram) {
					t.Fatalf("ParseV3(disallowed flag) = %v, want ErrDatagram", err)
				}
			})
		}
	})
}
