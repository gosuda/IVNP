package datagram

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestV2AndV3(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := make([]byte, foundation.IdentityBaseLength+7)
	copy(identity[352:384], public)
	identity[384] = byte(foundation.CertificateKey)
	identity[385], identity[386] = 0, 4
	identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	payload := []byte("v2")
	ident, _, err := foundation.ParseIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	hash := ident.Hash()
	wire := make([]byte, ident.EncodedLen()+2+len(payload)+ed25519.SignatureSize)
	n, err := MarshalV2To(wire, hash, ident, 2, foundation.Mapping{}, OfflineSignature{}, payload, func(input []byte) ([]byte, error) {
		return ed25519.Sign(private, input), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wire = wire[:n]
	v2, err := ParseV2(wire)
	if err != nil {
		t.Fatal(err)
	}
	if valid, err := v2.VerifyTargetAt(hash, 0); err != nil || !valid {
		t.Fatalf("V2 verify=%t err=%v", valid, err)
	}
	v3wire := make([]byte, len(hash)+2+len("v3"))
	if _, err := MarshalV3To(v3wire, hash, 3, foundation.Mapping{}, []byte("v3")); err != nil {
		t.Fatal(err)
	}
	v3, err := ParseV3(v3wire)
	if err != nil || string(v3.Payload) != "v3" {
		t.Fatalf("V3=%#v err=%v", v3, err)
	}
}

func TestMarshalV2OfflineCacheRejectsTamperingAndAllowsTrustedAndSignTo(t *testing.T) {
	ident, target, offline, onlinePrivate := makeOfflineV2Fixture(t)
	payload := []byte("offline-cached-payload")
	wire := make([]byte, MaxSize)
	sign := func(input []byte) ([]byte, error) {
		return ed25519.Sign(onlinePrivate, input), nil
	}
	signTo := func(dst, input []byte) (int, error) {
		sig := ed25519.Sign(onlinePrivate, input)
		return copy(dst, sig), nil
	}

	// First MarshalV2To populates cache; second hits cache and emits identical bytes.
	n1, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, sign)
	if err != nil {
		t.Fatalf("first MarshalV2To: %v", err)
	}
	first := append([]byte(nil), wire[:n1]...)
	n2, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, sign)
	if err != nil || !bytes.Equal(wire[:n2], first) {
		t.Fatalf("cached MarshalV2To mismatch: n=%d err=%v", n2, err)
	}

	// Tampering with offline signature, expiry, or transient key must still be rejected.
	badSig := offline
	badSig.Signature = append([]byte(nil), offline.Signature...)
	badSig.Signature[0] ^= 0xff
	if _, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, badSig, payload, sign); !errors.Is(err, ErrDatagram) {
		t.Fatalf("tampered offline sig error = %v, want ErrDatagram", err)
	}

	badExp := offline
	badExp.Expires++
	if _, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, badExp, payload, sign); !errors.Is(err, ErrDatagram) {
		t.Fatalf("tampered offline expires error = %v, want ErrDatagram", err)
	}

	badKey := offline
	badKey.PublicKey = append([]byte(nil), offline.PublicKey...)
	badKey.PublicKey[0] ^= 0x01
	if _, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, badKey, payload, sign); !errors.Is(err, ErrDatagram) {
		t.Fatalf("tampered offline key error = %v, want ErrDatagram", err)
	}

	// MarshalV2SignTo, MarshalV2TrustedTo, and MarshalV2TrustedSignTo all produce verifiable output.
	for name, fn := range map[string]func() (int, error){
		"SignTo": func() (int, error) {
			return MarshalV2SignTo(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, signTo)
		},
		"TrustedTo": func() (int, error) {
			return MarshalV2TrustedTo(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, sign)
		},
		"TrustedSignTo": func() (int, error) {
			return MarshalV2TrustedSignTo(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, signTo)
		},
	} {
		t.Run(name, func(t *testing.T) {
			n, err := fn()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !bytes.Equal(wire[:n], first) {
				t.Fatalf("%s wire mismatch", name)
			}
			var parsed V2
			if err := ParseV2Into(&parsed, wire[:n]); err != nil {
				t.Fatalf("ParseV2Into: %v", err)
			}
			if valid, err := parsed.VerifyTargetAt(target, offline.Expires); err != nil || !valid {
				t.Fatalf("VerifyTargetAt = (%t, %v)", valid, err)
			}
		})
	}

	// SignerTo returning wrong length must fail with ErrDatagram.
	shortSigner := func(dst, _ []byte) (int, error) { return len(dst) - 1, nil }
	if _, err := MarshalV2TrustedSignTo(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, shortSigner); !errors.Is(err, ErrDatagram) {
		t.Fatalf("short SignerTo error = %v, want ErrDatagram", err)
	}
}

func TestMarshalV1SignToAndParsePacketIntoReuse(t *testing.T) {
	ident, target, offline, onlinePrivate := makeOfflineV2Fixture(t)
	v1Ident, v1Priv := testEd25519Identity(t)
	payload := []byte("reuse-payload")

	v1Wire := make([]byte, MaxSize)
	v1Len, err := MarshalV1SignTo(v1Wire, v1Ident, payload, func(dst, msg []byte) (int, error) {
		return copy(dst, ed25519.Sign(v1Priv, msg)), nil
	})
	if err != nil {
		t.Fatalf("MarshalV1SignTo: %v", err)
	}
	v1Wire = v1Wire[:v1Len]

	v2OfflineWire := make([]byte, MaxSize)
	v2OfflineLen, err := MarshalV2TrustedTo(v2OfflineWire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, func(input []byte) ([]byte, error) {
		return ed25519.Sign(onlinePrivate, input), nil
	})
	if err != nil {
		t.Fatalf("MarshalV2TrustedTo offline: %v", err)
	}
	v2OfflineWire = v2OfflineWire[:v2OfflineLen]

	v2PlainWire := make([]byte, MaxSize)
	v2PlainLen, err := MarshalV2To(v2PlainWire, target, v1Ident, 2, foundation.Mapping{}, OfflineSignature{}, payload, func(input []byte) ([]byte, error) {
		return ed25519.Sign(v1Priv, input), nil
	})
	if err != nil {
		t.Fatalf("MarshalV2To plain: %v", err)
	}
	v2PlainWire = v2PlainWire[:v2PlainLen]

	v3Wire := make([]byte, len(target)+2+len(payload))
	if _, err := MarshalV3To(v3Wire, target, 3, foundation.Mapping{}, payload); err != nil {
		t.Fatalf("MarshalV3To: %v", err)
	}

	var pkt Packet
	if err := ParsePacketInto(&pkt, ProtocolDatagram2, v2OfflineWire); err != nil {
		t.Fatalf("ParsePacketInto V2 offline: %v", err)
	}
	if !pkt.V2.Offline.Present() {
		t.Fatal("expected offline signature on V2 offline packet")
	}

	// Reusing the same Packet for plain V2 must clear stale Offline metadata.
	if err := ParsePacketInto(&pkt, ProtocolDatagram2, v2PlainWire); err != nil {
		t.Fatalf("ParsePacketInto V2 plain: %v", err)
	}
	if pkt.V2.Offline.Present() || pkt.V2.offlineSigned != nil {
		t.Fatal("stale V2 offline signature survived ParsePacketInto reuse")
	}

	// Switching protocol to V1 must clear stale V2 fields.
	if err := ParsePacketInto(&pkt, ProtocolDatagram1, v1Wire); err != nil {
		t.Fatalf("ParsePacketInto V1: %v", err)
	}
	if pkt.V2.Payload != nil || pkt.V2.From.EncodedLen() != 0 {
		t.Fatal("stale V2 variant survived switch to V1")
	}
	if valid, err := pkt.V1.Verify(); err != nil || !valid {
		t.Fatalf("V1 verify = (%t, %v)", valid, err)
	}

	// Switching to V3 and then invalid protocol clears prior variants cleanly.
	if err := ParsePacketInto(&pkt, ProtocolDatagram3, v3Wire); err != nil {
		t.Fatalf("ParsePacketInto V3: %v", err)
	}
	if pkt.V1.Payload != nil || !bytes.Equal(pkt.V3.Payload, payload) {
		t.Fatalf("V3 reuse state = %#v", pkt)
	}
	if err := ParsePacketInto(&pkt, 99, v3Wire); !errors.Is(err, ErrProtocol) {
		t.Fatalf("unknown protocol error = %v, want ErrProtocol", err)
	}
	if pkt.Protocol != 0 || pkt.V3.Payload != nil {
		t.Fatalf("unknown protocol left stale packet state: %#v", pkt)
	}
}

func makeOfflineV2Fixture(tb testing.TB) (foundation.Identity, foundation.Hash, OfflineSignature, ed25519.PrivateKey) {
	tb.Helper()
	public, offlinePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	raw := make([]byte, foundation.IdentityBaseLength+7)
	copy(raw[352:384], public)
	raw[384] = byte(foundation.CertificateKey)
	raw[385], raw[386] = 0, 4
	raw[387], raw[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	ident, _, err := foundation.ParseIdentity(raw)
	if err != nil {
		tb.Fatal(err)
	}
	onlinePublic, onlinePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	const expires = uint32(2_000_000_000)
	var content [6 + ed25519.PublicKeySize]byte
	binary.BigEndian.PutUint32(content[:4], expires)
	binary.BigEndian.PutUint16(content[4:6], uint16(foundation.SigningEdDSASHA512Ed25519))
	copy(content[6:], onlinePublic)
	offline := OfflineSignature{
		Expires:   expires,
		Type:      foundation.SigningEdDSASHA512Ed25519,
		PublicKey: onlinePublic,
		Signature: ed25519.Sign(offlinePrivate, content[:]),
	}
	var target foundation.Hash
	target[0] = 0x42
	return ident, target, offline, onlinePrivate
}

func BenchmarkMarshalV2Offline(b *testing.B) {
	ident, target, offline, onlinePrivate := makeOfflineV2Fixture(b)
	payload := []byte("benchmark datagram2 offline payload")
	wire := make([]byte, MaxSize)
	signer := func(input []byte) ([]byte, error) {
		return ed25519.Sign(onlinePrivate, input), nil
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, signer); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyV2Offline(b *testing.B) {
	ident, target, offline, onlinePrivate := makeOfflineV2Fixture(b)
	payload := []byte("benchmark datagram2 offline payload")
	wire := make([]byte, MaxSize)
	n, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, func(input []byte) ([]byte, error) {
		return ed25519.Sign(onlinePrivate, input), nil
	})
	if err != nil {
		b.Fatal(err)
	}
	v2, err := ParseV2(wire[:n])
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if valid, err := v2.VerifyTargetAt(target, offline.Expires-1); err != nil || !valid {
			b.Fatalf("VerifyTargetAt = (%t, %v)", valid, err)
		}
	}
}

func BenchmarkParsePacketV2(b *testing.B) {
	ident, target, offline, onlinePrivate := makeOfflineV2Fixture(b)
	payload := []byte("benchmark datagram2 offline payload")
	wire := make([]byte, MaxSize)
	n, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, func(input []byte) ([]byte, error) {
		return ed25519.Sign(onlinePrivate, input), nil
	})
	if err != nil {
		b.Fatal(err)
	}
	frame := wire[:n]
	b.ReportAllocs()
	for b.Loop() {
		pkt, err := ParsePacket(ProtocolDatagram2, frame)
		if err != nil || len(pkt.V2.Payload) != len(payload) {
			b.Fatalf("ParsePacket = %v", err)
		}
	}
}

func BenchmarkMarshalV2TrustedOffline(b *testing.B) {
	ident, target, offline, onlinePrivate := makeOfflineV2Fixture(b)
	payload := []byte("benchmark datagram2 offline payload")
	wire := make([]byte, MaxSize)
	signer := func(input []byte) ([]byte, error) {
		return ed25519.Sign(onlinePrivate, input), nil
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := MarshalV2TrustedTo(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, signer); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMarshalV2TrustedSignToZeroAlloc(b *testing.B) {
	ident, target, offline, _ := makeOfflineV2Fixture(b)
	payload := []byte("benchmark datagram2 offline payload")
	wire := make([]byte, MaxSize)
	var fixedSig [ed25519.SignatureSize]byte
	signerTo := func(dst, _ []byte) (int, error) {
		return copy(dst, fixedSig[:]), nil
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := MarshalV2TrustedSignTo(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, signerTo); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParsePacketIntoV2(b *testing.B) {
	ident, target, offline, onlinePrivate := makeOfflineV2Fixture(b)
	payload := []byte("benchmark datagram2 offline payload")
	wire := make([]byte, MaxSize)
	n, err := MarshalV2To(wire, target, ident, FlagOffline|2, foundation.Mapping{}, offline, payload, func(input []byte) ([]byte, error) {
		return ed25519.Sign(onlinePrivate, input), nil
	})
	if err != nil {
		b.Fatal(err)
	}
	frame := wire[:n]
	var pkt Packet
	b.ReportAllocs()
	for b.Loop() {
		if err := ParsePacketInto(&pkt, ProtocolDatagram2, frame); err != nil || len(pkt.V2.Payload) != len(payload) {
			b.Fatalf("ParsePacketInto = %v", err)
		}
	}
}
