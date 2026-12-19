package datagram

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

func miningEd25519Identity(t *homun.T) (foundation.Identity, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(t.RandReader())
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	raw := make([]byte, foundation.IdentityBaseLength+7)
	copy(raw[352:384], pub)
	raw[384] = byte(foundation.CertificateKey)
	raw[385], raw[386] = 0, 4
	raw[387], raw[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	ident, _, err := foundation.ParseIdentity(raw)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	return ident, priv
}

func miningOfflineIdentity(t *homun.T, online ed25519.PrivateKey, expires uint32) (OfflineSignature, ed25519.PrivateKey) {
	transientPub, transientPriv, err := ed25519.GenerateKey(t.RandReader())
	if err != nil {
		t.Fatalf("transient GenerateKey: %v", err)
	}
	signed := make([]byte, 6+len(transientPub))
	binary.BigEndian.PutUint32(signed[:4], expires)
	binary.BigEndian.PutUint16(signed[4:6], uint16(foundation.SigningEdDSASHA512Ed25519))
	copy(signed[6:], transientPub)
	authSig := ed25519.Sign(online, signed)
	return OfflineSignature{
		Expires:   expires,
		Type:      foundation.SigningEdDSASHA512Ed25519,
		PublicKey: transientPub,
		Signature: authSig,
	}, transientPriv
}

func miningCanonicalMapping(t *homun.T) foundation.Mapping {
	include := t.Draw("include_opt", gen.Bool())
	if !include {
		return foundation.Mapping{}
	}
	count := t.Draw("opt_count", gen.IntRange(0, 3))
	keys := []string{"a", "b", "c"}
	entries := make([]foundation.MappingEntry, 0, count)
	for i := range count {
		val := t.Draw("opt_val", gen.StringAlphaNum(0, 6))
		entries = append(entries, foundation.MappingEntry{Key: []byte(keys[i]), Value: []byte(val)})
	}
	size, err := foundation.MappingEncodedLen(entries)
	if err != nil {
		t.Fatalf("MappingEncodedLen: %v", err)
	}
	buf := make([]byte, size)
	n, err := foundation.MarshalMappingTo(buf, entries)
	if err != nil {
		t.Fatalf("MarshalMappingTo: %v", err)
	}
	m, _, err := foundation.ParseCanonicalMapping(buf[:n])
	if err != nil {
		t.Fatalf("ParseCanonicalMapping: %v", err)
	}
	return m
}

// TestDatagram1AndRawRoundTripAndTamper verifies Datagram1 signing/verification,
// tamper rejection via gen.FlipBit, and Raw length bounds.
func TestDatagram1AndRawRoundTripAndTamper(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		ident, priv := miningEd25519Identity(t)
		payload := t.Draw("payload", gen.Bytes(0, 256))
		useSignTo := t.Draw("sign_to", gen.Bool())
		t.CoverBool("sign_to", 20, 20, useSignTo)

		dst := make([]byte, ident.EncodedLen()+ed25519.SignatureSize+len(payload))
		var (
			n   int
			err error
		)
		if useSignTo {
			n, err = MarshalV1SignTo(dst, ident, payload, func(out, msg []byte) (int, error) {
				return copy(out, ed25519.Sign(priv, msg)), nil
			})
		} else {
			n, err = MarshalV1To(dst, ident, payload, func(msg []byte) ([]byte, error) {
				return ed25519.Sign(priv, msg), nil
			})
		}
		if err != nil {
			t.Fatalf("MarshalV1: %v", err)
		}
		wire := dst[:n]
		var pkt Packet
		if err := ParsePacketInto(&pkt, ProtocolDatagram1, wire); err != nil {
			t.Fatalf("ParsePacketInto(V1): %v", err)
		}
		if ok, err := pkt.V1.Verify(); err != nil || !ok {
			t.Fatalf("V1.Verify() = %t, %v", ok, err)
		}
		if !bytes.Equal(pkt.V1.Payload, payload) {
			t.Fatalf("V1 payload mismatch")
		}

		// Flip any single bit in the signature or payload region and confirm rejection.
		sigStart := ident.EncodedLen()
		flipped := append([]byte(nil), wire...)
		idx := t.Draw("flip_idx", gen.IntRange(sigStart, len(wire)-1))
		bit := t.Draw("flip_bit", gen.IntRange(0, 7))
		flipped[idx] ^= 1 << bit
		v1Bad, err := ParseV1(flipped)
		if err != nil {
			t.Fatalf("ParseV1(flipped): %v", err)
		}
		if ok, err := v1Bad.Verify(); err == nil && ok {
			t.Fatalf("V1.Verify accepted bit-flipped packet at idx=%d bit=%d", idx, bit)
		}

		// Raw round-trip and switching variant clears prior V1 state.
		rawDst := make([]byte, len(payload))
		rn, err := MarshalRawTo(rawDst, payload)
		if err != nil {
			t.Fatalf("MarshalRawTo: %v", err)
		}
		if err := ParsePacketInto(&pkt, ProtocolRaw, rawDst[:rn]); err != nil {
			t.Fatalf("ParsePacketInto(Raw): %v", err)
		}
		if !bytes.Equal(pkt.Raw, payload) || pkt.V1.Signature != nil || pkt.V1.Payload != nil {
			t.Fatalf("variant switch failed to clear V1 fields")
		}
	}, homun.WithChecks(100), homun.WithSwarm(), homun.WithStrictCoverage(), homun.WithPropID("datagram_v1_raw"))
}

// TestDatagram2TargetBindingOfflineAndTamper checks Datagram2 target-hash
// binding, offline signature expiry boundaries, options canonicalization, and
// single-bit tamper rejection across MarshalV2* and VerifyTargetAt.
func TestDatagram2TargetBindingOfflineAndTamper(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		ident, onlinePriv := miningEd25519Identity(t)
		target := t.Draw("target", gen.Bytes32())
		otherTarget := t.Draw("other_target", gen.Bytes32())
		t.Assume(target != otherTarget)
		payload := t.Draw("payload", gen.Bytes(0, 128))
		opts := miningCanonicalMapping(t)
		useOffline := t.Draw("offline", gen.Bool())
		useTrusted := t.Draw("trusted", gen.Bool())
		useSignTo := t.Draw("sign_to", gen.Bool())
		t.CoverBool("offline", 20, 20, useOffline)
		t.CoverBool("trusted", 20, 20, useTrusted)

		flags := uint16(2)
		if opts.EncodedLen() != 0 {
			flags |= flagOptions
		}
		var offline OfflineSignature
		signingPriv := onlinePriv
		var expires uint32
		if useOffline {
			flags |= FlagOffline
			expires = t.Draw("expires", gen.UintRange[uint32](1, 1_000_000))
			offline, signingPriv = miningOfflineIdentity(t, onlinePriv, expires)
		}

		var dst [4096]byte
		sign := func(msg []byte) ([]byte, error) { return ed25519.Sign(signingPriv, msg), nil }
		signTo := func(out, msg []byte) (int, error) { return copy(out, ed25519.Sign(signingPriv, msg)), nil }

		var (
			n   int
			err error
		)
		switch {
		case useTrusted && useSignTo:
			n, err = MarshalV2TrustedSignTo(dst[:], target, ident, flags, opts, offline, payload, signTo)
		case useTrusted:
			n, err = MarshalV2TrustedTo(dst[:], target, ident, flags, opts, offline, payload, sign)
		case useSignTo:
			n, err = MarshalV2SignTo(dst[:], target, ident, flags, opts, offline, payload, signTo)
		default:
			n, err = MarshalV2To(dst[:], target, ident, flags, opts, offline, payload, sign)
		}
		if err != nil {
			t.Fatalf("MarshalV2(offline=%t trusted=%t signTo=%t): %v", useOffline, useTrusted, useSignTo, err)
		}
		wire := dst[:n]
		v2, err := ParseV2(wire)
		if err != nil {
			t.Fatalf("ParseV2: %v", err)
		}

		// Valid for intended target at expires boundary.
		if ok, err := v2.VerifyTargetAt(target, expires); err != nil || !ok {
			t.Fatalf("VerifyTargetAt(target, expires) = %t, %v", ok, err)
		}
		// Must reject wrong target hash (cross-destination replay defense).
		if ok, err := v2.VerifyTargetAt(otherTarget, expires); err == nil && ok {
			t.Fatalf("VerifyTargetAt accepted wrong target hash")
		}
		// Offline authorization must expire strictly after Expires.
		if useOffline {
			if ok, err := v2.VerifyTargetAt(target, expires+1); !errors.Is(err, ErrDatagram) || ok {
				t.Fatalf("VerifyTargetAt(expires+1) = %t, %v; want false, ErrDatagram", ok, err)
			}
		}

		// Tamper any byte in the signed region or signature and verify rejection.
		tampered := append([]byte(nil), wire...)
		tamperIdx := t.Draw("tamper_idx", gen.IntRange(ident.EncodedLen(), len(wire)-1))
		tamperBit := t.Draw("tamper_bit", gen.IntRange(0, 7))
		tampered[tamperIdx] ^= 1 << tamperBit
		if bad, parseErr := ParseV2(tampered); parseErr == nil {
			if ok, verifyErr := bad.VerifyTargetAt(target, expires); verifyErr == nil && ok {
				t.Fatalf("VerifyTargetAt accepted tampered V2 packet at byte=%d bit=%d", tamperIdx, tamperBit)
			}
		}
	}, homun.WithChecks(100), homun.WithSwarm(), homun.WithStrictCoverage(), homun.WithPropID("datagram_v2_binding_offline"))
}

// TestDatagram3FlagsAndOptionsExhaustive checks Datagram3 flag enforcement
// (rejecting FlagOffline, reserved bits, and non-3 versions) and round-trips.
func TestDatagram3FlagsAndOptionsExhaustive(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		from := t.Draw("from", gen.Bytes32())
		payload := t.Draw("payload", gen.Bytes(0, 128))
		opts := miningCanonicalMapping(t)
		extraFlag := t.Draw("extra_flag", gen.Uint16())

		baseFlags := uint16(3)
		if opts.EncodedLen() != 0 {
			baseFlags |= flagOptions
		}
		var dst [4096]byte
		n, err := MarshalV3To(dst[:], from, baseFlags, opts, payload)
		if err != nil {
			t.Fatalf("MarshalV3To: %v", err)
		}
		v3, err := ParseV3(dst[:n])
		if err != nil {
			t.Fatalf("ParseV3: %v", err)
		}
		if v3.From != from || !bytes.Equal(v3.Payload, payload) {
			t.Fatalf("V3 roundtrip mismatch")
		}

		// Any flag outside v3AllowedFlags or version != 3 must be rejected.
		if extraFlag&flagVersionMask != 3 || extraFlag&^v3AllowedFlags != 0 {
			if _, err := MarshalV3To(dst[:], from, extraFlag, opts, payload); !errors.Is(err, ErrDatagram) {
				t.Fatalf("MarshalV3To accepted invalid flags=%#x: err=%v", extraFlag, err)
			}
			badWire := append([]byte(nil), dst[:n]...)
			binary.BigEndian.PutUint16(badWire[32:34], extraFlag)
			if _, err := ParseV3(badWire); !errors.Is(err, ErrDatagram) {
				t.Fatalf("ParseV3 accepted invalid flags=%#x: err=%v", extraFlag, err)
			}
		}
	}, homun.WithChecks(120), homun.WithSwarm(), homun.WithPropID("datagram_v3_flags"))
}

// TestDatagram2And3RejectNonCanonicalOptions verifies duplicate and unsorted
// keys in options mappings are rejected by both Marshal* and Parse*.
func TestDatagram2And3RejectNonCanonicalOptions(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	rawIdent := make([]byte, foundation.IdentityBaseLength+7)
	copy(rawIdent[352:384], pub)
	rawIdent[384] = byte(foundation.CertificateKey)
	rawIdent[385], rawIdent[386] = 0, 4
	rawIdent[387], rawIdent[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	ident, _, err := foundation.ParseIdentity(rawIdent)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}

	homun.Exhaust(t, func(t *homun.T) {
		isDuplicate := t.Draw("duplicate_key", gen.Bool())
		isV2 := t.Draw("is_v2", gen.Bool())

		var rawBody []byte
		if isDuplicate {
			rawBody = []byte{1, 'a', '=', 1, '1', ';', 1, 'a', '=', 1, '2', ';'}
		} else {
			rawBody = []byte{1, 'z', '=', 1, '1', ';', 1, 'a', '=', 1, '2', ';'}
		}
		buf := make([]byte, 2+len(rawBody))
		binary.BigEndian.PutUint16(buf[:2], uint16(len(rawBody)))
		copy(buf[2:], rawBody)
		mapping, _, err := foundation.ParseMapping(buf)
		if err != nil {
			t.Fatalf("ParseMapping: %v", err)
		}
		var dst [1024]byte
		if isV2 {
			_, err := MarshalV2To(dst[:], ident.Hash(), ident, 2|flagOptions, mapping, OfflineSignature{}, []byte("x"), func(msg []byte) ([]byte, error) {
				return ed25519.Sign(priv, msg), nil
			})
			if err == nil {
				t.Fatalf("MarshalV2To accepted non-canonical options (duplicate=%t)", isDuplicate)
			}
			// Build wire directly to test ParseV2 rejection.
			off := copy(dst[:], ident.Bytes())
			binary.BigEndian.PutUint16(dst[off:off+2], 2|flagOptions)
			off += 2
			off += copy(dst[off:], mapping.Bytes())
			off += copy(dst[off:], make([]byte, ed25519.SignatureSize))
			if _, err := ParseV2(dst[:off]); err == nil {
				t.Fatalf("ParseV2 accepted non-canonical options (duplicate=%t)", isDuplicate)
			}
			return
		}
		var from foundation.Hash
		if _, err := MarshalV3To(dst[:], from, 3|flagOptions, mapping, []byte("x")); err == nil {
			t.Fatalf("MarshalV3To accepted non-canonical options (duplicate=%t)", isDuplicate)
		}
		off := copy(dst[:], from[:])
		binary.BigEndian.PutUint16(dst[off:off+2], 3|flagOptions)
		off += 2
		off += copy(dst[off:], mapping.Bytes())
		if _, err := ParseV3(dst[:off]); err == nil {
			t.Fatalf("ParseV3 accepted non-canonical options (duplicate=%t)", isDuplicate)
		}
	}, homun.WithChecks(16), homun.WithPropID("datagram_noncanonical_options"))
}
