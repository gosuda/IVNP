// Package datagram parses and serializes I2P datagram v1, v2, v3, and raw payloads.
package datagram

import (
	"errors"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/wire"
)

const (
	ProtocolDatagram1       uint8 = 17
	ProtocolRaw             uint8 = 18
	ProtocolDatagram2       uint8 = 19
	ProtocolDatagram3       uint8 = 20
	ProtocolSessionDatagram uint8 = 241

	MaxWireSize = foundation.I2NPI2PDMaxPayload
	MaxI2PDSize = 32_768
	MaxSize     = MaxI2PDSize
)

var (
	ErrDatagram = errors.New("datagram: malformed datagram")
	ErrProtocol = errors.New("datagram: unsupported datagram protocol")
)

type V1 struct {
	From      foundation.Identity
	Signature []byte
	Payload   []byte
}

// Packet represents a parsed datagram with its selected protocol format.
type Packet struct {
	Protocol uint8
	Raw      []byte
	V1       V1
	V2       V2
	V3       V3
}

// ParsePacket decodes a datagram according to the given protocol number.
func ParsePacket(protocol uint8, src []byte) (packet Packet, err error) {
	err = ParsePacketInto(&packet, protocol, src)
	return packet, err
}

// ParsePacketInto decodes a datagram directly into dst without copying the
// full Packet struct across stack frames.
func ParsePacketInto(dst *Packet, protocol uint8, src []byte) error {
	if dst == nil {
		return ErrDatagram
	}
	if dst.Protocol != 0 && dst.Protocol != protocol {
		clearPacketVariant(dst)
	}
	switch protocol {
	case ProtocolDatagram1:
		dst.Protocol = protocol
		return ParseV1Into(&dst.V1, src)
	case ProtocolRaw:
		dst.Protocol = protocol
		value, err := ParseRaw(src)
		dst.Raw = value
		return err
	case ProtocolDatagram2:
		dst.Protocol = protocol
		return ParseV2Into(&dst.V2, src)
	case ProtocolDatagram3:
		dst.Protocol = protocol
		return ParseV3Into(&dst.V3, src)
	default:
		dst.Protocol = 0
		return ErrProtocol
	}
}

func clearPacketVariant(dst *Packet) {
	switch dst.Protocol {
	case ProtocolRaw:
		dst.Raw = nil
	case ProtocolDatagram1:
		dst.V1 = V1{}
	case ProtocolDatagram2:
		dst.V2 = V2{}
	case ProtocolDatagram3:
		dst.V3 = V3{}
	}
}

// Signer signs exactly the wire input required by the selected datagram
// format. It returns the fixed-width I2P signature without retaining input.
type Signer func([]byte) ([]byte, error)

// SignerTo writes the fixed-width I2P signature for msg directly into dst
// without allocating a return slice or retaining msg.
type SignerTo func(dst, msg []byte) (int, error)

func (d V1) EncodedLen() int {
	return d.From.EncodedLen() + len(d.Signature) + len(d.Payload)
}

// MarshalV1To writes a protocol-17 Datagram1. For DSA-SHA1 the signer gets
// SHA-256(payload); every other signing type receives payload directly.
func MarshalV1To(dst []byte, from foundation.Identity, payload []byte, signer Signer) (int, error) {
	if signer == nil {
		return 0, ErrDatagram
	}
	return marshalV1To(dst, from, payload, signer, nil)
}

// MarshalV1SignTo writes a protocol-17 Datagram1, writing the signature
// directly into dst via signer without allocating a signature slice.
func MarshalV1SignTo(dst []byte, from foundation.Identity, payload []byte, signer SignerTo) (int, error) {
	if signer == nil {
		return 0, ErrDatagram
	}
	return marshalV1To(dst, from, payload, nil, signer)
}

func marshalV1To(dst []byte, from foundation.Identity, payload []byte, signer Signer, signerTo SignerTo) (int, error) {
	if len(payload) > MaxSize {
		return 0, ErrDatagram
	}
	signatureLen, ok := from.SigningKeyType().SignatureLen()
	if !ok {
		return 0, foundation.ErrUnknownKeyType
	}
	fromLen := from.EncodedLen()
	total := fromLen + signatureLen + len(payload)
	if total > MaxSize {
		return 0, ErrDatagram
	}
	if len(dst) < total {
		return 0, wire.ErrShortBuffer
	}
	signingInput := payload
	var digest foundation.Hash
	if from.SigningKeyType() == foundation.SigningDSASHA1 {
		digest = foundation.Sum(payload)
		signingInput = digest[:]
	}
	if signerTo != nil {
		n, err := from.MarshalTo(dst)
		if err != nil {
			return 0, err
		}
		written, err := signerTo(dst[n:n+signatureLen], signingInput)
		if err != nil {
			return 0, err
		}
		if written != signatureLen {
			return 0, ErrDatagram
		}
		copy(dst[n+signatureLen:total], payload)
		return total, nil
	}
	signature, err := signer(signingInput)
	if err != nil {
		return 0, err
	}
	if len(signature) != signatureLen {
		return 0, ErrDatagram
	}
	n, err := from.MarshalTo(dst)
	if err != nil {
		return 0, err
	}
	copy(dst[n:n+signatureLen], signature)
	copy(dst[n+signatureLen:total], payload)
	return total, nil
}

// MarshalRawTo writes a protocol-18 raw datagram exactly as supplied. Raw
// datagrams carry no source, framing, authenticity, or replay semantics.
func MarshalRawTo(dst, payload []byte) (int, error) {
	if len(payload) > MaxSize {
		return 0, ErrDatagram
	}
	if len(dst) < len(payload) {
		return 0, wire.ErrShortBuffer
	}
	copy(dst, payload)
	return len(payload), nil
}

func ParseV1(src []byte) (out V1, err error) {
	err = ParseV1Into(&out, src)
	return out, err
}

// ParseV1Into parses a protocol-17 Datagram1 directly into dst.
func ParseV1Into(dst *V1, src []byte) error {
	if dst == nil {
		return ErrDatagram
	}
	if len(src) > MaxWireSize {
		*dst = V1{}
		return ErrDatagram
	}
	identity, n, err := foundation.ParseIdentity(src)
	if err != nil {
		*dst = V1{}
		return err
	}
	signatureLen, ok := identity.SigningKeyType().SignatureLen()
	if !ok {
		*dst = V1{}
		return foundation.ErrUnknownKeyType
	}
	if len(src)-n < signatureLen {
		*dst = V1{}
		return wire.ErrShortBuffer
	}
	dst.From = identity
	dst.Signature = src[n : n+signatureLen]
	dst.Payload = src[n+signatureLen:]
	return nil
}

func (d V1) Verify() (bool, error) {
	if d.From.SigningKeyType() == foundation.SigningDSASHA1 {
		hash := foundation.Sum(d.Payload)
		return d.From.Verify(hash[:], d.Signature)
	}
	return d.From.Verify(d.Payload, d.Signature)
}
