package sam

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"io"
	"math"
	"strconv"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/pool"
)

const i2pBase64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~"

var (
	i2pBase64Std        = base64.NewEncoding(i2pBase64Alphabet)
	b32NoPadding        = base32.StdEncoding.WithPadding(base32.NoPadding)
	errInvalidTargetKey = errors.New("sam: invalid target key")
)

func (s *Server) handleSend(connection *serverConnection, cmd command) error {
	if !onlyOptions(cmd.values, "ID", "DESTINATION", "SIZE", "FROM_PORT", "TO_PORT", "PROTOCOL") {
		return connection.writeLine(cmd.verb + " STATUS RESULT=I2P_ERROR MESSAGE=UNSUPPORTED_OPTIONS")
	}
	id := cmd.values["ID"]
	session := s.session(id)
	if session == nil {
		return connection.writeLine(cmd.verb + " STATUS RESULT=INVALID_ID")
	}
	if cmd.verb == "DATAGRAM" && !isDatagramStyle(session.style) {
		return connection.writeLine("DATAGRAM STATUS RESULT=I2P_ERROR MESSAGE=WRONG_STYLE")
	}
	if cmd.verb == "RAW" && session.style != styleRaw {
		return connection.writeLine("RAW STATUS RESULT=I2P_ERROR MESSAGE=WRONG_STYLE")
	}
	size, err := uintValue(cmd.values, "SIZE", 32, 0)
	_, sizePresent := cmd.values["SIZE"]
	if !sizePresent || err != nil || size > uint64(s.config.MaxDatagramBytes) {
		return connection.writeLine(cmd.verb + " STATUS RESULT=I2P_ERROR MESSAGE=INVALID_SIZE")
	}
	bodySize := int(size)
	var (
		bodyLease *pool.Lease
		frame     []byte
		body      []byte
		inPlace   bool
	)
	if cmd.verb == "DATAGRAM" {
		overhead := session.datagramOverhead
		if overhead > 0 && bodySize <= s.config.MaxDatagramBytes-overhead {
			prefix := session.payloadOffset()
			totalSize := overhead + bodySize
			lease, ok := pool.AcquireLease(totalSize)
			if !ok {
				return connection.writeLine("DATAGRAM STATUS RESULT=I2P_ERROR MESSAGE=INVALID_SIZE")
			}
			frame, _ = lease.Bytes(totalSize)
			body = frame[prefix : prefix+bodySize]
			if _, err = io.ReadFull(connection.reader, body); err != nil {
				lease.ReleaseSensitive()
				return err
			}
			bodyLease = lease
			inPlace = true
		} else {
			if _, err = io.CopyN(io.Discard, connection.reader, int64(bodySize)); err != nil {
				return err
			}
		}
	} else {
		lease, ok := pool.AcquireLease(bodySize)
		if !ok {
			return connection.writeLine(cmd.verb + " STATUS RESULT=I2P_ERROR MESSAGE=INVALID_SIZE")
		}
		body, _ = lease.Bytes(bodySize)
		if _, err = io.ReadFull(connection.reader, body); err != nil {
			lease.ReleaseSensitive()
			return err
		}
		bodyLease = lease
	}
	if bodyLease != nil {
		defer bodyLease.ReleaseSensitive()
	}
	target := cmd.values["DESTINATION"]
	hash, err := s.resolveTargetHash(session.ctx, target)
	if err != nil {
		if errors.Is(err, errInvalidTargetKey) {
			return connection.writeLine(cmd.verb + " STATUS RESULT=INVALID_KEY")
		}
		return connection.writeLine(cmd.verb + " STATUS RESULT=CANT_REACH_PEER")
	}
	fromPort, err1 := uintValue(cmd.values, "FROM_PORT", 16, uint64(session.fromPort))
	toPort, err2 := uintValue(cmd.values, "TO_PORT", 16, uint64(session.toPort))
	if err1 != nil || err2 != nil {
		return connection.writeLine(cmd.verb + " STATUS RESULT=I2P_ERROR MESSAGE=INVALID_PORT")
	}
	protocol := session.protocol
	payload := body
	if cmd.verb == "DATAGRAM" {
		if !inPlace {
			return connection.writeLine("DATAGRAM STATUS RESULT=I2P_ERROR")
		}
		n, marshalErr := marshalSessionDatagram(session, frame, hash, body)
		if marshalErr != nil || n != len(frame) {
			return connection.writeLine("DATAGRAM STATUS RESULT=I2P_ERROR")
		}
		payload = frame
	}
	if cmd.verb == "RAW" {
		if _, ok := cmd.values["PROTOCOL"]; ok {
			parsed, parseErr := uintValue(cmd.values, "PROTOCOL", 8, uint64(protocol))
			if parseErr != nil || reservedRawProtocol(uint8(parsed)) {
				return connection.writeLine("RAW STATUS RESULT=I2P_ERROR MESSAGE=INVALID_PROTOCOL")
			}
			protocol = uint8(parsed)
		}
	}
	err = session.endpoint.SendMessage(session.ctx, dataplane.StreamingTunnelDelivery{From: session.endpoint.Hash(), To: hash, FromPort: uint16(fromPort), ToPort: uint16(toPort), Protocol: protocol, Payload: payload})
	if err != nil {
		return connection.writeLine(cmd.verb + " STATUS RESULT=CANT_REACH_PEER")
	}
	return connection.writeLine(cmd.verb + " STATUS RESULT=OK")
}

func (s *samSession) receiveLoop(subscription destination.MessageSubscription) {
	defer func() {
		if value := recover(); value != nil {
			_ = ingress.Report(value, s.server.config.PanicReporter, ingress.BoundarySAMWorker, s.control.RemoteAddr())
		}
	}()
	defer subscription.Close()
	for {
		message, err := subscription.Receive(s.ctx)
		if err != nil {
			return
		}
		s.forwardReceivedMessage(message)
	}
}

func (s *samSession) forwardReceivedMessage(message *destination.ReceivedMessage) {
	defer func() {
		if value := recover(); value != nil {
			_ = ingress.Report(value, s.server.config.PanicReporter, ingress.BoundarySAMWorker, s.control.RemoteAddr())
		}
	}()
	defer message.Release()
	switch {
	case isDatagramStyle(s.style):
		s.forwardDatagram(message.Delivery)
	case s.style == styleRaw:
		s.forwardRaw(message.Delivery)
	}
}

func marshalSessionDatagram(session *samSession, dst []byte, target foundation.Hash, payload []byte) (int, error) {
	switch session.protocol {
	case dataplane.DatagramProtocolDatagram1:
		return session.endpoint.MarshalDatagramV1To(dst, payload)
	case dataplane.DatagramProtocolDatagram2:
		modern, ok := session.endpoint.(destination.ModernDatagramEndpoint)
		if !ok {
			return 0, ErrUnsupported
		}
		return modern.MarshalDatagramV2To(dst, target, payload)
	case dataplane.DatagramProtocolDatagram3:
		modern, ok := session.endpoint.(destination.ModernDatagramEndpoint)
		if !ok {
			return 0, ErrUnsupported
		}
		return modern.MarshalDatagramV3To(dst, payload)
	}
	return 0, ErrProtocol
}

func (s *samSession) forwardDatagram(delivery dataplane.StreamingTunnelDelivery) {
	var v3From foundation.Hash
	sourceRaw, payload, ok := s.parseReceivedDatagram(delivery, &v3From)
	if !ok {
		return
	}
	if s.udpTarget != nil {
		udp := s.server.udpSocket()
		if udp == nil {
			return
		}
		wire, lease, ok := datagramUDPWireRaw(sourceRaw, delivery.FromPort, delivery.ToPort, payload)
		if !ok {
			return
		}
		defer lease.ReleaseSensitive()
		_, _ = udp.WriteTo(wire, s.udpTarget)
		return
	}
	header, lease, ok := datagramReceivedHeaderRaw(sourceRaw, delivery.FromPort, delivery.ToPort, len(payload))
	if !ok {
		return
	}
	defer lease.Release()
	_ = s.control.writeFrame(header, payload)
}

func (s *samSession) parseReceivedDatagram(delivery dataplane.StreamingTunnelDelivery, v3From *foundation.Hash) ([]byte, []byte, bool) {
	packet, err := dataplane.DatagramParsePacket(s.protocol, delivery.Payload)
	if err != nil {
		return nil, nil, false
	}
	switch s.protocol {
	case dataplane.DatagramProtocolDatagram1:
		valid, err := packet.V1.Verify()
		if err != nil || !valid || packet.V1.From.Hash() != delivery.From {
			return nil, nil, false
		}
		return packet.V1.From.Bytes(), packet.V1.Payload, true
	case dataplane.DatagramProtocolDatagram2:
		now := s.now()
		if now < 0 || now > math.MaxUint32 {
			return nil, nil, false
		}
		valid, err := packet.V2.VerifyTargetAt(s.endpoint.Hash(), uint32(now))
		if err != nil || !valid || packet.V2.From.Hash() != delivery.From {
			return nil, nil, false
		}
		return packet.V2.From.Bytes(), packet.V2.Payload, true
	case dataplane.DatagramProtocolDatagram3:
		// Datagram3 is unauthenticated by spec: no signature to verify and the
		// source is a bare 32-byte hash supplied by the sender. The FROM value
		// delivered to SAM clients is attacker-controlled and must not be
		// trusted for authorization decisions; use DATAGRAM or DATAGRAM2 when
		// the source identity matters.
		*v3From = packet.V3.From
		return v3From[:], packet.V3.Payload, true
	}
	return nil, nil, false
}

func (s *samSession) forwardRaw(delivery dataplane.StreamingTunnelDelivery) {
	if s.udpTarget == nil {
		header, lease, ok := rawReceivedHeader(delivery.Protocol, delivery.FromPort, delivery.ToPort, len(delivery.Payload))
		if !ok {
			return
		}
		defer lease.Release()
		_ = s.control.writeFrame(header, delivery.Payload)
		return
	}
	udp := s.server.udpSocket()
	if udp == nil {
		return
	}
	if !s.rawHeader {
		_, _ = udp.WriteTo(delivery.Payload, s.udpTarget)
		return
	}
	wire, lease, ok := rawUDPWire(delivery.FromPort, delivery.ToPort, delivery.Protocol, delivery.Payload)
	if !ok {
		return
	}
	defer lease.ReleaseSensitive()
	_, _ = udp.WriteTo(wire, s.udpTarget)
}

func (s *Server) resolveTargetHash(ctx context.Context, target string) (foundation.Hash, error) {
	if hasB32SuffixString(target) {
		if hash, ok := decodeB32HashString(target); ok {
			return hash, nil
		}
		return foundation.Hash{}, errInvalidTargetKey
	}
	if hash, ok := decodeDestinationHashString(target); ok {
		return hash, nil
	}
	if s.config.Resolver == nil {
		return foundation.Hash{}, ErrProtocol
	}
	resolved, err := s.config.Resolver.ResolveDestination(ctx, target)
	if err != nil {
		return foundation.Hash{}, err
	}
	if hash, ok := decodeDirectTargetHashString(resolved); ok {
		return hash, nil
	}
	return foundation.Hash{}, errInvalidTargetKey
}

func (s *Server) resolveTargetHashBytes(ctx context.Context, target []byte) (foundation.Hash, error) {
	if hasB32SuffixBytes(target) {
		if hash, ok := decodeB32HashBytes(target); ok {
			return hash, nil
		}
		return foundation.Hash{}, errInvalidTargetKey
	}
	if hash, ok := decodeDestinationHashBytes(target); ok {
		return hash, nil
	}
	if s.config.Resolver == nil {
		return foundation.Hash{}, ErrProtocol
	}
	resolved, err := s.config.Resolver.ResolveDestination(ctx, string(target))
	if err != nil {
		return foundation.Hash{}, err
	}
	if hash, ok := decodeDirectTargetHashString(resolved); ok {
		return hash, nil
	}
	return foundation.Hash{}, errInvalidTargetKey
}

func decodeDirectTargetHashString(value string) (foundation.Hash, bool) {
	if hasB32SuffixString(value) {
		return decodeB32HashString(value)
	}
	return decodeDestinationHashString(value)
}

func hasB32SuffixString(value string) bool {
	const suffix = ".b32.i2p"
	if len(value) < len(suffix) {
		return false
	}
	tail := value[len(value)-len(suffix):]
	for i := range len(suffix) {
		c := tail[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != suffix[i] {
			return false
		}
	}
	return true
}

func hasB32SuffixBytes(value []byte) bool {
	const suffix = ".b32.i2p"
	if len(value) < len(suffix) {
		return false
	}
	tail := value[len(value)-len(suffix):]
	for i := range len(suffix) {
		c := tail[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != suffix[i] {
			return false
		}
	}
	return true
}

func isUpperBase32Char(c byte) bool {
	if c >= 'A' && c <= 'Z' {
		return true
	}
	return c >= '2' && c <= '7'
}

func decodeB32HashString(value string) (foundation.Hash, bool) {
	var hash foundation.Hash
	if len(value) != 52+len(".b32.i2p") {
		return hash, false
	}
	var upper [52]byte
	for i := range 52 {
		c := value[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if !isUpperBase32Char(c) {
			return hash, false
		}
		upper[i] = c
	}
	n, err := b32NoPadding.Decode(hash[:], upper[:])
	if err != nil || n != len(hash) {
		return foundation.Hash{}, false
	}
	return hash, true
}

func decodeB32HashBytes(value []byte) (foundation.Hash, bool) {
	var hash foundation.Hash
	if len(value) != 52+len(".b32.i2p") {
		return hash, false
	}
	var upper [52]byte
	for i := range 52 {
		c := value[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if !isUpperBase32Char(c) {
			return hash, false
		}
		upper[i] = c
	}
	n, err := b32NoPadding.Decode(hash[:], upper[:])
	if err != nil || n != len(hash) {
		return foundation.Hash{}, false
	}
	return hash, true
}

func decodeDestinationHashString(encoded string) (foundation.Hash, bool) {
	if len(encoded) == 0 {
		return foundation.Hash{}, false
	}
	var encBuf [1024]byte
	if len(encoded) <= len(encBuf) {
		n := copy(encBuf[:], encoded)
		return decodeDestinationHashBytes(encBuf[:n])
	}
	return decodeDestinationHashBytes([]byte(encoded))
}

func decodeDestinationHashBytes(encoded []byte) (foundation.Hash, bool) {
	if len(encoded) == 0 {
		return foundation.Hash{}, false
	}
	var rawBuf [1024]byte
	var raw []byte
	var err error
	if i2pBase64Std.DecodedLen(len(encoded)) <= len(rawBuf) {
		raw, err = foundation.DecodeI2PBase64To(rawBuf[:], encoded)
	} else {
		raw, err = foundation.DecodeI2PBase64(encoded)
	}
	if err != nil {
		return foundation.Hash{}, false
	}
	identity, consumed, err := foundation.ParseIdentity(raw)
	if err != nil || consumed != len(raw) {
		return foundation.Hash{}, false
	}
	return identity.Hash(), true
}

func datagramOverhead(protocol uint8, endpoint destination.DestinationEndpoint, offline *foundation.OfflineSignature) int {
	overhead, _ := datagramLayout(protocol, endpoint, offline)
	return overhead
}

func datagramLayout(protocol uint8, endpoint destination.DestinationEndpoint, offline *foundation.OfflineSignature) (overhead, prefix int) {
	if endpoint == nil {
		return 0, 0
	}
	if protocol == dataplane.DatagramProtocolDatagram3 {
		return 34, 34
	}
	if protocol != dataplane.DatagramProtocolDatagram1 && protocol != dataplane.DatagramProtocolDatagram2 {
		return 0, 0
	}
	identity, err := foundation.ParseDestination(endpoint.Destination())
	if err != nil {
		return 0, 0
	}
	signatureLen, ok := identity.SigningKeyType().SignatureLen()
	if !ok {
		return 0, 0
	}
	if protocol == dataplane.DatagramProtocolDatagram1 {
		overhead = identity.EncodedLen() + signatureLen
		return overhead, overhead
	}
	// Datagram2: header precedes payload and signature follows payload.
	prefix = identity.EncodedLen() + 2
	payloadSigLen := signatureLen
	if offline != nil {
		transientLen, ok := offline.Type.SignatureLen()
		if !ok {
			return 0, 0
		}
		// Expires, transient key type, transient public key, and the
		// authorization signature; the payload signature uses the
		// transient key.
		prefix += 6 + len(offline.PublicKey) + signatureLen
		payloadSigLen = transientLen
	}
	return prefix + payloadSigLen, prefix
}

func (s *samSession) payloadOffset() int {
	if s.datagramPrefix > 0 && s.datagramPrefix <= s.datagramOverhead {
		return s.datagramPrefix
	}
	return s.datagramOverhead
}

func (s *samSession) datagramFrame(payloadLen int) ([]byte, *pool.Lease, bool) {
	if s == nil || s.server == nil || payloadLen < 0 {
		return nil, nil, false
	}
	overhead := s.datagramOverhead
	if overhead == 0 || payloadLen > s.server.config.MaxDatagramBytes-overhead {
		return nil, nil, false
	}
	size := overhead + payloadLen
	lease, ok := pool.AcquireLease(size)
	if !ok {
		return nil, nil, false
	}
	frame, ok := lease.Bytes(size)
	if !ok {
		lease.Release()
		return nil, nil, false
	}
	return frame, lease, true
}

func decimalLen(value uint64) int {
	length := 1
	for value >= 10 {
		value /= 10
		length++
	}
	return length
}

func appendDecimal(dst []byte, offset int, value uint64) int {
	return len(strconv.AppendUint(dst[:offset], value, 10))
}

func datagramUDPWire(source string, fromPort, toPort uint16, payload []byte) ([]byte, *pool.Lease, bool) {
	const fixed = "\nFROM_PORT=\nTO_PORT=\n\n"
	headerLen := len(source) + len(fixed) + decimalLen(uint64(fromPort)) + decimalLen(uint64(toPort))
	lease, ok := pool.AcquireLease(headerLen + len(payload))
	if !ok {
		return nil, nil, false
	}
	wire, _ := lease.Bytes(headerLen + len(payload))
	offset := copy(wire, source)
	offset += copy(wire[offset:], "\nFROM_PORT=")
	offset = appendDecimal(wire, offset, uint64(fromPort))
	offset += copy(wire[offset:], "\nTO_PORT=")
	offset = appendDecimal(wire, offset, uint64(toPort))
	offset += copy(wire[offset:], "\n\n")
	copy(wire[offset:], payload)
	return wire, lease, true
}

func datagramUDPWireRaw(sourceRaw []byte, fromPort, toPort uint16, payload []byte) ([]byte, *pool.Lease, bool) {
	const fixed = "\nFROM_PORT=\nTO_PORT=\n\n"
	encodedLen := i2pBase64Std.EncodedLen(len(sourceRaw))
	headerLen := encodedLen + len(fixed) + decimalLen(uint64(fromPort)) + decimalLen(uint64(toPort))
	lease, ok := pool.AcquireLease(headerLen + len(payload))
	if !ok {
		return nil, nil, false
	}
	wire, _ := lease.Bytes(headerLen + len(payload))
	i2pBase64Std.Encode(wire[:encodedLen], sourceRaw)
	offset := encodedLen
	offset += copy(wire[offset:], "\nFROM_PORT=")
	offset = appendDecimal(wire, offset, uint64(fromPort))
	offset += copy(wire[offset:], "\nTO_PORT=")
	offset = appendDecimal(wire, offset, uint64(toPort))
	offset += copy(wire[offset:], "\n\n")
	copy(wire[offset:], payload)
	return wire, lease, true
}

func rawUDPWire(fromPort, toPort uint16, protocol uint8, payload []byte) ([]byte, *pool.Lease, bool) {
	const fixed = "FROM_PORT=\nTO_PORT=\nPROTOCOL=\n\n"
	headerLen := len(fixed) + decimalLen(uint64(fromPort)) + decimalLen(uint64(toPort)) + decimalLen(uint64(protocol))
	lease, ok := pool.AcquireLease(headerLen + len(payload))
	if !ok {
		return nil, nil, false
	}
	wire, _ := lease.Bytes(headerLen + len(payload))
	offset := copy(wire, "FROM_PORT=")
	offset = appendDecimal(wire, offset, uint64(fromPort))
	offset += copy(wire[offset:], "\nTO_PORT=")
	offset = appendDecimal(wire, offset, uint64(toPort))
	offset += copy(wire[offset:], "\nPROTOCOL=")
	offset = appendDecimal(wire, offset, uint64(protocol))
	offset += copy(wire[offset:], "\n\n")
	copy(wire[offset:], payload)
	return wire, lease, true
}

func datagramReceivedHeader(source string, fromPort, toPort uint16, payloadLen int) ([]byte, *pool.Lease, bool) {
	const prefix = "DATAGRAM RECEIVED DESTINATION="
	const fixed = " FROM_PORT= TO_PORT= SIZE=\n"
	size := len(prefix) + len(source) + len(fixed) + decimalLen(uint64(fromPort)) + decimalLen(uint64(toPort)) + decimalLen(uint64(payloadLen))
	lease, ok := pool.AcquireLease(size)
	if !ok {
		return nil, nil, false
	}
	header, _ := lease.Bytes(size)
	offset := copy(header, prefix)
	offset += copy(header[offset:], source)
	offset += copy(header[offset:], " FROM_PORT=")
	offset = appendDecimal(header, offset, uint64(fromPort))
	offset += copy(header[offset:], " TO_PORT=")
	offset = appendDecimal(header, offset, uint64(toPort))
	offset += copy(header[offset:], " SIZE=")
	offset = appendDecimal(header, offset, uint64(payloadLen))
	header[offset] = '\n'
	return header, lease, true
}

func datagramReceivedHeaderRaw(sourceRaw []byte, fromPort, toPort uint16, payloadLen int) ([]byte, *pool.Lease, bool) {
	const prefix = "DATAGRAM RECEIVED DESTINATION="
	const fixed = " FROM_PORT= TO_PORT= SIZE=\n"
	encodedLen := i2pBase64Std.EncodedLen(len(sourceRaw))
	size := len(prefix) + encodedLen + len(fixed) + decimalLen(uint64(fromPort)) + decimalLen(uint64(toPort)) + decimalLen(uint64(payloadLen))
	lease, ok := pool.AcquireLease(size)
	if !ok {
		return nil, nil, false
	}
	header, _ := lease.Bytes(size)
	offset := copy(header, prefix)
	i2pBase64Std.Encode(header[offset:offset+encodedLen], sourceRaw)
	offset += encodedLen
	offset += copy(header[offset:], " FROM_PORT=")
	offset = appendDecimal(header, offset, uint64(fromPort))
	offset += copy(header[offset:], " TO_PORT=")
	offset = appendDecimal(header, offset, uint64(toPort))
	offset += copy(header[offset:], " SIZE=")
	offset = appendDecimal(header, offset, uint64(payloadLen))
	header[offset] = '\n'
	return header, lease, true
}

func rawReceivedHeader(protocol uint8, fromPort, toPort uint16, payloadLen int) ([]byte, *pool.Lease, bool) {
	const fixed = "RAW RECEIVED PROTOCOL= FROM_PORT= TO_PORT= SIZE=\n"
	size := len(fixed) + decimalLen(uint64(protocol)) + decimalLen(uint64(fromPort)) + decimalLen(uint64(toPort)) + decimalLen(uint64(payloadLen))
	lease, ok := pool.AcquireLease(size)
	if !ok {
		return nil, nil, false
	}
	header, _ := lease.Bytes(size)
	offset := copy(header, "RAW RECEIVED PROTOCOL=")
	offset = appendDecimal(header, offset, uint64(protocol))
	offset += copy(header[offset:], " FROM_PORT=")
	offset = appendDecimal(header, offset, uint64(fromPort))
	offset += copy(header[offset:], " TO_PORT=")
	offset = appendDecimal(header, offset, uint64(toPort))
	offset += copy(header[offset:], " SIZE=")
	offset = appendDecimal(header, offset, uint64(payloadLen))
	header[offset] = '\n'
	return header, lease, true
}
