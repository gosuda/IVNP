package sam

import (
	"bytes"
	"net"
	"net/netip"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/pool"
)

const (
	udpOptFromPort uint8 = 1 << iota
	udpOptToPort
	udpOptProtocol
)

type udpPacket struct {
	session     *samSession
	target      string
	targetBytes []byte
	frame       []byte
	payload     []byte
	lease       *pool.Lease
	fromPort    uint16
	toPort      uint16
	protocol    uint8
	charged     int64
}

func (p *udpPacket) releasePayload() {
	if p.lease != nil {
		p.lease.ReleaseSensitive()
		p.lease = nil
	} else {
		clear(p.payload)
		clear(p.frame)
		clear(p.targetBytes)
	}
	p.frame = nil
	p.payload = nil
	p.targetBytes = nil
}

func udpShardIndex(id string, shards int) int {
	if shards <= 1 {
		return 0
	}
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := range len(id) {
		h ^= uint64(id[i])
		h *= prime64
	}
	return int(h % uint64(shards))
}

func (s *Server) udpReadLoop(udp net.PacketConn, shards []chan udpPacket) {
	defer s.wg.Done()
	defer func() {
		for _, shard := range shards {
			close(shard)
		}
	}()
	defer func() {
		if value := recover(); value != nil {
			_ = ingress.Report(value, s.config.PanicReporter, ingress.BoundarySAMUDP, udp.LocalAddr())
			_ = udp.Close()
		}
	}()
	buffer := make([]byte, s.config.MaxCommandBytes+s.config.MaxDatagramBytes+2)
	for {
		n, source, err := udp.ReadFrom(buffer)
		if err != nil {
			return
		}
		if s.ctx.Err() != nil {
			return
		}
		packet, ok := s.parseUDPPacket(buffer[:n], source)
		if !ok {
			if s.config.Metrics != nil {
				s.config.Metrics.IncSAMUDPInvalid()
			}
			continue
		}
		if s.ctx.Err() != nil {
			packet.releasePayload()
			return
		}
		packet.charged = int64(n)
		if !packet.session.reserve(packet.charged) {
			packet.releasePayload()
			if s.config.Metrics != nil {
				s.config.Metrics.IncSAMUDPBackpressureRejected()
			}
			continue
		}
		if s.ctx.Err() != nil {
			packet.session.release(packet.charged)
			packet.releasePayload()
			return
		}
		shard := shards[udpShardIndex(packet.session.id, len(shards))]
		select {
		case <-s.ctx.Done():
			packet.session.release(packet.charged)
			packet.releasePayload()
			return
		case shard <- packet:
		default:
			if s.config.Metrics != nil {
				s.config.Metrics.IncSAMUDPBackpressureRejected()
			}
			packet.session.release(packet.charged)
			packet.releasePayload()
		}
	}
}

func (s *Server) udpSendLoop(udp net.PacketConn, ingressCh <-chan udpPacket) {
	defer s.wg.Done()
	defer func() {
		if value := recover(); value != nil {
			_ = ingress.Report(value, s.config.PanicReporter, ingress.BoundarySAMUDP, udp.LocalAddr())
			_ = udp.Close()
			for packet := range ingressCh {
				packet.session.release(packet.charged)
				packet.releasePayload()
			}
		}
	}()
	for packet := range ingressCh {
		if s.ctx.Err() != nil {
			packet.session.release(packet.charged)
			packet.releasePayload()
			continue
		}
		s.processUDPPacket(packet)
	}
}

func (s *Server) processUDPPacket(packet udpPacket) {
	defer packet.session.release(packet.charged)
	defer packet.releasePayload()
	defer func() {
		if value := recover(); value != nil {
			_ = ingress.Report(value, s.config.PanicReporter, ingress.BoundarySAMUDP, nil)
		}
	}()
	s.sendUDPPacket(packet)
}

func nextUDPSpan(data []byte) (span, rest []byte, ok bool) {
	if len(data) == 0 {
		return nil, nil, false
	}
	idx := bytes.IndexByte(data, ' ')
	if idx < 0 {
		return data, nil, true
	}
	if idx == 0 {
		return nil, nil, false
	}
	return data[:idx], data[idx+1:], true
}

func parseUintBytes(b []byte, maxVal uint64) (uint64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var value uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		digit := uint64(c - '0')
		if digit > maxVal || value > (maxVal-digit)/10 {
			return 0, false
		}
		value = value*10 + digit
	}
	return value, true
}

func validUDPVersionBytes(value []byte) bool {
	if len(value) < 3 || value[0] != '3' || value[1] != '.' {
		return false
	}
	minor, ok := parseUintBytes(value[2:], 3)
	return ok && minor <= 3
}

func validIDBytes(id []byte) bool {
	if len(id) == 0 || len(id) > 255 {
		return false
	}
	for _, c := range id {
		if c < 0x21 || c > 0x7e || c == '=' || c == '"' {
			return false
		}
	}
	return true
}

func (s *Server) parseUDPPacket(wire []byte, source net.Addr) (udpPacket, bool) {
	newline := bytes.IndexByte(wire, '\n')
	if newline <= 0 || newline > s.config.MaxCommandBytes || len(wire)-newline-1 < 1 || len(wire)-newline-1 > s.config.MaxDatagramBytes {
		return udpPacket{}, false
	}
	header := wire[:newline]
	if header[0] == ' ' || header[len(header)-1] == ' ' || bytes.IndexByte(header, '\r') >= 0 || bytes.IndexByte(header, '\t') >= 0 {
		return udpPacket{}, false
	}
	version, rest, ok := nextUDPSpan(header)
	if !ok || !validUDPVersionBytes(version) {
		return udpPacket{}, false
	}
	id, rest, ok := nextUDPSpan(rest)
	if !ok || !validIDBytes(id) {
		return udpPacket{}, false
	}
	targetBytes, rest, ok := nextUDPSpan(rest)
	if !ok || len(targetBytes) == 0 {
		return udpPacket{}, false
	}
	session := s.sessionBytes(id)
	parseUDPPacketRejected := session == nil || (!isDatagramStyle(session.style) && session.style != styleRaw)
	if !parseUDPPacketRejected {
		parseUDPPacketRejected = !sameSourceIP(session.sourceIP, source)
	}
	if parseUDPPacketRejected {
		return udpPacket{}, false
	}
	packet := udpPacket{session: session, fromPort: session.fromPort, toPort: session.toPort, protocol: session.protocol}
	var seen uint8
	for len(rest) > 0 {
		option, next, spanOK := nextUDPSpan(rest)
		if !spanOK {
			return udpPacket{}, false
		}
		rest = next
		eq := bytes.IndexByte(option, '=')
		if eq <= 0 || eq == len(option)-1 {
			return udpPacket{}, false
		}
		key, value := option[:eq], option[eq+1:]
		parsed, valid := parseUintBytes(value, 65535)
		if !valid {
			return udpPacket{}, false
		}
		switch string(key) {
		case "FROM_PORT":
			if seen&udpOptFromPort != 0 {
				return udpPacket{}, false
			}
			seen |= udpOptFromPort
			packet.fromPort = uint16(parsed)
		case "TO_PORT":
			if seen&udpOptToPort != 0 {
				return udpPacket{}, false
			}
			seen |= udpOptToPort
			packet.toPort = uint16(parsed)
		case "PROTOCOL":
			if seen&udpOptProtocol != 0 || session.style != styleRaw || parsed > 255 || reservedRawProtocol(uint8(parsed)) {
				return udpPacket{}, false
			}
			seen |= udpOptProtocol
			packet.protocol = uint8(parsed)
		default:
			return udpPacket{}, false
		}
	}
	payloadLen := len(wire) - newline - 1
	if isDatagramStyle(session.style) {
		if session.datagramOverhead <= 0 || payloadLen > s.config.MaxDatagramBytes-session.datagramOverhead {
			return udpPacket{}, false
		}
		frameLen := session.datagramOverhead + payloadLen
		totalLease := frameLen + len(targetBytes)
		lease, leased := pool.AcquireLease(totalLease)
		if !leased {
			return udpPacket{}, false
		}
		buf, _ := lease.Bytes(totalLease)
		prefix := session.payloadOffset()
		packet.frame = buf[:frameLen]
		packet.payload = buf[prefix : prefix+payloadLen]
		copy(packet.payload, wire[newline+1:])
		packet.targetBytes = buf[frameLen:totalLease]
		copy(packet.targetBytes, targetBytes)
		packet.lease = lease
		return packet, true
	}
	totalLease := payloadLen + len(targetBytes)
	lease, leased := pool.AcquireLease(totalLease)
	if !leased {
		return udpPacket{}, false
	}
	buf, _ := lease.Bytes(totalLease)
	packet.payload = buf[:payloadLen]
	copy(packet.payload, wire[newline+1:])
	packet.targetBytes = buf[payloadLen:totalLease]
	copy(packet.targetBytes, targetBytes)
	packet.lease = lease
	return packet, true
}

func sameSourceIP(expected netip.Addr, source net.Addr) bool {
	if !expected.IsValid() || source == nil {
		return false
	}
	expectedUnmapped := expected.Unmap()
	if u, ok := source.(*net.UDPAddr); ok {
		if a, ok := netip.AddrFromSlice(u.IP); ok {
			return a.Unmap() == expectedUnmapped
		}
		return false
	}
	host, _, err := net.SplitHostPort(source.String())
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap() == expectedUnmapped
}

func (s *Server) sendUDPPacket(packet udpPacket) {
	session := packet.session
	var (
		hash foundation.Hash
		err  error
	)
	if len(packet.targetBytes) != 0 {
		hash, err = s.resolveTargetHashBytes(session.ctx, packet.targetBytes)
	} else {
		hash, err = s.resolveTargetHash(session.ctx, packet.target)
	}
	if err != nil {
		return
	}
	payload := packet.payload
	protocol := packet.protocol
	if isDatagramStyle(session.style) {
		var framed []byte
		if len(packet.frame) == session.datagramOverhead+len(packet.payload) {
			framed = packet.frame
		} else {
			var (
				framedLease *pool.Lease
				ok          bool
			)
			framed, framedLease, ok = session.datagramFrame(len(packet.payload))
			if !ok {
				return
			}
			defer framedLease.ReleaseSensitive()
		}
		n, marshalErr := marshalSessionDatagram(session, framed, hash, packet.payload)
		if marshalErr != nil || n != len(framed) {
			return
		}
		payload = framed
	}
	_ = session.endpoint.SendMessage(session.ctx, dataplane.StreamingTunnelDelivery{From: session.endpoint.Hash(), To: hash, FromPort: packet.fromPort, ToPort: packet.toPort, Protocol: protocol, Payload: payload})
}
