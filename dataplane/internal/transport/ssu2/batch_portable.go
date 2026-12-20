package ssu2

import (
	"io"
	"net"
	"net/netip"
	"strconv"
)

// This file is compiled on every platform: it is the whole implementation on
// non-Linux builds and the fallback for non-native UDPSocket values (for
// example simulated transports) on Linux.

type portableBatchState struct{}

func newBatchStatePortable(int) any { return portableBatchState{} }

// The portable path preserves the same packet and error semantics with one
// datagram per receive and a bounded sequential send loop.
func readBatchPortable(c *UDPBatchConn, b *Batch) (int, error) {
	packet := &b.packets[0]
	if len(packet.Data) == 0 || len(packet.Data) > MaxDatagramSize {
		return 0, ErrInvalidDatagram
	}
	packet.Len = 0
	n, _, flags, addr, err := c.conn.ReadMsgUDPAddrPort(packet.Data, nil)
	if err != nil {
		return 0, err
	}
	packet.Len = n
	packet.Addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	packet.Zone = zoneIndex(addr.Addr().Zone())
	if datagramTruncated(flags) {
		return 1, ErrDatagramTruncated
	}
	return 1, nil
}

func writeBatchPrefixPortable(c *UDPBatchConn, b *Batch, count int) (int, error) {
	var addresses [MaxBatch]netip.AddrPort
	// Match sendmmsg semantics: reject a malformed prefix before emitting any
	// datagram. This matters to callers which retry the unsent suffix.
	for i := range b.packets[:count] {
		packet := &b.packets[i]
		if packet.Len < 0 || packet.Len > len(packet.Data) || packet.Len > MaxDatagramSize {
			return 0, ErrInvalidDatagram
		}
		addr, ok := udpAddrPort(packet.Addr, packet.Zone)
		if !ok {
			return 0, ErrInvalidDatagram
		}
		addresses[i] = addr
	}
	for i := range b.packets[:count] {
		packet := &b.packets[i]
		n, err := c.conn.WriteToUDPAddrPort(packet.Data[:packet.Len], addresses[i])
		if err != nil {
			return i, err
		}
		if n != packet.Len {
			return i, io.ErrShortWrite
		}
	}
	return count, nil
}

func writeConnectedBatchRangePortable(w *ConnectedBatchWriter, b *Batch, start, end int) (int, error) {
	packets := b.packets[start:end]
	for i := range packets {
		packet := &packets[i]
		if packet.Len < 0 || packet.Len > len(packet.Data) || packet.Len > MaxDatagramSize {
			return 0, ErrInvalidDatagram
		}
	}
	for i := range packets {
		packet := &packets[i]
		n, err := w.conn.Write(packet.Data[:packet.Len])
		if err != nil {
			return i, err
		}
		if n != packet.Len {
			return i, io.ErrShortWrite
		}
	}
	return len(packets), nil
}

func udpAddrPort(addrPort netip.AddrPort, zone uint32) (netip.AddrPort, bool) {
	addr := addrPort.Addr()
	invalidZone := zone != 0 && (addr.Is4() || addr.Is4In6())
	if !addr.IsValid() || invalidZone {
		return netip.AddrPort{}, false
	}
	if zone != 0 {
		iface, err := net.InterfaceByIndex(int(zone))
		if err != nil {
			return netip.AddrPort{}, false
		}
		addr = addr.WithZone(iface.Name)
	}
	return netip.AddrPortFrom(addr.Unmap(), addrPort.Port()), true
}

func zoneIndex(zone string) uint32 {
	if zone == "" {
		return 0
	}
	if id, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(id)
	}
	iface, err := net.InterfaceByName(zone)
	if err != nil {
		return 0
	}
	return uint32(iface.Index)
}
