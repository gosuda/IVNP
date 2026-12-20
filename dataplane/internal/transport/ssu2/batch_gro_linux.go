//go:build linux && (amd64 || arm64)

package ssu2

import (
	"encoding/binary"
	"net/netip"
	"syscall"
)

const (
	// Linux UAPI <linux/udp.h> UDP_GRO socket option and cmsg type.
	udpGRO         = 104
	groSlotCount   = 4
	groBufSize     = 65536
	groControlSize = 128
)

type groPendingBuf struct {
	slot     int
	msgLen   int
	gsoSize  int
	segOff   int
	addr     netip.AddrPort
	zone     uint32
	hasGSO   bool
	msgTrunc bool
}

type udpGROState struct {
	bufs     [groSlotCount][groBufSize]byte
	msgs     [groSlotCount]mmsghdr
	iov      [groSlotCount]syscall.Iovec
	names    [groSlotCount]syscall.RawSockaddrAny
	controls [groSlotCount][groControlSize]byte
	pending  [groSlotCount]groPendingBuf
	head     int
	count    int
	readN    int
	readErr  error
	readOp   func(uintptr) bool
}

func newUDPGROState() *udpGROState {
	return &udpGROState{}
}

func (g *udpGROState) wipe() {
	if g == nil {
		return
	}
	for i := range g.bufs {
		clear(g.bufs[i][:])
	}
	clear(g.pending[:])
	g.head = 0
	g.count = 0
}

func enableUDPGRO(raw syscall.RawConn) bool {
	if raw == nil {
		return false
	}
	enabled := false
	if err := raw.Control(func(fd uintptr) {
		enabled = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_UDP, udpGRO, 1) == nil
	}); err != nil {
		return false
	}
	return enabled
}

func disableUDPGRO(raw syscall.RawConn) {
	if raw == nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_UDP, udpGRO, 0)
	})
}

// parseRecvCmsgs walks chained Linux 64-bit little-endian cmsghdr records
// without unsafe pointer casts, decoding SO_RXQ_OVFL (uint32) and UDP_GRO
// (primary Linux kernel ABI: CmsgLen(4) int32, with defensive CmsgLen(2)
// uint16 fallback).
func parseRecvCmsgs(ctrl []byte, length int) (drops uint64, hasDrops bool, gsoSize int, hasGSO bool, malformedGRO bool) {
	limit := min(length, len(ctrl))
	cmsgHdrLen := syscall.CmsgLen(0)
	off := 0
	for off+cmsgHdrLen <= limit {
		hdrLen := binary.LittleEndian.Uint64(ctrl[off : off+8])
		if hdrLen < uint64(cmsgHdrLen) || hdrLen > uint64(limit-off) {
			break
		}
		level := int32(binary.LittleEndian.Uint32(ctrl[off+8 : off+12]))
		cmsgType := int32(binary.LittleEndian.Uint32(ctrl[off+12 : off+16]))
		dataOff := off + cmsgHdrLen
		endOff := off + int(hdrLen)

		switch {
		case level == syscall.SOL_SOCKET && cmsgType == soRXQOverflow:
			if dataOff+4 <= endOff {
				d := uint64(binary.LittleEndian.Uint32(ctrl[dataOff : dataOff+4]))
				if !hasDrops || d > drops {
					drops = d
					hasDrops = true
				}
			}
		case level == syscall.IPPROTO_UDP && cmsgType == udpGRO:
			switch {
			case hdrLen >= uint64(syscall.CmsgLen(4)) && dataOff+4 <= endOff:
				v := int32(binary.LittleEndian.Uint32(ctrl[dataOff : dataOff+4]))
				if v <= 0 || int(v) > MaxDatagramSize {
					malformedGRO = true
				} else {
					gsoSize = int(v)
					hasGSO = true
				}
			case hdrLen == uint64(syscall.CmsgLen(2)) && dataOff+2 <= endOff:
				v := int(binary.LittleEndian.Uint16(ctrl[dataOff : dataOff+2]))
				if v <= 0 || v > MaxDatagramSize {
					malformedGRO = true
				} else {
					gsoSize = v
					hasGSO = true
				}
			default:
				malformedGRO = true
			}
		}

		step := (int(hdrLen) + 7) &^ 7
		if step <= 0 {
			break
		}
		off += step
	}
	return drops, hasDrops, gsoSize, hasGSO, malformedGRO
}

func drainGROPending(g *udpGROState, b *Batch) (out int, truncated bool) {
	packets := b.packets
	for out < len(packets) && g.count > 0 {
		entry := &g.pending[g.head]
		if entry.msgLen == 0 {
			pkt := &packets[out]
			pkt.Len = 0
			pkt.Addr = entry.addr
			pkt.Zone = entry.zone
			if entry.msgTrunc {
				truncated = true
			}
			out++
			*entry = groPendingBuf{}
			g.head = (g.head + 1) % groSlotCount
			g.count--
			continue
		}
		segEnd := entry.msgLen
		if entry.hasGSO {
			segEnd = min(entry.segOff+entry.gsoSize, entry.msgLen)
		}
		seg := g.bufs[entry.slot][entry.segOff:segEnd]
		pkt := &packets[out]
		copied := copy(pkt.Data, seg)
		pkt.Len = copied
		pkt.Addr = entry.addr
		pkt.Zone = entry.zone
		if entry.msgTrunc || len(seg) > len(pkt.Data) {
			truncated = true
		}
		out++
		entry.segOff = segEnd
		if entry.segOff >= entry.msgLen {
			clear(g.bufs[entry.slot][:entry.msgLen])
			*entry = groPendingBuf{}
			g.head = (g.head + 1) % groSlotCount
			g.count--
		}
	}
	return out, truncated
}
