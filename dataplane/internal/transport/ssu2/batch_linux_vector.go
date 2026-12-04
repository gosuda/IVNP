//go:build linux && (amd64 || arm64)

package ssu2

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"runtime"
	"structs"
	"syscall"
	"unsafe"
)

type mmsghdr struct {
	_   structs.HostLayout
	hdr syscall.Msghdr
	len uint32
	_   uint32
}

var (
	_ [64 - unsafe.Sizeof(mmsghdr{})]byte
	_ [unsafe.Sizeof(mmsghdr{}) - 64]byte
	_ [56 - unsafe.Offsetof(mmsghdr{}.len)]byte
	_ [unsafe.Offsetof(mmsghdr{}.len) - 56]byte
	_ [16 - unsafe.Sizeof(syscall.Cmsghdr{})]byte
	_ [unsafe.Sizeof(syscall.Cmsghdr{}) - 16]byte
	_ [0 - unsafe.Offsetof(syscall.Cmsghdr{}.Len)]byte
	_ [8 - unsafe.Offsetof(syscall.Cmsghdr{}.Level)]byte
	_ [unsafe.Offsetof(syscall.Cmsghdr{}.Level) - 8]byte
	_ [12 - unsafe.Offsetof(syscall.Cmsghdr{}.Type)]byte
	_ [unsafe.Offsetof(syscall.Cmsghdr{}.Type) - 12]byte
)

type linuxBatchState struct {
	msgs          []mmsghdr
	iov           []syscall.Iovec
	names         []syscall.RawSockaddrAny
	controls      [][64]byte
	msgPktCounts  []int
	msgIsGSO      []bool
	prevReadCount int
	readCount     int
	readErr       error
	readOp        func(uintptr) bool
	writeOffset   int
	writeCount    int
	writeErr      error
	writeN        int
	writeOp       func(uintptr) bool
}

func newBatchState(count int) any {
	return &linuxBatchState{
		msgs:          make([]mmsghdr, count),
		iov:           make([]syscall.Iovec, count),
		names:         make([]syscall.RawSockaddrAny, count),
		controls:      make([][64]byte, count),
		msgPktCounts:  make([]int, count),
		msgIsGSO:      make([]bool, count),
		prevReadCount: count,
	}
}

const (
	soRXQOverflow = 40
	// Linux UAPI <linux/udp.h> UDP_SEGMENT socket option and cmsg type.
	udpSegment        = 103
	udpMaxSegments    = 64
	maxGSOSegmentSize = 1472
	// Keep total coalesced UDP payload below IPv4/IPv6 64 KiB header limits.
	maxGSOPayload = 64*1024 - 128
)

func enableKernelDropAccounting(raw syscall.RawConn) bool {
	enabled := false
	if raw == nil {
		return false
	}
	if err := raw.Control(func(fd uintptr) {
		enabled = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soRXQOverflow, 1) == nil
	}); err != nil {
		return false
	}
	return enabled
}

func probeUDPGSO(raw syscall.RawConn) bool {
	if raw == nil {
		return false
	}
	supported := false
	if err := raw.Control(func(fd uintptr) {
		_, optErr := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_UDP, udpSegment)
		supported = optErr == nil
	}); err != nil {
		return false
	}
	return supported
}

func isUnsupportedVectorErrno(err error) bool {
	return err == syscall.ENOSYS || err == syscall.EOPNOTSUPP || err == syscall.EINVAL
}

func isGSOPermanentDisableErrno(err error) bool {
	return err == syscall.EIO ||
		err == syscall.EINVAL ||
		err == syscall.ENOPROTOOPT ||
		err == syscall.EOPNOTSUPP ||
		err == syscall.ENOSYS
}

func isGSOFallbackErrno(err error) bool {
	return isGSOPermanentDisableErrno(err) || err == syscall.EMSGSIZE
}

// planGSORun returns how many consecutive packets starting at start can be
// coalesced into one Linux UDP_SEGMENT (GSO) sendmsg without copying data.
// When runLen < 2, packets[start] must be sent as a plain datagram.
func planGSORun(packets []Datagram, start int) (int, int) {
	first := &packets[start]
	segSize := first.Len
	if segSize <= 0 || segSize > maxGSOSegmentSize || start+1 >= len(packets) {
		return 1, segSize
	}
	total := segSize
	end := start + 1
	limit := min(len(packets), start+udpMaxSegments)
	for end < limit {
		p := &packets[end]
		if p.Addr != first.Addr || p.Zone != first.Zone {
			break
		}
		if p.Len <= 0 || p.Len > segSize || total+p.Len > maxGSOPayload {
			break
		}
		if p.Len < segSize {
			// When the leading datagram is slightly larger (for example a
			// piggybacked ACK on fragment 0) and the following two datagrams
			// begin a uniform train, leave the leader plain so the uniform
			// train coalesces into one contiguous GSO message.
			if end == start+1 && end+1 < len(packets) {
				next := &packets[end+1]
				if next.Addr == p.Addr && next.Zone == p.Zone && next.Len == p.Len {
					return 1, segSize
				}
			}
			total += p.Len
			end++
			break
		}
		total += p.Len
		end++
	}
	return end - start, segSize
}

func encodeGSOCmsg(ctrl *[64]byte, segSize uint16) uint64 {
	space := syscall.CmsgSpace(2)
	clear(ctrl[:space])
	// Encode Linux 64-bit little-endian cmsghdr (Len@0, Level@8, Type@12) via
	// byte writes so callers need not guarantee 8-byte alignment under checkptr.
	binary.LittleEndian.PutUint64(ctrl[0:8], uint64(syscall.CmsgLen(2)))
	binary.LittleEndian.PutUint32(ctrl[8:12], uint32(syscall.IPPROTO_UDP))
	binary.LittleEndian.PutUint32(ctrl[12:16], uint32(udpSegment))
	offset := syscall.CmsgLen(0)
	binary.LittleEndian.PutUint16(ctrl[offset:offset+2], segSize)
	return uint64(space)
}

func readBatch(c *UDPBatchConn, b *Batch) (count int, err error) {
	if c.raw == nil || c.vectorDisabled.Load() {
		return readBatchPortable(c, b)
	}
	state := b.state.(*linuxBatchState)
	initCount := min(state.prevReadCount, len(b.packets))
	for i := range initCount {
		packet := &b.packets[i]
		if len(packet.Data) == 0 || len(packet.Data) > MaxDatagramSize {
			state.prevReadCount = len(b.packets)
			return 0, ErrInvalidDatagram
		}
		packet.Len = 0
		state.iov[i].Base = unsafe.SliceData(packet.Data)
		state.iov[i].SetLen(len(packet.Data))
		state.names[i] = syscall.RawSockaddrAny{}
		state.controls[i] = [64]byte{}
		state.msgs[i] = mmsghdr{hdr: syscall.Msghdr{
			Name:       (*byte)(unsafe.Pointer(&state.names[i])),
			Namelen:    uint32(unsafe.Sizeof(state.names[i])),
			Iov:        &state.iov[i],
			Iovlen:     1,
			Control:    &state.controls[i][0],
			Controllen: uint64(len(state.controls[i])),
		}}
	}

	if state.readOp == nil {
		state.readOp = func(fd uintptr) bool {
			// Go's netpoller already waits for readability on an O_NONBLOCK fd;
			// MSG_DONTWAIT avoids blocking and remains accepted by gVisor (which
			// rejects MSG_WAITFORONE with EINVAL).
			n, _, errno := syscall.Syscall6(syscall.SYS_RECVMMSG, fd,
				uintptr(unsafe.Pointer(unsafe.SliceData(state.msgs))), uintptr(len(state.msgs)),
				syscall.MSG_DONTWAIT, 0, 0)
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
				return false
			}
			if errno != 0 {
				state.readErr = errno
				return true
			}
			state.readCount = int(n)
			return true
		}
	}
	state.readCount, state.readErr = 0, nil
	err = c.raw.Read(state.readOp)
	if err == nil {
		err = state.readErr
	}
	if state.readCount == 0 && isUnsupportedVectorErrno(err) {
		c.vectorDisabled.Store(true)
		state.prevReadCount = len(b.packets)
		return readBatchPortable(c, b)
	}

	count = state.readCount
	state.prevReadCount = count
	if err != nil || count == 0 {
		return count, err
	}
	for i := range count {
		length := int(state.msgs[i].hdr.Controllen)
		if length < syscall.CmsgLen(4) || length > len(state.controls[i]) {
			continue
		}
		header := (*syscall.Cmsghdr)(unsafe.Pointer(&state.controls[i][0]))
		if header.Level != syscall.SOL_SOCKET || header.Type != soRXQOverflow ||
			header.Len < uint64(syscall.CmsgLen(4)) || header.Len > uint64(length) {
			continue
		}
		offset := syscall.CmsgLen(0)
		drops := uint64(binary.LittleEndian.Uint32(state.controls[i][offset : offset+4]))
		for previous := c.kernelDrops.Load(); drops > previous && !c.kernelDrops.CompareAndSwap(previous, drops); previous = c.kernelDrops.Load() {
		}
	}

	return normalizeReadBatch(b, state, count)
}

// normalizeReadBatch writes every packet returned by recvmmsg before reporting
// a truncation. That prevents a valid count from exposing stale Len/Addr state
// from a prior batch when one earlier datagram overflowed its caller buffer.
func normalizeReadBatch(b *Batch, state *linuxBatchState, count int) (int, error) {
	truncated := false
	for i := range count {
		packet := &b.packets[i]
		packet.Len = int(state.msgs[i].len)
		addr, zone, ok := sockaddrAddr(&state.names[i])
		if !ok {
			return i, ErrInvalidDatagram
		}
		packet.Addr, packet.Zone = addr, zone
		if state.msgs[i].hdr.Flags&syscall.MSG_TRUNC != 0 {
			truncated = true
		}
	}
	if truncated {
		return count, ErrDatagramTruncated
	}
	return count, nil
}

func writeBatchPrefix(c *UDPBatchConn, b *Batch, count int) (written int, err error) {
	if c.raw == nil || c.vectorDisabled.Load() {
		return writeBatchPrefixPortable(c, b, count)
	}
	state := b.state.(*linuxBatchState)
	state.prevReadCount = max(state.prevReadCount, count)
	packets := b.packets[:count]
	for i := range packets {
		packet := &b.packets[i]
		if packet.Len < 0 || packet.Len > len(packet.Data) || packet.Len > MaxDatagramSize {
			return 0, ErrInvalidDatagram
		}
		if !validSockaddrAddr(packet.Addr, packet.Zone) {
			return 0, ErrInvalidDatagram
		}
		state.iov[i].Base = unsafe.SliceData(packet.Data[:packet.Len])
		state.iov[i].SetLen(packet.Len)
	}
	if state.writeOp == nil {
		state.writeOp = func(fd uintptr) bool {
			n, _, errno := syscall.Syscall6(sysSendmmsg, fd,
				uintptr(unsafe.Pointer(&state.msgs[state.writeOffset])), uintptr(state.writeN), 0, 0, 0)
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
				return false
			}
			if errno != 0 {
				state.writeErr = errno
				return true
			}
			state.writeCount = int(n)
			return true
		}
	}

	if !c.gsoDisabled.Load() && count >= 2 {
		msgCount, usedGSO := buildGSOWriteMsgs(state, packets)
		if usedGSO {
			return sendGSOMsgs(c, b, state, msgCount, count)
		}
		return sendPreparedPlainMsgs(c, b, state, 0, count)
	}

	return writeBatchSuffixPlain(c, b, state, 0, count)
}

func buildGSOWriteMsgs(state *linuxBatchState, packets []Datagram) (msgCount int, usedGSO bool) {
	for i := 0; i < len(packets); {
		runLen, segSize := planGSORun(packets, i)
		packet := &packets[i]
		sockaddrFromAddr(&state.names[msgCount], packet.Addr, packet.Zone)
		hdr := syscall.Msghdr{
			Name:    (*byte)(unsafe.Pointer(&state.names[msgCount])),
			Namelen: sockaddrLen(packet.Addr),
			Iov:     &state.iov[i],
			Iovlen:  uint64(runLen),
		}
		if runLen >= 2 {
			usedGSO = true
			hdr.Control = &state.controls[msgCount][0]
			hdr.Controllen = encodeGSOCmsg(&state.controls[msgCount], uint16(segSize))
			state.msgIsGSO[msgCount] = true
		} else {
			state.msgIsGSO[msgCount] = false
		}
		state.msgs[msgCount] = mmsghdr{hdr: hdr}
		state.msgPktCounts[msgCount] = runLen
		msgCount++
		i += runLen
	}
	return msgCount, usedGSO
}

func sendGSOMsgs(c *UDPBatchConn, b *Batch, state *linuxBatchState, msgCount, count int) (int, error) {
	sentPkts := 0
	msgIdx := 0
	for msgIdx < msgCount {
		state.writeOffset = msgIdx
		state.writeCount, state.writeErr, state.writeN = 0, nil, msgCount-msgIdx
		err := c.raw.Write(state.writeOp)
		if err == nil {
			err = state.writeErr
		}
		if state.writeCount > 0 {
			for k := range state.writeCount {
				sentPkts += state.msgPktCounts[msgIdx+k]
			}
			msgIdx += state.writeCount
			if err != nil {
				runtime.KeepAlive(b)
				return sentPkts, err
			}
			continue
		}
		if state.msgIsGSO[msgIdx] && isGSOFallbackErrno(err) {
			if isGSOPermanentDisableErrno(err) {
				c.gsoDisabled.Store(true)
			}
			plainWritten, plainErr := writeBatchSuffixPlain(c, b, state, sentPkts, count)
			runtime.KeepAlive(b)
			return sentPkts + plainWritten, plainErr
		}
		if sentPkts == 0 && isUnsupportedVectorErrno(err) {
			c.vectorDisabled.Store(true)
			return writeBatchPrefixPortable(c, b, count)
		}
		runtime.KeepAlive(b)
		return sentPkts, err
	}
	runtime.KeepAlive(b)
	return sentPkts, nil
}

func writeBatchSuffixPlain(c *UDPBatchConn, b *Batch, state *linuxBatchState, start, count int) (int, error) {
	n := count - start
	for i := range n {
		pktIdx := start + i
		packet := &b.packets[pktIdx]
		sockaddrFromAddr(&state.names[i], packet.Addr, packet.Zone)
		state.msgs[i] = mmsghdr{hdr: syscall.Msghdr{
			Name:    (*byte)(unsafe.Pointer(&state.names[i])),
			Namelen: sockaddrLen(packet.Addr),
			Iov:     &state.iov[pktIdx],
			Iovlen:  1,
		}}
	}
	return sendPreparedPlainMsgs(c, b, state, start, count)
}

func sendPreparedPlainMsgs(c *UDPBatchConn, b *Batch, state *linuxBatchState, start, count int) (int, error) {
	n := count - start
	sent := 0
	for sent < n {
		state.writeOffset = sent
		state.writeCount, state.writeErr, state.writeN = 0, nil, n-sent
		err := c.raw.Write(state.writeOp)
		if err == nil {
			err = state.writeErr
		}
		if state.writeCount > 0 {
			sent += state.writeCount
			if err != nil {
				runtime.KeepAlive(b)
				return sent, err
			}
			continue
		}
		if start == 0 && sent == 0 && isUnsupportedVectorErrno(err) {
			c.vectorDisabled.Store(true)
			return writeBatchPrefixPortable(c, b, count)
		}
		runtime.KeepAlive(b)
		return sent, err
	}
	runtime.KeepAlive(b)
	return sent, nil
}

func validSockaddrAddr(addrPort netip.AddrPort, zone uint32) bool {
	addr := addrPort.Addr()
	if !addr.IsValid() {
		return false
	}
	if (addr.Is4() || addr.Is4In6()) && zone != 0 {
		return false
	}
	return true
}

func sockaddrAddr(raw *syscall.RawSockaddrAny) (netip.AddrPort, uint32, bool) {
	switch *(*uint16)(unsafe.Pointer(raw)) {
	case syscall.AF_INET:
		sa := (*syscall.RawSockaddrInet4)(unsafe.Pointer(raw))
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), bits.ReverseBytes16(sa.Port)), 0, true
	case syscall.AF_INET6:
		sa := (*syscall.RawSockaddrInet6)(unsafe.Pointer(raw))
		addr := netip.AddrFrom16(sa.Addr).Unmap()
		zone := sa.Scope_id
		if addr.Is4() {
			zone = 0
		}
		return netip.AddrPortFrom(addr, bits.ReverseBytes16(sa.Port)), zone, true
	default:
		return netip.AddrPort{}, 0, false
	}
}

func sockaddrFromAddr(raw *syscall.RawSockaddrAny, addrPort netip.AddrPort, zone uint32) bool {
	addr := addrPort.Addr()
	if !addr.IsValid() {
		return false
	}
	if addr.Is4() || addr.Is4In6() {
		if zone != 0 {
			return false
		}
		sa := (*syscall.RawSockaddrInet4)(unsafe.Pointer(raw))
		*sa = syscall.RawSockaddrInet4{Family: syscall.AF_INET, Port: bits.ReverseBytes16(addrPort.Port()), Addr: addr.Unmap().As4()}
		return true
	}
	sa := (*syscall.RawSockaddrInet6)(unsafe.Pointer(raw))
	*sa = syscall.RawSockaddrInet6{Family: syscall.AF_INET6, Port: bits.ReverseBytes16(addrPort.Port()), Addr: addr.As16(), Scope_id: zone}
	return true
}

func sockaddrLen(addrPort netip.AddrPort) uint32 {
	if addrPort.Addr().Is4() || addrPort.Addr().Is4In6() {
		return uint32(unsafe.Sizeof(syscall.RawSockaddrInet4{}))
	}
	return uint32(unsafe.Sizeof(syscall.RawSockaddrInet6{}))
}

func usesKernelVector() bool { return true }
