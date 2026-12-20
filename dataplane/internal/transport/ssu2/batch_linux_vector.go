//go:build linux && (amd64 || arm64)

package ssu2

import (
	"encoding/binary"
	"math/bits"
	"net"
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
	controls      [][128]byte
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
		controls:      make([][128]byte, count),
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

func encodeGSOCmsg(ctrl *[128]byte, segSize uint16) uint64 {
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

func recordKernelDrops(c *UDPBatchConn, drops uint64) {
	for previous := c.kernelDrops.Load(); drops > previous && !c.kernelDrops.CompareAndSwap(previous, drops); previous = c.kernelDrops.Load() {
	}
}

func readBatch(c *UDPBatchConn, b *Batch) (count int, err error) {
	if c.raw == nil || c.readVectorDisabled.Load() {
		return readBatchPortable(c, b)
	}
	if c.gro != nil {
		return readBatchGRO(c, b)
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
		state.controls[i] = [128]byte{}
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
		c.readVectorDisabled.Store(true)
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
		if length <= 0 {
			continue
		}
		if drops, hasDrops, _, _, _ := parseRecvCmsgs(state.controls[i][:], length); hasDrops {
			recordKernelDrops(c, drops)
		}
	}

	return normalizeReadBatch(b, state, count)
}

func readBatchGRO(c *UDPBatchConn, b *Batch) (int, error) {
	for i := range b.packets {
		if len(b.packets[i].Data) == 0 || len(b.packets[i].Data) > MaxDatagramSize {
			return 0, ErrInvalidDatagram
		}
		b.packets[i].Len = 0
	}

	c.groMu.Lock()
	if c.groClosed {
		c.groMu.Unlock()
		return 0, net.ErrClosed
	}
	if c.groReadActive {
		c.groMu.Unlock()
		return 0, ErrInvalidBatch
	}
	c.groReadActive = true
	c.groMu.Unlock()

	defer func() {
		c.groMu.Lock()
		c.groReadActive = false
		if c.groWipePending {
			c.gro.wipe()
			c.groWipePending = false
		}
		c.groMu.Unlock()
	}()

	g := c.gro
	if g.count > 0 {
		out, truncated := drainGROPending(g, b)
		if out > 0 {
			if truncated {
				return out, ErrDatagramTruncated
			}
			return out, nil
		}
	}

	for i := range groSlotCount {
		g.iov[i].Base = unsafe.SliceData(g.bufs[i][:])
		g.iov[i].SetLen(len(g.bufs[i]))
		g.names[i] = syscall.RawSockaddrAny{}
		g.controls[i] = [groControlSize]byte{}
		g.msgs[i] = mmsghdr{hdr: syscall.Msghdr{
			Name:       (*byte)(unsafe.Pointer(&g.names[i])),
			Namelen:    uint32(unsafe.Sizeof(g.names[i])),
			Iov:        &g.iov[i],
			Iovlen:     1,
			Control:    &g.controls[i][0],
			Controllen: uint64(len(g.controls[i])),
		}}
	}
	if g.readOp == nil {
		g.readOp = func(fd uintptr) bool {
			n, _, errno := syscall.Syscall6(syscall.SYS_RECVMMSG, fd,
				uintptr(unsafe.Pointer(&g.msgs[0])), groSlotCount,
				syscall.MSG_DONTWAIT, 0, 0)
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
				return false
			}
			if errno != 0 {
				g.readErr = errno
				return true
			}
			g.readN = int(n)
			return true
		}
	}
	g.readN, g.readErr = 0, nil
	err := c.raw.Read(g.readOp)
	if err == nil {
		err = g.readErr
	}
	if g.readN == 0 && isUnsupportedVectorErrno(err) {
		disableUDPGRO(c.raw)
		c.readVectorDisabled.Store(true)
		return readBatchPortable(c, b)
	}
	if err != nil || g.readN == 0 {
		return 0, err
	}

	truncated := false
	g.head = 0
	g.count = 0
	for i := range g.readN {
		msgLen := min(int(g.msgs[i].len), len(g.bufs[i]))
		ctrlLen := int(g.msgs[i].hdr.Controllen)
		drops, hasDrops, gsoSize, hasGSO, malformedGRO := parseRecvCmsgs(g.controls[i][:], ctrlLen)
		if hasDrops {
			recordKernelDrops(c, drops)
		}
		if g.msgs[i].hdr.Flags&syscall.MSG_CTRUNC != 0 || malformedGRO {
			clear(g.bufs[i][:msgLen])
			truncated = true
			continue
		}
		addr, zone, ok := sockaddrAddr(&g.names[i])
		if !ok {
			for j := i; j < g.readN; j++ {
				jLen := min(int(g.msgs[j].len), len(g.bufs[j]))
				clear(g.bufs[j][:jLen])
			}
			g.wipe()
			return 0, ErrInvalidDatagram
		}
		msgTrunc := g.msgs[i].hdr.Flags&syscall.MSG_TRUNC != 0
		if msgLen == 0 && hasGSO {
			truncated = true
			continue
		}
		g.pending[(g.head+g.count)%groSlotCount] = groPendingBuf{
			slot:     i,
			msgLen:   msgLen,
			gsoSize:  gsoSize,
			segOff:   0,
			addr:     addr,
			zone:     zone,
			hasGSO:   hasGSO,
			msgTrunc: msgTrunc,
		}
		g.count++
	}
	runtime.KeepAlive(g)

	out, drainTrunc := drainGROPending(g, b)
	if truncated || drainTrunc {
		return out, ErrDatagramTruncated
	}
	return out, nil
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
	if c.raw == nil || c.writeVectorDisabled.Load() {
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
			plainWritten, plainErr := writeBatchSuffixPlain(c, b, state, sentPkts, count)
			if isGSOPermanentDisableErrno(err) && (err != syscall.EINVAL || plainWritten > 0) {
				c.gsoDisabled.Store(true)
			}
			runtime.KeepAlive(b)
			return sentPkts + plainWritten, plainErr
		}
		if sentPkts == 0 && isUnsupportedVectorErrno(err) {
			n, fbErr := writeBatchPrefixPortable(c, b, count)
			if err != syscall.EINVAL || (fbErr == nil && n > 0) {
				c.writeVectorDisabled.Store(true)
			}
			runtime.KeepAlive(b)
			return n, fbErr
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
			n, fbErr := writeBatchPrefixPortable(c, b, count)
			if err != syscall.EINVAL || (fbErr == nil && n > 0) {
				c.writeVectorDisabled.Store(true)
			}
			runtime.KeepAlive(b)
			return n, fbErr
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

// planConnectedGSORun plans a GSO run for a connected UDP socket where every
// packet in packets already shares the fixed connected peer (Addr/Zone ignored).
func planConnectedGSORun(packets []Datagram, start int) (int, int) {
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
		if p.Len <= 0 || p.Len > segSize || total+p.Len > maxGSOPayload {
			break
		}
		if p.Len < segSize {
			if end == start+1 && end+1 < len(packets) {
				next := &packets[end+1]
				if next.Len == p.Len {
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

func writeConnectedBatchRange(w *ConnectedBatchWriter, b *Batch, start, end int) (int, error) {
	if w.raw == nil || w.vectorDisabled.Load() {
		return writeConnectedBatchRangePortable(w, b, start, end)
	}
	state := b.state.(*linuxBatchState)
	packets := b.packets[start:end]
	count := len(packets)
	state.prevReadCount = max(state.prevReadCount, count)
	for i := range packets {
		packet := &packets[i]
		if packet.Len < 0 || packet.Len > len(packet.Data) || packet.Len > MaxDatagramSize {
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

	if !w.gsoDisabled.Load() && count >= 2 {
		msgCount, usedGSO := buildConnectedGSOWriteMsgs(state, packets)
		if usedGSO {
			return sendConnectedGSOMsgs(w, b, state, msgCount, start, end)
		}
		return sendConnectedPreparedPlainMsgs(w, b, state, start, end, 0)
	}
	return writeConnectedSuffixPlain(w, b, state, start, end, 0)
}

func buildConnectedGSOWriteMsgs(state *linuxBatchState, packets []Datagram) (msgCount int, usedGSO bool) {
	for i := 0; i < len(packets); {
		runLen, segSize := planConnectedGSORun(packets, i)
		hdr := syscall.Msghdr{
			Iov:    &state.iov[i],
			Iovlen: uint64(runLen),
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

func sendConnectedGSOMsgs(w *ConnectedBatchWriter, b *Batch, state *linuxBatchState, msgCount, start, end int) (int, error) {
	sentPkts := 0
	msgIdx := 0
	for msgIdx < msgCount {
		state.writeOffset = msgIdx
		state.writeCount, state.writeErr, state.writeN = 0, nil, msgCount-msgIdx
		err := w.raw.Write(state.writeOp)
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
			plainWritten, plainErr := writeConnectedSuffixPlain(w, b, state, start, end, sentPkts)
			if isGSOPermanentDisableErrno(err) && (err != syscall.EINVAL || plainWritten > 0) {
				w.gsoDisabled.Store(true)
			}
			runtime.KeepAlive(b)
			return sentPkts + plainWritten, plainErr
		}
		if sentPkts == 0 && isUnsupportedVectorErrno(err) {
			n, fbErr := writeConnectedBatchRangePortable(w, b, start, end)
			if err != syscall.EINVAL || (fbErr == nil && n > 0) {
				w.vectorDisabled.Store(true)
			}
			runtime.KeepAlive(b)
			return n, fbErr
		}
		runtime.KeepAlive(b)
		return sentPkts, err
	}
	runtime.KeepAlive(b)
	return sentPkts, nil
}

func writeConnectedSuffixPlain(w *ConnectedBatchWriter, b *Batch, state *linuxBatchState, start, end, offset int) (int, error) {
	n := (end - start) - offset
	for i := range n {
		state.msgs[i] = mmsghdr{hdr: syscall.Msghdr{
			Iov:    &state.iov[offset+i],
			Iovlen: 1,
		}}
	}
	return sendConnectedPreparedPlainMsgs(w, b, state, start, end, offset)
}

func sendConnectedPreparedPlainMsgs(w *ConnectedBatchWriter, b *Batch, state *linuxBatchState, start, end, offset int) (int, error) {
	n := (end - start) - offset
	sent := 0
	for sent < n {
		state.writeOffset = sent
		state.writeCount, state.writeErr, state.writeN = 0, nil, n-sent
		err := w.raw.Write(state.writeOp)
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
		if offset == 0 && sent == 0 && isUnsupportedVectorErrno(err) {
			n, fbErr := writeConnectedBatchRangePortable(w, b, start, end)
			if err != syscall.EINVAL || (fbErr == nil && n > 0) {
				w.vectorDisabled.Store(true)
			}
			runtime.KeepAlive(b)
			return n, fbErr
		}
		runtime.KeepAlive(b)
		return sent, err
	}
	runtime.KeepAlive(b)
	return sent, nil
}
