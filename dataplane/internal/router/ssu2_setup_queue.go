package router

import (
	"net/netip"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
)

// ssu2SetupPacket is pointer-free (noscan) so setup buffers never require GC scanning.
type ssu2SetupPacket struct {
	data   [dataplanessu2.MaxIPv4PacketLen]byte
	addr   [16]byte
	port   uint16
	length uint16
	family uint8 // 0=invalid, 4=IPv4, 6=IPv6
}

func (p *ssu2SetupPacket) setRemote(ap netip.AddrPort) {
	if !ap.IsValid() {
		p.addr = [16]byte{}
		p.port = 0
		p.family = 0
		return
	}
	addr := ap.Addr()
	p.port = ap.Port()
	if addr.Is4() {
		a4 := addr.As4()
		copy(p.addr[:4], a4[:])
		clear(p.addr[4:])
		p.family = 4
		return
	}
	p.addr = addr.As16()
	p.family = 6
}

func (p *ssu2SetupPacket) remoteAddr() netip.AddrPort {
	switch p.family {
	case 4:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(p.addr[:4])), p.port)
	case 6:
		return netip.AddrPortFrom(netip.AddrFrom16(p.addr), p.port)
	default:
		return netip.AddrPort{}
	}
}

func (m *SSU2Manager) resolveEstablishedSession(packet []byte, remote netip.AddrPort) (*ssu2TransportSession, uint64) {
	destination, err := dataplanessu2.PeekDestinationID(packet, m.introKey)
	if err != nil {
		return nil, 0
	}
	// Linearized lock-free fast path: load inboundPendingCount BEFORE
	// sessionMaps (matching writer's publishSessionMapsLocked-before-decrement).
	if m.outboundOnly || m.inboundPendingCount.Load() == 0 {
		if snap := m.sessionMaps.Load(); snap != nil {
			session := snap.byID[destination]
			if session == nil {
				return nil, 0
			}
			return session, destination
		}
	}
	m.mu.RLock()
	session := m.sessionsByID[destination]
	var pending *ssu2InboundPending
	if session != nil && !m.outboundOnly && len(m.inbound) > 0 {
		pending = m.inbound[destination]
	}
	m.mu.RUnlock()
	if session == nil {
		return nil, 0
	}
	if pending != nil && sameUDPAddress(pending.remote, ssu2PacketAddr{value: remote}) {
		return nil, 0
	}
	return session, destination
}

func (m *SSU2Manager) enqueueSetupPacket(packet dataplanessu2.Datagram) {
	job := m.borrowSetupPacket()
	if job == nil {
		m.ioStats.dropped.Add(1)
		if m.metrics != nil {
			m.metrics.AddSSU2ReceiveQueueDrops(1)
		}
		return
	}
	job.length = uint16(copy(job.data[:], packet.Data[:packet.Len]))
	job.setRemote(packet.Addr)
	m.setupQueue <- job
	if m.metrics != nil {
		m.metrics.AddSSU2EnqueuedDatagrams(1)
		m.metrics.IncSSU2IngressQueueDepth()
	}
}

// borrowSetupPacket reuses a released packet from setupFree, or lazily
// allocates a fresh one while setupFreeBudget still allows it. The budget
// still bounds total packets in circulation at maxPending, same as the
// eager fill this replaced, but lets an idle manager avoid paying upfront
// for maxPending 1.5KB buffers it may never need.
func (m *SSU2Manager) borrowSetupPacket() *ssu2SetupPacket {
	select {
	case job := <-m.setupFree:
		return job
	default:
	}
	if m.setupFreeBudget.Add(-1) >= 0 {
		return new(ssu2SetupPacket)
	}
	m.setupFreeBudget.Add(1)
	return nil
}

func (m *SSU2Manager) setupLoop() {
	defer m.wg.Done()
	for {
		select {
		case job := <-m.setupQueue:
			remote := job.remoteAddr()
			if err := m.handlePacketRecovered(job.data[:job.length], remote); err != nil && m.logger != nil {
				m.logger.Warn("dropped SSU2 setup datagram after recovered panic", "remote", remote, "error", err)
			}
			clear(job.data[:job.length])
			job.length = 0
			job.addr = [16]byte{}
			job.port = 0
			job.family = 0
			m.setupFree <- job
			if m.metrics != nil {
				m.metrics.AddSSU2ProcessedDatagrams(1)
				m.metrics.DecSSU2IngressQueueDepth()
			}
		case <-m.contextDone():
			return
		}
	}
}
