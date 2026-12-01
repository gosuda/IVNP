package router

import (
	"encoding/binary"
	"hash/maphash"
	"net"
	"net/netip"
	"time"
)

// ssu2RetryLimiter counts the Retry packets sent to each source in fixed
// ssu2RetryWindow intervals. Sources are IPv4 addresses or IPv6 /64 prefixes
// from ssu2InboundSourceKey. Each slot tracks one source at a time; a
// different source that hashes to an occupied slot takes it over. A takeover
// only loosens the limit and never refuses a source, and the per-manager hash
// seed keeps a sender from choosing sources that collide with a victim.
// All fields are pointer-free (noscan).
type ssu2RetryLimiter struct {
	seed  maphash.Seed
	slots [ssu2RetryLimiterSlots]ssu2RetrySlot
}

type ssu2RetryKey struct {
	prefix uint64
	family uint8 // 4=IPv4, 6=IPv6
}

type ssu2RetrySlot struct {
	prefix uint64
	window int64
	count  uint16
	family uint8 // 0=empty, 4=IPv4, 6=IPv6
}

func ssu2RetryKeyFromPrefix(source netip.Prefix) (ssu2RetryKey, bool) {
	if !source.IsValid() {
		return ssu2RetryKey{}, false
	}
	addr := source.Addr().Unmap()
	if addr.Is4() {
		b := addr.As4()
		return ssu2RetryKey{
			prefix: uint64(binary.BigEndian.Uint32(b[:])),
			family: 4,
		}, true
	}
	if addr.Is6() {
		b := addr.As16()
		return ssu2RetryKey{
			prefix: binary.BigEndian.Uint64(b[:8]),
			family: 6,
		}, true
	}
	return ssu2RetryKey{}, false
}

// allow records one Retry for source at now and reports whether it is within
// ssu2MaxRetriesPerSource for the current window.
func (l *ssu2RetryLimiter) allow(source netip.Prefix, now time.Time) bool {
	key, ok := ssu2RetryKeyFromPrefix(source)
	if !ok {
		return false
	}
	if l.seed == (maphash.Seed{}) {
		l.seed = maphash.MakeSeed()
	}
	window := now.UnixNano() / int64(ssu2RetryWindow)
	slot := &l.slots[maphash.Comparable(l.seed, key)%ssu2RetryLimiterSlots]
	if slot.family != key.family || slot.prefix != key.prefix || slot.window != window {
		*slot = ssu2RetrySlot{prefix: key.prefix, window: window, family: key.family}
	}
	if slot.count >= ssu2MaxRetriesPerSource {
		return false
	}
	slot.count++
	return true
}

// allowRetryLocked reports whether a Retry may be sent to remote. TokenRequest
// and token-less SessionRequest packets are unauthenticated, so remote may be
// a spoofed victim address; the per-source bound limits that reflection.
//
// +checklocks:m.mu
func (m *SSU2Manager) allowRetryLocked(remote net.Addr) bool {
	source, ok := ssu2InboundSourceKey(remote)
	if !ok {
		return false
	}
	if m.retryLimits == nil {
		m.retryLimits = new(ssu2RetryLimiter)
	}
	return m.retryLimits.allow(source, m.nowLocked())
}
