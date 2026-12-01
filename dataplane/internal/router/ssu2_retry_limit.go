package router

import (
	"encoding/binary"
	"hash/maphash"
	"net"
	"net/netip"
	"time"
)

const (
	// ssu2RetryGlobalBurst caps the immediate Retry burst across all sources.
	ssu2RetryGlobalBurst = 256
	// ssu2RetryGlobalRate bounds sustained Retry generation globally per second.
	ssu2RetryGlobalRate = 256
	// ssu2RetryTokenCostNano is the nanosecond credit required per global Retry.
	ssu2RetryTokenCostNano = int64(time.Second) / ssu2RetryGlobalRate
	ssu2RetryBucketMaxNano = ssu2RetryGlobalBurst * ssu2RetryTokenCostNano
)

// ssu2RetryLimiter counts the Retry packets sent to each source in fixed
// ssu2RetryWindow intervals and enforces a global Retry rate cap. Sources are
// IPv4 addresses or IPv6 /64 prefixes from ssu2InboundSourceKey. Hash
// collisions within the same active window share the slot counter conservatively
// (failing closed) so spoofed sources cannot reset a victim's window budget.
// All fields are pointer-free (noscan).
type ssu2RetryLimiter struct {
	seed           maphash.Seed
	globalLastNano int64
	globalCredNano int64
	globalInit     bool
	slots          [ssu2RetryLimiterSlots]ssu2RetrySlot
}

type ssu2RetryKey struct {
	prefix uint64
	family uint8 // 4=IPv4, 6=IPv6
}

type ssu2RetrySlot struct {
	windowStartNano int64
	count           uint16
	active          bool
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
// both ssu2MaxRetriesPerSource for the current window and the global Retry cap.
func (l *ssu2RetryLimiter) allow(source netip.Prefix, now time.Time) bool {
	key, ok := ssu2RetryKeyFromPrefix(source)
	if !ok {
		return false
	}
	nowNano := monoTimeNano(now, time.Time{})
	if nowNano == 0 {
		return false
	}
	if l.seed == (maphash.Seed{}) {
		l.seed = maphash.MakeSeed()
	}
	slot := &l.slots[maphash.Comparable(l.seed, key)%ssu2RetryLimiterSlots]
	if !slot.active || nowNano < slot.windowStartNano || nowNano-slot.windowStartNano >= int64(ssu2RetryWindow) {
		*slot = ssu2RetrySlot{windowStartNano: nowNano, active: true}
	}
	if slot.count >= ssu2MaxRetriesPerSource {
		return false
	}
	if !l.takeGlobalToken(nowNano) {
		return false
	}
	slot.count++
	return true
}

func (l *ssu2RetryLimiter) takeGlobalToken(nowNano int64) bool {
	if !l.globalInit {
		l.globalInit = true
		l.globalLastNano = nowNano
		l.globalCredNano = ssu2RetryBucketMaxNano
	} else if elapsed := nowNano - l.globalLastNano; elapsed > 0 {
		if elapsed >= ssu2RetryBucketMaxNano-l.globalCredNano {
			l.globalCredNano = ssu2RetryBucketMaxNano
		} else {
			l.globalCredNano += elapsed
		}
		l.globalLastNano = nowNano
	}
	if l.globalCredNano < ssu2RetryTokenCostNano {
		return false
	}
	l.globalCredNano -= ssu2RetryTokenCostNano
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
