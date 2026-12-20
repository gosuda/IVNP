package veil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"gosuda.org/ivnp/internal/netaddr"
)

const (
	// DefaultFallbackBurstBytes passes TLS 1.3 handshake, certificate chain, and
	// initial HTTP response headers at native RTT so active probes observe genuine
	// origin behavior without timing anomalies.
	DefaultFallbackBurstBytes = 24 << 10 // 24 KiB

	// DefaultFallbackSlowRateBytesPerSec throttles unauthenticated probes sharply
	// after the initial burst so fallback relays cannot be abused as open proxies.
	DefaultFallbackSlowRateBytesPerSec = 4 << 10 // 4 KiB/s

	// DefaultFallbackHardMaxBytes terminates any fallback stream once transferred
	// bytes reach the cap (sufficient for probes, useless for bulk downloads).
	DefaultFallbackHardMaxBytes = 96 << 10 // 96 KiB

	// DefaultFallbackMaxDuration bounds the total wall-clock lifetime of one
	// fallback connection.
	DefaultFallbackMaxDuration = 12 * time.Second

	// DefaultFallbackGlobalRateBytesPerSec caps aggregate fallback throughput
	// across all concurrent probes on a relay.
	DefaultFallbackGlobalRateBytesPerSec = 128 << 10 // 128 KiB/s

	DefaultFallbackMaxPerSubnet = 3
	DefaultFallbackMaxGlobal    = 32

	// UDP-specific anti-amplification and abuse bounds for VQUIC fallback.
	DefaultFallbackUDPBurstBytes       = 16 << 10 // 16 KiB
	DefaultFallbackUDPHardMaxBytes     = 48 << 10 // 48 KiB
	DefaultFallbackUDPMaxPackets       = 48
	DefaultFallbackUDPMaxAmplification = 3

	// Local loopback fallback bounds (127.0.0.0/8 or ::1) for co-hosted HTTPS
	// services (such as a local reseed reverse proxy sharing port 443). Loopback
	// targets carry no third-party open-proxy risk while still bounding DoS.
	DefaultLocalFallbackMaxBytes            = 4 << 20 // 4 MiB
	DefaultLocalFallbackSlowRateBytesPerSec = 1 << 20 // 1 MiB/s
	DefaultLocalFallbackMaxDuration         = 60 * time.Second
	DefaultLocalFallbackGlobalRateBytesSec  = 32 << 20 // 32 MiB/s
	DefaultLocalFallbackMaxPerSubnet        = 16
	DefaultLocalFallbackMaxGlobal           = 128
	DefaultLocalFallbackUDPMaxPackets       = 1024
)

var (
	ErrFallbackRejected  = errors.New("veil: fallback concurrency limit exceeded")
	ErrFallbackBudgetEnd = errors.New("veil: fallback transfer budget exhausted")
)

// FallbackPolicy configures two-gear anti-open-proxy fallback shaping.
type FallbackPolicy struct {
	BurstBytes             int64
	SlowRateBytesPerSec    int64
	HardMaxBytes           int64
	MaxDuration            time.Duration
	GlobalRateBytesPerSec  int64
	MaxConcurrentPerSubnet int
	MaxGlobalConcurrent    int
	UDPMaxPackets          int
	UDPMaxAmplification    int
}

// DefaultFallbackPolicy returns hardened anti-open-proxy defaults for TCP VTLS.
func DefaultFallbackPolicy() FallbackPolicy {
	return FallbackPolicy{
		BurstBytes:             DefaultFallbackBurstBytes,
		SlowRateBytesPerSec:    DefaultFallbackSlowRateBytesPerSec,
		HardMaxBytes:           DefaultFallbackHardMaxBytes,
		MaxDuration:            DefaultFallbackMaxDuration,
		GlobalRateBytesPerSec:  DefaultFallbackGlobalRateBytesPerSec,
		MaxConcurrentPerSubnet: DefaultFallbackMaxPerSubnet,
		MaxGlobalConcurrent:    DefaultFallbackMaxGlobal,
		UDPMaxPackets:          DefaultFallbackUDPMaxPackets,
		UDPMaxAmplification:    DefaultFallbackUDPMaxAmplification,
	}
}

// DefaultUDPFallbackPolicy returns hardened anti-open-proxy defaults for UDP VQUIC.
func DefaultUDPFallbackPolicy() FallbackPolicy {
	p := DefaultFallbackPolicy()
	p.BurstBytes = DefaultFallbackUDPBurstBytes
	p.HardMaxBytes = DefaultFallbackUDPHardMaxBytes
	return p
}

// DefaultLocalFallbackPolicy returns relaxed DoS-bounded fallback limits for
// explicit loopback targets (127.0.0.0/8 or ::1) co-hosted on the same machine,
// allowing full HTTPS responses (such as ~1 MiB SU3 reseed bundles) to share
// port 443 via VTLS/VQUIC fallback without hitting the 96 KiB remote-probe cap.
func DefaultLocalFallbackPolicy() FallbackPolicy {
	return FallbackPolicy{
		BurstBytes:             DefaultLocalFallbackMaxBytes,
		SlowRateBytesPerSec:    DefaultLocalFallbackSlowRateBytesPerSec,
		HardMaxBytes:           DefaultLocalFallbackMaxBytes,
		MaxDuration:            DefaultLocalFallbackMaxDuration,
		GlobalRateBytesPerSec:  DefaultLocalFallbackGlobalRateBytesSec,
		MaxConcurrentPerSubnet: DefaultLocalFallbackMaxPerSubnet,
		MaxGlobalConcurrent:    DefaultLocalFallbackMaxGlobal,
		UDPMaxPackets:          DefaultLocalFallbackUDPMaxPackets,
		UDPMaxAmplification:    DefaultFallbackUDPMaxAmplification,
	}
}

// IsLoopbackFallbackAddr reports whether addr is a literal loopback host:port
// (127.0.0.0/8 or ::1). Hostnames always return false to prevent DNS rebinding
// from bypassing remote anti-open-proxy throttling.
func IsLoopbackFallbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return netaddr.IsLoopbackHost(host)
}

func (p FallbackPolicy) normalized() FallbackPolicy {
	def := DefaultFallbackPolicy()
	if p.BurstBytes <= 0 {
		p.BurstBytes = def.BurstBytes
	}
	if p.SlowRateBytesPerSec <= 0 {
		p.SlowRateBytesPerSec = def.SlowRateBytesPerSec
	}
	if p.HardMaxBytes <= 0 {
		p.HardMaxBytes = def.HardMaxBytes
	}
	if p.HardMaxBytes < p.BurstBytes {
		p.HardMaxBytes = p.BurstBytes
	}
	if p.MaxDuration <= 0 {
		p.MaxDuration = def.MaxDuration
	}
	if p.GlobalRateBytesPerSec <= 0 {
		p.GlobalRateBytesPerSec = def.GlobalRateBytesPerSec
	}
	if p.MaxConcurrentPerSubnet <= 0 {
		p.MaxConcurrentPerSubnet = def.MaxConcurrentPerSubnet
	}
	if p.MaxGlobalConcurrent <= 0 {
		p.MaxGlobalConcurrent = def.MaxGlobalConcurrent
	}
	if p.UDPMaxPackets <= 0 {
		p.UDPMaxPackets = def.UDPMaxPackets
	}
	if p.UDPMaxAmplification <= 0 {
		p.UDPMaxAmplification = def.UDPMaxAmplification
	}
	return p
}

// FallbackLimiter enforces per-subnet/global concurrency limits and a shared
// global fallback bandwidth token bucket across all active probe relays.
type FallbackLimiter struct {
	now func() time.Time
	// +checklocks:mu
	activeBySubnet map[netip.Prefix]int

	policy FallbackPolicy
	mu     sync.Mutex
	// +checklocks:mu
	activeGlobal int
	// +checklocks:mu
	globalTokens float64
	// +checklocks:mu
	lastRefillNano int64
}

// NewFallbackLimiter creates a bounded anti-open-proxy fallback limiter.
func NewFallbackLimiter(policy FallbackPolicy, clock func() time.Time) *FallbackLimiter {
	p := policy.normalized()
	if clock == nil {
		clock = time.Now
	}
	return &FallbackLimiter{
		policy:         p,
		now:            clock,
		activeBySubnet: make(map[netip.Prefix]int),
		globalTokens:   float64(p.GlobalRateBytesPerSec),
		lastRefillNano: clock().UnixNano(),
	}
}

// Policy returns the normalized FallbackPolicy enforced by l.
func (l *FallbackLimiter) Policy() FallbackPolicy { return l.policy }

// Acquire reserves one fallback slot for remote (grouped by /24 IPv4 or /48 IPv6).
// Callers must invoke the returned release function when the fallback finishes.
func (l *FallbackLimiter) Acquire(remote net.Addr) (func(), bool) {
	if l == nil {
		return func() {}, true
	}
	prefix := fallbackSubnetPrefix(remote)
	l.mu.Lock()
	if l.activeGlobal >= l.policy.MaxGlobalConcurrent {
		l.mu.Unlock()
		return nil, false
	}
	if prefix.IsValid() && l.activeBySubnet[prefix] >= l.policy.MaxConcurrentPerSubnet {
		l.mu.Unlock()
		return nil, false
	}
	l.activeGlobal++
	if prefix.IsValid() {
		l.activeBySubnet[prefix]++
	}
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.activeGlobal--
			if prefix.IsValid() {
				if cur := l.activeBySubnet[prefix]; cur <= 1 {
					delete(l.activeBySubnet, prefix)
				} else {
					l.activeBySubnet[prefix] = cur - 1
				}
			}
			l.mu.Unlock()
		})
	}, true
}

// NewFlow creates one per-connection two-gear byte/rate tracker bound to l.
func (l *FallbackLimiter) NewFlow() *FallbackFlow {
	p := DefaultFallbackPolicy()
	now := time.Now
	if l != nil {
		p = l.policy
		now = l.now
	}
	start := now()
	startNano := start.UnixNano()
	return &FallbackFlow{
		limiter:        l,
		policy:         p,
		now:            now,
		deadlineNano:   start.Add(p.MaxDuration).UnixNano(),
		lastRefillNano: startNano,
		flowTokens:     float64(p.SlowRateBytesPerSec),
	}
}

// consumeGlobal reserves n bytes from the global fallback rate limiter, returning
// how long the caller should wait before emitting bytes.
func (l *FallbackLimiter) consumeGlobal(n int64) time.Duration {
	if l == nil || n <= 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	nowNano := l.now().UnixNano()
	if elapsed := nowNano - l.lastRefillNano; elapsed > 0 {
		elapsedSec := float64(elapsed) / float64(time.Second)
		rate := float64(l.policy.GlobalRateBytesPerSec)
		l.globalTokens = min(rate, l.globalTokens+elapsedSec*rate)
		l.lastRefillNano = nowNano
	}
	l.globalTokens -= float64(n)
	if l.globalTokens >= 0 {
		return 0
	}
	deficit := -l.globalTokens
	secs := deficit / float64(l.policy.GlobalRateBytesPerSec)
	return time.Duration(secs * float64(time.Second))
}

// FallbackFlow tracks one fallback connection's two-gear burst/tarpit budget.
type FallbackFlow struct {
	limiter      *FallbackLimiter
	now          func() time.Time
	policy       FallbackPolicy
	deadlineNano int64

	mu sync.Mutex
	// +checklocks:mu
	totalBytes int64
	// +checklocks:mu
	rxBytes int64
	// +checklocks:mu
	txBytes int64
	// +checklocks:mu
	txPackets int
	// +checklocks:mu
	flowTokens float64
	// +checklocks:mu
	lastRefillNano int64
}

// Deadline returns the hard termination instant on the limiter's clock.
func (f *FallbackFlow) Deadline() time.Time { return time.Unix(0, f.deadlineNano) }

// Remaining returns the remaining duration until Deadline on the limiter's clock.
func (f *FallbackFlow) Remaining() time.Duration {
	if rem := time.Duration(f.deadlineNano - f.now().UnixNano()); rem > 0 {
		return rem
	}
	return 0
}

// AllowTransfer checks hard byte/time caps and sleeps for Gear-2 pacing once
// total transferred bytes exceed BurstBytes. Returns allowed bytes (<= n) or
// ErrFallbackBudgetEnd / ctx.Err().
func (f *FallbackFlow) AllowTransfer(ctx context.Context, n int64) (int64, error) {
	if n <= 0 {
		return 0, nil
	}
	nowNano := f.now().UnixNano()
	if nowNano >= f.deadlineNano {
		return 0, ErrFallbackBudgetEnd
	}
	f.mu.Lock()
	remaining := f.policy.HardMaxBytes - f.totalBytes
	if remaining <= 0 {
		f.mu.Unlock()
		return 0, ErrFallbackBudgetEnd
	}
	allowed := min(n, remaining)
	prevTotal := f.totalBytes
	f.totalBytes += allowed

	// Gear 1: bytes inside BurstBytes pass at native RTT.
	slowBytes := int64(0)
	if f.totalBytes > f.policy.BurstBytes {
		slowBytes = allowed
		if prevTotal < f.policy.BurstBytes {
			slowBytes = f.totalBytes - f.policy.BurstBytes
		}
	}

	var waitDur time.Duration
	if slowBytes > 0 {
		if elapsed := nowNano - f.lastRefillNano; elapsed > 0 {
			elapsedSec := float64(elapsed) / float64(time.Second)
			rate := float64(f.policy.SlowRateBytesPerSec)
			f.flowTokens = min(rate, f.flowTokens+elapsedSec*rate)
			f.lastRefillNano = nowNano
		}
		f.flowTokens -= float64(slowBytes)
		if f.flowTokens < 0 {
			secs := (-f.flowTokens) / float64(f.policy.SlowRateBytesPerSec)
			waitDur = time.Duration(secs * float64(time.Second))
		}
	}
	f.mu.Unlock()

	if globalWait := f.limiter.consumeGlobal(allowed); globalWait > waitDur {
		waitDur = globalWait
	}
	if waitDur <= 0 {
		return allowed, nil
	}
	maxLeft := time.Duration(f.deadlineNano - f.now().UnixNano())
	if maxLeft <= 0 || waitDur > maxLeft {
		return 0, ErrFallbackBudgetEnd
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-timer.C:
		return allowed, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// RecordUDPInbound records bytes received from an unauthenticated UDP probe
// source so outbound replies stay within the anti-amplification budget.
func (f *FallbackFlow) RecordUDPInbound(n int64) bool {
	if n <= 0 {
		return true
	}
	if f.now().UnixNano() >= f.deadlineNano {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rxBytes += n
	return f.rxBytes+f.txBytes <= f.policy.HardMaxBytes*2
}

// AllowUDPOutbound enforces anti-amplification (tx <= 3*rx), packet count,
// hard byte cap, and Gear-2 slow rate on one UDP fallback reply datagram.
func (f *FallbackFlow) AllowUDPOutbound(n int64) (time.Duration, bool) {
	if n <= 0 {
		return 0, false
	}
	nowNano := f.now().UnixNano()
	if nowNano >= f.deadlineNano {
		return 0, false
	}
	f.mu.Lock()
	if f.txPackets >= f.policy.UDPMaxPackets || f.txBytes+n > f.policy.HardMaxBytes {
		f.mu.Unlock()
		return 0, false
	}
	maxAmp := f.rxBytes * int64(f.policy.UDPMaxAmplification)
	if f.txBytes+n > maxAmp {
		f.mu.Unlock()
		return 0, false
	}
	prevTX := f.txBytes
	f.txBytes += n
	f.txPackets++
	var waitDur time.Duration
	if f.txBytes > f.policy.BurstBytes {
		slowBytes := n
		if prevTX < f.policy.BurstBytes {
			slowBytes = f.txBytes - f.policy.BurstBytes
		}
		if elapsed := nowNano - f.lastRefillNano; elapsed > 0 {
			elapsedSec := float64(elapsed) / float64(time.Second)
			rate := float64(f.policy.SlowRateBytesPerSec)
			f.flowTokens = min(rate, f.flowTokens+elapsedSec*rate)
			f.lastRefillNano = nowNano
		}
		f.flowTokens -= float64(slowBytes)
		if f.flowTokens < 0 {
			secs := (-f.flowTokens) / float64(f.policy.SlowRateBytesPerSec)
			waitDur = time.Duration(secs * float64(time.Second))
		}
	}
	f.mu.Unlock()

	if globalWait := f.limiter.consumeGlobal(n); globalWait > waitDur {
		waitDur = globalWait
	}
	if waitDur > time.Duration(f.deadlineNano-nowNano) {
		return 0, false
	}
	return waitDur, true
}

func fallbackSubnetPrefix(addr net.Addr) netip.Prefix {
	if addr == nil {
		return netip.Prefix{}
	}
	var ip netip.Addr
	switch typed := addr.(type) {
	case *net.TCPAddr:
		if typed != nil {
			ip, _ = netip.AddrFromSlice(typed.IP)
		}
	case *net.UDPAddr:
		if typed != nil {
			ip, _ = netip.AddrFromSlice(typed.IP)
		}
	default:
		if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
			ip = ap.Addr()
		}
	}
	if !ip.IsValid() {
		return netip.Prefix{}
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 24).Masked()
	}
	return netip.PrefixFrom(ip, 48).Masked()
}
