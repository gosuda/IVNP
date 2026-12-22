package main

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
)

const maxProbesPerPass = 256

// isUDPOnly reports whether rec advertises only SSU2/UDP endpoints. The prober
// verifies reachability with TCP connections and has no SSU2 handshake probe,
// so such peers stay unchecked: they are never probed and never reachable.
func isUDPOnly(rec *PeerRecord) bool {
	return len(rec.TCPPorts) == 0 && len(rec.UDPPorts) > 0
}

// DialFunc abstracts network reachability probes for testing.
type DialFunc func(ctx context.Context, network, address string) (time.Duration, error)

func defaultDialProbe(ctx context.Context, network, address string) (time.Duration, error) {
	d := net.Dialer{Timeout: 1500 * time.Millisecond, KeepAlive: -1}
	d.SetMultipathTCP(false)
	start := time.Now()
	conn, err := d.DialContext(ctx, network, address)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return time.Since(start), nil
}

// TokenBucketRateLimiter ensures outgoing probe rate does not trigger DDoS / flood alerts.
// Wait reserves a future emission slot under mu once and sleeps on a dedicated
// timer, eliminating thundering-herd wakeups across concurrent probe workers.
type TokenBucketRateLimiter struct {
	interval    time.Duration
	burstWindow time.Duration

	mu sync.Mutex
	// +checklocks:mu
	nextSlot time.Time
}

func NewTokenBucketRateLimiter(rate, capacity float64) *TokenBucketRateLimiter {
	if rate <= 0 {
		rate = 1
	}
	if capacity < 1 {
		capacity = 1
	}
	interval := time.Duration(float64(time.Second) / rate)
	burstWindow := time.Duration(capacity / rate * float64(time.Second))
	return &TokenBucketRateLimiter{
		interval:    interval,
		burstWindow: burstWindow,
		nextSlot:    time.Now().Add(-burstWindow),
	}
}

func (tb *TokenBucketRateLimiter) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if tb.interval <= 0 {
		return nil
	}

	tb.mu.Lock()
	now := time.Now()
	earliest := now.Add(-tb.burstWindow)
	slot := tb.nextSlot
	if slot.Before(earliest) {
		slot = earliest
	}
	slot = slot.Add(tb.interval)
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline && slot.After(deadline) {
		tb.mu.Unlock()
		return context.DeadlineExceeded
	}
	tb.nextSlot = slot
	tb.mu.Unlock()

	wait := slot.Sub(now)
	if wait <= 0 {
		return nil
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		tb.mu.Lock()
		rolled := tb.nextSlot.Add(-tb.interval)
		if floor := time.Now().Add(-tb.burstWindow); rolled.Before(floor) {
			rolled = floor
		}
		tb.nextSlot = rolled
		tb.mu.Unlock()
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type probeTarget struct {
	ipv4        []netip.Addr
	ipv6        []netip.Addr
	tcpPorts    []uint16
	lastProbed  time.Time
	hash        foundation.Hash
	unprobed    bool
	isFloodfill bool
}

// Prober runs rate-limited, non-disruptive connectivity probes across known peers.
type Prober struct {
	store       *PeerStore
	workers     int
	probeDialer DialFunc
	limiter     *TokenBucketRateLimiter
}

func NewProber(store *PeerStore, workers int) *Prober {
	if workers <= 0 {
		workers = 48 // Loosened bounded worker count
	}
	return &Prober{
		store:       store,
		workers:     workers,
		probeDialer: defaultDialProbe,
		limiter:     NewTokenBucketRateLimiter(DefaultProbeRateLimit, DefaultProbeBurst),
	}
}

func (p *Prober) SetDialer(d DialFunc) {
	p.probeDialer = d
}

// ProbeAll runs a rate-limited probing pass against all peers eligible for probing.
func (p *Prober) ProbeAll(ctx context.Context) int {
	return p.ProbeBatch(ctx, 0)
}

// ProbeBatch runs a rate-limited probing pass against up to limit eligible peers
// (or all eligible peers when limit <= 0).
func (p *Prober) ProbeBatch(ctx context.Context, limit int) int {
	reachableDist := p.store.ReachableBucketDistribution()
	reachableCount := 0
	for _, n := range reachableDist {
		reachableCount += n
	}

	now := time.Now()
	var candidates []probeTarget
	p.store.Visit(func(rec *PeerRecord) bool {
		if isUDPOnly(rec) {
			return true
		}
		cooldown := calculateProbeCooldownStats(rec.Stats.TotalProbes, rec.Stats.ConsecutiveFails, reachableCount)
		if now.Sub(rec.Stats.LastProbed) < cooldown {
			return true
		}
		tcpPorts := rec.TCPPorts
		if len(tcpPorts) == 0 && len(rec.UDPPorts) == 0 {
			tcpPorts = rec.Ports
		}
		candidates = append(candidates, probeTarget{
			ipv4:        rec.IPv4,
			ipv6:        rec.IPv6,
			tcpPorts:    tcpPorts,
			lastProbed:  rec.Stats.LastProbed,
			hash:        rec.Hash,
			unprobed:    rec.Stats.TotalProbes == 0,
			isFloodfill: rec.IsFloodfill,
		})
		return true
	})

	if len(candidates) == 0 {
		return 0
	}

	// Prioritize:
	// 1. Sparse bucket deficit: candidate in bucket with < 4 reachable peers prioritized
	// 2. Unprobed newcomers first
	// 3. Floodfills first
	// 4. Longest elapsed since last probe
	slices.SortFunc(candidates, func(a, b probeTarget) int {
		aBucketCount := reachableDist[a.hash[0]]
		bBucketCount := reachableDist[b.hash[0]]
		aDeficit := aBucketCount < 4
		bDeficit := bBucketCount < 4
		if aDeficit != bDeficit {
			if aDeficit {
				return -1
			}
			return 1
		}
		if aDeficit && aBucketCount != bBucketCount {
			return cmp.Compare(aBucketCount, bBucketCount)
		}

		if a.unprobed != b.unprobed {
			if a.unprobed {
				return -1
			}
			return 1
		}
		if a.isFloodfill != b.isFloodfill {
			if a.isFloodfill {
				return -1
			}
			return 1
		}
		return a.lastProbed.Compare(b.lastProbed)
	})
	if limit > 0 && len(candidates) > limit {
		candidates = candidates[:limit]
	}

	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	workers := min(p.workers, len(candidates))
	var successCount atomic.Int64

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(candidates) || ctx.Err() != nil {
					return
				}
				if p.limiter != nil {
					if err := p.limiter.Wait(ctx); err != nil {
						return
					}
				}
				target := &candidates[idx]
				success, rtt := p.probeEndpoints(ctx, target.ipv4, target.ipv6, target.tcpPorts)
				p.store.RecordProbeResult(target.hash, success, rtt)
				if success {
					successCount.Add(1)
				}
			}
		}()
	}

	wg.Wait()
	return int(successCount.Load())
}

func (p *Prober) probeEndpoints(ctx context.Context, ipv4, ipv6 []netip.Addr, tcpPorts []uint16) (bool, time.Duration) {
	if len(tcpPorts) > 0 {
		targets := probeTargets(ipv4, tcpPorts)
		if len(targets) == 0 {
			targets = probeTargets(ipv6, tcpPorts)
		}
		for _, target := range targets {
			if ctx.Err() != nil {
				return false, 0
			}
			rtt, err := p.probeDialer(ctx, "tcp", target)
			if err == nil {
				// Reject localhost / host-local bridge sockets that complete in < 5ms
				if rtt < 5*time.Millisecond {
					continue
				}
				return true, rtt
			}
		}
	}

	return false, 0
}

// ProbeSingle probes one peer and records the result. Peers that advertise only
// SSU2/UDP endpoints are left unchecked and report failure without a record.
func (p *Prober) ProbeSingle(ctx context.Context, hash foundation.Hash) (bool, time.Duration) {
	rec, ok := p.store.Get(hash)
	if !ok || isUDPOnly(&rec) {
		return false, 0
	}
	tcpPorts := rec.TCPPorts
	if len(tcpPorts) == 0 && len(rec.UDPPorts) == 0 {
		tcpPorts = rec.Ports
	}
	success, rtt := p.probeEndpoints(ctx, rec.IPv4, rec.IPv6, tcpPorts)
	p.store.RecordProbeResult(hash, success, rtt)
	return success, rtt
}

// CalculateProbeCooldown determines the cooldown duration before a peer can be probed again,
// applying exponential backoff for peers with repeated consecutive probe failures.
func CalculateProbeCooldown(rec PeerRecord, reachableCount int) time.Duration {
	return calculateProbeCooldownStats(rec.Stats.TotalProbes, rec.Stats.ConsecutiveFails, reachableCount)
}

func calculateProbeCooldownStats(totalProbes int64, consecutiveFails int, reachableCount int) time.Duration {
	if totalProbes == 0 {
		return 0
	}
	if consecutiveFails == 0 {
		return ProbeCooldownReachable
	}
	base := ProbeCooldownFailed
	if reachableCount < 1024 {
		base = 60 * time.Second // Rapid retry in expansion mode
	} else {
		base = 3 * time.Minute // Conservative backoff in maintenance mode
	}
	if consecutiveFails <= 1 {
		return base
	}
	shift := min(consecutiveFails-1, 5) // max 2^5 = 32x
	cooldown := base * time.Duration(1<<shift)
	return min(cooldown, ProbeCooldownMaxFailed)
}
