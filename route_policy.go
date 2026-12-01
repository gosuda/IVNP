package ivnp

import (
	"math"
	"time"

	"gosuda.org/ivnp/interfaces/destination"
)

type (
	// PathCandidateSnapshot describes one candidate route (a peer lease within
	// one network, or a member network within a MigrationDomain) presented to a
	// RoutePolicy for migration decisions.
	PathCandidateSnapshot = destination.PathCandidateSnapshot
	// RouteDecision is an opaque policy return value; its zero value keeps the
	// current route.
	RouteDecision = destination.RouteDecision
	// RoutePolicy evaluates whether active traffic should stay on current or
	// migrate to another ready candidate in candidates.
	RoutePolicy = destination.RoutePolicy
	// RoutePolicyFunc adapts a plain function to RoutePolicy.
	RoutePolicyFunc = destination.RoutePolicyFunc
)

// KeepCurrentRoute instructs the router to keep the current active route.
func KeepCurrentRoute() RouteDecision {
	return destination.KeepCurrentRoute()
}

// MigrateTo instructs the router to migrate to candidates[index]. Negative or
// out-of-bounds indices are ignored safely and treated as KeepCurrentRoute.
func MigrateTo(index int) RouteDecision {
	return destination.MigrateTo(index)
}

// MigrationDomain declares a Fail-Closed trust boundary spanning two or more
// bound networks over which a single stream connection may seamlessly roam.
// Grouping multiple anonymity overlays into one MigrationDomain is a
// same-trust-tier boundary with volume/timing correlation trade-offs if an
// active adversary induces failover.
type MigrationDomain struct {
	Name            string
	Networks        []string
	RequireRelayed  bool
	MinInboundHops  int
	MinOutboundHops int
	// Policy selects routes within this domain. Nil defaults to
	// BalancedRoutePolicy(DefaultBalancedRoutePolicyConfig()).
	Policy RoutePolicy
}

// BalancedRoutePolicyConfig tunes the default composite RTT+loss migration policy.
type BalancedRoutePolicyConfig struct {
	// Hysteresis is the minimum absolute score improvement required before
	// proactively migrating to a faster candidate. Must be >= 0 (default 25ms).
	Hysteresis time.Duration
	// MinImproveRatio is the minimum relative score improvement in [0, 1)
	// required before proactively migrating (default 0.25).
	MinImproveRatio float64
	// MaxLossRate caps candidate loss rate in [0, 1] for proactive upgrades
	// (default 0.05).
	MaxLossRate float64
	// FailoverLossRate triggers immediate failover when current loss exceeds
	// this threshold in [MaxLossRate, 1] (default 0.10).
	FailoverLossRate float64
}

// DefaultBalancedRoutePolicyConfig returns balanced migration thresholds:
// 25ms hysteresis, 25% minimum improvement, 5% max proactive loss, and 10%
// failover loss trigger.
func DefaultBalancedRoutePolicyConfig() BalancedRoutePolicyConfig {
	return BalancedRoutePolicyConfig{
		Hysteresis:       25 * time.Millisecond,
		MinImproveRatio:  0.25,
		MaxLossRate:      0.05,
		FailoverLossRate: 0.10,
	}
}

type validatableRoutePolicy interface {
	validatePolicy(field string) error
}

func validateRoutePolicy(field string, policy RoutePolicy) error {
	if policy == nil {
		return nil
	}
	if v, ok := policy.(validatableRoutePolicy); ok {
		return v.validatePolicy(field)
	}
	return nil
}

func invalidFloat(v float64) bool {
	return math.IsNaN(v) || math.IsInf(v, 0)
}

type balancedRoutePolicy struct {
	cfg BalancedRoutePolicyConfig
}

// BalancedRoutePolicy scores candidates by EWMARTT * (1 + 8*LossRate), blocking
// proactive migration onto lossy candidates, triggering immediate failover when
// !current.Healthy or current.LossRate > FailoverLossRate, and requiring both
// Hysteresis and MinImproveRatio before proactively upgrading.
func BalancedRoutePolicy(cfg BalancedRoutePolicyConfig) RoutePolicy {
	return balancedRoutePolicy{cfg: cfg}
}

func (p balancedRoutePolicy) validatePolicy(field string) error {
	if p.cfg.Hysteresis < 0 {
		return invalidConfig(field + ".Hysteresis")
	}
	if invalidFloat(p.cfg.MinImproveRatio) || p.cfg.MinImproveRatio < 0 || p.cfg.MinImproveRatio >= 1 {
		return invalidConfig(field + ".MinImproveRatio")
	}
	if invalidFloat(p.cfg.MaxLossRate) || p.cfg.MaxLossRate < 0 || p.cfg.MaxLossRate > 1 {
		return invalidConfig(field + ".MaxLossRate")
	}
	if invalidFloat(p.cfg.FailoverLossRate) || p.cfg.FailoverLossRate < p.cfg.MaxLossRate || p.cfg.FailoverLossRate > 1 {
		return invalidConfig(field + ".FailoverLossRate")
	}
	return nil
}

func balancedScore(c PathCandidateSnapshot) float64 {
	if c.Samples == 0 || c.EWMARTT <= 0 {
		return float64(time.Second) + float64(c.PreferenceIdx)*float64(time.Millisecond)
	}
	return float64(c.EWMARTT) * (1 + 8*c.LossRate)
}

func (p balancedRoutePolicy) SelectRoute(current PathCandidateSnapshot, candidates []PathCandidateSnapshot) RouteDecision {
	if !current.Healthy || current.LossRate > p.cfg.FailoverLossRate {
		return selectFailoverCandidate(candidates, balancedScore)
	}
	if current.Samples == 0 || current.EWMARTT <= 0 {
		return KeepCurrentRoute()
	}
	curScore := balancedScore(current)
	bestIdx := -1
	bestScore := curScore
	for i, cand := range candidates {
		if cand.Current || !cand.Ready || !cand.Healthy || cand.Samples == 0 || cand.EWMARTT <= 0 {
			continue
		}
		if cand.LossRate > p.cfg.MaxLossRate {
			continue
		}
		score := balancedScore(cand)
		diff := curScore - score
		if diff >= float64(p.cfg.Hysteresis) && diff/curScore >= p.cfg.MinImproveRatio && score < bestScore {
			bestIdx, bestScore = i, score
		}
	}
	if bestIdx >= 0 {
		return MigrateTo(bestIdx)
	}
	return KeepCurrentRoute()
}

type lowestLatencyRoutePolicy struct {
	hysteresis time.Duration
}

// LowestLatencyRoutePolicy favors the lowest EWMARTT among ready, healthy
// candidates with LossRate <= 0.08, requiring at least hysteresis improvement
// for proactive upgrades.
func LowestLatencyRoutePolicy(hysteresis time.Duration) RoutePolicy {
	return lowestLatencyRoutePolicy{hysteresis: hysteresis}
}

func (p lowestLatencyRoutePolicy) validatePolicy(field string) error {
	if p.hysteresis < 0 {
		return invalidConfig(field + ".Hysteresis")
	}
	return nil
}

func latencyScore(c PathCandidateSnapshot) float64 {
	if c.Samples == 0 || c.EWMARTT <= 0 {
		return float64(time.Second) + float64(c.PreferenceIdx)*float64(time.Millisecond)
	}
	return float64(c.EWMARTT)
}

func (p lowestLatencyRoutePolicy) SelectRoute(current PathCandidateSnapshot, candidates []PathCandidateSnapshot) RouteDecision {
	const maxLatencyPolicyLoss = 0.08
	if !current.Healthy || current.LossRate > maxLatencyPolicyLoss {
		return selectFailoverCandidate(candidates, latencyScore)
	}
	if current.Samples == 0 || current.EWMARTT <= 0 {
		return KeepCurrentRoute()
	}
	bestIdx := -1
	bestRTT := current.EWMARTT
	for i, cand := range candidates {
		if cand.Current || !cand.Ready || !cand.Healthy || cand.Samples == 0 || cand.EWMARTT <= 0 {
			continue
		}
		if cand.LossRate > maxLatencyPolicyLoss {
			continue
		}
		if current.EWMARTT-cand.EWMARTT >= p.hysteresis && cand.EWMARTT < bestRTT {
			bestIdx, bestRTT = i, cand.EWMARTT
		}
	}
	if bestIdx >= 0 {
		return MigrateTo(bestIdx)
	}
	return KeepCurrentRoute()
}

type preferNetworkOrderRoutePolicy struct {
	hysteresis time.Duration
}

// PreferNetworkOrderRoutePolicy strictly prefers lower PreferenceIdx (such as
// "lan" over "ivnp_net" on metered links) whenever the preferred candidate is
// Ready, Healthy, and has LossRate <= 0.03.
func PreferNetworkOrderRoutePolicy(hysteresis time.Duration) RoutePolicy {
	return preferNetworkOrderRoutePolicy{hysteresis: hysteresis}
}

func (p preferNetworkOrderRoutePolicy) validatePolicy(field string) error {
	if p.hysteresis < 0 {
		return invalidConfig(field + ".Hysteresis")
	}
	return nil
}

func orderScore(c PathCandidateSnapshot) float64 {
	return float64(c.PreferenceIdx)
}

func (p preferNetworkOrderRoutePolicy) SelectRoute(current PathCandidateSnapshot, candidates []PathCandidateSnapshot) RouteDecision {
	const maxPreferredLoss = 0.03
	if !current.Healthy {
		return selectFailoverCandidate(candidates, orderScore)
	}
	bestIdx := -1
	bestPref := current.PreferenceIdx
	for i, cand := range candidates {
		if cand.Current || !cand.Ready || !cand.Healthy {
			continue
		}
		if cand.LossRate > maxPreferredLoss {
			continue
		}
		if cand.PreferenceIdx < bestPref {
			bestIdx, bestPref = i, cand.PreferenceIdx
		}
	}
	if bestIdx >= 0 {
		return MigrateTo(bestIdx)
	}
	// Within the same preference tier, allow latency improvement beyond hysteresis.
	if current.Samples > 0 && current.EWMARTT > 0 {
		bestRTT := current.EWMARTT
		for i, cand := range candidates {
			if cand.Current || !cand.Ready || !cand.Healthy || cand.Samples == 0 || cand.EWMARTT <= 0 {
				continue
			}
			if cand.PreferenceIdx != current.PreferenceIdx || cand.LossRate > maxPreferredLoss {
				continue
			}
			if current.EWMARTT-cand.EWMARTT >= p.hysteresis && cand.EWMARTT < bestRTT {
				bestIdx, bestRTT = i, cand.EWMARTT
			}
		}
		if bestIdx >= 0 {
			return MigrateTo(bestIdx)
		}
	}
	return KeepCurrentRoute()
}

type failoverOnlyRoutePolicy struct{}

// FailoverOnlyRoutePolicy never migrates proactively for RTT; it switches only
// when the current route becomes unhealthy.
func FailoverOnlyRoutePolicy() RoutePolicy {
	return failoverOnlyRoutePolicy{}
}

func (failoverOnlyRoutePolicy) validatePolicy(string) error { return nil }

func (failoverOnlyRoutePolicy) SelectRoute(current PathCandidateSnapshot, candidates []PathCandidateSnapshot) RouteDecision {
	if current.Healthy {
		return KeepCurrentRoute()
	}
	return selectFailoverCandidate(candidates, orderScore)
}

func selectFailoverCandidate(candidates []PathCandidateSnapshot, scoreFn func(PathCandidateSnapshot) float64) RouteDecision {
	bestIdx := -1
	bestScore := math.Inf(1)
	for i, cand := range candidates {
		if cand.Current || !cand.Ready || !cand.Healthy {
			continue
		}
		score := scoreFn(cand)
		if bestIdx < 0 || score < bestScore {
			bestIdx, bestScore = i, score
		}
	}
	if bestIdx >= 0 {
		return MigrateTo(bestIdx)
	}
	for i, cand := range candidates {
		if cand.Current || !cand.Ready {
			continue
		}
		score := scoreFn(cand)
		if bestIdx < 0 || score < bestScore {
			bestIdx, bestScore = i, score
		}
	}
	if bestIdx >= 0 {
		return MigrateTo(bestIdx)
	}
	return KeepCurrentRoute()
}
