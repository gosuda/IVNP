//go:build e2e

package e2e_test

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

const (
	numFloodfills      = 6
	defaultFullRelays  = 14
	minFullRelays      = 6
	maxFullRelays      = 37
	numSpecialRelays   = 6 // VTLS-only, VQUIC-only, NTCP2+SSU2, Fallback, NonPQ(dns.quad9.net), Light
	numEdgeNodes       = 4 // DualHomed, OutboundOnlyClient, AppServer, AppClient
	numDaemons         = 2 // ivnpd-0 (default PQ), ivnpd-1 (INI 7,4 ML-KEM-1024)
	e2eEepsitePath     = "/e2e"
	e2eEepsiteResponse = "IVNP-E2E-EEPSITE-OK"
)

func parseFullRelays(t *testing.T) int {
	t.Helper()
	raw := os.Getenv("IVNP_E2E_FULL_RELAYS")
	if raw == "" {
		return defaultFullRelays
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		t.Fatalf("invalid IVNP_E2E_FULL_RELAYS=%q: %v", raw, err)
	}
	if parsed < minFullRelays || parsed > maxFullRelays {
		t.Fatalf("IVNP_E2E_FULL_RELAYS=%d out of range [%d, %d] (%d..%d total nodes)",
			parsed, minFullRelays, maxFullRelays,
			totalNodeCount(minFullRelays), totalNodeCount(maxFullRelays))
	}
	return parsed
}

func totalNodeCount(fullRelays int) int {
	return numFloodfills + fullRelays + numSpecialRelays + numEdgeNodes + numDaemons
}

func suiteContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	const cleanupHeadroom = 30 * time.Second
	if deadline, ok := t.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > cleanupHeadroom+15*time.Second {
			return context.WithDeadline(t.Context(), deadline.Add(-cleanupHeadroom))
		}
	}
	return context.WithTimeout(t.Context(), 5*time.Minute+30*time.Second)
}

func TestE2EFullMesh(t *testing.T) {
	startTime := time.Now()
	baseGoroutines := runtime.NumGoroutine()
	fullRelays := parseFullRelays(t)
	totalNodes := totalNodeCount(fullRelays)

	t.Logf("=== IVNP %d-Node ivnp_net (netId=105) Full-Feature E2E Suite ===", totalNodes)
	t.Logf("Topology: %d floodfills + %d full relays + %d specialized relays + %d edge nodes + %d real ivnpd daemons = %d nodes",
		numFloodfills, fullRelays, numSpecialRelays, numEdgeNodes, numDaemons, totalNodes)
	t.Logf("Subnet /16 restrictions: DISABLED (BucketSubnetQuota=0, IPRestriction=0, PeerAddressPolicyAny)")
	t.Logf("Baseline goroutines: %d", baseGoroutines)

	ctx, cancel := suiteContext(t)
	defer cancel()

	cluster := startE2ECluster(t, ctx, fullRelays)

	runPhase := func(name string, fn func(t *testing.T)) {
		if !t.Run(name, fn) {
			t.FailNow()
		}
	}

	runPhase("RouterInfoAndSNIv2Audit", func(t *testing.T) {
		cluster.auditRouterInfos(t)
	})
	runPhase("ClusterConvergence", func(t *testing.T) {
		cluster.waitConvergence(t, ctx)
	})
	runPhase("ActiveProbeFallback", func(t *testing.T) {
		verifyActiveProbeFallback(t, ctx, cluster)
	})
	runPhase("NonPQVeilHandshakes", func(t *testing.T) {
		verifyNonPQVeilHandshakes(t, ctx, cluster)
	})
	runPhase("CoreApplicationFeatures", func(t *testing.T) {
		verifyCoreApplicationFeatures(t, ctx, cluster)
	})
	runPhase("DaemonsEndToEnd", func(t *testing.T) {
		verifyDaemonsEndToEnd(t, ctx, cluster)
	})
	runPhase("ClusterMetricsAudit", func(t *testing.T) {
		cluster.auditMetrics(t, ctx)
	})
	runPhase("GracefulShutdownAndLeakCheck", func(t *testing.T) {
		cluster.shutdownAndCheckLeaks(t, baseGoroutines)
	})

	t.Logf("ALL %d-node ivnp_net E2E checks passed in %v", totalNodes, time.Since(startTime).Round(time.Millisecond))
}
