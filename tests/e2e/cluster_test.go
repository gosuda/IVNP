//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/veil"
)

type e2eNode struct {
	id         int
	role       string
	autoPinned bool
	dualVeil   bool
	router     *ivnp.Router
}

type daemonProc struct {
	id          int
	name        string
	cmd         *exec.Cmd
	dir         string
	samAddr     string
	httpProxy   string
	socks5Proxy string
	metricsURL  string
	webuiURL    string
	logBuf      *lockedBuffer
	waitDone    chan struct{}
	waitErr     error
}

func (d *daemonProc) hasExited() (bool, error) {
	select {
	case <-d.waitDone:
		return true, d.waitErr
	default:
		return false, nil
	}
}

func (d *daemonProc) killAndWait() {
	if d == nil || d.cmd == nil || d.cmd.Process == nil {
		return
	}
	select {
	case <-d.waitDone:
		return
	default:
		_ = d.cmd.Process.Kill()
		<-d.waitDone
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	// +checklocks:mu
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type e2eCluster struct {
	totalNodes int
	nodes      []*e2eNode
	fullRelays []*e2eNode
	seedRIs    [][]byte

	vtlsOnly       *e2eNode
	vquicOnly      *e2eNode
	legacyRelay    *e2eNode
	fallbackRelay  *e2eNode
	nonPQQuad9     *e2eNode
	lightRelay     *e2eNode
	dualHomed      *e2eNode
	outboundClient *e2eNode
	appServer      *e2eNode
	appClient      *e2eNode

	daemons []*daemonProc

	logger        *slog.Logger
	warnLogs      *lockedBuffer
	appServerLogs *lockedBuffer

	tcpFallbackAddr string
	tcpFallbackHits *atomic.Int64
	stopTCPOnce     sync.Once
	stopTCPFn       func()

	udpFallbackAddr string
	udpFallbackHits *atomic.Int64
	stopUDPOnce     sync.Once
	stopUDPFn       func()

	eepsiteB32      string
	stopEepsiteOnce sync.Once
	stopEepsiteFn   func()
}

func (c *e2eCluster) setEepsite(b32 string, stopFn func()) {
	c.eepsiteB32 = b32
	c.stopEepsiteFn = stopFn
}

func (c *e2eCluster) stopEepsite() {
	c.stopEepsiteOnce.Do(func() {
		if c.stopEepsiteFn != nil {
			c.stopEepsiteFn()
		}
	})
}

func (c *e2eCluster) stopFallbacks() {
	c.stopTCPOnce.Do(func() {
		if c.stopTCPFn != nil {
			c.stopTCPFn()
		}
	})
	c.stopUDPOnce.Do(func() {
		if c.stopUDPFn != nil {
			c.stopUDPFn()
		}
	})
}

func (c *e2eCluster) cleanupSafetyNet() {
	c.stopEepsite()
	c.stopFallbacks()
	for _, d := range c.daemons {
		d.killAndWait()
	}
	for _, n := range c.nodes {
		if n != nil && n.router != nil {
			_ = n.router.Close()
			n.router = nil
		}
	}
}

func buildIVNPDBinary(t testing.TB, ctx context.Context, outDir string) string {
	t.Helper()
	binName := "ivnpd"
	if runtime.GOOS == "windows" {
		binName = "ivnpd.exe"
	}
	binPath := filepath.Join(outDir, binName)
	cmd := exec.CommandContext(ctx, "go", "build", "-o", binPath, "gosuda.org/ivnp/cmd/ivnpd")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build gosuda.org/ivnp/cmd/ivnpd: %v\n%s", err, string(out))
	}
	return binPath
}

func startE2ECluster(t *testing.T, ctx context.Context, fullRelays int) *e2eCluster {
	t.Helper()

	workDir := t.TempDir()
	warnLogs := &lockedBuffer{}
	appServerLogs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(warnLogs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	appServerLogger := slog.New(slog.NewTextHandler(appServerLogs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cluster := &e2eCluster{
		totalNodes:    totalNodeCount(fullRelays),
		nodes:         make([]*e2eNode, 0, totalNodeCount(fullRelays)-numDaemons),
		fullRelays:    make([]*e2eNode, 0, fullRelays),
		logger:        logger,
		warnLogs:      warnLogs,
		appServerLogs: appServerLogs,
	}
	t.Cleanup(cluster.cleanupSafetyNet)

	ivnpdBin := buildIVNPDBinary(t, ctx, filepath.Join(workDir, "bin"))

	var err error
	cluster.tcpFallbackAddr, cluster.tcpFallbackHits, cluster.stopTCPFn, err = startMockTCPFallback()
	if err != nil {
		t.Fatalf("start mock TCP fallback: %v", err)
	}
	cluster.udpFallbackAddr, cluster.udpFallbackHits, cluster.stopUDPFn, err = startMockUDPFallback()
	if err != nil {
		t.Fatalf("start mock UDP fallback: %v", err)
	}

	zero := netip.MustParseAddrPort("127.0.0.1:0")
	commonIVNPOpts := func(extra ...ivnp.NetworkOption) []ivnp.NetworkOption {
		opts := []ivnp.NetworkOption{
			ivnp.WithListen(zero),
			ivnp.WithAdvertise(zero),
			ivnp.WithDisableReseed(),
			ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny),
			ivnp.WithBucketSubnetQuota(0),
			ivnp.WithIPRestriction(0),
			ivnp.WithNetDBConfig(ivnp.NetDBConfig{
				DisableBucketSubnetQuota:  true,
				MinRouters:                4,
				RouterInfoFloodfillK:      3,
				LeaseSetFloodfillK:        3,
				ExplorationBootstrapDelay: 250 * time.Millisecond,
				ExplorationSteadyDelay:    2 * time.Second,
			}),
			ivnp.WithTunnelTiming(2*time.Second, 5*time.Second, 2),
		}
		return append(opts, extra...)
	}

	nextID := 0
	addNode := func(role string, autoPinned, dualVeil bool, r *ivnp.Router) *e2eNode {
		n := &e2eNode{
			id:         nextID,
			role:       role,
			autoPinned: autoPinned,
			dualVeil:   dualVeil,
			router:     r,
		}
		nextID++
		cluster.nodes = append(cluster.nodes, n)
		return n
	}

	// Launch floodfills first so all other nodes receive signed seed RouterInfos.
	t.Logf("Starting %d floodfills...", numFloodfills)
	seedRIs := make([][]byte, 0, numFloodfills)
	floodfills := make([]*e2eNode, 0, numFloodfills)
	for i := 0; i < numFloodfills; i++ {
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationContributor),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start floodfill %d: %v", i, err)
		}
		node := addNode("floodfill", true, true, r)
		ri, err := r.ExportLocalRouterInfo(ivnp.NetworkNameIVNP)
		if err != nil {
			t.Fatalf("export floodfill %d RI: %v", i, err)
		}
		seedRIs = append(seedRIs, ri)
		floodfills = append(floodfills, node)
	}
	cluster.seedRIs = seedRIs
	for i := 0; i < numFloodfills; i++ {
		for j := 0; j < numFloodfills; j++ {
			if i == j {
				continue
			}
			if _, err := floodfills[i].router.ImportRouterInfo(ctx, ivnp.NetworkNameIVNP, seedRIs[j]); err != nil {
				t.Fatalf("floodfill %d import %d: %v", i, j, err)
			}
		}
	}

	seedDir := filepath.Join(workDir, "seeds")
	if err := os.MkdirAll(seedDir, 0o700); err != nil {
		t.Fatalf("mkdir seeds: %v", err)
	}
	seedFiles := make([]string, 0, numFloodfills)
	for i, ri := range seedRIs {
		p := filepath.Join(seedDir, fmt.Sprintf("ff-%d.dat", i))
		if err := os.WriteFile(p, ri, 0o600); err != nil {
			t.Fatalf("write seed %d: %v", i, err)
		}
		seedFiles = append(seedFiles, p)
	}

	t.Logf("Starting %d full relays, %d specialized relays, %d edge nodes, and %d ivnpd daemons...",
		fullRelays, numSpecialRelays, numEdgeNodes, numDaemons)

	for i := 0; i < fullRelays; i++ {
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationWarm),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start full relay %d: %v", i, err)
		}
		cluster.fullRelays = append(cluster.fullRelays, addNode("relay-full", true, true, r))
	}

	// Specialized relay 1: VTLS-only relay (auto-pinned SNI v2).
	{
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationWarm),
			ivnp.WithDisableNTCP2(),
			ivnp.WithDisableSSU2(),
			ivnp.WithDisableVQUIC(),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start vtls-only relay: %v", err)
		}
		cluster.vtlsOnly = addNode("relay-vtls-only", true, false, r)
	}

	// Specialized relay 2: VQUIC-only relay (auto-pinned SNI v2).
	{
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationWarm),
			ivnp.WithDisableNTCP2(),
			ivnp.WithDisableSSU2(),
			ivnp.WithDisableVTLS(),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start vquic-only relay: %v", err)
		}
		cluster.vquicOnly = addNode("relay-vquic-only", true, false, r)
	}

	// Specialized relay 3: Legacy NTCP2+SSU2-only relay.
	{
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationWarm),
			ivnp.WithDisableVTLS(),
			ivnp.WithDisableVQUIC(),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start legacy relay: %v", err)
		}
		cluster.legacyRelay = addNode("relay-legacy", false, false, r)
	}

	// Specialized relay 4: Active-probe fallback relay (explicit local TCP + UDP targets).
	{
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationWarm),
			ivnp.WithVTLS(ivnp.VeilTransportConfig{
				TransportConfig: ivnp.TransportConfig{Enabled: true, Bind: zero, Advertised: zero},
				SNIs:            []string{"fonts.gstatic.com"},
				FallbackAddr:    cluster.tcpFallbackAddr,
			}),
			ivnp.WithVQUIC(ivnp.VeilTransportConfig{
				TransportConfig: ivnp.TransportConfig{Enabled: true, Bind: zero, Advertised: zero},
				SNIs:            []string{"fonts.gstatic.com"},
				FallbackAddr:    cluster.udpFallbackAddr,
			}),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start fallback relay: %v", err)
		}
		cluster.fallbackRelay = addNode("relay-fallback", false, true, r)
	}

	// Specialized relay 5: Non-PQ Veil relay pinned explicitly to dns.quad9.net (FlagServerPQ == false).
	{
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationWarm),
			ivnp.WithDisableNTCP2(),
			ivnp.WithDisableSSU2(),
			ivnp.WithVTLS(ivnp.VeilTransportConfig{
				TransportConfig: ivnp.TransportConfig{Enabled: true, Bind: zero, Advertised: zero},
				SNIs:            []string{"dns.quad9.net"},
				DisableAutoPin:  true,
			}),
			ivnp.WithVQUIC(ivnp.VeilTransportConfig{
				TransportConfig: ivnp.TransportConfig{Enabled: true, Bind: zero, Advertised: zero},
				SNIs:            []string{"dns.quad9.net"},
				DisableAutoPin:  true,
			}),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start non-pq quad9 relay: %v", err)
		}
		cluster.nonPQQuad9 = addNode("relay-nonpq-quad9", false, true, r)
	}

	// Specialized relay 6: ParticipationLight transit relay.
	{
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationLight),
			ivnp.WithTransitLimits(ivnp.TransitLimits{MaxTunnels: 16, MaxBandwidthBytesS: 4 << 20}),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start light relay: %v", err)
		}
		cluster.lightRelay = addNode("relay-light", true, true, r)
	}

	// Edge node 1: Dual-homed (ivnp_net netId=105 + public i2p netId=2) with SharedPorts.
	{
		ivnpNet := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationOnDemand),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		pubNet := ivnp.I2PNetwork(
			ivnp.WithDisableReseed(),
			ivnp.WithOutboundOnly(),
			ivnp.WithParticipation(ivnp.ParticipationOnDemand),
		)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(ivnpNet, pubNet).With(
			ivnp.WithSharedPorts(),
			ivnp.WithLogger(logger),
		))
		if err != nil {
			t.Fatalf("start dual-homed edge node: %v", err)
		}
		cluster.dualHomed = addNode("edge-dual-homed", true, true, r)
	}

	// Edge node 2: Outbound-only client mode (zero listeners).
	{
		netCfg := ivnp.IVNPNetwork(
			ivnp.WithDisableReseed(),
			ivnp.WithOutboundOnly(),
			ivnp.WithParticipation(ivnp.ParticipationClient),
			ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny),
			ivnp.WithBucketSubnetQuota(0),
			ivnp.WithIPRestriction(0),
			ivnp.WithNetDBConfig(ivnp.NetDBConfig{
				DisableBucketSubnetQuota:  true,
				MinRouters:                4,
				RouterInfoFloodfillK:      3,
				LeaseSetFloodfillK:        3,
				ExplorationBootstrapDelay: 250 * time.Millisecond,
				ExplorationSteadyDelay:    2 * time.Second,
			}),
			ivnp.WithTunnelTiming(2*time.Second, 5*time.Second, 2),
			ivnp.WithPeerSeeds(seedRIs...),
		)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start outbound-only client: %v", err)
		}
		cluster.outboundClient = addNode("edge-outbound-client", false, false, r)
	}

	// Edge node 3: Application server node.
	{
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationOnDemand),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(appServerLogger)))
		if err != nil {
			t.Fatalf("start app-server edge node: %v", err)
		}
		cluster.appServer = addNode("edge-app-server", true, true, r)
	}

	// Edge node 4: Application client node.
	{
		netCfg := ivnp.IVNPNetwork(commonIVNPOpts(
			ivnp.WithParticipation(ivnp.ParticipationOnDemand),
			ivnp.WithPeerSeeds(seedRIs...),
		)...)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("start app-client edge node: %v", err)
		}
		cluster.appClient = addNode("edge-app-client", true, true, r)
	}

	// Real ivnpd daemon binaries.
	d0, err := startDaemon(ctx, nextID, "ivnpd-0-default-pq", ivnpdBin, filepath.Join(workDir, "ivnpd-0"), seedFiles, "", true)
	if err != nil {
		t.Fatalf("start ivnpd-0: %v", err)
	}
	nextID++
	cluster.daemons = append(cluster.daemons, d0)

	d1, err := startDaemon(ctx, nextID, "ivnpd-1-mlkem1024", ivnpdBin, filepath.Join(workDir, "ivnpd-1"), seedFiles, "7,4", false)
	if err != nil {
		t.Fatalf("start ivnpd-1: %v", err)
	}
	cluster.daemons = append(cluster.daemons, d1)

	return cluster
}

func parseRIOptions(raw []byte) (map[string]map[string]string, error) {
	ri, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[string]map[string]string)
	addrs := ri.Addresses()
	for {
		addr, ok, iterErr := addrs.Next()
		if iterErr != nil {
			return nil, iterErr
		}
		if !ok {
			break
		}
		style := string(addr.TransportStyle)
		opts := make(map[string]string)
		it := addr.Options.Iterator()
		for {
			k, v, more, mErr := it.Next()
			if mErr != nil {
				return nil, mErr
			}
			if !more {
				break
			}
			opts[string(k)] = string(v)
		}
		out[style] = opts
	}
	return out, nil
}

func (c *e2eCluster) auditRouterInfos(t *testing.T) {
	t.Helper()

	wantDV := strconv.Itoa(int(veil.SNIDBVersion))
	retiredSlots := []uint16{1, 9, 12, 30, 39}
	providerCounts := make(map[string]int)
	classCounts := make(map[string]int)
	autoPinnedCount := 0

	for _, n := range c.nodes {
		raw, err := n.router.ExportLocalRouterInfo(ivnp.NetworkNameIVNP)
		if err != nil {
			t.Fatalf("node %d (%s) export RI: %v", n.id, n.role, err)
		}
		optsByStyle, err := parseRIOptions(raw)
		if err != nil {
			t.Fatalf("node %d (%s) parse RI: %v", n.id, n.role, err)
		}

		if n == c.outboundClient {
			addrs, err := n.router.ListenAddrs(ivnp.NetworkNameIVNP)
			if err != nil {
				t.Fatalf("outbound-only client ListenAddrs: %v", err)
			}
			if len(addrs) != 0 {
				t.Fatalf("outbound-only client has %d listening addrs, want 0", len(addrs))
			}
			continue
		}

		if n == c.dualHomed {
			pubRaw, err := n.router.ExportLocalRouterInfo(ivnp.NetworkNamePublicI2P)
			if err != nil {
				t.Fatalf("dual-homed export public RI: %v", err)
			}
			if bytes.Contains(pubRaw, []byte("VTLS")) || bytes.Contains(pubRaw, []byte("VQUIC")) {
				t.Fatalf("dual-homed public netId=2 RouterInfo leaked VTLS/VQUIC metadata")
			}
		}

		// Non-PQ dns.quad9.net relay publishes pq="1" (implementation capability) with sni="dns.quad9.net",
		// while per-handshake negotiation enforces FlagServerPQ == false -> X25519 (verified in NonPQVeilHandshakes).
		if n == c.nonPQQuad9 {
			for _, st := range []string{"VTLS", "VQUIC"} {
				o := optsByStyle[st]
				if o == nil {
					t.Fatalf("non-pq quad9 node missing %s address", st)
				}
				if o["sni"] != "dns.quad9.net" {
					t.Fatalf("non-pq quad9 %s sni=%q, want dns.quad9.net", st, o["sni"])
				}
				if o["pq"] != "1" {
					t.Fatalf("non-pq quad9 missing pq=1 capability hint on %s: %+v", st, o)
				}
				if o["v"] != "2" {
					t.Fatalf("non-pq quad9 %s v=%q, want 2", st, o["v"])
				}
			}
			continue
		}

		if !n.autoPinned {
			continue
		}
		autoPinnedCount++
		if n.dualVeil {
			auditDualVeilAutoPin(t, n, optsByStyle, wantDV, retiredSlots, providerCounts, classCounts)
			continue
		}
		auditSingleVeilAutoPin(t, n, optsByStyle, wantDV, retiredSlots)
	}

	t.Logf("Audited %d auto-pinned nodes: 100%% dv=%s, 100%% pq=1, 100%% VTLS==VQUIC unified sc/sb, 0 retired slots",
		autoPinnedCount, wantDV)
	t.Logf("Provider distribution across dual-stack auto-pinned nodes: %s", formatSortedMap(providerCounts))
	t.Logf("Class mask distribution: %s", formatSortedMap(classCounts))
	if len(providerCounts) < 3 {
		t.Fatalf("insufficient provider diversity across %d auto-pinned nodes: %v", autoPinnedCount, providerCounts)
	}
}

func auditDualVeilAutoPin(t *testing.T, n *e2eNode, optsByStyle map[string]map[string]string, wantDV string, retiredSlots []uint16, providerCounts, classCounts map[string]int) {
	t.Helper()
	vo := optsByStyle["VTLS"]
	qo := optsByStyle["VQUIC"]
	if vo == nil || qo == nil {
		t.Fatalf("node %d (%s) missing VTLS or VQUIC address: %+v", n.id, n.role, optsByStyle)
	}
	if vo["dv"] != wantDV || qo["dv"] != wantDV {
		t.Fatalf("node %d dv mismatch: vtls=%q vquic=%q want %q", n.id, vo["dv"], qo["dv"], wantDV)
	}
	if vo["pq"] != "1" || qo["pq"] != "1" {
		t.Fatalf("node %d expected pq=1 on VTLS and VQUIC: vtls=%+v vquic=%+v", n.id, vo, qo)
	}
	if vo["v"] != "2" || qo["v"] != "2" {
		t.Fatalf("node %d expected v=2 on VTLS and VQUIC: vtls=%q vquic=%q", n.id, vo["v"], qo["v"])
	}
	samePolicy := vo["sc"] != "" && vo["sb"] != "" && vo["sc"] == qo["sc"] && vo["sb"] == qo["sb"] && vo["sni"] == qo["sni"]
	if !samePolicy {
		t.Fatalf("node %d VTLS/VQUIC auto-pin diverged: vtls=(sc=%q sb=%q sni=%q) vquic=(sc=%q sb=%q sni=%q)",
			n.id, vo["sc"], vo["sb"], vo["sni"], qo["sc"], qo["sb"], qo["sni"])
	}
	if no := optsByStyle["NTCP2"]; no != nil && no["port"] != vo["port"] {
		t.Fatalf("node %d TCP port not shared: VTLS=%q NTCP2=%q", n.id, vo["port"], no["port"])
	}
	if so := optsByStyle["SSU2"]; so != nil && so["port"] != qo["port"] {
		t.Fatalf("node %d UDP port not shared: VQUIC=%q SSU2=%q", n.id, qo["port"], so["port"])
	}
	bs, err := veil.ParseSNISlotBitset(vo["sb"])
	if err != nil {
		t.Fatalf("node %d parse sb %q: %v", n.id, vo["sb"], err)
	}
	for _, retired := range retiredSlots {
		if bs.Has(retired) {
			t.Fatalf("node %d advertised retired slot %d (sb=%q)", n.id, retired, vo["sb"])
		}
	}
	for _, tcpOnly := range []uint16{13, 15, 33, 35, 37, 46} {
		if bs.Has(tcpOnly) {
			t.Fatalf("node %d dual-stack auto-pin selected TCP-only slot %d (sb=%q)", n.id, tcpOnly, vo["sb"])
		}
	}
	classCounts[vo["sc"]]++
	for slot := uint16(0); slot < 128; slot++ {
		if !bs.Has(slot) {
			continue
		}
		if prof, ok := veil.LookupSNISlot(slot); ok {
			providerCounts[providerName(prof.Provider)]++
			break
		}
	}
}

func auditSingleVeilAutoPin(t *testing.T, n *e2eNode, optsByStyle map[string]map[string]string, wantDV string, retiredSlots []uint16) {
	t.Helper()
	st := "VTLS"
	if n.role == "relay-vquic-only" {
		st = "VQUIC"
	}
	o := optsByStyle[st]
	valid := o != nil && o["dv"] == wantDV && o["pq"] == "1" && o["v"] == "2" && o["sb"] != ""
	if !valid {
		t.Fatalf("node %d (%s) invalid %s options: %+v", n.id, n.role, st, o)
	}
	bs, err := veil.ParseSNISlotBitset(o["sb"])
	if err != nil {
		t.Fatalf("node %d parse sb: %v", n.id, err)
	}
	for _, retired := range retiredSlots {
		if bs.Has(retired) {
			t.Fatalf("node %d advertised retired slot %d", n.id, retired)
		}
	}
	if st == "VQUIC" {
		for _, tcpOnly := range []uint16{13, 15, 33, 35, 37, 46} {
			if bs.Has(tcpOnly) {
				t.Fatalf("node %d VQUIC-only auto-pin selected TCP-only slot %d", n.id, tcpOnly)
			}
		}
	}
}

func providerName(p veil.SNIProviderMask) string {
	switch p {
	case veil.SNIProviderApple:
		return "apple"
	case veil.SNIProviderMicrosoft:
		return "microsoft"
	case veil.SNIProviderGoogle:
		return "google"
	case veil.SNIProviderCloudflare:
		return "cloudflare"
	case veil.SNIProviderFastly:
		return "fastly"
	case veil.SNIProviderAWSVendor:
		return "aws-vendor"
	case veil.SNIProviderOSS:
		return "oss"
	default:
		return fmt.Sprintf("0x%x", uint16(p))
	}
}

func formatSortedMap(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

func (c *e2eCluster) waitConvergence(t *testing.T, ctx context.Context) {
	t.Helper()

	readyCtx, cancelReady := context.WithTimeout(ctx, 60*time.Second)
	defer cancelReady()
	var wg sync.WaitGroup
	errCh := make(chan error, len(c.nodes))
	for _, n := range c.nodes {
		wg.Add(1)
		go func(node *e2eNode) {
			defer wg.Done()
			if err := node.router.WaitReadyNetwork(readyCtx, ivnp.NetworkNameIVNP); err != nil {
				errCh <- fmt.Errorf("node %d (%s) WaitReady: %w", node.id, node.role, err)
			}
		}(n)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("router readiness failed: %v", err)
	}

	// Outbound-only client does not publish a RouterInfo, so publishedRIs = totalNodes - 1.
	// Require 24 routers for >=32-node meshes (scaled proportionally down to 18 for 24-node meshes)
	// and at least 16 routers on each ivnpd daemon to prove /16 subnet limits are lifted.
	publishedRIs := c.totalNodes - 1
	wantMinRouters := uint64(min(24, publishedRIs*4/5))
	wantDaemonRouters := uint64(min(16, publishedRIs*2/3))

	deadline := time.Now().Add(75 * time.Second)
	httpClient := &http.Client{Timeout: 3 * time.Second}
	defer httpClient.CloseIdleConnections()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		minRouters := uint64(9999)
		maxRouters := uint64(0)
		minFF := uint64(9999)
		totalActiveTunnels := uint64(0)
		for _, n := range c.nodes {
			snap, err := n.router.Metrics(ivnp.NetworkNameIVNP)
			if err != nil {
				t.Fatalf("node %d metrics: %v", n.id, err)
			}
			minRouters = min(minRouters, snap.NetDB.Routers)
			maxRouters = max(maxRouters, snap.NetDB.Routers)
			minFF = min(minFF, snap.NetDB.Floodfills)
			totalActiveTunnels += snap.Tunnel.Active
		}

		daemonsReady := true
		daemonRouters := make([]uint64, len(c.daemons))
		for i, d := range c.daemons {
			if exited, exitErr := d.hasExited(); exited {
				t.Fatalf("%s exited prematurely during convergence (err=%v)\nlogs:\n%s", d.name, exitErr, d.logBuf.String())
			}
			status, err := httpGetStatus(ctx, httpClient, d.metricsURL+"/readyz")
			if err != nil || status != http.StatusOK {
				daemonsReady = false
				continue
			}
			metricsBody, err := fetchString(ctx, httpClient, d.metricsURL+"/metrics")
			if err != nil {
				daemonsReady = false
				continue
			}
			daemonRouters[i] = parsePromMetric(metricsBody, "ivnp_netdb_routers")
			if daemonRouters[i] < wantDaemonRouters {
				daemonsReady = false
			}
		}

		converged := minRouters >= wantMinRouters && minFF >= numFloodfills-1 && daemonsReady
		if converged {
			t.Logf("Converged! Embedded NetDB routers: min=%d max=%d, minFloodfills=%d, activeTunnels=%d, ivnpd routers=%v",
				minRouters, maxRouters, minFF, totalActiveTunnels, daemonRouters)
			return
		}
		if time.Now().After(deadline) {
			for _, d := range c.daemons {
				t.Logf("--- %s stderr/stdout ---\n%s", d.name, d.logBuf.String())
			}
			t.Fatalf("convergence timeout: minRouters=%d (want>=%d) maxRouters=%d minFF=%d daemonsReady=%t daemonRouters=%v (want>=%d)",
				minRouters, wantMinRouters, maxRouters, minFF, daemonsReady, daemonRouters, wantDaemonRouters)
		}

		select {
		case <-ctx.Done():
			t.Fatalf("convergence canceled: %v", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (c *e2eCluster) auditMetrics(t *testing.T, ctx context.Context) {
	t.Helper()

	var (
		sumVTLSx25519, sumVTLSpq                            uint64
		sumVQUICx25519, sumVQUICpq                          uint64
		sumGarlicSentX, sumGarlicSent768, sumGarlicSent1024 uint64
		sumGarlicRecvX, sumGarlicRecv768, sumGarlicRecv1024 uint64
		sumParticipatingForwarded                           uint64
		sumPanics                                           uint64
	)

	for _, n := range c.nodes {
		s, err := n.router.Metrics(ivnp.NetworkNameIVNP)
		if err != nil {
			t.Fatalf("node %d metrics: %v", n.id, err)
		}
		sumVTLSx25519 += s.Transport.VTLSHandshakeX25519
		sumVTLSpq += s.Transport.VTLSHandshakeX25519MLKEM768
		sumVQUICx25519 += s.Transport.VQUICHandshakeX25519
		sumVQUICpq += s.Transport.VQUICHandshakeX25519MLKEM768
		sumGarlicSentX += s.Garlic.NewSessionSentX25519
		sumGarlicSent768 += s.Garlic.NewSessionSentMLKEM768
		sumGarlicSent1024 += s.Garlic.NewSessionSentMLKEM1024
		sumGarlicRecvX += s.Garlic.NewSessionReceivedX25519
		sumGarlicRecv768 += s.Garlic.NewSessionReceivedMLKEM768
		sumGarlicRecv1024 += s.Garlic.NewSessionReceivedMLKEM1024
		sumParticipatingForwarded += s.Tunnel.ParticipatingForwarded
		sumPanics += s.Lifecycle.IngressRecoveredPanics
	}

	httpClient := &http.Client{Timeout: 5 * time.Second}
	defer httpClient.CloseIdleConnections()
	for _, d := range c.daemons {
		body, err := fetchString(ctx, httpClient, d.metricsURL+"/metrics")
		if err != nil {
			t.Fatalf("%s /metrics: %v", d.name, err)
		}
		sumVTLSx25519 += parsePromMetric(body, "ivnp_transport_vtls_handshake_x25519_total")
		sumVTLSpq += parsePromMetric(body, "ivnp_transport_vtls_handshake_x25519mlkem768_total")
		sumVQUICx25519 += parsePromMetric(body, "ivnp_transport_vquic_handshake_x25519_total")
		sumVQUICpq += parsePromMetric(body, "ivnp_transport_vquic_handshake_x25519mlkem768_total")
		sumGarlicSentX += parsePromMetric(body, "ivnp_garlic_ecies_new_session_sent_x25519_total")
		sumGarlicSent768 += parsePromMetric(body, "ivnp_garlic_ecies_new_session_sent_mlkem768_total")
		sumGarlicSent1024 += parsePromMetric(body, "ivnp_garlic_ecies_new_session_sent_mlkem1024_total")
		sumGarlicRecvX += parsePromMetric(body, "ivnp_garlic_ecies_new_session_received_x25519_total")
		sumGarlicRecv768 += parsePromMetric(body, "ivnp_garlic_ecies_new_session_received_mlkem768_total")
		sumGarlicRecv1024 += parsePromMetric(body, "ivnp_garlic_ecies_new_session_received_mlkem1024_total")
		sumParticipatingForwarded += parsePromMetric(body, "ivnp_tunnel_participating_forwarded_total")
		sumPanics += parsePromMetric(body, "ivnp_ingress_recovered_panics_total")
	}

	t.Logf("Cluster totals across all %d nodes:", c.totalNodes)
	t.Logf("  VTLS  handshakes: X25519MLKEM768=%d, X25519=%d", sumVTLSpq, sumVTLSx25519)
	t.Logf("  VQUIC handshakes: X25519MLKEM768=%d, X25519=%d", sumVQUICpq, sumVQUICx25519)
	t.Logf("  Garlic NS sent:   MLKEM768=%d, MLKEM1024=%d, X25519=%d", sumGarlicSent768, sumGarlicSent1024, sumGarlicSentX)
	t.Logf("  Garlic NS recv:   MLKEM768=%d, MLKEM1024=%d, X25519=%d", sumGarlicRecv768, sumGarlicRecv1024, sumGarlicRecvX)
	t.Logf("  Transit forwarded cells: %d, Recovered panics: %d", sumParticipatingForwarded, sumPanics)

	if sumPanics != 0 {
		t.Fatalf("recovered %d panics across cluster", sumPanics)
	}
	if sumVTLSpq == 0 {
		t.Fatal("cluster VTLS X25519MLKEM768 handshakes == 0")
	}
	if sumVQUICpq == 0 {
		t.Fatal("cluster VQUIC X25519MLKEM768 handshakes == 0")
	}
	if sumVTLSx25519 == 0 || sumVQUICx25519 == 0 {
		t.Fatalf("cluster X25519 non-PQ handshakes missing: vtls=%d vquic=%d", sumVTLSx25519, sumVQUICx25519)
	}
	if sumGarlicSent768 == 0 || sumGarlicRecv768 == 0 {
		t.Fatal("cluster Garlic ML-KEM-768 counters == 0")
	}
	if sumGarlicSent1024 == 0 || sumGarlicRecv1024 == 0 {
		t.Fatal("cluster Garlic ML-KEM-1024 counters == 0")
	}
	if sumGarlicSentX == 0 || sumGarlicRecvX == 0 {
		t.Fatal("cluster Garlic X25519 (unbound raw) counters == 0")
	}
	if sumParticipatingForwarded == 0 {
		t.Fatal("cluster participating transit forwarding == 0")
	}
}

func (c *e2eCluster) shutdownAndCheckLeaks(t *testing.T, baseGoroutines int) {
	t.Helper()

	c.stopEepsite()
	c.stopFallbacks()

	// Stop ivnpd daemons cleanly (SIGTERM on Unix, Kill on Windows).
	for _, d := range c.daemons {
		expectClean, err := stopDaemonGraceful(d.cmd.Process)
		if err != nil {
			t.Fatalf("stop %s: %v", d.name, err)
		}
		timer := time.NewTimer(15 * time.Second)
		select {
		case <-d.waitDone:
			timer.Stop()
			if expectClean && d.waitErr != nil {
				t.Fatalf("%s exit error: %v\nlogs:\n%s", d.name, d.waitErr, d.logBuf.String())
			}
		case <-timer.C:
			d.killAndWait()
			t.Fatalf("%s did not exit within 15s", d.name)
		}
		if logs := strings.TrimSpace(d.logBuf.String()); logs != "" {
			lines := strings.Split(logs, "\n")
			t.Logf("%s exited cleanly; WARN/ERROR log lines: %d", d.name, len(lines))
			for i := 0; i < min(len(lines), 8); i++ {
				t.Logf("  [%s] %s", d.name, lines[i])
			}
		} else {
			t.Logf("%s exited cleanly with 0 WARN/ERROR logs", d.name)
		}
	}

	// Exercise bounded Drain on one full relay before parallel Close across all embedded routers.
	if len(c.fullRelays) > 0 {
		drainCtx, cancelDrain := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_ = c.fullRelays[0].router.Drain(drainCtx)
		cancelDrain()
	}

	var wg sync.WaitGroup
	closeErrCh := make(chan error, len(c.nodes))
	for _, n := range c.nodes {
		wg.Add(1)
		go func(node *e2eNode) {
			defer wg.Done()
			if err := node.router.Close(); err != nil {
				closeErrCh <- fmt.Errorf("close node %d (%s): %w", node.id, node.role, err)
			}
			node.router = nil
		}(n)
	}
	wg.Wait()
	close(closeErrCh)
	var closeErrs []error
	for err := range closeErrCh {
		closeErrs = append(closeErrs, err)
	}
	if err := errors.Join(closeErrs...); err != nil {
		t.Fatalf("router close errors: %v", err)
	}

	// Audit real embedded router WARN/ERROR log lines (excluding expected loopback non-443 hint).
	if warnText := strings.TrimSpace(c.warnLogs.String()); warnText != "" {
		var realWarns []string
		for _, line := range strings.Split(warnText, "\n") {
			if strings.Contains(line, "Veil transport using non-standard port") {
				continue
			}
			realWarns = append(realWarns, line)
		}
		t.Logf("Embedded router WARN/ERROR lines (excluding non-443 port hint): %d", len(realWarns))
		for i := 0; i < min(len(realWarns), 25); i++ {
			t.Logf("  [warn] %s", realWarns[i])
		}
		if len(realWarns) > 25 {
			t.Logf("  ... (%d more lines)", len(realWarns)-25)
		}
	} else {
		t.Log("Embedded router WARN/ERROR lines: 0")
	}

	// Wait for idle runtime goroutines to settle and verify count returns near baseline.
	deadline := time.Now().Add(10 * time.Second)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		runtime.GC()
		cur := runtime.NumGoroutine()
		if cur <= baseGoroutines+6 {
			t.Logf("All %d nodes closed cleanly; goroutines: baseline=%d final=%d", c.totalNodes, baseGoroutines, cur)
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 256*1024)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutine leak after closing %d embedded routers: baseline=%d final=%d\n%s",
				len(c.nodes), baseGoroutines, cur, string(buf[:min(n, 8192)]))
		}
		<-ticker.C
	}
}

func httpGetStatus(ctx context.Context, client *http.Client, rawURL string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()
	if closeErr != nil {
		return resp.StatusCode, closeErr
	}
	return resp.StatusCode, nil
}

func fetchString(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	b, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

func parsePromMetric(body, name string) uint64 {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, name+" ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil {
					return v
				}
			}
		}
	}
	return 0
}
