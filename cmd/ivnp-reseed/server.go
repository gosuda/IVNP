package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ServerConfig struct {
	NetworkID     uint8
	ListenAddress string
	CacheDuration time.Duration
	SignerID      string
}

const statsCacheTTL = time.Second

type cachedStats struct {
	response     DetailedStatsResponse
	pkg          *ReseedPackage
	computedAt   time.Time
	storeGen     uint64
	signingGen   uint64
	dedicatedGen uint64
}

type ReseedServer struct {
	cfg       ServerConfig
	store     *PeerStore
	startedAt time.Time

	// pkg is swapped atomically once per epoch; readers load an immutable
	// package pointer so the hot path never takes a lock.
	pkg          atomic.Pointer[ReseedPackage]
	statsCache   atomic.Pointer[cachedStats]
	signingGen   atomic.Uint64
	dedicatedGen atomic.Uint64
	statsMu      sync.Mutex

	mu sync.RWMutex
	// +checklocks:mu
	certPEM []byte
	// +checklocks:mu
	pubKeyPEM []byte
	// +checklocks:mu
	certPEMStr string
	// +checklocks:mu
	pubKeyPEMStr string
	// +checklocks:mu
	dedicatedPkgs map[uint8]*ReseedPackage
	// +checklocks:mu
	dedicatedRunners map[uint8]*DedicatedNetworkRunner
	handler          http.Handler
}

type StatsResponse = DetailedStatsResponse

func NewReseedServer(cfg ServerConfig, store *PeerStore) *ReseedServer {
	if cfg.CacheDuration <= 0 {
		cfg.CacheDuration = 10 * time.Minute
	}
	s := &ReseedServer{
		cfg:              cfg,
		store:            store,
		startedAt:        time.Now(),
		dedicatedPkgs:    make(map[uint8]*ReseedPackage),
		dedicatedRunners: make(map[uint8]*DedicatedNetworkRunner),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/assets/styles.css", s.handleStylesCSS)
	mux.HandleFunc("/assets/app.js", s.handleAppJS)
	mux.HandleFunc("/i2pseeds.su3", s.handleSU3)
	mux.HandleFunc("/net/", s.handleDedicatedPath)
	mux.HandleFunc("/reseed-rsa.crt", s.handleCert)
	mux.HandleFunc("/reseed.crt", s.handleCert)
	mux.HandleFunc("/reseed-rsa.pub.pem", s.handlePubKey)
	mux.HandleFunc("/reseed.pub", s.handlePubKey)
	mux.HandleFunc("/stats", s.handleStats)
	mux.HandleFunc("/health", s.handleHealth)
	s.handler = mux
	return s
}

func (s *ReseedServer) UpdatePackage(pkg ReseedPackage) {
	s.pkg.Store(&pkg)
}

// RegisterDedicatedPackage installs a signed SU3 reseed archive for a dedicated
// IVNP network (netID != 0, netID != 2, netID != primary). Dedicated archives
// are served on /i2pseeds.su3?netid=<id> and /net/<id>/i2pseeds.su3. Aggregate
// operational counts are surfaced in /stats and the dashboard without exposing
// peer IPs, router hashes, Veil SNIs, or ShortIDs.
// Callers transfer ownership of pkg.SU3Data and must not mutate it afterward.
func (s *ReseedServer) RegisterDedicatedPackage(netID uint8, pkg ReseedPackage) error {
	if netID == 0 || netID == 2 || netID == s.cfg.NetworkID {
		return errInvalidDedicatedNetID
	}
	stored := pkg
	s.mu.Lock()
	s.dedicatedPkgs[netID] = &stored
	s.mu.Unlock()
	s.dedicatedGen.Add(1)
	s.statsCache.Store(nil)
	return nil
}

// RegisterDedicatedRunner binds a live dedicated network runner so /stats and
// the web dashboard can display aggregate relay and transport telemetry.
func (s *ReseedServer) RegisterDedicatedRunner(netID uint8, runner *DedicatedNetworkRunner) error {
	if netID == 0 || netID == 2 || netID == s.cfg.NetworkID {
		return errInvalidDedicatedNetID
	}
	s.mu.Lock()
	if runner == nil {
		delete(s.dedicatedRunners, netID)
	} else {
		s.dedicatedRunners[netID] = runner
	}
	s.mu.Unlock()
	s.dedicatedGen.Add(1)
	s.statsCache.Store(nil)
	return nil
}

// SetSigningMaterial installs the reseed certificate and public key after
// key initialization completes; endpoints report them unavailable until then.
func (s *ReseedServer) SetSigningMaterial(certPEM, pubKeyPEM []byte) {
	certStr := string(certPEM)
	pubStr := string(pubKeyPEM)
	s.mu.Lock()
	s.certPEM = certPEM
	s.pubKeyPEM = pubKeyPEM
	s.certPEMStr = certStr
	s.pubKeyPEMStr = pubStr
	s.mu.Unlock()
	s.signingGen.Add(1)
	s.statsCache.Store(nil)
}

func (s *ReseedServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

const dashboardCSP = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'none'"

func (s *ReseedServer) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	stats := s.calculateStats()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", dashboardCSP)
	_ = RenderDashboard(w, stats)
}

func (s *ReseedServer) handleStylesCSS(w http.ResponseWriter, r *http.Request) {
	serveDashboardAsset(w, r, "text/css; charset=utf-8", dashboardStylesCSS, dashboardStylesHash, dashboardStylesETag)
}

func (s *ReseedServer) handleAppJS(w http.ResponseWriter, r *http.Request) {
	serveDashboardAsset(w, r, "application/javascript; charset=utf-8", dashboardAppJS, dashboardAppHash, dashboardAppETag)
}

func (s *ReseedServer) handleSU3(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("netid")
	if q == "" {
		s.servePackage(w, r, s.pkg.Load(), false)
		return
	}
	id, err := strconv.ParseUint(q, 10, 8)
	if err != nil {
		http.Error(w, "invalid or unsupported network ID", http.StatusBadRequest)
		return
	}
	netID := uint8(id)
	if netID == s.cfg.NetworkID {
		s.servePackage(w, r, s.pkg.Load(), false)
		return
	}
	pkg, configured := s.dedicatedPackage(netID)
	if !configured {
		http.Error(w, "invalid or unsupported network ID", http.StatusBadRequest)
		return
	}
	s.servePackage(w, r, pkg, true)
}

func (s *ReseedServer) handleDedicatedPath(w http.ResponseWriter, r *http.Request) {
	// Expected path: /net/<netid>/i2pseeds.su3
	trimmed := strings.TrimPrefix(r.URL.Path, "/net/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 || parts[1] != "i2pseeds.su3" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.ParseUint(parts[0], 10, 8)
	if err != nil {
		http.Error(w, "invalid or unsupported network ID", http.StatusBadRequest)
		return
	}
	netID := uint8(id)
	if q := r.URL.Query().Get("netid"); q != "" {
		qid, qerr := strconv.ParseUint(q, 10, 8)
		if qerr != nil || uint8(qid) != netID {
			http.Error(w, "invalid or unsupported network ID", http.StatusBadRequest)
			return
		}
	}
	pkg, configured := s.dedicatedPackage(netID)
	if !configured {
		http.Error(w, "invalid or unsupported network ID", http.StatusBadRequest)
		return
	}
	s.servePackage(w, r, pkg, true)
}

func (s *ReseedServer) dedicatedPackage(netID uint8) (*ReseedPackage, bool) {
	if netID == 0 || netID == 2 || netID == s.cfg.NetworkID {
		return nil, false
	}
	s.mu.RLock()
	pkg := s.dedicatedPkgs[netID]
	_, hasRunner := s.dedicatedRunners[netID]
	s.mu.RUnlock()
	return pkg, pkg != nil || hasRunner
}

func (s *ReseedServer) servePackage(w http.ResponseWriter, r *http.Request, pkg *ReseedPackage, private bool) {
	if pkg == nil || len(pkg.SU3Data) == 0 {
		http.Error(w, "reseed archive not ready", http.StatusServiceUnavailable)
		return
	}
	cacheScope := "public"
	if private {
		cacheScope = "private"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="i2pseeds.su3"`)
	w.Header().Set("Cache-Control", fmt.Sprintf("%s, max-age=%d", cacheScope, int(s.cfg.CacheDuration.Seconds())))
	w.Header().Set("ETag", pkg.ETag)

	if etagMatches(r.Header.Get("If-None-Match"), pkg.ETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(pkg.SU3Data)))
	_, _ = w.Write(pkg.SU3Data)
}

func (s *ReseedServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK\n"))
}

func certFileName(signerID string) string {
	clean := strings.ReplaceAll(signerID, "@", "_at_")
	clean = strings.ReplaceAll(clean, "/", "_")
	clean = strings.ReplaceAll(clean, "\\", "_")
	clean = strings.ReplaceAll(clean, ":", "_")
	return cmp.Or(clean, "reseed") + ".crt"
}

func (s *ReseedServer) handleCert(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	certPEM := s.certPEM
	s.mu.RUnlock()
	if len(certPEM) == 0 {
		http.Error(w, "reseed certificate not available", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", certFileName(s.cfg.SignerID)))
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(certPEM)
}

func (s *ReseedServer) handlePubKey(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	pubKeyPEM := s.pubKeyPEM
	s.mu.RUnlock()
	if len(pubKeyPEM) == 0 {
		http.Error(w, "reseed public key not available", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="reseed-rsa.pub.pem"`)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(pubKeyPEM)
}

func (s *ReseedServer) hydrateCachedStats(cached *cachedStats, now time.Time) DetailedStatsResponse {
	resp := cached.response
	nextRefresh := s.nextRefreshSeconds(now)
	resp.UptimeSeconds = int64(now.Sub(s.startedAt).Seconds())
	resp.Package.NextRefreshETA = nextRefresh
	if len(resp.DedicatedNetworks) > 0 {
		resp.DedicatedNetworks = slices.Clone(resp.DedicatedNetworks)
		for i := range resp.DedicatedNetworks {
			resp.DedicatedNetworks[i].Package.NextRefreshETA = nextRefresh
		}
	}
	return resp
}

func (c *cachedStats) isFresh(now time.Time, pkgPtr *ReseedPackage, storeGen, signingGen, dedicatedGen uint64) bool {
	if c == nil || now.Sub(c.computedAt) >= statsCacheTTL {
		return false
	}
	return c.pkg == pkgPtr && c.storeGen == storeGen && c.signingGen == signingGen && c.dedicatedGen == dedicatedGen
}

func (s *ReseedServer) calculateStats() DetailedStatsResponse {
	now := time.Now()
	pkgPtr := s.pkg.Load()
	var storeGen uint64
	if s.store != nil {
		storeGen = s.store.Generation()
	}
	signingGen := s.signingGen.Load()
	dedicatedGen := s.dedicatedGen.Load()

	if cached := s.statsCache.Load(); cached.isFresh(now, pkgPtr, storeGen, signingGen, dedicatedGen) {
		return s.hydrateCachedStats(cached, now)
	}

	s.statsMu.Lock()
	defer s.statsMu.Unlock()

	now = time.Now()
	pkgPtr = s.pkg.Load()
	if s.store != nil {
		storeGen = s.store.Generation()
	}
	signingGen = s.signingGen.Load()
	dedicatedGen = s.dedicatedGen.Load()
	if cached := s.statsCache.Load(); cached.isFresh(now, pkgPtr, storeGen, signingGen, dedicatedGen) {
		return s.hydrateCachedStats(cached, now)
	}

	resp := s.computeStats(now, pkgPtr)
	s.statsCache.Store(&cachedStats{
		response:     resp,
		pkg:          pkgPtr,
		computedAt:   now,
		storeGen:     storeGen,
		signingGen:   signingGen,
		dedicatedGen: dedicatedGen,
	})
	return resp
}

func (s *ReseedServer) nextRefreshSeconds(now time.Time) int64 {
	nextBoundary := nextEpochBoundary(now, s.cfg.CacheDuration)
	if rem := nextBoundary.Sub(now); rem > 0 {
		return int64(rem.Seconds())
	}
	return 0
}

func (s *ReseedServer) computeDedicatedStats(nextRefreshSec int64) []DedicatedNetworkStats {
	type dedicatedEntry struct {
		netID  uint8
		pkg    *ReseedPackage
		runner *DedicatedNetworkRunner
	}

	s.mu.RLock()
	seen := make(map[uint8]struct{}, len(s.dedicatedPkgs)+len(s.dedicatedRunners))
	for id := range s.dedicatedPkgs {
		seen[id] = struct{}{}
	}
	for id := range s.dedicatedRunners {
		seen[id] = struct{}{}
	}
	entries := make([]dedicatedEntry, 0, len(seen))
	for id := range seen {
		entries = append(entries, dedicatedEntry{
			netID:  id,
			pkg:    s.dedicatedPkgs[id],
			runner: s.dedicatedRunners[id],
		})
	}
	s.mu.RUnlock()

	if len(entries) == 0 {
		return nil
	}
	slices.SortFunc(entries, func(a, b dedicatedEntry) int {
		return cmp.Compare(a.netID, b.netID)
	})

	refreshSec := int64(s.cfg.CacheDuration.Seconds())
	out := make([]DedicatedNetworkStats, 0, len(entries))
	for _, entry := range entries {
		var st DedicatedNetworkStats
		if entry.runner != nil {
			st = entry.runner.StatsSnapshot(context.Background())
		} else {
			st = DedicatedNetworkStats{
				NetworkID:      entry.netID,
				Name:           dedicatedNetworkDisplayName(entry.netID),
				ArchivePath:    fmt.Sprintf("/i2pseeds.su3?netid=%d", entry.netID),
				AltArchivePath: fmt.Sprintf("/net/%d/i2pseeds.su3", entry.netID),
				KBuckets: KBucketStats{
					TotalBuckets: 256,
				},
			}
		}

		pkg := entry.pkg
		if pkg == nil {
			pkg = &ReseedPackage{}
		}
		packageStats := pkg.Stats
		if packageStats.PeerCount == 0 && pkg.PeerCount > 0 {
			floodRatio := 0.0
			if pkg.PeerCount > 0 {
				floodRatio = float64(pkg.FloodfillCount) / float64(pkg.PeerCount)
			}
			packageStats.PeerCount = pkg.PeerCount
			packageStats.FloodfillCount = pkg.FloodfillCount
			packageStats.FloodfillRatio = floodRatio
			packageStats.SU3SizeBytes = len(pkg.SU3Data)
			packageStats.ETag = pkg.ETag
			packageStats.LastGeneratedAt = pkg.GeneratedAt
		}
		packageStats.NextRefreshETA = nextRefreshSec
		packageStats.RefreshIntervalSeconds = refreshSec

		st.PublishedPeers = pkg.PeerCount
		st.LastGeneratedAt = pkg.GeneratedAt
		st.Package = packageStats

		if st.TotalIndexed == 0 && pkg.PeerCount > 0 {
			st.TotalIndexed = pkg.PeerCount
			st.ReachablePeers = cmp.Or(packageStats.DirectlyReachableCount, pkg.PeerCount)
			st.FloodfillPeers = pkg.FloodfillCount
			covered := 0
			for _, count := range packageStats.BucketDistribution {
				if count > 0 {
					covered++
				}
			}
			st.KBuckets = KBucketStats{
				TotalBuckets:    256,
				CoveredBuckets:  covered,
				CoveragePercent: float64(covered) / 256.0 * 100.0,
				Distribution:    packageStats.BucketDistribution,
			}
			st.Diversity = DiversityStats{
				UniqueIPv4Subnets16: packageStats.UniqueIPv4Subnets16,
				UniqueFamilies:      packageStats.UniqueFamilies,
			}
		}
		out = append(out, st)
	}
	return out
}

func (s *ReseedServer) computeStats(now time.Time, pkgPtr *ReseedPackage) DetailedStatsResponse {
	pkg := pkgPtr
	if pkg == nil {
		pkg = &ReseedPackage{}
	}
	s.mu.RLock()
	certPEMStr := s.certPEMStr
	pubKeyPEMStr := s.pubKeyPEMStr
	s.mu.RUnlock()

	totalIndexed := 0
	reachable := 0
	floodfills := 0
	var transports TransportBreakdown
	var rtts []time.Duration
	var totalRTT time.Duration

	var distribution [256]uint16
	coveredBuckets := 0

	seenSubnets16 := make(map[[2]byte]struct{})
	seenSubnets24 := make(map[[3]byte]struct{})
	seenV4 := make(map[netip.Addr]struct{})
	seenV6 := make(map[netip.Addr]struct{})
	seenFamilies := make(map[string]struct{})

	if s.store != nil {
		s.store.Visit(func(p *PeerRecord) bool {
			totalIndexed++
			bucket := int(p.Hash[0])
			if distribution[bucket] == 0 {
				coveredBuckets++
			}
			distribution[bucket]++

			if p.Stats.IsReachable {
				reachable++
			}
			if p.IsFloodfill {
				floodfills++
			}
			if p.HasNTCP2 {
				transports.NTCP2++
			}
			if p.HasSSU2 {
				transports.SSU2++
			}
			if p.HasVTLS {
				transports.VTLS++
			}
			if p.HasVQUIC {
				transports.VQUIC++
			}
			if p.Stats.IsReachable && p.Stats.EWMARTT >= 5*time.Millisecond {
				rtts = append(rtts, p.Stats.EWMARTT)
				totalRTT += p.Stats.EWMARTT
			}
			if p.Family != "" {
				seenFamilies[p.Family] = struct{}{}
			}
			for _, ip := range p.IPv4 {
				if ip.Is4() {
					seenV4[ip] = struct{}{}
					seenSubnets16[IPv4Subnet16(ip)] = struct{}{}
					seenSubnets24[IPv4Subnet24(ip)] = struct{}{}
				}
			}
			for _, ip := range p.IPv6 {
				if ip.Is6() {
					seenV6[ip] = struct{}{}
				}
			}
			return true
		})
	}

	var rttStats RTTStats
	avgRTT := time.Duration(0)
	if len(rtts) > 0 {
		slices.Sort(rtts)
		rttStats.MinMs = rtts[0].Milliseconds()
		rttStats.MaxMs = rtts[len(rtts)-1].Milliseconds()
		rttStats.P50Ms = rtts[len(rtts)*50/100].Milliseconds()
		rttStats.P90Ms = rtts[len(rtts)*90/100].Milliseconds()
		rttStats.P99Ms = rtts[len(rtts)*99/100].Milliseconds()
		avgDuration := totalRTT / time.Duration(len(rtts))
		rttStats.AvgMs = avgDuration.Milliseconds()
		avgRTT = avgDuration
	}

	nextRefreshSec := s.nextRefreshSeconds(now)

	floodfillRatio := 0.0
	if pkg.PeerCount > 0 {
		floodfillRatio = float64(pkg.FloodfillCount) / float64(pkg.PeerCount)
	}

	coveragePct := float64(coveredBuckets) / 256.0 * 100.0

	mode := ExplorationModeExpansion
	if reachable >= 1024 {
		mode = ExplorationModeMaintenance
	}

	packageStats := pkg.Stats
	if packageStats.PeerCount == 0 && pkg.PeerCount > 0 {
		packageStats.PeerCount = pkg.PeerCount
		packageStats.FloodfillCount = pkg.FloodfillCount
		packageStats.FloodfillRatio = floodfillRatio
		packageStats.SU3SizeBytes = len(pkg.SU3Data)
		packageStats.ETag = pkg.ETag
		packageStats.LastGeneratedAt = pkg.GeneratedAt
	}
	packageStats.NextRefreshETA = nextRefreshSec
	packageStats.RefreshIntervalSeconds = int64(s.cfg.CacheDuration.Seconds())

	dedicated := s.computeDedicatedStats(nextRefreshSec)

	return DetailedStatsResponse{
		Version:           version,
		NetworkID:         s.cfg.NetworkID,
		UptimeSeconds:     int64(now.Sub(s.startedAt).Seconds()),
		ExplorationMode:   mode,
		TotalIndexed:      totalIndexed,
		ReachablePeers:    reachable,
		FloodfillPeers:    floodfills,
		PublishedPeers:    pkg.PeerCount,
		AverageEWMARTT:    avgRTT / time.Millisecond,
		LastGeneratedAt:   pkg.GeneratedAt,
		SignerID:          s.cfg.SignerID,
		CertificatePEM:    certPEMStr,
		PublicKeyPEM:      pubKeyPEMStr,
		DedicatedNetworks: dedicated,
		RTT:               rttStats,
		Transports:        transports,
		Diversity: DiversityStats{
			UniqueIPv4Subnets16: len(seenSubnets16),
			UniqueIPv4Subnets24: len(seenSubnets24),
			UniqueIPv4Count:     len(seenV4),
			UniqueIPv6Count:     len(seenV6),
			UniqueFamilies:      len(seenFamilies),
		},
		KBuckets: KBucketStats{
			TotalBuckets:    256,
			CoveredBuckets:  coveredBuckets,
			CoveragePercent: coveragePct,
			Distribution:    distribution,
		},
		Package: packageStats,
	}
}

func (s *ReseedServer) handleStats(w http.ResponseWriter, r *http.Request) {
	var (
		hasTarget bool
		target    uint8
	)
	if q := strings.TrimSpace(r.URL.Query().Get("netid")); q != "" {
		id, err := strconv.ParseUint(q, 10, 8)
		if err != nil || id == 0 {
			http.Error(w, "invalid or unsupported network ID", http.StatusBadRequest)
			return
		}
		target = uint8(id)
		if target != s.cfg.NetworkID {
			if _, configured := s.dedicatedPackage(target); !configured {
				http.Error(w, "invalid or unsupported network ID", http.StatusBadRequest)
				return
			}
			hasTarget = true
		}
	}

	resp := s.calculateStats()
	if hasTarget {
		for i := range resp.DedicatedNetworks {
			if resp.DedicatedNetworks[i].NetworkID == target {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
				w.Header().Set("Pragma", "no-cache")
				w.Header().Set("Expires", "0")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				_ = json.NewEncoder(w).Encode(resp.DedicatedNetworks[i])
				return
			}
		}
		http.Error(w, "invalid or unsupported network ID", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(resp)
}
