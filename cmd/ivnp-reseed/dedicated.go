package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/bounds"
	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

const (
	maxDedicatedSeedFiles             = 4000
	maxDedicatedSeedFileBytes         = 64 << 10
	sharedReseedPortGroup             = "reseed-router"
	defaultDedicatedMaxTransitTunnels = 256
	defaultDedicatedMaxTransitBPS     = 4 << 20
	defaultDedicatedMaxSessions       = 64
	dedicatedMaxPeerInfoAge           = 24 * time.Hour
	dedicatedMaxPeerInfoFuture        = 2 * time.Minute
	dedicatedProbeTimeout             = 1500 * time.Millisecond
	dedicatedProbeCooldownReachable   = 3 * time.Minute
	dedicatedProbeCooldownFailed      = 90 * time.Second
	dedicatedMaxConsecutiveFails      = 2
	dedicatedMaxProbesPerTick         = 8
)

var (
	errInvalidDedicatedNetID    = errors.New("reseed: invalid dedicated network ID (must be 1..255 and != 2 and != primary)")
	errNoDedicatedSeeds         = errors.New("reseed: no verified RouterInfos found for dedicated network")
	errRouterInfoInvalid        = errors.New("reseed: invalid or unverified RouterInfo")
	errRouterInfoNetMismatch    = errors.New("reseed: RouterInfo netId does not match target network")
	errDedicatedCrawlerInactive = errors.New("reseed: dedicated crawler router is not running for this network")
)

func parseDedicatedNetIDs(raw string, primary uint8) ([]uint8, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[uint8]struct{}, len(parts))
	out := make([]uint8, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		parsed, err := strconv.ParseUint(token, 10, 8)
		if err != nil || parsed == 0 || uint8(parsed) == 2 || uint8(parsed) == primary {
			return nil, errInvalidDedicatedNetID
		}
		id := uint8(parsed)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}

func parseAndVerifyRouterInfoForNet(raw []byte, expectedNetID uint8) (PeerRecord, foundation.NetworkDatabaseRouterInfo, error) {
	if len(raw) == 0 || len(raw) > maxDedicatedSeedFileBytes {
		return PeerRecord{}, foundation.NetworkDatabaseRouterInfo{}, errRouterInfoInvalid
	}
	ri, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		return PeerRecord{}, foundation.NetworkDatabaseRouterInfo{}, fmt.Errorf("%w: %w", errRouterInfoInvalid, err)
	}
	riNetID, ok := routerInfoNetID(ri)
	if !ok || riNetID != expectedNetID {
		return PeerRecord{}, foundation.NetworkDatabaseRouterInfo{}, errRouterInfoNetMismatch
	}
	if expectedNetID == 2 && routerInfoHasVeilAddress(ri) {
		return PeerRecord{}, foundation.NetworkDatabaseRouterInfo{}, errRouterInfoInvalid
	}
	valid, verifyErr := ri.Verify()
	if verifyErr != nil || !valid {
		return PeerRecord{}, foundation.NetworkDatabaseRouterInfo{}, errRouterInfoInvalid
	}
	return peerRecordFromRouterInfo(ri, raw), ri, nil
}

func peerRecordFromRouterInfo(ri foundation.NetworkDatabaseRouterInfo, raw []byte) PeerRecord {
	contact := extractRouterAddresses(ri)
	now := time.Now()
	rec := PeerRecord{
		Hash:        ri.Hash(),
		Raw:         bytes.Clone(raw),
		PublishedAt: time.UnixMilli(int64(ri.Published)),
		IsFloodfill: foundation.NetworkDatabaseIsReachableFloodfill(ri),
		Family:      contact.family,
		IPv4:        contact.ipv4,
		IPv6:        contact.ipv6,
		Ports:       contact.ports,
		TCPPorts:    contact.tcpPorts,
		UDPPorts:    contact.udpPorts,
		HasNTCP2:    contact.ntcp2,
		HasSSU2:     contact.ssu2,
		HasVTLS:     contact.vtls,
		HasVQUIC:    contact.vquic,
		Stats: PeerStats{
			FirstSeen: now,
			LastSeen:  now,
		},
	}
	rec.Stats.IsReachable = dedicatedPeerHasRoutableAddress(rec)
	return rec
}

func dedicatedPeerHasRoutableAddress(rec PeerRecord) bool {
	hasTransport := rec.HasNTCP2 || rec.HasSSU2 || rec.HasVTLS || rec.HasVQUIC
	return hasTransport && (len(rec.IPv4) > 0 || len(rec.IPv6) > 0) && len(rec.Ports) > 0
}

func dedicatedPeerFresh(rec PeerRecord, now time.Time) bool {
	if rec.PublishedAt.IsZero() {
		return false
	}
	return now.Sub(rec.PublishedAt) <= dedicatedMaxPeerInfoAge && rec.PublishedAt.Sub(now) <= dedicatedMaxPeerInfoFuture
}

func dedicatedPeerPackageEligible(rec PeerRecord, now time.Time) bool {
	if len(rec.Raw) == 0 || !dedicatedPeerHasRoutableAddress(rec) || !dedicatedPeerFresh(rec, now) {
		return false
	}
	return rec.Stats.IsReachable && rec.Stats.ConsecutiveFails < dedicatedMaxConsecutiveFails
}

func routerInfoHasRoutableAddress(ri foundation.NetworkDatabaseRouterInfo) bool {
	contact := extractRouterAddresses(ri)
	hasTransport := contact.ntcp2 || contact.ssu2 || contact.vtls || contact.vquic
	return hasTransport && (len(contact.ipv4) > 0 || len(contact.ipv6) > 0) && len(contact.ports) > 0
}

func loadVerifiedSeedDir(seedDir string, netID uint8) (map[foundation.Hash]PeerRecord, error) {
	dir := filepath.Join(seedDir, fmt.Sprintf("net-%d", netID))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	byHash := make(map[foundation.Hash]PeerRecord)
	processed := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".dat" && ext != ".info" {
			continue
		}
		processed++
		if processed > maxDedicatedSeedFiles {
			break
		}
		info, statErr := entry.Info()
		if statErr != nil || info.Size() <= 0 || info.Size() > maxDedicatedSeedFileBytes {
			continue
		}
		file, openErr := os.Open(filepath.Join(dir, entry.Name()))
		if openErr != nil {
			continue
		}
		raw, readErr := bounds.ReadAll(file, maxDedicatedSeedFileBytes, info.Size())
		_ = file.Close()
		if readErr != nil || len(raw) == 0 {
			continue
		}
		rec, _, parseErr := parseAndVerifyRouterInfoForNet(raw, netID)
		if parseErr != nil {
			continue
		}
		if prev, exists := byHash[rec.Hash]; exists && !rec.PublishedAt.After(prev.PublishedAt) {
			continue
		}
		byHash[rec.Hash] = rec
	}
	return byHash, nil
}

func packageDedicatedPeerMap(byHash map[foundation.Hash]PeerRecord, signerID string, privKey *rsa.PrivateKey, now time.Time) (ReseedPackage, error) {
	if len(byHash) == 0 {
		return ReseedPackage{}, errNoDedicatedSeeds
	}
	peers := make([]PeerRecord, 0, len(byHash))
	floodCount := 0
	for _, rec := range byHash {
		if !dedicatedPeerPackageEligible(rec, now) {
			continue
		}
		if rec.IsFloodfill {
			floodCount++
		}
		peers = append(peers, rec)
	}
	if len(peers) == 0 {
		return ReseedPackage{}, errNoDedicatedSeeds
	}
	slices.SortFunc(peers, func(a, b PeerRecord) int {
		return bytes.Compare(a.Hash[:], b.Hash[:])
	})
	su3Data, err := BuildSU3(peers, signerID, privKey, now)
	if err != nil {
		return ReseedPackage{}, err
	}
	sum := sha256.Sum256(su3Data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	pkgStats := CalculatePackageStats(peers, len(su3Data), etag, now, SelectionStats{
		Qualified:   len(peers),
		DiversePool: len(peers),
	})
	pkgStats.GateLevel = ""
	return ReseedPackage{
		GeneratedAt:    now,
		PeerCount:      len(peers),
		FloodfillCount: floodCount,
		SU3Data:        su3Data,
		ETag:           etag,
		Stats:          pkgStats,
	}, nil
}

// BuildDedicatedPackageFromDir scans <seedDir>/net-<netID>/ for verified
// RouterInfo files (.dat or .info) matching exact netID, deduplicates by hash
// keeping the newest published entry, and signs an SU3 archive with privKey.
func BuildDedicatedPackageFromDir(seedDir string, netID uint8, signerID string, privKey *rsa.PrivateKey, now time.Time) (ReseedPackage, error) {
	if netID == 0 || netID == 2 {
		return ReseedPackage{}, errInvalidDedicatedNetID
	}
	byHash, err := loadVerifiedSeedDir(seedDir, netID)
	if err != nil {
		return ReseedPackage{}, err
	}
	return packageDedicatedPeerMap(byHash, signerID, privKey, now)
}

func refreshDedicatedNetworks(dataDir, seedDir string, netIDs []uint8, signerID string, privKey *rsa.PrivateKey, server *ReseedServer, logger *slog.Logger) {
	if len(netIDs) == 0 || privKey == nil || server == nil {
		return
	}
	now := time.Now()
	for _, id := range netIDs {
		refreshOneDedicatedNetwork(dataDir, seedDir, id, signerID, privKey, server, logger, now)
	}
}

func refreshOneDedicatedNetwork(dataDir, seedDir string, id uint8, signerID string, privKey *rsa.PrivateKey, server *ReseedServer, logger *slog.Logger, now time.Time) {
	su3Path := filepath.Join(dataDir, fmt.Sprintf("i2pseeds-net%d.su3", id))
	if seedDir != "" {
		pkg, err := BuildDedicatedPackageFromDir(seedDir, id, signerID, privKey, now)
		if err == nil {
			publishDedicatedPackage(id, su3Path, pkg, server, logger)
			return
		}
		if logger != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errNoDedicatedSeeds) {
			logger.Warn("failed to build dedicated reseed archive from seed dir", "netid", id, "error", err)
		}
	}
	loadPersistedDedicatedPackage(id, su3Path, server, now)
}

func publishDedicatedPackage(id uint8, su3Path string, pkg ReseedPackage, server *ReseedServer, logger *slog.Logger) {
	if su3Path != "" {
		if writeErr := writeFileAtomic(su3Path, pkg.SU3Data, 0o644); writeErr != nil && logger != nil {
			logger.Warn("failed to persist dedicated reseed archive", "netid", id, "path", su3Path, "error", writeErr)
		}
	}
	if regErr := server.RegisterDedicatedPackage(id, pkg); regErr != nil {
		if logger != nil {
			logger.Warn("failed to register dedicated reseed archive", "netid", id, "error", regErr)
		}
		return
	}
	if logger != nil {
		logger.Info("packaged dedicated reseed archive", "netid", id, "peers", pkg.PeerCount, "su3_bytes", len(pkg.SU3Data))
	}
}

func loadPersistedDedicatedPackage(id uint8, su3Path string, server *ReseedServer, now time.Time) {
	su3Data, readErr := os.ReadFile(su3Path)
	if readErr != nil || len(su3Data) == 0 {
		return
	}
	sum := sha256.Sum256(su3Data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	peerCount, floodCount, _ := InspectSU3Archive(su3Data)
	_ = server.RegisterDedicatedPackage(id, ReseedPackage{
		GeneratedAt:    now,
		PeerCount:      peerCount,
		FloodfillCount: floodCount,
		SU3Data:        su3Data,
		ETag:           etag,
	})
}

// DedicatedRunnerConfig configures one isolated dedicated-network reseed
// runner (and optional live embedded floodfill crawler).
type DedicatedRunnerConfig struct {
	NetID             uint8
	DataDir           string
	TempDir           string
	SeedDir           string
	SignerID          string
	PrivKey           *rsa.PrivateKey
	Server            *ReseedServer
	Logger            *slog.Logger
	RefreshInterval   time.Duration
	CrawlEnabled      bool
	Transit           bool
	MaxTransitTunnels int
	MaxTransitBPS     int64
	MaxSessions       int
	IPv6              bool
	RouterPort        int
	AdvertisedHost    string
	AdvertisedPort    int
	SocketRuntime     dataplane.RouterSocketRuntime
	SharePortGroup    string
	TransportPolicy   NetworkTransportPolicy
}

// DedicatedNetworkRunner manages peer collection, optional live floodfill
// crawling, manual peer import/export, and isolated SU3 packaging for one
// dedicated IVNP network ID (for example netId 105).
type DedicatedNetworkRunner struct {
	cfg     DedicatedRunnerConfig
	su3Path string

	// refreshMu serializes Refresh passes. Never acquired while holding mu.
	refreshMu sync.Mutex

	mu sync.Mutex
	// +checklocks:mu
	peers map[foundation.Hash]PeerRecord
	// +checklocks:mu
	subsystem *node.Subsystem
	// +checklocks:mu
	cachedLocalRaw []byte
	// +checklocks:mu
	cachedLocalRec PeerRecord
	// +checklocks:mu
	cachedLocalValid bool
	// +checklocks:mu
	cachedStatus controlplane.ManagementStatus
	// +checklocks:mu
	cachedStatusValid bool
	// +checklocks:mu
	cachedStatusAt time.Time
	// +checklocks:mu
	cachedRunning bool
}

func NewDedicatedNetworkRunner(cfg DedicatedRunnerConfig) (*DedicatedNetworkRunner, error) {
	if cfg.NetID == 0 || cfg.NetID == 2 {
		return nil, errInvalidDedicatedNetID
	}
	su3Path := ""
	if cfg.DataDir != "" {
		su3Path = filepath.Join(cfg.DataDir, fmt.Sprintf("i2pseeds-net%d.su3", cfg.NetID))
	}
	r := &DedicatedNetworkRunner{
		cfg:     cfg,
		su3Path: su3Path,
		peers:   make(map[foundation.Hash]PeerRecord),
	}
	if cfg.SeedDir != "" {
		if seedPeers, err := loadVerifiedSeedDir(cfg.SeedDir, cfg.NetID); err == nil {
			for h, rec := range seedPeers {
				r.peers[h] = rec
			}
		}
	}
	return r, nil
}

func configureDedicatedCrawlerRouter(cfg DedicatedRunnerConfig) state.ConfigurationOperating {
	op := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDedicated)
	op.DataDir = filepath.Join(cfg.DataDir, fmt.Sprintf("router-net-%d", cfg.NetID))
	op.StateDir = filepath.Join(op.DataDir, "state")
	op.StatePath = filepath.Join(op.StateDir, "router.state")
	op.KeyPath = filepath.Join(op.StateDir, "router.keys")
	if cfg.TempDir != "" {
		op.TempDir = cfg.TempDir
	}
	op.State.TaintedCopy = true
	op.State.MaxDestinations = 1
	op.Network.ID = uint32(cfg.NetID)
	op.Network.Profile = state.ConfigurationNetworkProfileDedicated
	op.Network.IPv4 = true
	op.Network.IPv6 = cfg.IPv6
	op.Router.Floodfill = true
	op.Router.Transit = cfg.Transit
	if cfg.Transit {
		op.Router.MaxTransitTunnels = cfg.MaxTransitTunnels
		op.Router.MaxTransitBandwidthBytesPerSecond = cfg.MaxTransitBPS
	} else {
		op.Router.MaxTransitTunnels = 0
		op.Router.MaxTransitBandwidthBytesPerSecond = 0
	}

	port := uint16(0)
	if cfg.RouterPort > 0 && cfg.RouterPort <= 65535 {
		port = uint16(cfg.RouterPort)
	}
	advertised := state.ConfigurationEndpoint{}
	if cfg.AdvertisedHost != "" && port > 0 {
		advertised = state.ConfigurationEndpoint{Host: cfg.AdvertisedHost, Port: uint16(cfg.AdvertisedPort)}
	}
	bindHost := "0.0.0.0"
	if cfg.IPv6 {
		bindHost = "::"
	}
	bind := state.ConfigurationEndpoint{Host: bindHost, Port: port}
	shareGroup := cfg.SharePortGroup
	sharePort := shareGroup != ""
	maxSessions := cmp.Or(cfg.MaxSessions, defaultDedicatedMaxSessions)

	configureTransport := func(dst *state.ConfigurationTransport) {
		dst.Enabled = true
		dst.Bind = bind
		dst.Advertised = advertised
		dst.SharePort = sharePort
		dst.ShareGroup = shareGroup
		dst.MaxSessions = maxSessions
		dst.IdleTimeout = 5 * time.Minute
	}
	configureTransport(&op.NTCP2)
	configureTransport(&op.SSU2)
	configureTransport(&op.VTLS)
	configureTransport(&op.VQUIC)
	applyNetworkTransportPolicy(&op, cfg.TransportPolicy)
	op.NAT.UPnPEndpoint = ""
	op.NAT.NATPMPEndpoint = netip.AddrPort{}

	op.Reseed.Enabled = false
	op.Reseed.Endpoints = nil
	op.Reseed.PriorityEndpoints = nil

	op.SAM.Enabled = false
	op.HTTPProxy.Enabled = false
	op.SOCKS5.Enabled = false
	op.Control.Enabled = false
	op.Metrics.Enabled = false
	op.AddressBook.Enabled = false

	op.Tunnel.Hops = 1
	op.Tunnel.ExploratoryInboundTarget = 2
	op.Tunnel.ExploratoryOutboundTarget = 2
	op.Tunnel.ExploratoryPoolCapacity = 6
	op.Tunnel.BuildPendingCapacity = 24
	op.Tunnel.MaintenanceInterval = 5 * time.Second
	op.Tunnel.ProbeTimeout = 10 * time.Second
	op.Tunnel.DisableIPRestriction = false
	op.Tunnel.IPRestriction = 2
	op.NetDB.DisableBucketSubnetQuota = false
	op.NetDB.BucketSubnetQuota = 2
	op.NetDB.MinRouters = 1
	op.NetDB.RouterInfoFloodfillK = 5
	op.NetDB.LeaseSetFloodfillK = 4
	op.NetDB.BucketCapacity = 32
	op.NetDB.LookupCapacity = 48
	return op
}

// Start launches the isolated dedicated floodfill crawler router when
// CrawlEnabled is true and performs an initial refresh pass.
func (r *DedicatedNetworkRunner) Start(ctx context.Context) error {
	r.mu.Lock()
	if !r.cfg.CrawlEnabled {
		r.mu.Unlock()
		r.Refresh(ctx)
		return nil
	}
	bootstrapRIs := make([][]byte, 0, len(r.peers))
	for _, rec := range r.peers {
		bootstrapRIs = append(bootstrapRIs, bytes.Clone(rec.Raw))
	}
	r.mu.Unlock()

	routerCfg := configureDedicatedCrawlerRouter(r.cfg)
	sub, err := node.NewSubsystem(routerCfg, node.Options{
		SocketRuntime:             r.cfg.SocketRuntime,
		Logger:                    r.cfg.Logger,
		TaintedCopy:               true,
		DisableClientDestinations: true,
		RouterLimit:               maxDedicatedSeedFiles,
	})
	if err != nil {
		return fmt.Errorf("init dedicated crawler netId=%d: %w", r.cfg.NetID, err)
	}
	if err := sub.Start(ctx); err != nil {
		_ = sub.Close()
		return fmt.Errorf("start dedicated crawler netId=%d: %w", r.cfg.NetID, err)
	}
	for _, raw := range bootstrapRIs {
		if _, importErr := sub.ImportRouterInfo(ctx, raw); importErr != nil && r.cfg.Logger != nil {
			r.cfg.Logger.Debug("skipped dedicated seed RouterInfo during crawler startup", "netid", r.cfg.NetID, "error", importErr)
		}
	}
	r.mu.Lock()
	r.subsystem = sub
	r.mu.Unlock()
	r.refreshCrawlerTelemetry(ctx, sub)
	if r.cfg.Logger != nil {
		localHash := sub.Hash()
		r.cfg.Logger.Info("dedicated floodfill crawler started",
			"netid", r.cfg.NetID,
			"router_hash", foundation.EncodeI2PBase64(localHash[:]),
			"transit", r.cfg.Transit,
			"ipv6", r.cfg.IPv6,
		)
	}
	r.Refresh(ctx)
	return nil
}

// Drain stops admitting new participating transit tunnels on the dedicated
// crawler router and blocks until active participating tunnels expire or ctx
// expires.
func (r *DedicatedNetworkRunner) Drain(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	sub := r.subsystem
	r.mu.Unlock()
	if sub == nil {
		return nil
	}
	return sub.Drain(ctx)
}

// Close shuts down the dedicated embedded router if running.
func (r *DedicatedNetworkRunner) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	sub := r.subsystem
	r.subsystem = nil
	r.mu.Unlock()
	if sub == nil {
		return nil
	}
	return sub.Close()
}

// CrawlStep harvests newly discovered peers from the live dedicated NetDB,
// prunes stale records, probes dialable TCP endpoints, and triggers tunnel
// probing without rewriting the SU3 archive on every tick.
func (r *DedicatedNetworkRunner) CrawlStep(ctx context.Context) int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	sub := r.subsystem
	r.mu.Unlock()
	if sub == nil {
		return 0
	}
	added := r.harvestFromSubsystem(sub)
	r.probeDedicatedPeers(ctx)
	_ = sub.TriggerTunnelProbe(ctx)
	r.refreshCrawlerTelemetry(ctx, sub)
	return added
}

func (r *DedicatedNetworkRunner) probeDedicatedPeers(ctx context.Context) {
	now := time.Now()
	type probeItem struct {
		hash    foundation.Hash
		targets []string
	}
	r.mu.Lock()
	items := make([]probeItem, 0, dedicatedMaxProbesPerTick)
	for h, rec := range r.peers {
		if len(items) >= dedicatedMaxProbesPerTick {
			break
		}
		if len(rec.TCPPorts) == 0 {
			continue
		}
		cooldown := dedicatedProbeCooldownReachable
		if !rec.Stats.IsReachable || rec.Stats.ConsecutiveFails > 0 {
			cooldown = dedicatedProbeCooldownFailed
		}
		if !rec.Stats.LastProbed.IsZero() && now.Sub(rec.Stats.LastProbed) < cooldown {
			continue
		}
		ips := make([]netip.Addr, 0, len(rec.IPv4)+len(rec.IPv6))
		ips = append(ips, rec.IPv4...)
		ips = append(ips, rec.IPv6...)
		targets := probeTargets(ips, rec.TCPPorts)
		if len(targets) == 0 {
			continue
		}
		items = append(items, probeItem{hash: h, targets: targets})
	}
	r.mu.Unlock()

	if len(items) == 0 {
		return
	}
	dialer := net.Dialer{Timeout: dedicatedProbeTimeout, KeepAlive: -1}
	dialer.SetMultipathTCP(false)
	for _, item := range items {
		if ctx.Err() != nil {
			return
		}
		reachable := false
		for _, target := range item.targets {
			conn, err := dialer.DialContext(ctx, "tcp", target)
			if err == nil {
				_ = conn.Close()
				reachable = true
				break
			}
			if ctx.Err() != nil {
				return
			}
		}
		probeTime := time.Now()
		r.mu.Lock()
		if rec, ok := r.peers[item.hash]; ok {
			rec.Stats.LastProbed = probeTime
			if reachable {
				rec.Stats.IsReachable = true
				rec.Stats.ConsecutiveFails = 0
				rec.Stats.LastSeen = probeTime
			} else {
				rec.Stats.ConsecutiveFails++
				if rec.Stats.ConsecutiveFails >= dedicatedMaxConsecutiveFails {
					rec.Stats.IsReachable = false
				}
			}
			r.peers[item.hash] = rec
		}
		r.mu.Unlock()
	}
}

func (r *DedicatedNetworkRunner) shouldVerifyPeer(hash foundation.Hash, publishedMillis uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, exists := r.peers[hash]; exists {
		return time.UnixMilli(int64(publishedMillis)).After(prev.PublishedAt)
	}
	return len(r.peers) < maxDedicatedSeedFiles
}

func (r *DedicatedNetworkRunner) harvestFromSubsystem(sub *node.Subsystem) int {
	if sub == nil {
		return 0
	}
	now := time.Now()
	localHash := sub.Hash()
	var harvested []PeerRecord
	sub.NetDBVisitRouters(func(ref controlplane.NetworkDatabaseRouterRef) bool {
		hash := ref.Hash
		if hash == (foundation.Hash{}) {
			hash = ref.Info.Hash()
		}
		if hash == localHash {
			return true
		}
		if !r.shouldVerifyPeer(hash, ref.Info.Published) {
			return true
		}
		raw := ref.Info.Bytes()
		if len(raw) == 0 {
			return true
		}
		rec, _, err := parseAndVerifyRouterInfoForNet(raw, r.cfg.NetID)
		if err != nil || rec.Hash == localHash {
			return true
		}
		if !dedicatedPeerHasRoutableAddress(rec) || !dedicatedPeerFresh(rec, now) {
			return true
		}
		harvested = append(harvested, rec)
		return true
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneStaleLocked(now)
	if len(harvested) == 0 {
		return 0
	}
	added := 0
	for _, rec := range harvested {
		if r.mergePeerLocked(rec) {
			added++
		}
	}
	return added
}

// +checklocks:r.mu
func (r *DedicatedNetworkRunner) pruneStaleLocked(now time.Time) {
	for h, rec := range r.peers {
		if !dedicatedPeerHasRoutableAddress(rec) || !dedicatedPeerFresh(rec, now) {
			delete(r.peers, h)
		}
	}
}

// +checklocks:r.mu
func (r *DedicatedNetworkRunner) mergePeerLocked(rec PeerRecord) bool {
	if prev, exists := r.peers[rec.Hash]; exists {
		if !rec.PublishedAt.After(prev.PublishedAt) {
			return false
		}
		rec.Stats.FirstSeen = prev.Stats.FirstSeen
		r.peers[rec.Hash] = rec
		return false
	}
	if len(r.peers) >= maxDedicatedSeedFiles {
		return false
	}
	r.peers[rec.Hash] = rec
	return true
}

// Refresh reloads seed files, harvests live NetDB peers, optionally includes
// the local advertised floodfill router as a bootstrap anchor, and signs and
// publishes the dedicated SU3 archive.
func (r *DedicatedNetworkRunner) Refresh(ctx context.Context) {
	if r == nil || r.cfg.PrivKey == nil || r.cfg.Server == nil {
		return
	}
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	now := time.Now()
	if r.cfg.SeedDir != "" {
		if seedPeers, err := loadVerifiedSeedDir(r.cfg.SeedDir, r.cfg.NetID); err == nil {
			r.mu.Lock()
			for _, rec := range seedPeers {
				if dedicatedPeerHasRoutableAddress(rec) && dedicatedPeerFresh(rec, now) {
					r.mergePeerLocked(rec)
				}
			}
			r.mu.Unlock()
		}
	}
	r.mu.Lock()
	sub := r.subsystem
	r.mu.Unlock()
	if sub != nil {
		r.harvestFromSubsystem(sub)
	}

	now = time.Now()
	r.mu.Lock()
	r.pruneStaleLocked(now)
	snapshot := make(map[foundation.Hash]PeerRecord, len(r.peers)+1)
	for h, rec := range r.peers {
		if dedicatedPeerPackageEligible(rec, now) {
			snapshot[h] = rec
		}
	}
	r.mu.Unlock()

	if sub != nil {
		if localRaw, err := sub.ExportLocalRouterInfo(); err == nil && len(localRaw) > 0 {
			if rec, ri, parseErr := parseAndVerifyRouterInfoForNet(localRaw, r.cfg.NetID); parseErr == nil && routerInfoHasRoutableAddress(ri) {
				snapshot[rec.Hash] = rec
			}
		}
	}

	if len(snapshot) == 0 {
		if r.su3Path != "" {
			loadPersistedDedicatedPackage(r.cfg.NetID, r.su3Path, r.cfg.Server, now)
		}
		return
	}
	pkg, err := packageDedicatedPeerMap(snapshot, r.cfg.SignerID, r.cfg.PrivKey, now)
	if err != nil {
		if r.cfg.Logger != nil {
			r.cfg.Logger.Warn("failed to package dedicated reseed archive", "netid", r.cfg.NetID, "error", err)
		}
		return
	}
	if r.cfg.RefreshInterval > 0 {
		pkg.Stats.EpochStartedAt = now.Truncate(r.cfg.RefreshInterval)
	}
	publishDedicatedPackage(r.cfg.NetID, r.su3Path, pkg, r.cfg.Server, r.cfg.Logger)
	_ = ctx
}

// ImportRouterInfo verifies raw against this runner's netID, persists it into
// <seedDir>/net-<netID>/, admits it into the live dedicated NetDB (if running),
// and immediately republishes the signed dedicated SU3 archive.
func (r *DedicatedNetworkRunner) ImportRouterInfo(ctx context.Context, raw []byte) (foundation.Hash, error) {
	rec, _, err := parseAndVerifyRouterInfoForNet(raw, r.cfg.NetID)
	if err != nil {
		return foundation.Hash{}, err
	}
	if r.cfg.SeedDir != "" {
		dir := filepath.Join(r.cfg.SeedDir, fmt.Sprintf("net-%d", r.cfg.NetID))
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
			return foundation.Hash{}, fmt.Errorf("create dedicated seed dir: %w", mkErr)
		}
		fileName := "routerInfo-" + foundation.EncodeI2PBase64(rec.Hash[:]) + ".dat"
		if writeErr := writeFileAtomic(filepath.Join(dir, fileName), raw, 0o600); writeErr != nil {
			return foundation.Hash{}, fmt.Errorf("persist dedicated seed file: %w", writeErr)
		}
	}
	r.mu.Lock()
	r.mergePeerLocked(rec)
	sub := r.subsystem
	r.mu.Unlock()
	if sub != nil {
		if _, importErr := sub.ImportRouterInfo(ctx, raw); importErr != nil {
			return foundation.Hash{}, importErr
		}
	}
	r.Refresh(ctx)
	return rec.Hash, nil
}

// ExportLocalRouterInfo returns the signed RouterInfo of this dedicated
// network's embedded floodfill router, if crawling is active.
func (r *DedicatedNetworkRunner) ExportLocalRouterInfo() ([]byte, error) {
	r.mu.Lock()
	sub := r.subsystem
	r.mu.Unlock()
	if sub == nil {
		return nil, errDedicatedCrawlerInactive
	}
	return sub.ExportLocalRouterInfo()
}

// ExportPeerRouterInfo returns a copy of a known dedicated peer's RouterInfo.
func (r *DedicatedNetworkRunner) ExportPeerRouterInfo(hash foundation.Hash) ([]byte, bool) {
	r.mu.Lock()
	rec, ok := r.peers[hash]
	sub := r.subsystem
	r.mu.Unlock()
	if ok && len(rec.Raw) > 0 {
		return bytes.Clone(rec.Raw), true
	}
	if sub != nil {
		return sub.ExportPeerRouterInfo(hash)
	}
	return nil, false
}

// PeerSnapshot returns all currently indexed dedicated peers sorted by hash.
func (r *DedicatedNetworkRunner) PeerSnapshot() []PeerRecord {
	r.mu.Lock()
	out := make([]PeerRecord, 0, len(r.peers))
	for _, rec := range r.peers {
		out = append(out, rec)
	}
	r.mu.Unlock()
	slices.SortFunc(out, func(a, b PeerRecord) int {
		return bytes.Compare(a.Hash[:], b.Hash[:])
	})
	return out
}

func dedicatedNetworkDisplayName(netID uint8) string {
	switch netID {
	case 105:
		return "IVNP Dedicated"
	case 106:
		return "IVNP Testnet"
	default:
		return fmt.Sprintf("IVNP Net %d", netID)
	}
}

func enabledDedicatedTransports(p NetworkTransportPolicy) []string {
	transports := make([]string, 0, 4)
	if !p.DisableVQUIC {
		transports = append(transports, "VQUIC")
	}
	if !p.DisableVTLS {
		transports = append(transports, "VTLS")
	}
	if !p.DisableNTCP2 {
		transports = append(transports, "NTCP2")
	}
	if !p.DisableSSU2 {
		transports = append(transports, "SSU2")
	}
	return transports
}

const (
	dedicatedTelemetryCacheTTL              = 2 * time.Second
	dedicatedRouterDefaultMaxTransitTunnels = 2048
)

// refreshCrawlerTelemetry updates the cached crawler readiness snapshot and
// parsed local RouterInfo without holding r.mu across subsystem calls or
// re-verifying unchanged RouterInfo bytes.
func (r *DedicatedNetworkRunner) refreshCrawlerTelemetry(ctx context.Context, sub *node.Subsystem) {
	if r == nil || sub == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	running := sub.Status().Running
	statusCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	clientStatus, statusErr := sub.ClientStatus(statusCtx)
	cancel()

	localRaw, localErr := sub.ExportLocalRouterInfo()
	var (
		updateLocal bool
		localValid  bool
		localRec    PeerRecord
	)
	if localErr == nil && len(localRaw) > 0 {
		r.mu.Lock()
		unchanged := bytes.Equal(r.cachedLocalRaw, localRaw)
		r.mu.Unlock()
		if !unchanged {
			updateLocal = true
			if rec, ri, parseErr := parseAndVerifyRouterInfoForNet(localRaw, r.cfg.NetID); parseErr == nil && routerInfoHasRoutableAddress(ri) {
				localValid = true
				localRec = rec
			}
		}
	}

	now := time.Now()
	r.mu.Lock()
	r.cachedRunning = running
	if statusErr == nil {
		r.cachedStatus = clientStatus
		r.cachedStatusValid = true
	}
	r.cachedStatusAt = now
	if updateLocal {
		r.cachedLocalRaw = bytes.Clone(localRaw)
		r.cachedLocalRec = localRec
		r.cachedLocalValid = localValid
	}
	r.mu.Unlock()
}

// StatsSnapshot computes aggregate operational metrics for this dedicated
// network without exposing peer IP addresses, router hashes, SNIs, or ShortIDs.
func (r *DedicatedNetworkRunner) StatsSnapshot(ctx context.Context) DedicatedNetworkStats {
	if r == nil {
		return DedicatedNetworkStats{}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	r.mu.Lock()
	sub := r.subsystem
	needRefresh := sub != nil && (r.cachedStatusAt.IsZero() || time.Since(r.cachedStatusAt) >= dedicatedTelemetryCacheTTL)
	r.mu.Unlock()
	if needRefresh {
		r.refreshCrawlerTelemetry(ctx, sub)
	}

	var (
		totalIndexed   int
		reachable      int
		floodfills     int
		transports     TransportBreakdown
		distribution   [256]uint16
		coveredBuckets int
		seenSubnets16  = make(map[[2]byte]struct{})
		seenSubnets24  = make(map[[3]byte]struct{})
		seenV4         = make(map[netip.Addr]struct{})
		seenV6         = make(map[netip.Addr]struct{})
		seenFamilies   = make(map[string]struct{})
	)
	accumulate := func(p PeerRecord) {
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
	}

	r.mu.Lock()
	cfg := r.cfg
	hasLocal := r.subsystem != nil && r.cachedLocalValid
	localRec := r.cachedLocalRec
	cachedRunning := r.subsystem != nil && r.cachedRunning
	cachedStatusValid := r.subsystem != nil && r.cachedStatusValid
	cachedStatus := r.cachedStatus
	for h, p := range r.peers {
		if hasLocal && h == localRec.Hash {
			continue
		}
		accumulate(p)
	}
	r.mu.Unlock()
	if hasLocal {
		accumulate(localRec)
	}

	var (
		crawler        DedicatedCrawlerStats
		enabledTrNames []string
	)
	if cfg.CrawlEnabled {
		enabledTrNames = enabledDedicatedTransports(cfg.TransportPolicy)
		crawler = DedicatedCrawlerStats{
			Enabled:     true,
			Running:     cachedRunning,
			Floodfill:   true,
			Transit:     cfg.Transit,
			IPv6:        cfg.IPv6,
			MaxSessions: cmp.Or(cfg.MaxSessions, defaultDedicatedMaxSessions),
		}
		if cfg.Transit {
			crawler.MaxTransitTunnels = cmp.Or(cfg.MaxTransitTunnels, dedicatedRouterDefaultMaxTransitTunnels)
			crawler.MaxTransitBPS = cfg.MaxTransitBPS
		}
		if cachedStatusValid {
			crawler.Ready = cachedStatus.Ready
			crawler.Floodfill = cachedStatus.Readiness.FloodfillConfigured
			crawler.Transit = cachedStatus.Readiness.TransitConfigured
			crawler.RouterReachable = cachedStatus.Readiness.RouterReachable
			crawler.NetDBRouters = cachedStatus.Readiness.NetDBRouters
			crawler.ExploratoryInboundTunnels = cachedStatus.Readiness.ExploratoryInboundTunnels
			crawler.ExploratoryOutboundTunnels = cachedStatus.Readiness.ExploratoryOutboundTunnels
			crawler.ParticipatingTunnels = cachedStatus.Readiness.ParticipatingTunnels
		}
	}

	return DedicatedNetworkStats{
		NetworkID:         cfg.NetID,
		Name:              dedicatedNetworkDisplayName(cfg.NetID),
		ArchivePath:       fmt.Sprintf("/i2pseeds.su3?netid=%d", cfg.NetID),
		AltArchivePath:    fmt.Sprintf("/net/%d/i2pseeds.su3", cfg.NetID),
		EnabledTransports: enabledTrNames,
		TotalIndexed:      totalIndexed,
		ReachablePeers:    reachable,
		FloodfillPeers:    floodfills,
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
			CoveragePercent: float64(coveredBuckets) / 256.0 * 100.0,
			Distribution:    distribution,
		},
		Crawler: crawler,
	}
}
