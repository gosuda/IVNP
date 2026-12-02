package main

import (
	"net/netip"
	"time"

	"gosuda.org/ivnp/foundation"
)

const (
	// MaxStorePeers bounds in-memory peer tracking to prevent unbounded RAM growth.
	MaxStorePeers = 5000

	// DefaultProbeRateLimit bounds outbound probes to avoid flooding peers while actively verifying network state.
	DefaultProbeRateLimit = 8.0 // probes per second
	DefaultProbeBurst     = 16.0

	// ProbeStatsWindow is the trailing observation window for the selection
	// hard gate's probe success-rate requirement.
	ProbeStatsWindow = 3 * time.Hour

	// Probe cooldowns differentiated by peer state:
	ProbeCooldownReachable = 3 * time.Minute  // loosened from 10m
	ProbeCooldownFailed    = 90 * time.Second // recheck failed peers sooner
	ProbeCooldownInterval  = 3 * time.Minute  // default fallback interval
	ProbeCooldownMaxFailed = 30 * time.Minute // maximum backoff for persistently failing peers

	// Default exploration DHT query budgets per pass:
	DefaultExploreBudgetExpansion   = 24 // Reachable < 1024: bounded active exploration
	DefaultExploreBudgetMaintenance = 8  // Reachable >= 1024: targeted sparse repair
)

// ExplorationMode tracks the dynamic budget allocation phase.
type ExplorationMode string

const (
	ExplorationModeExpansion   ExplorationMode = "expansion"   // Reachable < 1024: aggressive exploration & newcomer probing
	ExplorationModeMaintenance ExplorationMode = "maintenance" // Reachable >= 1024: targeted sparse repair & quality tracking
)

// PeerStats tracks connectivity, stability, and latency observations for a router.
type PeerStats struct {
	TotalProbes         int64         `json:"total_probes"`
	SuccessProbes       int64         `json:"success_probes"`
	ConsecutiveFails    int           `json:"consecutive_fails"`
	FirstSeen           time.Time     `json:"first_seen"`
	LastSeen            time.Time     `json:"last_seen"`
	LastProbed          time.Time     `json:"last_probed"`
	EWMARTT             time.Duration `json:"ewma_rtt"`
	LastRTT             time.Duration `json:"last_rtt"`
	IsReachable         bool          `json:"is_reachable"`
	TunnelBuildAccepted bool          `json:"tunnel_build_accepted,omitempty"`
	LastTunnelAccepted  time.Time     `json:"last_tunnel_accepted,omitempty"`
	// Trailing probe window used by the selection hard gate: a fixed
	// observation window reset once it ages past ProbeWindow duration.
	WinStart   time.Time `json:"win_start"`
	WinProbes  int64     `json:"win_probes"`
	WinSuccess int64     `json:"win_success"`
}

// PeerRecord holds a parsed RouterInfo, its raw wire payload, and indexed network properties.
type PeerRecord struct {
	Hash        foundation.Hash `json:"hash"`
	Raw         []byte          `json:"raw"`
	PublishedAt time.Time       `json:"published_at"`
	IsFloodfill bool            `json:"is_floodfill"`
	Family      string          `json:"family,omitempty"`
	IPv4        []netip.Addr    `json:"ipv4,omitempty"`
	IPv6        []netip.Addr    `json:"ipv6,omitempty"`
	Ports       []uint16        `json:"ports,omitempty"`
	TCPPorts    []uint16        `json:"tcp_ports,omitempty"`
	UDPPorts    []uint16        `json:"udp_ports,omitempty"`
	HasNTCP2    bool            `json:"has_ntcp2"`
	HasSSU2     bool            `json:"has_ssu2"`
	HasVTLS     bool            `json:"has_vtls,omitempty"`
	HasVQUIC    bool            `json:"has_vquic,omitempty"`
	Stats       PeerStats       `json:"stats"`
	Score       float64         `json:"score"`
}

// ReseedPackage contains pre-rendered, signed reseed archives and their metadata.
type ReseedPackage struct {
	GeneratedAt    time.Time
	SU3Data        []byte
	ETag           string
	Stats          PackageStats
	PeerCount      int
	FloodfillCount int
}

type RTTStats struct {
	MinMs int64 `json:"min_ms"`
	AvgMs int64 `json:"avg_ms"`
	P50Ms int64 `json:"p50_ms"`
	P90Ms int64 `json:"p90_ms"`
	P99Ms int64 `json:"p99_ms"`
	MaxMs int64 `json:"max_ms"`
}

type DiversityStats struct {
	UniqueIPv4Subnets16 int `json:"unique_ipv4_subnets_16"`
	UniqueIPv4Subnets24 int `json:"unique_ipv4_subnets_24"`
	UniqueIPv4Count     int `json:"unique_ipv4_count"`
	UniqueIPv6Count     int `json:"unique_ipv6_count"`
	UniqueFamilies      int `json:"unique_families"`
}

type KBucketStats struct {
	TotalBuckets    int         `json:"total_buckets"`
	CoveredBuckets  int         `json:"covered_buckets"`
	CoveragePercent float64     `json:"coverage_percent"`
	Distribution    [256]uint16 `json:"distribution"`
}

type PackageStats struct {
	// Pointer-bearing fields first to minimize GC pointer scan span.
	GateLevel       string    `json:"gate_level,omitempty"`
	ETag            string    `json:"etag"`
	EpochStartedAt  time.Time `json:"epoch_started_at"`
	LastGeneratedAt time.Time `json:"last_generated_at"`

	// Pointer-free tail.
	PeerCount                int      `json:"peer_count"`
	FloodfillCount           int      `json:"floodfill_count"`
	FloodfillRatio           float64  `json:"floodfill_ratio"`
	IPv4OnlyCount            int      `json:"ipv4_only_count"`
	IPv4OnlyRatio            float64  `json:"ipv4_only_ratio"`
	DualStackCount           int      `json:"dual_stack_count"`
	DualStackRatio           float64  `json:"dual_stack_ratio"`
	IPv6OnlyCount            int      `json:"ipv6_only_count"`
	IPv6OnlyRatio            float64  `json:"ipv6_only_ratio"`
	AverageAvailability      float64  `json:"average_availability"`
	DirectlyReachableCount   int      `json:"directly_reachable_count"`
	DirectlyReachableRatio   float64  `json:"directly_reachable_ratio"`
	TunnelBuildAcceptedCount int      `json:"tunnel_build_accepted_count"`
	TunnelBuildAcceptedRatio float64  `json:"tunnel_build_accepted_ratio"`
	RTT                      RTTStats `json:"rtt"`
	QualifiedCount           int      `json:"qualified_count"`
	DiversePoolCount         int      `json:"diverse_pool_count"`
	CoverageGapLZ            int      `json:"coverage_gap_lz"`
	UniqueIPv4Subnets16      int      `json:"unique_ipv4_subnets_16"`
	UniqueIPv6Subnets48      int      `json:"unique_ipv6_subnets_48"`
	UniqueFamilies           int      `json:"unique_families"`
	V2TransportCount         int      `json:"v2_transport_count"`
	SU3SizeBytes             int      `json:"su3_size_bytes"`
	NextRefreshETA           int64    `json:"next_refresh_eta_seconds"`
	RefreshIntervalSeconds   int64    `json:"refresh_interval_seconds"`
	// Bundle composition: distribution and uniqueness within the selected set.
	BucketDistribution [256]uint16 `json:"bucket_distribution"`
	BucketFloodfill    [256]uint16 `json:"bucket_floodfill"`
}

// TransportBreakdown summarizes advertised transport counts across indexed peers.
type TransportBreakdown struct {
	NTCP2 int `json:"ntcp2"`
	SSU2  int `json:"ssu2"`
	VTLS  int `json:"vtls"`
	VQUIC int `json:"vquic"`
}

// DedicatedCrawlerStats exposes aggregate operational state for a dedicated
// network's embedded floodfill/transit runner without revealing peer IPs,
// router hashes, Veil SNIs, or ShortIDs.
type DedicatedCrawlerStats struct {
	NetDBRouters               uint64 `json:"netdb_routers"`
	ExploratoryInboundTunnels  uint64 `json:"exploratory_inbound_tunnels"`
	ExploratoryOutboundTunnels uint64 `json:"exploratory_outbound_tunnels"`
	ParticipatingTunnels       uint64 `json:"participating_tunnels"`
	MaxTransitBPS              int64  `json:"max_transit_bps"`
	MaxTransitTunnels          int    `json:"max_transit_tunnels"`
	MaxSessions                int    `json:"max_sessions"`
	Enabled                    bool   `json:"enabled"`
	Running                    bool   `json:"running"`
	Ready                      bool   `json:"ready"`
	Floodfill                  bool   `json:"floodfill"`
	Transit                    bool   `json:"transit"`
	IPv6                       bool   `json:"ipv6"`
	RouterReachable            bool   `json:"router_reachable"`
}

// DedicatedNetworkStats captures aggregate telemetry and archive state for one
// co-served dedicated IVNP network (for example netId 105).
type DedicatedNetworkStats struct {
	// Pointer-bearing fields first.
	Name              string       `json:"name"`
	ArchivePath       string       `json:"archive_path"`
	AltArchivePath    string       `json:"alt_archive_path"`
	EnabledTransports []string     `json:"enabled_transports,omitempty"`
	LastGeneratedAt   time.Time    `json:"last_generated_at"`
	Package           PackageStats `json:"package"`

	// Pointer-free tail.
	TotalIndexed   int                   `json:"total_indexed"`
	ReachablePeers int                   `json:"reachable_peers"`
	FloodfillPeers int                   `json:"floodfill_peers"`
	PublishedPeers int                   `json:"published_peers"`
	Transports     TransportBreakdown    `json:"transports"`
	Diversity      DiversityStats        `json:"diversity"`
	KBuckets       KBucketStats          `json:"kbuckets"`
	Crawler        DedicatedCrawlerStats `json:"crawler"`
	NetworkID      uint8                 `json:"network_id"`
}

type DetailedStatsResponse struct {
	// Pointer-bearing fields first; Package's 4 pointer-bearing fields stay contiguous
	// with these so GC stops scanning before the pointer-free metrics and KBuckets tail.
	Version           string                  `json:"version"`
	ExplorationMode   ExplorationMode         `json:"exploration_mode,omitempty"`
	SignerID          string                  `json:"signer_id,omitempty"`
	CertificatePEM    string                  `json:"certificate_pem,omitempty"`
	PublicKeyPEM      string                  `json:"public_key_pem,omitempty"`
	DedicatedNetworks []DedicatedNetworkStats `json:"dedicated_networks,omitempty"`
	LastGeneratedAt   time.Time               `json:"last_generated_at"`
	Package           PackageStats            `json:"package"`

	// Pointer-free tail.
	UptimeSeconds  int64              `json:"uptime_seconds"`
	TotalIndexed   int                `json:"total_indexed"`
	ReachablePeers int                `json:"reachable_peers"`
	FloodfillPeers int                `json:"floodfill_peers"`
	PublishedPeers int                `json:"published_peers"`
	AverageEWMARTT time.Duration      `json:"average_ewma_rtt_ms"`
	RTT            RTTStats           `json:"rtt"`
	Transports     TransportBreakdown `json:"transports"`
	Diversity      DiversityStats     `json:"diversity"`
	KBuckets       KBucketStats       `json:"kbuckets"`
	NetworkID      uint8              `json:"network_id"`
}
