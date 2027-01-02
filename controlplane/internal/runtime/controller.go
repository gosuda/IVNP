// Package noderuntime owns router control state, policy, and maintenance.
package noderuntime

import (
	"cmp"
	"context"
	"crypto/ecdh"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/reseed"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/bounds"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/netaddr"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/observability"
	"gosuda.org/ivnp/state"
)

var (
	ErrStarted                     = errors.New("daemon: already started")
	ErrProxyWithoutTunnels         = errors.New("daemon: proxies require enabled tunnels")
	ErrTooManyDestinations         = errors.New("daemon: too many destinations")
	ErrDuplicateDestination        = errors.New("daemon: duplicate destination identity")
	ErrReseedUnavailable           = errors.New("daemon: reseed is unavailable")
	ErrTunnelProbeUnavailable      = errors.New("daemon: tunnel probe is unavailable")
	ErrExplorationUnavailable      = errors.New("daemon: exploration is unavailable")
	ErrStateConflict               = errors.New("router: persistent state conflicts with embedded ownership")
	ErrLocalRouterInfoUnpublished  = errors.New("controlplane: local router info not yet published")
	ErrInvalidAdvertisedAddr       = errors.New("controlplane: invalid advertised transport address")
	errRouterSigningKeyUnavailable = errors.New("daemon: router signing key unavailable")
	errNetDBTargetUnsupportedKey   = errors.New("daemon: netdb target lacks X25519 key for relayed Noise-N wrapping")
)

const (
	daemonHealthProbeTimeoutMillis                 = uint64(time.Minute / time.Millisecond)
	daemonHealthFailureThreshold                   = 2
	daemonRouterInfoRefreshIntervalMillis          = uint64((30 * time.Minute) / time.Millisecond)
	daemonExplorerPublicIdleTarget                 = 500
	daemonExplorerDedicatedIdleTarget              = 64
	daemonExplorerIdleCheckIntervalMillis          = uint64((10 * time.Minute) / time.Millisecond)
	daemonExplorerDedicatedIdleCheckIntervalMillis = uint64((30 * time.Second) / time.Millisecond)
	daemonNetDBLookupTimeoutMillis                 = uint64((30 * time.Second) / time.Millisecond)
	daemonDestinationNetDBLookupTimeoutMillis      = uint64((2 * time.Minute) / time.Millisecond)
	daemonNetDBLookupCandidates                    = 32
	daemonTunnelBuildCandidates                    = 512
	daemonNetDBExplorationBootstrapDelay           = time.Second
	daemonNetDBExplorationSteadyDelay              = 5 * time.Second
	daemonNetDBSaveIntervalMillis                  = uint64((30 * time.Second) / time.Millisecond)
	daemonMaxDestinations                          = 256
)

func healthProbeTimeout(cfg state.ConfigurationOperating) uint64 {
	timeout := uint64(cfg.Tunnel.ProbeTimeout / time.Millisecond)
	return cmp.Or(timeout, daemonHealthProbeTimeoutMillis)
}

func healthProbeMinInterval(cfg state.ConfigurationOperating) uint64 {
	switch cfg.Network.Profile {
	case state.ConfigurationNetworkProfileDirect:
		return uint64((10 * time.Second) / time.Millisecond)
	case state.ConfigurationNetworkProfileDedicated:
		return uint64((10 * time.Second) / time.Millisecond)
	case state.ConfigurationNetworkProfileClient:
		return uint64((30 * time.Second) / time.Millisecond)
	default:
		return uint64((30 * time.Second) / time.Millisecond)
	}
}

func explorerIdleTarget(cfg state.ConfigurationOperating) int {
	switch cfg.Network.Profile {
	case state.ConfigurationNetworkProfileDedicated:
		return max(cfg.NetDB.MinRouters, daemonExplorerDedicatedIdleTarget)
	case state.ConfigurationNetworkProfileDirect, state.ConfigurationNetworkProfileClient:
		return max(cfg.NetDB.MinRouters, 1)
	default:
		return daemonExplorerPublicIdleTarget
	}
}

func explorerIdleCheckInterval(cfg state.ConfigurationOperating) uint64 {
	switch cfg.Network.Profile {
	case state.ConfigurationNetworkProfileDedicated, state.ConfigurationNetworkProfileDirect:
		return daemonExplorerDedicatedIdleCheckIntervalMillis
	default:
		return daemonExplorerIdleCheckIntervalMillis
	}
}

func explorerMinFloodfillTarget(cfg state.ConfigurationOperating) int {
	switch cfg.Network.Profile {
	case state.ConfigurationNetworkProfileDedicated, state.ConfigurationNetworkProfileDirect:
		return max(cfg.NetDB.RouterInfoFloodfillK*2, 8)
	case state.ConfigurationNetworkProfileClient:
		return max(cfg.NetDB.RouterInfoFloodfillK*2, 16)
	default:
		return 64
	}
}

func healthProbeFailureThreshold(cfg state.ConfigurationOperating) uint8 {
	threshold := min(max(cmp.Or(cfg.Tunnel.ProbeFailureThreshold, daemonHealthFailureThreshold), 1), math.MaxUint8)
	return uint8(threshold)
}

func tunnelIPRestriction(cfg state.ConfigurationOperating) *uint8 {
	if cfg.Tunnel.DisableIPRestriction {
		zero := uint8(0)
		return &zero
	}
	if cfg.Tunnel.IPRestriction > 0 {
		restriction := uint8(min(cfg.Tunnel.IPRestriction, 4))
		return &restriction
	}
	return nil
}

func loadTrustedCertFiles(paths []string) ([][]byte, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	certs := make([][]byte, 0, len(paths))
	for _, path := range paths {
		file, _, err := state.FilesystemStoreOpenRegular(path)
		if err != nil {
			return nil, fmt.Errorf("open %q: %w", path, err)
		}
		if err := state.FilesystemStoreValidateNoSharedWrite(file); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("%q is group- or world-writable: %w", path, err)
		}
		contents, readErr := state.FilesystemStoreReadBoundedFile(file, 64<<10)
		_ = file.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read %q: %w", path, readErr)
		}
		certs = append(certs, contents)
	}
	return certs, nil
}

func daemonReplyKeyCapacity(buildPending, maxDestinations int) int {
	maxInt := int(^uint(0) >> 1)
	if maxDestinations >= maxInt {
		return maxInt
	}
	managerCount := max(1, maxDestinations+1)
	perManager := tunnel.BuildReplyKeyCapacity(buildPending)
	if managerCount > maxInt/perManager {
		return maxInt
	}
	return managerCount * perManager
}

const (
	daemonLookupReplyKeysPerSlot    = 5
	daemonLookupReplyKeyGraceMillis = uint64(10_000)
)

func daemonLookupReplyKeyPerOwnerCapacity(lookupCapacity int) int {
	maxInt := int(^uint(0) >> 1)
	perOwner := max(1, lookupCapacity)
	if perOwner > maxInt/daemonLookupReplyKeysPerSlot {
		return maxInt
	}
	return perOwner * daemonLookupReplyKeysPerSlot
}

func daemonLookupReplyKeyCapacity(lookupCapacity, maxDestinations int) int {
	maxInt := int(^uint(0) >> 1)
	if maxDestinations >= maxInt {
		return maxInt
	}
	managerCount := max(1, maxDestinations+1)
	perOwner := daemonLookupReplyKeyPerOwnerCapacity(lookupCapacity)
	if managerCount > maxInt/perOwner {
		return maxInt
	}
	return managerCount * perOwner
}

func daemonCreatorBudgetCapacity(buildPending, maxDestinations int) int {
	maxInt := int(^uint(0) >> 1)
	if maxDestinations >= maxInt {
		return maxInt
	}
	managerCount := max(1, maxDestinations+1)
	perManager := max(1, buildPending)
	if managerCount > maxInt/perManager {
		return maxInt
	}
	return managerCount * perManager
}

// NATRuntime provides NAT-PMP and UPnP port mapping discovery interfaces.
type NATRuntime interface {
	NewNATPMP(netip.AddrPort) natPMPClient
	UPnP() upnpClient
	Prefixes() ([]netip.Prefix, error)
	Route(context.Context, string, uint16) (netip.Addr, error)
	RetryInterval() time.Duration
	Wait(context.Context, time.Duration) bool
}

// ControllerOptions supplies the core router's host-owned dependencies.
type ControllerOptions struct {
	Embedded                   bool
	AutoNAT                    bool
	DisableClientDestinations  bool
	DisableVQUICPeerTestHelper bool
	DisableOriginCalibration   bool
	RouterLimit                int
	TaintedCopy                bool
	PromoteToMaster            *bool
	LockRetryInterval          time.Duration
	BootstrapRouterInfos       [][]byte
	ReseedTrustedCerts         [][]byte
	Exploratory                *destination.TunnelPoolConfig
	// SocketRuntime provides low-level network socket creation.
	SocketRuntime dataplane.RouterSocketRuntime
	// SocketControl configures the Control hook on fallback reseed HTTP dials
	// (when HTTPClient is nil) and on Veil origin self-calibration dials. If
	// nil, origin calibration falls back to SocketRuntime's native Dialer.Control.
	SocketControl func(network, address string, c syscall.RawConn) error
	// Transport overrides the default NTCP2/SSU2 transport manager.
	Transport     dataplane.RouterTransportManager
	HTTPClient    *http.Client
	Clock         dataplane.RouterClock
	Logger        *slog.Logger
	Registry      *observability.Registry
	NAT           NATRuntime
	PanicReporter ingress.Reporter
	// PeerAdmission gates transport sessions after the peer RouterInfo is
	// verified and netId-matched; nil admits every authenticated peer. It does
	// not apply to a caller-injected Transport.
	PeerAdmission dataplane.RouterPeerAdmissionFunc
	// VeilNodeSeed optionally overrides the deterministic 32-byte seed used to
	// auto-pin coherent VTLS and VQUIC SNI cohorts across transports (and across
	// multiple Veil networks sharing a port). When zero, NewController derives
	// it deterministically from the router identity hash.
	VeilNodeSeed [32]byte
	// VeilPreferDualStack instructs a VTLS-only controller sharing a port with a
	// VQUIC-listening sibling network to auto-pin from the dual-stack QUIC+TCP
	// cohort pool so every Veil network on the shared port advertises the same
	// cohort and fallback origin.
	VeilPreferDualStack bool
}

type veilNonStandardPortWarner struct {
	logger      *slog.Logger
	vtlsWarned  atomic.Bool
	vquicWarned atomic.Bool
}

func (w *veilNonStandardPortWarner) warnIfNon443(transport string, port uint16) {
	if w == nil || w.logger == nil || port == 0 || port == 443 {
		return
	}
	var warned *atomic.Bool
	switch transport {
	case "VTLS":
		warned = &w.vtlsWarned
	case "VQUIC":
		warned = &w.vquicWarned
	default:
		return
	}
	if !warned.Swap(true) {
		w.logger.Warn("Veil transport using non-standard port; port 443 with SharedPorts is recommended for realistic HTTPS/HTTP3 camouflage", "transport", transport, "port", port)
	}
}

type slogPanicReporter struct{ logger *slog.Logger }

func (r slogPanicReporter) ReportRecoveredPanic(p ingress.Panic) {
	if r.logger != nil {
		r.logger.Error("contained untrusted ingress panic", "boundary", p.Boundary, "peer", p.Peer, "type", p.ValueType)
	}
}

type metricPanicReporter struct {
	metrics *observability.Registry
	next    ingress.Reporter
}

func (r metricPanicReporter) ReportRecoveredPanic(p ingress.Panic) {
	r.metrics.IncIngressRecoveredPanics()
	if r.next != nil {
		r.next.ReportRecoveredPanic(p)
	}
}

// Status represents the overall operational status of the daemon and router.
type Status struct {
	Running bool
	Error   error
	Router  router.Status
}

// TunnelRuntimeSnapshot represents an active tunnel without exposing secret keys.
type TunnelRuntimeSnapshot struct {
	DestinationName string
	Entry           tunnel.Entry
}

// destinationRuntime is the complete client-side ownership boundary. Router
// exploratory/transit components are intentionally not retained here.
//
// Lock order: maintenanceMu -> {publishMu, changeMu}.
type destinationRuntime struct {
	name  string
	local *foundation.LocalDestination
	// +checklocks:maintenanceMu
	ratchet  *dataplane.GarlicRatchetManager
	pool     *tunnel.Pool
	direct   *directCircuitPair
	profiles *tunnel.PeerProfiles
	// +checklocks:maintenanceMu
	build *tunnel.BuildManager
	// +checklocks:maintenanceMu
	maintainer *tunnel.PairedPoolMaintainer
	// +checklocks:maintenanceMu
	health    *tunnel.Health
	requests  *netdb.RequestManager
	publisher *destinationPublisher
	database  *netdb.Database
	replyKeys *dataplane.GarlicReplyKeyRegistry
	// +checklocks:maintenanceMu
	tunnels     *dataplane.TunnelRuntime
	sender      *router.StreamingTunnelSender
	bandwidth   *dataplane.RouterDestinationBandwidthLimiter
	rxBandwidth *dataplane.RouterDestinationBandwidthLimiter
	session     *dataplane.RouterDestinationSession
	// +checklocks:maintenanceMu
	unregister          []func()
	hasPeerRouteWatcher bool
	onRelease           func(*destinationRuntime)
	now                 func() uint64
	// +checklocks:publishMu
	publishTimer *time.Timer
	// +checklocks:changeMu
	changed     chan struct{}
	requestPath destinationRequestPath
	// +checklocks:publishMu
	publishNext time.Time

	tunnelPolicy            destination.TunnelPoolConfig
	ctx                     context.Context
	cancel                  context.CancelFunc
	once                    sync.Once
	maintenanceMu           sync.Mutex
	publishMu               sync.Mutex
	changeMu                sync.Mutex
	released                atomic.Bool
	maintenanceQueued       atomic.Bool
	tunnelMaintenanceDirty  atomic.Bool
	tunnelMaintenanceQueued atomic.Bool
	publishDirty            atomic.Bool
	publishQueued           atomic.Bool
}

func (r *destinationRuntime) maintenanceContext(parent context.Context, timeout time.Duration) (context.Context, func()) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	if r == nil || r.ctx == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(r.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (r *destinationRuntime) release() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		r.released.Store(true)
		if r.cancel != nil {
			r.cancel()
		}
		r.maintenanceMu.Lock()
		r.notifyChanged()
		r.publishMu.Lock()
		if r.publishTimer != nil {
			r.publishTimer.Stop()
			r.publishTimer = nil
		}
		r.publishMu.Unlock()
		// Cancel and join every destination-owned control-plane owner before
		// removing its reply handlers. Late authenticated replies then observe
		// a closed owner rather than stranded pending state.
		if r.maintainer != nil {
			_ = r.maintainer.Close()
		}
		if r.health != nil {
			_ = r.health.Close()
		}
		if r.requests != nil {
			_ = r.requests.Close()
		}
		if r.build != nil {
			_ = r.build.Close()
		}
		if r.publisher != nil {
			r.publisher.Close()
		}
		for _, v := range slices.Backward(r.unregister) {
			v()
		}
		r.unregister = nil
		if r.sender != nil {
			r.sender.ReleaseSensitive()
		}
		if r.pool != nil {
			r.pool.Clear()
		}
		if r.direct != nil {
			r.direct.Close()
		}
		if r.tunnels != nil && r.local != nil {
			r.tunnels.RemoveOwner(r.local.Hash())
		}
		if r.database != nil && r.local != nil {
			r.database.RemovePrivateSubDB(r.local.Hash())
		}
		if r.replyKeys != nil && r.local != nil {
			r.replyKeys.RemoveOwner(r.local.Hash())
		}
		if r.ratchet != nil {
			r.ratchet.ReleaseSensitive()
		}
		if r.local != nil {
			r.local.ReleaseSensitive()
		}
		r.maintenanceMu.Unlock()
		if r.onRelease != nil {
			r.onRelease(r)
		}
	})
}

func (r *destinationRuntime) active() bool {
	return r != nil && !r.released.Load()
}

// +checklocksexclude:r.changeMu
func (r *destinationRuntime) changes() <-chan struct{} {
	r.changeMu.Lock()
	defer r.changeMu.Unlock()
	if r.changed == nil {
		r.changed = make(chan struct{})
	}
	return r.changed
}

// +checklocksexclude:r.changeMu
func (r *destinationRuntime) notifyChanged() {
	r.changeMu.Lock()
	defer r.changeMu.Unlock()
	if r.changed != nil {
		close(r.changed)
		r.changed = nil
	}
}

func (r *destinationRuntime) maintain(ctx context.Context, now uint64) error {
	if r == nil {
		return nil
	}
	r.maintenanceMu.Lock()
	defer r.maintenanceMu.Unlock()
	if r.released.Load() {
		return nil
	}
	var result error
	if r.direct != nil {
		result = errors.Join(result, r.direct.Ensure(now))
	}
	if r.maintainer != nil {
		_, err := r.maintainer.Maintain(ctx)
		result = errors.Join(result, err)
	}
	if r.sender != nil {
		r.sender.MaintainScratch()
	}
	if r.requests != nil {
		r.requests.Expire(now)
	}
	if r.health != nil {
		_, err := r.health.Expire(ctx)
		result = errors.Join(result, err)
		if err == nil && r.maintainer != nil {
			if pair, ok := r.maintainer.Pair(now); ok && pair.PeerCount != 0 {
				_, err = r.health.Probe(ctx, pair, foundation.Hash{})
				if !errors.Is(err, tunnel.ErrProbePending) && !errors.Is(err, tunnel.ErrProbeNotReady) {
					result = errors.Join(result, err)
				}
			}
		}
	}
	return result
}

func (r *destinationRuntime) maintainTunnels(ctx context.Context) (int, error) {
	if r == nil {
		return 0, nil
	}
	r.maintenanceMu.Lock()
	defer r.maintenanceMu.Unlock()
	defer r.notifyChanged()
	if r.released.Load() || r.maintainer == nil {
		return 0, nil
	}
	if r.direct != nil && r.now != nil {
		_ = r.direct.Ensure(r.now())
	}
	return r.maintainer.Maintain(ctx)
}

func (r *destinationRuntime) poolReadyCounts() (int, int) {
	if r == nil || r.pool == nil || r.now == nil {
		return 0, 0
	}
	return r.pool.ReadyCounts(r.now())
}

func (r *destinationRuntime) clearFailurePenalties() {
	if r == nil || r.sender == nil {
		return
	}
	r.sender.ClearFailurePenalties()
}

func (r *destinationRuntime) resetPreparedRoutes() {
	if r == nil || r.sender == nil {
		return
	}
	r.sender.ResetPreparedRoutes()
}

func (r *destinationRuntime) resetHealthCooldowns() {
	if r == nil {
		return
	}
	r.maintenanceMu.Lock()
	defer r.maintenanceMu.Unlock()
	if r.released.Load() || r.health == nil {
		return
	}
	r.health.ResetCooldowns()
}

func (r *destinationRuntime) forceReplaceRelayed() {
	if r == nil {
		return
	}
	r.maintenanceMu.Lock()
	defer r.maintenanceMu.Unlock()
	if r.released.Load() || r.maintainer == nil {
		return
	}
	markedInbound, _ := r.maintainer.ForceReplaceRelayedByDirection()
	if markedInbound > 0 && r.publisher != nil {
		r.publisher.InvalidateConfirmation()
	}
}

// Controller manages the lifecycle of an embedded IVNP router and its associated local services.
//
// Lock order: destinationMu -> mu -> {stateMu -> netdbSaveMu, clientRuntimesMu}.
type Controller struct {
	config state.ConfigurationOperating
	// +checklocks:mu
	bundle state.SecureStateBundle
	// +checklocks:stateMu
	store *state.SecureStateStore
	// +checklocks:stateMu
	stateLock *state.SecureStateLock
	// +checklocks:stateMu
	taintedDir      string
	masterStatePath string
	// +checklocks:stateMu
	masterKeyPath  string
	masterNetdbDir string
	database       *netdb.Database
	// +checklocks:netdbSaveMu
	netdbStore *netdb.RouterInfoStore
	// +checklocks:netdbSaveMu
	responderStore *netdb.ResponderProfileStore
	// +checklocks:netdbSaveMu
	ssu2TokenStore *router.SSU2TokenStore
	ssu2TokenCache router.SSU2TokenCache
	// +checklocks:stateMu
	responders        *netdb.ResponderProfiles
	transport         dataplane.RouterTransportManager
	vquic             *dataplane.RouterVQUICManager
	punchCoord        *router.DirectPunchCoordinator
	bootstrapPeers    []foundation.Hash
	warmTokenPeers    []foundation.Hash
	explorer          *netdb.Explorer
	localInfo         *router.LocalRouterInfo
	natPublisher      *natMappingPublisher
	explicitEndpoint  *atomic.Bool
	endpointPublishMu *sync.Mutex
	veilPortWarner    *veilNonStandardPortWarner
	veilNodeSeed      [32]byte
	router            *router.Router
	registry          *observability.Registry
	logger            *slog.Logger
	clock             dataplane.RouterClock
	// +checklocks:mu
	admitPeer        dataplane.RouterPeerAdmissionFunc
	admissionGen     atomic.Uint64
	reporter         ingress.Reporter
	service          *dataplane.RouterService
	tunnels          *dataplane.TunnelRuntime
	transitConnector *router.TransitSessionConnector
	pool             *tunnel.Pool
	profiles         *tunnel.PeerProfiles
	tunnelHealth     *tunnel.Health
	replyKeys        *dataplane.GarlicReplyKeyRegistry
	buildManager     *tunnel.BuildManager
	maintainer       *tunnel.PairedPoolMaintainer
	requests         *netdb.RequestManager
	destinations     *dataplane.RouterDestinationManager
	garlicSessions   []*dataplane.GarlicSessionManager
	garlicReceiver   *dataplane.RouterGarlicReceiver
	statusMux        *router.DeliveryStatusMux
	publication      *router.PublicationMaintenance
	// +checklocks:destinationMu
	destinationFactory     *destinationRuntimeFactory
	releaseRouterInfoSeeds func()
	closeNativeTransports  func() error
	buildReplies           *destinationBuildReplyRegistry
	requestHandlers        *destinationRequestRegistry
	destinationPublishers  *destinationPublisherRegistry
	// +checklocks:clientRuntimesMu
	clientRuntimes           []*destinationRuntime
	maintenanceDone          chan struct{}
	explorationDone          chan struct{}
	explorationWake          chan struct{}
	publicationWake          chan struct{}
	destinationWake          chan *destinationRuntime
	destinationTunnelWake    chan *destinationRuntime
	destinationPublishWake   chan *destinationRuntime
	peerTransportWake        chan foundation.Hash
	tunnelWake               chan struct{}
	netdbSaveWake            chan struct{}
	netdbExpiryWake          chan struct{}
	socketControl            func(string, string, syscall.RawConn) error
	originCalibrationTargets []originCalibrationTarget
	originCalibrationWake    chan struct{}
	// +checklocks:exploratoryChangeMu
	exploratoryChanged chan struct{}
	// +checklocks:mu
	startReady chan struct{}
	ctx        context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// +checklocks:mu
	err         error
	teardownErr error

	stateMu               sync.Mutex
	netdbSaveMu           sync.Mutex
	clientRuntimesMu      sync.RWMutex
	destinationMu         sync.Mutex
	exploratoryChangeMu   sync.Mutex
	admissionUpdateMu     sync.Mutex
	mu                    sync.Mutex
	maintenanceWG         sync.WaitGroup
	teardownOnce          sync.Once
	wg                    sync.WaitGroup
	lockRetryInterval     time.Duration
	publishDebounce       time.Duration
	lastNetDBSaveMillis   atomic.Uint64
	peerRouteWatchers     atomic.Int32
	promoted              atomic.Bool
	bootstrapPoolsStarted atomic.Bool
	draining              atomic.Bool
	hasNetDBStores        atomic.Bool
	// +checklocks:stateMu
	promoteToMaster           bool
	embedded                  bool
	disableClientDestinations bool
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
}

// NewController initializes a Daemon with the given configuration and optional runtime overrides.
func NewController(cfg state.ConfigurationOperating, options ControllerOptions) (_ *Controller, resultErr error) {
	if options.Embedded && (cfg.StatePath == "") != (cfg.KeyPath == "") {
		return nil, fmt.Errorf("%w: both state and key paths are required", ErrStateConflict)
	}
	exploratoryInHops := 2
	exploratoryInZeroHop := cfg.Tunnel.ZeroHop
	if exploratoryInZeroHop {
		exploratoryInHops = 0
	} else if cfg.Tunnel.Hops > 0 {
		exploratoryInHops = min(2, cfg.Tunnel.Hops)
	}
	exploratoryOutHops := exploratoryInHops
	exploratoryOutZeroHop := exploratoryInZeroHop || cfg.Tunnel.OutboundZeroHop
	if exploratoryOutZeroHop {
		exploratoryOutHops = 0
	}
	exploratory := destination.TunnelPoolConfig{
		Inbound:     destination.TunnelDirectionConfig{Hops: exploratoryInHops, ZeroHop: exploratoryInZeroHop, Count: cfg.Tunnel.ExploratoryInboundTarget},
		Outbound:    destination.TunnelDirectionConfig{Hops: exploratoryOutHops, ZeroHop: exploratoryOutZeroHop, Count: cfg.Tunnel.ExploratoryOutboundTarget},
		RenewBefore: cfg.Tunnel.RenewBefore,
	}
	if options.Exploratory != nil {
		exploratory = *options.Exploratory
	}
	if cfg.Tunnel.Enabled && options.Embedded {
		if err := validateEmbeddedPool(exploratory); err != nil {
			return nil, err
		}
		cfg.Tunnel.ExploratoryPoolCapacity = 2 * (exploratory.Inbound.Count + exploratory.Inbound.Backup + exploratory.Outbound.Count + exploratory.Outbound.Backup)
	}
	if cfg.State.MaxDestinations < 1 {
		return nil, fmt.Errorf("%w: state max_destinations must be at least 1", state.ConfigurationErrInvalidOperating)
	}
	if err := validateRouterLeaseSetEncTypes(cfg.Router.LeaseSetEncTypes); err != nil {
		return nil, err
	}
	cfg.Router.LeaseSetEncTypes = slices.Clone(cfg.Router.LeaseSetEncTypes)
	if cfg.Network.ID > 255 {
		return nil, fmt.Errorf("daemon: network id %d cannot be used by native transports", cfg.Network.ID)
	}
	hasPartitionKey := cfg.Network.PartitionKey != ([32]byte{})
	if hasPartitionKey {
		partitionAllowed := !cfg.Network.IsPublicDefault() && cfg.Network.VeilAllowed()
		veilOnly := !cfg.NTCP2.Enabled && !cfg.SSU2.Enabled && (cfg.VTLS.Enabled || cfg.VQUIC.Enabled)
		if !partitionAllowed || !veilOnly {
			return nil, fmt.Errorf("%w: partition key requires a non-public Veil-only network", state.ConfigurationErrInvalidOperating)
		}
	}
	var partitionAuthDomain [32]byte
	var partitionShortID [dataplane.VeilShortIDSize]byte
	if hasPartitionKey {
		partitionAuthDomain, partitionShortID = dataplane.VeilDerivePartitionCredentials(uint8(cfg.Network.ID), cfg.Network.PartitionKey)
		defer clear(partitionAuthDomain[:])
	}
	defer clear(cfg.Network.PartitionKey[:])
	if cfg.Tunnel.Enabled && cfg.Tunnel.Lifetime != 10*time.Minute {
		return nil, fmt.Errorf("%w: enabled tunnel lifetime must be exactly 10m", state.ConfigurationErrInvalidOperating)
	}
	if (cfg.HTTPProxy.Enabled || cfg.SOCKS5.Enabled) && !cfg.Tunnel.Enabled {
		return nil, ErrProxyWithoutTunnels
	}
	clock := options.Clock
	if clock == nil {
		clock = dataplane.RouterWallClock{}
	}

	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}

	registry := options.Registry
	if registry == nil {
		registry = observability.NewRegistry()
	}
	registry.SetBootstrapStage(1)
	sockets := options.SocketRuntime
	if sockets == nil {
		sockets = &dataplane.RouterNativeSocketRuntime{}
	}
	if _, alreadyShared := sockets.(dataplane.RouterSharedPortSocketRuntime); !alreadyShared && needsSingleContextSharedPortMux(cfg) {
		sockets = dataplane.RouterNewSharedPortMux(sockets)
	}

	var store *state.SecureStateStore
	var err error
	var taintedDir string
	keepTaintedDir := false
	masterStatePath := cfg.StatePath
	masterKeyPath := cfg.KeyPath
	masterNetdbDir := cfg.StateDir
	if masterNetdbDir == "" && cfg.StatePath != "" {
		masterNetdbDir = filepath.Dir(cfg.StatePath)
	}

	workingStatePath := masterStatePath
	workingKeyPath := masterKeyPath
	workingNetdbDir := masterNetdbDir

	promoteToMaster := cfg.State.PromoteToMaster
	if options.PromoteToMaster != nil {
		promoteToMaster = *options.PromoteToMaster
	}
	lockRetryInterval := cfg.State.LockRetryInterval
	if options.LockRetryInterval > 0 {
		lockRetryInterval = options.LockRetryInterval
	}
	if lockRetryInterval <= 0 {
		lockRetryInterval = 15 * time.Second
	}

	createTainted := func() error {
		tempBase := cmp.Or(cfg.TempDir, os.TempDir())
		if mkErr := os.MkdirAll(tempBase, 0o700); mkErr != nil {
			return fmt.Errorf("daemon: failed to create temp directory base: %w", mkErr)
		}
		td, mkErr := os.MkdirTemp(tempBase, "ivnp-tainted-*")
		if mkErr != nil {
			return fmt.Errorf("daemon: failed to create tainted state directory: %w", mkErr)
		}
		_ = os.Chmod(td, 0o700)
		taintedDir = td

		stateBase := filepath.Base(masterStatePath)
		workingStatePath = filepath.Join(taintedDir, stateBase)
		if cpErr := copyFileIfExists(masterStatePath, workingStatePath); cpErr != nil {
			return fmt.Errorf("daemon: failed to copy state file for tainted mode: %w", cpErr)
		}

		if masterKeyPath != "" {
			keyBase := filepath.Base(masterKeyPath)
			workingKeyPath = filepath.Join(taintedDir, keyBase)
			if cpErr := copyFileIfExists(masterKeyPath, workingKeyPath); cpErr != nil {
				return fmt.Errorf("daemon: failed to copy keys file for tainted mode: %w", cpErr)
			}
		}

		if masterNetdbDir != "" {
			_ = copyFileIfExists(filepath.Join(masterNetdbDir, "netdb.routers"), filepath.Join(taintedDir, "netdb.routers"))
			_ = copyFileIfExists(filepath.Join(masterNetdbDir, "netdb.responders"), filepath.Join(taintedDir, "netdb.responders"))
			_ = copyFileIfExists(filepath.Join(masterNetdbDir, "ssu2.tokens"), filepath.Join(taintedDir, "ssu2.tokens"))
		}
		if cfg.AddressBook.StatePath != "" {
			_ = copyFileIfExists(cfg.AddressBook.StatePath, filepath.Join(taintedDir, filepath.Base(cfg.AddressBook.StatePath)))
		}
		workingNetdbDir = taintedDir
		return nil
	}
	defer func() {
		if !keepTaintedDir && taintedDir != "" {
			_ = os.RemoveAll(taintedDir)
		}
	}()

	if options.TaintedCopy && masterStatePath != "" {
		if err := createTainted(); err != nil {
			return nil, err
		}
	}

	if options.Embedded && workingStatePath == "" {
		if cfg.StateDir != "" || cfg.DataDir != "" || len(cfg.NetDB.BootstrapRouterInfoPaths) != 0 {
			return nil, fmt.Errorf("%w: memory state cannot use filesystem paths", ErrStateConflict)
		}
		store = state.SecureStateNewMemoryStore()
	} else {
		store, err = state.SecureStateNewStore(workingStatePath, workingKeyPath)
	}
	reporter := options.PanicReporter
	if reporter == nil {
		reporter = slogPanicReporter{logger: logger}
	}

	reporter = metricPanicReporter{metrics: registry, next: reporter}
	if err != nil {
		if options.Embedded && workingStatePath != "" {
			return nil, errors.Join(ErrStateConflict, err)
		}
		return nil, err
	}
	store.MaxStateBytes = int(cfg.State.MaxBytes)
	store.MaxDestinations = cfg.State.MaxDestinations
	store.MaxNameBytes = cfg.State.MaxNameBytes
	keepStore := false
	defer func() {
		if !keepStore && store != nil {
			resultErr = errors.Join(resultErr, store.Close())
		}
	}()
	stateLock, err := store.AcquireLock()
	if err != nil {
		if errors.Is(err, state.SecureStateErrStateLocked) && cfg.State.TaintedCopy && masterStatePath != "" && taintedDir == "" {
			_ = store.Close()
			store = nil
			if mkErr := createTainted(); mkErr != nil {
				return nil, mkErr
			}
			store, err = state.SecureStateNewStore(workingStatePath, workingKeyPath)
			if err != nil {
				if options.Embedded && workingStatePath != "" {
					return nil, errors.Join(ErrStateConflict, err)
				}
				return nil, err
			}
			store.MaxStateBytes = int(cfg.State.MaxBytes)
			store.MaxDestinations = cfg.State.MaxDestinations
			store.MaxNameBytes = cfg.State.MaxNameBytes
			stateLock, err = store.AcquireLock()
		}
		if err != nil {
			if options.Embedded && workingStatePath != "" {
				return nil, errors.Join(ErrStateConflict, err)
			}
			return nil, err
		}
	}
	keepStateLock := false
	defer func() {
		if !keepStateLock {
			resultErr = errors.Join(resultErr, stateLock.Close())
		}
	}()
	bundle, err := store.LoadOrCreate()
	if err != nil {
		if options.Embedded && workingStatePath != "" {
			return nil, errors.Join(ErrStateConflict, err)
		}
		return nil, err
	}
	keepBundle := false
	defer func() {
		if !keepBundle {
			bundle.ReleaseSensitive()
		}
	}()
	hasIdentities := len(bundle.Destinations) != 0 || len(bundle.DestinationPrivate) != 0
	hasPolicies := len(bundle.EncryptedLeaseSetPolicies) != 0 || len(bundle.DestinationAddressPolicies) != 0
	if options.Embedded && (hasIdentities || hasPolicies) {
		return nil, fmt.Errorf("%w: named application state requires the daemon", ErrStateConflict)
	}
	if cfg.Tunnel.Enabled && !options.DisableClientDestinations && len(bundle.Destinations)+len(bundle.DestinationPrivate) > cfg.State.MaxDestinations {
		return nil, ErrTooManyDestinations
	}
	decodedDestinations := make(map[string]*foundation.LocalDestination, len(bundle.DestinationPrivate))
	defer func() {
		for _, local := range decodedDestinations {
			local.ReleaseSensitive()
		}
	}()
	if cfg.Tunnel.Enabled && !options.Embedded && !options.DisableClientDestinations {
		if bundle.DestinationPrivate == nil {
			bundle.DestinationPrivate = make(map[string][]byte)
		}
		migrated := false
		for name, encoded := range bundle.DestinationPrivate {
			if _, encrypted := bundle.EncryptedLeaseSetPolicies[name]; encrypted {
				continue
			}
			local, importErr := foundation.ImportLocalDestination(encoded)
			if importErr != nil {
				return nil, importErr
			}
			identity, identityErr := local.Identity()
			oldHash := local.Hash()
			if identityErr != nil {
				local.ReleaseSensitive()
				return nil, identityErr
			}
			if identity.CryptoKeyType() == foundation.CryptoElGamal {
				decodedDestinations[name] = local
				continue
			}
			local.ReleaseSensitive()
			replacement, generateErr := foundation.GenerateLegacyLocalDestination()
			if generateErr != nil {
				return nil, generateErr
			}
			private, privateErr := destinationPrivate(replacement)
			newHash := replacement.Hash()
			if privateErr != nil {
				replacement.ReleaseSensitive()
				return nil, privateErr
			}
			decodedDestinations[name] = replacement
			clear(encoded)
			bundle.DestinationPrivate[name] = private
			migrated = true
			logger.Warn("rotated incompatible public destination identity", "destination", name,
				"old_hash", foundation.EncodeI2PBase64(oldHash[:]), "new_hash", foundation.EncodeI2PBase64(newHash[:]))
		}
		legacyHashes := make(map[foundation.Hash]string, len(bundle.Destinations))
		for name, address := range bundle.Destinations {
			if previous, exists := legacyHashes[address.Hash]; exists {
				return nil, fmt.Errorf("%w: %q and %q", ErrDuplicateDestination, previous, name)
			}
			legacyHashes[address.Hash] = name
		}
		for name := range bundle.Destinations {
			local, localErr := foundation.GenerateLegacyLocalDestination()
			if localErr != nil {
				return nil, localErr
			}
			private, privateErr := destinationPrivate(local)
			if privateErr != nil {
				local.ReleaseSensitive()
				return nil, privateErr
			}
			decodedDestinations[name] = local
			bundle.DestinationPrivate[name] = private
			delete(bundle.Destinations, name)
			migrated = true
		}
		if len(bundle.DestinationPrivate) == 0 {
			local, localErr := foundation.GenerateLegacyLocalDestination()
			if localErr != nil {
				return nil, localErr
			}
			private, privateErr := destinationPrivate(local)
			if privateErr != nil {
				local.ReleaseSensitive()
				return nil, privateErr
			}
			decodedDestinations["default"] = local
			bundle.DestinationPrivate["default"] = private
			migrated = true
		}
		if migrated {
			if saveErr := store.Save(bundle); saveErr != nil {
				return nil, saveErr
			}
		}
	}
	database := netdb.NewDatabaseForNetwork(bundle.Router.Hash, cfg.NetDB.BucketCapacity, cfg.Network.ID)
	database.SetIsolateCrossLocalLeases(cfg.Network.IsPublicDefault() || cfg.Network.ID == 2)
	if cfg.NetDB.DisableBucketSubnetQuota {
		database.Routers().SetBucketSubnetQuota(0)
	} else if cfg.NetDB.BucketSubnetQuota > 0 {
		database.Routers().SetBucketSubnetQuota(cfg.NetDB.BucketSubnetQuota)
	}
	// A nonpositive limit keeps the table's BucketCount * BucketCapacity
	// default, so daemon and embedded modes are both bounded.
	if options.RouterLimit > 0 {
		database.Routers().SetRouterLimit(options.RouterLimit)
	}
	database.SetMetrics(registry)
	registry.SetNetDBRouters(uint64(database.Routers().Len()))
	var netdbStore *netdb.RouterInfoStore
	var responderStore *netdb.ResponderProfileStore
	netdbStateDir := workingNetdbDir
	if netdbStateDir != "" {
		store, err := netdb.NewRouterInfoStore(netdb.RouterInfoStoreConfig{
			Path: filepath.Join(netdbStateDir, "netdb.routers"), Database: database, NetworkID: cfg.Network.ID,
		})
		if err != nil {
			return nil, err
		}
		netdbStore = store
		if _, loadErr := netdbStore.Load(uint64(clock.Now().UnixMilli())); loadErr != nil {
			logger.Warn("ignoring invalid NetDB router snapshot", "path", netdbStore.Path(), "error", loadErr)
		}
	}
	var bootstrapPeers []foundation.Hash
	for index, wire := range options.BootstrapRouterInfos {
		info, loadErr := validateBootstrapRouterInfo(wire, cfg, uint64(clock.Now().UnixMilli()))
		if loadErr != nil {
			return nil, fmt.Errorf("bootstrap RouterInfo %d: %w", index, loadErr)
		}
		if loadErr = database.AdmitRouterInfo(info, false, uint64(clock.Now().UnixMilli())); loadErr != nil {
			return nil, fmt.Errorf("bootstrap RouterInfo %d: %w", index, loadErr)
		}
		bootstrapPeers = append(bootstrapPeers, info.Hash())
	}
	if len(cfg.NetDB.BootstrapRouterInfoPaths) != 0 {
		loadedPeers, loadErr := netdb.LoadStaticRouterInfos(cfg.NetDB.BootstrapRouterInfoPaths, database, uint64(clock.Now().UnixMilli()))
		if loadErr != nil {
			return nil, loadErr
		}
		bootstrapPeers = append(bootstrapPeers, loadedPeers...)
		logger.Info("loaded verified static bootstrap RouterInfos", "count", len(bootstrapPeers))
	}
	advertisedBandwidth := effectiveAdvertisedBandwidth(cfg.Tunnel)
	if cfg.Router.MaxTransitBandwidthBytesPerSecond > 0 {
		capped := bounds.ClampInt64ToInt(cfg.Router.MaxTransitBandwidthBytesPerSecond)
		if advertisedBandwidth <= 0 || capped < advertisedBandwidth {
			advertisedBandwidth = capped
		}
	}
	localInfo, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{
		Local: bundle.Router, Database: database, Clock: clock, NetworkID: cfg.Network.ID, Floodfill: cfg.Router.Floodfill,
		NoTransit:                   !cfg.Router.Transit,
		BandwidthRateBytesPerSecond: advertisedBandwidth, Metrics: registry,
		RouterVersion: cfg.Router.Version,
		Reachability:  advertisedReachability(cfg),
		Options:       routerFamilyOption(cfg.Router.Family),
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keepBundle {
			localInfo.ReleaseSensitive()
		}
	}()
	if (cfg.VTLS.Enabled || cfg.VQUIC.Enabled) && !cfg.Network.VeilAllowed() {
		return nil, state.ConfigurationErrInvalidOperating
	}
	veilKeysAdded, err := ensureVeilBundleKeys(&bundle, cfg)
	if err != nil {
		return nil, err
	}
	if veilKeysAdded {
		if saveErr := store.Save(bundle); saveErr != nil {
			return nil, saveErr
		}
	}
	var ntcp dataplane.RouterTransportManager
	var ssu dataplane.RouterTransportManager
	var ssuConcrete *dataplane.RouterSSU2Manager
	var vtlsMgr dataplane.RouterTransportManager
	var vquicMgr dataplane.RouterTransportManager
	var vquicConcrete *dataplane.RouterVQUICManager
	var vtlsPolicy dataplane.VeilSNIServerPolicy
	var vquicPolicy dataplane.VeilSNIServerPolicy
	var vtlsKey []byte
	var vtlsSID [dataplane.VeilShortIDSize]byte
	var vquicKey []byte
	var vquicSID [dataplane.VeilShortIDSize]byte
	closeNativeTransports := func() error {
		var result error
		for _, mgr := range []dataplane.RouterTransportManager{ntcp, ssu, vtlsMgr, vquicMgr} {
			if mgr != nil {
				result = errors.Join(result, mgr.Close())
			}
		}
		for _, mgr := range []dataplane.RouterTransportManager{ntcp, ssu, vtlsMgr, vquicMgr} {
			if mgr != nil {
				result = errors.Join(result, mgr.Wait())
			}
		}
		return result
	}
	defer func() {
		if !keepBundle {
			resultErr = errors.Join(resultErr, closeNativeTransports())
		}
	}()
	if cfg.NTCP2.Enabled {
		ntcp, err = dataplane.RouterNewNTCP2Manager(dataplane.RouterNTCP2ManagerConfig{
			Peers: router.NewTransportPeerSource(database), StaticPrivate: bundle.NTCP2StaticPrivate, StaticIV: bundle.NTCP2StaticIV,
			NetworkID: uint8(cfg.Network.ID), MaxSessions: cfg.NTCP2.MaxSessions, PanicReporter: reporter, Metrics: registry, Logger: logger,
			IdleTimeout:                cfg.NTCP2.IdleTimeout,
			Keepalive:                  cfg.NTCP2.Keepalive,
			AdmitPeer:                  options.PeerAdmission,
			RequirePublicPeerAddresses: requirePublicPeerAddresses(cfg.Network),
		})
		if err != nil {
			return nil, err
		}
	}
	var natPublisher *natMappingPublisher
	explicitEndpoint := &atomic.Bool{}
	explicitEndpoint.Store(hasConfiguredAdvertisedHost(cfg))
	endpointPublishMu := &sync.Mutex{}
	var ssu2TokenStore *router.SSU2TokenStore
	var ssu2TokenCache router.SSU2TokenCache
	var warmTokenPeers []foundation.Hash
	routerSignControl := func(message []byte) ([]byte, error) {
		sig := localInfo.Sign(message)
		if len(sig) == 0 {
			return nil, errRouterSigningKeyUnavailable
		}
		return sig, nil
	}
	if cfg.SSU2.Enabled {
		disableSSU2Helpers := !cfg.Router.Transit || cfg.SSU2.OutboundOnly
		ssuConcrete, err = dataplane.RouterNewSSU2Manager(dataplane.RouterSSU2ManagerConfig{
			Peers: router.NewTransportPeerSource(database), StaticPrivate: bundle.SSU2StaticPrivate, IntroKey: bundle.SSU2IntroKey,
			NetworkID: uint8(cfg.Network.ID), IdleTimeout: cfg.SSU2.IdleTimeout, Keepalive: cfg.SSU2.Keepalive,
			MaxSessions: cfg.SSU2.MaxSessions, PanicReporter: reporter, Metrics: registry, Logger: logger,
			AdmitPeer:                  options.PeerAdmission,
			RequirePublicPeerAddresses: requirePublicPeerAddresses(cfg.Network),
			OutboundOnly:               cfg.SSU2.OutboundOnly,
			DisableIntroducers:         disableSSU2Helpers,
			DisableRelayGrants:         disableSSU2Helpers,
			DisablePeerTestHelper:      disableSSU2Helpers,
			SignControl:                routerSignControl,
			PublishPeerTestResult: func(ctx context.Context, result dataplane.RouterPeerTestResult) {
				publishSSU2PeerTestResult(ctx, natPublisher, explicitEndpoint, endpointPublishMu, localInfo, result, logger)
			},
		})
		if err != nil {
			return nil, err
		}
		ssu = ssuConcrete
		if netdbStateDir != "" {
			if cache, ok := ssu.(router.SSU2TokenCache); ok {
				ssu2TokenCache = cache
				tokenStore, storeErr := router.NewSSU2TokenStore(router.SSU2TokenStoreConfig{
					Path:      filepath.Join(netdbStateDir, "ssu2.tokens"),
					Cache:     cache,
					Local:     bundle.Router.Hash,
					NetworkID: cfg.Network.ID,
					Now:       clock.Now,
				})
				if storeErr != nil {
					return nil, storeErr
				}
				ssu2TokenStore = tokenStore
				loadedTokens, loadErr := ssu2TokenStore.Load()
				if loadErr != nil {
					logger.Warn("ignoring invalid SSU2 token snapshot", "path", ssu2TokenStore.Path(), "error", loadErr)
				} else {
					warmTokenPeers = loadedTokens
				}
			}
		}
	}
	var vtlsSlots, vquicSlots dataplane.VeilSNISlotBitset
	vtlsBundleSID := bundle.VTLSShortID
	vquicBundleSID := bundle.VQUICShortID
	if hasPartitionKey {
		vtlsBundleSID = partitionShortID
		vquicBundleSID = partitionShortID
	}
	if cfg.VTLS.Enabled {
		if !cfg.Network.VeilAllowed() {
			return nil, state.ConfigurationErrInvalidOperating
		}
		var veilErr error
		vtlsKey, vtlsSID, veilErr = resolveVeilCredentials(bundle.VTLSStaticPrivate, vtlsBundleSID, cfg.VTLS.ShortID)
		if veilErr != nil {
			return nil, veilErr
		}
		var slotErr error
		vtlsSlots, slotErr = dataplane.VeilParseSNISlotBitset(cfg.VTLS.SNISlots)
		if slotErr != nil {
			return nil, state.ConfigurationErrInvalidOperating
		}
	}
	if cfg.VQUIC.Enabled {
		if !cfg.Network.VeilAllowed() {
			return nil, state.ConfigurationErrInvalidOperating
		}
		var veilErr error
		vquicKey, vquicSID, veilErr = resolveVeilCredentials(bundle.VQUICStaticPrivate, vquicBundleSID, cfg.VQUIC.ShortID)
		if veilErr != nil {
			return nil, veilErr
		}
		var slotErr error
		vquicSlots, slotErr = dataplane.VeilParseSNISlotBitset(cfg.VQUIC.SNISlots)
		if slotErr != nil {
			return nil, state.ConfigurationErrInvalidOperating
		}
	}
	veilNodeSeed := deriveVeilNodeSeed(bundle.Router.Hash, options.VeilNodeSeed)
	vtlsExplicitPolicy, vquicExplicitPolicy, vtlsDisableAutoPin, vquicDisableAutoPin := resolveNodeVeilSNIPolicies(
		cfg, veilNodeSeed, options.VeilPreferDualStack, vtlsSlots, vquicSlots, logger,
	)
	veilPortWarner := &veilNonStandardPortWarner{logger: logger}
	if cfg.VTLS.Enabled && !cfg.VTLS.OutboundOnly {
		veilPortWarner.warnIfNon443("VTLS", cmp.Or(cfg.VTLS.Advertised.Port, cfg.VTLS.Bind.Port))
	}
	if cfg.VQUIC.Enabled && !cfg.VQUIC.OutboundOnly {
		veilPortWarner.warnIfNon443("VQUIC", cmp.Or(cfg.VQUIC.Advertised.Port, cfg.VQUIC.Bind.Port))
	}
	var vtlsConcrete *dataplane.RouterVTLSManager
	var sharedVeilPicker *dataplane.VeilSNIPicker
	if cfg.VTLS.Enabled && cfg.VQUIC.Enabled &&
		cfg.VTLS.DeniedProviders == cfg.VQUIC.DeniedProviders &&
		cfg.VTLS.AllowMITMBypass == cfg.VQUIC.AllowMITMBypass {
		var pickerSeed [32]byte
		if _, err := cryptorand.Read(pickerSeed[:]); err != nil {
			return nil, fmt.Errorf("generate shared veil picker seed: %w", err)
		}
		sharedVeilPicker = dataplane.VeilNewSNIPicker(dataplane.VeilSNIPickerConfig{
			LocalSeed:       pickerSeed,
			DeniedProviders: dataplane.VeilSNIProviderMask(cfg.VTLS.DeniedProviders),
			AllowMITMBypass: cfg.VTLS.AllowMITMBypass,
		})
		clear(pickerSeed[:])
	}
	if cfg.VTLS.Enabled {
		var mgrErr error
		vtlsConcrete, mgrErr = dataplane.RouterNewVTLSManager(dataplane.RouterVTLSManagerConfig{
			Peers:                      router.NewTransportPeerSource(database),
			StaticPrivate:              vtlsKey,
			ShortID:                    vtlsSID,
			AuthDomain:                 partitionAuthDomain,
			HasAuthDomain:              hasPartitionKey,
			PadSmallRecords:            cfg.VTLS.PadSmallRecords,
			NetworkID:                  uint8(cfg.Network.ID),
			AllowPublicNetwork:         cfg.Network.VeilAllowed(),
			SNIPolicy:                  vtlsExplicitPolicy,
			SNIPicker:                  sharedVeilPicker,
			SNIClasses:                 dataplane.VeilSNIClassMask(cfg.VTLS.SNIClasses),
			SNISlots:                   vtlsSlots,
			AllowedSNIs:                cfg.VTLS.SNIs,
			DeniedProviders:            dataplane.VeilSNIProviderMask(cfg.VTLS.DeniedProviders),
			AllowMITMBypass:            cfg.VTLS.AllowMITMBypass,
			DisableAutoPin:             vtlsDisableAutoPin,
			FallbackAddr:               cfg.VTLS.FallbackAddr,
			IdleTimeout:                cfg.VTLS.IdleTimeout,
			Keepalive:                  cfg.VTLS.Keepalive,
			MaxSessions:                cfg.VTLS.MaxSessions,
			SignControl:                routerSignControl,
			PanicReporter:              reporter,
			Metrics:                    registry,
			Logger:                     logger,
			AdmitPeer:                  options.PeerAdmission,
			RequirePublicPeerAddresses: requirePublicPeerAddresses(cfg.Network),
		})
		if mgrErr != nil {
			return nil, mgrErr
		}
		vtlsMgr = vtlsConcrete
		vtlsPolicy = vtlsConcrete.EffectiveSNIPolicy()
	}
	enableAutoNAT := !options.Embedded || options.AutoNAT
	if cfg.VQUIC.Enabled {
		var mgrErr error
		vquicConcrete, mgrErr = dataplane.RouterNewVQUICManager(dataplane.RouterVQUICManagerConfig{
			Peers:                 router.NewTransportPeerSource(database),
			StaticPrivate:         vquicKey,
			ShortID:               vquicSID,
			AuthDomain:            partitionAuthDomain,
			HasAuthDomain:         hasPartitionKey,
			PadSmallPackets:       cfg.VQUIC.PadSmallRecords,
			HighThroughput:        cfg.VQUIC.HighThroughput,
			NetworkID:             uint8(cfg.Network.ID),
			AllowPublicNetwork:    cfg.Network.VeilAllowed(),
			SNIPolicy:             vquicExplicitPolicy,
			SNIPicker:             sharedVeilPicker,
			SNIClasses:            dataplane.VeilSNIClassMask(cfg.VQUIC.SNIClasses),
			SNISlots:              vquicSlots,
			AllowedSNIs:           cfg.VQUIC.SNIs,
			DeniedProviders:       dataplane.VeilSNIProviderMask(cfg.VQUIC.DeniedProviders),
			AllowMITMBypass:       cfg.VQUIC.AllowMITMBypass,
			DisableAutoPin:        vquicDisableAutoPin,
			FallbackAddr:          cfg.VQUIC.FallbackAddr,
			IdleTimeout:           cfg.VQUIC.IdleTimeout,
			Keepalive:             cfg.VQUIC.Keepalive,
			MaxSessions:           cfg.VQUIC.MaxSessions,
			OutboundOnly:          cfg.VQUIC.OutboundOnly,
			DisablePeerTestHelper: !cfg.Router.Transit || cfg.VQUIC.OutboundOnly || options.DisableVQUICPeerTestHelper,
			EnableStartupPeerTest: enableAutoNAT && !cfg.VQUIC.OutboundOnly && !explicitEndpoint.Load(),
			SignControl:           routerSignControl,
			PublishPeerTestResult: func(ctx context.Context, result dataplane.RouterPeerTestResult) {
				publishVQUICPeerTestResult(ctx, natPublisher, explicitEndpoint, endpointPublishMu, localInfo, result, logger)
			},
			OnPeerTestUnavailable: func(ctx context.Context) {
				publishVQUICPeerTestUnavailable(ctx, natPublisher, explicitEndpoint, endpointPublishMu, localInfo, logger)
			},
			PanicReporter:              reporter,
			Metrics:                    registry,
			Logger:                     logger,
			AdmitPeer:                  options.PeerAdmission,
			RequirePublicPeerAddresses: requirePublicPeerAddresses(cfg.Network),
		})
		if mgrErr != nil {
			return nil, mgrErr
		}
		vquicMgr = vquicConcrete
		vquicPolicy = vquicConcrete.EffectiveSNIPolicy()
	}
	staticAddresses, err := newStaticAddressPublisherWithPoliciesAndSIDs(cfg, bundle, vtlsBundleSID, vquicBundleSID, vtlsPolicy, vquicPolicy)
	if err != nil {
		return nil, err
	}
	var addresses router.AddressPublisher = embeddedSocketAddressPublisher{base: staticAddresses, cfg: &cfg, localInfo: localInfo, veilPortWarner: veilPortWarner}
	if enableAutoNAT {
		addresses = newNATMappingPublisherAll(
			staticAddresses,
			configTransports{
				ntcp2: automaticTransportConfig(cfg.NTCP2),
				ssu2:  automaticTransportConfig(cfg.SSU2),
				vtls:  automaticTransportConfig(cfg.VTLS),
				vquic: automaticTransportConfig(cfg.VQUIC),
			},
			cfg.NAT.NATPMPEndpoint,
			cfg.NAT.UPnPEndpoint,
			localInfo,
			logger,
		)
	}
	if publisher, ok := addresses.(*natMappingPublisher); ok {
		natPublisher = publisher
		natPublisher.veilPortWarner = veilPortWarner
		if ssuConcrete != nil && !cfg.SSU2.OutboundOnly {
			natPublisher.onSSU2MappingReady = func() {
				ssuConcrete.TriggerPeerTest()
			}
		}
		if vquicConcrete != nil && !cfg.VQUIC.OutboundOnly {
			natPublisher.onVQUICMappingReady = func() {
				vquicConcrete.TriggerPeerTest()
			}
			natPublisher.onVQUICMappingCleared = func() {
				vquicConcrete.DisarmPeerTest()
			}
		}
		if options.NAT != nil {
			publisher.newNATPMP = options.NAT.NewNATPMP
			publisher.upnp = options.NAT.UPnP()
			publisher.prefixes = options.NAT.Prefixes
			publisher.route = options.NAT.Route
			if retry := options.NAT.RetryInterval(); retry > 0 {
				publisher.retryInterval = retry
			}
			publisher.wait = options.NAT.Wait
		}
	}
	allowUnknownTransports := options.Transport != nil
	var mux dataplane.RouterTransportManager
	var nativeMux *router.TransportMux
	var dataSender dataplane.TunnelSender
	if options.Transport != nil {
		mux = options.Transport
		dataSender = options.Transport
	} else {
		var muxErr error
		nativeMux, muxErr = router.NewTransportMux(router.TransportMuxConfig{
			Database: database, NTCP2: ntcp, SSU2: ssu, VTLS: vtlsMgr, VQUIC: vquicMgr, Metrics: registry,
		})
		if muxErr != nil {
			return nil, muxErr
		}
		mux = nativeMux
		dataSender = nativeMux.DataSender()
	}
	prepareSession := func(ctx context.Context, peer foundation.Hash) error {
		if sessions, ok := mux.(interface {
			EnsureSession(context.Context, foundation.Hash) error
		}); ok {
			return sessions.EnsureSession(ctx, peer)
		}
		return nil
	}
	now := nowFromClock(clock)
	publicationTokens := netdb.NewPublicationTokenRegistry(now, randomNonZeroID)
	var lookupResponder *netdb.LookupResponder
	var storeFlooder *netdb.StoreFlooder
	routerInfoFloodfillK := cmp.Or(cfg.NetDB.RouterInfoFloodfillK, netdb.RouterInfoPublicationFloodfillK)
	routerPublisher, err := netdb.NewRouterInfoPublisher(netdb.RouterInfoPublisherConfig{
		Local: localInfo, Database: database, Sender: muxLeaseSetSender{sender: mux},
		ReplyPath: daemonReplyRoute{local: bundle.Router.Hash, now: now}, Registry: publicationTokens, Now: now, Random: randomNonZeroID, PreferredTargets: bootstrapPeers,
		FloodfillLimit: routerInfoFloodfillK, Logger: logger,
	})
	if err != nil {
		return nil, err
	}
	var reseedRunner router.ReseedRunner
	if cfg.Reseed.Enabled {
		httpClient := options.HTTPClient
		if httpClient == nil {
			var transport *http.Transport
			if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
				transport = base.Clone()
			} else {
				transport = &http.Transport{}
			}
			d := net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: -1,
				Control:   options.SocketControl,
			}
			d.SetMultipathTCP(false)
			transport.DialContext = d.DialContext
			transport.DisableKeepAlives = true
			httpClient = &http.Client{Timeout: cfg.Reseed.Timeout, Transport: transport}
		} else if httpClient.Timeout <= 0 {
			copyClient := *httpClient
			copyClient.Timeout = cfg.Reseed.Timeout
			httpClient = &copyClient
		}
		fileCerts, certErr := loadTrustedCertFiles(cfg.Reseed.TrustedCertPaths)
		if certErr != nil {
			return nil, fmt.Errorf("daemon: load trusted reseed certificate files: %w", certErr)
		}
		customCerts := append(fileCerts, options.ReseedTrustedCerts...)
		signers, skippedCerts, signerErr := reseed.LoadDefaultSU3Signers(clock.Now())
		for _, skipped := range skippedCerts {
			logger.Warn("skipping embedded reseed signer certificate", "error", skipped)
		}
		if signerErr != nil && len(customCerts) == 0 {
			return nil, fmt.Errorf("daemon: load pinned reseed signers: %w", signerErr)
		}
		if len(customCerts) > 0 {
			signers, signerErr = reseed.MergeSU3Signers(signers, customCerts, clock.Now())
			if signerErr != nil {
				return nil, fmt.Errorf("daemon: load trusted reseed certificates: %w", signerErr)
			}
		}
		client := &reseed.Client{
			HTTPClient: httpClient, SU3Signers: signers, Now: clock.Now,
			NetworkID:                uint8(cfg.Network.ID),
			MaxArchiveBytes:          cfg.Reseed.MaxArchiveBytes,
			MaxRouterInfos:           cfg.Reseed.MaxRouterInfos,
			MaxTotalRouterBytes:      cfg.Reseed.MaxTotalBytes,
			BucketSubnetQuota:        cfg.Reseed.BucketSubnetQuota,
			DisableBucketSubnetQuota: cfg.Reseed.DisableBucketSubnetQuota,
			BucketAdmitLimit:         cfg.Reseed.BucketAdmitLimit,
			VerifyAnchorCount:        cfg.Reseed.VerifyAnchorCount,
			MergeWait:                cfg.Reseed.MergeWait,
		}
		reseedRunner = client
	}
	var serviceCfg dataplane.RouterServiceConfig
	if useDedicatedThroughputProfile(cfg.Network) {
		serviceCfg.ControlReplayEntries = 131_072
		serviceCfg.BulkReplayEntries = 262_144
	}
	service := dataplane.RouterNewServiceWithConfig(dataplane.RouterSinks{}, serviceCfg)
	var (
		tunnels               *dataplane.TunnelRuntime
		transitConnector      *router.TransitSessionConnector
		pool                  *tunnel.Pool
		profiles              *tunnel.PeerProfiles
		replyKeys             *dataplane.GarlicReplyKeyRegistry
		buildManager          *tunnel.BuildManager
		maintainer            *tunnel.PairedPoolMaintainer
		requests              *netdb.RequestManager
		responders            *netdb.ResponderProfiles
		destinations          *dataplane.RouterDestinationManager
		garlicSessions        []*dataplane.GarlicSessionManager
		garlicReceiver        *dataplane.RouterGarlicReceiver
		health                *tunnel.Health
		explorer              *netdb.Explorer
		statusMux             *router.DeliveryStatusMux
		buildReplies          *destinationBuildReplyRegistry
		requestHandlers       *destinationRequestRegistry
		destinationPublishers *destinationPublisherRegistry
		destinationFactory    *destinationRuntimeFactory
		punchCoord            *router.DirectPunchCoordinator
		publication           *router.PublicationMaintenance
		clientRuntimes        []*destinationRuntime
		netdbExpiryWake       chan struct{}
		d                     *Controller
	)
	statusMux = router.NewDeliveryStatusMux()
	statusMux.RegisterScoped(router.DeliveryStatusScopeDirectOnly, foundation.Hash{}, routerPublisher)
	newOK := false
	var seedRouterInfo tunnel.RouterInfoSeeder
	releaseRouterInfoSeeds := func() {}
	if !cfg.Network.IsPublicDefault() && cfg.Network.ID != 2 {
		seedRouterInfo, releaseRouterInfoSeeds = buildReplyRouterInfoSeeder(database, localInfo, mux, now)
	}
	defer func() {
		if !keepBundle {
			if maintainer != nil {
				resultErr = errors.Join(resultErr, maintainer.Close())
			}
			if health != nil {
				resultErr = errors.Join(resultErr, health.Close())
			}
			if requests != nil {
				resultErr = errors.Join(resultErr, requests.Close())
			}
			if transitConnector != nil {
				resultErr = errors.Join(resultErr, transitConnector.Close())
			}
			if tunnels != nil {
				resultErr = errors.Join(resultErr, tunnels.Close())
				tunnels.Expire(^uint64(0))
			}
		}
	}()
	defer func() {
		if !newOK {
			if punchCoord != nil {
				punchCoord.Close()
				punchCoord.Wait()
			}
			if destinations != nil {
				resultErr = errors.Join(resultErr, destinations.Close())
			}
			for _, sessions := range garlicSessions {
				sessions.Close()
			}
			for _, runtime := range clientRuntimes {
				runtime.release()
			}
			if garlicReceiver != nil {
				garlicReceiver.ReleaseSensitive()
			}
			if buildManager != nil {
				buildManager.ReleaseSensitive()
			}
			if replyKeys != nil {
				replyKeys.ReleaseSensitive()
			}
			releaseRouterInfoSeeds()
		}
	}()
	if cfg.Tunnel.Enabled {
		if dupErr := verifyUniqueDecodedDestinations(bundle.DestinationPrivate, decodedDestinations, !options.DisableClientDestinations); dupErr != nil {
			return nil, dupErr
		}
	}
	if cfg.Tunnel.Enabled {
		var onTransitMiss func(foundation.Hash, foundation.I2NPMessage, error) bool
		if nativeMux != nil {
			transitConnector = router.NewTransitSessionConnector(nativeMux, now, registry, logger)
			if transitConnector != nil {
				onTransitMiss = transitConnector.Enqueue
			}
		}
		asyncTransitWorkers := 1
		if !parallelism.Deterministic() {
			asyncTransitWorkers = min(4, max(2, parallelism.CPUs()/2))
		}
		tunnels = dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{
			Sender:                         dataSender,
			Local:                          bundle.Router.Hash,
			TransitBandwidthBytesPerSecond: cfg.Router.MaxTransitBandwidthBytesPerSecond,
			AsyncTransitWorkers:            asyncTransitWorkers,
			OnTransitSessionMissing:        onTransitMiss,
			Now:                            now,
			Metrics:                        registry,
			Logger:                         logger,
		})
		pool = tunnel.NewPool(cfg.Tunnel.ExploratoryPoolCapacity)
		profiles = tunnel.NewPeerProfiles(tunnel.PeerProfilesConfig{})
		responders = netdb.NewResponderProfiles(netdb.ResponderProfilesConfig{Now: now})
		if netdbStateDir != "" {
			responderStore, err = netdb.NewResponderProfileStore(netdb.ResponderProfileStoreConfig{
				Path: filepath.Join(netdbStateDir, "netdb.responders"), Profiles: responders,
				Database: database, NetworkID: cfg.Network.ID, Now: now,
			})
			if err != nil {
				return nil, err
			}
			if err := responderStore.Load(); err != nil {
				logger.Warn("ignoring invalid NetDB responder history", "error", err)
			}
		}
		eligible := transportPeerEligibility(mux)
		connected := transportPeerConnection(mux)
		for _, peer := range bootstrapPeers {
			responders.Seed(peer)
		}
		replyKeys = dataplane.GarlicNewReplyKeyRegistryWithQuotas(
			daemonReplyKeyCapacity(cfg.Tunnel.BuildPendingCapacity, cfg.State.MaxDestinations),
			daemonLookupReplyKeyCapacity(cfg.NetDB.LookupCapacity, cfg.State.MaxDestinations),
			daemonLookupReplyKeyPerOwnerCapacity(cfg.NetDB.LookupCapacity),
		)
		replySender, replyErr := router.NewBuildReplySender(router.BuildReplySenderConfig{Sender: mux, Service: service, LocalRouter: bundle.Router.Hash, Now: now, NextID: randomMessageID, Logger: logger})
		if replyErr != nil {
			return nil, replyErr
		}
		creatorBudget := tunnel.NewCreatorBudget(daemonCreatorBudgetCapacity(cfg.Tunnel.BuildPendingCapacity, cfg.State.MaxDestinations), cfg.State.MaxDestinations+1)
		transitBandwidthKBps := uint32(effectiveAdvertisedBandwidth(cfg.Tunnel) / 1024)
		if cfg.Router.MaxTransitBandwidthBytesPerSecond > 0 {
			transitBandwidthKBps = max(uint32(min(cfg.Router.MaxTransitBandwidthBytesPerSecond/1024, math.MaxUint32)), 1)
		}
		buildManager, err = tunnel.NewBuildManager(tunnel.BuildManagerConfig{
			Runtime: tunnels, Pool: pool, Sender: mux, ReplyKeys: replyKeys, ReplySender: replySender,
			LocalRouter: bundle.Router.Hash, StaticPrivate: bundle.Router.X25519Private[:],
			StaticKeyLookup: tunnel.NewNetDBBuildStaticKeyLookup(database.Routers()),
			Bandwidth: func(tunnel.ShortBuildRequest) uint32 {
				return transitBandwidthKBps
			},
			Admission:           transitAdmission(cfg),
			MaxParticipating:    cfg.Router.MaxTransitTunnels,
			DropRejectedTransit: !cfg.Router.Transit,
			LocalDelivery: func(message foundation.I2NPMessage) error {
				return service.HandleExploratoryInboundI2NP(message, now(), false)
			},
			TransitLocalDelivery: func(message foundation.I2NPMessage) error { return service.HandleTransitI2NP(message, now(), false) },
			Now:                  now, MaxPending: cfg.Tunnel.BuildPendingCapacity, Profiles: profiles, Logger: logger, Metrics: registry,
			CreatorBudget: creatorBudget, Stats: tunnel.NewBuildStatistics(),
			OnBuildEvent: func() {
				if d != nil {
					d.notifyExploratoryChanged()
					d.requestExploratoryMaintenance()
				}
			},
		})
		if err != nil {
			return nil, err
		}
		ipRestriction := tunnelIPRestriction(cfg)
		inboundSource, sourceErr := tunnel.NewNetDBInboundBuildSource(tunnel.NetDBInboundBuildSourceConfig{
			Table: database.Routers(), Profiles: profiles, LocalRouter: bundle.Router.Hash,
			Hops: exploratory.Inbound.Hops, ZeroHop: exploratory.Inbound.ZeroHop,
			Lifetime:       uint64(cfg.Tunnel.Lifetime / time.Millisecond),
			CandidateLimit: daemonTunnelBuildCandidates,
			CircuitID:      randomNonZeroID, TunnelID: randomNonZeroID,
			Eligible: eligible, Connected: connected, IPRestriction: ipRestriction, Exploratory: true, AllowUnknownTransports: allowUnknownTransports,
		})
		if sourceErr != nil {
			return nil, fmt.Errorf("create exploratory inbound build source: %w", sourceErr)
		}
		outboundSource, sourceErr := tunnel.NewNetDBOutboundBuildSource(tunnel.NetDBOutboundBuildSourceConfig{
			Table: database.Routers(), Profiles: profiles, LocalRouter: bundle.Router.Hash,
			Hops: exploratory.Outbound.Hops, ZeroHop: exploratory.Outbound.ZeroHop,
			Lifetime:       uint64(cfg.Tunnel.Lifetime / time.Millisecond),
			CandidateLimit: daemonTunnelBuildCandidates,
			CircuitID:      randomNonZeroID, TunnelID: randomNonZeroID,
			Eligible: eligible, Connected: connected, IPRestriction: ipRestriction, Exploratory: true, AllowUnknownTransports: allowUnknownTransports,
		})
		if sourceErr != nil {
			return nil, fmt.Errorf("create exploratory outbound build source: %w", sourceErr)
		}
		maintainer, err = tunnel.NewPairedPoolMaintainer(tunnel.PairedPoolMaintainerConfig{
			Pool: pool, Runtime: tunnels, Builder: buildManager, InboundSource: inboundSource, OutboundSource: outboundSource,
			Now: now, InboundTarget: exploratory.Inbound.Count, OutboundTarget: exploratory.Outbound.Count,
			InboundBackup: exploratory.Inbound.Backup, OutboundBackup: exploratory.Outbound.Backup,
			RenewBefore:            uint64(exploratory.RenewBefore / time.Millisecond),
			BootstrapParallelLimit: buildManager.ParallelLimit(tunnel.Inbound, min(3, exploratory.Inbound.Count)),
		})
		if err != nil {
			return nil, err
		}
		health, err = tunnel.NewHealth(tunnel.HealthConfig{
			Runtime: tunnels, Pool: pool, Maintainer: maintainer, Profiles: profiles, Metrics: registry, Now: now,
			Timeout: healthProbeTimeout(cfg), MinProbeInterval: healthProbeMinInterval(cfg),
			MaxPending: cfg.Tunnel.BuildPendingCapacity, FailureThreshold: healthProbeFailureThreshold(cfg),
		})
		if err != nil {
			return nil, err
		}
		netdbExpiryWake = make(chan struct{}, 1)
		wakeNetDBExpiry := func() {
			select {
			case netdbExpiryWake <- struct{}{}:
			default:
			}
		}
		replyRoute := daemonReplyRoute{local: bundle.Router.Hash, maintainer: maintainer, now: now}
		requests, err = netdb.NewRequestManager(database, muxRequestSender{
			sender: mux, tunnels: tunnels, pairs: maintainer, now: now, replyKeys: replyKeys,
			staticKeyLookup:     tunnel.NewNetDBBuildStaticKeyLookup(database.Routers()),
			seedReplyRouterInfo: seedRouterInfo,
		}, replyRoute, netdb.RequestManagerConfig{
			Capacity: cfg.NetDB.LookupCapacity, MaxCandidates: daemonNetDBLookupCandidates, MaxWaiters: 64,
			TimeoutMillis: daemonNetDBLookupTimeoutMillis, HedgeTimeoutMillis: netdbHedgeTimeoutMillis(cfg.Network, exploratory),
			Now: now, OnDeadlineChange: wakeNetDBExpiry, Metrics: registry, Responders: responders, Logger: logger,
		})
		if err != nil {
			return nil, err
		}
		explorer, err = netdb.NewExplorer(netdb.ExplorerConfig{
			Table: database.Routers(), Requests: requests, Now: now,
			Aggressive:         func() bool { return registry.BootstrapStage() < 3 },
			IdleRouterTarget:   explorerIdleTarget(cfg),
			IdleCheckInterval:  explorerIdleCheckInterval(cfg),
			MinFloodfillTarget: explorerMinFloodfillTarget(cfg),
		})
		if err != nil {
			return nil, err
		}
		destinations = dataplane.RouterNewDestinationManager()
		garlicReceiver, err = dataplane.RouterNewGarlicReceiver(dataplane.RouterGarlicReceiverConfig{
			Service: service, Destinations: nil, ReplyKeys: replyKeys, Now: now, Metrics: registry, Logger: logger,
			StaticPrivate: bundle.Router.X25519Private[:],
		})
		if err != nil {
			return nil, err
		}
		statusMux = router.NewDeliveryStatusMux()
		statusMux.RegisterScoped(router.DeliveryStatusScopeDirectOnly, foundation.Hash{}, routerPublisher)
		statusMux.RegisterScoped(router.DeliveryStatusScopeExploratory, foundation.Hash{}, health)
		buildReplies = new(destinationBuildReplyRegistry)
		requestHandlers = new(destinationRequestRegistry)
		requestHandlers.register(requests)
		destinationPublishers = new(destinationPublisherRegistry)
		var canDialDirect func(foundation.Hash) bool
		if nativeMux != nil {
			canDialDirect = nativeMux.CanSend
		}
		notifyTransportSessionEstablished := func(peer foundation.Hash, inbound bool) {
			if punchCoord != nil {
				punchCoord.NotifySessionEstablished(peer, inbound)
			}
			if d != nil && d.peerRouteWatchers.Load() > 0 && d.peerTransportWake != nil {
				select {
				case d.peerTransportWake <- peer:
				default:
				}
			}
		}
		if vquicConcrete != nil {
			punchCoord = router.NewDirectPunchCoordinator(router.DirectPunchCoordinatorConfig{
				LocalRouter:   bundle.Router.Hash,
				NetworkID:     uint8(cfg.Network.ID),
				LocalInfo:     localInfo,
				Database:      database,
				VQUIC:         vquicConcrete,
				EnsureSession: prepareSession,
				HasSession:    connected,
				Clock:         clock.Now,
				Metrics:       registry,
				Logger:        logger,
			})
			vquicConcrete.SetOnSessionEstablished(notifyTransportSessionEstablished)
		}
		if vtlsConcrete != nil {
			vtlsConcrete.SetOnSessionEstablished(notifyTransportSessionEstablished)
		}
		destinationFactory = &destinationRuntimeFactory{
			cfg: &cfg, database: database, service: service, tunnels: tunnels, destinations: destinations,
			replyKeys: replyKeys, replySender: replySender, transport: mux,
			creatorBudget: creatorBudget, stats: buildManager.Statistics(),
			localRouter: bundle.Router.Hash, staticPrivate: bundle.Router.X25519Private[:],
			profiles: profiles, eligible: eligible, connected: connected, canDialDirect: canDialDirect, punchCoord: punchCoord, allowUnknownTransports: allowUnknownTransports,
			now: now, clockNow: clock.Now, garlicReceiver: garlicReceiver, status: statusMux,
			buildReplies: buildReplies, requests: requestHandlers, publishers: destinationPublishers,
			publicationTokens:     publicationTokens,
			preferredPeers:        append([]foundation.Hash(nil), bootstrapPeers...),
			responders:            responders,
			metrics:               registry,
			logger:                logger,
			onNetDBDeadlineChange: wakeNetDBExpiry,
			prepareTunnel:         prepareSession,
			seedRouterInfo:        seedRouterInfo,
			awaitControl: func(ctx context.Context) error {
				if d == nil {
					return net.ErrClosed
				}
				return d.router.WaitControl(ctx)
			},
		}
		if !options.DisableClientDestinations {
			onRelease := func(runtime *destinationRuntime) {
				if d != nil {
					d.removeClientRuntime(runtime)
				}
			}
			for name, encoded := range bundle.DestinationPrivate {
				destination, importErr := takeDecodedDestination(decodedDestinations, name, encoded)
				if importErr != nil {
					return nil, importErr
				}
				var policy *state.SecureStateEncryptedLeaseSetPolicy
				if encrypted, ok := bundle.EncryptedLeaseSetPolicies[name]; ok {
					policy = &encrypted
				}
				clientRuntime, createErr := destinationFactory.create(name, destination, policy, bundle.DestinationAddressPolicies[name], nil, nil, nil, false, nil, nil, nil, onRelease)
				if createErr != nil {
					return nil, createErr
				}
				clientRuntimes = append(clientRuntimes, clientRuntime)
			}
		}
	}
	if cfg.Router.Floodfill {
		// Lookup replies are tunnel-routed: the responder needs the same
		// outbound circuit and pool the DatabaseStoreReply path uses, or every
		// ReplyThroughTunnel lookup fails with RouterErrDataPlaneConfig.
		lookupResponder, err = netdb.NewLookupResponder(netdb.LookupResponderConfig{
			Database: database,
			Sender:   daemonReplySender{local: bundle.Router.Hash, sender: mux, tunnels: tunnels, pool: pool, now: now},
			Local:    bundle.Router.Hash,
			Now:      now,
			Random:   randomNonZeroID,
			Wrapper:  dataplane.GarlicDatabaseLookupReplyWrapper{MessageID: randomNonZeroID},
			Logger:   logger,
		})
		if err != nil {
			return nil, err
		}
		storeFlooder, err = netdb.NewStoreFlooder(netdb.StoreFlooderConfig{
			Database: database, Sender: directStoreFloodSender{sender: mux}, Local: bundle.Router.Hash,
			Now: now, Random: randomNonZeroID, Logger: logger,
		})
		if err != nil {
			return nil, err
		}
	}
	var tunnelTest router.DeliveryStatusHandler
	if health != nil {
		tunnelTest = health
	}
	var networkRouterInfo netdb.ConfirmedPublisher
	if !cfg.Router.DisableRouterInfoPublish {
		networkRouterInfo = routerPublisher
	}
	publication, err = router.NewPublicationMaintenance(router.PublicationMaintenanceConfig{
		RouterInfo: localInfo, NetworkRouterInfo: networkRouterInfo, LeaseSet: destinationPublishers,
		Now: now, RouterInfoRefresh: daemonRouterInfoRefreshIntervalMillis,
	})

	if err != nil {
		return nil, err
	}
	forwarder, err := dataplane.RouterNewDeliveryForwarder(dataplane.RouterDeliveryForwarderConfig{
		Local: bundle.Router.Hash, Sender: dataSender, Tunnels: tunnels, NextID: randomNonZeroID,
	})
	if err != nil {
		return nil, err
	}
	var ntcp2Route *dataplane.RouterStreamPortRoute
	if ep := ntcp2Endpoint(cfg.NTCP2); ep.Network != "" {
		ntcp2Route = &dataplane.RouterStreamPortRoute{
			Endpoint:      ep,
			ShareGroup:    transportShareGroup(cfg.NTCP2, "tcp-shared"),
			Protocol:      dataplane.RouterStreamProtocolNTCP2,
			NetworkID:     uint8(cfg.Network.ID),
			StaticPrivate: append([]byte(nil), bundle.NTCP2StaticPrivate...),
			RouterHash:    append([]byte(nil), bundle.Router.Hash[:]...),
			StaticIV:      append([]byte(nil), bundle.NTCP2StaticIV...),
		}
	}
	var vtlsRoute *dataplane.RouterStreamPortRoute
	if ep := ntcp2Endpoint(cfg.VTLS); ep.Network != "" {
		vtlsFallbackPriority := 0
		if cfg.VTLS.FallbackAddr != "" {
			vtlsFallbackPriority = 100
		}
		vtlsRoute = &dataplane.RouterStreamPortRoute{
			Endpoint:         ep,
			ShareGroup:       transportShareGroup(cfg.VTLS, "tcp-shared"),
			Protocol:         dataplane.RouterStreamProtocolVTLS,
			NetworkID:        uint8(cfg.Network.ID),
			StaticPrivate:    append([]byte(nil), vtlsKey...),
			ShortID:          vtlsSID,
			AuthDomain:       partitionAuthDomain,
			HasAuthDomain:    hasPartitionKey,
			Fallback:         true,
			FallbackPriority: vtlsFallbackPriority,
		}
	}
	var ssu2Route *dataplane.RouterUDPPortRoute
	if ep := ssu2Endpoint(cfg.SSU2, cfg.Network); ep.Network != "" && !cfg.SSU2.OutboundOnly && ssuConcrete != nil {
		ssu2Route = &dataplane.RouterUDPPortRoute{
			Endpoint:    ep,
			ShareGroup:  transportShareGroup(cfg.SSU2, "udp-shared"),
			Protocol:    dataplane.RouterUDPProtocolSSU2,
			NetworkID:   uint8(cfg.Network.ID),
			MatchPacket: ssuConcrete.MatchInboundPacket,
		}
	}
	var vquicRoute *dataplane.RouterUDPPortRoute
	if ep := ssu2Endpoint(cfg.VQUIC, cfg.Network); ep.Network != "" && !cfg.VQUIC.OutboundOnly {
		vquicFallbackPriority := 0
		if cfg.VQUIC.FallbackAddr != "" {
			vquicFallbackPriority = 100
		}
		vquicRoute = &dataplane.RouterUDPPortRoute{
			Endpoint:         ep,
			ShareGroup:       transportShareGroup(cfg.VQUIC, "udp-shared"),
			Protocol:         dataplane.RouterUDPProtocolVQUIC,
			NetworkID:        uint8(cfg.Network.ID),
			StaticPrivate:    append([]byte(nil), vquicKey...),
			ShortID:          vquicSID,
			AuthDomain:       partitionAuthDomain,
			HasAuthDomain:    hasPartitionKey,
			Fallback:         true,
			FallbackPriority: vquicFallbackPriority,
		}
	}
	controlLimits := dataplane.RouterDefaultControlQueueLimits()
	controlLimits.Workers = 1
	if !parallelism.Deterministic() {
		controlLimits.Workers = min(4, parallelism.CPUs())
	}
	routerCreated := false
	defer func() {
		if !routerCreated {
			if ntcp2Route != nil {
				clear(ntcp2Route.StaticPrivate)
				clear(ntcp2Route.RouterHash)
				clear(ntcp2Route.StaticIV)
			}
			if vtlsRoute != nil {
				clear(vtlsRoute.StaticPrivate)
				clear(vtlsRoute.ShortID[:])
				clear(vtlsRoute.AuthDomain[:])
			}
			if vquicRoute != nil {
				clear(vquicRoute.StaticPrivate)
				clear(vquicRoute.ShortID[:])
				clear(vquicRoute.AuthDomain[:])
			}
		}
	}()
	runtime, err := router.New(router.Config{
		ControlQueue:            controlLimits,
		NTCP2:                   ntcp2Endpoint(cfg.NTCP2),
		NTCP2Route:              ntcp2Route,
		SSU2:                    ssu2Endpoint(cfg.SSU2, cfg.Network),
		SSU2Route:               ssu2Route,
		SSU2OutboundOnly:        cfg.SSU2.Enabled && cfg.SSU2.OutboundOnly,
		SSU2MaxSessions:         cfg.SSU2.MaxSessions,
		SSU2IdleTimeout:         cfg.SSU2.IdleTimeout,
		SSU2IPv6:                cfg.Network.IPv6,
		VTLS:                    ntcp2Endpoint(cfg.VTLS),
		VTLSRoute:               vtlsRoute,
		VQUIC:                   ssu2Endpoint(cfg.VQUIC, cfg.Network),
		VQUICRoute:              vquicRoute,
		VQUICOutboundOnly:       cfg.VQUIC.Enabled && cfg.VQUIC.OutboundOnly,
		VQUICMaxSessions:        cfg.VQUIC.MaxSessions,
		VQUICIdleTimeout:        cfg.VQUIC.IdleTimeout,
		VQUICIPv6:               cfg.Network.IPv6,
		PriorityReseedEndpoints: append([]string(nil), cfg.Reseed.PriorityEndpoints...),
		PriorityReseedTimeout:   cfg.Reseed.PriorityTimeout,
		ReseedEndpoints:         append([]string(nil), cfg.Reseed.Endpoints...), RequireReseed: cfg.Reseed.Required,
	}, router.Dependencies{
		Database: database, Service: service, LocalInfo: localInfo, Transport: mux, Sockets: sockets, Addresses: addresses, Reseed: reseedRunner, Clock: clock,
		ReseedOutcome: func(err error) { d.recordReseedOutcome(err) },
		StreamBackend: destinations, Destinations: destinations, Tunnels: tunnels, BuildManager: buildManager,
		ClientBuildReplies: buildReplies, RequestHandler: requestHandlers,
		LookupResponder: lookupResponder, StoreFlooder: storeFlooder, DeliveryStatusMux: statusMux, TunnelTest: tunnelTest, GarlicReceiver: garlicReceiver,
		RouterDelivery:     forwarder.ForwardRouter,
		TunnelDelivery:     forwarder.ForwardTunnel,
		DatabaseStoreReply: daemonReplySender{local: bundle.Router.Hash, sender: mux, tunnels: tunnels, pool: pool, now: now}.SendStatus,
	})
	if err != nil {
		return nil, err
	}
	routerCreated = true
	calibrationSocketControl := options.SocketControl
	if calibrationSocketControl == nil {
		calibrationSocketControl = dataplane.RouterNativeSocketControl(options.SocketRuntime)
	}
	originCalibrationTargets := buildOriginCalibrationTargets(cfg, options, parallelism.Deterministic(), vtlsConcrete, vtlsPolicy, vquicConcrete, vquicPolicy)
	var originCalibrationWake chan struct{}
	if len(originCalibrationTargets) > 0 {
		originCalibrationWake = make(chan struct{}, 1)
	}
	storedCfg := cfg
	clear(storedCfg.Network.PartitionKey[:])
	d = &Controller{
		taintedDir:                taintedDir,
		masterStatePath:           masterStatePath,
		masterKeyPath:             masterKeyPath,
		masterNetdbDir:            masterNetdbDir,
		promoteToMaster:           promoteToMaster,
		lockRetryInterval:         lockRetryInterval,
		embedded:                  options.Embedded,
		disableClientDestinations: options.DisableClientDestinations,
		config:                    storedCfg, store: store, stateLock: stateLock, bundle: bundle, database: database, netdbStore: netdbStore, explorer: explorer, localInfo: localInfo, natPublisher: natPublisher, explicitEndpoint: explicitEndpoint, endpointPublishMu: endpointPublishMu, veilPortWarner: veilPortWarner, veilNodeSeed: veilNodeSeed, router: runtime, registry: registry, logger: logger, clock: clock,
		service: service, tunnels: tunnels, transitConnector: transitConnector, pool: pool, profiles: profiles, tunnelHealth: health, replyKeys: replyKeys, buildManager: buildManager, maintainer: maintainer, requests: requests, destinations: destinations, garlicSessions: garlicSessions, garlicReceiver: garlicReceiver, statusMux: statusMux, publication: publication,
		destinationFactory: destinationFactory, buildReplies: buildReplies, requestHandlers: requestHandlers, destinationPublishers: destinationPublishers, clientRuntimes: clientRuntimes,
		responderStore:           responderStore,
		ssu2TokenStore:           ssu2TokenStore,
		ssu2TokenCache:           ssu2TokenCache,
		responders:               responders,
		transport:                mux,
		vquic:                    vquicConcrete,
		punchCoord:               punchCoord,
		bootstrapPeers:           append([]foundation.Hash(nil), bootstrapPeers...),
		warmTokenPeers:           warmTokenPeers,
		closeNativeTransports:    closeNativeTransports,
		releaseRouterInfoSeeds:   releaseRouterInfoSeeds,
		admitPeer:                options.PeerAdmission,
		reporter:                 reporter,
		startReady:               make(chan struct{}),
		destinationWake:          make(chan *destinationRuntime, max(1, cfg.State.MaxDestinations)),
		destinationTunnelWake:    make(chan *destinationRuntime, max(1, cfg.State.MaxDestinations)),
		destinationPublishWake:   make(chan *destinationRuntime, max(1, cfg.State.MaxDestinations)),
		peerTransportWake:        make(chan foundation.Hash, 64),
		publicationWake:          make(chan struct{}, 1),
		explorationWake:          make(chan struct{}, 1),
		tunnelWake:               make(chan struct{}, 1),
		netdbSaveWake:            make(chan struct{}, 1),
		netdbExpiryWake:          netdbExpiryWake,
		socketControl:            calibrationSocketControl,
		originCalibrationTargets: originCalibrationTargets,
		originCalibrationWake:    originCalibrationWake,
	}
	d.hasNetDBStores.Store(netdbStore != nil || responderStore != nil || ssu2TokenStore != nil)
	if destinationFactory != nil {
		destinationFactory.requestTunnelMaintenance = func(runtime *destinationRuntime) {
			d.requestDestinationPublication(runtime)
			d.requestDestinationTunnelMaintenance(runtime)
			d.requestExploratoryMaintenance()
		}
	}
	newOK = true
	keepStateLock = true
	keepStore = true
	keepBundle = true
	keepTaintedDir = true
	return d, nil
}

func verifyUniqueDecodedDestinations(encoded map[string][]byte, decoded map[string]*foundation.LocalDestination, retain bool) error {
	seen := make(map[foundation.Hash]string, len(encoded))
	for name, raw := range encoded {
		destination := decoded[name]
		if destination == nil {
			var err error
			destination, err = foundation.ImportLocalDestination(raw)
			if err != nil {
				return err
			}
			if retain {
				decoded[name] = destination
			}
		}
		hash := destination.Hash()
		if !retain {
			delete(decoded, name)
			destination.ReleaseSensitive()
		}
		if previous, exists := seen[hash]; exists {
			return fmt.Errorf("%w: %q and %q", ErrDuplicateDestination, previous, name)
		}
		seen[hash] = name
	}
	return nil
}

func takeDecodedDestination(decoded map[string]*foundation.LocalDestination, name string, raw []byte) (*foundation.LocalDestination, error) {
	if destination := decoded[name]; destination != nil {
		delete(decoded, name)
		return destination, nil
	}
	return foundation.ImportLocalDestination(raw)
}

// transitAdmission wires the configured transit participation policy: routers
// configured without transit reject every participating tunnel build request.
func transitAdmission(cfg state.ConfigurationOperating) tunnel.BuildAdmission {
	if cfg.Router.Transit {
		return nil
	}
	return func(tunnel.ShortBuildRequest) bool { return false }
}

func routerFamilyOption(family string) []router.MappingOption {
	if family == "" {
		return nil
	}
	return []router.MappingOption{{Key: "family", Value: family}}
}

// advertisedReachability reports the initial RouterInfo reachability asserted
// by configuration: an enabled transport with a complete advertised host and
// port is an operator's claim of public reachability. Unconfigured transports
// keep the unknown state until NAT mapping or a peer test result reports.
func hasConfiguredAdvertisedHost(cfg state.ConfigurationOperating) bool {
	for _, transport := range []state.ConfigurationTransport{cfg.NTCP2, cfg.SSU2, cfg.VTLS, cfg.VQUIC} {
		if transport.Enabled && !transport.OutboundOnly && transport.Advertised.Host != "" {
			return true
		}
	}
	return false
}

func publishSSU2PeerTestResult(
	ctx context.Context,
	natPublisher *natMappingPublisher,
	explicitEndpoint *atomic.Bool,
	endpointPublishMu *sync.Mutex,
	localInfo *router.LocalRouterInfo,
	result dataplane.RouterPeerTestResult,
	logger *slog.Logger,
) {
	if natPublisher != nil {
		if err := natPublisher.PublishSSU2PeerTestResult(ctx, result); err != nil && ctx.Err() == nil {
			logger.Warn("publish peer test result", "error", err)
		}
		return
	}
	if endpointPublishMu != nil {
		endpointPublishMu.Lock()
		defer endpointPublishMu.Unlock()
	}
	if explicitEndpoint != nil && explicitEndpoint.Load() {
		return
	}
	if err := router.PublishPeerTestResult(ctx, localInfo, result); err != nil && ctx.Err() == nil {
		logger.Warn("publish peer test result", "error", err)
	}
}

func publishVQUICPeerTestResult(
	ctx context.Context,
	natPublisher *natMappingPublisher,
	explicitEndpoint *atomic.Bool,
	endpointPublishMu *sync.Mutex,
	localInfo *router.LocalRouterInfo,
	result dataplane.RouterPeerTestResult,
	logger *slog.Logger,
) {
	if natPublisher != nil {
		if err := natPublisher.PublishVQUICPeerTestResult(ctx, result); err != nil && ctx.Err() == nil {
			logger.Warn("publish vquic peer test result", "error", err)
		}
		return
	}
	if endpointPublishMu != nil {
		endpointPublishMu.Lock()
		defer endpointPublishMu.Unlock()
	}
	if explicitEndpoint != nil && explicitEndpoint.Load() {
		return
	}
	if result.Outcome == dataplane.RouterPeerTestOK && !dataplane.RouterHasPublishedVQUICAddress(localInfo.Snapshot()) {
		return
	}
	if err := router.PublishPeerTestResult(ctx, localInfo, result); err != nil && ctx.Err() == nil {
		logger.Warn("publish vquic peer test result", "error", err)
	}
}

func publishVQUICPeerTestUnavailable(
	ctx context.Context,
	natPublisher *natMappingPublisher,
	explicitEndpoint *atomic.Bool,
	endpointPublishMu *sync.Mutex,
	localInfo *router.LocalRouterInfo,
	logger *slog.Logger,
) {
	if natPublisher != nil {
		if err := natPublisher.PublishVQUICPeerTestUnavailable(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("publish vquic peer test unavailable fallback", "error", err)
		}
		return
	}
	if endpointPublishMu != nil {
		endpointPublishMu.Lock()
		defer endpointPublishMu.Unlock()
	}
	if explicitEndpoint != nil && explicitEndpoint.Load() {
		return
	}
	if !dataplane.RouterHasPublishedVQUICAddress(localInfo.Snapshot()) {
		return
	}
	if err := localInfo.PromoteReachabilityUnlessFirewalledAndPublish(ctx); err != nil && ctx.Err() == nil {
		logger.Warn("publish vquic peer test unavailable fallback", "error", err)
	}
}

func advertisedReachability(cfg state.ConfigurationOperating) router.Reachability {
	for _, transport := range []state.ConfigurationTransport{cfg.NTCP2, cfg.SSU2, cfg.VTLS, cfg.VQUIC} {
		if transport.Enabled && !transport.OutboundOnly && transport.Advertised.Host != "" && transport.Advertised.Port != 0 {
			return router.ReachabilityReachable
		}
	}
	return router.ReachabilityUnknown
}

func transportEndpoint(transport state.ConfigurationTransport, network string) dataplane.RouterEndpoint {
	if !transport.Enabled {
		return dataplane.RouterEndpoint{}
	}
	return dataplane.RouterEndpoint{Network: network, Address: transport.Bind.String()}
}

func ntcp2Endpoint(transport state.ConfigurationTransport) dataplane.RouterEndpoint {
	unadvertisedLoopback := transport.Advertised.Host == "" && transport.Advertised.Port == 0 && loopbackEndpoint(transport.Bind)
	if transport.OutboundOnly || unadvertisedLoopback {
		return dataplane.RouterEndpoint{}
	}
	return transportEndpoint(transport, "tcp")
}

func ssu2Endpoint(transport state.ConfigurationTransport, network state.ConfigurationNetwork) dataplane.RouterEndpoint {
	if !transport.Enabled {
		return dataplane.RouterEndpoint{}
	}
	if transport.OutboundOnly && transport.Bind.Host == "" {
		if network.IPv6 && !network.IPv4 {
			return dataplane.RouterEndpoint{Network: "udp", Address: "[::]:0"}
		}
		return dataplane.RouterEndpoint{Network: "udp", Address: "0.0.0.0:0"}
	}
	return transportEndpoint(transport, "udp")
}

func loopbackEndpoint(endpoint state.ConfigurationEndpoint) bool {
	if ascii.EqualFold(endpoint.Host, "localhost") {
		return true
	}
	return netaddr.IsLoopbackHost(endpoint.Host)
}

// Start starts transports and the control-plane maintenance owners.
func (d *Controller) Start(parent context.Context) error {
	if d == nil {
		return net.ErrClosed
	}
	if parent == nil {
		parent = context.Background()
	}

	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return ErrStarted
	}
	if d.closed {
		d.mu.Unlock()
		return net.ErrClosed
	}
	d.started = true
	d.ctx, d.cancel = context.WithCancel(parent)
	ready := d.startReady
	d.mu.Unlock()
	defer close(ready)
	if err := d.router.Start(d.ctx); err != nil {
		d.failStart(err)
		return err
	}
	if err := d.startAllowed(); err != nil {
		d.failStart(err)
		return err
	}
	d.registry.IncLifecycleStarts()
	d.registry.SetLifecycleRunning(1)
	d.registry.SetBootstrapStage(2)
	d.refreshObservability()
	d.startMaintenance()
	select {
	case d.publicationWake <- struct{}{}:
	default:
	}
	d.wg.Go(func() { ; d.recordError(d.router.Wait()); _ = d.Close() })
	return nil
}

func (d *Controller) startAllowed() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return net.ErrClosed
	}
	if d.ctx == nil {
		return net.ErrClosed
	}
	return d.ctx.Err()
}

func (d *Controller) failStart(err error) {
	d.recordError(err)
	d.beginClose()
	_ = d.teardown()
}

func (d *Controller) startMaintenance() {
	interval := d.config.Tunnel.MaintenanceInterval
	if interval <= 0 {
		interval = time.Minute
	}
	interval = min(interval, time.Second)
	d.maintenanceDone = make(chan struct{})
	destinationWorkers := parallelism.Workers(max(1, d.config.State.MaxDestinations))
	d.maintenanceWG.Add(5 + destinationWorkers)
	go d.publicationMaintenanceLoop()
	go d.observabilityLoop()
	go d.netdbSaveLoop()
	go d.tunnelMaintenanceLoop()
	if d.explorer != nil {
		d.explorationDone = make(chan struct{})
		d.maintenanceWG.Go(d.explorationLoop)
	}
	if d.netdbExpiryWake != nil {
		d.maintenanceWG.Go(d.netdbExpiryLoop)
	}
	if len(d.originCalibrationTargets) > 0 {
		d.maintenanceWG.Go(d.runOriginCalibrationLoop)
	}
	for range destinationWorkers {
		go d.destinationMaintenanceLoop()
	}
	go d.periodicMaintenanceLoop(interval)
	for _, runtime := range d.clientRuntimeSnapshot() {
		d.requestDestinationMaintenance(runtime)
	}
	if d.database.Routers().Len() > 0 {
		d.startWarmStartPreDial()
		d.requestExploratoryMaintenance()
	}
	d.stateMu.Lock()
	retryMasterLock := d.taintedDir != "" && d.promoteToMaster && d.masterStatePath != ""
	d.stateMu.Unlock()
	if retryMasterLock {
		d.maintenanceWG.Add(1)
		go d.masterLockRetryLoop()
	}
}

const (
	warmStartPreDialTimeout     = 3 * time.Second
	warmStartPreDialConcurrency = 4
)

func warmStartPreDialLimit(profile state.ConfigurationNetworkProfile) int {
	switch profile {
	case state.ConfigurationNetworkProfileClient:
		return 2
	case state.ConfigurationNetworkProfileDirect, state.ConfigurationNetworkProfileDedicated:
		return 4
	default:
		return 8
	}
}

// startWarmStartPreDial opportunistically establishes sessions to top verified
// bootstrap/persisted peers right after startup so tunnel builds reuse warm
// transports without waiting for serialized discovery dials.
func (d *Controller) startWarmStartPreDial() {
	ensurer, ok := d.transport.(tunnel.SessionEnsurer)
	if !ok {
		return
	}
	targets := d.selectWarmStartPeers(warmStartPreDialLimit(d.config.Network.Profile))
	if len(targets) == 0 {
		return
	}
	jobs := make(chan foundation.Hash, len(targets))
	for _, peer := range targets {
		jobs <- peer
	}
	close(jobs)
	workers := min(len(targets), warmStartPreDialConcurrency)
	var notified atomic.Bool
	d.maintenanceWG.Add(workers)
	for range workers {
		go d.runWarmStartPreDialWorker(ensurer, jobs, &notified)
	}
}

func (d *Controller) runWarmStartPreDialWorker(ensurer tunnel.SessionEnsurer, jobs <-chan foundation.Hash, notified *atomic.Bool) {
	defer d.maintenanceWG.Done()
	for peer := range jobs {
		if d.ctx.Err() != nil {
			return
		}
		dialCtx, cancel := context.WithTimeout(d.ctx, warmStartPreDialTimeout)
		err := ensurer.EnsureSession(dialCtx, peer)
		cancel()
		if err != nil {
			d.logger.Debug("warm-start pre-dial skipped", "peer", foundation.EncodeI2PBase64(peer[:]), "error", err)
			continue
		}
		if !notified.Swap(true) {
			d.requestAllTunnelMaintenance()
		}
	}
}

func (d *Controller) selectWarmStartPeers(limit int) []foundation.Hash {
	if limit <= 0 || d.database == nil || d.localInfo == nil {
		return nil
	}
	local := d.localInfo.Hash()
	eligible := transportPeerEligibility(d.transport)
	targets := make([]foundation.Hash, 0, limit)
	seen := make(map[foundation.Hash]struct{}, limit)
	addPeer := func(peer foundation.Hash) bool {
		if len(targets) >= limit {
			return true
		}
		if peer == (foundation.Hash{}) || peer == local {
			return false
		}
		if _, dup := seen[peer]; dup {
			return false
		}
		if eligible != nil && !eligible(peer) {
			return false
		}
		seen[peer] = struct{}{}
		targets = append(targets, peer)
		return len(targets) >= limit
	}
	for _, peer := range d.bootstrapPeers {
		if addPeer(peer) {
			return targets
		}
	}
	for _, peer := range d.warmTokenPeers {
		if addPeer(peer) {
			return targets
		}
	}
	d.stateMu.Lock()
	responders := d.responders
	d.stateMu.Unlock()
	if responders != nil {
		for _, peer := range responders.Candidates(nil, d.database) {
			if addPeer(peer) {
				return targets
			}
		}
	}
	for _, ref := range d.database.Routers().ClosestRoutingInto(make([]netdb.RouterRef, limit*2), local) {
		if addPeer(ref.Hash) {
			return targets
		}
	}
	return targets
}

func (d *Controller) requestExploratoryMaintenance() {
	if d == nil || d.maintainer == nil || d.tunnelWake == nil {
		return
	}
	select {
	case d.tunnelWake <- struct{}{}:
	default:
	}
}

// +checklocksexclude:d.exploratoryChangeMu
func (d *Controller) exploratoryChanges() <-chan struct{} {
	d.exploratoryChangeMu.Lock()
	defer d.exploratoryChangeMu.Unlock()
	if d.exploratoryChanged == nil {
		d.exploratoryChanged = make(chan struct{})
	}
	return d.exploratoryChanged
}

// +checklocksexclude:d.exploratoryChangeMu
func (d *Controller) notifyExploratoryChanged() {
	d.exploratoryChangeMu.Lock()
	defer d.exploratoryChangeMu.Unlock()
	if d.exploratoryChanged != nil {
		close(d.exploratoryChanged)
		d.exploratoryChanged = nil
	}
}

func (d *Controller) requestAllTunnelMaintenance() {
	if d == nil {
		return
	}
	d.requestExploratoryMaintenance()
	for _, runtime := range d.clientRuntimeSnapshot() {
		d.requestDestinationTunnelMaintenance(runtime)
	}
}

func (d *Controller) tunnelMaintenanceLoop() {
	defer d.maintenanceWG.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-d.tunnelWake:
			maintenanceContext, cancel := context.WithTimeout(d.ctx, 30*time.Second)
			_, err := d.maintainer.Maintain(maintenanceContext)
			cancel()
			d.recordMaintenanceError(err)
		}
	}
}

func (d *Controller) publicationMaintenanceLoop() {
	defer d.maintenanceWG.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-d.publicationWake:
			d.maintainPublication()
		}
	}
}

func (d *Controller) maintainPublication() {
	publicationContext, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	var err error
	if d.publication != nil {
		_, err = d.publication.Maintain(publicationContext)
	} else {
		err = d.localInfo.Publish(publicationContext)
	}
	d.recordMaintenanceError(err)
}

func (d *Controller) observabilityLoop() {
	defer d.maintenanceWG.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.refreshObservability()
			now := uint64(d.clock.Now().UnixMilli())
			if d.replyKeys != nil {
				d.replyKeys.Expire(now)
			}
			for _, runtime := range d.clientRuntimeSnapshot() {
				if runtime.active() && runtime.requests != nil {
					runtime.requests.Expire(now)
				}
			}
		}
	}
}

func (d *Controller) netdbSaveLoop() {
	defer d.maintenanceWG.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-d.netdbSaveWake:
			var saveErr error
			d.netdbSaveMu.Lock()
			if d.ctx.Err() != nil {
				d.netdbSaveMu.Unlock()
				return
			}
			if d.netdbStore != nil {
				if err := d.netdbStore.Save(); err != nil {
					saveErr = errors.Join(saveErr, err)
				}
			}
			if d.responderStore != nil {
				if err := d.responderStore.Save(); err != nil {
					saveErr = errors.Join(saveErr, err)
				}
			}
			if d.ssu2TokenStore != nil {
				if err := d.ssu2TokenStore.Save(); err != nil {
					saveErr = errors.Join(saveErr, err)
				}
			}
			d.netdbSaveMu.Unlock()
			if saveErr != nil && d.ctx.Err() == nil {
				d.recordMaintenanceError(saveErr)
			}
		}
	}
}

func (d *Controller) maintainDestinationTunnels(runtime *destinationRuntime) {
	var result error
	if runtime.active() {
		runtime.tunnelMaintenanceDirty.Store(false)
		maintenanceContext, cancel := runtime.maintenanceContext(d.ctx, 30*time.Second)
		_, err := runtime.maintainTunnels(maintenanceContext)
		cancel()
		result = errors.Join(result, err)
	}
	runtime.tunnelMaintenanceQueued.Store(false)
	if runtime.active() && runtime.tunnelMaintenanceDirty.Load() {
		d.requestDestinationTunnelMaintenance(runtime)
	}
	if runtime.active() {
		d.recordMaintenanceError(result)
	}
}

func (d *Controller) requestExploration() {
	if d == nil || d.explorationWake == nil {
		return
	}
	select {
	case d.explorationWake <- struct{}{}:
	default:
	}
}

func (d *Controller) netdbExpiryLoop() {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		now := uint64(d.clock.Now().UnixMilli())
		var earliest uint64
		hasDeadline := false
		consider := func(rm *netdb.RequestManager) {
			if rm == nil {
				return
			}
			ts, ok := rm.NextDeadlineMillis()
			if !ok {
				return
			}
			if ts <= now {
				rm.Expire(now)
				ts, ok = rm.NextDeadlineMillis()
				if !ok {
					return
				}
			}
			if !hasDeadline || ts < earliest {
				earliest = ts
				hasDeadline = true
			}
		}
		consider(d.requests)
		for _, runtime := range d.clientRuntimeSnapshot() {
			if runtime.active() {
				consider(runtime.requests)
			}
		}
		if !hasDeadline {
			select {
			case <-d.ctx.Done():
				return
			case <-d.netdbExpiryWake:
				continue
			}
		}
		var wait time.Duration
		if earliest > now {
			diff := earliest - now
			if diff > 1_000 {
				diff = 1_000
			}
			wait = time.Duration(diff) * time.Millisecond
		} else {
			wait = time.Millisecond
		}
		if timer == nil {
			timer = time.NewTimer(wait)
		} else {
			timer.Reset(wait)
		}
		select {
		case <-d.ctx.Done():
			return
		case <-d.netdbExpiryWake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

func (d *Controller) explorationLoop() {
	defer close(d.explorationDone)
	steadyDelay := cmp.Or(d.config.NetDB.ExplorationSteadyDelay, daemonNetDBExplorationSteadyDelay)
	bootstrapDelay := cmp.Or(d.config.NetDB.ExplorationBootstrapDelay, daemonNetDBExplorationBootstrapDelay)
	for {
		now := uint64(d.clock.Now().UnixMilli())
		if d.requests != nil {
			d.requests.Expire(now)
		}
		d.recordMaintenanceError(d.explorer.Maintain(d.ctx))
		delay := steadyDelay
		if d.registry.BootstrapStage() < 3 {
			delay = bootstrapDelay
		}
		timer := time.NewTimer(delay)
		select {
		case <-d.ctx.Done():
			timer.Stop()
			return
		case <-d.explorationWake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (d *Controller) destinationMaintenanceLoop() {
	defer d.maintenanceWG.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case runtime := <-d.destinationWake:
			if runtime != nil {
				d.maintainDestination(runtime)
			}
		case runtime := <-d.destinationTunnelWake:
			if runtime != nil {
				d.maintainDestinationTunnels(runtime)
			}
		case runtime := <-d.destinationPublishWake:
			if runtime != nil {
				d.maintainDestinationPublication(runtime)
			}
		case peer := <-d.peerTransportWake:
			d.notifyPeerTransportChanged(peer)
		}
	}
}

func (d *Controller) notifyPeerTransportChanged(peer foundation.Hash) {
	if d.peerRouteWatchers.Load() == 0 {
		return
	}
	for _, rt := range d.clientRuntimeSnapshot() {
		if rt.active() && rt.sender != nil {
			rt.sender.NotifyNextHopTransportChanged(peer)
		}
	}
}

func (d *Controller) maintainDestination(runtime *destinationRuntime) {
	var maintenanceErr, publicationErr error
	if runtime.active() {
		var publicationTask sync.WaitGroup
		if runtime.publisher != nil {
			publicationTask.Go(func() {
				publicationContext, publicationCancel := runtime.maintenanceContext(d.ctx, 30*time.Second)
				_, publicationErr = runtime.publisher.Maintain(publicationContext)
				publicationCancel()
			})
		}
		maintenanceContext, maintenanceCancel := runtime.maintenanceContext(d.ctx, 30*time.Second)
		maintenanceErr = runtime.maintain(maintenanceContext, uint64(d.clock.Now().UnixMilli()))
		maintenanceCancel()
		publicationTask.Wait()
	}
	err := errors.Join(maintenanceErr, publicationErr)
	runtime.maintenanceQueued.Store(destinationMaintenanceIdle)
	if runtime.active() {
		d.recordMaintenanceError(err)
	}
}

func (d *Controller) periodicMaintenanceLoop(interval time.Duration) {
	defer d.maintenanceWG.Done()
	defer close(d.maintenanceDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.maintainOnce(uint64(d.clock.Now().UnixMilli()))
		}
	}
}

func (d *Controller) maintainOnce(now uint64) {
	d.database.ExpireLeases(now)
	if now > netdb.ReseedRouterInfoMaxAgeMillis {
		d.database.Routers().Expire(now - netdb.ReseedRouterInfoMaxAgeMillis)
	}
	d.router.MaintainReseed(d.ctx)
	for _, runtime := range d.clientRuntimeSnapshot() {
		d.requestDestinationMaintenance(runtime)
	}
	if d.maintainer != nil {
		d.requestExploratoryMaintenance()
	}
	d.maintainTunnelHealth(now)
	if d.replyKeys != nil {
		d.replyKeys.Expire(now)
	}
	d.expireGarlicSessions(now)
	select {
	case d.publicationWake <- struct{}{}:
	default:
	}
	if d.hasNetDBStores.Load() {
		lastSave := d.lastNetDBSaveMillis.Load()
		if lastSave == 0 || now >= lastSave+daemonNetDBSaveIntervalMillis {
			if d.lastNetDBSaveMillis.CompareAndSwap(lastSave, now) {
				select {
				case d.netdbSaveWake <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (d *Controller) maintainTunnelHealth(now uint64) {
	if d.tunnelHealth == nil {
		return
	}
	if _, err := d.tunnelHealth.Expire(d.ctx); err != nil && d.ctx.Err() == nil {
		d.recordMaintenanceError(err)
	}
	if d.maintainer == nil {
		return
	}
	pair, ok := d.maintainer.Pair(now)
	if !ok || pair.PeerCount == 0 {
		return
	}
	if _, err := d.tunnelHealth.Probe(d.ctx, pair, foundation.Hash{}); err != nil && !errors.Is(err, tunnel.ErrProbePending) && !errors.Is(err, tunnel.ErrProbeNotReady) && d.ctx.Err() == nil {
		d.recordMaintenanceError(err)
	}
}

// destinationPublishDebounce spaces LeaseSet publication evaluations during
// rapid inbound lease churn. The first change publishes on the leading edge;
// further changes inside the window coalesce into one trailing evaluation.
// Tests may shorten it via Controller.publishDebounce.
const destinationPublishDebounce = 2500 * time.Millisecond

// requestDestinationPublication wakes the publisher when tunnel state events
// (build completions installing inbound leases) may have changed the published
// snapshot. The publisher itself gates on the changed-snapshot check, so
// events that did not alter inbound leases cost one cheap evaluation.
func (d *Controller) requestDestinationPublication(runtime *destinationRuntime) {
	if d == nil || runtime == nil || !runtime.active() || d.destinationPublishWake == nil {
		return
	}
	if runtime.publisher != nil && runtime.publisher.NeedsInitialConfirmation() {
		d.enqueueDestinationPublication(runtime)
		return
	}
	debounce := cmp.Or(d.publishDebounce, destinationPublishDebounce)
	runtime.publishMu.Lock()
	if !runtime.active() {
		runtime.publishMu.Unlock()
		return
	}
	now := time.Now()
	if !now.Before(runtime.publishNext) {
		runtime.publishNext = now.Add(debounce)
		runtime.publishMu.Unlock()
		d.enqueueDestinationPublication(runtime)
		return
	}
	if runtime.publishTimer == nil {
		runtime.publishTimer = time.AfterFunc(runtime.publishNext.Sub(now), func() {
			runtime.publishMu.Lock()
			runtime.publishTimer = nil
			if !runtime.active() {
				runtime.publishMu.Unlock()
				return
			}
			runtime.publishNext = time.Now().Add(debounce)
			runtime.publishMu.Unlock()
			if runtime.active() {
				d.enqueueDestinationPublication(runtime)
			}
		})
	}
	runtime.publishMu.Unlock()
}

func (d *Controller) enqueueDestinationPublication(runtime *destinationRuntime) {
	if !runtime.active() || (d.ctx != nil && d.ctx.Err() != nil) {
		return
	}
	runtime.publishDirty.Store(true)
	if !runtime.publishQueued.CompareAndSwap(destinationMaintenanceIdle, destinationMaintenanceQueued) {
		return
	}
	select {
	case d.destinationPublishWake <- runtime:
	default:
		runtime.publishQueued.Store(destinationMaintenanceIdle)
	}
}

func (d *Controller) maintainDestinationPublication(runtime *destinationRuntime) {
	var err error
	runtime.publishDirty.Store(false)
	if runtime.active() && runtime.publisher != nil {
		publicationContext, cancel := runtime.maintenanceContext(d.ctx, 30*time.Second)
		_, err = runtime.publisher.Maintain(publicationContext)
		cancel()
	}
	runtime.publishQueued.Store(destinationMaintenanceIdle)
	if runtime.active() && runtime.publisher != nil && runtime.publishDirty.Load() {
		d.enqueueDestinationPublication(runtime)
	}
	if runtime.active() {
		d.recordMaintenanceError(err)
	}
}

func (d *Controller) requestDestinationTunnelMaintenance(runtime *destinationRuntime) {
	if d == nil || runtime == nil || !runtime.active() || d.destinationTunnelWake == nil {
		return
	}
	runtime.tunnelMaintenanceDirty.Store(true)
	if !runtime.tunnelMaintenanceQueued.CompareAndSwap(destinationMaintenanceIdle, destinationMaintenanceQueued) {
		return
	}
	select {
	case d.destinationTunnelWake <- runtime:
	default:
		runtime.tunnelMaintenanceQueued.Store(false)
	}
}

func (d *Controller) expireGarlicSessions(now uint64) {
	expireWorkers := parallelism.Workers(len(d.garlicSessions))
	expireJobs := make(chan *dataplane.GarlicSessionManager)
	var expireSessions sync.WaitGroup
	expireSessions.Add(expireWorkers)
	for range expireWorkers {
		go func() {
			defer expireSessions.Done()
			for sessions := range expireJobs {
				sessions.Expire(now)
			}
		}()
	}
	for _, sessions := range d.garlicSessions {
		expireJobs <- sessions
	}
	close(expireJobs)
	expireSessions.Wait()
}

const (
	destinationMaintenanceIdle   = false
	destinationMaintenanceQueued = true
	bootstrapPoolsIdle           = false
	bootstrapPoolsStarted        = true
)

func (d *Controller) requestDestinationMaintenance(runtime *destinationRuntime) {
	if d == nil || runtime == nil || !runtime.active() || d.destinationWake == nil || !runtime.maintenanceQueued.CompareAndSwap(destinationMaintenanceIdle, destinationMaintenanceQueued) {
		return
	}
	select {
	case d.destinationWake <- runtime:
	default:
		runtime.maintenanceQueued.Store(destinationMaintenanceIdle)
	}
}

func (d *Controller) minNetDBRouters() uint64 {
	if d == nil || d.config.NetDB.MinRouters <= 0 {
		return 50
	}
	return uint64(d.config.NetDB.MinRouters)
}

func (d *Controller) refreshObservability() {
	if d == nil || d.registry == nil {
		return
	}
	routersCount, floodfillsCount := d.database.Routers().Counts()
	routers := uint64(routersCount)
	floodfills := uint64(floodfillsCount)
	minRouters := d.minNetDBRouters()
	d.registry.SetNetDBRouters(routers)
	d.registry.SetNetDBFloodfills(floodfills)
	if d.registry.BootstrapStage() < 3 && routers >= minRouters && d.bootstrapPoolsStarted.CompareAndSwap(bootstrapPoolsIdle, bootstrapPoolsStarted) {
		d.requestAllTunnelMaintenance()
	}
	var routerReachable uint64
	if d.localInfo.Reachability() == router.ReachabilityReachable {
		routerReachable = 1
	}
	d.registry.SetRouterReachable(routerReachable)
	var drainingFlag uint64
	if d.draining.Load() {
		drainingFlag = 1
	}
	d.registry.SetLifecycleDraining(drainingFlag)
	if d.buildManager != nil {
		d.registry.SetTunnelParticipatingActive(uint64(d.buildManager.ActiveParticipatingCount(uint64(d.clock.Now().UnixMilli()))))
	}
	var exploratoryInbound, exploratoryOutbound, clientInbound, clientOutbound uint64
	clientRuntimes := d.clientRuntimeSnapshot()
	if d.pool != nil {
		now := uint64(d.clock.Now().UnixMilli())
		exploratoryInbound = uint64(d.pool.Count(tunnel.Inbound, now))
		exploratoryOutbound = uint64(d.pool.Count(tunnel.Outbound, now))
		for _, runtime := range clientRuntimes {
			if runtime == nil || runtime.released.Load() || runtime.pool == nil {
				continue
			}
			clientInbound += uint64(runtime.pool.Count(tunnel.Inbound, now))
			clientOutbound += uint64(runtime.pool.Count(tunnel.Outbound, now))
		}
		d.registry.SetTunnelExploratoryInboundActive(exploratoryInbound)
		d.registry.SetTunnelExploratoryOutboundActive(exploratoryOutbound)
		d.registry.SetTunnelClientInboundActive(clientInbound)
		d.registry.SetTunnelClientOutboundActive(clientOutbound)
		d.registry.SetTunnelActive(exploratoryInbound + exploratoryOutbound + clientInbound + clientOutbound)
	}
	stage := d.registry.BootstrapStage()
	routerInfoPublications, leaseSet2Publications, readinessClientInbound, readinessClientOutbound := d.readinessAdjustedCounts(
		clientRuntimes,
		d.registry.PublicationRouterInfoSuccesses(),
		d.registry.PublicationLeaseSet2Successes(),
		clientInbound,
		clientOutbound,
	)
	operational := dataPlaneReady(ReadinessDetails{
		NetDBRouters:               routers,
		MinNetDBRouters:            minRouters,
		RouterInfoPublications:     routerInfoPublications,
		LeaseSet2Publications:      leaseSet2Publications,
		ExploratoryInboundTunnels:  exploratoryInbound,
		ExploratoryOutboundTunnels: exploratoryOutbound,
		ClientInboundTunnels:       readinessClientInbound,
		ClientOutboundTunnels:      readinessClientOutbound,
		FloodfillConfigured:        d.config.Router.Floodfill,
		FloodfillAdvertised:        foundation.NetworkDatabaseIsFloodfill(d.localInfo.Snapshot()),
		TransitConfigured:          d.config.Router.Transit,
	})
	if stage < 3 && operational {
		stage = 3
	}
	if stage == 3 && operational && routerReachable != 0 {
		stage = 4
	}
	d.registry.SetBootstrapStage(stage)
}

func (d *Controller) readinessAdjustedCounts(clientRuntimes []*destinationRuntime, routerInfoPublications, leaseSet2Publications, clientInbound, clientOutbound uint64) (uint64, uint64, uint64, uint64) {
	if d.config.Router.DisableRouterInfoPublish {
		routerInfoPublications = max(1, routerInfoPublications)
	}
	activeClients := 0
	allLocalOnlyConfirmed := true
	for _, runtime := range clientRuntimes {
		if runtime == nil || runtime.released.Load() {
			continue
		}
		activeClients++
		if runtime.publisher == nil || !runtime.publisher.LocalOnly() || !runtime.publisher.Confirmed() {
			allLocalOnlyConfirmed = false
		}
	}
	if (d.embedded || d.disableClientDestinations) && activeClients == 0 {
		leaseSet2Publications = max(1, leaseSet2Publications)
		clientInbound = max(1, clientInbound)
		clientOutbound = max(1, clientOutbound)
	} else if activeClients > 0 && allLocalOnlyConfirmed {
		leaseSet2Publications = max(1, leaseSet2Publications)
	}
	return routerInfoPublications, leaseSet2Publications, clientInbound, clientOutbound
}

func dataPlaneReady(readiness ReadinessDetails) bool {
	return len(UnmetReadinessConditions(readiness)) == 0
}

func outproxyWarmupReady(readiness ReadinessDetails, inboundTarget, outboundTarget uint64) bool {
	minRouters := cmp.Or(readiness.MinNetDBRouters, 50)
	return readiness.NetDBRouters >= minRouters &&
		readiness.RouterInfoPublications != 0 &&
		readiness.ExploratoryInboundTunnels >= inboundTarget &&
		readiness.ExploratoryOutboundTunnels >= outboundTarget
}

func (d *Controller) OutproxyReady() bool {
	if d == nil {
		return false
	}
	status, err := d.ClientStatus(context.Background())
	return err == nil && d.Status().Running && outproxyWarmupReady(status.Readiness,
		uint64(d.config.Tunnel.ExploratoryInboundTarget), uint64(d.config.Tunnel.ExploratoryOutboundTarget))
}

func (d *Controller) recordMaintenanceError(err error) {
	if err == nil || (d.ctx != nil && d.ctx.Err() != nil) {
		return
	}
	if !d.expectedMaintenanceError(err) {
		// Keep the complete diagnostic tree, including wrappers around joins.
		d.recordLifecycleFailure(err)
	}
}

func isDirectErrorMatch(err, target error) bool {
	if err == target {
		return true
	}
	if direct, ok := err.(interface{ Is(error) bool }); ok {
		return direct.Is(target)
	}
	return false
}

func (d *Controller) expectedMaintenanceError(err error) bool {
	if errors.Is(err, ingress.ErrRecoveredPanic) {
		return false
	}
	// Classify independent causes before errors.Is/As can match a sibling,
	// while honoring direct single-cause transport classifiers before descending
	// into an underlying multi-error cause (such as dual-stack dial errors or
	// policy callbacks returning joined errors).
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if router.IsDirectRetryableTransportClassifier(cause) {
			d.logger.Debug("tunnel bootstrap transport attempt failed", "error", err)
			return true
		}
		if isDirectErrorMatch(cause, dataplane.RouterErrPeerDenied) {
			d.logger.Debug("peer denied by admission policy", "error", err)
			return true
		}
		if joined, ok := cause.(interface{ Unwrap() []error }); ok {
			expected := true
			for _, child := range joined.Unwrap() {
				if !d.expectedMaintenanceError(child) {
					expected = false
				}
			}
			return expected
		}
	}
	switch {
	case err == nil, errors.Is(err, tunnel.ErrBuildPending), errors.Is(err, tunnel.ErrPairedMaintenanceClosed), errors.Is(err, netdb.ErrRequestManagerClosed), errors.Is(err, netdb.ErrRequestExpired), errors.Is(err, netdb.ErrInvalidReplyRoute), errors.Is(err, errNetDBTargetUnsupportedKey), errors.Is(err, dataplane.GarlicErrReplyKeyRegistryFull), errors.Is(err, dataplane.TunnelErrCircuitNotFound), errors.Is(err, dataplane.TunnelErrCircuitExpired), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, net.ErrClosed):
		return true
	case errors.Is(err, tunnel.ErrNoEligiblePeers):
		d.logger.Debug("tunnel bootstrap waiting for eligible peers", "error", err)
		return true
	case router.IsRetryableTransportError(err):
		d.logger.Debug("tunnel bootstrap transport attempt failed", "error", err)
		return true
	case errors.Is(err, netdb.ErrNoFloodfill):
		d.registry.IncNetDBLookupFailures()
		d.logger.Debug("netdb publication waiting for floodfill", "error", err)
		return true
	default:
		return false
	}
}

func (d *Controller) recordReseedOutcome(err error) {
	d.registry.IncReseedAttempts()
	if err == nil {
		d.registry.IncReseedSuccesses()
		d.requestAllTunnelMaintenance()
		d.requestExploration()
		if d.publicationWake != nil {
			select {
			case d.publicationWake <- struct{}{}:
			default:
			}
		}
		return
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	d.registry.IncReseedFailures()
	d.logger.Warn("reseed failed", "error", err)
}

const defaultDrainPollInterval = time.Second

// BeginDrain stops admitting new participating transit tunnel builds while
// keeping existing participating tunnels active until they naturally expire.
// Calling BeginDrain multiple times is safe and idempotent.
func (d *Controller) BeginDrain() {
	if d == nil {
		return
	}
	if d.draining.Swap(true) {
		return
	}
	if d.buildManager != nil {
		d.buildManager.SetDraining(true)
	}
	d.registry.SetLifecycleDraining(1)
	if d.localInfo != nil && d.localInfo.SetNoTransit(true) {
		select {
		case d.publicationWake <- struct{}{}:
		default:
		}
	}
	remaining := d.ActiveParticipatingTunnels()
	d.registry.SetTunnelParticipatingActive(uint64(remaining))
	d.logger.Info("graceful transit drain started", "participating_tunnels", remaining)
}

// Draining reports whether graceful transit drain has been initiated.
func (d *Controller) Draining() bool {
	if d == nil {
		return false
	}
	return d.draining.Load()
}

// ActiveParticipatingTunnels returns the number of unexpired participating
// transit tunnels currently hosted by this router.
func (d *Controller) ActiveParticipatingTunnels() int {
	if d == nil || d.buildManager == nil {
		return 0
	}
	return d.buildManager.ActiveParticipatingCount(uint64(d.clock.Now().UnixMilli()))
}

// Drain initiates graceful transit drain and blocks until all active
// participating transit tunnels expire, the controller closes, or ctx expires.
func (d *Controller) Drain(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.BeginDrain()
	if d.ActiveParticipatingTunnels() == 0 {
		d.logger.Info("graceful transit drain complete", "participating_tunnels", 0)
		return nil
	}
	ticker := time.NewTicker(defaultDrainPollInterval)
	defer ticker.Stop()
	for {
		d.mu.Lock()
		closed := d.closed
		d.mu.Unlock()
		if closed {
			return nil
		}
		remaining := d.ActiveParticipatingTunnels()
		d.registry.SetTunnelParticipatingActive(uint64(remaining))
		if remaining == 0 {
			d.logger.Info("graceful transit drain complete", "participating_tunnels", 0)
			return nil
		}
		select {
		case <-ctx.Done():
			d.logger.Info("graceful transit drain interrupted", "participating_tunnels", remaining, "reason", ctx.Err())
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Close cancels startup before waiting for its registration phase, then releases
// local management resources before router sockets.
func (d *Controller) Close() error {
	if d == nil {
		return nil
	}
	started, ready := d.beginClose()
	if started {
		<-ready
	}
	return d.teardown()
}

func (d *Controller) beginClose() (bool, <-chan struct{}) {
	// A policy transaction can be draining a transport send. Cancel that
	// transport before waiting for the transaction's persistence barrier.
	d.mu.Lock()
	d.closed = true
	if d.cancel != nil {
		d.cancel()
	}
	started, ready := d.started, d.startReady
	d.mu.Unlock()
	d.destinationMu.Lock()
	d.destinationMu.Unlock()
	return started, ready
}

func (d *Controller) teardown() error {
	d.teardownOnce.Do(func() {
		var result error
		if d.punchCoord != nil {
			d.punchCoord.Close()
			d.punchCoord.Wait()
		}
		if d.destinations != nil {
			result = errors.Join(result, d.destinations.Close())
		}
		for _, sessions := range d.garlicSessions {
			sessions.Close()
		}
		for _, runtime := range d.clientRuntimeSnapshot() {
			runtime.release()
		}
		// Persist live SSU2 NewToken leases before router.Close() stops and
		// wipes SSU2Manager's in-memory token cache.
		d.netdbSaveMu.Lock()
		if d.ssu2TokenStore != nil {
			result = errors.Join(result, d.ssu2TokenStore.Save())
			d.ssu2TokenStore = nil
		}
		d.netdbSaveMu.Unlock()
		if d.transitConnector != nil {
			result = errors.Join(result, d.transitConnector.Close())
		}
		if d.tunnels != nil {
			result = errors.Join(result, d.tunnels.Close())
		}
		result = errors.Join(result, d.router.Close())
		if d.maintenanceDone != nil {
			<-d.maintenanceDone
		}
		if d.explorationDone != nil {
			<-d.explorationDone
		}
		d.maintenanceWG.Wait()
		if d.maintainer != nil {
			result = errors.Join(result, d.maintainer.Close())
		}
		if d.tunnelHealth != nil {
			result = errors.Join(result, d.tunnelHealth.Close())
		}
		if d.tunnels != nil {
			d.tunnels.Expire(^uint64(0))
		}
		if d.pool != nil {
			d.pool.Clear()
		}
		if d.closeNativeTransports != nil {
			result = errors.Join(result, d.closeNativeTransports())
		}
		d.localInfo.ReleaseSensitive()
		if d.garlicReceiver != nil {
			d.garlicReceiver.ReleaseSensitive()
		}
		if d.buildManager != nil {
			d.buildManager.ReleaseSensitive()
		}
		if d.replyKeys != nil {
			d.replyKeys.ReleaseSensitive()
		}
		if d.explorer != nil {
			d.explorer.Close()
		}
		if d.releaseRouterInfoSeeds != nil {
			d.releaseRouterInfoSeeds()
			d.releaseRouterInfoSeeds = nil
		}
		d.destinationMu.Lock()
		if d.destinationFactory != nil {
			clear(d.destinationFactory.staticPrivate)
		}
		d.destinationMu.Unlock()
		d.netdbSaveMu.Lock()
		if d.netdbStore != nil {
			result = errors.Join(result, d.netdbStore.Save())
		}
		if d.responderStore != nil {
			result = errors.Join(result, d.responderStore.Save())
		}
		d.hasNetDBStores.Store(false)
		d.netdbSaveMu.Unlock()
		d.mu.Lock()
		d.stateMu.Lock()
		if d.store != nil {
			result = errors.Join(result, d.store.Close())
			d.store = nil
		}
		d.bundle.ReleaseSensitive()
		clear(d.config.Network.PartitionKey[:])
		if d.stateLock != nil {
			result = errors.Join(result, d.stateLock.Close())
			d.stateLock = nil
		}
		if d.taintedDir != "" {
			_ = os.RemoveAll(d.taintedDir)
			d.taintedDir = ""
		}
		d.stateMu.Unlock()
		d.mu.Unlock()
		d.registry.IncLifecycleStops()
		d.registry.SetLifecycleRunning(0)
		d.teardownErr = result
	})
	return d.teardownErr
}

// Wait blocks for every daemon-owned worker and reports the first error.
func (d *Controller) Wait() error {
	if d == nil {
		return net.ErrClosed
	}
	d.mu.Lock()
	started, ready := d.started, d.startReady
	d.mu.Unlock()
	if !started {
		return nil
	}
	<-ready
	d.wg.Wait()
	d.maintenanceWG.Wait()
	d.mu.Lock()
	err := d.err
	d.mu.Unlock()
	return err
}

func (d *Controller) recordError(err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		return
	}
	d.recordLifecycleFailure(err)
}

func (d *Controller) recordLifecycleFailure(err error) {
	d.mu.Lock()
	if d.err == nil {
		d.err = err
		d.registry.IncLifecycleFailures()
		d.logger.Error("daemon lifecycle error", "error", err)
	}
	d.mu.Unlock()
}

// Status returns the daemon and router lifecycle state.
func (d *Controller) Status() Status {
	if d == nil {
		return Status{}
	}
	d.mu.Lock()
	running, err := d.started && !d.closed && d.router.Running(), d.err
	d.mu.Unlock()
	return Status{Running: running, Error: err, Router: d.router.Status()}
}

// ClientStatus adapts authoritative readiness evidence to the authenticated
// control API.
func (d *Controller) ClientStatus(context.Context) (ManagementStatus, error) {
	status := d.Status()
	d.refreshObservability()
	snapshot := d.registry.Snapshot()
	routerHash := d.localInfo.Hash()
	routerInfoPublications, leaseSet2Publications, clientInbound, clientOutbound := d.readinessAdjustedCounts(
		d.clientRuntimeSnapshot(),
		snapshot.Publication.RouterInfoSuccesses,
		snapshot.Publication.LeaseSet2Successes,
		snapshot.Tunnel.ClientInboundActive,
		snapshot.Tunnel.ClientOutboundActive,
	)
	draining := d.draining.Load()
	readiness := ReadinessDetails{
		BootstrapStage:             snapshot.Bootstrap.Stage,
		NetDBRouters:               snapshot.NetDB.Routers,
		MinNetDBRouters:            d.minNetDBRouters(),
		RouterInfoPublications:     routerInfoPublications,
		LeaseSet2Publications:      leaseSet2Publications,
		ExploratoryInboundTunnels:  snapshot.Tunnel.ExploratoryInboundActive,
		ExploratoryOutboundTunnels: snapshot.Tunnel.ExploratoryOutboundActive,
		ClientInboundTunnels:       clientInbound,
		ClientOutboundTunnels:      clientOutbound,
		ParticipatingTunnels:       snapshot.Tunnel.ParticipatingActive,
		FloodfillConfigured:        d.config.Router.Floodfill,
		FloodfillAdvertised:        foundation.NetworkDatabaseIsFloodfill(d.localInfo.Snapshot()),
		TransitConfigured:          d.config.Router.Transit,
		RouterReachable:            snapshot.Bootstrap.RouterReachable != 0,
		SSU2VectorIO:               snapshot.SSU2.VectorIOEnabled != 0,
		SSU2KernelDropAccounting:   snapshot.SSU2.KernelDropAccounting != 0,
		ProcessGoroutines:          snapshot.Process.Goroutines,
		ProcessHeapInuseBytes:      snapshot.Process.HeapInuseBytes,
		ProcessHeapObjects:         snapshot.Process.HeapObjects,
	}
	return ManagementStatus{
		Ready:      status.Running && !draining && dataPlaneReady(readiness),
		Draining:   draining,
		State:      routerStateString(status.Router.State),
		RouterHash: foundation.EncodeI2PBase64(routerHash[:]),
		Readiness:  readiness,
	}, status.Error
}

func validateRouterLeaseSetEncTypes(types []uint16) error {
	if len(types) > 3 {
		return fmt.Errorf("%w: router lease_set_enc_types exceeds maximum length", state.ConfigurationErrInvalidOperating)
	}
	var seen [8]bool
	for _, ct := range types {
		if ct != 4 && ct != 6 && ct != 7 {
			return fmt.Errorf("%w: router lease_set_enc_types contains unsupported type %d", state.ConfigurationErrInvalidOperating, ct)
		}
		if seen[ct] {
			return fmt.Errorf("%w: router lease_set_enc_types contains duplicate type %d", state.ConfigurationErrInvalidOperating, ct)
		}
		seen[ct] = true
	}
	return nil
}

// Config returns an independent operating configuration snapshot.
func (d *Controller) Config() state.ConfigurationOperating {
	if d == nil {
		return state.ConfigurationOperating{}
	}
	d.mu.Lock()
	config := d.config
	d.mu.Unlock()
	clear(config.Network.PartitionKey[:])
	config.Router.LeaseSetEncTypes = slices.Clone(config.Router.LeaseSetEncTypes)
	config.NetDB.BootstrapRouterInfoPaths = slices.Clone(config.NetDB.BootstrapRouterInfoPaths)
	config.Reseed.Endpoints = slices.Clone(config.Reseed.Endpoints)
	config.Reseed.TrustedCertPaths = slices.Clone(config.Reseed.TrustedCertPaths)
	config.AddressBook.Subscriptions = slices.Clone(config.AddressBook.Subscriptions)
	return config
}

// Registry returns the controller's observability registry.
func (d *Controller) Registry() *observability.Registry {
	if d == nil {
		return nil
	}
	return d.registry
}

// VeilNodeSeed returns the deterministic 32-byte public seed used to auto-pin
// coherent Veil SNI cohorts on this controller (derived from its persistent
// router identity hash unless overridden via ControllerOptions.VeilNodeSeed).
func (d *Controller) VeilNodeSeed() [32]byte {
	if d == nil {
		return [32]byte{}
	}
	return d.veilNodeSeed
}

// UseDedicatedStreamingProfile reports whether this controller's network uses
// the high-throughput dedicated streaming profile.
func (d *Controller) UseDedicatedStreamingProfile() bool {
	if d == nil {
		return false
	}
	return useDedicatedThroughputProfile(d.config.Network)
}

// ListenAddrs returns the resolved bound listener endpoints for active
// non-OutboundOnly transports on this controller.
func (d *Controller) ListenAddrs() ([]dataplane.RouterTransportAddr, error) {
	if d == nil {
		return nil, net.ErrClosed
	}
	d.mu.Lock()
	running := d.started && !d.closed
	rt := d.router
	d.mu.Unlock()
	if !running || rt == nil {
		return nil, net.ErrClosed
	}
	return rt.ListenAddrs(), nil
}

// UpdateAdvertisedAddrs validates all supplied transport endpoints atomically
// against bound listeners, pins any overrides in the NAT publisher, atomically
// updates and signs the local RouterInfo, and wakes floodfill publication when
// enabled.
func (d *Controller) UpdateAdvertisedAddrs(ctx context.Context, addrs []dataplane.RouterTransportAddr) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d == nil {
		return net.ErrClosed
	}
	d.mu.Lock()
	running := d.started && !d.closed
	rt := d.router
	localInfo := d.localInfo
	natPub := d.natPublisher
	cfg := d.config
	d.mu.Unlock()
	if !running || rt == nil || localInfo == nil {
		return net.ErrClosed
	}
	if len(addrs) == 0 {
		return fmt.Errorf("%w: at least one transport address is required", ErrInvalidAdvertisedAddr)
	}
	boundList := rt.ListenAddrs()
	boundByKind := make(map[dataplane.RouterTransportKind]netip.AddrPort, len(boundList))
	for _, entry := range boundList {
		boundByKind[entry.Transport] = entry.Addr
	}
	requirePublic := requirePublicPeerAddresses(cfg.Network)
	updates := make(map[string]netip.AddrPort, len(addrs))
	seen := make(map[dataplane.RouterTransportKind]bool, len(addrs))
	for _, entry := range addrs {
		if !entry.Transport.Valid() {
			return fmt.Errorf("%w: unsupported transport %q", ErrInvalidAdvertisedAddr, entry.Transport)
		}
		if seen[entry.Transport] {
			return fmt.Errorf("%w: duplicate transport %q", ErrInvalidAdvertisedAddr, entry.Transport)
		}
		seen[entry.Transport] = true
		bound, ok := boundByKind[entry.Transport]
		if !ok {
			return fmt.Errorf("%w: transport %q has no active listener", ErrInvalidAdvertisedAddr, entry.Transport)
		}
		if !entry.Addr.IsValid() {
			return fmt.Errorf("%w: invalid address for %q", ErrInvalidAdvertisedAddr, entry.Transport)
		}
		ip := entry.Addr.Addr()
		if !isAdvertisableHostIP(ip) {
			return fmt.Errorf("%w: invalid host IP %q for %q", ErrInvalidAdvertisedAddr, ip, entry.Transport)
		}
		if ip.Is4() != bound.Addr().Is4() {
			return fmt.Errorf("%w: address family mismatch for %q", ErrInvalidAdvertisedAddr, entry.Transport)
		}
		if requirePublic && !isPublicAdvertisedAddr(ip) {
			return fmt.Errorf("%w: non-public host IP %q rejected by peer address policy", ErrInvalidAdvertisedAddr, ip)
		}
		port := cmp.Or(entry.Addr.Port(), bound.Port())
		if port == 0 {
			return fmt.Errorf("%w: unresolved port for %q", ErrInvalidAdvertisedAddr, entry.Transport)
		}
		updates[entry.Transport.RouterStyle()] = netip.AddrPortFrom(ip, port)
	}

	var changed bool
	var err error
	if natPub != nil {
		changed, err = natPub.SetEndpointOverrides(ctx, updates)
	} else if d.endpointPublishMu != nil {
		changed, err = func() (bool, error) {
			d.endpointPublishMu.Lock()
			defer d.endpointPublishMu.Unlock()
			c, e := localInfo.UpdateTransportEndpointsAndPublish(ctx, updates)
			if e == nil && d.explicitEndpoint != nil {
				d.explicitEndpoint.Store(true)
			}
			return c, e
		}()
	} else {
		changed, err = localInfo.UpdateTransportEndpointsAndPublish(ctx, updates)
		if err == nil && d.explicitEndpoint != nil {
			d.explicitEndpoint.Store(true)
		}
	}
	if err != nil {
		return err
	}
	for style, addr := range updates {
		d.veilPortWarner.warnIfNon443(style, addr.Port())
	}
	if changed && !cfg.Router.DisableRouterInfoPublish && d.publicationWake != nil {
		select {
		case d.publicationWake <- struct{}{}:
		default:
		}
	}
	return nil
}

func isAdvertisableHostIP(ip netip.Addr) bool {
	return ip.IsValid() && !ip.Is4In6() && netaddr.IsDialableUnicast(ip)
}

func isPublicAdvertisedAddr(ip netip.Addr) bool {
	return netaddr.IsPublicUnicast(ip)
}

// TriggerVQUICPeerTest arms the authenticated 3-party VQUIC Peer Test on the
// active VQUIC transport manager, returning false if VQUIC is disabled,
// outbound-only, or not started.
func (d *Controller) TriggerVQUICPeerTest() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	running := d.started && !d.closed
	vquic := d.vquic
	d.mu.Unlock()
	if !running || vquic == nil {
		return false
	}
	return vquic.TriggerPeerTest()
}

// NotifyNetworkChange reacts to OS-level network topology changes. When
// resetConnections is true it resets stale transport sessions (preserving
// listening sockets) and marks relayed tunnels for immediate replacement; in
// all cases it clears stale route failure penalties, resets probe cooldowns,
// and wakes tunnel maintenance.
func (d *Controller) NotifyNetworkChange(ctx context.Context, resetConnections bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d == nil {
		return net.ErrClosed
	}
	d.mu.Lock()
	running := d.started && !d.closed
	transport := d.transport
	vquic := d.vquic
	punchCoord := d.punchCoord
	maintainer := d.maintainer
	health := d.tunnelHealth
	d.mu.Unlock()
	if !running {
		return net.ErrClosed
	}
	if resetConnections {
		if roamResetter, ok := transport.(dataplane.RouterSessionRoamingResetter); ok {
			roamResetter.ResetSessionsForNetworkChange()
		} else if resetter, ok := transport.(dataplane.RouterSessionResetter); ok {
			resetter.ResetSessions()
		}
		if maintainer != nil {
			maintainer.ForceReplaceRelayed()
		}
	} else if vquic != nil {
		vquic.ResetNATState()
	}
	if health != nil {
		health.ResetCooldowns()
	}
	if punchCoord != nil {
		punchCoord.ResetCooldowns()
	}
	for _, runtime := range d.clientRuntimeSnapshot() {
		if !runtime.active() {
			continue
		}
		if resetConnections {
			runtime.resetPreparedRoutes()
			runtime.forceReplaceRelayed()
		} else {
			runtime.clearFailurePenalties()
		}
		runtime.resetHealthCooldowns()
	}
	d.requestAllTunnelMaintenance()
	d.requestExploration()
	d.requestOriginCalibration()
	return nil
}

// RegistrySnapshot returns current non-sensitive process and router counters.
func (d *Controller) RegistrySnapshot() observability.Snapshot {
	if d == nil || d.registry == nil {
		return observability.Snapshot{}
	}
	d.refreshObservability()
	return d.registry.Snapshot()
}

// TunnelEntriesSnapshot returns every live router and destination creator
// tunnel using one clock sample.
func (d *Controller) TunnelEntriesSnapshot() []TunnelRuntimeSnapshot {
	if d == nil {
		return nil
	}
	now := uint64(d.clock.Now().UnixMilli())
	entries := d.pool.Snapshot(now)
	snapshot := make([]TunnelRuntimeSnapshot, 0, len(entries))
	for _, entry := range entries {
		snapshot = append(snapshot, TunnelRuntimeSnapshot{Entry: entry})
	}
	for _, runtime := range d.clientRuntimeSnapshot() {
		if !runtime.active() || runtime.pool == nil {
			continue
		}
		for _, entry := range runtime.pool.Snapshot(now) {
			snapshot = append(snapshot, TunnelRuntimeSnapshot{
				DestinationName: runtime.name,
				Entry:           entry,
			})
		}
	}
	return snapshot
}

// NetDBRoutersSnapshot returns borrowed immutable RouterInfo views.
func (d *Controller) NetDBRoutersSnapshot() []netdb.RouterRef {
	if d == nil || d.database == nil {
		return nil
	}
	_, routers := d.database.Routers().Snapshot()
	return routers
}

// NetDBGeneration returns the monotonic generation of the router table.
func (d *Controller) NetDBGeneration() uint64 {
	if d == nil || d.database == nil {
		return 0
	}
	return d.database.Routers().Generation()
}

// NetDBVisitRouters calls fn for each RouterRef in the router table without
// allocating a snapshot slice. Iteration stops early when fn returns false.
func (d *Controller) NetDBVisitRouters(fn func(netdb.RouterRef) bool) {
	if d == nil || d.database == nil || fn == nil {
		return
	}
	d.database.Routers().Visit(fn)
}

// PeerProfileSnapshots returns the recorded tunnel outcome profile for each
// requested peer. Peers without a recorded profile are absent from the result.
func (d *Controller) PeerProfileSnapshots(peers []foundation.Hash) map[foundation.Hash]PeerProfileSnapshot {
	profiles := make(map[foundation.Hash]PeerProfileSnapshot, len(peers))
	if d == nil || d.profiles == nil {
		return profiles
	}
	for _, peer := range peers {
		profile, ok := d.profiles.Snapshot(peer)
		if !ok {
			continue
		}
		profiles[peer] = PeerProfileSnapshot{
			Successes: profile.Successes, Failures: profile.Failures,
			MeanLatencyMillis: profile.MeanLatency, Samples: profile.Samples,
		}
	}
	return profiles
}

// ExportLocalRouterInfo returns an independent snapshot copy of this context's
// signed RouterInfo wire bytes for export to peers or discovery systems.
func (d *Controller) ExportLocalRouterInfo() ([]byte, error) {
	if d == nil {
		return nil, net.ErrClosed
	}
	d.mu.Lock()
	running := d.started && !d.closed
	localInfo := d.localInfo
	d.mu.Unlock()
	if !running || localInfo == nil {
		return nil, net.ErrClosed
	}
	raw := localInfo.Snapshot().Bytes()
	if len(raw) == 0 {
		return nil, ErrLocalRouterInfoUnpublished
	}
	return append([]byte(nil), raw...), nil
}

// StoredLeaseSet2 returns a locally owned or default-SubDB LeaseSet2 record
// from this context's NetDB if present (never floodfill-published or
// per-destination client SubDB entries).
func (d *Controller) StoredLeaseSet2(hash foundation.Hash) (foundation.NetworkDatabaseLeaseSet2, bool) {
	if d == nil {
		return foundation.NetworkDatabaseLeaseSet2{}, false
	}
	d.mu.Lock()
	running := d.started && !d.closed
	db := d.database
	d.mu.Unlock()
	if !running || db == nil {
		return foundation.NetworkDatabaseLeaseSet2{}, false
	}
	return db.LeaseSet2(hash)
}

// ExportPeerRouterInfo returns a copy of the signed RouterInfo wire bytes for the
// given peer from this context's NetDB, if known.
func (d *Controller) ExportPeerRouterInfo(peer foundation.Hash) ([]byte, bool) {
	if d == nil {
		return nil, false
	}
	d.mu.Lock()
	running := d.started && !d.closed
	db := d.database
	d.mu.Unlock()
	if !running || db == nil {
		return nil, false
	}
	ref, ok := db.Routers().Get(peer)
	if !ok {
		return nil, false
	}
	raw := ref.Info.Bytes()
	return append([]byte(nil), raw...), true
}

// UpdatePeerAdmission atomically replaces the peer admission callback enforced
// by ImportRouterInfo and every native transport manager on this controller.
func (d *Controller) UpdatePeerAdmission(fn dataplane.RouterPeerAdmissionFunc) error {
	if d == nil {
		return net.ErrClosed
	}
	d.admissionUpdateMu.Lock()
	defer d.admissionUpdateMu.Unlock()
	d.mu.Lock()
	running := d.started && !d.closed
	if !running {
		d.mu.Unlock()
		return net.ErrClosed
	}
	d.admitPeer = fn
	d.admissionGen.Add(1)
	transport := d.transport
	d.mu.Unlock()
	if updater, ok := transport.(dataplane.RouterPeerAdmissionUpdater); ok {
		updater.SetPeerAdmission(fn)
	}
	return nil
}

// DisconnectPeer immediately cancels direct hole-punch attempts, terminates
// active and pending transport sessions, and evicts cached routes whose gateway
// matches peer. Call UpdatePeerAdmission before DisconnectPeer when revoking a
// peer so concurrent handshakes fail the admission generation check.
func (d *Controller) DisconnectPeer(peer foundation.Hash) error {
	if d == nil {
		return net.ErrClosed
	}
	d.mu.Lock()
	running := d.started && !d.closed
	transport := d.transport
	punchCoord := d.punchCoord
	d.mu.Unlock()
	if !running {
		return net.ErrClosed
	}
	if punchCoord != nil {
		punchCoord.CancelPeer(peer)
	}
	if disconnector, ok := transport.(dataplane.RouterPeerDisconnector); ok {
		disconnector.DisconnectPeer(peer)
	}
	for _, rt := range d.clientRuntimeSnapshot() {
		if rt.active() && rt.sender != nil {
			rt.sender.EvictGateway(peer)
		}
	}
	return nil
}

func importPeerTransports(info foundation.NetworkDatabaseRouterInfo, cfg state.ConfigurationOperating) []dataplane.RouterPeerTransport {
	var hasVQUIC, hasVTLS, hasNTCP2, hasSSU2 bool
	addrs := info.Addresses()
	for {
		addr, ok, err := addrs.Next()
		if err != nil || !ok {
			break
		}
		switch string(addr.TransportStyle) {
		case "VQUIC":
			hasVQUIC = true
		case "VTLS":
			hasVTLS = true
		case "NTCP", "NTCP2":
			hasNTCP2 = true
		case "SSU", "SSU2":
			hasSSU2 = true
		}
	}
	transports := make([]dataplane.RouterPeerTransport, 0, 4)
	if cfg.VQUIC.Enabled && hasVQUIC {
		transports = append(transports, dataplane.RouterPeerTransportVQUIC)
	}
	if cfg.VTLS.Enabled && hasVTLS {
		transports = append(transports, dataplane.RouterPeerTransportVTLS)
	}
	if cfg.NTCP2.Enabled && hasNTCP2 {
		transports = append(transports, dataplane.RouterPeerTransportNTCP2)
	}
	if cfg.SSU2.Enabled && hasSSU2 {
		transports = append(transports, dataplane.RouterPeerTransportSSU2)
	}
	if len(transports) > 0 {
		return transports
	}
	switch {
	case cfg.VQUIC.Enabled:
		return []dataplane.RouterPeerTransport{dataplane.RouterPeerTransportVQUIC}
	case cfg.VTLS.Enabled:
		return []dataplane.RouterPeerTransport{dataplane.RouterPeerTransportVTLS}
	case cfg.SSU2.Enabled:
		return []dataplane.RouterPeerTransport{dataplane.RouterPeerTransportSSU2}
	default:
		return []dataplane.RouterPeerTransport{dataplane.RouterPeerTransportNTCP2}
	}
}

// ImportRouterInfo validates, verifies, and installs one signed RouterInfo wire
// record into this context's NetDB. The RouterInfo's netId must match this
// context's configured network ID. On success, the peer's router Hash is returned.
func (d *Controller) ImportRouterInfo(ctx context.Context, wire []byte) (foundation.Hash, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return foundation.Hash{}, err
	}
	if d == nil {
		return foundation.Hash{}, net.ErrClosed
	}
	d.mu.Lock()
	running := d.started && !d.closed
	db := d.database
	admitGen := d.admissionGen.Load()
	admitPeer := d.admitPeer
	d.mu.Unlock()
	if !running || db == nil {
		return foundation.Hash{}, net.ErrClosed
	}
	nowMillis := uint64(d.clock.Now().UnixMilli())
	info, err := validateBootstrapRouterInfo(wire, d.config, nowMillis)
	if err != nil {
		return foundation.Hash{}, fmt.Errorf("controlplane: invalid router info: %w", err)
	}
	peerHash := info.Hash()
	if admitPeer != nil {
		var lastErr error
		admitted := false
		for _, tr := range importPeerTransports(info, d.config) {
			req := dataplane.RouterPeerAdmission{
				Peer:       peerHash,
				RouterInfo: info,
				Transport:  tr,
			}
			err := dataplane.RouterRunPeerAdmission(ctx, admitPeer, d.reporter, ingress.BoundaryClientConnection, req)
			if err == nil {
				admitted = true
				break
			}
			lastErr = err
		}
		if !admitted {
			return foundation.Hash{}, lastErr
		}
	}
	if d.admissionGen.Load() != admitGen {
		return foundation.Hash{}, dataplane.RouterErrPeerDenied
	}
	if err := db.AdmitRouterInfo(info, false, nowMillis); err != nil {
		return foundation.Hash{}, fmt.Errorf("controlplane: netdb admission: %w", err)
	}
	d.requestAllTunnelMaintenance()
	d.requestExploration()
	if d.publicationWake != nil {
		select {
		case d.publicationWake <- struct{}{}:
		default:
		}
	}
	return peerHash, nil
}

// TriggerReseed starts one bounded reseed attempt when reseed is enabled.
func (d *Controller) TriggerReseed(ctx context.Context) (<-chan struct{}, error) {
	if d == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	available := d.started && !d.closed && d.config.Reseed.Enabled && d.router != nil
	router := d.router
	d.mu.Unlock()
	if !available {
		return nil, ErrReseedUnavailable
	}
	return router.MaintainReseed(ctx), nil
}

// TriggerTunnelProbe tests the current exploratory pair.
func (d *Controller) TriggerTunnelProbe(ctx context.Context) error {
	if d == nil {
		return net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	available := d.started && !d.closed && d.maintainer != nil && d.tunnelHealth != nil
	maintainer, health := d.maintainer, d.tunnelHealth
	d.mu.Unlock()
	if !available {
		return ErrTunnelProbeUnavailable
	}
	pair, ok := maintainer.Pair(uint64(d.clock.Now().UnixMilli()))
	if !ok || pair.PeerCount == 0 {
		return ErrTunnelProbeUnavailable
	}
	_, err := health.Probe(ctx, pair, foundation.Hash{})
	return err
}

// TriggerExplore starts one bounded exploratory DHT lookup for target.
func (d *Controller) TriggerExplore(ctx context.Context, target foundation.Hash) error {
	if d == nil {
		return net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	available := d.started && !d.closed && d.requests != nil
	requests := d.requests
	d.mu.Unlock()
	if !available {
		return ErrExplorationUnavailable
	}
	_, err := requests.Explore(ctx, target)
	return err
}

func routerStateString(state router.State) string {
	switch state {
	case router.StateNew:
		return "new"
	case router.StateStarting:
		return "starting"
	case router.StateRunning:
		return "running"
	case router.StateStopping:
		return "stopping"
	case router.StateStopped:
		return "stopped"
	case router.StateFailed:
		return "failed"
	}
	return "unknown"
}

// ListDestinations reports durable ECIES local destination names.
func (d *Controller) ListDestinations(context.Context) ([]DestinationSummary, error) {
	if d == nil {
		return nil, net.ErrClosed
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	private := make(map[string][]byte, len(d.bundle.DestinationPrivate))
	for name, encoded := range d.bundle.DestinationPrivate {
		private[name] = append([]byte(nil), encoded...)
	}
	d.mu.Unlock()
	defer func() {
		for _, encoded := range private {
			clear(encoded)
		}
	}()
	items := make([]DestinationSummary, 0, len(private))
	for name, encoded := range private {
		destination, err := foundation.ImportLocalDestination(encoded)
		clear(encoded)
		if err != nil {
			return nil, err
		}
		items = append(items, DestinationSummary{Name: name, Address: destination.B32(), Default: name == "default"})
		destination.ReleaseSensitive()
	}
	return items, nil
}

// UpdateDestinationAddressPolicies persists one local destination's remote
// ELS2 authorization policies and atomically applies them to its sender. An
// empty set removes all encrypted-only remote address policies for that local
// destination.
func (d *Controller) UpdateDestinationAddressPolicies(name string, policies []state.SecureStateRemoteELSAuthorization) error {
	if d == nil {
		return net.ErrClosed
	}
	d.destinationMu.Lock()
	defer d.destinationMu.Unlock()

	contexts, err := remoteELSContexts(policies)
	if err != nil {
		return err
	}
	defer releaseRemoteELSContexts(contexts)
	if err = router.ValidateRemoteELSContexts(contexts); err != nil {
		return err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return net.ErrClosed
	}
	d.stateMu.Lock()
	hasStore := d.store != nil
	d.stateMu.Unlock()
	if !hasStore {
		d.mu.Unlock()
		return net.ErrClosed
	}
	if d.bundle.DestinationPrivate[name] == nil && d.bundle.Destinations[name].Destination == nil {
		d.mu.Unlock()
		return dataplane.RouterErrDestinationNotFound
	}
	previous := d.bundle
	next := d.bundle
	next.DestinationAddressPolicies = cloneDestinationAddressPolicies(previous.DestinationAddressPolicies)
	releaseRemoteELSAuthorizations(next.DestinationAddressPolicies[name])
	if len(policies) == 0 {
		delete(next.DestinationAddressPolicies, name)
	} else {
		next.DestinationAddressPolicies[name] = cloneRemoteELSAuthorizations(policies)
	}
	d.mu.Unlock()

	committed := false
	defer func() {
		if !committed {
			releaseDestinationAddressPolicies(next.DestinationAddressPolicies)
		}
	}()

	var active *destinationRuntime
	for _, runtime := range d.clientRuntimeSnapshot() {
		if runtime.name == name && runtime.active() && runtime.sender != nil {
			active = runtime
			break
		}
	}
	var previousContexts map[foundation.Hash]router.RemoteELSContext
	if active != nil {
		previousContexts, err = remoteELSContexts(previous.DestinationAddressPolicies[name])
		if err != nil {
			return err
		}
		defer releaseRemoteELSContexts(previousContexts)
		if err = active.sender.UpdateRemoteELS(contexts); err != nil {
			return err
		}
	}

	d.mu.Lock()
	d.stateMu.Lock()
	if d.store == nil {
		d.stateMu.Unlock()
		d.mu.Unlock()
		if active != nil {
			_ = active.sender.UpdateRemoteELS(previousContexts)
		}
		return net.ErrClosed
	}
	err = d.store.Save(next)
	if err == nil {
		d.bundle = next
	}
	d.stateMu.Unlock()
	d.mu.Unlock()
	if err != nil {
		if active != nil {
			err = errors.Join(err, active.sender.UpdateRemoteELS(previousContexts))
		}
		return err
	}

	committed = true
	// The replacement map is a deep clone, so every superseded in-memory
	// credential can be wiped without touching the newly committed bundle.
	releaseDestinationAddressPolicies(previous.DestinationAddressPolicies)
	return nil
}

func remoteELSContexts(policies []state.SecureStateRemoteELSAuthorization) (map[foundation.Hash]router.RemoteELSContext, error) {
	contexts := make(map[foundation.Hash]router.RemoteELSContext, len(policies))
	for _, policy := range policies {
		identity, consumed, err := foundation.ParseIdentity(policy.Identity)
		if err != nil || consumed != len(policy.Identity) {
			releaseRemoteELSContexts(contexts)
			return nil, dataplane.RouterErrDataPlaneConfig
		}
		context := router.RemoteELSContext{Identity: identity, Secret: append([]byte(nil), policy.Secret...)}
		switch policy.Kind {
		case state.SecureStateRemoteELSAuthorizationNone:
		case state.SecureStateRemoteELSAuthorizationDH:
			context.Authorization = netdb.ELSClientAuthorization{UseDH: true, DHPrivate: policy.DHPrivate, DHPublic: policy.DHPublic}
		case state.SecureStateRemoteELSAuthorizationPSK:
			context.Authorization = netdb.ELSClientAuthorization{UsePSK: true, PSK: policy.PSK}
		default:
			releaseRemoteELSContext(&context)
			releaseRemoteELSContexts(contexts)
			return nil, dataplane.RouterErrDataPlaneConfig
		}
		hash := identity.Hash()
		if _, exists := contexts[hash]; exists {
			releaseRemoteELSContext(&context)
			releaseRemoteELSContexts(contexts)
			return nil, dataplane.RouterErrDataPlaneConfig
		}
		contexts[hash] = context
	}
	return contexts, nil
}

func releaseRemoteELSContext(context *router.RemoteELSContext) {
	if context == nil {
		return
	}
	clear(context.Secret)
	clear(context.Authorization.DHPrivate[:])
	clear(context.Authorization.DHPublic[:])
	clear(context.Authorization.PSK[:])
	*context = router.RemoteELSContext{}
}

func releaseRemoteELSContexts(contexts map[foundation.Hash]router.RemoteELSContext) {
	for hash, context := range contexts {
		releaseRemoteELSContext(&context)
		contexts[hash] = context
		delete(contexts, hash)
	}
}

func cloneDestinationAddressPolicies(source map[string][]state.SecureStateRemoteELSAuthorization) map[string][]state.SecureStateRemoteELSAuthorization {
	cloned := make(map[string][]state.SecureStateRemoteELSAuthorization, len(source))
	for name, policies := range source {
		cloned[name] = cloneRemoteELSAuthorizations(policies)
	}
	return cloned
}

func cloneRemoteELSAuthorizations(source []state.SecureStateRemoteELSAuthorization) []state.SecureStateRemoteELSAuthorization {
	cloned := make([]state.SecureStateRemoteELSAuthorization, len(source))
	for index, policy := range source {
		cloned[index] = policy
		cloned[index].Identity = append([]byte(nil), policy.Identity...)
		cloned[index].Secret = append([]byte(nil), policy.Secret...)
	}
	return cloned
}

func releaseRemoteELSAuthorizations(policies []state.SecureStateRemoteELSAuthorization) {
	for index := range policies {
		clear(policies[index].Identity)
		clear(policies[index].Secret)
		clear(policies[index].DHPrivate[:])
		clear(policies[index].DHPublic[:])
		clear(policies[index].PSK[:])
		policies[index] = state.SecureStateRemoteELSAuthorization{}
	}
	clear(policies)
}

func releaseDestinationAddressPolicies(policies map[string][]state.SecureStateRemoteELSAuthorization) {
	for name, entries := range policies {
		releaseRemoteELSAuthorizations(entries)
		delete(policies, name)
	}
}

// DestinationBandwidthSnapshot returns non-sensitive pacing counters for one
// active local destination.
func (d *Controller) DestinationBandwidthSnapshot(name string) (dataplane.RouterDestinationBandwidthSnapshot, bool) {
	if d == nil || name == "" {
		return dataplane.RouterDestinationBandwidthSnapshot{}, false
	}
	for _, runtime := range d.clientRuntimeSnapshot() {
		if runtime.name == name && runtime.active() && runtime.bandwidth != nil {
			return runtime.bandwidth.Snapshot(), true
		}
	}
	return dataplane.RouterDestinationBandwidthSnapshot{}, false
}

// +checklocksexclude:d.clientRuntimesMu
func (d *Controller) clientRuntimeCount() int {
	d.clientRuntimesMu.RLock()
	count := len(d.clientRuntimes)
	d.clientRuntimesMu.RUnlock()
	return count
}

// +checklocksexclude:d.clientRuntimesMu
func (d *Controller) clientRuntimeSnapshot() []*destinationRuntime {
	d.clientRuntimesMu.RLock()
	snapshot := append([]*destinationRuntime(nil), d.clientRuntimes...)
	d.clientRuntimesMu.RUnlock()
	return snapshot
}

// +checklocksexclude:d.clientRuntimesMu
func (d *Controller) removeClientRuntime(target *destinationRuntime) {
	if d == nil || target == nil {
		return
	}
	d.clientRuntimesMu.Lock()
	for index, runtime := range d.clientRuntimes {
		if runtime == target {
			copy(d.clientRuntimes[index:], d.clientRuntimes[index+1:])
			d.clientRuntimes[len(d.clientRuntimes)-1] = nil
			d.clientRuntimes = d.clientRuntimes[:len(d.clientRuntimes)-1]
			if target.hasPeerRouteWatcher {
				d.peerRouteWatchers.Add(-1)
			}
			break
		}
	}
	d.clientRuntimesMu.Unlock()
}

type requestTunnelSender interface {
	SendBlock(context.Context, uint32, dataplane.TunnelBlock) error
}

type requestPairSource interface {
	Pair(uint64) (tunnel.CircuitPair, bool)
}

type muxRequestSender struct {
	owner               foundation.Hash
	ownerGen            uint64
	sender              dataplane.TunnelSender
	tunnels             requestTunnelSender
	pairs               requestPairSource
	now                 func() uint64
	replyKeys           *dataplane.GarlicReplyKeyRegistry
	staticKeyLookup     tunnel.BuildStaticKeyLookup
	seedReplyRouterInfo tunnel.RouterInfoSeeder
	private             bool
}

func (s muxRequestSender) Send(ctx context.Context, peer netdb.RouterRef, message foundation.I2NPMessage) error {
	if s.private && message.Header.Type != foundation.I2NPDatabaseLookup {
		return dataplane.TunnelErrCircuitNotFound
	}
	if message.Header.Type != foundation.I2NPDatabaseLookup {
		return s.sender.Send(ctx, peer.Hash, message)
	}
	lookup, err := foundation.I2NPParseDatabaseLookup(message.Payload)
	if err != nil {
		return err
	}
	if s.private && !lookup.ReplyThroughTunnel() {
		return dataplane.TunnelErrCircuitNotFound
	}
	pair, err := resolveNetDBPair(s.private, s.tunnels, s.pairs, s.now)
	if err != nil {
		return err
	}
	if s.seedReplyRouterInfo != nil && allowDirectNetDBTargetSeed(s.private, pair) && lookup.ReplyThroughTunnel() {
		if err = s.seedReplyRouterInfo(ctx, peer.Hash, lookup.From); err != nil {
			return err
		}
	}
	var replyTag [8]byte
	registered := false
	replyKind, wantEncrypt := lookupReplyKeyKind(lookup, len(message.Payload), s.private, s.replyKeys)
	if pair != nil && pair.OutboundEndpoint != (foundation.Hash{}) {
		if s.staticKeyLookup != nil {
			if _, ok := s.staticKeyLookup(peer.Hash); !ok {
				return errNetDBTargetUnsupportedKey
			}
		} else if wantEncrypt || lookup.ReplyEncrypted() {
			return errNetDBTargetUnsupportedKey
		}
	}
	if wantEncrypt {
		var replyKey dataplane.GarlicReplyKey
		if _, err = cryptorand.Read(replyKey.Key[:]); err != nil {
			return err
		}
		defer clear(replyKey.Key[:])
		if _, err = cryptorand.Read(replyKey.Tag[:]); err != nil {
			return err
		}
		replyKey.ExpiresAt = saturatingAddUint64(message.Header.Expiration, daemonLookupReplyKeyGraceMillis)
		replyKey.OwnerGeneration = s.ownerGen
		replyKey.Kind = replyKind
		replyKey.Owner = s.owner
		replyKey.LookupKey = lookup.Key
		var nowMillis uint64
		if s.now != nil {
			nowMillis = s.now()
		}
		if err = s.replyKeys.RegisterGarlicReplyKeyAt(replyKey, nowMillis); err != nil {
			return err
		}
		replyTag, registered = replyKey.Tag, true
		payload := make([]byte, len(message.Payload)+32+1+8)
		defer clear(payload)
		copy(payload, message.Payload)
		payload[64] |= 1 << 4
		copy(payload[len(message.Payload):], replyKey.Key[:])
		payload[len(message.Payload)+32] = 1
		copy(payload[len(message.Payload)+33:], replyKey.Tag[:])
		message.Payload = payload
	}
	err = sendNetDBWithResolvedPair(ctx, peer, message, s.sender, !s.private, s.tunnels, pair, s.now, s.staticKeyLookup, s.seedReplyRouterInfo)
	if err != nil && registered {
		s.replyKeys.RemoveGarlicReplyKey(replyTag)
	}
	return err
}

func lookupReplyKeyKind(lookup foundation.I2NPDatabaseLookupMessage, payloadLen int, private bool, replyKeys *dataplane.GarlicReplyKeyRegistry) (dataplane.GarlicReplyKeyKind, bool) {
	if replyKeys == nil || !lookup.ReplyThroughTunnel() || lookup.ReplyEncrypted() {
		return dataplane.GarlicReplyKeyUnspecified, false
	}
	const eciesReplyFieldLen = 32 + 1 + 8
	if payloadLen+eciesReplyFieldLen > min(foundation.I2NPMaxDatabaseLookupPayload, foundation.I2NPI2PDMaxPayload) {
		return dataplane.GarlicReplyKeyUnspecified, false
	}
	switch lookup.LookupType() {
	case uint8(netdb.LeaseSetLookup):
		return dataplane.GarlicReplyKeyLeaseSetLookup, true
	case uint8(netdb.RouterInfoLookup):
		if private {
			return dataplane.GarlicReplyKeyRouterInfoLookup, true
		}
	}
	return dataplane.GarlicReplyKeyUnspecified, false
}

func requiresX25519StaticKey(pairs requestPairSource, now func() uint64) bool {
	if pairs == nil || now == nil {
		return false
	}
	var (
		pair  tunnel.CircuitPair
		ready bool
	)
	if peeker, ok := pairs.(requestPairPeeker); ok {
		pair, ready = peeker.PeekPair(now())
	} else {
		pair, ready = pairs.Pair(now())
	}
	return ready && pair.OutboundEndpoint != (foundation.Hash{})
}

func (s muxRequestSender) Eligible(peer netdb.RouterRef) bool {
	if s.seedReplyRouterInfo != nil && !canSeedNetDBTarget(peer, s.pairs, s.now) {
		return false
	}
	if s.staticKeyLookup != nil && requiresX25519StaticKey(s.pairs, s.now) {
		if _, ok := s.staticKeyLookup(peer.Hash); !ok {
			return false
		}
	}
	return transportPeerEligibility(s.sender)(peer.Hash)
}

type directStoreFloodSender struct{ sender dataplane.TunnelSender }

func (s directStoreFloodSender) Send(ctx context.Context, peer netdb.RouterRef, message foundation.I2NPMessage) error {
	return s.sender.Send(ctx, peer.Hash, message)
}
func (s directStoreFloodSender) Eligible(peer netdb.RouterRef) bool {
	eligible := transportPeerEligibility(s.sender)
	return eligible == nil || eligible(peer.Hash)
}

type muxLeaseSetSender struct {
	sender              dataplane.TunnelSender
	tunnels             requestTunnelSender
	pairs               requestPairSource
	now                 func() uint64
	staticKeyLookup     tunnel.BuildStaticKeyLookup
	seedReplyRouterInfo tunnel.RouterInfoSeeder
	private             bool
}

func (s muxLeaseSetSender) Send(ctx context.Context, peer netdb.RouterRef, message foundation.I2NPMessage) error {
	store, err := foundation.I2NPParseDatabaseStore(message.Payload)
	if err != nil {
		return err
	}
	if s.private && store.ReplyToken != 0 && store.ReplyTunnelID == 0 {
		return dataplane.TunnelErrCircuitNotFound
	}
	pair, err := resolveNetDBPair(s.private, s.tunnels, s.pairs, s.now)
	if err != nil {
		return err
	}
	if s.seedReplyRouterInfo != nil && allowDirectNetDBTargetSeed(s.private, pair) && store.ReplyToken != 0 && store.ReplyTunnelID != 0 {
		if err = s.seedReplyRouterInfo(ctx, peer.Hash, store.ReplyGateway); err != nil {
			return err
		}
	}
	return sendNetDBWithResolvedPair(ctx, peer, message, s.sender, !s.private, s.tunnels, pair, s.now, s.staticKeyLookup, s.seedReplyRouterInfo)
}
func (s muxLeaseSetSender) Eligible(peer netdb.RouterRef) bool {
	if s.seedReplyRouterInfo != nil && !canSeedNetDBTarget(peer, s.pairs, s.now) {
		return false
	}
	if s.staticKeyLookup != nil && requiresX25519StaticKey(s.pairs, s.now) {
		if _, ok := s.staticKeyLookup(peer.Hash); !ok {
			return false
		}
	}
	eligible := transportPeerEligibility(s.sender)
	return eligible == nil || eligible(peer.Hash)
}

type requestPairPeeker interface {
	PeekPair(uint64) (tunnel.CircuitPair, bool)
}

type replyPairSource interface {
	ReplyPair(uint64) (tunnel.CircuitPair, bool)
}

func canSeedNetDBTarget(peer netdb.RouterRef, pairs requestPairSource, now func() uint64) bool {
	if pairs == nil || now == nil {
		return true
	}
	current := now()
	var (
		pair  tunnel.CircuitPair
		ready bool
	)
	if peeker, ok := pairs.(requestPairPeeker); ok {
		pair, ready = peeker.PeekPair(current)
	} else {
		pair, ready = pairs.Pair(current)
	}
	if !ready || pair.OutboundEndpoint == (foundation.Hash{}) || pair.OutboundHopCount != 1 {
		return true
	}
	// A seed rejected as stale must not consume a lookup's transport budget.
	return netdb.RouterInfoFresh(peer.Info, current) == nil
}

func resolveNetDBPair(private bool, tunnels requestTunnelSender, pairs requestPairSource, now func() uint64) (*tunnel.CircuitPair, error) {
	if tunnels == nil || pairs == nil || now == nil {
		if private {
			return nil, dataplane.TunnelErrCircuitNotFound
		}
		return nil, nil
	}
	pair, ok := pairs.Pair(now())
	if !ok {
		if private {
			return nil, dataplane.TunnelErrCircuitNotFound
		}
		return nil, nil
	}
	return &pair, nil
}

func allowDirectNetDBTargetSeed(private bool, pair *tunnel.CircuitPair) bool {
	if private {
		// Never directly dial a remote floodfill from the hosting router when
		// the client is using a relayed outbound tunnel.
		return pair != nil && pair.OutboundEndpoint == (foundation.Hash{})
	}
	// On private networks, exploratory lookups may directly seed the target
	// floodfill only on direct/0-hop/1-hop paths, never on multi-hop (>= 2).
	return pair == nil || pair.OutboundEndpoint == (foundation.Hash{}) || pair.OutboundHopCount == 1
}

func sendNetDBWithResolvedPair(ctx context.Context, peer netdb.RouterRef, message foundation.I2NPMessage, sender dataplane.TunnelSender, allowDirectFallback bool, tunnels requestTunnelSender, pair *tunnel.CircuitPair, now func() uint64, staticKeyLookup tunnel.BuildStaticKeyLookup, seedReplyRouterInfo tunnel.RouterInfoSeeder) error {
	if pair == nil || tunnels == nil || now == nil {
		if !allowDirectFallback || sender == nil {
			return dataplane.TunnelErrCircuitNotFound
		}
		return sender.Send(ctx, peer.Hash, message)
	}
	if pair.OutboundEndpoint == (foundation.Hash{}) {
		if ensurer, ok := sender.(tunnel.SessionEnsurer); ok {
			if err := ensurer.EnsureSession(ctx, peer.Hash); err != nil {
				return err
			}
		}
	} else if seedReplyRouterInfo != nil && pair.OutboundHopCount == 1 {
		// Direct OBEP seeding is permitted only on private-network 1-hop
		// tunnels where the OBEP is already our directly connected first hop.
		// Never directly dial a multi-hop OBEP (HopCount >= 2).
		if err := seedReplyRouterInfo(ctx, pair.OutboundEndpoint, peer.Hash); err != nil {
			return err
		}
	}
	frameMessage, err := wrapNetDBFrameForPair(peer.Hash, message, pair, now, staticKeyLookup)
	if err != nil {
		return err
	}
	frame := make([]byte, frameMessage.EncodedLen())
	defer clear(frame)
	if _, err := frameMessage.MarshalTo(frame); err != nil {
		return err
	}
	return tunnels.SendBlock(ctx, pair.OutboundID, dataplane.TunnelBlock{
		Delivery: dataplane.TunnelDeliveryRouter, Gateway: peer.Hash, Last: true, Data: frame,
	})
}

func wrapNetDBFrameForPair(peer foundation.Hash, message foundation.I2NPMessage, pair *tunnel.CircuitPair, now func() uint64, staticKeyLookup tunnel.BuildStaticKeyLookup) (foundation.I2NPMessage, error) {
	relayed := pair != nil && pair.OutboundEndpoint != (foundation.Hash{})
	var (
		staticKey [32]byte
		found     bool
	)
	if staticKeyLookup != nil {
		staticKey, found = staticKeyLookup(peer)
	}
	if !found {
		if relayed && (staticKeyLookup != nil || hasEncryptedLookupReply(message)) {
			return foundation.I2NPMessage{}, errNetDBTargetUnsupportedKey
		}
		return message, nil
	}
	encrypted := make([]byte, 32+7+3+10+message.EncodedLen()+16)
	sealed, err := dataplane.GarlicECIESSealRouterMessage(encrypted, staticKey[:], message, now(), cryptorand.Reader)
	if err != nil {
		clear(encrypted)
		return foundation.I2NPMessage{}, err
	}
	garlicPayload := make([]byte, 4+len(sealed))
	binary.BigEndian.PutUint32(garlicPayload[:4], uint32(len(sealed)))
	copy(garlicPayload[4:], sealed)
	clear(encrypted)
	return foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: randomNonZeroID(), Expiration: message.Header.Expiration},
		Payload: garlicPayload,
	}, nil
}

func hasEncryptedLookupReply(message foundation.I2NPMessage) bool {
	if message.Header.Type != foundation.I2NPDatabaseLookup {
		return false
	}
	lookup, err := foundation.I2NPParseDatabaseLookup(message.Payload)
	return err == nil && lookup.ReplyEncrypted()
}

func saturatingAddUint64(value, delta uint64) uint64 {
	if ^uint64(0)-value < delta {
		return ^uint64(0)
	}
	return value + delta
}

func transportPeerEligibility(sender dataplane.TunnelSender) func(foundation.Hash) bool {
	if selector, ok := sender.(interface{ CanBuildTunnel(foundation.Hash) bool }); ok {
		return selector.CanBuildTunnel
	}
	if selector, ok := sender.(interface{ CanSend(foundation.Hash) bool }); ok {
		return selector.CanSend
	}
	return transportAcceptsAnyPeer
}

func transportPeerConnection(sender dataplane.TunnelSender) func(foundation.Hash) bool {
	if sessions, ok := sender.(interface{ SessionViable(foundation.Hash) bool }); ok {
		return sessions.SessionViable
	}
	if sessions, ok := sender.(interface{ HasSession(foundation.Hash) bool }); ok {
		return sessions.HasSession
	}
	return nil
}

func transportAcceptsAnyPeer(foundation.Hash) bool { return true }

type daemonReplyRoute struct {
	local      foundation.Hash
	maintainer requestPairSource
	now        func() uint64
}

func (r daemonReplyRoute) DatabaseLookupReplyRoute() (foundation.Hash, uint32, bool) {
	if r.maintainer != nil {
		var (
			pair tunnel.CircuitPair
			ok   bool
		)
		if source, hasReply := r.maintainer.(replyPairSource); hasReply {
			pair, ok = source.ReplyPair(r.now())
		} else {
			pair, ok = r.maintainer.Pair(r.now())
		}
		if ok {
			return pair.ReplyRouter, pair.InboundID, true
		}
	}
	return r.local, 0, false
}

// NetDBReplyPath supplies the shared confirmed-publication reply path.
func (r daemonReplyRoute) NetDBReplyPath() (foundation.Hash, uint32, bool) {
	gateway, tunnelID, tunnel := r.DatabaseLookupReplyRoute()
	if gateway == (foundation.Hash{}) {
		return foundation.Hash{}, 0, false
	}
	if !tunnel {
		return gateway, 0, true
	}
	return gateway, tunnelID, true
}

type inboundLeaseSource struct {
	pool   *tunnel.Pool
	direct *directCircuitPair
}

func (s inboundLeaseSource) HasFreshInboundLease(now uint64) bool {
	return s.pool != nil && s.pool.Count(tunnel.Inbound, now) > 0
}

func (s inboundLeaseSource) CurrentInboundLeases(now uint64) []foundation.NetworkDatabaseLease {
	if s.pool == nil {
		return nil
	}
	publishedSec := now / 1000
	entries := s.pool.PublishableInbound(now)
	relayed := make([]foundation.NetworkDatabaseLease, 0, len(entries))
	for _, entry := range entries {
		if entry.Direction == tunnel.Inbound && entry.Gateway != (foundation.Hash{}) && entry.GatewayTunnelID != 0 && entry.Expires > now && entry.Expires/1000 > publishedSec {
			relayed = append(relayed, foundation.NetworkDatabaseLease{Gateway: entry.Gateway, TunnelID: entry.GatewayTunnelID, EndDate: entry.Expires})
			if len(relayed) == 16 {
				break
			}
		}
	}
	if len(relayed) == 0 {
		return nil
	}
	if s.direct == nil {
		return relayed
	}
	directLease, ok := s.direct.InboundLease(now)
	if !ok || directLease.EndDate <= now || directLease.EndDate/1000 <= publishedSec {
		return relayed
	}
	if len(relayed) == 16 {
		relayed = relayed[:15]
	}
	leases := make([]foundation.NetworkDatabaseLease, 0, 1+len(relayed))
	leases = append(leases, directLease)
	leases = append(leases, relayed...)
	return leases
}

// requirePublicPeerAddresses reports whether transports must refuse to dial
// RouterInfo addresses outside global unicast space. Explicit PeerAddressPolicy
// overrides take precedence over the network profile default.
func requirePublicPeerAddresses(network state.ConfigurationNetwork) bool {
	return network.RequirePublicPeerAddresses()
}

// useDedicatedThroughputProfile reports whether the network uses expanded
// dedicated replay tables and streaming congestion parameters. This follows the
// network profile independently of PeerAddressPolicy so enabling SSRF dial
// filtering on a dedicated internet overlay never degrades throughput.
func useDedicatedThroughputProfile(network state.ConfigurationNetwork) bool {
	return !network.IsPublicDefault()
}

const daemonNetDBDedicatedHedgeTimeoutMillis uint64 = 1_200

// netdbHedgeTimeoutMillis enables bounded NetDB lookup hedging (alpha <= 2
// after 1.2s of silence) strictly on dedicated <=1-hop overlay profiles. Public
// I2P (netId=2) and multi-hop dedicated profiles remain strictly at alpha=1.
func netdbHedgeTimeoutMillis(network state.ConfigurationNetwork, policy destination.TunnelPoolConfig) uint64 {
	if network.IsPublicDefault() || network.ID == 2 {
		return 0
	}
	inboundShort := policy.Inbound.ZeroHop || policy.Inbound.Hops <= 1
	outboundShort := policy.Outbound.ZeroHop || policy.Outbound.Hops <= 1
	if inboundShort && outboundShort {
		return daemonNetDBDedicatedHedgeTimeoutMillis
	}
	return 0
}

// daemonReplySender is the single production reply route for NetDB control
// messages. It sends direct replies synchronously and encapsulates tunneled
// replies through a live outbound circuit; it never downgrades a tunnel route.
// A direct reply goes out only over an already-established session: the
// gateway hash comes from the requester, so dialing it would let any peer
// force connections to routers of its choosing.
type daemonReplySender struct {
	local   foundation.Hash
	sender  dataplane.TunnelSender
	tunnels *dataplane.TunnelRuntime
	pool    *tunnel.Pool
	now     func() uint64
}

func (s daemonReplySender) SendNetDBReply(ctx context.Context, gateway foundation.Hash, tunnelID uint32, message foundation.I2NPMessage) error {
	if s.sender == nil || gateway == (foundation.Hash{}) || s.now == nil {
		return dataplane.RouterErrDataPlaneConfig
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if tunnelID == 0 {
		sessions, ok := s.sender.(interface{ HasSession(foundation.Hash) bool })
		if !ok || !sessions.HasSession(gateway) {
			return fmt.Errorf("%w: direct NetDB reply to %s", dataplane.RouterErrSessionUnavailable, foundation.EncodeI2PBase64(gateway[:]))
		}
		return s.sender.Send(ctx, gateway, message)
	}
	if s.tunnels == nil {
		return dataplane.RouterErrDataPlaneConfig
	}
	if s.local != (foundation.Hash{}) && gateway == s.local {
		// This router is already the requested inbound tunnel gateway; inject
		// directly into the local IBGW rather than requiring an external
		// exploratory outbound tunnel to loop back to self.
		return s.tunnels.HandleGatewayContext(ctx, tunnelID, message)
	}
	if s.pool == nil {
		return dataplane.RouterErrDataPlaneConfig
	}
	outbound, ok := s.pool.Select(tunnel.Outbound, s.now())
	if !ok {
		return dataplane.TunnelErrCircuitNotFound
	}
	if outbound.HopCount == 0 && gateway != s.local {
		// Zero-hop outbound delivers directly to the requester-supplied gateway.
		// Enforce the same established-session boundary as direct replies so
		// untrusted peers cannot force outbound dials to arbitrary routers.
		sessions, ok := s.sender.(interface{ HasSession(foundation.Hash) bool })
		if !ok || !sessions.HasSession(gateway) {
			return fmt.Errorf("%w: zero-hop NetDB reply to %s", dataplane.RouterErrSessionUnavailable, foundation.EncodeI2PBase64(gateway[:]))
		}
	}
	frame := make([]byte, message.EncodedLen())
	if _, err := message.MarshalTo(frame); err != nil {
		return err
	}
	return s.tunnels.SendBlock(ctx, outbound.ID, dataplane.TunnelBlock{Delivery: dataplane.TunnelDeliveryTunnel, Gateway: gateway, TunnelID: tunnelID, Data: frame})
}

func (s daemonReplySender) SendStatus(ctx context.Context, gateway foundation.Hash, tunnelID uint32, status foundation.I2NPDeliveryStatusMessage) error {
	payload := make([]byte, 12)
	binary.BigEndian.PutUint32(payload[:4], status.MessageID)
	binary.BigEndian.PutUint64(payload[4:], status.Timestamp)
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: randomNonZeroID(), Expiration: s.now() + 60_000}, Payload: payload}
	return s.SendNetDBReply(ctx, gateway, tunnelID, message)
}

func nowFromClock(clock dataplane.RouterClock) func() uint64 {
	return func() uint64 { return uint64(clock.Now().UnixMilli()) }
}

func buildReplyRouterInfoSeeder(database *netdb.Database, local localRouterInfoSnapshotter, sender dataplane.TunnelSender, now func() uint64) (tunnel.RouterInfoSeeder, func()) {
	seeds := replyRouterInfoSeeds{local: local}
	return func(ctx context.Context, endpoint, replyRouter foundation.Hash) error {
		return seeds.seed(ctx, database, sender, now, endpoint, replyRouter)
	}, seeds.close
}

func randomNonZeroID() uint32 {
	var raw [4]byte
	for {
		if _, err := cryptorand.Read(raw[:]); err != nil {
			return 1
		}
		if id := binary.BigEndian.Uint32(raw[:]); id != 0 {
			return id
		}
	}
}

func randomMessageID() (uint32, error) {
	return dataplane.RouterRandomMessageID()
}

func destinationPrivate(destination *foundation.LocalDestination) ([]byte, error) {
	if destination == nil {
		return nil, foundation.ErrInvalidIdentity
	}
	private := make([]byte, destination.PrivateEncodedLen())
	n, err := destination.MarshalPrivateTo(private)
	if err != nil {
		clear(private)
		return nil, err
	}
	return private[:n], nil
}

func ensureVeilBundleKeys(bundle *state.SecureStateBundle, cfg state.ConfigurationOperating) (bool, error) {
	if !cfg.VTLS.Enabled && !cfg.VQUIC.Enabled {
		return false, nil
	}
	var newVTLS, newVQUIC []byte
	vtlsSID := bundle.VTLSShortID
	vquicSID := bundle.VQUICShortID
	needVTLS := len(bundle.VTLSStaticPrivate) != 32
	needVQUIC := len(bundle.VQUICStaticPrivate) != 32
	if !needVTLS && !needVQUIC {
		return false, nil
	}
	ok := false
	defer func() {
		if !ok {
			clear(newVTLS)
			clear(newVQUIC)
		}
	}()
	if needVTLS {
		key, err := ecdh.X25519().GenerateKey(cryptorand.Reader)
		if err != nil {
			return false, err
		}
		newVTLS = key.Bytes()
		if vtlsSID == ([dataplane.VeilShortIDSize]byte{}) {
			if _, err := io.ReadFull(cryptorand.Reader, vtlsSID[:]); err != nil {
				return false, err
			}
		}
	}
	if needVQUIC {
		key, err := ecdh.X25519().GenerateKey(cryptorand.Reader)
		if err != nil {
			return false, err
		}
		newVQUIC = key.Bytes()
		if vquicSID == ([dataplane.VeilShortIDSize]byte{}) {
			if _, err := io.ReadFull(cryptorand.Reader, vquicSID[:]); err != nil {
				return false, err
			}
		}
	}
	if needVTLS {
		clear(bundle.VTLSStaticPrivate)
		bundle.VTLSStaticPrivate = newVTLS
		bundle.VTLSShortID = vtlsSID
	}
	if needVQUIC {
		clear(bundle.VQUICStaticPrivate)
		bundle.VQUICStaticPrivate = newVQUIC
		bundle.VQUICShortID = vquicSID
	}
	ok = true
	return true, nil
}

func resolveVeilCredentials(bundlePriv []byte, bundleSID [dataplane.VeilShortIDSize]byte, configuredSID string) ([]byte, [dataplane.VeilShortIDSize]byte, error) {
	if len(bundlePriv) != 32 {
		return nil, [dataplane.VeilShortIDSize]byte{}, state.ConfigurationErrInvalidOperating
	}
	sid := bundleSID
	if configuredSID != "" {
		parsed, err := dataplane.VeilParseShortID(configuredSID)
		if err != nil {
			return nil, [dataplane.VeilShortIDSize]byte{}, err
		}
		sid = parsed
	}
	return bundlePriv, sid, nil
}

func newStaticAddressPublisher(cfg state.ConfigurationOperating, bundle state.SecureStateBundle) (staticAddressPublisher, error) {
	return newStaticAddressPublisherWithPolicies(cfg, bundle, dataplane.VeilSNIServerPolicy{}, dataplane.VeilSNIServerPolicy{})
}

func newStaticAddressPublisherWithPolicies(cfg state.ConfigurationOperating, bundle state.SecureStateBundle, vtlsPolicy, vquicPolicy dataplane.VeilSNIServerPolicy) (staticAddressPublisher, error) {
	vtlsBundleSID := bundle.VTLSShortID
	vquicBundleSID := bundle.VQUICShortID
	if cfg.Network.PartitionKey != ([32]byte{}) {
		var discardAuth [32]byte
		discardAuth, vtlsBundleSID = dataplane.VeilDerivePartitionCredentials(uint8(cfg.Network.ID), cfg.Network.PartitionKey)
		vquicBundleSID = vtlsBundleSID
		clear(discardAuth[:])
	}
	return newStaticAddressPublisherWithPoliciesAndSIDs(cfg, bundle, vtlsBundleSID, vquicBundleSID, vtlsPolicy, vquicPolicy)
}

func newStaticAddressPublisherWithPoliciesAndSIDs(cfg state.ConfigurationOperating, bundle state.SecureStateBundle, vtlsBundleSID, vquicBundleSID [dataplane.VeilShortIDSize]byte, vtlsPolicy, vquicPolicy dataplane.VeilSNIServerPolicy) (staticAddressPublisher, error) {
	addresses := make([]router.PublishedAddress, 0, 4)
	if cfg.NTCP2.Enabled {
		private, err := ecdh.X25519().NewPrivateKey(bundle.NTCP2StaticPrivate)
		if err != nil {
			return nil, err
		}
		options := []router.MappingOption{{Key: "i", Value: foundation.EncodeI2PBase64(bundle.NTCP2StaticIV)}, {Key: "s", Value: foundation.EncodeI2PBase64(private.PublicKey().Bytes())}, {Key: "v", Value: "2"}}
		if !cfg.NTCP2.OutboundOnly && cfg.NTCP2.Advertised.Host != "" && cfg.NTCP2.Advertised.Port != 0 {
			options = append(options,
				router.MappingOption{Key: "host", Value: cfg.NTCP2.Advertised.Host},
				router.MappingOption{Key: "port", Value: fmt.Sprint(cfg.NTCP2.Advertised.Port)},
			)
		} else {
			options = append(options, router.MappingOption{Key: "caps", Value: unpublishedAddressCaps(cfg.NTCP2, cfg.Network)})
		}
		addresses = append(addresses, router.PublishedAddress{Transport: "NTCP2", Options: options})
	}
	if cfg.SSU2.Enabled {
		private, err := ecdh.X25519().NewPrivateKey(bundle.SSU2StaticPrivate)
		if err != nil {
			return nil, err
		}
		options := []router.MappingOption{{Key: "i", Value: foundation.EncodeI2PBase64(bundle.SSU2IntroKey)}, {Key: "s", Value: foundation.EncodeI2PBase64(private.PublicKey().Bytes())}, {Key: "v", Value: "2"}}
		if !cfg.SSU2.OutboundOnly && cfg.SSU2.Advertised.Host != "" && cfg.SSU2.Advertised.Port != 0 {
			options = append(options, router.MappingOption{Key: "host", Value: cfg.SSU2.Advertised.Host}, router.MappingOption{Key: "port", Value: fmt.Sprint(cfg.SSU2.Advertised.Port)})
		} else {
			options = append(options, router.MappingOption{Key: "caps", Value: unpublishedAddressCaps(cfg.SSU2, cfg.Network)})
		}
		addresses = append(addresses, router.PublishedAddress{Transport: "SSU2", Options: options})
	}
	// Publish VTLS and VQUIC RouterAddresses only when the network's Veil policy permits them.
	if cfg.Network.VeilAllowed() {
		if cfg.VTLS.Enabled {
			addr, err := buildVeilPublishedAddress("VTLS", 4, cfg.VTLS, cfg.Network, bundle.VTLSStaticPrivate, vtlsBundleSID, vtlsPolicy)
			if err != nil {
				return nil, err
			}
			addresses = append(addresses, addr)
		}
		if cfg.VQUIC.Enabled {
			addr, err := buildVeilPublishedAddress("VQUIC", 3, cfg.VQUIC, cfg.Network, bundle.VQUICStaticPrivate, vquicBundleSID, vquicPolicy)
			if err != nil {
				return nil, err
			}
			addresses = append(addresses, addr)
		}
	}
	return staticAddressPublisher(addresses), nil
}

func buildVeilPublishedAddress(style string, cost uint8, transport state.ConfigurationTransport, network state.ConfigurationNetwork, bundlePriv []byte, bundleSID [dataplane.VeilShortIDSize]byte, policy dataplane.VeilSNIServerPolicy) (router.PublishedAddress, error) {
	privBytes, sid, err := resolveVeilCredentials(bundlePriv, bundleSID, transport.ShortID)
	if err != nil {
		return router.PublishedAddress{}, err
	}
	private, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return router.PublishedAddress{}, err
	}
	options := []router.MappingOption{
		{Key: "pk", Value: foundation.EncodeI2PBase64(private.PublicKey().Bytes())},
		{Key: "pq", Value: "1"},
		{Key: "v", Value: fmt.Sprint(dataplane.VeilProtocolVersion)},
	}
	if sid != ([dataplane.VeilShortIDSize]byte{}) {
		options = append(options, router.MappingOption{Key: "sid", Value: dataplane.VeilFormatShortID(sid)})
	}
	if policy.DBVersion != 0 {
		options = append(options, router.MappingOption{Key: "dv", Value: fmt.Sprint(policy.DBVersion)})
	}
	if policy.Classes != 0 {
		options = append(options, router.MappingOption{Key: "sc", Value: policy.Classes.FormatHex()})
	}
	if !policy.Slots.IsZero() {
		options = append(options, router.MappingOption{Key: "sb", Value: policy.Slots.FormatHex()})
	}
	customSNIs := policy.CustomSNIs
	if len(customSNIs) == 0 && !policy.IsRestricted() {
		customSNIs = transport.SNIs
	}
	if len(customSNIs) == 0 && !policy.Slots.IsZero() {
		kind := dataplane.VeilTransportVTLS
		if style == "VQUIC" {
			kind = dataplane.VeilTransportVQUIC
		}
		customSNIs = legacyCompatSNIsForPinnedSlots(policy, kind)
	}
	if len(customSNIs) > 0 {
		options = append(options, router.MappingOption{Key: "sni", Value: strings.Join(customSNIs, ",")})
	}
	if !transport.OutboundOnly && transport.Advertised.Host != "" && transport.Advertised.Port != 0 {
		options = append(options,
			router.MappingOption{Key: "host", Value: transport.Advertised.Host},
			router.MappingOption{Key: "port", Value: fmt.Sprint(transport.Advertised.Port)},
		)
	} else {
		options = append(options, router.MappingOption{Key: "caps", Value: unpublishedAddressCaps(transport, network)})
	}
	return router.PublishedAddress{Transport: style, Cost: cost, Options: options}, nil
}

const maxLegacyCompatSNIs = 4

// legacyCompatSNIsForPinnedSlots returns hostnames for pinned catalog slots
// introduced after SNIDBVersion 1 that are permitted by policy for kind, so
// older clients (whose embedded catalog only knows v1/v2 slots 0..48) can still
// dial relays pinned to newer cohorts via RouterAddress sni fallback without
// emitting transport-mismatched, class-excluded, or deprecated hostnames.
func legacyCompatSNIsForPinnedSlots(policy dataplane.VeilSNIServerPolicy, kind dataplane.VeilTransportKind) []string {
	var out []string
	for slot := range uint16(dataplane.VeilMaxSNISlots) {
		if !policy.Slots.Has(slot) {
			continue
		}
		profile, ok := dataplane.VeilLookupSNISlot(slot)
		if !ok || profile.AddedInVersion <= 1 || !policy.AllowsHost(profile.Host, kind) {
			continue
		}
		out = append(out, profile.Host)
		if len(out) >= maxLegacyCompatSNIs {
			break
		}
	}
	return out
}

func transportShareGroup(t state.ConfigurationTransport, defaultGroup string) string {
	if strings.TrimSpace(t.ShareGroup) != "" {
		return strings.TrimSpace(t.ShareGroup)
	}
	if t.SharePort {
		return defaultGroup
	}
	return ""
}

func transportsShareExplicitBind(a, b state.ConfigurationTransport) bool {
	if !a.Enabled || a.OutboundOnly || !b.Enabled || b.OutboundOnly {
		return false
	}
	return a.Bind.Port != 0 && a.Bind == b.Bind
}

func needsSingleContextSharedPortMux(cfg state.ConfigurationOperating) bool {
	if cfg.NTCP2.SharePort || cfg.VTLS.SharePort || cfg.SSU2.SharePort || cfg.VQUIC.SharePort {
		return true
	}
	if cfg.NTCP2.ShareGroup != "" || cfg.VTLS.ShareGroup != "" || cfg.SSU2.ShareGroup != "" || cfg.VQUIC.ShareGroup != "" {
		return true
	}
	if transportsShareExplicitBind(cfg.NTCP2, cfg.VTLS) {
		return true
	}
	return transportsShareExplicitBind(cfg.SSU2, cfg.VQUIC)
}

func applyVeilFallbackOverride(policy dataplane.VeilSNIServerPolicy, fallbackAddr string) dataplane.VeilSNIServerPolicy {
	if trimmed := strings.TrimSpace(fallbackAddr); trimmed != "" {
		policy.FallbackAddr = trimmed
	}
	return policy
}

func isVeilAutoPinTransport(t state.ConfigurationTransport, slots dataplane.VeilSNISlotBitset) bool {
	return !t.DisableAutoPin && t.SNIClasses == 0 && slots.IsZero() && len(t.SNIs) == 0
}

func isVeilClassOnlyTransport(t state.ConfigurationTransport, slots dataplane.VeilSNISlotBitset) bool {
	return t.SNIClasses != 0 && slots.IsZero() && len(t.SNIs) == 0
}

func deriveVeilNodeSeed(routerHash foundation.Hash, explicit [32]byte) [32]byte {
	if explicit != ([32]byte{}) {
		return explicit
	}
	const domain = "ivnp-veil-node-seed-v2"
	var input [len(domain) + len(routerHash)]byte
	copy(input[:], domain)
	copy(input[len(domain):], routerHash[:])
	return sha256.Sum256(input[:])
}

type veilAutoPinPolicyFunc func(seed [32]byte, kind dataplane.VeilTransportKind, denied dataplane.VeilSNIProviderMask) dataplane.VeilSNIServerPolicy

func pinSingleVeilTransport(
	t state.ConfigurationTransport,
	slots dataplane.VeilSNISlotBitset,
	kind dataplane.VeilTransportKind,
	nodeSeed [32]byte,
	autoPin veilAutoPinPolicyFunc,
) dataplane.VeilSNIServerPolicy {
	if autoPin == nil {
		autoPin = dataplane.VeilAutoPinServerPolicy
	}
	denied := dataplane.VeilSNIProviderMask(t.DeniedProviders)
	if isVeilAutoPinTransport(t, slots) {
		return applyVeilFallbackOverride(autoPin(nodeSeed, kind, denied), t.FallbackAddr)
	}
	if !isVeilClassOnlyTransport(t, slots) {
		return dataplane.VeilSNIServerPolicy{}
	}
	p := dataplane.VeilPinClassPolicy(dataplane.VeilSNIClassMask(t.SNIClasses), kind, nodeSeed, denied)
	if p.Slots.IsZero() {
		return dataplane.VeilSNIServerPolicy{}
	}
	return applyVeilFallbackOverride(p, t.FallbackAddr)
}

func resolveAsymmetricVeilSNIPolicies(
	autoT, explicitT state.ConfigurationTransport,
	explicitSlots dataplane.VeilSNISlotBitset,
	autoKind, explicitKind dataplane.VeilTransportKind,
	nodeSeed [32]byte,
	autoPin veilAutoPinPolicyFunc,
	logger *slog.Logger,
) (autoPolicy, explicitPolicy dataplane.VeilSNIServerPolicy) {
	if autoPin == nil {
		autoPin = dataplane.VeilAutoPinServerPolicy
	}
	autoDenied := dataplane.VeilSNIProviderMask(autoT.DeniedProviders)
	combinedDenied := autoDenied | dataplane.VeilSNIProviderMask(explicitT.DeniedProviders)
	if explicitT.SNIClasses != 0 {
		explicitClasses := dataplane.VeilSNIClassMask(explicitT.SNIClasses)
		shared := dataplane.VeilPinClassPolicy(explicitClasses, dataplane.VeilTransportVQUIC, nodeSeed, combinedDenied)
		if !shared.Slots.IsZero() {
			autoPolicy = applyVeilFallbackOverride(shared, autoT.FallbackAddr)
			if isVeilClassOnlyTransport(explicitT, explicitSlots) {
				explicitPolicy = applyVeilFallbackOverride(shared, explicitT.FallbackAddr)
				return autoPolicy, explicitPolicy
			}
			if logger != nil {
				logger.Warn("asymmetric Veil auto-pin and explicit SNI slot/host constraints may expose differing TCP/UDP camouflage")
			}
			return autoPolicy, explicitPolicy
		}
		explicitPolicy = pinSingleVeilTransport(explicitT, explicitSlots, explicitKind, nodeSeed, autoPin)
	}
	if logger != nil {
		logger.Warn("asymmetric Veil auto-pin and explicit SNI configuration may expose mismatched TCP/UDP camouflage vendors")
	}
	autoPolicy = applyVeilFallbackOverride(autoPin(nodeSeed, autoKind, autoDenied), autoT.FallbackAddr)
	return autoPolicy, explicitPolicy
}

func resolveDualVeilSNIPolicies(
	cfg state.ConfigurationOperating,
	nodeSeed [32]byte,
	vtlsSlots dataplane.VeilSNISlotBitset,
	vquicSlots dataplane.VeilSNISlotBitset,
	autoPin veilAutoPinPolicyFunc,
	logger *slog.Logger,
) (vtlsPolicy, vquicPolicy dataplane.VeilSNIServerPolicy) {
	if autoPin == nil {
		autoPin = dataplane.VeilAutoPinServerPolicy
	}
	vtlsAuto := isVeilAutoPinTransport(cfg.VTLS, vtlsSlots)
	vquicAuto := isVeilAutoPinTransport(cfg.VQUIC, vquicSlots)
	combinedDenied := dataplane.VeilSNIProviderMask(cfg.VTLS.DeniedProviders | cfg.VQUIC.DeniedProviders)

	if vtlsAuto && vquicAuto {
		shared := autoPin(nodeSeed, dataplane.VeilTransportVQUIC, combinedDenied)
		return applyVeilFallbackOverride(shared, cfg.VTLS.FallbackAddr),
			applyVeilFallbackOverride(shared, cfg.VQUIC.FallbackAddr)
	}
	sameClassOnly := isVeilClassOnlyTransport(cfg.VTLS, vtlsSlots) &&
		isVeilClassOnlyTransport(cfg.VQUIC, vquicSlots) &&
		cfg.VTLS.SNIClasses == cfg.VQUIC.SNIClasses
	if sameClassOnly {
		classes := dataplane.VeilSNIClassMask(cfg.VTLS.SNIClasses)
		shared := dataplane.VeilPinClassPolicy(classes, dataplane.VeilTransportVQUIC, nodeSeed, combinedDenied)
		if !shared.Slots.IsZero() {
			return applyVeilFallbackOverride(shared, cfg.VTLS.FallbackAddr),
				applyVeilFallbackOverride(shared, cfg.VQUIC.FallbackAddr)
		}
		if logger != nil {
			logger.Warn("configured VTLS/VQUIC SNI classes have no shared QUIC+TCP cohort; pinning transports independently", "classes", classes.FormatHex())
		}
		return pinSingleVeilTransport(cfg.VTLS, vtlsSlots, dataplane.VeilTransportVTLS, nodeSeed, autoPin),
			pinSingleVeilTransport(cfg.VQUIC, vquicSlots, dataplane.VeilTransportVQUIC, nodeSeed, autoPin)
	}
	if vtlsAuto {
		return resolveAsymmetricVeilSNIPolicies(cfg.VTLS, cfg.VQUIC, vquicSlots, dataplane.VeilTransportVTLS, dataplane.VeilTransportVQUIC, nodeSeed, autoPin, logger)
	}
	if vquicAuto {
		vquicPol, vtlsPol := resolveAsymmetricVeilSNIPolicies(cfg.VQUIC, cfg.VTLS, vtlsSlots, dataplane.VeilTransportVQUIC, dataplane.VeilTransportVTLS, nodeSeed, autoPin, logger)
		return vtlsPol, vquicPol
	}
	return pinSingleVeilTransport(cfg.VTLS, vtlsSlots, dataplane.VeilTransportVTLS, nodeSeed, autoPin),
		pinSingleVeilTransport(cfg.VQUIC, vquicSlots, dataplane.VeilTransportVQUIC, nodeSeed, autoPin)
}

func resolveNodeVeilSNIPolicies(
	cfg state.ConfigurationOperating,
	nodeSeed [32]byte,
	preferDualStack bool,
	vtlsSlots dataplane.VeilSNISlotBitset,
	vquicSlots dataplane.VeilSNISlotBitset,
	logger *slog.Logger,
) (vtlsPolicy, vquicPolicy dataplane.VeilSNIServerPolicy, vtlsDisableAutoPin, vquicDisableAutoPin bool) {
	vtlsDisableAutoPin = cfg.VTLS.DisableAutoPin || (cfg.VTLS.Enabled && cfg.VTLS.OutboundOnly)
	vquicDisableAutoPin = cfg.VQUIC.DisableAutoPin || (cfg.VQUIC.Enabled && cfg.VQUIC.OutboundOnly)
	vtlsListening := cfg.VTLS.Enabled && !cfg.VTLS.OutboundOnly
	vquicListening := cfg.VQUIC.Enabled && !cfg.VQUIC.OutboundOnly
	if !vtlsListening && !vquicListening {
		return vtlsPolicy, vquicPolicy, vtlsDisableAutoPin, vquicDisableAutoPin
	}
	autoPin := dataplane.VeilAutoPinServerPolicy
	if cfg.Network.PartitionKey != ([32]byte{}) && !cfg.NTCP2.Enabled && !cfg.SSU2.Enabled {
		autoPin = dataplane.VeilAutoPinServerPolicyHighVolumeH2
	}
	if vtlsListening && vquicListening {
		vtlsPolicy, vquicPolicy = resolveDualVeilSNIPolicies(cfg, nodeSeed, vtlsSlots, vquicSlots, autoPin, logger)
		return vtlsPolicy, vquicPolicy, vtlsDisableAutoPin, vquicDisableAutoPin
	}
	if vtlsListening {
		if preferDualStack {
			vtlsPolicy = pinSingleVeilTransport(cfg.VTLS, vtlsSlots, dataplane.VeilTransportVQUIC, nodeSeed, autoPin)
		}
		if vtlsPolicy.Slots.IsZero() {
			vtlsPolicy = pinSingleVeilTransport(cfg.VTLS, vtlsSlots, dataplane.VeilTransportVTLS, nodeSeed, autoPin)
		}
	}
	if vquicListening {
		vquicPolicy = pinSingleVeilTransport(cfg.VQUIC, vquicSlots, dataplane.VeilTransportVQUIC, nodeSeed, autoPin)
	}
	return vtlsPolicy, vquicPolicy, vtlsDisableAutoPin, vquicDisableAutoPin
}

type embeddedSocketAddressPublisher struct {
	base           staticAddressPublisher
	cfg            *state.ConfigurationOperating
	localInfo      router.LocalInfo
	veilPortWarner *veilNonStandardPortWarner
}

func (p embeddedSocketAddressPublisher) Addresses(ctx context.Context) ([]router.PublishedAddress, error) {
	return p.base.Addresses(ctx)
}

func (p embeddedSocketAddressPublisher) socketForTransport(style string, ntcp2, vtls net.Listener, ssu2, vquic net.PacketConn) (state.ConfigurationTransport, net.Addr) {
	if p.cfg == nil {
		return state.ConfigurationTransport{}, nil
	}
	switch style {
	case "NTCP2":
		if ntcp2 != nil {
			return p.cfg.NTCP2, ntcp2.Addr()
		}
		return p.cfg.NTCP2, nil
	case "VTLS":
		if vtls != nil {
			return p.cfg.VTLS, vtls.Addr()
		}
		return p.cfg.VTLS, nil
	case "SSU2":
		if ssu2 != nil {
			return p.cfg.SSU2, ssu2.LocalAddr()
		}
		return p.cfg.SSU2, nil
	case "VQUIC":
		if vquic != nil {
			return p.cfg.VQUIC, vquic.LocalAddr()
		}
		return p.cfg.VQUIC, nil
	default:
		return state.ConfigurationTransport{}, nil
	}
}

func applyResolvedPublishedPort(options []router.MappingOption, host string, port uint16) []router.MappingOption {
	filtered := make([]router.MappingOption, 0, len(options)+2)
	for _, opt := range options {
		if opt.Key != "caps" && opt.Key != "host" && opt.Key != "port" {
			filtered = append(filtered, opt)
		}
	}
	return append(filtered,
		router.MappingOption{Key: "host", Value: host},
		router.MappingOption{Key: "port", Value: fmt.Sprint(port)},
	)
}

func (p embeddedSocketAddressPublisher) AddressesForAllSockets(_ context.Context, ntcp2, vtls net.Listener, ssu2, vquic net.PacketConn) ([]router.PublishedAddress, error) {
	out := make([]router.PublishedAddress, len(p.base))
	resolvedPort := false
	for i, addr := range p.base {
		copied := addr
		copied.Options = append([]router.MappingOption(nil), addr.Options...)
		transport, boundAddr := p.socketForTransport(addr.Transport, ntcp2, vtls, ssu2, vquic)
		needsEphemeralPort := !transport.OutboundOnly && transport.Advertised.Host != "" && transport.Advertised.Port == 0 && boundAddr != nil
		if needsEphemeralPort {
			if _, port, err := socketEndpoint(boundAddr); err == nil && port != 0 {
				copied.Options = applyResolvedPublishedPort(copied.Options, transport.Advertised.Host, port)
				p.veilPortWarner.warnIfNon443(addr.Transport, port)
				resolvedPort = true
			}
		}
		out[i] = copied
	}
	if resolvedPort && p.localInfo != nil {
		p.localInfo.SetReachability(router.ReachabilityReachable)
	}
	return out, nil
}

// unpublishedAddressCaps returns the I2P address-family capability string
// ("4", "6", or "46") required on unpublished NTCP2 and SSU2 RouterAddresses
// so remote Java I2P and i2pd peers can match the session's IP family during
// SessionConfirmed validation.
func unpublishedAddressCaps(transport state.ConfigurationTransport, network state.ConfigurationNetwork) string {
	if !transport.OutboundOnly && transport.Bind.Host != "" {
		if address, err := netip.ParseAddr(transport.Bind.Host); err == nil {
			address = address.Unmap()
			if address.Is4() {
				return "4"
			}
			if address.Is6() && !address.IsUnspecified() {
				return "6"
			}
		}
	}
	switch {
	case network.IPv4 && network.IPv6:
		return "46"
	case network.IPv6:
		return "6"
	default:
		return "4"
	}
}

func automaticTransportConfig(transport state.ConfigurationTransport) autoTransportConfig {
	var publicHint netip.Addr
	if !transport.OutboundOnly && transport.Advertised.Host != "" {
		if address, err := netip.ParseAddr(transport.Advertised.Host); err == nil {
			publicHint = address.Unmap()
		}
	}
	return autoTransportConfig{
		enabled:      transport.Enabled,
		outboundOnly: transport.OutboundOnly,
		automatic: transport.Enabled && !transport.OutboundOnly && transport.Advertised.Port == 0 &&
			!loopbackEndpoint(transport.Bind),
		publicHint: publicHint,
	}
}

type staticAddressPublisher []router.PublishedAddress

func (p staticAddressPublisher) Addresses(context.Context) ([]router.PublishedAddress, error) {
	return append([]router.PublishedAddress(nil), p...), nil
}

func (d *Controller) DialI2P(ctx context.Context, address string) (net.Conn, error) {
	if d == nil || d.destinations == nil {
		return nil, dataplane.RouterErrDefaultDestination
	}
	return d.destinations.DialI2P(ctx, address)
}

func (d *Controller) ListenI2P(ctx context.Context, address string) (net.Listener, error) {
	if d == nil || d.destinations == nil {
		return nil, dataplane.RouterErrDefaultDestination
	}
	return d.destinations.ListenI2P(ctx, address)
}

func (d *Controller) ActiveDestinationCount() int {
	if d == nil {
		return 0
	}
	d.clientRuntimesMu.RLock()
	defer d.clientRuntimesMu.RUnlock()
	return len(d.clientRuntimes)
}

// TaintedDir returns the temporary directory used for tainted copy state, or empty if tainted mode is inactive or promoted.
func (d *Controller) TaintedDir() string {
	if d == nil {
		return ""
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	return d.taintedDir
}

// IsPromoted reports whether a tainted copy router has successfully acquired the master lock and promoted itself.
func (d *Controller) IsPromoted() bool {
	if d == nil {
		return false
	}
	return d.promoted.Load()
}

// TryPromoteToMaster attempts to acquire the master state lock immediately.
// If the lock is acquired, the router merges and promotes its working state to master ownership.
func (d *Controller) TryPromoteToMaster() (bool, error) {
	if d == nil {
		return false, net.ErrClosed
	}
	return d.tryPromoteToMaster()
}

func (d *Controller) masterLockRetryLoop() {
	defer d.maintenanceWG.Done()
	interval := d.lockRetryInterval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			promoted, err := d.tryPromoteToMaster()
			if err != nil && !errors.Is(err, state.SecureStateErrStateLocked) {
				d.logger.Debug("master state lock retry", "path", d.masterStatePath, "error", err)
			}
			if promoted {
				d.logger.Info("promoted router to master state ownership",
					"state_path", d.masterStatePath,
					"state_dir", d.masterNetdbDir,
				)
				return
			}
		}
	}
}

func (d *Controller) tryPromoteToMaster() (bool, error) {
	d.mu.Lock()
	ctxCanceled := d.ctx != nil && d.ctx.Err() != nil
	inactive := d.closed || !d.started || ctxCanceled
	d.mu.Unlock()
	if inactive {
		return false, nil
	}

	d.stateMu.Lock()
	if d.promoted.Load() || d.taintedDir == "" || d.masterStatePath == "" {
		d.stateMu.Unlock()
		return false, nil
	}
	masterStatePath := d.masterStatePath
	masterKeyPath := d.masterKeyPath
	d.stateMu.Unlock()

	masterStore, err := state.SecureStateNewStore(masterStatePath, masterKeyPath)
	if err != nil {
		return false, err
	}
	masterStore.MaxStateBytes = int(d.config.State.MaxBytes)
	masterStore.MaxDestinations = d.config.State.MaxDestinations
	masterStore.MaxNameBytes = d.config.State.MaxNameBytes

	masterLock, err := masterStore.AcquireLock()
	if err != nil {
		_ = masterStore.Close()
		return false, err
	}

	var oldTainted string
	d.destinationMu.Lock()
	d.mu.Lock()
	d.stateMu.Lock()

	ctxCanceled = d.ctx != nil && d.ctx.Err() != nil
	cannotPromote := d.closed || !d.started || ctxCanceled || d.promoted.Load() || d.taintedDir == ""
	if cannotPromote {
		d.stateMu.Unlock()
		d.mu.Unlock()
		d.destinationMu.Unlock()
		_ = masterLock.Close()
		_ = masterStore.Close()
		return false, nil
	}

	var masterNetDBStore *netdb.RouterInfoStore
	if d.masterNetdbDir != "" {
		netdbPath := filepath.Join(d.masterNetdbDir, "netdb.routers")
		store, storeErr := netdb.NewRouterInfoStore(netdb.RouterInfoStoreConfig{
			Path: netdbPath, Database: d.database, NetworkID: d.config.Network.ID,
		})
		if storeErr == nil {
			masterNetDBStore = store
			if _, loadErr := masterNetDBStore.Load(uint64(d.clock.Now().UnixMilli())); loadErr != nil {
				d.logger.Debug("master NetDB snapshot load during promotion", "error", loadErr)
			}
			if saveErr := masterNetDBStore.Save(); saveErr != nil {
				d.logger.Warn("failed to persist NetDB snapshot during promotion", "error", saveErr)
			}
		}
	}

	var masterResponderStore *netdb.ResponderProfileStore
	if d.masterNetdbDir != "" && d.responders != nil {
		now := func() uint64 { return uint64(d.clock.Now().UnixMilli()) }
		respPath := filepath.Join(d.masterNetdbDir, "netdb.responders")
		store, storeErr := netdb.NewResponderProfileStore(netdb.ResponderProfileStoreConfig{
			Path: respPath, Profiles: d.responders, Database: d.database, NetworkID: d.config.Network.ID, Now: now,
		})
		if storeErr == nil {
			masterResponderStore = store
			_ = masterResponderStore.Load()
			_ = masterResponderStore.Save()
		}
	}

	var masterSSU2TokenStore *router.SSU2TokenStore
	d.netdbSaveMu.Lock()
	hasSSU2TokenStore := d.ssu2TokenStore != nil
	d.netdbSaveMu.Unlock()
	if d.masterNetdbDir != "" && d.ssu2TokenCache != nil && hasSSU2TokenStore {
		tokenPath := filepath.Join(d.masterNetdbDir, "ssu2.tokens")
		store, storeErr := router.NewSSU2TokenStore(router.SSU2TokenStoreConfig{
			Path:      tokenPath,
			Cache:     d.ssu2TokenCache,
			Local:     d.localInfo.Hash(),
			NetworkID: d.config.Network.ID,
			Now:       d.clock.Now,
		})
		if storeErr == nil {
			masterSSU2TokenStore = store
			_, _ = masterSSU2TokenStore.Load()
			_ = masterSSU2TokenStore.Save()
		}
	}

	if err := masterStore.Save(d.bundle); err != nil {
		d.stateMu.Unlock()
		d.mu.Unlock()
		d.destinationMu.Unlock()
		_ = masterLock.Close()
		_ = masterStore.Close()
		return false, err
	}

	if d.config.AddressBook.StatePath != "" && d.taintedDir != "" {
		taintedAB := filepath.Join(d.taintedDir, filepath.Base(d.config.AddressBook.StatePath))
		_ = copyFileIfExists(taintedAB, d.config.AddressBook.StatePath)
	}

	if d.stateLock != nil {
		_ = d.stateLock.Close()
	}
	d.stateLock = masterLock

	if d.store != nil {
		_ = d.store.Close()
	}
	d.store = masterStore

	d.netdbSaveMu.Lock()
	if masterNetDBStore != nil {
		d.netdbStore = masterNetDBStore
	}
	if masterResponderStore != nil {
		d.responderStore = masterResponderStore
	}
	if masterSSU2TokenStore != nil {
		d.ssu2TokenStore = masterSSU2TokenStore
	}
	d.hasNetDBStores.Store(d.netdbStore != nil || d.responderStore != nil || d.ssu2TokenStore != nil)
	d.netdbSaveMu.Unlock()

	oldTainted = d.taintedDir
	d.taintedDir = ""
	d.promoted.Store(true)

	d.stateMu.Unlock()
	d.mu.Unlock()
	d.destinationMu.Unlock()

	if oldTainted != "" {
		_ = os.RemoveAll(oldTainted)
	}

	return true, nil
}

func copyFileIfExists(srcPath, dstPath string) (err error) {
	src, err := os.Open(srcPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := dst.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	if _, err = io.Copy(dst, src); err != nil {
		return err
	}
	return dst.Sync()
}
