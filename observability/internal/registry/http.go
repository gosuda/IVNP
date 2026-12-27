package registry

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"gosuda.org/ivnp/internal/ascii"
)

const (
	// MetricsPath is the Prometheus metrics endpoint.
	MetricsPath = "/metrics"
	// HealthPath is the JSON health check endpoint.
	HealthPath = "/healthz"
	// LivePath is the Kubernetes liveness check endpoint alias.
	LivePath = "/livez"
	// ReadyPath is the Kubernetes readiness check endpoint.
	ReadyPath = "/readyz"
	// VarzPath is the JSON variables / metrics inspection endpoint.
	VarzPath = "/varz"

	prometheusContentType    = "text/plain; version=0.0.4; charset=utf-8"
	jsonContentType          = "application/json; charset=utf-8"
	maxMetricsResponse       = 32768
	prometheusPoolInitialCap = 28 * 1024
)

// HealthStatus represents the node's health state.
type HealthStatus string

const (
	HealthOK          HealthStatus = "ok"
	HealthDegraded    HealthStatus = "degraded"
	HealthUnavailable HealthStatus = "unavailable"
)

// StatusFunc returns the current health status of the running node.
type StatusFunc func(ctx context.Context) HealthStatus

// DefaultHealthTimeout is the default deadline for evaluating StatusFunc.
const DefaultHealthTimeout = time.Second

// HandlerConfig configures the observability HTTP handler.
type HandlerConfig struct {
	HealthTimeout time.Duration
	Readiness     StatusFunc
}

// NewHandler creates an http.Handler exposing /metrics, /healthz, /livez, /readyz, and /varz.
func NewHandler(registry *Registry, status StatusFunc, configs ...HandlerConfig) http.Handler {
	healthTimeout := DefaultHealthTimeout
	var readiness StatusFunc
	if len(configs) != 0 {
		if configs[0].HealthTimeout > 0 {
			healthTimeout = configs[0].HealthTimeout
		}
		readiness = configs[0].Readiness
	}
	return handler{registry: registry, status: status, readiness: readiness, healthTimeout: healthTimeout}
}

// RequireBearer wraps an http.Handler with constant-time Bearer token authentication,
// while whitelisting the public probe endpoints (/healthz, /livez, /readyz).
// /varz exposes the same counters as /metrics, so it requires the token.
func RequireBearer(next http.Handler, token string) http.Handler {
	if token == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if isPublicProbePath(request.URL.Path) {
				next.ServeHTTP(w, request)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="ivnp-metrics"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		})
	}
	expected := sha256String(token)
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if isPublicProbePath(request.URL.Path) {
			next.ServeHTTP(w, request)
			return
		}
		scheme, provided, hasScheme := strings.Cut(request.Header.Get("Authorization"), " ")
		actual := sha256String(provided)
		matches := subtle.ConstantTimeCompare(actual[:], expected[:]) == 1
		authorized := hasScheme && provided != "" && ascii.EqualFold(scheme, "Bearer") && matches
		if !authorized {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ivnp-metrics"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, request)
	})
}

func sha256String(s string) [sha256.Size]byte {
	var stack [64]byte
	if len(s) <= len(stack) {
		n := copy(stack[:], s)
		sum := sha256.Sum256(stack[:n])
		clear(stack[:n])
		return sum
	}
	buf := []byte(s)
	sum := sha256.Sum256(buf)
	clear(buf)
	return sum
}

func isPublicProbePath(path string) bool {
	return path == HealthPath || path == LivePath || path == ReadyPath
}

type handler struct {
	registry      *Registry
	status        StatusFunc
	readiness     StatusFunc
	healthTimeout time.Duration
}

func (h handler) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	switch request.URL.Path {
	case MetricsPath:
		h.serveMetrics(w, request)
	case HealthPath, LivePath:
		h.serveHealth(w, request)
	case ReadyPath:
		h.serveReady(w, request)
	case VarzPath:
		h.serveVarz(w, request)
	default:
		http.NotFound(w, request)
	}
}

func (h handler) serveReady(w http.ResponseWriter, request *http.Request) {
	if !requireGet(w, request) {
		return
	}
	status := HealthUnavailable
	check := h.readiness
	if check == nil {
		check = h.status
	}
	if check != nil {
		statusContext, cancel := context.WithTimeout(request.Context(), h.healthTimeout)
		defer cancel()
		status = check(statusContext)
		if statusContext.Err() != nil {
			status = HealthUnavailable
		}
	}
	code, body := healthResponse(status)
	w.Header().Set("Content-Type", jsonContentType)
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func (h handler) serveVarz(w http.ResponseWriter, request *http.Request) {
	if !requireGet(w, request) {
		return
	}
	snapshot := h.registry.Snapshot()
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		http.Error(w, "cannot serialize metrics", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", jsonContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	_, _ = w.Write([]byte("\n"))
}

func requireGet(w http.ResponseWriter, request *http.Request) bool {
	if request.Method == http.MethodGet {
		return true
	}
	w.Header().Set("Allow", http.MethodGet)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

func (h handler) serveMetrics(w http.ResponseWriter, request *http.Request) {
	if !requireGet(w, request) {
		return
	}
	bufPtr := prometheusBufPool.Get().(*[]byte)
	buf := appendPrometheusText((*bufPtr)[:0], h.registry.Snapshot())
	w.Header().Set("Content-Type", prometheusContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf)
	if cap(buf) <= maxMetricsResponse {
		*bufPtr = buf[:0]
		prometheusBufPool.Put(bufPtr)
	}
}

func (h handler) serveHealth(w http.ResponseWriter, request *http.Request) {
	if !requireGet(w, request) {
		return
	}

	status := HealthUnavailable
	if h.status != nil {
		statusContext, cancel := context.WithTimeout(request.Context(), h.healthTimeout)
		defer cancel()
		status = h.status(statusContext)
		if statusContext.Err() != nil {
			status = HealthUnavailable
		}
	}
	code, body := healthResponse(status)
	w.Header().Set("Content-Type", jsonContentType)
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

var (
	healthOKResponse          = []byte("{\"status\":\"ok\"}\n")
	healthDegradedResponse    = []byte("{\"status\":\"degraded\"}\n")
	healthUnavailableResponse = []byte("{\"status\":\"unavailable\"}\n")
)

func healthResponse(status HealthStatus) (int, []byte) {
	switch status {
	case HealthOK:
		return http.StatusOK, healthOKResponse
	case HealthDegraded:
		return http.StatusOK, healthDegradedResponse
	case HealthUnavailable:
		return http.StatusServiceUnavailable, healthUnavailableResponse
	default:
		return http.StatusServiceUnavailable, healthUnavailableResponse
	}
}

const (
	promAdmissionAllowed = iota
	promAdmissionRejected
	promAdmissionInFlight
	promBootstrapStage
	promControlRequests
	promControlFailures
	promControlActive
	promGarlicNewSessionSent
	promGarlicNewSessionSentX25519
	promGarlicNewSessionSentMLKEM768
	promGarlicNewSessionSentMLKEM1024
	promGarlicNewSessionReceived
	promGarlicNewSessionReceivedX25519
	promGarlicNewSessionReceivedMLKEM768
	promGarlicNewSessionReceivedMLKEM1024
	promGarlicExistingSessionSent
	promGarlicExistingSessionReceived
	promGarlicDHStepsSent
	promGarlicDHStepsReceived
	promGarlicTunnelClovesForwarded
	promIngressRecoveredPanics
	promLifecycleStarts
	promLifecycleStops
	promLifecycleFailures
	promLifecycleRunning
	promNetDBLookups
	promNetDBLookupFailures
	promNetDBStores
	promNetDBStoreFailures
	promNetDBRouters
	promNetDBFloodfills
	promProcessGoroutines
	promProcessHeapInuseBytes
	promProcessHeapObjects
	promProcessAllocatedBytes
	promProcessMallocs
	promProcessGCCycles
	promProcessGCPauseNanos
	promProxyRequests
	promProxyFailures
	promProxyActive
	promPublicationRouterInfoSuccesses
	promPublicationLeaseSet2Successes
	promPublicationAttempts
	promPublicationSendFailures
	promPublicationTimeouts
	promReseedAttempts
	promReseedSuccesses
	promReseedFailures
	promReseedBytes
	promReseedSources
	promRouteMigrations
	promRouteMigrationFailovers
	promRouteMigrationUpgrades
	promRouterDraining
	promRouterReachable
	promSAMUDPInvalid
	promSAMUDPBackpressure
	promSAMProtocolFailures
	promSSU2VectorIOEnabled
	promSSU2KernelDropAccounting
	promSSU2ReceivedDatagrams
	promSSU2EnqueuedDatagrams
	promSSU2ProcessedDatagrams
	promSSU2ReceiveQueueDrops
	promSSU2KernelDrops
	promSSU2SendEnqueuedDatagrams
	promSSU2SentDatagrams
	promSSU2SendFailedDatagrams
	promSSU2SendQueueDrops
	promSSU2ReceiveMultiBatches
	promSSU2SendMultiBatches
	promSSU2IngressQueueDepth
	promSSU2EgressQueueDepth
	promSSU2DispatchDrops
	promStreamingPacketsSent
	promStreamingPacketsRetransmitted
	promStreamingRTTSamples
	promStreamingRTTMicrosEWMA
	promTransportConnections
	promTransportDisconnections
	promTransportHandshakeFailures
	promTransportReceivedBytes
	promTransportSentBytes
	promTransportSessions
	promTransportNTCP2Sessions
	promTransportSSU2Sessions
	promTransportVTLSSessions
	promTransportVQUICSessions
	promTransportVTLSHandshakeX25519
	promTransportVTLSHandshakeX25519MLKEM768
	promTransportVQUICHandshakeX25519
	promTransportVQUICHandshakeX25519MLKEM768
	promTransportVQUICNATMappingKind
	promTransportVQUICObservedAddrRecorded
	promTransportVQUICDirectPunchAttempts
	promTransportVQUICDirectPunchSuccess
	promTransportVQUICDirectPunchFailures
	promTransportVQUICDirectPunchDurationSamples
	promTransportVQUICDirectPunchDurationMicrosEWMA
	promTransportVQUICPeerTestOK
	promTransportVQUICPeerTestFirewalled
	promTransportVQUICPeerTestRejected
	promTransportVQUICUnreliableDrops
	promTransportRaceAttempts
	promTransportSSU2RaceWins
	promTransportNTCP2RaceWins
	promTransportSessionReuses
	promTransportSSU2Promotions
	promTunnelBuilds
	promTunnelBuildSuccesses
	promTunnelBuildFailures
	promTunnelActive
	promTunnelExploratoryInboundActive
	promTunnelExploratoryOutboundActive
	promTunnelClientInboundActive
	promTunnelClientOutboundActive
	promTunnelParticipatingActive
	promTunnelParticipatingForwarded
	promTunnelParticipatingDropped
	promTunnelExploratoryInboundSuccesses
	promTunnelExploratoryOutboundSuccesses
	promTunnelClientInboundSuccesses
	promTunnelClientOutboundSuccesses
	promTunnelExploratoryInboundTimeouts
	promTunnelExploratoryOutboundTimeouts
	promTunnelClientInboundTimeouts
	promTunnelClientOutboundTimeouts
	promTunnelProbeSent
	promTunnelProbeSuccess
	promTunnelProbeTimeout
	promTunnelProbeRTTSamples
	promTunnelProbeRTTMicrosEWMA
	promMetricCount
)

type prometheusMetricDef struct {
	name string
	help string
	kind string
}

var prometheusMetricDefs = [promMetricCount]prometheusMetricDef{
	promAdmissionAllowed:                            {"ivnp_admission_allowed_total", "Total admitted requests.", "counter"},
	promAdmissionRejected:                           {"ivnp_admission_rejected_total", "Total rejected requests.", "counter"},
	promAdmissionInFlight:                           {"ivnp_admission_in_flight", "Requests currently undergoing admission.", "gauge"},
	promBootstrapStage:                              {"ivnp_bootstrap_stage", "Highest completed bootstrap stage.", "gauge"},
	promControlRequests:                             {"ivnp_control_requests_total", "Total control requests.", "counter"},
	promControlFailures:                             {"ivnp_control_failures_total", "Total failed control requests.", "counter"},
	promControlActive:                               {"ivnp_control_active", "Active control requests.", "gauge"},
	promGarlicNewSessionSent:                        {"ivnp_garlic_ecies_new_session_sent_total", "ECIES new-session messages sent.", "counter"},
	promGarlicNewSessionSentX25519:                  {"ivnp_garlic_ecies_new_session_sent_x25519_total", "ECIES X25519 new-session messages sent.", "counter"},
	promGarlicNewSessionSentMLKEM768:                {"ivnp_garlic_ecies_new_session_sent_mlkem768_total", "ECIES ML-KEM-768 hybrid new-session messages sent.", "counter"},
	promGarlicNewSessionSentMLKEM1024:               {"ivnp_garlic_ecies_new_session_sent_mlkem1024_total", "ECIES ML-KEM-1024 hybrid new-session messages sent.", "counter"},
	promGarlicNewSessionReceived:                    {"ivnp_garlic_ecies_new_session_received_total", "ECIES new-session messages received.", "counter"},
	promGarlicNewSessionReceivedX25519:              {"ivnp_garlic_ecies_new_session_received_x25519_total", "ECIES X25519 new-session messages received.", "counter"},
	promGarlicNewSessionReceivedMLKEM768:            {"ivnp_garlic_ecies_new_session_received_mlkem768_total", "ECIES ML-KEM-768 hybrid new-session messages received.", "counter"},
	promGarlicNewSessionReceivedMLKEM1024:           {"ivnp_garlic_ecies_new_session_received_mlkem1024_total", "ECIES ML-KEM-1024 hybrid new-session messages received.", "counter"},
	promGarlicExistingSessionSent:                   {"ivnp_garlic_ecies_existing_session_sent_total", "ECIES existing-session messages sent.", "counter"},
	promGarlicExistingSessionReceived:               {"ivnp_garlic_ecies_existing_session_received_total", "ECIES existing-session messages received.", "counter"},
	promGarlicDHStepsSent:                           {"ivnp_garlic_ecies_dh_steps_sent_total", "ECIES DH ratchet steps sent.", "counter"},
	promGarlicDHStepsReceived:                       {"ivnp_garlic_ecies_dh_steps_received_total", "ECIES DH ratchet steps received.", "counter"},
	promGarlicTunnelClovesForwarded:                 {"ivnp_garlic_tunnel_cloves_forwarded_total", "Garlic cloves forwarded to tunnels.", "counter"},
	promIngressRecoveredPanics:                      {"ivnp_ingress_recovered_panics_total", "Contained ingress panics.", "counter"},
	promLifecycleStarts:                             {"ivnp_lifecycle_starts_total", "Total lifecycle starts.", "counter"},
	promLifecycleStops:                              {"ivnp_lifecycle_stops_total", "Total lifecycle stops.", "counter"},
	promLifecycleFailures:                           {"ivnp_lifecycle_failures_total", "Total lifecycle failures.", "counter"},
	promLifecycleRunning:                            {"ivnp_lifecycle_running", "Whether the lifecycle is running.", "gauge"},
	promNetDBLookups:                                {"ivnp_netdb_lookups_total", "Total NetDB lookup requests sent.", "counter"},
	promNetDBLookupFailures:                         {"ivnp_netdb_lookup_failures_total", "Total failed NetDB lookups.", "counter"},
	promNetDBStores:                                 {"ivnp_netdb_stores_total", "Total verified remote NetDB stores admitted.", "counter"},
	promNetDBStoreFailures:                          {"ivnp_netdb_store_failures_total", "Total rejected NetDB stores.", "counter"},
	promNetDBRouters:                                {"ivnp_netdb_routers", "Current verified remote RouterInfo count.", "gauge"},
	promNetDBFloodfills:                             {"ivnp_netdb_floodfills", "Current verified floodfill RouterInfo count.", "gauge"},
	promProcessGoroutines:                           {"ivnp_process_goroutines", "Current process goroutines.", "gauge"},
	promProcessHeapInuseBytes:                       {"ivnp_process_heap_inuse_bytes", "Current Go heap in-use bytes.", "gauge"},
	promProcessHeapObjects:                          {"ivnp_process_heap_objects", "Current Go heap objects.", "gauge"},
	promProcessAllocatedBytes:                       {"ivnp_process_allocated_bytes_total", "Cumulative Go heap allocation bytes.", "counter"},
	promProcessMallocs:                              {"ivnp_process_mallocs_total", "Cumulative Go heap allocation count.", "counter"},
	promProcessGCCycles:                             {"ivnp_process_gc_cycles_total", "Cumulative completed Go garbage-collection cycles.", "counter"},
	promProcessGCPauseNanos:                         {"ivnp_process_gc_pause_nanoseconds_total", "Cumulative Go garbage-collection pause time.", "counter"},
	promProxyRequests:                               {"ivnp_proxy_requests_total", "Total proxy requests.", "counter"},
	promProxyFailures:                               {"ivnp_proxy_failures_total", "Total failed proxy requests.", "counter"},
	promProxyActive:                                 {"ivnp_proxy_active", "Active proxy connections.", "gauge"},
	promPublicationRouterInfoSuccesses:              {"ivnp_publication_router_info_successes_total", "Confirmed RouterInfo publications.", "counter"},
	promPublicationLeaseSet2Successes:               {"ivnp_publication_lease_set2_successes_total", "Confirmed LeaseSet2 publications.", "counter"},
	promPublicationAttempts:                         {"ivnp_publication_attempts_total", "RouterInfo and LeaseSet publication attempts.", "counter"},
	promPublicationSendFailures:                     {"ivnp_publication_send_failures_total", "Publication attempts that failed before send completion.", "counter"},
	promPublicationTimeouts:                         {"ivnp_publication_timeouts_total", "Sent publication attempts that timed out without confirmation.", "counter"},
	promReseedAttempts:                              {"ivnp_reseed_attempts_total", "Total reseed attempts.", "counter"},
	promReseedSuccesses:                             {"ivnp_reseed_successes_total", "Total successful reseeds.", "counter"},
	promReseedFailures:                              {"ivnp_reseed_failures_total", "Total failed reseeds.", "counter"},
	promReseedBytes:                                 {"ivnp_reseed_bytes_total", "Total reseed bytes received.", "counter"},
	promReseedSources:                               {"ivnp_reseed_sources", "Configured reseed sources.", "gauge"},
	promRouteMigrations:                             {"ivnp_route_migrations_total", "Total route migrations onto this network.", "counter"},
	promRouteMigrationFailovers:                     {"ivnp_route_migration_failovers_total", "Total failover route migrations onto this network.", "counter"},
	promRouteMigrationUpgrades:                      {"ivnp_route_migration_upgrades_total", "Total proactive upgrade route migrations onto this network.", "counter"},
	promRouterDraining:                              {"ivnp_router_draining", "Whether the router is draining participating transit tunnels prior to shutdown.", "gauge"},
	promRouterReachable:                             {"ivnp_router_reachable", "Whether published router reachability is reachable.", "gauge"},
	promSAMUDPInvalid:                               {"ivnp_sam_udp_invalid_total", "SAM UDP frames rejected by strict parsing or source/session binding.", "counter"},
	promSAMUDPBackpressure:                          {"ivnp_sam_udp_backpressure_rejections_total", "SAM UDP frames rejected by bounded ingress budgets or queue admission.", "counter"},
	promSAMProtocolFailures:                         {"ivnp_sam_protocol_failures_total", "SAM control protocol command failures.", "counter"},
	promSSU2VectorIOEnabled:                         {"ivnp_ssu2_vector_io_enabled", "Whether the kernel vector backend is active.", "gauge"},
	promSSU2KernelDropAccounting:                    {"ivnp_ssu2_kernel_drop_accounting", "Whether kernel UDP drop accounting is active.", "gauge"},
	promSSU2ReceivedDatagrams:                       {"ivnp_ssu2_received_datagrams_total", "Datagrams returned by receive syscalls.", "counter"},
	promSSU2EnqueuedDatagrams:                       {"ivnp_ssu2_enqueued_datagrams_total", "Received datagrams admitted to processing.", "counter"},
	promSSU2ProcessedDatagrams:                      {"ivnp_ssu2_processed_datagrams_total", "Enqueued datagrams fully processed.", "counter"},
	promSSU2ReceiveQueueDrops:                       {"ivnp_ssu2_receive_queue_drops_total", "Receive datagrams rejected by queue admission.", "counter"},
	promSSU2KernelDrops:                             {"ivnp_ssu2_kernel_drops_total", "Datagrams dropped by the kernel socket queue.", "counter"},
	promSSU2SendEnqueuedDatagrams:                   {"ivnp_ssu2_send_enqueued_datagrams_total", "Datagrams admitted to the send queue.", "counter"},
	promSSU2SentDatagrams:                           {"ivnp_ssu2_sent_datagrams_total", "Datagrams accepted by send syscalls.", "counter"},
	promSSU2SendFailedDatagrams:                     {"ivnp_ssu2_send_failed_datagrams_total", "Queued datagrams rejected by send syscalls.", "counter"},
	promSSU2SendQueueDrops:                          {"ivnp_ssu2_send_queue_drops_total", "Datagrams rejected by send queue admission.", "counter"},
	promSSU2ReceiveMultiBatches:                     {"ivnp_ssu2_receive_multi_batches_total", "Receive syscalls returning multiple datagrams.", "counter"},
	promSSU2SendMultiBatches:                        {"ivnp_ssu2_send_multi_batches_total", "Send syscalls accepting multiple datagrams.", "counter"},
	promSSU2IngressQueueDepth:                       {"ivnp_ssu2_ingress_queue_depth", "Current SSU2 ingress queue depth.", "gauge"},
	promSSU2EgressQueueDepth:                        {"ivnp_ssu2_egress_queue_depth", "Current SSU2 egress queue depth.", "gauge"},
	promSSU2DispatchDrops:                           {"ivnp_ssu2_dispatch_drops_total", "I2NP messages dropped after dispatch queue saturation; already counted in the cumulative ACK set.", "counter"},
	promStreamingPacketsSent:                        {"ivnp_streaming_packets_sent_total", "Total streaming packets transmitted.", "counter"},
	promStreamingPacketsRetransmitted:               {"ivnp_streaming_packets_retransmitted_total", "Total streaming packets retransmitted.", "counter"},
	promStreamingRTTSamples:                         {"ivnp_streaming_rtt_samples_total", "Total Karn-rule streaming RTT samples observed.", "counter"},
	promStreamingRTTMicrosEWMA:                      {"ivnp_streaming_rtt_micros_ewma", "EWMA streaming round-trip time in microseconds.", "gauge"},
	promTransportConnections:                        {"ivnp_transport_connections_total", "Total transport connections.", "counter"},
	promTransportDisconnections:                     {"ivnp_transport_disconnections_total", "Total transport disconnections.", "counter"},
	promTransportHandshakeFailures:                  {"ivnp_transport_handshake_failures_total", "Total failed transport handshakes.", "counter"},
	promTransportReceivedBytes:                      {"ivnp_transport_received_bytes_total", "Total transport bytes received.", "counter"},
	promTransportSentBytes:                          {"ivnp_transport_sent_bytes_total", "Total transport bytes sent.", "counter"},
	promTransportSessions:                           {"ivnp_transport_sessions", "Active transport sessions.", "gauge"},
	promTransportNTCP2Sessions:                      {"ivnp_transport_ntcp2_sessions", "Active NTCP2 sessions.", "gauge"},
	promTransportSSU2Sessions:                       {"ivnp_transport_ssu2_sessions", "Active SSU2 sessions.", "gauge"},
	promTransportVTLSSessions:                       {"ivnp_transport_vtls_sessions", "Active VTLS sessions.", "gauge"},
	promTransportVQUICSessions:                      {"ivnp_transport_vquic_sessions", "Active VQUIC sessions.", "gauge"},
	promTransportVTLSHandshakeX25519:                {"ivnp_transport_vtls_handshake_x25519_total", "VTLS handshakes negotiated with X25519.", "counter"},
	promTransportVTLSHandshakeX25519MLKEM768:        {"ivnp_transport_vtls_handshake_x25519mlkem768_total", "VTLS handshakes negotiated with X25519MLKEM768.", "counter"},
	promTransportVQUICHandshakeX25519:               {"ivnp_transport_vquic_handshake_x25519_total", "VQUIC handshakes negotiated with X25519.", "counter"},
	promTransportVQUICHandshakeX25519MLKEM768:       {"ivnp_transport_vquic_handshake_x25519mlkem768_total", "VQUIC handshakes negotiated with X25519MLKEM768.", "counter"},
	promTransportVQUICNATMappingKind:                {"ivnp_vquic_nat_mapping_kind", "Passive VQUIC NAT mapping classification (0=unknown, 1=eim, 2=incompatible).", "gauge"},
	promTransportVQUICObservedAddrRecorded:          {"ivnp_vquic_observed_addr_recorded_total", "Valid VQUIC FrameObservedAddr observations recorded.", "counter"},
	promTransportVQUICDirectPunchAttempts:           {"ivnp_vquic_direct_punch_attempts_total", "Coordinated VQUIC direct hole-punch attempts started.", "counter"},
	promTransportVQUICDirectPunchSuccess:            {"ivnp_vquic_direct_punch_success_total", "Coordinated VQUIC direct hole-punch upgrades succeeded.", "counter"},
	promTransportVQUICDirectPunchFailures:           {"ivnp_vquic_direct_punch_failures_total", "Coordinated VQUIC direct hole-punch attempts failed or timed out.", "counter"},
	promTransportVQUICDirectPunchDurationSamples:    {"ivnp_vquic_direct_punch_duration_samples_total", "Successful VQUIC direct hole-punch duration samples recorded.", "counter"},
	promTransportVQUICDirectPunchDurationMicrosEWMA: {"ivnp_vquic_direct_punch_duration_micros_ewma", "EWMA duration of successful VQUIC direct hole-punch upgrades in microseconds.", "gauge"},
	promTransportVQUICPeerTestOK:                    {"ivnp_vquic_peertest_ok_total", "VQUIC Peer Tests reachable.", "counter"},
	promTransportVQUICPeerTestFirewalled:            {"ivnp_vquic_peertest_firewalled_total", "VQUIC Peer Tests firewalled.", "counter"},
	promTransportVQUICPeerTestRejected:              {"ivnp_vquic_peertest_rejected_total", "VQUIC Peer Tests rejected.", "counter"},
	promTransportVQUICUnreliableDrops:               {"ivnp_transport_vquic_unreliable_drops_total", "VQUIC unreliable datagrams dropped due to queue limits.", "counter"},
	promTransportRaceAttempts:                       {"ivnp_transport_race_attempts_total", "Concurrent direct NTCP2 and SSU2 dial races.", "counter"},
	promTransportSSU2RaceWins:                       {"ivnp_transport_ssu2_race_wins_total", "Dial races retained as SSU2.", "counter"},
	promTransportNTCP2RaceWins:                      {"ivnp_transport_ntcp2_race_wins_total", "Dial races retained as NTCP2.", "counter"},
	promTransportSessionReuses:                      {"ivnp_transport_session_reuses_total", "Sends reusing an authenticated transport session.", "counter"},
	promTransportSSU2Promotions:                     {"ivnp_transport_ssu2_promotions_total", "Peers promoted from NTCP2 to SSU2.", "counter"},
	promTunnelBuilds:                                {"ivnp_tunnel_builds_total", "Total tunnel build attempts.", "counter"},
	promTunnelBuildSuccesses:                        {"ivnp_tunnel_build_successes_total", "Total successful tunnel builds.", "counter"},
	promTunnelBuildFailures:                         {"ivnp_tunnel_build_failures_total", "Total failed tunnel builds.", "counter"},
	promTunnelActive:                                {"ivnp_tunnel_active", "Active tunnels.", "gauge"},
	promTunnelExploratoryInboundActive:              {"ivnp_tunnel_exploratory_inbound_active", "Active exploratory inbound tunnels.", "gauge"},
	promTunnelExploratoryOutboundActive:             {"ivnp_tunnel_exploratory_outbound_active", "Active exploratory outbound tunnels.", "gauge"},
	promTunnelClientInboundActive:                   {"ivnp_tunnel_client_inbound_active", "Active client-owned inbound tunnels.", "gauge"},
	promTunnelClientOutboundActive:                  {"ivnp_tunnel_client_outbound_active", "Active client-owned outbound tunnels.", "gauge"},
	promTunnelParticipatingActive:                   {"ivnp_tunnel_participating_active", "Current active participating transit tunnels.", "gauge"},
	promTunnelParticipatingForwarded:                {"ivnp_tunnel_participating_forwarded_total", "Participating tunnel messages forwarded.", "counter"},
	promTunnelParticipatingDropped:                  {"ivnp_tunnel_participating_dropped_total", "Participating tunnel messages dropped due to local overload, cooldown, shutdown, or async forward failure.", "counter"},
	promTunnelExploratoryInboundSuccesses:           {"ivnp_tunnel_exploratory_inbound_build_successes_total", "Successful exploratory inbound builds.", "counter"},
	promTunnelExploratoryOutboundSuccesses:          {"ivnp_tunnel_exploratory_outbound_build_successes_total", "Successful exploratory outbound builds.", "counter"},
	promTunnelClientInboundSuccesses:                {"ivnp_tunnel_client_inbound_build_successes_total", "Successful client inbound builds.", "counter"},
	promTunnelClientOutboundSuccesses:               {"ivnp_tunnel_client_outbound_build_successes_total", "Successful client outbound builds.", "counter"},
	promTunnelExploratoryInboundTimeouts:            {"ivnp_tunnel_exploratory_inbound_build_timeouts_total", "Timed-out exploratory inbound builds.", "counter"},
	promTunnelExploratoryOutboundTimeouts:           {"ivnp_tunnel_exploratory_outbound_build_timeouts_total", "Timed-out exploratory outbound builds.", "counter"},
	promTunnelClientInboundTimeouts:                 {"ivnp_tunnel_client_inbound_build_timeouts_total", "Timed-out client inbound builds.", "counter"},
	promTunnelClientOutboundTimeouts:                {"ivnp_tunnel_client_outbound_build_timeouts_total", "Timed-out client outbound builds.", "counter"},
	promTunnelProbeSent:                             {"ivnp_tunnel_probe_sent_total", "Total tunnel health probes sent.", "counter"},
	promTunnelProbeSuccess:                          {"ivnp_tunnel_probe_success_total", "Total tunnel health probes succeeded.", "counter"},
	promTunnelProbeTimeout:                          {"ivnp_tunnel_probe_timeout_total", "Total tunnel health probes timed out.", "counter"},
	promTunnelProbeRTTSamples:                       {"ivnp_tunnel_probe_rtt_samples_total", "Total tunnel health probe RTT samples observed.", "counter"},
	promTunnelProbeRTTMicrosEWMA:                    {"ivnp_tunnel_probe_rtt_micros_ewma", "EWMA tunnel health probe round-trip time in microseconds.", "gauge"},
}

var prometheusPrefixes [promMetricCount]string

var prometheusBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, prometheusPoolInitialCap)
		return &buf
	},
}

func init() {
	for i, def := range prometheusMetricDefs {
		prometheusPrefixes[i] = "# HELP " + def.name + " " + def.help + "\n# TYPE " + def.name + " " + def.kind + "\n" + def.name + " "
	}
}

func appendPrometheusText(output []byte, snapshot Snapshot) []byte {
	values := [promMetricCount]uint64{
		promAdmissionAllowed:                            snapshot.Admission.Allowed,
		promAdmissionRejected:                           snapshot.Admission.Rejected,
		promAdmissionInFlight:                           snapshot.Admission.InFlight,
		promBootstrapStage:                              snapshot.Bootstrap.Stage,
		promControlRequests:                             snapshot.Control.Requests,
		promControlFailures:                             snapshot.Control.Failures,
		promControlActive:                               snapshot.Control.Active,
		promGarlicNewSessionSent:                        snapshot.Garlic.NewSessionSent,
		promGarlicNewSessionSentX25519:                  snapshot.Garlic.NewSessionSentX25519,
		promGarlicNewSessionSentMLKEM768:                snapshot.Garlic.NewSessionSentMLKEM768,
		promGarlicNewSessionSentMLKEM1024:               snapshot.Garlic.NewSessionSentMLKEM1024,
		promGarlicNewSessionReceived:                    snapshot.Garlic.NewSessionReceived,
		promGarlicNewSessionReceivedX25519:              snapshot.Garlic.NewSessionReceivedX25519,
		promGarlicNewSessionReceivedMLKEM768:            snapshot.Garlic.NewSessionReceivedMLKEM768,
		promGarlicNewSessionReceivedMLKEM1024:           snapshot.Garlic.NewSessionReceivedMLKEM1024,
		promGarlicExistingSessionSent:                   snapshot.Garlic.ExistingSessionSent,
		promGarlicExistingSessionReceived:               snapshot.Garlic.ExistingSessionReceived,
		promGarlicDHStepsSent:                           snapshot.Garlic.DHStepsSent,
		promGarlicDHStepsReceived:                       snapshot.Garlic.DHStepsReceived,
		promGarlicTunnelClovesForwarded:                 snapshot.Garlic.TunnelClovesForwarded,
		promIngressRecoveredPanics:                      snapshot.Lifecycle.IngressRecoveredPanics,
		promLifecycleStarts:                             snapshot.Lifecycle.Starts,
		promLifecycleStops:                              snapshot.Lifecycle.Stops,
		promLifecycleFailures:                           snapshot.Lifecycle.Failures,
		promLifecycleRunning:                            snapshot.Lifecycle.Running,
		promNetDBLookups:                                snapshot.NetDB.Lookups,
		promNetDBLookupFailures:                         snapshot.NetDB.LookupFailures,
		promNetDBStores:                                 snapshot.NetDB.Stores,
		promNetDBStoreFailures:                          snapshot.NetDB.StoreFailures,
		promNetDBRouters:                                snapshot.NetDB.Routers,
		promNetDBFloodfills:                             snapshot.NetDB.Floodfills,
		promProcessGoroutines:                           snapshot.Process.Goroutines,
		promProcessHeapInuseBytes:                       snapshot.Process.HeapInuseBytes,
		promProcessHeapObjects:                          snapshot.Process.HeapObjects,
		promProcessAllocatedBytes:                       snapshot.Process.AllocatedBytesTotal,
		promProcessMallocs:                              snapshot.Process.MallocsTotal,
		promProcessGCCycles:                             snapshot.Process.GCCyclesTotal,
		promProcessGCPauseNanos:                         snapshot.Process.GCPauseNanosecondsTotal,
		promProxyRequests:                               snapshot.Proxy.Requests,
		promProxyFailures:                               snapshot.Proxy.Failures,
		promProxyActive:                                 snapshot.Proxy.Active,
		promPublicationRouterInfoSuccesses:              snapshot.Publication.RouterInfoSuccesses,
		promPublicationLeaseSet2Successes:               snapshot.Publication.LeaseSet2Successes,
		promPublicationAttempts:                         snapshot.Publication.Attempts,
		promPublicationSendFailures:                     snapshot.Publication.SendFailures,
		promPublicationTimeouts:                         snapshot.Publication.Timeouts,
		promReseedAttempts:                              snapshot.Reseed.Attempts,
		promReseedSuccesses:                             snapshot.Reseed.Successes,
		promReseedFailures:                              snapshot.Reseed.Failures,
		promReseedBytes:                                 snapshot.Reseed.Bytes,
		promReseedSources:                               snapshot.Reseed.Sources,
		promRouteMigrations:                             snapshot.Route.Migrations,
		promRouteMigrationFailovers:                     snapshot.Route.Failovers,
		promRouteMigrationUpgrades:                      snapshot.Route.Upgrades,
		promRouterDraining:                              snapshot.Lifecycle.Draining,
		promRouterReachable:                             snapshot.Bootstrap.RouterReachable,
		promSAMUDPInvalid:                               snapshot.SAM.UDPInvalid,
		promSAMUDPBackpressure:                          snapshot.SAM.UDPBackpressureRejections,
		promSAMProtocolFailures:                         snapshot.SAM.ProtocolFailures,
		promSSU2VectorIOEnabled:                         snapshot.SSU2.VectorIOEnabled,
		promSSU2KernelDropAccounting:                    snapshot.SSU2.KernelDropAccounting,
		promSSU2ReceivedDatagrams:                       snapshot.SSU2.ReceivedDatagrams,
		promSSU2EnqueuedDatagrams:                       snapshot.SSU2.EnqueuedDatagrams,
		promSSU2ProcessedDatagrams:                      snapshot.SSU2.ProcessedDatagrams,
		promSSU2ReceiveQueueDrops:                       snapshot.SSU2.ReceiveQueueDrops,
		promSSU2KernelDrops:                             snapshot.SSU2.KernelDrops,
		promSSU2SendEnqueuedDatagrams:                   snapshot.SSU2.SendEnqueuedDatagrams,
		promSSU2SentDatagrams:                           snapshot.SSU2.SentDatagrams,
		promSSU2SendFailedDatagrams:                     snapshot.SSU2.SendFailedDatagrams,
		promSSU2SendQueueDrops:                          snapshot.SSU2.SendQueueDrops,
		promSSU2ReceiveMultiBatches:                     snapshot.SSU2.ReceiveMultiBatches,
		promSSU2SendMultiBatches:                        snapshot.SSU2.SendMultiBatches,
		promSSU2IngressQueueDepth:                       snapshot.SSU2.IngressQueueDepth,
		promSSU2EgressQueueDepth:                        snapshot.SSU2.EgressQueueDepth,
		promSSU2DispatchDrops:                           snapshot.SSU2.DispatchDrops,
		promStreamingPacketsSent:                        snapshot.Streaming.PacketsSent,
		promStreamingPacketsRetransmitted:               snapshot.Streaming.PacketsRetransmitted,
		promStreamingRTTSamples:                         snapshot.Streaming.RTTSamples,
		promStreamingRTTMicrosEWMA:                      snapshot.Streaming.RTTMicrosEWMA,
		promTransportConnections:                        snapshot.Transport.Connections,
		promTransportDisconnections:                     snapshot.Transport.Disconnections,
		promTransportHandshakeFailures:                  snapshot.Transport.HandshakeFailures,
		promTransportReceivedBytes:                      snapshot.Transport.ReceivedBytes,
		promTransportSentBytes:                          snapshot.Transport.SentBytes,
		promTransportSessions:                           snapshot.Transport.Sessions,
		promTransportNTCP2Sessions:                      snapshot.Transport.NTCP2Sessions,
		promTransportSSU2Sessions:                       snapshot.Transport.SSU2Sessions,
		promTransportVTLSSessions:                       snapshot.Transport.VTLSSessions,
		promTransportVQUICSessions:                      snapshot.Transport.VQUICSessions,
		promTransportVTLSHandshakeX25519:                snapshot.Transport.VTLSHandshakeX25519,
		promTransportVTLSHandshakeX25519MLKEM768:        snapshot.Transport.VTLSHandshakeX25519MLKEM768,
		promTransportVQUICHandshakeX25519:               snapshot.Transport.VQUICHandshakeX25519,
		promTransportVQUICHandshakeX25519MLKEM768:       snapshot.Transport.VQUICHandshakeX25519MLKEM768,
		promTransportVQUICNATMappingKind:                snapshot.Transport.VQUICNATMappingKind,
		promTransportVQUICObservedAddrRecorded:          snapshot.Transport.VQUICObservedAddrRecorded,
		promTransportVQUICDirectPunchAttempts:           snapshot.Transport.VQUICDirectPunchAttempts,
		promTransportVQUICDirectPunchSuccess:            snapshot.Transport.VQUICDirectPunchSuccess,
		promTransportVQUICDirectPunchFailures:           snapshot.Transport.VQUICDirectPunchFailures,
		promTransportVQUICDirectPunchDurationSamples:    snapshot.Transport.VQUICDirectPunchDurationSamples,
		promTransportVQUICDirectPunchDurationMicrosEWMA: snapshot.Transport.VQUICDirectPunchDurationMicrosEWMA,
		promTransportVQUICPeerTestOK:                    snapshot.Transport.VQUICPeerTestOK,
		promTransportVQUICPeerTestFirewalled:            snapshot.Transport.VQUICPeerTestFirewalled,
		promTransportVQUICPeerTestRejected:              snapshot.Transport.VQUICPeerTestRejected,
		promTransportVQUICUnreliableDrops:               snapshot.Transport.VQUICUnreliableDrops,
		promTransportRaceAttempts:                       snapshot.Transport.RaceAttempts,
		promTransportSSU2RaceWins:                       snapshot.Transport.SSU2RaceWins,
		promTransportNTCP2RaceWins:                      snapshot.Transport.NTCP2RaceWins,
		promTransportSessionReuses:                      snapshot.Transport.SessionReuses,
		promTransportSSU2Promotions:                     snapshot.Transport.SSU2Promotions,
		promTunnelBuilds:                                snapshot.Tunnel.Builds,
		promTunnelBuildSuccesses:                        snapshot.Tunnel.BuildSuccesses,
		promTunnelBuildFailures:                         snapshot.Tunnel.BuildFailures,
		promTunnelActive:                                snapshot.Tunnel.Active,
		promTunnelExploratoryInboundActive:              snapshot.Tunnel.ExploratoryInboundActive,
		promTunnelExploratoryOutboundActive:             snapshot.Tunnel.ExploratoryOutboundActive,
		promTunnelClientInboundActive:                   snapshot.Tunnel.ClientInboundActive,
		promTunnelClientOutboundActive:                  snapshot.Tunnel.ClientOutboundActive,
		promTunnelParticipatingActive:                   snapshot.Tunnel.ParticipatingActive,
		promTunnelParticipatingForwarded:                snapshot.Tunnel.ParticipatingForwarded,
		promTunnelParticipatingDropped:                  snapshot.Tunnel.ParticipatingDropped,
		promTunnelExploratoryInboundSuccesses:           snapshot.Tunnel.ExploratoryInboundSuccesses,
		promTunnelExploratoryOutboundSuccesses:          snapshot.Tunnel.ExploratoryOutboundSuccesses,
		promTunnelClientInboundSuccesses:                snapshot.Tunnel.ClientInboundSuccesses,
		promTunnelClientOutboundSuccesses:               snapshot.Tunnel.ClientOutboundSuccesses,
		promTunnelExploratoryInboundTimeouts:            snapshot.Tunnel.ExploratoryInboundTimeouts,
		promTunnelExploratoryOutboundTimeouts:           snapshot.Tunnel.ExploratoryOutboundTimeouts,
		promTunnelClientInboundTimeouts:                 snapshot.Tunnel.ClientInboundTimeouts,
		promTunnelClientOutboundTimeouts:                snapshot.Tunnel.ClientOutboundTimeouts,
		promTunnelProbeSent:                             snapshot.Tunnel.ProbeSent,
		promTunnelProbeSuccess:                          snapshot.Tunnel.ProbeSuccess,
		promTunnelProbeTimeout:                          snapshot.Tunnel.ProbeTimeout,
		promTunnelProbeRTTSamples:                       snapshot.Tunnel.ProbeRTTSamples,
		promTunnelProbeRTTMicrosEWMA:                    snapshot.Tunnel.ProbeRTTMicrosEWMA,
	}

	for i, val := range values {
		output = append(output, prometheusPrefixes[i]...)
		output = strconv.AppendUint(output, val, 10)
		output = append(output, '\n')
	}
	return output
}

func prometheusText(snapshot Snapshot) []byte {
	return appendPrometheusText(make([]byte, 0, prometheusPoolInitialCap), snapshot)
}
