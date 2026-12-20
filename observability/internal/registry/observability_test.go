package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRegistrySnapshotConcurrent(t *testing.T) {
	registry := NewRegistry()
	const workers = 24
	const iterations = 500

	var wait sync.WaitGroup
	wait.Add(workers)
	for range workers {
		go func() {
			defer wait.Done()
			for range iterations {
				registry.IncLifecycleStarts()
				registry.IncReseedAttempts()
				registry.AddReseedBytes(3)
				registry.IncTransportConnections()
				registry.AddTransportReceivedBytes(5)
				registry.IncNetDBLookups()
				registry.IncTunnelBuilds()
				registry.IncAdmissionAllowed()
				registry.IncProxyRequests()
				registry.IncControlRequests()
				_ = registry.Snapshot()
			}
		}()
	}
	wait.Wait()

	registry.SetLifecycleRunning(1)
	registry.SetReseedSources(2)
	registry.SetTransportNTCP2Sessions(2)
	registry.SetTransportSSU2Sessions(1)
	registry.IncTransportRaceAttempts()
	registry.IncTransportSSU2RaceWins()
	registry.IncTransportSessionReuses()
	registry.IncTransportSSU2Promotions()
	registry.SetNetDBRouters(4)
	registry.SetNetDBFloodfills(2)
	registry.SetTunnelActive(5)
	registry.IncTunnelBuildSuccess(TunnelOwnerExploratory, TunnelDirectionInbound)
	registry.IncTunnelBuildSuccess(TunnelOwnerClient, TunnelDirectionOutbound)
	registry.AddTunnelBuildTimeouts(TunnelOwnerExploratory, TunnelDirectionOutbound, 2)
	registry.AddTunnelBuildTimeouts(TunnelOwnerClient, TunnelDirectionInbound, 3)
	registry.SetAdmissionInFlight(6)
	registry.SetProxyActive(7)
	registry.SetControlActive(8)

	want := uint64(workers * iterations)
	snapshot := registry.Snapshot()
	registrySnapshotConcurrentRejected := snapshot.Lifecycle.Starts != want || snapshot.Reseed.Attempts != want || snapshot.Reseed.Bytes != want*3 || snapshot.Transport.Connections != want || snapshot.Transport.ReceivedBytes != want*5 || snapshot.NetDB.Lookups != want || snapshot.Tunnel.Builds != want || snapshot.Admission.Allowed != want || snapshot.Proxy.Requests != want
	if !registrySnapshotConcurrentRejected {
		registrySnapshotConcurrentRejected = snapshot.Control.Requests != want
	}
	if registrySnapshotConcurrentRejected {
		t.Fatalf("counter snapshot = %+v, want every counter update preserved", snapshot)
	}
	registrySnapshotConcurrentRejected = snapshot.Lifecycle.Running != 1 || snapshot.Reseed.Sources != 2 ||
		snapshot.Transport.Sessions != 3 || snapshot.Transport.NTCP2Sessions != 2 || snapshot.Transport.SSU2Sessions != 1 ||
		snapshot.Transport.RaceAttempts != 1 || snapshot.Transport.SSU2RaceWins != 1 || snapshot.Transport.SessionReuses != 1 || snapshot.Transport.SSU2Promotions != 1 ||
		snapshot.NetDB.Routers != 4 || snapshot.NetDB.Floodfills != 2 || snapshot.Tunnel.Active != 5 ||
		snapshot.Tunnel.ExploratoryInboundSuccesses != 1 || snapshot.Tunnel.ClientOutboundSuccesses != 1 ||
		snapshot.Tunnel.ExploratoryOutboundTimeouts != 2 || snapshot.Tunnel.ClientInboundTimeouts != 3 ||
		snapshot.Admission.InFlight != 6 || snapshot.Proxy.Active != 7 || snapshot.Control.Active != 8
	if registrySnapshotConcurrentRejected {
		t.Fatalf("gauge snapshot = %+v, want configured values", snapshot)
	}

	registry.IncLifecycleStarts()
	if snapshot.Lifecycle.Starts != want {
		t.Fatalf("snapshot changed after registry update: %+v", snapshot)
	}
}

func TestRegistryCopySharesConcurrentState(t *testing.T) {
	registry := NewRegistry()
	const workers = 24
	const iterations = 500

	var wait sync.WaitGroup
	wait.Add(workers)
	for range workers {
		go func() {
			defer wait.Done()
			for range iterations {
				copy := *registry
				copy.IncLifecycleStarts()
				_ = copy.Snapshot()
			}
		}()
	}
	wait.Wait()

	if got, want := registry.Snapshot().Lifecycle.Starts, uint64(workers*iterations); got != want {
		t.Fatalf("shared lifecycle starts = %d, want %d", got, want)
	}

	var zero Registry
	zero.SetControlActive(1)
	if got := zero.Snapshot().Control.Active; got != 0 {
		t.Fatalf("zero-value registry active control = %d, want 0", got)
	}
}

func TestRegistryTransportSessionsConcurrentSum(t *testing.T) {
	registry := NewRegistry()
	const iterations = 1000
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range uint64(iterations) {
			registry.SetTransportNTCP2Sessions(i + 1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := range uint64(iterations) {
			registry.SetTransportSSU2Sessions(i + 1)
		}
	}()
	wg.Wait()

	snap := registry.Snapshot().Transport
	if snap.NTCP2Sessions != iterations || snap.SSU2Sessions != iterations || snap.Sessions != 2*iterations {
		t.Fatalf("transport sessions = {total:%d ntcp2:%d ssu2:%d}, want {%d %d %d}",
			snap.Sessions, snap.NTCP2Sessions, snap.SSU2Sessions, 2*iterations, iterations, iterations)
	}
}

func TestRegistryNilAndZeroValueIsolation(t *testing.T) {
	var nilReg *Registry
	var zeroA, zeroB Registry

	nilReg.IncLifecycleStarts()
	nilReg.SetBootstrapStage(3)
	nilReg.IncPublicationRouterInfoSuccesses()
	nilReg.IncPublicationLeaseSet2Successes()
	zeroA.IncLifecycleStarts()
	zeroA.SetBootstrapStage(4)
	zeroA.SetTransportNTCP2Sessions(7)

	if nilReg.BootstrapStage() != 0 || nilReg.PublicationRouterInfoSuccesses() != 0 || nilReg.PublicationLeaseSet2Successes() != 0 {
		t.Fatalf("nil registry getters returned non-zero values")
	}
	if zeroA.BootstrapStage() != 0 || zeroB.BootstrapStage() != 0 {
		t.Fatalf("zero-value registries leaked bootstrap stage: a=%d b=%d", zeroA.BootstrapStage(), zeroB.BootstrapStage())
	}
	if zeroB.Snapshot() != (Snapshot{}) || nilReg.Snapshot() != (Snapshot{}) {
		t.Fatalf("zero/nil snapshot non-empty: nil=%+v zeroB=%+v", nilReg.Snapshot(), zeroB.Snapshot())
	}
}

func TestPrometheusOutputIsDeterministicAndBounded(t *testing.T) {
	registry := NewRegistry()
	registry.IncLifecycleStarts()
	registry.SetTransportNTCP2Sessions(3)
	registry.SetTransportSSU2Sessions(1)

	snapshot := registry.Snapshot()
	first := prometheusText(snapshot)
	second := prometheusText(snapshot)
	if !bytes.Equal(first, second) {
		t.Fatalf("prometheus output is not deterministic\nfirst: %q\nsecond: %q", first, second)
	}
	if len(first) > maxMetricsResponse {
		t.Fatalf("metrics response is %d bytes, limit is %d", len(first), maxMetricsResponse)
	}
	for _, want := range []string{
		"# HELP ivnp_lifecycle_starts_total Total lifecycle starts.\n",
		"# TYPE ivnp_lifecycle_starts_total counter\n",
		"ivnp_lifecycle_starts_total 1\n",
		"ivnp_transport_sessions 4\n",
		"ivnp_transport_ntcp2_sessions 3\n",
		"ivnp_transport_ssu2_sessions 1\n",
		"ivnp_netdb_floodfills 0\n",
		"ivnp_tunnel_client_outbound_build_timeouts_total 0\n",
	} {
		if !strings.Contains(string(first), want) {
			t.Fatalf("metrics output missing %q:\n%s", want, first)
		}
	}
	if strings.Contains(string(first), "{") {
		t.Fatalf("metrics must not contain labels: %s", first)
	}
}

func TestSoakMetricsStateAndProcessGauges(t *testing.T) {
	registry := NewRegistry()
	registry.SetBootstrapStage(4)
	registry.SetRouterReachable(1)
	registry.IncPublicationRouterInfoSuccesses()
	registry.IncPublicationLeaseSet2Successes()
	registry.SetTunnelExploratoryInboundActive(1)
	registry.SetTunnelExploratoryOutboundActive(2)
	registry.SetTunnelClientInboundActive(3)
	registry.SetTunnelClientOutboundActive(4)
	registry.IncIngressRecoveredPanics()
	registry.IncGarlicECIESNewSessionSent()
	registry.IncGarlicECIESNewSessionSentByType(4)
	registry.IncGarlicECIESNewSessionSentByType(6)
	registry.IncGarlicECIESNewSessionSentByType(7)
	registry.IncGarlicECIESNewSessionReceived()
	registry.IncGarlicECIESNewSessionReceivedByType(4)
	registry.IncGarlicECIESNewSessionReceivedByType(6)
	registry.IncGarlicECIESNewSessionReceivedByType(7)
	registry.IncGarlicECIESExistingSessionSent()
	registry.IncGarlicECIESExistingSessionReceived()
	registry.IncGarlicECIESDHStepsSent()
	registry.IncGarlicECIESDHStepsReceived()
	registry.IncGarlicTunnelClovesForwarded()
	registry.IncTunnelParticipatingForwarded()
	registry.IncTunnelParticipatingDropped()
	registry.SetSSU2VectorIOEnabled(1)
	registry.SetSSU2KernelDropAccounting(1)
	registry.AddSSU2ReceivedDatagrams(3)
	registry.AddSSU2EnqueuedDatagrams(3)
	registry.AddSSU2ProcessedDatagrams(3)
	registry.AddSSU2SendEnqueuedDatagrams(2)
	registry.AddSSU2SentDatagrams(2)
	registry.IncSSU2ReceiveMultiBatches()
	registry.IncSSU2SendMultiBatches()
	registry.IncSAMUDPInvalid()
	registry.IncSAMUDPBackpressureRejected()
	registry.IncSAMProtocolFailures()

	snapshot := registry.Snapshot()
	if snapshot.Bootstrap.Stage != 4 || snapshot.Bootstrap.RouterReachable != 1 ||
		snapshot.Publication.RouterInfoSuccesses != 1 || snapshot.Publication.LeaseSet2Successes != 1 {
		t.Fatalf("readiness state = %+v %+v", snapshot.Bootstrap, snapshot.Publication)
	}
	if snapshot.Process.Goroutines == 0 || snapshot.Process.HeapInuseBytes == 0 || snapshot.Process.HeapObjects == 0 ||
		snapshot.Process.AllocatedBytesTotal == 0 || snapshot.Process.MallocsTotal == 0 {
		t.Fatalf("process gauges = %+v", snapshot.Process)
	}
	if snapshot.SSU2.ReceivedDatagrams != snapshot.SSU2.EnqueuedDatagrams+snapshot.SSU2.ReceiveQueueDrops ||
		snapshot.SSU2.EnqueuedDatagrams != snapshot.SSU2.ProcessedDatagrams ||
		snapshot.SSU2.SendEnqueuedDatagrams != snapshot.SSU2.SentDatagrams+snapshot.SSU2.SendFailedDatagrams+snapshot.SSU2.SendQueueDrops {
		t.Fatalf("SSU2 conservation = %+v", snapshot.SSU2)
	}

	wire := string(prometheusText(snapshot))
	for _, name := range []string{
		"ivnp_bootstrap_stage",
		"ivnp_netdb_routers",
		"ivnp_publication_router_info_successes_total",
		"ivnp_publication_lease_set2_successes_total",
		"ivnp_tunnel_exploratory_inbound_active",
		"ivnp_tunnel_exploratory_outbound_active",
		"ivnp_tunnel_client_inbound_active",
		"ivnp_tunnel_client_outbound_active",
		"ivnp_router_reachable",
		"ivnp_ssu2_vector_io_enabled",
		"ivnp_ssu2_kernel_drop_accounting",
		"ivnp_process_goroutines",
		"ivnp_process_heap_inuse_bytes",
		"ivnp_process_heap_objects",
		"ivnp_process_allocated_bytes_total",
		"ivnp_process_mallocs_total",
		"ivnp_process_gc_cycles_total",
		"ivnp_process_gc_pause_nanoseconds_total",
		"ivnp_sam_udp_invalid_total",
		"ivnp_sam_udp_backpressure_rejections_total",
		"ivnp_sam_protocol_failures_total",
		"ivnp_ingress_recovered_panics_total",
		"ivnp_garlic_ecies_new_session_sent_x25519_total",
		"ivnp_garlic_ecies_new_session_sent_mlkem768_total",
		"ivnp_garlic_ecies_new_session_sent_mlkem1024_total",
		"ivnp_garlic_ecies_new_session_received_x25519_total",
		"ivnp_garlic_ecies_new_session_received_mlkem768_total",
		"ivnp_garlic_ecies_new_session_received_mlkem1024_total",
		"ivnp_garlic_ecies_dh_steps_received_total",
		"ivnp_tunnel_participating_forwarded_total",
		"ivnp_tunnel_participating_dropped_total",
		"ivnp_ssu2_received_datagrams_total",
		"ivnp_ssu2_send_multi_batches_total",
		"ivnp_ssu2_ingress_queue_depth",
		"ivnp_ssu2_egress_queue_depth",
	} {
		if !strings.Contains(wire, "\n"+name+" ") {
			t.Errorf("integer sample missing for %s", name)
		}
	}
	if len(wire) >= maxMetricsResponse {
		t.Fatalf("rendered Prometheus metrics size = %d, want < %d", len(wire), maxMetricsResponse)
	}
	if snapshot.Tunnel.ParticipatingDropped != 1 {
		t.Fatalf("Tunnel.ParticipatingDropped = %d, want 1", snapshot.Tunnel.ParticipatingDropped)
	}
	if !strings.Contains(wire, "\nivnp_tunnel_participating_dropped_total 1\n") {
		t.Fatal("missing exact ivnp_tunnel_participating_dropped_total 1 sample")
	}
	if snapshot.Garlic.NewSessionSentX25519 != 1 || snapshot.Garlic.NewSessionSentMLKEM768 != 1 || snapshot.Garlic.NewSessionSentMLKEM1024 != 1 {
		t.Fatalf("per-suite garlic sent snapshot = %+v, want 1 each", snapshot.Garlic)
	}
	if snapshot.Garlic.NewSessionReceivedX25519 != 1 || snapshot.Garlic.NewSessionReceivedMLKEM768 != 1 || snapshot.Garlic.NewSessionReceivedMLKEM1024 != 1 {
		t.Fatalf("per-suite garlic received snapshot = %+v, want 1 each", snapshot.Garlic)
	}
	// Worst-case size guard: every single Prometheus metric at max 20-digit
	// uint64 must still fit inside prometheusPoolInitialCap and maxMetricsResponse.
	var maxPrefixBytes int
	for _, p := range prometheusPrefixes {
		maxPrefixBytes += len(p) + 21 // 20 digits for math.MaxUint64 + '\n'
	}
	if maxPrefixBytes > prometheusPoolInitialCap || maxPrefixBytes >= maxMetricsResponse {
		t.Fatalf("worst-case Prometheus text size = %d, want <= %d and < %d",
			maxPrefixBytes, prometheusPoolInitialCap, maxMetricsResponse)
	}
}

func TestHandlerContentTypesAndHealthMapping(t *testing.T) {
	cases := []struct {
		name   string
		status HealthStatus
		code   int
		body   string
	}{
		{"ok", HealthOK, http.StatusOK, "{\"status\":\"ok\"}\n"},
		{"degraded", HealthDegraded, http.StatusOK, "{\"status\":\"degraded\"}\n"},
		{"unavailable", HealthUnavailable, http.StatusServiceUnavailable, "{\"status\":\"unavailable\"}\n"},
		{"unknown", HealthStatus("secret-destination-key"), http.StatusServiceUnavailable, "{\"status\":\"unavailable\"}\n"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			handler := NewHandler(NewRegistry(), func(context.Context) HealthStatus { return test.status })
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, HealthPath, nil))
			if response.Code != test.code {
				t.Fatalf("status code = %d, want %d", response.Code, test.code)
			}
			if got := response.Header().Get("Content-Type"); got != jsonContentType {
				t.Fatalf("Content-Type = %q, want %q", got, jsonContentType)
			}
			if got := response.Body.String(); got != test.body {
				t.Fatalf("body = %q, want %q", got, test.body)
			}
			if strings.Contains(response.Body.String(), string(test.status)) && test.status != HealthOK && test.status != HealthDegraded && test.status != HealthUnavailable {
				t.Fatalf("unknown status leaked into response: %q", response.Body.String())
			}
		})
	}

	metrics := httptest.NewRecorder()
	NewHandler(NewRegistry(), nil).ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, MetricsPath, nil))
	if metrics.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want %d", metrics.Code, http.StatusOK)
	}
	if got := metrics.Header().Get("Content-Type"); got != prometheusContentType {
		t.Fatalf("metrics Content-Type = %q, want %q", got, prometheusContentType)
	}

	livez := httptest.NewRecorder()
	NewHandler(NewRegistry(), func(context.Context) HealthStatus { return HealthOK }).ServeHTTP(livez, httptest.NewRequest(http.MethodGet, LivePath, nil))
	if livez.Code != http.StatusOK || !strings.Contains(livez.Body.String(), "ok") {
		t.Fatalf("livez code = %d, body = %q", livez.Code, livez.Body.String())
	}

	readyz := httptest.NewRecorder()
	NewHandler(NewRegistry(), nil, HandlerConfig{Readiness: func(context.Context) HealthStatus { return HealthOK }}).ServeHTTP(readyz, httptest.NewRequest(http.MethodGet, ReadyPath, nil))
	if readyz.Code != http.StatusOK || !strings.Contains(readyz.Body.String(), "ok") {
		t.Fatalf("readyz code = %d, body = %q", readyz.Code, readyz.Body.String())
	}

	varz := httptest.NewRecorder()
	reg := NewRegistry()
	reg.SetTransportNTCP2Sessions(5)
	NewHandler(reg, nil).ServeHTTP(varz, httptest.NewRequest(http.MethodGet, VarzPath, nil))
	if varz.Code != http.StatusOK {
		t.Fatalf("varz status = %d, want %d", varz.Code, http.StatusOK)
	}
	if got := varz.Header().Get("Content-Type"); got != jsonContentType {
		t.Fatalf("varz Content-Type = %q, want %q", got, jsonContentType)
	}
	if !strings.Contains(varz.Body.String(), `"NTCP2Sessions": 5`) {
		t.Fatalf("varz body does not contain expected session count: %s", varz.Body.String())
	}
}

func TestHandlerHealthTimeoutCancelsStatusAndReturnsUnavailable(t *testing.T) {
	var cancelled bool
	handler := NewHandler(NewRegistry(), func(ctx context.Context) HealthStatus {
		<-ctx.Done()
		cancelled = true
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("status context error = %v, want deadline exceeded", ctx.Err())
		}
		return HealthOK
	}, HandlerConfig{HealthTimeout: time.Millisecond})

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, HealthPath, nil))

	if !cancelled {
		t.Fatal("status function was not canceled")
	}
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status code = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if got, want := response.Body.String(), "{\"status\":\"unavailable\"}\n"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestRequireBearerRejectsMissingAndAcceptsMatchingToken(t *testing.T) {
	handler := RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "metrics-secret")
	for _, authorization := range []string{"", "Basic metrics-secret", "Bearer wrong", "Bearer metrics-secret"} {
		request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := http.StatusUnauthorized
		if authorization == "Bearer metrics-secret" {
			want = http.StatusNoContent
		}
		if response.Code != want {
			t.Fatalf("authorization %q status = %d, want %d", authorization, response.Code, want)
		}
	}

	// Verify probe endpoints bypass bearer auth
	for _, probePath := range []string{HealthPath, LivePath, ReadyPath} {
		request := httptest.NewRequest(http.MethodGet, probePath, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("probe %q code = %d, want 204 (bypassed)", probePath, response.Code)
		}
	}
}

func TestRequireBearerProtectsVarz(t *testing.T) {
	reg := NewRegistry()
	reg.AddTransportReceivedBytes(12345)
	handler := RequireBearer(NewHandler(reg, nil), "metrics-secret")
	for _, authorization := range []string{"", "Bearer wrong", "Bearer metrics-secret"} {
		request := httptest.NewRequest(http.MethodGet, VarzPath, nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := http.StatusUnauthorized
		if authorization == "Bearer metrics-secret" {
			want = http.StatusOK
		}
		if response.Code != want {
			t.Fatalf("varz authorization %q status = %d, want %d", authorization, response.Code, want)
		}
		if want == http.StatusUnauthorized && strings.Contains(response.Body.String(), "ReceivedBytes") {
			t.Fatalf("varz authorization %q leaked counters: %q", authorization, response.Body.String())
		}
	}
}

func TestSecretHelpersDoNotLogSuppliedValues(t *testing.T) {
	const token = "bearer-token-very-secret"
	var output bytes.Buffer
	logger, err := NewLogger(LogConfig{Format: "json", Level: "debug", Output: &output})
	if err != nil {
		t.Fatal(err)
	}
	logger.LogAttrs(context.Background(), slog.LevelInfo, "request\nreceived",
		Secret("token", token),
		SecretBytes("destination", []byte(token)),
		SafeError("failure", errors.New(token)),
	)
	if strings.Contains(output.String(), token) {
		t.Fatalf("secret leaked to log: %q", output.String())
	}
	if !strings.Contains(output.String(), Redacted) {
		t.Fatalf("redaction marker absent from log: %q", output.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON logger did not escape structured output: %v\n%s", err, output.Bytes())
	}
	if decoded["msg"] != "request\nreceived" {
		t.Fatalf("message = %#v, want escaped message", decoded["msg"])
	}
}

func TestLoggerValidation(t *testing.T) {
	if _, err := NewLogger(LogConfig{Format: "binary"}); !errors.Is(err, ErrInvalidLogFormat) {
		t.Fatalf("invalid format error = %v", err)
	}
	if _, err := NewLogger(LogConfig{Level: "trace"}); !errors.Is(err, ErrInvalidLogLevel) {
		t.Fatalf("invalid level error = %v", err)
	}
}

func TestTransportBytesAndLongBearerTokenAndConcurrentMetricsScrape(t *testing.T) {
	reg := NewRegistry()
	reg.AddTransportReceivedBytes(123)
	reg.AddTransportSentBytes(456)
	rx, tx := reg.TransportBytes()
	if rx != 123 || tx != 456 {
		t.Fatalf("TransportBytes() = (%d, %d), want (123, 456)", rx, tx)
	}

	// Verify runtime/metrics populates GC stats after a GC cycle.
	runtime.GC()
	reg2 := NewRegistry()
	proc := reg2.Snapshot().Process
	if proc.GCCyclesTotal == 0 {
		t.Fatalf("expected GCCyclesTotal > 0 after runtime.GC(), got %+v", proc)
	}

	// Verify RequireBearer with token > 64 bytes (heap path) as well as short tokens.
	longToken := strings.Repeat("a", 80)
	protected := RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), longToken)
	for _, auth := range []string{"Bearer " + strings.Repeat("b", 80), "Bearer " + longToken} {
		req := httptest.NewRequest(http.MethodGet, MetricsPath, nil)
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)
		want := http.StatusUnauthorized
		if auth == "Bearer "+longToken {
			want = http.StatusNoContent
		}
		if rec.Code != want {
			t.Fatalf("long bearer code = %d, want %d", rec.Code, want)
		}
	}

	// Concurrent /metrics scrapes exercising the pooled buffer.
	h := NewHandler(reg, nil)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 16 {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, MetricsPath, nil))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ivnp_transport_received_bytes_total 123\n") {
					t.Errorf("concurrent metrics scrape corrupted: code=%d len=%d", rec.Code, rec.Body.Len())
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestProcessMetricsMallocsMatchesReadMemStats(t *testing.T) {
	// Allocate tiny noscan objects so Go's tiny allocator increments /gc/heap/tiny/allocs:objects.
	sink := make([]*[8]byte, 4096)
	for i := range sink {
		p := new([8]byte)
		p[0] = byte(i)
		sink[i] = p
	}
	defer runtime.KeepAlive(sink)

	var before, after runtime.MemStats
	beforeSamples := []metrics.Sample{
		{Name: "/gc/heap/allocs:objects"},
		{Name: "/gc/heap/tiny/allocs:objects"},
	}
	runtime.ReadMemStats(&before)
	metrics.Read(beforeSamples)
	snap := readProcessMetrics()
	runtime.ReadMemStats(&after)

	if snap.MallocsTotal < before.Mallocs || snap.MallocsTotal > after.Mallocs {
		t.Fatalf("MallocsTotal = %d, want in [%d, %d] (runtime.ReadMemStats.Mallocs)", snap.MallocsTotal, before.Mallocs, after.Mallocs)
	}
	beforeSum := beforeSamples[0].Value.Uint64() + beforeSamples[1].Value.Uint64()
	if snap.MallocsTotal < beforeSum {
		t.Fatalf("MallocsTotal = %d < allocs:objects (%d) + tiny/allocs:objects (%d)", snap.MallocsTotal, beforeSamples[0].Value.Uint64(), beforeSamples[1].Value.Uint64())
	}
}

func TestProcessSnapshotTryLockNonBlockingAndMonotonic(t *testing.T) {
	reg := NewRegistry()
	first := reg.Snapshot().Process

	// While processSampleMu is held and the cache window is expired, Snapshot must
	// not block and must return the cached snapshot via TryLock.
	reg.state.processSampleMu.Lock()
	reg.state.processSampleNano.Store(0)
	cached := reg.Snapshot().Process
	reg.state.processSampleMu.Unlock()
	if cached.MallocsTotal != first.MallocsTotal || cached.AllocatedBytesTotal != first.AllocatedBytesTotal {
		t.Fatalf("contended Snapshot returned %+v, want cached %+v", cached, first)
	}

	// Once unlocked, an expired cache refreshes monotonically.
	sink := make([]byte, 4096)
	sink[0] = 1
	defer runtime.KeepAlive(sink)
	refreshed := reg.Snapshot().Process
	if refreshed.MallocsTotal < first.MallocsTotal || refreshed.AllocatedBytesTotal < first.AllocatedBytesTotal {
		t.Fatalf("refreshed snapshot regressed: %+v < %+v", refreshed, first)
	}
	if reg.state.processSampleNano.Load() == 0 {
		t.Fatal("processSampleNano was not updated after refresh")
	}

	// Concurrent refreshes with forced cache expirations must never regress cumulative counters.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			prev := reg.Snapshot().Process
			for i := range 200 {
				if i%4 == 0 {
					reg.state.processSampleNano.Store(0)
				}
				cur := reg.Snapshot().Process
				if cur.MallocsTotal < prev.MallocsTotal ||
					cur.AllocatedBytesTotal < prev.AllocatedBytesTotal ||
					cur.GCCyclesTotal < prev.GCCyclesTotal {
					t.Errorf("cumulative process counter regressed: prev=%+v cur=%+v", prev, cur)
					return
				}
				prev = cur
			}
		})
	}
	wg.Wait()
}

func BenchmarkServeMetrics(b *testing.B) {
	reg := NewRegistry()
	reg.AddTransportReceivedBytes(123456)
	reg.AddTransportSentBytes(654321)
	h := NewHandler(reg, nil)
	req := httptest.NewRequest(http.MethodGet, MetricsPath, nil)
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}

func BenchmarkPrometheusText(b *testing.B) {
	reg := NewRegistry()
	snap := reg.Snapshot()
	var buf []byte
	buf = make([]byte, 0, prometheusPoolInitialCap)
	b.ReportAllocs()
	for b.Loop() {
		buf = appendPrometheusText(buf[:0], snap)
	}
}

func TestRegistryTransportVeilSessionsAndPrometheus(t *testing.T) {
	reg := NewRegistry()
	reg.SetTransportNTCP2Sessions(2)
	reg.SetTransportSSU2Sessions(3)
	reg.SetTransportVTLSSessions(5)
	reg.SetTransportVQUICSessions(7)
	reg.IncTransportVTLSHandshakeX25519()
	reg.IncTransportVTLSHandshakeX25519MLKEM768()
	reg.IncTransportVTLSHandshakeX25519MLKEM768()
	reg.IncTransportVQUICHandshakeX25519()
	reg.IncTransportVQUICHandshakeX25519MLKEM768()
	reg.IncTransportVQUICHandshakeX25519MLKEM768()
	reg.IncTransportVQUICHandshakeX25519MLKEM768()
	reg.SetTransportVQUICNATMappingKind(1)
	reg.IncTransportVQUICObservedAddrRecorded()
	reg.IncTransportVQUICObservedAddrRecorded()
	reg.IncTransportVQUICDirectPunchAttempts()
	reg.IncTransportVQUICDirectPunchSuccess(12500)
	reg.IncTransportVQUICDirectPunchFailures()
	reg.IncTransportVQUICPeerTestOK()
	reg.IncTransportVQUICPeerTestFirewalled()
	reg.IncTransportVQUICPeerTestRejected()

	snap := reg.Snapshot().Transport
	if snap.NTCP2Sessions != 2 || snap.SSU2Sessions != 3 || snap.VTLSSessions != 5 || snap.VQUICSessions != 7 {
		t.Fatalf("per-transport sessions = %+v, want ntcp2=2 ssu2=3 vtls=5 vquic=7", snap)
	}
	if snap.Sessions != 17 {
		t.Fatalf("total transport sessions = %d, want 17", snap.Sessions)
	}
	if snap.VTLSHandshakeX25519 != 1 || snap.VTLSHandshakeX25519MLKEM768 != 2 {
		t.Fatalf("vtls handshake group counters = (x25519=%d pq=%d), want (1, 2)", snap.VTLSHandshakeX25519, snap.VTLSHandshakeX25519MLKEM768)
	}
	if snap.VQUICHandshakeX25519 != 1 || snap.VQUICHandshakeX25519MLKEM768 != 3 {
		t.Fatalf("vquic handshake group counters = (x25519=%d pq=%d), want (1, 3)", snap.VQUICHandshakeX25519, snap.VQUICHandshakeX25519MLKEM768)
	}
	if snap.VQUICNATMappingKind != 1 || snap.VQUICObservedAddrRecorded != 2 {
		t.Fatalf("vquic NAT metrics = (kind=%d recorded=%d), want (1, 2)", snap.VQUICNATMappingKind, snap.VQUICObservedAddrRecorded)
	}
	if snap.VQUICDirectPunchAttempts != 1 || snap.VQUICDirectPunchSuccess != 1 || snap.VQUICDirectPunchFailures != 1 || snap.VQUICDirectPunchDurationSamples != 1 || snap.VQUICDirectPunchDurationMicrosEWMA != 12500 {
		t.Fatalf("vquic punch metrics = %+v, want attempts=1 success=1 failures=1 samples=1 ewma=12500", snap)
	}
	if snap.VQUICPeerTestOK != 1 || snap.VQUICPeerTestFirewalled != 1 || snap.VQUICPeerTestRejected != 1 {
		t.Fatalf("vquic peer test metrics = %+v, want ok=1 firewalled=1 rejected=1", snap)
	}

	wire := string(prometheusText(reg.Snapshot()))
	for _, want := range []string{
		"ivnp_transport_sessions 17\n",
		"ivnp_transport_ntcp2_sessions 2\n",
		"ivnp_transport_ssu2_sessions 3\n",
		"ivnp_transport_vtls_sessions 5\n",
		"ivnp_transport_vquic_sessions 7\n",
		"ivnp_transport_vtls_handshake_x25519_total 1\n",
		"ivnp_transport_vtls_handshake_x25519mlkem768_total 2\n",
		"ivnp_transport_vquic_handshake_x25519_total 1\n",
		"ivnp_transport_vquic_handshake_x25519mlkem768_total 3\n",
		"ivnp_vquic_nat_mapping_kind 1\n",
		"ivnp_vquic_observed_addr_recorded_total 2\n",
		"ivnp_vquic_direct_punch_attempts_total 1\n",
		"ivnp_vquic_direct_punch_success_total 1\n",
		"ivnp_vquic_direct_punch_failures_total 1\n",
		"ivnp_vquic_direct_punch_duration_samples_total 1\n",
		"ivnp_vquic_direct_punch_duration_micros_ewma 12500\n",
		"ivnp_vquic_peertest_ok_total 1\n",
		"ivnp_vquic_peertest_firewalled_total 1\n",
		"ivnp_vquic_peertest_rejected_total 1\n",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("prometheus output missing %q", want)
		}
	}
}
